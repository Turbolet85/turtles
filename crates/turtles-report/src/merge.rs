//! Fail-closed, lossless offline shard merging with two-stage in-memory validation and
//! dual-staged confined atomic persistence.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::Instant;

use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Histogram, Meter};
use tempfile::NamedTempFile;
use tracing::{info, info_span};
use turtles_model::{
    BaselineSummary, CanonicalTestKey, DEFAULT_OUTPUT_DIR, ExitCode, Fingerprint,
    MAX_EQUIVALENT_REASON_BYTES, MAX_SHARDS, MutantId, OutcomeRecord, PathContainmentError,
    REPORT_SCHEMA_VERSION, Rfc3339Utc, RunReport, RunScope, Verdict, VerdictSummary,
    WorkspaceRelPath, compute_viable_set_digest, create_confined_dir_all, open_confined_readonly,
    validate_confined_dir_root, validate_no_symlink_components,
    validate_parent_no_symlink_components,
};

use crate::{
    ReportError, encode_outcomes_jsonl, map_io_err, map_persist_err, read_outcomes_jsonl,
    read_report_json,
};

/// Explicit histogram bucket boundaries (ms) for `turtles.merge.duration_ms`.
pub const MERGE_DURATION_MS_BUCKETS: [f64; 8] = [5.0, 10.0, 15.0, 25.0, 40.0, 60.0, 100.0, 250.0];

/// Caller-injected OpenTelemetry instruments for shard merging and report persistence.
#[derive(Debug, Clone)]
pub struct ReportMetrics {
    pub merge_duration_ms: Histogram<f64>,
    pub merge_abort_total: Counter<u64>,
    pub json_depth_limit_rejected_total: Counter<u64>,
    pub storage_confinement_rejected_total: Counter<u64>,
    pub schema_validation_error_total: Counter<u64>,
    pub parity_false_caught_total: Counter<u64>,
}

impl ReportMetrics {
    pub fn new(meter: &Meter) -> Self {
        let merge_duration_ms = meter
            .f64_histogram("turtles.merge.duration_ms")
            .with_description("Duration of offline shard merge in milliseconds")
            .with_unit("ms")
            .with_boundaries(MERGE_DURATION_MS_BUCKETS.to_vec())
            .build();
        let merge_abort_total = meter
            .u64_counter("merge.abort_total")
            .with_description("Total fail-closed shard merge aborts by artifact")
            .build();
        let json_depth_limit_rejected_total = meter
            .u64_counter("json.depth_limit.rejected_total")
            .with_description("Total JSON payloads rejected for exceeding nesting depth limit")
            .build();
        let storage_confinement_rejected_total = meter
            .u64_counter("storage.confinement.rejected_total")
            .with_description("Total storage confinement rejections by artifact")
            .build();
        let schema_validation_error_total = meter
            .u64_counter("report.schema_validation.error_total")
            .with_description("Total report or exporter schema validation errors by artifact")
            .build();
        let parity_false_caught_total = meter
            .u64_counter("turtles.parity.false_caught_total")
            .with_description("Total false-caught verdicts detected during parity comparison")
            .build();

        Self {
            merge_duration_ms,
            merge_abort_total,
            json_depth_limit_rejected_total,
            storage_confinement_rejected_total,
            schema_validation_error_total,
            parity_false_caught_total,
        }
    }

    pub fn record_merge_duration_ms(&self, duration_ms: f64) {
        self.merge_duration_ms.record(duration_ms, &[]);
    }

    pub fn record_abort(&self, artifact: &'static str) {
        self.merge_abort_total
            .add(1, &[KeyValue::new("artifact", artifact)]);
    }

    pub fn record_depth_rejected(&self, artifact: &'static str) {
        self.json_depth_limit_rejected_total
            .add(1, &[KeyValue::new("artifact", artifact)]);
    }

    pub fn record_confinement_rejected(&self, artifact: &'static str) {
        self.storage_confinement_rejected_total
            .add(1, &[KeyValue::new("artifact", artifact)]);
    }

    pub fn record_schema_validation_error(&self, artifact: &'static str) {
        self.schema_validation_error_total
            .add(1, &[KeyValue::new("artifact", artifact)]);
    }

    pub fn record_false_caught(&self, exporter: &'static str, count: u64) {
        self.parity_false_caught_total
            .add(count, &[KeyValue::new("exporter", exporter)]);
    }
}

/// Workspace-relative destination paths for a merged report and its sibling outcomes NDJSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeOutputPaths {
    pub report_path: WorkspaceRelPath,
    pub outcomes_path: WorkspaceRelPath,
    pub output_dir: Option<WorkspaceRelPath>,
}

impl MergeOutputPaths {
    pub fn from_output_dir(output_dir: WorkspaceRelPath) -> Result<Self, ReportError> {
        let report_path = join_rel(&output_dir, "report.json")?;
        let outcomes_path = join_rel(&output_dir, "outcomes.jsonl")?;
        Ok(Self {
            report_path,
            outcomes_path,
            output_dir: Some(output_dir),
        })
    }

    pub fn from_report_file(report_path: WorkspaceRelPath) -> Result<Self, ReportError> {
        if report_path.file_name() == "outcomes.jsonl" {
            return Err(ReportError::MergeAborted {
                detail: "output report path cannot be named 'outcomes.jsonl' (collides with sibling outcomes artifact)".to_owned(),
            });
        }
        let output_dir = report_path.parent();
        let outcomes_path = match &output_dir {
            Some(parent) => join_rel(parent, "outcomes.jsonl")?,
            None => WorkspaceRelPath::try_from("outcomes.jsonl")?,
        };
        Ok(Self {
            report_path,
            outcomes_path,
            output_dir,
        })
    }

    pub fn telemetry_output_dir(&self) -> WorkspaceRelPath {
        self.output_dir.clone().unwrap_or_else(|| {
            WorkspaceRelPath::try_from(DEFAULT_OUTPUT_DIR)
                .expect("DEFAULT_OUTPUT_DIR is a valid WorkspaceRelPath")
        })
    }
}

/// Loaded in-memory shard report and its corresponding outcome records.
#[derive(Debug, Clone, PartialEq)]
pub struct ShardInputData {
    pub report: RunReport,
    pub outcomes: Vec<OutcomeRecord>,
}

/// Validated, deduplicated in-memory merge result ready for dual-staged atomic persistence.
#[derive(Debug, Clone, PartialEq)]
pub struct MergedInMemory {
    pub report: RunReport,
    pub outcomes: Vec<OutcomeRecord>,
    pub shard_total: u32,
    pub dedup_count: u64,
}

/// Result returned after persisting a validated merge to disk.
#[derive(Debug, Clone, PartialEq)]
pub struct MergeOutcome {
    pub report: RunReport,
    pub outcomes: Vec<OutcomeRecord>,
    pub shard_total: u32,
    pub dedup_count: u64,
    pub report_path: WorkspaceRelPath,
    pub outcomes_path: WorkspaceRelPath,
}

fn join_rel(dir: &WorkspaceRelPath, child: &str) -> Result<WorkspaceRelPath, ReportError> {
    WorkspaceRelPath::try_from(format!("{}/{child}", dir.as_str())).map_err(ReportError::from)
}

const fn is_workspace_wide_outcome(record: &OutcomeRecord) -> bool {
    matches!(record.verdict, Verdict::Unviable | Verdict::Equivalent)
        || (matches!(record.verdict, Verdict::Declined) && record.mutant_id.is_none())
}

const fn is_spliced_viable_outcome(record: &OutcomeRecord) -> bool {
    !is_workspace_wide_outcome(record)
}

const fn is_baseline_running_shard(report: &RunReport) -> bool {
    report.baseline.passed || matches!(report.exit_code, ExitCode::BaselineFailure)
}

const fn is_confinement_rejection(err: &PathContainmentError) -> bool {
    matches!(
        err,
        PathContainmentError::SymlinkDetected { .. }
            | PathContainmentError::InvalidRelativePath { .. }
            | PathContainmentError::NotADirectory { .. }
            | PathContainmentError::NotAFile { .. }
    )
}

fn validate_output_target_confined(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
    artifact: &'static str,
    metrics: &ReportMetrics,
) -> Result<(), ReportError> {
    match validate_no_symlink_components(workspace_root, rel) {
        Ok(resolved) => match fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.file_type().is_dir() => {
                metrics.record_confinement_rejected(artifact);
                metrics.record_abort(artifact);
                Err(ReportError::PathContainment(
                    PathContainmentError::NotAFile {
                        path: rel.as_str().to_owned(),
                    },
                ))
            }
            Ok(_) => Ok(()),
            Err(err) => {
                metrics.record_abort(artifact);
                Err(map_io_err(err))
            }
        },
        Err(PathContainmentError::NotFound { .. }) => Ok(()),
        Err(err) => {
            if is_confinement_rejection(&err) {
                metrics.record_confinement_rejected(artifact);
            }
            metrics.record_abort(artifact);
            Err(ReportError::PathContainment(err))
        }
    }
}

/// Stage 1 of offline shard merge: validates output path confinement, loads and validates all
/// confined shard inputs, checks input/output non-aliasing, deduplicates workspace-wide outcomes,
/// verifies cryptographic viable-set completeness, and recomputes the merged report strictly in
/// memory without creating or modifying any output directory or file.
pub fn prepare_merged_shards(
    workspace_root: &Path,
    inputs: &[WorkspaceRelPath],
    output_paths: &MergeOutputPaths,
    metrics: &ReportMetrics,
) -> Result<MergedInMemory, ReportError> {
    if inputs.is_empty() {
        metrics.record_abort("shard_inputs");
        return Err(ReportError::MergeAborted {
            detail: "at least one shard input path is required".to_owned(),
        });
    }

    if let Err(err) = validate_confined_dir_root(workspace_root) {
        if is_confinement_rejection(&err) {
            metrics.record_confinement_rejected("workspace");
        }
        metrics.record_abort("workspace");
        return Err(ReportError::PathContainment(err));
    }

    validate_output_target_confined(
        workspace_root,
        &output_paths.report_path,
        "report.json",
        metrics,
    )?;
    validate_output_target_confined(
        workspace_root,
        &output_paths.outcomes_path,
        "outcomes.jsonl",
        metrics,
    )?;

    let mut loaded = Vec::with_capacity(inputs.len());
    for input_rel in inputs {
        let resolved = match validate_no_symlink_components(workspace_root, input_rel) {
            Ok(path) => path,
            Err(err) => {
                if is_confinement_rejection(&err) {
                    metrics.record_confinement_rejected("shard_input");
                }
                metrics.record_abort("shard_input");
                return Err(ReportError::PathContainment(err));
            }
        };

        let meta = match fs::symlink_metadata(&resolved) {
            Ok(meta) => meta,
            Err(err) => {
                metrics.record_abort("shard_input");
                return Err(map_io_err(err));
            }
        };

        let (report_rel, outcomes_rel) = if meta.file_type().is_dir() {
            (
                join_rel(input_rel, "report.json")?,
                join_rel(input_rel, "outcomes.jsonl")?,
            )
        } else if meta.file_type().is_file() {
            let sibling_outcomes = match input_rel.parent() {
                Some(parent) => join_rel(&parent, "outcomes.jsonl")?,
                None => WorkspaceRelPath::try_from("outcomes.jsonl")?,
            };
            (input_rel.clone(), sibling_outcomes)
        } else {
            metrics.record_confinement_rejected("shard_input");
            metrics.record_abort("shard_input");
            return Err(ReportError::PathContainment(
                PathContainmentError::NotAFile {
                    path: input_rel.as_str().to_owned(),
                },
            ));
        };

        if output_paths.report_path == report_rel
            || output_paths.report_path == outcomes_rel
            || output_paths.outcomes_path == report_rel
            || output_paths.outcomes_path == outcomes_rel
        {
            metrics.record_abort("output_alias");
            return Err(ReportError::MergeAborted {
                detail: format!(
                    "merge output path aliases input shard artifact under '{}'",
                    input_rel.as_str()
                ),
            });
        }

        let report_file = match open_confined_readonly(workspace_root, &report_rel) {
            Ok(file) => file,
            Err(err) => {
                if is_confinement_rejection(&err) {
                    metrics.record_confinement_rejected("report.json");
                }
                metrics.record_abort("report.json");
                return Err(ReportError::PathContainment(err));
            }
        };

        let report = match read_report_json(report_file) {
            Ok(report) => report,
            Err(err @ ReportError::DepthLimitExceeded { artifact, .. }) => {
                metrics.record_depth_rejected(artifact);
                metrics.record_abort(artifact);
                return Err(err);
            }
            Err(err) => {
                metrics.record_abort("report.json");
                return Err(err);
            }
        };

        let outcomes = match open_confined_readonly(workspace_root, &outcomes_rel) {
            Ok(file) => match read_outcomes_jsonl(file) {
                Ok(records) => records,
                Err(err @ ReportError::DepthLimitExceeded { artifact, .. }) => {
                    metrics.record_depth_rejected(artifact);
                    metrics.record_abort(artifact);
                    return Err(err);
                }
                Err(err) => {
                    metrics.record_abort("outcomes.jsonl");
                    return Err(err);
                }
            },
            Err(PathContainmentError::NotFound { .. }) => {
                if report.verdicts.total() > 0 {
                    metrics.record_abort("outcomes.jsonl");
                    return Err(ReportError::MergeAborted {
                        detail: format!(
                            "missing sibling outcomes.jsonl for shard '{}' with {} recorded verdicts",
                            input_rel.as_str(),
                            report.verdicts.total()
                        ),
                    });
                }
                Vec::new()
            }
            Err(err) => {
                if is_confinement_rejection(&err) {
                    metrics.record_confinement_rejected("outcomes.jsonl");
                }
                metrics.record_abort("outcomes.jsonl");
                return Err(ReportError::PathContainment(err));
            }
        };

        loaded.push(ShardInputData { report, outcomes });
    }

    merge_shards_in_memory(loaded, metrics)
}

/// Pure in-memory shard validation, deterministic deduplication, viable-set digest verification,
/// baseline aggregation, and exit-code recomputation.
pub fn merge_shards_in_memory(
    mut shards: Vec<ShardInputData>,
    metrics: &ReportMetrics,
) -> Result<MergedInMemory, ReportError> {
    let (expected_total, expected_viable_total, expected_set_digest) =
        validate_and_order_shards(&mut shards, metrics)?;

    let (merged_by_fp, verdicts, dedup_count) = deduplicate_and_verify_outcomes(
        &shards,
        expected_total,
        expected_viable_total,
        &expected_set_digest,
        metrics,
    )?;

    let merged_report = recompute_merged_report(
        &shards,
        &merged_by_fp,
        verdicts,
        expected_total,
        dedup_count,
    )?;
    let outcomes: Vec<OutcomeRecord> = merged_by_fp.into_values().collect();

    Ok(MergedInMemory {
        report: merged_report,
        outcomes,
        shard_total: expected_total,
        dedup_count,
    })
}

fn validate_and_order_shards(
    shards: &mut [ShardInputData],
    metrics: &ReportMetrics,
) -> Result<(u32, u64, Fingerprint), ReportError> {
    let span = info_span!(
        "report.validate_shards",
        "otel.kind" = "internal",
        count = shards.len() as u64,
        shard_total = tracing::field::Empty,
    );
    let _enter = span.enter();

    if shards.is_empty() {
        metrics.record_abort("shard_inputs");
        return Err(ReportError::MergeAborted {
            detail: "at least one shard input is required".to_owned(),
        });
    }

    for shard in shards.iter() {
        if let Err(err) = shard.report.validate() {
            metrics.record_abort("report.json");
            return Err(ReportError::Schema(err));
        }
        for outcome in &shard.outcomes {
            if let Err(err) = outcome.validate() {
                metrics.record_abort("outcomes.jsonl");
                return Err(ReportError::Schema(err));
            }
        }
    }

    let first_report = &shards[0].report;
    if first_report.schema_version != REPORT_SCHEMA_VERSION {
        metrics.record_abort("shard_validation");
        return Err(ReportError::MergeAborted {
            detail: format!(
                "unsupported report schema_version {}",
                first_report.schema_version
            ),
        });
    }
    let Some(first_spec) = first_report.scope.shard else {
        metrics.record_abort("shard_validation");
        return Err(ReportError::MergeAborted {
            detail: "input report is missing scope.shard metadata".to_owned(),
        });
    };
    let expected_total = first_spec.total();
    if expected_total == 0 || expected_total > MAX_SHARDS {
        metrics.record_abort("shard_validation");
        return Err(ReportError::MergeAborted {
            detail: format!("shard_total {expected_total} exceeds valid range 1..={MAX_SHARDS}"),
        });
    }
    span.record("shard_total", expected_total);

    let (Some(expected_viable_total), Some(expected_set_digest)) = (
        first_report.scope.shard_viable_total,
        first_report.scope.shard_set_digest.clone(),
    ) else {
        metrics.record_abort("shard_validation");
        return Err(ReportError::MergeAborted {
            detail: "input shard report is missing shard_viable_total or shard_set_digest"
                .to_owned(),
        });
    };

    let mut seen_indices = BTreeSet::new();
    let mut expected_baseline_tests_total: Option<u64> = None;

    for shard in shards.iter() {
        let rep = &shard.report;
        let Some(spec) = rep.scope.shard else {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: "input report is missing scope.shard metadata".to_owned(),
            });
        };
        if spec.total() != expected_total {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!(
                    "mismatched shard_total: expected {expected_total}, found {}",
                    spec.total()
                ),
            });
        }
        if !seen_indices.insert(spec.index()) {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("duplicate shard index {}/{}", spec.index(), expected_total),
            });
        }

        let (Some(viable_total), Some(set_digest)) = (
            rep.scope.shard_viable_total,
            rep.scope.shard_set_digest.as_ref(),
        ) else {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!(
                    "shard {} is missing shard_viable_total or shard_set_digest",
                    spec
                ),
            });
        };

        if rep.schema_version != first_report.schema_version {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched schema_version in shard {spec}"),
            });
        }
        if rep.execution_mode != first_report.execution_mode {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched execution_mode in shard {spec}"),
            });
        }
        if rep.scope.mode != first_report.scope.mode {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.mode in shard {spec}"),
            });
        }
        if rep.scope.packages != first_report.scope.packages {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.packages in shard {spec}"),
            });
        }
        if rep.scope.files != first_report.scope.files {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.files in shard {spec}"),
            });
        }
        if rep.scope.exclude_files != first_report.scope.exclude_files {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.exclude_files in shard {spec}"),
            });
        }
        if rep.scope.exclude_re != first_report.scope.exclude_re {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.exclude_re in shard {spec}"),
            });
        }
        if rep.scope.test_filters != first_report.scope.test_filters {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.test_filters in shard {spec}"),
            });
        }
        if rep.scope.exclude_tests != first_report.scope.exclude_tests {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.exclude_tests in shard {spec}"),
            });
        }
        if rep.scope.diff_scoped != first_report.scope.diff_scoped {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched scope.diff_scoped in shard {spec}"),
            });
        }
        if viable_total != expected_viable_total {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!(
                    "mismatched shard_viable_total in shard {spec}: expected {expected_viable_total}, found {viable_total}"
                ),
            });
        }
        if *set_digest != expected_set_digest {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched shard_set_digest in shard {spec}"),
            });
        }
        if rep.skips_by_category != first_report.skips_by_category {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched skips_by_category in shard {spec}"),
            });
        }
        if rep.excluded_targets != first_report.excluded_targets {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched excluded_targets in shard {spec}"),
            });
        }
        if rep.user_exclusions != first_report.user_exclusions {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched user_exclusions in shard {spec}"),
            });
        }
        if rep.score_series_break != first_report.score_series_break {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!("mismatched score_series_break in shard {spec}"),
            });
        }
        if shard.outcomes.len() as u64 != rep.verdicts.total() {
            metrics.record_abort("shard_validation");
            return Err(ReportError::MergeAborted {
                detail: format!(
                    "outcomes count {} does not match verdicts.total() {} in shard {spec}",
                    shard.outcomes.len(),
                    rep.verdicts.total()
                ),
            });
        }

        if is_baseline_running_shard(rep) {
            match expected_baseline_tests_total {
                Some(prev) if prev != rep.baseline.tests_total => {
                    metrics.record_abort("shard_validation");
                    return Err(ReportError::MergeAborted {
                        detail: format!(
                            "mismatched baseline.tests_total in shard {spec}: expected {prev}, found {}",
                            rep.baseline.tests_total
                        ),
                    });
                }
                None => expected_baseline_tests_total = Some(rep.baseline.tests_total),
                Some(_) => {}
            }
        }
    }

    if seen_indices.len() as u32 != expected_total {
        let missing = (1..=expected_total)
            .find(|idx| !seen_indices.contains(idx))
            .unwrap_or(1);
        metrics.record_abort("shard_validation");
        return Err(ReportError::MergeAborted {
            detail: format!("missing shard {missing}/{expected_total}"),
        });
    }

    // Sort shards by ascending 1-based shard index so deduplication tie-breaking is completely
    // independent of CLI --input argument order.
    shards.sort_by_key(|s| s.report.scope.shard.map_or(0, |spec| spec.index()));

    Ok((expected_total, expected_viable_total, expected_set_digest))
}

fn deduplicate_and_verify_outcomes(
    shards: &[ShardInputData],
    expected_total: u32,
    expected_viable_total: u64,
    expected_set_digest: &Fingerprint,
    metrics: &ReportMetrics,
) -> Result<(BTreeMap<Fingerprint, OutcomeRecord>, VerdictSummary, u64), ReportError> {
    let span = info_span!(
        "report.deduplicate_fingerprints",
        "otel.kind" = "internal",
        shard_total = expected_total,
        dedup_count = tracing::field::Empty,
        conflict_detected = tracing::field::Empty,
    );
    let _enter = span.enter();

    let mut merged_by_fp: BTreeMap<Fingerprint, OutcomeRecord> = BTreeMap::new();
    let mut mutant_id_to_fp: HashMap<MutantId, Fingerprint> = HashMap::new();
    let mut dedup_count: u64 = 0;

    for shard in shards {
        let spec = shard
            .report
            .scope
            .shard
            .expect("validated shard has scope.shard");
        let mut shard_fps: HashSet<&Fingerprint> = HashSet::with_capacity(shard.outcomes.len());
        let mut shard_ids: HashSet<MutantId> = HashSet::with_capacity(shard.outcomes.len());

        for outcome in &shard.outcomes {
            if !shard_fps.insert(&outcome.fingerprint) {
                span.record("conflict_detected", true);
                metrics.record_abort("outcome_conflict");
                return Err(ReportError::MergeAborted {
                    detail: format!("duplicate fingerprint within shard {spec}"),
                });
            }
            if let Some(mutant_id) = outcome.mutant_id {
                if !shard_ids.insert(mutant_id) {
                    span.record("conflict_detected", true);
                    metrics.record_abort("outcome_conflict");
                    return Err(ReportError::MergeAborted {
                        detail: format!("duplicate mutant_id {mutant_id} within shard {spec}"),
                    });
                }

                if let Some(existing_fp) = mutant_id_to_fp.get(&mutant_id) {
                    if existing_fp != &outcome.fingerprint {
                        span.record("conflict_detected", true);
                        metrics.record_abort("outcome_conflict");
                        return Err(ReportError::MergeAborted {
                            detail: format!(
                                "mutant_id {mutant_id} maps to conflicting fingerprints across shards"
                            ),
                        });
                    }
                } else {
                    mutant_id_to_fp.insert(mutant_id, outcome.fingerprint.clone());
                }
            }

            if let Some(existing) = merged_by_fp.get(&outcome.fingerprint) {
                let compatible_workspace_wide = is_workspace_wide_outcome(existing)
                    && is_workspace_wide_outcome(outcome)
                    && existing.verdict == outcome.verdict
                    && existing.mutant_id == outcome.mutant_id
                    && existing.file == outcome.file
                    && existing.line == outcome.line
                    && existing.column == outcome.column
                    && existing.end_line == outcome.end_line
                    && existing.end_column == outcome.end_column
                    && existing.operator == outcome.operator
                    && existing.replacement == outcome.replacement
                    && existing.killing_test == outcome.killing_test
                    && existing.reaching_tests == outcome.reaching_tests
                    && existing.status_reason == outcome.status_reason
                    && existing.source_snippet == outcome.source_snippet
                    && existing.enclosing_item_path == outcome.enclosing_item_path;

                if compatible_workspace_wide {
                    // Retain the earlier (lower shard index) record deterministically.
                    dedup_count = dedup_count.saturating_add(1);
                } else {
                    span.record("conflict_detected", true);
                    metrics.record_abort("outcome_conflict");
                    let id_label = outcome
                        .mutant_id
                        .map_or_else(|| "null".to_owned(), |id| id.to_string());
                    return Err(ReportError::MergeAborted {
                        detail: format!(
                            "conflicting or overlapping outcome for mutant {id_label} in shard {spec}"
                        ),
                    });
                }
            } else {
                merged_by_fp.insert(outcome.fingerprint.clone(), outcome.clone());
            }
        }
    }

    let mut verdicts = VerdictSummary::default();
    for record in merged_by_fp.values() {
        verdicts.record(record.verdict);
    }

    let any_baseline_failure = shards
        .iter()
        .any(|s| matches!(s.report.exit_code, ExitCode::BaselineFailure));

    if !any_baseline_failure {
        let spliced_viable: Vec<(MutantId, &Fingerprint)> = merged_by_fp
            .values()
            .filter(|r| is_spliced_viable_outcome(r))
            .filter_map(|r| r.mutant_id.map(|id| (id, &r.fingerprint)))
            .collect();
        let merged_viable_count = spliced_viable.len() as u64;
        if merged_viable_count != expected_viable_total {
            span.record("conflict_detected", true);
            metrics.record_abort("viable_set");
            return Err(ReportError::MergeAborted {
                detail: format!(
                    "merged viable count {merged_viable_count} does not match expected shard_viable_total {expected_viable_total}"
                ),
            });
        }

        let recomputed_digest = compute_viable_set_digest(spliced_viable);
        if &recomputed_digest != expected_set_digest {
            span.record("conflict_detected", true);
            metrics.record_abort("viable_set");
            return Err(ReportError::MergeAborted {
                detail: "recomputed viable set digest does not match shard_set_digest".to_owned(),
            });
        }
    }

    span.record("dedup_count", dedup_count);
    span.record("conflict_detected", false);

    Ok((merged_by_fp, verdicts, dedup_count))
}

fn join_declined_reasons(shards: &[ShardInputData]) -> Option<String> {
    let mut unique: Vec<&str> = Vec::new();
    for shard in shards {
        if let Some(reason) = shard.report.declined_reason.as_deref()
            && !unique.contains(&reason)
        {
            unique.push(reason);
        }
    }
    if unique.is_empty() {
        return None;
    }
    let joined = unique.join("; ");
    if joined.len() <= MAX_EQUIVALENT_REASON_BYTES {
        Some(joined)
    } else {
        let mut end = MAX_EQUIVALENT_REASON_BYTES;
        while end > 0 && !joined.is_char_boundary(end) {
            end -= 1;
        }
        Some(joined[..end].to_owned())
    }
}

fn recompute_merged_report(
    shards: &[ShardInputData],
    merged_by_fp: &BTreeMap<Fingerprint, OutcomeRecord>,
    verdicts: VerdictSummary,
    expected_total: u32,
    dedup_count: u64,
) -> Result<RunReport, ReportError> {
    let span = info_span!(
        "report.recompute_exit_code",
        "otel.kind" = "internal",
        shard_total = expected_total,
        dedup_count = dedup_count,
        exit_code = tracing::field::Empty,
    );
    let _enter = span.enter();

    let first = &shards[0].report;

    let baseline_shards: Vec<&BaselineSummary> = shards
        .iter()
        .filter(|s| is_baseline_running_shard(&s.report))
        .map(|s| &s.report.baseline)
        .collect();

    let baseline = if baseline_shards.is_empty() {
        BaselineSummary {
            ready: false,
            passed: false,
            tests_total: 0,
            failed_tests: Vec::new(),
            excluded_flaky_tests: Vec::new(),
            duration_ms: 0,
        }
    } else {
        let ready = baseline_shards.iter().all(|b| b.ready);
        let passed = baseline_shards.iter().all(|b| b.passed);
        let tests_total = baseline_shards[0].tests_total;
        let duration_ms = baseline_shards
            .iter()
            .map(|b| b.duration_ms)
            .max()
            .unwrap_or(0);
        let mut failed_set = BTreeSet::<CanonicalTestKey>::new();
        let mut flaky_set = BTreeSet::<CanonicalTestKey>::new();
        for b in baseline_shards {
            failed_set.extend(b.failed_tests.iter().cloned());
            flaky_set.extend(b.excluded_flaky_tests.iter().cloned());
        }
        BaselineSummary {
            ready,
            passed,
            tests_total,
            failed_tests: failed_set.into_iter().collect(),
            excluded_flaky_tests: flaky_set.into_iter().collect(),
            duration_ms,
        }
    };

    let declined_reason = join_declined_reasons(shards);

    let mut equivalent_id_set = BTreeSet::<Fingerprint>::new();
    for shard in shards {
        equivalent_id_set.extend(shard.report.equivalent_ids.iter().cloned());
    }
    for record in merged_by_fp.values() {
        if record.verdict == Verdict::Equivalent {
            equivalent_id_set.insert(record.fingerprint.clone());
        }
    }
    let equivalent_ids: Vec<Fingerprint> = equivalent_id_set.into_iter().collect();

    let mut exit_code = ExitCode::Success;
    for shard in shards {
        if matches!(
            shard.report.exit_code,
            ExitCode::InternalOrUsageError | ExitCode::BaselineFailure | ExitCode::Declined
        ) {
            exit_code = exit_code.combine(shard.report.exit_code);
        }
    }
    if verdicts.declined > 0 || declined_reason.is_some() {
        exit_code = exit_code.combine(ExitCode::Declined);
    }
    if verdicts.missed > 0 || verdicts.no_coverage > 0 {
        exit_code = exit_code.combine(ExitCode::MissedMutant);
    }
    if verdicts.timeout > 0 {
        exit_code = exit_code.combine(ExitCode::Timeout);
    }

    span.record("exit_code", i64::from(exit_code.as_i32()));

    let merged_report = RunReport {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: Rfc3339Utc::now_utc(),
        execution_mode: first.execution_mode,
        exit_code,
        baseline,
        scope: RunScope {
            mode: first.scope.mode,
            shard: None,
            shard_viable_total: None,
            shard_set_digest: None,
            packages: first.scope.packages.clone(),
            files: first.scope.files.clone(),
            exclude_files: first.scope.exclude_files.clone(),
            exclude_re: first.scope.exclude_re.clone(),
            test_filters: first.scope.test_filters.clone(),
            exclude_tests: first.scope.exclude_tests.clone(),
            diff_scoped: first.scope.diff_scoped,
        },
        verdicts,
        total: verdicts.total(),
        mutation_score: verdicts.mutation_score(),
        skips_by_category: first.skips_by_category,
        excluded_targets: first.excluded_targets,
        user_exclusions: first.user_exclusions,
        score_series_break: first.score_series_break.clone(),
        declined_reason,
        equivalent_ids,
    };
    merged_report.validate()?;
    Ok(merged_report)
}

/// Stage 2 of offline shard merge: creates confined parent directories, stages BOTH `outcomes.jsonl`
/// and `report.json` temp files (closing handles before persist for Windows safety), and persists
/// both destinations atomically while recording `turtles.merge.duration_ms`.
pub fn persist_merged_shards(
    workspace_root: &Path,
    output_paths: &MergeOutputPaths,
    merged: MergedInMemory,
    prior_elapsed_ms: f64,
    metrics: &ReportMetrics,
) -> Result<MergeOutcome, ReportError> {
    let persist_started = Instant::now();
    let span = info_span!(
        "report.persist_merged",
        "otel.kind" = "internal",
        shard_total = merged.shard_total,
        dedup_count = merged.dedup_count,
        conflict_detected = false,
        count = merged.outcomes.len() as u64,
        exit_code = i64::from(merged.report.exit_code.as_i32()),
    );
    let _enter = span.enter();

    let outcomes_bytes = encode_outcomes_jsonl(&merged.outcomes)?;
    let mut report_json = merged.report.to_json_pretty()?;
    report_json.push('\n');

    if let Err(err) = validate_confined_dir_root(workspace_root) {
        if is_confinement_rejection(&err) {
            metrics.record_confinement_rejected("workspace");
        }
        metrics.record_abort("workspace");
        return Err(ReportError::PathContainment(err));
    }

    if let Some(parent_rel) = output_paths.outcomes_path.parent()
        && let Err(err) = create_confined_dir_all(workspace_root, &parent_rel)
    {
        if is_confinement_rejection(&err) {
            metrics.record_confinement_rejected("outcomes.jsonl");
        }
        metrics.record_abort("outcomes.jsonl");
        return Err(ReportError::PathContainment(err));
    }
    if let Some(parent_rel) = output_paths.report_path.parent()
        && let Err(err) = create_confined_dir_all(workspace_root, &parent_rel)
    {
        if is_confinement_rejection(&err) {
            metrics.record_confinement_rejected("report.json");
        }
        metrics.record_abort("report.json");
        return Err(ReportError::PathContainment(err));
    }

    let (outcomes_parent, outcomes_name) =
        match validate_parent_no_symlink_components(workspace_root, &output_paths.outcomes_path) {
            Ok(pair) => pair,
            Err(err) => {
                if is_confinement_rejection(&err) {
                    metrics.record_confinement_rejected("outcomes.jsonl");
                }
                metrics.record_abort("outcomes.jsonl");
                return Err(ReportError::PathContainment(err));
            }
        };
    let (report_parent, report_name) =
        match validate_parent_no_symlink_components(workspace_root, &output_paths.report_path) {
            Ok(pair) => pair,
            Err(err) => {
                if is_confinement_rejection(&err) {
                    metrics.record_confinement_rejected("report.json");
                }
                metrics.record_abort("report.json");
                return Err(ReportError::PathContainment(err));
            }
        };

    // Stage BOTH temporary files and close both handles before persisting either destination to
    // minimize the dual-rename window and ensure cross-platform (Windows) replace safety.
    let mut outcomes_tmp = NamedTempFile::new_in(&outcomes_parent).map_err(map_io_err)?;
    outcomes_tmp
        .as_file_mut()
        .write_all(&outcomes_bytes)
        .map_err(map_io_err)?;
    outcomes_tmp.as_file_mut().sync_all().map_err(map_io_err)?;
    let outcomes_temp_path = outcomes_tmp.into_temp_path();

    let mut report_tmp = NamedTempFile::new_in(&report_parent).map_err(map_io_err)?;
    report_tmp
        .as_file_mut()
        .write_all(report_json.as_bytes())
        .map_err(map_io_err)?;
    report_tmp.as_file_mut().sync_all().map_err(map_io_err)?;
    let report_temp_path = report_tmp.into_temp_path();

    outcomes_temp_path
        .persist(outcomes_parent.join(&outcomes_name))
        .map_err(map_persist_err)?;
    report_temp_path
        .persist(report_parent.join(&report_name))
        .map_err(map_persist_err)?;

    let total_elapsed_ms = prior_elapsed_ms + persist_started.elapsed().as_secs_f64() * 1000.0;
    metrics.record_merge_duration_ms(total_elapsed_ms);

    info!(
        shard_total = merged.shard_total,
        dedup_count = merged.dedup_count,
        conflict_detected = false,
        count = merged.outcomes.len() as u64,
        exit_code = i64::from(merged.report.exit_code.as_i32()),
        duration_ms = total_elapsed_ms as u64,
        "persisted merged shard report and outcomes"
    );

    Ok(MergeOutcome {
        report: merged.report,
        outcomes: merged.outcomes,
        shard_total: merged.shard_total,
        dedup_count: merged.dedup_count,
        report_path: output_paths.report_path.clone(),
        outcomes_path: output_paths.outcomes_path.clone(),
    })
}

/// Convenience wrapper combining [`prepare_merged_shards`] and [`persist_merged_shards`].
pub fn merge_shard_inputs(
    workspace_root: &Path,
    inputs: &[WorkspaceRelPath],
    output_paths: &MergeOutputPaths,
    metrics: &ReportMetrics,
) -> Result<MergeOutcome, ReportError> {
    let started = Instant::now();
    let merged = prepare_merged_shards(workspace_root, inputs, output_paths, metrics)?;
    let prior_elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    persist_merged_shards(
        workspace_root,
        output_paths,
        merged,
        prior_elapsed_ms,
        metrics,
    )
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::io;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use turtles_model::{
        BaselineSummary, CanonicalTestKey, DEFAULT_OUTPUT_DIR, ExcludedTargetsSummary,
        ExecutionMode, ExitCode, Fingerprint, FramedHasher, MAX_EQUIVALENT_REASON_BYTES, MutantId,
        OUTCOME_SCHEMA_VERSION, OutcomeRecord, PathContainmentError, REPORT_SCHEMA_VERSION,
        Rfc3339Utc, RunReport, RunScope, ShardSpec, SkipsByCategory, Verdict, VerdictSummary,
        WorkspaceRelPath, compute_viable_set_digest,
    };

    use super::{
        MergeOutputPaths, ReportMetrics, ShardInputData, is_confinement_rejection,
        join_declined_reasons, merge_shard_inputs, merge_shards_in_memory, persist_merged_shards,
        prepare_merged_shards,
    };
    use crate::{ReportError, write_run_artifacts_atomic};

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    fn test_metrics() -> (SdkMeterProvider, ReportMetrics) {
        let provider = SdkMeterProvider::builder().build();
        let meter = provider.meter("turtles-report-unit");
        let metrics = ReportMetrics::new(&meter);
        (provider, metrics)
    }

    fn fp(seed: u64) -> Fingerprint {
        let mut h = FramedHasher::new("turtles.merge.unit.fp.v1");
        h.update_u64(seed);
        h.finalize_fingerprint()
    }

    fn outcome(id: Option<u32>, seed: u64, verdict: Verdict) -> OutcomeRecord {
        let line = id.unwrap_or(1);
        OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: id.map(|n| MutantId::try_from(n).unwrap()),
            fingerprint: fp(seed),
            cache_key: None,
            file: rel("src/lib.rs"),
            line,
            column: Some(1),
            end_line: Some(line),
            end_column: Some(5),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            verdict,
            duration_ms: 5,
            killing_test: (verdict == Verdict::Caught).then(|| {
                CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::kill").unwrap()
            }),
            reaching_tests: Vec::new(),
            cached: false,
            status_reason: (verdict == Verdict::Equivalent).then(|| "equiv".to_owned()),
            source_snippet: Some("a + b".to_owned()),
            enclosing_item_path: Some(format!("fn_{line}")),
        }
    }

    fn make_shard(
        index: u32,
        total: u32,
        viable_total: u64,
        digest: Fingerprint,
        outcomes: Vec<OutcomeRecord>,
        exit_code: ExitCode,
    ) -> ShardInputData {
        let mut verdicts = VerdictSummary::default();
        for o in &outcomes {
            verdicts.record(o.verdict);
        }
        let baseline = BaselineSummary {
            ready: true,
            passed: !matches!(exit_code, ExitCode::BaselineFailure),
            tests_total: 2,
            failed_tests: Vec::new(),
            excluded_flaky_tests: Vec::new(),
            duration_ms: 10,
        };
        let report = RunReport {
            schema_version: REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::try_from("2026-12-04T00:00:00Z").unwrap(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code,
            baseline,
            scope: RunScope {
                mode: ExecutionMode::SingleBuildSchemata,
                shard: Some(ShardSpec::new(index, total).unwrap()),
                shard_viable_total: Some(viable_total),
                shard_set_digest: Some(digest),
                packages: vec!["demo".to_owned()],
                files: vec![],
                exclude_files: vec![],
                exclude_re: vec![],
                test_filters: vec![],
                exclude_tests: vec![],
                diff_scoped: false,
            },
            verdicts,
            total: verdicts.total(),
            mutation_score: verdicts.mutation_score(),
            skips_by_category: SkipsByCategory::default(),
            excluded_targets: ExcludedTargetsSummary::default(),
            user_exclusions: turtles_model::UserExclusionSummary::default(),
            score_series_break: None,
            declined_reason: None,
            equivalent_ids: Vec::new(),
        };
        ShardInputData { report, outcomes }
    }

    #[test]
    fn output_paths_root_level_telemetry_dir_and_confinement_classifier() {
        let root_paths = MergeOutputPaths::from_report_file(rel("report.json")).unwrap();
        assert_eq!(root_paths.output_dir, None);
        assert_eq!(root_paths.outcomes_path, rel("outcomes.jsonl"));
        assert_eq!(root_paths.telemetry_output_dir(), rel(DEFAULT_OUTPUT_DIR));

        let nested_paths = MergeOutputPaths::from_output_dir(rel("out/merged")).unwrap();
        assert_eq!(nested_paths.telemetry_output_dir(), rel("out/merged"));

        assert!(is_confinement_rejection(
            &PathContainmentError::SymlinkDetected {
                path: "x".to_owned(),
            }
        ));
        assert!(is_confinement_rejection(
            &PathContainmentError::InvalidRelativePath {
                reason: "bad".to_owned(),
            }
        ));
        assert!(is_confinement_rejection(
            &PathContainmentError::NotADirectory {
                path: "x".to_owned(),
            }
        ));
        assert!(is_confinement_rejection(&PathContainmentError::NotAFile {
            path: "x".to_owned(),
        }));
        assert!(!is_confinement_rejection(&PathContainmentError::NotFound {
            path: "x".to_owned(),
        }));
        assert!(!is_confinement_rejection(&PathContainmentError::Io {
            path: "x".to_owned(),
            kind: io::ErrorKind::Other,
        }));
    }

    #[test]
    fn prepare_and_persist_cover_root_inputs_overwrites_aliasing_and_confinement_failures() {
        let ws = tempfile::tempdir().unwrap();
        let (_provider, metrics) = test_metrics();

        let v1 = outcome(Some(1), 1, Verdict::Caught);
        let digest = compute_viable_set_digest([(v1.mutant_id.unwrap(), &v1.fingerprint)]);
        let s1 = make_shard(1, 1, 1, digest, vec![v1], ExitCode::Success);

        // Top-level shard file input (parent == None) with sibling outcomes.jsonl at workspace root.
        fs::write(
            ws.path().join("shard_root.json"),
            s1.report.to_json_pretty().unwrap(),
        )
        .unwrap();
        fs::write(
            ws.path().join("outcomes.jsonl"),
            crate::encode_outcomes_jsonl(&s1.outcomes).unwrap(),
        )
        .unwrap();

        // Pre-existing regular output files exercise the Ok(_) branch of validate_output_target_confined.
        let out_paths = MergeOutputPaths::from_output_dir(rel("existing_out")).unwrap();
        fs::create_dir_all(ws.path().join("existing_out")).unwrap();
        fs::write(ws.path().join("existing_out/report.json"), "old").unwrap();
        fs::write(ws.path().join("existing_out/outcomes.jsonl"), "old").unwrap();
        let outcome_ok =
            merge_shard_inputs(ws.path(), &[rel("shard_root.json")], &out_paths, &metrics).unwrap();
        assert_eq!(outcome_ok.outcomes.len(), 1);

        // Persist directly to workspace root (output_dir == None, parent() == None for both files).
        let root_out = MergeOutputPaths::from_report_file(rel("merged_root.json")).unwrap();
        let merged_mem = merge_shards_in_memory(vec![s1.clone()], &metrics).unwrap();
        persist_merged_shards(ws.path(), &root_out, merged_mem.clone(), 0.0, &metrics).unwrap();
        assert!(ws.path().join("merged_root.json").is_file());

        // Zero-verdict shard with missing sibling outcomes.jsonl succeeds with empty outcomes.
        let empty_digest = compute_viable_set_digest(std::iter::empty());
        let empty_shard = make_shard(1, 1, 0, empty_digest, vec![], ExitCode::Success);
        fs::create_dir_all(ws.path().join("zero_shard")).unwrap();
        fs::write(
            ws.path().join("zero_shard/report.json"),
            empty_shard.report.to_json_pretty().unwrap(),
        )
        .unwrap();
        let zero_out = MergeOutputPaths::from_output_dir(rel("zero_out")).unwrap();
        let zero_merged =
            prepare_merged_shards(ws.path(), &[rel("zero_shard")], &zero_out, &metrics).unwrap();
        assert!(zero_merged.outcomes.is_empty());

        // Output target already exists as a directory (report_path and outcomes_path).
        fs::create_dir_all(ws.path().join("dir_target/report.json")).unwrap();
        let dir_report_out = MergeOutputPaths::from_output_dir(rel("dir_target")).unwrap();
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("zero_shard")], &dir_report_out, &metrics),
            Err(ReportError::PathContainment(
                PathContainmentError::NotAFile { .. }
            ))
        ));
        fs::create_dir_all(ws.path().join("dir_outcomes/outcomes.jsonl")).unwrap();
        let dir_outcomes_out = MergeOutputPaths::from_output_dir(rel("dir_outcomes")).unwrap();
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("zero_shard")], &dir_outcomes_out, &metrics),
            Err(ReportError::PathContainment(
                PathContainmentError::NotAFile { .. }
            ))
        ));

        // Invalid workspace_root: regular file (confinement rejection) & missing dir (NotFound).
        let file_root = ws.path().join("not_a_dir");
        fs::write(&file_root, "x").unwrap();
        let missing_root = ws.path().join("does_not_exist");
        for bad_root in [&file_root, &missing_root] {
            assert!(matches!(
                prepare_merged_shards(bad_root, &[rel("zero_shard")], &zero_out, &metrics),
                Err(ReportError::PathContainment(_))
            ));
            assert!(matches!(
                persist_merged_shards(bad_root, &zero_out, merged_mem.clone(), 0.0, &metrics),
                Err(ReportError::PathContainment(_))
            ));
        }

        // Non-existent shard input, directory missing report.json, and corrupt JSON report.json.
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("missing_input")], &zero_out, &metrics),
            Err(ReportError::PathContainment(
                PathContainmentError::NotFound { .. }
            ))
        ));
        fs::create_dir_all(ws.path().join("empty_dir")).unwrap();
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("empty_dir")], &zero_out, &metrics),
            Err(ReportError::PathContainment(
                PathContainmentError::NotFound { .. }
            ))
        ));
        fs::create_dir_all(ws.path().join("bad_json")).unwrap();
        fs::write(ws.path().join("bad_json/report.json"), "{not valid json").unwrap();
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("bad_json")], &zero_out, &metrics),
            Err(ReportError::Schema(_))
        ));

        // Output aliasing across all remaining branch combinations:
        // outcomes_path == outcomes_rel, report_path == outcomes_rel, outcomes_path == report_rel.
        write_run_artifacts_atomic(ws.path(), &rel("s_alias"), &s1.report, &s1.outcomes).unwrap();
        let alias_sibling = MergeOutputPaths::from_report_file(rel("s_alias/custom.json")).unwrap();
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("s_alias")], &alias_sibling, &metrics),
            Err(ReportError::MergeAborted { .. })
        ));
        let alias_rep_eq_out = MergeOutputPaths {
            report_path: rel("s_alias/outcomes.jsonl"),
            outcomes_path: rel("other/outcomes.jsonl"),
            output_dir: None,
        };
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("s_alias")], &alias_rep_eq_out, &metrics),
            Err(ReportError::MergeAborted { .. })
        ));
        let alias_out_eq_rep = MergeOutputPaths {
            report_path: rel("other/report.json"),
            outcomes_path: rel("s_alias/report.json"),
            output_dir: None,
        };
        assert!(matches!(
            prepare_merged_shards(ws.path(), &[rel("s_alias")], &alias_out_eq_rep, &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        // persist_merged_shards parent creation failure for outcomes_path and report_path separately.
        fs::write(ws.path().join("blocker_file"), "not a dir").unwrap();
        let bad_outcomes_parent = MergeOutputPaths {
            report_path: rel("ok_parent/report.json"),
            outcomes_path: rel("blocker_file/outcomes.jsonl"),
            output_dir: None,
        };
        assert!(matches!(
            persist_merged_shards(
                ws.path(),
                &bad_outcomes_parent,
                merged_mem.clone(),
                0.0,
                &metrics
            ),
            Err(ReportError::PathContainment(
                PathContainmentError::NotADirectory { .. }
            ))
        ));
        let bad_report_parent = MergeOutputPaths {
            report_path: rel("blocker_file/report.json"),
            outcomes_path: rel("ok_parent/outcomes.jsonl"),
            output_dir: None,
        };
        assert!(matches!(
            persist_merged_shards(ws.path(), &bad_report_parent, merged_mem, 0.0, &metrics),
            Err(ReportError::PathContainment(
                PathContainmentError::NotADirectory { .. }
            ))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let outside = tempfile::tempdir().unwrap();
            let outside_rep = outside.path().join("rep.json");
            fs::write(&outside_rep, s1.report.to_json_pretty().unwrap()).unwrap();
            fs::create_dir_all(ws.path().join("sym_rep_dir")).unwrap();
            symlink(&outside_rep, ws.path().join("sym_rep_dir/report.json")).unwrap();
            assert!(matches!(
                prepare_merged_shards(ws.path(), &[rel("sym_rep_dir")], &zero_out, &metrics),
                Err(ReportError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                ))
            ));
        }
    }

    #[test]
    fn in_memory_validation_compatible_dedup_matrix_exit_code_and_declined_reason_truncation() {
        let (_provider, metrics) = test_metrics();

        // Empty shards slice directly into merge_shards_in_memory.
        assert!(matches!(
            merge_shards_in_memory(vec![], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        let v1 = outcome(Some(1), 1, Verdict::Caught);
        let v2 = outcome(Some(2), 2, Verdict::Caught);
        let eq = outcome(None, 50, Verdict::Equivalent);
        let digest = compute_viable_set_digest([
            (v1.mutant_id.unwrap(), &v1.fingerprint),
            (v2.mutant_id.unwrap(), &v2.fingerprint),
        ]);

        let base_s1 = make_shard(
            1,
            2,
            2,
            digest.clone(),
            vec![eq.clone(), v1.clone()],
            ExitCode::Success,
        );
        let base_s2 = make_shard(
            2,
            2,
            2,
            digest.clone(),
            vec![eq.clone(), v2.clone()],
            ExitCode::Success,
        );

        // Invalid outcome record fails outcome.validate().
        let mut bad_outcome_s2 = base_s2.clone();
        bad_outcome_s2.outcomes[0].schema_version = 99;
        assert!(matches!(
            merge_shards_in_memory(vec![base_s1.clone(), bad_outcome_s2], &metrics),
            Err(ReportError::Schema(_))
        ));

        // Second shard missing scope.shard while first shard has it.
        let mut missing_s2_shard = base_s2.clone();
        missing_s2_shard.report.scope.shard = None;
        missing_s2_shard.report.scope.shard_viable_total = None;
        missing_s2_shard.report.scope.shard_set_digest = None;
        assert!(matches!(
            merge_shards_in_memory(vec![base_s1.clone(), missing_s2_shard], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        // Second shard missing shard_viable_total / shard_set_digest while first shard has them.
        let mut missing_s2_meta = base_s2.clone();
        missing_s2_meta.report.scope.shard_viable_total = None;
        missing_s2_meta.report.scope.shard_set_digest = None;
        assert!(matches!(
            merge_shards_in_memory(vec![base_s1.clone(), missing_s2_meta], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        // Exhaustive mismatch matrix for `compatible_workspace_wide` fields on shared fingerprint.
        let mut mut_non_ws = eq.clone();
        mut_non_ws.verdict = Verdict::Caught;
        mut_non_ws.mutant_id = Some(MutantId::try_from(77).unwrap());
        mut_non_ws.killing_test =
            Some(CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::k").unwrap());
        mut_non_ws.status_reason = None;

        let mut mut_id_diff = eq.clone();
        mut_id_diff.mutant_id = Some(MutantId::try_from(88).unwrap());

        let mut mut_file_diff = eq.clone();
        mut_file_diff.file = rel("src/other.rs");

        let mut mut_op_diff = eq.clone();
        mut_op_diff.operator = "-".to_owned();

        let mut mut_rep_diff = eq.clone();
        mut_rep_diff.replacement = "*".to_owned();

        let mut mut_reason_diff = eq;
        mut_reason_diff.status_reason = Some("different reason".to_owned());

        for conflicting in [
            mut_non_ws,
            mut_id_diff,
            mut_file_diff,
            mut_op_diff,
            mut_rep_diff,
            mut_reason_diff,
        ] {
            let s2_bad = make_shard(
                2,
                2,
                2,
                digest.clone(),
                vec![conflicting, v2.clone()],
                ExitCode::Success,
            );
            assert!(matches!(
                merge_shards_in_memory(vec![base_s1.clone(), s2_bad], &metrics),
                Err(ReportError::MergeAborted { .. })
            ));
        }

        // Duplicate declined_reason deduplicates cleanly, and InternalOrUsageError takes precedence.
        let mut s1_err = base_s1.clone();
        s1_err.report.exit_code = ExitCode::InternalOrUsageError;
        s1_err.report.declined_reason = Some("shared cap".to_owned());
        let mut s2_err = base_s2.clone();
        s2_err.report.declined_reason = Some("shared cap".to_owned());
        let merged_err = merge_shards_in_memory(vec![s1_err, s2_err], &metrics).unwrap();
        assert_eq!(merged_err.report.exit_code, ExitCode::InternalOrUsageError);
        assert_eq!(
            merged_err.report.declined_reason.as_deref(),
            Some("shared cap")
        );

        // Long multi-byte UTF-8 declined reasons exceeding MAX_EQUIVALENT_REASON_BYTES truncate on
        // a valid UTF-8 char boundary (`- 3` plus `"; "` places the first byte of `'é'` at
        // `MAX_EQUIVALENT_REASON_BYTES - 1`, forcing the char-boundary walk back).
        let mut long_s1 = base_s1;
        let mut long_s2 = base_s2;
        long_s1.report.declined_reason = Some("a".repeat(MAX_EQUIVALENT_REASON_BYTES - 3));
        long_s2.report.declined_reason = Some("é".repeat(16));
        let truncated = join_declined_reasons(&[long_s1, long_s2]).unwrap();
        assert_eq!(truncated.len(), MAX_EQUIVALENT_REASON_BYTES - 1);
        assert!(truncated.is_char_boundary(truncated.len()));
    }
}
