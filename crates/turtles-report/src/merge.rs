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

        Self {
            merge_duration_ms,
            merge_abort_total,
            json_depth_limit_rejected_total,
            storage_confinement_rejected_total,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardInputData {
    pub report: RunReport,
    pub outcomes: Vec<OutcomeRecord>,
}

/// Validated, deduplicated in-memory merge result ready for dual-staged atomic persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedInMemory {
    pub report: RunReport,
    pub outcomes: Vec<OutcomeRecord>,
    pub shard_total: u32,
    pub dedup_count: u64,
}

/// Result returned after persisting a validated merge to disk.
#[derive(Debug, Clone, PartialEq, Eq)]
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
                    && existing.operator == outcome.operator
                    && existing.replacement == outcome.replacement
                    && existing.killing_test == outcome.killing_test
                    && existing.status_reason == outcome.status_reason;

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
            diff_scoped: first.scope.diff_scoped,
        },
        verdicts,
        skips_by_category: first.skips_by_category,
        excluded_targets: first.excluded_targets,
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
