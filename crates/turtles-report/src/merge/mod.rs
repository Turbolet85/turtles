//! Fail-closed, lossless offline shard merging with two-stage in-memory validation and
//! dual-staged confined atomic persistence.

mod persist;
mod test_table;
mod validate;

use std::fs;
use std::path::Path;
use std::time::Instant;

use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Histogram, Meter};
use turtles_model::{
    DEFAULT_OUTPUT_DIR, IndexedOutcomeRecord, OutcomeRecord, PathContainmentError, RunReport,
    TestNameTable, WorkspaceRelPath, open_confined_readonly, validate_confined_dir_root,
    validate_no_symlink_components,
};

use self::persist::{is_confinement_rejection, join_rel, validate_output_target_confined};
use self::validate::{
    deduplicate_and_verify_outcomes, recompute_merged_report, validate_and_order_shards,
};
use crate::{ReportError, map_io_err, read_indexed_outcomes_jsonl, read_report_json};

pub use self::persist::persist_merged_shards;
pub use self::test_table::{
    IndexedShardInputData, merge_indexed_shards_in_memory, merge_test_tables_and_renumber,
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
    pub merged_test_table: TestNameTable,
    pub indexed_outcomes: Vec<IndexedOutcomeRecord>,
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

        let (test_table, outcomes) = match open_confined_readonly(workspace_root, &outcomes_rel) {
            Ok(file) => match read_indexed_outcomes_jsonl(file) {
                Ok(parsed) => (parsed.test_table, parsed.outcomes),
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
                (TestNameTable::new(), Vec::new())
            }
            Err(err) => {
                if is_confinement_rejection(&err) {
                    metrics.record_confinement_rejected("outcomes.jsonl");
                }
                metrics.record_abort("outcomes.jsonl");
                return Err(ReportError::PathContainment(err));
            }
        };

        loaded.push(IndexedShardInputData {
            report,
            test_table,
            outcomes,
        });
    }

    merge_indexed_shards_in_memory(loaded, metrics)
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
    let merged_test_table = TestNameTable::from_outcomes_sorted(&outcomes)?;
    let mut indexed_outcomes = Vec::with_capacity(outcomes.len());
    for rec in &outcomes {
        indexed_outcomes.push(IndexedOutcomeRecord::from_outcome(
            rec,
            merged_test_table.index_map(),
        )?);
    }

    Ok(MergedInMemory {
        report: merged_report,
        outcomes,
        merged_test_table,
        indexed_outcomes,
        shard_total: expected_total,
        dedup_count,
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
pub(super) mod tests {
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use turtles_model::{
        BaselineSummary, CanonicalTestKey, ConstFallbackSummary, DEFAULT_SCORE_FORMULA,
        ExcludedTargetsSummary, ExecutionMode, ExitCode, Fingerprint, FramedHasher, GateStatus,
        MutantId, OUTCOME_SCHEMA_VERSION, OutcomeRecord, REPORT_SCHEMA_VERSION, Rfc3339Utc,
        RunReport, RunScope, ScoreThreshold, ShardSpec, SkipsByCategory, UserExclusionSummary,
        Verdict, VerdictSummary, WeakMutationSummary, WorkspaceRelPath, compute_viable_set_digest,
        evaluate_run_exit_code,
    };

    use super::{ReportMetrics, ShardInputData, merge_shards_in_memory};
    use crate::ReportError;

    pub(super) fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    pub(super) fn test_metrics() -> (SdkMeterProvider, ReportMetrics) {
        let provider = SdkMeterProvider::builder().build();
        let meter = provider.meter("turtles-report-unit");
        let metrics = ReportMetrics::new(&meter);
        (provider, metrics)
    }

    pub(super) fn fp(seed: u64) -> Fingerprint {
        let mut h = FramedHasher::new("turtles.merge.unit.fp.v1");
        h.update_u64(seed);
        h.finalize_fingerprint()
    }

    pub(super) fn outcome(id: Option<u32>, seed: u64, verdict: Verdict) -> OutcomeRecord {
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
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
        }
    }

    pub(super) fn make_shard(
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
                test_packages: vec![],
                test_workspace: false,
                features: vec![],
                all_features: false,
                no_default_features: false,
                files: vec![],
                exclude_files: vec![],
                include_re: vec![],
                exclude_re: vec![],
                test_filters: vec![],
                exclude_tests: vec![],
                operators: vec![],
                exclude_operators: vec![],
                diff_scoped: false,
                test_targets: vec![],
                test_lib: false,
                weak_mutation_enabled: true,
                min_score: None,
                timeout_as_caught: false,
                manifest_path: None,
                extra_sibling_assets: vec![],
            },
            verdicts,
            total: verdicts.total(),
            score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
            mutation_score: verdicts.mutation_score(),
            killed_including_timeout: verdicts.killed_including_timeout_score(),
            caught_over_tested: verdicts.caught_over_tested_score(),
            skips_by_category: SkipsByCategory::default(),
            excluded_targets: ExcludedTargetsSummary::default(),
            user_exclusions: UserExclusionSummary::default(),
            score_series_break: None,
            declined_reason: None,
            equivalent_ids: Vec::new(),
            operator_set_digest: None,
            skip_rule_version: None,
            const_fallback: ConstFallbackSummary::default(),
            weak_mutation: WeakMutationSummary::default(),
            verification_gate: None,
        };
        ShardInputData { report, outcomes }
    }

    #[test]
    fn v5_merge_rejects_cross_shard_conflicts_and_recomputes_fallback_weak_and_gate() {
        let (_provider, metrics) = test_metrics();
        let threshold = ScoreThreshold::try_from(50.0).unwrap();

        let mut v1 = outcome(Some(1), 1, Verdict::Caught);
        v1.execution_mode = ExecutionMode::ConstFnFallback;
        let mut v2 = outcome(Some(2), 2, Verdict::Missed);
        v2.not_infected = true;
        let mut v3 = outcome(Some(3), 3, Verdict::Timeout);
        v3.execution_mode = ExecutionMode::ConstFnFallback;
        let mut unviable = outcome(Some(4), 4, Verdict::Unviable);
        unviable.execution_mode = ExecutionMode::ConstFnFallback;

        let digest = compute_viable_set_digest([
            (v1.mutant_id.unwrap(), &v1.fingerprint),
            (v2.mutant_id.unwrap(), &v2.fingerprint),
            (v3.mutant_id.unwrap(), &v3.fingerprint),
        ]);

        let build_base = |index: u32, outcomes: Vec<OutcomeRecord>| {
            let mut shard = make_shard(index, 2, 3, digest.clone(), outcomes, ExitCode::Success);
            shard.report.scope.test_targets = vec!["int_a".to_owned()];
            shard.report.scope.min_score = Some(threshold);
            shard.report.scope.manifest_path = Some(rel("Cargo.toml"));
            shard.report.scope.extra_sibling_assets = vec!["../shared".to_owned()];
            shard.report.const_fallback = ConstFallbackSummary {
                const_fns_stripped: 4,
                const_fns_restored_e0015: 1,
                fallback_mutants_executed: 2,
                fallback_e0080_caught: if index == 1 { 1 } else { 2 },
                fallback_unviable: 1,
                fallback_timeouts: if index == 2 { 1 } else { 0 },
            };
            shard.report.weak_mutation = WeakMutationSummary {
                enabled: true,
                probed_sites: 5,
                infected_sites: if index == 1 { 1 } else { 2 },
                uninfected_short_circuited: if index == 1 { 1 } else { 0 },
                ipc_fallback_full_exec: if index == 2 { 1 } else { 0 },
            };
            let (exit_code, gate) =
                evaluate_run_exit_code(false, false, &shard.report.verdicts, Some(threshold));
            shard.report.exit_code = exit_code;
            shard.report.verification_gate = gate;
            shard
        };

        let s1 = build_base(1, vec![unviable.clone(), v1.clone(), v2.clone()]);
        let s2 = build_base(2, vec![unviable.clone(), v3.clone()]);

        let merged = merge_shards_in_memory(vec![s2.clone(), s1.clone()], &metrics).unwrap();
        assert_eq!(merged.dedup_count, 1);
        assert_eq!(merged.report.const_fallback.const_fns_stripped, 4);
        assert_eq!(merged.report.const_fallback.const_fns_restored_e0015, 1);
        assert_eq!(merged.report.const_fallback.fallback_mutants_executed, 3);
        assert_eq!(merged.report.const_fallback.fallback_e0080_caught, 3);
        assert_eq!(merged.report.const_fallback.fallback_unviable, 1);
        assert_eq!(merged.report.const_fallback.fallback_timeouts, 1);
        assert!(merged.report.weak_mutation.enabled);
        assert_eq!(merged.report.weak_mutation.probed_sites, 5);
        assert_eq!(merged.report.weak_mutation.infected_sites, 3);
        assert_eq!(merged.report.weak_mutation.uninfected_short_circuited, 1);
        assert_eq!(merged.report.weak_mutation.ipc_fallback_full_exec, 1);
        // 1 caught out of 3 scorable (33.33%) < 50.0% -> Failed, exit 2.
        assert_eq!(merged.report.exit_code, ExitCode::MissedMutant);
        let gate = merged.report.verification_gate.expect("verification gate");
        assert_eq!(gate.status, GateStatus::Failed);
        assert_eq!(gate.min_score, threshold);

        // Cross-shard conflicts fail closed with MergeAborted.
        let mut bad_min_score = s2.clone();
        bad_min_score.report.scope.min_score = Some(ScoreThreshold::try_from(80.0).unwrap());
        let (ec, g) = evaluate_run_exit_code(
            false,
            false,
            &bad_min_score.report.verdicts,
            bad_min_score.report.scope.min_score,
        );
        bad_min_score.report.exit_code = ec;
        bad_min_score.report.verification_gate = g;
        assert!(matches!(
            merge_shards_in_memory(vec![s1.clone(), bad_min_score], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        let mut bad_targets = s2.clone();
        bad_targets.report.scope.test_targets = vec!["int_b".to_owned()];
        assert!(matches!(
            merge_shards_in_memory(vec![s1.clone(), bad_targets], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        let mut bad_wm_enabled = s2.clone();
        bad_wm_enabled.report.scope.weak_mutation_enabled = false;
        bad_wm_enabled.report.weak_mutation = WeakMutationSummary {
            enabled: false,
            probed_sites: 0,
            infected_sites: 0,
            uninfected_short_circuited: 0,
            ipc_fallback_full_exec: 0,
        };
        assert!(matches!(
            merge_shards_in_memory(vec![s1.clone(), bad_wm_enabled], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        let mut bad_manifest = s2.clone();
        bad_manifest.report.scope.manifest_path = Some(rel("sub/Cargo.toml"));
        assert!(matches!(
            merge_shards_in_memory(vec![s1.clone(), bad_manifest], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        let mut bad_assets = s2.clone();
        bad_assets.report.scope.extra_sibling_assets = vec!["../other".to_owned()];
        assert!(matches!(
            merge_shards_in_memory(vec![s1.clone(), bad_assets], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        let mut bad_cf = s2.clone();
        bad_cf.report.const_fallback.const_fns_stripped = 9;
        assert!(matches!(
            merge_shards_in_memory(vec![s1.clone(), bad_cf], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        let mut bad_probed = s2.clone();
        bad_probed.report.weak_mutation.probed_sites = 9;
        assert!(matches!(
            merge_shards_in_memory(vec![s1.clone(), bad_probed], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));

        let mut bad_dup_mode = s2;
        bad_dup_mode.outcomes[0].execution_mode = ExecutionMode::SingleBuildSchemata;
        assert!(matches!(
            merge_shards_in_memory(vec![s1, bad_dup_mode], &metrics),
            Err(ReportError::MergeAborted { .. })
        ));
    }
}
