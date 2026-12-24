use std::io::Write;
use std::path::Path;
use std::time::Instant;

use clap_verbosity_flag::{InfoLevel, Verbosity};
use opentelemetry::KeyValue;
use turtles_model::{
    DEFAULT_OUTPUT_DIR, ExitCode, ScoreThreshold, TurtlesError, WorkspaceRelPath,
    validate_confined_dir_root,
};
use turtles_report::{
    MergeOutputPaths, ReportError, ReportMetrics, build_cargo_mutants_diff, build_v2_report,
    persist_merged_shards, prepare_merged_shards, write_cargo_mutants_diff_atomic,
    write_v2_export_atomic,
};

use super::args::MergeArgs;
use super::{render_stdout_if_requested, validate_export_target_confinement};
use crate::telemetry::{DeploymentEnvironment, TelemetryConfig};
use crate::{ActiveTelemetryGuard, TelemetryInitMode};

pub(crate) fn execute_merge(
    args: MergeArgs,
    workspace_root: &Path,
    stdout: &mut dyn Write,
    verbosity: Verbosity<InfoLevel>,
    deployment_env: DeploymentEnvironment,
    telemetry_mode: TelemetryInitMode,
    enable_stderr_telemetry: bool,
) -> anyhow::Result<ExitCode> {
    let started = Instant::now();

    let output_paths = match (args.output_dir, args.output) {
        (Some(dir), None) => MergeOutputPaths::from_output_dir(dir)?,
        (None, Some(report_file)) => MergeOutputPaths::from_report_file(report_file)?,
        (None, None) => MergeOutputPaths::from_output_dir(
            WorkspaceRelPath::try_from(DEFAULT_OUTPUT_DIR).map_err(TurtlesError::from)?,
        )?,
        (Some(_), Some(_)) => {
            return Err(ReportError::MergeAborted {
                detail: "--output and --output-dir cannot be combined".to_owned(),
            }
            .into());
        }
    };

    if let Some(ref export_v2) = args.export_v2 {
        validate_export_target_confinement(workspace_root, export_v2)
            .map_err(TurtlesError::from)?;
    }
    if let Some(ref export_diff) = args.export_cargo_mutants_diff {
        validate_export_target_confinement(workspace_root, export_diff)
            .map_err(TurtlesError::from)?;
    }
    if let Some(ref source_root) = args.workspace_root {
        validate_confined_dir_root(source_root).map_err(TurtlesError::from)?;
    }

    // Execute all loading, schema/depth validation, deduplication, conflict detection, and
    // output-path confinement checks completely in memory BEFORE initializing Stage-1 telemetry
    // or creating any output directory/file so any abort leaves strictly zero filesystem side effects.
    let pre_metrics = ReportMetrics::new(&opentelemetry::global::meter("turtles-report"));
    let merged = prepare_merged_shards(workspace_root, &args.input, &output_paths, &pre_metrics)?;
    let prebuilt_v2 = match &args.export_v2 {
        Some(_) => Some(build_v2_report(
            &merged.report,
            &merged.outcomes,
            args.workspace_root.as_deref(),
            Some(&pre_metrics),
        )?),
        None => None,
    };
    let prebuilt_diff = match &args.export_cargo_mutants_diff {
        Some(_) => Some(build_cargo_mutants_diff(&merged.report, &merged.outcomes)?),
        None => None,
    };
    let prior_elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    let telemetry_output_dir = output_paths.telemetry_output_dir();
    let telemetry_cfg = TelemetryConfig {
        workspace_root: workspace_root.to_path_buf(),
        output_dir: telemetry_output_dir.clone(),
        deployment_env,
        verbosity,
        enable_stderr: enable_stderr_telemetry,
    };
    let guard = ActiveTelemetryGuard::init(&telemetry_cfg, telemetry_mode)?;

    let result = {
        let merged_gate = merged.report.verification_gate.as_ref();
        let root_span = tracing::info_span!(
            "cli.merge",
            "otel.kind" = "server",
            command = "merge",
            output_dir = %telemetry_output_dir,
            shard_total = merged.shard_total,
            dedup_count = merged.dedup_count,
            conflict_detected = false,
            "scope.test_lib" = merged.report.scope.test_lib,
            "scope.min_score" = merged.report.scope.min_score.map(ScoreThreshold::get),
            "scope.timeout_as_caught" = merged.report.scope.timeout_as_caught,
            "gate.min_score" = merged_gate.map(|g| g.min_score.get()),
            "gate.actual_score" = merged_gate.and_then(|g| g.actual_score),
            "gate.status" = merged_gate.map(|g| g.status.as_str()),
            exit_code = i64::from(merged.report.exit_code.as_i32()),
        );
        let _entered = root_span.enter();
        guard
            .instruments()
            .cli_invocations_total
            .add(1, &[KeyValue::new("command", "merge")]);
        tracing::info!(
            command = "merge",
            stage = "stage1_initialized",
            output_dir = %telemetry_output_dir,
            "stage1 telemetry initialized"
        );

        let report_metrics = ReportMetrics::new(&guard.meter("turtles-report"));
        match persist_merged_shards(
            workspace_root,
            &output_paths,
            merged,
            prior_elapsed_ms,
            &report_metrics,
        ) {
            Ok(outcome) => {
                if let (Some(rel_v2), Some(v2_report)) = (&args.export_v2, &prebuilt_v2) {
                    write_v2_export_atomic(workspace_root, rel_v2, v2_report)?;
                }
                if let (Some(rel_diff), Some(diff_report)) =
                    (&args.export_cargo_mutants_diff, &prebuilt_diff)
                {
                    write_cargo_mutants_diff_atomic(workspace_root, rel_diff, diff_report)?;
                }
                render_stdout_if_requested(
                    args.format,
                    &outcome.report,
                    &outcome.outcomes,
                    None,
                    stdout,
                )?;
                let outcome_gate = outcome.report.verification_gate.as_ref();
                tracing::info!(
                    command = "merge",
                    stage = "merge_completed",
                    shard_total = outcome.shard_total,
                    dedup_count = outcome.dedup_count,
                    conflict_detected = false,
                    "scope.test_lib" = outcome.report.scope.test_lib,
                    "scope.min_score" = outcome.report.scope.min_score.map(ScoreThreshold::get),
                    "scope.timeout_as_caught" = outcome.report.scope.timeout_as_caught,
                    "gate.min_score" = outcome_gate.map(|g| g.min_score.get()),
                    "gate.actual_score" = outcome_gate.and_then(|g| g.actual_score),
                    "gate.status" = outcome_gate.map(|g| g.status.as_str()),
                    count = outcome.outcomes.len() as u64,
                    exit_code = i64::from(outcome.report.exit_code.as_i32()),
                    "merged shard reports and outcomes"
                );
                Ok(outcome.report.exit_code)
            }
            Err(err) => Err(err.into()),
        }
    };

    guard.shutdown();
    result
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;

    use clap_verbosity_flag::{InfoLevel, Verbosity};
    use serde_json::Value as JsonValue;
    use turtles_model::{
        BaselineSummary, CanonicalTestKey, DEFAULT_SCORE_FORMULA, ExcludedTargetsSummary,
        ExecutionMode, ExitCode, Fingerprint, FramedHasher, MutantId, OUTCOME_SCHEMA_VERSION,
        OutcomeRecord, REPORT_SCHEMA_VERSION, Rfc3339Utc, RunReport, RunScope, ScoreThreshold,
        ShardSpec, SkipsByCategory, Verdict, VerdictSummary, WorkspaceRelPath,
        compute_viable_set_digest, evaluate_run_exit_code,
    };
    use turtles_report::write_run_artifacts_atomic;

    use super::execute_merge;
    use crate::TelemetryInitMode;
    use crate::commands::MergeArgs;
    use crate::telemetry::DeploymentEnvironment;

    fn fp(seed: u64) -> Fingerprint {
        let mut hasher = FramedHasher::new("turtles.cli.merge.gate.test.v1");
        hasher.update_u64(seed);
        hasher.finalize_fingerprint()
    }

    fn outcome(id: u32, seed: u64, verdict: Verdict) -> OutcomeRecord {
        OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(MutantId::try_from(id).unwrap()),
            fingerprint: fp(seed),
            cache_key: None,
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: id,
            column: Some(1),
            end_line: Some(id),
            end_column: Some(5),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            verdict,
            duration_ms: 5,
            killing_test: (verdict == Verdict::Caught)
                .then(|| CanonicalTestKey::from_parts("demo", "lib", "demo", "tests::k").unwrap()),
            reaching_tests: Vec::new(),
            cached: false,
            status_reason: None,
            source_snippet: Some("a + b".to_owned()),
            enclosing_item_path: Some(format!("demo::fn_{id}")),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
        }
    }

    fn shard_report(
        shard: ShardSpec,
        viable_total: u64,
        digest: Fingerprint,
        outcomes: &[OutcomeRecord],
        min_score: Option<ScoreThreshold>,
    ) -> RunReport {
        let mut verdicts = VerdictSummary::default();
        for o in outcomes {
            verdicts.record(o.verdict);
        }
        let (exit_code, verification_gate) =
            evaluate_run_exit_code(false, false, &verdicts, min_score);
        RunReport {
            schema_version: REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::try_from("2026-12-14T00:00:00Z").unwrap(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code,
            baseline: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 2,
                failed_tests: Vec::new(),
                excluded_flaky_tests: Vec::new(),
                duration_ms: 10,
            },
            scope: RunScope {
                mode: ExecutionMode::SingleBuildSchemata,
                shard: Some(shard),
                shard_viable_total: Some(viable_total),
                shard_set_digest: Some(digest),
                packages: vec!["demo".to_owned()],
                test_packages: Vec::new(),
                test_workspace: false,
                features: Vec::new(),
                all_features: false,
                no_default_features: false,
                files: Vec::new(),
                exclude_files: Vec::new(),
                include_re: Vec::new(),
                exclude_re: Vec::new(),
                test_filters: Vec::new(),
                exclude_tests: Vec::new(),
                operators: Vec::new(),
                exclude_operators: Vec::new(),
                diff_scoped: false,
                test_targets: Vec::new(),
                test_lib: false,
                manifest_path: None,
                weak_mutation_enabled: true,
                min_score,
                timeout_as_caught: false,
                extra_sibling_assets: Vec::new(),
            },
            verdicts,
            total: verdicts.total(),
            score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
            mutation_score: verdicts.mutation_score(),
            killed_including_timeout: verdicts.killed_including_timeout_score(),
            caught_over_tested: verdicts.caught_over_tested_score(),
            skips_by_category: SkipsByCategory::default(),
            excluded_targets: ExcludedTargetsSummary::default(),
            user_exclusions: turtles_model::UserExclusionSummary::default(),
            score_series_break: None,
            declined_reason: None,
            equivalent_ids: Vec::new(),
            operator_set_digest: None,
            skip_rule_version: None,
            const_fallback: turtles_model::ConstFallbackSummary::default(),
            weak_mutation: turtles_model::WeakMutationSummary::default(),
            verification_gate,
        }
    }

    #[test]
    fn v5_gate_merge_emits_telemetry_and_rejects_mismatch() {
        let ws = tempfile::tempdir().unwrap();
        let threshold_75 = ScoreThreshold::try_from(75.0).unwrap();
        let threshold_90 = ScoreThreshold::try_from(90.0).unwrap();

        let o1 = outcome(1, 1, Verdict::Caught);
        let o2 = outcome(2, 2, Verdict::Caught);
        let o3 = outcome(3, 3, Verdict::Caught);
        let o4 = outcome(4, 4, Verdict::Missed);
        let digest = compute_viable_set_digest([
            (o1.mutant_id.unwrap(), &o1.fingerprint),
            (o2.mutant_id.unwrap(), &o2.fingerprint),
            (o3.mutant_id.unwrap(), &o3.fingerprint),
            (o4.mutant_id.unwrap(), &o4.fingerprint),
        ]);

        // Shard 1: 100% (2/2 caught -> exit 0); Shard 2: 50% (1/2 caught -> exit 2).
        // Aggregate: 75% (3/4 caught) >= 75.0% -> recomputes exit 0 (Passed)!
        let s1_outcomes = vec![o1, o2];
        let s2_outcomes = vec![o3, o4];
        let r1 = shard_report(
            ShardSpec::new(1, 2).unwrap(),
            4,
            digest.clone(),
            &s1_outcomes,
            Some(threshold_75),
        );
        let r2 = shard_report(
            ShardSpec::new(2, 2).unwrap(),
            4,
            digest.clone(),
            &s2_outcomes,
            Some(threshold_75),
        );
        assert_eq!(r1.exit_code, ExitCode::Success);
        assert_eq!(r2.exit_code, ExitCode::MissedMutant);

        let s1_dir = WorkspaceRelPath::try_from("shards/s1").unwrap();
        let s2_dir = WorkspaceRelPath::try_from("shards/s2").unwrap();
        write_run_artifacts_atomic(ws.path(), &s1_dir, &r1, &s1_outcomes).unwrap();
        write_run_artifacts_atomic(ws.path(), &s2_dir, &r2, &s2_outcomes).unwrap();

        let mut stdout = Vec::new();
        let exit = execute_merge(
            MergeArgs {
                input: vec![s1_dir.clone(), s2_dir],
                output: None,
                output_dir: Some(WorkspaceRelPath::try_from("merged_ok").unwrap()),
                format: None,
                export_v2: None,
                export_cargo_mutants_diff: None,
                workspace_root: None,
            },
            ws.path(),
            &mut stdout,
            Verbosity::<InfoLevel>::new(1, 0),
            DeploymentEnvironment::Local,
            TelemetryInitMode::Scoped,
            false,
        )
        .unwrap();
        assert_eq!(exit, ExitCode::Success);
        assert!(stdout.is_empty());

        let diag_raw = fs::read_to_string(ws.path().join("merged_ok/diagnostics.jsonl")).unwrap();
        let records: Vec<JsonValue> = serde_json::Deserializer::from_str(&diag_raw)
            .into_iter::<JsonValue>()
            .map(|r| r.unwrap())
            .collect();
        let log_rec = records
            .iter()
            .find(|r| r["fields"]["stage"] == "merge_completed")
            .expect("merge_completed log");
        assert_eq!(log_rec["fields"]["scope.min_score"], 75.0);
        assert_eq!(log_rec["fields"]["gate.min_score"], 75.0);
        assert_eq!(log_rec["fields"]["gate.actual_score"], 75.0);
        assert_eq!(log_rec["fields"]["gate.status"], "passed");

        let merge_span = records
            .iter()
            .flat_map(|r| {
                r.get("resourceSpans")
                    .and_then(JsonValue::as_array)
                    .into_iter()
                    .flatten()
            })
            .flat_map(|rs| {
                rs.get("scopeSpans")
                    .and_then(JsonValue::as_array)
                    .into_iter()
                    .flatten()
            })
            .flat_map(|ss| {
                ss.get("spans")
                    .and_then(JsonValue::as_array)
                    .into_iter()
                    .flatten()
            })
            .find(|sp| sp.get("name").and_then(JsonValue::as_str) == Some("cli.merge"))
            .expect("cli.merge OTLP span");
        let attrs = merge_span["attributes"].as_array().unwrap();
        let attr_val = |key: &str| {
            attrs
                .iter()
                .find(|a| a.get("key").and_then(JsonValue::as_str) == Some(key))
                .and_then(|a| a.get("value"))
        };
        assert_eq!(
            attr_val("scope.min_score").and_then(|v| v["doubleValue"].as_f64()),
            Some(75.0)
        );
        assert_eq!(
            attr_val("gate.min_score").and_then(|v| v["doubleValue"].as_f64()),
            Some(75.0)
        );
        assert_eq!(
            attr_val("gate.actual_score").and_then(|v| v["doubleValue"].as_f64()),
            Some(75.0)
        );
        assert_eq!(
            attr_val("gate.status").and_then(|v| v["stringValue"].as_str()),
            Some("passed")
        );

        // Mismatched min_score shard fails closed in memory with zero output directory or diagnostics.jsonl created.
        let r2_mismatch = shard_report(
            ShardSpec::new(2, 2).unwrap(),
            4,
            digest,
            &s2_outcomes,
            Some(threshold_90),
        );
        let s2_mismatch_dir = WorkspaceRelPath::try_from("shards/s2_mismatch").unwrap();
        write_run_artifacts_atomic(ws.path(), &s2_mismatch_dir, &r2_mismatch, &s2_outcomes)
            .unwrap();
        let mut stdout_err = Vec::new();
        let err = execute_merge(
            MergeArgs {
                input: vec![s1_dir, s2_mismatch_dir],
                output: None,
                output_dir: Some(WorkspaceRelPath::try_from("merged_mismatch").unwrap()),
                format: None,
                export_v2: None,
                export_cargo_mutants_diff: None,
                workspace_root: None,
            },
            ws.path(),
            &mut stdout_err,
            Verbosity::<InfoLevel>::new(1, 0),
            DeploymentEnvironment::Local,
            TelemetryInitMode::Scoped,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("min_score"));
        assert!(stdout_err.is_empty());
        assert!(!ws.path().join("merged_mismatch").exists());
        assert!(!ws.path().join("merged_mismatch/diagnostics.jsonl").exists());
    }
}
