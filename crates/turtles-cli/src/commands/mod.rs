pub(crate) mod args;
mod equivalent;
mod merge;
mod run;

use std::fs;
use std::io::{self, ErrorKind as IoErrorKind, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use turtles_exec::{CacheMetrics, ExecError, ProgressSink, ProgressSnapshot};
use turtles_model::{
    ExitCode, FramedHasher, OutcomeRecord, PathContainmentError, ProjectConfig, ResolvedRunConfig,
    RunReport, ScoreThreshold, ShardSpec, TurtlesError, Verdict, WorkspaceRelPath,
    validate_confined_dir_root, validate_no_symlink_components,
};
use turtles_report::{
    ReportError, ReportMetrics, RunSummaryMetrics, build_cargo_mutants_diff, build_v2_report,
    render_human_report_with_summary, render_json_report, write_cargo_mutants_diff_atomic,
    write_v2_export_atomic,
};

use crate::{ActiveTelemetryGuard, pipeline};

pub use args::{
    Cli, CliOutputFormat, Command, EquivalentArgs, EquivalentCommand, FeatureListArg, InDiffArg,
    MergeArgs, OperatorFamilyListArg, RunArgs, strip_cargo_subcommand_arg,
};
pub(crate) use equivalent::execute_equivalent;
pub(crate) use merge::execute_merge;
pub(crate) use run::execute_run;

pub(super) const DEFAULT_CONFIG_REL_PATH: &str = ".turtles.toml";

pub(super) struct StderrProgressSink;

impl ProgressSink for StderrProgressSink {
    fn on_progress(&self, snapshot: &ProgressSnapshot) {
        let elapsed_secs = snapshot.elapsed_ms / 1000;
        let line = if snapshot.equivalent > 0 {
            format!(
                "turtles: progress {}/{} viable (total={} unviable={} equivalent={} caught={} missed={} no_coverage={} timeout={} cached={} elapsed={}s)",
                snapshot.completed,
                snapshot.viable_total,
                snapshot.total,
                snapshot.unviable,
                snapshot.equivalent,
                snapshot.caught,
                snapshot.missed,
                snapshot.no_coverage,
                snapshot.timeout,
                snapshot.cached,
                elapsed_secs,
            )
        } else {
            format!(
                "turtles: progress {}/{} viable (total={} unviable={} caught={} missed={} no_coverage={} timeout={} cached={} elapsed={}s)",
                snapshot.completed,
                snapshot.viable_total,
                snapshot.total,
                snapshot.unviable,
                snapshot.caught,
                snapshot.missed,
                snapshot.no_coverage,
                snapshot.timeout,
                snapshot.cached,
                elapsed_secs,
            )
        };
        let _ = writeln!(io::stderr(), "{line}");
    }
}

pub(super) fn generate_run_id() -> String {
    static RUN_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos();
    let mut hasher = FramedHasher::new("turtles:run-id:v1");
    hasher
        .update_u32(std::process::id())
        .update_u64(seq)
        .update_u64((nanos >> 64) as u64)
        .update_u64(nanos as u64);
    let hex = hasher.finalize_hex();
    hex[..16].to_owned()
}

pub(super) fn validate_cache_dir_confinement(
    workspace_root: &Path,
    cache_dir: &WorkspaceRelPath,
    metrics: &CacheMetrics,
) -> Result<(), ExecError> {
    match validate_no_symlink_components(workspace_root, cache_dir) {
        Ok(resolved) => match fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.file_type().is_dir() => Ok(()),
            Ok(_) => {
                metrics.record_confinement_rejected("cache_dir");
                Err(ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::NotADirectory {
                        path: cache_dir.as_str().to_owned(),
                    },
                )))
            }
            Err(err) => Err(ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::Io {
                    path: cache_dir.as_str().to_owned(),
                    kind: err.kind(),
                },
            ))),
        },
        Err(PathContainmentError::NotFound { .. }) => Ok(()),
        Err(err) => {
            metrics.record_confinement_rejected("cache_dir");
            Err(ExecError::Model(TurtlesError::PathContainment(err)))
        }
    }
}

pub(super) fn validate_export_target_confinement(
    workspace_root: &Path,
    rel_path: &WorkspaceRelPath,
) -> Result<(), PathContainmentError> {
    validate_confined_dir_root(workspace_root)?;
    let segments: Vec<&str> = rel_path.as_str().split('/').collect();
    let mut current = workspace_root.to_path_buf();
    let last_idx = segments.len().saturating_sub(1);

    for (idx, seg) in segments.iter().enumerate() {
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(PathContainmentError::SymlinkDetected {
                        path: rel_path.as_str().to_owned(),
                    });
                }
                if idx < last_idx {
                    if !meta.file_type().is_dir() {
                        return Err(PathContainmentError::NotADirectory {
                            path: rel_path.as_str().to_owned(),
                        });
                    }
                } else if meta.file_type().is_dir() {
                    return Err(PathContainmentError::NotAFile {
                        path: rel_path.as_str().to_owned(),
                    });
                }
            }
            Err(err) if err.kind() == IoErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(PathContainmentError::Io {
                    path: rel_path.as_str().to_owned(),
                    kind: err.kind(),
                });
            }
        }
    }
    Ok(())
}

pub(super) fn render_stdout_if_requested(
    format: Option<CliOutputFormat>,
    report: &RunReport,
    outcomes: &[OutcomeRecord],
    summary: Option<&RunSummaryMetrics>,
    stdout: &mut dyn Write,
) -> anyhow::Result<()> {
    match format {
        Some(CliOutputFormat::Human) => {
            let rendered = render_human_report_with_summary(report, outcomes, summary);
            stdout
                .write_all(rendered.as_bytes())
                .map_err(|err| ReportError::Io {
                    detail: err.kind().to_string(),
                })?;
        }
        Some(CliOutputFormat::Json) => {
            let rendered = render_json_report(report)?;
            stdout
                .write_all(rendered.as_bytes())
                .map_err(|err| ReportError::Io {
                    detail: err.kind().to_string(),
                })?;
        }
        None => {}
    }
    Ok(())
}

pub(super) fn is_warm_cache_hit_run(artifacts: &pipeline::ShardedRunArtifacts) -> bool {
    artifacts.cache_hits > 0
        && artifacts.cache_misses == 0
        && !artifacts.outcomes.iter().any(|o| {
            !o.cached
                && matches!(
                    o.verdict,
                    Verdict::Caught | Verdict::Missed | Verdict::NoCoverage
                )
        })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_run_artifacts_and_emit(
    artifacts: &pipeline::ShardedRunArtifacts,
    workspace_root: &Path,
    resolved: &ResolvedRunConfig,
    run_id: &str,
    output_format: Option<CliOutputFormat>,
    export_v2_path: Option<&WorkspaceRelPath>,
    export_diff_path: Option<&WorkspaceRelPath>,
    report_metrics: &ReportMetrics,
    guard: &ActiveTelemetryGuard,
    run_started: Instant,
    warm_fast_path: bool,
    warm_partial_reuse: bool,
    stdout: &mut dyn Write,
) -> anyhow::Result<ExitCode> {
    if let Some(rel_v2) = export_v2_path {
        let v2 = build_v2_report(
            &artifacts.report,
            &artifacts.outcomes,
            Some(workspace_root),
            Some(report_metrics),
        )?;
        write_v2_export_atomic(workspace_root, rel_v2, &v2)?;
    }
    if let Some(rel_diff) = export_diff_path {
        let diff = build_cargo_mutants_diff(&artifacts.report, &artifacts.outcomes)?;
        write_cargo_mutants_diff_atomic(workspace_root, rel_diff, &diff)?;
    }
    let summary = RunSummaryMetrics {
        prune_rounds: artifacts.prune_rounds,
        build_duration_ms: artifacts.build_duration_ms,
        cache_hits: artifacts.cache_hits,
        cache_misses: artifacts.cache_misses,
    };
    render_stdout_if_requested(
        output_format,
        &artifacts.report,
        &artifacts.outcomes,
        Some(&summary),
        stdout,
    )?;
    if is_warm_cache_hit_run(artifacts) {
        guard
            .instruments()
            .record_warm_run_duration_ms(run_started.elapsed().as_secs_f64() * 1000.0);
    }
    let scope_shard = resolved.shard.map(|s| s.to_string());
    let report_scope_pkgs = (!artifacts.report.scope.packages.is_empty())
        .then(|| artifacts.report.scope.packages.join(","));
    let report_scope_test_pkgs = (!artifacts.report.scope.test_packages.is_empty())
        .then(|| artifacts.report.scope.test_packages.join(","));
    let report_scope_test_targets = (!artifacts.report.scope.test_targets.is_empty())
        .then(|| artifacts.report.scope.test_targets.join(","));
    let report_scope_features = (!artifacts.report.scope.features.is_empty())
        .then(|| artifacts.report.scope.features.join(","));
    let report_scope_files = (!artifacts.report.scope.files.is_empty()).then(|| {
        artifacts
            .report
            .scope
            .files
            .iter()
            .map(WorkspaceRelPath::as_str)
            .collect::<Vec<_>>()
            .join(",")
    });
    let report_scope_operators = (!artifacts.report.scope.operators.is_empty()).then(|| {
        artifacts
            .report
            .scope
            .operators
            .iter()
            .map(|f| f.as_str())
            .collect::<Vec<_>>()
            .join(",")
    });
    let report_scope_exclude_operators = (!artifacts.report.scope.exclude_operators.is_empty())
        .then(|| {
            artifacts
                .report
                .scope
                .exclude_operators
                .iter()
                .map(|f| f.as_str())
                .collect::<Vec<_>>()
                .join(",")
        });
    let report_scope_active_operators = resolved
        .active_operator_families()
        .into_iter()
        .map(|f| f.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let report_scope_manifest_path = artifacts
        .report
        .scope
        .manifest_path
        .as_ref()
        .map(WorkspaceRelPath::as_str);
    let report_scope_extra_sibling_assets =
        (!artifacts.report.scope.extra_sibling_assets.is_empty())
            .then(|| artifacts.report.scope.extra_sibling_assets.join(","));
    let has_const_fn_activity = artifacts.report.const_fallback.const_fns_stripped > 0
        || artifacts.report.const_fallback.const_fns_restored_e0015 > 0
        || artifacts.report.const_fallback.fallback_mutants_executed > 0
        || artifacts.report.const_fallback.fallback_e0080_caught > 0;
    let gate = artifacts.report.verification_gate.as_ref();
    if let Some(gate) = gate {
        let current_span = tracing::Span::current();
        current_span.record("gate.min_score", gate.min_score.get());
        if let Some(actual) = gate.actual_score {
            current_span.record("gate.actual_score", actual);
        }
        current_span.record("gate.status", gate.status.as_str());
    }
    tracing::info!(
        command = "run",
        stage = "mutant_execution_completed",
        run_id = %run_id,
        execution_mode = artifacts.report.execution_mode.as_str(),
        const_fn_stripped_count = has_const_fn_activity
            .then_some(artifacts.report.const_fallback.const_fns_stripped),
        const_fn_restored_count = has_const_fn_activity
            .then_some(artifacts.report.const_fallback.const_fns_restored_e0015),
        const_fn_fallback_count = has_const_fn_activity
            .then_some(artifacts.report.const_fallback.fallback_mutants_executed),
        const_fn_trap_caught_count = has_const_fn_activity
            .then_some(artifacts.report.const_fallback.fallback_e0080_caught),
        "scope.packages" = report_scope_pkgs.as_deref(),
        "scope.test_packages" = report_scope_test_pkgs.as_deref(),
        "scope.test_workspace" = artifacts.report.scope.test_workspace,
        "scope.test_lib" = artifacts.report.scope.test_lib,
        "scope.test_targets" = report_scope_test_targets.as_deref(),
        "scope.features" = report_scope_features.as_deref(),
        "scope.all_features" = artifacts.report.scope.all_features,
        "scope.no_default_features" = artifacts.report.scope.no_default_features,
        "scope.files" = report_scope_files.as_deref(),
        "scope.operators" = report_scope_operators.as_deref(),
        "scope.exclude_operators" = report_scope_exclude_operators.as_deref(),
        "scope.active_operators" = report_scope_active_operators.as_str(),
        "scope.weak_mutation_enabled" = artifacts.report.scope.weak_mutation_enabled,
        "scope.min_score" = artifacts.report.scope.min_score.map(ScoreThreshold::get),
        "scope.timeout_as_caught" = artifacts.report.scope.timeout_as_caught,
        "scope.manifest_path" = report_scope_manifest_path,
        "scope.extra_sibling_assets" = report_scope_extra_sibling_assets.as_deref(),
        "scope.shard" = scope_shard.as_deref(),
        "gate.min_score" = gate.map(|g| g.min_score.get()),
        "gate.actual_score" = gate.and_then(|g| g.actual_score),
        "gate.status" = gate.map(|g| g.status.as_str()),
        "weak_mutation.enabled" = artifacts.report.weak_mutation.enabled,
        "weak_mutation.probed_count" = artifacts.report.weak_mutation.probed_sites,
        "weak_mutation.infected_count" = artifacts.report.weak_mutation.infected_sites,
        "weak_mutation.short_circuited_count" =
            artifacts.report.weak_mutation.uninfected_short_circuited,
        "weak_mutation.ipc_fallback_count" =
            artifacts.report.weak_mutation.ipc_fallback_full_exec,
        shard_index = resolved.shard.map(ShardSpec::index),
        shard_total = resolved.shard.map(ShardSpec::total),
        exit_code = i64::from(artifacts.report.exit_code.as_i32()),
        count = artifacts.outcomes.len() as u64,
        excluded_files_count = artifacts.report.user_exclusions.files_excluded,
        excluded_sites_count = artifacts.report.user_exclusions.total_sites(),
        prune_rounds = artifacts.prune_rounds,
        build_duration_ms = artifacts.build_duration_ms,
        cache_hits = artifacts.cache_hits,
        cache_misses = artifacts.cache_misses,
        cache_dir = %resolved.cache_dir,
        duration_ms = artifacts.duration_ms,
        tail_parallel_slots =
            (artifacts.tail_parallel_slots_peak > 1).then_some(artifacts.tail_parallel_slots_peak),
        worker_tmp_confined = artifacts.worker_tmp_confined,
        mirrored_sibling_assets_count = (artifacts.mirrored_sibling_assets_count > 0)
            .then_some(artifacts.mirrored_sibling_assets_count),
        warm_fast_path,
        warm_partial_reuse,
        "mutant execution completed"
    );
    tracing::debug!(
        command = "run",
        stage = "run_summary",
        run_id = %run_id,
        prune_rounds = artifacts.prune_rounds,
        build_duration_ms = artifacts.build_duration_ms,
        cache_hits = artifacts.cache_hits,
        cache_misses = artifacts.cache_misses,
        warm_fast_path,
        warm_partial_reuse,
        "run summary: prune_rounds={} build_duration_ms={} cache_hits={} cache_misses={}",
        artifacts.prune_rounds,
        artifacts.build_duration_ms,
        artifacts.cache_hits,
        artifacts.cache_misses,
    );
    Ok(artifacts.report.exit_code)
}

pub(super) fn rejected_schema_artifact(err: &anyhow::Error) -> Option<&'static str> {
    if let Some(report_err) = err.downcast_ref::<ReportError>() {
        return match report_err {
            ReportError::SchemaValidation { artifact, .. }
            | ReportError::DepthLimitExceeded { artifact, .. } => Some(*artifact),
            ReportError::Config(_) => Some("config"),
            ReportError::Schema(_) => Some("schema"),
            _ => None,
        };
    }
    if let Some(model_err) = err.downcast_ref::<TurtlesError>() {
        return match model_err {
            TurtlesError::Config(_) => Some("config"),
            TurtlesError::Schema(_) => Some("schema"),
            _ => None,
        };
    }
    None
}

pub(crate) fn load_optional_project_config(
    workspace_root: &Path,
    explicit: Option<&WorkspaceRelPath>,
) -> anyhow::Result<Option<ProjectConfig>> {
    if let Some(rel) = explicit {
        return Ok(Some(ProjectConfig::from_confined_file(
            workspace_root,
            rel,
        )?));
    }

    let default_rel =
        WorkspaceRelPath::try_from(DEFAULT_CONFIG_REL_PATH).map_err(TurtlesError::from)?;
    let default_path = default_rel.to_confined_path(workspace_root);
    match fs::symlink_metadata(&default_path) {
        Ok(_) => Ok(Some(ProjectConfig::from_confined_file(
            workspace_root,
            &default_rel,
        )?)),
        Err(err) if err.kind() == IoErrorKind::NotFound => Ok(None),
        Err(_) => Ok(Some(ProjectConfig::from_confined_file(
            workspace_root,
            &default_rel,
        )?)),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;

    use turtles_exec::ExecError;
    use turtles_model::{
        BaselineSummary, ConfigError, ExcludedTargetsSummary, ExecutionMode, ExitCode, Fingerprint,
        MutantId, OutcomeRecord, PathContainmentError, Rfc3339Utc, RunReport, RunScope,
        SkipsByCategory, TurtlesError, Verdict, VerdictSummary, WorkspaceRelPath,
    };
    use turtles_report::ReportError;

    use super::{
        is_warm_cache_hit_run, load_optional_project_config, rejected_schema_artifact,
        validate_export_target_confinement,
    };
    use crate::pipeline;

    #[test]
    fn export_confinement_and_optional_config_cover_all_branches() {
        let ws = tempfile::tempdir().unwrap();
        assert!(
            load_optional_project_config(ws.path(), None)
                .unwrap()
                .is_none()
        );
        fs::write(
            ws.path().join(".turtles.toml"),
            "schema_version = 1\njobs = 2\n",
        )
        .unwrap();
        assert!(
            load_optional_project_config(ws.path(), None)
                .unwrap()
                .is_some()
        );
        let custom_cfg = WorkspaceRelPath::try_from("custom.toml").unwrap();
        fs::write(ws.path().join("custom.toml"), "schema_version = 1\n").unwrap();
        assert!(
            load_optional_project_config(ws.path(), Some(&custom_cfg))
                .unwrap()
                .is_some()
        );
        let missing_cfg = WorkspaceRelPath::try_from("missing.toml").unwrap();
        assert!(load_optional_project_config(ws.path(), Some(&missing_cfg)).is_err());

        fs::create_dir_all(ws.path().join("export_dir")).unwrap();
        fs::write(ws.path().join("export_file"), "x").unwrap();
        assert!(
            validate_export_target_confinement(
                ws.path(),
                &WorkspaceRelPath::try_from("export_file").unwrap()
            )
            .is_ok()
        );
        assert!(matches!(
            validate_export_target_confinement(
                ws.path(),
                &WorkspaceRelPath::try_from("export_dir").unwrap()
            ),
            Err(PathContainmentError::NotAFile { .. })
        ));
        assert!(matches!(
            validate_export_target_confinement(
                ws.path(),
                &WorkspaceRelPath::try_from("export_file/child.json").unwrap()
            ),
            Err(PathContainmentError::NotADirectory { .. })
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            symlink(outside.path(), ws.path().join("sym_exp")).unwrap();
            assert!(matches!(
                validate_export_target_confinement(
                    ws.path(),
                    &WorkspaceRelPath::try_from("sym_exp/nested/out.json").unwrap()
                ),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));
        }
    }

    #[test]
    fn warm_cache_predicate_and_schema_rejection_classifier_cover_all_arms() {
        let make_outcome = |verdict: Verdict, cached: bool| OutcomeRecord {
            schema_version: turtles_model::OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(MutantId::try_from(1).unwrap()),
            fingerprint: Fingerprint::try_from("a".repeat(64)).unwrap(),
            cache_key: None,
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 1,
            column: Some(1),
            end_line: Some(1),
            end_column: Some(2),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: Some("a + b".to_owned()),
            enclosing_item_path: Some("add".to_owned()),
            verdict,
            duration_ms: 1,
            killing_test: None,
            reaching_tests: Vec::new(),
            cached,
            status_reason: None,
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
        };
        let empty_report = RunReport {
            schema_version: turtles_model::REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::now_utc(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code: ExitCode::Success,
            baseline: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 1,
                failed_tests: Vec::new(),
                excluded_flaky_tests: Vec::new(),
                duration_ms: 1,
            },
            scope: RunScope {
                mode: ExecutionMode::SingleBuildSchemata,
                shard: None,
                shard_viable_total: None,
                shard_set_digest: None,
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
                manifest_path: None,
                weak_mutation_enabled: true,
                min_score: None,
                timeout_as_caught: false,
                extra_sibling_assets: vec![],
            },
            verdicts: VerdictSummary::default(),
            total: 0,
            mutation_score: None,
            score_formula: turtles_model::DEFAULT_SCORE_FORMULA.to_owned(),
            killed_including_timeout: None,
            caught_over_tested: None,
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
            verification_gate: None,
        };

        // Cold run (cache_hits == 0) is not a warm run.
        let cold = pipeline::ShardedRunArtifacts {
            report: empty_report.clone(),
            outcomes: vec![make_outcome(Verdict::Caught, false)],
            cache_hits: 0,
            cache_misses: 1,
            prune_rounds: 0,
            build_duration_ms: 10,
            duration_ms: 10,
            tail_parallel_slots_peak: 0,
            worker_tmp_confined: false,
            mirrored_sibling_assets_count: 0,
            total_viable: 1,
            selected_viable: 1,
        };
        assert!(!is_warm_cache_hit_run(&cold));

        // Partial warm run with a cache-eligible miss is not a 100%-hit warm run.
        let partial = pipeline::ShardedRunArtifacts {
            report: empty_report.clone(),
            outcomes: vec![
                make_outcome(Verdict::Caught, true),
                make_outcome(Verdict::Missed, false),
            ],
            cache_hits: 1,
            cache_misses: 1,
            prune_rounds: 1,
            build_duration_ms: 25,
            duration_ms: 10,
            tail_parallel_slots_peak: 0,
            worker_tmp_confined: false,
            mirrored_sibling_assets_count: 0,
            total_viable: 2,
            selected_viable: 2,
        };
        assert!(!is_warm_cache_hit_run(&partial));

        // 100%-hit warm run (including transient timeout / unviable / equivalent) qualifies.
        let warm = pipeline::ShardedRunArtifacts {
            report: empty_report,
            outcomes: vec![
                make_outcome(Verdict::Caught, true),
                make_outcome(Verdict::NoCoverage, true),
                make_outcome(Verdict::Timeout, false),
                make_outcome(Verdict::Unviable, false),
                make_outcome(Verdict::Equivalent, false),
            ],
            cache_hits: 2,
            cache_misses: 0,
            prune_rounds: 0,
            build_duration_ms: 5,
            duration_ms: 5,
            tail_parallel_slots_peak: 0,
            worker_tmp_confined: false,
            mirrored_sibling_assets_count: 0,
            total_viable: 3,
            selected_viable: 3,
        };
        assert!(is_warm_cache_hit_run(&warm));

        // rejected_schema_artifact covers every ReportError / TurtlesError / other arm.
        assert_eq!(
            rejected_schema_artifact(&anyhow::Error::new(ReportError::SchemaValidation {
                artifact: "score-series.json",
                detail: "bad".to_owned(),
            })),
            Some("score-series.json")
        );
        assert_eq!(
            rejected_schema_artifact(&anyhow::Error::new(ReportError::DepthLimitExceeded {
                artifact: "report.json",
                max_depth: 128,
            })),
            Some("report.json")
        );
        assert_eq!(
            rejected_schema_artifact(&anyhow::Error::new(ReportError::Config(
                ConfigError::InvalidUtf8
            ))),
            Some("config")
        );
        assert_eq!(
            rejected_schema_artifact(&anyhow::Error::new(ReportError::Schema(
                turtles_model::SchemaError::InvalidUtf8
            ))),
            Some("schema")
        );
        assert_eq!(
            rejected_schema_artifact(&anyhow::Error::new(ReportError::Io {
                detail: "io".to_owned(),
            })),
            None
        );
        assert_eq!(
            rejected_schema_artifact(&anyhow::Error::new(TurtlesError::Config(
                ConfigError::InvalidUtf8
            ))),
            Some("config")
        );
        assert_eq!(
            rejected_schema_artifact(&anyhow::Error::new(TurtlesError::Schema(
                turtles_model::SchemaError::InvalidUtf8
            ))),
            Some("schema")
        );
        assert_eq!(
            rejected_schema_artifact(&anyhow::Error::new(TurtlesError::MissedMutants {
                missed: 1,
                no_coverage: 0,
            })),
            None
        );
        assert_eq!(
            rejected_schema_artifact(&anyhow::Error::new(ExecError::Cancelled)),
            None
        );
    }

    #[test]
    fn v5_gate_finalize_run_emits_scope_and_gate_telemetry() {
        use std::time::Instant;

        use clap_verbosity_flag::{InfoLevel, Verbosity};
        use serde_json::Value as JsonValue;
        use turtles_model::{
            CliConfigOverrides, GateStatus, ResolvedRunConfig, ScoreThreshold, VerificationGate,
        };
        use turtles_report::ReportMetrics;

        use super::finalize_run_artifacts_and_emit;
        use crate::telemetry::{DeploymentEnvironment, TelemetryConfig};
        use crate::{ActiveTelemetryGuard, TelemetryInitMode};

        let ws = tempfile::tempdir().unwrap();
        let threshold = ScoreThreshold::try_from(75.0).unwrap();

        let make_report = |min_score: Option<ScoreThreshold>,
                           gate: Option<VerificationGate>,
                           exit_code: ExitCode| RunReport {
            schema_version: turtles_model::REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::now_utc(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code,
            baseline: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 2,
                failed_tests: Vec::new(),
                excluded_flaky_tests: Vec::new(),
                duration_ms: 5,
            },
            scope: RunScope {
                mode: ExecutionMode::SingleBuildSchemata,
                shard: None,
                shard_viable_total: None,
                shard_set_digest: None,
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
                manifest_path: None,
                weak_mutation_enabled: true,
                min_score,
                timeout_as_caught: false,
                extra_sibling_assets: vec![],
            },
            verdicts: VerdictSummary {
                caught: 4,
                missed: 1,
                ..VerdictSummary::default()
            },
            total: 5,
            mutation_score: Some(80.0),
            score_formula: turtles_model::DEFAULT_SCORE_FORMULA.to_owned(),
            killed_including_timeout: Some(80.0),
            caught_over_tested: Some(80.0),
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
            verification_gate: gate,
        };

        // 1. With min_score set: emits scope.min_score and gate.* on both cli.run span and completion log.
        let out_with = WorkspaceRelPath::try_from("out_with_gate").unwrap();
        let resolved_with = ResolvedRunConfig::resolve(
            None,
            &CliConfigOverrides {
                min_score: Some(threshold),
                output_dir: Some(out_with.clone()),
                ..CliConfigOverrides::default()
            },
        )
        .unwrap();
        let cfg_with = TelemetryConfig {
            workspace_root: ws.path().to_path_buf(),
            output_dir: out_with.clone(),
            deployment_env: DeploymentEnvironment::Local,
            verbosity: Verbosity::<InfoLevel>::new(1, 0),
            enable_stderr: false,
        };
        let guard_with = ActiveTelemetryGuard::init(&cfg_with, TelemetryInitMode::Scoped).unwrap();
        let report_metrics_with = ReportMetrics::new(&guard_with.meter("turtles-report"));
        let artifacts_with = pipeline::ShardedRunArtifacts {
            report: make_report(
                Some(threshold),
                Some(VerificationGate {
                    min_score: threshold,
                    actual_score: Some(80.0),
                    status: GateStatus::Passed,
                }),
                ExitCode::Success,
            ),
            outcomes: Vec::new(),
            cache_hits: 5,
            cache_misses: 0,
            prune_rounds: 0,
            build_duration_ms: 0,
            duration_ms: 10,
            tail_parallel_slots_peak: 0,
            worker_tmp_confined: false,
            mirrored_sibling_assets_count: 0,
            total_viable: 5,
            selected_viable: 5,
        };
        let mut stdout_with = Vec::new();
        {
            let root_span = tracing::info_span!(
                "cli.run",
                "otel.kind" = "server",
                "scope.min_score" = threshold.get(),
                "gate.min_score" = tracing::field::Empty,
                "gate.actual_score" = tracing::field::Empty,
                "gate.status" = tracing::field::Empty,
            );
            let _entered = root_span.enter();
            let code = finalize_run_artifacts_and_emit(
                &artifacts_with,
                ws.path(),
                &resolved_with,
                "run-with-gate",
                None,
                None,
                None,
                &report_metrics_with,
                &guard_with,
                Instant::now(),
                true,
                false,
                &mut stdout_with,
            )
            .unwrap();
            assert_eq!(code, ExitCode::Success);
        }
        guard_with.shutdown();

        let raw_with =
            fs::read_to_string(ws.path().join("out_with_gate/diagnostics.jsonl")).unwrap();
        let records_with: Vec<JsonValue> = serde_json::Deserializer::from_str(&raw_with)
            .into_iter::<JsonValue>()
            .map(|r| r.unwrap())
            .collect();
        let log_with = records_with
            .iter()
            .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
            .expect("mutant_execution_completed log");
        assert_eq!(log_with["fields"]["scope.min_score"], 75.0);
        assert_eq!(log_with["fields"]["gate.min_score"], 75.0);
        assert_eq!(log_with["fields"]["gate.actual_score"], 80.0);
        assert_eq!(log_with["fields"]["gate.status"], "passed");

        let span_with = records_with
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
            .find(|sp| sp.get("name").and_then(JsonValue::as_str) == Some("cli.run"))
            .expect("cli.run OTLP span");
        let span_attrs = span_with["attributes"].as_array().unwrap();
        let attr_val = |key: &str| {
            span_attrs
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
            Some(80.0)
        );
        assert_eq!(
            attr_val("gate.status").and_then(|v| v["stringValue"].as_str()),
            Some("passed")
        );

        // 2. Without min_score: omits scope.min_score and gate.* fields cleanly.
        let out_without = WorkspaceRelPath::try_from("out_without_gate").unwrap();
        let resolved_without = ResolvedRunConfig::resolve(
            None,
            &CliConfigOverrides {
                output_dir: Some(out_without.clone()),
                ..CliConfigOverrides::default()
            },
        )
        .unwrap();
        let cfg_without = TelemetryConfig {
            workspace_root: ws.path().to_path_buf(),
            output_dir: out_without.clone(),
            deployment_env: DeploymentEnvironment::Local,
            verbosity: Verbosity::<InfoLevel>::new(1, 0),
            enable_stderr: false,
        };
        let guard_without =
            ActiveTelemetryGuard::init(&cfg_without, TelemetryInitMode::Scoped).unwrap();
        let report_metrics_without = ReportMetrics::new(&guard_without.meter("turtles-report"));
        let artifacts_without = pipeline::ShardedRunArtifacts {
            report: make_report(None, None, ExitCode::MissedMutant),
            outcomes: Vec::new(),
            cache_hits: 0,
            cache_misses: 5,
            prune_rounds: 0,
            build_duration_ms: 10,
            duration_ms: 10,
            tail_parallel_slots_peak: 0,
            worker_tmp_confined: false,
            mirrored_sibling_assets_count: 0,
            total_viable: 5,
            selected_viable: 5,
        };
        let mut stdout_without = Vec::new();
        {
            let root_span = tracing::info_span!(
                "cli.run",
                "otel.kind" = "server",
                "scope.min_score" = tracing::field::Empty,
                "gate.min_score" = tracing::field::Empty,
                "gate.actual_score" = tracing::field::Empty,
                "gate.status" = tracing::field::Empty,
            );
            let _entered = root_span.enter();
            let code = finalize_run_artifacts_and_emit(
                &artifacts_without,
                ws.path(),
                &resolved_without,
                "run-without-gate",
                None,
                None,
                None,
                &report_metrics_without,
                &guard_without,
                Instant::now(),
                false,
                false,
                &mut stdout_without,
            )
            .unwrap();
            assert_eq!(code, ExitCode::MissedMutant);
        }
        guard_without.shutdown();

        let raw_without =
            fs::read_to_string(ws.path().join("out_without_gate/diagnostics.jsonl")).unwrap();
        let records_without: Vec<JsonValue> = serde_json::Deserializer::from_str(&raw_without)
            .into_iter::<JsonValue>()
            .map(|r| r.unwrap())
            .collect();
        let log_without = records_without
            .iter()
            .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
            .expect("mutant_execution_completed log without gate");
        let fields_without = log_without["fields"].as_object().unwrap();
        for key in [
            "scope.min_score",
            "gate.min_score",
            "gate.actual_score",
            "gate.status",
        ] {
            assert!(
                !fields_without.contains_key(key),
                "unexpected telemetry key {key} when min_score is None"
            );
        }
    }

    #[test]
    fn v5_16_finalize_run_emits_worker_tmp_confined_telemetry() {
        use std::time::Instant;

        use clap_verbosity_flag::{InfoLevel, Verbosity};
        use serde_json::Value as JsonValue;
        use turtles_model::{CliConfigOverrides, ResolvedRunConfig};
        use turtles_report::ReportMetrics;

        use super::finalize_run_artifacts_and_emit;
        use crate::telemetry::{DeploymentEnvironment, TelemetryConfig};
        use crate::{ActiveTelemetryGuard, TelemetryInitMode};

        let ws = tempfile::tempdir().unwrap();
        let make_report = || RunReport {
            schema_version: turtles_model::REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::now_utc(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code: ExitCode::Success,
            baseline: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 2,
                failed_tests: Vec::new(),
                excluded_flaky_tests: Vec::new(),
                duration_ms: 5,
            },
            scope: RunScope {
                mode: ExecutionMode::SingleBuildSchemata,
                shard: None,
                shard_viable_total: None,
                shard_set_digest: None,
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
                manifest_path: None,
                weak_mutation_enabled: true,
                min_score: None,
                timeout_as_caught: false,
                extra_sibling_assets: vec![],
            },
            verdicts: VerdictSummary::default(),
            total: 0,
            mutation_score: None,
            score_formula: turtles_model::DEFAULT_SCORE_FORMULA.to_owned(),
            killed_including_timeout: None,
            caught_over_tested: None,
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
            verification_gate: None,
        };

        for (out_name, expected_confined) in [("out_confined", true), ("out_serial", false)] {
            let out_rel = WorkspaceRelPath::try_from(out_name).unwrap();
            let resolved = ResolvedRunConfig::resolve(
                None,
                &CliConfigOverrides {
                    output_dir: Some(out_rel.clone()),
                    ..CliConfigOverrides::default()
                },
            )
            .unwrap();
            let cfg = TelemetryConfig {
                workspace_root: ws.path().to_path_buf(),
                output_dir: out_rel,
                deployment_env: DeploymentEnvironment::Local,
                verbosity: Verbosity::<InfoLevel>::new(0, 0),
                enable_stderr: false,
            };
            let guard = ActiveTelemetryGuard::init(&cfg, TelemetryInitMode::Scoped).unwrap();
            let report_metrics = ReportMetrics::new(&guard.meter("turtles-report"));
            let artifacts = pipeline::ShardedRunArtifacts {
                report: make_report(),
                outcomes: Vec::new(),
                cache_hits: 0,
                cache_misses: 0,
                prune_rounds: 0,
                build_duration_ms: 10,
                duration_ms: 10,
                tail_parallel_slots_peak: 0,
                worker_tmp_confined: expected_confined,
                mirrored_sibling_assets_count: 0,
                total_viable: 0,
                selected_viable: 0,
            };
            let mut stdout = Vec::new();
            let code = finalize_run_artifacts_and_emit(
                &artifacts,
                ws.path(),
                &resolved,
                "run-v5-16-wt",
                None,
                None,
                None,
                &report_metrics,
                &guard,
                Instant::now(),
                false,
                false,
                &mut stdout,
            )
            .unwrap();
            assert_eq!(code, ExitCode::Success);
            guard.shutdown();

            let raw = fs::read_to_string(ws.path().join(format!("{out_name}/diagnostics.jsonl")))
                .unwrap();
            let records: Vec<JsonValue> = serde_json::Deserializer::from_str(&raw)
                .into_iter::<JsonValue>()
                .map(|r| r.unwrap())
                .collect();
            let completed = records
                .iter()
                .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
                .expect("mutant_execution_completed log");
            assert_eq!(
                completed["fields"]["worker_tmp_confined"],
                JsonValue::Bool(expected_confined)
            );
        }
    }
}
