use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use clap_verbosity_flag::{InfoLevel, Verbosity};
use opentelemetry::KeyValue;
use tracing::level_filters::LevelFilter;
use turtles_exec::{
    CacheMetrics, CancellationToken, ExecError, ExecMetrics, ProgressSink, ProgressSnapshot,
    PruneMetrics, ScratchMetrics,
};
use turtles_model::{
    CliConfigOverrides, ConfigError, DEFAULT_EQUIVALENTS_REL_PATH, ExitCode, ResolvedRunConfig,
    TurtlesError, WorkspaceRelPath, open_confined_readonly, validate_exclude_file_confinement,
};
use turtles_report::{
    ReportError, ReportMetrics, RunSummaryMetrics, build_cargo_mutants_diff, build_v2_report,
    read_optional_equivalents_ledger, render_human_preview, render_json_preview,
    render_json_report, write_cargo_mutants_diff_atomic, write_v2_export_atomic,
};
use turtles_rewrite::{DiffScope, RewriteMetrics};

use super::args::{CliOutputFormat, InDiffArg, RunArgs};
use super::{
    StderrProgressSink, finalize_run_artifacts_and_emit, generate_run_id,
    load_optional_project_config, rejected_schema_artifact, render_stdout_if_requested,
    validate_cache_dir_confinement, validate_export_target_confinement,
};
use crate::telemetry::{DeploymentEnvironment, TelemetryConfig};
use crate::{ActiveTelemetryGuard, TelemetryInitMode, pipeline};

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_run(
    args: RunArgs,
    workspace_root: &Path,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    verbosity: Verbosity<InfoLevel>,
    deployment_env: DeploymentEnvironment,
    telemetry_mode: TelemetryInitMode,
    enable_stderr_telemetry: bool,
    cancel: &CancellationToken,
) -> anyhow::Result<ExitCode> {
    let run_started = Instant::now();
    if cancel.is_cancelled() {
        return Err(ExecError::Cancelled.into());
    }

    let (resolved, equivalents, diff_scope, diff_source) = {
        let _validate_span = tracing::info_span!(
            "cli.validate_inputs",
            "otel.kind" = "internal",
            command = "run",
            input_rejected_reason = tracing::field::Empty,
        )
        .entered();

        let file_cfg = load_optional_project_config(workspace_root, args.config.as_ref())?;
        let cli_features: Vec<String> = args
            .features
            .into_iter()
            .flat_map(|group| group.0)
            .collect();
        let overrides = CliConfigOverrides {
            exclude_flaky: args.exclude_flaky.then_some(true),
            allow_unsafe: args.allow_unsafe.then_some(true),
            timeout_multiplier: args.timeout_multiplier,
            min_timeout_ms: args.min_timeout_ms,
            max_prune_iterations: args.max_prune_iterations,
            max_mutants: args.max_mutants,
            jobs: args.jobs,
            cache_dir: args.cache_dir,
            output_dir: args.output_dir,
            shard: args.shard,
            packages: (!args.package.is_empty()).then_some(args.package),
            test_packages: (!args.test_package.is_empty()).then_some(args.test_package),
            test_workspace: args.test_workspace.then_some(true),
            features: (!cli_features.is_empty()).then_some(cli_features),
            all_features: args.all_features.then_some(true),
            no_default_features: args.no_default_features.then_some(true),
            locked: args.locked.then_some(true),
            files: (!args.file.is_empty()).then_some(args.file),
            exclude_files: (!args.exclude_file.is_empty()).then_some(args.exclude_file),
            exclude_re: (!args.exclude_re.is_empty()).then_some(args.exclude_re),
            tests: (!args.test.is_empty()).then_some(args.test),
            exclude_tests: (!args.exclude_test.is_empty()).then_some(args.exclude_test),
        };

        let resolved = ResolvedRunConfig::resolve(file_cfg.as_ref(), &overrides)
            .map_err(TurtlesError::from)?;

        for rel in &resolved.files {
            let _ = open_confined_readonly(workspace_root, rel).map_err(TurtlesError::from)?;
        }
        for pat in &resolved.exclude_files {
            validate_exclude_file_confinement(workspace_root, pat).map_err(TurtlesError::from)?;
        }

        if let Some(ref export_v2) = args.export_v2 {
            validate_export_target_confinement(workspace_root, export_v2)
                .map_err(TurtlesError::from)?;
        }
        if let Some(ref export_diff) = args.export_cargo_mutants_diff {
            validate_export_target_confinement(workspace_root, export_diff)
                .map_err(TurtlesError::from)?;
        }

        // Pre-init validation of optional equivalents ledger and --in-diff stream so Vector 1-2
        // rejections exit 1 with sanitized single-line stderr and zero disk/diagnostics writes.
        let equivalents_rel =
            WorkspaceRelPath::try_from(DEFAULT_EQUIVALENTS_REL_PATH).map_err(TurtlesError::from)?;
        let equivalents = read_optional_equivalents_ledger(workspace_root, &equivalents_rel)?;

        let (diff_scope, diff_source) = match args.in_diff {
            Some(InDiffArg::Stdin) => (
                Some(DiffScope::parse_reader(stdin)?),
                Some("stdin".to_owned()),
            ),
            Some(InDiffArg::File(rel_path)) => {
                let file = open_confined_readonly(workspace_root, &rel_path)
                    .map_err(TurtlesError::from)?;
                (
                    Some(DiffScope::parse_reader(file)?),
                    Some(rel_path.as_str().to_owned()),
                )
            }
            None => (None, None),
        };

        (resolved, equivalents, diff_scope, diff_source)
    };

    let output_format = args.format;
    let export_v2_path = args.export_v2;
    let export_diff_path = args.export_cargo_mutants_diff;

    if cancel.is_cancelled() {
        return Err(ExecError::Cancelled.into());
    }

    // Route --list / --dry-run strictly BEFORE ActiveTelemetryGuard::init so zero writes
    // occur anywhere (target repo, scratch, cache_dir, output_dir, or diagnostics.jsonl).
    if args.list || args.dry_run {
        let run_filter = pipeline::WorkspaceRunFilter {
            diff_scope,
            diff_source,
            equivalents,
        };
        let pipeline_opts = pipeline::PipelineOptions::default();
        let preview = pipeline::run_dry_run_preview(
            workspace_root,
            &resolved,
            &pipeline_opts,
            &run_filter,
            cancel,
        )?;
        let rendered = match output_format {
            Some(CliOutputFormat::Json) => render_json_preview(&preview)?,
            Some(CliOutputFormat::Human) | None => render_human_preview(&preview),
        };
        stdout
            .write_all(rendered.as_bytes())
            .map_err(|err| ReportError::Io {
                detail: err.kind().to_string(),
            })?;
        return Ok(ExitCode::Success);
    }

    let telemetry_cfg = TelemetryConfig {
        workspace_root: workspace_root.to_path_buf(),
        output_dir: resolved.output_dir.clone(),
        deployment_env,
        verbosity,
        enable_stderr: enable_stderr_telemetry,
    };
    let guard = ActiveTelemetryGuard::init(&telemetry_cfg, telemetry_mode)?;

    let run_id = generate_run_id();
    let result = {
        let root_span = tracing::info_span!(
            "cli.run",
            "otel.kind" = "server",
            command = "run",
            run_id = %run_id,
            output_dir = %resolved.output_dir,
            allow_unsafe = resolved.allow_unsafe,
        );
        let _entered = root_span.enter();

        {
            let _validated = tracing::info_span!(
                "cli.validate_inputs",
                "otel.kind" = "internal",
                command = "run",
                allow_unsafe = resolved.allow_unsafe,
            )
            .entered();
        }

        guard
            .instruments()
            .cli_invocations_total
            .add(1, &[KeyValue::new("command", "run")]);
        let scope_packages_str =
            (!resolved.packages.is_empty()).then(|| resolved.packages.join(","));
        let scope_test_packages_str =
            (!resolved.test_packages.is_empty()).then(|| resolved.test_packages.join(","));
        let scope_features_str =
            (!resolved.features.is_empty()).then(|| resolved.features.join(","));
        let scope_files_str = (!resolved.files.is_empty()).then(|| {
            resolved
                .files
                .iter()
                .map(WorkspaceRelPath::as_str)
                .collect::<Vec<_>>()
                .join(",")
        });
        tracing::info!(
            command = "run",
            stage = "stage1_initialized",
            run_id = %run_id,
            output_dir = %resolved.output_dir,
            allow_unsafe = resolved.allow_unsafe,
            "scope.packages" = scope_packages_str.as_deref(),
            "scope.test_packages" = scope_test_packages_str.as_deref(),
            "scope.test_workspace" = resolved.test_workspace,
            "scope.features" = scope_features_str.as_deref(),
            "scope.all_features" = resolved.all_features,
            "scope.no_default_features" = resolved.no_default_features,
            "scope.locked" = resolved.locked,
            "scope.files" = scope_files_str.as_deref(),
            "stage1 telemetry initialized"
        );

        if let Some(ref scope) = diff_scope {
            let source_label = diff_source.as_deref().unwrap_or("");
            let _diff_span = tracing::info_span!(
                "cli.parse_in_diff",
                "otel.kind" = "internal",
                diff_source = source_label,
                count = scope.changed_line_count() as u64,
            )
            .entered();
            tracing::info!(
                command = "run",
                stage = "diff_parsed",
                run_id = %run_id,
                diff_source = source_label,
                count = scope.changed_line_count() as u64,
                "parsed unified diff scope"
            );
        }

        let rewrite_metrics = RewriteMetrics::new(&guard.meter("turtles-rewrite"));
        let exec_meter = guard.meter("turtles-exec");
        let scratch_metrics = ScratchMetrics::new(&exec_meter);
        let prune_metrics = PruneMetrics::new(&exec_meter);
        let exec_metrics = ExecMetrics::new(&exec_meter);
        let cache_metrics = CacheMetrics::new(&exec_meter);
        let report_metrics = ReportMetrics::new(&guard.meter("turtles-report"));

        let cache_validated =
            validate_cache_dir_confinement(workspace_root, &resolved.cache_dir, &cache_metrics);

        let run_filter = pipeline::WorkspaceRunFilter {
            diff_scope,
            diff_source,
            equivalents,
        };

        let progress_sink: Option<Arc<dyn ProgressSink>> =
            if enable_stderr_telemetry && verbosity.tracing_level_filter() >= LevelFilter::INFO {
                Some(Arc::new(StderrProgressSink))
            } else {
                None
            };

        let run_result = match cache_validated {
            Err(err) => Err(err.into()),
            Ok(()) => {
                let pipeline_opts = pipeline::PipelineOptions::default();
                match pipeline::try_resolve_warm_run_prebuild(
                    workspace_root,
                    &resolved,
                    &pipeline_opts,
                    &run_filter,
                    &run_id,
                    cancel,
                    Some(&exec_metrics),
                    Some(&cache_metrics),
                    Some(&rewrite_metrics),
                    Some(&scratch_metrics),
                ) {
                    Err(err) => Err(err),
                    Ok(Some(artifacts)) => {
                        if let Some(ref sink) = progress_sink
                            && (artifacts.selected_viable > 0
                                || artifacts.report.verdicts.unviable > 0
                                || artifacts.report.verdicts.equivalent > 0)
                        {
                            let viable_total = artifacts.selected_viable as u64;
                            let unviable = artifacts.report.verdicts.unviable;
                            let equivalent = artifacts.report.verdicts.equivalent;
                            sink.on_progress(&ProgressSnapshot {
                                completed: viable_total,
                                viable_total,
                                total: viable_total
                                    .saturating_add(unviable)
                                    .saturating_add(equivalent),
                                unviable,
                                equivalent,
                                caught: artifacts.report.verdicts.caught,
                                missed: artifacts.report.verdicts.missed,
                                no_coverage: artifacts.report.verdicts.no_coverage,
                                timeout: artifacts.report.verdicts.timeout,
                                cached: artifacts.cache_hits,
                                elapsed_ms: artifacts.duration_ms,
                                is_final: true,
                            });
                        }
                        finalize_run_artifacts_and_emit(
                            &artifacts,
                            workspace_root,
                            &resolved,
                            &run_id,
                            output_format,
                            export_v2_path.as_ref(),
                            export_diff_path.as_ref(),
                            &report_metrics,
                            &guard,
                            run_started,
                            true,
                            stdout,
                        )
                    }
                    Ok(None) => match pipeline::prepare_and_prune_workspace_filtered(
                        workspace_root,
                        &resolved,
                        &pipeline_opts,
                        &run_filter,
                        cancel,
                        Some(&rewrite_metrics),
                        Some(&scratch_metrics),
                        Some(&prune_metrics),
                    ) {
                        Ok(pipeline::PreparedWorkspaceOutcome::Declined(declined)) => {
                            let series_break = pipeline::resolve_score_series_break(
                                workspace_root,
                                &resolved,
                                Some(&rewrite_metrics),
                            )?
                            .0;
                            match pipeline::emit_declined_workspace_run_with_series_break(
                                *declined,
                                workspace_root,
                                &resolved,
                                Some(&exec_metrics),
                                series_break,
                            ) {
                                Ok(artifacts) => {
                                    if let Some(ref rel_v2) = export_v2_path {
                                        let v2 = build_v2_report(
                                            &artifacts.report,
                                            &artifacts.outcomes,
                                            Some(workspace_root),
                                            Some(&report_metrics),
                                        )?;
                                        write_v2_export_atomic(workspace_root, rel_v2, &v2)?;
                                    }
                                    if let Some(ref rel_diff) = export_diff_path {
                                        let diff = build_cargo_mutants_diff(
                                            &artifacts.report,
                                            &artifacts.outcomes,
                                        )?;
                                        write_cargo_mutants_diff_atomic(
                                            workspace_root,
                                            rel_diff,
                                            &diff,
                                        )?;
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
                                    let reason_label =
                                        artifacts.report.declined_reason.as_deref().unwrap_or("");
                                    tracing::warn!(
                                        command = "run",
                                        stage = "run_declined",
                                        run_id = %run_id,
                                        max_mutants = resolved.max_mutants.map(u64::from),
                                        declined_reason = reason_label,
                                        prune_rounds = artifacts.prune_rounds,
                                        build_duration_ms = artifacts.build_duration_ms,
                                        cache_hits = artifacts.cache_hits,
                                        cache_misses = artifacts.cache_misses,
                                        exit_code = i64::from(artifacts.report.exit_code.as_i32()),
                                        count = artifacts.outcomes.len() as u64,
                                        "mutation run declined pre-splice"
                                    );
                                    tracing::debug!(
                                        command = "run",
                                        stage = "run_summary",
                                        run_id = %run_id,
                                        prune_rounds = artifacts.prune_rounds,
                                        build_duration_ms = artifacts.build_duration_ms,
                                        cache_hits = artifacts.cache_hits,
                                        cache_misses = artifacts.cache_misses,
                                        "run summary: prune_rounds={} build_duration_ms={} cache_hits={} cache_misses={}",
                                        artifacts.prune_rounds,
                                        artifacts.build_duration_ms,
                                        artifacts.cache_hits,
                                        artifacts.cache_misses,
                                    );
                                    Ok(artifacts.report.exit_code)
                                }
                                Err(err) => Err(err),
                            }
                        }
                        Ok(pipeline::PreparedWorkspaceOutcome::Ready(pruned)) => {
                            tracing::info!(
                                command = "run",
                                stage = "prune_converged",
                                prune_iteration = pruned.prune.iterations,
                                prune_rounds = pruned.prune.iterations,
                                build_duration_ms = pruned.prune.build_duration_ms,
                                count = pruned.prune.compiled_test_binaries.len() as u64,
                                "single-build pruning converged"
                            );
                            tracing::debug!(
                                command = "run",
                                stage = "prune_summary",
                                run_id = %run_id,
                                prune_rounds = pruned.prune.iterations,
                                build_duration_ms = pruned.prune.build_duration_ms,
                                "build summary: prune_rounds={} build_duration_ms={}",
                                pruned.prune.iterations,
                                pruned.prune.build_duration_ms,
                            );
                            match pipeline::execute_sharded_workspace_run_with_progress(
                                *pruned,
                                workspace_root,
                                &resolved,
                                &run_id,
                                cancel,
                                Some(&exec_metrics),
                                Some(&cache_metrics),
                                Some(&rewrite_metrics),
                                progress_sink,
                            ) {
                                Ok(pipeline::ShardedRunOutcome::Completed(artifacts)) => {
                                    finalize_run_artifacts_and_emit(
                                        &artifacts,
                                        workspace_root,
                                        &resolved,
                                        &run_id,
                                        output_format,
                                        export_v2_path.as_ref(),
                                        export_diff_path.as_ref(),
                                        &report_metrics,
                                        &guard,
                                        run_started,
                                        false,
                                        stdout,
                                    )
                                }
                                Ok(pipeline::ShardedRunOutcome::BaselineFailed {
                                    report,
                                    error,
                                }) => {
                                    if matches!(output_format, Some(CliOutputFormat::Json)) {
                                        let rendered = render_json_report(&report)?;
                                        stdout.write_all(rendered.as_bytes()).map_err(|err| {
                                            ReportError::Io {
                                                detail: err.kind().to_string(),
                                            }
                                        })?;
                                    }
                                    Err(error.into())
                                }
                                Err(err) => Err(err),
                            }
                        }
                        Err(err) => Err(err),
                    },
                }
            }
        };

        if let Err(ref err) = run_result {
            if let Some(artifact) = rejected_schema_artifact(err) {
                guard.instruments().note_config_schema_rejected(artifact);
            }
            if err.downcast_ref::<ExecError>().is_some_and(|e| {
                matches!(
                    e,
                    ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
                        field: "packages"
                            | "test_packages"
                            | "test_workspace"
                            | "features"
                            | "all_features"
                            | "no_default_features"
                            | "test_filters",
                        ..
                    }))
                )
            }) {
                guard
                    .instruments()
                    .cli_input_rejected_total
                    .add(1, &[KeyValue::new("reason", "invalid_flag")]);
            }
            if err
                .downcast_ref::<ExecError>()
                .is_some_and(|e| matches!(e, ExecError::Cancelled))
            {
                exec_metrics.set_active_workers(0);
                tracing::info!(
                    command = "run",
                    stage = "cancelled",
                    run_id = %run_id,
                    exit_code = 1_i64,
                    reason = "execution cancelled",
                    "mutation run cancelled; scratch workspace cleaned up"
                );
            }
        }

        run_result
    };

    guard.shutdown();
    result
}
