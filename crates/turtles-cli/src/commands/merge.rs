use std::io::Write;
use std::path::Path;
use std::time::Instant;

use clap_verbosity_flag::{InfoLevel, Verbosity};
use opentelemetry::KeyValue;
use turtles_model::{
    DEFAULT_OUTPUT_DIR, ExitCode, TurtlesError, WorkspaceRelPath, validate_confined_dir_root,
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
        let root_span = tracing::info_span!(
            "cli.merge",
            "otel.kind" = "server",
            command = "merge",
            output_dir = %telemetry_output_dir,
            shard_total = merged.shard_total,
            dedup_count = merged.dedup_count,
            conflict_detected = false,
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
                tracing::info!(
                    command = "merge",
                    stage = "merge_completed",
                    shard_total = outcome.shard_total,
                    dedup_count = outcome.dedup_count,
                    conflict_detected = false,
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
