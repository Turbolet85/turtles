use std::path::Path;

use clap_verbosity_flag::{InfoLevel, Verbosity};
use opentelemetry::KeyValue;
use turtles_exec::{CancellationToken, DiscoverOptions, ExecError, discover_workspace};
use turtles_model::{
    ConfigError, DEFAULT_EQUIVALENTS_REL_PATH, DEFAULT_OUTPUT_DIR, EquivalentEntry,
    EquivalentsLedger, ExitCode, Rfc3339Utc, TurtlesError, WorkspaceRelPath,
};
use turtles_report::{read_optional_equivalents_ledger, write_equivalents_ledger_atomic};
use turtles_rewrite::{RewriteTargetRoot, WorkspaceRewriteConfig, scan_workspace_active_sites};

use super::args::{EquivalentArgs, EquivalentCommand};
use crate::telemetry::{DeploymentEnvironment, TelemetryConfig};
use crate::{ActiveTelemetryGuard, TelemetryInitMode};

pub(crate) fn execute_equivalent(
    args: EquivalentArgs,
    workspace_root: &Path,
    verbosity: Verbosity<InfoLevel>,
    deployment_env: DeploymentEnvironment,
    telemetry_mode: TelemetryInitMode,
    enable_stderr_telemetry: bool,
    cancel: &CancellationToken,
) -> anyhow::Result<ExitCode> {
    if cancel.is_cancelled() {
        return Err(ExecError::Cancelled.into());
    }

    let default_rel =
        WorkspaceRelPath::try_from(DEFAULT_EQUIVALENTS_REL_PATH).map_err(TurtlesError::from)?;
    let existing_ledger = read_optional_equivalents_ledger(workspace_root, &default_rel)?;

    match args.command {
        EquivalentCommand::Mark {
            fingerprint,
            reason,
            file,
            package,
            operator,
        } => {
            let mut ledger = existing_ledger.unwrap_or_else(EquivalentsLedger::empty);
            let entry = EquivalentEntry {
                fingerprint: fingerprint.clone(),
                reason,
                marked_at: Rfc3339Utc::now_utc(),
                file: file.clone(),
                package: package.clone(),
                operator: operator.clone(),
            };
            ledger.upsert(entry).map_err(TurtlesError::from)?;
            // Pre-validate size and serialization bounds before initializing Stage-1 telemetry.
            let _ = ledger.to_toml_string().map_err(TurtlesError::from)?;

            if cancel.is_cancelled() {
                return Err(ExecError::Cancelled.into());
            }

            let output_dir =
                WorkspaceRelPath::try_from(DEFAULT_OUTPUT_DIR).map_err(TurtlesError::from)?;
            let telemetry_cfg = TelemetryConfig {
                workspace_root: workspace_root.to_path_buf(),
                output_dir,
                deployment_env,
                verbosity,
                enable_stderr: enable_stderr_telemetry,
            };
            let guard = ActiveTelemetryGuard::init(&telemetry_cfg, telemetry_mode)?;

            let result = {
                let file_str = file.as_ref().map(WorkspaceRelPath::as_str);
                let root_span = tracing::info_span!(
                    "cli.equivalent_mark",
                    "otel.kind" = "server",
                    command = "equivalent",
                    subcommand = "mark",
                    fingerprint = fingerprint.as_str(),
                    file = file_str,
                    package = package.as_deref(),
                    operator = operator.as_deref(),
                );
                let _entered = root_span.enter();
                guard
                    .instruments()
                    .cli_invocations_total
                    .add(1, &[KeyValue::new("command", "equivalent_mark")]);
                tracing::info!(
                    command = "equivalent",
                    subcommand = "mark",
                    stage = "stage1_initialized",
                    "stage1 telemetry initialized"
                );

                write_equivalents_ledger_atomic(workspace_root, &default_rel, &ledger)?;
                tracing::info!(
                    command = "equivalent",
                    subcommand = "mark",
                    stage = "ledger_marked",
                    fingerprint = fingerprint.as_str(),
                    file = file_str,
                    package = package.as_deref(),
                    operator = operator.as_deref(),
                    count = ledger.entries.len() as u64,
                    "marked equivalent mutant in ledger"
                );
                Ok(ExitCode::Success)
            };

            guard.shutdown();
            result
        }
        EquivalentCommand::Prune { max_iterations } => {
            if max_iterations == Some(0) {
                return Err(TurtlesError::from(ConfigError::InvalidField {
                    field: "max_iterations",
                    detail: "must be >= 1".to_owned(),
                })
                .into());
            }
            if cancel.is_cancelled() {
                return Err(ExecError::Cancelled.into());
            }

            let workspace = discover_workspace(
                workspace_root,
                &DiscoverOptions {
                    all_features: true,
                    ..DiscoverOptions::default()
                },
            )?;
            if cancel.is_cancelled() {
                return Err(ExecError::Cancelled.into());
            }

            let mut targets: Vec<RewriteTargetRoot> = Vec::new();
            for member in &workspace.members {
                for target in &member.targets {
                    targets.push(RewriteTargetRoot {
                        package_name: member.name.clone(),
                        root_file: target.rel_path.clone(),
                    });
                }
            }

            let output_dir =
                WorkspaceRelPath::try_from(DEFAULT_OUTPUT_DIR).map_err(TurtlesError::from)?;
            let telemetry_cfg = TelemetryConfig {
                workspace_root: workspace_root.to_path_buf(),
                output_dir,
                deployment_env,
                verbosity,
                enable_stderr: enable_stderr_telemetry,
            };
            let guard = ActiveTelemetryGuard::init(&telemetry_cfg, telemetry_mode)?;

            let result = {
                let root_span = tracing::info_span!(
                    "cli.equivalent_prune",
                    "otel.kind" = "server",
                    command = "equivalent",
                    subcommand = "prune",
                );
                let _entered = root_span.enter();
                guard
                    .instruments()
                    .cli_invocations_total
                    .add(1, &[KeyValue::new("command", "equivalent_prune")]);
                tracing::info!(
                    command = "equivalent",
                    subcommand = "prune",
                    stage = "stage1_initialized",
                    "stage1 telemetry initialized"
                );

                let scan = scan_workspace_active_sites(
                    &workspace.root,
                    &targets,
                    &WorkspaceRewriteConfig::default(),
                )?;
                if cancel.is_cancelled() {
                    return Err(ExecError::Cancelled.into());
                }

                let (pruned_count, remaining_count) = match existing_ledger {
                    Some(mut ledger) => {
                        let pruned = {
                            let prune_span = tracing::info_span!(
                                "ledger.prune_stale",
                                "otel.kind" = "internal",
                                pruned_count = tracing::field::Empty,
                                count = tracing::field::Empty,
                            );
                            let _p = prune_span.enter();
                            let pruned = ledger.prune_against(&scan.fingerprints);
                            prune_span.record("pruned_count", pruned as u64);
                            prune_span.record("count", ledger.entries.len() as u64);
                            pruned
                        };
                        if cancel.is_cancelled() {
                            return Err(ExecError::Cancelled.into());
                        }
                        write_equivalents_ledger_atomic(workspace_root, &default_rel, &ledger)?;
                        (pruned, ledger.entries.len())
                    }
                    None => {
                        let prune_span = tracing::info_span!(
                            "ledger.prune_stale",
                            "otel.kind" = "internal",
                            pruned_count = 0_u64,
                            count = 0_u64,
                        );
                        let _p = prune_span.enter();
                        (0, 0)
                    }
                };

                tracing::info!(
                    command = "equivalent",
                    subcommand = "prune",
                    stage = "ledger_pruned",
                    pruned_count = pruned_count as u64,
                    count = remaining_count as u64,
                    "pruned stale entries from equivalents ledger"
                );
                Ok(ExitCode::Success)
            };

            guard.shutdown();
            result
        }
    }
}
