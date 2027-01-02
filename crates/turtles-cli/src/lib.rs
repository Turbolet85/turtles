#![forbid(unsafe_code)]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod cli_error;
mod commands;
pub mod pipeline;
mod pipeline_partial_warm;
pub mod signal;
pub mod stand;
pub mod telemetry;

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::panic::PanicHookInfo;
use std::path::{Path, PathBuf};

use clap::Parser;
use clap::error::ErrorKind as ClapErrorKind;
use turtles_exec::{CancellationToken, ExecError};
use turtles_model::{ExitCode, TurtlesError, sanitize_diagnostic_with_paths, scrub_host_path};
use turtles_report::ReportError;
use turtles_rewrite::RewriteError;

pub use cli_error::{MAX_STDERR_LINE_BYTES, format_clap_error, format_sanitized_error};
pub use commands::{
    Cli, CliOutputFormat, Command, EquivalentArgs, EquivalentCommand, FeatureListArg, InDiffArg,
    MergeArgs, OperatorFamilyListArg, RunArgs, strip_cargo_subcommand_arg,
};
pub use signal::SignalCancellationGuard;
pub use telemetry::{
    DIAGNOSTICS_FILENAME, DeploymentEnvironment, ScopedTelemetryGuard, TelemetryConfig,
    TelemetryGuard, TelemetryInstruments, init_stage1_global, init_stage1_scoped,
    install_stage0_panic_hook, record_pre_init_input_rejected,
};

pub fn format_sanitized_panic_payload(
    payload: &str,
    location_file: Option<&str>,
    location_line: Option<u32>,
    workspace_root: Option<&Path>,
) -> String {
    let rendered = match (location_file, location_line, workspace_root) {
        (Some(file), Some(line), Some(root)) => {
            let scrubbed_file = scrub_host_path(Path::new(file), root);
            format!("turtles: internal panic at {scrubbed_file}:{line}: {payload}")
        }
        _ => format!("turtles: internal panic: {payload}"),
    };

    sanitize_diagnostic_with_paths(&rendered, workspace_root, MAX_STDERR_LINE_BYTES)
}

pub fn format_sanitized_panic(info: &PanicHookInfo<'_>, workspace_root: Option<&Path>) -> String {
    let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
        *s
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.as_str()
    } else {
        "non-string panic payload"
    };

    let (file, line) = match info.location() {
        Some(loc) => (Some(loc.file()), Some(loc.line())),
        None => (None, None),
    };
    format_sanitized_panic_payload(payload, file, line, workspace_root)
}

pub fn install_sanitizing_panic_hook() {
    install_stage0_panic_hook();
}

pub fn map_error_to_exit_code(err: &anyhow::Error) -> ExitCode {
    if let Some(model_err) = err.downcast_ref::<TurtlesError>() {
        return model_err.exit_code();
    }
    if let Some(rewrite_err) = err.downcast_ref::<RewriteError>() {
        return rewrite_err.exit_code();
    }
    if let Some(exec_err) = err.downcast_ref::<ExecError>() {
        return exec_err.exit_code();
    }
    if let Some(report_err) = err.downcast_ref::<ReportError>() {
        return report_err.exit_code();
    }
    ExitCode::InternalOrUsageError
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum TelemetryInitMode {
    Global,
    Scoped,
}

pub(crate) enum ActiveTelemetryGuard {
    Global(TelemetryGuard),
    Scoped(ScopedTelemetryGuard),
}

impl ActiveTelemetryGuard {
    pub(crate) fn init(cfg: &TelemetryConfig, mode: TelemetryInitMode) -> anyhow::Result<Self> {
        match mode {
            TelemetryInitMode::Global => Ok(Self::Global(
                init_stage1_global(cfg).map_err(TurtlesError::from)?,
            )),
            TelemetryInitMode::Scoped => Ok(Self::Scoped(
                init_stage1_scoped(cfg).map_err(TurtlesError::from)?,
            )),
        }
    }

    pub(crate) fn instruments(&self) -> &TelemetryInstruments {
        match self {
            Self::Global(g) => g.instruments(),
            Self::Scoped(g) => g.instruments(),
        }
    }

    pub(crate) fn meter(&self, name: &'static str) -> opentelemetry::metrics::Meter {
        match self {
            Self::Global(g) => g.meter(name),
            Self::Scoped(g) => g.meter(name),
        }
    }

    pub(crate) fn shutdown(self) {
        match self {
            Self::Global(g) => g.shutdown(),
            Self::Scoped(g) => g.shutdown(),
        }
    }
}

pub fn run_from_args<I, T>(
    args: I,
    workspace_root: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cancel = CancellationToken::new();
    run_from_args_with_cancel(args, workspace_root, stdout, stderr, &cancel)
}

pub fn run_from_args_with_cancel<I, T>(
    args: I,
    workspace_root: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    cancel: &CancellationToken,
) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut empty = io::empty();
    run_from_args_with_io(args, workspace_root, &mut empty, stdout, stderr, cancel)
}

pub fn run_from_args_with_io<I, T>(
    args: I,
    workspace_root: &Path,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    cancel: &CancellationToken,
) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    run_from_args_with_mode(
        args,
        workspace_root,
        stdin,
        stdout,
        stderr,
        TelemetryInitMode::Scoped,
        false,
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_from_args_with_mode<I, T>(
    args: I,
    workspace_root: &Path,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    telemetry_mode: TelemetryInitMode,
    enable_stderr_telemetry: bool,
    cancel: &CancellationToken,
) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(clap_err) => {
            if matches!(
                clap_err.kind(),
                ClapErrorKind::DisplayHelp | ClapErrorKind::DisplayVersion
            ) {
                let _ = write!(stdout, "{}", clap_err.render());
                return ExitCode::Success;
            }
            record_pre_init_input_rejected("invalid_flag");
            let rendered = format_clap_error(clap_err, Some(workspace_root));
            let _ = writeln!(stderr, "{rendered}");
            return ExitCode::InternalOrUsageError;
        }
    };

    match execute_command(
        cli,
        workspace_root,
        stdin,
        stdout,
        stderr,
        telemetry_mode,
        enable_stderr_telemetry,
        cancel,
    ) {
        Ok(code) => code,
        Err(err) => {
            let line = format_sanitized_error(&err, Some(workspace_root));
            let _ = writeln!(stderr, "{line}");
            map_error_to_exit_code(&err)
        }
    }
}

fn current_workspace_root() -> PathBuf {
    match std::env::current_dir() {
        Ok(dir) => dir,
        Err(_) => PathBuf::from("."),
    }
}

pub fn run_from_env() -> ExitCode {
    install_sanitizing_panic_hook();
    let cancel = CancellationToken::new();
    let _signal_guard = SignalCancellationGuard::install(cancel.clone());
    let workspace_root = current_workspace_root();
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr();
    run_from_args_with_mode(
        std::env::args_os(),
        &workspace_root,
        &mut stdin,
        &mut stdout,
        &mut stderr,
        TelemetryInitMode::Global,
        true,
        &cancel,
    )
}

pub fn run_cargo_subcommand_from_env() -> ExitCode {
    install_sanitizing_panic_hook();
    let cancel = CancellationToken::new();
    let _signal_guard = SignalCancellationGuard::install(cancel.clone());
    let args = strip_cargo_subcommand_arg(std::env::args_os().collect());
    let workspace_root = current_workspace_root();
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr();
    run_from_args_with_mode(
        args,
        &workspace_root,
        &mut stdin,
        &mut stdout,
        &mut stderr,
        TelemetryInitMode::Global,
        true,
        &cancel,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_command(
    cli: Cli,
    workspace_root: &Path,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    telemetry_mode: TelemetryInitMode,
    enable_stderr_telemetry: bool,
    cancel: &CancellationToken,
) -> anyhow::Result<ExitCode> {
    let Cli {
        verbosity,
        deployment_env,
        command,
    } = cli;

    match command {
        Command::Run(args) => commands::execute_run(
            *args,
            workspace_root,
            stdin,
            stdout,
            stderr,
            verbosity,
            deployment_env,
            telemetry_mode,
            enable_stderr_telemetry,
            cancel,
        ),
        Command::Equivalent(args) => commands::execute_equivalent(
            args,
            workspace_root,
            verbosity,
            deployment_env,
            telemetry_mode,
            enable_stderr_telemetry,
            cancel,
        ),
        Command::Merge(args) => commands::execute_merge(
            args,
            workspace_root,
            stdout,
            verbosity,
            deployment_env,
            telemetry_mode,
            enable_stderr_telemetry,
        ),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::path::Path;

    use turtles_exec::ExecError;
    use turtles_model::{
        BaselineFailureError, BaselineSummary, ConfigError, DeclinedError, ExcludedTargetsSummary,
        ExecutionMode, ExitCode, Fingerprint, FlakyBaselineError, MutantId, OutcomeRecord,
        Rfc3339Utc, RunReport, RunScope, ShardSpec, SkipsByCategory, TimeoutError, TurtlesError,
        UnviableBuildError, Verdict, VerdictSummary, WorkspaceRelPath, compute_viable_set_digest,
    };
    use turtles_report::ReportError;
    use turtles_rewrite::RewriteError;

    use super::{
        MAX_STDERR_LINE_BYTES, format_sanitized_error, format_sanitized_panic_payload,
        map_error_to_exit_code, run_from_args, run_from_args_with_io,
    };

    #[test]
    fn maps_errors_across_l1_and_all_l2_crates_to_deterministic_exit_codes() {
        let model_cfg = anyhow::Error::new(TurtlesError::from(ConfigError::InvalidUtf8));
        assert_eq!(
            map_error_to_exit_code(&model_cfg),
            ExitCode::InternalOrUsageError
        );

        let model_missed = anyhow::Error::new(TurtlesError::MissedMutants {
            missed: 2,
            no_coverage: 1,
        });
        assert_eq!(
            map_error_to_exit_code(&model_missed),
            ExitCode::MissedMutant
        );

        let rewrite_err =
            anyhow::Error::new(RewriteError::DelimiterNestingExceeded { max_depth: 128 });
        assert_eq!(
            map_error_to_exit_code(&rewrite_err),
            ExitCode::InternalOrUsageError
        );

        let exec_baseline =
            anyhow::Error::new(ExecError::from(BaselineFailureError::new("failed")));
        assert_eq!(
            map_error_to_exit_code(&exec_baseline),
            ExitCode::BaselineFailure
        );

        let exec_flaky = anyhow::Error::new(ExecError::from(FlakyBaselineError::new("flaky")));
        assert_eq!(
            map_error_to_exit_code(&exec_flaky),
            ExitCode::BaselineFailure
        );

        let exec_unviable = anyhow::Error::new(ExecError::from(UnviableBuildError {
            detail: "compile".to_owned(),
        }));
        assert_eq!(
            map_error_to_exit_code(&exec_unviable),
            ExitCode::InternalOrUsageError
        );

        let model_declined = anyhow::Error::new(TurtlesError::from(DeclinedError {
            detail: "policy".to_owned(),
        }));
        assert_eq!(map_error_to_exit_code(&model_declined), ExitCode::Declined);

        let exec_timeout = anyhow::Error::new(ExecError::from(TimeoutError {
            detail: "timed out".to_owned(),
        }));
        assert_eq!(map_error_to_exit_code(&exec_timeout), ExitCode::Timeout);

        let report_err = anyhow::Error::new(ReportError::InputTooLarge { limit_bytes: 1024 });
        assert_eq!(
            map_error_to_exit_code(&report_err),
            ExitCode::InternalOrUsageError
        );
        assert_eq!(
            map_error_to_exit_code(&anyhow::anyhow!("generic")),
            ExitCode::InternalOrUsageError
        );
    }

    #[test]
    fn formats_errors_without_ansi_external_paths_or_overlong_lines() {
        let root = Path::new("/work/repo");
        let err = anyhow::anyhow!(
            "\x1b[31mfailed\x1b[0m reading /home/secret/creds.pem {}",
            "X".repeat(400)
        );
        let formatted = format_sanitized_error(&err, Some(root));
        assert!(formatted.len() <= MAX_STDERR_LINE_BYTES);
        assert!(!formatted.contains('\x1b'));
        assert!(!formatted.contains("/home/secret/creds.pem"));
        assert!(formatted.contains("<external-path>"));
    }

    #[test]
    fn formats_panic_payload_without_ansi_osc_or_external_host_paths() {
        let root = Path::new("/work/repo");
        let dirty = "\x1b[31mboom\x1b[0m \x1b]8;;https://evil.test\x07click\x1b]8;;\x07 /home/alice/secret.p12";
        let formatted = format_sanitized_panic_payload(
            dirty,
            Some("/home/alice/outside.rs"),
            Some(42),
            Some(root),
        );
        assert!(formatted.len() <= MAX_STDERR_LINE_BYTES);
        assert!(!formatted.contains('\x1b'));
        assert!(!formatted.contains('\x07'));
        assert!(!formatted.contains("/home/alice"));
        assert!(formatted.contains("<external-path>"));

        let no_loc = format_sanitized_panic_payload("plain panic", None, None, None);
        assert_eq!(no_loc, "turtles: internal panic: plain panic");
    }

    #[test]
    fn cli_parsers_run_from_args_equivalent_merge_and_config_loading() {
        let valid_fp = "a".repeat(64);
        let ws = tempfile::tempdir().unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();

        // --help and --version succeed to stdout with zero stderr
        assert_eq!(
            run_from_args(["turtles", "--help"], ws.path(), &mut out, &mut err),
            ExitCode::Success
        );
        assert!(!out.is_empty() && err.is_empty());

        out.clear();
        assert_eq!(
            run_from_args(["turtles", "--version"], ws.path(), &mut out, &mut err),
            ExitCode::Success
        );
        assert!(String::from_utf8_lossy(&out).starts_with("turtles "));
        assert!(err.is_empty());

        // Unknown flag fails closed with exit 1 and sanitized stderr
        out.clear();
        assert_eq!(
            run_from_args(["turtles", "--unknown"], ws.path(), &mut out, &mut err),
            ExitCode::InternalOrUsageError
        );
        assert!(out.is_empty() && !err.is_empty());

        // `run` without Cargo.toml fails closed
        err.clear();
        assert_eq!(
            run_from_args(["turtles", "run"], ws.path(), &mut out, &mut err),
            ExitCode::InternalOrUsageError
        );
        assert!(String::from_utf8_lossy(&err).contains("workspace discovery failed"));

        // Invalid --max-prune-iterations bounds fail closed in Stage 0 before workspace discovery.
        for bad in ["0", "129"] {
            err.clear();
            assert_eq!(
                run_from_args(
                    ["turtles", "run", "--max-prune-iterations", bad],
                    ws.path(),
                    &mut out,
                    &mut err
                ),
                ExitCode::InternalOrUsageError
            );
            assert!(String::from_utf8_lossy(&err).contains("max_prune_iterations"));
        }

        fs::write(ws.path().join("custom.toml"), "schema_version = 1\n").unwrap();
        err.clear();
        assert_eq!(
            run_from_args(
                ["turtles", "run", "--config", "custom.toml"],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::InternalOrUsageError
        );

        // `equivalent mark` succeeds atomically with zero stdout; `equivalent prune` fails closed
        // without Cargo.toml; malformed ledger fails closed on both.
        out.clear();
        err.clear();
        assert_eq!(
            run_from_args(
                [
                    "turtles",
                    "equivalent",
                    "mark",
                    "--fingerprint",
                    &valid_fp,
                    "--reason",
                    "equivalent",
                    "--file",
                    "src/lib.rs",
                    "--package",
                    "demo",
                    "--operator",
                    "+",
                ],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::Success
        );
        assert!(out.is_empty());
        assert!(err.is_empty());
        assert!(ws.path().join(".turtles/equivalents.toml").is_file());

        // Invalid reason (empty / control chars) fails closed exit 1.
        err.clear();
        assert_eq!(
            run_from_args(
                [
                    "turtles",
                    "equivalent",
                    "mark",
                    "--fingerprint",
                    &valid_fp,
                    "--reason",
                    "   ",
                ],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::InternalOrUsageError
        );
        assert!(String::from_utf8_lossy(&err).contains("entries.reason"));

        err.clear();
        assert_eq!(
            run_from_args(
                ["turtles", "equivalent", "prune", "--max-iterations", "0"],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::InternalOrUsageError
        );
        assert!(String::from_utf8_lossy(&err).contains("max_iterations"));

        err.clear();
        assert_eq!(
            run_from_args(
                ["turtles", "equivalent", "prune", "--max-iterations", "4"],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::InternalOrUsageError
        );
        assert!(String::from_utf8_lossy(&err).contains("workspace discovery failed"));

        fs::write(ws.path().join(".turtles/equivalents.toml"), "bad = [toml").unwrap();
        err.clear();
        assert_eq!(
            run_from_args(
                ["turtles", "equivalent", "prune"],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::InternalOrUsageError
        );
        assert!(String::from_utf8_lossy(&err).contains("configuration parse failed"));

        // Malformed --in-diff on stdin fails closed pre-init exit 1.
        let mut bad_diff = std::io::Cursor::new(b"not a unified diff\n");
        let cancel = turtles_exec::CancellationToken::new();
        err.clear();
        assert_eq!(
            run_from_args_with_io(
                ["turtles", "run", "--in-diff", "-"],
                ws.path(),
                &mut bad_diff,
                &mut out,
                &mut err,
                &cancel
            ),
            ExitCode::InternalOrUsageError
        );
        assert!(
            String::from_utf8_lossy(&err).contains("configuration parse failed")
                || String::from_utf8_lossy(&err).contains("invalid unified diff")
        );
        fs::remove_file(ws.path().join(".turtles/equivalents.toml")).unwrap();
        let mut bad_diff2 = std::io::Cursor::new(b"not a unified diff\n");
        err.clear();
        assert_eq!(
            run_from_args_with_io(
                ["turtles", "run", "--in-diff", "-"],
                ws.path(),
                &mut bad_diff2,
                &mut out,
                &mut err,
                &cancel
            ),
            ExitCode::InternalOrUsageError
        );
        assert!(String::from_utf8_lossy(&err).contains("invalid unified diff"));

        // Invalid --max-mutants 0 fails closed pre-init exit 1.
        err.clear();
        assert_eq!(
            run_from_args(
                ["turtles", "run", "--max-mutants", "0"],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::InternalOrUsageError
        );
        assert!(String::from_utf8_lossy(&err).contains("max_mutants"));

        // `merge` with unsharded report (must abort without creating output), valid sharded pair,
        // --output-dir, --output sibling outcomes.jsonl, self-collision, flag conflict, and invalid JSON.
        let unsharded_report = RunReport {
            schema_version: turtles_model::REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::try_from("2026-12-02T12:00:00Z").unwrap(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code: ExitCode::Success,
            baseline: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 1,
                failed_tests: vec![],
                excluded_flaky_tests: vec![],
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
            equivalent_ids: vec![],
            operator_set_digest: None,
            skip_rule_version: None,
            const_fallback: turtles_model::ConstFallbackSummary::default(),
            weak_mutation: turtles_model::WeakMutationSummary::default(),
            verification_gate: None,
        };
        fs::write(
            ws.path().join("shard1.json"),
            unsharded_report.to_json_pretty().unwrap(),
        )
        .unwrap();
        err.clear();
        assert_eq!(
            run_from_args(
                [
                    "turtles",
                    "merge",
                    "--input",
                    "shard1.json",
                    "--output",
                    "aborted_out/report.json"
                ],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::InternalOrUsageError
        );
        assert!(String::from_utf8_lossy(&err).contains("merge aborted"));
        assert!(!ws.path().join("aborted_out").exists());

        // --output and --output-dir conflict must fail closed at CLI parse stage.
        err.clear();
        assert_eq!(
            run_from_args(
                [
                    "turtles",
                    "merge",
                    "--input",
                    "shard1.json",
                    "--output",
                    "a/report.json",
                    "--output-dir",
                    "b"
                ],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::InternalOrUsageError
        );

        // --output outcomes.jsonl self-collision must fail closed with zero output created.
        err.clear();
        assert_eq!(
            run_from_args(
                [
                    "turtles",
                    "merge",
                    "--input",
                    "shard1.json",
                    "--output",
                    "collide/outcomes.jsonl"
                ],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::InternalOrUsageError
        );
        assert!(!ws.path().join("collide").exists());

        // Valid 2-shard merge via both --output-dir and --output <file> (with sibling outcomes.jsonl).
        let fp1 = Fingerprint::try_from("1".repeat(64)).unwrap();
        let fp2 = Fingerprint::try_from("2".repeat(64)).unwrap();
        let id1 = MutantId::try_from(1).unwrap();
        let id2 = MutantId::try_from(2).unwrap();
        let digest = compute_viable_set_digest([(id1, &fp1), (id2, &fp2)]);
        let o1 = OutcomeRecord {
            schema_version: turtles_model::OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(id1),
            fingerprint: fp1,
            cache_key: None,
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 1,
            column: Some(1),
            end_line: Some(1),
            end_column: Some(5),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: Some("a + b".to_owned()),
            enclosing_item_path: Some("add".to_owned()),
            verdict: Verdict::Caught,
            duration_ms: 5,
            killing_test: None,
            reaching_tests: Vec::new(),
            cached: false,
            status_reason: None,
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
        };
        let o2 = OutcomeRecord {
            schema_version: turtles_model::OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(id2),
            fingerprint: fp2,
            cache_key: None,
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 2,
            column: Some(1),
            end_line: Some(2),
            end_column: Some(5),
            operator: "-".to_owned(),
            replacement: "+".to_owned(),
            source_snippet: Some("a - b".to_owned()),
            enclosing_item_path: Some("sub".to_owned()),
            verdict: Verdict::Missed,
            duration_ms: 6,
            killing_test: None,
            reaching_tests: Vec::new(),
            cached: false,
            status_reason: None,
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
        };
        let s1 = RunReport {
            exit_code: ExitCode::Success,
            scope: RunScope {
                shard: Some(ShardSpec::new(1, 2).unwrap()),
                shard_viable_total: Some(2),
                shard_set_digest: Some(digest.clone()),
                ..unsharded_report.scope.clone()
            },
            verdicts: VerdictSummary {
                caught: 1,
                ..VerdictSummary::default()
            },
            total: 1,
            mutation_score: Some(100.0),
            killed_including_timeout: Some(100.0),
            caught_over_tested: Some(100.0),
            ..unsharded_report.clone()
        };
        let s2 = RunReport {
            exit_code: ExitCode::MissedMutant,
            scope: RunScope {
                shard: Some(ShardSpec::new(2, 2).unwrap()),
                shard_viable_total: Some(2),
                shard_set_digest: Some(digest),
                ..unsharded_report.scope.clone()
            },
            verdicts: VerdictSummary {
                missed: 1,
                ..VerdictSummary::default()
            },
            total: 1,
            mutation_score: Some(0.0),
            killed_including_timeout: Some(0.0),
            caught_over_tested: Some(0.0),
            ..unsharded_report
        };
        turtles_report::write_run_artifacts_atomic(
            ws.path(),
            &WorkspaceRelPath::try_from("s1").unwrap(),
            &s1,
            &[o1],
        )
        .unwrap();
        turtles_report::write_run_artifacts_atomic(
            ws.path(),
            &WorkspaceRelPath::try_from("s2").unwrap(),
            &s2,
            &[o2],
        )
        .unwrap();

        out.clear();
        err.clear();
        assert_eq!(
            run_from_args(
                [
                    "turtles",
                    "merge",
                    "--input",
                    "s2",
                    "--input",
                    "s1",
                    "--output-dir",
                    "merged_dir"
                ],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::MissedMutant
        );
        assert!(out.is_empty());
        assert!(ws.path().join("merged_dir/report.json").is_file());
        assert!(ws.path().join("merged_dir/outcomes.jsonl").is_file());
        assert!(ws.path().join("merged_dir/diagnostics.jsonl").is_file());

        out.clear();
        err.clear();
        assert_eq!(
            run_from_args(
                [
                    "turtles",
                    "merge",
                    "--input",
                    "s1/report.json",
                    "--input",
                    "s2/report.json",
                    "--output",
                    "merged_file/custom.json"
                ],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::MissedMutant
        );
        assert!(out.is_empty());
        assert!(ws.path().join("merged_file/custom.json").is_file());
        assert!(ws.path().join("merged_file/outcomes.jsonl").is_file());

        // Default output dir (`target/turtles`)
        out.clear();
        err.clear();
        assert_eq!(
            run_from_args(
                ["turtles", "merge", "--input", "s1", "--input", "s2"],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::MissedMutant
        );
        assert!(ws.path().join("target/turtles/report.json").is_file());

        fs::write(ws.path().join("bad.json"), "{invalid").unwrap();
        err.clear();
        assert_eq!(
            run_from_args(
                ["turtles", "merge", "--input", "bad.json"],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::InternalOrUsageError
        );
        assert!(String::from_utf8_lossy(&err).contains("schema parse failed"));

        // Merge with --export-v2, --export-cargo-mutants-diff, and --format human|json.
        out.clear();
        err.clear();
        assert_eq!(
            run_from_args(
                [
                    "turtles",
                    "merge",
                    "--input",
                    "s1",
                    "--input",
                    "s2",
                    "--output-dir",
                    "merged_exports",
                    "--export-v2",
                    "exports/merged.v2.json",
                    "--export-cargo-mutants-diff",
                    "exports/merged.cm.json",
                    "--format",
                    "human",
                ],
                ws.path(),
                &mut out,
                &mut err
            ),
            ExitCode::MissedMutant
        );
        assert!(String::from_utf8_lossy(&out).contains("turtles mutation report"));
        assert!(ws.path().join("exports/merged.v2.json").is_file());
        assert!(ws.path().join("exports/merged.cm.json").is_file());

        // Prior report.json fallback detects schema_version_changed when cache snapshot is absent.
        let fallback_ws = tempfile::tempdir().unwrap();
        fs::create_dir_all(fallback_ws.path().join("target/turtles")).unwrap();
        fs::write(
            fallback_ws.path().join("target/turtles/report.json"),
            r#"{"schema_version": 1}"#,
        )
        .unwrap();
        let resolved_default = turtles_model::ResolvedRunConfig::resolve(
            None,
            &turtles_model::CliConfigOverrides::default(),
        )
        .unwrap();
        let (detected_break, _snap) = super::pipeline::resolve_score_series_break(
            fallback_ws.path(),
            &resolved_default,
            None,
        )
        .unwrap();
        let detected =
            detected_break.expect("expected schema_version_changed break from prior report");
        assert!(
            detected
                .reasons
                .contains(&turtles_model::ScoreSeriesBreakReason::SchemaVersionChanged)
        );
    }
}
