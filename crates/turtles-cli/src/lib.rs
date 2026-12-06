#![forbid(unsafe_code)]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod cli_error;
pub mod pipeline;
pub mod signal;
pub mod stand;
pub mod telemetry;

use std::ffi::OsString;
use std::fs;
use std::io::{self, ErrorKind as IoErrorKind, Read, Write};
use std::panic::PanicHookInfo;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::error::ErrorKind as ClapErrorKind;
use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_verbosity_flag::{InfoLevel, Verbosity};
use opentelemetry::KeyValue;
use tracing::level_filters::LevelFilter;
use turtles_exec::{
    CacheMetrics, CancellationToken, DiscoverOptions, ExecError, ExecMetrics, ProgressSink,
    ProgressSnapshot, PruneMetrics, ScratchMetrics, discover_workspace,
};
use turtles_model::{
    CliConfigOverrides, ConfigError, DEFAULT_EQUIVALENTS_REL_PATH, DEFAULT_OUTPUT_DIR,
    EquivalentEntry, EquivalentsLedger, ExcludeFilePattern, ExcludeRegexPattern, ExitCode,
    Fingerprint, FramedHasher, OutcomeRecord, PathContainmentError, ProjectConfig,
    ResolvedRunConfig, Rfc3339Utc, RunReport, ShardSpec, TestFilterPattern, TimeoutMultiplier,
    TurtlesError, Verdict, WorkspaceRelPath, open_confined_readonly,
    sanitize_diagnostic_with_paths, scrub_host_path, validate_confined_dir_root,
    validate_exclude_file_confinement, validate_no_symlink_components, validate_package_name,
};
use turtles_report::{
    MergeOutputPaths, ReportError, ReportMetrics, RunSummaryMetrics, build_cargo_mutants_diff,
    build_v2_report, persist_merged_shards, prepare_merged_shards,
    read_optional_equivalents_ledger, render_human_preview, render_human_report_with_summary,
    render_json_preview, render_json_report, write_cargo_mutants_diff_atomic,
    write_equivalents_ledger_atomic, write_v2_export_atomic,
};
use turtles_rewrite::{
    DiffScope, RewriteError, RewriteMetrics, RewriteTargetRoot, WorkspaceRewriteConfig,
    scan_workspace_active_sites,
};

pub use cli_error::{MAX_STDERR_LINE_BYTES, format_clap_error, format_sanitized_error};
pub use signal::SignalCancellationGuard;
pub use telemetry::{
    DIAGNOSTICS_FILENAME, DeploymentEnvironment, ScopedTelemetryGuard, TelemetryConfig,
    TelemetryGuard, TelemetryInstruments, init_stage1_global, init_stage1_scoped,
    install_stage0_panic_hook,
};

const DEFAULT_CONFIG_REL_PATH: &str = ".turtles.toml";

#[derive(Debug, Parser)]
#[command(name = "turtles", version, about = "Fast Rust mutation testing")]
pub struct Cli {
    #[command(flatten)]
    pub verbosity: Verbosity<InfoLevel>,

    /// Deployment environment tag attached to local telemetry identity
    #[arg(long, value_enum, default_value_t = DeploymentEnvironment::Local, global = true)]
    pub deployment_env: DeploymentEnvironment,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run mutation testing against the current Rust workspace
    Run(Box<RunArgs>),
    /// Manage the equivalent-mutant ledger
    Equivalent(EquivalentArgs),
    /// Merge sharded mutation reports
    Merge(MergeArgs),
}

/// Explicit stdout summary rendering format for `run` and `merge`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliOutputFormat {
    Human,
    Json,
}

/// Parsed `--in-diff` input source: either piped stdin (`-`) or a workspace-relative file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InDiffArg {
    Stdin,
    File(WorkspaceRelPath),
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Target one or more Cargo workspace packages by name (repeatable; overrides .turtles.toml)
    #[arg(short = 'p', long = "package", value_name = "PACKAGE", value_parser = parse_package_name)]
    pub package: Vec<String>,

    /// Target one or more workspace-relative Rust source files (repeatable; overrides .turtles.toml)
    #[arg(short = 'f', long = "file", value_name = "PATH", value_parser = parse_workspace_rel_path)]
    pub file: Vec<WorkspaceRelPath>,

    /// Exclude workspace-relative Rust source paths or globs (repeatable; overrides .turtles.toml)
    #[arg(long = "exclude-file", value_name = "GLOB", value_parser = parse_exclude_file_pattern)]
    pub exclude_file: Vec<ExcludeFilePattern>,

    /// Exclude mutant sites whose item/function path matches this linear-time regex (repeatable; overrides .turtles.toml)
    #[arg(long = "exclude-re", value_name = "REGEX", value_parser = parse_exclude_regex_pattern)]
    pub exclude_re: Vec<ExcludeRegexPattern>,

    /// Run only discovered tests matching this linear-time pattern (repeatable; overrides .turtles.toml)
    #[arg(long = "test", value_name = "PATTERN", value_parser = parse_test_filter_pattern)]
    pub test: Vec<TestFilterPattern>,

    /// Exclude discovered tests matching this linear-time pattern (repeatable; overrides .turtles.toml)
    #[arg(long = "exclude-test", value_name = "PATTERN", value_parser = parse_test_filter_pattern)]
    pub exclude_test: Vec<TestFilterPattern>,

    /// List in-scope files, exclusions, and candidate mutant sites without building or writing to disk
    #[arg(long = "list")]
    pub list: bool,

    /// Preview scope, exclusions, and candidate mutant sites without building or writing to disk
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// Shard specification in '<index>/<total>' form (1-indexed)
    #[arg(long, value_parser = parse_shard_spec)]
    pub shard: Option<ShardSpec>,

    /// Positive finite multiplier applied to baseline test duration
    #[arg(long, value_parser = parse_timeout_multiplier)]
    pub timeout_multiplier: Option<TimeoutMultiplier>,

    /// Minimum per-mutant timeout in milliseconds
    #[arg(long)]
    pub min_timeout_ms: Option<u64>,

    /// Maximum single-build pruning iterations (1..=128)
    #[arg(long)]
    pub max_prune_iterations: Option<u32>,

    /// Maximum in-scope candidate mutants before declining pre-splice (exit 5)
    #[arg(long)]
    pub max_mutants: Option<u32>,

    /// Unified diff file path relative to workspace root, or '-' to read from stdin
    #[arg(long, value_parser = parse_in_diff_arg)]
    pub in_diff: Option<InDiffArg>,

    /// Opt in to retrying failing baseline tests once to exclude flaky tests
    #[arg(long)]
    pub exclude_flaky: bool,

    /// Opt in to mutating inside unsafe blocks and non-const unsafe functions
    #[arg(long)]
    pub allow_unsafe: bool,

    /// Maximum parallel worker count
    #[arg(short, long)]
    pub jobs: Option<u32>,

    /// Workspace-relative directory for verdict cache shards
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub cache_dir: Option<WorkspaceRelPath>,

    /// Workspace-relative directory for reports and outcomes
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub output_dir: Option<WorkspaceRelPath>,

    /// Workspace-relative path to a turtles configuration file
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub config: Option<WorkspaceRelPath>,

    /// Optional stdout summary format (omitted keeps stdout strictly empty)
    #[arg(long, value_enum)]
    pub format: Option<CliOutputFormat>,

    /// Workspace-relative destination path for mutation-testing-report-schema v2.0 JSON export
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub export_v2: Option<WorkspaceRelPath>,

    /// Workspace-relative destination path for cargo-mutants v27.1.0 diff-adapter JSON export
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub export_cargo_mutants_diff: Option<WorkspaceRelPath>,
}

#[derive(Debug, Args)]
pub struct EquivalentArgs {
    #[command(subcommand)]
    pub command: EquivalentCommand,
}

#[derive(Debug, Subcommand)]
pub enum EquivalentCommand {
    /// Mark a mutant fingerprint as equivalent
    Mark {
        #[arg(long, value_parser = parse_fingerprint)]
        fingerprint: Fingerprint,
        #[arg(long)]
        reason: String,
        #[arg(long, value_parser = parse_workspace_rel_path)]
        file: Option<WorkspaceRelPath>,
        #[arg(long)]
        package: Option<String>,
        #[arg(long)]
        operator: Option<String>,
    },
    /// Prune stale entries from the equivalent-mutant ledger
    Prune {
        #[arg(long)]
        max_iterations: Option<u32>,
    },
}

#[derive(Debug, Args)]
pub struct MergeArgs {
    /// Workspace-relative shard directories or report.json files to merge
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub input: Vec<WorkspaceRelPath>,

    /// Workspace-relative output path for the merged report (writes sibling outcomes.jsonl)
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub output: Option<WorkspaceRelPath>,

    /// Workspace-relative output directory for merged report.json and outcomes.jsonl
    #[arg(long, value_parser = parse_workspace_rel_path, conflicts_with = "output")]
    pub output_dir: Option<WorkspaceRelPath>,

    /// Optional stdout summary format (omitted keeps stdout strictly empty)
    #[arg(long, value_enum)]
    pub format: Option<CliOutputFormat>,

    /// Workspace-relative destination path for mutation-testing-report-schema v2.0 JSON export
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub export_v2: Option<WorkspaceRelPath>,

    /// Workspace-relative destination path for cargo-mutants v27.1.0 diff-adapter JSON export
    #[arg(long, value_parser = parse_workspace_rel_path)]
    pub export_cargo_mutants_diff: Option<WorkspaceRelPath>,

    /// Optional workspace root used to populate files[path].source on --export-v2 during merge
    #[arg(long)]
    pub workspace_root: Option<PathBuf>,
}

fn parse_package_name(raw: &str) -> Result<String, String> {
    validate_package_name(raw)
        .map(|()| raw.to_owned())
        .map_err(|err| err.to_string())
}

fn parse_shard_spec(raw: &str) -> Result<ShardSpec, String> {
    match raw.parse::<ShardSpec>() {
        Ok(val) => Ok(val),
        Err(err) => Err(err.to_string()),
    }
}

fn parse_timeout_multiplier(raw: &str) -> Result<TimeoutMultiplier, String> {
    match raw.parse::<TimeoutMultiplier>() {
        Ok(val) => Ok(val),
        Err(err) => Err(err.to_string()),
    }
}

fn parse_workspace_rel_path(raw: &str) -> Result<WorkspaceRelPath, String> {
    match raw.parse::<WorkspaceRelPath>() {
        Ok(val) => Ok(val),
        Err(err) => Err(err.to_string()),
    }
}

fn parse_exclude_file_pattern(raw: &str) -> Result<ExcludeFilePattern, String> {
    raw.parse::<ExcludeFilePattern>()
        .map_err(|err| err.to_string())
}

fn parse_exclude_regex_pattern(raw: &str) -> Result<ExcludeRegexPattern, String> {
    raw.parse::<ExcludeRegexPattern>()
        .map_err(|err| err.to_string())
}

fn parse_test_filter_pattern(raw: &str) -> Result<TestFilterPattern, String> {
    raw.parse::<TestFilterPattern>()
        .map_err(|err| err.to_string())
}

fn parse_in_diff_arg(raw: &str) -> Result<InDiffArg, String> {
    if raw == "-" {
        return Ok(InDiffArg::Stdin);
    }
    parse_workspace_rel_path(raw).map(InDiffArg::File)
}

fn parse_fingerprint(raw: &str) -> Result<Fingerprint, String> {
    match raw.parse::<Fingerprint>() {
        Ok(val) => Ok(val),
        Err(err) => Err(err.to_string()),
    }
}

pub fn strip_cargo_subcommand_arg(mut args: Vec<OsString>) -> Vec<OsString> {
    if args.len() >= 2 && args[1] == "turtles" {
        args.remove(1);
    }
    args
}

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
enum TelemetryInitMode {
    Global,
    Scoped,
}

enum ActiveTelemetryGuard {
    Global(TelemetryGuard),
    Scoped(ScopedTelemetryGuard),
}

impl ActiveTelemetryGuard {
    fn init(cfg: &TelemetryConfig, mode: TelemetryInitMode) -> anyhow::Result<Self> {
        match mode {
            TelemetryInitMode::Global => Ok(Self::Global(
                init_stage1_global(cfg).map_err(TurtlesError::from)?,
            )),
            TelemetryInitMode::Scoped => Ok(Self::Scoped(
                init_stage1_scoped(cfg).map_err(TurtlesError::from)?,
            )),
        }
    }

    fn instruments(&self) -> &TelemetryInstruments {
        match self {
            Self::Global(g) => g.instruments(),
            Self::Scoped(g) => g.instruments(),
        }
    }

    fn meter(&self, name: &'static str) -> opentelemetry::metrics::Meter {
        match self {
            Self::Global(g) => g.meter(name),
            Self::Scoped(g) => g.meter(name),
        }
    }

    fn shutdown(self) {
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
        Command::Run(args) => execute_run(
            *args,
            workspace_root,
            stdin,
            stdout,
            verbosity,
            deployment_env,
            telemetry_mode,
            enable_stderr_telemetry,
            cancel,
        ),
        Command::Equivalent(args) => execute_equivalent(
            args,
            workspace_root,
            verbosity,
            deployment_env,
            telemetry_mode,
            enable_stderr_telemetry,
            cancel,
        ),
        Command::Merge(args) => execute_merge(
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

struct StderrProgressSink;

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

fn generate_run_id() -> String {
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

fn validate_cache_dir_confinement(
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

fn validate_export_target_confinement(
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

fn render_stdout_if_requested(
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

fn is_warm_cache_hit_run(artifacts: &pipeline::ShardedRunArtifacts) -> bool {
    artifacts.cache_hits > 0
        && !artifacts.outcomes.iter().any(|o| {
            !o.cached
                && matches!(
                    o.verdict,
                    Verdict::Caught | Verdict::Missed | Verdict::NoCoverage
                )
        })
}

#[allow(clippy::too_many_arguments)]
fn finalize_run_artifacts_and_emit(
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
    tracing::info!(
        command = "run",
        stage = "mutant_execution_completed",
        run_id = %run_id,
        execution_mode = "single_build_schemata",
        "scope.packages" = report_scope_pkgs.as_deref(),
        "scope.files" = report_scope_files.as_deref(),
        "scope.shard" = scope_shard.as_deref(),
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
        warm_fast_path,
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
        "run summary: prune_rounds={} build_duration_ms={} cache_hits={} cache_misses={}",
        artifacts.prune_rounds,
        artifacts.build_duration_ms,
        artifacts.cache_hits,
        artifacts.cache_misses,
    );
    Ok(artifacts.report.exit_code)
}

fn rejected_schema_artifact(err: &anyhow::Error) -> Option<&'static str> {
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

#[allow(clippy::too_many_arguments)]
fn execute_run(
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
                        field: "packages" | "test_filters",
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

fn execute_equivalent(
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

            let workspace = discover_workspace(workspace_root, &DiscoverOptions::default())?;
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

fn execute_merge(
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

fn load_optional_project_config(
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
    use std::ffi::OsString;
    use std::fs;
    use std::path::Path;

    use super::{
        MAX_STDERR_LINE_BYTES, format_sanitized_error, format_sanitized_panic_payload,
        load_optional_project_config, map_error_to_exit_code, parse_fingerprint, parse_shard_spec,
        parse_timeout_multiplier, parse_workspace_rel_path, run_from_args,
        strip_cargo_subcommand_arg,
    };
    use turtles_exec::ExecError;
    use turtles_model::{
        BaselineFailureError, BaselineSummary, ConfigError, DeclinedError, ExcludedTargetsSummary,
        ExecutionMode, ExitCode, Fingerprint, FlakyBaselineError, MutantId, OutcomeRecord,
        Rfc3339Utc, RunReport, RunScope, ShardSpec, SkipsByCategory, TimeoutError, TurtlesError,
        UnviableBuildError, Verdict, VerdictSummary, WorkspaceRelPath, compute_viable_set_digest,
    };
    use turtles_report::ReportError;
    use turtles_rewrite::RewriteError;

    #[test]
    fn strips_cargo_subcommand_arg_only_when_argv1_is_turtles() {
        let args = vec![
            OsString::from("cargo-turtles"),
            OsString::from("turtles"),
            OsString::from("--version"),
        ];
        assert_eq!(
            strip_cargo_subcommand_arg(args),
            vec![OsString::from("cargo-turtles"), OsString::from("--version")]
        );

        let direct = vec![OsString::from("cargo-turtles"), OsString::from("--version")];
        assert_eq!(strip_cargo_subcommand_arg(direct.clone()), direct);
    }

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
        assert_eq!(parse_fingerprint(&valid_fp).unwrap().as_str(), valid_fp);
        assert!(parse_fingerprint("not-hex").is_err());
        assert!(parse_shard_spec("1/2").is_ok());
        assert!(parse_shard_spec("0/2").is_err());
        assert!(parse_timeout_multiplier("2.0").is_ok());
        assert!(parse_timeout_multiplier("-1.0").is_err());
        assert!(parse_workspace_rel_path("src/lib.rs").is_ok());
        assert!(parse_workspace_rel_path("../escape").is_err());
        assert_eq!(
            map_error_to_exit_code(&anyhow::anyhow!("generic")),
            ExitCode::InternalOrUsageError
        );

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

        // `run` with no config, with default .turtles.toml, and with explicit --config
        assert!(
            load_optional_project_config(ws.path(), None)
                .unwrap()
                .is_none()
        );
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
        let missing_cfg = WorkspaceRelPath::try_from("missing.toml").unwrap();
        assert!(load_optional_project_config(ws.path(), Some(&missing_cfg)).is_err());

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
            super::run_from_args_with_io(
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
            super::run_from_args_with_io(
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
            schema_version: 2,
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
                files: vec![],
                exclude_files: vec![],
                exclude_re: vec![],
                test_filters: vec![],
                exclude_tests: vec![],
                diff_scoped: false,
            },
            verdicts: VerdictSummary::default(),
            total: 0,
            mutation_score: None,
            skips_by_category: SkipsByCategory::default(),
            excluded_targets: ExcludedTargetsSummary::default(),
            user_exclusions: turtles_model::UserExclusionSummary::default(),
            score_series_break: None,
            declined_reason: None,
            equivalent_ids: vec![],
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
            schema_version: 2,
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
        };
        let o2 = OutcomeRecord {
            schema_version: 2,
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

        // Export target confinement unit branches: existing regular file, existing directory,
        // non-directory parent, and Unix symlink traps.
        fs::create_dir_all(ws.path().join("export_dir")).unwrap();
        fs::write(ws.path().join("export_file"), "x").unwrap();
        assert!(
            super::validate_export_target_confinement(
                ws.path(),
                &WorkspaceRelPath::try_from("export_file").unwrap()
            )
            .is_ok()
        );
        assert!(matches!(
            super::validate_export_target_confinement(
                ws.path(),
                &WorkspaceRelPath::try_from("export_dir").unwrap()
            ),
            Err(turtles_model::PathContainmentError::NotAFile { .. })
        ));
        assert!(matches!(
            super::validate_export_target_confinement(
                ws.path(),
                &WorkspaceRelPath::try_from("export_file/child.json").unwrap()
            ),
            Err(turtles_model::PathContainmentError::NotADirectory { .. })
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            symlink(outside.path(), ws.path().join("sym_exp")).unwrap();
            assert!(matches!(
                super::validate_export_target_confinement(
                    ws.path(),
                    &WorkspaceRelPath::try_from("sym_exp/nested/out.json").unwrap()
                ),
                Err(turtles_model::PathContainmentError::SymlinkDetected { .. })
            ));
        }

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
                files: vec![],
                exclude_files: vec![],
                exclude_re: vec![],
                test_filters: vec![],
                exclude_tests: vec![],
                diff_scoped: false,
            },
            verdicts: VerdictSummary::default(),
            total: 0,
            mutation_score: None,
            skips_by_category: SkipsByCategory::default(),
            excluded_targets: ExcludedTargetsSummary::default(),
            user_exclusions: turtles_model::UserExclusionSummary::default(),
            score_series_break: None,
            declined_reason: None,
            equivalent_ids: Vec::new(),
        };

        // Cold run (cache_hits == 0) is not a warm run.
        let cold = super::pipeline::ShardedRunArtifacts {
            report: empty_report.clone(),
            outcomes: vec![make_outcome(Verdict::Caught, false)],
            cache_hits: 0,
            cache_misses: 1,
            prune_rounds: 0,
            build_duration_ms: 10,
            duration_ms: 10,
            total_viable: 1,
            selected_viable: 1,
        };
        assert!(!super::is_warm_cache_hit_run(&cold));

        // Partial warm run with a cache-eligible miss is not a 100%-hit warm run.
        let partial = super::pipeline::ShardedRunArtifacts {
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
            total_viable: 2,
            selected_viable: 2,
        };
        assert!(!super::is_warm_cache_hit_run(&partial));

        // 100%-hit warm run (including transient timeout / unviable / equivalent) qualifies.
        let warm = super::pipeline::ShardedRunArtifacts {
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
            total_viable: 3,
            selected_viable: 3,
        };
        assert!(super::is_warm_cache_hit_run(&warm));

        // rejected_schema_artifact covers every ReportError / TurtlesError / other arm.
        assert_eq!(
            super::rejected_schema_artifact(&anyhow::Error::new(ReportError::SchemaValidation {
                artifact: "score-series.json",
                detail: "bad".to_owned(),
            })),
            Some("score-series.json")
        );
        assert_eq!(
            super::rejected_schema_artifact(&anyhow::Error::new(ReportError::DepthLimitExceeded {
                artifact: "report.json",
                max_depth: 128,
            })),
            Some("report.json")
        );
        assert_eq!(
            super::rejected_schema_artifact(&anyhow::Error::new(ReportError::Config(
                ConfigError::InvalidUtf8
            ))),
            Some("config")
        );
        assert_eq!(
            super::rejected_schema_artifact(&anyhow::Error::new(ReportError::Schema(
                turtles_model::SchemaError::InvalidUtf8
            ))),
            Some("schema")
        );
        assert_eq!(
            super::rejected_schema_artifact(&anyhow::Error::new(ReportError::Io {
                detail: "io".to_owned(),
            })),
            None
        );
        assert_eq!(
            super::rejected_schema_artifact(&anyhow::Error::new(TurtlesError::Config(
                ConfigError::InvalidUtf8
            ))),
            Some("config")
        );
        assert_eq!(
            super::rejected_schema_artifact(&anyhow::Error::new(TurtlesError::Schema(
                turtles_model::SchemaError::InvalidUtf8
            ))),
            Some("schema")
        );
        assert_eq!(
            super::rejected_schema_artifact(&anyhow::Error::new(TurtlesError::MissedMutants {
                missed: 1,
                no_coverage: 0,
            })),
            None
        );
        assert_eq!(
            super::rejected_schema_artifact(&anyhow::Error::new(ExecError::Cancelled)),
            None
        );
    }
}
