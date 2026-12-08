//! Single-build `cargo test --workspace --no-run --message-format=json` compilation,
//! bounded JSON diagnostic parsing, 3-tier error-to-`MutantId` attribution, and
//! bounded iterative single-build pruning.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use cargo_metadata::Message;
use cargo_metadata::diagnostic::{Diagnostic, DiagnosticLevel, DiagnosticSpan};
use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Meter};
use tracing::{error, info, info_span};
use turtles_model::{
    AttributionSpan, ConfigError, DEFAULT_MAX_DIAGNOSTIC_BYTES, DEFAULT_MAX_PRUNE_ITERATIONS,
    MAX_BUILD_STDERR_BYTES, MAX_BUILD_STDOUT_BYTES, MAX_CARGO_MESSAGE_LINE_BYTES,
    MAX_PRUNE_ITERATIONS, MutantId, MutantSpanKind, PruneResplicer, TurtlesError,
    UnviableBuildError, WorkspaceAttributionMap, WorkspaceRelPath, sanitize_diagnostic_with_paths,
};

use crate::ipc::{MUTANT_ID_ENV, REACH_OUT_ENV, STRIPPED_OTEL_ENV_VARS};
use crate::process::{IsolatedCommandSpec, run_isolated_command};
use crate::scratch::ScratchWorkspace;
use crate::workspace::lexical_relative;
use crate::{CancellationToken, ExecError};

const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 600;

/// Configuration for the iterative single-build pruning loop.
#[derive(Debug, Clone)]
pub struct PruneConfig {
    pub max_prune_iterations: u32,
    pub build_timeout: Duration,
    pub cargo_path: Option<PathBuf>,
    pub offline: bool,
    pub locked: bool,
    pub packages: Vec<String>,
    pub features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
}

impl Default for PruneConfig {
    fn default() -> Self {
        Self {
            max_prune_iterations: DEFAULT_MAX_PRUNE_ITERATIONS,
            build_timeout: Duration::from_secs(DEFAULT_BUILD_TIMEOUT_SECS),
            cargo_path: None,
            offline: true,
            locked: false,
            packages: Vec::new(),
            features: Vec::new(),
            all_features: false,
            no_default_features: false,
        }
    }
}

/// Request parameters passed to [`CargoBuildRunner::run_build_no_run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoBuildRequest {
    pub scratch_workspace_root: PathBuf,
    pub cargo_target_dir: PathBuf,
    pub cargo_path: Option<PathBuf>,
    pub offline: bool,
    pub locked: bool,
    pub timeout: Duration,
    pub packages: Vec<String>,
    pub features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
}

/// Raw output from a single `cargo test --workspace --no-run --message-format=json` build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoBuildOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub output_limit_exceeded: Option<&'static str>,
}

/// Test binary compiled by `cargo test --workspace --no-run --message-format=json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledTestBinary {
    pub package_id: String,
    pub manifest_path: PathBuf,
    pub target_name: String,
    pub target_kinds: Vec<String>,
    pub executable: PathBuf,
}

/// Parsed Cargo JSON build messages: compiler error diagnostics and compiled test binaries.
#[derive(Debug, Clone)]
pub struct ParsedCargoBuildMessages {
    pub error_diagnostics: Vec<Diagnostic>,
    pub compiled_test_binaries: Vec<CompiledTestBinary>,
}

/// Result of 3-tier attribution across a build's compiler error diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributionOutcome {
    pub attributed_ids: BTreeSet<MutantId>,
    pub unattributable_error: bool,
    pub unattributable_detail: Option<String>,
    pub non_summary_error_count: usize,
}

/// Successful convergence outcome of [`prune_and_build_workspace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneBuildOutcome {
    pub iterations: u32,
    pub build_duration_ms: u64,
    pub pruned_mutant_ids: BTreeSet<MutantId>,
    pub active_mutant_ids: Vec<MutantId>,
    pub compiled_test_binaries: Vec<CompiledTestBinary>,
    pub attribution_map: WorkspaceAttributionMap,
}

/// Caller-injected OpenTelemetry metrics handle for iterative pruning.
#[derive(Debug, Clone)]
pub struct PruneMetrics {
    verdicts_total: Counter<u64>,
}

impl PruneMetrics {
    pub fn new(meter: &Meter) -> Self {
        let verdicts_total = meter
            .u64_counter("turtles.verdicts_total")
            .with_description("Total mutant verdicts recorded by status")
            .build();
        Self { verdicts_total }
    }

    pub fn record_unviable(&self, count: u64) {
        if count > 0 {
            self.verdicts_total
                .add(count, &[KeyValue::new("status", "unviable")]);
        }
    }
}

/// Narrow mockable seam executing `cargo test --workspace --no-run --message-format=json`.
pub trait CargoBuildRunner {
    fn run_build_no_run(
        &self,
        request: &CargoBuildRequest,
        cancel: &CancellationToken,
    ) -> Result<CargoBuildOutput, ExecError>;
}

/// Production [`CargoBuildRunner`] backed by [`run_isolated_command`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessCargoBuildRunner;

fn build_cargo_test_args(request: &CargoBuildRequest) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("test"),
        OsString::from("--manifest-path"),
        request
            .scratch_workspace_root
            .join("Cargo.toml")
            .into_os_string(),
    ];
    if request.packages.is_empty() {
        args.push(OsString::from("--workspace"));
    } else {
        for package in &request.packages {
            args.push(OsString::from("-p"));
            args.push(OsString::from(package));
        }
    }
    if request.no_default_features {
        args.push(OsString::from("--no-default-features"));
    }
    if request.all_features {
        args.push(OsString::from("--all-features"));
    }
    if !request.features.is_empty() {
        let canonical: BTreeSet<&str> = request.features.iter().map(String::as_str).collect();
        let joined = canonical.into_iter().collect::<Vec<_>>().join(",");
        args.push(OsString::from("--features"));
        args.push(OsString::from(joined));
    }
    args.push(OsString::from("--no-run"));
    args.push(OsString::from("--message-format=json"));
    if request.locked {
        args.push(OsString::from("--locked"));
    }
    if request.offline {
        args.push(OsString::from("--offline"));
    }
    args
}

impl CargoBuildRunner for ProcessCargoBuildRunner {
    fn run_build_no_run(
        &self,
        request: &CargoBuildRequest,
        cancel: &CancellationToken,
    ) -> Result<CargoBuildOutput, ExecError> {
        let program = if let Some(path) = &request.cargo_path {
            path.as_os_str().to_os_string()
        } else if let Some(env_cargo) = std::env::var_os("CARGO") {
            env_cargo
        } else {
            OsString::from("cargo")
        };

        let args = build_cargo_test_args(request);

        let env_set = vec![
            (
                OsString::from("CARGO_TARGET_DIR"),
                request.cargo_target_dir.as_os_str().to_os_string(),
            ),
            (OsString::from("CARGO_TERM_COLOR"), OsString::from("never")),
        ];

        let mut env_remove: Vec<OsString> = Vec::with_capacity(2 + STRIPPED_OTEL_ENV_VARS.len());
        env_remove.push(OsString::from(MUTANT_ID_ENV));
        env_remove.push(OsString::from(REACH_OUT_ENV));
        for var in STRIPPED_OTEL_ENV_VARS {
            env_remove.push(OsString::from(var));
        }

        let spec = IsolatedCommandSpec {
            program,
            args,
            current_dir: request.scratch_workspace_root.clone(),
            env_set,
            env_remove,
            timeout: request.timeout,
            max_stdout_bytes: MAX_BUILD_STDOUT_BYTES,
            max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
        };

        let out = run_isolated_command(&spec, cancel)?;
        Ok(CargoBuildOutput {
            exit_code: out.exit_code,
            stdout: out.stdout,
            stderr: out.stderr,
            timed_out: out.timed_out,
            cancelled: out.cancelled,
            output_limit_exceeded: out.output_limit_exceeded,
        })
    }
}

/// Parses newline-delimited Cargo JSON messages with fail-closed per-line byte caps
/// (`MAX_CARGO_MESSAGE_LINE_BYTES`) and default 128-level JSON recursion depth protection.
pub fn parse_cargo_build_messages(stdout: &[u8]) -> Result<ParsedCargoBuildMessages, ExecError> {
    let mut error_diagnostics = Vec::new();
    let mut compiled_test_binaries = Vec::new();

    for raw_line in stdout.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        if line.len() > MAX_CARGO_MESSAGE_LINE_BYTES {
            return Err(ExecError::UnviableBuild(UnviableBuildError {
                detail: format!(
                    "cargo JSON message line exceeded {MAX_CARGO_MESSAGE_LINE_BYTES} byte limit"
                ),
            }));
        }

        let message: Message = serde_json::from_slice(line).map_err(|err| {
            ExecError::UnviableBuild(UnviableBuildError {
                detail: format!("failed to parse cargo JSON message: {err}"),
            })
        })?;

        match message {
            Message::CompilerMessage(cm) => {
                if cm.message.level == DiagnosticLevel::Error {
                    error_diagnostics.push(cm.message);
                }
            }
            Message::CompilerArtifact(artifact) => {
                if artifact.profile.test
                    && let Some(executable) = artifact.executable
                {
                    compiled_test_binaries.push(CompiledTestBinary {
                        package_id: artifact.package_id.repr,
                        manifest_path: artifact.manifest_path.into_std_path_buf(),
                        target_name: artifact.target.name,
                        target_kinds: artifact
                            .target
                            .kind
                            .into_iter()
                            .map(|k| k.to_string())
                            .collect(),
                        executable: executable.into_std_path_buf(),
                    });
                }
            }
            _ => {}
        }
    }

    Ok(ParsedCargoBuildMessages {
        error_diagnostics,
        compiled_test_binaries,
    })
}

/// Attributes `rustc` error diagnostics to exact `MutantId`s using 3-tier attribution:
/// 1. Tier 1 (Primary Arm Hit)
/// 2. Tier 2 (Match-Arm Type-Mismatch Secondary Hit inside Primary NodeWrapper)
/// 3. Tier 3 (Innermost Primary NodeWrapper Fallback)
pub fn attribute_compile_errors(
    workspace_root: &Path,
    diagnostics: &[Diagnostic],
    attribution_map: &WorkspaceAttributionMap,
) -> AttributionOutcome {
    let _span = info_span!("exec.attribute_compile_errors", "otel.kind" = "internal").entered();

    let mut attributed_ids = BTreeSet::new();
    let mut unattributable_error = false;
    let mut unattributable_detail: Option<String> = None;
    let mut non_summary_error_count = 0usize;

    for diag in diagnostics {
        if is_summary_diagnostic(diag) {
            continue;
        }
        non_summary_error_count += 1;

        let mut primary_resolved: Vec<(WorkspaceRelPath, usize, usize)> = Vec::new();
        let mut secondary_resolved: Vec<(WorkspaceRelPath, usize, usize)> = Vec::new();

        for span in &diag.spans {
            if let Some(resolved) = resolve_workspace_span(workspace_root, span, attribution_map) {
                if span.is_primary {
                    primary_resolved.push(resolved);
                } else {
                    secondary_resolved.push(resolved);
                }
            }
        }

        let mut diag_ids = BTreeSet::new();

        // Tier 1: Primary span overlaps an emitted MutantSpanKind::Arm(id).
        for (file, start, end) in &primary_resolved {
            if let Some(file_spans) = attribution_map.spans_for(file) {
                for attr_span in file_spans {
                    if let MutantSpanKind::Arm(id) = &attr_span.kind
                        && attr_span.overlaps(*start, *end)
                    {
                        diag_ids.insert(*id);
                    }
                }
            }
        }

        // Tier 2: Primary span lies inside a NodeWrapper(ids) and a secondary span hits Arm(id) in ids.
        if diag_ids.is_empty() {
            let mut primary_wrapper_ids: BTreeSet<MutantId> = BTreeSet::new();
            for (file, start, end) in &primary_resolved {
                if let Some(wrapper) = innermost_wrapper(attribution_map, file, *start, *end)
                    && let MutantSpanKind::NodeWrapper(ids) = &wrapper.kind
                {
                    primary_wrapper_ids.extend(ids.iter().copied());
                }
            }

            if !primary_wrapper_ids.is_empty() {
                for (file, start, end) in &secondary_resolved {
                    if let Some(file_spans) = attribution_map.spans_for(file) {
                        for attr_span in file_spans {
                            if let MutantSpanKind::Arm(id) = &attr_span.kind
                                && primary_wrapper_ids.contains(id)
                                && attr_span.overlaps(*start, *end)
                            {
                                diag_ids.insert(*id);
                            }
                        }
                    }
                }
            }
        }

        // Tier 3: Primary span lies inside innermost NodeWrapper(ids) -> collapse that wrapper.
        if diag_ids.is_empty() {
            for (file, start, end) in &primary_resolved {
                if let Some(wrapper) = innermost_wrapper(attribution_map, file, *start, *end)
                    && let MutantSpanKind::NodeWrapper(ids) = &wrapper.kind
                {
                    diag_ids.extend(ids.iter().copied());
                }
            }
        }

        if diag_ids.is_empty() {
            unattributable_error = true;
            if unattributable_detail.is_none() {
                unattributable_detail = Some(sanitize_diagnostic_with_paths(
                    &diag.message,
                    Some(workspace_root),
                    DEFAULT_MAX_DIAGNOSTIC_BYTES,
                ));
            }
        } else {
            attributed_ids.extend(diag_ids);
        }
    }

    AttributionOutcome {
        attributed_ids,
        unattributable_error,
        unattributable_detail,
        non_summary_error_count,
    }
}

/// Iteratively builds the mutated scratch workspace, attributes compile errors to unviable
/// mutants, resplices disabled mutants via [`PruneResplicer`], and converges within
/// `config.max_prune_iterations` or aborts fail-closed with [`ExecError::UnviableBuild`].
#[allow(clippy::too_many_arguments)]
pub fn prune_and_build_workspace(
    scratch: &ScratchWorkspace,
    resplicer: &mut dyn PruneResplicer,
    mut attribution_map: WorkspaceAttributionMap,
    mut active_mutant_ids: Vec<MutantId>,
    runner: &dyn CargoBuildRunner,
    config: &PruneConfig,
    cancel: &CancellationToken,
    metrics: Option<&PruneMetrics>,
) -> Result<PruneBuildOutcome, ExecError> {
    if config.max_prune_iterations == 0 || config.max_prune_iterations > MAX_PRUNE_ITERATIONS {
        return Err(ExecError::Model(TurtlesError::Config(
            ConfigError::InvalidField {
                field: "max_prune_iterations",
                detail: format!("must be in 1..={MAX_PRUNE_ITERATIONS}"),
            },
        )));
    }

    let _loop_span = info_span!(
        "exec.prune_loop",
        "otel.kind" = "internal",
        max_prune_iterations = config.max_prune_iterations,
    )
    .entered();

    let workspace_root = scratch.workspace_root();
    let request = CargoBuildRequest {
        scratch_workspace_root: workspace_root.clone(),
        cargo_target_dir: scratch.cargo_target_dir(),
        cargo_path: config.cargo_path.clone(),
        offline: config.offline,
        locked: config.locked,
        timeout: config.build_timeout,
        packages: config.packages.clone(),
        features: config.features.clone(),
        all_features: config.all_features,
        no_default_features: config.no_default_features,
    };

    let mut pruned_mutant_ids: BTreeSet<MutantId> = BTreeSet::new();
    let mut build_duration_ms: u64 = 0;

    for iteration in 0..=config.max_prune_iterations {
        if cancel.is_cancelled() {
            return Err(ExecError::Cancelled);
        }

        let build_out = {
            let build_span = info_span!(
                "exec.cargo_build_no_run",
                "otel.kind" = "client",
                prune_iteration = iteration,
                duration_ms = tracing::field::Empty,
            );
            let _entered = build_span.enter();
            let build_started = Instant::now();
            let out = runner.run_build_no_run(&request, cancel)?;
            let round_ms = u64::try_from(build_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            build_duration_ms = build_duration_ms.saturating_add(round_ms);
            build_span.record("duration_ms", round_ms);
            out
        };

        if build_out.cancelled {
            return Err(ExecError::Cancelled);
        }
        if build_out.timed_out {
            let detail = "cargo test --no-run timed out during pruning".to_owned();
            error!(
                prune_iteration = iteration,
                max_prune_iterations = config.max_prune_iterations,
                unattributable_error = true,
                status = "unviable",
                exit_code = 1_i64,
                error = %detail,
                "single-build compilation timed out"
            );
            return Err(ExecError::UnviableBuild(UnviableBuildError { detail }));
        }
        if let Some(stream) = build_out.output_limit_exceeded {
            let detail = format!("cargo test --no-run {stream} exceeded bounded capture limit");
            error!(
                prune_iteration = iteration,
                max_prune_iterations = config.max_prune_iterations,
                unattributable_error = true,
                status = "unviable",
                exit_code = 1_i64,
                error = %detail,
                "single-build output cap exceeded"
            );
            return Err(ExecError::UnviableBuild(UnviableBuildError { detail }));
        }

        let parsed = parse_cargo_build_messages(&build_out.stdout)?;

        if build_out.exit_code == Some(0) {
            info!(
                prune_iteration = iteration,
                prune_rounds = iteration,
                max_prune_iterations = config.max_prune_iterations,
                build_duration_ms,
                status = "converged",
                "single-build pruning converged"
            );
            return Ok(PruneBuildOutcome {
                iterations: iteration,
                build_duration_ms,
                pruned_mutant_ids,
                active_mutant_ids,
                compiled_test_binaries: parsed.compiled_test_binaries,
                attribution_map,
            });
        }

        let attr =
            attribute_compile_errors(&workspace_root, &parsed.error_diagnostics, &attribution_map);

        if attr.unattributable_error || attr.non_summary_error_count == 0 {
            let detail = attr.unattributable_detail.unwrap_or_else(|| {
                let raw_stderr = String::from_utf8_lossy(&build_out.stderr);
                let cleaned = sanitize_diagnostic_with_paths(
                    raw_stderr.trim(),
                    Some(&workspace_root),
                    DEFAULT_MAX_DIAGNOSTIC_BYTES,
                );
                if cleaned.is_empty() {
                    "cargo build exited non-zero without attributable diagnostics".to_owned()
                } else {
                    cleaned
                }
            });
            error!(
                prune_iteration = iteration,
                max_prune_iterations = config.max_prune_iterations,
                unattributable_error = true,
                status = "unviable",
                exit_code = 1_i64,
                error = %detail,
                "unattributable compile error aborted single-build pruning"
            );
            return Err(ExecError::UnviableBuild(UnviableBuildError { detail }));
        }

        let newly_pruned: BTreeSet<MutantId> = attr
            .attributed_ids
            .difference(&pruned_mutant_ids)
            .copied()
            .collect();
        if newly_pruned.is_empty() {
            let detail = "pruning made zero progress on compiler diagnostics".to_owned();
            error!(
                prune_iteration = iteration,
                max_prune_iterations = config.max_prune_iterations,
                unattributable_error = true,
                status = "unviable",
                exit_code = 1_i64,
                error = %detail,
                "zero-progress pruning loop aborted"
            );
            return Err(ExecError::UnviableBuild(UnviableBuildError { detail }));
        }

        if iteration >= config.max_prune_iterations {
            let pruned_csv = format_mutant_ids(&newly_pruned);
            let detail = format!(
                "exceeded max_prune_iterations ({}) without clean build",
                config.max_prune_iterations
            );
            error!(
                prune_iteration = iteration,
                max_prune_iterations = config.max_prune_iterations,
                pruned_mutant_ids = %pruned_csv,
                unattributable_error = false,
                status = "unviable",
                exit_code = 1_i64,
                error = %detail,
                "single-build pruning exceeded iteration cap"
            );
            return Err(ExecError::UnviableBuild(UnviableBuildError { detail }));
        }

        pruned_mutant_ids.extend(newly_pruned.iter().copied());
        if let Some(metrics) = metrics {
            metrics.record_unviable(newly_pruned.len() as u64);
        }
        let pruned_csv = format_mutant_ids(&newly_pruned);
        info!(
            prune_iteration = iteration + 1,
            max_prune_iterations = config.max_prune_iterations,
            pruned_mutant_ids = %pruned_csv,
            unattributable_error = false,
            status = "unviable",
            "pruned unviable mutants and resplicing scratch workspace"
        );

        let resplice = resplicer.resplice_disabled(&pruned_mutant_ids)?;
        attribution_map = resplice.attribution_map;
        active_mutant_ids = resplice.active_mutant_ids;
    }

    unreachable!("prune loop exits via convergence or cap overflow")
}

fn is_summary_diagnostic(diag: &Diagnostic) -> bool {
    diag.code.is_none()
        && diag.spans.is_empty()
        && (diag.message.starts_with("aborting due to ")
            || diag.message.starts_with("could not compile "))
}

fn innermost_wrapper<'a>(
    attribution_map: &'a WorkspaceAttributionMap,
    file: &WorkspaceRelPath,
    start: usize,
    end: usize,
) -> Option<&'a AttributionSpan> {
    let spans = attribution_map.spans_for(file)?;
    spans
        .iter()
        .filter(|span| {
            matches!(span.kind, MutantSpanKind::NodeWrapper(_)) && span.overlaps(start, end)
        })
        .min_by_key(|span| span.byte_len())
}

fn resolve_workspace_span(
    workspace_root: &Path,
    span: &DiagnosticSpan,
    attribution_map: &WorkspaceAttributionMap,
) -> Option<(WorkspaceRelPath, usize, usize)> {
    let mut current = span;
    let mut depth = 0usize;
    loop {
        if let Some(rel) = normalize_diagnostic_file_path(workspace_root, &current.file_name)
            && attribution_map.spans_for(&rel).is_some()
        {
            return Some((rel, current.byte_start as usize, current.byte_end as usize));
        }
        if depth >= 64 {
            return None;
        }
        let Some(expansion) = &current.expansion else {
            return None;
        };
        current = &expansion.span;
        depth += 1;
    }
}

fn normalize_diagnostic_file_path(
    workspace_root: &Path,
    raw_file_name: &str,
) -> Option<WorkspaceRelPath> {
    let posix = raw_file_name.replace('\\', "/");
    if posix.starts_with('/')
        || (posix.len() >= 2
            && posix.as_bytes()[0].is_ascii_alphabetic()
            && posix.as_bytes()[1] == b':')
    {
        let rel = match lexical_relative(workspace_root, Path::new(raw_file_name)) {
            Some(rel) => rel,
            None => lexical_relative(workspace_root, Path::new(&posix))?,
        };
        return WorkspaceRelPath::try_from(rel).ok();
    }
    WorkspaceRelPath::try_from(posix).ok()
}

fn format_mutant_ids(ids: &BTreeSet<MutantId>) -> String {
    let mut out = String::new();
    for (idx, id) in ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&id.get().to_string());
    }
    out
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
    use opentelemetry_sdk::metrics::reader::MetricReader;
    use opentelemetry_sdk::metrics::{ManualReader, SdkMeterProvider};
    use serde_json::json;
    use turtles_model::{
        AttributionSpan, ExitCode, MAX_CARGO_MESSAGE_LINE_BYTES, MutantId, MutantSpanKind,
        PruneResplicer, RespliceResult, TurtlesError, WorkspaceAttributionMap, WorkspaceRelPath,
    };

    use super::{
        CargoBuildOutput, CargoBuildRequest, CargoBuildRunner, PruneConfig, PruneMetrics,
        attribute_compile_errors, parse_cargo_build_messages, prune_and_build_workspace,
    };
    use crate::{
        CancellationToken, DiscoverOptions, ExecError, ScratchOptions, ScratchWorkspace,
        discover_workspace, prepare_scratch,
    };

    mockall::mock! {
        pub CargoBuildRunner {}
        impl CargoBuildRunner for CargoBuildRunner {
            fn run_build_no_run(
                &self,
                request: &CargoBuildRequest,
                cancel: &CancellationToken,
            ) -> Result<CargoBuildOutput, ExecError>;
        }
    }

    mockall::mock! {
        pub TestResplicer {}
        impl PruneResplicer for TestResplicer {
            fn resplice_disabled(
                &mut self,
                disabled_ids: &BTreeSet<MutantId>,
            ) -> Result<RespliceResult, TurtlesError>;
        }
    }

    fn mid(raw: u32) -> MutantId {
        MutantId::try_from(raw).unwrap()
    }

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    fn make_scratch() -> ScratchWorkspace {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"mini\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(dir.path().join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();
        let ws = discover_workspace(dir.path(), &DiscoverOptions::default()).unwrap();
        prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap()
    }

    fn compiler_error_line(
        message: &str,
        code: Option<&str>,
        spans: Vec<serde_json::Value>,
    ) -> String {
        json!({
            "reason": "compiler-message",
            "package_id": "path+file:///ws#mini@0.1.0",
            "manifest_path": "/ws/Cargo.toml",
            "target": {
                "kind": ["lib"],
                "crate_types": ["lib"],
                "name": "mini",
                "src_path": "/ws/src/lib.rs",
                "edition": "2024",
                "doc": true,
                "doctest": true,
                "test": true
            },
            "message": {
                "rendered": message,
                "children": [],
                "code": code.map(|c| json!({ "code": c, "explanation": null })),
                "level": "error",
                "message": message,
                "spans": spans
            }
        })
        .to_string()
    }

    fn span_json(
        file_name: &str,
        byte_start: u32,
        byte_end: u32,
        is_primary: bool,
        expansion: Option<serde_json::Value>,
    ) -> serde_json::Value {
        json!({
            "file_name": file_name,
            "byte_start": byte_start,
            "byte_end": byte_end,
            "line_start": 1,
            "line_end": 1,
            "column_start": 1,
            "column_end": 2,
            "is_primary": is_primary,
            "text": [],
            "label": null,
            "suggested_replacement": null,
            "suggestion_applicability": null,
            "expansion": expansion
        })
    }

    fn test_artifact_line(exe: &str) -> String {
        json!({
            "reason": "compiler-artifact",
            "package_id": "path+file:///ws#mini@0.1.0",
            "manifest_path": "/ws/Cargo.toml",
            "target": {
                "kind": ["lib"],
                "crate_types": ["lib"],
                "name": "mini",
                "src_path": "/ws/src/lib.rs",
                "edition": "2024",
                "doc": true,
                "doctest": true,
                "test": true
            },
            "profile": {
                "opt_level": "0",
                "debuginfo": 2,
                "debug_assertions": true,
                "overflow_checks": true,
                "test": true
            },
            "features": [],
            "filenames": [exe],
            "executable": exe,
            "fresh": false
        })
        .to_string()
    }

    fn sample_map() -> WorkspaceAttributionMap {
        let mut map = WorkspaceAttributionMap::new();
        map.insert(
            rel("src/lib.rs"),
            vec![
                AttributionSpan {
                    start_byte: 10,
                    end_byte: 100,
                    kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
                },
                AttributionSpan {
                    start_byte: 40,
                    end_byte: 60,
                    kind: MutantSpanKind::Arm(mid(1)),
                },
                AttributionSpan {
                    start_byte: 62,
                    end_byte: 82,
                    kind: MutantSpanKind::Arm(mid(2)),
                },
            ],
        );
        map
    }

    #[test]
    fn parses_artifacts_and_rejects_oversized_or_malformed_json_lines() {
        let stdout = format!(
            "\n{}\n{}\n",
            test_artifact_line("/scratch/target/debug/deps/mini-abc"),
            compiler_error_line("aborting due to 1 previous error", None, vec![])
        );
        let parsed = parse_cargo_build_messages(stdout.as_bytes()).unwrap();
        assert_eq!(parsed.compiled_test_binaries.len(), 1);
        assert_eq!(parsed.compiled_test_binaries[0].target_name, "mini");
        assert_eq!(
            parsed.compiled_test_binaries[0].manifest_path,
            Path::new("/ws/Cargo.toml")
        );
        assert_eq!(parsed.error_diagnostics.len(), 1);

        let oversized = vec![b' '; MAX_CARGO_MESSAGE_LINE_BYTES + 1];
        // Non-whitespace oversized line must fail closed.
        let mut big = oversized;
        big[0] = b'{';
        assert!(matches!(
            parse_cargo_build_messages(&big),
            Err(ExecError::UnviableBuild(_))
        ));

        assert!(matches!(
            parse_cargo_build_messages(b"{not-valid-json}\n"),
            Err(ExecError::UnviableBuild(_))
        ));
    }

    #[test]
    fn three_tier_attribution_handles_arms_secondary_match_wrappers_windows_paths_and_macros() {
        let map = sample_map();
        let ws_root = Path::new("/tmp/ws");

        // Tier 1 (Primary Arm Hit) + trailing summary error filtered out + Windows backslash path
        let t1_stdout = format!(
            "{}\n{}\n",
            compiler_error_line(
                "cannot subtract",
                Some("E0369"),
                vec![span_json("src\\lib.rs", 45, 55, true, None)]
            ),
            compiler_error_line("aborting due to 1 previous error", None, vec![])
        );
        let t1_parsed = parse_cargo_build_messages(t1_stdout.as_bytes()).unwrap();
        let t1 = attribute_compile_errors(ws_root, &t1_parsed.error_diagnostics, &map);
        assert!(!t1.unattributable_error);
        assert_eq!(t1.non_summary_error_count, 1);
        assert_eq!(t1.attributed_ids, [mid(1)].into_iter().collect());

        // Tier 2 (Primary inside NodeWrapper outside Arm, Secondary hits Arm(2))
        let t2_stdout = compiler_error_line(
            "`match` arms have incompatible types",
            Some("E0308"),
            vec![
                span_json("src/lib.rs", 85, 95, true, None),
                span_json("src/lib.rs", 65, 75, false, None),
            ],
        );
        let t2_parsed = parse_cargo_build_messages(t2_stdout.as_bytes()).unwrap();
        let t2 = attribute_compile_errors(ws_root, &t2_parsed.error_diagnostics, &map);
        assert!(!t2.unattributable_error);
        assert_eq!(t2.attributed_ids, [mid(2)].into_iter().collect());

        // Tier 3 (Primary inside NodeWrapper, no arm spans -> collapses all wrapper IDs)
        let t3_stdout = compiler_error_line(
            "cannot move out of borrowed content",
            Some("E0507"),
            vec![span_json("src/lib.rs", 20, 30, true, None)],
        );
        let t3_parsed = parse_cargo_build_messages(t3_stdout.as_bytes()).unwrap();
        let t3 = attribute_compile_errors(ws_root, &t3_parsed.error_diagnostics, &map);
        assert!(!t3.unattributable_error);
        assert_eq!(t3.attributed_ids, [mid(1), mid(2)].into_iter().collect());

        // Macro expansion call-site attribution with absolute workspace path
        let macro_span = span_json(
            "<macro>",
            0,
            5,
            true,
            Some(json!({
                "span": span_json("/tmp/ws/src/lib.rs", 42, 48, true, None),
                "macro_decl_name": "my_macro!",
                "def_site_span": null
            })),
        );
        let macro_stdout =
            compiler_error_line("type error in macro", Some("E0308"), vec![macro_span]);
        let macro_parsed = parse_cargo_build_messages(macro_stdout.as_bytes()).unwrap();
        let macro_attr = attribute_compile_errors(ws_root, &macro_parsed.error_diagnostics, &map);
        assert!(!macro_attr.unattributable_error);
        assert_eq!(macro_attr.attributed_ids, [mid(1)].into_iter().collect());

        // Unattributable error outside any mutant span
        let unattr_stdout = compiler_error_line(
            "cannot find value `nope` at /home/secret/file.rs",
            Some("E0425"),
            vec![span_json("src/lib.rs", 200, 204, true, None)],
        );
        let unattr_parsed = parse_cargo_build_messages(unattr_stdout.as_bytes()).unwrap();
        let unattr = attribute_compile_errors(ws_root, &unattr_parsed.error_diagnostics, &map);
        assert!(unattr.unattributable_error);
        assert!(
            unattr
                .unattributable_detail
                .as_deref()
                .is_some_and(|d| d.contains("<external-path>") && !d.contains("/home/secret"))
        );
    }

    #[test]
    fn prune_loop_converges_records_metrics_and_handles_all_fail_closed_paths() {
        let scratch = make_scratch();
        let cancel = CancellationToken::new();

        // Invalid cap bounds: 0 and 129
        for bad_cap in [0, 129] {
            let mut runner = MockCargoBuildRunner::new();
            let mut resplicer = MockTestResplicer::new();
            runner.expect_run_build_no_run().times(0);
            resplicer.expect_resplice_disabled().times(0);
            let cfg = PruneConfig {
                max_prune_iterations: bad_cap,
                ..PruneConfig::default()
            };
            let err = prune_and_build_workspace(
                &scratch,
                &mut resplicer,
                sample_map(),
                vec![mid(1), mid(2)],
                &runner,
                &cfg,
                &cancel,
                None,
            )
            .unwrap_err();
            assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
        }

        // 0-round clean build
        {
            let mut runner = MockCargoBuildRunner::new();
            let mut resplicer = MockTestResplicer::new();
            let ok_stdout = test_artifact_line("/scratch/target/debug/deps/mini-1").into_bytes();
            runner
                .expect_run_build_no_run()
                .times(1)
                .returning(move |_, _| {
                    Ok(CargoBuildOutput {
                        exit_code: Some(0),
                        stdout: ok_stdout.clone(),
                        stderr: Vec::new(),
                        timed_out: false,
                        cancelled: false,
                        output_limit_exceeded: None,
                    })
                });
            resplicer.expect_resplice_disabled().times(0);
            let outcome = prune_and_build_workspace(
                &scratch,
                &mut resplicer,
                sample_map(),
                vec![mid(1), mid(2)],
                &runner,
                &PruneConfig::default(),
                &cancel,
                None,
            )
            .unwrap();
            assert_eq!(outcome.iterations, 0);
            assert!(outcome.build_duration_ms < 60_000);
            assert!(outcome.pruned_mutant_ids.is_empty());
            assert_eq!(outcome.compiled_test_binaries.len(), 1);
        }

        // 1-round Tier-1 prune with OTel PruneMetrics verification
        {
            use opentelemetry_sdk::error::OTelSdkResult;
            use opentelemetry_sdk::metrics::{InstrumentKind, Pipeline, Temporality};
            use std::sync::{Arc, Weak};

            #[derive(Debug, Clone)]
            struct SharedReader(Arc<ManualReader>);
            impl MetricReader for SharedReader {
                fn register_pipeline(&self, pipeline: Weak<Pipeline>) {
                    self.0.register_pipeline(pipeline);
                }
                fn collect(&self, rm: &mut ResourceMetrics) -> OTelSdkResult {
                    self.0.collect(rm)
                }
                fn force_flush(&self) -> OTelSdkResult {
                    self.0.force_flush()
                }
                fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
                    self.0.shutdown_with_timeout(timeout)
                }
                fn temporality(&self, kind: InstrumentKind) -> Temporality {
                    self.0.temporality(kind)
                }
            }

            let reader = SharedReader(Arc::new(ManualReader::builder().build()));
            let provider = SdkMeterProvider::builder()
                .with_reader(reader.clone())
                .build();
            let meter = provider.meter("turtles-exec-test");
            let metrics = PruneMetrics::new(&meter);

            let mut runner = MockCargoBuildRunner::new();
            let mut resplicer = MockTestResplicer::new();
            let mut build_call = 0usize;
            let err_stdout = compiler_error_line(
                "cannot subtract",
                Some("E0369"),
                vec![span_json("src/lib.rs", 45, 55, true, None)],
            )
            .into_bytes();
            let ok_stdout = test_artifact_line("/scratch/target/debug/deps/mini-2").into_bytes();

            runner
                .expect_run_build_no_run()
                .times(2)
                .returning(move |_, _| {
                    build_call += 1;
                    let wait_until = Instant::now() + Duration::from_millis(2);
                    while Instant::now() < wait_until {
                        std::hint::spin_loop();
                    }
                    if build_call == 1 {
                        Ok(CargoBuildOutput {
                            exit_code: Some(101),
                            stdout: err_stdout.clone(),
                            stderr: Vec::new(),
                            timed_out: false,
                            cancelled: false,
                            output_limit_exceeded: None,
                        })
                    } else {
                        Ok(CargoBuildOutput {
                            exit_code: Some(0),
                            stdout: ok_stdout.clone(),
                            stderr: Vec::new(),
                            timed_out: false,
                            cancelled: false,
                            output_limit_exceeded: None,
                        })
                    }
                });

            resplicer
                .expect_resplice_disabled()
                .times(1)
                .returning(|disabled| {
                    assert_eq!(disabled, &[mid(1)].into_iter().collect());
                    Ok(RespliceResult {
                        updated_files: vec![rel("src/lib.rs")],
                        active_mutant_ids: vec![mid(2)],
                        attribution_map: sample_map(),
                    })
                });

            let outcome = prune_and_build_workspace(
                &scratch,
                &mut resplicer,
                sample_map(),
                vec![mid(1), mid(2)],
                &runner,
                &PruneConfig::default(),
                &cancel,
                Some(&metrics),
            )
            .unwrap();
            assert_eq!(outcome.iterations, 1);
            assert!(
                outcome.build_duration_ms >= 2,
                "expected accumulated build_duration_ms across 2 rounds, got {}",
                outcome.build_duration_ms
            );
            assert_eq!(outcome.pruned_mutant_ids, [mid(1)].into_iter().collect());
            assert_eq!(outcome.active_mutant_ids, vec![mid(2)]);

            let mut rm = ResourceMetrics::default();
            reader.collect(&mut rm).unwrap();
            let mut unviable_sum = 0u64;
            for sm in rm.scope_metrics() {
                for m in sm.metrics() {
                    if m.name() == "turtles.verdicts_total"
                        && let AggregatedMetrics::U64(MetricData::Sum(sum)) = m.data()
                    {
                        for dp in sum.data_points() {
                            if dp.attributes().any(|kv| {
                                kv.key.as_str() == "status" && kv.value.as_str() == "unviable"
                            }) {
                                unviable_sum += dp.value();
                            }
                        }
                    }
                }
            }
            assert_eq!(unviable_sum, 1);
        }

        // Exact cap overflow boundary (max_prune_iterations = 1, fails again after round 1)
        {
            let mut runner = MockCargoBuildRunner::new();
            let mut resplicer = MockTestResplicer::new();
            let mut call = 0usize;
            let err1 = compiler_error_line(
                "err1",
                Some("E0369"),
                vec![span_json("src/lib.rs", 45, 55, true, None)],
            )
            .into_bytes();
            let err2 = compiler_error_line(
                "err2",
                Some("E0369"),
                vec![span_json("src/lib.rs", 65, 75, true, None)],
            )
            .into_bytes();

            runner
                .expect_run_build_no_run()
                .times(2)
                .returning(move |_, _| {
                    call += 1;
                    Ok(CargoBuildOutput {
                        exit_code: Some(101),
                        stdout: if call == 1 {
                            err1.clone()
                        } else {
                            err2.clone()
                        },
                        stderr: Vec::new(),
                        timed_out: false,
                        cancelled: false,
                        output_limit_exceeded: None,
                    })
                });
            resplicer
                .expect_resplice_disabled()
                .times(1)
                .returning(|_| {
                    Ok(RespliceResult {
                        updated_files: vec![rel("src/lib.rs")],
                        active_mutant_ids: vec![mid(2)],
                        attribution_map: sample_map(),
                    })
                });
            let cfg = PruneConfig {
                max_prune_iterations: 1,
                build_timeout: Duration::from_secs(30),
                cargo_path: None,
                offline: true,
                packages: Vec::new(),
                ..PruneConfig::default()
            };
            let err = prune_and_build_workspace(
                &scratch,
                &mut resplicer,
                sample_map(),
                vec![mid(1), mid(2)],
                &runner,
                &cfg,
                &cancel,
                None,
            )
            .unwrap_err();
            assert!(matches!(err, ExecError::UnviableBuild(_)));
            assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
        }

        // Non-zero exit with zero non-summary diagnostics (manifest/linker failure) -> unattributable abort
        {
            let mut runner = MockCargoBuildRunner::new();
            let mut resplicer = MockTestResplicer::new();
            runner.expect_run_build_no_run().times(1).returning(|_, _| {
                Ok(CargoBuildOutput {
                    exit_code: Some(101),
                    stdout: Vec::new(),
                    stderr: b"error: failed to parse manifest at /home/secret/Cargo.toml".to_vec(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                })
            });
            resplicer.expect_resplice_disabled().times(0);
            let err = prune_and_build_workspace(
                &scratch,
                &mut resplicer,
                sample_map(),
                vec![mid(1)],
                &runner,
                &PruneConfig::default(),
                &cancel,
                None,
            )
            .unwrap_err();
            assert!(matches!(err, ExecError::UnviableBuild(_)));
            assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
            assert!(!err.to_string().contains("/home/secret"));
        }

        // Zero-progress failure (same already-pruned mutant reported again)
        {
            let mut runner = MockCargoBuildRunner::new();
            let mut resplicer = MockTestResplicer::new();
            let err1 = compiler_error_line(
                "same error",
                Some("E0369"),
                vec![span_json("src/lib.rs", 45, 55, true, None)],
            )
            .into_bytes();
            runner
                .expect_run_build_no_run()
                .times(2)
                .returning(move |_, _| {
                    Ok(CargoBuildOutput {
                        exit_code: Some(101),
                        stdout: err1.clone(),
                        stderr: Vec::new(),
                        timed_out: false,
                        cancelled: false,
                        output_limit_exceeded: None,
                    })
                });
            resplicer
                .expect_resplice_disabled()
                .times(1)
                .returning(|_| {
                    Ok(RespliceResult {
                        updated_files: vec![rel("src/lib.rs")],
                        active_mutant_ids: vec![mid(2)],
                        attribution_map: sample_map(),
                    })
                });
            let err = prune_and_build_workspace(
                &scratch,
                &mut resplicer,
                sample_map(),
                vec![mid(1), mid(2)],
                &runner,
                &PruneConfig::default(),
                &cancel,
                None,
            )
            .unwrap_err();
            assert!(matches!(err, ExecError::UnviableBuild(_)));
        }

        // Timeout, output-cap overflow, and cancellation paths
        for (timed_out, cancelled_flag, cap) in [
            (true, false, None),
            (false, false, Some("stdout")),
            (false, true, None),
        ] {
            let mut runner = MockCargoBuildRunner::new();
            let mut resplicer = MockTestResplicer::new();
            runner
                .expect_run_build_no_run()
                .times(1)
                .returning(move |_, _| {
                    Ok(CargoBuildOutput {
                        exit_code: None,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        timed_out,
                        cancelled: cancelled_flag,
                        output_limit_exceeded: cap,
                    })
                });
            resplicer.expect_resplice_disabled().times(0);
            let err = prune_and_build_workspace(
                &scratch,
                &mut resplicer,
                sample_map(),
                vec![mid(1)],
                &runner,
                &PruneConfig::default(),
                &cancel,
                None,
            )
            .unwrap_err();
            if cancelled_flag {
                assert!(matches!(err, ExecError::Cancelled));
            } else {
                assert!(matches!(err, ExecError::UnviableBuild(_)));
            }
        }

        // Pre-cancelled token short-circuits before running build
        {
            let pre_cancel = CancellationToken::new();
            pre_cancel.cancel();
            let mut runner = MockCargoBuildRunner::new();
            let mut resplicer = MockTestResplicer::new();
            runner.expect_run_build_no_run().times(0);
            resplicer.expect_resplice_disabled().times(0);
            let err = prune_and_build_workspace(
                &scratch,
                &mut resplicer,
                sample_map(),
                vec![mid(1)],
                &runner,
                &PruneConfig::default(),
                &pre_cancel,
                None,
            )
            .unwrap_err();
            assert!(matches!(err, ExecError::Cancelled));
        }
    }

    #[test]
    fn build_cargo_test_args_uses_workspace_by_default_and_repeatable_p_when_scoped() {
        let base = CargoBuildRequest {
            scratch_workspace_root: Path::new("/scratch/workspace").to_path_buf(),
            cargo_target_dir: Path::new("/scratch/target").to_path_buf(),
            cargo_path: None,
            offline: true,
            locked: false,
            timeout: Duration::from_secs(30),
            packages: Vec::new(),
            features: Vec::new(),
            all_features: false,
            no_default_features: false,
        };
        let unscoped: Vec<String> = super::build_cargo_test_args(&base)
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(unscoped.contains(&"--workspace".to_owned()));
        assert!(!unscoped.contains(&"-p".to_owned()));
        assert!(!unscoped.contains(&"--features".to_owned()));
        assert!(!unscoped.contains(&"--all-features".to_owned()));
        assert!(!unscoped.contains(&"--no-default-features".to_owned()));
        assert!(!unscoped.contains(&"--locked".to_owned()));
        assert!(unscoped.contains(&"--offline".to_owned()));

        let scoped_req = CargoBuildRequest {
            offline: false,
            locked: true,
            packages: vec!["alpha@0.2.0".to_owned(), "beta@1.3.0".to_owned()],
            features: vec!["zeta".to_owned(), "alpha".to_owned(), "alpha".to_owned()],
            all_features: true,
            no_default_features: true,
            ..base
        };
        let scoped: Vec<String> = super::build_cargo_test_args(&scoped_req)
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!scoped.contains(&"--workspace".to_owned()));
        assert!(!scoped.contains(&"--offline".to_owned()));
        assert!(scoped.contains(&"--locked".to_owned()));
        assert!(scoped.windows(2).any(|w| w == ["-p", "alpha@0.2.0"]));
        assert!(scoped.windows(2).any(|w| w == ["-p", "beta@1.3.0"]));
        assert!(scoped.contains(&"--no-default-features".to_owned()));
        assert!(scoped.contains(&"--all-features".to_owned()));
        assert!(scoped.windows(2).any(|w| w == ["--features", "alpha,zeta"]));
    }
}
