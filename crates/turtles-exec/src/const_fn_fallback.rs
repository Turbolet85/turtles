//! Stage-2 isolated per-mutant compile-time `const fn` fallback engine.
//!
//! Executes mutants routed out of Stage-1 by selective `E0015` restoration by
//! applying one runtime-free, const-safe source overlay at a time inside the
//! confined scratch workspace, reusing Stage-1's `CARGO_TARGET_DIR`, enforcing
//! monotonic `mtime` invalidation and RAII file restoration, classifying
//! `rustc` JSON diagnostics (`E0080`, `long_running_const_eval`, non-`E0080`
//! unviable, or fail-closed infrastructure errors), and running active baseline
//! tests fastest-first and fail-fast on clean compiles.

mod test_exec;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use cargo_metadata::diagnostic::{Diagnostic, DiagnosticSpan};
use tracing::{error, info, info_span, warn};
use turtles_model::{
    CacheKey, CanonicalTestKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, DEFAULT_MIN_TIMEOUT_MS,
    ExecutionMode, MAX_BUILD_STDERR_BYTES, MAX_BUILD_STDOUT_BYTES, MutantId,
    OUTCOME_SCHEMA_VERSION, OutcomeRecord, OutcomeSink, ReachGraph, Stage2MutantPatch,
    TestBaselineTiming, TimeoutMultiplier, TurtlesError, UnviableBuildError, Verdict,
    VerdictSummary, WorkspaceRelPath, open_confined_truncate_writable,
    sanitize_diagnostic_with_paths,
};

use self::test_exec::run_stage2_tests_batched_fail_fast;
use crate::baseline::{BaselineCommandRunner, Clock, DiscoveredBaselineTest};
use crate::cache::{CacheShardDescriptor, VerdictCacheSession};
use crate::execute::{
    DEFAULT_HEARTBEAT_INTERVAL_SECS, ExecMetrics, MutantDescriptor, ProgressSink, ProgressSnapshot,
    order_reaching_tests,
};
use crate::process::{ChildFaultKind, termination_mechanism_label};
use crate::prune::{
    CargoBuildOutput, CargoBuildRequest, CargoBuildRunner, CompiledTestBinary,
    MAX_DIAGNOSTIC_CHILD_DEPTH, MAX_MACRO_EXPANSION_DEPTH, format_unattributable_diagnostic_detail,
    normalize_diagnostic_file_path, parse_cargo_build_messages,
};
use crate::scratch::ScratchWorkspace;
use crate::workspace::lexical_relative;
use crate::{CancellationToken, ExecError, os_type_label};

/// Canonical `OutcomeRecord.status_reason` emitted for mutants caught by a
/// Stage-2 compile-time CTFE trap (`rustc` error `E0080`).
pub const CONST_EVAL_E0080_STATUS_REASON: &str = "const_eval_e0080";

const DEFAULT_STAGE2_BUILD_TIMEOUT_SECS: u64 = 600;

/// Configuration for Stage-2 isolated compile-time `const fn` fallback execution.
#[derive(Clone)]
pub struct ConstFnFallbackConfig {
    pub cargo_path: Option<PathBuf>,
    pub offline: bool,
    pub locked: bool,
    pub build_timeout: Duration,
    pub packages: Vec<String>,
    pub test_targets: Vec<String>,
    pub test_lib: bool,
    pub features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
    pub run_id: String,
    pub heartbeat_interval: Duration,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
    pub timeout_multiplier: TimeoutMultiplier,
    pub min_timeout_ms: u64,
    pub progress_sink: Option<Arc<dyn ProgressSink>>,
    pub progress_offset: u64,
    pub viable_total: u64,
    pub unviable_mutants: u64,
    pub equivalent_mutants: u64,
    pub jobs: usize,
    pub worker_tmp_root: Option<PathBuf>,
    pub uninstrumented_workspace_files: BTreeMap<WorkspaceRelPath, (String, String)>,
}

impl fmt::Debug for ConstFnFallbackConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConstFnFallbackConfig")
            .field("cargo_path", &self.cargo_path)
            .field("offline", &self.offline)
            .field("locked", &self.locked)
            .field("build_timeout", &self.build_timeout)
            .field("packages", &self.packages)
            .field("test_targets", &self.test_targets)
            .field("test_lib", &self.test_lib)
            .field("features", &self.features)
            .field("all_features", &self.all_features)
            .field("no_default_features", &self.no_default_features)
            .field("run_id", &self.run_id)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("max_stdout_bytes", &self.max_stdout_bytes)
            .field("max_stderr_bytes", &self.max_stderr_bytes)
            .field("timeout_multiplier", &self.timeout_multiplier)
            .field("min_timeout_ms", &self.min_timeout_ms)
            .field("has_progress_sink", &self.progress_sink.is_some())
            .field("progress_offset", &self.progress_offset)
            .field("viable_total", &self.viable_total)
            .field("unviable_mutants", &self.unviable_mutants)
            .field("equivalent_mutants", &self.equivalent_mutants)
            .field("jobs", &self.jobs)
            .field("has_worker_tmp_root", &self.worker_tmp_root.is_some())
            .field(
                "uninstrumented_workspace_files_count",
                &self.uninstrumented_workspace_files.len(),
            )
            .finish()
    }
}

impl Default for ConstFnFallbackConfig {
    fn default() -> Self {
        Self {
            cargo_path: None,
            offline: true,
            locked: false,
            build_timeout: Duration::from_secs(DEFAULT_STAGE2_BUILD_TIMEOUT_SECS),
            packages: Vec::new(),
            test_targets: Vec::new(),
            test_lib: false,
            features: Vec::new(),
            all_features: false,
            no_default_features: false,
            run_id: String::new(),
            heartbeat_interval: Duration::from_secs(DEFAULT_HEARTBEAT_INTERVAL_SECS),
            max_stdout_bytes: MAX_BUILD_STDOUT_BYTES,
            max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
            timeout_multiplier: TimeoutMultiplier::default(),
            min_timeout_ms: DEFAULT_MIN_TIMEOUT_MS,
            progress_sink: None,
            progress_offset: 0,
            viable_total: 0,
            unviable_mutants: 0,
            equivalent_mutants: 0,
            jobs: 1,
            worker_tmp_root: None,
            uninstrumented_workspace_files: BTreeMap::new(),
        }
    }
}

/// One Stage-2 fallback mutant pairing its execution descriptor with its
/// single-mutant const-safe source patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage2MutantTask {
    pub descriptor: MutantDescriptor,
    pub patch: Stage2MutantPatch,
}

/// Classification of a single Stage-2 Cargo build result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stage2BuildClassification {
    /// Build succeeded cleanly; proceed to execute active tests on rebuilt binaries.
    Compiled,
    /// Build failed strictly due to a workspace-attributed `E0080` CTFE trap.
    ConstEvalE0080,
    /// Build hit `long_running_const_eval`; classify as non-cached `Verdict::Timeout`.
    LongRunningConstEval,
    /// Build failed due to non-`E0080` workspace-attributed compile errors (`Verdict::Unviable`).
    UnviableNonConstEval,
    /// Build failed without workspace-attributable compiler errors (fail-closed exit `1`).
    UnattributableInfra { detail: String },
}

/// Aggregate result of Stage-2 isolated compile-time fallback execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage2ExecutionOutcome {
    pub outcomes: Vec<OutcomeRecord>,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub fallback_mutants_executed: u64,
    pub fallback_e0080_caught: u64,
    pub fallback_unviable: u64,
    pub fallback_timeouts: u64,
    pub duration_ms: u64,
    pub worker_tmp_confined: bool,
}

fn is_summary_diagnostic(diag: &Diagnostic) -> bool {
    diag.code.is_none()
        && diag.spans.is_empty()
        && (diag.message.starts_with("aborting due to ")
            || diag.message.starts_with("could not compile "))
}

fn span_is_workspace_attributable(span: &DiagnosticSpan, workspace_root: &Path) -> bool {
    let mut current = span;
    let mut depth = 0usize;
    loop {
        if !current.file_name.starts_with('<')
            && normalize_diagnostic_file_path(workspace_root, &current.file_name).is_some()
        {
            return true;
        }
        if depth >= MAX_MACRO_EXPANSION_DEPTH {
            return false;
        }
        let Some(expansion) = &current.expansion else {
            return false;
        };
        current = &expansion.span;
        depth += 1;
    }
}

fn diagnostic_has_workspace_span(diag: &Diagnostic, workspace_root: &Path) -> bool {
    if diag
        .spans
        .iter()
        .any(|span| span_is_workspace_attributable(span, workspace_root))
    {
        return true;
    }

    let mut stack: Vec<(&Diagnostic, usize)> = diag.children.iter().map(|c| (c, 0usize)).collect();
    while let Some((child, depth)) = stack.pop() {
        if depth >= MAX_DIAGNOSTIC_CHILD_DEPTH {
            continue;
        }
        if child
            .spans
            .iter()
            .any(|span| span_is_workspace_attributable(span, workspace_root))
        {
            return true;
        }
        for nested in &child.children {
            stack.push((nested, depth + 1));
        }
    }
    false
}

/// Classifies parsed `rustc` JSON error diagnostics from a failed Stage-2 build
/// into `ConstEvalE0080`, `LongRunningConstEval`, `UnviableNonConstEval`, or
/// fail-closed `UnattributableInfra`.
pub fn classify_stage2_build_diagnostics(
    error_diagnostics: &[Diagnostic],
    workspace_root: &Path,
) -> Stage2BuildClassification {
    classify_stage2_build_diagnostics_with_targets(error_diagnostics, &[], workspace_root)
}

fn classify_stage2_build_diagnostics_with_targets(
    error_diagnostics: &[Diagnostic],
    error_diagnostic_targets: &[Option<String>],
    workspace_root: &Path,
) -> Stage2BuildClassification {
    let non_summary: Vec<(usize, &Diagnostic)> = error_diagnostics
        .iter()
        .enumerate()
        .filter(|(_, diag)| !is_summary_diagnostic(diag))
        .collect();

    if non_summary.is_empty() {
        return Stage2BuildClassification::UnattributableInfra {
            detail: "stage-2 build failed with zero compiler error diagnostics".to_owned(),
        };
    }

    for (idx, diag) in &non_summary {
        if diag.code.is_none() && diag.spans.is_empty() {
            let target = error_diagnostic_targets
                .get(*idx)
                .and_then(Option::as_deref);
            let clean_msg = format_unattributable_diagnostic_detail(workspace_root, diag, target);
            let detail = if clean_msg.is_empty() {
                "stage-2 build failed with code-less, span-less infrastructure diagnostic"
                    .to_owned()
            } else {
                format!("stage-2 infrastructure build failure: {clean_msg}")
            };
            return Stage2BuildClassification::UnattributableInfra { detail };
        }
    }

    let has_workspace_span = non_summary
        .iter()
        .any(|(_, diag)| diagnostic_has_workspace_span(diag, workspace_root));
    if !has_workspace_span {
        let (first_idx, first_diag) = non_summary[0];
        let target = error_diagnostic_targets
            .get(first_idx)
            .and_then(Option::as_deref);
        let first_msg = format_unattributable_diagnostic_detail(workspace_root, first_diag, target);
        let detail = if first_msg.is_empty() {
            "stage-2 build failed with zero workspace-attributed diagnostics".to_owned()
        } else {
            format!("stage-2 build failed outside workspace: {first_msg}")
        };
        return Stage2BuildClassification::UnattributableInfra { detail };
    }

    let mut has_e0080 = false;
    let mut has_long_running = false;
    let mut has_other_error = false;

    for (_, diag) in &non_summary {
        match diag.code.as_ref().map(|c| c.code.as_str()) {
            Some("E0080") => has_e0080 = true,
            Some("long_running_const_eval") => has_long_running = true,
            Some("unconditional_panic" | "arithmetic_overflow") => {}
            Some(_) | None => has_other_error = true,
        }
    }

    if has_other_error {
        Stage2BuildClassification::UnviableNonConstEval
    } else if has_long_running {
        Stage2BuildClassification::LongRunningConstEval
    } else if has_e0080 {
        Stage2BuildClassification::ConstEvalE0080
    } else {
        Stage2BuildClassification::UnviableNonConstEval
    }
}

fn write_confined_with_monotonic_mtime(
    scratch_workspace_root: &Path,
    file: &WorkspaceRelPath,
    contents: &str,
    last_build_started_at: SystemTime,
    last_mtime_floor: &mut SystemTime,
) -> Result<SystemTime, ExecError> {
    let confined_path = file.to_confined_path(scratch_workspace_root);
    let prev_mtime = fs::symlink_metadata(&confined_path)
        .ok()
        .and_then(|meta| meta.modified().ok());

    let mut handle = open_confined_truncate_writable(scratch_workspace_root, file)
        .map_err(|err| ExecError::Model(TurtlesError::PathContainment(err)))?;
    handle
        .write_all(contents.as_bytes())
        .map_err(|err| ExecError::ScratchIo {
            path: file.as_str().to_owned(),
            kind: err.kind(),
        })?;
    handle.flush().map_err(|err| ExecError::ScratchIo {
        path: file.as_str().to_owned(),
        kind: err.kind(),
    })?;

    let cur_mtime = handle
        .metadata()
        .ok()
        .and_then(|meta| meta.modified().ok())
        .unwrap_or_else(SystemTime::now);

    let mut floor = (*last_mtime_floor)
        .max(last_build_started_at)
        .max(cur_mtime);
    if let Some(prev) = prev_mtime {
        floor = floor.max(prev);
    }
    let next_mtime = floor + Duration::from_secs(1);
    handle
        .set_modified(next_mtime)
        .map_err(|err| ExecError::ScratchIo {
            path: file.as_str().to_owned(),
            kind: err.kind(),
        })?;
    *last_mtime_floor = next_mtime;
    Ok(next_mtime)
}

struct Stage2FileRestoreGuard<'a> {
    scratch_workspace_root: &'a Path,
    file: &'a WorkspaceRelPath,
    clean_source: &'a str,
    last_mtime_floor: &'a mut SystemTime,
    last_build_started_at: SystemTime,
    restored: bool,
}

impl<'a> Stage2FileRestoreGuard<'a> {
    fn apply_overlay(
        scratch_workspace_root: &'a Path,
        file: &'a WorkspaceRelPath,
        mutated_source: &str,
        clean_source: &'a str,
        last_build_started_at: SystemTime,
        last_mtime_floor: &'a mut SystemTime,
    ) -> Result<Self, ExecError> {
        write_confined_with_monotonic_mtime(
            scratch_workspace_root,
            file,
            mutated_source,
            last_build_started_at,
            last_mtime_floor,
        )?;
        Ok(Self {
            scratch_workspace_root,
            file,
            clean_source,
            last_mtime_floor,
            last_build_started_at,
            restored: false,
        })
    }

    fn note_build_started(&mut self, started_at: SystemTime) {
        self.last_build_started_at = self.last_build_started_at.max(started_at);
    }

    fn restore(mut self) -> Result<(), ExecError> {
        self.restored = true;
        write_confined_with_monotonic_mtime(
            self.scratch_workspace_root,
            self.file,
            self.clean_source,
            self.last_build_started_at,
            self.last_mtime_floor,
        )?;
        Ok(())
    }
}

impl Drop for Stage2FileRestoreGuard<'_> {
    fn drop(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;
        if let Err(err) = write_confined_with_monotonic_mtime(
            self.scratch_workspace_root,
            self.file,
            self.clean_source,
            self.last_build_started_at,
            self.last_mtime_floor,
        ) {
            let clean_err = sanitize_diagnostic_with_paths(
                &err.to_string(),
                Some(self.scratch_workspace_root),
                DEFAULT_MAX_DIAGNOSTIC_BYTES,
            );
            warn!(
                fallback_stage = "stage2_restore",
                file = %self.file,
                error = %clean_err,
                "failed to restore stage-2 scratch file on guard drop"
            );
        }
    }
}

struct Stage2UninstrumentedWorkspaceGuard<'a> {
    scratch_workspace_root: &'a Path,
    files: &'a BTreeMap<WorkspaceRelPath, (String, String)>,
    last_mtime_floor: &'a Cell<SystemTime>,
    last_build_started_at: &'a Cell<SystemTime>,
    activated: bool,
    written_paths: Vec<WorkspaceRelPath>,
}

impl<'a> Stage2UninstrumentedWorkspaceGuard<'a> {
    fn new(
        scratch_workspace_root: &'a Path,
        files: &'a BTreeMap<WorkspaceRelPath, (String, String)>,
        last_mtime_floor: &'a Cell<SystemTime>,
        last_build_started_at: &'a Cell<SystemTime>,
    ) -> Self {
        Self {
            scratch_workspace_root,
            files,
            last_mtime_floor,
            last_build_started_at,
            activated: false,
            written_paths: Vec::new(),
        }
    }

    fn activate_if_needed(&mut self) -> Result<(), ExecError> {
        if self.activated || self.files.is_empty() {
            return Ok(());
        }
        self.activated = true;
        let mut floor = self.last_mtime_floor.get();
        let build_started = self.last_build_started_at.get();
        for (rel_path, (uninstrumented, converged)) in self.files {
            // Never touch Cargo.lock or files that are already identical to uninstrumented source.
            if rel_path.as_str() == "Cargo.lock" || uninstrumented == converged {
                continue;
            }
            self.written_paths.push(rel_path.clone());
            let res = write_confined_with_monotonic_mtime(
                self.scratch_workspace_root,
                rel_path,
                uninstrumented,
                build_started,
                &mut floor,
            );
            self.last_mtime_floor.set(floor);
            res?;
        }
        Ok(())
    }

    fn per_mutant_restore_source<'b>(
        &'b self,
        file: &WorkspaceRelPath,
        stage1_clean: &'b str,
    ) -> &'b str {
        if self.activated
            && let Some((uninstrumented, _converged)) = self.files.get(file)
        {
            return uninstrumented.as_str();
        }
        stage1_clean
    }

    fn restore_all(mut self) -> Result<(), ExecError> {
        let paths = std::mem::take(&mut self.written_paths);
        let mut floor = self.last_mtime_floor.get();
        let build_started = self.last_build_started_at.get();
        for rel_path in paths {
            let Some((_, converged)) = self.files.get(&rel_path) else {
                continue;
            };
            let res = write_confined_with_monotonic_mtime(
                self.scratch_workspace_root,
                &rel_path,
                converged,
                build_started,
                &mut floor,
            );
            self.last_mtime_floor.set(floor);
            res?;
        }
        Ok(())
    }
}

impl Drop for Stage2UninstrumentedWorkspaceGuard<'_> {
    fn drop(&mut self) {
        if self.written_paths.is_empty() {
            return;
        }
        let paths = std::mem::take(&mut self.written_paths);
        let mut floor = self.last_mtime_floor.get();
        let build_started = self.last_build_started_at.get();
        for rel_path in paths {
            let Some((_, converged)) = self.files.get(&rel_path) else {
                continue;
            };
            if let Err(err) = write_confined_with_monotonic_mtime(
                self.scratch_workspace_root,
                &rel_path,
                converged,
                build_started,
                &mut floor,
            ) {
                let clean_err = sanitize_diagnostic_with_paths(
                    &err.to_string(),
                    Some(self.scratch_workspace_root),
                    DEFAULT_MAX_DIAGNOSTIC_BYTES,
                );
                warn!(
                    fallback_stage = "stage2_restore",
                    file = %rel_path,
                    error = %clean_err,
                    "failed to restore stage-2 scratch file on guard drop"
                );
            }
            self.last_mtime_floor.set(floor);
        }
    }
}

fn resolve_primary_target_kind(target_kinds: &[String]) -> Option<&'static str> {
    if target_kinds.iter().any(|k| k == "test") {
        Some("test")
    } else if target_kinds.iter().any(|k| k == "bin") {
        Some("bin")
    } else if target_kinds.iter().any(|k| {
        matches!(
            k.as_str(),
            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib"
        )
    }) {
        Some("lib")
    } else {
        None
    }
}

fn normalized_dir_key(scratch_root: &Path, dir: &Path) -> String {
    lexical_relative(scratch_root, dir).unwrap_or_else(|| dir.to_string_lossy().replace('\\', "/"))
}

fn map_rebuilt_test_executables(
    scratch_workspace_root: &Path,
    compiled_test_binaries: &[CompiledTestBinary],
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
) -> BTreeMap<CanonicalTestKey, PathBuf> {
    let mut by_target: BTreeMap<(String, String, String), PathBuf> = BTreeMap::new();
    for bin in compiled_test_binaries {
        let Some(kind) = resolve_primary_target_kind(&bin.target_kinds) else {
            continue;
        };
        let parent = bin.manifest_path.parent().unwrap_or_else(|| Path::new(""));
        let dir_key = normalized_dir_key(scratch_workspace_root, parent);
        by_target.insert(
            (dir_key, kind.to_owned(), bin.target_name.clone()),
            bin.executable.clone(),
        );
    }

    let mut resolved = BTreeMap::new();
    for (test_key, discovered) in discovered_tests {
        let mut parts = test_key.as_str().splitn(4, "::");
        let _pkg = parts.next();
        let kind = parts.next();
        let target_name = parts.next();
        let exe = if let (Some(kind), Some(target_name)) = (kind, target_name) {
            let dir_key = normalized_dir_key(scratch_workspace_root, &discovered.member_dir);
            by_target
                .get(&(dir_key, kind.to_owned(), target_name.to_owned()))
                .cloned()
                .unwrap_or_else(|| discovered.executable.clone())
        } else {
            discovered.executable.clone()
        };
        resolved.insert(test_key.clone(), exe);
    }
    resolved
}

#[allow(clippy::too_many_arguments)]
fn build_stage2_outcome_record(
    descriptor: &MutantDescriptor,
    cache_key: Option<CacheKey>,
    verdict: Verdict,
    duration_ms: u64,
    killing_test: Option<CanonicalTestKey>,
    reaching_tests: Vec<CanonicalTestKey>,
    cached: bool,
    status_reason: Option<String>,
) -> OutcomeRecord {
    OutcomeRecord {
        schema_version: OUTCOME_SCHEMA_VERSION,
        mutant_id: Some(descriptor.mutant_id),
        fingerprint: descriptor.fingerprint.clone(),
        cache_key,
        file: descriptor.file.clone(),
        line: descriptor.line,
        column: descriptor.column,
        end_line: descriptor.end_line,
        end_column: descriptor.end_column,
        operator: descriptor.operator.clone(),
        replacement: descriptor.replacement.clone(),
        verdict,
        duration_ms,
        killing_test,
        reaching_tests,
        cached,
        status_reason,
        source_snippet: (!descriptor.source_snippet.is_empty())
            .then(|| descriptor.source_snippet.clone()),
        enclosing_item_path: (!descriptor.enclosing_item_path.is_empty())
            .then(|| descriptor.enclosing_item_path.clone()),
        execution_mode: ExecutionMode::ConstFnFallback,
        not_infected: false,
    }
}

fn emit_to_sink(
    sink: &mut Option<&mut dyn OutcomeSink>,
    record: &OutcomeRecord,
) -> Result<(), ExecError> {
    if let Some(sink) = sink.as_deref_mut() {
        sink.record_outcome(record)?;
        sink.flush()?;
    }
    Ok(())
}

fn emit_stage2_heartbeat(
    run_id: &str,
    completed_mutants: u64,
    total_mutants: u64,
    cache_hits: u64,
    timeouts: u64,
    elapsed_ms: u64,
) {
    info!(
        target: "turtles_exec::heartbeat",
        phase = "const_fn_fallback",
        run_id = %run_id,
        completed_mutants,
        total_mutants,
        active_workers = 1_u64,
        cache_hits,
        timeouts,
        elapsed_ms,
        "turtles.exec.heartbeat"
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_stage2_progress(
    config: &ConstFnFallbackConfig,
    summary: &VerdictSummary,
    completed_stage2: u64,
    cache_hits: u64,
    fallback_unviable: u64,
    elapsed_ms: u64,
    is_final: bool,
) {
    if let Some(sink) = &config.progress_sink {
        let viable_total = config
            .viable_total
            .max(config.progress_offset.saturating_add(completed_stage2));
        let unviable = config.unviable_mutants.saturating_add(fallback_unviable);
        let total = viable_total
            .saturating_add(unviable)
            .saturating_add(config.equivalent_mutants);
        sink.on_progress(&ProgressSnapshot {
            completed: config.progress_offset.saturating_add(completed_stage2),
            viable_total,
            total,
            unviable,
            equivalent: config.equivalent_mutants,
            caught: summary.caught,
            missed: summary.missed,
            no_coverage: summary.no_coverage,
            timeout: summary.timeout,
            cached: cache_hits,
            elapsed_ms,
            is_final,
        });
    }
}

fn evaluate_stage2_build_output(
    out: &CargoBuildOutput,
    workspace_root: &Path,
) -> Result<
    (
        Stage2BuildClassification,
        Vec<CompiledTestBinary>,
        Option<String>,
    ),
    ExecError,
> {
    if out.cancelled {
        return Err(ExecError::Cancelled);
    }
    if out.timed_out {
        return Ok((
            Stage2BuildClassification::LongRunningConstEval,
            Vec::new(),
            Some("stage2_build_timeout".to_owned()),
        ));
    }
    if let Some(stream) = out.output_limit_exceeded {
        return Ok((
            Stage2BuildClassification::LongRunningConstEval,
            Vec::new(),
            Some(format!("stage2_build_output_limit_exceeded:{stream}")),
        ));
    }

    let parsed = parse_cargo_build_messages(&out.stdout)?;
    if out.exit_code == Some(0) {
        return Ok((
            Stage2BuildClassification::Compiled,
            parsed.compiled_test_binaries,
            None,
        ));
    }

    let classification = classify_stage2_build_diagnostics_with_targets(
        &parsed.error_diagnostics,
        &parsed.error_diagnostic_targets,
        workspace_root,
    );
    let reason = match &classification {
        Stage2BuildClassification::ConstEvalE0080 => {
            Some(CONST_EVAL_E0080_STATUS_REASON.to_owned())
        }
        Stage2BuildClassification::LongRunningConstEval => {
            Some("long_running_const_eval".to_owned())
        }
        Stage2BuildClassification::UnviableNonConstEval => {
            Some("stage2_unviable_compile_error".to_owned())
        }
        Stage2BuildClassification::Compiled => None,
        Stage2BuildClassification::UnattributableInfra { detail } => Some(detail.clone()),
    };
    Ok((classification, Vec::new(), reason))
}

fn emit_stage2_timeout_warning(
    descriptor: &MutantDescriptor,
    config: &ConstFnFallbackConfig,
    detail: &test_exec::Stage2TimeoutDetail,
) {
    let message = if detail.output_limit_stream.is_some() {
        "stage-2 mutant test output limit exceeded; classified as non-cached timeout"
    } else {
        "stage-2 mutant test timed out; classified as non-cached timeout"
    };
    warn!(
        run_id = %config.run_id,
        fallback_stage = "stage2_test",
        mutant_id = u64::from(descriptor.mutant_id.get()),
        test_key = %detail.test_key,
        timeout_limit_ms = detail.timeout_ms,
        termination_mechanism = termination_mechanism_label(),
        fault = ChildFaultKind::Timeout.as_str(),
        status = "timeout",
        cache_written = false,
        reason = %detail.status_reason,
        "{message}"
    );
}

/// Executes Stage-2 isolated compile-time `const fn` fallback mutants sequentially
/// inside `scratch`, reusing Stage-1's `CARGO_TARGET_DIR`, enforcing confined
/// no-follow single-file overlays with strictly monotonic `mtime` bumps and RAII
/// restoration, consulting and updating `cache` under `ExecutionMode::ConstFnFallback`,
/// and streaming every outcome to `sink`.
#[allow(clippy::too_many_arguments)]
pub fn execute_const_fn_fallback_mutants(
    tasks: &[Stage2MutantTask],
    clean_files: &BTreeMap<WorkspaceRelPath, String>,
    scratch: &ScratchWorkspace,
    reach_graph: &ReachGraph,
    timings: &BTreeMap<CanonicalTestKey, TestBaselineTiming>,
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    build_runner: &dyn CargoBuildRunner,
    test_runner: &dyn BaselineCommandRunner,
    clock: &dyn Clock,
    config: &ConstFnFallbackConfig,
    cancel: &CancellationToken,
    metrics: Option<&ExecMetrics>,
    mut cache: Option<&mut VerdictCacheSession>,
    mut sink: Option<&mut dyn OutcomeSink>,
) -> Result<Stage2ExecutionOutcome, ExecError> {
    let started_ms = clock.now_ms();
    let total_tasks = tasks.len() as u64;
    let fallback_span = info_span!(
        "exec.const_fn_fallback",
        "otel.kind" = "internal",
        "os.type" = os_type_label(),
        run_id = %config.run_id,
        execution_mode = ExecutionMode::ConstFnFallback.as_str(),
        fallback_stage = "stage2_isolated",
        const_fn_fallback_count = total_tasks,
        const_fn_trap_caught_count = tracing::field::Empty,
        unviable_count = tracing::field::Empty,
        timeouts = tracing::field::Empty,
        cache_hits = tracing::field::Empty,
        cache_misses = tracing::field::Empty,
        worker_tmp_confined = tracing::field::Empty,
        duration_ms = tracing::field::Empty,
    );
    let _entered = fallback_span.enter();

    let mut seen_ids = BTreeSet::new();
    for task in tasks {
        if !seen_ids.insert(task.descriptor.mutant_id) {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "duplicate stage-2 mutant descriptor for mutant {}",
                    task.descriptor.mutant_id.get()
                ),
            });
        }
        if task.patch.mutant_id != task.descriptor.mutant_id {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "stage-2 patch mutant_id {} does not match descriptor {}",
                    task.patch.mutant_id.get(),
                    task.descriptor.mutant_id.get()
                ),
            });
        }
        if !clean_files.contains_key(&task.patch.file) {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "missing stage-1 clean restore snapshot for stage-2 file '{}'",
                    task.patch.file
                ),
            });
        }
    }

    let workspace_root = scratch.workspace_root();
    let cargo_target_dir = scratch.cargo_target_dir();
    let build_request = CargoBuildRequest {
        scratch_workspace_root: workspace_root.clone(),
        cargo_target_dir,
        cargo_path: config.cargo_path.clone(),
        offline: config.offline,
        locked: config.locked,
        timeout: config.build_timeout,
        packages: config.packages.clone(),
        test_targets: config.test_targets.clone(),
        test_lib: config.test_lib,
        features: config.features.clone(),
        all_features: config.all_features,
        no_default_features: config.no_default_features,
    };

    let initial_time = SystemTime::now();
    let last_mtime_floor = Cell::new(initial_time);
    let last_build_started_at = Cell::new(initial_time);
    let mut uninstrumented_guard = Stage2UninstrumentedWorkspaceGuard::new(
        &workspace_root,
        &config.uninstrumented_workspace_files,
        &last_mtime_floor,
        &last_build_started_at,
    );
    let heartbeat_interval_ms = u64::try_from(config.heartbeat_interval.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let mut last_heartbeat_ms = started_ms;

    let mut outcomes = Vec::with_capacity(tasks.len());
    let mut summary = VerdictSummary::default();
    let mut cache_hits = 0u64;
    let mut cache_misses = 0u64;
    let mut fallback_mutants_executed = 0u64;
    let mut fallback_e0080_caught = 0u64;
    let mut fallback_unviable = 0u64;
    let mut fallback_timeouts = 0u64;
    let mut worker_tmp_confined = false;

    for task in tasks {
        if cancel.is_cancelled() {
            return Err(ExecError::Cancelled);
        }

        let descriptor = &task.descriptor;
        let reaching_tests = reach_graph.tests_for_mutant(descriptor.mutant_id).to_vec();

        // Check verdict cache before writing overlay or invoking Cargo.
        let key_info: Option<(CacheShardDescriptor, CacheKey)> = if let Some(session) =
            cache.as_deref_mut()
        {
            let (shard, key) = session.compute_key(descriptor, reach_graph, discovered_tests)?;
            if let Some(entry) = session
                .lookup_with_reason(&shard, &key, Some(&descriptor.fingerprint))?
                .entry
            {
                let is_e0080_hit = entry.verdict == Verdict::Caught && entry.killing_test.is_none();
                let status_reason = is_e0080_hit.then(|| CONST_EVAL_E0080_STATUS_REASON.to_owned());
                if is_e0080_hit {
                    fallback_e0080_caught += 1;
                }
                summary.record(entry.verdict);
                if let Some(m) = metrics {
                    m.record_verdict(entry.verdict);
                }
                let record = build_stage2_outcome_record(
                    descriptor,
                    Some(key),
                    entry.verdict,
                    entry.duration_ms,
                    entry.killing_test,
                    reaching_tests,
                    true,
                    status_reason,
                );
                emit_to_sink(&mut sink, &record)?;
                outcomes.push(record);
                cache_hits += 1;
                fallback_mutants_executed += 1;

                let now_ms = clock.now_ms();
                let elapsed_ms = now_ms.saturating_sub(started_ms);
                emit_stage2_progress(
                    config,
                    &summary,
                    fallback_mutants_executed,
                    cache_hits,
                    fallback_unviable,
                    elapsed_ms,
                    false,
                );
                if now_ms.saturating_sub(last_heartbeat_ms) >= heartbeat_interval_ms {
                    last_heartbeat_ms = now_ms;
                    emit_stage2_heartbeat(
                        &config.run_id,
                        fallback_mutants_executed,
                        total_tasks,
                        cache_hits,
                        fallback_timeouts,
                        elapsed_ms,
                    );
                }
                continue;
            }
            cache_misses += 1;
            Some((shard, key))
        } else {
            None
        };

        let mutant_started_ms = clock.now_ms();
        let stage1_clean_source = clean_files
            .get(&task.patch.file)
            .expect("validated clean restore snapshot exists");

        // Lazy activation strictly on the first uncached Stage-2 mutant: writes clean
        // uninstrumented sibling sources for Stage-2-owning packages once and restores
        // converged Stage-1 sources on drop.
        uninstrumented_guard.activate_if_needed()?;
        let per_mutant_restore_source =
            uninstrumented_guard.per_mutant_restore_source(&task.patch.file, stage1_clean_source);

        // Scoped single-file overlay + Cargo build + guaranteed RAII clean restoration.
        let (classification, rebuilt_binaries, build_reason) = {
            let mut floor = last_mtime_floor.get();
            let build_floor = last_build_started_at.get();
            let mut guard = Stage2FileRestoreGuard::apply_overlay(
                &workspace_root,
                &task.patch.file,
                &task.patch.mutated_source,
                per_mutant_restore_source,
                build_floor,
                &mut floor,
            )?;

            if cancel.is_cancelled() {
                drop(guard);
                last_mtime_floor.set(floor);
                return Err(ExecError::Cancelled);
            }

            let build_started_at = SystemTime::now();
            guard.note_build_started(build_started_at);
            let build_out = build_runner.run_build_no_run(&build_request, cancel)?;
            let eval = evaluate_stage2_build_output(&build_out, &workspace_root);
            let restore_res = guard.restore();
            last_mtime_floor.set(floor);
            last_build_started_at.set(build_floor.max(build_started_at));
            restore_res?;
            eval?
        };

        let (verdict, killing_test, status_reason) = match classification {
            Stage2BuildClassification::UnattributableInfra { detail } => {
                let clean_detail = sanitize_diagnostic_with_paths(
                    &detail,
                    Some(&workspace_root),
                    DEFAULT_MAX_DIAGNOSTIC_BYTES,
                );
                error!(
                    run_id = %config.run_id,
                    fallback_stage = "stage2_build",
                    mutant_id = u64::from(descriptor.mutant_id.get()),
                    fingerprint = %descriptor.fingerprint,
                    unattributable_error = true,
                    exit_code = 1_i64,
                    error = %clean_detail,
                    "stage-2 build failed with unattributable infrastructure error"
                );
                return Err(ExecError::UnviableBuild(UnviableBuildError {
                    detail: clean_detail,
                }));
            }
            Stage2BuildClassification::ConstEvalE0080 => {
                fallback_e0080_caught += 1;
                (
                    Verdict::Caught,
                    None,
                    Some(CONST_EVAL_E0080_STATUS_REASON.to_owned()),
                )
            }
            Stage2BuildClassification::LongRunningConstEval => {
                fallback_timeouts += 1;
                let reason = sanitize_diagnostic_with_paths(
                    build_reason.as_deref().unwrap_or("long_running_const_eval"),
                    Some(&workspace_root),
                    DEFAULT_MAX_DIAGNOSTIC_BYTES,
                );
                warn!(
                    run_id = %config.run_id,
                    fallback_stage = "stage2_build",
                    mutant_id = u64::from(descriptor.mutant_id.get()),
                    fingerprint = %descriptor.fingerprint,
                    status = "timeout",
                    cache_written = false,
                    reason = %reason,
                    "stage-2 build timed out or exceeded const eval limit; non-cached"
                );
                (Verdict::Timeout, None, Some(reason))
            }
            Stage2BuildClassification::UnviableNonConstEval => {
                fallback_unviable += 1;
                (Verdict::Unviable, None, build_reason)
            }
            Stage2BuildClassification::Compiled => {
                let ordered_tests =
                    order_reaching_tests(descriptor.mutant_id, reach_graph, timings)?;
                let rebuilt_map = map_rebuilt_test_executables(
                    &workspace_root,
                    &rebuilt_binaries,
                    discovered_tests,
                );
                let decision = run_stage2_tests_batched_fail_fast(
                    descriptor,
                    &ordered_tests,
                    &rebuilt_map,
                    timings,
                    discovered_tests,
                    &workspace_root,
                    test_runner,
                    config,
                    cancel,
                    metrics,
                )?;
                worker_tmp_confined |= decision.worker_tmp_confined;
                if let Some(timeout_detail) = &decision.timeout_detail {
                    emit_stage2_timeout_warning(descriptor, config, timeout_detail);
                }
                if decision.verdict == Verdict::Timeout {
                    fallback_timeouts += 1;
                }
                let status_reason = decision
                    .timeout_detail
                    .as_ref()
                    .map(|detail| detail.status_reason.clone());
                (decision.verdict, decision.killing_test, status_reason)
            }
        };

        let mutant_duration_ms = clock.now_ms().saturating_sub(mutant_started_ms);
        summary.record(verdict);
        if let Some(m) = metrics {
            m.record_verdict(verdict);
        }

        let cache_key = if let Some((shard, key)) = key_info {
            if verdict.is_cacheable()
                && !cancel.is_cancelled()
                && let Some(session) = cache.as_deref_mut()
            {
                session.record_verdict(
                    &shard,
                    &key,
                    &descriptor.fingerprint,
                    verdict,
                    mutant_duration_ms,
                    killing_test.clone(),
                )?;
            }
            Some(key)
        } else {
            None
        };

        let record = build_stage2_outcome_record(
            descriptor,
            cache_key,
            verdict,
            mutant_duration_ms,
            killing_test,
            reaching_tests,
            false,
            status_reason,
        );
        emit_to_sink(&mut sink, &record)?;
        outcomes.push(record);
        fallback_mutants_executed += 1;

        let now_ms = clock.now_ms();
        let elapsed_ms = now_ms.saturating_sub(started_ms);
        emit_stage2_progress(
            config,
            &summary,
            fallback_mutants_executed,
            cache_hits,
            fallback_unviable,
            elapsed_ms,
            false,
        );
        if now_ms.saturating_sub(last_heartbeat_ms) >= heartbeat_interval_ms {
            last_heartbeat_ms = now_ms;
            emit_stage2_heartbeat(
                &config.run_id,
                fallback_mutants_executed,
                total_tasks,
                cache_hits,
                fallback_timeouts,
                elapsed_ms,
            );
        }
    }

    uninstrumented_guard.restore_all()?;

    outcomes.sort_by_key(|record| record.mutant_id.map(MutantId::get).unwrap_or(u32::MAX));
    let duration_ms = clock.now_ms().saturating_sub(started_ms);
    if total_tasks > 0 {
        emit_stage2_heartbeat(
            &config.run_id,
            fallback_mutants_executed,
            total_tasks,
            cache_hits,
            fallback_timeouts,
            duration_ms,
        );
        emit_stage2_progress(
            config,
            &summary,
            fallback_mutants_executed,
            cache_hits,
            fallback_unviable,
            duration_ms,
            true,
        );
    }

    fallback_span.record("const_fn_trap_caught_count", fallback_e0080_caught);
    fallback_span.record("unviable_count", fallback_unviable);
    fallback_span.record("timeouts", fallback_timeouts);
    fallback_span.record("cache_hits", cache_hits);
    fallback_span.record("cache_misses", cache_misses);
    fallback_span.record("worker_tmp_confined", worker_tmp_confined);
    fallback_span.record("duration_ms", duration_ms);

    Ok(Stage2ExecutionOutcome {
        outcomes,
        cache_hits,
        cache_misses,
        fallback_mutants_executed,
        fallback_e0080_caught,
        fallback_unviable,
        fallback_timeouts,
        duration_ms,
        worker_tmp_confined,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use cargo_metadata::diagnostic::Diagnostic;
    use mockall::mock;
    use turtles_model::{
        CacheKey, CanonicalTestKey, ExecutionMode, Fingerprint, MutantId, OutcomeRecord,
        OutcomeSink, ReachGraph, Stage2MutantPatch, TestBaselineTiming, TurtlesError, Verdict,
        WorkspaceRelPath,
    };

    use super::{
        CONST_EVAL_E0080_STATUS_REASON, ConstFnFallbackConfig, Stage2BuildClassification,
        Stage2FileRestoreGuard, Stage2MutantTask, classify_stage2_build_diagnostics,
        execute_const_fn_fallback_mutants,
    };
    use crate::baseline::{BaselineCommandRunner, Clock, DiscoveredBaselineTest};
    use crate::cache::{
        CACHE_FORMAT_VERSION, CacheKeyEnvironment, CacheShardDescriptor, VerdictCacheSession,
        VerdictCacheStore, WorkspaceSourceSnapshot, empty_mirrored_sibling_assets_blake3,
    };
    use crate::execute::{MutantDescriptor, ProgressSink, ProgressSnapshot};
    use crate::process::{IsolatedCommandOutput, IsolatedCommandSpec};
    use crate::prune::{CargoBuildOutput, CargoBuildRequest, CargoBuildRunner};
    use crate::scratch::{ScratchOptions, prepare_scratch};
    use crate::workspace::{DiscoverOptions, discover_workspace};
    use crate::{CancellationToken, ExecError};

    mock! {
        BuildRunner {}
        impl CargoBuildRunner for BuildRunner {
            fn run_build_no_run(
                &self,
                request: &CargoBuildRequest,
                cancel: &CancellationToken,
            ) -> Result<CargoBuildOutput, ExecError>;
        }
    }

    mock! {
        TestRunner {}
        impl BaselineCommandRunner for TestRunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError>;
        }
    }

    struct FakeClock {
        now: AtomicU64,
        step: u64,
    }

    impl FakeClock {
        fn new(step: u64) -> Self {
            Self {
                now: AtomicU64::new(100),
                step,
            }
        }
    }

    impl Clock for FakeClock {
        fn now_ms(&self) -> u64 {
            self.now.fetch_add(self.step, Ordering::AcqRel)
        }
    }

    struct RecordingOutcomeSink {
        records: Vec<OutcomeRecord>,
    }

    impl OutcomeSink for RecordingOutcomeSink {
        fn record_outcome(&mut self, record: &OutcomeRecord) -> Result<(), TurtlesError> {
            self.records.push(record.clone());
            Ok(())
        }

        fn flush(&mut self) -> Result<(), TurtlesError> {
            Ok(())
        }
    }

    struct RecordingProgressSink {
        snapshots: Mutex<Vec<ProgressSnapshot>>,
    }

    impl ProgressSink for RecordingProgressSink {
        fn on_progress(&self, snapshot: &ProgressSnapshot) {
            self.snapshots.lock().unwrap().push(*snapshot);
        }
    }

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    fn mid(raw: u32) -> MutantId {
        MutantId::try_from(raw).unwrap()
    }

    fn tkey(name: &str) -> CanonicalTestKey {
        CanonicalTestKey::from_parts("demo", "lib", "demo", name).unwrap()
    }

    fn fp(ch: char) -> Fingerprint {
        Fingerprint::try_from(std::iter::repeat_n(ch, 64).collect::<String>()).unwrap()
    }

    fn diag_json(
        code: Option<&str>,
        message: &str,
        spans_json: &str,
        children_json: &str,
    ) -> Diagnostic {
        let code_json = match code {
            Some(c) => format!(r#"{{"code":"{c}","explanation":null}}"#),
            None => "null".to_owned(),
        };
        let raw = format!(
            r#"{{"$message_type":"diagnostic","message":{msg:?},"code":{code_json},"level":"error","spans":{spans_json},"children":{children_json},"rendered":null}}"#,
            msg = message,
        );
        serde_json::from_str(&raw).expect("valid diagnostic JSON")
    }

    fn span_json(file_name: &str, expansion_json: &str) -> String {
        format!(
            r#"{{"file_name":{file_name:?},"byte_start":0,"byte_end":10,"line_start":1,"line_end":1,"column_start":1,"column_end":11,"is_primary":true,"text":[],"label":null,"suggested_replacement":null,"suggestion_applicability":null,"expansion":{expansion_json}}}"#
        )
    }

    fn compiler_msg_line(code: Option<&str>, message: &str, file_name: &str) -> String {
        let code_json = match code {
            Some(c) => format!(r#"{{"code":"{c}","explanation":null}}"#),
            None => "null".to_owned(),
        };
        let span = if file_name.is_empty() {
            "[]".to_owned()
        } else {
            format!("[{}]", span_json(file_name, "null"))
        };
        format!(
            r#"{{"reason":"compiler-message","package_id":"path+file:///ws#demo@0.1.0","manifest_path":"/ws/Cargo.toml","target":{{"kind":["lib"],"crate_types":["lib"],"name":"demo","src_path":"/ws/src/lib.rs","edition":"2024","doc":true,"doctest":true,"test":true}},"message":{{"$message_type":"diagnostic","message":{message:?},"code":{code_json},"level":"error","spans":{span},"children":[],"rendered":null}}}}"#
        )
    }

    fn artifact_line(manifest_path: &Path, executable: &Path) -> String {
        let manifest_str = manifest_path.to_string_lossy();
        let exe_str = executable.to_string_lossy();
        format!(
            r#"{{"reason":"compiler-artifact","package_id":"path+file:///ws#demo@0.1.0","manifest_path":{manifest_str:?},"target":{{"kind":["lib"],"crate_types":["lib"],"name":"demo","src_path":"src/lib.rs","edition":"2024","doc":true,"doctest":true,"test":true}},"profile":{{"opt_level":"0","debuginfo":2,"debug_assertions":true,"overflow_checks":true,"test":true}},"features":[],"filenames":[{exe_str:?}],"executable":{exe_str:?},"fresh":false}}"#
        )
    }

    fn cmd_out(
        exit_code: Option<i32>,
        timed_out: bool,
        output_limit: Option<&'static str>,
    ) -> IsolatedCommandOutput {
        IsolatedCommandOutput {
            exit_code,
            exit_signal: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            duration_ms: 5,
            timed_out,
            cancelled: false,
            output_limit_exceeded: output_limit,
        }
    }

    fn build_mini_scratch() -> (tempfile::TempDir, crate::scratch::ScratchWorkspace) {
        let temp = tempfile::tempdir().unwrap();
        let ws_root = temp.path().join("repo");
        fs::create_dir_all(ws_root.join("src")).unwrap();
        fs::write(
            ws_root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            ws_root.join("src/lib.rs"),
            "pub const fn calc(x: i32) -> i32 { x + 1 }\npub const K: i32 = calc(1);\n",
        )
        .unwrap();
        let target_ws = discover_workspace(&ws_root, &DiscoverOptions::default()).unwrap();
        let scratch = prepare_scratch(&target_ws, &ScratchOptions::default(), None).unwrap();
        (temp, scratch)
    }

    fn make_task(id: u32, mutated_source: &str, fp_char: char) -> Stage2MutantTask {
        Stage2MutantTask {
            descriptor: MutantDescriptor {
                mutant_id: mid(id),
                fingerprint: fp(fp_char),
                file: rel("src/lib.rs"),
                line: 1,
                column: Some(38),
                end_line: Some(1),
                end_column: Some(39),
                operator: "+".to_owned(),
                replacement: "-".to_owned(),
                source_snippet: "x + 1".to_owned(),
                enclosing_item_path: "calc".to_owned(),
            },
            patch: Stage2MutantPatch {
                mutant_id: mid(id),
                file: rel("src/lib.rs"),
                mutated_source: mutated_source.to_owned(),
            },
        }
    }

    fn make_cache_session(cache_root: &Path, mutant_ids: &[u32]) -> VerdictCacheSession {
        let store = VerdictCacheStore::open(cache_root, &rel(".turtles/cache"), None).unwrap();
        let shard = CacheShardDescriptor::new("demo", "lib", "demo");
        let mut mutant_shards = BTreeMap::new();
        for &id in mutant_ids {
            mutant_shards.insert(mid(id), shard.clone());
        }
        let mut ws_files = BTreeMap::new();
        ws_files.insert(
            "src/lib.rs".to_owned(),
            CacheKey::try_from("a".repeat(64)).unwrap(),
        );
        let env = CacheKeyEnvironment {
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: env!("CARGO_PKG_VERSION").to_owned(),
            rustc_version_verbose: "rustc 1.100.1".to_owned(),
            target_triple: "x86_64-unknown-linux-gnu".to_owned(),
            cargo_profile: "test".to_owned(),
            sorted_cargo_features: Vec::new(),
            all_features: false,
            no_default_features: false,
            encoded_rustflags_blake3: CacheKey::try_from("1".repeat(64)).unwrap(),
            cargo_lock_blake3: CacheKey::try_from("2".repeat(64)).unwrap(),
            source_snapshot: WorkspaceSourceSnapshot {
                workspace_file_hashes: ws_files,
                sibling_file_hashes: BTreeMap::new(),
                combined_sources_blake3: CacheKey::try_from("3".repeat(64)).unwrap(),
                category_digests: crate::cache_inputs::SourceCategoryDigests::default(),
            },
            member_dir_prefixes: BTreeMap::from([("demo".to_owned(), String::new())]),
            build_packages: Vec::new(),
            test_packages: Vec::new(),
            test_workspace: false,
            exclude_files: Vec::new(),
            include_re: Vec::new(),
            exclude_re: Vec::new(),
            test_filters: Vec::new(),
            exclude_tests: Vec::new(),
            operators: Vec::new(),
            exclude_operators: Vec::new(),
            execution_mode: ExecutionMode::ConstFnFallback,
            weak_mutation_enabled: true,
            test_targets: Vec::new(),
            test_lib: false,
            manifest_path: None,
            mirrored_sibling_assets_blake3: empty_mirrored_sibling_assets_blake3(),
        };
        VerdictCacheSession::from_parts(store, env, mutant_shards)
    }

    #[test]
    fn classify_stage2_build_diagnostics_handles_all_error_lint_and_infra_combinations() {
        let ws = Path::new("/scratch/ws");
        let ws_span = format!("[{}]", span_json("src/lib.rs", "null"));
        let ext_span = format!(
            "[{}]",
            span_json("/rustc/hash/library/core/src/panicking.rs", "null")
        );
        let pseudo_span = format!("[{}]", span_json("<anon>", "null"));
        let macro_span = format!(
            "[{}]",
            span_json(
                "/rustc/hash/library/core/src/panicking.rs",
                &format!(
                    r#"{{"span":{},"macro_decl_name":"panic!","def_site_span":null}}"#,
                    span_json("src/lib.rs", "null")
                )
            )
        );
        let child_ws = format!(
            r#"[{{"$message_type":"diagnostic","message":"in const","code":null,"level":"note","spans":{ws_span},"children":[],"rendered":null}}]"#
        );

        // 1. Empty or summary-only -> UnattributableInfra
        assert!(matches!(
            classify_stage2_build_diagnostics(&[], ws),
            Stage2BuildClassification::UnattributableInfra { .. }
        ));
        let summary_only = vec![
            diag_json(None, "aborting due to 1 previous error", "[]", "[]"),
            diag_json(None, "could not compile `demo`", "[]", "[]"),
        ];
        assert!(matches!(
            classify_stage2_build_diagnostics(&summary_only, ws),
            Stage2BuildClassification::UnattributableInfra { .. }
        ));

        // 2. Code-less span-less diagnostic -> UnattributableInfra
        let infra_codeless = vec![diag_json(
            None,
            "failed to write output file: Disk full",
            "[]",
            "[]",
        )];
        assert!(matches!(
            classify_stage2_build_diagnostics(&infra_codeless, ws),
            Stage2BuildClassification::UnattributableInfra { .. }
        ));

        // 3. External-only span or pseudo span -> UnattributableInfra
        let external_only = vec![diag_json(
            Some("E0080"),
            "evaluation failed",
            &ext_span,
            "[]",
        )];
        assert!(matches!(
            classify_stage2_build_diagnostics(&external_only, ws),
            Stage2BuildClassification::UnattributableInfra { .. }
        ));
        let pseudo_only = vec![diag_json(
            Some("E0080"),
            "evaluation failed",
            &pseudo_span,
            "[]",
        )];
        assert!(matches!(
            classify_stage2_build_diagnostics(&pseudo_only, ws),
            Stage2BuildClassification::UnattributableInfra { .. }
        ));

        // 4. Pure E0080 (direct, macro-expanded, child-spanned, or paired with allowed lints) -> ConstEvalE0080
        let pure_e0080 = vec![diag_json(
            Some("E0080"),
            "attempt to divide by zero",
            &ws_span,
            "[]",
        )];
        assert_eq!(
            classify_stage2_build_diagnostics(&pure_e0080, ws),
            Stage2BuildClassification::ConstEvalE0080
        );
        let macro_e0080 = vec![diag_json(
            Some("E0080"),
            "explicit panic",
            &macro_span,
            "[]",
        )];
        assert_eq!(
            classify_stage2_build_diagnostics(&macro_e0080, ws),
            Stage2BuildClassification::ConstEvalE0080
        );
        let child_e0080 = vec![diag_json(
            Some("E0080"),
            "evaluation failed",
            &ext_span,
            &child_ws,
        )];
        assert_eq!(
            classify_stage2_build_diagnostics(&child_e0080, ws),
            Stage2BuildClassification::ConstEvalE0080
        );
        let paired_lints = vec![
            diag_json(Some("arithmetic_overflow"), "overflow", &ws_span, "[]"),
            diag_json(Some("unconditional_panic"), "div by zero", &ws_span, "[]"),
            diag_json(Some("E0080"), "evaluation failed", &ws_span, "[]"),
        ];
        assert_eq!(
            classify_stage2_build_diagnostics(&paired_lints, ws),
            Stage2BuildClassification::ConstEvalE0080
        );

        // 5. Lint alone without E0080 -> UnviableNonConstEval (never false Caught)
        let lint_only = vec![diag_json(
            Some("arithmetic_overflow"),
            "overflow",
            &ws_span,
            "[]",
        )];
        assert_eq!(
            classify_stage2_build_diagnostics(&lint_only, ws),
            Stage2BuildClassification::UnviableNonConstEval
        );

        // 6. long_running_const_eval alone or paired with E0080 -> LongRunningConstEval
        let long_running = vec![
            diag_json(
                Some("long_running_const_eval"),
                "const eval taking long",
                &ws_span,
                "[]",
            ),
            diag_json(Some("E0080"), "evaluation failed", &ws_span, "[]"),
        ];
        assert_eq!(
            classify_stage2_build_diagnostics(&long_running, ws),
            Stage2BuildClassification::LongRunningConstEval
        );

        // 7. Non-E0080 errors (E0308/E0277/E0369/E0015 or workspace-spanned code-less) -> UnviableNonConstEval
        for code in [
            Some("E0308"),
            Some("E0277"),
            Some("E0369"),
            Some("E0015"),
            None,
        ] {
            let mixed = vec![
                diag_json(code, "compile error", &ws_span, "[]"),
                diag_json(Some("E0080"), "evaluation failed", &ws_span, "[]"),
            ];
            assert_eq!(
                classify_stage2_build_diagnostics(&mixed, ws),
                Stage2BuildClassification::UnviableNonConstEval,
                "code {code:?} must force UnviableNonConstEval"
            );
        }
    }

    #[test]
    fn stage2_file_restore_guard_bumps_mtime_monotonically_and_restores_on_drop() {
        let (_temp, scratch) = build_mini_scratch();
        let ws_root = scratch.workspace_root();
        let file = rel("src/lib.rs");
        let clean = "pub const fn calc(x: i32) -> i32 { x + 1 }\n";
        let mutated_same_len = "pub const fn calc(x: i32) -> i32 { x - 1 }\n";
        assert_eq!(clean.len(), mutated_same_len.len());

        let abs = file.to_confined_path(&ws_root);
        fs::write(&abs, clean).unwrap();
        let initial_mtime = fs::symlink_metadata(&abs).unwrap().modified().unwrap();
        let mut floor = initial_mtime;

        // Normal restore path: overlay mtime > initial_mtime, restore mtime > overlay mtime.
        let overlay_mtime = {
            let mut guard = Stage2FileRestoreGuard::apply_overlay(
                &ws_root,
                &file,
                mutated_same_len,
                clean,
                initial_mtime,
                &mut floor,
            )
            .unwrap();
            assert_eq!(fs::read_to_string(&abs).unwrap(), mutated_same_len);
            let m = fs::symlink_metadata(&abs).unwrap().modified().unwrap();
            assert!(m > initial_mtime);
            guard.note_build_started(m);
            guard.restore().unwrap();
            m
        };
        let restored_mtime = fs::symlink_metadata(&abs).unwrap().modified().unwrap();
        assert_eq!(fs::read_to_string(&abs).unwrap(), clean);
        assert!(restored_mtime > overlay_mtime);

        // Drop path (simulated early return / error / cancel): still restores clean file and advances mtime.
        {
            let _guard = Stage2FileRestoreGuard::apply_overlay(
                &ws_root,
                &file,
                mutated_same_len,
                clean,
                restored_mtime,
                &mut floor,
            )
            .unwrap();
            assert_eq!(fs::read_to_string(&abs).unwrap(), mutated_same_len);
        }
        let drop_restored_mtime = fs::symlink_metadata(&abs).unwrap().modified().unwrap();
        assert_eq!(fs::read_to_string(&abs).unwrap(), clean);
        assert!(drop_restored_mtime > restored_mtime);
    }

    #[test]
    fn execute_const_fn_fallback_covers_e0080_cache_hits_non_cached_timeout_unviable_and_tests() {
        let (temp, scratch) = build_mini_scratch();
        let ws_root = scratch.workspace_root();
        let clean_lib = fs::read_to_string(ws_root.join("src/lib.rs")).unwrap();
        let clean_files = BTreeMap::from([(rel("src/lib.rs"), clean_lib.clone())]);

        let t_fast = tkey("fast_test");
        let t_slow = tkey("slow_test");
        let active_ids: Vec<MutantId> = (1u32..=7).map(mid).collect();
        let reached_set: BTreeSet<MutantId> = (1u32..=6).map(mid).collect();
        let mut hits = BTreeMap::new();
        hits.insert(t_fast.clone(), reached_set.clone());
        hits.insert(t_slow.clone(), reached_set);
        // Mutant 7 has zero reaching tests -> NoCoverage on clean compile.
        let reach_graph = ReachGraph::from_active_and_hits(&active_ids, hits);

        let mut timings = BTreeMap::new();
        timings.insert(
            t_fast.clone(),
            TestBaselineTiming {
                test_key: t_fast.clone(),
                baseline_duration_ms: 10,
                timeout_limit_ms: 500,
            },
        );
        timings.insert(
            t_slow.clone(),
            TestBaselineTiming {
                test_key: t_slow.clone(),
                baseline_duration_ms: 100,
                timeout_limit_ms: 1000,
            },
        );

        let initial_exe = ws_root.join("target/debug/deps/demo-old");
        let rebuilt_exe = ws_root.join("target/debug/deps/demo-rebuilt");
        let mut discovered_tests = BTreeMap::new();
        for (k, name) in [(&t_fast, "fast_test"), (&t_slow, "slow_test")] {
            discovered_tests.insert(
                k.clone(),
                DiscoveredBaselineTest {
                    key: k.clone(),
                    package_name: "demo".to_owned(),
                    executable: initial_exe.clone(),
                    member_dir: ws_root.clone(),
                    test_name: name.to_owned(),
                },
            );
        }

        let tasks = vec![
            make_task(
                1,
                "pub const fn calc(x: i32) -> i32 { x / 0 }\npub const K: i32 = calc(1);\n",
                'a',
            ),
            make_task(
                2,
                "pub const fn calc(x: i32) -> i32 { x - 1 }\npub const K: i32 = calc(1);\n",
                'b',
            ),
            make_task(
                3,
                "pub const fn calc(x: i32) -> i32 { x * 1 }\npub const K: i32 = calc(1);\n",
                'c',
            ),
            make_task(
                4,
                "pub const fn calc(x: i32) -> i32 { x + true }\npub const K: i32 = calc(1);\n",
                'd',
            ),
            make_task(
                5,
                "pub const fn calc(x: i32) -> i32 { loop {} }\npub const K: i32 = calc(1);\n",
                'e',
            ),
            make_task(
                6,
                "pub const fn calc(x: i32) -> i32 { x + 2 }\npub const K: i32 = calc(1);\n",
                'f',
            ),
            make_task(
                7,
                "pub const fn calc(x: i32) -> i32 { x + 3 }\npub const K: i32 = calc(1);\n",
                '0',
            ),
        ];

        let mut build_runner = MockBuildRunner::new();
        let build_call = Arc::new(AtomicU64::new(0));
        let build_call_clone = Arc::clone(&build_call);
        let manifest_path = ws_root.join("Cargo.toml");
        let rebuilt_exe_clone = rebuilt_exe.clone();
        build_runner
            .expect_run_build_no_run()
            .returning(move |_req, _cancel| {
                let n = build_call_clone.fetch_add(1, Ordering::AcqRel);
                match n {
                    // Mutant 1: E0080 trap
                    0 => Ok(CargoBuildOutput {
                        exit_code: Some(101),
                        stdout: compiler_msg_line(
                            Some("E0080"),
                            "attempt to divide by zero",
                            "src/lib.rs",
                        )
                        .into_bytes(),
                        stderr: Vec::new(),
                        timed_out: false,
                        cancelled: false,
                        output_limit_exceeded: None,
                    }),
                    // Mutant 2, 3, 6, 7: Clean compile with rebuilt test binary
                    1 | 2 | 5 | 6 => Ok(CargoBuildOutput {
                        exit_code: Some(0),
                        stdout: artifact_line(&manifest_path, &rebuilt_exe_clone).into_bytes(),
                        stderr: Vec::new(),
                        timed_out: false,
                        cancelled: false,
                        output_limit_exceeded: None,
                    }),
                    // Mutant 4: E0308 non-const-eval unviable
                    3 => Ok(CargoBuildOutput {
                        exit_code: Some(101),
                        stdout: compiler_msg_line(Some("E0308"), "mismatched types", "src/lib.rs")
                            .into_bytes(),
                        stderr: Vec::new(),
                        timed_out: false,
                        cancelled: false,
                        output_limit_exceeded: None,
                    }),
                    // Mutant 5: long_running_const_eval -> non-cached timeout
                    4 => Ok(CargoBuildOutput {
                        exit_code: Some(101),
                        stdout: compiler_msg_line(
                            Some("long_running_const_eval"),
                            "const eval taking a long time",
                            "src/lib.rs",
                        )
                        .into_bytes(),
                        stderr: Vec::new(),
                        timed_out: false,
                        cancelled: false,
                        output_limit_exceeded: None,
                    }),
                    _ => panic!("unexpected extra build call {n}"),
                }
            });

        let test_order: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let test_order_clone = Arc::clone(&test_order);
        let test_call = Arc::new(AtomicU64::new(0));
        let test_call_clone = Arc::clone(&test_call);
        let expected_rebuilt = rebuilt_exe.as_os_str().to_os_string();
        let mut test_runner = MockTestRunner::new();
        test_runner
            .expect_run_command()
            .returning(move |spec, _cancel| {
                assert_eq!(
                    spec.program, expected_rebuilt,
                    "must run rebuilt test binary"
                );
                let test_name = spec.args[1].to_string_lossy().into_owned();
                test_order_clone.lock().unwrap().push(test_name);
                let n = test_call_clone.fetch_add(1, Ordering::AcqRel);
                match n {
                    // Mutant 2: fast_test fails immediately -> fail-fast Caught without calling slow_test
                    0 => Ok(cmd_out(Some(101), false, None)),
                    // Mutant 3: fast_test passes, slow_test passes -> Missed
                    1 | 2 => Ok(cmd_out(Some(0), false, None)),
                    // Mutant 6: fast_test times out -> non-cached Timeout
                    3 => Ok(cmd_out(None, true, None)),
                    _ => panic!("unexpected extra test call {n}"),
                }
            });

        let progress_sink = Arc::new(RecordingProgressSink {
            snapshots: Mutex::new(Vec::new()),
        });
        let config = ConstFnFallbackConfig {
            run_id: "run-stage2-unit".to_owned(),
            heartbeat_interval: Duration::from_millis(10),
            progress_sink: Some(progress_sink.clone()),
            viable_total: 7,
            ..ConstFnFallbackConfig::default()
        };
        let clock = FakeClock::new(20);
        let cancel = CancellationToken::new();
        let mut cache = make_cache_session(temp.path(), &[1, 2, 3, 4, 5, 6, 7]);
        let mut outcome_sink = RecordingOutcomeSink {
            records: Vec::new(),
        };

        let first = execute_const_fn_fallback_mutants(
            &tasks,
            &clean_files,
            &scratch,
            &reach_graph,
            &timings,
            &discovered_tests,
            &build_runner,
            &test_runner,
            &clock,
            &config,
            &cancel,
            None,
            Some(&mut cache),
            Some(&mut outcome_sink),
        )
        .unwrap();

        assert_eq!(first.fallback_mutants_executed, 7);
        assert_eq!(first.fallback_e0080_caught, 1);
        assert_eq!(first.fallback_unviable, 1);
        assert_eq!(first.fallback_timeouts, 2);
        assert_eq!(first.cache_hits, 0);
        assert_eq!(first.cache_misses, 7);
        assert_eq!(build_call.load(Ordering::Acquire), 7);
        assert_eq!(outcome_sink.records.len(), 7);
        assert_eq!(
            *test_order.lock().unwrap(),
            vec!["fast_test", "fast_test", "slow_test", "fast_test"]
        );
        // Clean file restored after loop.
        assert_eq!(
            fs::read_to_string(ws_root.join("src/lib.rs")).unwrap(),
            clean_lib
        );

        let by_id: BTreeMap<u32, &OutcomeRecord> = first
            .outcomes
            .iter()
            .map(|r| (r.mutant_id.unwrap().get(), r))
            .collect();
        assert_eq!(by_id[&1].verdict, Verdict::Caught);
        assert_eq!(by_id[&1].execution_mode, ExecutionMode::ConstFnFallback);
        assert_eq!(
            by_id[&1].status_reason.as_deref(),
            Some(CONST_EVAL_E0080_STATUS_REASON)
        );
        assert_eq!(by_id[&1].killing_test, None);

        assert_eq!(by_id[&2].verdict, Verdict::Caught);
        assert_eq!(by_id[&2].killing_test.as_ref(), Some(&t_fast));
        assert_eq!(by_id[&2].status_reason, None);

        assert_eq!(by_id[&3].verdict, Verdict::Missed);
        assert_eq!(by_id[&4].verdict, Verdict::Unviable);
        assert_eq!(by_id[&5].verdict, Verdict::Timeout);
        assert_eq!(by_id[&6].verdict, Verdict::Timeout);
        assert_eq!(by_id[&7].verdict, Verdict::NoCoverage);
        assert!(
            progress_sink
                .snapshots
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .is_final
        );

        // Second run with fresh cache session: mutants 1, 2, 3, 7 MUST hit cache with 0 builds,
        // while non-cached 4 (Unviable), 5 (Timeout), 6 (Timeout) MUST miss cache and re-execute.
        let mut cache2 = make_cache_session(temp.path(), &[1, 2, 3, 4, 5, 6, 7]);
        let mut build_runner2 = MockBuildRunner::new();
        build_runner2
            .expect_run_build_no_run()
            .times(3)
            .returning(move |_, _| {
                Ok(CargoBuildOutput {
                    exit_code: Some(101),
                    stdout: compiler_msg_line(Some("E0308"), "still unviable", "src/lib.rs")
                        .into_bytes(),
                    stderr: Vec::new(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                })
            });
        let test_runner2 = MockTestRunner::new();
        let second = execute_const_fn_fallback_mutants(
            &tasks,
            &clean_files,
            &scratch,
            &reach_graph,
            &timings,
            &discovered_tests,
            &build_runner2,
            &test_runner2,
            &clock,
            &config,
            &cancel,
            None,
            Some(&mut cache2),
            None,
        )
        .unwrap();

        assert_eq!(second.cache_hits, 4);
        assert_eq!(second.cache_misses, 3);
        assert_eq!(second.fallback_e0080_caught, 1);
        let second_by_id: BTreeMap<u32, &OutcomeRecord> = second
            .outcomes
            .iter()
            .map(|r| (r.mutant_id.unwrap().get(), r))
            .collect();
        assert!(second_by_id[&1].cached);
        assert_eq!(
            second_by_id[&1].status_reason.as_deref(),
            Some(CONST_EVAL_E0080_STATUS_REASON)
        );
        assert!(second_by_id[&2].cached);
        assert_eq!(second_by_id[&2].status_reason, None);
        assert_eq!(second_by_id[&2].killing_test.as_ref(), Some(&t_fast));
        assert!(second_by_id[&3].cached);
        assert!(second_by_id[&7].cached);
        assert!(!second_by_id[&4].cached);
        assert!(!second_by_id[&5].cached);
        assert!(!second_by_id[&6].cached);
    }

    #[test]
    fn execute_const_fn_fallback_fails_closed_on_unattributable_infra_and_cancels_cleanly() {
        let (_temp, scratch) = build_mini_scratch();
        let ws_root = scratch.workspace_root();
        let clean_lib = fs::read_to_string(ws_root.join("src/lib.rs")).unwrap();
        let clean_files = BTreeMap::from([(rel("src/lib.rs"), clean_lib.clone())]);
        let tasks = vec![make_task(
            1,
            "pub const fn calc(x: i32) -> i32 { x - 1 }\npub const K: i32 = calc(1);\n",
            'a',
        )];
        let reach_graph = ReachGraph::default();
        let timings = BTreeMap::new();
        let discovered_tests = BTreeMap::new();
        let clock = FakeClock::new(10);
        let config = ConstFnFallbackConfig::default();

        // Unattributable infra failure -> ExecError::UnviableBuild AND clean file restored.
        let mut infra_runner = MockBuildRunner::new();
        infra_runner
            .expect_run_build_no_run()
            .times(1)
            .returning(|_, _| {
                Ok(CargoBuildOutput {
                    exit_code: Some(101),
                    stdout: compiler_msg_line(None, "linker `cc` not found", "").into_bytes(),
                    stderr: Vec::new(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                })
            });
        let test_runner = MockTestRunner::new();
        let err = execute_const_fn_fallback_mutants(
            &tasks,
            &clean_files,
            &scratch,
            &reach_graph,
            &timings,
            &discovered_tests,
            &infra_runner,
            &test_runner,
            &clock,
            &config,
            &CancellationToken::new(),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::UnviableBuild(_)));
        assert_eq!(
            fs::read_to_string(ws_root.join("src/lib.rs")).unwrap(),
            clean_lib
        );

        // Pre-cancelled token -> ExecError::Cancelled with zero builds.
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let zero_build_runner = MockBuildRunner::new();
        let cancel_err = execute_const_fn_fallback_mutants(
            &tasks,
            &clean_files,
            &scratch,
            &reach_graph,
            &timings,
            &discovered_tests,
            &zero_build_runner,
            &test_runner,
            &clock,
            &config,
            &cancelled,
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(cancel_err, ExecError::Cancelled));
    }

    #[test]
    fn stage2_fallback_forwards_test_targets_to_cargo_build_request() {
        let (_temp, scratch) = build_mini_scratch();
        let ws_root = scratch.workspace_root();
        let clean_lib = fs::read_to_string(ws_root.join("src/lib.rs")).unwrap();
        let clean_files = BTreeMap::from([(rel("src/lib.rs"), clean_lib)]);
        let tasks = vec![make_task(
            1,
            "pub const fn calc(x: i32) -> i32 { x - 1 }\npub const K: i32 = calc(1);\n",
            'b',
        )];
        let reach_graph = ReachGraph::default();
        let timings = BTreeMap::new();
        let discovered_tests = BTreeMap::new();
        let clock = FakeClock::new(10);
        let config = ConstFnFallbackConfig {
            packages: vec!["mini@0.1.0".to_owned()],
            test_targets: vec!["good_it".to_owned(), "second_it".to_owned()],
            ..ConstFnFallbackConfig::default()
        };
        assert!(format!("{config:?}").contains("test_targets"));

        let captured_targets: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured_targets);
        let mut runner = MockBuildRunner::new();
        runner
            .expect_run_build_no_run()
            .times(1)
            .returning(move |req, _| {
                *captured_clone.lock().unwrap() = req.test_targets.clone();
                Ok(CargoBuildOutput {
                    exit_code: Some(101),
                    stdout: compiler_msg_line(
                        Some("E0080"),
                        "evaluation of constant value failed",
                        "src/lib.rs",
                    )
                    .into_bytes(),
                    stderr: Vec::new(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                })
            });

        let test_runner = MockTestRunner::new();
        let outcome = execute_const_fn_fallback_mutants(
            &tasks,
            &clean_files,
            &scratch,
            &reach_graph,
            &timings,
            &discovered_tests,
            &runner,
            &test_runner,
            &clock,
            &config,
            &CancellationToken::new(),
            None,
            None,
            None,
        )
        .unwrap();

        assert_eq!(outcome.fallback_e0080_caught, 1);
        assert_eq!(
            *captured_targets.lock().unwrap(),
            vec!["good_it".to_owned(), "second_it".to_owned()]
        );
    }

    #[test]
    fn uninstrumented_workspace_guard_preserves_cache_key_cargo_lock_and_warm_hits() {
        let (temp, scratch) = build_mini_scratch();
        let ws_root = scratch.workspace_root();
        let sibling_rel = rel("src/sibling.rs");
        let sibling_path = ws_root.join("src/sibling.rs");
        let stage1_sibling =
            "pub fn sib() -> i32 { if __turtles_runtime::active() == 99 { 0 } else { 1 } }\n";
        let uninstrumented_sibling = "pub fn sib() -> i32 { 1 }\n";
        fs::write(&sibling_path, stage1_sibling).unwrap();

        let lock_path = ws_root.join("Cargo.lock");
        let lock_sentinel = "# stage2 lock sentinel\nversion = 4\n";
        fs::write(&lock_path, lock_sentinel).unwrap();

        let stage1_lib = fs::read_to_string(ws_root.join("src/lib.rs")).unwrap();
        let uninstrumented_lib =
            "pub const fn calc(x: i32) -> i32 { x + 1 }\npub const K: i32 = calc(1);\n";
        let clean_files = BTreeMap::from([(rel("src/lib.rs"), stage1_lib.clone())]);
        let uninstrumented_files = BTreeMap::from([
            (
                rel("src/lib.rs"),
                (uninstrumented_lib.to_owned(), stage1_lib.clone()),
            ),
            (
                sibling_rel.clone(),
                (uninstrumented_sibling.to_owned(), stage1_sibling.to_owned()),
            ),
        ]);

        let tasks = vec![make_task(
            1,
            "pub const fn calc(x: i32) -> i32 { x / 0 }\npub const K: i32 = calc(1);\n",
            'c',
        )];
        let reach_graph = ReachGraph::default();
        let timings = BTreeMap::new();
        let discovered_tests = BTreeMap::new();
        let clock = FakeClock::new(5);
        let config = ConstFnFallbackConfig {
            uninstrumented_workspace_files: uninstrumented_files,
            ..ConstFnFallbackConfig::default()
        };

        let mut cache = make_cache_session(temp.path(), &[1]);
        let (_, key_before) = cache
            .compute_key(&tasks[0].descriptor, &reach_graph, &discovered_tests)
            .unwrap();

        let observed_sibling_during_build = Arc::new(Mutex::new(String::new()));
        let observed_clone = Arc::clone(&observed_sibling_during_build);
        let sibling_path_clone = sibling_path.clone();
        let mut build_runner = MockBuildRunner::new();
        build_runner
            .expect_run_build_no_run()
            .times(1)
            .returning(move |_req, _| {
                *observed_clone.lock().unwrap() = fs::read_to_string(&sibling_path_clone).unwrap();
                Ok(CargoBuildOutput {
                    exit_code: Some(101),
                    stdout: compiler_msg_line(
                        Some("E0080"),
                        "evaluation of constant value failed",
                        "src/lib.rs",
                    )
                    .into_bytes(),
                    stderr: Vec::new(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                })
            });

        let test_runner = MockTestRunner::new();
        let cold = execute_const_fn_fallback_mutants(
            &tasks,
            &clean_files,
            &scratch,
            &reach_graph,
            &timings,
            &discovered_tests,
            &build_runner,
            &test_runner,
            &clock,
            &config,
            &CancellationToken::new(),
            None,
            Some(&mut cache),
            None,
        )
        .unwrap();
        assert_eq!(cold.cache_hits, 0);
        assert_eq!(cold.cache_misses, 1);
        assert_eq!(cold.fallback_e0080_caught, 1);
        assert_eq!(
            *observed_sibling_during_build.lock().unwrap(),
            uninstrumented_sibling,
            "Stage-2 build must compile against clean uninstrumented sibling source"
        );
        assert_eq!(
            fs::read_to_string(&sibling_path).unwrap(),
            stage1_sibling,
            "guard must restore converged Stage-1 sibling source on exit"
        );
        assert_eq!(
            fs::read_to_string(&lock_path).unwrap(),
            lock_sentinel,
            "guard must never mutate scratch Cargo.lock"
        );

        let (_, key_after) = cache
            .compute_key(&tasks[0].descriptor, &reach_graph, &discovered_tests)
            .unwrap();
        assert_eq!(
            key_before, key_after,
            "Stage-2 CacheKey must remain byte-identical across guard activation"
        );

        // Warm re-run: 100% cache hit with zero Cargo rebuilds and zero guard writes.
        let mut zero_build_runner = MockBuildRunner::new();
        zero_build_runner.expect_run_build_no_run().times(0);
        let warm = execute_const_fn_fallback_mutants(
            &tasks,
            &clean_files,
            &scratch,
            &reach_graph,
            &timings,
            &discovered_tests,
            &zero_build_runner,
            &test_runner,
            &clock,
            &config,
            &CancellationToken::new(),
            None,
            Some(&mut cache),
            None,
        )
        .unwrap();
        assert_eq!(warm.cache_hits, 1);
        assert_eq!(warm.cache_misses, 0);
        assert_eq!(warm.fallback_e0080_caught, 1);
    }
}
