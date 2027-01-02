//! Stage-2 single-mutant evaluation: Phase-2a `cargo check` CTFE fast-path,
//! Phase-2b `--lib`-first test staging, verified sub-second monotonic `mtime`
//! overlay/restore guards, and slot-rebased test executable mapping.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use tracing::{error, warn};
use turtles_model::{
    CanonicalTestKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, ReachGraph, TestBaselineTiming, TurtlesError,
    UnviableBuildError, Verdict, WorkspaceRelPath, open_confined_truncate_writable,
    sanitize_diagnostic_with_paths,
};

use super::test_exec::{Stage2TimeoutDetail, run_stage2_tests_batched_fail_fast};
use super::{
    CONST_EVAL_E0080_STATUS_REASON, ConstFnFallbackConfig, Stage2BuildClassification,
    Stage2MutantTask, classify_stage2_build_diagnostics_with_targets,
};
use crate::baseline::{BaselineCommandRunner, DiscoveredBaselineTest};
use crate::execute::{ExecMetrics, MutantDescriptor, order_reaching_tests};
use crate::process::{ChildFaultKind, termination_mechanism_label};
use crate::prune::{
    CargoBuildOutput, CargoBuildRequest, CargoBuildRunner, CompiledTestBinary,
    parse_cargo_build_messages,
};
use crate::worker_tmp::WorkerTempSlot;
use crate::workspace::lexical_relative;
use crate::{CancellationToken, ExecError};

const SUBSECOND_MTIME_BUMP: Duration = Duration::from_millis(10);
const COARSE_FS_MTIME_FALLBACK: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SingleStage2EvalResult {
    pub(super) verdict: Verdict,
    pub(super) killing_test: Option<CanonicalTestKey>,
    pub(super) status_reason: Option<String>,
    pub(super) is_e0080: bool,
    pub(super) is_unviable: bool,
    pub(super) is_timeout: bool,
    pub(super) worker_tmp_confined: bool,
}

fn scratch_io_err(file: &WorkspaceRelPath, err: std::io::Error) -> ExecError {
    ExecError::ScratchIo {
        path: file.as_str().to_owned(),
        kind: err.kind(),
    }
}

/// Writes `contents` through a no-follow confined handle and advances `mtime`
/// strictly past `max(last_mtime_floor, last_build_started_at, cur_mtime, prev_mtime)`
/// using a verified `+10ms` bump, falling back to `+1s` only on coarse-timestamp filesystems.
pub(super) fn write_confined_with_monotonic_mtime(
    ws_root: &Path,
    file: &WorkspaceRelPath,
    contents: &str,
    last_build_started_at: SystemTime,
    last_mtime_floor: &mut SystemTime,
) -> Result<SystemTime, ExecError> {
    let prev_mtime = fs::symlink_metadata(file.to_confined_path(ws_root))
        .ok()
        .and_then(|meta| meta.modified().ok());
    let mut handle = open_confined_truncate_writable(ws_root, file)
        .map_err(|err| ExecError::Model(TurtlesError::PathContainment(err)))?;
    handle
        .write_all(contents.as_bytes())
        .map_err(|e| scratch_io_err(file, e))?;
    handle.flush().map_err(|e| scratch_io_err(file, e))?;
    let cur_mtime = handle
        .metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .unwrap_or_else(SystemTime::now);
    let mut floor = (*last_mtime_floor)
        .max(last_build_started_at)
        .max(cur_mtime);
    if let Some(prev) = prev_mtime {
        floor = floor.max(prev);
    }
    let subsec = floor + SUBSECOND_MTIME_BUMP;
    handle
        .set_modified(subsec)
        .map_err(|e| scratch_io_err(file, e))?;
    let effective = match handle.metadata().ok().and_then(|m| m.modified().ok()) {
        Some(actual) if actual > floor => actual,
        _ => {
            let fallback = floor + COARSE_FS_MTIME_FALLBACK;
            handle
                .set_modified(fallback)
                .map_err(|e| scratch_io_err(file, e))?;
            fallback
        }
    };
    *last_mtime_floor = effective;
    Ok(effective)
}

/// RAII guard restoring a Stage-2 overlaid source file with monotonic `mtime` on exit or drop.
pub(super) struct Stage2FileRestoreGuard<'a> {
    ws_root: &'a Path,
    file: &'a WorkspaceRelPath,
    clean_source: &'a str,
    last_mtime_floor: &'a mut SystemTime,
    last_build_started_at: SystemTime,
    restored: bool,
}

impl<'a> Stage2FileRestoreGuard<'a> {
    pub(super) fn apply_overlay(
        ws_root: &'a Path,
        file: &'a WorkspaceRelPath,
        mutated_source: &str,
        clean_source: &'a str,
        last_build_started_at: SystemTime,
        last_mtime_floor: &'a mut SystemTime,
    ) -> Result<Self, ExecError> {
        write_confined_with_monotonic_mtime(
            ws_root,
            file,
            mutated_source,
            last_build_started_at,
            last_mtime_floor,
        )?;
        Ok(Self {
            ws_root,
            file,
            clean_source,
            last_mtime_floor,
            last_build_started_at,
            restored: false,
        })
    }

    pub(super) fn note_build_started(&mut self, started_at: SystemTime) {
        self.last_build_started_at = self.last_build_started_at.max(started_at);
    }

    pub(super) fn restore(mut self) -> Result<(), ExecError> {
        self.restored = true;
        write_confined_with_monotonic_mtime(
            self.ws_root,
            self.file,
            self.clean_source,
            self.last_build_started_at,
            self.last_mtime_floor,
        )
        .map(|_| ())
    }
}

impl Drop for Stage2FileRestoreGuard<'_> {
    fn drop(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;
        if let Err(err) = write_confined_with_monotonic_mtime(
            self.ws_root,
            self.file,
            self.clean_source,
            self.last_build_started_at,
            self.last_mtime_floor,
        ) {
            let clean = sanitize_diagnostic_with_paths(
                &err.to_string(),
                Some(self.ws_root),
                DEFAULT_MAX_DIAGNOSTIC_BYTES,
            );
            warn!(fallback_stage = "stage2_restore", file = %self.file, error = %clean, "failed to restore stage-2 scratch file on guard drop");
        }
    }
}

/// Lazily writes clean uninstrumented workspace sources for sequential Stage-2 runs
/// and restores converged Stage-1 sources deterministically on exit or drop.
pub(super) struct Stage2UninstrumentedWorkspaceGuard<'a> {
    ws_root: &'a Path,
    files: &'a BTreeMap<WorkspaceRelPath, (String, String)>,
    last_mtime_floor: &'a Cell<SystemTime>,
    last_build_started_at: &'a Cell<SystemTime>,
    activated: bool,
    written_paths: Vec<WorkspaceRelPath>,
}

impl<'a> Stage2UninstrumentedWorkspaceGuard<'a> {
    pub(super) fn new(
        ws_root: &'a Path,
        files: &'a BTreeMap<WorkspaceRelPath, (String, String)>,
        last_mtime_floor: &'a Cell<SystemTime>,
        last_build_started_at: &'a Cell<SystemTime>,
    ) -> Self {
        Self {
            ws_root,
            files,
            last_mtime_floor,
            last_build_started_at,
            activated: false,
            written_paths: Vec::new(),
        }
    }

    pub(super) fn activate_if_needed(&mut self) -> Result<(), ExecError> {
        if self.activated || self.files.is_empty() {
            return Ok(());
        }
        self.activated = true;
        let (mut floor, started) = (
            self.last_mtime_floor.get(),
            self.last_build_started_at.get(),
        );
        for (rel, (uninst, conv)) in self.files {
            if rel.as_str() == "Cargo.lock" || uninst == conv {
                continue;
            }
            self.written_paths.push(rel.clone());
            let res =
                write_confined_with_monotonic_mtime(self.ws_root, rel, uninst, started, &mut floor);
            self.last_mtime_floor.set(floor);
            res?;
        }
        Ok(())
    }

    pub(super) fn per_mutant_restore_source<'b>(
        &'b self,
        file: &WorkspaceRelPath,
        stage1_clean: &'b str,
    ) -> &'b str {
        if self.activated
            && let Some((uninst, _)) = self.files.get(file)
        {
            return uninst.as_str();
        }
        stage1_clean
    }

    pub(super) fn restore_all(mut self) -> Result<(), ExecError> {
        self.restore_written(true)
    }

    fn restore_written(&mut self, fail_on_err: bool) -> Result<(), ExecError> {
        let paths = std::mem::take(&mut self.written_paths);
        let (mut floor, started) = (
            self.last_mtime_floor.get(),
            self.last_build_started_at.get(),
        );
        for rel in paths {
            let Some((_, conv)) = self.files.get(&rel) else {
                continue;
            };
            let res =
                write_confined_with_monotonic_mtime(self.ws_root, &rel, conv, started, &mut floor);
            self.last_mtime_floor.set(floor);
            match res {
                Ok(_) => {}
                Err(err) if fail_on_err => return Err(err),
                Err(err) => {
                    let clean = sanitize_diagnostic_with_paths(
                        &err.to_string(),
                        Some(self.ws_root),
                        DEFAULT_MAX_DIAGNOSTIC_BYTES,
                    );
                    warn!(fallback_stage = "stage2_restore", file = %rel, error = %clean, "failed to restore stage-2 scratch file on guard drop");
                }
            }
        }
        Ok(())
    }
}

impl Drop for Stage2UninstrumentedWorkspaceGuard<'_> {
    fn drop(&mut self) {
        if !self.written_paths.is_empty() {
            let _ = self.restore_written(false);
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

fn normalized_dir_key(root: &Path, dir: &Path) -> String {
    lexical_relative(root, dir).unwrap_or_else(|| dir.to_string_lossy().replace('\\', "/"))
}

pub(super) fn map_rebuilt_test_executables(
    stage1_ws_root: &Path,
    slot_ws_root: &Path,
    compiled_test_binaries: &[CompiledTestBinary],
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
) -> BTreeMap<CanonicalTestKey, PathBuf> {
    let mut by_target: BTreeMap<(String, String, String), PathBuf> = BTreeMap::new();
    for bin in compiled_test_binaries {
        let Some(kind) = resolve_primary_target_kind(&bin.target_kinds) else {
            continue;
        };
        let dir_key = normalized_dir_key(
            slot_ws_root,
            bin.manifest_path.parent().unwrap_or(Path::new("")),
        );
        by_target.insert(
            (dir_key, kind.to_owned(), bin.target_name.clone()),
            bin.executable.clone(),
        );
    }

    let mut resolved = BTreeMap::new();
    for (test_key, disc) in discovered_tests {
        let mut parts = test_key.as_str().splitn(4, "::");
        let _pkg = parts.next();
        let exe = if let (Some(kind), Some(target_name)) = (parts.next(), parts.next()) {
            let dir_key = normalized_dir_key(stage1_ws_root, &disc.member_dir);
            by_target
                .get(&(dir_key, kind.to_owned(), target_name.to_owned()))
                .cloned()
                .unwrap_or_else(|| disc.executable.clone())
        } else {
            disc.executable.clone()
        };
        resolved.insert(test_key.clone(), exe);
    }
    resolved
}

fn evaluate_stage2_build_output(
    out: &CargoBuildOutput,
    ws_root: &Path,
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
    let class = classify_stage2_build_diagnostics_with_targets(
        &parsed.error_diagnostics,
        &parsed.error_diagnostic_targets,
        ws_root,
    );
    let reason = match &class {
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
    Ok((class, Vec::new(), reason))
}

fn emit_stage2_timeout_warning(
    descriptor: &MutantDescriptor,
    config: &ConstFnFallbackConfig,
    detail: &Stage2TimeoutDetail,
) {
    let msg = if detail.output_limit_stream.is_some() {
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
        "{msg}"
    );
}

fn map_non_compiled(
    class: Stage2BuildClassification,
    build_reason: Option<String>,
    descriptor: &MutantDescriptor,
    config: &ConstFnFallbackConfig,
    ws_root: &Path,
) -> Result<SingleStage2EvalResult, ExecError> {
    match class {
        Stage2BuildClassification::UnattributableInfra { detail } => {
            let clean = sanitize_diagnostic_with_paths(
                &detail,
                Some(ws_root),
                DEFAULT_MAX_DIAGNOSTIC_BYTES,
            );
            error!(run_id = %config.run_id, fallback_stage = "stage2_build", mutant_id = u64::from(descriptor.mutant_id.get()), fingerprint = %descriptor.fingerprint, unattributable_error = true, exit_code = 1_i64, error = %clean, "stage-2 build failed with unattributable infrastructure error");
            Err(ExecError::UnviableBuild(UnviableBuildError {
                detail: clean,
            }))
        }
        Stage2BuildClassification::ConstEvalE0080 => Ok(SingleStage2EvalResult {
            verdict: Verdict::Caught,
            killing_test: None,
            status_reason: Some(CONST_EVAL_E0080_STATUS_REASON.to_owned()),
            is_e0080: true,
            is_unviable: false,
            is_timeout: false,
            worker_tmp_confined: false,
        }),
        Stage2BuildClassification::LongRunningConstEval => {
            let reason = sanitize_diagnostic_with_paths(
                build_reason.as_deref().unwrap_or("long_running_const_eval"),
                Some(ws_root),
                DEFAULT_MAX_DIAGNOSTIC_BYTES,
            );
            warn!(run_id = %config.run_id, fallback_stage = "stage2_build", mutant_id = u64::from(descriptor.mutant_id.get()), fingerprint = %descriptor.fingerprint, status = "timeout", cache_written = false, reason = %reason, "stage-2 build timed out or exceeded const eval limit; non-cached");
            Ok(SingleStage2EvalResult {
                verdict: Verdict::Timeout,
                killing_test: None,
                status_reason: Some(reason),
                is_e0080: false,
                is_unviable: false,
                is_timeout: true,
                worker_tmp_confined: false,
            })
        }
        Stage2BuildClassification::UnviableNonConstEval => Ok(SingleStage2EvalResult {
            verdict: Verdict::Unviable,
            killing_test: None,
            status_reason: build_reason,
            is_e0080: false,
            is_unviable: true,
            is_timeout: false,
            worker_tmp_confined: false,
        }),
        Stage2BuildClassification::Compiled => unreachable!("caller checks Compiled"),
    }
}

fn is_lib_test_key(key: &CanonicalTestKey) -> bool {
    key.as_str().split("::").nth(1) == Some("lib")
}

/// Constructs a `--lib`-only build request, filtering `packages` strictly to packages
/// owning active `lib_tests` so bin-only workspace members never fail with
/// `no library targets found`.
pub(super) fn build_lib_stage_request(
    slot_request: &CargoBuildRequest,
    lib_tests: &[CanonicalTestKey],
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
) -> CargoBuildRequest {
    let mut req = slot_request.clone();
    req.test_lib = true;
    req.test_targets.clear();
    if !req.packages.is_empty() {
        let lib_pkgs: BTreeSet<&str> = lib_tests
            .iter()
            .filter_map(|k| discovered_tests.get(k).map(|d| d.package_name.as_str()))
            .collect();
        if !lib_pkgs.is_empty() {
            let filtered: Vec<String> = req
                .packages
                .iter()
                .filter(|spec| lib_pkgs.contains(spec.split('@').next().unwrap_or(spec.as_str())))
                .cloned()
                .collect();
            if !filtered.is_empty() {
                req.packages = filtered;
            }
        }
    }
    req
}

fn run_build_step(
    build_runner: &dyn CargoBuildRunner,
    request: &CargoBuildRequest,
    is_check: bool,
    ws_root: &Path,
    guard: &mut Stage2FileRestoreGuard<'_>,
    last_build_started_at: &mut SystemTime,
    cancel: &CancellationToken,
) -> Result<
    (
        Stage2BuildClassification,
        Vec<CompiledTestBinary>,
        Option<String>,
    ),
    ExecError,
> {
    let started = SystemTime::now();
    *last_build_started_at = (*last_build_started_at).max(started);
    guard.note_build_started(started);
    let out = if is_check {
        build_runner.run_check_tests(request, cancel)?
    } else {
        build_runner.run_build_no_run(request, cancel)?
    };
    evaluate_stage2_build_output(&out, ws_root)
}

/// Evaluates one uncached Stage-2 mutant using Phase-2a `cargo check` CTFE fast-path
/// and Phase-2b `--lib`-first test target staging when active tests and CLI filters permit.
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_single_stage2_mutant(
    task: &Stage2MutantTask,
    clean_restore_source: &str,
    stage1_ws_root: &Path,
    slot_ws_root: &Path,
    slot_request: &CargoBuildRequest,
    reach_graph: &ReachGraph,
    timings: &BTreeMap<CanonicalTestKey, TestBaselineTiming>,
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    build_runner: &dyn CargoBuildRunner,
    test_runner: &dyn BaselineCommandRunner,
    config: &ConstFnFallbackConfig,
    cancel: &CancellationToken,
    metrics: Option<&ExecMetrics>,
    last_mtime_floor: &mut SystemTime,
    last_build_started_at: &mut SystemTime,
    preallocated_worker_tmp: Option<&WorkerTempSlot>,
    max_test_workers_override: Option<usize>,
) -> Result<SingleStage2EvalResult, ExecError> {
    let descriptor = &task.descriptor;
    let mut guard = Stage2FileRestoreGuard::apply_overlay(
        slot_ws_root,
        &task.patch.file,
        &task.patch.mutated_source,
        clean_restore_source,
        *last_build_started_at,
        last_mtime_floor,
    )?;
    if cancel.is_cancelled() {
        return Err(ExecError::Cancelled);
    }

    let (check_class, _, check_reason) = run_build_step(
        build_runner,
        slot_request,
        true,
        slot_ws_root,
        &mut guard,
        last_build_started_at,
        cancel,
    )?;
    if check_class != Stage2BuildClassification::Compiled {
        guard.restore()?;
        return map_non_compiled(check_class, check_reason, descriptor, config, slot_ws_root);
    }

    let ordered_tests = order_reaching_tests(descriptor.mutant_id, reach_graph, timings)?;
    if ordered_tests.is_empty() {
        if config.test_lib {
            let (link_class, _, link_reason) = run_build_step(
                build_runner,
                slot_request,
                false,
                slot_ws_root,
                &mut guard,
                last_build_started_at,
                cancel,
            )?;
            guard.restore()?;
            if link_class != Stage2BuildClassification::Compiled {
                return map_non_compiled(link_class, link_reason, descriptor, config, slot_ws_root);
            }
        } else {
            guard.restore()?;
        }
        return Ok(SingleStage2EvalResult {
            verdict: Verdict::NoCoverage,
            killing_test: None,
            status_reason: None,
            is_e0080: false,
            is_unviable: false,
            is_timeout: false,
            worker_tmp_confined: false,
        });
    }

    let (lib_tests, non_lib_tests): (Vec<_>, Vec<_>) =
        ordered_tests.iter().cloned().partition(is_lib_test_key);
    let allow_lib_staging = (!config.test_lib && config.test_targets.is_empty())
        || (config.test_lib && !config.test_targets.is_empty());

    let mut worker_tmp_confined = false;
    let test_decision = if !lib_tests.is_empty() && !non_lib_tests.is_empty() && allow_lib_staging {
        let lib_req = build_lib_stage_request(slot_request, &lib_tests, discovered_tests);
        let (lib_class, lib_bins, lib_reason) = run_build_step(
            build_runner,
            &lib_req,
            false,
            slot_ws_root,
            &mut guard,
            last_build_started_at,
            cancel,
        )?;
        if lib_class != Stage2BuildClassification::Compiled {
            guard.restore()?;
            return map_non_compiled(lib_class, lib_reason, descriptor, config, slot_ws_root);
        }
        let lib_map =
            map_rebuilt_test_executables(stage1_ws_root, slot_ws_root, &lib_bins, discovered_tests);
        let lib_out = run_stage2_tests_batched_fail_fast(
            descriptor,
            &lib_tests,
            &lib_map,
            timings,
            discovered_tests,
            stage1_ws_root,
            slot_ws_root,
            test_runner,
            config,
            cancel,
            metrics,
            preallocated_worker_tmp,
            max_test_workers_override,
        )?;
        worker_tmp_confined |= lib_out.worker_tmp_confined;
        if lib_out.verdict == Verdict::Caught || lib_out.verdict == Verdict::Timeout {
            guard.restore()?;
            lib_out
        } else {
            let (full_class, full_bins, full_reason) = run_build_step(
                build_runner,
                slot_request,
                false,
                slot_ws_root,
                &mut guard,
                last_build_started_at,
                cancel,
            )?;
            guard.restore()?;
            if full_class != Stage2BuildClassification::Compiled {
                return map_non_compiled(full_class, full_reason, descriptor, config, slot_ws_root);
            }
            let full_map = map_rebuilt_test_executables(
                stage1_ws_root,
                slot_ws_root,
                &full_bins,
                discovered_tests,
            );
            run_stage2_tests_batched_fail_fast(
                descriptor,
                &non_lib_tests,
                &full_map,
                timings,
                discovered_tests,
                stage1_ws_root,
                slot_ws_root,
                test_runner,
                config,
                cancel,
                metrics,
                preallocated_worker_tmp,
                max_test_workers_override,
            )?
        }
    } else {
        let use_lib_only = !lib_tests.is_empty()
            && non_lib_tests.is_empty()
            && !config.test_lib
            && config.test_targets.is_empty();
        let active_req = if use_lib_only {
            build_lib_stage_request(slot_request, &lib_tests, discovered_tests)
        } else {
            slot_request.clone()
        };
        let (link_class, link_bins, link_reason) = run_build_step(
            build_runner,
            &active_req,
            false,
            slot_ws_root,
            &mut guard,
            last_build_started_at,
            cancel,
        )?;
        guard.restore()?;
        if link_class != Stage2BuildClassification::Compiled {
            return map_non_compiled(link_class, link_reason, descriptor, config, slot_ws_root);
        }
        let rebuilt_map = map_rebuilt_test_executables(
            stage1_ws_root,
            slot_ws_root,
            &link_bins,
            discovered_tests,
        );
        run_stage2_tests_batched_fail_fast(
            descriptor,
            &ordered_tests,
            &rebuilt_map,
            timings,
            discovered_tests,
            stage1_ws_root,
            slot_ws_root,
            test_runner,
            config,
            cancel,
            metrics,
            preallocated_worker_tmp,
            max_test_workers_override,
        )?
    };

    worker_tmp_confined |= test_decision.worker_tmp_confined;
    if let Some(detail) = &test_decision.timeout_detail {
        emit_stage2_timeout_warning(descriptor, config, detail);
    }
    let status_reason = test_decision
        .timeout_detail
        .as_ref()
        .map(|d| d.status_reason.clone());
    Ok(SingleStage2EvalResult {
        verdict: test_decision.verdict,
        killing_test: test_decision.killing_test,
        status_reason,
        is_e0080: false,
        is_unviable: false,
        is_timeout: test_decision.verdict == Verdict::Timeout,
        worker_tmp_confined,
    })
}
