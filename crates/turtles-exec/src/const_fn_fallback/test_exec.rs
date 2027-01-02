//! Stage-2 batched and `jobs`-bounded parallel test executor reusing
//! `crate::execute::batch`, `WorkerTempPool` (`jobs > 1`), streaming `libtest`
//! early-stop, and deterministic fastest-first `Caught > Timeout > Missed` resolution.
//! Emits zero tracing events or spans directly.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crossbeam_channel::bounded;
use turtles_model::{
    CanonicalTestKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, TestBaselineTiming, Verdict,
    sanitize_diagnostic_with_paths,
};

use super::ConstFnFallbackConfig;
use crate::baseline::{BaselineCommandRunner, DiscoveredBaselineTest, build_child_test_env};
use crate::execute::batch::{
    ADAPTIVE_BISECT_FLOOR_MS, PlannedBatchTest, PlannedTestBatch, build_batch_args,
    finalize_batches_for_workers, parse_libtest_failed_tests, parse_libtest_passed_tests,
    plan_same_binary_batches, select_fastest_failing_test,
};
use crate::execute::bisect::filter_passed_fail_safe;
use crate::execute::{ExecMetrics, MutantDescriptor};
use crate::ipc::{
    ChildIpcEnv, extract_runtime_ipc_diagnostic, has_runtime_ipc_stderr, is_runtime_ipc_failure,
};
use crate::process::{
    ChildFaultKind, EarlyStopCommandOutput, IsolatedCommandSpec, LibtestEarlyStopPolicy,
    PipeReaderSlot, classify_child_fault, termination_mechanism_label,
};
use crate::worker_tmp::{WorkerTempPool, WorkerTempSlot};
use crate::workspace::lexical_relative;
use crate::{CancellationToken, ExecError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Stage2TimeoutDetail {
    pub(super) test_key: CanonicalTestKey,
    pub(super) timeout_ms: u64,
    pub(super) output_limit_stream: Option<&'static str>,
    pub(super) status_reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Stage2TestExecOutcome {
    pub(super) verdict: Verdict,
    pub(super) killing_test: Option<CanonicalTestKey>,
    pub(super) timeout_detail: Option<Stage2TimeoutDetail>,
    pub(super) worker_tmp_confined: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BatchDecision {
    Caught(CanonicalTestKey, usize),
    Timeout(Stage2TimeoutDetail, usize),
}

enum BatchOutcome {
    Passed,
    Decided(BatchDecision),
    SiblingCancelled,
}

fn merge_decision(existing: Option<BatchDecision>, incoming: BatchDecision) -> BatchDecision {
    match (existing, incoming) {
        (None, inc) => inc,
        (Some(cur @ BatchDecision::Caught(_, _)), BatchDecision::Timeout(_, _)) => cur,
        (Some(BatchDecision::Timeout(_, _)), inc @ BatchDecision::Caught(_, _)) => inc,
        (Some(cur @ BatchDecision::Caught(_, a)), inc @ BatchDecision::Caught(_, b))
        | (Some(cur @ BatchDecision::Timeout(_, a)), inc @ BatchDecision::Timeout(_, b)) => {
            if b < a { inc } else { cur }
        }
    }
}

#[derive(Clone, Copy)]
struct ExecCtx<'a> {
    ws_root: &'a Path,
    runner: &'a dyn BaselineCommandRunner,
    cfg: &'a ConstFnFallbackConfig,
    pool_cancel: &'a CancellationToken,
    metrics: Option<&'a ExecMetrics>,
    jobs: usize,
    effective_workers: usize,
    available_cpus: usize,
}

impl<'a> ExecCtx<'a> {
    fn invoke(
        self,
        batch: &PlannedTestBatch<'_>,
        slot: Option<&WorkerTempSlot>,
        pipe_slot: Option<&PipeReaderSlot>,
        batch_cancel: &CancellationToken,
        policy: Option<&LibtestEarlyStopPolicy>,
    ) -> Result<Option<EarlyStopCommandOutput>, ExecError> {
        if self.pool_cancel.is_cancelled() {
            return Err(ExecError::Cancelled);
        }
        if batch_cancel.is_cancelled() {
            return Ok(None);
        }
        if let Some(s) = slot
            && let Err(err) = s.verify_confined()
        {
            if matches!(err, ExecError::ScratchMirror { .. })
                && let Some(m) = self.metrics
            {
                m.record_confinement_rejected();
            }
            return Err(err);
        }
        let mut ipc = ChildIpcEnv::baseline(None);
        if let Some(s) = slot {
            ipc = ipc.with_worker_temp_dir(s.path());
        }
        let (env_set, env_remove) =
            build_child_test_env(&ipc, batch.member_dir, batch.package_name);
        let spec = IsolatedCommandSpec {
            program: batch.executable.as_os_str().to_os_string(),
            args: build_batch_args(batch),
            current_dir: batch.member_dir.to_path_buf(),
            env_set,
            env_remove,
            timeout: Duration::from_millis(batch.total_timeout_ms.max(1)),
            max_stdout_bytes: self.cfg.max_stdout_bytes,
            max_stderr_bytes: self.cfg.max_stderr_bytes,
        };
        let res = if let Some(pol) = policy {
            self.runner.run_command_with_early_stop_and_pipe_slot(
                &spec,
                batch_cancel,
                pol,
                pipe_slot,
            )
        } else {
            self.runner
                .run_command_with_pipe_slot(&spec, batch_cancel, pipe_slot)
                .map(|output| EarlyStopCommandOutput {
                    output,
                    early_stopped: false,
                })
        };
        if let Some(s) = slot {
            s.clean_contents();
        }
        let sibling_cancelled = batch_cancel.is_cancelled() && !self.pool_cancel.is_cancelled();
        let out = match res {
            Ok(out) => out,
            Err(ExecError::Cancelled) if sibling_cancelled => return Ok(None),
            Err(err) => return Err(err),
        };
        if out.output.cancelled {
            return if sibling_cancelled {
                Ok(None)
            } else {
                Err(ExecError::Cancelled)
            };
        }
        let ipc_fail = if out.early_stopped {
            has_runtime_ipc_stderr(&out.output.stderr)
        } else {
            is_runtime_ipc_failure(out.output.exit_code, &out.output.stderr)
        };
        if ipc_fail {
            return Err(ExecError::IpcContract {
                detail: extract_runtime_ipc_diagnostic(&out.output.stderr, Some(self.ws_root)),
            });
        }
        Ok(Some(out))
    }

    fn run_single(
        self,
        item: &PlannedBatchTest<'_>,
        slot: Option<&WorkerTempSlot>,
        pipe_slot: Option<&PipeReaderSlot>,
        batch_cancel: &CancellationToken,
    ) -> Result<BatchOutcome, ExecError> {
        let Some(EarlyStopCommandOutput { output: out, .. }) = self.invoke(
            &PlannedTestBatch::single(*item),
            slot,
            pipe_slot,
            batch_cancel,
            None,
        )?
        else {
            return Ok(BatchOutcome::SiblingCancelled);
        };
        if out.output_limit_exceeded.is_some() || out.timed_out {
            if let Some(m) = self.metrics {
                m.record_child_fault(ChildFaultKind::Timeout);
            }
            let mech = termination_mechanism_label();
            let raw = match out.output_limit_exceeded {
                Some(s) => format!(
                    "stage2_test_output_limit_exceeded:{s}; test={}; termination={mech}",
                    item.key
                ),
                None => format!(
                    "stage2_test_timeout; test={}; limit_ms={}; termination={mech}",
                    item.key, item.effective_timeout_ms
                ),
            };
            let detail = Stage2TimeoutDetail {
                test_key: item.key.clone(),
                timeout_ms: item.effective_timeout_ms,
                output_limit_stream: out.output_limit_exceeded,
                status_reason: sanitize_diagnostic_with_paths(
                    &raw,
                    Some(self.ws_root),
                    DEFAULT_MAX_DIAGNOSTIC_BYTES,
                ),
            };
            return Ok(BatchOutcome::Decided(BatchDecision::Timeout(
                detail,
                item.ordered_index,
            )));
        }
        if out.exit_code == Some(0) {
            return Ok(BatchOutcome::Passed);
        }
        if let Some(fault) = classify_child_fault(&out)
            && let Some(m) = self.metrics
        {
            m.record_child_fault(fault);
        }
        Ok(BatchOutcome::Decided(BatchDecision::Caught(
            item.key.clone(),
            item.ordered_index,
        )))
    }

    fn resolve_partial_failure(
        self,
        slice: &[PlannedBatchTest<'_>],
        stdout: &[u8],
        slot: Option<&WorkerTempSlot>,
        pipe_slot: Option<&PipeReaderSlot>,
        batch_cancel: &CancellationToken,
    ) -> Result<Option<BatchOutcome>, ExecError> {
        let failed = parse_libtest_failed_tests(stdout);
        let Some((idx, key)) = select_fastest_failing_test(slice, &failed) else {
            return Ok(None);
        };
        let passed = parse_libtest_passed_tests(stdout);
        for item in &slice[..idx] {
            if passed.contains(&item.discovered.test_name) {
                continue;
            }
            match self.run_single(item, slot, pipe_slot, batch_cancel)? {
                BatchOutcome::SiblingCancelled => return Ok(Some(BatchOutcome::SiblingCancelled)),
                caught @ BatchOutcome::Decided(BatchDecision::Caught(_, _)) => {
                    return Ok(Some(caught));
                }
                BatchOutcome::Passed | BatchOutcome::Decided(BatchDecision::Timeout(_, _)) => {}
            }
        }
        Ok(Some(BatchOutcome::Decided(BatchDecision::Caught(
            key.clone(),
            slice[idx].ordered_index,
        ))))
    }

    fn bisect_slice(
        self,
        slice: &[PlannedBatchTest<'_>],
        is_slow_tier: bool,
        already_probed_whole: bool,
        slot: Option<&WorkerTempSlot>,
        pipe_slot: Option<&PipeReaderSlot>,
        batch_cancel: &CancellationToken,
    ) -> Result<BatchOutcome, ExecError> {
        if self.pool_cancel.is_cancelled() {
            return Err(ExecError::Cancelled);
        }
        if batch_cancel.is_cancelled() {
            return Ok(BatchOutcome::SiblingCancelled);
        }
        if slice.is_empty() {
            return Ok(BatchOutcome::Passed);
        }
        if slice.len() == 1 {
            return self.run_single(&slice[0], slot, pipe_slot, batch_cancel);
        }

        let mut filtered_storage: Option<Vec<PlannedBatchTest<'_>>> = None;
        if !already_probed_whole {
            let sub_batch = PlannedTestBatch::from_slice_with_floor(
                slice,
                self.jobs,
                self.effective_workers,
                self.available_cpus,
                self.cfg.timeout_multiplier,
                is_slow_tier,
                ADAPTIVE_BISECT_FLOOR_MS,
            );
            let policy = LibtestEarlyStopPolicy {
                ordered_test_names: sub_batch
                    .tests
                    .iter()
                    .map(|t| t.discovered.test_name.clone())
                    .collect(),
                grace_after_non_first_failure: Duration::from_millis(
                    sub_batch.total_baseline_ms.saturating_mul(2).max(50),
                ),
            };
            let Some(EarlyStopCommandOutput {
                output: out,
                early_stopped,
            }) = self.invoke(&sub_batch, slot, pipe_slot, batch_cancel, Some(&policy))?
            else {
                return Ok(BatchOutcome::SiblingCancelled);
            };

            if early_stopped || (out.timed_out && out.output_limit_exceeded.is_none()) {
                if let Some(res) =
                    self.resolve_partial_failure(slice, &out.stdout, slot, pipe_slot, batch_cancel)?
                {
                    return Ok(res);
                }
                if out.timed_out {
                    let remaining = filter_passed_fail_safe(slice, &out.stdout);
                    if remaining.len() == 1 {
                        return self.run_single(&remaining[0], slot, pipe_slot, batch_cancel);
                    }
                    if remaining.len() < slice.len() {
                        filtered_storage = Some(remaining);
                    }
                }
            } else if out.output_limit_exceeded.is_none() {
                if out.exit_code == Some(0) {
                    return Ok(BatchOutcome::Passed);
                }
                if out.exit_code == Some(101) {
                    let failed = parse_libtest_failed_tests(&out.stdout);
                    if let Some((idx, key)) = select_fastest_failing_test(slice, &failed) {
                        if let Some(fault) = classify_child_fault(&out)
                            && let Some(m) = self.metrics
                        {
                            m.record_child_fault(fault);
                        }
                        return Ok(BatchOutcome::Decided(BatchDecision::Caught(
                            key.clone(),
                            slice[idx].ordered_index,
                        )));
                    }
                }
            }
        }

        let target = filtered_storage.as_deref().unwrap_or(slice);
        let mid = target.len() / 2;
        let (left, right) = target.split_at(mid);
        match self.bisect_slice(left, is_slow_tier, false, slot, pipe_slot, batch_cancel)? {
            BatchOutcome::Passed => {
                self.bisect_slice(right, is_slow_tier, false, slot, pipe_slot, batch_cancel)
            }
            other => Ok(other),
        }
    }

    fn run_batch(
        self,
        batch: &PlannedTestBatch<'_>,
        slot: Option<&WorkerTempSlot>,
        pipe_slot: Option<&PipeReaderSlot>,
        batch_cancel: &CancellationToken,
    ) -> Result<BatchOutcome, ExecError> {
        if batch.tests.len() == 1 {
            return self.run_single(&batch.tests[0], slot, pipe_slot, batch_cancel);
        }
        let policy = LibtestEarlyStopPolicy {
            ordered_test_names: batch
                .tests
                .iter()
                .map(|t| t.discovered.test_name.clone())
                .collect(),
            grace_after_non_first_failure: Duration::from_millis(
                batch.total_baseline_ms.saturating_mul(2).max(50),
            ),
        };
        let Some(EarlyStopCommandOutput {
            output: out,
            early_stopped,
        }) = self.invoke(batch, slot, pipe_slot, batch_cancel, Some(&policy))?
        else {
            return Ok(BatchOutcome::SiblingCancelled);
        };

        if early_stopped || (out.timed_out && out.output_limit_exceeded.is_none()) {
            if let Some(res) = self.resolve_partial_failure(
                &batch.tests,
                &out.stdout,
                slot,
                pipe_slot,
                batch_cancel,
            )? {
                return Ok(res);
            }
        } else if out.output_limit_exceeded.is_none() {
            if out.exit_code == Some(0) {
                return Ok(BatchOutcome::Passed);
            }
            if out.exit_code == Some(101) {
                let failed = parse_libtest_failed_tests(&out.stdout);
                if let Some((idx, key)) = select_fastest_failing_test(&batch.tests, &failed) {
                    if let Some(fault) = classify_child_fault(&out)
                        && let Some(m) = self.metrics
                    {
                        m.record_child_fault(fault);
                    }
                    return Ok(BatchOutcome::Decided(BatchDecision::Caught(
                        key.clone(),
                        batch.tests[idx].ordered_index,
                    )));
                }
            }
        }

        let remaining = if out.timed_out && out.output_limit_exceeded.is_none() {
            filter_passed_fail_safe(&batch.tests, &out.stdout)
        } else {
            batch.tests.clone()
        };
        let already_probed_whole = remaining.len() == batch.tests.len();
        self.bisect_slice(
            &remaining,
            batch.is_slow_tier,
            already_probed_whole,
            slot,
            pipe_slot,
            batch_cancel,
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_stage2_tests_batched_fail_fast(
    descriptor: &MutantDescriptor,
    ordered_tests: &[CanonicalTestKey],
    rebuilt_executables: &BTreeMap<CanonicalTestKey, PathBuf>,
    timings: &BTreeMap<CanonicalTestKey, TestBaselineTiming>,
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    stage1_workspace_root: &Path,
    slot_workspace_root: &Path,
    test_runner: &dyn BaselineCommandRunner,
    config: &ConstFnFallbackConfig,
    cancel: &CancellationToken,
    metrics: Option<&ExecMetrics>,
    preallocated_worker_tmp: Option<&WorkerTempSlot>,
    max_test_workers_override: Option<usize>,
) -> Result<Stage2TestExecOutcome, ExecError> {
    if ordered_tests.is_empty() {
        return Ok(Stage2TestExecOutcome {
            verdict: Verdict::NoCoverage,
            killing_test: None,
            timeout_detail: None,
            worker_tmp_confined: false,
        });
    }
    let mid = descriptor.mutant_id.get();
    let rebase_member_dirs = stage1_workspace_root != slot_workspace_root;
    let (mut rebuilt_disc, mut eff_timings) = (BTreeMap::new(), BTreeMap::new());
    for key in ordered_tests {
        let Some(orig_disc) = discovered_tests.get(key) else {
            return Err(ExecError::IpcContract {
                detail: format!("missing discovered test '{key}' for stage-2 mutant {mid}"),
            });
        };
        let mut r = orig_disc.clone();
        if let Some(exe) = rebuilt_executables.get(key) {
            r.executable = exe.clone();
        }
        if rebase_member_dirs
            && let Some(rel) = lexical_relative(stage1_workspace_root, &orig_disc.member_dir)
        {
            if rel == "." {
                r.member_dir = slot_workspace_root.to_path_buf();
            } else if rel != ".." && !rel.starts_with("../") {
                r.member_dir = slot_workspace_root.join(rel);
            }
        }
        rebuilt_disc.insert(key.clone(), r);
        let Some(orig_timing) = timings.get(key) else {
            return Err(ExecError::IpcContract {
                detail: format!("missing baseline timing '{key}' for stage-2 mutant {mid}"),
            });
        };
        let mut t = orig_timing.clone();
        t.timeout_limit_ms = t.timeout_limit_ms.max(config.min_timeout_ms).max(1);
        eff_timings.insert(key.clone(), t);
    }

    let jobs = max_test_workers_override.unwrap_or(config.jobs).max(1);
    let cpus = thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1)
        .max(1);
    let mut batches = plan_same_binary_batches(
        descriptor.mutant_id,
        ordered_tests,
        &eff_timings,
        &rebuilt_disc,
        None,
        config.timeout_multiplier,
        jobs,
        jobs,
        cpus,
        false,
    )?;
    let workers = jobs.min(batches.len()).max(1);
    finalize_batches_for_workers(&mut batches, jobs, workers, cpus, config.timeout_multiplier);

    let owned_tmp_pool = if preallocated_worker_tmp.is_none()
        && jobs > 1
        && let Some(root) = config.worker_tmp_root.as_deref()
    {
        match WorkerTempPool::create(root, workers) {
            Ok(pool) => Some(pool),
            Err(err) => {
                if matches!(err, ExecError::ScratchMirror { .. })
                    && let Some(m) = metrics
                {
                    m.record_confinement_rejected();
                }
                return Err(err);
            }
        }
    } else {
        None
    };
    let worker_tmp_confined = preallocated_worker_tmp.is_some() || owned_tmp_pool.is_some();
    let ctx = ExecCtx {
        ws_root: slot_workspace_root,
        runner: test_runner,
        cfg: config,
        pool_cancel: cancel,
        metrics,
        jobs,
        effective_workers: workers,
        available_cpus: cpus,
    };

    let best = execute_batches(
        ctx,
        &batches,
        workers,
        owned_tmp_pool.as_ref(),
        preallocated_worker_tmp,
    )?;
    drop(owned_tmp_pool);
    let (verdict, killing_test, timeout_detail) = match best {
        Some(BatchDecision::Caught(k, _)) => (Verdict::Caught, Some(k), None),
        Some(BatchDecision::Timeout(d, _)) => (Verdict::Timeout, None, Some(d)),
        None => (Verdict::Missed, None, None),
    };
    Ok(Stage2TestExecOutcome {
        verdict,
        killing_test,
        timeout_detail,
        worker_tmp_confined,
    })
}

fn execute_batches(
    ctx: ExecCtx<'_>,
    batches: &[PlannedTestBatch<'_>],
    workers: usize,
    pool: Option<&WorkerTempPool>,
    preallocated_slot: Option<&WorkerTempSlot>,
) -> Result<Option<BatchDecision>, ExecError> {
    if workers <= 1 {
        let slot = preallocated_slot.or_else(|| pool.and_then(|p| p.slot(1)));
        let pipe_slot = PipeReaderSlot::new()?;
        for b in batches {
            match ctx.run_batch(b, slot, Some(&pipe_slot), ctx.pool_cancel)? {
                BatchOutcome::Passed => {}
                BatchOutcome::SiblingCancelled => return Err(ExecError::Cancelled),
                BatchOutcome::Decided(d) => return Ok(Some(d)),
            }
        }
        return Ok(None);
    }
    let min_idx: Vec<usize> = batches
        .iter()
        .map(|b| b.tests.first().map_or(usize::MAX, |t| t.ordered_index))
        .collect();
    let mutant_cancel = ctx.pool_cancel.child();
    let cancels: Vec<_> = (0..batches.len()).map(|_| mutant_cancel.child()).collect();
    let (task_tx, task_rx) = bounded(workers);
    let (res_tx, res_rx) = bounded(workers);
    let (mut best, mut fatal): (Option<BatchDecision>, Option<ExecError>) = (None, None);
    let mut pipe_slots: Vec<PipeReaderSlot> = Vec::with_capacity(workers);
    for _ in 0..workers {
        pipe_slots.push(PipeReaderSlot::new()?);
    }

    thread::scope(|scope| {
        for (w, pipe_slot) in pipe_slots.into_iter().enumerate() {
            let (rx, tx) = (task_rx.clone(), res_tx.clone());
            let slot = pool.and_then(|p| p.slot((w as u64) + 1));
            let cancels_ref = &cancels;
            scope.spawn(move || {
                let pipe_slot = pipe_slot;
                while let Ok(idx) = rx.recv() {
                    let _ = tx.send(ctx.run_batch(
                        &batches[idx],
                        slot,
                        Some(&pipe_slot),
                        &cancels_ref[idx],
                    ));
                }
                drop(pipe_slot);
            });
        }
        drop(res_tx);

        let (mut next, mut in_flight) = (0usize, 0usize);
        loop {
            let stop_dispatch = fatal.is_some()
                || ctx.pool_cancel.is_cancelled()
                || matches!(best, Some(BatchDecision::Timeout(_, _)));
            while !stop_dispatch && in_flight < workers && next < batches.len() {
                if let Some(BatchDecision::Caught(_, best_idx)) = &best
                    && min_idx[next] > *best_idx
                {
                    next += 1;
                    continue;
                }
                let _ = task_tx.send(next);
                next += 1;
                in_flight += 1;
            }
            if in_flight == 0 {
                break;
            }
            let Ok(res) = res_rx.recv() else { break };
            in_flight -= 1;
            match res {
                Err(err) => {
                    mutant_cancel.cancel();
                    let replace = fatal.is_none()
                        || (matches!(fatal, Some(ExecError::Cancelled))
                            && !matches!(err, ExecError::Cancelled));
                    if replace {
                        fatal = Some(err);
                    }
                }
                Ok(BatchOutcome::Passed | BatchOutcome::SiblingCancelled) => {}
                Ok(BatchOutcome::Decided(d)) => {
                    best = Some(merge_decision(best.take(), d));
                    if let Some(BatchDecision::Caught(_, best_idx)) = &best {
                        for (j, tok) in cancels.iter().enumerate() {
                            if min_idx[j] > *best_idx {
                                tok.cancel();
                            }
                        }
                    }
                }
            }
        }
        drop(task_tx);
    });
    fatal.map_or(Ok(best), Err)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use turtles_model::{Fingerprint, MutantId, WorkspaceRelPath};

    use super::*;
    use crate::process::IsolatedCommandOutput;
    use crate::worker_tmp::{TMPDIR_ENV, WORKER_TMP_DIR_REL};

    fn tkey(name: &str) -> CanonicalTestKey {
        CanonicalTestKey::from_parts("demo", "lib", "demo", name).unwrap()
    }

    fn base_out(exit_code: Option<i32>, timed_out: bool, stdout: &[u8]) -> IsolatedCommandOutput {
        IsolatedCommandOutput {
            exit_code,
            exit_signal: None,
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
            timed_out,
            cancelled: false,
            output_limit_exceeded: None,
            duration_ms: 1,
        }
    }

    fn run_case(
        id: u32,
        count: usize,
        split: bool,
        scratch: &Path,
        runner: &dyn BaselineCommandRunner,
        cfg: &ConstFnFallbackConfig,
    ) -> Stage2TestExecOutcome {
        let desc = MutantDescriptor {
            mutant_id: MutantId::try_from(id).unwrap(),
            fingerprint: Fingerprint::try_from("a".repeat(64)).unwrap(),
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line: 1,
            column: None,
            end_line: None,
            end_column: None,
            operator: "+".into(),
            replacement: "-".into(),
            source_snippet: String::new(),
            enclosing_item_path: "f".into(),
        };
        let (mut ordered, mut rebuilt, mut timings, mut disc) = (
            Vec::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        for i in 0..count {
            let (name, k) = (format!("t_{i:02}"), tkey(&format!("t_{i:02}")));
            let exe = PathBuf::from(if split {
                format!("/scratch/bin/demo-{i}")
            } else {
                "/scratch/bin/demo".into()
            });
            rebuilt.insert(k.clone(), exe.clone());
            timings.insert(
                k.clone(),
                TestBaselineTiming {
                    test_key: k.clone(),
                    baseline_duration_ms: 2,
                    timeout_limit_ms: 5_000,
                },
            );
            disc.insert(
                k.clone(),
                DiscoveredBaselineTest {
                    key: k.clone(),
                    package_name: "demo".into(),
                    executable: exe,
                    member_dir: PathBuf::from("/scratch/ws"),
                    test_name: name,
                },
            );
            ordered.push(k);
        }
        run_stage2_tests_batched_fail_fast(
            &desc,
            &ordered,
            &rebuilt,
            &timings,
            &disc,
            scratch,
            scratch,
            runner,
            cfg,
            &CancellationToken::new(),
            None,
            None,
            None,
        )
        .unwrap()
    }

    struct Stub(&'static str, AtomicUsize, Mutex<BTreeSet<String>>);

    impl BaselineCommandRunner for Stub {
        fn run_command(
            &self,
            spec: &IsolatedCommandSpec,
            _: &CancellationToken,
        ) -> Result<IsolatedCommandOutput, ExecError> {
            self.1.fetch_add(1, Ordering::AcqRel);
            match self.0 {
                "temp" => {
                    let (_, val) = spec.env_set.iter().find(|(k, _)| k == TMPDIR_ENV).unwrap();
                    let tmp = val.to_string_lossy().into_owned();
                    let marker = PathBuf::from(&tmp).join("worker_file.tmp");
                    assert!(!marker.exists());
                    fs::write(&marker, "ok").unwrap();
                    self.2.lock().unwrap().insert(tmp);
                    Ok(base_out(Some(0), false, b""))
                }
                "race" => {
                    if spec.program == "/scratch/bin/demo-0" {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Ok(base_out(Some(101), false, b""))
                }
                "timeout" => Ok(base_out(None, true, b"")),
                _ => Ok(base_out(Some(0), false, b"")),
            }
        }

        fn run_command_with_early_stop(
            &self,
            spec: &IsolatedCommandSpec,
            cancel: &CancellationToken,
            _: &LibtestEarlyStopPolicy,
        ) -> Result<EarlyStopCommandOutput, ExecError> {
            let (output, early_stopped) = match self.0 {
                "early_stop" => (base_out(None, false, b"test t_00 ... FAILED\n"), true),
                "early_stop_second" => (base_out(None, false, b"test t_01 ... FAILED\n"), true),
                _ => (self.run_command(spec, cancel)?, false),
            };
            Ok(EarlyStopCommandOutput {
                output,
                early_stopped,
            })
        }
    }

    #[test]
    fn batched_parallel_worker_tmp_early_stop_determinism_and_timeout() {
        let mut b = tempfile::Builder::new();
        b.prefix("turtles-s2-exec-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            b.permissions(fs::Permissions::from_mode(0o700));
        }
        let scratch = b.tempdir().unwrap();
        let wtmp = scratch.path().join(WORKER_TMP_DIR_REL);
        let mk = |m| Stub(m, AtomicUsize::new(0), Mutex::new(BTreeSet::new()));
        let def = ConstFnFallbackConfig::default();

        let r_tmp = mk("temp");
        let cfg_tmp = ConstFnFallbackConfig {
            jobs: 4,
            worker_tmp_root: Some(wtmp.clone()),
            ..def.clone()
        };
        let out_tmp = run_case(1, 20, false, scratch.path(), &r_tmp, &cfg_tmp);
        assert!(out_tmp.verdict == Verdict::Missed && out_tmp.worker_tmp_confined);
        // MAX_BATCH_TESTS = 64 -> all 20 fast tests fit in 1 batch!
        assert!(r_tmp.1.load(Ordering::Acquire) == 1 && !r_tmp.2.lock().unwrap().is_empty());
        assert!(!wtmp.exists());
        // Verify 70 fast tests split cleanly into 2 batches (64 + 6).
        let r_split = mk("temp");
        let out_split = run_case(6, 70, false, scratch.path(), &r_split, &cfg_tmp);
        assert!(out_split.verdict == Verdict::Missed && out_split.worker_tmp_confined);
        assert_eq!(r_split.1.load(Ordering::Acquire), 2);
        let es = run_case(2, 4, false, scratch.path(), &mk("early_stop"), &def);
        assert!(es.verdict == Verdict::Caught && es.killing_test == Some(tkey("t_00")));
        let es2 = run_case(5, 3, false, scratch.path(), &mk("early_stop_second"), &def);
        assert!(es2.verdict == Verdict::Caught && es2.killing_test == Some(tkey("t_01")));
        let par_cfg = ConstFnFallbackConfig {
            jobs: 2,
            ..def.clone()
        };
        let par = run_case(3, 2, true, scratch.path(), &mk("race"), &par_cfg);
        assert!(par.verdict == Verdict::Caught && par.killing_test == Some(tkey("t_00")));
        let to = run_case(4, 1, false, scratch.path(), &mk("timeout"), &def);
        assert!(
            to.verdict == Verdict::Timeout
                && !to.verdict.is_cacheable()
                && to.timeout_detail.is_some()
        );
        // Verify Stage-2 multi-test batch timeout bisects cleanly down to isolated confirmation.
        let to_multi = run_case(7, 4, false, scratch.path(), &mk("timeout"), &def);
        assert!(
            to_multi.verdict == Verdict::Timeout
                && !to_multi.verdict.is_cacheable()
                && to_multi.killing_test.is_none()
                && to_multi.timeout_detail.is_some()
        );
    }
}
