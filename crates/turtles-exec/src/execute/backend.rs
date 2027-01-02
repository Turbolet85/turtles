//! Single-build mutant-schemata execution backend and isolated test output classification.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::path::Path;
use std::thread;
use std::time::Duration;

use tracing::{Span, error, info_span, warn};
use turtles_model::{
    CanonicalTestKey, MutantId, OutcomeRecord, ReachGraph, TestBaselineTiming, Verdict,
};

use super::batch::{
    PlannedBatchTest, PlannedTestBatch, build_batch_args, parse_libtest_failed_tests,
    parse_libtest_passed_tests, plan_same_binary_batches, select_fastest_failing_test,
};
use super::bisect::{
    BisectOps, BisectScheduleConfig, SubBatchProbe, confirm_unconfirmed_faster,
    fallback_or_bisect_batch,
};
use super::prepare::build_outcome_record;
use super::scheduler::{BatchDecision, BatchOutcome};
use super::timeout_control::{
    TimeoutAttribution, TimeoutCause, format_timeout_status_reason,
    is_index_advancing_helper_zero_fn_value,
};
use super::{
    ExecMetrics, MutantDescriptor, MutantRunConfig, execution_mode_label, order_reaching_tests,
};
use crate::baseline::{BaselineCommandRunner, Clock, DiscoveredBaselineTest, build_child_test_env};
use crate::ipc::{
    ChildIpcEnv, extract_runtime_ipc_diagnostic, has_runtime_ipc_stderr, is_runtime_ipc_failure,
};
use crate::process::{
    ChildFaultKind, EarlyStopCommandOutput, IsolatedCommandOutput, IsolatedCommandSpec,
    LibtestEarlyStopPolicy, PipeReaderSlot, classify_child_fault, termination_mechanism_label,
};
use crate::worker_tmp::WorkerTempSlot;
use crate::{
    CancellationToken, ExecError, ExecutionBackend, ExecutionOutcome, ExecutionRequest,
    os_type_label,
};

/// Result of executing one [`PlannedTestBatch`] on a worker slot.
pub(super) struct BatchExecutionResult {
    pub(super) outcome: BatchOutcome,
    pub(super) tests_run: u64,
}

struct MutantCoreResult {
    verdict: Verdict,
    killing_test: Option<CanonicalTestKey>,
    timeout_attribution: Option<TimeoutAttribution>,
    duration_ms: u64,
    tests_run: u64,
}

/// Single-build mutant-schemata execution backend running compiled test binaries
/// in isolated OS process groups / Job Objects.
pub struct SingleBuildExecutionBackend<'a> {
    reach_graph: &'a ReachGraph,
    timings: &'a BTreeMap<CanonicalTestKey, TestBaselineTiming>,
    discovered_tests: &'a BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    scratch_workspace_root: &'a Path,
    runner: &'a dyn BaselineCommandRunner,
    clock: &'a dyn Clock,
    config: &'a MutantRunConfig,
    effective_workers: usize,
    available_cpus: usize,
    metrics: Option<&'a ExecMetrics>,
}

impl<'a> SingleBuildExecutionBackend<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        reach_graph: &'a ReachGraph,
        timings: &'a BTreeMap<CanonicalTestKey, TestBaselineTiming>,
        discovered_tests: &'a BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
        scratch_workspace_root: &'a Path,
        runner: &'a dyn BaselineCommandRunner,
        clock: &'a dyn Clock,
        config: &'a MutantRunConfig,
    ) -> Self {
        let available_cpus = thread::available_parallelism()
            .map(NonZeroUsize::get)
            .unwrap_or(1)
            .max(1);
        Self {
            reach_graph,
            timings,
            discovered_tests,
            scratch_workspace_root,
            runner,
            clock,
            config,
            effective_workers: config.jobs.max(1),
            available_cpus,
            metrics: None,
        }
    }

    pub fn with_effective_workers(mut self, effective_workers: usize) -> Self {
        self.effective_workers = effective_workers.max(1);
        self
    }

    #[cfg(test)]
    pub(super) fn with_available_cpus(mut self, available_cpus: usize) -> Self {
        self.available_cpus = available_cpus.max(1);
        self
    }

    pub fn with_metrics(mut self, metrics: Option<&'a ExecMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Executes one mutant and returns its complete [`OutcomeRecord`] plus the number
    /// of reaching test subprocess invocations performed (`0` for native `no_coverage`).
    pub fn execute_mutant_detailed(
        &self,
        descriptor: &MutantDescriptor,
        worker_id: u64,
        cancel: &CancellationToken,
    ) -> Result<(OutcomeRecord, u64), ExecError> {
        let index_helper_zero_fn_value = is_index_advancing_helper_zero_fn_value(descriptor);
        let core = self.execute_mutant_core(
            descriptor.mutant_id,
            descriptor.fingerprint.as_str(),
            worker_id,
            None,
            index_helper_zero_fn_value,
            cancel,
        )?;
        let status_reason = core
            .timeout_attribution
            .as_ref()
            .map(format_timeout_status_reason);
        let record = build_outcome_record(
            descriptor,
            None,
            core.verdict,
            core.duration_ms,
            core.killing_test,
            self.reach_graph
                .tests_for_mutant(descriptor.mutant_id)
                .to_vec(),
            false,
            status_reason,
        );
        Ok((record, core.tests_run))
    }

    fn execute_mutant_core(
        &self,
        mutant_id: MutantId,
        fingerprint_label: &str,
        worker_id: u64,
        timeout_override_ms: Option<u64>,
        index_helper_zero_fn_value: bool,
        cancel: &CancellationToken,
    ) -> Result<MutantCoreResult, ExecError> {
        if cancel.is_cancelled() {
            return Err(ExecError::Cancelled);
        }

        let ordered_tests = order_reaching_tests(mutant_id, self.reach_graph, self.timings)?;
        if ordered_tests.is_empty() {
            return Ok(MutantCoreResult {
                verdict: Verdict::NoCoverage,
                killing_test: None,
                timeout_attribution: None,
                duration_ms: 0,
                tests_run: 0,
            });
        }

        let mutant_started_ms = self.clock.now_ms();
        let mut tests_run = 0u64;
        let batches = plan_same_binary_batches(
            mutant_id,
            &ordered_tests,
            self.timings,
            self.discovered_tests,
            timeout_override_ms,
            self.config.timeout_multiplier,
            self.config.jobs.max(1),
            self.effective_workers,
            self.available_cpus,
            index_helper_zero_fn_value,
        )?;

        for batch in &batches {
            let batch_res = self.execute_planned_batch(
                mutant_id,
                fingerprint_label,
                worker_id,
                batch,
                ordered_tests.len(),
                index_helper_zero_fn_value,
                None,
                None,
                cancel,
                cancel,
            )?;
            tests_run = tests_run.saturating_add(batch_res.tests_run);
            match batch_res.outcome {
                BatchOutcome::Passed => {}
                BatchOutcome::SiblingCancelled => return Err(ExecError::Cancelled),
                BatchOutcome::Decided(BatchDecision::Caught { killing_test, .. }) => {
                    let total_ms = self.clock.now_ms().saturating_sub(mutant_started_ms);
                    return Ok(MutantCoreResult {
                        verdict: Verdict::Caught,
                        killing_test: Some(killing_test),
                        timeout_attribution: None,
                        duration_ms: total_ms,
                        tests_run,
                    });
                }
                BatchOutcome::Decided(BatchDecision::Timeout { attribution, .. }) => {
                    let total_ms = self.clock.now_ms().saturating_sub(mutant_started_ms);
                    return Ok(MutantCoreResult {
                        verdict: Verdict::Timeout,
                        killing_test: None,
                        timeout_attribution: Some(attribution),
                        duration_ms: total_ms,
                        tests_run,
                    });
                }
            }
        }

        let total_ms = self.clock.now_ms().saturating_sub(mutant_started_ms);
        Ok(MutantCoreResult {
            verdict: Verdict::Missed,
            killing_test: None,
            timeout_attribution: None,
            duration_ms: total_ms,
            tests_run,
        })
    }

    /// Executes a single [`PlannedTestBatch`] under two-level cancellation tokens:
    /// `pool_cancel` triggers fatal [`ExecError::Cancelled`], whereas `batch_cancel`
    /// without `pool_cancel` returns benign [`BatchOutcome::SiblingCancelled`].
    #[allow(clippy::too_many_arguments)]
    pub(super) fn execute_planned_batch(
        &self,
        mutant_id: MutantId,
        fingerprint_label: &str,
        worker_id: u64,
        batch: &PlannedTestBatch<'_>,
        total_ordered_tests: usize,
        index_helper_zero_fn_value: bool,
        worker_tmp: Option<&WorkerTempSlot>,
        pipe_slot: Option<&PipeReaderSlot>,
        pool_cancel: &CancellationToken,
        batch_cancel: &CancellationToken,
    ) -> Result<BatchExecutionResult, ExecError> {
        if pool_cancel.is_cancelled() {
            return Err(ExecError::Cancelled);
        }
        if batch_cancel.is_cancelled() {
            return Ok(BatchExecutionResult {
                outcome: BatchOutcome::SiblingCancelled,
                tests_run: 0,
            });
        }

        let mut ipc_env = ChildIpcEnv::mutant(mutant_id);
        if let Some(slot) = worker_tmp {
            ipc_env = ipc_env.with_worker_temp_dir(slot.path());
        }
        let mut tests_run = 0u64;
        let outcome = if batch.tests.len() == 1 {
            let item = &batch.tests[0];
            let remaining = total_ordered_tests.saturating_sub(item.ordered_index + 1);
            self.run_single_test_item(
                mutant_id,
                fingerprint_label,
                worker_id,
                item,
                &ipc_env,
                remaining,
                index_helper_zero_fn_value,
                worker_tmp,
                pipe_slot,
                pool_cancel,
                batch_cancel,
                &mut tests_run,
            )?
        } else {
            self.run_multi_test_batch(
                mutant_id,
                fingerprint_label,
                worker_id,
                batch,
                &ipc_env,
                total_ordered_tests,
                index_helper_zero_fn_value,
                worker_tmp,
                pipe_slot,
                pool_cancel,
                batch_cancel,
                &mut tests_run,
            )?
        };

        Ok(BatchExecutionResult { outcome, tests_run })
    }

    fn verify_worker_tmp_slot(&self, worker_tmp: Option<&WorkerTempSlot>) -> Result<(), ExecError> {
        if let Some(slot) = worker_tmp
            && let Err(err) = slot.verify_confined()
        {
            if matches!(err, ExecError::ScratchMirror { .. })
                && let Some(m) = self.metrics
            {
                m.record_confinement_rejected();
            }
            return Err(err);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn run_single_test_item(
        &self,
        mutant_id: MutantId,
        fingerprint_label: &str,
        worker_id: u64,
        item: &PlannedBatchTest<'_>,
        ipc_env: &ChildIpcEnv,
        remaining: usize,
        index_helper_zero_fn_value: bool,
        worker_tmp: Option<&WorkerTempSlot>,
        pipe_slot: Option<&PipeReaderSlot>,
        pool_cancel: &CancellationToken,
        batch_cancel: &CancellationToken,
        tests_run: &mut u64,
    ) -> Result<BatchOutcome, ExecError> {
        let single_batch = PlannedTestBatch::single(*item);
        let spec = self.build_batch_spec(&single_batch, ipc_env);

        let exec_span = info_span!(
            "ipc.mutant_exec",
            "otel.kind" = "client",
            "os.type" = os_type_label(),
            run_id = %self.config.run_id,
            worker_id = worker_id,
            mutant_id = u64::from(mutant_id.get()),
            fingerprint = fingerprint_label,
            test_key = %item.key,
            baseline_duration_ms = item.timing.baseline_duration_ms,
            timeout_limit_ms = item.effective_timeout_ms,
            termination_mechanism = termination_mechanism_label(),
            worker_tmp_confined = worker_tmp.is_some(),
            fault = tracing::field::Empty,
            child_exit_signal = tracing::field::Empty,
            duration_ms = tracing::field::Empty,
            status = tracing::field::Empty,
            cache_written = false,
        );
        let _entered = exec_span.enter();

        self.verify_worker_tmp_slot(worker_tmp)?;

        let test_started_ms = self.clock.now_ms();
        let run_res = self
            .runner
            .run_command_with_pipe_slot(&spec, batch_cancel, pipe_slot);
        if let Some(slot) = worker_tmp {
            slot.clean_contents();
        }
        let out = match run_res {
            Ok(out) => out,
            Err(ExecError::Cancelled)
                if batch_cancel.is_cancelled() && !pool_cancel.is_cancelled() =>
            {
                exec_span.record("status", "cancelled");
                return Ok(BatchOutcome::SiblingCancelled);
            }
            Err(err) => return Err(err),
        };
        let test_duration_ms = self.clock.now_ms().saturating_sub(test_started_ms);
        *tests_run += 1;

        exec_span.record("duration_ms", test_duration_ms);
        if let Some(sig) = out.exit_signal {
            exec_span.record("child_exit_signal", i64::from(sig));
        }

        self.evaluate_test_output(
            &exec_span,
            &out,
            mutant_id,
            worker_id,
            item,
            remaining,
            index_helper_zero_fn_value,
            pool_cancel,
            batch_cancel,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_multi_test_batch(
        &self,
        mutant_id: MutantId,
        fingerprint_label: &str,
        worker_id: u64,
        batch: &PlannedTestBatch<'_>,
        ipc_env: &ChildIpcEnv,
        total_ordered_tests: usize,
        index_helper_zero_fn_value: bool,
        worker_tmp: Option<&WorkerTempSlot>,
        pipe_slot: Option<&PipeReaderSlot>,
        pool_cancel: &CancellationToken,
        batch_cancel: &CancellationToken,
        tests_run: &mut u64,
    ) -> Result<BatchOutcome, ExecError> {
        let first_key = batch.tests[0].key;
        let spec = self.build_batch_spec(batch, ipc_env);

        let exec_span = info_span!(
            "ipc.mutant_exec",
            "otel.kind" = "client",
            "os.type" = os_type_label(),
            run_id = %self.config.run_id,
            worker_id = worker_id,
            mutant_id = u64::from(mutant_id.get()),
            fingerprint = fingerprint_label,
            test_key = %first_key,
            baseline_duration_ms = batch.total_baseline_ms,
            timeout_limit_ms = batch.total_timeout_ms,
            termination_mechanism = termination_mechanism_label(),
            worker_tmp_confined = worker_tmp.is_some(),
            fault = tracing::field::Empty,
            child_exit_signal = tracing::field::Empty,
            duration_ms = tracing::field::Empty,
            status = tracing::field::Empty,
            cache_written = false,
        );
        let _entered = exec_span.enter();

        self.verify_worker_tmp_slot(worker_tmp)?;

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

        let batch_started_ms = self.clock.now_ms();
        let run_res = self.runner.run_command_with_early_stop_and_pipe_slot(
            &spec,
            batch_cancel,
            &policy,
            pipe_slot,
        );
        if let Some(slot) = worker_tmp {
            slot.clean_contents();
        }
        let EarlyStopCommandOutput {
            output: out,
            early_stopped,
        } = match run_res {
            Ok(out) => out,
            Err(ExecError::Cancelled)
                if batch_cancel.is_cancelled() && !pool_cancel.is_cancelled() =>
            {
                exec_span.record("status", "cancelled");
                return Ok(BatchOutcome::SiblingCancelled);
            }
            Err(err) => return Err(err),
        };
        let batch_duration_ms = self.clock.now_ms().saturating_sub(batch_started_ms);
        *tests_run += 1;

        exec_span.record("duration_ms", batch_duration_ms);
        if !early_stopped && let Some(sig) = out.exit_signal {
            exec_span.record("child_exit_signal", i64::from(sig));
        }

        if out.cancelled {
            exec_span.record("status", "cancelled");
            if batch_cancel.is_cancelled() && !pool_cancel.is_cancelled() {
                return Ok(BatchOutcome::SiblingCancelled);
            }
            return Err(ExecError::Cancelled);
        }

        if (early_stopped && has_runtime_ipc_stderr(&out.stderr))
            || (!early_stopped && is_runtime_ipc_failure(out.exit_code, &out.stderr))
        {
            return Err(self.record_ipc_failure(
                &exec_span,
                &out.stderr,
                mutant_id,
                worker_id,
                first_key,
            ));
        }

        if early_stopped {
            let failed = parse_libtest_failed_tests(&out.stdout);
            if let Some((winner_idx, winner_key)) =
                select_fastest_failing_test(&batch.tests, &failed)
            {
                let passed = parse_libtest_passed_tests(&out.stdout);
                let unconfirmed_faster: Vec<&PlannedBatchTest<'_>> = batch.tests[..winner_idx]
                    .iter()
                    .filter(|item| !passed.contains(&item.discovered.test_name))
                    .collect();
                let winner_ordered_index = batch.tests[winner_idx].ordered_index;
                if unconfirmed_faster.is_empty() {
                    let remaining = total_ordered_tests.saturating_sub(winner_ordered_index + 1);
                    self.record_caught_without_fault(
                        &exec_span, mutant_id, worker_id, winner_key, remaining,
                    );
                    return Ok(BatchOutcome::Decided(BatchDecision::Caught {
                        killing_test: winner_key.clone(),
                        ordered_test_index: winner_ordered_index,
                    }));
                }

                exec_span.record("status", "fallback");
                drop(_entered);
                let mut ops = BackendBisectOps {
                    backend: self,
                    mutant_id,
                    fingerprint_label,
                    worker_id,
                    ipc_env,
                    total_ordered_tests,
                    index_helper_zero_fn_value,
                    worker_tmp,
                    pipe_slot,
                    pool_cancel,
                    batch_cancel,
                    tests_run,
                };
                return confirm_unconfirmed_faster(
                    &mut ops,
                    &unconfirmed_faster,
                    winner_key,
                    winner_ordered_index,
                );
            }
        } else {
            if out.exit_code == Some(0) && !out.timed_out && out.output_limit_exceeded.is_none() {
                exec_span.record("status", "passed");
                return Ok(BatchOutcome::Passed);
            }

            if out.exit_code == Some(101) && !out.timed_out && out.output_limit_exceeded.is_none() {
                let failed = parse_libtest_failed_tests(&out.stdout);
                if let Some((winner_idx, winner_key)) =
                    select_fastest_failing_test(&batch.tests, &failed)
                {
                    let winner_ordered_index = batch.tests[winner_idx].ordered_index;
                    let remaining = total_ordered_tests.saturating_sub(winner_ordered_index + 1);
                    self.record_child_fault_and_cancel_siblings(
                        &exec_span, &out, mutant_id, worker_id, winner_key, remaining,
                    );
                    return Ok(BatchOutcome::Decided(BatchDecision::Caught {
                        killing_test: winner_key.clone(),
                        ordered_test_index: winner_ordered_index,
                    }));
                }
            }

            if out.timed_out && out.output_limit_exceeded.is_none() {
                let failed = parse_libtest_failed_tests(&out.stdout);
                if let Some((winner_idx, winner_key)) =
                    select_fastest_failing_test(&batch.tests, &failed)
                {
                    let passed = parse_libtest_passed_tests(&out.stdout);
                    let unconfirmed_faster: Vec<&PlannedBatchTest<'_>> = batch.tests[..winner_idx]
                        .iter()
                        .filter(|item| !passed.contains(&item.discovered.test_name))
                        .collect();
                    let winner_ordered_index = batch.tests[winner_idx].ordered_index;
                    if unconfirmed_faster.is_empty() {
                        let remaining =
                            total_ordered_tests.saturating_sub(winner_ordered_index + 1);
                        self.record_caught_without_fault(
                            &exec_span, mutant_id, worker_id, winner_key, remaining,
                        );
                        return Ok(BatchOutcome::Decided(BatchDecision::Caught {
                            killing_test: winner_key.clone(),
                            ordered_test_index: winner_ordered_index,
                        }));
                    }

                    exec_span.record("status", "fallback");
                    drop(_entered);
                    let mut ops = BackendBisectOps {
                        backend: self,
                        mutant_id,
                        fingerprint_label,
                        worker_id,
                        ipc_env,
                        total_ordered_tests,
                        index_helper_zero_fn_value,
                        worker_tmp,
                        pipe_slot,
                        pool_cancel,
                        batch_cancel,
                        tests_run,
                    };
                    return confirm_unconfirmed_faster(
                        &mut ops,
                        &unconfirmed_faster,
                        winner_key,
                        winner_ordered_index,
                    );
                }
            }
        }

        // Timeout, output-limit exceeded, signal crash, or unattributed failure:
        // skip already-passed tests and bisect with adaptive soft-probe sub-batches
        // down to isolated single-test confirmation at full `effective_timeout_ms`.
        exec_span.record("status", "fallback");
        drop(_entered);

        let bisect_cfg = BisectScheduleConfig {
            jobs: self.config.jobs.max(1),
            effective_workers: self.effective_workers,
            available_cpus: self.available_cpus,
            timeout_multiplier: self.config.timeout_multiplier,
            is_slow_tier: batch.is_slow_tier,
        };
        let mut ops = BackendBisectOps {
            backend: self,
            mutant_id,
            fingerprint_label,
            worker_id,
            ipc_env,
            total_ordered_tests,
            index_helper_zero_fn_value,
            worker_tmp,
            pipe_slot,
            pool_cancel,
            batch_cancel,
            tests_run,
        };
        fallback_or_bisect_batch(&mut ops, &batch.tests, &out, bisect_cfg)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_bisect_sub_batch(
        &self,
        mutant_id: MutantId,
        fingerprint_label: &str,
        worker_id: u64,
        batch: &PlannedTestBatch<'_>,
        ipc_env: &ChildIpcEnv,
        worker_tmp: Option<&WorkerTempSlot>,
        pipe_slot: Option<&PipeReaderSlot>,
        pool_cancel: &CancellationToken,
        batch_cancel: &CancellationToken,
        tests_run: &mut u64,
    ) -> Result<SubBatchProbe, ExecError> {
        let first_key = batch.tests[0].key;
        let spec = self.build_batch_spec(batch, ipc_env);

        let exec_span = info_span!(
            "ipc.mutant_exec",
            "otel.kind" = "client",
            "os.type" = os_type_label(),
            run_id = %self.config.run_id,
            worker_id = worker_id,
            mutant_id = u64::from(mutant_id.get()),
            fingerprint = fingerprint_label,
            test_key = %first_key,
            baseline_duration_ms = batch.total_baseline_ms,
            timeout_limit_ms = batch.total_timeout_ms,
            termination_mechanism = termination_mechanism_label(),
            worker_tmp_confined = worker_tmp.is_some(),
            fault = tracing::field::Empty,
            child_exit_signal = tracing::field::Empty,
            duration_ms = tracing::field::Empty,
            status = tracing::field::Empty,
            cache_written = false,
        );
        let _entered = exec_span.enter();

        self.verify_worker_tmp_slot(worker_tmp)?;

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

        let started_ms = self.clock.now_ms();
        let run_res = self.runner.run_command_with_early_stop_and_pipe_slot(
            &spec,
            batch_cancel,
            &policy,
            pipe_slot,
        );
        if let Some(slot) = worker_tmp {
            slot.clean_contents();
        }
        let completed = match run_res {
            Ok(out) => out,
            Err(ExecError::Cancelled)
                if batch_cancel.is_cancelled() && !pool_cancel.is_cancelled() =>
            {
                exec_span.record("status", "cancelled");
                return Ok(SubBatchProbe::SiblingCancelled);
            }
            Err(err) => return Err(err),
        };
        let duration_ms = self.clock.now_ms().saturating_sub(started_ms);
        *tests_run += 1;
        exec_span.record("duration_ms", duration_ms);
        if !completed.early_stopped
            && let Some(sig) = completed.output.exit_signal
        {
            exec_span.record("child_exit_signal", i64::from(sig));
        }

        if completed.output.cancelled {
            exec_span.record("status", "cancelled");
            if batch_cancel.is_cancelled() && !pool_cancel.is_cancelled() {
                return Ok(SubBatchProbe::SiblingCancelled);
            }
            return Err(ExecError::Cancelled);
        }
        if (completed.early_stopped && has_runtime_ipc_stderr(&completed.output.stderr))
            || (!completed.early_stopped
                && is_runtime_ipc_failure(completed.output.exit_code, &completed.output.stderr))
        {
            return Err(self.record_ipc_failure(
                &exec_span,
                &completed.output.stderr,
                mutant_id,
                worker_id,
                first_key,
            ));
        }
        exec_span.record("status", "fallback");
        Ok(SubBatchProbe::Completed(completed))
    }

    fn build_batch_spec(
        &self,
        batch: &PlannedTestBatch<'_>,
        ipc_env: &ChildIpcEnv,
    ) -> IsolatedCommandSpec {
        let (env_set, env_remove) =
            build_child_test_env(ipc_env, batch.member_dir, batch.package_name);
        IsolatedCommandSpec {
            program: batch.executable.as_os_str().to_os_string(),
            args: build_batch_args(batch),
            current_dir: batch.member_dir.to_path_buf(),
            env_set,
            env_remove,
            timeout: Duration::from_millis(batch.total_timeout_ms),
            max_stdout_bytes: self.config.max_stdout_bytes,
            max_stderr_bytes: self.config.max_stderr_bytes,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_test_output(
        &self,
        exec_span: &Span,
        out: &IsolatedCommandOutput,
        mutant_id: MutantId,
        worker_id: u64,
        item: &PlannedBatchTest<'_>,
        remaining: usize,
        index_helper_zero_fn_value: bool,
        pool_cancel: &CancellationToken,
        batch_cancel: &CancellationToken,
    ) -> Result<BatchOutcome, ExecError> {
        let test_key = item.key;

        if out.cancelled {
            exec_span.record("status", "cancelled");
            if batch_cancel.is_cancelled() && !pool_cancel.is_cancelled() {
                return Ok(BatchOutcome::SiblingCancelled);
            }
            return Err(ExecError::Cancelled);
        }

        if is_runtime_ipc_failure(out.exit_code, &out.stderr) {
            return Err(self.record_ipc_failure(
                exec_span,
                &out.stderr,
                mutant_id,
                worker_id,
                test_key,
            ));
        }

        if let Some(stream) = out.output_limit_exceeded {
            let attribution = TimeoutAttribution {
                test_key: test_key.clone(),
                baseline_duration_ms: item.timing.baseline_duration_ms,
                timeout_limit_ms: item.effective_timeout_ms,
                termination_mechanism: termination_mechanism_label(),
                cause: TimeoutCause::OutputLimitExceeded(stream),
                index_helper_zero_fn_value,
            };
            let reason = format_timeout_status_reason(&attribution);
            self.record_timeout_fault(
                exec_span,
                mutant_id,
                worker_id,
                test_key,
                item.timing.baseline_duration_ms,
                item.effective_timeout_ms,
                &reason,
                "mutant test output limit exceeded; classified as timeout",
            );
            return Ok(BatchOutcome::Decided(BatchDecision::Timeout {
                attribution,
                ordered_test_index: item.ordered_index,
            }));
        }

        if out.timed_out {
            let attribution = TimeoutAttribution {
                test_key: test_key.clone(),
                baseline_duration_ms: item.timing.baseline_duration_ms,
                timeout_limit_ms: item.effective_timeout_ms,
                termination_mechanism: termination_mechanism_label(),
                cause: TimeoutCause::BudgetExceeded,
                index_helper_zero_fn_value,
            };
            let reason = format_timeout_status_reason(&attribution);
            self.record_timeout_fault(
                exec_span,
                mutant_id,
                worker_id,
                test_key,
                item.timing.baseline_duration_ms,
                item.effective_timeout_ms,
                &reason,
                "mutant test timed out; process tree terminated",
            );
            return Ok(BatchOutcome::Decided(BatchDecision::Timeout {
                attribution,
                ordered_test_index: item.ordered_index,
            }));
        }

        if out.exit_code == Some(0) {
            exec_span.record("status", "passed");
            return Ok(BatchOutcome::Passed);
        }

        self.record_child_fault_and_cancel_siblings(
            exec_span, out, mutant_id, worker_id, test_key, remaining,
        );
        Ok(BatchOutcome::Decided(BatchDecision::Caught {
            killing_test: test_key.clone(),
            ordered_test_index: item.ordered_index,
        }))
    }

    fn record_ipc_failure(
        &self,
        exec_span: &Span,
        stderr: &[u8],
        mutant_id: MutantId,
        worker_id: u64,
        test_key: &CanonicalTestKey,
    ) -> ExecError {
        let detail = extract_runtime_ipc_diagnostic(stderr, Some(self.scratch_workspace_root));
        exec_span.record("status", "ipc_error");
        error!(
            run_id = %self.config.run_id,
            worker_id = worker_id,
            mutant_id = u64::from(mutant_id.get()),
            test_key = %test_key,
            "error.category" = "ipc_contract",
            exit_code = 1_i64,
            status = "ipc_error",
            reason = %detail,
            "injected runtime failed closed during mutant execution"
        );
        ExecError::IpcContract { detail }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_timeout_fault(
        &self,
        exec_span: &Span,
        mutant_id: MutantId,
        worker_id: u64,
        test_key: &CanonicalTestKey,
        baseline_duration_ms: u64,
        timeout_limit_ms: u64,
        reason: &str,
        message: &str,
    ) {
        exec_span.record("fault", ChildFaultKind::Timeout.as_str());
        exec_span.record("status", "timeout");
        if let Some(m) = self.metrics {
            m.record_child_fault(ChildFaultKind::Timeout);
        }
        warn!(
            run_id = %self.config.run_id,
            worker_id = worker_id,
            mutant_id = u64::from(mutant_id.get()),
            test_key = %test_key,
            baseline_duration_ms = baseline_duration_ms,
            timeout_limit_ms = timeout_limit_ms,
            termination_mechanism = termination_mechanism_label(),
            fault = ChildFaultKind::Timeout.as_str(),
            status = "timeout",
            cache_written = false,
            reason = %reason,
            "{message}"
        );
    }

    fn record_child_fault_and_cancel_siblings(
        &self,
        exec_span: &Span,
        out: &IsolatedCommandOutput,
        mutant_id: MutantId,
        worker_id: u64,
        test_key: &CanonicalTestKey,
        remaining: usize,
    ) {
        if let Some(fault) = classify_child_fault(out) {
            exec_span.record("fault", fault.as_str());
            if let Some(m) = self.metrics {
                m.record_child_fault(fault);
            }
            warn!(
                run_id = %self.config.run_id,
                worker_id = worker_id,
                mutant_id = u64::from(mutant_id.get()),
                test_key = %test_key,
                termination_mechanism = termination_mechanism_label(),
                fault = fault.as_str(),
                status = "caught",
                reason = "mutant child fault isolated and contained",
                "mutant child fault isolated; classified as caught"
            );
        }

        self.record_caught_without_fault(exec_span, mutant_id, worker_id, test_key, remaining);
    }

    fn record_caught_without_fault(
        &self,
        exec_span: &Span,
        mutant_id: MutantId,
        worker_id: u64,
        test_key: &CanonicalTestKey,
        remaining: usize,
    ) {
        exec_span.record("status", "caught");
        if remaining > 0 {
            let _cancel_span = info_span!(
                "exec.cancel_siblings_fail_fast",
                "otel.kind" = "internal",
                "os.type" = os_type_label(),
                run_id = %self.config.run_id,
                worker_id = worker_id,
                mutant_id = u64::from(mutant_id.get()),
                test_key = %test_key,
                count = remaining as u64,
            )
            .entered();
        }
    }
}

struct BackendBisectOps<'b, 'a> {
    backend: &'b SingleBuildExecutionBackend<'a>,
    mutant_id: MutantId,
    fingerprint_label: &'b str,
    worker_id: u64,
    ipc_env: &'b ChildIpcEnv,
    total_ordered_tests: usize,
    index_helper_zero_fn_value: bool,
    worker_tmp: Option<&'b WorkerTempSlot>,
    pipe_slot: Option<&'b PipeReaderSlot>,
    pool_cancel: &'b CancellationToken,
    batch_cancel: &'b CancellationToken,
    tests_run: &'b mut u64,
}

impl BisectOps for BackendBisectOps<'_, '_> {
    fn is_pool_cancelled(&self) -> bool {
        self.pool_cancel.is_cancelled()
    }

    fn is_batch_cancelled(&self) -> bool {
        self.batch_cancel.is_cancelled()
    }

    fn run_single_confirm(
        &mut self,
        item: &PlannedBatchTest<'_>,
    ) -> Result<BatchOutcome, ExecError> {
        let remaining = self
            .total_ordered_tests
            .saturating_sub(item.ordered_index + 1);
        self.backend.run_single_test_item(
            self.mutant_id,
            self.fingerprint_label,
            self.worker_id,
            item,
            self.ipc_env,
            remaining,
            self.index_helper_zero_fn_value,
            self.worker_tmp,
            self.pipe_slot,
            self.pool_cancel,
            self.batch_cancel,
            self.tests_run,
        )
    }

    fn run_sub_batch(&mut self, batch: &PlannedTestBatch<'_>) -> Result<SubBatchProbe, ExecError> {
        self.backend.run_bisect_sub_batch(
            self.mutant_id,
            self.fingerprint_label,
            self.worker_id,
            batch,
            self.ipc_env,
            self.worker_tmp,
            self.pipe_slot,
            self.pool_cancel,
            self.batch_cancel,
            self.tests_run,
        )
    }

    fn record_caught_without_fault(&mut self, winner_key: &CanonicalTestKey, ordered_index: usize) {
        let remaining = self.total_ordered_tests.saturating_sub(ordered_index + 1);
        let span = Span::current();
        self.backend.record_caught_without_fault(
            &span,
            self.mutant_id,
            self.worker_id,
            winner_key,
            remaining,
        );
    }

    fn record_caught_with_output(
        &mut self,
        out: &IsolatedCommandOutput,
        winner_key: &CanonicalTestKey,
        ordered_index: usize,
    ) {
        let remaining = self.total_ordered_tests.saturating_sub(ordered_index + 1);
        let span = Span::current();
        self.backend.record_child_fault_and_cancel_siblings(
            &span,
            out,
            self.mutant_id,
            self.worker_id,
            winner_key,
            remaining,
        );
    }
}

impl ExecutionBackend for SingleBuildExecutionBackend<'_> {
    fn name(&self) -> &'static str {
        execution_mode_label(self.config.execution_mode)
    }

    fn execute_mutant(
        &self,
        request: &ExecutionRequest,
        cancel: &CancellationToken,
    ) -> Result<ExecutionOutcome, ExecError> {
        let timeout_override = (request.timeout_ms > 0).then_some(request.timeout_ms);
        let core =
            self.execute_mutant_core(request.mutant_id, "", 0, timeout_override, false, cancel)?;
        Ok(ExecutionOutcome {
            mutant_id: request.mutant_id,
            verdict: core.verdict,
            duration_ms: core.duration_ms,
        })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use turtles_model::{ExitCode, ReachGraph, Verdict};

    use super::super::test_support::{
        FakeClock, MockMutantCommandRunner, TestManualReader, cmd_out, collect_fault_metrics,
        descriptor, discovered, key, mid, mutant_id_from_spec, run_cfg, single_test_fixture,
        timing,
    };
    use super::super::{ExecMetrics, MutantRunConfig, execute_mutants};
    use super::SingleBuildExecutionBackend;
    use crate::process::IsolatedCommandOutput;
    use crate::{CancellationToken, ExecError, ExecutionBackend, ExecutionRequest};

    #[test]
    fn runtime_ipc_exit_101_fails_closed_as_ipc_contract_never_caught() {
        let (_t1, graph, timings, targets) = single_test_fixture(&[1], &[1], 10, 5_000);
        let mut runner = MockMutantCommandRunner::new();
        runner.expect_run_command().times(1).returning(|_, _| {
            Ok(cmd_out(
                Some(101),
                b"turtles-runtime: invalid TURTLES_MUTANT_ID\n",
            ))
        });

        let err = execute_mutants(
            &[descriptor(1, 5)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &FakeClock::new([0, 10, 20, 30]),
            &run_cfg(1, "run-ipc"),
            &CancellationToken::new(),
            None,
        )
        .unwrap_err();

        assert!(matches!(err, ExecError::IpcContract { .. }));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
        assert!(err.to_string().contains("turtles-runtime:"));
    }

    #[test]
    fn timeout_output_cap_missed_and_exit_code_precedence_work_correctly() {
        let t1 = key("demo::lib::demo::tests::t1");
        let t2 = key("demo::lib::demo::tests::t2");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2), mid(3)],
            BTreeMap::from([
                (t1.clone(), BTreeSet::from([mid(1), mid(2), mid(3)])),
                (t2.clone(), BTreeSet::from([mid(3)])),
            ]),
        );
        let timings = BTreeMap::from([
            (t1.clone(), timing(&t1, 10, 5_000)),
            (t2.clone(), timing(&t2, 20, 5_000)),
        ]);
        let targets = BTreeMap::from([
            (t1.clone(), discovered(&t1, "tests::t1")),
            (t2.clone(), discovered(&t2, "tests::t2")),
        ]);

        let mut runner = MockMutantCommandRunner::new();
        runner.expect_run_command().times(3).returning(|spec, _| {
            match mutant_id_from_spec(spec).as_str() {
                "1" => Ok(IsolatedCommandOutput {
                    timed_out: true,
                    exit_signal: Some(9),
                    ..cmd_out(None, b"")
                }),
                "2" => Ok(IsolatedCommandOutput {
                    output_limit_exceeded: Some("stdout"),
                    ..cmd_out(None, b"")
                }),
                "3" => Ok(cmd_out(Some(0), b"")),
                other => panic!("unexpected mutant {other}"),
            }
        });

        let clock = FakeClock::new([0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100]);
        let cfg = run_cfg(1, "run-mix");
        let ws = Path::new("/scratch/workspace");
        let cancel = CancellationToken::new();

        let timeout_only = execute_mutants(
            &[descriptor(1, 10), descriptor(2, 20)],
            &graph,
            &timings,
            &targets,
            ws,
            &runner,
            &clock,
            &cfg,
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(timeout_only.summary.timeout, 2);
        assert_eq!(timeout_only.exit_code, ExitCode::Timeout);
        assert!(
            timeout_only
                .outcomes
                .iter()
                .all(|o| !o.cached && o.killing_test.is_none())
        );

        let missed_only = execute_mutants(
            &[descriptor(3, 30)],
            &graph,
            &timings,
            &targets,
            ws,
            &runner,
            &clock,
            &cfg,
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(missed_only.total_test_invocations, 1);
        assert_eq!(missed_only.summary.missed, 1);
        assert_eq!(missed_only.exit_code, ExitCode::MissedMutant);
    }

    #[test]
    fn batched_execution_preserves_fastest_first_attribution_ipc_precedence_and_timeout_fallback() {
        let t_fast_z = key("demo::lib::demo::tests::z_fast");
        let t_slow_a = key("demo::lib::demo::tests::a_slow");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2), mid(3), mid(4)],
            BTreeMap::from([
                (
                    t_fast_z.clone(),
                    BTreeSet::from([mid(1), mid(2), mid(3), mid(4)]),
                ),
                (
                    t_slow_a.clone(),
                    BTreeSet::from([mid(1), mid(2), mid(3), mid(4)]),
                ),
            ]),
        );
        let timings = BTreeMap::from([
            (t_fast_z.clone(), timing(&t_fast_z, 5, 500)),
            (t_slow_a.clone(), timing(&t_slow_a, 15, 800)),
        ]);
        let targets = BTreeMap::from([
            (t_fast_z.clone(), discovered(&t_fast_z, "tests::z_fast")),
            (t_slow_a.clone(), discovered(&t_slow_a, "tests::a_slow")),
        ]);

        // 1. Batched catch: libtest reports alphabetical failures (`a_slow` then `z_fast`);
        //    fastest-first attribution selects `z_fast` in 1 spawn.
        let mut catch_runner = MockMutantCommandRunner::new();
        catch_runner
            .expect_run_command()
            .times(1)
            .returning(|spec, _| {
                assert_eq!(spec.args.len(), 5);
                assert_eq!(spec.args[1], std::ffi::OsString::from("--test-threads=1"));
                assert_eq!(spec.args[2], std::ffi::OsString::from("--"));
                assert_eq!(spec.timeout, Duration::from_millis(800));
                Ok(IsolatedCommandOutput {
                    stdout: b"running 2 tests\ntest tests::a_slow ... FAILED\ntest tests::z_fast ... FAILED\n".to_vec(),
                    ..cmd_out(Some(101), b"")
                })
            });
        let catch_res = execute_mutants(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &catch_runner,
            &FakeClock::new(0..20),
            &run_cfg(1, "run-batch-catch"),
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert_eq!(catch_res.total_test_invocations, 1);
        assert_eq!(catch_res.outcomes[0].verdict, Verdict::Caught);
        assert_eq!(catch_res.outcomes[0].killing_test, Some(t_fast_z.clone()));

        // 2. IPC fault inside batch fails closed ahead of Caught.
        let mut ipc_runner = MockMutantCommandRunner::new();
        ipc_runner.expect_run_command().times(1).returning(|_, _| {
            Ok(IsolatedCommandOutput {
                stdout: b"test tests::z_fast ... FAILED\n".to_vec(),
                ..cmd_out(Some(101), b"turtles-runtime: bad id\n")
            })
        });
        let ipc_err = execute_mutants(
            &[descriptor(2, 20)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &ipc_runner,
            &FakeClock::new(0..20),
            &run_cfg(1, "run-batch-ipc"),
            &CancellationToken::new(),
            None,
        )
        .unwrap_err();
        assert!(matches!(ipc_err, ExecError::IpcContract { .. }));

        // 3. Batch timeout falls back to per-test runs with individual timeout budgets:
        //    z_fast passes (500ms budget), a_slow times out (800ms budget).
        let mut timeout_runner = MockMutantCommandRunner::new();
        timeout_runner
            .expect_run_command()
            .times(3)
            .returning(|spec, _| {
                if spec.args.len() > 2 {
                    assert_eq!(spec.timeout, Duration::from_millis(800));
                    Ok(IsolatedCommandOutput {
                        timed_out: true,
                        ..cmd_out(None, b"")
                    })
                } else if spec.args[1] == "tests::z_fast" {
                    assert_eq!(spec.timeout, Duration::from_millis(500));
                    Ok(cmd_out(Some(0), b""))
                } else {
                    assert_eq!(spec.timeout, Duration::from_millis(800));
                    Ok(IsolatedCommandOutput {
                        timed_out: true,
                        ..cmd_out(None, b"")
                    })
                }
            });
        let timeout_res = execute_mutants(
            &[descriptor(3, 30)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &timeout_runner,
            &FakeClock::new(0..40),
            &run_cfg(1, "run-batch-timeout"),
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert_eq!(timeout_res.total_test_invocations, 3);
        assert_eq!(timeout_res.outcomes[0].verdict, Verdict::Timeout);
        assert_eq!(timeout_res.outcomes[0].killing_test, None);

        // 4. Signal crash in batch falls back to individual tests and attributes exact crashing test.
        let mut crash_runner = MockMutantCommandRunner::new();
        crash_runner
            .expect_run_command()
            .times(3)
            .returning(|spec, _| {
                if spec.args.len() > 2 {
                    Ok(IsolatedCommandOutput {
                        exit_signal: Some(6),
                        ..cmd_out(None, b"")
                    })
                } else if spec.args[1] == "tests::z_fast" {
                    Ok(cmd_out(Some(0), b""))
                } else {
                    Ok(IsolatedCommandOutput {
                        exit_signal: Some(6),
                        ..cmd_out(None, b"")
                    })
                }
            });
        let crash_res = execute_mutants(
            &[descriptor(4, 40)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &crash_runner,
            &FakeClock::new(0..40),
            &run_cfg(1, "run-batch-crash"),
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert_eq!(crash_res.total_test_invocations, 3);
        assert_eq!(crash_res.outcomes[0].verdict, Verdict::Caught);
        assert_eq!(crash_res.outcomes[0].killing_test, Some(t_slow_a));
    }

    #[test]
    fn empty_mutants_validation_errors_cancellation_and_execution_backend_seam() {
        let (_t1, graph, timings, targets) = single_test_fixture(&[1], &[1], 10, 5_000);
        let mut runner = MockMutantCommandRunner::new();
        runner
            .expect_run_command()
            .times(2)
            .returning(|spec, cancel| {
                if cancel.is_cancelled() {
                    return Ok(IsolatedCommandOutput {
                        cancelled: true,
                        ..cmd_out(None, b"")
                    });
                }
                assert_eq!(spec.timeout, Duration::from_millis(1_234));
                Ok(cmd_out(Some(1), b"failed"))
            });

        let clock = FakeClock::new([0, 5, 10, 15, 20]);
        let cfg = MutantRunConfig::default();
        let ws = Path::new("/scratch/workspace");
        let ok_cancel = CancellationToken::new();

        let empty = execute_mutants(
            &[],
            &graph,
            &timings,
            &targets,
            ws,
            &runner,
            &clock,
            &cfg,
            &ok_cancel,
            None,
        )
        .unwrap();
        assert_eq!(empty.exit_code, ExitCode::Success);
        assert_eq!(empty.heartbeats_emitted, 0);
        assert!(empty.outcomes.is_empty());

        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        assert!(matches!(
            execute_mutants(
                &[descriptor(1, 5)],
                &graph,
                &timings,
                &targets,
                ws,
                &runner,
                &clock,
                &cfg,
                &pre_cancel,
                None,
            ),
            Err(ExecError::Cancelled)
        ));

        for (mutants, disc) in [
            (vec![descriptor(1, 5), descriptor(1, 6)], &targets),
            (vec![descriptor(1, 0)], &targets),
            (vec![descriptor(1, 5)], &BTreeMap::new()),
        ] {
            assert!(matches!(
                execute_mutants(
                    &mutants, &graph, &timings, disc, ws, &runner, &clock, &cfg, &ok_cancel, None,
                ),
                Err(ExecError::IpcContract { .. })
            ));
        }

        let backend =
            SingleBuildExecutionBackend::new(&graph, &timings, &targets, ws, &runner, &clock, &cfg);
        assert_eq!(backend.name(), "single_build_schemata");
        let req = ExecutionRequest {
            mutant_id: mid(1),
            timeout_ms: 1_234,
        };
        assert_eq!(
            backend.execute_mutant(&req, &ok_cancel).unwrap().verdict,
            Verdict::Caught
        );
        assert!(matches!(
            backend.execute_mutant(&req, &pre_cancel),
            Err(ExecError::Cancelled)
        ));

        let mut cancel_runner = MockMutantCommandRunner::new();
        cancel_runner
            .expect_run_command()
            .times(1)
            .returning(|_, _| {
                Ok(IsolatedCommandOutput {
                    cancelled: true,
                    ..cmd_out(None, b"")
                })
            });
        let cancel_backend = SingleBuildExecutionBackend::new(
            &graph,
            &timings,
            &targets,
            ws,
            &cancel_runner,
            &clock,
            &cfg,
        );
        assert!(matches!(
            cancel_backend.execute_mutant(
                &ExecutionRequest {
                    mutant_id: mid(1),
                    timeout_ms: 0,
                },
                &CancellationToken::new(),
            ),
            Err(ExecError::Cancelled)
        ));
        let _ = backend.execute_mutant(&req, &ok_cancel).unwrap();
    }

    #[test]
    fn child_fault_metrics_record_timeout_output_cap_abort_oom_and_preserve_ipc_fail_closed() {
        let (t1, graph, timings, targets) =
            single_test_fixture(&[1, 2, 3, 4, 5, 6], &[1, 2, 3, 4, 5, 6], 10, 500);

        let mut runner = MockMutantCommandRunner::new();
        runner.expect_run_command().times(6).returning(|spec, _| {
            match mutant_id_from_spec(spec).as_str() {
                "1" => Ok(IsolatedCommandOutput {
                    timed_out: true,
                    ..cmd_out(None, b"")
                }),
                "2" => Ok(IsolatedCommandOutput {
                    output_limit_exceeded: Some("stderr"),
                    ..cmd_out(None, b"")
                }),
                "3" => Ok(IsolatedCommandOutput {
                    exit_signal: Some(6),
                    ..cmd_out(None, b"")
                }),
                "4" => Ok(IsolatedCommandOutput {
                    exit_signal: Some(9),
                    ..cmd_out(None, b"")
                }),
                "5" => Ok(cmd_out(
                    Some(101),
                    b"memory allocation of 1000000000000 bytes failed\n",
                )),
                "6" => Ok(cmd_out(
                    Some(101),
                    b"turtles-runtime: out of range mutant id\n",
                )),
                other => panic!("unexpected mutant {other}"),
            }
        });

        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let meter = provider.meter("turtles-exec");
        let metrics = ExecMetrics::new(&meter);

        let clock = FakeClock::new(0..100);
        let cfg = MutantRunConfig {
            jobs: 1,
            run_id: "run-fault-metrics".to_owned(),
            ..MutantRunConfig::default()
        };

        let res = execute_mutants(
            &[
                descriptor(1, 10),
                descriptor(2, 20),
                descriptor(3, 30),
                descriptor(4, 40),
                descriptor(5, 50),
            ],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &clock,
            &cfg,
            &CancellationToken::new(),
            Some(&metrics),
        )
        .unwrap();

        assert_eq!(res.outcomes[0].verdict, Verdict::Timeout);
        assert_eq!(res.outcomes[1].verdict, Verdict::Timeout);
        assert_eq!(res.outcomes[2].verdict, Verdict::Caught);
        assert_eq!(res.outcomes[3].verdict, Verdict::Caught);
        assert_eq!(res.outcomes[4].verdict, Verdict::Caught);
        assert_eq!(res.outcomes[2].killing_test, Some(t1.clone()));
        assert_eq!(res.outcomes[3].killing_test, Some(t1.clone()));
        assert_eq!(res.outcomes[4].killing_test, Some(t1.clone()));

        let ipc_err = execute_mutants(
            &[descriptor(6, 60)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &clock,
            &cfg,
            &CancellationToken::new(),
            Some(&metrics),
        )
        .unwrap_err();
        assert!(matches!(ipc_err, ExecError::IpcContract { .. }));

        let fault_counts = collect_fault_metrics(&reader);
        assert_eq!(fault_counts.get("timeout"), Some(&2));
        assert_eq!(fault_counts.get("abort"), Some(&1));
        assert_eq!(fault_counts.get("oom"), Some(&2));
    }

    #[test]
    fn per_test_baseline_relative_timeout_scaling_applies_independently_per_test() {
        let t_fast = key("demo::lib::demo::tests::fast_floor");
        let t_slow = key("demo::lib::demo::tests::slow_scaled");
        let mult = turtles_model::TimeoutMultiplier::try_from(2.0).unwrap();
        let fast_limit = crate::compute_test_timeout_ms(10, mult, 500);
        let slow_limit = crate::compute_test_timeout_ms(400, mult, 500);
        assert_eq!(fast_limit, 500);
        assert_eq!(slow_limit, 800);

        let graph = ReachGraph::from_active_and_hits(
            &[mid(1)],
            BTreeMap::from([
                (t_fast.clone(), BTreeSet::from([mid(1)])),
                (t_slow.clone(), BTreeSet::from([mid(1)])),
            ]),
        );
        let timings = BTreeMap::from([
            (t_fast.clone(), timing(&t_fast, 10, fast_limit)),
            (t_slow.clone(), timing(&t_slow, 400, slow_limit)),
        ]);
        let targets = BTreeMap::from([
            (t_fast.clone(), discovered(&t_fast, "tests::fast_floor")),
            (t_slow.clone(), discovered(&t_slow, "tests::slow_scaled")),
        ]);

        let observed_timeouts = Arc::new(Mutex::new(Vec::<(String, Duration)>::new()));
        let observed_ref = Arc::clone(&observed_timeouts);

        let mut runner = MockMutantCommandRunner::new();
        runner
            .expect_run_command()
            .times(2)
            .returning(move |spec, _| {
                let test_name = spec.args[1].to_string_lossy().into_owned();
                observed_ref.lock().unwrap().push((test_name, spec.timeout));
                Ok(cmd_out(Some(0), b""))
            });

        let clock = FakeClock::new([0, 10, 20, 30, 40, 50]);
        let cfg = MutantRunConfig {
            jobs: 1,
            run_id: "run-per-test-timeout".to_owned(),
            ..MutantRunConfig::default()
        };

        let res = execute_mutants(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &clock,
            &cfg,
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert_eq!(res.outcomes[0].verdict, Verdict::Missed);
        assert_eq!(
            *observed_timeouts.lock().unwrap(),
            vec![
                ("tests::fast_floor".to_owned(), Duration::from_millis(500)),
                ("tests::slow_scaled".to_owned(), Duration::from_millis(800)),
            ]
        );
    }

    #[test]
    fn parallel_slow_batch_passes_bounded_threads_parallel_timeout_and_preserves_fallback() {
        let t_slow_z = key("demo::lib::demo::tests::z_slow");
        let t_slow_a = key("demo::lib::demo::tests::a_slower");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2)],
            BTreeMap::from([
                (t_slow_z.clone(), BTreeSet::from([mid(1), mid(2)])),
                (t_slow_a.clone(), BTreeSet::from([mid(1), mid(2)])),
            ]),
        );
        let timings = BTreeMap::from([
            (t_slow_z.clone(), timing(&t_slow_z, 300, 1_500)),
            (t_slow_a.clone(), timing(&t_slow_a, 450, 2_500)),
        ]);
        let targets = BTreeMap::from([
            (t_slow_z.clone(), discovered(&t_slow_z, "tests::z_slow")),
            (t_slow_a.clone(), discovered(&t_slow_a, "tests::a_slower")),
        ]);

        // 1. jobs=2, available_cpus=4 -> `--test-threads=2`, adaptive soft-probe timeout =
        //    max(ceil(750/2), 450) * 5.0 = 2_250ms, fastest-first attribution chooses `z_slow`.
        let mut runner = MockMutantCommandRunner::new();
        runner.expect_run_command().times(1).returning(|spec, _| {
            assert_eq!(spec.args[1], std::ffi::OsString::from("--test-threads=2"));
            assert_eq!(spec.timeout, Duration::from_millis(2_250));
            Ok(IsolatedCommandOutput {
                stdout: b"test tests::a_slower ... FAILED\ntest tests::z_slow ... FAILED\n"
                    .to_vec(),
                ..cmd_out(Some(101), b"")
            })
        });
        let cfg = run_cfg(2, "run-parallel-slow");
        let clock = FakeClock::new(0..20);
        let backend = SingleBuildExecutionBackend::new(
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &clock,
            &cfg,
        )
        .with_effective_workers(1)
        .with_available_cpus(4);

        let (rec, invocations) = backend
            .execute_mutant_detailed(&descriptor(1, 10), 1, &CancellationToken::new())
            .unwrap();
        assert_eq!(invocations, 1);
        assert_eq!(rec.verdict, Verdict::Caught);
        assert_eq!(rec.killing_test, Some(t_slow_z));

        // 2. Parallel slow batch timeout falls back to per-test single-test timeouts (1500ms, 2500ms).
        let mut fb_runner = MockMutantCommandRunner::new();
        fb_runner
            .expect_run_command()
            .times(3)
            .returning(|spec, _| {
                if spec.args.len() > 2 {
                    assert_eq!(spec.args[1], std::ffi::OsString::from("--test-threads=2"));
                    assert_eq!(spec.timeout, Duration::from_millis(2_250));
                    Ok(IsolatedCommandOutput {
                        timed_out: true,
                        ..cmd_out(None, b"")
                    })
                } else if spec.args[1] == "tests::z_slow" {
                    assert_eq!(spec.timeout, Duration::from_millis(1_500));
                    Ok(cmd_out(Some(0), b""))
                } else {
                    assert_eq!(spec.timeout, Duration::from_millis(2_500));
                    Ok(IsolatedCommandOutput {
                        timed_out: true,
                        ..cmd_out(None, b"")
                    })
                }
            });
        let fb_backend = SingleBuildExecutionBackend::new(
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &fb_runner,
            &clock,
            &cfg,
        )
        .with_effective_workers(1)
        .with_available_cpus(4);

        let (fb_rec, fb_inv) = fb_backend
            .execute_mutant_detailed(&descriptor(2, 20), 1, &CancellationToken::new())
            .unwrap();
        assert_eq!(fb_inv, 3);
        assert_eq!(fb_rec.verdict, Verdict::Timeout);
        assert_eq!(fb_rec.killing_test, None);
        let fb_reason = fb_rec
            .status_reason
            .as_deref()
            .expect("timeout outcome carries status_reason");
        assert!(fb_reason.starts_with("timeout_budget_exceeded:"));
        assert!(fb_reason.contains("baseline_ms=450"));
        assert!(fb_reason.contains("timeout_limit_ms=2500"));
        assert!(fb_reason.contains("cached=false"));
    }

    #[test]
    fn index_helper_zero_fn_value_bypasses_batching_for_fail_fast_and_single_timeout() {
        let t_fast_unit = key("demo::lib::demo::tests::fast_unit_catch");
        let t_loop_caller = key("demo::lib::demo::tests::loop_caller");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2), mid(3)],
            BTreeMap::from([
                (
                    t_fast_unit.clone(),
                    BTreeSet::from([mid(1), mid(2), mid(3)]),
                ),
                (
                    t_loop_caller.clone(),
                    BTreeSet::from([mid(1), mid(2), mid(3)]),
                ),
            ]),
        );
        let timings = BTreeMap::from([
            (t_fast_unit.clone(), timing(&t_fast_unit, 4, 500)),
            (t_loop_caller.clone(), timing(&t_loop_caller, 12, 800)),
        ]);
        let targets = BTreeMap::from([
            (
                t_fast_unit.clone(),
                discovered(&t_fast_unit, "tests::fast_unit_catch"),
            ),
            (
                t_loop_caller.clone(),
                discovered(&t_loop_caller, "tests::loop_caller"),
            ),
        ]);

        let mut index_catch_desc = descriptor(1, 10);
        index_catch_desc.operator = "fn".to_owned();
        index_catch_desc.replacement = "0".to_owned();
        index_catch_desc.enclosing_item_path = "lexer::advance_cursor".to_owned();

        let mut index_loop_desc = descriptor(2, 20);
        index_loop_desc.operator = "fn".to_owned();
        index_loop_desc.replacement = "::core::option::Option::Some(0)".to_owned();
        index_loop_desc.enclosing_item_path = "lexer::skip_token".to_owned();

        let mut general_fn_desc = descriptor(3, 30);
        general_fn_desc.operator = "fn".to_owned();
        general_fn_desc.replacement = "0".to_owned();
        general_fn_desc.enclosing_item_path = "math::compute_total".to_owned();

        // 1. Index helper mutant 1: single-test dispatch catches immediately on fast_unit_catch (1 spawn, never batches).
        let mut runner_catch = MockMutantCommandRunner::new();
        runner_catch
            .expect_run_command()
            .times(1)
            .returning(|spec, _| {
                assert_eq!(spec.args.len(), 2, "must dispatch single-test only");
                assert_eq!(
                    spec.args[1],
                    std::ffi::OsString::from("tests::fast_unit_catch")
                );
                assert_eq!(spec.timeout, Duration::from_millis(500));
                Ok(cmd_out(Some(101), b"caught immediately"))
            });
        let catch_res = execute_mutants(
            &[index_catch_desc],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner_catch,
            &FakeClock::new(0..20),
            &run_cfg(1, "run-index-catch"),
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert_eq!(catch_res.total_test_invocations, 1);
        assert_eq!(catch_res.outcomes[0].verdict, Verdict::Caught);
        assert_eq!(
            catch_res.outcomes[0].killing_test,
            Some(t_fast_unit.clone())
        );
        assert_eq!(catch_res.outcomes[0].status_reason, None);

        // 2. Index helper mutant 2: fast_unit passes, loop_caller times out once (2 spawns total, NOT 3 batch+fallback).
        let mut runner_loop = MockMutantCommandRunner::new();
        runner_loop
            .expect_run_command()
            .times(2)
            .returning(|spec, _| {
                assert_eq!(spec.args.len(), 2, "must not run multi-test batch");
                if spec.args[1] == "tests::fast_unit_catch" {
                    Ok(cmd_out(Some(0), b""))
                } else {
                    assert_eq!(spec.args[1], std::ffi::OsString::from("tests::loop_caller"));
                    assert_eq!(spec.timeout, Duration::from_millis(800));
                    Ok(IsolatedCommandOutput {
                        timed_out: true,
                        ..cmd_out(None, b"")
                    })
                }
            });
        let loop_res = execute_mutants(
            &[index_loop_desc],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner_loop,
            &FakeClock::new(0..20),
            &run_cfg(1, "run-index-loop"),
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert_eq!(loop_res.total_test_invocations, 2);
        assert_eq!(loop_res.outcomes[0].verdict, Verdict::Timeout);
        let reason = loop_res.outcomes[0]
            .status_reason
            .as_deref()
            .expect("index helper timeout status_reason");
        assert!(reason.starts_with("index_helper_fn_value_zero:"));
        assert!(reason.contains("baseline_ms=12"));
        assert!(reason.contains("timeout_limit_ms=800"));
        assert!(reason.contains("cached=false"));
        assert!(reason.contains("tests::loop_caller"));

        // 3. General `fn` `0` mutant (`math::compute_total`) retains standard multi-test batching.
        let mut runner_general = MockMutantCommandRunner::new();
        runner_general
            .expect_run_command()
            .times(1)
            .returning(|spec, _| {
                assert_eq!(
                    spec.args.len(),
                    5,
                    "general fn 0 must retain multi-test batching"
                );
                Ok(IsolatedCommandOutput {
                    stdout: b"test tests::fast_unit_catch ... FAILED\n".to_vec(),
                    ..cmd_out(Some(101), b"")
                })
            });
        let general_res = execute_mutants(
            &[general_fn_desc],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner_general,
            &FakeClock::new(0..20),
            &run_cfg(1, "run-general-fn"),
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert_eq!(general_res.total_test_invocations, 1);
        assert_eq!(general_res.outcomes[0].verdict, Verdict::Caught);
    }

    #[test]
    fn sibling_cancel_vs_pool_cancel_classification_and_fallback_abort() {
        use super::super::batch::plan_same_binary_batches;
        use super::super::scheduler::BatchOutcome;

        let t1 = key("demo::lib::demo::tests::t1");
        let t2 = key("demo::lib::demo::tests::t2");
        let ordered = vec![t1.clone(), t2.clone()];
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1)],
            BTreeMap::from([
                (t1.clone(), BTreeSet::from([mid(1)])),
                (t2.clone(), BTreeSet::from([mid(1)])),
            ]),
        );
        let timings = BTreeMap::from([
            (t1.clone(), timing(&t1, 10, 500)),
            (t2.clone(), timing(&t2, 20, 500)),
        ]);
        let targets = BTreeMap::from([
            (t1.clone(), discovered(&t1, "tests::t1")),
            (t2.clone(), discovered(&t2, "tests::t2")),
        ]);
        let cfg = run_cfg(2, "run-sibling-cancel");
        let clock = FakeClock::new(0..50);
        let ws = Path::new("/scratch/workspace");

        let single_batches = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &targets,
            None,
            cfg.timeout_multiplier,
            2,
            1,
            4,
            true,
        )
        .unwrap();
        let multi_batches = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &targets,
            None,
            cfg.timeout_multiplier,
            2,
            1,
            4,
            false,
        )
        .unwrap();

        // 1. Pre-cancelled sibling batch token (pool still live) returns SiblingCancelled with 0 spawns.
        let mut zero_runner = MockMutantCommandRunner::new();
        zero_runner.expect_run_command().times(0);
        let backend_zero = SingleBuildExecutionBackend::new(
            &graph,
            &timings,
            &targets,
            ws,
            &zero_runner,
            &clock,
            &cfg,
        );
        let pool_live = CancellationToken::new();
        let batch_cancelled = pool_live.child();
        batch_cancelled.cancel();
        let pre = backend_zero
            .execute_planned_batch(
                mid(1),
                "fp",
                1,
                &single_batches[0],
                2,
                false,
                None,
                None,
                &pool_live,
                &batch_cancelled,
            )
            .unwrap();
        assert_eq!(pre.outcome, BatchOutcome::SiblingCancelled);
        assert_eq!(pre.tests_run, 0);

        // 2. Pool-cancelled token returns fatal ExecError::Cancelled.
        let pool_dead = CancellationToken::new();
        let child_of_dead = pool_dead.child();
        pool_dead.cancel();
        assert!(matches!(
            backend_zero.execute_planned_batch(
                mid(1),
                "fp",
                1,
                &single_batches[0],
                2,
                false,
                None,
                None,
                &pool_dead,
                &child_of_dead,
            ),
            Err(ExecError::Cancelled)
        ));

        // 3. Mid-command sibling cancellation on single-test and multi-test returns SiblingCancelled,
        //    whereas pool cancellation mid-command returns Err(ExecError::Cancelled).
        let pool_mid = CancellationToken::new();
        let batch_mid = pool_mid.child();
        let batch_mid_trigger = batch_mid.clone();
        let mut mid_runner = MockMutantCommandRunner::new();
        mid_runner
            .expect_run_command()
            .times(1)
            .returning(move |_, _| {
                batch_mid_trigger.cancel();
                Ok(IsolatedCommandOutput {
                    cancelled: true,
                    ..cmd_out(None, b"")
                })
            });
        let backend_mid = SingleBuildExecutionBackend::new(
            &graph,
            &timings,
            &targets,
            ws,
            &mid_runner,
            &clock,
            &cfg,
        );
        let mid_single = backend_mid
            .execute_planned_batch(
                mid(1),
                "fp",
                1,
                &single_batches[0],
                2,
                false,
                None,
                None,
                &pool_mid,
                &batch_mid,
            )
            .unwrap();
        assert_eq!(mid_single.outcome, BatchOutcome::SiblingCancelled);
        assert_eq!(mid_single.tests_run, 1);

        let batch_mid_multi = pool_mid.child();
        let batch_mid_multi_trigger = batch_mid_multi.clone();
        let mut mid_multi_runner = MockMutantCommandRunner::new();
        mid_multi_runner
            .expect_run_command()
            .times(1)
            .returning(move |_, _| {
                batch_mid_multi_trigger.cancel();
                Ok(IsolatedCommandOutput {
                    cancelled: true,
                    ..cmd_out(None, b"")
                })
            });
        let backend_mid_multi = SingleBuildExecutionBackend::new(
            &graph,
            &timings,
            &targets,
            ws,
            &mid_multi_runner,
            &clock,
            &cfg,
        );
        let mid_multi = backend_mid_multi
            .execute_planned_batch(
                mid(1),
                "fp",
                1,
                &multi_batches[0],
                2,
                false,
                None,
                None,
                &pool_mid,
                &batch_mid_multi,
            )
            .unwrap();
        assert_eq!(mid_multi.outcome, BatchOutcome::SiblingCancelled);
        assert_eq!(mid_multi.tests_run, 1);

        // Also test runner returning Err(ExecError::Cancelled) when sibling cancelled.
        let pool_err_live = CancellationToken::new();
        let batch_err_sib = pool_err_live.child();
        let trigger_err_sib = batch_err_sib.clone();
        let mut err_sib_runner = MockMutantCommandRunner::new();
        err_sib_runner
            .expect_run_command()
            .times(1)
            .returning(move |_, _| {
                trigger_err_sib.cancel();
                Err(ExecError::Cancelled)
            });
        let backend_err_sib = SingleBuildExecutionBackend::new(
            &graph,
            &timings,
            &targets,
            ws,
            &err_sib_runner,
            &clock,
            &cfg,
        );
        let err_sib_res = backend_err_sib
            .execute_planned_batch(
                mid(1),
                "fp",
                1,
                &single_batches[0],
                2,
                false,
                None,
                None,
                &pool_err_live,
                &batch_err_sib,
            )
            .unwrap();
        assert_eq!(err_sib_res.outcome, BatchOutcome::SiblingCancelled);

        // Pool cancel mid-command returns Err(ExecError::Cancelled).
        let pool_mid_dead = CancellationToken::new();
        let batch_mid_dead = pool_mid_dead.child();
        let pool_trigger = pool_mid_dead.clone();
        let mut pool_mid_runner = MockMutantCommandRunner::new();
        pool_mid_runner
            .expect_run_command()
            .times(1)
            .returning(move |_, _| {
                pool_trigger.cancel();
                Ok(IsolatedCommandOutput {
                    cancelled: true,
                    ..cmd_out(None, b"")
                })
            });
        let backend_pool_mid = SingleBuildExecutionBackend::new(
            &graph,
            &timings,
            &targets,
            ws,
            &pool_mid_runner,
            &clock,
            &cfg,
        );
        assert!(matches!(
            backend_pool_mid.execute_planned_batch(
                mid(1),
                "fp",
                1,
                &multi_batches[0],
                2,
                false,
                None,
                None,
                &pool_mid_dead,
                &batch_mid_dead,
            ),
            Err(ExecError::Cancelled)
        ));

        // 4. Multi-test batch fallback aborts cleanly as SiblingCancelled before spawning test 2.
        let pool_fb = CancellationToken::new();
        let batch_fb = pool_fb.child();
        let fb_trigger = batch_fb.clone();
        let mut fb_runner = MockMutantCommandRunner::new();
        fb_runner
            .expect_run_command()
            .times(2)
            .returning(move |spec, _| {
                if spec.args.len() > 2 {
                    // Batch times out -> enters fallback loop.
                    Ok(IsolatedCommandOutput {
                        timed_out: true,
                        ..cmd_out(None, b"")
                    })
                } else {
                    // Fallback test 1 passes, then sibling cancel fires before test 2 can spawn.
                    assert_eq!(spec.args[1], std::ffi::OsString::from("tests::t1"));
                    fb_trigger.cancel();
                    Ok(cmd_out(Some(0), b""))
                }
            });
        let backend_fb = SingleBuildExecutionBackend::new(
            &graph, &timings, &targets, ws, &fb_runner, &clock, &cfg,
        );
        let fb_res = backend_fb
            .execute_planned_batch(
                mid(1),
                "fp",
                1,
                &multi_batches[0],
                2,
                false,
                None,
                None,
                &pool_fb,
                &batch_fb,
            )
            .unwrap();
        assert_eq!(fb_res.outcome, BatchOutcome::SiblingCancelled);
        assert_eq!(fb_res.tests_run, 2);

        // 5. Runtime IPC failure stays fatal (never swallowed by sibling cancel or fallback).
        let pool_ipc = CancellationToken::new();
        let batch_ipc = pool_ipc.child();
        let ipc_trigger = batch_ipc.clone();
        let mut ipc_runner = MockMutantCommandRunner::new();
        ipc_runner
            .expect_run_command()
            .times(1)
            .returning(move |_, _| {
                ipc_trigger.cancel();
                Ok(cmd_out(Some(101), b"turtles-runtime: bad id\n"))
            });
        let backend_ipc = SingleBuildExecutionBackend::new(
            &graph,
            &timings,
            &targets,
            ws,
            &ipc_runner,
            &clock,
            &cfg,
        );
        assert!(matches!(
            backend_ipc.execute_planned_batch(
                mid(1),
                "fp",
                1,
                &multi_batches[0],
                2,
                false,
                None,
                None,
                &pool_ipc,
                &batch_ipc,
            ),
            Err(ExecError::IpcContract { .. })
        ));
    }

    #[test]
    fn v5_16_backend_injects_verifies_and_purges_worker_temp_slot() {
        use std::ffi::OsString;
        use std::fs;
        use std::path::PathBuf;

        #[cfg(unix)]
        use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
        #[cfg(unix)]
        use opentelemetry_sdk::metrics::reader::MetricReader as _;

        use super::super::batch::plan_same_binary_batches;
        use super::super::scheduler::BatchOutcome;
        use crate::worker_tmp::{
            TEMP_ENV, TMP_ENV, TMPDIR_ENV, WORKER_TMP_DIR_REL, WorkerTempPool,
        };

        let mut scratch_builder = tempfile::Builder::new();
        scratch_builder.prefix("turtles-scratch-backend-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            scratch_builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let scratch = scratch_builder.tempdir().unwrap();
        let pool = WorkerTempPool::create(&scratch.path().join(WORKER_TMP_DIR_REL), 1).unwrap();
        let slot = pool.slot(1).unwrap();

        let t1 = key("demo::lib::demo::tests::t1");
        let t2 = key("demo::lib::demo::tests::t2");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1)],
            BTreeMap::from([
                (t1.clone(), BTreeSet::from([mid(1)])),
                (t2.clone(), BTreeSet::from([mid(1)])),
            ]),
        );
        let timings = BTreeMap::from([
            (t1.clone(), timing(&t1, 10, 5_000)),
            (t2.clone(), timing(&t2, 20, 5_000)),
        ]);
        let targets = BTreeMap::from([
            (t1.clone(), discovered(&t1, "tests::t1")),
            (t2.clone(), discovered(&t2, "tests::t2")),
        ]);
        let cfg = run_cfg(2, "run-v5-16-backend");
        let clock = FakeClock::new(0..50);
        let ws = Path::new("/scratch/workspace");
        let ordered = [t1, t2];
        let batches = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &targets,
            None,
            cfg.timeout_multiplier,
            2,
            1,
            4,
            false,
        )
        .unwrap();

        let expected_slot = slot.path().to_path_buf();
        let expected_slot_for_mock = expected_slot.clone();
        let mut runner = MockMutantCommandRunner::new();
        runner
            .expect_run_command()
            .times(1)
            .returning(move |spec, _| {
                for var in [TMPDIR_ENV, TEMP_ENV, TMP_ENV] {
                    let val = spec
                        .env_set
                        .iter()
                        .find(|(k, _)| k == &OsString::from(var))
                        .map(|(_, v)| PathBuf::from(v))
                        .expect("worker temp var must be set");
                    assert_eq!(val, expected_slot_for_mock);
                }
                fs::write(expected_slot_for_mock.join("leftover.dat"), "temp").unwrap();
                Ok(cmd_out(Some(0), b""))
            });

        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let meter = provider.meter("turtles-exec");
        let metrics = ExecMetrics::new(&meter);

        let backend =
            SingleBuildExecutionBackend::new(&graph, &timings, &targets, ws, &runner, &clock, &cfg)
                .with_metrics(Some(&metrics));
        let cancel = CancellationToken::new();
        let res = backend
            .execute_planned_batch(
                mid(1),
                "fp",
                1,
                &batches[0],
                2,
                false,
                Some(slot),
                None,
                &cancel,
                &cancel,
            )
            .unwrap();
        assert_eq!(res.outcome, BatchOutcome::Passed);
        assert_eq!(
            fs::read_dir(slot.path()).unwrap().count(),
            0,
            "backend must purge slot contents immediately after reaped child command"
        );

        // Pre-spawn tampering fails closed and increments exec.scratch.confinement_rejected_total.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(slot.path(), fs::Permissions::from_mode(0o755)).unwrap();
            let mut zero_runner = MockMutantCommandRunner::new();
            zero_runner.expect_run_command().times(0);
            let backend_tampered = SingleBuildExecutionBackend::new(
                &graph,
                &timings,
                &targets,
                ws,
                &zero_runner,
                &clock,
                &cfg,
            )
            .with_metrics(Some(&metrics));
            assert!(matches!(
                backend_tampered.execute_planned_batch(
                    mid(1),
                    "fp",
                    1,
                    &batches[0],
                    2,
                    false,
                    Some(slot),
                    None,
                    &cancel,
                    &cancel,
                ),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::set_permissions(slot.path(), fs::Permissions::from_mode(0o700)).unwrap();

            let mut rm = ResourceMetrics::default();
            reader.collect(&mut rm).unwrap();
            let mut rejected = 0u64;
            for metric in rm.scope_metrics().flat_map(|s| s.metrics()) {
                if metric.name() == "exec.scratch.confinement_rejected_total"
                    && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
                {
                    for dp in sum.data_points() {
                        rejected += dp.value();
                    }
                }
            }
            assert_eq!(rejected, 1);
        }
    }

    #[test]
    fn early_stop_multi_test_batch_preserves_determinism_ipc_precedence_and_zero_false_faults() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::baseline::BaselineCommandRunner;
        use crate::process::{EarlyStopCommandOutput, IsolatedCommandSpec, LibtestEarlyStopPolicy};

        struct EarlyStopStubRunner {
            early_stop_out: EarlyStopCommandOutput,
            single_responses: Mutex<std::collections::VecDeque<IsolatedCommandOutput>>,
            single_calls: AtomicUsize,
        }

        impl BaselineCommandRunner for EarlyStopStubRunner {
            fn run_command(
                &self,
                _spec: &IsolatedCommandSpec,
                _cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                self.single_calls.fetch_add(1, Ordering::AcqRel);
                Ok(self
                    .single_responses
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| cmd_out(Some(0), b"")))
            }

            fn run_command_with_early_stop(
                &self,
                _spec: &IsolatedCommandSpec,
                _cancel: &CancellationToken,
                _policy: &LibtestEarlyStopPolicy,
            ) -> Result<EarlyStopCommandOutput, ExecError> {
                Ok(self.early_stop_out.clone())
            }
        }

        let t0 = key("demo::lib::demo::tests::t0_fast");
        let t1 = key("demo::lib::demo::tests::t1_mid");
        let t2 = key("demo::lib::demo::tests::t2_slow");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1)],
            BTreeMap::from([
                (t0.clone(), BTreeSet::from([mid(1)])),
                (t1.clone(), BTreeSet::from([mid(1)])),
                (t2.clone(), BTreeSet::from([mid(1)])),
            ]),
        );
        let timings = BTreeMap::from([
            (t0.clone(), timing(&t0, 2, 5_000)),
            (t1.clone(), timing(&t1, 4, 5_000)),
            (t2.clone(), timing(&t2, 6, 5_000)),
        ]);
        let targets = BTreeMap::from([
            (t0.clone(), discovered(&t0, "tests::t0_fast")),
            (t1.clone(), discovered(&t1, "tests::t1_mid")),
            (t2.clone(), discovered(&t2, "tests::t2_slow")),
        ]);
        let ws = Path::new("/scratch/workspace");
        let cfg = run_cfg(1, "run-early-stop");
        let cancel = CancellationToken::new();

        // 1. All-faster-passed early-stop (t0 ok, t1 FAILED) with synthetic SIGKILL:
        //    immediate Caught on t1, 0 single-test confirmation runs, 0 false OOM/Abort faults.
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = ExecMetrics::new(&provider.meter("turtles-exec"));
        let runner1 = EarlyStopStubRunner {
            early_stop_out: EarlyStopCommandOutput {
                output: IsolatedCommandOutput {
                    exit_code: None,
                    exit_signal: Some(9),
                    stdout: b"test tests::t0_fast ... ok\ntest tests::t1_mid ... FAILED\n".to_vec(),
                    ..cmd_out(None, b"")
                },
                early_stopped: true,
            },
            single_responses: Mutex::new(std::collections::VecDeque::new()),
            single_calls: AtomicUsize::new(0),
        };
        let clock1 = FakeClock::new([10, 20, 30, 40]);
        let backend1 = SingleBuildExecutionBackend::new(
            &graph, &timings, &targets, ws, &runner1, &clock1, &cfg,
        )
        .with_metrics(Some(&metrics));
        let (rec1, runs1) = backend1
            .execute_mutant_detailed(&descriptor(1, 10), 1, &cancel)
            .unwrap();
        assert_eq!(rec1.verdict, Verdict::Caught);
        assert_eq!(rec1.killing_test, Some(t1.clone()));
        assert_eq!(runs1, 1);
        assert_eq!(runner1.single_calls.load(Ordering::Acquire), 0);
        assert!(collect_fault_metrics(&reader).is_empty());

        // 2. Non-first early-stop where t2 failed and t0 passed, leaving only t1 unconfirmed:
        //    confirms ONLY t1 (1 single call, not t0); if t1 fails, t1 wins fastest-first.
        let runner2 = EarlyStopStubRunner {
            early_stop_out: EarlyStopCommandOutput {
                output: IsolatedCommandOutput {
                    stdout: b"test tests::t0_fast ... ok\ntest tests::t2_slow ... FAILED\n"
                        .to_vec(),
                    ..cmd_out(None, b"")
                },
                early_stopped: true,
            },
            single_responses: Mutex::new(std::collections::VecDeque::from([cmd_out(
                Some(101),
                b"t1 failed",
            )])),
            single_calls: AtomicUsize::new(0),
        };
        let clock2 = FakeClock::new([10, 20, 30, 40, 50]);
        let backend2 = SingleBuildExecutionBackend::new(
            &graph, &timings, &targets, ws, &runner2, &clock2, &cfg,
        );
        let (rec2, runs2) = backend2
            .execute_mutant_detailed(&descriptor(1, 10), 1, &cancel)
            .unwrap();
        assert_eq!(rec2.verdict, Verdict::Caught);
        assert_eq!(rec2.killing_test, Some(t1.clone()));
        assert_eq!(runs2, 2);
        assert_eq!(runner2.single_calls.load(Ordering::Acquire), 1);

        // 3. Runtime IPC stderr marker on early-stopped exit fails closed to IpcContract (exit 1).
        let runner3 = EarlyStopStubRunner {
            early_stop_out: EarlyStopCommandOutput {
                output: IsolatedCommandOutput {
                    exit_code: None,
                    exit_signal: Some(9),
                    stdout: b"test tests::t0_fast ... FAILED\n".to_vec(),
                    stderr: b"turtles-runtime: invalid TURTLES_MUTANT_ID\n".to_vec(),
                    ..cmd_out(None, b"")
                },
                early_stopped: true,
            },
            single_responses: Mutex::new(std::collections::VecDeque::new()),
            single_calls: AtomicUsize::new(0),
        };
        let clock3 = FakeClock::new([10, 20, 30]);
        let backend3 = SingleBuildExecutionBackend::new(
            &graph, &timings, &targets, ws, &runner3, &clock3, &cfg,
        );
        let err3 = backend3
            .execute_mutant_detailed(&descriptor(1, 10), 1, &cancel)
            .unwrap_err();
        assert!(matches!(err3, ExecError::IpcContract { .. }));
        assert_eq!(err3.exit_code(), ExitCode::InternalOrUsageError);

        // 4. Timed-out batch that already flushed index-0 FAILED short-circuits to Caught immediately.
        let runner4 = EarlyStopStubRunner {
            early_stop_out: EarlyStopCommandOutput {
                output: IsolatedCommandOutput {
                    timed_out: true,
                    stdout: b"test tests::t0_fast ... FAILED\n".to_vec(),
                    ..cmd_out(None, b"")
                },
                early_stopped: false,
            },
            single_responses: Mutex::new(std::collections::VecDeque::new()),
            single_calls: AtomicUsize::new(0),
        };
        let clock4 = FakeClock::new([10, 20, 30]);
        let backend4 = SingleBuildExecutionBackend::new(
            &graph, &timings, &targets, ws, &runner4, &clock4, &cfg,
        );
        let (rec4, runs4) = backend4
            .execute_mutant_detailed(&descriptor(1, 10), 1, &cancel)
            .unwrap();
        assert_eq!(rec4.verdict, Verdict::Caught);
        assert_eq!(rec4.killing_test, Some(t0));
        assert_eq!(runs4, 1);
        assert_eq!(runner4.single_calls.load(Ordering::Acquire), 0);
    }
}
