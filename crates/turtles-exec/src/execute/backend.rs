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
    plan_same_binary_batches, select_fastest_failing_test,
};
use super::prepare::build_outcome_record;
use super::{
    ExecMetrics, MutantDescriptor, MutantRunConfig, execution_mode_label, order_reaching_tests,
};
use crate::baseline::{BaselineCommandRunner, Clock, DiscoveredBaselineTest, build_child_test_env};
use crate::ipc::{ChildIpcEnv, extract_runtime_ipc_diagnostic, is_runtime_ipc_failure};
use crate::process::{
    ChildFaultKind, IsolatedCommandOutput, IsolatedCommandSpec, classify_child_fault,
    termination_mechanism_label,
};
use crate::{
    CancellationToken, ExecError, ExecutionBackend, ExecutionOutcome, ExecutionRequest,
    os_type_label,
};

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
        let (verdict, killing_test, duration_ms, tests_run) = self.execute_mutant_core(
            descriptor.mutant_id,
            descriptor.fingerprint.as_str(),
            worker_id,
            None,
            cancel,
        )?;
        let record = build_outcome_record(
            descriptor,
            None,
            verdict,
            duration_ms,
            killing_test,
            self.reach_graph
                .tests_for_mutant(descriptor.mutant_id)
                .to_vec(),
            false,
        );
        Ok((record, tests_run))
    }

    fn execute_mutant_core(
        &self,
        mutant_id: MutantId,
        fingerprint_label: &str,
        worker_id: u64,
        timeout_override_ms: Option<u64>,
        cancel: &CancellationToken,
    ) -> Result<(Verdict, Option<CanonicalTestKey>, u64, u64), ExecError> {
        if cancel.is_cancelled() {
            return Err(ExecError::Cancelled);
        }

        let ordered_tests = order_reaching_tests(mutant_id, self.reach_graph, self.timings)?;
        if ordered_tests.is_empty() {
            return Ok((Verdict::NoCoverage, None, 0, 0));
        }

        let mutant_started_ms = self.clock.now_ms();
        let mut tests_run = 0u64;
        let ipc_env = ChildIpcEnv::mutant(mutant_id);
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
        )?;

        let mut tests_processed = 0usize;
        for batch in &batches {
            if cancel.is_cancelled() {
                return Err(ExecError::Cancelled);
            }

            if batch.tests.len() == 1 {
                let item = &batch.tests[0];
                let remaining = ordered_tests.len().saturating_sub(tests_processed + 1);
                if let Some((verdict, killing_test)) = self.run_single_test_item(
                    mutant_id,
                    fingerprint_label,
                    worker_id,
                    item,
                    &ipc_env,
                    remaining,
                    cancel,
                    &mut tests_run,
                )? {
                    let total_ms = self.clock.now_ms().saturating_sub(mutant_started_ms);
                    return Ok((verdict, killing_test, total_ms, tests_run));
                }
                tests_processed += 1;
                continue;
            }

            if let Some((verdict, killing_test)) = self.run_multi_test_batch(
                mutant_id,
                fingerprint_label,
                worker_id,
                batch,
                &ipc_env,
                tests_processed,
                ordered_tests.len(),
                cancel,
                &mut tests_run,
            )? {
                let total_ms = self.clock.now_ms().saturating_sub(mutant_started_ms);
                return Ok((verdict, killing_test, total_ms, tests_run));
            }
            tests_processed += batch.tests.len();
        }

        let total_ms = self.clock.now_ms().saturating_sub(mutant_started_ms);
        Ok((Verdict::Missed, None, total_ms, tests_run))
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
        cancel: &CancellationToken,
        tests_run: &mut u64,
    ) -> Result<Option<(Verdict, Option<CanonicalTestKey>)>, ExecError> {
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
            fault = tracing::field::Empty,
            child_exit_signal = tracing::field::Empty,
            duration_ms = tracing::field::Empty,
            status = tracing::field::Empty,
            cache_written = false,
        );
        let _entered = exec_span.enter();

        let test_started_ms = self.clock.now_ms();
        let out = self.runner.run_command(&spec, cancel)?;
        let test_duration_ms = self.clock.now_ms().saturating_sub(test_started_ms);
        *tests_run += 1;

        exec_span.record("duration_ms", test_duration_ms);
        if let Some(sig) = out.exit_signal {
            exec_span.record("child_exit_signal", i64::from(sig));
        }

        self.evaluate_test_output(&exec_span, &out, mutant_id, worker_id, item.key, remaining)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_multi_test_batch(
        &self,
        mutant_id: MutantId,
        fingerprint_label: &str,
        worker_id: u64,
        batch: &PlannedTestBatch<'_>,
        ipc_env: &ChildIpcEnv,
        tests_processed: usize,
        total_ordered_tests: usize,
        cancel: &CancellationToken,
        tests_run: &mut u64,
    ) -> Result<Option<(Verdict, Option<CanonicalTestKey>)>, ExecError> {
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
            fault = tracing::field::Empty,
            child_exit_signal = tracing::field::Empty,
            duration_ms = tracing::field::Empty,
            status = tracing::field::Empty,
            cache_written = false,
        );
        let _entered = exec_span.enter();

        let batch_started_ms = self.clock.now_ms();
        let out = self.runner.run_command(&spec, cancel)?;
        let batch_duration_ms = self.clock.now_ms().saturating_sub(batch_started_ms);
        *tests_run += 1;

        exec_span.record("duration_ms", batch_duration_ms);
        if let Some(sig) = out.exit_signal {
            exec_span.record("child_exit_signal", i64::from(sig));
        }

        if out.cancelled {
            exec_span.record("status", "cancelled");
            return Err(ExecError::Cancelled);
        }

        if is_runtime_ipc_failure(out.exit_code, &out.stderr) {
            return Err(self.record_ipc_failure(
                &exec_span,
                &out.stderr,
                mutant_id,
                worker_id,
                first_key,
            ));
        }

        if out.exit_code == Some(0) && !out.timed_out && out.output_limit_exceeded.is_none() {
            exec_span.record("status", "passed");
            return Ok(None);
        }

        if out.exit_code == Some(101) && !out.timed_out && out.output_limit_exceeded.is_none() {
            let failed = parse_libtest_failed_tests(&out.stdout);
            if let Some((winner_idx, winner_key)) =
                select_fastest_failing_test(&batch.tests, &failed)
            {
                let remaining =
                    total_ordered_tests.saturating_sub(tests_processed + winner_idx + 1);
                self.record_child_fault_and_cancel_siblings(
                    &exec_span, &out, mutant_id, worker_id, winner_key, remaining,
                );
                return Ok(Some((Verdict::Caught, Some(winner_key.clone()))));
            }
        }

        // Timeout, output-limit exceeded, signal crash, or unattributed failure:
        // deterministically fall back to fastest-first single-test runs with each
        // test's exact baseline-relative timeout budget.
        exec_span.record("status", "fallback");
        drop(_entered);

        for (offset, item) in batch.tests.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(ExecError::Cancelled);
            }
            let remaining = total_ordered_tests.saturating_sub(tests_processed + offset + 1);
            if let Some(result) = self.run_single_test_item(
                mutant_id,
                fingerprint_label,
                worker_id,
                item,
                ipc_env,
                remaining,
                cancel,
                tests_run,
            )? {
                return Ok(Some(result));
            }
        }

        Ok(None)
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

    fn evaluate_test_output(
        &self,
        exec_span: &Span,
        out: &IsolatedCommandOutput,
        mutant_id: MutantId,
        worker_id: u64,
        test_key: &CanonicalTestKey,
        remaining: usize,
    ) -> Result<Option<(Verdict, Option<CanonicalTestKey>)>, ExecError> {
        if out.cancelled {
            exec_span.record("status", "cancelled");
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
            self.record_timeout_fault(
                exec_span,
                mutant_id,
                worker_id,
                test_key,
                &format!("mutant test exceeded {stream} capture cap"),
                "mutant test output limit exceeded; classified as timeout",
            );
            return Ok(Some((Verdict::Timeout, None)));
        }

        if out.timed_out {
            self.record_timeout_fault(
                exec_span,
                mutant_id,
                worker_id,
                test_key,
                "mutant test exceeded baseline-relative timeout budget",
                "mutant test timed out; process tree terminated",
            );
            return Ok(Some((Verdict::Timeout, None)));
        }

        if out.exit_code == Some(0) {
            exec_span.record("status", "passed");
            return Ok(None);
        }

        self.record_child_fault_and_cancel_siblings(
            exec_span, out, mutant_id, worker_id, test_key, remaining,
        );
        Ok(Some((Verdict::Caught, Some(test_key.clone()))))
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

    fn record_timeout_fault(
        &self,
        exec_span: &Span,
        mutant_id: MutantId,
        worker_id: u64,
        test_key: &CanonicalTestKey,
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
            termination_mechanism = termination_mechanism_label(),
            fault = ChildFaultKind::Timeout.as_str(),
            status = "timeout",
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
        let (verdict, _, duration_ms, _) =
            self.execute_mutant_core(request.mutant_id, "", 0, timeout_override, cancel)?;
        Ok(ExecutionOutcome {
            mutant_id: request.mutant_id,
            verdict,
            duration_ms,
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

        // 1. jobs=2, available_cpus=4 -> `--test-threads=2`, timeout=max(ceil(4000/2), 2500)=2500ms,
        //    fastest-first attribution chooses `z_slow` over alphabetically-earlier `a_slower`.
        let mut runner = MockMutantCommandRunner::new();
        runner.expect_run_command().times(1).returning(|spec, _| {
            assert_eq!(spec.args[1], std::ffi::OsString::from("--test-threads=2"));
            assert_eq!(spec.timeout, Duration::from_millis(2_500));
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
                    assert_eq!(spec.timeout, Duration::from_millis(2_500));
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
    }
}
