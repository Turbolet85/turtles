//! Adaptive soft-probe binary-search bisect fallback for multi-test batches.
//!
//! Never emits `Verdict::Timeout` from a multi-test soft probe; isolated single-test
//! confirmation always executes at full `item.effective_timeout_ms` while preserving
//! `Caught > Timeout`, runtime IPC exit-101 fail-closed precedence, and bounded depth.

use std::collections::BTreeSet;

use turtles_model::{CanonicalTestKey, TimeoutMultiplier};

use super::batch::{
    ADAPTIVE_BISECT_FLOOR_MS, PlannedBatchTest, PlannedTestBatch, parse_libtest_failed_tests,
    parse_libtest_passed_tests, select_fastest_failing_test,
};
use super::scheduler::{BatchDecision, BatchOutcome};
use crate::ExecError;
use crate::process::{EarlyStopCommandOutput, IsolatedCommandOutput};

/// Outcome of a single multi-test bisect sub-batch invocation.
pub(super) enum SubBatchProbe {
    SiblingCancelled,
    Completed(EarlyStopCommandOutput),
}

/// Narrow hook interface enabling both production execution and pure fake-clock unit tests.
pub(super) trait BisectOps {
    fn is_pool_cancelled(&self) -> bool;
    fn is_batch_cancelled(&self) -> bool;
    fn run_single_confirm(
        &mut self,
        item: &PlannedBatchTest<'_>,
    ) -> Result<BatchOutcome, ExecError>;
    fn run_sub_batch(&mut self, batch: &PlannedTestBatch<'_>) -> Result<SubBatchProbe, ExecError>;
    fn record_caught_without_fault(&mut self, winner_key: &CanonicalTestKey, ordered_index: usize);
    fn record_caught_with_output(
        &mut self,
        out: &IsolatedCommandOutput,
        winner_key: &CanonicalTestKey,
        ordered_index: usize,
    );
}

#[derive(Debug, Clone, Copy)]
pub(super) struct BisectScheduleConfig {
    pub(super) jobs: usize,
    pub(super) effective_workers: usize,
    pub(super) available_cpus: usize,
    pub(super) timeout_multiplier: TimeoutMultiplier,
    pub(super) is_slow_tier: bool,
}

/// Filters out tests confirmed `ok` in `libtest` stdout, failing safely by retaining
/// the full `slice` if every test appeared passing before a post-test hang.
pub(crate) fn filter_passed_fail_safe<'a>(
    slice: &[PlannedBatchTest<'a>],
    stdout: &[u8],
) -> Vec<PlannedBatchTest<'a>> {
    let passed: BTreeSet<String> = parse_libtest_passed_tests(stdout);
    if passed.is_empty() {
        return slice.to_vec();
    }
    let remaining: Vec<PlannedBatchTest<'a>> = slice
        .iter()
        .copied()
        .filter(|item| !passed.contains(&item.discovered.test_name))
        .collect();
    if remaining.is_empty() {
        slice.to_vec()
    } else {
        remaining
    }
}

/// Confirms only unconfirmed faster tests preceding a parsed `FAILED` winner,
/// ignoring timeouts on faster tests so `Caught` strictly dominates `Timeout`.
pub(super) fn confirm_unconfirmed_faster<O: BisectOps>(
    ops: &mut O,
    unconfirmed_faster: &[&PlannedBatchTest<'_>],
    winner_key: &CanonicalTestKey,
    winner_ordered_index: usize,
) -> Result<BatchOutcome, ExecError> {
    for item in unconfirmed_faster {
        if ops.is_pool_cancelled() {
            return Err(ExecError::Cancelled);
        }
        if ops.is_batch_cancelled() {
            return Ok(BatchOutcome::SiblingCancelled);
        }
        match ops.run_single_confirm(item)? {
            BatchOutcome::SiblingCancelled => return Ok(BatchOutcome::SiblingCancelled),
            BatchOutcome::Decided(BatchDecision::Caught {
                killing_test,
                ordered_test_index,
            }) => {
                return Ok(BatchOutcome::Decided(BatchDecision::Caught {
                    killing_test,
                    ordered_test_index,
                }));
            }
            BatchOutcome::Passed | BatchOutcome::Decided(BatchDecision::Timeout { .. }) => {}
        }
    }
    Ok(BatchOutcome::Decided(BatchDecision::Caught {
        killing_test: winner_key.clone(),
        ordered_test_index: winner_ordered_index,
    }))
}

fn resolve_partial_failure<O: BisectOps>(
    ops: &mut O,
    slice: &[PlannedBatchTest<'_>],
    stdout: &[u8],
) -> Result<Option<BatchOutcome>, ExecError> {
    let failed = parse_libtest_failed_tests(stdout);
    let Some((winner_idx, winner_key)) = select_fastest_failing_test(slice, &failed) else {
        return Ok(None);
    };
    let passed = parse_libtest_passed_tests(stdout);
    let unconfirmed_faster: Vec<&PlannedBatchTest<'_>> = slice[..winner_idx]
        .iter()
        .filter(|item| !passed.contains(&item.discovered.test_name))
        .collect();
    let winner_ordered_index = slice[winner_idx].ordered_index;
    if unconfirmed_faster.is_empty() {
        ops.record_caught_without_fault(winner_key, winner_ordered_index);
        return Ok(Some(BatchOutcome::Decided(BatchDecision::Caught {
            killing_test: winner_key.clone(),
            ordered_test_index: winner_ordered_index,
        })));
    }
    confirm_unconfirmed_faster(ops, &unconfirmed_faster, winner_key, winner_ordered_index).map(Some)
}

/// Entry point invoked after an initial multi-test batch times out, hits output limits,
/// aborts, or exits unattributed.
pub(super) fn fallback_or_bisect_batch<O: BisectOps>(
    ops: &mut O,
    batch_tests: &[PlannedBatchTest<'_>],
    initial_output: &IsolatedCommandOutput,
    cfg: BisectScheduleConfig,
) -> Result<BatchOutcome, ExecError> {
    let remaining = if initial_output.timed_out && initial_output.output_limit_exceeded.is_none() {
        filter_passed_fail_safe(batch_tests, &initial_output.stdout)
    } else {
        batch_tests.to_vec()
    };
    let already_probed_whole = remaining.len() == batch_tests.len();
    bisect_slice(ops, &remaining, already_probed_whole, cfg)
}

fn bisect_slice<O: BisectOps>(
    ops: &mut O,
    slice: &[PlannedBatchTest<'_>],
    already_probed_whole: bool,
    cfg: BisectScheduleConfig,
) -> Result<BatchOutcome, ExecError> {
    if ops.is_pool_cancelled() {
        return Err(ExecError::Cancelled);
    }
    if ops.is_batch_cancelled() {
        return Ok(BatchOutcome::SiblingCancelled);
    }
    if slice.is_empty() {
        return Ok(BatchOutcome::Passed);
    }
    if slice.len() == 1 {
        return ops.run_single_confirm(&slice[0]);
    }

    let mut next_slice_storage: Option<Vec<PlannedBatchTest<'_>>> = None;
    if !already_probed_whole {
        let sub_batch = PlannedTestBatch::from_slice_with_floor(
            slice,
            cfg.jobs,
            cfg.effective_workers,
            cfg.available_cpus,
            cfg.timeout_multiplier,
            cfg.is_slow_tier,
            ADAPTIVE_BISECT_FLOOR_MS,
        );
        let completed = match ops.run_sub_batch(&sub_batch)? {
            SubBatchProbe::SiblingCancelled => return Ok(BatchOutcome::SiblingCancelled),
            SubBatchProbe::Completed(out) => out,
        };
        let EarlyStopCommandOutput {
            output: out,
            early_stopped,
        } = completed;

        if early_stopped {
            if let Some(outcome) = resolve_partial_failure(ops, slice, &out.stdout)? {
                return Ok(outcome);
            }
        } else if out.output_limit_exceeded.is_none() {
            if out.exit_code == Some(0) && !out.timed_out {
                return Ok(BatchOutcome::Passed);
            }
            if out.exit_code == Some(101) && !out.timed_out {
                let failed = parse_libtest_failed_tests(&out.stdout);
                if let Some((winner_idx, winner_key)) = select_fastest_failing_test(slice, &failed)
                {
                    let winner_ordered_index = slice[winner_idx].ordered_index;
                    ops.record_caught_with_output(&out, winner_key, winner_ordered_index);
                    return Ok(BatchOutcome::Decided(BatchDecision::Caught {
                        killing_test: winner_key.clone(),
                        ordered_test_index: winner_ordered_index,
                    }));
                }
            }
            if out.timed_out {
                if let Some(outcome) = resolve_partial_failure(ops, slice, &out.stdout)? {
                    return Ok(outcome);
                }
                let filtered = filter_passed_fail_safe(slice, &out.stdout);
                if filtered.len() == 1 {
                    return ops.run_single_confirm(&filtered[0]);
                }
                if filtered.len() < slice.len() {
                    next_slice_storage = Some(filtered);
                }
            }
        }
    }

    let split_target = next_slice_storage.as_deref().unwrap_or(slice);
    let mid = split_target.len() / 2;
    let (left, right) = split_target.split_at(mid);
    match bisect_slice(ops, left, false, cfg)? {
        BatchOutcome::Passed => bisect_slice(ops, right, false, cfg),
        other => Ok(other),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::path::PathBuf;

    use turtles_model::{CanonicalTestKey, TestBaselineTiming, TimeoutMultiplier};

    use super::{
        BisectOps, BisectScheduleConfig, SubBatchProbe, fallback_or_bisect_batch,
        filter_passed_fail_safe,
    };
    use crate::ExecError;
    use crate::baseline::DiscoveredBaselineTest;
    use crate::execute::batch::{ADAPTIVE_BISECT_FLOOR_MS, PlannedBatchTest, PlannedTestBatch};
    use crate::execute::scheduler::{BatchDecision, BatchOutcome};
    use crate::execute::timeout_control::{TimeoutAttribution, TimeoutCause};
    use crate::process::{EarlyStopCommandOutput, IsolatedCommandOutput};

    struct Fixture {
        keys: Vec<CanonicalTestKey>,
        discs: Vec<DiscoveredBaselineTest>,
        timings: Vec<TestBaselineTiming>,
    }

    impl Fixture {
        fn new(names: &[&str], baseline_ms: u64, timeout_ms: u64) -> Self {
            let mut keys = Vec::new();
            let mut discs = Vec::new();
            let mut timings = Vec::new();
            for &name in names {
                let key = CanonicalTestKey::from_parts("demo", "lib", "demo", name).unwrap();
                discs.push(DiscoveredBaselineTest {
                    key: key.clone(),
                    package_name: "demo".to_owned(),
                    executable: PathBuf::from("/bin/demo"),
                    member_dir: PathBuf::from("/ws"),
                    test_name: name.to_owned(),
                });
                timings.push(TestBaselineTiming {
                    test_key: key.clone(),
                    baseline_duration_ms: baseline_ms,
                    timeout_limit_ms: timeout_ms,
                });
                keys.push(key);
            }
            Self {
                keys,
                discs,
                timings,
            }
        }

        fn items(&self) -> Vec<PlannedBatchTest<'_>> {
            self.keys
                .iter()
                .enumerate()
                .map(|(i, k)| PlannedBatchTest {
                    ordered_index: i,
                    key: k,
                    discovered: &self.discs[i],
                    timing: &self.timings[i],
                    effective_timeout_ms: self.timings[i].timeout_limit_ms,
                })
                .collect()
        }
    }

    fn cfg() -> BisectScheduleConfig {
        BisectScheduleConfig {
            jobs: 4,
            effective_workers: 2,
            available_cpus: 4,
            timeout_multiplier: TimeoutMultiplier::default(),
            is_slow_tier: false,
        }
    }

    fn out_timeout(stdout: &[u8]) -> IsolatedCommandOutput {
        IsolatedCommandOutput {
            exit_code: None,
            exit_signal: None,
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
            timed_out: true,
            cancelled: false,
            output_limit_exceeded: None,
            duration_ms: 100,
        }
    }

    fn mk_timeout(item: &PlannedBatchTest<'_>) -> BatchOutcome {
        BatchOutcome::Decided(BatchDecision::Timeout {
            attribution: TimeoutAttribution {
                test_key: item.key.clone(),
                baseline_duration_ms: item.timing.baseline_duration_ms,
                timeout_limit_ms: item.effective_timeout_ms,
                termination_mechanism: "process_group",
                cause: TimeoutCause::BudgetExceeded,
                index_helper_zero_fn_value: false,
            },
            ordered_test_index: item.ordered_index,
        })
    }

    struct FakeOps<S, B> {
        pool_cancel: bool,
        batch_cancel: bool,
        single_calls: Vec<(String, u64)>,
        sub_calls: Vec<(Vec<String>, u64)>,
        single_fn: S,
        sub_fn: B,
    }

    impl<S, B> FakeOps<S, B>
    where
        S: FnMut(&PlannedBatchTest<'_>) -> Result<BatchOutcome, ExecError>,
        B: FnMut(&PlannedTestBatch<'_>) -> Result<SubBatchProbe, ExecError>,
    {
        fn new(single_fn: S, sub_fn: B) -> Self {
            Self {
                pool_cancel: false,
                batch_cancel: false,
                single_calls: Vec::new(),
                sub_calls: Vec::new(),
                single_fn,
                sub_fn,
            }
        }
    }

    impl<S, B> BisectOps for FakeOps<S, B>
    where
        S: FnMut(&PlannedBatchTest<'_>) -> Result<BatchOutcome, ExecError>,
        B: FnMut(&PlannedTestBatch<'_>) -> Result<SubBatchProbe, ExecError>,
    {
        fn is_pool_cancelled(&self) -> bool {
            self.pool_cancel
        }
        fn is_batch_cancelled(&self) -> bool {
            self.batch_cancel
        }
        fn run_single_confirm(
            &mut self,
            item: &PlannedBatchTest<'_>,
        ) -> Result<BatchOutcome, ExecError> {
            self.single_calls
                .push((item.discovered.test_name.clone(), item.effective_timeout_ms));
            (self.single_fn)(item)
        }
        fn run_sub_batch(
            &mut self,
            batch: &PlannedTestBatch<'_>,
        ) -> Result<SubBatchProbe, ExecError> {
            self.sub_calls.push((
                batch
                    .tests
                    .iter()
                    .map(|t| t.discovered.test_name.clone())
                    .collect(),
                batch.total_timeout_ms,
            ));
            (self.sub_fn)(batch)
        }
        fn record_caught_without_fault(&mut self, _: &CanonicalTestKey, _: usize) {}
        fn record_caught_with_output(
            &mut self,
            _: &IsolatedCommandOutput,
            _: &CanonicalTestKey,
            _: usize,
        ) {
        }
    }

    #[test]
    fn skips_already_passed_tests_and_recovers_transient_slowdown_without_false_timeout() {
        let fx = Fixture::new(&["t0", "t1", "t2", "t3"], 5, 5_000);
        let items = fx.items();
        let initial = out_timeout(b"test t0 ... ok\ntest t1 ... ok\ntest t3 ... ok\n");
        let mut ops = FakeOps::new(
            |_item| Ok(BatchOutcome::Passed),
            |_batch| panic!("single remaining test must go directly to isolated confirmation"),
        );

        let outcome = fallback_or_bisect_batch(&mut ops, &items, &initial, cfg()).unwrap();
        assert_eq!(outcome, BatchOutcome::Passed);
        assert_eq!(ops.single_calls, vec![("t2".to_owned(), 5_000)]);
        assert!(ops.sub_calls.is_empty());
    }

    #[test]
    fn all_passed_then_post_test_hang_fails_safely_by_retaining_full_slice() {
        let fx = Fixture::new(&["t0", "t1"], 5, 5_000);
        let items = fx.items();
        let filtered = filter_passed_fail_safe(&items, b"test t0 ... ok\ntest t1 ... ok\n");
        assert_eq!(filtered.len(), 2);

        let mut ops = FakeOps::new(
            |item| {
                if item.discovered.test_name == "t1" {
                    Ok(mk_timeout(item))
                } else {
                    Ok(BatchOutcome::Passed)
                }
            },
            |_batch| panic!("must split retained whole slice directly"),
        );
        let outcome = fallback_or_bisect_batch(
            &mut ops,
            &items,
            &out_timeout(b"test t0 ... ok\ntest t1 ... ok\n"),
            cfg(),
        )
        .unwrap();
        assert!(matches!(
            outcome,
            BatchOutcome::Decided(BatchDecision::Timeout {
                ordered_test_index: 1,
                ..
            })
        ));
        assert_eq!(
            ops.single_calls,
            vec![("t0".to_owned(), 5_000), ("t1".to_owned(), 5_000)]
        );
    }

    #[test]
    fn bisects_all_hanging_batch_with_250ms_sub_probes_and_single_5000ms_confirmation() {
        let fx = Fixture::new(&["t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7"], 5, 5_000);
        let items = fx.items();
        let mut ops = FakeOps::new(
            |item| Ok(mk_timeout(item)),
            |_batch| {
                Ok(SubBatchProbe::Completed(EarlyStopCommandOutput {
                    output: out_timeout(b""),
                    early_stopped: false,
                }))
            },
        );

        let outcome = fallback_or_bisect_batch(&mut ops, &items, &out_timeout(b""), cfg()).unwrap();
        assert!(matches!(
            outcome,
            BatchOutcome::Decided(BatchDecision::Timeout {
                ordered_test_index: 0,
                ..
            })
        ));
        // Split 8 -> [0..4] (probe 250ms) -> [0..2] (probe 250ms) -> [0] (confirm 5000ms).
        assert_eq!(ops.sub_calls.len(), 2);
        assert!(
            ops.sub_calls
                .iter()
                .all(|(_, ms)| *ms == ADAPTIVE_BISECT_FLOOR_MS)
        );
        assert_eq!(ops.single_calls, vec![("t0".to_owned(), 5_000)]);
    }

    #[test]
    fn caught_dominates_timeout_on_partial_failure_and_sub_batch_exit_101_or_0() {
        let fx = Fixture::new(&["t0", "t1", "t2", "t3"], 5, 5_000);
        let items = fx.items();
        // Sub-batch [t0, t1] passes in one spawn; [t2, t3] times out with t3 FAILED and t2 unconfirmed.
        // Confirming t2 times out -> t3 Caught MUST win!
        let mut ops = FakeOps::new(
            |item| Ok(mk_timeout(item)),
            |batch| {
                if batch.tests[0].ordered_index == 0 {
                    Ok(SubBatchProbe::Completed(EarlyStopCommandOutput {
                        output: IsolatedCommandOutput {
                            exit_code: Some(0),
                            ..out_timeout(b"")
                        }
                        .with_not_timed_out(),
                        early_stopped: false,
                    }))
                } else {
                    Ok(SubBatchProbe::Completed(EarlyStopCommandOutput {
                        output: out_timeout(b"test t3 ... FAILED\n"),
                        early_stopped: false,
                    }))
                }
            },
        );
        let outcome = fallback_or_bisect_batch(&mut ops, &items, &out_timeout(b""), cfg()).unwrap();
        assert!(matches!(
            outcome,
            BatchOutcome::Decided(BatchDecision::Caught {
                ordered_test_index: 3,
                ..
            })
        ));
        assert_eq!(ops.single_calls, vec![("t2".to_owned(), 5_000)]);

        // Early-stopped sub-batch with fastest winner already confirmed catches immediately.
        let mut ops_es = FakeOps::new(
            |_item| panic!("no single confirmation needed"),
            |_batch| {
                Ok(SubBatchProbe::Completed(EarlyStopCommandOutput {
                    output: IsolatedCommandOutput {
                        stdout: b"test t0 ... FAILED\n".to_vec(),
                        timed_out: false,
                        ..out_timeout(b"")
                    },
                    early_stopped: true,
                }))
            },
        );
        let es_outcome =
            fallback_or_bisect_batch(&mut ops_es, &items, &out_timeout(b""), cfg()).unwrap();
        assert!(matches!(
            es_outcome,
            BatchOutcome::Decided(BatchDecision::Caught {
                ordered_test_index: 0,
                ..
            })
        ));

        // Clean exit 101 sub-batch attributes fastest failing test directly.
        let mut ops_101 = FakeOps::new(
            |_item| panic!("no single confirmation needed"),
            |_batch| {
                Ok(SubBatchProbe::Completed(EarlyStopCommandOutput {
                    output: IsolatedCommandOutput {
                        exit_code: Some(101),
                        stdout: b"test t1 ... FAILED\n".to_vec(),
                        timed_out: false,
                        ..out_timeout(b"")
                    },
                    early_stopped: false,
                }))
            },
        );
        let o101 =
            fallback_or_bisect_batch(&mut ops_101, &items, &out_timeout(b""), cfg()).unwrap();
        assert!(matches!(
            o101,
            BatchOutcome::Decided(BatchDecision::Caught {
                ordered_test_index: 1,
                ..
            })
        ));
    }

    #[test]
    fn honors_explicit_min_timeout_overrides_multiplier_and_preserves_cancel_and_ipc_errors() {
        // Explicit --min-timeout-ms below 1000ms (400ms) and above 5000ms (9000ms) with multiplier.
        let low_fx = Fixture::new(&["a", "b"], 5, 400);
        let mut low_ops = FakeOps::new(
            |item| Ok(mk_timeout(item)),
            |_batch| panic!("split directly"),
        );
        let _ = fallback_or_bisect_batch(&mut low_ops, &low_fx.items(), &out_timeout(b""), cfg())
            .unwrap();
        assert_eq!(low_ops.single_calls, vec![("a".to_owned(), 400)]);

        let high_fx = Fixture::new(&["a", "b", "c", "d"], 200, 9_000);
        let mut high_cfg = cfg();
        high_cfg.timeout_multiplier = TimeoutMultiplier::try_from(3.0).unwrap();
        let mut high_ops = FakeOps::new(
            |item| Ok(mk_timeout(item)),
            |_batch| {
                Ok(SubBatchProbe::Completed(EarlyStopCommandOutput {
                    output: out_timeout(b""),
                    early_stopped: false,
                }))
            },
        );
        let _ =
            fallback_or_bisect_batch(&mut high_ops, &high_fx.items(), &out_timeout(b""), high_cfg)
                .unwrap();
        // 2 items * 200ms * 3.0 = 1_200ms (baseline-scaled above 250ms bisect floor).
        assert_eq!(high_ops.sub_calls[0].1, 1_200);
        assert_eq!(high_ops.single_calls, vec![("a".to_owned(), 9_000)]);

        // Pool cancel, sibling cancel, and IPC error propagate fail-closed.
        let fx = Fixture::new(&["a", "b"], 5, 5_000);
        let mut pool_cancel_ops = FakeOps::new(|_| Ok(BatchOutcome::Passed), |_| unreachable!());
        pool_cancel_ops.pool_cancel = true;
        assert!(matches!(
            fallback_or_bisect_batch(&mut pool_cancel_ops, &fx.items(), &out_timeout(b""), cfg()),
            Err(ExecError::Cancelled)
        ));

        let mut sib_ops = FakeOps::new(|_| Ok(BatchOutcome::Passed), |_| unreachable!());
        sib_ops.batch_cancel = true;
        assert_eq!(
            fallback_or_bisect_batch(&mut sib_ops, &fx.items(), &out_timeout(b""), cfg()).unwrap(),
            BatchOutcome::SiblingCancelled
        );

        let mut ipc_ops = FakeOps::new(
            |_| {
                Err(ExecError::IpcContract {
                    detail: "turtles-runtime: bad id".to_owned(),
                })
            },
            |_| unreachable!(),
        );
        assert!(matches!(
            fallback_or_bisect_batch(&mut ipc_ops, &fx.items(), &out_timeout(b""), cfg()),
            Err(ExecError::IpcContract { .. })
        ));
    }

    trait OutExt {
        fn with_not_timed_out(self) -> Self;
    }
    impl OutExt for IsolatedCommandOutput {
        fn with_not_timed_out(mut self) -> Self {
            self.timed_out = false;
            self
        }
    }
}
