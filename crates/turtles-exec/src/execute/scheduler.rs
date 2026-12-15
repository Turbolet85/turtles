//! Pure deterministic coordinator state machine for fastest-first routing and
//! intra-mutant tail-straggler parallelism over a `jobs`-bounded worker pool.
//!
//! This module stays strictly free of `serde` derives and tracing spans/logs.

use turtles_model::{CanonicalTestKey, Verdict};

use super::timeout_control::TimeoutAttribution;
use crate::CancellationToken;
use crate::baseline::Clock;

/// Terminal decision produced by a single executed test batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BatchDecision {
    Caught {
        killing_test: CanonicalTestKey,
        ordered_test_index: usize,
    },
    Timeout {
        attribution: TimeoutAttribution,
        ordered_test_index: usize,
    },
}

/// Outcome of executing one planned test batch on a worker slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BatchOutcome {
    Passed,
    Decided(BatchDecision),
    SiblingCancelled,
}

/// Pure total-order associative lattice over completed batch decisions for one mutant.
///
/// Enforces strict soundness (`Caught > Timeout`) regardless of completion arrival order,
/// and breaks simultaneous `Caught`/`Caught` or `Timeout`/`Timeout` ties by strictly
/// smaller canonical fastest-first `ordered_test_index`.
pub(super) fn merge_batch_decision(
    existing: Option<BatchDecision>,
    incoming: BatchDecision,
) -> BatchDecision {
    let Some(current) = existing else {
        return incoming;
    };
    match (&current, &incoming) {
        (BatchDecision::Caught { .. }, BatchDecision::Timeout { .. }) => current,
        (BatchDecision::Timeout { .. }, BatchDecision::Caught { .. }) => incoming,
        (
            BatchDecision::Caught {
                ordered_test_index: a,
                ..
            },
            BatchDecision::Caught {
                ordered_test_index: b,
                ..
            },
        )
        | (
            BatchDecision::Timeout {
                ordered_test_index: a,
                ..
            },
            BatchDecision::Timeout {
                ordered_test_index: b,
                ..
            },
        ) => {
            if *b < *a {
                incoming
            } else {
                current
            }
        }
    }
}

/// One batch dispatch emitted by [`TailScheduler::next_task`].
#[derive(Debug, Clone)]
pub(super) struct ScheduledBatch {
    pub(super) mutant_idx: usize,
    pub(super) batch_idx: usize,
    pub(super) tail_parallel_slots: u64,
    pub(super) batch_cancel: CancellationToken,
}

/// Final settled mutant result emitted once all in-flight batches for that mutant drain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SettledMutant {
    pub(super) mutant_idx: usize,
    pub(super) verdict: Verdict,
    pub(super) killing_test: Option<CanonicalTestKey>,
    pub(super) timeout_attribution: Option<TimeoutAttribution>,
    pub(super) duration_ms: u64,
    pub(super) tests_run: u64,
    pub(super) peak_parallel_slots: u64,
    pub(super) cancelled_siblings: u64,
}

struct MutantScheduleState {
    batch_count: usize,
    mutant_cancel: CancellationToken,
    batch_cancels: Vec<Option<CancellationToken>>,
    next_batch_idx: usize,
    in_flight_batches: usize,
    peak_parallel_slots: u64,
    tail_unlocked: bool,
    no_more_dispatch: bool,
    started_ms: Option<u64>,
    tests_run: u64,
    best_decision: Option<BatchDecision>,
    cancelled_siblings: u64,
    settled: bool,
}

impl MutantScheduleState {
    fn new(
        batch_count: usize,
        first_batch_is_slow_tier: bool,
        pool_local_cancel: &CancellationToken,
    ) -> Self {
        Self {
            batch_count,
            mutant_cancel: pool_local_cancel.child(),
            batch_cancels: vec![None; batch_count],
            next_batch_idx: 0,
            in_flight_batches: 0,
            peak_parallel_slots: 0,
            tail_unlocked: first_batch_is_slow_tier,
            no_more_dispatch: false,
            started_ms: None,
            tests_run: 0,
            best_decision: None,
            cancelled_siblings: 0,
            settled: false,
        }
    }

    fn remaining_undispatched(&self) -> usize {
        if self.no_more_dispatch {
            0
        } else {
            self.batch_count.saturating_sub(self.next_batch_idx)
        }
    }
}

/// Coordinator-owned 3-priority scheduler for inter-mutant and intra-mutant batch dispatch.
pub(super) struct TailScheduler {
    states: Vec<MutantScheduleState>,
    next_unstarted_mutant: usize,
    settled_count: usize,
}

impl TailScheduler {
    /// Creates a scheduler from `(batch_count, first_batch_is_slow_tier)` pairs in
    /// deterministic runnable-mutant order.
    pub(super) fn new(
        mutant_specs: &[(usize, bool)],
        pool_local_cancel: &CancellationToken,
    ) -> Self {
        let states = mutant_specs
            .iter()
            .map(|&(batch_count, first_is_slow)| {
                MutantScheduleState::new(batch_count, first_is_slow, pool_local_cancel)
            })
            .collect();
        Self {
            states,
            next_unstarted_mutant: 0,
            settled_count: 0,
        }
    }

    pub(super) fn is_done(&self) -> bool {
        self.settled_count == self.states.len()
    }

    /// Selects the next batch to execute according to the strict 3-priority policy:
    /// 1. Continue an already-started mutant with zero in-flight batches (preserves
    ///    sequential completion order on `jobs = 1` and prevents starvation on `jobs > 1`).
    /// 2. Start Batch 0 of the next unstarted mutant (breadth-first inter-mutant priority).
    /// 3. Steal the next batch from an active `tail_unlocked` mutant with the largest
    ///    remaining undispatched batch count (Longest-Remaining-Work-First, smallest
    ///    `mutant_idx` tie-break).
    pub(super) fn next_task(&mut self, clock: &dyn Clock) -> Option<ScheduledBatch> {
        let chosen_idx = self
            .pick_priority_1_continuation()
            .or_else(|| self.pick_priority_2_unstarted())
            .or_else(|| self.pick_priority_3_tail_steal())?;

        Some(self.dispatch_next_batch(chosen_idx, clock))
    }

    fn pick_priority_1_continuation(&self) -> Option<usize> {
        self.states.iter().enumerate().find_map(|(idx, state)| {
            (state.started_ms.is_some()
                && state.in_flight_batches == 0
                && !state.no_more_dispatch
                && state.next_batch_idx < state.batch_count)
                .then_some(idx)
        })
    }

    fn pick_priority_2_unstarted(&mut self) -> Option<usize> {
        if self.next_unstarted_mutant < self.states.len() {
            let idx = self.next_unstarted_mutant;
            self.next_unstarted_mutant += 1;
            Some(idx)
        } else {
            None
        }
    }

    fn pick_priority_3_tail_steal(&self) -> Option<usize> {
        let mut best_idx: Option<usize> = None;
        let mut best_remaining = 0usize;
        for (idx, state) in self.states.iter().enumerate() {
            if !state.tail_unlocked {
                continue;
            }
            let remaining = state.remaining_undispatched();
            if remaining > best_remaining {
                best_remaining = remaining;
                best_idx = Some(idx);
            }
        }
        best_idx
    }

    fn dispatch_next_batch(&mut self, mutant_idx: usize, clock: &dyn Clock) -> ScheduledBatch {
        let state = &mut self.states[mutant_idx];
        if state.started_ms.is_none() {
            state.started_ms = Some(clock.now_ms());
        }
        let batch_idx = state.next_batch_idx;
        state.next_batch_idx += 1;
        state.in_flight_batches += 1;
        let tail_parallel_slots = state.in_flight_batches as u64;
        state.peak_parallel_slots = state.peak_parallel_slots.max(tail_parallel_slots);

        let batch_cancel = state.mutant_cancel.child();
        state.batch_cancels[batch_idx] = Some(batch_cancel.clone());

        ScheduledBatch {
            mutant_idx,
            batch_idx,
            tail_parallel_slots,
            batch_cancel,
        }
    }

    /// Records completion of `(mutant_idx, batch_idx)`, triggers any fail-fast sibling
    /// cancellations, and settles the mutant only once all of its in-flight batches drain.
    pub(super) fn on_batch_completed(
        &mut self,
        mutant_idx: usize,
        batch_idx: usize,
        outcome: BatchOutcome,
        tests_run: u64,
        clock: &dyn Clock,
    ) -> Option<SettledMutant> {
        let state = &mut self.states[mutant_idx];
        state.in_flight_batches = state.in_flight_batches.saturating_sub(1);
        state.tests_run = state.tests_run.saturating_add(tests_run);
        state.batch_cancels[batch_idx] = None;

        match outcome {
            BatchOutcome::Passed => {
                if batch_idx == 0 {
                    state.tail_unlocked = true;
                }
            }
            BatchOutcome::Decided(decision @ BatchDecision::Caught { .. }) => {
                state.best_decision =
                    Some(merge_batch_decision(state.best_decision.take(), decision));
                if !state.no_more_dispatch {
                    state.no_more_dispatch = true;
                    state.cancelled_siblings = state.cancelled_siblings.saturating_add(
                        state.batch_count.saturating_sub(state.next_batch_idx) as u64,
                    );
                }
                for cancel_slot in &state.batch_cancels {
                    if let Some(tok) = cancel_slot
                        && !tok.is_cancelled()
                    {
                        state.cancelled_siblings = state.cancelled_siblings.saturating_add(1);
                    }
                }
                state.mutant_cancel.cancel();
            }
            BatchOutcome::Decided(decision @ BatchDecision::Timeout { .. }) => {
                state.best_decision =
                    Some(merge_batch_decision(state.best_decision.take(), decision));
                if !state.no_more_dispatch {
                    state.no_more_dispatch = true;
                    state.cancelled_siblings = state.cancelled_siblings.saturating_add(
                        state.batch_count.saturating_sub(state.next_batch_idx) as u64,
                    );
                }
                for cancel_slot in state.batch_cancels.iter().skip(batch_idx + 1) {
                    if let Some(tok) = cancel_slot
                        && !tok.is_cancelled()
                    {
                        tok.cancel();
                        state.cancelled_siblings = state.cancelled_siblings.saturating_add(1);
                    }
                }
            }
            BatchOutcome::SiblingCancelled => {}
        }

        if !state.settled
            && state.in_flight_batches == 0
            && (state.no_more_dispatch || state.next_batch_idx == state.batch_count)
        {
            state.settled = true;
            self.settled_count += 1;
            let duration_ms = clock.now_ms().saturating_sub(state.started_ms.unwrap_or(0));
            let (verdict, killing_test, timeout_attribution) = match state.best_decision.take() {
                Some(BatchDecision::Caught { killing_test, .. }) => {
                    (Verdict::Caught, Some(killing_test), None)
                }
                Some(BatchDecision::Timeout { attribution, .. }) => {
                    (Verdict::Timeout, None, Some(attribution))
                }
                None => (Verdict::Missed, None, None),
            };
            return Some(SettledMutant {
                mutant_idx,
                verdict,
                killing_test,
                timeout_attribution,
                duration_ms,
                tests_run: state.tests_run,
                peak_parallel_slots: state.peak_parallel_slots,
                cancelled_siblings: state.cancelled_siblings,
            });
        }

        None
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use turtles_model::{CanonicalTestKey, Verdict};

    use super::super::test_support::{FakeClock, key};
    use super::super::timeout_control::{TimeoutAttribution, TimeoutCause};
    use super::{BatchDecision, BatchOutcome, TailScheduler, merge_batch_decision};
    use crate::CancellationToken;

    fn timeout_attr(test_key: &CanonicalTestKey, baseline_ms: u64) -> TimeoutAttribution {
        TimeoutAttribution {
            test_key: test_key.clone(),
            baseline_duration_ms: baseline_ms,
            timeout_limit_ms: 5_000,
            termination_mechanism: "process_group",
            cause: TimeoutCause::BudgetExceeded,
            index_helper_zero_fn_value: false,
        }
    }

    #[test]
    fn merge_batch_decision_enforces_caught_over_timeout_and_fastest_first_tiebreak() {
        let k0 = key("demo::lib::demo::tests::t0");
        let k1 = key("demo::lib::demo::tests::t1");

        let caught_0 = BatchDecision::Caught {
            killing_test: k0.clone(),
            ordered_test_index: 0,
        };
        let caught_1 = BatchDecision::Caught {
            killing_test: k1.clone(),
            ordered_test_index: 1,
        };
        let timeout_0 = BatchDecision::Timeout {
            attribution: timeout_attr(&k0, 10),
            ordered_test_index: 0,
        };
        let timeout_1 = BatchDecision::Timeout {
            attribution: timeout_attr(&k1, 50),
            ordered_test_index: 1,
        };

        // Initial insertion.
        assert_eq!(merge_batch_decision(None, caught_1.clone()), caught_1);
        assert_eq!(merge_batch_decision(None, timeout_1.clone()), timeout_1);

        // Caught always beats Timeout regardless of arrival order or ordered_test_index.
        assert_eq!(
            merge_batch_decision(Some(timeout_0.clone()), caught_1.clone()),
            caught_1
        );
        assert_eq!(
            merge_batch_decision(Some(caught_1.clone()), timeout_0.clone()),
            caught_1
        );

        // Simultaneous Caught chooses strictly smaller ordered_test_index.
        assert_eq!(
            merge_batch_decision(Some(caught_1.clone()), caught_0.clone()),
            caught_0
        );
        assert_eq!(
            merge_batch_decision(Some(caught_0.clone()), caught_1.clone()),
            caught_0
        );

        // Simultaneous Timeout chooses strictly smaller ordered_test_index.
        assert_eq!(
            merge_batch_decision(Some(timeout_1.clone()), timeout_0.clone()),
            timeout_0
        );
        assert_eq!(
            merge_batch_decision(Some(timeout_0.clone()), timeout_1.clone()),
            timeout_0
        );
    }

    #[test]
    fn priority_1_preserves_jobs_1_sequential_mutant_completion_order() {
        let clock = FakeClock::new([10, 25, 30, 50]);
        let pool_cancel = CancellationToken::new();
        let mut sched = TailScheduler::new(&[(3, false), (2, true)], &pool_cancel);

        // Simulate jobs=1: dispatch one task at a time and complete it before polling next_task.
        let mut dispatch_trace = Vec::new();
        let mut settled_order = Vec::new();
        while !sched.is_done() {
            let task = sched.next_task(&clock).expect("next serial task");
            assert_eq!(task.tail_parallel_slots, 1);
            dispatch_trace.push((task.mutant_idx, task.batch_idx));
            if let Some(settled) = sched.on_batch_completed(
                task.mutant_idx,
                task.batch_idx,
                BatchOutcome::Passed,
                1,
                &clock,
            ) {
                assert_eq!(settled.verdict, Verdict::Missed);
                assert_eq!(settled.peak_parallel_slots, 1);
                settled_order.push(settled.mutant_idx);
            }
        }

        // M0 MUST complete all 3 of its batches before M1 ever starts.
        assert_eq!(dispatch_trace, vec![(0, 0), (0, 1), (0, 2), (1, 0), (1, 1)]);
        assert_eq!(settled_order, vec![0, 1]);
        assert!(sched.next_task(&clock).is_none());
    }

    #[test]
    fn batch_0_fast_probe_gates_tail_while_slow_tier_unlocks_immediately_with_lrwf_tiebreak() {
        let clock = FakeClock::new([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let pool_cancel = CancellationToken::new();
        // M0: fast Batch 0 + 3 tail batches (total 4).
        // M1: slow Batch 0 + 2 tail batches (total 3, unlocked immediately).
        // M2: slow Batch 0 + 2 tail batches (total 3, unlocked immediately, ties M1 on remaining).
        let mut sched = TailScheduler::new(&[(4, false), (3, true), (3, true)], &pool_cancel);

        // Priority 2 starts Batch 0 of M0, M1, M2 in input order.
        let t0 = sched.next_task(&clock).unwrap();
        let t1 = sched.next_task(&clock).unwrap();
        let t2 = sched.next_task(&clock).unwrap();
        assert_eq!((t0.mutant_idx, t0.batch_idx), (0, 0));
        assert_eq!((t1.mutant_idx, t1.batch_idx), (1, 0));
        assert_eq!((t2.mutant_idx, t2.batch_idx), (2, 0));

        // M0 is still gated on fast Batch 0 (`tail_unlocked == false`).
        // M1 and M2 tie with 2 remaining undispatched batches -> smallest mutant_idx (M1) wins!
        let steal1 = sched.next_task(&clock).unwrap();
        assert_eq!(
            (
                steal1.mutant_idx,
                steal1.batch_idx,
                steal1.tail_parallel_slots
            ),
            (1, 1, 2)
        );

        // Now M2 has 2 remaining vs M1's 1 -> LRWF picks M2!
        let steal2 = sched.next_task(&clock).unwrap();
        assert_eq!(
            (
                steal2.mutant_idx,
                steal2.batch_idx,
                steal2.tail_parallel_slots
            ),
            (2, 1, 2)
        );

        // Complete M0 Batch 0 with Passed -> unlocks M0's 3 remaining tail batches!
        assert!(
            sched
                .on_batch_completed(0, 0, BatchOutcome::Passed, 1, &clock)
                .is_none()
        );
        // Priority 1 immediately continues M0 (in_flight == 0) onto Batch 1.
        let m0_b1 = sched.next_task(&clock).unwrap();
        assert_eq!(
            (m0_b1.mutant_idx, m0_b1.batch_idx, m0_b1.tail_parallel_slots),
            (0, 1, 1)
        );
        // Now M0 has 2 remaining (tail unlocked) vs M1(1) and M2(1) -> Priority 3 picks M0 Batch 2!
        let m0_b2 = sched.next_task(&clock).unwrap();
        assert_eq!(
            (m0_b2.mutant_idx, m0_b2.batch_idx, m0_b2.tail_parallel_slots),
            (0, 2, 2)
        );
    }

    #[test]
    fn caught_cancels_all_siblings_and_waits_for_drain_before_settling() {
        let clock = FakeClock::new([100, 145]);
        let pool_cancel = CancellationToken::new();
        let mut sched = TailScheduler::new(&[(4, true)], &pool_cancel);

        let b0 = sched.next_task(&clock).unwrap();
        let b1 = sched.next_task(&clock).unwrap();
        let b2 = sched.next_task(&clock).unwrap();
        assert_eq!(b2.tail_parallel_slots, 3);
        assert!(!b0.batch_cancel.is_cancelled());
        assert!(!b1.batch_cancel.is_cancelled());
        assert!(!b2.batch_cancel.is_cancelled());

        // B1 catches the mutant -> cancels B0 and B2 immediately and skips undispatched B3,
        // but does NOT settle until B0 and B2 drain!
        let k1 = key("demo::lib::demo::tests::killer_1");
        assert!(
            sched
                .on_batch_completed(
                    0,
                    1,
                    BatchOutcome::Decided(BatchDecision::Caught {
                        killing_test: k1.clone(),
                        ordered_test_index: 1,
                    }),
                    1,
                    &clock,
                )
                .is_none()
        );
        assert!(b0.batch_cancel.is_cancelled());
        assert!(b2.batch_cancel.is_cancelled());
        assert!(
            !pool_cancel.is_cancelled(),
            "sibling cancel must never cancel pool"
        );
        assert!(
            sched.next_task(&clock).is_none(),
            "B3 must not be dispatched"
        );

        // B2 drains as SiblingCancelled -> still 1 in flight (B0).
        assert!(
            sched
                .on_batch_completed(0, 2, BatchOutcome::SiblingCancelled, 1, &clock)
                .is_none()
        );

        // B0 already finished catching before observing cancel -> lowest ordered_test_index (0) wins!
        let k0 = key("demo::lib::demo::tests::killer_0");
        let settled = sched
            .on_batch_completed(
                0,
                0,
                BatchOutcome::Decided(BatchDecision::Caught {
                    killing_test: k0.clone(),
                    ordered_test_index: 0,
                }),
                1,
                &clock,
            )
            .expect("must settle once all in-flight batches drain");
        assert_eq!(settled.verdict, Verdict::Caught);
        assert_eq!(settled.killing_test, Some(k0));
        assert_eq!(settled.duration_ms, 45);
        assert_eq!(settled.tests_run, 3);
        assert_eq!(settled.peak_parallel_slots, 3);
        assert_eq!(settled.cancelled_siblings, 3);
        assert!(sched.is_done());
    }

    #[test]
    fn timeout_cancels_only_later_siblings_letting_earlier_sibling_catch() {
        let clock = FakeClock::new([200, 260]);
        let pool_cancel = CancellationToken::new();
        let mut sched = TailScheduler::new(&[(4, true)], &pool_cancel);

        let b0 = sched.next_task(&clock).unwrap();
        let b1 = sched.next_task(&clock).unwrap();
        let b2 = sched.next_task(&clock).unwrap();

        // B1 times out -> MUST cancel B2 (j > 1) and stop dispatching B3,
        // but MUST NOT cancel B0 (j < 1)!
        let k1 = key("demo::lib::demo::tests::t1");
        assert!(
            sched
                .on_batch_completed(
                    0,
                    1,
                    BatchOutcome::Decided(BatchDecision::Timeout {
                        attribution: timeout_attr(&k1, 400),
                        ordered_test_index: 1,
                    }),
                    1,
                    &clock,
                )
                .is_none()
        );
        assert!(
            !b0.batch_cancel.is_cancelled(),
            "earlier batch B0 must NOT be cancelled"
        );
        assert!(!b1.batch_cancel.is_cancelled());
        assert!(
            b2.batch_cancel.is_cancelled(),
            "later batch B2 MUST be cancelled"
        );
        assert!(
            sched.next_task(&clock).is_none(),
            "B3 must not be dispatched"
        );

        // B2 drains as SiblingCancelled.
        assert!(
            sched
                .on_batch_completed(0, 2, BatchOutcome::SiblingCancelled, 1, &clock)
                .is_none()
        );

        // B0 finishes with Caught -> overrides Timeout(B1) soundly!
        let k0 = key("demo::lib::demo::tests::t0");
        let settled = sched
            .on_batch_completed(
                0,
                0,
                BatchOutcome::Decided(BatchDecision::Caught {
                    killing_test: k0.clone(),
                    ordered_test_index: 0,
                }),
                1,
                &clock,
            )
            .expect("must settle after B0 completes");
        assert_eq!(settled.verdict, Verdict::Caught);
        assert_eq!(settled.killing_test, Some(k0));
        assert_eq!(settled.timeout_attribution, None);
        assert_eq!(settled.duration_ms, 60);
        assert_eq!(settled.cancelled_siblings, 2);

        // Second scenario: B1 times out, B0 passes -> settles as Timeout(B1).
        let clock2 = FakeClock::new([10, 40]);
        let mut sched2 = TailScheduler::new(&[(2, true)], &pool_cancel);
        let s0 = sched2.next_task(&clock2).unwrap();
        let _s1 = sched2.next_task(&clock2).unwrap();
        assert!(
            sched2
                .on_batch_completed(
                    0,
                    1,
                    BatchOutcome::Decided(BatchDecision::Timeout {
                        attribution: timeout_attr(&k1, 400),
                        ordered_test_index: 1,
                    }),
                    1,
                    &clock2,
                )
                .is_none()
        );
        assert!(!s0.batch_cancel.is_cancelled());
        let settled2 = sched2
            .on_batch_completed(0, 0, BatchOutcome::Passed, 1, &clock2)
            .expect("settles as Timeout(B1)");
        assert_eq!(settled2.verdict, Verdict::Timeout);
        assert_eq!(
            settled2.timeout_attribution.as_ref().map(|a| &a.test_key),
            Some(&k1)
        );
    }
}
