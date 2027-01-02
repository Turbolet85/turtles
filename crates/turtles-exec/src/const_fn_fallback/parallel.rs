//! Parallel Stage-2 `const fn` worker slot coordinator with deterministic
//! `BTreeMap<MutantId, OutcomeRecord>` collection and ordered-release `OutcomeSink` streaming.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime};

use crossbeam_channel::{bounded, select, tick};
use tracing::{Span, dispatcher};
use turtles_model::{
    CacheKey, CanonicalTestKey, MutantId, OutcomeRecord, OutcomeSink, ReachGraph,
    TestBaselineTiming, VerdictSummary, WorkspaceRelPath,
};

use super::slot_pool::Stage2SlotPool;
use super::staging::{SingleStage2EvalResult, evaluate_single_stage2_mutant};
use super::{
    ConstFnFallbackConfig, Stage2MutantTask, build_stage2_outcome_record, emit_stage2_heartbeat,
    emit_stage2_progress, emit_to_sink,
};
use crate::baseline::{BaselineCommandRunner, Clock, DiscoveredBaselineTest};
use crate::cache::{CacheShardDescriptor, VerdictCacheSession};
use crate::execute::ExecMetrics;
use crate::process::reap_owned_subreaper_descendants;
use crate::prune::{CargoBuildRequest, CargoBuildRunner};
use crate::scratch::ScratchWorkspace;
use crate::worker_tmp::WorkerTempPool;
use crate::{CancellationToken, ExecError};

pub(super) struct UncachedStage2Task<'a> {
    pub(super) task: &'a Stage2MutantTask,
    pub(super) key_info: Option<(CacheShardDescriptor, CacheKey)>,
    pub(super) reaching_tests: Vec<CanonicalTestKey>,
}

pub(super) struct ParallelStage2Result {
    pub(super) fallback_mutants_executed: u64,
    pub(super) fallback_e0080_caught: u64,
    pub(super) fallback_unviable: u64,
    pub(super) fallback_timeouts: u64,
    pub(super) worker_tmp_confined: bool,
}

struct WorkerOutcomeMessage {
    task_idx: usize,
    eval: SingleStage2EvalResult,
    duration_ms: u64,
}

struct ActiveWorkerGuard<'a> {
    counter: &'a AtomicU64,
    metrics: Option<&'a ExecMetrics>,
}

impl<'a> ActiveWorkerGuard<'a> {
    fn enter(counter: &'a AtomicU64, metrics: Option<&'a ExecMetrics>) -> Self {
        let active = counter.fetch_add(1, Ordering::AcqRel) + 1;
        if let Some(m) = metrics {
            m.set_active_workers(active);
        }
        Self { counter, metrics }
    }
}

impl Drop for ActiveWorkerGuard<'_> {
    fn drop(&mut self) {
        let active = self
            .counter
            .fetch_sub(1, Ordering::AcqRel)
            .saturating_sub(1);
        if let Some(m) = metrics_opt(self.metrics) {
            m.set_active_workers(active);
        }
    }
}

const fn metrics_opt(m: Option<&ExecMetrics>) -> Option<&ExecMetrics> {
    m
}

fn record_fatal_error(
    first_fatal: &mut Option<ExecError>,
    err: ExecError,
    externally_cancelled: bool,
) {
    let replace = match first_fatal {
        None => true,
        Some(ExecError::Cancelled) => !matches!(err, ExecError::Cancelled) && !externally_cancelled,
        Some(_) => false,
    };
    if replace {
        *first_fatal = Some(err);
    }
}

fn flush_ordered_watermark(
    ordered_ids: &[MutantId],
    next_emit_idx: &mut usize,
    outcomes_map: &BTreeMap<MutantId, OutcomeRecord>,
    sink: &mut Option<&mut dyn OutcomeSink>,
) -> Result<(), ExecError> {
    while let Some(id) = ordered_ids.get(*next_emit_idx) {
        let Some(record) = outcomes_map.get(id) else {
            break;
        };
        emit_to_sink(sink, record)?;
        *next_emit_idx += 1;
    }
    Ok(())
}

/// Executes `uncached` Stage-2 tasks concurrently across `slot_count` isolated
/// `stage2-slots` worker slots, persisting cacheable verdicts and emitting ordered
/// `OutcomeSink` records strictly on the coordinator thread.
#[allow(clippy::too_many_arguments)]
pub(super) fn execute_stage2_parallel(
    slot_count: usize,
    ordered_ids: &[MutantId],
    uncached: Vec<UncachedStage2Task<'_>>,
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
    cache: &mut Option<&mut VerdictCacheSession>,
    sink: &mut Option<&mut dyn OutcomeSink>,
    summary: &mut VerdictSummary,
    outcomes_map: &mut BTreeMap<MutantId, OutcomeRecord>,
    next_emit_idx: &mut usize,
    cache_hits: u64,
    total_tasks: u64,
    started_ms: u64,
    prior_completed: u64,
) -> Result<ParallelStage2Result, ExecError> {
    let slot_pool = Stage2SlotPool::create(
        scratch,
        slot_count,
        &config.uninstrumented_workspace_files,
        metrics,
    )?;

    let worker_tmp_pool = match config.worker_tmp_root.as_deref() {
        Some(root) => match WorkerTempPool::create(root, slot_count) {
            Ok(pool) => Some(pool),
            Err(err) => {
                if matches!(err, ExecError::ScratchMirror { .. })
                    && let Some(m) = metrics
                {
                    m.record_confinement_rejected();
                }
                return Err(err);
            }
        },
        None => None,
    };

    let stage1_workspace_root = scratch.workspace_root();
    let pool_cancel = cancel.child();
    let active_workers = AtomicU64::new(0);
    let dispatch_handle = dispatcher::get_default(Clone::clone);
    let parent_span = Span::current();
    let heartbeat_interval = config.heartbeat_interval.max(Duration::from_millis(1));
    let hb_tick = tick(heartbeat_interval);

    let (task_tx, task_rx) = bounded::<usize>(slot_count);
    let (res_tx, res_rx) = bounded::<Result<WorkerOutcomeMessage, ExecError>>(slot_count);

    let mut fallback_mutants_executed = prior_completed;
    let mut fallback_e0080_caught = 0u64;
    let mut fallback_unviable = 0u64;
    let mut fallback_timeouts = 0u64;
    let mut worker_tmp_confined = worker_tmp_pool.is_some();
    let mut first_fatal: Option<ExecError> = None;

    thread::scope(|scope| {
        for worker_idx in 0..slot_count {
            let slot_id = (worker_idx as u64) + 1;
            let slot = slot_pool.slot(slot_id).expect("slot provisioned");
            let wtmp_slot = worker_tmp_pool.as_ref().and_then(|pool| pool.slot(slot_id));
            let rx = task_rx.clone();
            let tx = res_tx.clone();
            let worker_cancel = pool_cancel.clone();
            let worker_dispatcher = dispatch_handle.clone();
            let worker_span = parent_span.clone();
            let uncached_ref = &uncached;
            let stage1_ws_ref = &stage1_workspace_root;
            let active_ref = &active_workers;

            let slot_request = CargoBuildRequest {
                scratch_workspace_root: slot.workspace_root().to_path_buf(),
                cargo_target_dir: slot.cargo_target_dir().to_path_buf(),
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

            scope.spawn(move || {
                dispatcher::with_default(&worker_dispatcher, || {
                    let mut last_mtime_floor = slot.initial_mtime_floor();
                    let mut last_build_started_at = SystemTime::now().max(last_mtime_floor);

                    while let Ok(task_idx) = rx.recv() {
                        if worker_cancel.is_cancelled() {
                            let _ = tx.send(Err(ExecError::Cancelled));
                            break;
                        }
                        let _entered = worker_span.enter();
                        let _guard = ActiveWorkerGuard::enter(active_ref, metrics);
                        let item = &uncached_ref[task_idx];
                        let restore_source = config
                            .uninstrumented_workspace_files
                            .get(&item.task.patch.file)
                            .map_or_else(
                                || {
                                    clean_files
                                        .get(&item.task.patch.file)
                                        .expect("validated clean snapshot")
                                        .as_str()
                                },
                                |(uninstrumented, _)| uninstrumented.as_str(),
                            );

                        let mutant_started_ms = clock.now_ms();
                        let eval = evaluate_single_stage2_mutant(
                            item.task,
                            restore_source,
                            stage1_ws_ref,
                            slot.workspace_root(),
                            &slot_request,
                            reach_graph,
                            timings,
                            discovered_tests,
                            build_runner,
                            test_runner,
                            config,
                            &worker_cancel,
                            metrics,
                            &mut last_mtime_floor,
                            &mut last_build_started_at,
                            wtmp_slot,
                            Some(1),
                        );
                        let duration_ms = clock.now_ms().saturating_sub(mutant_started_ms);
                        let msg = eval.map(|eval| WorkerOutcomeMessage {
                            task_idx,
                            eval,
                            duration_ms,
                        });
                        if tx.send(msg).is_err() {
                            break;
                        }
                    }
                });
            });
        }
        drop(res_tx);
        drop(task_rx);

        let mut next_dispatch = 0usize;
        let mut in_flight = 0usize;

        while next_dispatch < uncached.len() || in_flight > 0 {
            if cancel.is_cancelled() {
                pool_cancel.cancel();
                record_fatal_error(&mut first_fatal, ExecError::Cancelled, true);
            }

            while first_fatal.is_none()
                && !pool_cancel.is_cancelled()
                && in_flight < slot_count
                && next_dispatch < uncached.len()
            {
                if task_tx.send(next_dispatch).is_err() {
                    break;
                }
                next_dispatch += 1;
                in_flight += 1;
            }

            if in_flight == 0 {
                break;
            }

            select! {
                recv(res_rx) -> msg => {
                    let Ok(res) = msg else {
                        break;
                    };
                    in_flight -= 1;
                    match res {
                        Err(err) => {
                            pool_cancel.cancel();
                            record_fatal_error(&mut first_fatal, err, cancel.is_cancelled());
                        }
                        Ok(done) => {
                            if first_fatal.is_some() {
                                continue;
                            }
                            let item = &uncached[done.task_idx];
                            let descriptor = &item.task.descriptor;
                            let eval = done.eval;
                            worker_tmp_confined |= eval.worker_tmp_confined;
                            if eval.is_e0080 {
                                fallback_e0080_caught += 1;
                            }
                            if eval.is_unviable {
                                fallback_unviable += 1;
                            }
                            if eval.is_timeout {
                                fallback_timeouts += 1;
                            }
                            summary.record(eval.verdict);
                            if let Some(m) = metrics {
                                m.record_verdict(eval.verdict);
                            }

                            let cache_key = if let Some((shard, key)) = &item.key_info {
                                if eval.verdict.is_cacheable()
                                    && !cancel.is_cancelled()
                                    && let Some(session) = cache.as_deref_mut()
                                    && let Err(err) = session.record_verdict(
                                        shard,
                                        key,
                                        &descriptor.fingerprint,
                                        eval.verdict,
                                        done.duration_ms,
                                        eval.killing_test.clone(),
                                    )
                                {
                                    pool_cancel.cancel();
                                    record_fatal_error(&mut first_fatal, err, cancel.is_cancelled());
                                    continue;
                                }
                                Some(key.clone())
                            } else {
                                None
                            };

                            let record = build_stage2_outcome_record(
                                descriptor,
                                cache_key,
                                eval.verdict,
                                done.duration_ms,
                                eval.killing_test,
                                item.reaching_tests.clone(),
                                false,
                                eval.status_reason,
                            );
                            outcomes_map.insert(descriptor.mutant_id, record);
                            if let Err(err) = flush_ordered_watermark(
                                ordered_ids,
                                next_emit_idx,
                                outcomes_map,
                                sink,
                            ) {
                                pool_cancel.cancel();
                                record_fatal_error(&mut first_fatal, err, cancel.is_cancelled());
                                continue;
                            }
                            fallback_mutants_executed += 1;
                            let elapsed_ms = clock.now_ms().saturating_sub(started_ms);
                            emit_stage2_progress(
                                config,
                                summary,
                                fallback_mutants_executed,
                                cache_hits,
                                fallback_unviable,
                                elapsed_ms,
                                false,
                            );
                        }
                    }
                }
                recv(hb_tick) -> _ => {
                    if cancel.is_cancelled() {
                        pool_cancel.cancel();
                        record_fatal_error(&mut first_fatal, ExecError::Cancelled, true);
                    }
                    let elapsed_ms = clock.now_ms().saturating_sub(started_ms);
                    emit_stage2_heartbeat(
                        &config.run_id,
                        fallback_mutants_executed,
                        total_tasks,
                        active_workers.load(Ordering::Acquire),
                        cache_hits,
                        fallback_timeouts,
                        elapsed_ms,
                    );
                }
            }
        }
        drop(task_tx);
    });

    active_workers.store(0, Ordering::Release);
    if let Some(m) = metrics {
        m.set_active_workers(0);
    }

    drop(slot_pool);
    drop(worker_tmp_pool);
    let _ = reap_owned_subreaper_descendants();

    if let Some(err) = first_fatal {
        return Err(err);
    }
    if cancel.is_cancelled() {
        return Err(ExecError::Cancelled);
    }

    Ok(ParallelStage2Result {
        fallback_mutants_executed,
        fallback_e0080_caught,
        fallback_unviable,
        fallback_timeouts,
        worker_tmp_confined,
    })
}
