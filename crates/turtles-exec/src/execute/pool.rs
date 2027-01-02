//! Worker-pool orchestration, dispatcher/span propagation, heartbeats, cancellation,
//! fatal-error precedence, and deterministic `MutantId`-sorted finalization.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, TrySendError, bounded, select, tick};
use tracing::{Span, info, info_span};
use turtles_model::{
    CacheKey, CanonicalTestKey, ExitCode, MutantId, OutcomeRecord, OutcomeSink, ReachGraph,
    TestBaselineTiming, Verdict, VerdictSummary, WeakMutationSummary,
};

use super::backend::SingleBuildExecutionBackend;
use super::batch::{PlannedTestBatch, finalize_batches_for_workers, plan_same_binary_batches};
use super::prepare::{
    PreparedMutants, build_outcome_record, emit_to_sink, partition_mutants_with_cache,
    record_worker_verdict_in_cache, validate_mutant_descriptors,
};
use super::scheduler::{BatchOutcome, TailScheduler};
use super::timeout_control::{
    format_timeout_status_reason, is_index_advancing_helper_zero_fn_value,
};
use super::{
    ExecMetrics, MutantDescriptor, MutantExecutionOutcome, MutantRunConfig, ProgressSnapshot,
    execution_mode_label, order_reaching_tests, verdict_status_label,
};
use crate::baseline::{BaselineCommandRunner, Clock, DiscoveredBaselineTest};
use crate::cache::{CacheShardDescriptor, VerdictCacheSession};
use crate::flake_diag::{
    FlakeDiagConfig, detect_concurrency_flake_suspects, emit_concurrency_flake_warnings,
};
use crate::process::{
    PipeReaderSlot, SubreaperTeardownStatus, reap_owned_subreaper_descendants,
    termination_mechanism_label,
};
use crate::worker_tmp::{WorkerTempPool, WorkerTempSlot};
use crate::{CancellationToken, ExecError, os_type_label};

struct PreparedRunnableMutant<'a> {
    descriptor: &'a MutantDescriptor,
    total_ordered_tests: usize,
    index_helper_zero_fn_value: bool,
    batches: Vec<PlannedTestBatch<'a>>,
}

struct WorkerTask<'a> {
    mutant_idx: usize,
    batch_idx: usize,
    descriptor: &'a MutantDescriptor,
    batch: &'a PlannedTestBatch<'a>,
    total_ordered_tests: usize,
    index_helper_zero_fn_value: bool,
    tail_parallel_slots: u64,
    batch_cancel: CancellationToken,
    parent_span: Span,
}

enum TaskResultMessage {
    BatchCompleted {
        mutant_idx: usize,
        batch_idx: usize,
        outcome: BatchOutcome,
        tests_run: u64,
    },
    Failed(ExecError),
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
        if let Some(m) = self.metrics {
            m.set_active_workers(active);
        }
    }
}

struct PoolProgress {
    outcomes: Vec<OutcomeRecord>,
    summary: VerdictSummary,
    weak_mutation: WeakMutationSummary,
    completed_mutants: u64,
    total_test_invocations: u64,
    cache_hits: u64,
    cache_misses: u64,
    timeouts: u64,
    heartbeats_emitted: u64,
    tail_parallel_slots_peak: u64,
    last_progress_ms: u64,
    first_fatal_err: Option<ExecError>,
}

impl PoolProgress {
    fn from_prepared(
        prepared: PreparedMutants<'_>,
        started_ms: u64,
    ) -> (
        Self,
        Vec<&MutantDescriptor>,
        BTreeMap<MutantId, (CacheShardDescriptor, CacheKey)>,
    ) {
        let progress = Self {
            outcomes: prepared.outcomes,
            summary: prepared.summary,
            weak_mutation: prepared.weak_mutation,
            completed_mutants: prepared.completed_mutants,
            total_test_invocations: 0,
            cache_hits: prepared.cache_hits,
            cache_misses: prepared.cache_misses,
            timeouts: 0,
            heartbeats_emitted: 0,
            tail_parallel_slots_peak: 0,
            last_progress_ms: started_ms,
            first_fatal_err: None,
        };
        (progress, prepared.runnable, prepared.runnable_keys)
    }
}

struct PoolCtx<'a> {
    runnable_keys: &'a BTreeMap<MutantId, (CacheShardDescriptor, CacheKey)>,
    local_cancel: CancellationToken,
    active_workers: &'a AtomicU64,
    total_mutants: u64,
    started_ms: u64,
    clock: &'a dyn Clock,
    config: &'a MutantRunConfig,
    cancel: &'a CancellationToken,
    metrics: Option<&'a ExecMetrics>,
}

fn record_fatal_error(
    first_fatal_err: &mut Option<ExecError>,
    err: ExecError,
    externally_cancelled: bool,
) {
    let replace = match first_fatal_err {
        None => true,
        Some(ExecError::Cancelled) => !matches!(err, ExecError::Cancelled) && !externally_cancelled,
        Some(_) => false,
    };
    if replace {
        *first_fatal_err = Some(err);
    }
}

fn emit_heartbeat(
    run_id: &str,
    completed_mutants: u64,
    total_mutants: u64,
    active_workers: u64,
    cache_hits: u64,
    timeouts: u64,
    elapsed_ms: u64,
) {
    info!(
        target: "turtles_exec::heartbeat",
        phase = "mutant_execution",
        run_id = %run_id,
        completed_mutants,
        total_mutants,
        active_workers,
        cache_hits,
        timeouts,
        elapsed_ms,
        "turtles.exec.heartbeat"
    );
}

fn emit_progress_snapshot(
    config: &MutantRunConfig,
    progress: &PoolProgress,
    viable_total: u64,
    elapsed_ms: u64,
    is_final: bool,
) {
    if let Some(sink) = &config.progress_sink {
        let total = viable_total
            .saturating_add(config.unviable_mutants)
            .saturating_add(config.equivalent_mutants);
        sink.on_progress(&ProgressSnapshot {
            completed: progress.completed_mutants,
            viable_total,
            total,
            unviable: config.unviable_mutants,
            equivalent: config.equivalent_mutants,
            caught: progress.summary.caught,
            missed: progress.summary.missed,
            no_coverage: progress.summary.no_coverage,
            timeout: progress.summary.timeout,
            cached: progress.cache_hits,
            elapsed_ms,
            is_final,
        });
    }
}

fn maybe_emit_periodic_progress(ctx: &PoolCtx<'_>, progress: &mut PoolProgress) {
    if ctx.config.progress_sink.is_none() {
        return;
    }
    let now_ms = ctx.clock.now_ms();
    let interval_ms = u64::try_from(ctx.config.progress_interval.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    if now_ms.saturating_sub(progress.last_progress_ms) >= interval_ms {
        progress.last_progress_ms = now_ms;
        let elapsed_ms = now_ms.saturating_sub(ctx.started_ms);
        emit_progress_snapshot(ctx.config, progress, ctx.total_mutants, elapsed_ms, false);
    }
}

/// Validates mutant descriptors and reach targets, immediately records zero-reach
/// mutants as native `Verdict::NoCoverage` (zero test invocations), executes all
/// reaching mutants over a `jobs`-bounded `crossbeam-channel` worker pool with
/// fastest-first fail-fast test scheduling, emits correlated worker spans, metrics,
/// and periodic + completion `turtles.exec.heartbeat` logs, and returns deterministic
/// `MutantId`-sorted outcomes with strict exit precedence `1 > 4 > 5 > 2 > 3 > 0`.
#[allow(clippy::too_many_arguments)]
pub fn execute_mutants(
    mutants: &[MutantDescriptor],
    reach_graph: &ReachGraph,
    timings: &BTreeMap<CanonicalTestKey, TestBaselineTiming>,
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    scratch_workspace_root: &Path,
    runner: &dyn BaselineCommandRunner,
    clock: &dyn Clock,
    config: &MutantRunConfig,
    cancel: &CancellationToken,
    metrics: Option<&ExecMetrics>,
) -> Result<MutantExecutionOutcome, ExecError> {
    execute_mutants_with_cache(
        mutants,
        reach_graph,
        timings,
        discovered_tests,
        scratch_workspace_root,
        runner,
        clock,
        config,
        cancel,
        metrics,
        None,
    )
}

/// Same as [`execute_mutants`], optionally consulting and populating a persistent
/// [`VerdictCacheSession`] for deterministic verdicts (`caught`, `missed`, `no_coverage`)
/// while never caching `timeout`, `declined`, `ExecError::IpcContract`, or cancelled runs.
#[allow(clippy::too_many_arguments)]
pub fn execute_mutants_with_cache(
    mutants: &[MutantDescriptor],
    reach_graph: &ReachGraph,
    timings: &BTreeMap<CanonicalTestKey, TestBaselineTiming>,
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    scratch_workspace_root: &Path,
    runner: &dyn BaselineCommandRunner,
    clock: &dyn Clock,
    config: &MutantRunConfig,
    cancel: &CancellationToken,
    metrics: Option<&ExecMetrics>,
    cache: Option<&mut VerdictCacheSession>,
) -> Result<MutantExecutionOutcome, ExecError> {
    execute_mutants_with_cache_and_sink(
        mutants,
        reach_graph,
        timings,
        discovered_tests,
        scratch_workspace_root,
        runner,
        clock,
        config,
        cancel,
        metrics,
        cache,
        None,
    )
}

/// Same as [`execute_mutants_with_cache`], optionally streaming each settled [`OutcomeRecord`]
/// into an [`OutcomeSink`] (flushed immediately after each cache hit, zero-reach `no_coverage`,
/// or completed worker mutant).
#[allow(clippy::too_many_arguments)]
pub fn execute_mutants_with_cache_and_sink(
    mutants: &[MutantDescriptor],
    reach_graph: &ReachGraph,
    timings: &BTreeMap<CanonicalTestKey, TestBaselineTiming>,
    discovered_tests: &BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    scratch_workspace_root: &Path,
    runner: &dyn BaselineCommandRunner,
    clock: &dyn Clock,
    config: &MutantRunConfig,
    cancel: &CancellationToken,
    metrics: Option<&ExecMetrics>,
    mut cache: Option<&mut VerdictCacheSession>,
    mut sink: Option<&mut dyn OutcomeSink>,
) -> Result<MutantExecutionOutcome, ExecError> {
    let started_ms = clock.now_ms();
    if cancel.is_cancelled() {
        return Err(ExecError::Cancelled);
    }

    if mutants.is_empty() {
        let duration_ms = clock.now_ms().saturating_sub(started_ms);
        if (config.unviable_mutants > 0 || config.equivalent_mutants > 0)
            && let Some(sink) = &config.progress_sink
        {
            let total = config
                .unviable_mutants
                .saturating_add(config.equivalent_mutants);
            sink.on_progress(&ProgressSnapshot {
                completed: 0,
                viable_total: 0,
                total,
                unviable: config.unviable_mutants,
                equivalent: config.equivalent_mutants,
                caught: 0,
                missed: 0,
                no_coverage: 0,
                timeout: 0,
                cached: 0,
                elapsed_ms: duration_ms,
                is_final: true,
            });
        }
        return Ok(MutantExecutionOutcome {
            execution_mode: config.execution_mode,
            outcomes: Vec::new(),
            summary: VerdictSummary::default(),
            weak_mutation: WeakMutationSummary {
                enabled: config.weak_mutation.enabled,
                probed_sites: if config.weak_mutation.enabled {
                    config.weak_mutation.workspace_probed_sites
                } else {
                    0
                },
                infected_sites: 0,
                uninfected_short_circuited: 0,
                ipc_fallback_full_exec: 0,
            },
            exit_code: ExitCode::Success,
            total_test_invocations: 0,
            cache_hits: 0,
            cache_misses: 0,
            heartbeats_emitted: 0,
            tail_parallel_slots_peak: 0,
            duration_ms,
            worker_tmp_confined: false,
            flake_suspects: Vec::new(),
        });
    }

    let validated = validate_mutant_descriptors(mutants, reach_graph, timings, discovered_tests)?;
    let total_mutants = mutants.len() as u64;
    let jobs = config.jobs.max(1);
    let dispatch_span = info_span!(
        "exec.mutant_dispatch",
        "otel.kind" = "internal",
        "os.type" = os_type_label(),
        run_id = %config.run_id,
        execution_mode = execution_mode_label(config.execution_mode),
        total_mutants,
        jobs = jobs as u64,
        worker_tmp_confined = tracing::field::Empty,
    );
    let _dispatch_entered = dispatch_span.enter();

    let prepared = partition_mutants_with_cache(
        validated,
        reach_graph,
        discovered_tests,
        &config.weak_mutation,
        cancel,
        metrics,
        &mut cache,
        &mut sink,
    )?;
    let (mut progress, runnable, runnable_keys) = PoolProgress::from_prepared(prepared, started_ms);

    let active_workers = AtomicU64::new(0);
    let mut worker_tmp_confined = false;
    if !runnable.is_empty() {
        let mut ordered_per_mutant: Vec<Vec<CanonicalTestKey>> = Vec::with_capacity(runnable.len());
        for descriptor in &runnable {
            ordered_per_mutant.push(order_reaching_tests(
                descriptor.mutant_id,
                reach_graph,
                timings,
            )?);
        }

        let available_cpus = thread::available_parallelism()
            .map(NonZeroUsize::get)
            .unwrap_or(1)
            .max(1);
        let mut planned_mutants: Vec<PreparedRunnableMutant<'_>> =
            Vec::with_capacity(runnable.len());
        for (descriptor, ordered_tests) in runnable.iter().zip(ordered_per_mutant.iter()) {
            let index_helper_zero_fn_value = is_index_advancing_helper_zero_fn_value(descriptor);
            let batches = plan_same_binary_batches(
                descriptor.mutant_id,
                ordered_tests,
                timings,
                discovered_tests,
                None,
                config.timeout_multiplier,
                jobs,
                1,
                available_cpus,
                index_helper_zero_fn_value,
            )?;
            planned_mutants.push(PreparedRunnableMutant {
                descriptor,
                total_ordered_tests: ordered_tests.len(),
                index_helper_zero_fn_value,
                batches,
            });
        }

        let total_batches: usize = planned_mutants.iter().map(|m| m.batches.len()).sum();
        let worker_count = jobs.min(total_batches).max(1);
        for mutant in &mut planned_mutants {
            finalize_batches_for_workers(
                &mut mutant.batches,
                jobs,
                worker_count,
                available_cpus,
                config.timeout_multiplier,
            );
        }

        let worker_tmp_pool = if jobs > 1
            && let Some(ref worker_tmp_root) = config.worker_tmp_root
        {
            match WorkerTempPool::create(worker_tmp_root, worker_count) {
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
        worker_tmp_confined = worker_tmp_pool.is_some();
        dispatch_span.record("worker_tmp_confined", worker_tmp_confined);

        let backend = SingleBuildExecutionBackend::new(
            reach_graph,
            timings,
            discovered_tests,
            scratch_workspace_root,
            runner,
            clock,
            config,
        )
        .with_effective_workers(worker_count)
        .with_metrics(metrics);
        let ctx = PoolCtx {
            runnable_keys: &runnable_keys,
            local_cancel: cancel.child(),
            active_workers: &active_workers,
            total_mutants,
            started_ms,
            clock,
            config,
            cancel,
            metrics,
        };
        run_worker_pool(
            &planned_mutants,
            &backend,
            reach_graph,
            &dispatch_span,
            worker_count,
            worker_tmp_pool.as_ref(),
            &ctx,
            &mut cache,
            &mut sink,
            &mut progress,
        );
        let subreaper_status = reap_owned_subreaper_descendants();
        if subreaper_status == SubreaperTeardownStatus::Reaped {
            let _teardown_span = info_span!(
                "ipc.teardown_process_tree",
                "otel.kind" = "client",
                "os.type" = os_type_label(),
                termination_mechanism = termination_mechanism_label(),
                reason = "detached_descendant",
                subreaper_status = subreaper_status.as_str(),
            )
            .entered();
        }
        drop(worker_tmp_pool);
    } else {
        dispatch_span.record("worker_tmp_confined", false);
    }

    active_workers.store(0, Ordering::Release);
    if let Some(m) = metrics {
        m.set_active_workers(0);
    }

    finalize_execution_outcome(
        progress,
        total_mutants,
        timings.len(),
        worker_tmp_confined,
        started_ms,
        clock,
        config,
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_worker_pool<'a>(
    planned_mutants: &'a [PreparedRunnableMutant<'a>],
    backend: &SingleBuildExecutionBackend<'a>,
    reach_graph: &ReachGraph,
    dispatch_span: &Span,
    worker_count: usize,
    worker_tmp_pool: Option<&WorkerTempPool>,
    ctx: &PoolCtx<'_>,
    cache: &mut Option<&mut VerdictCacheSession>,
    sink: &mut Option<&mut dyn OutcomeSink>,
    progress: &mut PoolProgress,
) {
    let result_cap = worker_count.saturating_mul(2).max(1);
    let (task_tx, task_rx) = bounded::<WorkerTask<'a>>(worker_count);
    let (result_tx, result_rx) = bounded::<TaskResultMessage>(result_cap);
    let heartbeat_interval = ctx.config.heartbeat_interval.max(Duration::from_millis(1));
    let tick_rx = tick(heartbeat_interval);
    let progress_tick_rx = ctx
        .config
        .progress_sink
        .as_ref()
        .map(|_| tick(ctx.config.progress_interval.max(Duration::from_millis(1))));
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let mode_label = execution_mode_label(ctx.config.execution_mode);

    let mutant_specs: Vec<(usize, bool)> = planned_mutants
        .iter()
        .map(|m| (m.batches.len(), m.batches[0].is_slow_tier))
        .collect();
    let mut scheduler = TailScheduler::new(&mutant_specs, &ctx.local_cancel);

    thread::scope(|scope| {
        for worker_idx in 0..worker_count {
            let worker_id = (worker_idx as u64) + 1;
            let worker_slot = worker_tmp_pool.and_then(|pool| pool.slot(worker_id));
            let rx = task_rx.clone();
            let tx = result_tx.clone();
            let pool_cancel = ctx.local_cancel.clone();
            let worker_dispatch = dispatch.clone();

            scope.spawn(move || {
                tracing::dispatcher::with_default(&worker_dispatch, || {
                    worker_loop(
                        worker_id,
                        worker_slot,
                        &ctx.config.run_id,
                        mode_label,
                        rx,
                        tx,
                        &pool_cancel,
                        backend,
                        ctx.active_workers,
                        ctx.metrics,
                    );
                });
            });
        }

        // Drop coordinator's task_rx and result_tx so all workers closing disconnects result_rx.
        drop(task_rx);
        drop(result_tx);

        coordinate_worker_pool(
            planned_mutants,
            reach_graph,
            dispatch_span,
            worker_count,
            &mut scheduler,
            task_tx,
            &result_rx,
            &tick_rx,
            progress_tick_rx.as_ref(),
            ctx,
            cache,
            sink,
            progress,
        );
    });
}

#[allow(clippy::too_many_arguments)]
fn worker_loop<'a>(
    worker_id: u64,
    worker_tmp: Option<&WorkerTempSlot>,
    run_id: &str,
    mode_label: &'static str,
    rx: Receiver<WorkerTask<'a>>,
    tx: Sender<TaskResultMessage>,
    pool_cancel: &CancellationToken,
    backend: &SingleBuildExecutionBackend<'a>,
    active_workers: &AtomicU64,
    metrics: Option<&ExecMetrics>,
) {
    let pipe_slot = match PipeReaderSlot::new() {
        Ok(slot) => slot,
        Err(err) => {
            pool_cancel.cancel();
            let _ = tx.send(TaskResultMessage::Failed(err));
            return;
        }
    };
    while let Ok(task) = rx.recv() {
        if pool_cancel.is_cancelled() {
            let _ = tx.send(TaskResultMessage::Failed(ExecError::Cancelled));
            break;
        }
        let active_guard = ActiveWorkerGuard::enter(active_workers, metrics);
        let res = task.parent_span.in_scope(|| {
            let _worker_span = info_span!(
                "exec.worker_dispatch",
                "otel.kind" = "internal",
                "os.type" = os_type_label(),
                worker_id,
                run_id = %run_id,
                mutant_id = u64::from(task.descriptor.mutant_id.get()),
                fingerprint = %task.descriptor.fingerprint,
                execution_mode = mode_label,
                tail_parallel_slots = task.tail_parallel_slots,
                worker_tmp_confined = worker_tmp.is_some(),
            )
            .entered();
            backend.execute_planned_batch(
                task.descriptor.mutant_id,
                task.descriptor.fingerprint.as_str(),
                worker_id,
                task.batch,
                task.total_ordered_tests,
                task.index_helper_zero_fn_value,
                worker_tmp,
                Some(&pipe_slot),
                pool_cancel,
                &task.batch_cancel,
            )
        });
        drop(active_guard);

        match res {
            Ok(batch_res) => {
                if tx
                    .send(TaskResultMessage::BatchCompleted {
                        mutant_idx: task.mutant_idx,
                        batch_idx: task.batch_idx,
                        outcome: batch_res.outcome,
                        tests_run: batch_res.tests_run,
                    })
                    .is_err()
                {
                    break;
                }
            }
            Err(err) => {
                pool_cancel.cancel();
                let _ = tx.send(TaskResultMessage::Failed(err));
                break;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_available_tasks<'a>(
    planned_mutants: &'a [PreparedRunnableMutant<'a>],
    dispatch_span: &Span,
    worker_count: usize,
    scheduler: &mut TailScheduler,
    task_tx: &mut Option<Sender<WorkerTask<'a>>>,
    in_flight_tasks: &mut usize,
    ctx: &PoolCtx<'_>,
    progress: &PoolProgress,
) {
    if ctx.local_cancel.is_cancelled() || progress.first_fatal_err.is_some() {
        *task_tx = None;
        return;
    }

    while *in_flight_tasks < worker_count {
        let Some(tx) = task_tx.as_ref() else {
            break;
        };
        let Some(scheduled) = scheduler.next_task(ctx.clock) else {
            break;
        };
        let planned = &planned_mutants[scheduled.mutant_idx];
        let task = WorkerTask {
            mutant_idx: scheduled.mutant_idx,
            batch_idx: scheduled.batch_idx,
            descriptor: planned.descriptor,
            batch: &planned.batches[scheduled.batch_idx],
            total_ordered_tests: planned.total_ordered_tests,
            index_helper_zero_fn_value: planned.index_helper_zero_fn_value,
            tail_parallel_slots: scheduled.tail_parallel_slots,
            batch_cancel: scheduled.batch_cancel,
            parent_span: dispatch_span.clone(),
        };
        match tx.try_send(task) {
            Ok(()) => {
                *in_flight_tasks += 1;
            }
            Err(TrySendError::Disconnected(_)) => {
                *task_tx = None;
                break;
            }
            Err(TrySendError::Full(_)) => {
                unreachable!("task channel capacity equals worker_count >= in_flight_tasks + 1")
            }
        }
    }

    if scheduler.is_done() && *in_flight_tasks == 0 {
        *task_tx = None;
    }
}

#[allow(clippy::too_many_arguments)]
fn coordinate_worker_pool<'a>(
    planned_mutants: &'a [PreparedRunnableMutant<'a>],
    reach_graph: &ReachGraph,
    dispatch_span: &Span,
    worker_count: usize,
    scheduler: &mut TailScheduler,
    task_tx: Sender<WorkerTask<'a>>,
    result_rx: &Receiver<TaskResultMessage>,
    tick_rx: &Receiver<Instant>,
    progress_tick_rx: Option<&Receiver<Instant>>,
    ctx: &PoolCtx<'_>,
    cache: &mut Option<&mut VerdictCacheSession>,
    sink: &mut Option<&mut dyn OutcomeSink>,
    progress: &mut PoolProgress,
) {
    let never_progress = crossbeam_channel::never::<Instant>();
    let prog_rx = progress_tick_rx.unwrap_or(&never_progress);
    let mut task_tx = Some(task_tx);
    let mut in_flight_tasks = 0usize;

    dispatch_available_tasks(
        planned_mutants,
        dispatch_span,
        worker_count,
        scheduler,
        &mut task_tx,
        &mut in_flight_tasks,
        ctx,
        progress,
    );

    loop {
        select! {
            recv(result_rx) -> msg => match msg {
                Ok(TaskResultMessage::BatchCompleted {
                    mutant_idx,
                    batch_idx,
                    outcome,
                    tests_run,
                }) => {
                    in_flight_tasks = in_flight_tasks.saturating_sub(1);
                    if let Some(settled) = scheduler.on_batch_completed(
                        mutant_idx,
                        batch_idx,
                        outcome,
                        tests_run,
                        ctx.clock,
                    ) {
                        let planned = &planned_mutants[settled.mutant_idx];
                        progress.tail_parallel_slots_peak = progress
                            .tail_parallel_slots_peak
                            .max(settled.peak_parallel_slots);
                        if settled.peak_parallel_slots > 1 {
                            tracing::debug!(
                                run_id = %ctx.config.run_id,
                                mutant_id = u64::from(planned.descriptor.mutant_id.get()),
                                tail_parallel_slots = settled.peak_parallel_slots,
                                status = verdict_status_label(settled.verdict),
                                "intra-mutant tail-straggler parallelism completed"
                            );
                        }
                        if settled.cancelled_siblings > 0 {
                            let winner_key = settled
                                .killing_test
                                .as_ref()
                                .or_else(|| settled.timeout_attribution.as_ref().map(|a| &a.test_key));
                            let _cancel_span = info_span!(
                                "exec.cancel_siblings_fail_fast",
                                "otel.kind" = "internal",
                                "os.type" = os_type_label(),
                                run_id = %ctx.config.run_id,
                                mutant_id = u64::from(planned.descriptor.mutant_id.get()),
                                test_key = winner_key.map(tracing::field::display),
                                count = settled.cancelled_siblings,
                            )
                            .entered();
                        }
                        let status_reason = settled
                            .timeout_attribution
                            .as_ref()
                            .map(format_timeout_status_reason);
                        let record = build_outcome_record(
                            planned.descriptor,
                            None,
                            settled.verdict,
                            settled.duration_ms,
                            settled.killing_test,
                            reach_graph
                                .tests_for_mutant(planned.descriptor.mutant_id)
                                .to_vec(),
                            false,
                            status_reason,
                        );
                        handle_worker_completed(
                            record,
                            settled.tests_run,
                            ctx,
                            cache,
                            sink,
                            progress,
                        );
                    }
                    dispatch_available_tasks(
                        planned_mutants,
                        dispatch_span,
                        worker_count,
                        scheduler,
                        &mut task_tx,
                        &mut in_flight_tasks,
                        ctx,
                        progress,
                    );
                }
                Ok(TaskResultMessage::Failed(err)) => {
                    in_flight_tasks = in_flight_tasks.saturating_sub(1);
                    ctx.local_cancel.cancel();
                    task_tx = None;
                    record_fatal_error(
                        &mut progress.first_fatal_err,
                        err,
                        ctx.cancel.is_cancelled(),
                    );
                }
                Err(_) => break,
            },
            recv(tick_rx) -> _ => {
                handle_heartbeat_tick(ctx, progress);
                if ctx.local_cancel.is_cancelled() {
                    task_tx = None;
                }
            }
            recv(prog_rx) -> _ => maybe_emit_periodic_progress(ctx, progress),
        }
    }
}

fn handle_worker_completed(
    mut outcome: OutcomeRecord,
    tests_run: u64,
    ctx: &PoolCtx<'_>,
    cache: &mut Option<&mut VerdictCacheSession>,
    sink: &mut Option<&mut dyn OutcomeSink>,
    progress: &mut PoolProgress,
) {
    if let Err(err) = record_worker_verdict_in_cache(
        &mut outcome,
        ctx.runnable_keys,
        cache,
        ctx.cancel,
        progress.first_fatal_err.is_some(),
    ) {
        ctx.local_cancel.cancel();
        record_fatal_error(
            &mut progress.first_fatal_err,
            err,
            ctx.cancel.is_cancelled(),
        );
    }
    progress.summary.record(outcome.verdict);
    if let Some(m) = ctx.metrics {
        m.record_verdict(outcome.verdict);
    }
    if outcome.verdict == Verdict::Timeout {
        progress.timeouts += 1;
    }
    progress.total_test_invocations += tests_run;
    progress.completed_mutants += 1;
    if progress.first_fatal_err.is_none()
        && let Err(err) = emit_to_sink(sink, &outcome)
    {
        ctx.local_cancel.cancel();
        record_fatal_error(
            &mut progress.first_fatal_err,
            err,
            ctx.cancel.is_cancelled(),
        );
    }
    progress.outcomes.push(outcome);
    if ctx.cancel.is_cancelled() {
        ctx.local_cancel.cancel();
    } else if progress.first_fatal_err.is_none() {
        maybe_emit_periodic_progress(ctx, progress);
    }
}

fn handle_heartbeat_tick(ctx: &PoolCtx<'_>, progress: &mut PoolProgress) {
    if ctx.cancel.is_cancelled() {
        ctx.local_cancel.cancel();
    }
    let elapsed_ms = ctx.clock.now_ms().saturating_sub(ctx.started_ms);
    emit_heartbeat(
        &ctx.config.run_id,
        progress.completed_mutants,
        ctx.total_mutants,
        ctx.active_workers.load(Ordering::Acquire),
        progress.cache_hits,
        progress.timeouts,
        elapsed_ms,
    );
    progress.heartbeats_emitted += 1;
}

#[allow(clippy::too_many_arguments)]
fn finalize_execution_outcome(
    mut progress: PoolProgress,
    total_mutants: u64,
    baseline_tests_total: usize,
    worker_tmp_confined: bool,
    started_ms: u64,
    clock: &dyn Clock,
    config: &MutantRunConfig,
    cancel: &CancellationToken,
) -> Result<MutantExecutionOutcome, ExecError> {
    if let Some(err) = progress.first_fatal_err {
        return Err(err);
    }
    if cancel.is_cancelled() {
        return Err(ExecError::Cancelled);
    }

    let duration_ms = clock.now_ms().saturating_sub(started_ms);
    emit_heartbeat(
        &config.run_id,
        progress.completed_mutants,
        total_mutants,
        0,
        progress.cache_hits,
        progress.timeouts,
        duration_ms,
    );
    progress.heartbeats_emitted += 1;
    emit_progress_snapshot(config, &progress, total_mutants, duration_ms, true);

    progress.outcomes.sort_by_key(|record| record.mutant_id);
    let flake_suspects = if config.jobs > 1 {
        let suspects = detect_concurrency_flake_suspects(
            &progress.outcomes,
            baseline_tests_total,
            &FlakeDiagConfig::default(),
        );
        emit_concurrency_flake_warnings(
            &suspects,
            &config.run_id,
            config.jobs,
            total_mutants,
            worker_tmp_confined,
        );
        suspects
    } else {
        Vec::new()
    };
    let exit_code = progress
        .outcomes
        .iter()
        .fold(ExitCode::Success, |acc, rec| {
            acc.combine(rec.verdict.exit_code())
        });

    Ok(MutantExecutionOutcome {
        execution_mode: config.execution_mode,
        outcomes: progress.outcomes,
        summary: progress.summary,
        weak_mutation: progress.weak_mutation,
        exit_code,
        total_test_invocations: progress.total_test_invocations,
        cache_hits: progress.cache_hits,
        cache_misses: progress.cache_misses,
        heartbeats_emitted: progress.heartbeats_emitted,
        tail_parallel_slots_peak: progress.tail_parallel_slots_peak,
        duration_ms,
        worker_tmp_confined,
        flake_suspects,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::time::Duration;

    use crossbeam_channel::bounded;
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;

    use super::super::test_support::{
        CancelWaitRunner, FakeClock, TestManualReader, cmd_out, collect_verdict_and_worker_metrics,
        descriptor, discovered, key, make_test_cache_session, mid, mutant_id_from_spec, run_cfg,
        single_test_fixture, timing,
    };
    use super::super::{
        DEFAULT_HEARTBEAT_INTERVAL_SECS, ExecMetrics, MutantRunConfig, execute_mutants_with_cache,
    };
    use super::{execute_mutants, record_fatal_error};
    use crate::baseline::BaselineCommandRunner;
    use crate::process::{IsolatedCommandOutput, IsolatedCommandSpec};
    use crate::prune::PruneMetrics;
    use crate::{CancellationToken, ExecError};

    fn run_external_cancel_scenario(heartbeat: Duration, run_id: &str) -> Duration {
        let (_t1, graph, timings, targets) = single_test_fixture(&[1, 2], &[1, 2], 10, 5_000);
        let (started_tx, started_rx) = bounded::<()>(2);
        let runner = CancelWaitRunner { started_tx };
        let cfg = MutantRunConfig {
            heartbeat_interval: heartbeat,
            ..run_cfg(2, run_id)
        };
        let external_cancel = CancellationToken::new();
        let trigger_cancel = external_cancel.clone();
        let canceller = std::thread::spawn(move || {
            let _ = started_rx.recv();
            trigger_cancel.cancel();
        });

        let wall = std::time::Instant::now();
        let err = execute_mutants(
            &[descriptor(1, 10), descriptor(2, 20)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &FakeClock::new([0, 10, 20, 30]),
            &cfg,
            &external_cancel,
            None,
        )
        .unwrap_err();
        canceller.join().unwrap();
        assert!(matches!(err, ExecError::Cancelled));
        wall.elapsed()
    }

    #[test]
    fn parallel_workers_mid_run_heartbeat_and_unified_prune_exec_metrics_series() {
        let (_t1, graph, timings, targets) =
            single_test_fixture(&[1, 2, 3, 4], &[1, 2, 3], 10, 5_000);

        // Synchronize two workers deterministically with a barrier and channel (zero blocking sleeps).
        // While workers wait for the release signal, the 15 ms crossbeam_channel::tick fires
        // at least one periodic heartbeat before workers complete.
        let (entered_tx, entered_rx) = bounded::<()>(2);
        let (release_tx, release_rx) = bounded::<()>(2);

        struct BarrierRunner {
            barrier: Arc<Barrier>,
            entered_tx: crossbeam_channel::Sender<()>,
            release_rx: crossbeam_channel::Receiver<()>,
            calls: Arc<AtomicUsize>,
        }

        impl BaselineCommandRunner for BarrierRunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                _cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                if self.calls.fetch_add(1, Ordering::AcqRel) < 2 {
                    self.barrier.wait();
                    let _ = self.entered_tx.send(());
                    let _ = self.release_rx.recv();
                }
                if mutant_id_from_spec(spec) == "3" {
                    Ok(cmd_out(Some(0), b""))
                } else {
                    Ok(cmd_out(Some(1), b"killed"))
                }
            }
        }

        let runner = BarrierRunner {
            barrier: Arc::new(Barrier::new(2)),
            entered_tx,
            release_rx,
            calls: Arc::new(AtomicUsize::new(0)),
        };

        // Release workers after waiting on a crossbeam timer channel.
        let releaser = std::thread::spawn(move || {
            let _ = entered_rx.recv();
            let _ = entered_rx.recv();
            let _ = crossbeam_channel::after(Duration::from_millis(50)).recv();
            let _ = release_tx.send(());
            let _ = release_tx.send(());
        });

        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let meter = provider.meter("turtles-exec");
        PruneMetrics::new(&meter).record_unviable(2);
        let exec_metrics = ExecMetrics::new(&meter);

        let clock = FakeClock::new([0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100]);
        let cfg = MutantRunConfig {
            heartbeat_interval: Duration::from_millis(15),
            ..run_cfg(2, "run-parallel")
        };

        let res = execute_mutants(
            &[
                descriptor(4, 40),
                descriptor(3, 30),
                descriptor(2, 20),
                descriptor(1, 10),
            ],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &clock,
            &cfg,
            &CancellationToken::new(),
            Some(&exec_metrics),
        )
        .unwrap();
        releaser.join().unwrap();

        assert_eq!(res.outcomes.len(), 4);
        assert_eq!(
            res.outcomes.iter().map(|o| o.mutant_id).collect::<Vec<_>>(),
            vec![Some(mid(1)), Some(mid(2)), Some(mid(3)), Some(mid(4))]
        );
        assert_eq!(res.summary.caught, 2);
        assert_eq!(res.summary.missed, 1);
        assert_eq!(res.summary.no_coverage, 1);
        assert_eq!(res.total_test_invocations, 3);
        assert!(
            res.heartbeats_emitted >= 2,
            "expected at least 1 mid-run tick + 1 completion heartbeat, got {}",
            res.heartbeats_emitted
        );

        let (verdict_series_count, status_counts, active_worker_value) =
            collect_verdict_and_worker_metrics(&reader);
        assert_eq!(verdict_series_count, 1);
        assert_eq!(status_counts.get("unviable"), Some(&2));
        assert_eq!(status_counts.get("caught"), Some(&2));
        assert_eq!(status_counts.get("missed"), Some(&1));
        assert_eq!(status_counts.get("no_coverage"), Some(&1));
        assert_eq!(active_worker_value, Some(0));
    }

    #[test]
    fn fatal_worker_error_cancels_siblings_and_preserves_ipc_error_over_cancelled() {
        let (_t1, graph, timings, targets) = single_test_fixture(&[1, 2], &[1, 2], 10, 5_000);

        struct FatalSiblingRunner(Arc<Barrier>);
        impl BaselineCommandRunner for FatalSiblingRunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                self.0.wait();
                if mutant_id_from_spec(spec) == "1" {
                    Ok(cmd_out(
                        Some(101),
                        b"turtles-runtime: fatal ipc error in worker 1\n",
                    ))
                } else {
                    while !cancel.is_cancelled() {
                        std::thread::yield_now();
                    }
                    Ok(IsolatedCommandOutput {
                        cancelled: true,
                        ..cmd_out(None, b"")
                    })
                }
            }
        }

        let err = execute_mutants(
            &[descriptor(1, 10), descriptor(2, 20)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &FatalSiblingRunner(Arc::new(Barrier::new(2))),
            &FakeClock::new([0, 10, 20, 30]),
            &run_cfg(2, "run-fatal"),
            &CancellationToken::new(),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::IpcContract { .. }));
        assert!(err.to_string().contains("turtles-runtime:"));
    }

    #[test]
    fn record_fatal_error_prefers_originating_non_cancelled_error_unless_externally_cancelled() {
        let ipc = || ExecError::IpcContract {
            detail: "originating ipc".to_owned(),
        };
        let scratch = ExecError::ScratchIo {
            path: "workspace/target".to_owned(),
            kind: std::io::ErrorKind::BrokenPipe,
        };

        let mut slot = None;
        record_fatal_error(&mut slot, ExecError::Cancelled, false);
        record_fatal_error(&mut slot, ipc(), false);
        assert!(matches!(slot, Some(ExecError::IpcContract { .. })));

        let mut slot = None;
        record_fatal_error(&mut slot, ExecError::Cancelled, false);
        record_fatal_error(&mut slot, scratch, false);
        assert!(matches!(slot, Some(ExecError::ScratchIo { .. })));

        let mut slot = None;
        record_fatal_error(&mut slot, ipc(), false);
        record_fatal_error(&mut slot, ExecError::Cancelled, false);
        assert!(matches!(slot, Some(ExecError::IpcContract { .. })));

        let mut slot = None;
        record_fatal_error(&mut slot, ExecError::Cancelled, false);
        record_fatal_error(&mut slot, ExecError::Cancelled, false);
        assert!(matches!(slot, Some(ExecError::Cancelled)));

        let mut slot = None;
        record_fatal_error(&mut slot, ExecError::Cancelled, true);
        record_fatal_error(&mut slot, ipc(), true);
        assert!(matches!(slot, Some(ExecError::Cancelled)));
    }

    #[test]
    fn external_cancellation_mid_run_stops_workers_and_returns_cancelled() {
        let _ = run_external_cancel_scenario(Duration::from_millis(10), "run-ext-cancel");
    }

    #[test]
    fn external_cancellation_propagates_immediately_under_15s_heartbeat_carry_ijwrc2e2() {
        let elapsed = run_external_cancel_scenario(
            Duration::from_secs(DEFAULT_HEARTBEAT_INTERVAL_SECS),
            "run-carry-ijwrc2e2",
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "external cancel must stop workers immediately without waiting for 15s heartbeat, took {elapsed:?}"
        );
    }

    #[test]
    fn small_uncached_timeout_set_distributes_concurrently_across_workers() {
        use std::collections::{BTreeMap, BTreeSet, HashSet};
        use std::sync::Mutex;
        use std::thread::ThreadId;

        use turtles_model::{ExitCode, Fingerprint, ReachGraph, Verdict};

        let ws = tempfile::tempdir().unwrap();
        let all_ids: Vec<u32> = (1..=16).collect();
        let all_mids: Vec<_> = all_ids.iter().map(|&id| mid(id)).collect();
        let descriptors: Vec<_> = all_ids
            .iter()
            .map(|&id| {
                let mut desc = descriptor(id, id * 10);
                desc.fingerprint = Fingerprint::try_from(format!("{id:064x}")).unwrap();
                desc
            })
            .collect();

        let mut test_to_mutants = BTreeMap::new();
        let mut timings = BTreeMap::new();
        let mut targets = BTreeMap::new();
        let hit_set: BTreeSet<_> = all_mids.iter().copied().collect();
        for i in 0..8 {
            let name = format!("tests::fast_{i:02}");
            let k = key(&format!("demo::lib::demo::{name}"));
            test_to_mutants.insert(k.clone(), hit_set.clone());
            timings.insert(k.clone(), timing(&k, 5, 5_000));
            targets.insert(k.clone(), discovered(&k, &name));
        }
        let graph = ReachGraph::from_active_and_hits(&all_mids, test_to_mutants);

        // 1. Cold run populates cache with 12 Caught verdicts and leaves 4 Timeout verdicts uncached.
        struct ColdRunner;
        impl BaselineCommandRunner for ColdRunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                _cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                let id: u32 = mutant_id_from_spec(spec).parse().unwrap();
                let expected_ms = if spec.args.len() == 11 {
                    1_000
                } else if spec.args.len() > 2 {
                    250
                } else {
                    5_000
                };
                assert_eq!(
                    spec.timeout,
                    Duration::from_millis(expected_ms),
                    "expected {expected_ms}ms for args_len={}, got {:?}",
                    spec.args.len(),
                    spec.timeout
                );
                if id <= 12 {
                    Ok(IsolatedCommandOutput {
                        stdout: b"test tests::fast_00 ... FAILED\n".to_vec(),
                        ..cmd_out(Some(101), b"")
                    })
                } else {
                    Ok(IsolatedCommandOutput {
                        timed_out: true,
                        ..cmd_out(None, b"")
                    })
                }
            }
        }

        let cfg = MutantRunConfig {
            jobs: 8,
            run_id: "run-warm-4-timeout".to_owned(),
            ..MutantRunConfig::default()
        };
        let mut cold_session = make_test_cache_session(ws.path(), &all_ids, None);
        let cold = execute_mutants_with_cache(
            &descriptors,
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &ColdRunner,
            &FakeClock::new(0..100),
            &cfg,
            &CancellationToken::new(),
            None,
            Some(&mut cold_session),
        )
        .unwrap();
        assert_eq!(cold.cache_hits, 0);
        assert_eq!(cold.cache_misses, 16);
        assert_eq!(cold.summary.caught, 12);
        assert_eq!(cold.summary.timeout, 4);

        // 2. Warm re-run at jobs = 8: 12 cached hits, 4 uncached timeout mutants MUST all enter
        //    Barrier::new(4) simultaneously on 4 distinct worker threads with 1_000ms soft-probe
        //    initial batch, 250ms bisect sub-probes, and 5_000ms isolated single-test confirmation.
        struct WarmBarrierTimeoutRunner {
            barrier: Arc<Barrier>,
            worker_threads: Mutex<HashSet<ThreadId>>,
            batch_mutants: Mutex<BTreeSet<u32>>,
        }
        impl BaselineCommandRunner for WarmBarrierTimeoutRunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                _cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                let id: u32 = mutant_id_from_spec(spec).parse().unwrap();
                assert!(
                    id >= 13,
                    "cached mutant {id} must not be re-executed on warm run"
                );
                let expected_ms = if spec.args.len() == 11 {
                    1_000
                } else if spec.args.len() > 2 {
                    250
                } else {
                    5_000
                };
                assert_eq!(
                    spec.timeout,
                    Duration::from_millis(expected_ms),
                    "expected {expected_ms}ms for args_len={}, got {:?}",
                    spec.args.len(),
                    spec.timeout
                );
                if spec.args.len() == 11 {
                    self.worker_threads
                        .lock()
                        .unwrap()
                        .insert(std::thread::current().id());
                    self.batch_mutants.lock().unwrap().insert(id);
                    // All 4 uncached timeout mutants must be in flight simultaneously.
                    self.barrier.wait();
                }
                Ok(IsolatedCommandOutput {
                    timed_out: true,
                    ..cmd_out(None, b"")
                })
            }
        }

        let warm_runner = WarmBarrierTimeoutRunner {
            barrier: Arc::new(Barrier::new(4)),
            worker_threads: Mutex::new(HashSet::new()),
            batch_mutants: Mutex::new(BTreeSet::new()),
        };
        let mut warm_session = make_test_cache_session(ws.path(), &all_ids, None);
        let warm = execute_mutants_with_cache(
            &descriptors,
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &warm_runner,
            &FakeClock::new(0..100),
            &cfg,
            &CancellationToken::new(),
            None,
            Some(&mut warm_session),
        )
        .unwrap();

        assert_eq!(warm.cache_hits, 12);
        assert_eq!(warm.cache_misses, 4);
        assert_eq!(warm.summary.caught, 12);
        assert_eq!(warm.summary.timeout, 4);
        assert_eq!(warm.exit_code, ExitCode::Timeout);
        assert_eq!(
            warm_runner.worker_threads.lock().unwrap().len(),
            4,
            "all 4 uncached timeout mutants must dispatch on 4 distinct concurrent workers"
        );
        assert_eq!(
            *warm_runner.batch_mutants.lock().unwrap(),
            BTreeSet::from([13, 14, 15, 16])
        );

        let ordered_ids: Vec<u32> = warm
            .outcomes
            .iter()
            .map(|o| o.mutant_id.unwrap().get())
            .collect();
        assert_eq!(ordered_ids, all_ids);
        for rec in &warm.outcomes {
            let id = rec.mutant_id.unwrap().get();
            if id <= 12 {
                assert_eq!(rec.verdict, Verdict::Caught);
                assert!(rec.cached);
            } else {
                assert_eq!(rec.verdict, Verdict::Timeout);
                assert!(!rec.cached, "timeout verdict must never be cached");
                assert_eq!(rec.killing_test, None);
            }
        }

        // 3. Re-opening cache confirms Timeout verdicts were never persisted.
        let mut verify_session = make_test_cache_session(ws.path(), &all_ids, None);
        let verify_runner = WarmBarrierTimeoutRunner {
            barrier: Arc::new(Barrier::new(4)),
            worker_threads: Mutex::new(HashSet::new()),
            batch_mutants: Mutex::new(BTreeSet::new()),
        };
        let third = execute_mutants_with_cache(
            &descriptors,
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &verify_runner,
            &FakeClock::new(0..100),
            &cfg,
            &CancellationToken::new(),
            None,
            Some(&mut verify_session),
        )
        .unwrap();
        assert_eq!(third.cache_hits, 12);
        assert_eq!(third.cache_misses, 4);
    }

    #[test]
    fn tail_parallel_idle_workers_steal_straggler_batches_within_jobs_cap() {
        use std::collections::{BTreeMap, BTreeSet, HashSet};
        use std::path::PathBuf;
        use std::sync::Mutex;
        use std::thread::ThreadId;

        use turtles_model::{ReachGraph, Verdict};

        // 1 surviving mutant reached by 4 distinct slow test binaries (> MAX_BATCH_BASELINE_MS)
        // under jobs = 3 -> 3 workers execute batches 0..2 concurrently on mutually exclusive
        // worker slots, then the first finishing worker picks up batch 3.
        let mut test_to_mutants = BTreeMap::new();
        let mut timings = BTreeMap::new();
        let mut targets = BTreeMap::new();
        for i in 0..4usize {
            let name = format!("tests::slow_{i}");
            let k = key(&format!("demo::integration::slow_{i}::{name}"));
            test_to_mutants.insert(k.clone(), BTreeSet::from([mid(1)]));
            timings.insert(k.clone(), timing(&k, 350 + (i as u64) * 10, 5_000));
            let mut disc = discovered(&k, &name);
            disc.executable = PathBuf::from(format!("/scratch/target/debug/deps/slow_{i}"));
            targets.insert(k, disc);
        }
        let graph = ReachGraph::from_active_and_hits(&[mid(1)], test_to_mutants);

        struct SlotExclusivityRunner {
            barrier: Arc<Barrier>,
            active_now: AtomicUsize,
            peak_active: AtomicUsize,
            in_flight_threads: Mutex<HashSet<ThreadId>>,
            all_threads: Mutex<HashSet<ThreadId>>,
            slot_collisions: AtomicUsize,
            barrier_arrivals: AtomicUsize,
        }

        impl BaselineCommandRunner for SlotExclusivityRunner {
            fn run_command(
                &self,
                _spec: &IsolatedCommandSpec,
                _cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                let tid = std::thread::current().id();
                {
                    let mut active_set = self.in_flight_threads.lock().unwrap();
                    if !active_set.insert(tid) {
                        self.slot_collisions.fetch_add(1, Ordering::AcqRel);
                    }
                    self.all_threads.lock().unwrap().insert(tid);
                }
                let cur = self.active_now.fetch_add(1, Ordering::AcqRel) + 1;
                self.peak_active.fetch_max(cur, Ordering::AcqRel);

                // First 3 batches rendezvous simultaneously on 3 distinct worker slots.
                if self.barrier_arrivals.fetch_add(1, Ordering::AcqRel) < 3 {
                    self.barrier.wait();
                }

                self.active_now.fetch_sub(1, Ordering::AcqRel);
                self.in_flight_threads.lock().unwrap().remove(&tid);
                Ok(cmd_out(Some(0), b""))
            }
        }

        let runner = SlotExclusivityRunner {
            barrier: Arc::new(Barrier::new(3)),
            active_now: AtomicUsize::new(0),
            peak_active: AtomicUsize::new(0),
            in_flight_threads: Mutex::new(HashSet::new()),
            all_threads: Mutex::new(HashSet::new()),
            slot_collisions: AtomicUsize::new(0),
            barrier_arrivals: AtomicUsize::new(0),
        };

        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let meter = provider.meter("turtles-exec");
        let metrics = ExecMetrics::new(&meter);

        let res = execute_mutants(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &FakeClock::new(0..100),
            &run_cfg(3, "run-tail-cap"),
            &CancellationToken::new(),
            Some(&metrics),
        )
        .unwrap();

        assert_eq!(res.outcomes.len(), 1);
        assert_eq!(res.outcomes[0].verdict, Verdict::Missed);
        assert_eq!(res.total_test_invocations, 4);
        assert_eq!(res.tail_parallel_slots_peak, 3);
        assert_eq!(runner.peak_active.load(Ordering::Acquire), 3);
        assert_eq!(runner.slot_collisions.load(Ordering::Acquire), 0);
        assert_eq!(runner.all_threads.lock().unwrap().len(), 3);

        let (_, _, active_worker_value) = collect_verdict_and_worker_metrics(&reader);
        assert_eq!(active_worker_value, Some(0));
    }

    #[test]
    fn tail_parallel_caught_beats_timeout_and_tiebreaks_fastest_first_deterministically() {
        use std::collections::{BTreeMap, BTreeSet};
        use std::path::PathBuf;
        use std::sync::atomic::AtomicBool;

        use turtles_model::{CanonicalTestKey, ReachGraph, Verdict};

        fn two_slow_binary_fixture() -> (
            CanonicalTestKey,
            CanonicalTestKey,
            ReachGraph,
            BTreeMap<CanonicalTestKey, turtles_model::TestBaselineTiming>,
            BTreeMap<CanonicalTestKey, crate::baseline::DiscoveredBaselineTest>,
        ) {
            let k0 = key("demo::integration::bin0::tests::t0");
            let k1 = key("demo::integration::bin1::tests::t1");
            let graph = ReachGraph::from_active_and_hits(
                &[mid(1)],
                BTreeMap::from([
                    (k0.clone(), BTreeSet::from([mid(1)])),
                    (k1.clone(), BTreeSet::from([mid(1)])),
                ]),
            );
            let timings = BTreeMap::from([
                (k0.clone(), timing(&k0, 350, 5_000)),
                (k1.clone(), timing(&k1, 400, 5_000)),
            ]);
            let mut d0 = discovered(&k0, "tests::t0");
            d0.executable = PathBuf::from("/scratch/target/debug/deps/bin0");
            let mut d1 = discovered(&k1, "tests::t1");
            d1.executable = PathBuf::from("/scratch/target/debug/deps/bin1");
            let targets = BTreeMap::from([(k0.clone(), d0), (k1.clone(), d1)]);
            (k0, k1, graph, timings, targets)
        }

        let (k0, k1, graph, timings, targets) = two_slow_binary_fixture();
        let ws = Path::new("/scratch/workspace");

        // (a) Timeout on B[1] arrives BEFORE Caught on B[0]: B[0] must NOT be cancelled and wins!
        struct CaseARunner {
            barrier: Arc<Barrier>,
            b0_saw_cancel: AtomicBool,
            b1_done: AtomicBool,
        }
        impl BaselineCommandRunner for CaseARunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                self.barrier.wait();
                if spec.args[1] == "tests::t1" {
                    self.b1_done.store(true, Ordering::Release);
                    Ok(IsolatedCommandOutput {
                        timed_out: true,
                        ..cmd_out(None, b"")
                    })
                } else {
                    while !self.b1_done.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                    // Give coordinator time to process B[1] timeout first.
                    let _ = crossbeam_channel::after(Duration::from_millis(20)).recv();
                    if cancel.is_cancelled() {
                        self.b0_saw_cancel.store(true, Ordering::Release);
                    }
                    Ok(cmd_out(Some(101), b"caught by t0"))
                }
            }
        }
        let case_a_runner = CaseARunner {
            barrier: Arc::new(Barrier::new(2)),
            b0_saw_cancel: AtomicBool::new(false),
            b1_done: AtomicBool::new(false),
        };
        let res_a = execute_mutants(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            ws,
            &case_a_runner,
            &FakeClock::new(0..50),
            &run_cfg(2, "run-race-a"),
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert!(!case_a_runner.b0_saw_cancel.load(Ordering::Acquire));
        assert_eq!(res_a.outcomes[0].verdict, Verdict::Caught);
        assert_eq!(res_a.outcomes[0].killing_test, Some(k0.clone()));
        assert_eq!(res_a.outcomes[0].status_reason, None);

        // (b1) Timeout on B[0] with B[1] finishing Caught simultaneously before observing cancel -> Caught(B[1]).
        struct CaseB1Runner(Arc<Barrier>);
        impl BaselineCommandRunner for CaseB1Runner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                _cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                self.0.wait();
                if spec.args[1] == "tests::t0" {
                    Ok(IsolatedCommandOutput {
                        timed_out: true,
                        ..cmd_out(None, b"")
                    })
                } else {
                    Ok(cmd_out(Some(101), b"caught by t1"))
                }
            }
        }
        let res_b1 = execute_mutants(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            ws,
            &CaseB1Runner(Arc::new(Barrier::new(2))),
            &FakeClock::new(0..50),
            &run_cfg(2, "run-race-b1"),
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert_eq!(res_b1.outcomes[0].verdict, Verdict::Caught);
        assert_eq!(res_b1.outcomes[0].killing_test, Some(k1.clone()));

        // (b2) Timeout on B[0] with hanging B[1] -> cancels B[1] (j > 0) and resolves Timeout(B[0]).
        struct CaseB2Runner {
            barrier: Arc<Barrier>,
            b1_cancelled: AtomicBool,
        }
        impl BaselineCommandRunner for CaseB2Runner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                self.barrier.wait();
                if spec.args[1] == "tests::t0" {
                    Ok(IsolatedCommandOutput {
                        timed_out: true,
                        ..cmd_out(None, b"")
                    })
                } else {
                    while !cancel.is_cancelled() {
                        std::thread::yield_now();
                    }
                    self.b1_cancelled.store(true, Ordering::Release);
                    Ok(IsolatedCommandOutput {
                        cancelled: true,
                        ..cmd_out(None, b"")
                    })
                }
            }
        }
        let case_b2_runner = CaseB2Runner {
            barrier: Arc::new(Barrier::new(2)),
            b1_cancelled: AtomicBool::new(false),
        };
        let res_b2 = execute_mutants(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            ws,
            &case_b2_runner,
            &FakeClock::new(0..50),
            &run_cfg(2, "run-race-b2"),
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert!(case_b2_runner.b1_cancelled.load(Ordering::Acquire));
        assert_eq!(res_b2.outcomes[0].verdict, Verdict::Timeout);
        assert!(
            res_b2.outcomes[0]
                .status_reason
                .as_deref()
                .unwrap()
                .contains(k0.as_str())
        );

        // (c) Simultaneous Caught on B[0] and B[1] selects lowest ordered_test_index (k0).
        struct CaseCRunner(Arc<Barrier>);
        impl BaselineCommandRunner for CaseCRunner {
            fn run_command(
                &self,
                _spec: &IsolatedCommandSpec,
                _cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                self.0.wait();
                Ok(cmd_out(Some(101), b"caught"))
            }
        }
        let res_c = execute_mutants(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            ws,
            &CaseCRunner(Arc::new(Barrier::new(2))),
            &FakeClock::new(0..50),
            &run_cfg(2, "run-race-c"),
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert_eq!(res_c.outcomes[0].verdict, Verdict::Caught);
        assert_eq!(res_c.outcomes[0].killing_test, Some(k0.clone()));

        // (d) Simultaneous Timeout on B[0] and B[1] selects lowest ordered_test_index (k0).
        struct CaseDRunner(Arc<Barrier>);
        impl BaselineCommandRunner for CaseDRunner {
            fn run_command(
                &self,
                _spec: &IsolatedCommandSpec,
                _cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                self.0.wait();
                Ok(IsolatedCommandOutput {
                    timed_out: true,
                    ..cmd_out(None, b"")
                })
            }
        }
        let res_d = execute_mutants(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            ws,
            &CaseDRunner(Arc::new(Barrier::new(2))),
            &FakeClock::new(0..50),
            &run_cfg(2, "run-race-d"),
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert_eq!(res_d.outcomes[0].verdict, Verdict::Timeout);
        assert!(
            res_d.outcomes[0]
                .status_reason
                .as_deref()
                .unwrap()
                .contains(k0.as_str())
        );

        // (e) Caught on B[0] cancels hanging sibling B[1] cleanly without producing ExecError::Cancelled.
        struct CaseERunner {
            barrier: Arc<Barrier>,
            sibling_cancelled: AtomicBool,
        }
        impl BaselineCommandRunner for CaseERunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                self.barrier.wait();
                if spec.args[1] == "tests::t0" {
                    Ok(cmd_out(Some(101), b"caught by t0"))
                } else {
                    while !cancel.is_cancelled() {
                        std::thread::yield_now();
                    }
                    self.sibling_cancelled.store(true, Ordering::Release);
                    Ok(IsolatedCommandOutput {
                        cancelled: true,
                        ..cmd_out(None, b"")
                    })
                }
            }
        }
        let case_e_runner = CaseERunner {
            barrier: Arc::new(Barrier::new(2)),
            sibling_cancelled: AtomicBool::new(false),
        };
        let res_e = execute_mutants(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            ws,
            &case_e_runner,
            &FakeClock::new(0..50),
            &run_cfg(2, "run-race-e"),
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert!(case_e_runner.sibling_cancelled.load(Ordering::Acquire));
        assert_eq!(res_e.outcomes[0].verdict, Verdict::Caught);
        assert_eq!(res_e.outcomes[0].killing_test, Some(k0));
        assert_eq!(res_e.tail_parallel_slots_peak, 2);
    }

    #[test]
    fn tail_parallel_ipc_fatal_error_overrides_sibling_cancel_and_resets_workers() {
        use std::collections::{BTreeMap, BTreeSet};
        use std::path::PathBuf;

        use turtles_model::ReachGraph;

        let k0 = key("demo::integration::bin0::tests::t0");
        let k1 = key("demo::integration::bin1::tests::t1");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1)],
            BTreeMap::from([
                (k0.clone(), BTreeSet::from([mid(1)])),
                (k1.clone(), BTreeSet::from([mid(1)])),
            ]),
        );
        let timings = BTreeMap::from([
            (k0.clone(), timing(&k0, 350, 5_000)),
            (k1.clone(), timing(&k1, 400, 5_000)),
        ]);
        let mut d0 = discovered(&k0, "tests::t0");
        d0.executable = PathBuf::from("/scratch/target/debug/deps/bin0");
        let mut d1 = discovered(&k1, "tests::t1");
        d1.executable = PathBuf::from("/scratch/target/debug/deps/bin1");
        let targets = BTreeMap::from([(k0, d0), (k1, d1)]);

        struct IpcVsSiblingCancelRunner(Arc<Barrier>);
        impl BaselineCommandRunner for IpcVsSiblingCancelRunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                self.0.wait();
                if spec.args[1] == "tests::t0" {
                    Ok(cmd_out(
                        Some(101),
                        b"turtles-runtime: fatal ipc error during tail parallel batch\n",
                    ))
                } else {
                    while !cancel.is_cancelled() {
                        std::thread::yield_now();
                    }
                    Ok(IsolatedCommandOutput {
                        cancelled: true,
                        ..cmd_out(None, b"")
                    })
                }
            }
        }

        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let meter = provider.meter("turtles-exec");
        let metrics = ExecMetrics::new(&meter);

        let err = execute_mutants(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &IpcVsSiblingCancelRunner(Arc::new(Barrier::new(2))),
            &FakeClock::new(0..50),
            &run_cfg(2, "run-tail-ipc-fatal"),
            &CancellationToken::new(),
            Some(&metrics),
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::IpcContract { .. }));
        assert!(err.to_string().contains("turtles-runtime:"));

        let (_, _, active_worker_value) = collect_verdict_and_worker_metrics(&reader);
        assert_eq!(active_worker_value, Some(0));
    }

    #[test]
    fn v5_16_pool_isolates_concurrent_worker_temp_dirs_and_tears_down() {
        use std::collections::BTreeSet;
        use std::ffi::OsString;
        use std::fs;
        use std::path::PathBuf;
        use std::sync::Mutex;

        use crate::worker_tmp::{TEMP_ENV, TMP_ENV, TMPDIR_ENV, WORKER_TMP_DIR_REL};

        let mut scratch_builder = tempfile::Builder::new();
        scratch_builder.prefix("turtles-scratch-pool-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            scratch_builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let scratch = scratch_builder.tempdir().unwrap();
        let worker_tmp_root = scratch.path().join(WORKER_TMP_DIR_REL);

        let (_t1, graph, timings, targets) = single_test_fixture(&[1, 2, 3], &[1, 2, 3], 10, 5_000);

        struct PoolTempRunner {
            barrier: Arc<Barrier>,
            calls: AtomicUsize,
            seen_dirs: Mutex<BTreeSet<PathBuf>>,
        }

        impl BaselineCommandRunner for PoolTempRunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                _cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                let tmpdir = spec
                    .env_set
                    .iter()
                    .find(|(k, _)| k == &OsString::from(TMPDIR_ENV))
                    .map(|(_, v)| PathBuf::from(v))
                    .expect("TMPDIR must be injected");
                let temp = spec
                    .env_set
                    .iter()
                    .find(|(k, _)| k == &OsString::from(TEMP_ENV))
                    .map(|(_, v)| PathBuf::from(v))
                    .expect("TEMP must be injected");
                let tmp = spec
                    .env_set
                    .iter()
                    .find(|(k, _)| k == &OsString::from(TMP_ENV))
                    .map(|(_, v)| PathBuf::from(v))
                    .expect("TMP must be injected");
                assert_eq!(tmpdir, temp);
                assert_eq!(tmpdir, tmp);
                assert_eq!(
                    fs::read_dir(&tmpdir).unwrap().count(),
                    0,
                    "slot must be clean before each mutant task"
                );
                fs::write(tmpdir.join("collision.tmp"), mutant_id_from_spec(spec)).unwrap();
                if self.calls.fetch_add(1, Ordering::AcqRel) < 2 {
                    self.barrier.wait();
                }
                self.seen_dirs.lock().unwrap().insert(tmpdir);
                Ok(cmd_out(Some(1), b"caught"))
            }
        }

        let runner = PoolTempRunner {
            barrier: Arc::new(Barrier::new(2)),
            calls: AtomicUsize::new(0),
            seen_dirs: Mutex::new(BTreeSet::new()),
        };
        let cfg = run_cfg(2, "run-pool-tmp").with_worker_tmp_root(&worker_tmp_root);
        let outcome = execute_mutants(
            &[descriptor(1, 10), descriptor(2, 20), descriptor(3, 30)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &FakeClock::new(0..50),
            &cfg,
            &CancellationToken::new(),
            None,
        )
        .unwrap();

        assert!(outcome.worker_tmp_confined);
        assert_eq!(outcome.summary.caught, 3);
        let seen = runner.seen_dirs.lock().unwrap();
        assert_eq!(seen.len(), 2);
        for dir in seen.iter() {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;

                use crate::worker_tmp::{MAX_UNIX_WORKER_SLOT_PATH_BYTES, WORKER_TMP_SHORT_PREFIX};

                let parent = dir.parent().expect("worker slot must have a pool root");
                let is_short = parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(WORKER_TMP_SHORT_PREFIX));
                if is_short {
                    assert!(
                        dir.as_os_str().as_bytes().len() <= MAX_UNIX_WORKER_SLOT_PATH_BYTES,
                        "expected Unix short worker slot <= {MAX_UNIX_WORKER_SLOT_PATH_BYTES} B, got {}",
                        dir.display()
                    );
                } else {
                    assert!(dir.starts_with(&worker_tmp_root));
                }
                assert!(
                    !dir.exists(),
                    "pool worker slot must be removed on completion"
                );
                assert!(
                    !parent.exists(),
                    "pool must tear down exact active pool root on completion"
                );
            }
            #[cfg(not(unix))]
            assert!(dir.starts_with(&worker_tmp_root));
        }
        assert!(
            !worker_tmp_root.exists(),
            "pool must remove worker-tmp on completion"
        );

        // Serial jobs = 1 leaves worker_tmp_confined = false and does not create worker-tmp.
        struct SerialNoTmpRunner;
        impl BaselineCommandRunner for SerialNoTmpRunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                _cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                for var in [TMPDIR_ENV, TEMP_ENV, TMP_ENV] {
                    assert!(!spec.env_set.iter().any(|(k, _)| k == &OsString::from(var)));
                }
                Ok(cmd_out(Some(1), b"caught"))
            }
        }
        let serial_cfg = run_cfg(1, "run-pool-serial").with_worker_tmp_root(&worker_tmp_root);
        let serial_out = execute_mutants(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &SerialNoTmpRunner,
            &FakeClock::new(0..10),
            &serial_cfg,
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert!(!serial_out.worker_tmp_confined);
        assert!(!worker_tmp_root.exists());
    }

    #[test]
    fn v5_16_pool_emits_flake_suspects_only_on_concurrent_live_runs() {
        use std::collections::{BTreeMap, BTreeSet};

        use turtles_model::{ReachGraph, WorkspaceRelPath};

        let t1 = key("demo::lib::demo::tests::collider");
        let t2 = key("demo::lib::demo::tests::healthy");
        let active: Vec<_> = (1..=4).map(mid).collect();
        let graph = ReachGraph::from_active_and_hits(
            &active,
            BTreeMap::from([
                (t1.clone(), active.iter().copied().collect::<BTreeSet<_>>()),
                (t2.clone(), BTreeSet::from([mid(4)])),
            ]),
        );
        let timings = BTreeMap::from([
            (t1.clone(), timing(&t1, 5, 5_000)),
            (t2.clone(), timing(&t2, 50, 5_000)),
        ]);
        let targets = BTreeMap::from([
            (t1.clone(), discovered(&t1, "tests::collider")),
            (t2.clone(), discovered(&t2, "tests::healthy")),
        ]);

        let files = ["src/a.rs", "src/b.rs", "src/c.rs", "src/a.rs"];
        let descriptors: Vec<_> = (1..=4u32)
            .zip(files)
            .map(|(id, file)| {
                let mut d = descriptor(id, id * 10);
                d.file = WorkspaceRelPath::try_from(file).unwrap();
                d
            })
            .collect();

        struct AlwaysKillRunner;
        impl BaselineCommandRunner for AlwaysKillRunner {
            fn run_command(
                &self,
                _spec: &IsolatedCommandSpec,
                _cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                Ok(cmd_out(Some(1), b"failed"))
            }
        }

        // 1. Concurrent live run (-j 2) detects the cross-file collider suspect.
        let cache_dir = tempfile::tempdir().unwrap();
        let mut cache = make_test_cache_session(cache_dir.path(), &[1, 2, 3, 4], None);
        let concurrent_out = execute_mutants_with_cache(
            &descriptors,
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &AlwaysKillRunner,
            &FakeClock::new(0..100),
            &run_cfg(2, "run-flake-live"),
            &CancellationToken::new(),
            None,
            Some(&mut cache),
        )
        .unwrap();
        assert_eq!(concurrent_out.flake_suspects.len(), 1);
        assert_eq!(concurrent_out.flake_suspects[0].test_key, t1);
        assert_eq!(concurrent_out.flake_suspects[0].killed_mutants, 4);
        assert_eq!(concurrent_out.flake_suspects[0].distinct_files, 3);
        assert_eq!(concurrent_out.flake_suspects[0].kill_ratio, 1.0);

        // 2. Warm-cached rerun (-j 2) excludes cached outcomes and emits zero suspects.
        let mut cache_warm = make_test_cache_session(cache_dir.path(), &[1, 2, 3, 4], None);
        let warm_out = execute_mutants_with_cache(
            &descriptors,
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &AlwaysKillRunner,
            &FakeClock::new(0..100),
            &run_cfg(2, "run-flake-warm"),
            &CancellationToken::new(),
            None,
            Some(&mut cache_warm),
        )
        .unwrap();
        assert_eq!(warm_out.cache_hits, 4);
        assert!(warm_out.flake_suspects.is_empty());

        // 3. Serial live run (-j 1) emits zero suspects.
        let serial_out = execute_mutants(
            &descriptors,
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &AlwaysKillRunner,
            &FakeClock::new(0..100),
            &run_cfg(1, "run-flake-serial"),
            &CancellationToken::new(),
            None,
        )
        .unwrap();
        assert!(serial_out.flake_suspects.is_empty());
    }
}
