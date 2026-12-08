//! Worker-pool orchestration, dispatcher/span propagation, heartbeats, cancellation,
//! fatal-error precedence, and deterministic `MutantId`-sorted finalization.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, bounded, select, tick};
use tracing::{Span, info, info_span};
use turtles_model::{
    CacheKey, CanonicalTestKey, ExitCode, MutantId, OutcomeRecord, OutcomeSink, ReachGraph,
    TestBaselineTiming, Verdict, VerdictSummary,
};

use super::backend::SingleBuildExecutionBackend;
use super::prepare::{
    PreparedMutants, emit_to_sink, partition_mutants_with_cache, record_worker_verdict_in_cache,
    validate_mutant_descriptors,
};
use super::{
    ExecMetrics, MutantDescriptor, MutantExecutionOutcome, MutantRunConfig, ProgressSnapshot,
    execution_mode_label,
};
use crate::baseline::{BaselineCommandRunner, Clock, DiscoveredBaselineTest};
use crate::cache::{CacheShardDescriptor, VerdictCacheSession};
use crate::{CancellationToken, ExecError, os_type_label};

struct WorkerJob<'a> {
    descriptor: &'a MutantDescriptor,
    span: Span,
}

enum WorkerMessage {
    Completed {
        outcome: Box<OutcomeRecord>,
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
    completed_mutants: u64,
    total_test_invocations: u64,
    cache_hits: u64,
    cache_misses: u64,
    timeouts: u64,
    heartbeats_emitted: u64,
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
            completed_mutants: prepared.completed_mutants,
            total_test_invocations: 0,
            cache_hits: prepared.cache_hits,
            cache_misses: prepared.cache_misses,
            timeouts: 0,
            heartbeats_emitted: 0,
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
            exit_code: ExitCode::Success,
            total_test_invocations: 0,
            cache_hits: 0,
            cache_misses: 0,
            heartbeats_emitted: 0,
            duration_ms,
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
    );
    let _dispatch_entered = dispatch_span.enter();

    let prepared = partition_mutants_with_cache(
        validated,
        reach_graph,
        discovered_tests,
        cancel,
        metrics,
        &mut cache,
        &mut sink,
    )?;
    let (mut progress, runnable, runnable_keys) = PoolProgress::from_prepared(prepared, started_ms);

    let active_workers = AtomicU64::new(0);
    if !runnable.is_empty() {
        let effective_workers = jobs.min(runnable.len()).max(1);
        let backend = SingleBuildExecutionBackend::new(
            reach_graph,
            timings,
            discovered_tests,
            scratch_workspace_root,
            runner,
            clock,
            config,
        )
        .with_effective_workers(effective_workers)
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
            runnable,
            &backend,
            &dispatch_span,
            jobs,
            &ctx,
            &mut cache,
            &mut sink,
            &mut progress,
        );
    }

    active_workers.store(0, Ordering::Release);
    if let Some(m) = metrics {
        m.set_active_workers(0);
    }

    finalize_execution_outcome(progress, total_mutants, started_ms, clock, config, cancel)
}

#[allow(clippy::too_many_arguments)]
fn run_worker_pool<'a>(
    runnable: Vec<&'a MutantDescriptor>,
    backend: &SingleBuildExecutionBackend<'a>,
    dispatch_span: &Span,
    jobs: usize,
    ctx: &PoolCtx<'_>,
    cache: &mut Option<&mut VerdictCacheSession>,
    sink: &mut Option<&mut dyn OutcomeSink>,
    progress: &mut PoolProgress,
) {
    let worker_count = jobs.min(runnable.len());
    let queue_cap = worker_count.saturating_mul(2).max(1);
    let (job_tx, job_rx) = bounded::<WorkerJob<'_>>(queue_cap);
    let (result_tx, result_rx) = bounded::<WorkerMessage>(queue_cap);
    let heartbeat_interval = ctx.config.heartbeat_interval.max(Duration::from_millis(1));
    let tick_rx = tick(heartbeat_interval);
    let progress_tick_rx = ctx
        .config
        .progress_sink
        .as_ref()
        .map(|_| tick(ctx.config.progress_interval.max(Duration::from_millis(1))));
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let mode_label = execution_mode_label(ctx.config.execution_mode);

    thread::scope(|scope| {
        for worker_idx in 0..worker_count {
            let worker_id = (worker_idx as u64) + 1;
            let rx = job_rx.clone();
            let tx = result_tx.clone();
            let worker_cancel = ctx.local_cancel.clone();
            let worker_dispatch = dispatch.clone();

            scope.spawn(move || {
                tracing::dispatcher::with_default(&worker_dispatch, || {
                    worker_loop(
                        worker_id,
                        &ctx.config.run_id,
                        mode_label,
                        rx,
                        tx,
                        &worker_cancel,
                        backend,
                        ctx.active_workers,
                        ctx.metrics,
                    );
                });
            });
        }

        // Drop coordinator's job_rx and result_tx so all workers closing disconnects result_rx
        // and all workers exiting unblocks the feeder thread cleanly.
        drop(job_rx);
        drop(result_tx);

        let feeder_cancel = ctx.local_cancel.clone();
        let dispatch_span_for_feeder = dispatch_span.clone();
        scope.spawn(move || {
            feeder_loop(runnable, job_tx, &feeder_cancel, dispatch_span_for_feeder);
        });

        drain_worker_results(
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
fn worker_loop(
    worker_id: u64,
    run_id: &str,
    mode_label: &'static str,
    rx: Receiver<WorkerJob<'_>>,
    tx: Sender<WorkerMessage>,
    worker_cancel: &CancellationToken,
    backend: &SingleBuildExecutionBackend<'_>,
    active_workers: &AtomicU64,
    metrics: Option<&ExecMetrics>,
) {
    while let Ok(job) = rx.recv() {
        if worker_cancel.is_cancelled() {
            break;
        }
        let active_guard = ActiveWorkerGuard::enter(active_workers, metrics);
        let res = job.span.in_scope(|| {
            let _worker_span = info_span!(
                "exec.worker_dispatch",
                "otel.kind" = "internal",
                "os.type" = os_type_label(),
                worker_id,
                run_id = %run_id,
                mutant_id = u64::from(job.descriptor.mutant_id.get()),
                fingerprint = %job.descriptor.fingerprint,
                execution_mode = mode_label,
            )
            .entered();
            backend.execute_mutant_detailed(job.descriptor, worker_id, worker_cancel)
        });
        drop(active_guard);

        match res {
            Ok((outcome, tests_run)) => {
                if tx
                    .send(WorkerMessage::Completed {
                        outcome: Box::new(outcome),
                        tests_run,
                    })
                    .is_err()
                {
                    break;
                }
            }
            Err(err) => {
                worker_cancel.cancel();
                let _ = tx.send(WorkerMessage::Failed(err));
                break;
            }
        }
    }
}

fn feeder_loop<'a>(
    runnable: Vec<&'a MutantDescriptor>,
    job_tx: Sender<WorkerJob<'a>>,
    feeder_cancel: &CancellationToken,
    dispatch_span: Span,
) {
    for descriptor in runnable {
        if feeder_cancel.is_cancelled() {
            break;
        }
        let job = WorkerJob {
            descriptor,
            span: dispatch_span.clone(),
        };
        if job_tx.send(job).is_err() {
            break;
        }
    }
}

fn drain_worker_results(
    result_rx: &Receiver<WorkerMessage>,
    tick_rx: &Receiver<Instant>,
    progress_tick_rx: Option<&Receiver<Instant>>,
    ctx: &PoolCtx<'_>,
    cache: &mut Option<&mut VerdictCacheSession>,
    sink: &mut Option<&mut dyn OutcomeSink>,
    progress: &mut PoolProgress,
) {
    let never_progress = crossbeam_channel::never::<Instant>();
    let prog_rx = progress_tick_rx.unwrap_or(&never_progress);
    loop {
        select! {
            recv(result_rx) -> msg => match msg {
                Ok(WorkerMessage::Completed { outcome, tests_run }) => {
                    handle_worker_completed(*outcome, tests_run, ctx, cache, sink, progress);
                }
                Ok(WorkerMessage::Failed(err)) => {
                    ctx.local_cancel.cancel();
                    record_fatal_error(
                        &mut progress.first_fatal_err,
                        err,
                        ctx.cancel.is_cancelled(),
                    );
                }
                Err(_) => break,
            },
            recv(tick_rx) -> _ => handle_heartbeat_tick(ctx, progress),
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

fn finalize_execution_outcome(
    mut progress: PoolProgress,
    total_mutants: u64,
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
        exit_code,
        total_test_invocations: progress.total_test_invocations,
        cache_hits: progress.cache_hits,
        cache_misses: progress.cache_misses,
        heartbeats_emitted: progress.heartbeats_emitted,
        duration_ms,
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
                assert_eq!(
                    spec.timeout,
                    Duration::from_millis(5_000),
                    "8-test fast batch and fallback must use 5_000ms single floor, got {:?}",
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
        //    Barrier::new(4) simultaneously on 4 distinct worker threads with 5_000ms batch timeout.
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
                assert_eq!(
                    spec.timeout,
                    Duration::from_millis(5_000),
                    "batch and single-test fallback timeout must stay at 5_000ms, got {:?}",
                    spec.timeout
                );
                if spec.args.len() > 2 {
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
}
