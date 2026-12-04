//! Isolated process-per-mutant execution engine over a `jobs`-bounded
//! `crossbeam-channel` worker pool with reach-filtered fastest-first test
//! scheduling, fail-fast stopping, native zero-reach `no_coverage` verdicts,
//! correlated OpenTelemetry spans/metrics, and periodic + completion
//! `turtles.exec.heartbeat` telemetry.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crossbeam_channel::{bounded, select, tick};
use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Meter};
use tracing::{Span, error, info, info_span, warn};
use turtles_model::{
    CacheKey, CanonicalTestKey, ExecutionMode, ExitCode, Fingerprint, MAX_BUILD_STDERR_BYTES,
    MAX_BUILD_STDOUT_BYTES, MutantId, OUTCOME_SCHEMA_VERSION, OutcomeRecord, OutcomeSink,
    ReachGraph, ResolvedRunConfig, TestBaselineTiming, Verdict, VerdictSummary, WorkspaceRelPath,
};

use crate::baseline::{BaselineCommandRunner, Clock, DiscoveredBaselineTest, build_child_test_env};
use crate::cache::{CacheShardDescriptor, VerdictCacheSession};
use crate::ipc::{ChildIpcEnv, extract_runtime_ipc_diagnostic, is_runtime_ipc_failure};
use crate::process::{
    ChildFaultKind, IsolatedCommandSpec, classify_child_fault, termination_mechanism_label,
};
use crate::{
    CancellationToken, ExecError, ExecutionBackend, ExecutionOutcome, ExecutionRequest,
    os_type_label,
};

/// Default periodic heartbeat interval for long-running mutant execution (15 seconds).
pub const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 15;

fn default_jobs() -> usize {
    thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1)
        .max(1)
}

const fn execution_mode_label(mode: ExecutionMode) -> &'static str {
    match mode {
        ExecutionMode::SingleBuildSchemata => "single_build_schemata",
    }
}

const fn verdict_status_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Caught => "caught",
        Verdict::Missed => "missed",
        Verdict::NoCoverage => "no_coverage",
        Verdict::Timeout => "timeout",
        Verdict::Unviable => "unviable",
        Verdict::Equivalent => "equivalent",
        Verdict::Declined => "declined",
    }
}

/// Metadata describing a single surviving viable mutant scheduled for isolated execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutantDescriptor {
    pub mutant_id: MutantId,
    pub fingerprint: Fingerprint,
    pub file: WorkspaceRelPath,
    pub line: u32,
    pub column: Option<u32>,
    pub end_line: Option<u32>,
    pub end_column: Option<u32>,
    pub operator: String,
    pub replacement: String,
}

/// Execution-local configuration for isolated mutant execution.
#[derive(Debug, Clone)]
pub struct MutantRunConfig {
    pub jobs: usize,
    pub heartbeat_interval: Duration,
    pub run_id: String,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
    pub execution_mode: ExecutionMode,
}

impl Default for MutantRunConfig {
    fn default() -> Self {
        Self {
            jobs: default_jobs(),
            heartbeat_interval: Duration::from_secs(DEFAULT_HEARTBEAT_INTERVAL_SECS),
            run_id: String::new(),
            max_stdout_bytes: MAX_BUILD_STDOUT_BYTES,
            max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
            execution_mode: ExecutionMode::SingleBuildSchemata,
        }
    }
}

impl MutantRunConfig {
    pub fn from_run_config(cfg: &ResolvedRunConfig, run_id: impl Into<String>) -> Self {
        let jobs = cfg
            .jobs
            .map(|j| usize::try_from(j).unwrap_or(usize::MAX))
            .unwrap_or_else(default_jobs)
            .max(1);
        Self {
            jobs,
            heartbeat_interval: Duration::from_secs(DEFAULT_HEARTBEAT_INTERVAL_SECS),
            run_id: run_id.into(),
            max_stdout_bytes: MAX_BUILD_STDOUT_BYTES,
            max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
            execution_mode: ExecutionMode::SingleBuildSchemata,
        }
    }
}

/// Deterministic summary and ordered per-mutant verdicts produced by [`execute_mutants`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutantExecutionOutcome {
    pub execution_mode: ExecutionMode,
    pub outcomes: Vec<OutcomeRecord>,
    pub summary: VerdictSummary,
    pub exit_code: ExitCode,
    pub total_test_invocations: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub heartbeats_emitted: u64,
    pub duration_ms: u64,
}

/// Caller-injected OpenTelemetry metrics handle for mutant execution.
///
/// Registers `turtles.verdicts_total` with the exact same name, description, and default
/// unit as [`crate::PruneMetrics::new`] so both handles share one conflict-free OTel counter
/// series on the `"turtles-exec"` meter.
#[derive(Debug, Clone)]
pub struct ExecMetrics {
    verdicts_total: Counter<u64>,
    active_workers: Gauge<u64>,
    child_faults_isolated: Counter<u64>,
}

impl ExecMetrics {
    pub fn new(meter: &Meter) -> Self {
        let verdicts_total = meter
            .u64_counter("turtles.verdicts_total")
            .with_description("Total mutant verdicts recorded by status")
            .build();
        let active_workers = meter
            .u64_gauge("turtles.exec.active_workers")
            .with_description("Current number of active mutant execution workers")
            .build();
        let child_faults_isolated = meter
            .u64_counter("exec.child.fault_isolated_total")
            .with_description("Total mutant child faults isolated by mechanism and fault class")
            .build();
        Self {
            verdicts_total,
            active_workers,
            child_faults_isolated,
        }
    }

    pub fn record_verdict(&self, verdict: Verdict) {
        self.verdicts_total
            .add(1, &[KeyValue::new("status", verdict_status_label(verdict))]);
    }

    pub fn set_active_workers(&self, count: u64) {
        self.active_workers
            .record(count, &[KeyValue::new("os.type", os_type_label())]);
    }

    pub fn record_child_fault(&self, fault: ChildFaultKind) {
        self.child_faults_isolated.add(
            1,
            &[
                KeyValue::new("os.type", os_type_label()),
                KeyValue::new("termination_mechanism", termination_mechanism_label()),
                KeyValue::new("fault", fault.as_str()),
            ],
        );
    }
}

/// Orders all baseline-reaching tests for `mutant_id` ascending by
/// `(baseline_duration_ms, CanonicalTestKey)` for deterministic fastest-first execution.
///
/// Returns an empty `Vec` when the mutant has zero reaching tests (native `no_coverage`),
/// and fails closed with [`ExecError::IpcContract`] if any reaching test lacks a baseline
/// timing entry.
pub fn order_reaching_tests(
    mutant_id: MutantId,
    reach_graph: &ReachGraph,
    timings: &BTreeMap<CanonicalTestKey, TestBaselineTiming>,
) -> Result<Vec<CanonicalTestKey>, ExecError> {
    let reaching = reach_graph.tests_for_mutant(mutant_id);
    if reaching.is_empty() {
        return Ok(Vec::new());
    }

    let mut ranked: Vec<(u64, CanonicalTestKey)> = Vec::with_capacity(reaching.len());
    for test_key in reaching {
        let Some(timing) = timings.get(test_key) else {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "missing baseline timing for reaching test '{test_key}' on mutant {}",
                    mutant_id.get()
                ),
            });
        };
        ranked.push((timing.baseline_duration_ms, test_key.clone()));
    }

    ranked
        .sort_by(|(dur_a, key_a), (dur_b, key_b)| dur_a.cmp(dur_b).then_with(|| key_a.cmp(key_b)));
    Ok(ranked.into_iter().map(|(_, key)| key).collect())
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
        Self {
            reach_graph,
            timings,
            discovered_tests,
            scratch_workspace_root,
            runner,
            clock,
            config,
            metrics: None,
        }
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
        Ok((
            OutcomeRecord {
                schema_version: OUTCOME_SCHEMA_VERSION,
                mutant_id: Some(descriptor.mutant_id),
                fingerprint: descriptor.fingerprint.clone(),
                cache_key: None,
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
                reaching_tests: self
                    .reach_graph
                    .tests_for_mutant(descriptor.mutant_id)
                    .to_vec(),
                cached: false,
                status_reason: None,
            },
            tests_run,
        ))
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

        for (idx, test_key) in ordered_tests.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(ExecError::Cancelled);
            }

            let Some(timing) = self.timings.get(test_key) else {
                return Err(ExecError::IpcContract {
                    detail: format!(
                        "missing baseline timing for reaching test '{test_key}' on mutant {}",
                        mutant_id.get()
                    ),
                });
            };
            let Some(target) = self.discovered_tests.get(test_key) else {
                return Err(ExecError::IpcContract {
                    detail: format!(
                        "missing discovered test metadata for reaching test '{test_key}' on mutant {}",
                        mutant_id.get()
                    ),
                });
            };

            let effective_timeout_ms = timeout_override_ms.map_or(timing.timeout_limit_ms, |cap| {
                timing.timeout_limit_ms.min(cap)
            });
            let (env_set, env_remove) =
                build_child_test_env(&ipc_env, &target.member_dir, &target.package_name);

            let spec = IsolatedCommandSpec {
                program: target.executable.as_os_str().to_os_string(),
                args: vec![OsString::from("--exact"), OsString::from(&target.test_name)],
                current_dir: target.member_dir.clone(),
                env_set,
                env_remove,
                timeout: Duration::from_millis(effective_timeout_ms),
                max_stdout_bytes: self.config.max_stdout_bytes,
                max_stderr_bytes: self.config.max_stderr_bytes,
            };

            let exec_span = info_span!(
                "ipc.mutant_exec",
                "otel.kind" = "client",
                "os.type" = os_type_label(),
                run_id = %self.config.run_id,
                worker_id = worker_id,
                mutant_id = u64::from(mutant_id.get()),
                fingerprint = fingerprint_label,
                test_key = %test_key,
                baseline_duration_ms = timing.baseline_duration_ms,
                timeout_limit_ms = effective_timeout_ms,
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
            tests_run += 1;

            exec_span.record("duration_ms", test_duration_ms);
            if let Some(sig) = out.exit_signal {
                exec_span.record("child_exit_signal", i64::from(sig));
            }

            if out.cancelled {
                exec_span.record("status", "cancelled");
                return Err(ExecError::Cancelled);
            }

            if is_runtime_ipc_failure(out.exit_code, &out.stderr) {
                let detail =
                    extract_runtime_ipc_diagnostic(&out.stderr, Some(self.scratch_workspace_root));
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
                return Err(ExecError::IpcContract { detail });
            }

            if let Some(stream) = out.output_limit_exceeded {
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
                    reason = %format!("mutant test exceeded {stream} capture cap"),
                    "mutant test output limit exceeded; classified as timeout"
                );
                let total_ms = self.clock.now_ms().saturating_sub(mutant_started_ms);
                return Ok((Verdict::Timeout, None, total_ms, tests_run));
            }

            if out.timed_out {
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
                    reason = "mutant test exceeded baseline-relative timeout budget",
                    "mutant test timed out; process tree terminated"
                );
                let total_ms = self.clock.now_ms().saturating_sub(mutant_started_ms);
                return Ok((Verdict::Timeout, None, total_ms, tests_run));
            }

            if out.exit_code == Some(0) {
                exec_span.record("status", "passed");
                continue;
            }

            if let Some(fault) = classify_child_fault(&out) {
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
            let remaining = ordered_tests.len().saturating_sub(idx + 1);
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
            let total_ms = self.clock.now_ms().saturating_sub(mutant_started_ms);
            return Ok((Verdict::Caught, Some(test_key.clone()), total_ms, tests_run));
        }

        let total_ms = self.clock.now_ms().saturating_sub(mutant_started_ms);
        Ok((Verdict::Missed, None, total_ms, tests_run))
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

struct WorkerJob<'a> {
    descriptor: &'a MutantDescriptor,
    span: Span,
}

enum WorkerMessage {
    Completed {
        outcome: OutcomeRecord,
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
        return Ok(MutantExecutionOutcome {
            execution_mode: config.execution_mode,
            outcomes: Vec::new(),
            summary: VerdictSummary::default(),
            exit_code: ExitCode::Success,
            total_test_invocations: 0,
            cache_hits: 0,
            cache_misses: 0,
            heartbeats_emitted: 0,
            duration_ms: clock.now_ms().saturating_sub(started_ms),
        });
    }

    let mut seen_ids = BTreeSet::new();
    let mut validated: Vec<(&MutantDescriptor, bool)> = Vec::with_capacity(mutants.len());

    for descriptor in mutants {
        if !seen_ids.insert(descriptor.mutant_id) {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "duplicate mutant descriptor for mutant {}",
                    descriptor.mutant_id.get()
                ),
            });
        }
        if descriptor.line == 0 {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "invalid 0 line number for mutant {}",
                    descriptor.mutant_id.get()
                ),
            });
        }

        let ordered = order_reaching_tests(descriptor.mutant_id, reach_graph, timings)?;
        let is_zero_reach = ordered.is_empty();
        if !is_zero_reach {
            for test_key in &ordered {
                if !discovered_tests.contains_key(test_key) {
                    return Err(ExecError::IpcContract {
                        detail: format!(
                            "missing discovered test metadata for reaching test '{test_key}' on mutant {}",
                            descriptor.mutant_id.get()
                        ),
                    });
                }
            }
        }
        validated.push((descriptor, is_zero_reach));
    }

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

    let mut outcomes = Vec::with_capacity(mutants.len());
    let mut summary = VerdictSummary::default();
    let mut completed_mutants = 0u64;
    let mut total_test_invocations = 0u64;
    let mut cache_hits = 0u64;
    let mut cache_misses = 0u64;
    let mut timeouts = 0u64;
    let mut heartbeats_emitted = 0u64;

    let mut zero_reach: Vec<(&MutantDescriptor, Option<(CacheShardDescriptor, CacheKey)>)> =
        Vec::new();
    let mut runnable: Vec<&MutantDescriptor> = Vec::new();
    let mut runnable_keys: BTreeMap<MutantId, (CacheShardDescriptor, CacheKey)> = BTreeMap::new();

    for (descriptor, is_zero_reach) in validated {
        if cancel.is_cancelled() {
            return Err(ExecError::Cancelled);
        }

        let key_info = if let Some(session) = cache.as_deref_mut() {
            let (shard, key) = session.compute_key(descriptor, reach_graph, discovered_tests)?;
            if let Some(cached_entry) = session.lookup(&shard, &key)? {
                summary.record(cached_entry.verdict);
                if let Some(m) = metrics {
                    m.record_verdict(cached_entry.verdict);
                }
                let record = OutcomeRecord {
                    schema_version: OUTCOME_SCHEMA_VERSION,
                    mutant_id: Some(descriptor.mutant_id),
                    fingerprint: descriptor.fingerprint.clone(),
                    cache_key: Some(key),
                    file: descriptor.file.clone(),
                    line: descriptor.line,
                    column: descriptor.column,
                    end_line: descriptor.end_line,
                    end_column: descriptor.end_column,
                    operator: descriptor.operator.clone(),
                    replacement: descriptor.replacement.clone(),
                    verdict: cached_entry.verdict,
                    duration_ms: cached_entry.duration_ms,
                    killing_test: cached_entry.killing_test,
                    reaching_tests: reach_graph.tests_for_mutant(descriptor.mutant_id).to_vec(),
                    cached: true,
                    status_reason: None,
                };
                emit_to_sink(&mut sink, &record)?;
                outcomes.push(record);
                cache_hits += 1;
                completed_mutants += 1;
                continue;
            }
            cache_misses += 1;
            Some((shard, key))
        } else {
            None
        };

        if is_zero_reach {
            zero_reach.push((descriptor, key_info));
        } else {
            if let Some(info) = key_info {
                runnable_keys.insert(descriptor.mutant_id, info);
            }
            runnable.push(descriptor);
        }
    }

    for (descriptor, key_info) in zero_reach {
        summary.record(Verdict::NoCoverage);
        if let Some(m) = metrics {
            m.record_verdict(Verdict::NoCoverage);
        }
        let cache_key =
            if let (Some(session), Some((shard, key))) = (cache.as_deref_mut(), &key_info) {
                if !cancel.is_cancelled() {
                    session.record_verdict(
                        shard,
                        key,
                        &descriptor.fingerprint,
                        Verdict::NoCoverage,
                        0,
                        None,
                    )?;
                }
                Some(key.clone())
            } else {
                key_info.map(|(_, key)| key)
            };
        let record = OutcomeRecord {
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
            verdict: Verdict::NoCoverage,
            duration_ms: 0,
            killing_test: None,
            reaching_tests: Vec::new(),
            cached: false,
            status_reason: None,
        };
        emit_to_sink(&mut sink, &record)?;
        outcomes.push(record);
        completed_mutants += 1;
    }

    let active_workers = AtomicU64::new(0);
    let mut first_fatal_err: Option<ExecError> = None;

    if !runnable.is_empty() {
        let worker_count = jobs.min(runnable.len());
        let queue_cap = worker_count.saturating_mul(2).max(1);
        let (job_tx, job_rx) = bounded::<WorkerJob<'_>>(queue_cap);
        let (result_tx, result_rx) = bounded::<WorkerMessage>(queue_cap);
        let local_cancel = cancel.child();
        let backend = SingleBuildExecutionBackend::new(
            reach_graph,
            timings,
            discovered_tests,
            scratch_workspace_root,
            runner,
            clock,
            config,
        )
        .with_metrics(metrics);
        let heartbeat_interval = config.heartbeat_interval.max(Duration::from_millis(1));
        let tick_rx = tick(heartbeat_interval);
        let dispatch = tracing::dispatcher::get_default(Clone::clone);

        thread::scope(|scope| {
            for worker_idx in 0..worker_count {
                let worker_id = (worker_idx as u64) + 1;
                let rx = job_rx.clone();
                let tx = result_tx.clone();
                let worker_cancel = local_cancel.clone();
                let worker_dispatch = dispatch.clone();
                let backend_ref = &backend;
                let active_ref = &active_workers;
                let run_id = &config.run_id;
                let mode_label = execution_mode_label(config.execution_mode);

                scope.spawn(move || {
                    tracing::dispatcher::with_default(&worker_dispatch, || {
                        while let Ok(job) = rx.recv() {
                            if worker_cancel.is_cancelled() {
                                break;
                            }
                            let _active_guard = ActiveWorkerGuard::enter(active_ref, metrics);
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
                                backend_ref.execute_mutant_detailed(
                                    job.descriptor,
                                    worker_id,
                                    &worker_cancel,
                                )
                            });
                            drop(_active_guard);

                            match res {
                                Ok((outcome, tests_run)) => {
                                    if tx
                                        .send(WorkerMessage::Completed { outcome, tests_run })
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
                    });
                });
            }

            // Drop coordinator's job_rx and result_tx so all workers closing disconnects result_rx
            // and all workers exiting unblocks the feeder thread cleanly.
            drop(job_rx);
            drop(result_tx);

            let feeder_cancel = local_cancel.clone();
            let dispatch_span_for_feeder = dispatch_span.clone();
            scope.spawn(move || {
                for descriptor in runnable {
                    if feeder_cancel.is_cancelled() {
                        break;
                    }
                    let job = WorkerJob {
                        descriptor,
                        span: dispatch_span_for_feeder.clone(),
                    };
                    if job_tx.send(job).is_err() {
                        break;
                    }
                }
            });

            loop {
                select! {
                    recv(result_rx) -> msg => match msg {
                        Ok(WorkerMessage::Completed { mut outcome, tests_run }) => {
                            if let Some(id) = outcome.mutant_id
                                && let Some((shard, key)) = runnable_keys.get(&id)
                            {
                                outcome.cache_key = Some(key.clone());
                                outcome.cached = false;
                                if outcome.verdict.is_cacheable()
                                    && !cancel.is_cancelled()
                                    && first_fatal_err.is_none()
                                    && let Some(session) = cache.as_deref_mut()
                                    && let Err(err) = session.record_verdict(
                                        shard,
                                        key,
                                        &outcome.fingerprint,
                                        outcome.verdict,
                                        outcome.duration_ms,
                                        outcome.killing_test.clone(),
                                    )
                                {
                                    local_cancel.cancel();
                                    record_fatal_error(&mut first_fatal_err, err, cancel.is_cancelled());
                                }
                            }
                            summary.record(outcome.verdict);
                            if let Some(m) = metrics {
                                m.record_verdict(outcome.verdict);
                            }
                            if outcome.verdict == Verdict::Timeout {
                                timeouts += 1;
                            }
                            total_test_invocations += tests_run;
                            completed_mutants += 1;
                            if first_fatal_err.is_none()
                                && let Err(err) = emit_to_sink(&mut sink, &outcome)
                            {
                                local_cancel.cancel();
                                record_fatal_error(
                                    &mut first_fatal_err,
                                    err,
                                    cancel.is_cancelled(),
                                );
                            }
                            outcomes.push(outcome);
                            if cancel.is_cancelled() {
                                local_cancel.cancel();
                            }
                        }
                        Ok(WorkerMessage::Failed(err)) => {
                            local_cancel.cancel();
                            record_fatal_error(&mut first_fatal_err, err, cancel.is_cancelled());
                        }
                        Err(_) => break,
                    },
                    recv(tick_rx) -> _ => {
                        if cancel.is_cancelled() {
                            local_cancel.cancel();
                        }
                        let elapsed_ms = clock.now_ms().saturating_sub(started_ms);
                        emit_heartbeat(
                            &config.run_id,
                            completed_mutants,
                            total_mutants,
                            active_workers.load(Ordering::Acquire),
                            cache_hits,
                            timeouts,
                            elapsed_ms,
                        );
                        heartbeats_emitted += 1;
                    }
                }
            }
        });
    }

    active_workers.store(0, Ordering::Release);
    if let Some(m) = metrics {
        m.set_active_workers(0);
    }

    if let Some(err) = first_fatal_err {
        return Err(err);
    }
    if cancel.is_cancelled() {
        return Err(ExecError::Cancelled);
    }

    let duration_ms = clock.now_ms().saturating_sub(started_ms);
    emit_heartbeat(
        &config.run_id,
        completed_mutants,
        total_mutants,
        0,
        cache_hits,
        timeouts,
        duration_ms,
    );
    heartbeats_emitted += 1;

    outcomes.sort_by_key(|record| record.mutant_id);
    let exit_code = outcomes.iter().fold(ExitCode::Success, |acc, rec| {
        acc.combine(rec.verdict.exit_code())
    });

    Ok(MutantExecutionOutcome {
        execution_mode: config.execution_mode,
        outcomes,
        summary,
        exit_code,
        total_test_invocations,
        cache_hits,
        cache_misses,
        heartbeats_emitted,
        duration_ms,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Mutex, Weak};
    use std::time::Duration;

    use crossbeam_channel::bounded;
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::error::OTelSdkResult;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
    use opentelemetry_sdk::metrics::reader::MetricReader;
    use opentelemetry_sdk::metrics::{
        InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
    };
    use turtles_model::{
        CanonicalTestKey, CliConfigOverrides, ExecutionMode, ExitCode, Fingerprint,
        MAX_BUILD_STDERR_BYTES, MAX_BUILD_STDOUT_BYTES, MutantId, ReachGraph, ResolvedRunConfig,
        TestBaselineTiming, Verdict, WorkspaceRelPath,
    };

    use super::{
        DEFAULT_HEARTBEAT_INTERVAL_SECS, ExecMetrics, MutantDescriptor, MutantRunConfig,
        SingleBuildExecutionBackend, execute_mutants, execute_mutants_with_cache,
        order_reaching_tests, record_fatal_error, verdict_status_label,
    };
    use crate::baseline::{BaselineCommandRunner, Clock, DiscoveredBaselineTest};
    use crate::cache::{
        CACHE_FORMAT_VERSION, CacheKeyEnvironment, CacheMetrics, CacheShardDescriptor,
        VerdictCacheSession, VerdictCacheStore, WorkspaceSourceSnapshot,
        hash_effective_rustflags_values,
    };
    use crate::ipc::{MUTANT_ID_ENV, REACH_OUT_ENV, STRIPPED_OTEL_ENV_VARS};
    use crate::process::{IsolatedCommandOutput, IsolatedCommandSpec};
    use crate::prune::PruneMetrics;
    use crate::{CancellationToken, ExecError, ExecutionBackend, ExecutionRequest};

    mockall::mock! {
        pub MutantCommandRunner {}
        impl BaselineCommandRunner for MutantCommandRunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError>;
        }
    }

    struct FakeClock {
        ticks: Mutex<VecDeque<u64>>,
        fallback: AtomicU64,
    }

    impl FakeClock {
        fn new(values: impl IntoIterator<Item = u64>) -> Self {
            let queue: VecDeque<u64> = values.into_iter().collect();
            let last = queue.back().copied().unwrap_or(0);
            Self {
                ticks: Mutex::new(queue),
                fallback: AtomicU64::new(last),
            }
        }
    }

    impl Clock for FakeClock {
        fn now_ms(&self) -> u64 {
            let mut guard = self.ticks.lock().unwrap();
            if let Some(next) = guard.pop_front() {
                self.fallback.store(next, Ordering::Release);
                next
            } else {
                self.fallback.load(Ordering::Acquire)
            }
        }
    }

    #[derive(Debug, Clone)]
    struct TestManualReader(Arc<ManualReader>);

    impl TestManualReader {
        fn new() -> Self {
            Self(Arc::new(ManualReader::builder().build()))
        }
    }

    impl MetricReader for TestManualReader {
        fn register_pipeline(&self, pipeline: Weak<Pipeline>) {
            self.0.register_pipeline(pipeline);
        }

        fn collect(&self, rm: &mut ResourceMetrics) -> OTelSdkResult {
            self.0.collect(rm)
        }

        fn force_flush(&self) -> OTelSdkResult {
            self.0.force_flush()
        }

        fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
            self.0.shutdown_with_timeout(timeout)
        }

        fn temporality(&self, kind: InstrumentKind) -> Temporality {
            self.0.temporality(kind)
        }
    }

    fn mid(raw: u32) -> MutantId {
        MutantId::try_from(raw).unwrap()
    }

    fn key(raw: &str) -> CanonicalTestKey {
        CanonicalTestKey::try_from(raw).unwrap()
    }

    fn fp(digit: u8) -> Fingerprint {
        let ch = char::from(b'a' + (digit % 6));
        Fingerprint::try_from(ch.to_string().repeat(64)).unwrap()
    }

    fn descriptor(id: u32, line: u32) -> MutantDescriptor {
        MutantDescriptor {
            mutant_id: mid(id),
            fingerprint: fp(id as u8),
            file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            line,
            column: Some(1),
            end_line: Some(line),
            end_column: Some(6),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
        }
    }

    fn discovered(test_key: &CanonicalTestKey, test_name: &str) -> DiscoveredBaselineTest {
        DiscoveredBaselineTest {
            key: test_key.clone(),
            package_name: "demo".to_owned(),
            executable: PathBuf::from("/scratch/target/debug/deps/demo-test"),
            member_dir: PathBuf::from("/scratch/workspace"),
            test_name: test_name.to_owned(),
        }
    }

    fn timing(
        test_key: &CanonicalTestKey,
        baseline_ms: u64,
        timeout_ms: u64,
    ) -> TestBaselineTiming {
        TestBaselineTiming {
            test_key: test_key.clone(),
            baseline_duration_ms: baseline_ms,
            timeout_limit_ms: timeout_ms,
        }
    }

    fn cmd_out(exit_code: Option<i32>, stderr: &[u8]) -> IsolatedCommandOutput {
        IsolatedCommandOutput {
            exit_code,
            exit_signal: None,
            stdout: Vec::new(),
            stderr: stderr.to_vec(),
            timed_out: false,
            cancelled: false,
            output_limit_exceeded: None,
            duration_ms: 4,
        }
    }

    #[test]
    fn config_defaults_and_verdict_labels_match_contract() {
        let default_cfg = MutantRunConfig::default();
        assert!(default_cfg.jobs >= 1);
        assert_eq!(
            default_cfg.heartbeat_interval,
            Duration::from_secs(DEFAULT_HEARTBEAT_INTERVAL_SECS)
        );
        assert_eq!(default_cfg.max_stdout_bytes, MAX_BUILD_STDOUT_BYTES);
        assert_eq!(default_cfg.max_stderr_bytes, MAX_BUILD_STDERR_BYTES);
        assert_eq!(
            default_cfg.execution_mode,
            ExecutionMode::SingleBuildSchemata
        );

        let resolved = ResolvedRunConfig::resolve(
            None,
            &CliConfigOverrides {
                jobs: Some(3),
                ..CliConfigOverrides::default()
            },
        )
        .unwrap();
        let from_cfg = MutantRunConfig::from_run_config(&resolved, "run-abc");
        assert_eq!(from_cfg.jobs, 3);
        assert_eq!(from_cfg.run_id, "run-abc");

        assert_eq!(verdict_status_label(Verdict::Caught), "caught");
        assert_eq!(verdict_status_label(Verdict::Missed), "missed");
        assert_eq!(verdict_status_label(Verdict::NoCoverage), "no_coverage");
        assert_eq!(verdict_status_label(Verdict::Timeout), "timeout");
        assert_eq!(verdict_status_label(Verdict::Unviable), "unviable");
        assert_eq!(verdict_status_label(Verdict::Equivalent), "equivalent");
        assert_eq!(verdict_status_label(Verdict::Declined), "declined");
    }

    #[test]
    fn order_reaching_tests_sorts_fastest_first_with_key_tiebreak_and_fails_closed_on_missing_timing()
     {
        let t_slow = key("pkg::lib::pkg::tests::a_slow");
        let t_tie_b = key("pkg::lib::pkg::tests::b_tie");
        let t_tie_a = key("pkg::lib::pkg::tests::a_tie");
        let t_missing = key("pkg::lib::pkg::tests::z_missing");

        let mut test_to_mutants = BTreeMap::new();
        test_to_mutants.insert(t_slow.clone(), BTreeSet::from([mid(1)]));
        test_to_mutants.insert(t_tie_b.clone(), BTreeSet::from([mid(1)]));
        test_to_mutants.insert(t_tie_a.clone(), BTreeSet::from([mid(1)]));
        test_to_mutants.insert(t_missing.clone(), BTreeSet::from([mid(2)]));

        let graph = ReachGraph::from_active_and_hits(&[mid(1), mid(2), mid(3)], test_to_mutants);

        let mut timings = BTreeMap::new();
        timings.insert(t_slow.clone(), timing(&t_slow, 120, 5_000));
        timings.insert(t_tie_b.clone(), timing(&t_tie_b, 15, 5_000));
        timings.insert(t_tie_a.clone(), timing(&t_tie_a, 15, 5_000));

        assert_eq!(
            order_reaching_tests(mid(1), &graph, &timings).unwrap(),
            vec![t_tie_a, t_tie_b, t_slow]
        );
        assert!(
            order_reaching_tests(mid(3), &graph, &timings)
                .unwrap()
                .is_empty()
        );

        let err = order_reaching_tests(mid(2), &graph, &timings).unwrap_err();
        assert!(matches!(err, ExecError::IpcContract { .. }));
        assert!(
            err.to_string().contains(t_missing.as_str()),
            "missing timing error must name the missing CanonicalTestKey: {err}"
        );
    }

    #[test]
    fn fail_fast_stops_on_first_killer_and_zero_reach_emits_no_coverage_with_zero_runs() {
        let t_fast = key("demo::lib::demo::tests::fast_killer");
        let t_slow = key("demo::lib::demo::tests::slow_never_called");

        let mut test_to_mutants = BTreeMap::new();
        test_to_mutants.insert(t_fast.clone(), BTreeSet::from([mid(1)]));
        test_to_mutants.insert(t_slow.clone(), BTreeSet::from([mid(1)]));
        let graph = ReachGraph::from_active_and_hits(&[mid(1), mid(2)], test_to_mutants);

        let mut timings = BTreeMap::new();
        timings.insert(t_fast.clone(), timing(&t_fast, 5, 5_000));
        timings.insert(t_slow.clone(), timing(&t_slow, 90, 5_000));

        let mut targets = BTreeMap::new();
        targets.insert(t_fast.clone(), discovered(&t_fast, "tests::fast_killer"));
        targets.insert(
            t_slow.clone(),
            discovered(&t_slow, "tests::slow_never_called"),
        );

        let mut runner = MockMutantCommandRunner::new();
        runner
            .expect_run_command()
            .times(1)
            .withf(|spec, _| {
                let has_mutant_id = spec
                    .env_set
                    .contains(&(OsString::from(MUTANT_ID_ENV), OsString::from("1")));
                let has_manifest = spec
                    .env_set
                    .iter()
                    .any(|(k, _)| k == &OsString::from("CARGO_MANIFEST_DIR"));
                let has_pkg = spec
                    .env_set
                    .contains(&(OsString::from("CARGO_PKG_NAME"), OsString::from("demo")));
                let strips_reach = spec.env_remove.contains(&OsString::from(REACH_OUT_ENV));
                let strips_otel = STRIPPED_OTEL_ENV_VARS
                    .iter()
                    .all(|v| spec.env_remove.contains(&OsString::from(*v)));
                spec.args
                    == vec![
                        OsString::from("--exact"),
                        OsString::from("tests::fast_killer"),
                    ]
                    && has_mutant_id
                    && has_manifest
                    && has_pkg
                    && strips_reach
                    && strips_otel
            })
            .returning(|_, _| {
                // Normal Rust test panic exit 101 without turtles-runtime: prefix => Caught!
                Ok(cmd_out(
                    Some(101),
                    b"thread 'tests::fast_killer' panicked at 'assertion failed'\n",
                ))
            });

        let clock = FakeClock::new([100, 110, 115, 130, 140]);
        let cfg = MutantRunConfig {
            jobs: 1,
            run_id: "run-fast".to_owned(),
            ..MutantRunConfig::default()
        };
        let cancel = CancellationToken::new();

        let res = execute_mutants(
            &[descriptor(2, 20), descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &clock,
            &cfg,
            &cancel,
            None,
        )
        .unwrap();

        assert_eq!(res.total_test_invocations, 1);
        assert_eq!(res.heartbeats_emitted, 1);
        assert_eq!(res.summary.caught, 1);
        assert_eq!(res.summary.no_coverage, 1);
        assert_eq!(res.exit_code, ExitCode::MissedMutant);
        assert_eq!(res.outcomes.len(), 2);
        // Outcomes sorted ascending by MutantId regardless of input order.
        assert_eq!(res.outcomes[0].mutant_id, Some(mid(1)));
        assert_eq!(res.outcomes[0].verdict, Verdict::Caught);
        assert_eq!(res.outcomes[0].killing_test, Some(t_fast));
        assert!(!res.outcomes[0].cached);
        assert_eq!(res.outcomes[1].mutant_id, Some(mid(2)));
        assert_eq!(res.outcomes[1].verdict, Verdict::NoCoverage);
        assert_eq!(res.outcomes[1].duration_ms, 0);
        assert_eq!(res.outcomes[1].killing_test, None);
    }

    #[test]
    fn runtime_ipc_exit_101_fails_closed_as_ipc_contract_never_caught() {
        let t1 = key("demo::lib::demo::tests::t1");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1)],
            BTreeMap::from([(t1.clone(), BTreeSet::from([mid(1)]))]),
        );
        let timings = BTreeMap::from([(t1.clone(), timing(&t1, 10, 5_000))]);
        let targets = BTreeMap::from([(t1.clone(), discovered(&t1, "tests::t1"))]);

        let mut runner = MockMutantCommandRunner::new();
        runner.expect_run_command().times(1).returning(|_, _| {
            Ok(cmd_out(
                Some(101),
                b"turtles-runtime: invalid TURTLES_MUTANT_ID\n",
            ))
        });

        let clock = FakeClock::new([0, 10, 20, 30]);
        let cfg = MutantRunConfig {
            jobs: 1,
            run_id: "run-ipc".to_owned(),
            ..MutantRunConfig::default()
        };
        let err = execute_mutants(
            &[descriptor(1, 5)],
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
        runner.expect_run_command().times(4).returning(|spec, _| {
            let mutant = spec
                .env_set
                .iter()
                .find(|(k, _)| k == &OsString::from(MUTANT_ID_ENV))
                .unwrap()
                .1
                .to_string_lossy()
                .into_owned();
            match mutant.as_str() {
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
        let cfg = MutantRunConfig {
            jobs: 1,
            run_id: "run-mix".to_owned(),
            ..MutantRunConfig::default()
        };

        // Timeout-only subset exits 3.
        let timeout_only = execute_mutants(
            &[descriptor(1, 10), descriptor(2, 20)],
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
        assert_eq!(timeout_only.summary.timeout, 2);
        assert_eq!(timeout_only.exit_code, ExitCode::Timeout);
        assert!(
            timeout_only
                .outcomes
                .iter()
                .all(|o| !o.cached && o.killing_test.is_none())
        );

        // Missed mutant executes both reaching tests and exits 2.
        let missed_only = execute_mutants(
            &[descriptor(3, 30)],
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
        assert_eq!(missed_only.total_test_invocations, 2);
        assert_eq!(missed_only.summary.missed, 1);
        assert_eq!(missed_only.exit_code, ExitCode::MissedMutant);
    }

    #[test]
    fn empty_mutants_validation_errors_cancellation_and_execution_backend_seam() {
        let t1 = key("demo::lib::demo::tests::t1");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1)],
            BTreeMap::from([(t1.clone(), BTreeSet::from([mid(1)]))]),
        );
        let timings = BTreeMap::from([(t1.clone(), timing(&t1, 10, 5_000))]);
        let targets = BTreeMap::from([(t1.clone(), discovered(&t1, "tests::t1"))]);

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
                // Verify ExecutionBackend timeout cap override (1234 ms).
                assert_eq!(spec.timeout, Duration::from_millis(1_234));
                Ok(cmd_out(Some(1), b"failed"))
            });

        let clock = FakeClock::new([0, 5, 10, 15, 20]);
        let cfg = MutantRunConfig::default();

        // Empty mutant slice returns clean Success with 0 heartbeats.
        let empty = execute_mutants(
            &[],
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
        assert_eq!(empty.exit_code, ExitCode::Success);
        assert_eq!(empty.heartbeats_emitted, 0);
        assert!(empty.outcomes.is_empty());

        // Pre-cancelled token returns Cancelled.
        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        assert!(matches!(
            execute_mutants(
                &[descriptor(1, 5)],
                &graph,
                &timings,
                &targets,
                Path::new("/scratch/workspace"),
                &runner,
                &clock,
                &cfg,
                &pre_cancel,
                None,
            ),
            Err(ExecError::Cancelled)
        ));

        // Duplicate mutant_id, line == 0, and missing discovered target fail closed.
        assert!(matches!(
            execute_mutants(
                &[descriptor(1, 5), descriptor(1, 6)],
                &graph,
                &timings,
                &targets,
                Path::new("/scratch/workspace"),
                &runner,
                &clock,
                &cfg,
                &CancellationToken::new(),
                None,
            ),
            Err(ExecError::IpcContract { .. })
        ));
        assert!(matches!(
            execute_mutants(
                &[descriptor(1, 0)],
                &graph,
                &timings,
                &targets,
                Path::new("/scratch/workspace"),
                &runner,
                &clock,
                &cfg,
                &CancellationToken::new(),
                None,
            ),
            Err(ExecError::IpcContract { .. })
        ));
        assert!(matches!(
            execute_mutants(
                &[descriptor(1, 5)],
                &graph,
                &timings,
                &BTreeMap::new(),
                Path::new("/scratch/workspace"),
                &runner,
                &clock,
                &cfg,
                &CancellationToken::new(),
                None,
            ),
            Err(ExecError::IpcContract { .. })
        ));

        // ExecutionBackend trait seam (name + execute_mutant + cancelled output).
        let backend = SingleBuildExecutionBackend::new(
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &clock,
            &cfg,
        );
        assert_eq!(backend.name(), "single_build_schemata");
        let outcome = backend
            .execute_mutant(
                &ExecutionRequest {
                    mutant_id: mid(1),
                    timeout_ms: 1_234,
                },
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(outcome.verdict, Verdict::Caught);

        // Runner returning out.cancelled == true maps to ExecError::Cancelled.
        let cancel_on_output = CancellationToken::new();
        // Trigger runner branch where out.cancelled is returned by passing uncancelled then checking inside mock?
        // Instead verify pre-cancelled backend call directly plus second mock call returning cancelled.
        assert!(matches!(
            backend.execute_mutant(
                &ExecutionRequest {
                    mutant_id: mid(1),
                    timeout_ms: 1_234,
                },
                &pre_cancel,
            ),
            Err(ExecError::Cancelled)
        ));
        // Second runner expectation: returns out.cancelled = true.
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
            Path::new("/scratch/workspace"),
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
                &cancel_on_output,
            ),
            Err(ExecError::Cancelled)
        ));
        // Consume second expectation on `runner`.
        let _ = backend
            .execute_mutant(
                &ExecutionRequest {
                    mutant_id: mid(1),
                    timeout_ms: 1_234,
                },
                &CancellationToken::new(),
            )
            .unwrap();
    }

    #[test]
    fn parallel_workers_mid_run_heartbeat_and_unified_prune_exec_metrics_series() {
        let t1 = key("demo::lib::demo::tests::t1");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2), mid(3), mid(4)],
            BTreeMap::from([(t1.clone(), BTreeSet::from([mid(1), mid(2), mid(3)]))]),
        );
        let timings = BTreeMap::from([(t1.clone(), timing(&t1, 10, 5_000))]);
        let targets = BTreeMap::from([(t1.clone(), discovered(&t1, "tests::t1"))]);

        // Synchronize two workers deterministically with a barrier + channel without std::thread::sleep.
        // While workers wait for the release signal, the 15 ms crossbeam_channel::tick fires
        // at least one periodic heartbeat before workers complete.
        let barrier = Arc::new(Barrier::new(2));
        let (entered_tx, entered_rx) = bounded::<()>(2);
        let (release_tx, release_rx) = bounded::<()>(2);
        let calls = Arc::new(AtomicUsize::new(0));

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
                let n = self.calls.fetch_add(1, Ordering::AcqRel);
                if n < 2 {
                    self.barrier.wait();
                    let _ = self.entered_tx.send(());
                    let _ = self.release_rx.recv();
                }
                let mutant = spec
                    .env_set
                    .iter()
                    .find(|(k, _)| k == &OsString::from(MUTANT_ID_ENV))
                    .unwrap()
                    .1
                    .to_string_lossy()
                    .into_owned();
                if mutant == "3" {
                    Ok(cmd_out(Some(0), b""))
                } else {
                    Ok(cmd_out(Some(1), b"killed"))
                }
            }
        }

        let runner = BarrierRunner {
            barrier,
            entered_tx,
            release_rx,
            calls,
        };

        // Release workers after waiting for a crossbeam timer (never std::thread::sleep).
        let releaser = std::thread::spawn(move || {
            let _ = entered_rx.recv();
            let _ = entered_rx.recv();
            let wait_tick = crossbeam_channel::after(Duration::from_millis(50));
            let _ = wait_tick.recv();
            let _ = release_tx.send(());
            let _ = release_tx.send(());
        });

        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let meter = provider.meter("turtles-exec");
        let prune_metrics = PruneMetrics::new(&meter);
        let exec_metrics = ExecMetrics::new(&meter);
        prune_metrics.record_unviable(2);

        let clock = FakeClock::new([0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100]);
        let cfg = MutantRunConfig {
            jobs: 2,
            heartbeat_interval: Duration::from_millis(15),
            run_id: "run-parallel".to_owned(),
            ..MutantRunConfig::default()
        };

        // Pass descriptors in reverse order to assert deterministic MutantId sorting.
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

        let mut rm = ResourceMetrics::default();
        reader.collect(&mut rm).unwrap();
        let mut verdict_series_count = 0usize;
        let mut status_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut active_worker_value: Option<u64> = None;

        for scope in rm.scope_metrics() {
            for metric in scope.metrics() {
                if metric.name() == "turtles.verdicts_total" {
                    verdict_series_count += 1;
                    if let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data() {
                        for dp in sum.data_points() {
                            for kv in dp.attributes() {
                                if kv.key.as_str() == "status" {
                                    status_counts
                                        .insert(kv.value.as_str().into_owned(), dp.value());
                                }
                            }
                        }
                    }
                }
                if metric.name() == "turtles.exec.active_workers"
                    && let AggregatedMetrics::U64(MetricData::Gauge(gauge)) = metric.data()
                {
                    for dp in gauge.data_points() {
                        active_worker_value = Some(dp.value());
                    }
                }
            }
        }

        // PruneMetrics + ExecMetrics share ONE unified counter series with zero conflicts.
        assert_eq!(verdict_series_count, 1);
        assert_eq!(status_counts.get("unviable"), Some(&2));
        assert_eq!(status_counts.get("caught"), Some(&2));
        assert_eq!(status_counts.get("missed"), Some(&1));
        assert_eq!(status_counts.get("no_coverage"), Some(&1));
        assert_eq!(active_worker_value, Some(0));
    }

    #[test]
    fn fatal_worker_error_cancels_siblings_and_preserves_ipc_error_over_cancelled() {
        let t1 = key("demo::lib::demo::tests::t1");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2)],
            BTreeMap::from([(t1.clone(), BTreeSet::from([mid(1), mid(2)]))]),
        );
        let timings = BTreeMap::from([(t1.clone(), timing(&t1, 10, 5_000))]);
        let targets = BTreeMap::from([(t1.clone(), discovered(&t1, "tests::t1"))]);

        let barrier = Arc::new(Barrier::new(2));

        struct FatalSiblingRunner {
            barrier: Arc<Barrier>,
        }

        impl BaselineCommandRunner for FatalSiblingRunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                self.barrier.wait();
                let mutant = spec
                    .env_set
                    .iter()
                    .find(|(k, _)| k == &OsString::from(MUTANT_ID_ENV))
                    .unwrap()
                    .1
                    .to_string_lossy()
                    .into_owned();
                if mutant == "1" {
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

        let runner = FatalSiblingRunner { barrier };
        let clock = FakeClock::new([0, 10, 20, 30]);
        let cfg = MutantRunConfig {
            jobs: 2,
            run_id: "run-fatal".to_owned(),
            ..MutantRunConfig::default()
        };

        let err = execute_mutants(
            &[descriptor(1, 10), descriptor(2, 20)],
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
        .unwrap_err();
        assert!(matches!(err, ExecError::IpcContract { .. }));
        assert!(err.to_string().contains("turtles-runtime:"));
    }

    #[test]
    fn record_fatal_error_prefers_originating_non_cancelled_error_unless_externally_cancelled() {
        // Sibling-induced Cancelled arrives before originating IpcContract -> upgrade to IpcContract.
        let mut slot = None;
        record_fatal_error(&mut slot, ExecError::Cancelled, false);
        record_fatal_error(
            &mut slot,
            ExecError::IpcContract {
                detail: "originating ipc".to_owned(),
            },
            false,
        );
        assert!(matches!(slot, Some(ExecError::IpcContract { .. })));

        // Sibling-induced Cancelled arrives before non-IPC fatal error (e.g. ScratchIo) -> upgrade.
        let mut slot = None;
        record_fatal_error(&mut slot, ExecError::Cancelled, false);
        record_fatal_error(
            &mut slot,
            ExecError::ScratchIo {
                path: "workspace/target".to_owned(),
                kind: std::io::ErrorKind::BrokenPipe,
            },
            false,
        );
        assert!(matches!(slot, Some(ExecError::ScratchIo { .. })));

        // Originating non-Cancelled error arrives first -> subsequent sibling Cancelled ignored.
        let mut slot = None;
        record_fatal_error(
            &mut slot,
            ExecError::IpcContract {
                detail: "first".to_owned(),
            },
            false,
        );
        record_fatal_error(&mut slot, ExecError::Cancelled, false);
        assert!(matches!(slot, Some(ExecError::IpcContract { .. })));

        // Repeated Cancelled errors remain Cancelled.
        let mut slot = None;
        record_fatal_error(&mut slot, ExecError::Cancelled, false);
        record_fatal_error(&mut slot, ExecError::Cancelled, false);
        assert!(matches!(slot, Some(ExecError::Cancelled)));

        // Caller's external cancel token triggered -> preserve Cancelled.
        let mut slot = None;
        record_fatal_error(&mut slot, ExecError::Cancelled, true);
        record_fatal_error(
            &mut slot,
            ExecError::IpcContract {
                detail: "after external cancel".to_owned(),
            },
            true,
        );
        assert!(matches!(slot, Some(ExecError::Cancelled)));
    }

    #[test]
    fn external_cancellation_mid_run_stops_workers_and_returns_cancelled() {
        let t1 = key("demo::lib::demo::tests::t1");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2)],
            BTreeMap::from([(t1.clone(), BTreeSet::from([mid(1), mid(2)]))]),
        );
        let timings = BTreeMap::from([(t1.clone(), timing(&t1, 10, 5_000))]);
        let targets = BTreeMap::from([(t1.clone(), discovered(&t1, "tests::t1"))]);

        let (started_tx, started_rx) = bounded::<()>(2);

        struct CancelWaitRunner {
            started_tx: crossbeam_channel::Sender<()>,
        }

        impl BaselineCommandRunner for CancelWaitRunner {
            fn run_command(
                &self,
                _spec: &IsolatedCommandSpec,
                cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                let _ = self.started_tx.send(());
                while !cancel.is_cancelled() {
                    std::thread::yield_now();
                }
                Ok(IsolatedCommandOutput {
                    cancelled: true,
                    ..cmd_out(None, b"")
                })
            }
        }

        let runner = CancelWaitRunner { started_tx };
        let clock = FakeClock::new([0, 10, 20, 30]);
        let cfg = MutantRunConfig {
            jobs: 2,
            heartbeat_interval: Duration::from_millis(10),
            run_id: "run-ext-cancel".to_owned(),
            ..MutantRunConfig::default()
        };
        let external_cancel = CancellationToken::new();
        let trigger_cancel = external_cancel.clone();
        let canceller = std::thread::spawn(move || {
            let _ = started_rx.recv();
            trigger_cancel.cancel();
        });

        let err = execute_mutants(
            &[descriptor(1, 10), descriptor(2, 20)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &clock,
            &cfg,
            &external_cancel,
            None,
        )
        .unwrap_err();
        canceller.join().unwrap();

        assert!(matches!(err, ExecError::Cancelled));
    }

    #[test]
    fn external_cancellation_propagates_immediately_under_15s_heartbeat_carry_ijwrc2e2() {
        let t1 = key("demo::lib::demo::tests::t1");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2)],
            BTreeMap::from([(t1.clone(), BTreeSet::from([mid(1), mid(2)]))]),
        );
        let timings = BTreeMap::from([(t1.clone(), timing(&t1, 10, 5_000))]);
        let targets = BTreeMap::from([(t1.clone(), discovered(&t1, "tests::t1"))]);

        let (started_tx, started_rx) = bounded::<()>(2);

        struct ImmediateCancelRunner {
            started_tx: crossbeam_channel::Sender<()>,
        }

        impl BaselineCommandRunner for ImmediateCancelRunner {
            fn run_command(
                &self,
                _spec: &IsolatedCommandSpec,
                cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                let _ = self.started_tx.send(());
                while !cancel.is_cancelled() {
                    std::thread::yield_now();
                }
                Ok(IsolatedCommandOutput {
                    cancelled: true,
                    ..cmd_out(None, b"")
                })
            }
        }

        let runner = ImmediateCancelRunner { started_tx };
        let clock = FakeClock::new([0, 10, 20, 30]);
        let cfg = MutantRunConfig {
            jobs: 2,
            heartbeat_interval: Duration::from_secs(DEFAULT_HEARTBEAT_INTERVAL_SECS),
            run_id: "run-carry-ijwrc2e2".to_owned(),
            ..MutantRunConfig::default()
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
            &clock,
            &cfg,
            &external_cancel,
            None,
        )
        .unwrap_err();
        canceller.join().unwrap();

        assert!(matches!(err, ExecError::Cancelled));
        assert!(
            wall.elapsed() < Duration::from_secs(1),
            "external cancel must stop workers immediately without waiting for 15s heartbeat, took {:?}",
            wall.elapsed()
        );
    }

    #[test]
    fn child_fault_metrics_record_timeout_output_cap_abort_oom_and_preserve_ipc_fail_closed() {
        let t1 = key("demo::lib::demo::tests::t1");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2), mid(3), mid(4), mid(5), mid(6)],
            BTreeMap::from([(
                t1.clone(),
                BTreeSet::from([mid(1), mid(2), mid(3), mid(4), mid(5), mid(6)]),
            )]),
        );
        let timings = BTreeMap::from([(t1.clone(), timing(&t1, 10, 500))]);
        let targets = BTreeMap::from([(t1.clone(), discovered(&t1, "tests::t1"))]);

        let mut runner = MockMutantCommandRunner::new();
        runner.expect_run_command().times(6).returning(|spec, _| {
            let mutant = spec
                .env_set
                .iter()
                .find(|(k, _)| k == &OsString::from(MUTANT_ID_ENV))
                .unwrap()
                .1
                .to_string_lossy()
                .into_owned();
            match mutant.as_str() {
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

        // Mutant 6: turtles-runtime: exit 101 must fail closed as IpcContract (never Caught / never fault metric).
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

        let mut rm = ResourceMetrics::default();
        reader.collect(&mut rm).unwrap();
        let mut fault_counts: BTreeMap<String, u64> = BTreeMap::new();
        for scope in rm.scope_metrics() {
            for metric in scope.metrics() {
                if metric.name() == "exec.child.fault_isolated_total"
                    && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
                {
                    for dp in sum.data_points() {
                        let mut fault_label = None;
                        let mut mech_label = None;
                        let mut os_label = None;
                        for kv in dp.attributes() {
                            match kv.key.as_str() {
                                "fault" => fault_label = Some(kv.value.as_str().into_owned()),
                                "termination_mechanism" => {
                                    mech_label = Some(kv.value.as_str().into_owned())
                                }
                                "os.type" => os_label = Some(kv.value.as_str().into_owned()),
                                other => panic!("unexpected fault metric label: {other}"),
                            }
                        }
                        assert_eq!(
                            mech_label.as_deref(),
                            Some(crate::termination_mechanism_label())
                        );
                        assert_eq!(os_label.as_deref(), Some(crate::os_type_label()));
                        fault_counts.insert(fault_label.expect("fault label"), dp.value());
                    }
                }
            }
        }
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

    fn make_test_cache_session(
        dir: &Path,
        ids: &[u32],
        metrics: Option<CacheMetrics>,
    ) -> VerdictCacheSession {
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let store = VerdictCacheStore::open(dir, &cache_rel, metrics).unwrap();
        let dummy = turtles_model::CacheKey::try_from("1".repeat(64)).unwrap();
        let mut file_hashes = BTreeMap::new();
        file_hashes.insert("src/lib.rs".to_owned(), dummy.clone());
        let env = CacheKeyEnvironment {
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: "0.1.0".to_owned(),
            rustc_version_verbose: "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            target_triple: "x86_64-unknown-linux-gnu".to_owned(),
            cargo_profile: "test".to_owned(),
            sorted_cargo_features: Vec::new(),
            encoded_rustflags_blake3: hash_effective_rustflags_values(
                "x86_64-unknown-linux-gnu",
                None,
                None,
                None,
                None,
            ),
            cargo_lock_blake3: dummy.clone(),
            source_snapshot: WorkspaceSourceSnapshot {
                combined_sources_blake3: dummy,
                workspace_file_hashes: file_hashes,
                sibling_file_hashes: BTreeMap::new(),
            },
            member_dir_prefixes: BTreeMap::from([("demo".to_owned(), String::new())]),
        };
        let shards = ids
            .iter()
            .map(|&id| (mid(id), CacheShardDescriptor::new("demo", "lib", "demo")))
            .collect();
        VerdictCacheSession::from_parts(store, env, shards)
    }

    #[test]
    fn execute_mutants_with_cache_serves_warm_hits_and_skips_non_cacheable_outcomes() {
        let ws = tempfile::tempdir().unwrap();
        let t1 = key("demo::lib::demo::tests::t1");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2), mid(3), mid(4)],
            BTreeMap::from([(t1.clone(), BTreeSet::from([mid(1), mid(2), mid(4)]))]),
        );
        let timings = BTreeMap::from([(t1.clone(), timing(&t1, 5, 500))]);
        let targets = BTreeMap::from([(t1.clone(), discovered(&t1, "tests::t1"))]);
        let cfg = MutantRunConfig {
            jobs: 1,
            run_id: "run-cache-unit".to_owned(),
            ..MutantRunConfig::default()
        };

        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let meter = provider.meter("turtles-exec");
        let exec_metrics = ExecMetrics::new(&meter);
        let cache_metrics = CacheMetrics::new(&meter);

        // Cold run: m1 Caught, m2 Missed, m3 NoCoverage (zero-reach), m4 Timeout (must NOT be cached).
        let mut cold_runner = MockMutantCommandRunner::new();
        cold_runner
            .expect_run_command()
            .times(3)
            .returning(|spec, _| {
                let id_str = spec
                    .env_set
                    .iter()
                    .find(|(k, _)| k == MUTANT_ID_ENV)
                    .map(|(_, v)| v.to_string_lossy().into_owned())
                    .unwrap();
                match id_str.as_str() {
                    "1" => Ok(cmd_out(Some(101), b"assertion failed")),
                    "2" => Ok(cmd_out(Some(0), b"")),
                    "4" => Ok(IsolatedCommandOutput {
                        timed_out: true,
                        ..cmd_out(None, b"")
                    }),
                    other => panic!("unexpected mutant id {other}"),
                }
            });

        let mut cold_session =
            make_test_cache_session(ws.path(), &[1, 2, 3, 4], Some(cache_metrics.clone()));
        let cold = execute_mutants_with_cache(
            &[
                descriptor(1, 10),
                descriptor(2, 20),
                descriptor(3, 30),
                descriptor(4, 40),
            ],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &cold_runner,
            &FakeClock::new([0, 10, 20, 30, 40, 50, 60, 70]),
            &cfg,
            &CancellationToken::new(),
            Some(&exec_metrics),
            Some(&mut cold_session),
        )
        .unwrap();
        assert_eq!(cold.cache_hits, 0);
        assert_eq!(cold.cache_misses, 4);
        assert_eq!(cold.total_test_invocations, 3);
        assert_eq!(cold.summary.caught, 1);
        assert_eq!(cold.summary.missed, 1);
        assert_eq!(cold.summary.no_coverage, 1);
        assert_eq!(cold.summary.timeout, 1);
        assert!(
            cold.outcomes
                .iter()
                .all(|o| !o.cached && o.cache_key.is_some())
        );

        // Warm run over m1, m2, m3 -> 100% cache hit, 0 test invocations, completion heartbeat emitted.
        let mut all_hit_runner = MockMutantCommandRunner::new();
        all_hit_runner.expect_run_command().times(0);
        let mut warm_session =
            make_test_cache_session(ws.path(), &[1, 2, 3, 4], Some(cache_metrics.clone()));
        let warm = execute_mutants_with_cache(
            &[descriptor(1, 10), descriptor(2, 20), descriptor(3, 30)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &all_hit_runner,
            &FakeClock::new([0, 5]),
            &cfg,
            &CancellationToken::new(),
            Some(&exec_metrics),
            Some(&mut warm_session),
        )
        .unwrap();
        assert_eq!(warm.cache_hits, 3);
        assert_eq!(warm.cache_misses, 0);
        assert_eq!(warm.total_test_invocations, 0);
        assert_eq!(warm.heartbeats_emitted, 1);
        assert!(
            warm.outcomes
                .iter()
                .all(|o| o.cached && o.cache_key.is_some())
        );
        assert_eq!(warm.outcomes[0].verdict, Verdict::Caught);
        assert_eq!(warm.outcomes[1].verdict, Verdict::Missed);
        assert_eq!(warm.outcomes[2].verdict, Verdict::NoCoverage);

        // Warm run for m4 (which timed out before) MUST miss and invoke the runner again.
        let mut retry_runner = MockMutantCommandRunner::new();
        retry_runner
            .expect_run_command()
            .times(1)
            .returning(|_, _| Ok(cmd_out(Some(101), b"now caught")));
        let mut retry_session =
            make_test_cache_session(ws.path(), &[1, 2, 3, 4], Some(cache_metrics.clone()));
        let retried = execute_mutants_with_cache(
            &[descriptor(4, 40)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &retry_runner,
            &FakeClock::new([0, 5, 10]),
            &cfg,
            &CancellationToken::new(),
            Some(&exec_metrics),
            Some(&mut retry_session),
        )
        .unwrap();
        assert_eq!(retried.cache_hits, 0);
        assert_eq!(retried.cache_misses, 1);
        assert_eq!(retried.outcomes[0].verdict, Verdict::Caught);

        // Runtime IPC exit 101 failure and cancelled runs must NOT persist to cache.
        let ipc_ws = tempfile::tempdir().unwrap();
        let mut ipc_runner = MockMutantCommandRunner::new();
        ipc_runner.expect_run_command().times(1).returning(|_, _| {
            Ok(cmd_out(
                Some(101),
                b"turtles-runtime: invalid TURTLES_MUTANT_ID\n",
            ))
        });
        let mut ipc_session = make_test_cache_session(ipc_ws.path(), &[1], None);
        let ipc_err = execute_mutants_with_cache(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &ipc_runner,
            &FakeClock::new([0, 5, 10]),
            &cfg,
            &CancellationToken::new(),
            None,
            Some(&mut ipc_session),
        )
        .unwrap_err();
        assert!(matches!(ipc_err, ExecError::IpcContract { .. }));
        let shard = CacheShardDescriptor::new("demo", "lib", "demo");
        assert!(
            ipc_session
                .store()
                .load_shard(&shard)
                .unwrap()
                .entries
                .is_empty()
        );

        let cancel_token = CancellationToken::new();
        let cancel_clone = cancel_token.clone();
        let mut cancel_runner = MockMutantCommandRunner::new();
        cancel_runner
            .expect_run_command()
            .times(1)
            .returning(move |_, _| {
                cancel_clone.cancel();
                Ok(cmd_out(Some(0), b""))
            });
        let cancel_err = execute_mutants_with_cache(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &cancel_runner,
            &FakeClock::new([0, 5, 10]),
            &cfg,
            &cancel_token,
            None,
            Some(&mut ipc_session),
        )
        .unwrap_err();
        assert!(matches!(cancel_err, ExecError::Cancelled));
        assert!(
            ipc_session
                .store()
                .load_shard(&shard)
                .unwrap()
                .entries
                .is_empty()
        );
    }

    #[test]
    fn execute_mutants_with_cache_and_sink_streams_all_paths_and_propagates_sink_errors() {
        use turtles_model::{OutcomeRecord, OutcomeSink, SchemaError, TurtlesError};

        struct RecordingSink {
            seen: Vec<OutcomeRecord>,
            flushes: usize,
            fail_on: Option<usize>,
        }

        impl OutcomeSink for RecordingSink {
            fn record_outcome(&mut self, record: &OutcomeRecord) -> Result<(), TurtlesError> {
                if self.fail_on == Some(self.seen.len()) {
                    return Err(TurtlesError::Schema(SchemaError::InvariantViolation {
                        detail: "synthetic sink write failure".to_owned(),
                    }));
                }
                self.seen.push(record.clone());
                Ok(())
            }

            fn flush(&mut self) -> Result<(), TurtlesError> {
                self.flushes += 1;
                Ok(())
            }
        }

        let t1 = key("demo::tests::t1");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2), mid(3)],
            BTreeMap::from([(t1.clone(), BTreeSet::from([mid(1), mid(2)]))]),
        );
        let timings = BTreeMap::from([(t1.clone(), timing(&t1, 10, 5_000))]);
        let targets = BTreeMap::from([(t1.clone(), discovered(&t1, "tests::t1"))]);
        let cfg = MutantRunConfig {
            jobs: 1,
            heartbeat_interval: Duration::from_secs(60),
            run_id: "sink-test".to_owned(),
            ..MutantRunConfig::default()
        };

        // 1. Cold run populates cache + streams zero-reach and worker completions.
        let ws = tempfile::tempdir().unwrap();
        let mut runner = MockMutantCommandRunner::new();
        runner
            .expect_run_command()
            .times(2)
            .returning(|_, _| Ok(cmd_out(Some(101), b"killed")));
        let mut session = make_test_cache_session(ws.path(), &[1, 2, 3], None);
        let mut sink = RecordingSink {
            seen: Vec::new(),
            flushes: 0,
            fail_on: None,
        };
        let cold = super::execute_mutants_with_cache_and_sink(
            &[descriptor(1, 10), descriptor(2, 20), descriptor(3, 30)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &FakeClock::new([0, 5, 10, 15, 20]),
            &cfg,
            &CancellationToken::new(),
            None,
            Some(&mut session),
            Some(&mut sink),
        )
        .unwrap();
        assert_eq!(cold.outcomes.len(), 3);
        assert_eq!(sink.seen.len(), 3);
        assert_eq!(sink.flushes, 3);

        // 2. Warm run streams cache hits through sink.
        let mut hit_runner = MockMutantCommandRunner::new();
        hit_runner.expect_run_command().times(0);
        let mut warm_session = make_test_cache_session(ws.path(), &[1, 2, 3], None);
        let mut warm_sink = RecordingSink {
            seen: Vec::new(),
            flushes: 0,
            fail_on: None,
        };
        let warm = super::execute_mutants_with_cache_and_sink(
            &[descriptor(1, 10), descriptor(3, 30)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &hit_runner,
            &FakeClock::new([0, 5]),
            &cfg,
            &CancellationToken::new(),
            None,
            Some(&mut warm_session),
            Some(&mut warm_sink),
        )
        .unwrap();
        assert_eq!(warm.cache_hits, 2);
        assert_eq!(warm_sink.seen.len(), 2);
        assert_eq!(warm_sink.flushes, 2);

        // 3. Sink error on worker completion fails closed cleanly.
        let mut err_runner = MockMutantCommandRunner::new();
        err_runner
            .expect_run_command()
            .times(1)
            .returning(|_, _| Ok(cmd_out(Some(101), b"killed")));
        let mut err_sink = RecordingSink {
            seen: Vec::new(),
            flushes: 0,
            fail_on: Some(0),
        };
        let err = super::execute_mutants_with_cache_and_sink(
            &[descriptor(1, 10)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &err_runner,
            &FakeClock::new([0, 5, 10]),
            &cfg,
            &CancellationToken::new(),
            None,
            None,
            Some(&mut err_sink),
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::Model(_)));
    }
}
