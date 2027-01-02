//! Isolated process-per-mutant execution engine over a `jobs`-bounded
//! `crossbeam-channel` worker pool with reach-filtered fastest-first test
//! scheduling, fail-fast stopping, native zero-reach `no_coverage` verdicts,
//! correlated OpenTelemetry spans/metrics, and periodic + completion
//! `turtles.exec.heartbeat` telemetry.

mod backend;
pub(crate) mod batch;
pub(crate) mod bisect;
mod pool;
mod prepare;
mod scheduler;
mod timeout_control;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Meter};
use turtles_model::{
    CanonicalTestKey, ExecutionMode, ExitCode, Fingerprint, MAX_BUILD_STDERR_BYTES,
    MAX_BUILD_STDOUT_BYTES, MutantId, OutcomeRecord, ReachGraph, ResolvedRunConfig,
    TestBaselineTiming, TimeoutMultiplier, Verdict, VerdictSummary, WeakMutationSummary,
    WorkspaceRelPath,
};

use crate::flake_diag::FlakeSuspect;
use crate::process::{ChildFaultKind, termination_mechanism_label};
use crate::{ExecError, os_type_label};

pub use backend::SingleBuildExecutionBackend;
pub use pool::{execute_mutants, execute_mutants_with_cache, execute_mutants_with_cache_and_sink};

/// Default periodic heartbeat interval for long-running mutant execution (15 seconds).
pub const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 15;

/// Default periodic progress reporting interval for interactive/CI stderr updates (5 seconds).
pub const DEFAULT_PROGRESS_INTERVAL_SECS: u64 = 5;

/// Snapshot of mutant execution progress emitted periodically and on completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressSnapshot {
    pub completed: u64,
    pub viable_total: u64,
    pub total: u64,
    pub unviable: u64,
    pub equivalent: u64,
    pub caught: u64,
    pub missed: u64,
    pub no_coverage: u64,
    pub timeout: u64,
    pub cached: u64,
    pub elapsed_ms: u64,
    pub is_final: bool,
}

/// Sink receiving periodic and completion [`ProgressSnapshot`] updates from the worker pool.
pub trait ProgressSink: Send + Sync {
    fn on_progress(&self, snapshot: &ProgressSnapshot);
}

fn default_jobs() -> usize {
    thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1)
        .max(1)
}

pub(super) const fn execution_mode_label(mode: ExecutionMode) -> &'static str {
    mode.as_str()
}

pub(super) const fn verdict_status_label(verdict: Verdict) -> &'static str {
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
    pub source_snippet: String,
    pub enclosing_item_path: String,
}

/// Execution-local weak-mutation pre-filter inputs collected from workspace rewriting
/// and baseline divergence IPC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WeakMutationPlan {
    pub enabled: bool,
    pub workspace_probed_sites: u64,
    pub probed_mutants: BTreeSet<MutantId>,
    pub diverged_mutants: BTreeSet<MutantId>,
    pub sink_initialized_tests: BTreeSet<CanonicalTestKey>,
    pub ipc_fallback_tests: BTreeSet<CanonicalTestKey>,
}

/// Execution-local configuration for isolated mutant execution.
#[derive(Clone)]
pub struct MutantRunConfig {
    pub jobs: usize,
    pub timeout_multiplier: TimeoutMultiplier,
    pub heartbeat_interval: Duration,
    pub progress_interval: Duration,
    pub progress_sink: Option<Arc<dyn ProgressSink>>,
    pub run_id: String,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
    pub execution_mode: ExecutionMode,
    pub unviable_mutants: u64,
    pub equivalent_mutants: u64,
    pub weak_mutation: WeakMutationPlan,
    pub worker_tmp_root: Option<PathBuf>,
}

impl fmt::Debug for MutantRunConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MutantRunConfig")
            .field("jobs", &self.jobs)
            .field("timeout_multiplier", &self.timeout_multiplier)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("progress_interval", &self.progress_interval)
            .field("has_progress_sink", &self.progress_sink.is_some())
            .field("run_id", &self.run_id)
            .field("max_stdout_bytes", &self.max_stdout_bytes)
            .field("max_stderr_bytes", &self.max_stderr_bytes)
            .field("execution_mode", &self.execution_mode)
            .field("unviable_mutants", &self.unviable_mutants)
            .field("equivalent_mutants", &self.equivalent_mutants)
            .field("weak_mutation", &self.weak_mutation)
            .field("has_worker_tmp_root", &self.worker_tmp_root.is_some())
            .finish()
    }
}

impl Default for MutantRunConfig {
    fn default() -> Self {
        Self {
            jobs: default_jobs(),
            timeout_multiplier: TimeoutMultiplier::default(),
            heartbeat_interval: Duration::from_secs(DEFAULT_HEARTBEAT_INTERVAL_SECS),
            progress_interval: Duration::from_secs(DEFAULT_PROGRESS_INTERVAL_SECS),
            progress_sink: None,
            run_id: String::new(),
            max_stdout_bytes: MAX_BUILD_STDOUT_BYTES,
            max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
            execution_mode: ExecutionMode::SingleBuildSchemata,
            unviable_mutants: 0,
            equivalent_mutants: 0,
            weak_mutation: WeakMutationPlan::default(),
            worker_tmp_root: None,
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
            timeout_multiplier: cfg.timeout_multiplier,
            heartbeat_interval: Duration::from_secs(DEFAULT_HEARTBEAT_INTERVAL_SECS),
            progress_interval: Duration::from_secs(DEFAULT_PROGRESS_INTERVAL_SECS),
            progress_sink: None,
            run_id: run_id.into(),
            max_stdout_bytes: MAX_BUILD_STDOUT_BYTES,
            max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
            execution_mode: ExecutionMode::SingleBuildSchemata,
            unviable_mutants: 0,
            equivalent_mutants: 0,
            weak_mutation: WeakMutationPlan::default(),
            worker_tmp_root: None,
        }
    }

    pub fn with_worker_tmp_root(mut self, worker_tmp_root: impl Into<PathBuf>) -> Self {
        self.worker_tmp_root = Some(worker_tmp_root.into());
        self
    }
}

/// Deterministic summary and ordered per-mutant verdicts produced by [`execute_mutants`].
#[derive(Debug, Clone, PartialEq)]
pub struct MutantExecutionOutcome {
    pub execution_mode: ExecutionMode,
    pub outcomes: Vec<OutcomeRecord>,
    pub summary: VerdictSummary,
    pub weak_mutation: WeakMutationSummary,
    pub exit_code: ExitCode,
    pub total_test_invocations: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub heartbeats_emitted: u64,
    pub tail_parallel_slots_peak: u64,
    pub duration_ms: u64,
    pub worker_tmp_confined: bool,
    pub flake_suspects: Vec<FlakeSuspect>,
}

/// Caller-injected OpenTelemetry metrics handle for mutant execution.
///
/// Registers `turtles.verdicts_total` with the exact same name, description, and default
/// unit as [`crate::PruneMetrics::new`] and `exec.scratch.confinement_rejected_total` with
/// the exact same name, description, and default unit as [`crate::ScratchMetrics::new`] so
/// handles share conflict-free OTel counter series on the `"turtles-exec"` meter.
#[derive(Debug, Clone)]
pub struct ExecMetrics {
    verdicts_total: Counter<u64>,
    active_workers: Gauge<u64>,
    child_faults_isolated: Counter<u64>,
    confinement_rejected_total: Counter<u64>,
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
        let confinement_rejected_total = meter
            .u64_counter("exec.scratch.confinement_rejected_total")
            .with_description("Total scratch entries rejected for symlink or reparse confinement")
            .build();
        Self {
            verdicts_total,
            active_workers,
            child_faults_isolated,
            confinement_rejected_total,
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

    pub fn record_confinement_rejected(&self) {
        self.confinement_rejected_total
            .add(1, &[KeyValue::new("os.type", os_type_label())]);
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

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(super) mod test_support {
    use std::collections::{BTreeMap, VecDeque};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, Weak};
    use std::time::Duration;

    use opentelemetry_sdk::error::OTelSdkResult;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
    use opentelemetry_sdk::metrics::reader::MetricReader;
    use opentelemetry_sdk::metrics::{InstrumentKind, ManualReader, Pipeline, Temporality};
    use turtles_model::{
        CanonicalTestKey, ExecutionMode, Fingerprint, MutantId, TestBaselineTiming,
        WorkspaceRelPath,
    };

    use super::MutantDescriptor;
    use crate::baseline::{BaselineCommandRunner, Clock, DiscoveredBaselineTest};
    use crate::cache::{
        CACHE_FORMAT_VERSION, CacheKeyEnvironment, CacheMetrics, CacheShardDescriptor,
        VerdictCacheSession, VerdictCacheStore, WorkspaceSourceSnapshot,
        empty_mirrored_sibling_assets_blake3, hash_effective_rustflags_values,
    };
    use crate::ipc::MUTANT_ID_ENV;
    use crate::process::{IsolatedCommandOutput, IsolatedCommandSpec};
    use crate::{CancellationToken, ExecError};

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

    pub(super) struct FakeClock {
        ticks: Mutex<VecDeque<u64>>,
        fallback: AtomicU64,
    }

    impl FakeClock {
        pub(super) fn new(values: impl IntoIterator<Item = u64>) -> Self {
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
    pub(super) struct TestManualReader(Arc<ManualReader>);

    impl TestManualReader {
        pub(super) fn new() -> Self {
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

    pub(super) fn mid(raw: u32) -> MutantId {
        MutantId::try_from(raw).unwrap()
    }

    pub(super) fn key(raw: &str) -> CanonicalTestKey {
        CanonicalTestKey::try_from(raw).unwrap()
    }

    pub(super) fn fp(digit: u8) -> Fingerprint {
        let ch = char::from(b'a' + (digit % 6));
        Fingerprint::try_from(ch.to_string().repeat(64)).unwrap()
    }

    pub(super) fn descriptor(id: u32, line: u32) -> MutantDescriptor {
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
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: format!("fn_{id}"),
        }
    }

    pub(super) fn discovered(
        test_key: &CanonicalTestKey,
        test_name: &str,
    ) -> DiscoveredBaselineTest {
        DiscoveredBaselineTest {
            key: test_key.clone(),
            package_name: "demo".to_owned(),
            executable: PathBuf::from("/scratch/target/debug/deps/demo-test"),
            member_dir: PathBuf::from("/scratch/workspace"),
            test_name: test_name.to_owned(),
        }
    }

    pub(super) fn timing(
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

    pub(super) fn cmd_out(exit_code: Option<i32>, stderr: &[u8]) -> IsolatedCommandOutput {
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

    pub(super) fn mutant_id_from_spec(spec: &IsolatedCommandSpec) -> String {
        spec.env_set
            .iter()
            .find(|(k, _)| k == &OsString::from(MUTANT_ID_ENV))
            .unwrap()
            .1
            .to_string_lossy()
            .into_owned()
    }

    pub(super) type SingleTestFixture = (
        CanonicalTestKey,
        turtles_model::ReachGraph,
        BTreeMap<CanonicalTestKey, TestBaselineTiming>,
        BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    );

    pub(super) fn single_test_fixture(
        active_ids: &[u32],
        reaching_ids: &[u32],
        baseline_ms: u64,
        timeout_ms: u64,
    ) -> SingleTestFixture {
        let t1 = key("demo::lib::demo::tests::t1");
        let active: Vec<MutantId> = active_ids.iter().copied().map(mid).collect();
        let reaching: std::collections::BTreeSet<MutantId> =
            reaching_ids.iter().copied().map(mid).collect();
        let graph = turtles_model::ReachGraph::from_active_and_hits(
            &active,
            BTreeMap::from([(t1.clone(), reaching)]),
        );
        let timings = BTreeMap::from([(t1.clone(), timing(&t1, baseline_ms, timeout_ms))]);
        let targets = BTreeMap::from([(t1.clone(), discovered(&t1, "tests::t1"))]);
        (t1, graph, timings, targets)
    }

    pub(super) fn run_cfg(jobs: usize, run_id: &str) -> super::MutantRunConfig {
        super::MutantRunConfig {
            jobs,
            run_id: run_id.to_owned(),
            ..super::MutantRunConfig::default()
        }
    }

    pub(super) struct CancelWaitRunner {
        pub(super) started_tx: crossbeam_channel::Sender<()>,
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

    pub(super) fn make_test_cache_session(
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
            all_features: false,
            no_default_features: false,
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
                category_digests: crate::SourceCategoryDigests::default(),
            },
            member_dir_prefixes: BTreeMap::from([("demo".to_owned(), String::new())]),
            build_packages: Vec::new(),
            test_packages: Vec::new(),
            test_workspace: false,
            exclude_files: Vec::new(),
            include_re: Vec::new(),
            exclude_re: Vec::new(),
            test_filters: Vec::new(),
            exclude_tests: Vec::new(),
            operators: Vec::new(),
            exclude_operators: Vec::new(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            weak_mutation_enabled: true,
            test_targets: Vec::new(),
            test_lib: false,
            manifest_path: None,
            mirrored_sibling_assets_blake3: empty_mirrored_sibling_assets_blake3(),
        };
        let shards = ids
            .iter()
            .map(|&id| (mid(id), CacheShardDescriptor::new("demo", "lib", "demo")))
            .collect();
        VerdictCacheSession::from_parts(store, env, shards)
    }

    pub(super) fn collect_verdict_and_worker_metrics(
        reader: &TestManualReader,
    ) -> (usize, BTreeMap<String, u64>, Option<u64>) {
        let mut rm = ResourceMetrics::default();
        reader.collect(&mut rm).unwrap();
        let mut verdict_series_count = 0usize;
        let mut status_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut active_worker_value: Option<u64> = None;

        for metric in rm.scope_metrics().flat_map(|s| s.metrics()) {
            if metric.name() == "turtles.verdicts_total" {
                verdict_series_count += 1;
                record_status_sum(metric.data(), &mut status_counts);
            }
            if metric.name() == "turtles.exec.active_workers"
                && let AggregatedMetrics::U64(MetricData::Gauge(gauge)) = metric.data()
            {
                active_worker_value = gauge.data_points().last().map(|dp| dp.value());
            }
        }
        (verdict_series_count, status_counts, active_worker_value)
    }

    fn record_status_sum(data: &AggregatedMetrics, out: &mut BTreeMap<String, u64>) {
        let AggregatedMetrics::U64(MetricData::Sum(sum)) = data else {
            return;
        };
        for dp in sum.data_points() {
            if let Some(kv) = dp.attributes().find(|kv| kv.key.as_str() == "status") {
                out.insert(kv.value.as_str().into_owned(), dp.value());
            }
        }
    }

    pub(super) fn collect_fault_metrics(reader: &TestManualReader) -> BTreeMap<String, u64> {
        let mut rm = ResourceMetrics::default();
        reader.collect(&mut rm).unwrap();
        let mut fault_counts: BTreeMap<String, u64> = BTreeMap::new();
        for metric in rm.scope_metrics().flat_map(|s| s.metrics()) {
            if metric.name() == "exec.child.fault_isolated_total"
                && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
            {
                for dp in sum.data_points() {
                    let fault = extract_and_validate_fault_label(dp.attributes());
                    fault_counts.insert(fault, dp.value());
                }
            }
        }
        fault_counts
    }

    fn extract_and_validate_fault_label<'a>(
        attrs: impl Iterator<Item = &'a opentelemetry::KeyValue>,
    ) -> String {
        let mut fault_label = None;
        let mut mech_label = None;
        let mut os_label = None;
        for kv in attrs {
            match kv.key.as_str() {
                "fault" => fault_label = Some(kv.value.as_str().into_owned()),
                "termination_mechanism" => mech_label = Some(kv.value.as_str().into_owned()),
                "os.type" => os_label = Some(kv.value.as_str().into_owned()),
                other => panic!("unexpected fault metric label: {other}"),
            }
        }
        assert_eq!(
            mech_label.as_deref(),
            Some(crate::termination_mechanism_label())
        );
        assert_eq!(os_label.as_deref(), Some(crate::os_type_label()));
        fault_label.expect("fault label")
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsString;
    use std::path::Path;
    use std::time::Duration;

    use turtles_model::{
        CliConfigOverrides, ExecutionMode, ExitCode, MAX_BUILD_STDERR_BYTES,
        MAX_BUILD_STDOUT_BYTES, ReachGraph, ResolvedRunConfig, TimeoutMultiplier, Verdict,
    };

    use super::test_support::{
        FakeClock, MockMutantCommandRunner, cmd_out, descriptor, discovered, key, mid, run_cfg,
        timing,
    };
    use super::{
        DEFAULT_HEARTBEAT_INTERVAL_SECS, MutantRunConfig, execute_mutants, order_reaching_tests,
        verdict_status_label,
    };
    use crate::ipc::{MUTANT_ID_ENV, REACH_OUT_ENV, STRIPPED_OTEL_ENV_VARS};
    use crate::{CancellationToken, ExecError};

    #[test]
    fn config_defaults_and_verdict_labels_match_contract() {
        let default_cfg = MutantRunConfig::default();
        assert!(default_cfg.jobs >= 1);
        assert_eq!(default_cfg.timeout_multiplier, TimeoutMultiplier::default());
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

        let custom_mult = TimeoutMultiplier::try_from(3.5).unwrap();
        let resolved = ResolvedRunConfig::resolve(
            None,
            &CliConfigOverrides {
                jobs: Some(3),
                timeout_multiplier: Some(custom_mult),
                ..CliConfigOverrides::default()
            },
        )
        .unwrap();
        let from_cfg = MutantRunConfig::from_run_config(&resolved, "run-abc")
            .with_worker_tmp_root("/tmp/secret-host-path/worker-tmp");
        assert_eq!(from_cfg.jobs, 3);
        assert_eq!(from_cfg.timeout_multiplier, custom_mult);
        assert_eq!(from_cfg.run_id, "run-abc");
        assert!(from_cfg.worker_tmp_root.is_some());
        let debug_str = format!("{from_cfg:?}");
        assert!(debug_str.contains("has_worker_tmp_root: true"));
        assert!(!debug_str.contains("secret-host-path"));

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
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2)],
            BTreeMap::from([
                (t_fast.clone(), BTreeSet::from([mid(1)])),
                (t_slow.clone(), BTreeSet::from([mid(1)])),
            ]),
        );
        let timings = BTreeMap::from([
            (t_fast.clone(), timing(&t_fast, 5, 5_000)),
            (t_slow.clone(), timing(&t_slow, 90, 5_000)),
        ]);
        let targets = BTreeMap::from([
            (t_fast.clone(), discovered(&t_fast, "tests::fast_killer")),
            (
                t_slow.clone(),
                discovered(&t_slow, "tests::slow_never_called"),
            ),
        ]);

        let mut runner = MockMutantCommandRunner::new();
        runner
            .expect_run_command()
            .times(1)
            .withf(|spec, _| {
                spec.args
                    == vec![
                        OsString::from("--exact"),
                        OsString::from("tests::fast_killer"),
                    ]
                    && spec
                        .env_set
                        .contains(&(OsString::from(MUTANT_ID_ENV), OsString::from("1")))
                    && spec
                        .env_set
                        .iter()
                        .any(|(k, _)| k == &OsString::from("CARGO_MANIFEST_DIR"))
                    && spec
                        .env_set
                        .contains(&(OsString::from("CARGO_PKG_NAME"), OsString::from("demo")))
                    && spec.env_remove.contains(&OsString::from(REACH_OUT_ENV))
                    && STRIPPED_OTEL_ENV_VARS
                        .iter()
                        .all(|v| spec.env_remove.contains(&OsString::from(*v)))
            })
            .returning(|_, _| {
                Ok(cmd_out(
                    Some(101),
                    b"thread 'tests::fast_killer' panicked at 'assertion failed'\n",
                ))
            });

        let clock = FakeClock::new([100, 110, 115, 130, 140]);
        let cfg = run_cfg(1, "run-fast");
        let res = execute_mutants(
            &[descriptor(2, 20), descriptor(1, 10)],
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

        assert_eq!(res.total_test_invocations, 1);
        assert_eq!(res.heartbeats_emitted, 1);
        assert_eq!(res.summary.caught, 1);
        assert_eq!(res.summary.no_coverage, 1);
        assert_eq!(res.exit_code, ExitCode::MissedMutant);
        assert_eq!(res.outcomes.len(), 2);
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
    fn progress_sink_emits_deterministic_periodic_updates_via_fake_clock() {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        use turtles_model::{OutcomeRecord, OutcomeSink, TurtlesError};

        use super::{ProgressSink, ProgressSnapshot, execute_mutants_with_cache_and_sink};
        use crate::Clock;

        struct StepClock(Arc<AtomicU64>);
        impl Clock for StepClock {
            fn now_ms(&self) -> u64 {
                self.0.load(Ordering::Acquire)
            }
        }

        struct RecordingProgress(Mutex<Vec<ProgressSnapshot>>);

        impl ProgressSink for RecordingProgress {
            fn on_progress(&self, snapshot: &ProgressSnapshot) {
                self.0.lock().unwrap().push(*snapshot);
            }
        }

        // Advances the deterministic clock strictly on the coordinator thread right before
        // `maybe_emit_periodic_progress` runs, eliminating any worker-thread scheduling race.
        struct ClockAdvancingSink {
            now: Arc<AtomicU64>,
            seen: AtomicUsize,
        }

        impl OutcomeSink for ClockAdvancingSink {
            fn record_outcome(&mut self, _record: &OutcomeRecord) -> Result<(), TurtlesError> {
                let idx = self.seen.fetch_add(1, Ordering::AcqRel);
                let next_ms = match idx {
                    0 => 6_000,  // >= 5_000 -> emit periodic #1 (completed = 1)
                    1 => 7_000,  // < 6_000 + 5_000 -> skip
                    _ => 12_000, // >= 6_000 + 5_000 -> emit periodic #2 (completed = 3)
                };
                self.now.store(next_ms, Ordering::Release);
                Ok(())
            }

            fn flush(&mut self) -> Result<(), TurtlesError> {
                Ok(())
            }
        }

        let t1 = key("demo::lib::demo::tests::t1");
        let graph = ReachGraph::from_active_and_hits(
            &[mid(1), mid(2), mid(3)],
            BTreeMap::from([(t1.clone(), BTreeSet::from([mid(1), mid(2), mid(3)]))]),
        );
        let timings = BTreeMap::from([(t1.clone(), timing(&t1, 5, 5_000))]);
        let targets = BTreeMap::from([(t1.clone(), discovered(&t1, "tests::t1"))]);

        let now = Arc::new(AtomicU64::new(0));
        let mut runner = MockMutantCommandRunner::new();
        runner
            .expect_run_command()
            .times(3)
            .returning(|_, _| Ok(cmd_out(Some(101), b"assertion failed")));

        let progress_sink = Arc::new(RecordingProgress(Mutex::new(Vec::new())));
        let mut outcome_sink = ClockAdvancingSink {
            now: Arc::clone(&now),
            seen: AtomicUsize::new(0),
        };
        let clock = StepClock(Arc::clone(&now));
        let cfg = MutantRunConfig {
            jobs: 1,
            progress_interval: Duration::from_secs(5),
            progress_sink: Some(progress_sink.clone()),
            run_id: "run-progress-clock".to_owned(),
            unviable_mutants: 2,
            equivalent_mutants: 1,
            ..MutantRunConfig::default()
        };

        let res = execute_mutants_with_cache_and_sink(
            &[descriptor(1, 10), descriptor(2, 20), descriptor(3, 30)],
            &graph,
            &timings,
            &targets,
            Path::new("/scratch/workspace"),
            &runner,
            &clock,
            &cfg,
            &CancellationToken::new(),
            None,
            None,
            Some(&mut outcome_sink),
        )
        .unwrap();
        assert_eq!(res.summary.caught, 3);

        let snapshots = progress_sink.0.lock().unwrap().clone();
        assert_eq!(
            snapshots.len(),
            3,
            "expected 2 periodic updates + 1 final update, got {snapshots:?}"
        );
        assert!(!snapshots[0].is_final);
        assert_eq!(snapshots[0].completed, 1);
        assert_eq!(snapshots[0].viable_total, 3);
        assert_eq!(snapshots[0].unviable, 2);
        assert_eq!(snapshots[0].equivalent, 1);
        assert_eq!(snapshots[0].total, 6);
        assert_eq!(snapshots[0].caught, 1);
        assert_eq!(snapshots[0].elapsed_ms, 6_000);

        assert!(!snapshots[1].is_final);
        assert_eq!(snapshots[1].completed, 3);
        assert_eq!(snapshots[1].viable_total, 3);
        assert_eq!(snapshots[1].total, 6);
        assert_eq!(snapshots[1].elapsed_ms, 12_000);

        assert!(snapshots[2].is_final);
        assert_eq!(snapshots[2].completed, 3);
        assert_eq!(snapshots[2].viable_total, 3);
        assert_eq!(snapshots[2].unviable, 2);
        assert_eq!(snapshots[2].equivalent, 1);
        assert_eq!(snapshots[2].total, 6);
        assert_eq!(snapshots[2].caught, 3);
        assert_eq!(snapshots[2].elapsed_ms, 12_000);
    }
}
