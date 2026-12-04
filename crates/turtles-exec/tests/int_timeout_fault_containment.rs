use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{
    InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
};
use turtles_exec::{
    BaselineRunConfig, CancellationToken, Clock, DEFAULT_HEARTBEAT_INTERVAL_SECS, DiscoverOptions,
    ExecError, ExecMetrics, MutantDescriptor, MutantRunConfig, ProcessBaselineCommandRunner,
    ProcessCargoBuildRunner, PruneConfig, ScratchOptions, SystemClock, discover_workspace,
    execute_mutants, prepare_scratch, prune_and_build_workspace, run_baseline_with_targets,
    termination_mechanism_label,
};
use turtles_model::{
    AttributionSpan, ExitCode, Fingerprint, MutantId, MutantSpanKind, PruneResplicer,
    RespliceResult, TimeoutMultiplier, TurtlesError, Verdict, WorkspaceAttributionMap,
    WorkspaceRelPath,
};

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

fn cargo_bin() -> PathBuf {
    env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"))
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write fixture file");
}

fn mid(raw: u32) -> MutantId {
    MutantId::try_from(raw).unwrap()
}

fn rel(raw: &str) -> WorkspaceRelPath {
    WorkspaceRelPath::try_from(raw).unwrap()
}

fn fp(seed: u8) -> Fingerprint {
    let ch = char::from(b'a' + (seed % 6));
    Fingerprint::try_from(ch.to_string().repeat(64)).unwrap()
}

fn desc(id: u32, line: u32) -> MutantDescriptor {
    MutantDescriptor {
        mutant_id: mid(id),
        fingerprint: fp(id as u8),
        file: rel("src/lib.rs"),
        line,
        column: Some(1),
        end_line: Some(line),
        end_column: Some(5),
        operator: "bool".to_owned(),
        replacement: "false".to_owned(),
    }
}

struct NoopResplicer(WorkspaceAttributionMap, Vec<MutantId>);

impl PruneResplicer for NoopResplicer {
    fn resplice_disabled(
        &mut self,
        _disabled_ids: &BTreeSet<MutantId>,
    ) -> Result<RespliceResult, TurtlesError> {
        Ok(RespliceResult {
            updated_files: vec![],
            active_mutant_ids: self.1.clone(),
            attribution_map: self.0.clone(),
        })
    }
}

fn build_fixture_workspace(
    ws_root: &Path,
    max_mutant_id: u32,
    active_ids: Vec<MutantId>,
    attr_map: WorkspaceAttributionMap,
) -> (
    turtles_exec::TargetWorkspace,
    turtles_exec::ScratchWorkspace,
    turtles_exec::PruneBuildOutcome,
) {
    let workspace = discover_workspace(
        ws_root,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
        },
    )
    .expect("discover fixture workspace");
    let scratch =
        prepare_scratch(&workspace, &ScratchOptions::default(), None).expect("prepare scratch");
    scratch
        .inject_runtime(&workspace, max_mutant_id)
        .expect("inject runtime");

    let mut resplicer = NoopResplicer(attr_map.clone(), active_ids.clone());
    let prune = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        attr_map,
        active_ids,
        &ProcessCargoBuildRunner,
        &PruneConfig {
            cargo_path: Some(cargo_bin()),
            offline: true,
            build_timeout: Duration::from_secs(120),
            ..PruneConfig::default()
        },
        &CancellationToken::new(),
        None,
    )
    .expect("single-build prune");

    (workspace, scratch, prune)
}

fn wait_for_marker(path: &Path, timeout: Duration) -> bool {
    let (_tx, rx) = mpsc::channel::<()>();
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let slice = Duration::from_millis(10).min(deadline.saturating_duration_since(now));
        let _ = rx.recv_timeout(slice);
    }
    true
}

#[test]
fn per_test_baseline_relative_timeout_scales_floor_and_above_floor_with_fake_and_system_clock() {
    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ws");

    write_file(
        &ws_root.join("Cargo.toml"),
        r#"[package]
name = "timeout_scaling"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        r#"pub fn fast_flag() -> bool {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => false,
        _ => true,
    }
}

pub fn slow_flag() -> bool {
    __turtles_runtime::record_reach(2);
    match __turtles_runtime::active_mutant() {
        2 => false,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn a_fast_floor() {
        if !super::fast_flag() {
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
        }
    }

    #[test]
    fn b_slow_scaled() {
        let (_tx, rx) = mpsc::channel::<()>();
        // Baseline runs ~350ms so 2.0x multiplier scales to >= 700ms (> 500ms floor).
        let _ = rx.recv_timeout(Duration::from_millis(350));
        if !super::slow_flag() {
            // Mutant adds 220ms (~570ms total): exceeds 500ms floor but stays within >=700ms scaled budget.
            let _ = rx.recv_timeout(Duration::from_millis(220));
            panic!("caught within baseline-scaled budget");
        }
    }
}
"#,
    );

    let mut attr_map = WorkspaceAttributionMap::new();
    attr_map.insert(
        rel("src/lib.rs"),
        vec![
            AttributionSpan {
                start_byte: 10,
                end_byte: 50,
                kind: MutantSpanKind::NodeWrapper(vec![mid(1)]),
            },
            AttributionSpan {
                start_byte: 60,
                end_byte: 100,
                kind: MutantSpanKind::NodeWrapper(vec![mid(2)]),
            },
        ],
    );

    let (workspace, scratch, prune) =
        build_fixture_workspace(&ws_root, 2, vec![mid(1), mid(2)], attr_map);

    let baseline_cfg = BaselineRunConfig {
        timeout_multiplier: TimeoutMultiplier::try_from(2.0).unwrap(),
        min_timeout_ms: 500,
        jobs: 1,
        ..BaselineRunConfig::default()
    };

    // 1. FakeClock verifies exact deterministic floor-clamped (5ms -> 500ms) and
    //    scaled-above-floor (400ms * 2.0 = 800ms > 500ms) timeout math.
    let fake_clock = FakeClock::new([0, 10, 15, 20, 420, 430]);
    let fake_baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        2,
        &ProcessBaselineCommandRunner,
        &fake_clock,
        &baseline_cfg,
        &CancellationToken::new(),
    )
    .expect("fake-clock baseline must pass");

    let fast_key = fake_baseline
        .outcome
        .active_tests
        .iter()
        .find(|k| k.as_str().ends_with("a_fast_floor"))
        .expect("a_fast_floor key")
        .clone();
    let slow_key = fake_baseline
        .outcome
        .active_tests
        .iter()
        .find(|k| k.as_str().ends_with("b_slow_scaled"))
        .expect("b_slow_scaled key")
        .clone();

    assert_eq!(
        fake_baseline.outcome.timings[&fast_key].baseline_duration_ms,
        5
    );
    assert_eq!(
        fake_baseline.outcome.timings[&fast_key].timeout_limit_ms,
        500
    );
    assert_eq!(
        fake_baseline.outcome.timings[&slow_key].baseline_duration_ms,
        400
    );
    assert_eq!(
        fake_baseline.outcome.timings[&slow_key].timeout_limit_ms,
        800
    );

    // 2. SystemClock measures real baseline durations and executes both mutants:
    //    mutant 1 hangs and hits the 500ms floor (Timeout);
    //    mutant 2 takes ~570ms (above 500ms floor, within >=700ms scaled budget) and is Caught.
    fs::remove_dir_all(scratch.workspace_root().parent().unwrap().join("reach"))
        .expect("clear reach dir between FakeClock and SystemClock baseline passes");
    let sys_clock = SystemClock::new();
    let real_baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        2,
        &ProcessBaselineCommandRunner,
        &sys_clock,
        &baseline_cfg,
        &CancellationToken::new(),
    )
    .expect("system-clock baseline must pass");

    assert_eq!(
        real_baseline.outcome.timings[&fast_key].timeout_limit_ms,
        500
    );
    assert!(
        real_baseline.outcome.timings[&slow_key].timeout_limit_ms >= 700,
        "expected scaled timeout >= 700ms for ~350ms baseline at 2.0x, got {}ms",
        real_baseline.outcome.timings[&slow_key].timeout_limit_ms
    );

    let res = execute_mutants(
        &[desc(1, 3), desc(2, 11)],
        &real_baseline.outcome.reach_graph,
        &real_baseline.outcome.timings,
        &real_baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &sys_clock,
        &MutantRunConfig {
            jobs: 1,
            run_id: "int-timeout-scale".to_owned(),
            ..MutantRunConfig::default()
        },
        &CancellationToken::new(),
        None,
    )
    .expect("mutant execution must succeed");

    assert_eq!(res.outcomes[0].mutant_id, Some(mid(1)));
    assert_eq!(res.outcomes[0].verdict, Verdict::Timeout);
    assert!(!res.outcomes[0].cached);
    assert_eq!(res.outcomes[1].mutant_id, Some(mid(2)));
    assert_eq!(res.outcomes[1].verdict, Verdict::Caught);
    assert_eq!(res.outcomes[1].killing_test, Some(slow_key));
    assert_eq!(res.exit_code, ExitCode::Timeout);
}

#[test]
fn immediate_external_cancellation_reaps_grandchild_under_15s_heartbeat_carry_ijwrc2e2() {
    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ws");
    let state_dir = tempfile::tempdir().unwrap();
    let lock_path = state_dir.path().join("grandchild.lock");
    let ready_path = state_dir.path().join("grandchild.ready");
    let lock_lit = lock_path.to_string_lossy().replace('\\', "/");
    let ready_lit = ready_path.to_string_lossy().replace('\\', "/");

    write_file(
        &ws_root.join("Cargo.toml"),
        r#"[package]
name = "cancel_grandchild"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        &format!(
            r#"pub fn stop_now() -> bool {{
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {{
        1 => false,
        _ => true,
    }}
}}

#[cfg(test)]
mod tests {{
    use std::fs::{{self, OpenOptions}};
    use std::process::{{Command, Stdio}};
    use std::sync::mpsc;

    #[test]
    fn hang_with_locking_grandchild() {{
        if std::env::var_os("TURTLES_INT_GC_HOLD").is_some() {{
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open({lock_lit:?})
                .expect("open lock file");
            file.lock().expect("lock grandchild file");
            fs::write({ready_lit:?}, "ready").expect("write ready marker");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
            drop(file);
            return;
        }}

        if !super::stop_now() {{
            let exe = std::env::current_exe().expect("current exe");
            let _gc = Command::new(exe)
                .args(["--exact", "tests::hang_with_locking_grandchild", "--nocapture"])
                .env("TURTLES_INT_GC_HOLD", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn grandchild");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
        }}
    }}
}}
"#
        ),
    );

    let mut attr_map = WorkspaceAttributionMap::new();
    attr_map.insert(
        rel("src/lib.rs"),
        vec![AttributionSpan {
            start_byte: 10,
            end_byte: 50,
            kind: MutantSpanKind::NodeWrapper(vec![mid(1)]),
        }],
    );

    let (workspace, scratch, prune) = build_fixture_workspace(&ws_root, 1, vec![mid(1)], attr_map);

    let clock = SystemClock::new();
    let baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        1,
        &ProcessBaselineCommandRunner,
        &clock,
        &BaselineRunConfig {
            min_timeout_ms: 30_000,
            jobs: 1,
            ..BaselineRunConfig::default()
        },
        &CancellationToken::new(),
    )
    .expect("baseline must pass");

    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-exec");
    let metrics = ExecMetrics::new(&meter);

    let external_cancel = CancellationToken::new();
    let trigger = external_cancel.clone();
    let ready_watch = ready_path.clone();
    let lock_watch = lock_path.clone();
    let (canceled_at_tx, canceled_at_rx) = mpsc::channel::<Instant>();

    let watcher = thread::spawn(move || {
        assert!(
            wait_for_marker(&ready_watch, Duration::from_secs(15)),
            "timed out waiting for grandchild lock readiness marker"
        );
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_watch)
            .expect("open lock file while grandchild is running");
        assert!(
            probe.try_lock().is_err(),
            "grandchild must actively hold exclusive lock before cancellation"
        );
        drop(probe);
        let _ = canceled_at_tx.send(Instant::now());
        trigger.cancel();
    });

    let err = execute_mutants(
        &[desc(1, 3)],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig {
            jobs: 1,
            heartbeat_interval: Duration::from_secs(DEFAULT_HEARTBEAT_INTERVAL_SECS),
            run_id: "int-cancel-15s".to_owned(),
            ..MutantRunConfig::default()
        },
        &external_cancel,
        Some(&metrics),
    )
    .unwrap_err();
    watcher.join().unwrap();

    let canceled_at = canceled_at_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let teardown_elapsed = canceled_at.elapsed();

    assert!(matches!(err, ExecError::Cancelled));
    assert!(
        teardown_elapsed < Duration::from_secs(3),
        "CARRY: cry-ijwrc2e2 cancellation must reap grandchild well under 15s heartbeat, took {teardown_elapsed:?}"
    );

    let after = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open lock file after cancellation");
    after
        .try_lock()
        .expect("grandchild must be reaped so exclusive lock is released immediately");

    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).unwrap();
    let mut active_workers = None;
    for scope in rm.scope_metrics() {
        for metric in scope.metrics() {
            if metric.name() == "turtles.exec.active_workers"
                && let AggregatedMetrics::U64(MetricData::Gauge(gauge)) = metric.data()
            {
                for dp in gauge.data_points() {
                    active_workers = Some(dp.value());
                }
            }
        }
    }
    assert_eq!(active_workers, Some(0));
}

#[test]
fn contains_hang_grandchild_abort_and_safe_oom_faults_and_records_metrics() {
    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ws");
    let state_dir = tempfile::tempdir().unwrap();
    let lock_path = state_dir.path().join("hang.lock");
    let ready_path = state_dir.path().join("hang.ready");
    let lock_lit = lock_path.to_string_lossy().replace('\\', "/");
    let ready_lit = ready_path.to_string_lossy().replace('\\', "/");

    write_file(
        &ws_root.join("Cargo.toml"),
        r#"[package]
name = "fault_containment"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        &format!(
            r#"pub fn hang_ok() -> bool {{
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {{
        1 => false,
        _ => true,
    }}
}}

pub fn abort_ok() -> bool {{
    __turtles_runtime::record_reach(2);
    match __turtles_runtime::active_mutant() {{
        2 => false,
        _ => true,
    }}
}}

pub fn oom_handle_ok() -> bool {{
    __turtles_runtime::record_reach(3);
    match __turtles_runtime::active_mutant() {{
        3 => false,
        _ => true,
    }}
}}

pub fn oom_capacity_ok() -> bool {{
    __turtles_runtime::record_reach(4);
    match __turtles_runtime::active_mutant() {{
        4 => false,
        _ => true,
    }}
}}

#[cfg(test)]
mod tests {{
    use std::fs::{{self, OpenOptions}};
    use std::process::{{Command, Stdio}};
    use std::sync::mpsc;

    #[test]
    fn t_hang_grandchild() {{
        if std::env::var_os("TURTLES_FAULT_GC_HOLD").is_some() {{
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open({lock_lit:?})
                .expect("open hang lock file");
            file.lock().expect("lock hang grandchild");
            fs::write({ready_lit:?}, "ready").expect("write hang ready marker");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
            drop(file);
            return;
        }}
        if !super::hang_ok() {{
            let exe = std::env::current_exe().expect("current exe");
            let _gc = Command::new(exe)
                .args(["--exact", "tests::t_hang_grandchild", "--nocapture"])
                .env("TURTLES_FAULT_GC_HOLD", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn hang grandchild");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
        }}
    }}

    #[test]
    fn t_abort() {{
        if !super::abort_ok() {{
            std::process::abort();
        }}
    }}

    #[test]
    fn t_oom_handle_alloc_error() {{
        if !super::oom_handle_ok() {{
            let layout = std::alloc::Layout::from_size_align(1usize << 60, 8).unwrap();
            std::alloc::handle_alloc_error(layout);
        }}
    }}

    #[test]
    fn t_oom_capacity_overflow() {{
        if !super::oom_capacity_ok() {{
            let v: Vec<u8> = Vec::with_capacity(usize::MAX);
            std::hint::black_box(v);
        }}
    }}
}}
"#
        ),
    );

    let mut attr_map = WorkspaceAttributionMap::new();
    attr_map.insert(
        rel("src/lib.rs"),
        (1..=4)
            .map(|id| AttributionSpan {
                start_byte: (id as usize) * 20,
                end_byte: (id as usize) * 20 + 15,
                kind: MutantSpanKind::NodeWrapper(vec![mid(id)]),
            })
            .collect(),
    );

    let (workspace, scratch, prune) =
        build_fixture_workspace(&ws_root, 4, vec![mid(1), mid(2), mid(3), mid(4)], attr_map);

    let clock = SystemClock::new();
    let baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        4,
        &ProcessBaselineCommandRunner,
        &clock,
        &BaselineRunConfig {
            timeout_multiplier: TimeoutMultiplier::try_from(2.0).unwrap(),
            min_timeout_ms: 500,
            jobs: 2,
            ..BaselineRunConfig::default()
        },
        &CancellationToken::new(),
    )
    .expect("baseline must pass");

    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-exec");
    let metrics = ExecMetrics::new(&meter);

    let exec_out = execute_mutants(
        &[desc(1, 3), desc(2, 11), desc(3, 19), desc(4, 27)],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig {
            jobs: 2,
            run_id: "int-fault-contain".to_owned(),
            ..MutantRunConfig::default()
        },
        &CancellationToken::new(),
        Some(&metrics),
    )
    .expect("all child faults must be contained without crashing runner");

    assert_eq!(exec_out.outcomes[0].verdict, Verdict::Timeout);
    assert!(!exec_out.outcomes[0].cached);
    assert_eq!(exec_out.outcomes[0].killing_test, None);

    for idx in [1, 2, 3] {
        assert_eq!(exec_out.outcomes[idx].verdict, Verdict::Caught);
        assert!(exec_out.outcomes[idx].killing_test.is_some());
    }
    assert_eq!(exec_out.exit_code, ExitCode::Timeout);

    // Grandchild started and was reaped cleanly on timeout.
    assert!(
        ready_path.exists(),
        "hang grandchild must have started and acquired lock before timeout"
    );
    let after = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open hang lock file after timeout");
    after
        .try_lock()
        .expect("timed-out grandchild must be reaped so exclusive lock is released immediately");

    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).unwrap();
    let mut fault_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut active_workers = None;
    for scope in rm.scope_metrics() {
        for metric in scope.metrics() {
            if metric.name() == "exec.child.fault_isolated_total"
                && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
            {
                for dp in sum.data_points() {
                    let mut fault = None;
                    let mut mech = None;
                    for kv in dp.attributes() {
                        match kv.key.as_str() {
                            "fault" => fault = Some(kv.value.as_str().into_owned()),
                            "termination_mechanism" => mech = Some(kv.value.as_str().into_owned()),
                            _ => {}
                        }
                    }
                    assert_eq!(mech.as_deref(), Some(termination_mechanism_label()));
                    fault_counts.insert(fault.expect("fault label"), dp.value());
                }
            }
            if metric.name() == "turtles.exec.active_workers"
                && let AggregatedMetrics::U64(MetricData::Gauge(gauge)) = metric.data()
            {
                for dp in gauge.data_points() {
                    active_workers = Some(dp.value());
                }
            }
        }
    }

    assert_eq!(fault_counts.get("timeout"), Some(&1));
    assert_eq!(fault_counts.get("abort"), Some(&1));
    assert_eq!(fault_counts.get("oom"), Some(&2));
    assert_eq!(active_workers, Some(0));
}
