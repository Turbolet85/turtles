mod common;

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use common::{TestManualReader, build_fixture_workspace, fp, mid, rel, write_file};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use turtles_exec::{
    BaselineRunConfig, CACHE_FORMAT_VERSION, CacheKeyEnvironment, CacheShardDescriptor,
    CancellationToken, Clock, DEFAULT_HEARTBEAT_INTERVAL_SECS, ExecError, ExecMetrics,
    MutantDescriptor, MutantRunConfig, ProcessBaselineCommandRunner, SourceCategoryDigests,
    SystemClock, VerdictCacheSession, VerdictCacheStore, WorkspaceSourceSnapshot, execute_mutants,
    execute_mutants_with_cache, hash_effective_rustflags_values, run_baseline_with_targets,
    termination_mechanism_label,
};
use turtles_model::{
    AttributionSpan, CacheKey, ExitCode, MutantSpanKind, TimeoutMultiplier, Verdict,
    WorkspaceAttributionMap, WorkspaceRelPath,
};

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
        source_snippet: "true".to_owned(),
        enclosing_item_path: format!("fn_{id}"),
    }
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
    let timeout_reason = res.outcomes[0]
        .status_reason
        .as_deref()
        .expect("timeout outcome must carry non-opaque status_reason");
    assert!(timeout_reason.starts_with("timeout_budget_exceeded:"));
    assert!(timeout_reason.contains("baseline_ms="));
    assert!(timeout_reason.contains("timeout_limit_ms=500"));
    assert!(timeout_reason.contains(&format!("mechanism={}", termination_mechanism_label())));
    assert!(timeout_reason.contains("cached=false"));
    assert!(timeout_reason.contains("a_fast_floor"));
    assert_eq!(res.outcomes[1].mutant_id, Some(mid(2)));
    assert_eq!(res.outcomes[1].verdict, Verdict::Caught);
    assert_eq!(res.outcomes[1].killing_test, Some(slow_key));
    assert_eq!(res.outcomes[1].status_reason, None);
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

#[test]
fn warm_and_cold_uncached_timeout_mutants_run_in_parallel_at_single_timeout_scale() {
    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ws");
    let state_dir = tempfile::tempdir().unwrap();
    let lock_path = state_dir.path().join("parallel-timeout-gc.lock");
    let lock_lit = lock_path.to_string_lossy().replace('\\', "/");

    write_file(
        &ws_root.join("Cargo.toml"),
        r#"[package]
name = "parallel_timeout_scale"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        &format!(
            r#"pub fn hang_one() -> bool {{
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {{
        1 => false,
        _ => true,
    }}
}}

pub fn hang_two() -> bool {{
    __turtles_runtime::record_reach(2);
    match __turtles_runtime::active_mutant() {{
        2 => false,
        _ => true,
    }}
}}

pub fn hang_three() -> bool {{
    __turtles_runtime::record_reach(3);
    match __turtles_runtime::active_mutant() {{
        3 => false,
        _ => true,
    }}
}}

pub fn hang_four() -> bool {{
    __turtles_runtime::record_reach(4);
    match __turtles_runtime::active_mutant() {{
        4 => false,
        _ => true,
    }}
}}

pub fn caught_val() -> i32 {{
    __turtles_runtime::record_reach(5);
    match __turtles_runtime::active_mutant() {{
        5 => 99,
        _ => 1,
    }}
}}

pub fn missed_val() -> i32 {{
    __turtles_runtime::record_reach(6);
    match __turtles_runtime::active_mutant() {{
        6 => 2,
        _ => 1,
    }}
}}

#[cfg(test)]
mod tests {{
    use std::fs::OpenOptions;
    use std::process::{{Command, Stdio}};
    use std::sync::mpsc;

    fn exercise_all(strict_caught: bool) {{
        if std::env::var_os("TURTLES_PAR_GC_HOLD").is_some() {{
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open({lock_lit:?})
                .expect("open grandchild lock");
            file.lock().expect("lock grandchild");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
            drop(file);
            return;
        }}
        if !super::hang_one() {{
            let exe = std::env::current_exe().expect("current exe");
            let _gc = Command::new(exe)
                .args(["--exact", "tests::t_00", "--nocapture"])
                .env("TURTLES_PAR_GC_HOLD", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn grandchild");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
        }}
        if !super::hang_two() || !super::hang_three() || !super::hang_four() {{
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
        }}
        let c = super::caught_val();
        if strict_caught {{
            assert_eq!(c, 1);
        }}
        assert!(super::missed_val() > 0);
    }}

    #[test] fn t_00() {{ exercise_all(true); }}
    #[test] fn t_01() {{ exercise_all(false); }}
    #[test] fn t_02() {{ exercise_all(false); }}
    #[test] fn t_03() {{ exercise_all(false); }}
    #[test] fn t_04() {{ exercise_all(false); }}
    #[test] fn t_05() {{ exercise_all(false); }}
    #[test] fn t_06() {{ exercise_all(false); }}
    #[test] fn t_07() {{ exercise_all(false); }}
}}
"#
        ),
    );

    let mut attr_map = WorkspaceAttributionMap::new();
    attr_map.insert(
        rel("src/lib.rs"),
        (1..=6)
            .map(|id| AttributionSpan {
                start_byte: (id as usize) * 20,
                end_byte: (id as usize) * 20 + 15,
                kind: MutantSpanKind::NodeWrapper(vec![mid(id)]),
            })
            .collect(),
    );

    let active_ids: Vec<_> = (1..=6).map(mid).collect();
    let (workspace, scratch, prune) = build_fixture_workspace(&ws_root, 6, active_ids, attr_map);

    let clock = SystemClock::new();
    let mult = TimeoutMultiplier::try_from(2.0).unwrap();
    let min_timeout_ms = 500;
    let baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        6,
        &ProcessBaselineCommandRunner,
        &clock,
        &BaselineRunConfig {
            timeout_multiplier: mult,
            min_timeout_ms,
            jobs: 4,
            ..BaselineRunConfig::default()
        },
        &CancellationToken::new(),
    )
    .expect("baseline must pass");

    assert_eq!(baseline.outcome.active_tests.len(), 8);
    for id in 1..=6 {
        assert_eq!(
            baseline.outcome.reach_graph.tests_for_mutant(mid(id)).len(),
            8,
            "mutant {id} must be reached by all 8 tests"
        );
    }

    let make_cache_session = || {
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let store = VerdictCacheStore::open(state_dir.path(), &cache_rel, None).unwrap();
        let dummy = CacheKey::try_from("2".repeat(64)).unwrap();
        let mut file_hashes = BTreeMap::new();
        file_hashes.insert("src/lib.rs".to_owned(), dummy.clone());
        let env = CacheKeyEnvironment {
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: "0.3.0".to_owned(),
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
                category_digests: SourceCategoryDigests::default(),
            },
            member_dir_prefixes: BTreeMap::from([(
                "parallel_timeout_scale".to_owned(),
                String::new(),
            )]),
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
            execution_mode: turtles_model::ExecutionMode::SingleBuildSchemata,
            weak_mutation_enabled: true,
            test_targets: Vec::new(),
            test_lib: false,
            manifest_path: None,
            mirrored_sibling_assets_blake3: turtles_exec::empty_mirrored_sibling_assets_blake3(),
        };
        let shards = (1..=6)
            .map(|id| {
                (
                    mid(id),
                    CacheShardDescriptor::new(
                        "parallel_timeout_scale",
                        "lib",
                        "parallel_timeout_scale",
                    ),
                )
            })
            .collect();
        VerdictCacheSession::from_parts(store, env, shards)
    };

    let descriptors: Vec<_> = (1..=6).map(|id| desc(id, id * 8)).collect();
    let run_cfg = MutantRunConfig {
        jobs: 8,
        timeout_multiplier: mult,
        run_id: "int-parallel-timeout-scale".to_owned(),
        ..MutantRunConfig::default()
    };

    // 1. Cold run: 4 timeout mutants + 1 caught + 1 missed all complete concurrently near
    //    single-timeout scale (batch 500ms + fallback 500ms = ~1s), well under serial 4 * 1s
    //    and legacy 8 * 500ms + 500ms = 4.5s.
    let mut cold_session = make_cache_session();
    let cold_start = Instant::now();
    let cold = execute_mutants_with_cache(
        &descriptors,
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &run_cfg,
        &CancellationToken::new(),
        None,
        Some(&mut cold_session),
    )
    .expect("cold execution must succeed");
    let cold_elapsed = cold_start.elapsed();

    assert_eq!(cold.cache_hits, 0);
    assert_eq!(cold.cache_misses, 6);
    assert_eq!(cold.summary.timeout, 4);
    assert_eq!(cold.summary.caught, 1);
    assert_eq!(cold.summary.missed, 1);
    assert_eq!(cold.exit_code, ExitCode::MissedMutant);
    for id in 1..=4 {
        let rec = &cold.outcomes[(id - 1) as usize];
        assert_eq!(rec.mutant_id, Some(mid(id)));
        assert_eq!(rec.verdict, Verdict::Timeout);
        assert!(!rec.cached);
        assert_eq!(rec.killing_test, None);
    }
    assert_eq!(cold.outcomes[4].verdict, Verdict::Caught);
    assert!(
        cold.outcomes[4]
            .killing_test
            .as_ref()
            .unwrap()
            .as_str()
            .ends_with("t_00")
    );
    assert_eq!(cold.outcomes[5].verdict, Verdict::Missed);
    assert!(
        cold_elapsed < Duration::from_millis(3_500),
        "cold parallel 4-timeout run exceeded single-timeout scale (serial=4s, legacy=4.5s): took {cold_elapsed:?}"
    );
    assert_grandchild_lock_released(&lock_path, "cold timeout");

    // 2. Warm-cache re-run: caught & missed hit cache (2 hits); only the 4 uncached timeout
    //    mutants remain and execute concurrently across 4 parallel workers.
    let mut warm_session = make_cache_session();
    let warm_start = Instant::now();
    let warm = execute_mutants_with_cache(
        &descriptors,
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &run_cfg,
        &CancellationToken::new(),
        None,
        Some(&mut warm_session),
    )
    .expect("warm execution must succeed");
    let warm_elapsed = warm_start.elapsed();

    assert_eq!(warm.cache_hits, 2);
    assert_eq!(warm.cache_misses, 4);
    assert_eq!(warm.summary.timeout, 4);
    assert_eq!(warm.summary.caught, 1);
    assert_eq!(warm.summary.missed, 1);
    assert_eq!(warm.exit_code, ExitCode::MissedMutant);
    assert!(warm.outcomes[4].cached);
    assert!(warm.outcomes[5].cached);
    for id in 1..=4 {
        assert_eq!(warm.outcomes[(id - 1) as usize].verdict, Verdict::Timeout);
        assert!(!warm.outcomes[(id - 1) as usize].cached);
    }
    assert!(
        warm_elapsed < Duration::from_millis(3_500),
        "warm parallel 4-timeout run exceeded single-timeout scale (serial=4s, legacy=4.5s): took {warm_elapsed:?}"
    );
    assert_grandchild_lock_released(&lock_path, "warm timeout");
}

#[test]
fn index_advancing_helper_zero_fn_value_dispatches_single_test_fail_fast_and_single_timeout() {
    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ws");
    let state_dir = tempfile::tempdir().unwrap();

    write_file(
        &ws_root.join("Cargo.toml"),
        r#"[package]
name = "index_helper_timeout_ctrl"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        r#"pub fn advance_cursor(n: usize) -> usize {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => 0,
        _ => n + 1,
    }
}

pub fn skip_token(n: usize) -> Option<usize> {
    __turtles_runtime::record_reach(2);
    match __turtles_runtime::active_mutant() {
        2 => ::core::option::Option::Some(0),
        _ => Some(n + 1),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn a_fast_direct_unit() {
        assert_eq!(super::advance_cursor(0), 1);
    }

    #[test]
    fn b_caller_loop_advance() {
        let (_tx, rx) = mpsc::channel::<()>();
        let _ = rx.recv_timeout(Duration::from_millis(20));
        let mut i = 0usize;
        while i < 4 {
            i += super::advance_cursor(0);
        }
        assert_eq!(i, 4);
    }

    #[test]
    fn c_skip_fast_pass() {
        let _ = super::skip_token(0);
    }

    #[test]
    fn d_skip_loop_hang() {
        let (_tx, rx) = mpsc::channel::<()>();
        let _ = rx.recv_timeout(Duration::from_millis(20));
        let mut i = 0usize;
        while i < 4 {
            i += super::skip_token(0).unwrap_or(4);
        }
        assert_eq!(i, 4);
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

    const MIN_TIMEOUT_MS: u64 = if cfg!(windows) { 2_500 } else { 500 };
    const MAX_COLD_ELAPSED_MS: u64 = if cfg!(windows) { 8_000 } else { 2_000 };

    let clock = SystemClock::new();
    let baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        2,
        &ProcessBaselineCommandRunner,
        &clock,
        &BaselineRunConfig {
            timeout_multiplier: TimeoutMultiplier::try_from(2.0).unwrap(),
            min_timeout_ms: MIN_TIMEOUT_MS,
            jobs: 1,
            ..BaselineRunConfig::default()
        },
        &CancellationToken::new(),
    )
    .expect("baseline must pass");

    let mut advance_desc = desc(1, 1);
    advance_desc.operator = "fn".to_owned();
    advance_desc.replacement = "0".to_owned();
    advance_desc.enclosing_item_path = "advance_cursor".to_owned();

    let mut skip_desc = desc(2, 9);
    skip_desc.operator = "fn".to_owned();
    skip_desc.replacement = "::core::option::Option::Some(0)".to_owned();
    skip_desc.enclosing_item_path = "skip_token".to_owned();

    let make_cache_session = || {
        let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let store = VerdictCacheStore::open(state_dir.path(), &cache_rel, None).unwrap();
        let dummy = CacheKey::try_from("3".repeat(64)).unwrap();
        let mut file_hashes = BTreeMap::new();
        file_hashes.insert("src/lib.rs".to_owned(), dummy.clone());
        let env = CacheKeyEnvironment {
            cache_format_version: CACHE_FORMAT_VERSION,
            turtles_version: "0.5.0".to_owned(),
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
                category_digests: SourceCategoryDigests::default(),
            },
            member_dir_prefixes: BTreeMap::from([(
                "index_helper_timeout_ctrl".to_owned(),
                String::new(),
            )]),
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
            execution_mode: turtles_model::ExecutionMode::SingleBuildSchemata,
            weak_mutation_enabled: true,
            test_targets: Vec::new(),
            test_lib: false,
            manifest_path: None,
            mirrored_sibling_assets_blake3: turtles_exec::empty_mirrored_sibling_assets_blake3(),
        };
        let shards = (1..=2)
            .map(|id| {
                (
                    mid(id),
                    CacheShardDescriptor::new(
                        "index_helper_timeout_ctrl",
                        "lib",
                        "index_helper_timeout_ctrl",
                    ),
                )
            })
            .collect();
        VerdictCacheSession::from_parts(store, env, shards)
    };

    let run_cfg = MutantRunConfig {
        jobs: 1,
        timeout_multiplier: TimeoutMultiplier::try_from(2.0).unwrap(),
        run_id: "int-index-helper-timeout".to_owned(),
        ..MutantRunConfig::default()
    };

    // Cold run:
    // - mutant 1 (`advance_cursor -> 0`): caught in 1 single-test spawn by `a_fast_direct_unit` with zero batch timeout stall.
    // - mutant 2 (`skip_token -> Some(0)`): runs `c_skip_fast_pass` (pass) + `d_skip_loop_hang` (1x timeout) = 2 spawns (not 3).
    let mut cold_session = make_cache_session();
    let cold_started = Instant::now();
    let cold = execute_mutants_with_cache(
        &[advance_desc.clone(), skip_desc.clone()],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &run_cfg,
        &CancellationToken::new(),
        None,
        Some(&mut cold_session),
    )
    .expect("cold execution must succeed");
    let cold_elapsed = cold_started.elapsed();

    assert_eq!(
        cold.total_test_invocations, 3,
        "1 spawn for advance_cursor + 2 single-test spawns for skip_token (no batch+fallback)"
    );
    assert_eq!(cold.outcomes[0].verdict, Verdict::Caught);
    assert!(
        cold.outcomes[0]
            .killing_test
            .as_ref()
            .unwrap()
            .as_str()
            .ends_with("a_fast_direct_unit")
    );
    assert_eq!(cold.outcomes[0].status_reason, None);

    assert_eq!(cold.outcomes[1].verdict, Verdict::Timeout);
    assert!(!cold.outcomes[1].cached);
    let skip_reason = cold.outcomes[1]
        .status_reason
        .as_deref()
        .expect("index helper timeout must emit non-opaque status_reason");
    assert!(skip_reason.starts_with("index_helper_fn_value_zero:"));
    assert!(skip_reason.contains("baseline_ms="));
    assert!(skip_reason.contains(&format!("timeout_limit_ms={MIN_TIMEOUT_MS}")));
    assert!(skip_reason.contains(&format!("mechanism={}", termination_mechanism_label())));
    assert!(skip_reason.contains("cached=false"));
    assert!(skip_reason.contains("d_skip_loop_hang"));
    assert!(
        cold_elapsed < Duration::from_millis(MAX_COLD_ELAPSED_MS),
        "single-test fail-fast + 1x timeout must finish well under 2x+2x batch-fallback cost, took {cold_elapsed:?}"
    );

    // Warm rerun: mutant 1 hits cache; mutant 2 remains uncached and re-executes with non-opaque status_reason.
    let mut warm_session = make_cache_session();
    let warm = execute_mutants_with_cache(
        &[advance_desc, skip_desc],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &run_cfg,
        &CancellationToken::new(),
        None,
        Some(&mut warm_session),
    )
    .expect("warm execution must succeed");
    assert_eq!(warm.cache_hits, 1);
    assert_eq!(warm.cache_misses, 1);
    assert!(warm.outcomes[0].cached);
    assert!(!warm.outcomes[1].cached);
    assert_eq!(warm.outcomes[1].verdict, Verdict::Timeout);
    assert!(
        warm.outcomes[1]
            .status_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("index_helper_fn_value_zero:"))
    );
}

fn assert_grandchild_lock_released(lock_path: &std::path::Path, label: &str) {
    if !lock_path.exists() {
        return;
    }
    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_path)
        .unwrap_or_else(|e| panic!("open grandchild lock after {label}: {e}"));
    // Process-group SIGKILL is delivered asynchronously to reparented grandchildren, so allow a
    // brief kernel fd-teardown window under heavy instrumentation load; an unkilled grandchild
    // blocks forever on its channel and never releases the lock.
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match probe.try_lock() {
            Ok(()) => return,
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                panic!("grandchild process tree must be reaped after {label}: {err:?}");
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn subreaper_reaps_detached_setsid_children_under_concurrent_jobs_without_affecting_siblings() {
    use std::ffi::OsString;
    use turtles_exec::{
        IsolatedCommandSpec, LibtestEarlyStopPolicy, SubreaperTeardownStatus,
        reap_owned_subreaper_descendants, run_isolated_command_with_early_stop,
    };

    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ws");
    let state_dir = tempfile::tempdir().unwrap();
    let to_lock = state_dir.path().join("timeout-setsid.lock");
    let to_ready = state_dir.path().join("timeout-setsid.ready");
    let cancel_lock = state_dir.path().join("cancel-setsid.lock");
    let cancel_ready = state_dir.path().join("cancel-setsid.ready");
    let early_lock = state_dir.path().join("early-setsid.lock");
    let early_ready = state_dir.path().join("early-setsid.ready");
    let daemon_lock = state_dir.path().join("daemon-setsid.lock");
    let daemon_ready = state_dir.path().join("daemon-setsid.ready");

    write_file(
        &ws_root.join("Cargo.toml"),
        r#"[package]
name = "subreaper_setsid_fx"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        r#"pub fn hang_timeout() -> bool {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => false,
        _ => true,
    }
}

pub fn sibling_ok() -> bool {
    __turtles_runtime::record_reach(2);
    match __turtles_runtime::active_mutant() {
        2 => false,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    fn hold_lock_forever(lock_path: &str, ready_path: &str) {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .expect("open lock file");
        file.lock().expect("acquire exclusive lock");
        fs::write(ready_path, "ready").expect("write ready marker");
        let (_tx, rx) = mpsc::channel::<()>();
        let _ = rx.recv();
        drop(file);
    }

    fn spawn_setsid_locker(test_fn: &str, lock_path: &str, ready_path: &str) {
        let exe = std::env::current_exe().expect("current test exe");
        let _ = Command::new("setsid")
            .arg("-f")
            .arg(exe)
            .args(["--exact", test_fn, "--nocapture"])
            .env("TURTLES_SETSID_HOLD", "1")
            .env("TURTLES_SETSID_LOCK", lock_path)
            .env("TURTLES_SETSID_READY", ready_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn setsid -f detached child");
    }

    #[test]
    fn t_detached_setsid_timeout() {
        if std::env::var_os("TURTLES_SETSID_HOLD").is_some() {
            let lock = std::env::var("TURTLES_SETSID_LOCK").expect("lock env");
            let ready = std::env::var("TURTLES_SETSID_READY").expect("ready env");
            hold_lock_forever(&lock, &ready);
            return;
        }
        if !super::hang_timeout() {
            let lock = std::env::var("TURTLES_SETSID_LOCK").expect("lock env");
            let ready = std::env::var("TURTLES_SETSID_READY").expect("ready env");
            spawn_setsid_locker("tests::t_detached_setsid_timeout", &lock, &ready);
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
        }
    }

    #[test]
    fn t_sibling_passes() {
        std::thread::sleep(Duration::from_millis(120));
        assert!(super::sibling_ok());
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

    let clock = SystemClock::new();
    let baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        2,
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

    // 1. Timeout under concurrent --jobs 2 with detached setsid grandchild holding lock.
    let timeout_runner = EnvInjectRunner {
        lock: to_lock.clone(),
        ready: to_ready.clone(),
    };
    let res = execute_mutants(
        &[desc(1, 3), desc(2, 11)],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &timeout_runner,
        &clock,
        &MutantRunConfig {
            jobs: 2,
            run_id: "int-subreaper-timeout".to_owned(),
            ..MutantRunConfig::default()
        },
        &CancellationToken::new(),
        Some(&metrics),
    )
    .expect("concurrent timeout run must succeed");
    assert_eq!(res.outcomes[0].verdict, Verdict::Timeout);
    assert_eq!(res.outcomes[1].verdict, Verdict::Caught);
    assert!(
        to_ready.exists(),
        "detached timeout child must acquire lock"
    );
    assert_grandchild_lock_released(&to_lock, "concurrent timeout setsid");

    // 2. Cancellation with detached setsid grandchild holding lock.
    let cancel_token = CancellationToken::new();
    let trigger = cancel_token.clone();
    let watch_ready = cancel_ready.clone();
    let watcher = thread::spawn(move || {
        assert!(
            wait_for_marker(&watch_ready, Duration::from_secs(10)),
            "detached cancel child never acquired lock"
        );
        trigger.cancel();
    });
    let cancel_runner = EnvInjectRunner {
        lock: cancel_lock.clone(),
        ready: cancel_ready.clone(),
    };
    let cancel_err = execute_mutants(
        &[desc(1, 3)],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &cancel_runner,
        &clock,
        &MutantRunConfig {
            jobs: 1,
            run_id: "int-subreaper-cancel".to_owned(),
            ..MutantRunConfig::default()
        },
        &cancel_token,
        Some(&metrics),
    )
    .unwrap_err();
    watcher.join().unwrap();
    assert!(matches!(cancel_err, ExecError::Cancelled));
    assert_grandchild_lock_released(&cancel_lock, "cancel setsid");

    // 3. Early-stop teardown with detached setsid grandchild holding lock.
    let early_script = format!(
        "setsid -f python3 -c \"import fcntl, time; f = open(r'{}', 'w'); fcntl.flock(f, fcntl.LOCK_EX); open(r'{}', 'w').write('ready'); time.sleep(30)\"; echo 'running 2 tests'; echo 'test tests::fast_fail ... FAILED'; sleep 30",
        early_lock.display(),
        early_ready.display(),
    );
    let early_spec = IsolatedCommandSpec {
        program: OsString::from("sh"),
        args: vec![OsString::from("-c"), OsString::from(early_script)],
        current_dir: state_dir.path().to_path_buf(),
        env_set: Vec::new(),
        env_remove: Vec::new(),
        timeout: Duration::from_secs(10),
        max_stdout_bytes: 16 * 1024,
        max_stderr_bytes: 16 * 1024,
    };
    let early_policy = LibtestEarlyStopPolicy {
        ordered_test_names: vec!["tests::fast_fail".to_owned(), "tests::slow".to_owned()],
        grace_after_non_first_failure: Duration::from_millis(50),
    };
    let early_out =
        run_isolated_command_with_early_stop(&early_spec, &CancellationToken::new(), &early_policy)
            .expect("early stop run");
    assert!(early_out.early_stopped);
    if early_ready.exists() {
        assert_grandchild_lock_released(&early_lock, "early-stop setsid");
    }

    // 4. Phase-drain reaping of a Stdio::null() detached daemon from a normally-exiting command.
    // Wait for `daemon_ready` before `sh` exits so `setsid -f` finishes detaching and acquiring
    // the lock before normal-exit PGID SIGKILL runs.
    let daemon_script = format!(
        "setsid -f python3 -c \"import fcntl, time; f = open(r'{}', 'w'); fcntl.flock(f, fcntl.LOCK_EX); open(r'{}', 'w').write('ready'); time.sleep(30)\" </dev/null >/dev/null 2>&1; i=0; while [ ! -f '{}' ] && [ \"$i\" -lt 400 ]; do sleep 0.01; i=$((i + 1)); done",
        daemon_lock.display(),
        daemon_ready.display(),
        daemon_ready.display(),
    );
    let daemon_spec = IsolatedCommandSpec {
        program: OsString::from("sh"),
        args: vec![OsString::from("-c"), OsString::from(daemon_script)],
        current_dir: state_dir.path().to_path_buf(),
        env_set: Vec::new(),
        env_remove: Vec::new(),
        timeout: Duration::from_secs(10),
        max_stdout_bytes: 4096,
        max_stderr_bytes: 4096,
    };
    let daemon_out = turtles_exec::run_isolated_command(&daemon_spec, &CancellationToken::new())
        .expect("normal-exit daemon launcher");
    assert_eq!(daemon_out.exit_code, Some(0));
    assert!(
        wait_for_marker(&daemon_ready, Duration::from_secs(5)),
        "detached daemon never acquired lock"
    );
    assert_eq!(
        reap_owned_subreaper_descendants(),
        SubreaperTeardownStatus::Reaped
    );
    assert_grandchild_lock_released(&daemon_lock, "phase-drain setsid daemon");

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

#[cfg(target_os = "linux")]
struct EnvInjectRunner {
    lock: std::path::PathBuf,
    ready: std::path::PathBuf,
}

#[cfg(target_os = "linux")]
impl turtles_exec::BaselineCommandRunner for EnvInjectRunner {
    fn run_command(
        &self,
        spec: &turtles_exec::IsolatedCommandSpec,
        cancel: &CancellationToken,
    ) -> Result<turtles_exec::IsolatedCommandOutput, ExecError> {
        let mut modified = spec.clone();
        modified.env_set.push((
            std::ffi::OsString::from("TURTLES_SETSID_LOCK"),
            self.lock.as_os_str().to_os_string(),
        ));
        modified.env_set.push((
            std::ffi::OsString::from("TURTLES_SETSID_READY"),
            self.ready.as_os_str().to_os_string(),
        ));
        turtles_exec::run_isolated_command(&modified, cancel)
    }
}
