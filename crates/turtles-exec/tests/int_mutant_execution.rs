mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use common::{TestManualReader, build_fixture_workspace, fp, mid, rel, write_file};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use turtles_exec::{
    BaselineRunConfig, CancellationToken, ExecError, ExecMetrics, MutantDescriptor,
    MutantRunConfig, ProcessBaselineCommandRunner, SystemClock, execute_mutants,
    execute_mutants_with_cache_and_sink, order_reaching_tests, run_baseline_with_targets,
};
use turtles_model::{
    AttributionSpan, ExitCode, MutantSpanKind, OutcomeRecord, OutcomeSink, TurtlesError, Verdict,
    WorkspaceAttributionMap,
};

#[test]
fn reach_filtered_fastest_first_fail_fast_no_coverage_parallel_env_and_metrics() {
    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ws");
    let marker_dir = tempfile::tempdir().unwrap();
    let slow_marker = marker_dir.path().join("a_slow_ran.marker");
    let unreached_marker = marker_dir.path().join("unreached_ran_on_calc.marker");
    let env_marker = marker_dir.path().join("cargo_env_verified.marker");

    let slow_lit = slow_marker.to_string_lossy().replace('\\', "/");
    let unreached_lit = unreached_marker.to_string_lossy().replace('\\', "/");
    let env_lit = env_marker.to_string_lossy().replace('\\', "/");

    write_file(
        &ws_root.join("Cargo.toml"),
        r#"[package]
name = "exec_demo"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        &format!(
            r#"pub fn calc(a: i32, b: i32) -> i32 {{
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {{
        1 => a - b,
        2 => a * b,
        _ => a + b,
    }}
}}

pub fn weak_fn(x: i32) -> i32 {{
    __turtles_runtime::record_reach(3);
    match __turtles_runtime::active_mutant() {{
        3 => x - 1,
        _ => x + 1,
    }}
}}

pub fn untouched(a: i32, b: i32) -> i32 {{
    __turtles_runtime::record_reach(4);
    match __turtles_runtime::active_mutant() {{
        4 => a - b,
        _ => a + b,
    }}
}}

#[cfg(test)]
mod tests {{
    use super::{{calc, weak_fn}};

    #[test]
    fn z_fast_killer() {{
        let manifest = std::env::var("CARGO_MANIFEST_DIR")
            .expect("CARGO_MANIFEST_DIR must be set")
            .replace('\\', "/");
        assert!(manifest.ends_with("/workspace"));
        assert_eq!(
            std::env::var("CARGO_PKG_NAME").expect("CARGO_PKG_NAME must be set"),
            "exec_demo"
        );
        if std::env::var("TURTLES_MUTANT_ID").as_deref() != Ok("0") {{
            assert!(
                std::env::var_os("TURTLES_REACH_OUT").is_none(),
                "TURTLES_REACH_OUT must be stripped during mutant execution"
            );
            assert!(
                std::env::var_os("traceparent").is_none(),
                "traceparent must be stripped during mutant execution"
            );
            std::fs::write({env_lit:?}, "ok").unwrap();
        }}
        assert_eq!(calc(3, 4), 7);
    }}

    #[test]
    fn a_slow_killer() {{
        if std::env::var("TURTLES_MUTANT_ID").as_deref() != Ok("0") {{
            std::fs::write({slow_lit:?}, "slow ran").unwrap();
        }}
        assert_eq!(calc(3, 4), 7);
    }}

    #[test]
    fn unreached_weak_test() {{
        if matches!(
            std::env::var("TURTLES_MUTANT_ID").as_deref(),
            Ok("1") | Ok("2") | Ok("4")
        ) {{
            std::fs::write({unreached_lit:?}, "unreached ran").unwrap();
        }}
        assert!(weak_fn(10) > 0);
    }}
}}
"#
        ),
    );

    let mut attr_map = WorkspaceAttributionMap::new();
    attr_map.insert(
        rel("src/lib.rs"),
        vec![
            AttributionSpan {
                start_byte: 10,
                end_byte: 90,
                kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
            },
            AttributionSpan {
                start_byte: 100,
                end_byte: 140,
                kind: MutantSpanKind::NodeWrapper(vec![mid(3)]),
            },
            AttributionSpan {
                start_byte: 150,
                end_byte: 190,
                kind: MutantSpanKind::NodeWrapper(vec![mid(4)]),
            },
        ],
    );

    let active_ids = vec![mid(1), mid(2), mid(3), mid(4)];
    let (workspace, scratch, prune) = build_fixture_workspace(&ws_root, 4, active_ids, attr_map);

    let clock = SystemClock::new();
    let cancel = CancellationToken::new();
    let mut baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        4,
        &ProcessBaselineCommandRunner,
        &clock,
        &BaselineRunConfig {
            jobs: 2,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .expect("baseline must pass");

    // Set explicit deterministic timings so `z_fast_killer` (5 ms) strictly precedes
    // lexicographically-earlier `a_slow_killer` (500 ms), proving timing order dominates.
    let fast_key = baseline
        .outcome
        .active_tests
        .iter()
        .find(|k| k.as_str().ends_with("z_fast_killer"))
        .expect("z_fast_killer")
        .clone();
    let slow_key = baseline
        .outcome
        .active_tests
        .iter()
        .find(|k| k.as_str().ends_with("a_slow_killer"))
        .expect("a_slow_killer")
        .clone();
    baseline
        .outcome
        .timings
        .get_mut(&fast_key)
        .unwrap()
        .baseline_duration_ms = 5;
    baseline
        .outcome
        .timings
        .get_mut(&slow_key)
        .unwrap()
        .baseline_duration_ms = 500;

    assert_eq!(
        order_reaching_tests(
            mid(1),
            &baseline.outcome.reach_graph,
            &baseline.outcome.timings
        )
        .unwrap(),
        vec![fast_key.clone(), slow_key]
    );

    let descriptors = vec![
        MutantDescriptor {
            mutant_id: mid(4),
            fingerprint: fp(4),
            file: rel("src/lib.rs"),
            line: 20,
            column: Some(5),
            end_line: Some(20),
            end_column: Some(10),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: "untouched".to_owned(),
        },
        MutantDescriptor {
            mutant_id: mid(3),
            fingerprint: fp(3),
            file: rel("src/lib.rs"),
            line: 12,
            column: Some(5),
            end_line: Some(12),
            end_column: Some(10),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: "weak_fn".to_owned(),
        },
        MutantDescriptor {
            mutant_id: mid(2),
            fingerprint: fp(2),
            file: rel("src/lib.rs"),
            line: 5,
            column: Some(5),
            end_line: Some(5),
            end_column: Some(10),
            operator: "+".to_owned(),
            replacement: "*".to_owned(),
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: "calc".to_owned(),
        },
        MutantDescriptor {
            mutant_id: mid(1),
            fingerprint: fp(1),
            file: rel("src/lib.rs"),
            line: 4,
            column: Some(5),
            end_line: Some(4),
            end_column: Some(10),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: "calc".to_owned(),
        },
    ];

    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-exec");
    let metrics = ExecMetrics::new(&meter);

    struct RecordingSink {
        records: Vec<OutcomeRecord>,
        flushes: usize,
    }

    impl OutcomeSink for RecordingSink {
        fn record_outcome(&mut self, record: &OutcomeRecord) -> Result<(), TurtlesError> {
            self.records.push(record.clone());
            Ok(())
        }

        fn flush(&mut self) -> Result<(), TurtlesError> {
            self.flushes += 1;
            Ok(())
        }
    }

    let mut sink = RecordingSink {
        records: Vec::new(),
        flushes: 0,
    };

    let exec_out = execute_mutants_with_cache_and_sink(
        &descriptors,
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig {
            jobs: 2,
            run_id: "int-exec-1".to_owned(),
            ..MutantRunConfig::default()
        },
        &cancel,
        Some(&metrics),
        None,
        Some(&mut sink),
    )
    .expect("mutant execution must succeed");

    // Every settled mutant is delivered and flushed immediately through OutcomeSink.
    assert_eq!(sink.records.len(), 4);
    assert_eq!(sink.flushes, 4);
    assert_eq!(sink.records[0].verdict, Verdict::NoCoverage);
    assert!(sink.records[0].reaching_tests.is_empty());
    assert_eq!(sink.records[0].column, Some(5));
    assert_eq!(sink.records[0].end_line, Some(20));
    assert_eq!(sink.records[0].end_column, Some(10));
    assert!(
        exec_out
            .outcomes
            .iter()
            .filter(|o| o.verdict != Verdict::NoCoverage)
            .all(|o| !o.reaching_tests.is_empty())
    );

    // Deterministic MutantId-sorted outcomes regardless of parallel completion order.
    assert_eq!(
        exec_out
            .outcomes
            .iter()
            .map(|o| o.mutant_id)
            .collect::<Vec<_>>(),
        vec![Some(mid(1)), Some(mid(2)), Some(mid(3)), Some(mid(4))]
    );
    assert_eq!(exec_out.outcomes[0].verdict, Verdict::Caught);
    assert_eq!(exec_out.outcomes[0].killing_test, Some(fast_key.clone()));
    assert_eq!(exec_out.outcomes[1].verdict, Verdict::Caught);
    assert_eq!(exec_out.outcomes[1].killing_test, Some(fast_key));
    assert_eq!(exec_out.outcomes[2].verdict, Verdict::Missed);
    assert_eq!(exec_out.outcomes[2].killing_test, None);
    assert_eq!(exec_out.outcomes[3].verdict, Verdict::NoCoverage);
    assert_eq!(exec_out.outcomes[3].killing_test, None);
    assert_eq!(exec_out.outcomes[3].duration_ms, 0);

    // Fail-fast skipped `a_slow_killer`; reach filter never ran `unreached_weak_test` on 1, 2, or 4.
    assert!(
        !slow_marker.exists(),
        "fail-fast must skip slower reaching test"
    );
    assert!(
        !unreached_marker.exists(),
        "unreached test must never be invoked for non-reaching or zero-reach mutants"
    );
    assert!(
        env_marker.exists(),
        "Cargo env + IPC env checks must execute during mutant runs"
    );

    assert_eq!(exec_out.total_test_invocations, 3);
    assert_eq!(exec_out.heartbeats_emitted, 1);
    assert_eq!(exec_out.summary.caught, 2);
    assert_eq!(exec_out.summary.missed, 1);
    assert_eq!(exec_out.summary.no_coverage, 1);
    assert_eq!(exec_out.exit_code, ExitCode::MissedMutant);

    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).unwrap();
    let mut counts = BTreeMap::new();
    let mut active_workers = None;
    for scope in rm.scope_metrics() {
        for metric in scope.metrics() {
            if metric.name() == "turtles.verdicts_total"
                && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
            {
                for dp in sum.data_points() {
                    for kv in dp.attributes() {
                        if kv.key.as_str() == "status" {
                            counts.insert(kv.value.as_str().into_owned(), dp.value());
                        }
                    }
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
    assert_eq!(counts.get("caught"), Some(&2));
    assert_eq!(counts.get("missed"), Some(&1));
    assert_eq!(counts.get("no_coverage"), Some(&1));
    assert_eq!(active_workers, Some(0));
}

#[test]
fn mutant_ipc_exit_101_vs_panic_101_timeout_output_cap_and_periodic_heartbeat() {
    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ws");

    // Edition 2021 permits safe std::env::set_var inside the fixture test so the real
    // injected __turtles_runtime::fail_closed emits "turtles-runtime: ..." + exit 101.
    write_file(
        &ws_root.join("Cargo.toml"),
        r#"[package]
name = "exec_faults"
version = "0.1.0"
edition = "2021"
publish = false
"#,
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        r#"pub fn panic_site(a: i32, b: i32) -> i32 {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => a - b,
        _ => a + b,
    }
}

pub fn ipc_site(a: i32, b: i32) -> i32 {
    __turtles_runtime::record_reach(2);
    match __turtles_runtime::active_mutant() {
        2 => a - b,
        _ => a + b,
    }
}

pub fn hang_site() -> bool {
    __turtles_runtime::record_reach(3);
    match __turtles_runtime::active_mutant() {
        3 => false,
        _ => true,
    }
}

pub fn flood_site() -> bool {
    __turtles_runtime::record_reach(4);
    match __turtles_runtime::active_mutant() {
        4 => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{flood_site, hang_site, ipc_site, panic_site};

    #[test]
    fn t_panic() {
        assert_eq!(panic_site(5, 2), 7);
    }

    #[test]
    fn t_ipc() {
        if std::env::var("TURTLES_MUTANT_ID").as_deref() == Ok("2") {
            std::env::set_var("TURTLES_MUTANT_ID", "not-a-number");
        }
        assert_eq!(ipc_site(5, 2), 7);
    }

    #[test]
    fn t_hang() {
        while !hang_site() {
            std::hint::spin_loop();
        }
    }

    #[test]
    fn t_flood() {
        if flood_site() {
            use std::io::Write;
            let chunk = vec![b'X'; 4096];
            let mut out = std::io::stdout().lock();
            for _ in 0..64 {
                if out.write_all(&chunk).is_err() {
                    break;
                }
            }
        }
    }
}
"#,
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
    let cancel = CancellationToken::new();
    let mut baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        4,
        &ProcessBaselineCommandRunner,
        &clock,
        &BaselineRunConfig {
            jobs: 2,
            min_timeout_ms: 250,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .expect("baseline must pass");

    // Cap hang timeout at 250 ms so the real timeout + periodic 15 ms heartbeat finishes fast.
    for timing in baseline.outcome.timings.values_mut() {
        timing.timeout_limit_ms = 250;
    }

    let desc = |id: u32, line: u32| MutantDescriptor {
        mutant_id: mid(id),
        fingerprint: fp(id as u8),
        file: rel("src/lib.rs"),
        line,
        column: Some(1),
        end_line: Some(line),
        end_column: Some(5),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        source_snippet: "a + b".to_owned(),
        enclosing_item_path: format!("site_{id}"),
    };

    // 1. Normal panic exit 101 -> Caught (exit 0).
    let caught = execute_mutants(
        &[desc(1, 3)],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig {
            jobs: 1,
            run_id: "int-panic".to_owned(),
            ..MutantRunConfig::default()
        },
        &cancel,
        None,
    )
    .expect("normal panic must classify as Caught");
    assert_eq!(caught.outcomes[0].verdict, Verdict::Caught);
    assert_eq!(caught.exit_code, ExitCode::Success);

    // 2. Runtime IPC exit 101 ("turtles-runtime: ") -> ExecError::IpcContract (exit 1, never Caught).
    let ipc_err = execute_mutants(
        &[desc(2, 11)],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig {
            jobs: 1,
            run_id: "int-ipc".to_owned(),
            ..MutantRunConfig::default()
        },
        &cancel,
        None,
    )
    .unwrap_err();
    assert!(matches!(ipc_err, ExecError::IpcContract { .. }));
    assert_eq!(ipc_err.exit_code(), ExitCode::InternalOrUsageError);
    assert!(ipc_err.to_string().contains("turtles-runtime:"));

    // 3. Real hang (timeout) + output flood (cap) -> non-cacheable Timeout (exit 3) + mid-run heartbeat.
    let timed = execute_mutants(
        &[desc(3, 19), desc(4, 27)],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig {
            jobs: 1,
            heartbeat_interval: Duration::from_millis(15),
            run_id: "int-timeout".to_owned(),
            max_stdout_bytes: 4096,
            ..MutantRunConfig::default()
        },
        &cancel,
        None,
    )
    .expect("timeout and output cap must contain faults as Timeout");
    assert_eq!(timed.exit_code, ExitCode::Timeout);
    assert_eq!(timed.summary.timeout, 2);
    assert!(
        timed
            .outcomes
            .iter()
            .all(|o| o.verdict == Verdict::Timeout && !o.cached && o.killing_test.is_none())
    );
    assert!(
        timed.heartbeats_emitted >= 2,
        "expected mid-run periodic tick + final completion heartbeat, got {}",
        timed.heartbeats_emitted
    );
}

#[test]
fn parallel_slow_batch_runs_tests_concurrently_and_respects_jobs_1() {
    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ws");
    let marker_dir = tempfile::tempdir().unwrap();
    let parallel_marker = marker_dir.path().join("parallel_barrier_passed.marker");
    let serial_marker = marker_dir.path().join("serial_jobs1.marker");
    let parallel_lit = parallel_marker.to_string_lossy().replace('\\', "/");
    let serial_lit = serial_marker.to_string_lossy().replace('\\', "/");

    write_file(
        &ws_root.join("Cargo.toml"),
        r#"[package]
name = "parallel_batch_demo"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        &format!(
            r#"pub fn add_values(a: i32, b: i32) -> i32 {{
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {{
        1 => a - b,
        _ => a + b,
    }}
}}

#[cfg(test)]
mod tests {{
    use std::fs::OpenOptions;
    use std::io::{{ErrorKind, Write}};
    use std::sync::{{Barrier, LazyLock}};
    use super::add_values;

    static CONCURRENCY_BARRIER: LazyLock<Barrier> = LazyLock::new(|| Barrier::new(2));
    static MARKER_WRITTEN_BARRIER: LazyLock<Barrier> = LazyLock::new(|| Barrier::new(2));

    fn verify_batch_concurrency() {{
        if std::env::var("TURTLES_MUTANT_ID").as_deref() == Ok("0") {{
            return;
        }}
        let threads_arg = std::env::args()
            .find(|a| a.starts_with("--test-threads="))
            .unwrap_or_default();
        if threads_arg == "--test-threads=1" {{
            match OpenOptions::new()
                .create_new(true)
                .write(true)
                .open({serial_lit:?})
            {{
                Ok(mut file) => file.write_all(threads_arg.as_bytes()).unwrap(),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {{}}
                Err(err) => panic!("failed to create serial marker: {{err}}"),
            }}
        }} else {{
            // Phase 1 proves both tests execute concurrently in one process.
            let wait_res = CONCURRENCY_BARRIER.wait();
            if wait_res.is_leader() {{
                std::fs::write({parallel_lit:?}, &threads_arg).unwrap();
            }}
            // Phase 2 holds both threads until the leader has written and closed the marker,
            // preventing streaming early-stop from terminating the child before disk write finishes.
            MARKER_WRITTEN_BARRIER.wait();
        }}
    }}

    #[test]
    fn z_slow_first() {{
        verify_batch_concurrency();
        assert_eq!(add_values(3, 4), 7);
    }}

    #[test]
    fn a_slow_second() {{
        verify_batch_concurrency();
        assert_eq!(add_values(5, 6), 11);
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
            end_byte: 90,
            kind: MutantSpanKind::NodeWrapper(vec![mid(1)]),
        }],
    );

    let (workspace, scratch, prune) = build_fixture_workspace(&ws_root, 1, vec![mid(1)], attr_map);

    let clock = SystemClock::new();
    let cancel = CancellationToken::new();
    let mut baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        1,
        &ProcessBaselineCommandRunner,
        &clock,
        &BaselineRunConfig {
            jobs: 2,
            min_timeout_ms: 5_000,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .expect("baseline must pass");

    // Set deterministic slow baseline timings (> MAX_BATCH_BASELINE_MS = 250ms) so both tests
    // land in Tier 2, with z_slow_first (300ms) faster than alphabetically-earlier a_slow_second (350ms).
    let z_key = baseline
        .outcome
        .active_tests
        .iter()
        .find(|k| k.as_str().ends_with("z_slow_first"))
        .expect("z_slow_first")
        .clone();
    let a_key = baseline
        .outcome
        .active_tests
        .iter()
        .find(|k| k.as_str().ends_with("a_slow_second"))
        .expect("a_slow_second")
        .clone();
    baseline
        .outcome
        .timings
        .get_mut(&z_key)
        .unwrap()
        .baseline_duration_ms = 300;
    baseline
        .outcome
        .timings
        .get_mut(&a_key)
        .unwrap()
        .baseline_duration_ms = 350;

    let descriptor = MutantDescriptor {
        mutant_id: mid(1),
        fingerprint: fp(1),
        file: rel("src/lib.rs"),
        line: 4,
        column: Some(5),
        end_line: Some(4),
        end_column: Some(10),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        source_snippet: "a + b".to_owned(),
        enclosing_item_path: "add_values".to_owned(),
    };

    // 1. jobs=2 runs both slow tests concurrently inside one Tier 2 parallel batch across 5
    // consecutive rounds (both Barrier::new(2) phases succeed before early-stop can terminate).
    let available = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    for round in 0..5 {
        let _ = std::fs::remove_file(&parallel_marker);
        let par_res = execute_mutants(
            std::slice::from_ref(&descriptor),
            &baseline.outcome.reach_graph,
            &baseline.outcome.timings,
            &baseline.discovered_tests,
            &scratch.workspace_root(),
            &ProcessBaselineCommandRunner,
            &clock,
            &MutantRunConfig {
                jobs: 2,
                run_id: format!("int-parallel-slow-batch-{round}"),
                ..MutantRunConfig::default()
            },
            &cancel,
            None,
        )
        .expect("parallel slow batch must succeed");
        assert_eq!(par_res.total_test_invocations, 1);
        assert_eq!(par_res.outcomes[0].verdict, Verdict::Caught);
        assert_eq!(
            par_res.outcomes[0].killing_test,
            Some(z_key.clone()),
            "fastest-first attribution must select z_slow_first over a_slow_second (round {round})"
        );
        if available >= 2 {
            assert!(
                parallel_marker.is_file(),
                "Barrier::new(2) rendezvous must record marker before early-stop under jobs=2 (round {round})"
            );
            let par_arg = std::fs::read_to_string(&parallel_marker).unwrap();
            assert_eq!(par_arg, "--test-threads=2");
        }
    }

    // 2. jobs=1 strictly enforces `--test-threads=1` and still attributes fastest-first winner in 1 invocation.
    let _ = std::fs::remove_file(&serial_marker);
    let serial_res = execute_mutants(
        std::slice::from_ref(&descriptor),
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig {
            jobs: 1,
            run_id: "int-serial-slow-batch".to_owned(),
            ..MutantRunConfig::default()
        },
        &cancel,
        None,
    )
    .expect("jobs=1 slow batch must succeed");
    assert_eq!(serial_res.total_test_invocations, 1);
    assert_eq!(serial_res.outcomes[0].verdict, Verdict::Caught);
    assert_eq!(serial_res.outcomes[0].killing_test, Some(z_key));
    assert!(
        serial_marker.is_file(),
        "-j 1 must strictly pass --test-threads=1"
    );
    assert_eq!(
        std::fs::read_to_string(&serial_marker).unwrap(),
        "--test-threads=1"
    );
}

#[test]
fn tail_straggler_parallelism_speedup_and_sibling_reap() {
    use std::fs::OpenOptions;
    use std::time::Instant;

    // Part 1: Multi-binary surviving tail-straggler speedup (jobs=4 vs jobs=1) + gauge reset.
    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ws_speedup");
    write_file(
        &ws_root.join("Cargo.toml"),
        r#"[package]
name = "tail_speedup_demo"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        r#"pub fn shared_helper(x: i32) -> i32 {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => x + 2,
        _ => x + 1,
    }
}
"#,
    );
    for suffix in ["a", "b", "c", "d"] {
        write_file(
            &ws_root.join(format!("tests/slow_{suffix}.rs")),
            &format!(
                r#"#[test]
fn slow_test_{suffix}() {{
    let v = tail_speedup_demo::shared_helper(10);
    if std::env::var("TURTLES_MUTANT_ID").as_deref() != Ok("0") {{
        std::thread::sleep(std::time::Duration::from_millis(500));
    }}
    assert!(v > 0);
}}
"#
            ),
        );
    }

    let mut attr_map = WorkspaceAttributionMap::new();
    attr_map.insert(
        rel("src/lib.rs"),
        vec![AttributionSpan {
            start_byte: 10,
            end_byte: 80,
            kind: MutantSpanKind::NodeWrapper(vec![mid(1)]),
        }],
    );

    let (workspace, scratch, prune) = build_fixture_workspace(&ws_root, 1, vec![mid(1)], attr_map);
    let clock = SystemClock::new();
    let cancel = CancellationToken::new();
    let mut baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        1,
        &ProcessBaselineCommandRunner,
        &clock,
        &BaselineRunConfig {
            jobs: 4,
            min_timeout_ms: 5_000,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .expect("baseline must pass");

    assert_eq!(baseline.outcome.active_tests.len(), 4);
    for timing in baseline.outcome.timings.values_mut() {
        timing.baseline_duration_ms = 500;
        timing.timeout_limit_ms = 5_000;
    }

    let desc = MutantDescriptor {
        mutant_id: mid(1),
        fingerprint: fp(1),
        file: rel("src/lib.rs"),
        line: 3,
        column: Some(5),
        end_line: Some(3),
        end_column: Some(12),
        operator: "+".to_owned(),
        replacement: "+ 2".to_owned(),
        source_snippet: "x + 1".to_owned(),
        enclosing_item_path: "shared_helper".to_owned(),
    };

    let serial_out = execute_mutants(
        std::slice::from_ref(&desc),
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig {
            jobs: 1,
            run_id: "int-tail-serial".to_owned(),
            ..MutantRunConfig::default()
        },
        &cancel,
        None,
    )
    .expect("serial execution must succeed");
    assert_eq!(serial_out.outcomes[0].verdict, Verdict::Missed);
    assert_eq!(serial_out.total_test_invocations, 4);
    assert_eq!(serial_out.tail_parallel_slots_peak, 1);

    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-exec");
    let metrics = ExecMetrics::new(&meter);

    let par_out = execute_mutants(
        std::slice::from_ref(&desc),
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig {
            jobs: 4,
            run_id: "int-tail-parallel".to_owned(),
            ..MutantRunConfig::default()
        },
        &cancel,
        Some(&metrics),
    )
    .expect("parallel execution must succeed");
    assert_eq!(par_out.outcomes[0].verdict, Verdict::Missed);
    assert_eq!(par_out.total_test_invocations, 4);
    assert!(
        par_out.tail_parallel_slots_peak >= 2,
        "expected tail_parallel_slots_peak >= 2, got {}",
        par_out.tail_parallel_slots_peak
    );
    assert!(
        par_out.duration_ms < serial_out.duration_ms * 3 / 4,
        "expected jobs=4 mutant execution ({}ms) < 3/4 of jobs=1 ({}ms)",
        par_out.duration_ms,
        serial_out.duration_ms
    );

    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).unwrap();
    let mut active_workers = None;
    for metric in rm.scope_metrics().flat_map(|s| s.metrics()) {
        if metric.name() == "turtles.exec.active_workers"
            && let AggregatedMetrics::U64(MetricData::Gauge(gauge)) = metric.data()
        {
            active_workers = gauge.data_points().last().map(|dp| dp.value());
        }
    }
    assert_eq!(active_workers, Some(0));

    // Part 2: Fail-fast sibling process-group / JobObject grandchild reaping via File::try_lock().
    let reap_root = base.path().join("ws_reap");
    let lock_dir = tempfile::tempdir().unwrap();
    let lock_path = lock_dir.path().join("sibling_gc.lock");
    let ready_path = lock_dir.path().join("sibling_gc.ready");
    let lock_lit = lock_path.to_string_lossy().replace('\\', "/");
    let ready_lit = ready_path.to_string_lossy().replace('\\', "/");

    write_file(
        &reap_root.join("Cargo.toml"),
        r#"[package]
name = "tail_reap_demo"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &reap_root.join("src/lib.rs"),
        r#"pub fn check_ok() -> bool {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => false,
        _ => true,
    }
}
"#,
    );
    write_file(
        &reap_root.join("tests/blocker_sibling.rs"),
        &format!(
            r#"use std::fs::{{self, OpenOptions}};
use std::process::{{Command, Stdio}};
use std::sync::mpsc;

#[test]
fn sibling_spawns_locking_grandchild() {{
    if std::env::var_os("TURTLES_TAIL_GC_HOLD").is_some() {{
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

    if !tail_reap_demo::check_ok() {{
        let exe = std::env::current_exe().expect("current exe");
        let _gc = Command::new(exe)
            .args(["--exact", "sibling_spawns_locking_grandchild", "--nocapture"])
            .env("TURTLES_TAIL_GC_HOLD", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn grandchild");
        let (_tx, rx) = mpsc::channel::<()>();
        let _ = rx.recv();
    }}
}}
"#
        ),
    );
    write_file(
        &reap_root.join("tests/killer_sibling.rs"),
        &format!(
            r#"use std::path::Path;
use std::time::{{Duration, Instant}};

#[test]
fn sibling_kills_after_grandchild_locks() {{
    if !tail_reap_demo::check_ok() {{
        let deadline = Instant::now() + Duration::from_secs(10);
        while !Path::new({ready_lit:?}).exists() && Instant::now() < deadline {{
            std::thread::sleep(Duration::from_millis(10));
        }}
        assert!(Path::new({ready_lit:?}).exists(), "grandchild ready marker must appear");
        panic!("caught mutant while sibling grandchild holds lock");
    }}
}}
"#
        ),
    );

    let mut reap_attr = WorkspaceAttributionMap::new();
    reap_attr.insert(
        rel("src/lib.rs"),
        vec![AttributionSpan {
            start_byte: 10,
            end_byte: 80,
            kind: MutantSpanKind::NodeWrapper(vec![mid(1)]),
        }],
    );
    let (reap_ws, reap_scratch, reap_prune) =
        build_fixture_workspace(&reap_root, 1, vec![mid(1)], reap_attr);
    let mut reap_base = run_baseline_with_targets(
        &reap_ws,
        &reap_scratch,
        &reap_prune,
        1,
        &ProcessBaselineCommandRunner,
        &clock,
        &BaselineRunConfig {
            jobs: 2,
            min_timeout_ms: 15_000,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .expect("reap baseline must pass");
    for timing in reap_base.outcome.timings.values_mut() {
        timing.baseline_duration_ms = 400;
        timing.timeout_limit_ms = 15_000;
    }

    let reap_res = execute_mutants(
        std::slice::from_ref(&desc),
        &reap_base.outcome.reach_graph,
        &reap_base.outcome.timings,
        &reap_base.discovered_tests,
        &reap_scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig {
            jobs: 2,
            run_id: "int-tail-reap".to_owned(),
            ..MutantRunConfig::default()
        },
        &cancel,
        None,
    )
    .expect("fail-fast sibling reap must settle cleanly as Caught");

    assert_eq!(reap_res.outcomes[0].verdict, Verdict::Caught);
    assert!(
        ready_path.is_file(),
        "grandchild must have started and acquired lock before killer caught mutant"
    );
    assert_eq!(reap_res.tail_parallel_slots_peak, 2);

    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open grandchild lock file after fail-fast reap");
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match probe.try_lock() {
            Ok(()) => break,
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("sibling grandchild must be reaped on fail-fast catch: {err:?}"),
        }
    }
}

#[test]
fn v5_16_parallel_workers_isolate_temp_dirs_and_purge_between_mutants() {
    use std::collections::BTreeSet;
    use std::fs;

    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ws_worker_tmp");
    let log_dir = tempfile::tempdir().unwrap();
    let log_dir_lit = log_dir.path().to_string_lossy().replace('\\', "/");

    write_file(
        &ws_root.join("Cargo.toml"),
        r#"[package]
name = "worker_tmp_int"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        &format!(
            r#"pub fn op_a(a: i32, b: i32) -> i32 {{
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {{
        1 => a - b,
        2 => a * b,
        _ => a + b,
    }}
}}

pub fn op_b(a: i32, b: i32) -> i32 {{
    __turtles_runtime::record_reach(3);
    match __turtles_runtime::active_mutant() {{
        3 => a - b,
        4 => a * b,
        _ => a + b,
    }}
}}

#[cfg(test)]
mod tests {{
    use std::fs;
    use std::path::Path;
    use std::time::{{Duration, Instant}};

    use super::{{op_a, op_b}};

    fn verify_isolated_temp_dir(tag: &str) {{
        let tmpdir = std::env::var("TMPDIR").expect("TMPDIR must be set");
        let temp = std::env::var("TEMP").expect("TEMP must be set");
        let tmp = std::env::var("TMP").expect("TMP must be set");
        assert_eq!(tmpdir, temp, "TMPDIR and TEMP must match");
        assert_eq!(tmpdir, tmp, "TMPDIR and TMP must match");
        let td = std::env::temp_dir();
        assert_eq!(td, Path::new(&tmpdir), "std::env::temp_dir() must honor worker temp slot");

        let fixed = td.join("shared_collision.tmp");
        assert!(
            !fixed.exists(),
            "worker temp slot must be isolated and purged before each task (found leftover at {{fixed:?}})"
        );
        fs::write(&fixed, tag).expect("write colliding temp file");

        let mid = std::env::var("TURTLES_MUTANT_ID").unwrap_or_default();
        if mid != "0" {{
            let log_root = Path::new({log_dir_lit:?});
            fs::write(log_root.join(format!("m-{{mid}}.log")), &tmpdir).expect("record tmpdir");
            // Brief rendezvous between first two active mutants to confirm concurrent slot distinctness.
            if mid == "1" || mid == "2" {{
                let peer = if mid == "1" {{ "m-2.log" }} else {{ "m-1.log" }};
                let deadline = Instant::now() + Duration::from_millis(500);
                while !log_root.join(peer).exists() && Instant::now() < deadline {{
                    std::thread::sleep(Duration::from_millis(5));
                }}
            }}
        }}
        assert_eq!(fs::read_to_string(&fixed).unwrap(), tag);
    }}

    #[test]
    fn t_op_a() {{
        verify_isolated_temp_dir("op_a");
        assert_eq!(op_a(3, 4), 7);
    }}

    #[test]
    fn t_op_b() {{
        verify_isolated_temp_dir("op_b");
        assert_eq!(op_b(5, 6), 11);
    }}
}}
"#
        ),
    );

    let mut attr_map = WorkspaceAttributionMap::new();
    attr_map.insert(
        rel("src/lib.rs"),
        vec![
            AttributionSpan {
                start_byte: 10,
                end_byte: 90,
                kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
            },
            AttributionSpan {
                start_byte: 100,
                end_byte: 180,
                kind: MutantSpanKind::NodeWrapper(vec![mid(3), mid(4)]),
            },
        ],
    );

    let (workspace, scratch, prune) =
        build_fixture_workspace(&ws_root, 4, vec![mid(1), mid(2), mid(3), mid(4)], attr_map);
    let clock = SystemClock::new();
    let cancel = CancellationToken::new();

    let baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        4,
        &ProcessBaselineCommandRunner,
        &clock,
        &BaselineRunConfig {
            jobs: 2,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .expect("parallel baseline must pass with isolated worker temp dirs");
    assert!(
        !scratch.worker_tmp_root().exists(),
        "baseline must leave zero residual worker-tmp directories"
    );

    let descriptors: Vec<MutantDescriptor> = (1..=4u32)
        .map(|id| MutantDescriptor {
            mutant_id: mid(id),
            fingerprint: fp(id as u8),
            file: rel("src/lib.rs"),
            line: id * 4,
            column: Some(1),
            end_line: Some(id * 4),
            end_column: Some(6),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: "a + b".to_owned(),
            enclosing_item_path: format!("op_{id}"),
        })
        .collect();

    let exec_out = execute_mutants(
        &descriptors,
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig {
            jobs: 2,
            run_id: "int-v5-16-worker-tmp".to_owned(),
            ..MutantRunConfig::default()
        }
        .with_worker_tmp_root(scratch.worker_tmp_root()),
        &cancel,
        None,
    )
    .expect("parallel mutant execution must pass with isolated worker temp dirs");

    assert!(exec_out.worker_tmp_confined);
    assert_eq!(exec_out.summary.caught, 4);
    assert_eq!(exec_out.exit_code, ExitCode::Success);
    assert!(
        !scratch.worker_tmp_root().exists(),
        "mutant execution must remove worker-tmp on completion"
    );

    let mut observed = BTreeSet::new();
    for id in 1..=4u32 {
        let recorded = fs::read_to_string(log_dir.path().join(format!("m-{id}.log")))
            .expect("read recorded worker tmpdir");
        #[cfg(unix)]
        {
            use std::path::Path;
            use turtles_exec::{MAX_UNIX_WORKER_SLOT_PATH_BYTES, WORKER_TMP_SHORT_PREFIX};

            let rec_path = Path::new(recorded.trim());
            let is_short = rec_path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(WORKER_TMP_SHORT_PREFIX));
            if is_short {
                assert!(
                    rec_path.as_os_str().len() <= MAX_UNIX_WORKER_SLOT_PATH_BYTES,
                    "expected short Unix slot path <= {MAX_UNIX_WORKER_SLOT_PATH_BYTES} B, got {recorded}"
                );
                assert!(
                    !rec_path.exists() && !rec_path.parent().unwrap().exists(),
                    "short Unix worker pool must be removed on completion: {recorded}"
                );
            } else {
                assert!(
                    recorded.contains("worker-tmp"),
                    "expected confined worker-tmp slot path, got {recorded}"
                );
            }
        }
        #[cfg(not(unix))]
        assert!(
            recorded.contains("worker-tmp"),
            "expected confined worker-tmp slot path, got {recorded}"
        );
        observed.insert(recorded);
    }
    assert_eq!(
        observed.len(),
        2,
        "expected 2 distinct worker temp slots under jobs=2, got {observed:?}"
    );
}

#[test]
fn v5_16_worker_temp_dirs_leave_zero_residuals_on_timeout_and_cancel() {
    use std::time::Instant;

    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ws_worker_tmp_faults");
    let marker_dir = tempfile::tempdir().unwrap();
    let cancel_ready = marker_dir.path().join("cancel_ready.marker");
    let cancel_ready_lit = cancel_ready.to_string_lossy().replace('\\', "/");

    write_file(
        &ws_root.join("Cargo.toml"),
        r#"[package]
name = "worker_tmp_faults"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        &r#"pub fn hang_target() -> bool {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => false,
        _ => true,
    }
}

pub fn cancel_target() -> bool {
    __turtles_runtime::record_reach(2);
    match __turtles_runtime::active_mutant() {
        2 => false,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::{cancel_target, hang_target};

    #[test]
    fn t_hang() {
        std::fs::write(std::env::temp_dir().join("timeout_residue.tmp"), "hang").unwrap();
        while !hang_target() {
            std::hint::spin_loop();
        }
    }

    #[test]
    fn t_cancel() {
        std::fs::write(std::env::temp_dir().join("cancel_residue.tmp"), "cancel").unwrap();
        if !cancel_target() {
            std::fs::write(CANCEL_READY_PATH, "ready").unwrap();
            loop {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
    }
}
"#
        .replace("CANCEL_READY_PATH", &format!("{cancel_ready_lit:?}")),
    );

    let mut attr_map = WorkspaceAttributionMap::new();
    attr_map.insert(
        rel("src/lib.rs"),
        vec![
            AttributionSpan {
                start_byte: 10,
                end_byte: 80,
                kind: MutantSpanKind::NodeWrapper(vec![mid(1)]),
            },
            AttributionSpan {
                start_byte: 90,
                end_byte: 160,
                kind: MutantSpanKind::NodeWrapper(vec![mid(2)]),
            },
        ],
    );

    let (workspace, scratch, prune) =
        build_fixture_workspace(&ws_root, 2, vec![mid(1), mid(2)], attr_map);
    let clock = SystemClock::new();
    let cancel = CancellationToken::new();

    let mut baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        2,
        &ProcessBaselineCommandRunner,
        &clock,
        &BaselineRunConfig {
            jobs: 2,
            min_timeout_ms: 250,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .expect("baseline must pass");
    assert!(!scratch.worker_tmp_root().exists());

    for timing in baseline.outcome.timings.values_mut() {
        timing.timeout_limit_ms = 250;
    }

    let make_desc = |id: u32, line: u32| MutantDescriptor {
        mutant_id: mid(id),
        fingerprint: fp(id as u8),
        file: rel("src/lib.rs"),
        line,
        column: Some(1),
        end_line: Some(line),
        end_column: Some(5),
        operator: "true".to_owned(),
        replacement: "false".to_owned(),
        source_snippet: "true".to_owned(),
        enclosing_item_path: format!("target_{id}"),
    };

    // 1. Timeout leaves zero worker-tmp residuals.
    let timed = execute_mutants(
        &[make_desc(1, 3)],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig {
            jobs: 2,
            run_id: "int-v5-16-timeout".to_owned(),
            ..MutantRunConfig::default()
        }
        .with_worker_tmp_root(scratch.worker_tmp_root()),
        &cancel,
        None,
    )
    .expect("timeout must classify cleanly");
    assert!(timed.worker_tmp_confined);
    assert_eq!(timed.outcomes[0].verdict, Verdict::Timeout);
    assert_eq!(timed.exit_code, ExitCode::Timeout);
    assert!(
        !scratch.worker_tmp_root().exists(),
        "timeout must leave zero worker-tmp residuals"
    );

    // 2. External cancellation leaves zero worker-tmp residuals.
    for timing in baseline.outcome.timings.values_mut() {
        timing.timeout_limit_ms = 30_000;
    }
    let cancel_run = CancellationToken::new();
    let cancel_trigger = cancel_run.clone();
    let cancel_ready_clone = cancel_ready.clone();
    let canceller = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !cancel_ready_clone.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        cancel_trigger.cancel();
    });

    let err = execute_mutants(
        &[make_desc(2, 11)],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig {
            jobs: 2,
            run_id: "int-v5-16-cancel".to_owned(),
            ..MutantRunConfig::default()
        }
        .with_worker_tmp_root(scratch.worker_tmp_root()),
        &cancel_run,
        None,
    )
    .unwrap_err();
    canceller.join().unwrap();
    assert!(matches!(err, ExecError::Cancelled));
    assert!(
        !scratch.worker_tmp_root().exists(),
        "cancellation must leave zero worker-tmp residuals"
    );
}
