use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{
    InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
};
use turtles_exec::{
    BaselineRunConfig, CancellationToken, DiscoverOptions, ExecError, ExecMetrics,
    MutantDescriptor, MutantRunConfig, ProcessBaselineCommandRunner, ProcessCargoBuildRunner,
    PruneConfig, ScratchOptions, SystemClock, discover_workspace, execute_mutants,
    execute_mutants_with_cache_and_sink, order_reaching_tests, prepare_scratch,
    prune_and_build_workspace, run_baseline_with_targets,
};
use turtles_model::{
    AttributionSpan, ExitCode, Fingerprint, MutantId, MutantSpanKind, OutcomeRecord, OutcomeSink,
    PruneResplicer, RespliceResult, TurtlesError, Verdict, WorkspaceAttributionMap,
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
