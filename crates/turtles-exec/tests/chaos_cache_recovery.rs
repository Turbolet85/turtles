use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Barrier, Weak};
use std::thread;
use std::time::Duration;

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{
    InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
};
use serial_test::file_serial;
use turtles_exec::{
    COMPACTION_MIN_LINES, CacheMetrics, CacheShardDescriptor, CancellationToken,
    IsolatedCommandSpec, VerdictCacheStore, run_isolated_command,
};
use turtles_model::{
    CACHE_ENTRY_SCHEMA_VERSION, CacheEntry, CacheKey, Fingerprint, Rfc3339Utc, Verdict,
    WorkspaceRelPath,
};

const CHAOS_WORKER_GATE: &str = "TURTLES_TEST_CHAOS_LOCK_WORKER";
const CHAOS_WORKER_ROOT: &str = "TURTLES_TEST_CHAOS_LOCK_ROOT";
const CHAOS_WORKER_ID: &str = "TURTLES_TEST_CHAOS_LOCK_ID";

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

fn counter_sum(reader: &TestManualReader, metric_name: &str) -> u64 {
    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).unwrap();
    let mut total = 0u64;
    for scope in rm.scope_metrics() {
        for metric in scope.metrics() {
            if metric.name() == metric_name
                && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
            {
                for dp in sum.data_points() {
                    total += dp.value();
                }
            }
        }
    }
    total
}

fn histogram_count(reader: &TestManualReader, metric_name: &str) -> u64 {
    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).unwrap();
    let mut total = 0u64;
    for scope in rm.scope_metrics() {
        for metric in scope.metrics() {
            if metric.name() == metric_name
                && let AggregatedMetrics::F64(MetricData::Histogram(hist)) = metric.data()
            {
                for dp in hist.data_points() {
                    total += dp.count();
                }
            }
        }
    }
    total
}

fn entry_for(seed: u64, verdict: Verdict) -> CacheEntry {
    CacheEntry {
        schema_version: CACHE_ENTRY_SCHEMA_VERSION,
        cache_key: CacheKey::try_from(format!("{seed:064x}")).unwrap(),
        fingerprint: Fingerprint::try_from("c".repeat(64)).unwrap(),
        verdict,
        duration_ms: seed % 100,
        recorded_at: Rfc3339Utc::try_from("2026-12-04T00:00:00Z").unwrap(),
        killing_test: None,
    }
}

#[cfg(feature = "chaos-failpoints")]
#[test]
fn chaos_faultkit_interrupted_compaction_preserves_original_shard_and_records_telemetry() {
    let dir = tempfile::tempdir().unwrap();
    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let store = VerdictCacheStore::open(dir.path(), &cache_rel, Some(metrics)).unwrap();
    let shard = CacheShardDescriptor::new("chaos_pkg", "lib", "chaos_pkg");

    let e1 = entry_for(1, Verdict::Caught);
    let e2 = entry_for(2, Verdict::Missed);
    let e3 = entry_for(3, Verdict::NoCoverage);
    let shard_abs = shard.shard_rel_path().to_confined_path(store.cache_root());

    let mut bloated = String::new();
    for entry in [&e1, &e2, &e3] {
        bloated.push_str(&entry.to_json_line().unwrap());
        bloated.push('\n');
    }
    for _ in 0..COMPACTION_MIN_LINES {
        bloated.push_str(&e1.to_json_line().unwrap());
        bloated.push('\n');
    }
    fs::write(&shard_abs, &bloated).unwrap();
    let original_bytes = fs::read(&shard_abs).unwrap();

    // 1. Fail on first write (fail_after: 0) via thread-scoped faultkit guard.
    {
        let _guard = faultkit::inject_scoped(faultkit::Fault::Write { fail_after: 0 })
            .expect("inject thread-scoped write fault");
        let res = store.compact_shard(&shard, false).unwrap();
        assert!(!res.compacted);
        assert!(res.persist_error);
    }
    assert_eq!(
        fs::read(&shard_abs).unwrap(),
        original_bytes,
        "interrupted compaction at fail_after=0 must leave original shard intact"
    );

    // 2. Fail mid-compaction after 2 entries written (fail_after: 2).
    {
        let _guard = faultkit::inject_scoped(faultkit::Fault::Write { fail_after: 2 })
            .expect("inject mid-write fault");
        let res = store.compact_shard(&shard, false).unwrap();
        assert!(!res.compacted);
        assert!(res.persist_error);
    }
    assert_eq!(
        fs::read(&shard_abs).unwrap(),
        original_bytes,
        "interrupted compaction at fail_after=2 must leave original shard intact"
    );
    assert_eq!(
        counter_sum(&reader, "storage.atomic_persist.error_total"),
        2
    );

    // 3. Subsequent un-injected compaction succeeds atomically.
    let ok = store.compact_shard(&shard, false).unwrap();
    assert!(ok.compacted);
    assert!(!ok.persist_error);
    assert_eq!(ok.lines_after, 3);
    assert_eq!(counter_sum(&reader, "cache.compact_total"), 1);
    assert!(histogram_count(&reader, "cache.lock.wait_ms") >= 3);
    assert!(histogram_count(&reader, "turtles.cache.compact.duration_ms") >= 1);

    let after = store.load_shard(&shard).unwrap();
    assert_eq!(after.entries.len(), 3);
    assert_eq!(after.entries.get(&e1.cache_key), Some(&e1));
    assert_eq!(after.entries.get(&e2.cache_key), Some(&e2));
    assert_eq!(after.entries.get(&e3.cache_key), Some(&e3));
}

#[cfg(feature = "chaos-failpoints")]
#[test]
#[file_serial]
fn chaos_faultkit_global_multithread_compaction_fault_recovers_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let store = VerdictCacheStore::open(dir.path(), &cache_rel, Some(metrics)).unwrap();
    let shard = CacheShardDescriptor::new("chaos_global", "lib", "chaos_global");

    let e1 = entry_for(10, Verdict::Caught);
    let e2 = entry_for(20, Verdict::Missed);
    store.append_and_maybe_compact(&shard, &e1).unwrap();
    store.append_and_maybe_compact(&shard, &e2).unwrap();
    let shard_abs = shard.shard_rel_path().to_confined_path(store.cache_root());
    let before = fs::read(&shard_abs).unwrap();

    let _guard = faultkit::inject_scoped_global(faultkit::Fault::Write { fail_after: 0 })
        .expect("inject global write fault");
    let store_worker = store.clone();
    let shard_worker = shard.clone();
    let res = thread::spawn(move || store_worker.compact_shard(&shard_worker, true).unwrap())
        .join()
        .unwrap();
    drop(_guard);

    assert!(!res.compacted);
    assert!(res.persist_error);
    assert_eq!(fs::read(&shard_abs).unwrap(), before);
    assert_eq!(
        counter_sum(&reader, "storage.atomic_persist.error_total"),
        1
    );
}

#[test]
fn chaos_sigkill_truncated_tail_and_corrupt_mid_file_recovery_emit_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let store = VerdictCacheStore::open(dir.path(), &cache_rel, Some(metrics)).unwrap();
    let shard = CacheShardDescriptor::new("sigkill_pkg", "lib", "sigkill_pkg");
    let shard_abs = shard.shard_rel_path().to_confined_path(store.cache_root());

    // 1. Single-line shard truncated mid-write without any trailing newline.
    fs::write(&shard_abs, b"{\"schema_version\":1,\"cache_key\":\"abc").unwrap();
    let snap_single = store.load_shard(&shard).unwrap();
    assert!(snap_single.entries.is_empty());
    assert_eq!(snap_single.corrupt_lines, 1);

    // 2. Valid entries interleaved with corrupt mid-file JSON, deep nesting, and SIGKILL truncated tail.
    let e1 = entry_for(101, Verdict::Caught);
    let e2 = entry_for(102, Verdict::NoCoverage);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(e1.to_json_line().unwrap().as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(b"{\"broken\":\n");
    bytes.extend_from_slice(format!("{}{}\n", "[".repeat(140), "]".repeat(140)).as_bytes());
    bytes.extend_from_slice(e2.to_json_line().unwrap().as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(b"{\"schema_version\":1,\"sigkill_cut");
    fs::write(&shard_abs, bytes).unwrap();

    let snap = store.load_shard(&shard).unwrap();
    assert_eq!(snap.entries.len(), 2);
    assert_eq!(snap.entries.get(&e1.cache_key), Some(&e1));
    assert_eq!(snap.entries.get(&e2.cache_key), Some(&e2));
    assert_eq!(snap.corrupt_lines, 3);
    assert_eq!(
        counter_sum(&reader, "cache.corrupt_line_discarded_total"),
        4
    );
    assert_eq!(counter_sum(&reader, "json.depth_limit.rejected_total"), 1);
    assert!(histogram_count(&reader, "cache.lock.wait_ms") >= 2);
}

#[test]
fn chaos_lock_worker_entry() {
    if env::var_os(CHAOS_WORKER_GATE).as_deref() != Some("1".as_ref()) {
        return;
    }
    let root = PathBuf::from(env::var_os(CHAOS_WORKER_ROOT).expect("chaos worker root"));
    let worker_id: u64 = env::var(CHAOS_WORKER_ID)
        .expect("chaos worker id")
        .parse()
        .expect("worker id u64");

    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let store = VerdictCacheStore::open(&root, &cache_rel, None).unwrap();
    let shard = CacheShardDescriptor::new("mp_chaos", "lib", "mp_chaos");

    for step in 0..380u64 {
        let hot = entry_for(777_777, Verdict::Caught);
        store.append_and_maybe_compact(&shard, &hot).unwrap();
        if step < 12 {
            let unique = entry_for(worker_id * 1000 + step + 1, Verdict::Missed);
            store.append_and_maybe_compact(&shard, &unique).unwrap();
        }
    }
}

#[test]
#[file_serial]
fn chaos_multiprocess_lock_compaction_contention_preserves_all_entries() {
    let dir = tempfile::tempdir().unwrap();
    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let store = VerdictCacheStore::open(dir.path(), &cache_rel, Some(metrics)).unwrap();
    let shard = CacheShardDescriptor::new("mp_chaos", "lib", "mp_chaos");

    let current_exe = env::current_exe().expect("current test exe");
    let workers = 3u64;
    let barrier = Arc::new(Barrier::new(workers as usize));
    let mut handles = Vec::new();
    for worker_id in 1u64..=workers {
        let exe = current_exe.clone();
        let root_path = dir.path().to_path_buf();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let spec = IsolatedCommandSpec {
                program: exe.into_os_string(),
                args: vec![
                    OsString::from("--exact"),
                    OsString::from("chaos_lock_worker_entry"),
                    OsString::from("--nocapture"),
                ],
                current_dir: root_path.clone(),
                env_set: vec![
                    (OsString::from(CHAOS_WORKER_GATE), OsString::from("1")),
                    (
                        OsString::from(CHAOS_WORKER_ROOT),
                        root_path.into_os_string(),
                    ),
                    (
                        OsString::from(CHAOS_WORKER_ID),
                        OsString::from(worker_id.to_string()),
                    ),
                ],
                env_remove: Vec::new(),
                timeout: Duration::from_secs(60),
                max_stdout_bytes: 256 * 1024,
                max_stderr_bytes: 256 * 1024,
            };
            run_isolated_command(&spec, &CancellationToken::new()).unwrap()
        }));
    }

    for handle in handles {
        let out = handle.join().unwrap();
        assert_eq!(
            out.exit_code,
            Some(0),
            "chaos worker exited non-zero: stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let snap = store.load_shard(&shard).unwrap();
    // 1 shared hot key + (3 * 12) unique keys = 37 live keys.
    assert_eq!(snap.corrupt_lines, 0);
    assert_eq!(snap.entries.len(), 37);
    assert!(snap.total_lines < COMPACTION_MIN_LINES);

    let forced = store.compact_shard(&shard, true).unwrap();
    assert!(forced.compacted);
    assert_eq!(counter_sum(&reader, "cache.compact_total"), 1);
    assert!(histogram_count(&reader, "cache.lock.wait_ms") >= 2);
}
