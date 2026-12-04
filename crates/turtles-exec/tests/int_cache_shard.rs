use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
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
    DiscoveredBaselineTest, ExcludedTargets, ExecError, IsolatedCommandSpec, MutantDescriptor,
    MutationTarget, SiblingDependency, TargetKind, TargetWorkspace, VerdictCacheSession,
    VerdictCacheStore, WorkspaceMember, hash_effective_rustflags_values,
    hash_normalized_cargo_lock_str, hash_workspace_and_sibling_sources, run_isolated_command,
};
use turtles_model::{
    CACHE_ENTRY_SCHEMA_VERSION, CacheEntry, CacheKey, CanonicalTestKey, Fingerprint,
    MAX_NDJSON_LINE_BYTES, MutantId, PathContainmentError, ReachGraph, Rfc3339Utc, TurtlesError,
    Verdict, WorkspaceRelPath,
};

const WORKER_ENV_GATE: &str = "TURTLES_TEST_LOCK_WORKER";
const WORKER_ROOT_ENV: &str = "TURTLES_TEST_LOCK_ROOT";
const WORKER_ID_ENV: &str = "TURTLES_TEST_LOCK_ID";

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

fn make_entry(key_hex: &str, verdict: Verdict, duration_ms: u64) -> CacheEntry {
    CacheEntry {
        schema_version: CACHE_ENTRY_SCHEMA_VERSION,
        cache_key: CacheKey::try_from(key_hex).unwrap(),
        fingerprint: Fingerprint::try_from("a".repeat(64)).unwrap(),
        verdict,
        duration_ms,
        recorded_at: Rfc3339Utc::try_from("2026-12-04T00:00:00Z").unwrap(),
        killing_test: (verdict == Verdict::Caught)
            .then(|| CanonicalTestKey::try_from("demo::lib::demo::tests::kill").unwrap()),
    }
}

fn hex_key(seed: u64) -> String {
    format!("{seed:064x}")
}

fn create_workspace_with_sibling(ws_root: &Path, sib_root: &Path) -> TargetWorkspace {
    fs::create_dir_all(ws_root.join("src")).unwrap();
    fs::write(
        ws_root.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        ws_root.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    fs::write(
        ws_root.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\"sib\"]\n\n[[package]]\nname = \"sib\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    fs::create_dir_all(sib_root.join("src")).unwrap();
    fs::write(
        sib_root.join("Cargo.toml"),
        "[package]\nname = \"sib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(sib_root.join("src/lib.rs"), "pub fn k() -> i32 { 7 }\n").unwrap();

    TargetWorkspace {
        root: ws_root.to_path_buf(),
        has_lockfile: true,
        members: vec![WorkspaceMember {
            name: "demo".to_owned(),
            manifest_rel: WorkspaceRelPath::try_from("Cargo.toml").unwrap(),
            targets: vec![MutationTarget {
                name: "demo".to_owned(),
                kind: TargetKind::Lib,
                rel_path: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            }],
            excluded: ExcludedTargets::default(),
            harness_false_targets: BTreeSet::new(),
        }],
        siblings: vec![SiblingDependency {
            slug: "00-sib".to_owned(),
            name: "sib".to_owned(),
            source_root: sib_root.to_path_buf(),
        }],
    }
}

#[test]
fn deterministic_only_verdicts_persist_and_transient_verdicts_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let store = VerdictCacheStore::open(dir.path(), &cache_rel, None).unwrap();
    let shard = CacheShardDescriptor::new("demo", "lib", "demo");

    for (idx, verdict) in [
        (1u64, Verdict::Caught),
        (2u64, Verdict::Missed),
        (3u64, Verdict::NoCoverage),
    ] {
        let res = store
            .append_and_maybe_compact(&shard, &make_entry(&hex_key(idx), verdict, idx * 5))
            .unwrap();
        assert!(res.written);
    }

    for (idx, verdict) in [
        (4u64, Verdict::Timeout),
        (5u64, Verdict::Declined),
        (6u64, Verdict::Unviable),
        (7u64, Verdict::Equivalent),
    ] {
        let res = store
            .append_and_maybe_compact(&shard, &make_entry(&hex_key(idx), verdict, 10))
            .unwrap();
        assert!(
            !res.written,
            "non-cacheable verdict {verdict:?} must never be written"
        );
    }

    let snap = store.load_shard(&shard).unwrap();
    assert_eq!(snap.entries.len(), 3);
    assert_eq!(
        snap.entries[&CacheKey::try_from(hex_key(1)).unwrap()].verdict,
        Verdict::Caught
    );
    assert_eq!(
        snap.entries[&CacheKey::try_from(hex_key(2)).unwrap()].verdict,
        Verdict::Missed
    );
    assert_eq!(
        snap.entries[&CacheKey::try_from(hex_key(3)).unwrap()].verdict,
        Verdict::NoCoverage
    );
}

#[test]
fn conservative_cache_key_invalidates_on_every_soundness_dimension() {
    let ws_dir = tempfile::tempdir().unwrap();
    let sib_dir = tempfile::tempdir().unwrap();
    let ws = create_workspace_with_sibling(ws_dir.path(), sib_dir.path());
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();

    let mid1 = MutantId::try_from(1).unwrap();
    let t1 = CanonicalTestKey::try_from("demo::lib::demo::tests::t1").unwrap();
    let t2 = CanonicalTestKey::try_from("demo::lib::demo::tests::t2").unwrap();
    let mut discovered = BTreeMap::new();
    for (tk, name) in [(&t1, "tests::t1"), (&t2, "tests::t2")] {
        discovered.insert(
            tk.clone(),
            DiscoveredBaselineTest {
                key: tk.clone(),
                package_name: "demo".to_owned(),
                executable: PathBuf::from("demo-test"),
                member_dir: ws_dir.path().to_path_buf(),
                test_name: name.to_owned(),
            },
        );
    }

    let desc = MutantDescriptor {
        mutant_id: mid1,
        fingerprint: Fingerprint::try_from("b".repeat(64)).unwrap(),
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 1,
        column: Some(1),
        end_line: Some(1),
        end_column: Some(5),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
    };
    let graph_reached = ReachGraph::from_active_and_hits(
        &[mid1],
        BTreeMap::from([(t1.clone(), BTreeSet::from([mid1]))]),
    );
    let graph_zero = ReachGraph::from_active_and_hits(&[mid1], BTreeMap::new());
    let graph_two_tests = ReachGraph::from_active_and_hits(
        &[mid1],
        BTreeMap::from([
            (t1.clone(), BTreeSet::from([mid1])),
            (t2.clone(), BTreeSet::from([mid1])),
        ]),
    );

    let compute_for = |rustflags: CacheKey, graph: &ReachGraph| -> CacheKey {
        let shards = BTreeMap::from([(mid1, CacheShardDescriptor::new("demo", "lib", "demo"))]);
        let session = VerdictCacheSession::open_for_workspace(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            Vec::new(),
            rustflags,
            shards,
            None,
        )
        .unwrap();
        session.compute_key(&desc, graph, &discovered).unwrap().1
    };

    let base_rf =
        hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None);
    let key_base = compute_for(base_rf.clone(), &graph_reached);
    assert_eq!(key_base, compute_for(base_rf.clone(), &graph_reached));

    // 1. All 4 rustflags env inputs invalidate conservatively.
    for rf in [
        hash_effective_rustflags_values(
            "x86_64-unknown-linux-gnu",
            Some("-C\x1fopt-level=1"),
            None,
            None,
            None,
        ),
        hash_effective_rustflags_values(
            "x86_64-unknown-linux-gnu",
            None,
            Some("-C opt-level=1"),
            None,
            None,
        ),
        hash_effective_rustflags_values(
            "x86_64-unknown-linux-gnu",
            None,
            None,
            Some("-C debuginfo=2"),
            None,
        ),
        hash_effective_rustflags_values(
            "x86_64-unknown-linux-gnu",
            None,
            None,
            None,
            Some("-C lto=thin"),
        ),
    ] {
        assert_ne!(key_base, compute_for(rf, &graph_reached));
    }

    // 2. Zero-reach vs reaching test (adding a test invalidates cached no_coverage).
    let key_zero = compute_for(base_rf.clone(), &graph_zero);
    assert_ne!(key_zero, key_base);
    assert_ne!(key_base, compute_for(base_rf.clone(), &graph_two_tests));

    // 3. Mutated source edit invalidates.
    fs::write(
        ws_dir.path().join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b + 0 }\n",
    )
    .unwrap();
    let key_after_src = compute_for(base_rf.clone(), &graph_reached);
    assert_ne!(key_base, key_after_src);

    // 4. Sibling path-dep source edit invalidates.
    fs::write(
        sib_dir.path().join("src/lib.rs"),
        "pub fn k() -> i32 { 8 }\n",
    )
    .unwrap();
    let key_after_sib = compute_for(base_rf.clone(), &graph_reached);
    assert_ne!(key_after_src, key_after_sib);

    // 5. Non-runtime Cargo.lock edit invalidates, while __turtles_runtime entry does not.
    let lock_orig = fs::read_to_string(ws_dir.path().join("Cargo.lock")).unwrap();
    let lock_with_rt =
        format!("{lock_orig}\n[[package]]\nname = \"__turtles_runtime\"\nversion = \"0.1.0\"\n");
    assert_eq!(
        hash_normalized_cargo_lock_str(&lock_orig).unwrap(),
        hash_normalized_cargo_lock_str(&lock_with_rt).unwrap()
    );
    fs::write(
        ws_dir.path().join("Cargo.lock"),
        lock_orig.replace("0.1.0", "0.2.0"),
    )
    .unwrap();
    let key_after_lock = compute_for(base_rf, &graph_reached);
    assert_ne!(key_after_sib, key_after_lock);
}

#[test]
fn corrupt_lines_truncated_tails_depth_limits_and_symlink_confinement_fail_safely() {
    let dir = tempfile::tempdir().unwrap();
    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let store = VerdictCacheStore::open(dir.path(), &cache_rel, Some(metrics.clone())).unwrap();
    let shard = CacheShardDescriptor::new("demo", "lib", "demo");

    let good_1 = make_entry(&hex_key(10), Verdict::Caught, 9);
    let good_2 = make_entry(&hex_key(11), Verdict::Missed, 4);

    let shard_abs = shard.shard_rel_path().to_confined_path(store.cache_root());
    let mut payload = Vec::new();
    payload.extend_from_slice(good_1.to_json_line().unwrap().as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(b"corrupt mid-file line\n");
    payload.extend_from_slice(
        good_1
            .to_json_line()
            .unwrap()
            .replacen("\"duration_ms\":9", "\"duration_ms\":9,\"extra\":true", 1)
            .as_bytes(),
    );
    payload.push(b'\n');
    payload.extend_from_slice(
        serde_json::to_string(&CacheEntry {
            schema_version: 2,
            ..good_1.clone()
        })
        .unwrap()
        .as_bytes(),
    );
    payload.push(b'\n');
    payload.extend_from_slice(
        serde_json::to_string(&make_entry(&hex_key(12), Verdict::Timeout, 5))
            .unwrap()
            .as_bytes(),
    );
    payload.push(b'\n');
    payload.extend_from_slice(format!("{}{}\n", "[".repeat(135), "]".repeat(135)).as_bytes());
    payload.extend_from_slice(format!("{}\n", "x".repeat(MAX_NDJSON_LINE_BYTES + 16)).as_bytes());
    payload.extend_from_slice(good_2.to_json_line().unwrap().as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(b"{\"schema_version\":1,\"partial\":");
    fs::write(&shard_abs, payload).unwrap();

    let snap = store.load_shard(&shard).unwrap();
    assert_eq!(snap.entries.len(), 2);
    assert_eq!(snap.entries.get(&good_1.cache_key), Some(&good_1));
    assert_eq!(snap.entries.get(&good_2.cache_key), Some(&good_2));
    assert_eq!(snap.corrupt_lines, 7);
    assert_eq!(
        counter_sum(&reader, "cache.corrupt_line_discarded_total"),
        7
    );
    assert_eq!(counter_sum(&reader, "json.depth_limit.rejected_total"), 1);

    // Traversal path rejected at WorkspaceRelPath boundary.
    assert!(WorkspaceRelPath::try_from("../escape_cache").is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), dir.path().join("linked_cache")).unwrap();
        let link_rel = WorkspaceRelPath::try_from("linked_cache").unwrap();
        let err =
            VerdictCacheStore::open(dir.path(), &link_rel, Some(metrics.clone())).unwrap_err();
        assert!(matches!(
            err,
            ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));
        assert_eq!(
            counter_sum(&reader, "storage.confinement.rejected_total"),
            1
        );

        // Symlinked source entry inside workspace fails closed.
        let sib = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        let ws = create_workspace_with_sibling(ws_dir.path(), sib.path());
        symlink(outside.path(), ws_dir.path().join("src/escape_link")).unwrap();
        let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
        let src_err = hash_workspace_and_sibling_sources(&ws, &cache_rel, &out_rel, Some(&metrics))
            .unwrap_err();
        assert!(matches!(
            src_err,
            ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));
        assert_eq!(
            counter_sum(&reader, "storage.confinement.rejected_total"),
            2
        );
    }
}

#[test]
fn lock_contention_worker_entry() {
    if env::var_os(WORKER_ENV_GATE).as_deref() != Some("1".as_ref()) {
        return;
    }
    let root = PathBuf::from(env::var_os(WORKER_ROOT_ENV).expect("worker root env"));
    let worker_id: u64 = env::var(WORKER_ID_ENV)
        .expect("worker id env")
        .parse()
        .expect("u64 worker id");

    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let store = VerdictCacheStore::open(&root, &cache_rel, None).unwrap();
    let shard = CacheShardDescriptor::new("demo", "lib", "demo");

    // Each worker appends duplicate updates to a shared hot key plus unique per-worker keys
    // so the combined line count crosses COMPACTION_MIN_LINES with > 2x bloat under contention.
    let shared_key = hex_key(999_999);
    for step in 0..360u64 {
        let entry = make_entry(&shared_key, Verdict::Caught, worker_id * 1000 + step);
        store.append_and_maybe_compact(&shard, &entry).unwrap();
    }
    for unique in 0..15u64 {
        let key = hex_key(worker_id * 10_000 + unique + 1);
        let entry = make_entry(&key, Verdict::Missed, unique);
        store.append_and_maybe_compact(&shard, &entry).unwrap();
    }
}

#[test]
#[file_serial]
fn concurrent_multi_thread_and_multi_process_lock_contention_and_compaction_lose_zero_keys() {
    let dir = tempfile::tempdir().unwrap();
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let store = VerdictCacheStore::open(dir.path(), &cache_rel, None).unwrap();
    let shard = CacheShardDescriptor::new("demo", "lib", "demo");

    // 1. Multi-thread contention with barrier synchronization (zero sleep assertions).
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for tid in 1u64..=4 {
        let store_clone = store.clone();
        let shard_clone = shard.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for seq in 0..20u64 {
                let key = hex_key(100_000 + tid * 100 + seq);
                store_clone
                    .append_and_maybe_compact(&shard_clone, &make_entry(&key, Verdict::Caught, seq))
                    .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let after_threads = store.load_shard(&shard).unwrap();
    assert_eq!(after_threads.entries.len(), 80);

    // 2. Multi-process `.lock` contention + automatic compaction via `run_isolated_command`.
    let current_exe = env::current_exe().expect("current test binary");
    let worker_count = 3u64;
    let mp_barrier = Arc::new(Barrier::new(worker_count as usize));
    let mut proc_handles = Vec::new();
    for worker_id in 1u64..=worker_count {
        let exe = current_exe.clone();
        let root_path = dir.path().to_path_buf();
        let b = Arc::clone(&mp_barrier);
        proc_handles.push(thread::spawn(move || {
            b.wait();
            let spec = IsolatedCommandSpec {
                program: exe.into_os_string(),
                args: vec![
                    OsString::from("--exact"),
                    OsString::from("lock_contention_worker_entry"),
                    OsString::from("--nocapture"),
                ],
                current_dir: root_path.clone(),
                env_set: vec![
                    (OsString::from(WORKER_ENV_GATE), OsString::from("1")),
                    (OsString::from(WORKER_ROOT_ENV), root_path.into_os_string()),
                    (
                        OsString::from(WORKER_ID_ENV),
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

    for handle in proc_handles {
        let out = handle.join().unwrap();
        assert_eq!(
            out.exit_code,
            Some(0),
            "lock contention worker failed: stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // All 80 thread keys + 1 shared hot key + (3 * 15) = 45 unique worker keys = 126 live keys.
    let final_snap = store.load_shard(&shard).unwrap();
    assert_eq!(final_snap.corrupt_lines, 0);
    assert_eq!(final_snap.entries.len(), 126);
    assert!(
        final_snap.total_lines < COMPACTION_MIN_LINES,
        "expected automatic compaction to shrink bloated shard below {COMPACTION_MIN_LINES} lines, got {}",
        final_snap.total_lines
    );

    // Explicit Windows-safe handle-closure smoke: load_shard -> append -> compact_shard(force=true).
    let forced = store.compact_shard(&shard, true).unwrap();
    assert!(forced.compacted);
    assert!(!forced.persist_error);
    assert_eq!(forced.lines_after, 126);
    assert_eq!(store.load_shard(&shard).unwrap().entries.len(), 126);
}
