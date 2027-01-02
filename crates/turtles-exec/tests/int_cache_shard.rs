mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use common::{
    TestManualReader, counter_sum, try_create_file_symlink, write_file as write_test_file,
};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use serial_test::file_serial;
use turtles_exec::{
    COMPACTION_MIN_LINES, CacheInvalidationReason, CacheMetrics, CacheShardDescriptor,
    CancellationToken, DiscoverOptions, DiscoveredBaselineTest, ExcludedTargets, ExecError,
    IsolatedCommandSpec, MutantDescriptor, MutationTarget, SiblingDependency, TargetKind,
    TargetWorkspace, VerdictCacheSession, VerdictCacheStore, WorkspaceMember, discover_workspace,
    hash_effective_rustflags_values, hash_normalized_cargo_lock_str,
    hash_workspace_and_sibling_sources, run_isolated_command,
};
use turtles_model::{
    CACHE_ENTRY_SCHEMA_VERSION, CacheEntry, CacheKey, CanonicalTestKey, Fingerprint,
    MAX_NDJSON_LINE_BYTES, MutantId, PathContainmentError, ReachGraph, Rfc3339Utc, TurtlesError,
    Verdict, WorkspaceRelPath,
};

const WORKER_ENV_GATE: &str = "TURTLES_TEST_LOCK_WORKER";
const WORKER_ROOT_ENV: &str = "TURTLES_TEST_LOCK_ROOT";
const WORKER_ID_ENV: &str = "TURTLES_TEST_LOCK_ID";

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
        enclosing_ceiling: None,
        has_lockfile: true,
        members: vec![WorkspaceMember {
            name: "demo".to_owned(),
            version: "0.1.0".to_owned(),
            manifest_rel: WorkspaceRelPath::try_from("Cargo.toml").unwrap(),
            targets: vec![MutationTarget {
                name: "demo".to_owned(),
                kind: TargetKind::Lib,
                rel_path: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            }],
            extra_target_paths: Vec::new(),
            excluded: ExcludedTargets::default(),
            harness_false_targets: BTreeSet::new(),
            integration_test_targets: BTreeSet::new(),
            active_features: BTreeSet::new(),
            workspace_dependencies: BTreeSet::new(),
        }],
        siblings: vec![SiblingDependency {
            slug: "00-sib".to_owned(),
            name: "sib".to_owned(),
            source_root: sib_root.to_path_buf(),
            parent_workspace_root: None,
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
        source_snippet: "a + b".to_owned(),
        enclosing_item_path: "add".to_owned(),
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

#[test]
fn stray_root_files_and_dirs_preserve_cache_keys_across_single_and_virtual_workspaces() {
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
    let mid1 = MutantId::try_from(1).unwrap();
    let rf = hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None);

    // 1. Single-crate root-package workspace.
    let single_dir = tempfile::tempdir().unwrap();
    let single_root = single_dir.path();
    write_test_file(
        &single_root.join("Cargo.toml"),
        "[package]\nname = \"single_ws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_test_file(
        &single_root.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    let single_ws = discover_workspace(single_root, &DiscoverOptions::default()).unwrap();
    let single_desc = MutantDescriptor {
        mutant_id: mid1,
        fingerprint: Fingerprint::try_from("c".repeat(64)).unwrap(),
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 1,
        column: Some(1),
        end_line: Some(1),
        end_column: Some(5),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        source_snippet: "a + b".to_owned(),
        enclosing_item_path: "add".to_owned(),
    };
    let graph = ReachGraph::from_active_and_hits(&[mid1], BTreeMap::new());
    let discovered = BTreeMap::new();

    let single_snap_before =
        hash_workspace_and_sibling_sources(&single_ws, &cache_rel, &out_rel, None).unwrap();
    let single_sess_before = VerdictCacheSession::open_for_workspace(
        &single_ws,
        None,
        &cache_rel,
        &out_rel,
        "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
        "x86_64-unknown-linux-gnu".to_owned(),
        "test",
        Vec::new(),
        rf.clone(),
        BTreeMap::from([(
            mid1,
            CacheShardDescriptor::new("single_ws", "lib", "single_ws"),
        )]),
        None,
    )
    .unwrap();
    let single_key_before = single_sess_before
        .compute_key(&single_desc, &graph, &discovered)
        .unwrap()
        .1;

    write_test_file(&single_root.join("debug.log"), "trace line 1\n");
    write_test_file(&single_root.join("notes.txt"), "scratch note\n");
    write_test_file(&single_root.join("editor.swp"), "swap bytes\n");
    write_test_file(&single_root.join(".DS_Store"), "finder\n");
    write_test_file(&single_root.join(".env.local"), "SECRET_TOKEN=xyz\n");
    write_test_file(
        &single_root.join("untracked_dir/nested/dump.bin"),
        "dump-1\n",
    );

    let single_snap_after =
        hash_workspace_and_sibling_sources(&single_ws, &cache_rel, &out_rel, None).unwrap();
    let single_sess_after = VerdictCacheSession::open_for_workspace(
        &single_ws,
        None,
        &cache_rel,
        &out_rel,
        "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
        "x86_64-unknown-linux-gnu".to_owned(),
        "test",
        Vec::new(),
        rf.clone(),
        BTreeMap::from([(
            mid1,
            CacheShardDescriptor::new("single_ws", "lib", "single_ws"),
        )]),
        None,
    )
    .unwrap();
    let single_key_after = single_sess_after
        .compute_key(&single_desc, &graph, &discovered)
        .unwrap()
        .1;
    assert_eq!(
        single_snap_before.combined_sources_blake3,
        single_snap_after.combined_sources_blake3
    );
    assert_eq!(
        single_snap_before.category_digests,
        single_snap_after.category_digests
    );
    assert_eq!(single_key_before, single_key_after);

    // 2. Multi-crate virtual workspace.
    let virtual_dir = tempfile::tempdir().unwrap();
    let vroot = virtual_dir.path();
    write_test_file(
        &vroot.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/core\", \"crates/app\"]\nresolver = \"2\"\n",
    );
    write_test_file(
        &vroot.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_test_file(
        &vroot.join("crates/core/src/lib.rs"),
        "pub fn double(x: i32) -> i32 { x + x }\n",
    );
    write_test_file(
        &vroot.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_crate = { path = \"../core\" }\n",
    );
    write_test_file(
        &vroot.join("crates/app/src/lib.rs"),
        "pub fn quad(x: i32) -> i32 { core_crate::double(x) * 2 }\n",
    );
    let virtual_ws = discover_workspace(vroot, &DiscoverOptions::default()).unwrap();
    let virtual_desc = MutantDescriptor {
        file: WorkspaceRelPath::try_from("crates/core/src/lib.rs").unwrap(),
        ..single_desc
    };

    let virtual_snap_before =
        hash_workspace_and_sibling_sources(&virtual_ws, &cache_rel, &out_rel, None).unwrap();
    let virtual_sess_before = VerdictCacheSession::open_for_workspace(
        &virtual_ws,
        None,
        &cache_rel,
        &out_rel,
        "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
        "x86_64-unknown-linux-gnu".to_owned(),
        "test",
        Vec::new(),
        rf.clone(),
        BTreeMap::from([(
            mid1,
            CacheShardDescriptor::new("core_crate", "lib", "core_crate"),
        )]),
        None,
    )
    .unwrap();
    let virtual_key_before = virtual_sess_before
        .compute_key(&virtual_desc, &graph, &discovered)
        .unwrap()
        .1;

    write_test_file(&vroot.join("debug.log"), "virtual stray log\n");
    write_test_file(&vroot.join("notes.txt"), "virtual note\n");
    write_test_file(&vroot.join("editor.swp"), "swap\n");
    write_test_file(&vroot.join(".DS_Store"), "finder\n");
    write_test_file(&vroot.join("scratch_root/sub/blob.bin"), "blob-v1\n");

    let virtual_snap_after =
        hash_workspace_and_sibling_sources(&virtual_ws, &cache_rel, &out_rel, None).unwrap();
    let virtual_sess_after = VerdictCacheSession::open_for_workspace(
        &virtual_ws,
        None,
        &cache_rel,
        &out_rel,
        "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
        "x86_64-unknown-linux-gnu".to_owned(),
        "test",
        Vec::new(),
        rf,
        BTreeMap::from([(
            mid1,
            CacheShardDescriptor::new("core_crate", "lib", "core_crate"),
        )]),
        None,
    )
    .unwrap();
    let virtual_key_after = virtual_sess_after
        .compute_key(&virtual_desc, &graph, &discovered)
        .unwrap()
        .1;
    assert_eq!(
        virtual_snap_before.combined_sources_blake3,
        virtual_snap_after.combined_sources_blake3
    );
    assert_eq!(
        virtual_snap_before.category_digests,
        virtual_snap_after.category_digests
    );
    assert_eq!(virtual_key_before, virtual_key_after);
}

#[test]
fn sound_invalidation_covers_all_cargo_inputs_and_records_auditable_reasons() {
    let parent = tempfile::tempdir().unwrap();
    let ws_root = parent.path().join("ws");
    let sib_root = parent.path().join("ext_sib");

    write_test_file(
        &sib_root.join("Cargo.toml"),
        "[package]\nname = \"ext_sib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_test_file(&sib_root.join("src/lib.rs"), "pub fn s() -> i32 { 1 }\n");

    write_test_file(
        &ws_root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/app\"]\nexclude = [\"deps/in_ws_dep\"]\nresolver = \"2\"\n",
    );
    write_test_file(
        &ws_root.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"ext_sib\", \"in_ws_dep\"]\n\n[[package]]\nname = \"ext_sib\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"in_ws_dep\"\nversion = \"0.1.0\"\n",
    );
    write_test_file(
        &ws_root.join("deps/in_ws_dep/Cargo.toml"),
        "[package]\nname = \"in_ws_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_test_file(
        &ws_root.join("deps/in_ws_dep/src/lib.rs"),
        "pub fn local() -> i32 { 2 }\n",
    );
    write_test_file(
        &ws_root.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nin_ws_dep = { path = \"../../deps/in_ws_dep\" }\next_sib = { path = \"../../../ext_sib\" }\n",
    );
    write_test_file(&ws_root.join("crates/app/build.rs"), "fn main() {}\n");
    write_test_file(&ws_root.join("crates/app/assets/msg.txt"), "hello-v1\n");
    write_test_file(&ws_root.join("crates/app/assets/raw.bin"), "bin-v1\n");
    write_test_file(
        &ws_root.join("crates/app/src/lib.rs"),
        "pub const M: &str = include_str!(\"../assets/msg.txt\");\npub const B: &[u8] = include_bytes!(\"../assets/raw.bin\");\npub fn add(a: i32, b: i32) -> i32 { a + b + in_ws_dep::local() + ext_sib::s() }\n",
    );
    write_test_file(
        &ws_root.join("crates/app/tests/int_test.rs"),
        "#[test] fn t() { assert_eq!(app::add(1, 2), 6); }\n",
    );
    write_test_file(&ws_root.join(".cargo/config.toml"), "[build]\njobs = 2\n");
    write_test_file(
        &ws_root.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.89.0\"\n",
    );

    let ws = discover_workspace(&ws_root, &DiscoverOptions::default()).unwrap();
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
    let mid1 = MutantId::try_from(1).unwrap();
    let t1 = CanonicalTestKey::try_from("app::tests::t1").unwrap();
    let t2 = CanonicalTestKey::try_from("app::tests::t2").unwrap();
    let discovered = BTreeMap::from([
        (
            t1.clone(),
            DiscoveredBaselineTest {
                key: t1.clone(),
                package_name: "app".to_owned(),
                executable: PathBuf::from("app-test"),
                member_dir: ws_root.join("crates/app"),
                test_name: "tests::t1".to_owned(),
            },
        ),
        (
            t2.clone(),
            DiscoveredBaselineTest {
                key: t2.clone(),
                package_name: "app".to_owned(),
                executable: PathBuf::from("app-test"),
                member_dir: ws_root.join("crates/app"),
                test_name: "tests::t2".to_owned(),
            },
        ),
    ]);
    let desc = MutantDescriptor {
        mutant_id: mid1,
        fingerprint: Fingerprint::try_from("d".repeat(64)).unwrap(),
        file: WorkspaceRelPath::try_from("crates/app/src/lib.rs").unwrap(),
        line: 3,
        column: Some(1),
        end_line: Some(3),
        end_column: Some(5),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        source_snippet: "a + b".to_owned(),
        enclosing_item_path: "add".to_owned(),
    };
    let graph1 = ReachGraph::from_active_and_hits(
        &[mid1],
        BTreeMap::from([(t1.clone(), BTreeSet::from([mid1]))]),
    );
    let graph2 = ReachGraph::from_active_and_hits(
        &[mid1],
        BTreeMap::from([
            (t1.clone(), BTreeSet::from([mid1])),
            (t2.clone(), BTreeSet::from([mid1])),
        ]),
    );
    let base_rf =
        hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None);

    let open_session = |rf: CacheKey, build_pkgs: Vec<String>| -> VerdictCacheSession {
        VerdictCacheSession::open_for_workspace(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            Vec::new(),
            rf,
            BTreeMap::from([(mid1, CacheShardDescriptor::new("app", "lib", "app"))]),
            None,
        )
        .unwrap()
        .with_build_packages(build_pkgs)
    };

    // Cold miss seeds cache + key-basis.json.
    let mut sess = open_session(base_rf.clone(), vec!["app".to_owned()]);
    let (shard, key0) = sess.compute_key(&desc, &graph1, &discovered).unwrap();
    let cold = sess
        .lookup_with_reason(&shard, &key0, Some(&desc.fingerprint))
        .unwrap();
    assert!(cold.entry.is_none());
    assert_eq!(cold.invalidation_reason, CacheInvalidationReason::ColdMiss);
    sess.record_verdict(
        &shard,
        &key0,
        &desc.fingerprint,
        Verdict::Caught,
        5,
        Some(t1.clone()),
    )
    .unwrap();

    // Warm hit reports None.
    let mut warm_sess = open_session(base_rf.clone(), vec!["app".to_owned()]);
    let (shard, warm_key) = warm_sess.compute_key(&desc, &graph1, &discovered).unwrap();
    let warm = warm_sess
        .lookup_with_reason(&shard, &warm_key, Some(&desc.fingerprint))
        .unwrap();
    assert!(warm.entry.is_some());
    assert_eq!(warm.invalidation_reason, CacheInvalidationReason::None);

    let assert_miss_and_seed =
        |rf: CacheKey, pkgs: Vec<String>, graph: &ReachGraph, expected: CacheInvalidationReason| {
            let mut s = open_session(rf, pkgs);
            let (sh, k) = s.compute_key(&desc, graph, &discovered).unwrap();
            let out = s
                .lookup_with_reason(&sh, &k, Some(&desc.fingerprint))
                .unwrap();
            assert!(
                out.entry.is_none(),
                "expected cache miss for {expected:?}, got hit"
            );
            assert_eq!(out.invalidation_reason, expected);
            s.record_verdict(
                &sh,
                &k,
                &desc.fingerprint,
                Verdict::Caught,
                5,
                Some(t1.clone()),
            )
            .unwrap();
        };

    // 1. .rs source edit -> SourceChanged
    write_test_file(
        &ws_root.join("crates/app/src/lib.rs"),
        "pub const M: &str = include_str!(\"../assets/msg.txt\");\npub const B: &[u8] = include_bytes!(\"../assets/raw.bin\");\npub fn add(a: i32, b: i32) -> i32 { a + b + in_ws_dep::local() + ext_sib::s() + 0 }\n",
    );
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph1,
        CacheInvalidationReason::SourceChanged,
    );

    // 2. Root/member Cargo.toml -> ManifestChanged
    write_test_file(
        &ws_root.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\ndescription = \"edited\"\n\n[dependencies]\nin_ws_dep = { path = \"../../deps/in_ws_dep\" }\next_sib = { path = \"../../../ext_sib\" }\n",
    );
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph1,
        CacheInvalidationReason::ManifestChanged,
    );

    // 3. Cargo.lock -> LockfileChanged
    let lock_now = fs::read_to_string(ws_root.join("Cargo.lock")).unwrap();
    write_test_file(
        &ws_root.join("Cargo.lock"),
        &format!("{lock_now}\n[metadata]\nrev = \"2\"\n"),
    );
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph1,
        CacheInvalidationReason::LockfileChanged,
    );

    // 4. build.rs -> BuildScriptChanged
    write_test_file(
        &ws_root.join("crates/app/build.rs"),
        "fn main() { let _ = 1; }\n",
    );
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph1,
        CacheInvalidationReason::BuildScriptChanged,
    );

    // 5. .cargo/config.toml and .cargo/config -> CargoConfigChanged
    write_test_file(&ws_root.join(".cargo/config.toml"), "[build]\njobs = 4\n");
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph1,
        CacheInvalidationReason::CargoConfigChanged,
    );
    write_test_file(&ws_root.join(".cargo/config"), "[build]\njobs = 1\n");
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph1,
        CacheInvalidationReason::CargoConfigChanged,
    );

    // 6. rust-toolchain.toml and rust-toolchain -> ToolchainChanged
    write_test_file(
        &ws_root.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.90.0\"\n",
    );
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph1,
        CacheInvalidationReason::ToolchainChanged,
    );
    write_test_file(&ws_root.join("rust-toolchain"), "1.90.0\n");
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph1,
        CacheInvalidationReason::ToolchainChanged,
    );

    // 7. Member-owned include_str!/include_bytes! assets -> AssetChanged
    write_test_file(&ws_root.join("crates/app/assets/msg.txt"), "hello-v2\n");
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph1,
        CacheInvalidationReason::AssetChanged,
    );
    write_test_file(&ws_root.join("crates/app/assets/raw.bin"), "bin-v2\n");
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph1,
        CacheInvalidationReason::AssetChanged,
    );

    // 8. Integration test in tests/ and reaching-test set -> ReachingTestsChanged
    write_test_file(
        &ws_root.join("crates/app/tests/int_test.rs"),
        "#[test] fn t() { assert_eq!(app::add(2, 2), 7); }\n",
    );
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph1,
        CacheInvalidationReason::ReachingTestsChanged,
    );
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph2,
        CacheInvalidationReason::ReachingTestsChanged,
    );

    // 9. In-workspace non-member local path dep -> PathDependencyChanged
    write_test_file(
        &ws_root.join("deps/in_ws_dep/src/lib.rs"),
        "pub fn local() -> i32 { 3 }\n",
    );
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph2,
        CacheInvalidationReason::PathDependencyChanged,
    );

    // 10. ../sibling path dep -> PathDependencyChanged
    write_test_file(&sib_root.join("src/lib.rs"), "pub fn s() -> i32 { 2 }\n");
    assert_miss_and_seed(
        base_rf.clone(),
        vec!["app".to_owned()],
        &graph2,
        CacheInvalidationReason::PathDependencyChanged,
    );

    // 11. RUSTFLAGS -> RustflagsChanged
    let changed_rf = hash_effective_rustflags_values(
        "x86_64-unknown-linux-gnu",
        None,
        Some("-C debug-assertions=yes"),
        None,
        None,
    );
    assert_miss_and_seed(
        changed_rf.clone(),
        vec!["app".to_owned()],
        &graph2,
        CacheInvalidationReason::RustflagsChanged,
    );

    // 12. Build-packages scope change -> ScopeChanged
    assert_miss_and_seed(
        changed_rf,
        Vec::new(),
        &graph2,
        CacheInvalidationReason::ScopeChanged,
    );
}

#[test]
fn escaping_symlinks_at_root_and_in_stray_dirs_fail_closed() {
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.txt");
    write_test_file(&secret, "top-secret");

    assert!(WorkspaceRelPath::try_from("../outside").is_err());

    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));

    let mut expected_rejects = 0u64;
    for link_rel in [
        "root_escape.txt",
        ".cargo/config.toml",
        "stray_clutter/nested/escape.txt",
    ] {
        let ws_dir = tempfile::tempdir().unwrap();
        let sib_dir = tempfile::tempdir().unwrap();
        let ws = create_workspace_with_sibling(ws_dir.path(), sib_dir.path());
        let link_path = ws_dir.path().join(link_rel);
        if let Some(parent) = link_path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        if !try_create_file_symlink(&secret, &link_path) {
            continue;
        }
        let err = hash_workspace_and_sibling_sources(&ws, &cache_rel, &out_rel, Some(&metrics))
            .unwrap_err();
        assert!(
            matches!(
                err,
                ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                ))
            ),
            "expected SymlinkDetected for {link_rel}, got {err:?}"
        );
        expected_rejects += 1;
        assert_eq!(
            counter_sum(&reader, "storage.confinement.rejected_total"),
            expected_rejects
        );
    }

    // Symlinked key-basis.json inside cache_dir fails closed on session open.
    let basis_ws_dir = tempfile::tempdir().unwrap();
    let basis_sib_dir = tempfile::tempdir().unwrap();
    let basis_ws = create_workspace_with_sibling(basis_ws_dir.path(), basis_sib_dir.path());
    fs::create_dir_all(basis_ws_dir.path().join(".turtles/cache/v1")).unwrap();
    let basis_link = basis_ws_dir.path().join(".turtles/cache/key-basis.json");
    if try_create_file_symlink(&secret, &basis_link) {
        let err = VerdictCacheSession::open_for_workspace(
            &basis_ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            Vec::new(),
            hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None),
            BTreeMap::new(),
            Some(metrics),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));
        expected_rejects += 1;
        assert_eq!(
            counter_sum(&reader, "storage.confinement.rejected_total"),
            expected_rejects
        );
    }
}

#[test]
fn real_filesystem_oversized_shard_symlink_sidecars_and_non_chaos_compaction_persist_faults() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.txt");
    write_test_file(&secret, "do-not-touch");

    let reader = TestManualReader::new();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let store = VerdictCacheStore::open(dir.path(), &cache_rel, Some(metrics)).unwrap();

    // 1. Oversized sparse shard (> MAX_CACHE_SHARD_BYTES) degrades fail-closed to cache misses.
    let big_shard = CacheShardDescriptor::new("big_pkg", "lib", "big_pkg");
    let big_abs = big_shard
        .shard_rel_path()
        .to_confined_path(store.cache_root());
    let f = fs::File::create(&big_abs).unwrap();
    f.set_len(turtles_model::MAX_CACHE_SHARD_BYTES as u64 + 1)
        .unwrap();
    drop(f);
    let snap = store.load_shard(&big_shard).unwrap();
    assert!(snap.entries.is_empty());
    assert_eq!(snap.corrupt_lines, 1);
    assert_eq!(
        counter_sum(&reader, "cache.corrupt_line_discarded_total"),
        1
    );
    let quiet_snap = store.load_shard_quiet(&big_shard).unwrap();
    assert_eq!(quiet_snap.corrupt_lines, 1);
    assert_eq!(
        counter_sum(&reader, "cache.corrupt_line_discarded_total"),
        1,
        "load_shard_quiet must not double-count oversized_shard"
    );

    // 2. Symlinked .lock and .ndjson sidecars fail closed with PathContainment.
    let lock_shard = CacheShardDescriptor::new("lock_sym", "lib", "lock_sym");
    let lock_abs = lock_shard
        .lock_rel_path()
        .to_confined_path(store.cache_root());
    let mut expected_confinement = 0u64;
    if try_create_file_symlink(&secret, &lock_abs) {
        let err = store.load_shard(&lock_shard).unwrap_err();
        assert!(matches!(
            err,
            ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));
        expected_confinement += 1;
        assert_eq!(
            counter_sum(&reader, "storage.confinement.rejected_total"),
            expected_confinement
        );
    }

    let ndjson_shard = CacheShardDescriptor::new("ndjson_sym", "lib", "ndjson_sym");
    let ndjson_abs = ndjson_shard
        .shard_rel_path()
        .to_confined_path(store.cache_root());
    if try_create_file_symlink(&secret, &ndjson_abs) {
        let err = store.load_shard(&ndjson_shard).unwrap_err();
        assert!(matches!(
            err,
            ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));
        expected_confinement += 1;
        assert_eq!(
            counter_sum(&reader, "storage.confinement.rejected_total"),
            expected_confinement
        );
    }

    // 3. Real non-chaos atomic compaction persist failure preserves the previous shard intact.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        struct RestorePerm(PathBuf);
        impl Drop for RestorePerm {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            }
        }

        let compact_shard = CacheShardDescriptor::new("ro_compact", "lib", "ro_compact");
        let e1 = make_entry(&hex_key(11), Verdict::Caught, 4);
        let e2 = make_entry(&hex_key(12), Verdict::Missed, 6);
        store.append_and_maybe_compact(&compact_shard, &e1).unwrap();
        store.append_and_maybe_compact(&compact_shard, &e2).unwrap();
        let shard_abs = compact_shard
            .shard_rel_path()
            .to_confined_path(store.cache_root());
        let before_bytes = fs::read(&shard_abs).unwrap();

        let _restore = RestorePerm(store.v1_dir().to_path_buf());
        fs::set_permissions(store.v1_dir(), fs::Permissions::from_mode(0o500)).unwrap();
        let failed = store.compact_shard(&compact_shard, true).unwrap();
        assert!(!failed.compacted);
        assert!(failed.persist_error);
        drop(_restore);

        assert_eq!(
            fs::read(&shard_abs).unwrap(),
            before_bytes,
            "non-chaos compaction failure must preserve previous shard byte-for-byte"
        );
        assert_eq!(
            counter_sum(&reader, "storage.atomic_persist.error_total"),
            1
        );

        let recovered = store.compact_shard(&compact_shard, true).unwrap();
        assert!(recovered.compacted);
        assert!(!recovered.persist_error);
        assert_eq!(store.load_shard(&compact_shard).unwrap().entries.len(), 2);
    }
}

#[test]
fn cache_lock_files_enforce_0600_and_reject_symlink_traps() {
    let ws_dir = tempfile::tempdir().unwrap();
    let sib_dir = tempfile::tempdir().unwrap();
    let ws = create_workspace_with_sibling(ws_dir.path(), sib_dir.path());
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
    let rf = hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None);

    let session = VerdictCacheSession::open_for_workspace(
        &ws,
        None,
        &cache_rel,
        &out_rel,
        "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
        "x86_64-unknown-linux-gnu".to_owned(),
        "test",
        Vec::new(),
        rf.clone(),
        BTreeMap::new(),
        None,
    )
    .unwrap();

    let shard = CacheShardDescriptor::new("demo", "lib", "demo");
    let entry = make_entry(&hex_key(101), Verdict::Caught, 7);
    assert!(
        session
            .store()
            .append_and_maybe_compact(&shard, &entry)
            .unwrap()
            .written
    );

    let key_basis_lock = ws_dir.path().join(".turtles/cache/key-basis.lock");
    let shard_lock = shard
        .lock_rel_path()
        .to_confined_path(session.store().cache_root());
    let shard_ndjson = shard
        .shard_rel_path()
        .to_confined_path(session.store().cache_root());
    assert!(key_basis_lock.is_file());
    assert!(shard_lock.is_file());
    assert!(shard_ndjson.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode_of = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode_of(&key_basis_lock), 0o600);
        assert_eq!(mode_of(&shard_lock), 0o600);
        assert_eq!(mode_of(&shard_ndjson), 0o600);

        // Loosen pre-existing lock files to 0644 and prove reopening tightens them via handle-only fchmod.
        for path in [&key_basis_lock, &shard_lock] {
            let h = fs::OpenOptions::new().write(true).open(path).unwrap();
            h.set_permissions(fs::Permissions::from_mode(0o644))
                .unwrap();
        }
        assert_eq!(mode_of(&key_basis_lock), 0o644);
        assert_eq!(mode_of(&shard_lock), 0o644);

        let reopened = VerdictCacheSession::open_for_workspace(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            Vec::new(),
            rf.clone(),
            BTreeMap::new(),
            None,
        )
        .unwrap();
        assert_eq!(
            reopened.store().load_shard(&shard).unwrap().entries.len(),
            1
        );
        assert_eq!(mode_of(&key_basis_lock), 0o600);
        assert_eq!(mode_of(&shard_lock), 0o600);
    }

    // Symlink trap on key-basis.lock fails closed without touching the external target.
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("external.lock");
    write_test_file(&secret, "do-not-modify");

    let sym_ws_dir = tempfile::tempdir().unwrap();
    let sym_sib_dir = tempfile::tempdir().unwrap();
    let sym_ws = create_workspace_with_sibling(sym_ws_dir.path(), sym_sib_dir.path());
    fs::create_dir_all(sym_ws_dir.path().join(".turtles/cache/v1")).unwrap();
    let sym_basis_lock = sym_ws_dir.path().join(".turtles/cache/key-basis.lock");
    if try_create_file_symlink(&secret, &sym_basis_lock) {
        let err = VerdictCacheSession::open_for_workspace(
            &sym_ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            Vec::new(),
            rf,
            BTreeMap::new(),
            None,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));
        assert_eq!(fs::read_to_string(&secret).unwrap(), "do-not-modify");
    }
}

#[test]
fn test_scope_and_reaching_downstream_test_cache_invalidation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    write_test_file(
        &root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/core_lib\", \"crates/consumer\"]\nresolver = \"2\"\n",
    );
    write_test_file(
        &root.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"core_lib\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"consumer\"\nversion = \"0.1.0\"\ndependencies = [\"core_lib\"]\n",
    );
    write_test_file(
        &root.join("crates/core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_test_file(
        &root.join("crates/core_lib/src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    write_test_file(
        &root.join("crates/consumer/Cargo.toml"),
        "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
    );
    write_test_file(
        &root.join("crates/consumer/src/lib.rs"),
        "pub fn wrap(a: i32, b: i32) -> i32 { core_lib::add(a, b) }\n",
    );
    write_test_file(
        &root.join("crates/consumer/tests/cross_it.rs"),
        "#[test]\nfn kills_core() {\n    assert_eq!(core_lib::add(2, 3), 5);\n}\n",
    );

    let ws = discover_workspace(root, &DiscoverOptions::default()).unwrap();
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
    let rf = hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None);

    let mid1 = MutantId::try_from(1).unwrap();
    let fp = Fingerprint::try_from("f".repeat(64)).unwrap();
    let desc = MutantDescriptor {
        mutant_id: mid1,
        fingerprint: fp.clone(),
        file: WorkspaceRelPath::try_from("crates/core_lib/src/lib.rs").unwrap(),
        line: 1,
        column: Some(36),
        end_line: Some(1),
        end_column: Some(37),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        source_snippet: "a + b".to_owned(),
        enclosing_item_path: "add".to_owned(),
    };
    let downstream_test =
        CanonicalTestKey::from_parts("consumer", "test", "cross_it", "kills_core").unwrap();
    let discovered = BTreeMap::from([(
        downstream_test.clone(),
        DiscoveredBaselineTest {
            key: downstream_test.clone(),
            package_name: "consumer".to_owned(),
            executable: PathBuf::from("cross_it"),
            member_dir: root.join("crates/consumer"),
            test_name: "kills_core".to_owned(),
        },
    )]);
    let graph = ReachGraph::from_active_and_hits(
        &[mid1],
        BTreeMap::from([(downstream_test.clone(), BTreeSet::from([mid1]))]),
    );
    let shards = BTreeMap::from([(
        mid1,
        CacheShardDescriptor::new("core_lib", "lib", "core_lib"),
    )]);

    // 1. Record verdict under `-p core_lib --test-package consumer`.
    let mut s_consumer = VerdictCacheSession::open_for_workspace(
        &ws,
        None,
        &cache_rel,
        &out_rel,
        "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu".to_owned(),
        "x86_64-unknown-linux-gnu".to_owned(),
        "test",
        Vec::new(),
        rf.clone(),
        shards.clone(),
        None,
    )
    .unwrap()
    .with_build_packages(vec!["core_lib".to_owned()])
    .with_test_scope(vec!["consumer".to_owned()], false);

    let (shard1, key1) = s_consumer.compute_key(&desc, &graph, &discovered).unwrap();
    let _ = s_consumer
        .record_verdict(
            &shard1,
            &key1,
            &fp,
            Verdict::Caught,
            7,
            Some(downstream_test.clone()),
        )
        .unwrap();

    // 2. Same test scope hits cleanly.
    let mut s_consumer_hit = VerdictCacheSession::open_for_workspace(
        &ws,
        None,
        &cache_rel,
        &out_rel,
        "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu".to_owned(),
        "x86_64-unknown-linux-gnu".to_owned(),
        "test",
        Vec::new(),
        rf.clone(),
        shards.clone(),
        None,
    )
    .unwrap()
    .with_build_packages(vec!["core_lib".to_owned()])
    .with_test_scope(vec!["consumer".to_owned()], false);
    let (shard_hit, key_hit) = s_consumer_hit
        .compute_key(&desc, &graph, &discovered)
        .unwrap();
    assert_eq!(key_hit, key1);
    let hit = s_consumer_hit
        .lookup_with_reason(&shard_hit, &key_hit, Some(&fp))
        .unwrap();
    assert_eq!(hit.entry.as_ref().map(|e| e.verdict), Some(Verdict::Caught));

    // 3. Switching to `--test-workspace` invalidates with `CacheInvalidationReason::ScopeChanged`.
    let mut s_workspace = VerdictCacheSession::open_for_workspace(
        &ws,
        None,
        &cache_rel,
        &out_rel,
        "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu".to_owned(),
        "x86_64-unknown-linux-gnu".to_owned(),
        "test",
        Vec::new(),
        rf.clone(),
        shards.clone(),
        None,
    )
    .unwrap()
    .with_build_packages(vec!["core_lib".to_owned()])
    .with_test_scope(Vec::new(), true);
    let (shard_ws, key_ws) = s_workspace.compute_key(&desc, &graph, &discovered).unwrap();
    assert_ne!(key_ws, key1);
    let miss_scope = s_workspace
        .lookup_with_reason(&shard_ws, &key_ws, Some(&fp))
        .unwrap();
    assert!(miss_scope.entry.is_none());
    assert_eq!(
        miss_scope.invalidation_reason,
        CacheInvalidationReason::ScopeChanged
    );

    // 4. Editing downstream reaching test under unchanged test scope invalidates with `ReachingTestsChanged`.
    write_test_file(
        &root.join("crates/consumer/tests/cross_it.rs"),
        "#[test]\nfn kills_core() {\n    assert_eq!(core_lib::add(4, 6), 10);\n}\n",
    );
    let mut s_after_test_edit = VerdictCacheSession::open_for_workspace(
        &ws,
        None,
        &cache_rel,
        &out_rel,
        "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu".to_owned(),
        "x86_64-unknown-linux-gnu".to_owned(),
        "test",
        Vec::new(),
        rf,
        shards,
        None,
    )
    .unwrap()
    .with_build_packages(vec!["core_lib".to_owned()])
    .with_test_scope(vec!["consumer".to_owned()], false);
    let (shard_edit, key_edit) = s_after_test_edit
        .compute_key(&desc, &graph, &discovered)
        .unwrap();
    assert_ne!(key_edit, key1);
    let miss_test = s_after_test_edit
        .lookup_with_reason(&shard_edit, &key_edit, Some(&fp))
        .unwrap();
    assert!(miss_test.entry.is_none());
    assert_eq!(
        miss_test.invalidation_reason,
        CacheInvalidationReason::ReachingTestsChanged
    );
}

#[test]
fn v5_11_12_cache_filtering_and_root_ignore_soundness() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path().join("ws");
    write_test_file(
        &root.join("Cargo.toml"),
        "[workspace]\nexclude = [\"sub_ws\"]\n[package]\nname = \"cache_filt\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_test_file(
        &root.join("src/lib.rs"),
        "pub mod target;\npub fn add(a: i32, b: i32) -> i32 { a + b + target::zero() }\n",
    );
    write_test_file(
        &root.join("src/target/mod.rs"),
        "pub fn zero() -> i32 { 0 }\n",
    );
    write_test_file(
        &root.join("sub_ws/Cargo.toml"),
        "[package]\nname = \"sub_ws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_test_file(&root.join("sub_ws/target/debug/artifact"), "v1");
    write_test_file(&root.join("training/.venv/py"), "v1");
    write_test_file(&root.join("frontend/node_modules/js"), "v1");
    write_test_file(&root.join("scripts/__pycache__/a.pyc"), "v1");
    write_test_file(&root.join(".mypy_cache/c.json"), "v1");
    write_test_file(&root.join("ignored_gen/out.dat"), "v1");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("/nonexistent/outside", root.join("training/.venv/link")).unwrap();
        symlink(
            "/nonexistent/outside",
            root.join("frontend/node_modules/link"),
        )
        .unwrap();
        symlink(
            "/nonexistent/outside",
            root.join("sub_ws/target/debug/link"),
        )
        .unwrap();
    }

    let ws = discover_workspace(&root, &DiscoverOptions::default()).unwrap();
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let out_rel = WorkspaceRelPath::try_from("target/turtles").unwrap();
    let mid1 = MutantId::try_from(1).unwrap();
    let fp = Fingerprint::try_from("c".repeat(64)).unwrap();
    let t1 = CanonicalTestKey::try_from("cache_filt::tests::t1").unwrap();
    let discovered = BTreeMap::from([(
        t1.clone(),
        DiscoveredBaselineTest {
            key: t1.clone(),
            package_name: "cache_filt".to_owned(),
            executable: PathBuf::from("cache_filt_t"),
            member_dir: root.clone(),
            test_name: "tests::t1".to_owned(),
        },
    )]);
    let graph = ReachGraph::from_active_and_hits(
        &[mid1],
        BTreeMap::from([(t1.clone(), BTreeSet::from([mid1]))]),
    );
    let desc = MutantDescriptor {
        mutant_id: mid1,
        fingerprint: fp.clone(),
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 2,
        column: Some(1),
        end_line: Some(2),
        end_column: Some(5),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        source_snippet: "a + b".to_owned(),
        enclosing_item_path: "add".to_owned(),
    };
    let rf = hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None);
    let shards = BTreeMap::from([(
        mid1,
        CacheShardDescriptor::new("cache_filt", "lib", "cache_filt"),
    )]);

    // Custom <cache_dir>/.gitignore stays untouched.
    let cache_gi = root.join(".turtles/cache/.gitignore");
    write_test_file(&cache_gi, "# custom user ignore\n*\n");

    let open_session = |metrics: Option<CacheMetrics>| {
        VerdictCacheSession::open_for_workspace(
            &ws,
            None,
            &cache_rel,
            &out_rel,
            "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            Vec::new(),
            rf.clone(),
            shards.clone(),
            metrics,
        )
    };

    // Absent root .gitignore succeeds cleanly and records verdict.
    let mut s0 = open_session(None).unwrap();
    let (sh0, k0) = s0.compute_key(&desc, &graph, &discovered).unwrap();
    let _ = s0
        .record_verdict(&sh0, &k0, &fp, Verdict::Caught, 5, Some(t1.clone()))
        .unwrap();
    assert_eq!(
        fs::read_to_string(&cache_gi).unwrap(),
        "# custom user ignore\n*\n"
    );

    // Adding root .gitignore skips ignored_gen/ even when it contains an escaping symlink
    // and invalidates verdict cache with AssetChanged.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("/nonexistent/outside", root.join("ignored_gen/link")).unwrap();
    }
    write_test_file(&root.join(".gitignore"), "target/\nignored_gen/\n");
    let mut s1 = open_session(None).unwrap();
    let (sh1, k1) = s1.compute_key(&desc, &graph, &discovered).unwrap();
    assert_ne!(k1, k0);
    let miss_add = s1.lookup_with_reason(&sh1, &k1, Some(&fp)).unwrap();
    assert!(miss_add.entry.is_none());
    assert_eq!(
        miss_add.invalidation_reason,
        CacheInvalidationReason::AssetChanged
    );
    let _ = s1
        .record_verdict(&sh1, &k1, &fp, Verdict::Caught, 5, Some(t1.clone()))
        .unwrap();

    // Mutating contents inside skipped dirs yields 100% cache hit.
    write_test_file(&root.join("training/.venv/py"), "v2");
    write_test_file(&root.join("frontend/node_modules/js"), "v2");
    write_test_file(&root.join("scripts/__pycache__/a.pyc"), "v2");
    write_test_file(&root.join(".mypy_cache/c.json"), "v2");
    write_test_file(&root.join("ignored_gen/out.dat"), "v2");
    write_test_file(&root.join("sub_ws/target/debug/artifact"), "v2");
    let mut s_hit = open_session(None).unwrap();
    let (sh_hit, k_hit) = s_hit.compute_key(&desc, &graph, &discovered).unwrap();
    assert_eq!(k_hit, k1);
    assert_eq!(
        s_hit
            .lookup_with_reason(&sh_hit, &k_hit, Some(&fp))
            .unwrap()
            .entry
            .as_ref()
            .map(|e| e.verdict),
        Some(Verdict::Caught)
    );

    // Editing root .gitignore invalidates verdict cache with AssetChanged.
    write_test_file(&root.join(".gitignore"), "target/\nignored_gen/\n*.env\n");
    let mut s2 = open_session(None).unwrap();
    let (sh2, k2) = s2.compute_key(&desc, &graph, &discovered).unwrap();
    assert_ne!(k2, k1);
    let miss_edit = s2.lookup_with_reason(&sh2, &k2, Some(&fp)).unwrap();
    assert!(miss_edit.entry.is_none());
    assert_eq!(
        miss_edit.invalidation_reason,
        CacheInvalidationReason::AssetChanged
    );

    // Deleting root .gitignore exposes ignored_gen/link (fail-closed) and restores key k0
    // once removed.
    fs::remove_file(root.join(".gitignore")).unwrap();
    #[cfg(unix)]
    {
        assert!(open_session(None).is_err());
        fs::remove_file(root.join("ignored_gen/link")).unwrap();
    }
    let mut s_del = open_session(None).unwrap();
    let (sh_del, k_del) = s_del.compute_key(&desc, &graph, &discovered).unwrap();
    assert_eq!(k_del, k0);
    assert_eq!(
        s_del
            .lookup_with_reason(&sh_del, &k_del, Some(&fp))
            .unwrap()
            .entry
            .as_ref()
            .map(|e| e.verdict),
        Some(Verdict::Caught)
    );
    assert_eq!(
        fs::read_to_string(&cache_gi).unwrap(),
        "# custom user ignore\n*\n"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let meter = provider.meter("turtles-cache-filt-test");
        let metrics = CacheMetrics::new(&meter);

        // Symlinked root .gitignore fails closed and increments storage.confinement.rejected_total.
        write_test_file(&root.join("real_ignore"), "target/\n");
        symlink("real_ignore", root.join(".gitignore")).unwrap();
        let err = open_session(Some(metrics.clone())).unwrap_err();
        assert!(matches!(
            err,
            ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));
        assert!(counter_sum(&reader, "storage.confinement.rejected_total") >= 1);
        fs::remove_file(root.join(".gitignore")).unwrap();

        // Escaping symlink in src/target/ fails closed even when target/ is ignored.
        write_test_file(&root.join(".gitignore"), "target/\n");
        symlink("/nonexistent/escape", root.join("src/target/esc.rs")).unwrap();
        let before = counter_sum(&reader, "storage.confinement.rejected_total");
        let err = open_session(Some(metrics)).unwrap_err();
        assert!(matches!(
            err,
            ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));
        assert!(counter_sum(&reader, "storage.confinement.rejected_total") > before);
    }
}

#[test]
fn v5_13_enclosing_toolchain_and_sibling_invalidation() {
    let base = tempfile::tempdir().unwrap();
    let ceiling = base.path().join("repo");
    let nested = ceiling.join("apps/svc");
    let sib = ceiling.join("libs/helper");
    fs::create_dir_all(nested.join("src")).unwrap();
    fs::create_dir_all(sib.join("src")).unwrap();
    write_test_file(
        &ceiling.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.89.0\"\n",
    );
    write_test_file(
        &sib.join("Cargo.toml"),
        "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_test_file(&sib.join("src/lib.rs"), "pub fn k() -> i32 { 7 }\n");
    write_test_file(
        &nested.join("Cargo.toml"),
        "[package]\nname = \"svc\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nhelper = { path = \"../../libs/helper\" }\n",
    );
    write_test_file(
        &nested.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"helper\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"svc\"\nversion = \"0.1.0\"\ndependencies = [\"helper\"]\n",
    );
    write_test_file(
        &nested.join("src/lib.rs"),
        "pub fn f() -> i32 { helper::k() }\n",
    );

    let ws = turtles_exec::discover_workspace(
        &ceiling,
        &turtles_exec::DiscoverOptions {
            manifest_path: Some(WorkspaceRelPath::try_from("apps/svc/Cargo.toml").unwrap()),
            ..turtles_exec::DiscoverOptions::default()
        },
    )
    .unwrap();
    let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();
    let mid1 = MutantId::try_from(1).unwrap();
    let fp = Fingerprint::try_from("d".repeat(64)).unwrap();
    let test_key = CanonicalTestKey::try_from("svc::tests::it").unwrap();
    let desc = MutantDescriptor {
        mutant_id: mid1,
        fingerprint: fp.clone(),
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 1,
        column: Some(1),
        end_line: Some(1),
        end_column: Some(5),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        source_snippet: "helper::k()".to_owned(),
        enclosing_item_path: "f".to_owned(),
    };
    let graph = ReachGraph::from_active_and_hits(
        &[mid1],
        BTreeMap::from([(test_key.clone(), BTreeSet::from([mid1]))]),
    );
    let discovered = BTreeMap::from([(
        test_key.clone(),
        DiscoveredBaselineTest {
            key: test_key.clone(),
            package_name: "svc".to_owned(),
            executable: PathBuf::from("svc_t"),
            member_dir: nested.clone(),
            test_name: "tests::it".to_owned(),
        },
    )]);
    let rf = hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None);

    let open = || {
        VerdictCacheSession::open_for_workspace(
            &ws,
            None,
            &cache_dir,
            &output_dir,
            "rustc 1.89.0".to_owned(),
            "x86_64-unknown-linux-gnu".to_owned(),
            "test",
            vec![],
            rf.clone(),
            BTreeMap::from([(mid1, CacheShardDescriptor::new("svc", "lib", "svc"))]),
            None,
        )
        .unwrap()
    };

    let mut s1 = open();
    let (sh1, k1) = s1.compute_key(&desc, &graph, &discovered).unwrap();
    let _ = s1
        .record_verdict(&sh1, &k1, &fp, Verdict::Caught, 1, Some(test_key.clone()))
        .unwrap();
    drop(s1);

    write_test_file(
        &ceiling.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.100.0\"\n",
    );
    let mut s2 = open();
    let (sh2, k2) = s2.compute_key(&desc, &graph, &discovered).unwrap();
    assert_ne!(k1, k2);
    let lookup = s2.lookup_with_reason(&sh2, &k2, Some(&fp)).unwrap();
    assert!(lookup.entry.is_none());
    assert_eq!(
        lookup.invalidation_reason,
        CacheInvalidationReason::ToolchainChanged
    );
}

#[test]
fn v5_parallel_snapshot_determinism_stray_immunity_symlink_and_session_parity() {
    let dir = tempfile::tempdir().unwrap();
    let ws_root = dir.path().join("ws");
    let sib_root = dir.path().join("sib");
    let ws = create_workspace_with_sibling(&ws_root, &sib_root);
    write_test_file(&ws_root.join("stray/notes.log"), "v1\n");
    let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let output_dir = WorkspaceRelPath::try_from("target/turtles").unwrap();

    let s1 = turtles_exec::hash_workspace_and_sibling_sources_parallel(
        &ws,
        &cache_dir,
        &output_dir,
        1,
        None,
    )
    .unwrap();
    let s4 = turtles_exec::hash_workspace_and_sibling_sources_parallel(
        &ws,
        &cache_dir,
        &output_dir,
        4,
        None,
    )
    .unwrap();
    let compat = hash_workspace_and_sibling_sources(&ws, &cache_dir, &output_dir, None).unwrap();
    assert_eq!(s1, s4);
    assert_eq!(s1, compat);

    // Stray file edits do not affect parallel snapshot digests.
    write_test_file(&ws_root.join("stray/notes.log"), "v2\n");
    let s4_after_stray = turtles_exec::hash_workspace_and_sibling_sources_parallel(
        &ws,
        &cache_dir,
        &output_dir,
        4,
        None,
    )
    .unwrap();
    assert_eq!(s4_after_stray, s1);

    // Symlink in sibling fails closed and increments storage.confinement.rejected_total.
    let outside = dir.path().join("outside.rs");
    write_test_file(&outside, "pub fn x() {}\n");
    let link_path = sib_root.join("escape.rs");
    if try_create_file_symlink(&outside, &link_path) {
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = CacheMetrics::new(&provider.meter("turtles-exec"));
        let err = turtles_exec::hash_workspace_and_sibling_sources_parallel(
            &ws,
            &cache_dir,
            &output_dir,
            4,
            Some(&metrics),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));
        assert!(counter_sum(&reader, "storage.confinement.rejected_total") >= 1);
        fs::remove_file(&link_path).unwrap();
    }

    // open_for_workspace_with_snapshot produces identical cache keys to open_for_workspace.
    let mid1 = MutantId::try_from(1).unwrap();
    let fp = Fingerprint::try_from("e".repeat(64)).unwrap();
    let test_key = CanonicalTestKey::try_from("demo::tests::t").unwrap();
    let desc = MutantDescriptor {
        mutant_id: mid1,
        fingerprint: fp,
        file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        line: 1,
        column: Some(1),
        end_line: Some(1),
        end_column: Some(5),
        operator: "+".to_owned(),
        replacement: "-".to_owned(),
        source_snippet: "a + b".to_owned(),
        enclosing_item_path: "add".to_owned(),
    };
    let graph = ReachGraph::from_active_and_hits(
        &[mid1],
        BTreeMap::from([(test_key.clone(), BTreeSet::from([mid1]))]),
    );
    let discovered = BTreeMap::from([(
        test_key.clone(),
        DiscoveredBaselineTest {
            key: test_key,
            package_name: "demo".to_owned(),
            executable: PathBuf::from("demo_t"),
            member_dir: ws_root,
            test_name: "tests::t".to_owned(),
        },
    )]);
    let rf = hash_effective_rustflags_values("x86_64-unknown-linux-gnu", None, None, None, None);
    let shards = BTreeMap::from([(mid1, CacheShardDescriptor::new("demo", "lib", "demo"))]);

    let fresh = VerdictCacheSession::open_for_workspace(
        &ws,
        None,
        &cache_dir,
        &output_dir,
        "rustc 1.89.0".to_owned(),
        "x86_64-unknown-linux-gnu".to_owned(),
        "test",
        vec![],
        rf.clone(),
        shards.clone(),
        None,
    )
    .unwrap();
    let reused = VerdictCacheSession::open_for_workspace_with_snapshot(
        &ws,
        None,
        &cache_dir,
        &output_dir,
        "rustc 1.89.0".to_owned(),
        "x86_64-unknown-linux-gnu".to_owned(),
        "test",
        vec![],
        rf,
        shards,
        None,
        Some(s4),
        4,
    )
    .unwrap();
    assert_eq!(
        fresh.compute_key(&desc, &graph, &discovered).unwrap(),
        reused.compute_key(&desc, &graph, &discovered).unwrap(),
    );
}
