#![forbid(unsafe_code)]

mod common;

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use common::{build_fixture_workspace, fp, mid, rel, write_file};
use process_wrap::std::CommandWrap;
use turtles_exec::{
    BaselineCommandRunner, BaselineRunConfig, CACHE_FORMAT_VERSION, CacheKeyEnvironment,
    CacheShardDescriptor, CancellationToken, EarlyStopCommandOutput, IsolatedCommandOutput,
    IsolatedCommandSpec, LibtestEarlyStopPolicy, MutantDescriptor, MutantRunConfig, PipeReaderSlot,
    ProcessBaselineCommandRunner, SourceCategoryDigests, SystemClock, VerdictCacheSession,
    VerdictCacheStore, WorkspaceSourceSnapshot, execute_mutants, execute_mutants_with_cache,
    hash_effective_rustflags_values, run_baseline_with_targets,
    run_isolated_command_with_early_stop_and_pipe_slot, run_isolated_command_with_pipe_slot,
};
use turtles_model::{
    AttributionSpan, CacheKey, ExitCode, MutantSpanKind, TimeoutMultiplier, Verdict,
    WorkspaceAttributionMap, WorkspaceRelPath,
};

const HELPER_MODE_ENV: &str = "TURTLES_INT_PIPE_HELPER_MODE";
const HELPER_TAG_ENV: &str = "TURTLES_INT_PIPE_HELPER_TAG";
const HELPER_LOCK_ENV: &str = "TURTLES_INT_PIPE_LOCK_PATH";
const HELPER_READY_ENV: &str = "TURTLES_INT_PIPE_READY_PATH";

fn desc(id: u32, line: u32) -> MutantDescriptor {
    MutantDescriptor {
        mutant_id: mid(id),
        fingerprint: fp(id as u8),
        file: rel("src/lib.rs"),
        line,
        column: Some(1),
        end_line: Some(line),
        end_column: Some(10),
        operator: "bool".to_owned(),
        replacement: "false".to_owned(),
        source_snippet: "true".to_owned(),
        enclosing_item_path: format!("fn_{id}"),
    }
}

fn maybe_run_helper() {
    let Ok(mode) = std::env::var(HELPER_MODE_ENV) else {
        return;
    };
    match mode.as_str() {
        "echo" => {
            let tag = std::env::var(HELPER_TAG_ENV).unwrap_or_default();
            let _ = write!(std::io::stdout(), "out:{tag}");
            let _ = std::io::stdout().flush();
            let _ = write!(std::io::stderr(), "err:{tag}");
            let _ = std::io::stderr().flush();
            std::process::exit(0);
        }
        "flood_out" => {
            let _ = std::io::stdout().write_all(&vec![b'O'; 64 * 1024]);
            let _ = std::io::stdout().flush();
            std::process::exit(0);
        }
        "flood_err" => {
            let _ = std::io::stderr().write_all(&vec![b'E'; 64 * 1024]);
            let _ = std::io::stderr().flush();
            std::process::exit(0);
        }
        "early_stop" => {
            let _ = writeln!(std::io::stdout(), "running 2 tests");
            let _ = writeln!(std::io::stdout(), "test t_first ... FAILED");
            let _ = std::io::stdout().flush();
            thread::sleep(Duration::from_secs(30));
            std::process::exit(101);
        }
        "grandchild_lock" => {
            let exe = std::env::current_exe().expect("current exe");
            let lock_path = std::env::var_os(HELPER_LOCK_ENV).expect("lock env");
            let ready_path = std::env::var_os(HELPER_READY_ENV).expect("ready env");
            let mut cmd = CommandWrap::with_new(exe, |c| {
                c.args(["--exact", "pipe_helper_entry", "--nocapture"])
                    .env(HELPER_MODE_ENV, "hold_lock")
                    .env(HELPER_LOCK_ENV, lock_path)
                    .env(HELPER_READY_ENV, ready_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit());
            });
            let _child = cmd.spawn().expect("spawn locking grandchild");
            thread::sleep(Duration::from_secs(30));
            std::process::exit(0);
        }
        "hold_lock" => {
            let lock_path = std::env::var_os(HELPER_LOCK_ENV).expect("lock env");
            let ready_path = std::env::var_os(HELPER_READY_ENV).expect("ready env");
            let f = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(lock_path)
                .expect("open lock");
            f.lock().expect("lock file");
            fs::write(ready_path, "locked").expect("write ready");
            thread::sleep(Duration::from_secs(30));
            drop(f);
            std::process::exit(0);
        }
        _ => {}
    }
}

#[test]
fn pipe_helper_entry() {
    maybe_run_helper();
}

fn helper_spec(dir: &Path, mode: &str, timeout: Duration) -> IsolatedCommandSpec {
    IsolatedCommandSpec {
        program: std::env::current_exe()
            .expect("current exe")
            .into_os_string(),
        args: vec![
            OsString::from("--exact"),
            OsString::from("pipe_helper_entry"),
            OsString::from("--nocapture"),
        ],
        current_dir: dir.to_path_buf(),
        env_set: vec![(OsString::from(HELPER_MODE_ENV), OsString::from(mode))],
        env_remove: Vec::new(),
        timeout,
        max_stdout_bytes: 16 * 1024,
        max_stderr_bytes: 16 * 1024,
    }
}

fn assert_lock_released(lock_path: &Path) {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_path)
        .expect("reopen lock");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match f.try_lock() {
            Ok(()) => return,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Err(err) => panic!("grandchild lock still held after teardown: {err:?}"),
        }
    }
}

#[test]
fn pipe_reader_slot_reuses_threads_isolates_children_handles_overflow_and_unblocks_leaked_fd() {
    let dir = tempfile::tempdir().unwrap();
    let cancel = CancellationToken::new();
    let slot = PipeReaderSlot::new().unwrap();
    let initial_ids = slot.thread_ids();

    for i in 0..10u32 {
        let tag = format!("child-{i}");
        let mut spec = helper_spec(dir.path(), "echo", Duration::from_secs(10));
        spec.env_set
            .push((OsString::from(HELPER_TAG_ENV), OsString::from(&tag)));
        let out = run_isolated_command_with_pipe_slot(&spec, &cancel, Some(&slot)).unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(&format!("out:{tag}")),
            "stdout bleed or mismatch on {tag}"
        );
        assert_eq!(String::from_utf8_lossy(&out.stderr), format!("err:{tag}"));
        assert_eq!(slot.thread_ids(), initial_ids);
    }
    assert_eq!(slot.jobs_completed(), 10);

    // Byte-cap overflow on both streams followed by clean recovery on the same slot.
    let mut out_cap = helper_spec(dir.path(), "flood_out", Duration::from_secs(10));
    out_cap.max_stdout_bytes = 256;
    assert_eq!(
        run_isolated_command_with_pipe_slot(&out_cap, &cancel, Some(&slot))
            .unwrap()
            .output_limit_exceeded,
        Some("stdout")
    );
    let mut err_cap = helper_spec(dir.path(), "flood_err", Duration::from_secs(10));
    err_cap.max_stderr_bytes = 256;
    assert_eq!(
        run_isolated_command_with_pipe_slot(&err_cap, &cancel, Some(&slot))
            .unwrap()
            .output_limit_exceeded,
        Some("stderr")
    );

    // Early-stop on pooled stdout thread terminates promptly.
    let es_spec = helper_spec(dir.path(), "early_stop", Duration::from_secs(10));
    let es_policy = LibtestEarlyStopPolicy {
        ordered_test_names: vec!["t_first".to_owned(), "t_second".to_owned()],
        grace_after_non_first_failure: Duration::from_millis(50),
    };
    let es_out = run_isolated_command_with_early_stop_and_pipe_slot(
        &es_spec,
        &cancel,
        &es_policy,
        Some(&slot),
    )
    .unwrap();
    assert!(es_out.early_stopped);
    assert!(String::from_utf8_lossy(&es_out.output.stdout).contains("t_first ... FAILED"));
    assert_eq!(slot.thread_ids(), initial_ids);

    // Timeout with leaked grandchild FD holding exclusive file lock unblocks and releases lock.
    let lock_path = dir.path().join("gc.lock");
    let ready_path = dir.path().join("gc.ready");
    let mut lock_spec = helper_spec(dir.path(), "grandchild_lock", Duration::from_millis(400));
    lock_spec.env_set.push((
        OsString::from(HELPER_LOCK_ENV),
        lock_path.as_os_str().to_os_string(),
    ));
    lock_spec.env_set.push((
        OsString::from(HELPER_READY_ENV),
        ready_path.as_os_str().to_os_string(),
    ));
    let wait_deadline = Instant::now() + Duration::from_secs(10);
    let timeout_out =
        run_isolated_command_with_pipe_slot(&lock_spec, &cancel, Some(&slot)).unwrap();
    assert!(timeout_out.timed_out);
    if ready_path.exists() {
        assert_lock_released(&lock_path);
    } else {
        assert!(Instant::now() < wait_deadline);
    }
    assert_eq!(slot.thread_ids(), initial_ids);
    let completed = slot.jobs_completed();
    assert_eq!(completed, 14);
    drop(slot);

    // Concurrent slots keep disjoint thread IDs.
    thread::scope(|scope| {
        let mut handles = Vec::new();
        for w in 0..3u32 {
            let work_dir = dir.path().to_path_buf();
            let cancel_ref = &cancel;
            handles.push(scope.spawn(move || {
                let s = PipeReaderSlot::new().unwrap();
                let ids = s.thread_ids();
                for j in 0..4u32 {
                    let tag = format!("w{w}-j{j}");
                    let mut spec = helper_spec(&work_dir, "echo", Duration::from_secs(10));
                    spec.env_set
                        .push((OsString::from(HELPER_TAG_ENV), OsString::from(&tag)));
                    let out =
                        run_isolated_command_with_pipe_slot(&spec, cancel_ref, Some(&s)).unwrap();
                    assert!(String::from_utf8_lossy(&out.stdout).contains(&format!("out:{tag}")));
                    assert_eq!(s.thread_ids(), ids);
                }
                assert_eq!(s.jobs_completed(), 4);
                ids
            }));
        }
        let mut seen = HashSet::new();
        for h in handles {
            let (a, b) = h.join().unwrap();
            assert!(seen.insert(a));
            assert!(seen.insert(b));
        }
    });
}

struct CountingRunner {
    spawns: AtomicU64,
    max_argv_bytes: std::sync::Mutex<usize>,
}

impl CountingRunner {
    fn new() -> Self {
        Self {
            spawns: AtomicU64::new(0),
            max_argv_bytes: std::sync::Mutex::new(0),
        }
    }

    fn record(&self, spec: &IsolatedCommandSpec) {
        self.spawns.fetch_add(1, Ordering::AcqRel);
        let bytes = spec.program.len() + spec.args.iter().map(|a| a.len() + 3).sum::<usize>() + 4;
        let mut guard = self.max_argv_bytes.lock().unwrap();
        *guard = (*guard).max(bytes);
    }
}

impl BaselineCommandRunner for CountingRunner {
    fn run_command(
        &self,
        spec: &IsolatedCommandSpec,
        cancel: &CancellationToken,
    ) -> Result<IsolatedCommandOutput, turtles_exec::ExecError> {
        self.record(spec);
        ProcessBaselineCommandRunner.run_command(spec, cancel)
    }

    fn run_command_with_pipe_slot(
        &self,
        spec: &IsolatedCommandSpec,
        cancel: &CancellationToken,
        pipe_slot: Option<&PipeReaderSlot>,
    ) -> Result<IsolatedCommandOutput, turtles_exec::ExecError> {
        self.record(spec);
        ProcessBaselineCommandRunner.run_command_with_pipe_slot(spec, cancel, pipe_slot)
    }

    fn run_command_with_early_stop_and_pipe_slot(
        &self,
        spec: &IsolatedCommandSpec,
        cancel: &CancellationToken,
        policy: &LibtestEarlyStopPolicy,
        pipe_slot: Option<&PipeReaderSlot>,
    ) -> Result<EarlyStopCommandOutput, turtles_exec::ExecError> {
        self.record(spec);
        ProcessBaselineCommandRunner
            .run_command_with_early_stop_and_pipe_slot(spec, cancel, policy, pipe_slot)
    }
}

fn make_cache_session(dir: &Path, ids: &[u32]) -> VerdictCacheSession {
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let store = VerdictCacheStore::open(dir, &cache_rel, None).unwrap();
    let dummy = CacheKey::try_from("1".repeat(64)).unwrap();
    let env = CacheKeyEnvironment {
        cache_format_version: CACHE_FORMAT_VERSION,
        turtles_version: "0.5.5".to_owned(),
        rustc_version_verbose: "rustc 1.100.0\nhost: x86_64-unknown-linux-gnu".to_owned(),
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
            combined_sources_blake3: dummy.clone(),
            workspace_file_hashes: BTreeMap::from([("src/lib.rs".to_owned(), dummy)]),
            sibling_file_hashes: BTreeMap::new(),
            category_digests: SourceCategoryDigests::default(),
        },
        member_dir_prefixes: BTreeMap::from([("bi_ws".to_owned(), String::new())]),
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
        weak_mutation_enabled: false,
        test_targets: Vec::new(),
        test_lib: false,
        manifest_path: None,
        mirrored_sibling_assets_blake3: turtles_exec::empty_mirrored_sibling_assets_blake3(),
    };
    let shards = ids
        .iter()
        .map(|&id| (mid(id), CacheShardDescriptor::new("bi_ws", "lib", "bi_ws")))
        .collect();
    VerdictCacheSession::from_parts(store, env, shards)
}

#[test]
fn binary_grouped_batching_and_adaptive_bisect_prevent_false_timeouts_and_skip_cache() {
    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("bi_ws");
    write_file(
        &ws_root.join("Cargo.toml"),
        "[package]\nname = \"bi_ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n",
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        r#"pub fn active_mode() -> u32 {
    __turtles_runtime::record_reach(1);
    __turtles_runtime::record_reach(2);
    __turtles_runtime::record_reach(3);
    __turtles_runtime::record_reach(4);
    __turtles_runtime::active_mutant()
}

#[cfg(test)]
mod unit {
    use std::time::Duration;
    #[test] fn u0() { if super::active_mode() == 3 { panic!("caught by u0"); } }
    #[test] fn u1() { let _ = super::active_mode(); }
    #[test] fn u2() {
        let m = super::active_mode();
        if m == 1 {
            std::thread::sleep(Duration::from_millis(1_300));
        }
    }
    #[test] fn u3() {
        let m = super::active_mode();
        if m == 2 || m == 3 {
            loop { std::thread::sleep(Duration::from_millis(50)); }
        }
    }
}
"#,
    );
    write_file(
        &ws_root.join("tests/ext.rs"),
        r#"#[test] fn e0() { let _ = bi_ws::active_mode(); }
#[test] fn e1() { let _ = bi_ws::active_mode(); }
#[test] fn e2() { if bi_ws::active_mode() == 4 { panic!("caught by e2"); } }
"#,
    );

    let mut attr_map = WorkspaceAttributionMap::new();
    attr_map.insert(
        rel("src/lib.rs"),
        (1..=4usize)
            .map(|id| AttributionSpan {
                start_byte: id * 10,
                end_byte: id * 10 + 5,
                kind: MutantSpanKind::NodeWrapper(vec![mid(id as u32)]),
            })
            .collect(),
    );

    let (workspace, scratch, prune) =
        build_fixture_workspace(&ws_root, 4, vec![mid(1), mid(2), mid(3), mid(4)], attr_map);
    let clock = SystemClock::new();
    let baseline_cfg = BaselineRunConfig {
        timeout_multiplier: TimeoutMultiplier::default(),
        min_timeout_ms: 5_000,
        jobs: 2,
        ..BaselineRunConfig::default()
    };
    let baseline = run_baseline_with_targets(
        &workspace,
        &scratch,
        &prune,
        4,
        &ProcessBaselineCommandRunner,
        &clock,
        &baseline_cfg,
        &CancellationToken::new(),
    )
    .expect("baseline must pass");

    let runner = CountingRunner::new();
    let cfg = MutantRunConfig {
        jobs: 2,
        run_id: "int-batch-bisect".to_owned(),
        ..MutantRunConfig::default()
    };
    let cache_dir = base.path().join("cache_host");
    fs::create_dir_all(&cache_dir).unwrap();
    let mut cold_cache = make_cache_session(&cache_dir, &[1, 2, 3, 4]);
    let cold = execute_mutants_with_cache(
        &[desc(1, 2), desc(2, 3), desc(3, 4), desc(4, 5)],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &runner,
        &clock,
        &cfg,
        &CancellationToken::new(),
        None,
        Some(&mut cold_cache),
    )
    .expect("mutant execution must succeed");

    assert_eq!(cold.exit_code, ExitCode::MissedMutant);
    assert_eq!(cold.outcomes[0].verdict, Verdict::Missed);
    assert_eq!(cold.outcomes[1].verdict, Verdict::Timeout);
    assert!(!cold.outcomes[1].cached);
    let reason = cold.outcomes[1].status_reason.as_deref().unwrap_or("");
    assert!(reason.contains("timeout_limit_ms=5000"), "got {reason}");
    assert!(reason.contains("cached=false"), "got {reason}");
    assert_eq!(cold.outcomes[2].verdict, Verdict::Caught);
    assert!(
        cold.outcomes[2]
            .killing_test
            .as_ref()
            .unwrap()
            .as_str()
            .ends_with("u0")
    );
    assert_eq!(cold.outcomes[3].verdict, Verdict::Caught);
    assert!(
        cold.outcomes[3]
            .killing_test
            .as_ref()
            .unwrap()
            .as_str()
            .ends_with("e2")
    );
    assert!(*runner.max_argv_bytes.lock().unwrap() < 32 * 1024);

    // Mutant 4 (caught by e2 in ext binary) takes at most 2 binary-grouped spawns (unit + ext).
    let single_runner = CountingRunner::new();
    let single = execute_mutants(
        &[desc(4, 5)],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &single_runner,
        &clock,
        &MutantRunConfig {
            jobs: 1,
            run_id: "int-single-m4".to_owned(),
            ..MutantRunConfig::default()
        },
        &CancellationToken::new(),
        None,
    )
    .unwrap();
    assert_eq!(single.outcomes[0].verdict, Verdict::Caught);
    assert!(
        single_runner.spawns.load(Ordering::Acquire) <= 2,
        "binary-grouped fast batching must collapse 7 tests across 2 binaries into <= 2 spawns, got {}",
        single_runner.spawns.load(Ordering::Acquire)
    );

    // Warm rerun: Missed (1) and Caught (3, 4) hit cache; Timeout (2) is NEVER cached.
    let mut warm_cache = make_cache_session(&cache_dir, &[1, 2, 3, 4]);
    let warm = execute_mutants_with_cache(
        &[desc(1, 2), desc(2, 3), desc(3, 4), desc(4, 5)],
        &baseline.outcome.reach_graph,
        &baseline.outcome.timings,
        &baseline.discovered_tests,
        &scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &cfg,
        &CancellationToken::new(),
        None,
        Some(&mut warm_cache),
    )
    .unwrap();
    assert_eq!(warm.cache_hits, 3);
    assert_eq!(warm.cache_misses, 1);
    assert_eq!(warm.outcomes[1].verdict, Verdict::Timeout);
    assert!(!warm.outcomes[1].cached);
}
