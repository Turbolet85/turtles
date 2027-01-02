#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::Value as JsonValue;
use turtles_cli::telemetry::is_allowed_telemetry_key;
use turtles_exec::{
    CancellationToken, DiscoverOptions, ScratchReuseOptions, discover_workspace,
    ensure_confined_scratch_pool_dir, prepare_reusable_scratch,
};
use turtles_model::{
    CliConfigOverrides, ExitCode, ResolvedRunConfig, WorkspaceRelPath, open_confined_lock_file,
};

use common::{cargo_turtles_bin, snapshot_tree_blake3, turtles_bin, write_file};

fn seed_workspace(root: &Path, name: &str) {
    write_file(
        &root.join("Cargo.toml"),
        &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
    );
    write_file(
        &root.join("src/lib.rs"),
        "pub mod extra;\npub fn add(a: i32, b: i32) -> i32 { a + b }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn checks() {\n        assert_eq!(super::add(2, 3), 5);\n        assert_eq!(super::extra::mul(2, 3), 6);\n    }\n}\n",
    );
    write_file(
        &root.join("src/extra.rs"),
        "pub fn mul(a: i32, b: i32) -> i32 { a * b }\n",
    );
}

fn age_file(path: &Path, secs_ago: u64) {
    let old = SystemTime::now() - Duration::from_secs(secs_ago);
    let f = fs::OpenOptions::new().write(true).open(path).unwrap();
    f.set_modified(old).unwrap();
}

fn read_diag_records(diag_path: &Path) -> Vec<JsonValue> {
    let raw = fs::read_to_string(diag_path).expect("read diagnostics.jsonl");
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<JsonValue>(l).expect("parse diagnostics line"))
        .collect()
}

fn assert_diag_keys_and_no_host_paths(records: &[JsonValue], forbidden: &[&str]) {
    for rec in records {
        if let Some(fields) = rec.get("fields").and_then(JsonValue::as_object) {
            for k in fields.keys() {
                assert!(
                    is_allowed_telemetry_key(k),
                    "unregistered diagnostics key {k:?} in {rec}"
                );
            }
        }
        let line = rec.to_string();
        for pat in forbidden {
            assert!(
                !line.contains(pat),
                "diagnostics leaked forbidden path {pat:?} in {line}"
            );
        }
    }
}

fn find_slot_dirs(pool_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for entry in fs::read_dir(pool_dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().unwrap().is_dir() && name.starts_with("turtles-scratch-") {
            dirs.push(entry.path());
        }
    }
    dirs.sort();
    dirs
}

fn find_sync_index(pool_dir: &Path) -> PathBuf {
    for entry in fs::read_dir(pool_dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("slot-") && name.ends_with(".sync-index.json") {
            return entry.path();
        }
    }
    panic!("expected slot-*.sync-index.json in pool");
}

fn find_disk_ratio(records: &[JsonValue]) -> Option<f64> {
    let mut ratio = None;
    for rec in records {
        let raw = rec.to_string();
        if raw.contains("turtles.scratch.disk_ratio")
            && let Some(arr) = rec.get("resourceMetrics").and_then(JsonValue::as_array)
        {
            for rm in arr {
                if let Some(sms) = rm.get("scopeMetrics").and_then(JsonValue::as_array) {
                    for sm in sms {
                        if let Some(ms) = sm.get("metrics").and_then(JsonValue::as_array) {
                            for m in ms {
                                if m.get("name").and_then(JsonValue::as_str)
                                    == Some("turtles.scratch.disk_ratio")
                                    && let Some(dp) = m
                                        .pointer("/gauge/dataPoints/0/asDouble")
                                        .and_then(JsonValue::as_f64)
                                {
                                    ratio = Some(dp);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    ratio
}

#[test]
fn dual_cli_default_on_pool_target_reuse_diagnostics_and_immutability() {
    let ws = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    seed_workspace(ws.path(), "pool_demo");
    age_file(&ws.path().join("Cargo.toml"), 10);
    age_file(&ws.path().join("src/lib.rs"), 10);
    age_file(&ws.path().join("src/extra.rs"), 10);

    let before_snap = snapshot_tree_blake3(ws.path());

    // 1. Default `turtles run` materializes confined 0700 cache_dir/scratch-pool with zero HOME leakage.
    let run1 = turtles_bin()
        .current_dir(ws.path())
        .env("HOME", home.path())
        .env("XDG_CACHE_HOME", home.path().join("xdg"))
        .args(["run", "--output-dir", "target/out1", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(run1.status.code(), Some(ExitCode::Success.as_i32()));
    assert_eq!(
        fs::read_dir(home.path()).unwrap().count(),
        0,
        "default-on reusable scratch pool must never leak state into HOME/XDG_CACHE_HOME"
    );

    let pool_dir = ws.path().join(".turtles/cache/scratch-pool");
    assert!(pool_dir.is_dir());
    assert_eq!(
        fs::read_to_string(ws.path().join(".turtles/cache/.gitignore")).unwrap(),
        "*\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::symlink_metadata(&pool_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    let slot_dirs_1 = find_slot_dirs(&pool_dir);
    assert_eq!(slot_dirs_1.len(), 1);
    let slot_1 = slot_dirs_1[0].clone();
    let target_marker = slot_1.join("target/reuse.marker");
    fs::write(&target_marker, b"warm-target").unwrap();
    let sync_idx_path = find_sync_index(&pool_dir);
    assert!(sync_idx_path.is_file());

    let ws_str = ws.path().to_string_lossy().into_owned();
    let pool_str = pool_dir.to_string_lossy().into_owned();
    let diag1 = read_diag_records(&ws.path().join("target/out1/diagnostics.jsonl"));
    assert_diag_keys_and_no_host_paths(&diag1, &[ws_str.as_str(), pool_str.as_str()]);
    assert!(
        diag1.iter().any(|r| {
            r.pointer("/fields/stage").and_then(JsonValue::as_str) == Some("stage1_initialized")
                && r.pointer("/fields/scope.scratch_reuse")
                    .and_then(JsonValue::as_bool)
                    == Some(true)
        }),
        "expected scope.scratch_reuse = true in diagnostics.jsonl"
    );
    if let Some(ratio) = find_disk_ratio(&diag1) {
        assert!(ratio <= 1.0, "expected disk_ratio <= 1.0, got {ratio}");
    }

    // 2. Edit src/lib.rs (leave src/extra.rs aged) and invoke via `cargo turtles run` to prove
    //    dual-CLI slot reuse, target/ preservation, and stat-index hit logging.
    write_file(
        &ws.path().join("src/lib.rs"),
        "// incremental edit\npub mod extra;\npub fn add(a: i32, b: i32) -> i32 { a + b }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn checks() {\n        assert_eq!(super::add(2, 3), 5);\n        assert_eq!(super::extra::mul(2, 3), 6);\n    }\n}\n",
    );
    let after_edit_snap = snapshot_tree_blake3(ws.path());
    assert_ne!(before_snap, after_edit_snap);

    let run2 = cargo_turtles_bin()
        .current_dir(ws.path())
        .env("HOME", home.path())
        .env("XDG_CACHE_HOME", home.path().join("xdg"))
        .args([
            "turtles",
            "-v",
            "run",
            "--output-dir",
            "target/out2",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(run2.status.code(), Some(ExitCode::Success.as_i32()));
    assert_eq!(
        fs::read(&target_marker).unwrap(),
        b"warm-target",
        "compiled target/ artifact inside reusable slot must persist across incremental runs"
    );
    assert_eq!(find_slot_dirs(&pool_dir), vec![slot_1]);
    assert_eq!(
        snapshot_tree_blake3(ws.path()),
        after_edit_snap,
        "target workspace must remain untouched"
    );

    let diag2 = read_diag_records(&ws.path().join("target/out2/diagnostics.jsonl"));
    assert_diag_keys_and_no_host_paths(&diag2, &[ws_str.as_str(), pool_str.as_str()]);
    assert!(
        diag2.iter().any(|r| {
            r.pointer("/fields/scratch_reused")
                .and_then(JsonValue::as_bool)
                == Some(true)
        }),
        "expected scratch_reused = true on second run"
    );
}

#[test]
fn opt_out_custom_cache_dir_no_self_mirror_and_zero_write_preflight() {
    let ws = tempfile::tempdir().unwrap();
    seed_workspace(ws.path(), "optout_demo");

    // 1. Pre-flight zero-write checks: --dry-run, --list, declined --max-mutants, empty/non-intersecting diff, invalid flag.
    let dry = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--dry-run",
            "--cache-dir",
            ".turtles/zero-dry",
            "--output-dir",
            "target/zero-dry",
        ])
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0));
    assert!(!ws.path().join(".turtles/zero-dry").exists());

    let list = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--list",
            "--cache-dir",
            ".turtles/zero-list",
            "--output-dir",
            "target/zero-list",
        ])
        .output()
        .unwrap();
    assert_eq!(list.status.code(), Some(0));
    assert!(!ws.path().join(".turtles/zero-list").exists());

    let declined = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--max-mutants",
            "1",
            "--cache-dir",
            ".turtles/zero-decl",
            "--output-dir",
            "target/zero-decl",
        ])
        .output()
        .unwrap();
    assert_eq!(declined.status.code(), Some(ExitCode::Declined.as_i32()));
    assert!(!ws.path().join(".turtles/zero-decl").exists());

    write_file(
        &ws.path().join("miss.diff"),
        "--- a/src/unmatched.rs\n+++ b/src/unmatched.rs\n@@ -1,1 +1,1 @@\n-fn a() {}\n+fn b() {}\n",
    );
    let miss_diff = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--in-diff",
            "miss.diff",
            "--cache-dir",
            ".turtles/zero-diff",
            "--output-dir",
            "target/zero-diff",
        ])
        .output()
        .unwrap();
    assert_eq!(miss_diff.status.code(), Some(0));
    assert!(!ws.path().join(".turtles/zero-diff").exists());

    let invalid = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--jobs",
            "0",
            "--cache-dir",
            ".turtles/zero-inv",
            "--output-dir",
            "target/zero-inv",
        ])
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(1));
    assert!(!ws.path().join(".turtles/zero-inv").exists());

    // 2. `.turtles.toml` `scratch_reuse = false` creates zero scratch-pool.
    write_file(
        &ws.path().join(".turtles.toml"),
        "schema_version = 1\nscratch_reuse = false\n",
    );
    let cfg_off = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--cache-dir",
            ".turtles/cfg-off",
            "--output-dir",
            "target/cfg-off",
        ])
        .output()
        .unwrap();
    assert_eq!(cfg_off.status.code(), Some(0));
    assert!(!ws.path().join(".turtles/cfg-off/scratch-pool").exists());

    // 3. CLI `--no-scratch-reuse` overrides `.turtles.toml` `scratch_reuse = true`.
    write_file(
        &ws.path().join(".turtles.toml"),
        "schema_version = 1\nscratch_reuse = true\n",
    );
    let cli_off = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--no-scratch-reuse",
            "--cache-dir",
            ".turtles/cli-off",
            "--output-dir",
            "target/cli-off",
        ])
        .output()
        .unwrap();
    assert_eq!(cli_off.status.code(), Some(0));
    assert!(!ws.path().join(".turtles/cli-off/scratch-pool").exists());

    // 4. Custom `--cache-dir` is never self-mirrored into its own scratch-pool slot.
    let custom = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--cache-dir",
            ".turtles/custom-pool-cache",
            "--output-dir",
            "target/custom-out",
        ])
        .output()
        .unwrap();
    assert_eq!(custom.status.code(), Some(0));
    let custom_pool = ws.path().join(".turtles/custom-pool-cache/scratch-pool");
    assert!(custom_pool.is_dir());
    let slots = find_slot_dirs(&custom_pool);
    assert_eq!(slots.len(), 1);
    assert!(
        !slots[0]
            .join("workspace/.turtles/custom-pool-cache")
            .exists(),
        "custom --cache-dir must be excluded from WorkspaceMirrorFilter to prevent self-mirroring"
    );
}

#[test]
fn stat_sync_racy_edit_mode_change_corrupt_index_symlink_swap_and_lru_eviction() {
    let ws = tempfile::tempdir().unwrap();
    seed_workspace(ws.path(), "sync_edge");
    age_file(&ws.path().join("Cargo.toml"), 10);
    age_file(&ws.path().join("src/lib.rs"), 10);
    age_file(&ws.path().join("src/extra.rs"), 10);

    let resolved = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    assert!(resolved.scratch_reuse);
    let cache_rel = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let pool_dir = ensure_confined_scratch_pool_dir(ws.path(), &cache_rel, None).unwrap();
    let discovered = discover_workspace(ws.path(), &DiscoverOptions::default()).unwrap();
    let cancel = CancellationToken::new();
    assert!(!cancel.is_cancelled());

    let mut opts = ScratchReuseOptions::new(&pool_dir);
    opts.excluded_workspace_dirs = vec![".turtles/cache".to_owned()];

    // 1. Fresh run populates sync-index.
    let mut r1 = prepare_reusable_scratch(&discovered, &opts, None).unwrap();
    assert!(!r1.reused);
    let slot_root = r1.scratch.scratch_root().to_path_buf();
    r1.scratch.mark_ready().unwrap();
    drop(r1);

    // 2. Corrupt sync-index recovers cleanly via byte-verified resync.
    let idx_path = find_sync_index(&pool_dir);
    fs::write(&idx_path, b"{corrupt-json").unwrap();
    let mut r2 = prepare_reusable_scratch(&discovered, &opts, None).unwrap();
    assert!(r2.reused);
    assert_eq!(r2.scratch.scratch_root(), slot_root.as_path());
    r2.scratch.mark_ready().unwrap();
    drop(r2);

    // 3. Same-size/same-tick edit on src/extra.rs is caught via racy-mtime window.
    let extra_src = ws.path().join("src/extra.rs");
    let before_bytes = "pub fn mul(a: i32, b: i32) -> i32 { a * b }\n";
    let after_bytes = "pub fn mul(a: i32, b: i32) -> i32 { a + b }\n";
    assert_eq!(before_bytes.len(), after_bytes.len());
    fs::write(&extra_src, after_bytes).unwrap();
    let mut r3 = prepare_reusable_scratch(&discovered, &opts, None).unwrap();
    assert!(r3.reused);
    assert_eq!(
        fs::read_to_string(r3.scratch.workspace_root().join("src/extra.rs")).unwrap(),
        after_bytes
    );
    r3.scratch.mark_ready().unwrap();
    drop(r3);

    // 4. POSIX mode change on identical bytes is detected.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = ws.path().join("helper.sh");
        fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o644)).unwrap();
        age_file(&script, 10);
        let mut m1 = prepare_reusable_scratch(&discovered, &opts, None).unwrap();
        m1.scratch.mark_ready().unwrap();
        drop(m1);

        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        age_file(&script, 10);
        let mut m2 = prepare_reusable_scratch(&discovered, &opts, None).unwrap();
        assert!(m2.reused);
        let scratch_mode = fs::symlink_metadata(m2.scratch.workspace_root().join("helper.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(scratch_mode, 0o755);
        m2.scratch.mark_ready().unwrap();
        drop(m2);
    }

    // 5. File-to-symlink swap inside slot fails closed (exit 1) via CLI.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("outside.rs");
        fs::write(&target, "// outside\n").unwrap();
        let dst_extra = slot_root.join("workspace/src/extra.rs");
        fs::remove_file(&dst_extra).unwrap();
        symlink(&target, &dst_extra).unwrap();

        let sym_run = turtles_bin()
            .current_dir(ws.path())
            .args(["run", "--output-dir", "target/sym-out"])
            .output()
            .unwrap();
        assert_eq!(
            sym_run.status.code(),
            Some(ExitCode::InternalOrUsageError.as_i32())
        );
        fs::remove_file(&dst_extra).unwrap();
        fs::write(&dst_extra, after_bytes).unwrap();
    }

    // 6. Bounded LRU eviction preserves live locked slot and keeps .lock intact.
    let old_ws = tempfile::tempdir().unwrap();
    seed_workspace(old_ws.path(), "old_lru_slot");
    let old_disc = discover_workspace(old_ws.path(), &DiscoverOptions::default()).unwrap();
    let mut old_run = prepare_reusable_scratch(&old_disc, &opts, None).unwrap();
    let old_slot = old_run.scratch.scratch_root().to_path_buf();
    old_run.scratch.mark_ready().unwrap();
    drop(old_run);

    // Hold lock on `ws`'s slot and force eviction with a tiny cap when adding a 3rd workspace.
    let locked_handle = {
        let mut lock_path = None;
        for entry in fs::read_dir(&pool_dir).unwrap() {
            let e = entry.unwrap();
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("slot-") && name.ends_with(".lock") {
                let rel = WorkspaceRelPath::try_from(name.as_str()).unwrap();
                let f = open_confined_lock_file(&pool_dir, &rel).unwrap();
                if f.try_lock().is_ok() {
                    let stem = name.strip_suffix(".lock").unwrap();
                    let st_raw =
                        fs::read_to_string(pool_dir.join(format!("{stem}.state.json"))).unwrap();
                    if st_raw.contains(slot_root.file_name().unwrap().to_str().unwrap()) {
                        lock_path = Some(f);
                        break;
                    }
                    let _ = f.unlock();
                }
            }
        }
        lock_path.expect("found and locked primary slot")
    };

    let third_ws = tempfile::tempdir().unwrap();
    seed_workspace(third_ws.path(), "third_lru_slot");
    let third_disc = discover_workspace(third_ws.path(), &DiscoverOptions::default()).unwrap();
    let mut tight_opts = opts.clone();
    tight_opts.max_pool_bytes = Some(100);
    let mut r_third = prepare_reusable_scratch(&third_disc, &tight_opts, None).unwrap();
    r_third.scratch.mark_ready().unwrap();
    drop(r_third);

    assert!(slot_root.exists(), "live locked slot must never be evicted");
    assert!(
        !old_slot.exists(),
        "oldest unlocked slot must be evicted under tight cap"
    );
    locked_handle.unlock().unwrap();
}
