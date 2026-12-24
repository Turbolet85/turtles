#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;

use common::{
    cargo_turtles_bin, hash_tree_blake3_excluding_outputs, metric_gauge_values,
    parse_diagnostics_jsonl, sum_metric_counter, turtles_bin, write_file,
};
use turtles_cli::pipeline::{
    PipelineOptions, PreparedWorkspaceOutcome, WorkspaceRunFilter,
    prepare_and_prune_workspace_filtered,
};
use turtles_exec::{CancellationToken, cleanup_reusable_scratch_pool};
use turtles_model::{CliConfigOverrides, ResolvedRunConfig};

fn create_0700_dir(parent: &Path, name: &str) -> std::path::PathBuf {
    let dir = parent.join(name);
    fs::create_dir_all(&dir).expect("create dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }
    dir
}

fn read_cache_counts(diagnostics_path: &Path) -> (u64, u64) {
    let records = parse_diagnostics_jsonl(diagnostics_path);
    let hits = sum_metric_counter(
        &records,
        "turtles.cache.verdicts_total",
        Some(("result", "hit")),
    );
    let misses = sum_metric_counter(
        &records,
        "turtles.cache.verdicts_total",
        Some(("result", "miss")),
    );
    (hits, misses)
}

fn seed_hybrid_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[workspace]
exclude = ["sub_ws", "deps/local_dep"]
resolver = "2"

[package]
name = "hybrid_app"
version = "0.1.0"
edition = "2021"

[dependencies]
local_dep = { path = "deps/local_dep" }
"#,
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"pub mod target;

pub fn add(a: i32, b: i32) -> i32 {
    a + b + target::bonus() + local_dep::offset()
}

#[cfg(test)]
mod tests {
    #[test]
    fn checks_add() {
        assert_eq!(super::add(2, 3), 8);
        assert_eq!(super::add(4, 1), 8);
    }
}
"#,
    );
    write_file(
        &root.join("src/target/mod.rs"),
        "pub fn bonus() -> i32 {\n    1\n}\n",
    );
    write_file(
        &root.join("deps/local_dep/Cargo.toml"),
        "[package]\nname = \"local_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("deps/local_dep/src/lib.rs"),
        "pub fn offset() -> i32 { 2 }\n",
    );
    write_file(
        &root.join("sub_ws/Cargo.toml"),
        "[package]\nname = \"sub_ws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("sub_ws/src/lib.rs"),
        "pub fn sub() -> i32 { 7 }\n",
    );
    write_file(
        &root.join("sub_ws/target/debug/large.bin"),
        &"x".repeat(64 * 1024),
    );
    write_file(&root.join("training/.venv/lib/mod.py"), "x = 1\n");
    write_file(
        &root.join("frontend/node_modules/pkg.js"),
        "module.exports = {};\n",
    );
    write_file(&root.join("scripts/__pycache__/x.pyc"), "pyc");
    write_file(&root.join(".mypy_cache/index.json"), "{}\n");
    write_file(&root.join("generated_artifacts/out.bin"), "gen");
    write_file(&root.join(".gitignore"), "target/\ngenerated_artifacts/\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("lib", root.join("training/.venv/lib64")).unwrap();
        symlink(
            "/nonexistent/outside",
            root.join("frontend/node_modules/pkg"),
        )
        .unwrap();
        symlink(
            "/nonexistent/outside",
            root.join("generated_artifacts/ext_link"),
        )
        .unwrap();
        symlink(
            "/nonexistent/outside",
            root.join("sub_ws/target/debug/ext_link"),
        )
        .unwrap();
    }
}

fn seed_gitignore_reader_workspace(root: &Path, gitignore_body: Option<&str>) {
    write_file(
        &root.join("Cargo.toml"),
        "[package]\nname = \"ignore_reader\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}
"#,
    );
    write_file(
        &root.join("tests/ignore_fidelity.rs"),
        r#"use std::fs;
use std::path::Path;

#[test]
fn verifies_root_gitignore_and_kills_add_mutants() {
    let gi = Path::new(env!("CARGO_MANIFEST_DIR")).join(".gitignore");
    let content = fs::read_to_string(&gi).expect("root .gitignore must be copied into scratch");
    assert!(content.contains(".env"), "missing .env rule");
    assert!(content.contains("*.pem"), "missing *.pem rule");
    assert_eq!(ignore_reader::add(2, 3), 5);
    assert_eq!(ignore_reader::add(4, 1), 5);
}
"#,
    );
    if let Some(body) = gitignore_body {
        write_file(&root.join(".gitignore"), body);
    }
}

#[test]
fn v5_11_toolchain_gitignore_and_nested_target_skip_across_scratch_and_cache_dual_cli() {
    let base = tempfile::tempdir().expect("tempdir");
    let ws = base.path().join("ws");
    seed_hybrid_workspace(&ws);
    let pool_dir = create_0700_dir(base.path(), "scratch-pool");
    let out_ephemeral = ws.join("target/turtles/ephemeral");
    let out_cargo_cli = ws.join("target/turtles/cargo_cli");
    let out_warm = ws.join("target/turtles/warm");
    let before_hash = hash_tree_blake3_excluding_outputs(&ws);

    // 1. Cold ephemeral run via `turtles`.
    turtles_bin()
        .current_dir(&ws)
        .args([
            "run",
            "--output-dir",
            "target/turtles/ephemeral",
            "--jobs",
            "1",
            "--timeout-multiplier",
            "10",
            "--min-timeout-ms",
            "10000",
        ])
        .assert()
        .success();

    let eph_diag = parse_diagnostics_jsonl(&out_ephemeral.join("diagnostics.jsonl"));
    let ratios = metric_gauge_values(&eph_diag, "turtles.scratch.disk_ratio");
    assert!(
        !ratios.is_empty() && ratios.iter().all(|&r| r <= 1.0),
        "expected scratch disk_ratio <= 1.0, got {ratios:?}"
    );

    // 2. Reusable scratch mirror + prune via PipelineOptions::scratch_reuse_dir.
    let resolved = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    let cancel = CancellationToken::new();
    let opts = PipelineOptions {
        scratch_reuse_dir: Some(pool_dir.clone()),
        ..PipelineOptions::default()
    };
    let slot_root = match prepare_and_prune_workspace_filtered(
        &ws,
        &resolved,
        &opts,
        &WorkspaceRunFilter::default(),
        &cancel,
        None,
        None,
        None,
    )
    .unwrap()
    {
        PreparedWorkspaceOutcome::Ready(build) => {
            assert!(!build.scratch.is_reused());
            assert!(build.scratch.stats().disk_ratio() <= 1.0);
            assert!(
                build
                    .scratch
                    .workspace_root()
                    .join("src/target/mod.rs")
                    .is_file()
            );
            assert!(
                !build
                    .scratch
                    .workspace_root()
                    .join("training/.venv")
                    .exists()
            );
            assert!(
                !build
                    .scratch
                    .workspace_root()
                    .join("sub_ws/target")
                    .exists()
            );
            build.scratch.scratch_root().to_path_buf()
        }
        other => panic!("expected Ready build, got {other:?}"),
    };
    match prepare_and_prune_workspace_filtered(
        &ws,
        &resolved,
        &opts,
        &WorkspaceRunFilter::default(),
        &cancel,
        None,
        None,
        None,
    )
    .unwrap()
    {
        PreparedWorkspaceOutcome::Ready(build) => {
            assert!(build.scratch.is_reused());
            assert_eq!(build.scratch.scratch_root(), slot_root.as_path());
            assert!(build.scratch.stats().disk_ratio() <= 1.0);
        }
        other => panic!("expected Ready reused build, got {other:?}"),
    }
    let cleaned = cleanup_reusable_scratch_pool(&pool_dir, None).unwrap();
    assert_eq!(cleaned.remaining_scratch_dirs, 0);

    // 3. Warm-cache hit via `cargo-turtles` (0 misses).
    cargo_turtles_bin()
        .current_dir(&ws)
        .args([
            "turtles",
            "run",
            "--output-dir",
            "target/turtles/cargo_cli",
            "--jobs",
            "1",
            "--timeout-multiplier",
            "10",
            "--min-timeout-ms",
            "10000",
        ])
        .assert()
        .success();
    let (hits, misses) = read_cache_counts(&out_cargo_cli.join("diagnostics.jsonl"));
    assert!(hits > 0, "expected warm cache hits > 0");
    assert_eq!(misses, 0, "expected zero warm cache misses");

    // 4. Warm-cache hit via `turtles` (0 misses).
    turtles_bin()
        .current_dir(&ws)
        .args([
            "run",
            "--output-dir",
            "target/turtles/warm",
            "--jobs",
            "1",
            "--timeout-multiplier",
            "10",
            "--min-timeout-ms",
            "10000",
        ])
        .assert()
        .success();
    let (hits2, misses2) = read_cache_counts(&out_warm.join("diagnostics.jsonl"));
    assert!(hits2 > 0, "expected warm cache hits > 0");
    assert_eq!(misses2, 0, "expected zero warm cache misses");
    assert_eq!(before_hash, hash_tree_blake3_excluding_outputs(&ws));

    // 5. Negative confinement checks fail closed with exit 1 and empty stdout.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = base.path().join("outside");
        write_file(&outside.join("secret.txt"), "secret\n");

        // Escaping symlink in src/target/ fails closed even when target/ is ignored.
        symlink(outside.join("secret.txt"), ws.join("src/target/esc.rs")).unwrap();
        let assert_esc = turtles_bin()
            .current_dir(&ws)
            .args([
                "run",
                "--output-dir",
                "target/turtles/neg_src_target",
                "--jobs",
                "1",
            ])
            .assert()
            .code(1);
        assert!(assert_esc.get_output().stdout.is_empty());
        fs::remove_file(ws.join("src/target/esc.rs")).unwrap();

        // Escaping symlink in declared in-workspace path dep fails closed.
        symlink(
            outside.join("secret.txt"),
            ws.join("deps/local_dep/src/esc.rs"),
        )
        .unwrap();
        let assert_dep = cargo_turtles_bin()
            .current_dir(&ws)
            .args([
                "turtles",
                "run",
                "--output-dir",
                "target/turtles/neg_dep",
                "--jobs",
                "1",
            ])
            .assert()
            .code(1);
        assert!(assert_dep.get_output().stdout.is_empty());
        fs::remove_file(ws.join("deps/local_dep/src/esc.rs")).unwrap();

        // Symlinked root .gitignore fails closed.
        let orig_gi = fs::read_to_string(ws.join(".gitignore")).unwrap();
        fs::remove_file(ws.join(".gitignore")).unwrap();
        symlink(outside.join("secret.txt"), ws.join(".gitignore")).unwrap();
        let assert_gi = turtles_bin()
            .current_dir(&ws)
            .args([
                "run",
                "--output-dir",
                "target/turtles/neg_gi",
                "--jobs",
                "1",
            ])
            .assert()
            .code(1);
        assert!(assert_gi.get_output().stdout.is_empty());
        fs::remove_file(ws.join(".gitignore")).unwrap();
        write_file(&ws.join(".gitignore"), &orig_gi);
    }

    assert_eq!(before_hash, hash_tree_blake3_excluding_outputs(&ws));
}

#[test]
fn v5_12_root_gitignore_fidelity_edit_sync_cache_soundness_and_symlink_reject_dual_cli() {
    let base = tempfile::tempdir().expect("tempdir");
    let ws = base.path().join("ws_gi");
    seed_gitignore_reader_workspace(&ws, Some("target/\n.env\n*.pem\n"));
    let pool_dir = create_0700_dir(base.path(), "scratch-pool");

    // Seed custom <cache_dir>/.gitignore to verify non-interference.
    let cache_gi = ws.join(".turtles/cache/.gitignore");
    write_file(&cache_gi, "# keep untouched\n*\n");

    // (a) Cold ephemeral run via `turtles` passes baseline and kills mutants.
    turtles_bin()
        .current_dir(&ws)
        .args([
            "run",
            "--output-dir",
            "target/turtles/ephemeral",
            "--jobs",
            "1",
            "--timeout-multiplier",
            "10",
            "--min-timeout-ms",
            "10000",
        ])
        .assert()
        .success();

    // (a) Reusable scratch mirror via PipelineOptions::scratch_reuse_dir copies root .gitignore.
    let resolved = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    let cancel = CancellationToken::new();
    let opts = PipelineOptions {
        scratch_reuse_dir: Some(pool_dir.clone()),
        ..PipelineOptions::default()
    };
    match prepare_and_prune_workspace_filtered(
        &ws,
        &resolved,
        &opts,
        &WorkspaceRunFilter::default(),
        &cancel,
        None,
        None,
        None,
    )
    .unwrap()
    {
        PreparedWorkspaceOutcome::Ready(build) => {
            assert_eq!(
                fs::read_to_string(build.scratch.workspace_root().join(".gitignore")).unwrap(),
                "target/\n.env\n*.pem\n"
            );
        }
        other => panic!("expected Ready build, got {other:?}"),
    }

    // (b) Warm rerun via `cargo-turtles` hits cache cleanly.
    cargo_turtles_bin()
        .current_dir(&ws)
        .args([
            "turtles",
            "run",
            "--output-dir",
            "target/turtles/warm",
            "--jobs",
            "1",
            "--timeout-multiplier",
            "10",
            "--min-timeout-ms",
            "10000",
        ])
        .assert()
        .success();
    let (hits, misses) = read_cache_counts(&ws.join("target/turtles/warm/diagnostics.jsonl"));
    assert!(hits > 0, "expected warm cache hit");
    assert_eq!(misses, 0, "expected zero misses on warm rerun");

    // (c) Removing required `.env` pattern invalidates cache, syncs into reusable scratch,
    // and fails baseline (exit 4) in CLI run.
    write_file(&ws.join(".gitignore"), "target/\n*.pem\n");
    match prepare_and_prune_workspace_filtered(
        &ws,
        &resolved,
        &opts,
        &WorkspaceRunFilter::default(),
        &cancel,
        None,
        None,
        None,
    )
    .unwrap()
    {
        PreparedWorkspaceOutcome::Ready(build) => {
            assert!(build.scratch.is_reused());
            assert_eq!(
                fs::read_to_string(build.scratch.workspace_root().join(".gitignore")).unwrap(),
                "target/\n*.pem\n"
            );
        }
        other => panic!("expected Ready reused build, got {other:?}"),
    }
    turtles_bin()
        .current_dir(&ws)
        .args([
            "run",
            "--output-dir",
            "target/turtles/edit_eph",
            "--jobs",
            "1",
            "--timeout-multiplier",
            "10",
            "--min-timeout-ms",
            "10000",
        ])
        .assert()
        .code(4);

    // (d) Restoring `.gitignore` passes again cleanly on both reusable scratch and CLI.
    write_file(&ws.join(".gitignore"), "target/\n.env\n*.pem\n");
    match prepare_and_prune_workspace_filtered(
        &ws,
        &resolved,
        &opts,
        &WorkspaceRunFilter::default(),
        &cancel,
        None,
        None,
        None,
    )
    .unwrap()
    {
        PreparedWorkspaceOutcome::Ready(build) => {
            assert!(build.scratch.is_reused());
            assert_eq!(
                fs::read_to_string(build.scratch.workspace_root().join(".gitignore")).unwrap(),
                "target/\n.env\n*.pem\n"
            );
        }
        other => panic!("expected Ready reused build, got {other:?}"),
    }
    let cleaned = cleanup_reusable_scratch_pool(&pool_dir, None).unwrap();
    assert_eq!(cleaned.remaining_scratch_dirs, 0);

    cargo_turtles_bin()
        .current_dir(&ws)
        .args([
            "turtles",
            "run",
            "--output-dir",
            "target/turtles/restored",
            "--jobs",
            "1",
            "--timeout-multiplier",
            "10",
            "--min-timeout-ms",
            "10000",
        ])
        .assert()
        .success();

    // (f) <cache_dir>/.gitignore remains untouched.
    assert_eq!(
        fs::read_to_string(&cache_gi).unwrap(),
        "# keep untouched\n*\n"
    );

    // (e) Workspace without a root .gitignore succeeds cleanly.
    let ws_absent = base.path().join("ws_no_gi");
    write_file(
        &ws_absent.join("Cargo.toml"),
        "[package]\nname = \"no_gi\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws_absent.join("src/lib.rs"),
        "pub fn inc(x: i32) -> i32 { x + 1 }\n#[cfg(test)]\nmod tests { #[test] fn ok() { assert_eq!(super::inc(2), 3); } }\n",
    );
    turtles_bin()
        .current_dir(&ws_absent)
        .args([
            "run",
            "--output-dir",
            "target/turtles/no_gi",
            "--jobs",
            "1",
            "--timeout-multiplier",
            "10",
            "--min-timeout-ms",
            "10000",
        ])
        .assert()
        .success();

    // (g) Replacing root .gitignore with escaping or intra-workspace relative symlink fails closed (exit 1, empty stdout).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = base.path().join("outside");
        write_file(&outside.join("gi"), "target/\n.env\n*.pem\n");
        let before = hash_tree_blake3_excluding_outputs(&ws);

        fs::remove_file(ws.join(".gitignore")).unwrap();
        symlink(outside.join("gi"), ws.join(".gitignore")).unwrap();
        let assert_ext = turtles_bin()
            .current_dir(&ws)
            .args([
                "run",
                "--output-dir",
                "target/turtles/sym_ext",
                "--jobs",
                "1",
            ])
            .assert()
            .code(1);
        assert!(assert_ext.get_output().stdout.is_empty());

        fs::remove_file(ws.join(".gitignore")).unwrap();
        write_file(&ws.join("real_gi"), "target/\n.env\n*.pem\n");
        symlink("real_gi", ws.join(".gitignore")).unwrap();
        let assert_rel = cargo_turtles_bin()
            .current_dir(&ws)
            .args([
                "turtles",
                "run",
                "--output-dir",
                "target/turtles/sym_rel",
                "--jobs",
                "1",
            ])
            .assert()
            .code(1);
        assert!(assert_rel.get_output().stdout.is_empty());

        fs::remove_file(ws.join(".gitignore")).unwrap();
        fs::remove_file(ws.join("real_gi")).unwrap();
        write_file(&ws.join(".gitignore"), "target/\n.env\n*.pem\n");
        assert_eq!(before, hash_tree_blake3_excluding_outputs(&ws));
    }
}
