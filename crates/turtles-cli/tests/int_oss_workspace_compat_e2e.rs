#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;

use common::{
    assert_clean_single_line_stderr, cargo_turtles_bin, hash_tree_blake3_excluding_outputs,
    try_create_escape_symlink, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;

fn generate_offline_lockfile(ws: &Path) {
    let out = Command::new("cargo")
        .current_dir(ws)
        .args(["generate-lockfile", "--offline"])
        .output()
        .expect("run cargo generate-lockfile --offline");
    assert!(
        out.status.success(),
        "cargo generate-lockfile failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn v3_17_confined_relative_symlink_mirrors_cleanly_and_rejects_escapes() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ws");
    let outside = base.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    write_file(&outside.join("secret.txt"), "TOP_SECRET_OUTSIDE\n");

    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/app\"]\nresolver = \"2\"\n",
    );
    write_file(&ws.join("README.md"), "# shared-doc-v1\n");
    write_file(
        &ws.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("crates/app/src/lib.rs"),
        r#"pub const DOC: &str = include_str!("../README.md");

pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::{DOC, add};

    #[test]
    fn checks_doc_and_add() {
        assert!(DOC.contains("shared-doc"));
        assert_eq!(add(2, 3), 5);
    }
}
"#,
    );

    if !try_create_escape_symlink(
        Path::new("../../README.md"),
        &ws.join("crates/app/README.md"),
    ) {
        return;
    }

    let before_hashes = hash_tree_blake3_excluding_outputs(&ws);

    // 1. Cold run via `turtles` mirrors confined relative regular-file symlink cleanly.
    let out1 = turtles_bin()
        .current_dir(&ws)
        .args(["run", "--format", "json"])
        .output()
        .expect("run turtles on confined symlink workspace");
    assert!(
        out1.status.success(),
        "turtles run failed on confined relative symlink: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let report1: JsonValue = serde_json::from_slice(&out1.stdout).expect("parse JSON report");
    assert!(report1["verdicts"]["caught"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(report1["verdicts"]["missed"].as_u64(), Some(0));
    assert_eq!(before_hashes, hash_tree_blake3_excluding_outputs(&ws));

    // 2. Warm run via `cargo-turtles` also succeeds with zero target mutation.
    let out2 = cargo_turtles_bin()
        .current_dir(&ws)
        .args(["turtles", "run", "--format", "json"])
        .output()
        .expect("run cargo-turtles on confined symlink workspace");
    assert!(
        out2.status.success(),
        "cargo-turtles run failed: stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(before_hashes, hash_tree_blake3_excluding_outputs(&ws));

    // 3. Updating symlink target invalidates cache cleanly and re-runs.
    write_file(&ws.join("README.md"), "# shared-doc-v2\n");
    let out3 = turtles_bin()
        .current_dir(&ws)
        .args(["run", "--format", "json"])
        .output()
        .expect("run turtles after editing symlink target");
    assert!(
        out3.status.success(),
        "turtles run after target edit failed: stderr={}",
        String::from_utf8_lossy(&out3.stderr)
    );

    // 4. Adding an escaping relative symlink fails closed with exit 1 and scrubbed stderr.
    assert!(try_create_escape_symlink(
        Path::new("../../../outside/secret.txt"),
        &ws.join("crates/app/escape.txt"),
    ));
    let before_escape = hash_tree_blake3_excluding_outputs(&ws);
    let out_esc = turtles_bin()
        .current_dir(&ws)
        .args(["-q", "run"])
        .output()
        .expect("run turtles on escaping symlink");
    assert_eq!(out_esc.status.code(), Some(1));
    assert!(out_esc.stdout.is_empty());
    assert_clean_single_line_stderr(&out_esc.stderr);
    let err_text = String::from_utf8_lossy(&out_esc.stderr);
    assert!(!err_text.contains("TOP_SECRET_OUTSIDE"));
    assert_eq!(before_escape, hash_tree_blake3_excluding_outputs(&ws));
}

#[test]
fn v3_18_unambiguous_package_version_specs_resolve_self_dev_dep_workspaces() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("self_dev_ws");

    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/dup\", \"crates/dup_tests\"]\nexclude = [\"vendor/dup_old\", \"vendor/bridge\"]\nresolver = \"2\"\n",
    );
    write_file(
        &ws.join("vendor/dup_old/Cargo.toml"),
        "[package]\nname = \"dup\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("vendor/dup_old/src/lib.rs"),
        "pub fn legacy() -> i32 { 41 }\n",
    );
    write_file(
        &ws.join("vendor/bridge/Cargo.toml"),
        "[package]\nname = \"bridge\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndup = { path = \"../dup_old\" }\n",
    );
    write_file(
        &ws.join("vendor/bridge/src/lib.rs"),
        "pub fn from_old() -> i32 { dup::legacy() }\n",
    );
    write_file(
        &ws.join("crates/dup/Cargo.toml"),
        "[package]\nname = \"dup\"\nversion = \"0.2.0\"\nedition = \"2021\"\n\n[dev-dependencies]\nbridge = { path = \"../../vendor/bridge\" }\n",
    );
    write_file(
        &ws.join("crates/dup/src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::add;

    #[test]
    fn tests_current_and_old_dep() {
        assert_eq!(bridge::from_old(), 41);
        assert_eq!(add(2, 5), 7);
    }
}
"#,
    );
    write_file(
        &ws.join("crates/dup_tests/Cargo.toml"),
        "[package]\nname = \"dup_tests\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndup = { path = \"../dup\" }\n",
    );
    write_file(&ws.join("crates/dup_tests/src/lib.rs"), "");
    write_file(
        &ws.join("crates/dup_tests/tests/ext.rs"),
        "#[test]\nfn verifies_dup() {\n    assert_eq!(dup::add(3, 4), 7);\n}\n",
    );

    let before_hashes = hash_tree_blake3_excluding_outputs(&ws);

    // 1. Targeted `-p dup` via `turtles` uses `-p dup@0.2.0` and compiles without ambiguity.
    let out1 = turtles_bin()
        .current_dir(&ws)
        .args(["run", "-p", "dup", "--format", "json"])
        .output()
        .expect("run turtles -p dup");
    assert!(
        out1.status.success(),
        "turtles run -p dup failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let report1: JsonValue = serde_json::from_slice(&out1.stdout).expect("parse JSON report");
    assert!(report1["verdicts"]["caught"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(report1["verdicts"]["missed"].as_u64(), Some(0));

    // 2. Decoupled `-p dup --test-package dup_tests` via `cargo-turtles` also resolves cleanly.
    let out2 = cargo_turtles_bin()
        .current_dir(&ws)
        .args([
            "turtles",
            "run",
            "-p",
            "dup",
            "--test-package",
            "dup_tests",
            "--format",
            "json",
        ])
        .output()
        .expect("run cargo-turtles -p dup --test-package dup_tests");
    assert!(
        out2.status.success(),
        "cargo-turtles run --test-package dup_tests failed: stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let report2: JsonValue = serde_json::from_slice(&out2.stdout).expect("parse JSON report");
    assert!(report2["verdicts"]["caught"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(report2["verdicts"]["missed"].as_u64(), Some(0));

    // 3. Explicit `--test-package dup` also resolves unambiguously to `dup@0.2.0`.
    let out3 = turtles_bin()
        .current_dir(&ws)
        .args([
            "run",
            "-p",
            "dup",
            "--test-package",
            "dup",
            "--format",
            "json",
        ])
        .output()
        .expect("run turtles -p dup --test-package dup");
    assert!(
        out3.status.success(),
        "turtles run --test-package dup failed: stderr={}",
        String::from_utf8_lossy(&out3.stderr)
    );
    assert_eq!(before_hashes, hash_tree_blake3_excluding_outputs(&ws));
}

#[test]
fn v3_19_nested_workspace_sibling_inheriting_parent_workspace_fields_runs_cleanly() {
    let base = tempfile::tempdir().unwrap();
    let repo = base.path().join("monorepo");
    let nested = repo.join("adapters");

    write_file(
        &repo.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/shared", "crates/helper"]
exclude = ["adapters"]
resolver = "2"

[workspace.package]
version = "0.5.0"
edition = "2021"
license = "MIT"

[workspace.dependencies]
helper = { path = "crates/helper", package = "real-helper", default-features = false, features = ["extra"] }

[workspace.lints.rust]
unsafe_code = "forbid"
"#,
    );
    write_file(
        &repo.join("crates/helper/Cargo.toml"),
        r#"[package]
name = "real-helper"
version.workspace = true
edition.workspace = true

[features]
default = []
extra = []

[lints]
workspace = true
"#,
    );
    write_file(
        &repo.join("crates/helper/src/lib.rs"),
        "pub fn base() -> i32 { if cfg!(feature = \"extra\") { 10 } else { 0 } }\n",
    );
    write_file(
        &repo.join("crates/shared/Cargo.toml"),
        r#"[package]
name = "shared"
version.workspace = true
edition.workspace = true
license.workspace = true

[dependencies]
helper = { workspace = true }

[lints]
workspace = true
"#,
    );
    write_file(
        &repo.join("crates/shared/src/lib.rs"),
        "pub fn compute(x: i32) -> i32 { x + helper::base() }\n",
    );

    write_file(
        &nested.join("Cargo.toml"),
        r#"[workspace]

[package]
name = "adapter"
version = "0.1.0"
edition = "2021"

[dependencies]
shared = { path = "../crates/shared" }
"#,
    );
    write_file(
        &nested.join("src/lib.rs"),
        r#"pub fn run_calc(x: i32) -> i32 {
    shared::compute(x) + 1
}

#[cfg(test)]
mod tests {
    use super::run_calc;

    #[test]
    fn calc_passes() {
        assert_eq!(run_calc(5), 16);
    }
}
"#,
    );

    let before_repo = hash_tree_blake3_excluding_outputs(&repo);

    // 1. Cold run via `turtles` materializes inherited sibling fields and transitive path deps.
    let out1 = turtles_bin()
        .current_dir(&nested)
        .args(["run", "--format", "json"])
        .output()
        .expect("run turtles in nested workspace");
    assert!(
        out1.status.success(),
        "turtles run in nested workspace failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let report1: JsonValue = serde_json::from_slice(&out1.stdout).expect("parse JSON report");
    assert!(report1["verdicts"]["caught"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(report1["verdicts"]["missed"].as_u64(), Some(0));
    assert_eq!(before_repo, hash_tree_blake3_excluding_outputs(&repo));

    // 2. Warm run via `cargo-turtles` succeeds cleanly.
    let out2 = cargo_turtles_bin()
        .current_dir(&nested)
        .args(["turtles", "run", "--format", "json"])
        .output()
        .expect("run cargo-turtles in nested workspace");
    assert!(
        out2.status.success(),
        "cargo-turtles run in nested workspace failed: stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );

    // 3. Updating enclosing parent workspace Cargo.toml invalidates cache cleanly and still runs green.
    let updated_parent = fs::read_to_string(repo.join("Cargo.toml"))
        .unwrap()
        .replace("version = \"0.5.0\"", "version = \"0.5.1\"");
    write_file(&repo.join("Cargo.toml"), &updated_parent);
    let out3 = turtles_bin()
        .current_dir(&nested)
        .args(["run", "--format", "json"])
        .output()
        .expect("run turtles after parent workspace manifest edit");
    assert!(
        out3.status.success(),
        "turtles run after parent manifest edit failed: stderr={}",
        String::from_utf8_lossy(&out3.stderr)
    );
}

#[test]
fn v3_20_locked_flag_and_config_enforce_lockfile_integrity_across_binaries() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("locked_ws");

    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"locked-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::add;

    #[test]
    fn adds() {
        assert_eq!(add(4, 5), 9);
    }
}
"#,
    );
    generate_offline_lockfile(&ws);

    let before_hashes = hash_tree_blake3_excluding_outputs(&ws);

    // 1. `--list --locked` succeeds with zero disk writes.
    let list_out = turtles_bin()
        .current_dir(&ws)
        .args(["run", "--list", "--locked", "--format", "json"])
        .output()
        .expect("run turtles --list --locked");
    assert!(
        list_out.status.success(),
        "turtles run --list --locked failed: stderr={}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    assert!(!ws.join(".turtles").exists());
    assert!(!ws.join("target").exists());

    // 2. Cold `turtles run --locked --format json` succeeds and leaves target Cargo.lock untouched.
    let run1 = turtles_bin()
        .current_dir(&ws)
        .args(["run", "--locked", "--format", "json"])
        .output()
        .expect("run turtles --locked");
    assert!(
        run1.status.success(),
        "turtles run --locked failed: stderr={}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let report1: JsonValue = serde_json::from_slice(&run1.stdout).expect("parse JSON report");
    assert!(report1["verdicts"]["caught"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(report1["verdicts"]["missed"].as_u64(), Some(0));
    assert_eq!(before_hashes, hash_tree_blake3_excluding_outputs(&ws));

    // 3. Warm `cargo-turtles turtles run --locked --format json` succeeds.
    let run2 = cargo_turtles_bin()
        .current_dir(&ws)
        .args(["turtles", "run", "--locked", "--format", "json"])
        .output()
        .expect("run cargo-turtles --locked");
    assert!(
        run2.status.success(),
        "cargo-turtles run --locked failed: stderr={}",
        String::from_utf8_lossy(&run2.stderr)
    );
    assert_eq!(before_hashes, hash_tree_blake3_excluding_outputs(&ws));

    // 4. `.turtles.toml` with `locked = true` succeeds without CLI `--locked`.
    write_file(
        &ws.join(".turtles.toml"),
        "schema_version = 1\nlocked = true\n",
    );
    let run_cfg = turtles_bin()
        .current_dir(&ws)
        .args(["run", "--format", "json"])
        .output()
        .expect("run turtles with .turtles.toml locked=true");
    assert!(
        run_cfg.status.success(),
        "turtles run with locked=true config failed: stderr={}",
        String::from_utf8_lossy(&run_cfg.stderr)
    );

    // 5. Stale Cargo.lock fails closed (exit 1) even when warm cache exists, via both CLI and config.
    let orig_lock = fs::read_to_string(ws.join("Cargo.lock")).unwrap();
    let stale_lock = orig_lock.replace("version = \"0.1.0\"", "version = \"9.9.9\"");
    write_file(&ws.join("Cargo.lock"), &stale_lock);

    for (label, out) in [
        (
            "turtles --locked (stale)",
            turtles_bin()
                .current_dir(&ws)
                .args(["-q", "run", "--locked"])
                .output()
                .expect("run turtles --locked on stale lock"),
        ),
        (
            "cargo-turtles --locked (stale)",
            cargo_turtles_bin()
                .current_dir(&ws)
                .args(["turtles", "-q", "run", "--locked"])
                .output()
                .expect("run cargo-turtles --locked on stale lock"),
        ),
        (
            "turtles config locked=true (stale)",
            turtles_bin()
                .current_dir(&ws)
                .args(["-q", "run"])
                .output()
                .expect("run turtles config locked=true on stale lock"),
        ),
    ] {
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label} must exit 1 on stale Cargo.lock"
        );
        assert!(out.stdout.is_empty(), "{label} must keep stdout empty");
        assert_clean_single_line_stderr(&out.stderr);
    }

    // 6. Missing Cargo.lock fails closed (exit 1) and does not create Cargo.lock in target repo.
    fs::remove_file(ws.join("Cargo.lock")).unwrap();
    let missing_out = turtles_bin()
        .current_dir(&ws)
        .args(["-q", "run", "--locked"])
        .output()
        .expect("run turtles --locked without Cargo.lock");
    assert_eq!(missing_out.status.code(), Some(1));
    assert!(missing_out.stdout.is_empty());
    assert_clean_single_line_stderr(&missing_out.stderr);
    assert!(!ws.join("Cargo.lock").exists());

    let missing_list = cargo_turtles_bin()
        .current_dir(&ws)
        .args(["turtles", "-q", "run", "--list", "--locked"])
        .output()
        .expect("run cargo-turtles --list --locked without Cargo.lock");
    assert_eq!(missing_list.status.code(), Some(1));
    assert!(missing_list.stdout.is_empty());
    assert_clean_single_line_stderr(&missing_list.stderr);
    assert!(!ws.join("Cargo.lock").exists());
}
