#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;
use std::time::Duration;

use common::{
    assert_clean_clap_stderr, assert_clean_single_line_stderr, cargo_turtles_bin,
    hash_tree_blake3_excluding_outputs, parse_diagnostics_jsonl, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_cli::pipeline::{
    PipelineOptions, PreparedWorkspaceOutcome, WorkspaceRunFilter,
    prepare_and_prune_workspace_filtered,
};
use turtles_exec::CancellationToken;
use turtles_model::{CliConfigOverrides, MAX_DIFF_BYTES, ResolvedRunConfig, WorkspaceRelPath};

fn seed_nested_workspace_with_sibling_asset(enclosing: &Path) {
    write_file(
        &enclosing.join("schemas/policy.json"),
        "{\"expected_sum\":5,\"rev\":1}\n",
    );
    write_file(&enclosing.join("fixtures/note.txt"), "fixture-v1\n");

    let nested = enclosing.join("nested");
    write_file(
        &nested.join("Cargo.toml"),
        r#"[workspace]
members = ["."]
resolver = "2"

[package]
name = "nested_app"
version = "0.1.0"
edition = "2024"
"#,
    );
    write_file(
        &nested.join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn untouched(x: i32) -> i32 {
    x * 2
}
"#,
    );
    write_file(
        &nested.join("tests/sibling_asset_check.rs"),
        r#"use std::fs;
use std::path::Path;

#[test]
fn reads_mirrored_sibling_asset_readonly_and_kills_add_mutants() {
    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../schemas/policy.json");
    let raw = fs::read_to_string(&policy_path).expect("mirrored sibling asset must be readable");
    assert!(
        raw.contains("\"expected_sum\":5"),
        "unexpected policy payload: {raw}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(&policy_path).expect("symlink_metadata");
        assert!(!meta.file_type().is_symlink(), "asset must be regular file");
        assert_eq!(
            meta.permissions().mode() & 0o222,
            0,
            "mirrored sibling asset must be read-only"
        );
        assert!(
            fs::OpenOptions::new().write(true).open(&policy_path).is_err(),
            "writing to mirrored read-only sibling asset must fail"
        );
    }
    assert_eq!(nested_app::add(2, 3), 5);
    assert_eq!(nested_app::add(4, 1), 5);
    assert_eq!(nested_app::untouched(3), 6);
}
"#,
    );
}

fn find_log_event<'a>(records: &'a [JsonValue], stage: &str) -> &'a JsonValue {
    records
        .iter()
        .find(|r| {
            r.get("fields")
                .and_then(|f| f.get("stage"))
                .and_then(JsonValue::as_str)
                == Some(stage)
        })
        .unwrap_or_else(|| panic!("expected diagnostics log event with stage={stage:?}"))
}

#[test]
fn v5_17_nested_manifest_path_mirrors_readonly_assets_and_invalidates_warm_and_verdict_caches() {
    let base = tempfile::tempdir().expect("tempdir");
    let enclosing = base.path().join("enclosing");
    seed_nested_workspace_with_sibling_asset(&enclosing);
    let nested = enclosing.join("nested");

    // Configure nested/.turtles.toml with custom cache_dir, output_dir, and extra_sibling_assets
    // to prove workspace-scoped config/paths resolve under effective_workspace_root (`nested/`)
    // while CLI `--extra-sibling-asset` overrides `.turtles.toml`.
    write_file(
        &nested.join(".turtles.toml"),
        r#"schema_version = 1
cache_dir = ".turtles/cache-nested"
output_dir = "target/turtles/from-toml"
extra_sibling_assets = ["../fixtures/note.txt"]
"#,
    );

    let before_hash = hash_tree_blake3_excluding_outputs(&enclosing);

    // 0. Dry-run preview with --manifest-path produces zero writes and records manifest_path.
    let dry_run = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "-q",
            "run",
            "--dry-run",
            "--manifest-path",
            "nested/Cargo.toml",
            "--extra-sibling-asset",
            "../schemas/policy.json",
            "-f",
            "src/lib.rs",
            "--format",
            "json",
        ])
        .output()
        .expect("run --dry-run");
    assert_eq!(
        dry_run.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
    let preview_json: JsonValue =
        serde_json::from_slice(&dry_run.stdout).expect("valid dry-run json");
    assert_eq!(preview_json["scope"]["manifest_path"], "nested/Cargo.toml");
    assert_eq!(
        preview_json["scope"]["extra_sibling_assets"],
        serde_json::json!(["../schemas/policy.json"])
    );
    assert!(
        !nested.join("target/turtles/from-toml").exists(),
        "--dry-run must perform zero writes"
    );
    assert!(
        !nested.join(".turtles/cache-nested").exists(),
        "--dry-run must not materialize cache_dir"
    );

    // 1. Cold run via `turtles run`: baseline passes without test exclusions, assets mirrored
    //    read-only, outputs and cache land under effective_workspace_root (`nested/`).
    let run1 = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "run",
            "--manifest-path",
            "nested/Cargo.toml",
            "--extra-sibling-asset",
            "../schemas/policy.json",
            "-f",
            "src/lib.rs",
            "--format",
            "json",
        ])
        .output()
        .expect("run1");
    assert_eq!(
        run1.status.code(),
        Some(0),
        "cold nested run must pass baseline and catch mutants; stderr={}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let report1: JsonValue = serde_json::from_slice(&run1.stdout).expect("report1 json");
    assert_eq!(report1["scope"]["manifest_path"], "nested/Cargo.toml");
    assert_eq!(
        report1["scope"]["extra_sibling_assets"],
        serde_json::json!(["../schemas/policy.json"])
    );
    assert!(
        report1["verdicts"]["caught"].as_u64().unwrap_or(0) > 0,
        "expected caught mutants in report1: {report1}"
    );
    assert!(
        nested
            .join("target/turtles/from-toml/report.json")
            .is_file(),
        "output_dir must resolve relative to effective_workspace_root"
    );
    assert!(
        nested.join(".turtles/cache-nested").is_dir(),
        "cache_dir must resolve relative to effective_workspace_root"
    );
    assert!(
        !enclosing.join("target").exists(),
        "enclosing root must not receive nested output_dir"
    );

    let diag1 = parse_diagnostics_jsonl(&nested.join("target/turtles/from-toml/diagnostics.jsonl"));
    let init1 = find_log_event(&diag1, "stage1_initialized");
    assert_eq!(init1["fields"]["scope.manifest_path"], "nested/Cargo.toml");
    assert_eq!(
        init1["fields"]["scope.extra_sibling_assets"],
        "../schemas/policy.json"
    );
    let done1 = find_log_event(&diag1, "mutant_execution_completed");
    assert_eq!(done1["fields"]["scope.manifest_path"], "nested/Cargo.toml");
    assert_eq!(
        done1["fields"]["scope.extra_sibling_assets"],
        "../schemas/policy.json"
    );
    assert_eq!(done1["fields"]["mirrored_sibling_assets_count"], 1);
    assert_eq!(done1["fields"]["warm_fast_path"], false);
    assert_eq!(done1["fields"]["cache_hits"], 0);
    assert!(done1["fields"]["cache_misses"].as_u64().unwrap_or(0) > 0);

    // 2. Warm run via `cargo turtles run` with identical inputs hits 100% pre-build warm fast path.
    let run2 = cargo_turtles_bin()
        .current_dir(&enclosing)
        .args([
            "turtles",
            "run",
            "--manifest-path",
            "nested/Cargo.toml",
            "--extra-sibling-asset",
            "../schemas/policy.json",
            "-f",
            "src/lib.rs",
            "--format",
            "json",
        ])
        .output()
        .expect("run2");
    assert_eq!(
        run2.status.code(),
        Some(0),
        "warm nested cargo-turtles run failed; stderr={}",
        String::from_utf8_lossy(&run2.stderr)
    );
    let diag2 = parse_diagnostics_jsonl(&nested.join("target/turtles/from-toml/diagnostics.jsonl"));
    let done2 = find_log_event(&diag2, "mutant_execution_completed");
    assert_eq!(
        done2["fields"]["warm_fast_path"], true,
        "unchanged nested run must hit warm pre-build fast path"
    );
    assert!(done2["fields"]["cache_hits"].as_u64().unwrap_or(0) > 0);
    assert_eq!(done2["fields"]["cache_misses"], 0);
    assert_eq!(done2["fields"]["mirrored_sibling_assets_count"], 1);

    // 3. Edit the mirrored sibling asset: MUST cause a warm-cache miss AND actual verdict
    //    re-scoring (cache_hits == 0, cache_misses > 0, every outcome cached == false).
    write_file(
        &enclosing.join("schemas/policy.json"),
        "{\"expected_sum\":5,\"rev\":2}\n",
    );
    let run3 = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "run",
            "--manifest-path",
            "nested/Cargo.toml",
            "--extra-sibling-asset",
            "../schemas/policy.json",
            "-f",
            "src/lib.rs",
            "--format",
            "json",
        ])
        .output()
        .expect("run3");
    assert_eq!(
        run3.status.code(),
        Some(0),
        "post-edit nested run failed; stderr={}",
        String::from_utf8_lossy(&run3.stderr)
    );
    let diag3 = parse_diagnostics_jsonl(&nested.join("target/turtles/from-toml/diagnostics.jsonl"));
    let done3 = find_log_event(&diag3, "mutant_execution_completed");
    assert_eq!(
        done3["fields"]["warm_fast_path"], false,
        "editing a mirrored sibling asset must invalidate the warm pre-build cache"
    );
    assert_eq!(
        done3["fields"]["cache_hits"], 0,
        "editing a mirrored sibling asset must invalidate all cached verdicts"
    );
    assert!(
        done3["fields"]["cache_misses"].as_u64().unwrap_or(0) > 0,
        "editing a mirrored sibling asset must trigger live mutant re-scoring"
    );
    let outcomes3_raw =
        fs::read_to_string(nested.join("target/turtles/from-toml/outcomes.jsonl")).unwrap();
    let outcomes3: Vec<JsonValue> = outcomes3_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(!outcomes3.is_empty());
    assert!(
        outcomes3
            .iter()
            .all(|o| o.get("cached").and_then(JsonValue::as_bool) == Some(false)),
        "every re-scored outcome after mirrored asset edit must have cached=false: {outcomes3:?}"
    );

    // 4. Subsequent run after rev2 hits warm cache again, and target workspace remains unmutated
    //    (aside from our deliberate rev1->rev2 edit to schemas/policy.json).
    let run4 = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "run",
            "--manifest-path",
            "nested/Cargo.toml",
            "--extra-sibling-asset",
            "../schemas/policy.json",
            "-f",
            "src/lib.rs",
        ])
        .output()
        .expect("run4");
    assert_eq!(run4.status.code(), Some(0));
    assert!(run4.stdout.is_empty());
    let diag4 = parse_diagnostics_jsonl(&nested.join("target/turtles/from-toml/diagnostics.jsonl"));
    let done4 = find_log_event(&diag4, "mutant_execution_completed");
    assert_eq!(done4["fields"]["warm_fast_path"], true);

    // Restore schemas/policy.json to rev1 and verify target tree matches original snapshot verbatim.
    write_file(
        &enclosing.join("schemas/policy.json"),
        "{\"expected_sum\":5,\"rev\":1}\n",
    );
    assert_eq!(hash_tree_blake3_excluding_outputs(&enclosing), before_hash);

    // 5. Verify .turtles.toml extra_sibling_assets works directly without CLI override.
    write_file(
        &nested.join(".turtles.toml"),
        r#"schema_version = 1
cache_dir = ".turtles/cache-nested"
output_dir = "target/turtles/from-toml-only"
extra_sibling_assets = ["../schemas/policy.json"]
"#,
    );
    let run_toml = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "-q",
            "run",
            "--manifest-path",
            "nested/Cargo.toml",
            "--format",
            "json",
        ])
        .output()
        .expect("run_toml");
    assert_eq!(run_toml.status.code(), Some(0));
    let report_toml: JsonValue = serde_json::from_slice(&run_toml.stdout).unwrap();
    assert_eq!(
        report_toml["scope"]["extra_sibling_assets"],
        serde_json::json!(["../schemas/policy.json"])
    );
}

#[test]
fn v5_17_rejects_missing_manifest_path_escapes_inner_members_symlinks_and_syncs_reusable_scratch() {
    let base = tempfile::tempdir().expect("tempdir");
    let enclosing = base.path().join("enclosing");
    let outside = base.path().join("outside");
    seed_nested_workspace_with_sibling_asset(&enclosing);
    write_file(&outside.join("secret.txt"), "top-secret\n");
    let nested = enclosing.join("nested");

    // 1. Configuring extra_sibling_assets WITHOUT --manifest-path (effective_workspace_root == ceiling)
    //    must fail closed pre-init with clear, unambiguous diagnostic and zero writes.
    let no_manifest = turtles_bin()
        .current_dir(&nested)
        .args([
            "-q",
            "run",
            "--extra-sibling-asset",
            "../schemas/policy.json",
            "--output-dir",
            "target/turtles/should-not-exist",
        ])
        .output()
        .expect("no_manifest");
    assert_eq!(no_manifest.status.code(), Some(1));
    assert!(no_manifest.stdout.is_empty());
    assert_clean_single_line_stderr(&no_manifest.stderr);
    let no_manifest_stderr = String::from_utf8_lossy(&no_manifest.stderr);
    assert!(
        no_manifest_stderr.contains("--manifest-path"),
        "expected unambiguous --manifest-path rejection message, got: {no_manifest_stderr}"
    );
    assert!(!nested.join("target/turtles/should-not-exist").exists());

    // 2. Out-of-ceiling escape and workspace-overlap fail closed pre-init with zero writes.
    for bad_asset in ["../../outside/secret.txt", "../nested", "src/lib.rs"] {
        let res = turtles_bin()
            .current_dir(&enclosing)
            .args([
                "-q",
                "run",
                "--manifest-path",
                "nested/Cargo.toml",
                "--extra-sibling-asset",
                bad_asset,
                "--output-dir",
                "target/turtles/rejected-asset",
            ])
            .output()
            .expect("rejected asset");
        assert_eq!(res.status.code(), Some(1), "asset={bad_asset}");
        assert!(res.stdout.is_empty());
        assert_clean_single_line_stderr(&res.stderr);
        assert!(!nested.join("target/turtles/rejected-asset").exists());
    }

    // 3. Symlinked sibling asset fails closed pre-init with zero writes.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(
            outside.join("secret.txt"),
            enclosing.join("schemas/escaped_link.json"),
        )
        .unwrap();
        let sym_res = turtles_bin()
            .current_dir(&enclosing)
            .args([
                "-q",
                "run",
                "--manifest-path",
                "nested/Cargo.toml",
                "--extra-sibling-asset",
                "../schemas/escaped_link.json",
                "--output-dir",
                "target/turtles/rejected-sym",
            ])
            .output()
            .expect("sym_res");
        assert_eq!(sym_res.status.code(), Some(1));
        assert!(sym_res.stdout.is_empty());
        assert_clean_single_line_stderr(&sym_res.stderr);
        assert!(!nested.join("target/turtles/rejected-sym").exists());
        fs::remove_file(enclosing.join("schemas/escaped_link.json")).unwrap();
    }

    // 4. Inner member of a parent Cargo workspace rejected fail-closed with zero writes.
    let parent_ws = base.path().join("parent_ws");
    write_file(
        &parent_ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/inner\"]\nresolver = \"2\"\n",
    );
    write_file(
        &parent_ws.join("crates/inner/Cargo.toml"),
        "[package]\nname = \"inner\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &parent_ws.join("crates/inner/src/lib.rs"),
        "pub fn f(x: i32) -> i32 { x + 1 }\n",
    );
    let inner_res = turtles_bin()
        .current_dir(&parent_ws)
        .args([
            "-q",
            "run",
            "--manifest-path",
            "crates/inner/Cargo.toml",
            "--output-dir",
            "target/turtles/inner-out",
        ])
        .output()
        .expect("inner_res");
    assert_eq!(inner_res.status.code(), Some(1));
    assert!(inner_res.stdout.is_empty());
    assert_clean_single_line_stderr(&inner_res.stderr);
    let inner_stderr = String::from_utf8_lossy(&inner_res.stderr);
    assert!(
        inner_stderr.contains("inner member"),
        "expected inner member rejection diagnostic, got: {inner_stderr}"
    );
    assert!(
        !parent_ws
            .join("crates/inner/target/turtles/inner-out/report.json")
            .exists()
    );

    // 5. Reusable scratch pool with enclosing layout syncs edited assets and prunes removed assets.
    let pool_dir = base.path().join("scratch_pool");
    fs::create_dir_all(&pool_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let manifest_rel = WorkspaceRelPath::try_from("nested/Cargo.toml").unwrap();
    let opts = PipelineOptions {
        offline: true,
        build_timeout: Duration::from_secs(120),
        scratch_reuse_dir: Some(pool_dir.clone()),
        manifest_path: Some(manifest_rel),
        enclosing_ceiling: Some(enclosing.clone()),
        ..PipelineOptions::default()
    };
    let resolved_v1 = ResolvedRunConfig::resolve(
        None,
        &CliConfigOverrides {
            extra_sibling_assets: Some(vec![
                "../schemas/policy.json".to_owned(),
                "../fixtures/note.txt".to_owned(),
            ]),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    let first_root = match prepare_and_prune_workspace_filtered(
        &nested,
        &resolved_v1,
        &opts,
        &WorkspaceRunFilter::default(),
        &CancellationToken::new(),
        None,
        None,
        None,
    )
    .unwrap()
    {
        PreparedWorkspaceOutcome::Ready(build) => {
            assert!(!build.scratch.is_reused());
            assert_eq!(build.mirrored_sibling_assets_count, 2);
            assert!(
                build
                    .scratch
                    .workspace_root()
                    .join("../fixtures/note.txt")
                    .is_file()
            );
            build.scratch.scratch_root().to_path_buf()
        }
        other => panic!("expected Ready build, got {other:?}"),
    };

    write_file(
        &enclosing.join("schemas/policy.json"),
        "{\"expected_sum\":5,\"rev\":9}\n",
    );
    let resolved_v2 = ResolvedRunConfig::resolve(
        None,
        &CliConfigOverrides {
            extra_sibling_assets: Some(vec!["../schemas/policy.json".to_owned()]),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    match prepare_and_prune_workspace_filtered(
        &nested,
        &resolved_v2,
        &opts,
        &WorkspaceRunFilter::default(),
        &CancellationToken::new(),
        None,
        None,
        None,
    )
    .unwrap()
    {
        PreparedWorkspaceOutcome::Ready(build) => {
            assert!(build.scratch.is_reused());
            assert_eq!(build.scratch.scratch_root(), first_root.as_path());
            assert_eq!(build.mirrored_sibling_assets_count, 1);
            assert_eq!(
                fs::read_to_string(
                    build
                        .scratch
                        .workspace_root()
                        .join("../schemas/policy.json")
                )
                .unwrap(),
                "{\"expected_sum\":5,\"rev\":9}\n"
            );
            assert!(
                !build
                    .scratch
                    .scratch_root()
                    .join("enclosing/fixtures")
                    .exists(),
                "removed sibling asset must be pruned from reusable scratch slot"
            );
        }
        other => panic!("expected Ready reused build, got {other:?}"),
    }
}

#[test]
fn v5_18_workspace_internal_absolute_in_diff_works_for_root_and_nested_and_rejects_external_scrubbed()
 {
    let base = tempfile::tempdir().expect("tempdir");

    // --- Part A: Standard root workspace with `$PWD/<file>` absolute `--in-diff` ---
    let root_ws = base.path().join("root_ws");
    write_file(
        &root_ws.join("Cargo.toml"),
        "[package]\nname = \"root_diff_app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &root_ws.join("src/lib.rs"),
        r#"pub fn changed_add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn unchanged_mul(a: i32, b: i32) -> i32 {
    a * b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tests_changed_add() {
        assert_eq!(changed_add(2, 3), 5);
        assert_eq!(changed_add(4, 1), 5);
        assert_eq!(unchanged_mul(2, 3), 6);
    }
}
"#,
    );
    let diff_payload = "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,3 @@
 pub fn changed_add(a: i32, b: i32) -> i32 {
-    a - b
+    a + b
 }
";
    let root_diff_abs = root_ws.join("patches/change.diff");
    write_file(&root_diff_abs, diff_payload);

    let root_res = turtles_bin()
        .current_dir(&root_ws)
        .args([
            "run",
            "--in-diff",
            root_diff_abs.to_str().unwrap(),
            "--output-dir",
            "target/turtles/abs-diff-root",
            "--format",
            "json",
        ])
        .output()
        .expect("root abs diff run");
    assert_eq!(
        root_res.status.code(),
        Some(0),
        "root workspace absolute --in-diff failed; stderr={}",
        String::from_utf8_lossy(&root_res.stderr)
    );
    let root_report: JsonValue = serde_json::from_slice(&root_res.stdout).unwrap();
    assert_eq!(root_report["scope"]["diff_scoped"], true);
    let root_diag =
        parse_diagnostics_jsonl(&root_ws.join("target/turtles/abs-diff-root/diagnostics.jsonl"));
    let root_diff_evt = find_log_event(&root_diag, "diff_parsed");
    assert_eq!(
        root_diff_evt["fields"]["diff_source"], "patches/change.diff",
        "diff_source must be recorded strictly workspace-relative"
    );

    // --- Part B: Nested `--manifest-path` workspace with `$PWD/nested/<file>` absolute `--in-diff` ---
    let enclosing = base.path().join("enclosing_diff");
    seed_nested_workspace_with_sibling_asset(&enclosing);
    let nested = enclosing.join("nested");
    let nested_diff_abs = nested.join("patches/nested.diff");
    write_file(
        &nested_diff_abs,
        "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,3 @@
 pub fn add(a: i32, b: i32) -> i32 {
-    a - b
+    a + b
 }
",
    );

    let nested_res = cargo_turtles_bin()
        .current_dir(&enclosing)
        .args([
            "turtles",
            "run",
            "--manifest-path",
            "nested/Cargo.toml",
            "--extra-sibling-asset",
            "../schemas/policy.json",
            "--in-diff",
            nested_diff_abs.to_str().unwrap(),
            "--output-dir",
            "target/turtles/abs-diff-nested",
            "--format",
            "json",
        ])
        .output()
        .expect("nested abs diff run");
    assert_eq!(
        nested_res.status.code(),
        Some(0),
        "nested workspace absolute --in-diff failed; stderr={}",
        String::from_utf8_lossy(&nested_res.stderr)
    );
    let nested_report: JsonValue = serde_json::from_slice(&nested_res.stdout).unwrap();
    assert_eq!(nested_report["scope"]["diff_scoped"], true);
    assert_eq!(nested_report["scope"]["manifest_path"], "nested/Cargo.toml");
    let nested_diag = parse_diagnostics_jsonl(
        &enclosing.join("target/turtles/abs-diff-nested/diagnostics.jsonl"),
    );
    let nested_diff_evt = find_log_event(&nested_diag, "diff_parsed");
    assert_eq!(
        nested_diff_evt["fields"]["diff_source"], "patches/nested.diff",
        "nested diff_source must be recorded strictly relative to effective_workspace_root"
    );

    // --- Part C: External absolute paths fail closed pre-init with scrubbed `<external-path>` ---
    let outside_diff = enclosing.join("outside_nested.diff");
    write_file(&outside_diff, diff_payload);
    for external_arg in [outside_diff.to_str().unwrap(), "/etc/passwd"] {
        let ext_res = turtles_bin()
            .current_dir(&enclosing)
            .args([
                "-q",
                "run",
                "--manifest-path",
                "nested/Cargo.toml",
                "--in-diff",
                external_arg,
                "--output-dir",
                "target/turtles/should-not-write",
            ])
            .output()
            .expect("external abs diff");
        assert_eq!(ext_res.status.code(), Some(1));
        assert!(ext_res.stdout.is_empty());
        assert_clean_single_line_stderr(&ext_res.stderr);
        let stderr = String::from_utf8_lossy(&ext_res.stderr);
        assert!(
            stderr.contains("<external-path>"),
            "expected scrubbed <external-path> marker for {external_arg}, got: {stderr}"
        );
        assert!(
            !stderr.contains(external_arg),
            "raw external host path leaked into stderr: {stderr}"
        );
        assert!(!enclosing.join("target/turtles/should-not-write").exists());
    }

    // --- Part D: Unified-diff payload headers remain strictly workspace-relative ---
    let bad_header_diff = root_ws.join("patches/bad_header.diff");
    write_file(
        &bad_header_diff,
        "--- a/../escape.rs\n+++ b/../escape.rs\n@@ -1,1 +1,1 @@\n-a\n+b\n",
    );
    let bad_header_res = turtles_bin()
        .current_dir(&root_ws)
        .args([
            "-q",
            "run",
            "--in-diff",
            bad_header_diff.to_str().unwrap(),
            "--output-dir",
            "target/turtles/bad-header",
        ])
        .output()
        .expect("bad header diff");
    assert_eq!(bad_header_res.status.code(), Some(1));
    assert_clean_single_line_stderr(&bad_header_res.stderr);
    assert!(!root_ws.join("target/turtles/bad-header").exists());

    // --- Part E: Oversized (> 16 MiB) diff file via absolute path fails closed pre-init ---
    let oversized_diff = root_ws.join("patches/oversized.diff");
    let oversize_file = fs::File::create(&oversized_diff).unwrap();
    oversize_file.set_len((MAX_DIFF_BYTES + 1) as u64).unwrap();
    drop(oversize_file);
    let oversize_res = turtles_bin()
        .current_dir(&root_ws)
        .args([
            "-q",
            "run",
            "--in-diff",
            oversized_diff.to_str().unwrap(),
            "--output-dir",
            "target/turtles/oversize-diff",
        ])
        .output()
        .expect("oversize diff");
    assert_eq!(oversize_res.status.code(), Some(1));
    assert_clean_single_line_stderr(&oversize_res.stderr);
    assert!(!root_ws.join("target/turtles/oversize-diff").exists());

    // --- Part F: Symlinked --in-diff target via absolute path fails closed pre-init ---
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_diff = root_ws.join("patches/sym.diff");
        symlink(&root_diff_abs, &sym_diff).unwrap();
        let sym_res = turtles_bin()
            .current_dir(&root_ws)
            .args([
                "-q",
                "run",
                "--in-diff",
                sym_diff.to_str().unwrap(),
                "--output-dir",
                "target/turtles/sym-diff",
            ])
            .output()
            .expect("sym diff");
        assert_eq!(sym_res.status.code(), Some(1));
        assert_clean_single_line_stderr(&sym_res.stderr);
        assert!(!root_ws.join("target/turtles/sym-diff").exists());
    }

    // --- Part G: All other CLI path flags remain strictly WorkspaceRelPath (reject absolutes) ---
    for flag in [
        "-f",
        "--cache-dir",
        "--output-dir",
        "--config",
        "--manifest-path",
        "--export-v2",
    ] {
        let abs_val = root_ws.join("Cargo.toml");
        let res = turtles_bin()
            .current_dir(&root_ws)
            .args(["-q", "run", flag, abs_val.to_str().unwrap()])
            .output()
            .expect("other flag absolute rejection");
        assert_eq!(res.status.code(), Some(1), "flag={flag}");
        assert_clean_clap_stderr(&res.stderr);
    }
}
