mod common;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use common::{
    cargo_turtles_bin, parse_diagnostics_jsonl, snapshot_tree_blake3, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{
    DryRunPreview, OperatorFamily, PreviewExclusionReason, RunReport, WorkspaceRelPath,
};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn read_report(path: &Path) -> RunReport {
    read_report_json(fs::File::open(path).expect("open report.json")).expect("parse report.json")
}

fn assert_no_ansi_or_osc(text: &str) {
    assert!(
        !text.contains('\x1b'),
        "output contained ESC/ANSI: {text:?}"
    );
    assert!(!text.contains('\x07'), "output contained BEL/OSC: {text:?}");
}

fn assert_closed_enum_exclusion_metrics(
    diag_path: &Path,
    expected_exclude_file: u64,
    expected_exclude_re: u64,
    forbidden_patterns: &[&str],
) {
    let records = parse_diagnostics_jsonl(diag_path);
    let metric_records: Vec<&JsonValue> = records
        .iter()
        .filter(|r| r.get("resourceMetrics").is_some())
        .collect();
    assert!(
        !metric_records.is_empty(),
        "expected OTLP resourceMetrics snapshot in {}",
        diag_path.display()
    );

    let mut found_exclude_file = 0u64;
    let mut found_exclude_re = 0u64;

    fn walk(
        val: &JsonValue,
        forbidden: &[&str],
        in_skips_metric: bool,
        found_ef: &mut u64,
        found_er: &mut u64,
    ) {
        match val {
            JsonValue::Object(map) => {
                let is_skips = in_skips_metric
                    || map
                        .get("name")
                        .and_then(JsonValue::as_str)
                        .is_some_and(|n| n == "turtles.rewrite.skips_total");
                if let Some(attrs) = map.get("attributes").and_then(JsonValue::as_array) {
                    for attr in attrs {
                        let key = attr.get("key").and_then(JsonValue::as_str).unwrap_or("");
                        if let Some(s) = attr
                            .get("value")
                            .and_then(|v| v.get("stringValue"))
                            .and_then(JsonValue::as_str)
                        {
                            for bad in forbidden {
                                assert!(
                                    !s.contains(bad),
                                    "raw user pattern {bad:?} leaked into OTel metric attribute {key}={s:?}"
                                );
                            }
                            if is_skips && key == "category" {
                                let count = map
                                    .get("asInt")
                                    .and_then(|v| {
                                        v.as_u64()
                                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                                    })
                                    .unwrap_or(0);
                                if s == "exclude_file" {
                                    *found_ef += count;
                                } else if s == "exclude_re" {
                                    *found_er += count;
                                }
                            }
                        }
                    }
                }
                for child in map.values() {
                    walk(child, forbidden, is_skips, found_ef, found_er);
                }
            }
            JsonValue::Array(items) => {
                for item in items {
                    walk(item, forbidden, in_skips_metric, found_ef, found_er);
                }
            }
            _ => {}
        }
    }

    for rec in metric_records {
        walk(
            rec,
            forbidden_patterns,
            false,
            &mut found_exclude_file,
            &mut found_exclude_re,
        );
    }

    assert_eq!(
        found_exclude_file, expected_exclude_file,
        "turtles.rewrite.skips_total{{category=exclude_file}} mismatch"
    );
    assert_eq!(
        found_exclude_re, expected_exclude_re,
        "turtles.rewrite.skips_total{{category=exclude_re}} mismatch"
    );
}

fn seed_exclusions_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/alpha\", \"crates/beta\"]\n",
    );
    write_file(
        &root.join("crates/alpha/Cargo.toml"),
        "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("crates/alpha/src/lib.rs"),
        r#"pub mod core;
pub mod generated;

pub fn root_add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_all() {
        assert_eq!(root_add(2, 3), 5);
        assert_eq!(root_add(10, -3), 7);
        assert_eq!(core::active_add(4, 5), 9);
        assert_eq!(core::active_add(8, -2), 6);
        assert_eq!(core::legacy_sub(10, 4), 6);
        assert_eq!(core::legacy_sub(2, 5), -3);
        assert_eq!(generated::gen_mul(3, 5), 15);
        assert_eq!(generated::gen_mul(4, 2), 8);
    }
}
"#,
    );
    write_file(
        &root.join("crates/alpha/src/generated.rs"),
        r#"pub fn gen_mul(a: i32, b: i32) -> i32 {
    a * b
}
"#,
    );
    write_file(
        &root.join("crates/alpha/src/core.rs"),
        r#"pub fn legacy_sub(a: i32, b: i32) -> i32 {
    a - b
}

pub fn active_add(a: i32, b: i32) -> i32 {
    a + b
}
"#,
    );
    write_file(
        &root.join("crates/beta/Cargo.toml"),
        "[package]\nname = \"beta\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("crates/beta/src/lib.rs"),
        r#"pub fn beta_add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn beta_ok() {
        assert_eq!(super::beta_add(3, 4), 7);
        assert_eq!(super::beta_add(9, -1), 8);
    }
}
"#,
    );
}

#[test]
fn dual_cli_negative_exclusions_config_cache_and_merge_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    seed_exclusions_workspace(root);

    // 1. Fail-closed zero-write rejections (traversal, absolute, drive, invalid/adversarial regex, symlink escape).
    let before_invalid = snapshot_tree_blake3(root);
    for bad in [
        vec!["run", "--exclude-file", "../outside.rs"],
        vec!["run", "--exclude-file", "/etc/passwd"],
        vec!["run", "--exclude-file", "C:\\secret\\a.rs"],
        vec!["run", "--exclude-re", "[unclosed"],
        vec!["run", "--exclude-re", "a{100000}"],
    ] {
        let out = turtles_bin().current_dir(root).args(&bad).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "expected exit 1 for {bad:?}");
        assert!(out.stdout.is_empty());
        assert_no_ansi_or_osc(&String::from_utf8_lossy(&out.stderr));
    }
    assert!(!root.join("target").exists());
    assert!(!root.join(".turtles/cache").exists());
    assert_eq!(snapshot_tree_blake3(root), before_invalid);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), root.join("escaped_link")).unwrap();
        let sym_out = turtles_bin()
            .current_dir(root)
            .args(["run", "--exclude-file", "escaped_link/*.rs"])
            .output()
            .unwrap();
        assert_eq!(sym_out.status.code(), Some(1));
        assert!(sym_out.stdout.is_empty());
        assert!(!root.join("target").exists());
        fs::remove_file(root.join("escaped_link")).unwrap();
    }

    // 2. .turtles.toml defaults + composition with -p, -f, --in-diff, and equivalents.toml.
    write_file(
        &root.join(".turtles.toml"),
        concat!(
            "schema_version = 1\n",
            "packages = [\"alpha\"]\n",
            "exclude_files = [\"crates/alpha/src/generated.rs\"]\n",
            "exclude_re = [\"^alpha::legacy_\"]\n",
        ),
    );
    let diff_text = concat!(
        "--- a/crates/alpha/src/generated.rs\n",
        "+++ b/crates/alpha/src/generated.rs\n",
        "@@ -0,0 +1,3 @@\n",
        "+pub fn gen_mul(a: i32, b: i32) -> i32 {\n",
        "+    a * b\n",
        "+}\n",
        "--- a/crates/alpha/src/core.rs\n",
        "+++ b/crates/alpha/src/core.rs\n",
        "@@ -0,0 +1,7 @@\n",
        "+pub fn legacy_sub(a: i32, b: i32) -> i32 {\n",
        "+    a - b\n",
        "+}\n",
        "+\n",
        "+pub fn active_add(a: i32, b: i32) -> i32 {\n",
        "+    a + b\n",
        "+}\n",
    );
    write_file(&root.join("changes.diff"), diff_text);

    // Discover active_add fingerprint via --dry-run --format json and mark one equivalent.
    let preview_out = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "--dry-run",
            "--format",
            "json",
            "-f",
            "crates/alpha/src/generated.rs",
            "-f",
            "crates/alpha/src/core.rs",
            "--in-diff",
            "changes.diff",
        ])
        .output()
        .unwrap();
    assert_eq!(preview_out.status.code(), Some(0));
    assert!(preview_out.stderr.is_empty());
    let preview: DryRunPreview =
        DryRunPreview::from_json_reader(preview_out.stdout.as_slice()).unwrap();
    assert!(preview.candidate_mutants.len() >= 2);
    assert!(
        preview
            .candidate_mutants
            .iter()
            .any(|c| c.operator == "+" && c.operator_family == OperatorFamily::Arithmetic)
    );
    assert!(preview.candidate_mutants.iter().all(|c| {
        !c.source_snippet.trim().is_empty()
            && c.source_snippet.len() <= turtles_model::MAX_SOURCE_SNIPPET_BYTES
            && !c.source_snippet.contains('\x1b')
            && !c.source_snippet.contains('\n')
    }));
    let eq_fp = preview.candidate_mutants[0].fingerprint.as_str().to_owned();
    write_file(
        &root.join(".turtles/equivalents.toml"),
        &format!(
            "schema_version = 1\n\n[[entries]]\nfingerprint = \"{eq_fp}\"\nreason = \"proved equivalent\"\nmarked_at = \"2026-12-06T00:00:00Z\"\nfile = \"crates/alpha/src/core.rs\"\npackage = \"alpha\"\noperator = \"+\"\n"
        ),
    );

    // Run via `turtles` with .turtles.toml defaults + -f + --in-diff + equivalents.toml.
    let run1 = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "-f",
            "crates/alpha/src/generated.rs",
            "-f",
            "crates/alpha/src/core.rs",
            "--in-diff",
            "changes.diff",
            "--output-dir",
            "target/out-toml",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run1.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&run1.stdout);
    assert_no_ansi_or_osc(&stdout1);
    assert!(stdout1.contains("exclude_files=[crates/alpha/src/generated.rs]"));
    assert!(stdout1.contains("exclude_re=[^alpha::legacy_]"));
    assert!(stdout1.contains("user_exclusions: files=1"));

    let report1 = read_report(&root.join("target/out-toml/report.json"));
    assert_eq!(report1.scope.packages, vec!["alpha".to_owned()]);
    assert_eq!(report1.scope.exclude_files.len(), 1);
    assert_eq!(
        report1.scope.exclude_files[0].as_str(),
        "crates/alpha/src/generated.rs"
    );
    assert_eq!(report1.scope.exclude_re.len(), 1);
    assert_eq!(report1.scope.exclude_re[0].as_str(), "^alpha::legacy_");
    assert_eq!(report1.user_exclusions.files_excluded, 1);
    assert!(report1.user_exclusions.file_sites_excluded >= 2);
    assert!(report1.user_exclusions.regex_sites_excluded >= 2);
    assert_eq!(report1.verdicts.equivalent, 1);
    assert!(report1.verdicts.caught >= 1);

    let outcomes1 =
        read_outcomes_jsonl(fs::File::open(root.join("target/out-toml/outcomes.jsonl")).unwrap())
            .unwrap();
    assert!(
        outcomes1
            .iter()
            .all(|o| o.file.as_str() == "crates/alpha/src/core.rs")
    );

    assert_closed_enum_exclusion_metrics(
        &root.join("target/out-toml/diagnostics.jsonl"),
        report1.user_exclusions.file_sites_excluded,
        report1.user_exclusions.regex_sites_excluded,
        &["crates/alpha/src/generated.rs", "^alpha::legacy_"],
    );

    // 3. Second run via `cargo turtles` with identical scope hits warm cache cleanly.
    let run2 = cargo_turtles_bin()
        .current_dir(root)
        .args([
            "turtles",
            "run",
            "-f",
            "crates/alpha/src/generated.rs",
            "-f",
            "crates/alpha/src/core.rs",
            "--in-diff",
            "changes.diff",
            "--output-dir",
            "target/out-warm",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(run2.status.code(), Some(0));
    let stdout2 = String::from_utf8_lossy(&run2.stdout);
    assert!(
        stdout2.contains("cache: hits=") && stdout2.contains("misses=0"),
        "expected warm-cache 100% hit: {stdout2}"
    );
    let report2 = read_report(&root.join("target/out-warm/report.json"));
    assert_eq!(report2.user_exclusions, report1.user_exclusions);

    // 4. Changing CLI --exclude-re overrides .turtles.toml and invalidates both warm & verdict caches.
    let run3 = cargo_turtles_bin()
        .current_dir(root)
        .args([
            "turtles",
            "run",
            "-f",
            "crates/alpha/src/generated.rs",
            "-f",
            "crates/alpha/src/core.rs",
            "--exclude-file",
            "crates/alpha/src/generated.rs",
            "--exclude-re",
            "nonexistent_item_name",
            "--in-diff",
            "changes.diff",
            "--output-dir",
            "target/out-cli-override",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(run3.status.code(), Some(0));
    let stdout3 = String::from_utf8_lossy(&run3.stdout);
    assert!(
        stdout3.contains("cache: hits=0"),
        "changed exclusion rule must invalidate cached verdicts: {stdout3}"
    );
    let report3 = read_report(&root.join("target/out-cli-override/report.json"));
    assert_eq!(
        report3.scope.exclude_re[0].as_str(),
        "nonexistent_item_name"
    );
    assert_eq!(report3.user_exclusions.regex_sites_excluded, 0);
    assert!(report3.verdicts.caught > report1.verdicts.caught);

    // 5. Sharded merge fails closed (exit 1, zero disk output) when exclusions differ across shards.
    let s1 = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "--shard",
            "1/2",
            "--exclude-file",
            "crates/alpha/src/generated.rs",
            "--exclude-re",
            "^alpha::legacy_",
            "--output-dir",
            "target/s1",
        ])
        .output()
        .unwrap();
    assert_eq!(s1.status.code(), Some(0));

    let s2 = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "--shard",
            "2/2",
            "--exclude-file",
            "crates/alpha/src/generated.rs",
            "--exclude-re",
            "different_re",
            "--output-dir",
            "target/s2",
        ])
        .output()
        .unwrap();
    assert_eq!(s2.status.code(), Some(0));

    let bad_merge = turtles_bin()
        .current_dir(root)
        .args([
            "merge",
            "--input",
            "target/s1",
            "--input",
            "target/s2",
            "--output-dir",
            "target/merged-bad-exclusions",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_merge.status.code(), Some(1));
    assert!(!root.join("target/merged-bad-exclusions").exists());
}

fn create_blocked_build_cargo_shim(shim_dir: &Path) -> PathBuf {
    let real_cargo = env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let shim_path = shim_dir.join("blocked-cargo.sh");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"metadata\" ]; then\n  exec \"{}\" \"$@\"\nfi\necho \"blocked cargo subcommand: $1\" >&2\nexit 99\n",
            real_cargo.display()
        );
        fs::write(&shim_path, script).unwrap();
        fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755)).unwrap();
        shim_path
    }

    #[cfg(windows)]
    {
        let shim_path = shim_dir.join("blocked-cargo.cmd");
        let script = format!(
            "@echo off\r\nif \"%~1\"==\"metadata\" (\r\n  \"{}\" %*\r\n  exit /b %ERRORLEVEL%\r\n)\r\necho blocked cargo subcommand: %~1 1>&2\r\nexit /b 99\r\n",
            real_cargo.display()
        );
        fs::write(&shim_path, script).unwrap();
        shim_path
    }
}

#[test]
fn dual_cli_dry_run_and_list_zero_write_blocked_build_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Unbuildable fixture: type error in src/lib.rs AND panicking build.rs.
    write_file(
        &root.join("Cargo.toml"),
        "[package]\nname = \"unbuildable\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("build.rs"),
        "fn main() { panic!(\"build.rs must never execute during --dry-run or --list\"); }\n",
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"pub mod generated;

pub fn legacy_helper(a: i32, b: i32) -> i32 {
    a - b
}

pub fn broken_add(a: i32, b: i32) -> String {
    // Valid Rust syntax, deliberate type error: would fail rustc if compiled.
    a + b
}
"#,
    );
    write_file(
        &root.join("src/generated.rs"),
        r#"pub fn gen_fn(x: i32, y: i32) -> i32 {
    x * y
}
"#,
    );

    let shim_dir = tempfile::tempdir().unwrap();
    let blocked_cargo = create_blocked_build_cargo_shim(shim_dir.path());
    let poisoned_rustc = shim_dir.path().join("nonexistent-poisoned-rustc");

    let before_hashes = snapshot_tree_blake3(root);

    // 1. `turtles run --dry-run` (default human plain text)
    let human_dry = turtles_bin()
        .current_dir(root)
        .env("CARGO", &blocked_cargo)
        .env("RUSTC", &poisoned_rustc)
        .args([
            "run",
            "--dry-run",
            "--exclude-file",
            "src/generated.rs",
            "--exclude-re",
            "legacy_helper",
        ])
        .output()
        .unwrap();
    assert_eq!(
        human_dry.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&human_dry.stderr)
    );
    let human_text = String::from_utf8(human_dry.stdout).unwrap();
    assert_no_ansi_or_osc(&human_text);
    assert!(human_text.contains("turtles mutation preview"));
    assert!(human_text.contains("files: in_scope=1 excluded=1"));
    assert!(human_text.contains("in_scope_files:\n  src/lib.rs\n"));
    assert!(human_text.contains("excluded_files:\n  src/generated.rs\n"));
    assert!(human_text.contains("[exclude_re] src/lib.rs:"));
    assert!(human_text.contains("broken_add"));

    // 2. `cargo turtles run --list --format json`
    let json_list = cargo_turtles_bin()
        .current_dir(root)
        .env("CARGO", &blocked_cargo)
        .env("RUSTC", &poisoned_rustc)
        .args([
            "turtles",
            "run",
            "--list",
            "--format",
            "json",
            "--exclude-file",
            "src/generated.rs",
            "--exclude-re",
            "legacy_helper",
        ])
        .output()
        .unwrap();
    assert_eq!(
        json_list.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&json_list.stderr)
    );
    assert!(json_list.stderr.is_empty());
    let json_text = String::from_utf8(json_list.stdout).unwrap();
    assert_no_ansi_or_osc(&json_text);
    let preview = DryRunPreview::from_json_reader(json_text.as_bytes()).unwrap();
    assert!(
        preview
            .candidate_mutants
            .iter()
            .any(|c| c.operator == "+" && c.operator_family == OperatorFamily::Arithmetic)
    );
    assert_eq!(
        preview.in_scope_files,
        vec![WorkspaceRelPath::try_from("src/lib.rs").unwrap()]
    );
    assert_eq!(
        preview.excluded_files,
        vec![WorkspaceRelPath::try_from("src/generated.rs").unwrap()]
    );
    assert_eq!(preview.user_exclusions.files_excluded, 1);
    assert!(preview.user_exclusions.file_sites_excluded >= 2);
    assert!(preview.user_exclusions.regex_sites_excluded >= 2);
    assert!(
        preview
            .excluded_sites
            .iter()
            .any(|s| s.reason == PreviewExclusionReason::ExcludeFile)
    );
    assert!(
        preview
            .excluded_sites
            .iter()
            .any(|s| s.reason == PreviewExclusionReason::ExcludeRe)
    );
    assert!(!preview.candidate_mutants.is_empty());
    assert!(preview.candidate_mutants.iter().all(|c| {
        c.file.as_str() == "src/lib.rs"
            && c.enclosing_item_path == "broken_add"
            && !c.source_snippet.trim().is_empty()
            && c.source_snippet.len() <= turtles_model::MAX_SOURCE_SNIPPET_BYTES
    }));

    // 3. `cargo turtles run --dry-run --format human`
    let human_explicit = cargo_turtles_bin()
        .current_dir(root)
        .env("CARGO", &blocked_cargo)
        .env("RUSTC", &poisoned_rustc)
        .args([
            "turtles",
            "run",
            "--dry-run",
            "--format",
            "human",
            "--exclude-file",
            "src/generated.rs",
            "--exclude-re",
            "legacy_helper",
        ])
        .output()
        .unwrap();
    assert_eq!(human_explicit.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(human_explicit.stdout).unwrap(),
        human_text
    );

    // Zero disk writes anywhere: no target/, no .turtles/, no diagnostics.jsonl, target repo BLAKE3-immutable.
    assert!(!root.join("target").exists());
    assert!(!root.join(".turtles").exists());
    assert_eq!(snapshot_tree_blake3(root), before_hashes);
}

fn seed_test_filter_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[package]\nname = \"tfpkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"pub fn add_fn(a: i32, b: i32) -> i32 {
    a + b
}

pub fn mul_fn(a: i32, b: i32) -> i32 {
    a * b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_add() {
        assert_eq!(add_fn(2, 3), 5);
        assert_eq!(add_fn(10, -4), 6);
    }

    #[test]
    fn slow_mul() {
        assert_eq!(mul_fn(3, 5), 15);
        assert_eq!(mul_fn(4, 2), 8);
    }

    #[test]
    #[ignore = "must never run via --test=--ignored"]
    fn ignored_trap() {
        panic!("ignored trap executed via flag injection");
    }
}
"#,
    );
}

#[test]
fn dual_cli_test_filters_transparency_cache_isolation_and_merge_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    seed_test_filter_workspace(root);

    // 1. Dash-prefixed --test=--ignored never passes flags to libtest -> matches 0 tests -> exit 1, zero cache/report writes.
    let dash = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "--test=--ignored",
            "--output-dir",
            "target/out-zero-match",
        ])
        .output()
        .unwrap();
    assert_eq!(dash.status.code(), Some(1));
    assert!(dash.stdout.is_empty());
    let dash_err = String::from_utf8_lossy(&dash.stderr);
    assert_no_ansi_or_osc(&dash_err);
    assert!(dash_err.contains("matched zero discovered tests"));
    assert!(!root.join("target/out-zero-match/report.json").exists());
    assert!(
        !root.join(".turtles/cache/v1").exists(),
        "post-build zero-match --test=--ignored must not write verdict cache shards"
    );

    let dash_no_reuse = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "--no-scratch-reuse",
            "--test=--ignored",
            "--cache-dir",
            ".turtles/cache-no-reuse",
            "--output-dir",
            "target/out-zero-match-no-reuse",
        ])
        .output()
        .unwrap();
    assert_eq!(dash_no_reuse.status.code(), Some(1));
    assert!(!root.join(".turtles/cache-no-reuse").exists());

    // 2. .turtles.toml tests/exclude_tests defaults via `turtles run`: only `fast_add` runs -> `mul_fn` has no_coverage (exit 2).
    write_file(
        &root.join(".turtles.toml"),
        "schema_version = 1\ntests = [\"fast_add\", \"slow_mul\"]\nexclude_tests = [\"slow_mul\"]\n",
    );
    let filtered_run = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "--output-dir",
            "target/out-filtered",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(
        filtered_run.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&filtered_run.stderr)
    );
    let filtered_report = read_report(&root.join("target/out-filtered/report.json"));
    assert_eq!(filtered_report.baseline.tests_total, 1);
    assert_eq!(filtered_report.scope.test_filters.len(), 2);
    assert_eq!(filtered_report.scope.exclude_tests.len(), 1);
    assert_eq!(filtered_report.scope.exclude_tests[0].as_str(), "slow_mul");
    assert!(filtered_report.verdicts.caught >= 2);
    assert!(filtered_report.verdicts.no_coverage >= 2);

    // 3. Re-running with identical filters via `cargo turtles` hits warm cache (100% hit, 0 misses).
    let filtered_warm = cargo_turtles_bin()
        .current_dir(root)
        .args([
            "turtles",
            "run",
            "--output-dir",
            "target/out-filtered-warm",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(filtered_warm.status.code(), Some(2));
    let filtered_warm_stdout = String::from_utf8_lossy(&filtered_warm.stdout);
    assert!(
        filtered_warm_stdout.contains("cache: hits=") && filtered_warm_stdout.contains("misses=0"),
        "expected warm hit for identical test filter: {filtered_warm_stdout}"
    );

    // 4. CLI override running BOTH tests (`--test=fast_add --test=slow_mul --exclude-test=never_matches`)
    //    must NOT be poisoned by cached `no_coverage` verdicts from step 2!
    let full_cli = cargo_turtles_bin()
        .current_dir(root)
        .args([
            "turtles",
            "run",
            "--test",
            "fast_add",
            "--test",
            "slow_mul",
            "--exclude-test",
            "never_matches",
            "--output-dir",
            "target/out-both",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(
        full_cli.status.code(),
        Some(0),
        "filtered verdicts must never poison broader test run: stdout={} stderr={}",
        String::from_utf8_lossy(&full_cli.stdout),
        String::from_utf8_lossy(&full_cli.stderr)
    );
    let full_stdout = String::from_utf8_lossy(&full_cli.stdout);
    assert!(full_stdout.contains("cache: hits=0"));
    let full_report = read_report(&root.join("target/out-both/report.json"));
    assert_eq!(full_report.baseline.tests_total, 2);
    assert_eq!(full_report.verdicts.no_coverage, 0);
    assert_eq!(full_report.verdicts.missed, 0);
    assert!(full_report.verdicts.caught >= 4);

    // 5. Removing .turtles.toml and running completely unfiltered must NOT share cache with filtered runs.
    fs::remove_file(root.join(".turtles.toml")).unwrap();
    let unfiltered = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "--output-dir",
            "target/out-unfiltered",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(unfiltered.status.code(), Some(0));
    let unfiltered_stdout = String::from_utf8_lossy(&unfiltered.stdout);
    assert!(unfiltered_stdout.contains("cache: hits=0"));
    let unfiltered_report = read_report(&root.join("target/out-unfiltered/report.json"));
    assert!(unfiltered_report.scope.test_filters.is_empty());
    assert!(unfiltered_report.scope.exclude_tests.is_empty());

    // 6. `turtles merge` fails closed (exit 1, zero disk output) when shards have mismatched test filters.
    let s1 = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "--shard",
            "1/2",
            "--test",
            "fast_add",
            "--output-dir",
            "target/tf-s1",
        ])
        .output()
        .unwrap();
    assert!(matches!(s1.status.code(), Some(0 | 2)));

    let s2 = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "--shard",
            "2/2",
            "--test",
            "slow_mul",
            "--output-dir",
            "target/tf-s2",
        ])
        .output()
        .unwrap();
    assert!(matches!(s2.status.code(), Some(0 | 2)));

    let bad_merge = turtles_bin()
        .current_dir(root)
        .args([
            "merge",
            "--input",
            "target/tf-s1",
            "--input",
            "target/tf-s2",
            "--output-dir",
            "target/tf-merged-bad",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_merge.status.code(), Some(1));
    assert!(!root.join("target/tf-merged-bad").exists());
}
