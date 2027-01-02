//! End-to-end integration tests for decoupled cross-crate test scope targeting
//! (`--test-package`, `--test-workspace`, `.turtles.toml` precedence, cache isolation
//! and invalidation, telemetry hygiene, shard merge parity) and diff-accurate read-only
//! preview (`--list` / `--dry-run` with `--in-diff` and per-file skip attribution).

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;

use common::{
    assert_clean_single_line_stderr, build_git_stripped_path, cargo_turtles_bin,
    hash_tree_blake3_excluding_outputs, parse_diagnostics_jsonl, sum_metric_counter, turtles_bin,
    write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{DryRunPreview, MAX_PREVIEW_JSON_BYTES, WorkspaceRelPath};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn cargo_bin() -> std::path::PathBuf {
    std::env::var_os("CARGO")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("cargo"))
}

fn generate_lockfile_offline(root: &Path) {
    let out = Command::new(cargo_bin())
        .current_dir(root)
        .args(["generate-lockfile", "--offline"])
        .output()
        .expect("run cargo generate-lockfile --offline");
    assert!(
        out.status.success(),
        "cargo generate-lockfile failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn seed_cross_crate_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/core_lib", "crates/consumer", "crates/side_tests"]
resolver = "2"
"#,
    );
    write_file(
        &root.join("crates/core_lib/Cargo.toml"),
        r#"[package]
name = "core_lib"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &root.join("crates/core_lib/src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}
"#,
    );
    write_file(
        &root.join("crates/consumer/Cargo.toml"),
        r#"[package]
name = "consumer"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
core_lib = { path = "../core_lib" }
"#,
    );
    write_file(
        &root.join("crates/consumer/src/lib.rs"),
        r#"pub fn wrap(x: i32) -> i32 {
    core_lib::add(x, 1) * 2
}
"#,
    );
    write_file(
        &root.join("crates/consumer/tests/cross_it.rs"),
        r#"#[test]
fn kills_core_add() {
    assert_eq!(core_lib::add(2, 3), 5);
    assert_eq!(core_lib::add(10, -3), 7);
}
"#,
    );
    write_file(
        &root.join("crates/side_tests/Cargo.toml"),
        r#"[package]
name = "side_tests"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
core_lib = { path = "../core_lib" }
"#,
    );
    write_file(
        &root.join("crates/side_tests/src/lib.rs"),
        r#"pub fn side_mul(a: i32, b: i32) -> i32 {
    a * b
}
"#,
    );
    write_file(
        &root.join("crates/side_tests/tests/side_it.rs"),
        r#"#[test]
fn side_kills_core_add() {
    assert_eq!(core_lib::add(4, 5), 9);
    assert_eq!(core_lib::add(7, 1), 8);
}
"#,
    );
    generate_lockfile_offline(root);
}

fn has_span_or_log_attr(records: &[JsonValue], key: &str, expected: &str) -> bool {
    for rec in records {
        if let Some(fields) = rec.get("fields").and_then(JsonValue::as_object)
            && fields.get(key).and_then(JsonValue::as_str) == Some(expected)
        {
            return true;
        }
        if let Some(rss) = rec.get("resourceSpans").and_then(JsonValue::as_array) {
            for rs in rss {
                let Some(sss) = rs.get("scopeSpans").and_then(JsonValue::as_array) else {
                    continue;
                };
                for ss in sss {
                    let Some(spans) = ss.get("spans").and_then(JsonValue::as_array) else {
                        continue;
                    };
                    for span in spans {
                        if let Some(attrs) = span.get("attributes").and_then(JsonValue::as_array)
                            && attrs.iter().any(|a| {
                                a.get("key").and_then(JsonValue::as_str) == Some(key)
                                    && a.get("value")
                                        .and_then(|v| v.get("stringValue"))
                                        .and_then(JsonValue::as_str)
                                        == Some(expected)
                            })
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn has_log_fields_bool(records: &[JsonValue], stage: &str, key: &str, expected: bool) -> bool {
    records.iter().any(|rec| {
        rec.get("fields")
            .and_then(JsonValue::as_object)
            .is_some_and(|f| {
                f.get("stage").and_then(JsonValue::as_str) == Some(stage)
                    && f.get(key).and_then(JsonValue::as_bool) == Some(expected)
            })
    })
}

fn assert_no_dynamic_package_metric_labels(records: &[JsonValue]) {
    for rec in records {
        let Some(rms) = rec.get("resourceMetrics").and_then(JsonValue::as_array) else {
            continue;
        };
        for rm in rms {
            let Some(sms) = rm.get("scopeMetrics").and_then(JsonValue::as_array) else {
                continue;
            };
            for sm in sms {
                let Some(metrics) = sm.get("metrics").and_then(JsonValue::as_array) else {
                    continue;
                };
                for metric in metrics {
                    let dps = metric
                        .get("sum")
                        .and_then(|s| s.get("dataPoints"))
                        .or_else(|| metric.get("histogram").and_then(|h| h.get("dataPoints")))
                        .or_else(|| metric.get("gauge").and_then(|g| g.get("dataPoints")))
                        .and_then(JsonValue::as_array);
                    for dp in dps.into_iter().flatten() {
                        for attr in dp
                            .get("attributes")
                            .and_then(JsonValue::as_array)
                            .into_iter()
                            .flatten()
                        {
                            let key = attr.get("key").and_then(JsonValue::as_str).unwrap_or("");
                            let val = attr
                                .get("value")
                                .and_then(|v| v.get("stringValue"))
                                .and_then(JsonValue::as_str)
                                .unwrap_or("");
                            assert!(
                                key != "package"
                                    && key != "test_package"
                                    && !val.contains("core_lib")
                                    && !val.contains("consumer")
                                    && !val.contains("side_tests"),
                                "metric attribute leaked dynamic package name: key={key:?} val={val:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn cross_crate_test_scope_kills_caches_invalidates_and_merges_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    seed_cross_crate_workspace(root);
    let initial_tree = hash_tree_blake3_excluding_outputs(root);

    // 1. Control run: `-p core_lib` alone runs only core_lib's (empty) tests -> no_coverage (exit 2).
    let core_only = turtles_bin()
        .current_dir(root)
        .args(["run", "-p", "core_lib", "--output-dir", "out/core_only"])
        .output()
        .unwrap();
    assert_eq!(
        core_only.status.code(),
        Some(2),
        "expected exit 2 (no_coverage) for core_lib alone, stderr={}",
        String::from_utf8_lossy(&core_only.stderr)
    );
    assert!(core_only.stdout.is_empty());
    let core_only_report =
        read_report_json(fs::File::open(root.join("out/core_only/report.json")).unwrap()).unwrap();
    assert!(core_only_report.verdicts.no_coverage >= 2);
    assert_eq!(core_only_report.verdicts.caught, 0);

    // 2. Decoupled `--test-package consumer` via `turtles`: kills core_lib mutations without mutating consumer.
    let tp_run = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--output-dir",
            "out/tp_consumer",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(
        tp_run.status.code(),
        Some(0),
        "expected exit 0 for -p core_lib --test-package consumer, stderr={}",
        String::from_utf8_lossy(&tp_run.stderr)
    );
    let tp_stdout = String::from_utf8(tp_run.stdout).unwrap();
    assert!(
        tp_stdout.contains("test_packages=[consumer]"),
        "expected human report to render test_packages, got:\n{tp_stdout}"
    );
    let tp_report =
        read_report_json(fs::File::open(root.join("out/tp_consumer/report.json")).unwrap())
            .unwrap();
    assert_eq!(tp_report.scope.packages, vec!["core_lib"]);
    assert_eq!(tp_report.scope.test_packages, vec!["consumer"]);
    assert!(!tp_report.scope.test_workspace);
    assert!(tp_report.verdicts.caught >= 2);
    assert_eq!(tp_report.verdicts.missed, 0);
    assert_eq!(tp_report.verdicts.no_coverage, 0);

    let tp_outcomes =
        read_outcomes_jsonl(fs::File::open(root.join("out/tp_consumer/outcomes.jsonl")).unwrap())
            .unwrap();
    assert_eq!(tp_outcomes.len() as u64, tp_report.verdicts.caught);
    for rec in &tp_outcomes {
        assert_eq!(rec.file.as_str(), "crates/core_lib/src/lib.rs");
        assert!(
            rec.killing_test
                .as_ref()
                .is_some_and(|k| k.as_str() == "consumer::test::cross_it::kills_core_add"),
            "expected canonical cross-crate killing_test, got {:?}",
            rec.killing_test
        );
    }

    let tp_diag = parse_diagnostics_jsonl(&root.join("out/tp_consumer/diagnostics.jsonl"));
    assert_no_dynamic_package_metric_labels(&tp_diag);
    assert!(has_span_or_log_attr(
        &tp_diag,
        "scope.test_packages",
        "consumer"
    ));
    assert!(has_log_fields_bool(
        &tp_diag,
        "mutant_execution_completed",
        "scope.test_workspace",
        false
    ));

    // 3. Repeat identical scope via `cargo-turtles` hits warm cache (0-build fast path, empty stdout).
    let warm_run = cargo_turtles_bin()
        .current_dir(root)
        .args([
            "turtles",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--output-dir",
            "out/tp_consumer_warm",
        ])
        .output()
        .unwrap();
    assert_eq!(
        warm_run.status.code(),
        Some(0),
        "warm cargo-turtles run failed: {}",
        String::from_utf8_lossy(&warm_run.stderr)
    );
    assert!(warm_run.stdout.is_empty());
    let warm_outcomes = read_outcomes_jsonl(
        fs::File::open(root.join("out/tp_consumer_warm/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(!warm_outcomes.is_empty());
    assert!(warm_outcomes.iter().all(|o| o.cached));
    let warm_diag = parse_diagnostics_jsonl(&root.join("out/tp_consumer_warm/diagnostics.jsonl"));
    assert!(has_log_fields_bool(
        &warm_diag,
        "mutant_execution_completed",
        "warm_fast_path",
        true
    ));

    // 4. `.turtles.toml` precedence: CLI `--test-workspace` overrides config `test_packages` and invalidates with `scope_changed`.
    write_file(
        &root.join(".turtles.toml"),
        "schema_version = 1\npackages = [\"core_lib\"]\ntest_packages = [\"consumer\"]\n",
    );
    let ws_override = cargo_turtles_bin()
        .current_dir(root)
        .args([
            "turtles",
            "-v",
            "run",
            "--test-workspace",
            "--output-dir",
            "out/ws_override",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ws_override.status.code(),
        Some(0),
        "expected exit 0 for --test-workspace override, stderr={}",
        String::from_utf8_lossy(&ws_override.stderr)
    );
    assert!(ws_override.stdout.is_empty());
    let ws_report =
        read_report_json(fs::File::open(root.join("out/ws_override/report.json")).unwrap())
            .unwrap();
    assert_eq!(ws_report.scope.packages, vec!["core_lib"]);
    assert!(ws_report.scope.test_packages.is_empty());
    assert!(ws_report.scope.test_workspace);
    assert!(ws_report.verdicts.caught >= 2);
    let ws_diag = parse_diagnostics_jsonl(&root.join("out/ws_override/diagnostics.jsonl"));
    assert_no_dynamic_package_metric_labels(&ws_diag);
    assert!(has_span_or_log_attr(
        &ws_diag,
        "invalidation_reason",
        "scope_changed"
    ));
    assert!(
        sum_metric_counter(
            &ws_diag,
            "turtles.cache.verdicts_total",
            Some(("result", "miss")),
        ) >= 1
    );

    // `.turtles.toml` `test_workspace = true` is overridden by CLI `--test-package side_tests`.
    write_file(
        &root.join(".turtles.toml"),
        "schema_version = 1\npackages = [\"core_lib\"]\ntest_workspace = true\n",
    );
    let pkg_override = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "--test-package",
            "side_tests",
            "--output-dir",
            "out/pkg_override",
        ])
        .output()
        .unwrap();
    assert_eq!(
        pkg_override.status.code(),
        Some(0),
        "expected exit 0 for --test-package side_tests override, stderr={}",
        String::from_utf8_lossy(&pkg_override.stderr)
    );
    let pkg_override_report =
        read_report_json(fs::File::open(root.join("out/pkg_override/report.json")).unwrap())
            .unwrap();
    assert_eq!(pkg_override_report.scope.test_packages, vec!["side_tests"]);
    assert!(!pkg_override_report.scope.test_workspace);
    let pkg_override_outcomes =
        read_outcomes_jsonl(fs::File::open(root.join("out/pkg_override/outcomes.jsonl")).unwrap())
            .unwrap();
    assert!(pkg_override_outcomes.iter().all(|rec| {
        rec.file.as_str() == "crates/core_lib/src/lib.rs"
            && rec
                .killing_test
                .as_ref()
                .is_some_and(|k| k.as_str() == "side_tests::test::side_it::side_kills_core_add")
    }));
    fs::remove_file(root.join(".turtles.toml")).unwrap();

    // 5. Post-init unknown `--test-package` fails closed with exit 1 and scrubbed rejection telemetry.
    let unknown_tp = turtles_bin()
        .current_dir(root)
        .args([
            "-q",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "nonexistent_pkg",
            "--output-dir",
            "out/bad_tp",
        ])
        .output()
        .unwrap();
    assert_eq!(unknown_tp.status.code(), Some(1));
    assert!(unknown_tp.stdout.is_empty());
    assert_clean_single_line_stderr(&unknown_tp.stderr);
    let bad_tp_diag = parse_diagnostics_jsonl(&root.join("out/bad_tp/diagnostics.jsonl"));
    assert!(
        sum_metric_counter(
            &bad_tp_diag,
            "cli.input.rejected_total",
            Some(("reason", "invalid_flag")),
        ) >= 1
    );

    // 6. Shard merge parity with test scope: matching shards merge; mismatched test scope aborts fail-closed.
    for (shard_arg, out_dir) in [("1/2", "out/shard_1"), ("2/2", "out/shard_2")] {
        let shard_run = turtles_bin()
            .current_dir(root)
            .args([
                "run",
                "-p",
                "core_lib",
                "--test-package",
                "consumer",
                "--shard",
                shard_arg,
                "--output-dir",
                out_dir,
            ])
            .output()
            .unwrap();
        assert_eq!(
            shard_run.status.code(),
            Some(0),
            "shard {shard_arg} failed: {}",
            String::from_utf8_lossy(&shard_run.stderr)
        );
    }
    let merge_ok = turtles_bin()
        .current_dir(root)
        .args([
            "merge",
            "--input",
            "out/shard_1",
            "--input",
            "out/shard_2",
            "--output-dir",
            "out/merged_ok",
        ])
        .output()
        .unwrap();
    assert_eq!(
        merge_ok.status.code(),
        Some(0),
        "merge failed: {}",
        String::from_utf8_lossy(&merge_ok.stderr)
    );
    let merged_report =
        read_report_json(fs::File::open(root.join("out/merged_ok/report.json")).unwrap()).unwrap();
    assert_eq!(merged_report.scope.packages, vec!["core_lib"]);
    assert_eq!(merged_report.scope.test_packages, vec!["consumer"]);
    assert!(!merged_report.scope.test_workspace);
    assert_eq!(merged_report.verdicts.caught, tp_report.verdicts.caught);

    let shard2_ws = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "-p",
            "core_lib",
            "--test-workspace",
            "--shard",
            "2/2",
            "--output-dir",
            "out/shard_2_ws",
        ])
        .output()
        .unwrap();
    assert_eq!(shard2_ws.status.code(), Some(0));

    let merge_mismatch = turtles_bin()
        .current_dir(root)
        .args([
            "merge",
            "--input",
            "out/shard_1",
            "--input",
            "out/shard_2_ws",
            "--output-dir",
            "out/merged_mismatch",
        ])
        .output()
        .unwrap();
    assert_eq!(merge_mismatch.status.code(), Some(1));
    assert!(merge_mismatch.stdout.is_empty());
    assert!(!root.join("out/merged_mismatch").exists());

    // Target workspace sources remain untouched prior to the deliberate downstream test edit.
    assert_eq!(hash_tree_blake3_excluding_outputs(root), initial_tree);

    // 7. Seed an isolated cache dir with `-p core_lib --test-package consumer`, then edit downstream reaching test.
    let pre_edit = turtles_bin()
        .current_dir(root)
        .args([
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--cache-dir",
            ".turtles/cache-reach",
            "--output-dir",
            "out/pre_edit",
        ])
        .output()
        .unwrap();
    assert_eq!(pre_edit.status.code(), Some(0));

    write_file(
        &root.join("crates/consumer/tests/cross_it.rs"),
        r#"#[test]
fn kills_core_add() {
    assert_eq!(core_lib::add(6, 4), 10);
    assert_eq!(core_lib::add(12, -5), 7);
}
"#,
    );
    let post_edit = turtles_bin()
        .current_dir(root)
        .args([
            "-v",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--cache-dir",
            ".turtles/cache-reach",
            "--output-dir",
            "out/post_edit",
        ])
        .output()
        .unwrap();
    assert_eq!(
        post_edit.status.code(),
        Some(0),
        "post-edit run failed: {}",
        String::from_utf8_lossy(&post_edit.stderr)
    );
    let post_edit_outcomes =
        read_outcomes_jsonl(fs::File::open(root.join("out/post_edit/outcomes.jsonl")).unwrap())
            .unwrap();
    assert!(!post_edit_outcomes.is_empty());
    assert!(
        post_edit_outcomes.iter().all(|o| !o.cached),
        "downstream reaching test edit must invalidate cached verdicts"
    );
    let post_edit_diag = parse_diagnostics_jsonl(&root.join("out/post_edit/diagnostics.jsonl"));
    assert!(has_span_or_log_attr(
        &post_edit_diag,
        "invalidation_reason",
        "reaching_tests_changed"
    ));
    assert!(
        sum_metric_counter(
            &post_edit_diag,
            "turtles.cache.verdicts_total",
            Some(("result", "miss")),
        ) >= 1
    );
}

#[test]
fn git_stripped_diff_accurate_preview_and_per_file_skips_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    write_file(
        &root.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/alpha", "crates/beta"]
resolver = "2"
"#,
    );
    write_file(
        &root.join("crates/alpha/Cargo.toml"),
        r#"[package]
name = "alpha"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &root.join("crates/alpha/src/lib.rs"),
        r#"pub mod active;
pub mod untouched;
pub const ROOT_CONST: i32 = 1 + 2;
pub fn root_fn(a: i32, b: i32) -> i32 {
    a + b
}
"#,
    );
    write_file(
        &root.join("crates/alpha/src/untouched.rs"),
        r#"pub const UNTOUCHED_CONST: i32 = 2 + 3;
pub fn legacy_untouched(a: i32, b: i32) -> i32 {
    unsafe { a + b }
}
"#,
    );
    write_file(
        &root.join("crates/alpha/src/active.rs"),
        r#"pub const OLD_CONST: i32 = 1 + 2;
pub fn legacy_old(a: i32, b: i32) -> i32 {
    a - b
}
pub fn active_fn(a: i32, b: i32) -> i32 {
    let guarded = unsafe { a + b };
    guarded + 1
}
pub fn legacy_new(a: i32, b: i32) -> i32 {
    a * b
}
"#,
    );
    write_file(
        &root.join("crates/beta/Cargo.toml"),
        r#"[package]
name = "beta"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &root.join("crates/beta/src/lib.rs"),
        r#"pub const BETA_CONST: i32 = 4 + 5;
pub fn beta_fn(a: i32, b: i32) -> i32 {
    a + b
}
"#,
    );

    let diff_text = concat!(
        "--- a/crates/alpha/src/active.rs\n",
        "+++ b/crates/alpha/src/active.rs\n",
        "@@ -4,0 +5,7 @@ pub fn active_fn\n",
        "+pub fn active_fn(a: i32, b: i32) -> i32 {\n",
        "+    let guarded = unsafe { a + b };\n",
        "+    guarded + 1\n",
        "+}\n",
        "+pub fn legacy_new(a: i32, b: i32) -> i32 {\n",
        "+    a * b\n",
        "+}\n",
    );
    write_file(&root.join("changes.diff"), diff_text);

    let clean_bin_dir = tempfile::tempdir().unwrap();
    let git_stripped_path = build_git_stripped_path(clean_bin_dir.path());
    let before_tree = hash_tree_blake3_excluding_outputs(root);

    // 1. `--dry-run --format json --in-diff changes.diff` with `git` absent from PATH.
    let json_out = turtles_bin()
        .current_dir(root)
        .env("PATH", &git_stripped_path)
        .args([
            "run",
            "--dry-run",
            "--format",
            "json",
            "--in-diff",
            "changes.diff",
            "--exclude-file",
            "crates/alpha/src/untouched.rs",
            "--exclude-re",
            "legacy_",
        ])
        .output()
        .unwrap();
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "dry-run json failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    assert!(json_out.stdout.len() <= MAX_PREVIEW_JSON_BYTES);

    let preview = DryRunPreview::from_json_reader(json_out.stdout.as_slice()).unwrap();
    let active_rel = WorkspaceRelPath::try_from("crates/alpha/src/active.rs").unwrap();
    assert!(preview.scope.diff_scoped);
    assert_eq!(preview.in_scope_files, vec![active_rel.clone()]);
    assert!(preview.excluded_files.is_empty());
    assert_eq!(preview.user_exclusions.files_excluded, 0);
    assert_eq!(preview.user_exclusions.file_sites_excluded, 0);
    assert!(preview.user_exclusions.regex_sites_excluded >= 2);
    assert!(
        preview
            .excluded_sites
            .iter()
            .all(|s| s.file == active_rel && s.enclosing_item_path == "legacy_new")
    );
    assert_eq!(preview.skips_by_category.unsafe_block, 1);
    assert_eq!(preview.skips_by_category.const_context, 0);
    assert_eq!(preview.skips_by_category.total(), 1);
    assert_eq!(preview.skips_by_file.len(), 1);
    assert_eq!(
        preview.skips_by_file.get(&active_rel),
        Some(&preview.skips_by_category)
    );
    assert!(!preview.candidate_mutants.is_empty());
    assert!(
        preview
            .candidate_mutants
            .iter()
            .all(|c| c.file == active_rel && c.enclosing_item_path == "active_fn")
    );

    // Zero writes and pre-init telemetry bypass (neither target/ nor .turtles/ created).
    assert!(!root.join("target").exists());
    assert!(!root.join(".turtles").exists());
    assert_eq!(hash_tree_blake3_excluding_outputs(root), before_tree);

    // 2. `--list --format human --in-diff -` via `cargo-turtles` with stdin diff and `git` absent.
    let human_out = cargo_turtles_bin()
        .current_dir(root)
        .env("PATH", &git_stripped_path)
        .args([
            "turtles",
            "run",
            "--list",
            "--format",
            "human",
            "--in-diff",
            "-",
            "--exclude-file",
            "crates/alpha/src/untouched.rs",
            "--exclude-re",
            "legacy_",
        ])
        .write_stdin(diff_text)
        .output()
        .unwrap();
    assert_eq!(
        human_out.status.code(),
        Some(0),
        "list human stdin failed: {}",
        String::from_utf8_lossy(&human_out.stderr)
    );
    let human_text = String::from_utf8(human_out.stdout).unwrap();
    assert!(human_text.contains("in_scope_files:\n  crates/alpha/src/active.rs\n"));
    assert!(human_text.contains("skips_by_file:\n"));
    assert!(human_text.contains("  crates/alpha/src/active.rs: total=1 (const_context=0, array_length=0, pattern=0, match_guard=0, unsafe_block=1, macro_invocation=0, non_switchable_operator=0, disjoint_bitflag=0, inactive_cfg=0, fn_value_excluded=0, non_default_return=0)\n"));
    assert!(!human_text.contains("excluded_files:"));
    assert!(!human_text.contains("  crates/alpha/src/untouched.rs"));
    assert!(!human_text.contains("crates/beta/src/lib.rs"));
    assert!(!root.join("target").exists());
    assert!(!root.join(".turtles").exists());

    // 3. `--dry-run --in-diff changes.diff` without `--format` defaults to human preview on stdout with empty stderr and zero writes.
    let default_out = turtles_bin()
        .current_dir(root)
        .env("PATH", &git_stripped_path)
        .args(["run", "--dry-run", "--in-diff", "changes.diff"])
        .output()
        .unwrap();
    assert_eq!(default_out.status.code(), Some(0));
    assert!(default_out.stderr.is_empty());
    let default_text = String::from_utf8(default_out.stdout).unwrap();
    assert!(!default_text.contains('\x1b'));
    assert!(default_text.contains("in_scope_files:\n  crates/alpha/src/active.rs\n"));
    assert!(default_text.contains("skips_by_file:\n"));
    assert!(!root.join("target").exists());
    assert!(!root.join(".turtles").exists());
    assert_eq!(hash_tree_blake3_excluding_outputs(root), before_tree);
}
