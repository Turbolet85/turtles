//! End-to-end integration tests for `--test-target` integration-test target filtering:
//! - True Cargo target-level non-compilation across Stage-1 single-build schemata and
//!   Stage-2 isolated `const fn` fallback (unselected/broken sibling integration tests
//!   and unit tests are never compiled),
//! - Dual-CLI (`turtles` / `cargo-turtles`) and `.turtles.toml` `test_targets` precedence,
//! - Zero-write `--list` / `--dry-run` preview parity (`--format human` and `--format json`),
//! - Workspace-metadata allowlist rejection (unknown, out-of-scope package, unsatisfied
//!   `required-features`) with `cli.input.rejected_total{reason="invalid_flag"}`,
//! - Verdict-cache v2 and warm-cache v7 isolation/invalidation, shard-merge parity,
//!   and scrubbed `"scope.test_targets"` telemetry hygiene.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::path::Path;

use common::{
    assert_clean_single_line_stderr, cargo_turtles_bin, hash_tree_blake3_excluding_outputs,
    parse_diagnostics_jsonl, sum_metric_counter, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{DryRunPreview, OutcomeRecord, RunReport};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn load_report(root: &Path, rel: &str) -> RunReport {
    let file = File::open(root.join(rel)).expect("open report.json");
    read_report_json(file).expect("parse report.json")
}

fn load_outcomes(root: &Path, rel: &str) -> Vec<OutcomeRecord> {
    let file = File::open(root.join(rel)).expect("open outcomes.jsonl");
    read_outcomes_jsonl(file).expect("parse outcomes.jsonl")
}

fn seed_multi_crate_target_filter_workspace(root: &Path, include_const_fn: bool) {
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

[features]
default = []
extra_it = []
"#,
    );
    let core_lib_src = if include_const_fn {
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub const fn const_add(a: i32, b: i32) -> i32 {
    a + b
}

pub const CONST_TOTAL: i32 = const_add(10, 5);
"#
    } else {
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub const CONST_TOTAL: i32 = 15;

pub fn const_add(a: i32, b: i32) -> i32 {
    a + b
}
"#
    };
    write_file(&root.join("crates/core_lib/src/lib.rs"), core_lib_src);

    write_file(
        &root.join("crates/consumer/Cargo.toml"),
        r#"[package]
name = "consumer"
version = "0.1.0"
edition = "2024"
publish = false

[features]
default = []
extra_it = []

[dependencies]
core_lib = { path = "../core_lib" }

[[test]]
name = "good_it"
path = "tests/good_it.rs"

[[test]]
name = "other_it"
path = "tests/other_it.rs"

[[test]]
name = "shared_it"
path = "tests/shared_it.rs"

[[test]]
name = "broken_unselected"
path = "tests/broken_unselected.rs"

[[test]]
name = "gated_it"
path = "tests/gated_it.rs"
required-features = ["extra_it"]
"#,
    );
    write_file(
        &root.join("crates/consumer/src/lib.rs"),
        r#"pub fn wrap(x: i32) -> i32 {
    core_lib::add(x, 1)
}

#[cfg(test)]
mod broken_unit_tests {
    #[test]
    fn unit_compile_error_must_not_compile() {
        let _: i32 = "unit_tests_must_not_compile_under_test_target";
    }
}
"#,
    );
    write_file(
        &root.join("crates/consumer/tests/good_it.rs"),
        r#"#[test]
fn kills_core_good() {
    assert_eq!(core_lib::add(2, 3), 5);
    assert_eq!(core_lib::add(10, -3), 7);
    assert_eq!(core_lib::CONST_TOTAL, 15);
    assert_eq!(core_lib::const_add(2, 3), 5);
}
"#,
    );
    write_file(
        &root.join("crates/consumer/tests/other_it.rs"),
        r#"#[test]
fn kills_core_other() {
    assert_eq!(core_lib::add(4, 6), 10);
    assert_eq!(core_lib::add(9, -2), 7);
    assert_eq!(core_lib::CONST_TOTAL, 15);
    assert_eq!(core_lib::const_add(4, 6), 10);
}
"#,
    );
    write_file(
        &root.join("crates/consumer/tests/shared_it.rs"),
        r#"#[test]
fn kills_core_shared_consumer() {
    assert_eq!(core_lib::add(3, 4), 7);
    assert_eq!(core_lib::add(8, -1), 7);
    assert_eq!(core_lib::CONST_TOTAL, 15);
    assert_eq!(core_lib::const_add(3, 4), 7);
}
"#,
    );
    write_file(
        &root.join("crates/consumer/tests/broken_unselected.rs"),
        r#"#[test]
fn broken_sibling_must_never_compile() {
    let _: i32 = "deliberate_compile_error_in_unselected_sibling";
}
"#,
    );
    write_file(
        &root.join("crates/consumer/tests/gated_it.rs"),
        r#"#[test]
fn kills_core_gated() {
    assert_eq!(core_lib::add(6, 7), 13);
    assert_eq!(core_lib::add(11, -4), 7);
    assert_eq!(core_lib::CONST_TOTAL, 15);
    assert_eq!(core_lib::const_add(6, 7), 13);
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
        r#"pub fn side_val() -> i32 {
    1
}
"#,
    );
    write_file(
        &root.join("crates/side_tests/tests/side_it.rs"),
        r#"#[test]
fn kills_core_side() {
    assert_eq!(core_lib::add(5, 6), 11);
    assert_eq!(core_lib::add(12, -5), 7);
    assert_eq!(core_lib::CONST_TOTAL, 15);
    assert_eq!(core_lib::const_add(5, 6), 11);
}
"#,
    );
    write_file(
        &root.join("crates/side_tests/tests/shared_it.rs"),
        r#"#[test]
fn kills_core_shared_side() {
    assert_eq!(core_lib::add(8, 9), 17);
    assert_eq!(core_lib::add(13, -6), 7);
    assert_eq!(core_lib::CONST_TOTAL, 15);
    assert_eq!(core_lib::const_add(8, 9), 17);
}
"#,
    );
    write_file(
        &root.join("crates/side_tests/tests/broken_side.rs"),
        r#"#[test]
fn broken_side_must_never_compile() {
    let _: i32 = "deliberate_compile_error_in_side_sibling";
}
"#,
    );
}

fn find_stage_event<'a>(records: &'a [JsonValue], stage: &str) -> Option<&'a JsonValue> {
    records.iter().find(|r| {
        r.get("fields")
            .and_then(|f| f.get("stage"))
            .and_then(JsonValue::as_str)
            == Some(stage)
    })
}

#[test]
fn v5_13_test_target_non_compilation_dual_cli_config_precedence_and_stage2_fallback() {
    let ws = tempfile::tempdir().unwrap();
    seed_multi_crate_target_filter_workspace(ws.path(), true);
    let before_hash = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Direct `turtles run -p core_lib --test-package consumer --test-target good_it`:
    //    succeeds without compiling broken_unselected.rs or consumer unit tests, kills runtime
    //    mutants via consumer::test::good_it::*, AND exercises Stage-2 const fn fallback.
    let run_good = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--test-target",
            "good_it",
            "--output-dir",
            "target/out-good",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_good.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&run_good.stderr)
    );
    assert!(run_good.stdout.is_empty());

    let report_good = load_report(ws.path(), "target/out-good/report.json");
    let outcomes_good = load_outcomes(ws.path(), "target/out-good/outcomes.jsonl");
    assert_eq!(report_good.scope.packages, vec!["core_lib"]);
    assert_eq!(report_good.scope.test_packages, vec!["consumer"]);
    assert_eq!(report_good.scope.test_targets, vec!["good_it"]);
    assert!(
        report_good.const_fallback.fallback_mutants_executed >= 1,
        "expected Stage-2 const fn fallback execution, got {:?}",
        report_good.const_fallback
    );
    assert!(report_good.verdicts.caught >= 2);
    assert!(
        outcomes_good
            .iter()
            .filter_map(|o| o.killing_test.as_ref())
            .all(|k| k.as_str().starts_with("consumer::test::good_it::")),
        "unexpected killing tests: {outcomes_good:?}"
    );

    // 2. Dual-CLI parity via `cargo-turtles turtles run ...`.
    let cargo_run = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--test-target",
            "good_it",
            "--output-dir",
            "target/out-cargo",
        ])
        .output()
        .unwrap();
    assert_eq!(
        cargo_run.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&cargo_run.stderr)
    );
    assert!(cargo_run.stdout.is_empty());
    let report_cargo = load_report(ws.path(), "target/out-cargo/report.json");
    assert_eq!(report_cargo.scope.test_targets, vec!["good_it"]);
    assert_eq!(report_cargo.verdicts, report_good.verdicts);

    // 3. `.turtles.toml` `test_targets = ["good_it"]` default + CLI `--test-target other_it` override.
    write_file(
        &ws.path().join(".turtles.toml"),
        "schema_version = 1\ntest_targets = [\"good_it\"]\n",
    );
    let toml_default = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--output-dir",
            "target/out-toml-default",
        ])
        .output()
        .unwrap();
    assert_eq!(
        toml_default.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&toml_default.stderr)
    );
    let report_toml = load_report(ws.path(), "target/out-toml-default/report.json");
    assert_eq!(report_toml.scope.test_targets, vec!["good_it"]);

    let cli_override = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--test-target",
            "other_it",
            "--output-dir",
            "target/out-cli-override",
        ])
        .output()
        .unwrap();
    assert_eq!(
        cli_override.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&cli_override.stderr)
    );
    let report_override = load_report(ws.path(), "target/out-cli-override/report.json");
    let outcomes_override = load_outcomes(ws.path(), "target/out-cli-override/outcomes.jsonl");
    assert_eq!(report_override.scope.test_targets, vec!["other_it"]);
    assert!(
        outcomes_override
            .iter()
            .filter_map(|o| o.killing_test.as_ref())
            .all(|k| k.as_str().starts_with("consumer::test::other_it::"))
    );
    fs::remove_file(ws.path().join(".turtles.toml")).unwrap();

    // 4. Repeatable `--test-target` (unsorted input canonicalized sorted) + combination with `--test`.
    let repeatable = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--test-target",
            "other_it",
            "--test-target",
            "good_it",
            "--test",
            "kills_core_good",
            "--output-dir",
            "target/out-repeatable",
        ])
        .output()
        .unwrap();
    assert_eq!(
        repeatable.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&repeatable.stderr)
    );
    let report_rep = load_report(ws.path(), "target/out-repeatable/report.json");
    assert_eq!(report_rep.scope.test_targets, vec!["good_it", "other_it"]);
    assert_eq!(report_rep.scope.test_filters.len(), 1);
    assert_eq!(report_rep.scope.test_filters[0].as_str(), "kills_core_good");

    // 5. `--test-workspace --test-target side_it` compiles only `side_it` across the workspace.
    let ws_target = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "-p",
            "core_lib",
            "--test-workspace",
            "--test-target",
            "side_it",
            "--output-dir",
            "target/out-ws-side",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ws_target.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&ws_target.stderr)
    );
    let report_ws = load_report(ws.path(), "target/out-ws-side/report.json");
    let outcomes_ws = load_outcomes(ws.path(), "target/out-ws-side/outcomes.jsonl");
    assert!(report_ws.scope.test_workspace);
    assert_eq!(report_ws.scope.test_targets, vec!["side_it"]);
    assert!(
        outcomes_ws
            .iter()
            .filter_map(|o| o.killing_test.as_ref())
            .all(|k| k.as_str().starts_with("side_tests::test::side_it::"))
    );

    // 6. Shared integration-test target name across multiple selected packages.
    let shared_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--test-package",
            "side_tests",
            "--test-target",
            "shared_it",
            "--output-dir",
            "target/out-shared",
        ])
        .output()
        .unwrap();
    assert_eq!(
        shared_run.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&shared_run.stderr)
    );
    let report_shared = load_report(ws.path(), "target/out-shared/report.json");
    assert_eq!(
        report_shared.scope.test_packages,
        vec!["consumer", "side_tests"]
    );
    assert_eq!(report_shared.scope.test_targets, vec!["shared_it"]);
    assert!(report_shared.baseline.tests_total >= 2);

    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before_hash);
}

#[test]
fn v5_13_test_target_zero_write_preview_allowlist_rejection_cache_merge_and_telemetry() {
    let ws = tempfile::tempdir().unwrap();
    seed_multi_crate_target_filter_workspace(ws.path(), false);
    let before_hash = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Zero-write `--list` / `--dry-run` previews (`human` & `json`) + unknown target on `--dry-run`.
    let json_preview_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--test-target",
            "good_it",
            "--dry-run",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        json_preview_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&json_preview_out.stderr)
    );
    let preview: DryRunPreview =
        serde_json::from_slice(&json_preview_out.stdout).expect("valid DryRunPreview JSON");
    assert_eq!(preview.scope.test_targets, vec!["good_it"]);

    let human_list_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--test-target",
            "good_it",
            "--list",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(human_list_out.status.code(), Some(0));
    let human_stdout = std::str::from_utf8(&human_list_out.stdout).unwrap();
    assert!(
        human_stdout.contains("good_it"),
        "human preview should render test_targets: {human_stdout}"
    );

    let bad_dry_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--test-target",
            "nonexistent_it",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_dry_run.status.code(), Some(1));
    assert!(bad_dry_run.stdout.is_empty());
    assert_clean_single_line_stderr(&bad_dry_run.stderr);

    assert!(!ws.path().join("target").exists());
    assert!(!ws.path().join(".turtles").exists());
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before_hash);

    // 2. Post-init allowlist rejections: unknown, out-of-scope package, and unsatisfied required-features.
    let rejection_cases: &[(&str, &[&str])] = &[
        (
            "target/rej-unknown",
            &[
                "-q",
                "run",
                "-p",
                "core_lib",
                "--test-package",
                "consumer",
                "--test-target",
                "does_not_exist",
                "--output-dir",
                "target/rej-unknown",
            ],
        ),
        (
            "target/rej-out-of-scope",
            &[
                "-q",
                "run",
                "-p",
                "core_lib",
                "--test-package",
                "consumer",
                "--test-target",
                "side_it",
                "--output-dir",
                "target/rej-out-of-scope",
            ],
        ),
        (
            "target/rej-req-feat",
            &[
                "-q",
                "run",
                "-p",
                "core_lib",
                "--test-package",
                "consumer",
                "--test-target",
                "gated_it",
                "--output-dir",
                "target/rej-req-feat",
            ],
        ),
    ];
    for (out_dir, args) in rejection_cases {
        let rej = turtles_bin()
            .current_dir(ws.path())
            .args(*args)
            .output()
            .unwrap();
        assert_eq!(rej.status.code(), Some(1), "expected exit 1 for {args:?}");
        assert!(rej.stdout.is_empty());
        assert_clean_single_line_stderr(&rej.stderr);
        let diag = parse_diagnostics_jsonl(&ws.path().join(out_dir).join("diagnostics.jsonl"));
        let rejected_count = sum_metric_counter(
            &diag,
            "cli.input.rejected_total",
            Some(("reason", "invalid_flag")),
        );
        assert!(
            rejected_count >= 1,
            "expected cli.input.rejected_total{{reason=invalid_flag}} >= 1 for {args:?}"
        );
    }

    // Enabling the required feature allows `gated_it` to pass end-to-end.
    let gated_ok = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--features",
            "extra_it",
            "--test-target",
            "gated_it",
            "--output-dir",
            "target/out-gated-ok",
        ])
        .output()
        .unwrap();
    assert_eq!(
        gated_ok.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&gated_ok.stderr)
    );

    // 3. Verdict-cache v2 and warm-cache v7 isolation + invalidation + scrubbed telemetry.
    let cold_good = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--test-target",
            "good_it",
            "--cache-dir",
            ".turtles/cache-v513",
            "--output-dir",
            "target/out-c1",
        ])
        .output()
        .unwrap();
    assert_eq!(
        cold_good.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&cold_good.stderr)
    );
    let c1_outcomes = load_outcomes(ws.path(), "target/out-c1/outcomes.jsonl");
    let c1_keys: BTreeSet<String> = c1_outcomes
        .iter()
        .filter_map(|o| o.cache_key.as_ref().map(|k| k.as_str().to_owned()))
        .collect();
    assert!(!c1_keys.is_empty());

    let c1_diag_path = ws.path().join("target/out-c1/diagnostics.jsonl");
    let c1_raw = fs::read_to_string(&c1_diag_path).unwrap();
    assert!(!c1_raw.contains('\x1b'));
    assert!(!c1_raw.contains('\x07'));
    let ws_path_str = ws.path().to_string_lossy();
    assert!(
        !c1_raw.contains(ws_path_str.as_ref()),
        "diagnostics.jsonl leaked host workspace path"
    );
    let c1_diag = parse_diagnostics_jsonl(&c1_diag_path);
    let c1_init = find_stage_event(&c1_diag, "stage1_initialized")
        .expect("stage1_initialized event expected");
    assert_eq!(c1_init["fields"]["scope.test_targets"], "good_it");
    let c1_done = find_stage_event(&c1_diag, "mutant_execution_completed")
        .expect("mutant_execution_completed event expected");
    assert_eq!(c1_done["fields"]["scope.test_targets"], "good_it");
    assert_eq!(c1_done["fields"]["warm_fast_path"], false);

    // Identical repeat hits warm-cache v7 fast path (0 builds, 0 cache misses).
    let warm_good = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--test-target",
            "good_it",
            "--cache-dir",
            ".turtles/cache-v513",
            "--output-dir",
            "target/out-c2",
        ])
        .output()
        .unwrap();
    assert_eq!(warm_good.status.code(), Some(0));
    let c2_diag = parse_diagnostics_jsonl(&ws.path().join("target/out-c2/diagnostics.jsonl"));
    let c2_done = find_stage_event(&c2_diag, "mutant_execution_completed")
        .expect("mutant_execution_completed event expected");
    assert_eq!(c2_done["fields"]["warm_fast_path"], true);
    assert_eq!(c2_done["fields"]["build_duration_ms"], 0);
    assert_eq!(c2_done["fields"]["cache_misses"], 0);
    assert!(c2_done["fields"]["cache_hits"].as_u64().unwrap_or(0) >= 2);
    assert_eq!(c2_done["fields"]["scope.test_targets"], "good_it");

    // Switching `--test-target` to `other_it` misses warm cache, produces distinct v2 keys,
    // and emits `invalidation_reason == "scope_changed"`.
    let switch_other = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-v",
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--test-target",
            "other_it",
            "--cache-dir",
            ".turtles/cache-v513",
            "--output-dir",
            "target/out-c3",
        ])
        .output()
        .unwrap();
    assert_eq!(
        switch_other.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&switch_other.stderr)
    );
    let c3_outcomes = load_outcomes(ws.path(), "target/out-c3/outcomes.jsonl");
    let c3_keys: BTreeSet<String> = c3_outcomes
        .iter()
        .filter_map(|o| o.cache_key.as_ref().map(|k| k.as_str().to_owned()))
        .collect();
    assert!(!c3_keys.is_empty());
    assert!(
        c1_keys.is_disjoint(&c3_keys),
        "distinct --test-target sets must produce strictly disjoint verdict cache keys"
    );
    let c3_diag = parse_diagnostics_jsonl(&ws.path().join("target/out-c3/diagnostics.jsonl"));
    let c3_done = find_stage_event(&c3_diag, "mutant_execution_completed")
        .expect("mutant_execution_completed event expected");
    assert_eq!(c3_done["fields"]["warm_fast_path"], false);
    assert!(c3_done["fields"]["cache_misses"].as_u64().unwrap_or(0) >= 2);
    assert_eq!(c3_done["fields"]["scope.test_targets"], "other_it");
    assert!(
        c3_diag
            .iter()
            .any(|r| r["fields"]["invalidation_reason"] == "scope_changed"),
        "expected invalidation_reason == scope_changed when switching --test-target"
    );

    // 4. Shard-merge parity: matching `--test-target` merges cleanly; mismatched fails closed exit 1.
    for (shard, target, out_dir) in [
        ("1/2", "good_it", "target/shard-1-good"),
        ("2/2", "good_it", "target/shard-2-good"),
        ("2/2", "other_it", "target/shard-2-other"),
    ] {
        let out = turtles_bin()
            .current_dir(ws.path())
            .args([
                "-q",
                "run",
                "-p",
                "core_lib",
                "--test-package",
                "consumer",
                "--test-target",
                target,
                "--shard",
                shard,
                "--cache-dir",
                ".turtles/cache-v513",
                "--output-dir",
                out_dir,
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "shard {shard} ({target}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let merge_ok = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/shard-1-good",
            "--input",
            "target/shard-2-good",
            "--output-dir",
            "target/merged-good",
        ])
        .output()
        .unwrap();
    assert_eq!(
        merge_ok.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&merge_ok.stderr)
    );
    let merged_report = load_report(ws.path(), "target/merged-good/report.json");
    assert_eq!(merged_report.scope.test_targets, vec!["good_it"]);

    let merge_mismatch = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/shard-1-good",
            "--input",
            "target/shard-2-other",
            "--output-dir",
            "target/merged-mismatch",
        ])
        .output()
        .unwrap();
    assert_eq!(merge_mismatch.status.code(), Some(1));
    assert!(merge_mismatch.stdout.is_empty());
    assert_clean_single_line_stderr(&merge_mismatch.stderr);
    assert!(!ws.path().join("target/merged-mismatch").exists());

    // 5. Editing the selected integration test invalidates warm & verdict cache cleanly.
    write_file(
        &ws.path().join("crates/consumer/tests/other_it.rs"),
        r#"#[test]
fn kills_core_other() {
    assert_eq!(core_lib::add(4, 6), 10);
    assert_eq!(core_lib::add(9, -2), 7);
    assert_eq!(core_lib::add(1, 2), 3);
    assert_eq!(core_lib::CONST_TOTAL, 15);
    assert_eq!(core_lib::const_add(4, 6), 10);
}
"#,
    );
    let edited_other = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--test-target",
            "other_it",
            "--cache-dir",
            ".turtles/cache-v513",
            "--output-dir",
            "target/out-c4",
        ])
        .output()
        .unwrap();
    assert_eq!(edited_other.status.code(), Some(0));
    let c4_diag = parse_diagnostics_jsonl(&ws.path().join("target/out-c4/diagnostics.jsonl"));
    let c4_done = find_stage_event(&c4_diag, "mutant_execution_completed")
        .expect("mutant_execution_completed event expected");
    assert_eq!(c4_done["fields"]["warm_fast_path"], false);
    assert!(c4_done["fields"]["cache_misses"].as_u64().unwrap_or(0) >= 2);
}
