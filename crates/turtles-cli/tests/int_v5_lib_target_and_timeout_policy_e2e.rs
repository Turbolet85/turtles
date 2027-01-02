//! End-to-end integration tests for `turtles` 0.5.3 capabilities:
//! - Explicit `--lib` library test selection standalone and alongside repeatable `--test-target`
//!   (non-compilation of unselected broken integration targets, Stage-2 `const fn` fallback
//!   forwarding, `.turtles.toml` `test_lib` precedence, library-only and multi-crate mixed scopes,
//!   binary-only fail-closed exit `1` with zero scratch/build writes, zero-write `--dry-run`/`--list`
//!   preview parity, verdict-cache v2 and warm-cache v7 isolation + `scope_changed` invalidation,
//!   allowlisted `scope.test_lib` telemetry, and shard-merge mismatch rejection).
//! - Opt-in `--timeout-as-caught` scoring policy (default `false` backward compatibility vs opt-in
//!   scoring `(caught + timeout) / viable`, `--min-score` gating, zero-exit precedence
//!   `1 > 4 > 5 > 2 > 3 > 0`, raw `timeout` outcomes/counts/fault diagnostics/OTel metrics/Stryker
//!   `Timeout` status preservation, strict exclusion of timeouts from verdict cache shards and
//!   warm-cache snapshots while clean zero-timeout runs reuse warm cache across policy toggles,
//!   offline Stryker v2.0 schema validation, allowlisted `scope.timeout_as_caught` telemetry, and
//!   fail-closed shard-merge policy mismatch rejection plus policy-aware recomputation).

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
use turtles_model::{
    DEFAULT_SCORE_FORMULA, DryRunPreview, ExitCode, GateStatus, OutcomeRecord,
    REPORT_SCHEMA_VERSION, RunReport, TIMEOUT_AS_CAUGHT_SCORE_FORMULA, Verdict,
};
use turtles_report::{V2MutantStatus, build_v2_report, read_outcomes_jsonl, read_report_json};

fn load_report(root: &Path, rel: &str) -> RunReport {
    let file = File::open(root.join(rel)).expect("open report.json");
    read_report_json(file).expect("parse report.json")
}

fn load_outcomes(root: &Path, rel: &str) -> Vec<OutcomeRecord> {
    let file = File::open(root.join(rel)).expect("open outcomes.jsonl");
    read_outcomes_jsonl(file).expect("parse outcomes.jsonl")
}

fn find_stage_event<'a>(records: &'a [JsonValue], stage: &str) -> Option<&'a JsonValue> {
    records.iter().find(|r| {
        r.get("fields")
            .and_then(|f| f.get("stage"))
            .and_then(JsonValue::as_str)
            == Some(stage)
    })
}

fn seed_lib_and_integration_workspace(root: &Path, include_const_fn: bool) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "combo_lib"
version = "0.1.0"
edition = "2024"
publish = false

[[test]]
name = "good_it"
path = "tests/good_it.rs"

[[test]]
name = "broken_it"
path = "tests/broken_it.rs"
"#,
    );
    let lib_src = if include_const_fn {
        r#"pub fn add_one(x: i32) -> i32 {
    x + 1
}

pub const fn const_add(a: i32, b: i32) -> i32 {
    a + b
}

pub const CONST_VAL: i32 = const_add(2, 3);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_kills_add_one() {
        assert_eq!(add_one(4), 5);
        assert_eq!(add_one(10), 11);
    }
}
"#
    } else {
        r#"pub fn add_one(x: i32) -> i32 {
    x + 1
}

pub fn const_add(a: i32, b: i32) -> i32 {
    a + b
}

pub const CONST_VAL: i32 = 5;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_kills_add_one() {
        assert_eq!(add_one(4), 5);
        assert_eq!(add_one(10), 11);
    }
}
"#
    };
    write_file(&root.join("src/lib.rs"), lib_src);
    write_file(
        &root.join("tests/good_it.rs"),
        r#"#[test]
fn integration_kills_const_and_add() {
    assert_eq!(combo_lib::add_one(7), 8);
    assert_eq!(combo_lib::CONST_VAL, 5);
    assert_eq!(combo_lib::const_add(3, 4), 7);
}
"#,
    );
    write_file(
        &root.join("tests/broken_it.rs"),
        r#"#[test]
fn unselected_broken_target_must_never_compile() {
    let _: i32 = "deliberate_compile_error_in_unselected_integration_target";
}
"#,
    );
}

fn seed_bin_only_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "bin_only"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &root.join("src/main.rs"),
        r#"fn double(x: i32) -> i32 {
    x * 2
}

fn main() {
    let _ = double(3);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_double() {
        assert_eq!(double(3), 6);
    }
}
"#,
    );
}

fn seed_mixed_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/lib_pkg", "crates/bin_pkg"]
resolver = "2"
"#,
    );
    write_file(
        &root.join("crates/lib_pkg/Cargo.toml"),
        r#"[package]
name = "lib_pkg"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &root.join("crates/lib_pkg/src/lib.rs"),
        r#"pub fn inc(x: i32) -> i32 {
    x + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_inc() {
        assert_eq!(inc(2), 3);
    }
}
"#,
    );
    write_file(
        &root.join("crates/bin_pkg/Cargo.toml"),
        r#"[package]
name = "bin_pkg"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &root.join("crates/bin_pkg/src/main.rs"),
        r#"fn triple(x: i32) -> i32 {
    x * 3
}

fn main() {
    let _ = triple(2);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_triple() {
        assert_eq!(triple(2), 6);
    }
}
"#,
    );
}

fn seed_lib_only_no_integration_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "pure_lib"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"pub fn sub_one(x: i32) -> i32 {
    x - 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_sub_one() {
        assert_eq!(sub_one(5), 4);
    }
}
"#,
    );
}

fn seed_timeout_workspace(root: &Path, include_missed: bool, baseline_fail: bool) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "timeout_demo"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    let missed_fn = if include_missed {
        r#"
pub fn untested_add(a: i32, b: i32) -> i32 {
    a + b
}
"#
    } else {
        ""
    };
    let missed_test = if include_missed {
        r#"
    #[test]
    fn weak_touch_untested_add() {
        let _ = untested_add(1, 2);
    }
"#
    } else {
        ""
    };
    let baseline_assert = if baseline_fail {
        "assert_eq!(1, 2);"
    } else {
        "assert_eq!(spin_if_true(false), 0);"
    };
    let src = format!(
        r#"pub fn add(a: i32, b: i32) -> i32 {{
    a + b
}}

pub fn spin_if_true(flag: bool) -> u32 {{
    let mut n = 0u32;
    while flag {{
        n = n.wrapping_add(1);
        std::thread::sleep(std::time::Duration::from_millis(50));
    }}
    n
}}
{missed_fn}
#[cfg(test)]
mod tests {{
    use super::*;

    #[test]
    fn kills_add() {{
        assert_eq!(add(2, 3), 5);
        assert_eq!(add(9, 4), 13);
    }}

    #[test]
    fn checks_spin() {{
        {baseline_assert}
    }}
{missed_test}}}
"#
    );
    write_file(&root.join("src/lib.rs"), &src);
}

fn seed_clean_policy_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "clean_policy"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_add() {
        assert_eq!(add(2, 3), 5);
        assert_eq!(add(10, -3), 7);
    }
}
"#,
    );
}

#[test]
fn v5_05_combined_lib_and_test_target_dual_cli_cache_preview_and_merge() {
    let ws = tempfile::tempdir().unwrap();
    seed_lib_and_integration_workspace(ws.path(), true);
    let before_hash = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Zero-write --dry-run / --list previews show test_lib=true / scope.test_lib: true.
    let preview_json = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--lib",
            "--test-target",
            "good_it",
            "--dry-run",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        preview_json.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&preview_json.stderr)
    );
    let preview: DryRunPreview = serde_json::from_slice(&preview_json.stdout).unwrap();
    assert!(preview.scope.test_lib);
    assert_eq!(preview.scope.test_targets, vec!["good_it"]);

    let preview_human = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--lib",
            "--test-target",
            "good_it",
            "--list",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(preview_human.status.code(), Some(0));
    let human_str = std::str::from_utf8(&preview_human.stdout).unwrap();
    assert!(human_str.contains("test_lib=true"), "stdout={human_str}");
    assert!(human_str.contains("good_it"), "stdout={human_str}");
    assert!(!ws.path().join("target").exists());
    assert!(!ws.path().join(".turtles").exists());

    // 2. Direct `turtles run --lib --test-target good_it` skips broken_it, runs both lib unit tests
    //    and good_it, and forwards --lib + --test into Stage-2 const fn fallback.
    let combo = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--lib",
            "--test-target",
            "good_it",
            "--cache-dir",
            ".turtles/cache-v505",
            "--output-dir",
            "target/out-combo",
        ])
        .output()
        .unwrap();
    assert_eq!(
        combo.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&combo.stderr)
    );
    assert!(combo.stdout.is_empty());

    let report_combo = load_report(ws.path(), "target/out-combo/report.json");
    let outcomes_combo = load_outcomes(ws.path(), "target/out-combo/outcomes.jsonl");
    assert!(report_combo.scope.test_lib);
    assert_eq!(report_combo.scope.test_targets, vec!["good_it"]);
    assert!(report_combo.const_fallback.fallback_mutants_executed >= 1);
    assert!(report_combo.baseline.tests_total >= 2);
    let combo_keys: BTreeSet<String> = outcomes_combo
        .iter()
        .filter_map(|o| o.cache_key.as_ref().map(|k| k.as_str().to_owned()))
        .collect();
    assert!(!combo_keys.is_empty());

    // Verify allowlisted scope.test_lib telemetry and zero host-path leakage.
    let diag_raw =
        fs::read_to_string(ws.path().join("target/out-combo/diagnostics.jsonl")).unwrap();
    assert!(!diag_raw.contains(ws.path().to_string_lossy().as_ref()));
    let diag = parse_diagnostics_jsonl(&ws.path().join("target/out-combo/diagnostics.jsonl"));
    let init_ev = find_stage_event(&diag, "stage1_initialized").unwrap();
    assert_eq!(init_ev["fields"]["scope.test_lib"], true);
    let done_ev = find_stage_event(&diag, "mutant_execution_completed").unwrap();
    assert_eq!(done_ev["fields"]["scope.test_lib"], true);

    // 3. Dual-CLI parity via `cargo-turtles turtles run --lib --test-target good_it` hits warm cache.
    let cargo_warm = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--lib",
            "--test-target",
            "good_it",
            "--cache-dir",
            ".turtles/cache-v505",
            "--output-dir",
            "target/out-cargo-warm",
        ])
        .output()
        .unwrap();
    assert_eq!(
        cargo_warm.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&cargo_warm.stderr)
    );
    assert!(cargo_warm.stdout.is_empty());
    let warm_diag =
        parse_diagnostics_jsonl(&ws.path().join("target/out-cargo-warm/diagnostics.jsonl"));
    let warm_done = find_stage_event(&warm_diag, "mutant_execution_completed").unwrap();
    assert_eq!(warm_done["fields"]["warm_fast_path"], true);
    assert_eq!(warm_done["fields"]["scope.test_lib"], true);

    // 4. Toggling off --lib isolates verdict-cache v2 keys and emits scope_changed.
    let no_lib = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-v",
            "run",
            "--test-target",
            "good_it",
            "--cache-dir",
            ".turtles/cache-v505",
            "--output-dir",
            "target/out-no-lib",
        ])
        .output()
        .unwrap();
    assert_eq!(
        no_lib.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&no_lib.stderr)
    );
    let report_no_lib = load_report(ws.path(), "target/out-no-lib/report.json");
    assert!(!report_no_lib.scope.test_lib);
    let no_lib_keys: BTreeSet<String> =
        load_outcomes(ws.path(), "target/out-no-lib/outcomes.jsonl")
            .iter()
            .filter_map(|o| o.cache_key.as_ref().map(|k| k.as_str().to_owned()))
            .collect();
    assert!(combo_keys.is_disjoint(&no_lib_keys));

    // Also verify explicit invalidation_reason == "scope_changed" on a Stage-1-only fixture
    // where Stage-2 const_fn fallback does not overwrite key-basis.json execution_mode.
    let s1_ws = tempfile::tempdir().unwrap();
    seed_lib_and_integration_workspace(s1_ws.path(), false);
    let s1_lib = turtles_bin()
        .current_dir(s1_ws.path())
        .args([
            "-q",
            "run",
            "--lib",
            "--test-target",
            "good_it",
            "--cache-dir",
            ".turtles/cache-s1",
            "--output-dir",
            "target/s1-lib",
        ])
        .output()
        .unwrap();
    assert_eq!(s1_lib.status.code(), Some(0));
    let s1_no_lib = turtles_bin()
        .current_dir(s1_ws.path())
        .args([
            "-v",
            "run",
            "--test-target",
            "good_it",
            "--cache-dir",
            ".turtles/cache-s1",
            "--output-dir",
            "target/s1-no-lib",
        ])
        .output()
        .unwrap();
    assert_eq!(s1_no_lib.status.code(), Some(0));
    let s1_no_lib_diag =
        parse_diagnostics_jsonl(&s1_ws.path().join("target/s1-no-lib/diagnostics.jsonl"));
    assert!(
        s1_no_lib_diag
            .iter()
            .any(|r| r["fields"]["invalidation_reason"] == "scope_changed"),
        "expected invalidation_reason == scope_changed when toggling --lib"
    );

    // 5. `.turtles.toml` test_lib = true precedence.
    write_file(
        &ws.path().join(".turtles.toml"),
        "schema_version = 1\ntest_lib = true\ntest_targets = [\"good_it\"]\n",
    );
    let toml_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--cache-dir",
            ".turtles/cache-v505",
            "--output-dir",
            "target/out-toml-lib",
        ])
        .output()
        .unwrap();
    assert_eq!(
        toml_run.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&toml_run.stderr)
    );
    assert!(
        load_report(ws.path(), "target/out-toml-lib/report.json")
            .scope
            .test_lib
    );
    fs::remove_file(ws.path().join(".turtles.toml")).unwrap();

    // 6. Shard-merge parity and mismatch rejection on scope.test_lib.
    for (shard, with_lib, out_dir) in [
        ("1/2", true, "target/s1-lib"),
        ("2/2", true, "target/s2-lib"),
        ("2/2", false, "target/s2-nolib"),
    ] {
        let mut args = vec!["-q", "run"];
        if with_lib {
            args.push("--lib");
        }
        args.extend([
            "--test-target",
            "good_it",
            "--shard",
            shard,
            "--cache-dir",
            ".turtles/cache-v505",
            "--output-dir",
            out_dir,
        ]);
        let res = turtles_bin()
            .current_dir(ws.path())
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(
            res.status.code(),
            Some(0),
            "shard {shard} with_lib={with_lib} failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
    }

    let merge_ok = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/s1-lib",
            "--input",
            "target/s2-lib",
            "--output-dir",
            "target/merged-lib-ok",
        ])
        .output()
        .unwrap();
    assert_eq!(merge_ok.status.code(), Some(0));
    assert!(
        load_report(ws.path(), "target/merged-lib-ok/report.json")
            .scope
            .test_lib
    );

    let merge_mismatch = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/s1-lib",
            "--input",
            "target/s2-nolib",
            "--output-dir",
            "target/merged-lib-bad",
        ])
        .output()
        .unwrap();
    assert_eq!(merge_mismatch.status.code(), Some(1));
    assert!(merge_mismatch.stdout.is_empty());
    assert_clean_single_line_stderr(&merge_mismatch.stderr);
    assert!(!ws.path().join("target/merged-lib-bad").exists());

    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before_hash);
}

#[test]
fn v5_05_lib_only_mixed_and_binary_only_fail_closed_zero_write() {
    // 1. Library-only crate with standalone --lib succeeds.
    let lib_ws = tempfile::tempdir().unwrap();
    seed_lib_only_no_integration_workspace(lib_ws.path());
    let lib_run = turtles_bin()
        .current_dir(lib_ws.path())
        .args(["-q", "run", "--lib", "--output-dir", "target/out-lib"])
        .output()
        .unwrap();
    assert_eq!(
        lib_run.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&lib_run.stderr)
    );
    assert!(
        load_report(lib_ws.path(), "target/out-lib/report.json")
            .scope
            .test_lib
    );

    // 2. Multi-crate mixed workspace (one lib + one bin-only):
    //    - Unscoped `--lib` runs lib_pkg unit tests and natively marks bin_pkg's
    //      binary mutant as no_coverage (exit 2), proving binary unit tests were skipped.
    //    - Scoped `-p lib_pkg --lib` exits 0 cleanly.
    //    - Scoped `-p bin_pkg --lib` fails closed exit 1 pre-init.
    let mixed_ws = tempfile::tempdir().unwrap();
    seed_mixed_workspace(mixed_ws.path());
    let mixed_unscoped = turtles_bin()
        .current_dir(mixed_ws.path())
        .args(["-q", "run", "--lib", "--output-dir", "target/out-mixed"])
        .output()
        .unwrap();
    assert_eq!(
        mixed_unscoped.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&mixed_unscoped.stderr)
    );
    let mixed_rep = load_report(mixed_ws.path(), "target/out-mixed/report.json");
    assert!(mixed_rep.scope.test_lib);
    assert!(mixed_rep.verdicts.caught >= 1);
    assert!(mixed_rep.verdicts.no_coverage >= 1);

    let mixed_lib_only = turtles_bin()
        .current_dir(mixed_ws.path())
        .args([
            "-q",
            "run",
            "-p",
            "lib_pkg",
            "--lib",
            "--output-dir",
            "target/out-mixed-lib",
        ])
        .output()
        .unwrap();
    assert_eq!(
        mixed_lib_only.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&mixed_lib_only.stderr)
    );
    assert!(
        load_report(mixed_ws.path(), "target/out-mixed-lib/report.json")
            .scope
            .test_lib
    );

    let mixed_bin_only = turtles_bin()
        .current_dir(mixed_ws.path())
        .args(["-q", "run", "-p", "bin_pkg", "--lib"])
        .output()
        .unwrap();
    assert_eq!(mixed_bin_only.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&mixed_bin_only.stderr)
            .contains("no library targets found in selected test scope")
    );

    // 3. Binary-only crate with --lib fails closed pre-init with exit 1 and zero writes.
    let bin_ws = tempfile::tempdir().unwrap();
    seed_bin_only_workspace(bin_ws.path());
    let bin_before = hash_tree_blake3_excluding_outputs(bin_ws.path());

    for extra_args in [
        &["-q", "run", "--lib"][..],
        &["-q", "run", "--lib", "--dry-run"][..],
        &["-q", "run", "--lib", "--list"][..],
    ] {
        let res = turtles_bin()
            .current_dir(bin_ws.path())
            .args(extra_args)
            .output()
            .unwrap();
        assert_eq!(res.status.code(), Some(1), "args={extra_args:?}");
        assert!(res.stdout.is_empty());
        assert_clean_single_line_stderr(&res.stderr);
        let stderr_str = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr_str.contains("no library targets found in selected test scope"),
            "unexpected stderr: {stderr_str}"
        );
        assert!(!bin_ws.path().join(".turtles").exists());
    }
    assert_eq!(
        hash_tree_blake3_excluding_outputs(bin_ws.path()),
        bin_before
    );
}

#[test]
fn v5_06_timeout_as_caught_default_vs_opt_in_precedence_cache_and_merge() {
    // 1. Timeout-only run: default timeout_as_caught=false exits 3; opt-in exits 0 and scores (caught+timeout)/viable.
    let ws = tempfile::tempdir().unwrap();
    seed_timeout_workspace(ws.path(), false, false);

    let default_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--operators",
            "arithmetic,condition_negation",
            "--min-timeout-ms",
            "300",
            "--timeout-multiplier",
            "1.0",
            "--cache-dir",
            ".turtles/cache-v506",
            "--output-dir",
            "target/out-default",
        ])
        .output()
        .unwrap();
    assert_eq!(
        default_run.status.code(),
        Some(3),
        "stderr={}",
        String::from_utf8_lossy(&default_run.stderr)
    );
    let rep_def = load_report(ws.path(), "target/out-default/report.json");
    let out_def = load_outcomes(ws.path(), "target/out-default/outcomes.jsonl");
    assert!(!rep_def.scope.timeout_as_caught);
    assert_eq!(rep_def.score_formula, DEFAULT_SCORE_FORMULA);
    assert!(rep_def.verdicts.timeout >= 1);
    assert_eq!(rep_def.exit_code, ExitCode::Timeout);
    assert!(
        out_def
            .iter()
            .any(|o| o.verdict == Verdict::Timeout && !o.cached)
    );

    // Verify .ndjson verdict shards NEVER contain timeout verdicts, while partial warm-*.json v8
    // is persisted with uncached_transient: true for zero-rebuild reuse on the next run.
    let v1_dir = ws.path().join(".turtles/cache-v506/v1");
    assert!(v1_dir.exists(), "expected verdict cache v1 dir");
    for entry in fs::read_dir(&v1_dir).unwrap().filter_map(Result::ok) {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("ndjson") {
            let body = fs::read_to_string(&p).unwrap();
            assert!(
                !body.contains("\"verdict\":\"timeout\""),
                "timeout verdicts must never be cached in .ndjson shards: {p:?}"
            );
        }
    }
    let warm_files: Vec<_> = fs::read_dir(&v1_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("warm-") && n.ends_with(".json"))
        })
        .collect();
    assert_eq!(
        warm_files.len(),
        1,
        "partial warm v8 snapshot must be persisted for timeout run: {warm_files:?}"
    );
    let warm_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&warm_files[0]).unwrap()).unwrap();
    assert_eq!(warm_val["schema_version"], 8);
    assert!(
        warm_val["viable_mutants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["uncached_transient"] == true)
    );

    // Opt-in via --timeout-as-caught + --min-score 100 exits 0 via cargo-turtles CLI too.
    let opt_in_run = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--operators",
            "arithmetic,condition_negation",
            "--min-timeout-ms",
            "300",
            "--timeout-multiplier",
            "1.0",
            "--timeout-as-caught",
            "--min-score",
            "100",
            "--cache-dir",
            ".turtles/cache-v506",
            "--output-dir",
            "target/out-opt-in",
        ])
        .output()
        .unwrap();
    assert_eq!(
        opt_in_run.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&opt_in_run.stderr)
    );
    let rep_opt = load_report(ws.path(), "target/out-opt-in/report.json");
    let out_opt = load_outcomes(ws.path(), "target/out-opt-in/outcomes.jsonl");
    assert!(rep_opt.scope.timeout_as_caught);
    assert_eq!(rep_opt.score_formula, TIMEOUT_AS_CAUGHT_SCORE_FORMULA);
    assert_eq!(rep_opt.exit_code, ExitCode::Success);
    assert_eq!(rep_opt.mutation_score, Some(100.0));
    assert_eq!(
        rep_opt.verification_gate.unwrap().status,
        GateStatus::Passed
    );
    assert!(rep_opt.verdicts.timeout >= 1);
    assert!(
        out_opt
            .iter()
            .any(|o| o.verdict == Verdict::Timeout && !o.cached)
    );

    // Telemetry keeps allowlisted scope.timeout_as_caught and raw timeout verdict counter.
    let opt_diag = parse_diagnostics_jsonl(&ws.path().join("target/out-opt-in/diagnostics.jsonl"));
    let opt_init = find_stage_event(&opt_diag, "stage1_initialized").unwrap();
    assert_eq!(opt_init["fields"]["scope.timeout_as_caught"], true);
    assert!(
        sum_metric_counter(
            &opt_diag,
            "turtles.verdicts_total",
            Some(("status", "timeout"))
        ) >= 1
    );

    // Stryker v2.0 export preserves raw V2MutantStatus::Timeout and sets config.timeout_as_caught.
    let v2 = build_v2_report(&rep_opt, &out_opt, Some(ws.path()), None).unwrap();
    assert!(v2.config.timeout_as_caught);
    assert!(
        v2.files
            .values()
            .flat_map(|f| f.mutants.iter())
            .any(|m| m.status == V2MutantStatus::Timeout)
    );

    // 2. Exit precedence 1 > 4 > 5 > 2 > 3 > 0: missed mutant still exits 2 even with --timeout-as-caught.
    let missed_ws = tempfile::tempdir().unwrap();
    seed_timeout_workspace(missed_ws.path(), true, false);
    let missed_run = turtles_bin()
        .current_dir(missed_ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "arithmetic,condition_negation",
            "--min-timeout-ms",
            "300",
            "--timeout-multiplier",
            "1.0",
            "--timeout-as-caught",
            "--output-dir",
            "target/out-missed",
        ])
        .output()
        .unwrap();
    assert_eq!(missed_run.status.code(), Some(2));
    assert_eq!(
        load_report(missed_ws.path(), "target/out-missed/report.json").exit_code,
        ExitCode::MissedMutant
    );

    // Baseline failure still exits 4 even with --timeout-as-caught.
    let base_ws = tempfile::tempdir().unwrap();
    seed_timeout_workspace(base_ws.path(), false, true);
    let base_run = turtles_bin()
        .current_dir(base_ws.path())
        .args([
            "-q",
            "run",
            "--timeout-as-caught",
            "--output-dir",
            "target/out-base-fail",
        ])
        .output()
        .unwrap();
    assert_eq!(base_run.status.code(), Some(4));

    // Declined pre-splice still exits 5 even with --timeout-as-caught.
    let decl_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--max-mutants",
            "1",
            "--timeout-as-caught",
            "--output-dir",
            "target/out-declined",
        ])
        .output()
        .unwrap();
    assert_eq!(decl_run.status.code(), Some(5));

    // 3. Clean zero-timeout run reuses warm cache across timeout_as_caught toggles; shard merge rejects mismatch.
    let clean_ws = tempfile::tempdir().unwrap();
    seed_clean_policy_workspace(clean_ws.path());
    let clean_cold = turtles_bin()
        .current_dir(clean_ws.path())
        .args([
            "run",
            "--cache-dir",
            ".turtles/cache-clean",
            "--output-dir",
            "target/clean-cold",
        ])
        .output()
        .unwrap();
    assert_eq!(clean_cold.status.code(), Some(0));

    let clean_warm_toggle = turtles_bin()
        .current_dir(clean_ws.path())
        .args([
            "run",
            "--timeout-as-caught",
            "--cache-dir",
            ".turtles/cache-clean",
            "--output-dir",
            "target/clean-warm-opt",
        ])
        .output()
        .unwrap();
    assert_eq!(clean_warm_toggle.status.code(), Some(0));
    let clean_diag = parse_diagnostics_jsonl(
        &clean_ws
            .path()
            .join("target/clean-warm-opt/diagnostics.jsonl"),
    );
    let clean_done = find_stage_event(&clean_diag, "mutant_execution_completed").unwrap();
    assert_eq!(clean_done["fields"]["warm_fast_path"], true);
    assert_eq!(clean_done["fields"]["scope.timeout_as_caught"], true);
    assert_eq!(
        load_report(clean_ws.path(), "target/clean-warm-opt/report.json").schema_version,
        REPORT_SCHEMA_VERSION
    );

    // Shard merge mismatch on timeout_as_caught fails closed exit 1.
    for (shard, opt_in, out_dir) in [
        ("1/2", true, "target/ms1"),
        ("2/2", false, "target/ms2-mismatch"),
    ] {
        let mut args = vec!["-q", "run"];
        if opt_in {
            args.push("--timeout-as-caught");
        }
        args.extend([
            "--shard",
            shard,
            "--cache-dir",
            ".turtles/cache-clean",
            "--output-dir",
            out_dir,
        ]);
        let res = turtles_bin()
            .current_dir(clean_ws.path())
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(res.status.code(), Some(0));
    }
    let bad_merge = turtles_bin()
        .current_dir(clean_ws.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/ms1",
            "--input",
            "target/ms2-mismatch",
            "--output-dir",
            "target/merged-bad",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_merge.status.code(), Some(1));
    assert!(bad_merge.stdout.is_empty());
    assert_clean_single_line_stderr(&bad_merge.stderr);
    assert!(!clean_ws.path().join("target/merged-bad").exists());
}
