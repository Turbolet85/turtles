//! Dual-CLI (`turtles` / `cargo-turtles`) end-to-end integration tests covering
//! `v5-06` (Stage-1 `cargo check` prune convergence with single post-convergence link,
//! Stage-2 `E0080` CTFE check fast-path, and Stage-2 `--lib`-first test staging honoring
//! explicit filter flags) and `v5-07` (parallel confined Stage-2 `stage2-slots` worker
//! pool parity, zero residual temp/slot dirs, scrubbed telemetry, and target immutability).

#![forbid(unsafe_code)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use common::{
    cargo_turtles_bin, hash_tree_blake3_excluding_outputs, parse_diagnostics_stream, turtles_bin,
    write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{ExecutionMode, ExitCode, OutcomeRecord, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn collect_build_stages(diag_path: &Path) -> Vec<String> {
    let mut stages = Vec::new();
    for rec in parse_diagnostics_stream(diag_path) {
        let Some(rss) = rec.get("resourceSpans").and_then(JsonValue::as_array) else {
            continue;
        };
        for rs in rss {
            let Some(sss) = rs.get("scopeSpans").and_then(JsonValue::as_array) else {
                continue;
            };
            for ss in sss {
                let Some(spans) = ss.get("spans").and_then(JsonValue::as_array) else {
                    continue;
                };
                for span in spans {
                    if span.get("name").and_then(JsonValue::as_str)
                        != Some("exec.cargo_build_no_run")
                    {
                        continue;
                    }
                    let Some(attrs) = span.get("attributes").and_then(JsonValue::as_array) else {
                        continue;
                    };
                    for attr in attrs {
                        if attr.get("key").and_then(JsonValue::as_str) == Some("stage")
                            && let Some(val) = attr
                                .get("value")
                                .and_then(|v| v.get("stringValue"))
                                .and_then(JsonValue::as_str)
                        {
                            stages.push(val.to_owned());
                        }
                    }
                }
            }
        }
    }
    stages
}

fn outcome_projection(
    outcomes: &[OutcomeRecord],
) -> BTreeMap<u32, (Verdict, ExecutionMode, Option<String>, Option<String>)> {
    outcomes
        .iter()
        .map(|o| {
            (
                o.mutant_id.unwrap().get(),
                (
                    o.verdict,
                    o.execution_mode,
                    o.status_reason.clone(),
                    o.killing_test.as_ref().map(|k| k.as_str().to_owned()),
                ),
            )
        })
        .collect()
}

fn assert_no_residual_stage2_or_worker_tmp(pool_dir: &Path) {
    if !pool_dir.exists() {
        return;
    }
    let Ok(entries) = fs::read_dir(pool_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            assert!(
                !path.join("stage2-slots").exists(),
                "residual stage2-slots directory left behind"
            );
            assert!(
                !path.join("worker-tmp").exists(),
                "residual worker-tmp directory left behind"
            );
        }
    }
}

#[test]
fn v5_06_stage1_check_then_link_prunes_diagnostics_and_aborts_unattributable() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"prune_check_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pair(pub i32, pub i32);

impl Pair {
    pub fn value(&self) -> i32 {
        self.0 + self.1
    }
}

pub fn non_default_opt(flag: bool) -> Option<Pair> {
    if flag { Some(Pair(1, 2)) } else { None }
}

pub fn math_check(a: i32, b: i32) -> i32 {
    let s = a + b;
    let d = s - 1;
    d
}

pub fn owned_len(s: String) -> usize {
    let t = s;
    t.len()
}

pub const fn ctfe_mul(a: i32, b: i32) -> i32 {
    a * b
}

pub const PROD: i32 = ctfe_mul(3, 4);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_all() {
        assert_eq!(non_default_opt(true).unwrap().value(), 3);
        assert_eq!(non_default_opt(false), None);
        assert_eq!(math_check(4, 5), 8);
        assert_eq!(owned_len("abc".to_owned()), 3);
        assert_eq!(PROD, 12);
    }
}
"#,
    );

    let hash_before = hash_tree_blake3_excluding_outputs(ws.path());
    let out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--jobs",
            "1",
            "--operators",
            "arithmetic,fn_value",
            "--cache-dir",
            "out/check_prune_cache",
            "--output-dir",
            "out/check_prune",
        ])
        .output()
        .expect("run turtles check-then-link prune");
    assert!(
        matches!(
            out.status.code(),
            Some(code)
                if code == ExitCode::Success.as_i32()
                    || code == ExitCode::MissedMutant.as_i32()
        ),
        "unexpected exit {:?}; stderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );

    let diag_path = ws.path().join("out/check_prune/diagnostics.jsonl");
    let stages = collect_build_stages(&diag_path);
    assert!(
        stages.iter().any(|s| s == "check"),
        "expected Stage-1 check span; got {stages:?}"
    );
    let link_count = stages.iter().filter(|s| s.as_str() == "link").count();
    assert_eq!(
        link_count, 1,
        "Stage-1 check-then-link must link exactly once after convergence; got {stages:?}"
    );

    let diag_raw = fs::read_to_string(&diag_path).unwrap();
    assert!(
        !diag_raw.contains(ws.path().to_string_lossy().as_ref()),
        "diagnostics must scrub target workspace host path"
    );
    assert_no_residual_stage2_or_worker_tmp(&ws.path().join("out/check_prune_cache/scratch-pool"));
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), hash_before);

    // Unattributable user compile error must fail closed with exit 1 after check phase.
    let bad_ws = tempfile::tempdir().unwrap();
    write_file(
        &bad_ws.path().join("Cargo.toml"),
        "[package]\nname = \"bad_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &bad_ws.path().join("src/lib.rs"),
        "pub fn broken() -> i32 { unknown_sym + 1 }\n",
    );
    let bad_out = turtles_bin()
        .current_dir(bad_ws.path())
        .args(["run", "--jobs", "1", "--output-dir", "out/bad"])
        .output()
        .expect("run turtles on broken workspace");
    assert_eq!(
        bad_out.status.code(),
        Some(ExitCode::InternalOrUsageError.as_i32())
    );
}

#[test]
fn v5_06_stage2_lib_first_staging_and_filter_flags_via_cargo_turtles() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/lib_pkg\", \"crates/bin_pkg\"]\n",
    );
    write_file(
        &ws.path().join("crates/lib_pkg/Cargo.toml"),
        "[package]\nname = \"lib_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("crates/lib_pkg/src/lib.rs"),
        r#"pub const fn add_one(x: i32) -> i32 {
    x + 1
}

pub const C_VAL: i32 = add_one(4);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lib_checks_const() {
        assert_eq!(C_VAL, 5);
    }
}
"#,
    );
    write_file(
        &ws.path().join("crates/lib_pkg/tests/extra_it.rs"),
        r#"#[test]
fn integration_checks_const() {
    assert_eq!(lib_pkg::C_VAL, 5);
    assert_eq!(lib_pkg::add_one(10), 11);
}
"#,
    );
    write_file(
        &ws.path().join("crates/bin_pkg/Cargo.toml"),
        "[package]\nname = \"bin_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("crates/bin_pkg/src/main.rs"),
        "fn main() { println!(\"ok\"); }\n",
    );

    let hash_before = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. `--lib` filter via `cargo-turtles`
    let lib_out = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--lib",
            "--jobs",
            "1",
            "--operators",
            "arithmetic",
            "--output-dir",
            "out/lib_only",
        ])
        .output()
        .expect("run cargo-turtles --lib");
    assert_eq!(
        lib_out.status.code(),
        Some(ExitCode::Success.as_i32()),
        "cargo-turtles --lib stderr: {}",
        String::from_utf8_lossy(&lib_out.stderr)
    );
    let lib_outcomes =
        read_outcomes_jsonl(fs::File::open(ws.path().join("out/lib_only/outcomes.jsonl")).unwrap())
            .unwrap();
    assert!(!lib_outcomes.is_empty());
    assert!(lib_outcomes.iter().all(|o| {
        o.killing_test
            .as_ref()
            .is_none_or(|k| k.as_str().contains("::lib::"))
    }));

    // 2. `--test-target extra_it` + `--test-package lib_pkg`
    let tgt_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--package",
            "lib_pkg",
            "--test-package",
            "lib_pkg",
            "--test-target",
            "extra_it",
            "--jobs",
            "1",
            "--operators",
            "arithmetic",
            "--output-dir",
            "out/target_only",
        ])
        .output()
        .expect("run turtles --test-target");
    assert_eq!(
        tgt_out.status.code(),
        Some(ExitCode::Success.as_i32()),
        "--test-target stderr: {}",
        String::from_utf8_lossy(&tgt_out.stderr)
    );
    let tgt_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("out/target_only/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(!tgt_outcomes.is_empty());
    assert!(tgt_outcomes.iter().all(|o| {
        o.killing_test
            .as_ref()
            .is_none_or(|k| k.as_str().contains("::test::extra_it::"))
    }));

    // 3. `--test-workspace` covering workspace member + bin-only member cleanly
    let ws_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--package",
            "lib_pkg",
            "--test-workspace",
            "--jobs",
            "1",
            "--operators",
            "arithmetic",
            "--output-dir",
            "out/test_ws",
        ])
        .output()
        .expect("run turtles --test-workspace");
    assert_eq!(
        ws_out.status.code(),
        Some(ExitCode::Success.as_i32()),
        "--test-workspace stderr: {}",
        String::from_utf8_lossy(&ws_out.stderr)
    );
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), hash_before);
}

#[test]
fn v5_07_parallel_stage2_jobs1_vs_jobs4_parity_warm_cache_and_zero_residuals() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"par_stage2_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"pub const fn div_trap(a: i32, b: i32) -> i32 {
    a / (b + 1)
}

pub const fn add_shift(x: i32, y: i32) -> i32 {
    x + y
}

pub const fn sub_check(x: u8, y: u8) -> u8 {
    x + y
}

pub const C1: i32 = div_trap(10, 1);
pub const C2: i32 = add_shift(3, 4);
pub const C3: u8 = sub_check(1, 2);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn const_values_match() {
        assert_eq!(C1, 5);
        assert_eq!(C2, 7);
        assert_eq!(C3, 3);
    }
}
"#,
    );

    let hash_before = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Cold `jobs = 1`
    let j1_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--jobs",
            "1",
            "--operators",
            "arithmetic",
            "--cache-dir",
            "out/cache_j1",
            "--output-dir",
            "out/j1",
        ])
        .output()
        .expect("run stage2 jobs=1");
    assert!(
        matches!(
            j1_out.status.code(),
            Some(code)
                if code == ExitCode::Success.as_i32()
                    || code == ExitCode::MissedMutant.as_i32()
        ),
        "jobs=1 stderr: {}",
        String::from_utf8_lossy(&j1_out.stderr)
    );

    // 2. Cold `jobs = 4` (populates persistent cache)
    let j4_out = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--jobs",
            "4",
            "--operators",
            "arithmetic",
            "--cache-dir",
            "out/cache_j4",
            "--output-dir",
            "out/j4_cold",
        ])
        .output()
        .expect("run stage2 jobs=4 cold");
    assert_eq!(
        j4_out.status.code(),
        j1_out.status.code(),
        "jobs=4 exit mismatch; stderr: {}",
        String::from_utf8_lossy(&j4_out.stderr)
    );

    let j1_report =
        read_report_json(fs::File::open(ws.path().join("out/j1/report.json")).unwrap()).unwrap();
    let j4_report =
        read_report_json(fs::File::open(ws.path().join("out/j4_cold/report.json")).unwrap())
            .unwrap();
    let j1_outcomes =
        read_outcomes_jsonl(fs::File::open(ws.path().join("out/j1/outcomes.jsonl")).unwrap())
            .unwrap();
    let j4_outcomes =
        read_outcomes_jsonl(fs::File::open(ws.path().join("out/j4_cold/outcomes.jsonl")).unwrap())
            .unwrap();

    assert_eq!(j4_report.execution_mode, ExecutionMode::ConstFnFallback);
    assert_eq!(j4_report.verdicts, j1_report.verdicts);
    assert_eq!(
        j4_report.const_fallback.fallback_e0080_caught,
        j1_report.const_fallback.fallback_e0080_caught
    );
    assert!(j4_report.const_fallback.fallback_e0080_caught >= 1);
    assert_eq!(
        outcome_projection(&j4_outcomes),
        outcome_projection(&j1_outcomes)
    );

    // Deterministic canonical (fingerprint, mutant_id) ordering matching jobs=1 identically.
    let j1_keys: Vec<(&str, u32)> = j1_outcomes
        .iter()
        .map(|o| (o.fingerprint.as_str(), o.mutant_id.unwrap().get()))
        .collect();
    let j4_keys: Vec<(&str, u32)> = j4_outcomes
        .iter()
        .map(|o| (o.fingerprint.as_str(), o.mutant_id.unwrap().get()))
        .collect();
    assert_eq!(j4_keys, j1_keys);
    let mut sorted_keys = j4_keys.clone();
    sorted_keys.sort();
    assert_eq!(j4_keys, sorted_keys);

    // 3. Warm `jobs = 4` hits persistent cache cleanly.
    let j4_warm_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--jobs",
            "4",
            "--operators",
            "arithmetic",
            "--cache-dir",
            "out/cache_j4",
            "--output-dir",
            "out/j4_warm",
        ])
        .output()
        .expect("run stage2 jobs=4 warm");
    assert_eq!(j4_warm_out.status.code(), j1_out.status.code());
    let warm_outcomes =
        read_outcomes_jsonl(fs::File::open(ws.path().join("out/j4_warm/outcomes.jsonl")).unwrap())
            .unwrap();
    assert_eq!(
        outcome_projection(&warm_outcomes),
        outcome_projection(&j4_outcomes)
    );
    assert!(warm_outcomes.iter().all(|o| o.cached));

    // Verify scrubbed diagnostics, zero residual slot/worker dirs, and target immutability.
    let diag_raw = fs::read_to_string(ws.path().join("out/j4_cold/diagnostics.jsonl")).unwrap();
    assert!(!diag_raw.contains(ws.path().to_string_lossy().as_ref()));
    let cold_ids: BTreeSet<u32> = j4_outcomes
        .iter()
        .map(|o| o.mutant_id.unwrap().get())
        .collect();
    assert!(!cold_ids.is_empty());
    assert_no_residual_stage2_or_worker_tmp(&ws.path().join("out/cache_j1/scratch-pool"));
    assert_no_residual_stage2_or_worker_tmp(&ws.path().join("out/cache_j4/scratch-pool"));
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), hash_before);
}
