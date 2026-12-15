//! Dual-CLI (`turtles` / `cargo-turtles`) end-to-end integration tests for Stage-2
//! isolated per-mutant compile-time `const fn` fallback execution, `E0080` CTFE trap
//! classification, non-`E0080` unviable and `long_running_const_eval` timeout handling,
//! `#![deny(warnings)]` compatibility, cold/warm v2/v7 cache parity and mode isolation,
//! sharded `--shard` + `turtles merge` parity, Stryker v2.0 + `cargo-mutants` exports,
//! scrubbed OTel telemetry, and target-workspace immutability.

#![forbid(unsafe_code)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use common::{
    cargo_turtles_bin, hash_tree_blake3_excluding_outputs, load_v2_validator,
    parse_diagnostics_stream, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{ExecutionMode, ExitCode, OutcomeRecord, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn collect_span_names(records: &[JsonValue]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for rec in records {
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
                    if let Some(name) = span.get("name").and_then(JsonValue::as_str) {
                        names.insert(name.to_owned());
                    }
                }
            }
        }
    }
    names
}

fn find_warm_snapshots(cache_root: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(cache_root.join("v1")) else {
        return Vec::new();
    };
    entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            (name.starts_with("warm-") && name.ends_with(".json")).then_some(name)
        })
        .collect()
}

fn collect_cached_entries(cache_root: &Path) -> Vec<(String, String)> {
    let mut entries_out = Vec::new();
    let v1_dir = cache_root.join("v1");
    if !v1_dir.exists() {
        return entries_out;
    }
    let mut stack = vec![v1_dir];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) != Some("ndjson") {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&path) {
                for line in text.lines() {
                    if let Ok(val) = serde_json::from_str::<JsonValue>(line)
                        && let (Some(key), Some(fp)) = (
                            val.get("cache_key").and_then(JsonValue::as_str),
                            val.get("fingerprint").and_then(JsonValue::as_str),
                        )
                    {
                        entries_out.push((key.to_owned(), fp.to_owned()));
                    }
                }
            }
        }
    }
    entries_out
}

#[test]
fn v5_08_e0080_ctfe_traps_caught_across_all_trap_classes_and_const_contexts() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core-traps\", \"crates/app-traps\"]\n",
    );

    write_file(
        &ws.path().join("crates/core-traps/Cargo.toml"),
        "[package]\nname = \"core-traps\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("crates/core-traps/src/lib.rs"),
        r#"pub const fn cross_div(a: i32, b: i32) -> i32 {
    a / (b + 1)
}

pub const fn cross_arr_len(n: usize) -> usize {
    n + 1
}

pub const fn cross_disc(a: u8, b: u8) -> u8 {
    a - b
}
"#,
    );

    write_file(
        &ws.path().join("crates/app-traps/Cargo.toml"),
        "[package]\nname = \"app-traps\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ncore-traps = { path = \"../core-traps\" }\n",
    );
    write_file(
        &ws.path().join("crates/app-traps/src/sub.rs"),
        r#"pub const fn mod_underflow(a: u8, b: u8) -> u8 {
    a + b
}

pub const fn mod_shift(x: u32, s: u32) -> u32 {
    x << (s - 1)
}
"#,
    );
    write_file(
        &ws.path().join("crates/app-traps/src/lib.rs"),
        r#"pub mod sub;

pub const fn panic_guard(x: i32) -> i32 {
    if x > 0 {
        x
    } else {
        panic!("must be positive")
    }
}

pub const fn assert_guard(x: i32) -> i32 {
    let ok = x > 0;
    assert!(ok);
    x
}

pub const fn oob_index(i: usize) -> u8 {
    let table = [10u8, 20, 30];
    table[i - 1]
}

// Cross-crate div-by-zero (`b + 1` -> `b - 1` = 0).
pub const C_DIV: i32 = core_traps::cross_div(10, 1);
// Cross-crate enum discriminant u8 overflow (`200 - 100` -> `200 + 100`).
#[repr(u8)]
pub enum TrapTag {
    V = core_traps::cross_disc(200, 100),
}
// Cross-module underflow (`1 + 2` -> `1 - 2`).
pub const C_UNDERFLOW: u8 = sub::mod_underflow(1, 2);
// Cross-module shift overflow (`s - 1` -> `s + 1` = 33).
pub const C_SHIFT: u32 = sub::mod_shift(1, 32);
// Explicit const panic! & assert! traps.
pub const C_PANIC: i32 = panic_guard(5);
pub const C_ASSERT: i32 = assert_guard(7);
// Out-of-bounds const indexing (`3 - 1` -> `3 + 1` = 4 >= 3).
pub const C_OOB: u8 = oob_index(3);
// Cross-crate array length + inline `const { ... }` block.
pub fn use_const_traps() -> ([i32; 8], usize) {
    let buf: [u8; core_traps::cross_arr_len(0)] = [0; core_traps::cross_arr_len(0)];
    let inline_val = const { core_traps::cross_div(6, 1) };
    (
        [
            C_DIV,
            TrapTag::V as i32,
            C_UNDERFLOW as i32,
            C_SHIFT as i32,
            C_PANIC,
            C_ASSERT,
            C_OOB as i32,
            inline_val,
        ],
        buf.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trap_consts_match() {
        assert_eq!(C_DIV, 5);
        assert_eq!(TrapTag::V as u8, 100);
        assert_eq!(C_UNDERFLOW, 3);
        assert_eq!(C_SHIFT, 1u32 << 31);
        assert_eq!(C_PANIC, 5);
        assert_eq!(C_ASSERT, 7);
        assert_eq!(C_OOB, 30);
        assert_eq!(use_const_traps().1, 1);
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
            "arithmetic,comparison",
            "--output-dir",
            "out/traps",
        ])
        .output()
        .expect("run turtles on trap workspace");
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

    let report =
        read_report_json(fs::File::open(ws.path().join("out/traps/report.json")).unwrap()).unwrap();
    let outcomes =
        read_outcomes_jsonl(fs::File::open(ws.path().join("out/traps/outcomes.jsonl")).unwrap())
            .unwrap();

    assert_eq!(report.execution_mode, ExecutionMode::ConstFnFallback);
    assert_eq!(report.verdicts.declined, 0);
    assert_eq!(report.verdicts.unviable, 0);
    assert_eq!(report.verdicts.timeout, 0);
    assert_eq!(report.declined_reason, None);

    let e0080_outcomes: Vec<&OutcomeRecord> = outcomes
        .iter()
        .filter(|o| o.status_reason.as_deref() == Some("const_eval_e0080"))
        .collect();
    assert_eq!(
        e0080_outcomes.len() as u64,
        report.const_fallback.fallback_e0080_caught
    );
    for rec in &e0080_outcomes {
        assert_eq!(rec.verdict, Verdict::Caught);
        assert_eq!(rec.execution_mode, ExecutionMode::ConstFnFallback);
        assert_eq!(rec.killing_test, None);
    }

    // Verify all trap classes produced genuine E0080 catches.
    let trap_fns: BTreeSet<&str> = e0080_outcomes
        .iter()
        .filter_map(|o| o.enclosing_item_path.as_deref())
        .collect();
    for expected in [
        "cross_div",
        "cross_arr_len",
        "cross_disc",
        "mod_underflow",
        "mod_shift",
        "panic_guard",
        "assert_guard",
        "oob_index",
    ] {
        assert!(
            trap_fns.iter().any(|p| p.ends_with(expected)),
            "expected E0080 trap catch in {expected}, got trap_fns={trap_fns:?}"
        );
    }
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), hash_before);
}

#[test]
fn v5_08_compiling_mutated_const_fn_scored_by_tests_caught_missed_and_no_coverage() {
    // 1. `#![deny(warnings)]` TwoStageHybrid workspace invoked through `cargo-turtles`:
    //    scores compiling mutated const fns as Caught and Missed with zero warning-induced Unviable.
    let hybrid_ws = tempfile::tempdir().unwrap();
    write_file(
        &hybrid_ws.path().join("Cargo.toml"),
        "[package]\nname = \"deny_warn_const\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &hybrid_ws.path().join("src/lib.rs"),
        r#"#![deny(warnings)]

pub const fn runtime_helper(x: i32, y: i32) -> i32 {
    x + y
}

pub const fn compile_time_score(a: i32, b: i32) -> i32 {
    a + b
}

pub const SCORE_VAL: i32 = compile_time_score(2, 2);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_compile_and_runtime() {
        // 2 + 2 == 4 and 2 * 2 == 4 -> `*` survives as Missed while `-` (0) and FnValue (0, 1, -1) are Caught.
        assert_eq!(SCORE_VAL, 4);
        assert_eq!(runtime_helper(3, 5), 8);
        assert_eq!(runtime_helper(10, -4), 6);
    }
}
"#,
    );

    let hybrid_out = cargo_turtles_bin()
        .current_dir(hybrid_ws.path())
        .args([
            "turtles",
            "run",
            "--jobs",
            "1",
            "--output-dir",
            "out/hybrid",
        ])
        .output()
        .expect("run cargo-turtles on deny(warnings) workspace");
    assert_eq!(
        hybrid_out.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "expected exit 2 (1 survived `*` mutant); stderr: {}",
        String::from_utf8_lossy(&hybrid_out.stderr)
    );
    let hybrid_report =
        read_report_json(fs::File::open(hybrid_ws.path().join("out/hybrid/report.json")).unwrap())
            .unwrap();
    let hybrid_outcomes = read_outcomes_jsonl(
        fs::File::open(hybrid_ws.path().join("out/hybrid/outcomes.jsonl")).unwrap(),
    )
    .unwrap();

    assert_eq!(hybrid_report.execution_mode, ExecutionMode::TwoStageHybrid);
    assert_eq!(hybrid_report.verdicts.unviable, 0);
    assert_eq!(hybrid_report.verdicts.declined, 0);
    assert!(hybrid_report.verdicts.caught >= 5);
    assert_eq!(hybrid_report.verdicts.missed, 1);

    let stage2_caught: Vec<_> = hybrid_outcomes
        .iter()
        .filter(|o| {
            o.execution_mode == ExecutionMode::ConstFnFallback && o.verdict == Verdict::Caught
        })
        .collect();
    assert!(stage2_caught.len() >= 4);
    for rec in &stage2_caught {
        assert!(rec.killing_test.is_some());
        assert_eq!(rec.status_reason, None);
    }
    let stage2_missed: Vec<_> = hybrid_outcomes
        .iter()
        .filter(|o| {
            o.execution_mode == ExecutionMode::ConstFnFallback && o.verdict == Verdict::Missed
        })
        .collect();
    assert_eq!(stage2_missed.len(), 1);
    assert_eq!(stage2_missed[0].replacement, "*");

    // 2. ConstFnFallback workspace with zero tests -> compiling mutated const fns score NoCoverage.
    let nocov_ws = tempfile::tempdir().unwrap();
    write_file(
        &nocov_ws.path().join("Cargo.toml"),
        "[package]\nname = \"nocov_const\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &nocov_ws.path().join("src/lib.rs"),
        r#"#![deny(warnings)]

pub const fn compute(a: i32, b: i32) -> i32 {
    a + b
}

pub const VALUE: i32 = compute(3, 4);
"#,
    );
    let nocov_out = turtles_bin()
        .current_dir(nocov_ws.path())
        .args(["run", "--jobs", "1", "--output-dir", "out/nocov"])
        .output()
        .expect("run turtles on no-test const workspace");
    assert_eq!(
        nocov_out.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "zero-test no_coverage workspace must exit 2; stderr: {}",
        String::from_utf8_lossy(&nocov_out.stderr)
    );
    let nocov_report =
        read_report_json(fs::File::open(nocov_ws.path().join("out/nocov/report.json")).unwrap())
            .unwrap();
    assert_eq!(nocov_report.execution_mode, ExecutionMode::ConstFnFallback);
    assert_eq!(nocov_report.verdicts.unviable, 0);
    assert!(nocov_report.verdicts.no_coverage >= 5);
    assert_eq!(nocov_report.total, nocov_report.verdicts.no_coverage);
}

#[test]
fn v5_08_non_e0080_errors_unviable_and_long_running_or_timeout_non_cached() {
    // 1. Non-E0080 compile errors (E0599 missing method + E0015 non-const method swap) ->
    //    non-cached Verdict::Unviable + fallback_unviable, zero false Caught.
    let unviable_ws = tempfile::tempdir().unwrap();
    write_file(
        &unviable_ws.path().join("Cargo.toml"),
        "[package]\nname = \"stage2_unviable_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &unviable_ws.path().join("src/lib.rs"),
        r#"pub struct FlagA(pub bool);
impl FlagA {
    pub const fn is_some(&self) -> bool {
        self.0
    }
}

pub struct FlagB(pub bool);
impl FlagB {
    pub const fn is_some(&self) -> bool {
        self.0
    }
    pub fn is_none(&self) -> bool {
        !self.0
    }
}

pub const fn check_a(f: FlagA) -> bool {
    f.is_some()
}

pub const fn check_b(f: FlagB) -> bool {
    f.is_some()
}

pub const OK_A: bool = check_a(FlagA(true));
pub const OK_B: bool = check_b(FlagB(true));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_ok() {
        assert!(OK_A);
        assert!(OK_B);
    }
}
"#,
    );
    let unviable_out = turtles_bin()
        .current_dir(unviable_ws.path())
        .args([
            "run",
            "--jobs",
            "1",
            "--operators",
            "method_swap",
            "--output-dir",
            "out/unviable",
        ])
        .output()
        .expect("run turtles on Stage-2 unviable workspace");
    assert_eq!(
        unviable_out.status.code(),
        Some(ExitCode::Success.as_i32()),
        "all-unviable Stage-2 mutants must not produce false caught or exit 1; stderr: {}",
        String::from_utf8_lossy(&unviable_out.stderr)
    );
    let unviable_report = read_report_json(
        fs::File::open(unviable_ws.path().join("out/unviable/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        unviable_report.execution_mode,
        ExecutionMode::ConstFnFallback
    );
    assert_eq!(unviable_report.verdicts.caught, 0);
    assert_eq!(unviable_report.verdicts.unviable, 2);
    assert_eq!(unviable_report.const_fallback.fallback_unviable, 2);
    assert_eq!(unviable_report.const_fallback.fallback_e0080_caught, 0);
    assert!(
        collect_cached_entries(&unviable_ws.path().join(".turtles/cache")).is_empty(),
        "Stage-2 Unviable verdicts must never be persisted to verdict cache shards"
    );

    // 2. Infinite const loop triggering `long_running_const_eval` -> non-cached Verdict::Timeout,
    //    fallback_timeouts >= 1, and zero warm snapshot persistence.
    let loop_ws = tempfile::tempdir().unwrap();
    write_file(
        &loop_ws.path().join("Cargo.toml"),
        "[package]\nname = \"stage2_long_const\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &loop_ws.path().join("src/lib.rs"),
        r#"pub const fn countdown(mut n: u32) -> u32 {
    while n > 0 {
        n -= 1;
    }
    n
}

pub const DONE: u32 = countdown(3);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn countdown_reaches_zero() {
        assert_eq!(DONE, 0);
    }
}
"#,
    );
    let loop_out = turtles_bin()
        .current_dir(loop_ws.path())
        .args([
            "run",
            "--jobs",
            "1",
            "--operators",
            "compound_assign",
            "--output-dir",
            "out/loop",
        ])
        .output()
        .expect("run turtles on long_running_const_eval workspace");
    assert_eq!(
        loop_out.status.code(),
        Some(ExitCode::Timeout.as_i32()),
        "long_running_const_eval must classify as Timeout (exit 3); stderr: {}",
        String::from_utf8_lossy(&loop_out.stderr)
    );
    let loop_report =
        read_report_json(fs::File::open(loop_ws.path().join("out/loop/report.json")).unwrap())
            .unwrap();
    let loop_outcomes = read_outcomes_jsonl(
        fs::File::open(loop_ws.path().join("out/loop/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(loop_report.execution_mode, ExecutionMode::ConstFnFallback);
    assert!(loop_report.verdicts.timeout >= 1);
    assert!(loop_report.const_fallback.fallback_timeouts >= 1);
    assert!(
        find_warm_snapshots(&loop_ws.path().join(".turtles/cache")).is_empty(),
        "transient Timeout must block warm snapshot persistence"
    );
    let cached_fps: BTreeSet<String> =
        collect_cached_entries(&loop_ws.path().join(".turtles/cache"))
            .into_iter()
            .map(|(_, fp)| fp)
            .collect();
    for rec in loop_outcomes
        .iter()
        .filter(|o| o.verdict == Verdict::Timeout)
    {
        assert!(
            !cached_fps.contains(rec.fingerprint.as_str()),
            "Timeout mutant {} must never be cached",
            rec.fingerprint
        );
    }

    // 3. Red baseline in all-const-eval workspace -> fail closed with exit 4 before Stage 2 runs.
    let red_ws = tempfile::tempdir().unwrap();
    write_file(
        &red_ws.path().join("Cargo.toml"),
        "[package]\nname = \"const_red_baseline\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &red_ws.path().join("src/lib.rs"),
        r#"pub const fn only_const(x: i32) -> i32 {
    x + 1
}
pub const VAL: i32 = only_const(2);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intentionally_red() {
        assert_eq!(VAL, 999);
    }
}
"#,
    );
    let red_out = turtles_bin()
        .current_dir(red_ws.path())
        .args(["run", "--jobs", "1", "--output-dir", "out/red"])
        .output()
        .expect("run turtles on red baseline const workspace");
    assert_eq!(
        red_out.status.code(),
        Some(ExitCode::BaselineFailure.as_i32()),
        "red baseline in all-const-eval workspace must exit 4; stderr: {}",
        String::from_utf8_lossy(&red_out.stderr)
    );
    let red_report =
        read_report_json(fs::File::open(red_ws.path().join("out/red/report.json")).unwrap())
            .unwrap();
    assert_eq!(red_report.exit_code, ExitCode::BaselineFailure);
    assert_eq!(red_report.const_fallback.fallback_mutants_executed, 0);
}

#[test]
fn v5_09_cold_warm_cache_parity_mode_isolation_sharded_merge_exports_and_telemetry() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"stage2_full_parity\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"pub struct OnlySome(pub bool);
impl OnlySome {
    pub const fn is_some(&self) -> bool {
        self.0
    }
}

pub const fn runtime_add(a: i32, b: i32) -> i32 {
    a + b
}

pub const fn ctfe_div(a: i32, b: i32) -> i32 {
    a / (b + 1)
}

pub const fn ctfe_check(f: OnlySome) -> bool {
    f.is_some()
}

pub const C_DIV: i32 = ctfe_div(10, 1);
pub const C_FLAG: bool = ctfe_check(OnlySome(true));
pub const C_FLAG_FALSE: bool = ctfe_check(OnlySome(false));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_parity_tests() {
        assert_eq!(runtime_add(3, 4), 7);
        assert_eq!(runtime_add(10, -2), 8);
        assert_eq!(C_DIV, 5);
        assert!(C_FLAG);
        assert!(!C_FLAG_FALSE);
    }
}
"#,
    );

    let hash_before = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Cold unsharded run with Stryker v2.0 + cargo-mutants diff exports.
    let cold = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "out/cold",
            "--export-v2",
            "exports/stryker.json",
            "--export-cargo-mutants-diff",
            "exports/mutants.diff",
        ])
        .output()
        .expect("run cold hybrid parity");
    assert_eq!(
        cold.status.code(),
        Some(ExitCode::Success.as_i32()),
        "cold stderr: {}",
        String::from_utf8_lossy(&cold.stderr)
    );

    let cold_report =
        read_report_json(fs::File::open(ws.path().join("out/cold/report.json")).unwrap()).unwrap();
    let cold_outcomes =
        read_outcomes_jsonl(fs::File::open(ws.path().join("out/cold/outcomes.jsonl")).unwrap())
            .unwrap();
    assert_eq!(cold_report.execution_mode, ExecutionMode::TwoStageHybrid);
    assert_eq!(cold_report.const_fallback.const_fns_stripped, 4);
    assert_eq!(cold_report.const_fallback.const_fns_restored_e0015, 3);
    assert!(cold_report.const_fallback.fallback_e0080_caught >= 1);
    assert_eq!(cold_report.const_fallback.fallback_unviable, 1);
    assert_eq!(cold_report.verdicts.unviable, 1);
    assert_eq!(cold_report.verdicts.declined, 0);

    // Validate exported Stryker v2.0 JSON against vendored Draft 2020-12 schema and cargo-mutants diff.
    let v2_validator = load_v2_validator();
    let v2_json: JsonValue =
        serde_json::from_str(&fs::read_to_string(ws.path().join("exports/stryker.json")).unwrap())
            .unwrap();
    assert!(
        v2_validator.is_valid(&v2_json),
        "Stryker v2.0 export failed schema validation"
    );
    let diff_text = fs::read_to_string(ws.path().join("exports/mutants.diff")).unwrap();
    assert!(!diff_text.trim().is_empty());

    // 2. Warm unsharded run: 0 builds, exact report/outcomes parity including const_eval_e0080.
    let warm = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--jobs", "2", "--output-dir", "out/warm"])
        .output()
        .expect("run warm hybrid parity");
    assert_eq!(warm.status.code(), Some(ExitCode::Success.as_i32()));
    let warm_report =
        read_report_json(fs::File::open(ws.path().join("out/warm/report.json")).unwrap()).unwrap();
    let warm_outcomes =
        read_outcomes_jsonl(fs::File::open(ws.path().join("out/warm/outcomes.jsonl")).unwrap())
            .unwrap();

    assert_eq!(warm_report.execution_mode, cold_report.execution_mode);
    assert_eq!(warm_report.verdicts, cold_report.verdicts);
    assert_eq!(warm_report.const_fallback, cold_report.const_fallback);
    assert_eq!(warm_outcomes.len(), cold_outcomes.len());

    let cold_map: BTreeMap<u32, (Verdict, ExecutionMode, Option<String>, Option<String>)> =
        cold_outcomes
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
            .collect();
    let warm_map: BTreeMap<u32, (Verdict, ExecutionMode, Option<String>, Option<String>)> =
        warm_outcomes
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
            .collect();
    assert_eq!(warm_map, cold_map);
    assert!(
        warm_outcomes
            .iter()
            .any(|o| o.cached && o.status_reason.as_deref() == Some("const_eval_e0080")),
        "warm hit must reconstruct const_eval_e0080 status_reason"
    );

    let warm_diag = parse_diagnostics_stream(&ws.path().join("out/warm/diagnostics.jsonl"));
    let warm_spans = collect_span_names(&warm_diag);
    assert!(!warm_spans.contains("exec.cargo_build_no_run"));
    assert!(
        warm_diag.iter().any(|rec| {
            rec.get("fields")
                .and_then(|f| f.get("stage"))
                .and_then(JsonValue::as_str)
                == Some("mutant_execution_completed")
                && rec
                    .get("fields")
                    .and_then(|f| f.get("warm_fast_path"))
                    .and_then(JsonValue::as_bool)
                    == Some(true)
                && rec
                    .get("fields")
                    .and_then(|f| f.get("execution_mode"))
                    .and_then(JsonValue::as_str)
                    == Some("two_stage_hybrid")
        }),
        "warm diagnostics must record warm_fast_path=true and execution_mode=two_stage_hybrid"
    );

    // 3. Cold diagnostics telemetry: exec.const_fn_fallback span, const_fn_* fields, zero host path leak.
    let cold_diag_raw = fs::read_to_string(ws.path().join("out/cold/diagnostics.jsonl")).unwrap();
    let ws_str = ws.path().to_string_lossy();
    assert!(
        !cold_diag_raw.contains(ws_str.as_ref()),
        "diagnostics.jsonl must never leak host workspace path"
    );
    let cold_diag = parse_diagnostics_stream(&ws.path().join("out/cold/diagnostics.jsonl"));
    let cold_spans = collect_span_names(&cold_diag);
    assert!(
        cold_spans.contains("exec.const_fn_fallback"),
        "expected exec.const_fn_fallback OTel span; saw {cold_spans:?}"
    );
    assert!(
        cold_diag.iter().any(|rec| {
            rec.get("fields")
                .and_then(|f| f.get("stage"))
                .and_then(JsonValue::as_str)
                == Some("mutant_execution_completed")
                && rec
                    .get("fields")
                    .and_then(|f| f.get("const_fn_trap_caught_count"))
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0)
                    >= 1
        }),
        "mutant_execution_completed must emit const_fn_trap_caught_count"
    );

    // 4. Sharded execution (`--shard 1/2`, `--shard 2/2`) + `turtles merge` parity (including Stage-2 Unviable).
    let s1 = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--jobs",
            "1",
            "--shard",
            "1/2",
            "--output-dir",
            "out/shard1",
        ])
        .output()
        .expect("run shard 1/2");
    assert_eq!(
        s1.status.code(),
        Some(ExitCode::Success.as_i32()),
        "shard 1 stderr: {}",
        String::from_utf8_lossy(&s1.stderr)
    );
    let s2 = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--jobs",
            "1",
            "--shard",
            "2/2",
            "--output-dir",
            "out/shard2",
        ])
        .output()
        .expect("run shard 2/2");
    assert_eq!(
        s2.status.code(),
        Some(ExitCode::Success.as_i32()),
        "shard 2 stderr: {}",
        String::from_utf8_lossy(&s2.stderr)
    );

    let merged_cmd = turtles_bin()
        .current_dir(ws.path())
        .args([
            "merge",
            "--input",
            "out/shard1",
            "--input",
            "out/shard2",
            "--output-dir",
            "out/merged",
        ])
        .output()
        .expect("run turtles merge");
    assert_eq!(
        merged_cmd.status.code(),
        Some(ExitCode::Success.as_i32()),
        "merge stderr: {}",
        String::from_utf8_lossy(&merged_cmd.stderr)
    );
    let merged_report =
        read_report_json(fs::File::open(ws.path().join("out/merged/report.json")).unwrap())
            .unwrap();
    let merged_outcomes =
        read_outcomes_jsonl(fs::File::open(ws.path().join("out/merged/outcomes.jsonl")).unwrap())
            .unwrap();
    assert_eq!(merged_report.execution_mode, cold_report.execution_mode);
    assert_eq!(merged_report.verdicts, cold_report.verdicts);
    assert_eq!(merged_report.const_fallback, cold_report.const_fallback);
    assert_eq!(merged_outcomes.len(), cold_outcomes.len());

    // 5. Mode isolation check: distinct Stage-1 vs Stage-2 cache keys exist in v2 cache shards.
    let cache_entries = collect_cached_entries(&ws.path().join(".turtles/cache"));
    let unique_keys: BTreeSet<&str> = cache_entries.iter().map(|(k, _)| k.as_str()).collect();
    assert!(unique_keys.len() >= (cold_report.verdicts.caught as usize));

    // 6. Target workspace BLAKE3 immutability.
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), hash_before);
}
