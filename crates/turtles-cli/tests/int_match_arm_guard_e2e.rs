//! Dual-CLI (`turtles` / `cargo-turtles`) end-to-end integration tests for switch-native
//! `MatchArm` deletion (`v4-05`) and `MatchArmGuard` mutation + inner guard traversal (`v4-06`):
//! per-test reach (`no_coverage` vs `caught` vs `missed`), `--operators` selection, `--in-diff`
//! scoping, exact single-line `=>`/`if` spans, closed-enum OTel skip labels, offline Stryker v2.0
//! schema validation, and untouched target workspace BLAKE3 hashes.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use common::{
    cargo_turtles_bin, hash_tree_blake3_excluding_outputs, load_v2_validator,
    parse_diagnostics_stream, sum_metric_counter, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{ExitCode, OperatorFamily, SkipMetricCategory, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

const SEEDED_LIB_RS: &str = r#"pub enum Color {
    Red,
    Blue,
}

pub fn non_catch_all(c: Color) -> i32 {
    match c {
        Color::Red => 1,
        Color::Blue => 2,
    }
}

pub fn route_label(tag: Option<String>) -> usize {
    match tag {
        Some(s) => s.len(),
        _ => 0,
    }
}

pub fn route_number(x: i32, flag: bool, opt: Option<i32>) -> i32 {
    match x {
        1 => return 100,
        2 => 20,
        99 => 999,
        n if n > 10 && flag => n * 2,
        n if let Some(v) = opt && v > 50 => n + v,
        _ => 1,
    }
}

pub fn guard_only_helper(x: i32) -> i32 {
    match x {
        n if true => n + 5,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_match_arms_and_guards() {
        assert_eq!(non_catch_all(Color::Red), 1);
        assert_eq!(non_catch_all(Color::Blue), 2);
        assert_eq!(route_label(Some(String::from("abc"))), 3);
        assert_eq!(route_label(None), 0);
        // Reaches `1 => return 100` (exact check -> caught), `2 => 20` (weak `> 0` check -> missed),
        // `n if n > 10 && flag` (tested true & false -> caught), and never calls `99` (`no_coverage`).
        assert_eq!(route_number(1, false, None), 100);
        assert!(route_number(2, false, None) > 0);
        assert_eq!(route_number(12, true, None), 24);
        assert_eq!(route_number(12, false, None), 1);
        assert_eq!(route_number(10, true, None), 1);
        assert_eq!(route_number(5, true, Some(10)), 1);
        assert_eq!(guard_only_helper(4), 9);
    }
}
"#;

fn rustc_supports_if_let_guards() -> bool {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let out = Command::new(rustc)
        .arg("--version")
        .output()
        .expect("query rustc --version");
    assert!(out.status.success(), "rustc --version failed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let version = stdout
        .split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("unexpected rustc --version output: {stdout}"));
    let mut parts = version.split('.');
    let major: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("invalid rustc major version in {stdout}"));
    let minor: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("invalid rustc minor version in {stdout}"));
    (major, minor) >= (1, 95)
}

fn seeded_lib_rs(supports_if_let_guards: bool) -> String {
    if supports_if_let_guards {
        SEEDED_LIB_RS.to_owned()
    } else {
        SEEDED_LIB_RS
            .replace("opt: Option<i32>", "_opt: Option<i32>")
            .replace("        n if let Some(v) = opt && v > 50 => n + v,\n", "")
    }
}

fn seed_workspace(root: &Path, lib_rs: &str) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "match_arm_guard_e2e"
version = "0.1.0"
edition = "2024"
"#,
    );
    write_file(&root.join("src/lib.rs"), lib_rs);
}

fn extract_span_text(source: &str, line: u32, col: u32, end_line: u32, end_col: u32) -> String {
    assert_eq!(line, end_line, "operator token span must be single-line");
    let line_str = source
        .lines()
        .nth((line as usize).saturating_sub(1))
        .unwrap_or_else(|| panic!("missing line {line}"));
    line_str
        .chars()
        .skip((col as usize).saturating_sub(1))
        .take((end_col as usize).saturating_sub(col as usize))
        .collect()
}

fn collect_skip_metric_categories(records: &[JsonValue]) -> BTreeSet<String> {
    let mut categories = BTreeSet::new();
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
                    if metric.get("name").and_then(JsonValue::as_str)
                        != Some("turtles.rewrite.skips_total")
                    {
                        continue;
                    }
                    let Some(dps) = metric
                        .get("sum")
                        .and_then(|s| s.get("dataPoints"))
                        .and_then(JsonValue::as_array)
                    else {
                        continue;
                    };
                    for dp in dps {
                        if let Some(attrs) = dp.get("attributes").and_then(JsonValue::as_array) {
                            for attr in attrs {
                                if attr.get("key").and_then(JsonValue::as_str) == Some("category")
                                    && let Some(val) = attr
                                        .get("value")
                                        .and_then(|v| v.get("stringValue"))
                                        .and_then(JsonValue::as_str)
                                {
                                    categories.insert(val.to_owned());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    categories
}

#[test]
fn v4_05_v4_06_match_arm_and_guard_dual_cli_e2e() {
    let supports_if_let = rustc_supports_if_let_guards();
    let expected_match_guard_skips = u64::from(supports_if_let);
    let lib_rs = seeded_lib_rs(supports_if_let);
    let ws = tempfile::tempdir().unwrap();
    seed_workspace(ws.path(), &lib_rs);
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. `turtles run --operators match_arm` + Stryker v2.0 schema validation + reach precision.
    let arm_v2 = "target/turtles/arm-only/stryker-v2.json";
    let arm_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "match_arm",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/arm-only",
            "--export-v2",
            arm_v2,
        ])
        .output()
        .unwrap();
    assert_eq!(
        arm_run.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "match_arm stderr: {}",
        String::from_utf8_lossy(&arm_run.stderr)
    );
    assert!(arm_run.stdout.is_empty());

    let arm_report = read_report_json(
        fs::File::open(ws.path().join("target/turtles/arm-only/report.json")).unwrap(),
    )
    .unwrap();
    let arm_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/arm-only/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(arm_report.scope.operators, vec![OperatorFamily::MatchArm]);
    assert_eq!(arm_report.verdicts.unviable, 0);
    assert_eq!(
        arm_report.skips_by_category.match_guard,
        expected_match_guard_skips
    );
    assert_eq!(arm_report.skips_by_category.non_switchable_operator, 1);
    assert_eq!(arm_outcomes.len(), 6);

    for rec in &arm_outcomes {
        assert_eq!(rec.operator, "=>");
        assert_eq!(rec.replacement, "delete_arm");
        let extracted = extract_span_text(
            &lib_rs,
            rec.line,
            rec.column.expect("outcome column"),
            rec.end_line.expect("outcome end_line"),
            rec.end_column.expect("outcome end_column"),
        );
        assert_eq!(
            extracted, rec.operator,
            "MatchArm token span must extract exact `=>`: {rec:?}"
        );
    }

    let line_of = |needle: &str| -> u32 {
        lib_rs
            .lines()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle}")) as u32
            + 1
    };

    // Exact per-test reach & verdicts:
    // - `Some(s) => s.len()`, `1 => return 100`, `n if n > 10 && flag => n * 2`, `n if true => n + 5`: Caught
    // - `2 => 20`: Missed (test only checks `> 0` and catch-all returns `1 > 0`)
    // - `99 => 999`: NoCoverage (zero tests ever reach `99 =>`)
    let arm_by_line = |needle: &str| {
        let ln = line_of(needle);
        arm_outcomes
            .iter()
            .find(|o| o.line == ln)
            .unwrap_or_else(|| panic!("missing MatchArm outcome at line {ln} ({needle})"))
    };
    assert_eq!(arm_by_line("Some(s) => s.len()").verdict, Verdict::Caught);
    assert_eq!(arm_by_line("1 => return 100").verdict, Verdict::Caught);
    assert_eq!(
        arm_by_line("n if n > 10 && flag =>").verdict,
        Verdict::Caught
    );
    assert_eq!(arm_by_line("n if true => n + 5").verdict, Verdict::Caught);
    assert_eq!(arm_by_line("2 => 20,").verdict, Verdict::Missed);

    let unreached = arm_by_line("99 => 999,");
    assert_eq!(unreached.verdict, Verdict::NoCoverage);
    assert!(unreached.reaching_tests.is_empty());
    assert_eq!(unreached.duration_ms, 0);
    assert!(unreached.killing_test.is_none());

    // Offline Stryker v2.0 schema validation passes on MatchArm export.
    let validator = load_v2_validator();
    let arm_v2_json: JsonValue =
        serde_json::from_str(&fs::read_to_string(ws.path().join(arm_v2)).unwrap()).unwrap();
    let arm_v2_errs: Vec<String> = validator
        .iter_errors(&arm_v2_json)
        .map(|e| e.to_string())
        .collect();
    assert!(
        arm_v2_errs.is_empty(),
        "Stryker v2.0 validation failed on MatchArm export: {arm_v2_errs:?}"
    );

    // 2. Dual-CLI `cargo-turtles run --operators match_arm_guard`.
    let guard_run = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--operators",
            "match_arm_guard",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/guard-only",
        ])
        .output()
        .unwrap();
    assert_eq!(
        guard_run.status.code(),
        Some(ExitCode::Success.as_i32()),
        "match_arm_guard stderr: {}",
        String::from_utf8_lossy(&guard_run.stderr)
    );
    assert!(guard_run.stdout.is_empty());

    let guard_report = read_report_json(
        fs::File::open(ws.path().join("target/turtles/guard-only/report.json")).unwrap(),
    )
    .unwrap();
    let guard_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/guard-only/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        guard_report.scope.operators,
        vec![OperatorFamily::MatchArmGuard]
    );
    assert_eq!(guard_report.verdicts.unviable, 0);
    assert_eq!(guard_report.verdicts.missed, 0);
    assert_eq!(
        guard_report.skips_by_category.match_guard,
        expected_match_guard_skips
    );
    assert_eq!(guard_outcomes.len(), 3);
    for rec in &guard_outcomes {
        assert_eq!(rec.operator, "if");
        assert!(matches!(rec.replacement.as_str(), "true" | "false"));
        assert_eq!(rec.verdict, Verdict::Caught);
        let extracted = extract_span_text(
            &lib_rs,
            rec.line,
            rec.column.expect("outcome column"),
            rec.end_line.expect("outcome end_line"),
            rec.end_column.expect("outcome end_column"),
        );
        assert_eq!(
            extracted, rec.operator,
            "MatchArmGuard token span must extract exact `if`: {rec:?}"
        );
    }

    // 3. Combined default run via `turtles` with OTel closed-enum skip labels & Stryker v2.0 check.
    let full_v2 = "target/turtles/full/stryker-v2.json";
    let full_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/full",
            "--export-v2",
            full_v2,
        ])
        .output()
        .unwrap();
    assert_eq!(
        full_run.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "full run stderr: {}",
        String::from_utf8_lossy(&full_run.stderr)
    );
    let full_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/full/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(full_outcomes.iter().any(|o| o.operator == "=>"));
    assert!(full_outcomes.iter().any(|o| o.operator == "if"));
    assert!(full_outcomes.iter().any(|o| o.operator == ">"));
    assert!(full_outcomes.iter().any(|o| o.operator == "&&"));

    let diag_records =
        parse_diagnostics_stream(&ws.path().join("target/turtles/full/diagnostics.jsonl"));
    let match_guard_skips = sum_metric_counter(
        &diag_records,
        "turtles.rewrite.skips_total",
        Some(("category", "match_guard")),
    );
    if supports_if_let {
        assert!(
            match_guard_skips >= 1,
            "expected OTel match_guard skip counter >= 1"
        );
    } else {
        assert_eq!(
            match_guard_skips, 0,
            "expected OTel match_guard skip counter == 0 when if-let guard arm is omitted"
        );
    }
    assert!(
        sum_metric_counter(
            &diag_records,
            "turtles.rewrite.skips_total",
            Some(("category", "non_switchable"))
        ) >= 1,
        "expected OTel non_switchable skip counter >= 1"
    );
    let allowed_categories: BTreeSet<&str> = SkipMetricCategory::ALL
        .iter()
        .map(|cat| cat.as_str())
        .collect();
    let observed_categories = collect_skip_metric_categories(&diag_records);
    assert!(
        observed_categories
            .iter()
            .all(|cat| allowed_categories.contains(cat.as_str())),
        "OTel skips_total emitted unexpected non-closed category label: {observed_categories:?}"
    );

    let full_v2_json: JsonValue =
        serde_json::from_str(&fs::read_to_string(ws.path().join(full_v2)).unwrap()).unwrap();
    let full_v2_errs: Vec<String> = validator
        .iter_errors(&full_v2_json)
        .map(|e| e.to_string())
        .collect();
    assert!(
        full_v2_errs.is_empty(),
        "Stryker v2.0 validation failed on combined export: {full_v2_errs:?}"
    );

    // 4. `--in-diff` scoping to ONLY the guarded arm line selects MatchArm, MatchArmGuard,
    //    and inner guard operators while excluding all untouched arms/functions.
    let guarded_line = line_of("n if n > 10 && flag => n * 2,");
    let diff_rel = "target/turtles/guard.diff";
    write_file(
        &ws.path().join(diff_rel),
        &format!(
            "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -{guarded_line},1 +{guarded_line},1 @@\n-        n if n > 10 && flag => n * 2,\n+        n if n > 10 && flag => n * 2,\n"
        ),
    );
    let diff_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--in-diff",
            diff_rel,
            "--exclude-operators",
            "fn_value",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/diff-only",
        ])
        .output()
        .unwrap();
    assert_eq!(
        diff_run.status.code(),
        Some(ExitCode::Success.as_i32()),
        "in-diff stderr: {}",
        String::from_utf8_lossy(&diff_run.stderr)
    );
    let diff_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/diff-only/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(!diff_outcomes.is_empty());
    assert!(
        diff_outcomes.iter().all(|o| o.line == guarded_line),
        "all diff-scoped outcomes must lie on line {guarded_line}: {diff_outcomes:?}"
    );
    let diff_ops: BTreeSet<&str> = diff_outcomes.iter().map(|o| o.operator.as_str()).collect();
    assert_eq!(diff_ops, BTreeSet::from(["=>", "if", ">", "&&", "*"]));

    // Target workspace remains byte-for-byte untouched.
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);
}
