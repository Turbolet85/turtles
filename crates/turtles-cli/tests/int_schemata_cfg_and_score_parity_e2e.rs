#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;

use common::{
    cargo_turtles_bin, load_v2_validator, parse_diagnostics_jsonl, snapshot_tree_blake3,
    turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{
    DEFAULT_SCORE_FORMULA, DryRunPreview, ExitCode, OUTCOME_SCHEMA_VERSION, REPORT_SCHEMA_VERSION,
    ScoreSeriesBreakReason, Verdict,
};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn seed_pkg(root: &Path, name: &str, lib_rs: &str) {
    write_file(
        &root.join("Cargo.toml"),
        &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
    );
    write_file(&root.join("src/lib.rs"), lib_rs);
}

fn assert_explicit_null_field(json: &JsonValue, key: &str) {
    let obj = json.as_object().expect("report JSON must be an object");
    assert!(
        obj.contains_key(key),
        "report JSON must contain explicit key `{key}` even when null"
    );
    assert!(
        obj.get(key).is_some_and(JsonValue::is_null),
        "report JSON key `{key}` must be explicit JSON null, got: {:?}",
        obj.get(key)
    );
}

fn metric_counter_sum(records: &[JsonValue], metric_name: &str) -> u64 {
    let mut sum = 0u64;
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
                    if metric.get("name").and_then(JsonValue::as_str) != Some(metric_name) {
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
                        if let Some(v) = dp.get("asInt") {
                            if let Some(n) = v.as_u64() {
                                sum = sum.saturating_add(n);
                            } else if let Some(s) = v.as_str()
                                && let Ok(n) = s.parse::<u64>()
                            {
                                sum = sum.saturating_add(n);
                            }
                        }
                    }
                }
            }
        }
    }
    sum
}

#[test]
fn e2e_v3_10_temporary_borrowing_equality_comparisons_compile_and_kill() {
    let ws = tempfile::tempdir().unwrap();
    seed_pkg(
        ws.path(),
        "eq_borrow_demo",
        r#"#![forbid(unsafe_code)]

fn make_tag() -> Option<String> {
    Some(String::from("ready"))
}

pub fn check_as_deref(opt: &Option<String>) -> bool {
    opt.as_deref() == Some("ok")
}

pub fn check_unsized_slice(params: &[&[u8]]) -> bool {
    params.first().copied() == Some(b"52")
}

pub fn check_fn_call_some() -> bool {
    make_tag() == Some(String::from("ready"))
}

pub fn check_temp_str_eq() -> bool {
    String::from("hi").as_str() == "hi"
}

pub fn check_temp_str_ne(flag: bool) -> bool {
    let expected = if flag { "hi" } else { "bye" };
    String::from("hi").as_str() != expected
}

pub fn check_line_preserved() -> (bool, u32) {
    let matched = String::from("ok").as_str() == "ok";
    (matched, line!())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kills_all_equality_mutants() {
        assert!(check_as_deref(&Some(String::from("ok"))));
        assert!(!check_as_deref(&Some(String::from("no"))));

        let p1: &[&[u8]] = &[b"52"];
        let p2: &[&[u8]] = &[b"99"];
        assert!(check_unsized_slice(p1));
        assert!(!check_unsized_slice(p2));

        assert!(check_fn_call_some());
        assert!(check_temp_str_eq());
        assert!(!check_temp_str_ne(true));
        assert!(check_temp_str_ne(false));

        let (ok, ln) = check_line_preserved();
        assert!(ok);
        assert_eq!(ln, 30);
    }
}
"#,
    );

    let before = snapshot_tree_blake3(ws.path());

    for (tag, use_cargo) in [("direct", false), ("cargo", true)] {
        let out_dir = format!("target/turtles/v3-10-{tag}");
        let mut cmd = if use_cargo {
            let mut c = cargo_turtles_bin();
            c.arg("turtles");
            c
        } else {
            turtles_bin()
        };
        let out = cmd
            .current_dir(ws.path())
            .args([
                "run",
                "--exclude-operators",
                "fn_value",
                "--format",
                "json",
                "--output-dir",
                &out_dir,
            ])
            .output()
            .expect("run temporary-borrowing equality fixture");
        assert_eq!(
            out.status.code(),
            Some(ExitCode::Success.as_i32()),
            "{tag} stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let report = read_report_json(out.stdout.as_slice()).expect("valid v3 RunReport");
        assert_eq!(report.schema_version, REPORT_SCHEMA_VERSION);
        assert_eq!(report.score_formula, DEFAULT_SCORE_FORMULA);
        assert_eq!(
            report.verdicts.unviable, 0,
            "{tag}: zero unviable pruning expected for temporary-borrowing equality comparisons"
        );
        assert_eq!(report.verdicts.missed, 0);
        assert_eq!(report.verdicts.no_coverage, 0);
        assert!(
            report.verdicts.caught >= 6,
            "{tag}: expected all 6 equality mutants caught, got {}",
            report.verdicts.caught
        );
        assert_eq!(report.mutation_score, Some(100.0));
        assert_eq!(report.killed_including_timeout, Some(100.0));
        assert_eq!(report.caught_over_tested, Some(100.0));

        let outcomes = read_outcomes_jsonl(
            fs::File::open(ws.path().join(&out_dir).join("outcomes.jsonl")).unwrap(),
        )
        .expect("read outcomes.jsonl");
        assert!(
            outcomes
                .iter()
                .all(|o| o.schema_version == OUTCOME_SCHEMA_VERSION)
        );
        assert!(outcomes.iter().all(|o| o.verdict == Verdict::Caught));
    }

    assert_eq!(snapshot_tree_blake3(ws.path()), before);
}

#[test]
fn e2e_v3_11_inactive_host_cfg_filtering_across_run_and_zero_rustc_dry_run() {
    let ws = tempfile::tempdir().unwrap();
    let opposite_family_attr = if cfg!(windows) {
        "#[cfg(unix)]"
    } else {
        "#[cfg(windows)]"
    };

    write_file(
        &ws.path().join("src/inactive_submod.rs"),
        r#"pub fn unreachable_submod_math(a: i32, b: i32) -> i32 {
    a + b
}
"#,
    );

    let lib_src = format!(
        r#"#[cfg(target_os = "__nonexistent_os__")]
mod inactive_submod;

#[cfg(target_os = "__nonexistent_os__")]
pub fn never_os_math(a: i32, b: i32) -> i32 {{
    a + b
}}

{opposite_family_attr}
pub fn opposite_os_family_math(a: i32, b: i32) -> i32 {{
    a - b
}}

#[cfg(all(unix, windows))]
pub fn impossible_conjunction(a: i32, b: i32) -> i32 {{
    a * b
}}

#[cfg(not(feature = "nonexistent_extra"))]
pub fn fail_open_feature_add(a: i32, b: i32) -> i32 {{
    a + b
}}

pub fn active_add(a: i32, b: i32) -> i32 {{
    a + b
}}

#[cfg(test)]
mod tests {{
    use super::*;

    #[test]
    fn covers_active_and_fail_open_functions() {{
        assert_eq!(active_add(3, 4), 7);
        assert_eq!(active_add(10, 5), 15);
        assert_eq!(fail_open_feature_add(3, 4), 7);
        assert_eq!(fail_open_feature_add(10, 5), 15);
    }}
}}
"#
    );
    seed_pkg(ws.path(), "inactive_cfg_demo", &lib_src);

    let before = snapshot_tree_blake3(ws.path());

    // 1. `--dry-run --format json` with poisoned RUSTC proves zero-subprocess HostCfg::current_process().
    let poisoned_rustc = ws.path().join("nonexistent-rustc-bin");
    let dry_out = turtles_bin()
        .current_dir(ws.path())
        .env("RUSTC", &poisoned_rustc)
        .args(["run", "--dry-run", "--format", "json"])
        .output()
        .expect("run --dry-run with poisoned RUSTC");
    assert_eq!(
        dry_out.status.code(),
        Some(ExitCode::Success.as_i32()),
        "dry-run stderr:\n{}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    assert!(dry_out.stderr.is_empty());
    let preview =
        DryRunPreview::from_json_reader(dry_out.stdout.as_slice()).expect("valid DryRunPreview");
    assert_eq!(preview.schema_version, REPORT_SCHEMA_VERSION);
    assert!(
        preview.skips_by_category.inactive_cfg >= 4,
        "expected >= 4 inactive_cfg skips in dry-run preview, got {:?}",
        preview.skips_by_category
    );
    assert!(
        preview.excluded_targets.inline_test_items >= 1,
        "#[cfg(test)] must remain accounted under inline_test_items"
    );
    assert!(
        preview
            .candidate_mutants
            .iter()
            .any(|c| c.enclosing_item_path == "fail_open_feature_add"),
        "unknown/feature-gated #[cfg(not(feature = ...))] must fail open to active"
    );
    assert!(
        preview
            .candidate_mutants
            .iter()
            .all(|c| !c.file.as_str().contains("inactive_submod.rs")
                && c.enclosing_item_path != "never_os_math"
                && c.enclosing_item_path != "opposite_os_family_math"
                && c.enclosing_item_path != "impossible_conjunction"),
        "inactive cfg subtrees must never emit candidate mutants"
    );
    assert!(!ws.path().join("target").exists());
    assert!(!ws.path().join(".turtles").exists());

    // 2. Full `turtles run` queries real `rustc --print cfg` and exits 0 with zero no_coverage inflation.
    let run_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--format",
            "json",
            "--output-dir",
            "target/turtles/v3-11",
        ])
        .output()
        .expect("run inactive cfg workspace");
    assert_eq!(
        run_out.status.code(),
        Some(ExitCode::Success.as_i32()),
        "run stderr:\n{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let report = read_report_json(run_out.stdout.as_slice()).expect("valid v3 RunReport");
    assert_eq!(report.schema_version, REPORT_SCHEMA_VERSION);
    assert!(report.skips_by_category.inactive_cfg >= 4);
    assert_eq!(
        report.verdicts.no_coverage, 0,
        "inactive host #[cfg(...)] items must not inflate no_coverage"
    );
    assert!(report.verdicts.caught >= 4);
    assert_eq!(report.mutation_score, Some(100.0));
    assert!(report.excluded_targets.inline_test_items >= 1);

    // 3. Diagnostics telemetry records turtles.rewrite.skips_total with category="inactive_cfg".
    let diag = parse_diagnostics_jsonl(&ws.path().join("target/turtles/v3-11/diagnostics.jsonl"));
    let metrics_blob = diag
        .iter()
        .filter(|r| r.get("resourceMetrics").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        metrics_blob.contains("turtles.rewrite.skips_total")
            && metrics_blob.contains("\"inactive_cfg\""),
        "diagnostics.jsonl must record turtles.rewrite.skips_total with inactive_cfg label"
    );

    assert_eq!(snapshot_tree_blake3(ws.path()), before);
}

#[test]
fn e2e_v3_12_score_formula_parity_metrics_schema_v3_merge_and_series_break() {
    // A. Exit 0 (100% caught) + Stryker v2.0 offline validation + zero schema errors + upgrade break from v2.
    let ws0 = tempfile::tempdir().unwrap();
    seed_pkg(
        ws0.path(),
        "parity_exit0",
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::add;

    #[test]
    fn catches_all() {
        assert_eq!(add(3, 4), 7);
        assert_eq!(add(10, 5), 15);
    }
}
"#,
    );
    // Seed a prior v2 report.json to verify schema_version_changed break on upgrade.
    write_file(
        &ws0.path().join("target/turtles/exit0/report.json"),
        r#"{"schema_version": 2}"#,
    );
    let out0 = turtles_bin()
        .current_dir(ws0.path())
        .args([
            "run",
            "--format",
            "json",
            "--output-dir",
            "target/turtles/exit0",
            "--export-v2",
            "target/turtles/exit0/stryker.v2.json",
        ])
        .output()
        .expect("run exit 0");
    assert_eq!(
        out0.status.code(),
        Some(ExitCode::Success.as_i32()),
        "exit 0 stderr:\n{}",
        String::from_utf8_lossy(&out0.stderr)
    );
    let raw0 = fs::read_to_string(ws0.path().join("target/turtles/exit0/report.json")).unwrap();
    assert_eq!(std::str::from_utf8(&out0.stdout).unwrap(), raw0);
    let rep0 = read_report_json(raw0.as_bytes()).unwrap();
    assert_eq!(rep0.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(rep0.score_formula, DEFAULT_SCORE_FORMULA);
    assert_eq!(rep0.mutation_score, Some(100.0));
    assert_eq!(rep0.killed_including_timeout, Some(100.0));
    assert_eq!(rep0.caught_over_tested, Some(100.0));
    let series_break = rep0
        .score_series_break
        .as_ref()
        .expect("upgrading from v2 report.json must emit score_series_break");
    assert!(
        series_break
            .reasons
            .contains(&ScoreSeriesBreakReason::SchemaVersionChanged),
        "expected SchemaVersionChanged break reason, got {:?}",
        series_break.reasons
    );

    // Offline Stryker v2.0 schema conformance + zero report.schema_validation.error_total.
    let v2_raw =
        fs::read_to_string(ws0.path().join("target/turtles/exit0/stryker.v2.json")).unwrap();
    let v2_json: JsonValue = serde_json::from_str(&v2_raw).unwrap();
    let v2_validator = load_v2_validator();
    assert!(
        v2_validator.is_valid(&v2_json),
        "Stryker v2.0 export must remain strictly valid offline"
    );
    let diag0 = parse_diagnostics_jsonl(&ws0.path().join("target/turtles/exit0/diagnostics.jsonl"));
    assert_eq!(
        metric_counter_sum(&diag0, "report.schema_validation.error_total"),
        0,
        "report.schema_validation.error_total must be 0"
    );
    let diag0_metrics = diag0
        .iter()
        .filter(|r| r.get("resourceMetrics").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        diag0_metrics.contains("turtles.rewrite.score_series_break_total")
            && diag0_metrics.contains("\"schema_version_changed\""),
        "diagnostics.jsonl must record turtles.rewrite.score_series_break_total with schema_version_changed"
    );
    let outcomes0 = read_outcomes_jsonl(
        fs::File::open(ws0.path().join("target/turtles/exit0/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(
        outcomes0
            .iter()
            .all(|o| o.schema_version == OUTCOME_SCHEMA_VERSION)
    );

    // B. Exit 5 (declined via --max-mutants 1): explicit JSON null on all 3 score fields.
    let out5 = turtles_bin()
        .current_dir(ws0.path())
        .args([
            "run",
            "--max-mutants",
            "1",
            "--format",
            "json",
            "--output-dir",
            "target/turtles/exit5",
        ])
        .output()
        .expect("run exit 5");
    assert_eq!(out5.status.code(), Some(ExitCode::Declined.as_i32()));
    let json5: JsonValue = serde_json::from_slice(&out5.stdout).unwrap();
    assert_eq!(json5["schema_version"], REPORT_SCHEMA_VERSION);
    assert_eq!(json5["score_formula"], DEFAULT_SCORE_FORMULA);
    assert_explicit_null_field(&json5, "mutation_score");
    assert_explicit_null_field(&json5, "killed_including_timeout");
    assert_explicit_null_field(&json5, "caught_over_tested");

    // C. Exit 2 with zero tested mutants (all no_coverage): mutation_score = 0.0, killed_including_timeout = 0.0, caught_over_tested = explicit null.
    let ws2_nocov = tempfile::tempdir().unwrap();
    seed_pkg(
        ws2_nocov.path(),
        "parity_nocov",
        r#"pub fn untouched(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn trivial() {
        assert_eq!(1 + 1, 2);
    }
}
"#,
    );
    let out2_nocov = turtles_bin()
        .current_dir(ws2_nocov.path())
        .args([
            "run",
            "--format",
            "json",
            "--output-dir",
            "target/turtles/exit2-nocov",
        ])
        .output()
        .expect("run exit 2 no_coverage");
    assert_eq!(
        out2_nocov.status.code(),
        Some(ExitCode::MissedMutant.as_i32())
    );
    let json2_nocov: JsonValue = serde_json::from_slice(&out2_nocov.stdout).unwrap();
    assert_eq!(json2_nocov["schema_version"], REPORT_SCHEMA_VERSION);
    assert_eq!(json2_nocov["score_formula"], DEFAULT_SCORE_FORMULA);
    assert_eq!(json2_nocov["mutation_score"], 0.0);
    assert_eq!(json2_nocov["killed_including_timeout"], 0.0);
    assert_explicit_null_field(&json2_nocov, "caught_over_tested");

    // D. Exit 3 (timeout + caught + no_coverage) + sharded `turtles merge` + v2 shard rejection.
    let ws3 = tempfile::tempdir().unwrap();
    seed_pkg(
        ws3.path(),
        "parity_timeout",
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn ready() -> bool {
    true
}

pub fn unreached(a: i32, b: i32) -> i32 {
    a - b
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn kills_add() {
        assert_eq!(add(3, 4), 7);
        assert_eq!(add(10, 5), 15);
    }

    #[test]
    fn times_out_when_not_ready() {
        while !ready() {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
"#,
    );
    let out3 = turtles_bin()
        .current_dir(ws3.path())
        .args([
            "run",
            "--timeout-multiplier",
            "1",
            "--format",
            "json",
            "--output-dir",
            "target/turtles/exit3",
        ])
        .output()
        .expect("run exit 3");
    assert_eq!(
        out3.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "mixed no_coverage (2) + timeout (3) follows exit precedence 2 > 3"
    );
    let rep3 = read_report_json(out3.stdout.as_slice()).unwrap();
    assert_eq!(rep3.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(rep3.score_formula, DEFAULT_SCORE_FORMULA);
    assert!(rep3.verdicts.caught >= 2);
    assert_eq!(rep3.verdicts.timeout, 2);
    assert!(rep3.verdicts.no_coverage >= 2);
    let base_score = rep3.mutation_score.expect("non-zero viable");
    let stryker_score = rep3
        .killed_including_timeout
        .expect("non-zero viable with timeout");
    let cargo_mutants_score = rep3.caught_over_tested.expect("non-zero tested");
    assert!(
        stryker_score > base_score,
        "killed_including_timeout ({stryker_score}) must exceed mutation_score ({base_score}) when timeouts exist"
    );
    assert!(
        cargo_mutants_score > base_score,
        "caught_over_tested ({cargo_mutants_score}) must exceed mutation_score ({base_score}) when no_coverage/timeout exist"
    );

    // Pure exit 3 (caught + timeout only, zero missed/no_coverage) to verify exit 3 stdout JSON.
    let ws3_pure = tempfile::tempdir().unwrap();
    seed_pkg(
        ws3_pure.path(),
        "parity_exit3_pure",
        r#"pub fn ready() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::ready;
    use std::time::Duration;

    #[test]
    fn guard() {
        while !ready() {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
"#,
    );
    let out3_pure = turtles_bin()
        .current_dir(ws3_pure.path())
        .args([
            "run",
            "--timeout-multiplier",
            "1",
            "--format",
            "json",
            "--output-dir",
            "target/turtles/exit3-pure",
        ])
        .output()
        .expect("run pure exit 3");
    assert_eq!(out3_pure.status.code(), Some(ExitCode::Timeout.as_i32()));
    let json3_pure: JsonValue = serde_json::from_slice(&out3_pure.stdout).unwrap();
    assert_eq!(json3_pure["schema_version"], REPORT_SCHEMA_VERSION);
    assert_eq!(json3_pure["score_formula"], DEFAULT_SCORE_FORMULA);
    assert_eq!(json3_pure["mutation_score"], 0.0);
    assert_eq!(json3_pure["killed_including_timeout"], 100.0);
    assert_explicit_null_field(&json3_pure, "caught_over_tested");

    // Sharded merge preserves exact v3 score parity metrics.
    for shard in ["1/2", "2/2"] {
        let out_dir = format!("target/turtles/shard-{}", &shard[..1]);
        let shard_out = turtles_bin()
            .current_dir(ws3.path())
            .args([
                "run",
                "--timeout-multiplier",
                "1",
                "--shard",
                shard,
                "--output-dir",
                &out_dir,
            ])
            .output()
            .unwrap();
        assert!(matches!(shard_out.status.code(), Some(0 | 2 | 3)));
    }
    let merge_out = turtles_bin()
        .current_dir(ws3.path())
        .args([
            "merge",
            "--input",
            "target/turtles/shard-1",
            "--input",
            "target/turtles/shard-2",
            "--output-dir",
            "target/turtles/merged",
            "--format",
            "json",
        ])
        .output()
        .expect("merge shards");
    assert_eq!(
        merge_out.status.code(),
        Some(ExitCode::MissedMutant.as_i32())
    );
    let merged = read_report_json(merge_out.stdout.as_slice()).unwrap();
    assert_eq!(merged.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(merged.score_formula, DEFAULT_SCORE_FORMULA);
    assert_eq!(merged.mutation_score, rep3.mutation_score);
    assert_eq!(
        merged.killed_including_timeout,
        rep3.killed_including_timeout
    );
    assert_eq!(merged.caught_over_tested, rep3.caught_over_tested);

    // Incompatible v2 shard fails closed (exit 1) with zero output created.
    let mut v2_shard_json: JsonValue = serde_json::from_str(
        &fs::read_to_string(ws3.path().join("target/turtles/shard-1/report.json")).unwrap(),
    )
    .unwrap();
    v2_shard_json["schema_version"] = serde_json::json!(2);
    write_file(
        &ws3.path().join("target/turtles/v2-shard/report.json"),
        &serde_json::to_string_pretty(&v2_shard_json).unwrap(),
    );
    fs::copy(
        ws3.path().join("target/turtles/shard-1/outcomes.jsonl"),
        ws3.path().join("target/turtles/v2-shard/outcomes.jsonl"),
    )
    .unwrap();
    let bad_merge = turtles_bin()
        .current_dir(ws3.path())
        .args([
            "merge",
            "--input",
            "target/turtles/v2-shard",
            "--input",
            "target/turtles/shard-2",
            "--output-dir",
            "target/turtles/v2-merged-abort",
        ])
        .output()
        .expect("merge incompatible v2 shard");
    assert_eq!(
        bad_merge.status.code(),
        Some(ExitCode::InternalOrUsageError.as_i32())
    );
    assert!(
        !ws3.path().join("target/turtles/v2-merged-abort").exists(),
        "incompatible v2 shard merge must fail closed without creating output"
    );

    // E. Exit 4 (baseline failure): explicit JSON null on all 3 score fields.
    let ws4 = tempfile::tempdir().unwrap();
    seed_pkg(
        ws4.path(),
        "parity_exit4",
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn failing_baseline() {
        assert_eq!(super::add(1, 2), 99);
    }
}
"#,
    );
    let out4 = turtles_bin()
        .current_dir(ws4.path())
        .args([
            "run",
            "--format",
            "json",
            "--output-dir",
            "target/turtles/exit4",
        ])
        .output()
        .expect("run exit 4");
    assert_eq!(out4.status.code(), Some(ExitCode::BaselineFailure.as_i32()));
    let json4: JsonValue = serde_json::from_slice(&out4.stdout).unwrap();
    assert_eq!(json4["schema_version"], REPORT_SCHEMA_VERSION);
    assert_eq!(json4["score_formula"], DEFAULT_SCORE_FORMULA);
    assert_explicit_null_field(&json4, "mutation_score");
    assert_explicit_null_field(&json4, "killed_including_timeout");
    assert_explicit_null_field(&json4, "caught_over_tested");
}
