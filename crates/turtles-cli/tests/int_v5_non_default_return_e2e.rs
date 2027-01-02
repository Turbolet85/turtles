//! End-to-end dual-CLI (`turtles` and `cargo-turtles`) integration suite for
//! `non_default_return` skip classification, zero `unviable` double-counting,
//! closed-enum OTel telemetry, `SKIP_RULE_VERSION` (`9 -> 10`) series break and
//! warm-cache isolation, 2-shard merge parity/mismatch rejection, backward-compat
//! `report.v4` deserialization, and fail-closed user-body `Default` compile errors.

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;

use common::{
    cargo_turtles_bin, hash_tree_blake3_excluding_outputs, parse_diagnostics_stream,
    sum_metric_counter, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{
    ExitCode, Fingerprint, REPORT_SCHEMA_VERSION, RunReport, SCORE_SERIES_SCHEMA_VERSION,
    SchemaError, ScoreSeriesBreakReason, ScoreSeriesSnapshot, SkipCategory, Verdict,
};
use turtles_report::{read_outcomes_jsonl, read_report_json};
use turtles_rewrite::SKIP_RULE_VERSION;

fn seed_non_default_return_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "non_default_return_e2e"
version = "0.1.0"
edition = "2024"
"#,
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"#[derive(Debug, PartialEq, Eq)]
pub struct NoDefault(pub i32);

pub fn opt_no_def(x: i32) -> Option<NoDefault> {
    if x > 0 { Some(NoDefault(x + 1)) } else { None }
}

pub fn res_no_def(x: i32) -> Result<NoDefault, &'static str> {
    if x > 0 { Ok(NoDefault(x + 1)) } else { Err("neg") }
}

pub fn bare_no_def(x: i32) -> NoDefault {
    NoDefault(x + 1)
}

pub fn vec_no_def(x: i32) -> Vec<NoDefault> {
    vec![NoDefault(x + 1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_all_returns() {
        assert_eq!(opt_no_def(4), Some(NoDefault(5)));
        assert_eq!(opt_no_def(0), None);
        assert_eq!(res_no_def(4), Ok(NoDefault(5)));
        assert_eq!(res_no_def(0), Err("neg"));
        assert_eq!(bare_no_def(4), NoDefault(5));
        assert_eq!(vec_no_def(4), vec![NoDefault(5)]);
    }
}
"#,
    );
}

#[test]
fn dual_cli_classifies_result_and_option_non_default_return_without_unviable_double_count() {
    let ws = tempfile::tempdir().unwrap();
    seed_non_default_return_workspace(ws.path());
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    for (label, mut cmd, out_rel) in [
        ("turtles", turtles_bin(), "target/turtles/ndr-turtles"),
        (
            "cargo-turtles",
            cargo_turtles_bin(),
            "target/turtles/ndr-cargo",
        ),
    ] {
        let mut args = vec![];
        if label == "cargo-turtles" {
            args.push("turtles");
        }
        args.extend([
            "run",
            "--cache-dir",
            ".turtles/cache-fresh",
            "--output-dir",
            out_rel,
            "--jobs",
            "2",
        ]);
        if label == "cargo-turtles" {
            let cache_rel = ".turtles/cache-cargo";
            let run = cmd
                .current_dir(ws.path())
                .args([
                    "turtles",
                    "run",
                    "--cache-dir",
                    cache_rel,
                    "--output-dir",
                    out_rel,
                    "--jobs",
                    "2",
                ])
                .output()
                .expect("run cargo-turtles");
            assert_eq!(
                run.status.code(),
                Some(ExitCode::Success.as_i32()),
                "{label} stderr: {}",
                String::from_utf8_lossy(&run.stderr)
            );
        } else {
            let run = cmd
                .current_dir(ws.path())
                .args(args)
                .output()
                .expect("run turtles");
            assert_eq!(
                run.status.code(),
                Some(ExitCode::Success.as_i32()),
                "{label} stderr: {}",
                String::from_utf8_lossy(&run.stderr)
            );
        }

        let out_dir = ws.path().join(out_rel);
        let report =
            read_report_json(fs::File::open(out_dir.join("report.json")).unwrap()).unwrap();
        let outcomes =
            read_outcomes_jsonl(fs::read(out_dir.join("outcomes.jsonl")).unwrap().as_slice())
                .unwrap();

        assert_eq!(report.schema_version, REPORT_SCHEMA_VERSION);
        assert_eq!(report.schema_version, 4);
        assert_eq!(report.skip_rule_version, Some(SKIP_RULE_VERSION));
        assert_eq!(report.skip_rule_version, Some(10));
        assert_eq!(report.skips_by_category.non_default_return, 2);
        assert_eq!(
            report.skips_by_category.get(SkipCategory::NonDefaultReturn),
            2
        );
        assert_eq!(report.verdicts.unviable, 2);
        assert_eq!(report.verdicts.missed, 0);
        assert_eq!(report.verdicts.no_coverage, 0);

        // Zero Unviable outcome emitted for reclassified opt_no_def / res_no_def fn_value arms.
        assert!(!outcomes.iter().any(|o| {
            matches!(
                o.enclosing_item_path.as_deref(),
                Some("opt_no_def" | "res_no_def")
            ) && o.operator == "fn"
                && o.verdict == Verdict::Unviable
        }));
        // Sibling Option::None arm remains caught.
        assert!(outcomes.iter().any(|o| {
            o.enclosing_item_path.as_deref() == Some("opt_no_def")
                && o.operator == "fn"
                && o.replacement == "::core::option::Option::None"
                && o.verdict == Verdict::Caught
        }));
        // Non-Result/Option returns (bare_no_def + vec_no_def) stay strictly unviable.
        for fn_name in ["bare_no_def", "vec_no_def"] {
            assert!(
                outcomes.iter().any(|o| {
                    o.enclosing_item_path.as_deref() == Some(fn_name)
                        && o.operator == "fn"
                        && o.verdict == Verdict::Unviable
                }),
                "expected {fn_name} Default::default() arm to remain unviable"
            );
        }

        // OTel closed-enum counters match exactly with zero double-counting.
        let records = parse_diagnostics_stream(&out_dir.join("diagnostics.jsonl"));
        assert_eq!(
            sum_metric_counter(
                &records,
                "turtles.rewrite.skips_total",
                Some(("category", "non_default_return")),
            ),
            2
        );
        assert_eq!(
            sum_metric_counter(
                &records,
                "turtles.verdicts_total",
                Some(("status", "unviable")),
            ),
            2
        );
    }

    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);
}

#[test]
fn skip_rule_v9_to_v10_emits_series_break_and_invalidates_warm_cache() {
    let ws = tempfile::tempdir().unwrap();
    seed_non_default_return_workspace(ws.path());
    let cache_rel = ".turtles/cache-upgrade";

    let first = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--cache-dir",
            cache_rel,
            "--output-dir",
            "target/turtles/ndr-v10-first",
        ])
        .output()
        .unwrap();
    assert_eq!(
        first.status.code(),
        Some(ExitCode::Success.as_i32()),
        "stderr={}",
        String::from_utf8_lossy(&first.stderr)
    );

    // Downgrade persisted warm-*.json and score-series.json to simulate 0.5.3 (skip_rule_version = 9).
    let cache_abs = ws.path().join(cache_rel);
    let v1_dir = cache_abs.join("v1");
    let mut saw_warm = false;
    for entry in fs::read_dir(&v1_dir).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("warm-") && n.ends_with(".json"))
        {
            let mut warm_json: JsonValue =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            warm_json["skip_rule_version"] = JsonValue::from(9_u32);
            fs::write(&path, serde_json::to_vec(&warm_json).unwrap()).unwrap();
            saw_warm = true;
        }
    }
    assert!(saw_warm, "expected warm-*.json snapshot in cache dir");

    let series_path = cache_abs.join("score-series.json");
    let current_series =
        ScoreSeriesSnapshot::from_json_reader(fs::read(&series_path).unwrap().as_slice()).unwrap();
    let prior_v9 = ScoreSeriesSnapshot {
        schema_version: SCORE_SERIES_SCHEMA_VERSION,
        report_schema_version: 4,
        skip_rule_version: 9,
        allow_unsafe: false,
        operator_pairs: current_series.operator_pairs,
        series_id: Fingerprint::try_from("9".repeat(64)).unwrap(),
    };
    fs::write(&series_path, prior_v9.to_json_pretty().unwrap()).unwrap();

    let upgrade = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--cache-dir",
            cache_rel,
            "--output-dir",
            "target/turtles/ndr-v10-upgrade",
        ])
        .output()
        .unwrap();
    assert_eq!(
        upgrade.status.code(),
        Some(ExitCode::Success.as_i32()),
        "stderr={}",
        String::from_utf8_lossy(&upgrade.stderr)
    );

    let report = read_report_json(
        fs::File::open(ws.path().join("target/turtles/ndr-v10-upgrade/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(report.schema_version, 4);
    assert_eq!(report.skip_rule_version, Some(10));
    assert_eq!(report.skips_by_category.non_default_return, 2);
    let brk = report
        .score_series_break
        .expect("9 -> 10 transition must emit ScoreSeriesBreak");
    assert_eq!(brk.reasons, vec![ScoreSeriesBreakReason::SkipRuleChanged]);
}

#[test]
fn two_shard_merge_preserves_non_default_return_and_rejects_mismatch() {
    let ws = tempfile::tempdir().unwrap();
    seed_non_default_return_workspace(ws.path());

    for shard in ["1/2", "2/2"] {
        let idx = &shard[..1];
        let out_rel = format!("target/turtles/ndr-shard-{idx}");
        let res = turtles_bin()
            .current_dir(ws.path())
            .args([
                "run",
                "--shard",
                shard,
                "--cache-dir",
                ".turtles/cache-shard",
                "--output-dir",
                &out_rel,
            ])
            .output()
            .unwrap();
        assert_eq!(
            res.status.code(),
            Some(ExitCode::Success.as_i32()),
            "shard {shard} stderr={}",
            String::from_utf8_lossy(&res.stderr)
        );
    }

    let merge_ok = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/turtles/ndr-shard-1",
            "--input",
            "target/turtles/ndr-shard-2",
            "--output-dir",
            "target/turtles/ndr-merged-ok",
        ])
        .output()
        .unwrap();
    assert_eq!(
        merge_ok.status.code(),
        Some(ExitCode::Success.as_i32()),
        "merge ok stderr={}",
        String::from_utf8_lossy(&merge_ok.stderr)
    );
    let merged_rep = read_report_json(
        fs::File::open(ws.path().join("target/turtles/ndr-merged-ok/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(merged_rep.skips_by_category.non_default_return, 2);
    assert_eq!(merged_rep.verdicts.unviable, 2);

    // Tamper shard 2 skips_by_category.non_default_return -> merge must fail closed (exit 1).
    let s2_path = ws.path().join("target/turtles/ndr-shard-2/report.json");
    let mut s2_json: JsonValue = serde_json::from_slice(&fs::read(&s2_path).unwrap()).unwrap();
    s2_json["skips_by_category"]["non_default_return"] = JsonValue::from(99_u64);
    fs::write(&s2_path, serde_json::to_vec(&s2_json).unwrap()).unwrap();

    let merge_bad = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/turtles/ndr-shard-1",
            "--input",
            "target/turtles/ndr-shard-2",
            "--output-dir",
            "target/turtles/ndr-merged-bad",
        ])
        .output()
        .unwrap();
    assert_eq!(
        merge_bad.status.code(),
        Some(ExitCode::InternalOrUsageError.as_i32()),
        "expected fail-closed exit 1 on non_default_return mismatch"
    );
    assert!(!ws.path().join("target/turtles/ndr-merged-bad").exists());
}

#[test]
fn report_v4_omitting_non_default_return_deserializes_cleanly_and_rejects_unknown_fields() {
    let legacy_053_v4 = r#"{
        "schema_version": 4,
        "generated_at": "2026-12-20T00:00:00Z",
        "execution_mode": "single_build_schemata",
        "exit_code": 0,
        "baseline": {
            "ready": true,
            "passed": true,
            "tests_total": 1,
            "failed_tests": [],
            "excluded_flaky_tests": [],
            "duration_ms": 5
        },
        "scope": {
            "mode": "single_build_schemata",
            "shard": null,
            "shard_viable_total": null,
            "shard_set_digest": null,
            "packages": ["demo"],
            "diff_scoped": false
        },
        "verdicts": {
            "caught": 1, "missed": 0, "no_coverage": 0,
            "timeout": 0, "unviable": 0, "equivalent": 0, "declined": 0
        },
        "total": 1,
        "score_formula": "caught / viable",
        "mutation_score": 100.0,
        "killed_including_timeout": 100.0,
        "caught_over_tested": 100.0,
        "skips_by_category": {
            "const_context": 0, "array_length": 0, "pattern": 0, "match_guard": 0,
            "unsafe_block": 0, "macro_invocation": 0, "non_switchable_operator": 0,
            "disjoint_bitflag": 0, "inactive_cfg": 0, "fn_value_excluded": 0
        },
        "excluded_targets": {
            "proc_macro": 0, "custom_build": 0, "test": 0,
            "example": 0, "bench": 0, "inline_test_items": 0
        },
        "score_series_break": null,
        "declined_reason": null,
        "equivalent_ids": []
    }"#;
    let parsed = RunReport::from_json_reader(legacy_053_v4.as_bytes()).unwrap();
    assert_eq!(parsed.schema_version, 4);
    assert_eq!(parsed.skips_by_category.non_default_return, 0);

    let with_unknown = legacy_053_v4.replacen(
        "\"fn_value_excluded\": 0",
        "\"fn_value_excluded\": 0, \"unexpected_skip\": 1",
        1,
    );
    assert!(matches!(
        RunReport::from_json_reader(with_unknown.as_bytes()),
        Err(SchemaError::ParseFailed { .. })
    ));
}

#[test]
fn genuine_user_body_default_e0277_still_fails_closed_exit_1() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        r#"[package]
name = "broken_default_user_e2e"
version = "0.1.0"
edition = "2024"
"#,
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"pub struct NoDefault;

pub fn broken_opt(x: i32) -> Option<NoDefault> {
    let _bad: NoDefault = Default::default();
    if x > 0 { Some(NoDefault) } else { None }
}
"#,
    );

    let res = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--cache-dir",
            ".turtles/cache-broken",
            "--output-dir",
            "target/turtles/ndr-broken",
        ])
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(ExitCode::InternalOrUsageError.as_i32()),
        "genuine user-body Default E0277 must fail closed with exit 1; stderr={}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert!(res.stdout.is_empty());
}
