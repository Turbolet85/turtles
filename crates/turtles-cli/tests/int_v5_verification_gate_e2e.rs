#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;

use common::{
    assert_clean_bounded_baseline_stderr, assert_clean_single_line_stderr, cargo_turtles_bin,
    hash_tree_blake3_excluding_outputs, load_v2_validator, parse_diagnostics_stream,
    sum_metric_counter, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{
    DEFAULT_SCORE_FORMULA, DryRunPreview, ExitCode, GateStatus, OUTCOME_SCHEMA_VERSION,
    OutcomeRecord, REPORT_SCHEMA_VERSION, RunReport, ScoreThreshold,
};
use turtles_rewrite::SKIP_RULE_VERSION;

fn seed_mixed_gate_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "gate_demo"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"// Header comment for empty-diff targeting
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn sub(a: i32, b: i32) -> i32 {
    a - b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kills_add() {
        assert_eq!(add(2, 3), 5);
        assert_eq!(add(10, 4), 14);
    }

    #[test]
    fn covers_sub_weakly() {
        let _ = sub(2, 1);
    }
}
"#,
    );
}

fn find_otlp_span<'a>(records: &'a [JsonValue], name: &str) -> Option<&'a JsonValue> {
    records
        .iter()
        .flat_map(|r| {
            r.get("resourceSpans")
                .and_then(JsonValue::as_array)
                .into_iter()
                .flatten()
        })
        .flat_map(|rs| {
            rs.get("scopeSpans")
                .and_then(JsonValue::as_array)
                .into_iter()
                .flatten()
        })
        .flat_map(|ss| {
            ss.get("spans")
                .and_then(JsonValue::as_array)
                .into_iter()
                .flatten()
        })
        .find(|sp| sp.get("name").and_then(JsonValue::as_str) == Some(name))
}

fn span_attr<'a>(span: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    span.get("attributes")
        .and_then(JsonValue::as_array)?
        .iter()
        .find(|a| a.get("key").and_then(JsonValue::as_str) == Some(key))
        .and_then(|a| a.get("value"))
}

fn assert_outcomes_strictly_pure(path: &Path) -> Vec<OutcomeRecord> {
    let raw = fs::read_to_string(path).expect("read outcomes.jsonl");
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        assert!(
            line.len() <= turtles_model::MAX_NDJSON_LINE_BYTES,
            "outcomes.jsonl v4 line exceeded 64 KiB: {}",
            line.len()
        );
        let val: JsonValue = serde_json::from_str(line).expect("outcome line valid JSON");
        let obj = val.as_object().expect("outcome JSON object");
        let record_type = obj
            .get("record_type")
            .and_then(JsonValue::as_str)
            .expect("v4 outcomes.jsonl line must have record_type");
        assert!(
            matches!(record_type, "test_table" | "outcome"),
            "unexpected record_type: {record_type}"
        );
        assert_eq!(
            obj.get("schema_version").and_then(JsonValue::as_u64),
            Some(u64::from(OUTCOME_SCHEMA_VERSION))
        );
        for forbidden in [
            "trace_id",
            "span_id",
            "run_id",
            "worker_id",
            "level",
            "target",
        ] {
            assert!(
                !obj.contains_key(forbidden),
                "outcomes.jsonl must not contain observability key {forbidden}: {line}"
            );
        }
        let _ = turtles_model::OutcomeFileLine::from_json_line(line.as_bytes())
            .expect("valid v4 OutcomeFileLine");
    }
    turtles_report::read_outcomes_jsonl(raw.as_bytes()).expect("valid v4 outcomes.jsonl")
}

#[test]
fn v5_14_dual_cli_min_score_full_config_override_warm_cache_and_preview_zero_write() {
    // 1. Zero-write preview check on a pristine workspace (both binaries).
    let preview_ws = tempfile::tempdir().unwrap();
    seed_mixed_gate_workspace(preview_ws.path());
    let before_preview_tree = hash_tree_blake3_excluding_outputs(preview_ws.path());

    let list_out = turtles_bin()
        .current_dir(preview_ws.path())
        .args(["run", "--list", "--min-score", "75"])
        .output()
        .unwrap();
    assert_eq!(list_out.status.code(), Some(0));
    let list_stdout = std::str::from_utf8(&list_out.stdout).unwrap();
    assert!(
        list_stdout.contains("min_score=75"),
        "expected min_score=75 in human preview: {list_stdout}"
    );
    assert!(!preview_ws.path().join("target").exists());
    assert!(!preview_ws.path().join(".turtles").exists());

    let dry_run_out = cargo_turtles_bin()
        .current_dir(preview_ws.path())
        .args([
            "turtles",
            "run",
            "--dry-run",
            "--min-score",
            "75",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(dry_run_out.status.code(), Some(0));
    let preview = DryRunPreview::from_json_reader(&dry_run_out.stdout[..]).unwrap();
    assert_eq!(
        preview.scope.min_score,
        Some(ScoreThreshold::try_from(75.0).unwrap())
    );
    assert!(!preview_ws.path().join("target").exists());
    assert!(!preview_ws.path().join(".turtles").exists());
    assert_eq!(
        hash_tree_blake3_excluding_outputs(preview_ws.path()),
        before_preview_tree
    );

    // 2. Full runs, .turtles.toml parity, CLI override in both directions, and warm cache v7 reuse.
    let ws = tempfile::tempdir().unwrap();
    seed_mixed_gate_workspace(ws.path());

    // (a) No --min-score -> existing exit 2 on survivor, verification_gate == None.
    let run_no_gate = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "arithmetic",
            "--output-dir",
            "out/no_gate",
        ])
        .output()
        .unwrap();
    assert_eq!(run_no_gate.status.code(), Some(2));
    assert!(run_no_gate.stdout.is_empty());
    let report_no_gate = RunReport::from_json_reader(
        fs::File::open(ws.path().join("out/no_gate/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(report_no_gate.exit_code, ExitCode::MissedMutant);
    assert_eq!(report_no_gate.scope.min_score, None);
    assert_eq!(report_no_gate.verification_gate, None);
    let score = report_no_gate
        .mutation_score
        .expect("non-zero viable score");
    assert!(
        score > 20.0 && score < 95.0,
        "expected intermediate mutation score, got {score}"
    );

    // (b) .turtles.toml min_score = 20.0 -> passes (exit 0, Passed) with 0 verdict cache misses!
    write_file(
        &ws.path().join(".turtles.toml"),
        "schema_version = 1\nmin_score = 20.0\n",
    );
    let run_cfg_pass = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "arithmetic",
            "--output-dir",
            "out/cfg_pass",
        ])
        .output()
        .unwrap();
    assert_eq!(run_cfg_pass.status.code(), Some(0));
    assert!(run_cfg_pass.stdout.is_empty());
    let report_cfg_pass = RunReport::from_json_reader(
        fs::File::open(ws.path().join("out/cfg_pass/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(report_cfg_pass.exit_code, ExitCode::Success);
    assert_eq!(
        report_cfg_pass.scope.min_score,
        Some(ScoreThreshold::try_from(20.0).unwrap())
    );
    let gate_cfg_pass = report_cfg_pass
        .verification_gate
        .expect("verification gate");
    assert_eq!(gate_cfg_pass.status, GateStatus::Passed);
    assert_eq!(gate_cfg_pass.actual_score, Some(score));

    let diag_cfg_pass = parse_diagnostics_stream(&ws.path().join("out/cfg_pass/diagnostics.jsonl"));
    assert_eq!(
        sum_metric_counter(
            &diag_cfg_pass,
            "turtles.cache.verdicts_total",
            Some(("result", "miss"))
        ),
        0,
        "changing only min_score must incur 0 cache misses"
    );
    assert!(
        sum_metric_counter(
            &diag_cfg_pass,
            "turtles.cache.verdicts_total",
            Some(("result", "hit"))
        ) > 0
    );

    // (c) CLI --min-score 95.0 overrides .turtles.toml (20.0 -> 95.0) via cargo-turtles -> exit 2 (Failed), 0 cache misses.
    let run_cli_fail = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--operators",
            "arithmetic",
            "--min-score",
            "95.0",
            "--output-dir",
            "out/cli_override_fail",
        ])
        .output()
        .unwrap();
    assert_eq!(run_cli_fail.status.code(), Some(2));
    assert!(run_cli_fail.stdout.is_empty());
    let report_cli_fail = RunReport::from_json_reader(
        fs::File::open(ws.path().join("out/cli_override_fail/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(report_cli_fail.exit_code, ExitCode::MissedMutant);
    let gate_cli_fail = report_cli_fail
        .verification_gate
        .expect("verification gate");
    assert_eq!(
        gate_cli_fail.min_score,
        ScoreThreshold::try_from(95.0).unwrap()
    );
    assert_eq!(gate_cli_fail.status, GateStatus::Failed);
    let diag_cli_fail =
        parse_diagnostics_stream(&ws.path().join("out/cli_override_fail/diagnostics.jsonl"));
    assert_eq!(
        sum_metric_counter(
            &diag_cli_fail,
            "turtles.cache.verdicts_total",
            Some(("result", "miss"))
        ),
        0
    );

    // (d) .turtles.toml min_score = 95.0 -> cargo-turtles fails (exit 2), then turtles --min-score 20.0 overrides to pass (exit 0).
    write_file(
        &ws.path().join(".turtles.toml"),
        "schema_version = 1\nmin_score = 95.0\n",
    );
    let run_cfg_fail = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--operators",
            "arithmetic",
            "--output-dir",
            "out/cfg_fail",
        ])
        .output()
        .unwrap();
    assert_eq!(run_cfg_fail.status.code(), Some(2));
    let report_cfg_fail = RunReport::from_json_reader(
        fs::File::open(ws.path().join("out/cfg_fail/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        report_cfg_fail.verification_gate.unwrap().status,
        GateStatus::Failed
    );

    let run_cli_pass = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "arithmetic",
            "--min-score",
            "20.0",
            "--output-dir",
            "out/cli_override_pass",
        ])
        .output()
        .unwrap();
    assert_eq!(run_cli_pass.status.code(), Some(0));
    let report_cli_pass = RunReport::from_json_reader(
        fs::File::open(ws.path().join("out/cli_override_pass/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        report_cli_pass.verification_gate.unwrap().status,
        GateStatus::Passed
    );
    let diag_cli_pass =
        parse_diagnostics_stream(&ws.path().join("out/cli_override_pass/diagnostics.jsonl"));
    assert_eq!(
        sum_metric_counter(
            &diag_cli_pass,
            "turtles.cache.verdicts_total",
            Some(("result", "miss"))
        ),
        0
    );
}

#[test]
fn v5_14_in_diff_file_stdin_empty_vacuous_and_exit_precedence_matrix() {
    // 1. --in-diff <file>, --in-diff - (stdin), and empty-diff vacuous (exit 0, Vacuous).
    let diff_ws = tempfile::tempdir().unwrap();
    seed_mixed_gate_workspace(diff_ws.path());

    let add_diff = "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -2,3 +2,3 @@
 pub fn add(a: i32, b: i32) -> i32 {
-    a + b
+    a + b
 }
";
    write_file(&diff_ws.path().join("changes.diff"), add_diff);

    let in_diff_file = turtles_bin()
        .current_dir(diff_ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "arithmetic",
            "--in-diff",
            "changes.diff",
            "--min-score",
            "90",
            "--output-dir",
            "out/diff_file",
        ])
        .output()
        .unwrap();
    assert_eq!(in_diff_file.status.code(), Some(0));
    let rep_diff_file = RunReport::from_json_reader(
        fs::File::open(diff_ws.path().join("out/diff_file/report.json")).unwrap(),
    )
    .unwrap();
    let gate_diff_file = rep_diff_file.verification_gate.expect("diff file gate");
    assert_eq!(gate_diff_file.status, GateStatus::Passed);
    assert_eq!(gate_diff_file.actual_score, Some(100.0));

    let in_diff_stdin = cargo_turtles_bin()
        .current_dir(diff_ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--operators",
            "arithmetic",
            "--in-diff",
            "-",
            "--min-score",
            "90",
            "--output-dir",
            "out/diff_stdin",
        ])
        .write_stdin(add_diff)
        .output()
        .unwrap();
    assert_eq!(in_diff_stdin.status.code(), Some(0));
    let rep_diff_stdin = RunReport::from_json_reader(
        fs::File::open(diff_ws.path().join("out/diff_stdin/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        rep_diff_stdin.verification_gate.unwrap().status,
        GateStatus::Passed
    );

    let comment_only_diff = "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,1 +1,1 @@
-// old header
+// Header comment for empty-diff targeting
";
    write_file(&diff_ws.path().join("empty.diff"), comment_only_diff);
    let vacuous_out = turtles_bin()
        .current_dir(diff_ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "arithmetic",
            "--in-diff",
            "empty.diff",
            "--min-score",
            "90",
            "--output-dir",
            "out/vacuous",
        ])
        .output()
        .unwrap();
    assert_eq!(vacuous_out.status.code(), Some(0));
    let rep_vacuous = RunReport::from_json_reader(
        fs::File::open(diff_ws.path().join("out/vacuous/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(rep_vacuous.exit_code, ExitCode::Success);
    assert_eq!(rep_vacuous.verdicts.scorable_total(), 0);
    let gate_vacuous = rep_vacuous.verification_gate.expect("vacuous gate");
    assert_eq!(gate_vacuous.status, GateStatus::Vacuous);
    assert_eq!(gate_vacuous.actual_score, None);

    // 2. Declined pre-splice exit 5 with --min-score (5 > 2, GateStatus::NotEvaluated + run_declined telemetry).
    let declined_out = turtles_bin()
        .current_dir(diff_ws.path())
        .args([
            "run",
            "--operators",
            "arithmetic",
            "--max-mutants",
            "1",
            "--min-score",
            "50",
            "--output-dir",
            "out/declined",
        ])
        .output()
        .unwrap();
    assert_eq!(declined_out.status.code(), Some(5));
    let rep_declined = RunReport::from_json_reader(
        fs::File::open(diff_ws.path().join("out/declined/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(rep_declined.exit_code, ExitCode::Declined);
    let gate_declined = rep_declined.verification_gate.expect("declined gate");
    assert_eq!(gate_declined.status, GateStatus::NotEvaluated);
    assert_eq!(
        gate_declined.min_score,
        ScoreThreshold::try_from(50.0).unwrap()
    );
    let diag_declined =
        parse_diagnostics_stream(&diff_ws.path().join("out/declined/diagnostics.jsonl"));
    let declined_log = diag_declined
        .iter()
        .find(|r| r["fields"]["stage"] == "run_declined")
        .expect("run_declined log");
    assert_eq!(declined_log["fields"]["scope.min_score"], 50.0);
    assert_eq!(declined_log["fields"]["gate.min_score"], 50.0);
    assert_eq!(declined_log["fields"]["gate.status"], "not_evaluated");
    let declined_span = find_otlp_span(&diag_declined, "cli.run").expect("cli.run declined span");
    assert_eq!(
        span_attr(declined_span, "gate.status").and_then(|v| v["stringValue"].as_str()),
        Some("not_evaluated")
    );

    // 3. Timeout mutant with score >= --min-score -> exit 3 (GateStatus::Passed).
    let timeout_ws = tempfile::tempdir().unwrap();
    write_file(
        &timeout_ws.path().join("Cargo.toml"),
        r#"[package]
name = "timeout_demo"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &timeout_ws.path().join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn spin_if_true(flag: bool) -> u32 {
    let mut n = 0u32;
    while flag {
        n = n.wrapping_add(1);
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kills_add() {
        assert_eq!(add(2, 3), 5);
        assert_eq!(add(9, 4), 13);
    }

    #[test]
    fn skips_spin() {
        assert_eq!(spin_if_true(false), 0);
    }
}
"#,
    );
    let timeout_out = turtles_bin()
        .current_dir(timeout_ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "arithmetic,condition_negation",
            "--min-timeout-ms",
            "300",
            "--timeout-multiplier",
            "1.0",
            "--min-score",
            "50",
            "--output-dir",
            "out/timeout_pass",
        ])
        .output()
        .unwrap();
    assert_eq!(timeout_out.status.code(), Some(3));
    let rep_timeout = RunReport::from_json_reader(
        fs::File::open(timeout_ws.path().join("out/timeout_pass/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(rep_timeout.exit_code, ExitCode::Timeout);
    assert!(rep_timeout.verdicts.timeout >= 1);
    assert_eq!(rep_timeout.verdicts.missed, 0);
    let gate_timeout = rep_timeout.verification_gate.expect("timeout gate");
    assert_eq!(gate_timeout.status, GateStatus::Passed);

    // 4. Baseline failure exit 4 with --min-score (4 > 2, GateStatus::NotEvaluated, clean stderr, OTLP span attributes).
    let baseline_ws = tempfile::tempdir().unwrap();
    write_file(
        &baseline_ws.path().join("Cargo.toml"),
        r#"[package]
name = "broken_base"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &baseline_ws.path().join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn always_fails() {
        assert_eq!(1, 2);
    }
}
"#,
    );
    let base_out = turtles_bin()
        .current_dir(baseline_ws.path())
        .args([
            "run",
            "--operators",
            "arithmetic",
            "--min-score",
            "50",
            "--output-dir",
            "out/baseline_fail",
        ])
        .output()
        .unwrap();
    assert_eq!(base_out.status.code(), Some(4));
    assert!(base_out.stdout.is_empty());
    assert_clean_bounded_baseline_stderr(&base_out.stderr);
    let base_stderr = std::str::from_utf8(&base_out.stderr).unwrap();
    assert!(
        !base_stderr.contains("WARN"),
        "baseline failure must not emit extra WARN stderr lines: {base_stderr:?}"
    );
    let rep_base = RunReport::from_json_reader(
        fs::File::open(baseline_ws.path().join("out/baseline_fail/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(rep_base.exit_code, ExitCode::BaselineFailure);
    let gate_base = rep_base.verification_gate.expect("baseline gate");
    assert_eq!(gate_base.status, GateStatus::NotEvaluated);
    assert_eq!(gate_base.min_score, ScoreThreshold::try_from(50.0).unwrap());

    let diag_base = parse_diagnostics_stream(
        &baseline_ws
            .path()
            .join("out/baseline_fail/diagnostics.jsonl"),
    );
    let base_span = find_otlp_span(&diag_base, "cli.run").expect("cli.run baseline span");
    assert_eq!(
        span_attr(base_span, "scope.min_score").and_then(|v| v["doubleValue"].as_f64()),
        Some(50.0)
    );
    assert_eq!(
        span_attr(base_span, "gate.min_score").and_then(|v| v["doubleValue"].as_f64()),
        Some(50.0)
    );
    assert_eq!(
        span_attr(base_span, "gate.status").and_then(|v| v["stringValue"].as_str()),
        Some("not_evaluated")
    );
}

#[test]
fn v5_15_sharded_merge_stryker_export_outcome_purity_and_gate_telemetry() {
    let ws = tempfile::tempdir().unwrap();
    seed_mixed_gate_workspace(ws.path());

    // Run shards 1/2 and 2/2 with matching --min-score 40.
    for (idx, out_dir) in [("1/2", "out/s1"), ("2/2", "out/s2")] {
        let out = turtles_bin()
            .current_dir(ws.path())
            .args([
                "run",
                "--operators",
                "arithmetic",
                "--shard",
                idx,
                "--min-score",
                "40",
                "--output-dir",
                out_dir,
            ])
            .output()
            .unwrap();
        assert!(
            matches!(out.status.code(), Some(0) | Some(2)),
            "shard {idx} unexpected exit {:?}",
            out.status.code()
        );
        assert!(out.stdout.is_empty());
    }

    // Merge shards with --export-v2 and verify self-describing v4 report + offline Stryker v2.0 schema.
    let merge_out = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "merge",
            "--input",
            "out/s1",
            "--input",
            "out/s2",
            "--output-dir",
            "out/merged",
            "--export-v2",
            "exports/stryker-v2.json",
            "--workspace-root",
            ws.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(merge_out.status.code(), Some(0));
    assert!(merge_out.stdout.is_empty());

    let merged_report = RunReport::from_json_reader(
        fs::File::open(ws.path().join("out/merged/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(merged_report.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(merged_report.score_formula, DEFAULT_SCORE_FORMULA);
    assert!(merged_report.operator_set_digest.is_some());
    assert_eq!(merged_report.skip_rule_version, Some(SKIP_RULE_VERSION));
    assert!(merged_report.mutation_score.is_some());
    assert!(merged_report.killed_including_timeout.is_some());
    assert!(merged_report.caught_over_tested.is_some());
    assert_eq!(merged_report.const_fallback.const_fns_stripped, 0);
    assert!(merged_report.weak_mutation.enabled);
    let merged_gate = merged_report
        .verification_gate
        .expect("merged verification gate");
    assert_eq!(
        merged_gate.min_score,
        ScoreThreshold::try_from(40.0).unwrap()
    );
    assert_eq!(merged_gate.status, GateStatus::Passed);
    assert_eq!(merged_gate.actual_score, merged_report.mutation_score);

    // Offline Stryker v2.0 schema validation (zero network I/O).
    let validator = load_v2_validator();
    let v2_raw = fs::read_to_string(ws.path().join("exports/stryker-v2.json")).unwrap();
    let v2_val: JsonValue = serde_json::from_str(&v2_raw).unwrap();
    if let Err(err) = validator.validate(&v2_val) {
        panic!("merged --export-v2 failed offline Stryker v2.0 schema validation: {err}");
    }
    assert_eq!(v2_val["config"]["turtles_report_schema_version"], 4);
    assert_eq!(v2_val["config"]["verification_gate"]["status"], "passed");

    // Verify outcomes.jsonl v3 purity across shards and merged output.
    let s1_outcomes = assert_outcomes_strictly_pure(&ws.path().join("out/s1/outcomes.jsonl"));
    let s2_outcomes = assert_outcomes_strictly_pure(&ws.path().join("out/s2/outcomes.jsonl"));
    let merged_outcomes =
        assert_outcomes_strictly_pure(&ws.path().join("out/merged/outcomes.jsonl"));
    assert_eq!(merged_outcomes.len(), s1_outcomes.len() + s2_outcomes.len());

    // Verify allowlisted gate telemetry across cli.run and cli.merge in diagnostics.jsonl.
    let s1_diag = parse_diagnostics_stream(&ws.path().join("out/s1/diagnostics.jsonl"));
    let s1_init = s1_diag
        .iter()
        .find(|r| r["fields"]["stage"] == "stage1_initialized")
        .expect("s1 stage1_initialized");
    assert_eq!(s1_init["fields"]["scope.min_score"], 40.0);
    let s1_done = s1_diag
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("s1 mutant_execution_completed");
    assert_eq!(s1_done["fields"]["scope.min_score"], 40.0);
    assert_eq!(s1_done["fields"]["gate.min_score"], 40.0);
    assert!(s1_done["fields"].get("gate.status").is_some());
    let s1_span = find_otlp_span(&s1_diag, "cli.run").expect("s1 cli.run span");
    assert_eq!(
        span_attr(s1_span, "scope.min_score").and_then(|v| v["doubleValue"].as_f64()),
        Some(40.0)
    );
    assert_eq!(
        span_attr(s1_span, "gate.min_score").and_then(|v| v["doubleValue"].as_f64()),
        Some(40.0)
    );

    let merge_diag = parse_diagnostics_stream(&ws.path().join("out/merged/diagnostics.jsonl"));
    let merge_done = merge_diag
        .iter()
        .find(|r| r["fields"]["stage"] == "merge_completed")
        .expect("merge_completed log");
    assert_eq!(merge_done["fields"]["scope.min_score"], 40.0);
    assert_eq!(merge_done["fields"]["gate.min_score"], 40.0);
    assert_eq!(
        merge_done["fields"]["gate.actual_score"].as_f64(),
        merged_report.mutation_score
    );
    assert_eq!(merge_done["fields"]["gate.status"], "passed");
    let merge_span = find_otlp_span(&merge_diag, "cli.merge").expect("cli.merge span");
    assert_eq!(
        span_attr(merge_span, "scope.min_score").and_then(|v| v["doubleValue"].as_f64()),
        Some(40.0)
    );
    assert_eq!(
        span_attr(merge_span, "gate.min_score").and_then(|v| v["doubleValue"].as_f64()),
        Some(40.0)
    );
    assert_eq!(
        span_attr(merge_span, "gate.status").and_then(|v| v["stringValue"].as_str()),
        Some("passed")
    );

    // Cross-shard --min-score mismatch aborts exit 1 with zero output created.
    let s2_diff = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "arithmetic",
            "--shard",
            "2/2",
            "--min-score",
            "90",
            "--output-dir",
            "out/s2_mismatch",
        ])
        .output()
        .unwrap();
    assert!(matches!(s2_diff.status.code(), Some(0) | Some(2)));

    let mismatch_merge = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "merge",
            "--input",
            "out/s1",
            "--input",
            "out/s2_mismatch",
            "--output-dir",
            "out/should_not_exist",
        ])
        .output()
        .unwrap();
    assert_eq!(mismatch_merge.status.code(), Some(1));
    assert!(mismatch_merge.stdout.is_empty());
    assert_clean_single_line_stderr(&mismatch_merge.stderr);
    assert!(!ws.path().join("out/should_not_exist").exists());
}
