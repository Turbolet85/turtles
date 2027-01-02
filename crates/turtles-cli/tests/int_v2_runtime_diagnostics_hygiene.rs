mod common;

use std::fs;
use std::path::Path;

use common::{
    assert_clean_bounded_baseline_stderr, cargo_turtles_bin, load_v2_validator,
    parse_diagnostics_jsonl, snapshot_tree_blake3, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{
    DEFAULT_MAX_DIAGNOSTIC_BYTES, DryRunPreview, ExitCode, MAX_ENCLOSING_ITEM_PATH_BYTES,
    MAX_SOURCE_SNIPPET_BYTES, Verdict,
};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn collect_span_names(records: &[JsonValue]) -> Vec<String> {
    let mut names = Vec::new();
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
                        names.push(name.to_owned());
                    }
                }
            }
        }
    }
    names
}

fn seed_pkg(root: &Path, name: &str, lib_rs: &str) {
    write_file(
        &root.join("Cargo.toml"),
        &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
    );
    write_file(&root.join("src/lib.rs"), lib_rs);
}

#[test]
fn e2e_disjoint_bitflags_exact_operator_spans_snippets_and_computed_report_v2() {
    let ws = tempfile::tempdir().unwrap();
    let lib_src = r#"pub fn disjoint_flags() -> u32 {
    0x01u32 | 0x02u32
}

pub fn overlap_flags() -> u32 {
    0b11u32 | 0b01u32
}

pub fn dynamic_flags(x: u32) -> u32 {
    x | 1u32
}

pub fn assign_flags(mut x: u32) -> u32 {
    x |= 0x02u32;
    x
}

pub fn chained_unicode(a: i32, b: i32, c: i32) -> i32 {
    let café = a + b - c;
    café
}

pub fn multiline_add(a: i32, b: i32) -> i32 {
    a
        + b
}

pub fn uncovered_sub(a: i32, b: i32) -> i32 {
    a - b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_all_covered_functions() {
        assert_eq!(disjoint_flags(), 3);
        assert_eq!(overlap_flags(), 3);
        assert_eq!(dynamic_flags(0), 1);
        assert_eq!(dynamic_flags(1), 1);
        assert_eq!(assign_flags(1), 3);
        assert_eq!(chained_unicode(10, 4, 3), 11);
        assert_eq!(multiline_add(5, 6), 11);
    }
}
"#;
    seed_pkg(ws.path(), "v2_flags_spans", lib_src);
    let before = snapshot_tree_blake3(ws.path());

    // 1. Cold run via `turtles` with `--format json` and Stryker v2.0 export.
    let cold = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--output-dir",
            "target/turtles/cold",
            "--format",
            "json",
            "--export-v2",
            "target/turtles/cold-v2.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        cold.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "stderr={}",
        String::from_utf8_lossy(&cold.stderr)
    );
    assert_eq!(snapshot_tree_blake3(ws.path()), before);

    let report_raw = fs::read_to_string(ws.path().join("target/turtles/cold/report.json")).unwrap();
    assert_eq!(
        std::str::from_utf8(&cold.stdout).unwrap(),
        report_raw,
        "--format json stdout must match report.json verbatim"
    );

    let report = read_report_json(report_raw.as_bytes()).unwrap();
    assert_eq!(report.schema_version, turtles_model::REPORT_SCHEMA_VERSION);
    assert_eq!(report.score_formula, turtles_model::DEFAULT_SCORE_FORMULA);
    assert_eq!(
        report.killed_including_timeout,
        report.verdicts.killed_including_timeout_score()
    );
    assert_eq!(
        report.caught_over_tested,
        report.verdicts.caught_over_tested_score()
    );
    assert_eq!(report.total, report.verdicts.total());
    assert!(report.total > 0);
    assert_eq!(report.mutation_score, report.verdicts.mutation_score());
    let score = report.mutation_score.expect("non-zero scorable mutants");
    assert!(score > 0.0 && score < 100.0);
    assert_eq!(
        report.skips_by_category.disjoint_bitflag, 1,
        "only `0x01u32 | 0x02u32` `| -> ^` must be recorded as disjoint_bitflag"
    );

    let outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/cold/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(outcomes.len() as u64, report.total);

    // Verify disjoint bitflag suppressed ONLY `| -> ^` on line 2, while `| -> &`, overlapping `|`,
    // dynamic `|`, and `|=` stayed mutated.
    assert!(
        !outcomes
            .iter()
            .any(|o| o.line == 2 && o.operator == "|" && o.replacement == "^"),
        "disjoint constant bitflag must suppress `| -> ^`"
    );
    assert!(
        outcomes
            .iter()
            .any(|o| o.line == 2 && o.operator == "|" && o.replacement == "&"),
        "disjoint constant bitflag must still mutate `| -> &`"
    );
    assert!(
        outcomes
            .iter()
            .any(|o| o.line == 6 && o.operator == "|" && o.replacement == "^"),
        "overlapping constant bitflag `0b11 | 0b01` must still mutate `| -> ^`"
    );
    assert!(
        outcomes
            .iter()
            .any(|o| o.line == 10 && o.operator == "|" && o.replacement == "^"),
        "dynamic bitflag `x | 1u32` must still mutate `| -> ^`"
    );
    assert!(
        outcomes.iter().any(|o| o.line == 14 && o.operator == "|="),
        "`|=` must remain mutated"
    );

    // Verify exact 1-based Unicode scalar operator spans and bounded scrubbed snippets.
    let lines: Vec<&str> = lib_src.lines().collect();
    for rec in &outcomes {
        assert_eq!(rec.schema_version, turtles_model::OUTCOME_SCHEMA_VERSION);
        let snippet = rec
            .source_snippet
            .as_deref()
            .expect("every outcome must carry a source_snippet");
        assert!(!snippet.is_empty());
        assert!(snippet.len() <= MAX_SOURCE_SNIPPET_BYTES);
        assert!(!snippet.contains('\n') && !snippet.contains('\r') && !snippet.contains('\x1b'));

        let line_idx = (rec.line - 1) as usize;
        let col = rec.column.expect("1-based column") as usize;
        let end_line = rec.end_line.expect("1-based end_line");
        let end_col = rec.end_column.expect("1-based end_column") as usize;
        assert_eq!(end_line, rec.line, "operator token sits on a single line");
        let extracted: String = lines[line_idx]
            .chars()
            .skip(col - 1)
            .take(end_col - col)
            .collect();
        assert_eq!(
            extracted, rec.operator,
            "operator token span at {}:{}-{}:{} must point strictly to {:?}",
            rec.line, col, end_line, end_col, rec.operator
        );
    }

    // Chained operators on Unicode line (`let café = a + b - c;`) must have distinct spans.
    let unicode_plus = outcomes
        .iter()
        .find(|o| o.line == 19 && o.operator == "+")
        .expect("unicode line + mutant");
    let unicode_minus = outcomes
        .iter()
        .find(|o| o.line == 19 && o.operator == "-")
        .expect("unicode line - mutant");
    assert_ne!(unicode_plus.column, unicode_minus.column);
    assert!(unicode_plus.column < unicode_minus.column);

    // Multiline `a\n + b` must point to line 25 (`+`), NOT line 24 (`a`).
    assert!(
        outcomes.iter().any(|o| o.line == 25 && o.operator == "+"),
        "multiline operator span must point to `+` on line 25"
    );

    // Validate offline Stryker v2.0 export.
    let validator = load_v2_validator();
    let v2_json: JsonValue = serde_json::from_str(
        &fs::read_to_string(ws.path().join("target/turtles/cold-v2.json")).unwrap(),
    )
    .unwrap();
    assert!(validator.is_valid(&v2_json));

    // 2. Warm run via `cargo-turtles` must preserve exact spans, snippets, total, and mutation_score.
    let warm = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--output-dir",
            "target/turtles/warm",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(warm.status.code(), Some(ExitCode::MissedMutant.as_i32()));
    let warm_report = read_report_json(warm.stdout.as_slice()).unwrap();
    let warm_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/warm/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        warm_report.schema_version,
        turtles_model::REPORT_SCHEMA_VERSION
    );
    assert_eq!(warm_report.score_formula, report.score_formula);
    assert_eq!(
        warm_report.killed_including_timeout,
        report.killed_including_timeout
    );
    assert_eq!(warm_report.caught_over_tested, report.caught_over_tested);
    assert_eq!(warm_report.total, report.total);
    assert_eq!(warm_report.mutation_score, report.mutation_score);
    assert_eq!(
        warm_report.skips_by_category.disjoint_bitflag,
        report.skips_by_category.disjoint_bitflag
    );
    assert_eq!(warm_outcomes.len(), outcomes.len());
    for (c, w) in outcomes.iter().zip(warm_outcomes.iter()) {
        assert_eq!(w.line, c.line);
        assert_eq!(w.column, c.column);
        assert_eq!(w.end_line, c.end_line);
        assert_eq!(w.end_column, c.end_column);
        assert_eq!(w.source_snippet, c.source_snippet);
        assert!(w.cached);
    }

    // 3. Sharded run + merge must preserve snippets and recompute total/mutation_score cleanly.
    for shard in ["1/2", "2/2"] {
        let out_dir = format!("target/turtles/shard-{}", &shard[..1]);
        let shard_run = turtles_bin()
            .current_dir(ws.path())
            .args(["run", "--shard", shard, "--output-dir", &out_dir])
            .output()
            .unwrap();
        assert!(matches!(shard_run.status.code(), Some(0 | 2)));
    }
    let merge = turtles_bin()
        .current_dir(ws.path())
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
        .unwrap();
    assert_eq!(merge.status.code(), Some(ExitCode::MissedMutant.as_i32()));
    let merged_report = read_report_json(merge.stdout.as_slice()).unwrap();
    assert_eq!(
        merged_report.schema_version,
        turtles_model::REPORT_SCHEMA_VERSION
    );
    assert_eq!(merged_report.score_formula, report.score_formula);
    assert_eq!(
        merged_report.killed_including_timeout,
        report.killed_including_timeout
    );
    assert_eq!(merged_report.caught_over_tested, report.caught_over_tested);
    assert_eq!(merged_report.total, report.total);
    assert_eq!(merged_report.mutation_score, report.mutation_score);
    let merged_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/merged/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(merged_outcomes.iter().all(|o| o.source_snippet.is_some()));

    // 4. Unix compatibility check: `scripts/ci-gates.sh status --report` surfaces report schema fields.
    #[cfg(unix)]
    {
        let script = common::workspace_root().join("scripts/ci-gates.sh");
        let status_out = std::process::Command::new("bash")
            .arg(&script)
            .env(
                "TURTLES_CI_STATE_DIR",
                ws.path().join("target/ci-gates-status"),
            )
            .args([
                "status",
                "--report",
                ws.path()
                    .join("target/turtles/cold/report.json")
                    .to_str()
                    .unwrap(),
            ])
            .output()
            .expect("run scripts/ci-gates.sh status --report");
        assert!(
            status_out.status.success(),
            "scripts/ci-gates.sh status --report failed: {}",
            String::from_utf8_lossy(&status_out.stderr)
        );
        let status_json: JsonValue =
            serde_json::from_slice(&status_out.stdout).expect("valid status JSON");
        assert_eq!(
            status_json["report_summary"]["schema_version"],
            turtles_model::REPORT_SCHEMA_VERSION
        );
        assert_eq!(status_json["report_summary"]["total"], report.total);
        assert!(status_json["report_summary"]["mutation_score"].is_number());
    }
}

#[test]
fn e2e_batched_execution_preserves_killing_test_attribution_and_timeout_fallback() {
    let ws = tempfile::tempdir().unwrap();
    seed_pkg(
        ws.path(),
        "v2_batch_exec",
        r#"pub fn compute(a: i32, b: i32) -> i32 {
    a + b
}

pub fn ready() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t01_weak() { assert!(compute(5, 2) > 0); }
    #[test]
    fn t02_weak() { assert!(compute(6, 2) > 0); }
    #[test]
    fn t03_weak() { assert!(compute(7, 2) > 0); }
    #[test]
    fn t04_exact_killer() { assert_eq!(compute(2, 3), 5); }
    #[test]
    fn t05_timeout_guard() {
        while !ready() {
            std::hint::spin_loop();
        }
    }
}
"#,
    );
    let before = snapshot_tree_blake3(ws.path());

    let run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-v",
            "run",
            "--min-timeout-ms",
            "300",
            "--jobs",
            "1",
            "--output-dir",
            "target/turtles/batch",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run.status.code(),
        Some(ExitCode::Timeout.as_i32()),
        "expected exit 3 (caught + timeout), stderr={}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(run.stdout.is_empty());
    assert_eq!(snapshot_tree_blake3(ws.path()), before);

    let report = read_report_json(
        fs::File::open(ws.path().join("target/turtles/batch/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(report.schema_version, turtles_model::REPORT_SCHEMA_VERSION);
    assert_eq!(report.score_formula, turtles_model::DEFAULT_SCORE_FORMULA);
    assert_eq!(
        report.killed_including_timeout,
        report.verdicts.killed_including_timeout_score()
    );
    assert_eq!(
        report.caught_over_tested,
        report.verdicts.caught_over_tested_score()
    );
    assert!(report.verdicts.caught >= 2);
    assert_eq!(report.verdicts.timeout, 2);
    assert_eq!(report.total, report.verdicts.total());

    let outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/batch/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    for caught in outcomes
        .iter()
        .filter(|o| o.verdict == Verdict::Caught && o.operator == "+")
    {
        assert_eq!(
            caught.killing_test.as_ref().map(|k| k.as_str()),
            Some("v2_batch_exec::lib::v2_batch_exec::tests::t04_exact_killer"),
            "batched execution must attribute the exact failing test"
        );
    }
    let timeout_rec = outcomes
        .iter()
        .find(|o| o.verdict == Verdict::Timeout)
        .expect("timeout outcome");
    assert!(!timeout_rec.cached, "timeout verdict must never be cached");

    // Re-run via `cargo-turtles`: caught mutants come from cache, timeout is re-executed uncached.
    let rerun = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--min-timeout-ms",
            "300",
            "--jobs",
            "1",
            "--output-dir",
            "target/turtles/batch-cargo",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(rerun.status.code(), Some(ExitCode::Timeout.as_i32()));
    let rerun_report = read_report_json(rerun.stdout.as_slice()).unwrap();
    assert_eq!(rerun_report.verdicts, report.verdicts);
    let rerun_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/batch-cargo/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(
        rerun_outcomes
            .iter()
            .filter(|o| o.verdict == Verdict::Caught)
            .all(|o| o.cached)
    );
    assert!(
        rerun_outcomes
            .iter()
            .filter(|o| o.verdict == Verdict::Timeout)
            .all(|o| !o.cached)
    );
}

#[test]
fn e2e_format_json_all_report_exits_and_bounded_root_cause_baseline_stderr() {
    // Exit 0 (all caught)
    let ws0 = tempfile::tempdir().unwrap();
    seed_pkg(
        ws0.path(),
        "v2_exit0",
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod t { #[test] fn ok() { assert_eq!(super::add(2, 3), 5); } }\n",
    );

    // Exit 4 (red baseline with multi-line assertion panic)
    let ws4 = tempfile::tempdir().unwrap();
    seed_pkg(
        ws4.path(),
        "v2_exit4",
        r#"pub fn add(a: i32, b: i32) -> i32 { a + b }
#[cfg(test)]
mod tests {
    #[test]
    fn red_assert() {
        assert_eq!(super::add(2, 3), 999, "root-cause mismatch ghp_1234567890abcdef");
    }
}
"#,
    );

    for (use_cargo, tag) in [(false, "turtles"), (true, "cargo")] {
        let mut cmd = if use_cargo {
            let mut c = cargo_turtles_bin();
            c.arg("turtles");
            c
        } else {
            turtles_bin()
        };
        let out0 = cmd
            .current_dir(ws0.path())
            .args([
                "-q",
                "run",
                "--format",
                "json",
                "--output-dir",
                &format!("target/out0-{tag}"),
            ])
            .output()
            .unwrap();
        assert_eq!(out0.status.code(), Some(0));
        let rep0_raw =
            fs::read_to_string(ws0.path().join(format!("target/out0-{tag}/report.json"))).unwrap();
        assert_eq!(std::str::from_utf8(&out0.stdout).unwrap(), rep0_raw);

        // Exit 5 (declined via --max-mutants 1)
        let mut cmd5 = if use_cargo {
            let mut c = cargo_turtles_bin();
            c.arg("turtles");
            c
        } else {
            turtles_bin()
        };
        let out5 = cmd5
            .current_dir(ws0.path())
            .args([
                "-q",
                "run",
                "--max-mutants",
                "1",
                "--cache-dir",
                &format!(".turtles/declined-cache-{tag}"),
                "--format",
                "json",
                "--output-dir",
                &format!("target/out5-{tag}"),
            ])
            .output()
            .unwrap();
        assert_eq!(out5.status.code(), Some(ExitCode::Declined.as_i32()));
        let rep5_raw =
            fs::read_to_string(ws0.path().join(format!("target/out5-{tag}/report.json"))).unwrap();
        assert_eq!(std::str::from_utf8(&out5.stdout).unwrap(), rep5_raw);
        let rep5 = read_report_json(rep5_raw.as_bytes()).unwrap();
        assert_eq!(rep5.schema_version, turtles_model::REPORT_SCHEMA_VERSION);
        assert_eq!(rep5.mutation_score, None);
        assert_eq!(rep5.score_formula, turtles_model::DEFAULT_SCORE_FORMULA);
        assert_eq!(rep5.killed_including_timeout, None);
        assert_eq!(rep5.caught_over_tested, None);
        assert!(
            !ws0.path()
                .join(format!(".turtles/declined-cache-{tag}"))
                .exists(),
            "declined exit 5 must never create cache_dir"
        );
        let declined_outcomes = read_outcomes_jsonl(
            fs::File::open(ws0.path().join(format!("target/out5-{tag}/outcomes.jsonl"))).unwrap(),
        )
        .unwrap();
        assert!(!declined_outcomes.is_empty());
        assert!(declined_outcomes.iter().all(|o| o.source_snippet.is_some()));

        // Exit 4 (baseline failure with --format json => valid RunReport on stdout, empty outcomes.jsonl, root-cause stderr)
        let mut cmd4 = if use_cargo {
            let mut c = cargo_turtles_bin();
            c.arg("turtles");
            c
        } else {
            turtles_bin()
        };
        let out4 = cmd4
            .current_dir(ws4.path())
            .args([
                "-q",
                "run",
                "--cache-dir",
                &format!(".turtles/exit4-cache-{tag}"),
                "--format",
                "json",
                "--output-dir",
                &format!("target/out4-{tag}"),
            ])
            .output()
            .unwrap();
        assert_eq!(out4.status.code(), Some(ExitCode::BaselineFailure.as_i32()));
        assert_clean_bounded_baseline_stderr(&out4.stderr);
        let stderr4 = std::str::from_utf8(&out4.stderr).unwrap();
        assert!(
            stderr4.contains("root-cause mismatch"),
            "stderr4={stderr4:?}"
        );
        assert!(!stderr4.contains("ghp_1234567890abcdef"));
        assert!(stderr4.contains("<redacted>"));
        assert!(
            !ws4.path()
                .join(format!(".turtles/exit4-cache-{tag}/v1"))
                .exists(),
            "exit 4 baseline failure must not write verdict cache shards under cache_dir/v1"
        );

        let mut cmd4_no_reuse = if use_cargo {
            let mut c = cargo_turtles_bin();
            c.arg("turtles");
            c
        } else {
            turtles_bin()
        };
        let out4_no_reuse = cmd4_no_reuse
            .current_dir(ws4.path())
            .args([
                "-q",
                "run",
                "--no-scratch-reuse",
                "--cache-dir",
                &format!(".turtles/exit4-noreuse-{tag}"),
                "--format",
                "json",
                "--output-dir",
                &format!("target/out4-noreuse-{tag}"),
            ])
            .output()
            .unwrap();
        assert_eq!(
            out4_no_reuse.status.code(),
            Some(ExitCode::BaselineFailure.as_i32())
        );
        assert!(
            !ws4.path()
                .join(format!(".turtles/exit4-noreuse-{tag}"))
                .exists(),
            "exit 4 baseline failure with --no-scratch-reuse must not create cache_dir"
        );

        let rep4_raw =
            fs::read_to_string(ws4.path().join(format!("target/out4-{tag}/report.json"))).unwrap();
        assert_eq!(
            std::str::from_utf8(&out4.stdout).unwrap(),
            rep4_raw,
            "{tag} exit-4 --format json stdout must match report.json"
        );
        let rep4 = read_report_json(rep4_raw.as_bytes()).unwrap();
        assert_eq!(rep4.schema_version, turtles_model::REPORT_SCHEMA_VERSION);
        assert_eq!(rep4.exit_code, ExitCode::BaselineFailure);
        assert_eq!(rep4.total, 0);
        assert_eq!(rep4.mutation_score, None);
        assert_eq!(rep4.score_formula, turtles_model::DEFAULT_SCORE_FORMULA);
        assert_eq!(rep4.killed_including_timeout, None);
        assert_eq!(rep4.caught_over_tested, None);
        let outcomes4 =
            fs::read_to_string(ws4.path().join(format!("target/out4-{tag}/outcomes.jsonl")))
                .unwrap();
        assert!(
            outcomes4.is_empty(),
            "outcomes.jsonl must be empty on exit 4"
        );

        let diag4 = parse_diagnostics_jsonl(
            &ws4.path()
                .join(format!("target/out4-{tag}/diagnostics.jsonl")),
        );
        let bl_rec = diag4
            .iter()
            .find(|r| r.get("message").and_then(JsonValue::as_str) == Some("baseline test failed"))
            .expect("baseline test failed diagnostics record");
        let bl_summary = bl_rec["fields"]["baseline.failure_summary"]
            .as_str()
            .expect("baseline.failure_summary");
        assert!(bl_summary.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES);

        // Exit 1 (invalid flag / non-workspace) with --format json => strictly EMPTY stdout!
        let empty_dir = tempfile::tempdir().unwrap();
        let mut cmd1 = if use_cargo {
            let mut c = cargo_turtles_bin();
            c.arg("turtles");
            c
        } else {
            turtles_bin()
        };
        let out1 = cmd1
            .current_dir(empty_dir.path())
            .args(["-q", "run", "--format", "json"])
            .output()
            .unwrap();
        assert_eq!(
            out1.status.code(),
            Some(ExitCode::InternalOrUsageError.as_i32())
        );
        assert!(
            out1.stdout.is_empty(),
            "{tag} exit 1 must leave stdout strictly empty even with --format json"
        );
    }
}

#[test]
fn e2e_progress_stderr_quiet_isolation_compact_diagnostics_0600_and_cache_gitignore() {
    let ws = tempfile::tempdir().unwrap();
    seed_pkg(
        ws.path(),
        "v2_diag_hygiene",
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn checks_add() {
        assert_eq!(super::add(2, 3), 5);
    }
}
"#,
    );

    // 1. `--list`, `--dry-run`, and empty `--in-diff` must NEVER create `<cache_dir>` or `.gitignore`.
    for args in [
        vec!["run", "--list", "--cache-dir", ".turtles/list-cache"],
        vec!["run", "--dry-run", "--cache-dir", ".turtles/dry-cache"],
    ] {
        let out = turtles_bin()
            .current_dir(ws.path())
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
    }
    assert!(!ws.path().join(".turtles/list-cache").exists());
    assert!(!ws.path().join(".turtles/dry-cache").exists());

    write_file(
        &ws.path().join("empty.diff"),
        "--- a/src/other.rs\n+++ b/src/other.rs\n@@ -1,1 +1,1 @@\n-fn x() {}\n+fn y() {}\n",
    );
    let empty_diff_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--in-diff",
            "empty.diff",
            "--cache-dir",
            ".turtles/empty-diff-cache",
            "--output-dir",
            "target/turtles/empty-diff",
        ])
        .output()
        .unwrap();
    assert_eq!(empty_diff_run.status.code(), Some(0));
    assert!(
        !ws.path().join(".turtles/empty-diff-cache").exists(),
        "empty-diff run with zero selected mutants must not materialize cache_dir or .gitignore"
    );

    // 2. Default run emits pipe-safe single-line progress on stderr, compact diagnostics.jsonl (0600 on Unix),
    //    and materializes `.turtles/cache/.gitignore` with `*\n`.
    let default_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--format",
            "json",
            "--output-dir",
            "target/turtles/default-run",
        ])
        .output()
        .unwrap();
    assert_eq!(default_run.status.code(), Some(0));
    let _: JsonValue = serde_json::from_slice(&default_run.stdout)
        .expect("pure JSON stdout with no progress bleed");
    let default_stderr = std::str::from_utf8(&default_run.stderr).unwrap();
    let progress_lines: Vec<&str> = default_stderr
        .lines()
        .filter(|line| line.starts_with("turtles: progress "))
        .collect();
    assert!(
        !progress_lines.is_empty(),
        "expected plain single-line progress update on stderr, got: {default_stderr:?}"
    );
    for line in &progress_lines {
        assert!(!line.contains('\x1b') && !line.contains('\x07') && !line.contains('\r'));
    }

    let gitignore_path = ws.path().join(".turtles/cache/.gitignore");
    assert_eq!(fs::read_to_string(&gitignore_path).unwrap(), "*\n");

    let default_diag_path = ws
        .path()
        .join("target/turtles/default-run/diagnostics.jsonl");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&default_diag_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "diagnostics.jsonl must be owner-only 0600");
    }

    let default_diag_bytes = fs::read(&default_diag_path).unwrap().len();
    let default_records = parse_diagnostics_jsonl(&default_diag_path);
    let default_spans = collect_span_names(&default_records);
    assert!(default_spans.iter().any(|s| s == "cli.run"));
    assert!(
        !default_spans.iter().any(|s| s == "ipc.mutant_exec"),
        "default compact diagnostics must gate per-mutant ipc.mutant_exec behind -v"
    );
    assert!(
        default_records
            .iter()
            .any(|r| r.get("message").and_then(JsonValue::as_str) == Some("turtles.exec.heartbeat")),
        "default diagnostics must retain turtles.exec.heartbeat"
    );

    // 3. Preserve custom user `.gitignore` untouched on subsequent runs + verify `-v` enables granular spans.
    let custom_gitignore = "# custom user ignore\n*.ndjson\n";
    fs::write(&gitignore_path, custom_gitignore).unwrap();

    let verbose_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-v",
            "run",
            "--cache-dir",
            ".turtles/verbose-cache",
            "--output-dir",
            "target/turtles/verbose-run",
        ])
        .output()
        .unwrap();
    assert_eq!(verbose_run.status.code(), Some(0));
    let verbose_diag_path = ws
        .path()
        .join("target/turtles/verbose-run/diagnostics.jsonl");
    let verbose_diag_bytes = fs::read(&verbose_diag_path).unwrap().len();
    let verbose_records = parse_diagnostics_jsonl(&verbose_diag_path);
    let verbose_spans = collect_span_names(&verbose_records);
    assert!(verbose_spans.iter().any(|s| s == "ipc.mutant_exec"));
    assert!(
        default_diag_bytes <= verbose_diag_bytes,
        "compact default diagnostics ({default_diag_bytes} B) must not exceed -v ({verbose_diag_bytes} B)"
    );

    // 4. `-q` suppresses stderr progress completely while preserving `turtles.exec.heartbeat` in diagnostics.jsonl
    //    and preserving custom `.turtles/cache/.gitignore`!
    let quiet_run = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--output-dir",
            "target/turtles/quiet-run",
        ])
        .output()
        .unwrap();
    assert_eq!(quiet_run.status.code(), Some(0));
    assert!(quiet_run.stdout.is_empty());
    assert!(
        quiet_run.stderr.is_empty(),
        "-q must suppress progress updates on stderr, got: {:?}",
        String::from_utf8_lossy(&quiet_run.stderr)
    );
    assert_eq!(
        fs::read_to_string(&gitignore_path).unwrap(),
        custom_gitignore,
        "existing user .gitignore must never be overwritten"
    );

    let quiet_records =
        parse_diagnostics_jsonl(&ws.path().join("target/turtles/quiet-run/diagnostics.jsonl"));
    assert!(
        quiet_records
            .iter()
            .any(|r| r.get("message").and_then(JsonValue::as_str) == Some("turtles.exec.heartbeat")),
        "-q must never silence turtles.exec.heartbeat in diagnostics.jsonl"
    );
}

#[test]
fn e2e_round2_const_bitflags_schema_symmetry_lock_0600_and_aligned_progress() {
    let ws = tempfile::tempdir().unwrap();
    seed_pkg(
        ws.path(),
        "round2_demo",
        r#"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OFlags(pub u32);
impl OFlags {
    pub const RDONLY: Self = Self(0x01);
    pub const CLOEXEC: Self = Self(0x02);
    pub const NOFOLLOW: Self = Self(0x04);
    pub const ALL: Self = Self(0x07);
}
impl std::ops::BitOr for OFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
}
impl std::ops::BitAnd for OFlags {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self { Self(self.0 & rhs.0) }
}
impl std::ops::BitXor for OFlags {
    type Output = Self;
    fn bitxor(self, rhs: Self) -> Self { Self(self.0 ^ rhs.0) }
}

pub fn open_flags() -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW
}

pub fn masked_flags() -> OFlags {
    OFlags::ALL | OFlags::CLOEXEC
}

pub fn greet() -> String {
    String::from("hi ") + "there"
}

pub fn add_pair(a: i32, b: i32) -> i32 {
    a + b
}

pub fn weak_add(a: i32) -> i32 {
    a + 1
}

pub fn untouched_fn(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_flags_greet_and_add() {
        assert_eq!(open_flags().0, 0x07);
        assert_eq!(masked_flags().0, 0x07);
        assert_eq!(greet(), "hi there");
        assert_eq!(add_pair(3, 4), 7);
        assert_eq!(add_pair(10, 2), 12);
        assert!(weak_add(10) > 0);
    }
}
"#,
    );

    // 1. `--list --format json` preview includes bounded scrubbed `source_snippet` and `enclosing_item_path`.
    let preview_out = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--list", "--format", "json"])
        .output()
        .expect("run --list --format json");
    assert_eq!(preview_out.status.code(), Some(0));
    let preview = DryRunPreview::from_json_reader(preview_out.stdout.as_slice())
        .expect("valid DryRunPreview JSON");
    assert_eq!(preview.skips_by_category.disjoint_bitflag, 2);
    assert!(!preview.candidate_mutants.is_empty());
    for site in &preview.candidate_mutants {
        assert!(!site.source_snippet.trim().is_empty());
        assert!(site.source_snippet.len() <= MAX_SOURCE_SNIPPET_BYTES);
        assert!(!site.enclosing_item_path.trim().is_empty());
        assert!(site.enclosing_item_path.len() <= MAX_ENCLOSING_ITEM_PATH_BYTES);
    }

    // Mark one candidate mutant in `masked_flags` (`|` -> `^` or `&`) as equivalent to verify Equivalent verdict too.
    let eq_candidate = preview
        .candidate_mutants
        .iter()
        .find(|c| c.enclosing_item_path == "masked_flags" && c.replacement == "^")
        .expect("masked_flags | -> ^ candidate must remain unskipped");
    let mark_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "equivalent",
            "mark",
            "--fingerprint",
            eq_candidate.fingerprint.as_str(),
            "--reason",
            "round2 equivalent fixture",
        ])
        .output()
        .expect("mark equivalent");
    assert_eq!(mark_out.status.code(), Some(0));

    // 2. Cold run with unviable (`greet`), equivalent (`masked_flags`), caught (`add_pair`), missed (`weak_add`), no_coverage (`untouched_fn`).
    let cold_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--format",
            "json",
            "--output-dir",
            "target/turtles/round2-cold",
        ])
        .output()
        .expect("cold run");
    assert_eq!(
        cold_out.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "stderr: {}",
        String::from_utf8_lossy(&cold_out.stderr)
    );
    let cold_report =
        read_report_json(cold_out.stdout.as_slice()).expect("pure JSON stdout on cold run");
    assert_eq!(cold_report.skips_by_category.disjoint_bitflag, 2);
    assert!(cold_report.verdicts.unviable >= 2);
    assert_eq!(cold_report.verdicts.equivalent, 1);
    assert!(cold_report.verdicts.caught >= 1);
    assert!(cold_report.verdicts.missed >= 1);
    assert!(cold_report.verdicts.no_coverage >= 1);

    let cold_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/round2-cold/outcomes.jsonl")).unwrap(),
    )
    .expect("read cold outcomes.jsonl");
    assert_eq!(cold_outcomes.len() as u64, cold_report.total);
    for rec in &cold_outcomes {
        let item_path = rec
            .enclosing_item_path
            .as_deref()
            .expect("every verdict record must carry enclosing_item_path");
        assert!(!item_path.trim().is_empty());
        assert!(item_path.len() <= MAX_ENCLOSING_ITEM_PATH_BYTES);
        assert!(rec.source_snippet.is_some());
    }
    assert!(cold_outcomes.iter().any(
        |o| o.verdict == Verdict::Unviable && o.enclosing_item_path.as_deref() == Some("greet")
    ));
    assert!(
        cold_outcomes
            .iter()
            .any(|o| o.verdict == Verdict::Equivalent
                && o.enclosing_item_path.as_deref() == Some("masked_flags"))
    );
    assert!(
        cold_outcomes
            .iter()
            .any(|o| o.verdict == Verdict::NoCoverage
                && o.enclosing_item_path.as_deref() == Some("untouched_fn"))
    );
    assert!(
        cold_outcomes
            .iter()
            .filter(|o| o.enclosing_item_path.as_deref() == Some("open_flags") && o.operator == "|")
            .all(|o| o.replacement == "&"),
        "open_flags typed const bitflag chain must suppress | -> ^ while keeping | -> &"
    );

    // Cold stderr progress line explicitly reconciles viable / unviable / equivalent / total.
    let cold_stderr = std::str::from_utf8(&cold_out.stderr).unwrap();
    let cold_progress = cold_stderr
        .lines()
        .rfind(|l| l.starts_with("turtles: progress "))
        .expect("cold run must emit final stderr progress line");
    assert!(
        !cold_progress.contains('\x1b')
            && !cold_progress.contains('\x07')
            && !cold_progress.contains('\r')
    );
    let viable_count = cold_report.verdicts.scorable_total();
    let expected_prefix = format!(
        "turtles: progress {viable_count}/{viable_count} viable (total={} unviable={} equivalent={} ",
        cold_report.total, cold_report.verdicts.unviable, cold_report.verdicts.equivalent
    );
    assert!(
        cold_progress.starts_with(&expected_prefix),
        "cold progress line {cold_progress:?} must start with {expected_prefix:?}"
    );

    // key-basis.lock must have owner-only 0600 permissions on Unix.
    let key_basis_lock = ws.path().join(".turtles/cache/key-basis.lock");
    assert!(key_basis_lock.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&key_basis_lock)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600, "key-basis.lock must be owner-only 0600");
    }

    // 3. Immediate warm run preserves cold-vs-warm enclosing_item_path parity and aligned progress.
    let warm_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--format",
            "json",
            "--output-dir",
            "target/turtles/round2-warm",
        ])
        .output()
        .expect("warm run");
    assert_eq!(
        warm_out.status.code(),
        Some(ExitCode::MissedMutant.as_i32())
    );
    let warm_report =
        read_report_json(warm_out.stdout.as_slice()).expect("pure JSON stdout on warm run");
    assert_eq!(warm_report.total, cold_report.total);
    assert_eq!(warm_report.verdicts, cold_report.verdicts);

    let warm_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/round2-warm/outcomes.jsonl")).unwrap(),
    )
    .expect("read warm outcomes.jsonl");
    assert_eq!(warm_outcomes.len(), cold_outcomes.len());
    let cold_paths: Vec<(&str, Option<&str>, Option<&str>)> = cold_outcomes
        .iter()
        .map(|o| {
            (
                o.fingerprint.as_str(),
                o.enclosing_item_path.as_deref(),
                o.source_snippet.as_deref(),
            )
        })
        .collect();
    let warm_paths: Vec<(&str, Option<&str>, Option<&str>)> = warm_outcomes
        .iter()
        .map(|o| {
            (
                o.fingerprint.as_str(),
                o.enclosing_item_path.as_deref(),
                o.source_snippet.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        cold_paths, warm_paths,
        "warm run must preserve exact enclosing_item_path and source_snippet parity with cold run"
    );

    let warm_stderr = std::str::from_utf8(&warm_out.stderr).unwrap();
    let warm_progress = warm_stderr
        .lines()
        .rfind(|l| l.starts_with("turtles: progress "))
        .expect("warm run must emit final stderr progress line");
    assert!(
        warm_progress.starts_with(&expected_prefix)
            && warm_progress.contains(&format!("cached={viable_count}")),
        "warm progress line must align totals and cached count: {warm_progress:?}"
    );

    // 4. Clean workspace WITHOUT unviable or equivalent mutants omits `equivalent=` and keeps `unviable=0`.
    let clean_ws = tempfile::tempdir().unwrap();
    seed_pkg(
        clean_ws.path(),
        "round2_clean",
        r#"pub fn add_two(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::add_two;

    #[test]
    fn checks_add_two() {
        assert_eq!(add_two(3, 4), 7);
        assert_eq!(add_two(10, 5), 15);
    }
}
"#,
    );
    let clean_out = turtles_bin()
        .current_dir(clean_ws.path())
        .args([
            "run",
            "--format",
            "json",
            "--output-dir",
            "target/turtles/round2-clean",
        ])
        .output()
        .expect("clean run");
    assert_eq!(clean_out.status.code(), Some(0));
    let clean_report =
        read_report_json(clean_out.stdout.as_slice()).expect("pure JSON stdout on clean run");
    assert_eq!(clean_report.verdicts.unviable, 0);
    assert_eq!(clean_report.verdicts.equivalent, 0);
    let clean_stderr = std::str::from_utf8(&clean_out.stderr).unwrap();
    let clean_progress = clean_stderr
        .lines()
        .rfind(|l| l.starts_with("turtles: progress "))
        .expect("clean run must emit final progress line");
    let clean_expected = format!(
        "turtles: progress {}/{} viable (total={} unviable=0 caught=",
        clean_report.total, clean_report.total, clean_report.total
    );
    assert!(
        clean_progress.starts_with(&clean_expected) && !clean_progress.contains("equivalent="),
        "clean run progress must reconcile total with unviable=0 and omit equivalent=: {clean_progress:?}"
    );

    // 5. `-q` suppresses stderr progress completely while preserving diagnostics.jsonl heartbeat.
    let quiet_out = turtles_bin()
        .current_dir(clean_ws.path())
        .args(["-q", "run", "--output-dir", "target/turtles/round2-quiet"])
        .output()
        .expect("quiet run");
    assert_eq!(quiet_out.status.code(), Some(0));
    assert!(quiet_out.stdout.is_empty());
    assert!(quiet_out.stderr.is_empty());
    let quiet_diag = parse_diagnostics_jsonl(
        &clean_ws
            .path()
            .join("target/turtles/round2-quiet/diagnostics.jsonl"),
    );
    assert!(
        quiet_diag
            .iter()
            .any(|r| r.get("message").and_then(JsonValue::as_str) == Some("turtles.exec.heartbeat")),
        "-q must retain turtles.exec.heartbeat in diagnostics.jsonl"
    );
}
