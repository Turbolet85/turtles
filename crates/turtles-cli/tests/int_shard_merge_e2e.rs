mod common;

use std::fs;

use common::{
    assert_clean_clap_stderr, assert_clean_single_line_stderr, cargo_turtles_bin,
    parse_diagnostics_jsonl, snapshot_tree_blake3, turtles_bin,
};
use serde_json::Value as JsonValue;
use turtles_model::{ExitCode, OutcomeRecord, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

type CanonicalOutcomeProjection = (
    u32,
    Option<u32>,
    String,
    Verdict,
    String,
    u32,
    String,
    String,
    Option<String>,
);

fn project_outcomes(outcomes: &[OutcomeRecord]) -> Vec<CanonicalOutcomeProjection> {
    outcomes
        .iter()
        .map(|o| {
            (
                o.schema_version,
                o.mutant_id.map(|id| id.get()),
                o.fingerprint.as_str().to_owned(),
                o.verdict,
                o.file.as_str().to_owned(),
                o.line,
                o.operator.clone(),
                o.replacement.clone(),
                o.killing_test.as_ref().map(|t| t.as_str().to_owned()),
            )
        })
        .collect()
}

/// Builds a self-bootstrapping deterministic Rust workspace with purely non-looping arithmetic
/// and boolean expressions producing deterministic `Caught`, `Missed`, `NoCoverage`, and
/// `Unviable` (surgically pruned) mutants, plus zero sleeps or loops.
fn create_deterministic_fixture(fail_baseline: bool) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"shard_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();

    let extra_test = if fail_baseline {
        "\n    #[test]\n    fn baseline_red() { assert_eq!(1, 2); }\n"
    } else {
        ""
    };

    fs::write(
        dir.path().join("src/lib.rs"),
        format!(
            r#"use std::ops::{{Add, Mul}};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Score(pub i32);

impl Add for Score {{
    type Output = Self;
    fn add(self, rhs: Self) -> Self {{ Self(self.0 + rhs.0) }}
}}

impl Mul for Score {{
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {{ Self(self.0 * rhs.0) }}
}}

// Surgical per-arm prune: `-` arm fails E0369 (Unviable), `*` arm stays viable (Caught).
pub fn combine_score(a: Score, b: Score) -> Score {{
    a + b
}}

// Caught mutant: tests check non-trivial values.
pub fn add_pair(a: i32, b: i32) -> i32 {{
    a + b
}}

// Missed mutant: test only passes (0, 0) where `+` and `-` and `*` all return 0.
pub fn zero_ambiguous(a: i32, b: i32) -> i32 {{
    a + b
}}

// NoCoverage mutant: never called by any test.
pub fn uncovered_flag(x: bool) -> bool {{
    !x
}}

#[cfg(test)]
mod tests {{
    use super::{{Score, add_pair, combine_score, zero_ambiguous}};

    #[test]
    fn tests_combine_and_add() {{
        assert_eq!(combine_score(Score(2), Score(3)), Score(5));
        assert_eq!(add_pair(2, 3), 5);
    }}

    #[test]
    fn tests_zero_only() {{
        assert_eq!(zero_ambiguous(0, 0), 0);
    }}
{extra_test}}}
"#
        ),
    )
    .unwrap();

    dir
}

#[test]
fn unsharded_run_matches_three_shards_plus_merge_across_both_binaries() {
    let target = create_deterministic_fixture(false);
    let before = snapshot_tree_blake3(target.path());

    // 1. Unsharded baseline run
    let unsharded_out = turtles_bin()
        .current_dir(target.path())
        .args([
            "-q",
            "run",
            "--jobs",
            "2",
            "--cache-dir",
            ".turtles/cache-unsharded",
            "--output-dir",
            "target/turtles/unsharded",
        ])
        .output()
        .unwrap();
    assert_eq!(
        unsharded_out.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&unsharded_out.stderr)
    );
    assert!(unsharded_out.stdout.is_empty());
    assert_eq!(snapshot_tree_blake3(target.path()), before);

    let unsharded_report = read_report_json(
        fs::File::open(target.path().join("target/turtles/unsharded/report.json")).unwrap(),
    )
    .unwrap();
    let unsharded_outcomes = read_outcomes_jsonl(
        fs::File::open(
            target
                .path()
                .join("target/turtles/unsharded/outcomes.jsonl"),
        )
        .unwrap(),
    )
    .unwrap();

    assert_eq!(unsharded_report.scope.shard, None);
    assert_eq!(unsharded_report.scope.shard_viable_total, None);
    assert_eq!(unsharded_report.scope.shard_set_digest, None);
    assert!(unsharded_report.verdicts.caught >= 1);
    assert!(unsharded_report.verdicts.missed >= 1);
    assert!(unsharded_report.verdicts.no_coverage >= 1);
    assert!(unsharded_report.verdicts.unviable >= 1);
    assert_eq!(unsharded_report.verdicts.timeout, 0);

    let expected_viable_total = unsharded_report.verdicts.caught
        + unsharded_report.verdicts.missed
        + unsharded_report.verdicts.no_coverage;

    // 2. Run shards 1/3, 2/3, 3/3 (mixing `turtles` and `cargo-turtles turtles`)
    let mut shard_reports = Vec::new();
    for (idx, use_cargo) in [(1u32, false), (2u32, true), (3u32, false)] {
        let mut cmd = if use_cargo {
            let mut c = cargo_turtles_bin();
            c.arg("turtles");
            c
        } else {
            turtles_bin()
        };
        let out = cmd
            .current_dir(target.path())
            .args([
                "-v",
                "run",
                "--jobs",
                "2",
                "--shard",
                &format!("{idx}/3"),
                "--cache-dir",
                &format!(".turtles/cache-shard-{idx}"),
                "--output-dir",
                &format!("target/turtles/shard-{idx}"),
            ])
            .output()
            .unwrap();
        assert!(
            matches!(out.status.code(), Some(0 | 2)),
            "shard {idx}/3 exit={:?} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        assert_eq!(snapshot_tree_blake3(target.path()), before);

        let report = read_report_json(
            fs::File::open(
                target
                    .path()
                    .join(format!("target/turtles/shard-{idx}/report.json")),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(report.scope.shard.unwrap().index(), idx);
        assert_eq!(report.scope.shard.unwrap().total(), 3);
        assert_eq!(report.scope.shard_viable_total, Some(expected_viable_total));
        assert!(report.scope.shard_set_digest.is_some());
        assert_eq!(
            report.verdicts.unviable, unsharded_report.verdicts.unviable,
            "every shard must emit workspace-wide unviable records"
        );

        // Verify correlated diagnostics.jsonl for shard run: cli.run -> exec.shard_partition -> report.write_summary
        let diag = parse_diagnostics_jsonl(
            &target
                .path()
                .join(format!("target/turtles/shard-{idx}/diagnostics.jsonl")),
        );
        assert!(
            diag.iter().any(|r| {
                r.get("span_name").and_then(JsonValue::as_str) == Some("exec.shard_partition")
                    && r.get("fields")
                        .and_then(|f| f.get("shard_index"))
                        .and_then(JsonValue::as_u64)
                        == Some(u64::from(idx))
                    && r.get("fields")
                        .and_then(|f| f.get("shard_total"))
                        .and_then(JsonValue::as_u64)
                        == Some(3)
                    && r.get("fields")
                        .and_then(|f| f.get("scope.shard"))
                        .and_then(JsonValue::as_str)
                        == Some(format!("{idx}/3").as_str())
            }),
            "shard {idx}/3 diagnostics missing exec.shard_partition fields"
        );
        assert!(
            diag.iter().any(|r| {
                r.get("span_name").and_then(JsonValue::as_str) == Some("report.write_summary")
            }),
            "shard {idx}/3 diagnostics missing report.write_summary"
        );
        #[cfg(unix)]
        {
            let has_reach_mode_ok = diag.iter().any(|r| {
                r.get("resourceSpans")
                    .and_then(JsonValue::as_array)
                    .into_iter()
                    .flatten()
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
                    .flat_map(|sp| {
                        sp.get("attributes")
                            .and_then(JsonValue::as_array)
                            .into_iter()
                            .flatten()
                    })
                    .any(|attr| {
                        attr.get("key").and_then(JsonValue::as_str) == Some("reach_out_mode_ok")
                            && attr
                                .get("value")
                                .and_then(|v| v.get("boolValue"))
                                .and_then(JsonValue::as_bool)
                                == Some(true)
                    })
            });
            assert!(
                has_reach_mode_ok,
                "shard {idx}/3 OTLP trace diagnostics missing 0600/0700 reach_out_mode_ok=true"
            );
        }

        shard_reports.push(report);
    }

    // All shards share identical shard_set_digest.
    assert_eq!(
        shard_reports[0].scope.shard_set_digest,
        shard_reports[1].scope.shard_set_digest
    );
    assert_eq!(
        shard_reports[1].scope.shard_set_digest,
        shard_reports[2].scope.shard_set_digest
    );

    // 3. Merge shards in shuffled order via `cargo-turtles turtles merge`
    let merge_out = cargo_turtles_bin()
        .current_dir(target.path())
        .args([
            "turtles",
            "merge",
            "--input",
            "target/turtles/shard-3",
            "--input",
            "target/turtles/shard-1",
            "--input",
            "target/turtles/shard-2",
            "--output-dir",
            "target/turtles/merged",
        ])
        .output()
        .unwrap();
    assert_eq!(
        merge_out.status.code(),
        Some(2),
        "merge stderr={}",
        String::from_utf8_lossy(&merge_out.stderr)
    );
    assert!(merge_out.stdout.is_empty());
    assert_eq!(snapshot_tree_blake3(target.path()), before);

    let merged_raw =
        fs::read_to_string(target.path().join("target/turtles/merged/report.json")).unwrap();
    assert!(merged_raw.contains("\"shard\": null"));
    assert!(merged_raw.contains("\"shard_viable_total\": null"));
    assert!(merged_raw.contains("\"shard_set_digest\": null"));

    let merged_report = read_report_json(merged_raw.as_bytes()).unwrap();
    let merged_outcomes = read_outcomes_jsonl(
        fs::File::open(target.path().join("target/turtles/merged/outcomes.jsonl")).unwrap(),
    )
    .unwrap();

    assert_eq!(merged_report.scope, unsharded_report.scope);
    assert_eq!(merged_report.verdicts, unsharded_report.verdicts);
    assert_eq!(
        merged_report.skips_by_category,
        unsharded_report.skips_by_category
    );
    assert_eq!(
        merged_report.excluded_targets,
        unsharded_report.excluded_targets
    );
    assert_eq!(merged_report.exit_code, unsharded_report.exit_code);
    assert_eq!(
        project_outcomes(&merged_outcomes),
        project_outcomes(&unsharded_outcomes)
    );

    // Verify correlated diagnostics.jsonl for merge: cli.merge -> report.persist_merged
    let merge_diag = parse_diagnostics_jsonl(
        &target
            .path()
            .join("target/turtles/merged/diagnostics.jsonl"),
    );
    assert!(merge_diag.iter().any(|r| {
        r.get("span_name").and_then(JsonValue::as_str) == Some("report.persist_merged")
            && r.get("fields")
                .and_then(|f| f.get("shard_total"))
                .and_then(JsonValue::as_u64)
                == Some(3)
            && r.get("fields")
                .and_then(|f| f.get("dedup_count"))
                .and_then(JsonValue::as_u64)
                == Some(unsharded_report.verdicts.unviable * 2)
            && r.get("fields")
                .and_then(|f| f.get("conflict_detected"))
                .and_then(JsonValue::as_bool)
                == Some(false)
            && r.get("fields")
                .and_then(|f| f.get("exit_code"))
                .and_then(JsonValue::as_i64)
                == Some(2)
    }));

    // 4. Edge case: --shard 1/1 matches unsharded projection identically.
    let one_out = turtles_bin()
        .current_dir(target.path())
        .args([
            "-q",
            "run",
            "--jobs",
            "2",
            "--shard",
            "1/1",
            "--cache-dir",
            ".turtles/cache-one",
            "--output-dir",
            "target/turtles/one",
        ])
        .output()
        .unwrap();
    assert_eq!(one_out.status.code(), Some(2));
    let one_outcomes = read_outcomes_jsonl(
        fs::File::open(target.path().join("target/turtles/one/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        project_outcomes(&one_outcomes),
        project_outcomes(&unsharded_outcomes)
    );
}

#[test]
fn shard_edge_cases_n_gt_viable_invalid_specs_exit4_parity_and_zero_output_merge_aborts() {
    let target = create_deterministic_fixture(false);
    let before = snapshot_tree_blake3(target.path());

    // 1. Invalid --shard specs fail closed exit 1 before touching filesystem
    for bad in ["0/2", "3/2", "1/0", "1/1000001"] {
        let out = turtles_bin()
            .current_dir(target.path())
            .args([
                "-q",
                "run",
                "--shard",
                bad,
                "--output-dir",
                "target/turtles/never_created",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "bad shard={bad}");
        assert!(out.stdout.is_empty());
        assert_clean_clap_stderr(&out.stderr);
        assert!(!target.path().join("target/turtles/never_created").exists());
    }

    // 2. N > |viable|: run 1/12..12/12? Even faster: run 12/12 alone (0 viable -> skips baseline cleanly!)
    // and check its report, then run a 2-shard scenario on a tiny 1-viable workspace so 2/2 is empty
    // and merges losslessly with 1/2!
    let tiny = tempfile::tempdir().unwrap();
    fs::create_dir_all(tiny.path().join("src")).unwrap();
    fs::write(
        tiny.path().join("Cargo.toml"),
        "[package]\nname = \"tiny_one\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        tiny.path().join("src/lib.rs"),
        "pub fn flip(x: bool) -> bool { !x }\n#[cfg(test)]\nmod t { #[test] fn ok() { assert!(!super::flip(true)); } }\n",
    )
    .unwrap();
    let tiny_before = snapshot_tree_blake3(tiny.path());

    for k in 1..=3u32 {
        let out = turtles_bin()
            .current_dir(tiny.path())
            .args([
                "-q",
                "run",
                "--jobs",
                "1",
                "--operators",
                "unary",
                "--shard",
                &format!("{k}/3"),
                "--cache-dir",
                &format!(".turtles/cache-{k}"),
                "--output-dir",
                &format!("target/turtles/tiny-{k}"),
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "tiny shard {k}/3 stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
    }
    assert_eq!(snapshot_tree_blake3(tiny.path()), tiny_before);

    // Shard 3/3 has 0 viable mutants -> baseline skipped cleanly (`ready=false, passed=false, tests_total=0`)
    let tiny_s3 = read_report_json(
        fs::File::open(tiny.path().join("target/turtles/tiny-3/report.json")).unwrap(),
    )
    .unwrap();
    assert!(!tiny_s3.baseline.ready);
    assert!(!tiny_s3.baseline.passed);
    assert_eq!(tiny_s3.baseline.tests_total, 0);

    // Merging 1/3..3/3 succeeds with exit 0 and baseline.passed == true!
    let tiny_merge = turtles_bin()
        .current_dir(tiny.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/turtles/tiny-1",
            "--input",
            "target/turtles/tiny-2",
            "--input",
            "target/turtles/tiny-3",
            "--output-dir",
            "target/turtles/tiny-merged",
        ])
        .output()
        .unwrap();
    assert_eq!(tiny_merge.status.code(), Some(0));
    assert!(tiny_merge.stdout.is_empty());
    let tiny_merged_rep = read_report_json(
        fs::File::open(tiny.path().join("target/turtles/tiny-merged/report.json")).unwrap(),
    )
    .unwrap();
    assert!(tiny_merged_rep.baseline.ready);
    assert!(tiny_merged_rep.baseline.passed);
    assert_eq!(tiny_merged_rep.baseline.tests_total, 1);

    // 3. CLI fail-closed merge aborts: missing shard, duplicate shard, conflicting verdict, symlink output dir
    // ALL must exit 1 with sanitized single-line stderr, zero stdout, and strictly ZERO output files/dirs.
    let miss_out = turtles_bin()
        .current_dir(tiny.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/turtles/tiny-1",
            "--input",
            "target/turtles/tiny-3",
            "--output-dir",
            "target/turtles/abort-missing",
        ])
        .output()
        .unwrap();
    assert_eq!(miss_out.status.code(), Some(1));
    assert!(miss_out.stdout.is_empty());
    assert_clean_single_line_stderr(&miss_out.stderr);
    assert!(!tiny.path().join("target/turtles/abort-missing").exists());

    let dup_out = turtles_bin()
        .current_dir(tiny.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/turtles/tiny-1",
            "--input",
            "target/turtles/tiny-1",
            "--output-dir",
            "target/turtles/abort-dup",
        ])
        .output()
        .unwrap();
    assert_eq!(dup_out.status.code(), Some(1));
    assert!(dup_out.stdout.is_empty());
    assert_clean_single_line_stderr(&dup_out.stderr);
    assert!(!tiny.path().join("target/turtles/abort-dup").exists());

    // Tamper tiny-2 outcomes to conflict with tiny-1
    fs::copy(
        tiny.path().join("target/turtles/tiny-1/outcomes.jsonl"),
        tiny.path().join("target/turtles/tiny-2/outcomes.jsonl"),
    )
    .unwrap();
    let conflict_out = turtles_bin()
        .current_dir(tiny.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/turtles/tiny-1",
            "--input",
            "target/turtles/tiny-2",
            "--input",
            "target/turtles/tiny-3",
            "--output-dir",
            "target/turtles/abort-conflict",
        ])
        .output()
        .unwrap();
    assert_eq!(conflict_out.status.code(), Some(1));
    assert!(conflict_out.stdout.is_empty());
    assert_clean_single_line_stderr(&conflict_out.stderr);
    assert!(!tiny.path().join("target/turtles/abort-conflict").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), tiny.path().join("sym_merge_out")).unwrap();
        let sym_out = turtles_bin()
            .current_dir(tiny.path())
            .args([
                "-q",
                "merge",
                "--input",
                "target/turtles/tiny-1",
                "--input",
                "target/turtles/tiny-3",
                "--output-dir",
                "sym_merge_out/child",
            ])
            .output()
            .unwrap();
        assert_eq!(sym_out.status.code(), Some(1));
        assert!(sym_out.stdout.is_empty());
        assert_clean_single_line_stderr(&sym_out.stderr);
        assert!(!outside.path().join("child").exists());
    }

    // 4. Exit-4 baseline failure `tests_total` parity: failing shard persists report.json with
    // exit_code == 4 and exact discovered `tests_total == 3` (matching workspace's 3 unit tests).
    let red_ws = create_deterministic_fixture(true);
    let red_before = snapshot_tree_blake3(red_ws.path());
    let red_out = turtles_bin()
        .current_dir(red_ws.path())
        .args([
            "-q",
            "run",
            "--jobs",
            "2",
            "--shard",
            "1/2",
            "--cache-dir",
            ".turtles/cache-red",
            "--output-dir",
            "target/turtles/red-shard-1",
        ])
        .output()
        .unwrap();
    assert_eq!(red_out.status.code(), Some(4));
    assert!(red_out.stdout.is_empty());
    assert_clean_single_line_stderr(&red_out.stderr);
    assert_eq!(snapshot_tree_blake3(red_ws.path()), red_before);

    let red_report = read_report_json(
        fs::File::open(red_ws.path().join("target/turtles/red-shard-1/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(red_report.exit_code, ExitCode::BaselineFailure);
    assert!(red_report.baseline.ready);
    assert!(!red_report.baseline.passed);
    assert_eq!(
        red_report.baseline.tests_total, 3,
        "exit-4 shard report must record exact discovered tests_total for merge parity"
    );
    assert_eq!(
        red_report
            .baseline
            .failed_tests
            .iter()
            .map(|k| k.as_str())
            .collect::<Vec<_>>(),
        vec!["shard_demo::lib::shard_demo::tests::baseline_red"]
    );
    let red_stderr = std::str::from_utf8(&red_out.stderr).unwrap();
    assert!(red_stderr.contains("shard_demo::lib::shard_demo::tests::baseline_red"));
    assert!(!red_stderr.contains("baseline tests failed:"));
    assert_eq!(red_report.scope.shard.unwrap().to_string(), "1/2");
    assert!(red_report.scope.shard_viable_total.is_some());
    assert!(red_report.scope.shard_set_digest.is_some());

    // Ensure target fixture stayed completely untouched across invalid-shard checks too.
    assert_eq!(snapshot_tree_blake3(target.path()), before);
}

#[test]
fn v041_shard_merge_catalog_identity_parity() {
    use turtles_rewrite::{OperatorRegistry, SKIP_RULE_VERSION};

    let target = create_deterministic_fixture(false);
    let expected_digest = OperatorRegistry::default_v1().operator_set_digest();

    for idx in 1..=2u32 {
        let out = turtles_bin()
            .current_dir(target.path())
            .args([
                "-q",
                "run",
                "--jobs",
                "2",
                "--shard",
                &format!("{idx}/2"),
                "--cache-dir",
                &format!(".turtles/cache-cat-{idx}"),
                "--output-dir",
                &format!("target/turtles/cat-shard-{idx}"),
            ])
            .output()
            .unwrap();
        assert!(
            matches!(out.status.code(), Some(0 | 2)),
            "shard {idx}/2 failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rep = read_report_json(
            fs::File::open(
                target
                    .path()
                    .join(format!("target/turtles/cat-shard-{idx}/report.json")),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(rep.operator_set_digest, Some(expected_digest.clone()));
        assert_eq!(rep.skip_rule_version, Some(SKIP_RULE_VERSION));
        assert_eq!(rep.skip_rule_version, Some(10));
    }

    // 1. Matching catalog identity merges cleanly and propagates both fields.
    let merge_ok = turtles_bin()
        .current_dir(target.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/turtles/cat-shard-1",
            "--input",
            "target/turtles/cat-shard-2",
            "--output-dir",
            "target/turtles/cat-merged-ok",
        ])
        .output()
        .unwrap();
    assert_eq!(
        merge_ok.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&merge_ok.stderr)
    );
    assert!(merge_ok.stdout.is_empty());
    let merged_rep = read_report_json(
        fs::File::open(
            target
                .path()
                .join("target/turtles/cat-merged-ok/report.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        merged_rep.operator_set_digest,
        Some(expected_digest.clone())
    );
    assert_eq!(merged_rep.skip_rule_version, Some(10));

    // 2. Tampering shard 2 operator_set_digest aborts fail-closed (exit 1) with zero output.
    let s2_report_path = target.path().join("target/turtles/cat-shard-2/report.json");
    let orig_s2_bytes = fs::read(&s2_report_path).unwrap();
    let mut tampered_digest: JsonValue = serde_json::from_slice(&orig_s2_bytes).unwrap();
    let alt_hex = if expected_digest.as_str().starts_with('0') {
        format!("1{}", &expected_digest.as_str()[1..])
    } else {
        format!("0{}", &expected_digest.as_str()[1..])
    };
    tampered_digest["operator_set_digest"] = JsonValue::String(alt_hex);
    fs::write(
        &s2_report_path,
        serde_json::to_vec_pretty(&tampered_digest).unwrap(),
    )
    .unwrap();

    let abort_digest = turtles_bin()
        .current_dir(target.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/turtles/cat-shard-1",
            "--input",
            "target/turtles/cat-shard-2",
            "--output-dir",
            "target/turtles/cat-abort-digest",
        ])
        .output()
        .unwrap();
    assert_eq!(abort_digest.status.code(), Some(1));
    assert!(abort_digest.stdout.is_empty());
    assert_clean_single_line_stderr(&abort_digest.stderr);
    assert!(
        !target
            .path()
            .join("target/turtles/cat-abort-digest")
            .exists()
    );

    // 3. Tampering shard 2 skip_rule_version aborts fail-closed (exit 1) with zero output.
    let mut tampered_skip: JsonValue = serde_json::from_slice(&orig_s2_bytes).unwrap();
    tampered_skip["skip_rule_version"] = JsonValue::from(6_u32);
    fs::write(
        &s2_report_path,
        serde_json::to_vec_pretty(&tampered_skip).unwrap(),
    )
    .unwrap();

    let abort_skip = turtles_bin()
        .current_dir(target.path())
        .args([
            "-q",
            "merge",
            "--input",
            "target/turtles/cat-shard-1",
            "--input",
            "target/turtles/cat-shard-2",
            "--output-dir",
            "target/turtles/cat-abort-skip",
        ])
        .output()
        .unwrap();
    assert_eq!(abort_skip.status.code(), Some(1));
    assert!(abort_skip.stdout.is_empty());
    assert_clean_single_line_stderr(&abort_skip.stderr);
    assert!(!target.path().join("target/turtles/cat-abort-skip").exists());
}
