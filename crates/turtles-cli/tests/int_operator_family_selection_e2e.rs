#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;

use common::{
    assert_clean_clap_stderr, assert_clean_single_line_stderr, cargo_turtles_bin,
    hash_tree_blake3_excluding_outputs, load_v2_validator, parse_diagnostics_stream,
    sum_metric_counter, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{
    DryRunPreview, MAX_OPERATOR_FAMILIES, MAX_OPERATOR_FAMILY_NAME_BYTES, OperatorFamily, RunReport,
};
use turtles_report::read_outcomes_jsonl;

fn seed_operator_fixture(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "op_filter_demo"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn is_positive(x: i32) -> bool {
    x > 0
}

pub fn both_true(a: bool, b: bool) -> bool {
    a && b
}

#[cfg(test)]
mod tests {
    use super::{add, both_true, is_positive};

    #[test]
    fn covers_all_ops() {
        assert_eq!(add(4, 3), 7);
        assert_eq!(add(5, 2), 7);
        assert!(is_positive(1));
        assert!(!is_positive(0));
        assert!(!is_positive(-1));
        assert!(both_true(true, true));
        assert!(!both_true(true, false));
        assert!(!both_true(false, true));
    }
}
"#,
    );
}

#[test]
fn operator_family_zero_write_preview_dual_cli_and_toml_precedence() {
    let ws = tempfile::tempdir().unwrap();
    seed_operator_fixture(ws.path());
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Default unfiltered `--dry-run --format json` covers all active expression families
    //    with empty scope filter vectors and strictly zero writes.
    let default_out = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--dry-run", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(default_out.status.code(), Some(0));
    let default_preview = DryRunPreview::from_json_reader(default_out.stdout.as_slice()).unwrap();
    assert!(default_preview.scope.operators.is_empty());
    assert!(default_preview.scope.exclude_operators.is_empty());
    assert!(
        default_preview
            .candidate_mutants
            .iter()
            .any(|m| m.operator == "+")
    );
    assert!(
        default_preview
            .candidate_mutants
            .iter()
            .any(|m| m.operator == ">")
    );
    assert!(
        default_preview
            .candidate_mutants
            .iter()
            .any(|m| m.operator == "&&")
    );
    assert!(!ws.path().join("target").exists());
    assert!(!ws.path().join(".turtles").exists());

    // 2. `--list --operators arithmetic` via `cargo turtles` shows only arithmetic candidates,
    //    renders `operators=[arithmetic]` on human output, and writes zero files.
    let list_out = cargo_turtles_bin()
        .current_dir(ws.path())
        .args(["turtles", "run", "--list", "--operators", "arithmetic"])
        .output()
        .unwrap();
    assert_eq!(list_out.status.code(), Some(0));
    let list_stdout = std::str::from_utf8(&list_out.stdout).unwrap();
    assert!(list_stdout.contains("operators=[arithmetic]"));
    assert!(list_stdout.contains("add + -> -"));
    assert!(!list_stdout.contains("is_positive"));
    assert!(!list_stdout.contains("both_true"));
    assert!(!ws.path().join("target").exists());
    assert!(!ws.path().join(".turtles").exists());

    // 3. `.turtles.toml` sets `exclude_operators = ["logical"]`; verify it is honored when CLI
    //    omits operator flags, and overridden by CLI `--operators` AND CLI `--exclude-operators`.
    write_file(
        &ws.path().join(".turtles.toml"),
        "schema_version = 1\nexclude_operators = [\"logical\"]\n",
    );

    let toml_out = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--dry-run", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(toml_out.status.code(), Some(0));
    let toml_preview = DryRunPreview::from_json_reader(toml_out.stdout.as_slice()).unwrap();
    assert!(toml_preview.scope.operators.is_empty());
    assert_eq!(
        toml_preview.scope.exclude_operators,
        vec![OperatorFamily::Logical]
    );
    assert!(
        toml_preview
            .candidate_mutants
            .iter()
            .any(|m| m.operator == "+")
    );
    assert!(
        toml_preview
            .candidate_mutants
            .iter()
            .all(|m| m.operator != "&&")
    );

    // CLI `--operators logical,comparison` overrides TOML `exclude_operators = ["logical"]`.
    let cli_ops_out = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--dry-run",
            "--format",
            "json",
            "--operators",
            "logical",
            "--operators",
            "comparison",
        ])
        .output()
        .unwrap();
    assert_eq!(cli_ops_out.status.code(), Some(0));
    let cli_ops_preview = DryRunPreview::from_json_reader(cli_ops_out.stdout.as_slice()).unwrap();
    assert_eq!(
        cli_ops_preview.scope.operators,
        vec![OperatorFamily::Comparison, OperatorFamily::Logical]
    );
    assert!(cli_ops_preview.scope.exclude_operators.is_empty());
    assert!(
        cli_ops_preview
            .candidate_mutants
            .iter()
            .all(|m| matches!(m.operator.as_str(), ">" | "&&"))
    );

    // TOML sets `operators = ["arithmetic"]`; CLI `--exclude-operators arithmetic` overrides it.
    write_file(
        &ws.path().join(".turtles.toml"),
        "schema_version = 1\noperators = [\"arithmetic\"]\n",
    );
    let cli_excl_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--dry-run",
            "--format",
            "json",
            "--exclude-operators",
            "arithmetic",
        ])
        .output()
        .unwrap();
    assert_eq!(cli_excl_out.status.code(), Some(0));
    let cli_excl_preview = DryRunPreview::from_json_reader(cli_excl_out.stdout.as_slice()).unwrap();
    assert!(cli_excl_preview.scope.operators.is_empty());
    assert_eq!(
        cli_excl_preview.scope.exclude_operators,
        vec![OperatorFamily::Arithmetic]
    );
    assert!(
        cli_excl_preview
            .candidate_mutants
            .iter()
            .all(|m| m.operator != "+")
    );
    assert!(
        cli_excl_preview
            .candidate_mutants
            .iter()
            .any(|m| m.operator == "&&")
    );

    // Zero writes to target/ or .turtles/ throughout all previews.
    assert!(!ws.path().join("target").exists());
    assert!(!ws.path().join(".turtles").exists());
    fs::remove_file(ws.path().join(".turtles.toml")).unwrap();
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);
}

#[test]
fn operator_family_stage0_rejections_fail_closed_across_dual_cli_with_zero_writes() {
    let ws = tempfile::tempdir().unwrap();
    let over_name = "a".repeat(MAX_OPERATOR_FAMILY_NAME_BYTES + 1);
    let over_cap = vec!["arithmetic"; MAX_OPERATOR_FAMILIES + 1].join(",");
    let all_13 = OperatorFamily::ALL
        .iter()
        .map(|f| f.as_str())
        .collect::<Vec<_>>()
        .join(",");

    for bad_args in [
        vec!["run", "--operators", "unknown_family"],
        vec!["run", "--operators", ""],
        vec!["run", "--operators", "arithmetic\x1b[31m"],
        vec!["run", "--operators", &over_name],
        vec!["run", "--operators", &over_cap],
        vec![
            "run",
            "--operators",
            "arithmetic",
            "--exclude-operators",
            "logical",
        ],
    ] {
        let out = turtles_bin()
            .current_dir(ws.path())
            .args(&bad_args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_clean_clap_stderr(&out.stderr);

        let mut cargo_args = vec!["turtles"];
        cargo_args.extend_from_slice(&bad_args);
        let cargo_out = cargo_turtles_bin()
            .current_dir(ws.path())
            .args(&cargo_args)
            .output()
            .unwrap();
        assert_eq!(cargo_out.status.code(), Some(1));
        assert!(cargo_out.stdout.is_empty());
        assert_clean_clap_stderr(&cargo_out.stderr);
    }

    // All-13 excluded via CLI fails closed pre-init with single-line sanitized stderr.
    let all_excl_out = cargo_turtles_bin()
        .current_dir(ws.path())
        .args(["turtles", "run", "--exclude-operators", &all_13])
        .output()
        .unwrap();
    assert_eq!(all_excl_out.status.code(), Some(1));
    assert!(all_excl_out.stdout.is_empty());
    assert_clean_single_line_stderr(&all_excl_out.stderr);

    // Invalid .turtles.toml fails closed pre-init with zero writes.
    write_file(
        &ws.path().join(".turtles.toml"),
        "schema_version = 1\noperators = [\"arithmetic\"]\nexclude_operators = [\"logical\"]\n",
    );
    let toml_out = turtles_bin()
        .current_dir(ws.path())
        .args(["run"])
        .output()
        .unwrap();
    assert_eq!(toml_out.status.code(), Some(1));
    assert!(toml_out.stdout.is_empty());
    assert_clean_single_line_stderr(&toml_out.stderr);

    assert!(!ws.path().join("target").exists());
    assert!(!ws.path().join(".turtles").exists());
}

#[test]
fn operator_family_e2e_run_warm_cache_v6_isolation_diagnostics_v2_export_and_merge() {
    let ws = tempfile::tempdir().unwrap();
    seed_operator_fixture(ws.path());
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Cold run with `--operators arithmetic` via `turtles` + Stryker v2.0 export.
    let run1 = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--operators",
            "arithmetic",
            "--output-dir",
            "target/turtles/op-arith-1",
            "--export-v2",
            "exports/v2-arith.json",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run1.status.code(),
        Some(0),
        "cold arithmetic run failed: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let human1 = std::str::from_utf8(&run1.stdout).unwrap();
    assert!(human1.contains("operators=[arithmetic]"));

    let report1 = RunReport::from_json_reader(
        fs::read(ws.path().join("target/turtles/op-arith-1/report.json"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    assert_eq!(report1.scope.operators, vec![OperatorFamily::Arithmetic]);
    assert!(report1.scope.exclude_operators.is_empty());
    assert_eq!(report1.verdicts.caught, 2);

    let outcomes1 = read_outcomes_jsonl(
        fs::read(ws.path().join("target/turtles/op-arith-1/outcomes.jsonl"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    assert_eq!(outcomes1.len(), 2);
    assert!(outcomes1.iter().all(|o| o.operator == "+"));

    // Stryker v2.0 export passes offline schema validation.
    let v2_validator = load_v2_validator();
    let v2_val: JsonValue =
        serde_json::from_slice(&fs::read(ws.path().join("exports/v2-arith.json")).unwrap())
            .unwrap();
    assert!(v2_validator.is_valid(&v2_val));

    // Allowlisted diagnostics carry operator scope fields with zero dynamic metric labels.
    let diag1 = parse_diagnostics_stream(
        &ws.path()
            .join("target/turtles/op-arith-1/diagnostics.jsonl"),
    );
    let init1 = diag1
        .iter()
        .find(|r| r["fields"]["stage"] == "stage1_initialized")
        .expect("stage1_initialized");
    assert_eq!(init1["fields"]["scope.operators"], "arithmetic");
    assert_eq!(init1["fields"]["scope.active_operators"], "arithmetic");
    let done1 = diag1
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("mutant_execution_completed");
    assert_eq!(done1["fields"]["scope.operators"], "arithmetic");
    assert_eq!(done1["fields"]["scope.active_operators"], "arithmetic");
    assert_eq!(done1["fields"]["warm_fast_path"], false);
    let metrics1: String = diag1
        .iter()
        .filter(|r| r.get("resourceMetrics").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!metrics1.contains("scope.operators"));
    assert!(!metrics1.contains("scope.active_operators"));
    assert!(!metrics1.contains("arithmetic"));

    // 2. Warm repeat run with `--operators arithmetic` via `cargo turtles` hits warm-cache v6 fast path.
    let run2 = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--operators",
            "arithmetic",
            "--output-dir",
            "target/turtles/op-arith-2",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run2.status.code(),
        Some(0),
        "warm arithmetic run failed: {}",
        String::from_utf8_lossy(&run2.stderr)
    );
    assert!(run2.stdout.is_empty());
    let diag2 = parse_diagnostics_stream(
        &ws.path()
            .join("target/turtles/op-arith-2/diagnostics.jsonl"),
    );
    let done2 = diag2
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("mutant_execution_completed");
    assert_eq!(done2["fields"]["warm_fast_path"], true);
    assert_eq!(done2["fields"]["cache_hits"], 2);
    assert_eq!(done2["fields"]["cache_misses"], 0);

    // 3. Downgrading the on-disk warm snapshot to legacy v5 triggers fail-closed cold fallback.
    let v1_dir = ws.path().join(".turtles/cache/v1");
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
    assert_eq!(warm_files.len(), 1);
    let mut snap_val: JsonValue =
        serde_json::from_slice(&fs::read(&warm_files[0]).unwrap()).unwrap();
    assert_eq!(snap_val["schema_version"], 8);
    snap_val["schema_version"] = JsonValue::from(7_u32);
    fs::write(&warm_files[0], serde_json::to_vec(&snap_val).unwrap()).unwrap();

    let run_v5 = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--operators",
            "arithmetic",
            "--output-dir",
            "target/turtles/op-arith-v5-fallback",
        ])
        .output()
        .unwrap();
    assert_eq!(run_v5.status.code(), Some(0));
    let diag_v5 = parse_diagnostics_stream(
        &ws.path()
            .join("target/turtles/op-arith-v5-fallback/diagnostics.jsonl"),
    );
    let done_v5 = diag_v5
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("mutant_execution_completed");
    assert_eq!(done_v5["fields"]["warm_fast_path"], false);

    // 4. Switching filter to `--exclude-operators logical` isolates verdict cache keys and emits
    //    `invalidation_reason == "scope_changed"` on cache lookup.
    let run3 = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-v",
            "run",
            "--exclude-operators",
            "logical",
            "--output-dir",
            "target/turtles/op-excl-logical",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run3.status.code(),
        Some(0),
        "exclude logical run failed: {}",
        String::from_utf8_lossy(&run3.stderr)
    );
    let diag3 = parse_diagnostics_stream(
        &ws.path()
            .join("target/turtles/op-excl-logical/diagnostics.jsonl"),
    );
    let done3 = diag3
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("mutant_execution_completed");
    assert_eq!(done3["fields"]["scope.exclude_operators"], "logical");
    assert_eq!(done3["fields"]["cache_hits"], 0);
    assert!(
        diag3
            .iter()
            .any(|r| r["fields"]["invalidation_reason"] == "scope_changed"),
        "expected scope_changed invalidation_reason when switching operator filters"
    );

    // 5. Sharded runs + `turtles merge`: matching operator filters merge cleanly, while
    //    mismatched operator filters abort fail-closed with exit 1 and zero output created.
    for (shard, out_dir) in [
        ("1/2", "target/turtles/shard-arith-1"),
        ("2/2", "target/turtles/shard-arith-2"),
    ] {
        let out = turtles_bin()
            .current_dir(ws.path())
            .args([
                "run",
                "--operators",
                "arithmetic",
                "--shard",
                shard,
                "--cache-dir",
                ".turtles/cache-shard",
                "--output-dir",
                out_dir,
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
    }

    let merge_ok = turtles_bin()
        .current_dir(ws.path())
        .args([
            "merge",
            "--input",
            "target/turtles/shard-arith-1",
            "--input",
            "target/turtles/shard-arith-2",
            "--output-dir",
            "target/turtles/merged-arith",
        ])
        .output()
        .unwrap();
    assert_eq!(
        merge_ok.status.code(),
        Some(0),
        "matching operator merge failed: {}",
        String::from_utf8_lossy(&merge_ok.stderr)
    );
    let merged_report = RunReport::from_json_reader(
        fs::read(ws.path().join("target/turtles/merged-arith/report.json"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    assert_eq!(
        merged_report.scope.operators,
        vec![OperatorFamily::Arithmetic]
    );
    assert_eq!(merged_report.verdicts.caught, 2);
    let merge_diag = parse_diagnostics_stream(
        &ws.path()
            .join("target/turtles/merged-arith/diagnostics.jsonl"),
    );
    assert_eq!(
        sum_metric_counter(&merge_diag, "merge.abort_total", None),
        0
    );

    // Produce shard 2/2 with a DIFFERENT operator filter (`comparison`) and attempt merge.
    let diff_shard = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--operators",
            "comparison",
            "--shard",
            "2/2",
            "--cache-dir",
            ".turtles/cache-shard-cmp",
            "--output-dir",
            "target/turtles/shard-cmp-2",
        ])
        .output()
        .unwrap();
    assert_eq!(diff_shard.status.code(), Some(0));

    let merge_fail = turtles_bin()
        .current_dir(ws.path())
        .args([
            "merge",
            "--input",
            "target/turtles/shard-arith-1",
            "--input",
            "target/turtles/shard-cmp-2",
            "--output-dir",
            "target/turtles/merged-mismatch",
        ])
        .output()
        .unwrap();
    assert_eq!(merge_fail.status.code(), Some(1));
    assert!(merge_fail.stdout.is_empty());
    assert_clean_single_line_stderr(&merge_fail.stderr);
    assert!(
        !ws.path().join("target/turtles/merged-mismatch").exists(),
        "mismatched operator-filter merge must leave zero output files on disk"
    );

    // Target source tree remained strictly untouched throughout.
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);
}

fn seed_new_040_families_fixture(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "op_040_upgrade_demo"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"pub mod tokio {
    #[macro_export]
    macro_rules! __op_040_select {
        (biased; $p:pat = $f:expr, if $g:expr => $b:expr, else => $e:expr $(,)?) => {{
            if $g {
                let $p = $f;
                $b
            } else {
                $e
            }
        }};
    }
    pub use __op_040_select as select;
}

pub fn classify_and_swap(n: i32, flag: bool, base: u32, opt: Option<i32>) -> i32 {
    let matched = match n {
        v if v > 10 => v,
        5 => 42,
        _ => 7,
    };
    let branch = if flag { 100 } else { 20 };
    let sat = base.saturating_add(2) as i32;
    let present = if opt.is_some() { 3 } else { 0 };
    matched + branch + sat + present
}

pub fn select_dispatch(x: i32, enabled: bool) -> i32 {
    tokio::select! {
        biased;
        v = x, if enabled => {
            v + 3
        },
        else => {
            50
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{classify_and_swap, select_dispatch};

    #[test]
    fn covers_all_040_families() {
        assert_eq!(classify_and_swap(15, true, 10, Some(1)), 15 + 100 + 12 + 3);
        assert_eq!(classify_and_swap(10, false, 10, None), 7 + 20 + 12);
        assert_eq!(classify_and_swap(5, false, 4, None), 42 + 20 + 6);
        assert_eq!(classify_and_swap(2, true, 4, Some(9)), 7 + 100 + 6 + 3);
        assert_eq!(select_dispatch(4, true), 7);
        assert_eq!(select_dispatch(4, false), 50);
    }
}
"#,
    );
}

#[test]
fn warm_verdict_isolation_for_new_040_families_and_simulated_030_to_040_upgrade() {
    use turtles_model::{
        Fingerprint, REPORT_SCHEMA_VERSION, SCORE_SERIES_SCHEMA_VERSION, ScoreSeriesBreakReason,
        ScoreSeriesSnapshot,
    };

    let ws = tempfile::tempdir().unwrap();
    seed_new_040_families_fixture(ws.path());
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Cold run targeting the 6 new 0.4.0 operator families (`fn_value`, `match_arm`,
    //    `match_arm_guard`, `condition_negation`, `method_swap`, `select_arm`) + `arithmetic`
    //    (so `select_arm` arm body `v + 3` emits concrete sites).
    let selected_040 =
        "arithmetic,fn_value,match_arm,match_arm_guard,condition_negation,method_swap,select_arm";
    let run1 = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--operators",
            selected_040,
            "--output-dir",
            "target/turtles/new040-cold",
            "--export-v2",
            "exports/v2-new040.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run1.status.code(),
        Some(0),
        "cold 0.4.0-families run failed: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let outcomes1 = read_outcomes_jsonl(
        fs::read(ws.path().join("target/turtles/new040-cold/outcomes.jsonl"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    for expected_op in ["fn", "=>", "if", "cond", "saturating_add", "is_some", "+"] {
        assert!(
            outcomes1.iter().any(|o| o.operator == expected_op),
            "expected outcome for operator `{expected_op}` across new 0.4.0 families"
        );
    }

    // 2. Warm repeat run via `cargo-turtles` hits warm-cache v6 with 0 cache misses.
    let run2 = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--operators",
            selected_040,
            "--output-dir",
            "target/turtles/new040-warm",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run2.status.code(),
        Some(0),
        "warm 0.4.0-families repeat run failed: {}",
        String::from_utf8_lossy(&run2.stderr)
    );
    let diag2 = parse_diagnostics_stream(
        &ws.path()
            .join("target/turtles/new040-warm/diagnostics.jsonl"),
    );
    let done2 = diag2
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("mutant_execution_completed");
    assert_eq!(done2["fields"]["warm_fast_path"], true);
    assert!(done2["fields"]["cache_hits"].as_u64().unwrap_or(0) > 0);
    assert_eq!(done2["fields"]["cache_misses"], 0);

    // 3. Switching to a different subset of 0.4.0 families (`fn_value,method_swap`) isolates
    //    warm-cache and verdict-cache keys and logs `invalidation_reason == "scope_changed"`.
    let run_switch = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-v",
            "run",
            "--operators",
            "fn_value,method_swap",
            "--output-dir",
            "target/turtles/new040-switch",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_switch.status.code(),
        Some(0),
        "switched 0.4.0-families run failed: {}",
        String::from_utf8_lossy(&run_switch.stderr)
    );
    let diag_switch = parse_diagnostics_stream(
        &ws.path()
            .join("target/turtles/new040-switch/diagnostics.jsonl"),
    );
    let done_switch = diag_switch
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("mutant_execution_completed");
    assert_eq!(done_switch["fields"]["warm_fast_path"], false);
    assert_eq!(done_switch["fields"]["cache_hits"], 0);
    assert!(
        diag_switch
            .iter()
            .any(|r| r["fields"]["invalidation_reason"] == "scope_changed"),
        "expected scope_changed invalidation_reason on 0.4.0 family switch"
    );

    // 4. Simulate an on-disk 0.3.0 -> 0.4.0 upgrade in an isolated cache dir:
    //    First populate the default unfiltered cache, then rewrite `key-basis.json`,
    //    `warm-*.json`, and `score-series.json` to represent a 0.3.0 state (skip_rule_version = 5,
    //    7-family operator pairs, turtles_version = "0.3.0").
    let upgrade_cache = ".turtles/cache-upgrade";
    let seed_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--cache-dir",
            upgrade_cache,
            "--output-dir",
            "target/turtles/upgrade-seed",
        ])
        .output()
        .unwrap();
    assert_eq!(
        seed_run.status.code(),
        Some(0),
        "seed unfiltered run failed: {}",
        String::from_utf8_lossy(&seed_run.stderr)
    );

    // Seed 0.3.0 key-basis.json (`turtles_version = "0.3.0"`).
    let basis_path = ws.path().join(upgrade_cache).join("key-basis.json");
    let mut basis_json: JsonValue =
        serde_json::from_slice(&fs::read(&basis_path).unwrap()).unwrap();
    basis_json["turtles_version"] = JsonValue::String("0.3.0".to_owned());
    fs::write(&basis_path, serde_json::to_vec(&basis_json).unwrap()).unwrap();

    // Seed 0.3.0 verdict shard entries: rewrite each seeded `cache_key` in `.ndjson` shards
    // to a distinct valid 64-hex digest simulating 0.3.0-keyed entries (since 0.4.0 includes
    // `turtles_version = "0.4.0"` in `compute_verdict_cache_key`) so 0.4.0 misses cleanly and
    // classifies `invalidation_reason == "version_changed"` against `key-basis.json`.
    let v1_dir = ws.path().join(upgrade_cache).join("v1");
    for entry in fs::read_dir(&v1_dir).unwrap().filter_map(Result::ok) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("ndjson") {
            let raw = fs::read_to_string(&path).unwrap();
            let mut rewritten = String::new();
            for line in raw.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let mut val: JsonValue = serde_json::from_str(line).unwrap();
                if let Some(old_key) = val["cache_key"].as_str() {
                    let prefix = if old_key.starts_with('0') { '1' } else { '0' };
                    let simulated_030_key = format!("{prefix}{}", &old_key[1..]);
                    val["cache_key"] = JsonValue::String(simulated_030_key);
                }
                rewritten.push_str(&serde_json::to_string(&val).unwrap());
                rewritten.push('\n');
            }
            fs::write(&path, rewritten).unwrap();
        }
    }

    // Seed 0.3.0 warm-*.json (`turtles_version = "0.3.0"`, `skip_rule_version = 5`).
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
    assert_eq!(warm_files.len(), 1);
    let mut warm_json: JsonValue =
        serde_json::from_slice(&fs::read(&warm_files[0]).unwrap()).unwrap();
    warm_json["turtles_version"] = JsonValue::String("0.3.0".to_owned());
    warm_json["skip_rule_version"] = JsonValue::from(5_u32);
    fs::write(&warm_files[0], serde_json::to_vec(&warm_json).unwrap()).unwrap();

    // Seed 0.3.0 score-series.json (skip_rule_version = 5, 7-family pairs).
    let prior_series = ScoreSeriesSnapshot {
        schema_version: SCORE_SERIES_SCHEMA_VERSION,
        report_schema_version: REPORT_SCHEMA_VERSION,
        skip_rule_version: 5,
        allow_unsafe: false,
        operator_pairs: [
            ("+".to_owned(), "-".to_owned()),
            (">".to_owned(), ">=".to_owned()),
            ("&&".to_owned(), "||".to_owned()),
            ("|".to_owned(), "&".to_owned()),
            ("+=".to_owned(), "-=".to_owned()),
            ("!".to_owned(), "delete_not".to_owned()),
            ("true".to_owned(), "false".to_owned()),
        ]
        .into_iter()
        .collect(),
        series_id: Fingerprint::try_from("0".repeat(64)).unwrap(),
    };
    fs::write(
        ws.path().join(upgrade_cache).join("score-series.json"),
        prior_series.to_json_pretty().unwrap(),
    )
    .unwrap();

    // Run 0.4.0 against the seeded 0.3.0 cache state.
    let upgrade_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-v",
            "run",
            "--cache-dir",
            upgrade_cache,
            "--output-dir",
            "target/turtles/upgrade-040",
            "--export-v2",
            "exports/v2-upgrade.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        upgrade_run.status.code(),
        Some(0),
        "0.3.0 -> 0.4.0 upgrade run failed: {}",
        String::from_utf8_lossy(&upgrade_run.stderr)
    );

    let upgrade_diag = parse_diagnostics_stream(
        &ws.path()
            .join("target/turtles/upgrade-040/diagnostics.jsonl"),
    );
    let upgrade_done = upgrade_diag
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("mutant_execution_completed");
    assert_eq!(
        upgrade_done["fields"]["warm_fast_path"], false,
        "seeded 0.3.0 warm snapshot must trigger fail-closed cold fallback"
    );
    assert!(
        upgrade_diag
            .iter()
            .any(|r| r["fields"]["invalidation_reason"] == "version_changed"),
        "expected invalidation_reason == version_changed on 0.3.0 -> 0.4.0 upgrade"
    );

    let upgrade_report = RunReport::from_json_reader(
        fs::read(ws.path().join("target/turtles/upgrade-040/report.json"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let series_break = upgrade_report
        .score_series_break
        .expect("0.3.0 -> 0.4.0 upgrade must emit ScoreSeriesBreak");
    assert!(
        series_break
            .reasons
            .contains(&ScoreSeriesBreakReason::OperatorAdded),
        "expected OperatorAdded in score_series_break.reasons: {:?}",
        series_break.reasons
    );
    assert!(
        series_break
            .reasons
            .contains(&ScoreSeriesBreakReason::SkipRuleChanged),
        "expected SkipRuleChanged in score_series_break.reasons: {:?}",
        series_break.reasons
    );

    assert!(
        sum_metric_counter(
            &upgrade_diag,
            "turtles.rewrite.score_series_break_total",
            Some(("reason", "operator_added"))
        ) >= 1,
        "expected turtles.rewrite.score_series_break_total{{reason=operator_added}} >= 1"
    );
    assert!(
        sum_metric_counter(
            &upgrade_diag,
            "turtles.rewrite.score_series_break_total",
            Some(("reason", "skip_rule_changed"))
        ) >= 1,
        "expected turtles.rewrite.score_series_break_total{{reason=skip_rule_changed}} >= 1"
    );

    // Offline Stryker v2.0 export validates cleanly and reports framework.version == "0.5.5".
    let v2_validator = load_v2_validator();
    let v2_val: JsonValue =
        serde_json::from_slice(&fs::read(ws.path().join("exports/v2-upgrade.json")).unwrap())
            .unwrap();
    assert_eq!(v2_val["framework"]["version"], "0.5.5");
    if let Err(err) = v2_validator.validate(&v2_val) {
        panic!("0.5.5 upgrade Stryker v2.0 export failed offline schema validation: {err}");
    }

    // 5. Subsequent warm run via `cargo-turtles` resolves warm-cache v6 with 0 misses and
    //    clean `score_series_break == None` now that `score-series.json` is updated.
    let repeat_run = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--cache-dir",
            upgrade_cache,
            "--output-dir",
            "target/turtles/upgrade-040-repeat",
        ])
        .output()
        .unwrap();
    assert_eq!(
        repeat_run.status.code(),
        Some(0),
        "post-upgrade warm repeat failed: {}",
        String::from_utf8_lossy(&repeat_run.stderr)
    );
    let repeat_diag = parse_diagnostics_stream(
        &ws.path()
            .join("target/turtles/upgrade-040-repeat/diagnostics.jsonl"),
    );
    let repeat_done = repeat_diag
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("mutant_execution_completed");
    assert_eq!(repeat_done["fields"]["warm_fast_path"], true);
    assert_eq!(repeat_done["fields"]["cache_misses"], 0);
    let repeat_report = RunReport::from_json_reader(
        fs::read(
            ws.path()
                .join("target/turtles/upgrade-040-repeat/report.json"),
        )
        .unwrap()
        .as_slice(),
    )
    .unwrap();
    assert_eq!(repeat_report.score_series_break, None);

    // Target workspace tree remained strictly untouched throughout.
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);
}

fn seed_all_families_preview_and_upgrade_fixture(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "v041_catalog_demo"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"pub mod tokio {
    #[macro_export]
    macro_rules! __v041_select {
        (biased; $p:pat = $f:expr, if $g:expr => $b:expr, else => $e:expr $(,)?) => {{
            if $g {
                let $p = $f;
                $b
            } else {
                $e
            }
        }};
    }
    pub use __v041_select as select;
}

pub fn exercise_all_families(a: i32, b: i32, flag: bool, bits: u32, opt: Option<i32>) -> i32 {
    let mut acc = a + b;
    let cmp = a > b;
    let logic = cmp && flag;
    let mask = bits | 0b11u32;
    acc += 3;
    let inv = !flag;
    let lit = if inv { true } else { false };
    let matched = match a {
        v if v > 5 => v,
        2 => 11,
        _ => 1,
    };
    let sat = (mask as u32).saturating_add(1) as i32;
    let cond_val = if logic || lit { 10 } else { 20 };
    let opt_bonus = if opt.is_some() { 4 } else { 0 };
    let sel = tokio::select! {
        biased;
        v = b, if flag => {
            v + 7
        },
        else => {
            0
        },
    };
    acc + matched + sat + cond_val + opt_bonus + sel
}

#[cfg(test)]
mod tests {
    use super::exercise_all_families;

    #[test]
    fn covers_exercise_all_families() {
        let r1 = exercise_all_families(8, 3, true, 0b101, Some(1));
        let r2 = exercise_all_families(2, 5, false, 0b010, None);
        let r3 = exercise_all_families(1, 1, false, 0b001, Some(0));
        assert_ne!(r1, r2);
        assert_ne!(r2, r3);
        assert_eq!(r1, (8 + 3 + 3) + 8 + (0b111 + 1) + 10 + 4 + (3 + 7));
        assert_eq!(r2, (2 + 5 + 3) + 11 + (0b011 + 1) + 10 + 0 + 0);
        assert_eq!(r3, (1 + 1 + 3) + 1 + (0b011 + 1) + 10 + 4 + 0);
    }
}
"#,
    );
}

#[test]
fn v041_preview_operator_family_and_upgrade_catalog_identity() {
    use std::collections::BTreeSet;
    use turtles_model::{
        Fingerprint, OUTCOME_SCHEMA_VERSION, REPORT_SCHEMA_VERSION, SCORE_SERIES_SCHEMA_VERSION,
        ScoreSeriesBreakReason, ScoreSeriesSnapshot,
    };
    use turtles_rewrite::{OperatorRegistry, SKIP_RULE_VERSION};

    let ws = tempfile::tempdir().unwrap();
    seed_all_families_preview_and_upgrade_fixture(ws.path());
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Both `--list --format json` and `--dry-run --format json` across `turtles` and
    //    `cargo-turtles turtles` emit closed-enum `operator_family` with zero writes,
    //    ANSI/OSC-free JSON stdout, and empty stderr.
    let expected_direct_families: BTreeSet<OperatorFamily> = [
        OperatorFamily::Arithmetic,
        OperatorFamily::Comparison,
        OperatorFamily::Logical,
        OperatorFamily::Bitwise,
        OperatorFamily::CompoundAssign,
        OperatorFamily::Unary,
        OperatorFamily::BoolLiteral,
        OperatorFamily::FnValue,
        OperatorFamily::MatchArm,
        OperatorFamily::MatchArmGuard,
        OperatorFamily::ConditionNegation,
        OperatorFamily::MethodSwap,
    ]
    .into_iter()
    .collect();

    for (use_cargo, mode_flag) in [
        (false, "--list"),
        (false, "--dry-run"),
        (true, "--list"),
        (true, "--dry-run"),
    ] {
        let mut cmd = if use_cargo {
            let mut c = cargo_turtles_bin();
            c.arg("turtles");
            c
        } else {
            turtles_bin()
        };
        let out = cmd
            .current_dir(ws.path())
            .args(["run", mode_flag, "--format", "json"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "use_cargo={use_cargo} {mode_flag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "use_cargo={use_cargo} {mode_flag} emitted unexpected stderr: {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout_str = std::str::from_utf8(&out.stdout).expect("UTF-8 preview JSON");
        assert!(!stdout_str.contains('\x1b'));
        assert!(!stdout_str.contains('\x07'));

        let preview = DryRunPreview::from_json_reader(out.stdout.as_slice()).unwrap();
        let seen_families: BTreeSet<OperatorFamily> = preview
            .candidate_mutants
            .iter()
            .map(|c| c.operator_family)
            .collect();
        for family in &expected_direct_families {
            assert!(
                seen_families.contains(family),
                "preview ({mode_flag}, use_cargo={use_cargo}) missing operator_family {family:?}; saw {seen_families:?}"
            );
        }
        // Verify `select_arm` descent produced an arithmetic site inside `tokio::select!` (`v + 7`).
        assert!(
            preview
                .candidate_mutants
                .iter()
                .any(|c| c.operator_family == OperatorFamily::Arithmetic
                    && c.source_snippet.contains("v + 7")),
            "preview must include select_arm descended candidate with operator_family=arithmetic"
        );
    }

    // Excluding `select_arm` drops the `v + 7` site inside `tokio::select!` cleanly.
    let no_select = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--dry-run",
            "--format",
            "json",
            "--exclude-operators",
            "select_arm",
        ])
        .output()
        .unwrap();
    assert_eq!(no_select.status.code(), Some(0));
    assert!(no_select.stderr.is_empty());
    let no_select_preview = DryRunPreview::from_json_reader(no_select.stdout.as_slice()).unwrap();
    assert!(
        !no_select_preview
            .candidate_mutants
            .iter()
            .any(|c| c.source_snippet.contains("v + 7"))
    );
    assert!(!ws.path().join("target").exists());
    assert!(!ws.path().join(".turtles").exists());

    // 2. Fresh-cache live run emits `schema_version: 3`, `score_series_break: null`,
    //    populated `operator_set_digest` and `skip_rule_version: 7`, and untouched `outcomes.jsonl` v2.
    let expected_digest = OperatorRegistry::default_v1().operator_set_digest();
    let fresh_cache = ".turtles/cache-v041-fresh";
    let fresh_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--cache-dir",
            fresh_cache,
            "--output-dir",
            "target/turtles/v041-fresh",
        ])
        .output()
        .unwrap();
    assert!(
        matches!(fresh_out.status.code(), Some(0 | 2)),
        "fresh v041 run failed: {}",
        String::from_utf8_lossy(&fresh_out.stderr)
    );
    assert!(fresh_out.stdout.is_empty());

    let fresh_report = RunReport::from_json_reader(
        fs::read(ws.path().join("target/turtles/v041-fresh/report.json"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    assert_eq!(fresh_report.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(fresh_report.score_series_break, None);
    assert_eq!(
        fresh_report.operator_set_digest,
        Some(expected_digest.clone())
    );
    assert_eq!(fresh_report.skip_rule_version, Some(SKIP_RULE_VERSION));
    assert_eq!(fresh_report.skip_rule_version, Some(10));

    let fresh_outcomes = read_outcomes_jsonl(
        fs::read(ws.path().join("target/turtles/v041-fresh/outcomes.jsonl"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    assert!(!fresh_outcomes.is_empty());
    assert!(
        fresh_outcomes
            .iter()
            .all(|o| o.schema_version == OUTCOME_SCHEMA_VERSION)
    );

    // 3. Simulate on-disk 0.4.1 -> 0.5.0 upgrade (`turtles_version = "0.4.1"`,
    //    `skip_rule_version = 7`, rewritten `.ndjson` keys, and 13-family `score-series.json`
    //    at `skip_rule_version = 7`) and verify cache invalidation + `ScoreSeriesBreak { reasons: [SkipRuleChanged] }`.
    let basis_path = ws.path().join(fresh_cache).join("key-basis.json");
    let mut basis_json: JsonValue =
        serde_json::from_slice(&fs::read(&basis_path).unwrap()).unwrap();
    basis_json["turtles_version"] = JsonValue::String("0.4.1".to_owned());
    fs::write(&basis_path, serde_json::to_vec(&basis_json).unwrap()).unwrap();

    let v1_dir = ws.path().join(fresh_cache).join("v1");
    for entry in fs::read_dir(&v1_dir).unwrap().filter_map(Result::ok) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("ndjson") {
            let raw = fs::read_to_string(&path).unwrap();
            let mut rewritten = String::new();
            for line in raw.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let mut val: JsonValue = serde_json::from_str(line).unwrap();
                if let Some(old_key) = val["cache_key"].as_str() {
                    let prefix = if old_key.starts_with('0') { '1' } else { '0' };
                    val["cache_key"] = JsonValue::String(format!("{prefix}{}", &old_key[1..]));
                }
                rewritten.push_str(&serde_json::to_string(&val).unwrap());
                rewritten.push('\n');
            }
            fs::write(&path, rewritten).unwrap();
        }
    }

    for entry in fs::read_dir(&v1_dir).unwrap().filter_map(Result::ok) {
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("warm-") && n.ends_with(".json"))
        {
            let mut warm_json: JsonValue =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            warm_json["turtles_version"] = JsonValue::String("0.4.1".to_owned());
            warm_json["skip_rule_version"] = JsonValue::from(7_u32);
            fs::write(&path, serde_json::to_vec(&warm_json).unwrap()).unwrap();
        }
    }

    let current_series_path = ws.path().join(fresh_cache).join("score-series.json");
    let current_snap =
        ScoreSeriesSnapshot::from_json_reader(fs::read(&current_series_path).unwrap().as_slice())
            .unwrap();
    let prior_041_snap = ScoreSeriesSnapshot {
        schema_version: SCORE_SERIES_SCHEMA_VERSION,
        report_schema_version: REPORT_SCHEMA_VERSION,
        skip_rule_version: 7,
        allow_unsafe: false,
        operator_pairs: current_snap.operator_pairs,
        series_id: Fingerprint::try_from("0".repeat(64)).unwrap(),
    };
    fs::write(
        &current_series_path,
        prior_041_snap.to_json_pretty().unwrap(),
    )
    .unwrap();

    let upgrade_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-v",
            "run",
            "--cache-dir",
            fresh_cache,
            "--output-dir",
            "target/turtles/v050-upgrade",
        ])
        .output()
        .unwrap();
    assert!(
        matches!(upgrade_out.status.code(), Some(0 | 2)),
        "0.4.1 -> 0.5.0 upgrade run failed: {}",
        String::from_utf8_lossy(&upgrade_out.stderr)
    );

    let upgrade_diag = parse_diagnostics_stream(
        &ws.path()
            .join("target/turtles/v050-upgrade/diagnostics.jsonl"),
    );
    let upgrade_done = upgrade_diag
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("mutant_execution_completed");
    assert_eq!(upgrade_done["fields"]["warm_fast_path"], false);
    assert!(
        upgrade_diag
            .iter()
            .any(|r| r["fields"]["invalidation_reason"] == "version_changed"),
        "expected invalidation_reason == version_changed on 0.4.1 -> 0.5.0 upgrade"
    );

    let upgrade_report = RunReport::from_json_reader(
        fs::read(ws.path().join("target/turtles/v050-upgrade/report.json"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    assert_eq!(upgrade_report.operator_set_digest, Some(expected_digest));
    assert_eq!(upgrade_report.skip_rule_version, Some(10));
    let series_break = upgrade_report
        .score_series_break
        .expect("0.4.1 -> 0.5.0 upgrade must emit ScoreSeriesBreak");
    assert_eq!(
        series_break.reasons,
        vec![ScoreSeriesBreakReason::SkipRuleChanged]
    );

    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);
}
