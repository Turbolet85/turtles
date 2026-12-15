mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use assert_cmd::Command as AssertCommand;
use clap_verbosity_flag::{InfoLevel, Verbosity};
use common::{
    dp_has_str_attr, hash_tree_blake3_excluding_outputs, histogram_sample_count, load_v2_validator,
    parse_diagnostics_stream, slo_scale, sum_metric_counter, turtles_bin_path as turtles_bin,
    workspace_root, write_file,
};
use serde_json::Value as JsonValue;
use turtles_cli::stand::{
    StandBudgetConfig, StandEnvConfig, StandError, StandParityInput, StandWorkspaceKind,
    copy_workspace_readonly_to_isolated_dir, evaluate_and_record_stand_parity,
    hash_readonly_tree_blake3, parse_hyperfine_json, resolve_staged_targets,
    validate_mutation_exit_codes,
};
use turtles_cli::telemetry::os_type_label;
use turtles_cli::{DeploymentEnvironment, TelemetryConfig, init_stage1_scoped};
use turtles_model::{ExitCode, Verdict, WorkspaceRelPath};
use turtles_report::{
    CargoMutantsDiffExport, ExternalCargoMutantsOutcome, ReportMetrics,
    compare_cargo_mutants_parity, parse_cargo_mutants_outcomes_json, read_outcomes_jsonl,
    read_report_json,
};

fn has_span_with_attr(records: &[JsonValue], span_name: &str, key: &str, expected: &str) -> bool {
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
                    if span.get("name").and_then(JsonValue::as_str) != Some(span_name) {
                        continue;
                    }
                    if dp_has_str_attr(span, key, expected) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Builds a 100% offline, `std`-only 3-crate workspace (`stand_core`, `stand_engine`, `stand_app`)
/// covering all 13 `0.4.0` switchable operator families (arithmetic, comparison, logical, bitwise,
/// compound_assign, unary, bool_literal, fn_value, match_arm, match_arm_guard, condition_negation,
/// method_swap, and select_arm) with strong cross-crate tests, an intentional weak test (`Missed`),
/// an unreached function (`NoCoverage`), and a dedicated module for `--in-diff` scoping.
fn build_three_crate_stand_fixture(root: &Path) -> String {
    write_file(
        &root.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = [
    "crates/stand_core",
    "crates/stand_engine",
    "crates/stand_app",
]
"#,
    );

    write_file(
        &root.join("crates/stand_core/Cargo.toml"),
        r#"[package]
name = "stand_core"
version = "0.1.0"
edition = "2021"
publish = false
"#,
    );
    write_file(
        &root.join("crates/stand_core/src/lib.rs"),
        r#"pub fn add_vals(a: i32, b: i32) -> i32 {
    a + b
}

pub fn sub_vals(a: i32, b: i32) -> i32 {
    a - b
}

pub fn mul_vals(a: i32, b: i32) -> i32 {
    a * b
}

pub fn div_vals(a: i32, b: i32) -> i32 {
    a / b
}

pub fn negate_val(x: i32) -> i32 {
    -x
}

pub fn invert_flag(flag: bool) -> bool {
    !flag
}

pub fn is_greater(a: i32, b: i32) -> bool {
    a > b
}

pub fn is_at_least(a: i32, b: i32) -> bool {
    a >= b
}

pub fn is_equal(a: i32, b: i32) -> bool {
    a == b
}

pub fn both_true(a: bool, b: bool) -> bool {
    a && b
}

pub fn either_true(a: bool, b: bool) -> bool {
    a || b
}

pub fn weak_adjust(a: i32, b: i32) -> i32 {
    a + b
}

pub fn unreached_diagnostic(a: i32, b: i32) -> i32 {
    a + b
}

pub fn mask_bits(a: u32, b: u32) -> u32 {
    (a & b) | (b ^ 0x03)
}

pub fn accumulate(mut total: i32, step: i32) -> i32 {
    total += step;
    total
}

pub fn default_enabled(override_off: bool) -> bool {
    if override_off {
        false
    } else {
        true
    }
}

pub fn format_tag(id: i32) -> String {
    format!("tag-{id}")
}

pub fn checked_positive(x: i32) -> Option<i32> {
    if x > 0 {
        Some(x)
    } else {
        None
    }
}

pub fn parse_code(x: i32) -> Result<i32, &'static str> {
    if x >= 0 {
        Ok(x + 1)
    } else {
        Err("neg")
    }
}

pub fn collect_pair(a: i32, b: i32) -> Vec<i32> {
    vec![a, b]
}
"#,
    );

    write_file(
        &root.join("crates/stand_engine/Cargo.toml"),
        r#"[package]
name = "stand_engine"
version = "0.1.0"
edition = "2021"
publish = false

[dependencies]
stand_core = { path = "../stand_core" }
"#,
    );
    write_file(
        &root.join("crates/stand_engine/src/diff_target.rs"),
        r#"pub fn diff_scoped_score(base: i32, bonus: i32) -> i32 {
    let total = base + bonus;
    if total > 10 {
        total - 2
    } else {
        total + 3
    }
}
"#,
    );
    write_file(
        &root.join("crates/stand_engine/src/lib.rs"),
        r#"pub mod diff_target;

pub fn evaluate_pipeline(a: i32, b: i32, active: bool) -> i32 {
    let sum = stand_core::add_vals(a, b);
    let diff = stand_core::sub_vals(a, b);
    let prod = stand_core::mul_vals(a, b);
    if active && stand_core::is_greater(sum, diff) {
        prod + 1
    } else {
        stand_core::negate_val(diff)
    }
}

pub fn check_thresholds(x: i32, low: i32, high: i32) -> bool {
    let ok_low = stand_core::is_at_least(x, low);
    let ok_high = x <= high;
    stand_core::both_true(ok_low, ok_high) && x != 0
}

pub fn combine_flags(a: bool, b: bool) -> bool {
    stand_core::invert_flag(stand_core::either_true(a, b))
}

pub fn classify_level(level: i32, boost: bool) -> i32 {
    match level {
        n if boost && n > 0 => n + 10,
        1 => 100,
        2 => 200,
        _ => -1,
    }
}

pub fn bounded_mix(a: u32, b: u32, tag: Option<u32>) -> (u32, bool, u32) {
    let sum = a.saturating_add(b);
    let has_tag = tag.is_some();
    let low = a.min(b);
    (sum, has_tag, low)
}

pub mod tokio {
    #[macro_export]
    macro_rules! __stand_tokio_select {
        (biased; $p:pat = $f:expr, if $g:expr => $b:expr, else => $e:expr $(,)?) => {{
            if $g {
                let $p = $f;
                $b
            } else {
                $e
            }
        }};
    }
    pub use __stand_tokio_select as select;
}

pub fn select_route(flag: bool, x: i32, y: i32) -> i32 {
    tokio::select! {
        biased;
        v = x, if flag => v + y,
        else => x - y,
    }
}
"#,
    );

    write_file(
        &root.join("crates/stand_app/Cargo.toml"),
        r#"[package]
name = "stand_app"
version = "0.1.0"
edition = "2021"
publish = false

[dependencies]
stand_core = { path = "../stand_core" }
stand_engine = { path = "../stand_engine" }
"#,
    );
    write_file(
        &root.join("crates/stand_app/src/lib.rs"),
        r#"pub fn run_workflow(a: i32, b: i32) -> i32 {
    let base = stand_engine::evaluate_pipeline(a, b, true);
    let ratio = stand_core::div_vals(base + 12, 3);
    if stand_core::is_equal(a, b) || a < b {
        ratio - 1
    } else {
        ratio + 2
    }
}

#[cfg(test)]
mod tests {
    use super::run_workflow;

    #[test]
    fn strong_core_engine_and_app_checks() {
        assert_eq!(stand_core::add_vals(7, 3), 10);
        assert_eq!(stand_core::sub_vals(7, 3), 4);
        assert_eq!(stand_core::mul_vals(7, 3), 21);
        assert_eq!(stand_core::div_vals(20, 4), 5);
        assert_eq!(stand_core::negate_val(9), -9);
        assert!(!stand_core::invert_flag(true));
        assert!(stand_core::invert_flag(false));

        assert!(stand_core::is_greater(5, 4));
        assert!(!stand_core::is_greater(4, 4));
        assert!(!stand_core::is_greater(3, 4));

        assert!(stand_core::is_at_least(5, 4));
        assert!(stand_core::is_at_least(4, 4));
        assert!(!stand_core::is_at_least(3, 4));

        assert!(stand_core::is_equal(4, 4));
        assert!(!stand_core::is_equal(4, 5));

        assert!(stand_core::both_true(true, true));
        assert!(!stand_core::both_true(true, false));
        assert!(!stand_core::both_true(false, true));
        assert!(!stand_core::both_true(false, false));

        assert!(stand_core::either_true(true, false));
        assert!(stand_core::either_true(false, true));
        assert!(!stand_core::either_true(false, false));

        assert_eq!(stand_engine::evaluate_pipeline(5, 3, true), 16);
        assert_eq!(stand_engine::evaluate_pipeline(5, 3, false), -2);
        assert_eq!(stand_engine::evaluate_pipeline(5, -2, true), -7);

        assert!(stand_engine::check_thresholds(5, 1, 10));
        assert!(stand_engine::check_thresholds(1, 1, 10));
        assert!(stand_engine::check_thresholds(10, 1, 10));
        assert!(!stand_engine::check_thresholds(0, -5, 5));
        assert!(!stand_engine::check_thresholds(11, 1, 10));

        assert!(stand_engine::combine_flags(false, false));
        assert!(!stand_engine::combine_flags(true, false));
        assert!(!stand_engine::combine_flags(false, true));

        assert_eq!(stand_engine::diff_target::diff_scoped_score(8, 5), 11);
        assert_eq!(stand_engine::diff_target::diff_scoped_score(6, 4), 13);
        assert_eq!(stand_engine::diff_target::diff_scoped_score(3, 2), 8);

        assert_eq!(run_workflow(5, 3), 11);
        assert_eq!(run_workflow(3, 3), 6);
        assert_eq!(run_workflow(2, 4), 6);

        assert_eq!(stand_core::mask_bits(0b0110, 0b0101), 0b0110);
        assert_eq!(stand_core::mask_bits(0b0000, 0b0011), 0);
        assert_eq!(stand_core::mask_bits(0b0010, 0b0010), 0b0011);

        assert_eq!(stand_core::accumulate(10, 4), 14);
        assert_eq!(stand_core::accumulate(-3, 5), 2);

        assert!(!stand_core::default_enabled(true));
        assert!(stand_core::default_enabled(false));

        assert_eq!(stand_core::format_tag(7), "tag-7");
        assert_eq!(stand_core::checked_positive(5), Some(5));
        assert_eq!(stand_core::checked_positive(0), None);
        assert_eq!(stand_core::checked_positive(-2), None);
        assert_eq!(stand_core::parse_code(4), Ok(5));
        assert_eq!(stand_core::parse_code(0), Ok(1));
        assert_eq!(stand_core::parse_code(-1), Err("neg"));
        assert_eq!(stand_core::collect_pair(3, 8), vec![3, 8]);

        assert_eq!(stand_engine::classify_level(3, true), 13);
        assert_eq!(stand_engine::classify_level(3, false), -1);
        assert_eq!(stand_engine::classify_level(0, true), -1);
        assert_eq!(stand_engine::classify_level(-2, true), -1);
        assert_eq!(stand_engine::classify_level(1, false), 100);
        assert_eq!(stand_engine::classify_level(2, false), 200);
        assert_eq!(stand_engine::classify_level(9, false), -1);

        assert_eq!(stand_engine::bounded_mix(10, 3, Some(1)), (13, true, 3));
        assert_eq!(stand_engine::bounded_mix(2, 9, None), (11, false, 2));

        assert_eq!(stand_engine::select_route(true, 7, 3), 10);
        assert_eq!(stand_engine::select_route(false, 7, 3), 4);
    }

    #[test]
    fn weak_adjust_leaves_plus_to_minus_surviving() {
        assert_eq!(stand_core::weak_adjust(5, 0), 5);
    }
}
"#,
    );

    // Unified diff targeting `crates/stand_engine/src/diff_target.rs` lines 1-8.
    concat!(
        "--- a/crates/stand_engine/src/diff_target.rs\n",
        "+++ b/crates/stand_engine/src/diff_target.rs\n",
        "@@ -1,8 +1,8 @@\n",
        " pub fn diff_scoped_score(base: i32, bonus: i32) -> i32 {\n",
        "-    let total = base + bonus;\n",
        "+    let total = base + bonus;\n",
        "     if total > 10 {\n",
        "         total - 2\n",
        "     } else {\n",
        "         total + 3\n",
        "     }\n",
        " }\n",
    )
    .to_owned()
}

#[test]
fn stand_fixture_end_to_end_immutability_warm_cache_indiff_and_breakeven_telemetry() {
    let tmp = tempfile::tempdir().unwrap();
    let original_fixture = tmp.path().join("stand_fixture_orig");
    let diff_text = build_three_crate_stand_fixture(&original_fixture);
    let orig_hash_before = hash_readonly_tree_blake3(&original_fixture).expect("hash original");

    // Mirror read-only into an isolated TempDir working copy + isolated CARGO_TARGET_DIR.
    let mirror = tmp.path().join("stand_mirror");
    let copied = copy_workspace_readonly_to_isolated_dir(&original_fixture, &mirror)
        .expect("mirror stand fixture");
    assert!(copied >= 7, "expected >= 7 files mirrored, got {copied}");
    assert_eq!(
        hash_readonly_tree_blake3(&mirror).unwrap(),
        orig_hash_before,
        "mirrored tree must match original tree BLAKE3 hash"
    );

    let isolated_target = tmp.path().join("isolated_target");
    let plain_target = tmp.path().join("plain_target");

    // 1. Plain `cargo test --no-run --offline` baseline build duration.
    let plain_t0 = Instant::now();
    let plain_out = Command::new("cargo")
        .current_dir(&mirror)
        .args(["test", "--no-run", "--offline"])
        .env("CARGO_TARGET_DIR", &plain_target)
        .output()
        .expect("plain cargo test --no-run");
    let plain_ms = plain_t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        plain_out.status.success(),
        "plain cargo test --no-run failed: {}",
        String::from_utf8_lossy(&plain_out.stderr)
    );

    // 2. Cold single-build `turtles run` exporting v2.0 + cargo-mutants diff adapter under target/.
    let cold_t0 = Instant::now();
    let cold_out = AssertCommand::new(turtles_bin())
        .current_dir(&mirror)
        .env("CARGO_TARGET_DIR", &isolated_target)
        .args([
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/cold",
            "--export-v2",
            "target/turtles/exports/stand-v2.json",
            "--export-cargo-mutants-diff",
            "target/turtles/exports/stand-cm.json",
        ])
        .output()
        .expect("run cold turtles");
    let cold_ms = cold_t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        cold_out.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "expected exit 2 on stand fixture (weak_adjust + unreached_diagnostic), stderr: {}",
        String::from_utf8_lossy(&cold_out.stderr)
    );
    assert!(
        cold_out.stdout.is_empty(),
        "default turtles run must keep stdout empty"
    );

    let cold_report =
        read_report_json(fs::File::open(mirror.join("target/turtles/cold/report.json")).unwrap())
            .unwrap();
    let cold_outcomes = read_outcomes_jsonl(
        fs::File::open(mirror.join("target/turtles/cold/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(
        cold_outcomes.len() >= 50,
        "expanded 13-family stand fixture must produce >= 50 switchable mutants, got {}",
        cold_outcomes.len()
    );
    assert!(cold_report.verdicts.caught >= 40);
    assert!(cold_report.verdicts.missed >= 1);
    assert!(cold_report.verdicts.no_coverage >= 1);
    assert_eq!(
        cold_report.verdicts.unviable, 0,
        "expanded stand fixture must have zero false-positive pruning aborts/unviable mutants"
    );
    assert!(cold_report.declined_reason.is_none());
    assert!(cold_report.verdicts.unviable <= cold_report.verdicts.caught);

    let observed_ops: BTreeSet<&str> = cold_outcomes.iter().map(|o| o.operator.as_str()).collect();
    for expected_op in [
        "+",
        ">",
        "&&",
        "&",
        "+=",
        "!",
        "true",
        "fn",
        "=>",
        "if",
        "cond",
        "saturating_add",
        "is_some",
        "min",
    ] {
        assert!(
            observed_ops.contains(expected_op),
            "expected operator '{expected_op}' in expanded 13-family stand fixture, saw {observed_ops:?}"
        );
    }
    assert!(
        cold_outcomes.iter().any(|o| {
            o.enclosing_item_path
                .as_deref()
                .is_some_and(|p| p.contains("select_route"))
                && o.operator != "fn"
        }),
        "expected SelectArm descent mutants inside select_route"
    );

    let cold_records =
        parse_diagnostics_stream(&mirror.join("target/turtles/cold/diagnostics.jsonl"));
    assert_eq!(
        sum_metric_counter(&cold_records, "turtles.panics_total", None),
        0,
        "cold stand run must record 0 panics"
    );
    assert_eq!(
        sum_metric_counter(&cold_records, "report.schema_validation.error_total", None),
        0,
        "cold stand run must record 0 schema validation errors"
    );

    // Offline Stryker v2.0 schema validation.
    let validator = load_v2_validator();
    let v2_doc: JsonValue = serde_json::from_str(
        &fs::read_to_string(mirror.join("target/turtles/exports/stand-v2.json")).unwrap(),
    )
    .unwrap();
    assert!(validator.is_valid(&v2_doc), "Stryker v2.0 export invalid");

    // cargo-mutants diff-adapter export check.
    let cm_diff: CargoMutantsDiffExport = serde_json::from_str(
        &fs::read_to_string(mirror.join("target/turtles/exports/stand-cm.json")).unwrap(),
    )
    .unwrap();
    assert!(cm_diff.unviable_count <= cm_diff.caught_count);
    assert!(cm_diff.caught_count >= 15);

    // 3. Warm-cache re-run: 100% cache hit, 0 misses, turtles.run.warm.duration_ms recorded.
    let warm_t0 = Instant::now();
    let warm_out = AssertCommand::new(turtles_bin())
        .current_dir(&mirror)
        .env("CARGO_TARGET_DIR", &isolated_target)
        .args(["run", "--jobs", "2", "--output-dir", "target/turtles/warm"])
        .output()
        .expect("run warm turtles");
    let warm_ms = warm_t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        warm_out.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "warm run stderr: {}",
        String::from_utf8_lossy(&warm_out.stderr)
    );
    assert!(warm_out.stdout.is_empty());
    let warm_records =
        parse_diagnostics_stream(&mirror.join("target/turtles/warm/diagnostics.jsonl"));
    assert_eq!(
        sum_metric_counter(
            &warm_records,
            "turtles.cache.verdicts_total",
            Some(("result", "miss")),
        ),
        0,
        "warm run must incur 0 cache misses"
    );
    assert!(
        sum_metric_counter(
            &warm_records,
            "turtles.cache.verdicts_total",
            Some(("result", "hit")),
        ) > 0,
        "warm run must hit verdict cache"
    );
    assert_eq!(
        histogram_sample_count(
            &warm_records,
            "turtles.run.warm.duration_ms",
            Some(("os.type", os_type_label())),
        ),
        1,
        "warm run must emit turtles.run.warm.duration_ms"
    );
    assert_eq!(
        sum_metric_counter(&warm_records, "turtles.panics_total", None),
        0,
        "warm stand run must record 0 panics"
    );
    assert_eq!(
        sum_metric_counter(&warm_records, "report.schema_validation.error_total", None),
        0,
        "warm stand run must record 0 schema validation errors"
    );

    // 4. `--in-diff` scoped run targets strictly `crates/stand_engine/src/diff_target.rs`.
    write_file(&mirror.join("changes.diff"), &diff_text);
    let diff_out = AssertCommand::new(turtles_bin())
        .current_dir(&mirror)
        .env("CARGO_TARGET_DIR", &isolated_target)
        .args([
            "run",
            "--jobs",
            "2",
            "--in-diff",
            "changes.diff",
            "--output-dir",
            "out/in-diff",
        ])
        .output()
        .expect("run --in-diff turtles");
    assert_eq!(
        diff_out.status.code(),
        Some(ExitCode::Success.as_i32()),
        "--in-diff run stderr: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_outcomes =
        read_outcomes_jsonl(fs::File::open(mirror.join("out/in-diff/outcomes.jsonl")).unwrap())
            .unwrap();
    assert!(!diff_outcomes.is_empty());
    for rec in &diff_outcomes {
        assert_eq!(
            rec.file.as_str(),
            "crates/stand_engine/src/diff_target.rs",
            "--in-diff must execute only sites within diff_target.rs"
        );
        assert_eq!(rec.verdict, Verdict::Caught);
    }

    // 5. Evaluate hyperfine JSON v2 + parity + break-even telemetry into diagnostics.jsonl.
    let hf_payload = format!(
        r#"{{
            "results": [
                {{
                    "command": "turtles run",
                    "median": {t_sec:.4},
                    "max": {t_max:.4},
                    "times": [{t_sec:.4}, {t_max:.4}],
                    "exit_codes": [2, 2]
                }},
                {{
                    "command": "cargo mutants",
                    "median": {cm_sec:.4},
                    "max": {cm_max:.4},
                    "times": [{cm_sec:.4}, {cm_max:.4}],
                    "exit_codes": [2, 2]
                }}
            ]
        }}"#,
        t_sec = (cold_ms / 1000.0).max(0.01),
        t_max = ((cold_ms * 1.1) / 1000.0).max(0.02),
        cm_sec = ((cold_ms * 3.0) / 1000.0).max(0.05),
        cm_max = ((cold_ms * 3.2) / 1000.0).max(0.06),
    );
    let hf = parse_hyperfine_json(hf_payload.as_bytes()).expect("parse hyperfine JSON");
    for res in &hf.results {
        validate_mutation_exit_codes(&res.command, &res.exit_codes).expect("valid exit codes");
    }

    let synthetic_ref: Vec<ExternalCargoMutantsOutcome> = cm_diff
        .outcomes
        .iter()
        .map(|o| {
            let (genre, replacement, end_line, function_start_line) = match o.operator.as_str() {
                "fn" => (
                    Some("FnValue".to_owned()),
                    o.replacement.clone(),
                    Some(o.end_line),
                    Some(o.line),
                ),
                "=>" => (
                    Some("MatchArm".to_owned()),
                    String::new(),
                    Some(o.end_line),
                    None,
                ),
                "if" => (
                    Some("MatchArmGuard".to_owned()),
                    o.replacement.clone(),
                    Some(o.end_line),
                    None,
                ),
                "!" | "-" if o.replacement.starts_with("delete_") => (
                    Some("UnaryOperator".to_owned()),
                    String::new(),
                    Some(o.end_line),
                    None,
                ),
                _ => (
                    Some("BinaryOperator".to_owned()),
                    o.replacement.clone(),
                    Some(o.end_line),
                    None,
                ),
            };
            ExternalCargoMutantsOutcome {
                package: "stand".to_owned(),
                file: o.file.clone(),
                line: o.line,
                column: o.column,
                end_line,
                function_start_line,
                replacement,
                genre,
                summary: o.summary,
            }
        })
        .collect();

    let telemetry_ws = tempfile::tempdir().unwrap();
    let tcfg = TelemetryConfig {
        workspace_root: telemetry_ws.path().to_path_buf(),
        output_dir: WorkspaceRelPath::try_from("target/turtles/stand-e2e").unwrap(),
        deployment_env: DeploymentEnvironment::Ci,
        verbosity: Verbosity::<InfoLevel>::new(0, 0),
        enable_stderr: false,
    };
    let scoped = init_stage1_scoped(&tcfg).expect("init stage1 scoped");
    let diag_path = scoped.diagnostics_path().to_path_buf();
    let report_metrics = ReportMetrics::new(&scoped.meter("turtles-report"));

    let cold_overhead = (cold_ms / plain_ms.max(1.0)).min(1.5);
    let eval = evaluate_and_record_stand_parity(
        &StandParityInput {
            workspace_kind: StandWorkspaceKind::SyntheticStand,
            turtles_export: &cm_diff,
            reference_outcomes: &synthetic_ref,
            turtles_median_ms: hf.results[0].median_secs * 1000.0,
            cargo_mutants_median_ms: hf.results[1].median_secs * 1000.0,
            turtles_max_ms: Some(hf.results[0].max_secs * 1000.0),
            cargo_mutants_max_ms: Some(hf.results[1].max_secs * 1000.0),
            cold_overhead_ratio: Some(cold_overhead),
            warm_run_duration_ms: Some(warm_ms),
            scratch_disk_ratio: Some(0.5),
            in_diff_duration_secs: None,
            budgets: StandBudgetConfig::default(),
        },
        Some(scoped.instruments()),
        Some(&report_metrics),
    )
    .expect("stand parity evaluation");
    assert_eq!(eval.parity.false_caught_count, 0);
    assert!(eval.parity.matched_sites >= 50);
    assert!(eval.parity.matched_fn_value_sites > 0);
    assert!(eval.parity.matched_match_arm_sites > 0);
    assert!(eval.parity.matched_match_arm_guard_sites > 0);
    assert!(eval.parity.matched_caught_agreement > 0);
    assert!(eval.parity.matched_missed_agreement > 0);
    assert!(eval.breakeven_median_ratio <= 0.75);

    scoped.shutdown();

    let diag_records = parse_diagnostics_stream(&diag_path);
    assert_eq!(
        sum_metric_counter(&diag_records, "turtles.panics_total", None),
        0,
        "stand telemetry stream must record 0 panics"
    );
    assert_eq!(
        sum_metric_counter(&diag_records, "report.schema_validation.error_total", None),
        0,
        "stand telemetry stream must record 0 schema validation errors"
    );
    assert_eq!(
        histogram_sample_count(
            &diag_records,
            "turtles.run.breakeven_ratio",
            Some(("os.type", os_type_label())),
        ),
        1,
        "diagnostics.jsonl must record turtles.run.breakeven_ratio with os.type label"
    );
    assert_eq!(
        histogram_sample_count(
            &diag_records,
            "turtles.build.overhead_ratio",
            Some(("os.type", os_type_label())),
        ),
        1,
        "diagnostics.jsonl must record turtles.build.overhead_ratio"
    );
    assert_eq!(
        sum_metric_counter(&diag_records, "turtles.parity.false_caught_total", None),
        0,
        "turtles.parity.false_caught_total must remain 0"
    );
    assert!(
        has_span_with_attr(
            &diag_records,
            "report.export_cargo_mutants_diff",
            "parity_workspace",
            "synthetic-stand",
        ),
        "diagnostics.jsonl must include report.export_cargo_mutants_diff span with parity_workspace=synthetic-stand"
    );

    // 6. Prove original fixture tree was never modified.
    assert_eq!(
        hash_readonly_tree_blake3(&original_fixture).unwrap(),
        orig_hash_before,
        "original fixture BLAKE3 hash must remain strictly identical"
    );
}

#[test]
fn live_cargo_mutants_stand_parity_and_breakeven_ratio_proof() {
    let env_cfg = StandEnvConfig::from_env();
    let cm_available = Command::new("cargo")
        .args(["mutants", "--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !cm_available {
        if env_cfg.require_live_cargo_mutants {
            panic!(
                "TURTLES_REQUIRE_LIVE_CARGO_MUTANTS=1 is set but `cargo mutants --version` is unavailable"
            );
        }
        return;
    }

    let scale = slo_scale();
    let tmp = tempfile::tempdir().unwrap();
    let original_fixture = tmp.path().join("live_stand_orig");
    let _ = build_three_crate_stand_fixture(&original_fixture);
    let orig_hash_before = hash_readonly_tree_blake3(&original_fixture).expect("hash original");

    // Mirror read-only into separate isolated directories for turtles and cargo-mutants.
    let turtles_ws = tmp.path().join("turtles_mirror");
    let turtles_target = tmp.path().join("turtles_target");
    copy_workspace_readonly_to_isolated_dir(&original_fixture, &turtles_ws)
        .expect("mirror for turtles");

    let cm_ws = tmp.path().join("cm_mirror");
    let cm_out = tmp.path().join("cm_out");
    let cm_target = tmp.path().join("cm_target");
    fs::create_dir_all(&cm_target).unwrap();
    copy_workspace_readonly_to_isolated_dir(&original_fixture, &cm_ws)
        .expect("mirror for cargo-mutants");

    // 1. Run turtles on the >= 20-mutant 3-crate stand fixture.
    let turtles_t0 = Instant::now();
    let turtles_out = AssertCommand::new(turtles_bin())
        .current_dir(&turtles_ws)
        .env("CARGO_TARGET_DIR", &turtles_target)
        .args([
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "out",
            "--export-cargo-mutants-diff",
            "out/cm-diff.json",
        ])
        .output()
        .expect("run turtles on live stand fixture");
    let turtles_ms = turtles_t0.elapsed().as_secs_f64() * 1000.0;
    let turtles_code = turtles_out.status.code().unwrap_or(-1);
    validate_mutation_exit_codes("turtles run", &[turtles_code]).unwrap_or_else(|e| {
        panic!(
            "turtles failed on live stand fixture ({e}): {}",
            String::from_utf8_lossy(&turtles_out.stderr)
        )
    });

    let turtles_diff: CargoMutantsDiffExport =
        serde_json::from_str(&fs::read_to_string(turtles_ws.join("out/cm-diff.json")).unwrap())
            .unwrap();
    assert!(
        turtles_diff.outcomes.len() >= 20,
        "expected >= 20 stand fixture mutants, got {}",
        turtles_diff.outcomes.len()
    );

    // 2. Run live `cargo-mutants 27.1.0` on its isolated mirror without sharing CARGO_TARGET_DIR
    // across parallel workers (shared CARGO_TARGET_DIR with --jobs > 1 causes worker binary races).
    let cm_t0 = Instant::now();
    let cm_run = Command::new("cargo")
        .args([
            "mutants",
            "--dir",
            cm_ws.to_str().unwrap(),
            "--output",
            cm_out.to_str().unwrap(),
            "--test-workspace=true",
            "--no-shuffle",
            "--jobs",
            "2",
        ])
        .env_remove("CARGO_TARGET_DIR")
        .env("TMPDIR", &cm_target)
        .output()
        .expect("run live cargo mutants");
    let cm_ms = cm_t0.elapsed().as_secs_f64() * 1000.0;
    let cm_code = cm_run.status.code().unwrap_or(-1);
    validate_mutation_exit_codes("cargo mutants", &[cm_code]).unwrap_or_else(|e| {
        panic!(
            "live cargo-mutants failed ({e}): {}",
            String::from_utf8_lossy(&cm_run.stderr)
        )
    });

    let cm_outcomes_path = cm_out.join("mutants.out/outcomes.json");
    let cm_outcomes = parse_cargo_mutants_outcomes_json(
        fs::File::open(&cm_outcomes_path).expect("open live cargo-mutants outcomes.json"),
    )
    .expect("parse live cargo-mutants outcomes.json");
    assert!(!cm_outcomes.is_empty());

    // 3. Evaluate parity & break-even ratio and emit turtles.run.breakeven_ratio into diagnostics.jsonl.
    let telemetry_ws = tempfile::tempdir().unwrap();
    let tcfg = TelemetryConfig {
        workspace_root: telemetry_ws.path().to_path_buf(),
        output_dir: WorkspaceRelPath::try_from("target/turtles/live-stand-parity").unwrap(),
        deployment_env: DeploymentEnvironment::Ci,
        verbosity: Verbosity::<InfoLevel>::new(0, 0),
        enable_stderr: false,
    };
    let scoped = init_stage1_scoped(&tcfg).expect("init stage1 scoped");
    let diag_path = scoped.diagnostics_path().to_path_buf();
    let report_metrics = ReportMetrics::new(&scoped.meter("turtles-report"));

    let mut budgets = StandBudgetConfig::default();
    budgets.max_breakeven_median *= scale;
    budgets.max_breakeven_max *= scale;

    let eval = evaluate_and_record_stand_parity(
        &StandParityInput {
            workspace_kind: StandWorkspaceKind::SyntheticStand,
            turtles_export: &turtles_diff,
            reference_outcomes: &cm_outcomes,
            turtles_median_ms: turtles_ms,
            cargo_mutants_median_ms: cm_ms,
            turtles_max_ms: None,
            cargo_mutants_max_ms: None,
            cold_overhead_ratio: None,
            warm_run_duration_ms: None,
            scratch_disk_ratio: None,
            in_diff_duration_secs: None,
            budgets,
        },
        Some(scoped.instruments()),
        Some(&report_metrics),
    )
    .expect("live cargo-mutants stand parity & break-even proof");

    scoped.shutdown();

    eprintln!(
        "live_cargo_mutants_stand_parity_and_breakeven_ratio_proof (scale={scale}x): turtles_ms={turtles_ms:.1} cargo_mutants_ms={cm_ms:.1} breakeven_ratio={:.3}x compared={} matched_sites={} fn_value={} match_arm={} match_arm_guard={} caught_agree={} missed_agree={} turtles_caught={} turtles_missed={} turtles_unviable={} false_caught={}",
        eval.breakeven_median_ratio,
        eval.parity.reference_compared_sites,
        eval.parity.matched_sites,
        eval.parity.matched_fn_value_sites,
        eval.parity.matched_match_arm_sites,
        eval.parity.matched_match_arm_guard_sites,
        eval.parity.matched_caught_agreement,
        eval.parity.matched_missed_agreement,
        eval.parity.turtles_caught,
        eval.parity.turtles_missed_or_no_coverage,
        eval.parity.turtles_unviable,
        eval.parity.false_caught_count,
    );

    assert!(
        eval.parity.matched_sites >= 30,
        "expected >= 30 shared mutation sites across 0.4.0 families, got {:?}",
        eval.parity
    );
    assert!(
        eval.parity.matched_fn_value_sites > 0,
        "expected live FnValue parity matches > 0, got {:?}",
        eval.parity
    );
    assert!(
        eval.parity.matched_match_arm_sites > 0,
        "expected live MatchArm parity matches > 0, got {:?}",
        eval.parity
    );
    assert!(
        eval.parity.matched_match_arm_guard_sites > 0,
        "expected live MatchArmGuard parity matches > 0, got {:?}",
        eval.parity
    );
    assert!(
        eval.parity.matched_caught_agreement > 0,
        "expected live caught agreement > 0, got {:?}",
        eval.parity
    );
    assert!(
        eval.parity.matched_missed_agreement > 0,
        "expected live missed agreement > 0, got {:?}",
        eval.parity
    );
    assert_eq!(eval.parity.false_caught_count, 0);
    assert!(!eval.parity.unviable_exceeds_caught);
    assert!(eval.breakeven_median_ratio <= 0.75 * scale);
    assert!(eval.parity.is_healthy());

    let turtles_run_records = parse_diagnostics_stream(&turtles_ws.join("out/diagnostics.jsonl"));
    assert_eq!(
        sum_metric_counter(&turtles_run_records, "turtles.panics_total", None),
        0,
        "live turtles run must record 0 panics"
    );
    assert_eq!(
        sum_metric_counter(
            &turtles_run_records,
            "report.schema_validation.error_total",
            None
        ),
        0,
        "live turtles run must record 0 schema validation errors"
    );

    let records = parse_diagnostics_stream(&diag_path);
    assert_eq!(
        sum_metric_counter(&records, "turtles.panics_total", None),
        0
    );
    assert_eq!(
        sum_metric_counter(&records, "report.schema_validation.error_total", None),
        0
    );
    assert_eq!(
        histogram_sample_count(
            &records,
            "turtles.run.breakeven_ratio",
            Some(("os.type", os_type_label())),
        ),
        1,
        "live stand parity must emit turtles.run.breakeven_ratio with os.type label"
    );
    assert_eq!(
        sum_metric_counter(&records, "turtles.parity.false_caught_total", None),
        0
    );

    assert_eq!(
        hash_readonly_tree_blake3(&original_fixture).unwrap(),
        orig_hash_before,
        "original fixture must remain strictly untouched"
    );
}

fn find_first_rs_file_rel(root: &Path) -> Option<String> {
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir).ok()?.flatten().collect();
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".git" || name == "target" {
                continue;
            }
            let full = dir.join(&name);
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let Ok(meta) = fs::symlink_metadata(&full) else {
                continue;
            };
            if meta.file_type().is_dir() {
                stack.push((full, child_rel));
            } else if meta.file_type().is_file() && child_rel.ends_with(".rs") {
                return Some(child_rel);
            }
        }
    }
    None
}

#[test]
fn opt_in_real_external_workspaces_stand_parity_and_hyperfine_budgets() {
    // Always verify fail-closed target resolution with pure in-memory StandEnvConfig (zero env mutation).
    assert!(
        resolve_staged_targets(&StandEnvConfig::default())
            .expect("empty env config resolves cleanly")
            .is_empty()
    );
    let tmp_check = tempfile::tempdir().unwrap();
    let bad_missing = StandEnvConfig {
        real_workspaces_dir: Some(tmp_check.path().join("missing-stand-root")),
        ..StandEnvConfig::default()
    };
    assert!(matches!(
        resolve_staged_targets(&bad_missing),
        Err(StandError::InvalidTarget { .. })
    ));
    let empty_dir = tmp_check.path().join("no_cargo_toml");
    fs::create_dir_all(&empty_dir).unwrap();
    let bad_manifest = StandEnvConfig {
        reference_driver_override: Some(empty_dir),
        ..StandEnvConfig::default()
    };
    assert!(matches!(
        resolve_staged_targets(&bad_manifest),
        Err(StandError::InvalidTarget { .. })
    ));

    // Read opt-in staged stand env configuration; skip cleanly when unset so PR CI stays green.
    let env_cfg = StandEnvConfig::from_env();
    if !env_cfg.has_staged_targets() {
        return;
    }

    let targets = resolve_staged_targets(&env_cfg)
        .expect("opt-in staged stand env var set, but target resolution failed closed");
    assert!(
        !targets.is_empty(),
        "opt-in staged stand config must resolve at least one valid target"
    );

    let cm_available = Command::new("cargo")
        .args(["mutants", "--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(
        cm_available,
        "staged real-workspace stand requires `cargo-mutants` in PATH"
    );

    let hyperfine_available = Command::new("hyperfine")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if env_cfg.require_hyperfine {
        assert!(
            hyperfine_available,
            "TURTLES_REQUIRE_HYPERFINE=1 is set but `hyperfine` is unavailable"
        );
    }

    let scale = slo_scale();
    let mut budgets = StandBudgetConfig::default();
    budgets.max_cold_overhead_ratio *= scale;
    budgets.max_breakeven_median *= scale;
    budgets.max_breakeven_max *= scale;

    for target in targets {
        let orig_hash_before = hash_readonly_tree_blake3(&target.root)
            .unwrap_or_else(|e| panic!("hash staged target {}: {e}", target.kind.as_label()));

        let run_tmp = tempfile::tempdir().unwrap();
        let turtles_mirror = run_tmp.path().join("turtles_mirror");
        let cm_mirror = run_tmp.path().join("cm_mirror");
        let plain_target = run_tmp.path().join("plain_target");
        let turtles_target = run_tmp.path().join("turtles_target");
        let cm_target = run_tmp.path().join("cm_target");
        let cm_out = run_tmp.path().join("cm_out");
        fs::create_dir_all(&cm_target).unwrap();

        copy_workspace_readonly_to_isolated_dir(&target.root, &turtles_mirror)
            .expect("mirror target for turtles");
        copy_workspace_readonly_to_isolated_dir(&target.root, &cm_mirror)
            .expect("mirror target for cargo-mutants");

        // Plain cold build baseline.
        let plain_t0 = Instant::now();
        let plain_out = Command::new("cargo")
            .current_dir(&turtles_mirror)
            .args(["test", "--no-run"])
            .env("CARGO_TARGET_DIR", &plain_target)
            .output()
            .expect("plain cargo test --no-run on staged target");
        let plain_ms = plain_t0.elapsed().as_secs_f64() * 1000.0;
        assert!(
            plain_out.status.success(),
            "plain cargo test --no-run failed on {}: {}",
            target.kind.as_label(),
            String::from_utf8_lossy(&plain_out.stderr)
        );

        // Execute turtles and export cargo-mutants diff adapter.
        let turtles_t0 = Instant::now();
        let turtles_out = AssertCommand::new(turtles_bin())
            .current_dir(&turtles_mirror)
            .env("CARGO_TARGET_DIR", &turtles_target)
            .args([
                "run",
                "--output-dir",
                "out",
                "--export-cargo-mutants-diff",
                "out/cm-diff.json",
            ])
            .output()
            .expect("run turtles on staged target");
        let mut turtles_median_ms = turtles_t0.elapsed().as_secs_f64() * 1000.0;
        let mut turtles_max_ms = None;
        let turtles_code = turtles_out.status.code().unwrap_or(-1);
        validate_mutation_exit_codes("turtles run", &[turtles_code]).unwrap_or_else(|e| {
            panic!(
                "turtles failed on {} ({e}): {}",
                target.kind.as_label(),
                String::from_utf8_lossy(&turtles_out.stderr)
            )
        });
        let turtles_diff: CargoMutantsDiffExport = serde_json::from_str(
            &fs::read_to_string(turtles_mirror.join("out/cm-diff.json")).unwrap(),
        )
        .unwrap();

        // Optional reference-driver `--in-diff` minutes budget check.
        let mut in_diff_secs = None;
        if target.kind == StandWorkspaceKind::ReferenceDriver
            && let Some(rs_rel) = find_first_rs_file_rel(&turtles_mirror)
        {
            let synth_diff = format!(
                "--- a/{rs_rel}\n+++ b/{rs_rel}\n@@ -1,0 +1,1 @@\n+// stand in-diff probe\n"
            );
            write_file(&turtles_mirror.join("stand-probe.diff"), &synth_diff);
            let id_t0 = Instant::now();
            let id_out = AssertCommand::new(turtles_bin())
                .current_dir(&turtles_mirror)
                .env("CARGO_TARGET_DIR", &turtles_target)
                .args([
                    "run",
                    "--in-diff",
                    "stand-probe.diff",
                    "--output-dir",
                    "out-indiff",
                ])
                .output()
                .expect("run reference-driver --in-diff");
            let elapsed = id_t0.elapsed().as_secs_f64();
            let id_code = id_out.status.code().unwrap_or(-1);
            validate_mutation_exit_codes("turtles run --in-diff", &[id_code]).unwrap();
            in_diff_secs = Some(elapsed);
        }

        // Execute live cargo-mutants 27.1.0 with isolated per-worker build directories.
        let cm_t0 = Instant::now();
        let cm_run = Command::new("cargo")
            .args([
                "mutants",
                "--dir",
                cm_mirror.to_str().unwrap(),
                "--output",
                cm_out.to_str().unwrap(),
                "--test-workspace=true",
                "--no-shuffle",
            ])
            .env_remove("CARGO_TARGET_DIR")
            .env("TMPDIR", &cm_target)
            .output()
            .expect("run cargo mutants on staged target");
        let mut cm_median_ms = cm_t0.elapsed().as_secs_f64() * 1000.0;
        let mut cm_max_ms = None;
        let cm_code = cm_run.status.code().unwrap_or(-1);
        validate_mutation_exit_codes("cargo mutants", &[cm_code]).unwrap_or_else(|e| {
            panic!(
                "cargo-mutants failed on {} ({e}): {}",
                target.kind.as_label(),
                String::from_utf8_lossy(&cm_run.stderr)
            )
        });

        let cm_outcomes = parse_cargo_mutants_outcomes_json(
            fs::File::open(cm_out.join("mutants.out/outcomes.json"))
                .expect("open staged cargo-mutants outcomes.json"),
        )
        .expect("parse staged cargo-mutants outcomes.json");

        // When hyperfine is available, collect 3-run median/max via hyperfine --export-json.
        if hyperfine_available {
            let hf_json = run_tmp.path().join("hyperfine.json");
            let hf_out = Command::new("hyperfine")
                .args([
                    "--warmup",
                    "0",
                    "--runs",
                    "3",
                    "--ignore-failure",
                    "--export-json",
                    hf_json.to_str().unwrap(),
                    "--prepare",
                    &format!("rm -rf '{}'", run_tmp.path().join("hf_cache").display()),
                    &format!(
                        "CARGO_TARGET_DIR='{}' '{}' run --cache-dir '{}' --output-dir out-hf",
                        turtles_target.display(),
                        turtles_bin().display(),
                        ".turtles/hf-cache",
                    ),
                    &format!(
                        "env -u CARGO_TARGET_DIR TMPDIR='{}' cargo mutants --dir '{}' --output '{}' --test-workspace=true --no-shuffle",
                        cm_target.display(),
                        cm_mirror.display(),
                        run_tmp.path().join("hf_cm_out").display(),
                    ),
                ])
                .current_dir(&turtles_mirror)
                .output()
                .expect("run hyperfine");
            assert!(
                hf_out.status.success(),
                "hyperfine failed on {}: {}",
                target.kind.as_label(),
                String::from_utf8_lossy(&hf_out.stderr)
            );
            let parsed_hf = parse_hyperfine_json(fs::File::open(&hf_json).unwrap())
                .expect("parse hyperfine export");
            assert_eq!(parsed_hf.results.len(), 2);
            for r in &parsed_hf.results {
                validate_mutation_exit_codes(&r.command, &r.exit_codes)
                    .expect("hyperfine exit codes must be strictly in {0, 2}");
            }
            turtles_median_ms = parsed_hf.results[0].median_secs * 1000.0;
            turtles_max_ms = Some(parsed_hf.results[0].max_secs * 1000.0);
            cm_median_ms = parsed_hf.results[1].median_secs * 1000.0;
            cm_max_ms = Some(parsed_hf.results[1].max_secs * 1000.0);
        }

        let telemetry_ws = tempfile::tempdir().unwrap();
        let tcfg = TelemetryConfig {
            workspace_root: telemetry_ws.path().to_path_buf(),
            output_dir: WorkspaceRelPath::try_from(format!(
                "target/turtles/stand-{}",
                target.kind.as_label()
            ))
            .unwrap(),
            deployment_env: DeploymentEnvironment::Ci,
            verbosity: Verbosity::<InfoLevel>::new(0, 0),
            enable_stderr: false,
        };
        let scoped = init_stage1_scoped(&tcfg).expect("init stage1 scoped");
        let diag_path = scoped.diagnostics_path().to_path_buf();
        let report_metrics = ReportMetrics::new(&scoped.meter("turtles-report"));

        let eval = evaluate_and_record_stand_parity(
            &StandParityInput {
                workspace_kind: target.kind,
                turtles_export: &turtles_diff,
                reference_outcomes: &cm_outcomes,
                turtles_median_ms,
                cargo_mutants_median_ms: cm_median_ms,
                turtles_max_ms,
                cargo_mutants_max_ms: cm_max_ms,
                cold_overhead_ratio: Some(turtles_median_ms / plain_ms.max(1.0)),
                warm_run_duration_ms: None,
                scratch_disk_ratio: None,
                in_diff_duration_secs: in_diff_secs,
                budgets,
            },
            Some(scoped.instruments()),
            Some(&report_metrics),
        )
        .unwrap_or_else(|e| {
            panic!(
                "staged stand {} failed budgets: {e}",
                target.kind.as_label()
            )
        });

        scoped.shutdown();

        let turtles_run_records =
            parse_diagnostics_stream(&turtles_mirror.join("out/diagnostics.jsonl"));
        assert_eq!(
            sum_metric_counter(&turtles_run_records, "turtles.panics_total", None),
            0,
            "staged stand {} recorded non-zero turtles.panics_total",
            target.kind.as_label()
        );
        assert_eq!(
            sum_metric_counter(
                &turtles_run_records,
                "report.schema_validation.error_total",
                None
            ),
            0,
            "staged stand {} recorded non-zero report.schema_validation.error_total",
            target.kind.as_label()
        );

        let records = parse_diagnostics_stream(&diag_path);
        assert_eq!(
            sum_metric_counter(&records, "turtles.panics_total", None),
            0
        );
        assert_eq!(
            sum_metric_counter(&records, "report.schema_validation.error_total", None),
            0
        );
        assert_eq!(
            histogram_sample_count(
                &records,
                "turtles.run.breakeven_ratio",
                Some(("os.type", os_type_label())),
            ),
            1
        );
        assert!(has_span_with_attr(
            &records,
            "report.export_cargo_mutants_diff",
            "parity_workspace",
            target.kind.as_label(),
        ));

        eprintln!(
            "staged stand {}: breakeven_median={:.3}x compared={} matched={} fn_value={} match_arm={} match_arm_guard={} caught_agree={} missed_agree={} caught={} unviable={} false_caught={}",
            target.kind.as_label(),
            eval.breakeven_median_ratio,
            eval.parity.reference_compared_sites,
            eval.parity.matched_sites,
            eval.parity.matched_fn_value_sites,
            eval.parity.matched_match_arm_sites,
            eval.parity.matched_match_arm_guard_sites,
            eval.parity.matched_caught_agreement,
            eval.parity.matched_missed_agreement,
            eval.parity.turtles_caught,
            eval.parity.turtles_unviable,
            eval.parity.false_caught_count,
        );

        // Prove original external sibling repository was NEVER written to.
        assert_eq!(
            hash_readonly_tree_blake3(&target.root).unwrap(),
            orig_hash_before,
            "staged sibling repository {} was mutated!",
            target.kind.as_label()
        );
    }
}

fn build_v5_const_fn_and_weak_mutation_fixture(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "v5_parity_suite"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );

    write_file(
        &root.join("src/lib.rs"),
        r#"// Stage-1 runtime-only const fn: `const` is stripped cleanly in Stage 1.
pub const fn runtime_scale(a: i32, b: i32) -> i32 {
    a * b + 1
}

// Stage-2 compile-time const fn: called from CTFE below (restored on E0015),
// and mutating `b + 1` -> `b - 1` triggers an E0080 division-by-zero CTFE trap.
pub const fn ctfe_div(a: i32, b: i32) -> i32 {
    a / (b + 1)
}

// Stage-2 compile-time const fn verified by const evaluation assertions.
pub const fn ctfe_sum(a: i32, b: i32) -> i32 {
    a + b
}

pub const CTFE_DIV_OUT: i32 = ctfe_div(12, 1);
pub const CTFE_SUM_OUT: i32 = ctfe_sum(7, 3);

// Weak-mutation locally non-diverging site: only called with x = 1, so `x < 5`
// and `x <= 5` never diverge locally (`not_infected` short-circuit).
pub fn weak_uninfected_cmp(x: i32) -> bool {
    x < 5
}

// Weak-mutation locally non-diverging logical site: only called with equal booleans,
// so `a && b` and `a || b` never diverge locally (`not_infected` short-circuit).
pub fn weak_uninfected_logic(a: bool, b: bool) -> bool {
    a && b
}

// Weak-mutation diverging site with strong boundary tests (all mutations caught).
pub fn strong_boundary_cmp(x: i32, limit: i32) -> bool {
    x < limit
}

// Weak-mutation diverging site whose mutation diverges locally yet survives weak test.
pub fn diverging_missed_cmp(x: i32) -> bool {
    let flag = x < 5;
    flag || !flag
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exercises_const_fn_stage1_and_stage2() {
        assert_eq!(runtime_scale(3, 4), 13);
        assert_eq!(runtime_scale(2, 5), 11);
        assert_eq!(runtime_scale(0, 5), 1);
        assert_eq!(CTFE_DIV_OUT, 6);
        assert_eq!(CTFE_SUM_OUT, 10);
        assert_eq!(ctfe_div(20, 3), 5);
        assert_eq!(ctfe_sum(4, 9), 13);
    }

    #[test]
    fn exercises_weak_mutation_uninfected_and_diverging_sites() {
        assert!(weak_uninfected_cmp(1));
        assert!(weak_uninfected_logic(true, true));
        assert!(!weak_uninfected_logic(false, false));

        assert!(strong_boundary_cmp(2, 5));
        assert!(!strong_boundary_cmp(5, 5));
        assert!(!strong_boundary_cmp(7, 5));

        assert!(diverging_missed_cmp(10));
    }
}
"#,
    );
}

#[test]
fn v5_20_live_cargo_mutants_parity_across_const_fn_and_weak_mutation_suites() {
    let env_cfg = StandEnvConfig::from_env();
    let cm_available = Command::new("cargo")
        .args(["mutants", "--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !cm_available && env_cfg.require_live_cargo_mutants {
        panic!(
            "TURTLES_REQUIRE_LIVE_CARGO_MUTANTS=1 is set but `cargo mutants --version` is unavailable"
        );
    }

    let tmp = tempfile::tempdir().unwrap();
    let original_fixture = tmp.path().join("v5_parity_orig");
    build_v5_const_fn_and_weak_mutation_fixture(&original_fixture);
    let orig_hash_before = hash_readonly_tree_blake3(&original_fixture).expect("hash original");

    let turtles_ws = tmp.path().join("turtles_mirror");
    let turtles_target = tmp.path().join("turtles_target");
    copy_workspace_readonly_to_isolated_dir(&original_fixture, &turtles_ws)
        .expect("mirror for turtles");

    // 1. Default run (weak-mutation enabled, two-stage const fn enabled, -v for warm_fast_path logs).
    let cold_out = AssertCommand::new(turtles_bin())
        .current_dir(&turtles_ws)
        .env("CARGO_TARGET_DIR", &turtles_target)
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .args([
            "-v",
            "run",
            "--jobs",
            "2",
            "--cache-dir",
            ".turtles/cache",
            "--output-dir",
            "target/turtles/wm-on",
            "--export-cargo-mutants-diff",
            "target/turtles/exports/v5-parity-cm.json",
        ])
        .output()
        .expect("run cold turtles on v5 parity suite");
    let cold_code = cold_out.status.code().unwrap_or(-1);
    validate_mutation_exit_codes("turtles run (v5 parity)", &[cold_code]).unwrap_or_else(|e| {
        panic!(
            "turtles cold run failed ({e}): {}",
            String::from_utf8_lossy(&cold_out.stderr)
        )
    });
    assert!(
        cold_out.stdout.is_empty(),
        "default turtles run must keep stdout empty"
    );

    let cold_report = read_report_json(
        fs::File::open(turtles_ws.join("target/turtles/wm-on/report.json")).unwrap(),
    )
    .unwrap();
    let cold_outcomes = read_outcomes_jsonl(
        fs::File::open(turtles_ws.join("target/turtles/wm-on/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    let cold_diag =
        parse_diagnostics_stream(&turtles_ws.join("target/turtles/wm-on/diagnostics.jsonl"));

    assert!(
        cold_report.weak_mutation.enabled,
        "default run must enable weak mutation"
    );
    assert!(
        cold_report.weak_mutation.uninfected_short_circuited >= 1,
        "expected weak_mutation.uninfected_short_circuited >= 1, got {:?}",
        cold_report.weak_mutation
    );
    assert!(
        cold_outcomes
            .iter()
            .any(|o| o.not_infected && o.verdict == Verdict::Missed),
        "expected at least one not_infected short-circuited Missed outcome"
    );
    assert!(
        cold_report.const_fallback.const_fns_stripped >= 3,
        "expected >= 3 const fns stripped in Stage 1, got {:?}",
        cold_report.const_fallback
    );
    assert!(
        cold_report.const_fallback.const_fns_restored_e0015 >= 1,
        "expected const_fns_restored_e0015 >= 1, got {:?}",
        cold_report.const_fallback
    );
    assert!(
        cold_report.const_fallback.fallback_mutants_executed >= 1,
        "expected fallback_mutants_executed >= 1, got {:?}",
        cold_report.const_fallback
    );
    assert!(
        cold_report.const_fallback.fallback_e0080_caught >= 1,
        "expected fallback_e0080_caught >= 1, got {:?}",
        cold_report.const_fallback
    );
    assert_eq!(
        sum_metric_counter(
            &cold_diag,
            "turtles.rewrite.skips_total",
            Some(("category", "const_fn")),
        ),
        0,
        "const fn declarations must have zero const_fn skips under const_context"
    );
    assert_eq!(
        cold_report.skips_by_category.const_context, 2,
        "only the 2 non-function const items (CTFE_DIV_OUT, CTFE_SUM_OUT) should count under const_context"
    );
    assert!(cold_report.verdicts.caught > 0);
    assert!(
        cold_report.verdicts.unviable <= cold_report.verdicts.caught,
        "unviable ({}) must not exceed caught ({})",
        cold_report.verdicts.unviable,
        cold_report.verdicts.caught
    );
    assert_eq!(
        sum_metric_counter(&cold_diag, "turtles.panics_total", None),
        0
    );
    assert_eq!(
        sum_metric_counter(&cold_diag, "report.schema_validation.error_total", None),
        0
    );

    let cold_verdicts: BTreeMap<String, Verdict> = cold_outcomes
        .iter()
        .map(|o| (o.fingerprint.as_str().to_owned(), o.verdict))
        .collect();

    // 2. Unchanged warm rerun: assert 100% warm-cache hit rate and warm_fast_path == true.
    let warm_out = AssertCommand::new(turtles_bin())
        .current_dir(&turtles_ws)
        .env("CARGO_TARGET_DIR", &turtles_target)
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .args([
            "-v",
            "run",
            "--jobs",
            "2",
            "--cache-dir",
            ".turtles/cache",
            "--output-dir",
            "target/turtles/wm-warm",
        ])
        .output()
        .expect("run warm turtles on v5 parity suite");
    assert_eq!(
        warm_out.status.code(),
        cold_out.status.code(),
        "warm rerun stderr: {}",
        String::from_utf8_lossy(&warm_out.stderr)
    );
    assert!(warm_out.stdout.is_empty());

    let warm_diag =
        parse_diagnostics_stream(&turtles_ws.join("target/turtles/wm-warm/diagnostics.jsonl"));
    let warm_done = warm_diag
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("warm run mutant_execution_completed log record");
    assert_eq!(
        warm_done["fields"]["warm_fast_path"],
        JsonValue::Bool(true),
        "unchanged rerun must hit warm_fast_path == true: {warm_done}"
    );
    assert_eq!(
        sum_metric_counter(
            &warm_diag,
            "turtles.cache.verdicts_total",
            Some(("result", "miss")),
        ),
        0,
        "warm rerun must have 0 cache misses"
    );
    assert!(
        sum_metric_counter(
            &warm_diag,
            "turtles.cache.verdicts_total",
            Some(("result", "hit")),
        ) > 0,
        "warm rerun must have > 0 cache hits"
    );
    assert_eq!(
        sum_metric_counter(&warm_diag, "turtles.panics_total", None),
        0
    );
    assert_eq!(
        sum_metric_counter(&warm_diag, "report.schema_validation.error_total", None),
        0
    );

    let warm_outcomes = read_outcomes_jsonl(
        fs::File::open(turtles_ws.join("target/turtles/wm-warm/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    let warm_verdicts: BTreeMap<String, Verdict> = warm_outcomes
        .iter()
        .map(|o| (o.fingerprint.as_str().to_owned(), o.verdict))
        .collect();
    assert_eq!(
        warm_verdicts, cold_verdicts,
        "warm rerun verdicts must match cold verdicts identically"
    );

    // 3. `--no-weak-mutation` run: prove zero soundness loss vs weak-mutation enabled.
    let no_wm_out = AssertCommand::new(turtles_bin())
        .current_dir(&turtles_ws)
        .env("CARGO_TARGET_DIR", &turtles_target)
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .args([
            "-v",
            "run",
            "--no-weak-mutation",
            "--jobs",
            "2",
            "--cache-dir",
            ".turtles/cache-no-wm",
            "--output-dir",
            "target/turtles/wm-off",
        ])
        .output()
        .expect("run --no-weak-mutation turtles on v5 parity suite");
    assert_eq!(
        no_wm_out.status.code(),
        cold_out.status.code(),
        "--no-weak-mutation stderr: {}",
        String::from_utf8_lossy(&no_wm_out.stderr)
    );
    assert!(no_wm_out.stdout.is_empty());

    let no_wm_report = read_report_json(
        fs::File::open(turtles_ws.join("target/turtles/wm-off/report.json")).unwrap(),
    )
    .unwrap();
    let no_wm_outcomes = read_outcomes_jsonl(
        fs::File::open(turtles_ws.join("target/turtles/wm-off/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    let no_wm_diag =
        parse_diagnostics_stream(&turtles_ws.join("target/turtles/wm-off/diagnostics.jsonl"));

    assert!(!no_wm_report.weak_mutation.enabled);
    assert_eq!(no_wm_report.weak_mutation.uninfected_short_circuited, 0);
    assert_eq!(
        sum_metric_counter(&no_wm_diag, "turtles.panics_total", None),
        0
    );
    assert_eq!(
        sum_metric_counter(&no_wm_diag, "report.schema_validation.error_total", None),
        0
    );

    let no_wm_verdicts: BTreeMap<String, Verdict> = no_wm_outcomes
        .iter()
        .map(|o| (o.fingerprint.as_str().to_owned(), o.verdict))
        .collect();
    assert_eq!(
        cold_verdicts, no_wm_verdicts,
        "weak-mutation enabled verdicts must match --no-weak-mutation verdicts identically"
    );

    // 4. Live `cargo-mutants 27.1.0` parity proof across const fn + weak-mutation suite.
    if cm_available {
        let cm_ws = tmp.path().join("cm_mirror");
        let cm_out = tmp.path().join("cm_out");
        let cm_target = tmp.path().join("cm_target");
        fs::create_dir_all(&cm_target).unwrap();
        copy_workspace_readonly_to_isolated_dir(&original_fixture, &cm_ws)
            .expect("mirror for cargo-mutants");

        let cm_run = Command::new("cargo")
            .args([
                "mutants",
                "--dir",
                cm_ws.to_str().unwrap(),
                "--output",
                cm_out.to_str().unwrap(),
                "--test-workspace=true",
                "--no-shuffle",
                "--jobs",
                "2",
            ])
            .env_remove("CARGO_TARGET_DIR")
            .env("TMPDIR", &cm_target)
            .output()
            .expect("run live cargo mutants on v5 parity suite");
        let cm_code = cm_run.status.code().unwrap_or(-1);
        validate_mutation_exit_codes("cargo mutants (v5 parity)", &[cm_code]).unwrap_or_else(|e| {
            panic!(
                "live cargo-mutants failed ({e}): {}",
                String::from_utf8_lossy(&cm_run.stderr)
            )
        });

        let cm_outcomes = parse_cargo_mutants_outcomes_json(
            fs::File::open(cm_out.join("mutants.out/outcomes.json"))
                .expect("open live cargo-mutants outcomes.json"),
        )
        .expect("parse live cargo-mutants outcomes.json");
        assert!(!cm_outcomes.is_empty());

        let turtles_diff: CargoMutantsDiffExport = serde_json::from_str(
            &fs::read_to_string(turtles_ws.join("target/turtles/exports/v5-parity-cm.json"))
                .unwrap(),
        )
        .unwrap();

        let parity = compare_cargo_mutants_parity(
            &turtles_diff,
            &cm_outcomes,
            "v5-const-fn-weak-mutation",
            None,
        );
        eprintln!(
            "v5_20_live_cargo_mutants_parity: compared={} matched={} caught_agree={} missed_agree={} turtles_caught={} turtles_missed={} turtles_unviable={} false_caught={} weak_uninfected={} const_restored_e0015={} fallback_exec={} fallback_e0080={}",
            parity.reference_compared_sites,
            parity.matched_sites,
            parity.matched_caught_agreement,
            parity.matched_missed_agreement,
            parity.turtles_caught,
            parity.turtles_missed_or_no_coverage,
            parity.turtles_unviable,
            parity.false_caught_count,
            cold_report.weak_mutation.uninfected_short_circuited,
            cold_report.const_fallback.const_fns_restored_e0015,
            cold_report.const_fallback.fallback_mutants_executed,
            cold_report.const_fallback.fallback_e0080_caught,
        );

        assert!(
            parity.matched_sites > 0,
            "expected shared matched sites > 0 vs live cargo-mutants, got {parity:?}"
        );
        assert!(
            parity.matched_caught_agreement > 0,
            "expected caught agreement > 0 vs live cargo-mutants, got {parity:?}"
        );
        assert!(
            parity.matched_missed_agreement > 0,
            "expected missed agreement > 0 vs live cargo-mutants, got {parity:?}"
        );
        assert_eq!(
            parity.false_caught_count, 0,
            "zero false-caught parity violated: {:?}",
            parity.false_caught_details
        );
        assert!(!parity.unviable_exceeds_caught);
        assert!(parity.is_healthy());
    }

    assert_eq!(
        hash_readonly_tree_blake3(&original_fixture).unwrap(),
        orig_hash_before,
        "original v5 parity workspace must remain strictly untouched"
    );
}

fn copy_turtles_workspace_subset_for_self_mutation(src_root: &Path, dst_root: &Path) {
    fs::create_dir_all(dst_root).expect("create self-mutation mirror root");
    for top_file in [
        "Cargo.toml",
        "Cargo.lock",
        "README.md",
        "LICENSE-APACHE",
        "LICENSE-MIT",
    ] {
        let src = src_root.join(top_file);
        if src.is_file() {
            fs::copy(&src, dst_root.join(top_file)).expect("copy workspace top-level file");
        }
    }
    let cargo_cfg_src = src_root.join(".cargo/config.toml");
    if cargo_cfg_src.is_file() {
        fs::create_dir_all(dst_root.join(".cargo")).expect("create .cargo dir");
        fs::copy(&cargo_cfg_src, dst_root.join(".cargo/config.toml"))
            .expect("copy .cargo/config.toml");
    }
    copy_workspace_readonly_to_isolated_dir(&src_root.join("crates"), &dst_root.join("crates"))
        .expect("mirror crates/");
    let schemas_src = src_root.join("tests/schemas");
    if schemas_src.is_dir() {
        copy_workspace_readonly_to_isolated_dir(&schemas_src, &dst_root.join("tests/schemas"))
            .expect("mirror tests/schemas/");
    }
}

#[test]
fn v5_20_self_mutation_health_on_turtles_crates() {
    let repo_root = workspace_root();
    let tmp = tempfile::tempdir().unwrap();
    let mirror = tmp.path().join("turtles_self_mirror");
    let isolated_target = tmp.path().join("turtles_self_target");

    copy_turtles_workspace_subset_for_self_mutation(&repo_root, &mirror);
    let mirror_hash_before = hash_tree_blake3_excluding_outputs(&mirror);

    // Run turtles -v against `turtles-runtime` + pure `turtles-model` files (`ids.rs`, `enums.rs`)
    // covering const fn and pure expression sites, with compact scope for fast deterministic runs.
    let cold_out = AssertCommand::new(turtles_bin())
        .current_dir(&mirror)
        .env("CARGO_TARGET_DIR", &isolated_target)
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .args([
            "-v",
            "run",
            "-p",
            "turtles-runtime",
            "-p",
            "turtles-model",
            "-f",
            "crates/turtles-runtime/src/lib.rs",
            "-f",
            "crates/turtles-model/src/ids.rs",
            "-f",
            "crates/turtles-model/src/enums.rs",
            "--jobs",
            "4",
            "--cache-dir",
            ".turtles/cache",
            "--output-dir",
            "target/turtles/self-cold",
        ])
        .output()
        .expect("run self-mutation cold turtles");
    let cold_code = cold_out.status.code().unwrap_or(-1);
    validate_mutation_exit_codes("turtles self-mutation (cold)", &[cold_code]).unwrap_or_else(
        |e| {
            panic!(
                "self-mutation cold run failed ({e}): {}",
                String::from_utf8_lossy(&cold_out.stderr)
            )
        },
    );
    assert!(cold_out.stdout.is_empty());

    let cold_report = read_report_json(
        fs::File::open(mirror.join("target/turtles/self-cold/report.json")).unwrap(),
    )
    .unwrap();
    let cold_diag =
        parse_diagnostics_stream(&mirror.join("target/turtles/self-cold/diagnostics.jsonl"));

    assert!(
        cold_report.verdicts.caught > 0,
        "self-mutation must catch > 0 mutants, got {:?}",
        cold_report.verdicts
    );
    assert!(
        cold_report.verdicts.unviable <= cold_report.verdicts.caught,
        "self-mutation unviable ({}) must not exceed caught ({})",
        cold_report.verdicts.unviable,
        cold_report.verdicts.caught
    );
    assert_eq!(
        sum_metric_counter(&cold_diag, "turtles.panics_total", None),
        0
    );
    assert_eq!(
        sum_metric_counter(&cold_diag, "report.schema_validation.error_total", None),
        0
    );

    // Unchanged warm rerun: assert 100% warm-cache hit rate (warm_fast_path == true).
    let warm_out = AssertCommand::new(turtles_bin())
        .current_dir(&mirror)
        .env("CARGO_TARGET_DIR", &isolated_target)
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .args([
            "-v",
            "run",
            "-p",
            "turtles-runtime",
            "-p",
            "turtles-model",
            "-f",
            "crates/turtles-runtime/src/lib.rs",
            "-f",
            "crates/turtles-model/src/ids.rs",
            "-f",
            "crates/turtles-model/src/enums.rs",
            "--jobs",
            "4",
            "--cache-dir",
            ".turtles/cache",
            "--output-dir",
            "target/turtles/self-warm",
        ])
        .output()
        .expect("run self-mutation warm turtles");
    assert_eq!(
        warm_out.status.code(),
        cold_out.status.code(),
        "self-mutation warm run stderr: {}",
        String::from_utf8_lossy(&warm_out.stderr)
    );
    assert!(warm_out.stdout.is_empty());

    let warm_diag =
        parse_diagnostics_stream(&mirror.join("target/turtles/self-warm/diagnostics.jsonl"));
    let warm_done = warm_diag
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("self-mutation warm run mutant_execution_completed log record");
    assert_eq!(
        warm_done["fields"]["warm_fast_path"],
        JsonValue::Bool(true),
        "self-mutation unchanged rerun must hit warm_fast_path == true: {warm_done}"
    );
    assert_eq!(
        sum_metric_counter(
            &warm_diag,
            "turtles.cache.verdicts_total",
            Some(("result", "miss")),
        ),
        0,
        "self-mutation warm rerun must have 0 cache misses"
    );
    assert!(
        sum_metric_counter(
            &warm_diag,
            "turtles.cache.verdicts_total",
            Some(("result", "hit")),
        ) > 0,
        "self-mutation warm rerun must have > 0 cache hits"
    );
    assert_eq!(
        sum_metric_counter(&warm_diag, "turtles.panics_total", None),
        0
    );
    assert_eq!(
        sum_metric_counter(&warm_diag, "report.schema_validation.error_total", None),
        0
    );

    eprintln!(
        "v5_20_self_mutation_health: caught={} missed={} no_coverage={} unviable={} timeout={} const_stripped={} const_restored_e0015={} weak_uninfected={}",
        cold_report.verdicts.caught,
        cold_report.verdicts.missed,
        cold_report.verdicts.no_coverage,
        cold_report.verdicts.unviable,
        cold_report.verdicts.timeout,
        cold_report.const_fallback.const_fns_stripped,
        cold_report.const_fallback.const_fns_restored_e0015,
        cold_report.weak_mutation.uninfected_short_circuited,
    );

    assert_eq!(
        hash_tree_blake3_excluding_outputs(&mirror),
        mirror_hash_before,
        "self-mutation mirror source tree BLAKE3 hash must remain bit-identical"
    );
}
