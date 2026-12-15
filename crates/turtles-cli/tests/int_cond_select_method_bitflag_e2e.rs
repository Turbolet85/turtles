//! Dual-CLI (`turtles` / `cargo-turtles`) end-to-end integration tests for `ConditionNegation`
//! (`v4-07`), `SelectArm` (`v4-08`), `MethodSwap` (`v4-09`), and module-local `const` disjoint
//! bitflag suppression (`v4-10`): per-test reach, `--operators`/`--exclude-operators`, `--in-diff`,
//! closed-enum OTel skip labels, offline Stryker v2.0 schema validation, warm-cache v6 hit/isolation,
//! and untouched target workspace BLAKE3 hashes.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use common::{
    cargo_turtles_bin, hash_tree_blake3_excluding_outputs, load_v2_validator,
    parse_diagnostics_stream, sum_metric_counter, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{ExitCode, OperatorFamily, SkipMetricCategory, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

const SEEDED_LIB_RS: &str = r#"pub mod tokio {
    #[macro_export]
    macro_rules! __e2e_tokio_select {
        (biased; $p:pat = $f:expr, if $g:expr => $b:expr, else => $e:expr $(,)?) => {{
            if $g {
                let $p = $f;
                $b
            } else {
                $e
            }
        }};
    }
    pub use __e2e_tokio_select as select;
}

const FLAG_READ: u32 = 0x01;
const FLAG_WRITE: u32 = 0x02;
const FLAG_OVERLAP: u32 = 0x03;

pub fn check_branch(flag: bool, opt: Option<i32>, dead: bool) -> i32 {
    let mut acc = 0;
    if flag {
        acc += 10;
    } else {
        acc += 1;
    }
    if dead {
        if flag {
            acc += 99;
        }
    }
    if let Some(v) = opt {
        acc += v;
    }
    acc
}

pub fn swap_ops(a: u32, b: u32, opt: Option<String>, xs: &[i32]) -> (u32, bool, i32) {
    let added = a.saturating_add(b);
    let present = opt.is_some();
    let _consumed = opt.unwrap_or_default();
    let smallest = xs.iter().copied().min().unwrap_or(0);
    (added, present, smallest)
}

pub fn select_dispatch(x: i32, y: i32) -> i32 {
    let mut out = 0;
    tokio::select! {
        biased;
        v = x + 10, if x > 0 => {
            out = v + y;
            let _u = unsafe { v + 1 };
            let _c = const { 1 + 2 };
        },
        else => {
            out = 0;
        },
    };
    out
}

pub fn combine_flags() -> (u32, u32) {
    let disjoint = FLAG_READ | FLAG_WRITE;
    let overlap = FLAG_READ | FLAG_OVERLAP;
    (disjoint, overlap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_all_four_v4_capabilities() {
        // `if flag` is covered -> Caught; inner `if flag` inside `if dead` is never reached -> NoCoverage.
        assert_eq!(check_branch(true, Some(3), false), 13);
        assert_eq!(check_branch(false, None, false), 1);

        assert_eq!(
            swap_ops(10, 4, Some(String::from("ok")), &[2, 9, 5]),
            (14, true, 2)
        );
        assert_eq!(select_dispatch(5, 7), 22);
        assert_eq!(combine_flags(), (3, 3));
    }
}
"#;

fn seed_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "cond_select_method_bitflag_e2e"
version = "0.1.0"
edition = "2024"
"#,
    );
    write_file(&root.join("src/lib.rs"), SEEDED_LIB_RS);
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
fn v4_07_through_v4_10_dual_cli_e2e_reach_filters_diff_otel_stryker_and_warm_cache() {
    let ws = tempfile::tempdir().unwrap();
    seed_workspace(ws.path());
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    let line_of = |needle: &str| -> u32 {
        SEEDED_LIB_RS
            .lines()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle}")) as u32
            + 1
    };

    // 1. `turtles run --operators condition_negation` -> caught + no_coverage reach precision + Stryker v2.0.
    let cond_v2 = "target/turtles/cond/stryker-v2.json";
    let cond_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "condition_negation",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/cond",
            "--export-v2",
            cond_v2,
        ])
        .output()
        .unwrap();
    assert_eq!(
        cond_run.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "cond stderr: {}",
        String::from_utf8_lossy(&cond_run.stderr)
    );
    assert!(cond_run.stdout.is_empty());

    let cond_report = read_report_json(
        fs::File::open(ws.path().join("target/turtles/cond/report.json")).unwrap(),
    )
    .unwrap();
    let cond_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/cond/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        cond_report.scope.operators,
        vec![OperatorFamily::ConditionNegation]
    );
    assert_eq!(cond_report.verdicts.unviable, 0);
    assert_eq!(cond_report.skips_by_category.non_switchable_operator, 1);
    assert_eq!(cond_outcomes.len(), 3);
    assert!(
        cond_outcomes.iter().all(|o| o.operator == "cond"
            && o.replacement == "!cond"
            && o.end_line == Some(o.line))
    );
    assert!(cond_outcomes.iter().any(|o| o.verdict == Verdict::Caught));
    assert!(
        cond_outcomes
            .iter()
            .any(|o| o.verdict == Verdict::NoCoverage && o.reaching_tests.is_empty())
    );

    let validator = load_v2_validator();
    let cond_v2_json: JsonValue =
        serde_json::from_str(&fs::read_to_string(ws.path().join(cond_v2)).unwrap()).unwrap();
    assert!(
        validator.iter_errors(&cond_v2_json).next().is_none(),
        "Stryker v2.0 validation failed for condition_negation"
    );

    // 2. Dual-CLI `cargo-turtles run --operators select_arm,arithmetic` -> select! body mutated, guard untouched.
    let select_run = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--operators",
            "select_arm,arithmetic",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/select",
        ])
        .output()
        .unwrap();
    assert_eq!(
        select_run.status.code(),
        Some(ExitCode::Success.as_i32()),
        "select stderr: {}",
        String::from_utf8_lossy(&select_run.stderr)
    );
    let select_report = read_report_json(
        fs::File::open(ws.path().join("target/turtles/select/report.json")).unwrap(),
    )
    .unwrap();
    let select_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/select/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(select_report.verdicts.unviable, 0);
    assert_eq!(select_report.verdicts.missed, 0);
    assert_eq!(select_report.skips_by_category.unsafe_block, 1);
    assert_eq!(select_report.skips_by_category.const_context, 4);
    let body_line = line_of("out = v + y;");
    assert_eq!(select_outcomes.len(), 2);
    assert!(
        select_outcomes
            .iter()
            .all(|o| o.line == body_line && o.verdict == Verdict::Caught)
    );

    // 3. `turtles run --operators method_swap` (cold) followed by warm run (100% cache hit) and family toggle isolation.
    let method_cold = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "method_swap",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/method-cold",
        ])
        .output()
        .unwrap();
    assert_eq!(
        method_cold.status.code(),
        Some(ExitCode::Success.as_i32()),
        "method cold stderr: {}",
        String::from_utf8_lossy(&method_cold.stderr)
    );
    let method_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/method-cold/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(method_outcomes.len(), 3);
    let method_ops: BTreeSet<&str> = method_outcomes
        .iter()
        .map(|o| o.operator.as_str())
        .collect();
    assert_eq!(
        method_ops,
        BTreeSet::from(["saturating_add", "is_some", "min"])
    );
    assert!(
        method_outcomes
            .iter()
            .all(|o| o.verdict == Verdict::Caught && o.end_line == Some(o.line))
    );

    // Warm run with identical `--operators method_swap` hits cache cleanly.
    let method_warm = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "method_swap",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/method-warm",
        ])
        .output()
        .unwrap();
    assert_eq!(
        method_warm.status.code(),
        Some(ExitCode::Success.as_i32()),
        "method warm stderr: {}",
        String::from_utf8_lossy(&method_warm.stderr)
    );
    let method_warm_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/method-warm/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(method_warm_outcomes.len(), 3);
    assert!(
        method_warm_outcomes.iter().all(|o| o.cached),
        "warm run must serve all 3 MethodSwap verdicts from cache"
    );
    let warm_diag = parse_diagnostics_stream(
        &ws.path()
            .join("target/turtles/method-warm/diagnostics.jsonl"),
    );
    assert_eq!(
        sum_metric_counter(
            &warm_diag,
            "turtles.cache.verdicts_total",
            Some(("result", "hit"))
        ),
        3
    );
    assert_eq!(
        sum_metric_counter(
            &warm_diag,
            "turtles.cache.verdicts_total",
            Some(("result", "miss"))
        ),
        0
    );

    // Toggling `--operators bitwise` isolates from `method_swap` warm cache and exercises `v4-10`.
    let bit_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "bitwise",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/bitwise",
        ])
        .output()
        .unwrap();
    assert_eq!(
        bit_run.status.code(),
        Some(ExitCode::Success.as_i32()),
        "bitwise stderr: {}",
        String::from_utf8_lossy(&bit_run.stderr)
    );
    let bit_report = read_report_json(
        fs::File::open(ws.path().join("target/turtles/bitwise/report.json")).unwrap(),
    )
    .unwrap();
    let bit_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/bitwise/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(bit_report.skips_by_category.disjoint_bitflag, 1);
    let disjoint_line = line_of("let disjoint = FLAG_READ | FLAG_WRITE;");
    let overlap_line = line_of("let overlap = FLAG_READ | FLAG_OVERLAP;");
    let disjoint_reps: Vec<&str> = bit_outcomes
        .iter()
        .filter(|o| o.line == disjoint_line)
        .map(|o| o.replacement.as_str())
        .collect();
    let overlap_reps: BTreeSet<&str> = bit_outcomes
        .iter()
        .filter(|o| o.line == overlap_line)
        .map(|o| o.replacement.as_str())
        .collect();
    assert_eq!(disjoint_reps, vec!["&"]);
    assert_eq!(overlap_reps, BTreeSet::from(["&", "^"]));

    // 4. Full combined run (`--exclude-operators fn_value`) verifies OTel closed-enum skip labels & Stryker v2.0.
    let full_v2 = "target/turtles/full/stryker-v2.json";
    let full_run = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--exclude-operators",
            "fn_value",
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
        "full stderr: {}",
        String::from_utf8_lossy(&full_run.stderr)
    );
    let diag_records =
        parse_diagnostics_stream(&ws.path().join("target/turtles/full/diagnostics.jsonl"));
    for expected_cat in [
        "non_switchable",
        "macro",
        "disjoint_bitflag",
        "unsafe",
        "const",
    ] {
        assert!(
            sum_metric_counter(
                &diag_records,
                "turtles.rewrite.skips_total",
                Some(("category", expected_cat))
            ) >= 1,
            "expected OTel skips_total counter >= 1 for category {expected_cat:?}"
        );
    }
    let allowed: BTreeSet<&str> = SkipMetricCategory::ALL.iter().map(|c| c.as_str()).collect();
    let observed = collect_skip_metric_categories(&diag_records);
    assert!(
        observed.iter().all(|c| allowed.contains(c.as_str())),
        "unexpected non-closed skip label in OTel diagnostics: {observed:?}"
    );
    let full_v2_json: JsonValue =
        serde_json::from_str(&fs::read_to_string(ws.path().join(full_v2)).unwrap()).unwrap();
    assert!(
        validator.iter_errors(&full_v2_json).next().is_none(),
        "Stryker v2.0 validation failed for full multi-feature export"
    );

    // 5. `--in-diff` scoping selects only the touched `MethodSwap` line.
    let swap_line = line_of("let added = a.saturating_add(b);");
    let diff_rel = "target/turtles/swap.diff";
    write_file(
        &ws.path().join(diff_rel),
        &format!(
            "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -{swap_line},1 +{swap_line},1 @@\n-    let added = a.saturating_add(b);\n+    let added = a.saturating_add(b);\n"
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
    assert_eq!(diff_outcomes.len(), 1);
    assert_eq!(diff_outcomes[0].line, swap_line);
    assert_eq!(diff_outcomes[0].operator, "saturating_add");
    assert_eq!(diff_outcomes[0].replacement, "saturating_sub");
    assert_eq!(diff_outcomes[0].verdict, Verdict::Caught);

    // Target workspace remains byte-for-byte untouched.
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);
}
