//! Dual-CLI (`turtles` and `cargo-turtles`) real-`rustc` E2E tests for:
//! - `v5-06`: qualified inherent-impl `const fn` `E0015` attribution, restoration, Stage-2 routing,
//!   and fail-closed exit 1 for unstripped and trait-qualified `E0015`.
//! - `v5-07`: single-build pruning of unviable `Default` synthesis `E0277` mutants in tuple and
//!   compound return-value contexts (including `#[path = "../src/..."]` integration-test modules),
//!   viable sibling scoring, and fail-closed exit 1 for genuine user-authored `E0277`.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use common::{
    assert_clean_single_line_stderr, cargo_turtles_bin, hash_tree_blake3_excluding_outputs,
    parse_diagnostics_jsonl, sum_metric_counter, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_cli::telemetry::is_allowed_telemetry_key;
use turtles_model::{ExecutionMode, ExitCode, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn cli_cmd(is_cargo_subcommand: bool) -> assert_cmd::Command {
    if is_cargo_subcommand {
        let mut c = cargo_turtles_bin();
        c.arg("turtles");
        c
    } else {
        turtles_bin()
    }
}

fn iter_spans(records: &[JsonValue]) -> impl Iterator<Item = &JsonValue> {
    records
        .iter()
        .filter_map(|r| r.get("resourceSpans")?.as_array())
        .flatten()
        .filter_map(|rs| rs.get("scopeSpans")?.as_array())
        .flatten()
        .filter_map(|ss| ss.get("spans")?.as_array())
        .flatten()
}

fn collect_span_names(records: &[JsonValue]) -> BTreeSet<String> {
    iter_spans(records)
        .filter_map(|s| s.get("name")?.as_str().map(str::to_owned))
        .collect()
}

fn find_span_attr<'a>(
    records: &'a [JsonValue],
    span_name: &str,
    attr_key: &str,
) -> Option<&'a JsonValue> {
    iter_spans(records)
        .filter(|s| s.get("name").and_then(JsonValue::as_str) == Some(span_name))
        .filter_map(|s| s.get("attributes")?.as_array())
        .flatten()
        .find(|a| a.get("key").and_then(JsonValue::as_str) == Some(attr_key))
        .and_then(|a| a.get("value"))
}

fn assert_allowlisted_diagnostics_and_no_dynamic_metric_labels(
    diag_path: &Path,
    ws_root: &Path,
    forbidden_metric_tokens: &[&str],
    label: &str,
) -> Vec<JsonValue> {
    const ALLOWED_METRIC_LABEL_KEYS: &[&str] = &[
        "artifact",
        "category",
        "chaos.type",
        "command",
        "exporter",
        "fault",
        "os.type",
        "reason",
        "result",
        "status",
        "termination_mechanism",
    ];
    let raw = fs::read_to_string(diag_path).expect("read diagnostics.jsonl");
    assert!(
        !raw.contains(ws_root.to_string_lossy().as_ref()),
        "{label}: diagnostics.jsonl leaked host workspace path"
    );
    let records = parse_diagnostics_jsonl(diag_path);
    for rec in &records {
        if let Some(fields) = rec.get("fields").and_then(JsonValue::as_object) {
            for key in fields.keys().filter(|k| k.as_str() != "message") {
                assert!(
                    is_allowed_telemetry_key(key),
                    "{label}: unallowlisted log field {key:?} in {rec}"
                );
            }
        }
        let Some(rms) = rec.get("resourceMetrics").and_then(JsonValue::as_array) else {
            continue;
        };
        let metrics_blob = serde_json::to_string(rms).expect("serialize resourceMetrics");
        for token in forbidden_metric_tokens {
            assert!(
                !metrics_blob.contains(token),
                "{label}: dynamic token {token:?} leaked into OTel resourceMetrics"
            );
        }
        let metric_keys = rms
            .iter()
            .filter_map(|rm| rm.get("scopeMetrics")?.as_array())
            .flatten()
            .filter_map(|sm| sm.get("metrics")?.as_array())
            .flatten()
            .flat_map(|m| {
                ["sum", "histogram", "gauge"]
                    .into_iter()
                    .filter_map(|k| m.get(k)?.get("dataPoints")?.as_array())
                    .flatten()
            })
            .filter_map(|dp| dp.get("attributes")?.as_array())
            .flatten()
            .filter_map(|attr| attr.get("key")?.as_str());
        for key in metric_keys {
            assert!(
                ALLOWED_METRIC_LABEL_KEYS.contains(&key),
                "{label}: non-allowlisted metric label {key:?}"
            );
        }
    }
    records
}

fn run_dual_cli_converges(
    ws_dir: &Path,
    out_rel: &str,
    cache_rel: &str,
    is_cargo_subcommand: bool,
    label: &str,
) {
    let out = cli_cmd(is_cargo_subcommand)
        .current_dir(ws_dir)
        .args([
            "run",
            "--jobs",
            "2",
            "--cache-dir",
            cache_rel,
            "--output-dir",
            out_rel,
        ])
        .output()
        .expect("run turtles E2E");
    assert!(
        matches!(
            out.status.code(),
            Some(code)
                if code == ExitCode::Success.as_i32()
                    || code == ExitCode::MissedMutant.as_i32()
        ),
        "{label}: expected exit 0 or 2, got {:?}, stderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_fail_closed_exit_1(ws_dir: &Path, out_rel: &str, is_cargo_subcommand: bool, label: &str) {
    let out = cli_cmd(is_cargo_subcommand)
        .current_dir(ws_dir)
        .args(["-q", "run", "--jobs", "1", "--output-dir", out_rel])
        .output()
        .expect("run fail-closed case");
    assert_eq!(
        out.status.code(),
        Some(ExitCode::InternalOrUsageError.as_i32()),
        "{label}: must fail closed exit 1; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty(), "{label}: stdout must stay empty");
    assert_clean_single_line_stderr(&out.stderr);
    let stderr_str = std::str::from_utf8(&out.stderr).unwrap();
    assert!(
        !stderr_str.contains(ws_dir.to_string_lossy().as_ref()),
        "{label}: stderr leaked host path: {stderr_str:?}"
    );
}

#[test]
fn v5_06_qualified_inherent_const_fn_e0015_restores_and_routes_stage2_dual_cli() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"qualified_const_e2e\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("src/builder.rs"),
        r#"use crate::Token;
pub struct Builder;
impl Token {
    pub const fn from_fields(a: u32, b: u32) -> Self { Self((a << 2) + b) }
    pub const fn get(&self) -> u32 { self.0 + 1 }
}
impl Builder {
    pub const fn from_fields(a: u32, b: u32) -> Token { Token::from_fields(a + 1, b) }
}
"#,
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"pub mod builder;
pub mod inner {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SubItem<T>(pub T);
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token(pub u32);
impl inner::SubItem<u32> {
    pub const fn at_root(x: u32) -> u32 { x + 3 }
}
pub const fn runtime_mix(a: u32, b: u32) -> u32 { a + b }
pub const DIRECT_TOKEN: Token = Token::from_fields(3, 5);
pub const DIRECT_GET: u32 = DIRECT_TOKEN.get();
pub const BUILT_TOKEN: Token = builder::Builder::from_fields(2, 1);
pub const ROOT_ITEM: u32 = inner::SubItem::<u32>::at_root(7);
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verifies_qualified_const_and_runtime_fns() {
        assert_eq!(DIRECT_TOKEN, Token(17));
        assert_eq!(DIRECT_GET, 18);
        assert_eq!(BUILT_TOKEN, Token(13));
        assert_eq!(ROOT_ITEM, 10);
        assert_eq!(Token::from_fields(4, 2), Token(18));
        assert_eq!(builder::Builder::from_fields(4, 3), Token(23));
        assert_eq!(inner::SubItem::<u32>::at_root(9), 12);
        assert_eq!(runtime_mix(5, 6), 11);
        assert_eq!(runtime_mix(10, 3), 13);
    }
}
"#,
    );

    let before_hash = hash_tree_blake3_excluding_outputs(ws.path());

    for (label, is_cargo_subcommand) in [("turtles", false), ("cargo-turtles", true)] {
        let out_rel = format!("out/v5_06_{label}");
        let cache_rel = format!(".turtles/cache-v5_06-{label}");
        run_dual_cli_converges(ws.path(), &out_rel, &cache_rel, is_cargo_subcommand, label);

        let out_dir = ws.path().join(&out_rel);
        let report =
            read_report_json(fs::File::open(out_dir.join("report.json")).unwrap()).unwrap();
        let outcomes =
            read_outcomes_jsonl(fs::File::open(out_dir.join("outcomes.jsonl")).unwrap()).unwrap();

        assert_eq!(report.execution_mode, ExecutionMode::TwoStageHybrid);
        assert_eq!(report.declined_reason, None);
        assert_eq!(report.const_fallback.const_fns_stripped, 5);
        assert_eq!(report.const_fallback.const_fns_restored_e0015, 4);
        assert!(report.const_fallback.fallback_mutants_executed > 0);
        assert!(report.verdicts.caught > 0);
        assert_eq!(
            report.verdicts.unviable, 0,
            "{label}: E0015-restored inherent const fns must never be misclassified as Unviable"
        );
        assert_eq!(report.verdicts.declined, 0);
        assert_eq!(report.total, outcomes.len() as u64);

        let stage1_paths: BTreeSet<&str> = outcomes
            .iter()
            .filter(|o| o.execution_mode == ExecutionMode::SingleBuildSchemata)
            .filter_map(|o| o.enclosing_item_path.as_deref())
            .collect();
        assert!(
            stage1_paths.contains("runtime_mix"),
            "{label}: runtime-only const fn must stay in Stage-1; saw {stage1_paths:?}"
        );

        let stage2_paths: BTreeSet<&str> = outcomes
            .iter()
            .filter(|o| o.execution_mode == ExecutionMode::ConstFnFallback)
            .filter_map(|o| o.enclosing_item_path.as_deref())
            .collect();
        for expected in [
            "Token::from_fields",
            "Token::get",
            "Builder::from_fields",
            "at_root",
        ] {
            assert!(
                stage2_paths.iter().any(|p| p.ends_with(expected)),
                "{label}: expected Stage-2 path ending with {expected:?}; saw {stage2_paths:?}"
            );
        }

        let records = assert_allowlisted_diagnostics_and_no_dynamic_metric_labels(
            &out_dir.join("diagnostics.jsonl"),
            ws.path(),
            &[
                "Token",
                "Builder",
                "from_fields",
                "SubItem",
                "at_root",
                "src/builder.rs",
                "const_fn_restored_count",
                "const_fn_fallback_count",
            ],
            label,
        );
        let spans = collect_span_names(&records);
        assert!(
            spans.contains("exec.const_fn_e0015_restore"),
            "{label}: expected exec.const_fn_e0015_restore span; saw {spans:?}"
        );
        let restore_event = records
            .iter()
            .find(|r| {
                r.get("fields")
                    .and_then(|f| f.get("fallback_stage"))
                    .and_then(JsonValue::as_str)
                    == Some("stage1_e0015_restore")
            })
            .expect("expected stage1_e0015_restore event");
        let fields = restore_event.get("fields").unwrap();
        assert!(
            fields
                .get("const_fn_restored_count")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0)
                >= 1
        );
        assert!(
            fields
                .get("const_fn_fallback_count")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0)
                >= 1
        );
        assert_eq!(
            sum_metric_counter(&records, "turtles.panics_total", None),
            0
        );
        assert_eq!(
            sum_metric_counter(&records, "report.schema_validation.error_total", None),
            0
        );
    }

    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before_hash);
}

#[test]
fn v5_06_unstripped_and_trait_qualified_e0015_fail_closed_exit_1() {
    // Case A: unstripped `builder::<impl Token>::from_fields` alongside a stripped sibling const fn.
    let ws_unstripped = tempfile::tempdir().unwrap();
    write_file(
        &ws_unstripped.path().join("Cargo.toml"),
        "[package]\nname = \"unstripped_inherent_e0015\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_unstripped.path().join("src/builder.rs"),
        r#"use crate::Token;

impl Token {
    pub fn from_fields(a: u32, b: u32) -> Self {
        Self(a + b)
    }
}
"#,
    );
    write_file(
        &ws_unstripped.path().join("src/lib.rs"),
        r#"pub mod builder;

pub struct Token(pub u32);

pub const fn stripped_sibling(x: u32) -> u32 {
    x + 1
}

pub const BROKEN: Token = Token::from_fields(1, 2);
"#,
    );

    // Case B: trait-qualified `<Token as Maker>::make` alongside a stripped sibling const fn.
    let ws_trait = tempfile::tempdir().unwrap();
    write_file(
        &ws_trait.path().join("Cargo.toml"),
        "[package]\nname = \"trait_qualified_e0015\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_trait.path().join("src/lib.rs"),
        r#"pub struct Token(pub u32);

pub trait Maker {
    fn make(x: u32) -> Self;
}

impl Maker for Token {
    fn make(x: u32) -> Self {
        Self(x)
    }
}

pub const fn stripped_sibling(x: u32) -> u32 {
    x + 1
}

pub const BROKEN_TRAIT: Token = <Token as Maker>::make(5);
"#,
    );

    for (case_name, ws_dir) in [
        ("unstripped_inherent", ws_unstripped.path()),
        ("trait_qualified", ws_trait.path()),
    ] {
        let before_hash = hash_tree_blake3_excluding_outputs(ws_dir);
        for (cli_label, is_cargo_subcommand) in [("turtles", false), ("cargo-turtles", true)] {
            let out_rel = format!("out/{case_name}_{cli_label}");
            let label = format!("{case_name} ({cli_label})");
            assert_fail_closed_exit_1(ws_dir, &out_rel, is_cargo_subcommand, &label);
        }
        assert_eq!(hash_tree_blake3_excluding_outputs(ws_dir), before_hash);
    }
}

#[test]
fn v5_07_tuple_and_compound_default_e0277_prunes_including_path_attr_tests_dual_cli() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"tuple_default_prune_e2e\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"#[allow(unexpected_cfgs)]
#[cfg(turtles_test_path_attr_only)]
pub mod num_mod;

pub mod direct_tuple;
"#,
    );
    write_file(
        &ws.path().join("src/num_mod/mod.rs"),
        "pub mod algorithm;\n",
    );
    write_file(
        &ws.path().join("src/num_mod/algorithm.rs"),
        r#"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtVal(pub u32);

pub fn pair_non_default(x: u32, y: u32) -> (ExtVal, bool) {
    let sum = x + y;
    (ExtVal(sum), sum > 10)
}

pub fn opt_in_tuple(x: u32) -> (Option<ExtVal>, bool) {
    if x > 0 {
        (Some(ExtVal(x + 1)), true)
    } else {
        (None, false)
    }
}

pub fn tuple_in_opt(x: u32) -> Option<(ExtVal, bool)> {
    if x > 0 {
        Some((ExtVal(x + 2), true))
    } else {
        None
    }
}

pub fn direct_non_default(x: u32, y: u32) -> ExtVal {
    ExtVal(x + y)
}
"#,
    );
    write_file(
        &ws.path().join("tests/num_mod.rs"),
        r#"#[path = "../src/num_mod/mod.rs"]
mod num_mod;

use num_mod::algorithm::{
    ExtVal, direct_non_default, opt_in_tuple, pair_non_default, tuple_in_opt,
};

#[test]
fn exercises_path_attr_tuple_and_compound_returns() {
    assert_eq!(pair_non_default(6, 7), (ExtVal(13), true));
    assert_eq!(pair_non_default(2, 3), (ExtVal(5), false));
    assert_eq!(opt_in_tuple(4), (Some(ExtVal(5)), true));
    assert_eq!(opt_in_tuple(0), (None, false));
    assert_eq!(tuple_in_opt(4), Some((ExtVal(6), true)));
    assert_eq!(tuple_in_opt(0), None);
    assert_eq!(direct_non_default(3, 8), ExtVal(11));
}
"#,
    );
    write_file(
        &ws.path().join("src/direct_tuple.rs"),
        r#"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectVal(pub i32);

pub fn compute_direct(a: i32, b: i32) -> (DirectVal, bool) {
    let total = a + b;
    (DirectVal(total), total > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_tuple_works() {
        assert_eq!(compute_direct(4, 5), (DirectVal(9), true));
        assert_eq!(compute_direct(-4, -1), (DirectVal(-5), false));
    }
}
"#,
    );

    let before_hash = hash_tree_blake3_excluding_outputs(ws.path());

    for (label, is_cargo_subcommand) in [("turtles", false), ("cargo-turtles", true)] {
        let out_rel = format!("out/v5_07_{label}");
        let cache_rel = format!(".turtles/cache-v5_07-{label}");
        run_dual_cli_converges(ws.path(), &out_rel, &cache_rel, is_cargo_subcommand, label);

        let out_dir = ws.path().join(&out_rel);
        let report =
            read_report_json(fs::File::open(out_dir.join("report.json")).unwrap()).unwrap();
        let outcomes =
            read_outcomes_jsonl(fs::File::open(out_dir.join("outcomes.jsonl")).unwrap()).unwrap();

        assert_eq!(report.execution_mode, ExecutionMode::SingleBuildSchemata);
        assert_eq!(report.verdicts.declined, 0);
        assert!(
            report.verdicts.unviable >= 3,
            "{label}: expected >= 3 unviable Default mutants pruned, got {}",
            report.verdicts.unviable
        );
        assert!(
            report.verdicts.caught > 0,
            "{label}: viable sibling/body mutants must score cleanly"
        );
        assert_eq!(report.total, outcomes.len() as u64);

        for file in ["src/num_mod/algorithm.rs", "src/direct_tuple.rs"] {
            let has_unviable = outcomes
                .iter()
                .any(|o| o.file.as_str() == file && o.verdict == Verdict::Unviable);
            let has_caught = outcomes
                .iter()
                .any(|o| o.file.as_str() == file && o.verdict == Verdict::Caught);
            assert!(
                has_unviable && has_caught,
                "{label}: {file} must have both pruned Unviable and scored Caught outcomes"
            );
        }

        let records = assert_allowlisted_diagnostics_and_no_dynamic_metric_labels(
            &out_dir.join("diagnostics.jsonl"),
            ws.path(),
            &[
                "ExtVal",
                "DirectVal",
                "num_mod",
                "algorithm.rs",
                "direct_tuple.rs",
                "prune_rounds",
            ],
            label,
        );
        let prune_rounds_val = find_span_attr(&records, "exec.prune_loop", "prune_rounds")
            .expect("exec.prune_loop must record prune_rounds");
        let prune_rounds = prune_rounds_val
            .get("intValue")
            .or_else(|| prune_rounds_val.get("stringValue"))
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
            })
            .expect("numeric prune_rounds");
        assert!(
            (1..=8).contains(&prune_rounds),
            "{label}: expected 1 <= prune_rounds <= 8, got {prune_rounds}"
        );
        let unattr_val = find_span_attr(&records, "exec.prune_loop", "unattributable_error")
            .expect("exec.prune_loop must record unattributable_error");
        let unattr = unattr_val
            .get("boolValue")
            .and_then(JsonValue::as_bool)
            .or_else(|| {
                unattr_val
                    .get("stringValue")
                    .and_then(JsonValue::as_str)
                    .and_then(|s| s.parse::<bool>().ok())
            });
        assert_eq!(unattr, Some(false));
        assert_eq!(
            sum_metric_counter(&records, "turtles.panics_total", None),
            0
        );
        assert_eq!(
            sum_metric_counter(&records, "report.schema_validation.error_total", None),
            0
        );
    }

    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before_hash);
}

#[test]
fn v5_07_user_authored_e0277_in_path_attr_module_fails_closed_exit_1() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"user_e0277_path_attr\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        "#[allow(unexpected_cfgs)]\n#[cfg(turtles_test_path_attr_only)]\npub mod num_mod;\n",
    );
    write_file(
        &ws.path().join("src/num_mod/mod.rs"),
        "pub mod algorithm;\n",
    );
    write_file(
        &ws.path().join("src/num_mod/algorithm.rs"),
        r#"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtVal(pub u32);

pub fn broken_user_body(x: u32) -> (ExtVal, bool) {
    let val: ExtVal = Default::default();
    (val, x > 0)
}
"#,
    );
    write_file(
        &ws.path().join("tests/num_mod.rs"),
        r#"#[path = "../src/num_mod/mod.rs"]
mod num_mod;

#[test]
fn calls_broken() {
    let _ = num_mod::algorithm::broken_user_body(1);
}
"#,
    );

    let before_hash = hash_tree_blake3_excluding_outputs(ws.path());

    for (cli_label, is_cargo_subcommand) in [("turtles", false), ("cargo-turtles", true)] {
        let out_rel = format!("out/user_e0277_{cli_label}");
        assert_fail_closed_exit_1(ws.path(), &out_rel, is_cargo_subcommand, cli_label);

        let diag_path = ws.path().join(&out_rel).join("diagnostics.jsonl");
        let records = assert_allowlisted_diagnostics_and_no_dynamic_metric_labels(
            &diag_path,
            ws.path(),
            &["ExtVal", "broken_user_body", "algorithm.rs"],
            cli_label,
        );
        let unattr = records
            .iter()
            .find(|r| {
                r.get("fields").and_then(|f| f.get("unattributable_error"))
                    == Some(&JsonValue::Bool(true))
            })
            .unwrap_or_else(|| {
                panic!("{cli_label}: diagnostics.jsonl must record unattributable_error = true")
            });
        assert_eq!(unattr["fields"]["exit_code"], 1);
        assert_eq!(
            sum_metric_counter(&records, "turtles.panics_total", None),
            0
        );
    }

    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before_hash);
}
