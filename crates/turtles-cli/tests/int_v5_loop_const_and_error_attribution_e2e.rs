//! Dual-CLI (`turtles` and `cargo-turtles`) real-`rustc` E2E tests for:
//! - `v5-08`: cross-crate re-exported `const fn` `E0015` restoration (including custom `[lib] name`
//!   crates), Stage-2 CTFE `E0080` trap classification, and fail-closed unstripped cross-crate `E0015`.
//! - `v5-09`: single- and multi-line nested `for`-loop iterator range-end `method_swap` warning-free
//!   compilation, bounded innermost-function unattributable compile-error isolation (`E0515`) keeping
//!   healthy siblings intact, and fail-closed exit `1` on baseline user compile errors.
//! - `v5-10`: POSIX repository-relative crate and source attribution preserved ahead of the 256-byte
//!   cap on missing `include_str!` / `include_bytes!` and long unattributable compile errors, with
//!   empty stdout on exit `1` and scrubbing of host paths, secrets, control sequences, and backtraces.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use common::{
    assert_clean_single_line_stderr, cargo_turtles_bin, hash_tree_blake3_excluding_outputs,
    parse_diagnostics_jsonl, sum_metric_counter, turtles_bin,
};

fn write_file(root: &Path, rel: &str, content: &str) {
    common::write_file(&root.join(rel), content);
}
use serde_json::Value as JsonValue;
use turtles_cli::telemetry::is_allowed_telemetry_key;
use turtles_model::{DEFAULT_MAX_DIAGNOSTIC_BYTES, ExecutionMode, ExitCode, Verdict};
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

fn assert_allowlisted_diagnostics(diag_path: &Path, ws_root: &Path, label: &str) -> Vec<JsonValue> {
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
    }
    records
}

fn seed_cross_crate_const_workspace(root: &Path, include_unstripped_error: bool) {
    write_file(
        root,
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/demo-proto\", \"crates/custom-wire\", \"crates/app\"]\n",
    );
    write_file(
        root,
        "crates/demo-proto/Cargo.toml",
        "[package]\nname = \"demo-proto\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    let (unstripped_fn, unstripped_reexport) = if include_unstripped_error {
        (
            "\npub fn unstripped_non_const(v: u16) -> u16 {\n    v + 1\n}\n",
            ", unstripped_non_const",
        )
    } else {
        ("", "")
    };
    write_file(
        root,
        "crates/demo-proto/src/swarm.rs",
        &format!(
            r#"pub struct EdgeId(pub u16);

impl EdgeId {{
    pub const fn scaled(self, factor: u16) -> u16 {{
        self.0 + factor
    }}
}}

pub const fn proto_bias(v: u16) -> u16 {{
    v + 2
}}
{unstripped_fn}"#
        ),
    );
    write_file(
        root,
        "crates/demo-proto/src/lib.rs",
        &format!(
            r#"pub mod swarm;
pub use swarm::{{EdgeId, proto_bias{unstripped_reexport}}};
pub mod api {{
    pub use crate::swarm::EdgeId;
}}
"#
        ),
    );

    write_file(
        root,
        "crates/custom-wire/Cargo.toml",
        "[package]\nname = \"custom-wire\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\nname = \"wire_rt\"\n",
    );
    write_file(
        root,
        "crates/custom-wire/src/wire.rs",
        r#"pub struct WireTag(pub u16);

impl WireTag {
    pub const fn code(self) -> u16 {
        self.0 + 3
    }
}
"#,
    );
    write_file(
        root,
        "crates/custom-wire/src/lib.rs",
        "pub mod wire;\npub use wire::WireTag;\n",
    );

    let extra_const = if include_unstripped_error {
        "pub const BAD_UNSTRIPPED: u16 = demo_proto::unstripped_non_const(1);\n"
    } else {
        ""
    };
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ndemo-proto = { path = \"../demo-proto\" }\ncustom-wire = { path = \"../custom-wire\" }\n",
    );
    write_file(
        root,
        "crates/app/src/lib.rs",
        &format!(
            r#"pub const EDGE_SCALED: u16 = demo_proto::EdgeId(3).scaled(4);
pub const EDGE_API: u16 = demo_proto::api::EdgeId(5).scaled(6);
pub const PROTO_BIAS: u16 = demo_proto::proto_bias(10);
pub const WIRE_CODE: u16 = wire_rt::WireTag(10).code();
{extra_const}
pub fn combine(x: u16) -> u16 {{
    x + EDGE_SCALED + EDGE_API + PROTO_BIAS + WIRE_CODE
}}

#[cfg(test)]
mod tests {{
    use super::*;

    #[test]
    fn verifies_const_and_runtime_values() {{
        assert_eq!(EDGE_SCALED, 7);
        assert_eq!(EDGE_API, 11);
        assert_eq!(PROTO_BIAS, 12);
        assert_eq!(WIRE_CODE, 13);
        assert_eq!(combine(1), 44);
    }}
}}
"#
        ),
    );
}

#[test]
fn v5_08_cross_crate_reexported_const_fn_restores_stage2_and_unstripped_fails_closed_dual_cli() {
    for (is_cargo, label) in [(false, "turtles"), (true, "cargo-turtles")] {
        let dir = tempfile::tempdir().expect("create v5_08 tempdir");
        seed_cross_crate_const_workspace(dir.path(), false);
        let before_hash = hash_tree_blake3_excluding_outputs(dir.path());
        let out_dir = dir.path().join(".turtles").join("out");

        let assert = cli_cmd(is_cargo)
            .args([
                "run",
                "--operators",
                "arithmetic",
                "--no-weak-mutation",
                "--output-dir",
                ".turtles/out",
                "--cache-dir",
                ".turtles/cache",
            ])
            .current_dir(dir.path())
            .assert();

        let output = assert.get_output();
        assert_eq!(
            output.status.code(),
            Some(ExitCode::Success.as_i32()),
            "{label}: expected exit 0, stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            hash_tree_blake3_excluding_outputs(dir.path()),
            before_hash,
            "{label}: target workspace must remain immutable"
        );

        let report = read_report_json(
            fs::File::open(out_dir.join("report.json")).expect("open report.json"),
        )
        .expect("read report.json");
        let outcomes = read_outcomes_jsonl(
            fs::File::open(out_dir.join("outcomes.jsonl")).expect("open outcomes.jsonl"),
        )
        .expect("read outcomes.jsonl");
        assert!(
            report.const_fallback.const_fns_restored_e0015 >= 3,
            "{label}: expected >= 3 cross-crate restored const fns, got {:?}",
            report.const_fallback
        );
        assert!(
            report.const_fallback.fallback_mutants_executed > 0,
            "{label}: expected Stage-2 fallback executions, got {:?}",
            report.const_fallback
        );
        assert!(
            report.const_fallback.fallback_e0080_caught > 0,
            "{label}: expected CTFE E0080 trap caught, got {:?}",
            report.const_fallback
        );
        assert!(
            outcomes
                .iter()
                .any(|o| o.execution_mode == ExecutionMode::ConstFnFallback
                    && o.verdict == Verdict::Caught
                    && o.status_reason.as_deref() == Some("const_eval_e0080")),
            "{label}: missing const_eval_e0080 outcome"
        );
        assert!(
            outcomes
                .iter()
                .any(|o| o.execution_mode == ExecutionMode::ConstFnFallback
                    && o.verdict == Verdict::Caught
                    && o.status_reason.is_none()),
            "{label}: missing compiled Stage-2 caught outcome"
        );

        let diag_records =
            assert_allowlisted_diagnostics(&out_dir.join("diagnostics.jsonl"), dir.path(), label);
        let spans = collect_span_names(&diag_records);
        assert!(spans.contains("exec.const_fn_e0015_restore"));
        assert!(spans.contains("exec.const_fn_fallback"));

        // Negative case: unstripped cross-crate non-const fn fails closed exit 1 with empty stdout.
        let bad_dir = tempfile::tempdir().expect("create v5_08 bad tempdir");
        seed_cross_crate_const_workspace(bad_dir.path(), true);
        let bad_output = cli_cmd(is_cargo)
            .args([
                "-q",
                "run",
                "--operators",
                "arithmetic",
                "--no-weak-mutation",
                "--output-dir",
                ".turtles/out",
                "--cache-dir",
                ".turtles/cache",
            ])
            .current_dir(bad_dir.path())
            .output()
            .expect("run bad v5_08");
        assert_eq!(
            bad_output.status.code(),
            Some(ExitCode::InternalOrUsageError.as_i32()),
            "{label}: expected exit 1 for unstripped cross-crate E0015"
        );
        assert!(
            bad_output.stdout.is_empty(),
            "{label}: stdout must be empty on exit 1"
        );
        assert_clean_single_line_stderr(&bad_output.stderr);
        let stderr = String::from_utf8_lossy(&bad_output.stderr);
        assert!(
            stderr.contains("app (crates/app/src/lib.rs:"),
            "{label}: expected crate and POSIX repo-relative file attribution, got: {stderr}"
        );
    }
}

#[test]
fn v5_09_nested_for_loop_swaps_and_unattributable_fn_isolation_dual_cli() {
    for (is_cargo, label) in [(false, "turtles"), (true, "cargo-turtles")] {
        let dir = tempfile::tempdir().expect("create v5_09 tempdir");
        write_file(
            dir.path(),
            "Cargo.toml",
            "[package]\nname = \"loop_iso_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write_file(
            dir.path(),
            "src/lib.rs",
            r#"#![forbid(unsafe_code)]
#![deny(warnings)]

pub fn nested_ranges(n: usize, k: usize) -> usize {
    let mut sum = 0;
    for i in 1..n.saturating_sub(1) {
        for j in 1..=k
            .saturating_sub(1)
            .min(4)
        {
            sum += i + j;
        }
    }
    sum
}

pub fn promoted() -> &'static i32 {
    let r = &(1 + 2);
    r
}

pub fn healthy_add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_ranges_promoted_and_sibling() {
        assert_eq!(nested_ranges(4, 3), 12);
        assert_eq!(*promoted(), 3);
        assert_eq!(healthy_add(5, 7), 12);
    }
}
"#,
        );
        let out_dir = dir.path().join(".turtles").join("out");
        let output = cli_cmd(is_cargo)
            .args([
                "run",
                "--operators",
                "arithmetic,method_swap",
                "--no-weak-mutation",
                "--output-dir",
                ".turtles/out",
                "--cache-dir",
                ".turtles/cache",
            ])
            .current_dir(dir.path())
            .output()
            .expect("run v5_09");
        assert_eq!(
            output.status.code(),
            Some(ExitCode::Success.as_i32()),
            "{label}: expected exit 0, stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );

        let report = read_report_json(
            fs::File::open(out_dir.join("report.json")).expect("open report.json"),
        )
        .expect("read report.json");
        let outcomes = read_outcomes_jsonl(
            fs::File::open(out_dir.join("outcomes.jsonl")).expect("open outcomes.jsonl"),
        )
        .expect("read outcomes.jsonl");
        assert!(
            report.verdicts.unviable > 0,
            "{label}: expected isolated promoted() sites recorded as unviable, got {:?}",
            report.verdicts
        );
        assert!(
            report.verdicts.caught > 0,
            "{label}: expected healthy sibling and loop-header mutants caught"
        );
        assert!(
            outcomes
                .iter()
                .any(|o| o.verdict == Verdict::Unviable && o.file.as_str() == "src/lib.rs"),
            "{label}: missing unviable outcome record for src/lib.rs"
        );
        assert!(
            outcomes
                .iter()
                .any(|o| o.verdict == Verdict::Caught && o.file.as_str() == "src/lib.rs"),
            "{label}: missing caught outcome record for healthy sibling"
        );

        let diag_records =
            assert_allowlisted_diagnostics(&out_dir.join("diagnostics.jsonl"), dir.path(), label);
        let unviable_metric = sum_metric_counter(
            &diag_records,
            "turtles.verdicts_total",
            Some(("status", "unviable")),
        );
        assert_eq!(
            unviable_metric, report.verdicts.unviable,
            "{label}: unviable metric must match report.verdicts.unviable"
        );
        let spans = collect_span_names(&diag_records);
        assert!(spans.contains("exec.prune_loop"));
        assert!(spans.contains("exec.attribute_compile_errors"));

        // Baseline user compile error inside a mutated function fails closed exit 1 after isolation.
        let bad_dir = tempfile::tempdir().expect("create v5_09 bad tempdir");
        write_file(
            bad_dir.path(),
            "Cargo.toml",
            "[package]\nname = \"bad_baseline\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write_file(
            bad_dir.path(),
            "src/lib.rs",
            r#"pub fn broken() -> i32 {
    let x = 1 + 2;
    x + undefined_ident
}
"#,
        );
        let bad_output = cli_cmd(is_cargo)
            .args([
                "-q",
                "run",
                "--operators",
                "arithmetic",
                "--no-weak-mutation",
                "--output-dir",
                ".turtles/out",
                "--cache-dir",
                ".turtles/cache",
            ])
            .current_dir(bad_dir.path())
            .output()
            .expect("run bad v5_09");
        assert_eq!(
            bad_output.status.code(),
            Some(ExitCode::InternalOrUsageError.as_i32()),
            "{label}: expected exit 1 for baseline user error inside mutated function"
        );
        assert!(
            bad_output.stdout.is_empty(),
            "{label}: stdout must be empty"
        );
        assert_clean_single_line_stderr(&bad_output.stderr);
        let stderr = String::from_utf8_lossy(&bad_output.stderr);
        assert!(
            stderr.contains("bad_baseline (src/lib.rs:"),
            "{label}: expected crate and POSIX repo-relative file attribution, got: {stderr}"
        );
    }
}

#[test]
fn v5_10_missing_include_asset_and_unattributable_attribution_ahead_of_cap_dual_cli() {
    for (is_cargo, label) in [(false, "turtles"), (true, "cargo-turtles")] {
        let dir = tempfile::tempdir().expect("create v5_10 tempdir");
        write_file(
            dir.path(),
            "Cargo.toml",
            "[package]\nname = \"asset_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        let long_pad = "p".repeat(180);
        let synthetic_token = format!(
            "{}{}{}",
            "ghp_", "1234567890abcdef", "1234567890abcdef123456"
        );
        write_file(
            dir.path(),
            "src/lib.rs",
            &format!(
                r#"pub fn add(a: i32, b: i32) -> i32 {{
    a + b
}}

pub fn load_missing() -> &'static str {{
    include_str!("assets/missing-{synthetic_token}-{long_pad}.txt")
}}
"#
            ),
        );
        let out_dir = dir.path().join(".turtles").join("out");
        let output = cli_cmd(is_cargo)
            .env("RUST_BACKTRACE", "1")
            .args([
                "-q",
                "run",
                "--operators",
                "arithmetic",
                "--no-weak-mutation",
                "--output-dir",
                ".turtles/out",
                "--cache-dir",
                ".turtles/cache",
            ])
            .current_dir(dir.path())
            .output()
            .expect("run v5_10");
        assert_eq!(
            output.status.code(),
            Some(ExitCode::InternalOrUsageError.as_i32()),
            "{label}: expected exit 1 for missing include_str!"
        );
        assert!(
            output.stdout.is_empty(),
            "{label}: stdout must be empty on exit 1"
        );
        assert_clean_single_line_stderr(&output.stderr);

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES,
            "{label}: stderr exceeded cap: {}",
            stderr.len()
        );
        assert!(
            stderr.contains("asset_demo (src/lib.rs:6):"),
            "{label}: expected crate and POSIX repo-relative attribution ahead of cap, got: {stderr}"
        );
        assert!(
            !stderr.contains(dir.path().to_string_lossy().as_ref()),
            "{label}: stderr leaked host path: {stderr}"
        );
        assert!(
            !stderr.contains("ghp_123456"),
            "{label}: stderr leaked secret token: {stderr}"
        );
        assert!(
            !stderr.contains("stack backtrace"),
            "{label}: stderr leaked backtrace: {stderr}"
        );

        let diag_path = out_dir.join("diagnostics.jsonl");
        let raw_diag = fs::read_to_string(&diag_path).expect("read diagnostics.jsonl");
        assert!(
            raw_diag.contains("asset_demo (src/lib.rs:6):"),
            "{label}: diagnostics.jsonl missing repo-relative attribution: {raw_diag}"
        );
        assert!(
            !raw_diag.contains("ghp_123456"),
            "{label}: diagnostics.jsonl leaked secret token"
        );
        assert!(
            !raw_diag.contains("stack backtrace"),
            "{label}: diagnostics.jsonl leaked backtrace"
        );
        let _ = assert_allowlisted_diagnostics(&diag_path, dir.path(), label);
    }
}
