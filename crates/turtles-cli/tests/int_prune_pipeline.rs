mod common;

use std::fs;
use std::time::Duration;

use common::{
    assert_clean_single_line_stderr, cargo_turtles_bin, hash_tree_blake3_excluding_outputs,
    load_v2_validator, parse_diagnostics_jsonl, snapshot_tree_blake3, sum_metric_counter,
    turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_cli::pipeline::{PipelineOptions, prepare_and_prune_workspace};
use turtles_exec::CancellationToken;
use turtles_model::{CliConfigOverrides, ResolvedRunConfig};
use turtles_rewrite::OperatorKind;

#[test]
fn surgical_per_arm_pruning_and_wrapper_level_collapse_end_to_end() {
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("src")).unwrap();
    fs::write(
        target.path().join("Cargo.toml"),
        "[package]\nname = \"prune_surgical\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        target.path().join("src/lib.rs"),
        r#"use std::ops::{Add, Mul};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Score(pub i32);

impl Add for Score {
    type Output = Self;
    fn add(self, rhs: Self) -> Self { Self(self.0 + rhs.0) }
}

impl Mul for Score {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self { Self(self.0 * rhs.0) }
}

// Surgical per-arm pruning: `-` arm fails E0369 while `*` arm remains viable.
pub fn combine_score(a: Score, b: Score) -> Score {
    a + b
}

// Temporary-borrowing equality comparisons use single-evaluation boolean inversion
// (`EqualityFlip`) and remain viable without pruning.
pub fn matches_greeting() -> bool {
    String::from("hi").as_str() == "hi"
}

// Wrapper-level collapse (Tier 3): `let __turtles_l = &(String::from("hi").as_str());`
// for ordering comparisons (`<`) triggers E0716 outside any arm, collapsing back to original.
pub fn compares_greeting_ord() -> bool {
    String::from("hi").as_str() < "zz"
}

pub fn plain_add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn works() {
        assert_eq!(combine_score(Score(2), Score(3)), Score(5));
        assert!(matches_greeting());
        assert!(compares_greeting_ord());
        assert_eq!(plain_add(1, 2), 3);
    }
}
"#,
    )
    .unwrap();
    let before_hash = snapshot_tree_blake3(target.path());

    let resolved = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    let options = PipelineOptions {
        offline: true,
        build_timeout: Duration::from_secs(120),
        ..PipelineOptions::default()
    };
    let built = prepare_and_prune_workspace(
        target.path(),
        &resolved,
        &options,
        &CancellationToken::new(),
        None,
        None,
        None,
    )
    .expect("surgical arm prune + Tier-3 wrapper collapse must converge cleanly");

    assert_eq!(built.prune.iterations, 1);

    let score_minus_id = built
        .rewrite
        .sites
        .iter()
        .find(|s| s.enclosing_item_path == "combine_score" && s.replacement.label == "-")
        .expect("combine_score `-` mutant")
        .id;
    let score_mul_id = built
        .rewrite
        .sites
        .iter()
        .find(|s| s.enclosing_item_path == "combine_score" && s.replacement.label == "*")
        .expect("combine_score `*` mutant")
        .id;
    let greeting_ids: Vec<_> = built
        .rewrite
        .sites
        .iter()
        .filter(|s| s.enclosing_item_path == "matches_greeting" && s.operator == OperatorKind::Eq)
        .map(|s| s.id)
        .collect();
    assert_eq!(greeting_ids.len(), 1);
    let greeting_ord_ids: Vec<_> = built
        .rewrite
        .sites
        .iter()
        .filter(|s| {
            s.enclosing_item_path == "compares_greeting_ord" && s.operator == OperatorKind::Lt
        })
        .map(|s| s.id)
        .collect();
    assert!(!greeting_ord_ids.is_empty());
    let greeting_ord_fn_value_ids: Vec<_> = built
        .rewrite
        .sites
        .iter()
        .filter(|s| {
            s.enclosing_item_path == "compares_greeting_ord" && s.operator == OperatorKind::FnValue
        })
        .map(|s| s.id)
        .collect();
    assert_eq!(greeting_ord_fn_value_ids.len(), 2);

    assert!(built.prune.pruned_mutant_ids.contains(&score_minus_id));
    assert!(
        built.prune.active_mutant_ids.contains(&greeting_ids[0]),
        "temporary-borrowing equality comparison must stay active without pruning"
    );
    assert!(
        !built.prune.pruned_mutant_ids.contains(&greeting_ids[0]),
        "temporary-borrowing equality comparison must not be pruned"
    );
    for ord_id in &greeting_ord_ids {
        assert!(
            built.prune.pruned_mutant_ids.contains(ord_id),
            "ordering temporary-borrow comparison should collapse via Tier-3 wrapper pruning"
        );
    }
    for fn_val_id in &greeting_ord_fn_value_ids {
        assert!(
            built.prune.active_mutant_ids.contains(fn_val_id),
            "disjoint FnValue prologue mutant must survive Tier-3 collapse of body `<` wrapper"
        );
    }
    assert!(
        built.prune.active_mutant_ids.contains(&score_mul_id),
        "viable sibling `*` arm in combine_score must remain active after surgical prune"
    );

    let rewritten_lib =
        fs::read_to_string(built.scratch.workspace_root().join("src/lib.rs")).unwrap();
    assert!(
        rewritten_lib.contains("String::from(\"hi\").as_str() < \"zz\""),
        "wrapper-level collapse must restore original compares_greeting_ord expression"
    );
    assert!(!built.prune.compiled_test_binaries.is_empty());
    assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
}

#[test]
fn multi_target_single_build_compiles_lib_bin_unit_and_integration_tests() {
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("src")).unwrap();
    fs::create_dir_all(target.path().join("tests")).unwrap();
    fs::write(
        target.path().join("Cargo.toml"),
        "[package]\nname = \"multi_target\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        target.path().join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn unit_lib() {
        assert_eq!(super::add(1, 2), 3);
    }
}
"#,
    )
    .unwrap();
    fs::write(
        target.path().join("src/main.rs"),
        r#"fn main() {
    let _ = multi_target::add(2, 3);
}

fn double(x: i32) -> i32 {
    x * 2
}

#[cfg(test)]
mod bin_tests {
    #[test]
    fn unit_bin() {
        assert_eq!(super::double(4), 8);
    }
}
"#,
    )
    .unwrap();
    fs::write(
        target.path().join("tests/integ.rs"),
        r#"#[test]
fn integration_check() {
    assert_eq!(multi_target::add(10, 5), 15);
}
"#,
    )
    .unwrap();
    let before_hash = snapshot_tree_blake3(target.path());

    let resolved = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    let options = PipelineOptions {
        offline: true,
        build_timeout: Duration::from_secs(120),
        ..PipelineOptions::default()
    };
    let built = prepare_and_prune_workspace(
        target.path(),
        &resolved,
        &options,
        &CancellationToken::new(),
        None,
        None,
        None,
    )
    .expect("multi-target single build should succeed cleanly");

    assert_eq!(built.prune.iterations, 0);
    assert!(built.prune.pruned_mutant_ids.is_empty());
    assert!(
        built.prune.compiled_test_binaries.len() >= 3,
        "expected lib unit + bin unit + integration test binaries, got {:?}",
        built.prune.compiled_test_binaries
    );
    let has_lib = built
        .prune
        .compiled_test_binaries
        .iter()
        .any(|b| b.target_kinds.iter().any(|k| k == "lib"));
    let has_bin = built
        .prune
        .compiled_test_binaries
        .iter()
        .any(|b| b.target_kinds.iter().any(|k| k == "bin"));
    let has_test = built
        .prune
        .compiled_test_binaries
        .iter()
        .any(|b| b.target_kinds.iter().any(|k| k == "test") && b.target_name == "integ");
    assert!(has_lib && has_bin && has_test);
    for bin in &built.prune.compiled_test_binaries {
        assert!(bin.executable.is_file());
    }
    assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
}

#[test]
fn unattributable_user_compile_error_and_non_mutant_linker_failure_abort_fail_closed() {
    // 1. Raw user compile error outside any mutant span.
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[package]\nname = \"user_err\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            target.path().join("src/lib.rs"),
            "pub fn f(a: i32, b: i32) -> i32 {\n    let broken: i32 = \"nope\";\n    a + b + broken\n}\n",
        )
        .unwrap();
        let before_hash = snapshot_tree_blake3(target.path());

        let out = turtles_bin()
            .current_dir(target.path())
            .args(["-q", "run"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_clean_single_line_stderr(&out.stderr);

        let diag_path = target.path().join("target/turtles/diagnostics.jsonl");
        let records = parse_diagnostics_jsonl(&diag_path);
        let unattr_log = records
            .iter()
            .find(|r| {
                r.get("fields").and_then(|f| f.get("unattributable_error"))
                    == Some(&JsonValue::Bool(true))
            })
            .expect("diagnostics.jsonl must record unattributable_error = true");
        assert_eq!(unattr_log["fields"]["status"], "unviable");
        assert_eq!(unattr_log["fields"]["exit_code"], 1);
        assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
    }

    // 2. Non-mutant linker failure (missing external symbol referenced only inside #[cfg(test)]).
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[package]\nname = \"link_fail\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            target.path().join("src/lib.rs"),
            r#"pub fn ok(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    unsafe extern "C" {
        fn turtles_nonexistent_linker_symbol_987654();
    }

    #[test]
    fn triggers_linker_failure() {
        unsafe {
            turtles_nonexistent_linker_symbol_987654();
        }
    }
}
"#,
        )
        .unwrap();
        let before_hash = snapshot_tree_blake3(target.path());

        let out = turtles_bin()
            .current_dir(target.path())
            .args(["-q", "run"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_clean_single_line_stderr(&out.stderr);

        let diag_path = target.path().join("target/turtles/diagnostics.jsonl");
        let records = parse_diagnostics_jsonl(&diag_path);
        assert!(
            records.iter().any(|r| {
                r.get("fields").and_then(|f| f.get("unattributable_error"))
                    == Some(&JsonValue::Bool(true))
            }),
            "non-mutant linker failure must record unattributable_error = true"
        );
        assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
    }
}

#[test]
fn cli_max_prune_iterations_overrides_config_on_two_round_cascade_and_flushes_observability() {
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("crates/core_a/src")).unwrap();
    fs::create_dir_all(target.path().join("crates/app_b/src")).unwrap();

    fs::write(
        target.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/core_a\", \"crates/app_b\"]\n",
    )
    .unwrap();
    fs::write(
        target.path().join(".turtles.toml"),
        "schema_version = 1\nmax_prune_iterations = 8\n",
    )
    .unwrap();
    fs::write(
        target.path().join("crates/core_a/Cargo.toml"),
        "[package]\nname = \"core_a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        target.path().join("crates/core_a/src/lib.rs"),
        r#"use std::ops::{Add, Mul};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meters(pub i32);
impl Add for Meters {
    type Output = Self;
    fn add(self, rhs: Self) -> Self { Self(self.0 + rhs.0) }
}
impl Mul for Meters {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self { Self(self.0 * rhs.0) }
}
pub fn combine_a(a: Meters, b: Meters) -> Meters {
    a + b
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t_a() { assert_eq!(combine_a(Meters(1), Meters(2)), Meters(3)); }
}
"#,
    )
    .unwrap();
    fs::write(
        target.path().join("crates/app_b/Cargo.toml"),
        "[package]\nname = \"app_b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ncore_a = { path = \"../core_a\" }\n",
    )
    .unwrap();
    fs::write(
        target.path().join("crates/app_b/src/lib.rs"),
        r#"use std::ops::{Add, Mul};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seconds(pub i32);
impl Add for Seconds {
    type Output = Self;
    fn add(self, rhs: Self) -> Self { Self(self.0 + rhs.0) }
}
impl Mul for Seconds {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self { Self(self.0 * rhs.0) }
}
pub fn combine_b(a: Seconds, b: Seconds) -> Seconds {
    let _ = core_a::combine_a(core_a::Meters(1), core_a::Meters(2));
    a + b
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t_b() { assert_eq!(combine_b(Seconds(2), Seconds(3)), Seconds(5)); }
}
"#,
    )
    .unwrap();
    let before_hash = snapshot_tree_blake3(target.path());

    // 1. CLI `--max-prune-iterations 1` overrides `.turtles.toml` (`8`) and aborts on round-2 cascade.
    let out_cap = turtles_bin()
        .current_dir(target.path())
        .args([
            "run",
            "--max-prune-iterations",
            "1",
            "--output-dir",
            "target/turtles/cap1",
        ])
        .output()
        .unwrap();
    assert_eq!(out_cap.status.code(), Some(1));
    assert!(out_cap.stdout.is_empty());
    let cap_stderr = std::str::from_utf8(&out_cap.stderr).unwrap();
    assert!(
        cap_stderr.contains("exceeded max_prune_iterations (1)"),
        "expected cap overflow diagnostic in stderr, got: {cap_stderr:?}"
    );

    let diag_path = target.path().join("target/turtles/cap1/diagnostics.jsonl");
    let raw_diag = fs::read_to_string(&diag_path).expect("read cap1 diagnostics.jsonl");
    assert!(
        !raw_diag.contains(target.path().to_string_lossy().as_ref()),
        "diagnostics.jsonl must not leak absolute host paths"
    );

    let records = parse_diagnostics_jsonl(&diag_path);
    let trace_blob: String = records
        .iter()
        .filter(|r| r.get("resourceSpans").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    for required_span in [
        "\"cli.run\"",
        "\"exec.prune_loop\"",
        "\"exec.cargo_build_no_run\"",
        "\"exec.attribute_compile_errors\"",
        "\"rewrite.resplice_prune\"",
    ] {
        assert!(
            trace_blob.contains(required_span),
            "expected correlated OTLP trace span {required_span} in diagnostics.jsonl"
        );
    }

    let overflow_log = records
        .iter()
        .find(|r| {
            r.get("fields").and_then(|f| f.get("max_prune_iterations")) == Some(&JsonValue::from(1))
                && r.get("fields").and_then(|f| f.get("unattributable_error"))
                    == Some(&JsonValue::Bool(false))
                && r.get("fields").and_then(|f| f.get("exit_code")) == Some(&JsonValue::from(1))
        })
        .expect("expected cap-overflow NDJSON log record");
    assert_eq!(overflow_log["fields"]["prune_iteration"], 1);
    assert_eq!(overflow_log["fields"]["status"], "unviable");
    assert!(
        overflow_log["fields"]["pruned_mutant_ids"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    let metrics_blob: String = records
        .iter()
        .filter(|r| r.get("resourceMetrics").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        metrics_blob.contains("turtles.verdicts_total") && metrics_blob.contains("unviable"),
        "expected turtles.verdicts_total (status=unviable) metric in diagnostics.jsonl"
    );

    // 2. Without CLI override, `.turtles.toml`'s `max_prune_iterations = 8` allows 2-round convergence
    // and completes real mutant execution cleanly (exit 2 because `impl Mul` bodies are never called
    // during baseline, yielding native `no_coverage` verdicts with zero exit-1 errors).
    let out_converge = turtles_bin()
        .current_dir(target.path())
        .args(["-q", "run", "--output-dir", "target/turtles/converged"])
        .output()
        .unwrap();
    assert_eq!(
        out_converge.status.code(),
        Some(2),
        "expected exit 2 (native no_coverage on uncalled Mul impls) after converged pruning, stderr={:?}",
        String::from_utf8_lossy(&out_converge.stderr)
    );
    assert!(out_converge.stdout.is_empty());
    assert!(out_converge.stderr.is_empty());

    let conv_records = parse_diagnostics_jsonl(
        &target
            .path()
            .join("target/turtles/converged/diagnostics.jsonl"),
    );
    // Under -q (WARN+), error/warn logs are emitted; verify traces still show convergence without overflow.
    assert!(
        !conv_records
            .iter()
            .any(|r| r.get("fields").and_then(|f| f.get("exit_code")) == Some(&JsonValue::from(1)))
    );

    assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
}

#[test]
fn resilient_nested_trait_and_site_cap() {
    use turtles_model::ExitCode;
    use turtles_rewrite::RewriteError;

    // 1. Verify map_error_to_exit_code maps RewriteError::SiteLimitExceeded fail-closed to exit 1.
    let cap_err = anyhow::Error::new(RewriteError::SiteLimitExceeded { max_sites: 4 });
    assert_eq!(
        turtles_cli::map_error_to_exit_code(&cap_err),
        ExitCode::InternalOrUsageError
    );

    // 2. End-to-end `turtles run` on nested binary ops inside a generic trait default method.
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("src")).unwrap();
    fs::write(
        target.path().join("Cargo.toml"),
        "[package]\nname = \"resilient_trait_e2e\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        target.path().join("src/lib.rs"),
        r#"use std::ops::{Add, Mul};

pub trait Acc: Sized + Copy + Add<Output = Self> + Mul<Output = Self> {
    fn double_add(self, rhs: Self) -> Self {
        (self + rhs) + self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Num(pub i32);

impl Add for Num {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}

impl Mul for Num {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self(self.0 * rhs.0)
    }
}

impl Acc for Num {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_trait_and_ops() {
        assert_eq!(Num(2).double_add(Num(3)), Num(7));
        assert_eq!(Num(3).double_add(Num(4)), Num(10));
        assert_eq!(Num(2) * Num(3), Num(6));
        assert_eq!(Num(4) * Num(5), Num(20));
    }
}
"#,
    )
    .unwrap();
    let before_hash = snapshot_tree_blake3(target.path());

    let out = turtles_bin()
        .current_dir(target.path())
        .args(["run", "--output-dir", "target/turtles/resilient-trait"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "resilient nested trait run must converge and catch all viable siblings, stderr={:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());

    let out_dir = target.path().join("target/turtles/resilient-trait");
    let report: JsonValue =
        serde_json::from_str(&fs::read_to_string(out_dir.join("report.json")).unwrap()).unwrap();
    let verdicts = &report["verdicts"];
    let unviable_count = verdicts["unviable"].as_u64().unwrap();
    let caught_count = verdicts["caught"].as_u64().unwrap();
    assert!(
        unviable_count >= 2,
        "expected >= 2 unviable `-` mutants in nested trait default method, got {verdicts}"
    );
    assert!(
        caught_count >= 2,
        "expected surviving viable sibling mutants to be caught, got {verdicts}"
    );
    assert_eq!(verdicts["missed"].as_u64(), Some(0));
    assert_eq!(verdicts["no_coverage"].as_u64(), Some(0));

    let outcomes_raw = fs::read_to_string(out_dir.join("outcomes.jsonl")).unwrap();
    let mut outcomes_unviable = 0u64;
    let mut outcomes_caught = 0u64;
    for line in outcomes_raw.lines().filter(|l| !l.trim().is_empty()) {
        let rec: JsonValue = serde_json::from_str(line).unwrap();
        match rec["verdict"].as_str() {
            Some("unviable") => outcomes_unviable += 1,
            Some("caught") => outcomes_caught += 1,
            _ => {}
        }
    }
    assert_eq!(outcomes_unviable, unviable_count);
    assert_eq!(outcomes_caught, caught_count);

    let diag_path = out_dir.join("diagnostics.jsonl");
    let raw_diag = fs::read_to_string(&diag_path).expect("read diagnostics.jsonl");
    assert!(
        !raw_diag.contains(target.path().to_string_lossy().as_ref()),
        "diagnostics.jsonl must not leak absolute host paths"
    );

    let records = parse_diagnostics_jsonl(&diag_path);
    let mut prune_loop_span: Option<JsonValue> = None;
    let mut attr_spans: Vec<JsonValue> = Vec::new();
    for rec in &records {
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
                    match span.get("name").and_then(JsonValue::as_str) {
                        Some("exec.prune_loop") => prune_loop_span = Some(span.clone()),
                        Some("exec.attribute_compile_errors") => attr_spans.push(span.clone()),
                        _ => {}
                    }
                }
            }
        }
    }

    let span_attr = |span: &JsonValue, key: &str| -> Option<JsonValue> {
        span.get("attributes")?
            .as_array()?
            .iter()
            .find(|a| a.get("key").and_then(JsonValue::as_str) == Some(key))
            .and_then(|a| a.get("value").cloned())
    };

    let prune_loop = prune_loop_span.expect("closed exec.prune_loop OTLP trace span");
    assert!(prune_loop.get("endTimeUnixNano").is_some());
    assert!(
        span_attr(&prune_loop, "prune_rounds").is_some(),
        "exec.prune_loop missing prune_rounds: {prune_loop}"
    );
    assert!(
        span_attr(&prune_loop, "pruned_count").is_some(),
        "exec.prune_loop missing pruned_count: {prune_loop}"
    );
    assert!(
        span_attr(&prune_loop, "unviable_count").is_some(),
        "exec.prune_loop missing unviable_count: {prune_loop}"
    );

    assert!(
        !attr_spans.is_empty(),
        "expected closed exec.attribute_compile_errors OTLP trace spans"
    );
    for attr_span in &attr_spans {
        assert!(attr_span.get("endTimeUnixNano").is_some());
        assert!(
            span_attr(attr_span, "pruned_count").is_some(),
            "exec.attribute_compile_errors missing pruned_count: {attr_span}"
        );
        assert!(
            span_attr(attr_span, "pruned_mutant_ids").is_some(),
            "exec.attribute_compile_errors missing pruned_mutant_ids: {attr_span}"
        );
    }

    assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
}

fn assert_allowlisted_log_fields(records: &[JsonValue]) {
    const ALLOWED_LOG_KEYS: &[&str] = &[
        "active_workers",
        "allow_unsafe",
        "artifact",
        "baseline.excluded_flaky_tests",
        "baseline.failed_tests",
        "baseline.failure_summary",
        "baseline.passed",
        "baseline.ready",
        "baseline_duration_ms",
        "build_duration_ms",
        "cache_dir",
        "cache_hit",
        "cache_hits",
        "cache_key",
        "cache_misses",
        "cache_written",
        "category",
        "caught_count",
        "chaos.type",
        "child_exit_signal",
        "command",
        "compacted",
        "completed_mutants",
        "conflict_detected",
        "count",
        "declined_reason",
        "dedup_count",
        "deployment.environment.name",
        "diff_source",
        "duration_ms",
        "elapsed_ms",
        "encoded_rustflags_blake3",
        "error",
        "error.category",
        "error.type",
        "exclude_flaky",
        "excluded_files_count",
        "excluded_sites_count",
        "execution_mode",
        "exit_code",
        "exporter",
        "false_caught_count",
        "fault",
        "file",
        "fingerprint",
        "flake_suspect_kill_ratio",
        "flake_suspect_test_key",
        "input_rejected_reason",
        "invalidation_reason",
        "jobs",
        "lines_after",
        "lines_before",
        "live_keys",
        "lock_wait_ms",
        "max_mutants",
        "max_prune_iterations",
        "message",
        "min_timeout_ms",
        "mirrored_sibling_assets_count",
        "mutant_id",
        "not_infected",
        "operator",
        "os.type",
        "otel.kind",
        "otel.name",
        "otel.status_code",
        "otel.status_description",
        "outcome",
        "output_dir",
        "package",
        "panic.location",
        "panic.payload",
        "parity_workspace",
        "path",
        "phase",
        "prune_iteration",
        "prune_rounds",
        "pruned_count",
        "pruned_mutant_ids",
        "reach_out_confined",
        "reach_out_mode_ok",
        "reason",
        "reasons",
        "remaining_mutants",
        "run_id",
        "schema_version",
        "scope",
        "scope.active_operators",
        "scope.all_features",
        "scope.exclude_operators",
        "scope.extra_sibling_assets",
        "scope.features",
        "scope.files",
        "scope.locked",
        "scope.manifest_path",
        "scope.no_default_features",
        "scope.operators",
        "scope.packages",
        "scope.scratch_reuse",
        "scope.shard",
        "scope.test_lib",
        "scope.test_packages",
        "scope.test_workspace",
        "scope.timeout_as_caught",
        "scope.weak_mutation_enabled",
        "score_series_break",
        "score_series_break_reason",
        "score_series_id",
        "scratch_evicted_bytes",
        "scratch_evicted_slots",
        "scratch_reused",
        "scratch_stat_hits",
        "scratch_stat_misses",
        "service.name",
        "service.version",
        "shard",
        "shard_index",
        "shard_total",
        "skips_by_category",
        "stage",
        "status",
        "subcommand",
        "termination_mechanism",
        "test_key",
        "timeout_limit_ms",
        "timeout_ms",
        "timeout_multiplier",
        "timeouts",
        "total_mutants",
        "unattributable_error",
        "unviable_count",
        "verdict",
        "warm_fast_path",
        "warm_partial_reuse",
        "weak_mutation.enabled",
        "weak_mutation.infected_count",
        "weak_mutation.ipc_fallback_count",
        "weak_mutation.probed_count",
        "weak_mutation.short_circuited_count",
        "worker_id",
        "worker_tmp_confined",
    ];
    for rec in records {
        if let Some(fields) = rec.get("fields").and_then(JsonValue::as_object) {
            for key in fields.keys() {
                assert!(
                    ALLOWED_LOG_KEYS.contains(&key.as_str()),
                    "unexpected non-allowlisted diagnostics.jsonl field key {key:?} in {rec}"
                );
            }
        }
    }
}

#[test]
fn off_prologue_e0277_colocated_user_error_and_cap_exhaustion_fail_closed_e2e() {
    // 1. Co-located genuine user E0277 (Default bound error inside a function body that also has
    // a viable FnValue Default::default() prologue) MUST abort fail-closed (exit 1, unattributable_error: true).
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[package]\nname = \"coloc_e0277\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            target.path().join("src/lib.rs"),
            r#"#[derive(Debug, Default, PartialEq, Eq)]
pub struct GoodDefault(pub i32);

pub struct UserNoDefault;

pub fn colocated_user_default_error(a: i32, b: i32) -> GoodDefault {
    let _broken: UserNoDefault = Default::default();
    GoodDefault(a + b)
}
"#,
        )
        .unwrap();
        let before_hash = snapshot_tree_blake3(target.path());

        let out = turtles_bin()
            .current_dir(target.path())
            .args(["-q", "run", "--output-dir", "target/turtles/coloc-e0277"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_clean_single_line_stderr(&out.stderr);
        let stderr_str = std::str::from_utf8(&out.stderr).unwrap();
        assert!(
            !stderr_str.contains(target.path().to_string_lossy().as_ref()),
            "stderr leaked host path: {stderr_str:?}"
        );

        let diag_path = target
            .path()
            .join("target/turtles/coloc-e0277/diagnostics.jsonl");
        let raw_diag = fs::read_to_string(&diag_path).expect("read coloc-e0277 diagnostics.jsonl");
        assert!(
            !raw_diag.contains(target.path().to_string_lossy().as_ref()),
            "diagnostics.jsonl leaked host path"
        );
        let records = parse_diagnostics_jsonl(&diag_path);
        assert_allowlisted_log_fields(&records);
        let unattr = records
            .iter()
            .find(|r| {
                r.get("fields").and_then(|f| f.get("unattributable_error"))
                    == Some(&JsonValue::Bool(true))
            })
            .expect("co-located user E0277 must record unattributable_error = true");
        assert_eq!(unattr["fields"]["status"], "unviable");
        assert_eq!(unattr["fields"]["exit_code"], 1);
        assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
    }

    // 2. Two-crate E0277 FnValue Default cascade with `--max-prune-iterations 1` fails closed
    // with exit 1, empty stdout, scrubbed stderr, and `unattributable_error: false`.
    {
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("crates/crate_a/src")).unwrap();
        fs::create_dir_all(target.path().join("crates/crate_b/src")).unwrap();
        fs::write(
            target.path().join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/crate_a\", \"crates/crate_b\"]\n",
        )
        .unwrap();
        fs::write(
            target.path().join("crates/crate_a/Cargo.toml"),
            "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            target.path().join("crates/crate_b/Cargo.toml"),
            "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ncrate_a = { path = \"../crate_a\" }\n",
        )
        .unwrap();
        fs::write(
            target.path().join("crates/crate_a/src/lib.rs"),
            r#"#[derive(Debug, PartialEq, Eq)]
pub struct NoDefA(pub i32);

pub fn build_a(a: i32, b: i32) -> NoDefA {
    NoDefA(a + b)
}
"#,
        )
        .unwrap();
        fs::write(
            target.path().join("crates/crate_b/src/lib.rs"),
            r#"#[derive(Debug, PartialEq, Eq)]
pub struct NoDefB(pub i32);

pub fn build_b(a: i32, b: i32) -> NoDefB {
    let _ = crate_a::build_a(1, 2);
    NoDefB(a + b)
}
"#,
        )
        .unwrap();
        let before_hash = snapshot_tree_blake3(target.path());

        let out = turtles_bin()
            .current_dir(target.path())
            .args([
                "-q",
                "run",
                "--max-prune-iterations",
                "1",
                "--output-dir",
                "target/turtles/e0277-cap1",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_clean_single_line_stderr(&out.stderr);
        let stderr_str = std::str::from_utf8(&out.stderr).unwrap();
        assert!(
            stderr_str.contains("exceeded max_prune_iterations (1)"),
            "expected cap overflow diagnostic in stderr, got: {stderr_str:?}"
        );
        assert!(
            !stderr_str.contains(target.path().to_string_lossy().as_ref()),
            "stderr leaked host path: {stderr_str:?}"
        );

        let diag_path = target
            .path()
            .join("target/turtles/e0277-cap1/diagnostics.jsonl");
        let raw_diag = fs::read_to_string(&diag_path).expect("read e0277-cap1 diagnostics.jsonl");
        assert!(
            !raw_diag.contains(target.path().to_string_lossy().as_ref()),
            "diagnostics.jsonl leaked host path"
        );
        let records = parse_diagnostics_jsonl(&diag_path);
        assert_allowlisted_log_fields(&records);
        let cap_log = records
            .iter()
            .find(|r| {
                r.get("fields").and_then(|f| f.get("max_prune_iterations"))
                    == Some(&JsonValue::from(1))
                    && r.get("fields").and_then(|f| f.get("unattributable_error"))
                        == Some(&JsonValue::Bool(false))
                    && r.get("fields").and_then(|f| f.get("exit_code")) == Some(&JsonValue::from(1))
            })
            .expect("expected cap-overflow NDJSON log record");
        assert_eq!(cap_log["fields"]["status"], "unviable");
        assert_eq!(snapshot_tree_blake3(target.path()), before_hash);
    }
}

#[test]
fn e2e_dual_cli_generic_trait_default_unbounded_fn_value_and_fail_closed_e0369() {
    use std::collections::BTreeSet;
    use turtles_model::Verdict;
    use turtles_report::{
        CargoMutantsDiffExport, CargoMutantsOutcomeSummary, ExternalCargoMutantsOutcome,
        compare_cargo_mutants_parity, read_outcomes_jsonl, read_report_json,
    };

    let find_span_attr =
        |records: &[JsonValue], span_name: &str, attr_key: &str| -> Option<JsonValue> {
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
                            if span.get("name").and_then(JsonValue::as_str) == Some(span_name)
                                && let Some(val) = span
                                    .get("attributes")
                                    .and_then(JsonValue::as_array)
                                    .and_then(|attrs| {
                                        attrs.iter().find(|a| {
                                            a.get("key").and_then(JsonValue::as_str)
                                                == Some(attr_key)
                                        })
                                    })
                                    .and_then(|a| a.get("value"))
                            {
                                return Some(val.clone());
                            }
                        }
                    }
                }
            }
            None
        };

    // Part A: Realistic offline multi-module fixture combining generic trait default methods
    // (associated-type E0369 isolation), unbounded generic FnValue sites (fn_value_excluded > 0),
    // all 13 OperatorFamily variants (including FnValue `0` and `Some(0)`), and exact line!()/file!().
    {
        let ws = tempfile::tempdir().unwrap();
        write_file(
            &ws.path().join("Cargo.toml"),
            r#"[package]
name = "trait_e0369_and_fn_val_e2e"
version = "0.1.0"
edition = "2024"
publish = false
"#,
        );

        let float_ops_rs = r#"use std::ops::{Add, AddAssign, BitAnd, BitOr, Sub};

pub trait Integer:
    Copy
    + PartialEq
    + PartialOrd
    + BitAnd<Output = Self>
    + BitOr<Output = Self>
    + Add<Output = Self>
    + Sub<Output = Self>
    + AddAssign<Self>
{
    const ONE: Self;
}

impl Integer for u32 {
    const ONE: Self = 1;
}

pub trait Float: Copy + PartialEq + PartialOrd {
    type Unsigned: Integer;
    const EXPONENT_MASK: Self::Unsigned;
    fn to_bits(self) -> Self::Unsigned;

    fn is_inf_or_nan(self) -> bool {
        (self.to_bits() & Self::EXPONENT_MASK) == Self::EXPONENT_MASK
    }

    fn three_level_mask(self, other: Self, offset: Self::Unsigned) -> bool {
        ((self.to_bits() & other.to_bits()) + offset) == Self::EXPONENT_MASK
    }

    fn sibling_rhs_eq(self, other: Self, c: Self::Unsigned, d: Self::Unsigned) -> bool {
        (self.to_bits() & other.to_bits()) == (c + d)
    }

    fn accumulate_masked(self, other: Self, dst: &mut Self::Unsigned) {
        *dst += (self.to_bits() & other.to_bits()) + Self::Unsigned::ONE;
    }

    fn classify_assoc(self, other: Self, use_mask: bool) -> u32 {
        if use_mask && (self.to_bits() & other.to_bits()) == Self::EXPONENT_MASK {
            match self.to_bits() {
                v if v == Self::EXPONENT_MASK => 10,
                _ => 20,
            }
        } else {
            30
        }
    }
}

impl Float for f32 {
    type Unsigned = u32;
    const EXPONENT_MASK: u32 = 0x7f80_0000;
    fn to_bits(self) -> u32 {
        f32::to_bits(self)
    }
}
"#;
        write_file(&ws.path().join("src/float_ops.rs"), float_ops_rs);

        let generic_values_rs = r#"#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonDefault(pub i32);

pub fn id_unbounded<T>(x: T) -> T {
    x
}

pub fn opt_unbounded<T>(x: T) -> Option<T> {
    Some(x)
}

pub fn vec_unbounded<T>(x: T) -> Vec<T> {
    vec![x]
}

pub fn res_unbounded<T, E>(x: T) -> Result<T, E> {
    Ok(x)
}

pub struct Wrap<T>(pub T);

impl<T: Clone> Wrap<T> {
    pub fn clone_self(&self) -> T {
        self.0.clone()
    }
}

pub trait Maker<T> {
    fn make(val: T) -> T {
        val
    }
}

pub struct DirectMaker;
impl<T> Maker<T> for DirectMaker {}
"#;
        write_file(&ws.path().join("src/generic_values.rs"), generic_values_rs);

        let family_ops_rs = r#"pub mod tokio {
    #[macro_export]
    macro_rules! __e2e_v4_tokio_select {
        (biased; $p:pat = $f:expr, if $g:expr => $b:expr, else => $e:expr $(,)?) => {{
            if $g {
                let $p = $f;
                $b
            } else {
                $e
            }
        }};
    }
    pub use __e2e_v4_tokio_select as select;
}

pub fn concrete_int(x: i32) -> i32 {
    x + 3
}

pub fn concrete_opt_int(x: i32) -> Option<i32> {
    if x > 0 {
        Some(x + 2)
    } else {
        None
    }
}

pub fn compound_and_unary(mut acc: i32, step: i32, flag: bool) -> (i32, i32, bool) {
    acc += step;
    (acc, -step, !flag)
}

pub fn bool_and_logical(a: bool, b: bool) -> bool {
    if a && b {
        true
    } else {
        false
    }
}

pub fn method_and_match(a: u32, b: u32, tag: Option<u32>, code: i32) -> (u32, bool, u32, i32) {
    let m = match code {
        1 => 10,
        2 => 20,
        _ => 30,
    };
    (a.saturating_add(b), tag.is_some(), a.min(b), m)
}

pub fn select_route(flag: bool, x: i32, y: i32) -> i32 {
    tokio::select! {
        biased;
        v = x, if flag => v + y,
        else => x - y,
    }
}
"#;
        write_file(&ws.path().join("src/family_ops.rs"), family_ops_rs);

        let lib_rs = r#"pub mod family_ops;
pub mod float_ops;
pub mod generic_values;

pub fn source_coords() -> (&'static str, u32) {
    (file!(), line!())
}

#[cfg(test)]
mod tests {
    use super::family_ops::*;
    use super::float_ops::*;
    use super::generic_values::*;
    use super::source_coords;

    #[test]
    fn covers_trait_defaults_unbounded_generics_all_13_families_and_source_lines() {
        let (src_file, src_line) = source_coords();
        assert!(src_file.replace('\\', "/").ends_with("src/lib.rs"));
        assert_eq!(src_line, 6);
        assert_eq!(line!(), 21);
        assert!(file!().replace('\\', "/").ends_with("src/lib.rs"));

        // Float trait default methods
        assert_eq!(<f32 as Float>::to_bits(1.0_f32), 0x3f80_0000);
        assert!(f32::INFINITY.is_inf_or_nan());
        assert!(!1.0_f32.is_inf_or_nan());

        assert!(1.0_f32.three_level_mask(2.0_f32, 0x7f80_0000));
        assert!(!1.0_f32.three_level_mask(1.0_f32, 0));

        assert!(f32::from_bits(0x0f00).sibling_rhs_eq(f32::from_bits(0x0300), 0x0200, 0x0100));
        assert!(!f32::from_bits(0x0f00).sibling_rhs_eq(f32::from_bits(0x0300), 0x0100, 0x0100));

        let mut acc = 10_u32;
        f32::from_bits(0x0006).accumulate_masked(f32::from_bits(0x0003), &mut acc);
        assert_eq!(acc, 13);

        assert_eq!(f32::INFINITY.classify_assoc(f32::INFINITY, true), 10);
        assert_eq!(f32::NAN.classify_assoc(f32::INFINITY, true), 20);
        assert_eq!(f32::INFINITY.classify_assoc(f32::INFINITY, false), 30);
        assert_eq!(1.0_f32.classify_assoc(1.0_f32, true), 30);

        // Unbounded generic FnValue functions
        assert_eq!(id_unbounded(NonDefault(7)), NonDefault(7));
        assert_eq!(opt_unbounded(NonDefault(7)), Some(NonDefault(7)));
        assert_eq!(vec_unbounded(NonDefault(7)), vec![NonDefault(7)]);
        assert_eq!(res_unbounded::<NonDefault, ()>(NonDefault(7)), Ok(NonDefault(7)));
        assert_eq!(Wrap(NonDefault(9)).clone_self(), NonDefault(9));
        assert_eq!(DirectMaker::make(NonDefault(11)), NonDefault(11));

        // All 13 OperatorFamily variants + concrete FnValue 0 / Some(0)
        assert_eq!(concrete_int(5), 8);
        assert_eq!(concrete_opt_int(5), Some(7));
        assert_eq!(concrete_opt_int(0), None);
        assert_eq!(concrete_opt_int(-3), None);

        assert_eq!(compound_and_unary(10, 3, true), (13, -3, false));
        assert_eq!(compound_and_unary(10, 3, false), (13, -3, true));

        assert!(bool_and_logical(true, true));
        assert!(!bool_and_logical(true, false));
        assert!(!bool_and_logical(false, true));
        assert!(!bool_and_logical(false, false));

        assert_eq!(method_and_match(10, 3, Some(1), 1), (13, true, 3, 10));
        assert_eq!(method_and_match(2, 9, None, 2), (11, false, 2, 20));
        assert_eq!(method_and_match(4, 2, Some(2), 9), (6, true, 2, 30));

        assert_eq!(select_route(true, 10, 3), 13);
        assert_eq!(select_route(false, 10, 3), 7);
    }
}
"#;
        write_file(&ws.path().join("src/lib.rs"), lib_rs);

        let before_hash = hash_tree_blake3_excluding_outputs(ws.path());
        let validator = load_v2_validator();

        let concrete_int_line = family_ops_rs
            .lines()
            .position(|l| l.contains("pub fn concrete_int"))
            .unwrap() as u32
            + 1;
        let concrete_opt_line = family_ops_rs
            .lines()
            .position(|l| l.contains("pub fn concrete_opt_int"))
            .unwrap() as u32
            + 1;

        for (label, is_cargo_subcommand) in [("turtles", false), ("cargo-turtles", true)] {
            // 1. `--dry-run --format json`
            let mut dry_cmd = if is_cargo_subcommand {
                let mut c = cargo_turtles_bin();
                c.arg("turtles");
                c
            } else {
                turtles_bin()
            };
            let dry_out = dry_cmd
                .current_dir(ws.path())
                .args(["run", "--dry-run", "--format", "json"])
                .output()
                .unwrap();
            assert_eq!(
                dry_out.status.code(),
                Some(0),
                "{label} dry-run failed: {}",
                String::from_utf8_lossy(&dry_out.stderr)
            );
            let dry_json: JsonValue =
                serde_json::from_slice(&dry_out.stdout).expect("valid dry-run JSON");
            assert!(
                dry_json["skips_by_category"]["fn_value_excluded"]
                    .as_u64()
                    .is_some_and(|n| n > 0),
                "{label} dry-run must report fn_value_excluded > 0: {dry_json}"
            );

            // 2. Full `-q run` with isolated output and cache dir per CLI
            let out_rel = format!("target/turtles/dual-{label}");
            let v2_rel = format!("target/turtles/dual-{label}/stryker-v2.json");
            let diff_rel = format!("target/turtles/dual-{label}/cm-diff.json");
            let cache_rel = format!(".turtles/cache-dual-{label}");

            let mut run_cmd = if is_cargo_subcommand {
                let mut c = cargo_turtles_bin();
                c.arg("turtles");
                c
            } else {
                turtles_bin()
            };
            let run_out = run_cmd
                .current_dir(ws.path())
                .args([
                    "run",
                    "--jobs",
                    "2",
                    "--cache-dir",
                    &cache_rel,
                    "--output-dir",
                    &out_rel,
                    "--export-v2",
                    &v2_rel,
                    "--export-cargo-mutants-diff",
                    &diff_rel,
                ])
                .output()
                .unwrap();
            assert_eq!(
                run_out.status.code(),
                Some(0),
                "{label} run failed (code={:?}), stderr={:?}",
                run_out.status.code(),
                String::from_utf8_lossy(&run_out.stderr)
            );
            assert!(
                run_out.stdout.is_empty(),
                "{label} stdout must stay empty, got {:?}",
                String::from_utf8_lossy(&run_out.stdout)
            );
            let run_stderr = std::str::from_utf8(&run_out.stderr).expect("utf-8 stderr");
            assert!(
                !run_stderr.contains(ws.path().to_string_lossy().as_ref())
                    && !run_stderr.contains('\x1b')
                    && !run_stderr.contains('\x07'),
                "{label} run stderr must be clean and scrubbed, got {run_stderr:?}"
            );
            assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before_hash);

            let out_dir = ws.path().join(&out_rel);
            let report = read_report_json(fs::File::open(out_dir.join("report.json")).unwrap())
                .expect("read report.json");
            assert!(
                report.verdicts.unviable > 0,
                "{label} expected unviable associated-type E0369 arms > 0: {:?}",
                report.verdicts
            );
            assert_eq!(
                report.verdicts.missed, 0,
                "{label} expected 0 missed mutants: {:?}",
                report.verdicts
            );
            assert_eq!(
                report.verdicts.no_coverage, 0,
                "{label} expected 0 no_coverage mutants: {:?}",
                report.verdicts
            );
            assert!(
                report.skips_by_category.fn_value_excluded > 0,
                "{label} expected fn_value_excluded > 0: {:?}",
                report.skips_by_category
            );

            let outcomes =
                read_outcomes_jsonl(fs::File::open(out_dir.join("outcomes.jsonl")).unwrap())
                    .expect("read outcomes.jsonl");

            // Verify viable sibling mutants on Float trait default methods are Caught (never unviable)
            for (fn_name, op, rep) in [
                ("is_inf_or_nan", "&", "|"),
                ("is_inf_or_nan", "==", "!="),
                ("three_level_mask", "&", "|"),
                ("three_level_mask", "+", "-"),
                ("three_level_mask", "==", "!="),
                ("sibling_rhs_eq", "&", "|"),
                ("sibling_rhs_eq", "+", "-"),
                ("sibling_rhs_eq", "==", "!="),
            ] {
                let matched: Vec<_> = outcomes
                    .iter()
                    .filter(|o| {
                        o.file.as_str() == "src/float_ops.rs"
                            && o.enclosing_item_path
                                .as_deref()
                                .is_some_and(|p| p.contains(fn_name))
                            && o.operator == op
                            && o.replacement == rep
                    })
                    .collect();
                assert!(
                    !matched.is_empty() && matched.iter().all(|o| o.verdict == Verdict::Caught),
                    "{label}: expected viable sibling ({fn_name}, {op} -> {rep}) to be Caught, got {matched:?}"
                );
            }

            // Every unviable outcome must be an associated-type operator in float_ops.rs (^, *, /, -=, *=)
            let unviable_outcomes: Vec<_> = outcomes
                .iter()
                .filter(|o| o.verdict == Verdict::Unviable)
                .collect();
            assert_eq!(unviable_outcomes.len() as u64, report.verdicts.unviable);
            for uo in &unviable_outcomes {
                assert_eq!(
                    uo.file.as_str(),
                    "src/float_ops.rs",
                    "{label}: unexpected unviable outside float_ops.rs: {uo:?}"
                );
                assert!(
                    matches!(uo.replacement.as_str(), "^" | "*" | "/" | "-=" | "*="),
                    "{label}: unexpected unviable replacement (viable sibling collapsed?): {uo:?}"
                );
            }

            // Verify all 13 OperatorFamily variants appear as Caught in streaming outcomes.jsonl
            let caught_ops: BTreeSet<&str> = outcomes
                .iter()
                .filter(|o| o.verdict == Verdict::Caught)
                .map(|o| o.operator.as_str())
                .collect();
            for expected_op in [
                "+",
                "==",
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
                    caught_ops.contains(expected_op),
                    "{label}: expected Caught operator '{expected_op}' across all 13 families, got {caught_ops:?}"
                );
            }
            assert!(
                outcomes.iter().any(|o| {
                    o.verdict == Verdict::Caught
                        && o.enclosing_item_path
                            .as_deref()
                            .is_some_and(|p| p.contains("select_route"))
                        && o.operator != "fn"
                }),
                "{label}: expected Caught SelectArm descent mutant inside select_route"
            );
            assert!(
                outcomes.iter().any(|o| {
                    o.verdict == Verdict::Caught
                        && o.operator == "fn"
                        && o.enclosing_item_path
                            .as_deref()
                            .is_some_and(|p| p.contains("concrete_int"))
                        && o.replacement == "0"
                }),
                "{label}: expected Caught FnValue `0` replacement on concrete_int"
            );
            assert!(
                outcomes.iter().any(|o| {
                    o.verdict == Verdict::Caught
                        && o.operator == "fn"
                        && o.enclosing_item_path
                            .as_deref()
                            .is_some_and(|p| p.contains("concrete_opt_int"))
                        && o.replacement == "::core::option::Option::Some(0)"
                }),
                "{label}: expected Caught FnValue `::core::option::Option::Some(0)` replacement on concrete_opt_int"
            );

            // Offline Stryker v2.0 schema validation
            let v2_doc: JsonValue =
                serde_json::from_str(&fs::read_to_string(ws.path().join(&v2_rel)).unwrap())
                    .unwrap();
            assert!(
                validator.is_valid(&v2_doc),
                "{label}: Stryker v2.0 export failed schema validation"
            );

            // CargoMutantsDiffExport parity check verifying 0 / Some(0) canonicalization parity
            let cm_diff: CargoMutantsDiffExport =
                serde_json::from_str(&fs::read_to_string(ws.path().join(&diff_rel)).unwrap())
                    .unwrap();
            let ref_outcomes = vec![
                ExternalCargoMutantsOutcome {
                    package: "trait_e0369_and_fn_val_e2e".to_owned(),
                    file: "src/family_ops.rs".to_owned(),
                    line: concrete_int_line,
                    column: 1,
                    end_line: None,
                    function_start_line: Some(concrete_int_line),
                    replacement: "0".to_owned(),
                    genre: Some("FnValue".to_owned()),
                    summary: CargoMutantsOutcomeSummary::CaughtMutant,
                },
                ExternalCargoMutantsOutcome {
                    package: "trait_e0369_and_fn_val_e2e".to_owned(),
                    file: "src/family_ops.rs".to_owned(),
                    line: concrete_opt_line,
                    column: 1,
                    end_line: None,
                    function_start_line: Some(concrete_opt_line),
                    replacement: "Some(0)".to_owned(),
                    genre: Some("FnValue".to_owned()),
                    summary: CargoMutantsOutcomeSummary::CaughtMutant,
                },
            ];
            let parity = compare_cargo_mutants_parity(&cm_diff, &ref_outcomes, label, None);
            assert_eq!(parity.matched_fn_value_sites, 2, "{label}: {parity:?}");
            assert_eq!(parity.false_caught_count, 0, "{label}: {parity:?}");
            assert!(!parity.unviable_exceeds_caught, "{label}: {parity:?}");

            // diagnostics.jsonl checks: no host path leak, allowlisted fields, prune_rounds >= 1,
            // unattributable_error == false, 0 panics, 0 schema errors.
            let diag_path = out_dir.join("diagnostics.jsonl");
            let raw_diag = fs::read_to_string(&diag_path).expect("read diagnostics.jsonl");
            assert!(
                !raw_diag.contains(ws.path().to_string_lossy().as_ref()),
                "{label}: diagnostics.jsonl leaked host path"
            );
            let records = parse_diagnostics_jsonl(&diag_path);
            assert_allowlisted_log_fields(&records);
            let prune_rounds_val = find_span_attr(&records, "exec.prune_loop", "prune_rounds")
                .expect("exec.prune_loop must record prune_rounds");
            let prune_rounds = prune_rounds_val
                .get("intValue")
                .or_else(|| prune_rounds_val.get("stringValue"))
                .and_then(|i| {
                    i.as_u64()
                        .or_else(|| i.as_i64().and_then(|n| u64::try_from(n).ok()))
                        .or_else(|| i.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .unwrap_or_else(|| {
                    panic!("{label}: unexpected prune_rounds OTLP value: {prune_rounds_val}")
                });
            assert!(
                prune_rounds >= 1,
                "{label}: expected prune_rounds >= 1, got {prune_rounds}"
            );
            let unattr_val = find_span_attr(&records, "exec.prune_loop", "unattributable_error")
                .expect("exec.prune_loop must record unattributable_error");
            let unattr_attr = unattr_val
                .get("boolValue")
                .and_then(JsonValue::as_bool)
                .or_else(|| {
                    unattr_val
                        .get("stringValue")
                        .and_then(JsonValue::as_str)
                        .and_then(|s| s.parse::<bool>().ok())
                });
            assert_eq!(
                unattr_attr,
                Some(false),
                "{label}: exec.prune_loop must record unattributable_error == false, got {unattr_val}"
            );
            assert_eq!(
                sum_metric_counter(&records, "turtles.panics_total", None),
                0,
                "{label}: turtles.panics_total must be 0"
            );
            assert_eq!(
                sum_metric_counter(&records, "report.schema_validation.error_total", None),
                0,
                "{label}: report.schema_validation.error_total must be 0"
            );
        }
    }

    // Part B: Genuine user-authored E0369 in generic trait default methods via BOTH `turtles` and
    // `cargo-turtles` (standalone `a ^ b`, nested `(a ^ b) == EXPONENT_MASK`, and colocated user
    // `a ^ b` beside valid `(a & b) == EXPONENT_MASK`): fail-closed exit 1, empty stdout, clean
    // scrubbed single-line stderr, allowlisted diagnostics.jsonl, 0 panics, untouched target hash.
    let user_e0369_cases: [(&str, &str); 3] = [
        (
            "user_e0369_standalone",
            r#"use std::ops::{BitAnd, BitOr};
pub trait Bits: Copy + PartialEq + BitAnd<Output = Self> + BitOr<Output = Self> {}
impl Bits for u32 {}
pub trait FloatBroken: Copy {
    type Unsigned: Bits;
    const EXPONENT_MASK: Self::Unsigned;
    fn to_bits(self) -> Self::Unsigned;
    fn broken(self, other: Self) -> Self::Unsigned {
        self.to_bits() ^ other.to_bits()
    }
}
"#,
        ),
        (
            "user_e0369_nested",
            r#"use std::ops::{BitAnd, BitOr};
pub trait Bits: Copy + PartialEq + BitAnd<Output = Self> + BitOr<Output = Self> {}
impl Bits for u32 {}
pub trait FloatBroken: Copy {
    type Unsigned: Bits;
    const EXPONENT_MASK: Self::Unsigned;
    fn to_bits(self) -> Self::Unsigned;
    fn broken(self, other: Self) -> bool {
        (self.to_bits() ^ other.to_bits()) == Self::EXPONENT_MASK
    }
}
"#,
        ),
        (
            "user_e0369_colocated",
            r#"use std::ops::{BitAnd, BitOr};
pub trait Bits: Copy + PartialEq + BitAnd<Output = Self> + BitOr<Output = Self> {}
impl Bits for u32 {}
pub trait FloatBroken: Copy {
    type Unsigned: Bits;
    const EXPONENT_MASK: Self::Unsigned;
    fn to_bits(self) -> Self::Unsigned;
    fn broken(self, other: Self) -> bool {
        let _bad = self.to_bits() ^ other.to_bits();
        (self.to_bits() & other.to_bits()) == Self::EXPONENT_MASK
    }
}
"#,
        ),
    ];

    for (case_name, lib_src) in user_e0369_cases {
        let ws = tempfile::tempdir().unwrap();
        write_file(
            &ws.path().join("Cargo.toml"),
            &format!(
                "[package]\nname = \"{case_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"
            ),
        );
        write_file(&ws.path().join("src/lib.rs"), lib_src);
        let before_hash = hash_tree_blake3_excluding_outputs(ws.path());

        for (cli_label, is_cargo_subcommand) in [("turtles", false), ("cargo-turtles", true)] {
            let out_rel = format!("target/turtles/{case_name}-{cli_label}");
            let mut cmd = if is_cargo_subcommand {
                let mut c = cargo_turtles_bin();
                c.arg("turtles");
                c
            } else {
                turtles_bin()
            };
            let out = cmd
                .current_dir(ws.path())
                .args(["-q", "run", "--output-dir", &out_rel])
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(1),
                "{case_name} ({cli_label}) must exit 1"
            );
            assert!(
                out.stdout.is_empty(),
                "{case_name} ({cli_label}) stdout must stay empty"
            );
            assert_clean_single_line_stderr(&out.stderr);
            let stderr_str = std::str::from_utf8(&out.stderr).unwrap();
            assert!(
                !stderr_str.contains(ws.path().to_string_lossy().as_ref()),
                "{case_name} ({cli_label}) stderr leaked host path: {stderr_str:?}"
            );

            let diag_path = ws.path().join(&out_rel).join("diagnostics.jsonl");
            let raw_diag = fs::read_to_string(&diag_path).expect("read diagnostics.jsonl");
            assert!(
                !raw_diag.contains(ws.path().to_string_lossy().as_ref()),
                "{case_name} ({cli_label}) diagnostics.jsonl leaked host path"
            );
            let records = parse_diagnostics_jsonl(&diag_path);
            assert_allowlisted_log_fields(&records);
            let unattr = records
                .iter()
                .find(|r| {
                    r.get("fields").and_then(|f| f.get("unattributable_error"))
                        == Some(&JsonValue::Bool(true))
                })
                .unwrap_or_else(|| {
                    panic!("{case_name} ({cli_label}) must record unattributable_error = true")
                });
            assert_eq!(unattr["fields"]["status"], "unviable");
            assert_eq!(unattr["fields"]["exit_code"], 1);
            assert_eq!(
                sum_metric_counter(&records, "turtles.panics_total", None),
                0
            );
            assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before_hash);
        }
    }
}
