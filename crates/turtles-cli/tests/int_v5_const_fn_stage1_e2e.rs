//! End-to-end integration tests for Stage-1 tentative `const` stripping (`v5-05`),
//! selective fail-closed `E0015` attribution and restoration routing compile-time-invoked
//! `const fn` mutants to Stage 2 (`v5-06`), Stage-2 execution and warm-cache `const_fallback`
//! preservation, and scrubbed low-cardinality OTel telemetry in `diagnostics.jsonl`.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use common::{
    hash_tree_blake3_excluding_outputs, parse_diagnostics_stream, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{ExecutionMode, ExitCode, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn collect_span_names(records: &[JsonValue]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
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
                        names.insert(name.to_owned());
                    }
                }
            }
        }
    }
    names
}

fn find_warm_snapshots(cache_root: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(cache_root.join("v1")) else {
        return Vec::new();
    };
    entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            (name.starts_with("warm-") && name.ends_with(".json")).then_some(name)
        })
        .collect()
}

fn collect_cached_fingerprints(cache_root: &Path) -> BTreeSet<String> {
    let mut fps = BTreeSet::new();
    let v1_dir = cache_root.join("v1");
    if !v1_dir.exists() {
        return fps;
    }
    let mut stack = vec![v1_dir];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) != Some("ndjson") {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&path) {
                for line in text.lines() {
                    if let Ok(val) = serde_json::from_str::<JsonValue>(line)
                        && let Some(fp) = val.get("fingerprint").and_then(JsonValue::as_str)
                    {
                        fps.insert(fp.to_owned());
                    }
                }
            }
        }
    }
    fps
}

#[test]
fn v5_05_non_const_eval_const_fns_execute_single_build_and_preserve_warm_const_fallback() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"stage1_runtime_const\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"pub const OFFSET: i32 = 1 + 2;

pub const fn add_runtime(a: i32, b: i32) -> i32 {
    a + b
}

pub struct Counter(pub i32);

impl Counter {
    pub const fn combine(a: i32, b: i32) -> i32 {
        a * b
    }

    pub const fn shifted(&self, delta: i32) -> i32 {
        self.0 + delta
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_const_fn_tests() {
        assert_eq!(OFFSET, 3);
        assert_eq!(add_runtime(2, 5), 7);
        assert_eq!(add_runtime(10, -3), 7);
        assert_eq!(Counter::combine(3, 4), 12);
        assert_eq!(Counter::combine(2, 5), 10);
        assert_eq!(Counter(10).shifted(3), 13);
        assert_eq!(Counter(4).shifted(-2), 2);
    }
}
"#,
    );

    let hash_before = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Cold run: all runtime-only const fns stripped and scored inside Stage-1 single build.
    let cold = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--jobs", "2", "--output-dir", "out/cold"])
        .output()
        .expect("run cold turtles");
    assert_eq!(
        cold.status.code(),
        Some(ExitCode::Success.as_i32()),
        "cold stderr: {}",
        String::from_utf8_lossy(&cold.stderr)
    );

    let cold_report =
        read_report_json(fs::File::open(ws.path().join("out/cold/report.json")).unwrap()).unwrap();
    assert_eq!(
        cold_report.execution_mode,
        ExecutionMode::SingleBuildSchemata
    );
    assert_eq!(cold_report.const_fallback.const_fns_stripped, 3);
    assert_eq!(cold_report.const_fallback.const_fns_restored_e0015, 0);
    assert!(cold_report.verdicts.caught >= 10);
    assert_eq!(cold_report.verdicts.declined, 0);
    assert_eq!(cold_report.verdicts.unviable, 0);
    assert_eq!(cold_report.skips_by_category.const_context, 1);

    // 2. Warm run: zero rebuilds, preserves `const_fallback.const_fns_stripped == 3`.
    let warm = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--jobs", "2", "--output-dir", "out/warm"])
        .output()
        .expect("run warm turtles");
    assert_eq!(
        warm.status.code(),
        Some(ExitCode::Success.as_i32()),
        "warm stderr: {}",
        String::from_utf8_lossy(&warm.stderr)
    );
    let warm_report =
        read_report_json(fs::File::open(ws.path().join("out/warm/report.json")).unwrap()).unwrap();
    assert_eq!(
        warm_report.execution_mode,
        ExecutionMode::SingleBuildSchemata
    );
    assert_eq!(warm_report.const_fallback.const_fns_stripped, 3);
    assert_eq!(warm_report.const_fallback.const_fns_restored_e0015, 0);
    assert_eq!(warm_report.verdicts.caught, cold_report.verdicts.caught);

    let warm_diag = parse_diagnostics_stream(&ws.path().join("out/warm/diagnostics.jsonl"));
    let warm_spans = collect_span_names(&warm_diag);
    assert!(
        !warm_spans.contains("exec.cargo_build_no_run"),
        "warm run must skip cargo build; saw spans: {warm_spans:?}"
    );
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), hash_before);
}

#[test]
fn v5_06_selective_e0015_restoration_routes_compile_time_const_fns_across_all_shapes_and_emits_telemetry()
 {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core-lib\", \"crates/app-bin\"]\n",
    );

    // Core crate: cross-crate free const fn, cross-crate inherent associated const fn, and runtime-only const fn.
    write_file(
        &ws.path().join("crates/core-lib/Cargo.toml"),
        "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("crates/core-lib/src/lib.rs"),
        r#"pub mod sub {
    pub struct Meter;

    impl Meter {
        pub const fn scale(x: i32) -> i32 {
            x * 2
        }
    }
}

pub const fn cross_free(n: usize) -> usize {
    n + 2
}

pub const fn core_runtime_only(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_tests() {
        assert_eq!(sub::Meter::scale(3), 6);
        assert_eq!(cross_free(2), 4);
        assert_eq!(core_runtime_only(4, 5), 9);
        assert_eq!(core_runtime_only(7, -2), 5);
    }
}
"#,
    );

    // App crate: exercises same-file free, cross-module free (`const { ... }`), cross-crate array len,
    // inherent associated fn, generic method (with turbofish), cross-crate enum discriminant,
    // transitive const fn caller, and runtime-only const fns.
    write_file(
        &ws.path().join("crates/app-bin/Cargo.toml"),
        "[package]\nname = \"app-bin\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ncore-lib = { path = \"../core-lib\" }\n",
    );
    write_file(
        &ws.path().join("crates/app-bin/src/math.rs"),
        r#"pub const fn mod_const_add(a: i32, b: i32) -> i32 {
    a + b
}

pub const fn mod_runtime_only(a: i32, b: i32) -> i32 {
    a - b
}
"#,
    );
    write_file(
        &ws.path().join("crates/app-bin/src/lib.rs"),
        r#"pub mod math;

pub const fn same_file_free(x: i32) -> i32 {
    x + 1
}

pub const fn transitive_callee(x: i32) -> i32 {
    x * 3
}

pub const fn transitive_caller(x: i32) -> i32 {
    transitive_callee(x) + 1
}

pub struct Calc;
impl Calc {
    pub const fn assoc_val(a: i32, b: i32) -> i32 {
        a + b
    }
}

pub struct Boxed<T>(pub T);
impl Boxed<i32> {
    pub const fn get_shifted(&self, delta: i32) -> i32 {
        self.0 + delta
    }
}

pub struct RuntimeHelper;
impl RuntimeHelper {
    pub const fn runtime_calc(a: i32, b: i32) -> i32 {
        a * b
    }
}

pub const FREE_CONST: i32 = same_file_free(10);
pub const ASSOC_CONST: i32 = Calc::assoc_val(3, 4);
pub const METHOD_CONST: i32 = Boxed::<i32>(10).get_shifted(5);
pub const TRANSITIVE_CONST: i32 = transitive_caller(4);

#[repr(i32)]
pub enum Tag {
    Scaled = core_lib::sub::Meter::scale(5),
}

pub fn use_all_const_shapes() -> (i32, usize) {
    let blk = const { math::mod_const_add(2, 3) };
    let arr: [u8; core_lib::cross_free(2)] = [0; core_lib::cross_free(2)];
    let total = FREE_CONST
        + ASSOC_CONST
        + METHOD_CONST
        + TRANSITIVE_CONST
        + (Tag::Scaled as i32)
        + blk
        + core_lib::core_runtime_only(2, 3)
        + math::mod_runtime_only(9, 4)
        + RuntimeHelper::runtime_calc(3, 4);
    (total, arr.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_const_and_runtime_paths() {
        assert_eq!(FREE_CONST, 11);
        assert_eq!(ASSOC_CONST, 7);
        assert_eq!(METHOD_CONST, 15);
        assert_eq!(TRANSITIVE_CONST, 13);
        assert_eq!(Tag::Scaled as i32, 10);
        assert_eq!(math::mod_runtime_only(9, 4), 5);
        assert_eq!(math::mod_runtime_only(4, 9), -5);
        assert_eq!(RuntimeHelper::runtime_calc(3, 4), 12);
        assert_eq!(RuntimeHelper::runtime_calc(2, 5), 10);
        assert_eq!(use_all_const_shapes(), (83, 4));
    }
}
"#,
    );

    let hash_before = hash_tree_blake3_excluding_outputs(ws.path());

    let out = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--jobs", "2", "--output-dir", "out/hybrid"])
        .output()
        .expect("run turtles hybrid");
    assert!(
        matches!(
            out.status.code(),
            Some(code)
                if code == ExitCode::Success.as_i32()
                    || code == ExitCode::MissedMutant.as_i32()
        ),
        "expected exit 0 or 2 after Stage-2 execution; got {:?}, stderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );

    let report =
        read_report_json(fs::File::open(ws.path().join("out/hybrid/report.json")).unwrap())
            .unwrap();
    let outcomes =
        read_outcomes_jsonl(fs::File::open(ws.path().join("out/hybrid/outcomes.jsonl")).unwrap())
            .unwrap();

    assert_eq!(report.execution_mode, ExecutionMode::TwoStageHybrid);
    assert_eq!(report.declined_reason, None);
    // 11 const fns total: 8 compile-time-invoked (including transitive caller + callee) + 3 runtime-only.
    assert_eq!(report.const_fallback.const_fns_stripped, 11);
    assert_eq!(report.const_fallback.const_fns_restored_e0015, 8);
    assert!(
        report.const_fallback.fallback_mutants_executed > 0,
        "Stage-2 routed mutants must execute through Stage-2 fallback"
    );
    assert!(
        report.verdicts.caught > 0,
        "runtime-only and compile-time const fns must be scored"
    );
    assert_eq!(report.verdicts.declined, 0);
    assert_eq!(
        report.verdicts.unviable, 0,
        "E0015-restored const fn mutants must never be misclassified as Unviable"
    );
    assert_eq!(
        report.total,
        outcomes.len() as u64,
        "report.total must account for every Stage-1 + Stage-2 mutant with zero silent drops"
    );
    assert!(
        report.skips_by_category.const_context >= 5,
        "non-function const items/blocks/discriminants must be accounted under const_context"
    );

    let stage2_outcomes: Vec<_> = outcomes
        .iter()
        .filter(|o| o.execution_mode == ExecutionMode::ConstFnFallback)
        .collect();
    assert_eq!(
        stage2_outcomes.len() as u64,
        report.const_fallback.fallback_mutants_executed
    );
    assert!(
        stage2_outcomes
            .iter()
            .all(|o| o.verdict != Verdict::Declined),
        "Stage-2 outcomes must resolve to real verdicts rather than Declined"
    );

    // Runtime-only const fns stayed stripped and were scored & cached normally in Stage 1.
    let runtime_scored_paths: BTreeSet<&str> = outcomes
        .iter()
        .filter(|o| {
            o.execution_mode == ExecutionMode::SingleBuildSchemata && o.verdict == Verdict::Caught
        })
        .filter_map(|o| o.enclosing_item_path.as_deref())
        .collect();
    assert!(runtime_scored_paths.contains("core_runtime_only"));
    assert!(runtime_scored_paths.contains("mod_runtime_only"));
    assert!(runtime_scored_paths.contains("RuntimeHelper::runtime_calc"));

    // Clean TwoStageHybrid run persists a warm snapshot and caches both Stage-1 and Stage-2 verdicts.
    let cache_root = ws.path().join(".turtles/cache");
    assert!(
        !find_warm_snapshots(&cache_root).is_empty(),
        "clean unsharded TwoStageHybrid run must persist a warm snapshot"
    );
    let cached_fps = collect_cached_fingerprints(&cache_root);
    assert!(
        !cached_fps.is_empty(),
        "Stage-1 and Stage-2 cacheable verdicts must be persisted"
    );

    // Warm re-run resolves in 0 builds with identical verdicts and const_fallback counters.
    let warm = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--jobs", "2", "--output-dir", "out/hybrid_warm"])
        .output()
        .expect("run turtles hybrid warm");
    assert_eq!(warm.status.code(), out.status.code());
    let warm_report =
        read_report_json(fs::File::open(ws.path().join("out/hybrid_warm/report.json")).unwrap())
            .unwrap();
    assert_eq!(warm_report.execution_mode, ExecutionMode::TwoStageHybrid);
    assert_eq!(warm_report.verdicts, report.verdicts);
    assert_eq!(warm_report.const_fallback, report.const_fallback);
    let warm_diag = parse_diagnostics_stream(&ws.path().join("out/hybrid_warm/diagnostics.jsonl"));
    let warm_spans = collect_span_names(&warm_diag);
    assert!(
        !warm_spans.contains("exec.cargo_build_no_run"),
        "warm TwoStageHybrid run must skip cargo build; saw spans: {warm_spans:?}"
    );

    // Scrubbed low-cardinality OTel restoration telemetry in diagnostics.jsonl.
    let diag_raw = fs::read_to_string(ws.path().join("out/hybrid/diagnostics.jsonl")).unwrap();
    let ws_str = ws.path().to_string_lossy();
    assert!(
        !diag_raw.contains(ws_str.as_ref()),
        "diagnostics.jsonl must never leak host workspace path"
    );
    let diag_records = parse_diagnostics_stream(&ws.path().join("out/hybrid/diagnostics.jsonl"));
    let spans = collect_span_names(&diag_records);
    assert!(
        spans.contains("exec.const_fn_e0015_restore"),
        "expected exec.const_fn_e0015_restore OTel span; saw {spans:?}"
    );
    let restore_event = diag_records
        .iter()
        .find(|rec| {
            rec.get("fields")
                .and_then(|f| f.get("fallback_stage"))
                .and_then(JsonValue::as_str)
                == Some("stage1_e0015_restore")
        })
        .expect("expected stage1_e0015_restore structured log event");
    let fields = restore_event.get("fields").unwrap();
    assert_eq!(
        fields
            .get("const_fn_stripped_count")
            .and_then(JsonValue::as_u64),
        Some(11)
    );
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

    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), hash_before);
}

#[test]
fn v5_06_all_const_eval_only_workspace_reports_const_fn_fallback_mode() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"const_only_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"pub const fn only_const(a: i32, b: i32) -> i32 {
    a + b
}

pub const VAL: i32 = only_const(2, 3);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn val_is_five() {
        assert_eq!(VAL, 5);
    }
}
"#,
    );

    let hash_before = hash_tree_blake3_excluding_outputs(ws.path());

    let out = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--jobs", "1", "--output-dir", "out/const_only"])
        .output()
        .expect("run turtles const-only");
    assert_eq!(
        out.status.code(),
        Some(ExitCode::Success.as_i32()),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report =
        read_report_json(fs::File::open(ws.path().join("out/const_only/report.json")).unwrap())
            .unwrap();
    assert_eq!(report.execution_mode, ExecutionMode::ConstFnFallback);
    assert_eq!(report.declined_reason, None);
    assert_eq!(report.const_fallback.const_fns_stripped, 1);
    assert_eq!(report.const_fallback.const_fns_restored_e0015, 1);
    assert!(report.const_fallback.fallback_mutants_executed >= 5);
    assert_eq!(report.verdicts.declined, 0);
    assert_eq!(report.verdicts.unviable, 0);
    assert_eq!(
        report.verdicts.caught,
        report.const_fallback.fallback_mutants_executed
    );
    assert_eq!(report.total, report.verdicts.caught);

    // Warm re-run resolves ConstFnFallback in 0 builds with identical report.
    let warm = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--jobs", "1", "--output-dir", "out/const_only_warm"])
        .output()
        .expect("run turtles const-only warm");
    assert_eq!(warm.status.code(), Some(ExitCode::Success.as_i32()));
    let warm_report = read_report_json(
        fs::File::open(ws.path().join("out/const_only_warm/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(warm_report.execution_mode, ExecutionMode::ConstFnFallback);
    assert_eq!(warm_report.verdicts, report.verdicts);
    assert_eq!(warm_report.const_fallback, report.const_fallback);
    let warm_diag =
        parse_diagnostics_stream(&ws.path().join("out/const_only_warm/diagnostics.jsonl"));
    let warm_spans = collect_span_names(&warm_diag);
    assert!(!warm_spans.contains("exec.cargo_build_no_run"));
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), hash_before);
}

#[test]
fn v5_06_baseline_unattributable_e0015_fails_closed_exit_1() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"baseline_e0015_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"pub fn not_const_at_all(x: i32) -> i32 {
    x + 1
}

pub const fn valid_const_fn(x: i32) -> i32 {
    x * 2
}

pub const BROKEN: i32 = not_const_at_all(5);
"#,
    );

    let out = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--jobs", "1", "--output-dir", "out/broken"])
        .output()
        .expect("run turtles baseline E0015");
    assert_eq!(
        out.status.code(),
        Some(ExitCode::InternalOrUsageError.as_i32()),
        "baseline user-authored E0015 must fail closed with exit 1; stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
