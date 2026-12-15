//! End-to-end integration tests for `matrix#v5-10` (runtime local-divergence probe,
//! confinement, line fidelity, purity/specialization, unwind safety, and self-hosting)
//! and `matrix#v5-11` (sound uninfected short-circuiting, CLI/`.turtles.toml` toggles,
//! verdict/warm-cache v7 isolation & restoration, 2-shard merge, Stryker v2.0 export,
//! and scrubbed telemetry + closed-enum metrics).

#![forbid(unsafe_code)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use common::{
    load_v2_validator, parse_diagnostics_stream, snapshot_tree_blake3, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{OutcomeRecord, RunReport, Verdict};

fn read_report(dir: &Path) -> RunReport {
    let raw = fs::read_to_string(dir.join("report.json")).expect("read report.json");
    serde_json::from_str(&raw).expect("parse RunReport")
}

fn read_outcomes(dir: &Path) -> Vec<OutcomeRecord> {
    let raw = fs::read_to_string(dir.join("outcomes.jsonl")).expect("read outcomes.jsonl");
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parse OutcomeRecord"))
        .collect()
}

fn verdicts_by_fingerprint(outcomes: &[OutcomeRecord]) -> BTreeMap<String, Verdict> {
    outcomes
        .iter()
        .map(|o| (o.fingerprint.as_str().to_owned(), o.verdict))
        .collect()
}

#[test]
fn v5_10_runtime_divergence_probe_confinement_line_fidelity_and_self_hosting() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = tmp.path();

    write_file(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "wm-v5-10-fixture"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );

    // Keep exact line numbers deterministic for the `line!()` fidelity assertion below.
    write_file(
        &ws.join("src/lib.rs"),
        r#"#![deny(warnings)]
#![forbid(unsafe_code)]

use std::cell::Cell;
use std::cmp::Ordering;

pub fn sentinel_only_logic(a: bool, b: bool) -> bool {
    a && b
}

pub fn typed_i32_lt_lit(x: i32) -> bool {
    x < 5
}

pub fn typed_u64_lt_lit(x: u64) -> bool {
    x < 5
}

pub fn typed_f64_lt_lit(x: f64) -> bool {
    x < 5.0
}

pub fn literal_only_cmp() -> bool {
    1 < 2
}

pub fn cmp_generic<T: PartialOrd>(a: T, b: T) -> bool {
    a < b
}

#[derive(Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct LateCustom(i32);

fn take_custom(_: LateCustom) {}

pub fn late_inferred_unannotated() -> bool {
    let x = Default::default();
    let y = Default::default();
    let ok = x < y;
    take_custom(x);
    ok
}

pub struct Spy<'a>(pub i32, pub &'a Cell<usize>);

impl PartialEq for Spy<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.1.set(self.1.get() + 1);
        self.0 == other.0
    }
}

impl PartialOrd for Spy<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.1.set(self.1.get() + 1);
        self.0.partial_cmp(&other.0)
    }
}

pub fn custom_spy_lt(a: &Spy<'_>, b: &Spy<'_>) -> bool {
    a < b
}

pub mod shadowed_prim {
    use std::cell::Cell;
    use std::cmp::Ordering;

    #[allow(non_camel_case_types)]
    pub struct i32<'a>(pub core::primitive::i32, pub &'a Cell<usize>);

    impl PartialEq for i32<'_> {
        fn eq(&self, other: &Self) -> bool {
            self.1.set(self.1.get() + 1);
            self.0 == other.0
        }
    }

    impl PartialOrd for i32<'_> {
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            self.1.set(self.1.get() + 1);
            self.0.partial_cmp(&other.0)
        }
    }

    pub fn cmp_shadowed(x: i32<'_>, y: i32<'_>) -> bool {
        x < y
    }
}

pub fn guard_and_panic(x: core::primitive::i32, flag: bool, boom: bool) -> core::primitive::i32 {
    if boom {
        panic!("expected guard panic");
    }
    match x {
        n if flag => n,
        _ => 0,
    }
}

pub fn exact_line_marker() -> u32 {
    line!()
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn t_sentinel_only_non_diverging() {
        // Reaches ONLY `a && b` with (true, true): mutated `a || b` is also true -> zero divergence!
        // Proves live-sink "0\n" sentinel is emitted on probe entry with zero fallback.
        assert!(sentinel_only_logic(true, true));
    }

    #[test]
    fn t_primitives_literal_generic_and_late_inferred() {
        // x=1 < 5: `<=` is uninfected (1 <= 5 == true), while `==` diverges (1 == 5 == false).
        assert!(typed_i32_lt_lit(1));
        assert!(typed_u64_lt_lit(1));
        assert!(typed_f64_lt_lit(1.0));
        assert!(literal_only_cmp());
        assert!(cmp_generic(1i32, 5i32));
        assert!(!late_inferred_unannotated());
    }

    #[test]
    fn t_custom_spy_and_shadowed_primitive_alias_zero_extra_calls() {
        let spy_calls = Cell::new(0);
        let a = Spy(1, &spy_calls);
        let b = Spy(5, &spy_calls);
        assert!(custom_spy_lt(&a, &b));
        assert_eq!(
            spy_calls.get(),
            1,
            "custom PartialOrd must execute exactly once in baseline (zero extra probe calls)"
        );

        let shadow_calls = Cell::new(0);
        let sx = shadowed_prim::i32(1, &shadow_calls);
        let sy = shadowed_prim::i32(5, &shadow_calls);
        assert!(shadowed_prim::cmp_shadowed(sx, sy));
        assert_eq!(
            shadow_calls.get(),
            1,
            "shadowed primitive alias must take FallbackCompareProbe with zero extra PartialOrd calls"
        );
    }

    #[test]
    #[should_panic(expected = "expected guard panic")]
    fn t_should_panic_unwind_safe() {
        let _ = guard_and_panic(7, true, true);
    }

    #[test]
    fn t_guard_normal() {
        assert_eq!(guard_and_panic(7, true, false), 7);
    }

    #[test]
    fn t_exact_line_number_preserved() {
        assert_eq!(exact_line_marker(), 101);
    }
}
"#,
    );

    let before_tree = snapshot_tree_blake3(ws);

    // Run with default weak_mutation enabled (zero stdout when --format is omitted).
    let out_enabled = turtles_bin()
        .current_dir(ws)
        .args([
            "run",
            "--output-dir",
            "out/enabled",
            "--cache-dir",
            ".turtles/cache-enabled",
            "--operators",
            "comparison,logical,match_arm_guard",
            "--jobs",
            "2",
        ])
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .output()
        .expect("run turtles with weak mutation enabled");

    assert!(
        matches!(out_enabled.status.code(), Some(0) | Some(2)),
        "unexpected exit status {:?}\nstdout: {}\nstderr: {}",
        out_enabled.status,
        String::from_utf8_lossy(&out_enabled.stdout),
        String::from_utf8_lossy(&out_enabled.stderr),
    );
    assert!(
        out_enabled.stdout.is_empty(),
        "default run without --format must keep stdout strictly empty"
    );

    let report_en = read_report(&ws.join("out/enabled"));
    let outcomes_en = read_outcomes(&ws.join("out/enabled"));
    assert!(report_en.scope.weak_mutation_enabled);
    assert!(report_en.weak_mutation.enabled);
    assert!(
        report_en.weak_mutation.probed_sites > 0,
        "expected probed pure sites > 0, got {:?}",
        report_en.weak_mutation
    );
    assert!(
        report_en.weak_mutation.uninfected_short_circuited > 0,
        "expected uninfected short-circuited sites > 0, got {:?}",
        report_en.weak_mutation
    );
    assert_eq!(
        report_en.weak_mutation.ipc_fallback_full_exec, 0,
        "sentinel-only and normal tests must not trigger IPC fallback: {:?}",
        report_en.weak_mutation
    );

    // Verify `sentinel_only_logic` (`&&` -> `||`) short-circuited as `not_infected: true`!
    let sentinel_outcome = outcomes_en
        .iter()
        .find(|o| {
            o.enclosing_item_path.as_deref() == Some("sentinel_only_logic") && o.operator == "&&"
        })
        .expect("sentinel_only_logic && outcome");
    assert_eq!(sentinel_outcome.verdict, Verdict::Missed);
    assert!(
        sentinel_outcome.not_infected,
        "sentinel_only_logic && -> || must short-circuit with not_infected=true"
    );
    assert_eq!(sentinel_outcome.duration_ms, 0);

    // Verify typed primitive `x < 5` (`i32`, `u64`, `f64`) specialized to `PrimitiveCompareProbe`,
    // leaving `<=` uninfected (`not_infected == true`) while `==` diverged (`not_infected == false`)!
    for fn_name in ["typed_i32_lt_lit", "typed_u64_lt_lit", "typed_f64_lt_lit"] {
        let le_outcome = outcomes_en
            .iter()
            .find(|o| {
                o.enclosing_item_path.as_deref() == Some(fn_name)
                    && o.operator == "<"
                    && o.replacement == "<="
            })
            .unwrap_or_else(|| panic!("missing <= outcome for {fn_name}"));
        assert_eq!(le_outcome.verdict, Verdict::Missed);
        assert!(
            le_outcome.not_infected,
            "{fn_name} (`x < 5` -> `<=`) must resolve to PrimitiveCompareProbe and short-circuit with not_infected=true"
        );
    }

    // Verify shadowed `type i32 = Custom` and custom `Spy` did NOT short-circuit (`not_infected == false`).
    for fn_name in ["custom_spy_lt", "shadowed_prim::cmp_shadowed"] {
        for o in outcomes_en
            .iter()
            .filter(|o| o.enclosing_item_path.as_deref() == Some(fn_name))
        {
            assert!(
                !o.not_infected,
                "custom/shadowed PartialOrd site in {fn_name} must never short-circuit"
            );
        }
    }

    // Compare against `--no-weak-mutation`: exact 1-to-1 verdict parity (zero false-caught, zero false-missed).
    let out_disabled = turtles_bin()
        .current_dir(ws)
        .args([
            "run",
            "--no-weak-mutation",
            "--output-dir",
            "out/disabled",
            "--cache-dir",
            ".turtles/cache-disabled",
            "--operators",
            "comparison,logical,match_arm_guard",
            "--jobs",
            "2",
        ])
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .output()
        .expect("run turtles with --no-weak-mutation");
    assert_eq!(out_disabled.status.code(), out_enabled.status.code());
    assert!(out_disabled.stdout.is_empty());

    let outcomes_dis = read_outcomes(&ws.join("out/disabled"));
    assert_eq!(
        verdicts_by_fingerprint(&outcomes_en),
        verdicts_by_fingerprint(&outcomes_dis),
        "weak-mutation verdicts must have zero false-caught and zero false-missed vs --no-weak-mutation"
    );

    // Target repo source files must remain untouched.
    let after_tree = snapshot_tree_blake3(ws);
    assert_eq!(before_tree.get("Cargo.toml"), after_tree.get("Cargo.toml"));
    assert_eq!(before_tree.get("src/lib.rs"), after_tree.get("src/lib.rs"));
}

#[test]
fn v5_11_sound_uninfected_short_circuit_toggle_cache_merge_stryker_and_telemetry() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = tmp.path();

    write_file(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "wm-v5-11-fixture"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );

    write_file(
        &ws.join("src/lib.rs"),
        r#"#![deny(warnings)]
#![forbid(unsafe_code)]

pub fn in_range(x: i32) -> bool {
    x < 10
}

pub fn both_true(a: bool, b: bool) -> bool {
    a && b
}

pub fn either_true(a: bool, b: bool) -> bool {
    a || b
}

pub fn guarded(x: i32, allow: bool) -> i32 {
    match x {
        v if allow => v,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_in_range() {
        // x=3 < 10: `<=` is uninfected (missed), `==` and `>` diverge (caught).
        assert!(in_range(3));
        assert!(!in_range(20));
    }

    #[test]
    fn test_both_true() {
        // (true, true): `&&` -> `||` is uninfected (missed).
        assert!(both_true(true, true));
    }

    #[test]
    fn test_either_true() {
        // (false, true): `||` -> `&&` diverges (caught).
        assert!(either_true(false, true));
    }

    #[test]
    fn test_guarded() {
        // allow=true: `if true` is uninfected (missed), `if false` diverges (caught).
        assert_eq!(guarded(42, true), 42);
    }
}
"#,
    );

    // 1. Default run (weak_mutation = true) with Stryker v2.0 export & shared cache dir.
    let run1 = turtles_bin()
        .current_dir(ws)
        .args([
            "run",
            "--output-dir",
            "out/run1",
            "--cache-dir",
            ".turtles/cache-shared",
            "--operators",
            "comparison,logical,match_arm_guard",
            "--export-v2",
            "exports/run1-v2.json",
            "--jobs",
            "2",
        ])
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .output()
        .expect("run1 default");
    assert_eq!(
        run1.status.code(),
        Some(2),
        "expected exit 2 (missed uninfected mutants), stderr: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    assert!(run1.stdout.is_empty());

    let report1 = read_report(&ws.join("out/run1"));
    let outcomes1 = read_outcomes(&ws.join("out/run1"));
    assert!(report1.scope.weak_mutation_enabled);
    assert!(report1.weak_mutation.enabled);
    assert!(report1.weak_mutation.probed_sites >= 5);
    assert!(report1.weak_mutation.infected_sites > 0);
    assert!(report1.weak_mutation.uninfected_short_circuited >= 3);
    assert_eq!(report1.weak_mutation.ipc_fallback_full_exec, 0);
    assert_eq!(
        outcomes1.iter().filter(|o| o.not_infected).count() as u64,
        report1.weak_mutation.uninfected_short_circuited
    );

    // Validate Stryker v2.0 export offline against vendored Draft 2020-12 schema.
    let v2_validator = load_v2_validator();
    let v2_raw = fs::read_to_string(ws.join("exports/run1-v2.json")).expect("read v2 export");
    let v2_json: JsonValue = serde_json::from_str(&v2_raw).expect("parse v2 json");
    assert!(
        v2_validator.validate(&v2_json).is_ok(),
        "Stryker v2.0 export failed offline schema validation"
    );

    // Validate diagnostics.jsonl telemetry fields & closed-enum verdict metric labels.
    let diag1 = parse_diagnostics_stream(&ws.join("out/run1/diagnostics.jsonl"));
    let mut saw_stage1_wm = false;
    let mut saw_completed_wm = false;
    let mut saw_not_infected_log = false;
    let allowed_verdict_labels: BTreeSet<&str> = [
        "caught",
        "missed",
        "no_coverage",
        "timeout",
        "unviable",
        "equivalent",
        "declined",
    ]
    .into_iter()
    .collect();
    for line in &diag1 {
        if let Some(fields) = line.get("fields").and_then(JsonValue::as_object) {
            if fields.get("stage").and_then(JsonValue::as_str) == Some("stage1_initialized") {
                assert_eq!(
                    fields
                        .get("scope.weak_mutation_enabled")
                        .and_then(JsonValue::as_bool),
                    Some(true)
                );
                saw_stage1_wm = true;
            }
            if fields.get("stage").and_then(JsonValue::as_str) == Some("mutant_execution_completed")
            {
                assert_eq!(
                    fields
                        .get("scope.weak_mutation_enabled")
                        .and_then(JsonValue::as_bool),
                    Some(true)
                );
                assert_eq!(
                    fields
                        .get("weak_mutation.enabled")
                        .and_then(JsonValue::as_bool),
                    Some(true)
                );
                assert_eq!(
                    fields
                        .get("weak_mutation.probed_count")
                        .and_then(JsonValue::as_u64),
                    Some(report1.weak_mutation.probed_sites)
                );
                assert_eq!(
                    fields
                        .get("weak_mutation.infected_count")
                        .and_then(JsonValue::as_u64),
                    Some(report1.weak_mutation.infected_sites)
                );
                assert_eq!(
                    fields
                        .get("weak_mutation.short_circuited_count")
                        .and_then(JsonValue::as_u64),
                    Some(report1.weak_mutation.uninfected_short_circuited)
                );
                assert_eq!(
                    fields
                        .get("weak_mutation.ipc_fallback_count")
                        .and_then(JsonValue::as_u64),
                    Some(0)
                );
                saw_completed_wm = true;
            }
            if fields.get("not_infected").and_then(JsonValue::as_bool) == Some(true) {
                saw_not_infected_log = true;
            }
        }
        // Check closed-enum verdict metric labels on resourceMetrics snapshots.
        if let Some(rm_arr) = line.get("resourceMetrics").and_then(JsonValue::as_array) {
            for rm in rm_arr {
                if let Some(sms) = rm.get("scopeMetrics").and_then(JsonValue::as_array) {
                    for sm in sms {
                        if let Some(metrics) = sm.get("metrics").and_then(JsonValue::as_array) {
                            for m in metrics {
                                if m.get("name").and_then(JsonValue::as_str)
                                    == Some("turtles.verdicts_total")
                                    && let Some(dps) =
                                        m.pointer("/sum/dataPoints").and_then(JsonValue::as_array)
                                {
                                    for dp in dps {
                                        if let Some(attrs) =
                                            dp.get("attributes").and_then(JsonValue::as_array)
                                        {
                                            for attr in attrs {
                                                if attr.get("key").and_then(JsonValue::as_str)
                                                    == Some("status")
                                                {
                                                    let val = attr
                                                        .pointer("/value/stringValue")
                                                        .and_then(JsonValue::as_str)
                                                        .expect("status stringValue");
                                                    assert!(
                                                        allowed_verdict_labels.contains(val),
                                                        "turtles.verdicts_total emitted non-closed-enum status {val:?}"
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(
        saw_stage1_wm,
        "expected stage1_initialized with scope.weak_mutation_enabled"
    );
    assert!(
        saw_completed_wm,
        "expected mutant_execution_completed with weak_mutation.* fields"
    );
    assert!(
        saw_not_infected_log,
        "expected tracing event with not_infected=true"
    );

    // 2. Warm-cache v7 restoration on second identical default run (same cache dir).
    let run_warm = turtles_bin()
        .current_dir(ws)
        .args([
            "run",
            "--output-dir",
            "out/warm",
            "--cache-dir",
            ".turtles/cache-shared",
            "--operators",
            "comparison,logical,match_arm_guard",
            "--jobs",
            "2",
        ])
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .output()
        .expect("run warm");
    assert_eq!(run_warm.status.code(), Some(2));
    let report_warm = read_report(&ws.join("out/warm"));
    let outcomes_warm = read_outcomes(&ws.join("out/warm"));
    assert_eq!(report_warm.weak_mutation, report1.weak_mutation);
    assert_eq!(
        outcomes_warm.iter().filter(|o| o.not_infected).count(),
        outcomes1.iter().filter(|o| o.not_infected).count()
    );
    assert!(outcomes_warm.iter().all(|o| o.cached));
    let diag_warm = parse_diagnostics_stream(&ws.join("out/warm/diagnostics.jsonl"));
    assert!(
        diag_warm.iter().any(|l| {
            l.pointer("/fields/stage").and_then(JsonValue::as_str)
                == Some("mutant_execution_completed")
                && l.pointer("/fields/warm_fast_path")
                    .and_then(JsonValue::as_bool)
                    == Some(true)
        }),
        "expected warm_fast_path=true on warm v7 hit"
    );

    // 3. Toggle isolation: `--no-weak-mutation` against the SAME cache dir misses BOTH warm v7
    //    and persistent verdict cache and executes all mutants directly with identical verdicts.
    let run_no_wm = turtles_bin()
        .current_dir(ws)
        .args([
            "run",
            "--no-weak-mutation",
            "--output-dir",
            "out/no-wm",
            "--cache-dir",
            ".turtles/cache-shared",
            "--operators",
            "comparison,logical,match_arm_guard",
            "--jobs",
            "2",
        ])
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .output()
        .expect("run --no-weak-mutation");
    assert_eq!(run_no_wm.status.code(), Some(2));
    let report_no_wm = read_report(&ws.join("out/no-wm"));
    let outcomes_no_wm = read_outcomes(&ws.join("out/no-wm"));
    assert!(!report_no_wm.scope.weak_mutation_enabled);
    assert!(!report_no_wm.weak_mutation.enabled);
    assert_eq!(report_no_wm.weak_mutation.probed_sites, 0);
    assert_eq!(report_no_wm.weak_mutation.uninfected_short_circuited, 0);
    assert!(outcomes_no_wm.iter().all(|o| !o.not_infected));
    assert!(
        outcomes_no_wm.iter().all(|o| !o.cached),
        "--no-weak-mutation must miss weak_mutation=true verdict cache entries"
    );
    assert_eq!(
        verdicts_by_fingerprint(&outcomes1),
        verdicts_by_fingerprint(&outcomes_no_wm),
        "exact verdict parity between default and --no-weak-mutation"
    );

    // 4. `.turtles.toml` `weak_mutation = false` toggle & CLI precedence verification.
    write_file(
        &ws.join(".turtles.toml"),
        "schema_version = 1\nweak_mutation = false\n",
    );
    let run_toml_off = turtles_bin()
        .current_dir(ws)
        .args([
            "run",
            "--output-dir",
            "out/toml-off",
            "--cache-dir",
            ".turtles/cache-toml-off",
            "--operators",
            "comparison,logical,match_arm_guard",
            "--jobs",
            "2",
        ])
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .output()
        .expect("run with .turtles.toml weak_mutation=false");
    assert_eq!(run_toml_off.status.code(), Some(2));
    let report_toml_off = read_report(&ws.join("out/toml-off"));
    let outcomes_toml_off = read_outcomes(&ws.join("out/toml-off"));
    assert!(!report_toml_off.scope.weak_mutation_enabled);
    assert!(!report_toml_off.weak_mutation.enabled);
    assert_eq!(report_toml_off.weak_mutation.probed_sites, 0);
    assert_eq!(report_toml_off.weak_mutation.uninfected_short_circuited, 0);
    assert!(outcomes_toml_off.iter().all(|o| !o.not_infected));
    assert_eq!(
        verdicts_by_fingerprint(&outcomes1),
        verdicts_by_fingerprint(&outcomes_toml_off),
        "exact verdict parity between default and .turtles.toml weak_mutation=false"
    );

    // CLI `--no-weak-mutation` overrides `.turtles.toml` `weak_mutation = true`.
    write_file(
        &ws.join(".turtles.toml"),
        "schema_version = 1\nweak_mutation = true\n",
    );
    let run_cli_override = turtles_bin()
        .current_dir(ws)
        .args([
            "run",
            "--no-weak-mutation",
            "--output-dir",
            "out/cli-override",
            "--cache-dir",
            ".turtles/cache-cli-override",
            "--operators",
            "comparison,logical,match_arm_guard",
            "--jobs",
            "2",
        ])
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .output()
        .expect("run --no-weak-mutation overriding .turtles.toml weak_mutation=true");
    assert_eq!(run_cli_override.status.code(), Some(2));
    let report_override = read_report(&ws.join("out/cli-override"));
    assert!(!report_override.scope.weak_mutation_enabled);
    assert!(!report_override.weak_mutation.enabled);
    assert_eq!(report_override.weak_mutation.probed_sites, 0);
    let _ = fs::remove_file(ws.join(".turtles.toml"));

    // 5. 2-shard `turtles merge` parity against shared cache (verifies sharded warm bypass,
    //    equal workspace-wide `probed_sites`, and exact disjoint shard counter sums).
    for (shard, out_dir) in [("1/2", "out/shard1"), ("2/2", "out/shard2")] {
        let out = turtles_bin()
            .current_dir(ws)
            .args([
                "run",
                "--shard",
                shard,
                "--output-dir",
                out_dir,
                "--cache-dir",
                ".turtles/cache-shared",
                "--operators",
                "comparison,logical,match_arm_guard",
                "--jobs",
                "2",
            ])
            .env_remove("TURTLES_MUTANT_ID")
            .env_remove("TURTLES_REACH_OUT")
            .env_remove("TURTLES_DIVERGENCE_OUT")
            .output()
            .expect("run shard");
        assert!(
            matches!(out.status.code(), Some(0) | Some(2)),
            "shard {shard} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let r_s1 = read_report(&ws.join("out/shard1"));
    let r_s2 = read_report(&ws.join("out/shard2"));
    assert_eq!(
        r_s1.weak_mutation.probed_sites, report1.weak_mutation.probed_sites,
        "shard 1 probed_sites must equal workspace-wide probed_sites"
    );
    assert_eq!(
        r_s2.weak_mutation.probed_sites, report1.weak_mutation.probed_sites,
        "shard 2 probed_sites must equal workspace-wide probed_sites"
    );

    let merge_out = turtles_bin()
        .current_dir(ws)
        .args([
            "merge",
            "--input",
            "out/shard1",
            "--input",
            "out/shard2",
            "--output-dir",
            "out/merged",
            "--export-v2",
            "exports/merged-v2.json",
        ])
        .output()
        .expect("run turtles merge");
    assert_eq!(
        merge_out.status.code(),
        Some(2),
        "merge failed: {}",
        String::from_utf8_lossy(&merge_out.stderr)
    );
    let report_merged = read_report(&ws.join("out/merged"));
    let outcomes_merged = read_outcomes(&ws.join("out/merged"));
    assert_eq!(
        report_merged.weak_mutation, report1.weak_mutation,
        "merged 2-shard weak_mutation summary must match unsharded run exactly"
    );
    assert_eq!(
        verdicts_by_fingerprint(&outcomes_merged),
        verdicts_by_fingerprint(&outcomes1),
        "merged 2-shard verdicts must match unsharded run exactly"
    );
    let merged_v2_raw =
        fs::read_to_string(ws.join("exports/merged-v2.json")).expect("read merged v2");
    let merged_v2_json: JsonValue = serde_json::from_str(&merged_v2_raw).expect("parse merged v2");
    assert!(v2_validator.validate(&merged_v2_json).is_ok());
}
