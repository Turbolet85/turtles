//! Dual-CLI (`turtles` / `cargo-turtles`) end-to-end integration tests covering:
//! - Bounded Cartesian `DefaultFallback` tuple synthesis and `fn_tuple_cartesian_cap` skips
//! - Multi-operand disjoint bitflag chains (`OFlags`/`ResolveFlags`/`.bits()`) and fail-closed tainted chains
//! - Index-advancing helper zero-`FnValue` single-test fail-fast dispatch, non-opaque timeout attribution,
//!   uncached reruns, general `FnValue` parity, target workspace BLAKE3 immutability, and exit precedence.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use common::{
    cargo_turtles_bin, hash_tree_blake3_excluding_outputs, load_v2_validator,
    parse_diagnostics_stream, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{ExitCode, SkipMetricCategory, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn collect_skip_metric_counts(records: &[JsonValue]) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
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
                        let val = dp
                            .get("asInt")
                            .and_then(|v| {
                                v.as_u64()
                                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                            })
                            .unwrap_or(0);
                        if let Some(attrs) = dp.get("attributes").and_then(JsonValue::as_array) {
                            for attr in attrs {
                                if attr.get("key").and_then(JsonValue::as_str) == Some("category")
                                    && let Some(cat) = attr
                                        .get("value")
                                        .and_then(|v| v.get("stringValue"))
                                        .and_then(JsonValue::as_str)
                                {
                                    *counts.entry(cat.to_owned()).or_insert(0) += val;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    counts
}

fn find_timeout_warn_events(records: &[JsonValue]) -> Vec<&JsonValue> {
    records
        .iter()
        .filter(|rec| {
            rec.get("level").and_then(JsonValue::as_str) == Some("WARN")
                && rec
                    .get("fields")
                    .and_then(|f| f.get("fault"))
                    .and_then(JsonValue::as_str)
                    == Some("timeout")
        })
        .collect()
}

fn seed_pkg(root: &Path, name: &str, lib_rs: &str) {
    write_file(
        &root.join("Cargo.toml"),
        &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
    );
    write_file(&root.join("src/lib.rs"), lib_rs);
}

#[test]
fn v5_02_dual_cli_bounded_tuple_default_fallback_and_skip_accounting_e2e() {
    let ws = tempfile::tempdir().unwrap();
    seed_pkg(
        ws.path(),
        "v5_tuple_cap_e2e",
        r#"#[derive(Debug, PartialEq, Eq)]
pub struct NonDefault(pub u8);

#[derive(Debug, Default, PartialEq, Eq)]
pub struct HasDefault(pub u8);

pub fn mixed_non_default(flag: bool, n: u8) -> (bool, u8, NonDefault) {
    (flag, n, NonDefault(n))
}

pub fn opt_non_default_tuple(n: i32) -> (Option<NonDefault>, i32) {
    (Some(NonDefault(7)), n)
}

pub fn default_pair(flag: bool, n: u8) -> (bool, HasDefault) {
    (flag, HasDefault(n))
}

pub fn opt_default_pair(flag: bool, n: u8) -> Option<(bool, HasDefault)> {
    Some((flag, HasDefault(n)))
}

pub fn concrete_triple(x: i32) -> (i32, i32, i32) {
    (x, x + 1, x + 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exercises_tuple_variants() {
        assert_eq!(mixed_non_default(false, 5), (false, 5, NonDefault(5)));
        assert_eq!(opt_non_default_tuple(9), (Some(NonDefault(7)), 9));
        assert_eq!(default_pair(false, 3), (false, HasDefault(3)));
        assert_eq!(opt_default_pair(false, 4), Some((false, HasDefault(4))));
        assert_eq!(concrete_triple(10), (10, 11, 12));
    }
}
"#,
    );
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    let v2_path = "target/turtles/v5_02/stryker-v2.json";
    let out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "fn_value",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/v5_02",
            "--export-v2",
            v2_path,
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(ExitCode::Success.as_i32()),
        "expected exit 0, stderr={:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty(), "stdout must remain empty under -q");
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);

    let out_dir = ws.path().join("target/turtles/v5_02");
    let report = read_report_json(fs::File::open(out_dir.join("report.json")).unwrap()).unwrap();
    let outcomes =
        read_outcomes_jsonl(fs::File::open(out_dir.join("outcomes.jsonl")).unwrap()).unwrap();

    // 4 default-fallback tuples capped: mixed_non_default, opt_non_default_tuple, default_pair, opt_default_pair.
    assert_eq!(report.skips_by_category.fn_value_excluded, 4);

    // Bounded unviable pruning: at most 1 unviable mutant per non-Default tuple (2 total instead of 7+).
    let unviable_by_fn: BTreeMap<String, usize> = outcomes
        .iter()
        .filter(|o| o.verdict == Verdict::Unviable)
        .fold(BTreeMap::new(), |mut acc, o| {
            let key = o.enclosing_item_path.clone().unwrap_or_default();
            *acc.entry(key).or_insert(0) += 1;
            acc
        });
    assert_eq!(unviable_by_fn.get("mixed_non_default"), Some(&1));
    assert_eq!(unviable_by_fn.get("opt_non_default_tuple"), Some(&1));
    assert_eq!(report.verdicts.unviable, 2);

    // Viable concrete siblings on opt_non_default_tuple (`(None, 0|1|-1)`) and concrete_triple (12) are all caught.
    let opt_caught: Vec<&str> = outcomes
        .iter()
        .filter(|o| {
            o.enclosing_item_path.as_deref() == Some("opt_non_default_tuple")
                && o.verdict == Verdict::Caught
        })
        .map(|o| o.replacement.as_str())
        .collect();
    assert_eq!(opt_caught.len(), 3);
    assert!(opt_caught.contains(&"(::core::option::Option::None, 0)"));
    assert!(opt_caught.contains(&"(::core::option::Option::None, 1)"));
    assert!(opt_caught.contains(&"(::core::option::Option::None, -1)"));

    let concrete_caught = outcomes
        .iter()
        .filter(|o| {
            o.enclosing_item_path.as_deref() == Some("concrete_triple")
                && o.verdict == Verdict::Caught
        })
        .count();
    assert_eq!(concrete_caught, 12);

    // OTel diagnostics stream records exact closed-enum `fn_tuple_cartesian_cap` count = 4.
    let diag_records = parse_diagnostics_stream(&out_dir.join("diagnostics.jsonl"));
    let skip_counts = collect_skip_metric_counts(&diag_records);
    assert_eq!(
        skip_counts
            .get(SkipMetricCategory::FnTupleCartesianCap.as_str())
            .copied(),
        Some(4)
    );

    // Exported Stryker v2.0 validates against offline Draft 2020-12 schema.
    let v2_json: JsonValue =
        serde_json::from_str(&fs::read_to_string(ws.path().join(v2_path)).unwrap()).unwrap();
    let validator = load_v2_validator();
    assert!(
        validator.is_valid(&v2_json),
        "Stryker v2.0 report must validate cleanly"
    );
}

#[test]
fn v5_03_dual_cli_multi_operand_bitflag_chains_e2e() {
    let ws = tempfile::tempdir().unwrap();
    seed_pkg(
        ws.path(),
        "v5_bitflag_chains_e2e",
        r#"#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OFlags(pub u32);

impl OFlags {
    pub const RDONLY: Self = Self(0x01);
    pub const CLOEXEC: Self = Self(0x02);
    pub const NOFOLLOW: Self = Self(0x04);
    pub const DIRECTORY: Self = Self(0x08);
    pub const RWX: Self = Self(0x07);
    pub const ALL: Self = Self(0x0f);

    pub const fn bits(self) -> u32 {
        self.0
    }
}

impl core::ops::BitOr for OFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
}
impl core::ops::BitAnd for OFlags {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self { Self(self.0 & rhs.0) }
}
impl core::ops::BitXor for OFlags {
    type Output = Self;
    fn bitxor(self, rhs: Self) -> Self { Self(self.0 ^ rhs.0) }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ResolveFlags(pub u32);

impl ResolveFlags {
    pub const BENEATH: Self = Self(0x01);
    pub const NO_SYMLINKS: Self = Self(0x02);
    pub const NO_MAGICLINKS: Self = Self(0x04);
}

impl core::ops::BitOr for ResolveFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
}
impl core::ops::BitAnd for ResolveFlags {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self { Self(self.0 & rhs.0) }
}
impl core::ops::BitXor for ResolveFlags {
    type Output = Self;
    fn bitxor(self, rhs: Self) -> Self { Self(self.0 ^ rhs.0) }
}

pub fn pure_oflags() -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY
}

pub fn pure_resolve() -> ResolveFlags {
    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS
}

pub fn pure_bits() -> u32 {
    OFlags::RDONLY.bits() | OFlags::CLOEXEC.bits() | OFlags::NOFOLLOW.bits()
}

pub fn tainted_dup() -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::RDONLY
}

pub fn tainted_rwx() -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::RWX
}

pub fn tainted_all() -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::ALL
}

pub fn tainted_dyn(extra: OFlags) -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | extra
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_bitflag_results() {
        assert_eq!(pure_oflags().bits(), 0x0f);
        assert_eq!(pure_resolve(), ResolveFlags(0x07));
        assert_eq!(pure_bits(), 0x07);
        assert_eq!(tainted_dup().bits(), 0x03);
        assert_eq!(tainted_rwx().bits(), 0x07);
        assert_eq!(tainted_all().bits(), 0x0f);
        assert_eq!(tainted_dyn(OFlags::NOFOLLOW).bits(), 0x07);
    }
}
"#,
    );
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    // Exercise the `cargo-turtles` subcommand entry point.
    let v2_path = "target/turtles/v5_03/stryker-v2.json";
    let out = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--operators",
            "bitwise",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/v5_03",
            "--export-v2",
            v2_path,
        ])
        .output()
        .unwrap();

    // Tainted chains have inner disjoint pairs whose `| -> ^` mutant survives (expected exit 2 = MissedMutant).
    assert_eq!(
        out.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "expected exit 2 due to surviving inner `| -> ^` in tainted chains, stderr={:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty(), "stdout must remain empty under -q");
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);

    let out_dir = ws.path().join("target/turtles/v5_03");
    let report = read_report_json(fs::File::open(out_dir.join("report.json")).unwrap()).unwrap();
    let outcomes =
        read_outcomes_jsonl(fs::File::open(out_dir.join("outcomes.jsonl")).unwrap()).unwrap();

    // Exact disjoint_bitflag skips: 3 (pure_oflags) + 2 (pure_resolve) + 2 (pure_bits) = 7.
    assert_eq!(report.skips_by_category.disjoint_bitflag, 7);

    let repls_for = |name: &str| -> Vec<&str> {
        let mut repls: Vec<&str> = outcomes
            .iter()
            .filter(|o| o.enclosing_item_path.as_deref() == Some(name) && o.operator == "|")
            .map(|o| o.replacement.as_str())
            .collect();
        repls.sort_unstable();
        repls
    };

    assert_eq!(repls_for("pure_oflags"), vec!["&", "&", "&"]);
    assert_eq!(repls_for("pure_resolve"), vec!["&", "&"]);
    assert_eq!(repls_for("pure_bits"), vec!["&", "&"]);

    for tainted in ["tainted_dup", "tainted_rwx", "tainted_all", "tainted_dyn"] {
        assert_eq!(
            repls_for(tainted),
            vec!["&", "&", "^", "^"],
            "tainted chain {tainted} must retain both `&` and `^` on all `|` sites"
        );
    }

    let diag_records = parse_diagnostics_stream(&out_dir.join("diagnostics.jsonl"));
    let skip_counts = collect_skip_metric_counts(&diag_records);
    assert_eq!(
        skip_counts
            .get(SkipMetricCategory::DisjointBitflag.as_str())
            .copied(),
        Some(7)
    );

    let v2_json: JsonValue =
        serde_json::from_str(&fs::read_to_string(ws.path().join(v2_path)).unwrap()).unwrap();
    let validator = load_v2_validator();
    assert!(validator.is_valid(&v2_json));
}

#[test]
fn v5_04_dual_cli_index_helper_timeout_controls_and_attribution_e2e() {
    let ws = tempfile::tempdir().unwrap();
    seed_pkg(
        ws.path(),
        "v5_index_timeout_e2e",
        r#"pub fn advance_cursor(step: usize) -> usize {
    step + 1
}

pub fn skip_token(step: usize) -> Option<usize> {
    Some(step + 1)
}

pub fn compute_total(a: usize, b: usize) -> usize {
    a + b
}

pub fn compute_opt_total(a: usize, b: usize) -> Option<usize> {
    Some(a + b)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_fast_unit_advance() {
        assert_eq!(advance_cursor(0), 1);
        assert_eq!(advance_cursor(2), 3);
    }

    #[test]
    fn b_caller_loop_advance() {
        let (_tx, rx) = mpsc::channel::<()>();
        let _ = rx.recv_timeout(Duration::from_millis(25));
        let mut idx = 0usize;
        while idx < 3 {
            idx += advance_cursor(0);
        }
        assert_eq!(idx, 3);
    }

    #[test]
    fn c_skip_token_loop_only() {
        let mut idx = 0usize;
        while idx < 3 {
            let step = skip_token(0).expect("step");
            idx += step;
        }
        assert_eq!(idx, 3);
    }

    #[test]
    fn d_general_totals() {
        assert_eq!(compute_total(2, 3), 5);
        assert_eq!(compute_opt_total(2, 3), Some(5));
    }
}
"#,
    );
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    const MIN_TIMEOUT_MS: u64 = if cfg!(windows) { 2_000 } else { 500 };
    let min_timeout_str = MIN_TIMEOUT_MS.to_string();

    // Cold run with `turtles run --operators fn_value --min-timeout-ms <MIN_TIMEOUT_MS> --timeout-multiplier 2.0`.
    let cold_dir = "target/turtles/v5_04_cold";
    let cold_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "fn_value",
            "--min-timeout-ms",
            min_timeout_str.as_str(),
            "--timeout-multiplier",
            "2.0",
            "--jobs",
            "2",
            "--output-dir",
            cold_dir,
        ])
        .output()
        .unwrap();

    // `skip_token -> Some(0)` times out; all other fn_value mutants are caught -> exit 3 (Timeout).
    // (Wait: `advance_cursor -> 1` is caught by `advance_cursor(2) == 3`; `skip_token -> Some(1)` matches
    // `skip_token(0) == Some(1)` so `skip_token -> Some(1)` is Missed -> exit precedence 2 > 3!)
    // Let's assert exact exit precedence: `2` (MissedMutant) > `3` (Timeout)!
    assert_eq!(
        cold_out.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "exit precedence 2 (missed) > 3 (timeout) must hold, stderr={:?}",
        String::from_utf8_lossy(&cold_out.stderr)
    );
    assert!(cold_out.stdout.is_empty(), "stdout must remain empty");
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);

    let cold_path = ws.path().join(cold_dir);
    let cold_report =
        read_report_json(fs::File::open(cold_path.join("report.json")).unwrap()).unwrap();
    let cold_outcomes =
        read_outcomes_jsonl(fs::File::open(cold_path.join("outcomes.jsonl")).unwrap()).unwrap();

    // (a) `advance_cursor -> 0` is caught directly by `a_fast_unit_advance` (zero multi-test batch timeout stall).
    let advance_zero = cold_outcomes
        .iter()
        .find(|o| {
            o.enclosing_item_path.as_deref() == Some("advance_cursor")
                && o.operator == "fn"
                && o.replacement == "0"
        })
        .expect("advance_cursor -> 0 outcome");
    assert_eq!(advance_zero.verdict, Verdict::Caught);
    assert!(
        advance_zero
            .killing_test
            .as_ref()
            .unwrap()
            .as_str()
            .ends_with("a_fast_unit_advance")
    );
    assert_eq!(advance_zero.status_reason, None);
    assert!(
        advance_zero.duration_ms < MIN_TIMEOUT_MS,
        "advance_cursor -> 0 must catch via fast unit test without {MIN_TIMEOUT_MS}ms batch stall, took {}ms",
        advance_zero.duration_ms
    );

    // (b) `skip_token -> Some(0)` times out cleanly in 1x budget with non-opaque status_reason.
    let skip_zero = cold_outcomes
        .iter()
        .find(|o| {
            o.enclosing_item_path.as_deref() == Some("skip_token")
                && o.operator == "fn"
                && o.replacement == "::core::option::Option::Some(0)"
        })
        .expect("skip_token -> Some(0) outcome");
    assert_eq!(skip_zero.verdict, Verdict::Timeout);
    assert!(!skip_zero.cached);
    let reason = skip_zero
        .status_reason
        .as_deref()
        .expect("timeout outcome must carry status_reason");
    assert!(reason.starts_with("index_helper_fn_value_zero:"));
    assert!(reason.contains("baseline_ms="));
    assert!(reason.contains(&format!("timeout_limit_ms={MIN_TIMEOUT_MS}")));
    assert!(reason.contains("mechanism="));
    assert!(reason.contains("cached=false"));
    assert!(reason.contains("c_skip_token_loop_only"));

    // (c) `diagnostics.jsonl` WARN timeout event includes baseline_duration_ms, timeout_limit_ms,
    //     termination_mechanism, and cache_written = false.
    let cold_diag = parse_diagnostics_stream(&cold_path.join("diagnostics.jsonl"));
    let timeout_warns = find_timeout_warn_events(&cold_diag);
    assert!(
        !timeout_warns.is_empty(),
        "expected WARN timeout event in diagnostics.jsonl"
    );
    let warn_fields = timeout_warns[0]
        .get("fields")
        .and_then(JsonValue::as_object)
        .expect("WARN event fields");
    assert!(warn_fields.contains_key("baseline_duration_ms"));
    assert_eq!(
        warn_fields
            .get("timeout_limit_ms")
            .and_then(JsonValue::as_u64),
        Some(MIN_TIMEOUT_MS)
    );
    assert!(warn_fields.contains_key("termination_mechanism"));
    assert_eq!(
        warn_fields
            .get("cache_written")
            .and_then(JsonValue::as_bool),
        Some(false)
    );

    // (e) General `compute_total` / `compute_opt_total` preserve full `0` / `Some(0)` FnValue parity.
    assert!(cold_outcomes.iter().any(|o| {
        o.enclosing_item_path.as_deref() == Some("compute_total")
            && o.operator == "fn"
            && o.replacement == "0"
            && o.verdict == Verdict::Caught
    }));
    assert!(cold_outcomes.iter().any(|o| {
        o.enclosing_item_path.as_deref() == Some("compute_opt_total")
            && o.operator == "fn"
            && o.replacement == "::core::option::Option::Some(0)"
            && o.verdict == Verdict::Caught
    }));

    assert_eq!(cold_report.verdicts.timeout, 1);

    // (d) Warm rerun via `cargo-turtles`: caught/missed hit cache; timeout re-executes uncached (`cached: false`).
    let warm_dir = "target/turtles/v5_04_warm";
    let warm_out = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--operators",
            "fn_value",
            "--min-timeout-ms",
            min_timeout_str.as_str(),
            "--timeout-multiplier",
            "2.0",
            "--jobs",
            "2",
            "--output-dir",
            warm_dir,
        ])
        .output()
        .unwrap();

    assert_eq!(
        warm_out.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "warm rerun must preserve exit code, stderr={:?}",
        String::from_utf8_lossy(&warm_out.stderr)
    );
    assert!(warm_out.stdout.is_empty());
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);

    let warm_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join(warm_dir).join("outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    let warm_timeout = warm_outcomes
        .iter()
        .find(|o| o.verdict == Verdict::Timeout)
        .expect("warm timeout outcome");
    assert!(!warm_timeout.cached, "timeout verdict must never be cached");
    assert!(
        warm_timeout
            .status_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("index_helper_fn_value_zero:"))
    );
    let warm_cached_non_timeout = warm_outcomes
        .iter()
        .filter(|o| o.verdict != Verdict::Timeout)
        .all(|o| o.cached);
    assert!(
        warm_cached_non_timeout,
        "all caught/missed verdicts must hit warm cache"
    );
}
