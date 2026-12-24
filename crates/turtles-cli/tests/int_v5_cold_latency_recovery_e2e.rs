//! Dual-CLI (`turtles` and `cargo-turtles`) E2E verification for `matrix#v5-08`:
//! cold-only latency recovery below the legacy 15ms poll-slice floor, streaming
//! `libtest` multi-test batch early-stop on poisoned looping siblings, Stage-2
//! batched + parallel + uninstrumented execution with `worker-tmp` confinement,
//! non-cached transient timeouts, zero stdout bleed, and scrubbed diagnostics.

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use common::{
    cargo_turtles_bin, hash_tree_blake3_excluding_outputs, parse_diagnostics_jsonl,
    sum_metric_counter, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_cli::telemetry::is_allowed_telemetry_key;
use turtles_exec::WORKER_TMP_DIR_REL;
use turtles_model::{ExecutionMode, ExitCode, OutcomeRecord, RunReport, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn load_outcomes(path: &Path) -> Vec<OutcomeRecord> {
    read_outcomes_jsonl(fs::File::open(path).expect("open outcomes.jsonl")).expect("parse outcomes")
}

fn load_report(path: &Path) -> RunReport {
    read_report_json(fs::File::open(path).expect("open report.json")).expect("parse report")
}

fn create_0700_dir(parent: &Path, name: &str) -> PathBuf {
    let dir = parent.join(name);
    fs::create_dir_all(&dir).expect("create 0700 dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }
    dir
}

fn run_cli(use_cargo_subcmd: bool, ws_dir: &Path, parent_tmp: &Path, args: &[&str]) -> Output {
    let mut cmd = if use_cargo_subcmd {
        let mut c = cargo_turtles_bin();
        c.arg("turtles");
        c
    } else {
        turtles_bin()
    };
    cmd.current_dir(ws_dir)
        .env("TMPDIR", parent_tmp)
        .env("TEMP", parent_tmp)
        .env("TMP", parent_tmp)
        .args(args)
        .output()
        .expect("run turtles CLI")
}

fn assert_no_residual_scratch_or_worker_tmp(parent_tmp: &Path) {
    for entry in fs::read_dir(parent_tmp).expect("read parent_tmp") {
        let name = entry
            .expect("dir entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        assert!(
            !name.starts_with("turtles-scratch-") && name != WORKER_TMP_DIR_REL,
            "unexpected residual scratch/worker-tmp entry: {name}"
        );
    }
}

fn span_attrs(records: &[JsonValue]) -> impl Iterator<Item = &JsonValue> {
    records
        .iter()
        .flat_map(|r| {
            r.get("resourceSpans")
                .and_then(JsonValue::as_array)
                .into_iter()
                .flatten()
        })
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
        .flat_map(|s| {
            s.get("attributes")
                .and_then(JsonValue::as_array)
                .into_iter()
                .flatten()
        })
}

fn assert_diagnostics_hygiene(diag_path: &Path, forbidden_needles: &[&str]) -> Vec<JsonValue> {
    let raw = fs::read_to_string(diag_path).expect("read diagnostics.jsonl");
    for needle in forbidden_needles {
        assert!(!raw.contains(needle), "diagnostics.jsonl leaked {needle:?}");
    }
    let records = parse_diagnostics_jsonl(diag_path);
    assert_eq!(
        sum_metric_counter(&records, "turtles.panics_total", None),
        0
    );

    for attr in span_attrs(&records) {
        if let Some(key) = attr.get("key").and_then(JsonValue::as_str) {
            assert!(
                is_allowed_telemetry_key(key),
                "non-allowlisted telemetry span key: {key}"
            );
        }
    }
    for rec in &records {
        for rm in rec
            .get("resourceMetrics")
            .and_then(JsonValue::as_array)
            .into_iter()
            .flatten()
        {
            for sm in rm
                .get("scopeMetrics")
                .and_then(JsonValue::as_array)
                .into_iter()
                .flatten()
            {
                for m in sm
                    .get("metrics")
                    .and_then(JsonValue::as_array)
                    .into_iter()
                    .flatten()
                {
                    let dps = m
                        .get("sum")
                        .or_else(|| m.get("gauge"))
                        .or_else(|| m.get("histogram"))
                        .and_then(|v| v.get("dataPoints"))
                        .and_then(JsonValue::as_array);
                    for attr in dps.into_iter().flatten().flat_map(|dp| {
                        dp.get("attributes")
                            .and_then(JsonValue::as_array)
                            .into_iter()
                            .flatten()
                    }) {
                        let key = attr.get("key").and_then(JsonValue::as_str).unwrap_or("");
                        assert!(
                            !matches!(
                                key,
                                "mutant_id" | "test_key" | "fingerprint" | "file" | "run_id"
                            ),
                            "dynamic label {key:?} forbidden on OTel metric"
                        );
                    }
                }
            }
        }
    }
    records
}

fn diagnostics_has_bool_attr(records: &[JsonValue], attr_key: &str, expected: bool) -> bool {
    span_attrs(records).any(|attr| {
        attr.get("key").and_then(JsonValue::as_str) == Some(attr_key)
            && attr
                .get("value")
                .and_then(|v| v.get("boolValue"))
                .and_then(JsonValue::as_bool)
                == Some(expected)
    })
}

#[test]
fn v5_08_dual_cli_fast_spawn_cold_latency_and_warm_cache_parity() {
    let base = tempfile::tempdir().unwrap();
    let ws_dir = base.path().join("fast_ws");
    let parent_tmp = create_0700_dir(base.path(), "host_tmp");
    let parent_tmp_str = parent_tmp.to_string_lossy().into_owned();

    write_file(
        &ws_dir.join("Cargo.toml"),
        "[package]\nname = \"fast_ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_dir.join("src/lib.rs"),
        r#"pub fn f1(a: i32, b: i32) -> i32 { a + b }
pub fn f2(a: i32, b: i32) -> i32 { a - b }
pub fn f3(a: i32, b: i32) -> i32 { a * b }
pub fn f4(a: i32, b: i32) -> bool { a > b }
pub fn f5(a: i32, b: i32) -> bool { a == b }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn t_f1() { assert_eq!(f1(3, 5), 8); assert_eq!(f1(2, 3), 5); }
    #[test] fn t_f2() { assert_eq!(f2(9, 4), 5); assert_eq!(f2(3, 7), -4); }
    #[test] fn t_f3() { assert_eq!(f3(3, 4), 12); assert_eq!(f3(5, 2), 10); }
    #[test] fn t_f4() { assert!(f4(5, 2)); assert!(!f4(2, 5)); assert!(!f4(3, 3)); }
    #[test] fn t_f5() { assert!(f5(4, 4)); assert!(!f5(4, 5)); }
}
"#,
    );

    let before_hash = hash_tree_blake3_excluding_outputs(&ws_dir);
    let cold = run_cli(
        false,
        &ws_dir,
        &parent_tmp,
        &[
            "run",
            "-j",
            "4",
            "--output-dir",
            "out/cold",
            "--cache-dir",
            ".turtles/cache",
        ],
    );
    assert_eq!(cold.status.code(), Some(ExitCode::Success.as_i32()));
    assert!(cold.stdout.is_empty());

    let cold_outcomes = load_outcomes(&ws_dir.join("out/cold/outcomes.jsonl"));
    let mut durations: Vec<u64> = cold_outcomes
        .iter()
        .filter(|o| o.verdict == Verdict::Caught && !o.cached)
        .map(|o| o.duration_ms)
        .collect();
    assert!(durations.len() >= 5);
    durations.sort_unstable();
    let median_ms = durations[durations.len() / 2];
    if cfg!(not(debug_assertions)) {
        assert!(
            median_ms < 15,
            "release median per-mutant duration_ms must stay < 15ms, got {median_ms}ms ({durations:?})"
        );
    } else {
        assert!(
            median_ms < 500,
            "debug median duration_ms too high: {median_ms}ms"
        );
    }

    assert_diagnostics_hygiene(
        &ws_dir.join("out/cold/diagnostics.jsonl"),
        &[&parent_tmp_str],
    );
    assert_no_residual_scratch_or_worker_tmp(&parent_tmp);

    let warm = run_cli(
        true,
        &ws_dir,
        &parent_tmp,
        &[
            "run",
            "-j",
            "4",
            "--output-dir",
            "out/warm",
            "--cache-dir",
            ".turtles/cache",
        ],
    );
    assert_eq!(warm.status.code(), Some(ExitCode::Success.as_i32()));
    assert!(warm.stdout.is_empty());
    let warm_outcomes = load_outcomes(&ws_dir.join("out/warm/outcomes.jsonl"));
    assert_eq!(cold_outcomes.len(), warm_outcomes.len());
    assert!(
        warm_outcomes
            .iter()
            .filter(|o| o.verdict.is_cacheable())
            .all(|o| o.cached)
    );
    assert_eq!(before_hash, hash_tree_blake3_excluding_outputs(&ws_dir));
}

#[test]
fn v5_08_poisoned_multi_test_batch_early_stop_determinism_and_no_false_faults() {
    let base = tempfile::tempdir().unwrap();
    let ws_dir = base.path().join("poison_ws");
    let parent_tmp = create_0700_dir(base.path(), "host_tmp");

    write_file(
        &ws_dir.join("Cargo.toml"),
        "[package]\nname = \"poison_ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_dir.join("src/lib.rs"),
        r#"pub fn bump(x: i32) -> i32 { x + 1 }

#[cfg(test)]
mod tests {
    use super::bump;

    #[test]
    fn test_a_fast_killer() {
        if bump(2) == 3 && bump(10) == 11 {
            std::thread::sleep(std::time::Duration::from_millis(40));
        }
        assert_eq!(bump(2), 3);
        assert_eq!(bump(10), 11);
    }

    #[test]
    fn test_b_sibling_looper() {
        if bump(2) != 3 {
            loop { std::hint::spin_loop(); }
        }
        std::thread::sleep(std::time::Duration::from_millis(110));
        assert_eq!(bump(4), 5);
    }
}
"#,
    );

    let min_timeout_ms = if cfg!(target_os = "macos") {
        "15000"
    } else {
        "5000"
    };
    let before_hash = hash_tree_blake3_excluding_outputs(&ws_dir);
    let out = run_cli(
        false,
        &ws_dir,
        &parent_tmp,
        &[
            "run",
            "-j",
            "2",
            "--min-timeout-ms",
            min_timeout_ms,
            "--output-dir",
            "out/poison",
            "--cache-dir",
            ".turtles/cache",
        ],
    );
    assert_eq!(out.status.code(), Some(ExitCode::Success.as_i32()));
    assert!(out.stdout.is_empty());

    let outcomes = load_outcomes(&ws_dir.join("out/poison/outcomes.jsonl"));
    assert!(!outcomes.is_empty());
    let max_ms = if cfg!(not(debug_assertions)) {
        2_000
    } else if cfg!(target_os = "macos") {
        10_000
    } else {
        3_500
    };
    for rec in &outcomes {
        assert_eq!(rec.verdict, Verdict::Caught);
        assert!(
            rec.duration_ms < max_ms,
            "early-stop took {}ms",
            rec.duration_ms
        );
        assert!(
            rec.killing_test
                .as_ref()
                .expect("killing_test")
                .as_str()
                .ends_with("tests::test_a_fast_killer")
        );
    }

    let diag = assert_diagnostics_hygiene(&ws_dir.join("out/poison/diagnostics.jsonl"), &[]);
    assert_eq!(
        sum_metric_counter(
            &diag,
            "exec.child.fault_isolated_total",
            Some(("fault", "oom"))
        ),
        0
    );
    assert_eq!(
        sum_metric_counter(
            &diag,
            "exec.child.fault_isolated_total",
            Some(("fault", "timeout"))
        ),
        0
    );
    assert_no_residual_scratch_or_worker_tmp(&parent_tmp);
    assert_eq!(before_hash, hash_tree_blake3_excluding_outputs(&ws_dir));
}

#[test]
fn v5_08_stage2_const_fn_batched_parallel_uninstrumented_and_warm_cache() {
    let base = tempfile::tempdir().unwrap();
    let ws_dir = base.path().join("stage2_ws");
    let parent_tmp = create_0700_dir(base.path(), "host_tmp");
    let parent_tmp_str = parent_tmp.to_string_lossy().into_owned();

    write_file(
        &ws_dir.join("Cargo.toml"),
        "[package]\nname = \"stage2_ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_dir.join("src/sib.rs"),
        "pub fn sib_calc(a: i32, b: i32) -> i32 { a + b }\n",
    );

    let mut tests_src = String::new();
    for i in 0..16 {
        tests_src.push_str(&format!(
            r#"
    #[test]
    fn t_{i:02}() {{
        let td = std::env::temp_dir();
        if td.to_string_lossy().replace('\\', "/").contains("/worker-tmp/worker-") {{
            let tmpdir = std::env::var("TMPDIR").unwrap();
            assert_eq!(tmpdir, std::env::var("TEMP").unwrap());
            assert_eq!(tmpdir, std::env::var("TMP").unwrap());
            std::fs::write(td.join("s2_probe_{i:02}.tmp"), "ok").unwrap();
        }}
        assert_eq!(C_VAL, 6);
        assert_eq!(add_const(2, 3), 5);
        assert_eq!(super::sib::sib_calc(1, 2), 3);
    }}
"#
        ));
    }
    write_file(
        &ws_dir.join("src/lib.rs"),
        &format!(
            "pub mod sib;\npub const fn add_const(a: i32, b: i32) -> i32 {{ a + b }}\n\
             pub const C_VAL: i32 = add_const(4, 2);\n\
             #[cfg(test)] mod tests {{ use super::{{C_VAL, add_const}}; {tests_src} }}\n"
        ),
    );

    let before_hash = hash_tree_blake3_excluding_outputs(&ws_dir);
    let cold = run_cli(
        false,
        &ws_dir,
        &parent_tmp,
        &[
            "run",
            "-j",
            "4",
            "--output-dir",
            "out/s2_cold",
            "--cache-dir",
            ".turtles/cache",
        ],
    );
    assert_eq!(cold.status.code(), Some(ExitCode::Success.as_i32()));
    assert!(cold.stdout.is_empty());

    let cold_outcomes = load_outcomes(&ws_dir.join("out/s2_cold/outcomes.jsonl"));
    let s2_cold: Vec<_> = cold_outcomes
        .iter()
        .filter(|o| o.execution_mode == ExecutionMode::ConstFnFallback)
        .collect();
    assert!(!s2_cold.is_empty());
    assert!(s2_cold.iter().all(|o| o.verdict == Verdict::Caught));

    let cold_diag = assert_diagnostics_hygiene(
        &ws_dir.join("out/s2_cold/diagnostics.jsonl"),
        &[&parent_tmp_str],
    );
    assert!(diagnostics_has_bool_attr(
        &cold_diag,
        "worker_tmp_confined",
        true
    ));
    assert_no_residual_scratch_or_worker_tmp(&parent_tmp);

    let warm = run_cli(
        true,
        &ws_dir,
        &parent_tmp,
        &[
            "run",
            "-j",
            "4",
            "--output-dir",
            "out/s2_warm",
            "--cache-dir",
            ".turtles/cache",
        ],
    );
    assert_eq!(warm.status.code(), Some(ExitCode::Success.as_i32()));
    assert!(warm.stdout.is_empty());
    let warm_outcomes = load_outcomes(&ws_dir.join("out/s2_warm/outcomes.jsonl"));
    let s2_warm: Vec<_> = warm_outcomes
        .iter()
        .filter(|o| o.execution_mode == ExecutionMode::ConstFnFallback)
        .collect();
    assert_eq!(s2_warm.len(), s2_cold.len());
    assert!(s2_warm.iter().all(|o| o.cached));
    assert_no_residual_scratch_or_worker_tmp(&parent_tmp);
    assert_eq!(before_hash, hash_tree_blake3_excluding_outputs(&ws_dir));
}

#[test]
fn v5_08_security_non_cached_timeout_and_telemetry_hygiene() {
    let base = tempfile::tempdir().unwrap();
    let ws_dir = base.path().join("timeout_ws");
    let parent_tmp = create_0700_dir(base.path(), "host_tmp");
    let parent_tmp_str = parent_tmp.to_string_lossy().into_owned();

    write_file(
        &ws_dir.join("Cargo.toml"),
        "[package]\nname = \"timeout_ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_dir.join("src/lib.rs"),
        r#"pub fn bump(x: i32) -> i32 { x + 1 }

#[cfg(test)]
mod tests {
    use super::bump;
    #[test]
    fn hangs_on_mutant() {
        if bump(2) != 3 {
            loop { std::hint::spin_loop(); }
        }
        assert_eq!(bump(2), 3);
    }
}
"#,
    );

    let before_hash = hash_tree_blake3_excluding_outputs(&ws_dir);
    let first = run_cli(
        false,
        &ws_dir,
        &parent_tmp,
        &[
            "run",
            "-j",
            "2",
            "--min-timeout-ms",
            "400",
            "--timeout-multiplier",
            "1.0",
            "--output-dir",
            "out/to_1",
            "--cache-dir",
            ".turtles/cache",
        ],
    );
    assert_eq!(
        first.status.code(),
        Some(ExitCode::Timeout.as_i32()),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(first.stdout.is_empty());
    assert!(
        load_report(&ws_dir.join("out/to_1/report.json"))
            .verdicts
            .timeout
            >= 1
    );
    let outcomes1 = load_outcomes(&ws_dir.join("out/to_1/outcomes.jsonl"));
    assert!(
        outcomes1
            .iter()
            .filter(|o| o.verdict == Verdict::Timeout)
            .all(|o| !o.cached)
    );
    assert_diagnostics_hygiene(
        &ws_dir.join("out/to_1/diagnostics.jsonl"),
        &[&parent_tmp_str],
    );
    assert_no_residual_scratch_or_worker_tmp(&parent_tmp);

    let second = run_cli(
        true,
        &ws_dir,
        &parent_tmp,
        &[
            "run",
            "-j",
            "2",
            "--min-timeout-ms",
            "400",
            "--timeout-multiplier",
            "1.0",
            "--output-dir",
            "out/to_2",
            "--cache-dir",
            ".turtles/cache",
        ],
    );
    assert_eq!(second.status.code(), Some(ExitCode::Timeout.as_i32()));
    assert!(second.stdout.is_empty());
    let outcomes2 = load_outcomes(&ws_dir.join("out/to_2/outcomes.jsonl"));
    assert!(
        outcomes2
            .iter()
            .filter(|o| o.verdict == Verdict::Timeout)
            .all(|o| !o.cached)
    );
    assert_no_residual_scratch_or_worker_tmp(&parent_tmp);
    assert_eq!(before_hash, hash_tree_blake3_excluding_outputs(&ws_dir));
}
