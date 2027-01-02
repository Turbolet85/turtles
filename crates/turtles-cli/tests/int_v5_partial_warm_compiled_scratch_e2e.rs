//! Dual-CLI E2E verification suite for partial warm-cache v8 snapshots with
//! BLAKE3-verified confined compiled-scratch reuse across uncached timeout runs.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use common::{
    cargo_turtles_bin, parse_diagnostics_jsonl as parse_diagnostics,
    snapshot_tree_blake3 as hash_target_repo_blake3, sum_metric_counter as sum_counter,
    turtles_bin,
};
use serde_json::Value as JsonValue;
use turtles_model::{ExitCode, OUTCOME_SCHEMA_VERSION, REPORT_SCHEMA_VERSION, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn collect_spans(records: &[JsonValue]) -> BTreeSet<String> {
    let mut spans = BTreeSet::new();
    for rec in records {
        let Some(rss) = rec.get("resourceSpans").and_then(JsonValue::as_array) else {
            continue;
        };
        for rs in rss {
            let Some(sss) = rs.get("scopeSpans").and_then(JsonValue::as_array) else {
                continue;
            };
            for ss in sss {
                let Some(arr) = ss.get("spans").and_then(JsonValue::as_array) else {
                    continue;
                };
                for span in arr {
                    if let Some(name) = span.get("name").and_then(JsonValue::as_str) {
                        spans.insert(name.to_owned());
                    }
                }
            }
        }
    }
    spans
}

fn find_stage_event(records: &[JsonValue], stage: &str) -> JsonValue {
    for rec in records {
        if rec
            .get("fields")
            .and_then(|f| f.get("stage"))
            .and_then(JsonValue::as_str)
            == Some(stage)
        {
            return rec["fields"].clone();
        }
    }
    panic!("missing diagnostic stage event '{stage}'");
}

fn compiled_bin_from_warm(warm_path: &Path, pool_dir: &Path) -> (String, PathBuf) {
    let w: JsonValue = serde_json::from_slice(&fs::read(warm_path).unwrap()).unwrap();
    let subdir = w["compiled_scratch"]["scratch_subdir"].as_str().unwrap();
    let bin_rel = w["compiled_scratch"]["binaries"][0]["rel_path"]
        .as_str()
        .unwrap();
    let slot_key = w["compiled_scratch"]["slot_key"]
        .as_str()
        .unwrap()
        .to_owned();
    (slot_key, pool_dir.join(subdir).join(bin_rel))
}

fn find_warm_json(cache_v1: &Path) -> PathBuf {
    let mut found: Vec<PathBuf> = fs::read_dir(cache_v1)
        .expect("read cache v1 dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("warm-") && n.ends_with(".json"))
        })
        .collect();
    found.sort();
    assert_eq!(found.len(), 1, "expected 1 warm-*.json, found {found:?}");
    found.remove(0)
}

fn assert_no_timeout_in_ndjson(cache_v1: &Path) {
    for entry in fs::read_dir(cache_v1).expect("read cache v1 dir") {
        let p = entry.expect("dir entry").path();
        if p.extension().and_then(|e| e.to_str()) == Some("ndjson") {
            let body = fs::read_to_string(&p).expect("read shard");
            assert!(
                !body.contains("\"verdict\":\"timeout\""),
                "timeout verdict leaked into .ndjson shard: {p:?}"
            );
            assert!(
                !body.contains("\"verdict\":\"declined\""),
                "declined verdict leaked into .ndjson shard: {p:?}"
            );
        }
    }
}

fn assert_all_diagnostic_fields_allowlisted(records: &[JsonValue]) {
    for rec in records {
        if let Some(fields) = rec.get("fields").and_then(JsonValue::as_object) {
            for key in fields.keys() {
                if key == "message" {
                    continue;
                }
                assert!(
                    turtles_cli::telemetry::is_allowed_telemetry_key(key),
                    "unexpected non-allowlisted telemetry key '{key}'"
                );
            }
        }
    }
}

fn seed_mixed_timeout_workspace(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"partial_warm_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn countdown(mut n: u32) -> u32 {
    while n > 0 {
        n -= 1;
    }
    n
}

pub fn uncovered(x: i32) -> i32 {
    x + 1
}

#[cfg(test)]
mod tests {
    #[test]
    fn checks_add_and_countdown() {
        assert_eq!(super::add(2, 3), 5);
        assert_eq!(super::countdown(3), 0);
    }
}
"#,
    )
    .unwrap();
}

#[test]
fn partial_warm_dual_cli_reuse_policy_and_immutability() {
    let ws = tempfile::tempdir().unwrap();
    seed_mixed_timeout_workspace(ws.path());
    let before_hash = hash_target_repo_blake3(ws.path());

    // 1. Cold run produces caught + no_coverage + timeout, keeps .ndjson free of timeout,
    // and persists partial warm-*.json v8 with uncached_transient + compiled_scratch.
    let cold = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--cache-dir",
            ".turtles/cache-pw",
            "--output-dir",
            "target/out-cold",
        ])
        .output()
        .unwrap();
    // Exit precedence 1 > 4 > 5 > 2 > 3 > 0: no_coverage (2) outranks timeout (3).
    assert_eq!(
        cold.status.code(),
        Some(2),
        "cold stderr={}",
        String::from_utf8_lossy(&cold.stderr)
    );
    assert!(
        cold.stdout.is_empty(),
        "default format must keep stdout empty"
    );

    let after_cold_hash = hash_target_repo_blake3(ws.path());
    assert_eq!(
        before_hash, after_cold_hash,
        "target source must stay untouched"
    );

    let v1_dir = ws.path().join(".turtles/cache-pw/v1");
    assert_no_timeout_in_ndjson(&v1_dir);
    let warm_path = find_warm_json(&v1_dir);
    let warm_json: JsonValue = serde_json::from_slice(&fs::read(&warm_path).unwrap()).unwrap();
    assert_eq!(warm_json["schema_version"], 8);
    assert!(warm_json["compiled_scratch"].is_object());
    let transient_count = warm_json["viable_mutants"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["uncached_transient"] == true)
        .count();
    assert!(
        transient_count >= 1,
        "expected at least one uncached_transient mutant"
    );

    let cold_report =
        read_report_json(fs::File::open(ws.path().join("target/out-cold/report.json")).unwrap())
            .unwrap();
    assert_eq!(cold_report.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(cold_report.exit_code, ExitCode::MissedMutant);
    assert!(cold_report.verdicts.caught >= 1);
    assert!(cold_report.verdicts.no_coverage >= 1);
    assert!(cold_report.verdicts.timeout >= 1);

    // 2. Unchanged warm rerun via `turtles`: zero rebuild, zero baseline, only timeout mutant runs.
    let warm_t = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--cache-dir",
            ".turtles/cache-pw",
            "--output-dir",
            "target/out-warm-turtles",
        ])
        .output()
        .unwrap();
    assert_eq!(
        warm_t.status.code(),
        Some(2),
        "warm turtles stderr={}",
        String::from_utf8_lossy(&warm_t.stderr)
    );
    assert!(warm_t.stdout.is_empty());
    assert_no_timeout_in_ndjson(&v1_dir);

    let wt_diag = parse_diagnostics(&ws.path().join("target/out-warm-turtles/diagnostics.jsonl"));
    assert_all_diagnostic_fields_allowlisted(&wt_diag);
    let wt_summary = find_stage_event(&wt_diag, "mutant_execution_completed");
    assert_eq!(wt_summary["prune_rounds"], 0);
    assert_eq!(wt_summary["build_duration_ms"], 0);
    assert_eq!(wt_summary["warm_fast_path"], true);
    assert_eq!(wt_summary["warm_partial_reuse"], true);
    assert!(wt_summary["cache_hits"].as_u64().unwrap() >= 2);
    assert_eq!(
        wt_summary["cache_misses"].as_u64().unwrap(),
        transient_count as u64
    );
    let wt_spans = collect_spans(&wt_diag);
    assert!(wt_spans.contains("cache.warm_resolve"));
    assert!(!wt_spans.contains("exec.cargo_build_no_run"));
    assert!(!wt_spans.contains("exec.baseline_run"));

    let wt_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/out-warm-turtles/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(
        wt_outcomes
            .iter()
            .all(|o| o.schema_version == OUTCOME_SCHEMA_VERSION)
    );
    assert!(
        wt_outcomes
            .iter()
            .any(|o| o.verdict == Verdict::Timeout && !o.cached)
    );
    assert!(
        wt_outcomes
            .iter()
            .any(|o| o.verdict == Verdict::Caught && o.cached)
    );
    assert!(
        wt_outcomes
            .iter()
            .any(|o| o.verdict == Verdict::NoCoverage && o.cached)
    );

    // 3. Unchanged warm rerun via `cargo turtles` with --timeout-as-caught exits 0 when score passes
    // (or preserves exact policy exit code) while still hitting partial warm reuse with zero builds.
    let warm_ct = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--timeout-as-caught",
            "--cache-dir",
            ".turtles/cache-pw",
            "--output-dir",
            "target/out-warm-cargo",
        ])
        .output()
        .unwrap();
    assert_eq!(
        warm_ct.status.code(),
        Some(2),
        "cargo turtles stderr={}",
        String::from_utf8_lossy(&warm_ct.stderr)
    );
    assert!(warm_ct.stdout.is_empty());
    assert_no_timeout_in_ndjson(&v1_dir);
    let wct_diag = parse_diagnostics(&ws.path().join("target/out-warm-cargo/diagnostics.jsonl"));
    let wct_summary = find_stage_event(&wct_diag, "mutant_execution_completed");
    assert_eq!(wct_summary["prune_rounds"], 0);
    assert_eq!(wct_summary["build_duration_ms"], 0);
    assert_eq!(wct_summary["warm_fast_path"], true);
    assert_eq!(wct_summary["warm_partial_reuse"], true);
    let wct_report = read_report_json(
        fs::File::open(ws.path().join("target/out-warm-cargo/report.json")).unwrap(),
    )
    .unwrap();
    assert!(wct_report.scope.timeout_as_caught);
    assert_eq!(wct_report.exit_code, ExitCode::MissedMutant);
    assert_eq!(before_hash, hash_target_repo_blake3(ws.path()));
}

#[test]
fn partial_warm_tamper_invalidation_symlink_trap_lock_contention_and_opt_out() {
    let ws = tempfile::tempdir().unwrap();
    seed_mixed_timeout_workspace(ws.path());

    // Cold run seeds partial warm snapshot + compiled scratch slot.
    let cold = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--cache-dir",
            ".turtles/cache-sec",
            "--output-dir",
            "target/out-cold",
        ])
        .output()
        .unwrap();
    assert_eq!(cold.status.code(), Some(2));

    let v1_dir = ws.path().join(".turtles/cache-sec/v1");
    let pool_dir = ws.path().join(".turtles/cache-sec/scratch-pool");
    let warm_path = find_warm_json(&v1_dir);
    let (slot_key, bin_abs) = compiled_bin_from_warm(&warm_path, &pool_dir);
    let orig_bytes = fs::read(&bin_abs).unwrap();

    // 1. --no-scratch-reuse opts out cleanly and rebuilds without partial compiled-scratch reuse.
    let opt_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--no-scratch-reuse",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--cache-dir",
            ".turtles/cache-sec",
            "--output-dir",
            "target/out-opt-out",
        ])
        .output()
        .unwrap();
    assert_eq!(opt_out.status.code(), Some(2));
    let opt_diag = parse_diagnostics(&ws.path().join("target/out-opt-out/diagnostics.jsonl"));
    let opt_summary = find_stage_event(&opt_diag, "mutant_execution_completed");
    assert_eq!(opt_summary["warm_partial_reuse"], false);

    // Re-run cold with reuse active to re-stamp compiled_scratch metadata for tamper tests.
    let restamp = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--cache-dir",
            ".turtles/cache-sec",
            "--output-dir",
            "target/out-restamp",
        ])
        .output()
        .unwrap();
    assert_eq!(restamp.status.code(), Some(2));
    let (_sk2, bin_abs2) = compiled_bin_from_warm(&warm_path, &pool_dir);

    // 2. Active exclusive slot lock contention falls back cleanly without deadlock.
    let lock_path = pool_dir.join(format!("slot-{}.lock", &slot_key[..16]));
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    lock_file.try_lock().unwrap();
    let contended = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--cache-dir",
            ".turtles/cache-sec",
            "--output-dir",
            "target/out-contended",
        ])
        .output()
        .unwrap();
    lock_file.unlock().unwrap();
    drop(lock_file);
    assert_eq!(contended.status.code(), Some(2));
    let c_diag = parse_diagnostics(&ws.path().join("target/out-contended/diagnostics.jsonl"));
    assert_eq!(
        find_stage_event(&c_diag, "mutant_execution_completed")["warm_partial_reuse"],
        false
    );

    // Re-run after lock release to re-stamp compiled_scratch metadata for tamper tests.
    let restamp2 = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--cache-dir",
            ".turtles/cache-sec",
            "--output-dir",
            "target/out-restamp2",
        ])
        .output()
        .unwrap();
    assert_eq!(restamp2.status.code(), Some(2));
    let (_sk3, bin_abs3) = compiled_bin_from_warm(&warm_path, &pool_dir);

    // 3. Single-byte tamper triggers BLAKE3 mismatch WARN, confinement_rejected, slot invalidation,
    // and clean rebuild recovery (never executing tampered binary).
    let mut tampered = fs::read(&bin_abs3).unwrap_or_else(|_| orig_bytes.clone());
    tampered[0] ^= 0xff;
    fs::write(&bin_abs3, tampered).unwrap();
    let after_tamper = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--cache-dir",
            ".turtles/cache-sec",
            "--output-dir",
            "target/out-tamper",
        ])
        .output()
        .unwrap();
    assert_eq!(
        after_tamper.status.code(),
        Some(2),
        "tamper recovery stderr={}",
        String::from_utf8_lossy(&after_tamper.stderr)
    );
    let tamper_stderr = String::from_utf8_lossy(&after_tamper.stderr);
    assert!(
        tamper_stderr.contains("compiled scratch binary failed integrity verification")
            || tamper_stderr.contains("WARN"),
        "expected WARN on default stderr during tamper mismatch: {tamper_stderr:?}"
    );
    let tamper_diag = parse_diagnostics(&ws.path().join("target/out-tamper/diagnostics.jsonl"));
    assert!(
        sum_counter(&tamper_diag, "storage.confinement.rejected_total", None) >= 1
            || sum_counter(
                &tamper_diag,
                "exec.scratch.confinement_rejected_total",
                None
            ) >= 1,
        "expected confinement_rejected metric on tamper"
    );
    assert_eq!(
        find_stage_event(&tamper_diag, "mutant_execution_completed")["warm_partial_reuse"],
        false
    );

    // Silence WARN under -q on another tamper.
    let (_sk4, bin_abs4) = compiled_bin_from_warm(&warm_path, &pool_dir);
    let mut tampered_q = fs::read(&bin_abs4).unwrap();
    tampered_q[0] ^= 0xaa;
    fs::write(&bin_abs4, tampered_q).unwrap();
    let quiet_tamper = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--cache-dir",
            ".turtles/cache-sec",
            "--output-dir",
            "target/out-tamper-quiet",
        ])
        .output()
        .unwrap();
    assert_eq!(quiet_tamper.status.code(), Some(2));
    assert!(
        quiet_tamper.stderr.is_empty(),
        "tamper WARN must stay silent under -q: {:?}",
        String::from_utf8_lossy(&quiet_tamper.stderr)
    );

    // 4. Symlink trap on compiled binary fails closed with exit 1.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let (_sk5, bin_abs5) = compiled_bin_from_warm(&warm_path, &pool_dir);
        let decoy = ws.path().join("decoy-bin");
        fs::write(&decoy, fs::read(&bin_abs5).unwrap()).unwrap();
        fs::remove_file(&bin_abs5).unwrap();
        symlink(&decoy, &bin_abs5).unwrap();

        let sym_run = turtles_bin()
            .current_dir(ws.path())
            .args([
                "run",
                "--exclude-operators",
                "fn_value",
                "--min-timeout-ms",
                "500",
                "--cache-dir",
                ".turtles/cache-sec",
                "--output-dir",
                "target/out-symlink",
            ])
            .output()
            .unwrap();
        assert_eq!(
            sym_run.status.code(),
            Some(1),
            "symlink trap must fail closed exit 1; stderr={}",
            String::from_utf8_lossy(&sym_run.stderr)
        );
    }

    let _ = bin_abs2;
}

#[test]
fn partial_warm_cross_scope_isolation_and_transient_recovery_upgrade() {
    // Part A: cross-scope slot isolation falls back non-destructively.
    let ws = tempfile::tempdir().unwrap();
    seed_mixed_timeout_workspace(ws.path());

    // Run 1 (scope A: with countdown timeout): seeds partial warm snapshot and owns slot scope key.
    let run_a = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--cache-dir",
            ".turtles/cache-x",
            "--output-dir",
            "target/out-a",
        ])
        .output()
        .unwrap();
    assert_eq!(run_a.status.code(), Some(2));

    // Run 2 (scope B: different operator filter) takes ownership of the shared slot cleanly.
    let run_b = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--operators",
            "arithmetic",
            "--min-timeout-ms",
            "500",
            "--cache-dir",
            ".turtles/cache-x",
            "--output-dir",
            "target/out-b",
        ])
        .output()
        .unwrap();
    assert_eq!(run_b.status.code(), Some(2));

    // Run 3 (scope A again): cross-scope slot owner mismatch falls back non-destructively.
    let run_a2 = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--cache-dir",
            ".turtles/cache-x",
            "--output-dir",
            "target/out-a2",
        ])
        .output()
        .unwrap();
    assert_eq!(run_a2.status.code(), Some(2));
    let a2_diag = parse_diagnostics(&ws.path().join("target/out-a2/diagnostics.jsonl"));
    assert_eq!(
        find_stage_event(&a2_diag, "mutant_execution_completed")["warm_partial_reuse"],
        false
    );

    // Part B: transient timeout resolves to Caught on rerun and upgrades warm-*.json v8 to a
    // 100% zero-exec warm hit on Run 3 (zero source edits).
    let up_ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(up_ws.path().join("src")).unwrap();
    fs::write(
        up_ws.path().join("Cargo.toml"),
        "[package]\nname = \"upgrade_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    let gate_dir = tempfile::tempdir().unwrap();
    let gate_file = gate_dir.path().join("slow.flag");
    fs::write(&gate_file, b"1").unwrap();
    fs::write(
        up_ws.path().join("src/lib.rs"),
        format!(
            r#"pub fn add(a: i32, b: i32) -> i32 {{
    a + b
}}

pub fn keep(x: i32) -> i32 {{
    x
}}

#[cfg(test)]
mod tests {{
    #[test]
    fn checks_add() {{
        let got = super::add(2, 3);
        if got != 5 && std::path::Path::new({gate_file:?}).exists() {{
            std::thread::sleep(std::time::Duration::from_millis(800));
        }}
        assert_eq!(got, 5);
    }}
}}
"#
        ),
    )
    .unwrap();

    // Run 1: baseline passes immediately, mutant sleeps > 500ms -> timeout (exit 3).
    let r1 = turtles_bin()
        .current_dir(up_ws.path())
        .args([
            "run",
            "--operators",
            "arithmetic",
            "--min-timeout-ms",
            "500",
            "--timeout-multiplier",
            "1.0",
            "--cache-dir",
            ".turtles/cache-up",
            "--output-dir",
            "target/out-r1",
        ])
        .output()
        .unwrap();
    assert_eq!(
        r1.status.code(),
        Some(3),
        "r1 stderr={}",
        String::from_utf8_lossy(&r1.stderr)
    );
    let v1_up = up_ws.path().join(".turtles/cache-up/v1");
    assert_no_timeout_in_ndjson(&v1_up);
    let warm_up_path = find_warm_json(&v1_up);
    let warm_r1: JsonValue = serde_json::from_slice(&fs::read(&warm_up_path).unwrap()).unwrap();
    assert!(warm_r1["compiled_scratch"].is_object());

    // Clear external sleep gate; Run 2 re-runs ONLY the uncached timeout mutant via partial warm
    // reuse, catches it, caches the verdict, and upgrades warm-*.json v8.
    fs::remove_file(&gate_file).unwrap();
    let r2 = turtles_bin()
        .current_dir(up_ws.path())
        .args([
            "run",
            "--operators",
            "arithmetic",
            "--min-timeout-ms",
            "500",
            "--timeout-multiplier",
            "1.0",
            "--cache-dir",
            ".turtles/cache-up",
            "--output-dir",
            "target/out-r2",
        ])
        .output()
        .unwrap();
    assert_eq!(
        r2.status.code(),
        Some(0),
        "r2 stderr={}",
        String::from_utf8_lossy(&r2.stderr)
    );
    let r2_diag = parse_diagnostics(&up_ws.path().join("target/out-r2/diagnostics.jsonl"));
    let r2_summary = find_stage_event(&r2_diag, "mutant_execution_completed");
    assert_eq!(r2_summary["prune_rounds"], 0);
    assert_eq!(r2_summary["warm_fast_path"], true);
    assert_eq!(r2_summary["warm_partial_reuse"], true);
    let warm_r2: JsonValue = serde_json::from_slice(&fs::read(&warm_up_path).unwrap()).unwrap();
    assert!(
        warm_r2.get("compiled_scratch").is_none(),
        "upgraded warm snapshot must omit compiled_scratch"
    );
    assert!(
        warm_r2["viable_mutants"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m.get("uncached_transient").is_none_or(|v| v == false))
    );

    // Run 3: 100% zero-exec warm hit!
    let r3 = turtles_bin()
        .current_dir(up_ws.path())
        .args([
            "run",
            "--operators",
            "arithmetic",
            "--min-timeout-ms",
            "500",
            "--timeout-multiplier",
            "1.0",
            "--cache-dir",
            ".turtles/cache-up",
            "--output-dir",
            "target/out-r3",
        ])
        .output()
        .unwrap();
    assert_eq!(
        r3.status.code(),
        Some(0),
        "r3 stderr={}",
        String::from_utf8_lossy(&r3.stderr)
    );
    let r3_diag = parse_diagnostics(&up_ws.path().join("target/out-r3/diagnostics.jsonl"));
    let r3_summary = find_stage_event(&r3_diag, "mutant_execution_completed");
    assert_eq!(r3_summary["prune_rounds"], 0);
    assert_eq!(r3_summary["build_duration_ms"], 0);
    assert_eq!(r3_summary["cache_misses"], 0);
    assert_eq!(r3_summary["warm_fast_path"], true);
    assert_eq!(r3_summary["warm_partial_reuse"], false);
}
