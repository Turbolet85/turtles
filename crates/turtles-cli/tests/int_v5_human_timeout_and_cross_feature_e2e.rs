//! Dual-CLI (`turtles` and `cargo turtles`) E2E verification suite for `v5-13`:
//! - `--format human` timeout-miss breakdown (`cache_misses_timeout:`) across cold and
//!   partial warm-cache v8 reruns, duplicate `file:line` count aggregation, omitted `--format`,
//!   `-q` stderr suppression, `--timeout-as-caught` attribution, ANSI/OSC/host-path cleanliness,
//!   and zero `.ndjson` timeout caching.
//! - Combined `0.5.5` cross-feature verification: default-on `0700` reusable scratch pool with
//!   stat-indexed sync, surgical `--in-diff` scoping (syntax-broken sibling untouched) + PR #9
//!   deletion-only hunk + reverse-dependent cross-crate reach, `non_default_return` skips,
//!   Stage-1 `check`-then-`link` + Stage-2 parallel `const fn` / `E0080` fast-path, batching /
//!   bisect / pipe pool, interned `outcomes.jsonl` v4 & `turtles merge --format human` parity,
//!   3-run partial warm-cache v8 `PartialHit` zero-build rerun, zero false `caught`, zero panics,
//!   allowlisted single-line `diagnostics.jsonl`, zero residual temp/slot dirs, and target BLAKE3
//!   immutability.

#![forbid(unsafe_code)]

mod common;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use common::{
    cargo_turtles_bin, metric_gauge_values, parse_diagnostics_stream, snapshot_tree_blake3,
    sum_metric_counter, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{ExitCode, OUTCOME_SCHEMA_VERSION, REPORT_SCHEMA_VERSION, Verdict};
use turtles_report::{MAX_HUMAN_TIMEOUT_MISS_LOCATIONS, read_outcomes_jsonl, read_report_json};

fn assert_clean_stream(label: &str, text: &str, forbidden_roots: &[&Path]) {
    assert!(!text.contains('\x1b'), "{label} contained ESC byte");
    assert!(!text.contains('\x07'), "{label} contained BEL byte");
    for root in forbidden_roots {
        let s = root.to_string_lossy();
        if s.len() >= 4 {
            assert!(!text.contains(s.as_ref()), "{label} leaked path {s}");
        }
    }
    for key in ["HOME", "USERPROFILE"] {
        if let Ok(val) = env::var(key) {
            let trimmed = val.trim();
            if trimmed.len() >= 4 {
                assert!(!text.contains(trimmed), "{label} leaked host {key}");
            }
        }
    }
}

fn find_stage_event(records: &[JsonValue], stage: &str) -> JsonValue {
    records
        .iter()
        .find_map(|rec| {
            let f = rec.get("fields")?;
            (f.get("stage").and_then(JsonValue::as_str) == Some(stage)).then(|| f.clone())
        })
        .unwrap_or_else(|| panic!("missing diagnostic stage event '{stage}'"))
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

fn assert_no_transient_in_ndjson(cache_v1: &Path) {
    for entry in fs::read_dir(cache_v1).expect("read cache v1 dir") {
        let p = entry.expect("dir entry").path();
        if p.extension().and_then(|e| e.to_str()) == Some("ndjson") {
            let body = fs::read_to_string(&p).expect("read shard");
            assert!(
                !body.contains("\"verdict\":\"timeout\""),
                "timeout verdict leaked into cache shard {p:?}"
            );
            assert!(
                !body.contains("\"verdict\":\"declined\""),
                "declined verdict leaked into cache shard {p:?}"
            );
        }
    }
}

fn assert_diagnostics_clean(path: &Path, forbidden_roots: &[&Path]) -> Vec<JsonValue> {
    let raw = fs::read_to_string(path).expect("read diagnostics.jsonl");
    assert_clean_stream("diagnostics.jsonl", &raw, forbidden_roots);
    for (idx, line) in raw.lines().enumerate() {
        assert!(
            !line.trim().is_empty(),
            "diagnostics.jsonl line {idx} must be non-empty JSON"
        );
        let _: JsonValue = serde_json::from_str(line)
            .expect("diagnostics.jsonl line must be valid single-line JSON");
    }
    let records = parse_diagnostics_stream(path);
    for rec in &records {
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
    assert_eq!(
        sum_metric_counter(&records, "turtles.panics_total", None),
        0,
        "diagnostics.jsonl recorded panics"
    );
    let active = metric_gauge_values(&records, "turtles.exec.active_workers");
    assert_eq!(
        active.last().copied(),
        Some(0.0),
        "turtles.exec.active_workers must settle at 0"
    );
    records
}

fn assert_no_residual_temp_dirs(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                name != "stage2-slots" && name != "worker-tmp",
                "residual temp dir found: {p:?}"
            );
            if p.is_dir() && name != "target" {
                stack.push(p);
            }
        }
    }
}

fn assert_timeout_breakdown_line(stdout: &str, expected_loc_substr: &str) {
    let lines: Vec<&str> = stdout.lines().collect();
    let cache_idx = lines
        .iter()
        .position(|l| l.starts_with("cache: hits="))
        .unwrap_or_else(|| panic!("missing cache line in stdout:\n{stdout}"));
    let breakdown = lines
        .get(cache_idx + 1)
        .copied()
        .unwrap_or_else(|| panic!("missing cache_misses_timeout line after cache:\n{stdout}"));
    assert!(
        breakdown.starts_with("cache_misses_timeout: "),
        "expected cache_misses_timeout immediately after cache line, got: {breakdown:?}\nfull:\n{stdout}"
    );
    assert!(
        breakdown.contains(
            "misses from uncached timeout sites (timeouts are never cached; top locations: "
        ),
        "unexpected breakdown text: {breakdown:?}"
    );
    assert!(
        breakdown.contains(expected_loc_substr),
        "expected location '{expected_loc_substr}' in {breakdown:?}"
    );
}

fn make_added_diff(rel_path: &str, content: &str) -> String {
    let body: Vec<&str> = content.lines().collect();
    let mut out = format!(
        "diff --git a/{rel_path} b/{rel_path}\n--- a/{rel_path}\n+++ b/{rel_path}\n@@ -0,0 +1,{} @@\n",
        body.len()
    );
    for line in body {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn seed_human_timeout_workspace(root: &Path) -> u32 {
    write_file(
        &root.join("Cargo.toml"),
        "[package]\nname = \"human_timeout_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    let src = r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn countdown(mut n: u32) -> u32 {
    while n > 0 {
        n -= 1;
    }
    n
}

#[cfg(test)]
mod tests {
    #[test]
    fn checks_add_and_countdown() {
        assert_eq!(super::add(2, 3), 5);
        assert_eq!(super::countdown(3), 0);
    }
}
"#;
    write_file(&root.join("src/lib.rs"), src);
    let line = src
        .lines()
        .position(|l| l.contains("n -= 1;"))
        .expect("countdown decrement line")
        + 1;
    line as u32
}

#[test]
fn dual_cli_human_timeout_miss_diagnostics_and_policy_guards() {
    assert_eq!(MAX_HUMAN_TIMEOUT_MISS_LOCATIONS, 5);
    let ws = tempfile::tempdir().unwrap();
    let timeout_line = seed_human_timeout_workspace(ws.path());
    let before = snapshot_tree_blake3(ws.path());
    let expected_dup = format!("src/lib.rs:{timeout_line} (2x)");
    let roots = [ws.path()];
    let common_args = [
        "--operators",
        "arithmetic,compound_assign",
        "--min-timeout-ms",
        "500",
        "--timeout-multiplier",
        "1.0",
        "--jobs",
        "2",
        "--cache-dir",
        ".turtles/cache-ht",
    ];

    // 1. Cold run with --format human emits exact cache_misses_timeout: with (2x) aggregation.
    let cold = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--format", "human"])
        .args(common_args)
        .args(["--output-dir", "target/ht-cold"])
        .output()
        .unwrap();
    assert_eq!(
        cold.status.code(),
        Some(ExitCode::Timeout.as_i32()),
        "cold stderr={}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let cold_stdout = String::from_utf8(cold.stdout).unwrap();
    let cold_stderr = String::from_utf8(cold.stderr).unwrap();
    assert_clean_stream("cold stdout", &cold_stdout, &roots);
    assert_clean_stream("cold stderr", &cold_stderr, &roots);
    assert_timeout_breakdown_line(&cold_stdout, &expected_dup);
    let v1_dir = ws.path().join(".turtles/cache-ht/v1");
    assert_no_transient_in_ndjson(&v1_dir);
    assert_diagnostics_clean(&ws.path().join("target/ht-cold/diagnostics.jsonl"), &roots);

    // 2. Partial warm-cache v8 rerun via `turtles` with --format human.
    let warm_t = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--format", "human"])
        .args(common_args)
        .args(["--output-dir", "target/ht-warm-turtles"])
        .output()
        .unwrap();
    assert_eq!(warm_t.status.code(), Some(ExitCode::Timeout.as_i32()));
    let wt_stdout = String::from_utf8(warm_t.stdout).unwrap();
    let wt_stderr = String::from_utf8(warm_t.stderr).unwrap();
    assert_clean_stream("warm turtles stdout", &wt_stdout, &roots);
    assert_clean_stream("warm turtles stderr", &wt_stderr, &roots);
    assert_timeout_breakdown_line(&wt_stdout, &expected_dup);
    let wt_diag = assert_diagnostics_clean(
        &ws.path().join("target/ht-warm-turtles/diagnostics.jsonl"),
        &roots,
    );
    let wt_summary = find_stage_event(&wt_diag, "mutant_execution_completed");
    assert_eq!(wt_summary["warm_fast_path"], true);
    assert_eq!(wt_summary["warm_partial_reuse"], true);
    assert_eq!(wt_summary["prune_rounds"], 0);
    assert_eq!(wt_summary["build_duration_ms"], 0);
    assert_no_transient_in_ndjson(&v1_dir);

    // 3. -q suppresses stderr telemetry/progress while keeping --format human stdout intact.
    let quiet_t = turtles_bin()
        .current_dir(ws.path())
        .args(["-q", "run", "--format", "human"])
        .args(common_args)
        .args(["--output-dir", "target/ht-quiet"])
        .output()
        .unwrap();
    assert_eq!(quiet_t.status.code(), Some(ExitCode::Timeout.as_i32()));
    assert!(
        quiet_t.stderr.is_empty(),
        "-q must suppress stderr telemetry/progress, got: {:?}",
        String::from_utf8_lossy(&quiet_t.stderr)
    );
    let qt_stdout = String::from_utf8(quiet_t.stdout).unwrap();
    assert_clean_stream("quiet stdout", &qt_stdout, &roots);
    assert_timeout_breakdown_line(&qt_stdout, &expected_dup);

    // 4. Partial warm-cache v8 rerun via `cargo turtles` with --timeout-as-caught.
    let warm_ct = cargo_turtles_bin()
        .current_dir(ws.path())
        .args(["turtles", "run", "--format", "human", "--timeout-as-caught"])
        .args(common_args)
        .args(["--output-dir", "target/ht-warm-cargo"])
        .output()
        .unwrap();
    assert_eq!(
        warm_ct.status.code(),
        Some(ExitCode::Success.as_i32()),
        "cargo turtles stderr={}",
        String::from_utf8_lossy(&warm_ct.stderr)
    );
    let wct_stdout = String::from_utf8(warm_ct.stdout).unwrap();
    let wct_stderr = String::from_utf8(warm_ct.stderr).unwrap();
    assert_clean_stream("warm cargo stdout", &wct_stdout, &roots);
    assert_clean_stream("warm cargo stderr", &wct_stderr, &roots);
    assert_timeout_breakdown_line(&wct_stdout, &expected_dup);
    let wct_diag = assert_diagnostics_clean(
        &ws.path().join("target/ht-warm-cargo/diagnostics.jsonl"),
        &roots,
    );
    let wct_summary = find_stage_event(&wct_diag, "mutant_execution_completed");
    assert_eq!(wct_summary["warm_fast_path"], true);
    assert_eq!(wct_summary["warm_partial_reuse"], true);
    assert_eq!(wct_summary["prune_rounds"], 0);
    assert_eq!(wct_summary["build_duration_ms"], 0);
    let wct_report = read_report_json(
        fs::File::open(ws.path().join("target/ht-warm-cargo/report.json")).unwrap(),
    )
    .unwrap();
    assert!(wct_report.scope.timeout_as_caught);
    assert_no_transient_in_ndjson(&v1_dir);

    // 5. Omitted --format keeps stdout strictly empty.
    let silent = turtles_bin()
        .current_dir(ws.path())
        .args(["run"])
        .args(common_args)
        .args(["--output-dir", "target/ht-silent"])
        .output()
        .unwrap();
    assert_eq!(silent.status.code(), Some(ExitCode::Timeout.as_i32()));
    assert!(
        silent.stdout.is_empty(),
        "omitted --format must leave stdout empty"
    );
    assert_eq!(before, snapshot_tree_blake3(ws.path()));
    assert_no_residual_temp_dirs(ws.path());
}

fn seed_cross_feature_workspace(root: &Path) -> (String, u32) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/core_lib\", \"crates/app_dep\", \"crates/broken_sib\"]\n",
    );
    write_file(
        &root.join("crates/broken_sib/Cargo.toml"),
        "[package]\nname = \"broken_sib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &root.join("crates/broken_sib/src/lib.rs"),
        "pub fn must_never_compile( {\n",
    );
    write_file(
        &root.join("crates/core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    let core_src = r#"#[derive(Debug, PartialEq, Eq)]
pub struct NoDefault(pub i32);

pub fn res_no_def(x: i32) -> Result<NoDefault, &'static str> {
    if x > 0 { Ok(NoDefault(x + 1)) } else { Err("neg") }
}

pub const fn ctfe_add(a: usize, b: usize) -> usize {
    a + b
}

pub const CTFE_VAL: usize = ctfe_add(2, 3);

pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn countdown(mut n: u32) -> u32 {
    while n > 0 {
        n -= 1;
    }
    n
}

pub fn weak_miss(x: i32) -> i32 {
    x + 2
}

pub fn uncovered(x: i32) -> i32 {
    x + 1
}
"#;
    write_file(&root.join("crates/core_lib/src/lib.rs"), core_src);
    write_file(
        &root.join("crates/app_dep/Cargo.toml"),
        "[package]\nname = \"app_dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
    );
    write_file(
        &root.join("crates/app_dep/src/lib.rs"),
        "pub fn via_dep(a: i32, b: i32) -> i32 {\n    core_lib::add(a, b)\n}\n",
    );
    write_file(
        &root.join("crates/app_dep/tests/cross_crate.rs"),
        r#"#[test]
fn exercises_core_lib_across_crates() {
    assert_eq!(core_lib::add(2, 3), 5);
    assert_eq!(core_lib::countdown(3), 0);
    assert_eq!(core_lib::CTFE_VAL, 5);
    assert_eq!(core_lib::res_no_def(4), Ok(core_lib::NoDefault(5)));
    assert_eq!(core_lib::res_no_def(0), Err("neg"));
    let _ = core_lib::weak_miss(4);
}
"#,
    );
    let timeout_line = core_src
        .lines()
        .position(|l| l.contains("n -= 1;"))
        .expect("countdown line")
        + 1;
    (core_src.to_owned(), timeout_line as u32)
}

fn verify_interned_outcomes_v4(path: &Path) {
    let raw = fs::read_to_string(path).expect("read outcomes.jsonl");
    let mut saw_table = false;
    let mut saw_outcome = false;
    for line in raw.lines() {
        assert!(line.len() <= 64 * 1024, "outcomes line exceeded 64 KiB");
        let val: JsonValue = serde_json::from_str(line).expect("valid JSON line");
        match val.get("record_type").and_then(JsonValue::as_str) {
            Some("test_table") => saw_table = true,
            Some("outcome") => saw_outcome = true,
            other => panic!("unexpected outcomes.jsonl v4 record_type: {other:?}"),
        }
    }
    assert!(
        saw_table && saw_outcome,
        "expected test_table and outcome lines"
    );
    let outcomes = read_outcomes_jsonl(fs::File::open(path).unwrap()).unwrap();
    assert!(
        outcomes
            .iter()
            .all(|o| o.schema_version == OUTCOME_SCHEMA_VERSION)
    );
    assert!(
        outcomes.iter().any(|o| o.verdict == Verdict::NoCoverage),
        "uncovered mutant must be no_coverage"
    );
    assert!(
        outcomes.iter().any(|o| o.verdict == Verdict::Missed
            && o.enclosing_item_path.as_deref() == Some("weak_miss")),
        "weak_miss mutant must remain missed (zero false caught)"
    );
    assert!(
        outcomes
            .iter()
            .any(|o| o.verdict == Verdict::Timeout && !o.cached),
        "countdown mutant must record uncached timeout"
    );
}

#[test]
fn combined_cross_feature_v5_workspace_e2e() {
    let ws = tempfile::tempdir().unwrap();
    let (core_src, timeout_line) = seed_cross_feature_workspace(ws.path());
    let before = snapshot_tree_blake3(ws.path());
    let roots = [ws.path()];

    let full_diff = make_added_diff("crates/core_lib/src/lib.rs", &core_src);
    write_file(&ws.path().join("target/diffs/core_lib.diff"), &full_diff);

    // PR #9 deletion-only diff hunk verification selects adjacent core_lib sites.
    let del_diff = "\
diff --git a/crates/core_lib/src/lib.rs b/crates/core_lib/src/lib.rs
--- a/crates/core_lib/src/lib.rs
+++ b/crates/core_lib/src/lib.rs
@@ -14,3 +14,2 @@
 pub fn add(a: i32, b: i32) -> i32 {
-    // removed comment
     a + b
";
    write_file(&ws.path().join("target/diffs/del.diff"), del_diff);
    let del_preview = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--list",
            "--format",
            "json",
            "--in-diff",
            "target/diffs/del.diff",
        ])
        .output()
        .unwrap();
    assert_eq!(
        del_preview.status.code(),
        Some(0),
        "del_preview stderr={}",
        String::from_utf8_lossy(&del_preview.stderr)
    );
    let preview_json: JsonValue = serde_json::from_slice(&del_preview.stdout).unwrap();
    assert!(
        preview_json["candidate_mutants"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty()),
        "PR #9 deletion-only hunk must select adjacent core_lib mutants"
    );

    let run_args = [
        "--in-diff",
        "target/diffs/core_lib.diff",
        "--min-timeout-ms",
        "500",
        "--timeout-multiplier",
        "1.0",
        "--jobs",
        "2",
        "--cache-dir",
        ".turtles/cache-cf",
    ];
    let expected_loc = format!("crates/core_lib/src/lib.rs:{timeout_line} (2x)");

    // Run 1 (cold): Stage-1 check-then-link + Stage-2 parallel const fn / E0080 fast-path.
    let r1 = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--format", "human"])
        .args(run_args)
        .args(["--output-dir", "target/cf-r1"])
        .output()
        .unwrap();
    assert_eq!(
        r1.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "r1 stderr={}",
        String::from_utf8_lossy(&r1.stderr)
    );
    let r1_stdout = String::from_utf8(r1.stdout).unwrap();
    assert_clean_stream("r1 stdout", &r1_stdout, &roots);
    assert_clean_stream("r1 stderr", &String::from_utf8_lossy(&r1.stderr), &roots);
    assert_timeout_breakdown_line(&r1_stdout, &expected_loc);
    assert_diagnostics_clean(&ws.path().join("target/cf-r1/diagnostics.jsonl"), &roots);
    verify_interned_outcomes_v4(&ws.path().join("target/cf-r1/outcomes.jsonl"));

    let r1_report =
        read_report_json(fs::File::open(ws.path().join("target/cf-r1/report.json")).unwrap())
            .unwrap();
    assert_eq!(r1_report.schema_version, REPORT_SCHEMA_VERSION);
    assert!(r1_report.skips_by_category.non_default_return > 0);
    assert!(r1_report.const_fallback.const_fns_restored_e0015 >= 1);
    assert!(r1_report.const_fallback.fallback_mutants_executed >= 1);
    assert!(r1_report.const_fallback.fallback_e0080_caught >= 1);
    assert!(r1_report.verdicts.missed >= 1);
    assert!(r1_report.verdicts.no_coverage >= 1);
    assert!(r1_report.verdicts.timeout >= 1);

    let cache_dir = ws.path().join(".turtles/cache-cf");
    let pool_dir = cache_dir.join("scratch-pool");
    let v1_dir = cache_dir.join("v1");
    assert!(cache_dir.join(".gitignore").is_file());
    assert!(pool_dir.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&pool_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    let has_sync_idx = fs::read_dir(&pool_dir).unwrap().flatten().any(|e| {
        let n = e.file_name().to_string_lossy().into_owned();
        n.starts_with("slot-") && n.ends_with(".sync-index.json")
    });
    assert!(
        has_sync_idx,
        "expected slot-*.sync-index.json in scratch-pool"
    );
    assert_no_transient_in_ndjson(&v1_dir);

    // Run 2 (stat-indexed scratch reuse): Stage 2 hits 100% cache so compiled_scratch persists.
    let r2 = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--format", "human"])
        .args(run_args)
        .args(["--output-dir", "target/cf-r2"])
        .output()
        .unwrap();
    assert_eq!(r2.status.code(), Some(ExitCode::MissedMutant.as_i32()));
    assert_diagnostics_clean(&ws.path().join("target/cf-r2/diagnostics.jsonl"), &roots);
    let warm_path = find_warm_json(&v1_dir);
    let warm_json: JsonValue = serde_json::from_slice(&fs::read(&warm_path).unwrap()).unwrap();
    assert_eq!(warm_json["schema_version"], 8);
    assert!(warm_json["compiled_scratch"].is_object());
    assert!(
        warm_json["viable_mutants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["uncached_transient"] == true)
    );
    assert_no_transient_in_ndjson(&v1_dir);

    // Run 3 (partial warm-cache v8 PartialHit zero-build rerun via cargo turtles).
    let r3 = cargo_turtles_bin()
        .current_dir(ws.path())
        .args(["turtles", "run", "--format", "human"])
        .args(run_args)
        .args(["--output-dir", "target/cf-r3"])
        .output()
        .unwrap();
    assert_eq!(r3.status.code(), Some(ExitCode::MissedMutant.as_i32()));
    let r3_stdout = String::from_utf8(r3.stdout).unwrap();
    assert_clean_stream("r3 stdout", &r3_stdout, &roots);
    assert_timeout_breakdown_line(&r3_stdout, &expected_loc);
    let r3_diag =
        assert_diagnostics_clean(&ws.path().join("target/cf-r3/diagnostics.jsonl"), &roots);
    let r3_summary = find_stage_event(&r3_diag, "mutant_execution_completed");
    assert_eq!(r3_summary["warm_fast_path"], true);
    assert_eq!(r3_summary["warm_partial_reuse"], true);
    assert_eq!(r3_summary["prune_rounds"], 0);
    assert_eq!(r3_summary["build_duration_ms"], 0);
    verify_interned_outcomes_v4(&ws.path().join("target/cf-r3/outcomes.jsonl"));
    assert_no_transient_in_ndjson(&v1_dir);

    // 2-shard run + turtles merge --format human parity (omits build:, cache:, cache_misses_timeout:).
    for (shard, out_dir) in [("1/2", "target/cf-s1"), ("2/2", "target/cf-s2")] {
        let s = turtles_bin()
            .current_dir(ws.path())
            .args(["run", "--shard", shard])
            .args(run_args)
            .args(["--output-dir", out_dir])
            .output()
            .unwrap();
        assert!(
            matches!(s.status.code(), Some(0 | 2 | 3)),
            "shard {shard} failed: {}",
            String::from_utf8_lossy(&s.stderr)
        );
    }
    let merged = turtles_bin()
        .current_dir(ws.path())
        .args([
            "merge",
            "--input",
            "target/cf-s1",
            "--input",
            "target/cf-s2",
            "--output-dir",
            "target/cf-merged",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert!(
        matches!(merged.status.code(), Some(0 | 2 | 3)),
        "merge failed: {}",
        String::from_utf8_lossy(&merged.stderr)
    );
    let merge_stdout = String::from_utf8(merged.stdout).unwrap();
    assert_clean_stream("merge stdout", &merge_stdout, &roots);
    assert!(!merge_stdout.contains("\nbuild:"));
    assert!(!merge_stdout.contains("\ncache:"));
    assert!(!merge_stdout.contains("cache_misses_timeout:"));

    let merged_report =
        read_report_json(fs::File::open(ws.path().join("target/cf-merged/report.json")).unwrap())
            .unwrap();
    assert_eq!(merged_report.verdicts, r1_report.verdicts);
    assert_eq!(merged_report.total, r1_report.total);
    verify_interned_outcomes_v4(&ws.path().join("target/cf-merged/outcomes.jsonl"));

    assert_eq!(before, snapshot_tree_blake3(ws.path()));
    assert_no_residual_temp_dirs(&cache_dir);
    assert_no_residual_temp_dirs(ws.path());
}
