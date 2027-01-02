//! Dedicated integration, security, concurrency, and E2E test suite verifying
//! `matrix#v1-06`: fast warm runs via auditable pre-build warm-cache resolution
//! and locked confined scratch reuse with deterministic zero-residual cleanup.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;

use common::{
    cargo_turtles_bin, metric_gauge_values as gauge_values,
    parse_diagnostics_jsonl as parse_diagnostics, snapshot_tree_blake3 as hash_target_repo_blake3,
    sum_metric_counter as sum_counter, turtles_bin,
};
use serde_json::Value as JsonValue;
use serial_test::file_serial;
use turtles_cli::pipeline::{
    PipelineOptions, WorkspaceRunFilter, prepare_and_prune_workspace_filtered,
};
#[cfg(unix)]
use turtles_exec::ExecError;
use turtles_exec::{
    CancellationToken, DiscoverOptions, ScratchReuseFallbackReason, ScratchReuseOptions,
    cleanup_reusable_scratch_pool, discover_workspace, prepare_reusable_scratch,
};
use turtles_model::{CliConfigOverrides, ResolvedRunConfig};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn create_0700_dir(parent: &Path, name: &str) -> PathBuf {
    let dir = parent.join(name);
    fs::create_dir_all(&dir).expect("create pool dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }
    dir
}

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

fn assert_warm_fast_path_spans(records: &[JsonValue]) {
    let spans = collect_spans(records);
    for required in [
        "cli.run",
        "exec.discover_workspace",
        "cache.warm_resolve",
        "cache.lock_acquire",
        "cache.key_compute",
        "cache.lookup",
        "exec.mutant_dispatch",
        "report.write_outcomes",
        "report.write_summary",
    ] {
        assert!(
            spans.contains(required),
            "warm fast-path missing required span {required}; saw {spans:?}"
        );
    }
    for forbidden in [
        "exec.cargo_build_no_run",
        "exec.baseline_run",
        "ipc.mutant_exec",
    ] {
        assert!(
            !spans.contains(forbidden),
            "warm fast-path must not run {forbidden}; saw {spans:?}"
        );
    }
}

fn seed_two_crate_workspace(root: &Path, include_missed_and_uncovered: bool) {
    fs::create_dir_all(root.join("crates/core_ops/src")).unwrap();
    fs::create_dir_all(root.join("crates/app_ops/src")).unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_ops\", \"crates/app_ops\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/core_ops/Cargo.toml"),
        "[package]\nname = \"core_ops\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();

    let extra_fns = if include_missed_and_uncovered {
        "\npub fn weakly_tested(x: i32) -> bool {\n    x >= 0\n}\n\npub fn untouched(a: i32, b: i32) -> i32 {\n    a + b\n}\n"
    } else {
        ""
    };
    let extra_tests = if include_missed_and_uncovered {
        "\n    #[test]\n    fn weak_check() {\n        assert!(weakly_tested(5));\n    }\n"
    } else {
        ""
    };

    fs::write(
        root.join("crates/core_ops/src/lib.rs"),
        format!(
            "pub fn add(a: i32, b: i32) -> i32 {{\n    a + b\n}}\n{extra_fns}\n#[cfg(test)]\nmod tests {{\n    use super::*;\n\n    #[test]\n    fn checks_add() {{\n        assert_eq!(add(3, 4), 7);\n        assert_eq!(add(10, 5), 15);\n    }}\n{extra_tests}}}\n"
        ),
    )
    .unwrap();

    fs::write(
        root.join("crates/app_ops/Cargo.toml"),
        "[package]\nname = \"app_ops\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ncore_ops = { path = \"../core_ops\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/app_ops/src/lib.rs"),
        "pub fn double_add(a: i32, b: i32) -> i32 {\n    core_ops::add(a, b) + 1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn checks_double_add() {\n        assert_eq!(super::double_add(2, 3), 6);\n        assert_eq!(super::double_add(0, 0), 1);\n    }\n}\n",
    )
    .unwrap();
}

#[test]
fn v1_06_cold_to_warm_full_parity_across_dual_clis_exit_codes_formats_and_exports() {
    // 1. Clean exit-0 workspace: cold -> warm on both `turtles` and `cargo-turtles` with exports + formats.
    let ws0 = tempfile::tempdir().unwrap();
    seed_two_crate_workspace(ws0.path(), false);
    let before0 = hash_target_repo_blake3(ws0.path());

    let cold0 = turtles_bin()
        .current_dir(ws0.path())
        .args([
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "target/out-cold",
            "--format",
            "json",
            "--export-v2",
            "target/exp-cold.v2.json",
            "--export-cargo-mutants-diff",
            "target/exp-cold.diff.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        cold0.status.code(),
        Some(0),
        "cold run stderr: {}",
        String::from_utf8_lossy(&cold0.stderr)
    );
    assert_eq!(hash_target_repo_blake3(ws0.path()), before0);

    let cold_report =
        read_report_json(fs::File::open(ws0.path().join("target/out-cold/report.json")).unwrap())
            .unwrap();
    let cold_outcomes = read_outcomes_jsonl(
        fs::File::open(ws0.path().join("target/out-cold/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    let cold_diff = fs::read_to_string(ws0.path().join("target/exp-cold.diff.json")).unwrap();

    // Warm run on `turtles` with `-v`, `--format json`, and both exports.
    let warm_turtles = turtles_bin()
        .current_dir(ws0.path())
        .args([
            "-v",
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "target/out-warm-turtles",
            "--format",
            "json",
            "--export-v2",
            "target/exp-warm.v2.json",
            "--export-cargo-mutants-diff",
            "target/exp-warm.diff.json",
        ])
        .output()
        .unwrap();
    assert_eq!(warm_turtles.status.code(), Some(0));
    assert_eq!(hash_target_repo_blake3(ws0.path()), before0);

    let warm_report = read_report_json(
        fs::File::open(ws0.path().join("target/out-warm-turtles/report.json")).unwrap(),
    )
    .unwrap();
    let warm_outcomes = read_outcomes_jsonl(
        fs::File::open(ws0.path().join("target/out-warm-turtles/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(warm_report.exit_code, cold_report.exit_code);
    assert_eq!(warm_report.verdicts, cold_report.verdicts);
    assert_eq!(warm_report.total, cold_report.total);
    assert_eq!(warm_report.mutation_score, cold_report.mutation_score);
    assert_eq!(warm_report.scope, cold_report.scope);
    assert_eq!(warm_report.skips_by_category, cold_report.skips_by_category);
    assert_eq!(warm_report.excluded_targets, cold_report.excluded_targets);
    assert_eq!(warm_outcomes.len(), cold_outcomes.len());
    for (cold_rec, warm_rec) in cold_outcomes.iter().zip(warm_outcomes.iter()) {
        assert_eq!(warm_rec.mutant_id, cold_rec.mutant_id);
        assert_eq!(warm_rec.fingerprint, cold_rec.fingerprint);
        assert_eq!(warm_rec.line, cold_rec.line);
        assert_eq!(warm_rec.column, cold_rec.column);
        assert_eq!(warm_rec.end_line, cold_rec.end_line);
        assert_eq!(warm_rec.end_column, cold_rec.end_column);
        assert_eq!(warm_rec.source_snippet, cold_rec.source_snippet);
        assert_eq!(warm_rec.verdict, cold_rec.verdict);
        assert_eq!(warm_rec.killing_test, cold_rec.killing_test);
        assert_eq!(warm_rec.reaching_tests, cold_rec.reaching_tests);
        assert!(warm_rec.cached);
    }
    assert_eq!(
        fs::read_to_string(ws0.path().join("target/exp-warm.diff.json")).unwrap(),
        cold_diff
    );
    let stdout_report: JsonValue =
        serde_json::from_slice(&warm_turtles.stdout).expect("valid --format json stdout");
    assert_eq!(stdout_report["exit_code"], 0);

    let warm_diag =
        parse_diagnostics(&ws0.path().join("target/out-warm-turtles/diagnostics.jsonl"));
    assert_warm_fast_path_spans(&warm_diag);
    assert_eq!(
        sum_counter(
            &warm_diag,
            "turtles.cache.verdicts_total",
            Some(("result", "miss"))
        ),
        0
    );
    assert_eq!(
        sum_counter(
            &warm_diag,
            "turtles.cache.verdicts_total",
            Some(("result", "hit"))
        ),
        cold_outcomes.len() as u64
    );
    let ratios = gauge_values(&warm_diag, "turtles.scratch.disk_ratio");
    assert!(!ratios.is_empty() && ratios.iter().all(|&r| r <= 1.0));

    // Warm run via `cargo-turtles` with `--format human` and `-v`.
    let warm_cargo = cargo_turtles_bin()
        .current_dir(ws0.path())
        .args([
            "turtles",
            "-v",
            "run",
            "--output-dir",
            "target/out-warm-cargo",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(warm_cargo.status.code(), Some(0));
    let human_stdout = String::from_utf8_lossy(&warm_cargo.stdout);
    assert!(
        human_stdout.contains(&format!("cache: hits={} misses=0", cold_outcomes.len())),
        "expected warm human summary cache counts in stdout:\n{human_stdout}"
    );
    let cargo_diag = parse_diagnostics(&ws0.path().join("target/out-warm-cargo/diagnostics.jsonl"));
    assert_warm_fast_path_spans(&cargo_diag);

    // 2. Exit-2 workspace with missed + no_coverage preserves exact exit 2 and verdicts on warm run.
    let ws2 = tempfile::tempdir().unwrap();
    seed_two_crate_workspace(ws2.path(), true);
    let cold2 = turtles_bin()
        .current_dir(ws2.path())
        .args(["run", "--output-dir", "target/out-cold2"])
        .output()
        .unwrap();
    assert_eq!(cold2.status.code(), Some(2));

    let warm2 = turtles_bin()
        .current_dir(ws2.path())
        .args(["-v", "run", "--output-dir", "target/out-warm2"])
        .output()
        .unwrap();
    assert_eq!(warm2.status.code(), Some(2));
    let cold2_rep =
        read_report_json(fs::File::open(ws2.path().join("target/out-cold2/report.json")).unwrap())
            .unwrap();
    let warm2_rep =
        read_report_json(fs::File::open(ws2.path().join("target/out-warm2/report.json")).unwrap())
            .unwrap();
    assert_eq!(warm2_rep.verdicts, cold2_rep.verdicts);
    assert!(warm2_rep.verdicts.missed > 0 && warm2_rep.verdicts.no_coverage > 0);
    let warm2_diag = parse_diagnostics(&ws2.path().join("target/out-warm2/diagnostics.jsonl"));
    assert_warm_fast_path_spans(&warm2_diag);
}

#[test]
fn v1_06_scoped_sharded_diff_equivalents_invalidation_and_stray_file_immunity() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ws");
    let sib = base.path().join("sib_helper");
    fs::create_dir_all(sib.join("src")).unwrap();
    fs::write(
        sib.join("Cargo.toml"),
        "[package]\nname = \"sib_helper\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(sib.join("src/lib.rs"), "pub fn offset() -> i32 { 1 }\n").unwrap();

    seed_two_crate_workspace(&ws, false);
    fs::write(
        ws.join("crates/core_ops/Cargo.toml"),
        "[package]\nname = \"core_ops\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nsib_helper = { path = \"../../../sib_helper\" }\n",
    )
    .unwrap();
    fs::write(
        ws.join("crates/core_ops/src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b + sib_helper::offset()\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn checks_add() {\n        assert_eq!(super::add(3, 4), 8);\n        assert_eq!(super::add(10, 5), 16);\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        ws.join("crates/app_ops/src/lib.rs"),
        "pub fn double_add(a: i32, b: i32) -> i32 {\n    core_ops::add(a, b) + 1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn checks_double_add() {\n        assert_eq!(super::double_add(2, 3), 7);\n        assert_eq!(super::double_add(0, 0), 2);\n    }\n}\n",
    )
    .unwrap();

    // 1. Scoped `-p core_ops` cold -> warm hit, plus sharded `1/2` warm hit from same snapshot.
    let cold_pkg = turtles_bin()
        .current_dir(&ws)
        .args(["run", "-p", "core_ops", "--output-dir", "target/p-cold"])
        .output()
        .unwrap();
    assert_eq!(cold_pkg.status.code(), Some(0));

    // Stray unrelated root file stays cache-neutral -> warm fast path still hits.
    fs::write(ws.join("UNRELATED_STRAY_NOTE.txt"), "stray content").unwrap();
    let warm_stray = turtles_bin()
        .current_dir(&ws)
        .args([
            "-v",
            "run",
            "-p",
            "core_ops",
            "--output-dir",
            "target/p-warm-stray",
        ])
        .output()
        .unwrap();
    assert_eq!(warm_stray.status.code(), Some(0));
    assert_warm_fast_path_spans(&parse_diagnostics(
        &ws.join("target/p-warm-stray/diagnostics.jsonl"),
    ));

    // Shard 1/2 hits warm fast path from unsharded snapshot.
    let warm_shard = turtles_bin()
        .current_dir(&ws)
        .args([
            "-v",
            "run",
            "-p",
            "core_ops",
            "--shard",
            "1/2",
            "--output-dir",
            "target/p-warm-shard",
        ])
        .output()
        .unwrap();
    assert_eq!(warm_shard.status.code(), Some(0));
    assert_warm_fast_path_spans(&parse_diagnostics(
        &ws.join("target/p-warm-shard/diagnostics.jsonl"),
    ));

    // 2. `--in-diff` scoped cold -> warm hit.
    let diff_path = ws.join("change.diff");
    fs::write(
        &diff_path,
        "--- a/crates/core_ops/src/lib.rs\n+++ b/crates/core_ops/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn add(a: i32, b: i32) -> i32 {\n-    a + b\n+    a + b + sib_helper::offset()\n }\n",
    )
    .unwrap();
    let diff_cold = turtles_bin()
        .current_dir(&ws)
        .args([
            "run",
            "--in-diff",
            "change.diff",
            "--output-dir",
            "target/diff-cold",
        ])
        .output()
        .unwrap();
    assert_eq!(diff_cold.status.code(), Some(0));
    let diff_warm = turtles_bin()
        .current_dir(&ws)
        .args([
            "-v",
            "run",
            "--in-diff",
            "change.diff",
            "--output-dir",
            "target/diff-warm",
        ])
        .output()
        .unwrap();
    assert_eq!(diff_warm.status.code(), Some(0));
    assert_warm_fast_path_spans(&parse_diagnostics(
        &ws.join("target/diff-warm/diagnostics.jsonl"),
    ));

    // 3. Marking an equivalent mutant invalidates warm snapshot cleanly and re-warms.
    let diff_outcomes =
        read_outcomes_jsonl(fs::File::open(ws.join("target/diff-cold/outcomes.jsonl")).unwrap())
            .unwrap();
    let fp = diff_outcomes[0].fingerprint.as_str().to_owned();
    let mark = turtles_bin()
        .current_dir(&ws)
        .args([
            "equivalent",
            "mark",
            "--fingerprint",
            &fp,
            "--reason",
            "equivalent in test",
        ])
        .output()
        .unwrap();
    assert_eq!(mark.status.code(), Some(0));

    let after_eq = turtles_bin()
        .current_dir(&ws)
        .args(["run", "-p", "core_ops", "--output-dir", "target/after-eq"])
        .output()
        .unwrap();
    assert_eq!(after_eq.status.code(), Some(0));
    let after_eq_spans = collect_spans(&parse_diagnostics(
        &ws.join("target/after-eq/diagnostics.jsonl"),
    ));
    assert!(
        after_eq_spans.contains("exec.cargo_build_no_run"),
        "equivalents.toml change must invalidate warm fast path"
    );
    let warm_after_eq = turtles_bin()
        .current_dir(&ws)
        .args([
            "-v",
            "run",
            "-p",
            "core_ops",
            "--output-dir",
            "target/warm-after-eq",
        ])
        .output()
        .unwrap();
    assert_eq!(warm_after_eq.status.code(), Some(0));
    assert_warm_fast_path_spans(&parse_diagnostics(
        &ws.join("target/warm-after-eq/diagnostics.jsonl"),
    ));

    // 4. Editing ../sibling path dependency invalidates warm fast path cleanly.
    fs::write(sib.join("src/lib.rs"), "pub fn offset() -> i32 { 2 }\n").unwrap();
    fs::write(
        ws.join("crates/core_ops/src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b + sib_helper::offset()\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn checks_add() {\n        assert_eq!(super::add(3, 4), 9);\n        assert_eq!(super::add(10, 5), 17);\n    }\n}\n",
    )
    .unwrap();
    let after_sib = turtles_bin()
        .current_dir(&ws)
        .args(["run", "-p", "core_ops", "--output-dir", "target/after-sib"])
        .output()
        .unwrap();
    assert_eq!(after_sib.status.code(), Some(0));
    assert!(
        collect_spans(&parse_diagnostics(
            &ws.join("target/after-sib/diagnostics.jsonl")
        ))
        .contains("exec.cargo_build_no_run"),
        "sibling edit must fall back to live build"
    );

    // 5. RUSTFLAGS change invalidates warm fast path cleanly.
    let after_flags = turtles_bin()
        .current_dir(&ws)
        .args([
            "run",
            "-p",
            "core_ops",
            "--output-dir",
            "target/after-flags",
        ])
        .env("RUSTFLAGS", "--cfg turtles_warm_invalidation_probe")
        .output()
        .unwrap();
    assert_eq!(after_flags.status.code(), Some(0));
    assert!(
        collect_spans(&parse_diagnostics(
            &ws.join("target/after-flags/diagnostics.jsonl")
        ))
        .contains("exec.cargo_build_no_run"),
        "RUSTFLAGS change must fall back to live build"
    );
}

#[test]
fn v1_06_transient_exclusion_zero_write_and_corrupt_warm_index_fallback() {
    // 1. Pre-init declined / invalid flag leaves zero .turtles/cache writes.
    let ws = tempfile::tempdir().unwrap();
    seed_two_crate_workspace(ws.path(), false);

    let declined = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--max-mutants",
            "1",
            "--output-dir",
            "target/out-decl",
        ])
        .output()
        .unwrap();
    assert_eq!(declined.status.code(), Some(5));
    assert!(
        !ws.path().join(".turtles/cache").exists(),
        "declined run must never create .turtles/cache"
    );

    // 2. Baseline failure (exit 4) never writes warm snapshot or cache entries.
    let red_ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(red_ws.path().join("src")).unwrap();
    fs::write(
        red_ws.path().join("Cargo.toml"),
        "[package]\nname = \"red_warm\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        red_ws.path().join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod t { #[test] fn red() { panic!(\"boom\"); } }\n",
    )
    .unwrap();
    let red = turtles_bin()
        .current_dir(red_ws.path())
        .args(["run", "--output-dir", "target/out-red"])
        .output()
        .unwrap();
    assert_eq!(red.status.code(), Some(4));
    assert!(
        !red_ws.path().join(".turtles/cache/v1").exists(),
        "baseline failure must never populate warm cache"
    );

    // 3. Timeout mutant (exit 3) is excluded from .ndjson verdict shards while persisting
    // partial warm-*.json v8 for zero-rebuild rerun of only the uncached timeout mutant.
    let slow_ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(slow_ws.path().join("src")).unwrap();
    fs::write(
        slow_ws.path().join("Cargo.toml"),
        "[package]\nname = \"slow_warm\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        slow_ws.path().join("src/lib.rs"),
        "pub fn countdown(mut n: u32) -> u32 {\n    while n > 0 {\n        n -= 1;\n    }\n    n\n}\n#[cfg(test)]\nmod t {\n    #[test]\n    fn finishes() {\n        assert_eq!(super::countdown(3), 0);\n    }\n}\n",
    )
    .unwrap();
    let slow = turtles_bin()
        .current_dir(slow_ws.path())
        .args([
            "run",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--output-dir",
            "target/out-slow",
        ])
        .output()
        .unwrap();
    assert_eq!(slow.status.code(), Some(3));
    let v1_slow = slow_ws.path().join(".turtles/cache/v1");
    for entry in fs::read_dir(&v1_slow).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("ndjson") {
            let body = fs::read_to_string(&p).unwrap();
            assert!(
                !body.contains("\"verdict\":\"timeout\""),
                "timeout verdicts must never be cached in .ndjson shards: {p:?}"
            );
        }
    }
    let slow_warm_files: Vec<_> = fs::read_dir(&v1_slow)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("warm-") && n.ends_with(".json"))
        })
        .collect();
    assert_eq!(
        slow_warm_files.len(),
        1,
        "partial warm-*.json v8 must be persisted for uncached timeout runs: {slow_warm_files:?}"
    );
    let slow_warm_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&slow_warm_files[0]).unwrap()).unwrap();
    assert_eq!(slow_warm_json["schema_version"], 8);
    assert!(
        slow_warm_json["viable_mutants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["uncached_transient"] == true)
    );
    let slow_rerun = turtles_bin()
        .current_dir(slow_ws.path())
        .args([
            "run",
            "--exclude-operators",
            "fn_value",
            "--min-timeout-ms",
            "500",
            "--output-dir",
            "target/out-slow-warm",
        ])
        .output()
        .unwrap();
    assert_eq!(slow_rerun.status.code(), Some(3));
    let slow_diag = parse_diagnostics(
        &slow_ws
            .path()
            .join("target/out-slow-warm/diagnostics.jsonl"),
    );
    let slow_summary = slow_diag
        .iter()
        .find_map(|rec| {
            let f = rec.get("fields")?;
            (f.get("stage").and_then(JsonValue::as_str) == Some("mutant_execution_completed"))
                .then_some(f)
        })
        .expect("missing mutant_execution_completed event in slow rerun diagnostics");
    assert_eq!(slow_summary["prune_rounds"], 0);
    assert_eq!(slow_summary["warm_fast_path"], true);
    assert_eq!(slow_summary["warm_partial_reuse"], true);

    // 4. Corrupt warm-*.json falls back cleanly with WARN at default verbosity and silent under `-q`.
    let cold = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--output-dir", "target/out-cold"])
        .output()
        .unwrap();
    assert_eq!(cold.status.code(), Some(0));

    let v1_dir = ws.path().join(".turtles/cache/v1");
    let warm_json = fs::read_dir(&v1_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("warm-") && n.ends_with(".json"))
        })
        .expect("warm-*.json must be persisted after clean cold run");

    // Default verbosity: WARN on stderr, clean exit 0, zero double-counting.
    fs::write(&warm_json, b"{\"truncated\":").unwrap();
    let corrupt_default = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--output-dir", "target/out-corrupt-default"])
        .output()
        .unwrap();
    assert_eq!(corrupt_default.status.code(), Some(0));
    assert!(corrupt_default.stdout.is_empty());
    let stderr_text = String::from_utf8_lossy(&corrupt_default.stderr);
    assert!(
        stderr_text.contains("WARN"),
        "expected WARN on default stderr during corrupt warm-index fallback: {stderr_text:?}"
    );
    let corrupt_diag = parse_diagnostics(
        &ws.path()
            .join("target/out-corrupt-default/diagnostics.jsonl"),
    );
    assert_eq!(
        sum_counter(&corrupt_diag, "cache.corrupt_line_discarded_total", None),
        1
    );

    // Quiet `-q`: strictly empty stderr and exit 0 on deeply nested JSON warm index.
    fs::write(
        &warm_json,
        format!("{}{}", "[".repeat(135), "]".repeat(135)),
    )
    .unwrap();
    let corrupt_quiet = turtles_bin()
        .current_dir(ws.path())
        .args(["-q", "run", "--output-dir", "target/out-corrupt-quiet"])
        .output()
        .unwrap();
    assert_eq!(corrupt_quiet.status.code(), Some(0));
    assert!(corrupt_quiet.stdout.is_empty());
    assert!(
        corrupt_quiet.stderr.is_empty(),
        "corrupt warm-index under -q must keep stderr empty: {:?}",
        String::from_utf8_lossy(&corrupt_quiet.stderr)
    );
}

#[test]
#[file_serial]
fn v1_06_concurrent_multiprocess_warm_runs_contend_safely_on_persistent_locks() {
    let ws = tempfile::tempdir().unwrap();
    seed_two_crate_workspace(ws.path(), false);
    let before = hash_target_repo_blake3(ws.path());

    let cold = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--output-dir", "target/out-seed"])
        .output()
        .unwrap();
    assert_eq!(cold.status.code(), Some(0));

    let ws_path = ws.path();
    let results: Vec<_> = thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|idx| {
                scope.spawn(move || {
                    let out_dir = format!("target/out-conc-{idx}");
                    let out = turtles_bin()
                        .current_dir(ws_path)
                        .args(["-v", "run", "--output-dir", &out_dir])
                        .output()
                        .expect("concurrent warm turtles run");
                    (idx, out_dir, out)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("join child runner thread"))
            .collect()
    });

    for (idx, out_dir, out) in results {
        assert_eq!(
            out.status.code(),
            Some(0),
            "concurrent warm run {idx} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        let diag = parse_diagnostics(&ws.path().join(&out_dir).join("diagnostics.jsonl"));
        assert_warm_fast_path_spans(&diag);
        assert_eq!(
            sum_counter(
                &diag,
                "turtles.cache.verdicts_total",
                Some(("result", "miss"))
            ),
            0
        );
    }
    assert_eq!(hash_target_repo_blake3(ws.path()), before);
}

#[test]
fn v1_06_locked_confined_scratch_reuse_pipeline_incremental_target_and_zero_residual_cleanup() {
    let base = tempfile::tempdir().unwrap();
    let ws_dir = base.path().join("ws");
    seed_two_crate_workspace(&ws_dir, false);
    let before = hash_target_repo_blake3(&ws_dir);
    let pool_dir = create_0700_dir(base.path(), "scratch-pool");
    let fallback_parent = base.path().join("ephemeral-fallback");
    fs::create_dir_all(&fallback_parent).unwrap();

    let resolved = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    let cancel = CancellationToken::new();
    let opts = PipelineOptions {
        scratch_reuse_dir: Some(pool_dir.clone()),
        scratch_parent_dir: Some(fallback_parent.clone()),
        ..PipelineOptions::default()
    };

    // 1. First live pipeline run creates slot and compiles into <scratch>/target/.
    let first_root = match prepare_and_prune_workspace_filtered(
        &ws_dir,
        &resolved,
        &opts,
        &WorkspaceRunFilter::default(),
        &cancel,
        None,
        None,
        None,
    )
    .unwrap()
    {
        turtles_cli::pipeline::PreparedWorkspaceOutcome::Ready(build) => {
            assert!(!build.scratch.is_reused());
            assert!(build.scratch.measure_target_bytes().unwrap() > 0);
            build.scratch.scratch_root().to_path_buf()
        }
        other => panic!("expected Ready build, got {other:?}"),
    };
    assert!(first_root.starts_with(&pool_dir));

    // 2. Second live pipeline run reuses the exact same confined scratch dir & warm target/.
    let second_root = match prepare_and_prune_workspace_filtered(
        &ws_dir,
        &resolved,
        &opts,
        &WorkspaceRunFilter::default(),
        &cancel,
        None,
        None,
        None,
    )
    .unwrap()
    {
        turtles_cli::pipeline::PreparedWorkspaceOutcome::Ready(build) => {
            assert!(build.scratch.is_reused());
            assert!(build.scratch.stats().disk_ratio() <= 1.0);
            build.scratch.scratch_root().to_path_buf()
        }
        other => panic!("expected Ready build, got {other:?}"),
    };
    assert_eq!(second_root, first_root);

    // 3. Lock contention falls back cleanly to ephemeral scratch; interrupted state recovers cleanly.
    let discovered = discover_workspace(&ws_dir, &DiscoverOptions::default()).unwrap();
    let reuse_opts = ScratchReuseOptions {
        pool_dir: pool_dir.clone(),
        wait_for_lock: false,
        max_dir_depth: 128,
        ephemeral_fallback_parent: Some(fallback_parent.clone()),
        sibling_assets: None,
        sibling_asset_caps: turtles_exec::SiblingAssetCaps::default(),
        max_pool_bytes: Some(turtles_exec::DEFAULT_SCRATCH_POOL_MAX_BYTES),
        excluded_workspace_dirs: Vec::new(),
    };
    let active_lease = prepare_reusable_scratch(&discovered, &reuse_opts, None).unwrap();
    assert!(active_lease.reused);

    let contended = prepare_reusable_scratch(&discovered, &reuse_opts, None).unwrap();
    assert_eq!(
        contended.fallback_reason,
        Some(ScratchReuseFallbackReason::LockContended)
    );
    drop(contended);
    assert_eq!(fs::read_dir(&fallback_parent).unwrap().count(), 0);

    // Dropping active_lease without mark_ready leaves slot in "preparing" -> next call recovers cleanly.
    drop(active_lease);
    let mut recovered = prepare_reusable_scratch(&discovered, &reuse_opts, None).unwrap();
    assert!(!recovered.reused);
    assert_eq!(
        recovered.fallback_reason,
        Some(ScratchReuseFallbackReason::InterruptedOrCorruptState)
    );
    recovered.scratch.mark_ready().unwrap();
    drop(recovered);

    // 4. Deterministic cleanup leaves zero residual scratch dirs or temp artifacts.
    let stats = cleanup_reusable_scratch_pool(&pool_dir, None).unwrap();
    assert_eq!(stats.remaining_scratch_dirs, 0);
    assert_eq!(stats.remaining_temp_artifacts, 0);
    assert_eq!(fs::read_dir(&pool_dir).unwrap().count(), 0);
    assert_eq!(hash_target_repo_blake3(&ws_dir), before);

    // 5. Symlinked cache_dir / pool_dir fails closed with exit 1 / ScratchMirror.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), ws_dir.join("sym_cache")).unwrap();
        let sym_out = turtles_bin()
            .current_dir(&ws_dir)
            .args(["-q", "run", "--cache-dir", "sym_cache"])
            .output()
            .unwrap();
        assert_eq!(sym_out.status.code(), Some(1));
        assert!(sym_out.stdout.is_empty());

        let sym_pool = base.path().join("sym_pool");
        symlink(outside.path(), &sym_pool).unwrap();
        let err = prepare_reusable_scratch(&discovered, &ScratchReuseOptions::new(&sym_pool), None)
            .unwrap_err();
        assert!(matches!(err, ExecError::ScratchMirror { .. }));
    }
}

#[test]
fn recovery_fallbacks_emit_scrubbed_warnings_and_observability_counters() {
    let base = tempfile::tempdir().unwrap();
    let ws_dir = base.path().join("ws");
    seed_two_crate_workspace(&ws_dir, false);
    let base_str = base.path().to_string_lossy().into_owned();

    // 1. Cold run populates warm-*.json; corrupting warm-*.json with deep JSON exercises warm-cache
    //    recovery fallback end-to-end and records scrubbed WARN + both depth-limit and corrupt counters.
    let cold = turtles_bin()
        .current_dir(&ws_dir)
        .args(["run", "--output-dir", "target/out-seed-rec"])
        .output()
        .unwrap();
    assert_eq!(cold.status.code(), Some(0));

    let v1_dir = ws_dir.join(".turtles/cache/v1");
    let warm_json = fs::read_dir(&v1_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("warm-") && n.ends_with(".json"))
        })
        .expect("warm-*.json after cold run");

    fs::write(
        &warm_json,
        format!("{}{}", "[".repeat(135), "]".repeat(135)),
    )
    .unwrap();

    let recovered = turtles_bin()
        .current_dir(&ws_dir)
        .args(["-v", "run", "--output-dir", "target/out-warm-rec"])
        .output()
        .unwrap();
    assert_eq!(
        recovered.status.code(),
        Some(0),
        "warm-cache recovery fallback stderr: {}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert!(recovered.stdout.is_empty());

    let stderr_text = String::from_utf8_lossy(&recovered.stderr);
    assert!(
        !stderr_text.contains(&base_str),
        "stderr leaked raw host temp path: {stderr_text}"
    );

    let diag_path = ws_dir.join("target/out-warm-rec/diagnostics.jsonl");
    let diag_raw = fs::read_to_string(&diag_path).unwrap();
    assert!(
        !diag_raw.contains(&base_str),
        "diagnostics.jsonl leaked raw host temp path"
    );
    let diag = parse_diagnostics(&diag_path);
    assert_eq!(
        sum_counter(&diag, "json.depth_limit.rejected_total", None),
        1
    );
    assert_eq!(
        sum_counter(&diag, "cache.corrupt_line_discarded_total", None),
        1
    );
    assert!(
        diag.iter().any(|rec| {
            rec.get("level").and_then(JsonValue::as_str) == Some("WARN")
                && rec.get("module").and_then(JsonValue::as_str) == Some("turtles_exec::warm_cache")
        }),
        "expected scrubbed WARN log from turtles_exec::warm_cache in diagnostics.jsonl"
    );

    // 2. Interrupted reusable scratch slot recovers cleanly with scrubbed WARN + exec.prepare_scratch span.
    let pool_dir = create_0700_dir(base.path(), "rec-pool");
    let resolved = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    let cancel = CancellationToken::new();
    let opts = PipelineOptions {
        scratch_reuse_dir: Some(pool_dir.clone()),
        ..PipelineOptions::default()
    };
    let discovered = discover_workspace(&ws_dir, &DiscoverOptions::default()).unwrap();
    let interrupted =
        prepare_reusable_scratch(&discovered, &ScratchReuseOptions::new(&pool_dir), None).unwrap();
    drop(interrupted);

    let telemetry_cfg = turtles_cli::TelemetryConfig {
        workspace_root: ws_dir.clone(),
        output_dir: turtles_model::WorkspaceRelPath::try_from("target/out-scratch-rec").unwrap(),
        deployment_env: turtles_cli::DeploymentEnvironment::Local,
        verbosity: clap_verbosity_flag::Verbosity::new(1, 0),
        enable_stderr: false,
    };
    let guard = turtles_cli::init_stage1_scoped(&telemetry_cfg).unwrap();
    let scratch_metrics = turtles_exec::ScratchMetrics::new(&guard.meter("turtles-exec"));
    let outcome = prepare_and_prune_workspace_filtered(
        &ws_dir,
        &resolved,
        &opts,
        &WorkspaceRunFilter::default(),
        &cancel,
        None,
        Some(&scratch_metrics),
        None,
    )
    .unwrap();
    match outcome {
        turtles_cli::pipeline::PreparedWorkspaceOutcome::Ready(build) => {
            assert!(!build.scratch.is_reused());
        }
        other => panic!("expected Ready outcome on interrupted scratch recovery, got {other:?}"),
    }
    guard.shutdown();

    let scratch_diag_path = ws_dir.join("target/out-scratch-rec/diagnostics.jsonl");
    let scratch_diag_raw = fs::read_to_string(&scratch_diag_path).unwrap();
    assert!(
        !scratch_diag_raw.contains(&base_str),
        "scratch recovery diagnostics.jsonl leaked raw host temp path"
    );
    let scratch_diag = parse_diagnostics(&scratch_diag_path);
    let spans = collect_spans(&scratch_diag);
    assert!(
        spans.contains("exec.prepare_scratch"),
        "expected exec.prepare_scratch span; got {spans:?}"
    );
    assert!(
        scratch_diag.iter().any(|rec| {
            rec.get("level").and_then(JsonValue::as_str) == Some("WARN")
                && rec.get("module").and_then(JsonValue::as_str)
                    == Some("turtles_exec::scratch_reuse")
        }),
        "expected scrubbed WARN log from turtles_exec::scratch_reuse in diagnostics.jsonl"
    );

    cleanup_reusable_scratch_pool(&pool_dir, None).unwrap();
}
