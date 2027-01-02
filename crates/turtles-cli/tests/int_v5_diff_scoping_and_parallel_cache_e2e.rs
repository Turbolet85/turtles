#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use common::{
    assert_clean_single_line_stderr, cargo_turtles_bin, hash_tree_blake3_excluding_outputs,
    parse_diagnostics_jsonl, try_create_escape_symlink, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_cli::pipeline::{
    PipelineOptions, PreparedWorkspaceOutcome, WorkspaceRunFilter,
    prepare_and_prune_workspace_filtered,
};
use turtles_exec::CancellationToken;
use turtles_model::{CliConfigOverrides, MAX_DIFF_BYTES, ResolvedRunConfig};
use turtles_rewrite::DiffScope;

fn count_spans_named(records: &[JsonValue], span_name: &str) -> usize {
    let mut count = 0usize;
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
                    if span.get("name").and_then(JsonValue::as_str) == Some(span_name) {
                        count += 1;
                    }
                }
            }
        }
    }
    count
}

fn sum_cache_counter(records: &[JsonValue], result: &str) -> u64 {
    common::sum_metric_counter(
        records,
        "turtles.cache.verdicts_total",
        Some(("result", result)),
    )
}

fn read_outcomes(path: &Path) -> Vec<JsonValue> {
    let raw = fs::read(path).expect("read outcomes.jsonl");
    turtles_report::read_outcomes_jsonl(raw.as_slice())
        .expect("parse v4 outcomes.jsonl")
        .into_iter()
        .map(|rec| serde_json::to_value(rec).expect("serialize expanded OutcomeRecord"))
        .collect()
}

fn fingerprints_by_file(outcomes: &[JsonValue]) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rec in outcomes {
        let file = rec
            .get("file")
            .and_then(JsonValue::as_str)
            .expect("outcome.file")
            .to_owned();
        let fp = rec
            .get("fingerprint")
            .and_then(JsonValue::as_str)
            .expect("outcome.fingerprint")
            .to_owned();
        map.entry(file).or_default().push(fp);
    }
    for fps in map.values_mut() {
        fps.sort();
    }
    map
}

fn seed_three_crate_workspace(root: &Path, break_untouched: bool) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/core_lib", "crates/consumer", "crates/untouched_broken"]
resolver = "2"
"#,
    );
    write_file(
        &root.join("crates/core_lib/Cargo.toml"),
        r#"[package]
name = "core_lib"
version = "0.1.0"
edition = "2024"
"#,
    );
    write_file(
        &root.join("crates/core_lib/src/lib.rs"),
        r#"pub fn compute(a: i32, b: i32) -> i32 {
    let sum = a + b;
    sum * 2
}

pub fn untouched_fn(x: i32) -> i32 {
    x + 1
}

#[cfg(test)]
mod tests {
    #[test]
    fn covers_untouched_fn() {
        assert_eq!(super::untouched_fn(4), 5);
        assert_eq!(super::untouched_fn(0), 1);
    }
}
"#,
    );
    write_file(
        &root.join("crates/consumer/Cargo.toml"),
        r#"[package]
name = "consumer"
version = "0.1.0"
edition = "2024"

[dependencies]
core_lib = { path = "../core_lib" }
"#,
    );
    write_file(
        &root.join("crates/consumer/src/lib.rs"),
        r#"pub fn double_sum(a: i32, b: i32) -> i32 {
    core_lib::compute(a, b)
}
"#,
    );
    write_file(
        &root.join("crates/consumer/tests/kills_core.rs"),
        r#"#[test]
fn kills_core_compute_mutants() {
    assert_eq!(core_lib::compute(2, 3), 10);
    assert_eq!(core_lib::compute(4, 1), 10);
    assert_eq!(consumer::double_sum(3, 2), 10);
}
"#,
    );
    write_file(
        &root.join("crates/untouched_broken/Cargo.toml"),
        r#"[package]
name = "untouched_broken"
version = "0.1.0"
edition = "2024"
"#,
    );
    let untouched_src = if break_untouched {
        "pub fn broken( { this is not valid rust syntax !!!\n"
    } else {
        "pub fn healthy(x: i32) -> i32 { x + 3 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn covers_healthy() {\n        assert_eq!(super::healthy(2), 5);\n        assert_eq!(super::healthy(0), 3);\n    }\n}\n"
    };
    write_file(
        &root.join("crates/untouched_broken/src/lib.rs"),
        untouched_src,
    );
}

fn generate_lockfile_offline(root: &Path) {
    let status = Command::new(env!("CARGO"))
        .current_dir(root)
        .args(["generate-lockfile", "--offline"])
        .status()
        .expect("run cargo generate-lockfile --offline");
    assert!(status.success(), "cargo generate-lockfile --offline failed");
}

#[test]
fn v5_04_unscoped_in_diff_narrows_surgically_preserves_reverse_reach_and_locked_parity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path();
    seed_three_crate_workspace(ws, true);
    generate_lockfile_offline(ws);
    let diff = "\
diff --git a/crates/core_lib/src/lib.rs b/crates/core_lib/src/lib.rs
--- a/crates/core_lib/src/lib.rs
+++ b/crates/core_lib/src/lib.rs
@@ -1,3 +1,3 @@
 pub fn compute(a: i32, b: i32) -> i32 {
-    let sum = a - b;
+    let sum = a + b;
     sum * 2
";
    write_file(&ws.join("change.diff"), diff);
    let before = hash_tree_blake3_excluding_outputs(ws);

    // Scratch manifest check: only core_lib receives __turtles_runtime; consumer & untouched_broken stay untouched.
    let parsed_diff = DiffScope::parse_reader(diff.as_bytes()).expect("parse diff");
    let resolved = ResolvedRunConfig::resolve(
        None,
        &CliConfigOverrides {
            locked: Some(true),
            output_dir: Some(
                turtles_model::WorkspaceRelPath::try_from("target/turtles/inspect").unwrap(),
            ),
            ..CliConfigOverrides::default()
        },
    )
    .expect("resolve config");
    let PreparedWorkspaceOutcome::Ready(prepared) = prepare_and_prune_workspace_filtered(
        ws,
        &resolved,
        &PipelineOptions::default(),
        &WorkspaceRunFilter {
            diff_scope: Some(parsed_diff),
            diff_source: Some("change.diff".to_owned()),
            equivalents: None,
        },
        &CancellationToken::new(),
        None,
        None,
        None,
    )
    .expect("surgical prepare_and_prune_workspace_filtered") else {
        panic!("expected Ready");
    };
    let scratch_ws = prepared.scratch.workspace_root();
    assert!(
        fs::read_to_string(scratch_ws.join("crates/core_lib/Cargo.toml"))
            .unwrap()
            .contains("__turtles_runtime")
    );
    assert!(
        !fs::read_to_string(scratch_ws.join("crates/consumer/Cargo.toml"))
            .unwrap()
            .contains("__turtles_runtime")
    );
    assert!(
        !fs::read_to_string(scratch_ws.join("crates/untouched_broken/Cargo.toml"))
            .unwrap()
            .contains("__turtles_runtime")
    );
    drop(prepared);

    // Run via `turtles` with `--in-diff change.diff --locked --offline` (via default offline).
    let run_turtles = turtles_bin()
        .current_dir(ws)
        .args([
            "run",
            "--in-diff",
            "change.diff",
            "--locked",
            "--output-dir",
            "target/turtles/diff_turtles",
        ])
        .output()
        .expect("run turtles");
    assert_eq!(
        run_turtles.status.code(),
        Some(0),
        "surgical --in-diff failed: stderr={:?}",
        String::from_utf8_lossy(&run_turtles.stderr)
    );
    assert!(run_turtles.stdout.is_empty());
    assert_eq!(hash_tree_blake3_excluding_outputs(ws), before);

    // Run via `cargo-turtles` with identical scope -> succeeds and hits cache.
    let run_cargo = cargo_turtles_bin()
        .current_dir(ws)
        .args([
            "turtles",
            "run",
            "--in-diff",
            "change.diff",
            "--locked",
            "--output-dir",
            "target/turtles/diff_cargo",
        ])
        .output()
        .expect("run cargo-turtles");
    assert_eq!(
        run_cargo.status.code(),
        Some(0),
        "cargo-turtles surgical --in-diff failed: stderr={:?}",
        String::from_utf8_lossy(&run_cargo.stderr)
    );
    assert!(run_cargo.stdout.is_empty());

    let diff_outcomes = read_outcomes(&ws.join("target/turtles/diff_turtles/outcomes.jsonl"));
    assert!(!diff_outcomes.is_empty());
    for rec in &diff_outcomes {
        assert_eq!(
            rec.get("file").and_then(JsonValue::as_str),
            Some("crates/core_lib/src/lib.rs")
        );
        assert_ne!(
            rec.get("verdict").and_then(JsonValue::as_str),
            Some("no_coverage"),
            "reverse-dependent consumer test must kill core_lib mutants without false no_coverage"
        );
    }

    // Explicit `-p core_lib --test-package consumer` produces identical per-file fingerprints.
    let explicit = turtles_bin()
        .current_dir(ws)
        .args([
            "run",
            "-p",
            "core_lib",
            "--test-package",
            "consumer",
            "--in-diff",
            "change.diff",
            "--output-dir",
            "target/turtles/explicit",
        ])
        .output()
        .expect("run explicit");
    assert_eq!(
        explicit.status.code(),
        Some(0),
        "explicit run failed: stderr={:?}",
        String::from_utf8_lossy(&explicit.stderr)
    );
    let explicit_outcomes = read_outcomes(&ws.join("target/turtles/explicit/outcomes.jsonl"));
    assert_eq!(
        fingerprints_by_file(&diff_outcomes),
        fingerprints_by_file(&explicit_outcomes)
    );

    // --list / --dry-run preview parity and zero-write pre-flight.
    let preview_out = turtles_bin()
        .current_dir(ws)
        .args([
            "run",
            "--in-diff",
            "change.diff",
            "--list",
            "--format",
            "json",
            "--output-dir",
            "target/turtles/preview_zero_write",
        ])
        .output()
        .expect("run --list");
    assert_eq!(preview_out.status.code(), Some(0));
    assert!(!ws.join("target/turtles/preview_zero_write").exists());
    let preview: JsonValue = serde_json::from_slice(&preview_out.stdout).expect("preview json");
    let in_scope = preview
        .get("in_scope_files")
        .and_then(JsonValue::as_array)
        .expect("in_scope_files");
    assert_eq!(
        in_scope.len(),
        1,
        "preview must narrow in_scope_files to core_lib only: {in_scope:?}"
    );
    assert_eq!(in_scope[0].as_str(), Some("crates/core_lib/src/lib.rs"));
    assert!(preview.get("skips_by_file").is_some());
}

#[test]
fn v5_04_deletion_hunk_nested_manifest_precedence_and_empty_diff_warning() {
    let dir = tempfile::tempdir().expect("tempdir");
    let enclosing = dir.path().join("repo");
    let nested = enclosing.join("subws");
    seed_three_crate_workspace(&nested, true);

    // PR #9 deletion-only hunk inside core_lib with nested --manifest-path.
    let del_diff = "\
diff --git a/crates/core_lib/src/lib.rs b/crates/core_lib/src/lib.rs
--- a/crates/core_lib/src/lib.rs
+++ b/crates/core_lib/src/lib.rs
@@ -1,4 +1,3 @@
 pub fn compute(a: i32, b: i32) -> i32 {
-    // removed guard
     let sum = a + b;
     sum * 2
";
    write_file(&nested.join("del.diff"), del_diff);
    let del_out = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "run",
            "--manifest-path",
            "subws/Cargo.toml",
            "--in-diff",
            "del.diff",
            "--output-dir",
            "target/turtles/nested_del",
        ])
        .output()
        .expect("nested deletion hunk run");
    assert_eq!(
        del_out.status.code(),
        Some(0),
        "nested deletion-hunk run failed: stderr={:?}",
        String::from_utf8_lossy(&del_out.stderr)
    );
    let del_outcomes = read_outcomes(&enclosing.join("target/turtles/nested_del/outcomes.jsonl"));
    assert!(
        !del_outcomes.is_empty(),
        "PR #9 deletion hunk must select adjacent core_lib mutants"
    );

    // Empty / non-matching diff: zero writes on --list and sanitized warning on stderr.
    let docs_diff = "\
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1 @@
-old
+new
";
    write_file(&nested.join("docs.diff"), docs_diff);
    let docs_preview = turtles_bin()
        .current_dir(&nested)
        .args([
            "run",
            "--in-diff",
            "docs.diff",
            "--dry-run",
            "--output-dir",
            "target/turtles/docs_zero_write",
        ])
        .output()
        .expect("docs preview");
    assert_eq!(docs_preview.status.code(), Some(0));
    assert!(!nested.join("target/turtles/docs_zero_write").exists());
    let warn_stderr = String::from_utf8_lossy(&docs_preview.stderr);
    assert!(warn_stderr.contains("matched zero target workspace files"));
    assert_clean_single_line_stderr(&docs_preview.stderr);

    // Clean 3-crate workspace: verify `.turtles.toml` `packages` and `--test-workspace` precedence.
    let clean = dir.path().join("clean");
    seed_three_crate_workspace(&clean, false);
    write_file(
        &clean.join(".turtles.toml"),
        "schema_version = 1\npackages = [\"core_lib\"]\n",
    );
    let core_diff = "\
diff --git a/crates/core_lib/src/lib.rs b/crates/core_lib/src/lib.rs
--- a/crates/core_lib/src/lib.rs
+++ b/crates/core_lib/src/lib.rs
@@ -1,2 +1,2 @@
 pub fn compute(a: i32, b: i32) -> i32 {
-    let sum = a - b;
+    let sum = a + b;
";
    write_file(&clean.join("core.diff"), core_diff);
    let tw_out = cargo_turtles_bin()
        .current_dir(&clean)
        .args([
            "turtles",
            "run",
            "--in-diff",
            "core.diff",
            "--test-workspace",
            "--output-dir",
            "target/turtles/tw_override",
        ])
        .output()
        .expect("test-workspace override");
    assert_eq!(
        tw_out.status.code(),
        Some(0),
        "test-workspace override failed: stderr={:?}",
        String::from_utf8_lossy(&tw_out.stderr)
    );
    let tw_outcomes = read_outcomes(&clean.join("target/turtles/tw_override/outcomes.jsonl"));
    assert!(!tw_outcomes.is_empty());
    assert!(
        tw_outcomes
            .iter()
            .all(|r| r.get("verdict").and_then(JsonValue::as_str) != Some("no_coverage"))
    );
}

#[test]
fn v5_04_pre_init_rejects_symlink_traversal_and_oversized_diff_entries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().join("ws");
    seed_three_crate_workspace(&ws, true);
    let outside = dir.path().join("outside_secret.rs");
    write_file(&outside, "pub fn secret() {}\n");

    // 1. Symlinked file in untouched crate referenced by diff -> rejected pre-init exit 1.
    let link_target = ws.join("crates/untouched_broken/src/link.rs");
    if try_create_escape_symlink(&outside, &link_target) {
        let sym_diff = "\
diff --git a/crates/core_lib/src/lib.rs b/crates/core_lib/src/lib.rs
--- a/crates/core_lib/src/lib.rs
+++ b/crates/core_lib/src/lib.rs
@@ -1,2 +1,2 @@
 pub fn compute(a: i32, b: i32) -> i32 {
-    let sum = a - b;
+    let sum = a + b;
diff --git a/crates/untouched_broken/src/link.rs b/crates/untouched_broken/src/link.rs
--- a/crates/untouched_broken/src/link.rs
+++ b/crates/untouched_broken/src/link.rs
@@ -1 +1 @@
-pub fn a() {}
+pub fn b() {}
";
        write_file(&ws.join("sym.diff"), sym_diff);
        let out = turtles_bin()
            .current_dir(&ws)
            .args([
                "run",
                "--in-diff",
                "sym.diff",
                "--output-dir",
                "target/turtles/sym_reject",
            ])
            .output()
            .expect("symlink diff reject");
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(!ws.join("target/turtles/sym_reject").exists());
        assert_clean_single_line_stderr(&out.stderr);
    }

    // 2. Traversal path rejected pre-init exit 1 with zero disk writes.
    let trav_diff = "\
diff --git a/../escape.rs b/../escape.rs
--- a/../escape.rs
+++ b/../escape.rs
@@ -1 +1 @@
-x
+y
";
    write_file(&ws.join("trav.diff"), trav_diff);
    let trav_out = turtles_bin()
        .current_dir(&ws)
        .args([
            "run",
            "--in-diff",
            "trav.diff",
            "--output-dir",
            "target/turtles/trav_reject",
        ])
        .output()
        .expect("traversal diff reject");
    assert_eq!(trav_out.status.code(), Some(1));
    assert!(trav_out.stdout.is_empty());
    assert!(!ws.join("target/turtles/trav_reject").exists());
    assert_clean_single_line_stderr(&trav_out.stderr);

    // 3. Oversized diff stream rejected pre-init exit 1 with zero disk writes.
    let big = vec![b'x'; MAX_DIFF_BYTES + 16];
    let big_out = turtles_bin()
        .current_dir(&ws)
        .args([
            "run",
            "--in-diff",
            "-",
            "--output-dir",
            "target/turtles/big_reject",
        ])
        .write_stdin(big)
        .output()
        .expect("oversized diff reject");
    assert_eq!(big_out.status.code(), Some(1));
    assert!(big_out.stdout.is_empty());
    assert!(!ws.join("target/turtles/big_reject").exists());
    assert_clean_single_line_stderr(&big_out.stderr);
}

#[test]
fn v5_05_parallel_source_snapshot_jobs_parity_and_single_pass_warm_miss() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path();
    seed_three_crate_workspace(ws, false);
    let before = hash_tree_blake3_excluding_outputs(ws);

    // 1. Cold run with -j 1.
    let j1 = turtles_bin()
        .current_dir(ws)
        .args(["run", "-j", "1", "--output-dir", "target/turtles/j1"])
        .output()
        .expect("run -j 1");
    assert_eq!(
        j1.status.code(),
        Some(0),
        "j1 failed: stderr={:?}",
        String::from_utf8_lossy(&j1.stderr)
    );
    let j1_diag = parse_diagnostics_jsonl(&ws.join("target/turtles/j1/diagnostics.jsonl"));
    assert_eq!(count_spans_named(&j1_diag, "cache.source_snapshot"), 1);

    // 2. Warm run with -j 4 hits 100% of cached verdicts (bit-identical cache keys).
    let j4 = cargo_turtles_bin()
        .current_dir(ws)
        .args([
            "turtles",
            "run",
            "-j",
            "4",
            "--output-dir",
            "target/turtles/j4",
        ])
        .output()
        .expect("run -j 4");
    assert_eq!(
        j4.status.code(),
        Some(0),
        "j4 failed: stderr={:?}",
        String::from_utf8_lossy(&j4.stderr)
    );
    let j4_diag = parse_diagnostics_jsonl(&ws.join("target/turtles/j4/diagnostics.jsonl"));
    assert_eq!(sum_cache_counter(&j4_diag, "miss"), 0);
    assert!(sum_cache_counter(&j4_diag, "hit") >= 1);
    assert_eq!(hash_tree_blake3_excluding_outputs(ws), before);

    // 3. Edit source -> warm probe misses and forwards verified snapshot to live run (1 span).
    write_file(
        &ws.join("crates/core_lib/src/lib.rs"),
        r#"pub fn compute(a: i32, b: i32) -> i32 {
    let total = a + b;
    total * 2
}

pub fn untouched_fn(x: i32) -> i32 {
    x + 1
}

#[cfg(test)]
mod tests {
    #[test]
    fn covers_untouched_fn() {
        assert_eq!(super::untouched_fn(4), 5);
        assert_eq!(super::untouched_fn(0), 1);
    }
}
"#,
    );
    let after_edit = hash_tree_blake3_excluding_outputs(ws);
    let miss = turtles_bin()
        .current_dir(ws)
        .args(["run", "-j", "4", "--output-dir", "target/turtles/miss"])
        .output()
        .expect("run after edit");
    assert_eq!(
        miss.status.code(),
        Some(0),
        "miss run failed: stderr={:?}",
        String::from_utf8_lossy(&miss.stderr)
    );
    assert!(miss.stdout.is_empty());
    assert_eq!(hash_tree_blake3_excluding_outputs(ws), after_edit);
    let miss_diag = parse_diagnostics_jsonl(&ws.join("target/turtles/miss/diagnostics.jsonl"));
    assert_eq!(
        count_spans_named(&miss_diag, "cache.source_snapshot"),
        1,
        "warm-probe miss must hash workspace sources at most once"
    );
    assert!(sum_cache_counter(&miss_diag, "miss") >= 1);
}
