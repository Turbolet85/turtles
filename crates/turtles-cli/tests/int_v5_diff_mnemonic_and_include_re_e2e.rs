#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;

use common::{
    build_git_stripped_path, cargo_turtles_bin, parse_diagnostics_jsonl, snapshot_tree_blake3,
    turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{DryRunPreview, PreviewExclusionReason, RunReport, WorkspaceRelPath};
use turtles_report::read_report_json;

fn seed_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[package]\nname = \"demo_v5\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("src/lib.rs"),
        "\
pub mod a;
pub fn core_add(x: i32, y: i32) -> i32 {
    x + y
}
pub fn core_skip(x: i32, y: i32) -> i32 {
    x - y
}
pub fn other_mul(x: i32, y: i32) -> i32 {
    x * y
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn covers_all() {
        assert_eq!(core_add(2, 3), 5);
        assert_eq!(core_skip(5, 3), 2);
        assert_eq!(other_mul(2, 3), 6);
        assert_eq!(a::nested_add(1, 2), 3);
    }
}
",
    );
    write_file(
        &root.join("src/a/mod.rs"),
        "pub fn nested_add(x: i32, y: i32) -> i32 {\n    x + y\n}\n",
    );
}

fn read_report(path: &Path) -> RunReport {
    read_report_json(fs::File::open(path).expect("open report.json")).expect("parse report.json")
}

fn assert_no_ansi_or_osc(text: &str) {
    assert!(!text.contains('\x1b'), "unexpected ANSI escape: {text:?}");
    assert!(!text.contains('\x07'), "unexpected OSC BEL: {text:?}");
}

fn collect_include_re_metric_and_check_clean(diag_path: &Path, forbidden: &[&str]) -> u64 {
    let records = parse_diagnostics_jsonl(diag_path);
    let mut found = 0u64;

    fn walk(val: &JsonValue, forbidden: &[&str], in_skips: bool, found: &mut u64) {
        match val {
            JsonValue::Object(map) => {
                let is_skips = in_skips
                    || map
                        .get("name")
                        .and_then(JsonValue::as_str)
                        .is_some_and(|n| n == "turtles.rewrite.skips_total");
                if let Some(attrs) = map.get("attributes").and_then(JsonValue::as_array) {
                    for attr in attrs {
                        let key = attr.get("key").and_then(JsonValue::as_str).unwrap_or("");
                        if let Some(s) = attr
                            .get("value")
                            .and_then(|v| v.get("stringValue"))
                            .and_then(JsonValue::as_str)
                        {
                            for bad in forbidden {
                                assert!(
                                    !s.contains(bad),
                                    "raw pattern {bad:?} leaked in metric attribute {key}={s:?}"
                                );
                            }
                            if is_skips && key == "category" && s == "include_re" {
                                let count = map
                                    .get("asInt")
                                    .and_then(|v| {
                                        v.as_u64()
                                            .or_else(|| v.as_str().and_then(|t| t.parse().ok()))
                                    })
                                    .unwrap_or(0);
                                *found += count;
                            }
                        }
                    }
                }
                for child in map.values() {
                    walk(child, forbidden, is_skips, found);
                }
            }
            JsonValue::Array(items) => {
                for item in items {
                    walk(item, forbidden, in_skips, found);
                }
            }
            _ => {}
        }
    }

    for rec in &records {
        walk(rec, forbidden, false, &mut found);
    }
    let raw = fs::read_to_string(diag_path).expect("read diagnostics.jsonl");
    for bad in forbidden {
        assert!(
            !raw.contains(bad),
            "raw pattern {bad:?} leaked into diagnostics.jsonl"
        );
    }
    found
}

#[test]
fn v5_03_mnemonic_prefixes_match_without_git_and_preserve_nested_dirs() {
    let ws = tempfile::tempdir().unwrap();
    seed_workspace(ws.path());
    let clean_bin = tempfile::tempdir().unwrap();
    let gitless_path = build_git_stripped_path(clean_bin.path());

    let pairs = [
        ("a/", "b/"),
        ("c/", "w/"),
        ("i/", "w/"),
        ("o/", "i/"),
        ("c/", "o/"),
        ("a/", "a/"),
    ];
    let mut baseline_fps: Option<Vec<String>> = None;

    for (idx, (lhs, rhs)) in pairs.iter().enumerate() {
        let diff = format!(
            "diff --git {lhs}src/a/mod.rs {rhs}src/a/mod.rs\n\
index 1111111..2222222 100644\n\
--- {lhs}src/a/mod.rs\n\
+++ {rhs}src/a/mod.rs\n\
@@ -1,3 +1,3 @@\n"
        ) + " pub fn nested_add(x: i32, y: i32) -> i32 {\n"
            + "-    x - y\n"
            + "+    x + y\n"
            + " }\n";
        let diff_rel = format!("patches/p{idx}.diff");
        write_file(&ws.path().join(&diff_rel), &diff);

        let before = snapshot_tree_blake3(ws.path());
        let mut cmd = if idx % 2 == 0 {
            let mut c = turtles_bin();
            c.args([
                "run",
                "--dry-run",
                "--format",
                "json",
                "--in-diff",
                &diff_rel,
            ]);
            c
        } else {
            let mut c = cargo_turtles_bin();
            c.args(["turtles", "run", "--list", "--format", "json", "--in-diff"]);
            c.arg("-");
            c.write_stdin(diff.as_bytes());
            c
        };
        let out = cmd
            .current_dir(ws.path())
            .env("PATH", &gitless_path)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "pair {lhs}->{rhs} failed");
        assert!(out.stderr.is_empty());
        assert_eq!(snapshot_tree_blake3(ws.path()), before);

        let preview: DryRunPreview = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            preview.in_scope_files,
            vec![WorkspaceRelPath::try_from("src/a/mod.rs").unwrap()]
        );
        assert!(!preview.candidate_mutants.is_empty());
        let fps: Vec<String> = preview
            .candidate_mutants
            .iter()
            .map(|c| c.fingerprint.as_str().to_owned())
            .collect();
        if let Some(ref expected) = baseline_fps {
            assert_eq!(&fps, expected, "mismatch for mnemonic pair {lhs}->{rhs}");
        } else {
            baseline_fps = Some(fps);
        }
    }

    // Fail-closed rejection on traversal, absolute, empty-remainder, and control-char diffs.
    let bad_diffs = [
        "diff --git i/src/lib.rs w/../escape.rs\n",
        "--- c/src/lib.rs\n+++ o//etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
        "--- i/src/lib.rs\n+++ w/\n@@ -1 +1 @@\n-a\n+b\n",
        "--- a/src/lib.rs\n+++ w/src/lib.rs\x1b[31m\n@@ -1 +1 @@\n-a\n+b\n",
    ];
    for bad in bad_diffs {
        let out = turtles_bin()
            .current_dir(ws.path())
            .env("PATH", &gitless_path)
            .args(["run", "--dry-run", "--in-diff", "-"])
            .write_stdin(bad.as_bytes())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_no_ansi_or_osc(&String::from_utf8_lossy(&out.stderr));
        assert!(!ws.path().join("target").exists());
        assert!(!ws.path().join(".turtles").exists());
    }
}

#[test]
fn v5_03_zero_match_diff_warns_live_and_preview_without_stdout_or_writes() {
    let ws = tempfile::tempdir().unwrap();
    seed_workspace(ws.path());
    let clean_bin = tempfile::tempdir().unwrap();
    let gitless_path = build_git_stripped_path(clean_bin.path());

    let unmatched = "\
diff --git i/docs/readme.md w/docs/readme.md
--- i/docs/readme.md
+++ w/docs/readme.md
@@ -1 +1 @@
-old
+new
";
    let diff_rel = "patches/unmatched.diff";
    write_file(&ws.path().join(diff_rel), unmatched);
    let before = snapshot_tree_blake3(ws.path());

    // Preview --list and --dry-run emit sanitized warning on stderr, zero disk writes, zero stdout contamination.
    for (bin, args) in [
        (
            "turtles",
            vec![
                "run",
                "--dry-run",
                "--format",
                "json",
                "--in-diff",
                diff_rel,
            ],
        ),
        (
            "cargo-turtles",
            vec!["turtles", "run", "--list", "--in-diff", diff_rel],
        ),
    ] {
        let out = if bin == "turtles" {
            turtles_bin()
        } else {
            cargo_turtles_bin()
        }
        .current_dir(ws.path())
        .env("PATH", &gitless_path)
        .args(args)
        .output()
        .unwrap();
        assert_eq!(out.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_no_ansi_or_osc(&stderr);
        assert!(
            stderr.contains("matched zero target workspace files"),
            "missing zero-match preview warning on stderr: {stderr:?}"
        );
        assert!(!stderr.contains(&ws.path().display().to_string()));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.contains("matched zero target workspace files"));
        assert_eq!(snapshot_tree_blake3(ws.path()), before);
    }

    // Suppressed under -qq in preview mode.
    let quiet_preview = turtles_bin()
        .current_dir(ws.path())
        .env("PATH", &gitless_path)
        .args(["-qq", "run", "--dry-run", "--in-diff", diff_rel])
        .output()
        .unwrap();
    assert_eq!(quiet_preview.status.code(), Some(0));
    assert!(quiet_preview.stderr.is_empty());
    assert_eq!(snapshot_tree_blake3(ws.path()), before);

    // Live run emits WARN on stderr + diagnostics.jsonl, exit 0, zero stdout contamination.
    let live = turtles_bin()
        .current_dir(ws.path())
        .env("PATH", &gitless_path)
        .args(["run", "--in-diff", diff_rel, "--output-dir", "out/zero"])
        .output()
        .unwrap();
    assert_eq!(live.status.code(), Some(0));
    assert!(live.stdout.is_empty());
    let live_stderr = String::from_utf8_lossy(&live.stderr);
    assert_no_ansi_or_osc(&live_stderr);
    assert!(
        live_stderr.contains("matched zero target workspace files"),
        "missing zero-match live warning: {live_stderr:?}"
    );
    let diag = ws.path().join("out/zero/diagnostics.jsonl");
    let records = parse_diagnostics_jsonl(&diag);
    assert!(records.iter().any(|rec| {
        rec.get("fields")
            .and_then(|f| f.get("stage"))
            .and_then(JsonValue::as_str)
            == Some("diff_scope_zero_intersection")
            && rec.get("level").and_then(JsonValue::as_str) == Some("WARN")
    }));

    // Live run under -qq suppresses stderr warning and filters WARN from diagnostics.jsonl.
    let live_quiet = turtles_bin()
        .current_dir(ws.path())
        .env("PATH", &gitless_path)
        .args([
            "-qq",
            "run",
            "--in-diff",
            diff_rel,
            "--output-dir",
            "out/zero_quiet",
        ])
        .output()
        .unwrap();
    assert_eq!(live_quiet.status.code(), Some(0));
    assert!(live_quiet.stderr.is_empty());
    assert!(live_quiet.stdout.is_empty());
    let q_records = parse_diagnostics_jsonl(&ws.path().join("out/zero_quiet/diagnostics.jsonl"));
    assert!(!q_records.iter().any(|rec| {
        rec.get("fields")
            .and_then(|f| f.get("stage"))
            .and_then(JsonValue::as_str)
            == Some("diff_scope_zero_intersection")
    }));
}

#[test]
fn v5_04_include_re_precedence_composition_preview_and_pre_init_rejections() {
    let ws = tempfile::tempdir().unwrap();
    seed_workspace(ws.path());
    write_file(
        &ws.path().join(".turtles.toml"),
        "schema_version = 1\ninclude_re = [\"^demo_v5::other_\"]\n",
    );

    // Config-only include_re selects only `other_mul`.
    let before = snapshot_tree_blake3(ws.path());
    let cfg_out = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--dry-run", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(cfg_out.status.code(), Some(0));
    assert_eq!(snapshot_tree_blake3(ws.path()), before);
    let cfg_preview: DryRunPreview = serde_json::from_slice(&cfg_out.stdout).unwrap();
    assert!(!cfg_preview.candidate_mutants.is_empty());
    assert!(
        cfg_preview
            .candidate_mutants
            .iter()
            .all(|m| m.enclosing_item_path == "other_mul")
    );
    assert!(cfg_preview.user_exclusions.include_re_sites_excluded > 0);
    assert!(
        cfg_preview
            .excluded_sites
            .iter()
            .any(|s| s.reason == PreviewExclusionReason::IncludeRe)
    );

    // CLI --include-re overrides config and composes with --exclude-re and mnemonic --in-diff.
    let diff = "\
diff --git c/src/lib.rs w/src/lib.rs
--- c/src/lib.rs
+++ w/src/lib.rs
@@ -1,10 +1,10 @@
 pub mod a;
 pub fn core_add(x: i32, y: i32) -> i32 {
-    x - y
+    x + y
 }
 pub fn core_skip(x: i32, y: i32) -> i32 {
-    x + y
+    x - y
 }
 pub fn other_mul(x: i32, y: i32) -> i32 {
-    x / y
+    x * y
 }
";
    let cli_out = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--dry-run",
            "--format",
            "json",
            "--in-diff",
            "-",
            "--include-re",
            "^demo_v5::core_",
            "--exclude-re",
            "core_skip$",
        ])
        .write_stdin(diff.as_bytes())
        .output()
        .unwrap();
    assert_eq!(cli_out.status.code(), Some(0));
    let cli_preview: DryRunPreview = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert!(!cli_preview.candidate_mutants.is_empty());
    assert!(
        cli_preview
            .candidate_mutants
            .iter()
            .all(|m| m.enclosing_item_path == "core_add")
    );
    assert!(cli_preview.user_exclusions.include_re_sites_excluded > 0);
    assert!(cli_preview.user_exclusions.regex_sites_excluded > 0);
    assert!(
        cli_preview
            .excluded_sites
            .iter()
            .any(|s| s.reason == PreviewExclusionReason::IncludeRe)
    );
    assert!(
        cli_preview
            .excluded_sites
            .iter()
            .any(|s| s.reason == PreviewExclusionReason::ExcludeRe)
    );

    // Pre-init rejection for malformed/oversized --include-re leaves zero disk artifacts.
    let oversized = "a".repeat(turtles_model::MAX_PATTERN_BYTES + 1);
    for bad in ["", "[unclosed", "a\x1b[31mb", oversized.as_str()] {
        let out = turtles_bin()
            .current_dir(ws.path())
            .args(["run", "--include-re", bad])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_no_ansi_or_osc(&String::from_utf8_lossy(&out.stderr));
        assert!(!ws.path().join("target").exists());
        assert!(!ws.path().join(".turtles").exists());
    }
}

#[test]
fn v5_04_include_re_live_telemetry_cache_isolation_and_shard_merge() {
    let ws = tempfile::tempdir().unwrap();
    seed_workspace(ws.path());

    // Live run with --include-re verifies report, closed-enum telemetry, and zero pattern leak.
    let inc_pat = "^demo_v5::core_add$";
    let run1 = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--include-re",
            inc_pat,
            "--output-dir",
            "out/inc_core",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(run1.status.code(), Some(0));
    let stdout1 = String::from_utf8_lossy(&run1.stdout);
    assert!(stdout1.contains("include_re=[^demo_v5::core_add$]"));
    assert!(stdout1.contains("include_re_sites="));

    let rep1 = read_report(&ws.path().join("out/inc_core/report.json"));
    assert_eq!(rep1.scope.include_re.len(), 1);
    assert_eq!(rep1.scope.include_re[0].as_str(), inc_pat);
    assert!(rep1.user_exclusions.include_re_sites_excluded > 0);
    let metric_count = collect_include_re_metric_and_check_clean(
        &ws.path().join("out/inc_core/diagnostics.jsonl"),
        &[inc_pat, "core_add"],
    );
    assert_eq!(metric_count, rep1.user_exclusions.include_re_sites_excluded);

    // Distinct --include-re produces a separate cache/warm scope cleanly.
    let alt_pat = "^demo_v5::other_mul$";
    let run2 = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "--include-re",
            alt_pat,
            "--output-dir",
            "out/inc_other",
        ])
        .output()
        .unwrap();
    assert_eq!(run2.status.code(), Some(0));
    let rep2 = read_report(&ws.path().join("out/inc_other/report.json"));
    assert_eq!(rep2.scope.include_re[0].as_str(), alt_pat);
    assert!(rep2.verdicts.caught > 0);
    assert_ne!(rep1.verdicts.caught, 0);

    // Sharded merge: matching scope.include_re succeeds; mismatched scope.include_re aborts with zero output.
    for (idx, out_dir) in [("1/2", "out/s1"), ("2/2", "out/s2")] {
        let out = turtles_bin()
            .current_dir(ws.path())
            .args([
                "run",
                "--include-re",
                inc_pat,
                "--shard",
                idx,
                "--output-dir",
                out_dir,
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
    }
    let alt_s2 = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--include-re",
            alt_pat,
            "--shard",
            "2/2",
            "--output-dir",
            "out/s2_alt",
        ])
        .output()
        .unwrap();
    assert_eq!(alt_s2.status.code(), Some(0));

    let merge_ok = turtles_bin()
        .current_dir(ws.path())
        .args([
            "merge",
            "--input",
            "out/s1",
            "--input",
            "out/s2",
            "--output-dir",
            "out/merged_ok",
        ])
        .output()
        .unwrap();
    assert_eq!(merge_ok.status.code(), Some(0));
    let merged = read_report(&ws.path().join("out/merged_ok/report.json"));
    assert_eq!(merged.scope.include_re[0].as_str(), inc_pat);
    assert_eq!(
        merged.user_exclusions.include_re_sites_excluded,
        rep1.user_exclusions.include_re_sites_excluded
    );

    let merge_bad = turtles_bin()
        .current_dir(ws.path())
        .args([
            "merge",
            "--input",
            "out/s1",
            "--input",
            "out/s2_alt",
            "--output-dir",
            "out/merged_bad",
        ])
        .output()
        .unwrap();
    assert_eq!(merge_bad.status.code(), Some(1));
    assert!(!ws.path().join("out/merged_bad").exists());
    assert!(
        String::from_utf8_lossy(&merge_bad.stderr).contains("scope.include_re"),
        "expected scope.include_re mismatch error"
    );
}
