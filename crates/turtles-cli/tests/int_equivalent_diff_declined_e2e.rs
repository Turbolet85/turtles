use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Cursor;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

use assert_cmd::Command as AssertCommand;
use serde_json::Value as JsonValue;
use turtles_cli::run_from_args_with_io;
use turtles_exec::CancellationToken;
use turtles_model::{
    DEFAULT_EQUIVALENTS_REL_PATH, DEFAULT_MAX_DIAGNOSTIC_BYTES, EquivalentsLedger, ExitCode,
    Verdict, WorkspaceRelPath,
};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_turtles"))
}

fn cargo_turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_cargo-turtles"))
}

fn assert_clean_clap_stderr(stderr_bytes: &[u8]) {
    let stderr = std::str::from_utf8(stderr_bytes).expect("stderr must be UTF-8");
    let trimmed = stderr.trim_end_matches(['\n', '\r']);
    assert!(!trimmed.is_empty(), "expected non-empty stderr");
    assert!(
        trimmed.starts_with("turtles: error: "),
        "clap stderr must start with single prefix, got: {trimmed:?}"
    );
    assert!(!trimmed.contains("turtles: error: error:"));
    assert!(
        trimmed.contains("Usage:") || trimmed.contains("For more information, try '--help'."),
        "expected Usage or help guidance: {trimmed:?}"
    );
    assert!(
        !trimmed
            .bytes()
            .any(|b| b == 0x1b || b == 0x07 || b == 0x7f || (b < 0x20 && b != b'\n' && b != b'\r')),
        "stderr contained control/escape bytes: {trimmed:?}"
    );
}

fn assert_clean_single_line_stderr(stderr_bytes: &[u8]) {
    let stderr = std::str::from_utf8(stderr_bytes).expect("stderr must be UTF-8");
    let trimmed = stderr.trim_end_matches(['\n', '\r']);
    assert!(!trimmed.is_empty(), "expected non-empty stderr");
    assert_eq!(
        trimmed.lines().count(),
        1,
        "stderr must be a single line, got: {trimmed:?}"
    );
    assert!(
        stderr.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES,
        "stderr length {} exceeded {}",
        stderr.len(),
        DEFAULT_MAX_DIAGNOSTIC_BYTES
    );
    assert!(
        !trimmed
            .bytes()
            .any(|b| b == 0x1b || b == 0x07 || b < 0x20 || b == 0x7f),
        "stderr contained control/escape bytes: {trimmed:?}"
    );
}

fn parse_diagnostics_jsonl(path: &Path) -> Vec<JsonValue> {
    let raw = fs::read_to_string(path).expect("read diagnostics.jsonl");
    assert!(!raw.contains('\x1b'), "diagnostics.jsonl contained ESC");
    assert!(!raw.contains('\x07'), "diagnostics.jsonl contained BEL");
    serde_json::Deserializer::from_str(&raw)
        .into_iter::<JsonValue>()
        .map(|item| item.expect("valid JSON line in diagnostics.jsonl"))
        .collect()
}

fn count_files_recursive(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    let mut count = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur).unwrap() {
            let entry = entry.unwrap();
            let meta = fs::symlink_metadata(entry.path()).unwrap();
            if meta.file_type().is_dir() {
                stack.push(entry.path());
            } else {
                count += 1;
            }
        }
    }
    count
}

struct GitStrippedPath {
    _shim_dir: tempfile::TempDir,
    path_env: OsString,
}

#[cfg(unix)]
fn build_git_stripped_path() -> GitStrippedPath {
    use std::os::unix::fs::symlink;

    let shim_dir = tempfile::tempdir().unwrap();
    let mut seen = BTreeSet::<OsString>::new();
    if let Some(current_path) = env::var_os("PATH") {
        for dir in env::split_paths(&current_path) {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name == "git" {
                    continue;
                }
                if !seen.insert(name.clone()) {
                    continue;
                }
                let src = entry.path();
                let dst = shim_dir.path().join(&name);
                let _ = symlink(&src, &dst);
            }
        }
    }
    assert!(
        !shim_dir.path().join("git").exists(),
        "shim PATH dir must not contain git"
    );
    let path_env = shim_dir.path().as_os_str().to_os_string();
    GitStrippedPath {
        _shim_dir: shim_dir,
        path_env,
    }
}

#[cfg(windows)]
fn build_git_stripped_path() -> GitStrippedPath {
    let shim_dir = tempfile::tempdir().unwrap();
    let mut kept_dirs: Vec<PathBuf> = Vec::new();
    if let Some(current_path) = env::var_os("PATH") {
        for dir in env::split_paths(&current_path) {
            let has_git = ["git.exe", "git.cmd", "git.bat"]
                .iter()
                .any(|name| dir.join(name).exists());
            if !has_git {
                kept_dirs.push(dir);
            } else if let Ok(entries) = fs::read_dir(&dir) {
                // Copy non-git binaries from any shared dir without requiring Windows symlink privileges.
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    let lower = fname.to_string_lossy().to_ascii_lowercase();
                    if lower == "git.exe" || lower == "git.cmd" || lower == "git.bat" {
                        continue;
                    }
                    let src = entry.path();
                    if src.is_file() {
                        let dst = shim_dir.path().join(&fname);
                        if !dst.exists() {
                            let _ = fs::copy(&src, &dst);
                        }
                    }
                }
            }
        }
    }
    kept_dirs.push(shim_dir.path().to_path_buf());
    let path_env = env::join_paths(kept_dirs).unwrap();
    GitStrippedPath {
        _shim_dir: shim_dir,
        path_env,
    }
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

#[test]
fn equivalent_triage_workflow_mark_line_shift_suppress_and_prune_v1_15() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"eq_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );

    let orig_src = "\
pub fn target_flag(x: bool) -> bool {
    !x
}

pub fn target_add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::{target_add, target_flag};

    #[test]
    fn weak_flag_test() {
        let _ = target_flag(true);
    }

    #[test]
    fn strong_add_test() {
        assert_eq!(target_add(2, 3), 5);
    }
}
";
    write_file(&ws.path().join("src/lib.rs"), orig_src);

    // 1. Initial run detects missed mutant on `target_flag` (exit 2).
    let init_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--jobs",
            "2",
            "--cache-dir",
            ".turtles/cache-init",
            "--output-dir",
            "target/turtles/init",
        ])
        .output()
        .unwrap();
    assert_eq!(
        init_out.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(init_out.stdout.is_empty());

    let init_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/init/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    let flag_fp = init_outcomes
        .iter()
        .find(|o| o.verdict == Verdict::Missed)
        .expect("missed flag mutant")
        .fingerprint
        .clone();
    let add_fp = init_outcomes
        .iter()
        .find(|o| o.verdict == Verdict::Caught)
        .expect("caught add mutant")
        .fingerprint
        .clone();

    // 2. Mark both fingerprints using `turtles` and `cargo-turtles` with zero stdout.
    let mark1 = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "equivalent",
            "mark",
            "--fingerprint",
            flag_fp.as_str(),
            "--reason",
            "flag inversion equivalent in caller",
            "--file",
            "src/lib.rs",
            "--package",
            "eq_demo",
            "--operator",
            "!",
        ])
        .output()
        .unwrap();
    assert_eq!(
        mark1.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&mark1.stderr)
    );
    assert!(mark1.stdout.is_empty());

    let mark2 = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "equivalent",
            "mark",
            "--fingerprint",
            add_fp.as_str(),
            "--reason",
            "live entry kept across prune",
        ])
        .output()
        .unwrap();
    assert_eq!(
        mark2.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&mark2.stderr)
    );
    assert!(mark2.stdout.is_empty());

    let ledger_raw = fs::read_to_string(ws.path().join(DEFAULT_EQUIVALENTS_REL_PATH)).unwrap();
    assert!(ledger_raw.contains("schema_version = 1"));
    assert!(ledger_raw.contains("marked_at = \""));
    let ledger = EquivalentsLedger::from_confined_file(
        ws.path(),
        &WorkspaceRelPath::try_from(DEFAULT_EQUIVALENTS_REL_PATH).unwrap(),
    )
    .unwrap();
    assert_eq!(ledger.entries.len(), 2);
    assert!(ledger.entries[0].fingerprint < ledger.entries[1].fingerprint);

    // 3. Prepend 25 comment lines; fingerprints must survive line shift and suppress pre-splice.
    let mut shifted = String::new();
    for i in 0..25 {
        shifted.push_str(&format!("// prepended line {i}\n"));
    }
    shifted.push_str(orig_src);
    write_file(&ws.path().join("src/lib.rs"), &shifted);

    let after_mark = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--jobs",
            "2",
            "--cache-dir",
            ".turtles/cache-after-mark",
            "--output-dir",
            "target/turtles/after-mark",
        ])
        .output()
        .unwrap();
    assert_eq!(
        after_mark.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&after_mark.stderr)
    );
    assert!(after_mark.stdout.is_empty());

    let report_after = read_report_json(
        fs::File::open(ws.path().join("target/turtles/after-mark/report.json")).unwrap(),
    )
    .unwrap();
    let outcomes_after = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/after-mark/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(report_after.exit_code, ExitCode::Success);
    assert_eq!(report_after.verdicts.equivalent, 2);
    assert_eq!(report_after.verdicts.missed, 0);
    let mut expected_eq_ids = vec![flag_fp.clone(), add_fp.clone()];
    expected_eq_ids.sort();
    assert_eq!(report_after.equivalent_ids, expected_eq_ids);

    let eq_flag = outcomes_after
        .iter()
        .find(|o| o.fingerprint == flag_fp)
        .expect("equivalent outcome for flag_fp");
    assert_eq!(eq_flag.verdict, Verdict::Equivalent);
    assert_eq!(eq_flag.mutant_id, None);
    assert_eq!(eq_flag.duration_ms, 0);
    assert_eq!(
        eq_flag.status_reason.as_deref(),
        Some("flag inversion equivalent in caller")
    );
    assert!(eq_flag.line >= 26, "shifted line number must reflect file");

    // 4. Delete `target_flag` and run `turtles equivalent prune`: stale `flag_fp` removed, live `add_fp` kept.
    let pruned_src = "\
pub fn target_add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::target_add;

    #[test]
    fn strong_add_test() {
        assert_eq!(target_add(2, 3), 5);
    }
}
";
    write_file(&ws.path().join("src/lib.rs"), pruned_src);

    let prune_out = turtles_bin()
        .current_dir(ws.path())
        .args(["equivalent", "prune"])
        .output()
        .unwrap();
    assert_eq!(
        prune_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&prune_out.stderr)
    );
    assert!(prune_out.stdout.is_empty());

    let pruned_ledger = EquivalentsLedger::from_confined_file(
        ws.path(),
        &WorkspaceRelPath::try_from(DEFAULT_EQUIVALENTS_REL_PATH).unwrap(),
    )
    .unwrap();
    assert_eq!(pruned_ledger.entries.len(), 1);
    assert!(pruned_ledger.contains(&add_fp));
    assert!(!pruned_ledger.contains(&flag_fp));

    let prune_diag = parse_diagnostics_jsonl(&ws.path().join("target/turtles/diagnostics.jsonl"));
    assert!(prune_diag.iter().any(|r| {
        r.get("fields")
            .and_then(|f| f.get("pruned_count"))
            .and_then(JsonValue::as_u64)
            == Some(1)
    }));

    // 5. All-equivalent workspace skips mutant test runs and writes zero verdict-cache files.
    let solo = tempfile::tempdir().unwrap();
    write_file(
        &solo.path().join("Cargo.toml"),
        "[package]\nname = \"solo_eq\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &solo.path().join("src/lib.rs"),
        "pub fn flip(x: bool) -> bool { !x }\n#[cfg(test)]\nmod t { #[test] fn ok() { let _ = super::flip(true); } }\n",
    );
    let solo_init = turtles_bin()
        .current_dir(solo.path())
        .args([
            "-q",
            "run",
            "--jobs",
            "1",
            "--cache-dir",
            ".turtles/cache-solo-1",
            "--output-dir",
            "target/turtles/solo-1",
        ])
        .output()
        .unwrap();
    assert_eq!(solo_init.status.code(), Some(2));
    let solo_outcomes = read_outcomes_jsonl(
        fs::File::open(solo.path().join("target/turtles/solo-1/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(solo_outcomes.len(), 1);
    let solo_fp = solo_outcomes[0].fingerprint.clone();

    assert_eq!(
        turtles_bin()
            .current_dir(solo.path())
            .args([
                "-q",
                "equivalent",
                "mark",
                "--fingerprint",
                solo_fp.as_str(),
                "--reason",
                "sole mutant equivalent",
            ])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    let solo_after = turtles_bin()
        .current_dir(solo.path())
        .args([
            "-q",
            "run",
            "--jobs",
            "1",
            "--cache-dir",
            ".turtles/cache-solo-2",
            "--output-dir",
            "target/turtles/solo-2",
        ])
        .output()
        .unwrap();
    assert_eq!(solo_after.status.code(), Some(0));
    assert!(solo_after.stdout.is_empty());
    assert_eq!(
        count_files_recursive(&solo.path().join(".turtles/cache-solo-2/v1")),
        0,
        "all-equivalent run must write zero verdict-cache files"
    );
    let solo_rep = read_report_json(
        fs::File::open(solo.path().join("target/turtles/solo-2/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(solo_rep.verdicts.equivalent, 1);
    assert_eq!(solo_rep.equivalent_ids, vec![solo_fp]);
}

#[test]
fn pure_rust_in_diff_file_and_stdin_without_git_warm_cache_sibling_invalidation_and_empty_diffs() {
    let base = tempfile::tempdir().unwrap();
    let sibling_dir = base.path().join("sibling_dep");
    let ws_dir = base.path().join("app");

    write_file(
        &sibling_dir.join("Cargo.toml"),
        "[package]\nname = \"sibling_dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &sibling_dir.join("src/lib.rs"),
        "pub fn offset() -> i32 { 1 }\n",
    );

    write_file(
        &ws_dir.join("Cargo.toml"),
        "[package]\nname = \"diff_app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nsibling_dep = { path = \"../sibling_dep\" }\n",
    );
    write_file(
        &ws_dir.join("src/lib.rs"),
        "\
pub fn touched(a: i32, b: i32) -> i32 {
    a + b + sibling_dep::offset()
}

pub fn untouched(x: bool) -> bool {
    !x
}

#[cfg(test)]
mod tests {
    use super::touched;

    #[test]
    fn tests_touched() {
        assert_eq!(touched(2, 3), 6);
    }
}
",
    );

    let crlf_diff = concat!(
        "diff --git a/src/lib.rs b/src/lib.rs\r\n",
        "index 1111111..2222222 100644\r\n",
        "--- a/src/lib.rs\r\n",
        "+++ b/src/lib.rs\r\n",
        "@@ -1,3 +1,3 @@ pub fn touched\r\n",
        " pub fn touched(a: i32, b: i32) -> i32 {\r\n",
        "-    a - b + sibling_dep::offset()\r\n",
        "+    a + b + sibling_dep::offset()\r\n",
        " }\r\n",
    );
    write_file(&ws_dir.join("changes.diff"), crlf_diff);

    let no_git = build_git_stripped_path();

    // 1. Cold `--in-diff changes.diff` with git stripped strictly on child PATH.
    //    `untouched` has 0 tests (would be NoCoverage exit 2 if included!), so exit 0 proves
    //    only `touched` was scoped & executed.
    let cold_out = turtles_bin()
        .current_dir(&ws_dir)
        .env("PATH", &no_git.path_env)
        .args([
            "-q",
            "run",
            "--jobs",
            "2",
            "--in-diff",
            "changes.diff",
            "--cache-dir",
            ".turtles/cache-diff",
            "--output-dir",
            "target/turtles/diff-cold",
        ])
        .output()
        .unwrap();
    assert_eq!(
        cold_out.status.code(),
        Some(0),
        "cold stderr={}",
        String::from_utf8_lossy(&cold_out.stderr)
    );
    assert!(cold_out.stdout.is_empty());

    let cold_report = read_report_json(
        fs::File::open(ws_dir.join("target/turtles/diff-cold/report.json")).unwrap(),
    )
    .unwrap();
    let cold_outcomes = read_outcomes_jsonl(
        fs::File::open(ws_dir.join("target/turtles/diff-cold/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(cold_report.scope.diff_scoped);
    assert!(cold_report.verdicts.caught >= 2);
    assert_eq!(cold_report.verdicts.no_coverage, 0);
    assert!(cold_outcomes.iter().all(|o| o.line == 2 && !o.cached));

    // 2. Warm re-run via `cargo-turtles turtles run --in-diff -` (piped stdin, git stripped).
    let warm_out = cargo_turtles_bin()
        .current_dir(&ws_dir)
        .env("PATH", &no_git.path_env)
        .args([
            "turtles",
            "-q",
            "run",
            "--jobs",
            "2",
            "--in-diff",
            "-",
            "--cache-dir",
            ".turtles/cache-diff",
            "--output-dir",
            "target/turtles/diff-warm",
        ])
        .write_stdin(crlf_diff)
        .output()
        .unwrap();
    assert_eq!(
        warm_out.status.code(),
        Some(0),
        "warm stderr={}",
        String::from_utf8_lossy(&warm_out.stderr)
    );
    assert!(warm_out.stdout.is_empty());

    let warm_report = read_report_json(
        fs::File::open(ws_dir.join("target/turtles/diff-warm/report.json")).unwrap(),
    )
    .unwrap();
    let warm_outcomes = read_outcomes_jsonl(
        fs::File::open(ws_dir.join("target/turtles/diff-warm/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(warm_report.scope.diff_scoped);
    assert_eq!(warm_outcomes.len(), cold_outcomes.len());
    assert!(
        warm_outcomes.iter().all(|o| o.cached),
        "warm --in-diff - re-run must hit verdict cache"
    );

    // 3. Edit `../sibling_dep/src/lib.rs` -> cache must invalidate (`cached == false`).
    write_file(
        &sibling_dir.join("src/lib.rs"),
        "// invalidated comment\npub fn offset() -> i32 { 1 }\n",
    );
    let inv_out = turtles_bin()
        .current_dir(&ws_dir)
        .env("PATH", &no_git.path_env)
        .args([
            "-q",
            "run",
            "--jobs",
            "2",
            "--in-diff",
            "changes.diff",
            "--cache-dir",
            ".turtles/cache-diff",
            "--output-dir",
            "target/turtles/diff-inv",
        ])
        .output()
        .unwrap();
    assert_eq!(inv_out.status.code(), Some(0));
    let inv_outcomes = read_outcomes_jsonl(
        fs::File::open(ws_dir.join("target/turtles/diff-inv/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(
        inv_outcomes.iter().all(|o| !o.cached),
        "editing ../sibling_dep must invalidate warm verdict cache"
    );

    // 4. Empty diff on stdin -> exit 0, diff_scoped: true, empty outcomes.jsonl, INFO log.
    let empty_out = turtles_bin()
        .current_dir(&ws_dir)
        .env("PATH", &no_git.path_env)
        .args([
            "run",
            "--in-diff",
            "-",
            "--output-dir",
            "target/turtles/diff-empty",
        ])
        .write_stdin("")
        .output()
        .unwrap();
    assert_eq!(empty_out.status.code(), Some(0));
    assert!(empty_out.stdout.is_empty());
    let empty_rep = read_report_json(
        fs::File::open(ws_dir.join("target/turtles/diff-empty/report.json")).unwrap(),
    )
    .unwrap();
    let empty_outcomes = read_outcomes_jsonl(
        fs::File::open(ws_dir.join("target/turtles/diff-empty/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(empty_rep.scope.diff_scoped);
    assert!(empty_outcomes.is_empty());
    let empty_diag =
        parse_diagnostics_jsonl(&ws_dir.join("target/turtles/diff-empty/diagnostics.jsonl"));
    assert!(empty_diag.iter().any(|r| {
        r.get("level").and_then(JsonValue::as_str) == Some("INFO")
            && r.get("fields")
                .and_then(|f| f.get("stage"))
                .and_then(JsonValue::as_str)
                == Some("diff_scope_empty")
    }));

    // 5. Non-empty diff intersecting 0 production sites (docs-only) -> exit 0, diff_scoped: true, WARN log.
    let docs_diff = "\
--- a/README.md
+++ b/README.md
@@ -1 +1 @@
-old
+new
";
    let zero_out = turtles_bin()
        .current_dir(&ws_dir)
        .env("PATH", &no_git.path_env)
        .args([
            "run",
            "--in-diff",
            "-",
            "--output-dir",
            "target/turtles/diff-zero",
        ])
        .write_stdin(docs_diff)
        .output()
        .unwrap();
    assert_eq!(zero_out.status.code(), Some(0));
    assert!(zero_out.stdout.is_empty());
    let zero_rep = read_report_json(
        fs::File::open(ws_dir.join("target/turtles/diff-zero/report.json")).unwrap(),
    )
    .unwrap();
    let zero_outcomes = read_outcomes_jsonl(
        fs::File::open(ws_dir.join("target/turtles/diff-zero/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(zero_rep.scope.diff_scoped);
    assert!(zero_outcomes.is_empty());
    let zero_diag =
        parse_diagnostics_jsonl(&ws_dir.join("target/turtles/diff-zero/diagnostics.jsonl"));
    assert!(zero_diag.iter().any(|r| {
        r.get("level").and_then(JsonValue::as_str) == Some("WARN")
            && r.get("fields")
                .and_then(|f| f.get("stage"))
                .and_then(JsonValue::as_str)
                == Some("diff_scope_zero_intersection")
    }));
}

#[test]
fn max_mutants_declined_exit_5_zero_cache_writes_config_precedence_and_sharded_equivalent_merge() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"cap_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        "\
pub fn calc(a: i32, b: i32) -> i32 {
    (a + b) * (a - b)
}

#[cfg(test)]
mod tests {
    use super::calc;

    #[test]
    fn tests_calc() {
        assert_eq!(calc(5, 2), 21);
    }
}
",
    );

    // 1. CLI `--max-mutants 1` aborts pre-splice with exit 5, zero cache writes, WARN telemetry.
    let dec_out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--max-mutants",
            "1",
            "--cache-dir",
            ".turtles/cache-declined",
            "--output-dir",
            "target/turtles/declined-cli",
        ])
        .output()
        .unwrap();
    assert_eq!(
        dec_out.status.code(),
        Some(5),
        "stderr={}",
        String::from_utf8_lossy(&dec_out.stderr)
    );
    assert!(dec_out.stdout.is_empty());
    assert_eq!(
        count_files_recursive(&ws.path().join(".turtles/cache-declined/v1")),
        0,
        "declined run must write strictly zero files into verdict cache"
    );

    let dec_report = read_report_json(
        fs::File::open(ws.path().join("target/turtles/declined-cli/report.json")).unwrap(),
    )
    .unwrap();
    let dec_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/declined-cli/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(dec_report.exit_code, ExitCode::Declined);
    assert!(dec_report.declined_reason.is_some());
    assert!(dec_report.verdicts.declined > 1);
    assert_eq!(dec_outcomes.len() as u64, dec_report.verdicts.declined);
    assert!(dec_outcomes.iter().all(|o| {
        o.mutant_id.is_none()
            && o.verdict == Verdict::Declined
            && o.duration_ms == 0
            && o.status_reason == dec_report.declined_reason
    }));

    let dec_diag = parse_diagnostics_jsonl(
        &ws.path()
            .join("target/turtles/declined-cli/diagnostics.jsonl"),
    );
    assert!(dec_diag.iter().any(|r| {
        r.get("level").and_then(JsonValue::as_str) == Some("WARN")
            && r.get("fields")
                .and_then(|f| f.get("stage"))
                .and_then(JsonValue::as_str)
                == Some("run_declined")
    }));
    let trace_text = fs::read_to_string(
        ws.path()
            .join("target/turtles/declined-cli/diagnostics.jsonl"),
    )
    .unwrap();
    assert!(trace_text.contains("exec.check_preconditions"));
    assert!(trace_text.contains("report.write_declined"));
    assert!(trace_text.contains("report.write_summary"));

    // 2. `.turtles.toml` `max_mutants = 1` triggers exit 5, while CLI `--max-mutants 100` overrides it.
    write_file(
        &ws.path().join(".turtles.toml"),
        "schema_version = 1\nmax_mutants = 1\n",
    );
    let cfg_dec = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--cache-dir",
            ".turtles/cache-declined-toml",
            "--output-dir",
            "target/turtles/declined-toml",
        ])
        .output()
        .unwrap();
    assert_eq!(cfg_dec.status.code(), Some(5));
    assert_eq!(
        count_files_recursive(&ws.path().join(".turtles/cache-declined-toml/v1")),
        0
    );

    let override_ok = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--jobs",
            "2",
            "--max-mutants",
            "100",
            "--cache-dir",
            ".turtles/cache-override",
            "--output-dir",
            "target/turtles/override-ok",
        ])
        .output()
        .unwrap();
    assert_eq!(
        override_ok.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&override_ok.stderr)
    );

    // 3. Sharded run with marked equivalent merges deterministically with sorted equivalent_ids.
    let all_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/override-ok/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    let eq_fp = all_outcomes[0].fingerprint.clone();
    assert_eq!(
        turtles_bin()
            .current_dir(ws.path())
            .args([
                "-q",
                "equivalent",
                "mark",
                "--fingerprint",
                eq_fp.as_str(),
                "--reason",
                "sharded equivalent",
            ])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    for idx in 1..=2u32 {
        let sh = turtles_bin()
            .current_dir(ws.path())
            .args([
                "-q",
                "run",
                "--jobs",
                "2",
                "--max-mutants",
                "100",
                "--shard",
                &format!("{idx}/2"),
                "--cache-dir",
                &format!(".turtles/cache-sh-{idx}"),
                "--output-dir",
                &format!("target/turtles/sh-{idx}"),
            ])
            .output()
            .unwrap();
        assert_eq!(
            sh.status.code(),
            Some(0),
            "shard {idx} stderr={}",
            String::from_utf8_lossy(&sh.stderr)
        );
    }

    let merged = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "merge",
            "--input",
            "target/turtles/sh-2",
            "--input",
            "target/turtles/sh-1",
            "--output-dir",
            "target/turtles/sh-merged",
        ])
        .output()
        .unwrap();
    assert_eq!(
        merged.status.code(),
        Some(0),
        "merge stderr={}",
        String::from_utf8_lossy(&merged.stderr)
    );
    let merged_rep = read_report_json(
        fs::File::open(ws.path().join("target/turtles/sh-merged/report.json")).unwrap(),
    )
    .unwrap();
    let merged_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/sh-merged/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(merged_rep.verdicts.equivalent, 1);
    assert_eq!(merged_rep.equivalent_ids, vec![eq_fp.clone()]);
    assert!(merged_outcomes.iter().any(|o| o.fingerprint == eq_fp
        && o.verdict == Verdict::Equivalent
        && o.mutant_id.is_none()));
}

#[test]
fn vector_1_2_security_boundaries_malformed_inputs_symlinks_and_cancellation() {
    let ws = tempfile::tempdir().unwrap();

    // 1. Traversal, absolute, prefix, ANSI, and garbage `--in-diff` fail closed exit 1 with zero output created.
    let bad_diffs = [
        "--- a/src/lib.rs\n+++ b/../escape.rs\n@@ -1 +1 @@\n-a\n+b\n",
        "--- a/src/lib.rs\n+++ /etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
        "--- a/src/lib.rs\n+++ C:\\evil\\lib.rs\n@@ -1 +1 @@\n-a\n+b\n",
        "--- a/src/lib.rs\n+++ b/src/lib.rs\x1b[31m\n@@ -1 +1 @@\n-a\n+b\n",
        "total garbage not a diff\n",
    ];
    for (idx, payload) in bad_diffs.iter().enumerate() {
        let out_dir = format!("target/turtles/bad-diff-{idx}");
        let res = turtles_bin()
            .current_dir(ws.path())
            .args(["-q", "run", "--in-diff", "-", "--output-dir", &out_dir])
            .write_stdin(*payload)
            .output()
            .unwrap();
        assert_eq!(res.status.code(), Some(1), "case {idx}");
        assert!(res.stdout.is_empty());
        assert_clean_single_line_stderr(&res.stderr);
        assert!(
            !ws.path().join(&out_dir).exists(),
            "rejected --in-diff must leave zero output/diagnostics"
        );
    }

    // Bad CLI path flags on --in-diff fail closed pre-init (clap rejects traversal/absolute with
    // multi-line usage guidance; missing workspace-relative file fails post-parse single-line).
    for bad_path in ["../outside.diff", "/etc/passwd"] {
        let res = turtles_bin()
            .current_dir(ws.path())
            .args([
                "-q",
                "run",
                "--in-diff",
                bad_path,
                "--output-dir",
                "target/turtles/bad-path",
            ])
            .output()
            .unwrap();
        assert_eq!(res.status.code(), Some(1));
        assert!(res.stdout.is_empty());
        assert_clean_clap_stderr(&res.stderr);
        assert!(!ws.path().join("target/turtles/bad-path").exists());
    }
    let missing_res = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--in-diff",
            "missing.diff",
            "--output-dir",
            "target/turtles/bad-path",
        ])
        .output()
        .unwrap();
    assert_eq!(missing_res.status.code(), Some(1));
    assert!(missing_res.stdout.is_empty());
    assert_clean_single_line_stderr(&missing_res.stderr);
    assert!(!ws.path().join("target/turtles/bad-path").exists());

    // 2. Corrupt equivalents.toml (unknown field, bad schema_version, duplicate fingerprint) fails closed.
    let fp = "a".repeat(64);
    for bad_ledger in [
        "schema_version = 1\nunknown_field = true\n".to_owned(),
        "schema_version = 99\n".to_owned(),
        format!(
            "schema_version = 1\n\n[[entries]]\nfingerprint = \"{fp}\"\nreason = \"a\"\nmarked_at = \"2026-12-04T00:00:00Z\"\n\n[[entries]]\nfingerprint = \"{fp}\"\nreason = \"b\"\nmarked_at = \"2026-12-04T00:00:01Z\"\n"
        ),
    ] {
        write_file(&ws.path().join(DEFAULT_EQUIVALENTS_REL_PATH), &bad_ledger);
        let res = turtles_bin()
            .current_dir(ws.path())
            .args(["-q", "run", "--output-dir", "target/turtles/bad-ledger"])
            .output()
            .unwrap();
        assert_eq!(res.status.code(), Some(1));
        assert!(res.stdout.is_empty());
        assert_clean_single_line_stderr(&res.stderr);
        assert!(!ws.path().join("target/turtles/bad-ledger").exists());
    }
    fs::remove_file(ws.path().join(DEFAULT_EQUIVALENTS_REL_PATH)).unwrap();

    // 3. Unix symlink traps on --in-diff and .turtles/equivalents.toml fail closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir().unwrap();
        let outside_diff = outside.path().join("ext.diff");
        write_file(&outside_diff, "");
        symlink(&outside_diff, ws.path().join("linked.diff")).unwrap();

        let sym_diff = turtles_bin()
            .current_dir(ws.path())
            .args([
                "-q",
                "run",
                "--in-diff",
                "linked.diff",
                "--output-dir",
                "target/turtles/sym-diff",
            ])
            .output()
            .unwrap();
        assert_eq!(sym_diff.status.code(), Some(1));
        assert!(sym_diff.stdout.is_empty());
        assert_clean_single_line_stderr(&sym_diff.stderr);
        assert!(!ws.path().join("target/turtles/sym-diff").exists());

        let outside_eq = outside.path().join("ext_eq.toml");
        write_file(&outside_eq, "schema_version = 1\n");
        fs::create_dir_all(ws.path().join(".turtles")).unwrap();
        symlink(&outside_eq, ws.path().join(DEFAULT_EQUIVALENTS_REL_PATH)).unwrap();

        let sym_mark = turtles_bin()
            .current_dir(ws.path())
            .args([
                "-q",
                "equivalent",
                "mark",
                "--fingerprint",
                &fp,
                "--reason",
                "should not write outside",
            ])
            .output()
            .unwrap();
        assert_eq!(sym_mark.status.code(), Some(1));
        assert!(sym_mark.stdout.is_empty());
        assert_clean_single_line_stderr(&sym_mark.stderr);
        assert_eq!(
            fs::read_to_string(&outside_eq).unwrap(),
            "schema_version = 1\n"
        );
        fs::remove_file(ws.path().join(DEFAULT_EQUIVALENTS_REL_PATH)).unwrap();
    }

    // 4. Pre-cancelled CancellationToken exits 1 without writing ledger or artifacts.
    let cancel = CancellationToken::new();
    cancel.cancel();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let code = run_from_args_with_io(
        [
            "turtles",
            "equivalent",
            "mark",
            "--fingerprint",
            &fp,
            "--reason",
            "cancelled",
        ],
        ws.path(),
        &mut stdin,
        &mut out,
        &mut err,
        &cancel,
    );
    assert_eq!(code, ExitCode::InternalOrUsageError);
    assert!(out.is_empty());
    assert!(!ws.path().join(DEFAULT_EQUIVALENTS_REL_PATH).exists());

    err.clear();
    let code_prune = run_from_args_with_io(
        ["turtles", "equivalent", "prune"],
        ws.path(),
        &mut stdin,
        &mut out,
        &mut err,
        &cancel,
    );
    assert_eq!(code_prune, ExitCode::InternalOrUsageError);

    err.clear();
    let code_run = run_from_args_with_io(
        ["turtles", "run"],
        ws.path(),
        &mut stdin,
        &mut out,
        &mut err,
        &cancel,
    );
    assert_eq!(code_run, ExitCode::InternalOrUsageError);
}
