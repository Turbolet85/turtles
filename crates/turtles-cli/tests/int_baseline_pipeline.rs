use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use assert_cmd::Command as AssertCommand;
use serde_json::Value as JsonValue;
use turtles_model::{DEFAULT_MAX_DIAGNOSTIC_BYTES, FramedHasher};

fn turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_turtles"))
}

fn snapshot_tree_blake3(root: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "target" {
                continue;
            }
            let full = dir.join(&name);
            let child_rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let meta = fs::symlink_metadata(&full).unwrap();
            if meta.file_type().is_dir() {
                stack.push((full, child_rel));
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&full).unwrap();
                let mut hasher = FramedHasher::new("turtles:test-tree-snapshot:v1");
                hasher.update_bytes(&bytes);
                map.insert(child_rel, hasher.finalize_hex());
            }
        }
    }
    map
}

fn assert_clean_single_line_stderr(stderr_bytes: &[u8]) {
    let stderr = std::str::from_utf8(stderr_bytes).expect("stderr must be UTF-8");
    let trimmed = stderr.trim_end_matches('\n');
    assert!(!trimmed.is_empty(), "expected non-empty stderr");
    assert_eq!(
        trimmed.lines().count(),
        1,
        "stderr must be a single sanitized line under -q, got: {trimmed:?}"
    );
    assert!(
        stderr.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES,
        "stderr length {} exceeded {} bytes: {stderr:?}",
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

#[test]
fn cli_green_and_red_baseline_verify_exit_codes_diagnostics_and_immutability() {
    // 1. Green baseline advances past baseline verification to `"mutant execution"`.
    let green_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(green_dir.path().join("src")).unwrap();
    fs::write(
        green_dir.path().join("Cargo.toml"),
        "[package]\nname = \"cli_green\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        green_dir.path().join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn adds_numbers() {
        assert_eq!(super::add(2, 3), 5);
    }
}
"#,
    )
    .unwrap();
    let green_before = snapshot_tree_blake3(green_dir.path());

    // Default verbosity records full INFO logs and correlated OTLP spans in diagnostics.jsonl.
    let green_out = turtles_bin()
        .current_dir(green_dir.path())
        .args(["run", "--output-dir", "target/turtles/green"])
        .output()
        .unwrap();
    assert_eq!(green_out.status.code(), Some(1));
    assert!(green_out.stdout.is_empty());
    assert!(
        std::str::from_utf8(&green_out.stderr)
            .unwrap()
            .contains("mutant execution")
    );
    assert_eq!(snapshot_tree_blake3(green_dir.path()), green_before);

    let green_diag = parse_diagnostics_jsonl(
        &green_dir
            .path()
            .join("target/turtles/green/diagnostics.jsonl"),
    );
    let trace_blob: String = green_diag
        .iter()
        .filter(|r| r.get("resourceSpans").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    for span in [
        "\"cli.run\"",
        "\"exec.baseline_run\"",
        "\"ipc.reach_collect\"",
    ] {
        assert!(
            trace_blob.contains(span),
            "expected span {span} in green diagnostics.jsonl"
        );
    }
    assert!(green_diag.iter().any(|r| {
        r.get("fields").and_then(|f| f.get("baseline.ready")) == Some(&JsonValue::Bool(true))
            && r.get("fields").and_then(|f| f.get("baseline.passed"))
                == Some(&JsonValue::Bool(true))
    }));

    // Quiet mode verifies strictly single-line sanitized stderr on green advancement.
    let green_q = turtles_bin()
        .current_dir(green_dir.path())
        .args(["-q", "run", "--output-dir", "target/turtles/green_q"])
        .output()
        .unwrap();
    assert_eq!(green_q.status.code(), Some(1));
    assert!(green_q.stdout.is_empty());
    assert_clean_single_line_stderr(&green_q.stderr);
    assert!(
        std::str::from_utf8(&green_q.stderr)
            .unwrap()
            .contains("mutant execution")
    );
    assert_eq!(snapshot_tree_blake3(green_dir.path()), green_before);

    // 2. Red baseline fails closed with exit 4, zero stdout, sanitized single-line stderr,
    //    BLAKE3-immutable target repo, and flushed diagnostics.jsonl.
    let red_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(red_dir.path().join("src")).unwrap();
    fs::write(
        red_dir.path().join("Cargo.toml"),
        "[package]\nname = \"cli_red\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        red_dir.path().join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn fails_baseline() {
        assert_eq!(super::add(2, 3), 99);
    }
}
"#,
    )
    .unwrap();
    let red_before = snapshot_tree_blake3(red_dir.path());

    let red_out = turtles_bin()
        .current_dir(red_dir.path())
        .args(["-q", "run", "--output-dir", "target/turtles/red"])
        .output()
        .unwrap();
    assert_eq!(red_out.status.code(), Some(4));
    assert!(red_out.stdout.is_empty());
    assert_clean_single_line_stderr(&red_out.stderr);
    assert!(
        std::str::from_utf8(&red_out.stderr)
            .unwrap()
            .contains("cli_red::lib::cli_red::tests::fails_baseline")
    );
    assert_eq!(snapshot_tree_blake3(red_dir.path()), red_before);

    let red_diag =
        parse_diagnostics_jsonl(&red_dir.path().join("target/turtles/red/diagnostics.jsonl"));
    assert!(red_diag.iter().any(|r| {
        r.get("fields").and_then(|f| f.get("baseline.passed")) == Some(&JsonValue::Bool(false))
            && r.get("fields").and_then(|f| f.get("exit_code")) == Some(&JsonValue::from(4))
            && r.get("fields")
                .and_then(|f| f.get("baseline.failed_tests"))
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("cli_red::lib::cli_red::tests::fails_baseline"))
    }));
}

#[test]
fn cli_exclude_flaky_flag_and_config_precedence_with_persistent_failure() {
    let state_dir = tempfile::tempdir().unwrap();
    let counter_path = state_dir.path().join("cli_flaky.count");
    let counter_literal = counter_path.to_string_lossy().replace('\\', "/");

    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("src")).unwrap();
    fs::write(
        target.path().join("Cargo.toml"),
        "[package]\nname = \"cli_flaky\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        target.path().join(".turtles.toml"),
        "schema_version = 1\nexclude_flaky = false\n",
    )
    .unwrap();
    fs::write(
        target.path().join("src/lib.rs"),
        format!(
            r#"pub fn add(a: i32, b: i32) -> i32 {{
    a + b
}}

#[cfg(test)]
mod tests {{
    const COUNTER: &str = {counter_literal:?};

    #[test]
    fn once_flaky() {{
        let prev: u32 = std::fs::read_to_string(COUNTER)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let next = prev + 1;
        std::fs::write(COUNTER, next.to_string()).unwrap();
        assert!(next >= 2, "flaky on first attempt");
        assert_eq!(super::add(1, 2), 3);
    }}

    #[test]
    fn always_green() {{
        assert_eq!(super::add(4, 5), 9);
    }}
}}
"#
        ),
    )
    .unwrap();
    let before = snapshot_tree_blake3(target.path());

    // 1. CLI `--exclude-flaky` overrides `.turtles.toml` `exclude_flaky = false` (default verbosity records OTLP spans).
    let out_cli = turtles_bin()
        .current_dir(target.path())
        .args([
            "run",
            "--exclude-flaky",
            "--output-dir",
            "target/turtles/flaky_cli",
        ])
        .output()
        .unwrap();
    assert_eq!(out_cli.status.code(), Some(1));
    assert!(out_cli.stdout.is_empty());
    assert!(
        std::str::from_utf8(&out_cli.stderr)
            .unwrap()
            .contains("mutant execution")
    );
    let cli_diag = parse_diagnostics_jsonl(
        &target
            .path()
            .join("target/turtles/flaky_cli/diagnostics.jsonl"),
    );
    let cli_traces: String = cli_diag
        .iter()
        .filter(|r| r.get("resourceSpans").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        cli_traces.contains("\"exec.flaky_retry\""),
        "expected exec.flaky_retry span in diagnostics.jsonl"
    );
    assert_eq!(snapshot_tree_blake3(target.path()), before);

    // 2. `.turtles.toml` `exclude_flaky = true` works without the CLI flag.
    let _ = fs::remove_file(&counter_path);
    fs::write(
        target.path().join(".turtles.toml"),
        "schema_version = 1\nexclude_flaky = true\n",
    )
    .unwrap();
    let out_toml = turtles_bin()
        .current_dir(target.path())
        .args(["-q", "run", "--output-dir", "target/turtles/flaky_toml"])
        .output()
        .unwrap();
    assert_eq!(out_toml.status.code(), Some(1));
    assert!(out_toml.stdout.is_empty());
    assert_clean_single_line_stderr(&out_toml.stderr);
    assert!(
        std::str::from_utf8(&out_toml.stderr)
            .unwrap()
            .contains("mutant execution")
    );

    // 3. Persistent failure under `--exclude-flaky` still exits 4 with exec.flaky_retry traced.
    let persist = tempfile::tempdir().unwrap();
    fs::create_dir_all(persist.path().join("src")).unwrap();
    fs::write(
        persist.path().join("Cargo.toml"),
        "[package]\nname = \"cli_persist\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        persist.path().join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn always_red() {
        assert_eq!(super::add(1, 1), 999);
    }
}
"#,
    )
    .unwrap();
    let persist_out = turtles_bin()
        .current_dir(persist.path())
        .args([
            "run",
            "--exclude-flaky",
            "--output-dir",
            "target/turtles/persist",
        ])
        .output()
        .unwrap();
    assert_eq!(persist_out.status.code(), Some(4));
    assert!(persist_out.stdout.is_empty());
    assert!(
        std::str::from_utf8(&persist_out.stderr)
            .unwrap()
            .contains("cli_persist::lib::cli_persist::tests::always_red")
    );
    let persist_diag = parse_diagnostics_jsonl(
        &persist
            .path()
            .join("target/turtles/persist/diagnostics.jsonl"),
    );
    let persist_traces: String = persist_diag
        .iter()
        .filter(|r| r.get("resourceSpans").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(persist_traces.contains("\"exec.flaky_retry\""));
}

#[test]
fn cli_runtime_ipc_exit_101_returns_exit_1_not_exit_4() {
    let target = tempfile::tempdir().unwrap();
    fs::create_dir_all(target.path().join("src")).unwrap();
    // Edition 2021 permits safe `std::env::set_var` inside the fixture test so the real
    // injected `__turtles_runtime::fail_closed` triggers `"turtles-runtime: ..."` + exit 101
    // with zero `unsafe` in our workspace.
    fs::write(
        target.path().join("Cargo.toml"),
        "[package]\nname = \"cli_ipc_101\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        target.path().join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn triggers_runtime_fail_closed() {
        std::env::set_var("TURTLES_MUTANT_ID", "not-a-number");
        assert_eq!(super::add(1, 2), 3);
    }
}
"#,
    )
    .unwrap();
    let before = snapshot_tree_blake3(target.path());

    let out = turtles_bin()
        .current_dir(target.path())
        .args(["-q", "run", "--output-dir", "target/turtles/ipc101"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "runtime IPC exit 101 must exit 1 (never 4), stderr={:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert_clean_single_line_stderr(&out.stderr);
    assert!(
        std::str::from_utf8(&out.stderr)
            .unwrap()
            .contains("turtles-runtime:")
    );
    assert_eq!(snapshot_tree_blake3(target.path()), before);
}
