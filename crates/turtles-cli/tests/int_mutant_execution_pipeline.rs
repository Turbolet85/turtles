use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use assert_cmd::Command as AssertCommand;
use serde_json::Value as JsonValue;
use turtles_model::{DEFAULT_MAX_DIAGNOSTIC_BYTES, FramedHasher};

fn turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_turtles"))
}

fn cargo_turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_cargo-turtles"))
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
            if child_rel == ".turtles/cache" {
                continue;
            }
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
    let trimmed = stderr.trim_end_matches(['\r', '\n']);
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

fn write_pkg(root: &Path, name: &str, edition: &str, lib_rs: &str) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"{edition}\"\n"),
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), lib_rs).unwrap();
}

#[test]
fn cli_all_caught_run_emits_correlated_spans_heartbeat_metrics_and_supports_cargo_turtles() {
    let target = tempfile::tempdir().unwrap();
    write_pkg(
        target.path(),
        "cli_all_caught",
        "2024",
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn catches_all() {
        assert_eq!(super::add(2, 3), 5);
    }
}
"#,
    );
    let before = snapshot_tree_blake3(target.path());

    let out = turtles_bin()
        .current_dir(target.path())
        .args([
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/caught",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "all-caught run must exit 0, stderr={:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty(), "stdout must stay strictly empty");
    assert_eq!(snapshot_tree_blake3(target.path()), before);

    let diag_path = target
        .path()
        .join("target/turtles/caught/diagnostics.jsonl");
    let raw_diag = fs::read_to_string(&diag_path).expect("read diagnostics.jsonl");
    assert!(
        !raw_diag.contains(target.path().to_string_lossy().as_ref()),
        "diagnostics.jsonl must not leak absolute host workspace paths"
    );
    let records = parse_diagnostics_jsonl(&diag_path);

    let trace_blob: String = records
        .iter()
        .filter(|r| r.get("resourceSpans").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    for span in [
        "\"cli.run\"",
        "\"exec.mutant_dispatch\"",
        "\"exec.worker_dispatch\"",
        "\"ipc.mutant_exec\"",
    ] {
        assert!(
            trace_blob.contains(span),
            "expected correlated OTLP span {span} in diagnostics.jsonl"
        );
    }

    let heartbeat = records
        .iter()
        .find(|r| r.get("message").and_then(JsonValue::as_str) == Some("turtles.exec.heartbeat"))
        .expect("expected completion turtles.exec.heartbeat log record");
    assert_eq!(heartbeat["fields"]["phase"], "mutant_execution");
    assert_eq!(heartbeat["fields"]["active_workers"], 0);
    assert_eq!(heartbeat["fields"]["cache_hits"], 0);
    assert_eq!(heartbeat["fields"]["timeouts"], 0);
    assert_eq!(
        heartbeat["fields"]["completed_mutants"],
        heartbeat["fields"]["total_mutants"]
    );
    assert!(
        heartbeat["fields"]["total_mutants"]
            .as_u64()
            .is_some_and(|n| n >= 2)
    );
    assert!(
        heartbeat["trace_id"]
            .as_str()
            .is_some_and(|s| s.len() == 32)
    );
    assert!(heartbeat["span_id"].as_str().is_some_and(|s| s.len() == 16));

    let metrics_blob: String = records
        .iter()
        .filter(|r| r.get("resourceMetrics").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        metrics_blob.contains("turtles.verdicts_total") && metrics_blob.contains("caught"),
        "expected turtles.verdicts_total (caught) metric in diagnostics.jsonl"
    );
    assert!(
        metrics_blob.contains("turtles.exec.active_workers"),
        "expected turtles.exec.active_workers metric in diagnostics.jsonl"
    );

    // Verify `cargo-turtles turtles -q run` parity with empty stdout and empty stderr on exit 0.
    let cargo_out = cargo_turtles_bin()
        .current_dir(target.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--output-dir",
            "target/turtles/cargo_sub",
        ])
        .output()
        .unwrap();
    assert_eq!(cargo_out.status.code(), Some(0));
    assert!(cargo_out.stdout.is_empty());
    assert!(cargo_out.stderr.is_empty());
    assert_eq!(snapshot_tree_blake3(target.path()), before);
}

#[test]
fn cli_exit_code_precedence_missed_no_coverage_timeout_and_mixed_no_coverage_timeout() {
    // 1. Missed mutant -> exit 2.
    {
        let target = tempfile::tempdir().unwrap();
        write_pkg(
            target.path(),
            "cli_missed",
            "2024",
            r#"pub fn combine(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn weak_check() {
        assert!(super::combine(5, 2) > 0);
    }
}
"#,
        );
        let before = snapshot_tree_blake3(target.path());

        let out = turtles_bin()
            .current_dir(target.path())
            .args(["-q", "run", "--output-dir", "target/turtles/missed"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(out.stderr.is_empty());
        assert_eq!(snapshot_tree_blake3(target.path()), before);
    }

    // 2. Native no_coverage (all covered sites caught, one untouched function) -> exit 2.
    {
        let target = tempfile::tempdir().unwrap();
        write_pkg(
            target.path(),
            "cli_nocov",
            "2024",
            r#"pub fn covered(a: i32, b: i32) -> i32 {
    a + b
}

pub fn untouched(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_covered() {
        assert_eq!(super::covered(2, 3), 5);
    }
}
"#,
        );
        let before = snapshot_tree_blake3(target.path());

        let out = turtles_bin()
            .current_dir(target.path())
            .args(["run", "--output-dir", "target/turtles/nocov"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(snapshot_tree_blake3(target.path()), before);

        let diag =
            parse_diagnostics_jsonl(&target.path().join("target/turtles/nocov/diagnostics.jsonl"));
        let metrics_blob: String = diag
            .iter()
            .filter(|r| r.get("resourceMetrics").is_some())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            metrics_blob.contains("no_coverage"),
            "expected native no_coverage verdict metric in diagnostics.jsonl"
        );
    }

    // 3. Timeout-only -> exit 3.
    {
        let target = tempfile::tempdir().unwrap();
        write_pkg(
            target.path(),
            "cli_timeout",
            "2024",
            r#"pub fn ready() -> bool {
    true
}

#[cfg(test)]
mod tests {
    #[test]
    fn waits_for_ready() {
        while !super::ready() {
            std::hint::spin_loop();
        }
    }
}
"#,
        );
        let before = snapshot_tree_blake3(target.path());

        let out = turtles_bin()
            .current_dir(target.path())
            .args([
                "-q",
                "run",
                "--min-timeout-ms",
                "250",
                "--output-dir",
                "target/turtles/timeout",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert!(out.stdout.is_empty());
        assert!(out.stderr.is_empty());
        assert_eq!(snapshot_tree_blake3(target.path()), before);
    }

    // 4. Mixed no_coverage + timeout -> exit 2 (precedence 1 > 4 > 5 > 2 > 3 > 0).
    {
        let target = tempfile::tempdir().unwrap();
        write_pkg(
            target.path(),
            "cli_mixed",
            "2024",
            r#"pub fn ready() -> bool {
    true
}

pub fn dead_flag() -> bool {
    true
}

#[cfg(test)]
mod tests {
    #[test]
    fn waits_for_ready() {
        while !super::ready() {
            std::hint::spin_loop();
        }
    }
}
"#,
        );
        let before = snapshot_tree_blake3(target.path());

        let out = turtles_bin()
            .current_dir(target.path())
            .args([
                "-q",
                "run",
                "--min-timeout-ms",
                "250",
                "--output-dir",
                "target/turtles/mixed",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(out.stderr.is_empty());
        assert_eq!(snapshot_tree_blake3(target.path()), before);
    }
}

#[test]
fn cli_mutant_phase_runtime_ipc_exit_101_exits_1_with_single_line_sanitized_stderr() {
    let target = tempfile::tempdir().unwrap();
    write_pkg(
        target.path(),
        "cli_mutant_ipc_101",
        "2021",
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn corrupts_mutant_id_only_in_mutant_phase() {
        if std::env::var("TURTLES_MUTANT_ID").as_deref() != Ok("0") {
            std::env::set_var("TURTLES_MUTANT_ID", "corrupt-id");
        }
        assert_eq!(super::add(2, 3), 5);
    }
}
"#,
    );
    let before = snapshot_tree_blake3(target.path());

    let out = turtles_bin()
        .current_dir(target.path())
        .args(["-q", "run", "--output-dir", "target/turtles/mutant_ipc"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "mutant-phase runtime IPC exit 101 must exit 1 (never Caught/0), stderr={:?}",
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
