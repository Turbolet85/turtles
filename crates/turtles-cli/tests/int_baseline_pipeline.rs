mod common;

use std::fs;

use common::{
    assert_clean_bounded_baseline_stderr, assert_clean_single_line_stderr, cargo_turtles_bin,
    parse_diagnostics_jsonl, snapshot_tree_blake3, turtles_bin,
};
use serde_json::Value as JsonValue;
use turtles_model::{DEFAULT_MAX_DIAGNOSTIC_BYTES, ExitCode};
use turtles_report::{read_outcomes_jsonl, read_report_json};

#[test]
fn cli_green_and_red_baseline_verify_exit_codes_diagnostics_and_immutability() {
    // 1. Green baseline advances through mutant execution to exit 0 on an all-caught fixture.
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

    // Verbose `-v` records full granular OTLP spans in diagnostics.jsonl.
    let green_out = turtles_bin()
        .current_dir(green_dir.path())
        .args(["-v", "run", "--output-dir", "target/turtles/green"])
        .output()
        .unwrap();
    assert_eq!(
        green_out.status.code(),
        Some(0),
        "expected exit 0 on all-caught fixture, stderr={:?}",
        String::from_utf8_lossy(&green_out.stderr)
    );
    assert!(green_out.stdout.is_empty());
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
        "\"exec.mutant_dispatch\"",
        "\"exec.worker_dispatch\"",
        "\"ipc.mutant_exec\"",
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

    // Quiet mode verifies clean exit 0 with empty stdout and empty stderr on green completion.
    let green_q = turtles_bin()
        .current_dir(green_dir.path())
        .args(["-q", "run", "--output-dir", "target/turtles/green_q"])
        .output()
        .unwrap();
    assert_eq!(green_q.status.code(), Some(0));
    assert!(green_q.stdout.is_empty());
    assert!(green_q.stderr.is_empty());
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

    // 1. CLI `--exclude-flaky` overrides `.turtles.toml` `exclude_flaky = false` (`-v` records granular OTLP spans).
    let out_cli = turtles_bin()
        .current_dir(target.path())
        .args([
            "-v",
            "run",
            "--exclude-flaky",
            "--output-dir",
            "target/turtles/flaky_cli",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_cli.status.code(),
        Some(0),
        "expected exit 0 after excluding flaky test, stderr={:?}",
        String::from_utf8_lossy(&out_cli.stderr)
    );
    assert!(out_cli.stdout.is_empty());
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
    assert_eq!(out_toml.status.code(), Some(0));
    assert!(out_toml.stdout.is_empty());
    assert!(out_toml.stderr.is_empty());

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
            "-v",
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

#[test]
fn v1_03_dual_cli_baseline_failure_excerpts_scrubbed_and_uncontaminated() {
    let outside = tempfile::tempdir().unwrap();
    let ext_secret = outside.path().join("credentials.pem");
    let ext_secret_str = ext_secret.to_string_lossy().into_owned();
    let ambient_sentinel = "TURTLES_V103_AMBIENT_SECRET_991122";

    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::write(
        ws.path().join("Cargo.toml"),
        "[package]\nname = \"v103_red\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws.path().join("src/lib.rs"),
        format!(
            r#"pub fn add(a: i32, b: i32) -> i32 {{
    a + b
}}

#[cfg(test)]
mod tests {{
    #[test]
    fn passing_case() {{
        assert_eq!(super::add(2, 3), 5);
    }}

    #[test]
    fn failing_case() {{
        assert_eq!(
            super::add(2, 3),
            99,
            "\x1b[31mboom\x1b[0m\x1b]8;;https://evil.invalid\x07link\x1b]8;;\x07 {{}} ghp_1234567890abcdef API_TOKEN=secret_val_999 {{}}",
            {ext_secret_str:?},
            "🦀".repeat(70),
        );
    }}
}}
"#
        ),
    )
    .unwrap();
    let before = snapshot_tree_blake3(ws.path());

    // 1. Direct `turtles` with `--format json` (stdout emits valid RunReport JSON on exit 4)
    let direct = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--format",
            "json",
            "--output-dir",
            "target/turtles/v103-direct",
        ])
        .env("RUST_BACKTRACE", "1")
        .env("RUST_LIB_BACKTRACE", "1")
        .env("TURTLES_TEST_SECRET", ambient_sentinel)
        .output()
        .unwrap();

    // 2. `cargo-turtles turtles` default stdout
    let via_cargo = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--output-dir",
            "target/turtles/v103-cargo",
        ])
        .env("RUST_BACKTRACE", "1")
        .env("RUST_LIB_BACKTRACE", "1")
        .env("TURTLES_TEST_SECRET", ambient_sentinel)
        .output()
        .unwrap();

    // 3. Persistent failure under `--exclude-flaky`
    let flaky_persist = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--exclude-flaky",
            "--output-dir",
            "target/turtles/v103-flaky",
        ])
        .env("RUST_BACKTRACE", "1")
        .env("RUST_LIB_BACKTRACE", "1")
        .env("TURTLES_TEST_SECRET", ambient_sentinel)
        .output()
        .unwrap();

    let expected_key = "v103_red::lib::v103_red::tests::failing_case";

    for (label, out, out_dir, expected_prefix, expect_json_stdout) in [
        (
            "turtles --format json",
            &direct,
            "target/turtles/v103-direct",
            "turtles: error: baseline test suite failed: ",
            true,
        ),
        (
            "cargo-turtles",
            &via_cargo,
            "target/turtles/v103-cargo",
            "turtles: error: baseline test suite failed: ",
            false,
        ),
        (
            "cargo-turtles --exclude-flaky",
            &flaky_persist,
            "target/turtles/v103-flaky",
            "turtles: error: flaky baseline detected: ",
            false,
        ),
    ] {
        assert_eq!(out.status.code(), Some(4), "{label} must exit 4");
        assert_clean_bounded_baseline_stderr(&out.stderr);

        let stderr = std::str::from_utf8(&out.stderr).unwrap();
        assert!(
            stderr.starts_with(expected_prefix),
            "{label} stderr must start with {expected_prefix:?}, got: {stderr:?}"
        );
        assert!(!stderr.contains("baseline tests failed:"));
        assert!(stderr.contains(expected_key), "{label} stderr={stderr:?}");
        assert!(
            stderr.contains("src/lib.rs:"),
            "{label} stderr must contain normalized POSIX path: {stderr:?}"
        );
        assert!(!stderr.contains(&ext_secret_str));
        assert!(!stderr.contains("ghp_1234567890abcdef"));
        assert!(!stderr.contains("secret_val_999"));
        assert!(!stderr.contains(ambient_sentinel));
        assert!(!stderr.contains("stack backtrace:"));
        assert!(!stderr.contains("RUST_BACKTRACE"));

        // Verify persisted report.json and empty outcomes.jsonl.
        let report_path = ws.path().join(out_dir).join("report.json");
        let report_raw = fs::read_to_string(&report_path).unwrap();
        let report = read_report_json(report_raw.as_bytes()).unwrap();
        assert_eq!(report.schema_version, turtles_model::REPORT_SCHEMA_VERSION);
        assert_eq!(report.score_formula, turtles_model::DEFAULT_SCORE_FORMULA);
        assert_eq!(report.killed_including_timeout, None);
        assert_eq!(report.caught_over_tested, None);
        assert_eq!(report.exit_code, ExitCode::BaselineFailure);
        assert_eq!(report.total, 0);
        assert_eq!(report.mutation_score, None);
        assert!(report.baseline.ready);
        assert!(!report.baseline.passed);
        assert_eq!(report.baseline.tests_total, 2);
        assert_eq!(
            report
                .baseline
                .failed_tests
                .iter()
                .map(|k| k.as_str())
                .collect::<Vec<_>>(),
            vec![expected_key]
        );
        if expect_json_stdout {
            assert_eq!(
                std::str::from_utf8(&out.stdout).expect("UTF-8 json stdout"),
                report_raw,
                "{label} stdout must equal persisted report.json on exit 4"
            );
        } else {
            assert!(
                out.stdout.is_empty(),
                "{label} stdout must stay 0 bytes when --format is omitted, got: {:?}",
                String::from_utf8_lossy(&out.stdout)
            );
        }

        let outcomes_path = ws.path().join(out_dir).join("outcomes.jsonl");
        let outcomes_raw = fs::read_to_string(&outcomes_path).unwrap();
        assert!(
            outcomes_raw.is_empty(),
            "outcomes.jsonl must stay strictly empty on exit 4, got: {outcomes_raw:?}"
        );
        let outcomes = read_outcomes_jsonl(fs::File::open(&outcomes_path).unwrap()).unwrap();
        assert!(outcomes.is_empty());

        // Verify diagnostics.jsonl allowlisted single-line UTF-8 records.
        let diag_path = ws.path().join(out_dir).join("diagnostics.jsonl");
        let diag_raw = fs::read_to_string(&diag_path).unwrap();
        for line in diag_raw.lines() {
            let _: JsonValue = serde_json::from_str(line).expect("single-line JSON record");
        }
        assert!(!diag_raw.contains(&ext_secret_str));
        assert!(!diag_raw.contains("ghp_1234567890abcdef"));
        assert!(!diag_raw.contains("secret_val_999"));
        assert!(!diag_raw.contains(ambient_sentinel));
        assert!(!diag_raw.contains("stack backtrace:"));
        assert!(!diag_raw.contains("RUST_BACKTRACE"));

        let diag = parse_diagnostics_jsonl(&diag_path);
        let per_test = diag
            .iter()
            .find(|r| {
                r.get("message").and_then(JsonValue::as_str) == Some("baseline test failed")
                    && r.get("fields")
                        .and_then(|f| f.get("test_key"))
                        .and_then(JsonValue::as_str)
                        == Some(expected_key)
            })
            .expect("expected per-test baseline failure diagnostics record");
        let summary = per_test["fields"]["baseline.failure_summary"]
            .as_str()
            .expect("baseline.failure_summary string");
        assert!(summary.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES);
        assert!(summary.contains("src/lib.rs:"));
        assert!(summary.contains("<external-path>"));
        assert!(summary.contains("<redacted>"));

        let agg = diag
            .iter()
            .find(|r| {
                r.get("message").and_then(JsonValue::as_str)
                    == Some("baseline verification failed closed")
            })
            .expect("expected aggregate baseline failure diagnostics record");
        assert_eq!(agg["fields"]["baseline.failed_tests"], expected_key);
        assert!(
            agg["fields"]["baseline.failure_summary"]
                .as_str()
                .is_some_and(|s| !s.is_empty() && s.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES)
        );
    }

    assert_eq!(
        snapshot_tree_blake3(ws.path()),
        before,
        "target workspace must remain BLAKE3-immutable on exit-4 baseline failures"
    );

    // 4. Runtime IPC exit-101 still exits 1 (not 4) via cargo-turtles as well.
    let ipc_ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ipc_ws.path().join("src")).unwrap();
    fs::write(
        ipc_ws.path().join("Cargo.toml"),
        "[package]\nname = \"v103_ipc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ipc_ws.path().join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 { a + b }
#[cfg(test)]
mod tests {
    #[test]
    fn bad_ipc() {
        std::env::set_var("TURTLES_MUTANT_ID", "corrupt");
        assert_eq!(super::add(1, 2), 3);
    }
}
"#,
    )
    .unwrap();
    let ipc_out = cargo_turtles_bin()
        .current_dir(ipc_ws.path())
        .args(["turtles", "-q", "run", "--output-dir", "target/turtles/ipc"])
        .output()
        .unwrap();
    assert_eq!(ipc_out.status.code(), Some(1));
    assert!(ipc_out.stdout.is_empty());
    assert_clean_single_line_stderr(&ipc_out.stderr);
    assert!(
        std::str::from_utf8(&ipc_out.stderr)
            .unwrap()
            .contains("turtles-runtime:")
    );
}

#[test]
fn dual_cli_helper_script_exec_and_zero_fd_delta_e2e() {
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::create_dir_all(ws.path().join("scripts")).unwrap();

    fs::write(
        ws.path().join("Cargo.toml"),
        "[package]\nname = \"v2_exec_fd_e2e\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        ws.path().join("scripts/helper.sh"),
        "#!/bin/sh\necho helper-ok\n",
    )
    .unwrap();
    fs::write(ws.path().join("scripts/helper.cmd"), "@echo helper-ok\r\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            ws.path().join("scripts/helper.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }

    fs::write(
        ws.path().join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    #[cfg(target_os = "linux")]
    fn count_open_fds() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .expect("read /proc/self/fd")
            .count()
    }

    #[cfg(target_os = "macos")]
    fn count_open_fds() -> usize {
        std::fs::read_dir("/dev/fd")
            .expect("read /dev/fd")
            .count()
    }

    #[test]
    fn runs_checked_in_helper_script() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        #[cfg(unix)]
        let out = Command::new(manifest_dir.join("scripts/helper.sh"))
            .output()
            .expect("execute scripts/helper.sh");
        #[cfg(windows)]
        let out = Command::new("cmd")
            .args([
                "/C",
                &manifest_dir.join("scripts/helper.cmd").to_string_lossy(),
            ])
            .output()
            .expect("execute scripts/helper.cmd");

        assert!(
            out.status.success(),
            "helper script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("helper-ok"));
        assert_eq!(super::add(2, 3), 5);
    }

    #[test]
    fn observes_zero_fd_or_handle_delta() {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let before = count_open_fds();

        let sum = super::add(10, 20);

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_eq!(count_open_fds(), before, "open fd count must not grow");

        #[cfg(target_os = "linux")]
        if let Ok(reach_out) = std::env::var("TURTLES_REACH_OUT")
            && let Some(target_name) = Path::new(&reach_out).file_name()
        {
            for entry in std::fs::read_dir("/proc/self/fd").expect("read /proc/self/fd") {
                if let Ok(entry) = entry
                    && let Ok(link) = std::fs::read_link(entry.path())
                {
                    assert_ne!(link.file_name(), Some(target_name));
                }
            }
        }

        #[cfg(windows)]
        if let Ok(reach_out) = std::env::var("TURTLES_REACH_OUT") {
            use std::os::windows::fs::OpenOptionsExt;
            let probe = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&reach_out)
                .expect("exclusive open must succeed with zero retained reach handle");
            drop(probe);
        }

        assert_eq!(sum, 30);
    }
}
"#,
    )
    .unwrap();

    let before = snapshot_tree_blake3(ws.path());

    let direct = turtles_bin()
        .current_dir(ws.path())
        .args(["-q", "run", "--output-dir", "target/turtles/v2-direct"])
        .output()
        .unwrap();
    let via_cargo = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--output-dir",
            "target/turtles/v2-cargo",
        ])
        .output()
        .unwrap();

    for (label, out, out_dir) in [
        ("turtles", &direct, "target/turtles/v2-direct"),
        ("cargo-turtles", &via_cargo, "target/turtles/v2-cargo"),
    ] {
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label} must exit 0, stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "{label} stdout must be empty");
        assert!(out.stderr.is_empty(), "{label} stderr must be empty");

        let report_path = ws.path().join(out_dir).join("report.json");
        let report = read_report_json(fs::File::open(&report_path).unwrap()).unwrap();
        assert_eq!(report.exit_code, ExitCode::Success);
        assert!(report.baseline.ready);
        assert!(report.baseline.passed);
        assert!(
            report.verdicts.caught > 0,
            "{label} expected caught mutants > 0"
        );
        assert_eq!(report.verdicts.missed, 0);
        assert_eq!(report.verdicts.no_coverage, 0);
    }

    assert_eq!(
        snapshot_tree_blake3(ws.path()),
        before,
        "target workspace must remain BLAKE3-immutable"
    );
}
