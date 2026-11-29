use std::fs;
use std::process::Command;

use assert_cmd::Command as AssertCommand;
use predicates::prelude::*;
use turtles_cli::map_error_to_exit_code;
use turtles_exec::ExecError;
use turtles_model::{
    BaselineFailureError, CacheCorruptError, ConfigError, DEFAULT_MAX_DIAGNOSTIC_BYTES,
    DeclinedError, ExitCode, FlakyBaselineError, MAX_CONFIG_BYTES, PathContainmentError,
    SchemaError, TimeoutError, TurtlesError, UnviableBuildError,
};
use turtles_report::ReportError;
use turtles_rewrite::RewriteError;

fn turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_turtles"))
}

fn cargo_turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_cargo-turtles"))
}

fn assert_clean_sanitized_stderr(stderr_bytes: &[u8]) {
    let stderr = std::str::from_utf8(stderr_bytes).expect("stderr must be valid UTF-8");
    let trimmed = stderr.trim_end_matches('\n');
    assert!(!trimmed.is_empty(), "expected non-empty stderr diagnostic");
    assert_eq!(
        trimmed.lines().count(),
        1,
        "stderr must be a single sanitized line, got: {trimmed:?}"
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
        "stderr contained raw control or escape bytes: {trimmed:?}"
    );
    assert!(
        !trimmed
            .chars()
            .any(|c| (0x80..=0x9f).contains(&u32::from(c))),
        "stderr contained C1 control characters: {trimmed:?}"
    );
    assert!(
        !trimmed.contains("stack backtrace:")
            && !trimmed.contains("std::panicking")
            && !trimmed.contains("RUST_BACKTRACE"),
        "stderr leaked backtrace information: {trimmed:?}"
    );
}

#[test]
fn dual_binaries_report_identical_version_and_strip_cargo_subcommand() {
    turtles_bin()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::eq("turtles 0.1.0\n"))
        .stderr(predicate::str::is_empty());

    cargo_turtles_bin()
        .args(["turtles", "--version"])
        .assert()
        .success()
        .stdout(predicate::eq("turtles 0.1.0\n"))
        .stderr(predicate::str::is_empty());

    cargo_turtles_bin()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::eq("turtles 0.1.0\n"))
        .stderr(predicate::str::is_empty());
}

#[test]
fn malformed_flags_and_unknown_options_fail_closed_with_exit_1_and_zero_stdout() {
    let cases: &[&[&str]] = &[
        &["run", "--shard", "0/4"],
        &["run", "--shard", "5/4"],
        &["run", "--shard", "not-a-shard"],
        &["run", "--timeout-multiplier", "0"],
        &["run", "--timeout-multiplier", "-3.5"],
        &["run", "--timeout-multiplier", "NaN"],
        &["run", "--timeout-multiplier", "inf"],
        &["run", "--timeout-multiplier", "10000"],
        &["--definitely-unknown-flag"],
    ];

    for args in cases {
        let out = turtles_bin()
            .args(*args)
            .env("RUST_BACKTRACE", "1")
            .env("RUST_LIB_BACKTRACE", "1")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        assert!(out.stdout.is_empty(), "stdout must be empty for {args:?}");
        assert_clean_sanitized_stderr(&out.stderr);

        let mut cargo_args = vec!["turtles"];
        cargo_args.extend_from_slice(args);
        let cargo_out = cargo_turtles_bin()
            .args(&cargo_args)
            .env("RUST_BACKTRACE", "1")
            .env("RUST_LIB_BACKTRACE", "1")
            .output()
            .unwrap();
        assert_eq!(
            cargo_out.status.code(),
            Some(1),
            "cargo args={cargo_args:?}"
        );
        assert!(cargo_out.stdout.is_empty());
        assert_clean_sanitized_stderr(&cargo_out.stderr);
    }
}

#[test]
fn ansi_osc_injection_oversized_args_external_paths_and_ambient_env_are_scrubbed() {
    let sentinel = "TURTLES_SECRET_SENTINEL_987654321";
    let injection = format!(
        "\x1b[31mred\x1b[0m\x1b]8;;https://evil.invalid\x07click\x1b]8;;\x07/home/secret-user/creds.pem{}",
        "A".repeat(1200)
    );

    for use_cargo_bin in [false, true] {
        let mut cmd = if use_cargo_bin {
            let mut c = cargo_turtles_bin();
            c.arg("turtles");
            c
        } else {
            turtles_bin()
        };

        let out = cmd
            .args(["run", "--shard", &injection])
            .env("RUST_BACKTRACE", "1")
            .env("RUST_LIB_BACKTRACE", "1")
            .env("TURTLES_TEST_SECRET", sentinel)
            .output()
            .unwrap();

        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_clean_sanitized_stderr(&out.stderr);

        let stderr = std::str::from_utf8(&out.stderr).unwrap();
        assert!(!stderr.contains(sentinel));
        assert!(!stderr.contains("secret-user"));
        assert!(!stderr.contains("creds.pem"));
    }

    // Explicit external path passed to --config must be scrubbed and rejected fail-closed.
    let out = turtles_bin()
        .args(["run", "--config", "/home/secret-user/private/turtles.toml"])
        .env("RUST_BACKTRACE", "1")
        .env("RUST_LIB_BACKTRACE", "1")
        .env("TURTLES_TEST_SECRET", sentinel)
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_clean_sanitized_stderr(&out.stderr);
    let stderr = std::str::from_utf8(&out.stderr).unwrap();
    assert!(!stderr.contains("/home/secret-user"));
    assert!(!stderr.contains(sentinel));
}

#[test]
fn invalid_or_oversized_turtles_toml_fails_closed_with_exit_1_and_zero_stdout() {
    let dir = tempfile::tempdir().unwrap();

    fs::write(
        dir.path().join(".turtles.toml"),
        "schema_version = 1\nunknown_key = true\n",
    )
    .unwrap();

    let out = turtles_bin()
        .current_dir(dir.path())
        .arg("run")
        .env("RUST_BACKTRACE", "1")
        .env("RUST_LIB_BACKTRACE", "1")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_clean_sanitized_stderr(&out.stderr);

    // Oversized .turtles.toml (> 256 KiB) must be rejected before parsing.
    fs::write(
        dir.path().join(".turtles.toml"),
        vec![b' '; MAX_CONFIG_BYTES + 1],
    )
    .unwrap();
    let out_large = turtles_bin()
        .current_dir(dir.path())
        .arg("run")
        .env("RUST_BACKTRACE", "1")
        .env("RUST_LIB_BACKTRACE", "1")
        .output()
        .unwrap();
    assert_eq!(out_large.status.code(), Some(1));
    assert!(out_large.stdout.is_empty());
    assert_clean_sanitized_stderr(&out_large.stderr);
}

#[test]
fn panic_hook_subprocess_scrubs_ansi_osc_host_paths_and_suppresses_backtraces() {
    if std::env::var_os("TURTLES_TEST_TRIGGER_PANIC_HOOK").is_some() {
        turtles_cli::install_sanitizing_panic_hook();
        panic!(
            "\x1b[31mboom\x1b[0m \x1b]8;;https://evil.invalid\x07link\x1b]8;;\x07 at /home/secret-user/private/creds.pem {}",
            "Z".repeat(400)
        );
    }

    let workspace = tempfile::tempdir().unwrap();
    let sentinel = "TURTLES_PANIC_ENV_SENTINEL_42";
    let exe = std::env::current_exe().expect("current test executable path");

    let output = Command::new(exe)
        .current_dir(workspace.path())
        .args([
            "--exact",
            "panic_hook_subprocess_scrubs_ansi_osc_host_paths_and_suppresses_backtraces",
            "--nocapture",
        ])
        .env("TURTLES_TEST_TRIGGER_PANIC_HOOK", "1")
        .env("RUST_BACKTRACE", "1")
        .env("RUST_LIB_BACKTRACE", "1")
        .env("TURTLES_SECRET_VAR", sentinel)
        .output()
        .expect("spawn child test binary via Command::output");

    assert!(
        !output.status.success(),
        "child panic test must exit non-zero"
    );
    assert_clean_sanitized_stderr(&output.stderr);

    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert!(
        stderr.starts_with("turtles: internal panic"),
        "unexpected panic hook stderr: {stderr:?}"
    );
    assert!(!stderr.contains("secret-user"));
    assert!(!stderr.contains("creds.pem"));
    assert!(!stderr.contains(sentinel));
    assert!(stderr.contains("<external-path>"));

    // Panic hook itself must never write panic payload, escapes, paths, or backtraces to stdout.
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!stdout.contains("turtles: internal panic"));
    assert!(!stdout.contains("secret-user"));
    assert!(!stdout.contains("creds.pem"));
    assert!(!stdout.contains(sentinel));
    assert!(!stdout.contains('\x1b'));
    assert!(!stdout.contains('\x07'));
    assert!(!stdout.contains("stack backtrace:"));
}

#[test]
fn full_exit_code_precedence_matrix_and_l1_l2_error_mappings() {
    // Precedence contract: 1 > 4 > 5 > 2 > 3 > 0
    let rank_order = [
        ExitCode::InternalOrUsageError, // 1
        ExitCode::BaselineFailure,      // 4
        ExitCode::UnviableBuild,        // 5
        ExitCode::MissedMutant,         // 2
        ExitCode::Timeout,              // 3
        ExitCode::Success,              // 0
    ];

    for (i, &high) in rank_order.iter().enumerate() {
        for &low in &rank_order[i..] {
            assert_eq!(high.combine(low), high);
            assert_eq!(low.combine(high), high);
        }
    }

    // Composite folds across all permutations of subsets must select the highest-precedence code.
    for &a in &ExitCode::ALL {
        for &b in &ExitCode::ALL {
            for &c in &ExitCode::ALL {
                let expected = [a, b, c]
                    .into_iter()
                    .max_by_key(|code| code.precedence())
                    .unwrap();
                assert_eq!(a.combine(b).combine(c), expected);
                assert_eq!(c.combine(b).combine(a), expected);
            }
        }
    }

    let error_cases: Vec<(anyhow::Error, ExitCode)> = vec![
        (
            anyhow::Error::new(TurtlesError::from(ConfigError::InvalidUtf8)),
            ExitCode::InternalOrUsageError,
        ),
        (
            anyhow::Error::new(TurtlesError::from(SchemaError::InvalidUtf8)),
            ExitCode::InternalOrUsageError,
        ),
        (
            anyhow::Error::new(TurtlesError::from(PathContainmentError::NotFound {
                path: "x".to_owned(),
            })),
            ExitCode::InternalOrUsageError,
        ),
        (
            anyhow::Error::new(TurtlesError::from(CacheCorruptError {
                detail: "corrupt".to_owned(),
            })),
            ExitCode::InternalOrUsageError,
        ),
        (
            anyhow::Error::new(TurtlesError::from(DeclinedError {
                detail: "declined".to_owned(),
            })),
            ExitCode::InternalOrUsageError,
        ),
        (
            anyhow::Error::new(TurtlesError::from(BaselineFailureError {
                detail: "baseline".to_owned(),
            })),
            ExitCode::BaselineFailure,
        ),
        (
            anyhow::Error::new(TurtlesError::from(FlakyBaselineError {
                detail: "flaky".to_owned(),
            })),
            ExitCode::BaselineFailure,
        ),
        (
            anyhow::Error::new(TurtlesError::from(UnviableBuildError {
                detail: "unviable".to_owned(),
            })),
            ExitCode::UnviableBuild,
        ),
        (
            anyhow::Error::new(TurtlesError::MissedMutants {
                missed: 1,
                no_coverage: 0,
            }),
            ExitCode::MissedMutant,
        ),
        (
            anyhow::Error::new(TurtlesError::from(TimeoutError {
                detail: "timeout".to_owned(),
            })),
            ExitCode::Timeout,
        ),
        (
            anyhow::Error::new(RewriteError::NotYetImplemented { operation: "mark" }),
            ExitCode::InternalOrUsageError,
        ),
        (
            anyhow::Error::new(ExecError::Cancelled),
            ExitCode::InternalOrUsageError,
        ),
        (
            anyhow::Error::new(ExecError::from(BaselineFailureError {
                detail: "exec baseline".to_owned(),
            })),
            ExitCode::BaselineFailure,
        ),
        (
            anyhow::Error::new(ExecError::from(UnviableBuildError {
                detail: "exec unviable".to_owned(),
            })),
            ExitCode::UnviableBuild,
        ),
        (
            anyhow::Error::new(ExecError::from(TimeoutError {
                detail: "exec timeout".to_owned(),
            })),
            ExitCode::Timeout,
        ),
        (
            anyhow::Error::new(ReportError::NotYetImplemented { operation: "merge" }),
            ExitCode::InternalOrUsageError,
        ),
    ];

    for (err, expected) in error_cases {
        assert_eq!(map_error_to_exit_code(&err), expected);
    }
}
