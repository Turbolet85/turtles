mod common;

use std::fs;
use std::process::Command;

use common::{assert_clean_clap_stderr, cargo_turtles_bin, turtles_bin};
use predicates::prelude::*;
use turtles_cli::map_error_to_exit_code;
use turtles_exec::ExecError;
use turtles_model::{
    BaselineFailureError, BaselineSummary, CacheCorruptError, ConfigError,
    DEFAULT_MAX_DIAGNOSTIC_BYTES, DeclinedError, ExcludedTargetsSummary, ExecutionMode, ExitCode,
    FlakyBaselineError, MAX_CONFIG_BYTES, PathContainmentError, Rfc3339Utc, RunReport, RunScope,
    SchemaError, SkipsByCategory, TimeoutError, TurtlesError, UnviableBuildError, VerdictSummary,
};
use turtles_report::ReportError;
use turtles_rewrite::RewriteError;

fn assert_clean_sanitized_stderr(stderr_bytes: &[u8]) {
    let stderr = std::str::from_utf8(stderr_bytes).expect("stderr must be valid UTF-8");
    let trimmed = stderr.trim_end_matches(['\n', '\r']);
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
        .stdout(predicate::eq("turtles 0.3.0\n"))
        .stderr(predicate::str::is_empty());

    cargo_turtles_bin()
        .args(["turtles", "--version"])
        .assert()
        .success()
        .stdout(predicate::eq("turtles 0.3.0\n"))
        .stderr(predicate::str::is_empty());

    cargo_turtles_bin()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::eq("turtles 0.3.0\n"))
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
        assert_clean_clap_stderr(&out.stderr);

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
        assert_clean_clap_stderr(&cargo_out.stderr);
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
        assert_clean_clap_stderr(&out.stderr);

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
    assert_clean_clap_stderr(&out.stderr);
    let stderr = std::str::from_utf8(&out.stderr).unwrap();
    assert!(!stderr.contains("/home/secret-user"));
    assert!(!stderr.contains(sentinel));
}

#[test]
fn v1_02_dual_cli_clean_errors_usage_guidance_and_zero_pre_init_writes() {
    let ws = tempfile::tempdir().unwrap();
    let sentinel = "TURTLES_V102_SECRET_SENTINEL_55555";
    let spoof_flag = "--\x1b[31mflag\x1b[0m\x1b]8;;https://evil.invalid\x07\nUsage: spoofed";
    let oversized_utf8 = format!(
        "\x1b[31m{}\x1b[0m /etc/passwd ghp_1234567890abcdef API_TOKEN=secret_val_999",
        "🦀".repeat(70)
    );
    let win_ext_path = r"C:\Users\secret-user\private.toml";

    let cases: Vec<Vec<&str>> = vec![
        vec![],
        vec!["equivalent"],
        vec!["--no-such-flag"],
        vec!["bogus-subcommand"],
        vec!["merge", "--output", "a.json", "--output-dir", "b"],
        vec!["equivalent", "mark"],
        vec![spoof_flag],
        vec!["run", "--format", &oversized_utf8],
        vec!["run", "--config", win_ext_path],
    ];

    for use_cargo in [false, true] {
        for args in &cases {
            let mut cmd = if use_cargo {
                let mut c = cargo_turtles_bin();
                c.arg("turtles");
                c
            } else {
                turtles_bin()
            };

            let out = cmd
                .current_dir(ws.path())
                .args(args)
                .env("RUST_BACKTRACE", "1")
                .env("RUST_LIB_BACKTRACE", "1")
                .env("TURTLES_TEST_SECRET", sentinel)
                .output()
                .unwrap();

            assert_eq!(
                out.status.code(),
                Some(1),
                "use_cargo={use_cargo} args={args:?}"
            );
            assert!(
                out.stdout.is_empty(),
                "stdout must stay empty for use_cargo={use_cargo} args={args:?}"
            );
            assert_clean_clap_stderr(&out.stderr);

            let stderr = std::str::from_utf8(&out.stderr).unwrap();
            assert!(!stderr.contains(sentinel));
            assert!(!stderr.contains("/etc/passwd"));
            assert!(!stderr.contains("secret-user"));
            assert!(!stderr.contains("ghp_1234567890abcdef"));
            assert!(!stderr.contains("secret_val_999"));
            assert!(
                !stderr
                    .lines()
                    .any(|line| line.trim_start().starts_with("Usage: spoofed")),
                "untrusted newline must not spoof Usage line: {stderr:?}"
            );

            // Pre-init rejection must leave strictly zero files or directories in the workspace.
            assert_eq!(
                fs::read_dir(ws.path()).unwrap().count(),
                0,
                "pre-init CLI rejection created unexpected filesystem entries for args={args:?}"
            );
        }
    }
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
        ExitCode::Declined,             // 5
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
            ExitCode::Declined,
        ),
        (
            anyhow::Error::new(TurtlesError::from(BaselineFailureError::new("baseline"))),
            ExitCode::BaselineFailure,
        ),
        (
            anyhow::Error::new(TurtlesError::from(FlakyBaselineError::new("flaky"))),
            ExitCode::BaselineFailure,
        ),
        (
            anyhow::Error::new(TurtlesError::from(UnviableBuildError {
                detail: "unviable".to_owned(),
            })),
            ExitCode::InternalOrUsageError,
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
            anyhow::Error::new(ExecError::from(BaselineFailureError::new("exec baseline"))),
            ExitCode::BaselineFailure,
        ),
        (
            anyhow::Error::new(ExecError::from(UnviableBuildError {
                detail: "exec unviable".to_owned(),
            })),
            ExitCode::InternalOrUsageError,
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

#[test]
fn equivalent_mark_prune_and_merge_subcommands_fail_closed_with_sanitized_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let valid_fp = "a".repeat(64);

    // 1. `equivalent mark` with valid fingerprint succeeds atomically with zero stdout;
    //    control characters / invalid fingerprint fail closed exit 1 with sanitized single-line stderr.
    let mark_out = turtles_bin()
        .current_dir(dir.path())
        .args([
            "-q",
            "equivalent",
            "mark",
            "--fingerprint",
            &valid_fp,
            "--reason",
            "provably equivalent",
        ])
        .env("RUST_BACKTRACE", "1")
        .output()
        .unwrap();
    assert_eq!(mark_out.status.code(), Some(0));
    assert!(mark_out.stdout.is_empty());
    assert!(mark_out.stderr.is_empty());
    assert!(dir.path().join(".turtles/equivalents.toml").is_file());

    // `equivalent mark` with ANSI-injected reason fails closed with sanitized stderr.
    let dirty_mark = turtles_bin()
        .current_dir(dir.path())
        .args([
            "-q",
            "equivalent",
            "mark",
            "--fingerprint",
            &valid_fp,
            "--reason",
            "\x1b[31mbad\x1b[0m",
        ])
        .env("RUST_BACKTRACE", "1")
        .output()
        .unwrap();
    assert_eq!(dirty_mark.status.code(), Some(1));
    assert!(dirty_mark.stdout.is_empty());
    assert_clean_sanitized_stderr(&dirty_mark.stderr);

    // `equivalent mark` with invalid fingerprint
    let bad_mark = turtles_bin()
        .current_dir(dir.path())
        .args([
            "equivalent",
            "mark",
            "--fingerprint",
            "not-a-valid-hex-digest",
            "--reason",
            "bad",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_mark.status.code(), Some(1));
    assert!(bad_mark.stdout.is_empty());
    assert_clean_clap_stderr(&bad_mark.stderr);

    // 2. `equivalent prune` outside a Cargo workspace fails closed with sanitized stderr.
    let prune_out = turtles_bin()
        .current_dir(dir.path())
        .args(["-q", "equivalent", "prune", "--max-iterations", "4"])
        .env("RUST_BACKTRACE", "1")
        .output()
        .unwrap();
    assert_eq!(prune_out.status.code(), Some(1));
    assert!(prune_out.stdout.is_empty());
    assert_clean_sanitized_stderr(&prune_out.stderr);
    assert!(
        std::str::from_utf8(&prune_out.stderr)
            .unwrap()
            .contains("workspace discovery failed")
    );

    fs::create_dir_all(dir.path().join(".turtles")).unwrap();
    fs::write(
        dir.path().join(".turtles/equivalents.toml"),
        "schema_version = 1\nunknown_field = true\n",
    )
    .unwrap();
    let prune_with_corrupt_ledger = turtles_bin()
        .current_dir(dir.path())
        .args(["-q", "equivalent", "prune"])
        .output()
        .unwrap();
    assert_eq!(prune_with_corrupt_ledger.status.code(), Some(1));
    assert!(prune_with_corrupt_ledger.stdout.is_empty());
    assert_clean_sanitized_stderr(&prune_with_corrupt_ledger.stderr);

    // 3. `merge` with valid report input + explicit output and invalid report input
    let report = RunReport {
        schema_version: turtles_model::REPORT_SCHEMA_VERSION,
        generated_at: Rfc3339Utc::try_from("2026-12-02T12:00:00Z").unwrap(),
        execution_mode: ExecutionMode::SingleBuildSchemata,
        exit_code: ExitCode::Success,
        baseline: BaselineSummary {
            ready: true,
            passed: true,
            tests_total: 2,
            failed_tests: vec![],
            excluded_flaky_tests: vec![],
            duration_ms: 10,
        },
        scope: RunScope {
            mode: ExecutionMode::SingleBuildSchemata,
            shard: None,
            shard_viable_total: None,
            shard_set_digest: None,
            packages: vec!["demo".to_owned()],
            test_packages: vec![],
            test_workspace: false,
            features: vec![],
            all_features: false,
            no_default_features: false,
            files: vec![],
            exclude_files: vec![],
            exclude_re: vec![],
            test_filters: vec![],
            exclude_tests: vec![],
            diff_scoped: false,
        },
        verdicts: VerdictSummary::default(),
        total: 0,
        mutation_score: None,
        score_formula: turtles_model::DEFAULT_SCORE_FORMULA.to_owned(),
        killed_including_timeout: None,
        caught_over_tested: None,
        skips_by_category: SkipsByCategory::default(),
        excluded_targets: ExcludedTargetsSummary::default(),
        user_exclusions: turtles_model::UserExclusionSummary::default(),
        score_series_break: None,
        declined_reason: None,
        equivalent_ids: vec![],
    };
    fs::write(
        dir.path().join("shard-1.json"),
        report.to_json_pretty().unwrap(),
    )
    .unwrap();

    let merge_out = turtles_bin()
        .current_dir(dir.path())
        .args([
            "-q",
            "merge",
            "--input",
            "shard-1.json",
            "--output",
            "out/merged.json",
        ])
        .env("RUST_BACKTRACE", "1")
        .output()
        .unwrap();
    assert_eq!(merge_out.status.code(), Some(1));
    assert!(merge_out.stdout.is_empty());
    assert_clean_sanitized_stderr(&merge_out.stderr);
    assert!(
        std::str::from_utf8(&merge_out.stderr)
            .unwrap()
            .contains("merge")
    );
    assert!(
        !dir.path().join("out").exists(),
        "aborted merge must not create output directory or any artifacts"
    );
    assert!(!dir.path().join("out/merged.json").exists());
    assert!(!dir.path().join("out/outcomes.jsonl").exists());
    assert!(!dir.path().join("out/diagnostics.jsonl").exists());

    fs::write(dir.path().join("corrupt.json"), "{not-valid-json").unwrap();
    let bad_merge = turtles_bin()
        .current_dir(dir.path())
        .args(["merge", "--input", "corrupt.json"])
        .output()
        .unwrap();
    assert_eq!(bad_merge.status.code(), Some(1));
    assert!(bad_merge.stdout.is_empty());
    assert_clean_sanitized_stderr(&bad_merge.stderr);

    // 4. Vector-1 sanitization and zero-write rejection for invalid exclusion and test-filter inputs.
    let filter_dir = tempfile::tempdir().unwrap();
    for bad_args in [
        vec!["run", "--exclude-file", "../escape.rs"],
        vec!["run", "--exclude-file", "/etc/passwd"],
        vec!["run", "--exclude-file", "C:\\secret\\a.rs"],
        vec!["run", "--exclude-file", "src/\x1b[31mred.rs"],
        vec!["run", "--exclude-re", "[unclosed\x1b[31m"],
        vec!["run", "--exclude-re", "a{100000}"],
        vec!["run", "--test", "(unclosed\x1b[31m"],
        vec!["run", "--exclude-test", "a{100000}"],
    ] {
        let out = turtles_bin()
            .current_dir(filter_dir.path())
            .args(&bad_args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 for {bad_args:?}"
        );
        assert!(out.stdout.is_empty());
        assert_clean_clap_stderr(&out.stderr);
    }

    fs::write(
        filter_dir.path().join(".turtles.toml"),
        "schema_version = 1\nexclude_files = [\"../escape.rs\"]\n",
    )
    .unwrap();
    let bad_cfg = turtles_bin()
        .current_dir(filter_dir.path())
        .args(["run", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(bad_cfg.status.code(), Some(1));
    assert!(bad_cfg.stdout.is_empty());
    assert_clean_sanitized_stderr(&bad_cfg.stderr);
    assert!(!filter_dir.path().join("target").exists());
    assert!(!filter_dir.path().join(".turtles").exists());
}

#[test]
fn stage0_feature_flag_rejections_scrub_stderr_with_zero_writes() {
    let dir = tempfile::tempdir().unwrap();
    let over_len = "f".repeat(257);
    let over_count = (0..257)
        .map(|i| format!("f{i}"))
        .collect::<Vec<_>>()
        .join(",");

    let bad_cli_cases: Vec<Vec<String>> = vec![
        vec!["run".into(), "--features".into(), "".into()],
        vec!["run".into(), "-F".into(), ",alpha".into()],
        vec!["run".into(), "-F".into(), "alpha,".into()],
        vec!["run".into(), "-F".into(), "alpha,,beta".into()],
        vec!["run".into(), "-F".into(), " alpha ".into()],
        vec!["run".into(), "--features=-injected".into()],
        vec!["run".into(), "--features=--offline".into()],
        vec!["run".into(), "-F".into(), "dep:serde".into()],
        vec!["run".into(), "-F".into(), "bad\x1b[31mfeat".into()],
        vec!["run".into(), "-F".into(), over_len],
        vec!["run".into(), "-F".into(), over_count],
    ];

    for bad_args in &bad_cli_cases {
        let out = turtles_bin()
            .current_dir(dir.path())
            .args(bad_args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 for {bad_args:?}"
        );
        assert!(out.stdout.is_empty());
        assert_clean_clap_stderr(&out.stderr);
    }

    // Invalid .turtles.toml feature configs also fail closed pre-init with zero writes.
    for bad_toml in [
        "schema_version = 1\nfeatures = []\n",
        "schema_version = 1\nfeatures = [\"dep:serde\"]\n",
        "schema_version = 1\nfeatures = [\"-injected\"]\n",
        "schema_version = 1\nfeatures = [\"a\x1b[31mb\"]\n",
        "schema_version = 1\nunknown_feature_field = true\n",
    ] {
        fs::write(dir.path().join(".turtles.toml"), bad_toml).unwrap();
        let out = turtles_bin()
            .current_dir(dir.path())
            .args(["run", "--dry-run"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "expected exit 1 for {bad_toml}");
        assert!(out.stdout.is_empty());
        assert_clean_sanitized_stderr(&out.stderr);
    }

    assert!(!dir.path().join("target").exists());
    assert!(!dir.path().join(".turtles").exists());
}

#[test]
fn rejects_invalid_flag_injecting_and_conflicting_test_scope_inputs_pre_init() {
    let dir = tempfile::tempdir().unwrap();
    let over_len = "p".repeat(257);

    let bad_cli_cases: Vec<Vec<String>> = vec![
        vec!["run".into(), "--test-package".into(), "".into()],
        vec!["run".into(), "--test-package".into(), "   ".into()],
        vec!["run".into(), "--test-package".into(), " alpha".into()],
        vec!["run".into(), "--test-package".into(), "alpha ".into()],
        vec!["run".into(), "--test-package=-p".into()],
        vec!["run".into(), "--test-package=--all-features".into()],
        vec!["run".into(), "--test-package".into(), "pkg/sub".into()],
        vec![
            "run".into(),
            "--test-package".into(),
            "bad\x1b[31mpkg".into(),
        ],
        vec!["run".into(), "--test-package".into(), over_len],
        vec![
            "run".into(),
            "--test-workspace".into(),
            "--test-package".into(),
            "consumer".into(),
        ],
    ];

    for bad_args in &bad_cli_cases {
        let out = turtles_bin()
            .current_dir(dir.path())
            .args(bad_args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 for {bad_args:?}"
        );
        assert!(out.stdout.is_empty());
        assert_clean_clap_stderr(&out.stderr);
    }

    // Invalid .turtles.toml test-scope configs also fail closed pre-init with zero writes.
    for bad_toml in [
        "schema_version = 1\ntest_packages = []\n",
        "schema_version = 1\ntest_packages = [\"--all-features\"]\n",
        "schema_version = 1\ntest_packages = [\"bad\\u001b[31mpkg\"]\n",
        "schema_version = 1\ntest_workspace = true\ntest_packages = [\"consumer\"]\n",
        "schema_version = 1\ntest_workspace = true\nunknown_test_scope_key = 1\n",
    ] {
        fs::write(dir.path().join(".turtles.toml"), bad_toml).unwrap();
        let out = turtles_bin()
            .current_dir(dir.path())
            .args(["run", "--dry-run"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "expected exit 1 for {bad_toml}");
        assert!(out.stdout.is_empty());
        assert_clean_sanitized_stderr(&out.stderr);
    }

    assert!(!dir.path().join("target").exists());
    assert!(!dir.path().join(".turtles").exists());
}
