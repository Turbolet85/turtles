mod common;

use std::ffi::OsString;
use std::fs;
use std::time::{Duration, Instant};

use common::{NoopResplicer, cargo_bin, mid, rel, write_file};
use turtles_exec::{
    BaselineCheckOutcome, BaselineCommandRunner, BaselineRunConfig, CancellationToken,
    DiscoverOptions, ExecError, IsolatedCommandOutput, IsolatedCommandSpec, MUTANT_ID_ENV,
    ProcessBaselineCommandRunner, ProcessCargoBuildRunner, PruneConfig, ScratchOptions,
    SystemClock, discover_baseline_tests, discover_workspace, prepare_scratch,
    prune_and_build_workspace, run_baseline_and_build_reach_graph, run_baseline_checked,
    run_isolated_command,
};
use turtles_model::{
    AttributionSpan, CanonicalTestKey, ConfigError, DEFAULT_MAX_DIAGNOSTIC_BYTES, ExitCode,
    MutantSpanKind, TestFilterPattern, TimeoutMultiplier, TurtlesError, WorkspaceAttributionMap,
};

#[test]
fn multi_crate_parallel_baseline_keys_filters_cargo_env_sibling_expansion_and_zero_reach() {
    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ws");
    let sentinel_dir = tempfile::tempdir().unwrap();
    let sentinel_path = sentinel_dir.path().join("harness_false_ran.sentinel");
    let sentinel_literal = sentinel_path.to_string_lossy().replace('\\', "/");

    write_file(
        &ws_root.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/alpha", "crates/beta"]
resolver = "2"
"#,
    );

    write_file(
        &ws_root.join("crates/alpha/Cargo.toml"),
        r#"[package]
name = "alpha"
version = "0.1.0"
edition = "2024"
publish = false

[[test]]
name = "no_harness"
harness = false
"#,
    );
    write_file(
        &ws_root.join("crates/alpha/src/lib.rs"),
        r#"pub fn calc(a: i32, b: i32) -> i32 {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => a - b,
        2 => a * b,
        _ => a + b,
    }
}

#[cfg(test)]
mod tests {
    use super::calc;

    #[test]
    fn shared_name() {
        assert_eq!(calc(3, 4), 7);
    }

    #[test]
    #[ignore = "must be excluded from baseline"]
    fn ignored_boom() {
        panic!("ignored test must never run during baseline");
    }

    #[test]
    fn reads_cargo_env() {
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
            .expect("CARGO_MANIFEST_DIR must be injected")
            .replace('\\', "/");
        assert!(
            manifest_dir.ends_with("/crates/alpha"),
            "unexpected CARGO_MANIFEST_DIR: {manifest_dir}"
        );
        assert_eq!(
            std::env::var("CARGO_PKG_NAME").expect("CARGO_PKG_NAME must be injected"),
            "alpha"
        );
    }
}
"#,
    );
    write_file(
        &ws_root.join("crates/alpha/tests/int_api.rs"),
        r#"#[test]
fn shared_name() {
    assert_eq!(alpha::calc(10, 5), 15);
}
"#,
    );
    write_file(
        &ws_root.join("crates/alpha/tests/no_harness.rs"),
        &format!(
            r#"fn main() {{
    let _ = std::fs::write({sentinel_literal:?}, "ran");
    panic!("harness = false target must never be executed");
}}
"#
        ),
    );

    write_file(
        &ws_root.join("crates/beta/Cargo.toml"),
        r#"[package]
name = "beta"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
alpha = { path = "../alpha" }
"#,
    );
    write_file(
        &ws_root.join("crates/beta/src/lib.rs"),
        r#"pub fn combine(a: i32, b: i32) -> i32 {
    alpha::calc(a, b)
}

pub fn unused_helper(x: i32) -> i32 {
    __turtles_runtime::record_reach(3);
    match __turtles_runtime::active_mutant() {
        3 => x - 1,
        4 => x * 2,
        _ => x + 1,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn shared_name() {
        assert_eq!(super::combine(6, 7), 13);
    }
}
"#,
    );

    let ws = discover_workspace(
        &ws_root,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
    scratch.inject_runtime(&ws, 4).unwrap();

    let mut attribution_map = WorkspaceAttributionMap::new();
    attribution_map.insert(
        rel("crates/alpha/src/lib.rs"),
        vec![AttributionSpan {
            start_byte: 0,
            end_byte: 50,
            kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
        }],
    );
    attribution_map.insert(
        rel("crates/beta/src/lib.rs"),
        vec![AttributionSpan {
            start_byte: 0,
            end_byte: 50,
            kind: MutantSpanKind::NodeWrapper(vec![mid(3), mid(4)]),
        }],
    );
    let active_ids = vec![mid(1), mid(2), mid(3), mid(4)];
    let mut resplicer = NoopResplicer(attribution_map.clone(), active_ids.clone());
    let cancel = CancellationToken::new();

    let prune_outcome = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        attribution_map,
        active_ids,
        &ProcessCargoBuildRunner,
        &PruneConfig {
            cargo_path: Some(cargo_bin()),
            offline: true,
            ..PruneConfig::default()
        },
        &cancel,
        None,
    )
    .unwrap();

    let cfg = BaselineRunConfig {
        exclude_flaky: false,
        timeout_multiplier: TimeoutMultiplier::try_from(5.0).unwrap(),
        min_timeout_ms: 5_000,
        jobs: 2,
        ..BaselineRunConfig::default()
    };

    // Verify discovery counts explicitly.
    let discovery = discover_baseline_tests(
        &ws,
        &scratch,
        &prune_outcome.compiled_test_binaries,
        &ProcessBaselineCommandRunner,
        &cfg,
        &cancel,
    )
    .unwrap();
    assert_eq!(discovery.skipped_ignored, 1);
    assert_eq!(discovery.skipped_harness_false, 1);
    assert_eq!(discovery.tests.len(), 4);
    assert!(!sentinel_path.exists(), "harness=false must never spawn");

    // Run baseline with jobs = 2 parallel execution.
    let clock = SystemClock::new();
    let outcome = run_baseline_and_build_reach_graph(
        &ws,
        &scratch,
        &prune_outcome,
        4,
        &ProcessBaselineCommandRunner,
        &clock,
        &cfg,
        &cancel,
    )
    .unwrap();

    assert!(!sentinel_path.exists(), "harness=false must never spawn");
    assert!(outcome.summary.ready);
    assert!(outcome.summary.passed);
    assert_eq!(outcome.summary.tests_total, 4);
    assert!(outcome.summary.failed_tests.is_empty());
    assert!(outcome.summary.excluded_flaky_tests.is_empty());

    let alpha_cargo_env =
        CanonicalTestKey::from_parts("alpha", "lib", "alpha", "tests::reads_cargo_env").unwrap();
    let alpha_unit =
        CanonicalTestKey::from_parts("alpha", "lib", "alpha", "tests::shared_name").unwrap();
    let alpha_int =
        CanonicalTestKey::from_parts("alpha", "test", "int_api", "shared_name").unwrap();
    let beta_unit =
        CanonicalTestKey::from_parts("beta", "lib", "beta", "tests::shared_name").unwrap();

    // Deterministic CanonicalTestKey ordering regardless of jobs = 2 completion order.
    assert_eq!(
        outcome.active_tests,
        vec![
            alpha_cargo_env.clone(),
            alpha_unit.clone(),
            alpha_int.clone(),
            beta_unit.clone(),
        ]
    );
    for key in &outcome.active_tests {
        let timing = &outcome.timings[key];
        assert!(timing.timeout_limit_ms >= 5_000);
    }

    // Cross-crate reach + representative site_id = 1 expanded to sibling {1, 2}.
    let expected_reachers = vec![alpha_unit, alpha_int, beta_unit];
    assert_eq!(
        outcome.reach_graph.tests_for_mutant(mid(1)),
        &expected_reachers
    );
    assert_eq!(
        outcome.reach_graph.tests_for_mutant(mid(2)),
        &expected_reachers
    );

    // Zero-reach surviving mutants {3, 4} preserved natively with empty test slices.
    assert!(outcome.reach_graph.tests_for_mutant(mid(3)).is_empty());
    assert!(outcome.reach_graph.tests_for_mutant(mid(4)).is_empty());
    assert_eq!(
        outcome.reach_graph.zero_reach_mutants(),
        vec![mid(3), mid(4)]
    );
}

#[test]
fn baseline_fail_closed_on_failing_and_timed_out_tests_by_default() {
    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("red_ws");
    write_file(
        &ws_root.join("Cargo.toml"),
        "[package]\nname = \"redpkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n",
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        r#"pub fn one() -> i32 {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => 2,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn failing_assertion() {
        assert_eq!(super::one(), 999);
    }
}
"#,
    );

    let ws = discover_workspace(
        &ws_root,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
    scratch.inject_runtime(&ws, 1).unwrap();

    let map = WorkspaceAttributionMap::new();
    let active_ids = vec![mid(1)];
    let mut resplicer = NoopResplicer(map.clone(), active_ids.clone());
    let cancel = CancellationToken::new();
    let prune = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        map,
        active_ids,
        &ProcessCargoBuildRunner,
        &PruneConfig {
            cargo_path: Some(cargo_bin()),
            offline: true,
            ..PruneConfig::default()
        },
        &cancel,
        None,
    )
    .unwrap();

    let err = run_baseline_and_build_reach_graph(
        &ws,
        &scratch,
        &prune,
        1,
        &ProcessBaselineCommandRunner,
        &SystemClock::new(),
        &BaselineRunConfig {
            exclude_flaky: false,
            jobs: 1,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .unwrap_err();
    assert!(matches!(err, ExecError::BaselineFailed(_)));
    assert_eq!(err.exit_code(), ExitCode::BaselineFailure);
    assert!(
        err.to_string()
            .contains("redpkg::lib::redpkg::tests::failing_assertion")
    );

    // Timeout baseline test fails closed with ExitCode::BaselineFailure (4) and reaps promptly.
    let timeout_ws = base.path().join("slow_ws");
    write_file(
        &timeout_ws.join("Cargo.toml"),
        "[package]\nname = \"slowpkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n",
    );
    write_file(
        &timeout_ws.join("src/lib.rs"),
        r#"pub fn v() -> i32 { 1 }
#[cfg(test)]
mod tests {
    #[test]
    fn hangs_baseline() {
        std::thread::sleep(std::time::Duration::from_secs(10));
    }
}
"#,
    );
    let ws2 = discover_workspace(
        &timeout_ws,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch2 = prepare_scratch(&ws2, &ScratchOptions::default(), None).unwrap();
    scratch2.inject_runtime(&ws2, 1).unwrap();
    let mut resplicer2 = NoopResplicer(WorkspaceAttributionMap::new(), vec![]);
    let prune2 = prune_and_build_workspace(
        &scratch2,
        &mut resplicer2,
        WorkspaceAttributionMap::new(),
        vec![],
        &ProcessCargoBuildRunner,
        &PruneConfig {
            cargo_path: Some(cargo_bin()),
            offline: true,
            ..PruneConfig::default()
        },
        &cancel,
        None,
    )
    .unwrap();

    let started = Instant::now();
    let err2 = run_baseline_and_build_reach_graph(
        &ws2,
        &scratch2,
        &prune2,
        1,
        &ProcessBaselineCommandRunner,
        &SystemClock::new(),
        &BaselineRunConfig {
            exclude_flaky: false,
            baseline_test_timeout: Duration::from_millis(200),
            jobs: 1,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .unwrap_err();
    assert!(matches!(err2, ExecError::BaselineFailed(_)));
    assert_eq!(err2.exit_code(), ExitCode::BaselineFailure);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "timed-out baseline test must be reaped promptly"
    );
}

#[test]
fn opt_in_exclude_flaky_retries_once_and_aborts_on_persistent_failure() {
    let base = tempfile::tempdir().unwrap();
    let state_dir = tempfile::tempdir().unwrap();
    let counter_path = state_dir.path().join("flaky.count");
    let counter_literal = counter_path.to_string_lossy().replace('\\', "/");

    let ws_root = base.path().join("flaky_ws");
    write_file(
        &ws_root.join("Cargo.toml"),
        "[package]\nname = \"flakypkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n",
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        &format!(
            r#"pub fn f(x: i32) -> i32 {{
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {{
        1 => x - 1,
        _ => x + 1,
    }}
}}

#[cfg(test)]
mod tests {{
    const COUNTER: &str = {counter_literal:?};

    #[test]
    fn transient_flake() {{
        let prev: u32 = std::fs::read_to_string(COUNTER)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let next = prev + 1;
        std::fs::write(COUNTER, next.to_string()).unwrap();
        assert!(next >= 2, "fail attempt 1, pass attempt 2");
        assert_eq!(super::f(1), 2);
    }}

    #[test]
    fn steady_pass() {{
        assert_eq!(super::f(2), 3);
    }}
}}
"#
        ),
    );

    let ws = discover_workspace(
        &ws_root,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
    scratch.inject_runtime(&ws, 1).unwrap();
    let mut resplicer = NoopResplicer(WorkspaceAttributionMap::new(), vec![mid(1)]);
    let cancel = CancellationToken::new();
    let prune = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        WorkspaceAttributionMap::new(),
        vec![mid(1)],
        &ProcessCargoBuildRunner,
        &PruneConfig {
            cargo_path: Some(cargo_bin()),
            offline: true,
            ..PruneConfig::default()
        },
        &cancel,
        None,
    )
    .unwrap();

    let outcome = run_baseline_and_build_reach_graph(
        &ws,
        &scratch,
        &prune,
        1,
        &ProcessBaselineCommandRunner,
        &SystemClock::new(),
        &BaselineRunConfig {
            exclude_flaky: true,
            jobs: 1,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .unwrap();

    let flaky_key =
        CanonicalTestKey::from_parts("flakypkg", "lib", "flakypkg", "tests::transient_flake")
            .unwrap();
    let steady_key =
        CanonicalTestKey::from_parts("flakypkg", "lib", "flakypkg", "tests::steady_pass").unwrap();
    assert_eq!(outcome.summary.tests_total, 2);
    assert_eq!(outcome.summary.excluded_flaky_tests, vec![flaky_key]);
    assert_eq!(outcome.active_tests, vec![steady_key.clone()]);
    assert_eq!(
        outcome.reach_graph.tests_for_mutant(mid(1)),
        std::slice::from_ref(&steady_key)
    );

    // Persistent failure still aborts fail-closed with exit 4 under exclude_flaky = true.
    let persist_ws = base.path().join("persist_ws");
    write_file(
        &persist_ws.join("Cargo.toml"),
        "[package]\nname = \"persistpkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n",
    );
    write_file(
        &persist_ws.join("src/lib.rs"),
        r#"pub fn f() -> i32 { 1 }
#[cfg(test)]
mod tests {
    #[test]
    fn always_fails() {
        panic!("persistent failure");
    }
}
"#,
    );
    let ws2 = discover_workspace(
        &persist_ws,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch2 = prepare_scratch(&ws2, &ScratchOptions::default(), None).unwrap();
    scratch2.inject_runtime(&ws2, 1).unwrap();
    let mut resplicer2 = NoopResplicer(WorkspaceAttributionMap::new(), vec![]);
    let prune2 = prune_and_build_workspace(
        &scratch2,
        &mut resplicer2,
        WorkspaceAttributionMap::new(),
        vec![],
        &ProcessCargoBuildRunner,
        &PruneConfig {
            cargo_path: Some(cargo_bin()),
            offline: true,
            ..PruneConfig::default()
        },
        &cancel,
        None,
    )
    .unwrap();
    let err = run_baseline_and_build_reach_graph(
        &ws2,
        &scratch2,
        &prune2,
        1,
        &ProcessBaselineCommandRunner,
        &SystemClock::new(),
        &BaselineRunConfig {
            exclude_flaky: true,
            jobs: 1,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .unwrap_err();
    assert!(matches!(err, ExecError::FlakyBaseline(_)));
    assert_eq!(err.exit_code(), ExitCode::BaselineFailure);
}

#[test]
fn real_injected_runtime_exit_101_classifies_as_ipc_contract_not_baseline_failure() {
    struct CorruptMutantIdOnExactRunner;

    impl BaselineCommandRunner for CorruptMutantIdOnExactRunner {
        fn run_command(
            &self,
            spec: &IsolatedCommandSpec,
            cancel: &CancellationToken,
        ) -> Result<IsolatedCommandOutput, ExecError> {
            let mut modified = spec.clone();
            if modified.args.iter().any(|a| a == "--exact") {
                modified.env_set.retain(|(k, _)| k != MUTANT_ID_ENV);
                modified.env_set.push((
                    OsString::from(MUTANT_ID_ENV),
                    OsString::from("corrupt-non-numeric"),
                ));
            }
            run_isolated_command(&modified, cancel)
        }
    }

    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("ipc_ws");
    write_file(
        &ws_root.join("Cargo.toml"),
        "[package]\nname = \"ipcpkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n",
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        r#"pub fn f(x: i32) -> i32 {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => x - 1,
        _ => x + 1,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn invokes_runtime() {
        assert_eq!(super::f(4), 5);
    }
}
"#,
    );

    let ws = discover_workspace(
        &ws_root,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
    scratch.inject_runtime(&ws, 1).unwrap();
    let mut resplicer = NoopResplicer(WorkspaceAttributionMap::new(), vec![mid(1)]);
    let cancel = CancellationToken::new();
    let prune = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        WorkspaceAttributionMap::new(),
        vec![mid(1)],
        &ProcessCargoBuildRunner,
        &PruneConfig {
            cargo_path: Some(cargo_bin()),
            offline: true,
            ..PruneConfig::default()
        },
        &cancel,
        None,
    )
    .unwrap();

    let err = run_baseline_and_build_reach_graph(
        &ws,
        &scratch,
        &prune,
        1,
        &CorruptMutantIdOnExactRunner,
        &SystemClock::new(),
        &BaselineRunConfig {
            exclude_flaky: true,
            jobs: 1,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .unwrap_err();
    assert!(
        matches!(err, ExecError::IpcContract { .. }),
        "expected ExecError::IpcContract on turtles-runtime exit 101, got {err:?}"
    );
    assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    assert!(err.to_string().contains("turtles-runtime:"));
}

#[test]
fn v1_03_baseline_excerpt_normalizes_paths_strips_backtraces_and_caps_utf8() {
    struct BacktraceVerifyingRunner {
        force_backtrace_in_child: bool,
    }

    impl BaselineCommandRunner for BacktraceVerifyingRunner {
        fn run_command(
            &self,
            spec: &IsolatedCommandSpec,
            cancel: &CancellationToken,
        ) -> Result<IsolatedCommandOutput, ExecError> {
            assert!(
                spec.env_remove.contains(&OsString::from("RUST_BACKTRACE")),
                "build_child_test_env must remove RUST_BACKTRACE"
            );
            assert!(
                spec.env_remove
                    .contains(&OsString::from("RUST_LIB_BACKTRACE")),
                "build_child_test_env must remove RUST_LIB_BACKTRACE"
            );
            if self.force_backtrace_in_child && spec.args.iter().any(|a| a == "--exact") {
                let mut forced = spec.clone();
                forced
                    .env_remove
                    .retain(|k| k != "RUST_BACKTRACE" && k != "RUST_LIB_BACKTRACE");
                forced
                    .env_set
                    .push((OsString::from("RUST_BACKTRACE"), OsString::from("1")));
                forced
                    .env_set
                    .push((OsString::from("RUST_LIB_BACKTRACE"), OsString::from("1")));
                return run_isolated_command(&forced, cancel);
            }
            run_isolated_command(spec, cancel)
        }
    }

    let base = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let ext_file = outside.path().join("host_secret.pem");
    let ext_file_str = ext_file.to_string_lossy().into_owned();
    let ws_root = base.path().join("excerpt_ws");

    write_file(
        &ws_root.join("Cargo.toml"),
        "[package]\nname = \"excerptpkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n",
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        &format!(
            r#"pub fn calc(a: i32, b: i32) -> i32 {{
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {{
        1 => a - b,
        _ => a + b,
    }}
}}

#[cfg(test)]
mod tests {{
    #[test]
    fn passing_sibling() {{
        assert_eq!(super::calc(2, 3), 5);
    }}

    #[test]
    fn noisy_failing_assertion() {{
        assert_eq!(
            super::calc(2, 3),
            42,
            "\x1b[31mdirty\x1b[0m\x1b]8;;https://evil.invalid\x07osc\x1b]8;;\x07 {{}} ghp_1234567890abcdef {{}}",
            {ext_file_str:?},
            "🦀".repeat(80)
        );
    }}
}}
"#
        ),
    );

    let ws = discover_workspace(
        &ws_root,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
    let scratch_root_str = scratch.workspace_root().to_string_lossy().into_owned();
    scratch.inject_runtime(&ws, 1).unwrap();
    let mut resplicer = NoopResplicer(WorkspaceAttributionMap::new(), vec![mid(1)]);
    let cancel = CancellationToken::new();
    let prune = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        WorkspaceAttributionMap::new(),
        vec![mid(1)],
        &ProcessCargoBuildRunner,
        &PruneConfig {
            cargo_path: Some(cargo_bin()),
            offline: true,
            ..PruneConfig::default()
        },
        &cancel,
        None,
    )
    .unwrap();

    // 1. Default fail-closed with verified RUST_BACKTRACE/RUST_LIB_BACKTRACE removal AND
    //    defense-in-depth stripping even when child output includes a real Rust stack backtrace.
    for force_bt in [false, true] {
        let _ = fs::remove_dir_all(scratch.scratch_root().join("reach"));
        let outcome = run_baseline_checked(
            &ws,
            &scratch,
            &prune,
            1,
            &BacktraceVerifyingRunner {
                force_backtrace_in_child: force_bt,
            },
            &SystemClock::new(),
            &BaselineRunConfig {
                exclude_flaky: false,
                jobs: 1,
                ..BaselineRunConfig::default()
            },
            &cancel,
        )
        .unwrap();

        let BaselineCheckOutcome::Failed {
            summary,
            failures,
            error,
        } = outcome
        else {
            panic!("expected BaselineCheckOutcome::Failed (force_bt={force_bt})");
        };

        assert!(summary.ready && !summary.passed);
        assert_eq!(summary.tests_total, 2);
        assert_eq!(summary.failed_tests.len(), 1);
        assert_eq!(failures.len(), 1);
        assert_eq!(error.exit_code(), ExitCode::BaselineFailure);

        let excerpt = &failures[0].failure_summary;
        assert!(excerpt.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES);
        assert!(
            excerpt.contains("src/lib.rs:"),
            "expected POSIX normalized path in excerpt (force_bt={force_bt}): {excerpt:?}"
        );
        assert!(excerpt.contains("<external-path>"), "excerpt={excerpt:?}");
        assert!(excerpt.contains("<redacted>"), "excerpt={excerpt:?}");
        assert!(!excerpt.contains(&scratch_root_str));
        assert!(!excerpt.contains(&ext_file_str));
        assert!(!excerpt.contains("ghp_1234567890abcdef"));
        assert!(!excerpt.contains('\x1b'));
        assert!(!excerpt.contains('\x07'));
        assert!(!excerpt.contains('\n'));
        assert!(!excerpt.contains("stack backtrace:"));
        assert!(!excerpt.contains("rust_begin_unwind"));
        assert!(!excerpt.contains("RUST_BACKTRACE"));

        let err_text = error.to_string();
        assert!(err_text.starts_with(
            "baseline test suite failed: excerptpkg::lib::excerptpkg::tests::noisy_failing_assertion:"
        ));
        assert!(!err_text.contains("baseline tests failed:"));
    }

    // 2. Persistent flaky failure under exclude_flaky = true preserves sanitized excerpt.
    let _ = fs::remove_dir_all(scratch.scratch_root().join("reach"));
    let flaky_outcome = run_baseline_checked(
        &ws,
        &scratch,
        &prune,
        1,
        &BacktraceVerifyingRunner {
            force_backtrace_in_child: false,
        },
        &SystemClock::new(),
        &BaselineRunConfig {
            exclude_flaky: true,
            jobs: 1,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .unwrap();
    match flaky_outcome {
        BaselineCheckOutcome::Failed {
            summary,
            failures,
            error,
        } => {
            assert!(summary.ready && !summary.passed);
            assert_eq!(summary.tests_total, 2);
            assert_eq!(failures.len(), 1);
            assert!(failures[0].failure_summary.contains("src/lib.rs:"));
            assert!(matches!(error, ExecError::FlakyBaseline(_)));
            assert!(error.to_string().starts_with("flaky baseline detected: "));
        }
        BaselineCheckOutcome::Passed(_) => panic!("expected persistent flaky baseline failure"),
    }

    // 3. Timed-out baseline test produces concise timeout excerpt.
    let slow_ws = base.path().join("slow_excerpt_ws");
    write_file(
        &slow_ws.join("Cargo.toml"),
        "[package]\nname = \"slowexcerpt\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n",
    );
    write_file(
        &slow_ws.join("src/lib.rs"),
        r#"pub fn v() -> i32 { 1 }
#[cfg(test)]
mod tests {
    #[test]
    fn slow_case() {
        std::thread::sleep(std::time::Duration::from_secs(10));
    }
}
"#,
    );
    let ws2 = discover_workspace(
        &slow_ws,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch2 = prepare_scratch(&ws2, &ScratchOptions::default(), None).unwrap();
    scratch2.inject_runtime(&ws2, 1).unwrap();
    let mut resplicer2 = NoopResplicer(WorkspaceAttributionMap::new(), vec![]);
    let prune2 = prune_and_build_workspace(
        &scratch2,
        &mut resplicer2,
        WorkspaceAttributionMap::new(),
        vec![],
        &ProcessCargoBuildRunner,
        &PruneConfig {
            cargo_path: Some(cargo_bin()),
            offline: true,
            ..PruneConfig::default()
        },
        &cancel,
        None,
    )
    .unwrap();
    let timeout_outcome = run_baseline_checked(
        &ws2,
        &scratch2,
        &prune2,
        1,
        &ProcessBaselineCommandRunner,
        &SystemClock::new(),
        &BaselineRunConfig {
            exclude_flaky: false,
            baseline_test_timeout: Duration::from_millis(200),
            jobs: 1,
            ..BaselineRunConfig::default()
        },
        &cancel,
    )
    .unwrap();
    match timeout_outcome {
        BaselineCheckOutcome::Failed {
            summary,
            failures,
            error,
        } => {
            assert!(summary.ready && !summary.passed);
            assert_eq!(summary.tests_total, 1);
            assert!(
                failures[0].failure_summary.starts_with("timed out after "),
                "unexpected timeout summary: {:?}",
                failures[0].failure_summary
            );
            assert_eq!(error.exit_code(), ExitCode::BaselineFailure);
        }
        BaselineCheckOutcome::Passed(_) => panic!("expected baseline timeout failure"),
    }
}

#[test]
fn baseline_test_filters_isolate_tests_block_flag_injection_and_reject_zero_matches() {
    use std::sync::Mutex;

    struct RecordingRunner {
        seen_args: Mutex<Vec<Vec<OsString>>>,
    }

    impl BaselineCommandRunner for RecordingRunner {
        fn run_command(
            &self,
            spec: &IsolatedCommandSpec,
            cancel: &CancellationToken,
        ) -> Result<IsolatedCommandOutput, ExecError> {
            self.seen_args.lock().unwrap().push(spec.args.clone());
            run_isolated_command(spec, cancel)
        }
    }

    let base = tempfile::tempdir().unwrap();
    let ws_root = base.path().join("filter_ws");
    write_file(
        &ws_root.join("Cargo.toml"),
        "[package]\nname = \"filterpkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n",
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => a - b,
        _ => a + b,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn math_add_fast() {
        assert_eq!(super::add(2, 3), 5);
    }

    #[test]
    fn math_add_slow() {
        assert_eq!(super::add(10, 20), 30);
    }

    #[test]
    fn other_case() {
        assert_eq!(super::add(0, 0), 0);
    }

    #[test]
    #[ignore = "must never execute even when --test=--ignored is passed"]
    fn ignored_trap() {
        panic!("flag injection triggered ignored test");
    }
}
"#,
    );

    let ws = discover_workspace(
        &ws_root,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
    scratch.inject_runtime(&ws, 1).unwrap();
    let mut resplicer = NoopResplicer(WorkspaceAttributionMap::new(), vec![mid(1)]);
    let cancel = CancellationToken::new();
    let prune = prune_and_build_workspace(
        &scratch,
        &mut resplicer,
        WorkspaceAttributionMap::new(),
        vec![mid(1)],
        &ProcessCargoBuildRunner,
        &PruneConfig {
            cargo_path: Some(cargo_bin()),
            offline: true,
            ..PruneConfig::default()
        },
        &cancel,
        None,
    )
    .unwrap();

    // 1. Include `math_add` and exclude `slow` -> runs ONLY `tests::math_add_fast`.
    let recorder = RecordingRunner {
        seen_args: Mutex::new(Vec::new()),
    };
    let filtered_cfg = BaselineRunConfig {
        test_filters: vec![TestFilterPattern::try_from("math_add").unwrap()],
        exclude_tests: vec![TestFilterPattern::try_from("slow").unwrap()],
        jobs: 1,
        ..BaselineRunConfig::default()
    };
    let outcome = run_baseline_checked(
        &ws,
        &scratch,
        &prune,
        1,
        &recorder,
        &SystemClock::new(),
        &filtered_cfg,
        &cancel,
    )
    .unwrap();
    let BaselineCheckOutcome::Passed(result) = outcome else {
        panic!("expected Passed baseline outcome");
    };
    let fast_key =
        CanonicalTestKey::from_parts("filterpkg", "lib", "filterpkg", "tests::math_add_fast")
            .unwrap();
    assert_eq!(result.outcome.active_tests, vec![fast_key]);
    assert_eq!(result.outcome.summary.tests_total, 1);

    // Child argv must contain ONLY `--list ...` or `--exact <test_name>` — never user patterns.
    let recorded = recorder.seen_args.lock().unwrap();
    assert!(!recorded.is_empty());
    for argv in recorded.iter() {
        assert!(
            argv.first()
                .is_some_and(|a| a == "--list" || a == "--exact"),
            "unexpected child argv: {argv:?}"
        );
        assert!(!argv.iter().any(|a| a == "math_add" || a == "slow"));
    }

    // 2. Dash-prefixed pattern `--ignored` is NEVER forwarded to child argv -> matches 0 tests -> fail closed exit 1.
    let _ = fs::remove_dir_all(scratch.scratch_root().join("reach"));
    let dash_recorder = RecordingRunner {
        seen_args: Mutex::new(Vec::new()),
    };
    let dash_cfg = BaselineRunConfig {
        test_filters: vec![TestFilterPattern::try_from("--ignored").unwrap()],
        jobs: 1,
        ..BaselineRunConfig::default()
    };
    let err = run_baseline_checked(
        &ws,
        &scratch,
        &prune,
        1,
        &dash_recorder,
        &SystemClock::new(),
        &dash_cfg,
        &cancel,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
            field: "test_filters",
            ..
        }))
    ));
    assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
    assert!(err.to_string().contains("matched zero discovered tests"));
    assert!(err.to_string().contains("3 discovered before filtering"));
    for argv in dash_recorder.seen_args.lock().unwrap().iter() {
        assert!(
            argv.first().is_some_and(|a| a == "--list"),
            "zero-match filter must never invoke --exact execution: {argv:?}"
        );
    }
}
