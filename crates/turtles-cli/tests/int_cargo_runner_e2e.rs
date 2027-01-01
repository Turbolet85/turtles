//! E2E tests of Cargo's runner (`target.<triple>.runner`): every start of a test program goes
//! through it, it is part of the verdict cache key, and one that hides a test or fails before it
//! starts gives an error and no verdict.

#![cfg(unix)]
#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Output;

use common::{turtles_bin, write_file};
use turtles_exec::{CancellationToken, query_rustc_version_verbose};
use turtles_model::{ExecutionMode, OutcomeRecord, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

/// Each test fails when it is started without the runner, and no test notices a mutant. So a start
/// that skips the runner fails the baseline or turns a `missed` mutant into `caught`.
const LIB: &str = r#"pub const fn twice(a: u32) -> u32 {
    a * 2
}

pub const START: u32 = twice(1);

pub fn add(a: u32, b: u32) -> u32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_started_by_runner() {
        assert!(std::env::var_os("STARTED_BY").is_some(), "started without the runner");
    }

    fn notice_no_mutant() {
        assert_started_by_runner();
        assert!(add(2, 2) < 100);
        assert!(twice(2) < 100);
    }

    // Several tests, so that some of them share a process.
    #[test]
    fn first() {
        notice_no_mutant();
    }

    #[test]
    fn second() {
        notice_no_mutant();
    }

    #[test]
    fn third() {
        notice_no_mutant();
    }

    #[test]
    fn fails_once() {
        assert_started_by_runner();
        let marker = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("failed-once");
        if !marker.exists() {
            std::fs::write(marker, "").unwrap();
            panic!("red on the first run");
        }
    }
}
"#;

fn write_runner(path: &Path, last_line: &str) {
    write_file(
        path,
        &format!(
            "#!/bin/sh\n(shift && echo \"$*\") >> \"$(dirname \"$0\")/starts\"\nexport STARTED_BY=\"$0\"\n{last_line}\n"
        ),
    );
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("make runner executable");
}

fn host_triple(ws: &Path) -> String {
    query_rustc_version_verbose(ws, &CancellationToken::new())
        .expect("query host triple")
        .1
}

fn runner_variable(triple: &str) -> String {
    let triple = triple.replace(['-', '.'], "_").to_ascii_uppercase();
    format!("CARGO_TARGET_{triple}_RUNNER")
}

fn run(ws: &Path, envs: &[(&str, &str)]) -> Output {
    // The developer may have set a runner or a build target.
    let cargo_home = tempfile::tempdir().unwrap();
    turtles_bin()
        .current_dir(ws)
        .env_remove(runner_variable(&host_triple(ws)))
        .env_remove("CARGO_BUILD_TARGET")
        .env("CARGO_HOME", cargo_home.path())
        .args(["run", "--exclude-flaky", "--output-dir", "out", "-j", "2"])
        .envs(envs.iter().copied())
        .output()
        .expect("run turtles")
}

fn outcomes(ws: &Path) -> Vec<OutcomeRecord> {
    read_outcomes_jsonl(fs::File::open(ws.join("out/outcomes.jsonl")).unwrap()).unwrap()
}

#[test]
fn every_test_start_goes_through_the_configured_runner_and_the_cache_follows_it() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    let tools = dir.path().join("tools");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"runner_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(&ws.join("src/lib.rs"), LIB);
    write_runner(&tools.join("limit.sh"), "exec \"$@\"");

    // Found in a parent folder of the workspace, with a path relative to that folder.
    let triple = host_triple(&ws);
    write_file(
        &dir.path().join(".cargo/config.toml"),
        &format!("[target.{triple}]\nrunner = [\"tools/limit.sh\"]\n"),
    );

    let first = run(&ws, &[]);
    let stderr = String::from_utf8_lossy(&first.stderr);
    assert_eq!(first.status.code(), Some(2), "{stderr}");
    let report = read_report_json(fs::File::open(ws.join("out/report.json")).unwrap()).unwrap();
    assert_eq!(report.baseline.excluded_flaky_tests.len(), 1, "{stderr}");
    let records = outcomes(&ws);
    for mode in [
        ExecutionMode::SingleBuildSchemata,
        ExecutionMode::ConstFnFallback,
    ] {
        assert!(records.iter().any(|r| r.execution_mode == mode), "{mode:?}");
    }
    for record in &records {
        assert_eq!(record.verdict, Verdict::Missed, "{record:?}");
        assert!(!record.cached);
    }
    let starts = fs::read_to_string(tools.join("starts")).unwrap();
    for args in ["--list --format pretty", "--list --format pretty --ignored"] {
        assert!(
            starts.lines().any(|line| line == args),
            "{args:?} not in {starts}"
        );
    }

    // With the same runner nothing has to start again.
    fs::remove_file(tools.join("starts")).unwrap();
    run(&ws, &[]);
    assert!(outcomes(&ws).iter().all(|r| r.cached));
    assert!(!tools.join("starts").exists());

    // The environment wins over the configuration, and verdicts of another runner are not reused.
    write_runner(&tools.join("other.sh"), "exec \"$@\"");
    let other = tools.join("other.sh");
    run(&ws, &[(&runner_variable(&triple), other.to_str().unwrap())]);
    assert!(outcomes(&ws).iter().all(|r| !r.cached), "other runner");
    assert!(tools.join("starts").exists());
}

#[test]
fn a_runner_that_hides_or_never_starts_a_test_gives_an_error_and_no_verdict() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path();
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"runner_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(&ws.join("src/lib.rs"), LIB);
    write_file(
        &ws.join(".cargo/config.toml"),
        &format!("[target.{}]\nrunner = \"./limit.sh\"\n", host_triple(ws)),
    );

    for (last_line, message) in [
        ("\"$@\"; exit $?", "has to replace itself by the test"),
        // These work for the probe and the baseline and fail as soon as a mutant is active.
        (
            "[ \"${TURTLES_MUTANT_ID:-0}\" = 0 ] || [ \"$3\" = probe ] || { echo no service >&2; exit 1; }\nexec \"$@\"",
            "did not run the requested tests (exit code Some(1), signal None): no service",
        ),
        (
            "[ \"${TURTLES_MUTANT_ID:-0}\" = 0 ] || [ \"$3\" = probe ] || exit 0\nexec \"$@\"",
            "did not run the requested tests (exit code Some(0), signal None)",
        ),
    ] {
        write_runner(&ws.join("limit.sh"), last_line);
        let out = run(ws, &[]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(message), "{stderr}");
        assert!(!ws.join("out/outcomes.jsonl").exists());
    }
}

/// A relative argument starts from the folder of each package, where the tests start.
#[test]
fn a_script_as_an_argument_is_checked_and_followed_in_every_package() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path();
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"one\", \"two\"]\n",
    );
    for name in ["one", "two"] {
        write_file(
            &ws.join(name).join("Cargo.toml"),
            &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        );
        // Rust 1.89 names a `const fn` without its crate, so the names have to differ.
        let lib = LIB.replace("twice", &format!("twice_{name}"));
        write_file(&ws.join(name).join("src/lib.rs"), &lib);
        write_runner(&ws.join(name).join("limit.sh"), "exec \"$@\"");
    }
    write_runner(&ws.join("tools/limit.sh"), "exec \"$@\"");
    let variable = runner_variable(&host_triple(ws));

    for name in ["one", "two"] {
        write_runner(&ws.join(name).join("limit.sh"), "\"$@\"; exit $?");
        let out = run(ws, &[(&variable, "sh limit.sh")]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        let message = format!("starts the test as a child process in package '{name}'");
        assert!(stderr.contains(&message), "{stderr}");
        write_runner(&ws.join(name).join("limit.sh"), "exec \"$@\"");
    }

    let runner = [(variable.as_str(), "sh ../tools/limit.sh")];
    run(ws, &runner);
    run(ws, &runner);
    assert!(outcomes(ws).iter().all(|r| r.cached), "same script");
    write_runner(&ws.join("tools/limit.sh"), "ulimit -c 0; exec \"$@\"");
    run(ws, &runner);
    assert!(outcomes(ws).iter().all(|r| !r.cached), "changed script");
}

#[test]
fn a_run_from_the_cache_warns_about_a_runner_that_is_not_supported() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"runner_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(&ws.join("src/lib.rs"), LIB);
    let without_runner = [("STARTED_BY", "the test")];
    run(&ws, &without_runner);

    write_file(
        &dir.path().join(".cargo/config.toml"),
        "[target.'cfg(unix)']\nrunner = \"env\"\n",
    );
    let out = run(&ws, &without_runner);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(outcomes(&ws).iter().all(|r| r.cached), "{stderr}");
    assert_eq!(
        stderr.matches("Cargo may use another runner").count(),
        1,
        "{stderr}"
    );
}
