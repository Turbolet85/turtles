//! Dual-CLI (`turtles` and `cargo turtles`) E2E verification for binary-grouped
//! fast test batching, cross-OS argv budget, adaptive soft-probe + bisect timeouts
//! with isolated `min_timeout_ms` confirmation, and reusable pipe-reader slots.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::thread;
use std::time::{Duration, Instant};

use common::{
    cargo_turtles_bin, hash_tree_blake3_excluding_outputs, parse_diagnostics_jsonl,
    sum_metric_counter, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_cli::telemetry::is_allowed_telemetry_key;
use turtles_model::{ExitCode, OutcomeRecord, RunReport, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn load_outcomes(path: &Path) -> Vec<OutcomeRecord> {
    read_outcomes_jsonl(fs::File::open(path).expect("open outcomes.jsonl")).expect("parse outcomes")
}

fn load_report(path: &Path) -> RunReport {
    read_report_json(fs::File::open(path).expect("open report.json")).expect("parse report")
}

fn create_0700_dir(parent: &Path, name: &str) -> PathBuf {
    let dir = parent.join(name);
    fs::create_dir_all(&dir).expect("create 0700 dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }
    dir
}

fn run_cli(
    use_cargo_subcmd: bool,
    ws_dir: &Path,
    parent_tmp: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    let mut cmd = if use_cargo_subcmd {
        let mut c = cargo_turtles_bin();
        c.arg("turtles");
        c
    } else {
        turtles_bin()
    };
    cmd.current_dir(ws_dir)
        .env("TMPDIR", parent_tmp)
        .env("TEMP", parent_tmp)
        .env("TMP", parent_tmp);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args(args).output().expect("run turtles CLI")
}

fn assert_diagnostics_hygiene(diag_path: &Path) {
    let raw = fs::read_to_string(diag_path).expect("read diagnostics.jsonl");
    assert!(raw.lines().all(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty() && serde_json::from_str::<JsonValue>(trimmed).is_ok()
    }));
    let records = parse_diagnostics_jsonl(diag_path);
    assert_eq!(
        sum_metric_counter(&records, "turtles.panics_total", None),
        0
    );

    for rec in &records {
        for rs in rec
            .get("resourceSpans")
            .and_then(JsonValue::as_array)
            .into_iter()
            .flatten()
        {
            for ss in rs
                .get("scopeSpans")
                .and_then(JsonValue::as_array)
                .into_iter()
                .flatten()
            {
                for span in ss
                    .get("spans")
                    .and_then(JsonValue::as_array)
                    .into_iter()
                    .flatten()
                {
                    for attr in span
                        .get("attributes")
                        .and_then(JsonValue::as_array)
                        .into_iter()
                        .flatten()
                    {
                        if let Some(key) = attr.get("key").and_then(JsonValue::as_str) {
                            assert!(
                                is_allowed_telemetry_key(key),
                                "non-allowlisted telemetry key: {key}"
                            );
                        }
                    }
                }
            }
        }
        for rm in rec
            .get("resourceMetrics")
            .and_then(JsonValue::as_array)
            .into_iter()
            .flatten()
        {
            for sm in rm
                .get("scopeMetrics")
                .and_then(JsonValue::as_array)
                .into_iter()
                .flatten()
            {
                for m in sm
                    .get("metrics")
                    .and_then(JsonValue::as_array)
                    .into_iter()
                    .flatten()
                {
                    if m.get("name").and_then(JsonValue::as_str)
                        == Some("turtles.exec.active_workers")
                        && let Some(dps) = m
                            .get("gauge")
                            .and_then(|g| g.get("dataPoints"))
                            .and_then(JsonValue::as_array)
                        && let Some(last) = dps.last()
                    {
                        let val = last
                            .get("asInt")
                            .and_then(|v| v.as_str())
                            .and_then(|s| s.parse::<u64>().ok())
                            .or_else(|| last.get("asInt").and_then(JsonValue::as_u64))
                            .unwrap_or(0);
                        assert_eq!(val, 0, "active_workers must be 0 at completion");
                    }
                }
            }
        }
    }
}

fn assert_lock_released(lock_path: &Path) {
    if !lock_path.exists() {
        return;
    }
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_path)
        .expect("open lock file");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match f.try_lock() {
            Ok(()) => return,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Err(err) => panic!("grandchild lock must be released after CLI exit: {err:?}"),
        }
    }
}

#[test]
fn v5_08_and_v5_09_dual_cli_batch_grouping_adaptive_bisect_and_hygiene() {
    let base = tempfile::tempdir().unwrap();
    let ws_dir = base.path().join("batch_bisect_ws");
    let parent_tmp = create_0700_dir(base.path(), "host_tmp");
    let lock_path = parent_tmp.join("gc_holder.lock");
    let lock_str = lock_path.to_string_lossy().into_owned();

    write_file(
        &ws_dir.join("Cargo.toml"),
        "[package]\nname = \"bb_ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_dir.join("src/lib.rs"),
        r#"pub fn add_vals(a: i32, b: i32) -> i32 { a + b }

pub fn step_flag() -> bool { true }

pub fn spin_flag() -> bool { true }

#[cfg(test)]
mod unit {
    use std::time::Duration;
    #[test] fn u_fast_a() { assert_eq!(super::add_vals(2, 3), 5); }
    #[test] fn u_fast_b() { assert_eq!(super::add_vals(4, 1), 5); }
    #[test] fn u_slow_pass() {
        if !super::step_flag() {
            std::thread::sleep(Duration::from_millis(1_200));
        }
    }
    #[test] fn u_spin() {
        if !super::spin_flag() {
            if let Ok(lock_file) = std::env::var("TURTLES_E2E_LOCK_PATH") {
                if let Ok(exe) = std::env::current_exe() {
                    let _ = std::process::Command::new(exe)
                        .args(["--exact", "unit::gc_helper", "--nocapture"])
                        .env("TURTLES_E2E_GC_CHILD", &lock_file)
                        .spawn();
                }
            }
            loop { std::thread::sleep(Duration::from_millis(50)); }
        }
    }
    #[test] fn gc_helper() {
        if let Ok(lock_file) = std::env::var("TURTLES_E2E_GC_CHILD") {
            if let Ok(f) = std::fs::OpenOptions::new().create(true).read(true).write(true).truncate(false).open(lock_file) {
                let _ = f.lock();
                std::thread::sleep(Duration::from_secs(30));
            }
        }
    }
}
"#,
    );
    write_file(
        &ws_dir.join("tests/ext_a.rs"),
        "#[test] fn ea_0() { assert_eq!(bb_ws::add_vals(3, 7), 10); }\n#[test] fn ea_1() { assert_eq!(bb_ws::add_vals(0, 9), 9); }\n",
    );
    write_file(
        &ws_dir.join("tests/ext_b.rs"),
        "#[test] fn eb_0() { assert_eq!(bb_ws::add_vals(1, 1), 2); }\n",
    );

    let before_hash = hash_tree_blake3_excluding_outputs(&ws_dir);
    let env = [("TURTLES_E2E_LOCK_PATH", lock_str.as_str())];

    let direct = run_cli(
        false,
        &ws_dir,
        &parent_tmp,
        &env,
        &[
            "run",
            "-j",
            "4",
            "--output-dir",
            "out/direct",
            "--cache-dir",
            ".turtles/cache",
        ],
    );
    assert_eq!(
        direct.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "stderr: {}",
        String::from_utf8_lossy(&direct.stderr)
    );
    assert!(direct.stdout.is_empty());
    assert_lock_released(&lock_path);
    assert_diagnostics_hygiene(&ws_dir.join("out/direct/diagnostics.jsonl"));

    let direct_outcomes = load_outcomes(&ws_dir.join("out/direct/outcomes.jsonl"));
    let direct_report = load_report(&ws_dir.join("out/direct/report.json"));
    assert!(direct_report.verdicts.timeout >= 1);

    let slow_outcomes: Vec<&OutcomeRecord> = direct_outcomes
        .iter()
        .filter(|o| {
            o.enclosing_item_path
                .as_deref()
                .is_some_and(|p| p.ends_with("step_flag"))
        })
        .collect();
    assert!(!slow_outcomes.is_empty(), "expected step_flag mutant(s)");
    for slow_outcome in slow_outcomes {
        assert_ne!(
            slow_outcome.verdict,
            Verdict::Timeout,
            "1200ms slow-passing mutant must NOT be falsely classified as Timeout"
        );
    }

    let timeout_outcomes: Vec<&OutcomeRecord> = direct_outcomes
        .iter()
        .filter(|o| o.verdict == Verdict::Timeout)
        .collect();
    assert!(!timeout_outcomes.is_empty());
    for timeout_outcome in timeout_outcomes {
        assert!(!timeout_outcome.cached);
        let to_reason = timeout_outcome.status_reason.as_deref().unwrap_or("");
        assert!(
            to_reason.contains("timeout_limit_ms=5000"),
            "got {to_reason}"
        );
        assert!(to_reason.contains("cached=false"), "got {to_reason}");
    }

    let direct_killers: BTreeMap<String, Option<String>> = direct_outcomes
        .iter()
        .filter(|o| o.verdict == Verdict::Caught)
        .map(|o| {
            (
                o.fingerprint.as_str().to_owned(),
                o.killing_test.as_ref().map(|k| k.as_str().to_owned()),
            )
        })
        .collect();
    assert!(!direct_killers.is_empty());

    // Warm run through `cargo turtles` confirms timeout is uncached and caught winners match.
    let subcmd = run_cli(
        true,
        &ws_dir,
        &parent_tmp,
        &env,
        &[
            "run",
            "-j",
            "4",
            "--output-dir",
            "out/subcmd",
            "--cache-dir",
            ".turtles/cache",
        ],
    );
    assert_eq!(
        subcmd.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "stderr: {}",
        String::from_utf8_lossy(&subcmd.stderr)
    );
    assert!(subcmd.stdout.is_empty());
    assert_lock_released(&lock_path);
    assert_diagnostics_hygiene(&ws_dir.join("out/subcmd/diagnostics.jsonl"));

    let subcmd_outcomes = load_outcomes(&ws_dir.join("out/subcmd/outcomes.jsonl"));
    let subcmd_killers: BTreeMap<String, Option<String>> = subcmd_outcomes
        .iter()
        .filter(|o| o.verdict == Verdict::Caught)
        .map(|o| {
            (
                o.fingerprint.as_str().to_owned(),
                o.killing_test.as_ref().map(|k| k.as_str().to_owned()),
            )
        })
        .collect();
    assert_eq!(direct_killers, subcmd_killers);
    let subcmd_to = subcmd_outcomes
        .iter()
        .find(|o| o.verdict == Verdict::Timeout)
        .expect("subcmd timeout outcome");
    assert!(!subcmd_to.cached);
    assert!(
        subcmd_outcomes
            .iter()
            .any(|o| o.verdict == Verdict::Caught && o.cached)
    );

    // Explicit --min-timeout-ms / --timeout-multiplier precedence.
    let override_run = run_cli(
        false,
        &ws_dir,
        &parent_tmp,
        &env,
        &[
            "run",
            "-j",
            "2",
            "--min-timeout-ms",
            "400",
            "--timeout-multiplier",
            "2.0",
            "--output-dir",
            "out/override",
            "--cache-dir",
            ".turtles/cache",
        ],
    );
    assert_eq!(
        override_run.status.code(),
        Some(ExitCode::MissedMutant.as_i32())
    );
    assert!(override_run.stdout.is_empty());
    assert_lock_released(&lock_path);
    let ov_outcomes = load_outcomes(&ws_dir.join("out/override/outcomes.jsonl"));
    let ov_spins: Vec<&OutcomeRecord> = ov_outcomes
        .iter()
        .filter(|o| {
            o.enclosing_item_path
                .as_deref()
                .is_some_and(|p| p.ends_with("spin_flag"))
        })
        .collect();
    assert!(!ov_spins.is_empty());
    for ov_spin in ov_spins {
        assert_eq!(ov_spin.verdict, Verdict::Timeout);
        assert!(
            ov_spin
                .status_reason
                .as_deref()
                .unwrap_or("")
                .contains("timeout_limit_ms=400"),
            "expected explicit 400ms timeout override, got {:?}",
            ov_spin.status_reason
        );
    }

    let after_hash = hash_tree_blake3_excluding_outputs(&ws_dir);
    assert_eq!(before_hash, after_hash, "target repo must remain untouched");
}
