//! Dual-CLI (`turtles` and `cargo-turtles`) E2E verification for:
//! - `matrix#v5-14`: confined non-root child binary reach and divergence IPC no-op
//!   with zero runtime stdout/stderr bleed while root and tamper checks fail closed.
//! - `matrix#v5-15`: Linux `PR_SET_CHILD_SUBREAPER` detached `setsid()` child-tree
//!   teardown under concurrent `--jobs 2` with deterministic file-lock probes,
//!   sibling isolation, `active_workers == 0`, and closed-enum `subreaper_status`.

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use common::{
    cargo_turtles_bin, hash_tree_blake3_excluding_outputs, parse_diagnostics_jsonl,
    sum_metric_counter, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_cli::telemetry::is_allowed_telemetry_key;
use turtles_model::{ExitCode, OutcomeRecord, Verdict};
use turtles_report::read_outcomes_jsonl;

fn load_outcomes(path: &Path) -> Vec<OutcomeRecord> {
    read_outcomes_jsonl(fs::File::open(path).expect("open outcomes.jsonl")).expect("parse outcomes")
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
    extra_env: &[(&str, &Path)],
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

fn span_attrs(records: &[JsonValue]) -> impl Iterator<Item = &JsonValue> {
    records
        .iter()
        .flat_map(|r| {
            r.get("resourceSpans")
                .and_then(JsonValue::as_array)
                .into_iter()
                .flatten()
        })
        .flat_map(|rs| {
            rs.get("scopeSpans")
                .and_then(JsonValue::as_array)
                .into_iter()
                .flatten()
        })
        .flat_map(|ss| {
            ss.get("spans")
                .and_then(JsonValue::as_array)
                .into_iter()
                .flatten()
        })
        .flat_map(|s| {
            s.get("attributes")
                .and_then(JsonValue::as_array)
                .into_iter()
                .flatten()
        })
}

fn assert_diagnostics_allowlist_and_no_panics(diag_path: &Path) -> Vec<JsonValue> {
    let records = parse_diagnostics_jsonl(diag_path);
    assert_eq!(
        sum_metric_counter(&records, "turtles.panics_total", None),
        0
    );
    for attr in span_attrs(&records) {
        if let Some(key) = attr.get("key").and_then(JsonValue::as_str) {
            assert!(
                is_allowed_telemetry_key(key),
                "non-allowlisted telemetry span key: {key}"
            );
        }
    }
    records
}

#[test]
fn v5_14_confined_child_binary_ipc_noop_and_root_tamper_fail_closed() {
    let base = tempfile::tempdir().unwrap();
    let ws_dir = base.path().join("confined_ipc_fx");
    let parent_tmp = create_0700_dir(base.path(), "host_tmp");

    write_file(
        &ws_dir.join("Cargo.toml"),
        "[package]\nname = \"confined_ipc_fx\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_dir.join("src/lib.rs"),
        r#"pub fn add_pair(a: i32, b: i32) -> i32 {
    a + b
}

pub fn flag_ok() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unit_add() {
        assert_eq!(add_pair(2, 3), 5);
        assert!(flag_ok());
    }
}
"#,
    );
    write_file(
        &ws_dir.join("src/main.rs"),
        r#"use confined_ipc_fx::{add_pair, flag_ok};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("post_init") {
        let sum = add_pair(2, 3);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let reach = std::env::var("TURTLES_REACH_OUT").expect("reach env");
            let parent = std::path::Path::new(&reach).parent().expect("parent");
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o000))
                .expect("chmod 000");
        }
        assert!(flag_ok());
        println!("{sum}");
        return;
    }
    let sum = add_pair(2, 3);
    assert!(flag_ok());
    println!("{sum}");
}
"#,
    );
    write_file(
        &ws_dir.join("tests/child_ipc.rs"),
        r#"use std::fs::{self, OpenOptions};
use std::process::Command;

#[test]
fn spawns_child_binary_under_denied_and_post_init_ipc_dirs() {
    let bin = env!("CARGO_BIN_EXE_confined_ipc_fx");
    let dir = std::env::temp_dir().join(format!(
        "turtles-v514-child-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let denied = dir.join("denied");
    let post = dir.join("post");
    fs::create_dir_all(&denied).expect("create denied");
    fs::create_dir_all(&post).expect("create post");

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("0700 dir");
        fs::set_permissions(&post, fs::Permissions::from_mode(0o700)).expect("0700 post");
        let denied_r = denied.join("r.reach");
        let denied_d = denied.join("d.divergence");
        for p in [&denied_r, &denied_d] {
            drop(OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap());
        }
        fs::set_permissions(&denied, fs::Permissions::from_mode(0o000)).expect("0000 denied");
        let post_r = post.join("r.reach");
        let post_d = post.join("d.divergence");
        for p in [&post_r, &post_d] {
            drop(OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap());
        }

        // Initial PermissionDenied on both reach and divergence sinks inside child binary.
        let init_out = Command::new(bin)
            .env("TURTLES_REACH_OUT", &denied_r)
            .env("TURTLES_DIVERGENCE_OUT", &denied_d)
            .output()
            .expect("spawn child initial denied");
        assert!(init_out.status.success(), "stderr={}", String::from_utf8_lossy(&init_out.stderr));
        assert_eq!(String::from_utf8_lossy(&init_out.stdout), "5\n");
        assert!(init_out.stderr.is_empty());

        // Post-init confinement on both reach and divergence sinks inside child binary.
        let post_out = Command::new(bin)
            .arg("post_init")
            .env("TURTLES_REACH_OUT", &post_r)
            .env("TURTLES_DIVERGENCE_OUT", &post_d)
            .output()
            .expect("spawn child post_init denied");
        fs::set_permissions(&post, fs::Permissions::from_mode(0o700)).expect("restore post");
        fs::set_permissions(&denied, fs::Permissions::from_mode(0o700)).expect("restore denied");
        assert!(post_out.status.success(), "stderr={}", String::from_utf8_lossy(&post_out.stderr));
        assert_eq!(String::from_utf8_lossy(&post_out.stdout), "5\n");
        assert!(post_out.stderr.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(unix))]
    {
        let out = Command::new(bin).output().expect("spawn child");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "5\n");
        let _ = fs::remove_dir_all(&dir);
    }
}
"#,
    );

    let before_hash = hash_tree_blake3_excluding_outputs(&ws_dir);
    for (use_cargo, out_name) in [(false, "out/direct"), (true, "out/cargo")] {
        let res = run_cli(
            use_cargo,
            &ws_dir,
            &parent_tmp,
            &[],
            &[
                "run",
                "--file",
                "src/lib.rs",
                "--jobs",
                "1",
                "--output-dir",
                out_name,
                "--cache-dir",
                ".turtles/cache",
            ],
        );
        assert_eq!(
            res.status.code(),
            Some(ExitCode::Success.as_i32()),
            "CLI {out_name} failed: stderr={}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(res.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&res.stderr).contains("turtles-runtime:"));
        let outcomes = load_outcomes(&ws_dir.join(out_name).join("outcomes.jsonl"));
        assert!(!outcomes.is_empty());
        assert!(outcomes.iter().any(|o| o.verdict == Verdict::Caught));
        assert_diagnostics_allowlist_and_no_panics(
            &ws_dir.join(out_name).join("diagnostics.jsonl"),
        );
    }

    // Tamper inside root baseline test must still abort fail-closed with exit 1.
    #[cfg(unix)]
    {
        let tamper_ws = base.path().join("tamper_ipc_fx");
        write_file(
            &tamper_ws.join("Cargo.toml"),
            "[package]\nname = \"tamper_ipc_fx\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write_file(
            &tamper_ws.join("src/lib.rs"),
            r#"pub fn inc(x: i32) -> i32 { x + 1 }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t_tamper_reach() {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(path) = std::env::var("TURTLES_REACH_OUT") {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644));
        }
        assert_eq!(inc(1), 2);
    }
}
"#,
        );
        let tamper_out = run_cli(
            false,
            &tamper_ws,
            &parent_tmp,
            &[],
            &["run", "--jobs", "1", "--output-dir", "out/tamper"],
        );
        assert_eq!(
            tamper_out.status.code(),
            Some(ExitCode::InternalOrUsageError.as_i32()),
            "root tamper must fail closed exit 1: stderr={}",
            String::from_utf8_lossy(&tamper_out.stderr)
        );
    }

    let after_hash = hash_tree_blake3_excluding_outputs(&ws_dir);
    assert_eq!(before_hash, after_hash);
}

#[cfg(target_os = "linux")]
#[test]
fn v5_15_linux_subreaper_concurrent_setsid_teardown_and_diagnostics() {
    use std::fs::OpenOptions;
    use std::time::{Duration, Instant};

    let base = tempfile::tempdir().unwrap();
    let ws_dir = base.path().join("subreaper_e2e_fx");
    let parent_tmp = create_0700_dir(base.path(), "host_tmp");
    let state_dir = tempfile::tempdir().unwrap();

    write_file(
        &ws_dir.join("Cargo.toml"),
        "[package]\nname = \"subreaper_e2e_fx\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_dir.join("src/lib.rs"),
        r#"pub fn should_pass() -> bool {
    true
}

pub fn sibling_val(x: i32) -> i32 {
    x + 1
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn a_detached_hang() {
        if std::env::var_os("TURTLES_E2E_SETSID_HOLD").is_some() {
            let lock = std::env::var("TURTLES_E2E_LOCK").expect("lock env");
            let ready = std::env::var("TURTLES_E2E_READY").expect("ready env");
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&lock)
                .expect("open lock");
            file.lock().expect("lock");
            fs::write(&ready, "ready").expect("ready");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
            drop(file);
            return;
        }
        if !super::should_pass() {
            let exe = std::env::current_exe().expect("exe");
            let lock = std::env::var("TURTLES_E2E_LOCK").expect("lock env");
            let ready = std::env::var("TURTLES_E2E_READY").expect("ready env");
            let _ = Command::new("setsid")
                .arg("-f")
                .arg(exe)
                .args(["--exact", "tests::a_detached_hang", "--nocapture"])
                .env("TURTLES_E2E_SETSID_HOLD", "1")
                .env("TURTLES_E2E_LOCK", lock)
                .env("TURTLES_E2E_READY", ready)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn setsid -f");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
        }
    }

    #[test]
    fn b_sibling_ok() {
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(super::sibling_val(1), 2);
    }
}
"#,
    );

    let before_hash = hash_tree_blake3_excluding_outputs(&ws_dir);
    for (use_cargo, out_name) in [(false, "out/direct"), (true, "out/cargo")] {
        let lock_path = state_dir
            .path()
            .join(format!("{}.lock", out_name.replace('/', "_")));
        let ready_path = state_dir
            .path()
            .join(format!("{}.ready", out_name.replace('/', "_")));
        let res = run_cli(
            use_cargo,
            &ws_dir,
            &parent_tmp,
            &[
                ("TURTLES_E2E_LOCK", &lock_path),
                ("TURTLES_E2E_READY", &ready_path),
            ],
            &[
                "-v",
                "run",
                "--jobs",
                "2",
                "--timeout-multiplier",
                "2.0",
                "--min-timeout-ms",
                "500",
                "--output-dir",
                out_name,
            ],
        );
        assert_eq!(
            res.status.code(),
            Some(ExitCode::Timeout.as_i32()),
            "CLI {out_name} expected exit 3 (timeout), got {:?}, stderr={}",
            res.status,
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(res.stdout.is_empty());

        assert!(
            ready_path.exists(),
            "detached setsid child never acquired lock"
        );
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open lock after exit");
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            match probe.try_lock() {
                Ok(()) => break,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    panic!("detached setsid child lock still held after {out_name}: {err:?}")
                }
            }
        }

        let outcomes = load_outcomes(&ws_dir.join(out_name).join("outcomes.jsonl"));
        assert!(outcomes.iter().any(|o| o.verdict == Verdict::Timeout));
        assert!(outcomes.iter().any(|o| o.verdict == Verdict::Caught));

        let records = assert_diagnostics_allowlist_and_no_panics(
            &ws_dir.join(out_name).join("diagnostics.jsonl"),
        );
        let saw_reaped = span_attrs(&records).any(|attr| {
            attr.get("key").and_then(JsonValue::as_str) == Some("subreaper_status")
                && attr
                    .get("value")
                    .and_then(|v| v.get("stringValue"))
                    .and_then(JsonValue::as_str)
                    == Some("reaped")
        });
        let teardown_spans: Vec<String> = records
            .iter()
            .filter(|r| r.get("resourceSpans").is_some())
            .flat_map(|r| r["resourceSpans"].as_array().into_iter().flatten())
            .flat_map(|rs| rs["scopeSpans"].as_array().into_iter().flatten())
            .flat_map(|ss| ss["spans"].as_array().into_iter().flatten())
            .filter(|s| s["name"].as_str() == Some("ipc.teardown_process_tree"))
            .map(ToString::to_string)
            .collect();
        assert!(
            saw_reaped,
            "diagnostics.jsonl missing subreaper_status=reaped; teardown_spans={teardown_spans:?}"
        );

        let mut active_workers = None;
        for rec in &records {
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
                        {
                            for dp in dps {
                                active_workers = dp.get("asInt").and_then(|v| {
                                    v.as_str()
                                        .and_then(|s| s.parse::<u64>().ok())
                                        .or_else(|| v.as_u64())
                                });
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(active_workers, Some(0));
    }

    let after_hash = hash_tree_blake3_excluding_outputs(&ws_dir);
    assert_eq!(before_hash, after_hash);
}

fn assert_all_locks_released(state_dir: &Path, expected_prefixes: &[&str], label: &str) {
    use std::fs::OpenOptions;
    use std::time::{Duration, Instant};

    let mut seen_files: Vec<(String, PathBuf)> = fs::read_dir(state_dir)
        .unwrap_or_else(|err| panic!("read state dir for {label}: {err}"))
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".lock") {
                Some((name, entry.path()))
            } else {
                None
            }
        })
        .collect();
    seen_files.sort_by(|a, b| a.0.cmp(&b.0));

    for prefix in expected_prefixes {
        assert!(
            seen_files.iter().any(|(name, _)| name.starts_with(prefix)),
            "{label}: expected at least one lock file with prefix '{prefix}', found: {:?}",
            seen_files.iter().map(|(n, _)| n).collect::<Vec<_>>()
        );
    }

    for (name, lock_path) in &seen_files {
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(lock_path)
            .unwrap_or_else(|err| {
                panic!(
                    "open lock file '{name}' for {label} ({}): {err}",
                    lock_path.display()
                )
            });
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            match probe.try_lock() {
                Ok(()) => break,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    panic!(
                        "live broker subprocess still holds lock '{name}' after {label}: {err:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn live_broker_subprocess_normal_pass_and_timeout_cleanup_j1_and_j4() {
    let base = tempfile::tempdir().unwrap();
    let ws_dir = base.path().join("live_broker_fx");
    let parent_tmp = create_0700_dir(base.path(), "host_tmp");
    let state_dir = tempfile::tempdir().unwrap();

    write_file(
        &ws_dir.join("Cargo.toml"),
        "[package]\nname = \"live_broker_fx\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_dir.join("src/pass_ops.rs"),
        r#"pub fn combine(a: i32, b: i32) -> i32 {
    a + b
}
"#,
    );
    write_file(
        &ws_dir.join("src/timeout_ops.rs"),
        r#"pub fn should_complete() -> bool {
    true
}
"#,
    );
    write_file(
        &ws_dir.join("src/lib.rs"),
        r#"pub mod pass_ops;
pub mod timeout_ops;
"#,
    );
    write_file(
        &ws_dir.join("src/main.rs"),
        r#"use std::fs::{self, OpenOptions};
use std::sync::mpsc;

fn main() {
    let lock = std::env::var("TURTLES_BROKER_LOCK").expect("broker lock env");
    let ready = std::env::var("TURTLES_BROKER_READY").expect("broker ready env");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock)
        .expect("open broker lock");
    file.lock().expect("lock broker file");
    fs::write(&ready, "ready").expect("write broker ready");
    let (_tx, rx) = mpsc::channel::<()>();
    let _ = rx.recv();
    drop(file);
}
"#,
    );
    write_file(
        &ws_dir.join("tests/live_broker.rs"),
        r#"use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn wait_ready(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(Instant::now() < deadline, "broker never signaled ready");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn spawn_broker(state_dir: &Path, tag: &str, inherit_stdio: bool, detached_setsid: bool) {
    let bin = env!("CARGO_BIN_EXE_live_broker_fx");
    let pid = std::process::id();
    let lock = state_dir.join(format!("{tag}-{pid}.lock"));
    let ready = state_dir.join(format!("{tag}-{pid}.ready"));
    let _ = std::fs::remove_file(&ready);
    let mut cmd = if detached_setsid {
        let mut c = Command::new("setsid");
        c.arg("-f").arg(bin);
        c
    } else {
        Command::new(bin)
    };
    cmd.env("TURTLES_BROKER_LOCK", &lock)
        .env("TURTLES_BROKER_READY", &ready)
        .stdin(Stdio::null())
        .stdout(if inherit_stdio { Stdio::inherit() } else { Stdio::null() })
        .stderr(if inherit_stdio { Stdio::inherit() } else { Stdio::null() });
    let _child = cmd.spawn().expect("spawn live broker");
    wait_ready(&ready);
}

#[test]
fn t_live_same_pgid_broker_null_stdio() {
    let state_dir = PathBuf::from(std::env::var("TURTLES_BROKER_STATE_DIR").expect("state dir"));
    spawn_broker(&state_dir, "same_pgid_null", false, false);
    assert_eq!(live_broker_fx::pass_ops::combine(2, 3), 5);
}

#[test]
fn t_live_same_pgid_broker_inherit_stdio() {
    let state_dir = PathBuf::from(std::env::var("TURTLES_BROKER_STATE_DIR").expect("state dir"));
    spawn_broker(&state_dir, "same_pgid_inherit", true, false);
    assert_eq!(live_broker_fx::pass_ops::combine(4, 6), 10);
}

#[cfg(target_os = "linux")]
#[test]
fn t_live_setsid_broker_pass() {
    let state_dir = PathBuf::from(std::env::var("TURTLES_BROKER_STATE_DIR").expect("state dir"));
    spawn_broker(&state_dir, "setsid_pass_null", false, true);
    spawn_broker(&state_dir, "setsid_pass_inherit", true, true);
    assert_eq!(live_broker_fx::pass_ops::combine(7, 8), 15);
}

#[test]
fn t_live_broker_timeout_teardown() {
    let state_dir = PathBuf::from(std::env::var("TURTLES_BROKER_STATE_DIR").expect("state dir"));
    if !live_broker_fx::timeout_ops::should_complete() {
        spawn_broker(&state_dir, "timeout_same_pgid", false, false);
        #[cfg(target_os = "linux")]
        spawn_broker(&state_dir, "timeout_setsid", false, true);
        let (_tx, rx) = std::sync::mpsc::channel::<()>();
        let _ = rx.recv();
    }
    assert!(live_broker_fx::timeout_ops::should_complete());
}
"#,
    );

    let before_hash = hash_tree_blake3_excluding_outputs(&ws_dir);

    // Part A: normal exit = 0 runs across -j 1, -j 1 --no-weak-mutation, and -j 4.
    let pass_matrix: &[(&str, &[&str])] = &[
        (
            "pass_j1_default",
            &[
                "run",
                "--file",
                "src/pass_ops.rs",
                "--jobs",
                "1",
                "--output-dir",
                "out/pass_j1_default",
                "--cache-dir",
                ".turtles/cache_pass_j1",
            ],
        ),
        (
            "pass_j1_no_weak",
            &[
                "run",
                "--file",
                "src/pass_ops.rs",
                "--jobs",
                "1",
                "--no-weak-mutation",
                "--output-dir",
                "out/pass_j1_no_weak",
                "--cache-dir",
                ".turtles/cache_pass_j1_nw",
            ],
        ),
        (
            "pass_j4_default",
            &[
                "run",
                "--file",
                "src/pass_ops.rs",
                "--jobs",
                "4",
                "--output-dir",
                "out/pass_j4_default",
                "--cache-dir",
                ".turtles/cache_pass_j4",
            ],
        ),
    ];

    let pass_prefixes: &[&str] = if cfg!(target_os = "linux") {
        &[
            "same_pgid_null-",
            "same_pgid_inherit-",
            "setsid_pass_null-",
            "setsid_pass_inherit-",
        ]
    } else {
        &["same_pgid_null-", "same_pgid_inherit-"]
    };

    for &(label, args) in pass_matrix {
        let run_state = state_dir.path().join(label);
        fs::create_dir_all(&run_state).expect("create run state dir");
        let res = run_cli(
            false,
            &ws_dir,
            &parent_tmp,
            &[("TURTLES_BROKER_STATE_DIR", &run_state)],
            args,
        );
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert_eq!(
            res.status.code(),
            Some(ExitCode::Success.as_i32()),
            "{label} expected exit 0, got {:?}, stderr={stderr}",
            res.status
        );
        assert!(res.stdout.is_empty());
        assert!(
            !stderr.contains("failed while polling isolated child status"),
            "{label} hit child polling error: {stderr}"
        );
        assert_all_locks_released(&run_state, pass_prefixes, label);
    }

    // Part B: timeout teardown runs at -j 1 and -j 4 with live same-PGID and setsid brokers.
    let timeout_prefixes: &[&str] = if cfg!(target_os = "linux") {
        &["timeout_same_pgid-", "timeout_setsid-"]
    } else {
        &["timeout_same_pgid-"]
    };

    for &(label, jobs, out_dir, cache_dir) in &[
        ("timeout_j1", "1", "out/timeout_j1", ".turtles/cache_to_j1"),
        ("timeout_j4", "4", "out/timeout_j4", ".turtles/cache_to_j4"),
    ] {
        let run_state = state_dir.path().join(label);
        fs::create_dir_all(&run_state).expect("create timeout state dir");
        let res = run_cli(
            false,
            &ws_dir,
            &parent_tmp,
            &[("TURTLES_BROKER_STATE_DIR", &run_state)],
            &[
                "run",
                "--file",
                "src/timeout_ops.rs",
                "--jobs",
                jobs,
                "--timeout-multiplier",
                "2.0",
                "--min-timeout-ms",
                "500",
                "--output-dir",
                out_dir,
                "--cache-dir",
                cache_dir,
            ],
        );
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert_eq!(
            res.status.code(),
            Some(ExitCode::Timeout.as_i32()),
            "{label} expected exit 3 (timeout), got {:?}, stderr={stderr}",
            res.status
        );
        assert!(res.stdout.is_empty());
        assert!(
            !stderr.contains("failed while polling isolated child status"),
            "{label} hit child polling error: {stderr}"
        );
        let outcomes = load_outcomes(&ws_dir.join(out_dir).join("outcomes.jsonl"));
        assert!(outcomes.iter().any(|o| o.verdict == Verdict::Timeout));
        assert_all_locks_released(&run_state, timeout_prefixes, label);
    }

    let after_hash = hash_tree_blake3_excluding_outputs(&ws_dir);
    assert_eq!(before_hash, after_hash);
}
