use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use assert_cmd::Command as AssertCommand;
use serde_json::Value as JsonValue;
use turtles_cli::run_from_args_with_cancel;
use turtles_exec::CancellationToken;
use turtles_model::{DEFAULT_MAX_DIAGNOSTIC_BYTES, ExitCode, FramedHasher};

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

fn write_pkg(root: &Path, name: &str, lib_rs: &str) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), lib_rs).unwrap();
}

fn wait_for_marker_channel(path: PathBuf, timeout: Duration) -> bool {
    let (done_tx, done_rx) = mpsc::channel::<bool>();
    let watcher = thread::spawn(move || {
        let (_tick_tx, tick_rx) = mpsc::channel::<()>();
        let deadline = Instant::now() + timeout;
        while !path.exists() {
            let now = Instant::now();
            if now >= deadline {
                let _ = done_tx.send(false);
                return;
            }
            let slice = Duration::from_millis(10).min(deadline.saturating_duration_since(now));
            let _ = tick_rx.recv_timeout(slice);
        }
        let _ = done_tx.send(true);
    });
    let ready = done_rx
        .recv_timeout(timeout + Duration::from_secs(2))
        .unwrap_or(false);
    let _ = watcher.join();
    ready
}

fn assert_active_workers_zero(records: &[JsonValue]) {
    let mut found_zero = false;
    for rec in records {
        let Some(rm_list) = rec.get("resourceMetrics").and_then(JsonValue::as_array) else {
            continue;
        };
        for rm in rm_list {
            let Some(scope_list) = rm.get("scopeMetrics").and_then(JsonValue::as_array) else {
                continue;
            };
            for sm in scope_list {
                let Some(metrics) = sm.get("metrics").and_then(JsonValue::as_array) else {
                    continue;
                };
                for m in metrics {
                    if m.get("name").and_then(JsonValue::as_str)
                        == Some("turtles.exec.active_workers")
                        && let Some(dps) = m
                            .get("gauge")
                            .and_then(|g| g.get("dataPoints"))
                            .and_then(JsonValue::as_array)
                    {
                        for dp in dps {
                            let val = dp.get("asInt").and_then(|v| {
                                v.as_i64()
                                    .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
                            });
                            if val == Some(0) {
                                found_zero = true;
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(
        found_zero,
        "expected flushed diagnostics.jsonl to record turtles.exec.active_workers == 0"
    );
}

#[test]
fn e2e_timeout_runaway_grandchild_abort_oom_exit_precedence_and_diagnostics() {
    // 1. Runaway+grandchild timeout + abort() + safe OOM + caught sibling -> exit 3,
    //    zero leaked grandchildren, full correlated spans & fault metrics in diagnostics.jsonl.
    {
        let target = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let lock_path = state.path().join("runaway.lock");
        let ready_path = state.path().join("runaway.ready");
        let lock_lit = lock_path.to_string_lossy().replace('\\', "/");
        let ready_lit = ready_path.to_string_lossy().replace('\\', "/");

        write_pkg(
            target.path(),
            "e2e_faults_timeout",
            &format!(
                r#"pub fn should_stop() -> bool {{
    true
}}

pub fn allow_normal() -> bool {{
    true
}}

pub fn allow_alloc() -> bool {{
    true
}}

pub fn add(a: i32, b: i32) -> i32 {{
    a + b
}}

#[cfg(test)]
mod tests {{
    use std::fs::{{self, OpenOptions}};
    use std::process::{{Command, Stdio}};
    use std::sync::mpsc;

    #[test]
    fn t_hang_grandchild() {{
        if std::env::var_os("TURTLES_E2E_GC_HOLD").is_some() {{
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open({lock_lit:?})
                .expect("open runaway lock");
            file.lock().expect("acquire runaway grandchild lock");
            fs::write({ready_lit:?}, "ready").expect("write runaway ready");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
            drop(file);
            return;
        }}
        if !super::should_stop() {{
            let exe = std::env::current_exe().expect("current exe");
            let _gc = Command::new(exe)
                .args(["--exact", "tests::t_hang_grandchild", "--nocapture"])
                .env("TURTLES_E2E_GC_HOLD", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn runaway grandchild");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
        }}
    }}

    #[test]
    fn t_abort() {{
        if !super::allow_normal() {{
            std::process::abort();
        }}
    }}

    #[test]
    fn t_oom() {{
        if !super::allow_alloc() {{
            let layout = std::alloc::Layout::from_size_align(1usize << 60, 8).unwrap();
            std::alloc::handle_alloc_error(layout);
        }}
    }}

    #[test]
    fn t_add() {{
        assert_eq!(super::add(2, 3), 5);
    }}
}}
"#
            ),
        );
        let before = snapshot_tree_blake3(target.path());

        let out = turtles_bin()
            .current_dir(target.path())
            .args([
                "run",
                "--timeout-multiplier",
                "2.0",
                "--min-timeout-ms",
                "500",
                "--jobs",
                "2",
                "--output-dir",
                "target/turtles/faults",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(3),
            "timeout + caught faults must exit 3, stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "stdout must stay strictly empty");
        assert_eq!(snapshot_tree_blake3(target.path()), before);

        assert!(
            ready_path.exists(),
            "runaway grandchild must have started before timeout teardown"
        );
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open lock file after timeout");
        lock_file
            .try_lock()
            .expect("zero orphaned grandchildren allowed after timeout teardown");

        let diag_path = target
            .path()
            .join("target/turtles/faults/diagnostics.jsonl");
        let raw_diag = fs::read_to_string(&diag_path).expect("read diagnostics.jsonl");
        assert!(
            !raw_diag.contains(target.path().to_string_lossy().as_ref()),
            "diagnostics.jsonl must scrub absolute workspace paths"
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
            "\"exec.compute_test_timeout\"",
            "\"exec.mutant_dispatch\"",
            "\"exec.worker_dispatch\"",
            "\"ipc.mutant_exec\"",
            "\"ipc.teardown_process_tree\"",
        ] {
            assert!(
                trace_blob.contains(span),
                "expected correlated OTLP span {span} in diagnostics.jsonl"
            );
        }

        let metrics_blob: String = records
            .iter()
            .filter(|r| r.get("resourceMetrics").is_some())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            metrics_blob.contains("exec.child.fault_isolated_total"),
            "expected exec.child.fault_isolated_total metric in diagnostics.jsonl"
        );
        for fault_label in ["\"timeout\"", "\"abort\"", "\"oom\""] {
            assert!(
                metrics_blob.contains(fault_label),
                "expected fault label {fault_label} in exec.child.fault_isolated_total"
            );
        }
        assert_active_workers_zero(&records);
    }

    // 2. Abort + safe OOM + caught sibling via `cargo-turtles turtles -q run` -> exit 0.
    {
        let target = tempfile::tempdir().unwrap();
        write_pkg(
            target.path(),
            "e2e_faults_caught",
            r#"pub fn allow_normal() -> bool {
    true
}

pub fn allow_alloc() -> bool {
    true
}

pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn t_abort() {
        if !super::allow_normal() {
            std::process::abort();
        }
    }

    #[test]
    fn t_oom() {
        if !super::allow_alloc() {
            let layout = std::alloc::Layout::from_size_align(1usize << 60, 8).unwrap();
            std::alloc::handle_alloc_error(layout);
        }
    }

    #[test]
    fn t_add() {
        assert_eq!(super::add(2, 3), 5);
    }
}
"#,
        );
        let before = snapshot_tree_blake3(target.path());

        let out = cargo_turtles_bin()
            .current_dir(target.path())
            .args([
                "turtles",
                "-q",
                "run",
                "--timeout-multiplier",
                "2.0",
                "--min-timeout-ms",
                "500",
                "--output-dir",
                "target/turtles/caught_faults",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "all caught (including abort & OOM) must exit 0, stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        assert!(out.stderr.is_empty());
        assert_eq!(snapshot_tree_blake3(target.path()), before);

        let records = parse_diagnostics_jsonl(
            &target
                .path()
                .join("target/turtles/caught_faults/diagnostics.jsonl"),
        );
        let metrics_blob: String = records
            .iter()
            .filter(|r| r.get("resourceMetrics").is_some())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(metrics_blob.contains("exec.child.fault_isolated_total"));
        assert!(metrics_blob.contains("\"abort\""));
        assert!(metrics_blob.contains("\"oom\""));
    }

    // 3. Mixed missed + timeout -> exit 2 (precedence 1 > 4 > 5 > 2 > 3 > 0).
    {
        let target = tempfile::tempdir().unwrap();
        write_pkg(
            target.path(),
            "e2e_missed_beats_timeout",
            r#"pub fn should_stop() -> bool {
    true
}

pub fn weak(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    #[test]
    fn t_hang() {
        if !super::should_stop() {
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
        }
    }

    #[test]
    fn t_weak() {
        assert!(super::weak(5, 2) > 0);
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
                "--timeout-multiplier",
                "2.0",
                "--min-timeout-ms",
                "500",
                "--output-dir",
                "target/turtles/mixed_precedence",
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
fn e2e_cross_os_run_from_args_with_cancel_tears_down_grandchild_and_flushes_diagnostics() {
    let target = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let lock_path = state.path().join("cancel_api.lock");
    let ready_path = state.path().join("cancel_api.ready");
    let lock_lit = lock_path.to_string_lossy().replace('\\', "/");
    let ready_lit = ready_path.to_string_lossy().replace('\\', "/");

    write_pkg(
        target.path(),
        "e2e_cancel_api",
        &format!(
            r#"pub fn should_stop() -> bool {{
    true
}}

#[cfg(test)]
mod tests {{
    use std::fs::{{self, OpenOptions}};
    use std::process::{{Command, Stdio}};
    use std::sync::mpsc;

    #[test]
    fn t_hang_grandchild() {{
        if std::env::var_os("TURTLES_CANCEL_API_GC").is_some() {{
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open({lock_lit:?})
                .expect("open cancel api lock");
            file.lock().expect("lock cancel api grandchild");
            fs::write({ready_lit:?}, "ready").expect("write cancel api ready");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
            drop(file);
            return;
        }}
        if !super::should_stop() {{
            let exe = std::env::current_exe().expect("current exe");
            let _gc = Command::new(exe)
                .args(["--exact", "tests::t_hang_grandchild", "--nocapture"])
                .env("TURTLES_CANCEL_API_GC", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn cancel api grandchild");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
        }}
    }}
}}
"#
        ),
    );
    let before = snapshot_tree_blake3(target.path());

    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    let ready_watch = ready_path.clone();
    let lock_watch = lock_path.clone();
    let (canceled_at_tx, canceled_at_rx) = mpsc::channel::<Instant>();

    let watcher = thread::spawn(move || {
        assert!(
            wait_for_marker_channel(ready_watch, Duration::from_secs(60)),
            "timed out waiting for grandchild lock readiness marker"
        );
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_watch)
            .expect("open lock file while running");
        assert!(
            probe.try_lock().is_err(),
            "grandchild must actively hold lock before cancellation"
        );
        drop(probe);
        let _ = canceled_at_tx.send(Instant::now());
        trigger.cancel();
    });

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_from_args_with_cancel(
        [
            "turtles",
            "run",
            "--timeout-multiplier",
            "2.0",
            "--min-timeout-ms",
            "30000",
            "--jobs",
            "1",
            "--output-dir",
            "target/turtles/cancel_api",
        ],
        target.path(),
        &mut stdout,
        &mut stderr,
        &cancel,
    );
    watcher.join().unwrap();

    let canceled_at = canceled_at_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(
        canceled_at.elapsed() < Duration::from_secs(5),
        "cancellation teardown must finish in < 5s, took {:?}",
        canceled_at.elapsed()
    );
    assert_eq!(code, ExitCode::InternalOrUsageError);
    assert!(stdout.is_empty());
    assert_clean_single_line_stderr(&stderr);
    assert!(
        std::str::from_utf8(&stderr)
            .unwrap()
            .contains("execution cancelled")
    );
    assert_eq!(snapshot_tree_blake3(target.path()), before);

    let after = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open lock file after cancellation");
    after
        .try_lock()
        .expect("grandchild must be reaped immediately on cancellation");

    let records = parse_diagnostics_jsonl(
        &target
            .path()
            .join("target/turtles/cancel_api/diagnostics.jsonl"),
    );
    let trace_blob: String = records
        .iter()
        .filter(|r| r.get("resourceSpans").is_some())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(trace_blob.contains("\"cli.run\""));
    assert!(trace_blob.contains("\"ipc.teardown_process_tree\""));
    assert_active_workers_zero(&records);
}

#[cfg(unix)]
mod unix_signal_e2e {
    use std::fs::{self, OpenOptions};
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use process_wrap::std::CommandWrap;

    use super::{
        assert_active_workers_zero, assert_clean_single_line_stderr, parse_diagnostics_jsonl,
        snapshot_tree_blake3, wait_for_marker_channel, write_pkg,
    };

    fn run_live_signal_case(signal_flag: &str, label: &str) {
        let target = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let isolated_tmp = tempfile::tempdir().unwrap();
        let lock_path = state.path().join(format!("{label}.lock"));
        let ready_path = state.path().join(format!("{label}.ready"));
        let lock_lit = lock_path.to_string_lossy().replace('\\', "/");
        let ready_lit = ready_path.to_string_lossy().replace('\\', "/");

        write_pkg(
            target.path(),
            &format!("e2e_live_{label}"),
            &format!(
                r#"pub fn should_stop() -> bool {{
    true
}}

#[cfg(test)]
mod tests {{
    use std::fs::{{self, OpenOptions}};
    use std::process::{{Command, Stdio}};
    use std::sync::mpsc;

    #[test]
    fn t_hang_grandchild() {{
        if std::env::var_os("TURTLES_LIVE_SIG_GC").is_some() {{
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open({lock_lit:?})
                .expect("open live signal lock");
            file.lock().expect("acquire live signal grandchild lock");
            fs::write({ready_lit:?}, "ready").expect("write live signal ready");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
            drop(file);
            return;
        }}
        if !super::should_stop() {{
            let exe = std::env::current_exe().expect("current exe");
            let _gc = Command::new(exe)
                .args(["--exact", "tests::t_hang_grandchild", "--nocapture"])
                .env("TURTLES_LIVE_SIG_GC", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn live signal grandchild");
            let (_tx, rx) = mpsc::channel::<()>();
            let _ = rx.recv();
        }}
    }}
}}
"#
            ),
        );
        let before = snapshot_tree_blake3(target.path());

        let mut cmd = CommandWrap::with_new(env!("CARGO_BIN_EXE_turtles"), |c| {
            c.current_dir(target.path())
                .args([
                    "-q",
                    "run",
                    "--timeout-multiplier",
                    "2.0",
                    "--min-timeout-ms",
                    "30000",
                    "--jobs",
                    "1",
                    "--output-dir",
                    "target/turtles/live_signal",
                ])
                .env("TMPDIR", isolated_tmp.path())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        });

        let mut child = cmd.spawn().expect("spawn turtles CLI subprocess");
        let turtles_pid = child.id();

        let mut child_stdout = child.stdout().take().expect("piped stdout");
        let mut child_stderr = child.stderr().take().expect("piped stderr");
        let stdout_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = child_stdout.read_to_end(&mut buf);
            buf
        });
        let stderr_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = child_stderr.read_to_end(&mut buf);
            buf
        });

        assert!(
            wait_for_marker_channel(ready_path.clone(), Duration::from_secs(60)),
            "timed out waiting for grandchild readiness marker during {label} test"
        );
        // Confirm child is still running and grandchild holds the exclusive lock BEFORE signaling.
        assert!(
            child.try_wait().expect("poll turtles child").is_none(),
            "turtles exited unexpectedly before {label} delivery"
        );
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open lock file before signaling");
        assert!(
            probe.try_lock().is_err(),
            "grandchild must actively hold exclusive lock before {label}"
        );
        drop(probe);

        // Signal ONLY the spawned turtles PID before reaping (prevents PID reuse).
        let signaled_at = Instant::now();
        let kill_out = Command::new("kill")
            .args([signal_flag, &turtles_pid.to_string()])
            .output()
            .expect("invoke POSIX kill");
        assert!(
            kill_out.status.success(),
            "kill {signal_flag} {turtles_pid} failed: {}",
            String::from_utf8_lossy(&kill_out.stderr)
        );

        let (_tick_tx, tick_rx) = mpsc::channel::<()>();
        let exit_deadline = signaled_at + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = child.try_wait().expect("poll turtles exit") {
                break status;
            }
            let now = Instant::now();
            if now >= exit_deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "turtles failed to exit within 5s after {label} (CARRY: cry-ijwrc2e2 regression)"
                );
            }
            let slice = Duration::from_millis(10).min(exit_deadline.saturating_duration_since(now));
            let _ = tick_rx.recv_timeout(slice);
        };
        let teardown_elapsed = signaled_at.elapsed();

        let stdout = stdout_handle.join().expect("join stdout reader");
        let stderr = stderr_handle.join().expect("join stderr reader");

        assert!(
            teardown_elapsed < Duration::from_secs(5),
            "expected {label} teardown in < 5s, took {teardown_elapsed:?}"
        );
        assert_eq!(
            status.code(),
            Some(1),
            "expected exit 1 on {label}, got {status:?}, stderr={:?}",
            String::from_utf8_lossy(&stderr)
        );
        assert!(
            stdout.is_empty(),
            "stdout must be strictly empty on {label}"
        );
        assert_clean_single_line_stderr(&stderr);
        assert!(
            std::str::from_utf8(&stderr)
                .unwrap()
                .contains("execution cancelled"),
            "stderr must explain cancellation on {label}: {:?}",
            String::from_utf8_lossy(&stderr)
        );

        // Verify zero orphaned grandchildren via immediate File::try_lock().
        let after = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open lock file after signal teardown");
        after
            .try_lock()
            .expect("grandchild must be reaped immediately on signal teardown");

        // Verify zero leftover turtles-scratch-* dirs in isolated TMPDIR.
        let leftover_scratch: Vec<String> = fs::read_dir(isolated_tmp.path())
            .expect("read isolated TMPDIR")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("turtles-scratch-"))
            .collect();
        assert!(
            leftover_scratch.is_empty(),
            "leftover scratch dirs after {label}: {leftover_scratch:?}"
        );

        assert_eq!(snapshot_tree_blake3(target.path()), before);

        let diag_path = target
            .path()
            .join("target/turtles/live_signal/diagnostics.jsonl");
        let records = parse_diagnostics_jsonl(&diag_path);
        assert_active_workers_zero(&records);
    }

    #[test]
    fn e2e_live_sigint_teardown_reaps_grandchild_cleans_scratch_and_flushes_diagnostics() {
        run_live_signal_case("-INT", "sigint");
    }

    #[test]
    fn e2e_live_sigterm_teardown_reaps_grandchild_cleans_scratch_and_flushes_diagnostics() {
        run_live_signal_case("-TERM", "sigterm");
    }
}
