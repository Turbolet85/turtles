//! Cross-OS process-tree isolated child-process runner using `process-wrap`
//! (`ProcessGroup::leader()` on Unix, `JobObject` with `KILL_ON_JOB_CLOSE` on Windows).

use std::ffi::OsString;
use std::io::Read;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use process_wrap::std::CommandWrap;
use turtles_model::{ReadBoundedError, read_bounded};

use crate::{CancellationToken, ExecError};

const POLL_SLICE: Duration = Duration::from_millis(15);

/// Specification for spawning a single isolated child process with bounded I/O capture.
#[derive(Debug, Clone)]
pub struct IsolatedCommandSpec {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub current_dir: PathBuf,
    pub env_set: Vec<(OsString, OsString)>,
    pub env_remove: Vec<OsString>,
    pub timeout: Duration,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

/// Captured result of an isolated child process execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedCommandOutput {
    pub exit_code: Option<i32>,
    pub exit_signal: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub output_limit_exceeded: Option<&'static str>,
    pub duration_ms: u64,
}

/// Returns the platform process-tree termination mechanism label for telemetry.
pub const fn termination_mechanism_label() -> &'static str {
    if cfg!(unix) {
        "process_group"
    } else if cfg!(windows) {
        "job_object"
    } else {
        "process"
    }
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    name: &'static str,
    pipe: Option<R>,
    limit: usize,
    overflow_flag: Arc<AtomicBool>,
) -> thread::JoinHandle<Result<Vec<u8>, ReadBoundedError>> {
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let Some(reader) = pipe else {
                return Ok(Vec::new());
            };
            match read_bounded(reader, limit) {
                Ok(bytes) => Ok(bytes),
                Err(ReadBoundedError::LimitExceeded { limit_bytes }) => {
                    overflow_flag.store(true, Ordering::Release);
                    Err(ReadBoundedError::LimitExceeded { limit_bytes })
                }
                Err(other) => Err(other),
            }
        })
        .expect("spawn bounded pipe reader thread")
}

/// Spawns and monitors a child process inside an OS process group (Unix) or JobObject
/// (Windows), concurrently draining `stdout` and `stderr` under strict byte caps, and
/// unconditionally killing and reaping the entire process tree before returning.
pub fn run_isolated_command(
    spec: &IsolatedCommandSpec,
    cancel: &CancellationToken,
) -> Result<IsolatedCommandOutput, ExecError> {
    if cancel.is_cancelled() {
        return Ok(IsolatedCommandOutput {
            exit_code: None,
            exit_signal: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: false,
            cancelled: true,
            output_limit_exceeded: None,
            duration_ms: 0,
        });
    }

    let mut command = CommandWrap::with_new(&spec.program, |cmd| {
        cmd.args(&spec.args)
            .current_dir(&spec.current_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for key in &spec.env_remove {
            cmd.env_remove(key);
        }
        for (key, value) in &spec.env_set {
            cmd.env(key, value);
        }
    });

    #[cfg(unix)]
    command.wrap(process_wrap::std::ProcessGroup::leader());
    #[cfg(windows)]
    command.wrap(process_wrap::std::JobObject);

    let mut child = command.spawn().map_err(|err| ExecError::IpcContract {
        detail: format!(
            "failed to spawn isolated child '{}': {}",
            spec.program.to_string_lossy(),
            err.kind()
        ),
    })?;

    let stdout_overflow = Arc::new(AtomicBool::new(false));
    let stderr_overflow = Arc::new(AtomicBool::new(false));

    let stdout_handle = spawn_bounded_reader(
        "turtles-child-stdout",
        child.stdout().take(),
        spec.max_stdout_bytes,
        Arc::clone(&stdout_overflow),
    );
    let stderr_handle = spawn_bounded_reader(
        "turtles-child-stderr",
        child.stderr().take(),
        spec.max_stderr_bytes,
        Arc::clone(&stderr_overflow),
    );

    let started = Instant::now();
    let deadline = started + spec.timeout;
    let mut exit_code: Option<i32> = None;
    let mut exit_signal: Option<i32> = None;
    let mut timed_out = false;
    let mut cancelled = false;
    let mut output_limit_exceeded: Option<&'static str> = None;
    let mut wait_error: Option<std::io::ErrorKind> = None;

    loop {
        if stdout_overflow.load(Ordering::Acquire) {
            output_limit_exceeded = Some("stdout");
            break;
        }
        if stderr_overflow.load(Ordering::Acquire) {
            output_limit_exceeded = Some("stderr");
            break;
        }
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    exit_signal = status.signal();
                }
                break;
            }
            Ok(None) => {}
            Err(err) => {
                wait_error = Some(err.kind());
                break;
            }
        }

        let now = Instant::now();
        if now >= deadline {
            timed_out = true;
            break;
        }

        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(POLL_SLICE.min(remaining));
    }

    // Unconditionally kill the entire process group / JobObject before final reaping so
    // timed-out, cancelled, overflowed, or orphaned grandchildren are always terminated
    // and never hold inherited stdout/stderr pipe descriptors open.
    let _ = child.kill();
    let _ = child.wait();

    let stdout_res = match stdout_handle.join() {
        Ok(res) => res,
        Err(_) => {
            return Err(ExecError::IpcContract {
                detail: "child stdout reader thread panicked".to_owned(),
            });
        }
    };
    let stderr_res = match stderr_handle.join() {
        Ok(res) => res,
        Err(_) => {
            return Err(ExecError::IpcContract {
                detail: "child stderr reader thread panicked".to_owned(),
            });
        }
    };

    if let Some(kind) = wait_error {
        return Err(ExecError::IpcContract {
            detail: format!("failed while polling isolated child status: {kind}"),
        });
    }

    let forced_termination = timed_out || cancelled || output_limit_exceeded.is_some();

    let stdout = match stdout_res {
        Ok(bytes) => bytes,
        Err(ReadBoundedError::LimitExceeded { .. }) => {
            if output_limit_exceeded.is_none() {
                output_limit_exceeded = Some("stdout");
            }
            Vec::new()
        }
        Err(ReadBoundedError::Io { .. }) if forced_termination => Vec::new(),
        Err(err) => {
            return Err(ExecError::IpcContract {
                detail: format!("failed to read isolated child stdout: {err}"),
            });
        }
    };

    let stderr = match stderr_res {
        Ok(bytes) => bytes,
        Err(ReadBoundedError::LimitExceeded { .. }) => {
            if output_limit_exceeded.is_none() {
                output_limit_exceeded = Some("stderr");
            }
            Vec::new()
        }
        Err(ReadBoundedError::Io { .. }) if forced_termination => Vec::new(),
        Err(err) => {
            return Err(ExecError::IpcContract {
                detail: format!("failed to read isolated child stderr: {err}"),
            });
        }
    };

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(IsolatedCommandOutput {
        exit_code,
        exit_signal,
        stdout,
        stderr,
        timed_out,
        cancelled,
        output_limit_exceeded,
        duration_ms,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::ffi::OsString;
    use std::io::Write;
    use std::path::Path;
    use std::process::Stdio;
    use std::thread;
    use std::time::{Duration, Instant};

    use process_wrap::std::CommandWrap;

    use super::{IsolatedCommandSpec, run_isolated_command};
    use crate::CancellationToken;

    const TEST_MODE_ENV: &str = "TURTLES_PROCESS_UNIT_MODE";

    fn maybe_run_child_mode() -> bool {
        let Ok(mode) = std::env::var(TEST_MODE_ENV) else {
            return false;
        };
        match mode.as_str() {
            "ok" => {
                let val = std::env::var("TURTLES_CUSTOM_ECHO").unwrap_or_default();
                let removed_present = std::env::var_os("TURTLES_REMOVED_ENV").is_some();
                let _ = write!(std::io::stdout(), "out:{val}:removed={removed_present}");
                let _ = std::io::stdout().flush();
                let _ = write!(std::io::stderr(), "err:ok");
                let _ = std::io::stderr().flush();
                std::process::exit(0);
            }
            "nonzero" => {
                let _ = write!(std::io::stderr(), "child failed");
                let _ = std::io::stderr().flush();
                std::process::exit(42);
            }
            "grandchild_sleep" => {
                // Spawn a long-sleeping grandchild that inherits stdout/stderr; group kill must
                // reap both parent and grandchild promptly so pipe readers reach EOF immediately.
                let exe = std::env::current_exe().expect("current test exe");
                let mut grandchild_cmd = CommandWrap::with_new(exe, |cmd| {
                    cmd.args([
                        "--exact",
                        "process::tests::child_helper_entrypoint",
                        "--nocapture",
                    ])
                    .env(TEST_MODE_ENV, "sleep_only")
                    .stdin(Stdio::null())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit());
                });
                let _grandchild = grandchild_cmd.spawn().expect("spawn grandchild");
                let _ = writeln!(std::io::stdout(), "ready");
                let _ = std::io::stdout().flush();
                thread::sleep(Duration::from_secs(30));
                std::process::exit(0);
            }
            "sleep_only" => {
                thread::sleep(Duration::from_secs(30));
                std::process::exit(0);
            }
            "flood_stdout" => {
                let payload = vec![b'X'; 64 * 1024];
                let _ = std::io::stdout().write_all(&payload);
                let _ = std::io::stdout().flush();
                std::process::exit(0);
            }
            "flood_stderr" => {
                let payload = vec![b'E'; 64 * 1024];
                let _ = std::io::stderr().write_all(&payload);
                let _ = std::io::stderr().flush();
                std::process::exit(0);
            }
            _ => false,
        }
    }

    fn helper_spec(dir: &Path, mode: &str, timeout: Duration) -> IsolatedCommandSpec {
        let exe = std::env::current_exe().expect("current test exe");
        IsolatedCommandSpec {
            program: exe.into_os_string(),
            args: vec![
                OsString::from("--exact"),
                OsString::from("process::tests::child_helper_entrypoint"),
                OsString::from("--nocapture"),
            ],
            current_dir: dir.to_path_buf(),
            env_set: vec![(OsString::from(TEST_MODE_ENV), OsString::from(mode))],
            env_remove: Vec::new(),
            timeout,
            max_stdout_bytes: 16 * 1024,
            max_stderr_bytes: 16 * 1024,
        }
    }

    #[test]
    fn child_helper_entrypoint() {
        let _ = maybe_run_child_mode();
    }

    #[test]
    fn captures_normal_and_nonzero_exit_with_env_control() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();

        let mut ok_spec = helper_spec(dir.path(), "ok", Duration::from_secs(10));
        ok_spec.env_set.push((
            OsString::from("TURTLES_CUSTOM_ECHO"),
            OsString::from("hello"),
        ));
        ok_spec
            .env_remove
            .push(OsString::from("TURTLES_REMOVED_ENV"));

        let out = run_isolated_command(&ok_spec, &cancel).unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert_eq!(out.exit_signal, None);
        assert!(!out.timed_out);
        assert!(!out.cancelled);
        assert_eq!(out.output_limit_exceeded, None);
        #[cfg(unix)]
        assert_eq!(super::termination_mechanism_label(), "process_group");
        #[cfg(windows)]
        assert_eq!(super::termination_mechanism_label(), "job_object");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("out:hello:removed=false"),
            "unexpected stdout: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(String::from_utf8_lossy(&out.stderr), "err:ok");

        let nz_spec = helper_spec(dir.path(), "nonzero", Duration::from_secs(10));
        let nz = run_isolated_command(&nz_spec, &cancel).unwrap();
        assert_eq!(nz.exit_code, Some(42));
        assert!(!nz.timed_out);
        assert!(!nz.cancelled);
        assert_eq!(nz.output_limit_exceeded, None);
        assert_eq!(String::from_utf8_lossy(&nz.stderr), "child failed");
    }

    #[test]
    fn timeout_kills_entire_process_group_including_grandchild_promptly() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();
        let spec = helper_spec(dir.path(), "grandchild_sleep", Duration::from_millis(250));

        let started = Instant::now();
        let out = run_isolated_command(&spec, &cancel).unwrap();
        let elapsed = started.elapsed();

        assert!(out.timed_out);
        assert!(!out.cancelled);
        assert!(
            elapsed < Duration::from_secs(5),
            "group kill must reap parent and grandchild promptly, took {elapsed:?}"
        );
    }

    #[test]
    fn cancellation_stops_running_child_and_short_circuits_pre_cancelled() {
        let dir = tempfile::tempdir().unwrap();

        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        let pre_spec = helper_spec(dir.path(), "sleep_only", Duration::from_secs(10));
        let pre_out = run_isolated_command(&pre_spec, &pre_cancel).unwrap();
        assert!(pre_out.cancelled);
        assert_eq!(pre_out.exit_code, None);
        assert_eq!(pre_out.exit_signal, None);
        assert_eq!(pre_out.duration_ms, 0);

        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            trigger.cancel();
        });

        let spec = helper_spec(dir.path(), "sleep_only", Duration::from_secs(10));
        let started = Instant::now();
        let out = run_isolated_command(&spec, &cancel).unwrap();
        handle.join().unwrap();

        assert!(out.cancelled);
        assert!(!out.timed_out);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn enforces_bounded_stdout_and_stderr_caps_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();

        let mut stdout_spec = helper_spec(dir.path(), "flood_stdout", Duration::from_secs(10));
        stdout_spec.max_stdout_bytes = 512;
        let out = run_isolated_command(&stdout_spec, &cancel).unwrap();
        assert_eq!(out.output_limit_exceeded, Some("stdout"));

        let mut stderr_spec = helper_spec(dir.path(), "flood_stderr", Duration::from_secs(10));
        stderr_spec.max_stderr_bytes = 512;
        let err_out = run_isolated_command(&stderr_spec, &cancel).unwrap();
        assert_eq!(err_out.output_limit_exceeded, Some("stderr"));
    }

    #[test]
    fn missing_program_returns_ipc_contract_error() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();
        let spec = IsolatedCommandSpec {
            program: OsString::from("definitely-nonexistent-turtles-binary-xyz"),
            args: Vec::new(),
            current_dir: dir.path().to_path_buf(),
            env_set: Vec::new(),
            env_remove: Vec::new(),
            timeout: Duration::from_secs(5),
            max_stdout_bytes: 1024,
            max_stderr_bytes: 1024,
        };
        let err = run_isolated_command(&spec, &cancel).unwrap_err();
        assert!(matches!(err, crate::ExecError::IpcContract { .. }));
    }
}
