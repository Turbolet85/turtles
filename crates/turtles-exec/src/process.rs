//! Cross-OS process-tree isolated child-process runner using `process-wrap`
//! (`ProcessGroup::leader()` on Unix, `JobObject` with `KILL_ON_JOB_CLOSE` on Windows).

mod pipe_pool;
mod subreaper;
mod wait;

use std::ffi::OsString;
use std::io::Read;
use std::path::PathBuf;
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

use process_wrap::std::CommandWrap;
use tracing::info_span;
use turtles_model::ReadBoundedError;

pub use self::pipe_pool::PipeReaderSlot;
use self::pipe_pool::{PipeDrainPair, PipePairOutcome, PipeSource};
use self::subreaper::{SubreaperInvocationGuard, prepare_invocation_token};
pub use self::subreaper::{SubreaperTeardownStatus, reap_owned_subreaper_descendants};
pub use self::wait::LibtestEarlyStopPolicy;
use self::wait::{
    AdaptiveBackoff, ChildWaitController, EarlyStopAction, LibtestEarlyStopTracker,
    read_bounded_streaming,
};
use crate::{CancellationToken, ExecError, os_type_label};

const UNIX_SIGKILL: i32 = 9;
const WINDOWS_STATUS_NO_MEMORY: i32 = 0xC000_0017_u32 as i32;
const WINDOWS_STATUS_STACK_BUFFER_OVERRUN: i32 = 0xC000_0409_u32 as i32;
const WINDOWS_STATUS_FATAL_APP_EXIT: i32 = 0x4000_0015_u32 as i32;
const WINDOWS_STATUS_ACCESS_VIOLATION: i32 = 0xC000_0005_u32 as i32;
const WINDOWS_STATUS_ILLEGAL_INSTRUCTION: i32 = 0xC000_001D_u32 as i32;
const WINDOWS_STATUS_STACK_OVERFLOW: i32 = 0xC000_00FD_u32 as i32;
const WINDOWS_STATUS_INTEGER_DIVIDE_BY_ZERO: i32 = 0xC000_0094_u32 as i32;
const WINDOWS_CRT_ABORT_EXIT_CODE: i32 = 3;
const MAX_FAULT_STDERR_SCAN_BYTES: usize = 16 * 1024;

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

/// Result of an isolated child process execution monitored with a streaming
/// [`LibtestEarlyStopPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlyStopCommandOutput {
    pub output: IsolatedCommandOutput,
    pub early_stopped: bool,
}

/// Closed-enum classification of isolated child process faults for telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildFaultKind {
    Timeout,
    Abort,
    Oom,
}

impl ChildFaultKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Abort => "abort",
            Self::Oom => "oom",
        }
    }
}

fn contains_oom_marker(stderr: &[u8]) -> bool {
    if stderr.is_empty() {
        return false;
    }
    let bounded = &stderr[stderr.len().saturating_sub(MAX_FAULT_STDERR_SCAN_BYTES)..];
    let lower = String::from_utf8_lossy(bounded).to_ascii_lowercase();
    lower.contains("memory allocation of ")
        || lower.contains("capacity overflow")
        || lower.contains("out of memory")
        || lower.contains("allocation failed")
}

/// Classifies an isolated child process outcome into a closed-enum fault class.
///
/// Best-effort attribution: an unforced Unix `SIGKILL` (`exit_signal == Some(9)`) is
/// classified as [`ChildFaultKind::Oom`] because the Unix/Linux kernel OOM killer delivers
/// uncatchable `SIGKILL` without writing stderr; mutation verdict soundness (`Caught`) is
/// unaffected.
pub fn classify_child_fault(output: &IsolatedCommandOutput) -> Option<ChildFaultKind> {
    if output.timed_out || output.output_limit_exceeded.is_some() {
        return Some(ChildFaultKind::Timeout);
    }
    if output.cancelled || output.exit_code == Some(0) {
        return None;
    }
    if output.exit_signal == Some(UNIX_SIGKILL)
        || output.exit_code == Some(WINDOWS_STATUS_NO_MEMORY)
        || contains_oom_marker(&output.stderr)
        || contains_oom_marker(&output.stdout)
    {
        return Some(ChildFaultKind::Oom);
    }
    if output.exit_signal.is_some()
        || matches!(
            output.exit_code,
            Some(
                WINDOWS_STATUS_STACK_BUFFER_OVERRUN
                    | WINDOWS_STATUS_FATAL_APP_EXIT
                    | WINDOWS_STATUS_ACCESS_VIOLATION
                    | WINDOWS_STATUS_ILLEGAL_INSTRUCTION
                    | WINDOWS_STATUS_STACK_OVERFLOW
                    | WINDOWS_STATUS_INTEGER_DIVIDE_BY_ZERO
                    | WINDOWS_CRT_ABORT_EXIT_CODE
            )
        )
    {
        return Some(ChildFaultKind::Abort);
    }
    None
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
    is_stdout: bool,
    controller: ChildWaitController,
    mut early_stop: Option<LibtestEarlyStopTracker>,
) -> thread::JoinHandle<Result<Vec<u8>, ReadBoundedError>> {
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let Some(reader) = pipe else {
                if is_stdout {
                    controller.signal_stdout_eof();
                } else {
                    controller.signal_stderr_eof();
                }
                return Ok(Vec::new());
            };
            let res = read_bounded_streaming(reader, limit, |chunk| {
                if let Some(tracker) = early_stop.as_mut() {
                    match tracker.push_chunk(chunk) {
                        EarlyStopAction::Continue => {}
                        EarlyStopAction::StartGrace(grace) => {
                            if let Some(deadline) = Instant::now().checked_add(grace) {
                                controller.signal_early_stop_deadline(deadline);
                            }
                        }
                        EarlyStopAction::StopNow => {
                            controller.signal_early_stop_immediate();
                        }
                    }
                }
            });
            match res {
                Ok(bytes) => {
                    if is_stdout {
                        controller.signal_stdout_eof();
                    } else {
                        controller.signal_stderr_eof();
                    }
                    Ok(bytes)
                }
                Err(ReadBoundedError::LimitExceeded { limit_bytes }) => {
                    if is_stdout {
                        controller.signal_stdout_overflow();
                    } else {
                        controller.signal_stderr_overflow();
                    }
                    Err(ReadBoundedError::LimitExceeded { limit_bytes })
                }
                Err(other) => {
                    if is_stdout {
                        controller.signal_stdout_eof();
                    } else {
                        controller.signal_stderr_eof();
                    }
                    Err(other)
                }
            }
        })
        .expect("spawn bounded pipe reader thread")
}

enum PipeDrainHandles<'a> {
    Pooled(PipeDrainPair<'a>),
    Ephemeral {
        stdout: thread::JoinHandle<Result<Vec<u8>, ReadBoundedError>>,
        stderr: thread::JoinHandle<Result<Vec<u8>, ReadBoundedError>>,
    },
}

impl PipeDrainHandles<'_> {
    fn collect(self) -> Result<PipePairOutcome, ExecError> {
        match self {
            Self::Pooled(pair) => pair.collect(),
            Self::Ephemeral { stdout, stderr } => {
                let stdout_res = stdout.join();
                let stderr_res = stderr.join();
                let out = stdout_res.map_err(|_| ExecError::IpcContract {
                    detail: "child stdout reader thread panicked".to_owned(),
                })?;
                let err = stderr_res.map_err(|_| ExecError::IpcContract {
                    detail: "child stderr reader thread panicked".to_owned(),
                })?;
                Ok((out, err))
            }
        }
    }
}

/// Spawns and monitors a child process inside an OS process group (Unix) or JobObject
/// (Windows), concurrently draining `stdout` and `stderr` under strict byte caps, and
/// unconditionally killing and reaping the entire process tree before returning.
pub fn run_isolated_command(
    spec: &IsolatedCommandSpec,
    cancel: &CancellationToken,
) -> Result<IsolatedCommandOutput, ExecError> {
    run_isolated_command_inner(spec, cancel, None, None).map(|res| res.output)
}

/// Same as [`run_isolated_command`], draining `stdout` and `stderr` on the caller's
/// reusable [`PipeReaderSlot`] instead of spawning fresh reader threads per child.
pub fn run_isolated_command_with_pipe_slot(
    spec: &IsolatedCommandSpec,
    cancel: &CancellationToken,
    pipe_slot: Option<&PipeReaderSlot>,
) -> Result<IsolatedCommandOutput, ExecError> {
    run_isolated_command_inner(spec, cancel, None, pipe_slot).map(|res| res.output)
}

/// Spawns and monitors an isolated child process with streaming `libtest` early-stop
/// detection over bounded `stdout` chunks, terminating the full process tree promptly
/// once `policy` triggers while preserving all byte-cap and kill-before-reap guarantees.
pub fn run_isolated_command_with_early_stop(
    spec: &IsolatedCommandSpec,
    cancel: &CancellationToken,
    policy: &LibtestEarlyStopPolicy,
) -> Result<EarlyStopCommandOutput, ExecError> {
    run_isolated_command_inner(spec, cancel, Some(policy), None)
}

/// Same as [`run_isolated_command_with_early_stop`], draining `stdout` and `stderr` on
/// the caller's reusable [`PipeReaderSlot`] instead of spawning fresh reader threads.
pub fn run_isolated_command_with_early_stop_and_pipe_slot(
    spec: &IsolatedCommandSpec,
    cancel: &CancellationToken,
    policy: &LibtestEarlyStopPolicy,
    pipe_slot: Option<&PipeReaderSlot>,
) -> Result<EarlyStopCommandOutput, ExecError> {
    run_isolated_command_inner(spec, cancel, Some(policy), pipe_slot)
}

fn run_isolated_command_inner(
    spec: &IsolatedCommandSpec,
    cancel: &CancellationToken,
    early_stop_policy: Option<&LibtestEarlyStopPolicy>,
    pipe_slot: Option<&PipeReaderSlot>,
) -> Result<EarlyStopCommandOutput, ExecError> {
    if cancel.is_cancelled() {
        return Ok(EarlyStopCommandOutput {
            output: IsolatedCommandOutput {
                exit_code: None,
                exit_signal: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: true,
                output_limit_exceeded: None,
                duration_ms: 0,
            },
            early_stopped: false,
        });
    }

    let subreaper_token = prepare_invocation_token();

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
        #[cfg(target_os = "linux")]
        if let Some(token) = subreaper_token.as_deref() {
            cmd.env(subreaper::SUBREAPER_TOKEN_ENV, token);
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
    let mut subreaper_guard = SubreaperInvocationGuard::register(child.id(), subreaper_token);

    let controller = ChildWaitController::new();
    let tracker = early_stop_policy.map(LibtestEarlyStopTracker::new);

    let child_stdout = child.stdout().take();
    let child_stderr = child.stderr().take();
    let pipe_handles = if let Some(slot) = pipe_slot {
        match slot.submit_pair(
            child_stdout.map(PipeSource::Stdout),
            spec.max_stdout_bytes,
            child_stderr.map(PipeSource::Stderr),
            spec.max_stderr_bytes,
            controller.clone(),
            tracker,
        ) {
            Ok(pair) => PipeDrainHandles::Pooled(pair),
            Err(err) => {
                let pre_kill_acted = subreaper_guard.capture_and_kill_pre_kill();
                let _ = child.kill();
                let _ = child.wait();
                let _ = subreaper_guard.finish_forced_teardown(pre_kill_acted);
                return Err(err);
            }
        }
    } else {
        PipeDrainHandles::Ephemeral {
            stdout: spawn_bounded_reader(
                "turtles-child-stdout",
                child_stdout,
                spec.max_stdout_bytes,
                true,
                controller.clone(),
                tracker,
            ),
            stderr: spawn_bounded_reader(
                "turtles-child-stderr",
                child_stderr,
                spec.max_stderr_bytes,
                false,
                controller.clone(),
                None,
            ),
        }
    };

    let started = Instant::now();
    let deadline = started.checked_add(spec.timeout);
    let mut exit_code: Option<i32> = None;
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut exit_signal: Option<i32> = None;
    let mut timed_out = false;
    let mut cancelled = false;
    let mut early_stopped = false;
    let mut output_limit_exceeded: Option<&'static str> = None;
    let mut wait_error: Option<std::io::ErrorKind> = None;
    let mut backoff = AdaptiveBackoff::new();
    let mut last_epoch = 0u64;

    loop {
        let snap = controller.snapshot();
        if snap.wake_epoch != last_epoch {
            last_epoch = snap.wake_epoch;
            backoff.reset();
        }
        if snap.stdout_overflow {
            output_limit_exceeded = Some("stdout");
            break;
        }
        if snap.stderr_overflow {
            output_limit_exceeded = Some("stderr");
            break;
        }
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }

        // Poll the direct child (`inner_mut()`) rather than the outer ProcessGroup/JobObject
        // wrapper. On Unix under `PR_SET_CHILD_SUBREAPER`, `ProcessGroupChild::try_wait()`
        // loops `waitpid(-pgid, WNOHANG)` and discards the leader's exit status when a
        // reparented same-group descendant is still running, then calls `inner.try_wait()` on
        // the already-reaped leader PID and fails with `ECHILD` (`ErrorKind::Uncategorized`).
        // On Windows, `JobObjectChild::try_wait()` similarly stays `Ok(None)` while any job
        // descendant remains alive. Polling `inner_mut().try_wait()` observes the leader's own
        // exit promptly and leaves the outer wrapper ready for `child.kill()` + `child.wait()`
        // to terminate and reap the full process group / JobObject during teardown.
        match child.inner_mut().try_wait() {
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
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                wait_error = Some(err.kind());
                break;
            }
        }

        if snap.early_stop_triggered {
            early_stopped = true;
            break;
        }

        let now = Instant::now();
        if let Some(es_deadline) = snap.early_stop_deadline
            && now >= es_deadline
        {
            early_stopped = true;
            break;
        }
        if let Some(limit) = deadline
            && now >= limit
        {
            timed_out = true;
            break;
        }

        let mut wait_dur = backoff.next_duration();
        if let Some(limit) = deadline {
            wait_dur = wait_dur.min(limit.saturating_duration_since(now));
        }
        if let Some(es_deadline) = snap.early_stop_deadline {
            wait_dur = wait_dur.min(es_deadline.saturating_duration_since(now));
        }
        let _ = controller.wait_for_event_or_timeout(last_epoch, wait_dur);
    }

    let teardown_reason: Option<&'static str> = if let Some(stream) = output_limit_exceeded {
        Some(match stream {
            "stdout" => "stdout_limit_exceeded",
            "stderr" => "stderr_limit_exceeded",
            _ => "output_limit_exceeded",
        })
    } else if cancelled {
        Some("cancelled")
    } else if timed_out {
        Some("timeout")
    } else if early_stopped {
        Some("early_stop")
    } else {
        None
    };

    // Unconditionally kill the entire process group / JobObject before final reaping so
    // timed-out, cancelled, early-stopped, overflowed, or orphaned grandchildren are always
    // terminated and never hold inherited stdout/stderr pipe descriptors open.
    if let Some(reason) = teardown_reason {
        let teardown_span = info_span!(
            "ipc.teardown_process_tree",
            "otel.kind" = "client",
            "os.type" = os_type_label(),
            termination_mechanism = termination_mechanism_label(),
            reason = reason,
            subreaper_status = tracing::field::Empty,
        );
        let _entered = teardown_span.enter();
        let pre_kill_acted = subreaper_guard.capture_and_kill_pre_kill();
        let _ = child.kill();
        let _ = child.wait();
        let subreaper_status = subreaper_guard.finish_forced_teardown(pre_kill_acted);
        teardown_span.record("subreaper_status", subreaper_status.as_str());
    } else {
        // On normal exit, avoid /proc scans whenever stdout/stderr pipes reach EOF cleanly.
        let mut snap = controller.snapshot();
        if !snap.stdout_eof || !snap.stderr_eof {
            let eof_deadline = Instant::now() + Duration::from_millis(25);
            while !snap.stdout_eof || !snap.stderr_eof {
                let now = Instant::now();
                if now >= eof_deadline {
                    break;
                }
                snap = controller.wait_for_event_or_timeout(
                    snap.wake_epoch,
                    eof_deadline.saturating_duration_since(now),
                );
            }
        }
        let pipes_open = !snap.stdout_eof || !snap.stderr_eof;
        let kill_res = child.kill();
        let wait_res = child.wait();
        let teardown_incomplete = matches!(
            &kill_res,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted
        ) || wait_res.is_err();
        if pipes_open || teardown_incomplete {
            let subreaper_status = subreaper_guard.teardown_after_exit();
            if subreaper_status == SubreaperTeardownStatus::Reaped {
                let _teardown_span = info_span!(
                    "ipc.teardown_process_tree",
                    "otel.kind" = "client",
                    "os.type" = os_type_label(),
                    termination_mechanism = termination_mechanism_label(),
                    reason = "detached_descendant",
                    subreaper_status = subreaper_status.as_str(),
                )
                .entered();
            }
        } else {
            subreaper_guard.finish_normal_exit();
        }
    }

    let (stdout_res, stderr_res) = pipe_handles.collect()?;

    if let Some(kind) = wait_error {
        return Err(ExecError::IpcContract {
            detail: format!("failed while polling isolated child status: {kind}"),
        });
    }

    let forced_termination =
        timed_out || cancelled || early_stopped || output_limit_exceeded.is_some();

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

    Ok(EarlyStopCommandOutput {
        output: IsolatedCommandOutput {
            exit_code,
            exit_signal,
            stdout,
            stderr,
            timed_out,
            cancelled,
            output_limit_exceeded,
            duration_ms,
        },
        early_stopped,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::ffi::OsString;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::path::Path;
    use std::process::Stdio;
    use std::thread;
    use std::time::{Duration, Instant};

    use process_wrap::std::CommandWrap;

    use super::{
        ChildFaultKind, IsolatedCommandOutput, IsolatedCommandSpec, LibtestEarlyStopPolicy,
        WINDOWS_CRT_ABORT_EXIT_CODE, WINDOWS_STATUS_ACCESS_VIOLATION,
        WINDOWS_STATUS_FATAL_APP_EXIT, WINDOWS_STATUS_ILLEGAL_INSTRUCTION,
        WINDOWS_STATUS_INTEGER_DIVIDE_BY_ZERO, WINDOWS_STATUS_NO_MEMORY,
        WINDOWS_STATUS_STACK_BUFFER_OVERRUN, WINDOWS_STATUS_STACK_OVERFLOW, classify_child_fault,
        run_isolated_command, run_isolated_command_with_early_stop,
    };
    use crate::CancellationToken;

    const TEST_MODE_ENV: &str = "TURTLES_PROCESS_UNIT_MODE";
    const LOCK_FILE_ENV: &str = "TURTLES_PROCESS_LOCK_FILE";
    const READY_FILE_ENV: &str = "TURTLES_PROCESS_READY_FILE";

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
            "abort" => {
                std::process::abort();
            }
            "oom_alloc_error" => {
                let layout = std::alloc::Layout::from_size_align(1usize << 60, 8).unwrap();
                std::alloc::handle_alloc_error(layout);
            }
            "grandchild_lock_sleep" => {
                let exe = std::env::current_exe().expect("current test exe");
                let lock_path = std::env::var_os(LOCK_FILE_ENV).expect("lock file env");
                let ready_path = std::env::var_os(READY_FILE_ENV).expect("ready file env");
                let mut grandchild_cmd = CommandWrap::with_new(exe, |cmd| {
                    cmd.args([
                        "--exact",
                        "process::tests::child_helper_entrypoint",
                        "--nocapture",
                    ])
                    .env(TEST_MODE_ENV, "hold_lock_sleep")
                    .env(LOCK_FILE_ENV, lock_path)
                    .env(READY_FILE_ENV, ready_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit());
                });
                let _grandchild = grandchild_cmd.spawn().expect("spawn locking grandchild");
                thread::sleep(Duration::from_secs(30));
                std::process::exit(0);
            }
            "hold_lock_sleep" => {
                let lock_path = std::env::var_os(LOCK_FILE_ENV).expect("lock file env");
                let ready_path = std::env::var_os(READY_FILE_ENV).expect("ready file env");
                let file = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(false)
                    .open(lock_path)
                    .expect("open grandchild lock file");
                file.lock().expect("acquire exclusive grandchild lock");
                fs::write(ready_path, "locked").expect("write ready marker");
                thread::sleep(Duration::from_secs(30));
                drop(file);
                std::process::exit(0);
            }
            "early_stop_loop" => {
                let _ = writeln!(std::io::stdout(), "running 2 tests");
                let _ = writeln!(std::io::stdout(), "test tests::fast_fail ... FAILED");
                let _ = std::io::stdout().flush();
                thread::sleep(Duration::from_secs(30));
                std::process::exit(101);
            }
            "spawn_live_broker_and_exit" => {
                // Simulate a test binary spawning a live same-process-group broker subprocess
                // that is still running when the test binary exits 0 (e.g., async shutdown or
                // detached background service).
                let exe = std::env::current_exe().expect("current test exe");
                let lock_path = std::env::var_os(LOCK_FILE_ENV).expect("lock file env");
                let ready_path = std::env::var_os(READY_FILE_ENV).expect("ready file env");
                let inherit_stdio = std::env::var_os("TURTLES_BROKER_INHERIT_STDIO").is_some();
                let mut broker_cmd = CommandWrap::with_new(exe, |cmd| {
                    cmd.args([
                        "--exact",
                        "process::tests::child_helper_entrypoint",
                        "--nocapture",
                    ])
                    .env(TEST_MODE_ENV, "hold_lock_sleep")
                    .env(LOCK_FILE_ENV, &lock_path)
                    .env(READY_FILE_ENV, &ready_path)
                    .stdin(Stdio::null())
                    .stdout(if inherit_stdio {
                        Stdio::inherit()
                    } else {
                        Stdio::null()
                    })
                    .stderr(if inherit_stdio {
                        Stdio::inherit()
                    } else {
                        Stdio::null()
                    });
                });
                let _broker = broker_cmd.spawn().expect("spawn live broker subprocess");
                let deadline = Instant::now() + Duration::from_secs(5);
                while !Path::new(&ready_path).exists() {
                    assert!(
                        Instant::now() < deadline,
                        "live broker never signaled readiness"
                    );
                    thread::sleep(Duration::from_millis(5));
                }
                let _ = writeln!(std::io::stdout(), "test result: ok.");
                let _ = std::io::stdout().flush();
                let code = std::env::var("TURTLES_BROKER_EXIT_CODE")
                    .ok()
                    .and_then(|v| v.parse::<i32>().ok())
                    .unwrap_or(0);
                std::process::exit(code);
            }
            #[cfg(target_os = "linux")]
            "spawn_setsid_broker_and_exit" => {
                let exe = std::env::current_exe().expect("current test exe");
                let lock_path = std::env::var_os(LOCK_FILE_ENV).expect("lock file env");
                let ready_path = std::env::var_os(READY_FILE_ENV).expect("ready file env");
                let mut broker_cmd = CommandWrap::with_new("setsid", |cmd| {
                    cmd.arg("-f")
                        .arg(exe)
                        .args([
                            "--exact",
                            "process::tests::child_helper_entrypoint",
                            "--nocapture",
                        ])
                        .env(TEST_MODE_ENV, "hold_lock_sleep")
                        .env(LOCK_FILE_ENV, &lock_path)
                        .env(READY_FILE_ENV, &ready_path)
                        .stdin(Stdio::null())
                        .stdout(Stdio::inherit())
                        .stderr(Stdio::inherit());
                });
                let _broker = broker_cmd.spawn().expect("spawn setsid broker subprocess");
                let deadline = Instant::now() + Duration::from_secs(5);
                while !Path::new(&ready_path).exists() {
                    assert!(
                        Instant::now() < deadline,
                        "setsid broker never signaled readiness"
                    );
                    thread::sleep(Duration::from_millis(5));
                }
                let _ = writeln!(std::io::stdout(), "test result: ok.");
                let _ = std::io::stdout().flush();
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

    #[test]
    fn saturating_max_timeout_duration_never_panics_on_instant_overflow() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();
        let spec = helper_spec(dir.path(), "ok", Duration::from_millis(u64::MAX));
        let out = run_isolated_command(&spec, &cancel).unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(!out.timed_out);
        assert!(!out.cancelled);
    }

    #[test]
    fn contains_real_abort_and_safe_handle_alloc_error_oom_children() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();

        let abort_spec = helper_spec(dir.path(), "abort", Duration::from_secs(10));
        let abort_out = run_isolated_command(&abort_spec, &cancel).unwrap();
        assert!(!abort_out.timed_out);
        assert!(!abort_out.cancelled);
        assert_eq!(
            classify_child_fault(&abort_out),
            Some(ChildFaultKind::Abort)
        );

        let oom_spec = helper_spec(dir.path(), "oom_alloc_error", Duration::from_secs(10));
        let oom_out = run_isolated_command(&oom_spec, &cancel).unwrap();
        assert!(!oom_out.timed_out);
        assert!(!oom_out.cancelled);
        assert_eq!(classify_child_fault(&oom_out), Some(ChildFaultKind::Oom));
    }

    #[test]
    fn cancellation_reaps_grandchild_holding_exclusive_file_lock() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("grandchild.lock");
        let ready_path = dir.path().join("grandchild.ready");

        let mut spec = helper_spec(dir.path(), "grandchild_lock_sleep", Duration::from_secs(30));
        spec.env_set.push((
            OsString::from(LOCK_FILE_ENV),
            lock_path.as_os_str().to_os_string(),
        ));
        spec.env_set.push((
            OsString::from(READY_FILE_ENV),
            ready_path.as_os_str().to_os_string(),
        ));

        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        let ready_for_watcher = ready_path.clone();
        let watcher = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !ready_for_watcher.exists() {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for grandchild lock readiness marker"
                );
                let _ = crossbeam_channel::after(Duration::from_millis(5)).recv();
            }
            trigger.cancel();
        });

        let started = Instant::now();
        let out = run_isolated_command(&spec, &cancel).unwrap();
        watcher.join().unwrap();

        assert!(out.cancelled);
        assert!(!out.timed_out);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "cancellation must reap child and grandchild promptly, took {:?}",
            started.elapsed()
        );

        assert_lock_released(&lock_path, "cancellation grandchild");
    }

    fn assert_lock_released(lock_path: &std::path::Path, context: &str) {
        let verify_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(lock_path)
            .unwrap_or_else(|err| panic!("open lock file after teardown ({context}): {err}"));
        // Process-group SIGKILL triggers async kernel fd/flock release on macOS; poll briefly
        // while still failing immediately if a live subprocess keeps holding the lock.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match verify_file.try_lock() {
                Ok(()) => return,
                Err(err) if Instant::now() < deadline => {
                    let _ = err;
                    thread::sleep(Duration::from_millis(20));
                }
                Err(err) => {
                    panic!(
                        "live subprocess must be killed and reaped on teardown ({context}): {err:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn classify_child_fault_covers_unix_windows_and_non_fault_outcomes() {
        let base = || IsolatedCommandOutput {
            exit_code: None,
            exit_signal: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: false,
            cancelled: false,
            output_limit_exceeded: None,
            duration_ms: 1,
        };

        assert_eq!(ChildFaultKind::Timeout.as_str(), "timeout");
        assert_eq!(ChildFaultKind::Abort.as_str(), "abort");
        assert_eq!(ChildFaultKind::Oom.as_str(), "oom");

        assert_eq!(
            classify_child_fault(&IsolatedCommandOutput {
                timed_out: true,
                ..base()
            }),
            Some(ChildFaultKind::Timeout)
        );
        assert_eq!(
            classify_child_fault(&IsolatedCommandOutput {
                output_limit_exceeded: Some("stdout"),
                ..base()
            }),
            Some(ChildFaultKind::Timeout)
        );
        assert_eq!(
            classify_child_fault(&IsolatedCommandOutput {
                cancelled: true,
                ..base()
            }),
            None
        );
        assert_eq!(
            classify_child_fault(&IsolatedCommandOutput {
                exit_code: Some(0),
                ..base()
            }),
            None
        );
        assert_eq!(
            classify_child_fault(&IsolatedCommandOutput {
                exit_code: Some(101),
                stderr: b"thread 't' panicked at assertion failed\n".to_vec(),
                ..base()
            }),
            None
        );

        // OOM paths: Unix SIGKILL, Windows STATUS_NO_MEMORY, and Rust allocator stderr markers.
        assert_eq!(
            classify_child_fault(&IsolatedCommandOutput {
                exit_signal: Some(9),
                ..base()
            }),
            Some(ChildFaultKind::Oom)
        );
        assert_eq!(
            classify_child_fault(&IsolatedCommandOutput {
                exit_code: Some(WINDOWS_STATUS_NO_MEMORY),
                ..base()
            }),
            Some(ChildFaultKind::Oom)
        );
        for marker in [
            &b"memory allocation of 999999999999 bytes failed\n"[..],
            &b"thread 't' panicked at 'capacity overflow'\n"[..],
            &b"fatal error: out of memory\n"[..],
            &b"fatal runtime error: allocation failed\n"[..],
        ] {
            assert_eq!(
                classify_child_fault(&IsolatedCommandOutput {
                    exit_code: Some(101),
                    exit_signal: Some(6),
                    stderr: marker.to_vec(),
                    ..base()
                }),
                Some(ChildFaultKind::Oom)
            );
        }

        // Abort paths: non-SIGKILL Unix signals and Windows fatal NTSTATUS / CRT abort exit codes.
        for sig in [4, 5, 6, 7, 8, 10, 11] {
            assert_eq!(
                classify_child_fault(&IsolatedCommandOutput {
                    exit_signal: Some(sig),
                    ..base()
                }),
                Some(ChildFaultKind::Abort)
            );
        }
        for code in [
            WINDOWS_STATUS_STACK_BUFFER_OVERRUN,
            WINDOWS_STATUS_FATAL_APP_EXIT,
            WINDOWS_STATUS_ACCESS_VIOLATION,
            WINDOWS_STATUS_ILLEGAL_INSTRUCTION,
            WINDOWS_STATUS_STACK_OVERFLOW,
            WINDOWS_STATUS_INTEGER_DIVIDE_BY_ZERO,
            WINDOWS_CRT_ABORT_EXIT_CODE,
        ] {
            assert_eq!(
                classify_child_fault(&IsolatedCommandOutput {
                    exit_code: Some(code),
                    ..base()
                }),
                Some(ChildFaultKind::Abort)
            );
        }
    }

    #[test]
    fn early_stop_terminates_looping_child_promptly_and_preserves_stdout() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();
        let spec = helper_spec(dir.path(), "early_stop_loop", Duration::from_secs(10));
        let policy = LibtestEarlyStopPolicy {
            ordered_test_names: vec!["tests::fast_fail".to_owned(), "tests::slow_loop".to_owned()],
            grace_after_non_first_failure: Duration::from_millis(50),
        };

        let started = Instant::now();
        let res = run_isolated_command_with_early_stop(&spec, &cancel, &policy).unwrap();
        let elapsed = started.elapsed();

        assert!(res.early_stopped);
        assert!(!res.output.timed_out);
        assert!(!res.output.cancelled);
        assert!(
            String::from_utf8_lossy(&res.output.stdout)
                .contains("test tests::fast_fail ... FAILED")
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "early stop must reap looping child well before 10s timeout, took {elapsed:?}"
        );
    }

    #[test]
    fn normal_exit_with_live_same_pgid_subprocess_succeeds_and_reaps_orphan() {
        for inherit_stdio in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let lock_path = dir.path().join("broker.lock");
            let ready_path = dir.path().join("broker.ready");
            let cancel = CancellationToken::new();

            let mut spec = helper_spec(
                dir.path(),
                "spawn_live_broker_and_exit",
                Duration::from_secs(10),
            );
            spec.env_set.push((
                OsString::from(LOCK_FILE_ENV),
                lock_path.as_os_str().to_os_string(),
            ));
            spec.env_set.push((
                OsString::from(READY_FILE_ENV),
                ready_path.as_os_str().to_os_string(),
            ));
            if inherit_stdio {
                spec.env_set.push((
                    OsString::from("TURTLES_BROKER_INHERIT_STDIO"),
                    OsString::from("1"),
                ));
            }

            let started = Instant::now();
            let out = run_isolated_command(&spec, &cancel).unwrap_or_else(|err| {
                panic!("normal exit with live broker (inherit_stdio={inherit_stdio}) failed: {err}")
            });
            let elapsed = started.elapsed();

            assert_eq!(out.exit_code, Some(0));
            assert!(!out.timed_out);
            assert!(!out.cancelled);
            assert!(
                String::from_utf8_lossy(&out.stdout).contains("test result: ok."),
                "unexpected stdout: {:?}",
                String::from_utf8_lossy(&out.stdout)
            );
            assert!(
                elapsed < Duration::from_secs(5),
                "normal exit + orphan broker cleanup must finish promptly, took {elapsed:?}"
            );

            assert_lock_released(
                &lock_path,
                &format!("normal exit live broker inherit_stdio={inherit_stdio}"),
            );
        }
    }

    #[test]
    fn concurrent_workers_with_live_subprocesses_and_nonzero_exit_never_fail_polling() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();

        #[derive(Clone, Copy)]
        struct Case {
            label: &'static str,
            mode: &'static str,
            inherit_stdio: bool,
            exit_code: i32,
        }

        let cases: Vec<Case> = vec![
            Case {
                label: "null_pass",
                mode: "spawn_live_broker_and_exit",
                inherit_stdio: false,
                exit_code: 0,
            },
            Case {
                label: "inherit_pass",
                mode: "spawn_live_broker_and_exit",
                inherit_stdio: true,
                exit_code: 0,
            },
            Case {
                label: "null_caught",
                mode: "spawn_live_broker_and_exit",
                inherit_stdio: false,
                exit_code: 101,
            },
            #[cfg(target_os = "linux")]
            Case {
                label: "setsid_pass",
                mode: "spawn_setsid_broker_and_exit",
                inherit_stdio: true,
                exit_code: 0,
            },
            #[cfg(not(target_os = "linux"))]
            Case {
                label: "inherit_caught",
                mode: "spawn_live_broker_and_exit",
                inherit_stdio: true,
                exit_code: 101,
            },
        ];

        thread::scope(|scope| {
            let mut handles = Vec::new();
            for case in cases {
                let work_dir = dir.path().to_path_buf();
                let cancel_ref = &cancel;
                handles.push(scope.spawn(move || {
                    let lock_path = work_dir.join(format!("{}.lock", case.label));
                    let ready_path = work_dir.join(format!("{}.ready", case.label));
                    let mut spec = helper_spec(&work_dir, case.mode, Duration::from_secs(10));
                    spec.env_set.push((
                        OsString::from(LOCK_FILE_ENV),
                        lock_path.as_os_str().to_os_string(),
                    ));
                    spec.env_set.push((
                        OsString::from(READY_FILE_ENV),
                        ready_path.as_os_str().to_os_string(),
                    ));
                    spec.env_set.push((
                        OsString::from("TURTLES_BROKER_EXIT_CODE"),
                        OsString::from(case.exit_code.to_string()),
                    ));
                    if case.inherit_stdio {
                        spec.env_set.push((
                            OsString::from("TURTLES_BROKER_INHERIT_STDIO"),
                            OsString::from("1"),
                        ));
                    }

                    let out = run_isolated_command(&spec, cancel_ref).unwrap_or_else(|err| {
                        panic!("concurrent worker '{}' failed: {err}", case.label)
                    });
                    assert_eq!(
                        out.exit_code,
                        Some(case.exit_code),
                        "worker '{}' exit code mismatch",
                        case.label
                    );
                    assert!(!out.timed_out);
                    assert!(!out.cancelled);

                    assert_lock_released(
                        &lock_path,
                        &format!("concurrent worker '{}'", case.label),
                    );
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
        });
    }
}
