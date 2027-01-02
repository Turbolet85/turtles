//! Safe reusable per-slot stdout/stderr pipe-reader thread pair backed by
//! `crossbeam-channel` with bounded capture, explicit handle drop prior to reply,
//! job-ID desync checking, and deterministic `Drop` joins.
//!
//! Emits zero tracing events or spans and carries zero `serde` derives.

use std::io::{self, Read};
use std::process::{ChildStderr, ChildStdout};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::Instant;

use crossbeam_channel::{Receiver, Sender, bounded};
use turtles_model::ReadBoundedError;

use super::wait::{
    ChildWaitController, EarlyStopAction, LibtestEarlyStopTracker, read_bounded_streaming,
};
use crate::ExecError;

/// Zero-allocation tagged reader source for stdout/stderr pipe draining.
pub(super) enum PipeSource {
    Stdout(ChildStdout),
    Stderr(ChildStderr),
    #[cfg(test)]
    Custom(Box<dyn Read + Send>),
}

impl Read for PipeSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Stdout(r) => r.read(buf),
            Self::Stderr(r) => r.read(buf),
            #[cfg(test)]
            Self::Custom(r) => r.read(buf),
        }
    }
}

struct PipeJob {
    job_id: u64,
    pipe: Option<PipeSource>,
    limit: usize,
    is_stdout: bool,
    controller: ChildWaitController,
    early_stop: Option<LibtestEarlyStopTracker>,
}

pub(super) type PipeStreamOutcome = Result<Vec<u8>, ReadBoundedError>;
pub(super) type PipePairOutcome = (PipeStreamOutcome, PipeStreamOutcome);

struct PipeJobResult {
    job_id: u64,
    outcome: PipeStreamOutcome,
}

fn drain_pipe_job(
    pipe: Option<PipeSource>,
    limit: usize,
    is_stdout: bool,
    controller: &ChildWaitController,
    mut early_stop: Option<LibtestEarlyStopTracker>,
) -> Result<Vec<u8>, ReadBoundedError> {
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
    // `read_bounded_streaming` owns and drops `reader` before returning, guaranteeing the
    // read descriptor is closed before signaling completion or replying on the channel.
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
}

fn pipe_worker_loop(req_rx: Receiver<PipeJob>, res_tx: Sender<PipeJobResult>) {
    while let Ok(job) = req_rx.recv() {
        let outcome = drain_pipe_job(
            job.pipe,
            job.limit,
            job.is_stdout,
            &job.controller,
            job.early_stop,
        );
        if res_tx
            .send(PipeJobResult {
                job_id: job.job_id,
                outcome,
            })
            .is_err()
        {
            break;
        }
    }
}

struct PipeChannel {
    req_tx: Option<Sender<PipeJob>>,
    res_rx: Receiver<PipeJobResult>,
    handle: Option<JoinHandle<()>>,
    thread_id: ThreadId,
    label: &'static str,
}

impl PipeChannel {
    fn spawn(name: &'static str, label: &'static str) -> Result<Self, ExecError> {
        let (req_tx, req_rx) = bounded::<PipeJob>(1);
        let (res_tx, res_rx) = bounded::<PipeJobResult>(1);
        let handle = thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || pipe_worker_loop(req_rx, res_tx))
            .map_err(|err| ExecError::IpcContract {
                detail: format!("failed to spawn {name} thread: {}", err.kind()),
            })?;
        let thread_id = handle.thread().id();
        Ok(Self {
            req_tx: Some(req_tx),
            res_rx,
            handle: Some(handle),
            thread_id,
            label,
        })
    }

    fn close_sender(&mut self) {
        self.req_tx.take();
    }

    fn join(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }

    fn submit(&self, job: PipeJob) -> Result<(), ExecError> {
        let Some(tx) = self.req_tx.as_ref() else {
            return Err(ExecError::IpcContract {
                detail: format!("child {} pipe reader thread closed", self.label),
            });
        };
        tx.send(job).map_err(|_| ExecError::IpcContract {
            detail: format!("child {} pipe reader thread disconnected", self.label),
        })
    }

    fn recv(&self, expected_job_id: u64) -> Result<Result<Vec<u8>, ReadBoundedError>, ExecError> {
        let reply = self.res_rx.recv().map_err(|_| ExecError::IpcContract {
            detail: format!(
                "child {} reader thread panicked or disconnected",
                self.label
            ),
        })?;
        if reply.job_id != expected_job_id {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "child {} pipe reader job mismatch: expected {expected_job_id}, got {}",
                    self.label, reply.job_id
                ),
            });
        }
        Ok(reply.outcome)
    }
}

/// Reusable per-worker-slot pair of persistent stdout/stderr pipe-reader threads.
///
/// Allocated lexically per worker slot (inside `thread::scope`) and deterministically
/// joined on [`Drop`] so no background threads outlive worker phases or telemetry shutdown.
pub struct PipeReaderSlot {
    stdout: Mutex<PipeChannel>,
    stderr: Mutex<PipeChannel>,
    next_job_id: AtomicU64,
    jobs_completed: AtomicU64,
}

impl std::fmt::Debug for PipeReaderSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (stdout_tid, stderr_tid) = self.thread_ids();
        f.debug_struct("PipeReaderSlot")
            .field("stdout_thread_id", &stdout_tid)
            .field("stderr_thread_id", &stderr_tid)
            .field("jobs_completed", &self.jobs_completed())
            .finish()
    }
}

impl PipeReaderSlot {
    /// Spawns a fresh pair of named persistent pipe-reader threads
    /// (`turtles-pipe-stdout` and `turtles-pipe-stderr`).
    pub fn new() -> Result<Self, ExecError> {
        let mut stdout = PipeChannel::spawn("turtles-pipe-stdout", "stdout")?;
        let stderr = match PipeChannel::spawn("turtles-pipe-stderr", "stderr") {
            Ok(ch) => ch,
            Err(err) => {
                stdout.close_sender();
                stdout.join();
                return Err(err);
            }
        };
        Ok(Self {
            stdout: Mutex::new(stdout),
            stderr: Mutex::new(stderr),
            next_job_id: AtomicU64::new(1),
            jobs_completed: AtomicU64::new(0),
        })
    }

    /// Returns the number of paired stdout/stderr pipe-drain jobs completed on this slot.
    pub fn jobs_completed(&self) -> u64 {
        self.jobs_completed.load(Ordering::Acquire)
    }

    /// Returns the stable OS thread IDs `(stdout, stderr)` owned by this slot.
    pub fn thread_ids(&self) -> (ThreadId, ThreadId) {
        let out_id = self
            .stdout
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .thread_id;
        let err_id = self
            .stderr
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .thread_id;
        (out_id, err_id)
    }

    /// Submits a paired stdout/stderr drain job to this slot's persistent threads.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn submit_pair(
        &self,
        stdout: Option<PipeSource>,
        stdout_limit: usize,
        stderr: Option<PipeSource>,
        stderr_limit: usize,
        controller: ChildWaitController,
        early_stop: Option<LibtestEarlyStopTracker>,
    ) -> Result<PipeDrainPair<'_>, ExecError> {
        let job_id = self.next_job_id.fetch_add(1, Ordering::AcqRel);
        let stdout_guard = self.stdout.lock().unwrap_or_else(PoisonError::into_inner);
        let stderr_guard = self.stderr.lock().unwrap_or_else(PoisonError::into_inner);

        stdout_guard.submit(PipeJob {
            job_id,
            pipe: stdout,
            limit: stdout_limit,
            is_stdout: true,
            controller: controller.clone(),
            early_stop,
        })?;
        if let Err(err) = stderr_guard.submit(PipeJob {
            job_id,
            pipe: stderr,
            limit: stderr_limit,
            is_stdout: false,
            controller,
            early_stop: None,
        }) {
            // Drain the already-submitted stdout job so the slot cannot desynchronize.
            let _ = stdout_guard.recv(job_id);
            return Err(err);
        }

        Ok(PipeDrainPair {
            slot: self,
            stdout_guard,
            stderr_guard,
            job_id,
        })
    }
}

impl Drop for PipeReaderSlot {
    fn drop(&mut self) {
        // Close both request senders before joining so both threads terminate concurrently.
        let stdout = self
            .stdout
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        let stderr = self
            .stderr
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        stdout.close_sender();
        stderr.close_sender();
        stdout.join();
        stderr.join();
    }
}

pub(super) struct PipeDrainPair<'a> {
    slot: &'a PipeReaderSlot,
    stdout_guard: MutexGuard<'a, PipeChannel>,
    stderr_guard: MutexGuard<'a, PipeChannel>,
    job_id: u64,
}

impl PipeDrainPair<'_> {
    pub(super) fn collect(self) -> Result<PipePairOutcome, ExecError> {
        let stdout_res = self.stdout_guard.recv(self.job_id);
        let stderr_res = self.stderr_guard.recv(self.job_id);
        let out = stdout_res?;
        let err = stderr_res?;
        self.slot.jobs_completed.fetch_add(1, Ordering::AcqRel);
        Ok((out, err))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io::{self, Cursor, Read};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    use turtles_model::ReadBoundedError;

    use super::{PipeReaderSlot, PipeSource};
    use crate::ExecError;
    use crate::process::wait::{
        ChildWaitController, LibtestEarlyStopPolicy, LibtestEarlyStopTracker,
    };

    struct PanicReader;
    impl Read for PanicReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            panic!("synthetic reader panic")
        }
    }

    struct ErrReader(io::ErrorKind);
    impl Read for ErrReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(self.0, "synthetic io error"))
        }
    }

    struct DropFlagReader {
        dropped: Arc<AtomicBool>,
        data: Cursor<Vec<u8>>,
    }
    impl Read for DropFlagReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.data.read(buf)
        }
    }
    impl Drop for DropFlagReader {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    #[test]
    fn reuses_identical_thread_ids_with_zero_cross_job_bleed_and_drops_handles_before_reply() {
        let slot = PipeReaderSlot::new().unwrap();
        let initial_ids = slot.thread_ids();
        assert_ne!(initial_ids.0, initial_ids.1);
        assert_eq!(slot.jobs_completed(), 0);
        let debug = format!("{slot:?}");
        assert!(debug.contains("PipeReaderSlot"));

        for i in 0..32u32 {
            let out_dropped = Arc::new(AtomicBool::new(false));
            let err_dropped = Arc::new(AtomicBool::new(false));
            let expected_out = format!("stdout-job-{i}");
            let expected_err = format!("stderr-job-{i}");
            let ctrl = ChildWaitController::new();
            let pair = slot
                .submit_pair(
                    Some(PipeSource::Custom(Box::new(DropFlagReader {
                        dropped: Arc::clone(&out_dropped),
                        data: Cursor::new(expected_out.as_bytes().to_vec()),
                    }))),
                    1024,
                    Some(PipeSource::Custom(Box::new(DropFlagReader {
                        dropped: Arc::clone(&err_dropped),
                        data: Cursor::new(expected_err.as_bytes().to_vec()),
                    }))),
                    1024,
                    ctrl.clone(),
                    None,
                )
                .unwrap();
            let (out_res, err_res) = pair.collect().unwrap();
            assert_eq!(out_res.unwrap(), expected_out.as_bytes());
            assert_eq!(err_res.unwrap(), expected_err.as_bytes());
            assert!(out_dropped.load(Ordering::Acquire));
            assert!(err_dropped.load(Ordering::Acquire));
            let snap = ctrl.snapshot();
            assert!(snap.stdout_eof && snap.stderr_eof);
            assert_eq!(slot.thread_ids(), initial_ids);
        }
        assert_eq!(slot.jobs_completed(), 32);
    }

    #[test]
    fn handles_byte_cap_overflow_early_stop_none_pipes_and_io_errors_then_recovers() {
        let slot = PipeReaderSlot::new().unwrap();

        // 1. Overflow on stdout and stderr signals overflow and drops handles immediately.
        let out_dropped = Arc::new(AtomicBool::new(false));
        let ctrl = ChildWaitController::new();
        let pair = slot
            .submit_pair(
                Some(PipeSource::Custom(Box::new(DropFlagReader {
                    dropped: Arc::clone(&out_dropped),
                    data: Cursor::new(vec![b'A'; 128]),
                }))),
                32,
                Some(PipeSource::Custom(Box::new(Cursor::new(vec![b'E'; 128])))),
                32,
                ctrl.clone(),
                None,
            )
            .unwrap();
        let (out_res, err_res) = pair.collect().unwrap();
        assert!(matches!(
            out_res,
            Err(ReadBoundedError::LimitExceeded { limit_bytes: 32 })
        ));
        assert!(matches!(
            err_res,
            Err(ReadBoundedError::LimitExceeded { limit_bytes: 32 })
        ));
        assert!(out_dropped.load(Ordering::Acquire));
        assert!(ctrl.snapshot().stdout_overflow && ctrl.snapshot().stderr_overflow);

        // 2. Slot recovers cleanly on None pipes and reports EOF.
        let ctrl2 = ChildWaitController::new();
        let pair2 = slot
            .submit_pair(None, 64, None, 64, ctrl2.clone(), None)
            .unwrap();
        let (out2, err2) = pair2.collect().unwrap();
        assert!(out2.unwrap().is_empty());
        assert!(err2.unwrap().is_empty());
        assert!(ctrl2.snapshot().stdout_eof && ctrl2.snapshot().stderr_eof);

        // 3. Streaming early-stop tracker works through pooled stdout thread.
        let ctrl3 = ChildWaitController::new();
        let policy = LibtestEarlyStopPolicy {
            ordered_test_names: vec!["t0".to_owned(), "t1".to_owned()],
            grace_after_non_first_failure: Duration::from_millis(25),
        };
        let tracker = LibtestEarlyStopTracker::new(&policy);
        let pair3 = slot
            .submit_pair(
                Some(PipeSource::Custom(Box::new(Cursor::new(
                    b"test t1 ... FAILED\n".to_vec(),
                )))),
                1024,
                Some(PipeSource::Custom(Box::new(Cursor::new(Vec::new())))),
                1024,
                ctrl3.clone(),
                Some(tracker),
            )
            .unwrap();
        let _ = pair3.collect().unwrap();
        assert!(ctrl3.snapshot().early_stop_deadline.is_some());

        let ctrl4 = ChildWaitController::new();
        let tracker2 = LibtestEarlyStopTracker::new(&policy);
        let pair4 = slot
            .submit_pair(
                Some(PipeSource::Custom(Box::new(Cursor::new(
                    b"test t0 ... FAILED\n".to_vec(),
                )))),
                1024,
                Some(PipeSource::Custom(Box::new(ErrReader(
                    io::ErrorKind::BrokenPipe,
                )))),
                1024,
                ctrl4.clone(),
                Some(tracker2),
            )
            .unwrap();
        let (_, err4) = pair4.collect().unwrap();
        assert!(matches!(
            err4,
            Err(ReadBoundedError::Io {
                kind: io::ErrorKind::BrokenPipe
            })
        ));
        assert!(ctrl4.snapshot().early_stop_triggered);
        assert!(ctrl4.snapshot().stderr_eof);
    }

    #[test]
    fn concurrent_slots_run_independently_and_reader_panic_fails_closed() {
        thread::scope(|scope| {
            let mut handles = Vec::new();
            for s in 0..4u32 {
                handles.push(scope.spawn(move || {
                    let slot = PipeReaderSlot::new().unwrap();
                    let ids = slot.thread_ids();
                    for j in 0..10u32 {
                        let tag = format!("s{s}-j{j}");
                        let ctrl = ChildWaitController::new();
                        let pair = slot
                            .submit_pair(
                                Some(PipeSource::Custom(Box::new(Cursor::new(
                                    tag.as_bytes().to_vec(),
                                )))),
                                128,
                                Some(PipeSource::Custom(Box::new(Cursor::new(Vec::new())))),
                                128,
                                ctrl,
                                None,
                            )
                            .unwrap();
                        let (out, err) = pair.collect().unwrap();
                        assert_eq!(out.unwrap(), tag.as_bytes());
                        assert!(err.unwrap().is_empty());
                        assert_eq!(slot.thread_ids(), ids);
                    }
                    assert_eq!(slot.jobs_completed(), 10);
                    ids
                }));
            }
            let mut seen = std::collections::HashSet::new();
            for h in handles {
                let (a, b) = h.join().unwrap();
                assert!(seen.insert(a));
                assert!(seen.insert(b));
            }
        });

        let broken = PipeReaderSlot::new().unwrap();
        let pair = broken
            .submit_pair(
                Some(PipeSource::Custom(Box::new(PanicReader))),
                64,
                None,
                64,
                ChildWaitController::new(),
                None,
            )
            .unwrap();
        let err = pair.collect().unwrap_err();
        assert!(matches!(err, ExecError::IpcContract { .. }));
        assert!(err.to_string().contains("panicked or disconnected"));
    }

    #[test]
    fn detects_job_id_desync_and_closed_sender_fail_closed() {
        let mut ch = super::PipeChannel::spawn("turtles-pipe-test", "stdout").unwrap();
        ch.close_sender();
        let err = ch
            .submit(super::PipeJob {
                job_id: 99,
                pipe: None,
                limit: 16,
                is_stdout: true,
                controller: ChildWaitController::new(),
                early_stop: None,
            })
            .unwrap_err();
        assert!(matches!(err, ExecError::IpcContract { .. }));
        ch.join();

        let slot = PipeReaderSlot::new().unwrap();
        let (tx, rx) = crossbeam_channel::bounded(1);
        tx.send(super::PipeJobResult {
            job_id: 42,
            outcome: Ok(Vec::new()),
        })
        .unwrap();
        let old_rx = std::mem::replace(
            &mut slot
                .stdout
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .res_rx,
            rx,
        );
        let mismatch = slot
            .stdout
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recv(7)
            .unwrap_err();
        assert!(matches!(mismatch, ExecError::IpcContract { .. }));
        assert!(mismatch.to_string().contains("job mismatch"));
        drop(old_rx);
    }
}
