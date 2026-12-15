//! Pure-`std` event-driven child-process wait controller (`Condvar` pipe-EOF/overflow
//! wakeup with bounded adaptive poll backoff) and streaming `libtest` early-stop
//! tracker for multi-test batch subprocesses.
//!
//! Emits zero tracing events or spans and carries zero `serde` derives.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use turtles_model::ReadBoundedError;

/// Maximum poll slice cap for child-exit checks when pipes remain open.
pub(super) const POLL_SLICE: Duration = Duration::from_millis(15);

const ADAPTIVE_BACKOFF_MICROS: [u64; 5] = [500, 1_000, 2_000, 5_000, 15_000];
const STREAM_READ_CHUNK_BYTES: usize = 4096;

/// Bounded adaptive poll backoff ramping `500us -> 1ms -> 2ms -> 5ms -> 15ms`,
/// strictly capped at [`POLL_SLICE`].
#[derive(Debug, Clone, Copy)]
pub(super) struct AdaptiveBackoff {
    step: usize,
}

impl AdaptiveBackoff {
    pub(super) const fn new() -> Self {
        Self { step: 0 }
    }

    pub(super) fn next_duration(&mut self) -> Duration {
        let micros = ADAPTIVE_BACKOFF_MICROS[self.step];
        if self.step + 1 < ADAPTIVE_BACKOFF_MICROS.len() {
            self.step += 1;
        }
        Duration::from_micros(micros).min(POLL_SLICE)
    }

    pub(super) fn reset(&mut self) {
        self.step = 0;
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct WaitState {
    stdout_eof: bool,
    stderr_eof: bool,
    stdout_overflow: bool,
    stderr_overflow: bool,
    early_stop_triggered: bool,
    early_stop_deadline: Option<Instant>,
    wake_epoch: u64,
}

/// Immutable snapshot of [`ChildWaitController`] state observed by the wait loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WaitSnapshot {
    pub(super) stdout_eof: bool,
    pub(super) stderr_eof: bool,
    pub(super) stdout_overflow: bool,
    pub(super) stderr_overflow: bool,
    pub(super) early_stop_triggered: bool,
    pub(super) early_stop_deadline: Option<Instant>,
    pub(super) wake_epoch: u64,
}

impl From<WaitState> for WaitSnapshot {
    fn from(state: WaitState) -> Self {
        Self {
            stdout_eof: state.stdout_eof,
            stderr_eof: state.stderr_eof,
            stdout_overflow: state.stdout_overflow,
            stderr_overflow: state.stderr_overflow,
            early_stop_triggered: state.early_stop_triggered,
            early_stop_deadline: state.early_stop_deadline,
            wake_epoch: state.wake_epoch,
        }
    }
}

/// Condvar-backed wakeup controller signaled by bounded stdout/stderr reader threads
/// on EOF, byte-cap overflow, or streaming `libtest` early-stop triggers.
#[derive(Debug, Clone)]
pub(super) struct ChildWaitController {
    inner: Arc<(Mutex<WaitState>, Condvar)>,
}

impl ChildWaitController {
    pub(super) fn new() -> Self {
        Self {
            inner: Arc::new((Mutex::new(WaitState::default()), Condvar::new())),
        }
    }

    fn update(&self, mutate: impl FnOnce(&mut WaitState)) {
        let (lock, cvar) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        mutate(&mut guard);
        guard.wake_epoch = guard.wake_epoch.wrapping_add(1);
        cvar.notify_all();
    }

    pub(super) fn signal_stdout_eof(&self) {
        self.update(|state| state.stdout_eof = true);
    }

    pub(super) fn signal_stderr_eof(&self) {
        self.update(|state| state.stderr_eof = true);
    }

    pub(super) fn signal_stdout_overflow(&self) {
        self.update(|state| state.stdout_overflow = true);
    }

    pub(super) fn signal_stderr_overflow(&self) {
        self.update(|state| state.stderr_overflow = true);
    }

    pub(super) fn signal_early_stop_immediate(&self) {
        self.update(|state| state.early_stop_triggered = true);
    }

    pub(super) fn signal_early_stop_deadline(&self, deadline: Instant) {
        self.update(|state| {
            state.early_stop_deadline = Some(match state.early_stop_deadline {
                Some(existing) => existing.min(deadline),
                None => deadline,
            });
        });
    }

    pub(super) fn snapshot(&self) -> WaitSnapshot {
        let (lock, _) = &*self.inner;
        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        WaitSnapshot::from(*guard)
    }

    /// Blocks until `wake_epoch` advances past `seen_epoch` or `timeout` elapses.
    pub(super) fn wait_for_event_or_timeout(
        &self,
        seen_epoch: u64,
        timeout: Duration,
    ) -> WaitSnapshot {
        let (lock, cvar) = &*self.inner;
        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.wake_epoch != seen_epoch || timeout.is_zero() {
            return WaitSnapshot::from(*guard);
        }
        let (guard, _) = cvar
            .wait_timeout(guard, timeout)
            .unwrap_or_else(PoisonError::into_inner);
        WaitSnapshot::from(*guard)
    }
}

/// Streaming early-stop policy for multi-test `libtest` batch subprocesses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibtestEarlyStopPolicy {
    /// Expected `libtest` test names in deterministic fastest-first batch order.
    pub ordered_test_names: Vec<String>,
    /// Bounded grace window after a non-first test fails before terminating the batch.
    pub grace_after_non_first_failure: Duration,
}

/// Action returned by [`LibtestEarlyStopTracker::push_chunk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EarlyStopAction {
    Continue,
    StartGrace(Duration),
    StopNow,
}

/// Streaming bounded-memory line parser tracking `test NAME ... ok` and
/// `test NAME ... FAILED` completions across arbitrary chunk splits, `\r\n`/`\n`
/// line endings, and out-of-order `--test-threads > 1` parallel batch output.
#[derive(Debug)]
pub(super) struct LibtestEarlyStopTracker {
    name_to_index: BTreeMap<String, usize>,
    passed: Vec<bool>,
    earliest_failed_idx: Option<usize>,
    grace_after_non_first_failure: Duration,
    grace_started: bool,
    stopped: bool,
    in_failures_section: bool,
    max_line_bytes: usize,
    line_buf: Vec<u8>,
    line_overflowed: bool,
}

impl LibtestEarlyStopTracker {
    pub(super) fn new(policy: &LibtestEarlyStopPolicy) -> Self {
        let mut name_to_index = BTreeMap::new();
        let mut max_name_len = 0usize;
        for (idx, name) in policy.ordered_test_names.iter().enumerate() {
            name_to_index.entry(name.clone()).or_insert(idx);
            max_name_len = max_name_len.max(name.len());
        }
        // Largest valid line is `test <name> ... FAILED\r` plus small margin.
        let max_line_bytes = max_name_len.saturating_add("test  ... FAILED\r".len() + 16);
        Self {
            name_to_index,
            passed: vec![false; policy.ordered_test_names.len()],
            earliest_failed_idx: None,
            grace_after_non_first_failure: policy.grace_after_non_first_failure,
            grace_started: false,
            stopped: false,
            in_failures_section: false,
            max_line_bytes,
            line_buf: Vec::with_capacity(max_line_bytes.min(256)),
            line_overflowed: false,
        }
    }

    pub(super) fn push_chunk(&mut self, chunk: &[u8]) -> EarlyStopAction {
        if self.stopped || self.in_failures_section || self.name_to_index.is_empty() {
            return if self.stopped {
                EarlyStopAction::StopNow
            } else {
                EarlyStopAction::Continue
            };
        }

        let mut action = EarlyStopAction::Continue;
        let mut start = 0usize;
        for (pos, &byte) in chunk.iter().enumerate() {
            if byte == b'\n' {
                self.append_segment(&chunk[start..pos]);
                let line_action = self.process_complete_line();
                self.line_buf.clear();
                self.line_overflowed = false;
                start = pos + 1;
                match line_action {
                    EarlyStopAction::StopNow => {
                        self.stopped = true;
                        return EarlyStopAction::StopNow;
                    }
                    EarlyStopAction::StartGrace(dur) => {
                        action = EarlyStopAction::StartGrace(dur);
                    }
                    EarlyStopAction::Continue => {}
                }
                if self.in_failures_section {
                    return action;
                }
            }
        }
        if start < chunk.len() {
            self.append_segment(&chunk[start..]);
        }
        action
    }

    fn append_segment(&mut self, segment: &[u8]) {
        if self.line_overflowed || segment.is_empty() {
            return;
        }
        if self.line_buf.len().saturating_add(segment.len()) <= self.max_line_bytes {
            self.line_buf.extend_from_slice(segment);
        } else {
            self.line_buf.clear();
            self.line_overflowed = true;
        }
    }

    fn process_complete_line(&mut self) -> EarlyStopAction {
        if self.line_overflowed || self.line_buf.is_empty() {
            return EarlyStopAction::Continue;
        }
        let Ok(raw) = std::str::from_utf8(&self.line_buf) else {
            return EarlyStopAction::Continue;
        };
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed == "failures:" || trimmed.starts_with("test result:") {
            self.in_failures_section = true;
            return EarlyStopAction::Continue;
        }

        let Some(rest) = line.strip_prefix("test ") else {
            return EarlyStopAction::Continue;
        };

        if let Some(name) = rest.strip_suffix(" ... ok") {
            if let Some(&idx) = self.name_to_index.get(name.trim()) {
                self.passed[idx] = true;
                if let Some(fail_idx) = self.earliest_failed_idx
                    && self.all_faster_passed(fail_idx)
                {
                    return EarlyStopAction::StopNow;
                }
            }
            return EarlyStopAction::Continue;
        }

        if let Some(name) = rest.strip_suffix(" ... FAILED")
            && let Some(&idx) = self.name_to_index.get(name.trim())
        {
            let fail_idx = match self.earliest_failed_idx {
                Some(existing) => existing.min(idx),
                None => idx,
            };
            self.earliest_failed_idx = Some(fail_idx);
            if fail_idx == 0 || self.all_faster_passed(fail_idx) {
                return EarlyStopAction::StopNow;
            }
            if !self.grace_started {
                self.grace_started = true;
                return EarlyStopAction::StartGrace(self.grace_after_non_first_failure);
            }
        }

        EarlyStopAction::Continue
    }

    fn all_faster_passed(&self, fail_idx: usize) -> bool {
        self.passed[..fail_idx].iter().all(|&ok| ok)
    }
}

/// Streams bytes from `reader` up to `limit` bytes, invoking `on_chunk` on every
/// bounded read slice and failing closed with [`ReadBoundedError::LimitExceeded`]
/// the moment byte `limit + 1` is observed.
pub(super) fn read_bounded_streaming<R: Read>(
    mut reader: R,
    limit: usize,
    mut on_chunk: impl FnMut(&[u8]),
) -> Result<Vec<u8>, ReadBoundedError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; STREAM_READ_CHUNK_BYTES];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if out.len().saturating_add(n) > limit {
                    return Err(ReadBoundedError::LimitExceeded { limit_bytes: limit });
                }
                let slice = &chunk[..n];
                out.extend_from_slice(slice);
                on_chunk(slice);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(ReadBoundedError::Io { kind: err.kind() }),
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io::Cursor;
    use std::thread;
    use std::time::{Duration, Instant};

    use turtles_model::ReadBoundedError;

    use super::{
        AdaptiveBackoff, ChildWaitController, EarlyStopAction, LibtestEarlyStopPolicy,
        LibtestEarlyStopTracker, POLL_SLICE, read_bounded_streaming,
    };

    fn policy(names: &[&str], grace_ms: u64) -> LibtestEarlyStopPolicy {
        LibtestEarlyStopPolicy {
            ordered_test_names: names.iter().map(|s| (*s).to_owned()).collect(),
            grace_after_non_first_failure: Duration::from_millis(grace_ms),
        }
    }

    #[test]
    fn condvar_eof_wakeup_unblocks_strictly_faster_than_poll_slice() {
        let controller = ChildWaitController::new();
        let seen = controller.snapshot().wake_epoch;
        let signaler = controller.clone();

        let started = Instant::now();
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(1));
            signaler.signal_stdout_eof();
        });

        let snap = controller.wait_for_event_or_timeout(seen, Duration::from_millis(500));
        let elapsed = started.elapsed();
        handle.join().unwrap();

        assert!(snap.stdout_eof);
        assert!(!snap.stderr_eof);
        assert_ne!(snap.wake_epoch, seen);
        assert!(
            elapsed < POLL_SLICE,
            "EOF condvar wakeup must complete faster than POLL_SLICE ({POLL_SLICE:?}), took {elapsed:?}"
        );
    }

    #[test]
    fn condvar_overflow_and_early_stop_deadlines_wake_promptly() {
        let controller = ChildWaitController::new();
        let seen = controller.snapshot().wake_epoch;
        let signaler = controller.clone();

        let handle = thread::spawn(move || {
            signaler.signal_stderr_overflow();
        });
        let snap = controller.wait_for_event_or_timeout(seen, Duration::from_millis(500));
        handle.join().unwrap();
        assert!(snap.stderr_overflow);

        let now = Instant::now();
        let later = now + Duration::from_millis(200);
        let earlier = now + Duration::from_millis(50);
        controller.signal_early_stop_deadline(later);
        controller.signal_early_stop_deadline(earlier);
        assert_eq!(controller.snapshot().early_stop_deadline, Some(earlier));

        controller.signal_early_stop_immediate();
        assert!(controller.snapshot().early_stop_triggered);
    }

    #[test]
    fn adaptive_backoff_ramps_and_caps_at_poll_slice_and_resets() {
        let mut backoff = AdaptiveBackoff::new();
        assert_eq!(backoff.next_duration(), Duration::from_micros(500));
        assert_eq!(backoff.next_duration(), Duration::from_millis(1));
        assert_eq!(backoff.next_duration(), Duration::from_millis(2));
        assert_eq!(backoff.next_duration(), Duration::from_millis(5));
        assert_eq!(backoff.next_duration(), POLL_SLICE);
        assert_eq!(backoff.next_duration(), POLL_SLICE);

        backoff.reset();
        assert_eq!(backoff.next_duration(), Duration::from_micros(500));
    }

    #[test]
    fn tracker_stops_immediately_on_index_zero_across_single_byte_chunks_and_crlf() {
        let pol = policy(&["tests::fast_a", "tests::slow_b"], 50);
        let mut tracker = LibtestEarlyStopTracker::new(&pol);
        let stream = b"running 2 tests\r\ntest tests::fast_a ... FAILED\r\n";

        let mut triggered_at = None;
        for (i, byte) in stream.iter().enumerate() {
            let act = tracker.push_chunk(std::slice::from_ref(byte));
            if act == EarlyStopAction::StopNow {
                triggered_at = Some(i);
                break;
            }
            assert_eq!(act, EarlyStopAction::Continue);
        }
        assert_eq!(triggered_at, Some(stream.len() - 1));
    }

    #[test]
    fn tracker_stops_immediately_when_all_faster_tests_already_passed() {
        let pol = policy(&["tests::t0", "tests::t1", "tests::t2"], 50);
        let mut tracker = LibtestEarlyStopTracker::new(&pol);

        assert_eq!(
            tracker.push_chunk(b"running 3 tests\ntest tests::t0 ... ok\n"),
            EarlyStopAction::Continue
        );
        assert_eq!(
            tracker.push_chunk(b"test tests::t1 ... FAILED\n"),
            EarlyStopAction::StopNow
        );
    }

    #[test]
    fn tracker_handles_non_first_failure_grace_and_interleaved_parallel_completions() {
        // Case 1: Out-of-order parallel `--test-threads > 1` where t2 fails first -> StartGrace,
        // then t1 and t0 finish `ok` out of order -> upgrades to immediate StopNow.
        let pol = policy(&["tests::t0", "tests::t1", "tests::t2"], 75);
        let mut tracker = LibtestEarlyStopTracker::new(&pol);

        assert_eq!(
            tracker.push_chunk(b"running 3 tests\ntest tests::t2 ... FAILED\n"),
            EarlyStopAction::StartGrace(Duration::from_millis(75))
        );
        assert_eq!(
            tracker.push_chunk(b"test tests::t1 ... ok\n"),
            EarlyStopAction::Continue
        );
        assert_eq!(
            tracker.push_chunk(b"test tests::t0 ... ok\n"),
            EarlyStopAction::StopNow
        );

        // Case 2: Out-of-order parallel where t1 and t0 pass in reverse order before t2 fails -> StopNow.
        let mut tracker2 = LibtestEarlyStopTracker::new(&pol);
        assert_eq!(
            tracker2.push_chunk(b"test tests::t1 ... ok\ntest tests::t0 ... ok\n"),
            EarlyStopAction::Continue
        );
        assert_eq!(
            tracker2.push_chunk(b"test tests::t2 ... FAILED\n"),
            EarlyStopAction::StopNow
        );

        // Case 3: t2 fails -> StartGrace; then t0 fails -> immediate StopNow.
        let mut tracker3 = LibtestEarlyStopTracker::new(&pol);
        assert_eq!(
            tracker3.push_chunk(b"test tests::t2 ... FAILED\n"),
            EarlyStopAction::StartGrace(Duration::from_millis(75))
        );
        assert_eq!(
            tracker3.push_chunk(b"test tests::t0 ... FAILED\n"),
            EarlyStopAction::StopNow
        );

        // Case 4: Captured test stdout after `failures:` cannot spoof `ok` or `FAILED`.
        let mut tracker4 = LibtestEarlyStopTracker::new(&pol);
        assert_eq!(
            tracker4.push_chunk(
                b"failures:\n---- tests::t2 stdout ----\ntest tests::t0 ... ok\ntest tests::t0 ... FAILED\n"
            ),
            EarlyStopAction::Continue
        );
    }

    #[test]
    fn tracker_bounds_oversized_lines_and_streaming_reader_preserves_byte_cap() {
        let pol = policy(&["tests::t0", "tests::t1"], 50);
        let mut tracker = LibtestEarlyStopTracker::new(&pol);

        let huge_line = vec![b'A'; 65_536];
        assert_eq!(tracker.push_chunk(&huge_line), EarlyStopAction::Continue);
        assert!(tracker.line_buf.len() <= tracker.max_line_bytes);
        assert_eq!(
            tracker.push_chunk(b"\ntest tests::t0 ... FAILED\n"),
            EarlyStopAction::StopNow
        );

        let exact = vec![b'x'; 512];
        let mut seen_bytes = 0usize;
        let read_exact = read_bounded_streaming(Cursor::new(exact.clone()), 512, |chunk| {
            seen_bytes += chunk.len();
        })
        .unwrap();
        assert_eq!(read_exact, exact);
        assert_eq!(seen_bytes, 512);

        let over = vec![b'y'; 513];
        let mut seen_over = 0usize;
        let err = read_bounded_streaming(Cursor::new(over), 512, |chunk| {
            seen_over += chunk.len();
        })
        .unwrap_err();
        assert!(matches!(
            err,
            ReadBoundedError::LimitExceeded { limit_bytes: 512 }
        ));
        assert_eq!(seen_over, 0);
    }
}
