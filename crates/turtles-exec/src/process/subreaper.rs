//! Linux `PR_SET_CHILD_SUBREAPER` detached-session child-tree teardown using
//! `rustix` (`pidfd_open` + `/proc/<pid>/stat` `starttime` re-verification +
//! `pidfd_send_signal(Signal::KILL)` + `waitid(WaitId::PidFd)`).
//!
//! Emits zero tracing events or spans and carries zero `serde` derives.

#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::fs::{self, File};
#[cfg(target_os = "linux")]
use std::io::Read;
#[cfg(target_os = "linux")]
use std::ops::Deref;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_os = "linux")]
use std::sync::{Mutex, OnceLock, PoisonError};
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
use rustix::io::Errno;
#[cfg(target_os = "linux")]
use rustix::process::{
    Pid, PidfdFlags, Signal, WaitId, WaitIdOptions, getpid, pidfd_open, pidfd_send_signal,
    set_child_subreaper, waitid,
};

#[cfg(target_os = "linux")]
pub(super) const SUBREAPER_TOKEN_ENV: &str = "TURTLES_SUBREAPER_TOKEN";
#[cfg(any(target_os = "linux", test))]
const SUBREAPER_TOKEN_KEY_EQ: &[u8] = b"TURTLES_SUBREAPER_TOKEN=";
#[cfg(target_os = "linux")]
const MAX_PROC_STAT_BYTES: u64 = 16 * 1024;
#[cfg(target_os = "linux")]
const MAX_PROC_ENVIRON_BYTES: u64 = 1024 * 1024;
#[cfg(target_os = "linux")]
const POST_WAIT_DRAIN_ROUNDS: usize = 5;
#[cfg(target_os = "linux")]
const POST_WAIT_DRAIN_SLEEP: Duration = Duration::from_millis(50);
#[cfg(target_os = "linux")]
const PIDFD_REAP_ROUNDS: usize = 10;
#[cfg(target_os = "linux")]
const PIDFD_REAP_SLEEP: Duration = Duration::from_millis(5);

/// Closed-enum outcome of Linux `PR_SET_CHILD_SUBREAPER` detached-tree teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubreaperTeardownStatus {
    Disabled,
    Idle,
    Reaped,
    Unavailable,
}

impl SubreaperTeardownStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Idle => "idle",
            Self::Reaped => "reaped",
            Self::Unavailable => "unavailable",
        }
    }
}

#[cfg(target_os = "linux")]
static SUBREAPER_ARMED: OnceLock<bool> = OnceLock::new();
#[cfg(target_os = "linux")]
static TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);
#[cfg(target_os = "linux")]
static ACTIVE_DIRECT_CHILDREN: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());
#[cfg(target_os = "linux")]
static ACTIVE_INVOCATION_TOKENS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// RAII token pre-registered in `ACTIVE_INVOCATION_TOKENS` before child `spawn()`
/// so concurrent prefix sweeps never steal a reparented descendant during the
/// `[spawn() .. SubreaperInvocationGuard::register()]` window or before teardown completes.
pub(super) struct InvocationToken {
    #[cfg(target_os = "linux")]
    value: Option<String>,
}

impl InvocationToken {
    #[cfg(target_os = "linux")]
    fn take(&mut self) -> Option<String> {
        self.value.take()
    }
}

#[cfg(target_os = "linux")]
impl Deref for InvocationToken {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.value.as_deref().unwrap_or("")
    }
}

#[cfg(target_os = "linux")]
impl AsRef<OsStr> for InvocationToken {
    fn as_ref(&self) -> &OsStr {
        OsStr::new(&**self)
    }
}

#[cfg(target_os = "linux")]
impl Drop for InvocationToken {
    fn drop(&mut self) {
        if let Some(token) = self.value.take() {
            unregister_token(&token);
        }
    }
}

#[cfg(target_os = "linux")]
fn unregister_token(token: &str) {
    let mut active = ACTIVE_INVOCATION_TOKENS
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    active.remove(token);
}

/// Extracts `(ppid, starttime_ticks)` from a Linux `/proc/<pid>/stat` line.
/// Handles process `comm` names containing spaces or nested parentheses by
/// locating the last `')'` delimiter before field 3 (`state`).
#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat_ppid_and_starttime(stat: &str) -> Option<(u32, u64)> {
    let close = stat.rfind(')')?;
    let tail = stat.get(close + 1..)?;
    let mut fields = tail.split_ascii_whitespace();
    let ppid = fields.nth(1)?.parse::<u32>().ok()?;
    let starttime = fields.nth(17)?.parse::<u64>().ok()?;
    Some((ppid, starttime))
}

/// Checks whether a NUL-delimited `/proc/<pid>/environ` buffer carries an exact
/// `TURTLES_SUBREAPER_TOKEN=<expected_value>` entry.
#[cfg(any(target_os = "linux", test))]
fn environ_has_exact_token(environ: &[u8], expected_value: &str) -> bool {
    let expected = expected_value.as_bytes();
    for entry in environ.split(|&b| b == 0) {
        if let Some(rest) = entry.strip_prefix(SUBREAPER_TOKEN_KEY_EQ)
            && rest == expected
        {
            return true;
        }
    }
    false
}

/// Checks whether a NUL-delimited `/proc/<pid>/environ` buffer carries a
/// `TURTLES_SUBREAPER_TOKEN=<owner_pid>-<digits>` entry belonging to this runner
/// that is not currently owned by any live invocation in `active_tokens`.
#[cfg(any(target_os = "linux", test))]
fn environ_has_unowned_token_prefix(
    environ: &[u8],
    owner_prefix: &str,
    active_tokens: &std::collections::BTreeSet<String>,
) -> bool {
    let prefix = owner_prefix.as_bytes();
    for entry in environ.split(|&b| b == 0) {
        if let Some(rest) = entry.strip_prefix(SUBREAPER_TOKEN_KEY_EQ)
            && let Some(seq) = rest.strip_prefix(prefix)
            && !seq.is_empty()
            && seq.iter().all(u8::is_ascii_digit)
        {
            let Ok(value) = std::str::from_utf8(rest) else {
                continue;
            };
            if !active_tokens.contains(value) {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcEntry {
    pid: u32,
    ppid: u32,
    starttime: u64,
}

#[cfg(target_os = "linux")]
fn ensure_subreaper_armed() -> bool {
    *SUBREAPER_ARMED.get_or_init(|| set_child_subreaper(Some(getpid())).is_ok())
}

#[cfg(target_os = "linux")]
pub(super) fn prepare_invocation_token() -> Option<InvocationToken> {
    if !ensure_subreaper_armed() {
        return None;
    }
    let seq = TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let token = format!("{}-{seq}", std::process::id());
    let mut active = ACTIVE_INVOCATION_TOKENS
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    active.insert(token.clone());
    drop(active);
    Some(InvocationToken { value: Some(token) })
}

#[cfg(not(target_os = "linux"))]
pub(super) fn prepare_invocation_token() -> Option<InvocationToken> {
    None
}

#[cfg(target_os = "linux")]
fn read_bounded_bytes(path: &str, max_bytes: u64) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    let _ = file.take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(buf)
}

#[cfg(target_os = "linux")]
fn read_proc_stat(pid: u32) -> Option<(u32, u64)> {
    let path = format!("/proc/{pid}/stat");
    let bytes = read_bounded_bytes(&path, MAX_PROC_STAT_BYTES)?;
    let text = std::str::from_utf8(&bytes).ok()?;
    parse_proc_stat_ppid_and_starttime(text)
}

#[cfg(target_os = "linux")]
fn read_proc_environ_matches(
    pid: u32,
    token_or_prefix: &str,
    prefix_only: bool,
    active_tokens: &BTreeSet<String>,
) -> bool {
    let path = format!("/proc/{pid}/environ");
    let Some(bytes) = read_bounded_bytes(&path, MAX_PROC_ENVIRON_BYTES) else {
        return false;
    };
    if prefix_only {
        environ_has_unowned_token_prefix(&bytes, token_or_prefix, active_tokens)
    } else {
        environ_has_exact_token(&bytes, token_or_prefix)
    }
}

#[cfg(target_os = "linux")]
fn scan_proc_table() -> Vec<ProcEntry> {
    let Ok(dir) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for item in dir.flatten() {
        let name = item.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        if let Some((ppid, starttime)) = read_proc_stat(pid) {
            entries.push(ProcEntry {
                pid,
                ppid,
                starttime,
            });
        }
    }
    entries
}

#[cfg(target_os = "linux")]
fn collect_descendants(
    entries: &[ProcEntry],
    initial_roots: &[(u32, u64)],
    self_pid: u32,
    exclude_direct_pid: Option<u32>,
    token_or_prefix: &str,
    prefix_only: bool,
) -> Vec<(u32, u64)> {
    let active = ACTIVE_DIRECT_CHILDREN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    // Snapshot strictly after `scan_proc_table()` so any child present in `entries`
    // that was spawned by an active invocation already has its token registered.
    let active_tokens = ACTIVE_INVOCATION_TOKENS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();

    let mut queue: Vec<u32> = Vec::new();
    let mut seen: BTreeSet<u32> = BTreeSet::new();
    let mut targets: Vec<(u32, u64)> = Vec::new();

    for &(root_pid, _root_start) in initial_roots {
        if seen.insert(root_pid) {
            queue.push(root_pid);
        }
    }

    for entry in entries {
        if entry.ppid == self_pid
            && Some(entry.pid) != exclude_direct_pid
            && !active.contains(&entry.pid)
            && read_proc_environ_matches(entry.pid, token_or_prefix, prefix_only, &active_tokens)
            && seen.insert(entry.pid)
        {
            queue.push(entry.pid);
            targets.push((entry.pid, entry.starttime));
        }
    }

    let mut cursor = 0;
    while cursor < queue.len() {
        let parent_pid = queue[cursor];
        cursor += 1;
        for entry in entries {
            if entry.ppid == parent_pid
                && entry.pid != self_pid
                && Some(entry.pid) != exclude_direct_pid
                && !active.contains(&entry.pid)
                && seen.insert(entry.pid)
            {
                queue.push(entry.pid);
                targets.push((entry.pid, entry.starttime));
            }
        }
    }

    targets
}

#[cfg(target_os = "linux")]
fn open_verified_pidfd(pid: u32, expected_starttime: u64) -> Option<OwnedFd> {
    let raw_pid = i32::try_from(pid).ok()?;
    let rustix_pid = Pid::from_raw(raw_pid)?;
    let pidfd = pidfd_open(rustix_pid, PidfdFlags::empty()).ok()?;
    let (_, actual_starttime) = read_proc_stat(pid)?;
    if actual_starttime != expected_starttime {
        return None;
    }
    Some(pidfd)
}

#[cfg(target_os = "linux")]
fn kill_and_reap_candidates(candidates: &[(u32, u64)]) -> bool {
    if candidates.is_empty() {
        return false;
    }
    let mut pending_reap: Vec<OwnedFd> = Vec::with_capacity(candidates.len());
    let mut signaled_any = false;
    for &(pid, expected_starttime) in candidates {
        let Some(pidfd) = open_verified_pidfd(pid, expected_starttime) else {
            continue;
        };
        match pidfd_send_signal(&pidfd, Signal::KILL) {
            Ok(()) => signaled_any = true,
            Err(Errno::SRCH) => {}
            Err(_) => continue,
        }
        pending_reap.push(pidfd);
    }

    let mut reaped_any = false;
    for round in 0..PIDFD_REAP_ROUNDS {
        if pending_reap.is_empty() {
            break;
        }
        let mut still_pending: Vec<OwnedFd> = Vec::new();
        for pidfd in pending_reap {
            match waitid(
                WaitId::PidFd(pidfd.as_fd()),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
            ) {
                Ok(Some(_)) => reaped_any = true,
                Ok(None) => still_pending.push(pidfd),
                Err(Errno::INTR) => still_pending.push(pidfd),
                Err(_) => {}
            }
        }
        pending_reap = still_pending;
        if !pending_reap.is_empty() && round + 1 < PIDFD_REAP_ROUNDS {
            thread::sleep(PIDFD_REAP_SLEEP);
        }
    }

    signaled_any || reaped_any
}

#[cfg(target_os = "linux")]
fn drain_reparented_for_key(token_or_prefix: &str, prefix_only: bool) -> bool {
    let self_pid = std::process::id();
    let mut acted = false;
    for round in 0..POST_WAIT_DRAIN_ROUNDS {
        let entries = scan_proc_table();
        let candidates =
            collect_descendants(&entries, &[], self_pid, None, token_or_prefix, prefix_only);
        if candidates.is_empty() {
            break;
        }
        if kill_and_reap_candidates(&candidates) {
            acted = true;
        }
        if round + 1 < POST_WAIT_DRAIN_ROUNDS {
            thread::sleep(POST_WAIT_DRAIN_SLEEP);
        }
    }
    acted
}

/// Per-invocation guard tracking a direct child PID so sibling workers never
/// steal or signal each other's active child processes during subreaper sweeps.
pub(super) struct SubreaperInvocationGuard {
    #[cfg(target_os = "linux")]
    child_pid: Option<u32>,
    #[cfg(target_os = "linux")]
    child_starttime: Option<u64>,
    #[cfg(target_os = "linux")]
    token: Option<String>,
}

impl SubreaperInvocationGuard {
    #[cfg(target_os = "linux")]
    pub(super) fn register(child_pid: u32, token: Option<InvocationToken>) -> Self {
        let raw_token = token.and_then(|mut t| t.take());
        let (child_pid, child_starttime) = if raw_token.is_some() {
            let mut active = ACTIVE_DIRECT_CHILDREN
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            active.insert(child_pid);
            let start = read_proc_stat(child_pid).map(|(_, st)| st);
            (Some(child_pid), start)
        } else {
            (None, None)
        };
        Self {
            child_pid,
            child_starttime,
            token: raw_token,
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn register(_child_pid: u32, _token: Option<InvocationToken>) -> Self {
        Self {}
    }

    /// Scans `/proc` before `child.kill()` and kills any detached descendants
    /// rooted at `child_pid` or already reparented with this invocation's token.
    #[cfg(target_os = "linux")]
    pub(super) fn capture_and_kill_pre_kill(&self) -> bool {
        let Some(token) = self.token.as_deref() else {
            return false;
        };
        let self_pid = std::process::id();
        let entries = scan_proc_table();
        let roots: Vec<(u32, u64)> = match (self.child_pid, self.child_starttime) {
            (Some(pid), Some(start)) => vec![(pid, start)],
            _ => Vec::new(),
        };
        let candidates =
            collect_descendants(&entries, &roots, self_pid, self.child_pid, token, false);
        kill_and_reap_candidates(&candidates)
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn capture_and_kill_pre_kill(&self) -> bool {
        false
    }

    /// Releases the direct child registration after `child.wait()` and runs a
    /// bounded drain loop for any descendants reparented during child exit.
    /// The token stays registered until the exact-token drain finishes so
    /// concurrent prefix sweeps cannot steal this invocation's descendants.
    #[cfg(target_os = "linux")]
    pub(super) fn finish_forced_teardown(
        &mut self,
        pre_kill_acted: bool,
    ) -> SubreaperTeardownStatus {
        self.unregister_child();
        let Some(token) = self.token.take() else {
            return if ensure_subreaper_armed() {
                SubreaperTeardownStatus::Idle
            } else {
                SubreaperTeardownStatus::Unavailable
            };
        };
        let drained = drain_reparented_for_key(&token, false);
        unregister_token(&token);
        if pre_kill_acted || drained {
            SubreaperTeardownStatus::Reaped
        } else {
            SubreaperTeardownStatus::Idle
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn finish_forced_teardown(
        &mut self,
        _pre_kill_acted: bool,
    ) -> SubreaperTeardownStatus {
        SubreaperTeardownStatus::Disabled
    }

    /// Scans for reparented token-matched descendants when stdout/stderr pipes
    /// stayed open after the direct child exited normally.
    /// The token stays registered until the exact-token drain finishes so
    /// concurrent prefix sweeps cannot steal this invocation's descendants.
    #[cfg(target_os = "linux")]
    pub(super) fn teardown_after_exit(&mut self) -> SubreaperTeardownStatus {
        self.unregister_child();
        let Some(token) = self.token.take() else {
            return if ensure_subreaper_armed() {
                SubreaperTeardownStatus::Idle
            } else {
                SubreaperTeardownStatus::Unavailable
            };
        };
        let drained = drain_reparented_for_key(&token, false);
        unregister_token(&token);
        if drained {
            SubreaperTeardownStatus::Reaped
        } else {
            SubreaperTeardownStatus::Idle
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn teardown_after_exit(&mut self) -> SubreaperTeardownStatus {
        SubreaperTeardownStatus::Disabled
    }

    /// Fast normal-exit cleanup performing zero `/proc` scans.
    #[cfg(target_os = "linux")]
    pub(super) fn finish_normal_exit(&mut self) {
        self.unregister_child();
        if let Some(token) = self.token.take() {
            unregister_token(&token);
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn finish_normal_exit(&mut self) {}

    #[cfg(target_os = "linux")]
    fn unregister_child(&mut self) {
        if let Some(pid) = self.child_pid.take() {
            let mut active = ACTIVE_DIRECT_CHILDREN
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            active.remove(&pid);
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for SubreaperInvocationGuard {
    fn drop(&mut self) {
        self.unregister_child();
        if let Some(token) = self.token.take() {
            unregister_token(&token);
        }
    }
}

/// Reaps any detached subreaper descendants owned by this runner process whose
/// environment carries `TURTLES_SUBREAPER_TOKEN=<self_pid>-<seq>` and that are
/// not currently registered as active direct children of a live worker thread.
#[cfg(target_os = "linux")]
pub fn reap_owned_subreaper_descendants() -> SubreaperTeardownStatus {
    if !ensure_subreaper_armed() {
        return SubreaperTeardownStatus::Unavailable;
    }
    let prefix = format!("{}-", std::process::id());
    if drain_reparented_for_key(&prefix, true) {
        SubreaperTeardownStatus::Reaped
    } else {
        SubreaperTeardownStatus::Idle
    }
}

#[cfg(not(target_os = "linux"))]
pub fn reap_owned_subreaper_descendants() -> SubreaperTeardownStatus {
    SubreaperTeardownStatus::Disabled
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        SubreaperTeardownStatus, environ_has_exact_token, environ_has_unowned_token_prefix,
        parse_proc_stat_ppid_and_starttime, reap_owned_subreaper_descendants,
    };

    #[test]
    fn subreaper_status_labels_match_closed_enum() {
        assert_eq!(SubreaperTeardownStatus::Disabled.as_str(), "disabled");
        assert_eq!(SubreaperTeardownStatus::Idle.as_str(), "idle");
        assert_eq!(SubreaperTeardownStatus::Reaped.as_str(), "reaped");
        assert_eq!(SubreaperTeardownStatus::Unavailable.as_str(), "unavailable");
    }

    #[test]
    fn parse_proc_stat_handles_spaces_and_parentheses_in_comm() {
        // Fields: 1=pid 2=(comm) 3=state 4=ppid 5..=21=(17 ints) 22=starttime
        let stat = "4242 (my weird (child) proc) S 1001 4242 4242 0 -1 4194304 100 0 0 0 10 20 0 0 20 0 1 0 987654 12345 678\n";
        assert_eq!(
            parse_proc_stat_ppid_and_starttime(stat),
            Some((1001, 987654))
        );
        assert_eq!(parse_proc_stat_ppid_and_starttime("invalid"), None);
        assert_eq!(parse_proc_stat_ppid_and_starttime("1 (a) S 2 3"), None);
    }

    #[test]
    fn environ_token_matching_rejects_prefix_collisions() {
        let empty = BTreeSet::new();
        let env = b"PATH=/bin\0TURTLES_SUBREAPER_TOKEN=100-10\0HOME=/root\0";
        assert!(environ_has_exact_token(env, "100-10"));
        assert!(!environ_has_exact_token(env, "100-1"));
        assert!(!environ_has_exact_token(env, "100-100"));
        assert!(environ_has_unowned_token_prefix(env, "100-", &empty));
        assert!(!environ_has_unowned_token_prefix(env, "10-", &empty));
        assert!(!environ_has_unowned_token_prefix(env, "1000-", &empty));

        let bad_env = b"TURTLES_SUBREAPER_TOKEN=100-abc\0";
        assert!(!environ_has_unowned_token_prefix(bad_env, "100-", &empty));
    }

    #[test]
    fn environ_has_unowned_token_prefix_skips_active_tokens_and_matches_unowned() {
        let mut active = BTreeSet::new();
        active.insert("100-10".to_owned());
        active.insert("100-20".to_owned());

        let owned_env = b"PATH=/bin\0TURTLES_SUBREAPER_TOKEN=100-10\0";
        assert!(!environ_has_unowned_token_prefix(
            owned_env, "100-", &active
        ));

        let unowned_sibling_env = b"TURTLES_SUBREAPER_TOKEN=100-11\0";
        assert!(environ_has_unowned_token_prefix(
            unowned_sibling_env,
            "100-",
            &active
        ));

        let prefix_subset_env = b"TURTLES_SUBREAPER_TOKEN=100-1\0";
        assert!(environ_has_unowned_token_prefix(
            prefix_subset_env,
            "100-",
            &active
        ));

        let non_utf8_env = b"TURTLES_SUBREAPER_TOKEN=100-\xff\0";
        assert!(!environ_has_unowned_token_prefix(
            non_utf8_env,
            "100-",
            &active
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_proc_self_stat_and_idle_reap_work() {
        let raw = std::fs::read_to_string("/proc/self/stat").expect("read /proc/self/stat");
        let (ppid, starttime) =
            parse_proc_stat_ppid_and_starttime(&raw).expect("parse /proc/self/stat");
        assert_eq!(ppid, std::os::unix::process::parent_id());
        assert!(starttime > 0);
        assert!(super::open_verified_pidfd(std::process::id(), starttime).is_some());
        assert!(
            super::open_verified_pidfd(std::process::id(), starttime.wrapping_add(1)).is_none()
        );

        let status = reap_owned_subreaper_descendants();
        assert!(matches!(
            status,
            SubreaperTeardownStatus::Idle | SubreaperTeardownStatus::Unavailable
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_setsid_detached_child_is_killed_and_reaped_without_touching_sibling() {
        use std::ffi::OsStr;
        use std::fs::OpenOptions;
        use std::path::Path;
        use std::process::Stdio;
        use std::thread;
        use std::time::{Duration, Instant};

        use process_wrap::std::CommandWrap;

        struct SiblingCleanup {
            child: Box<dyn process_wrap::std::ChildWrapper>,
            _guard: super::SubreaperInvocationGuard,
        }

        impl Drop for SiblingCleanup {
            fn drop(&mut self) {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("detached.lock");
        let ready_path = dir.path().join("detached.ready");
        let token = super::prepare_invocation_token().expect("arm subreaper on Linux");

        let sibling = CommandWrap::with_new("sleep", |cmd| {
            cmd.arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
        })
        .spawn()
        .expect("spawn sibling");
        let sibling_guard = super::SubreaperInvocationGuard::register(sibling.id(), None);
        let mut sibling_cleanup = SiblingCleanup {
            child: sibling,
            _guard: sibling_guard,
        };

        let script = format!(
            "python3 -c \"import fcntl, os, time; os.setsid(); f = open(r'{}', 'w'); fcntl.flock(f, fcntl.LOCK_EX); open(r'{}', 'w').write('ok'); time.sleep(30)\" &",
            lock_path.display(),
            ready_path.display(),
        );
        let mut child = CommandWrap::with_new("sh", |cmd| {
            cmd.args(["-c", &script])
                .env(super::SUBREAPER_TOKEN_ENV, AsRef::<OsStr>::as_ref(&token))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
        })
        .spawn()
        .expect("spawn setsid launcher");
        let mut guard = super::SubreaperInvocationGuard::register(child.id(), Some(token));
        let _ = child.wait();

        let deadline = Instant::now() + Duration::from_secs(10);
        while !Path::new(&ready_path).exists() {
            assert!(
                Instant::now() < deadline,
                "detached child never acquired lock"
            );
            thread::sleep(Duration::from_millis(10));
        }

        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open detached lock");
        assert!(probe.try_lock().is_err(), "detached child must hold lock");
        drop(probe);

        assert_eq!(guard.teardown_after_exit(), SubreaperTeardownStatus::Reaped);

        let after = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("reopen detached lock");
        after
            .try_lock()
            .expect("detached setsid child must release lock after subreaper reap");

        assert!(
            sibling_cleanup
                .child
                .try_wait()
                .expect("poll sibling")
                .is_none(),
            "live sibling worker process must remain untouched"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_concurrent_reap_does_not_steal_active_invocation_detached_child() {
        use std::ffi::OsStr;
        use std::fs::OpenOptions;
        use std::path::Path;
        use std::process::Stdio;
        use std::thread;
        use std::time::{Duration, Instant};

        use process_wrap::std::CommandWrap;

        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("concurrent.lock");
        let ready_path = dir.path().join("concurrent.ready");
        let token = super::prepare_invocation_token().expect("arm subreaper on Linux");
        let token_value = token.to_owned();

        let script = format!(
            "python3 -c \"import fcntl, os, time; os.setsid(); f = open(r'{}', 'w'); fcntl.flock(f, fcntl.LOCK_EX); open(r'{}', 'w').write('ok'); time.sleep(30)\" &",
            lock_path.display(),
            ready_path.display(),
        );
        let mut child = CommandWrap::with_new("sh", |cmd| {
            cmd.args(["-c", &script])
                .env(super::SUBREAPER_TOKEN_ENV, AsRef::<OsStr>::as_ref(&token))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
        })
        .spawn()
        .expect("spawn setsid launcher");
        let mut guard = super::SubreaperInvocationGuard::register(child.id(), Some(token));
        let _ = child.wait();

        let deadline = Instant::now() + Duration::from_secs(10);
        while !Path::new(&ready_path).exists() {
            assert!(
                Instant::now() < deadline,
                "detached child never acquired lock"
            );
            thread::sleep(Duration::from_millis(10));
        }

        // Verify token remains registered before spawning concurrent sweepers.
        assert!(
            super::ACTIVE_INVOCATION_TOKENS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&token_value)
        );

        let handles: Vec<_> = (0..4)
            .map(|_| {
                thread::spawn(|| {
                    for _ in 0..4 {
                        let _ = reap_owned_subreaper_descendants();
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("sweeper thread panicked");
        }

        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open concurrent lock");
        assert!(
            probe.try_lock().is_err(),
            "concurrent reap_owned_subreaper_descendants must not steal an active invocation's detached child"
        );
        drop(probe);

        assert_eq!(guard.teardown_after_exit(), SubreaperTeardownStatus::Reaped);
        assert!(
            !super::ACTIVE_INVOCATION_TOKENS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&token_value),
            "token must be unregistered after teardown_after_exit completes"
        );

        let after = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("reopen concurrent lock");
        after
            .try_lock()
            .expect("detached child must release lock after guard teardown");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_stub_is_disabled() {
        assert_eq!(
            reap_owned_subreaper_descendants(),
            SubreaperTeardownStatus::Disabled
        );
    }
}
