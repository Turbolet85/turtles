#![forbid(unsafe_code)]

mod config;

#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};
use std::env::VarError;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path};
#[cfg(not(loom))]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::atomic::{AtomicU32, Ordering as StdOrdering};
use std::sync::{Mutex, OnceLock};

pub const MAX_WORKSPACE_MUTANT_SITES: u32 = 1_000_000;
pub const MAX_MUTANT_ID: u32 = config::MAX_MUTANT_ID;
pub const REACH_BITSET_WORDS: usize = config::WORDS;
pub const MUTANT_ID_ENV: &str = "TURTLES_MUTANT_ID";
pub const REACH_OUT_ENV: &str = "TURTLES_REACH_OUT";
pub const DIVERGENCE_OUT_ENV: &str = "TURTLES_DIVERGENCE_OUT";
pub const REACH_RUNNER_PID_ENV: &str = "TURTLES_REACH_RUNNER_PID";
pub const REACH_TEST_EXE_ENV: &str = "TURTLES_REACH_TEST_EXE";
#[cfg(unix)]
const FORKED_CHILD_SENTINEL_PID: u32 = u32::MAX;

const _: () = {
    assert!(config::MAX_MUTANT_ID <= MAX_WORKSPACE_MUTANT_SITES);
    assert!(config::WORDS == (config::MAX_MUTANT_ID as usize / 64) + 1);
    #[cfg(not(loom))]
    assert!(config::WORDS * std::mem::size_of::<AtomicU64>() <= 125 * 1024);
    #[cfg(not(loom))]
    assert!(config::WORDS * std::mem::size_of::<AtomicU64>() * 2 <= 250 * 1024);
};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
    ))
))]
compile_error!("Unsupported Unix target architecture for std-only O_NOFOLLOW");

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

static ROOT_PID: AtomicU32 = AtomicU32::new(0);
static ACTIVE_MUTANT: OnceLock<u32> = OnceLock::new();
#[cfg(not(loom))]
static REACH_BITSET: ReachBitset<{ config::WORDS }> = ReachBitset::new();
static REACH_PATH: OnceLock<Option<String>> = OnceLock::new();
static REACH_WRITE_LOCK: Mutex<()> = Mutex::new(());
#[cfg(not(loom))]
static DIVERGENCE_BITSET: ReachBitset<{ config::WORDS }> = ReachBitset::new();
#[cfg(not(loom))]
static DIVERGENCE_PATH: OnceLock<Option<String>> = OnceLock::new();
#[cfg(not(loom))]
static DIVERGENCE_WRITE_LOCK: Mutex<()> = Mutex::new(());
#[cfg(not(loom))]
static IPC_CONFINED_DENIED: AtomicBool = AtomicBool::new(false);
#[cfg(all(test, not(loom)))]
static FORK_CHECK_CALLS: AtomicU64 = AtomicU64::new(0);

#[cfg(all(test, loom))]
struct LoomDivergenceSink {
    bitset: loom::sync::Arc<ReachBitset<2>>,
    winners_id_7: loom::sync::Arc<loom::sync::atomic::AtomicUsize>,
    winners_id_8: loom::sync::Arc<loom::sync::atomic::AtomicUsize>,
}

#[cfg(all(test, loom))]
std::thread_local! {
    static LOOM_DIVERGENCE_SINK: std::cell::RefCell<Option<LoomDivergenceSink>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, loom))]
fn loom_record_divergence_hook(id: u32) {
    let sink = LOOM_DIVERGENCE_SINK.with(|slot| {
        slot.borrow().as_ref().map(|s| {
            (
                loom::sync::Arc::clone(&s.bitset),
                loom::sync::Arc::clone(&s.winners_id_7),
                loom::sync::Arc::clone(&s.winners_id_8),
            )
        })
    });
    if let Some((bitset, winners_id_7, winners_id_8)) = sink
        && !bitset.is_reached(id)
        && bitset.mark_reached(id)
    {
        if id == 7 {
            winners_id_7.fetch_add(1, loom::sync::atomic::Ordering::AcqRel);
        } else if id == 8 {
            winners_id_8.fetch_add(1, loom::sync::atomic::Ordering::AcqRel);
        }
    }
}

pub struct ReachBitset<const N: usize> {
    words: [AtomicU64; N],
}

impl<const N: usize> ReachBitset<N> {
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            words: [const { AtomicU64::new(0) }; N],
        }
    }

    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            words: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    pub fn is_reached(&self, id: u32) -> bool {
        if id == 0 || id > config::MAX_MUTANT_ID {
            return false;
        }
        let idx = (id as usize) / 64;
        if idx >= N {
            return false;
        }
        let mask = 1u64 << ((id as usize) % 64);
        (self.words[idx].load(Ordering::Relaxed) & mask) != 0
    }

    pub fn mark_reached(&self, id: u32) -> bool {
        if id == 0 || id > config::MAX_MUTANT_ID {
            return false;
        }
        let idx = (id as usize) / 64;
        if idx >= N {
            return false;
        }
        let mask = 1u64 << ((id as usize) % 64);
        if (self.words[idx].load(Ordering::Relaxed) & mask) != 0 {
            return false;
        }
        let prev = self.words[idx].fetch_or(mask, Ordering::AcqRel);
        (prev & mask) == 0
    }
}

impl<const N: usize> Default for ReachBitset<N> {
    fn default() -> Self {
        Self::new()
    }
}

pub fn parse_mutant_id(raw: Option<&str>) -> Result<u32, &'static str> {
    let Some(value) = raw else {
        return Ok(0);
    };

    if value.is_empty() {
        return Err("invalid TURTLES_MUTANT_ID: empty value");
    }

    if value == "0" {
        return Ok(0);
    }

    if value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid TURTLES_MUTANT_ID: expected canonical base-10 integer");
    }

    let Ok(parsed) = value.parse::<u32>() else {
        return Err("invalid TURTLES_MUTANT_ID: integer overflow");
    };

    if parsed > config::MAX_MUTANT_ID {
        return Err("invalid TURTLES_MUTANT_ID: exceeds MAX_MUTANT_ID");
    }

    Ok(parsed)
}

fn parse_runner_pid(raw: &str) -> Option<u32> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>().ok()
}

fn is_non_root_child_binary() -> bool {
    let raw_pid = match std::env::var(REACH_RUNNER_PID_ENV) {
        Ok(raw) => raw,
        Err(_) => return false,
    };
    let Some(runner_pid) = parse_runner_pid(&raw_pid) else {
        return false;
    };
    #[cfg(unix)]
    if std::os::unix::process::parent_id() != runner_pid {
        return true;
    }
    #[cfg(not(unix))]
    let _ = runner_pid;
    if let Some(expected_exe) = std::env::var_os(REACH_TEST_EXE_ENV)
        && !expected_exe.is_empty()
        && let Some(arg0) = std::env::args_os().next()
        && arg0 != expected_exe
    {
        return true;
    }
    false
}

fn ensure_root_pid_in(slot: &AtomicU32, current_pid: u32) -> u32 {
    let existing = slot.load(StdOrdering::Acquire);
    if existing != 0 {
        return existing;
    }
    match slot.compare_exchange(0, current_pid, StdOrdering::AcqRel, StdOrdering::Acquire) {
        Ok(_) => current_pid,
        Err(actual) => actual,
    }
}

#[cfg(unix)]
fn is_cold_forked_child_process() -> bool {
    let Some(runner_pid) = std::env::var(REACH_RUNNER_PID_ENV)
        .ok()
        .and_then(|raw| parse_runner_pid(&raw))
    else {
        return false;
    };
    if std::os::unix::process::parent_id() == runner_pid {
        return false;
    }
    let Some(expected_exe) = std::env::var_os(REACH_TEST_EXE_ENV) else {
        return false;
    };
    let Some(current_arg0) = std::env::args_os().next() else {
        return false;
    };
    if current_arg0 == expected_exe {
        let _ = ROOT_PID.compare_exchange(
            0,
            FORKED_CHILD_SENTINEL_PID,
            StdOrdering::AcqRel,
            StdOrdering::Acquire,
        );
        return true;
    }
    false
}

#[cfg(not(unix))]
fn is_cold_forked_child_process() -> bool {
    false
}

#[cfg(all(test, not(loom)))]
fn note_fork_check_call() {
    FORK_CHECK_CALLS.fetch_add(1, Ordering::Relaxed);
}

#[cfg(not(all(test, not(loom))))]
#[inline(always)]
fn note_fork_check_call() {}

fn is_forked_child_process() -> bool {
    note_fork_check_call();
    let current_pid = std::process::id();
    let existing = ROOT_PID.load(StdOrdering::Acquire);
    if existing != 0 {
        return existing != current_pid;
    }
    if is_cold_forked_child_process() {
        return true;
    }
    ensure_root_pid_in(&ROOT_PID, current_pid) != current_pid
}

pub fn active_mutant() -> u32 {
    *ACTIVE_MUTANT.get_or_init(|| {
        let _ = is_forked_child_process();
        match std::env::var(MUTANT_ID_ENV) {
            Ok(raw) => match parse_mutant_id(Some(&raw)) {
                Ok(id) => id,
                Err(msg) => fail_closed(msg),
            },
            Err(VarError::NotPresent) => 0,
            Err(VarError::NotUnicode(_)) => {
                fail_closed("invalid TURTLES_MUTANT_ID: non-UTF-8 environment value")
            }
        }
    })
}

#[inline]
pub fn record_and_is_not_active(id: u32) -> bool {
    let active = active_mutant();
    if active == 0 {
        record_reach(id);
        return true;
    }
    active != id
}

pub fn record_reach(id: u32) {
    if active_mutant() != 0 {
        return;
    }

    if id == 0 || id > config::MAX_MUTANT_ID {
        return;
    }

    #[cfg(not(loom))]
    if REACH_BITSET.is_reached(id) {
        return;
    }

    #[cfg(not(loom))]
    if IPC_CONFINED_DENIED.load(StdOrdering::Acquire) {
        return;
    }

    // Without a reach file no site is ever marked, so each pass would repeat the fork check.
    #[cfg(not(loom))]
    if matches!(REACH_PATH.get(), Some(None)) {
        return;
    }

    if is_forked_child_process() {
        return;
    }

    // Initialize and validate the baseline reach path before setting the bitset bit
    // so an invalid TURTLES_REACH_OUT fails closed immediately without retaining an FD.
    let reach_path = REACH_PATH.get_or_init(|| match std::env::var(REACH_OUT_ENV) {
        Ok(raw) => match open_confined_reach_sink(&raw) {
            Ok(file) => {
                drop(file);
                Some(raw)
            }
            Err(IpcOpenError::PermissionDenied(_)) if is_non_root_child_binary() => {
                #[cfg(not(loom))]
                IPC_CONFINED_DENIED.store(true, StdOrdering::Release);
                None
            }
            Err(IpcOpenError::PermissionDenied(msg)) | Err(IpcOpenError::Fatal(msg)) => {
                fail_closed(msg)
            }
        },
        Err(VarError::NotPresent) => None,
        Err(VarError::NotUnicode(_)) => {
            fail_closed("invalid TURTLES_REACH_OUT: non-UTF-8 environment value")
        }
    });

    let Some(path) = reach_path.as_deref() else {
        return;
    };

    #[cfg(not(loom))]
    if !REACH_BITSET.mark_reached(id) {
        return;
    }

    let mut buf = [0u8; 16];
    let line = format_u32_line(id, &mut buf);
    let _guard = match REACH_WRITE_LOCK.lock() {
        Ok(guard) => guard,
        Err(_) => fail_closed("reach sink mutex poisoned"),
    };
    let mut file = match open_confined_reach_sink(path) {
        Ok(file) => file,
        Err(IpcOpenError::PermissionDenied(_)) if is_non_root_child_binary() => {
            #[cfg(not(loom))]
            IPC_CONFINED_DENIED.store(true, StdOrdering::Release);
            return;
        }
        Err(IpcOpenError::PermissionDenied(msg)) | Err(IpcOpenError::Fatal(msg)) => {
            fail_closed(msg)
        }
    };
    if file.write_all(line).is_err() || file.flush().is_err() {
        fail_closed("failed to flush reach sink");
    }
    drop(file);
}

#[cfg(not(loom))]
fn init_divergence_path() -> Option<&'static str> {
    if IPC_CONFINED_DENIED.load(StdOrdering::Acquire) {
        return None;
    }
    DIVERGENCE_PATH
        .get_or_init(|| match std::env::var(DIVERGENCE_OUT_ENV) {
            Ok(raw) => {
                let _guard = match DIVERGENCE_WRITE_LOCK.lock() {
                    Ok(guard) => guard,
                    Err(_) => fail_closed("divergence sink mutex poisoned"),
                };
                let mut file = match open_confined_ipc_sink(&raw, IpcSinkKind::Divergence) {
                    Ok(file) => file,
                    Err(IpcOpenError::PermissionDenied(_)) if is_non_root_child_binary() => {
                        IPC_CONFINED_DENIED.store(true, StdOrdering::Release);
                        return None;
                    }
                    Err(IpcOpenError::PermissionDenied(msg)) | Err(IpcOpenError::Fatal(msg)) => {
                        fail_closed(msg)
                    }
                };
                if file.write_all(b"0\n").is_err() || file.flush().is_err() {
                    fail_closed("failed to flush divergence sink");
                }
                drop(file);
                Some(raw)
            }
            Err(VarError::NotPresent) => None,
            Err(VarError::NotUnicode(_)) => {
                fail_closed("invalid TURTLES_DIVERGENCE_OUT: non-UTF-8 environment value")
            }
        })
        .as_deref()
}

pub fn should_probe_divergence() -> bool {
    if active_mutant() != 0 {
        return false;
    }

    #[cfg(all(test, loom))]
    {
        return true;
    }

    #[cfg(not(loom))]
    {
        if IPC_CONFINED_DENIED.load(StdOrdering::Acquire) {
            return false;
        }

        if let Some(opt) = DIVERGENCE_PATH.get() {
            return opt.is_some();
        }

        if is_forked_child_process() {
            return false;
        }

        init_divergence_path().is_some()
    }

    #[cfg(all(not(test), loom))]
    {
        false
    }
}

pub fn record_divergence(id: u32) {
    if active_mutant() != 0 {
        return;
    }

    if id == 0 || id > config::MAX_MUTANT_ID {
        return;
    }

    #[cfg(all(test, loom))]
    {
        loom_record_divergence_hook(id);
        return;
    }

    #[cfg(not(loom))]
    {
        if DIVERGENCE_BITSET.is_reached(id) {
            return;
        }

        if IPC_CONFINED_DENIED.load(StdOrdering::Acquire) {
            return;
        }

        if matches!(DIVERGENCE_PATH.get(), Some(None)) {
            return;
        }

        if is_forked_child_process() {
            return;
        }

        let Some(path) = init_divergence_path() else {
            return;
        };

        if !DIVERGENCE_BITSET.mark_reached(id) {
            return;
        }

        let mut buf = [0u8; 16];
        let line = format_u32_line(id, &mut buf);
        let _guard = match DIVERGENCE_WRITE_LOCK.lock() {
            Ok(guard) => guard,
            Err(_) => fail_closed("divergence sink mutex poisoned"),
        };
        let mut file = match open_confined_ipc_sink(path, IpcSinkKind::Divergence) {
            Ok(file) => file,
            Err(IpcOpenError::PermissionDenied(_)) if is_non_root_child_binary() => {
                IPC_CONFINED_DENIED.store(true, StdOrdering::Release);
                return;
            }
            Err(IpcOpenError::PermissionDenied(msg)) | Err(IpcOpenError::Fatal(msg)) => {
                fail_closed(msg)
            }
        };
        if file.write_all(line).is_err() || file.flush().is_err() {
            fail_closed("failed to flush divergence sink");
        }
        drop(file);
    }
}

pub struct DivergenceUnwindGuard<const N: usize> {
    ids: [u32; N],
    armed: bool,
}

impl<const N: usize> DivergenceUnwindGuard<N> {
    #[inline]
    pub const fn new(ids: [u32; N]) -> Self {
        Self { ids, armed: true }
    }

    #[inline]
    pub fn disarm(mut self) {
        self.armed = false;
    }
}

impl<const N: usize> Drop for DivergenceUnwindGuard<N> {
    #[inline]
    fn drop(&mut self) {
        if self.armed {
            for id in self.ids {
                record_divergence(id);
            }
        }
    }
}

pub trait PurePrimitiveOrd: Copy {}

impl PurePrimitiveOrd for i8 {}
impl PurePrimitiveOrd for i16 {}
impl PurePrimitiveOrd for i32 {}
impl PurePrimitiveOrd for i64 {}
impl PurePrimitiveOrd for i128 {}
impl PurePrimitiveOrd for isize {}
impl PurePrimitiveOrd for u8 {}
impl PurePrimitiveOrd for u16 {}
impl PurePrimitiveOrd for u32 {}
impl PurePrimitiveOrd for u64 {}
impl PurePrimitiveOrd for u128 {}
impl PurePrimitiveOrd for usize {}
impl PurePrimitiveOrd for f32 {}
impl PurePrimitiveOrd for f64 {}
impl PurePrimitiveOrd for char {}
impl PurePrimitiveOrd for bool {}
impl<T: PurePrimitiveOrd> PurePrimitiveOrd for &T {}

#[derive(Clone, Copy)]
pub struct CompareProbe<'a, L: ?Sized, R: ?Sized>(pub &'a L, pub &'a R);

pub trait PrimitiveCompareProbe {
    fn probe_ord_arm(&self, id: u32, orig: bool, op: u8);
}

impl<L: PurePrimitiveOrd + PartialOrd<R>, R: PurePrimitiveOrd> PrimitiveCompareProbe
    for &CompareProbe<'_, L, R>
{
    #[inline]
    fn probe_ord_arm(&self, id: u32, orig: bool, op: u8) {
        let l = *self.0;
        let r = *self.1;
        let diverged = match op {
            0 => (l == r) != orig,
            1 => (l != r) != orig,
            2 => (l < r) != orig,
            3 => (l <= r) != orig,
            4 => (l > r) != orig,
            5 => (l >= r) != orig,
            _ => true,
        };
        if diverged {
            record_divergence(id);
        }
    }
}

pub trait FallbackCompareProbe {
    fn probe_ord_arm(&self, id: u32, orig: bool, op: u8);
}

impl<L: ?Sized, R: ?Sized> FallbackCompareProbe for CompareProbe<'_, L, R> {
    #[inline]
    fn probe_ord_arm(&self, id: u32, _orig: bool, _op: u8) {
        record_divergence(id);
    }
}

fn format_u32_line(id: u32, buf: &mut [u8; 16]) -> &[u8] {
    let mut pos = buf.len();
    pos -= 1;
    buf[pos] = b'\n';
    let mut n = id;
    if n == 0 {
        pos -= 1;
        buf[pos] = b'0';
    } else {
        while n > 0 {
            pos -= 1;
            buf[pos] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    &buf[pos..]
}

#[derive(Clone, Copy)]
enum IpcSinkKind {
    Reach,
    #[cfg_attr(loom, allow(dead_code))]
    Divergence,
}

impl IpcSinkKind {
    const fn err(self, reach_msg: &'static str, div_msg: &'static str) -> &'static str {
        match self {
            Self::Reach => reach_msg,
            Self::Divergence => div_msg,
        }
    }
}

fn validate_ipc_path_str(raw: &str, kind: IpcSinkKind) -> Result<&Path, &'static str> {
    if raw.is_empty() {
        return Err(kind.err(
            "invalid TURTLES_REACH_OUT: empty path",
            "invalid TURTLES_DIVERGENCE_OUT: empty path",
        ));
    }

    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || raw.chars().any(|c| (0x80..=0x9f).contains(&u32::from(c)))
    {
        return Err(kind.err(
            "invalid TURTLES_REACH_OUT: control character in path",
            "invalid TURTLES_DIVERGENCE_OUT: control character in path",
        ));
    }

    if raw.ends_with('/') || raw.ends_with('\\') {
        return Err(kind.err(
            "invalid TURTLES_REACH_OUT: path must name a regular file",
            "invalid TURTLES_DIVERGENCE_OUT: path must name a regular file",
        ));
    }

    for seg in raw.split(['/', '\\']) {
        if seg == ".." {
            return Err(kind.err(
                "invalid TURTLES_REACH_OUT: parent traversal forbidden",
                "invalid TURTLES_DIVERGENCE_OUT: parent traversal forbidden",
            ));
        }
        if seg == "." {
            return Err(kind.err(
                "invalid TURTLES_REACH_OUT: current-dir segment forbidden",
                "invalid TURTLES_DIVERGENCE_OUT: current-dir segment forbidden",
            ));
        }
    }

    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(kind.err(
            "invalid TURTLES_REACH_OUT: path must be absolute",
            "invalid TURTLES_DIVERGENCE_OUT: path must be absolute",
        ));
    }

    for component in path.components() {
        match component {
            Component::ParentDir => {
                return Err(kind.err(
                    "invalid TURTLES_REACH_OUT: parent traversal forbidden",
                    "invalid TURTLES_DIVERGENCE_OUT: parent traversal forbidden",
                ));
            }
            Component::CurDir => {
                return Err(kind.err(
                    "invalid TURTLES_REACH_OUT: current-dir segment forbidden",
                    "invalid TURTLES_DIVERGENCE_OUT: current-dir segment forbidden",
                ));
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {}
        }
    }

    if path.parent().is_none() || path.file_name().is_none() {
        return Err(kind.err(
            "invalid TURTLES_REACH_OUT: path must include parent directory and file name",
            "invalid TURTLES_DIVERGENCE_OUT: path must include parent directory and file name",
        ));
    }

    Ok(path)
}

#[cfg(all(test, not(loom)))]
fn validate_reach_path_str(raw: &str) -> Result<&Path, &'static str> {
    validate_ipc_path_str(raw, IpcSinkKind::Reach)
}

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

#[cfg(not(windows))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpcOpenError {
    PermissionDenied(&'static str),
    Fatal(&'static str),
}

fn open_confined_ipc_sink(raw: &str, kind: IpcSinkKind) -> Result<File, IpcOpenError> {
    let path = match validate_ipc_path_str(raw, kind) {
        Ok(path) => path,
        Err(msg) => return Err(IpcOpenError::Fatal(msg)),
    };
    let Some(parent) = path.parent() else {
        return Err(IpcOpenError::Fatal(kind.err(
            "invalid TURTLES_REACH_OUT: missing parent directory",
            "invalid TURTLES_DIVERGENCE_OUT: missing parent directory",
        )));
    };

    // Check immediate parent directory only (never walk OS ancestor symlinks like /var -> /private/var).
    let parent_meta = match fs::symlink_metadata(parent) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Err(IpcOpenError::PermissionDenied(kind.err(
                "invalid TURTLES_REACH_OUT: parent directory unavailable",
                "invalid TURTLES_DIVERGENCE_OUT: parent directory unavailable",
            )));
        }
        Err(_) => {
            return Err(IpcOpenError::Fatal(kind.err(
                "invalid TURTLES_REACH_OUT: parent directory unavailable",
                "invalid TURTLES_DIVERGENCE_OUT: parent directory unavailable",
            )));
        }
    };
    if is_symlink_or_reparse(&parent_meta) {
        return Err(IpcOpenError::Fatal(kind.err(
            "invalid TURTLES_REACH_OUT: parent directory is a symlink or reparse point",
            "invalid TURTLES_DIVERGENCE_OUT: parent directory is a symlink or reparse point",
        )));
    }
    if !parent_meta.file_type().is_dir() {
        return Err(IpcOpenError::Fatal(kind.err(
            "invalid TURTLES_REACH_OUT: parent path is not a directory",
            "invalid TURTLES_DIVERGENCE_OUT: parent path is not a directory",
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let parent_handle = match OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(parent)
        {
            Ok(handle) => handle,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return Err(IpcOpenError::PermissionDenied(kind.err(
                    "invalid TURTLES_REACH_OUT: parent directory open rejected",
                    "invalid TURTLES_DIVERGENCE_OUT: parent directory open rejected",
                )));
            }
            Err(_) => {
                return Err(IpcOpenError::Fatal(kind.err(
                    "invalid TURTLES_REACH_OUT: parent directory open rejected",
                    "invalid TURTLES_DIVERGENCE_OUT: parent directory open rejected",
                )));
            }
        };
        let Ok(handle_meta) = parent_handle.metadata() else {
            return Err(IpcOpenError::Fatal(kind.err(
                "invalid TURTLES_REACH_OUT: parent directory metadata unavailable",
                "invalid TURTLES_DIVERGENCE_OUT: parent directory metadata unavailable",
            )));
        };
        if is_symlink_or_reparse(&handle_meta) || !handle_meta.file_type().is_dir() {
            return Err(IpcOpenError::Fatal(kind.err(
                "invalid TURTLES_REACH_OUT: parent directory failed confinement check",
                "invalid TURTLES_DIVERGENCE_OUT: parent directory failed confinement check",
            )));
        }
        if (handle_meta.permissions().mode() & 0o777) != 0o700 {
            return Err(IpcOpenError::Fatal(kind.err(
                "invalid TURTLES_REACH_OUT: parent directory permissions must be 0700",
                "invalid TURTLES_DIVERGENCE_OUT: parent directory permissions must be 0700",
            )));
        }
    }

    let file_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Err(IpcOpenError::PermissionDenied(kind.err(
                "invalid TURTLES_REACH_OUT: reach file does not exist or is inaccessible",
                "invalid TURTLES_DIVERGENCE_OUT: divergence file does not exist or is inaccessible",
            )));
        }
        Err(_) => {
            return Err(IpcOpenError::Fatal(kind.err(
                "invalid TURTLES_REACH_OUT: reach file does not exist or is inaccessible",
                "invalid TURTLES_DIVERGENCE_OUT: divergence file does not exist or is inaccessible",
            )));
        }
    };
    if is_symlink_or_reparse(&file_meta) {
        return Err(IpcOpenError::Fatal(kind.err(
            "invalid TURTLES_REACH_OUT: reach file is a symlink or reparse point",
            "invalid TURTLES_DIVERGENCE_OUT: divergence file is a symlink or reparse point",
        )));
    }
    if !file_meta.file_type().is_file() {
        return Err(IpcOpenError::Fatal(kind.err(
            "invalid TURTLES_REACH_OUT: reach path is not a regular file",
            "invalid TURTLES_DIVERGENCE_OUT: divergence path is not a regular file",
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (file_meta.permissions().mode() & 0o777) != 0o600 {
            return Err(IpcOpenError::Fatal(kind.err(
                "invalid TURTLES_REACH_OUT: reach file permissions must be 0600",
                "invalid TURTLES_DIVERGENCE_OUT: divergence file permissions must be 0600",
            )));
        }
    }

    let mut opts = OpenOptions::new();
    opts.append(true).create(false);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Err(IpcOpenError::PermissionDenied(kind.err(
                "invalid TURTLES_REACH_OUT: confined append open failed",
                "invalid TURTLES_DIVERGENCE_OUT: confined append open failed",
            )));
        }
        Err(_) => {
            return Err(IpcOpenError::Fatal(kind.err(
                "invalid TURTLES_REACH_OUT: confined append open failed",
                "invalid TURTLES_DIVERGENCE_OUT: confined append open failed",
            )));
        }
    };
    let Ok(handle_meta) = file.metadata() else {
        return Err(IpcOpenError::Fatal(kind.err(
            "invalid TURTLES_REACH_OUT: reach file handle metadata unavailable",
            "invalid TURTLES_DIVERGENCE_OUT: divergence file handle metadata unavailable",
        )));
    };
    if is_symlink_or_reparse(&handle_meta) || !handle_meta.file_type().is_file() {
        return Err(IpcOpenError::Fatal(kind.err(
            "invalid TURTLES_REACH_OUT: reach file failed handle confinement check",
            "invalid TURTLES_DIVERGENCE_OUT: divergence file failed handle confinement check",
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (handle_meta.permissions().mode() & 0o777) != 0o600 {
            return Err(IpcOpenError::Fatal(kind.err(
                "invalid TURTLES_REACH_OUT: reach file handle permissions must be 0600",
                "invalid TURTLES_DIVERGENCE_OUT: divergence file handle permissions must be 0600",
            )));
        }
    }

    Ok(file)
}

fn open_confined_reach_sink(raw: &str) -> Result<File, IpcOpenError> {
    open_confined_ipc_sink(raw, IpcSinkKind::Reach)
}

fn fail_closed(msg: &'static str) -> ! {
    // Uncatchable immediate exit(101) prevents #[should_panic] / catch_unwind from
    // masking IPC errors as mutant kills and avoids noisy SIGABRT core dumps.
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "turtles-runtime: {msg}");
    let _ = stderr.flush();
    std::process::exit(101);
}

#[cfg(all(test, not(loom)))]
mod tests {
    #[cfg(loom)]
    use loom::sync::atomic::{AtomicU64, Ordering};
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;

    #[cfg(unix)]
    use super::FORKED_CHILD_SENTINEL_PID;
    use super::{
        CompareProbe, DIVERGENCE_OUT_ENV, DIVERGENCE_PATH, DIVERGENCE_WRITE_LOCK,
        DivergenceUnwindGuard, FORK_CHECK_CALLS, FallbackCompareProbe, IpcSinkKind, MAX_MUTANT_ID,
        MAX_WORKSPACE_MUTANT_SITES, MUTANT_ID_ENV, PrimitiveCompareProbe, REACH_OUT_ENV,
        REACH_PATH, REACH_RUNNER_PID_ENV, REACH_TEST_EXE_ENV, REACH_WRITE_LOCK, ROOT_PID,
        ReachBitset, active_mutant, ensure_root_pid_in, format_u32_line, is_forked_child_process,
        is_symlink_or_reparse, open_confined_ipc_sink, open_confined_reach_sink, parse_mutant_id,
        parse_runner_pid, record_and_is_not_active, record_divergence, record_reach,
        should_probe_divergence, validate_ipc_path_str, validate_reach_path_str,
    };

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "turtles-runtime-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp test dir");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                    .expect("set temp dir mode 0700");
            }
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn valid_wire_values_parse_correctly() {
        assert_eq!(parse_mutant_id(None), Ok(0));
        assert_eq!(parse_mutant_id(Some("0")), Ok(0));
        assert_eq!(parse_mutant_id(Some("1")), Ok(1));
        assert_eq!(parse_mutant_id(Some("42")), Ok(42));
        assert_eq!(
            parse_mutant_id(Some("1000000")),
            Ok(MAX_WORKSPACE_MUTANT_SITES)
        );
    }

    #[test]
    fn malformed_wire_values_fail_closed() {
        let invalid = [
            "",
            "-1",
            "-0",
            "+1",
            "+0",
            " 1",
            "1 ",
            "1\n",
            "\t0",
            "00",
            "01",
            "abc",
            "0x10",
            "1_000",
            "1000001",
            "4294967296",
            "999999999999999999999999999",
        ];

        for raw in invalid {
            assert!(
                parse_mutant_id(Some(raw)).is_err(),
                "expected fail-closed error for {raw:?}"
            );
        }
    }

    #[test]
    fn record_reach_is_silent_noop() {
        const ISOLATED_NOOP_ENV: &str = "TURTLES_RUNTIME_TEST_ISOLATED_NOOP";
        if std::env::var_os(ISOLATED_NOOP_ENV).is_some() {
            record_reach(0);
            record_reach(1);
            record_reach(MAX_WORKSPACE_MUTANT_SITES);
            return;
        }

        let exe = std::env::current_exe().expect("locate current test executable");
        let out = std::process::Command::new(exe)
            .args(["--exact", "tests::record_reach_is_silent_noop"])
            .env(ISOLATED_NOOP_ENV, "1")
            .env_remove(MUTANT_ID_ENV)
            .env_remove(REACH_OUT_ENV)
            .output()
            .expect("run isolated record_reach_is_silent_noop subprocess");
        assert!(
            out.status.success(),
            "isolated record_reach_is_silent_noop failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(
            out.stderr.is_empty(),
            "isolated record_reach_is_silent_noop emitted stderr: {}",
            String::from_utf8_lossy(&out.stderr),
        );
    }

    #[test]
    fn format_u32_line_formats_canonical_decimal_lines() {
        let mut buf = [0u8; 16];
        assert_eq!(format_u32_line(0, &mut buf), b"0\n");
        assert_eq!(format_u32_line(1, &mut buf), b"1\n");
        assert_eq!(format_u32_line(42, &mut buf), b"42\n");
        assert_eq!(format_u32_line(1_000_000, &mut buf), b"1000000\n");
        assert_eq!(format_u32_line(u32::MAX, &mut buf), b"4294967295\n");
    }

    #[test]
    fn validate_reach_path_str_enforces_absolute_clean_paths() {
        #[cfg(unix)]
        assert!(validate_reach_path_str("/tmp/turtles-scratch/reach/worker-0.txt").is_ok());

        let rejected = [
            "",
            "relative/reach.txt",
            "./reach.txt",
            "../reach.txt",
            "/tmp/../reach.txt",
            "/tmp/./reach.txt",
            "/tmp/reach\0.txt",
            "/tmp/\x1b[31mreach.txt",
            "/tmp/reach\u{0085}.txt",
            "/tmp/reach\x7f.txt",
            "/tmp/reach/",
            "/",
        ];
        for raw in rejected {
            assert!(
                validate_reach_path_str(raw).is_err(),
                "expected rejection for reach path {raw:?}"
            );
        }
    }

    #[test]
    fn reach_bitset_bounds_and_idempotency() {
        let bits = ReachBitset::<{ super::REACH_BITSET_WORDS }>::new();
        assert!(!bits.mark_reached(0));
        assert!(!bits.mark_reached(MAX_MUTANT_ID + 1));

        for id in [1, 63, 64, 65, 128, MAX_MUTANT_ID] {
            assert!(bits.mark_reached(id), "first hit for {id} must return true");
            assert!(
                !bits.mark_reached(id),
                "second hit for {id} must return false"
            );
        }

        let tiny = ReachBitset::<1>::new();
        assert!(tiny.mark_reached(63));
        assert!(!tiny.mark_reached(64));
    }

    #[test]
    fn reach_bitset_is_reached_read_only_fast_path() {
        let bits = ReachBitset::<{ super::REACH_BITSET_WORDS }>::new();
        assert!(!bits.is_reached(0));
        assert!(!bits.is_reached(MAX_MUTANT_ID + 1));

        for id in [1, 63, 64, 65, 128, MAX_MUTANT_ID] {
            assert!(
                !bits.is_reached(id),
                "unreached id {id} must report is_reached == false"
            );
            assert!(
                bits.mark_reached(id),
                "read-only is_reached({id}) must not mutate bitset before mark_reached"
            );
            assert!(
                bits.is_reached(id),
                "marked id {id} must report is_reached == true"
            );
        }

        let tiny = ReachBitset::<1>::new();
        assert!(!tiny.is_reached(63));
        assert!(!tiny.is_reached(64));
        assert!(tiny.mark_reached(63));
        assert!(tiny.is_reached(63));
        assert!(!tiny.is_reached(64));
    }

    #[test]
    fn reach_bitset_concurrent_threads_single_winner() {
        const THREADS: usize = 8;
        const MAX_ID: u32 = 256;

        let bits = Arc::new(ReachBitset::<5>::new());
        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::with_capacity(THREADS);

        for _ in 0..THREADS {
            let bits = Arc::clone(&bits);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                let mut won = Vec::new();
                for id in 1..=MAX_ID {
                    if bits.mark_reached(id) {
                        won.push(id);
                    }
                }
                won
            }));
        }

        let mut all_winners = Vec::new();
        for handle in handles {
            all_winners.extend(handle.join().expect("worker thread join"));
        }
        all_winners.sort_unstable();
        let expected: Vec<u32> = (1..=MAX_ID).collect();
        assert_eq!(
            all_winners, expected,
            "every mutant ID in 1..=256 must be claimed by exactly one thread"
        );
    }

    #[test]
    fn reach_bitset_default_starts_empty() {
        let bits = ReachBitset::<2>::default();
        assert!(bits.mark_reached(1));
        assert!(!bits.mark_reached(1));
    }

    #[test]
    fn is_symlink_or_reparse_distinguishes_regular_dir_and_symlink() {
        let dir = TempDirGuard::new("symlink-check");
        let regular = dir.path.join("regular.txt");
        fs::write(&regular, b"ok").expect("write regular file");

        assert!(!is_symlink_or_reparse(
            &fs::symlink_metadata(&dir.path).expect("dir metadata")
        ));
        assert!(!is_symlink_or_reparse(
            &fs::symlink_metadata(&regular).expect("file metadata")
        ));

        #[cfg(unix)]
        {
            let link = dir.path.join("link.txt");
            std::os::unix::fs::symlink(&regular, &link).expect("create symlink");
            assert!(is_symlink_or_reparse(
                &fs::symlink_metadata(&link).expect("symlink metadata")
            ));
        }
    }

    #[test]
    fn open_confined_reach_sink_accepts_valid_file_and_rejects_violations() {
        let dir = TempDirGuard::new("reach-sink");
        let reach_file = dir.path.join("worker-0.txt");
        fs::write(&reach_file, b"").expect("create reach file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&reach_file, fs::Permissions::from_mode(0o600))
                .expect("set reach file mode 0600");
        }

        let mut sink =
            open_confined_reach_sink(reach_file.to_str().expect("utf8 path")).expect("valid sink");
        sink.write_all(b"42\n").expect("append to sink");
        sink.flush().expect("flush sink");
        drop(sink);
        assert_eq!(fs::read_to_string(&reach_file).expect("read reach"), "42\n");

        // Missing parent directory
        let missing_parent = dir.path.join("no-such-dir").join("worker.txt");
        assert!(open_confined_reach_sink(missing_parent.to_str().expect("utf8")).is_err());

        // Non-directory parent
        let not_a_dir_child = reach_file.join("child.txt");
        assert!(open_confined_reach_sink(not_a_dir_child.to_str().expect("utf8")).is_err());

        // Missing reach file
        let missing_file = dir.path.join("missing.txt");
        assert!(open_confined_reach_sink(missing_file.to_str().expect("utf8")).is_err());

        // Reach path is a directory, not a regular file
        let sub_dir = dir.path.join("subdir");
        fs::create_dir(&sub_dir).expect("create subdir");
        assert!(open_confined_reach_sink(sub_dir.to_str().expect("utf8")).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // Symlink reach file
            let file_link = dir.path.join("reach-link.txt");
            std::os::unix::fs::symlink(&reach_file, &file_link).expect("create file symlink");
            assert!(open_confined_reach_sink(file_link.to_str().expect("utf8")).is_err());

            // Symlink parent directory
            let dir_link = dir.path.join("dir-link");
            std::os::unix::fs::symlink(&dir.path, &dir_link).expect("create dir symlink");
            let via_dir_link = dir_link.join("worker-0.txt");
            assert!(open_confined_reach_sink(via_dir_link.to_str().expect("utf8")).is_err());

            // Wrong reach file permissions (0644 instead of 0600)
            let loose_file = dir.path.join("loose.txt");
            fs::write(&loose_file, b"").expect("write loose file");
            fs::set_permissions(&loose_file, fs::Permissions::from_mode(0o644))
                .expect("set 0644 mode");
            assert!(open_confined_reach_sink(loose_file.to_str().expect("utf8")).is_err());

            // Wrong parent directory permissions (0755 instead of 0700)
            let loose_dir = dir.path.join("loose-dir");
            fs::create_dir(&loose_dir).expect("create loose dir");
            fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755))
                .expect("set 0755 mode");
            let file_in_loose_dir = loose_dir.join("worker.txt");
            fs::write(&file_in_loose_dir, b"").expect("write file in loose dir");
            fs::set_permissions(&file_in_loose_dir, fs::Permissions::from_mode(0o600))
                .expect("set 0600 mode");
            assert!(open_confined_reach_sink(file_in_loose_dir.to_str().expect("utf8")).is_err());
        }
    }

    #[test]
    fn record_reach_writes_and_closes_without_retaining_handle() {
        const ISOLATED_WRITE_ENV: &str = "TURTLES_RUNTIME_TEST_ISOLATED_WRITE";
        const PROBE_ID: u32 = MAX_MUTANT_ID;
        if std::env::var_os(ISOLATED_WRITE_ENV).is_some() {
            record_reach(PROBE_ID);
            record_reach(PROBE_ID);
            let reach_out = std::env::var(REACH_OUT_ENV).expect("TURTLES_REACH_OUT set");
            #[cfg(target_os = "linux")]
            {
                let target_name = std::path::Path::new(&reach_out)
                    .file_name()
                    .expect("reach filename");
                for entry in fs::read_dir("/proc/self/fd").expect("read /proc/self/fd") {
                    if let Ok(entry) = entry
                        && let Ok(link) = fs::read_link(entry.path())
                    {
                        assert_ne!(
                            link.file_name(),
                            Some(target_name),
                            "record_reach must not retain an open fd to reach file"
                        );
                    }
                }
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                let probe = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .share_mode(0)
                    .open(&reach_out)
                    .expect("exclusive open must succeed when no handle is retained");
                drop(probe);
            }
            #[cfg(not(any(target_os = "linux", windows)))]
            {
                let _ = reach_out;
            }
            return;
        }

        let dir = TempDirGuard::new("reach-write");
        let reach_file = dir.path.join("unit-write-probe.reach");
        fs::write(&reach_file, b"").expect("create reach file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&reach_file, fs::Permissions::from_mode(0o600))
                .expect("set reach file mode 0600");
        }

        let exe = std::env::current_exe().expect("locate current test executable");
        let out = std::process::Command::new(exe)
            .args([
                "--exact",
                "tests::record_reach_writes_and_closes_without_retaining_handle",
            ])
            .env(ISOLATED_WRITE_ENV, "1")
            .env(MUTANT_ID_ENV, "0")
            .env(REACH_OUT_ENV, &reach_file)
            .env_remove(REACH_RUNNER_PID_ENV)
            .env_remove(REACH_TEST_EXE_ENV)
            .output()
            .expect("run isolated record_reach write subprocess");
        assert!(
            out.status.success(),
            "isolated write subprocess failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(out.stderr.is_empty());
        let raw = fs::read_to_string(&reach_file).expect("read reach file");
        let probe_line = PROBE_ID.to_string();
        assert_eq!(
            raw.lines().filter(|line| *line == probe_line).count(),
            1,
            "expected deduplicated reach line {probe_line:?}, got {raw:?}"
        );
        for line in raw.lines() {
            assert!(
                !line.is_empty()
                    && !line.starts_with('0')
                    && line.bytes().all(|b| b.is_ascii_digit()),
                "unexpected malformed reach line: {line:?}"
            );
        }
    }

    #[test]
    fn record_reach_skips_in_forked_child_without_lock_or_fs() {
        const FORK_MODE_ENV: &str = "TURTLES_RUNTIME_TEST_FORK_MODE";
        if let Ok(mode) = std::env::var(FORK_MODE_ENV) {
            match mode.as_str() {
                "warm" => {
                    let current_pid = std::process::id();
                    let parent_pid = if current_pid == 1 { 2 } else { 1 };
                    ROOT_PID.store(parent_pid, Ordering::Release);

                    let lock_acquired = Arc::new(Barrier::new(2));
                    let release_lock = Arc::new(Barrier::new(2));
                    let lock_acquired_bg = Arc::clone(&lock_acquired);
                    let release_lock_bg = Arc::clone(&release_lock);
                    let holder = thread::spawn(move || {
                        let _guard = REACH_WRITE_LOCK.lock().expect("lock REACH_WRITE_LOCK");
                        lock_acquired_bg.wait();
                        release_lock_bg.wait();
                    });

                    lock_acquired.wait();
                    assert!(is_forked_child_process());
                    record_reach(1);
                    record_reach(MAX_MUTANT_ID);
                    assert!(
                        REACH_PATH.get().is_none(),
                        "warm forked child must skip record_reach without initializing REACH_PATH"
                    );
                    release_lock.wait();
                    holder.join().expect("join lock holder");
                    return;
                }
                #[cfg(unix)]
                "cold" => {
                    assert_eq!(ROOT_PID.load(Ordering::Acquire), 0);
                    record_reach(7);
                    assert_eq!(ROOT_PID.load(Ordering::Acquire), FORKED_CHILD_SENTINEL_PID);
                    assert!(is_forked_child_process());
                    record_reach(8);
                    return;
                }
                #[cfg(unix)]
                "cold_direct_or_other_exe" => {
                    assert_eq!(ROOT_PID.load(Ordering::Acquire), 0);
                    record_reach(MAX_MUTANT_ID);
                    assert_eq!(ROOT_PID.load(Ordering::Acquire), std::process::id());
                    assert!(!is_forked_child_process());
                    return;
                }
                other => panic!("unexpected fork test mode: {other}"),
            }
        }

        let slot = AtomicU32::new(0);
        assert_eq!(ensure_root_pid_in(&slot, 100), 100);
        assert_eq!(ensure_root_pid_in(&slot, 100), 100);
        assert_eq!(ensure_root_pid_in(&slot, 200), 100);

        assert_eq!(parse_runner_pid("1"), Some(1));
        assert_eq!(parse_runner_pid("4242"), Some(4242));
        for bad in ["", "0", "01", "-1", "+1", " 1", "abc", "4294967296"] {
            assert_eq!(
                parse_runner_pid(bad),
                None,
                "expected invalid runner pid {bad:?} to return None"
            );
        }

        let exe = std::env::current_exe().expect("locate current test executable");
        let warm_dir = TempDirGuard::new("warm-fork-skip");
        let warm_reach = warm_dir.path.join("warm-skip.reach");
        fs::write(&warm_reach, b"").expect("create warm reach file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&warm_reach, fs::Permissions::from_mode(0o600))
                .expect("set warm reach file mode 0600");
        }
        let warm_out = std::process::Command::new(&exe)
            .args([
                "--exact",
                "tests::record_reach_skips_in_forked_child_without_lock_or_fs",
            ])
            .env(FORK_MODE_ENV, "warm")
            .env(MUTANT_ID_ENV, "0")
            .env(REACH_OUT_ENV, &warm_reach)
            .output()
            .expect("run warm fork skip subprocess");
        assert!(
            warm_out.status.success(),
            "warm fork skip failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&warm_out.stdout),
            String::from_utf8_lossy(&warm_out.stderr),
        );
        assert!(warm_out.stderr.is_empty());
        let warm_raw = fs::read_to_string(&warm_reach).expect("read warm reach file");
        let max_line = MAX_MUTANT_ID.to_string();
        assert!(
            !warm_raw.lines().any(|line| line == max_line),
            "warm forked child must not record reach id {max_line}, got {warm_raw:?}"
        );

        // Outside self-hosted outer-runtime runs, also verify warm fork skip with an invalid
        // TURTLES_REACH_OUT path does not fail closed (exit 101) or perform any FS syscall.
        if std::env::var_os(REACH_RUNNER_PID_ENV).is_none() {
            let warm_invalid_out = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "tests::record_reach_skips_in_forked_child_without_lock_or_fs",
                ])
                .env(FORK_MODE_ENV, "warm")
                .env(MUTANT_ID_ENV, "0")
                .env(REACH_OUT_ENV, "relative-invalid-reach-path")
                .output()
                .expect("run warm fork skip subprocess with invalid reach path");
            assert!(
                warm_invalid_out.status.success(),
                "warm fork skip with invalid reach path failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&warm_invalid_out.stdout),
                String::from_utf8_lossy(&warm_invalid_out.stderr),
            );
            assert!(warm_invalid_out.stderr.is_empty());
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let fake_runner_pid = if std::process::id() == 1 { 2 } else { 1 };
            let cold_out = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "tests::record_reach_skips_in_forked_child_without_lock_or_fs",
                ])
                .env(FORK_MODE_ENV, "cold")
                .env(MUTANT_ID_ENV, "0")
                .env(REACH_OUT_ENV, "relative-invalid-reach-path")
                .env(REACH_RUNNER_PID_ENV, fake_runner_pid.to_string())
                .env(REACH_TEST_EXE_ENV, &exe)
                .output()
                .expect("run cold fork skip subprocess");
            assert!(
                cold_out.status.success(),
                "cold fork skip failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&cold_out.stdout),
                String::from_utf8_lossy(&cold_out.stderr),
            );
            assert!(cold_out.stderr.is_empty());

            // Direct baseline child (ppid == runner_pid) and non-test child binaries
            // (argv[0] != TURTLES_REACH_TEST_EXE, e.g. CARGO_BIN_EXE_*) still record reach.
            let dir = TempDirGuard::new("cold-non-fork-reach");
            for (label, runner_pid, test_exe) in [
                (
                    "direct.reach",
                    std::process::id().to_string(),
                    Some(exe.as_os_str()),
                ),
                (
                    "other-exe.reach",
                    fake_runner_pid.to_string(),
                    Some(std::ffi::OsStr::new("/nonexistent/other-test-bin")),
                ),
                ("missing-exe.reach", fake_runner_pid.to_string(), None),
            ] {
                let reach_file = dir.path.join(label);
                fs::write(&reach_file, b"").expect("create reach file");
                fs::set_permissions(&reach_file, fs::Permissions::from_mode(0o600))
                    .expect("set 0600");
                let mut cmd = std::process::Command::new(&exe);
                cmd.args([
                    "--exact",
                    "tests::record_reach_skips_in_forked_child_without_lock_or_fs",
                ])
                .env(FORK_MODE_ENV, "cold_direct_or_other_exe")
                .env(MUTANT_ID_ENV, "0")
                .env(REACH_OUT_ENV, &reach_file)
                .env(REACH_RUNNER_PID_ENV, runner_pid);
                if let Some(expected) = test_exe {
                    cmd.env(REACH_TEST_EXE_ENV, expected);
                } else {
                    cmd.env_remove(REACH_TEST_EXE_ENV);
                }
                let out = cmd.output().expect("run non-fork reach subprocess");
                assert!(
                    out.status.success(),
                    "non-fork reach ({label}) failed:\nstdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr),
                );
                assert!(out.stderr.is_empty());
                let raw = fs::read_to_string(&reach_file).expect("read reach");
                let probe_line = MAX_MUTANT_ID.to_string();
                assert_eq!(
                    raw.lines().filter(|line| *line == probe_line).count(),
                    1,
                    "expected non-fork reach ({label}) to record deduplicated probe id {probe_line}, got {raw:?}"
                );
            }
        }
    }

    #[test]
    fn hot_path_skips_fork_check_after_init_and_first_hit() {
        const MODE_ENV: &str = "TURTLES_RUNTIME_TEST_HOT_PATH_MODE";
        if let Ok(mode) = std::env::var(MODE_ENV) {
            match mode.as_str() {
                "baseline" => {
                    assert_eq!(active_mutant(), 0);
                    record_reach(1);
                    record_reach(MAX_MUTANT_ID);

                    let calls_after_init = FORK_CHECK_CALLS.load(Ordering::Relaxed);
                    for _ in 0..1_000 {
                        assert_eq!(active_mutant(), 0);
                        record_reach(1);
                        record_reach(MAX_MUTANT_ID);
                    }
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        calls_after_init,
                        "repeated active_mutant and already-reached record_reach must not invoke fork check"
                    );
                    return;
                }
                "mutant" => {
                    for id in 1..=64 {
                        assert_eq!(active_mutant(), 42);
                        record_reach(id);
                    }
                    for _ in 0..1_000 {
                        assert_eq!(active_mutant(), 42);
                        record_reach(1);
                        record_reach(64);
                    }
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        1,
                        "mutant mode must invoke fork check exactly once during ACTIVE_MUTANT init"
                    );
                    return;
                }
                "no_reach_file" => {
                    assert_eq!(active_mutant(), 0);
                    record_reach(1);

                    let calls_after_init = FORK_CHECK_CALLS.load(Ordering::Relaxed);
                    for _ in 0..1_000 {
                        record_reach(1);
                        record_reach(MAX_MUTANT_ID);
                    }
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        calls_after_init,
                        "record_reach without a reach file must not invoke fork check again"
                    );
                    return;
                }
                "warm_fork_cached" => {
                    assert_eq!(active_mutant(), 0);
                    record_reach(1);

                    let current_pid = std::process::id();
                    let parent_pid = if current_pid == 1 { 2 } else { 1 };
                    ROOT_PID.store(parent_pid, Ordering::Release);

                    let lock_acquired = Arc::new(Barrier::new(2));
                    let release_lock = Arc::new(Barrier::new(2));
                    let lock_acquired_bg = Arc::clone(&lock_acquired);
                    let release_lock_bg = Arc::clone(&release_lock);
                    let holder = thread::spawn(move || {
                        let _guard = REACH_WRITE_LOCK.lock().expect("lock REACH_WRITE_LOCK");
                        lock_acquired_bg.wait();
                        release_lock_bg.wait();
                    });

                    lock_acquired.wait();
                    let calls_before_reached = FORK_CHECK_CALLS.load(Ordering::Relaxed);
                    for _ in 0..100 {
                        assert_eq!(active_mutant(), 0);
                        record_reach(1);
                    }
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        calls_before_reached,
                        "warm forked child hitting already-reached site must return without fork check or lock contention"
                    );

                    record_reach(MAX_MUTANT_ID);
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        calls_before_reached + 1,
                        "warm forked child hitting unreached site must invoke fork check and skip lock/sink"
                    );

                    release_lock.wait();
                    holder.join().expect("join lock holder");
                    return;
                }
                other => panic!("unexpected hot-path test mode: {other}"),
            }
        }

        let exe = std::env::current_exe().expect("locate current test executable");
        let under_self_host = std::env::var_os(MUTANT_ID_ENV).is_some()
            || std::env::var_os(REACH_RUNNER_PID_ENV).is_some();

        // 1. Baseline hot path: zero fork checks across repeated active_mutant + already-reached sites.
        let base_dir = TempDirGuard::new("hot-path-baseline");
        let base_reach = base_dir.path.join("baseline.reach");
        fs::write(&base_reach, b"").expect("create baseline reach file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&base_reach, fs::Permissions::from_mode(0o600))
                .expect("set baseline reach mode 0600");
        }
        let base_out = std::process::Command::new(&exe)
            .args([
                "--exact",
                "tests::hot_path_skips_fork_check_after_init_and_first_hit",
            ])
            .env(MODE_ENV, "baseline")
            .env(MUTANT_ID_ENV, "0")
            .env(REACH_OUT_ENV, &base_reach)
            .env_remove(REACH_RUNNER_PID_ENV)
            .env_remove(REACH_TEST_EXE_ENV)
            .output()
            .expect("run baseline hot-path subprocess");
        assert!(
            base_out.status.success(),
            "baseline hot-path subprocess failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&base_out.stdout),
            String::from_utf8_lossy(&base_out.stderr),
        );
        assert!(base_out.stderr.is_empty());
        let base_raw = fs::read_to_string(&base_reach).expect("read baseline reach file");
        let max_line = MAX_MUTANT_ID.to_string();
        assert_eq!(
            base_raw.lines().filter(|line| *line == max_line).count(),
            1,
            "expected deduplicated reach line {max_line:?}, got {base_raw:?}"
        );
        if !under_self_host {
            let lines: Vec<&str> = base_raw.lines().collect();
            assert_eq!(lines, vec!["1", max_line.as_str()]);
        } else {
            assert!(
                base_raw.lines().any(|line| line == "1"),
                "expected site 1 in reach file, got {base_raw:?}"
            );
            for line in base_raw.lines() {
                assert!(
                    !line.is_empty()
                        && !line.starts_with('0')
                        && line.bytes().all(|b| b.is_ascii_digit()),
                    "unexpected malformed reach line: {line:?}"
                );
            }
        }

        // 2. Mutant mode: skip under outer self-hosting so outer __turtles_runtime is unaffected.
        if !under_self_host {
            let mut_out = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "tests::hot_path_skips_fork_check_after_init_and_first_hit",
                ])
                .env(MODE_ENV, "mutant")
                .env(MUTANT_ID_ENV, "42")
                .env_remove(REACH_OUT_ENV)
                .env_remove(REACH_RUNNER_PID_ENV)
                .env_remove(REACH_TEST_EXE_ENV)
                .output()
                .expect("run mutant hot-path subprocess");
            assert!(
                mut_out.status.success(),
                "mutant hot-path subprocess failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&mut_out.stdout),
                String::from_utf8_lossy(&mut_out.stderr),
            );
            assert!(mut_out.stderr.is_empty());
        }

        // 3. Baseline without a reach file: no site is ever marked, yet none repeats the fork check.
        let no_file_out = std::process::Command::new(&exe)
            .args([
                "--exact",
                "tests::hot_path_skips_fork_check_after_init_and_first_hit",
            ])
            .env(MODE_ENV, "no_reach_file")
            .env(MUTANT_ID_ENV, "0")
            .env_remove(REACH_OUT_ENV)
            .env_remove(REACH_RUNNER_PID_ENV)
            .env_remove(REACH_TEST_EXE_ENV)
            .output()
            .expect("run hot-path subprocess without reach file");
        assert!(
            no_file_out.status.success(),
            "hot-path subprocess without reach file failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&no_file_out.stdout),
            String::from_utf8_lossy(&no_file_out.stderr),
        );
        assert!(no_file_out.stderr.is_empty());

        // 4. Warm fork cached-site & unreached-site safety while REACH_WRITE_LOCK is held.
        let warm_dir = TempDirGuard::new("hot-path-warm-fork");
        let warm_reach = warm_dir.path.join("warm-fork.reach");
        fs::write(&warm_reach, b"").expect("create warm-fork reach file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&warm_reach, fs::Permissions::from_mode(0o600))
                .expect("set warm-fork reach mode 0600");
        }
        let warm_out = std::process::Command::new(&exe)
            .args([
                "--exact",
                "tests::hot_path_skips_fork_check_after_init_and_first_hit",
            ])
            .env(MODE_ENV, "warm_fork_cached")
            .env(MUTANT_ID_ENV, "0")
            .env(REACH_OUT_ENV, &warm_reach)
            .env_remove(REACH_RUNNER_PID_ENV)
            .env_remove(REACH_TEST_EXE_ENV)
            .output()
            .expect("run warm-fork cached hot-path subprocess");
        assert!(
            warm_out.status.success(),
            "warm-fork cached hot-path subprocess failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&warm_out.stdout),
            String::from_utf8_lossy(&warm_out.stderr),
        );
        assert!(warm_out.stderr.is_empty());
        let warm_raw = fs::read_to_string(&warm_reach).expect("read warm-fork reach file");
        assert!(
            warm_raw.lines().any(|line| line == "1"),
            "parent must record site 1 before warm fork, got {warm_raw:?}"
        );
        assert!(
            !warm_raw.lines().any(|line| line == max_line),
            "warm forked child must never record unreached site {max_line}, got {warm_raw:?}"
        );
    }

    #[test]
    fn record_and_is_not_active_covers_baseline_mutant_boundaries_hot_path_and_forks() {
        const MODE_ENV: &str = "TURTLES_RUNTIME_TEST_RECORD_NOT_ACTIVE_MODE";
        if let Ok(mode) = std::env::var(MODE_ENV) {
            let boundary_ids = [0, 1, 63, 64, 65, MAX_MUTANT_ID, MAX_MUTANT_ID + 1];
            match mode.as_str() {
                "baseline_unset" => {
                    for id in boundary_ids {
                        assert!(record_and_is_not_active(id));
                    }
                    return;
                }
                "baseline_reach" => {
                    for id in boundary_ids {
                        assert!(record_and_is_not_active(id));
                    }
                    let calls_after_init = FORK_CHECK_CALLS.load(Ordering::Relaxed);
                    for _ in 0..1_000 {
                        for id in [1, 63, 64, 65, MAX_MUTANT_ID] {
                            assert!(record_and_is_not_active(id));
                        }
                    }
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        calls_after_init,
                        "repeated record_and_is_not_active on reached sites must not invoke fork check"
                    );
                    return;
                }
                "mutant" => {
                    assert!(!record_and_is_not_active(42));
                    for id in [0, 1, 41, 43, 63, 64, 65, MAX_MUTANT_ID, MAX_MUTANT_ID + 1] {
                        assert!(record_and_is_not_active(id));
                    }
                    for _ in 0..1_000 {
                        assert!(!record_and_is_not_active(42));
                        assert!(record_and_is_not_active(1));
                        assert!(record_and_is_not_active(MAX_MUTANT_ID));
                    }
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        1,
                        "mutant mode must invoke fork check exactly once during ACTIVE_MUTANT init"
                    );
                    assert!(
                        REACH_PATH.get().is_none(),
                        "mutant mode must not initialize REACH_PATH"
                    );
                    return;
                }
                "warm_fork" => {
                    assert!(record_and_is_not_active(1));
                    let current_pid = std::process::id();
                    let parent_pid = if current_pid == 1 { 2 } else { 1 };
                    ROOT_PID.store(parent_pid, Ordering::Release);

                    let lock_acquired = Arc::new(Barrier::new(2));
                    let release_lock = Arc::new(Barrier::new(2));
                    let lock_acquired_bg = Arc::clone(&lock_acquired);
                    let release_lock_bg = Arc::clone(&release_lock);
                    let holder = thread::spawn(move || {
                        let _guard = REACH_WRITE_LOCK.lock().expect("lock REACH_WRITE_LOCK");
                        lock_acquired_bg.wait();
                        release_lock_bg.wait();
                    });

                    lock_acquired.wait();
                    let calls_before_reached = FORK_CHECK_CALLS.load(Ordering::Relaxed);
                    for _ in 0..100 {
                        assert!(record_and_is_not_active(1));
                    }
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        calls_before_reached,
                        "warm forked child hitting already-reached site must skip fork check and lock"
                    );
                    assert!(record_and_is_not_active(MAX_MUTANT_ID));
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        calls_before_reached + 1,
                        "warm forked child hitting unreached site must invoke fork check once and skip lock/FS"
                    );

                    release_lock.wait();
                    holder.join().expect("join lock holder");
                    return;
                }
                #[cfg(unix)]
                "cold_fork" => {
                    assert_eq!(ROOT_PID.load(Ordering::Acquire), 0);
                    assert!(record_and_is_not_active(7));
                    assert_eq!(ROOT_PID.load(Ordering::Acquire), FORKED_CHILD_SENTINEL_PID);
                    assert!(record_and_is_not_active(8));
                    assert!(
                        REACH_PATH.get().is_none(),
                        "cold forked child must never initialize REACH_PATH"
                    );
                    return;
                }
                other => panic!("unexpected record_and_is_not_active test mode: {other}"),
            }
        }

        let exe = std::env::current_exe().expect("locate current test executable");
        let under_self_host = std::env::var_os(MUTANT_ID_ENV).is_some()
            || std::env::var_os(REACH_RUNNER_PID_ENV).is_some();
        let test_name =
            "tests::record_and_is_not_active_covers_baseline_mutant_boundaries_hot_path_and_forks";

        // 1. Baseline with unset TURTLES_MUTANT_ID and TURTLES_REACH_OUT.
        let unset_out = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "baseline_unset")
            .env_remove(MUTANT_ID_ENV)
            .env_remove(REACH_OUT_ENV)
            .env_remove(REACH_RUNNER_PID_ENV)
            .env_remove(REACH_TEST_EXE_ENV)
            .output()
            .expect("run baseline_unset subprocess");
        assert!(
            unset_out.status.success(),
            "baseline_unset failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&unset_out.stdout),
            String::from_utf8_lossy(&unset_out.stderr),
        );
        assert!(unset_out.stderr.is_empty());

        // 2. Baseline with TURTLES_MUTANT_ID=0 and confined reach file.
        let base_dir = TempDirGuard::new("rna-baseline");
        let base_reach = base_dir.path.join("baseline.reach");
        fs::write(&base_reach, b"").expect("create baseline reach file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&base_reach, fs::Permissions::from_mode(0o600))
                .expect("set baseline reach mode 0600");
        }
        let base_out = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "baseline_reach")
            .env(MUTANT_ID_ENV, "0")
            .env(REACH_OUT_ENV, &base_reach)
            .env_remove(REACH_RUNNER_PID_ENV)
            .env_remove(REACH_TEST_EXE_ENV)
            .output()
            .expect("run baseline_reach subprocess");
        assert!(
            base_out.status.success(),
            "baseline_reach failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&base_out.stdout),
            String::from_utf8_lossy(&base_out.stderr),
        );
        assert!(base_out.stderr.is_empty());
        let base_raw = fs::read_to_string(&base_reach).expect("read baseline reach");
        let max_line = MAX_MUTANT_ID.to_string();
        let over_max_line = (MAX_MUTANT_ID + 1).to_string();
        assert_eq!(
            base_raw.lines().filter(|l| *l == max_line).count(),
            1,
            "expected deduplicated reach line {max_line:?}, got {base_raw:?}"
        );
        if !under_self_host {
            let lines: Vec<&str> = base_raw.lines().collect();
            assert_eq!(lines, vec!["1", "63", "64", "65", max_line.as_str()]);
        } else {
            for expected_id in ["1", "63", "64", "65", max_line.as_str()] {
                assert!(
                    base_raw.lines().any(|l| l == expected_id),
                    "expected reach line {expected_id:?}, got {base_raw:?}"
                );
            }
        }
        assert!(
            !base_raw
                .lines()
                .any(|l| l == "0" || l == over_max_line.as_str()),
            "out-of-range IDs must never be written to reach sink: {base_raw:?}"
        );

        // 3. Mutant mode (TURTLES_MUTANT_ID=42) ignores invalid TURTLES_REACH_OUT.
        if !under_self_host {
            let mut_out = std::process::Command::new(&exe)
                .args(["--exact", test_name])
                .env(MODE_ENV, "mutant")
                .env(MUTANT_ID_ENV, "42")
                .env(REACH_OUT_ENV, "relative/unconfined-ignored.reach")
                .env_remove(REACH_RUNNER_PID_ENV)
                .env_remove(REACH_TEST_EXE_ENV)
                .output()
                .expect("run mutant subprocess");
            assert!(
                mut_out.status.success(),
                "mutant mode failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&mut_out.stdout),
                String::from_utf8_lossy(&mut_out.stderr),
            );
            assert!(mut_out.stderr.is_empty());
        }

        // 4. Warm fork skip safety while REACH_WRITE_LOCK is held.
        let warm_dir = TempDirGuard::new("rna-warm-fork");
        let warm_reach = warm_dir.path.join("warm.reach");
        fs::write(&warm_reach, b"").expect("create warm reach file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&warm_reach, fs::Permissions::from_mode(0o600))
                .expect("set warm reach mode 0600");
        }
        let warm_out = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "warm_fork")
            .env(MUTANT_ID_ENV, "0")
            .env(REACH_OUT_ENV, &warm_reach)
            .env_remove(REACH_RUNNER_PID_ENV)
            .env_remove(REACH_TEST_EXE_ENV)
            .output()
            .expect("run warm_fork subprocess");
        assert!(
            warm_out.status.success(),
            "warm_fork failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&warm_out.stdout),
            String::from_utf8_lossy(&warm_out.stderr),
        );
        assert!(warm_out.stderr.is_empty());
        let warm_raw = fs::read_to_string(&warm_reach).expect("read warm reach");
        assert!(warm_raw.lines().any(|l| l == "1"));
        assert!(!warm_raw.lines().any(|l| l == max_line));

        // 5. Cold fork skip safety on Unix without touching invalid TURTLES_REACH_OUT.
        #[cfg(unix)]
        {
            let fake_runner_pid = if std::process::id() == 1 { 2 } else { 1 };
            let cold_out = std::process::Command::new(&exe)
                .args(["--exact", test_name])
                .env(MODE_ENV, "cold_fork")
                .env(MUTANT_ID_ENV, "0")
                .env(REACH_OUT_ENV, "relative-invalid-cold-fork.reach")
                .env(REACH_RUNNER_PID_ENV, fake_runner_pid.to_string())
                .env(REACH_TEST_EXE_ENV, &exe)
                .output()
                .expect("run cold_fork subprocess");
            assert!(
                cold_out.status.success(),
                "cold_fork failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&cold_out.stdout),
                String::from_utf8_lossy(&cold_out.stderr),
            );
            assert!(cold_out.stderr.is_empty());
        }
    }

    #[test]
    fn divergence_validate_and_open_confined_sink_checks_errors() {
        #[cfg(unix)]
        assert!(
            validate_ipc_path_str(
                "/tmp/turtles-scratch/div/worker-0.div",
                IpcSinkKind::Divergence
            )
            .is_ok()
        );

        let rejected = [
            "",
            "relative/div.txt",
            "./div.txt",
            "../div.txt",
            "/tmp/../div.txt",
            "/tmp/./div.txt",
            "/tmp/div\0.txt",
            "/tmp/\x1b[31mdiv.txt",
            "/tmp/div\u{0085}.txt",
            "/tmp/div\x7f.txt",
            "/tmp/div/",
            "/",
        ];
        for raw in rejected {
            let err = validate_ipc_path_str(raw, IpcSinkKind::Divergence)
                .expect_err("expected invalid divergence path rejection");
            assert!(
                err.contains("TURTLES_DIVERGENCE_OUT"),
                "expected TURTLES_DIVERGENCE_OUT error, got {err:?}"
            );
        }

        let dir = TempDirGuard::new("div-sink");
        let div_file = dir.path.join("worker-0.divergence");
        fs::write(&div_file, b"").expect("create divergence file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&div_file, fs::Permissions::from_mode(0o600))
                .expect("set divergence file mode 0600");
        }
        let mut sink = open_confined_ipc_sink(
            div_file.to_str().expect("utf8 path"),
            IpcSinkKind::Divergence,
        )
        .expect("valid divergence sink");
        sink.write_all(b"0\n42\n")
            .expect("append to divergence sink");
        sink.flush().expect("flush divergence sink");
        drop(sink);
        assert_eq!(
            fs::read_to_string(&div_file).expect("read divergence"),
            "0\n42\n"
        );
    }

    #[test]
    fn divergence_compare_probe_specializes_primitives_and_falls_back_for_custom_and_generic() {
        const MODE_ENV: &str = "TURTLES_RUNTIME_TEST_DIV_COMPARE_MODE";
        if let Ok(mode) = std::env::var(MODE_ENV) {
            match mode.as_str() {
                "primitives" => {
                    assert!(should_probe_divergence());
                    // 1i32 < 5i32 => orig = true
                    let a = 1i32;
                    let b = 5i32;
                    let p = CompareProbe(&a, &b);
                    (&&p).probe_ord_arm(1, true, 0); // == is false -> diverges
                    (&&p).probe_ord_arm(2, true, 1); // != is true -> uninfected
                    (&&p).probe_ord_arm(3, true, 2); // < is true -> uninfected
                    (&&p).probe_ord_arm(4, true, 3); // <= is true -> uninfected
                    (&&p).probe_ord_arm(5, true, 4); // > is false -> diverges
                    (&&p).probe_ord_arm(6, true, 5); // >= is false -> diverges
                    (&&p).probe_ord_arm(7, true, 99); // unknown op -> fail-closed diverges

                    // Unsuffixed literal inference check: x < 5 for i32, u64, i8, f32, f64, &i32.
                    fn probe_i32_lit(x: i32) -> bool {
                        let (l, r) = (&x, &5);
                        let orig = l < r;
                        let p = CompareProbe(l, r);
                        (&&p).probe_ord_arm(10, orig, 3); // <= uninfected for 1 < 5
                        (&&p).probe_ord_arm(11, orig, 0); // == diverges for 1 < 5
                        orig
                    }
                    fn probe_u64_lit(x: u64) -> bool {
                        let (l, r) = (&x, &5);
                        let orig = l < r;
                        let p = CompareProbe(l, r);
                        (&&p).probe_ord_arm(12, orig, 3); // <= uninfected for 1u64 < 5
                        (&&p).probe_ord_arm(13, orig, 0); // == diverges for 1u64 < 5
                        orig
                    }
                    fn probe_i8_lit(x: i8) -> bool {
                        let (l, r) = (&x, &5);
                        let orig = l < r;
                        let p = CompareProbe(l, r);
                        (&&p).probe_ord_arm(14, orig, 3); // <= uninfected for 1i8 < 5
                        (&&p).probe_ord_arm(15, orig, 0); // == diverges for 1i8 < 5
                        orig
                    }
                    fn probe_f32_lit(x: f32) -> bool {
                        let (l, r) = (&x, &5.0);
                        let orig = l < r;
                        let p = CompareProbe(l, r);
                        (&&p).probe_ord_arm(16, orig, 3); // <= uninfected for 1.0f32 < 5.0
                        (&&p).probe_ord_arm(17, orig, 0); // == diverges for 1.0f32 < 5.0
                        orig
                    }
                    fn probe_f64_lit(x: f64) -> bool {
                        let (l, r) = (&x, &5.0);
                        let orig = l < r;
                        let p = CompareProbe(l, r);
                        (&&p).probe_ord_arm(18, orig, 3); // <= uninfected for 1.0f64 < 5.0
                        (&&p).probe_ord_arm(19, orig, 0); // == diverges for 1.0f64 < 5.0
                        orig
                    }
                    #[allow(clippy::needless_lifetimes)]
                    fn probe_ref_i32<'a, 'b>(x: &'a i32, y: &'b i32) -> bool {
                        let (l, r) = (&x, &y);
                        let orig = l < r;
                        let p = CompareProbe(l, r);
                        (&&p).probe_ord_arm(20, orig, 3); // <= uninfected for &1 < &5
                        (&&p).probe_ord_arm(21, orig, 0); // == diverges for &1 < &5
                        orig
                    }
                    assert!(probe_i32_lit(1));
                    assert!(probe_u64_lit(1));
                    assert!(probe_i8_lit(1));
                    assert!(probe_f32_lit(1.0));
                    assert!(probe_f64_lit(1.0));
                    let r1 = 1i32;
                    let r5 = 5i32;
                    assert!(probe_ref_i32(&r1, &r5));
                    return;
                }
                "custom_and_generic" => {
                    use std::cell::Cell;
                    use std::cmp::Ordering as CmpOrdering;

                    #[derive(Clone)]
                    struct Spy<'a>(i32, &'a Cell<usize>);
                    impl PartialEq for Spy<'_> {
                        fn eq(&self, other: &Self) -> bool {
                            self.1.set(self.1.get() + 1);
                            self.0 == other.0
                        }
                    }
                    impl PartialOrd for Spy<'_> {
                        fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
                            self.1.set(self.1.get() + 1);
                            self.0.partial_cmp(&other.0)
                        }
                    }

                    fn probe_generic<T: PartialOrd>(l: &T, r: &T, id: u32) -> bool {
                        let orig = l < r;
                        let p = CompareProbe(l, r);
                        #[allow(clippy::needless_borrow)]
                        (&&p).probe_ord_arm(id, orig, 3);
                        orig
                    }

                    assert!(should_probe_divergence());
                    let calls = Cell::new(0usize);
                    let s1 = Spy(1, &calls);
                    let s2 = Spy(5, &calls);
                    let orig = s1 < s2;
                    assert!(orig);
                    assert_eq!(calls.get(), 1);
                    let p = CompareProbe(&s1, &s2);
                    #[allow(clippy::needless_borrow)]
                    (&&p).probe_ord_arm(31, orig, 3);
                    assert_eq!(
                        calls.get(),
                        1,
                        "FallbackCompareProbe must invoke zero extra PartialOrd/PartialEq calls"
                    );

                    // Even with primitive concrete type passed through generic T: PartialOrd,
                    // static dispatch must take FallbackCompareProbe conservatively.
                    assert!(probe_generic(&1i32, &5i32, 32));
                    return;
                }
                "unwind_guard" => {
                    assert!(should_probe_divergence());
                    {
                        let guard = DivergenceUnwindGuard::new([41, 42]);
                        guard.disarm();
                    }
                    let res = std::panic::catch_unwind(|| {
                        let _guard = DivergenceUnwindGuard::new([43, 44]);
                        panic!("simulated test panic");
                    });
                    assert!(res.is_err());
                    return;
                }
                "sentinel_only" => {
                    assert!(should_probe_divergence());
                    assert!(should_probe_divergence());
                    return;
                }
                other => panic!("unexpected divergence compare test mode: {other}"),
            }
        }

        let exe = std::env::current_exe().expect("locate current test executable");
        let test_name = "tests::divergence_compare_probe_specializes_primitives_and_falls_back_for_custom_and_generic";

        let run_mode = |mode: &str| -> String {
            let dir = TempDirGuard::new(&format!("div-cmp-{mode}"));
            let div_file = dir.path.join("probe.divergence");
            fs::write(&div_file, b"").expect("create divergence file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&div_file, fs::Permissions::from_mode(0o600))
                    .expect("set 0600");
            }
            let out = std::process::Command::new(&exe)
                .args(["--exact", test_name])
                .env(MODE_ENV, mode)
                .env(MUTANT_ID_ENV, "0")
                .env(DIVERGENCE_OUT_ENV, &div_file)
                .env_remove(REACH_OUT_ENV)
                .env_remove(REACH_RUNNER_PID_ENV)
                .env_remove(REACH_TEST_EXE_ENV)
                .output()
                .expect("run divergence compare mode subprocess");
            assert!(
                out.status.success(),
                "mode {mode} failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
            assert!(out.stderr.is_empty(), "mode {mode} emitted stderr");
            fs::read_to_string(&div_file).expect("read divergence file")
        };

        let prim_raw = run_mode("primitives");
        let prim_lines: Vec<&str> = prim_raw.lines().collect();
        assert_eq!(
            prim_lines,
            vec!["0", "1", "5", "6", "7", "11", "13", "15", "17", "19", "21"],
            "PrimitiveCompareProbe must leave uninfected <= arms silent and record diverged/unknown arms"
        );

        let custom_raw = run_mode("custom_and_generic");
        let custom_lines: Vec<&str> = custom_raw.lines().collect();
        assert_eq!(
            custom_lines,
            vec!["0", "31", "32"],
            "FallbackCompareProbe must conservatively record divergence for custom and generic types"
        );

        let guard_raw = run_mode("unwind_guard");
        let guard_lines: Vec<&str> = guard_raw.lines().collect();
        assert_eq!(
            guard_lines,
            vec!["0", "43", "44"],
            "DivergenceUnwindGuard must record on panic unwind and stay silent after disarm"
        );

        let sentinel_raw = run_mode("sentinel_only");
        assert_eq!(
            sentinel_raw, "0\n",
            "should_probe_divergence alone must emit 0\\n sentinel with zero extra lines"
        );
    }

    #[test]
    fn divergence_hot_path_modes_zero_fd_and_post_fork_safety() {
        const MODE_ENV: &str = "TURTLES_RUNTIME_TEST_DIV_HOT_PATH_MODE";
        if let Ok(mode) = std::env::var(MODE_ENV) {
            match mode.as_str() {
                "baseline_hot_path" => {
                    assert!(should_probe_divergence());
                    record_divergence(0);
                    record_divergence(MAX_MUTANT_ID + 1);
                    record_divergence(1);
                    record_divergence(MAX_MUTANT_ID);

                    let calls_after_init = FORK_CHECK_CALLS.load(Ordering::Relaxed);
                    for _ in 0..1_000 {
                        assert!(should_probe_divergence());
                        record_divergence(1);
                        record_divergence(MAX_MUTANT_ID);
                    }
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        calls_after_init,
                        "repeated should_probe_divergence and already-diverged record_divergence must not invoke fork check"
                    );

                    let div_out =
                        std::env::var(DIVERGENCE_OUT_ENV).expect("TURTLES_DIVERGENCE_OUT set");
                    #[cfg(target_os = "linux")]
                    {
                        let target_name = std::path::Path::new(&div_out)
                            .file_name()
                            .expect("div filename");
                        for entry in fs::read_dir("/proc/self/fd").expect("read /proc/self/fd") {
                            if let Ok(entry) = entry
                                && let Ok(link) = fs::read_link(entry.path())
                            {
                                assert_ne!(
                                    link.file_name(),
                                    Some(target_name),
                                    "divergence sink must not retain open fd"
                                );
                            }
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = div_out;
                    }
                    return;
                }
                "baseline_unset" => {
                    assert!(!should_probe_divergence());
                    let calls_after_init = FORK_CHECK_CALLS.load(Ordering::Relaxed);
                    for _ in 0..1_000 {
                        assert!(!should_probe_divergence());
                        record_divergence(1);
                        record_divergence(MAX_MUTANT_ID);
                    }
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        calls_after_init,
                        "unset divergence path must take zero-syscall hot path after init"
                    );
                    return;
                }
                "mutant" => {
                    for id in 1..=64 {
                        assert!(!should_probe_divergence());
                        record_divergence(id);
                    }
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        1,
                        "mutant mode must invoke fork check only once during ACTIVE_MUTANT init"
                    );
                    assert!(
                        DIVERGENCE_PATH.get().is_none(),
                        "mutant mode must never initialize DIVERGENCE_PATH"
                    );
                    return;
                }
                "warm_fork" => {
                    assert!(should_probe_divergence());
                    record_divergence(1);

                    let current_pid = std::process::id();
                    let parent_pid = if current_pid == 1 { 2 } else { 1 };
                    ROOT_PID.store(parent_pid, Ordering::Release);

                    let lock_acquired = Arc::new(Barrier::new(2));
                    let release_lock = Arc::new(Barrier::new(2));
                    let lock_acquired_bg = Arc::clone(&lock_acquired);
                    let release_lock_bg = Arc::clone(&release_lock);
                    let holder = thread::spawn(move || {
                        let _guard = DIVERGENCE_WRITE_LOCK
                            .lock()
                            .expect("lock DIVERGENCE_WRITE_LOCK");
                        lock_acquired_bg.wait();
                        release_lock_bg.wait();
                    });

                    lock_acquired.wait();
                    let calls_before = FORK_CHECK_CALLS.load(Ordering::Relaxed);
                    for _ in 0..100 {
                        record_divergence(1);
                    }
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        calls_before,
                        "already-diverged site in warm fork must skip fork check and lock"
                    );
                    record_divergence(MAX_MUTANT_ID);
                    assert_eq!(
                        FORK_CHECK_CALLS.load(Ordering::Relaxed),
                        calls_before + 1,
                        "new site in warm fork must invoke fork check once and skip lock/FS"
                    );

                    release_lock.wait();
                    holder.join().expect("join lock holder");
                    return;
                }
                #[cfg(unix)]
                "cold_fork" => {
                    assert_eq!(ROOT_PID.load(Ordering::Acquire), 0);
                    assert!(!should_probe_divergence());
                    assert_eq!(ROOT_PID.load(Ordering::Acquire), FORKED_CHILD_SENTINEL_PID);
                    record_divergence(7);
                    assert!(
                        DIVERGENCE_PATH.get().is_none(),
                        "cold forked child must never initialize DIVERGENCE_PATH"
                    );
                    return;
                }
                other => panic!("unexpected divergence hot-path mode: {other}"),
            }
        }

        let exe = std::env::current_exe().expect("locate current test executable");
        let under_self_host = std::env::var_os(MUTANT_ID_ENV).is_some()
            || std::env::var_os(REACH_RUNNER_PID_ENV).is_some();
        let test_name = "tests::divergence_hot_path_modes_zero_fd_and_post_fork_safety";
        let max_line = MAX_MUTANT_ID.to_string();

        // 1. Baseline hot path with confined file
        let base_dir = TempDirGuard::new("div-hot-baseline");
        let base_div = base_dir.path.join("baseline.divergence");
        fs::write(&base_div, b"").expect("create divergence file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&base_div, fs::Permissions::from_mode(0o600)).expect("set 0600");
        }
        let base_out = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "baseline_hot_path")
            .env(MUTANT_ID_ENV, "0")
            .env(DIVERGENCE_OUT_ENV, &base_div)
            .env_remove(REACH_OUT_ENV)
            .env_remove(REACH_RUNNER_PID_ENV)
            .env_remove(REACH_TEST_EXE_ENV)
            .output()
            .expect("run baseline_hot_path");
        assert!(
            base_out.status.success(),
            "baseline_hot_path failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&base_out.stdout),
            String::from_utf8_lossy(&base_out.stderr),
        );
        assert!(base_out.stderr.is_empty());
        let base_raw = fs::read_to_string(&base_div).expect("read base_div");
        assert_eq!(
            base_raw.lines().collect::<Vec<_>>(),
            vec!["0", "1", max_line.as_str()]
        );

        // 2. Baseline unset
        let unset_out = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "baseline_unset")
            .env(MUTANT_ID_ENV, "0")
            .env_remove(DIVERGENCE_OUT_ENV)
            .env_remove(REACH_OUT_ENV)
            .env_remove(REACH_RUNNER_PID_ENV)
            .env_remove(REACH_TEST_EXE_ENV)
            .output()
            .expect("run baseline_unset");
        assert!(unset_out.status.success());
        assert!(unset_out.stderr.is_empty());

        // 3. Mutant mode ignores invalid TURTLES_DIVERGENCE_OUT
        if !under_self_host {
            let mut_out = std::process::Command::new(&exe)
                .args(["--exact", test_name])
                .env(MODE_ENV, "mutant")
                .env(MUTANT_ID_ENV, "42")
                .env(DIVERGENCE_OUT_ENV, "relative/ignored.divergence")
                .env_remove(REACH_OUT_ENV)
                .env_remove(REACH_RUNNER_PID_ENV)
                .env_remove(REACH_TEST_EXE_ENV)
                .output()
                .expect("run mutant");
            assert!(mut_out.status.success());
            assert!(mut_out.stderr.is_empty());
        }

        // 4. Warm fork
        let warm_dir = TempDirGuard::new("div-hot-warm-fork");
        let warm_div = warm_dir.path.join("warm.divergence");
        fs::write(&warm_div, b"").expect("create warm divergence file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&warm_div, fs::Permissions::from_mode(0o600)).expect("set 0600");
        }
        let warm_out = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "warm_fork")
            .env(MUTANT_ID_ENV, "0")
            .env(DIVERGENCE_OUT_ENV, &warm_div)
            .env_remove(REACH_OUT_ENV)
            .env_remove(REACH_RUNNER_PID_ENV)
            .env_remove(REACH_TEST_EXE_ENV)
            .output()
            .expect("run warm_fork");
        assert!(warm_out.status.success());
        assert!(warm_out.stderr.is_empty());
        let warm_raw = fs::read_to_string(&warm_div).expect("read warm_div");
        assert_eq!(warm_raw.lines().collect::<Vec<_>>(), vec!["0", "1"]);

        // 5. Cold fork on Unix
        #[cfg(unix)]
        {
            let fake_runner_pid = if std::process::id() == 1 { 2 } else { 1 };
            let cold_out = std::process::Command::new(&exe)
                .args(["--exact", test_name])
                .env(MODE_ENV, "cold_fork")
                .env(MUTANT_ID_ENV, "0")
                .env(DIVERGENCE_OUT_ENV, "relative-invalid-cold.divergence")
                .env_remove(REACH_OUT_ENV)
                .env(REACH_RUNNER_PID_ENV, fake_runner_pid.to_string())
                .env(REACH_TEST_EXE_ENV, &exe)
                .output()
                .expect("run cold_fork");
            assert!(cold_out.status.success());
            assert!(cold_out.stderr.is_empty());
        }
    }

    #[test]
    fn confined_child_ipc_detects_non_root_child_identity() {
        const MODE_ENV: &str = "TURTLES_RUNTIME_TEST_CHILD_ID_MODE";
        if let Ok(mode) = std::env::var(MODE_ENV) {
            match mode.as_str() {
                "absent" | "bad_pid" | "root_match" => {
                    assert!(!super::is_non_root_child_binary());
                }
                "diff_exe" => {
                    assert!(super::is_non_root_child_binary());
                }
                #[cfg(unix)]
                "diff_ppid" => {
                    assert!(super::is_non_root_child_binary());
                }
                other => panic!("unexpected mode: {other}"),
            }
            return;
        }

        let exe = std::env::current_exe().expect("current test exe");
        let test_name = "tests::confined_child_ipc_detects_non_root_child_identity";
        let self_pid = std::process::id().to_string();

        let absent = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "absent")
            .env_remove(REACH_RUNNER_PID_ENV)
            .env_remove(REACH_TEST_EXE_ENV)
            .output()
            .expect("run absent");
        assert!(absent.status.success());

        let bad_pid = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "bad_pid")
            .env(REACH_RUNNER_PID_ENV, "0")
            .env(REACH_TEST_EXE_ENV, &exe)
            .output()
            .expect("run bad_pid");
        assert!(bad_pid.status.success());

        let root_match = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "root_match")
            .env(REACH_RUNNER_PID_ENV, &self_pid)
            .env(REACH_TEST_EXE_ENV, &exe)
            .output()
            .expect("run root_match");
        assert!(root_match.status.success());

        let diff_exe = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "diff_exe")
            .env(REACH_RUNNER_PID_ENV, &self_pid)
            .env(REACH_TEST_EXE_ENV, "other-test-binary-name")
            .output()
            .expect("run diff_exe");
        assert!(diff_exe.status.success());

        #[cfg(unix)]
        {
            let diff_ppid = std::process::Command::new(&exe)
                .args(["--exact", test_name])
                .env(MODE_ENV, "diff_ppid")
                .env(
                    REACH_RUNNER_PID_ENV,
                    std::process::id().wrapping_add(99_999).to_string(),
                )
                .env(REACH_TEST_EXE_ENV, &exe)
                .output()
                .expect("run diff_ppid");
            assert!(diff_ppid.status.success());
        }
    }

    #[cfg(unix)]
    #[test]
    fn confined_child_ipc_degrades_permission_denied_only_for_non_root_child() {
        use std::os::unix::fs::PermissionsExt;

        const MODE_ENV: &str = "TURTLES_RUNTIME_TEST_CONFINED_MODE";
        if let Ok(mode) = std::env::var(MODE_ENV) {
            match mode.as_str() {
                "initial_reach_denied" => {
                    record_reach(1);
                    assert!(!should_probe_divergence());
                    record_divergence(2);
                }
                "initial_div_denied" => {
                    assert!(!should_probe_divergence());
                    record_divergence(1);
                    record_reach(2);
                }
                "post_init_reach_denied" => {
                    let reach_path =
                        PathBuf::from(std::env::var(REACH_OUT_ENV).expect("REACH_OUT_ENV"));
                    let parent = reach_path.parent().expect("parent");
                    record_reach(1);
                    fs::set_permissions(parent, fs::Permissions::from_mode(0o000))
                        .expect("chmod 000");
                    record_reach(2);
                    assert!(!should_probe_divergence());
                }
                "post_init_div_denied" => {
                    let div_path = PathBuf::from(
                        std::env::var(DIVERGENCE_OUT_ENV).expect("DIVERGENCE_OUT_ENV"),
                    );
                    let parent = div_path.parent().expect("parent");
                    assert!(should_probe_divergence());
                    record_divergence(1);
                    fs::set_permissions(parent, fs::Permissions::from_mode(0o000))
                        .expect("chmod 000");
                    record_divergence(2);
                    assert!(!should_probe_divergence());
                }
                "root_reach_denied" | "non_root_tamper_fatal" => {
                    record_reach(1);
                }
                other => panic!("unexpected mode: {other}"),
            }
            return;
        }

        let dir = TempDirGuard::new("confined-child");
        let denied_dir = dir.path.join("denied");
        fs::create_dir_all(&denied_dir).expect("create denied dir");
        let denied_reach = denied_dir.join("r.reach");
        let denied_div = denied_dir.join("d.divergence");
        fs::write(&denied_reach, b"").expect("create reach");
        fs::write(&denied_div, b"").expect("create div");
        fs::set_permissions(&denied_reach, fs::Permissions::from_mode(0o600)).expect("0600");
        fs::set_permissions(&denied_div, fs::Permissions::from_mode(0o600)).expect("0600");
        fs::set_permissions(&denied_dir, fs::Permissions::from_mode(0o000)).expect("0000");

        // Skip permission-denial assertions only if running as privileged root (uid 0).
        let is_denied_error = matches!(
            open_confined_reach_sink(denied_reach.to_str().expect("utf8")),
            Err(super::IpcOpenError::PermissionDenied(_))
        );
        if !is_denied_error {
            fs::set_permissions(&denied_dir, fs::Permissions::from_mode(0o700)).expect("restore");
            return;
        }

        let exe = std::env::current_exe().expect("current test exe");
        let under_self_host = std::env::var_os(MUTANT_ID_ENV).is_some()
            || std::env::var_os(REACH_RUNNER_PID_ENV).is_some();
        let test_name =
            "tests::confined_child_ipc_degrades_permission_denied_only_for_non_root_child";
        let other_pid = std::process::id().wrapping_add(77_777).to_string();

        for (mode, reach, div) in [
            ("initial_reach_denied", &denied_reach, &denied_div),
            ("initial_div_denied", &denied_reach, &denied_div),
        ] {
            let out = std::process::Command::new(&exe)
                .args(["--exact", test_name])
                .env(MODE_ENV, mode)
                .env(MUTANT_ID_ENV, "0")
                .env(REACH_OUT_ENV, reach)
                .env(DIVERGENCE_OUT_ENV, div)
                .env(REACH_RUNNER_PID_ENV, &other_pid)
                .env(REACH_TEST_EXE_ENV, "other-test-binary")
                .output()
                .expect("run initial denied mode");
            assert!(
                out.status.success(),
                "{mode} failed: {:?} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.stderr.is_empty());
            assert!(!String::from_utf8_lossy(&out.stdout).contains("turtles-runtime:"));
        }

        let root_out = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "root_reach_denied")
            .env(MUTANT_ID_ENV, "0")
            .env(REACH_OUT_ENV, &denied_reach)
            .env(REACH_RUNNER_PID_ENV, std::process::id().to_string())
            .env(REACH_TEST_EXE_ENV, &exe)
            .output()
            .expect("run root_reach_denied");
        assert_eq!(root_out.status.code(), Some(101));

        fs::set_permissions(&denied_dir, fs::Permissions::from_mode(0o700)).expect("restore");

        // Post-init confinement tests.
        let post_reach_dir = dir.path.join("post_reach");
        fs::create_dir_all(&post_reach_dir).expect("create post_reach");
        fs::set_permissions(&post_reach_dir, fs::Permissions::from_mode(0o700)).expect("0700");
        let post_reach = post_reach_dir.join("r.reach");
        fs::write(&post_reach, b"").expect("create post reach");
        fs::set_permissions(&post_reach, fs::Permissions::from_mode(0o600)).expect("0600");
        let out = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "post_init_reach_denied")
            .env(MUTANT_ID_ENV, "0")
            .env(REACH_OUT_ENV, &post_reach)
            .env(REACH_RUNNER_PID_ENV, &other_pid)
            .env(REACH_TEST_EXE_ENV, "other-test-binary")
            .output()
            .expect("run post_init_reach_denied");
        fs::set_permissions(&post_reach_dir, fs::Permissions::from_mode(0o700)).expect("restore");
        assert!(out.status.success());
        assert!(out.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&out.stdout).contains("turtles-runtime:"));
        let post_reach_raw = fs::read_to_string(&post_reach).expect("read");
        if !under_self_host {
            assert_eq!(post_reach_raw, "1\n");
        } else {
            assert!(
                post_reach_raw.lines().any(|l| l == "1"),
                "expected reach line \"1\", got {post_reach_raw:?}"
            );
        }

        let post_div_dir = dir.path.join("post_div");
        fs::create_dir_all(&post_div_dir).expect("create post_div");
        fs::set_permissions(&post_div_dir, fs::Permissions::from_mode(0o700)).expect("0700");
        let post_div = post_div_dir.join("d.divergence");
        fs::write(&post_div, b"").expect("create post div");
        fs::set_permissions(&post_div, fs::Permissions::from_mode(0o600)).expect("0600");
        let out = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "post_init_div_denied")
            .env(MUTANT_ID_ENV, "0")
            .env(DIVERGENCE_OUT_ENV, &post_div)
            .env(REACH_RUNNER_PID_ENV, &other_pid)
            .env(REACH_TEST_EXE_ENV, "other-test-binary")
            .output()
            .expect("run post_init_div_denied");
        fs::set_permissions(&post_div_dir, fs::Permissions::from_mode(0o700)).expect("restore");
        assert!(out.status.success());
        assert!(out.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&out.stdout).contains("turtles-runtime:"));
        assert_eq!(fs::read_to_string(&post_div).expect("read"), "0\n1\n");

        // Mode tamper inside non-root child binary must remain fail-closed exit 101.
        let loose = post_reach_dir.join("loose.reach");
        fs::write(&loose, b"").expect("create loose");
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).expect("0644");
        let tamper_out = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(MODE_ENV, "non_root_tamper_fatal")
            .env(MUTANT_ID_ENV, "0")
            .env(REACH_OUT_ENV, &loose)
            .env(REACH_RUNNER_PID_ENV, &other_pid)
            .env(REACH_TEST_EXE_ENV, "other-test-binary")
            .output()
            .expect("run non_root_tamper_fatal");
        assert_eq!(tamper_out.status.code(), Some(101));
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicUsize, Ordering as LoomOrdering};
    use loom::thread;

    use super::{
        DivergenceUnwindGuard, LOOM_DIVERGENCE_SINK, LoomDivergenceSink, ReachBitset,
        record_divergence, should_probe_divergence,
    };

    #[test]
    fn loom_reach_bitset_single_winner_same_id() {
        loom::model(|| {
            let bits = Arc::new(ReachBitset::<2>::new());
            let b1 = Arc::clone(&bits);
            let b2 = Arc::clone(&bits);

            let t1 = thread::spawn(move || b1.mark_reached(7));
            let t2 = thread::spawn(move || b2.mark_reached(7));

            let w1 = t1.join().expect("thread 1");
            let w2 = t2.join().expect("thread 2");
            assert_eq!(u8::from(w1) + u8::from(w2), 1);
            assert!(!bits.mark_reached(7));
        });
    }

    #[test]
    fn loom_reach_bitset_distinct_bits_same_word() {
        loom::model(|| {
            let bits = Arc::new(ReachBitset::<2>::new());
            let b1 = Arc::clone(&bits);
            let b2 = Arc::clone(&bits);

            let t1 = thread::spawn(move || b1.mark_reached(1));
            let t2 = thread::spawn(move || b2.mark_reached(2));

            let w1 = t1.join().expect("thread 1");
            let w2 = t2.join().expect("thread 2");
            assert!(w1, "bit 1 must be claimed without lost update");
            assert!(w2, "bit 2 must be claimed without lost update");
            assert!(!bits.mark_reached(1));
            assert!(!bits.mark_reached(2));
        });
    }

    #[test]
    fn loom_reach_bitset_word_boundary_idempotent() {
        loom::model(|| {
            let bits = Arc::new(ReachBitset::<2>::new());
            let b1 = Arc::clone(&bits);
            let b2 = Arc::clone(&bits);

            let t1 = thread::spawn(move || (b1.mark_reached(63), b1.mark_reached(64)));
            let t2 = thread::spawn(move || (b2.mark_reached(64), b2.mark_reached(63)));

            let (t1_63, t1_64) = t1.join().expect("thread 1");
            let (t2_64, t2_63) = t2.join().expect("thread 2");
            assert_eq!(u8::from(t1_63) + u8::from(t2_63), 1);
            assert_eq!(u8::from(t1_64) + u8::from(t2_64), 1);
            assert!(!bits.mark_reached(63));
            assert!(!bits.mark_reached(64));
            assert!(!bits.mark_reached(0));
        });
    }

    #[test]
    fn loom_reach_bitset_is_reached_observes_marked_bit() {
        loom::model(|| {
            let bits = Arc::new(ReachBitset::<2>::new());
            assert!(!bits.is_reached(0));
            assert!(!bits.is_reached(128));
            assert!(!bits.is_reached(super::MAX_MUTANT_ID + 1));
            assert!(!bits.is_reached(7));

            let b1 = Arc::clone(&bits);
            let b2 = Arc::clone(&bits);

            let t1 = thread::spawn(move || {
                let before = b1.is_reached(7);
                let marked = b1.mark_reached(7);
                (before, marked)
            });
            let t2 = thread::spawn(move || b2.mark_reached(7));

            let (before, w1) = t1.join().expect("thread 1");
            let w2 = t2.join().expect("thread 2");
            assert_eq!(u8::from(w1) + u8::from(w2), 1);
            if before {
                assert!(!w1);
                assert!(w2);
            }
            assert!(bits.is_reached(7));
            assert!(!bits.is_reached(8));
        });
    }

    #[test]
    fn loom_divergence_bitset_single_winner_and_hot_path() {
        loom::model(|| {
            let bits = Arc::new(ReachBitset::<2>::new());
            let winners_id_7 = Arc::new(AtomicUsize::new(0));
            let winners_id_8 = Arc::new(AtomicUsize::new(0));

            LOOM_DIVERGENCE_SINK.with(|slot| {
                *slot.borrow_mut() = Some(LoomDivergenceSink {
                    bitset: Arc::clone(&bits),
                    winners_id_7: Arc::clone(&winners_id_7),
                    winners_id_8: Arc::clone(&winners_id_8),
                });
            });

            assert!(should_probe_divergence());

            let b1 = Arc::clone(&bits);
            let w7_t1 = Arc::clone(&winners_id_7);

            // Thread 1 drops an armed DivergenceUnwindGuard (simulating unwind) and disarms another.
            let t1 = thread::spawn(move || {
                {
                    let disarmed = DivergenceUnwindGuard::new([9]);
                    disarmed.disarm();
                }
                {
                    let _armed = DivergenceUnwindGuard::new([7, 8]);
                    // Drops armed at scope exit, invoking record_divergence(7) and record_divergence(8).
                }
                if !b1.is_reached(7) && b1.mark_reached(7) {
                    w7_t1.fetch_add(1, LoomOrdering::AcqRel);
                }
            });

            // Thread 2 concurrently races via record_divergence(7) and direct ReachBitset check/mark.
            let b2 = Arc::clone(&bits);
            let w7_t2 = Arc::clone(&winners_id_7);
            let t2 = thread::spawn(move || {
                record_divergence(7);
                if !b2.is_reached(7) && b2.mark_reached(7) {
                    w7_t2.fetch_add(1, LoomOrdering::AcqRel);
                }
            });

            t1.join().expect("thread 1");
            t2.join().expect("thread 2");

            assert!(bits.is_reached(7), "id 7 must be marked diverged");
            assert!(
                bits.is_reached(8),
                "id 8 must be marked diverged by armed guard"
            );
            assert!(
                !bits.is_reached(9),
                "id 9 must stay unmarked after disarm()"
            );
            assert_eq!(
                winners_id_7.load(LoomOrdering::Acquire),
                1,
                "concurrent DivergenceUnwindGuard + record_divergence + hot-path bitset must have exactly one winner for id 7"
            );
            assert_eq!(
                winners_id_8.load(LoomOrdering::Acquire),
                1,
                "armed DivergenceUnwindGuard must claim id 8 exactly once"
            );
            assert!(!bits.mark_reached(7));
            assert!(!bits.mark_reached(8));

            LOOM_DIVERGENCE_SINK.with(|slot| {
                *slot.borrow_mut() = None;
            });
        });
    }
}
