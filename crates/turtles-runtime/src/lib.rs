#![forbid(unsafe_code)]

mod config;

#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};
use std::env::VarError;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU32, Ordering as StdOrdering};
#[cfg(not(loom))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

pub const MAX_WORKSPACE_MUTANT_SITES: u32 = 1_000_000;
pub const MAX_MUTANT_ID: u32 = config::MAX_MUTANT_ID;
pub const REACH_BITSET_WORDS: usize = config::WORDS;
pub const MUTANT_ID_ENV: &str = "TURTLES_MUTANT_ID";
pub const REACH_OUT_ENV: &str = "TURTLES_REACH_OUT";
pub const REACH_RUNNER_PID_ENV: &str = "TURTLES_REACH_RUNNER_PID";
pub const REACH_TEST_EXE_ENV: &str = "TURTLES_REACH_TEST_EXE";
#[cfg(unix)]
const FORKED_CHILD_SENTINEL_PID: u32 = u32::MAX;

const _: () = {
    assert!(config::MAX_MUTANT_ID <= MAX_WORKSPACE_MUTANT_SITES);
    assert!(config::WORDS == (config::MAX_MUTANT_ID as usize / 64) + 1);
    #[cfg(not(loom))]
    assert!(config::WORDS * std::mem::size_of::<AtomicU64>() <= 125 * 1024);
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
#[cfg(all(test, not(loom)))]
static FORK_CHECK_CALLS: AtomicU64 = AtomicU64::new(0);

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

#[cfg(any(unix, all(test, not(loom))))]
fn parse_runner_pid(raw: &str) -> Option<u32> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>().ok()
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
            Err(msg) => fail_closed(msg),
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
        Err(msg) => fail_closed(msg),
    };
    if file.write_all(line).is_err() || file.flush().is_err() {
        fail_closed("failed to flush reach sink");
    }
    drop(file);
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

fn validate_reach_path_str(raw: &str) -> Result<&Path, &'static str> {
    if raw.is_empty() {
        return Err("invalid TURTLES_REACH_OUT: empty path");
    }

    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || raw.chars().any(|c| (0x80..=0x9f).contains(&u32::from(c)))
    {
        return Err("invalid TURTLES_REACH_OUT: control character in path");
    }

    if raw.ends_with('/') || raw.ends_with('\\') {
        return Err("invalid TURTLES_REACH_OUT: path must name a regular file");
    }

    for seg in raw.split(['/', '\\']) {
        if seg == ".." {
            return Err("invalid TURTLES_REACH_OUT: parent traversal forbidden");
        }
        if seg == "." {
            return Err("invalid TURTLES_REACH_OUT: current-dir segment forbidden");
        }
    }

    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err("invalid TURTLES_REACH_OUT: path must be absolute");
    }

    for component in path.components() {
        match component {
            Component::ParentDir => {
                return Err("invalid TURTLES_REACH_OUT: parent traversal forbidden");
            }
            Component::CurDir => {
                return Err("invalid TURTLES_REACH_OUT: current-dir segment forbidden");
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {}
        }
    }

    if path.parent().is_none() || path.file_name().is_none() {
        return Err("invalid TURTLES_REACH_OUT: path must include parent directory and file name");
    }

    Ok(path)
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

fn open_confined_reach_sink(raw: &str) -> Result<File, &'static str> {
    let path = validate_reach_path_str(raw)?;
    let Some(parent) = path.parent() else {
        return Err("invalid TURTLES_REACH_OUT: missing parent directory");
    };

    // Check immediate parent directory only (never walk OS ancestor symlinks like /var -> /private/var).
    let Ok(parent_meta) = fs::symlink_metadata(parent) else {
        return Err("invalid TURTLES_REACH_OUT: parent directory unavailable");
    };
    if is_symlink_or_reparse(&parent_meta) {
        return Err("invalid TURTLES_REACH_OUT: parent directory is a symlink or reparse point");
    }
    if !parent_meta.file_type().is_dir() {
        return Err("invalid TURTLES_REACH_OUT: parent path is not a directory");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let Ok(parent_handle) = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(parent)
        else {
            return Err("invalid TURTLES_REACH_OUT: parent directory open rejected");
        };
        let Ok(handle_meta) = parent_handle.metadata() else {
            return Err("invalid TURTLES_REACH_OUT: parent directory metadata unavailable");
        };
        if is_symlink_or_reparse(&handle_meta) || !handle_meta.file_type().is_dir() {
            return Err("invalid TURTLES_REACH_OUT: parent directory failed confinement check");
        }
        if (handle_meta.permissions().mode() & 0o777) != 0o700 {
            return Err("invalid TURTLES_REACH_OUT: parent directory permissions must be 0700");
        }
    }

    let Ok(file_meta) = fs::symlink_metadata(path) else {
        return Err("invalid TURTLES_REACH_OUT: reach file does not exist or is inaccessible");
    };
    if is_symlink_or_reparse(&file_meta) {
        return Err("invalid TURTLES_REACH_OUT: reach file is a symlink or reparse point");
    }
    if !file_meta.file_type().is_file() {
        return Err("invalid TURTLES_REACH_OUT: reach path is not a regular file");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (file_meta.permissions().mode() & 0o777) != 0o600 {
            return Err("invalid TURTLES_REACH_OUT: reach file permissions must be 0600");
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

    let Ok(file) = opts.open(path) else {
        return Err("invalid TURTLES_REACH_OUT: confined append open failed");
    };
    let Ok(handle_meta) = file.metadata() else {
        return Err("invalid TURTLES_REACH_OUT: reach file handle metadata unavailable");
    };
    if is_symlink_or_reparse(&handle_meta) || !handle_meta.file_type().is_file() {
        return Err("invalid TURTLES_REACH_OUT: reach file failed handle confinement check");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (handle_meta.permissions().mode() & 0o777) != 0o600 {
            return Err("invalid TURTLES_REACH_OUT: reach file handle permissions must be 0600");
        }
    }

    Ok(file)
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
        FORK_CHECK_CALLS, MAX_MUTANT_ID, MAX_WORKSPACE_MUTANT_SITES, MUTANT_ID_ENV, REACH_OUT_ENV,
        REACH_PATH, REACH_RUNNER_PID_ENV, REACH_TEST_EXE_ENV, REACH_WRITE_LOCK, ROOT_PID,
        ReachBitset, active_mutant, ensure_root_pid_in, format_u32_line, is_forked_child_process,
        is_symlink_or_reparse, open_confined_reach_sink, parse_mutant_id, parse_runner_pid,
        record_reach, validate_reach_path_str,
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

        // 3. Warm fork cached-site & unreached-site safety while REACH_WRITE_LOCK is held.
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
}

#[cfg(all(test, loom))]
mod loom_tests {
    use loom::sync::Arc;
    use loom::thread;

    use super::ReachBitset;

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
}
