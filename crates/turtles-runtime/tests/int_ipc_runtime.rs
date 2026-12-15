use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(label: &str) -> Self {
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(&base).expect("create CARGO_TARGET_TMPDIR");
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!(
            "turtles-rt-int-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create per-test temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn rustc_bin() -> PathBuf {
    std::env::var_os("RUSTC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("rustc"))
}

fn compile_standalone_runtime_and_harness(dir: &Path, main_src: &str) -> PathBuf {
    let runtime_lib = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs");
    let runtime_src = fs::read_to_string(&runtime_lib).expect("read runtime src/lib.rs");
    let self_hosted = runtime_src.contains("::__turtles_runtime::");

    let main_rs = dir.join("harness.rs");
    let bin_name = if cfg!(windows) {
        "harness.exe"
    } else {
        "harness"
    };
    let bin = dir.join(bin_name);

    let mut bin_cmd = Command::new(rustc_bin());
    bin_cmd.args(["--edition=2024", "-F", "unsafe-code", "-D", "warnings"]);

    if self_hosted {
        let stub_rs = dir.join("outer_runtime_stub.rs");
        fs::write(
            &stub_rs,
            "#![forbid(unsafe_code)]\n\
pub fn active_mutant() -> u32 { 0 }\n\
pub fn record_reach(_id: u32) {}\n\
pub fn record_and_is_not_active(_id: u32) -> bool { true }\n\
pub fn should_probe_divergence() -> bool { false }\n\
pub fn record_divergence(_id: u32) {}\n\
pub struct DivergenceUnwindGuard<const N: usize>;\n\
impl<const N: usize> DivergenceUnwindGuard<N> {\n\
    pub const fn new(_ids: [u32; N]) -> Self { Self }\n\
    pub fn disarm(self) {}\n\
}\n\
pub struct CompareProbe<'a, L: ?Sized, R: ?Sized>(pub &'a L, pub &'a R);\n\
pub trait PrimitiveCompareProbe { fn probe_ord_arm(&self, _id: u32, _orig: bool, _op: u8); }\n\
pub trait FallbackCompareProbe { fn probe_ord_arm(&self, _id: u32, _orig: bool, _op: u8); }\n\
impl<L: ?Sized, R: ?Sized> FallbackCompareProbe for CompareProbe<'_, L, R> {\n\
    fn probe_ord_arm(&self, _id: u32, _orig: bool, _op: u8) {}\n\
}\n",
        )
        .expect("write outer runtime stub");
        let stub_rlib = dir.join("lib__turtles_runtime.rlib");
        let stub_out = Command::new(rustc_bin())
            .args([
                "--edition=2024",
                "--crate-type=lib",
                "--crate-name=__turtles_runtime",
                "-F",
                "unsafe-code",
                "-D",
                "warnings",
            ])
            .arg(&stub_rs)
            .arg("-o")
            .arg(&stub_rlib)
            .output()
            .expect("compile outer runtime stub");
        assert!(
            stub_out.status.success(),
            "outer runtime stub rustc failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&stub_out.stdout),
            String::from_utf8_lossy(&stub_out.stderr),
        );

        let under_test_rlib = dir.join("libturtles_runtime_under_test.rlib");
        let mut stub_extern = std::ffi::OsString::from("__turtles_runtime=");
        stub_extern.push(&stub_rlib);
        let rt_out = Command::new(rustc_bin())
            .args([
                "--edition=2024",
                "--crate-type=lib",
                "--crate-name=turtles_runtime_under_test",
                "-F",
                "unsafe-code",
            ])
            .arg("--extern")
            .arg(&stub_extern)
            .arg(&runtime_lib)
            .arg("-o")
            .arg(&under_test_rlib)
            .output()
            .expect("compile self-hosted turtles_runtime_under_test");
        assert!(
            rt_out.status.success(),
            "self-hosted runtime rustc failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&rt_out.stdout),
            String::from_utf8_lossy(&rt_out.stderr),
        );

        let aliased_src =
            format!("use turtles_runtime_under_test as __turtles_runtime;\n{main_src}");
        fs::write(&main_rs, aliased_src).expect("write child harness source");

        let mut extern_arg = std::ffi::OsString::from("turtles_runtime_under_test=");
        extern_arg.push(&under_test_rlib);
        let mut dep_arg = std::ffi::OsString::from("dependency=");
        dep_arg.push(dir);
        bin_cmd
            .arg("--extern")
            .arg(&extern_arg)
            .arg("-L")
            .arg(&dep_arg);
    } else {
        let rlib = dir.join("lib__turtles_runtime.rlib");
        let rt_out = Command::new(rustc_bin())
            .args([
                "--edition=2024",
                "--crate-type=lib",
                "--crate-name=__turtles_runtime",
                "-F",
                "unsafe-code",
                "-D",
                "warnings",
            ])
            .arg(&runtime_lib)
            .arg("-o")
            .arg(&rlib)
            .output()
            .expect("compile standalone __turtles_runtime");
        assert!(
            rt_out.status.success(),
            "standalone runtime rustc failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&rt_out.stdout),
            String::from_utf8_lossy(&rt_out.stderr),
        );

        fs::write(&main_rs, main_src).expect("write child harness source");

        let mut extern_arg = std::ffi::OsString::from("__turtles_runtime=");
        extern_arg.push(&rlib);
        bin_cmd.arg("--extern").arg(&extern_arg);
    }

    let bin_out = bin_cmd
        .arg(&main_rs)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("compile child harness");
    assert!(
        bin_out.status.success(),
        "child harness rustc failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&bin_out.stdout),
        String::from_utf8_lossy(&bin_out.stderr),
    );

    bin
}

fn create_confined_reach_file(dir: &Path, name: &str) -> PathBuf {
    let reach_dir = dir.join("reach");
    fs::create_dir_all(&reach_dir).expect("create reach dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&reach_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 reach dir");
    }

    let reach_file = reach_dir.join(name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&reach_file).expect("create 0600 reach file");
    drop(file);
    reach_file
}

#[test]
fn active_mutant_baseline_and_concurrent_determinism_with_zero_output() {
    let tmp = TestTempDir::new("active-mutant");
    let bin = compile_standalone_runtime_and_harness(
        tmp.path(),
        r#"
use std::sync::{Arc, Barrier};
use std::thread;

fn main() {
    let expected: u32 = std::env::args()
        .nth(1)
        .expect("expected id arg")
        .parse()
        .expect("parse expected id");

    assert_eq!(__turtles_runtime::active_mutant(), expected);
    assert_eq!(__turtles_runtime::active_mutant(), expected);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..32 {
                assert_eq!(__turtles_runtime::active_mutant(), expected);
            }
        }));
    }
    for handle in handles {
        handle.join().expect("join thread");
    }
}
"#,
    );

    // Unset TURTLES_MUTANT_ID -> 0
    let unset_out = Command::new(&bin)
        .arg("0")
        .env_remove("TURTLES_MUTANT_ID")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .output()
        .expect("run baseline unset");
    assert!(
        unset_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&unset_out.stderr)
    );
    assert!(unset_out.stdout.is_empty(), "runtime must emit zero stdout");
    assert!(unset_out.stderr.is_empty(), "expected empty stderr");

    for (raw, expected) in [("0", "0"), ("42", "42"), ("1000000", "1000000")] {
        let out = Command::new(&bin)
            .arg(expected)
            .env("TURTLES_MUTANT_ID", raw)
            .env_remove("TURTLES_REACH_OUT")
            .env_remove("TURTLES_DIVERGENCE_OUT")
            .output()
            .expect("run active_mutant check");
        assert!(
            out.status.success(),
            "active_mutant failed for {raw:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "runtime must emit zero stdout");
        assert!(out.stderr.is_empty(), "expected empty stderr");
    }
}

#[test]
fn concurrent_baseline_reach_deduplicates_flushes_before_exit_and_ignores_bounds() {
    let tmp = TestTempDir::new("reach-concurrent");
    let reach_file = create_confined_reach_file(tmp.path(), "baseline.reach");
    let bin = compile_standalone_runtime_and_harness(
        tmp.path(),
        r#"
use std::sync::{Arc, Barrier};
use std::thread;

fn main() {
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            __turtles_runtime::record_reach(0);
            __turtles_runtime::record_reach(__turtles_runtime::MAX_MUTANT_ID + 1);
            for id in 1..=256 {
                __turtles_runtime::record_reach(id);
                __turtles_runtime::record_reach(id);
            }
        }));
    }
    for handle in handles {
        handle.join().expect("join thread");
    }
    // Immediate process exit without unwinding verifies reach writes were flushed synchronously.
    std::process::exit(0);
}
"#,
    );

    let out = Command::new(&bin)
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &reach_file)
        .output()
        .expect("run concurrent reach harness");
    assert!(
        out.status.success(),
        "reach harness failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty(), "runtime must emit zero stdout");
    assert!(out.stderr.is_empty(), "expected empty stderr");

    let raw = fs::read_to_string(&reach_file).expect("read reach file");
    assert!(
        raw.ends_with('\n'),
        "reach output must end with trailing newline"
    );
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(
        lines.len(),
        256,
        "each ID in 1..=256 must be emitted exactly once with zero interleaving"
    );
    let parsed: BTreeSet<u32> = lines
        .iter()
        .map(|line| {
            assert!(
                !line.is_empty()
                    && !line.starts_with('0')
                    && line.bytes().all(|b| b.is_ascii_digit()),
                "corrupted or interleaved reach line: {line:?}"
            );
            line.parse::<u32>().expect("valid u32 line")
        })
        .collect();
    let expected: BTreeSet<u32> = (1..=256).collect();
    assert_eq!(parsed, expected);
}

#[test]
fn mutant_mode_ignores_reach_out_and_unset_reach_out_is_silent_noop() {
    let tmp = TestTempDir::new("mutant-ignore");
    let valid_reach = create_confined_reach_file(tmp.path(), "should-stay-empty.reach");
    let missing_reach = tmp.path().join("reach/does-not-exist.reach");

    let bin = compile_standalone_runtime_and_harness(
        tmp.path(),
        r#"
fn main() {
    __turtles_runtime::record_reach(0);
    __turtles_runtime::record_reach(1);
    __turtles_runtime::record_reach(42);
    __turtles_runtime::record_reach(__turtles_runtime::MAX_MUTANT_ID + 1);
}
"#,
    );

    // Mutant mode with a valid pre-created reach file writes zero bytes.
    let mutant_valid = Command::new(&bin)
        .env("TURTLES_MUTANT_ID", "7")
        .env("TURTLES_REACH_OUT", &valid_reach)
        .output()
        .expect("run mutant with valid reach path");
    assert!(
        mutant_valid.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&mutant_valid.stderr)
    );
    assert!(mutant_valid.stdout.is_empty());
    assert!(mutant_valid.stderr.is_empty());
    assert_eq!(
        fs::read(&valid_reach).expect("read reach file").len(),
        0,
        "mutant mode must perform zero writes to TURTLES_REACH_OUT"
    );

    // Mutant mode with a nonexistent (or invalid) reach path completely ignores TURTLES_REACH_OUT.
    let mutant_missing = Command::new(&bin)
        .env("TURTLES_MUTANT_ID", "7")
        .env("TURTLES_REACH_OUT", &missing_reach)
        .output()
        .expect("run mutant with missing reach path");
    assert!(
        mutant_missing.status.success(),
        "mutant mode must ignore TURTLES_REACH_OUT without opening it: {}",
        String::from_utf8_lossy(&mutant_missing.stderr)
    );
    assert!(mutant_missing.stdout.is_empty());
    assert!(mutant_missing.stderr.is_empty());

    // Mutant mode with a symlinked reach path also completely ignores TURTLES_REACH_OUT.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link = tmp.path().join("reach/symlink.reach");
        symlink(&valid_reach, &link).expect("create symlink");
        let mutant_link = Command::new(&bin)
            .env("TURTLES_MUTANT_ID", "7")
            .env("TURTLES_REACH_OUT", &link)
            .output()
            .expect("run mutant with symlink reach path");
        assert!(
            mutant_link.status.success(),
            "mutant mode must ignore symlink TURTLES_REACH_OUT: {}",
            String::from_utf8_lossy(&mutant_link.stderr)
        );
        assert!(mutant_link.stdout.is_empty());
        assert!(mutant_link.stderr.is_empty());
    }

    // Baseline mode with unset TURTLES_REACH_OUT is a silent no-op.
    let baseline_unset = Command::new(&bin)
        .env("TURTLES_MUTANT_ID", "0")
        .env_remove("TURTLES_REACH_OUT")
        .output()
        .expect("run baseline with unset reach out");
    assert!(
        baseline_unset.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&baseline_unset.stderr)
    );
    assert!(baseline_unset.stdout.is_empty());
    assert!(baseline_unset.stderr.is_empty());
}

#[test]
fn record_reach_leaves_zero_open_fd_or_handle_delta_across_baseline_cwd_and_mutant() {
    let tmp = TestTempDir::new("zero-fd-delta");
    let baseline_reach = create_confined_reach_file(tmp.path(), "zero-fd-baseline-probe.reach");
    let mutant_reach = create_confined_reach_file(tmp.path(), "zero-fd-mutant-probe.reach");
    let alt_cwd = tmp.path().join("alt-cwd");
    fs::create_dir_all(&alt_cwd).expect("create alt cwd");

    let bin = compile_standalone_runtime_and_harness(
        tmp.path(),
        r#"
use std::path::PathBuf;

struct FdProbe {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    baseline_fds: usize,
    #[cfg(any(target_os = "linux", windows))]
    reach_path: PathBuf,
}

#[cfg(target_os = "linux")]
fn count_open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .count()
}

#[cfg(target_os = "macos")]
fn count_open_fds() -> usize {
    std::fs::read_dir("/dev/fd")
        .expect("read /dev/fd")
        .count()
}

impl FdProbe {
    fn capture(reach_path: PathBuf) -> Self {
        #[cfg(not(any(target_os = "linux", windows)))]
        let _ = reach_path;
        let probe = Self {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            baseline_fds: count_open_fds(),
            #[cfg(any(target_os = "linux", windows))]
            reach_path,
        };
        probe.assert_zero_delta("initial");
        probe
    }

    fn assert_zero_delta(&self, phase: &str) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let now = count_open_fds();
            assert_eq!(
                now, self.baseline_fds,
                "open fd delta detected during {phase}: before={}, after={now}",
                self.baseline_fds
            );
        }

        #[cfg(target_os = "linux")]
        {
            let target_name = self.reach_path.file_name().expect("reach file name");
            for entry in std::fs::read_dir("/proc/self/fd").expect("read /proc/self/fd") {
                if let Ok(entry) = entry
                    && let Ok(link) = std::fs::read_link(entry.path())
                {
                    assert_ne!(
                        link.file_name(),
                        Some(target_name),
                        "retained fd targeting reach file during {phase}: {}",
                        link.display()
                    );
                }
            }
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let exclusive = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&self.reach_path)
                .unwrap_or_else(|err| {
                    panic!("exclusive share_mode(0) open failed during {phase}: {err}")
                });
            drop(exclusive);
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = phase;
        }
    }
}

fn main() {
    let alt_cwd = PathBuf::from(std::env::args().nth(1).expect("alt cwd arg"));
    let reach_path = PathBuf::from(std::env::var("TURTLES_REACH_OUT").expect("TURTLES_REACH_OUT"));
    let probe = FdProbe::capture(reach_path);

    __turtles_runtime::record_reach(1);
    probe.assert_zero_delta("first-hit-init");

    __turtles_runtime::record_reach(2);
    __turtles_runtime::record_reach(3);
    __turtles_runtime::record_reach(42);
    probe.assert_zero_delta("distinct-hits");

    __turtles_runtime::record_reach(1);
    __turtles_runtime::record_reach(42);
    probe.assert_zero_delta("duplicate-hits");

    std::env::set_current_dir(&alt_cwd).expect("change cwd");
    __turtles_runtime::record_reach(99);
    probe.assert_zero_delta("post-cwd-change");
}
"#,
    );

    // Baseline mode: zero FD delta across init, distinct, duplicate, and CWD change.
    let base_out = Command::new(&bin)
        .arg(&alt_cwd)
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &baseline_reach)
        .output()
        .expect("run zero-fd baseline harness");
    assert!(
        base_out.status.success(),
        "baseline zero-fd harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&base_out.stdout),
        String::from_utf8_lossy(&base_out.stderr),
    );
    assert!(base_out.stdout.is_empty());
    assert!(base_out.stderr.is_empty());

    let parsed: BTreeSet<u32> = fs::read_to_string(&baseline_reach)
        .expect("read baseline reach")
        .lines()
        .map(|l| l.parse::<u32>().expect("u32 line"))
        .collect();
    assert_eq!(parsed, BTreeSet::from([1, 2, 3, 42, 99]));

    // Mutant mode: zero FD delta and zero bytes written.
    let mut_out = Command::new(&bin)
        .arg(&alt_cwd)
        .env("TURTLES_MUTANT_ID", "7")
        .env("TURTLES_REACH_OUT", &mutant_reach)
        .output()
        .expect("run zero-fd mutant harness");
    assert!(
        mut_out.status.success(),
        "mutant zero-fd harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&mut_out.stdout),
        String::from_utf8_lossy(&mut_out.stderr),
    );
    assert!(mut_out.stdout.is_empty());
    assert!(mut_out.stderr.is_empty());
    assert_eq!(fs::read(&mutant_reach).expect("read mutant reach").len(), 0);
}

#[test]
fn concurrent_reach_flush_survives_abort_and_exit_with_zero_fd_delta() {
    let tmp = TestTempDir::new("concurrent-abort-exit");
    let exit_reach = create_confined_reach_file(tmp.path(), "concurrent-exit.reach");
    let abort_reach = create_confined_reach_file(tmp.path(), "concurrent-abort.reach");

    let bin = compile_standalone_runtime_and_harness(
        tmp.path(),
        r#"
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;

#[cfg(target_os = "linux")]
fn count_open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .count()
}

#[cfg(target_os = "macos")]
fn count_open_fds() -> usize {
    std::fs::read_dir("/dev/fd")
        .expect("read /dev/fd")
        .count()
}

fn main() {
    let mode = std::env::args().nth(1).expect("mode arg");
    let reach_path = PathBuf::from(std::env::var("TURTLES_REACH_OUT").expect("TURTLES_REACH_OUT"));

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let before_fds = count_open_fds();

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for id in 1..=256 {
                __turtles_runtime::record_reach(id);
                __turtles_runtime::record_reach(id);
            }
        }));
    }
    for handle in handles {
        handle.join().expect("join thread");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert_eq!(count_open_fds(), before_fds, "open fd delta after concurrent reach");

    #[cfg(target_os = "linux")]
    {
        let target_name = reach_path.file_name().expect("reach filename");
        for entry in std::fs::read_dir("/proc/self/fd").expect("read /proc/self/fd") {
            if let Ok(entry) = entry
                && let Ok(link) = std::fs::read_link(entry.path())
            {
                assert_ne!(link.file_name(), Some(target_name));
            }
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let exclusive = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&reach_path)
            .expect("exclusive open after concurrent reach");
        drop(exclusive);
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = reach_path;
    }

    match mode.as_str() {
        "exit" => std::process::exit(0),
        "abort" => std::process::abort(),
        other => panic!("unexpected mode: {other}"),
    }
}
"#,
    );

    let verify_reach_256 = |path: &Path| {
        let raw = fs::read_to_string(path).expect("read reach file");
        assert!(raw.ends_with('\n'), "reach output must end with newline");
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(
            lines.len(),
            256,
            "expected exactly 256 deduplicated lines, got {}",
            lines.len()
        );
        let parsed: BTreeSet<u32> = lines
            .iter()
            .map(|line| {
                assert!(
                    !line.is_empty()
                        && !line.starts_with('0')
                        && line.bytes().all(|b| b.is_ascii_digit()),
                    "malformed or interleaved line: {line:?}"
                );
                line.parse::<u32>().expect("u32 line")
            })
            .collect();
        let expected: BTreeSet<u32> = (1..=256).collect();
        assert_eq!(parsed, expected);
    };

    let exit_out = Command::new(&bin)
        .arg("exit")
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &exit_reach)
        .output()
        .expect("run concurrent exit harness");
    assert!(
        exit_out.status.success(),
        "concurrent exit harness failed: {}",
        String::from_utf8_lossy(&exit_out.stderr)
    );
    assert!(exit_out.stdout.is_empty());
    assert!(exit_out.stderr.is_empty());
    verify_reach_256(&exit_reach);

    let abort_out = Command::new(&bin)
        .arg("abort")
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &abort_reach)
        .output()
        .expect("run concurrent abort harness");
    assert!(
        !abort_out.status.success(),
        "abort harness must terminate abnormally"
    );
    assert!(abort_out.stdout.is_empty());
    verify_reach_256(&abort_reach);
}

#[test]
fn parent_reach_records_with_runner_anchor_while_cold_fork_child_skips_without_fs() {
    let tmp = TestTempDir::new("parent-vs-cold-fork");
    let reach_file = create_confined_reach_file(tmp.path(), "parent-anchor.reach");
    let bin = compile_standalone_runtime_and_harness(
        tmp.path(),
        r#"
fn main() {
    assert_eq!(__turtles_runtime::active_mutant(), 0);
    __turtles_runtime::record_reach(11);
    __turtles_runtime::record_reach(11);
    __turtles_runtime::record_reach(29);
}
"#,
    );

    // Direct baseline child (ppid == TURTLES_REACH_RUNNER_PID) records reach cleanly.
    let direct_out = Command::new(&bin)
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &reach_file)
        .env("TURTLES_REACH_RUNNER_PID", std::process::id().to_string())
        .env("TURTLES_REACH_TEST_EXE", &bin)
        .output()
        .expect("run direct anchored baseline harness");
    assert!(
        direct_out.status.success(),
        "direct anchored baseline harness failed: {}",
        String::from_utf8_lossy(&direct_out.stderr)
    );
    assert!(direct_out.stdout.is_empty());
    assert!(direct_out.stderr.is_empty());
    let parsed: BTreeSet<u32> = fs::read_to_string(&reach_file)
        .expect("read anchored reach file")
        .lines()
        .map(|l| l.parse::<u32>().expect("u32 line"))
        .collect();
    assert_eq!(parsed, BTreeSet::from([11, 29]));

    // Cold forked test-binary child (ppid != TURTLES_REACH_RUNNER_PID, argv[0] == TURTLES_REACH_TEST_EXE)
    // skips record_reach() with zero FS syscalls even when TURTLES_REACH_OUT is invalid/inaccessible.
    #[cfg(unix)]
    {
        let other_runner_pid = if std::process::id() == 1 { 2 } else { 1 };
        let cold_fork_out = Command::new(&bin)
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_REACH_OUT", "relative/unconfined-blocked.reach")
            .env("TURTLES_REACH_RUNNER_PID", other_runner_pid.to_string())
            .env("TURTLES_REACH_TEST_EXE", &bin)
            .output()
            .expect("run cold fork skip harness");
        assert!(
            cold_fork_out.status.success(),
            "cold fork skip harness must not fail closed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&cold_fork_out.stdout),
            String::from_utf8_lossy(&cold_fork_out.stderr)
        );
        assert!(cold_fork_out.stdout.is_empty());
        assert!(cold_fork_out.stderr.is_empty());
    }
}

#[test]
fn hot_path_tight_loop_and_post_fork_safety() {
    let tmp = TestTempDir::new("hot-path-tight-loop");
    let baseline_reach = create_confined_reach_file(tmp.path(), "tight-loop-baseline.reach");
    let non_test_reach = create_confined_reach_file(tmp.path(), "tight-loop-non-test.reach");
    let bin = compile_standalone_runtime_and_harness(
        tmp.path(),
        r#"
fn main() {
    let expected: u32 = std::env::args()
        .nth(1)
        .expect("expected active_mutant arg")
        .parse()
        .expect("parse expected id");
    let iters: usize = std::env::args()
        .nth(2)
        .expect("iterations arg")
        .parse()
        .expect("parse iterations");

    let sites = [1u32, 63, 64, 128];
    for _ in 0..iters {
        for &id in &sites {
            assert_eq!(__turtles_runtime::active_mutant(), expected);
            __turtles_runtime::record_reach(id);
        }
    }
}
"#,
    );

    // 1. Baseline mode: 50,000 tight-loop iterations across sites [1, 63, 64, 128].
    let base_out = Command::new(&bin)
        .args(["0", "50000"])
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &baseline_reach)
        .env("TURTLES_REACH_RUNNER_PID", std::process::id().to_string())
        .env("TURTLES_REACH_TEST_EXE", &bin)
        .output()
        .expect("run baseline tight-loop harness");
    assert!(
        base_out.status.success(),
        "baseline tight-loop harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&base_out.stdout),
        String::from_utf8_lossy(&base_out.stderr),
    );
    assert!(base_out.stdout.is_empty());
    assert!(base_out.stderr.is_empty());
    let base_lines: Vec<u32> = fs::read_to_string(&baseline_reach)
        .expect("read baseline tight-loop reach file")
        .lines()
        .map(|line| line.parse::<u32>().expect("u32 line"))
        .collect();
    assert_eq!(base_lines, vec![1, 63, 64, 128]);

    // 2. Mutant mode: 50,000 tight-loop iterations with invalid/unconfined TURTLES_REACH_OUT ignored.
    let mut_out = Command::new(&bin)
        .args(["17", "50000"])
        .env("TURTLES_MUTANT_ID", "17")
        .env("TURTLES_REACH_OUT", "relative/unconfined-ignored.reach")
        .env_remove("TURTLES_REACH_RUNNER_PID")
        .env_remove("TURTLES_REACH_TEST_EXE")
        .output()
        .expect("run mutant tight-loop harness");
    assert!(
        mut_out.status.success(),
        "mutant tight-loop harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&mut_out.stdout),
        String::from_utf8_lossy(&mut_out.stderr),
    );
    assert!(mut_out.stdout.is_empty());
    assert!(mut_out.stderr.is_empty());

    // 3. Non-test child binary (argv[0] != TURTLES_REACH_TEST_EXE) still records reach cleanly.
    let other_runner_pid = if std::process::id() == 1 { 2 } else { 1 };
    let non_test_out = Command::new(&bin)
        .args(["0", "1000"])
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &non_test_reach)
        .env("TURTLES_REACH_RUNNER_PID", other_runner_pid.to_string())
        .env("TURTLES_REACH_TEST_EXE", "/nonexistent/other-test-bin")
        .output()
        .expect("run non-test child tight-loop harness");
    assert!(
        non_test_out.status.success(),
        "non-test child tight-loop harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&non_test_out.stdout),
        String::from_utf8_lossy(&non_test_out.stderr),
    );
    assert!(non_test_out.stdout.is_empty());
    assert!(non_test_out.stderr.is_empty());
    let non_test_lines: Vec<u32> = fs::read_to_string(&non_test_reach)
        .expect("read non-test reach file")
        .lines()
        .map(|line| line.parse::<u32>().expect("u32 line"))
        .collect();
    assert_eq!(non_test_lines, vec![1, 63, 64, 128]);

    // 4. Unix cold-fork child (ppid != runner_pid, argv[0] == TURTLES_REACH_TEST_EXE, invalid reach path)
    // completes 1,000 iterations with zero FS/stdout/stderr and exit 0.
    #[cfg(unix)]
    {
        let cold_fork_out = Command::new(&bin)
            .args(["0", "1000"])
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_REACH_OUT", "relative/unconfined-cold-fork.reach")
            .env("TURTLES_REACH_RUNNER_PID", other_runner_pid.to_string())
            .env("TURTLES_REACH_TEST_EXE", &bin)
            .output()
            .expect("run cold-fork tight-loop harness");
        assert!(
            cold_fork_out.status.success(),
            "cold-fork tight-loop harness failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&cold_fork_out.stdout),
            String::from_utf8_lossy(&cold_fork_out.stderr),
        );
        assert!(cold_fork_out.stdout.is_empty());
        assert!(cold_fork_out.stderr.is_empty());
    }
}

#[test]
fn scaled_bitset_and_record_and_is_not_active() {
    let tmp = TestTempDir::new("scaled-bitset-rna");
    let baseline_reach = create_confined_reach_file(tmp.path(), "scaled-baseline.reach");
    let fail_closed_reach = create_confined_reach_file(tmp.path(), "scaled-fail-closed.reach");
    let bin = compile_standalone_runtime_and_harness(
        tmp.path(),
        r#"
fn main() {
    let mode = std::env::args().nth(1).expect("mode arg");
    let max_id = __turtles_runtime::MAX_WORKSPACE_MUTANT_SITES;
    assert_eq!(__turtles_runtime::MAX_MUTANT_ID, max_id);
    let probe_ids = [1u32, 63, 64, 65, 100_000, max_id];

    match mode.as_str() {
        "baseline" => {
            assert_eq!(__turtles_runtime::active_mutant(), 0);
            assert!(__turtles_runtime::record_and_is_not_active(0));
            assert!(__turtles_runtime::record_and_is_not_active(max_id + 1));
            for _ in 0..4 {
                for &id in &probe_ids {
                    assert!(__turtles_runtime::record_and_is_not_active(id));
                }
            }
        }
        "mutant" => {
            let active: u32 = std::env::args()
                .nth(2)
                .expect("active id arg")
                .parse()
                .expect("parse active id");
            assert_eq!(__turtles_runtime::active_mutant(), active);
            assert!(!__turtles_runtime::record_and_is_not_active(active));
            assert!(__turtles_runtime::record_and_is_not_active(0));
            assert!(__turtles_runtime::record_and_is_not_active(max_id + 1));
            for &id in &probe_ids {
                if id != active {
                    assert!(__turtles_runtime::record_and_is_not_active(id));
                }
            }
        }
        "cold_fork" => {
            assert_eq!(__turtles_runtime::active_mutant(), 0);
            for &id in &probe_ids {
                assert!(__turtles_runtime::record_and_is_not_active(id));
            }
        }
        "fail_closed" => {
            let _ = __turtles_runtime::record_and_is_not_active(1);
            unreachable!("invalid TURTLES_MUTANT_ID must exit(101) before returning");
        }
        other => panic!("unexpected mode: {other}"),
    }
}
"#,
    );

    // 1. Baseline mode: scaled upper-bound reach recording + zero stdout/stderr.
    let base_out = Command::new(&bin)
        .arg("baseline")
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &baseline_reach)
        .env("TURTLES_REACH_RUNNER_PID", std::process::id().to_string())
        .env("TURTLES_REACH_TEST_EXE", &bin)
        .output()
        .expect("run scaled baseline harness");
    assert!(
        base_out.status.success(),
        "scaled baseline harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&base_out.stdout),
        String::from_utf8_lossy(&base_out.stderr),
    );
    assert!(base_out.stdout.is_empty());
    assert!(base_out.stderr.is_empty());
    let base_lines: Vec<u32> = fs::read_to_string(&baseline_reach)
        .expect("read scaled baseline reach file")
        .lines()
        .map(|line| line.parse::<u32>().expect("u32 line"))
        .collect();
    assert_eq!(base_lines, vec![1, 63, 64, 65, 100_000, 1_000_000]);

    // 2. Active-mutant mode at upper bound MAX_WORKSPACE_MUTANT_SITES ignores invalid reach path.
    let mut_out = Command::new(&bin)
        .args(["mutant", "1000000"])
        .env("TURTLES_MUTANT_ID", "1000000")
        .env("TURTLES_REACH_OUT", "relative/ignored-in-mutant-mode.reach")
        .env_remove("TURTLES_REACH_RUNNER_PID")
        .env_remove("TURTLES_REACH_TEST_EXE")
        .output()
        .expect("run scaled active-mutant harness");
    assert!(
        mut_out.status.success(),
        "scaled active-mutant harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&mut_out.stdout),
        String::from_utf8_lossy(&mut_out.stderr),
    );
    assert!(mut_out.stdout.is_empty());
    assert!(mut_out.stderr.is_empty());

    // 3. Cold-fork child mode on Unix skips reach I/O cleanly with zero stdout/stderr.
    #[cfg(unix)]
    {
        let other_runner_pid = if std::process::id() == 1 { 2 } else { 1 };
        let cold_out = Command::new(&bin)
            .arg("cold_fork")
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_REACH_OUT", "relative/unconfined-cold-fork.reach")
            .env("TURTLES_REACH_RUNNER_PID", other_runner_pid.to_string())
            .env("TURTLES_REACH_TEST_EXE", &bin)
            .output()
            .expect("run scaled cold-fork harness");
        assert!(
            cold_out.status.success(),
            "scaled cold-fork harness failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&cold_out.stdout),
            String::from_utf8_lossy(&cold_out.stderr),
        );
        assert!(cold_out.stdout.is_empty());
        assert!(cold_out.stderr.is_empty());
    }

    // 4. Out-of-bounds TURTLES_MUTANT_ID=1000001 fails closed exit 101 without falling back to 0.
    let bad_out = Command::new(&bin)
        .arg("fail_closed")
        .env("TURTLES_MUTANT_ID", "1000001")
        .env("TURTLES_REACH_OUT", &fail_closed_reach)
        .env_remove("TURTLES_REACH_RUNNER_PID")
        .env_remove("TURTLES_REACH_TEST_EXE")
        .output()
        .expect("run fail-closed over-cap harness");
    assert_eq!(bad_out.status.code(), Some(101));
    assert!(bad_out.stdout.is_empty());
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        bad_stderr.contains("turtles-runtime:") && bad_stderr.contains("MAX_MUTANT_ID"),
        "expected turtles-runtime MAX_MUTANT_ID error on stderr, got: {bad_stderr:?}"
    );
    assert_eq!(
        fs::read(&fail_closed_reach)
            .expect("read fail-closed reach file")
            .len(),
        0,
        "out-of-bounds TURTLES_MUTANT_ID must never fall back to baseline 0"
    );
}

#[test]
fn divergence_sentinel_concurrent_dedup_zero_fd_mutant_ignore_and_post_fork_skip() {
    let tmp = TestTempDir::new("divergence-ipc");
    let sentinel_div = create_confined_reach_file(tmp.path(), "sentinel-only.divergence");
    let concurrent_div = create_confined_reach_file(tmp.path(), "concurrent.divergence");
    let mutant_div = create_confined_reach_file(tmp.path(), "mutant-stay-empty.divergence");
    let bin = compile_standalone_runtime_and_harness(
        tmp.path(),
        r#"
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;

#[cfg(target_os = "linux")]
fn count_open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .count()
}

#[cfg(target_os = "macos")]
fn count_open_fds() -> usize {
    std::fs::read_dir("/dev/fd")
        .expect("read /dev/fd")
        .count()
}

fn main() {
    let mode = std::env::args().nth(1).expect("mode arg");
    match mode.as_str() {
        "sentinel_only" => {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let before = count_open_fds();
            assert!(__turtles_runtime::should_probe_divergence());
            assert!(__turtles_runtime::should_probe_divergence());
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            assert_eq!(count_open_fds(), before, "should_probe_divergence must not retain fd");
        }
        "concurrent" => {
            let div_path =
                PathBuf::from(std::env::var("TURTLES_DIVERGENCE_OUT").expect("TURTLES_DIVERGENCE_OUT"));
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let before = count_open_fds();
            assert!(__turtles_runtime::should_probe_divergence());

            let barrier = Arc::new(Barrier::new(8));
            let mut handles = Vec::with_capacity(8);
            for _ in 0..8 {
                let barrier = Arc::clone(&barrier);
                handles.push(thread::spawn(move || {
                    barrier.wait();
                    __turtles_runtime::record_divergence(0);
                    __turtles_runtime::record_divergence(__turtles_runtime::MAX_MUTANT_ID + 1);
                    for id in 1..=128 {
                        __turtles_runtime::record_divergence(id);
                        __turtles_runtime::record_divergence(id);
                    }
                }));
            }
            for h in handles {
                h.join().expect("join thread");
            }

            #[cfg(any(target_os = "linux", target_os = "macos"))]
            assert_eq!(count_open_fds(), before, "concurrent divergence must not retain fd");
            #[cfg(target_os = "linux")]
            {
                let name = div_path.file_name().expect("div file name");
                for entry in std::fs::read_dir("/proc/self/fd").expect("read /proc/self/fd") {
                    if let Ok(entry) = entry
                        && let Ok(link) = std::fs::read_link(entry.path())
                    {
                        assert_ne!(link.file_name(), Some(name));
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = div_path;
            std::process::exit(0);
        }
        "mutant" => {
            assert!(!__turtles_runtime::should_probe_divergence());
            __turtles_runtime::record_divergence(1);
            __turtles_runtime::record_divergence(42);
        }
        "unset" => {
            assert!(!__turtles_runtime::should_probe_divergence());
            __turtles_runtime::record_divergence(1);
        }
        "cold_fork" => {
            assert!(!__turtles_runtime::should_probe_divergence());
            __turtles_runtime::record_divergence(11);
        }
        other => panic!("unexpected divergence mode: {other}"),
    }
}
"#,
    );

    // 1. Sentinel-only baseline probe entry emits strictly "0\n".
    let sentinel_out = Command::new(&bin)
        .arg("sentinel_only")
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_DIVERGENCE_OUT", &sentinel_div)
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_REACH_RUNNER_PID")
        .env_remove("TURTLES_REACH_TEST_EXE")
        .output()
        .expect("run sentinel_only");
    assert!(
        sentinel_out.status.success(),
        "sentinel_only failed: {}",
        String::from_utf8_lossy(&sentinel_out.stderr)
    );
    assert!(sentinel_out.stdout.is_empty());
    assert!(sentinel_out.stderr.is_empty());
    assert_eq!(
        fs::read_to_string(&sentinel_div).expect("read sentinel_div"),
        "0\n"
    );

    // 2. Concurrent baseline recording emits "0\n" followed by deduplicated 1..=128.
    let conc_out = Command::new(&bin)
        .arg("concurrent")
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_DIVERGENCE_OUT", &concurrent_div)
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_REACH_RUNNER_PID")
        .env_remove("TURTLES_REACH_TEST_EXE")
        .output()
        .expect("run concurrent divergence");
    assert!(
        conc_out.status.success(),
        "concurrent divergence failed: {}",
        String::from_utf8_lossy(&conc_out.stderr)
    );
    assert!(conc_out.stdout.is_empty());
    assert!(conc_out.stderr.is_empty());
    let raw = fs::read_to_string(&concurrent_div).expect("read concurrent_div");
    assert!(raw.ends_with('\n'));
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.first().copied(), Some("0"));
    assert_eq!(lines.len(), 129);
    let parsed: BTreeSet<u32> = lines[1..]
        .iter()
        .map(|l| l.parse::<u32>().expect("u32 line"))
        .collect();
    assert_eq!(parsed, (1..=128).collect::<BTreeSet<u32>>());

    // 3. Mutant mode ignores valid & invalid TURTLES_DIVERGENCE_OUT with zero writes.
    let mut_valid = Command::new(&bin)
        .arg("mutant")
        .env("TURTLES_MUTANT_ID", "7")
        .env("TURTLES_DIVERGENCE_OUT", &mutant_div)
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_REACH_RUNNER_PID")
        .env_remove("TURTLES_REACH_TEST_EXE")
        .output()
        .expect("run mutant valid");
    assert!(mut_valid.status.success());
    assert!(mut_valid.stdout.is_empty());
    assert!(mut_valid.stderr.is_empty());
    assert_eq!(fs::read(&mutant_div).expect("read mutant_div").len(), 0);

    let mut_invalid = Command::new(&bin)
        .arg("mutant")
        .env("TURTLES_MUTANT_ID", "7")
        .env("TURTLES_DIVERGENCE_OUT", "relative/ignored.divergence")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_REACH_RUNNER_PID")
        .env_remove("TURTLES_REACH_TEST_EXE")
        .output()
        .expect("run mutant invalid");
    assert!(mut_invalid.status.success());
    assert!(mut_invalid.stdout.is_empty());
    assert!(mut_invalid.stderr.is_empty());

    // 4. Unset TURTLES_DIVERGENCE_OUT is silent no-op.
    let unset_out = Command::new(&bin)
        .arg("unset")
        .env("TURTLES_MUTANT_ID", "0")
        .env_remove("TURTLES_DIVERGENCE_OUT")
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_REACH_RUNNER_PID")
        .env_remove("TURTLES_REACH_TEST_EXE")
        .output()
        .expect("run unset");
    assert!(unset_out.status.success());
    assert!(unset_out.stdout.is_empty());
    assert!(unset_out.stderr.is_empty());

    // 5. Cold fork skips with zero FS syscalls even when TURTLES_DIVERGENCE_OUT is invalid.
    #[cfg(unix)]
    {
        let other_runner_pid = if std::process::id() == 1 { 2 } else { 1 };
        let cold_out = Command::new(&bin)
            .arg("cold_fork")
            .env("TURTLES_MUTANT_ID", "0")
            .env(
                "TURTLES_DIVERGENCE_OUT",
                "relative/unconfined-cold.divergence",
            )
            .env_remove("TURTLES_REACH_OUT")
            .env("TURTLES_REACH_RUNNER_PID", other_runner_pid.to_string())
            .env("TURTLES_REACH_TEST_EXE", &bin)
            .output()
            .expect("run cold_fork");
        assert!(cold_out.status.success());
        assert!(cold_out.stdout.is_empty());
        assert!(cold_out.stderr.is_empty());
    }
}
