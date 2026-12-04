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
            "#![forbid(unsafe_code)]\npub fn active_mutant() -> u32 { 0 }\npub fn record_reach(_id: u32) {}\n",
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
