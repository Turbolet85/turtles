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
            "turtles-rt-sec4-{label}-{}-{seq}",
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

fn compile_harness(dir: &Path, main_src: &str) -> PathBuf {
    let runtime_lib = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs");
    let runtime_src = fs::read_to_string(&runtime_lib).expect("read runtime src/lib.rs");
    let self_hosted = runtime_src.contains("::__turtles_runtime::");

    let main_rs = dir.join("sec_harness.rs");
    let bin = dir.join(if cfg!(windows) {
        "sec_harness.exe"
    } else {
        "sec_harness"
    });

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
            "outer runtime stub rustc failed:\n{}",
            String::from_utf8_lossy(&stub_out.stderr)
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
            "self-hosted runtime rustc failed:\n{}",
            String::from_utf8_lossy(&rt_out.stderr)
        );

        let aliased_src =
            format!("use turtles_runtime_under_test as __turtles_runtime;\n{main_src}");
        fs::write(&main_rs, aliased_src).expect("write security harness");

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
            "standalone runtime rustc failed:\n{}",
            String::from_utf8_lossy(&rt_out.stderr)
        );

        fs::write(&main_rs, main_src).expect("write security harness");

        let mut extern_arg = std::ffi::OsString::from("__turtles_runtime=");
        extern_arg.push(&rlib);
        bin_cmd.arg("--extern").arg(&extern_arg);
    }

    let bin_out = bin_cmd
        .arg(&main_rs)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("compile security harness");
    assert!(
        bin_out.status.success(),
        "security harness rustc failed:\n{}",
        String::from_utf8_lossy(&bin_out.stderr)
    );

    bin
}

fn assert_fail_closed_exit_101(output: &std::process::Output, forbidden_leaks: &[&str]) {
    assert_eq!(
        output.status.code(),
        Some(101),
        "expected deterministic exit 101, got status {:?}, stderr={:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "fail-closed runtime must emit zero stdout (and never continue past failure), got {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.starts_with("turtles-runtime: "),
        "stderr must start with fixed 'turtles-runtime: ' prefix, got {stderr:?}"
    );
    assert!(
        !stderr.contains('\x1b'),
        "stderr must never contain ANSI escape sequences: {stderr:?}"
    );
    for leak in forbidden_leaks {
        assert!(
            !stderr.contains(leak),
            "stderr leaked forbidden fragment {leak:?}: {stderr:?}"
        );
    }
}

#[test]
fn malformed_and_non_utf8_mutant_id_fails_closed_uncatchably() {
    let tmp = TestTempDir::new("mutant-id");
    let bin = compile_harness(
        tmp.path(),
        r#"
fn main() {
    let _ = std::panic::catch_unwind(|| {
        let id = __turtles_runtime::active_mutant();
        println!("UNEXPECTED_CONTINUE:{id}");
    });
    println!("UNEXPECTED_CAUGHT_PANIC");
}
"#,
    );

    let invalid_cases = [
        ("", "EMPTY_MARKER"),
        ("-1", "-1\n"),
        ("-42", "-42"),
        ("-0", "-0"),
        ("+1", "+1"),
        (" 1", " 1"),
        ("1 ", "1 "),
        ("1\n", "1\n"),
        ("00", "00"),
        ("01", "01"),
        ("secret_payload_123", "secret_payload_123"),
        ("\x1b[31m999\x1b[0m", "999"),
        ("1000001", "1000001"),
        ("4294967296", "4294967296"),
        ("99999999999999999999999999", "99999999999999999999999999"),
    ];

    for (raw, leak_probe) in invalid_cases {
        let out = Command::new(&bin)
            .env("TURTLES_MUTANT_ID", raw)
            .env_remove("TURTLES_REACH_OUT")
            .env_remove("TURTLES_DIVERGENCE_OUT")
            .output()
            .expect("spawn child");
        assert_fail_closed_exit_101(&out, &[leak_probe, "UNEXPECTED"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            matches!(
                stderr.as_ref(),
                "turtles-runtime: invalid TURTLES_MUTANT_ID: empty value\n"
                    | "turtles-runtime: invalid TURTLES_MUTANT_ID: expected canonical base-10 integer\n"
                    | "turtles-runtime: invalid TURTLES_MUTANT_ID: integer overflow\n"
                    | "turtles-runtime: invalid TURTLES_MUTANT_ID: exceeds MAX_MUTANT_ID\n"
            ),
            "unexpected non-fixed diagnostic for {raw:?}: {stderr:?}"
        );
    }

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad_utf8 = OsString::from_vec(vec![b'1', 0xff, 0xfe]);
        let out = Command::new(&bin)
            .env("TURTLES_MUTANT_ID", &bad_utf8)
            .env_remove("TURTLES_REACH_OUT")
            .env_remove("TURTLES_DIVERGENCE_OUT")
            .output()
            .expect("spawn child with non-UTF-8 TURTLES_MUTANT_ID");
        assert_fail_closed_exit_101(&out, &["UNEXPECTED"]);
    }
}

#[test]
fn invalid_reach_out_paths_fail_closed_before_returning() {
    let tmp = TestTempDir::new("reach-paths");
    let reach_dir = tmp.path().join("reach");
    fs::create_dir_all(&reach_dir).expect("create reach dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&reach_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }

    let bin = compile_harness(
        tmp.path(),
        r#"
fn main() {
    let _ = std::panic::catch_unwind(|| {
        __turtles_runtime::record_reach(1);
        println!("UNEXPECTED_AFTER_RECORD");
    });
    println!("UNEXPECTED_CAUGHT");
}
"#,
    );

    let missing_file = reach_dir.join("missing-secret-name.reach");
    let invalid_paths = [
        String::new(),
        "relative-secret.reach".to_owned(),
        "./relative-secret.reach".to_owned(),
        format!("{}/../escape-secret.reach", reach_dir.display()),
        format!("{}/./dot-secret.reach", reach_dir.display()),
        format!("{}/\x1b[31mctrl-secret.reach", reach_dir.display()),
        format!("{}/", reach_dir.display()),
        missing_file.display().to_string(),
        reach_dir.display().to_string(),
    ];

    let tmp_marker = tmp
        .path()
        .file_name()
        .and_then(|n| n.to_str())
        .expect("temp dir name");

    for raw in &invalid_paths {
        let out = Command::new(&bin)
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_REACH_OUT", raw)
            .output()
            .expect("spawn child with invalid TURTLES_REACH_OUT");
        assert_fail_closed_exit_101(&out, &["secret", tmp_marker, "UNEXPECTED"]);
    }

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad_utf8 = OsString::from_vec(vec![b'/', b't', b'm', b'p', b'/', 0xff]);
        let out = Command::new(&bin)
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_REACH_OUT", &bad_utf8)
            .output()
            .expect("spawn child with non-UTF-8 TURTLES_REACH_OUT");
        assert_fail_closed_exit_101(&out, &[tmp_marker, "UNEXPECTED"]);
    }
}

#[cfg(unix)]
#[test]
fn unix_symlink_and_permission_violations_on_reach_out_fail_closed_without_writing() {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};

    let tmp = TestTempDir::new("unix-confinement");
    let bin = compile_harness(
        tmp.path(),
        r#"
fn main() {
    __turtles_runtime::record_reach(1);
    println!("UNEXPECTED_WRITE");
}
"#,
    );

    let reach_dir = tmp.path().join("reach_0700");
    fs::create_dir_all(&reach_dir).expect("create reach_0700");
    fs::set_permissions(&reach_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

    let target_file = reach_dir.join("real_target.reach");
    {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target_file)
            .expect("create target file");
        drop(f);
    }

    let tmp_marker = tmp
        .path()
        .file_name()
        .and_then(|n| n.to_str())
        .expect("temp dir name");

    // 1. Symlinked reach file inside 0700 parent dir.
    let file_link = reach_dir.join("linked_file.reach");
    symlink(&target_file, &file_link).expect("symlink reach file");
    let out = Command::new(&bin)
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &file_link)
        .output()
        .expect("run symlinked reach file");
    assert_fail_closed_exit_101(&out, &[tmp_marker, "linked_file", "UNEXPECTED"]);
    assert_eq!(
        fs::read(&target_file).expect("read target").len(),
        0,
        "symlinked reach file must never be written"
    );

    // 2. Symlinked parent directory pointing to valid 0700 dir.
    let dir_link = tmp.path().join("linked_parent");
    symlink(&reach_dir, &dir_link).expect("symlink parent dir");
    let via_dir_link = dir_link.join("real_target.reach");
    let out = Command::new(&bin)
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &via_dir_link)
        .output()
        .expect("run symlinked parent dir");
    assert_fail_closed_exit_101(&out, &[tmp_marker, "linked_parent", "UNEXPECTED"]);
    assert_eq!(fs::read(&target_file).expect("read target").len(), 0);

    // 3. Non-0600 reach file permissions (0644, 0640, 0666).
    for bad_mode in [0o644, 0o640, 0o666] {
        let bad_file = reach_dir.join(format!("bad_mode_{bad_mode:o}.reach"));
        fs::write(&bad_file, b"").expect("create bad-mode file");
        fs::set_permissions(&bad_file, fs::Permissions::from_mode(bad_mode)).expect("chmod");
        let out = Command::new(&bin)
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_REACH_OUT", &bad_file)
            .output()
            .expect("run non-0600 reach file");
        assert_fail_closed_exit_101(&out, &[tmp_marker, "bad_mode", "UNEXPECTED"]);
        assert_eq!(fs::read(&bad_file).expect("read bad-mode file").len(), 0);
    }

    // 4. Non-0700 parent directory permissions (0755, 0750).
    for bad_dir_mode in [0o755, 0o750] {
        let bad_dir = tmp.path().join(format!("bad_dir_{bad_dir_mode:o}"));
        fs::create_dir_all(&bad_dir).expect("create bad dir");
        fs::set_permissions(&bad_dir, fs::Permissions::from_mode(bad_dir_mode)).expect("chmod dir");
        let file = bad_dir.join("ok_mode.reach");
        {
            let f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&file)
                .expect("create 0600 file in bad dir");
            drop(f);
        }
        let out = Command::new(&bin)
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_REACH_OUT", &file)
            .output()
            .expect("run non-0700 parent dir");
        assert_fail_closed_exit_101(&out, &[tmp_marker, "bad_dir", "UNEXPECTED"]);
        assert_eq!(fs::read(&file).expect("read file in bad dir").len(), 0);
    }
}

#[test]
fn mid_run_reach_out_symlink_swap_or_mode_tamper_fails_closed() {
    let tmp = TestTempDir::new("mid-run-tamper");
    let reach_dir = tmp.path().join("reach_0700");
    fs::create_dir_all(&reach_dir).expect("create reach_0700");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&reach_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }

    let bin = compile_harness(
        tmp.path(),
        r#"
use std::path::PathBuf;

fn main() {
    let action = std::env::args().nth(1).expect("action arg");
    let reach_path = PathBuf::from(std::env::var("TURTLES_REACH_OUT").expect("TURTLES_REACH_OUT"));

    // First hit succeeds and closes its descriptor immediately.
    __turtles_runtime::record_reach(1);

    match action.as_str() {
        "remove" => {
            std::fs::remove_file(&reach_path).expect("remove closed reach file");
        }
        #[cfg(unix)]
        "symlink" => {
            let decoy = PathBuf::from(std::env::args().nth(2).expect("decoy path arg"));
            std::fs::remove_file(&reach_path).expect("remove original reach file");
            std::os::unix::fs::symlink(&decoy, &reach_path).expect("swap in symlink");
        }
        #[cfg(unix)]
        "chmod" => {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&reach_path, std::fs::Permissions::from_mode(0o644))
                .expect("loosen reach file permissions to 0644");
        }
        other => panic!("unexpected tamper action: {other}"),
    }

    let _ = std::panic::catch_unwind(|| {
        __turtles_runtime::record_reach(2);
        println!("UNEXPECTED_CONTINUE");
    });
    println!("UNEXPECTED_CAUGHT");
}
"#,
    );

    let create_reach_file = |name: &str| -> PathBuf {
        let p = reach_dir.join(name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let f = opts.open(&p).expect("create confined reach file");
        drop(f);
        p
    };

    let tmp_marker = tmp
        .path()
        .file_name()
        .and_then(|n| n.to_str())
        .expect("temp dir name");

    // 1. Cross-platform: deleting the closed reach file mid-run succeeds immediately and
    //    the subsequent record_reach(2) fails closed with exit 101.
    let removed_reach = create_reach_file("mid_remove.reach");
    let remove_out = Command::new(&bin)
        .arg("remove")
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &removed_reach)
        .output()
        .expect("run mid-run remove tamper");
    assert_fail_closed_exit_101(&remove_out, &[tmp_marker, "mid_remove", "UNEXPECTED"]);

    #[cfg(unix)]
    {
        // 2. Unix: swapping TURTLES_REACH_OUT to a symlink after record_reach(1) fails closed
        //    on record_reach(2) with zero bytes written to the symlink target.
        let swap_reach = create_reach_file("mid_symlink.reach");
        let decoy = reach_dir.join("decoy_target.reach");
        fs::write(&decoy, b"").expect("create decoy file");
        let swap_out = Command::new(&bin)
            .args(["symlink", decoy.to_str().expect("utf8 decoy")])
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_REACH_OUT", &swap_reach)
            .output()
            .expect("run mid-run symlink swap tamper");
        assert_fail_closed_exit_101(
            &swap_out,
            &[tmp_marker, "mid_symlink", "decoy_target", "UNEXPECTED"],
        );
        assert_eq!(
            fs::read(&decoy).expect("read decoy").len(),
            0,
            "mid-run symlink swap target must never receive writes"
        );

        // 3. Unix: loosening TURTLES_REACH_OUT permissions to 0o644 after record_reach(1)
        //    fails closed on record_reach(2) without writing "2\n".
        let chmod_reach = create_reach_file("mid_chmod.reach");
        let chmod_out = Command::new(&bin)
            .arg("chmod")
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_REACH_OUT", &chmod_reach)
            .output()
            .expect("run mid-run chmod tamper");
        assert_fail_closed_exit_101(&chmod_out, &[tmp_marker, "mid_chmod", "UNEXPECTED"]);
        assert_eq!(
            fs::read_to_string(&chmod_reach).expect("read chmod reach"),
            "1\n",
            "only the pre-tamper hit 1 may be present in the reach file"
        );
    }
}

#[test]
fn invalid_divergence_out_paths_and_mid_run_tamper_fail_closed_exit_101() {
    let tmp = TestTempDir::new("divergence-sec4");
    let div_dir = tmp.path().join("div_0700");
    fs::create_dir_all(&div_dir).expect("create div_0700");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&div_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }

    let bin = compile_harness(
        tmp.path(),
        r#"
use std::path::PathBuf;

fn main() {
    let mode = std::env::args().nth(1).expect("mode arg");
    match mode.as_str() {
        "probe" => {
            let _ = std::panic::catch_unwind(|| {
                let _ = __turtles_runtime::should_probe_divergence();
                __turtles_runtime::record_divergence(1);
                println!("UNEXPECTED_AFTER_DIVERGENCE");
            });
            println!("UNEXPECTED_CAUGHT");
        }
        "tamper_remove" | "tamper_symlink" | "tamper_chmod" => {
            let div_path =
                PathBuf::from(std::env::var("TURTLES_DIVERGENCE_OUT").expect("TURTLES_DIVERGENCE_OUT"));
            assert!(__turtles_runtime::should_probe_divergence());
            __turtles_runtime::record_divergence(1);

            match mode.as_str() {
                "tamper_remove" => {
                    std::fs::remove_file(&div_path).expect("remove divergence file");
                }
                #[cfg(unix)]
                "tamper_symlink" => {
                    let decoy = PathBuf::from(std::env::args().nth(2).expect("decoy arg"));
                    std::fs::remove_file(&div_path).expect("remove original divergence file");
                    std::os::unix::fs::symlink(&decoy, &div_path).expect("swap symlink");
                }
                #[cfg(unix)]
                "tamper_chmod" => {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&div_path, std::fs::Permissions::from_mode(0o644))
                        .expect("chmod 0644");
                }
                _ => {}
            }

            let _ = std::panic::catch_unwind(|| {
                __turtles_runtime::record_divergence(2);
                println!("UNEXPECTED_CONTINUE");
            });
            println!("UNEXPECTED_CAUGHT");
        }
        other => panic!("unexpected mode: {other}"),
    }
}
"#,
    );

    let tmp_marker = tmp
        .path()
        .file_name()
        .and_then(|n| n.to_str())
        .expect("temp dir name");

    let missing_file = div_dir.join("missing-secret.divergence");
    let invalid_paths = [
        String::new(),
        "relative-secret.divergence".to_owned(),
        "./relative-secret.divergence".to_owned(),
        format!("{}/../escape-secret.divergence", div_dir.display()),
        format!("{}/./dot-secret.divergence", div_dir.display()),
        format!("{}/\x1b[31mctrl-secret.divergence", div_dir.display()),
        format!("{}/", div_dir.display()),
        missing_file.display().to_string(),
        div_dir.display().to_string(),
    ];

    for raw in &invalid_paths {
        let out = Command::new(&bin)
            .arg("probe")
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_DIVERGENCE_OUT", raw)
            .env_remove("TURTLES_REACH_OUT")
            .env_remove("TURTLES_REACH_RUNNER_PID")
            .env_remove("TURTLES_REACH_TEST_EXE")
            .output()
            .expect("spawn child with invalid TURTLES_DIVERGENCE_OUT");
        assert_fail_closed_exit_101(&out, &["secret", tmp_marker, "UNEXPECTED"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("TURTLES_DIVERGENCE_OUT"),
            "expected TURTLES_DIVERGENCE_OUT diagnostic, got {stderr:?}"
        );
    }

    let create_div_file = |name: &str| -> PathBuf {
        let p = div_dir.join(name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let f = opts.open(&p).expect("create confined divergence file");
        drop(f);
        p
    };

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};

        // Non-UTF-8 TURTLES_DIVERGENCE_OUT
        let bad_utf8 = OsString::from_vec(vec![b'/', b't', b'm', b'p', b'/', 0xff]);
        let out = Command::new(&bin)
            .arg("probe")
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_DIVERGENCE_OUT", &bad_utf8)
            .env_remove("TURTLES_REACH_OUT")
            .env_remove("TURTLES_REACH_RUNNER_PID")
            .env_remove("TURTLES_REACH_TEST_EXE")
            .output()
            .expect("spawn non-UTF-8 divergence");
        assert_fail_closed_exit_101(&out, &[tmp_marker, "UNEXPECTED"]);

        // Symlink file & symlink parent & wrong modes
        let target_file = create_div_file("real_target.divergence");
        let file_link = div_dir.join("linked.divergence");
        symlink(&target_file, &file_link).expect("symlink divergence file");
        let out = Command::new(&bin)
            .arg("probe")
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_DIVERGENCE_OUT", &file_link)
            .env_remove("TURTLES_REACH_OUT")
            .env_remove("TURTLES_REACH_RUNNER_PID")
            .env_remove("TURTLES_REACH_TEST_EXE")
            .output()
            .expect("run symlink divergence file");
        assert_fail_closed_exit_101(&out, &[tmp_marker, "linked", "UNEXPECTED"]);
        assert_eq!(fs::read(&target_file).expect("read target").len(), 0);

        let dir_link = tmp.path().join("linked_div_parent");
        symlink(&div_dir, &dir_link).expect("symlink parent dir");
        let via_dir_link = dir_link.join("real_target.divergence");
        let out = Command::new(&bin)
            .arg("probe")
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_DIVERGENCE_OUT", &via_dir_link)
            .env_remove("TURTLES_REACH_OUT")
            .env_remove("TURTLES_REACH_RUNNER_PID")
            .env_remove("TURTLES_REACH_TEST_EXE")
            .output()
            .expect("run symlink parent dir");
        assert_fail_closed_exit_101(&out, &[tmp_marker, "linked_div_parent", "UNEXPECTED"]);
        assert_eq!(fs::read(&target_file).expect("read target").len(), 0);

        for bad_mode in [0o644, 0o640, 0o666] {
            let bad_file = div_dir.join(format!("bad_mode_{bad_mode:o}.divergence"));
            fs::write(&bad_file, b"").expect("create bad-mode file");
            fs::set_permissions(&bad_file, fs::Permissions::from_mode(bad_mode)).expect("chmod");
            let out = Command::new(&bin)
                .arg("probe")
                .env("TURTLES_MUTANT_ID", "0")
                .env("TURTLES_DIVERGENCE_OUT", &bad_file)
                .env_remove("TURTLES_REACH_OUT")
                .env_remove("TURTLES_REACH_RUNNER_PID")
                .env_remove("TURTLES_REACH_TEST_EXE")
                .output()
                .expect("run bad-mode divergence file");
            assert_fail_closed_exit_101(&out, &[tmp_marker, "bad_mode", "UNEXPECTED"]);
            assert_eq!(fs::read(&bad_file).expect("read bad-mode").len(), 0);
        }

        let bad_dir = tmp.path().join("bad_div_dir_755");
        fs::create_dir_all(&bad_dir).expect("create bad dir");
        fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        let file_in_bad_dir = bad_dir.join("ok.divergence");
        {
            let f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&file_in_bad_dir)
                .expect("create 0600 file");
            drop(f);
        }
        let out = Command::new(&bin)
            .arg("probe")
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_DIVERGENCE_OUT", &file_in_bad_dir)
            .env_remove("TURTLES_REACH_OUT")
            .env_remove("TURTLES_REACH_RUNNER_PID")
            .env_remove("TURTLES_REACH_TEST_EXE")
            .output()
            .expect("run bad parent dir");
        assert_fail_closed_exit_101(&out, &[tmp_marker, "bad_div_dir_755", "UNEXPECTED"]);
        assert_eq!(fs::read(&file_in_bad_dir).expect("read file").len(), 0);
    }

    // Mid-run remove tamper
    let removed_div = create_div_file("mid_remove.divergence");
    let remove_out = Command::new(&bin)
        .arg("tamper_remove")
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_DIVERGENCE_OUT", &removed_div)
        .env_remove("TURTLES_REACH_OUT")
        .env_remove("TURTLES_REACH_RUNNER_PID")
        .env_remove("TURTLES_REACH_TEST_EXE")
        .output()
        .expect("run mid-run remove tamper");
    assert_fail_closed_exit_101(&remove_out, &[tmp_marker, "mid_remove", "UNEXPECTED"]);

    #[cfg(unix)]
    {
        let swap_div = create_div_file("mid_symlink.divergence");
        let decoy = div_dir.join("decoy.divergence");
        fs::write(&decoy, b"").expect("create decoy");
        let swap_out = Command::new(&bin)
            .args(["tamper_symlink", decoy.to_str().expect("utf8 decoy")])
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_DIVERGENCE_OUT", &swap_div)
            .env_remove("TURTLES_REACH_OUT")
            .env_remove("TURTLES_REACH_RUNNER_PID")
            .env_remove("TURTLES_REACH_TEST_EXE")
            .output()
            .expect("run mid-run symlink tamper");
        assert_fail_closed_exit_101(
            &swap_out,
            &[tmp_marker, "mid_symlink", "decoy", "UNEXPECTED"],
        );
        assert_eq!(fs::read(&decoy).expect("read decoy").len(), 0);

        let chmod_div = create_div_file("mid_chmod.divergence");
        let chmod_out = Command::new(&bin)
            .arg("tamper_chmod")
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_DIVERGENCE_OUT", &chmod_div)
            .env_remove("TURTLES_REACH_OUT")
            .env_remove("TURTLES_REACH_RUNNER_PID")
            .env_remove("TURTLES_REACH_TEST_EXE")
            .output()
            .expect("run mid-run chmod tamper");
        assert_fail_closed_exit_101(&chmod_out, &[tmp_marker, "mid_chmod", "UNEXPECTED"]);
        assert_eq!(
            fs::read_to_string(&chmod_div).expect("read chmod_div"),
            "0\n1\n"
        );
    }
}

#[cfg(unix)]
#[test]
fn confined_child_permission_denied_is_silent_noop_while_root_and_tamper_fail_closed() {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};

    let tmp = TestTempDir::new("confined-child-sec4");
    let bin = compile_harness(
        tmp.path(),
        r#"
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

fn main() {
    let mode = std::env::args().nth(1).expect("mode");
    match mode.as_str() {
        "initial_both_denied" => {
            __turtles_runtime::record_reach(1);
            assert!(!__turtles_runtime::should_probe_divergence());
            __turtles_runtime::record_divergence(1);
        }
        "initial_div_denied" => {
            assert!(!__turtles_runtime::should_probe_divergence());
            __turtles_runtime::record_divergence(1);
            __turtles_runtime::record_reach(1);
        }
        "unconfined_child_records" => {
            __turtles_runtime::record_reach(7);
            assert!(__turtles_runtime::should_probe_divergence());
            __turtles_runtime::record_divergence(8);
        }
        "post_init_reach_denied" => {
            let reach = PathBuf::from(std::env::var("TURTLES_REACH_OUT").expect("reach env"));
            let parent = reach.parent().expect("parent");
            __turtles_runtime::record_reach(1);
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o000))
                .expect("chmod 000");
            __turtles_runtime::record_reach(2);
            assert!(!__turtles_runtime::should_probe_divergence());
        }
        "post_init_div_denied" => {
            let div = PathBuf::from(std::env::var("TURTLES_DIVERGENCE_OUT").expect("div env"));
            let parent = div.parent().expect("parent");
            assert!(__turtles_runtime::should_probe_divergence());
            __turtles_runtime::record_divergence(1);
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o000))
                .expect("chmod 000");
            __turtles_runtime::record_divergence(2);
            assert!(!__turtles_runtime::should_probe_divergence());
        }
        "root_denied" | "tamper" => {
            __turtles_runtime::record_reach(1);
            println!("UNEXPECTED_CONTINUE");
        }
        other => panic!("unexpected mode: {other}"),
    }
}
"#,
    );

    let denied_dir = tmp.path().join("denied_dir");
    fs::create_dir_all(&denied_dir).expect("create denied_dir");
    let denied_reach = denied_dir.join("r.reach");
    let denied_div = denied_dir.join("d.divergence");
    for path in [&denied_reach, &denied_div] {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .expect("create 0600 file");
        drop(f);
    }
    fs::set_permissions(&denied_dir, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    // Skip only when running with root privileges where chmod 000 does not yield EACCES.
    if fs::read_dir(&denied_dir).is_ok() {
        fs::set_permissions(&denied_dir, fs::Permissions::from_mode(0o700)).expect("restore");
        return;
    }

    let other_pid = std::process::id().wrapping_add(55_555).to_string();
    let self_pid = std::process::id().to_string();
    let tmp_marker = tmp
        .path()
        .file_name()
        .and_then(|n| n.to_str())
        .expect("temp dir name");

    // 1. Confined non-root child: initial PermissionDenied on reach & divergence -> exit 0, zero stdout/stderr.
    for mode in ["initial_both_denied", "initial_div_denied"] {
        let out = Command::new(&bin)
            .arg(mode)
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_REACH_OUT", &denied_reach)
            .env("TURTLES_DIVERGENCE_OUT", &denied_div)
            .env("TURTLES_REACH_RUNNER_PID", &other_pid)
            .env("TURTLES_REACH_TEST_EXE", "other-root-test-exe")
            .output()
            .expect("run confined initial denied");
        assert!(
            out.status.success(),
            "{mode} failed: {:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        assert!(out.stderr.is_empty());
    }

    // 2. Root process (matching runner pid + exe) hitting PermissionDenied -> fail closed exit 101.
    let root_out = Command::new(&bin)
        .arg("root_denied")
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &denied_reach)
        .env("TURTLES_REACH_RUNNER_PID", &self_pid)
        .env("TURTLES_REACH_TEST_EXE", &bin)
        .output()
        .expect("run root denied");
    assert_fail_closed_exit_101(&root_out, &[tmp_marker, "UNEXPECTED"]);

    fs::set_permissions(&denied_dir, fs::Permissions::from_mode(0o700)).expect("restore");

    // 3. Unconfined non-root child continues recording reach and divergence normally.
    let ok_dir = tmp.path().join("ok_dir");
    fs::create_dir_all(&ok_dir).expect("create ok_dir");
    fs::set_permissions(&ok_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    let ok_reach = ok_dir.join("ok.reach");
    let ok_div = ok_dir.join("ok.divergence");
    for path in [&ok_reach, &ok_div] {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .expect("create 0600");
        drop(f);
    }
    let ok_out = Command::new(&bin)
        .arg("unconfined_child_records")
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &ok_reach)
        .env("TURTLES_DIVERGENCE_OUT", &ok_div)
        .env("TURTLES_REACH_RUNNER_PID", &other_pid)
        .env("TURTLES_REACH_TEST_EXE", "other-root-test-exe")
        .output()
        .expect("run unconfined child");
    assert!(ok_out.status.success());
    assert!(ok_out.stdout.is_empty());
    assert!(ok_out.stderr.is_empty());
    assert_eq!(fs::read_to_string(&ok_reach).expect("read ok reach"), "7\n");
    assert_eq!(fs::read_to_string(&ok_div).expect("read ok div"), "0\n8\n");

    // 4. Post-init confinement for reach and divergence inside non-root child.
    let post_reach_dir = tmp.path().join("post_reach");
    fs::create_dir_all(&post_reach_dir).expect("create post_reach");
    fs::set_permissions(&post_reach_dir, fs::Permissions::from_mode(0o700)).expect("0700");
    let post_reach = post_reach_dir.join("r.reach");
    drop(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&post_reach)
            .expect("create post_reach"),
    );
    let post_r_out = Command::new(&bin)
        .arg("post_init_reach_denied")
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_REACH_OUT", &post_reach)
        .env("TURTLES_REACH_RUNNER_PID", &other_pid)
        .env("TURTLES_REACH_TEST_EXE", "other-root-test-exe")
        .output()
        .expect("run post_init_reach_denied");
    fs::set_permissions(&post_reach_dir, fs::Permissions::from_mode(0o700)).expect("restore");
    assert!(post_r_out.status.success());
    assert!(post_r_out.stdout.is_empty());
    assert!(post_r_out.stderr.is_empty());
    assert_eq!(fs::read_to_string(&post_reach).expect("read"), "1\n");

    let post_div_dir = tmp.path().join("post_div");
    fs::create_dir_all(&post_div_dir).expect("create post_div");
    fs::set_permissions(&post_div_dir, fs::Permissions::from_mode(0o700)).expect("0700");
    let post_div = post_div_dir.join("d.divergence");
    drop(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&post_div)
            .expect("create post_div"),
    );
    let post_d_out = Command::new(&bin)
        .arg("post_init_div_denied")
        .env("TURTLES_MUTANT_ID", "0")
        .env("TURTLES_DIVERGENCE_OUT", &post_div)
        .env("TURTLES_REACH_RUNNER_PID", &other_pid)
        .env("TURTLES_REACH_TEST_EXE", "other-root-test-exe")
        .output()
        .expect("run post_init_div_denied");
    fs::set_permissions(&post_div_dir, fs::Permissions::from_mode(0o700)).expect("restore");
    assert!(post_d_out.status.success());
    assert!(post_d_out.stdout.is_empty());
    assert!(post_d_out.stderr.is_empty());
    assert_eq!(fs::read_to_string(&post_div).expect("read"), "0\n1\n");

    // 5. Symlink, mode, and path tamper inside non-root child remain fail-closed exit 101.
    let link = ok_dir.join("symlink.reach");
    symlink(&ok_reach, &link).expect("symlink");
    let loose = ok_dir.join("loose.reach");
    fs::write(&loose, b"").expect("create loose");
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).expect("0644");
    let rel_path = "relative-tamper.reach";
    for bad in [
        link.to_string_lossy().into_owned(),
        loose.to_string_lossy().into_owned(),
        rel_path.to_owned(),
    ] {
        let out = Command::new(&bin)
            .arg("tamper")
            .env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_REACH_OUT", &bad)
            .env("TURTLES_REACH_RUNNER_PID", &other_pid)
            .env("TURTLES_REACH_TEST_EXE", "other-root-test-exe")
            .output()
            .expect("run non-root tamper");
        assert_fail_closed_exit_101(&out, &[tmp_marker, "UNEXPECTED"]);
    }
}
