mod common;

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use cargo_metadata::Message;
use common::{cargo_bin, write_file};
use turtles_exec::{
    CancellationToken, ChildIpcEnv, DIVERGENCE_OUT_ENV, DiscoverOptions, DivergenceReadOutcome,
    ExecError, IsolatedCommandSpec, MUTANT_ID_ENV, RUNTIME_IPC_EXIT_CODE, RUNTIME_STDERR_PREFIX,
    STRIPPED_OTEL_ENV_VARS, ScratchOptions, discover_workspace, ensure_reach_dir,
    extract_runtime_ipc_diagnostic, hash_ambient_rustflags, hash_rustflags_pair,
    is_runtime_ipc_failure, prepare_scratch, run_isolated_command,
};
#[cfg(unix)]
use turtles_exec::{read_divergence_file, read_reach_file};
#[cfg(unix)]
use turtles_model::WorkspaceRelPath;
use turtles_model::{MAX_BUILD_STDERR_BYTES, MAX_REACH_FILE_BYTES, MutantId};

fn build_scratch_test_binaries(workspace_dir: &Path, target_dir: &Path) -> Vec<(String, PathBuf)> {
    let out = Command::new(cargo_bin())
        .current_dir(workspace_dir)
        .args([
            "test",
            "--workspace",
            "--no-run",
            "--offline",
            "--message-format=json",
        ])
        .env("CARGO_TARGET_DIR", target_dir)
        .output()
        .expect("run cargo test --no-run --offline");
    assert!(
        out.status.success(),
        "cargo test --workspace --no-run --offline failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let mut bins = Vec::new();
    for msg in Message::parse_stream(Cursor::new(&out.stdout)) {
        if let Ok(Message::CompilerArtifact(artifact)) = msg
            && artifact.profile.test
            && let Some(exe) = artifact.executable
        {
            bins.push((artifact.target.name, exe.into_std_path_buf()));
        }
    }
    assert!(
        !bins.is_empty(),
        "expected at least one compiled test binary"
    );
    bins
}

#[test]
fn multi_crate_workspace_and_single_package_e2e_ipc_baseline_mutant_and_otel_stripping() {
    // 1. Multi-crate workspace-shaped target (root [workspace] + member crate).
    {
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("multi_ws");
        write_file(
            &ws.join("Cargo.toml"),
            r#"[workspace]
members = ["crates/calc"]
resolver = "2"
"#,
        );
        write_file(
            &ws.join("crates/calc/Cargo.toml"),
            r#"[package]
name = "calc"
version = "0.1.0"
edition = "2024"
publish = false
"#,
        );
        write_file(
            &ws.join("crates/calc/src/lib.rs"),
            r#"pub fn add(a: i32, b: i32) -> i32 {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => a - b,
        _ => a + b,
    }
}

pub fn mul(a: i32, b: i32) -> i32 {
    __turtles_runtime::record_reach(2);
    match __turtles_runtime::active_mutant() {
        2 => a + b,
        _ => a * b,
    }
}

#[cfg(test)]
mod tests {
    use super::{add, mul};

    #[test]
    fn test_add_only() {
        assert_eq!(add(10, 3), 13);
    }

    #[test]
    fn test_mul_only() {
        assert_eq!(mul(4, 5), 20);
    }

    #[test]
    fn test_env_hygiene() {
        for var in [
            "traceparent",
            "tracestate",
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "OTEL_RESOURCE_ATTRIBUTES",
            "OTEL_SERVICE_NAME",
        ] {
            assert!(
                std::env::var_os(var).is_none(),
                "child must not inherit OTel variable {var}"
            );
        }
        if __turtles_runtime::active_mutant() != 0 {
            assert!(
                std::env::var_os("TURTLES_REACH_OUT").is_none(),
                "mutant run must not inherit TURTLES_REACH_OUT"
            );
        }
    }
}
"#,
        );

        let discovered = discover_workspace(
            &ws,
            &DiscoverOptions {
                cargo_path: Some(cargo_bin()),
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let scratch = prepare_scratch(&discovered, &ScratchOptions::default(), None).unwrap();
        let injected = scratch.inject_runtime(&discovered, 2).unwrap();
        assert!(injected.workspace_exclude_updated);
        assert_eq!(injected.bitset_words, 1);

        // Verify `cargo test --workspace --offline` runs workspace tests cleanly
        // and does not execute `__turtles_runtime`'s own unit tests.
        let ws_test = Command::new(cargo_bin())
            .current_dir(scratch.workspace_root())
            .args(["test", "--workspace", "--offline"])
            .env("CARGO_TARGET_DIR", scratch.cargo_target_dir())
            .env_remove("TURTLES_MUTANT_ID")
            .env_remove("TURTLES_REACH_OUT")
            .output()
            .expect("run cargo test --workspace --offline");
        assert!(
            ws_test.status.success(),
            "cargo test --workspace --offline failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&ws_test.stdout),
            String::from_utf8_lossy(&ws_test.stderr),
        );
        let ws_stdout = String::from_utf8_lossy(&ws_test.stdout);
        assert!(ws_stdout.contains("test_add_only"));
        assert!(!ws_stdout.contains("reach_bitset_concurrent_threads_single_winner"));
        assert!(!ws_stdout.contains("valid_wire_values_parse_correctly"));

        let bins =
            build_scratch_test_binaries(&scratch.workspace_root(), &scratch.cargo_target_dir());
        let (_, calc_bin) = bins
            .iter()
            .find(|(name, _)| name == "calc")
            .expect("calc test binary");

        let reach_dir = ensure_reach_dir(&scratch).unwrap();

        // Baseline run for `test_add_only` records only mutant 1 and strips ambient OTel vars.
        let reach_add = reach_dir.create_reach_file("test-add.reach").unwrap();
        let mut cmd = Command::new(calc_bin);
        cmd.args(["--exact", "tests::test_add_only"]);
        for var in STRIPPED_OTEL_ENV_VARS {
            cmd.env(var, "ambient-runner-value");
        }
        ChildIpcEnv::baseline(Some(&reach_add)).apply(&mut cmd);
        let out = cmd.output().expect("run baseline test_add_only");
        assert!(
            out.status.success(),
            "baseline test_add_only failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            reach_add.read_reached(2).unwrap(),
            BTreeSet::from([MutantId::try_from(1).unwrap()])
        );

        // Baseline run for `test_env_hygiene` verifies OTel stripping.
        let reach_hygiene = reach_dir.create_reach_file("test-hygiene.reach").unwrap();
        let mut cmd = Command::new(calc_bin);
        cmd.args(["--exact", "tests::test_env_hygiene"]);
        for var in STRIPPED_OTEL_ENV_VARS {
            cmd.env(
                var,
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            );
        }
        ChildIpcEnv::baseline(Some(&reach_hygiene)).apply(&mut cmd);
        let out = cmd.output().expect("run baseline env hygiene");
        assert!(
            out.status.success(),
            "baseline env hygiene failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        // Mutant 1 kills `test_add_only` and leaves `test_mul_only` passing; mutant env strips TURTLES_REACH_OUT + OTel.
        let mut kill_cmd = Command::new(calc_bin);
        kill_cmd.args(["--exact", "tests::test_add_only"]);
        kill_cmd.env("TURTLES_REACH_OUT", reach_add.path());
        for var in STRIPPED_OTEL_ENV_VARS {
            kill_cmd.env(var, "ambient-otel");
        }
        ChildIpcEnv::mutant(MutantId::try_from(1).unwrap()).apply(&mut kill_cmd);
        let kill_out = kill_cmd.output().expect("run mutant 1 on test_add_only");
        assert!(
            !kill_out.status.success(),
            "mutant 1 should be caught by test_add_only"
        );

        let mut env_mutant_cmd = Command::new(calc_bin);
        env_mutant_cmd.args(["--exact", "tests::test_env_hygiene"]);
        env_mutant_cmd.env("TURTLES_REACH_OUT", reach_add.path());
        for var in STRIPPED_OTEL_ENV_VARS {
            env_mutant_cmd.env(var, "ambient-otel");
        }
        ChildIpcEnv::mutant(MutantId::try_from(1).unwrap()).apply(&mut env_mutant_cmd);
        let env_mutant_out = env_mutant_cmd.output().expect("run mutant 1 env hygiene");
        assert!(
            env_mutant_out.status.success(),
            "mutant env hygiene failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&env_mutant_out.stdout),
            String::from_utf8_lossy(&env_mutant_out.stderr)
        );

        // Parallel worker reach-file isolation: 4 threads execute distinct tests concurrently
        // against separate confined reach files with zero crosstalk.
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for worker_idx in 0..4 {
            let barrier = Arc::clone(&barrier);
            let bin = calc_bin.clone();
            let reach_file = reach_dir
                .create_reach_file(&format!("worker-{worker_idx}.reach"))
                .unwrap();
            let is_add = worker_idx % 2 == 0;
            handles.push(thread::spawn(move || {
                barrier.wait();
                let test_name = if is_add {
                    "tests::test_add_only"
                } else {
                    "tests::test_mul_only"
                };
                let mut c = Command::new(&bin);
                c.args(["--exact", test_name]);
                ChildIpcEnv::baseline(Some(&reach_file)).apply(&mut c);
                let out = c.output().expect("run parallel baseline worker");
                assert!(out.status.success());
                let expected_id = if is_add { 1 } else { 2 };
                assert_eq!(
                    reach_file.read_reached(2).unwrap(),
                    BTreeSet::from([MutantId::try_from(expected_id).unwrap()])
                );
            }));
        }
        for handle in handles {
            handle.join().expect("join parallel worker");
        }
    }

    // 2. Single-package target (no `[workspace]` table).
    {
        let base = tempfile::tempdir().unwrap();
        let pkg = base.path().join("single_pkg");
        write_file(
            &pkg.join("Cargo.toml"),
            r#"[package]
name = "single-pkg"
version = "0.1.0"
edition = "2024"
publish = false
"#,
        );
        write_file(
            &pkg.join("src/lib.rs"),
            r#"pub fn neg(x: i32) -> i32 {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => x,
        _ => -x,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn flips_sign() {
        assert_eq!(super::neg(5), -5);
    }
}
"#,
        );

        let discovered = discover_workspace(
            &pkg,
            &DiscoverOptions {
                cargo_path: Some(cargo_bin()),
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let scratch = prepare_scratch(&discovered, &ScratchOptions::default(), None).unwrap();
        let injected = scratch.inject_runtime(&discovered, 1).unwrap();
        assert!(!injected.workspace_exclude_updated);

        let bins =
            build_scratch_test_binaries(&scratch.workspace_root(), &scratch.cargo_target_dir());
        let (_, pkg_bin) = bins
            .iter()
            .find(|(name, _)| name == "single_pkg" || name == "single-pkg")
            .expect("single-pkg test binary");

        let reach_dir = ensure_reach_dir(&scratch).unwrap();
        let reach_file = reach_dir.create_reach_file("single.reach").unwrap();

        let mut base_cmd = Command::new(pkg_bin);
        ChildIpcEnv::baseline(Some(&reach_file)).apply(&mut base_cmd);
        let base_out = base_cmd.output().expect("run single-pkg baseline");
        assert!(base_out.status.success());
        assert_eq!(
            reach_file.read_reached(1).unwrap(),
            BTreeSet::from([MutantId::try_from(1).unwrap()])
        );

        let mut mut_cmd = Command::new(pkg_bin);
        ChildIpcEnv::mutant(MutantId::try_from(1).unwrap()).apply(&mut mut_cmd);
        let mut_out = mut_cmd.output().expect("run single-pkg mutant 1");
        assert!(!mut_out.status.success());

        // Epoch 3 isolated command execution with `ChildIpcEnv::to_isolated_env()` and
        // Ruling R-20261202-0001 exit-101 `"turtles-runtime: "` IPC failure classification.
        let iso_reach = reach_dir.create_reach_file("isolated.reach").unwrap();
        let (iso_env_set, iso_env_remove) =
            ChildIpcEnv::baseline(Some(&iso_reach)).to_isolated_env();
        let iso_spec = IsolatedCommandSpec {
            program: pkg_bin.as_os_str().to_os_string(),
            args: vec![
                OsString::from("--exact"),
                OsString::from("tests::flips_sign"),
            ],
            current_dir: scratch.workspace_root(),
            env_set: iso_env_set,
            env_remove: iso_env_remove,
            timeout: Duration::from_secs(30),
            max_stdout_bytes: MAX_BUILD_STDERR_BYTES,
            max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
        };
        let cancel = CancellationToken::new();
        let iso_out = run_isolated_command(&iso_spec, &cancel).unwrap();
        assert_eq!(iso_out.exit_code, Some(0));
        assert!(!is_runtime_ipc_failure(iso_out.exit_code, &iso_out.stderr));
        assert_eq!(
            iso_reach.read_reached(1).unwrap(),
            BTreeSet::from([MutantId::try_from(1).unwrap()])
        );

        let bad_ipc_spec = IsolatedCommandSpec {
            program: pkg_bin.as_os_str().to_os_string(),
            args: vec![
                OsString::from("--exact"),
                OsString::from("tests::flips_sign"),
            ],
            current_dir: scratch.workspace_root(),
            env_set: vec![(OsString::from(MUTANT_ID_ENV), OsString::from("not-a-u32"))],
            env_remove: vec![],
            timeout: Duration::from_secs(30),
            max_stdout_bytes: MAX_BUILD_STDERR_BYTES,
            max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
        };
        let bad_ipc_out = run_isolated_command(&bad_ipc_spec, &cancel).unwrap();
        assert_eq!(bad_ipc_out.exit_code, Some(RUNTIME_IPC_EXIT_CODE));
        assert!(is_runtime_ipc_failure(
            bad_ipc_out.exit_code,
            &bad_ipc_out.stderr
        ));
        let diag =
            extract_runtime_ipc_diagnostic(&bad_ipc_out.stderr, Some(&scratch.workspace_root()));
        assert!(diag.starts_with(RUNTIME_STDERR_PREFIX));
    }
}

#[test]
fn read_reach_file_enforces_16mib_cap_malformed_lines_and_confinement() {
    let base = tempfile::tempdir().unwrap();
    let pkg = base.path().join("cap_pkg");
    write_file(
        &pkg.join("Cargo.toml"),
        "[package]\nname = \"cap-pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n",
    );
    write_file(&pkg.join("src/lib.rs"), "pub fn ok() {}\n");

    let discovered = discover_workspace(
        &pkg,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch = prepare_scratch(&discovered, &ScratchOptions::default(), None).unwrap();
    let reach_dir = ensure_reach_dir(&scratch).unwrap();

    // Reject traversal / multi-segment filenames on creation.
    for bad_name in ["", "../escape.reach", "sub/file.reach", "bad\0.reach"] {
        assert!(
            matches!(
                reach_dir.create_reach_file(bad_name),
                Err(ExecError::IpcContract { .. })
            ),
            "expected IpcContract error for filename {bad_name:?}"
        );
    }

    // Exact 16 MiB + 1 byte cap rejection.
    let oversized = reach_dir.create_reach_file("oversized.reach").unwrap();
    let mut big_payload = vec![b'1'; MAX_REACH_FILE_BYTES + 1];
    big_payload[MAX_REACH_FILE_BYTES] = b'\n';
    fs::write(oversized.path(), &big_payload).unwrap();
    let err = oversized.read_reached(100).unwrap_err();
    assert!(
        matches!(err, ExecError::IpcContract { .. }),
        "expected IpcContract on >16 MiB reach file, got {err:?}"
    );

    // Malformed lines fail closed.
    let malformed = reach_dir.create_reach_file("malformed.reach").unwrap();
    for bad in ["1", "0\n", "01\n", "+1\n", "1 \n", "101\n", "bad\n"] {
        fs::write(malformed.path(), bad).unwrap();
        assert!(
            matches!(
                malformed.read_reached(100),
                Err(ExecError::IpcContract { .. })
            ),
            "expected IpcContract for malformed payload {bad:?}"
        );
    }

    // Non-UTF-8 fails closed.
    let non_utf8 = reach_dir.create_reach_file("non-utf8.reach").unwrap();
    fs::write(non_utf8.path(), [0xff_u8, 0xfe, b'\n']).unwrap();
    assert!(matches!(
        non_utf8.read_reached(100),
        Err(ExecError::IpcContract { .. })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        // Symlinked reach file inside reach/ is rejected fail-closed.
        let real = reach_dir.create_reach_file("real.reach").unwrap();
        fs::write(real.path(), "1\n").unwrap();
        let sym_path = reach_dir.path().join("sym.reach");
        symlink(real.path(), &sym_path).unwrap();
        let sym_rel = WorkspaceRelPath::try_from("reach/sym.reach").unwrap();
        assert!(matches!(
            read_reach_file(scratch.scratch_root(), &sym_rel, 100),
            Err(ExecError::IpcContract { .. })
        ));

        // Non-0600 file permissions are rejected fail-closed.
        let loose = reach_dir.create_reach_file("loose.reach").unwrap();
        fs::write(loose.path(), "1\n").unwrap();
        fs::set_permissions(loose.path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            loose.read_reached(100),
            Err(ExecError::IpcContract { .. })
        ));
    }
}

#[test]
fn rustflags_hashing_precedence_and_ambient_read_only_hash() {
    let from_encoded = hash_rustflags_pair(Some("-C\x1fdebuginfo=0"), Some("-C debuginfo=2"));
    let from_raw = hash_rustflags_pair(None, Some("-C debuginfo=0"));
    assert_eq!(from_encoded, from_raw);
    assert_eq!(from_encoded.as_str().len(), 64);

    let different = hash_rustflags_pair(None, Some("-C debuginfo=2"));
    assert_ne!(from_encoded, different);

    // Ambient read-only call succeeds cleanly and yields a valid 64-char BLAKE3 CacheKey.
    let ambient = hash_ambient_rustflags().expect("hash ambient rustflags");
    assert_eq!(ambient.as_str().len(), 64);
}

#[test]
fn injected_runtime_baseline_and_mutant_runs_leave_zero_test_visible_fd_delta() {
    let base = tempfile::tempdir().unwrap();
    let pkg = base.path().join("fd_delta_pkg");
    write_file(
        &pkg.join("Cargo.toml"),
        r#"[package]
name = "fd-delta-pkg"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &pkg.join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => a - b,
        _ => a + b,
    }
}

#[cfg(test)]
mod tests {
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

    fn assert_zero_fd_delta_for_call() -> i32 {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let before = count_open_fds();

        let result = super::add(10, 3);

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let after = count_open_fds();
            assert_eq!(
                after, before,
                "FD_DELTA_DETECTED: before={before}, after={after}"
            );
        }

        #[cfg(target_os = "linux")]
        if let Ok(reach_out) = std::env::var("TURTLES_REACH_OUT")
            && let Some(target_name) = std::path::Path::new(&reach_out).file_name()
        {
            for entry in std::fs::read_dir("/proc/self/fd").expect("read /proc/self/fd") {
                if let Ok(entry) = entry
                    && let Ok(link) = std::fs::read_link(entry.path())
                {
                    assert_ne!(
                        link.file_name(),
                        Some(target_name),
                        "FD_LEAK_TO_REACH_FILE: {}",
                        link.display()
                    );
                }
            }
        }

        #[cfg(windows)]
        if let Ok(reach_out) = std::env::var("TURTLES_REACH_OUT") {
            use std::os::windows::fs::OpenOptionsExt;
            let probe = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&reach_out)
                .expect("HANDLE_LEAK_DETECTED: exclusive share_mode(0) open failed");
            drop(probe);
        }

        result
    }

    #[test]
    fn zero_fd_delta_and_behavior() {
        let result = assert_zero_fd_delta_for_call();
        assert_eq!(result, 13, "BEHAVIOR_MISMATCH");
    }

    #[test]
    fn zero_fd_delta_only() {
        let _ = assert_zero_fd_delta_for_call();
    }
}
"#,
    );

    let discovered = discover_workspace(
        &pkg,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch = prepare_scratch(&discovered, &ScratchOptions::default(), None).unwrap();
    scratch.inject_runtime(&discovered, 1).unwrap();

    let bins = build_scratch_test_binaries(&scratch.workspace_root(), &scratch.cargo_target_dir());
    let (_, pkg_bin) = bins
        .iter()
        .find(|(name, _)| name == "fd_delta_pkg" || name == "fd-delta-pkg")
        .expect("fd-delta-pkg test binary");

    let reach_dir = ensure_reach_dir(&scratch).unwrap();
    let baseline_reach = reach_dir.create_reach_file("fd-baseline.reach").unwrap();

    // 1. Baseline reach run passes zero-FD-delta test and records MutantId(1).
    let mut base_cmd = Command::new(pkg_bin);
    base_cmd.args([
        "--exact",
        "tests::zero_fd_delta_and_behavior",
        "--test-threads=1",
    ]);
    ChildIpcEnv::baseline(Some(&baseline_reach)).apply(&mut base_cmd);
    let base_out = base_cmd.output().expect("run baseline zero-fd test");
    assert!(
        base_out.status.success(),
        "baseline zero-fd test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&base_out.stdout),
        String::from_utf8_lossy(&base_out.stderr),
    );
    assert_eq!(
        baseline_reach.read_reached(1).unwrap(),
        BTreeSet::from([MutantId::try_from(1).unwrap()])
    );

    // 2. Mutant 1 run catches behavior mismatch (not FD delta) and passes zero_fd_delta_only with zero reach writes.
    let mutant_reach = reach_dir.create_reach_file("fd-mutant.reach").unwrap();
    let mut kill_cmd = Command::new(pkg_bin);
    kill_cmd.args([
        "--exact",
        "tests::zero_fd_delta_and_behavior",
        "--test-threads=1",
    ]);
    kill_cmd.env("TURTLES_REACH_OUT", mutant_reach.path());
    ChildIpcEnv::mutant(MutantId::try_from(1).unwrap()).apply(&mut kill_cmd);
    let kill_out = kill_cmd.output().expect("run mutant 1 behavior test");
    assert!(
        !kill_out.status.success(),
        "mutant 1 must be caught by zero_fd_delta_and_behavior"
    );
    let kill_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&kill_out.stdout),
        String::from_utf8_lossy(&kill_out.stderr)
    );
    assert!(
        kill_combined.contains("BEHAVIOR_MISMATCH"),
        "expected mutant catch from behavior assertion, got: {kill_combined}"
    );
    assert!(!kill_combined.contains("FD_DELTA_DETECTED"));
    assert!(!kill_combined.contains("HANDLE_LEAK_DETECTED"));

    let mut delta_only_cmd = Command::new(pkg_bin);
    delta_only_cmd.args(["--exact", "tests::zero_fd_delta_only", "--test-threads=1"]);
    delta_only_cmd.env("TURTLES_REACH_OUT", mutant_reach.path());
    ChildIpcEnv::mutant(MutantId::try_from(1).unwrap()).apply(&mut delta_only_cmd);
    let delta_only_out = delta_only_cmd
        .output()
        .expect("run mutant 1 zero_fd_delta_only");
    assert!(
        delta_only_out.status.success(),
        "mutant 1 zero_fd_delta_only failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&delta_only_out.stdout),
        String::from_utf8_lossy(&delta_only_out.stderr),
    );
    assert_eq!(fs::read(mutant_reach.path()).unwrap().len(), 0);
}

#[test]
fn post_fork_pre_exec_child_skips_reach_without_crashing_baseline() {
    let base = tempfile::tempdir().unwrap();
    let pkg = base.path().join("fork_pre_exec_pkg");
    write_file(
        &pkg.join("Cargo.toml"),
        r#"[package]
name = "fork-pre-exec-pkg"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &pkg.join("src/lib.rs"),
        r#"pub fn parent_fn(x: i32) -> i32 {
    __turtles_runtime::record_reach(1);
    match __turtles_runtime::active_mutant() {
        1 => x - 1,
        _ => x + 1,
    }
}

pub fn warm_child_fn(x: i32) -> i32 {
    __turtles_runtime::record_reach(2);
    match __turtles_runtime::active_mutant() {
        2 => x - 2,
        _ => x + 2,
    }
}

pub fn cold_child_fn(x: i32) -> i32 {
    __turtles_runtime::record_reach(3);
    match __turtles_runtime::active_mutant() {
        3 => x - 3,
        _ => x + 3,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn warm_pre_exec_child_skips_reach() {
        for i in 0..100 {
            assert_eq!(super::parent_fn(i), i + 1);
        }

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.args(["-c", "true"]);
            unsafe {
                cmd.pre_exec(|| {
                    let _ = super::parent_fn(5);
                    let _ = super::warm_child_fn(5);
                    Ok(())
                });
            }
            let status = cmd.status().expect("spawn warm pre_exec child");
            assert!(status.success(), "warm pre_exec child failed: {status}");
        }

        assert_eq!(super::parent_fn(10), 11);
    }

    #[test]
    fn cold_pre_exec_child_skips_reach() {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.args(["-c", "true"]);
            unsafe {
                cmd.pre_exec(|| {
                    let _ = super::cold_child_fn(5);
                    Ok(())
                });
            }
            let status = cmd.status().expect("spawn cold pre_exec child");
            assert!(status.success(), "cold pre_exec child failed: {status}");
        }

        // After the cold forked child returns, the parent itself still records reach cleanly.
        for i in 0..100 {
            assert_eq!(super::parent_fn(i), i + 1);
        }
    }
}
"#,
    );

    let discovered = discover_workspace(
        &pkg,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch = prepare_scratch(&discovered, &ScratchOptions::default(), None).unwrap();
    scratch.inject_runtime(&discovered, 3).unwrap();

    let bins = build_scratch_test_binaries(&scratch.workspace_root(), &scratch.cargo_target_dir());
    let (_, pkg_bin) = bins
        .iter()
        .find(|(name, _)| name == "fork_pre_exec_pkg" || name == "fork-pre-exec-pkg")
        .expect("fork-pre-exec-pkg test binary");

    let reach_dir = ensure_reach_dir(&scratch).unwrap();
    let cancel = CancellationToken::new();

    for (label, test_name) in [
        (
            "warm-pre-exec.reach",
            "tests::warm_pre_exec_child_skips_reach",
        ),
        (
            "cold-pre-exec.reach",
            "tests::cold_pre_exec_child_skips_reach",
        ),
    ] {
        let reach_file = reach_dir.create_reach_file(label).unwrap();
        let (env_set, env_remove) = ChildIpcEnv::baseline(Some(&reach_file))
            .with_test_executable(pkg_bin)
            .to_isolated_env();
        let spec = IsolatedCommandSpec {
            program: pkg_bin.as_os_str().to_os_string(),
            args: vec![
                OsString::from("--exact"),
                OsString::from(test_name),
                OsString::from("--test-threads=1"),
            ],
            current_dir: scratch.workspace_root(),
            env_set,
            env_remove,
            timeout: Duration::from_secs(30),
            max_stdout_bytes: MAX_BUILD_STDERR_BYTES,
            max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
        };
        let out = run_isolated_command(&spec, &cancel).unwrap();
        assert_eq!(
            out.exit_code,
            Some(0),
            "baseline {test_name} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(!is_runtime_ipc_failure(out.exit_code, &out.stderr));
        assert_eq!(
            reach_file.read_reached(3).unwrap(),
            BTreeSet::from([MutantId::try_from(1).unwrap()]),
            "baseline {test_name} must record only parent MutantId(1), never forked child IDs"
        );
    }

    // Mutant 1 is still caught normally by warm_pre_exec_child_skips_reach.
    let (mut_env_set, mut_env_remove) =
        ChildIpcEnv::mutant(MutantId::try_from(1).unwrap()).to_isolated_env();
    let kill_spec = IsolatedCommandSpec {
        program: pkg_bin.as_os_str().to_os_string(),
        args: vec![
            OsString::from("--exact"),
            OsString::from("tests::warm_pre_exec_child_skips_reach"),
            OsString::from("--test-threads=1"),
        ],
        current_dir: scratch.workspace_root(),
        env_set: mut_env_set,
        env_remove: mut_env_remove,
        timeout: Duration::from_secs(30),
        max_stdout_bytes: MAX_BUILD_STDERR_BYTES,
        max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
    };
    let kill_out = run_isolated_command(&kill_spec, &cancel).unwrap();
    assert_ne!(
        kill_out.exit_code,
        Some(0),
        "mutant 1 must be caught by parent_fn assertion"
    );
    assert!(!is_runtime_ipc_failure(
        kill_out.exit_code,
        &kill_out.stderr
    ));
}

#[test]
fn divergence_ipc_parallel_sentinel_post_fork_overflow_fallback_and_otel_stripping() {
    let base = tempfile::tempdir().unwrap();
    let pkg = base.path().join("div_ipc_pkg");
    write_file(
        &pkg.join("Cargo.toml"),
        r#"[package]
name = "div-ipc-pkg"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &pkg.join("src/lib.rs"),
        r#"pub fn check_lt(x: i32) -> bool {
    __turtles_runtime::record_reach(1);
    let __turtles_l = &(x);
    let __turtles_r = &(5);
    match __turtles_runtime::active_mutant() {
        1 => __turtles_l <= __turtles_r,
        2 => __turtles_l == __turtles_r,
        _ => {
            if __turtles_runtime::should_probe_divergence() {
                let __turtles_guard = __turtles_runtime::DivergenceUnwindGuard::new([1u32, 2u32]);
                let __turtles_orig: bool = __turtles_l < __turtles_r;
                {
                    #[allow(unused_imports, unused_parens)]
                    use __turtles_runtime::{FallbackCompareProbe as _, PrimitiveCompareProbe as _};
                    let __turtles_p = __turtles_runtime::CompareProbe(__turtles_l, __turtles_r);
                    (&&__turtles_p).probe_ord_arm(1u32, __turtles_orig, 3u8);
                    (&&__turtles_p).probe_ord_arm(2u32, __turtles_orig, 0u8);
                }
                __turtles_guard.disarm();
                __turtles_orig
            } else {
                __turtles_l < __turtles_r
            }
        }
    }
}

pub fn probe_sentinel_only(a: bool, b: bool) -> bool {
    __turtles_runtime::record_reach(3);
    if __turtles_runtime::should_probe_divergence() {
        let _ = (a, b);
    }
    a && b
}

#[cfg(test)]
mod tests {
    #[test]
    fn t_diverges_eq_not_le() {
        for var in [
            "traceparent",
            "tracestate",
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "OTEL_RESOURCE_ATTRIBUTES",
            "OTEL_SERVICE_NAME",
        ] {
            assert!(std::env::var_os(var).is_none());
        }
        assert!(super::check_lt(1));
    }

    #[test]
    fn t_sentinel_only() {
        assert!(super::probe_sentinel_only(true, true));
    }

    #[test]
    fn t_post_fork_skip() {
        assert!(super::check_lt(1));
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.args(["-c", "true"]);
            unsafe {
                cmd.pre_exec(|| {
                    // Would diverge on id=1 (5 < 5 false vs 5 <= 5 true) if not skipped post-fork.
                    let _ = super::check_lt(5);
                    Ok(())
                });
            }
            assert!(cmd.status().expect("pre_exec").success());
        }
    }
}
"#,
    );

    let discovered = discover_workspace(
        &pkg,
        &DiscoverOptions {
            cargo_path: Some(cargo_bin()),
            ..DiscoverOptions::default()
        },
    )
    .unwrap();
    let scratch = prepare_scratch(&discovered, &ScratchOptions::default(), None).unwrap();
    scratch.inject_runtime(&discovered, 3).unwrap();

    let bins = build_scratch_test_binaries(&scratch.workspace_root(), &scratch.cargo_target_dir());
    let (_, pkg_bin) = bins
        .iter()
        .find(|(name, _)| name == "div_ipc_pkg" || name == "div-ipc-pkg")
        .expect("div-ipc-pkg test binary");

    let reach_dir = ensure_reach_dir(&scratch).unwrap();

    // 1. Parallel baseline divergence collection with OTel stripping & sentinel-only test.
    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for (idx, test_name) in [
        "tests::t_diverges_eq_not_le",
        "tests::t_sentinel_only",
        "tests::t_post_fork_skip",
    ]
    .into_iter()
    .enumerate()
    {
        let barrier = Arc::clone(&barrier);
        let bin = pkg_bin.clone();
        let reach_file = reach_dir
            .create_reach_file(&format!("div-par-{idx}.reach"))
            .unwrap();
        let div_file = reach_dir
            .create_divergence_file(&format!("div-par-{idx}.divergence"))
            .unwrap();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut cmd = Command::new(&bin);
            cmd.args(["--exact", test_name, "--test-threads=1"]);
            for var in STRIPPED_OTEL_ENV_VARS {
                cmd.env(var, "ambient-runner-otel");
            }
            ChildIpcEnv::baseline(Some(&reach_file))
                .with_divergence_out(&div_file)
                .with_test_executable(&bin)
                .apply(&mut cmd);
            let out = cmd.output().expect("run parallel divergence test");
            assert!(
                out.status.success(),
                "{test_name} failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
            (test_name, div_file.read_diverged(3).unwrap())
        }));
    }
    for handle in handles {
        let (test_name, outcome) = handle.join().expect("join divergence worker");
        match test_name {
            "tests::t_diverges_eq_not_le" | "tests::t_post_fork_skip" => {
                assert_eq!(
                    outcome,
                    DivergenceReadOutcome::Parsed {
                        sink_initialized: true,
                        diverged: BTreeSet::from([MutantId::try_from(2).unwrap()]),
                    },
                    "{test_name} must leave id=1 uninfected and record only id=2"
                );
            }
            "tests::t_sentinel_only" => {
                assert_eq!(
                    outcome,
                    DivergenceReadOutcome::Parsed {
                        sink_initialized: true,
                        diverged: BTreeSet::new(),
                    }
                );
            }
            other => panic!("unexpected {other}"),
        }
    }

    // 2. Mutant run explicitly strips TURTLES_DIVERGENCE_OUT.
    let mut_div = reach_dir.create_divergence_file("mut.divergence").unwrap();
    let (mut_set, mut_remove) =
        ChildIpcEnv::mutant(MutantId::try_from(1).unwrap()).to_isolated_env();
    assert!(
        !mut_set
            .iter()
            .any(|(k, _)| k == &OsString::from(DIVERGENCE_OUT_ENV))
    );
    assert!(mut_remove.contains(&OsString::from(DIVERGENCE_OUT_ENV)));
    assert_eq!(fs::read(mut_div.path()).unwrap().len(), 0);

    // 3. Oversized (> 16 MiB) and malformed/truncated divergence payloads fail closed to FallbackFullExec.
    let oversized = reach_dir
        .create_divergence_file("oversized.divergence")
        .unwrap();
    let mut big = vec![b'1'; MAX_REACH_FILE_BYTES + 1];
    big[MAX_REACH_FILE_BYTES] = b'\n';
    fs::write(oversized.path(), &big).unwrap();
    assert_eq!(
        oversized.read_diverged(10).unwrap(),
        DivergenceReadOutcome::FallbackFullExec {
            reason: "divergence_file_size_cap_exceeded",
        }
    );

    let trunc = reach_dir
        .create_divergence_file("truncated.divergence")
        .unwrap();
    fs::write(trunc.path(), "0\n1").unwrap();
    assert_eq!(
        trunc.read_diverged(10).unwrap(),
        DivergenceReadOutcome::FallbackFullExec {
            reason: "divergence_file_truncated_line",
        }
    );

    // 4. Symlink / bad permissions fail closed with fatal Err(ExecError::IpcContract).
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let real = reach_dir.create_divergence_file("real.divergence").unwrap();
        fs::write(real.path(), "0\n1\n").unwrap();
        let sym = reach_dir.path().join("sym.divergence");
        symlink(real.path(), &sym).unwrap();
        let sym_rel = WorkspaceRelPath::try_from("reach/sym.divergence").unwrap();
        assert!(matches!(
            read_divergence_file(scratch.scratch_root(), &sym_rel, 10),
            Err(ExecError::IpcContract { .. })
        ));
        fs::set_permissions(real.path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            real.read_diverged(10),
            Err(ExecError::IpcContract { .. })
        ));
    }
}
