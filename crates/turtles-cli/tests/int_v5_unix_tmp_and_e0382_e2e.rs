//! Dual-CLI (`turtles` and `cargo-turtles`) E2E integration test suite verifying:
//! - `matrix#v5-11`: Unix short confined worker-temp slots (`tw-*/w<1..=N> <= 48` B, `0700` +
//!   `O_NOFOLLOW`), `AF_UNIX` `UnixListener` binding under deep (`> 85` B) workspaces,
//!   untouched ambient `TMPDIR` under `--jobs 1`, and zero residual `tw-*` pool roots across
//!   normal, timeout, and cancellation exits.
//! - `matrix#v5-12`: Mutable-reference `&mut T` receiver `E0382` stabilization
//!   (`splitmix64_next(state: &mut u64)` `wrapping_add` compiled & caught, `&mut f64` `min`
//!   pruned as `Unviable`, custom non-`Copy` by-value `wrapping_add` pruned as `Unviable`,
//!   and genuine user-authored `E0382` failing closed with exit `1`).

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;

use common::{
    assert_clean_single_line_stderr, cargo_turtles_bin, snapshot_tree_blake3, turtles_bin,
    write_file,
};
use turtles_model::{ExitCode, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn write_crate(ws_dir: &Path, pkg_name: &str, lib_src: &str) {
    write_file(
        &ws_dir.join("Cargo.toml"),
        &format!("[package]\nname = \"{pkg_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
    );
    write_file(&ws_dir.join("src/lib.rs"), lib_src);
}

fn assert_no_host_path_leak(label: &str, text: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            !text.contains(needle),
            "{label} leaked raw host path {needle:?}: {text}"
        );
    }
}

#[cfg(unix)]
mod unix_v5_11 {
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Output;
    use std::thread;
    use std::time::{Duration, Instant};

    use assert_cmd::Command as AssertCommand;
    use turtles_cli::pipeline::{
        PipelineOptions, PreparedWorkspaceOutcome, WorkspaceRunFilter,
        execute_sharded_workspace_run_with_metrics, prepare_and_prune_workspace_filtered,
    };
    use turtles_exec::{
        CancellationToken, ExecError, MAX_UNIX_WORKER_SLOT_PATH_BYTES,
        PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES, WORKER_TMP_DIR_REL, WORKER_TMP_SHORT_PREFIX,
    };
    use turtles_model::{CliConfigOverrides, ResolvedRunConfig, WorkspaceRelPath};

    use super::{assert_no_host_path_leak, write_crate};
    use crate::common::{
        cargo_turtles_bin, parse_diagnostics_jsonl, snapshot_tree_blake3, turtles_bin,
    };

    fn create_0700_dir(path: &Path) {
        fs::create_dir_all(path).expect("create 0700 dir");
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }

    fn run_with_tmp(
        mut cmd: AssertCommand,
        ws_dir: &Path,
        tmp_dir: &Path,
        args: &[&str],
        serial_expect: Option<&str>,
    ) -> Output {
        cmd.current_dir(ws_dir)
            .env("TMPDIR", tmp_dir)
            .env("TEMP", tmp_dir)
            .env("TMP", tmp_dir);
        match serial_expect {
            Some(val) => cmd.env("TURTLES_TEST_EXPECT_SERIAL_TMPDIR", val),
            None => cmd.env_remove("TURTLES_TEST_EXPECT_SERIAL_TMPDIR"),
        };
        cmd.args(args).output().unwrap()
    }

    fn assert_no_residuals_in(dir: &Path) {
        for entry in fs::read_dir(dir).expect("read dir") {
            let name = entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            assert!(
                !name.starts_with("turtles-scratch-")
                    && !name.starts_with(WORKER_TMP_SHORT_PREFIX)
                    && name != WORKER_TMP_DIR_REL,
                "unexpected residual entry in {}: {name}",
                dir.display()
            );
        }
    }

    fn read_logged_pool_roots(log_path: &Path) -> BTreeSet<PathBuf> {
        fs::read_to_string(log_path)
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(PathBuf::from)
            .collect()
    }

    fn assert_all_logged_short_pools_removed(label: &str, log_path: &Path) {
        let roots = read_logged_pool_roots(log_path);
        assert!(
            !roots.is_empty(),
            "{label}: expected at least one observed short tw-* pool root"
        );
        for root in &roots {
            assert!(
                root.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(WORKER_TMP_SHORT_PREFIX)),
                "{label}: expected tw-* pool root, got {}",
                root.display()
            );
            assert!(
                !root.exists(),
                "{label}: residual short pool root still exists: {}",
                root.display()
            );
        }
    }

    #[test]
    fn v5_11_unix_af_unix_sun_len_deep_workspace_parallel_and_zero_residuals() {
        let base = tempfile::tempdir().unwrap();
        let ws_dir = base.path().join(
            "deep_workspace_segment_for_af_unix_sun_len_headroom_alpha/nested_crate_root_beta",
        );
        let parent_tmp = base.path().join(
            "deep_ambient_tmpdir_exceeding_forty_eight_bytes_candidate_one/nested_host_tmp_slot",
        );
        create_0700_dir(&parent_tmp);
        assert!(ws_dir.as_os_str().as_bytes().len() > 85);
        assert!(parent_tmp.as_os_str().as_bytes().len() > 85);

        let serial_tmp = base.path().join("serial_tmp");
        create_0700_dir(&serial_tmp);
        let pool_log = base.path().join("observed_pool_roots.log");
        let parent_tmp_str = parent_tmp.to_string_lossy().into_owned();
        let serial_tmp_str = serial_tmp.to_string_lossy().into_owned();
        let pool_log_lit = pool_log.to_string_lossy().into_owned();

        write_crate(
            &ws_dir,
            "af_unix_sun_len_demo",
            &format!(
                r#"pub fn add(a: i32, b: i32) -> i32 {{ a + b }}
pub fn sub(a: i32, b: i32) -> i32 {{ a - b }}

#[cfg(test)]
mod tests {{
    use std::fs::{{self, OpenOptions}};
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use super::{{add, sub}};

    fn verify_worker_temp(tag: &str) {{
        if let Ok(expected_serial) = std::env::var("TURTLES_TEST_EXPECT_SERIAL_TMPDIR") {{
            assert_eq!(std::env::var("TMPDIR").expect("TMPDIR set in -j 1"), expected_serial);
            return;
        }}
        let td = std::env::temp_dir();
        assert!(td.as_os_str().as_bytes().len() <= {MAX_UNIX_WORKER_SLOT_PATH_BYTES});
        assert_eq!(fs::symlink_metadata(&td).unwrap().permissions().mode() & 0o777, 0o700);
        let pool_root = td.parent().expect("slot parent pool root");
        assert_eq!(fs::symlink_metadata(pool_root).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(pool_root.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("tw-")));
        let mut f = OpenOptions::new().create(true).append(true).open(Path::new({pool_log_lit:?})).unwrap();
        writeln!(f, "{{}}", pool_root.display()).unwrap();
        let _l1 = UnixListener::bind(td.join(format!("{{tag}}_direct.sock"))).expect("AF_UNIX direct");
        let sub_dir = td.join(format!(".tmp{{tag}}01"));
        fs::create_dir(&sub_dir).unwrap();
        let _l2 = UnixListener::bind(sub_dir.join("daemon_ipc.sock")).expect("AF_UNIX nested");
    }}

    #[test] fn checks_add() {{ verify_worker_temp("add"); assert_eq!(add(3, 4), 7); assert_eq!(add(10, 5), 15); }}
    #[test] fn checks_sub() {{ verify_worker_temp("sub"); assert_eq!(sub(10, 4), 6); assert_eq!(sub(2, 5), -3); }}
}}
"#
            ),
        );
        let before_hash = snapshot_tree_blake3(&ws_dir);

        // 1. `turtles run --jobs 2` under deep workspace + deep ambient TMPDIR.
        let out_turtles = run_with_tmp(
            turtles_bin(),
            &ws_dir,
            &parent_tmp,
            &[
                "run",
                "--jobs",
                "2",
                "--output-dir",
                "target/out-turtles-j2",
            ],
            None,
        );
        assert_eq!(
            out_turtles.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out_turtles.stderr)
        );
        assert!(out_turtles.stdout.is_empty());
        assert_eq!(snapshot_tree_blake3(&ws_dir), before_hash);
        assert_no_residuals_in(&parent_tmp);
        assert_all_logged_short_pools_removed("turtles -j 2", &pool_log);
        assert_no_host_path_leak(
            "turtles stderr",
            &String::from_utf8_lossy(&out_turtles.stderr),
            &[&parent_tmp_str],
        );
        let diag_turtles_path = ws_dir.join("target/out-turtles-j2/diagnostics.jsonl");
        assert_no_host_path_leak(
            "turtles diagnostics.jsonl",
            &fs::read_to_string(&diag_turtles_path).unwrap(),
            &[&parent_tmp_str],
        );
        let completed = parse_diagnostics_jsonl(&diag_turtles_path)
            .into_iter()
            .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
            .expect("mutant_execution_completed log");
        assert_eq!(completed["fields"]["worker_tmp_confined"], true);

        // 2. `cargo-turtles turtles run --jobs 2` parity.
        let _ = fs::remove_file(&pool_log);
        let out_cargo = run_with_tmp(
            cargo_turtles_bin(),
            &ws_dir,
            &parent_tmp,
            &[
                "turtles",
                "run",
                "--jobs",
                "2",
                "--cache-dir",
                ".turtles/cache-cargo",
                "--output-dir",
                "target/out-cargo-j2",
            ],
            None,
        );
        assert_eq!(
            out_cargo.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out_cargo.stderr)
        );
        assert!(out_cargo.stdout.is_empty());
        assert_eq!(snapshot_tree_blake3(&ws_dir), before_hash);
        assert_no_residuals_in(&parent_tmp);
        assert_all_logged_short_pools_removed("cargo-turtles -j 2", &pool_log);
        assert_no_host_path_leak(
            "cargo-turtles diagnostics.jsonl",
            &fs::read_to_string(ws_dir.join("target/out-cargo-j2/diagnostics.jsonl")).unwrap(),
            &[&parent_tmp_str],
        );

        // 3. `jobs == 1` preserves ambient TMPDIR untouched (`worker_tmp_confined = false`).
        let _ = fs::remove_file(&pool_log);
        let out_serial = run_with_tmp(
            turtles_bin(),
            &ws_dir,
            &serial_tmp,
            &[
                "run",
                "--jobs",
                "1",
                "--cache-dir",
                ".turtles/cache-j1",
                "--output-dir",
                "target/out-serial-j1",
            ],
            Some(&serial_tmp_str),
        );
        assert_eq!(
            out_serial.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out_serial.stderr)
        );
        assert!(out_serial.stdout.is_empty());
        assert_no_residuals_in(&serial_tmp);
        assert!(read_logged_pool_roots(&pool_log).is_empty());
        let completed_j1 =
            parse_diagnostics_jsonl(&ws_dir.join("target/out-serial-j1/diagnostics.jsonl"))
                .into_iter()
                .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
                .expect("j1 mutant_execution_completed log");
        assert_eq!(completed_j1["fields"]["worker_tmp_confined"], false);

        // 4. Timeout exit (exit 3) leaves zero residual tw-* pool root directories.
        let ws_timeout = base
            .path()
            .join("deep_timeout_workspace_for_tw_cleanup_alpha/nested_timeout_crate_beta");
        let timeout_log = base.path().join("timeout_pool_roots.log");
        let timeout_log_lit = timeout_log.to_string_lossy().into_owned();
        write_crate(
            &ws_timeout,
            "tw_timeout_demo",
            &format!(
                r#"pub fn spin_if_mutated(mut n: i32) -> i32 {{
    let mut acc = 0;
    while n > 0 {{ acc += 1; n -= 1; }}
    acc
}}
#[cfg(test)]
mod tests {{
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::path::Path;
    use super::spin_if_mutated;
    fn log_root() {{
        if let Some(root) = std::env::temp_dir().parent() {{
            let mut f = OpenOptions::new().create(true).append(true).open(Path::new({timeout_log_lit:?})).unwrap();
            writeln!(f, "{{}}", root.display()).unwrap();
        }}
    }}
    #[test] fn t_spin() {{ log_root(); assert_eq!(spin_if_mutated(3), 3); }}
    #[test] fn t_other() {{ log_root(); assert_eq!(spin_if_mutated(1), 1); }}
}}
"#
            ),
        );
        let out_timeout = run_with_tmp(
            turtles_bin(),
            &ws_timeout,
            &parent_tmp,
            &[
                "run",
                "--jobs",
                "2",
                "--min-timeout-ms",
                "250",
                "--output-dir",
                "target/out-timeout",
            ],
            None,
        );
        assert_eq!(
            out_timeout.status.code(),
            Some(3),
            "stderr: {}",
            String::from_utf8_lossy(&out_timeout.stderr)
        );
        assert!(out_timeout.stdout.is_empty());
        assert_no_residuals_in(&parent_tmp);
        assert_all_logged_short_pools_removed("timeout -j 2", &timeout_log);

        // 5. Cancellation exit leaves zero residual tw-* pool root directories.
        let ws_cancel = base
            .path()
            .join("deep_cancel_workspace_for_tw_cleanup_alpha/nested_cancel_crate_beta");
        let cancel_log = base.path().join("cancel_pool_roots.log");
        let cancel_log_lit = cancel_log.to_string_lossy().into_owned();
        write_crate(
            &ws_cancel,
            "tw_cancel_demo",
            &format!(
                r#"pub fn add(a: i32, b: i32) -> i32 {{ a + b }}
pub fn mul(a: i32, b: i32) -> i32 {{ a * b }}
#[cfg(test)]
mod tests {{
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::path::Path;
    use std::time::Duration;
    use super::{{add, mul}};
    fn record_and_pause() {{
        if let Some(root) = std::env::temp_dir().parent() {{
            let mut f = OpenOptions::new().create(true).append(true).open(Path::new({cancel_log_lit:?})).unwrap();
            writeln!(f, "{{}}", root.display()).unwrap();
        }}
        if std::env::var("TURTLES_MUTANT_ID").ok().as_deref() != Some("0") {{
            std::thread::sleep(Duration::from_millis(200));
        }}
    }}
    #[test] fn t_add() {{ record_and_pause(); assert_eq!(add(3, 4), 7); }}
    #[test] fn t_mul() {{ record_and_pause(); assert_eq!(mul(3, 4), 12); }}
}}
"#
            ),
        );
        let resolved = ResolvedRunConfig::resolve(
            None,
            &CliConfigOverrides {
                jobs: Some(2),
                output_dir: Some(WorkspaceRelPath::try_from("target/out-cancel").unwrap()),
                ..CliConfigOverrides::default()
            },
        )
        .unwrap();
        let opts = PipelineOptions {
            scratch_parent_dir: Some(parent_tmp.clone()),
            ..PipelineOptions::default()
        };
        let cancel = CancellationToken::new();
        let build = match prepare_and_prune_workspace_filtered(
            &ws_cancel,
            &resolved,
            &opts,
            &WorkspaceRunFilter::default(),
            &cancel,
            None,
            None,
            None,
        )
        .unwrap()
        {
            PreparedWorkspaceOutcome::Ready(b) => *b,
            other => panic!("expected Ready build, got {other:?}"),
        };
        let cancel_clone = cancel.clone();
        let cancel_log_watch = cancel_log.clone();
        let watcher = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline && read_logged_pool_roots(&cancel_log_watch).is_empty()
            {
                thread::sleep(Duration::from_millis(10));
            }
            cancel_clone.cancel();
        });
        let err = execute_sharded_workspace_run_with_metrics(
            build,
            &ws_cancel,
            &resolved,
            "e2e-cancel-tw",
            &cancel,
            None,
            None,
            None,
        )
        .expect_err("cancelled run must return ExecError::Cancelled");
        watcher.join().unwrap();
        assert!(matches!(
            err.downcast_ref::<ExecError>(),
            Some(ExecError::Cancelled)
        ));
        assert_no_residuals_in(&parent_tmp);
        assert_all_logged_short_pools_removed("cancellation -j 2", &cancel_log);
    }

    #[test]
    fn v5_04_unix_30_byte_ambient_tmpdir_prefers_platform_short_root() {
        let platform_short = if cfg!(target_os = "macos") {
            Path::new("/private/tmp")
        } else {
            Path::new("/tmp")
        };
        let outer = tempfile::Builder::new()
            .prefix("t-")
            .rand_bytes(4)
            .tempdir_in(platform_short)
            .unwrap();
        let pad_len = 30usize
            .checked_sub(outer.path().as_os_str().as_bytes().len() + 1)
            .expect("platform short tempdir leaves room for 30-byte ambient path");
        let ambient_30 = outer.path().join("a".repeat(pad_len));
        create_0700_dir(&ambient_30);
        assert_eq!(ambient_30.as_os_str().as_bytes().len(), 30);

        let base = tempfile::tempdir().unwrap();
        let ws_dir = base.path().join("ws_v5_04_short_root_pref");
        let pool_log = base.path().join("v5_04_pool_roots.log");
        let ambient_30_str = ambient_30.to_string_lossy().into_owned();
        let platform_short_str = platform_short.to_string_lossy().into_owned();
        let pool_log_lit = pool_log.to_string_lossy().into_owned();
        let max_expected_slot_len = if cfg!(target_os = "linux") {
            20usize
        } else {
            PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES
        };

        write_crate(
            &ws_dir,
            "v5_04_short_pref_demo",
            &format!(
                r#"pub fn add(a: i32, b: i32) -> i32 {{ a + b }}
pub fn sub(a: i32, b: i32) -> i32 {{ a - b }}

#[cfg(test)]
mod tests {{
    use std::fs::{{self, OpenOptions}};
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use super::{{add, sub}};

    fn verify_short_pref_slot(tag: &str) {{
        let td = std::env::temp_dir();
        let td_len = td.as_os_str().as_bytes().len();
        assert!(
            td_len <= {max_expected_slot_len},
            "expected slot <= {max_expected_slot_len} B, got {{td_len}} B: {{}}",
            td.display()
        );
        assert!(!td.starts_with(Path::new({ambient_30_str:?})));
        let pool_root = td.parent().expect("slot parent pool root");
        assert_eq!(pool_root.parent(), Some(Path::new({platform_short_str:?})));
        let td_meta = fs::symlink_metadata(&td).unwrap();
        let root_meta = fs::symlink_metadata(pool_root).unwrap();
        assert!(!td_meta.file_type().is_symlink());
        assert!(!root_meta.file_type().is_symlink());
        assert_eq!(td_meta.permissions().mode() & 0o777, 0o700);
        assert_eq!(root_meta.permissions().mode() & 0o777, 0o700);
        assert!(
            pool_root
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("tw-"))
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(Path::new({pool_log_lit:?}))
            .unwrap();
        let line = format!("{{}}\n", pool_root.display());
        f.write_all(line.as_bytes()).unwrap();
        let _l1 = UnixListener::bind(td.join(format!("{{tag}}_direct.sock"))).expect("AF_UNIX direct");
        let sub_dir = td.join(format!(".tmp{{tag}}01"));
        fs::create_dir(&sub_dir).unwrap();
        let _l2 = UnixListener::bind(sub_dir.join("ipc.sock")).expect("AF_UNIX nested");
    }}

    #[test] fn checks_add() {{ verify_short_pref_slot("add"); assert_eq!(add(3, 4), 7); assert_eq!(add(10, 5), 15); }}
    #[test] fn checks_sub() {{ verify_short_pref_slot("sub"); assert_eq!(sub(10, 4), 6); assert_eq!(sub(2, 5), -3); }}
}}
"#
            ),
        );
        let before_hash = snapshot_tree_blake3(&ws_dir);

        for (label, cmd, args, out_rel) in [
            (
                "turtles -j 2 30B TMPDIR",
                turtles_bin(),
                vec![
                    "run",
                    "--jobs",
                    "2",
                    "--output-dir",
                    "target/out-v5-04-turtles",
                ],
                "target/out-v5-04-turtles",
            ),
            (
                "cargo-turtles -j 2 30B TMPDIR",
                cargo_turtles_bin(),
                vec![
                    "turtles",
                    "run",
                    "--jobs",
                    "2",
                    "--cache-dir",
                    ".turtles/cache-v5-04-cargo",
                    "--output-dir",
                    "target/out-v5-04-cargo",
                ],
                "target/out-v5-04-cargo",
            ),
        ] {
            let _ = fs::remove_file(&pool_log);
            let out = run_with_tmp(cmd, &ws_dir, &ambient_30, &args, None);
            assert_eq!(
                out.status.code(),
                Some(0),
                "{label} stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.stdout.is_empty());
            assert_eq!(snapshot_tree_blake3(&ws_dir), before_hash);
            assert_no_residuals_in(&ambient_30);
            assert_all_logged_short_pools_removed(label, &pool_log);
            for root in read_logged_pool_roots(&pool_log) {
                assert_eq!(root.parent(), Some(platform_short));
            }
            assert_no_host_path_leak(
                label,
                &String::from_utf8_lossy(&out.stderr),
                &[&ambient_30_str],
            );
            let diag_path = ws_dir.join(out_rel).join("diagnostics.jsonl");
            assert_no_host_path_leak(
                label,
                &fs::read_to_string(&diag_path).unwrap(),
                &[&ambient_30_str],
            );
            let completed = parse_diagnostics_jsonl(&diag_path)
                .into_iter()
                .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
                .expect("mutant_execution_completed log");
            assert_eq!(completed["fields"]["worker_tmp_confined"], true);
        }
    }
}

#[test]
fn v5_12_dual_cli_mut_ref_receiver_wrapping_add_min_prune_and_user_e0382_fail_closed() {
    let base = tempfile::tempdir().unwrap();
    let ws_ok = base.path().join("ws_mut_ref_ok");
    let lib_src = r#"pub fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

pub fn clamp_max(state: &mut f64) -> f64 {
    *state = state.min(10.0);
    *state
}

pub struct OwnedCounter(String, u64);

impl OwnedCounter {
    pub fn wrapping_add(self, rhs: u64) -> u64 {
        let _ = self.0.len();
        self.1 + rhs
    }

    pub fn wrapping_sub(self, rhs: u64) -> u64 {
        let _ = self.0.len();
        self.1 - rhs
    }
}

pub fn owned_step(v: u64) -> u64 {
    OwnedCounter(String::from("k"), v).wrapping_add(5)
}

pub fn add_pair(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::{OwnedCounter, add_pair, clamp_max, owned_step, splitmix64_next};

    #[test]
    fn tests_splitmix64_next() {
        let mut s = 1u64;
        let out = splitmix64_next(&mut s);
        assert_eq!(s, 1u64.wrapping_add(0x9E37_79B9_7F4A_7C15));
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        assert_eq!(out, z ^ (z >> 31));
    }

    #[test]
    fn tests_clamp_max() {
        let mut low = 5.0;
        assert_eq!(clamp_max(&mut low), 5.0);
        assert_eq!(low, 5.0);
        let mut high = 15.0;
        assert_eq!(clamp_max(&mut high), 10.0);
        assert_eq!(high, 10.0);
    }

    #[test]
    fn tests_owned_counter_and_siblings() {
        assert_eq!(owned_step(10), 15);
        assert_eq!(owned_step(20), 25);
        assert_eq!(OwnedCounter(String::from("k"), 20).wrapping_sub(3), 17);
        assert_eq!(OwnedCounter(String::from("k"), 12).wrapping_sub(4), 8);
        assert_eq!(add_pair(3, 4), 7);
        assert_eq!(add_pair(10, 5), 15);
    }
}
"#;
    let line_of = |needle: &str| -> u32 {
        lib_src
            .lines()
            .position(|l| l.contains(needle))
            .expect(needle) as u32
            + 1
    };
    let splitmix_line = line_of("state.wrapping_add");
    let clamp_line = line_of("state.min(10.0)");
    let owned_line = line_of("OwnedCounter(String::from(\"k\"), v).wrapping_add(5)");
    let add_pair_line = line_of("a + b");

    write_crate(&ws_ok, "mut_ref_e0382_demo", lib_src);
    let before_hash = snapshot_tree_blake3(&ws_ok);

    let verify_ok = |label: &str, out_dir: &Path| {
        let report =
            read_report_json(fs::File::open(out_dir.join("report.json")).unwrap()).unwrap();
        let outcomes =
            read_outcomes_jsonl(fs::File::open(out_dir.join("outcomes.jsonl")).unwrap()).unwrap();
        assert_eq!(report.exit_code, ExitCode::Success, "{label}: {report:?}");
        assert_eq!(report.verdicts.missed, 0);
        assert_eq!(report.verdicts.no_coverage, 0);
        assert!(report.verdicts.caught > 0 && report.verdicts.unviable >= 2);

        let splitmix_mut = outcomes
            .iter()
            .find(|o| o.line == splitmix_line && o.operator == "wrapping_add")
            .unwrap_or_else(|| panic!("{label}: missing splitmix64_next wrapping_add"));
        assert_eq!(splitmix_mut.verdict, Verdict::Caught);

        let clamp_mut = outcomes
            .iter()
            .find(|o| o.line == clamp_line && o.operator == "min")
            .unwrap_or_else(|| panic!("{label}: missing clamp_max min"));
        assert_eq!(clamp_mut.verdict, Verdict::Unviable);

        let owned_mut = outcomes
            .iter()
            .find(|o| o.line == owned_line && o.operator == "wrapping_add")
            .unwrap_or_else(|| panic!("{label}: missing OwnedCounter wrapping_add"));
        assert_eq!(owned_mut.verdict, Verdict::Unviable);

        let sibling_caught = outcomes
            .iter()
            .filter(|o| o.line == add_pair_line && o.verdict == Verdict::Caught)
            .count();
        assert!(sibling_caught >= 2);
    };

    for (label, mut cmd, args, out_rel) in [
        (
            "turtles",
            turtles_bin(),
            vec!["run", "--output-dir", "target/out-turtles"],
            "target/out-turtles",
        ),
        (
            "cargo-turtles",
            cargo_turtles_bin(),
            vec![
                "turtles",
                "run",
                "--cache-dir",
                ".turtles/cache-cargo",
                "--output-dir",
                "target/out-cargo",
            ],
            "target/out-cargo",
        ),
    ] {
        let out = cmd.current_dir(&ws_ok).args(args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        assert_eq!(snapshot_tree_blake3(&ws_ok), before_hash);
        verify_ok(label, &ws_ok.join(out_rel));
    }

    // Genuine user-authored E0382 compile error fails closed with exit 1 & sanitized stderr.
    let ws_bad = base.path().join("ws_user_e0382");
    let ws_bad_str = ws_bad.to_string_lossy().into_owned();
    write_crate(
        &ws_bad,
        "user_e0382_demo",
        "pub fn add_ok(a: i32, b: i32) -> i32 { a + b }\npub fn user_move_bug(s: String) -> (String, String) { let first = s; let second = s; (first, second) }\n",
    );
    for (label, mut cmd, args) in [
        (
            "user E0382 turtles",
            turtles_bin(),
            vec!["-q", "run", "--output-dir", "target/out-bad-turtles"],
        ),
        (
            "user E0382 cargo-turtles",
            cargo_turtles_bin(),
            vec![
                "turtles",
                "-q",
                "run",
                "--output-dir",
                "target/out-bad-cargo",
            ],
        ),
    ] {
        let out = cmd.current_dir(&ws_bad).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{label}");
        assert!(out.stdout.is_empty());
        assert_clean_single_line_stderr(&out.stderr);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("unviable mutation build") && stderr.contains("use of moved value"),
            "{label}: unexpected stderr: {stderr}"
        );
        assert_no_host_path_leak(label, &stderr, &[&ws_bad_str]);
    }
}
