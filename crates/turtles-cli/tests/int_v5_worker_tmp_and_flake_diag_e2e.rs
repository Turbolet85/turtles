//! Dual-CLI (`turtles` and `cargo-turtles`) integration and E2E test suite verifying
//! `matrix#v5-16`: confined per-worker temporary-directory isolation across concurrent
//! test workers, zero-residual teardown across normal/failure/timeout/reuse paths,
//! whole-scratch disk-budget preservation, fail-closed confinement rejections, and
//! deterministic cross-file single-test concurrency-flake diagnostics.

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{
    cargo_turtles_bin, metric_gauge_values, parse_diagnostics_jsonl, snapshot_tree_blake3,
    sum_metric_counter, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_cli::pipeline::{
    PipelineOptions, PreparedWorkspaceOutcome, WorkspaceRunFilter,
    execute_sharded_workspace_run_with_metrics, prepare_and_prune_workspace_filtered,
};
use turtles_exec::{
    CancellationToken, ExecError, ScratchMetrics, WORKER_TMP_DIR_REL, WORKER_TMP_SHORT_PREFIX,
    cleanup_reusable_scratch_pool,
};
use turtles_model::{CliConfigOverrides, ExitCode, ResolvedRunConfig, WorkspaceRelPath};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn create_0700_dir(parent: &Path, name: &str) -> PathBuf {
    let dir = parent.join(name);
    fs::create_dir_all(&dir).expect("create 0700 dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }
    dir
}

fn assert_no_residual_scratch_or_worker_tmp(parent_tmp: &Path) {
    for entry in fs::read_dir(parent_tmp).expect("read parent_tmp") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with("turtles-scratch-")
                && !name.starts_with(WORKER_TMP_SHORT_PREFIX)
                && name != WORKER_TMP_DIR_REL,
            "unexpected residual scratch/worker-tmp entry in {}: {name}",
            parent_tmp.display()
        );
    }
}

fn assert_no_host_temp_leak(label: &str, text: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            !text.contains(needle),
            "{label} leaked raw host path {needle:?}: {text}"
        );
    }
}

#[test]
fn v5_16_dual_cli_parallel_worker_tmp_isolation_zero_residuals_and_disk_ratio() {
    let base = tempfile::tempdir().unwrap();
    let ws_dir = base.path().join("ws_iso");
    let parent_tmp = create_0700_dir(base.path(), "isolated_host_tmp");
    let external = tempfile::tempdir().unwrap();
    let sentinel_file = external.path().join("sentinel.txt");
    fs::write(&sentinel_file, "external-sentinel-intact").unwrap();

    let sentinel_lit = sentinel_file.to_string_lossy().replace('\\', "/");
    let parent_tmp_str = parent_tmp.to_string_lossy().into_owned();
    let external_str = external.path().to_string_lossy().into_owned();

    write_file(
        &ws_dir.join("Cargo.toml"),
        "[package]\nname = \"tmp_iso_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_dir.join("src/lib.rs"),
        &format!(
            r#"pub fn add(a: i32, b: i32) -> i32 {{
    a + b
}}

pub fn sub(a: i32, b: i32) -> i32 {{
    a - b
}}

#[cfg(test)]
mod tests {{
    use std::fs;
    use std::path::Path;

    use super::{{add, sub}};

    fn exercise_temp_isolation(tag: &str) {{
        let td = std::env::temp_dir();
        let td_str = td.to_string_lossy().replace('\\', "/");
        let is_short_slot = td
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| {{
                n.starts_with('w') && n.len() > 1 && n[1..].bytes().all(|b| b.is_ascii_digit())
            }})
            && td
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("tw-"));
        if td_str.contains("/worker-tmp/worker-") || is_short_slot {{
            let tmpdir = std::env::var("TMPDIR").expect("TMPDIR set");
            let temp = std::env::var("TEMP").expect("TEMP set");
            let tmp = std::env::var("TMP").expect("TMP set");
            assert_eq!(tmpdir, temp);
            assert_eq!(tmpdir, tmp);

            let fixed = td.join("colliding_fixed.tmp");
            assert!(
                !fixed.exists(),
                "fixed filename must never collide across workers or persist across tasks"
            );
            fs::write(&fixed, tag).unwrap();
            assert_eq!(fs::read_to_string(&fixed).unwrap(), tag);

            #[cfg(unix)]
            {{
                use std::os::unix::fs::symlink;
                let link_path = td.join("sentinel_link.txt");
                let _ = symlink(Path::new({sentinel_lit:?}), &link_path);
            }}
        }}
    }}

    #[test]
    fn checks_add() {{
        exercise_temp_isolation("add");
        assert_eq!(add(3, 4), 7);
        assert_eq!(add(10, 5), 15);
    }}

    #[test]
    fn checks_sub() {{
        exercise_temp_isolation("sub");
        assert_eq!(sub(10, 4), 6);
        assert_eq!(sub(2, 5), -3);
    }}
}}
"#
        ),
    );

    let before_hash = snapshot_tree_blake3(&ws_dir);

    // 1. `turtles run -j 2` isolates worker temp dirs, leaves zero residuals, keeps disk_ratio <= 1.0.
    let out_turtles = turtles_bin()
        .current_dir(&ws_dir)
        .env("TMPDIR", &parent_tmp)
        .env("TEMP", &parent_tmp)
        .env("TMP", &parent_tmp)
        .args([
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "target/out-turtles-j2",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_turtles.status.code(),
        Some(0),
        "turtles -j 2 stderr: {}",
        String::from_utf8_lossy(&out_turtles.stderr)
    );
    assert!(out_turtles.stdout.is_empty());
    assert_eq!(snapshot_tree_blake3(&ws_dir), before_hash);
    assert_eq!(
        fs::read_to_string(&sentinel_file).unwrap(),
        "external-sentinel-intact"
    );
    assert_no_residual_scratch_or_worker_tmp(&parent_tmp);

    let turtles_stderr = String::from_utf8_lossy(&out_turtles.stderr);
    assert_no_host_temp_leak(
        "turtles stderr",
        &turtles_stderr,
        &[&parent_tmp_str, &external_str],
    );
    let diag_turtles_path = ws_dir.join("target/out-turtles-j2/diagnostics.jsonl");
    let diag_turtles_raw = fs::read_to_string(&diag_turtles_path).unwrap();
    assert_no_host_temp_leak(
        "turtles diagnostics.jsonl",
        &diag_turtles_raw,
        &[&parent_tmp_str, &external_str],
    );
    let diag_turtles = parse_diagnostics_jsonl(&diag_turtles_path);
    let completed_turtles = diag_turtles
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("mutant_execution_completed log");
    assert_eq!(completed_turtles["fields"]["worker_tmp_confined"], true);
    let disk_ratios = metric_gauge_values(&diag_turtles, "turtles.scratch.disk_ratio");
    assert!(
        !disk_ratios.is_empty() && disk_ratios.iter().all(|&r| r <= 1.0),
        "expected whole-scratch turtles.scratch.disk_ratio <= 1.0, got {disk_ratios:?}"
    );

    // 2. `cargo-turtles turtles run -j 2` matches parity with zero residuals and empty stdout.
    let out_cargo = cargo_turtles_bin()
        .current_dir(&ws_dir)
        .env("TMPDIR", &parent_tmp)
        .env("TEMP", &parent_tmp)
        .env("TMP", &parent_tmp)
        .args([
            "turtles",
            "run",
            "--jobs",
            "2",
            "--cache-dir",
            ".turtles/cache-cargo",
            "--output-dir",
            "target/out-cargo-j2",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_cargo.status.code(),
        Some(0),
        "cargo-turtles -j 2 stderr: {}",
        String::from_utf8_lossy(&out_cargo.stderr)
    );
    assert!(out_cargo.stdout.is_empty());
    assert_eq!(snapshot_tree_blake3(&ws_dir), before_hash);
    assert_eq!(
        fs::read_to_string(&sentinel_file).unwrap(),
        "external-sentinel-intact"
    );
    assert_no_residual_scratch_or_worker_tmp(&parent_tmp);

    let diag_cargo_path = ws_dir.join("target/out-cargo-j2/diagnostics.jsonl");
    let diag_cargo_raw = fs::read_to_string(&diag_cargo_path).unwrap();
    assert_no_host_temp_leak(
        "cargo-turtles diagnostics.jsonl",
        &diag_cargo_raw,
        &[&parent_tmp_str, &external_str],
    );
    let diag_cargo = parse_diagnostics_jsonl(&diag_cargo_path);
    let completed_cargo = diag_cargo
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("cargo-turtles mutant_execution_completed log");
    assert_eq!(completed_cargo["fields"]["worker_tmp_confined"], true);

    // 3. Serial `-j 1` leaves ambient temp vars untouched (`worker_tmp_confined = false`).
    let out_serial = turtles_bin()
        .current_dir(&ws_dir)
        .env("TMPDIR", &parent_tmp)
        .env("TEMP", &parent_tmp)
        .env("TMP", &parent_tmp)
        .args([
            "run",
            "--jobs",
            "1",
            "--cache-dir",
            ".turtles/cache-j1",
            "--output-dir",
            "target/out-turtles-j1",
        ])
        .output()
        .unwrap();
    assert_eq!(out_serial.status.code(), Some(0));
    assert!(out_serial.stdout.is_empty());
    assert_no_residual_scratch_or_worker_tmp(&parent_tmp);
    let diag_j1 = parse_diagnostics_jsonl(&ws_dir.join("target/out-turtles-j1/diagnostics.jsonl"));
    let completed_j1 = diag_j1
        .iter()
        .find(|r| r["fields"]["stage"] == "mutant_execution_completed")
        .expect("j1 mutant_execution_completed log");
    assert_eq!(completed_j1["fields"]["worker_tmp_confined"], false);

    // 4. Reusable scratch run under -j 2 sets worker_tmp_confined = true and leaves zero worker-tmp in slot.
    let pool_dir = create_0700_dir(base.path(), "reuse_pool");
    let resolved = ResolvedRunConfig::resolve(
        None,
        &CliConfigOverrides {
            jobs: Some(2),
            cache_dir: Some(WorkspaceRelPath::try_from(".turtles/cache-reuse").unwrap()),
            output_dir: Some(WorkspaceRelPath::try_from("target/out-reuse-j2").unwrap()),
            ..CliConfigOverrides::default()
        },
    )
    .unwrap();
    let opts = PipelineOptions {
        scratch_reuse_dir: Some(pool_dir.clone()),
        scratch_parent_dir: Some(parent_tmp.clone()),
        ..PipelineOptions::default()
    };
    let cancel = CancellationToken::new();
    let prepared = prepare_and_prune_workspace_filtered(
        &ws_dir,
        &resolved,
        &opts,
        &WorkspaceRunFilter::default(),
        &cancel,
        None,
        None,
        None,
    )
    .unwrap();
    let build = match prepared {
        PreparedWorkspaceOutcome::Ready(b) => *b,
        other => panic!("expected Ready build, got {other:?}"),
    };
    let slot_worker_tmp = build.scratch.worker_tmp_root();
    let artifacts = execute_sharded_workspace_run_with_metrics(
        build,
        &ws_dir,
        &resolved,
        "e2e-reuse-j2",
        &cancel,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(artifacts.report.exit_code, ExitCode::Success);
    assert!(artifacts.worker_tmp_confined);
    assert!(
        !slot_worker_tmp.exists(),
        "reusable scratch slot must have zero residual worker-tmp after run"
    );
    assert_eq!(
        fs::read_to_string(&sentinel_file).unwrap(),
        "external-sentinel-intact"
    );
    cleanup_reusable_scratch_pool(&pool_dir, None).unwrap();
}

#[test]
fn v5_16_worker_tmp_zero_residuals_on_baseline_failure_timeout_and_confinement_rejection() {
    let base = tempfile::tempdir().unwrap();
    let parent_tmp = create_0700_dir(base.path(), "fault_host_tmp");
    let parent_tmp_str = parent_tmp.to_string_lossy().into_owned();

    // 1. Baseline failure (exit 4) leaves zero residual scratch/worker-tmp directories.
    let ws_fail = base.path().join("ws_base_fail");
    write_file(
        &ws_fail.join("Cargo.toml"),
        "[package]\nname = \"base_fail_wt\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_fail.join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::add;

    #[test]
    fn t_pass() {
        std::fs::write(std::env::temp_dir().join("pass.tmp"), "ok").unwrap();
        assert_eq!(add(1, 2), 3);
    }

    #[test]
    fn t_fail() {
        std::fs::write(std::env::temp_dir().join("fail.tmp"), "boom").unwrap();
        assert_eq!(add(1, 2), 99);
    }
}
"#,
    );
    let out_fail = turtles_bin()
        .current_dir(&ws_fail)
        .env("TMPDIR", &parent_tmp)
        .env("TEMP", &parent_tmp)
        .env("TMP", &parent_tmp)
        .args(["run", "--jobs", "2", "--output-dir", "target/out-fail"])
        .output()
        .unwrap();
    assert_eq!(out_fail.status.code(), Some(4));
    assert!(out_fail.stdout.is_empty());
    assert_no_residual_scratch_or_worker_tmp(&parent_tmp);
    assert_no_host_temp_leak(
        "baseline fail stderr",
        &String::from_utf8_lossy(&out_fail.stderr),
        &[&parent_tmp_str],
    );

    // 2. Mutant timeout (exit 3) leaves zero residual scratch/worker-tmp directories.
    let ws_timeout = base.path().join("ws_timeout");
    write_file(
        &ws_timeout.join("Cargo.toml"),
        "[package]\nname = \"timeout_wt\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_timeout.join("src/lib.rs"),
        r#"pub fn spin_if_mutated(mut n: i32) -> i32 {
    let mut acc = 0;
    while n > 0 {
        acc += 1;
        n -= 1;
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::spin_if_mutated;

    #[test]
    fn t_spin() {
        std::fs::write(std::env::temp_dir().join("timeout.tmp"), "spin").unwrap();
        assert_eq!(spin_if_mutated(3), 3);
    }

    #[test]
    fn t_other() {
        std::fs::write(std::env::temp_dir().join("other.tmp"), "ok").unwrap();
        assert_eq!(spin_if_mutated(1), 1);
    }
}
"#,
    );
    let out_timeout = turtles_bin()
        .current_dir(&ws_timeout)
        .env("TMPDIR", &parent_tmp)
        .env("TEMP", &parent_tmp)
        .env("TMP", &parent_tmp)
        .args([
            "run",
            "--jobs",
            "2",
            "--min-timeout-ms",
            "250",
            "--output-dir",
            "target/out-timeout",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_timeout.status.code(),
        Some(3),
        "expected exit 3 timeout, stderr: {}",
        String::from_utf8_lossy(&out_timeout.stderr)
    );
    assert!(out_timeout.stdout.is_empty());
    assert_no_residual_scratch_or_worker_tmp(&parent_tmp);

    // 3. Reusable-slot `worker-tmp` symlink trap fails closed (exit 1) with metric + scrubbed WARN.
    let ws_trap = base.path().join("ws_trap");
    write_file(
        &ws_trap.join("Cargo.toml"),
        "[package]\nname = \"trap_wt\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_trap.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() { assert_eq!(super::add(2, 3), 5); }\n}\n",
    );

    let pool_dir = create_0700_dir(base.path(), "trap_pool");
    let external_target = tempfile::tempdir().unwrap();
    let sentinel = external_target.path().join("untouched.txt");
    fs::write(&sentinel, "untouched").unwrap();
    let external_str = external_target.path().to_string_lossy().into_owned();
    let pool_str = pool_dir.to_string_lossy().into_owned();

    let resolved = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    let opts = PipelineOptions {
        scratch_reuse_dir: Some(pool_dir.clone()),
        ..PipelineOptions::default()
    };
    let cancel = CancellationToken::new();

    // Seed ready reusable slot first.
    let first = prepare_and_prune_workspace_filtered(
        &ws_trap,
        &resolved,
        &opts,
        &WorkspaceRunFilter::default(),
        &cancel,
        None,
        None,
        None,
    )
    .unwrap();
    let slot_worker_tmp = match first {
        PreparedWorkspaceOutcome::Ready(b) => b.scratch.worker_tmp_root(),
        other => panic!("expected Ready build, got {other:?}"),
    };

    // Plant symlink trap (Unix) or non-dir trap (Windows) at `<scratch_root>/worker-tmp`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(external_target.path(), &slot_worker_tmp).unwrap();
    }
    #[cfg(not(unix))]
    {
        fs::write(&slot_worker_tmp, "not-a-dir").unwrap();
    }

    let telemetry_cfg = turtles_cli::TelemetryConfig {
        workspace_root: ws_trap.clone(),
        output_dir: WorkspaceRelPath::try_from("target/out-trap").unwrap(),
        deployment_env: turtles_cli::DeploymentEnvironment::Local,
        verbosity: clap_verbosity_flag::Verbosity::new(0, 0),
        enable_stderr: false,
    };
    let guard = turtles_cli::init_stage1_scoped(&telemetry_cfg).unwrap();
    let scratch_metrics = ScratchMetrics::new(&guard.meter("turtles-exec"));
    let err = prepare_and_prune_workspace_filtered(
        &ws_trap,
        &resolved,
        &opts,
        &WorkspaceRunFilter::default(),
        &cancel,
        None,
        Some(&scratch_metrics),
        None,
    )
    .unwrap_err();
    guard.shutdown();

    let exec_err = err
        .downcast_ref::<ExecError>()
        .expect("expected ExecError::ScratchMirror on confinement rejection");
    assert!(matches!(exec_err, ExecError::ScratchMirror { .. }));
    assert_eq!(exec_err.exit_code(), ExitCode::InternalOrUsageError);
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "untouched");

    let diag_path = ws_trap.join("target/out-trap/diagnostics.jsonl");
    let diag_raw = fs::read_to_string(&diag_path).unwrap();
    assert_no_host_temp_leak(
        "confinement rejection diagnostics.jsonl",
        &diag_raw,
        &[&external_str, &pool_str],
    );
    let diag = parse_diagnostics_jsonl(&diag_path);
    assert!(
        sum_metric_counter(&diag, "exec.scratch.confinement_rejected_total", None) >= 1,
        "expected exec.scratch.confinement_rejected_total >= 1"
    );
    assert!(
        diag.iter().any(|r| {
            r.get("level").and_then(JsonValue::as_str) == Some("WARN")
                && r.get("module").and_then(JsonValue::as_str) == Some("turtles_exec::worker_tmp")
        }),
        "expected scrubbed WARN from turtles_exec::worker_tmp in diagnostics.jsonl"
    );

    let _ = fs::remove_file(&slot_worker_tmp);
    cleanup_reusable_scratch_pool(&pool_dir, None).unwrap();
}

#[test]
fn v5_16_dual_cli_cross_file_flake_warning_stderr_quiet_and_cache_neutrality() {
    let base = tempfile::tempdir().unwrap();
    let ws_dir = base.path().join("ws_flake");
    let parent_tmp = create_0700_dir(base.path(), "flake_host_tmp");
    let parent_tmp_str = parent_tmp.to_string_lossy().into_owned();

    write_file(
        &ws_dir.join("Cargo.toml"),
        "[package]\nname = \"flake_diag_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws_dir.join("src/a.rs"),
        "pub fn calc_a(x: i32, y: i32) -> i32 {\n    (x + y) + 2\n}\n",
    );
    write_file(
        &ws_dir.join("src/b.rs"),
        "pub fn calc_b(x: i32, y: i32) -> i32 {\n    x + y\n}\n",
    );
    write_file(
        &ws_dir.join("src/c.rs"),
        "pub fn calc_c(x: i32, y: i32) -> i32 {\n    x + y\n}\n",
    );
    write_file(
        &ws_dir.join("src/lib.rs"),
        r#"pub mod a;
pub mod b;
pub mod c;

pub fn aux_secondary(x: i32) -> i32 {
    x + 1
}

#[cfg(test)]
mod tests {
    use super::{a, aux_secondary, b, c};

    #[test]
    fn broad_collider() {
        assert_eq!(a::calc_a(3, 4), 9);
        assert_eq!(a::calc_a(10, 5), 17);
        assert_eq!(b::calc_b(3, 4), 7);
        assert_eq!(b::calc_b(10, 5), 15);
        assert_eq!(c::calc_c(3, 4), 7);
        assert_eq!(c::calc_c(10, 5), 15);
    }

    #[test]
    fn independent_secondary() {
        assert_eq!(aux_secondary(3), 4);
        assert_eq!(aux_secondary(10), 11);
    }
}
"#,
    );

    // 1. Live concurrent `turtles run -j 2`: emits trace-correlated WARN in diagnostics.jsonl + concise stderr WARN.
    let out_live = turtles_bin()
        .current_dir(&ws_dir)
        .env("TMPDIR", &parent_tmp)
        .env("TEMP", &parent_tmp)
        .env("TMP", &parent_tmp)
        .args([
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "target/out-flake-live",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_live.status.code(),
        Some(0),
        "live flake run stderr: {}",
        String::from_utf8_lossy(&out_live.stderr)
    );
    assert!(out_live.stdout.is_empty());
    assert_no_residual_scratch_or_worker_tmp(&parent_tmp);

    let live_stderr = String::from_utf8_lossy(&out_live.stderr);
    assert_no_host_temp_leak("flake live stderr", &live_stderr, &[&parent_tmp_str]);
    assert!(
        live_stderr.contains("turtles [WARN] turtles_exec::flake_diag:")
            && live_stderr.contains("--jobs 1"),
        "expected concise flake WARN on default stderr advising --jobs 1, got:\n{live_stderr}"
    );

    let live_diag_path = ws_dir.join("target/out-flake-live/diagnostics.jsonl");
    let live_diag_raw = fs::read_to_string(&live_diag_path).unwrap();
    assert_no_host_temp_leak(
        "flake live diagnostics.jsonl",
        &live_diag_raw,
        &[&parent_tmp_str],
    );
    let live_diag = parse_diagnostics_jsonl(&live_diag_path);
    let flake_rec = live_diag
        .iter()
        .find(|r| {
            r.get("level").and_then(JsonValue::as_str) == Some("WARN")
                && r.get("module").and_then(JsonValue::as_str) == Some("turtles_exec::flake_diag")
        })
        .expect("expected turtles_exec::flake_diag WARN in diagnostics.jsonl");
    assert!(
        flake_rec["trace_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "flake warning must be trace_id-correlated"
    );
    assert!(
        flake_rec["fields"]["flake_suspect_test_key"]
            .as_str()
            .is_some_and(|s| s.ends_with("broad_collider")),
        "expected flake_suspect_test_key ending in broad_collider, got {:?}",
        flake_rec["fields"]["flake_suspect_test_key"]
    );
    assert!(
        flake_rec["fields"]["flake_suspect_kill_ratio"]
            .as_f64()
            .is_some_and(|r| r >= 0.50),
        "expected flake_suspect_kill_ratio >= 0.50, got {:?}",
        flake_rec["fields"]["flake_suspect_kill_ratio"]
    );
    assert_eq!(flake_rec["fields"]["worker_tmp_confined"], true);

    let live_report =
        read_report_json(fs::File::open(ws_dir.join("target/out-flake-live/report.json")).unwrap())
            .unwrap();
    let live_outcomes = read_outcomes_jsonl(
        fs::File::open(ws_dir.join("target/out-flake-live/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(live_report.exit_code, ExitCode::Success);
    assert!(live_report.verdicts.caught >= 4);

    // 2. `cargo-turtles -q run -j 2`: suppresses WARN on stderr while retaining full JSON WARN in diagnostics.jsonl.
    let out_quiet = cargo_turtles_bin()
        .current_dir(&ws_dir)
        .env("TMPDIR", &parent_tmp)
        .env("TEMP", &parent_tmp)
        .env("TMP", &parent_tmp)
        .args([
            "turtles",
            "-q",
            "run",
            "--jobs",
            "2",
            "--cache-dir",
            ".turtles/cache-cargo-quiet",
            "--output-dir",
            "target/out-flake-quiet",
        ])
        .output()
        .unwrap();
    assert_eq!(out_quiet.status.code(), Some(0));
    assert!(out_quiet.stdout.is_empty());
    let quiet_stderr = String::from_utf8_lossy(&out_quiet.stderr);
    assert!(
        !quiet_stderr.contains("turtles_exec::flake_diag"),
        "-q must suppress flake WARN on stderr, got:\n{quiet_stderr}"
    );
    let quiet_diag =
        parse_diagnostics_jsonl(&ws_dir.join("target/out-flake-quiet/diagnostics.jsonl"));
    let quiet_flake = quiet_diag
        .iter()
        .find(|r| {
            r.get("level").and_then(JsonValue::as_str) == Some("WARN")
                && r.get("module").and_then(JsonValue::as_str) == Some("turtles_exec::flake_diag")
        })
        .expect("-q must preserve full JSON flake WARN in diagnostics.jsonl");
    assert!(
        quiet_flake["fields"]["flake_suspect_test_key"]
            .as_str()
            .is_some_and(|s| s.ends_with("broad_collider"))
    );
    assert!(
        quiet_flake["fields"]["flake_suspect_kill_ratio"]
            .as_f64()
            .is_some_and(|r| r >= 0.50)
    );
    assert_eq!(quiet_flake["fields"]["worker_tmp_confined"], true);
    let quiet_report = read_report_json(
        fs::File::open(ws_dir.join("target/out-flake-quiet/report.json")).unwrap(),
    )
    .unwrap();
    let quiet_outcomes = read_outcomes_jsonl(
        fs::File::open(ws_dir.join("target/out-flake-quiet/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(quiet_report.exit_code, live_report.exit_code);
    assert_eq!(quiet_report.verdicts, live_report.verdicts);
    assert_eq!(quiet_outcomes.len(), live_outcomes.len());

    // 3. Warm-cached rerun (`-j 2`): zero cache misses, zero flake warnings, identical report/outcomes.
    let out_warm = turtles_bin()
        .current_dir(&ws_dir)
        .env("TMPDIR", &parent_tmp)
        .env("TEMP", &parent_tmp)
        .env("TMP", &parent_tmp)
        .args([
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "target/out-flake-warm",
        ])
        .output()
        .unwrap();
    assert_eq!(out_warm.status.code(), Some(0));
    assert!(out_warm.stdout.is_empty());
    assert!(
        !String::from_utf8_lossy(&out_warm.stderr).contains("turtles_exec::flake_diag"),
        "warm cached rerun must emit zero flake warnings on stderr"
    );
    let warm_diag =
        parse_diagnostics_jsonl(&ws_dir.join("target/out-flake-warm/diagnostics.jsonl"));
    assert_eq!(
        sum_metric_counter(
            &warm_diag,
            "turtles.cache.verdicts_total",
            Some(("result", "miss"))
        ),
        0,
        "warm rerun must achieve 0 cache misses"
    );
    assert!(
        !warm_diag.iter().any(
            |r| r.get("module").and_then(JsonValue::as_str) == Some("turtles_exec::flake_diag")
        ),
        "warm cached rerun must emit zero flake warnings in diagnostics.jsonl"
    );

    // 4. Serial live `-j 1`: zero flake warnings and identical verdicts/exit_code.
    let out_serial = turtles_bin()
        .current_dir(&ws_dir)
        .env("TMPDIR", &parent_tmp)
        .env("TEMP", &parent_tmp)
        .env("TMP", &parent_tmp)
        .args([
            "run",
            "--jobs",
            "1",
            "--cache-dir",
            ".turtles/cache-j1",
            "--output-dir",
            "target/out-flake-j1",
        ])
        .output()
        .unwrap();
    assert_eq!(out_serial.status.code(), Some(0));
    assert!(out_serial.stdout.is_empty());
    assert!(
        !String::from_utf8_lossy(&out_serial.stderr).contains("turtles_exec::flake_diag"),
        "-j 1 must emit zero flake warnings on stderr"
    );
    let serial_diag =
        parse_diagnostics_jsonl(&ws_dir.join("target/out-flake-j1/diagnostics.jsonl"));
    assert!(
        !serial_diag.iter().any(
            |r| r.get("module").and_then(JsonValue::as_str) == Some("turtles_exec::flake_diag")
        ),
        "-j 1 must emit zero flake warnings in diagnostics.jsonl"
    );
    let serial_report =
        read_report_json(fs::File::open(ws_dir.join("target/out-flake-j1/report.json")).unwrap())
            .unwrap();
    assert_eq!(serial_report.exit_code, live_report.exit_code);
    assert_eq!(serial_report.verdicts, live_report.verdicts);
}
