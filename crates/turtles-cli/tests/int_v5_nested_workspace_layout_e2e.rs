#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use common::{
    assert_clean_clap_stderr, assert_clean_single_line_stderr, cargo_turtles_bin,
    parse_diagnostics_jsonl, turtles_bin, write_file,
};
use serde_json::Value as JsonValue;
use turtles_cli::pipeline::{
    PipelineOptions, PreparedWorkspaceOutcome, WorkspaceRunFilter,
    prepare_and_prune_workspace_filtered,
};
use turtles_exec::CancellationToken;
use turtles_model::{CliConfigOverrides, ResolvedRunConfig, WorkspaceRelPath};

fn installed_toolchain_channel() -> String {
    if let Ok(output) = Command::new("rustup").args(["toolchain", "list"]).output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<&str> = stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if let Some(active) = lines.iter().find(|l| l.contains("active"))
            && let Some(name) = active.split_whitespace().next()
        {
            return name.to_owned();
        }
        if let Some(default) = lines.iter().find(|l| l.contains("default"))
            && let Some(name) = default.split_whitespace().next()
        {
            return name.to_owned();
        }
        if let Some(first) = lines.first()
            && let Some(name) = first.split_whitespace().next()
        {
            return name.to_owned();
        }
    }
    std::env::var("RUSTUP_TOOLCHAIN").unwrap_or_else(|_| "stable".to_owned())
}

fn find_log_event<'a>(records: &'a [JsonValue], stage: &str) -> &'a JsonValue {
    records
        .iter()
        .find(|r| {
            r.get("fields")
                .and_then(|f| f.get("stage"))
                .and_then(JsonValue::as_str)
                == Some(stage)
        })
        .unwrap_or_else(|| panic!("expected diagnostics log event with stage={stage:?}"))
}

fn seed_nested_layout_fixture(outer: &Path, channel: &str) {
    let enclosing = outer.join("repo");
    let nested = enclosing.join("apps/service");
    let sib_in = enclosing.join("libs/shared");
    let sib_out = outer.join("ext_lib");
    let schemas = enclosing.join("schemas");

    // Above ceiling: must NEVER be discovered or propagated into scratch.
    write_file(
        &outer.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"nonexistent-above-ceiling-99\"\n",
    );

    // Enclosing ceiling + intermediate parent toolchain pins (same installed channel).
    write_file(
        &enclosing.join("rust-toolchain.toml"),
        &format!("# rev 1\n[toolchain]\nchannel = \"{channel}\"\n"),
    );
    write_file(
        &enclosing.join("apps/rust-toolchain"),
        &format!("{channel}\n"),
    );

    // Parent Cargo workspace metadata for *.workspace = true inheritance on sib_in.
    write_file(
        &enclosing.join("Cargo.toml"),
        r#"[workspace]
members = ["libs/shared"]
resolver = "2"

[workspace.package]
edition = "2024"
version = "0.2.0"
"#,
    );

    write_file(&schemas.join("policy.json"), "{\"factor\":3}\n");

    write_file(
        &sib_in.join("Cargo.toml"),
        r#"[package]
name = "shared_core"
version.workspace = true
edition.workspace = true
"#,
    );
    write_file(
        &sib_in.join("src/lib.rs"),
        r#"pub const POLICY: &str = include_str!("../../../schemas/policy.json");

pub fn bonus() -> i32 {
    if POLICY.contains("\"factor\":3") { 3 } else { 0 }
}
"#,
    );

    write_file(
        &sib_out.join("Cargo.toml"),
        r#"[package]
name = "ext_lib"
version = "0.1.0"
edition = "2024"
"#,
    );
    write_file(
        &sib_out.join("src/lib.rs"),
        "pub fn offset() -> i32 { 2 }\n",
    );

    write_file(
        &nested.join("Cargo.toml"),
        r#"[workspace]
members = ["."]
resolver = "2"

[package]
name = "service_app"
version = "0.1.0"
edition = "2024"

[dependencies]
shared_core = { path = "../../libs/shared" }
ext_lib = { path = "../../../ext_lib" }
"#,
    );
    write_file(
        &nested.join("src/lib.rs"),
        r#"pub fn compute(x: i32) -> i32 {
    x + shared_core::bonus() + ext_lib::offset()
}
"#,
    );
    write_file(
        &nested.join("tests/layout_check.rs"),
        r#"use std::fs;
use std::path::Path;

#[test]
fn verifies_preserved_dir_name_readonly_toolchain_and_enclosing_sibling_geometry() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let expected_suffix = manifest_dir
        .join("../..")
        .join("apps/service/Cargo.toml");
    assert!(
        expected_suffix.is_file(),
        "expected preserved nested workspace directory geometry at {}",
        expected_suffix.display()
    );

    let root_tc = manifest_dir.join("../../rust-toolchain.toml");
    assert!(root_tc.is_file(), "enclosing rust-toolchain.toml must exist in scratch");
    let mid_tc = manifest_dir.join("../rust-toolchain");
    assert!(mid_tc.is_file(), "intermediate rust-toolchain must exist in scratch");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for tc in [&root_tc, &mid_tc] {
            let meta = fs::symlink_metadata(tc).expect("symlink_metadata");
            assert!(!meta.file_type().is_symlink(), "toolchain pin must be regular file");
            assert_eq!(meta.permissions().mode() & 0o222, 0, "toolchain pin must be read-only");
        }
    }

    assert_eq!(service_app::compute(1), 6);
    assert_eq!(service_app::compute(5), 10);
}
"#,
    );
}

#[test]
fn v5_13_nested_layout_toolchain_siblings_and_output_root_dual_cli() {
    let base = tempfile::tempdir().expect("tempdir");
    let channel = installed_toolchain_channel();
    seed_nested_layout_fixture(base.path(), &channel);
    let enclosing = base.path().join("repo");
    let nested = enclosing.join("apps/service");

    // 1. Cold run via `turtles` with invocation-root CLI `--output-dir`.
    let run1 = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "run",
            "--manifest-path",
            "apps/service/Cargo.toml",
            "--extra-sibling-asset",
            "../../schemas/policy.json",
            "-f",
            "src/lib.rs",
            "--output-dir",
            "out/cli-report",
            "--format",
            "json",
        ])
        .output()
        .expect("run1");
    assert_eq!(
        run1.status.code(),
        Some(0),
        "cold nested layout run failed; stderr={}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let report1: JsonValue = serde_json::from_slice(&run1.stdout).expect("report1 json");
    assert_eq!(report1["scope"]["manifest_path"], "apps/service/Cargo.toml");
    assert!(report1["verdicts"]["caught"].as_u64().unwrap_or(0) > 0);

    let cli_out = enclosing.join("out/cli-report");
    assert!(cli_out.join("report.json").is_file());
    assert!(cli_out.join("outcomes.jsonl").is_file());
    let diag_path = cli_out.join("diagnostics.jsonl");
    assert!(diag_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&diag_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "diagnostics.jsonl must be owner-only 0o600");
    }
    let diag_raw = fs::read_to_string(&diag_path).unwrap();
    assert!(
        !diag_raw.contains(&base.path().to_string_lossy().to_string()),
        "diagnostics.jsonl must not leak host temp path"
    );
    assert!(
        !diag_raw.contains("turtles-scratch-"),
        "diagnostics.jsonl must not leak scratch path"
    );
    assert!(
        !nested.join("out/cli-report").exists(),
        "CLI --output-dir must resolve from invocation root, not nested workspace root"
    );
    assert!(
        nested.join(".turtles/cache").is_dir(),
        "cache_dir must remain under target workspace root"
    );

    let diag1 = parse_diagnostics_jsonl(&diag_path);
    let done1 = find_log_event(&diag1, "mutant_execution_completed");
    assert_eq!(done1["fields"]["warm_fast_path"], false);

    // 2. Warm run via `cargo turtles` hits 100% pre-build fast path.
    let run2 = cargo_turtles_bin()
        .current_dir(&enclosing)
        .args([
            "turtles",
            "run",
            "--manifest-path",
            "apps/service/Cargo.toml",
            "--extra-sibling-asset",
            "../../schemas/policy.json",
            "-f",
            "src/lib.rs",
            "--output-dir",
            "out/cli-report",
            "--format",
            "json",
        ])
        .output()
        .expect("run2");
    assert_eq!(
        run2.status.code(),
        Some(0),
        "warm run failed; stderr={}",
        String::from_utf8_lossy(&run2.stderr)
    );
    let diag2 = parse_diagnostics_jsonl(&diag_path);
    let done2 = find_log_event(&diag2, "mutant_execution_completed");
    assert_eq!(done2["fields"]["warm_fast_path"], true);

    // 3. Edit enclosing rust-toolchain.toml comment -> invalidates warm & verdict caches.
    write_file(
        &enclosing.join("rust-toolchain.toml"),
        &format!("# rev 2\n[toolchain]\nchannel = \"{channel}\"\n"),
    );
    let run3 = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "run",
            "--manifest-path",
            "apps/service/Cargo.toml",
            "--extra-sibling-asset",
            "../../schemas/policy.json",
            "-f",
            "src/lib.rs",
            "--output-dir",
            "out/cli-report",
            "--format",
            "json",
        ])
        .output()
        .expect("run3");
    assert_eq!(
        run3.status.code(),
        Some(0),
        "post-toolchain-edit run failed; stderr={}",
        String::from_utf8_lossy(&run3.stderr)
    );
    let diag3 = parse_diagnostics_jsonl(&diag_path);
    let done3 = find_log_event(&diag3, "mutant_execution_completed");
    assert_eq!(done3["fields"]["warm_fast_path"], false);
    assert_eq!(done3["fields"]["cache_hits"], 0);

    // 4. Edit enclosing sibling asset -> invalidates warm & verdict caches.
    write_file(
        &enclosing.join("schemas/policy.json"),
        "{\"factor\":3,\"rev\":2}\n",
    );
    let run4 = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "run",
            "--manifest-path",
            "apps/service/Cargo.toml",
            "--extra-sibling-asset",
            "../../schemas/policy.json",
            "-f",
            "src/lib.rs",
            "--output-dir",
            "out/cli-report",
            "--format",
            "json",
        ])
        .output()
        .expect("run4");
    assert_eq!(run4.status.code(), Some(0));
    let diag4 = parse_diagnostics_jsonl(&diag_path);
    let done4 = find_log_event(&diag4, "mutant_execution_completed");
    assert_eq!(done4["fields"]["warm_fast_path"], false);
    assert_eq!(done4["fields"]["cache_hits"], 0);

    // 5. Workspace-local CLI `--output-dir apps/service/target/local-out` stays warm-cache neutral.
    let run5 = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "run",
            "--manifest-path",
            "apps/service/Cargo.toml",
            "--extra-sibling-asset",
            "../../schemas/policy.json",
            "-f",
            "src/lib.rs",
            "--output-dir",
            "apps/service/target/local-out",
            "--format",
            "json",
        ])
        .output()
        .expect("run5");
    assert_eq!(run5.status.code(), Some(0));
    let diag5 = parse_diagnostics_jsonl(&nested.join("target/local-out/diagnostics.jsonl"));
    let done5 = find_log_event(&diag5, "mutant_execution_completed");
    assert_eq!(done5["fields"]["warm_fast_path"], true);

    // 6. Declined run (--max-mutants 1) writes declined report to invocation-root --output-dir.
    let declined = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "-q",
            "run",
            "--manifest-path",
            "apps/service/Cargo.toml",
            "--extra-sibling-asset",
            "../../schemas/policy.json",
            "-f",
            "src/lib.rs",
            "--max-mutants",
            "1",
            "--output-dir",
            "out/declined",
            "--format",
            "json",
        ])
        .output()
        .expect("declined");
    assert_eq!(declined.status.code(), Some(5));
    assert!(enclosing.join("out/declined/report.json").is_file());
    assert!(enclosing.join("out/declined/outcomes.jsonl").is_file());
    assert!(!nested.join("out/declined").exists());
}

#[test]
fn v5_13_preserves_dir_without_extra_assets_rejects_bad_inputs_and_syncs_reusable_scratch() {
    let base = tempfile::tempdir().expect("tempdir");
    let channel = installed_toolchain_channel();
    let enclosing = base.path().join("repo");
    let nested = enclosing.join("apps/only_ws");
    write_file(
        &enclosing.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{channel}\"\n"),
    );
    write_file(
        &nested.join("Cargo.toml"),
        "[workspace]\nmembers = [\".\"]\nresolver = \"2\"\n\n[package]\nname = \"only_ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &nested.join("src/lib.rs"),
        "pub fn double(x: i32) -> i32 { x + x }\n",
    );
    write_file(
        &nested.join("tests/dir_name.rs"),
        r#"use std::path::Path;
#[test]
fn keeps_subdir_name_without_extra_sibling_asset() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join("apps/only_ws/Cargo.toml");
    assert!(p.is_file(), "expected preserved subdir at {}", p.display());
    assert!(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust-toolchain.toml").is_file());
    assert_eq!(only_ws::double(3), 6);
}
"#,
    );

    // 1. Nested run WITHOUT --extra-sibling-asset still preserves <scratch>/enclosing/apps/only_ws/.
    let res = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "run",
            "--manifest-path",
            "apps/only_ws/Cargo.toml",
            "--output-dir",
            "out/no-assets",
            "--format",
            "json",
        ])
        .output()
        .expect("no-assets run");
    assert_eq!(
        res.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert!(enclosing.join("out/no-assets/report.json").is_file());

    // 2. ParentDir escape on CLI --output-dir fails closed with zero writes.
    let bad_out = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "-q",
            "run",
            "--manifest-path",
            "apps/only_ws/Cargo.toml",
            "--output-dir",
            "../escape-out",
        ])
        .output()
        .expect("bad_out");
    assert_eq!(bad_out.status.code(), Some(1));
    assert!(bad_out.stdout.is_empty());
    assert_clean_clap_stderr(&bad_out.stderr);
    assert!(!base.path().join("escape-out").exists());

    // 3. Reserved nested workspace dir name rejected pre-init with zero writes.
    write_file(&enclosing.join("target/Cargo.toml"), "");
    let reserved = turtles_bin()
        .current_dir(&enclosing)
        .args([
            "-q",
            "run",
            "--manifest-path",
            "target/Cargo.toml",
            "--output-dir",
            "out/should-not-write",
        ])
        .output()
        .expect("reserved");
    assert_eq!(reserved.status.code(), Some(1));
    assert!(reserved.stdout.is_empty());
    assert_clean_single_line_stderr(&reserved.stderr);
    assert!(!enclosing.join("out/should-not-write").exists());

    // 4. Symlinked enclosing rust-toolchain.toml rejected pre-init even on --dry-run.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside_tc = base.path().join("outside_tc.toml");
        write_file(
            &outside_tc,
            &format!("[toolchain]\nchannel = \"{channel}\"\n"),
        );
        fs::remove_file(enclosing.join("rust-toolchain.toml")).unwrap();
        symlink(&outside_tc, enclosing.join("rust-toolchain.toml")).unwrap();
        let dry_sym = turtles_bin()
            .current_dir(&enclosing)
            .args([
                "-q",
                "run",
                "--dry-run",
                "--manifest-path",
                "apps/only_ws/Cargo.toml",
                "--output-dir",
                "out/sym-dry",
            ])
            .output()
            .expect("dry_sym");
        assert_eq!(dry_sym.status.code(), Some(1));
        assert!(dry_sym.stdout.is_empty());
        assert_clean_single_line_stderr(&dry_sym.stderr);
        assert!(!enclosing.join("out/sym-dry").exists());
        fs::remove_file(enclosing.join("rust-toolchain.toml")).unwrap();
        write_file(
            &enclosing.join("rust-toolchain.toml"),
            &format!("[toolchain]\nchannel = \"{channel}\"\n"),
        );
    }

    // 5. Reusable scratch pool without extra_sibling_assets preserves nested dir & toolchain pin.
    let pool_dir = base.path().join("pool");
    fs::create_dir_all(&pool_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let opts = PipelineOptions {
        offline: true,
        build_timeout: Duration::from_secs(120),
        scratch_reuse_dir: Some(pool_dir),
        manifest_path: Some(WorkspaceRelPath::try_from("apps/only_ws/Cargo.toml").unwrap()),
        enclosing_ceiling: Some(enclosing.clone()),
        output_root: Some(enclosing.clone()),
        ..PipelineOptions::default()
    };
    let resolved = ResolvedRunConfig::resolve(None, &CliConfigOverrides::default()).unwrap();
    let slot1 = match prepare_and_prune_workspace_filtered(
        &nested,
        &resolved,
        &opts,
        &WorkspaceRunFilter::default(),
        &CancellationToken::new(),
        None,
        None,
        None,
    )
    .unwrap()
    {
        PreparedWorkspaceOutcome::Ready(build) => {
            assert!(!build.scratch.is_reused());
            assert_eq!(
                build.scratch.workspace_root(),
                build.scratch.scratch_root().join("enclosing/apps/only_ws")
            );
            assert!(
                build
                    .scratch
                    .scratch_root()
                    .join("enclosing/rust-toolchain.toml")
                    .is_file()
            );
            build.scratch.scratch_root().to_path_buf()
        }
        other => panic!("expected Ready, got {other:?}"),
    };
    match prepare_and_prune_workspace_filtered(
        &nested,
        &resolved,
        &opts,
        &WorkspaceRunFilter::default(),
        &CancellationToken::new(),
        None,
        None,
        None,
    )
    .unwrap()
    {
        PreparedWorkspaceOutcome::Ready(build) => {
            assert!(build.scratch.is_reused());
            assert_eq!(build.scratch.scratch_root(), slot1.as_path());
        }
        other => panic!("expected Ready reused, got {other:?}"),
    }
}
