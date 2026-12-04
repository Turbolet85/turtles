use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use assert_cmd::Command as AssertCommand;
use serde_json::Value as JsonValue;
use turtles_model::{ExitCode, Verdict};
use turtles_report::{
    CargoMutantsDiffExport, CargoMutantsOutcomeSummary, ExternalCargoMutantsOutcome,
    SCORE_SERIES_FILENAME, compare_cargo_mutants_parity, parse_cargo_mutants_outcomes_json,
    read_outcomes_jsonl, read_report_json,
};

fn turtles_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_turtles"))
}

fn cargo_turtles_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cargo-turtles"))
}

fn load_v2_validator() -> jsonschema::Validator {
    let schema_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/schemas/mutation-testing-report-schema-v2.0.json");
    let raw = fs::read_to_string(&schema_path).expect("read vendored Stryker v2.0 schema");
    let schema_json: JsonValue = serde_json::from_str(&raw).expect("parse vendored v2.0 schema");
    jsonschema::validator_for(&schema_json).expect("compile vendored v2.0 schema offline")
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write fixture file");
}

fn hash_tree_blake3(root: &Path) -> BTreeMap<String, String> {
    let mut hashes = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .expect("read_dir")
            .map(|e| e.expect("entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if matches!(name.as_str(), "target" | ".turtles" | "out" | "exports") {
                continue;
            }
            let full = dir.join(&name);
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let meta = fs::symlink_metadata(&full).expect("symlink_metadata");
            if meta.file_type().is_dir() {
                stack.push((full, child_rel));
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&full).expect("read file");
                let mut hasher = turtles_model::FramedHasher::new("turtles.e2e.hash.v1");
                hasher.update_bytes(&bytes);
                hashes.insert(child_rel, hasher.finalize_hex());
            }
        }
    }
    hashes
}

fn build_multi_crate_fixture(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[workspace]
members = ["core_lib", "app_lib"]
resolver = "2"
"#,
    );
    write_file(
        &root.join("core_lib/Cargo.toml"),
        r#"[package]
name = "core_lib"
version = "0.1.0"
edition = "2021"
publish = false
"#,
    );
    write_file(&root.join("core_lib/src/data.txt"), "fixture-payload\n");
    write_file(
        &root.join("core_lib/src/lib.rs"),
        r#"pub const FIXED: i32 = 1 + 2;

pub const unsafe fn const_unsafe_add(a: i32, b: i32) -> i32 {
    a + b
}

pub unsafe fn unsafe_add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn add_checked(a: i32, b: i32) -> i32 {
    a + b
}

pub fn unreached_fn(a: i32, b: i32) -> i32 {
    a + b
}

pub fn meta_check() -> (u32, &'static str, &'static str) {
    (line!(), file!(), include_str!("data.txt"))
}
"#,
    );
    write_file(
        &root.join("app_lib/Cargo.toml"),
        r#"[package]
name = "app_lib"
version = "0.1.0"
edition = "2021"
publish = false

[dependencies]
core_lib = { path = "../core_lib" }
"#,
    );
    write_file(
        &root.join("app_lib/examples/demo_example.rs"),
        "fn main() { let _ = app_lib::compute(1, 2); }\n",
    );
    write_file(
        &root.join("app_lib/src/lib.rs"),
        r#"pub fn compute(a: i32, b: i32) -> i32 {
    core_lib::add_checked(a, b) + 1
}

#[cfg(test)]
mod tests {
    use super::compute;

    #[test]
    fn cross_crate_compute_and_macros_hold() {
        assert_eq!(compute(2, 3), 6);
        let (ln, file, data) = core_lib::meta_check();
        assert_eq!(ln, 20);
        assert!(file.ends_with("lib.rs"));
        assert_eq!(data, "fixture-payload\n");
    }

    #[test]
    fn unsafe_helpers_work() {
        unsafe {
            assert_eq!(core_lib::unsafe_add(4, 2), 6);
            assert_eq!(core_lib::const_unsafe_add(3, 4), 7);
        }
    }
}
"#,
    );
}

#[test]
fn dual_cli_version_and_multi_crate_single_build_carry_overs_exports_and_merge() {
    let v1 = AssertCommand::new(turtles_bin())
        .arg("--version")
        .output()
        .expect("run turtles --version");
    let v2 = AssertCommand::new(cargo_turtles_bin())
        .args(["turtles", "--version"])
        .output()
        .expect("run cargo-turtles turtles --version");
    assert!(v1.status.success());
    assert!(v2.status.success());
    assert_eq!(v1.stdout, v2.stdout);
    assert!(v1.stderr.is_empty());
    assert!(v2.stderr.is_empty());

    let tmp = tempfile::tempdir().unwrap();
    let ws_root = tmp.path().join("multi_ws");
    build_multi_crate_fixture(&ws_root);
    write_file(
        &ws_root.join(".turtles.toml"),
        "schema_version = 1\nallow_unsafe = false\njobs = 2\n",
    );
    let before_hashes = hash_tree_blake3(&ws_root);

    // 1. Default `turtles run` (no --format => empty stdout, allow_unsafe = false from .turtles.toml).
    let run1 = AssertCommand::new(turtles_bin())
        .current_dir(&ws_root)
        .args([
            "run",
            "--output-dir",
            "out/run1",
            "--export-v2",
            "exports/run1-v2.json",
            "--export-cargo-mutants-diff",
            "exports/run1-cm.json",
        ])
        .output()
        .expect("run turtles run1");
    assert_eq!(
        run1.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "expected exit 2 (no_coverage on unreached_fn), stderr: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    assert!(
        run1.stdout.is_empty(),
        "default turtles run must keep stdout strictly empty, got: {}",
        String::from_utf8_lossy(&run1.stdout)
    );
    assert_eq!(
        hash_tree_blake3(&ws_root),
        before_hashes,
        "target workspace sources must remain byte-for-byte untouched"
    );

    let rep1 =
        read_report_json(fs::File::open(ws_root.join("out/run1/report.json")).unwrap()).unwrap();
    let out1 =
        read_outcomes_jsonl(fs::File::open(ws_root.join("out/run1/outcomes.jsonl")).unwrap())
            .unwrap();
    assert!(rep1.baseline.ready && rep1.baseline.passed);
    assert!(rep1.verdicts.caught >= 2);
    assert!(rep1.verdicts.no_coverage >= 1);
    assert!(rep1.skips_by_category.const_context >= 1);
    assert!(rep1.skips_by_category.unsafe_block >= 1);
    assert!(rep1.excluded_targets.example >= 1);
    assert!(rep1.excluded_targets.inline_test_items >= 1);
    assert_eq!(rep1.score_series_break, None);
    assert!(
        ws_root
            .join(".turtles/cache")
            .join(SCORE_SERIES_FILENAME)
            .is_file()
    );

    // Verify 1-based coordinates + canonical reaching_tests + 0ms NoCoverage on streamed outcomes.
    for rec in &out1 {
        assert!(rec.line >= 1);
        assert!(rec.column.is_some_and(|c| c >= 1));
        assert!(rec.end_line.is_some_and(|el| el >= rec.line));
        assert!(rec.end_column.is_some_and(|ec| ec >= 1));
        if rec.verdict == Verdict::NoCoverage {
            assert_eq!(rec.duration_ms, 0);
            assert!(rec.reaching_tests.is_empty());
        } else if rec.verdict == Verdict::Caught {
            assert!(!rec.reaching_tests.is_empty());
        }
    }

    // Validate run1 v2.0 export offline against vendored official Stryker schema.
    let validator = load_v2_validator();
    let v2_run1: JsonValue =
        serde_json::from_str(&fs::read_to_string(ws_root.join("exports/run1-v2.json")).unwrap())
            .unwrap();
    assert!(validator.is_valid(&v2_run1));
    assert!(
        v2_run1["files"]["core_lib/src/lib.rs"]["source"]
            .as_str()
            .is_some_and(|s| s.contains("pub fn add_checked"))
    );

    // 2. Dual CLI `cargo-turtles turtles run --allow-unsafe --format human`:
    //    CLI `--allow-unsafe` overrides `.turtles.toml` `allow_unsafe = false`, mutates `unsafe_add`,
    //    keeps `const unsafe fn const_unsafe_add` skipped, triggers cross-run `score_series_break`!
    let run2 = AssertCommand::new(cargo_turtles_bin())
        .current_dir(&ws_root)
        .args([
            "turtles",
            "run",
            "--allow-unsafe",
            "--output-dir",
            "out/run2",
            "--format",
            "human",
            "--export-v2",
            "exports/run2-v2.json",
        ])
        .output()
        .expect("run cargo-turtles run2");
    assert_eq!(
        run2.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "stderr: {}",
        String::from_utf8_lossy(&run2.stderr)
    );
    let human_stdout = String::from_utf8(run2.stdout).expect("UTF-8 stdout");
    assert!(!human_stdout.contains('\x1b'));
    assert!(!human_stdout.contains('\x07'));
    assert!(human_stdout.contains("turtles mutation report"));
    assert!(human_stdout.contains("score_series_break:"));

    let rep2 =
        read_report_json(fs::File::open(ws_root.join("out/run2/report.json")).unwrap()).unwrap();
    assert!(
        rep2.verdicts.caught > rep1.verdicts.caught,
        "allow_unsafe=true must mutate non-const unsafe_add (caught {} vs {})",
        rep2.verdicts.caught,
        rep1.verdicts.caught
    );
    assert!(
        rep2.skips_by_category.const_context >= 1,
        "const unsafe fn must stay unconditionally skipped even with --allow-unsafe"
    );
    assert_eq!(
        rep2.skips_by_category.unsafe_block, 0,
        "non-const unsafe_add must no longer be skipped when --allow-unsafe is enabled"
    );
    let series_break = rep2
        .score_series_break
        .expect("toggling allow_unsafe across runs must record score_series_break");
    assert!(
        series_break
            .reasons
            .contains(&turtles_model::ScoreSeriesBreakReason::SkipRuleChanged)
    );
    let diag2 = fs::read_to_string(ws_root.join("out/run2/diagnostics.jsonl")).unwrap();
    assert!(
        diag2.contains("turtles.rewrite.score_series_break_total"),
        "diagnostics.jsonl must record turtles.rewrite.score_series_break_total"
    );
    assert!(
        diag2.contains("turtles.rewrite.skips_total"),
        "diagnostics.jsonl must record turtles.rewrite.skips_total"
    );

    // 3. Explicit `--format json` outputs valid RunReport JSON to stdout.
    let run3 = AssertCommand::new(turtles_bin())
        .current_dir(&ws_root)
        .args(["run", "--output-dir", "out/run3", "--format", "json"])
        .output()
        .expect("run turtles --format json");
    assert_eq!(run3.status.code(), Some(ExitCode::MissedMutant.as_i32()));
    let json_stdout_report = read_report_json(run3.stdout.as_slice()).unwrap();
    assert_eq!(json_stdout_report.exit_code, ExitCode::MissedMutant);

    // 4. Declined run (`--max-mutants 1`) with fresh cache dir leaves cache strictly untouched!
    let declined = AssertCommand::new(turtles_bin())
        .current_dir(&ws_root)
        .args([
            "run",
            "--max-mutants",
            "1",
            "--cache-dir",
            ".turtles/declined-cache",
            "--output-dir",
            "out/declined",
            "--export-v2",
            "exports/declined-v2.json",
            "--format",
            "human",
        ])
        .output()
        .expect("run declined");
    assert_eq!(declined.status.code(), Some(ExitCode::Declined.as_i32()));
    assert!(
        !ws_root.join(".turtles/declined-cache").exists(),
        "declined run must never touch or create cache directory"
    );
    let v2_declined: JsonValue = serde_json::from_str(
        &fs::read_to_string(ws_root.join("exports/declined-v2.json")).unwrap(),
    )
    .unwrap();
    assert!(validator.is_valid(&v2_declined));

    // 5. Sharded runs + `merge --export-v2` without and with `--workspace-root`.
    for idx in ["1/2", "2/2"] {
        let out_sub = format!("out/shard_{}", &idx[..1]);
        let shard_out = AssertCommand::new(cargo_turtles_bin())
            .current_dir(&ws_root)
            .args(["turtles", "run", "--shard", idx, "--output-dir", &out_sub])
            .output()
            .expect("run shard");
        assert!(
            matches!(shard_out.status.code(), Some(0) | Some(2)),
            "unexpected shard exit {:?}: {}",
            shard_out.status.code(),
            String::from_utf8_lossy(&shard_out.stderr)
        );
    }

    // Offline merge without --workspace-root => files[path].source == "" and valid v2.0 schema!
    let merge_offline = AssertCommand::new(turtles_bin())
        .current_dir(&ws_root)
        .args([
            "merge",
            "--input",
            "out/shard_1",
            "--input",
            "out/shard_2",
            "--output-dir",
            "out/merged_offline",
            "--export-v2",
            "exports/merged-offline-v2.json",
            "--export-cargo-mutants-diff",
            "exports/merged-cm.json",
        ])
        .output()
        .expect("run merge offline");
    assert_eq!(
        merge_offline.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "stderr: {}",
        String::from_utf8_lossy(&merge_offline.stderr)
    );
    assert!(merge_offline.stdout.is_empty());
    let merged_offline_v2: JsonValue = serde_json::from_str(
        &fs::read_to_string(ws_root.join("exports/merged-offline-v2.json")).unwrap(),
    )
    .unwrap();
    assert!(validator.is_valid(&merged_offline_v2));
    assert_eq!(
        merged_offline_v2["files"]["core_lib/src/lib.rs"]["source"],
        ""
    );

    // Merge WITH `--workspace-root` and `--format json` populates source and validates!
    let merge_with_root = AssertCommand::new(cargo_turtles_bin())
        .current_dir(&ws_root)
        .args([
            "turtles",
            "merge",
            "--input",
            "out/shard_1",
            "--input",
            "out/shard_2",
            "--output-dir",
            "out/merged_live",
            "--workspace-root",
            ws_root.to_str().unwrap(),
            "--export-v2",
            "exports/merged-live-v2.json",
            "--format",
            "json",
        ])
        .output()
        .expect("run merge with workspace-root");
    assert_eq!(
        merge_with_root.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "stderr: {}",
        String::from_utf8_lossy(&merge_with_root.stderr)
    );
    let _merged_stdout_report = read_report_json(merge_with_root.stdout.as_slice()).unwrap();
    let merged_live_v2: JsonValue = serde_json::from_str(
        &fs::read_to_string(ws_root.join("exports/merged-live-v2.json")).unwrap(),
    )
    .unwrap();
    assert!(validator.is_valid(&merged_live_v2));
    assert!(
        merged_live_v2["files"]["core_lib/src/lib.rs"]["source"]
            .as_str()
            .is_some_and(|s| s.contains("pub fn add_checked"))
    );
}

#[test]
fn negative_cli_rejects_export_traversal_absolute_and_symlink_escapes_with_zero_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let abs_escape = outside.join("escaped.json");
    let abs_str = abs_escape.to_str().unwrap();

    for flag in ["--export-v2", "--export-cargo-mutants-diff"] {
        for bad_target in ["../outside/escaped.json", abs_str] {
            let out = AssertCommand::new(turtles_bin())
                .current_dir(&ws)
                .args(["run", flag, bad_target])
                .output()
                .expect("run negative export test");
            assert_eq!(
                out.status.code(),
                Some(ExitCode::InternalOrUsageError.as_i32()),
                "{flag} {bad_target} must exit 1"
            );
            assert!(out.stdout.is_empty());
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!stderr.contains('\x1b'));
            assert!(stderr.starts_with("turtles: error: "), "stderr={stderr:?}");
            assert!(!stderr.contains("turtles: error: error:"));
            assert!(
                stderr.contains("Usage:") || stderr.contains("For more information, try '--help'."),
                "stderr={stderr:?}"
            );
            assert!(!stderr.contains("stack backtrace:"));
            assert!(!abs_escape.exists());
            assert!(!ws.join("target/turtles").exists());
        }
    }

    // Dual-CLI parity on pre-init clean CLI errors (`turtles` vs `cargo-turtles turtles`).
    for args in [&["--unknown-e2e-flag"][..], &[][..]] {
        let direct = AssertCommand::new(turtles_bin())
            .current_dir(&ws)
            .args(args)
            .output()
            .expect("run turtles negative parity");
        let mut cargo_args = vec!["turtles"];
        cargo_args.extend_from_slice(args);
        let via_cargo = AssertCommand::new(cargo_turtles_bin())
            .current_dir(&ws)
            .args(&cargo_args)
            .output()
            .expect("run cargo-turtles negative parity");
        assert_eq!(direct.status.code(), Some(1));
        assert_eq!(via_cargo.status.code(), Some(1));
        assert!(direct.stdout.is_empty() && via_cargo.stdout.is_empty());
        for out in [&direct, &via_cargo] {
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.starts_with("turtles: error: "), "stderr={stderr:?}");
            assert!(!stderr.contains("turtles: error: error:"));
            assert!(
                stderr.contains("Usage:") || stderr.contains("For more information, try '--help'.")
            );
            assert!(!stderr.contains('\x1b'));
        }
        assert!(!ws.join("target/turtles").exists());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        symlink(&outside, ws.join("sym_out")).unwrap();
        for flag in ["--export-v2", "--export-cargo-mutants-diff"] {
            let out = AssertCommand::new(cargo_turtles_bin())
                .current_dir(&ws)
                .args(["turtles", "run", flag, "sym_out/escaped.json"])
                .output()
                .expect("run symlink escape test");
            assert_eq!(
                out.status.code(),
                Some(ExitCode::InternalOrUsageError.as_i32()),
                "{flag} symlink escape must exit 1"
            );
            assert!(out.stdout.is_empty());
            assert!(!outside.join("escaped.json").exists());
            assert!(!ws.join("target/turtles").exists());
        }
    }
}

fn build_std_only_parity_fixture(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "parity_fixture"
version = "0.1.0"
edition = "2021"
publish = false
"#,
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"pub fn add_strong(a: i32, b: i32) -> i32 {
    a + b
}

pub fn is_positive(x: i32) -> bool {
    x > 0
}

pub fn add_weak(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::{add_strong, add_weak, is_positive};

    #[test]
    fn tests_add_strong() {
        assert_eq!(add_strong(3, 4), 7);
        assert_eq!(add_strong(2, 5), 7);
    }

    #[test]
    fn tests_is_positive() {
        assert!(is_positive(1));
        assert!(!is_positive(0));
        assert!(!is_positive(-1));
    }

    #[test]
    fn tests_add_weak_only_zero_rhs() {
        // Leaves `+ -> -` surviving intentionally so both tools see a MissedMutant.
        assert_eq!(add_weak(5, 0), 5);
    }
}
"#,
    );
}

#[test]
fn synthetic_cargo_mutants_parity_zero_false_caught_and_healthy_ratio() {
    let tmp = tempfile::tempdir().unwrap();
    let fixture = tmp.path().join("fixture");
    build_std_only_parity_fixture(&fixture);

    let out = AssertCommand::new(turtles_bin())
        .current_dir(&fixture)
        .args([
            "run",
            "--output-dir",
            "out",
            "--export-cargo-mutants-diff",
            "out/cm-diff.json",
        ])
        .output()
        .expect("run turtles on parity fixture");
    assert_eq!(
        out.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let diff: CargoMutantsDiffExport =
        serde_json::from_str(&fs::read_to_string(fixture.join("out/cm-diff.json")).unwrap())
            .unwrap();
    assert!(diff.caught_count >= 3);
    assert!(diff.missed_count >= 1);
    assert!(diff.unviable_count <= diff.caught_count);

    // Deterministic synthetic cargo-mutants 27.1.0 reference matching the fixture's strong & weak tests.
    let synthetic_ref = vec![
        ExternalCargoMutantsOutcome {
            package: "parity_fixture".to_owned(),
            file: "src/lib.rs".to_owned(),
            line: 2,
            column: 7,
            replacement: "-".to_owned(),
            genre: Some("BinaryOperator".to_owned()),
            summary: CargoMutantsOutcomeSummary::CaughtMutant,
        },
        ExternalCargoMutantsOutcome {
            package: "parity_fixture".to_owned(),
            file: "src/lib.rs".to_owned(),
            line: 6,
            column: 7,
            replacement: "==".to_owned(),
            genre: Some("BinaryOperator".to_owned()),
            summary: CargoMutantsOutcomeSummary::CaughtMutant,
        },
        ExternalCargoMutantsOutcome {
            package: "parity_fixture".to_owned(),
            file: "src/lib.rs".to_owned(),
            line: 10,
            column: 7,
            replacement: "-".to_owned(),
            genre: Some("BinaryOperator".to_owned()),
            summary: CargoMutantsOutcomeSummary::MissedMutant,
        },
    ];

    let parity = compare_cargo_mutants_parity(&diff, &synthetic_ref, "synthetic_fixture", None);
    assert!(parity.is_healthy(), "synthetic parity failed: {parity:?}");
    assert_eq!(parity.false_caught_count, 0);
    assert!(!parity.unviable_exceeds_caught);
    assert!(parity.matched_sites >= 2);
}

#[test]
fn live_cargo_mutants_27_1_0_parity_on_temp_fixture() {
    let require_live = std::env::var("TURTLES_REQUIRE_LIVE_CARGO_MUTANTS").as_deref() == Ok("1");
    let cm_check = Command::new("cargo")
        .args(["mutants", "--version"])
        .output();
    let available = cm_check.as_ref().is_ok_and(|o| o.status.success());
    if !available {
        if require_live {
            panic!(
                "TURTLES_REQUIRE_LIVE_CARGO_MUTANTS=1 is set but `cargo mutants --version` is unavailable"
            );
        }
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let fixture = tmp.path().join("parity_ws");
    let cm_out = tmp.path().join("cm_out");
    let cm_target = tmp.path().join("cm_target");
    build_std_only_parity_fixture(&fixture);

    // 1. Run turtles inside isolated TempDir fixture.
    let turtles_out = AssertCommand::new(turtles_bin())
        .current_dir(&fixture)
        .args([
            "run",
            "--output-dir",
            "out",
            "--export-cargo-mutants-diff",
            "out/cm-diff.json",
        ])
        .output()
        .expect("run turtles on live parity fixture");
    assert_eq!(
        turtles_out.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "turtles failed on live parity fixture: {}",
        String::from_utf8_lossy(&turtles_out.stderr)
    );
    let turtles_diff: CargoMutantsDiffExport =
        serde_json::from_str(&fs::read_to_string(fixture.join("out/cm-diff.json")).unwrap())
            .unwrap();

    // 2. Run live `cargo mutants` 27.1.0 with isolated CARGO_TARGET_DIR inside TempDir.
    let cm_run = Command::new("cargo")
        .args([
            "mutants",
            "--dir",
            fixture.to_str().unwrap(),
            "--output",
            cm_out.to_str().unwrap(),
            "--no-shuffle",
            "--jobs",
            "1",
        ])
        .env("CARGO_TARGET_DIR", &cm_target)
        .output()
        .expect("run live cargo mutants");
    assert!(
        matches!(cm_run.status.code(), Some(0) | Some(2)),
        "live cargo-mutants failed with exit {:?}: {}",
        cm_run.status.code(),
        String::from_utf8_lossy(&cm_run.stderr)
    );

    let cm_outcomes_path = cm_out.join("mutants.out/outcomes.json");
    let cm_outcomes = parse_cargo_mutants_outcomes_json(
        fs::File::open(&cm_outcomes_path).expect("open live cargo-mutants outcomes.json"),
    )
    .expect("parse live cargo-mutants outcomes.json");
    assert!(
        !cm_outcomes.is_empty(),
        "live cargo-mutants must produce non-empty mutant outcomes"
    );

    let parity = compare_cargo_mutants_parity(
        &turtles_diff,
        &cm_outcomes,
        "live_cargo_mutants_27_1_0",
        None,
    );
    assert!(
        parity.matched_sites > 0,
        "expected >= 1 shared operator mutation site between turtles and cargo-mutants, got {parity:?}"
    );
    assert_eq!(
        parity.false_caught_count, 0,
        "live parity detected false-caught verdicts: {:?}",
        parity.false_caught_details
    );
    assert!(
        !parity.unviable_exceeds_caught,
        "self-mutation ratio unhealthy: unviable {} > caught {}",
        parity.turtles_unviable, parity.turtles_caught
    );
    assert!(parity.is_healthy());
}

#[test]
fn dual_cli_exit4_baseline_failure_excerpt_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let ws_root = tmp.path().join("red_parity_ws");
    write_file(
        &ws_root.join("Cargo.toml"),
        "[package]\nname = \"red_parity\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n",
    );
    write_file(
        &ws_root.join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn red_parity_case() {
        assert_eq!(super::add(1, 2), 99);
    }
}
"#,
    );

    let direct = AssertCommand::new(turtles_bin())
        .current_dir(&ws_root)
        .args(["-q", "run", "--output-dir", "out/direct"])
        .env("RUST_BACKTRACE", "1")
        .env("RUST_LIB_BACKTRACE", "1")
        .output()
        .expect("run turtles on red baseline");
    let via_cargo = AssertCommand::new(cargo_turtles_bin())
        .current_dir(&ws_root)
        .args(["turtles", "-q", "run", "--output-dir", "out/cargo"])
        .env("RUST_BACKTRACE", "1")
        .env("RUST_LIB_BACKTRACE", "1")
        .output()
        .expect("run cargo-turtles on red baseline");

    for (label, out, out_dir) in [
        ("turtles", &direct, "out/direct"),
        ("cargo-turtles", &via_cargo, "out/cargo"),
    ] {
        assert_eq!(out.status.code(), Some(4), "{label} must exit 4");
        assert!(out.stdout.is_empty(), "{label} stdout must stay empty");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.starts_with("turtles: error: baseline test suite failed: "),
            "{label} stderr={stderr:?}"
        );
        assert!(!stderr.contains("baseline tests failed:"));
        assert!(stderr.contains("red_parity::lib::red_parity::tests::red_parity_case"));
        assert!(stderr.contains("src/lib.rs:"));
        assert!(!stderr.contains("stack backtrace:"));
        assert!(!stderr.contains('\x1b'));
        let rep =
            read_report_json(fs::File::open(ws_root.join(out_dir).join("report.json")).unwrap())
                .unwrap();
        assert_eq!(rep.exit_code, ExitCode::BaselineFailure);
        assert!(rep.baseline.ready && !rep.baseline.passed);
        assert_eq!(rep.baseline.failed_tests.len(), 1);
    }
}
