use std::fs;
use std::path::Path;

use assert_cmd::Command as AssertCommand;
use serde_json::Value as JsonValue;
use turtles_cli::run_from_args;
use turtles_model::{ExitCode, RunReport, WorkspaceRelPath};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_turtles"))
}

fn cargo_turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_cargo-turtles"))
}

fn parse_jsonl(path: &Path) -> Vec<JsonValue> {
    let raw = fs::read_to_string(path).expect("read diagnostics.jsonl");
    serde_json::Deserializer::from_str(&raw)
        .into_iter::<JsonValue>()
        .map(|entry| entry.expect("valid JSON line in diagnostics.jsonl"))
        .collect()
}

fn read_report(path: &Path) -> RunReport {
    read_report_json(fs::File::open(path).expect("open report.json")).expect("parse report.json")
}

fn assert_no_dynamic_scope_labels_in_metrics(diag_path: &Path, forbidden_values: &[&str]) {
    let records = parse_jsonl(diag_path);
    let metric_records: Vec<&JsonValue> = records
        .iter()
        .filter(|r| r.get("resourceMetrics").is_some())
        .collect();
    assert!(
        !metric_records.is_empty(),
        "expected OTLP resourceMetrics snapshot in {}",
        diag_path.display()
    );

    fn walk_attrs(val: &JsonValue, forbidden: &[&str]) {
        match val {
            JsonValue::Object(map) => {
                if let Some(attrs) = map.get("attributes").and_then(JsonValue::as_array) {
                    for attr in attrs {
                        let key = attr.get("key").and_then(JsonValue::as_str).unwrap_or("");
                        assert!(
                            key != "scope.packages"
                                && key != "scope.files"
                                && key != "package"
                                && key != "file",
                            "dynamic scope attribute key '{key}' must never appear on OTel metrics"
                        );
                        if let Some(str_val) = attr
                            .get("value")
                            .and_then(|v| v.get("stringValue"))
                            .and_then(JsonValue::as_str)
                        {
                            for bad in forbidden {
                                assert!(
                                    !str_val.contains(bad),
                                    "dynamic scope value '{bad}' leaked into OTel metric attribute {key}={str_val:?}"
                                );
                            }
                        }
                    }
                }
                for child in map.values() {
                    walk_attrs(child, forbidden);
                }
            }
            JsonValue::Array(items) => {
                for item in items {
                    walk_attrs(item, forbidden);
                }
            }
            _ => {}
        }
    }

    for rec in metric_records {
        walk_attrs(rec, forbidden_values);
    }
}

fn seed_multi_crate_workspace(root: &Path, beta_fails_baseline: bool) {
    fs::create_dir_all(root.join("crates/alpha/src")).unwrap();
    fs::create_dir_all(root.join("crates/beta/src")).unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/alpha\", \"crates/beta\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/alpha/Cargo.toml"),
        "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/alpha/src/lib.rs"),
        r#"pub mod math;

pub fn alpha_add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tests_alpha_lib_and_math() {
        assert_eq!(alpha_add(4, 3), 7);
        assert_eq!(alpha_add(10, -2), 8);
        assert_eq!(math::mul_pair(3, 5), 15);
        assert_eq!(math::mul_pair(4, 2), 8);
        assert_eq!(math::sub_pair(10, 4), 6);
        assert_eq!(math::sub_pair(2, 5), -3);
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("crates/alpha/src/math.rs"),
        r#"pub fn mul_pair(a: i32, b: i32) -> i32 {
    a * b
}

pub fn sub_pair(a: i32, b: i32) -> i32 {
    a - b
}
"#,
    )
    .unwrap();

    fs::write(
        root.join("crates/beta/Cargo.toml"),
        "[package]\nname = \"beta\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let beta_test = if beta_fails_baseline {
        r#"#[test]
    fn beta_baseline_fails() {
        panic!("untargeted sibling beta baseline test must never execute");
    }"#
    } else {
        r#"#[test]
    fn beta_passes() {
        assert_eq!(beta_inc(5), 6);
        assert_eq!(beta_inc(-1), 0);
    }"#
    };
    fs::write(
        root.join("crates/beta/src/lib.rs"),
        format!(
            r#"pub fn beta_inc(x: i32) -> i32 {{
    x + 1
}}

#[cfg(test)]
mod tests {{
    use super::*;

    {beta_test}
}}
"#
        ),
    )
    .unwrap();
}

#[test]
fn dual_cli_package_file_diff_and_disjoint_scoping_isolate_untargeted_sibling_and_metrics() {
    let ws = tempfile::tempdir().unwrap();
    seed_multi_crate_workspace(ws.path(), true);

    // 1. `turtles run -p alpha` ignores failing sibling `beta`, keeps stdout empty, and scores only `alpha`.
    let out_pkg = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "-p",
            "alpha",
            "--jobs",
            "2",
            "--output-dir",
            "out/pkg",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_pkg.status.code(),
        Some(0),
        "turtles -p alpha stderr: {}",
        String::from_utf8_lossy(&out_pkg.stderr)
    );
    assert!(
        out_pkg.stdout.is_empty(),
        "stdout must stay empty when --format is omitted"
    );

    let pkg_report = read_report(&ws.path().join("out/pkg/report.json"));
    assert_eq!(pkg_report.scope.packages, vec!["alpha".to_owned()]);
    assert!(pkg_report.scope.files.is_empty());
    assert!(pkg_report.verdicts.caught > 0);
    assert_eq!(pkg_report.verdicts.missed, 0);
    let pkg_outcomes =
        read_outcomes_jsonl(fs::File::open(ws.path().join("out/pkg/outcomes.jsonl")).unwrap())
            .unwrap();
    assert!(!pkg_outcomes.is_empty());
    assert!(
        pkg_outcomes
            .iter()
            .all(|o| o.file.as_str().starts_with("crates/alpha/"))
    );
    assert_no_dynamic_scope_labels_in_metrics(
        &ws.path().join("out/pkg/diagnostics.jsonl"),
        &[
            "alpha",
            "beta",
            "crates/alpha/src/lib.rs",
            "crates/alpha/src/math.rs",
        ],
    );

    // 2. `cargo turtles run -f crates\alpha\src\math.rs` (Windows backslash normalization)
    //    derives owning package `alpha`, never runs failing `beta`, and mutates ONLY `math.rs`.
    let out_file = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "run",
            "-f",
            r"crates\alpha\src\math.rs",
            "--jobs",
            "2",
            "--output-dir",
            "out/file",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_file.status.code(),
        Some(0),
        "cargo turtles -f stderr: {}",
        String::from_utf8_lossy(&out_file.stderr)
    );
    assert!(out_file.stdout.is_empty());

    let file_report = read_report(&ws.path().join("out/file/report.json"));
    assert_eq!(file_report.scope.packages, vec!["alpha".to_owned()]);
    assert_eq!(
        file_report.scope.files,
        vec![WorkspaceRelPath::try_from("crates/alpha/src/math.rs").unwrap()]
    );
    let file_outcomes =
        read_outcomes_jsonl(fs::File::open(ws.path().join("out/file/outcomes.jsonl")).unwrap())
            .unwrap();
    assert!(!file_outcomes.is_empty());
    assert!(
        file_outcomes
            .iter()
            .all(|o| o.file.as_str() == "crates/alpha/src/math.rs")
    );
    assert!(
        file_outcomes.len() < pkg_outcomes.len(),
        "file-scoped run must score fewer sites than full package run"
    );
    assert_no_dynamic_scope_labels_in_metrics(
        &ws.path().join("out/file/diagnostics.jsonl"),
        &["alpha", "beta", "crates/alpha/src/math.rs"],
    );

    // 3. Combined `-p alpha -f crates/alpha/src/math.rs --in-diff` intersection semantics.
    let diff_text = concat!(
        "--- a/crates/alpha/src/math.rs\n",
        "+++ b/crates/alpha/src/math.rs\n",
        "@@ -1,3 +1,3 @@\n",
        " pub fn mul_pair(a: i32, b: i32) -> i32 {\n",
        "-    a + b\n",
        "+    a * b\n",
        " }\n",
    );
    fs::write(ws.path().join("changes.diff"), diff_text).unwrap();
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let diff_code = run_from_args(
        [
            "turtles",
            "run",
            "-p",
            "alpha",
            "-f",
            "crates/alpha/src/math.rs",
            "--in-diff",
            "changes.diff",
            "--jobs",
            "2",
            "--output-dir",
            "out/combined",
            "--format",
            "human",
        ],
        ws.path(),
        &mut stdout_buf,
        &mut stderr_buf,
    );
    assert_eq!(
        diff_code,
        ExitCode::Success,
        "combined stderr: {}",
        String::from_utf8_lossy(&stderr_buf)
    );
    let human_stdout = String::from_utf8(stdout_buf).unwrap();
    assert!(human_stdout.contains("packages=[alpha]"));
    assert!(human_stdout.contains("files=[crates/alpha/src/math.rs]"));
    let combined_outcomes =
        read_outcomes_jsonl(fs::File::open(ws.path().join("out/combined/outcomes.jsonl")).unwrap())
            .unwrap();
    assert!(!combined_outcomes.is_empty());
    assert!(
        combined_outcomes
            .iter()
            .all(|o| o.file.as_str() == "crates/alpha/src/math.rs" && o.line == 2)
    );

    // 4. Disjoint `-p alpha -f crates/beta/src/lib.rs` completes cleanly with 0 mutants, exit 0,
    //    and never compiles or baseline-tests failing sibling `beta`.
    let mut disjoint_out = Vec::new();
    let mut disjoint_err = Vec::new();
    let disjoint_code = run_from_args(
        [
            "turtles",
            "run",
            "-p",
            "alpha",
            "-f",
            "crates/beta/src/lib.rs",
            "--output-dir",
            "out/disjoint",
        ],
        ws.path(),
        &mut disjoint_out,
        &mut disjoint_err,
    );
    assert_eq!(
        disjoint_code,
        ExitCode::Success,
        "disjoint stderr: {}",
        String::from_utf8_lossy(&disjoint_err)
    );
    assert!(disjoint_out.is_empty());
    let disjoint_report = read_report(&ws.path().join("out/disjoint/report.json"));
    assert_eq!(disjoint_report.scope.packages, vec!["alpha".to_owned()]);
    assert_eq!(
        disjoint_report.scope.files,
        vec![WorkspaceRelPath::try_from("crates/beta/src/lib.rs").unwrap()]
    );
    assert_eq!(disjoint_report.verdicts.total(), 0);
    assert!(!disjoint_report.baseline.ready);

    // 5. Scoped pre-splice decline (`--max-mutants 1`) exits 5 and preserves scoped metadata.
    let mut dec_out = Vec::new();
    let mut dec_err = Vec::new();
    let dec_code = run_from_args(
        [
            "turtles",
            "run",
            "-p",
            "alpha",
            "-f",
            "crates/alpha/src/math.rs",
            "--max-mutants",
            "1",
            "--output-dir",
            "out/declined",
        ],
        ws.path(),
        &mut dec_out,
        &mut dec_err,
    );
    assert_eq!(dec_code, ExitCode::Declined);
    let dec_report = read_report(&ws.path().join("out/declined/report.json"));
    assert_eq!(dec_report.scope.packages, vec!["alpha".to_owned()]);
    assert_eq!(
        dec_report.scope.files,
        vec![WorkspaceRelPath::try_from("crates/alpha/src/math.rs").unwrap()]
    );
}

#[test]
fn config_defaults_cli_precedence_and_fail_closed_validation_enforce_confinement() {
    let ws = tempfile::tempdir().unwrap();
    seed_multi_crate_workspace(ws.path(), true);

    // 1. `.turtles.toml` defaults target `alpha` + `crates/alpha/src/math.rs`.
    fs::write(
        ws.path().join(".turtles.toml"),
        "schema_version = 1\npackages = [\"alpha\"]\nfiles = [\"crates/alpha/src/math.rs\"]\n",
    )
    .unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_from_args(
            [
                "turtles",
                "run",
                "--jobs",
                "2",
                "--output-dir",
                "out/cfg_default"
            ],
            ws.path(),
            &mut out,
            &mut err,
        ),
        ExitCode::Success,
        "cfg_default stderr: {}",
        String::from_utf8_lossy(&err)
    );
    let cfg_report = read_report(&ws.path().join("out/cfg_default/report.json"));
    assert_eq!(cfg_report.scope.packages, vec!["alpha".to_owned()]);
    assert_eq!(
        cfg_report.scope.files,
        vec![WorkspaceRelPath::try_from("crates/alpha/src/math.rs").unwrap()]
    );

    // 2. CLI `-f` overrides `.turtles.toml` `files` default.
    out.clear();
    err.clear();
    assert_eq!(
        run_from_args(
            [
                "turtles",
                "run",
                "-f",
                "crates/alpha/src/lib.rs",
                "--jobs",
                "2",
                "--output-dir",
                "out/cli_override",
            ],
            ws.path(),
            &mut out,
            &mut err,
        ),
        ExitCode::Success,
        "cli_override stderr: {}",
        String::from_utf8_lossy(&err)
    );
    let override_report = read_report(&ws.path().join("out/cli_override/report.json"));
    assert_eq!(override_report.scope.packages, vec!["alpha".to_owned()]);
    assert_eq!(
        override_report.scope.files,
        vec![WorkspaceRelPath::try_from("crates/alpha/src/lib.rs").unwrap()]
    );
    let override_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("out/cli_override/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert!(!override_outcomes.is_empty());
    assert!(
        override_outcomes
            .iter()
            .all(|o| o.file.as_str() == "crates/alpha/src/lib.rs")
    );

    // 3. Unknown package fails closed exit 1 post-init and increments cli.input.rejected_total.
    fs::remove_file(ws.path().join(".turtles.toml")).unwrap();
    out.clear();
    err.clear();
    assert_eq!(
        run_from_args(
            [
                "turtles",
                "run",
                "-p",
                "nonexistent-crate",
                "--output-dir",
                "out/unknown_pkg",
            ],
            ws.path(),
            &mut out,
            &mut err,
        ),
        ExitCode::InternalOrUsageError
    );
    assert!(out.is_empty());
    assert!(String::from_utf8_lossy(&err).contains("unknown workspace package"));
    assert!(!ws.path().join("out/unknown_pkg/report.json").exists());
    let unknown_diag = fs::read_to_string(ws.path().join("out/unknown_pkg/diagnostics.jsonl"))
        .expect("diagnostics.jsonl recorded post-init rejection");
    assert!(unknown_diag.contains("cli.input.rejected_total"));
    assert!(unknown_diag.contains("invalid_flag"));
    assert_no_dynamic_scope_labels_in_metrics(
        &ws.path().join("out/unknown_pkg/diagnostics.jsonl"),
        &["nonexistent-crate"],
    );

    // 4. Pre-init rejections MUST exit 1 with zero stdout and zero diagnostics.jsonl writes.
    let pre_init_cases: &[(&str, &[&str])] = &[
        (
            "traversal",
            &[
                "run",
                "-f",
                "../escape.rs",
                "--output-dir",
                "out/rej_traversal",
            ],
        ),
        (
            "absolute",
            &["run", "-f", "/etc/passwd", "--output-dir", "out/rej_abs"],
        ),
        (
            "win_drive",
            &[
                "run",
                "-f",
                r"C:\secret\lib.rs",
                "--output-dir",
                "out/rej_drive",
            ],
        ),
        (
            "dir_path",
            &[
                "run",
                "-f",
                "crates/alpha/src",
                "--output-dir",
                "out/rej_dir",
            ],
        ),
        (
            "missing_file",
            &[
                "run",
                "-f",
                "crates/alpha/src/missing.rs",
                "--output-dir",
                "out/rej_missing",
            ],
        ),
        (
            "blank_pkg",
            &["run", "-p", "   ", "--output-dir", "out/rej_blank_pkg"],
        ),
    ];
    for (label, args) in pre_init_cases {
        let cmd_out = turtles_bin()
            .current_dir(ws.path())
            .args(*args)
            .output()
            .unwrap();
        assert_eq!(
            cmd_out.status.code(),
            Some(1),
            "expected exit 1 for pre-init case {label}"
        );
        assert!(cmd_out.stdout.is_empty());
        let out_dir = args[args.len() - 1];
        assert!(
            !ws.path().join(out_dir).exists(),
            "pre-init rejection {label} must not create {out_dir}"
        );
    }

    // 5. Invalid `.turtles.toml` selectors (`packages = []`, `files = []`, unknown field) fail closed pre-init.
    for (idx, bad_toml) in [
        "schema_version = 1\nunknown_scope_field = true\n",
        "schema_version = 1\npackages = []\n",
        "schema_version = 1\nfiles = []\n",
    ]
    .iter()
    .enumerate()
    {
        fs::write(ws.path().join(".turtles.toml"), bad_toml).unwrap();
        let out_rel = format!("out/rej_toml_{idx}");
        let cmd_out = turtles_bin()
            .current_dir(ws.path())
            .args(["run", "--output-dir", &out_rel])
            .output()
            .unwrap();
        assert_eq!(cmd_out.status.code(), Some(1));
        assert!(cmd_out.stdout.is_empty());
        assert!(!ws.path().join(&out_rel).exists());
    }
    fs::remove_file(ws.path().join(".turtles.toml")).unwrap();

    // 6. Unix escaping symlink under `-f` fails closed pre-init without creating diagnostics or touching outside target.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("outside.rs");
        fs::write(&outside_file, "pub fn secret() -> i32 { 42 }\n").unwrap();
        symlink(&outside_file, ws.path().join("crates/alpha/src/escape.rs")).unwrap();

        let sym_out = turtles_bin()
            .current_dir(ws.path())
            .args([
                "run",
                "-f",
                "crates/alpha/src/escape.rs",
                "--output-dir",
                "out/rej_symlink",
            ])
            .output()
            .unwrap();
        assert_eq!(sym_out.status.code(), Some(1));
        assert!(sym_out.stdout.is_empty());
        assert!(!ws.path().join("out/rej_symlink").exists());
        assert_eq!(
            fs::read_to_string(&outside_file).unwrap(),
            "pub fn secret() -> i32 { 42 }\n"
        );
    }
}

#[test]
fn scoped_sharding_merge_compatibility_and_verdict_cache_isolation() {
    let ws = tempfile::tempdir().unwrap();
    seed_multi_crate_workspace(ws.path(), false);

    // 1. Run 2 scoped shards (`-p alpha -f crates/alpha/src/math.rs --shard 1/2` and `2/2`)
    //    into `target/turtles/...` so output artifacts do not perturb workspace source hashes.
    for shard in ["1/2", "2/2"] {
        let shard_dir = format!("target/turtles/shards/s{}", &shard[..1]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_from_args(
            [
                "turtles",
                "run",
                "-p",
                "alpha",
                "-f",
                "crates/alpha/src/math.rs",
                "--shard",
                shard,
                "--jobs",
                "2",
                "--output-dir",
                &shard_dir,
            ],
            ws.path(),
            &mut out,
            &mut err,
        );
        assert_eq!(
            code,
            ExitCode::Success,
            "shard {shard} stderr: {}",
            String::from_utf8_lossy(&err)
        );
        assert!(out.is_empty());
    }

    // 2. Merge matching scoped shards cleanly via `turtles merge`.
    let merge_ok = turtles_bin()
        .current_dir(ws.path())
        .args([
            "merge",
            "--input",
            "target/turtles/shards/s1",
            "--input",
            "target/turtles/shards/s2",
            "--output-dir",
            "target/turtles/merged/ok",
            "--format",
            "human",
        ])
        .output()
        .unwrap();
    assert_eq!(
        merge_ok.status.code(),
        Some(0),
        "merge stderr: {}",
        String::from_utf8_lossy(&merge_ok.stderr)
    );
    let merged_human = String::from_utf8(merge_ok.stdout).unwrap();
    assert!(merged_human.contains("packages=[alpha]"));
    assert!(merged_human.contains("files=[crates/alpha/src/math.rs]"));
    let merged_report = read_report(&ws.path().join("target/turtles/merged/ok/report.json"));
    assert_eq!(merged_report.scope.packages, vec!["alpha".to_owned()]);
    assert_eq!(
        merged_report.scope.files,
        vec![WorkspaceRelPath::try_from("crates/alpha/src/math.rs").unwrap()]
    );

    // 3. Mismatched `scope.files` and `scope.packages` shards fail closed with exit 1 and zero output.
    let mut bad_files_shard = read_report(&ws.path().join("target/turtles/shards/s2/report.json"));
    bad_files_shard.scope.files =
        vec![WorkspaceRelPath::try_from("crates/alpha/src/lib.rs").unwrap()];
    fs::create_dir_all(ws.path().join("target/turtles/shards/s2_bad_files")).unwrap();
    fs::write(
        ws.path()
            .join("target/turtles/shards/s2_bad_files/report.json"),
        bad_files_shard.to_json_pretty().unwrap(),
    )
    .unwrap();
    fs::copy(
        ws.path().join("target/turtles/shards/s2/outcomes.jsonl"),
        ws.path()
            .join("target/turtles/shards/s2_bad_files/outcomes.jsonl"),
    )
    .unwrap();

    let merge_bad_files = turtles_bin()
        .current_dir(ws.path())
        .args([
            "merge",
            "--input",
            "target/turtles/shards/s1",
            "--input",
            "target/turtles/shards/s2_bad_files",
            "--output-dir",
            "target/turtles/merged/bad_files",
        ])
        .output()
        .unwrap();
    assert_eq!(merge_bad_files.status.code(), Some(1));
    assert!(merge_bad_files.stdout.is_empty());
    assert!(!ws.path().join("target/turtles/merged/bad_files").exists());

    let mut bad_pkgs_shard = read_report(&ws.path().join("target/turtles/shards/s2/report.json"));
    bad_pkgs_shard.scope.packages = vec!["alpha".to_owned(), "beta".to_owned()];
    fs::create_dir_all(ws.path().join("target/turtles/shards/s2_bad_pkgs")).unwrap();
    fs::write(
        ws.path()
            .join("target/turtles/shards/s2_bad_pkgs/report.json"),
        bad_pkgs_shard.to_json_pretty().unwrap(),
    )
    .unwrap();
    fs::copy(
        ws.path().join("target/turtles/shards/s2/outcomes.jsonl"),
        ws.path()
            .join("target/turtles/shards/s2_bad_pkgs/outcomes.jsonl"),
    )
    .unwrap();

    let merge_bad_pkgs = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "merge",
            "--input",
            "target/turtles/shards/s1",
            "--input",
            "target/turtles/shards/s2_bad_pkgs",
            "--output-dir",
            "target/turtles/merged/bad_pkgs",
        ])
        .output()
        .unwrap();
    assert_eq!(merge_bad_pkgs.status.code(), Some(1));
    assert!(merge_bad_pkgs.stdout.is_empty());
    assert!(!ws.path().join("target/turtles/merged/bad_pkgs").exists());

    // 4. Verdict cache warm-hit reuse under identical scope (`-p alpha -f crates/alpha/src/math.rs`)
    //    and sound isolation across distinct package scopes (`-p alpha` vs `-p alpha -p beta`).
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_from_args(
            [
                "turtles",
                "run",
                "-p",
                "alpha",
                "-f",
                "crates/alpha/src/math.rs",
                "--jobs",
                "2",
                "--output-dir",
                "target/turtles/cache_check/warm",
            ],
            ws.path(),
            &mut out,
            &mut err,
        ),
        ExitCode::Success,
        "warm stderr: {}",
        String::from_utf8_lossy(&err)
    );
    let warm_outcomes = read_outcomes_jsonl(
        fs::File::open(
            ws.path()
                .join("target/turtles/cache_check/warm/outcomes.jsonl"),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!warm_outcomes.is_empty());
    assert!(
        warm_outcomes.iter().all(|o| o.cached),
        "identical scoped run must get 100% verdict cache hits"
    );

    // Distinct build_packages scope (`-p alpha -p beta`) must NOT falsely hit the `-p alpha` cache keys.
    out.clear();
    err.clear();
    assert_eq!(
        run_from_args(
            [
                "turtles",
                "run",
                "-p",
                "alpha",
                "-p",
                "beta",
                "--jobs",
                "2",
                "--output-dir",
                "target/turtles/cache_check/both_pkgs",
            ],
            ws.path(),
            &mut out,
            &mut err,
        ),
        ExitCode::Success,
        "both_pkgs stderr: {}",
        String::from_utf8_lossy(&err)
    );
    let both_outcomes = read_outcomes_jsonl(
        fs::File::open(
            ws.path()
                .join("target/turtles/cache_check/both_pkgs/outcomes.jsonl"),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!both_outcomes.is_empty());
    assert!(
        both_outcomes.iter().all(|o| !o.cached),
        "distinct build_packages scope must isolate cache keys from prior single-package run"
    );
}
