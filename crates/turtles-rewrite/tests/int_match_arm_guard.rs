//! Live `rustc --edition 2024 -D warnings` (`#![deny(warnings)]`, `#![forbid(unsafe_code)]`)
//! integration tests for switch-native `MatchArm` deletion (`v4-05`) and boolean `MatchArmGuard`
//! mutation plus inner guard operator traversal (`v4-06`).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use turtles_model::{HostCfg, MutantId, OperatorFamily, WorkspaceRelPath};
use turtles_rewrite::{
    DiffScope, OperatorKind, OperatorRegistry, RewriteConfig, SourceFile, plan_file_mutations,
    rewrite_file, rewrite_file_with_disabled,
};

const CHILD_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
enum RunOutcome {
    Exited {
        status: ExitStatus,
        stdout: String,
        stderr: String,
    },
    TimedOut {
        stderr: String,
    },
}

fn rel(raw: &str) -> WorkspaceRelPath {
    WorkspaceRelPath::try_from(raw).expect("valid relative path")
}

fn runtime_source_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../turtles-runtime/src/lib.rs")
}

fn rustc_supports_if_let_guards() -> bool {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let out = Command::new(rustc)
        .arg("--version")
        .output()
        .expect("query rustc --version");
    assert!(out.status.success(), "rustc --version failed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let version = stdout
        .split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("unexpected rustc --version output: {stdout}"));
    let mut parts = version.split('.');
    let major: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("invalid rustc major version in {stdout}"));
    let minor: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("invalid rustc minor version in {stdout}"));
    (major, minor) >= (1, 95)
}

#[allow(clippy::disallowed_methods)]
fn run_bounded(mut cmd: Command, work_dir: &Path, tag: &str, timeout: Duration) -> RunOutcome {
    let stdout_path = work_dir.join(format!("{tag}.stdout.txt"));
    let stderr_path = work_dir.join(format!("{tag}.stderr.txt"));
    let stdout_file = File::create(&stdout_path).expect("create stdout capture file");
    let stderr_file = File::create(&stderr_path).expect("create stderr capture file");

    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    let mut child = cmd.spawn().expect("spawn test child process");
    let deadline = Instant::now() + timeout;

    let finished = loop {
        match child.try_wait().expect("poll child process") {
            Some(status) => break Some(status),
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    };

    let stdout = fs::read_to_string(&stdout_path).unwrap_or_default();
    let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
    let _ = fs::remove_file(&stdout_path);
    let _ = fs::remove_file(&stderr_path);

    match finished {
        Some(status) => RunOutcome::Exited {
            status,
            stdout,
            stderr,
        },
        None => RunOutcome::TimedOut { stderr },
    }
}

struct TestToolchain {
    dir: TempDir,
    runtime_rlib: PathBuf,
    stub_dep_dir: Option<PathBuf>,
}

impl TestToolchain {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("create integration tempdir");
        let runtime_path = runtime_source_path();
        let runtime_src = fs::read_to_string(&runtime_path).expect("read runtime src/lib.rs");
        let self_hosted = runtime_src.contains("::__turtles_runtime::");

        let (runtime_rlib, stub_dep_dir) = if self_hosted {
            let stub_dir = dir.path().join("outer_stub");
            fs::create_dir_all(&stub_dir).expect("create outer stub dir");
            let stub_rs = stub_dir.join("outer_runtime_stub.rs");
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
            let stub_rlib = stub_dir.join("lib__turtles_runtime.rlib");
            let mut stub_cmd = Command::new("rustc");
            stub_cmd
                .arg("--edition=2024")
                .arg("--crate-type=lib")
                .arg("--crate-name=__turtles_runtime")
                .arg(&stub_rs)
                .arg("-o")
                .arg(&stub_rlib);
            match run_bounded(
                stub_cmd,
                dir.path(),
                "compile-runtime-stub",
                Duration::from_secs(30),
            ) {
                RunOutcome::Exited { status, .. } if status.success() => {}
                other => panic!("failed to compile outer runtime stub: {other:?}"),
            }

            let under_test_rlib = dir.path().join("libturtles_runtime_under_test.rlib");
            let mut rt_cmd = Command::new("rustc");
            rt_cmd
                .arg("--edition=2024")
                .arg("--crate-type=lib")
                .arg("--crate-name=turtles_runtime_under_test")
                .arg("--extern")
                .arg(format!("__turtles_runtime={}", stub_rlib.display()))
                .arg(&runtime_path)
                .arg("-o")
                .arg(&under_test_rlib);
            match run_bounded(
                rt_cmd,
                dir.path(),
                "compile-runtime",
                Duration::from_secs(30),
            ) {
                RunOutcome::Exited { status, .. } if status.success() => {}
                other => panic!("failed to compile self-hosted turtles-runtime rlib: {other:?}"),
            }
            (under_test_rlib, Some(stub_dir))
        } else {
            let runtime_rlib = dir.path().join("lib__turtles_runtime.rlib");
            let mut cmd = Command::new("rustc");
            cmd.arg("--edition=2024")
                .arg("--crate-type=lib")
                .arg("--crate-name=__turtles_runtime")
                .arg(&runtime_path)
                .arg("-o")
                .arg(&runtime_rlib);
            match run_bounded(cmd, dir.path(), "compile-runtime", Duration::from_secs(30)) {
                RunOutcome::Exited { status, .. } if status.success() => {}
                other => panic!("failed to compile turtles-runtime rlib: {other:?}"),
            }
            (runtime_rlib, None)
        };

        Self {
            dir,
            runtime_rlib,
            stub_dep_dir,
        }
    }

    fn compile(&self, name: &str, source_code: &str) -> PathBuf {
        let src_path = self.dir.path().join(format!("{name}.rs"));
        let bin_path = self.dir.path().join(format!("{name}.bin"));
        fs::write(&src_path, source_code).expect("write rewritten test source");

        let mut cmd = Command::new("rustc");
        cmd.arg("--edition=2024")
            .arg("-D")
            .arg("warnings")
            .arg(&src_path)
            .arg("--extern")
            .arg(format!("__turtles_runtime={}", self.runtime_rlib.display()));
        if let Some(ref stub_dir) = self.stub_dep_dir {
            cmd.arg("-L")
                .arg(format!("dependency={}", stub_dir.display()));
        }
        cmd.arg("-o").arg(&bin_path);

        match run_bounded(
            cmd,
            self.dir.path(),
            &format!("compile-{name}"),
            Duration::from_secs(30),
        ) {
            RunOutcome::Exited { status, .. } if status.success() => bin_path,
            RunOutcome::Exited { stderr, .. } => {
                panic!(
                    "rustc -D warnings failed to compile {name}:\n--- SOURCE ---\n{source_code}\n--- STDERR ---\n{stderr}"
                )
            }
            RunOutcome::TimedOut { stderr } => {
                panic!("rustc timed out compiling {name}: {stderr}")
            }
        }
    }

    fn run_ok(&self, bin_path: &Path, mutant_id: u32, tag: &str) -> String {
        let mut cmd = Command::new(bin_path);
        cmd.env("TURTLES_MUTANT_ID", mutant_id.to_string())
            .env_remove("TURTLES_REACH_OUT");
        match run_bounded(cmd, self.dir.path(), tag, CHILD_TIMEOUT) {
            RunOutcome::Exited { status, stdout, .. } if status.success() => stdout,
            other => panic!("expected successful exit for mutant {mutant_id}: {other:?}"),
        }
    }

    fn run_baseline_with_reach(&self, bin_path: &Path, tag: &str) -> (String, BTreeSet<u32>) {
        let reach_dir = self.dir.path().join("reach");
        fs::create_dir_all(&reach_dir).expect("create reach dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&reach_dir, fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 reach dir");
        }
        let reach_path = reach_dir.join(format!("{tag}.reach.txt"));
        fs::write(&reach_path, "").expect("pre-create reach file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&reach_path, fs::Permissions::from_mode(0o600))
                .expect("chmod 0600 reach file");
        }
        let mut cmd = Command::new(bin_path);
        cmd.env("TURTLES_MUTANT_ID", "0")
            .env("TURTLES_REACH_OUT", &reach_path)
            .env_remove("TURTLES_REACH_RUNNER_PID")
            .env_remove("TURTLES_REACH_TEST_EXE");
        let stdout = match run_bounded(cmd, self.dir.path(), tag, CHILD_TIMEOUT) {
            RunOutcome::Exited { status, stdout, .. } if status.success() => stdout,
            other => panic!("expected successful baseline reach run: {other:?}"),
        };
        let raw = fs::read_to_string(&reach_path).unwrap_or_default();
        let reached = raw
            .lines()
            .filter_map(|line| line.trim().parse::<u32>().ok())
            .collect();
        (stdout, reached)
    }
}

fn extract_token_text(source: &SourceFile, site: &turtles_rewrite::MutantSite) -> String {
    assert_eq!(
        site.location.line, site.end_location.line,
        "operator token span must be single-line: {site:?}"
    );
    let idx = source.line_index();
    let start = idx
        .byte_offset_of_line_column(site.location.line, site.location.column)
        .expect("start offset");
    let end = idx
        .byte_offset_of_line_column(site.end_location.line, site.end_location.column)
        .expect("end offset");
    source.text()[start..end].to_owned()
}

#[test]
fn v4_05_match_arm_deletion_exhaustiveness_non_copy_diverging_lines_and_reach() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

use std::cell::RefCell;

#[allow(dead_code)]
enum Mode {
    Alpha,
    Beta,
}

#[allow(dead_code)]
enum Payload {
    Text(String),
    Alt(String),
    Empty,
}

const fn const_classify(x: i32) -> i32 {
    match x {
        1 => 10,
        _ => 0,
    }
}

fn non_copy_and_or_bindings(p: Payload) -> (usize, u32) {
    let l1 = line!();
    let len = match p {
        Payload::Text(s) | Payload::Alt(s) => s.len(),
        other => {
            let _ = other;
            99
        }
    };
    (len, l1)
}

fn diverging_arms(items: &[i32]) -> (i32, u32) {
    let mut total = 0i32;
    let mut stopped_early = false;
    for &x in items {
        match x {
            -1 => continue,
            999 => {
                stopped_early = true;
                break;
            }
            -999 => return (-999, line!()),
            -777 => panic!("unexpected sentinel"),
            val => total += val,
        }
    }
    if stopped_early {
        total += 1000;
    }
    (total, line!())
}

fn refcell_and_catch_all_variants(cell: &RefCell<i32>, pair: (i32, i32), opt: Option<i32>) -> i32 {
    let a = match *cell.borrow() {
        1 => 11,
        2 => 22,
        ref _rest => 33,
    };
    let b = match pair {
        (1, 2) => 5,
        _all @ (_, _) => 6,
    };
    let c = match opt {
        Some(v) => v,
        None => 0,
    };
    let d = match Mode::Alpha {
        Mode::Alpha => 7,
        Mode::Beta => 8,
        #[cfg(target_os = "__nonexistent_os__")]
        _ => 9,
    };
    a + b + c + d
}

fn main() {
    let (l_nc, line_nc) = non_copy_and_or_bindings(Payload::Text(String::from("hello")));
    let (div_sum, line_div) = diverging_arms(&[-1, 2, 3, 999, 50]);
    let cell = RefCell::new(1);
    let extra = refcell_and_catch_all_variants(&cell, (1, 2), Some(4));
    println!(
        "{}|{}|{}|{}|{}|{}",
        const_classify(1),
        l_nc,
        line_nc,
        div_sum,
        line_div,
        extra
    );
}
"#;

    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let mut cfg = RewriteConfig::new("match_arm_pkg").with_host_cfg(HostCfg::current_process());
    cfg.registry = OperatorRegistry::default_v1()
        .with_enabled_families([OperatorFamily::MatchArm].into_iter().collect());
    let mut next_id = 1;
    let plan = plan_file_mutations(&source, &cfg, &mut next_id).unwrap();
    let out = rewrite_file_with_disabled(&source, &plan, &BTreeSet::new()).unwrap();

    // Exact line count preservation (zero injected newlines).
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );
    for edit in &out.edits {
        assert!(
            !edit.replacement.contains('\n'),
            "MatchArm edit must be strictly single-line: {:?}",
            edit.replacement
        );
    }

    // `const_classify` is stripped and mutated in Stage 1 (`const_fns == 0`); `match opt` (ends in
    // uppercase `None`) and `match Mode::Alpha` (inactive `#[cfg]` wildcard) are non-catch-all -> 2 NonSwitchable skips.
    assert_eq!(out.skip_breakdown().const_fns, 0);
    assert_eq!(out.skip_breakdown().inactive_cfg, 1);
    assert_eq!(out.skip_breakdown().non_switchable, 2);
    assert!(
        out.active_sites
            .iter()
            .any(|s| s.enclosing_item_path == "const_classify")
    );
    assert_eq!(out.stripped_const_fns.len(), 1);

    // Every emitted MatchArm site has exact single-line `=>` span and `"delete_arm"` label.
    assert_eq!(out.active_sites.len(), 9);
    for site in &out.active_sites {
        assert_eq!(site.operator, OperatorKind::MatchArm);
        assert_eq!(site.replacement.label, "delete_arm");
        assert_eq!(extract_token_text(&source, site), "=>");
    }

    let line_of = |needle: &str| -> u32 {
        code.lines()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle}")) as u32
            + 1
    };
    let expected_line_nc = line_of("let l1 = line!();");
    let expected_line_div = line_of("(total, line!())");
    let expected_baseline = format!("10|5|{expected_line_nc}|1005|{expected_line_div}|27");

    let bin = tc.compile("v4_05_match_arm", &out.rewritten_source);
    let (baseline_stdout, reached) = tc.run_baseline_with_reach(&bin, "v4_05_reach");
    assert_eq!(baseline_stdout.trim(), expected_baseline);

    // Reach precision:
    // - Reached arms (`Payload::Text | Payload::Alt`, `-1 => continue`, `999 => break`, `1 => 11`, `(1, 2) => 5`) MUST be reached!
    // - Never-matched arms (`-999 => return`, `-777 => panic!`, `2 => 22`) MUST NOT be reached!
    let site_for = |needle: &str| -> &turtles_rewrite::MutantSite {
        let target_line = line_of(needle);
        out.active_sites
            .iter()
            .find(|s| s.location.line == target_line)
            .unwrap_or_else(|| panic!("missing MatchArm site on line {target_line} ({needle})"))
    };

    for reached_needle in [
        "1 => 10,",
        "Payload::Text(s) | Payload::Alt(s) =>",
        "-1 => continue",
        "999 => {",
        "1 => 11,",
        "(1, 2) => 5,",
    ] {
        let site = site_for(reached_needle);
        assert!(
            reached.contains(&site.id.get()),
            "expected arm {reached_needle:?} (id {}) to be reached; reached={reached:?}",
            site.id.get()
        );
    }
    for unreached_needle in ["-999 => return", "-777 => panic!", "2 => 22,"] {
        let site = site_for(unreached_needle);
        assert!(
            !reached.contains(&site.id.get()),
            "expected arm {unreached_needle:?} (id {}) NOT to be reached; reached={reached:?}",
            site.id.get()
        );
    }

    // Activating each reached MatchArm mutant bypasses that arm into catch-all while preserving exact line!()!
    let nc_site = site_for("Payload::Text(s) | Payload::Alt(s) =>");
    assert_eq!(
        tc.run_ok(&bin, nc_site.id.get(), "m_nc").trim(),
        format!("10|99|{expected_line_nc}|1005|{expected_line_div}|27")
    );

    let cont_site = site_for("-1 => continue");
    assert_eq!(
        tc.run_ok(&bin, cont_site.id.get(), "m_cont").trim(),
        format!("10|5|{expected_line_nc}|1004|{expected_line_div}|27")
    );

    let break_site = site_for("999 => {");
    assert_eq!(
        tc.run_ok(&bin, break_site.id.get(), "m_break").trim(),
        format!("10|5|{expected_line_nc}|1054|{expected_line_div}|27")
    );

    let cell_site = site_for("1 => 11,");
    assert_eq!(
        tc.run_ok(&bin, cell_site.id.get(), "m_cell").trim(),
        format!("10|5|{expected_line_nc}|1005|{expected_line_div}|49")
    );

    // Selective pruning of one arm compiles cleanly and full pruning restores exact original source.
    let disabled_one: BTreeSet<MutantId> = [nc_site.id].into_iter().collect();
    let partial = rewrite_file_with_disabled(&source, &plan, &disabled_one).unwrap();
    assert_eq!(partial.active_sites.len(), 8);
    let partial_bin = tc.compile("v4_05_partial", &partial.rewritten_source);
    assert_eq!(
        tc.run_ok(&partial_bin, nc_site.id.get(), "m_partial_pruned")
            .trim(),
        expected_baseline
    );

    let all_ids: BTreeSet<MutantId> = plan.sites().iter().map(|s| s.id).collect();
    let pruned = rewrite_file_with_disabled(&source, &plan, &all_ids).unwrap();
    assert_eq!(pruned.rewritten_source, code);
    assert!(pruned.edits.is_empty());
}

#[test]
fn v4_06_match_arm_guard_mutation_inner_ops_if_let_skip_and_diff_spans() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

fn eval_guards(x: i32, flag: bool, opt: Option<i32>) -> (i32, i32, i32, u32) {
    let l_before = line!();
    let a = match x {
        n if (n > 10
            && flag) => n * 2,
        n if let Some(v) = opt && v > 100 => n + v,
        _ => 0,
    };
    let b = match x {
        n if true => n + 1,
        _ => -1,
    };
    let c = match x {
        n if false => n + 9,
        n if flag => n + 3,
        _ => 5,
    };
    (a, b, c, line!() - l_before)
}

fn main() {
    println!(
        "{:?}|{:?}",
        eval_guards(12, true, Some(2)),
        eval_guards(4, false, Some(2))
    );
}
"#;

    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let mut cfg = RewriteConfig::new("match_guard_pkg");
    cfg.registry = OperatorRegistry::default_v1().with_enabled_families(
        [
            OperatorFamily::MatchArm,
            OperatorFamily::MatchArmGuard,
            OperatorFamily::Comparison,
            OperatorFamily::Logical,
            OperatorFamily::BoolLiteral,
        ]
        .into_iter()
        .collect(),
    );
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    // Exact line preservation across multi-line guarded match arm.
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );

    // `if let Some(v) = opt && v > 100` skipped cleanly as MatchGuard; zero BoolLiteral duplicates on `if true`/`if false`.
    assert_eq!(out.skip_breakdown().match_guard, 1);
    assert_eq!(out.skip_breakdown().non_switchable, 0);
    assert!(
        !out.active_sites
            .iter()
            .any(|s| matches!(s.operator, OperatorKind::BoolTrue | OperatorKind::BoolFalse)),
        "bare true/false guards must not duplicate BoolLiteral when MatchArmGuard is enabled"
    );

    // Verify exact single-line token spans (`=>` for MatchArm, `if` for MatchArmGuard).
    for site in &out.active_sites {
        let extracted = extract_token_text(&source, site);
        assert_eq!(
            extracted,
            site.operator.source_token(),
            "token span mismatch for {site:?}"
        );
    }

    // Live compile under `-D warnings` + `#![forbid(unsafe_code)]` (proves zero `unused_parens`/`unused_braces`).
    // `if let` match guards stabilized in Rust 1.95.0; on older MSRV toolchains, live-compile the
    // companion fixture without that single arm while keeping the AST skip check above unconditional.
    let live_fallback;
    let (live_code, live_out) = if rustc_supports_if_let_guards() {
        (code, &out)
    } else {
        let live_code_owned = code
            .replace("opt: Option<i32>", "_opt: Option<i32>")
            .replace("        n if let Some(v) = opt && v > 100 => n + v,\n", "");
        let live_source =
            SourceFile::from_text(rel("src/main.rs"), live_code_owned.clone()).unwrap();
        let mut live_next_id = 1;
        let rewritten = rewrite_file(&live_source, &cfg, &mut live_next_id, None).unwrap();
        assert_eq!(rewritten.skip_breakdown().match_guard, 0);
        assert_eq!(rewritten.skip_breakdown().non_switchable, 0);
        live_fallback = (live_code_owned, rewritten);
        (live_fallback.0.as_str(), &live_fallback.1)
    };

    let bin = tc.compile("v4_06_match_guard", &live_out.rewritten_source);
    let line_delta = (live_code
        .lines()
        .position(|l| l.contains("line!() - l_before"))
        .unwrap()
        - live_code
            .lines()
            .position(|l| l.contains("let l_before = line!();"))
            .unwrap()) as u32;
    let expected_baseline = format!("(24, 13, 15, {line_delta})|(0, 5, 5, {line_delta})");
    assert_eq!(tc.run_ok(&bin, 0, "v4_06_base").trim(), expected_baseline);

    let live_line_of = |needle: &str| -> u32 {
        live_code
            .lines()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle}")) as u32
            + 1
    };

    // 1. Force `n if (n > 10 && flag)` guard to `true`: second call `(4, false)` now enters arm (`4 * 2 = 8`).
    let compound_line = live_line_of("n if (n > 10");
    let guard_true = live_out
        .active_sites
        .iter()
        .find(|s| {
            s.location.line == compound_line
                && s.operator == OperatorKind::MatchArmGuard
                && s.replacement.label == "true"
        })
        .expect("found compound MatchArmGuard -> true");
    assert_eq!(
        tc.run_ok(&bin, guard_true.id.get(), "m_guard_true").trim(),
        format!("(24, 13, 15, {line_delta})|(8, 5, 5, {line_delta})")
    );

    // 2. Force `n if (n > 10 && flag)` guard to `false`: first call `(12, true)` now falls through to `0`.
    let guard_false = live_out
        .active_sites
        .iter()
        .find(|s| {
            s.location.line == compound_line
                && s.operator == OperatorKind::MatchArmGuard
                && s.replacement.label == "false"
        })
        .expect("found compound MatchArmGuard -> false");
    assert_eq!(
        tc.run_ok(&bin, guard_false.id.get(), "m_guard_false")
            .trim(),
        format!("(0, 13, 15, {line_delta})|(0, 5, 5, {line_delta})")
    );

    // 3. Inner guard operator `n > 10` -> `n < 10`: first call `(12, true)` now false -> `0`.
    let inner_lt = live_out
        .active_sites
        .iter()
        .find(|s| {
            s.location.line == compound_line
                && s.operator == OperatorKind::Gt
                && s.replacement.label == "<"
        })
        .expect("found inner guard `>` -> `<`");
    assert_eq!(
        tc.run_ok(&bin, inner_lt.id.get(), "m_inner_lt").trim(),
        format!("(0, 13, 15, {line_delta})|(0, 5, 5, {line_delta})")
    );

    // 4. Inner guard operator `&&` -> `||`: `(4, false)` still false, `(12, true)` still true;
    //    bare `if true` -> `false` flips `b` to `-1` for both calls; bare `if false` -> `true` flips `c` to `n + 9`.
    let bare_true_line = live_line_of("n if true =>");
    let bare_true_mut = live_out
        .active_sites
        .iter()
        .find(|s| s.location.line == bare_true_line && s.operator == OperatorKind::MatchArmGuard)
        .expect("found bare `if true` -> `false`");
    assert_eq!(bare_true_mut.replacement.label, "false");
    assert_eq!(
        tc.run_ok(&bin, bare_true_mut.id.get(), "m_bare_true")
            .trim(),
        format!("(24, -1, 15, {line_delta})|(0, -1, 5, {line_delta})")
    );

    let bare_false_line = live_line_of("n if false =>");
    let bare_false_mut = live_out
        .active_sites
        .iter()
        .find(|s| s.location.line == bare_false_line && s.operator == OperatorKind::MatchArmGuard)
        .expect("found bare `if false` -> `true`");
    assert_eq!(bare_false_mut.replacement.label, "true");
    assert_eq!(
        tc.run_ok(&bin, bare_false_mut.id.get(), "m_bare_false")
            .trim(),
        format!("(24, 13, 21, {line_delta})|(0, 5, 13, {line_delta})")
    );

    // 5. `--in-diff` intersection: a diff touching ONLY the second line of the multi-line guard
    //    (`&& flag) => n * 2,`) intersects `MatchArm`, `MatchArmGuard`, AND inner `&&`,
    //    while excluding the other `match` expressions!
    let line_of = |needle: &str| -> u32 {
        code.lines()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle}")) as u32
            + 1
    };
    let guard_line2 = line_of("&& flag) => n * 2,");
    let diff_text = format!(
        "diff --git a/src/main.rs b/src/main.rs\n--- a/src/main.rs\n+++ b/src/main.rs\n@@ -{guard_line2},1 +{guard_line2},1 @@\n-            && flag) => n * 2,\n+            && flag) => n * 2,\n"
    );
    let diff_scope = DiffScope::parse_str(&diff_text).unwrap();
    let idx = source.line_index();
    let in_diff_ops: BTreeSet<OperatorKind> = out
        .active_sites
        .iter()
        .filter(|site| {
            let start_line = idx.location_of_byte(site.span.start).unwrap().line;
            let end_line = idx.location_of_byte(site.span.end).unwrap().line;
            diff_scope.matches_line_range(&site.file, start_line, end_line)
        })
        .map(|s| s.operator)
        .collect();
    assert_eq!(
        in_diff_ops,
        BTreeSet::from([
            OperatorKind::MatchArm,
            OperatorKind::MatchArmGuard,
            OperatorKind::And,
        ])
    );

    // 6. Line-shift-invariant BLAKE3 fingerprints for MatchArm and MatchArmGuard.
    let mut shifted_code = String::new();
    for i in 0..25 {
        shifted_code.push_str(&format!("// shift {i}\n"));
    }
    shifted_code.push_str(code);
    let shifted_src = SourceFile::from_text(rel("src/main.rs"), shifted_code).unwrap();
    let mut shifted_id = 1;
    let shifted_out = rewrite_file(&shifted_src, &cfg, &mut shifted_id, None).unwrap();
    fn sigs(sites: &[turtles_rewrite::MutantSite]) -> Vec<(&str, OperatorKind, &str, u32, &str)> {
        sites
            .iter()
            .map(|s| {
                (
                    s.enclosing_item_path.as_str(),
                    s.operator,
                    s.replacement.label.as_ref(),
                    s.site_occurrence_index,
                    s.fingerprint.as_str(),
                )
            })
            .collect()
    }
    assert_eq!(sigs(&out.active_sites), sigs(&shifted_out.active_sites));
}
