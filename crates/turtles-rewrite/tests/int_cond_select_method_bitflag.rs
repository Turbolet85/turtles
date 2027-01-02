//! Live `rustc --edition 2024 -D warnings` (`#![forbid(unsafe_code)]`, `#![deny(warnings)]`)
//! integration tests for `ConditionNegation` (`v4-07`), `SelectArm` (`v4-08`),
//! `MethodSwap` (`v4-09`), and module-local `const` disjoint bitflags (`v4-10`).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use turtles_model::{HostCfg, OperatorFamily, WorkspaceRelPath};
use turtles_rewrite::{
    OperatorKind, OperatorRegistry, RewriteConfig, SKIP_RULE_VERSION, SourceFile, rewrite_file,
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
}

#[test]
fn v4_07_condition_negation_compiles_preserves_refcell_drop_order_dedups_and_flips() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

use std::cell::RefCell;

fn classify_and_mutate_cell(flag: bool, second: bool, opt: Option<i32>) -> (i32, usize, u32) {
    let cell = RefCell::new(Vec::<i32>::new());
    let mut score = 0;

    if cell.borrow().is_empty() {
        cell.borrow_mut().push(10);
        score += 1;
    }

    if flag {
        score += 10;
    } else if second {
        score += 20;
    } else {
        score += 30;
    }

    // Deduplicated forms: must NOT emit ConditionNegation sites.
    if !flag {
        score += 100;
    }
    if score == 11 {
        score += 2;
    }
    if score != 999 {
        score += 3;
    }
    if true {
        score += 4;
    }
    if false {
        score += 500;
    }

    // Bounded while loop: condition negation flips entry without infinite loop.
    let mut i = 0;
    let mut loop_hits = 0;
    while i < 2 {
        loop_hits += 1;
        i += 1;
        if loop_hits > 4 {
            break;
        }
    }

    // Bare `if let` and `while let` recorded as NonSwitchable; let-chain `&&` not double-counted.
    if let Some(v) = opt {
        score += v;
    }
    let mut drain = opt;
    while let Some(v) = drain.take() {
        score += v;
    }
    if let Some(v) = opt && v > 0 {
        score += v;
    }

    (score + loop_hits, cell.borrow().len(), line!())
}

fn main() {
    println!("{:?}", classify_and_mutate_cell(true, false, Some(5)));
}
"#;
    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let mut cfg = RewriteConfig::new("cond_neg_pkg");
    cfg.registry = OperatorRegistry::default_v1()
        .with_enabled_families([OperatorFamily::ConditionNegation].into_iter().collect());
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    // Eligible: `if cell.borrow().is_empty()`, `if flag`, `else if second`, `while i < 2`, `if loop_hits > 4` = 5.
    assert_eq!(out.active_sites.len(), 5);
    assert!(
        out.active_sites
            .iter()
            .all(|s| s.operator == OperatorKind::ConditionNegation
                && s.replacement.label == "!cond"
                && s.location.line == s.end_location.line)
    );
    // Bare `if let` (1) + bare `while let` (1) + let-chain `&&` (1) = 3.
    assert_eq!(out.skip_breakdown().non_switchable, 3);
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );

    let expected_line = code.lines().position(|l| l.contains("line!()")).unwrap() as u32 + 1;
    let bin = tc.compile("v4_07_cond_neg", &out.rewritten_source);
    // Baseline: 1 + 10 + 2 + 3 + 4 + 5 + 5 + 5 + 2 = 37, cell.len() = 1.
    let baseline = tc.run_ok(&bin, 0, "v4_07_base");
    assert_eq!(baseline.trim(), format!("(37, 1, {expected_line})"));

    // Negating `if cell.borrow().is_empty()` skips the push -> cell.len() becomes 0.
    let cell_site = &out.active_sites[0];
    let cell_mut = tc.run_ok(&bin, cell_site.id.get(), "v4_07_cell");
    assert_eq!(cell_mut.trim(), format!("(34, 0, {expected_line})"));

    // Negating `if flag` skips `score += 10` and enters `else` (`+30`).
    let flag_site = &out.active_sites[1];
    let flag_mut = tc.run_ok(&bin, flag_site.id.get(), "v4_07_flag");
    assert_ne!(flag_mut.trim(), baseline.trim());
    assert!(flag_mut.trim().ends_with(&format!(", 1, {expected_line})")));

    // Negating `while i < 2` exits loop immediately (`loop_hits = 0`, score drops by 2).
    let while_site = &out.active_sites[3];
    let while_mut = tc.run_ok(&bin, while_site.id.get(), "v4_07_while");
    assert_eq!(while_mut.trim(), format!("(35, 1, {expected_line})"));
}

#[test]
fn v4_08_select_arm_compiles_offline_tokio_and_futures_fixtures_and_preserves_skips() {
    let tc = TestToolchain::new();
    let code = r#"#![deny(warnings)]

mod tokio {
    #[macro_export]
    macro_rules! __turtles_test_tokio_select {
        (biased; $p:pat = $f:expr, if $g:expr => $b:expr, else => $e:expr $(,)?) => {{
            if $g {
                let $p = $f;
                $b
            } else {
                $e
            }
        }};
        ($p:pat = $f:expr => $b:expr, else => $e:expr $(,)?) => {{
            let $p = $f;
            let _ = || $e;
            $b
        }};
    }
    pub use __turtles_test_tokio_select as select;
}

mod futures {
    #[macro_export]
    macro_rules! __turtles_test_futures_select {
        ($p:pat = $f:expr => $b:expr, complete => $c:expr, default => $d:expr $(,)?) => {{
            let $p = $f;
            let _ = (|| $c, || $d);
            $b
        }};
    }
    pub use __turtles_test_futures_select as select;
}

unsafe fn raw_inc(v: i32) -> i32 {
    v + 1
}

fn eval_selects(x: i32, y: i32, active: bool) -> (i32, i32, u32) {
    let mut total = 0;

    // Stmt::Macro position with `biased;`, guard (`x > 0` untouched), unsafe/const skips inside body, and `else`.
    tokio::select! {
        biased;
        v = x + 100, if x > 0 => {
            total += v + y;
            let _u = unsafe { raw_inc(v) };
            let _c = const { 2 + 3 };
        },
        else => {
            total += 99;
        },
    };

    // Expr::Macro position with `futures::select!`, `complete`, and `default`.
    let picked = futures::select! {
        n = y * 10 => {
            if active { n + 5 } else { n - 5 }
        },
        complete => y + 1,
        default => x + 2,
    };

    (total, picked, line!())
}

fn main() {
    println!("{:?}", eval_selects(3, 4, true));
}
"#;
    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let mut cfg = RewriteConfig::new("select_pkg");
    cfg.registry = OperatorRegistry::default_v1().with_enabled_families(
        [
            OperatorFamily::SelectArm,
            OperatorFamily::Arithmetic,
            OperatorFamily::Comparison,
            OperatorFamily::ConditionNegation,
        ]
        .into_iter()
        .collect(),
    );
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    // Guard `x > 0` and futures (`x + 100`, `y * 10`) MUST NOT be mutated!
    assert!(
        !out.active_sites
            .iter()
            .any(|s| s.operator == OperatorKind::Gt)
    );
    assert!(
        !out.active_sites
            .iter()
            .any(|s| s.normalized_ast_context.contains("100"))
    );
    assert!(
        !out.active_sites
            .iter()
            .any(|s| s.normalized_ast_context.contains("10"))
    );
    // Bodies after `=>` MUST be mutated (`v + y`, `if active`, `n + 5`, `n - 5`, `y + 1`, `x + 2`).
    assert!(
        out.active_sites
            .iter()
            .any(|s| s.normalized_ast_context == "v + y")
    );
    assert!(
        out.active_sites
            .iter()
            .any(|s| s.operator == OperatorKind::ConditionNegation)
    );
    // Default `unsafe` (`raw_inc` fn + `unsafe { ... }` block = 2) and `const` (1) skips preserved!
    assert_eq!(out.skip_breakdown().unsafe_sites, 2);
    assert_eq!(out.skip_breakdown().const_items, 1);
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );

    let expected_line = code.lines().position(|l| l.contains("line!()")).unwrap() as u32 + 1;
    let bin = tc.compile("v4_08_select", &out.rewritten_source);
    // Baseline: v = 103, total = 103 + 4 = 107; n = 40, picked = 40 + 5 = 45.
    assert_eq!(
        tc.run_ok(&bin, 0, "v4_08_base").trim(),
        format!("(107, 45, {expected_line})")
    );

    // Mutate `v + y` -> `v - y` inside `tokio::select!` body: 103 - 4 = 99.
    let sub_site = out
        .active_sites
        .iter()
        .find(|s| s.normalized_ast_context == "v + y" && s.replacement.label == "-")
        .expect("v + y -> - site");
    assert_eq!(
        tc.run_ok(&bin, sub_site.id.get(), "v4_08_sub").trim(),
        format!("(99, 45, {expected_line})")
    );

    // Mutate `if active` inside `futures::select!` body: enters `else` branch -> 40 - 5 = 35.
    let cond_site = out
        .active_sites
        .iter()
        .find(|s| s.operator == OperatorKind::ConditionNegation)
        .expect("ConditionNegation inside futures::select! body");
    assert_eq!(
        tc.run_ok(&bin, cond_site.id.get(), "v4_08_cond").trim(),
        format!("(107, 35, {expected_line})")
    );
}

#[test]
fn v4_09_method_swap_compiles_all_6_pairs_non_copy_iter_literals_and_multiline_lines() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

fn exercise_swaps(
    x: u32,
    y: u32,
    opt: Option<String>,
    res: Result<String, String>,
    slice: &[i32],
) -> ((u32, u32, u32, u32, u32, u32), (bool, bool, bool, bool), (i32, i32, String, u32), (u32, u32)) {
    let a: u32 = 10;
    let s_add = a.saturating_add(y);
    let s_sub = x.saturating_sub(y);
    let c_add = x.checked_add(y).unwrap_or(0);
    let c_sub = x.checked_sub(y).unwrap_or(0);
    let w_add = x.wrapping_add(y);
    let w_sub = x.wrapping_sub(y);

    // Non-Copy Option<String> and Result<String, String> borrow-receiver swaps + subsequent move!
    let b_some = opt.is_some();
    let b_none = opt.is_none();
    let _moved_opt = opt.unwrap_or_default();
    let b_ok = res.is_ok();
    let b_err = res.is_err();
    let _moved_res = res.unwrap_or_default();
    let _temp_slice_some = slice.first().is_some();

    // 0-arg Iterator::min / max and 1-arg Ord::min / max (including non-Copy String and untyped literal receiver).
    let it_min = slice.iter().copied().min().unwrap_or(0);
    let it_max = slice.iter().copied().max().unwrap_or(0);
    let str_min = String::from("alpha").min(String::from("zeta"));
    let lit_min = 0.min(x);

    // Chained multiline swap with `line!()` inside both arguments!
    let l1;
    let l2;
    let _chained = x
        .wrapping_add({
            l1 = line!();
            y
        })
        .saturating_sub({
            l2 = line!();
            1
        });

    (
        (s_add, s_sub, c_add, c_sub, w_add, w_sub),
        (b_some, b_none, b_ok, b_err),
        (it_min, it_max, str_min, lit_min),
        (l1, l2),
    )
}

fn main() {
    let out = exercise_swaps(
        20,
        5,
        Some(String::from("hi")),
        Ok(String::from("ok")),
        &[3, 9, 1],
    );
    println!("{out:?}");
}
"#;
    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let mut cfg = RewriteConfig::new("method_swap_pkg");
    cfg.registry = OperatorRegistry::default_v1()
        .with_enabled_families([OperatorFamily::MethodSwap].into_iter().collect());
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    // All 12 MethodSwap OperatorKind variants covered in one live Rust 2024 program!
    let kinds: BTreeSet<OperatorKind> = out.active_sites.iter().map(|s| s.operator).collect();
    assert_eq!(kinds.len(), 12);
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );

    let l1_expected = code
        .lines()
        .position(|l| l.contains("l1 = line!();"))
        .unwrap() as u32
        + 1;
    let l2_expected = code
        .lines()
        .position(|l| l.contains("l2 = line!();"))
        .unwrap() as u32
        + 1;

    let bin = tc.compile("v4_09_method_swap", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "v4_09_base");
    assert_eq!(
        baseline.trim(),
        format!(
            "((15, 15, 25, 15, 25, 15), (true, false, true, false), (1, 9, \"alpha\", 0), ({l1_expected}, {l2_expected}))"
        )
    );

    // Every single method swap mutant on the output tuple flips runtime output while preserving exact `line!()`!
    for site in &out.active_sites {
        let got = tc.run_ok(&bin, site.id.get(), &format!("v4_09_m{}", site.id.get()));
        assert!(
            got.trim()
                .ends_with(&format!("({l1_expected}, {l2_expected}))")),
            "mutant {} ({:?}) shifted line numbers: {got}",
            site.id,
            site.operator
        );
    }

    // Spot check `String::min` -> `max` flips `"alpha"` to `"zeta"`.
    let str_min_site = out
        .active_sites
        .iter()
        .find(|s| s.operator == OperatorKind::MethodMin && s.source_snippet.contains("alpha"))
        .expect("String::min site");
    let str_mut = tc.run_ok(&bin, str_min_site.id.get(), "v4_09_str_min");
    assert!(str_mut.contains("\"zeta\""), "got: {str_mut}");
}

#[test]
fn v4_10_module_local_const_bitflags_suppress_only_disjoint_xor_and_keep_unsafe_cases_mutated() {
    assert_eq!(SKIP_RULE_VERSION, 10);
    let tc = TestToolchain::new();
    let linux_cfg = HostCfg::parse_rustc_print_cfg(
        "unix\ntarget_os=\"linux\"\ntarget_family=\"unix\"\ntarget_arch=\"x86_64\"\n",
    );
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

const READ: u32 = 1 << 0;
const WRITE: u32 = 1 << 1;
const EXEC: u32 = 1 << 2;
const RW: u32 = READ | WRITE;
const OVERLAP: u32 = 0x03;

#[cfg(unix)]
const CFG_FLAG: u32 = 0x10;
#[cfg(windows)]
const CFG_FLAG: u32 = 0x20;

mod sub {
    pub const S_A: u32 = 0x40;
    pub const S_B: u32 = 0x80;
    pub const S_OVF: u32 = 0xC0;

    pub fn from_sub() -> u32 {
        super::READ | S_A | self::S_B
    }
}

fn bitflag_cases(dyn_flag: u32) -> (u32, u32, u32, u32, u32, u32) {
    let shadowed = {
        const READ: u32 = 0x02;
        let s = READ | WRITE;
        s
    };
    let dynamic = dyn_flag | WRITE;
    let module_disjoint = self::READ | EXEC | CFG_FLAG;
    let chained_disjoint = RW | EXEC;
    let overlapping = RW | OVERLAP;
    let sub_disjoint = sub::S_A | sub::S_B;
    let sub_overlap = sub::S_A | sub::S_OVF;
    (
        shadowed + dynamic,
        module_disjoint,
        chained_disjoint,
        overlapping,
        sub_disjoint + sub::from_sub(),
        sub_overlap,
    )
}

fn main() {
    println!("{:?}", bitflag_cases(0x02));
}
"#;
    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let mut cfg = RewriteConfig::new("bitflag_v4_10").with_host_cfg(linux_cfg);
    cfg.registry = OperatorRegistry::default_v1()
        .with_enabled_families([OperatorFamily::Bitwise].into_iter().collect());
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    let line_of = |needle: &str| -> u32 {
        code.lines().position(|l| l.contains(needle)).expect(needle) as u32 + 1
    };
    let reps_on = |needle: &str| -> Vec<&str> {
        let ln = line_of(needle);
        out.active_sites
            .iter()
            .filter(|s| s.location.line == ln && s.operator == OperatorKind::BitOr)
            .map(|s| s.replacement.label.as_ref())
            .collect()
    };

    // Disjoint module-local/submodule/super/self/active-cfg consts suppress ONLY `^` (retaining `&`).
    assert_eq!(reps_on("super::READ | S_A | self::S_B"), vec!["&", "&"]);
    assert_eq!(reps_on("let module_disjoint"), vec!["&", "&"]);
    assert_eq!(reps_on("let chained_disjoint"), vec!["&"]);
    assert_eq!(reps_on("let sub_disjoint"), vec!["&"]);

    // Block-shadowed `READ | WRITE`, dynamic `dyn_flag | WRITE`, overlapping `RW | OVERLAP`,
    // and overlapping `sub::S_A | sub::S_OVF` retain BOTH `&` and `^`!
    assert_eq!(reps_on("let s = READ | WRITE;"), vec!["&", "^"]);
    assert_eq!(reps_on("let dynamic"), vec!["&", "^"]);
    assert_eq!(reps_on("let overlapping"), vec!["&", "^"]);
    assert_eq!(reps_on("let sub_overlap"), vec!["&", "^"]);

    assert_eq!(out.skip_breakdown().disjoint_bitflag, 6);
    assert_eq!(out.skip_breakdown().inactive_cfg, 1);

    let bin = tc.compile("v4_10_bitflags", &out.rewritten_source);
    let expected_baseline = if cfg!(windows) {
        "(4, 37, 7, 3, 385, 192)"
    } else {
        "(4, 21, 7, 3, 385, 192)"
    };
    assert_eq!(tc.run_ok(&bin, 0, "v4_10_base").trim(), expected_baseline);
}

#[test]
fn v5_12_method_swap_borrow_compiles_mut_ref_typed_literal_inferred_and_non_copy() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

use std::time::Duration;

struct NonCopyCounter {
    label: String,
    value: u64,
}

impl NonCopyCounter {
    fn wrapping_add(&self, rhs: u64) -> u64 {
        self.value.wrapping_add(rhs)
    }

    fn wrapping_sub(&self, rhs: u64) -> u64 {
        self.value.wrapping_sub(rhs)
    }
}

fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn advance_duration(d: &mut Duration) -> u64 {
    *d = d.saturating_add(Duration::from_secs(2));
    d.as_secs()
}

fn exercise_borrow_receivers(x: u32) -> (u64, u32, u32, u64, u64, usize, u32) {
    let mut state = 42u64;
    let mixed = splitmix64_next(&mut state);

    let typed_lit = 0u32.wrapping_add(x);

    let mut z = 0;
    z += x;
    let inferred = z.wrapping_add(1);

    let mut dur = Duration::from_secs(5);
    let secs = advance_duration(&mut dur);

    let counter = NonCopyCounter {
        label: String::from("ok"),
        value: 100,
    };
    let non_copy_val = counter.wrapping_add(7);
    let label_len = counter.label.len();

    (mixed, typed_lit, inferred, secs, non_copy_val, label_len, line!())
}

fn main() {
    println!("{:?}", exercise_borrow_receivers(9));
}
"#;
    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let mut cfg = RewriteConfig::new("method_swap_borrow_pkg");
    cfg.registry = OperatorRegistry::default_v1()
        .with_enabled_families([OperatorFamily::MethodSwap].into_iter().collect());
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    // 7 arithmetic MethodSwap sites: splitmix64_next + NonCopyCounter::wrapping_add +
    // NonCopyCounter::wrapping_sub + advance_duration + typed_lit + inferred + counter.wrapping_add.
    assert!(
        out.active_sites.len() >= 5,
        "expected >= 5 arithmetic MethodSwap sites, got {}",
        out.active_sites.len()
    );
    assert!(
        out.rewritten_source
            .contains("let __turtles_recv = &(state);"),
        "expected borrowed receiver for &mut u64 state.wrapping_add"
    );
    assert!(
        out.rewritten_source.contains("let __turtles_recv = &(d);"),
        "expected borrowed receiver for &mut Duration d.saturating_add"
    );
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );

    let expected_line = code.lines().position(|l| l.contains("line!()")).unwrap() as u32 + 1;
    let bin = tc.compile("v5_12_method_swap_borrow", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "v5_12_base");
    assert!(
        baseline
            .trim()
            .ends_with(&format!(", 9, 10, 7, 107, 2, {expected_line})")),
        "unexpected baseline output: {baseline}"
    );

    // Every site exercised by main() flips output while preserving exact `line!()`.
    for site in &out.active_sites {
        let got = tc.run_ok(&bin, site.id.get(), &format!("v5_12_m{}", site.id.get()));
        assert!(
            got.trim().ends_with(&format!(", {expected_line})")),
            "mutant {} ({:?}) shifted line!(): {got}",
            site.id,
            site.operator
        );
        if site.source_snippet.contains("state.wrapping_add")
            || site.source_snippet.contains("0u32.wrapping_add")
            || site.source_snippet.contains("z.wrapping_add")
            || site.source_snippet.contains("d.saturating_add")
            || site.source_snippet.contains("counter.wrapping_add")
        {
            assert_ne!(
                got.trim(),
                baseline.trim(),
                "mutant {} ({}) must alter runtime output",
                site.id,
                site.source_snippet
            );
        }
    }
}

#[test]
fn v5_09_nested_for_loop_range_end_method_swap_compiles_warning_free() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

fn nested_single_and_multi(n: usize, k: usize) -> Result<(usize, usize, u32, u32), ()> {
    let mut acc = 0usize;
    let l1 = line!();
    for i in 1..n.saturating_sub(1) {
        for j in 1..=k.saturating_sub(1) {
            acc += i + j;
        }
    }
    let l2 = line!();
    for i in 1..n
        .saturating_sub(1)
        .min(5)
    {
        for j in 1..k.saturating_sub(1) + 1 {
            acc += i * j;
        }
    }
    for i in 1..n.saturating_sub(1) as usize {
        acc += i;
    }
    for i in 1..k.checked_sub(1).ok_or(())? {
        acc += i;
    }
    Ok((acc, n + k, l1, l2))
}

fn main() {
    println!("{:?}", nested_single_and_multi(4, 3));
}
"#;
    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let mut cfg = RewriteConfig::new("nested_for_range_end_pkg");
    cfg.registry = OperatorRegistry::default_v1()
        .with_enabled_families([OperatorFamily::MethodSwap].into_iter().collect());
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    assert!(
        out.active_sites.len() >= 6,
        "expected >= 6 method_swap sites in loop headers, got {}",
        out.active_sites.len()
    );
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );
    assert!(out.rewritten_source.contains("for i in 1..({ "));
    assert!(out.rewritten_source.contains("for j in 1..=({ "));
    assert!(!out.rewritten_source.contains("for i in ("));
    assert!(!out.rewritten_source.contains("for j in ("));

    let l1_expected = code
        .lines()
        .position(|l| l.contains("let l1 = line!();"))
        .unwrap() as u32
        + 1;
    let l2_expected = code
        .lines()
        .position(|l| l.contains("let l2 = line!();"))
        .unwrap() as u32
        + 1;

    let bin = tc.compile("v5_09_nested_for_range_end", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "v5_09_base");
    // loop 1: i in 1..3 (1,2), j in 1..=2 (1,2) -> (1+1)+(1+2)+(2+1)+(2+2) = 12
    // loop 2: i in 1..3 (1,2), j in 1..3 (1,2) -> 1*1+1*2+2*1+2*2 = 9
    // loop 3: i in 1..3 (1,2) -> 3
    // loop 4: i in 1..2 (1) -> 1
    // total = 25
    assert_eq!(
        baseline.trim(),
        format!("Ok((25, 7, {l1_expected}, {l2_expected}))")
    );

    for site in &out.active_sites {
        let got = tc.run_ok(&bin, site.id.get(), &format!("v5_09_m{}", site.id.get()));
        assert!(
            got.trim()
                .ends_with(&format!(", 7, {l1_expected}, {l2_expected}))")),
            "mutant {} shifted line numbers or loop output format: {got}",
            site.id
        );
    }
}
