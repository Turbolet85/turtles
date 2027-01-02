//! End-to-end integration tests compiling and executing switch-native AST mutant
//! schemata with host `rustc --edition 2024` against `crates/turtles-runtime/src/lib.rs`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use turtles_model::{
    ExitCode, MAX_CONSECUTIVE_UNARY_OPS, MAX_DELIMITER_NESTING_DEPTH, MutantId, WorkspaceRelPath,
};
use turtles_rewrite::{
    OperatorKind, RewriteConfig, RewriteError, RewriteOutput, SourceFile, plan_file_mutations,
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

/// Runs `cmd` with stdout/stderr redirected to temp files and enforces a hard `timeout`
/// by polling `try_wait()` and killing/reaping the child if it exceeds the budget.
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

            let outcome = run_bounded(cmd, dir.path(), "compile-runtime", Duration::from_secs(30));
            match outcome {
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

    fn try_compile(&self, name: &str, source_code: &str) -> Result<PathBuf, String> {
        let src_path = self.dir.path().join(format!("{name}.rs"));
        let bin_path = self.dir.path().join(format!("{name}.bin"));
        fs::write(&src_path, source_code).expect("write rewritten test source");

        let mut cmd = Command::new("rustc");
        cmd.arg("--edition=2024")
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
            RunOutcome::Exited { status, .. } if status.success() => Ok(bin_path),
            RunOutcome::Exited { stderr, .. } => Err(stderr),
            RunOutcome::TimedOut { stderr } => {
                Err(format!("rustc timed out compiling {name}: {stderr}"))
            }
        }
    }

    fn compile(&self, name: &str, source_code: &str) -> PathBuf {
        self.try_compile(name, source_code).unwrap_or_else(|stderr| {
            panic!("rustc failed to compile {name}:\n--- SOURCE ---\n{source_code}\n--- STDERR ---\n{stderr}")
        })
    }

    fn run_bin_with_timeout(
        &self,
        bin_path: &Path,
        mutant_id: u32,
        tag: &str,
        timeout: Duration,
    ) -> RunOutcome {
        let mut cmd = Command::new(bin_path);
        cmd.env("TURTLES_MUTANT_ID", mutant_id.to_string())
            .env_remove("TURTLES_REACH_OUT");
        run_bounded(cmd, self.dir.path(), tag, timeout)
    }

    fn run_bin(&self, bin_path: &Path, mutant_id: u32, tag: &str) -> RunOutcome {
        self.run_bin_with_timeout(bin_path, mutant_id, tag, CHILD_TIMEOUT)
    }

    fn run_ok(&self, bin_path: &Path, mutant_id: u32, tag: &str) -> String {
        match self.run_bin(bin_path, mutant_id, tag) {
            RunOutcome::Exited { status, stdout, .. } if status.success() => stdout,
            other => panic!("expected successful exit for mutant {mutant_id}: {other:?}"),
        }
    }
}

fn rewrite_code(code: &str) -> (SourceFile, RewriteOutput) {
    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).expect("valid source");
    let cfg = RewriteConfig::new("int_pkg");
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).expect("rewrite succeeds");
    (source, out)
}

#[test]
fn runtime_switching_covers_all_operator_families_nested_exprs_and_overflow_safe_constants() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

fn arith_and_nested(a: i32, b: i32, c: i32, d: i32) -> (i32, i32, i32, i32, i32, i32) {
    (
        a + b,
        a - b,
        a * b,
        a / b,
        a % b,
        (a + b) * (c - d),
    )
}

fn cmp_ops(a: i32, b: i32) -> (bool, bool, bool, bool, bool, bool) {
    (a == b, a != b, a < b, a <= b, a > b, a >= b)
}

fn bitwise_ops(a: u32, b: u32) -> (u32, u32, u32, u32, u32) {
    (a & b, a | b, a ^ b, a << 1, a >> 1)
}

fn compound_ops() -> (i32, i32, i32, i32, i32, u32, u32, u32, u32, u32) {
    let mut a = 10;
    a += 3;
    let mut b = 10;
    b -= 3;
    let mut c = 10;
    c *= 3;
    let mut d = 10;
    d /= 3;
    let mut e = 10;
    e %= 3;
    let mut f = 0b1100u32;
    f &= 0b1010u32;
    let mut g = 0b1100u32;
    g |= 0b1010u32;
    let mut h = 0b1100u32;
    h ^= 0b1010u32;
    let mut i = 4u32;
    i <<= 1;
    let mut j = 4u32;
    j >>= 1;
    (a, b, c, d, e, f, g, h, i, j)
}

fn unary_and_bool(x: i32, flag: bool) -> (i32, bool, bool, bool) {
    (-x, !flag, true, false)
}

fn overflow_and_zero_const(x: i32) -> (u8, i32) {
    let small: u8 = 1u8 + 2;
    let zeroed: i32 = x * 0;
    (small, zeroed)
}

fn main() {
    let r1 = arith_and_nested(10, 3, 7, 2);
    let r2 = (cmp_ops(4, 9), cmp_ops(4, 4), cmp_ops(9, 4));
    let r3 = bitwise_ops(0b1100, 0b1010);
    let r4 = compound_ops();
    let r5 = unary_and_bool(5, true);
    let r6 = overflow_and_zero_const(9);
    println!("{r1:?}|{r2:?}|{r3:?}|{r4:?}|{r5:?}|{r6:?}");
}
"#;

    let (_source, out) = rewrite_code(code);
    assert!(
        out.active_sites.len() >= 50,
        "expected comprehensive coverage across all operator families, got {}",
        out.active_sites.len()
    );

    let bin = tc.compile("all_ops", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "all_ops_base");
    assert_eq!(
        baseline.trim(),
        "(13, 7, 30, 3, 1, 65)|((false, true, true, true, false, false), (true, false, false, true, false, true), (false, true, false, false, true, true))|(8, 14, 6, 24, 6)|(13, 7, 30, 3, 1, 8, 14, 6, 8, 2)|(-5, false, true, false)|(3, 0)"
    );

    let mut verified_changed = 0usize;
    let mut verified_panicked = 0usize;
    for site in &out.active_sites {
        let outcome = tc.run_bin(&bin, site.id.get(), &format!("all_ops_m{}", site.id.get()));
        match outcome {
            RunOutcome::Exited { status, stdout, .. } if status.success() => {
                if stdout != baseline {
                    verified_changed += 1;
                }
            }
            RunOutcome::Exited { status, .. } if !status.success() => {
                // Expected for `1u8 - 2` underflow and `x / 0` division-by-zero mutants.
                verified_panicked += 1;
            }
            RunOutcome::TimedOut { .. } => {
                panic!(
                    "unexpected timeout on acyclic program for mutant {}",
                    site.id
                );
            }
            _ => {}
        }
    }

    assert!(
        verified_panicked >= 2,
        "expected overflow (`1u8 - 2`) and div-by-zero (`x / 0`) mutants to compile cleanly and panic when activated; got {verified_panicked}"
    );
    assert_eq!(
        verified_changed + verified_panicked,
        out.active_sites.len(),
        "expected every single mutant to change output or panic (changed={verified_changed}, panicked={verified_panicked}, total={})",
        out.active_sites.len()
    );
}

#[test]
fn borrow_soundness_partial_eq_only_non_copy_and_compound_assign_eval_order() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

use std::ops::{Add, Mul, Sub};

#[derive(Debug, PartialEq, Eq)]
struct Tag(u32);

#[derive(Debug, Default, PartialEq, Eq)]
struct OwnedVec2(i32, i32);

impl Add for OwnedVec2 {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0, self.1 + rhs.1)
    }
}

impl Sub for OwnedVec2 {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 - rhs.0, self.1 - rhs.1)
    }
}

impl Mul for OwnedVec2 {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self(self.0 * rhs.0, self.1 * rhs.1)
    }
}

fn check_borrows() -> (bool, usize, bool, bool, u32, OwnedVec2, i32) {
    // Non-moving String == &str
    let s = String::from("hi");
    let eq_hi = s == "hi";
    let len_after = s.len();

    // PartialEq-only custom type (no PartialOrd, no Copy), used again after comparison
    let t1 = Tag(7);
    let t2 = Tag(7);
    let tag_eq = t1 == t2;
    let tag_ne = t1 != t2;
    let tag_val = t1.0;

    // Moved non-Copy owned values in ValueBinary match arms
    let sum = OwnedVec2(4, 5) + OwnedVec2(2, 3);

    // Right-to-left evaluation order in compound assignment: v.len() runs before &mut v[0]
    let mut v = vec![10i32, 20, 30];
    v[0] += v.len() as i32;

    (eq_hi, len_after, tag_eq, tag_ne, tag_val, sum, v[0])
}

fn main() {
    println!("{:?}", check_borrows());
}
"#;

    let (_source, out) = rewrite_code(code);
    let bin = tc.compile("borrow_sound", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "borrow_base");
    assert_eq!(
        baseline.trim(),
        "(true, 2, true, false, 7, OwnedVec2(6, 8), 13)"
    );

    // Verify Tag `==` mutant switches `tag_eq` to false without needing PartialOrd.
    let tag_eq_site = out
        .active_sites
        .iter()
        .find(|s| s.operator == OperatorKind::Eq && s.normalized_ast_context == "t1 = = t2")
        .expect("found t1 == t2 site");
    let tag_eq_out = tc.run_ok(&bin, tag_eq_site.id.get(), "borrow_tag_eq");
    assert_eq!(
        tag_eq_out.trim(),
        "(true, 2, false, false, 7, OwnedVec2(6, 8), 13)"
    );

    // Verify `v[0] += v.len() as i32` switches to `-=` (7) and `*=` (30).
    let add_assign_sub = out
        .active_sites
        .iter()
        .find(|s| s.operator == OperatorKind::AddAssign && s.replacement.label == "-=")
        .expect("found += -> -= site");
    let sub_out = tc.run_ok(&bin, add_assign_sub.id.get(), "borrow_add_assign_sub");
    assert_eq!(
        sub_out.trim(),
        "(true, 2, true, false, 7, OwnedVec2(6, 8), 7)"
    );

    let add_assign_mul = out
        .active_sites
        .iter()
        .find(|s| s.operator == OperatorKind::AddAssign && s.replacement.label == "*=")
        .expect("found += -> *= site");
    let mul_out = tc.run_ok(&bin, add_assign_mul.id.get(), "borrow_add_assign_mul");
    assert_eq!(
        mul_out.trim(),
        "(true, 2, true, false, 7, OwnedVec2(6, 8), 30)"
    );
}

#[test]
fn short_circuiting_native_control_flow_and_rust_2024_let_chains() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

fn bump(calls: &mut usize, ret: bool) -> bool {
    *calls += 1;
    ret
}

fn check_short_circuit() -> (bool, usize, bool, usize) {
    let mut and_calls = 0usize;
    let lhs_false = and_calls == 999;
    let and_res = lhs_false && bump(&mut and_calls, true);

    let mut or_calls = 0usize;
    let lhs_true = or_calls == 0;
    let or_res = lhs_true || bump(&mut or_calls, false);

    (and_res, and_calls, or_res, or_calls)
}

fn check_control_flow(input: Result<i32, &'static str>, items: &[i32]) -> Result<i32, &'static str> {
    let mut acc = 0i32;
    for &x in items {
        if x < 0 {
            continue;
        }
        let ok = (x < 10) || { break };
        if ok {
            acc += x;
        }
    }
    let val = input? + acc;
    if val == 0 {
        return Ok(-1);
    }
    Ok(val)
}

fn check_let_chain(opt: Option<i32>) -> i32 {
    if let Some(v) = opt && v > 0 {
        v
    } else {
        0
    }
}

fn main() {
    let sc = check_short_circuit();
    let cf = check_control_flow(Ok(5), &[-2, 3, 4, 20, 100]);
    let lc = (check_let_chain(Some(7)), check_let_chain(Some(-1)), check_let_chain(None));
    println!("{sc:?}|{cf:?}|{lc:?}");
}
"#;

    let (_source, out) = rewrite_code(code);
    let bin = tc.compile("short_circuit", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "sc_base");
    assert_eq!(baseline.trim(), "(false, 0, true, 0)|Ok(12)|(7, 0, 0)");

    // Activate `&&` -> `||`: RHS `bump` must now execute (`and_calls == 1`, `and_res == true`).
    let and_site = out
        .active_sites
        .iter()
        .find(|s| s.operator == OperatorKind::And)
        .expect("found && site");
    let and_out = tc.run_ok(&bin, and_site.id.get(), "sc_and");
    assert_eq!(and_out.trim(), "(true, 1, true, 0)|Ok(12)|(7, 0, 0)");

    // Activate `||` -> `&&` in `check_short_circuit`: RHS `bump` must now execute (`or_calls == 1`, `or_res == false`).
    let or_site = out
        .active_sites
        .iter()
        .find(|s| s.enclosing_item_path == "check_short_circuit" && s.operator == OperatorKind::Or)
        .expect("found || site");
    let or_out = tc.run_ok(&bin, or_site.id.get(), "sc_or");
    assert_eq!(or_out.trim(), "(false, 0, false, 1)|Ok(12)|(7, 0, 0)");

    // Activate `v > 0` -> `v < 0` inside Rust 2024 `if let Some(v) = opt && v > 0`.
    let lc_site = out
        .active_sites
        .iter()
        .find(|s| {
            s.enclosing_item_path == "check_let_chain"
                && s.operator == OperatorKind::Gt
                && s.replacement.label == "<"
        })
        .expect("found let-chain v > 0 -> < site");
    let lc_out = tc.run_ok(&bin, lc_site.id.get(), "sc_let_chain");
    assert_eq!(lc_out.trim(), "(false, 0, true, 0)|Ok(12)|(0, -1, 0)");
}

#[test]
fn exact_line_macro_preservation_across_multiline_expressions() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

fn multiline_probe(a: i32, b: i32) -> (u32, u32, u32, u32, u32, u32) {
    let l_before = line!();
    let l_lhs;
    let l_rhs;
    let _sum = ({
        l_lhs = line!();
        a
    })
        // multi-line operator gap
        +
        ({
            l_rhs = line!();
            b
        });
    let l_unary;
    let _neg = -
        ({
            l_unary = line!();
            a
        });
    let mut acc = 1i32;
    acc
        +=
        b;
    let l_after = line!();
    let l_cmp_rhs = if a
        <
        ({
            let here = line!();
            here as i32
        })
    {
        line!()
    } else {
        0
    };
    (l_before, l_lhs, l_rhs, l_unary, l_after, l_cmp_rhs)
}

fn main() {
    println!("{:?}", multiline_probe(3, 4));
}
"#;

    let orig_line_of = |needle: &str| -> u32 {
        (code
            .lines()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("missing marker {needle}"))
            + 1) as u32
    };
    let expected_exact = format!(
        "({}, {}, {}, {}, {}, {})",
        orig_line_of("l_before = line!()"),
        orig_line_of("l_lhs = line!()"),
        orig_line_of("l_rhs = line!()"),
        orig_line_of("l_unary = line!()"),
        orig_line_of("l_after = line!()"),
        (code
            .lines()
            .position(|l| l.trim() == "line!()")
            .expect("then-branch line!()")
            + 1) as u32,
    );

    let (_source, out) = rewrite_code(code);
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );

    let bin = tc.compile("multiline_lines", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "ml_base");
    assert_eq!(baseline.trim(), expected_exact);

    // Every expression mutant must also preserve exact `line!()` numbers (note: when `<` flips to `>`
    // the `else` branch returns `0`, while `l_before..l_after` still match exact original lines).
    for site in out
        .active_sites
        .iter()
        .filter(|s| s.operator != OperatorKind::FnValue)
    {
        let got = tc.run_ok(&bin, site.id.get(), &format!("ml_m{}", site.id.get()));
        let prefix = format!(
            "({}, {}, {}, {}, {}, ",
            orig_line_of("l_before = line!()"),
            orig_line_of("l_lhs = line!()"),
            orig_line_of("l_rhs = line!()"),
            orig_line_of("l_unary = line!()"),
            orig_line_of("l_after = line!()"),
        );
        assert!(
            got.trim().starts_with(&prefix),
            "mutant {} shifted line numbers: expected prefix {prefix}, got {got}",
            site.id
        );
    }
}

#[test]
fn line_shift_invariant_fingerprints_across_modules_nested_fns_and_traits() {
    let tc = TestToolchain::new();
    let base_code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

mod math {
    pub trait Scorer {
        fn bonus(&self, x: i32) -> i32 {
            fn inner_step(v: i32) -> i32 {
                v + 2
            }
            inner_step(x) * 3
        }
    }

    pub struct Meter;

    impl Scorer for Meter {}

    impl Meter {
        pub fn combine(&self, a: i32, b: i32) -> i32 {
            (a + 1) + (a + 1) + b
        }
    }
}

fn main() {
    use math::{Meter, Scorer};
    let m = Meter;
    println!("{}|{}", m.bonus(4), m.combine(5, 2));
}
"#;

    let shifted_code = format!(
        "\n\n// comment 1\n// comment 2\n\n\n\n\n\n\n{}",
        base_code.replace("v + 2", "v   /* pad */   +   2")
    );

    let (_s1, out1) = rewrite_code(base_code);
    let (_s2, out2) = rewrite_code(&shifted_code);

    let sigs1: Vec<_> = out1
        .active_sites
        .iter()
        .map(|s| {
            (
                s.enclosing_item_path.as_str(),
                s.operator,
                s.replacement.clone(),
                s.site_occurrence_index,
                s.fingerprint.as_str(),
            )
        })
        .collect();
    let sigs2: Vec<_> = out2
        .active_sites
        .iter()
        .map(|s| {
            (
                s.enclosing_item_path.as_str(),
                s.operator,
                s.replacement.clone(),
                s.site_occurrence_index,
                s.fingerprint.as_str(),
            )
        })
        .collect();
    assert_eq!(sigs1, sigs2);

    // Verify tracked paths include default trait method, nested fn inside default trait method, and inherent impl method.
    assert!(
        out1.active_sites
            .iter()
            .any(|s| s.enclosing_item_path == "math::Scorer::bonus::inner_step")
    );
    assert!(
        out1.active_sites
            .iter()
            .any(|s| s.enclosing_item_path == "math::Scorer::bonus")
    );
    assert!(
        out1.active_sites
            .iter()
            .any(|s| s.enclosing_item_path == "math::Meter::combine")
    );

    // Compile and verify baseline + default trait method nested fn mutant actually switch.
    let bin = tc.compile("trait_and_nested", &out1.rewritten_source);
    assert_eq!(tc.run_ok(&bin, 0, "tn_base").trim(), "18|14");

    let nested_sub = out1
        .active_sites
        .iter()
        .find(|s| {
            s.enclosing_item_path == "math::Scorer::bonus::inner_step" && s.replacement.label == "-"
        })
        .expect("found inner_step + -> - mutant");
    assert_eq!(
        tc.run_ok(&bin, nested_sub.id.get(), "tn_nested_sub").trim(),
        "6|14"
    );
}

#[test]
fn selective_pruning_disables_type_unviable_arms_and_full_pruning_is_byte_identical() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

use std::ops::{Add, Mul};

#[derive(Debug, Default)]
struct Scale(i32);

impl Add for Scale {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}

impl Mul for Scale {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self(self.0 * rhs.0)
    }
}

fn greet() -> String {
    String::from("hello ") + "world"
}

fn combine_scale(a: i32, b: i32) -> i32 {
    (Scale(a) + Scale(b)).0
}

fn main() {
    println!("{}|{}", greet(), combine_scale(4, 3));
}
"#;

    let (source, unpruned) = rewrite_code(code);

    // Unpruned output intentionally fails typecheck because String lacks Sub/Mul and Scale lacks Sub.
    assert!(
        tc.try_compile("unpruned_string_add", &unpruned.rewritten_source)
            .is_err(),
        "expected unpruned String + &str to fail rustc before Chunk 7 pruning"
    );

    // Prune both unviable arms on `greet` (`String + &str`) and only `-` on `combine_scale` (`Scale + Scale`),
    // keeping `Scale * Scale` and the `i32` arithmetic inside `Add`/`Mul` active.
    let disabled: BTreeSet<MutantId> = unpruned
        .plan
        .sites()
        .iter()
        .filter(|s| {
            (s.enclosing_item_path == "greet" && s.operator == OperatorKind::Add)
                || (s.enclosing_item_path == "combine_scale" && s.replacement.label == "-")
        })
        .map(|s| s.id)
        .collect();
    assert_eq!(disabled.len(), 3);

    let pruned = rewrite_file_with_disabled(&source, &unpruned.plan, &disabled)
        .expect("selective pruning succeeds");
    let bin = tc.compile("pruned_string_add", &pruned.rewritten_source);
    assert_eq!(tc.run_ok(&bin, 0, "pruned_base").trim(), "hello world|7");

    // Remaining `Scale + Scale` -> `*` arm must execute and produce `4 * 3 = 12`.
    let scale_mul = pruned
        .active_sites
        .iter()
        .find(|s| s.enclosing_item_path == "combine_scale" && s.replacement.label == "*")
        .expect("Scale * arm remains active after pruning -");
    assert_eq!(
        tc.run_ok(&bin, scale_mul.id.get(), "pruned_scale_mul")
            .trim(),
        "hello world|12"
    );

    // Full pruning returns byte-for-byte original source.
    let all_disabled: BTreeSet<MutantId> = unpruned.plan.sites().iter().map(|s| s.id).collect();
    let full = rewrite_file_with_disabled(&source, &unpruned.plan, &all_disabled)
        .expect("full pruning succeeds");
    assert_eq!(full.rewritten_source, code);
    assert!(full.edits.is_empty());
    assert!(full.active_sites.is_empty());
}

#[test]
fn guarded_contexts_compile_cleanly_and_dos_and_timeout_bounds_hold() {
    let tc = TestToolchain::new();
    // Note: omits `#![forbid(unsafe_code)]` solely to exercise the `unsafe { ... }` guard,
    // while strictly enforcing `#![deny(warnings)]`.
    let code = r#"#![deny(warnings)]

const TOP_CONST: i32 = 1 + 2;
static TOP_STATIC: i32 = 3 * 4;

#[repr(i32)]
enum Kind {
    First = 1 + 2,
    Second = 3 * 4,
}

struct Fixed<const N: usize = { 1 + 2 }>([u8; N]);

impl<const N: usize> Fixed<N> {
    const TAG: i32 = 1 + 2;
    const fn len_plus_zero() -> usize {
        N + 0
    }
}

trait HasConst {
    const BASE: i32 = 1 + 2;
}

struct Marker;
impl HasConst for Marker {}

const fn const_add(a: i32, b: i32) -> i32 {
    a + b
}

unsafe fn unsafe_add(a: i32, b: i32) -> i32 {
    a + b
}

fn only_guarded(x: i32) -> i32 {
    let c = const { 1 + 2 };
    let arr: [u8; 2 + 2] = [0u8; 2 + 2];
    let guarded = match x {
        n if let Some(v) = n.checked_add(0) && v > 0 => v,
        _ => 0,
    };
    let u = unsafe {
        let p: *const i32 = &x;
        unsafe_add(*p, 1)
    };
    let _s = format!("{}", x + 1);
    let _mins = (
        -128i8,
        -32768i16,
        -2147483648i32,
        -9223372036854775808i64,
        -170141183460469231731687303715884105728i128,
    );
    let _fixed = Fixed::<3>([0; 3]);
    TOP_CONST
        + TOP_STATIC
        + (Kind::First as i32)
        + (Kind::Second as i32)
        + Fixed::<3>::TAG
        + (Fixed::<3>::len_plus_zero() as i32)
        + Marker::BASE
        + const_add(c, arr.len() as i32)
        + guarded
        + u
}

fn live_runtime(x: i32) -> i32 {
    x + 1
}

#[cfg(test)]
mod tests {
    fn test_only_helper() -> i32 {
        1 + 2
    }
}

fn main() {
    println!("{}|{}", only_guarded(5), live_runtime(10));
}
"#;

    let (_source, out) = rewrite_code(code);

    // Every non-function const/static/discriminant/const-param/unsafe/macro/guard/test/signed-min site must be guarded;
    // Stage-1 stripped `const fn` items (`const_add`, `Fixed<N>::len_plus_zero`) are mutated alongside runtime functions.
    assert!(
        out.active_sites.iter().all(|s| {
            s.enclosing_item_path == "only_guarded"
                || s.enclosing_item_path == "live_runtime"
                || s.enclosing_item_path == "const_add"
                || s.enclosing_item_path == "Fixed<N>::len_plus_zero"
                || (s.enclosing_item_path == "main" && s.operator == OperatorKind::FnValue)
        }),
        "unexpected site in guarded context: {:?}",
        out.active_sites
            .iter()
            .map(|s| (&s.enclosing_item_path, &s.normalized_ast_context))
            .collect::<Vec<_>>()
    );
    assert_eq!(out.stripped_const_fns.len(), 2);
    assert!(
        !out.active_sites
            .iter()
            .any(|s| s.operator == OperatorKind::Gt || s.operator == OperatorKind::UnaryNeg),
        "match guard `>` and signed-minimum unary `-` must be guarded"
    );

    let skips = out.skips();
    let breakdown = out.skip_breakdown();
    assert_eq!(breakdown.const_items, 7);
    assert_eq!(breakdown.static_items, 1);
    assert_eq!(breakdown.const_fns, 0);
    assert_eq!(skips.const_context, 8);
    assert_eq!(skips.array_length, 2);
    assert_eq!(skips.pattern, 0);
    assert_eq!(skips.match_guard, 1);
    assert_eq!(skips.unsafe_block, 2);
    assert_eq!(skips.macro_invocation, 2);
    assert_eq!(skips.non_switchable_operator, 5);
    assert_eq!(out.excluded_test_items(), 1);
    assert_eq!(breakdown.total(), skips.total());
    assert_eq!(skips.total(), 20);

    let msrv_rewritten;
    let compile_out = if rustc_supports_if_let_guards() {
        &out
    } else {
        const IF_LET_GUARD_LINE: &str =
            "        n if let Some(v) = n.checked_add(0) && v > 0 => v,\n";
        assert!(code.contains(IF_LET_GUARD_LINE));
        let msrv_code = code.replacen(IF_LET_GUARD_LINE, "", 1);
        msrv_rewritten = rewrite_code(&msrv_code).1;
        &msrv_rewritten
    };

    let bin = tc.compile("guarded_contexts", &compile_out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "guarded_base");
    assert!(baseline.trim().ends_with("|11"));

    let live_sub = compile_out
        .active_sites
        .iter()
        .find(|s| s.enclosing_item_path == "live_runtime" && s.replacement.label == "-")
        .expect("found live_runtime + -> - mutant");
    let live_out = tc.run_ok(&bin, live_sub.id.get(), "guarded_live_sub");
    assert!(live_out.trim().ends_with("|9"));

    // Verify DoS bounds fail closed.
    let deep_delims = format!(
        "fn f() {{ let _ = {}1{}; }}",
        "(".repeat(MAX_DELIMITER_NESTING_DEPTH),
        ")".repeat(MAX_DELIMITER_NESTING_DEPTH)
    );
    let err_delims = SourceFile::from_text(rel("src/dos.rs"), deep_delims).unwrap_err();
    assert!(matches!(
        err_delims,
        RewriteError::DelimiterNestingExceeded { .. }
    ));
    assert_eq!(err_delims.exit_code(), ExitCode::InternalOrUsageError);

    let deep_unary = format!(
        "fn f(x: bool) -> bool {{ {}x }}",
        "!".repeat(MAX_CONSECUTIVE_UNARY_OPS + 1)
    );
    let err_unary = SourceFile::from_text(rel("src/dos.rs"), deep_unary).unwrap_err();
    assert!(matches!(
        err_unary,
        RewriteError::ConsecutiveUnaryOpsExceeded { .. }
    ));
    assert_eq!(err_unary.exit_code(), ExitCode::InternalOrUsageError);

    let ok_src = SourceFile::from_text(
        rel("src/limit.rs"),
        "pub fn f(a: i32, b: i32) -> i32 { a + b }\n".to_owned(),
    )
    .unwrap();
    let mut tight_cfg = RewriteConfig::new("limit_pkg");
    tight_cfg.max_workspace_sites = 1;
    let mut next_id = 1;
    let err_limit = plan_file_mutations(&ok_src, &tight_cfg, &mut next_id).unwrap_err();
    assert!(matches!(
        err_limit,
        RewriteError::SiteLimitExceeded { max_sites: 1 }
    ));
    assert_eq!(err_limit.exit_code(), ExitCode::InternalOrUsageError);

    // Verify the bounded timeout helper kills an infinite-loop mutant instead of hanging.
    let loop_code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

fn main() {
    let mut keep_going = true;
    while keep_going {
        keep_going = false;
    }
    println!("done");
}
"#;
    let (_loop_src, loop_out) = rewrite_code(loop_code);
    let loop_bin = tc.compile("loop_timeout", &loop_out.rewritten_source);
    assert_eq!(tc.run_ok(&loop_bin, 0, "loop_base").trim(), "done");

    let flip_false = loop_out
        .active_sites
        .iter()
        .find(|s| s.operator == OperatorKind::BoolFalse)
        .expect("found `false` -> `true` mutant");
    let timeout_outcome = tc.run_bin_with_timeout(
        &loop_bin,
        flip_false.id.get(),
        "loop_inf",
        Duration::from_millis(200),
    );
    assert!(
        matches!(timeout_outcome, RunOutcome::TimedOut { .. }),
        "expected infinite-loop mutant to be killed on timeout, got {timeout_outcome:?}"
    );
}

#[test]
fn disjoint_bitflag_and_operator_span_snippets() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

fn bitflags_and_ops(mut x: u32, a: bool, b: bool, c: bool) -> (u32, u32, u32, u32, u32, bool) {
    let disjoint = 0x01u32 | 0x02u32 | (1u32 << 4);
    let overlapping = 0b11u32 | 0b01u32;
    let dynamic = x | 0x04u32;
    x |= 0x08u32;
    let é_sum = (x as u32) + 1u32;
    let multiline = a
        || b
        || c;
    (disjoint, overlapping, dynamic, x, é_sum, multiline)
}

fn secret_and_long_line(a: i32, b: i32) -> i32 {
    let _tok = "ghp_1234567890abcdef"; let _pad = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; a + b
}

fn main() {
    let res = bitflags_and_ops(0x01, false, true, false);
    println!("{:?}|{}", res, secret_and_long_line(2, 3));
}
"#;
    let (source, out) = rewrite_code(code);

    // Disjoint constant bitflag chain `0x01 | 0x02 | (1 << 4)` has two `|` operators:
    // both suppress `| -> ^` (disjoint_bitflag == 2) while keeping `| -> &`.
    assert_eq!(out.skips().disjoint_bitflag, 2);
    assert_eq!(out.skip_breakdown().disjoint_bitflag, 2);

    let line5_sites: Vec<_> = out
        .active_sites
        .iter()
        .filter(|s| s.location.line == 5 && s.operator == OperatorKind::BitOr)
        .collect();
    assert_eq!(
        line5_sites.len(),
        2,
        "expected only `|` -> `&` arms on line 5: {line5_sites:?}"
    );
    assert!(line5_sites.iter().all(|s| s.replacement.label == "&"));
    // The two `|` operators on line 5 must have distinct exact 1-based operator columns.
    assert_ne!(
        line5_sites[0].location.column,
        line5_sites[1].location.column
    );
    for site in &line5_sites {
        assert_eq!(site.end_location.line, site.location.line);
        assert_eq!(site.end_location.column, site.location.column + 1);
        assert!(site.span.end > site.span.start + 1);
    }

    // Overlapping `0b11 | 0b01`, dynamic `x | 0x04`, and `|=` keep ALL replacements (including `^` / `^=`).
    let line6_reps: BTreeSet<&str> = out
        .active_sites
        .iter()
        .filter(|s| s.location.line == 6 && s.operator == OperatorKind::BitOr)
        .map(|s| s.replacement.label.as_ref())
        .collect();
    assert_eq!(line6_reps, BTreeSet::from(["&", "^"]));

    let line7_reps: BTreeSet<&str> = out
        .active_sites
        .iter()
        .filter(|s| s.location.line == 7 && s.operator == OperatorKind::BitOr)
        .map(|s| s.replacement.label.as_ref())
        .collect();
    assert_eq!(line7_reps, BTreeSet::from(["&", "^"]));

    let line8_reps: BTreeSet<&str> = out
        .active_sites
        .iter()
        .filter(|s| s.location.line == 8 && s.operator == OperatorKind::BitOrAssign)
        .map(|s| s.replacement.label.as_ref())
        .collect();
    assert_eq!(line8_reps, BTreeSet::from(["&=", "^="]));

    // Multi-byte UTF-8 prefix (`é`) yields exact 1-based Unicode scalar column for `+`.
    let line9_add = out
        .active_sites
        .iter()
        .find(|s| s.location.line == 9 && s.operator == OperatorKind::Add)
        .expect("expected `+` site on line 9");
    let line9_text = source.text().lines().nth(8).unwrap();
    let expected_plus_col = line9_text
        .chars()
        .position(|ch| ch == '+')
        .expect("+ on line 9") as u32
        + 1;
    assert_eq!(line9_add.location.column, expected_plus_col);
    assert_eq!(line9_add.end_location.column, expected_plus_col + 1);

    // Multiline `a || b || c`: each `||` token reports its exact line (11 and 12) and 2-char width.
    let or_sites: Vec<_> = out
        .active_sites
        .iter()
        .filter(|s| s.operator == OperatorKind::Or)
        .collect();
    assert_eq!(or_sites.len(), 2);
    let or_lines: BTreeSet<u32> = or_sites.iter().map(|s| s.location.line).collect();
    assert_eq!(or_lines, BTreeSet::from([11, 12]));
    for site in &or_sites {
        assert_eq!(site.location.column, 9);
        assert_eq!(site.end_location.line, site.location.line);
        assert_eq!(site.end_location.column, 11);
    }

    // Secret-bearing long line snippet is bounded <= MAX_SOURCE_SNIPPET_BYTES, scrubbed, and keeps `a + b`.
    let long_site = out
        .active_sites
        .iter()
        .find(|s| {
            s.enclosing_item_path == "secret_and_long_line" && s.operator == OperatorKind::Add
        })
        .expect("expected site in secret_and_long_line");
    assert!(long_site.source_snippet.len() <= turtles_model::MAX_SOURCE_SNIPPET_BYTES);
    assert!(!long_site.source_snippet.contains("ghp_1234567890abcdef"));
    assert!(long_site.source_snippet.contains("a + b"));
    assert!(!long_site.source_snippet.contains('\n'));
    assert!(!long_site.source_snippet.contains('\r'));

    // Line-number preservation & live compilation verification.
    assert_eq!(
        out.rewritten_source.lines().count(),
        source.text().lines().count()
    );
    let bin = tc.compile("disjoint_bitflag_spans", &out.rewritten_source);
    assert_eq!(
        tc.run_ok(&bin, 0, "disjoint_base").trim(),
        "(19, 3, 5, 9, 10, true)|5"
    );
}

#[test]
fn typed_constant_path_bitflags_suppress_only_xor() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct OFlags(u32);
impl OFlags {
    const RDONLY: Self = Self(0x01);
    const CLOEXEC: Self = Self(0x02);
    const NOFOLLOW: Self = Self(0x04);
    const NONBLOCK: Self = Self(0x08);
    const ALL: Self = Self(0x0F);
}
impl std::ops::BitOr for OFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
}
impl std::ops::BitAnd for OFlags {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self { Self(self.0 & rhs.0) }
}
impl std::ops::BitXor for OFlags {
    type Output = Self;
    fn bitxor(self, rhs: Self) -> Self { Self(self.0 ^ rhs.0) }
}
impl std::ops::BitOrAssign for OFlags {
    fn bitor_assign(&mut self, rhs: Self) { self.0 |= rhs.0; }
}
impl std::ops::BitAndAssign for OFlags {
    fn bitand_assign(&mut self, rhs: Self) { self.0 &= rhs.0; }
}
impl std::ops::BitXorAssign for OFlags {
    fn bitxor_assign(&mut self, rhs: Self) { self.0 ^= rhs.0; }
}

mod libc {
    pub const O_RDONLY: u32 = 0x01;
    pub const O_CLOEXEC: u32 = 0x02;
    pub const O_ACCMODE: u32 = 0x03;
}

const FOO: u32 = 0x10;
const BAR: u32 = 0x20;
const OVERLAP: u32 = 0x18;

fn typed_flags_cases(mut base: OFlags) -> (u32, u32, u32, u32, u32, u32, u32) {
    let disjoint_oflags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let disjoint_libc = libc::O_RDONLY | libc::O_CLOEXEC;
    let dup = OFlags::CLOEXEC | OFlags::CLOEXEC;
    let mask = OFlags::ALL | OFlags::CLOEXEC;
    let accmode = libc::O_ACCMODE | libc::O_CLOEXEC;
    let dyn_flags = base | OFlags::NONBLOCK;
    let unqual = FOO | BAR;
    let overlap = FOO | OVERLAP;
    base |= OFlags::NONBLOCK;
    (
        disjoint_oflags.0,
        disjoint_libc,
        dup.0,
        mask.0,
        accmode,
        dyn_flags.0,
        unqual + base.0 + overlap,
    )
}

fn main() {
    println!("{:?}", typed_flags_cases(OFlags::RDONLY));
}
"#;

    let (source, out) = rewrite_code(code);
    assert_eq!(turtles_rewrite::SKIP_RULE_VERSION, 10);

    // `OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW` has 2 `|` ops -> 2 skips.
    // `libc::O_RDONLY | libc::O_CLOEXEC` has 1 `|` op -> 1 skip.
    // Module-local disjoint `FOO | BAR` has 1 `|` op -> 1 skip (total 4).
    // All other lines (dup, mask, accmode, dyn_flags, overlap, `|=`) must remain fully mutated!
    assert_eq!(out.skips().disjoint_bitflag, 4);
    assert_eq!(out.skip_breakdown().disjoint_bitflag, 4);

    let line_of = |needle: &str| -> u32 {
        source
            .text()
            .lines()
            .position(|l| l.contains(needle))
            .expect(needle) as u32
            + 1
    };

    let reps_on_line = |line: u32, op: OperatorKind| -> Vec<&str> {
        out.active_sites
            .iter()
            .filter(|s| s.location.line == line && s.operator == op)
            .map(|s| s.replacement.label.as_ref())
            .collect()
    };

    assert_eq!(
        reps_on_line(line_of("let disjoint_oflags"), OperatorKind::BitOr),
        vec!["&", "&"]
    );
    assert_eq!(
        reps_on_line(line_of("let disjoint_libc"), OperatorKind::BitOr),
        vec!["&"]
    );
    assert_eq!(
        reps_on_line(line_of("let unqual"), OperatorKind::BitOr),
        vec!["&"]
    );

    for kept_needle in [
        "let dup",
        "let mask",
        "let accmode",
        "let dyn_flags",
        "let overlap",
    ] {
        let reps: BTreeSet<&str> = reps_on_line(line_of(kept_needle), OperatorKind::BitOr)
            .into_iter()
            .collect();
        assert_eq!(
            reps,
            BTreeSet::from(["&", "^"]),
            "expected both & and ^ for {kept_needle}"
        );
    }

    let assign_reps: BTreeSet<&str> = reps_on_line(
        line_of("base |= OFlags::NONBLOCK"),
        OperatorKind::BitOrAssign,
    )
    .into_iter()
    .collect();
    assert_eq!(assign_reps, BTreeSet::from(["&=", "^="]));

    // Compiled Rust 2024 schemata binary runs cleanly at baseline and with `| -> &` active.
    assert_eq!(
        out.rewritten_source.lines().count(),
        source.text().lines().count()
    );
    let bin = tc.compile("typed_const_bitflags", &out.rewritten_source);
    assert_eq!(
        tc.run_ok(&bin, 0, "typed_flags_base").trim(),
        "(7, 3, 2, 15, 3, 9, 81)"
    );
}

#[test]
fn temporary_borrowing_equality_comparisons_compile_and_kill_without_pruning() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

fn owned_opt(label: &str) -> Option<String> {
    Some(label.to_owned())
}

fn counted_opt(calls: &mut usize, label: &str) -> Option<String> {
    *calls += 1;
    Some(label.to_owned())
}

fn check_temp_borrows(params: &[&[u8]], a: Option<String>, b: Option<String>) -> (bool, bool, bool, bool, bool, usize, u32, u32) {
    let l_before = line!();
    let as_deref_eq = owned_opt("ok").as_deref() == Some("ok");
    let slice_coercion = params.first().copied() == Some(b"52");
    let mut call_count = 0usize;
    let fn_call_eq = counted_opt(&mut call_count, "hit") == Some(String::from("hit"));
    let str_temp_eq = String::from("hi").as_str() == "hi";
    let opt_deref_ne = a.as_deref() != b.as_deref();
    let l_after = line!();
    (as_deref_eq, slice_coercion, fn_call_eq, str_temp_eq, opt_deref_ne, call_count, l_before, l_after)
}

fn main() {
    let params: [&[u8]; 1] = [b"52"];
    let res = check_temp_borrows(&params, Some("a".to_owned()), Some("b".to_owned()));
    println!("{res:?}");
}
"#;

    let (source, out) = rewrite_code(code);
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        source.text().bytes().filter(|&b| b == b'\n').count()
    );
    let eq_ne_sites: Vec<_> = out
        .active_sites
        .iter()
        .filter(|s| matches!(s.operator, OperatorKind::Eq | OperatorKind::Ne))
        .collect();
    assert_eq!(
        eq_ne_sites.len(),
        5,
        "expected all 5 temporary-borrowing ==/!= sites to remain active without pruning"
    );

    let l_before = (code
        .lines()
        .position(|l| l.contains("let l_before = line!();"))
        .unwrap()
        + 1) as u32;
    let l_after = (code
        .lines()
        .position(|l| l.contains("let l_after = line!();"))
        .unwrap()
        + 1) as u32;

    let bin = tc.compile("temp_borrow_eq", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "temp_borrow_base");
    assert_eq!(
        baseline.trim(),
        format!("(true, true, true, true, true, 1, {l_before}, {l_after})")
    );

    for site in &eq_ne_sites {
        let mutated = tc.run_ok(
            &bin,
            site.id.get(),
            &format!("temp_borrow_m{}", site.id.get()),
        );
        assert_ne!(
            mutated.trim(),
            baseline.trim(),
            "equality mutant {} must flip result and be killed",
            site.id
        );
        assert!(
            mutated
                .trim()
                .ends_with(&format!(", 1, {l_before}, {l_after})")),
            "mutant {} must evaluate operands once and preserve exact line!(): got {mutated}",
            site.id
        );
    }
}

#[test]
fn operator_family_filtered_rewrite_emits_only_selected_families_and_preserves_lines() {
    use turtles_model::OperatorFamily;
    use turtles_rewrite::OperatorRegistry;

    let code = r#"pub fn sample(a: i32, b: i32, c: bool) -> (i32, bool) {
    let mut x = a + b;
    x += 1;
    let bits = (x & 3) | 1;
    let cmp = bits > 2;
    let logic = cmp && !c;
    let lit = if logic { true } else { false };
    (bits, lit)
}
"#;
    let source = SourceFile::from_text(
        WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        code.to_owned(),
    )
    .expect("valid source");

    for family in [
        OperatorFamily::Arithmetic,
        OperatorFamily::Comparison,
        OperatorFamily::Logical,
        OperatorFamily::Bitwise,
        OperatorFamily::CompoundAssign,
        OperatorFamily::Unary,
        OperatorFamily::BoolLiteral,
    ] {
        let mut cfg = RewriteConfig::new("demo");
        cfg.registry =
            OperatorRegistry::default_v1().with_enabled_families([family].into_iter().collect());
        let mut next_id = 1u32;
        let out =
            rewrite_file(&source, &cfg, &mut next_id, None).expect("filtered rewrite succeeds");
        assert!(
            !out.active_sites.is_empty(),
            "expected at least one active site for {family:?}"
        );
        assert!(
            out.active_sites
                .iter()
                .all(|site| site.operator.family() == family),
            "unexpected operator family emitted when filtering to {family:?}"
        );
        assert_eq!(
            out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
            code.bytes().filter(|&b| b == b'\n').count(),
            "filtered rewrite must preserve exact line count for {family:?}"
        );
    }

    // Excluding Arithmetic emits every other expression family and zero Arithmetic sites.
    let mut all_minus_arith: BTreeSet<OperatorFamily> = OperatorFamily::ALL.into_iter().collect();
    all_minus_arith.remove(&OperatorFamily::Arithmetic);
    let mut cfg_excl = RewriteConfig::new("demo");
    cfg_excl.registry = OperatorRegistry::default_v1().with_enabled_families(all_minus_arith);
    let mut next_id = 1u32;
    let out_excl =
        rewrite_file(&source, &cfg_excl, &mut next_id, None).expect("excluded rewrite succeeds");
    assert!(!out_excl.active_sites.is_empty());
    assert!(
        out_excl
            .active_sites
            .iter()
            .all(|site| site.operator.family() != OperatorFamily::Arithmetic)
    );
    assert_eq!(
        out_excl
            .rewritten_source
            .bytes()
            .filter(|&b| b == b'\n')
            .count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );
}

#[test]
fn all_13_operator_families_fingerprints_are_domain_separated_and_line_shift_invariant() {
    use turtles_model::{Fingerprint, OperatorFamily};
    use turtles_rewrite::OperatorRegistry;

    let code = r#"pub fn all_families(a: i32, b: i32, c: bool, mut acc: i32, opt: Option<u32>) -> i32 {
    let arith = a + b;
    let cmp = arith < 10;
    let logic = cmp && c;
    let bits = (a & 3) | 1;
    acc += bits;
    let un = !c;
    let neg = -a;
    let lit = if logic && un { true } else { false };
    let matched = match a {
        n if n > 5 => n,
        1 => 42,
        _ => 0,
    };
    let sat = (acc as u32).saturating_add(1);
    let has_opt = opt.is_some();
    if lit {
        matched + neg + (sat as i32) + i32::from(has_opt)
    } else {
        0
    }
}

pub async fn select_site(x: i32) -> i32 {
    tokio::select! {
        v = ready_fut(x) => { v + 10 }
        else => { 0 }
    }
}
"#;

    let shift_prefix = "// leading comment line 1\n\n// leading comment line 3\n\n";
    let shift_lines = shift_prefix.bytes().filter(|&b| b == b'\n').count() as u32;
    let shifted_code = format!("{shift_prefix}{code}");

    let src_base = SourceFile::from_text(
        WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        code.to_owned(),
    )
    .expect("valid base source");
    let src_shifted = SourceFile::from_text(
        WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        shifted_code,
    )
    .expect("valid shifted source");

    let cfg_all = RewriteConfig::new("demo");
    let mut next_id_base = 1u32;
    let out_base = rewrite_file(&src_base, &cfg_all, &mut next_id_base, None)
        .expect("full 13-family rewrite succeeds");
    let mut next_id_shifted = 1u32;
    let out_shifted = rewrite_file(&src_shifted, &cfg_all, &mut next_id_shifted, None)
        .expect("shifted 13-family rewrite succeeds");

    // Verify every direct operator family (12 families) emitted at least one active site.
    let emitted_families: BTreeSet<OperatorFamily> = out_base
        .active_sites
        .iter()
        .map(|s| s.operator.family())
        .collect();
    for expected_family in [
        OperatorFamily::Arithmetic,
        OperatorFamily::Comparison,
        OperatorFamily::Logical,
        OperatorFamily::Bitwise,
        OperatorFamily::CompoundAssign,
        OperatorFamily::Unary,
        OperatorFamily::BoolLiteral,
        OperatorFamily::FnValue,
        OperatorFamily::MatchArm,
        OperatorFamily::MatchArmGuard,
        OperatorFamily::ConditionNegation,
        OperatorFamily::MethodSwap,
    ] {
        assert!(
            emitted_families.contains(&expected_family),
            "expected at least one active site for {expected_family:?}; emitted={emitted_families:?}"
        );
    }

    // Verify SelectArm (13th family) descended into `tokio::select!` arm bodies, and disabling
    // SelectArm suppresses that arm site under SkipCategory::MacroInvocation.
    let select_sites_enabled: Vec<_> = out_base
        .active_sites
        .iter()
        .filter(|s| s.enclosing_item_path == "select_site" && s.operator == OperatorKind::Add)
        .collect();
    assert!(
        !select_sites_enabled.is_empty(),
        "expected SelectArm descent to emit sites inside tokio::select! arm body"
    );

    let mut without_select: BTreeSet<OperatorFamily> = OperatorFamily::ALL.into_iter().collect();
    without_select.remove(&OperatorFamily::SelectArm);
    let mut cfg_no_select = RewriteConfig::new("demo");
    cfg_no_select.registry = OperatorRegistry::default_v1().with_enabled_families(without_select);
    let mut next_id_no_select = 1u32;
    let out_no_select = rewrite_file(&src_base, &cfg_no_select, &mut next_id_no_select, None)
        .expect("rewrite without SelectArm succeeds");
    assert!(
        !out_no_select
            .active_sites
            .iter()
            .any(|s| s.enclosing_item_path == "select_site" && s.operator == OperatorKind::Add),
        "disabling SelectArm must suppress mutation inside tokio::select! arm body"
    );
    assert!(
        out_no_select.skips().macro_invocation > out_base.skips().macro_invocation,
        "disabling SelectArm must record the skipped tokio::select! macro"
    );

    // All active sites must carry pairwise distinct domain-separated BLAKE3 fingerprints.
    let unique_fps: BTreeSet<&Fingerprint> = out_base
        .active_sites
        .iter()
        .map(|s| &s.fingerprint)
        .collect();
    assert_eq!(
        unique_fps.len(),
        out_base.active_sites.len(),
        "all active sites across all 13 operator families must have distinct fingerprints"
    );

    // Line-shift invariance: prepending comments/blank lines shifts every site's line number by
    // `+shift_lines` while preserving every site fingerprint identically.
    assert_eq!(out_base.active_sites.len(), out_shifted.active_sites.len());
    for (base_site, shifted_site) in out_base
        .active_sites
        .iter()
        .zip(out_shifted.active_sites.iter())
    {
        assert_eq!(
            base_site.fingerprint, shifted_site.fingerprint,
            "fingerprint changed across line shift for {:?} ({:?} -> {:?})",
            base_site.enclosing_item_path, base_site.operator, base_site.replacement.label
        );
        assert_eq!(
            shifted_site.location.line,
            base_site.location.line + shift_lines,
            "expected shifted site line to increase by {shift_lines}"
        );
    }
}
