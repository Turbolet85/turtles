//! Live `rustc --edition 2024 -D warnings` (`#![forbid(unsafe_code)]`, `#![deny(warnings)]`)
//! integration tests proving context-driven, grammar-safe schemata parenthesization across
//! statement-start, `match`-arm-start, `select!`-arm-start left-continuations, `let ... else`
//! right-edges, outer-pruned binary chains, zero `unused_parens`, and `line!()` preservation.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use turtles_model::{MutantId, OperatorFamily, WorkspaceRelPath};
use turtles_rewrite::{
    OperatorKind, OperatorRegistry, RewriteConfig, SourceFile, plan_file_mutations, rewrite_file,
    rewrite_file_with_disabled,
};

const CHILD_TIMEOUT: Duration = Duration::from_secs(5);
const COMPILE_TIMEOUT: Duration = Duration::from_secs(30);

const RUNTIME_STUB_SRC: &str = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

pub fn active_mutant() -> u32 {
    std::env::var("TURTLES_MUTANT_ID")
        .ok()
        .and_then(|raw| raw.parse::<u32>().ok())
        .unwrap_or(0)
}

pub fn record_reach(_id: u32) {}

pub fn record_and_is_not_active(id: u32) -> bool {
    active_mutant() != id
}

pub fn should_probe_divergence() -> bool {
    false
}

pub fn record_divergence(_id: u32) {}

pub struct DivergenceUnwindGuard<const N: usize>;

impl<const N: usize> DivergenceUnwindGuard<N> {
    pub const fn new(_ids: [u32; N]) -> Self {
        Self
    }

    pub fn disarm(self) {}
}

pub struct CompareProbe<'a, L: ?Sized, R: ?Sized>(pub &'a L, pub &'a R);

pub trait PrimitiveCompareProbe {
    fn probe_ord_arm(&self, _id: u32, _orig: bool, _op: u8);
}

pub trait FallbackCompareProbe {
    fn probe_ord_arm(&self, _id: u32, _orig: bool, _op: u8);
}

impl<L: ?Sized, R: ?Sized> FallbackCompareProbe for CompareProbe<'_, L, R> {
    fn probe_ord_arm(&self, _id: u32, _orig: bool, _op: u8) {}
}
"#;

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

fn rustc_program() -> OsString {
    std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"))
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

struct StubToolchain {
    dir: TempDir,
    runtime_rlib: PathBuf,
}

impl StubToolchain {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("create integration tempdir");
        let stub_rs = dir.path().join("__turtles_runtime.rs");
        let runtime_rlib = dir.path().join("lib__turtles_runtime.rlib");
        fs::write(&stub_rs, RUNTIME_STUB_SRC).expect("write stub runtime");

        let mut cmd = Command::new(rustc_program());
        cmd.arg("--edition=2024")
            .arg("-D")
            .arg("warnings")
            .arg("--crate-type=lib")
            .arg("--crate-name=__turtles_runtime")
            .arg(&stub_rs)
            .arg("-o")
            .arg(&runtime_rlib);

        match run_bounded(cmd, dir.path(), "compile-runtime-stub", COMPILE_TIMEOUT) {
            RunOutcome::Exited { status, .. } if status.success() => {}
            other => panic!("failed to compile stub __turtles_runtime: {other:?}"),
        }

        Self { dir, runtime_rlib }
    }

    fn compile(&self, name: &str, source_code: &str) -> PathBuf {
        let src_path = self.dir.path().join(format!("{name}.rs"));
        let bin_path = self.dir.path().join(format!("{name}.bin"));
        fs::write(&src_path, source_code).expect("write rewritten test source");

        let mut cmd = Command::new(rustc_program());
        cmd.arg("--edition=2024")
            .arg("-D")
            .arg("warnings")
            .arg(&src_path)
            .arg("--extern")
            .arg(format!("__turtles_runtime={}", self.runtime_rlib.display()))
            .arg("-o")
            .arg(&bin_path);

        match run_bounded(
            cmd,
            self.dir.path(),
            &format!("compile-{name}"),
            COMPILE_TIMEOUT,
        ) {
            RunOutcome::Exited { status, stderr, .. } if status.success() => {
                assert!(
                    !stderr.contains("unused_parens"),
                    "unexpected unused_parens diagnostic for {name}:\n{stderr}"
                );
                bin_path
            }
            RunOutcome::Exited { stderr, .. } => {
                panic!(
                    "rustc --edition=2024 -D warnings failed to compile {name}:\n--- SOURCE ---\n{source_code}\n--- STDERR ---\n{stderr}"
                )
            }
            RunOutcome::TimedOut { stderr } => {
                panic!("rustc timed out compiling {name}: {stderr}")
            }
        }
    }

    fn run_ok(&self, bin_path: &Path, mutant_id: u32, tag: &str) -> String {
        let mut cmd = Command::new(bin_path);
        cmd.env("TURTLES_MUTANT_ID", mutant_id.to_string());
        match run_bounded(cmd, self.dir.path(), tag, CHILD_TIMEOUT) {
            RunOutcome::Exited { status, stdout, .. } if status.success() => stdout,
            other => panic!("expected successful exit for mutant {mutant_id}: {other:?}"),
        }
    }
}

fn expr_families_cfg(pkg: &str) -> RewriteConfig {
    let mut cfg = RewriteConfig::new(pkg);
    cfg.registry = OperatorRegistry::default_v1().with_enabled_families(
        [
            OperatorFamily::Arithmetic,
            OperatorFamily::Comparison,
            OperatorFamily::Logical,
            OperatorFamily::Unary,
            OperatorFamily::BoolLiteral,
            OperatorFamily::MethodSwap,
            OperatorFamily::SelectArm,
        ]
        .into_iter()
        .collect(),
    );
    cfg
}

#[test]
fn method_swap_left_continuations_in_block_stmt_match_and_select_compile_and_mutate() {
    let tc = StubToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

mod tokio {
    #[macro_export]
    macro_rules! __turtles_prec_select {
        ($p:pat = $f:expr => $b:expr, else => $e:expr $(,)?) => {{
            let $p = $f;
            let _ = || $e;
            $b
        }};
    }
    pub use __turtles_prec_select as select;
}

fn tail_min_cast(a: u32, b: u32) -> usize {
    a.min(b) as usize
}

fn tail_sat_add_cast(a: u32, b: u32) -> u64 {
    a.saturating_add(b) as u64
}

fn tail_max_plus_one(a: u32, b: u32) -> u32 {
    a.max(b) + 1
}

fn tail_min_range(a: u32, b: u32) -> usize {
    let r = {
        a.min(b)..10
    };
    r.len()
}

fn stmt_with_semicolon(a: u32, b: u32) -> usize {
    a.min(b) as usize;
    a.saturating_add(b) as u64;
    a.min(b) as usize
}

fn match_arm_continuations(tag: u8, a: u32, b: u32) -> usize {
    match tag {
        0 => a.min(b) as usize,
        1 => a.saturating_add(b) as u64 as usize,
        2 => a.max(b) as usize + 1,
        3 => {
            let r = match tag {
                3 => a.min(b)..10,
                _ => 0..1,
            };
            r.len()
        }
        _ => 0,
    }
}

fn select_arm_continuations(a: u32, b: u32) -> (usize, u32) {
    let first = tokio::select! {
        v = a => v.min(b) as usize,
        else => a.max(b) as usize,
    };
    let second = tokio::select! {
        v = a => v.max(b) + 1,
        else => a.min(b) + 2,
    };
    (first, second)
}

fn main() {
    let out = (
        tail_min_cast(3, 7),
        tail_sat_add_cast(10, 4),
        tail_max_plus_one(3, 7),
        tail_min_range(3, 7),
        stmt_with_semicolon(3, 7),
        match_arm_continuations(0, 3, 7),
        match_arm_continuations(1, 10, 4),
        match_arm_continuations(2, 3, 7),
        match_arm_continuations(3, 3, 7),
        select_arm_continuations(3, 7),
    );
    println!("{out:?}");
}
"#;

    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let cfg = expr_families_cfg("method_prec");
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    assert!(
        out.active_sites
            .iter()
            .any(|s| s.operator == OperatorKind::MethodMin)
    );
    assert!(
        out.active_sites
            .iter()
            .any(|s| s.operator == OperatorKind::SaturatingAdd)
    );

    let bin = tc.compile("method_prec", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "method_prec_base");
    assert_eq!(baseline.trim(), "(3, 14, 8, 7, 3, 3, 14, 8, 7, (3, 8))");

    // Mutate `tail_min_cast` (`min -> max`): first element flips from 3 to 7.
    let tail_min_id = out
        .active_sites
        .iter()
        .find(|s| s.enclosing_item_path == "tail_min_cast" && s.operator == OperatorKind::MethodMin)
        .expect("tail_min_cast min site")
        .id
        .get();
    let mutated_tail = tc.run_ok(&bin, tail_min_id, "method_prec_tail_min");
    assert_eq!(mutated_tail.trim(), "(7, 14, 8, 7, 3, 3, 14, 8, 7, (3, 8))");

    // Mutate `select_arm_continuations` (`min -> max`): select tuple flips from (3, 8) to (7, 8).
    let select_min_id = out
        .active_sites
        .iter()
        .find(|s| {
            s.enclosing_item_path == "select_arm_continuations"
                && s.operator == OperatorKind::MethodMin
        })
        .expect("select_arm_continuations min site")
        .id
        .get();
    let mutated_select = tc.run_ok(&bin, select_min_id, "method_prec_select_min");
    assert_eq!(
        mutated_select.trim(),
        "(3, 14, 8, 7, 3, 3, 14, 8, 7, (7, 8))"
    );
}

#[test]
fn binary_unary_bool_index_call_range_assign_and_outer_pruned_chains_compile_and_mutate() {
    let tc = StubToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

#[derive(Copy, Clone)]
struct Pair([i32; 2]);

impl Pair {
    fn min(self, other: Self) -> [i32; 2] {
        [self.0[0], other.0[0]]
    }

    fn max(self, other: Self) -> [i32; 2] {
        [other.0[1], self.0[1]]
    }
}

#[derive(Copy, Clone)]
struct FnBox(fn(i32) -> i32);

impl FnBox {
    fn saturating_add(self, _other: Self) -> fn(i32) -> i32 {
        self.0
    }

    fn saturating_sub(self, other: Self) -> fn(i32) -> i32 {
        other.0
    }
}

fn add_ten(x: i32) -> i32 {
    x + 10
}

fn add_twenty(x: i32) -> i32 {
    x + 20
}

struct SlotBox<'a>(&'a mut [i32; 2]);

impl<'a> SlotBox<'a> {
    fn min(self, _other: Self) -> &'a mut [i32; 2] {
        self.0
    }

    fn max(self, other: Self) -> &'a mut [i32; 2] {
        other.0
    }
}

fn unary_and_bool_casts(flag: bool, x: i32) -> (u8, isize, u8) {
    let a = {
        !flag as u8
    };
    let b = {
        -x as isize
    };
    let c = {
        true as u8
    };
    (a, b, c)
}

fn binary_and_range_continuations(a: i32, b: i32, c: i32, p: bool, q: bool) -> (i32, bool, bool, bool, usize, usize) {
    let sum = {
        a + b + c
    };
    let eq_and = {
        a == b && p
    };
    let lt_or = {
        a < b || q
    };
    let logic = {
        p && q || true
    };
    let r1 = {
        a + b..c
    };
    let r2 = {
        a + b..=c
    };
    (sum, eq_and, lt_or, logic, r1.len(), r2.count())
}

fn index_call_and_assign_lhs(p1: Pair, p2: Pair, f1: FnBox, f2: FnBox) -> (i32, i32, [i32; 2], [i32; 2]) {
    let indexed = {
        p1.min(p2)[0]
    };
    let called = {
        f1.saturating_add(f2)(5)
    };
    let mut left_arr = [1, 2];
    let mut right_arr = [3, 4];
    {
        SlotBox(&mut left_arr).min(SlotBox(&mut right_arr))[0] = 99;
    }
    (indexed, called, left_arr, right_arr)
}

fn match_arm_binary_unary_bool(tag: u8, flag: bool, x: i32, p1: Pair, p2: Pair) -> isize {
    match tag {
        0 => !flag as isize,
        1 => -x as isize,
        2 => true as isize,
        3 => p1.min(p2)[1] as isize,
        _ => 0,
    }
}

fn main() {
    let p1 = Pair([10, 20]);
    let p2 = Pair([30, 40]);
    let f1 = FnBox(add_ten);
    let f2 = FnBox(add_twenty);
    let out = (
        unary_and_bool_casts(false, 5),
        binary_and_range_continuations(2, 3, 9, true, false),
        index_call_and_assign_lhs(p1, p2, f1, f2),
        match_arm_binary_unary_bool(0, false, 5, p1, p2),
        match_arm_binary_unary_bool(1, false, 5, p1, p2),
        match_arm_binary_unary_bool(2, false, 5, p1, p2),
        match_arm_binary_unary_bool(3, false, 5, p1, p2),
    );
    println!("{out:?}");
}
"#;

    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let cfg = expr_families_cfg("expr_prec");
    let mut next_id = 1;
    let plan = plan_file_mutations(&source, &cfg, &mut next_id).unwrap();

    // 1. Full rewrite compiles cleanly with zero warnings and executes baseline.
    let full = rewrite_file_with_disabled(&source, &plan, &BTreeSet::new()).unwrap();
    let full_bin = tc.compile("expr_prec_full", &full.rewritten_source);
    let base_out = tc.run_ok(&full_bin, 0, "expr_prec_base");
    assert_eq!(
        base_out.trim(),
        "((1, -5, 1), (14, false, true, true, 4, 5), (10, 15, [99, 2], [3, 4]), 1, -5, 1, 30)"
    );

    // 2. Disable the outer `+` of `a + b + c` while keeping the inner `a + b` active:
    //    inner `({ ... }) + c` MUST remain parenthesized and compile cleanly under `-D warnings`.
    let outer_add_ids: BTreeSet<MutantId> = plan
        .sites()
        .iter()
        .filter(|s| {
            s.enclosing_item_path == "binary_and_range_continuations"
                && s.operator == OperatorKind::Add
                && s.normalized_ast_context.contains("+ c")
        })
        .map(|s| s.id)
        .collect();
    assert!(
        !outer_add_ids.is_empty(),
        "expected outer `a + b + c` sites"
    );
    let pruned = rewrite_file_with_disabled(&source, &plan, &outer_add_ids).unwrap();
    assert!(
        pruned.rewritten_source.contains("}) + c"),
        "inner `a + b` must stay parenthesized before `+ c` when outer `+` is pruned"
    );
    let pruned_bin = tc.compile("expr_prec_pruned", &pruned.rewritten_source);
    let pruned_base = tc.run_ok(&pruned_bin, 0, "expr_prec_pruned_base");
    assert_eq!(pruned_base.trim(), base_out.trim());

    // Mutate inner `a + b` (`+` -> `-`) inside the outer-pruned chain: sum flips from 14 to (2-3)+9 = 8.
    let inner_sub_id = pruned
        .active_sites
        .iter()
        .find(|s| {
            s.enclosing_item_path == "binary_and_range_continuations"
                && s.operator == OperatorKind::Add
                && s.normalized_ast_context == "a + b"
                && s.replacement.label.as_ref() == "-"
        })
        .expect("inner `a + b` `-` mutant")
        .id
        .get();
    let pruned_mut = tc.run_ok(&pruned_bin, inner_sub_id, "expr_prec_pruned_mut");
    assert_eq!(
        pruned_mut.trim(),
        "((1, -5, 1), (8, false, true, true, 4, 5), (10, 15, [99, 2], [3, 4]), 1, -5, 1, 30)"
    );
}

#[test]
fn let_else_right_edge_contexts_compile_and_mutate_including_when_outer_op_is_pruned() {
    let tc = StubToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

fn let_else_checked_add(a: u32, b: u32) -> u32 {
    let Some(v) = a.checked_add(b) else {
        return 0;
    };
    v
}

fn let_else_unary_not(flag: bool) -> u32 {
    let true = !flag else {
        return 0;
    };
    1
}

fn let_else_reference(opt: Option<i32>) -> u32 {
    let &true = &opt.is_some() else {
        return 0;
    };
    1
}

fn let_else_binary_rhs(a: u32, b: u32) -> u32 {
    let 3 = 0 + a.min(b) else {
        return 0;
    };
    1
}

fn let_else_range_end(a: u32, b: u32) -> u32 {
    let std::ops::Range { start: 0, end } = 0..a.min(b) else {
        return 0;
    };
    end
}

fn main() {
    let out = (
        let_else_checked_add(10, 4),
        let_else_unary_not(false),
        let_else_reference(Some(1)),
        let_else_binary_rhs(3, 7),
        let_else_range_end(3, 7),
    );
    println!("{out:?}");
}
"#;

    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let cfg = expr_families_cfg("let_else_prec");
    let mut next_id = 1;
    let plan = plan_file_mutations(&source, &cfg, &mut next_id).unwrap();

    // 1. Full rewrite compiles cleanly under Rust 2024 `-D warnings`.
    let full = rewrite_file_with_disabled(&source, &plan, &BTreeSet::new()).unwrap();
    let full_bin = tc.compile("let_else_full", &full.rewritten_source);
    let base_out = tc.run_ok(&full_bin, 0, "let_else_base");
    assert_eq!(base_out.trim(), "(14, 1, 1, 1, 3)");

    // Mutate `checked_add -> checked_sub`: 10 - 4 = 6.
    let checked_add_id = full
        .active_sites
        .iter()
        .find(|s| {
            s.enclosing_item_path == "let_else_checked_add"
                && s.operator == OperatorKind::CheckedAdd
        })
        .expect("checked_add site")
        .id
        .get();
    let mut_checked = tc.run_ok(&full_bin, checked_add_id, "let_else_checked_sub");
    assert_eq!(mut_checked.trim(), "(6, 1, 1, 1, 3)");

    // 2. Prune outer `+` in `let 3 = 0 + a.min(b) else ...` so inner `a.min(b)` is directly
    //    adjacent to `else` as `0 + ({ ... }) else`: must still compile cleanly!
    let outer_plus_ids: BTreeSet<MutantId> = plan
        .sites()
        .iter()
        .filter(|s| {
            s.enclosing_item_path == "let_else_binary_rhs" && s.operator == OperatorKind::Add
        })
        .map(|s| s.id)
        .collect();
    assert!(!outer_plus_ids.is_empty());
    let pruned = rewrite_file_with_disabled(&source, &plan, &outer_plus_ids).unwrap();
    assert!(
        pruned.rewritten_source.contains("}) else"),
        "right-edge inner `a.min(b)` must remain parenthesized before `else`"
    );
    let pruned_bin = tc.compile("let_else_pruned", &pruned.rewritten_source);
    let pruned_base = tc.run_ok(&pruned_bin, 0, "let_else_pruned_base");
    assert_eq!(pruned_base.trim(), "(14, 1, 1, 1, 3)");

    // Mutate `a.min(b) -> a.max(b)` in `let_else_binary_rhs`: `0 + 7 != 3`, triggers `else { return 0; }`.
    let rhs_min_id = pruned
        .active_sites
        .iter()
        .find(|s| {
            s.enclosing_item_path == "let_else_binary_rhs" && s.operator == OperatorKind::MethodMin
        })
        .expect("let_else_binary_rhs min site")
        .id
        .get();
    let pruned_mut = tc.run_ok(&pruned_bin, rhs_min_id, "let_else_pruned_mut");
    assert_eq!(pruned_mut.trim(), "(14, 1, 1, 0, 3)");
}

#[test]
fn negative_unused_parens_and_multiline_line_numbers_compile_cleanly() {
    let tc = StubToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

fn non_parenthesized_contexts(a: i32, b: i32, opt: Option<i32>) -> (usize, i32, usize, usize) {
    let y = a.min(b) as usize;
    let abs_val = a.min(b).abs();
    let user_paren_let = (a.min(b)) as usize;
    let early = if opt.is_some() {
        helper_return(a, b)
    } else {
        0
    };
    (y, abs_val, user_paren_let, early)
}

fn helper_return(a: i32, b: i32) -> usize {
    return a.min(b) as usize;
}

fn user_paren_tail(a: u32, b: u32) -> usize {
    (a.min(b)) as usize
}

fn multiline_locations(a: u32, b: u32) -> (u32, usize, u32, u32) {
    let line_before = line!();
    let casted = {
        a
            .min(
                b
            ) as usize
    };
    let line_mid = line!();
    let Some(added) = a
        .checked_add(
            b
        ) else {
        return (line_before, casted, line_mid, 0);
    };
    let line_after = line!();
    (line_before, casted, line_mid + added, line_after)
}

fn main() {
    let out = (
        non_parenthesized_contexts(3, 7, Some(1)),
        user_paren_tail(3, 7),
        multiline_locations(3, 7),
    );
    println!("{out:?}");
}
"#;

    let orig_before = code
        .lines()
        .position(|l| l.contains("let line_before = line!();"))
        .unwrap() as u32
        + 1;
    let orig_mid = code
        .lines()
        .position(|l| l.contains("let line_mid = line!();"))
        .unwrap() as u32
        + 1;
    let orig_after = code
        .lines()
        .position(|l| l.contains("let line_after = line!();"))
        .unwrap() as u32
        + 1;

    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let cfg = expr_families_cfg("no_unused_parens");
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count(),
        "rewritten multiline expressions must preserve exact newline count"
    );
    assert!(
        !out.rewritten_source.contains("(({"),
        "user-parenthesized expressions must not be double-wrapped"
    );
    assert!(
        !out.rewritten_source.contains("}))"),
        "user-parenthesized expressions must not have double closing parens"
    );

    let bin = tc.compile("no_unused_parens", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "no_unused_parens_base");
    let expected = format!(
        "((3, 3, 3, 3), 3, ({orig_before}, 3, {}, {orig_after}))",
        orig_mid + 10
    );
    assert_eq!(baseline.trim(), expected);
}
