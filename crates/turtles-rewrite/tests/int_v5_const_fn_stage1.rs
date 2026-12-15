//! Real `rustc --edition 2024 -D warnings` integration tests for Stage-1 tentative
//! `const` stripping (`v5-05`), selective restoration, strictly MSRV-1.89
//! compile-time-evaluable `FnValue` synthesis (`v5-07`), and non-function
//! `const_context` skip accounting.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use turtles_model::{MutantId, StrippedConstFnKey, WorkspaceRelPath};
use turtles_rewrite::{
    OperatorKind, RewriteConfig, SourceFile, plan_file_mutations, rewrite_file,
    rewrite_file_with_disabled_and_restored,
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

    fn compile_bin(&self, name: &str, source_code: &str) -> PathBuf {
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

    fn compile_lib(&self, name: &str, source_code: &str) {
        let src_path = self.dir.path().join(format!("{name}.rs"));
        let rlib_path = self.dir.path().join(format!("lib{name}.rlib"));
        fs::write(&src_path, source_code).expect("write lib source");

        let mut cmd = Command::new("rustc");
        cmd.arg("--edition=2024")
            .arg("-D")
            .arg("warnings")
            .arg("--crate-type=lib")
            .arg(&src_path)
            .arg("-o")
            .arg(&rlib_path);

        match run_bounded(
            cmd,
            self.dir.path(),
            &format!("compile-lib-{name}"),
            Duration::from_secs(30),
        ) {
            RunOutcome::Exited { status, .. } if status.success() => {}
            RunOutcome::Exited { stderr, .. } => {
                panic!(
                    "rustc -D warnings failed to compile lib {name}:\n--- SOURCE ---\n{source_code}\n--- STDERR ---\n{stderr}"
                )
            }
            RunOutcome::TimedOut { stderr } => {
                panic!("rustc timed out compiling lib {name}: {stderr}")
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
fn stage1_const_stripping_compiles_all_safe_forms_preserves_lines_and_restores_selectively() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

pub mod math {
    pub const fn pub_add(a: i32, b: i32) -> i32 {
        a + b
    }

    pub(crate) const fn crate_sub(a: i32, b: i32) -> i32 {
        a - b
    }

    pub struct Boxed<T>(pub T);

    impl<T: Copy> Boxed<T> {
        pub const fn get_raw(self) -> T {
            self.0
        }
    }

    impl Boxed<i32> {
        pub const fn assoc_mul(a: i32, b: i32) -> i32 {
            a * b
        }

        pub const fn method_inc(&self, d: i32) -> i32 {
            self.0 + d
        }
    }
}

const fn outer_nested(x: i32) -> i32 {
    const fn inner_add(v: i32) -> i32 {
        v + 2
    }
    inner_add(x) + 1
}

fn main() {
    let l1 = line!();
    let b = math::Boxed(10);
    let r = (
        math::pub_add(3, 4),
        math::crate_sub(9, 2),
        math::Boxed::assoc_mul(3, 5),
        b.method_inc(6),
        b.get_raw(),
        outer_nested(4),
        line!() - l1,
    );
    println!("{r:?}");
}
"#;

    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let cfg = RewriteConfig::new("stage1_safe");
    let mut next_id = 1;
    let plan = plan_file_mutations(&source, &cfg, &mut next_id).unwrap();
    let out =
        rewrite_file_with_disabled_and_restored(&source, &plan, &BTreeSet::new(), &BTreeSet::new())
            .unwrap();

    // Exact newline preservation (zero shifted line!() positions).
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );
    assert_eq!(out.skip_breakdown().const_fns, 0);

    // Zero-mutant generic `Boxed<T>::get_raw` must keep its `const` token intact!
    assert!(
        out.rewritten_source
            .contains("pub const fn get_raw(self) -> T"),
        "zero-mutant const fn must not be stripped:\n{}",
        out.rewritten_source
    );

    // Every mutable const fn has its 5-byte `const` replaced with 5 ASCII spaces.
    assert!(out.rewritten_source.contains("pub       fn pub_add"));
    assert!(
        out.rewritten_source
            .contains("pub(crate)       fn crate_sub")
    );
    assert!(out.rewritten_source.contains("pub       fn assoc_mul"));
    assert!(out.rewritten_source.contains("pub       fn method_inc"));
    assert!(out.rewritten_source.contains("      fn outer_nested"));
    assert!(out.rewritten_source.contains("      fn inner_add"));

    let paths: BTreeSet<(&str, bool)> = out
        .stripped_const_fns
        .iter()
        .map(|c| (c.canonical_path.as_str(), c.is_associated))
        .collect();
    assert_eq!(
        paths,
        BTreeSet::from([
            ("math::pub_add", false),
            ("math::crate_sub", false),
            ("math::Boxed::assoc_mul", true),
            ("math::Boxed::method_inc", true),
            ("outer_nested", false),
            ("inner_add", false),
        ])
    );

    // Compile rewritten source with real rustc 2024 under #![forbid(unsafe_code)] #![deny(warnings)].
    let bin = tc.compile_bin("stage1_safe", &out.rewritten_source);
    let expected_delta = (code
        .lines()
        .position(|l| l.contains("line!() - l1"))
        .unwrap()
        - code
            .lines()
            .position(|l| l.contains("let l1 = line!();"))
            .unwrap()) as u32;
    assert_eq!(
        tc.run_ok(&bin, 0, "stage1_safe_base").trim(),
        format!("(7, 7, 15, 16, 10, 7, {expected_delta})")
    );

    // Verify a mutant inside `math::pub_add` actually flips output at runtime!
    let pub_add_sub = out
        .active_sites
        .iter()
        .find(|s| s.enclosing_item_path == "math::pub_add" && s.replacement.label == "-")
        .expect("pub_add + -> - mutant");
    assert_eq!(
        tc.run_ok(&bin, pub_add_sub.id.get(), "stage1_safe_pub_add_sub")
            .trim(),
        format!("(-1, 7, 15, 16, 10, 7, {expected_delta})")
    );

    // Selective restoration: restore ONLY `outer_nested` (which also encloses `inner_add` mutants!).
    let outer_ctx = out
        .stripped_const_fns
        .iter()
        .find(|c| c.fn_name == "outer_nested")
        .expect("outer_nested stripped context");
    let inner_ctx = out
        .stripped_const_fns
        .iter()
        .find(|c| c.fn_name == "inner_add")
        .expect("inner_add stripped context");
    for id in &inner_ctx.mutant_ids {
        assert!(
            outer_ctx.mutant_ids.contains(id),
            "enclosing const fn must own nested const fn mutant IDs"
        );
    }

    let disabled_outer: BTreeSet<MutantId> = outer_ctx.mutant_ids.iter().copied().collect();
    let restored_outer: BTreeSet<StrippedConstFnKey> =
        [outer_ctx.key.clone()].into_iter().collect();
    let restored_out =
        rewrite_file_with_disabled_and_restored(&source, &plan, &disabled_outer, &restored_outer)
            .unwrap();
    assert!(
        restored_out
            .rewritten_source
            .contains("const fn outer_nested")
    );
    assert!(
        restored_out.rewritten_source.contains("const fn inner_add"),
        "restoring outer const fn must also keep inner const fn intact because inner mutants are disabled"
    );
    assert!(
        restored_out
            .rewritten_source
            .contains("pub       fn pub_add"),
        "unrelated const fn must stay stripped"
    );
    assert!(
        !restored_out
            .stripped_const_fns
            .iter()
            .any(|c| c.fn_name == "outer_nested" || c.fn_name == "inner_add")
    );
    let restored_bin = tc.compile_bin("stage1_restored_outer", &restored_out.rewritten_source);
    assert_eq!(
        tc.run_ok(&restored_bin, 0, "stage1_restored_base").trim(),
        format!("(7, 7, 15, 16, 10, 7, {expected_delta})")
    );

    // Full pruning collapses back byte-for-byte to original source.
    let all_ids: BTreeSet<MutantId> = plan.sites().iter().map(|s| s.id).collect();
    let full_pruned =
        rewrite_file_with_disabled_and_restored(&source, &plan, &all_ids, &BTreeSet::new())
            .unwrap();
    assert_eq!(full_pruned.rewritten_source, code);
    assert!(full_pruned.stripped_const_fns.is_empty());
}

#[test]
fn stage1_strips_const_unsafe_and_const_extern_c_under_allow_unsafe() {
    let tc = TestToolchain::new();
    let code = r#"#![deny(warnings)]

pub const unsafe fn const_unsafe_add(a: i32, b: i32) -> i32 {
    a + b
}

pub const extern "C" fn const_extern_add(a: i32, b: i32) -> i32 {
    a + b
}

fn main() {
    let u = unsafe { const_unsafe_add(4, 5) };
    let e = const_extern_add(6, 7);
    println!("{u}|{e}");
}
"#;
    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();

    // Default (`allow_unsafe = false`): `const_unsafe_add` skipped as Unsafe; `const_extern_add` stripped and mutated.
    let mut id_def = 1;
    let def_out = rewrite_file(
        &source,
        &RewriteConfig::new("unsafe_ext"),
        &mut id_def,
        None,
    )
    .unwrap();
    assert_eq!(def_out.skip_breakdown().const_fns, 0);
    assert_eq!(def_out.skip_breakdown().unsafe_sites, 2);
    assert_eq!(def_out.stripped_const_fns.len(), 1);
    assert_eq!(def_out.stripped_const_fns[0].fn_name, "const_extern_add");
    assert!(
        def_out
            .rewritten_source
            .contains("pub       extern \"C\" fn const_extern_add")
    );

    // Opt-in (`allow_unsafe = true`): both `const_unsafe_add` and `const_extern_add` stripped and mutated.
    let mut id_opt = 1;
    let opt_out = rewrite_file(
        &source,
        &RewriteConfig::new("unsafe_ext").with_allow_unsafe(true),
        &mut id_opt,
        None,
    )
    .unwrap();
    assert_eq!(opt_out.skip_breakdown().const_fns, 0);
    assert_eq!(opt_out.skip_breakdown().unsafe_sites, 0);
    assert_eq!(opt_out.stripped_const_fns.len(), 2);
    assert!(
        opt_out
            .rewritten_source
            .contains("pub       unsafe fn const_unsafe_add")
    );
    assert!(
        opt_out
            .rewritten_source
            .contains("pub       extern \"C\" fn const_extern_add")
    );

    let bin = tc.compile_bin("stage1_unsafe_extern", &opt_out.rewritten_source);
    assert_eq!(tc.run_ok(&bin, 0, "unsafe_ext_base").trim(), "9|13");
}

#[test]
fn const_fn_value_synthesis_emits_only_const_evaluable_expressions_compiling_in_const_eval() {
    let tc = TestToolchain::new();
    let code = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

pub struct Custom(pub i32);

pub const fn f_unit(x: i32) { let _ = x; }
pub const fn f_bool(x: bool) -> bool { !x }
pub const fn f_i32(x: i32) -> i32 { x + 1 }
pub const fn f_u32(x: u32) -> u32 { x + 1 }
pub const fn f_f64(x: f64) -> f64 { x + 1.0 }
pub const fn f_str(flag: bool) -> &'static str { if flag { "a" } else { "b" } }
pub const fn f_string(s: String) -> String { s }
pub const fn f_vec(v: Vec<u8>) -> Vec<u8> { v }
pub const fn f_btreemap(m: BTreeMap<i32, i32>) -> BTreeMap<i32, i32> { m }
pub const fn f_btreeset(s: BTreeSet<i32>) -> BTreeSet<i32> { s }
pub const fn f_cow_str(s: Cow<'static, str>) -> Cow<'static, str> { s }
pub const fn f_cow_slice(s: Cow<'static, [u8]>) -> Cow<'static, [u8]> { s }
pub const fn f_opt_i32(x: i32) -> Option<i32> { Some(x + 1) }
pub const fn f_opt_custom(v: Option<Custom>) -> Option<Custom> { v }
pub const fn f_res_tuple(b: bool, n: u8) -> Result<(bool, u8), ()> { Ok((!b, n + 1)) }
pub const fn f_hashmap(m: HashMap<i32, i32>) -> HashMap<i32, i32> { m }
pub const fn f_hashset(s: HashSet<i32>) -> HashSet<i32> { s }
pub const fn f_pathbuf(p: PathBuf) -> PathBuf { p }
pub const fn f_osstring(s: OsString) -> OsString { s }
pub const fn f_cow_path(p: Cow<'static, Path>) -> Cow<'static, Path> { p }
pub const fn f_cow_osstr(s: Cow<'static, OsStr>) -> Cow<'static, OsStr> { s }
pub const fn f_custom(c: Custom) -> Custom { c }
pub const fn f_tuple_custom(x: i32, c: Custom) -> (i32, Custom) { (x, c) }
"#;

    let source = SourceFile::from_text(rel("src/lib.rs"), code.to_owned()).unwrap();
    let mut next_id = 1;
    let plan =
        plan_file_mutations(&source, &RewriteConfig::new("const_fn_val"), &mut next_id).unwrap();

    let fn_sites: Vec<(&str, &str)> = plan
        .sites()
        .iter()
        .filter(|s| s.operator == OperatorKind::FnValue)
        .map(|s| (s.enclosing_item_path.as_str(), s.replacement.label.as_ref()))
        .collect();

    for forbidden_fn in [
        "f_hashmap",
        "f_hashset",
        "f_pathbuf",
        "f_osstring",
        "f_cow_path",
        "f_cow_osstr",
        "f_custom",
        "f_tuple_custom",
    ] {
        assert!(
            !fn_sites.iter().any(|(path, _)| *path == forbidden_fn),
            "forbidden non-const-safe return type `{forbidden_fn}` emitted FnValue candidate: {fn_sites:?}"
        );
    }

    for (_, label) in &fn_sites {
        for forbidden_tok in [
            "Default::default()",
            "String::from",
            "::std::vec![",
            "HashMap::new",
            "HashSet::new",
            "PathBuf::",
            "OsString::",
            "Cow::Owned",
            "Path::new",
            "OsStr::new",
        ] {
            assert!(
                !label.contains(forbidden_tok),
                "const fn FnValue emitted forbidden token `{forbidden_tok}` in `{label}`"
            );
        }
    }

    // Build a real Rust library verifying EVERY synthesized FnValue expression compiles
    // inside a genuine `const fn` evaluated at compile time under `#![forbid(unsafe_code)] #![deny(warnings)]`.
    let ret_ty_map: &[(&str, &str)] = &[
        ("f_unit", "()"),
        ("f_bool", "bool"),
        ("f_i32", "i32"),
        ("f_u32", "u32"),
        ("f_f64", "f64"),
        ("f_str", "&'static str"),
        ("f_string", "String"),
        ("f_vec", "Vec<u8>"),
        ("f_btreemap", "std::collections::BTreeMap<i32, i32>"),
        ("f_btreeset", "std::collections::BTreeSet<i32>"),
        ("f_cow_str", "std::borrow::Cow<'static, str>"),
        ("f_cow_slice", "std::borrow::Cow<'static, [u8]>"),
        ("f_opt_i32", "Option<i32>"),
        ("f_opt_custom", "Option<Custom>"),
        ("f_res_tuple", "Result<(bool, u8), ()>"),
    ];
    let mut const_eval_harness = String::from(
        "#![forbid(unsafe_code)]\n#![deny(warnings)]\n#[allow(dead_code)]\npub struct Custom(pub i32);\n",
    );
    let mut checked = 0usize;
    for (idx, (fn_path, expr)) in fn_sites.iter().enumerate() {
        let Some((_, ret_ty)) = ret_ty_map.iter().find(|(name, _)| name == fn_path) else {
            panic!("unexpected const fn path in FnValue sites: {fn_path}");
        };
        const_eval_harness.push_str(&format!(
            "pub const fn check_{idx}() -> {ret_ty} {{ {expr} }}\npub const EVAL_{idx}: {ret_ty} = check_{idx}();\n"
        ));
        checked += 1;
    }
    assert!(
        checked >= 20,
        "expected >= 20 const-safe FnValue candidates, got {checked}"
    );
    tc.compile_lib("const_eval_fn_value_verify", &const_eval_harness);
}

#[test]
fn non_function_const_context_skip_accounting_excludes_const_fn() {
    let code = r#"pub const C: i32 = 1 + 2;
pub static S: i32 = 3 * 4;
#[repr(i32)]
pub enum E { A = 1 + 1 }
pub struct Holder<const N: usize = { 1 + 1 }>([u8; N]);

pub const fn add_const(a: i32, b: i32) -> i32 {
    a + b
}

pub fn runtime_with_const_contexts() -> i32 {
    let a = const { 1 + 2 };
    let b: [u8; 1 + 1] = [0u8; 1 + 1];
    let _h: Holder<{ 1 + 1 }> = Holder([0; 2]);
    C + S + (E::A as i32) + add_const(a, b.len() as i32)
}
"#;
    let source = SourceFile::from_text(rel("src/lib.rs"), code.to_owned()).unwrap();
    let mut next_id = 1;
    let out = rewrite_file(
        &source,
        &RewriteConfig::new("skip_acct"),
        &mut next_id,
        None,
    )
    .unwrap();

    assert_eq!(out.skip_breakdown().const_fns, 0);
    assert_eq!(out.skip_breakdown().const_items, 5);
    assert_eq!(out.skip_breakdown().static_items, 1);
    assert_eq!(out.skips().const_context, 6);
    assert_eq!(out.skips().array_length, 2);
    assert_eq!(out.stripped_const_fns.len(), 1);
    assert_eq!(out.stripped_const_fns[0].fn_name, "add_const");
}
