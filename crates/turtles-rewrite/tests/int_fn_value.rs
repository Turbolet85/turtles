//! Live `rustc --edition 2024 -D warnings` (`#![deny(warnings)]`, `#![forbid(unsafe_code)]`)
//! integration tests for core `FnValue` body replacement, single-line early-return prologues,
//! disjoint attribution spans, anti-noise/safety skips, and OTel `ManualReader` skip labels.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{ManualReader, SdkMeterProvider};
use tempfile::TempDir;
use turtles_model::{
    MutantId, MutantSpanKind, OperatorFamily, SkipCategory, SkipMetricCategory, WorkspaceRelPath,
};
use turtles_rewrite::{
    MAX_FN_VALUE_CANDIDATES_PER_FN, MAX_FN_VALUE_TYPE_DEPTH, OperatorKind, RewriteConfig,
    RewriteMetrics, SourceFile, rewrite_file, rewrite_file_with_disabled,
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

#[derive(Debug, Clone)]
struct SharedTestReader(Arc<ManualReader>);

impl MetricReader for SharedTestReader {
    fn register_pipeline(&self, pipeline: std::sync::Weak<opentelemetry_sdk::metrics::Pipeline>) {
        self.0.register_pipeline(pipeline);
    }

    fn collect(&self, rm: &mut ResourceMetrics) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0.collect(rm)
    }

    fn force_flush(&self) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0.shutdown_with_timeout(timeout)
    }

    fn temporality(
        &self,
        kind: opentelemetry_sdk::metrics::InstrumentKind,
    ) -> opentelemetry_sdk::metrics::Temporality {
        self.0.temporality(kind)
    }
}

fn collect_skip_counter_labels(reader: &SharedTestReader) -> BTreeMap<String, u64> {
    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).expect("collect metrics");
    let mut counts = BTreeMap::new();
    for sm in rm.scope_metrics() {
        for metric in sm.metrics() {
            if metric.name() == "turtles.rewrite.skips_total"
                && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
            {
                for dp in sum.data_points() {
                    let label = dp
                        .attributes()
                        .find(|kv| kv.key.as_str() == "category")
                        .expect("closed category attribute")
                        .value
                        .as_str()
                        .into_owned();
                    *counts.entry(label).or_insert(0) += dp.value();
                }
            }
        }
    }
    counts
}

#[test]
fn fn_value_core_types_methods_traits_and_async_compile_and_execute_live() {
    let tc = TestToolchain::new();
    let code = r#"#![deny(warnings)]
#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

fn poll_ready<F: Future>(fut: F) -> F::Output
where
    F::Output: Default,
{
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let pinned = pin!(fut);
    match pinned.poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected immediately ready future"),
    }
}

pub fn bump_unit(slot: &mut i32) {
    *slot += 10;
}
pub fn explicit_unit(slot: &mut i32) -> () {
    *slot += 20;
}
pub fn invert_bool(v: bool) -> bool {
    !v
}
pub fn ret_i8(x: i8) -> i8 { x + 2 }
pub fn ret_i16(x: i16) -> i16 { x + 2 }
pub fn ret_i32(x: i32) -> i32 { x + 2 }
pub fn ret_i64(x: i64) -> i64 { x + 2 }
pub fn ret_i128(x: i128) -> i128 { x + 2 }
pub fn ret_isize(x: isize) -> isize { x + 2 }
pub fn ret_u8(x: u8) -> u8 { x + 2 }
pub fn ret_u16(x: u16) -> u16 { x + 2 }
pub fn ret_u32(x: u32) -> u32 { x + 2 }
pub fn ret_u64(x: u64) -> u64 { x + 2 }
pub fn ret_u128(x: u128) -> u128 { x + 2 }
pub fn ret_usize(x: usize) -> usize { x + 2 }
pub fn ret_f32(x: f32) -> f32 { x + 2.5 }
pub fn ret_f64(x: f64) -> f64 { x + 2.5 }
pub fn ret_string(prefix: &str) -> String {
    format!("{prefix}-ok")
}
pub fn ret_std_string(prefix: &str) -> ::std::string::String {
    format!("{prefix}-std")
}
pub fn ret_borrowed_str<'a>(s: &'a str) -> &'a str {
    s
}
pub fn ret_static_str(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}
pub async fn async_compute(x: i32) -> i32 {
    x + 7
}

pub struct Counter {
    val: i32,
}

impl Counter {
    pub fn add_in_place(&mut self, delta: i32) -> i32 {
        self.val += delta;
        self.val
    }
}

pub trait Evaluator {
    fn base(&self) -> i32;
    fn default_score(&self) -> i32 {
        self.base() + 5
    }
}

impl Evaluator for Counter {
    fn base(&self) -> i32 {
        self.val + 1
    }
}

fn main() {
    let mut u1 = 0;
    bump_unit(&mut u1);
    let mut u2 = 0;
    explicit_unit(&mut u2);
    let mut c = Counter { val: 3 };
    let method_res = c.add_in_place(4);
    let trait_impl_res = c.base();
    let trait_default_res = c.default_score();
    let async_res = poll_ready(async_compute(10));
    println!(
        "{u1}|{u2}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{method_res}|{trait_impl_res}|{trait_default_res}|{async_res}",
        invert_bool(false),
        ret_i8(3),
        ret_i16(3),
        ret_i32(3),
        ret_i64(3),
        ret_i128(3),
        ret_isize(3),
        ret_u8(3),
        ret_u16(3),
        ret_u32(3),
        ret_u64(3),
        ret_u128(3),
        ret_usize(3),
        ret_f32(1.0),
        ret_f64(1.0),
        ret_string("a"),
        ret_std_string("b"),
        ret_borrowed_str("hello"),
        ret_static_str(true),
    );
}
"#;

    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let cfg = RewriteConfig::new("fn_value_core");
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    let fn_sites = |path: &str| -> Vec<(&str, MutantId)> {
        out.active_sites
            .iter()
            .filter(|s| s.enclosing_item_path == path && s.operator == OperatorKind::FnValue)
            .map(|s| (s.replacement.label.as_ref(), s.id))
            .collect()
    };

    assert_eq!(fn_sites("bump_unit").len(), 1);
    assert_eq!(fn_sites("explicit_unit").len(), 1);
    assert_eq!(
        fn_sites("invert_bool")
            .iter()
            .map(|(l, _)| *l)
            .collect::<Vec<_>>(),
        vec!["true", "false"]
    );
    for signed in [
        "ret_i8",
        "ret_i16",
        "ret_i32",
        "ret_i64",
        "ret_i128",
        "ret_isize",
    ] {
        assert_eq!(
            fn_sites(signed).iter().map(|(l, _)| *l).collect::<Vec<_>>(),
            vec!["0", "1", "-1"],
            "signed core type {signed}"
        );
    }
    for unsigned in [
        "ret_u8",
        "ret_u16",
        "ret_u32",
        "ret_u64",
        "ret_u128",
        "ret_usize",
    ] {
        assert_eq!(
            fn_sites(unsigned)
                .iter()
                .map(|(l, _)| *l)
                .collect::<Vec<_>>(),
            vec!["0", "1"],
            "unsigned core type {unsigned}"
        );
    }
    for flt in ["ret_f32", "ret_f64"] {
        assert_eq!(
            fn_sites(flt).iter().map(|(l, _)| *l).collect::<Vec<_>>(),
            vec!["0.0", "1.0", "-1.0"],
            "float core type {flt}"
        );
    }
    for st in ["ret_string", "ret_std_string"] {
        assert_eq!(
            fn_sites(st).iter().map(|(l, _)| *l).collect::<Vec<_>>(),
            vec![
                "::std::string::String::new()",
                "::std::string::String::from(\"xyzzy\")",
            ]
        );
    }
    for borrowed in ["ret_borrowed_str", "ret_static_str"] {
        assert_eq!(
            fn_sites(borrowed)
                .iter()
                .map(|(l, _)| *l)
                .collect::<Vec<_>>(),
            vec!["\"\"", "\"xyzzy\""]
        );
    }
    assert_eq!(fn_sites("async_compute").len(), 3);
    assert_eq!(fn_sites("Counter::add_in_place").len(), 3);
    assert_eq!(fn_sites("Evaluator::default_score").len(), 3);
    assert_eq!(fn_sites("<Counter as Evaluator>::base").len(), 3);

    // Every FnValue site uses source_token == "fn" and points at `fn` on the signature line.
    for site in out
        .active_sites
        .iter()
        .filter(|s| s.operator == OperatorKind::FnValue)
    {
        assert_eq!(site.operator.source_token(), "fn");
        assert_eq!(site.location.line, site.end_location.line);
        assert_eq!(site.end_location.column, site.location.column + 2);
    }

    let bin = tc.compile("fn_value_core", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "core_base");
    assert_eq!(
        baseline.trim(),
        "10|20|true|5|5|5|5|5|5|5|5|5|5|5|5|3.5|3.5|a-ok|b-std|hello|yes|7|8|13|17"
    );

    // Execute representative FnValue mutants live across unit, string, &str, method, trait default, async fn.
    let bump_unit_id = fn_sites("bump_unit")[0].1.get();
    assert!(tc.run_ok(&bin, bump_unit_id, "m_unit").starts_with("0|20|"));

    let ret_str_xyzzy = fn_sites("ret_borrowed_str")
        .into_iter()
        .find(|(l, _)| *l == "\"xyzzy\"")
        .unwrap()
        .1
        .get();
    assert!(
        tc.run_ok(&bin, ret_str_xyzzy, "m_str")
            .contains("|b-std|xyzzy|yes|")
    );

    let ret_string_new = fn_sites("ret_string")
        .into_iter()
        .find(|(l, _)| *l == "::std::string::String::new()")
        .unwrap()
        .1
        .get();
    assert!(
        tc.run_ok(&bin, ret_string_new, "m_string")
            .contains("|3.5||b-std|")
    );

    let async_neg1 = fn_sites("async_compute")
        .into_iter()
        .find(|(l, _)| *l == "-1")
        .unwrap()
        .1
        .get();
    assert!(
        tc.run_ok(&bin, async_neg1, "m_async")
            .trim()
            .ends_with("|-1")
    );

    let trait_def_zero = fn_sites("Evaluator::default_score")
        .into_iter()
        .find(|(l, _)| *l == "0")
        .unwrap()
        .1
        .get();
    assert!(
        tc.run_ok(&bin, trait_def_zero, "m_trait_def")
            .trim()
            .ends_with("|7|8|0|17")
    );
}

#[test]
fn fn_value_prologue_preserves_lines_fingerprints_inner_attrs_disjoint_spans_and_full_pruning() {
    let tc = TestToolchain::new();
    let base_code = r#"#![deny(warnings)]
#![forbid(unsafe_code)]

pub fn with_inner_attr_and_mut(mut acc: i32, step: i32) -> i32 {
    #![allow(unused_variables)]
    let unused_local = step;
    let l1 = line!();
    acc += step;
    let l2 = line!();
    acc + (l1 as i32) + (l2 as i32)
}

fn main() {
    println!("{}|{}", with_inner_attr_and_mut(10, 5), line!());
}
"#;

    let source = SourceFile::from_text(rel("src/main.rs"), base_code.to_owned()).unwrap();
    let cfg = RewriteConfig::new("prologue_pkg");
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    // Zero injected newlines in total source and every single-line FnValue edit.
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        base_code.bytes().filter(|&b| b == b'\n').count()
    );
    for edit in &out.edits {
        if edit.span.start == edit.span.end {
            assert!(
                !edit.replacement.contains('\n'),
                "FnValue prologue edit must be strictly single-line: {:?}",
                edit.replacement
            );
        }
    }

    // Prologue must be strictly after `#![allow(unused_variables)]`.
    let attr_pos = out
        .rewritten_source
        .find("#![allow(unused_variables)]")
        .expect("inner attribute preserved");
    let prologue_pos = out
        .rewritten_source
        .find("match ::__turtles_runtime::active_mutant() { 1 => return 0")
        .expect("FnValue prologue present");
    assert!(
        prologue_pos > attr_pos,
        "FnValue prologue must follow inner attributes"
    );

    // Disjoint attribution spans: FnValue prologue NodeWrapper and Arms must never overlap
    // any body expression NodeWrapper.
    let fn_ids: BTreeSet<MutantId> = out
        .active_sites
        .iter()
        .filter(|s| {
            s.enclosing_item_path == "with_inner_attr_and_mut"
                && s.operator == OperatorKind::FnValue
        })
        .map(|s| s.id)
        .collect();
    assert_eq!(fn_ids.len(), 3);

    let body_ids: BTreeSet<MutantId> = out
        .active_sites
        .iter()
        .filter(|s| {
            s.enclosing_item_path == "with_inner_attr_and_mut"
                && s.operator != OperatorKind::FnValue
        })
        .map(|s| s.id)
        .collect();
    assert!(!body_ids.is_empty());

    let fn_wrappers: Vec<_> = out
        .attribution_spans
        .iter()
        .filter(|sp| matches!(&sp.kind, MutantSpanKind::NodeWrapper(ids) if ids.iter().all(|id| fn_ids.contains(id))))
        .collect();
    assert_eq!(fn_wrappers.len(), 1);
    let fn_wrap = fn_wrappers[0];
    let wrap_slice = &out.rewritten_source[fn_wrap.start_byte..fn_wrap.end_byte];
    assert!(wrap_slice.starts_with("{ ::__turtles_runtime::record_reach("));
    assert!(wrap_slice.ends_with('}'));

    for sp in &out.attribution_spans {
        if let MutantSpanKind::NodeWrapper(ids) = &sp.kind
            && ids.iter().any(|id| body_ids.contains(id))
        {
            assert!(
                sp.end_byte <= fn_wrap.start_byte || sp.start_byte >= fn_wrap.end_byte,
                "body NodeWrapper {sp:?} must be strictly disjoint from FnValue prologue {fn_wrap:?}"
            );
        }
    }

    // Live compile under `-D warnings` and verify exact `line!()` numbers at runtime!
    let bin = tc.compile("prologue_lines", &out.rewritten_source);
    let l1_expected = base_code
        .lines()
        .position(|l| l.contains("let l1 = line!();"))
        .unwrap() as i32
        + 1;
    let l2_expected = base_code
        .lines()
        .position(|l| l.contains("let l2 = line!();"))
        .unwrap() as i32
        + 1;
    let main_line_expected = base_code
        .lines()
        .position(|l| l.contains("println!"))
        .unwrap()
        + 1;
    assert_eq!(
        tc.run_ok(&bin, 0, "prologue_base").trim(),
        format!("{}|{}", 15 + l1_expected + l2_expected, main_line_expected)
    );

    // Line-shift invariance for FnValue fingerprints.
    let mut shifted = String::new();
    for i in 0..20 {
        shifted.push_str(&format!("// comment shift {i}\n"));
    }
    shifted.push_str(base_code);
    let shifted_src = SourceFile::from_text(rel("src/main.rs"), shifted).unwrap();
    let mut shifted_id = 1;
    let shifted_out = rewrite_file(&shifted_src, &cfg, &mut shifted_id, None).unwrap();
    let base_fn_fps: Vec<_> = out
        .active_sites
        .iter()
        .filter(|s| s.operator == OperatorKind::FnValue)
        .map(|s| {
            (
                s.enclosing_item_path.as_str(),
                s.replacement.label.as_ref(),
                s.fingerprint.as_str(),
            )
        })
        .collect();
    let shifted_fn_fps: Vec<_> = shifted_out
        .active_sites
        .iter()
        .filter(|s| s.operator == OperatorKind::FnValue)
        .map(|s| {
            (
                s.enclosing_item_path.as_str(),
                s.replacement.label.as_ref(),
                s.fingerprint.as_str(),
            )
        })
        .collect();
    assert_eq!(base_fn_fps, shifted_fn_fps);

    // Selective pruning of one FnValue arm keeps sibling FnValue arms + body mutants active.
    let one_disabled: BTreeSet<MutantId> = [*fn_ids.iter().next().unwrap()].into_iter().collect();
    let partial = rewrite_file_with_disabled(&source, &out.plan, &one_disabled).unwrap();
    assert_eq!(partial.active_sites.len() + 1, out.active_sites.len());
    tc.compile("prologue_partial", &partial.rewritten_source);

    // Full pruning restores original source byte-for-byte with zero attribution spans.
    let all_disabled: BTreeSet<MutantId> = out.plan.sites().iter().map(|s| s.id).collect();
    let full_pruned = rewrite_file_with_disabled(&source, &out.plan, &all_disabled).unwrap();
    assert_eq!(full_pruned.rewritten_source, base_code);
    assert!(full_pruned.attribution_spans.is_empty());
}

#[test]
fn fn_value_anti_noise_skips_otel_labels_and_operator_family_filtering() {
    let tc = TestToolchain::new();
    let code = r#"#![deny(warnings)]

use std::fmt;

#[derive(Clone, Copy)]
pub struct Widget(i32);

impl Default for Widget {
    fn default() -> Self {
        Self(1 + 2)
    }
}

impl fmt::Debug for Widget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Widget({})", self.0)
    }
}

impl fmt::Display for Widget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub fn opaque_sync() -> impl fmt::Debug {
    42i32
}

pub async fn opaque_async() -> impl fmt::Debug {
    42i32
}

pub fn mut_ref(x: &mut i32) -> &mut i32 {
    x
}

pub fn mut_str(s: &mut str) -> &mut str {
    s
}

pub fn const_ptr(x: &i32) -> *const i32 {
    x
}

pub fn mut_ptr(x: &mut i32) -> *mut i32 {
    x
}

pub fn diverges() -> ! {
    loop {}
}

pub const fn const_fn_num(x: i32) -> i32 {
    x + 1
}

pub unsafe fn unsafe_fn_num(x: i32) -> i32 {
    x + 1
}

pub fn stub_todo() -> i32 {
    todo!()
}

pub fn stub_unimpl() -> bool {
    unimplemented!("pending")
}

pub fn stub_unreach() -> String {
    unreachable!();
}

pub fn trivial_empty_unit() {}
pub fn trivial_true() -> bool { true }
pub fn trivial_zero() -> i32 { 0i32 }
pub fn trivial_neg_one() -> i64 { -1 }
pub fn trivial_u_one() -> u32 { 1u32 }
pub fn trivial_float() -> f64 { -1.0f64 }
pub fn trivial_empty_str() -> &'static str { "" }
pub fn trivial_string_new() -> String { String::new() }
pub fn trivial_string_xyzzy() -> String { "xyzzy".to_owned() }

fn main() {
    let mut x = 5;
    let mut buf = String::from("ab");
    let _ = mut_ref(&mut x);
    let _ = mut_str(buf.as_mut_str());
    let _ = const_ptr(&x);
    let _ = mut_ptr(&mut x);
    let _ = (
        Widget::default(),
        format!("{:?}|{}", Widget(1), Widget(2)),
        opaque_sync(),
        opaque_async(),
        const_fn_num(1),
        trivial_empty_unit(),
        trivial_true(),
        trivial_zero(),
        trivial_neg_one(),
        trivial_u_one(),
        trivial_float(),
        trivial_empty_str(),
        trivial_string_new(),
        trivial_string_xyzzy(),
    );
    let _ = (diverges as fn() -> !, stub_todo as fn() -> i32, stub_unimpl as fn() -> bool, stub_unreach as fn() -> String, unsafe_fn_num as unsafe fn(i32) -> i32);
}
"#;

    let reader = SharedTestReader(Arc::new(ManualReader::builder().build()));
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-rewrite-fn-value-test");
    let metrics = RewriteMetrics::new(&meter);

    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let cfg = RewriteConfig::new("anti_noise_pkg");
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, Some(&metrics)).unwrap();

    // None of the excluded signature/stub/unsafe functions emit FnValue mutants.
    for excluded in [
        "<Widget as Default>::default",
        "<Widget as fmt::Debug>::fmt",
        "<Widget as fmt::Display>::fmt",
        "opaque_sync",
        "opaque_async",
        "mut_ref",
        "mut_str",
        "const_ptr",
        "mut_ptr",
        "diverges",
        "unsafe_fn_num",
        "stub_todo",
        "stub_unimpl",
        "stub_unreach",
        "trivial_empty_unit",
    ] {
        assert!(
            !out.active_sites
                .iter()
                .any(|s| s.enclosing_item_path == excluded && s.operator == OperatorKind::FnValue),
            "expected zero FnValue mutants for {excluded}"
        );
    }

    // Trivial single-expression bodies suppress only the identical candidate and keep siblings.
    let fn_labels = |path: &str| -> Vec<&str> {
        out.active_sites
            .iter()
            .filter(|s| s.enclosing_item_path == path && s.operator == OperatorKind::FnValue)
            .map(|s| s.replacement.label.as_ref())
            .collect()
    };
    assert_eq!(fn_labels("const_fn_num"), vec!["0", "1", "-1"]);
    assert_eq!(fn_labels("trivial_true"), vec!["false"]);
    assert_eq!(fn_labels("trivial_zero"), vec!["1", "-1"]);
    assert_eq!(fn_labels("trivial_neg_one"), vec!["0", "1"]);
    assert_eq!(fn_labels("trivial_u_one"), vec!["0"]);
    assert_eq!(fn_labels("trivial_float"), vec!["0.0", "1.0"]);
    assert_eq!(fn_labels("trivial_empty_str"), vec!["\"xyzzy\""]);
    assert_eq!(
        fn_labels("trivial_string_new"),
        vec!["::std::string::String::from(\"xyzzy\")"]
    );
    assert_eq!(
        fn_labels("trivial_string_xyzzy"),
        vec!["::std::string::String::new()"]
    );

    // Exact closed-enum skip accounting:
    // FnSignature: Default::default, Debug::fmt, Display::fmt, opaque_sync, opaque_async,
    //              mut_ref, mut_str, const_ptr, mut_ptr, diverges = 10
    // FnStubBody: stub_todo, stub_unimpl, stub_unreach = 3
    // FnTrivialBody: 9 trivial functions = 9
    assert_eq!(out.skip_breakdown().fn_signature, 10);
    assert_eq!(out.skip_breakdown().fn_stub_body, 3);
    assert_eq!(out.skip_breakdown().fn_trivial_body, 9);
    assert_eq!(out.skip_breakdown().const_fns, 0);
    assert_eq!(out.skip_breakdown().unsafe_sites, 1);
    assert_eq!(out.skips().fn_value_excluded, 22);
    assert_eq!(out.skips().get(SkipCategory::FnValueExcluded), 22);

    // OTel ManualReader confirms closed-enum labels only (zero dynamic labels).
    let otel_counts = collect_skip_counter_labels(&reader);
    let allowed: BTreeSet<&str> = SkipMetricCategory::ALL.iter().map(|c| c.as_str()).collect();
    for key in otel_counts.keys() {
        assert!(
            allowed.contains(key.as_str()),
            "unexpected dynamic OTel skip label {key:?}"
        );
    }
    assert_eq!(otel_counts.get("fn_signature").copied(), Some(10));
    assert_eq!(otel_counts.get("fn_stub_body").copied(), Some(3));
    assert_eq!(otel_counts.get("fn_trivial_body").copied(), Some(9));
    assert_eq!(otel_counts.get("const_fn").copied(), None);
    assert_eq!(otel_counts.get("unsafe").copied(), Some(1));

    // Rewritten file compiles cleanly under `rustc -D warnings`.
    let bin = tc.compile("fn_value_anti_noise", &out.rewritten_source);
    let _ = tc.run_ok(&bin, 0, "anti_noise_base");

    // Opt-in `--allow-unsafe` unlocks `unsafe_fn_num` FnValue + Add mutants while `const_fn_num` stays mutated.
    let allow_unsafe_cfg = RewriteConfig::new("anti_noise_pkg").with_allow_unsafe(true);
    let mut unsafe_id = 1;
    let unsafe_out = rewrite_file(&source, &allow_unsafe_cfg, &mut unsafe_id, None).unwrap();
    assert_eq!(
        unsafe_out
            .active_sites
            .iter()
            .filter(
                |s| s.enclosing_item_path == "unsafe_fn_num" && s.operator == OperatorKind::FnValue
            )
            .count(),
        3
    );
    assert_eq!(
        unsafe_out
            .active_sites
            .iter()
            .filter(
                |s| s.enclosing_item_path == "const_fn_num" && s.operator == OperatorKind::FnValue
            )
            .count(),
        3
    );

    // OperatorFamily::FnValue enable/disable filtering.
    let mut only_fn_cfg = RewriteConfig::new("anti_noise_pkg");
    only_fn_cfg.registry = only_fn_cfg
        .registry
        .with_enabled_families([OperatorFamily::FnValue].into_iter().collect());
    let mut only_id = 1;
    let only_fn_out = rewrite_file(&source, &only_fn_cfg, &mut only_id, None).unwrap();
    assert!(!only_fn_out.active_sites.is_empty());
    assert!(
        only_fn_out
            .active_sites
            .iter()
            .all(|s| s.operator == OperatorKind::FnValue)
    );

    let mut without_fn_cfg = RewriteConfig::new("anti_noise_pkg");
    without_fn_cfg.registry = without_fn_cfg.registry.with_enabled_families(
        OperatorFamily::ALL
            .into_iter()
            .filter(|f| *f != OperatorFamily::FnValue)
            .collect(),
    );
    let mut no_fn_id = 1;
    let without_fn_out = rewrite_file(&source, &without_fn_cfg, &mut no_fn_id, None).unwrap();
    assert!(
        !without_fn_out
            .active_sites
            .iter()
            .any(|s| s.operator == OperatorKind::FnValue)
    );
    assert_eq!(without_fn_out.skips().fn_value_excluded, 0);

    let _ = provider.shutdown();
}

#[test]
fn v4_02_recursive_wrappers_collections_tuples_and_default_compile_and_mutate_live() {
    let tc = TestToolchain::new();
    let code = r#"#![deny(warnings)]
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::collections::hash_map::RandomState;
use std::ffi::{CString, OsStr, OsString};
use std::path::{Path, PathBuf};

pub mod app {
    pub type Result<T> = std::result::Result<T, &'static str>;
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustomVal(pub i32);

pub fn opt_i32(x: i32) -> Option<i32> {
    Some(x + 5)
}

pub fn opt_nested(b: bool) -> ::core::option::Option<Option<bool>> {
    Some(Some(!b))
}

pub fn opt_mut_ref(x: &mut i32) -> Option<&mut i32> {
    *x += 1;
    Some(x)
}

pub fn res_two_arg(x: i32) -> Result<i32, &'static str> {
    Ok(x + 5)
}

pub fn res_unit(slot: &mut i32) -> std::io::Result<()> {
    *slot += 3;
    Ok(())
}

pub fn res_one_arg_alias(x: i32) -> app::Result<i32> {
    Ok(x + 7)
}

pub fn res_mut_ref(x: &mut i32) -> Result<&mut i32, &'static str> {
    *x += 1;
    Ok(x)
}

pub fn vec_i32(x: i32) -> Vec<i32> {
    vec![x + 2, x + 3]
}

pub fn vec_mut_ref(x: &mut i32) -> Vec<&mut i32> {
    vec![x]
}

pub fn map_hash(k: &str, v: i32) -> HashMap<String, i32> {
    let mut m = HashMap::new();
    m.insert(k.to_owned(), v);
    m
}

pub fn map_hash_custom(k: &str, v: i32) -> HashMap<String, i32, RandomState> {
    let mut m = HashMap::with_hasher(RandomState::new());
    m.insert(k.to_owned(), v);
    m
}

pub fn map_btree(k: i32, v: i32) -> BTreeMap<i32, i32> {
    let mut m = BTreeMap::new();
    m.insert(k, v);
    m
}

pub fn set_hash(v: i32) -> HashSet<i32> {
    let mut s = HashSet::new();
    s.insert(v);
    s
}

pub fn set_btree(v: i32) -> BTreeSet<i32> {
    let mut s = BTreeSet::new();
    s.insert(v);
    s
}

pub fn make_pathbuf(s: &str) -> PathBuf {
    PathBuf::from(s)
}

pub fn make_osstring(s: &str) -> OsString {
    OsString::from(s)
}

pub fn make_cow_str(s: &str) -> Cow<'_, str> {
    Cow::Borrowed(s)
}

pub fn make_cow_slice(v: i32) -> Cow<'static, [i32]> {
    Cow::Owned(vec![v, v + 1])
}

pub fn make_cow_path(p: &Path) -> Cow<'_, Path> {
    Cow::Borrowed(p)
}

pub fn make_cow_osstr(s: &OsStr) -> Cow<'_, OsStr> {
    Cow::Borrowed(s)
}

pub fn make_cow_cstr() -> Cow<'static, std::ffi::CStr> {
    Cow::Owned(CString::new("abc").unwrap())
}

pub fn tuple_one(x: i32) -> (i32,) {
    (x + 4,)
}

pub fn tuple_pair(b: bool, u: u8) -> (bool, u8) {
    (!b, u + 2)
}

pub fn tuple_capped(x: i32) -> (i32, i32, i32) {
    (x + 1, x + 2, x + 3)
}

pub fn tuple_unconstructible(x: &mut i32) -> (i32, &mut i32) {
    (9, x)
}

pub fn custom_default(x: i32) -> CustomVal {
    CustomVal(x + 9)
}

pub fn generic_default<T: Default>(v: T) -> T {
    v
}

pub fn unhandled_bytes(b: &[u8]) -> &[u8] {
    b
}

pub fn trivial_opt_some() -> Option<i32> {
    Some(0)
}

pub fn trivial_vec_elem() -> Vec<u8> {
    vec![1]
}

pub fn trivial_custom_default() -> CustomVal {
    CustomVal::default()
}

fn main() {
    let mut m1 = 5;
    let r_opt_mut = opt_mut_ref(&mut m1).map(|v| *v);
    let mut m2 = 10;
    let r_res_unit = res_unit(&mut m2).is_ok();
    let mut m3 = 20;
    let r_res_mut = res_mut_ref(&mut m3).map(|v| *v).unwrap();
    let mut m4 = 30;
    let r_vec_mut = vec_mut_ref(&mut m4).len();
    let mut m5 = 40;
    let r_tup_un = tuple_unconstructible(&mut m5).0;
    println!(
        "{:?}|{:?}|{:?}|{:?}|{m2}|{r_res_unit}|{:?}|{r_res_mut}|{:?}|{r_vec_mut}|{}|{}|{}|{}|{}|{}|{}|{}|{:?}|{}|{}|{}|{:?}|{:?}|{:?}|{r_tup_un}|{:?}|{:?}|{}|{:?}|{:?}|{:?}",
        opt_i32(4),
        opt_nested(false),
        r_opt_mut,
        res_two_arg(4),
        res_one_arg_alias(4),
        vec_i32(4),
        map_hash("k", 7).len(),
        map_hash_custom("k", 7).len(),
        map_btree(1, 2).len(),
        set_hash(9).len(),
        set_btree(9).len(),
        make_pathbuf("dir/file").display(),
        make_osstring("oss").to_string_lossy(),
        make_cow_str("hi"),
        make_cow_slice(8),
        make_cow_path(Path::new("p")).display(),
        make_cow_osstr(OsStr::new("o")).to_string_lossy(),
        make_cow_cstr().to_string_lossy(),
        tuple_one(3),
        tuple_pair(false, 5),
        tuple_capped(10),
        custom_default(3),
        generic_default(CustomVal(11)),
        unhandled_bytes(b"xy").len(),
        trivial_opt_some(),
        trivial_vec_elem(),
        trivial_custom_default(),
    );
}
"#;

    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let cfg = RewriteConfig::new("v4_02_live");
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    // Exact line preservation and strictly single-line FnValue prologues.
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );
    for edit in &out.edits {
        if edit.span.start == edit.span.end {
            assert!(
                !edit.replacement.contains('\n'),
                "FnValue prologue must be single-line: {:?}",
                edit.replacement
            );
        }
    }

    let fn_sites = |path: &str| -> Vec<(&str, MutantId)> {
        out.active_sites
            .iter()
            .filter(|s| s.enclosing_item_path == path && s.operator == OperatorKind::FnValue)
            .map(|s| (s.replacement.label.as_ref(), s.id))
            .collect()
    };

    assert_eq!(fn_sites("opt_i32").len(), 4);
    assert_eq!(fn_sites("opt_nested").len(), 4);
    assert_eq!(
        fn_sites("opt_mut_ref")
            .iter()
            .map(|(l, _)| *l)
            .collect::<Vec<_>>(),
        vec!["::core::option::Option::None"]
    );
    assert_eq!(fn_sites("res_two_arg").len(), 3);
    assert_eq!(
        fn_sites("res_unit")
            .iter()
            .map(|(l, _)| *l)
            .collect::<Vec<_>>(),
        vec!["::core::result::Result::Ok(())"]
    );
    assert_eq!(fn_sites("res_one_arg_alias").len(), 3);
    assert!(fn_sites("res_mut_ref").is_empty());
    assert_eq!(fn_sites("vec_i32").len(), 4);
    assert_eq!(
        fn_sites("vec_mut_ref")
            .iter()
            .map(|(l, _)| *l)
            .collect::<Vec<_>>(),
        vec!["::std::vec::Vec::new()"]
    );
    assert_eq!(fn_sites("map_hash").len(), 1);
    assert_eq!(
        fn_sites("map_hash_custom")[0].0,
        "::core::default::Default::default()"
    );
    assert_eq!(fn_sites("map_btree").len(), 1);
    assert_eq!(fn_sites("set_hash").len(), 1);
    assert_eq!(fn_sites("set_btree").len(), 1);
    assert_eq!(fn_sites("make_pathbuf").len(), 2);
    assert_eq!(fn_sites("make_osstring").len(), 2);
    assert_eq!(fn_sites("make_cow_str").len(), 2);
    assert_eq!(fn_sites("make_cow_slice").len(), 4);
    assert_eq!(fn_sites("make_cow_path").len(), 2);
    assert_eq!(fn_sites("make_cow_osstr").len(), 2);
    assert_eq!(
        fn_sites("make_cow_cstr")[0].0,
        "::core::default::Default::default()"
    );
    assert_eq!(
        fn_sites("tuple_one")
            .iter()
            .map(|(l, _)| *l)
            .collect::<Vec<_>>(),
        vec!["(0,)", "(1,)", "(-1,)"]
    );
    assert_eq!(fn_sites("tuple_pair").len(), 4);
    assert_eq!(
        fn_sites("tuple_capped").len(),
        MAX_FN_VALUE_CANDIDATES_PER_FN
    );
    assert!(fn_sites("tuple_unconstructible").is_empty());
    assert_eq!(
        fn_sites("custom_default")[0].0,
        "::core::default::Default::default()"
    );
    assert_eq!(
        fn_sites("generic_default")[0].0,
        "::core::default::Default::default()"
    );
    assert!(fn_sites("unhandled_bytes").is_empty());

    // Recursive trivial-body deduplication suppressed 3 matching candidates only.
    assert_eq!(fn_sites("trivial_opt_some").len(), 3);
    assert_eq!(fn_sites("trivial_vec_elem").len(), 2);
    assert!(fn_sites("trivial_custom_default").is_empty());
    assert_eq!(out.skip_breakdown().fn_trivial_body, 3);
    assert_eq!(out.skip_breakdown().fn_signature, 0);

    // Compiles cleanly under `rustc --edition=2024 -D warnings` + `#![forbid(unsafe_code)]`.
    let bin = tc.compile("v4_02_recursive_live", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "v4_02_base");
    assert!(baseline.starts_with("Some(9)|Some(Some(true))|Some(6)|Ok(9)|13|true|Ok(11)|21|[6, 7]|1|1|1|1|1|1|dir/file|oss|hi|[8, 9]|p|o|abc|(7,)|(true, 7)|(11, 12, 13)|9|CustomVal(12)|CustomVal(11)|2|"));

    // Activate representative recursive FnValue mutants and prove runtime mutations!
    let opt_none_id = fn_sites("opt_i32")[0].1.get();
    assert!(
        tc.run_ok(&bin, opt_none_id, "v4_02_opt_none")
            .starts_with("None|")
    );

    let alias_zero_id = fn_sites("res_one_arg_alias")[0].1.get();
    assert!(
        tc.run_ok(&bin, alias_zero_id, "v4_02_res_alias")
            .contains("|13|true|Ok(0)|21|")
    );

    let cow_path_xyzzy = fn_sites("make_cow_path")[1].1.get();
    assert!(
        tc.run_ok(&bin, cow_path_xyzzy, "v4_02_cow_path")
            .contains("|[8, 9]|xyzzy|o|")
    );

    let tup1_neg1 = fn_sites("tuple_one")[2].1.get();
    assert!(
        tc.run_ok(&bin, tup1_neg1, "v4_02_tup1")
            .contains("|abc|(-1,)|(true, 7)|")
    );

    let custom_def_id = fn_sites("custom_default")[0].1.get();
    assert!(
        tc.run_ok(&bin, custom_def_id, "v4_02_custom_def")
            .contains("|9|CustomVal(0)|CustomVal(11)|")
    );
}

#[test]
fn v4_02_type_nesting_depth_cap_128_allowed_and_129_fails_closed() {
    let tc = TestToolchain::new();
    let ty_128 = format!(
        "{}bool{}",
        "Option<".repeat(MAX_FN_VALUE_TYPE_DEPTH),
        ">".repeat(MAX_FN_VALUE_TYPE_DEPTH)
    );
    let ty_129 = format!(
        "{}bool{}",
        "Option<".repeat(MAX_FN_VALUE_TYPE_DEPTH + 1),
        ">".repeat(MAX_FN_VALUE_TYPE_DEPTH + 1)
    );
    let code = format!(
        "#![recursion_limit = \"256\"]\n\
         #![deny(warnings)]\n\
         #![forbid(unsafe_code)]\n\
         pub fn depth_128_allowed(flag: bool) -> {ty_128} {{\n\
             if flag {{ None }} else {{ None }}\n\
         }}\n\
         pub fn depth_129_fails_closed(flag: bool) -> {ty_129} {{\n\
             if flag {{ None }} else {{ None }}\n\
         }}\n\
         fn main() {{\n\
             println!(\"{{}}|{{}}\", depth_128_allowed(true).is_some(), depth_129_fails_closed(true).is_some());\n\
         }}\n"
    );

    let source = SourceFile::from_text(rel("src/main.rs"), code.clone()).unwrap();
    let cfg = RewriteConfig::new("v4_02_depth");
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    let fn_sites = |path: &str| -> Vec<(&str, MutantId)> {
        out.active_sites
            .iter()
            .filter(|s| s.enclosing_item_path == path && s.operator == OperatorKind::FnValue)
            .map(|s| (s.replacement.label.as_ref(), s.id))
            .collect()
    };

    // Depth 128 is accepted and capped at MAX_FN_VALUE_CANDIDATES_PER_FN = 12.
    let sites_128 = fn_sites("depth_128_allowed");
    assert_eq!(sites_128.len(), MAX_FN_VALUE_CANDIDATES_PER_FN);

    // Depth 129 fails closed with 0 candidates and 1 FnSignature skip.
    assert!(fn_sites("depth_129_fails_closed").is_empty());
    assert_eq!(out.skip_breakdown().fn_signature, 1);
    assert_eq!(out.skips().fn_value_excluded, 1);

    // Exact line preservation and live compilation under `rustc --edition=2024 -D warnings`.
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );
    let bin = tc.compile("v4_02_depth_cap", &out.rewritten_source);
    assert_eq!(tc.run_ok(&bin, 0, "depth_base").trim(), "false|false");

    // Second candidate on depth_128_allowed is `Some(None)` -> `is_some()` flips to `true`.
    let some_none_id = sites_128[1].1.get();
    assert_eq!(
        tc.run_ok(&bin, some_none_id, "depth_128_mut").trim(),
        "true|false"
    );
}

#[test]
fn unbounded_generic_fn_value_compiles_cleanly_preserves_siblings_lines_and_closed_otel_labels() {
    let tc = TestToolchain::new();
    let code = r#"#![deny(warnings)]
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Wrap<T>(pub T);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoDefault(pub i32);

pub trait HasAssoc {
    type Assoc;
    fn get_assoc(&self) -> Self::Assoc;
}

impl<T: Clone> HasAssoc for Wrap<T> {
    type Assoc = T;
    fn get_assoc(&self) -> Self::Assoc {
        self.0.clone()
    }
}

impl HasAssoc for i32 {
    type Assoc = i32;
    fn get_assoc(&self) -> Self::Assoc {
        self + 1
    }
}

pub fn free_unbounded<T>(x: T) -> T {
    x
}

pub fn free_bounded_inline<T: Default>(x: T) -> T {
    x
}

pub fn free_bounded_where<T>(x: T) -> Wrap<T>
where
    Wrap<T>: Default,
{
    Wrap(x)
}

pub fn free_box_unbounded<T>(x: T) -> Box<T> {
    Box::new(x)
}

pub fn free_tuple_unbounded<T>(x: T) -> (i32, T) {
    (7, x)
}

pub fn free_assoc_unbounded<T: HasAssoc>(x: &T) -> <T as HasAssoc>::Assoc {
    x.get_assoc()
}

pub fn free_assoc_bounded<T: HasAssoc>(x: &T) -> <T as HasAssoc>::Assoc
where
    <T as HasAssoc>::Assoc: Default,
{
    x.get_assoc()
}

pub fn opt_unbounded<T>(x: T) -> Option<T> {
    Some(x)
}

pub fn vec_unbounded<T>(x: T) -> Vec<T> {
    vec![x]
}

pub fn cow_slice_unbounded<'a, T: Clone>(s: &'a [T]) -> Cow<'a, [T]> {
    Cow::Borrowed(s)
}

pub fn res_unbounded<T, E>(x: T) -> Result<T, E> {
    Ok(x)
}

pub fn res_opt_unbounded<T, E>(x: T) -> Result<Option<T>, E> {
    Ok(Some(x))
}

pub fn res_i32_unbounded_err<E>(x: i32) -> Result<i32, E> {
    Ok(x + 2)
}

pub fn maps_unbounded<K: Eq + std::hash::Hash + Ord, V>(
    k: K,
    v: V,
) -> (HashMap<K, V>, BTreeMap<K, V>, HashSet<K>, BTreeSet<K>)
where
    K: Clone,
{
    let mut hm = HashMap::new();
    hm.insert(k.clone(), v);
    let bm = BTreeMap::new();
    let mut hs = HashSet::new();
    hs.insert(k.clone());
    let mut bs = BTreeSet::new();
    bs.insert(k);
    (hm, bm, hs, bs)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Concrete(pub i32);

impl Concrete {
    pub fn make(&self) -> Self {
        Self(self.0 + 1)
    }
}

impl<T: Clone> Wrap<T> {
    pub fn unbounded_self(&self) -> Self {
        Self(self.0.clone())
    }

    pub fn bounded_self(&self) -> Self
    where
        T: Default,
    {
        Self(self.0.clone())
    }

    pub fn nested_free_with_concrete(&self) -> Concrete {
        fn inner(v: Concrete) -> Concrete {
            Concrete(v.0 + 1)
        }
        inner(Concrete(5))
    }
}

pub trait UnboundedProducer: Sized + Clone {
    fn produce(&self) -> Self {
        self.clone()
    }
}

pub trait BoundedProducer: Default + Clone {
    fn produce(&self) -> Self {
        self.clone()
    }
}

impl UnboundedProducer for NoDefault {}
impl BoundedProducer for Concrete {}

fn main() {
    let l_marker = line!();
    let nd = NoDefault(4);
    let c = Concrete(9);
    let w_nd = Wrap(NoDefault(2));
    let w_c = Wrap(Concrete(3));
    let slice = [NoDefault(1)];
    let _maps = maps_unbounded(1i32, NoDefault(8));
    println!(
        "{l_marker}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        free_unbounded(nd.clone()).0,
        free_bounded_inline(5i32),
        free_bounded_where(6i32).0,
        free_box_unbounded(nd.clone()).0,
        free_tuple_unbounded(nd.clone()).1.0,
        free_assoc_unbounded(&w_nd).0,
        free_assoc_bounded(&10i32),
        opt_unbounded(nd.clone()).unwrap().0,
        vec_unbounded(nd.clone()).len(),
        cow_slice_unbounded(&slice).len(),
        res_unbounded::<NoDefault, ()>(nd.clone()).unwrap().0,
        res_opt_unbounded::<NoDefault, ()>(nd.clone()).unwrap().unwrap().0,
        res_i32_unbounded_err::<NoDefault>(5).unwrap(),
        c.make().0,
        w_nd.unbounded_self().0.0,
        w_c.bounded_self().0.0 + w_nd.nested_free_with_concrete().0 + nd.produce().0 + c.produce().0,
    );
}
"#;

    let reader = SharedTestReader(Arc::new(ManualReader::builder().build()));
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-rewrite-unbounded-generic-test");
    let metrics = RewriteMetrics::new(&meter);

    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).unwrap();
    let cfg = RewriteConfig::new("unbounded_generic_pkg");
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, Some(&metrics)).unwrap();

    let fn_labels = |path: &str| -> Vec<&str> {
        out.active_sites
            .iter()
            .filter(|s| s.enclosing_item_path == path && s.operator == OperatorKind::FnValue)
            .map(|s| s.replacement.label.as_ref())
            .collect()
    };

    // Unbounded generic DefaultFallbacks are suppressed cleanly.
    for suppressed in [
        "free_unbounded",
        "free_box_unbounded",
        "free_tuple_unbounded",
        "free_assoc_unbounded",
        "res_unbounded",
        "Wrap<T>::unbounded_self",
        "UnboundedProducer::produce",
    ] {
        assert!(
            fn_labels(suppressed).is_empty(),
            "expected zero FnValue candidates for unbounded generic {suppressed}, got: {:?}",
            fn_labels(suppressed)
        );
    }

    // Bounded generic and concrete siblings retain their exact candidates.
    assert_eq!(
        fn_labels("free_bounded_inline"),
        vec!["::core::default::Default::default()"]
    );
    assert_eq!(
        fn_labels("free_bounded_where"),
        vec!["::core::default::Default::default()"]
    );
    assert_eq!(
        fn_labels("free_assoc_bounded"),
        vec!["::core::default::Default::default()"]
    );
    assert_eq!(
        fn_labels("Concrete::make"),
        vec!["::core::default::Default::default()"]
    );
    assert_eq!(
        fn_labels("Wrap<T>::bounded_self"),
        vec!["::core::default::Default::default()"]
    );
    assert_eq!(
        fn_labels("Wrap<T>::nested_free_with_concrete::inner"),
        vec!["::core::default::Default::default()"]
    );
    assert_eq!(
        fn_labels("BoundedProducer::produce"),
        vec!["::core::default::Default::default()"]
    );

    // Compound containers preserve concrete/empty siblings while dropping only DefaultFallback.
    assert_eq!(
        fn_labels("opt_unbounded"),
        vec!["::core::option::Option::None"]
    );
    assert_eq!(fn_labels("vec_unbounded"), vec!["::std::vec::Vec::new()"]);
    assert_eq!(
        fn_labels("cow_slice_unbounded"),
        vec!["::std::borrow::Cow::Borrowed(&[])"]
    );
    assert_eq!(
        fn_labels("res_opt_unbounded"),
        vec!["::core::result::Result::Ok(::core::option::Option::None)"]
    );
    assert_eq!(
        fn_labels("res_i32_unbounded_err"),
        vec![
            "::core::result::Result::Ok(0)",
            "::core::result::Result::Ok(1)",
            "::core::result::Result::Ok(-1)",
        ]
    );
    assert_eq!(
        fn_labels("maps_unbounded"),
        vec![
            "(::std::collections::HashMap::new(), ::std::collections::BTreeMap::new(), ::std::collections::HashSet::new(), ::std::collections::BTreeSet::new())"
        ]
    );

    // Exact closed-enum skip accounting:
    // 8 fully suppressed (including <Wrap<T> as HasAssoc>::get_assoc returning Self::Assoc)
    // + 4 partial siblings (opt_unbounded, vec_unbounded, cow_slice_unbounded, res_opt_unbounded) = 12.
    assert_eq!(out.skip_breakdown().fn_signature, 12);
    assert_eq!(out.skips().fn_value_excluded, 12);

    let otel_counts = collect_skip_counter_labels(&reader);
    let allowed: BTreeSet<&str> = SkipMetricCategory::ALL.iter().map(|c| c.as_str()).collect();
    for key in otel_counts.keys() {
        assert!(
            allowed.contains(key.as_str()),
            "unexpected dynamic OTel skip label {key:?}"
        );
    }
    assert_eq!(otel_counts.get("fn_signature").copied(), Some(12));

    // Exact line preservation + clean zero-warning live compilation under rustc --edition=2024 -D warnings!
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );
    let expected_line = code
        .lines()
        .position(|l| l.contains("let l_marker = line!();"))
        .unwrap() as u32
        + 1;
    let bin = tc.compile("unbounded_generic_live", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "unb_gen_base");
    assert_eq!(
        baseline.trim(),
        format!("{expected_line}|4|5|6|4|4|2|11|4|1|1|4|4|7|10|2|22")
    );

    // Activating `free_bounded_inline` mutant switches `5` -> `0` while keeping exact line number.
    let bounded_id = out
        .active_sites
        .iter()
        .find(|s| {
            s.enclosing_item_path == "free_bounded_inline" && s.operator == OperatorKind::FnValue
        })
        .unwrap()
        .id
        .get();
    let mutated = tc.run_ok(&bin, bounded_id, "unb_gen_mut");
    assert_eq!(
        mutated.trim(),
        format!("{expected_line}|4|0|6|4|4|2|11|4|1|1|4|4|7|10|2|22")
    );

    let _ = provider.shutdown();
}

#[test]
fn unbounded_generic_fn_value_depth_128_accepted_and_129_fails_closed() {
    let tc = TestToolchain::new();
    let ty_128 = format!(
        "{}T{}",
        "Wrap<".repeat(MAX_FN_VALUE_TYPE_DEPTH),
        ">".repeat(MAX_FN_VALUE_TYPE_DEPTH)
    );
    let ty_129 = format!(
        "{}T{}",
        "Wrap<".repeat(MAX_FN_VALUE_TYPE_DEPTH + 1),
        ">".repeat(MAX_FN_VALUE_TYPE_DEPTH + 1)
    );
    let code = format!(
        "#![recursion_limit = \"512\"]\n\
         #![deny(warnings)]\n\
         #![forbid(unsafe_code)]\n\
         #[derive(Default)]\n\
         pub struct Wrap<T>(pub T);\n\
         pub fn generic_128_bounded<T: Default>(x: {ty_128}) -> {ty_128} {{ x }}\n\
         pub fn generic_128_unbounded<T>(x: {ty_128}) -> {ty_128} {{ x }}\n\
         pub fn generic_129_fail_closed<T: Default>(x: {ty_129}) -> {ty_129} {{ x }}\n\
         pub fn generic_where_129_fail_closed<T>(x: T) -> T where {ty_129}: Default {{ x }}\n\
         fn main() {{\n\
             let _ = (generic_128_bounded::<i32>, generic_128_unbounded::<i32>, generic_129_fail_closed::<i32>, generic_where_129_fail_closed::<i32>);\n\
             println!(\"ok\");\n\
         }}\n"
    );

    let source = SourceFile::from_text(rel("src/main.rs"), code.clone()).unwrap();
    let cfg = RewriteConfig::new("unbounded_depth_pkg");
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    let fn_count = |path: &str| {
        out.active_sites
            .iter()
            .filter(|s| s.enclosing_item_path == path && s.operator == OperatorKind::FnValue)
            .count()
    };
    assert_eq!(fn_count("generic_128_bounded"), 1);
    assert_eq!(fn_count("generic_128_unbounded"), 0);
    assert_eq!(fn_count("generic_129_fail_closed"), 0);
    assert_eq!(fn_count("generic_where_129_fail_closed"), 0);
    // 3 skips: generic_128_unbounded + generic_129_fail_closed + generic_where_129_fail_closed.
    assert_eq!(out.skip_breakdown().fn_signature, 3);
    assert_eq!(
        out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
        code.bytes().filter(|&b| b == b'\n').count()
    );

    let bin = tc.compile("unbounded_generic_depth", &out.rewritten_source);
    assert_eq!(tc.run_ok(&bin, 0, "unb_depth_base").trim(), "ok");
}
