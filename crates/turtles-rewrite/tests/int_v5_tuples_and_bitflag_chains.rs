//! Live `rustc --edition 2024` and OpenTelemetry `ManualReader` integration tests
//! verifying bounded tuple `DefaultFallback` Cartesian synthesis (`fn_tuple_cartesian_cap`)
//! and fail-closed multi-operand disjoint bitflag chain suppression (`disjoint_bitflag`).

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
use turtles_model::{MutantId, SkipMetricCategory, WorkspaceRelPath};
use turtles_rewrite::{
    MAX_FN_VALUE_CANDIDATES_PER_FN, MAX_FN_VALUE_TUPLE_DEFAULT_CANDIDATES, OperatorKind,
    RewriteConfig, RewriteMetrics, SourceFile, rewrite_file, rewrite_file_with_disabled,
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

    fn compile(&self, name: &str, source_code: &str) -> PathBuf {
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
            RunOutcome::Exited { status, .. } if status.success() => bin_path,
            RunOutcome::Exited { stderr, .. } => {
                panic!(
                    "rustc failed to compile {name}:\n--- SOURCE ---\n{source_code}\n--- STDERR ---\n{stderr}"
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

fn collect_u64_counter_by_attr(
    reader: &SharedTestReader,
    metric_name: &str,
    attr_key: &str,
) -> BTreeMap<String, u64> {
    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).expect("collect metrics");

    let mut counts = BTreeMap::new();
    for scope_metrics in rm.scope_metrics() {
        for metric in scope_metrics.metrics() {
            if metric.name() == metric_name
                && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
            {
                for dp in sum.data_points() {
                    let label = dp
                        .attributes()
                        .find(|kv| kv.key.as_str() == attr_key)
                        .expect("expected closed enum attribute on counter")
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
fn bounded_tuple_default_fallback_synthesis_compiles_executes_and_emits_otel_skips() {
    assert_eq!(MAX_FN_VALUE_TUPLE_DEFAULT_CANDIDATES, 1);
    let tc = TestToolchain::new();

    // Fixture 1: HasDefault structs inside tuples & nested containers + concrete (i32, i32, i32).
    let default_fixture = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

#[derive(Debug, Default, PartialEq, Eq)]
struct HasDefault(i32);

#[derive(Debug, Default, PartialEq, Eq)]
struct HasDefaultA(u8);

#[derive(Debug, Default, PartialEq, Eq)]
struct HasDefaultB(u8);

fn pair_i32_default(a: i32, b: i32) -> (i32, i32, HasDefault) {
    (a, b, HasDefault(a + b))
}

fn opt_pair(flag: bool) -> Option<(bool, HasDefault)> {
    Some((flag, HasDefault(7)))
}

fn res_pair(v: u8) -> Result<(u8, HasDefault), ()> {
    Ok((v, HasDefault(i32::from(v))))
}

fn vec_pair(flag: bool) -> Vec<(bool, HasDefault)> {
    vec![(flag, HasDefault(9))]
}

fn two_defaults() -> (HasDefaultA, HasDefaultB) {
    (HasDefaultA(1), HasDefaultB(2))
}

fn concrete_triple(x: i32) -> (i32, i32, i32) {
    (x, x + 1, x + 2)
}

fn main() {
    let a = pair_i32_default(2, 3);
    let b = opt_pair(false);
    let c = res_pair(4).unwrap();
    let d = vec_pair(false);
    let e = two_defaults();
    let f = concrete_triple(10);
    println!("{a:?}|{b:?}|{c:?}|{d:?}|{e:?}|{f:?}");
}
"#;

    let reader = SharedTestReader(Arc::new(ManualReader::builder().build()));
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-rewrite-v5-tuple-test");
    let metrics = RewriteMetrics::new(&meter);

    let source = SourceFile::from_text(rel("src/main.rs"), default_fixture.to_owned()).unwrap();
    let cfg = RewriteConfig::new("tuple_default_pkg");
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, Some(&metrics)).unwrap();

    let fn_sites_for = |name: &str| -> Vec<&str> {
        out.active_sites
            .iter()
            .filter(|s| s.operator == OperatorKind::FnValue && s.enclosing_item_path == name)
            .map(|s| s.replacement.label.as_ref())
            .collect()
    };

    assert_eq!(
        fn_sites_for("pair_i32_default"),
        vec!["(0, 0, ::core::default::Default::default())"]
    );
    assert_eq!(
        fn_sites_for("opt_pair"),
        vec![
            "::core::option::Option::None",
            "::core::option::Option::Some((true, ::core::default::Default::default()))",
        ]
    );
    assert_eq!(
        fn_sites_for("res_pair"),
        vec!["::core::result::Result::Ok((0, ::core::default::Default::default()))"]
    );
    assert_eq!(
        fn_sites_for("vec_pair"),
        vec![
            "::std::vec::Vec::new()",
            "::std::vec![(true, ::core::default::Default::default())]",
        ]
    );
    assert_eq!(
        fn_sites_for("two_defaults"),
        vec!["(::core::default::Default::default(), ::core::default::Default::default())"]
    );
    assert_eq!(
        fn_sites_for("concrete_triple").len(),
        MAX_FN_VALUE_CANDIDATES_PER_FN
    );

    // 4 capped functions: pair_i32_default, opt_pair, res_pair, vec_pair.
    // two_defaults (1 combination) and concrete_triple (pure concrete) are NOT capped.
    assert_eq!(out.skip_breakdown().fn_tuple_cartesian_cap, 4);
    assert_eq!(out.skips().fn_value_excluded, 4);

    let skip_counts =
        collect_u64_counter_by_attr(&reader, "turtles.rewrite.skips_total", "category");
    assert_eq!(
        skip_counts
            .get(SkipMetricCategory::FnTupleCartesianCap.as_str())
            .copied(),
        Some(4)
    );

    // Live compile and execute baseline + one capped tuple mutant.
    let bin = tc.compile("tuple_default_live", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "tuple_default_base");
    assert!(baseline.contains("(2, 3, HasDefault(5))"));

    let pair_mutant = out
        .active_sites
        .iter()
        .find(|s| {
            s.operator == OperatorKind::FnValue && s.enclosing_item_path == "pair_i32_default"
        })
        .expect("pair_i32_default mutant");
    let mutated = tc.run_ok(&bin, pair_mutant.id.get(), "tuple_default_mut");
    assert!(mutated.contains("(0, 0, HasDefault(0))"));

    // Fixture 2: Non-Default structs inside tuples — disabling ONLY the 3 Default::default()
    // fallback mutants leaves all 3 concrete `(None, 0|1|-1)` mutants compiling and executing cleanly.
    let non_default_fixture = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

#[derive(Debug)]
struct NonDefault(u8);

#[derive(Debug)]
struct NonDefaultA(u8);

#[derive(Debug)]
struct NonDefaultB(u8);

fn mixed_non_default(flag: bool, n: u8) -> (bool, u8, NonDefault) {
    (flag, n, NonDefault(n))
}

fn opt_non_default_tuple(n: i32) -> (Option<NonDefault>, i32) {
    (Some(NonDefault(1)), n)
}

fn pair_non_default() -> (NonDefaultA, NonDefaultB) {
    (NonDefaultA(1), NonDefaultB(2))
}

fn main() {
    let a = mixed_non_default(false, 5);
    let b = opt_non_default_tuple(7);
    let c = pair_non_default();
    let _ = (a.2.0, c.0.0, c.1.0);
    println!("{a:?}|{b:?}|{c:?}");
}
"#;

    let nd_source =
        SourceFile::from_text(rel("src/main.rs"), non_default_fixture.to_owned()).unwrap();
    let mut nd_id = 1;
    let nd_out = rewrite_file(&nd_source, &cfg, &mut nd_id, None).unwrap();

    // 2 capped functions: mixed_non_default (4->1) and opt_non_default_tuple (3 fallback -> 1).
    // pair_non_default has only 1 combination so it is not capped.
    assert_eq!(nd_out.skip_breakdown().fn_tuple_cartesian_cap, 2);

    let default_bearing_ids: BTreeSet<MutantId> = nd_out
        .active_sites
        .iter()
        .filter(|s| {
            s.operator == OperatorKind::FnValue
                && s.replacement
                    .label
                    .contains("::core::default::Default::default()")
        })
        .map(|s| s.id)
        .collect();
    // Exactly 1 fallback mutant per non-Default tuple function (3 total instead of 8+).
    assert_eq!(default_bearing_ids.len(), 3);

    let pruned =
        rewrite_file_with_disabled(&nd_source, &nd_out.plan, &default_bearing_ids).unwrap();
    let concrete_opt_mutants: Vec<_> = pruned
        .active_sites
        .iter()
        .filter(|s| {
            s.operator == OperatorKind::FnValue && s.enclosing_item_path == "opt_non_default_tuple"
        })
        .collect();
    assert_eq!(concrete_opt_mutants.len(), 3);

    let nd_bin = tc.compile("tuple_non_default_pruned", &pruned.rewritten_source);
    let nd_base = tc.run_ok(&nd_bin, 0, "tuple_nd_base");
    assert!(nd_base.contains("(Some(NonDefault(1)), 7)"));

    let none_neg_one = concrete_opt_mutants
        .iter()
        .find(|s| s.replacement.label == "(::core::option::Option::None, -1)")
        .expect("concrete (None, -1) mutant retained");
    let nd_mut = tc.run_ok(&nd_bin, none_neg_one.id.get(), "tuple_nd_mut");
    assert!(nd_mut.contains("(None, -1)"));

    let _ = provider.shutdown();
}

#[test]
fn multi_operand_bitflag_chains_suppress_pure_chains_fail_closed_on_tainted_and_isolate_nested() {
    let tc = TestToolchain::new();

    let fixture = r#"#![forbid(unsafe_code)]
#![deny(warnings)]

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct OFlags(u32);

impl OFlags {
    const RDONLY: Self = Self(0x01);
    const CLOEXEC: Self = Self(0x02);
    const NOFOLLOW: Self = Self(0x04);
    const DIRECTORY: Self = Self(0x08);
    const NONBLOCK: Self = Self(0x10);
    const RWX: Self = Self(0x07);
    const ALL: Self = Self(0x1f);

    const fn bits(self) -> u32 {
        self.0
    }
}

impl core::ops::BitOr for OFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
}
impl core::ops::BitAnd for OFlags {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self { Self(self.0 & rhs.0) }
}
impl core::ops::BitXor for OFlags {
    type Output = Self;
    fn bitxor(self, rhs: Self) -> Self { Self(self.0 ^ rhs.0) }
}
impl core::ops::BitOrAssign for OFlags {
    fn bitor_assign(&mut self, rhs: Self) { self.0 |= rhs.0; }
}
impl core::ops::BitAndAssign for OFlags {
    fn bitand_assign(&mut self, rhs: Self) { self.0 &= rhs.0; }
}
impl core::ops::BitXorAssign for OFlags {
    fn bitxor_assign(&mut self, rhs: Self) { self.0 ^= rhs.0; }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ResolveFlags(u32);

impl ResolveFlags {
    const BENEATH: Self = Self(0x01);
    const NO_SYMLINKS: Self = Self(0x02);
    const NO_MAGICLINKS: Self = Self(0x04);
    const NO_XDEV: Self = Self(0x08);
    const ANY: Self = Self(0x0f);

    const fn bits(self) -> u32 {
        self.0
    }
}

impl core::ops::BitOr for ResolveFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
}
impl core::ops::BitAnd for ResolveFlags {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self { Self(self.0 & rhs.0) }
}
impl core::ops::BitXor for ResolveFlags {
    type Output = Self;
    fn bitxor(self, rhs: Self) -> Self { Self(self.0 ^ rhs.0) }
}

fn pure_oflags_chain() -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::NONBLOCK
}

fn pure_resolve_chain() -> ResolveFlags {
    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV
}

fn pure_bits_chain() -> u32 {
    OFlags::RDONLY.bits() | OFlags::CLOEXEC.bits() | OFlags::NOFOLLOW.bits()
}

fn bitor_assign_kept() -> OFlags {
    let mut f = OFlags::RDONLY;
    f |= OFlags::CLOEXEC;
    f
}

fn tainted_duplicate() -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::RDONLY
}

fn tainted_composite_rwx() -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::RWX
}

fn tainted_composite_all() -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::ALL
}

fn tainted_composite_any() -> ResolveFlags {
    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::ANY
}

fn tainted_mixed_prefix() -> u32 {
    OFlags::RDONLY.bits() | OFlags::CLOEXEC.bits() | ResolveFlags::BENEATH.bits()
}

fn tainted_mixed_bits_and_plain(extra: u32) -> u32 {
    let _ = extra;
    OFlags::RDONLY.bits() | OFlags::CLOEXEC.bits() | 0x20u32
}

fn tainted_dynamic(dyn_flags: OFlags) -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | dyn_flags
}

fn pass_through(f: OFlags) -> OFlags {
    f
}

fn nested_call_isolated(dyn_flags: OFlags) -> OFlags {
    pass_through(OFlags::RDONLY | OFlags::CLOEXEC) | dyn_flags
}

fn main() {
    let v = (
        pure_oflags_chain().bits(),
        pure_resolve_chain().bits(),
        pure_bits_chain(),
        bitor_assign_kept().bits(),
        tainted_duplicate().bits(),
        tainted_composite_rwx().bits(),
        tainted_composite_all().bits(),
        tainted_composite_any().bits(),
        tainted_mixed_prefix(),
        tainted_mixed_bits_and_plain(0),
        tainted_dynamic(OFlags::NONBLOCK).bits(),
        nested_call_isolated(OFlags::NONBLOCK).bits(),
    );
    println!("{v:?}");
}
"#;

    let reader = SharedTestReader(Arc::new(ManualReader::builder().build()));
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-rewrite-v5-bitflag-test");
    let metrics = RewriteMetrics::new(&meter);

    let source = SourceFile::from_text(rel("src/main.rs"), fixture.to_owned()).unwrap();
    let cfg = RewriteConfig::new("bitflag_chains_pkg");
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, Some(&metrics)).unwrap();

    let bitor_replacements_for = |name: &str| -> Vec<&str> {
        out.active_sites
            .iter()
            .filter(|s| s.enclosing_item_path == name && s.operator == OperatorKind::BitOr)
            .map(|s| s.replacement.label.as_ref())
            .collect()
    };

    // Pure chains: every `|` suppresses `| -> ^` while keeping `| -> &`.
    assert_eq!(
        bitor_replacements_for("pure_oflags_chain"),
        vec!["&", "&", "&", "&"]
    );
    assert_eq!(
        bitor_replacements_for("pure_resolve_chain"),
        vec!["&", "&", "&"]
    );
    assert_eq!(bitor_replacements_for("pure_bits_chain"), vec!["&", "&"]);

    // `|=` is untouched by disjoint bitflag suppression (retains both `&=` and `^=`).
    let assign_repls: Vec<&str> = out
        .active_sites
        .iter()
        .filter(|s| {
            s.enclosing_item_path == "bitor_assign_kept" && s.operator == OperatorKind::BitOrAssign
        })
        .map(|s| s.replacement.label.as_ref())
        .collect();
    assert_eq!(assign_repls, vec!["&=", "^="]);

    // Tainted 3-operand chains (2 `|` operators each): zero inner `|` nodes suppressed,
    // so both `|` operators retain both `&` and `^` (4 BitOr sites each).
    for tainted_fn in [
        "tainted_duplicate",
        "tainted_composite_rwx",
        "tainted_composite_all",
        "tainted_composite_any",
        "tainted_mixed_prefix",
        "tainted_mixed_bits_and_plain",
        "tainted_dynamic",
    ] {
        assert_eq!(
            bitor_replacements_for(tainted_fn),
            vec!["&", "^", "&", "^"],
            "tainted chain {tainted_fn} must not suppress inner `| -> ^`"
        );
    }

    // Isolated nested call argument `pass_through(OFlags::RDONLY | OFlags::CLOEXEC) | dyn_flags`:
    // outer `|` retains `&` and `^`, while isolated inner argument `|` suppresses `^` (only `&`).
    assert_eq!(
        bitor_replacements_for("nested_call_isolated"),
        vec!["&", "^", "&"]
    );

    // Total disjoint_bitflag skips: 4 (pure_oflags) + 3 (pure_resolve) + 2 (pure_bits) + 1 (nested_call_isolated inner) = 10.
    assert_eq!(out.skip_breakdown().disjoint_bitflag, 10);
    assert_eq!(out.skips().disjoint_bitflag, 10);

    let skip_counts =
        collect_u64_counter_by_attr(&reader, "turtles.rewrite.skips_total", "category");
    assert_eq!(
        skip_counts
            .get(SkipMetricCategory::DisjointBitflag.as_str())
            .copied(),
        Some(10)
    );

    // Live compile and execute rewritten Rust 2024 binary.
    let bin = tc.compile("bitflag_chains_live", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "bitflag_base");
    assert_eq!(
        baseline.trim(),
        "(31, 15, 7, 3, 3, 7, 31, 15, 3, 35, 19, 19)"
    );

    // Active `| -> &` mutant in pure_oflags_chain changes its result live.
    let pure_and_mutant = out
        .active_sites
        .iter()
        .find(|s| {
            s.enclosing_item_path == "pure_oflags_chain"
                && s.operator == OperatorKind::BitOr
                && s.replacement.label == "&"
        })
        .expect("pure_oflags_chain | -> & mutant");
    let pure_mut_out = tc.run_ok(&bin, pure_and_mutant.id.get(), "bitflag_pure_and");
    assert_ne!(pure_mut_out.trim(), baseline.trim());

    // Active `| -> ^` mutant in tainted_duplicate (where RDONLY appears twice) changes 3 -> 2 live.
    let dup_xor_mutant = out
        .active_sites
        .iter()
        .find(|s| {
            s.enclosing_item_path == "tainted_duplicate"
                && s.operator == OperatorKind::BitOr
                && s.replacement.label == "^"
        })
        .expect("tainted_duplicate | -> ^ mutant");
    let dup_mut_out = tc.run_ok(&bin, dup_xor_mutant.id.get(), "bitflag_dup_xor");
    assert_eq!(
        dup_mut_out.trim(),
        "(31, 15, 7, 3, 2, 7, 31, 15, 3, 35, 19, 19)"
    );

    let _ = provider.shutdown();
}
