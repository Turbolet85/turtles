//! Live `rustc --edition 2024` and OpenTelemetry `ManualReader` integration tests
//! verifying safety exclusions, `allow_unsafe` opt-in, exact 7/9 skip accounting,
//! inline test exclusions, and score-series break metrics.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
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
    HostCfg, REPORT_SCHEMA_VERSION, ScoreSeriesBreakReason, SkipCategory, SkipMetricCategory,
    WorkspaceRelPath,
};
use turtles_rewrite::{
    OperatorKind, OperatorRegistry, OperatorReplacement, RewriteConfig, RewriteMetrics,
    RewriteTargetRoot, SKIP_RULE_VERSION, ScoreSeriesDescriptor, SourceFile, WorkspaceFilter,
    WorkspaceRewriteConfig, detect_and_record_score_series_breaks, preview_workspace_mutations,
    rewrite_file,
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
                "#![forbid(unsafe_code)]\npub fn active_mutant() -> u32 { 0 }\npub fn record_reach(_id: u32) {}\n",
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

const UNIFIED_EXCLUSIONS_FIXTURE: &str = r#"#![deny(warnings)]

const CONST_ITEM: i32 = 1 + 2;
static STATIC_ITEM: i32 = 3 * 4;

#[repr(i32)]
enum Disc {
    Alpha = 1 + 1,
}

struct Holder<const N: usize = { 1 + 2 }>([u8; N]);

const fn const_add(a: i32, b: i32) -> i32 {
    a + b
}

const unsafe fn const_unsafe_add(a: i32, b: i32) -> i32 {
    a + b
}

unsafe fn unsafe_add(a: i32, b: i32) -> i32 {
    a + b
}

macro_rules! id_pat {
    ($v:pat) => {
        $v
    };
}

macro_rules! u8_ty {
    () => {
        u8
    };
}

macro_rules! make_zero {
    () => {
        0i32
    };
}

fn exercise_all_skips(x: i32, flag: bool, opt: Option<i32>) -> i32 {
    let c_expr = const { 2 + 2 };
    let _g: Holder<{ 2 + 2 }> = Holder([0; 4]);
    let arr: [u8; 1 + 1] = [0u8; 1 + 1];
    let _plain_arr: [u8; 4] = [0u8; 4];
    let _macro_ty: u8_ty!() = 1;

    let pat_score = match (x, flag) {
        (-1, true) => 10,
        (1..=3, false) => 20,
        (n, _) if n > 10 => n,
        (id_pat!(_), _) => 0,
    };

    let mut range_sum = 0i32;
    for i in 0..3 {
        range_sum += i;
    }

    let chain_val = if let Some(v) = opt && v > 0 {
        v
    } else {
        0
    };

    let min_i8 = -128i8;
    let raw_ptr: *const i32 = &raw const x;
    let unsafe_val = unsafe {
        let _ = const_unsafe_add(1, 2);
        unsafe_add(*raw_ptr, 1)
    };
    let macro_val = make_zero!();
    let disjoint_flags = (0x01i32 | 0x02i32) & 0x03i32;

    CONST_ITEM
        + STATIC_ITEM
        + (Disc::Alpha as i32)
        + const_add(c_expr, arr.len() as i32)
        + pat_score
        + range_sum
        + chain_val
        + (min_i8 as i32)
        + unsafe_val
        + macro_val
        + disjoint_flags
}

#[cfg(not(test))]
fn active_non_test_fn(v: i32) -> i32 {
    v + 5
}

#[cfg(target_os = "__nonexistent_os__")]
fn inactive_target_os_fn(v: i32) -> i32 {
    v + 99
}

#[cfg(test)]
mod excluded_mod {
    pub fn ignored() -> i32 {
        1 + 2
    }
}

#[test]
fn excluded_inline_test() {
    let _ = 3 + 4;
}

#[cfg_attr(all(), test)]
fn excluded_cfg_attr_test() {
    let _ = 5 + 6;
}

fn main() {
    println!(
        "{}|{}",
        exercise_all_skips(2, false, Some(2)),
        active_non_test_fn(10)
    );
}
"#;

#[test]
fn default_skips_unsafe_blocks_and_unsafe_fns_while_allow_unsafe_opts_in_live() {
    let tc = TestToolchain::new();
    let code = r#"#![deny(warnings)]

const unsafe fn const_unsafe_mul(a: i32, b: i32) -> i32 {
    a * b
}

unsafe fn unsafe_add(a: i32, b: i32) -> i32 {
    a + b
}

fn compute(x: i32) -> (i32, i32, i32) {
    let a = unsafe { const_unsafe_mul(3, 4) };
    let b = unsafe { unsafe_add(x, 2) };
    let c = unsafe {
        let p: *const i32 = &x;
        *p + 5
    };
    (a, b, c)
}

fn main() {
    println!("{:?}", compute(10));
}
"#;

    let source = SourceFile::from_text(rel("src/main.rs"), code.to_owned()).expect("valid source");

    // Default (`allow_unsafe = false`): zero mutants, 1 const_fn skip (`const unsafe fn`),
    // and 4 unsafe skips (`unsafe fn unsafe_add` + 3 `unsafe { ... }` blocks).
    let default_cfg = RewriteConfig::new("unsafe_pkg");
    assert!(!default_cfg.allow_unsafe);
    let mut default_id = 1;
    let default_out = rewrite_file(&source, &default_cfg, &mut default_id, None).unwrap();
    assert!(default_out.active_sites.is_empty());
    assert_eq!(default_out.rewritten_source, code);
    assert_eq!(default_out.skip_breakdown().const_fns, 1);
    assert_eq!(default_out.skip_breakdown().unsafe_sites, 4);
    assert_eq!(default_out.skips().const_context, 1);
    assert_eq!(default_out.skips().unsafe_block, 4);

    let default_bin = tc.compile("unsafe_default", &default_out.rewritten_source);
    assert_eq!(
        tc.run_ok(&default_bin, 0, "unsafe_def_base").trim(),
        "(12, 12, 15)"
    );

    // Opt-in (`allow_unsafe = true`): `unsafe fn unsafe_add` (`a + b`) and `*p + 5` are mutated,
    // while `const unsafe fn const_unsafe_mul` stays unconditionally skipped as `const_fn`.
    let opt_in_cfg = RewriteConfig::new("unsafe_pkg").with_allow_unsafe(true);
    let mut opt_in_id = 1;
    let opt_in_out = rewrite_file(&source, &opt_in_cfg, &mut opt_in_id, None).unwrap();
    assert_eq!(opt_in_out.skip_breakdown().const_fns, 1);
    assert_eq!(opt_in_out.skip_breakdown().unsafe_sites, 0);
    assert_eq!(opt_in_out.skips().const_context, 1);
    assert_eq!(opt_in_out.skips().unsafe_block, 0);
    assert_eq!(opt_in_out.active_sites.len(), 4);
    assert!(
        !opt_in_out
            .active_sites
            .iter()
            .any(|s| s.enclosing_item_path == "const_unsafe_mul"),
        "const unsafe fn must remain skipped even when allow_unsafe = true"
    );

    let opt_in_bin = tc.compile("unsafe_opt_in", &opt_in_out.rewritten_source);
    assert_eq!(
        tc.run_ok(&opt_in_bin, 0, "unsafe_opt_base").trim(),
        "(12, 12, 15)"
    );

    let unsafe_fn_sub = opt_in_out
        .active_sites
        .iter()
        .find(|s| s.enclosing_item_path == "unsafe_add" && s.replacement.label == "-")
        .expect("expected unsafe_add + -> - mutant");
    assert_eq!(
        tc.run_ok(&opt_in_bin, unsafe_fn_sub.id.get(), "unsafe_fn_sub")
            .trim(),
        "(12, 8, 15)"
    );

    let unsafe_block_sub = opt_in_out
        .active_sites
        .iter()
        .find(|s| s.enclosing_item_path == "compute" && s.replacement.label == "-")
        .expect("expected unsafe block *p + 5 -> - mutant");
    assert_eq!(
        tc.run_ok(&opt_in_bin, unsafe_block_sub.id.get(), "unsafe_blk_sub")
            .trim(),
        "(12, 12, 5)"
    );
}

#[test]
fn unified_rust_2024_fixture_accounts_all_7_skip_categories_9_metric_labels_and_inline_tests() {
    let tc = TestToolchain::new();
    let source = SourceFile::from_text(rel("src/main.rs"), UNIFIED_EXCLUSIONS_FIXTURE.to_owned())
        .expect("valid unified fixture");
    let cfg = RewriteConfig::new("exclusions_pkg").with_host_cfg(HostCfg::current_process());
    let mut next_id = 1;
    let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

    // Active `#[cfg(not(test))]` function must be mutated while all 3 inline test items are excluded.
    assert!(
        out.active_sites
            .iter()
            .any(|s| s.enclosing_item_path == "active_non_test_fn"
                && s.operator == OperatorKind::Add)
    );
    assert!(
        !out.active_sites
            .iter()
            .any(|s| s.enclosing_item_path.contains("excluded_"))
    );
    assert_eq!(out.excluded_test_items(), 3);

    let bd = out.skip_breakdown();
    let skips = out.skips();

    // Const items: CONST_ITEM (1) + Disc::Alpha (1) + Holder const param default (1)
    //            + Expr::Const c_expr (1) + Holder<{ 2 + 2 }> const generic arg (1) = 5
    assert_eq!(bd.const_items, 5);
    // Static items: STATIC_ITEM = 1
    assert_eq!(bd.static_items, 1);
    // Const fns: const_add (1) + const_unsafe_add (1) = 2
    assert_eq!(bd.const_fns, 2);
    // Array lens: [u8; 1 + 1] type (1) + [0u8; 1 + 1] repeat (1) = 2 (plain [u8; 4] / [0u8; 4] = 0)
    assert_eq!(bd.array_len, 2);
    // Patterns: -1 (Pat::Lit neg int) + true (Pat::Lit bool) + 1..=3 (Pat::Range)
    //         + false (Pat::Lit bool) = 4
    assert_eq!(bd.pattern, 4);
    // Match guards: (n, _) if n > 10 = 1
    assert_eq!(bd.match_guard, 1);
    // Unsafe: unsafe fn unsafe_add (1) + unsafe { ... } block (1) = 2
    assert_eq!(bd.unsafe_sites, 2);
    // Macros: 3 macro_rules! Item::Macro + u8_ty!() Type::Macro + id_pat!(_) Pat::Macro
    //       + make_zero!() Expr::Macro + println!(...) Expr::Macro = 7
    assert_eq!(bd.macro_sites, 7);
    // Non-switchable ops: 0..3 (Expr::Range) + let-chain `&&` + -128i8 (signed-min)
    //                   + &raw const x (Expr::RawAddr) = 4
    assert_eq!(bd.non_switchable, 4);
    // Disjoint bitflag: `0x01i32 | 0x02i32` suppresses `| -> ^` = 1
    assert_eq!(bd.disjoint_bitflag, 1);
    // Inactive host cfg: `#[cfg(target_os = "__nonexistent_os__")] fn inactive_target_os_fn` = 1
    assert_eq!(bd.inactive_cfg, 1);

    for cat in SkipMetricCategory::ALL {
        assert!(
            bd.get(cat) >= 1,
            "unified fixture must exercise every SkipMetricCategory label: missing {cat:?}"
        );
    }
    for cat in SkipCategory::ALL {
        assert!(
            skips.get(cat) >= 1,
            "unified fixture must exercise every SkipCategory field: missing {cat:?}"
        );
    }

    assert_eq!(skips.const_context, 8);
    assert_eq!(skips.array_length, 2);
    assert_eq!(skips.pattern, 4);
    assert_eq!(skips.match_guard, 1);
    assert_eq!(skips.unsafe_block, 2);
    assert_eq!(skips.macro_invocation, 7);
    assert_eq!(skips.non_switchable_operator, 4);
    assert_eq!(skips.disjoint_bitflag, 1);
    assert_eq!(skips.inactive_cfg, 1);
    assert_eq!(bd.total(), skips.total());
    assert_eq!(skips.total(), 30);

    let bin = tc.compile("unified_exclusions", &out.rewritten_source);
    let baseline = tc.run_ok(&bin, 0, "unified_base");
    assert_eq!(baseline.trim(), "-74|15");

    let non_test_sub = out
        .active_sites
        .iter()
        .find(|s| s.enclosing_item_path == "active_non_test_fn" && s.replacement.label == "-")
        .expect("found active_non_test_fn + -> - mutant");
    assert_eq!(
        tc.run_ok(&bin, non_test_sub.id.get(), "unified_non_test_sub")
            .trim(),
        "-74|5"
    );

    // Also verify `Pat::Const` syntax (parsed by `syn`) maps to `SkipMetricCategory::Pattern`.
    let const_pat_src = SourceFile::from_text(
        rel("src/const_pat.rs"),
        "pub fn f(x: i32) -> i32 { match x { const { 1 + 1 } => 1, _ => 0 } }\n".to_owned(),
    )
    .expect("valid syn Pat::Const syntax");
    let mut const_pat_id = 1;
    let const_pat_out = rewrite_file(&const_pat_src, &cfg, &mut const_pat_id, None).unwrap();
    assert!(const_pat_out.active_sites.is_empty());
    assert_eq!(const_pat_out.skip_breakdown().pattern, 1);
    assert_eq!(const_pat_out.skips().pattern, 1);
}

#[test]
fn manual_reader_records_all_9_skip_labels_and_all_4_score_series_break_reasons() {
    let reader = SharedTestReader(Arc::new(ManualReader::builder().build()));
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-rewrite-safety-test");
    let metrics = RewriteMetrics::new(&meter);

    let source = SourceFile::from_text(rel("src/main.rs"), UNIFIED_EXCLUSIONS_FIXTURE.to_owned())
        .expect("valid unified fixture");
    let base_cfg = RewriteConfig::new("otel_pkg").with_host_cfg(HostCfg::current_process());
    let mut next_id = 1;
    let out = rewrite_file(&source, &base_cfg, &mut next_id, Some(&metrics)).unwrap();

    // Identical descriptors emit zero score_series_break_total increments.
    let base_desc = base_cfg.score_series_descriptor(REPORT_SCHEMA_VERSION);
    let same_desc = base_cfg.score_series_descriptor(REPORT_SCHEMA_VERSION);
    assert_eq!(
        detect_and_record_score_series_breaks(&base_desc, &same_desc, Some(&metrics)),
        None
    );

    let breaks_before = collect_u64_counter_by_attr(
        &reader,
        "turtles.rewrite.score_series_break_total",
        "reason",
    );
    assert!(
        breaks_before.is_empty(),
        "identical score series descriptors must not emit break metrics: {breaks_before:?}"
    );

    // Emit a transition hitting all 4 closed `ScoreSeriesBreakReason` labels.
    let changed_registry = OperatorRegistry::default_v1()
        .with_replacements(OperatorKind::BoolTrue, vec![])
        .with_replacements(
            OperatorKind::Eq,
            vec![OperatorReplacement::op("!="), OperatorReplacement::op("<")],
        );
    let next_desc = ScoreSeriesDescriptor::new(
        REPORT_SCHEMA_VERSION + 1,
        SKIP_RULE_VERSION + 1,
        true,
        &changed_registry,
    );
    let detected = detect_and_record_score_series_breaks(&base_desc, &next_desc, Some(&metrics))
        .expect("expected break across all 4 reasons");
    assert_eq!(detected.reasons, ScoreSeriesBreakReason::ALL.to_vec());

    let skip_counts =
        collect_u64_counter_by_attr(&reader, "turtles.rewrite.skips_total", "category");
    assert_eq!(skip_counts.len(), SkipMetricCategory::ALL.len());
    for (cat, expected) in out.skip_breakdown().entries() {
        assert_eq!(
            skip_counts.get(cat.as_str()).copied(),
            Some(expected),
            "mismatch for OTel skip label {}",
            cat.as_str()
        );
    }

    let break_counts = collect_u64_counter_by_attr(
        &reader,
        "turtles.rewrite.score_series_break_total",
        "reason",
    );
    assert_eq!(break_counts.len(), ScoreSeriesBreakReason::ALL.len());
    for reason in ScoreSeriesBreakReason::ALL {
        assert_eq!(
            break_counts.get(reason.as_str()).copied(),
            Some(1),
            "expected count 1 for OTel break reason {}",
            reason.as_str()
        );
    }

    let _ = provider.shutdown();
}

#[test]
fn inactive_host_cfg_skips_inactive_subtrees_and_fails_open_on_unknown() {
    let linux_cfg = HostCfg::parse_rustc_print_cfg(
        "unix\ntarget_os=\"linux\"\ntarget_family=\"unix\"\ntarget_arch=\"x86_64\"\n",
    );
    let windows_cfg = HostCfg::parse_rustc_print_cfg(
        "windows\ntarget_os=\"windows\"\ntarget_family=\"windows\"\ntarget_arch=\"x86_64\"\n",
    );

    let code = r#"
#[cfg(unix)]
pub fn unix_only(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(windows)]
pub fn windows_only(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(all(windows, feature = "extra"))]
pub fn windows_and_feature(a: i32) -> i32 {
    a + 1
}

#[cfg(feature = "extra")]
pub fn feature_gated(a: i32) -> i32 {
    a + 1
}

#[cfg(not(feature = "extra"))]
pub fn not_feature_gated(a: i32) -> i32 {
    a + 1
}

#[cfg(any(windows, feature = "extra"))]
pub fn any_windows_or_feature(a: i32) -> i32 {
    a + 1
}

#[cfg(test)]
pub fn inline_test_fn(a: i32) -> i32 {
    a + 1
}

#[cfg(all(test, windows))]
pub fn inline_test_and_windows(a: i32) -> i32 {
    a + 1
}

pub fn mixed_subtrees(x: i32) -> i32 {
    #[cfg(windows)]
    let _win_stmt = x + 10;
    let arm_val = match x {
        #[cfg(windows)]
        0 => x + 20,
        other => other + 1,
    };
    #[cfg(windows)]
    {
        let _ = x + 30;
    }
    arm_val
}
"#;
    let source = SourceFile::from_text(rel("src/lib.rs"), code.to_owned()).unwrap();

    // Evaluate against Linux host cfg.
    let linux_rw = RewriteConfig::new("cfg_pkg").with_host_cfg(linux_cfg.clone());
    let mut id = 1;
    let linux_out = rewrite_file(&source, &linux_rw, &mut id, None).unwrap();
    let linux_paths: Vec<&str> = linux_out
        .active_sites
        .iter()
        .map(|s| s.enclosing_item_path.as_str())
        .collect();
    assert!(linux_paths.contains(&"unix_only"));
    assert!(linux_paths.contains(&"feature_gated"));
    assert!(linux_paths.contains(&"not_feature_gated"));
    assert!(linux_paths.contains(&"any_windows_or_feature"));
    assert!(linux_paths.contains(&"mixed_subtrees"));
    assert!(!linux_paths.contains(&"windows_only"));
    assert!(!linux_paths.contains(&"windows_and_feature"));
    assert!(!linux_paths.contains(&"inline_test_fn"));
    assert!(!linux_paths.contains(&"inline_test_and_windows"));
    assert_eq!(linux_out.excluded_test_items(), 2);
    // Skipped inactive cfg items/subtrees on Linux:
    // windows_only (1) + windows_and_feature (1) + _win_stmt (1) + match arm (1) + block expr (1) = 5.
    assert_eq!(linux_out.skip_breakdown().inactive_cfg, 5);
    assert_eq!(linux_out.skips().inactive_cfg, 5);
    assert!(
        linux_out
            .plan
            .recorded_skips()
            .iter()
            .filter(|s| s.category == SkipMetricCategory::InactiveCfg)
            .all(|s| s.start_line >= 1 && s.end_line >= s.start_line)
    );

    // Evaluate against Windows host cfg: unix_only is skipped while windows_only stays active.
    let win_rw = RewriteConfig::new("cfg_pkg").with_host_cfg(windows_cfg);
    let mut win_id = 1;
    let win_out = rewrite_file(&source, &win_rw, &mut win_id, None).unwrap();
    let win_paths: Vec<&str> = win_out
        .active_sites
        .iter()
        .map(|s| s.enclosing_item_path.as_str())
        .collect();
    assert!(win_paths.contains(&"windows_only"));
    assert!(win_paths.contains(&"windows_and_feature"));
    assert!(!win_paths.contains(&"unix_only"));
    assert_eq!(win_out.skip_breakdown().inactive_cfg, 1);

    // File-level inner `#![cfg(windows)]` excludes the entire file on Linux.
    let inner_cfg_src = SourceFile::from_text(
        rel("src/win_inner.rs"),
        "#![cfg(windows)]\npub fn f(a: i32) -> i32 { a + 1 }\n".to_owned(),
    )
    .unwrap();
    let mut inner_id = 1;
    let inner_out = rewrite_file(&inner_cfg_src, &linux_rw, &mut inner_id, None).unwrap();
    assert!(inner_out.active_sites.is_empty());
    assert_eq!(inner_out.skips().inactive_cfg, 1);

    // Out-of-line `#[cfg(windows)] mod win_only;` is NOT crawled in workspace planning on Linux.
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::write(
        ws.path().join("src/lib.rs"),
        "#[cfg(windows)]\nmod win_only;\npub fn active(a: i32) -> i32 { a + 1 }\n",
    )
    .unwrap();
    fs::write(
        ws.path().join("src/win_only.rs"),
        "pub fn excluded(a: i32) -> i32 { a + 1 }\n",
    )
    .unwrap();

    let preview = preview_workspace_mutations(
        ws.path(),
        &[RewriteTargetRoot {
            package_name: "demo".to_owned(),
            root_file: rel("src/lib.rs"),
        }],
        &WorkspaceRewriteConfig {
            host_cfg: Some(linux_cfg),
            ..WorkspaceRewriteConfig::default()
        },
        &WorkspaceFilter::default(),
    )
    .unwrap();
    assert_eq!(preview.in_scope_files, vec![rel("src/lib.rs")]);
    assert_eq!(preview.skips_by_category.inactive_cfg, 1);
    assert!(
        preview
            .candidate_sites
            .iter()
            .all(|s| s.file.as_str() == "src/lib.rs")
    );
}
