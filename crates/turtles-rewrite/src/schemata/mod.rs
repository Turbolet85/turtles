//! Bounded 8 MiB stack AST parsing, iterative-worklist traversal, and
//! line-preserving switch-native mutant schemata generation.

mod attrs;
mod collect;
mod render;
mod visit_expr;
mod visit_types;

use std::collections::BTreeSet;
use std::time::Instant;

use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Histogram, Meter};
use tracing::info_span;
use turtles_model::{
    AttributionSpan, Fingerprint, HostCfg, MAX_WORKSPACE_MUTANT_SITES, MutantId, ScoreSeriesBreak,
    ScoreSeriesBreakReason, SkipMetricCategory, SkipsByCategory, UserExclusionKind,
    WorkspaceRelPath,
};

use crate::RewriteError;
use crate::diff::DiffScope;
use crate::exclusions::{
    SKIP_RULE_VERSION, ScoreSeriesDescriptor, SkipBreakdown, detect_score_series_breaks,
};
use crate::operators::{OperatorKind, OperatorRegistry, OperatorReplacement};
use crate::source::{SourceFile, SourceLocation, SourceSpan, TextEdit};

/// Stack size (8 MiB) for the dedicated `syn::parse_file` worker thread.
pub const PARSE_THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;

/// Explicit histogram bucket boundaries (ms per 1,000 lines of code) for `turtles.rewrite.per_kloc_ms`.
pub const REWRITE_PER_KLOC_MS_BUCKETS: [f64; 9] =
    [2.0, 5.0, 10.0, 15.0, 20.0, 25.0, 35.0, 50.0, 100.0];

/// Configuration controlling mutant generation for a Rust source file.
#[derive(Debug, Clone)]
pub struct RewriteConfig {
    pub package_name: String,
    pub registry: OperatorRegistry,
    pub max_workspace_sites: u32,
    pub allow_unsafe: bool,
    pub skip_rule_version: u32,
    pub host_cfg: Option<HostCfg>,
}

impl RewriteConfig {
    pub fn new(package_name: impl Into<String>) -> Self {
        Self {
            package_name: package_name.into(),
            registry: OperatorRegistry::default_v1(),
            max_workspace_sites: MAX_WORKSPACE_MUTANT_SITES,
            allow_unsafe: false,
            skip_rule_version: SKIP_RULE_VERSION,
            host_cfg: None,
        }
    }

    pub fn with_allow_unsafe(mut self, allow_unsafe: bool) -> Self {
        self.allow_unsafe = allow_unsafe;
        self
    }

    pub fn with_host_cfg(mut self, host_cfg: HostCfg) -> Self {
        self.host_cfg = Some(host_cfg);
        self
    }

    pub fn score_series_descriptor(&self, schema_version: u32) -> ScoreSeriesDescriptor {
        ScoreSeriesDescriptor::new(
            schema_version,
            self.skip_rule_version,
            self.allow_unsafe,
            &self.registry,
        )
    }
}

/// Caller-injected OpenTelemetry metrics handle for `turtles-rewrite` (zero SDK initialization).
#[derive(Debug, Clone)]
pub struct RewriteMetrics {
    per_kloc_ms: Histogram<f64>,
    skips_total: Counter<u64>,
    score_series_break_total: Counter<u64>,
}

impl RewriteMetrics {
    pub fn new(meter: &Meter) -> Self {
        let per_kloc_ms = meter
            .f64_histogram("turtles.rewrite.per_kloc_ms")
            .with_description("Source rewrite latency in milliseconds per 1,000 lines of code")
            .with_unit("ms/kloc")
            .with_boundaries(REWRITE_PER_KLOC_MS_BUCKETS.to_vec())
            .build();
        let skips_total = meter
            .u64_counter("turtles.rewrite.skips_total")
            .with_description("Count of AST sites excluded from mutant generation by skip category")
            .build();
        let score_series_break_total = meter
            .u64_counter("turtles.rewrite.score_series_break_total")
            .with_description("Count of detected mutation score-series breaks by reason")
            .build();
        Self {
            per_kloc_ms,
            skips_total,
            score_series_break_total,
        }
    }

    pub fn record_per_kloc_ms(&self, value_ms_per_kloc: f64) {
        self.per_kloc_ms.record(value_ms_per_kloc, &[]);
    }

    pub fn record_skips(&self, breakdown: &SkipBreakdown) {
        for (category, count) in breakdown.entries() {
            if count > 0 {
                self.skips_total
                    .add(count, &[KeyValue::new("category", category.as_str())]);
            }
        }
    }

    pub fn record_user_exclusion(&self, kind: UserExclusionKind, count: u64) {
        if count > 0 {
            self.skips_total
                .add(count, &[KeyValue::new("category", kind.as_str())]);
        }
    }

    pub fn record_score_series_break(&self, series_break: &ScoreSeriesBreak) {
        for &reason in &series_break.reasons {
            self.record_score_series_break_reason(reason);
        }
    }

    pub fn record_score_series_break_reason(&self, reason: ScoreSeriesBreakReason) {
        self.score_series_break_total
            .add(1, &[KeyValue::new("reason", reason.as_str())]);
    }
}

/// Detects score-series breaks between `previous` and `current` and emits one
/// `turtles.rewrite.score_series_break_total` increment per break reason when `metrics` is present.
pub fn detect_and_record_score_series_breaks(
    previous: &ScoreSeriesDescriptor,
    current: &ScoreSeriesDescriptor,
    metrics: Option<&RewriteMetrics>,
) -> Option<ScoreSeriesBreak> {
    let series_break = detect_score_series_breaks(previous, current)?;
    if let Some(metrics) = metrics {
        metrics.record_score_series_break(&series_break);
    }
    Some(series_break)
}

/// Metadata describing one generated mutant arm inside a Rust source file.
///
/// `span` is the full expression splice byte span used for line-preserving schemata
/// replacement and `--in-diff` overlap checks, while `location` and `end_location`
/// pinpoint the exact 1-based Unicode scalar coordinates of the mutated operator token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutantSite {
    pub id: MutantId,
    pub fingerprint: Fingerprint,
    pub package: String,
    pub file: WorkspaceRelPath,
    pub enclosing_item_path: String,
    pub operator: OperatorKind,
    pub replacement: OperatorReplacement,
    pub span: SourceSpan,
    pub location: SourceLocation,
    pub end_location: SourceLocation,
    pub site_occurrence_index: u32,
    pub normalized_ast_context: String,
    pub source_snippet: String,
}

#[derive(Debug, Clone, Copy)]
struct PlannedArm {
    id: MutantId,
    replacement: OperatorReplacement,
}

#[derive(Debug, Clone)]
enum PlannedNodeKind {
    Binary {
        lhs_span: SourceSpan,
        rhs_span: SourceSpan,
    },
    Unary {
        operand_span: SourceSpan,
    },
    BoolLit,
}

#[derive(Debug, Clone)]
struct PlannedNode {
    span: SourceSpan,
    operator: OperatorKind,
    kind: PlannedNodeKind,
    arms: Vec<PlannedArm>,
    children: Vec<usize>,
}

/// Non-test out-of-line `mod <ident>;` declaration discovered while planning a Rust source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutOfLineModDecl {
    pub ident: String,
    pub inline_mod_path: Vec<String>,
    pub path_attr: Option<String>,
}

/// One AST skip recorded with its 1-based inclusive line span for diff-scoped attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordedSkip {
    pub category: SkipMetricCategory,
    pub start_line: u32,
    pub end_line: u32,
}

/// Pre-planned mutation schemata for a single file, supporting selective pruning without re-parsing.
#[derive(Debug, Clone)]
pub struct RewritePlan {
    file: WorkspaceRelPath,
    sites: Vec<MutantSite>,
    nodes: Vec<PlannedNode>,
    root_nodes: Vec<usize>,
    out_of_line_mods: Vec<OutOfLineModDecl>,
    recorded_skips: Vec<RecordedSkip>,
    skip_breakdown: SkipBreakdown,
    skips: SkipsByCategory,
    excluded_test_items: u64,
}

impl RewritePlan {
    pub fn file(&self) -> &WorkspaceRelPath {
        &self.file
    }

    pub fn sites(&self) -> &[MutantSite] {
        &self.sites
    }

    pub fn site_count(&self) -> usize {
        self.sites.len()
    }

    pub fn out_of_line_mods(&self) -> &[OutOfLineModDecl] {
        &self.out_of_line_mods
    }

    pub fn recorded_skips(&self) -> &[RecordedSkip] {
        &self.recorded_skips
    }

    pub fn skips(&self) -> &SkipsByCategory {
        &self.skips
    }

    pub fn skip_breakdown(&self) -> &SkipBreakdown {
        &self.skip_breakdown
    }

    pub fn skip_breakdown_for_diff(&self, diff_scope: &DiffScope) -> SkipBreakdown {
        let mut breakdown = SkipBreakdown::default();
        for skip in &self.recorded_skips {
            if diff_scope.matches_line_range(&self.file, skip.start_line, skip.end_line) {
                breakdown.record(skip.category);
            }
        }
        breakdown
    }

    pub const fn excluded_test_items(&self) -> u64 {
        self.excluded_test_items
    }
}

/// Output of rewriting a single Rust source file with switch-native mutant schemata.
#[derive(Debug, Clone)]
pub struct RewriteOutput {
    pub plan: RewritePlan,
    pub active_sites: Vec<MutantSite>,
    pub edits: Vec<TextEdit>,
    pub attribution_spans: Vec<AttributionSpan>,
    pub rewritten_source: String,
}

impl RewriteOutput {
    pub fn sites(&self) -> &[MutantSite] {
        &self.active_sites
    }

    pub fn skips(&self) -> &SkipsByCategory {
        self.plan.skips()
    }

    pub fn skip_breakdown(&self) -> &SkipBreakdown {
        self.plan.skip_breakdown()
    }

    pub const fn excluded_test_items(&self) -> u64 {
        self.plan.excluded_test_items()
    }
}

/// Parses `source` on an 8 MiB stack worker thread and plans all switch-native mutant sites.
///
/// `next_id` is the next 1-based `MutantId` to allocate (passing `0` is normalized to `1`)
/// and is advanced atomically only when planning succeeds.
pub fn plan_file_mutations(
    source: &SourceFile,
    config: &RewriteConfig,
    next_id: &mut u32,
) -> Result<RewritePlan, RewriteError> {
    let owned_text = source.text().to_owned();
    let rel_path = source.rel_path().clone();
    let line_index = source.line_index().clone();
    let owned_config = config.clone();
    let initial_next_id = *next_id;

    let handle = match std::thread::Builder::new()
        .name("turtles-syn-parse".to_owned())
        .stack_size(PARSE_THREAD_STACK_BYTES)
        .spawn(move || -> Result<(RewritePlan, u32), RewriteError> {
            let file = syn::parse_file(&owned_text).map_err(|err| RewriteError::SyntaxParse {
                detail: err.to_string(),
            })?;
            let mut local_next_id = initial_next_id;
            let plan = collect::collect_plan(
                &file,
                &owned_text,
                &rel_path,
                &line_index,
                &owned_config,
                &mut local_next_id,
            )?;
            Ok((plan, local_next_id))
        }) {
        Ok(handle) => handle,
        Err(err) => {
            return Err(RewriteError::SyntaxParse {
                detail: format!("failed to spawn parser thread: {}", err.kind()),
            });
        }
    };

    let (plan, updated_next_id) = match handle.join() {
        Ok(result) => result?,
        Err(_) => {
            return Err(RewriteError::SyntaxParse {
                detail: "parser worker thread terminated unexpectedly".to_owned(),
            });
        }
    };
    *next_id = updated_next_id;
    Ok(plan)
}

/// Plans and renders switch-native mutant schemata for `source`, recording a single coarse
/// `rewrite.file` tracing span and optional rewrite latency + skip metric samples.
pub fn rewrite_file(
    source: &SourceFile,
    config: &RewriteConfig,
    next_id: &mut u32,
    metrics: Option<&RewriteMetrics>,
) -> Result<RewriteOutput, RewriteError> {
    let started = Instant::now();
    let span = info_span!(
        "rewrite.file",
        "otel.kind" = "internal",
        count = tracing::field::Empty,
        skips_by_category = tracing::field::Empty
    );
    let _entered = span.enter();

    let plan = plan_file_mutations(source, config, next_id)?;
    let empty_disabled = BTreeSet::new();
    let output = rewrite_file_with_disabled(source, &plan, &empty_disabled)?;
    span.record("count", output.active_sites.len() as u64);
    if !plan.skips().is_empty() {
        let skips_summary = format_skips_by_category(plan.skips());
        span.record("skips_by_category", skips_summary.as_str());
    }

    if let Some(metrics) = metrics {
        let kloc = (source.line_index().line_count().max(1) as f64) / 1000.0;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        metrics.record_per_kloc_ms(elapsed_ms / kloc);
        metrics.record_skips(plan.skip_breakdown());
    }

    Ok(output)
}

fn format_skips_by_category(skips: &SkipsByCategory) -> String {
    format!(
        "const_context={},array_length={},pattern={},match_guard={},unsafe_block={},macro_invocation={},non_switchable_operator={},disjoint_bitflag={},inactive_cfg={}",
        skips.const_context,
        skips.array_length,
        skips.pattern,
        skips.match_guard,
        skips.unsafe_block,
        skips.macro_invocation,
        skips.non_switchable_operator,
        skips.disjoint_bitflag,
        skips.inactive_cfg,
    )
}

/// Re-renders `source` from an existing `RewritePlan` while omitting every mutant arm whose
/// `MutantId` appears in `disabled_ids`. Fully disabled nodes collapse back to their original
/// source slices (while preserving any enabled nested children).
pub fn rewrite_file_with_disabled(
    source: &SourceFile,
    plan: &RewritePlan,
    disabled_ids: &BTreeSet<MutantId>,
) -> Result<RewriteOutput, RewriteError> {
    render::render_plan_with_disabled(source, plan, disabled_ids)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::sync::Arc;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
    use opentelemetry_sdk::metrics::reader::MetricReader;
    use opentelemetry_sdk::metrics::{ManualReader, SdkMeterProvider};
    use turtles_model::{ExitCode, WorkspaceRelPath};

    use super::{
        PARSE_THREAD_STACK_BYTES, REWRITE_PER_KLOC_MS_BUCKETS, RewriteConfig, RewriteMetrics,
        plan_file_mutations, rewrite_file,
    };
    use crate::{RewriteError, SourceFile};

    fn src(code: &str) -> SourceFile {
        let rel = WorkspaceRelPath::try_from("src/lib.rs").unwrap();
        SourceFile::from_text(rel, code.to_owned()).unwrap()
    }

    #[derive(Debug, Clone)]
    struct TestReader(Arc<ManualReader>);

    impl MetricReader for TestReader {
        fn register_pipeline(
            &self,
            pipeline: std::sync::Weak<opentelemetry_sdk::metrics::Pipeline>,
        ) {
            self.0.register_pipeline(pipeline);
        }

        fn collect(&self, rm: &mut ResourceMetrics) -> opentelemetry_sdk::error::OTelSdkResult {
            self.0.collect(rm)
        }

        fn force_flush(&self) -> opentelemetry_sdk::error::OTelSdkResult {
            self.0.force_flush()
        }

        fn shutdown_with_timeout(
            &self,
            timeout: std::time::Duration,
        ) -> opentelemetry_sdk::error::OTelSdkResult {
            self.0.shutdown_with_timeout(timeout)
        }

        fn temporality(
            &self,
            kind: opentelemetry_sdk::metrics::InstrumentKind,
        ) -> opentelemetry_sdk::metrics::Temporality {
            self.0.temporality(kind)
        }
    }

    fn collect_per_kloc_histogram_count(reader: &TestReader) -> u64 {
        let mut rm = ResourceMetrics::default();
        reader.collect(&mut rm).unwrap();
        let mut recorded_count = 0u64;
        for metric in rm.scope_metrics().flat_map(|sm| sm.metrics()) {
            if metric.name() != "turtles.rewrite.per_kloc_ms" {
                continue;
            }
            if let AggregatedMetrics::F64(MetricData::Histogram(hist)) = metric.data() {
                for dp in hist.data_points() {
                    recorded_count += dp.count();
                    assert!(dp.sum() >= 0.0);
                    assert_eq!(
                        dp.bounds().collect::<Vec<f64>>(),
                        REWRITE_PER_KLOC_MS_BUCKETS
                    );
                }
            }
        }
        recorded_count
    }

    #[test]
    fn enforces_site_limit_and_reports_sanitized_syntax_errors() {
        assert_eq!(PARSE_THREAD_STACK_BYTES, 8 * 1024 * 1024);
        assert_eq!(REWRITE_PER_KLOC_MS_BUCKETS.len(), 9);

        let source = src("pub fn f(a: i32, b: i32) -> i32 { a + b }\n");
        let mut cfg = RewriteConfig::new("demo");
        cfg.max_workspace_sites = 1;
        let mut next_id = 1;
        let err = plan_file_mutations(&source, &cfg, &mut next_id).unwrap_err();
        assert!(matches!(
            err,
            RewriteError::SiteLimitExceeded { max_sites: 1 }
        ));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
        assert_eq!(next_id, 1, "next_id must not advance on error");

        let bad_syntax = src("pub fn broken(a: ) { }\n");
        let ok_cfg = RewriteConfig::new("demo");
        let syntax_err = plan_file_mutations(&bad_syntax, &ok_cfg, &mut next_id).unwrap_err();
        assert!(matches!(syntax_err, RewriteError::SyntaxParse { .. }));
        assert_eq!(syntax_err.exit_code(), ExitCode::InternalOrUsageError);
    }

    #[test]
    fn records_per_kloc_ms_histogram_via_caller_injected_meter() {
        let reader = TestReader(Arc::new(ManualReader::builder().build()));
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let meter = provider.meter("turtles-rewrite-test");
        let metrics = RewriteMetrics::new(&meter);

        let source = src("pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n");
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, Some(&metrics)).unwrap();
        assert_eq!(out.active_sites.len(), 2);
        assert_eq!(collect_per_kloc_histogram_count(&reader), 1);
    }
}
