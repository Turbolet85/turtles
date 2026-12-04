//! Bounded 8 MiB stack AST parsing, iterative-worklist traversal, and
//! line-preserving switch-native mutant schemata generation.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::time::Instant;

use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Histogram, Meter};
use proc_macro2::TokenStream;
use syn::spanned::Spanned;
use tracing::info_span;
use turtles_model::{
    AttributionSpan, Fingerprint, MAX_WORKSPACE_MUTANT_SITES, MutantId, MutantSpanKind,
    ScoreSeriesBreak, ScoreSeriesBreakReason, SkipMetricCategory, SkipsByCategory,
    WorkspaceRelPath,
};

use crate::RewriteError;
use crate::exclusions::{
    SKIP_RULE_VERSION, ScoreSeriesDescriptor, SkipBreakdown, detect_score_series_breaks,
};
use crate::fingerprint::{
    ItemPathTracker, SiteOccurrenceCounter, compute_mutant_fingerprint, normalize_ast_context,
};
use crate::operators::{OperandEvalStrategy, OperatorKind, OperatorRegistry, OperatorReplacement};
use crate::source::{
    LineIndex, SourceFile, SourceLocation, SourceSpan, TextEdit, pad_replacement_newlines,
    splice_line_preserving,
};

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
}

impl RewriteConfig {
    pub fn new(package_name: impl Into<String>) -> Self {
        Self {
            package_name: package_name.into(),
            registry: OperatorRegistry::default_v1(),
            max_workspace_sites: MAX_WORKSPACE_MUTANT_SITES,
            allow_unsafe: false,
            skip_rule_version: SKIP_RULE_VERSION,
        }
    }

    pub fn with_allow_unsafe(mut self, allow_unsafe: bool) -> Self {
        self.allow_unsafe = allow_unsafe;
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

/// Pre-planned mutation schemata for a single file, supporting selective pruning without re-parsing.
#[derive(Debug, Clone)]
pub struct RewritePlan {
    file: WorkspaceRelPath,
    sites: Vec<MutantSite>,
    nodes: Vec<PlannedNode>,
    root_nodes: Vec<usize>,
    out_of_line_mods: Vec<OutOfLineModDecl>,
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

    pub fn skips(&self) -> &SkipsByCategory {
        &self.skips
    }

    pub fn skip_breakdown(&self) -> &SkipBreakdown {
        &self.skip_breakdown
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
            let file = match syn::parse_file(&owned_text) {
                Ok(file) => file,
                Err(err) => {
                    return Err(RewriteError::SyntaxParse {
                        detail: err.to_string(),
                    });
                }
            };
            let mut local_next_id = initial_next_id;
            let plan = collect_plan(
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
        "const_context={},array_length={},pattern={},match_guard={},unsafe_block={},macro_invocation={},non_switchable_operator={}",
        skips.const_context,
        skips.array_length,
        skips.pattern,
        skips.match_guard,
        skips.unsafe_block,
        skips.macro_invocation,
        skips.non_switchable_operator,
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
    let text = source.text();
    let mut rendered: Vec<Option<RenderedSegment>> = vec![None; plan.nodes.len()];

    // Nodes are recorded in pre-order (parent index < child index), so reverse index order
    // is a guaranteed topological post-order with zero recursion.
    for idx in (0..plan.nodes.len()).rev() {
        let node = &plan.nodes[idx];
        let active_arms: Vec<PlannedArm> = node
            .arms
            .iter()
            .filter(|arm| !disabled_ids.contains(&arm.id))
            .copied()
            .collect();

        let mut child_edits: Vec<(SourceSpan, RenderedSegment)> = Vec::new();
        for &child_idx in &node.children {
            if let Some(child_seg) = rendered[child_idx].take() {
                child_edits.push((plan.nodes[child_idx].span, child_seg));
            }
        }

        if active_arms.is_empty() {
            if !child_edits.is_empty() {
                child_edits.sort_by_key(|(span, _)| span.start);
                rendered[idx] = Some(render_subslice(text, node.span, &child_edits)?);
            }
            continue;
        }

        let switch_seg = render_node(text, node, &active_arms, &child_edits)?;
        rendered[idx] = Some(switch_seg);
    }

    let mut root_segments: Vec<(SourceSpan, RenderedSegment)> = Vec::new();
    for &root_idx in &plan.root_nodes {
        if let Some(segment) = rendered[root_idx].take() {
            root_segments.push((plan.nodes[root_idx].span, segment));
        }
    }
    root_segments.sort_by_key(|(span, _)| (span.start, span.end));

    let edits: Vec<TextEdit> = root_segments
        .iter()
        .map(|(span, seg)| TextEdit {
            span: *span,
            replacement: seg.text.clone(),
        })
        .collect();

    let rewritten_source = splice_line_preserving(text, &edits)?;
    let mut attribution_spans = Vec::new();
    let mut orig_pos = 0usize;
    let mut out_pos = 0usize;
    for (span, seg) in &root_segments {
        out_pos += span.start - orig_pos;
        attribution_spans.extend(shift_spans(&seg.spans, out_pos));
        let padded = pad_replacement_newlines(&text[span.start..span.end], &seg.text)?;
        out_pos += padded.len();
        orig_pos = span.end;
    }

    let active_sites = plan
        .sites
        .iter()
        .filter(|site| !disabled_ids.contains(&site.id))
        .cloned()
        .collect();

    Ok(RewriteOutput {
        plan: plan.clone(),
        active_sites,
        edits,
        attribution_spans,
        rewritten_source,
    })
}

enum WorkItem<'a> {
    Item(&'a syn::Item),
    ImplItem(&'a syn::ImplItem),
    TraitItem(&'a syn::TraitItem),
    Block(&'a syn::Block),
    Stmt(&'a syn::Stmt),
    Expr(&'a syn::Expr),
    Pat(&'a syn::Pat),
    Type(&'a syn::Type),
    Generics(&'a syn::Generics),
    PathArgs(&'a syn::Path),
    AngleArgs(&'a syn::AngleBracketedGenericArguments),
    PopItemPath,
    PopInlineMod,
    PopParentNode,
}

fn push_fn_sig<'a>(sig: &'a syn::Signature, worklist: &mut Vec<WorkItem<'a>>) {
    worklist.push(WorkItem::Generics(&sig.generics));
    if let syn::ReturnType::Type(_, out_ty) = &sig.output {
        worklist.push(WorkItem::Type(out_ty));
    }
    for arg in sig.inputs.iter().rev() {
        match arg {
            syn::FnArg::Receiver(recv) => {
                if let syn::ReceiverKind::Typed(_, ty) = &recv.kind {
                    worklist.push(WorkItem::Type(ty));
                }
            }
            syn::FnArg::Typed(pat_type) => {
                worklist.push(WorkItem::Type(&pat_type.ty));
                worklist.push(WorkItem::Pat(&pat_type.pat));
            }
        }
    }
}

fn collect_plan(
    file: &syn::File,
    source_text: &str,
    rel_path: &WorkspaceRelPath,
    line_index: &LineIndex,
    config: &RewriteConfig,
    next_id: &mut u32,
) -> Result<RewritePlan, RewriteError> {
    let effective_limit = config.max_workspace_sites.min(MAX_WORKSPACE_MUTANT_SITES);
    let mut tracker = ItemPathTracker::new();
    let mut occurrences = SiteOccurrenceCounter::new();
    let mut sites: Vec<MutantSite> = Vec::new();
    let mut nodes: Vec<PlannedNode> = Vec::new();
    let mut root_nodes: Vec<usize> = Vec::new();
    let mut out_of_line_mods: Vec<OutOfLineModDecl> = Vec::new();
    let mut inline_mod_stack: Vec<String> = Vec::new();
    let mut parent_stack: Vec<usize> = Vec::new();
    let mut skip_breakdown = SkipBreakdown::default();
    let mut excluded_test_items = 0u64;
    let mut worklist: Vec<WorkItem<'_>> = Vec::new();

    for item in file.items.iter().rev() {
        worklist.push(WorkItem::Item(item));
    }

    while let Some(work) = worklist.pop() {
        match work {
            WorkItem::PopItemPath => {
                tracker.pop();
            }
            WorkItem::PopInlineMod => {
                inline_mod_stack.pop();
            }
            WorkItem::PopParentNode => {
                parent_stack.pop();
            }
            WorkItem::Item(item) => match item {
                syn::Item::Mod(item_mod) => {
                    if has_test_attr(&item_mod.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    let path_attr = extract_path_attr(&item_mod.attrs);
                    if let Some((_, items)) = &item_mod.content {
                        tracker.push_mod(item_mod);
                        let dir_segment = path_attr.unwrap_or_else(|| item_mod.ident.to_string());
                        inline_mod_stack.push(dir_segment);
                        worklist.push(WorkItem::PopInlineMod);
                        worklist.push(WorkItem::PopItemPath);
                        for child in items.iter().rev() {
                            worklist.push(WorkItem::Item(child));
                        }
                    } else {
                        out_of_line_mods.push(OutOfLineModDecl {
                            ident: item_mod.ident.to_string(),
                            inline_mod_path: inline_mod_stack.clone(),
                            path_attr,
                        });
                    }
                }
                syn::Item::Fn(item_fn) => {
                    if has_test_attr(&item_fn.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    if item_fn.sig.constness.is_some() {
                        skip_breakdown.record(SkipMetricCategory::ConstFn);
                        continue;
                    }
                    if matches!(item_fn.sig.safety, syn::Safety::Unsafe(_)) && !config.allow_unsafe
                    {
                        skip_breakdown.record(SkipMetricCategory::Unsafe);
                        continue;
                    }
                    push_fn_sig(&item_fn.sig, &mut worklist);
                    tracker.push_fn(item_fn);
                    worklist.push(WorkItem::PopItemPath);
                    worklist.push(WorkItem::Block(&item_fn.block));
                }
                syn::Item::Const(item_const) => {
                    if has_test_attr(&item_const.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    skip_breakdown.record(SkipMetricCategory::Const);
                    worklist.push(WorkItem::Generics(&item_const.generics));
                    worklist.push(WorkItem::Type(&item_const.ty));
                }
                syn::Item::Static(item_static) => {
                    if has_test_attr(&item_static.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    skip_breakdown.record(SkipMetricCategory::Static);
                    worklist.push(WorkItem::Type(&item_static.ty));
                }
                syn::Item::Macro(item_macro) => {
                    if has_test_attr(&item_macro.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    skip_breakdown.record(SkipMetricCategory::Macro);
                }
                syn::Item::Enum(item_enum) => {
                    if has_test_attr(&item_enum.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    worklist.push(WorkItem::Generics(&item_enum.generics));
                    for variant in item_enum.variants.iter().rev() {
                        if has_test_attr(&variant.attrs) {
                            excluded_test_items = excluded_test_items.saturating_add(1);
                            continue;
                        }
                        if variant.discriminant.is_some() {
                            skip_breakdown.record(SkipMetricCategory::Const);
                        }
                        for field in variant.fields.iter().rev() {
                            if has_test_attr(&field.attrs) {
                                excluded_test_items = excluded_test_items.saturating_add(1);
                                continue;
                            }
                            worklist.push(WorkItem::Type(&field.ty));
                        }
                    }
                }
                syn::Item::Struct(item_struct) => {
                    if has_test_attr(&item_struct.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    worklist.push(WorkItem::Generics(&item_struct.generics));
                    for field in item_struct.fields.iter().rev() {
                        if has_test_attr(&field.attrs) {
                            excluded_test_items = excluded_test_items.saturating_add(1);
                            continue;
                        }
                        worklist.push(WorkItem::Type(&field.ty));
                    }
                }
                syn::Item::Union(item_union) => {
                    if has_test_attr(&item_union.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    worklist.push(WorkItem::Generics(&item_union.generics));
                    for field in item_union.fields.named.iter().rev() {
                        if has_test_attr(&field.attrs) {
                            excluded_test_items = excluded_test_items.saturating_add(1);
                            continue;
                        }
                        worklist.push(WorkItem::Type(&field.ty));
                    }
                }
                syn::Item::Type(item_type) => {
                    if has_test_attr(&item_type.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    worklist.push(WorkItem::Generics(&item_type.generics));
                    worklist.push(WorkItem::Type(&item_type.ty));
                }
                syn::Item::Impl(item_impl) => {
                    if has_test_attr(&item_impl.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    worklist.push(WorkItem::Generics(&item_impl.generics));
                    worklist.push(WorkItem::Type(&item_impl.self_ty));
                    if let Some((trait_path, _)) = &item_impl.trait_ {
                        worklist.push(WorkItem::PathArgs(trait_path));
                    }
                    tracker.push_impl(item_impl);
                    worklist.push(WorkItem::PopItemPath);
                    for impl_item in item_impl.items.iter().rev() {
                        worklist.push(WorkItem::ImplItem(impl_item));
                    }
                }
                syn::Item::Trait(item_trait) => {
                    if has_test_attr(&item_trait.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    worklist.push(WorkItem::Generics(&item_trait.generics));
                    for bound in item_trait.supertraits.iter().rev() {
                        if let syn::TypeParamBound::Trait(tb) = bound {
                            worklist.push(WorkItem::PathArgs(&tb.path));
                        }
                    }
                    tracker.push_trait(item_trait);
                    worklist.push(WorkItem::PopItemPath);
                    for trait_item in item_trait.items.iter().rev() {
                        worklist.push(WorkItem::TraitItem(trait_item));
                    }
                }
                syn::Item::TraitAlias(item_alias) => {
                    if has_test_attr(&item_alias.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    worklist.push(WorkItem::Generics(&item_alias.generics));
                    for bound in item_alias.bounds.iter().rev() {
                        if let syn::TypeParamBound::Trait(tb) = bound {
                            worklist.push(WorkItem::PathArgs(&tb.path));
                        }
                    }
                }
                syn::Item::Use(item_use) if has_test_attr(&item_use.attrs) => {
                    excluded_test_items = excluded_test_items.saturating_add(1);
                }
                syn::Item::ExternCrate(item_extern) if has_test_attr(&item_extern.attrs) => {
                    excluded_test_items = excluded_test_items.saturating_add(1);
                }
                syn::Item::ForeignMod(item_foreign) if has_test_attr(&item_foreign.attrs) => {
                    excluded_test_items = excluded_test_items.saturating_add(1);
                }
                _ => {}
            },
            WorkItem::ImplItem(impl_item) => match impl_item {
                syn::ImplItem::Fn(impl_fn) => {
                    if has_test_attr(&impl_fn.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    if impl_fn.sig.constness.is_some() {
                        skip_breakdown.record(SkipMetricCategory::ConstFn);
                        continue;
                    }
                    if matches!(impl_fn.sig.safety, syn::Safety::Unsafe(_)) && !config.allow_unsafe
                    {
                        skip_breakdown.record(SkipMetricCategory::Unsafe);
                        continue;
                    }
                    push_fn_sig(&impl_fn.sig, &mut worklist);
                    tracker.push_impl_fn(impl_fn);
                    worklist.push(WorkItem::PopItemPath);
                    worklist.push(WorkItem::Block(&impl_fn.block));
                }
                syn::ImplItem::Const(impl_const) => {
                    if has_test_attr(&impl_const.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    skip_breakdown.record(SkipMetricCategory::Const);
                    worklist.push(WorkItem::Generics(&impl_const.generics));
                    worklist.push(WorkItem::Type(&impl_const.ty));
                }
                syn::ImplItem::Type(impl_type) => {
                    if has_test_attr(&impl_type.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    worklist.push(WorkItem::Generics(&impl_type.generics));
                    worklist.push(WorkItem::Type(&impl_type.ty));
                }
                syn::ImplItem::Macro(impl_macro) => {
                    if has_test_attr(&impl_macro.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    skip_breakdown.record(SkipMetricCategory::Macro);
                }
                _ => {}
            },
            WorkItem::TraitItem(trait_item) => match trait_item {
                syn::TraitItem::Fn(trait_fn) => {
                    if has_test_attr(&trait_fn.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    if let Some(default_block) = &trait_fn.default {
                        if trait_fn.sig.constness.is_some() {
                            skip_breakdown.record(SkipMetricCategory::ConstFn);
                            continue;
                        }
                        if matches!(trait_fn.sig.safety, syn::Safety::Unsafe(_))
                            && !config.allow_unsafe
                        {
                            skip_breakdown.record(SkipMetricCategory::Unsafe);
                            continue;
                        }
                        push_fn_sig(&trait_fn.sig, &mut worklist);
                        tracker.push_trait_fn(trait_fn);
                        worklist.push(WorkItem::PopItemPath);
                        worklist.push(WorkItem::Block(default_block));
                    } else {
                        push_fn_sig(&trait_fn.sig, &mut worklist);
                    }
                }
                syn::TraitItem::Const(trait_const) => {
                    if has_test_attr(&trait_const.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    if trait_const.default.is_some() {
                        skip_breakdown.record(SkipMetricCategory::Const);
                    }
                    worklist.push(WorkItem::Generics(&trait_const.generics));
                    worklist.push(WorkItem::Type(&trait_const.ty));
                }
                syn::TraitItem::Type(trait_type) => {
                    if has_test_attr(&trait_type.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    worklist.push(WorkItem::Generics(&trait_type.generics));
                    for bound in trait_type.bounds.iter().rev() {
                        if let syn::TypeParamBound::Trait(tb) = bound {
                            worklist.push(WorkItem::PathArgs(&tb.path));
                        }
                    }
                    if let Some((_, default_ty)) = &trait_type.default {
                        worklist.push(WorkItem::Type(default_ty));
                    }
                }
                syn::TraitItem::Macro(trait_macro) => {
                    if has_test_attr(&trait_macro.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    skip_breakdown.record(SkipMetricCategory::Macro);
                }
                _ => {}
            },
            WorkItem::Block(block) => {
                for stmt in block.stmts.iter().rev() {
                    worklist.push(WorkItem::Stmt(stmt));
                }
            }
            WorkItem::Stmt(stmt) => match stmt {
                syn::Stmt::Local(local) => {
                    if has_test_attr(&local.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    if let Some(init) = &local.init {
                        if let Some((_, diverge)) = &init.diverge {
                            worklist.push(WorkItem::Expr(diverge));
                        }
                        worklist.push(WorkItem::Expr(&init.expr));
                    }
                    worklist.push(WorkItem::Pat(&local.pat));
                }
                syn::Stmt::Item(item) => {
                    worklist.push(WorkItem::Item(item));
                }
                syn::Stmt::Expr(expr, _) => {
                    worklist.push(WorkItem::Expr(expr));
                }
                syn::Stmt::Macro(stmt_macro) => {
                    if has_test_attr(&stmt_macro.attrs) {
                        excluded_test_items = excluded_test_items.saturating_add(1);
                        continue;
                    }
                    skip_breakdown.record(SkipMetricCategory::Macro);
                }
            },
            WorkItem::Expr(expr) => {
                if expr_has_test_attr(expr) {
                    excluded_test_items = excluded_test_items.saturating_add(1);
                    continue;
                }
                visit_expr(
                    expr,
                    source_text,
                    rel_path,
                    line_index,
                    config,
                    effective_limit,
                    next_id,
                    &tracker,
                    &mut occurrences,
                    &mut sites,
                    &mut nodes,
                    &mut root_nodes,
                    &mut parent_stack,
                    &mut skip_breakdown,
                    &mut excluded_test_items,
                    &mut worklist,
                )?;
            }
            WorkItem::Pat(pat) => {
                visit_pat(
                    pat,
                    &mut skip_breakdown,
                    &mut excluded_test_items,
                    &mut worklist,
                );
            }
            WorkItem::Type(ty) => {
                visit_type(ty, &mut skip_breakdown, &mut worklist);
            }
            WorkItem::Generics(generics) => {
                visit_generics(generics, &mut skip_breakdown, &mut worklist);
            }
            WorkItem::PathArgs(path) => {
                visit_path_args(path, &mut worklist);
            }
            WorkItem::AngleArgs(args) => {
                visit_angle_args(args, &mut skip_breakdown, &mut worklist);
            }
        }
    }

    let skips = skip_breakdown.to_skips_by_category();
    Ok(RewritePlan {
        file: rel_path.clone(),
        sites,
        nodes,
        root_nodes,
        out_of_line_mods,
        skip_breakdown,
        skips,
        excluded_test_items,
    })
}

#[allow(clippy::too_many_arguments)]
fn visit_expr<'a>(
    expr: &'a syn::Expr,
    source_text: &str,
    rel_path: &WorkspaceRelPath,
    line_index: &LineIndex,
    config: &RewriteConfig,
    effective_limit: u32,
    next_id: &mut u32,
    tracker: &ItemPathTracker,
    occurrences: &mut SiteOccurrenceCounter,
    sites: &mut Vec<MutantSite>,
    nodes: &mut Vec<PlannedNode>,
    root_nodes: &mut Vec<usize>,
    parent_stack: &mut Vec<usize>,
    skip_breakdown: &mut SkipBreakdown,
    excluded_test_items: &mut u64,
    worklist: &mut Vec<WorkItem<'a>>,
) -> Result<(), RewriteError> {
    match expr {
        syn::Expr::Const(_) => {
            skip_breakdown.record(SkipMetricCategory::Const);
        }
        syn::Expr::Unsafe(e) => {
            if config.allow_unsafe {
                worklist.push(WorkItem::Block(&e.block));
            } else {
                skip_breakdown.record(SkipMetricCategory::Unsafe);
            }
        }
        syn::Expr::Macro(_) => {
            skip_breakdown.record(SkipMetricCategory::Macro);
        }
        syn::Expr::RawAddr(_) => {
            skip_breakdown.record(SkipMetricCategory::NonSwitchable);
        }
        syn::Expr::Path(e) => {
            if let Some(qself) = &e.qself {
                worklist.push(WorkItem::Type(&qself.ty));
            }
            worklist.push(WorkItem::PathArgs(&e.path));
        }
        syn::Expr::Verbatim(_) | syn::Expr::Infer(_) | syn::Expr::Continue(_) => {}

        syn::Expr::Binary(bin) => {
            let is_let_chain_and = matches!(bin.op, syn::BinOp::And(_))
                && (is_let_chain_operand(&bin.left) || is_let_chain_operand(&bin.right));

            let maybe_kind = if is_let_chain_and {
                skip_breakdown.record(SkipMetricCategory::NonSwitchable);
                None
            } else {
                match OperatorKind::from_syn_bin_op(&bin.op) {
                    Some(kind) if !config.registry.replacements(kind).is_empty() => Some(kind),
                    _ => None,
                }
            };

            if let Some(kind) = maybe_kind {
                let lhs_span = line_index.span_from_proc_macro2(bin.left.span())?;
                let rhs_span = line_index.span_from_proc_macro2(bin.right.span())?;
                if lhs_span.end > rhs_span.start {
                    return Err(RewriteError::InvalidSpan {
                        detail: "binary operand spans overlap or are out of order".to_owned(),
                    });
                }
                let node_span = SourceSpan {
                    start: lhs_span.start,
                    end: rhs_span.end,
                };
                let node_idx = register_planned_node(
                    kind,
                    node_span,
                    PlannedNodeKind::Binary { lhs_span, rhs_span },
                    source_text,
                    rel_path,
                    line_index,
                    config,
                    effective_limit,
                    next_id,
                    tracker,
                    occurrences,
                    sites,
                    nodes,
                    root_nodes,
                    parent_stack,
                )?;
                parent_stack.push(node_idx);
                worklist.push(WorkItem::PopParentNode);
            }

            worklist.push(WorkItem::Expr(&bin.right));
            worklist.push(WorkItem::Expr(&bin.left));
        }

        syn::Expr::Unary(un) => {
            let guarded_signed_min =
                matches!(un.op, syn::UnOp::Neg(_)) && is_signed_min_int_literal(&un.expr);
            let maybe_kind = if guarded_signed_min {
                skip_breakdown.record(SkipMetricCategory::NonSwitchable);
                None
            } else {
                match OperatorKind::from_syn_un_op(&un.op) {
                    Some(kind) if !config.registry.replacements(kind).is_empty() => Some(kind),
                    _ => None,
                }
            };

            if let Some(kind) = maybe_kind {
                let op_span = line_index.span_from_proc_macro2(un.op.span())?;
                let operand_span = line_index.span_from_proc_macro2(un.expr.span())?;
                if op_span.start > operand_span.start || operand_span.end < op_span.start {
                    return Err(RewriteError::InvalidSpan {
                        detail: "unary operator span does not precede operand".to_owned(),
                    });
                }
                let node_span = SourceSpan {
                    start: op_span.start,
                    end: operand_span.end,
                };
                let node_idx = register_planned_node(
                    kind,
                    node_span,
                    PlannedNodeKind::Unary { operand_span },
                    source_text,
                    rel_path,
                    line_index,
                    config,
                    effective_limit,
                    next_id,
                    tracker,
                    occurrences,
                    sites,
                    nodes,
                    root_nodes,
                    parent_stack,
                )?;
                parent_stack.push(node_idx);
                worklist.push(WorkItem::PopParentNode);
            }

            worklist.push(WorkItem::Expr(&un.expr));
        }

        syn::Expr::Lit(expr_lit) => {
            if let syn::Lit::Bool(lit_bool) = &expr_lit.lit {
                let kind = OperatorKind::from_bool_lit(lit_bool.value());
                if !config.registry.replacements(kind).is_empty() {
                    let node_span = line_index.span_from_proc_macro2(lit_bool.span())?;
                    register_planned_node(
                        kind,
                        node_span,
                        PlannedNodeKind::BoolLit,
                        source_text,
                        rel_path,
                        line_index,
                        config,
                        effective_limit,
                        next_id,
                        tracker,
                        occurrences,
                        sites,
                        nodes,
                        root_nodes,
                        parent_stack,
                    )?;
                }
            }
        }

        syn::Expr::Array(e) => {
            for elem in e.elems.iter().rev() {
                worklist.push(WorkItem::Expr(elem));
            }
        }
        syn::Expr::Assign(e) => {
            worklist.push(WorkItem::Expr(&e.right));
            worklist.push(WorkItem::Expr(&e.left));
        }
        syn::Expr::Async(e) => worklist.push(WorkItem::Block(&e.block)),
        syn::Expr::Await(e) => worklist.push(WorkItem::Expr(&e.base)),
        syn::Expr::Block(e) => worklist.push(WorkItem::Block(&e.block)),
        syn::Expr::Break(e) => {
            if let Some(expr) = &e.expr {
                worklist.push(WorkItem::Expr(expr));
            }
        }
        syn::Expr::Call(e) => {
            for arg in e.args.iter().rev() {
                worklist.push(WorkItem::Expr(arg));
            }
            worklist.push(WorkItem::Expr(&e.func));
        }
        syn::Expr::Cast(e) => {
            worklist.push(WorkItem::Type(&e.ty));
            worklist.push(WorkItem::Expr(&e.expr));
        }
        syn::Expr::Closure(e) => {
            worklist.push(WorkItem::Expr(&e.body));
            if let syn::ReturnType::Type(_, out_ty) = &e.output {
                worklist.push(WorkItem::Type(out_ty));
            }
            for input_pat in e.inputs.iter().rev() {
                worklist.push(WorkItem::Pat(input_pat));
            }
        }
        syn::Expr::Field(e) => worklist.push(WorkItem::Expr(&e.base)),
        syn::Expr::ForLoop(e) => {
            worklist.push(WorkItem::Block(&e.body));
            worklist.push(WorkItem::Expr(&e.expr));
            worklist.push(WorkItem::Pat(&e.pat));
        }
        syn::Expr::Group(e) => worklist.push(WorkItem::Expr(&e.expr)),
        syn::Expr::If(e) => {
            if let Some((_, else_branch)) = &e.else_branch {
                worklist.push(WorkItem::Expr(else_branch));
            }
            worklist.push(WorkItem::Block(&e.then_branch));
            worklist.push(WorkItem::Expr(&e.cond));
        }
        syn::Expr::Index(e) => {
            worklist.push(WorkItem::Expr(&e.index));
            worklist.push(WorkItem::Expr(&e.expr));
        }
        syn::Expr::Let(e) => {
            worklist.push(WorkItem::Expr(&e.expr));
            worklist.push(WorkItem::Pat(&e.pat));
        }
        syn::Expr::Loop(e) => worklist.push(WorkItem::Block(&e.body)),
        // In `syn 3.0`, match arm guards are wrapped inside `arm.pat` as `Pat::Guard`.
        syn::Expr::Match(e) => {
            for arm in e.arms.iter().rev() {
                if has_test_attr(&arm.attrs) {
                    *excluded_test_items = excluded_test_items.saturating_add(1);
                } else {
                    worklist.push(WorkItem::Expr(&arm.body));
                    worklist.push(WorkItem::Pat(&arm.pat));
                }
            }
            worklist.push(WorkItem::Expr(&e.expr));
        }
        syn::Expr::MethodCall(e) => {
            if let Some(turbofish) = &e.turbofish {
                worklist.push(WorkItem::AngleArgs(turbofish));
            }
            for arg in e.args.iter().rev() {
                worklist.push(WorkItem::Expr(arg));
            }
            worklist.push(WorkItem::Expr(&e.receiver));
        }
        syn::Expr::Paren(e) => worklist.push(WorkItem::Expr(&e.expr)),
        syn::Expr::Range(e) => {
            skip_breakdown.record(SkipMetricCategory::NonSwitchable);
            if let Some(end) = &e.end {
                worklist.push(WorkItem::Expr(end));
            }
            if let Some(start) = &e.start {
                worklist.push(WorkItem::Expr(start));
            }
        }
        syn::Expr::Reference(e) => worklist.push(WorkItem::Expr(&e.expr)),
        syn::Expr::Repeat(e) => {
            if const_expr_has_skip_candidate(&e.len) {
                skip_breakdown.record(SkipMetricCategory::ArrayLen);
            }
            worklist.push(WorkItem::Expr(&e.expr));
        }
        syn::Expr::Return(e) => {
            if let Some(expr) = &e.expr {
                worklist.push(WorkItem::Expr(expr));
            }
        }
        syn::Expr::Struct(e) => {
            if let Some(qself) = &e.qself {
                worklist.push(WorkItem::Type(&qself.ty));
            }
            worklist.push(WorkItem::PathArgs(&e.path));
            if let Some(rest) = &e.rest {
                worklist.push(WorkItem::Expr(rest));
            }
            for field in e.fields.iter().rev() {
                if has_test_attr(&field.attrs) {
                    *excluded_test_items = excluded_test_items.saturating_add(1);
                } else {
                    worklist.push(WorkItem::Expr(&field.expr));
                }
            }
        }
        syn::Expr::Try(e) => worklist.push(WorkItem::Expr(&e.expr)),
        syn::Expr::TryBlock(e) => worklist.push(WorkItem::Block(&e.block)),
        syn::Expr::Tuple(e) => {
            for elem in e.elems.iter().rev() {
                worklist.push(WorkItem::Expr(elem));
            }
        }
        syn::Expr::While(e) => {
            worklist.push(WorkItem::Block(&e.body));
            worklist.push(WorkItem::Expr(&e.cond));
        }
        syn::Expr::Yield(e) => {
            if let Some(expr) = &e.expr {
                worklist.push(WorkItem::Expr(expr));
            }
        }
        _ => {}
    }

    Ok(())
}

fn visit_pat<'a>(
    pat: &'a syn::Pat,
    skip_breakdown: &mut SkipBreakdown,
    excluded_test_items: &mut u64,
    worklist: &mut Vec<WorkItem<'a>>,
) {
    match pat {
        // Record match guard once on `Pat::Guard` and descend into the guarded pattern only.
        syn::Pat::Guard(pat_guard) => {
            skip_breakdown.record(SkipMetricCategory::MatchGuard);
            worklist.push(WorkItem::Pat(&pat_guard.pat));
        }
        syn::Pat::Lit(pat_lit) => {
            if is_non_switchable_pat_lit(pat_lit) {
                skip_breakdown.record(SkipMetricCategory::Pattern);
            }
        }
        syn::Pat::Range(_) | syn::Pat::Const(_) => {
            skip_breakdown.record(SkipMetricCategory::Pattern);
        }
        syn::Pat::Macro(_) => {
            skip_breakdown.record(SkipMetricCategory::Macro);
        }
        syn::Pat::Type(pat_type) => {
            worklist.push(WorkItem::Type(&pat_type.ty));
            worklist.push(WorkItem::Pat(&pat_type.pat));
        }
        syn::Pat::Ident(pat_ident) => {
            if let Some((_, subpat)) = &pat_ident.subpat {
                worklist.push(WorkItem::Pat(subpat));
            }
        }
        syn::Pat::Or(pat_or) => {
            for case in pat_or.cases.iter().rev() {
                worklist.push(WorkItem::Pat(case));
            }
        }
        syn::Pat::Paren(pat_paren) => {
            worklist.push(WorkItem::Pat(&pat_paren.pat));
        }
        syn::Pat::Reference(pat_ref) => {
            worklist.push(WorkItem::Pat(&pat_ref.pat));
        }
        syn::Pat::Slice(pat_slice) => {
            for elem in pat_slice.elems.iter().rev() {
                worklist.push(WorkItem::Pat(elem));
            }
        }
        syn::Pat::Struct(pat_struct) => {
            if let Some(qself) = &pat_struct.qself {
                worklist.push(WorkItem::Type(&qself.ty));
            }
            worklist.push(WorkItem::PathArgs(&pat_struct.path));
            for field in pat_struct.fields.iter().rev() {
                if has_test_attr(&field.attrs) {
                    *excluded_test_items = excluded_test_items.saturating_add(1);
                } else {
                    worklist.push(WorkItem::Pat(&field.pat));
                }
            }
        }
        syn::Pat::Tuple(pat_tuple) => {
            for elem in pat_tuple.elems.iter().rev() {
                worklist.push(WorkItem::Pat(elem));
            }
        }
        syn::Pat::TupleStruct(pat_ts) => {
            if let Some(qself) = &pat_ts.qself {
                worklist.push(WorkItem::Type(&qself.ty));
            }
            worklist.push(WorkItem::PathArgs(&pat_ts.path));
            for elem in pat_ts.elems.iter().rev() {
                worklist.push(WorkItem::Pat(elem));
            }
        }
        syn::Pat::Path(pat_path) => {
            if let Some(qself) = &pat_path.qself {
                worklist.push(WorkItem::Type(&qself.ty));
            }
            worklist.push(WorkItem::PathArgs(&pat_path.path));
        }
        syn::Pat::Wild(_) | syn::Pat::Rest(_) | syn::Pat::Verbatim(_) | _ => {}
    }
}

fn is_non_switchable_pat_lit(pat_lit: &syn::PatLit) -> bool {
    match &pat_lit.lit {
        syn::Lit::Bool(_) => true,
        syn::Lit::Int(lit_int) => lit_int.base10_digits().starts_with('-'),
        syn::Lit::Float(lit_float) => lit_float.base10_digits().starts_with('-'),
        _ => false,
    }
}

fn visit_type<'a>(
    ty: &'a syn::Type,
    skip_breakdown: &mut SkipBreakdown,
    worklist: &mut Vec<WorkItem<'a>>,
) {
    match ty {
        syn::Type::Array(arr) => {
            if const_expr_has_skip_candidate(&arr.len) {
                skip_breakdown.record(SkipMetricCategory::ArrayLen);
            }
            worklist.push(WorkItem::Type(&arr.elem));
        }
        syn::Type::Macro(_) => {
            skip_breakdown.record(SkipMetricCategory::Macro);
        }
        syn::Type::Path(tp) => {
            if let Some(qself) = &tp.qself {
                worklist.push(WorkItem::Type(&qself.ty));
            }
            worklist.push(WorkItem::PathArgs(&tp.path));
        }
        syn::Type::Reference(tr) => worklist.push(WorkItem::Type(&tr.elem)),
        syn::Type::Ptr(tp) => worklist.push(WorkItem::Type(&tp.elem)),
        syn::Type::Slice(ts) => worklist.push(WorkItem::Type(&ts.elem)),
        syn::Type::Paren(tp) => worklist.push(WorkItem::Type(&tp.elem)),
        syn::Type::Group(tg) => worklist.push(WorkItem::Type(&tg.elem)),
        syn::Type::Tuple(tt) => {
            for elem in tt.elems.iter().rev() {
                worklist.push(WorkItem::Type(elem));
            }
        }
        syn::Type::FnPtr(tf) => {
            if let syn::ReturnType::Type(_, out) = &tf.output {
                worklist.push(WorkItem::Type(out));
            }
            for arg in tf.inputs.iter().rev() {
                worklist.push(WorkItem::Type(&arg.ty));
            }
        }
        syn::Type::ImplTrait(tit) => {
            for bound in tit.bounds.iter().rev() {
                if let syn::TypeParamBound::Trait(tb) = bound {
                    worklist.push(WorkItem::PathArgs(&tb.path));
                }
            }
        }
        syn::Type::TraitObject(tto) => {
            for bound in tto.bounds.iter().rev() {
                if let syn::TypeParamBound::Trait(tb) = bound {
                    worklist.push(WorkItem::PathArgs(&tb.path));
                }
            }
        }
        syn::Type::Infer(_) | syn::Type::Never(_) | syn::Type::Verbatim(_) | _ => {}
    }
}

fn visit_generics<'a>(
    generics: &'a syn::Generics,
    skip_breakdown: &mut SkipBreakdown,
    worklist: &mut Vec<WorkItem<'a>>,
) {
    if let Some(where_clause) = &generics.where_clause {
        for pred in where_clause.predicates.iter().rev() {
            if let syn::WherePredicate::Type(pt) = pred {
                worklist.push(WorkItem::Type(&pt.bounded_ty));
                for bound in pt.bounds.iter().rev() {
                    if let syn::TypeParamBound::Trait(tb) = bound {
                        worklist.push(WorkItem::PathArgs(&tb.path));
                    }
                }
            }
        }
    }

    for param in generics.params.iter().rev() {
        match param {
            syn::GenericParam::Const(cp) => {
                if let Some((_, default_expr)) = &cp.default
                    && const_expr_has_skip_candidate(default_expr)
                {
                    skip_breakdown.record(SkipMetricCategory::Const);
                }
                worklist.push(WorkItem::Type(&cp.ty));
            }
            syn::GenericParam::Type(tp) => {
                if let Some((_, default_ty)) = &tp.default {
                    worklist.push(WorkItem::Type(default_ty));
                }
                for bound in tp.bounds.iter().rev() {
                    if let syn::TypeParamBound::Trait(tb) = bound {
                        worklist.push(WorkItem::PathArgs(&tb.path));
                    }
                }
            }
            syn::GenericParam::Lifetime(_) => {}
        }
    }
}

fn visit_path_args<'a>(path: &'a syn::Path, worklist: &mut Vec<WorkItem<'a>>) {
    for seg in path.segments.iter().rev() {
        match &seg.arguments {
            syn::PathArguments::AngleBracketed(ab) => {
                worklist.push(WorkItem::AngleArgs(ab));
            }
            syn::PathArguments::Parenthesized(p) => {
                if let syn::ReturnType::Type(_, out) = &p.output {
                    worklist.push(WorkItem::Type(out));
                }
                for input_arg in p.inputs.iter().rev() {
                    worklist.push(WorkItem::Type(&input_arg.ty));
                }
            }
            syn::PathArguments::None => {}
        }
    }
}

fn visit_angle_args<'a>(
    args: &'a syn::AngleBracketedGenericArguments,
    skip_breakdown: &mut SkipBreakdown,
    worklist: &mut Vec<WorkItem<'a>>,
) {
    for arg in args.args.iter().rev() {
        match arg {
            syn::GenericArgument::Type(ty) => {
                worklist.push(WorkItem::Type(ty));
            }
            syn::GenericArgument::Const(expr) => {
                if const_expr_has_skip_candidate(expr) {
                    skip_breakdown.record(SkipMetricCategory::Const);
                }
            }
            syn::GenericArgument::AssocType(assoc) => {
                worklist.push(WorkItem::Type(&assoc.ty));
                if let Some(generics) = &assoc.generics {
                    worklist.push(WorkItem::AngleArgs(generics));
                }
            }
            syn::GenericArgument::AssocConst(assoc) => {
                if const_expr_has_skip_candidate(&assoc.value) {
                    skip_breakdown.record(SkipMetricCategory::Const);
                }
                if let Some(generics) = &assoc.generics {
                    worklist.push(WorkItem::AngleArgs(generics));
                }
            }
            syn::GenericArgument::Constraint(constraint) => {
                for bound in constraint.bounds.iter().rev() {
                    if let syn::TypeParamBound::Trait(tb) = bound {
                        worklist.push(WorkItem::PathArgs(&tb.path));
                    }
                }
                if let Some(generics) = &constraint.generics {
                    worklist.push(WorkItem::AngleArgs(generics));
                }
            }
            syn::GenericArgument::Lifetime(_) | _ => {}
        }
    }
}

/// Iteratively checks whether a const expression contains any operator, boolean literal,
/// or non-switchable construct that would otherwise be a mutation candidate.
fn const_expr_has_skip_candidate(root: &syn::Expr) -> bool {
    let mut stack: Vec<&syn::Expr> = vec![root];
    while let Some(expr) = stack.pop() {
        match expr {
            syn::Expr::Binary(bin) => {
                if OperatorKind::from_syn_bin_op(&bin.op).is_some() {
                    return true;
                }
                stack.push(&bin.left);
                stack.push(&bin.right);
            }
            syn::Expr::Unary(un) => {
                if OperatorKind::from_syn_un_op(&un.op).is_some() {
                    return true;
                }
                stack.push(&un.expr);
            }
            syn::Expr::Lit(expr_lit) => {
                if matches!(expr_lit.lit, syn::Lit::Bool(_)) {
                    return true;
                }
            }
            syn::Expr::Macro(_)
            | syn::Expr::Range(_)
            | syn::Expr::RawAddr(_)
            | syn::Expr::Const(_) => return true,
            syn::Expr::Block(b) => {
                for stmt in &b.block.stmts {
                    match stmt {
                        syn::Stmt::Expr(e, _) => stack.push(e),
                        syn::Stmt::Local(local) => {
                            if let Some(init) = &local.init {
                                stack.push(&init.expr);
                                if let Some((_, diverge)) = &init.diverge {
                                    stack.push(diverge);
                                }
                            }
                        }
                        syn::Stmt::Macro(_) => return true,
                        syn::Stmt::Item(_) => {}
                    }
                }
            }
            syn::Expr::Paren(e) => stack.push(&e.expr),
            syn::Expr::Group(e) => stack.push(&e.expr),
            syn::Expr::Cast(e) => stack.push(&e.expr),
            syn::Expr::Reference(e) => stack.push(&e.expr),
            syn::Expr::Field(e) => stack.push(&e.base),
            syn::Expr::Index(e) => {
                stack.push(&e.expr);
                stack.push(&e.index);
            }
            syn::Expr::Call(e) => {
                stack.push(&e.func);
                for arg in &e.args {
                    stack.push(arg);
                }
            }
            syn::Expr::MethodCall(e) => {
                stack.push(&e.receiver);
                for arg in &e.args {
                    stack.push(arg);
                }
            }
            syn::Expr::Array(e) => {
                for elem in &e.elems {
                    stack.push(elem);
                }
            }
            syn::Expr::Repeat(e) => {
                stack.push(&e.expr);
                stack.push(&e.len);
            }
            syn::Expr::Tuple(e) => {
                for elem in &e.elems {
                    stack.push(elem);
                }
            }
            syn::Expr::If(e) => {
                stack.push(&e.cond);
                for stmt in &e.then_branch.stmts {
                    if let syn::Stmt::Expr(se, _) = stmt {
                        stack.push(se);
                    }
                }
                if let Some((_, else_branch)) = &e.else_branch {
                    stack.push(else_branch);
                }
            }
            syn::Expr::Match(e) => {
                stack.push(&e.expr);
                for arm in &e.arms {
                    stack.push(&arm.body);
                }
            }
            syn::Expr::Struct(e) => {
                for field in &e.fields {
                    stack.push(&field.expr);
                }
                if let Some(rest) = &e.rest {
                    stack.push(rest);
                }
            }
            syn::Expr::Assign(e) => {
                stack.push(&e.left);
                stack.push(&e.right);
            }
            syn::Expr::Try(e) => stack.push(&e.expr),
            syn::Expr::Unsafe(e) => {
                for stmt in &e.block.stmts {
                    if let syn::Stmt::Expr(se, _) = stmt {
                        stack.push(se);
                    }
                }
            }
            _ => {}
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn register_planned_node(
    operator: OperatorKind,
    span: SourceSpan,
    kind: PlannedNodeKind,
    source_text: &str,
    rel_path: &WorkspaceRelPath,
    line_index: &LineIndex,
    config: &RewriteConfig,
    effective_limit: u32,
    next_id: &mut u32,
    tracker: &ItemPathTracker,
    occurrences: &mut SiteOccurrenceCounter,
    sites: &mut Vec<MutantSite>,
    nodes: &mut Vec<PlannedNode>,
    root_nodes: &mut Vec<usize>,
    parent_stack: &[usize],
) -> Result<usize, RewriteError> {
    let Some(slice) = source_text.get(span.start..span.end) else {
        return Err(RewriteError::InvalidSpan {
            detail: "expression span is out of bounds".to_owned(),
        });
    };
    let stream: TokenStream = match slice.parse() {
        Ok(stream) => stream,
        Err(err) => {
            return Err(RewriteError::SyntaxParse {
                detail: format!("failed to re-tokenize expression span: {err}"),
            });
        }
    };
    let normalized_ast_context = normalize_ast_context(stream);
    let enclosing_item_path = tracker.current_path();
    let Some(location) = line_index.location_of_byte(span.start) else {
        return Err(RewriteError::InvalidSpan {
            detail: "expression start does not map to a valid line/column".to_owned(),
        });
    };
    let Some(end_location) = line_index.location_of_byte(span.end) else {
        return Err(RewriteError::InvalidSpan {
            detail: "expression end does not map to a valid line/column".to_owned(),
        });
    };

    let replacements = config.registry.replacements(operator);
    let mut arms = Vec::with_capacity(replacements.len());

    for &replacement in replacements {
        let candidate_raw = if *next_id == 0 { 1 } else { *next_id };
        if candidate_raw > effective_limit {
            return Err(RewriteError::SiteLimitExceeded {
                max_sites: effective_limit,
            });
        }
        let Ok(id) = MutantId::try_from(candidate_raw) else {
            return Err(RewriteError::SiteLimitExceeded {
                max_sites: effective_limit,
            });
        };
        *next_id = candidate_raw.saturating_add(1);

        let site_occurrence_index = occurrences.next_index(
            &enclosing_item_path,
            operator.source_token(),
            replacement.label,
            &normalized_ast_context,
        );
        let fingerprint = compute_mutant_fingerprint(
            &config.package_name,
            rel_path.as_str(),
            &enclosing_item_path,
            operator.source_token(),
            replacement.label,
            &normalized_ast_context,
            site_occurrence_index,
        );

        sites.push(MutantSite {
            id,
            fingerprint,
            package: config.package_name.clone(),
            file: rel_path.clone(),
            enclosing_item_path: enclosing_item_path.clone(),
            operator,
            replacement,
            span,
            location,
            end_location,
            site_occurrence_index,
            normalized_ast_context: normalized_ast_context.clone(),
        });
        arms.push(PlannedArm { id, replacement });
    }

    let node_idx = nodes.len();
    nodes.push(PlannedNode {
        span,
        operator,
        kind,
        arms,
        children: Vec::new(),
    });
    if let Some(&parent_idx) = parent_stack.last() {
        nodes[parent_idx].children.push(node_idx);
    } else {
        root_nodes.push(node_idx);
    }

    Ok(node_idx)
}

#[derive(Debug, Clone)]
struct RenderedSegment {
    text: String,
    spans: Vec<AttributionSpan>,
}

fn shift_spans(spans: &[AttributionSpan], delta: usize) -> Vec<AttributionSpan> {
    spans
        .iter()
        .map(|span| AttributionSpan {
            start_byte: span.start_byte + delta,
            end_byte: span.end_byte + delta,
            kind: span.kind.clone(),
        })
        .collect()
}

fn extract_path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    for attr in attrs {
        if attr.path().is_ident("path")
            && let syn::Meta::NameValue(nv) = &attr.meta
            && let syn::Expr::Lit(expr_lit) = &nv.value
            && let syn::Lit::Str(lit_str) = &expr_lit.lit
        {
            return Some(lit_str.value());
        }
    }
    None
}

fn render_node(
    source: &str,
    node: &PlannedNode,
    active_arms: &[PlannedArm],
    child_edits: &[(SourceSpan, RenderedSegment)],
) -> Result<RenderedSegment, RewriteError> {
    let site_id = active_arms[0].id.get();
    let strategy = node.operator.eval_strategy();
    let orig_op = node.operator.source_token();
    let active_ids: Vec<MutantId> = active_arms.iter().map(|arm| arm.id).collect();

    let mut out = String::new();
    let mut spans = Vec::new();

    match (&node.kind, strategy) {
        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::ValueBinary) => {
            let (lhs, gap_nl, rhs) =
                render_binary_parts(source, *lhs_span, *rhs_span, child_edits)?;
            let _ = write!(
                out,
                "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_l = "
            );
            let lhs_offset = out.len();
            out.push_str(&lhs.text);
            spans.extend(shift_spans(&lhs.spans, lhs_offset));
            let _ = write!(
                out,
                ";{gap_nl} #[allow(unused_parens, unused_braces)] let __turtles_r = "
            );
            let rhs_offset = out.len();
            out.push_str(&rhs.text);
            spans.extend(shift_spans(&rhs.spans, rhs_offset));
            out.push_str(
                "; #[allow(arithmetic_overflow, unconditional_panic)] match ::__turtles_runtime::active_mutant() { ",
            );
            for arm in active_arms {
                let op = arm.replacement.emitted_op.unwrap_or(arm.replacement.label);
                let arm_start = out.len();
                let _ = write!(out, "{} => __turtles_l {op} __turtles_r", arm.id.get());
                let arm_end = out.len();
                spans.push(AttributionSpan {
                    start_byte: arm_start,
                    end_byte: arm_end,
                    kind: MutantSpanKind::Arm(arm.id),
                });
                out.push_str(", ");
            }
            let _ = write!(out, "_ => __turtles_l {orig_op} __turtles_r }} }}");
        }

        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::BorrowCompare) => {
            let (lhs, gap_nl, rhs) =
                render_binary_parts(source, *lhs_span, *rhs_span, child_edits)?;
            let _ = write!(
                out,
                "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_l = &("
            );
            let lhs_offset = out.len();
            out.push_str(&lhs.text);
            spans.extend(shift_spans(&lhs.spans, lhs_offset));
            let _ = write!(
                out,
                ");{gap_nl} #[allow(unused_parens, unused_braces)] let __turtles_r = &("
            );
            let rhs_offset = out.len();
            out.push_str(&rhs.text);
            spans.extend(shift_spans(&rhs.spans, rhs_offset));
            out.push_str("); match ::__turtles_runtime::active_mutant() { ");
            for arm in active_arms {
                let op = arm.replacement.emitted_op.unwrap_or(arm.replacement.label);
                let arm_start = out.len();
                let _ = write!(out, "{} => __turtles_l {op} __turtles_r", arm.id.get());
                let arm_end = out.len();
                spans.push(AttributionSpan {
                    start_byte: arm_start,
                    end_byte: arm_end,
                    kind: MutantSpanKind::Arm(arm.id),
                });
                out.push_str(", ");
            }
            let _ = write!(out, "_ => __turtles_l {orig_op} __turtles_r }} }}");
        }

        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::CompoundAssign) => {
            let (lhs, gap_nl, rhs) =
                render_binary_parts(source, *lhs_span, *rhs_span, child_edits)?;
            let _ = write!(
                out,
                "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_r = "
            );
            let rhs_offset = out.len();
            out.push_str(&rhs.text);
            spans.extend(shift_spans(&rhs.spans, rhs_offset));
            let _ = write!(
                out,
                ";{gap_nl} #[allow(unused_parens, unused_braces)] let __turtles_l = &mut ("
            );
            let lhs_offset = out.len();
            out.push_str(&lhs.text);
            spans.extend(shift_spans(&lhs.spans, lhs_offset));
            out.push_str(
                "); #[allow(arithmetic_overflow, unconditional_panic)] match ::__turtles_runtime::active_mutant() { ",
            );
            for arm in active_arms {
                let op = arm.replacement.emitted_op.unwrap_or(arm.replacement.label);
                let arm_start = out.len();
                let _ = write!(out, "{} => *__turtles_l {op} __turtles_r", arm.id.get());
                let arm_end = out.len();
                spans.push(AttributionSpan {
                    start_byte: arm_start,
                    end_byte: arm_end,
                    kind: MutantSpanKind::Arm(arm.id),
                });
                out.push_str(", ");
            }
            let _ = write!(out, "_ => *__turtles_l {orig_op} __turtles_r }} }}");
        }

        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::ShortCircuitAnd) => {
            let (lhs, gap_nl, rhs) =
                render_binary_parts(source, *lhs_span, *rhs_span, child_edits)?;
            let arm_id = active_arms[0].id;
            let mut_id = arm_id.get();
            let _ = write!(
                out,
                "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_l: bool = "
            );
            let lhs_offset = out.len();
            out.push_str(&lhs.text);
            spans.extend(shift_spans(&lhs.spans, lhs_offset));
            let _ = write!(out, ";{gap_nl} #[allow(unused_parens, unused_braces)] ");
            let arm_start = out.len();
            let _ = write!(
                out,
                "if __turtles_l == (::__turtles_runtime::active_mutant() == {mut_id}) {{ __turtles_l }}"
            );
            let arm_end = out.len();
            spans.push(AttributionSpan {
                start_byte: arm_start,
                end_byte: arm_end,
                kind: MutantSpanKind::Arm(arm_id),
            });
            out.push_str(" else { ");
            let rhs_offset = out.len();
            out.push_str(&rhs.text);
            spans.extend(shift_spans(&rhs.spans, rhs_offset));
            out.push_str(" } }");
        }

        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::ShortCircuitOr) => {
            let (lhs, gap_nl, rhs) =
                render_binary_parts(source, *lhs_span, *rhs_span, child_edits)?;
            let arm_id = active_arms[0].id;
            let mut_id = arm_id.get();
            let _ = write!(
                out,
                "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_l: bool = "
            );
            let lhs_offset = out.len();
            out.push_str(&lhs.text);
            spans.extend(shift_spans(&lhs.spans, lhs_offset));
            let _ = write!(out, ";{gap_nl} #[allow(unused_parens, unused_braces)] ");
            let arm_start = out.len();
            let _ = write!(
                out,
                "if __turtles_l != (::__turtles_runtime::active_mutant() == {mut_id}) {{ __turtles_l }}"
            );
            let arm_end = out.len();
            spans.push(AttributionSpan {
                start_byte: arm_start,
                end_byte: arm_end,
                kind: MutantSpanKind::Arm(arm_id),
            });
            out.push_str(" else { ");
            let rhs_offset = out.len();
            out.push_str(&rhs.text);
            spans.extend(shift_spans(&rhs.spans, rhs_offset));
            out.push_str(" } }");
        }

        (PlannedNodeKind::Unary { operand_span }, OperandEvalStrategy::UnaryDelete) => {
            let mut operand_edits: Vec<(SourceSpan, RenderedSegment)> = child_edits.to_vec();
            operand_edits.sort_by_key(|(span, _)| span.start);
            let operand = render_subslice(source, *operand_span, &operand_edits)?;
            let gap_nl = "\n".repeat(count_newlines(&source[node.span.start..operand_span.start]));
            let arm_id = active_arms[0].id;
            let mut_id = arm_id.get();
            let _ = write!(
                out,
                "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_v = {gap_nl}"
            );
            let op_offset = out.len();
            out.push_str(&operand.text);
            spans.extend(shift_spans(&operand.spans, op_offset));
            out.push_str(
                "; #[allow(arithmetic_overflow, unconditional_panic)] match ::__turtles_runtime::active_mutant() { ",
            );
            let arm_start = out.len();
            let _ = write!(out, "{mut_id} => __turtles_v");
            let arm_end = out.len();
            spans.push(AttributionSpan {
                start_byte: arm_start,
                end_byte: arm_end,
                kind: MutantSpanKind::Arm(arm_id),
            });
            let _ = write!(out, ", _ => {orig_op}__turtles_v }} }}");
        }

        (PlannedNodeKind::BoolLit, OperandEvalStrategy::BoolLiteralFlip) => {
            let _ = write!(
                out,
                "{{ ::__turtles_runtime::record_reach({site_id}); match ::__turtles_runtime::active_mutant() {{ "
            );
            for arm in active_arms {
                let lit = arm.replacement.emitted_op.unwrap_or(arm.replacement.label);
                let arm_start = out.len();
                let _ = write!(out, "{} => {lit}", arm.id.get());
                let arm_end = out.len();
                spans.push(AttributionSpan {
                    start_byte: arm_start,
                    end_byte: arm_end,
                    kind: MutantSpanKind::Arm(arm.id),
                });
                out.push_str(", ");
            }
            let _ = write!(out, "_ => {orig_op} }} }}");
        }

        _ => {
            return Err(RewriteError::InvalidSpan {
                detail: "mismatched planned node kind and operator strategy".to_owned(),
            });
        }
    }

    spans.push(AttributionSpan {
        start_byte: 0,
        end_byte: out.len(),
        kind: MutantSpanKind::NodeWrapper(active_ids),
    });

    Ok(RenderedSegment { text: out, spans })
}

fn render_binary_parts(
    source: &str,
    lhs_span: SourceSpan,
    rhs_span: SourceSpan,
    child_edits: &[(SourceSpan, RenderedSegment)],
) -> Result<(RenderedSegment, String, RenderedSegment), RewriteError> {
    let mut lhs_edits: Vec<(SourceSpan, RenderedSegment)> = Vec::new();
    let mut rhs_edits: Vec<(SourceSpan, RenderedSegment)> = Vec::new();
    for (span, seg) in child_edits {
        if span.start >= lhs_span.start && span.end <= lhs_span.end {
            lhs_edits.push((*span, seg.clone()));
        } else if span.start >= rhs_span.start && span.end <= rhs_span.end {
            rhs_edits.push((*span, seg.clone()));
        }
    }
    lhs_edits.sort_by_key(|(span, _)| span.start);
    rhs_edits.sort_by_key(|(span, _)| span.start);

    let lhs = render_subslice(source, lhs_span, &lhs_edits)?;
    let rhs = render_subslice(source, rhs_span, &rhs_edits)?;
    let gap_nl = "\n".repeat(count_newlines(&source[lhs_span.end..rhs_span.start]));
    Ok((lhs, gap_nl, rhs))
}

fn render_subslice(
    source: &str,
    target_span: SourceSpan,
    sorted_edits: &[(SourceSpan, RenderedSegment)],
) -> Result<RenderedSegment, RewriteError> {
    let mut out = String::with_capacity(target_span.end.saturating_sub(target_span.start));
    let mut spans = Vec::new();
    let mut pos = target_span.start;
    for (span, replacement) in sorted_edits {
        if span.start < pos || span.end > target_span.end {
            return Err(RewriteError::OverlappingEdit {
                first_end: pos,
                second_start: span.start,
            });
        }
        out.push_str(&source[pos..span.start]);
        let seg_offset = out.len();
        out.push_str(&replacement.text);
        spans.extend(shift_spans(&replacement.spans, seg_offset));
        pos = span.end;
    }
    out.push_str(&source[pos..target_span.end]);
    Ok(RenderedSegment { text: out, spans })
}

fn count_newlines(text: &str) -> usize {
    text.bytes().filter(|&b| b == b'\n').count()
}

/// Iteratively checks whether `expr` is an `Expr::Let` or a `&&`-chain containing an `Expr::Let`.
fn is_let_chain_operand(root: &syn::Expr) -> bool {
    let mut stack = vec![root];
    while let Some(expr) = stack.pop() {
        match expr {
            syn::Expr::Let(_) => return true,
            syn::Expr::Binary(bin) if matches!(bin.op, syn::BinOp::And(_)) => {
                stack.push(&bin.left);
                stack.push(&bin.right);
            }
            syn::Expr::Group(group) => stack.push(&group.expr),
            syn::Expr::Paren(paren) => stack.push(&paren.expr),
            _ => {}
        }
    }
    false
}

/// Guards `UnaryNeg` deletion on positive integer literals matching a signed-integer
/// minimum boundary so `let __turtles_v = <lit>;` never triggers `literal out of range`.
fn is_signed_min_int_literal(mut expr: &syn::Expr) -> bool {
    loop {
        match expr {
            syn::Expr::Group(g) => expr = &g.expr,
            syn::Expr::Paren(p) => expr = &p.expr,
            syn::Expr::Lit(expr_lit) => {
                if let syn::Lit::Int(lit_int) = &expr_lit.lit {
                    return matches!(
                        lit_int.base10_digits(),
                        "128"
                            | "32768"
                            | "2147483648"
                            | "9223372036854775808"
                            | "170141183460469231731687303715884105728"
                    );
                }
                return false;
            }
            _ => return false,
        }
    }
}

/// Returns `true` if `attrs` marks a test item or test-only configuration (`#[test]`,
/// `#[cfg(test)]`, `#[cfg_attr(..., test)]`, etc.), while leaving `#[cfg(not(test))]` active.
fn has_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(is_test_attr)
}

fn path_ends_with_test(path: &syn::Path) -> bool {
    matches!(path.segments.last(), Some(seg) if seg.ident == "test")
}

fn ignore_nested_meta(_meta: syn::meta::ParseNestedMeta<'_>) -> syn::Result<()> {
    Ok(())
}

fn drain_meta_payload(meta: &syn::meta::ParseNestedMeta<'_>) {
    if meta.input.peek(syn::Token![=]) {
        if let Ok(value) = meta.value() {
            let _ = value.parse::<syn::Expr>();
        }
    } else if meta.input.peek(syn::token::Paren) {
        let _ = meta.parse_nested_meta(ignore_nested_meta);
    }
}

fn is_test_attr(attr: &syn::Attribute) -> bool {
    let path = attr.path();
    if path_ends_with_test(path) {
        return true;
    }

    if path.is_ident("cfg") {
        let mut is_cfg_test = false;
        let _ = attr.parse_nested_meta(|meta| {
            if cfg_meta_mentions_test(&meta) {
                is_cfg_test = true;
            }
            Ok(())
        });
        return is_cfg_test;
    }

    if path.is_ident("cfg_attr") {
        let mut arg_index = 0usize;
        let mut has_applied_test = false;
        let _ = attr.parse_nested_meta(|meta| {
            if arg_index > 0 && path_ends_with_test(&meta.path) {
                has_applied_test = true;
            }
            // Drain any nested list/value so subsequent top-level `cfg_attr` arguments parse cleanly.
            drain_meta_payload(&meta);
            arg_index += 1;
            Ok(())
        });
        return has_applied_test;
    }

    false
}

fn cfg_meta_mentions_test(meta: &syn::meta::ParseNestedMeta<'_>) -> bool {
    if meta.path.is_ident("test") {
        return true;
    }
    if meta.path.is_ident("not") {
        // Consume `not(...)` without treating `cfg(not(test))` as a test item.
        let _ = meta.parse_nested_meta(ignore_nested_meta);
        return false;
    }
    if meta.path.is_ident("all") || meta.path.is_ident("any") {
        let mut found = false;
        let _ = meta.parse_nested_meta(|inner| {
            if cfg_meta_mentions_test(&inner) {
                found = true;
            }
            Ok(())
        });
        return found;
    }
    drain_meta_payload(meta);
    false
}

fn expr_has_test_attr(expr: &syn::Expr) -> bool {
    let attrs: &[syn::Attribute] = match expr {
        syn::Expr::Array(e) => &e.attrs,
        syn::Expr::Assign(e) => &e.attrs,
        syn::Expr::Async(e) => &e.attrs,
        syn::Expr::Await(e) => &e.attrs,
        syn::Expr::Binary(e) => &e.attrs,
        syn::Expr::Block(e) => &e.attrs,
        syn::Expr::Break(e) => &e.attrs,
        syn::Expr::Call(e) => &e.attrs,
        syn::Expr::Cast(e) => &e.attrs,
        syn::Expr::Closure(e) => &e.attrs,
        syn::Expr::Const(e) => &e.attrs,
        syn::Expr::Continue(e) => &e.attrs,
        syn::Expr::Field(e) => &e.attrs,
        syn::Expr::ForLoop(e) => &e.attrs,
        syn::Expr::Group(e) => &e.attrs,
        syn::Expr::If(e) => &e.attrs,
        syn::Expr::Index(e) => &e.attrs,
        syn::Expr::Infer(e) => &e.attrs,
        syn::Expr::Let(e) => &e.attrs,
        syn::Expr::Lit(e) => &e.attrs,
        syn::Expr::Loop(e) => &e.attrs,
        syn::Expr::Macro(e) => &e.attrs,
        syn::Expr::Match(e) => &e.attrs,
        syn::Expr::MethodCall(e) => &e.attrs,
        syn::Expr::Paren(e) => &e.attrs,
        syn::Expr::Path(e) => &e.attrs,
        syn::Expr::Range(e) => &e.attrs,
        syn::Expr::RawAddr(e) => &e.attrs,
        syn::Expr::Reference(e) => &e.attrs,
        syn::Expr::Repeat(e) => &e.attrs,
        syn::Expr::Return(e) => &e.attrs,
        syn::Expr::Struct(e) => &e.attrs,
        syn::Expr::Try(e) => &e.attrs,
        syn::Expr::TryBlock(e) => &e.attrs,
        syn::Expr::Tuple(e) => &e.attrs,
        syn::Expr::Unary(e) => &e.attrs,
        syn::Expr::Unsafe(e) => &e.attrs,
        syn::Expr::While(e) => &e.attrs,
        syn::Expr::Yield(e) => &e.attrs,
        _ => &[],
    };
    has_test_attr(attrs)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
    use opentelemetry_sdk::metrics::reader::MetricReader;
    use opentelemetry_sdk::metrics::{ManualReader, SdkMeterProvider};
    use proptest::prelude::*;
    use rstest::rstest;
    use turtles_model::{ExitCode, MutantId, WorkspaceRelPath};

    use super::{
        PARSE_THREAD_STACK_BYTES, REWRITE_PER_KLOC_MS_BUCKETS, RewriteConfig, RewriteMetrics,
        const_expr_has_skip_candidate, has_test_attr, plan_file_mutations, rewrite_file,
        rewrite_file_with_disabled,
    };
    use crate::operators::OperatorKind;
    use crate::{RewriteError, SourceFile};

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    fn src(code: &str) -> SourceFile {
        SourceFile::from_text(rel("src/lib.rs"), code.to_owned()).unwrap()
    }

    #[rstest]
    #[case::item_const("pub const C: i32 = 1 + 2;\n")]
    #[case::item_static("pub static S: i32 = 3 * 4;\n")]
    #[case::impl_item_const("pub struct A;\nimpl A { pub const K: i32 = 1 + 2; }\n")]
    #[case::trait_item_const("pub trait T { const K: i32 = 1 + 2; }\n")]
    #[case::variant_discriminant("pub enum E { A = 1 + 2, B = 3 * 4 }\n")]
    #[case::const_param_default("pub struct Buf<const N: usize = { 1 + 2 }>([u8; N]);\n")]
    #[case::const_fn("pub const fn add_c(a: i32, b: i32) -> i32 { a + b }\n")]
    #[case::impl_const_fn("pub struct A;\nimpl A { pub const fn f(x: i32) -> i32 { x + 1 } }\n")]
    #[case::trait_const_fn("pub trait T { const fn f(x: i32) -> i32 { x + 1 } }\n")]
    #[case::expr_const("pub fn f() -> i32 { const { 1 + 2 } }\n")]
    #[case::type_array_len("pub fn f(x: [u8; 2 + 2]) -> usize { x.len() }\n")]
    #[case::expr_repeat_len("pub fn f() -> [u8; 4] { [0u8; 2 + 2] }\n")]
    #[case::generic_arg_const("pub struct G<const N: usize>;\npub fn f() -> G<{ 1 + 1 }> { G }\n")]
    #[case::unsafe_block("pub fn f(x: i32) -> i32 { unsafe { x + 1 } }\n")]
    #[case::unsafe_fn("pub unsafe fn f(x: i32) -> i32 { x + 1 }\n")]
    #[case::impl_unsafe_fn("pub struct A;\nimpl A { pub unsafe fn f(x: i32) -> i32 { x + 1 } }\n")]
    #[case::trait_unsafe_fn("pub trait T { unsafe fn f(x: i32) -> i32 { x + 1 } }\n")]
    #[case::const_unsafe_fn("pub const unsafe fn f(x: i32) -> i32 { x + 1 }\n")]
    #[case::macro_expr("pub fn f(x: i32) { println!(\"{}\", x + 1); }\n")]
    #[case::match_guard("pub fn f(x: i32) -> i32 { match x { n if n > 0 => n, _ => 0 } }\n")]
    #[case::test_attr("#[test]\nfn my_test() { let _ = 1 + 2; }\n")]
    #[case::cfg_test_mod("#[cfg(test)]\nmod tests { fn helper() -> i32 { 1 + 2 } }\n")]
    #[case::cfg_attr_test("#[cfg_attr(all(), test)]\nfn cond_test() { let _ = 1 + 2; }\n")]
    #[case::signed_min_i8("pub fn f() -> i8 { -128 }\n")]
    #[case::signed_min_i16("pub fn f() -> i16 { -32768 }\n")]
    #[case::signed_min_i32("pub fn f() -> i32 { -2147483648 }\n")]
    #[case::signed_min_i64("pub fn f() -> i64 { -9223372036854775808 }\n")]
    #[case::signed_min_i128("pub fn f() -> i128 { -170141183460469231731687303715884105728 }\n")]
    #[case::signed_min_hex("pub fn f() -> i8 { -0x80i8 }\n")]
    fn guarded_contexts_produce_zero_mutants(#[case] code: &str) {
        let source = src(code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();
        assert!(
            out.active_sites.is_empty(),
            "expected 0 mutants for guarded code:\n{code}\ngot: {:?}",
            out.active_sites
        );
        assert_eq!(out.rewritten_source, code);
        assert_eq!(next_id, 1);
    }

    #[test]
    fn allow_unsafe_opt_in_mutates_unsafe_sites_while_const_unsafe_fn_stays_skipped() {
        let code = r#"
pub const unsafe fn always_const(x: i32) -> i32 { x + 1 }
pub unsafe fn danger(x: i32) -> i32 { x + 1 }
pub fn wrapper(x: i32) -> i32 { unsafe { x + 2 } }
"#;
        let source = src(code);
        let default_cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let default_out = rewrite_file(&source, &default_cfg, &mut next_id, None).unwrap();
        assert!(default_out.active_sites.is_empty());
        assert_eq!(default_out.skips().const_context, 1);
        assert_eq!(default_out.skips().unsafe_block, 2);
        assert_eq!(default_out.skip_breakdown().const_fns, 1);
        assert_eq!(default_out.skip_breakdown().unsafe_sites, 2);

        let opt_in_cfg = RewriteConfig::new("demo").with_allow_unsafe(true);
        let mut opt_id = 1;
        let opt_in_out = rewrite_file(&source, &opt_in_cfg, &mut opt_id, None).unwrap();
        assert_eq!(opt_in_out.active_sites.len(), 4);
        assert_eq!(opt_in_out.skips().const_context, 1);
        assert_eq!(opt_in_out.skips().unsafe_block, 0);
        assert!(
            opt_in_out
                .active_sites
                .iter()
                .all(|s| s.enclosing_item_path == "danger" || s.enclosing_item_path == "wrapper")
        );
    }

    #[test]
    fn visits_default_trait_methods_nested_fns_repeat_expr_and_let_chain_siblings() {
        let code = r#"
pub trait Scorer {
    const BASE: i32 = 1 + 2;
    fn score(&self, x: i32) -> i32 {
        fn inner_bias(y: i32) -> i32 {
            y + 1
        }
        inner_bias(x) * 2
    }
}

pub fn repeat_and_let_chain(opt: Option<i32>) -> [i32; 2] {
    if let Some(v) = opt && v > 0 {
        [v + 1; 1 + 1]
    } else {
        [0; 2]
    }
}
"#;
        let source = src(code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

        let paths: Vec<&str> = out
            .active_sites
            .iter()
            .map(|s| s.enclosing_item_path.as_str())
            .collect();
        assert!(paths.contains(&"Scorer::score::inner_bias"));
        assert!(paths.contains(&"Scorer::score"));
        assert!(paths.contains(&"repeat_and_let_chain"));

        // `&&` in `if let Some(v) = opt && v > 0` must NOT be mutated, while `v > 0` and `v + 1` MUST be.
        assert!(
            !out.active_sites
                .iter()
                .any(|s| s.operator == OperatorKind::And),
            "let-chain && must be guarded"
        );
        assert!(
            out.active_sites
                .iter()
                .any(|s| s.operator == OperatorKind::Gt),
            "non-let sibling v > 0 must be mutated"
        );
        // `1 + 1` in `[v + 1; 1 + 1]` is guarded, while `v + 1` is mutated.
        let repeat_adds: Vec<&str> = out
            .active_sites
            .iter()
            .filter(|s| {
                s.enclosing_item_path == "repeat_and_let_chain" && s.operator == OperatorKind::Add
            })
            .map(|s| s.normalized_ast_context.as_str())
            .collect();
        assert_eq!(repeat_adds, vec!["v + 1", "v + 1"]);

        // Rewritten source must re-parse cleanly as valid Rust.
        syn::parse_file(&out.rewritten_source).expect("rewritten source must parse with syn");
    }

    #[test]
    fn selective_pruning_omits_disabled_arms_and_full_pruning_is_byte_identical() {
        let code = "pub fn calc(a: i32, b: i32, c: i32) -> i32 {\n    (a + b) * c\n}\n";
        let source = src(code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let plan = plan_file_mutations(&source, &cfg, &mut next_id).unwrap();
        assert_eq!(plan.site_count(), 4);

        // Disable all arms of outer `*`, keeping inner `+` enabled.
        let outer_ids: BTreeSet<MutantId> = plan
            .sites()
            .iter()
            .filter(|s| s.operator == OperatorKind::Mul)
            .map(|s| s.id)
            .collect();
        let partial = rewrite_file_with_disabled(&source, &plan, &outer_ids).unwrap();
        assert_eq!(partial.active_sites.len(), 2);
        assert!(
            partial
                .active_sites
                .iter()
                .all(|s| s.operator == OperatorKind::Add)
        );
        assert!(partial.rewritten_source.contains(") * c"));
        syn::parse_file(&partial.rewritten_source).expect("partially pruned source must parse");

        // Disable every mutant: output must be byte-for-byte identical to original source.
        let all_ids: BTreeSet<MutantId> = plan.sites().iter().map(|s| s.id).collect();
        let fully_pruned = rewrite_file_with_disabled(&source, &plan, &all_ids).unwrap();
        assert!(fully_pruned.active_sites.is_empty());
        assert!(fully_pruned.edits.is_empty());
        assert_eq!(fully_pruned.rewritten_source, code);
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

        let mut rm = ResourceMetrics::default();
        reader.collect(&mut rm).unwrap();

        let mut recorded_count = 0u64;
        for scope_metrics in rm.scope_metrics() {
            for metric in scope_metrics.metrics() {
                if metric.name() == "turtles.rewrite.per_kloc_ms"
                    && let AggregatedMetrics::F64(MetricData::Histogram(hist)) = metric.data()
                {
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
        }
        assert_eq!(recorded_count, 1);
    }

    #[test]
    fn const_expr_has_skip_candidate_covers_all_expr_variants() {
        let positive_cases = [
            "1 + 2",
            "!true",
            "-1",
            "true",
            "mac!()",
            "0..4",
            "&raw const X",
            "const { 1 }",
            "{ let x = 1 + 2; x }",
            "{ let Some(x) = y else { panic!() }; x }",
            "{ mac!(); 1 }",
            "(1 + 2)",
            "(1 + 2) as usize",
            "&(1 + 2)",
            "s.field_base(1 + 2).x",
            "arr[1 + 2]",
            "f(1 + 2)",
            "[1 + 2]",
            "[0; 1 + 2]",
            "(0, 1 + 2)",
            "if true { 1 } else { 2 }",
            "if c { 1 + 2 } else { 3 }",
            "if c { 1 } else { 2 + 3 }",
            "match x { _ => 1 + 2 }",
            "S { a: 1 + 2, ..base }",
            "S { a: 1, ..f(2 + 3) }",
            "x = 1 + 2",
            "f(1 + 2)?",
            "unsafe { 1 + 2 }",
            "*(&1 + &2)",
        ];
        for expr_src in positive_cases {
            let expr: syn::Expr = syn::parse_str(expr_src).expect(expr_src);
            assert!(
                const_expr_has_skip_candidate(&expr),
                "expected skip candidate for {expr_src}"
            );
        }

        let negative_cases = [
            "42",
            "N",
            "{ fn inner() {} let x = 1; x }",
            "S { a: 1, ..base }",
            "if c { 1 } else { 2 }",
            "match x { _ => 1 }",
            "unsafe { 1 }",
            "*p",
        ];
        for expr_src in negative_cases {
            let expr: syn::Expr = syn::parse_str(expr_src).expect(expr_src);
            assert!(
                !const_expr_has_skip_candidate(&expr),
                "expected no skip candidate for {expr_src}"
            );
        }
    }

    #[test]
    fn test_attr_detection_handles_cfg_combinators_and_cfg_attr_variants() {
        let check = |src_item: &str| -> bool {
            let item: syn::ItemFn = syn::parse_str(src_item).expect(src_item);
            has_test_attr(&item.attrs)
        };

        assert!(check("#[test] fn f() {}"));
        assert!(check("#[core::prelude::v1::test] fn f() {}"));
        assert!(check("#[cfg(test)] fn f() {}"));
        assert!(check("#[cfg(all(unix, test))] fn f() {}"));
        assert!(check("#[cfg(any(feature = \"x\", test))] fn f() {}"));
        assert!(check("#[cfg_attr(target_os = \"linux\", test)] fn f() {}"));
        assert!(check("#[cfg_attr(all(unix), test)] fn f() {}"));

        assert!(!check("#[cfg(not(test))] fn f() {}"));
        assert!(!check("#[cfg(feature = \"x\")] fn f() {}"));
        assert!(!check("#[cfg(target_os = \"linux\")] fn f() {}"));
        assert!(!check("#[cfg(custom(nested))] fn f() {}"));
        assert!(!check("#[cfg_attr(all(unix), allow(dead_code))] fn f() {}"));
        assert!(!check("#[allow(dead_code)] fn f() {}"));
    }

    #[test]
    fn visitor_covers_items_generics_types_patterns_and_control_flow_expressions() {
        let code = r#"
#[cfg(test)]
use std::fmt;
#[cfg(test)]
extern crate core as core_test;
#[cfg(test)]
extern "C" {}

mod inner_mod {
    #[cfg(test)]
    const SKIP_C: i32 = 1;
    #[cfg(test)]
    static SKIP_S: i32 = 1;
    #[cfg(test)]
    macro_rules_call!();
    #[cfg(test)]
    struct SkipStruct;
    #[cfg(test)]
    enum SkipEnum { A }
    #[cfg(test)]
    union SkipUnion { a: u8 }
    #[cfg(test)]
    type SkipTy = u8;
    #[cfg(test)]
    trait SkipTr {}
    #[cfg(test)]
    impl SkipStruct {}

    pub struct Holder<'a, T: Clone = [u8; 1 + 1], const N: usize = { 2 + 2 }>
    where
        T: Iterator<Item = [u8; 1 + 1]>,
    {
        pub data: &'a [T; 1 + 1],
        #[cfg(test)]
        pub test_only: u8,
    }

    pub enum Choice {
        A([u8; 1 + 1]),
        B = 1 + 2,
        #[cfg(test)]
        TestVar,
        C {
            #[cfg(test)]
            ignored: u8,
            kept: *const [u8; 1 + 1],
        },
    }

    pub union RawU {
        pub a: [u8; 1 + 1],
        #[cfg(test)]
        pub b: u8,
    }

    pub type FnAlias = fn([u8; 1 + 1]) -> ([u8; 2 + 2], (u8,), !, *mut u8, dyn Iterator<Item = u8>);
    pub type MacTy = my_ty_mac!();
    pub type AssocBound<T> = <T as TraitWithAssoc<Item: Clone, K = { 1 + 1 }>>::Assoc;

    pub trait SuperTr: Clone + Fn([u8; 1 + 1]) -> [u8; 2 + 2] {
        #[cfg(test)]
        fn skipped_method(&self);
        #[cfg(test)]
        const SKIP_CONST: u8 = 1;
        #[cfg(test)]
        type SkipAssoc;
        #[cfg(test)]
        skipped_trait_mac!();

        type Assoc: Clone = [u8; 1 + 1];
        const DEF: i32 = 1 + 2;
        fn abstract_sig(self: Box<Self>, x: impl Clone) -> i32;
        trait_mac!();
    }

    impl SuperTr for u8 {
        #[cfg(test)]
        fn skipped_impl_fn(&self) {}
        #[cfg(test)]
        const SKIP_IMPL_CONST: u8 = 1;
        #[cfg(test)]
        type SkipImplTy = u8;
        #[cfg(test)]
        skipped_impl_mac!();

        type Assoc = [u8; 1 + 1];
        const DEF: i32 = 1 + 2;
        fn abstract_sig(self: Box<Self>, _x: impl Clone) -> i32 {
            1 + 2
        }
        impl_mac!();
    }

    pub fn rich_control_flow(
        items: &[i32],
        opt: Option<i32>,
        mut acc: i32,
        pair: (i32, i32),
    ) -> i32 {
        #[cfg(test)]
        let _ignored_local = 1 + 2;
        let Some(seed) = opt else {
            return acc + 1;
        };
        let arr = [seed + 1, 2];
        let idx_val = arr[0 + 1];
        acc = idx_val + pair.0;
        let _tuple = (acc + 1, (acc + 2));
        let _cast = (acc + 1) as i64;
        let _ref = &(acc + 1);
        let _raw = &raw const acc;
        let _closure = |(a, b): (i32, i32)| -> i32 { a + b };
        let _m = items.iter().collect::<Vec<&i32>>();
        let _q = <i32 as Clone>::clone(&acc);
        let _st = DemoStruct {
            a: acc + 1,
            #[cfg(test)]
            b: 1 + 2,
            ..base_struct(acc + 2)
        };
        for x in 0..(acc + 1) {
            acc += x;
        }
        while acc > 10 {
            acc -= 1;
            break;
        }
        let looped = loop {
            if acc == 0 {
                continue;
            }
            break acc + 1;
        };
        let _matched = match looped {
            #[cfg(test)]
            0 => 99 + 1,
            true_or_neg @ (-1 | -2..=0) if true_or_neg > 0 => true_or_neg + 1,
            pat_mac!() => 0,
            const { 1 + 1 } => 2,
            other => other + 1,
        };
        let _pat_forms = |(&r, [a, ..], DemoStruct { a: sa, #[cfg(test)] b: _sb, .. }, TupleS(ts), (p)): (&i32, [i32; 2], DemoStruct, TupleS, (i32,))| {
            r + a + sa + ts + p
        };
        let _lit_pats = match (true, -1.5_f64) {
            (true, -1.5) => 1 + 1,
            _ => 0,
        };
        #[cfg(test)]
        {
            let _ = 1 + 2;
        }
        stmt_mac!();
        #[cfg(test)]
        skipped_stmt_mac!();
        let _fut = async { fallible(acc + 1).await? };
        _matched
    }
}
"#;
        let source = src(code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 0;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();
        assert_eq!(out.plan.file().as_str(), "src/lib.rs");
        assert!(!out.sites().is_empty());
        assert!(out.excluded_test_items() > 0);
        assert!(out.skips().const_context > 0);
        assert!(out.skips().array_length > 0);
        assert!(out.skips().pattern > 0);
        assert!(out.skips().match_guard > 0);
        assert!(out.skips().macro_invocation > 0);
        assert!(out.skips().non_switchable_operator > 0);
        assert!(next_id > 1);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn proptest_rewrite_preserves_newlines_sentinel_lines_parses_and_full_pruning_round_trips(
            pre_lines in 0usize..8,
            gap_lines in 0usize..4,
            post_lines in 0usize..8,
            op_idx in 0usize..10,
            use_neg in any::<bool>(),
            use_bool_flip in any::<bool>(),
        ) {
            let bin_ops = ["+", "-", "*", "/", "%", "==", "!=", "<", "&&", "||"];
            let op = bin_ops[op_idx];
            let is_bool_op = matches!(op, "&&" | "||");

            let mut code = String::new();
            for i in 0..pre_lines {
                code.push_str(&format!("// pre {i}\n"));
            }
            code.push_str("pub fn prop_fn(a: i32, b: i32, p: bool, q: bool) -> i32 {\n");
            code.push_str("    let sentinel_before = line!();\n");
            let expr = if is_bool_op {
                let rhs = if use_bool_flip { "true" } else { "q" };
                format!("if p\n{} {op}\n{} {rhs} {{ 1 }} else {{ 0 }}", "\n".repeat(gap_lines), "\n".repeat(gap_lines))
            } else if matches!(op, "==" | "!=" | "<") {
                format!("if a\n{} {op}\n{} b {{ 1 }} else {{ 0 }}", "\n".repeat(gap_lines), "\n".repeat(gap_lines))
            } else if use_neg {
                format!("-(a\n{} {op}\n{} b)", "\n".repeat(gap_lines), "\n".repeat(gap_lines))
            } else {
                format!("a\n{} {op}\n{} b", "\n".repeat(gap_lines), "\n".repeat(gap_lines))
            };
            code.push_str(&format!("    let val = {expr};\n"));
            code.push_str("    let sentinel_after = line!();\n");
            code.push_str("    val + (sentinel_before as i32) + (sentinel_after as i32)\n");
            code.push_str("}\n");
            for i in 0..post_lines {
                code.push_str(&format!("// post {i}\n"));
            }

            let source = SourceFile::from_text(rel("src/prop.rs"), code.clone()).unwrap();
            let cfg = RewriteConfig::new("prop_pkg");
            let mut next_id = 1;
            let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

            // 1. Exact total `\n` preservation.
            prop_assert_eq!(
                out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
                code.bytes().filter(|&b| b == b'\n').count()
            );

            // 2. Exact 1-based line numbers of sentinel lines before and after mutated expressions.
            let orig_before = code
                .lines()
                .position(|l| l.contains("sentinel_before = line!()"))
                .unwrap();
            let out_before = out
                .rewritten_source
                .lines()
                .position(|l| l.contains("sentinel_before = line!()"))
                .unwrap();
            prop_assert_eq!(out_before, orig_before);

            let orig_after = code
                .lines()
                .position(|l| l.contains("sentinel_after = line!()"))
                .unwrap();
            let out_after = out
                .rewritten_source
                .lines()
                .position(|l| l.contains("sentinel_after = line!()"))
                .unwrap();
            prop_assert_eq!(out_after, orig_after);

            // 3. Rewritten file must parse cleanly with syn::parse_file.
            prop_assert!(syn::parse_file(&out.rewritten_source).is_ok());

            // 4. Full pruning returns byte-for-byte original source.
            let all_disabled: BTreeSet<MutantId> = out.plan.sites().iter().map(|s| s.id).collect();
            let pruned = rewrite_file_with_disabled(&source, &out.plan, &all_disabled).unwrap();
            prop_assert_eq!(pruned.rewritten_source, code);
            prop_assert!(pruned.attribution_spans.is_empty());
        }
    }

    #[test]
    fn attribution_spans_map_exact_emitted_arms_and_wrappers_across_strategies_and_pruning() {
        let code = r#"
pub fn all_strategies(mut x: i32, y: i32, a: bool, b: bool) -> bool {
    let sum = (x + y) * 2;
    let cmp = sum < 10;
    x += y;
    let sc = (a && b) || !a;
    cmp && (sc || true)
}
"#;
        let source = src(code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();
        assert!(!out.attribution_spans.is_empty());

        let mut arm_ids = BTreeSet::new();
        let mut wrapper_count = 0usize;
        for span in &out.attribution_spans {
            let slice = &out.rewritten_source[span.start_byte..span.end_byte];
            match &span.kind {
                turtles_model::MutantSpanKind::Arm(id) => {
                    arm_ids.insert(*id);
                    assert!(
                        slice.contains(&id.get().to_string()),
                        "arm slice {slice:?} must contain mutant id {}",
                        id.get()
                    );
                }
                turtles_model::MutantSpanKind::NodeWrapper(ids) => {
                    wrapper_count += 1;
                    assert!(!ids.is_empty());
                    assert!(
                        slice.starts_with("{ ::__turtles_runtime::record_reach(")
                            && slice.ends_with('}'),
                        "wrapper slice must cover exact switch block, got {slice:?}"
                    );
                }
            }
        }
        let expected_ids: BTreeSet<MutantId> = out.active_sites.iter().map(|s| s.id).collect();
        assert_eq!(arm_ids, expected_ids);
        assert!(wrapper_count >= 7);

        // Partial prune disables one arm and shifts all downstream attribution spans accurately.
        let disabled: BTreeSet<MutantId> = [out.active_sites[0].id].into_iter().collect();
        let partial = rewrite_file_with_disabled(&source, &out.plan, &disabled).unwrap();
        for span in &partial.attribution_spans {
            let slice = &partial.rewritten_source[span.start_byte..span.end_byte];
            match &span.kind {
                turtles_model::MutantSpanKind::Arm(id) => {
                    assert!(!disabled.contains(id));
                    assert!(slice.contains(&id.get().to_string()));
                }
                turtles_model::MutantSpanKind::NodeWrapper(ids) => {
                    assert!(ids.iter().all(|id| !disabled.contains(id)));
                    assert!(slice.starts_with("{ ::__turtles_runtime::record_reach("));
                    assert!(slice.ends_with('}'));
                }
            }
        }
    }

    #[test]
    fn collect_plan_records_non_test_out_of_line_mods_and_skips_cfg_test_mods() {
        let code = r#"
mod alpha;
#[path = "custom/beta_impl.rs"]
mod beta;
mod outer {
    mod inner;
}
#[cfg(test)]
mod unit_tests;
"#;
        let source = src(code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let plan = plan_file_mutations(&source, &cfg, &mut next_id).unwrap();
        let mods = plan.out_of_line_mods();
        assert_eq!(mods.len(), 3);
        assert_eq!(mods[0].ident, "alpha");
        assert!(mods[0].inline_mod_path.is_empty());
        assert_eq!(mods[0].path_attr, None);

        assert_eq!(mods[1].ident, "beta");
        assert!(mods[1].inline_mod_path.is_empty());
        assert_eq!(mods[1].path_attr.as_deref(), Some("custom/beta_impl.rs"));

        assert_eq!(mods[2].ident, "inner");
        assert_eq!(mods[2].inline_mod_path, vec!["outer".to_owned()]);
        assert_eq!(mods[2].path_attr, None);
        assert_eq!(plan.excluded_test_items(), 1);
    }
}
