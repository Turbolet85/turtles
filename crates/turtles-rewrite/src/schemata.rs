//! Bounded 8 MiB stack AST parsing, iterative-worklist traversal, and
//! line-preserving switch-native mutant schemata generation.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::time::Instant;

use opentelemetry::metrics::{Histogram, Meter};
use proc_macro2::TokenStream;
use syn::spanned::Spanned;
use tracing::info_span;
use turtles_model::{Fingerprint, MAX_WORKSPACE_MUTANT_SITES, MutantId, WorkspaceRelPath};

use crate::RewriteError;
use crate::fingerprint::{
    ItemPathTracker, SiteOccurrenceCounter, compute_mutant_fingerprint, normalize_ast_context,
};
use crate::operators::{OperandEvalStrategy, OperatorKind, OperatorRegistry, OperatorReplacement};
use crate::source::{
    LineIndex, SourceFile, SourceLocation, SourceSpan, TextEdit, splice_line_preserving,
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
}

impl RewriteConfig {
    pub fn new(package_name: impl Into<String>) -> Self {
        Self {
            package_name: package_name.into(),
            registry: OperatorRegistry::default_v1(),
            max_workspace_sites: MAX_WORKSPACE_MUTANT_SITES,
        }
    }
}

/// Caller-injected OpenTelemetry metrics handle for `turtles-rewrite` (zero SDK initialization).
#[derive(Debug, Clone)]
pub struct RewriteMetrics {
    per_kloc_ms: Histogram<f64>,
}

impl RewriteMetrics {
    pub fn new(meter: &Meter) -> Self {
        let per_kloc_ms = meter
            .f64_histogram("turtles.rewrite.per_kloc_ms")
            .with_description("Source rewrite latency in milliseconds per 1,000 lines of code")
            .with_unit("ms/kloc")
            .with_boundaries(REWRITE_PER_KLOC_MS_BUCKETS.to_vec())
            .build();
        Self { per_kloc_ms }
    }

    pub fn record_per_kloc_ms(&self, value_ms_per_kloc: f64) {
        self.per_kloc_ms.record(value_ms_per_kloc, &[]);
    }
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

/// Pre-planned mutation schemata for a single file, supporting selective pruning without re-parsing.
#[derive(Debug, Clone)]
pub struct RewritePlan {
    file: WorkspaceRelPath,
    sites: Vec<MutantSite>,
    nodes: Vec<PlannedNode>,
    root_nodes: Vec<usize>,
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
}

/// Output of rewriting a single Rust source file with switch-native mutant schemata.
#[derive(Debug, Clone)]
pub struct RewriteOutput {
    pub plan: RewritePlan,
    pub active_sites: Vec<MutantSite>,
    pub edits: Vec<TextEdit>,
    pub rewritten_source: String,
}

impl RewriteOutput {
    pub fn sites(&self) -> &[MutantSite] {
        &self.active_sites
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

    let handle = std::thread::Builder::new()
        .name("turtles-syn-parse".to_owned())
        .stack_size(PARSE_THREAD_STACK_BYTES)
        .spawn(move || -> Result<(RewritePlan, u32), RewriteError> {
            let file = syn::parse_file(&owned_text).map_err(|err| RewriteError::SyntaxParse {
                detail: err.to_string(),
            })?;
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
        })
        .map_err(|err| RewriteError::SyntaxParse {
            detail: format!("failed to spawn parser thread: {}", err.kind()),
        })?;

    let (plan, updated_next_id) = handle.join().map_err(|_| RewriteError::SyntaxParse {
        detail: "parser worker thread terminated unexpectedly".to_owned(),
    })??;
    *next_id = updated_next_id;
    Ok(plan)
}

/// Plans and renders switch-native mutant schemata for `source`, recording a single coarse
/// `rewrite.file` tracing span and optional `turtles.rewrite.per_kloc_ms` metric sample.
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
        count = tracing::field::Empty
    );
    let _entered = span.enter();

    let plan = plan_file_mutations(source, config, next_id)?;
    let empty_disabled = BTreeSet::new();
    let output = rewrite_file_with_disabled(source, &plan, &empty_disabled)?;
    span.record("count", output.active_sites.len() as u64);

    if let Some(metrics) = metrics {
        let kloc = (source.line_index().line_count().max(1) as f64) / 1000.0;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        metrics.record_per_kloc_ms(elapsed_ms / kloc);
    }

    Ok(output)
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
    let mut rendered: Vec<Option<String>> = vec![None; plan.nodes.len()];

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

        let mut child_edits: Vec<(SourceSpan, String)> = Vec::new();
        for &child_idx in &node.children {
            if let Some(child_text) = rendered[child_idx].take() {
                child_edits.push((plan.nodes[child_idx].span, child_text));
            }
        }

        if active_arms.is_empty() {
            if !child_edits.is_empty() {
                child_edits.sort_by_key(|(span, _)| span.start);
                rendered[idx] = Some(render_subslice(text, node.span, &child_edits)?);
            }
            continue;
        }

        let switch_text = render_node(text, node, &active_arms, &child_edits)?;
        rendered[idx] = Some(switch_text);
    }

    let mut edits: Vec<TextEdit> = Vec::new();
    for &root_idx in &plan.root_nodes {
        if let Some(replacement) = rendered[root_idx].take() {
            edits.push(TextEdit {
                span: plan.nodes[root_idx].span,
                replacement,
            });
        }
    }

    let rewritten_source = splice_line_preserving(text, &edits)?;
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
    PopItemPath,
    PopParentNode,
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
    let mut parent_stack: Vec<usize> = Vec::new();
    let mut worklist: Vec<WorkItem<'_>> = Vec::new();

    for item in file.items.iter().rev() {
        worklist.push(WorkItem::Item(item));
    }

    while let Some(work) = worklist.pop() {
        match work {
            WorkItem::PopItemPath => {
                tracker.pop();
            }
            WorkItem::PopParentNode => {
                parent_stack.pop();
            }
            WorkItem::Item(item) => match item {
                syn::Item::Mod(item_mod) => {
                    if has_test_attr(&item_mod.attrs) {
                        continue;
                    }
                    if let Some((_, items)) = &item_mod.content {
                        tracker.push_mod(item_mod);
                        worklist.push(WorkItem::PopItemPath);
                        for child in items.iter().rev() {
                            worklist.push(WorkItem::Item(child));
                        }
                    }
                }
                syn::Item::Fn(item_fn) => {
                    if has_test_attr(&item_fn.attrs) || item_fn.sig.constness.is_some() {
                        continue;
                    }
                    tracker.push_fn(item_fn);
                    worklist.push(WorkItem::PopItemPath);
                    worklist.push(WorkItem::Block(&item_fn.block));
                }
                syn::Item::Impl(item_impl) => {
                    if has_test_attr(&item_impl.attrs) {
                        continue;
                    }
                    tracker.push_impl(item_impl);
                    worklist.push(WorkItem::PopItemPath);
                    for impl_item in item_impl.items.iter().rev() {
                        worklist.push(WorkItem::ImplItem(impl_item));
                    }
                }
                syn::Item::Trait(item_trait) => {
                    if has_test_attr(&item_trait.attrs) {
                        continue;
                    }
                    tracker.push_trait(item_trait);
                    worklist.push(WorkItem::PopItemPath);
                    for trait_item in item_trait.items.iter().rev() {
                        worklist.push(WorkItem::TraitItem(trait_item));
                    }
                }
                // Guarded / non-runtime items: Item::Const, Item::Static, Item::Macro,
                // Item::Enum (Variant.discriminant), Item::Struct / Item::Union / Item::Type
                // (ConstParam.default, Type::Array lengths, GenericArgument::Const), etc.
                _ => {}
            },
            WorkItem::ImplItem(impl_item) => {
                // Guard ImplItem::Const, ImplItem::Macro, ImplItem::Type, etc.
                if let syn::ImplItem::Fn(impl_fn) = impl_item {
                    if has_test_attr(&impl_fn.attrs) || impl_fn.sig.constness.is_some() {
                        continue;
                    }
                    tracker.push_impl_fn(impl_fn);
                    worklist.push(WorkItem::PopItemPath);
                    worklist.push(WorkItem::Block(&impl_fn.block));
                }
            }
            WorkItem::TraitItem(trait_item) => {
                // Guard TraitItem::Const defaults, TraitItem::Macro, TraitItem::Type, etc.
                if let syn::TraitItem::Fn(trait_fn) = trait_item {
                    if has_test_attr(&trait_fn.attrs) || trait_fn.sig.constness.is_some() {
                        continue;
                    }
                    if let Some(default_block) = &trait_fn.default {
                        tracker.push_trait_fn(trait_fn);
                        worklist.push(WorkItem::PopItemPath);
                        worklist.push(WorkItem::Block(default_block));
                    }
                }
            }
            WorkItem::Block(block) => {
                for stmt in block.stmts.iter().rev() {
                    worklist.push(WorkItem::Stmt(stmt));
                }
            }
            WorkItem::Stmt(stmt) => match stmt {
                syn::Stmt::Local(local) => {
                    if has_test_attr(&local.attrs) {
                        continue;
                    }
                    if let Some(init) = &local.init {
                        if let Some((_, diverge)) = &init.diverge {
                            worklist.push(WorkItem::Expr(diverge));
                        }
                        worklist.push(WorkItem::Expr(&init.expr));
                    }
                }
                syn::Stmt::Item(item) => {
                    worklist.push(WorkItem::Item(item));
                }
                syn::Stmt::Expr(expr, _) => {
                    worklist.push(WorkItem::Expr(expr));
                }
                syn::Stmt::Macro(_) => {}
            },
            WorkItem::Expr(expr) => {
                if expr_has_test_attr(expr) {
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
                    &mut worklist,
                )?;
            }
        }
    }

    Ok(RewritePlan {
        file: rel_path.clone(),
        sites,
        nodes,
        root_nodes,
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
    worklist: &mut Vec<WorkItem<'a>>,
) -> Result<(), RewriteError> {
    match expr {
        // Explicitly guarded expressions: const blocks, unsafe blocks, macros, raw addresses.
        syn::Expr::Const(_)
        | syn::Expr::Unsafe(_)
        | syn::Expr::Macro(_)
        | syn::Expr::RawAddr(_)
        | syn::Expr::Verbatim(_)
        | syn::Expr::Infer(_)
        | syn::Expr::Path(_)
        | syn::Expr::Continue(_) => {}

        syn::Expr::Binary(bin) => {
            let is_let_chain_and = matches!(bin.op, syn::BinOp::And(_))
                && (is_let_chain_operand(&bin.left) || is_let_chain_operand(&bin.right));

            let maybe_kind = if is_let_chain_and {
                None
            } else {
                OperatorKind::from_syn_bin_op(&bin.op)
                    .filter(|kind| !config.registry.replacements(*kind).is_empty())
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
                None
            } else {
                OperatorKind::from_syn_un_op(&un.op)
                    .filter(|kind| !config.registry.replacements(*kind).is_empty())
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
        // Guard `e.ty` (Type::Array length, GenericArgument::Const).
        syn::Expr::Cast(e) => worklist.push(WorkItem::Expr(&e.expr)),
        // Guard closure parameter patterns and return type.
        syn::Expr::Closure(e) => worklist.push(WorkItem::Expr(&e.body)),
        syn::Expr::Field(e) => worklist.push(WorkItem::Expr(&e.base)),
        // Guard `e.pat` (patterns).
        syn::Expr::ForLoop(e) => {
            worklist.push(WorkItem::Block(&e.body));
            worklist.push(WorkItem::Expr(&e.expr));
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
        // Guard `e.pat`, still traverse `e.expr`.
        syn::Expr::Let(e) => worklist.push(WorkItem::Expr(&e.expr)),
        syn::Expr::Loop(e) => worklist.push(WorkItem::Block(&e.body)),
        // Guard `arm.pat` AND `arm.guard`; visit scrutinee and arm bodies.
        syn::Expr::Match(e) => {
            for arm in e.arms.iter().rev() {
                if !has_test_attr(&arm.attrs) {
                    worklist.push(WorkItem::Expr(&arm.body));
                }
            }
            worklist.push(WorkItem::Expr(&e.expr));
        }
        // Guard `e.turbofish` (GenericArgument::Const).
        syn::Expr::MethodCall(e) => {
            for arg in e.args.iter().rev() {
                worklist.push(WorkItem::Expr(arg));
            }
            worklist.push(WorkItem::Expr(&e.receiver));
        }
        syn::Expr::Paren(e) => worklist.push(WorkItem::Expr(&e.expr)),
        syn::Expr::Range(e) => {
            if let Some(end) = &e.end {
                worklist.push(WorkItem::Expr(end));
            }
            if let Some(start) = &e.start {
                worklist.push(WorkItem::Expr(start));
            }
        }
        syn::Expr::Reference(e) => worklist.push(WorkItem::Expr(&e.expr)),
        // Guard `e.len` (const array repeat length), still traverse `e.expr`.
        syn::Expr::Repeat(e) => worklist.push(WorkItem::Expr(&e.expr)),
        syn::Expr::Return(e) => {
            if let Some(expr) = &e.expr {
                worklist.push(WorkItem::Expr(expr));
            }
        }
        // Guard `e.path` (GenericArgument::Const).
        syn::Expr::Struct(e) => {
            if let Some(rest) = &e.rest {
                worklist.push(WorkItem::Expr(rest));
            }
            for field in e.fields.iter().rev() {
                if !has_test_attr(&field.attrs) {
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
    let slice = source_text
        .get(span.start..span.end)
        .ok_or_else(|| RewriteError::InvalidSpan {
            detail: "expression span is out of bounds".to_owned(),
        })?;
    let stream: TokenStream = slice.parse().map_err(|err| RewriteError::SyntaxParse {
        detail: format!("failed to re-tokenize expression span: {err}"),
    })?;
    let normalized_ast_context = normalize_ast_context(stream);
    let enclosing_item_path = tracker.current_path();
    let location =
        line_index
            .location_of_byte(span.start)
            .ok_or_else(|| RewriteError::InvalidSpan {
                detail: "expression start does not map to a valid line/column".to_owned(),
            })?;

    let replacements = config.registry.replacements(operator);
    let mut arms = Vec::with_capacity(replacements.len());

    for &replacement in replacements {
        let candidate_raw = if *next_id == 0 { 1 } else { *next_id };
        if candidate_raw > effective_limit {
            return Err(RewriteError::SiteLimitExceeded {
                max_sites: effective_limit,
            });
        }
        let id =
            MutantId::try_from(candidate_raw).map_err(|_| RewriteError::SiteLimitExceeded {
                max_sites: effective_limit,
            })?;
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

fn render_node(
    source: &str,
    node: &PlannedNode,
    active_arms: &[PlannedArm],
    child_edits: &[(SourceSpan, String)],
) -> Result<String, RewriteError> {
    let site_id = active_arms[0].id.get();
    let strategy = node.operator.eval_strategy();
    let orig_op = node.operator.source_token();

    match (&node.kind, strategy) {
        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::ValueBinary) => {
            let (lhs_text, gap_nl, rhs_text) =
                render_binary_parts(source, *lhs_span, *rhs_span, child_edits)?;
            let mut arms_str = String::new();
            for arm in active_arms {
                let op = arm.replacement.emitted_op.unwrap_or(arm.replacement.label);
                let _ = write!(
                    arms_str,
                    "{} => __turtles_l {op} __turtles_r, ",
                    arm.id.get()
                );
            }
            Ok(format!(
                "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_l = {lhs_text};{gap_nl} #[allow(unused_parens, unused_braces)] let __turtles_r = {rhs_text}; #[allow(arithmetic_overflow, unconditional_panic)] match ::__turtles_runtime::active_mutant() {{ {arms_str}_ => __turtles_l {orig_op} __turtles_r }} }}"
            ))
        }

        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::BorrowCompare) => {
            let (lhs_text, gap_nl, rhs_text) =
                render_binary_parts(source, *lhs_span, *rhs_span, child_edits)?;
            let mut arms_str = String::new();
            for arm in active_arms {
                let op = arm.replacement.emitted_op.unwrap_or(arm.replacement.label);
                let _ = write!(
                    arms_str,
                    "{} => __turtles_l {op} __turtles_r, ",
                    arm.id.get()
                );
            }
            Ok(format!(
                "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_l = &({lhs_text});{gap_nl} #[allow(unused_parens, unused_braces)] let __turtles_r = &({rhs_text}); match ::__turtles_runtime::active_mutant() {{ {arms_str}_ => __turtles_l {orig_op} __turtles_r }} }}"
            ))
        }

        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::CompoundAssign) => {
            let (lhs_text, gap_nl, rhs_text) =
                render_binary_parts(source, *lhs_span, *rhs_span, child_edits)?;
            let mut arms_str = String::new();
            for arm in active_arms {
                let op = arm.replacement.emitted_op.unwrap_or(arm.replacement.label);
                let _ = write!(
                    arms_str,
                    "{} => *__turtles_l {op} __turtles_r, ",
                    arm.id.get()
                );
            }
            Ok(format!(
                "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_r = {rhs_text};{gap_nl} #[allow(unused_parens, unused_braces)] let __turtles_l = &mut ({lhs_text}); #[allow(arithmetic_overflow, unconditional_panic)] match ::__turtles_runtime::active_mutant() {{ {arms_str}_ => *__turtles_l {orig_op} __turtles_r }} }}"
            ))
        }

        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::ShortCircuitAnd) => {
            let (lhs_text, gap_nl, rhs_text) =
                render_binary_parts(source, *lhs_span, *rhs_span, child_edits)?;
            let mut_id = active_arms[0].id.get();
            Ok(format!(
                "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_l: bool = {lhs_text};{gap_nl} #[allow(unused_parens, unused_braces)] if __turtles_l == (::__turtles_runtime::active_mutant() == {mut_id}) {{ __turtles_l }} else {{ {rhs_text} }} }}"
            ))
        }

        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::ShortCircuitOr) => {
            let (lhs_text, gap_nl, rhs_text) =
                render_binary_parts(source, *lhs_span, *rhs_span, child_edits)?;
            let mut_id = active_arms[0].id.get();
            Ok(format!(
                "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_l: bool = {lhs_text};{gap_nl} #[allow(unused_parens, unused_braces)] if __turtles_l != (::__turtles_runtime::active_mutant() == {mut_id}) {{ __turtles_l }} else {{ {rhs_text} }} }}"
            ))
        }

        (PlannedNodeKind::Unary { operand_span }, OperandEvalStrategy::UnaryDelete) => {
            let mut operand_edits: Vec<(SourceSpan, String)> = child_edits.to_vec();
            operand_edits.sort_by_key(|(span, _)| span.start);
            let operand_text = render_subslice(source, *operand_span, &operand_edits)?;
            let gap_nl = "\n".repeat(count_newlines(&source[node.span.start..operand_span.start]));
            let mut_id = active_arms[0].id.get();
            Ok(format!(
                "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_v = {gap_nl}{operand_text}; #[allow(arithmetic_overflow, unconditional_panic)] match ::__turtles_runtime::active_mutant() {{ {mut_id} => __turtles_v, _ => {orig_op}__turtles_v }} }}"
            ))
        }

        (PlannedNodeKind::BoolLit, OperandEvalStrategy::BoolLiteralFlip) => {
            let mut arms_str = String::new();
            for arm in active_arms {
                let lit = arm.replacement.emitted_op.unwrap_or(arm.replacement.label);
                let _ = write!(arms_str, "{} => {lit}, ", arm.id.get());
            }
            Ok(format!(
                "{{ ::__turtles_runtime::record_reach({site_id}); match ::__turtles_runtime::active_mutant() {{ {arms_str}_ => {orig_op} }} }}"
            ))
        }

        _ => Err(RewriteError::InvalidSpan {
            detail: "mismatched planned node kind and operator strategy".to_owned(),
        }),
    }
}

fn render_binary_parts(
    source: &str,
    lhs_span: SourceSpan,
    rhs_span: SourceSpan,
    child_edits: &[(SourceSpan, String)],
) -> Result<(String, String, String), RewriteError> {
    let mut lhs_edits: Vec<(SourceSpan, String)> = Vec::new();
    let mut rhs_edits: Vec<(SourceSpan, String)> = Vec::new();
    for (span, text) in child_edits {
        if span.start >= lhs_span.start && span.end <= lhs_span.end {
            lhs_edits.push((*span, text.clone()));
        } else if span.start >= rhs_span.start && span.end <= rhs_span.end {
            rhs_edits.push((*span, text.clone()));
        }
    }
    lhs_edits.sort_by_key(|(span, _)| span.start);
    rhs_edits.sort_by_key(|(span, _)| span.start);

    let lhs_text = render_subslice(source, lhs_span, &lhs_edits)?;
    let rhs_text = render_subslice(source, rhs_span, &rhs_edits)?;
    let gap_nl = "\n".repeat(count_newlines(&source[lhs_span.end..rhs_span.start]));
    Ok((lhs_text, gap_nl, rhs_text))
}

fn render_subslice(
    source: &str,
    target_span: SourceSpan,
    sorted_edits: &[(SourceSpan, String)],
) -> Result<String, RewriteError> {
    let mut out = String::with_capacity(target_span.end.saturating_sub(target_span.start));
    let mut pos = target_span.start;
    for (span, replacement) in sorted_edits {
        if span.start < pos || span.end > target_span.end {
            return Err(RewriteError::OverlappingEdit {
                first_end: pos,
                second_start: span.start,
            });
        }
        out.push_str(&source[pos..span.start]);
        out.push_str(replacement);
        pos = span.end;
    }
    out.push_str(&source[pos..target_span.end]);
    Ok(out)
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

fn is_test_attr(attr: &syn::Attribute) -> bool {
    let path = attr.path();
    if path.segments.last().is_some_and(|seg| seg.ident == "test") {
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
            if arg_index > 0
                && meta
                    .path
                    .segments
                    .last()
                    .is_some_and(|seg| seg.ident == "test")
            {
                has_applied_test = true;
            }
            // Drain any nested list/value so subsequent top-level `cfg_attr` arguments parse cleanly.
            if meta.input.peek(syn::Token![=]) {
                let _ = meta.value().and_then(|v| v.parse::<syn::Expr>());
            } else if meta.input.peek(syn::token::Paren) {
                let _ = meta.parse_nested_meta(|_| Ok(()));
            }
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
        let _ = meta.parse_nested_meta(|_| Ok(()));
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
    if meta.input.peek(syn::Token![=]) {
        let _ = meta.value().and_then(|v| v.parse::<syn::Expr>());
    } else if meta.input.peek(syn::token::Paren) {
        let _ = meta.parse_nested_meta(|_| Ok(()));
    }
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
        plan_file_mutations, rewrite_file, rewrite_file_with_disabled,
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
        }
    }
}
