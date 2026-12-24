//! Iterative-worklist AST traversal driver, item/statement visiting, and mutant arm allocation.

use std::ops::{Deref, DerefMut};

use proc_macro2::TokenStream;
use syn::spanned::Spanned;
use turtles_model::{
    MAX_DELIMITER_NESTING_DEPTH, MAX_SOURCE_SNIPPET_BYTES, MAX_WORKSPACE_MUTANT_SITES, MutantId,
    OperatorFamily, SkipMetricCategory, StrippedConstFnKey, WorkspaceRelPath,
    sanitize_diagnostic_fragment, scrub_secret_patterns,
};

use super::attrs::{expr_attrs, extract_path_attr, has_inactive_host_cfg, has_test_attr};
use super::fn_value::plan_fn_value;
use super::fn_value_generics::EnclosingGenericScope;
use super::purity::{
    PrimitiveScopeFrame, record_fn_sig_primitive_params, record_pat_primitive_bindings,
};
use super::{
    MutantSite, OutOfLineModDecl, PlannedArm, PlannedConstFn, PlannedFnScope, PlannedNode,
    PlannedNodeKind, RecordedSkip, RewriteConfig, RewritePlan,
};
use crate::RewriteError;
use crate::bitflag::{BitOrChainDecision, ConstBitflagEnv};
use crate::exclusions::SkipBreakdown;
use crate::fingerprint::{
    ItemPathTracker, SiteOccurrenceCounter, compute_mutant_fingerprint, normalize_ast_context,
};
use crate::operators::{OperatorKind, OperatorReplacement};
use crate::source::{LineIndex, SourceLocation, SourceSpan};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ExprCtx {
    stmt_or_arm_start: bool,
    has_continuation: bool,
    let_else_right_edge: bool,
    range_end_start: bool,
}

impl ExprCtx {
    pub(super) const NONE: Self = Self {
        stmt_or_arm_start: false,
        has_continuation: false,
        let_else_right_edge: false,
        range_end_start: false,
    };

    pub(super) const STMT_OR_ARM_START: Self = Self {
        stmt_or_arm_start: true,
        has_continuation: false,
        let_else_right_edge: false,
        range_end_start: false,
    };

    pub(super) const LET_ELSE_RIGHT_EDGE: Self = Self {
        stmt_or_arm_start: false,
        has_continuation: false,
        let_else_right_edge: true,
        range_end_start: false,
    };

    pub(super) const fn range_end(self) -> Self {
        Self {
            stmt_or_arm_start: false,
            has_continuation: false,
            let_else_right_edge: self.let_else_right_edge,
            range_end_start: true,
        }
    }

    pub(super) const fn left_continuation(self) -> Self {
        Self {
            stmt_or_arm_start: self.stmt_or_arm_start,
            has_continuation: self.stmt_or_arm_start,
            let_else_right_edge: false,
            range_end_start: self.range_end_start,
        }
    }

    pub(super) const fn right_edge(self) -> Self {
        Self {
            stmt_or_arm_start: false,
            has_continuation: false,
            let_else_right_edge: self.let_else_right_edge,
            range_end_start: false,
        }
    }

    pub(super) const fn needs_parens(self) -> bool {
        (self.stmt_or_arm_start && self.has_continuation)
            || self.let_else_right_edge
            || self.range_end_start
    }
}

pub(super) enum WorkItem<'a> {
    Item(&'a syn::Item),
    ImplItem(&'a syn::ImplItem),
    TraitItem(&'a syn::TraitItem),
    Block(&'a syn::Block),
    Stmt(&'a syn::Stmt),
    Expr(&'a syn::Expr, ExprCtx),
    MatchArm {
        arm: &'a syn::Arm,
        allow_arm_delete: bool,
    },
    Pat(&'a syn::Pat),
    Type(&'a syn::Type),
    Generics(&'a syn::Generics),
    PathArgs(&'a syn::Path),
    AngleArgs(&'a syn::AngleBracketedGenericArguments),
    PopItemPath,
    PopInlineMod,
    PopInlineRustMod,
    PopParentNode,
    PopEnclosingTrait,
    PopEnclosingInherentType,
    PopEnclosingGenerics,
    PopConstScope,
    PopConstFn,
    PopFnScope,
    PopBitOrChain,
    PopUnsafeScope,
    PopPrimitiveScope,
    PoisonPat(&'a syn::Pat),
    PushBlockScopeAndPoisonPat(&'a syn::Pat),
}

pub(super) struct CollectorState<'src> {
    pub(super) source_text: &'src str,
    pub(super) rel_path: &'src WorkspaceRelPath,
    pub(super) line_index: &'src LineIndex,
    pub(super) config: &'src RewriteConfig,
    pub(super) effective_limit: u32,
    pub(super) next_id: &'src mut u32,
    pub(super) tracker: ItemPathTracker,
    pub(super) occurrences: SiteOccurrenceCounter,
    pub(super) sites: Vec<MutantSite>,
    pub(super) nodes: Vec<PlannedNode>,
    pub(super) root_nodes: Vec<usize>,
    pub(super) const_fns: Vec<PlannedConstFn>,
    pub(super) const_fn_stack: Vec<usize>,
    pub(super) fn_scopes: Vec<PlannedFnScope>,
    pub(super) fn_scope_stack: Vec<usize>,
    pub(super) out_of_line_mods: Vec<OutOfLineModDecl>,
    pub(super) inline_mod_stack: Vec<String>,
    pub(super) inline_rust_mod_stack: Vec<String>,
    pub(super) parent_stack: Vec<usize>,
    pub(super) enclosing_trait_stack: Vec<Option<String>>,
    pub(super) enclosing_inherent_type_stack: Vec<Option<String>>,
    pub(super) enclosing_generics_stack: Vec<EnclosingGenericScope>,
    pub(super) recorded_skips: Vec<RecordedSkip>,
    pub(super) skip_breakdown: SkipBreakdown,
    pub(super) excluded_test_items: u64,
    pub(super) const_env: ConstBitflagEnv,
    pub(super) bitor_chain_stack: Vec<Option<BitOrChainDecision>>,
    pub(super) select_depth: usize,
    pub(super) unsafe_depth: usize,
    pub(super) primitive_scopes: Vec<PrimitiveScopeFrame>,
}

pub(super) struct PlanCollector<'a, 'src> {
    pub(super) state: &'a mut CollectorState<'src>,
    pub(super) worklist: Vec<WorkItem<'a>>,
}

impl<'src> Deref for PlanCollector<'_, 'src> {
    type Target = CollectorState<'src>;

    fn deref(&self) -> &Self::Target {
        self.state
    }
}

impl<'src> DerefMut for PlanCollector<'_, 'src> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.state
    }
}

pub(super) fn collect_plan(
    file: &syn::File,
    source_text: &str,
    rel_path: &WorkspaceRelPath,
    line_index: &LineIndex,
    config: &RewriteConfig,
    next_id: &mut u32,
) -> Result<RewritePlan, RewriteError> {
    let mut state = CollectorState {
        source_text,
        rel_path,
        line_index,
        config,
        effective_limit: config.max_workspace_sites.min(MAX_WORKSPACE_MUTANT_SITES),
        next_id,
        tracker: ItemPathTracker::new(),
        occurrences: SiteOccurrenceCounter::new(),
        sites: Vec::new(),
        nodes: Vec::new(),
        root_nodes: Vec::new(),
        const_fns: Vec::new(),
        const_fn_stack: Vec::new(),
        fn_scopes: Vec::new(),
        fn_scope_stack: Vec::new(),
        out_of_line_mods: Vec::new(),
        inline_mod_stack: Vec::new(),
        inline_rust_mod_stack: Vec::new(),
        parent_stack: Vec::new(),
        enclosing_trait_stack: Vec::new(),
        enclosing_inherent_type_stack: Vec::new(),
        enclosing_generics_stack: Vec::new(),
        recorded_skips: Vec::new(),
        skip_breakdown: SkipBreakdown::default(),
        excluded_test_items: 0,
        const_env: ConstBitflagEnv::new(),
        bitor_chain_stack: Vec::new(),
        select_depth: 0,
        unsafe_depth: 0,
        primitive_scopes: Vec::new(),
    };
    {
        let mut collector = PlanCollector {
            state: &mut state,
            worklist: Vec::new(),
        };
        collector.run_file(file)?;
    }
    let skips = state.skip_breakdown.to_skips_by_category();
    Ok(RewritePlan {
        file: state.rel_path.clone(),
        sites: state.sites,
        nodes: state.nodes,
        root_nodes: state.root_nodes,
        const_fns: state.const_fns,
        fn_scopes: state.fn_scopes,
        out_of_line_mods: state.out_of_line_mods,
        recorded_skips: state.recorded_skips,
        skip_breakdown: state.skip_breakdown,
        skips,
        excluded_test_items: state.excluded_test_items,
    })
}

impl<'a, 'src> PlanCollector<'a, 'src> {
    fn run_file(&mut self, file: &'a syn::File) -> Result<(), RewriteError> {
        if !self.record_test_exclusion(&file.attrs)
            && !self.record_inactive_cfg_exclusion(&file.attrs, file.span())
        {
            self.preregister_module_items(&file.items, 0);
            self.worklist
                .extend(file.items.iter().rev().map(WorkItem::Item));
        }
        self.drain_worklist()
    }

    pub(super) fn drain_worklist(&mut self) -> Result<(), RewriteError> {
        while let Some(work) = self.worklist.pop() {
            self.step(work)?;
        }
        Ok(())
    }

    fn preregister_module_items(&mut self, items: &[syn::Item], depth: usize) {
        if depth > MAX_DELIMITER_NESTING_DEPTH {
            return;
        }
        let host_cfg = self.config.host_cfg.as_ref();
        for item in items {
            match item {
                syn::Item::Const(item_const) => {
                    if !has_test_attr(&item_const.attrs)
                        && !has_inactive_host_cfg(&item_const.attrs, host_cfg)
                    {
                        self.const_env.register_const_item(item_const);
                    }
                }
                syn::Item::Mod(item_mod) => {
                    if let Some((_, mod_items)) = &item_mod.content
                        && !has_test_attr(&item_mod.attrs)
                        && !has_inactive_host_cfg(&item_mod.attrs, host_cfg)
                    {
                        self.const_env
                            .register_submodule(item_mod.ident.to_string());
                        self.preregister_module_items(mod_items, depth + 1);
                        self.const_env.pop_scope();
                    }
                }
                _ => {}
            }
        }
    }

    fn preregister_block_items(&mut self, stmts: &[syn::Stmt]) {
        let host_cfg = self.config.host_cfg.as_ref();
        for stmt in stmts {
            let syn::Stmt::Item(item) = stmt else {
                continue;
            };
            match item {
                syn::Item::Const(item_const) => {
                    if !has_test_attr(&item_const.attrs)
                        && !has_inactive_host_cfg(&item_const.attrs, host_cfg)
                    {
                        self.const_env.register_const_item(item_const);
                    }
                }
                syn::Item::Mod(item_mod) => {
                    if let Some((_, mod_items)) = &item_mod.content
                        && !has_test_attr(&item_mod.attrs)
                        && !has_inactive_host_cfg(&item_mod.attrs, host_cfg)
                    {
                        self.const_env
                            .register_submodule(item_mod.ident.to_string());
                        self.preregister_module_items(mod_items, 1);
                        self.const_env.pop_scope();
                    }
                }
                _ => {}
            }
        }
    }

    fn poison_fn_sig_params(&mut self, sig: &syn::Signature) {
        for arg in &sig.inputs {
            if let syn::FnArg::Typed(pat_type) = arg {
                self.const_env.poison_pat_bindings(&pat_type.pat);
            }
        }
    }

    fn step(&mut self, work: WorkItem<'a>) -> Result<(), RewriteError> {
        match work {
            WorkItem::PopItemPath => {
                self.tracker.pop();
            }
            WorkItem::PopInlineMod => {
                self.inline_mod_stack.pop();
            }
            WorkItem::PopInlineRustMod => {
                self.inline_rust_mod_stack.pop();
            }
            WorkItem::PopParentNode => {
                self.parent_stack.pop();
            }
            WorkItem::PopEnclosingTrait => {
                self.enclosing_trait_stack.pop();
            }
            WorkItem::PopEnclosingInherentType => {
                self.enclosing_inherent_type_stack.pop();
            }
            WorkItem::PopEnclosingGenerics => {
                self.enclosing_generics_stack.pop();
            }
            WorkItem::PopConstScope => {
                self.const_env.pop_scope();
            }
            WorkItem::PopConstFn => {
                self.const_fn_stack.pop();
            }
            WorkItem::PopFnScope => {
                self.fn_scope_stack.pop();
            }
            WorkItem::PopBitOrChain => {
                self.bitor_chain_stack.pop();
            }
            WorkItem::PopUnsafeScope => {
                self.unsafe_depth = self.unsafe_depth.saturating_sub(1);
            }
            WorkItem::PopPrimitiveScope => {
                self.primitive_scopes.pop();
            }
            WorkItem::PoisonPat(pat) => {
                self.const_env.poison_pat_bindings(pat);
                if let Some(frame) = self.primitive_scopes.last_mut() {
                    record_pat_primitive_bindings(pat, frame);
                }
            }
            WorkItem::PushBlockScopeAndPoisonPat(pat) => {
                self.const_env.push_block_scope();
                self.const_env.poison_pat_bindings(pat);
                let mut frame = PrimitiveScopeFrame::block();
                record_pat_primitive_bindings(pat, &mut frame);
                self.primitive_scopes.push(frame);
            }
            WorkItem::Item(item) => self.visit_item(item)?,
            WorkItem::ImplItem(impl_item) => self.visit_impl_item(impl_item)?,
            WorkItem::TraitItem(trait_item) => self.visit_trait_item(trait_item)?,
            WorkItem::Block(block) => {
                self.const_env.push_block_scope();
                self.preregister_block_items(&block.stmts);
                self.primitive_scopes.push(PrimitiveScopeFrame::block());
                self.worklist.push(WorkItem::PopPrimitiveScope);
                self.worklist.push(WorkItem::PopConstScope);
                self.worklist
                    .extend(block.stmts.iter().rev().map(WorkItem::Stmt));
            }
            WorkItem::Stmt(stmt) => self.visit_stmt(stmt)?,
            WorkItem::Expr(expr, ctx) => {
                let attrs = expr_attrs(expr);
                if !self.record_test_exclusion(attrs)
                    && !self.record_inactive_cfg_exclusion(attrs, expr.span())
                {
                    self.visit_expr(expr, ctx)?;
                }
            }
            WorkItem::MatchArm {
                arm,
                allow_arm_delete,
            } => self.visit_match_arm(arm, allow_arm_delete)?,
            WorkItem::Pat(pat) => self.visit_pat(pat),
            WorkItem::Type(ty) => self.visit_type(ty),
            WorkItem::Generics(generics) => self.visit_generics(generics),
            WorkItem::PathArgs(path) => self.visit_path_args(path),
            WorkItem::AngleArgs(args) => self.visit_angle_args(args),
        }
        Ok(())
    }

    pub(super) fn record_test_exclusion(&mut self, attrs: &[syn::Attribute]) -> bool {
        if has_test_attr(attrs) {
            self.excluded_test_items = self.excluded_test_items.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub(super) fn record_inactive_cfg_exclusion(
        &mut self,
        attrs: &[syn::Attribute],
        span: proc_macro2::Span,
    ) -> bool {
        if has_inactive_host_cfg(attrs, self.config.host_cfg.as_ref()) {
            self.record_skip(SkipMetricCategory::InactiveCfg, span);
            true
        } else {
            false
        }
    }

    pub(super) fn record_skip_lines(
        &mut self,
        category: SkipMetricCategory,
        start_line: u32,
        end_line: u32,
    ) {
        self.skip_breakdown.record(category);
        self.recorded_skips.push(RecordedSkip {
            category,
            start_line,
            end_line: end_line.max(start_line),
        });
    }

    pub(super) fn record_skip(&mut self, category: SkipMetricCategory, span: proc_macro2::Span) {
        let start_line = u32::try_from(span.start().line).unwrap_or(u32::MAX);
        let end_line = u32::try_from(span.end().line).unwrap_or(u32::MAX);
        self.record_skip_lines(category, start_line, end_line);
    }

    fn check_fn_body_exclusions(&mut self, sig: &syn::Signature, span: proc_macro2::Span) -> bool {
        if matches!(sig.safety, syn::Safety::Unsafe(_)) && !self.config.allow_unsafe {
            self.record_skip(SkipMetricCategory::Unsafe, span);
            return true;
        }
        false
    }

    fn enter_fn_scope(
        &mut self,
        sig: &syn::Signature,
        block: &syn::Block,
    ) -> Result<(), RewriteError> {
        let sig_span = self.line_index.span_from_proc_macro2(sig.span())?;
        let body_span = self.line_index.span_from_proc_macro2(block.span())?;
        let fn_idx = self.fn_scopes.len();
        self.fn_scopes.push(PlannedFnScope {
            sig_span,
            body_span,
            mutant_ids: Vec::new(),
        });
        self.fn_scope_stack.push(fn_idx);
        Ok(())
    }

    fn enter_const_fn_if_const(
        &mut self,
        vis: Option<&syn::Visibility>,
        sig: &syn::Signature,
        is_associated: bool,
    ) -> Result<bool, RewriteError> {
        let Some(const_token) = &sig.constness else {
            return Ok(false);
        };
        let const_span = self.line_index.span_from_proc_macro2(const_token.span())?;
        if const_span.end.saturating_sub(const_span.start) != 5
            || self.source_text.get(const_span.start..const_span.end) != Some("const")
        {
            return Err(RewriteError::InvalidSpan {
                detail: "const keyword span does not match 5-byte ASCII 'const'".to_owned(),
            });
        }
        let sig_raw = self.line_index.span_from_proc_macro2(sig.span())?;
        let sig_start = match vis {
            Some(v) if !matches!(v, syn::Visibility::Inherited) => self
                .line_index
                .byte_offset_of(v.span().start())
                .unwrap_or(sig_raw.start)
                .min(sig_raw.start),
            _ => sig_raw.start,
        };
        let sig_span = SourceSpan {
            start: sig_start,
            end: sig_raw.end,
        };

        let fn_name = sig.ident.to_string();
        let mut path_parts: Vec<String> = Vec::new();
        path_parts.extend(self.config.file_module_path.iter().cloned());
        path_parts.extend(self.inline_rust_mod_stack.iter().cloned());
        if is_associated && let Some(Some(ty_ident)) = self.enclosing_inherent_type_stack.last() {
            path_parts.push(ty_ident.clone());
        }
        path_parts.push(fn_name.clone());
        let canonical_path = path_parts.join("::");

        let key = StrippedConstFnKey {
            file: self.rel_path.clone(),
            orig_const_start: const_span.start,
            orig_const_end: const_span.end,
        };
        let package_name = self.config.package_name.clone();
        let const_fn_idx = self.const_fns.len();
        self.const_fns.push(PlannedConstFn {
            key,
            const_span,
            sig_span,
            package_name,
            canonical_path,
            fn_name,
            is_associated,
            mutant_ids: Vec::new(),
        });

        let node_idx = self.nodes.len();
        self.nodes.push(PlannedNode {
            span: const_span,
            operator: OperatorKind::FnValue,
            kind: PlannedNodeKind::ConstStrip { const_fn_idx },
            weak_mutation_probed: false,
            needs_parens: false,
            arms: Vec::new(),
            children: Vec::new(),
        });
        if let Some(&parent_idx) = self.parent_stack.last() {
            self.nodes[parent_idx].children.push(node_idx);
        } else {
            self.root_nodes.push(node_idx);
        }

        self.const_fn_stack.push(const_fn_idx);
        Ok(true)
    }

    fn push_fn_sig(&mut self, sig: &'a syn::Signature) {
        self.worklist.push(WorkItem::Generics(&sig.generics));
        if let syn::ReturnType::Type(_, out_ty) = &sig.output {
            self.worklist.push(WorkItem::Type(out_ty));
        }
        for arg in sig.inputs.iter().rev() {
            match arg {
                syn::FnArg::Receiver(recv) => {
                    if let syn::ReceiverKind::Typed(_, ty) = &recv.kind {
                        self.worklist.push(WorkItem::Type(ty));
                    }
                }
                syn::FnArg::Typed(pat_type) => {
                    self.worklist.push(WorkItem::Type(&pat_type.ty));
                    self.worklist.push(WorkItem::Pat(&pat_type.pat));
                }
            }
        }
    }

    fn visit_macro_attrs(&mut self, attrs: &[syn::Attribute], span: proc_macro2::Span) {
        if !self.record_test_exclusion(attrs) && !self.record_inactive_cfg_exclusion(attrs, span) {
            self.record_skip(SkipMetricCategory::Macro, span);
        }
    }

    fn visit_const_item(
        &mut self,
        attrs: &[syn::Attribute],
        generics: &'a syn::Generics,
        ty: &'a syn::Type,
        span: proc_macro2::Span,
    ) {
        if self.record_test_exclusion(attrs) || self.record_inactive_cfg_exclusion(attrs, span) {
            return;
        }
        self.record_skip(SkipMetricCategory::Const, span);
        self.worklist.push(WorkItem::Generics(generics));
        self.worklist.push(WorkItem::Type(ty));
    }

    fn visit_type_item(
        &mut self,
        attrs: &[syn::Attribute],
        generics: &'a syn::Generics,
        ty: &'a syn::Type,
        span: proc_macro2::Span,
    ) {
        if self.record_test_exclusion(attrs) || self.record_inactive_cfg_exclusion(attrs, span) {
            return;
        }
        self.worklist.push(WorkItem::Generics(generics));
        self.worklist.push(WorkItem::Type(ty));
    }

    fn visit_item(&mut self, item: &'a syn::Item) -> Result<(), RewriteError> {
        match item {
            syn::Item::Mod(item_mod) => self.visit_item_mod(item_mod),
            syn::Item::Fn(item_fn) => self.visit_item_fn(item_fn)?,
            syn::Item::Const(item_const) => {
                self.visit_const_item(
                    &item_const.attrs,
                    &item_const.generics,
                    &item_const.ty,
                    item_const.span(),
                );
            }
            syn::Item::Static(item_static) => {
                if !self.record_test_exclusion(&item_static.attrs)
                    && !self.record_inactive_cfg_exclusion(&item_static.attrs, item_static.span())
                {
                    self.record_skip(SkipMetricCategory::Static, item_static.span());
                    self.worklist.push(WorkItem::Type(&item_static.ty));
                }
            }
            syn::Item::Macro(item_macro) => {
                self.visit_macro_attrs(&item_macro.attrs, item_macro.span());
            }
            syn::Item::Enum(item_enum) => self.visit_item_enum(item_enum),
            syn::Item::Struct(item_struct) => self.visit_struct_or_union_fields(
                &item_struct.attrs,
                &item_struct.generics,
                item_struct.fields.iter(),
                item_struct.span(),
            ),
            syn::Item::Union(item_union) => self.visit_struct_or_union_fields(
                &item_union.attrs,
                &item_union.generics,
                item_union.fields.named.iter(),
                item_union.span(),
            ),
            syn::Item::Type(item_type) => {
                self.visit_type_item(
                    &item_type.attrs,
                    &item_type.generics,
                    &item_type.ty,
                    item_type.span(),
                );
            }
            syn::Item::Impl(item_impl) => self.visit_item_impl(item_impl),
            syn::Item::Trait(item_trait) => self.visit_item_trait(item_trait),
            syn::Item::TraitAlias(item_alias) => {
                if !self.record_test_exclusion(&item_alias.attrs)
                    && !self.record_inactive_cfg_exclusion(&item_alias.attrs, item_alias.span())
                {
                    self.worklist.push(WorkItem::Generics(&item_alias.generics));
                    self.push_trait_bounds(&item_alias.bounds);
                }
            }
            syn::Item::Use(item_use) => {
                if !self.record_test_exclusion(&item_use.attrs) {
                    self.record_inactive_cfg_exclusion(&item_use.attrs, item_use.span());
                }
            }
            syn::Item::ExternCrate(item_extern) => {
                if !self.record_test_exclusion(&item_extern.attrs) {
                    self.record_inactive_cfg_exclusion(&item_extern.attrs, item_extern.span());
                }
            }
            syn::Item::ForeignMod(item_foreign)
                if !self.record_test_exclusion(&item_foreign.attrs) =>
            {
                self.record_inactive_cfg_exclusion(&item_foreign.attrs, item_foreign.span());
            }
            _ => {}
        }
        Ok(())
    }

    fn visit_item_mod(&mut self, item_mod: &'a syn::ItemMod) {
        if self.record_test_exclusion(&item_mod.attrs)
            || self.record_inactive_cfg_exclusion(&item_mod.attrs, item_mod.span())
        {
            return;
        }
        let path_attr = extract_path_attr(&item_mod.attrs);
        if let Some((_, items)) = &item_mod.content {
            self.tracker.push_mod(item_mod);
            let dir_segment = path_attr.unwrap_or_else(|| item_mod.ident.to_string());
            self.inline_mod_stack.push(dir_segment);
            self.inline_rust_mod_stack.push(item_mod.ident.to_string());
            let entered_existing = self
                .const_env
                .enter_submodule_scope(&item_mod.ident.to_string());
            if !entered_existing {
                self.preregister_module_items(items, 0);
            }
            self.worklist.push(WorkItem::PopConstScope);
            self.worklist.push(WorkItem::PopInlineRustMod);
            self.worklist.push(WorkItem::PopInlineMod);
            self.worklist.push(WorkItem::PopItemPath);
            self.worklist.extend(items.iter().rev().map(WorkItem::Item));
        } else {
            let inline_mod_path = self.inline_mod_stack.clone();
            self.out_of_line_mods.push(OutOfLineModDecl {
                ident: item_mod.ident.to_string(),
                inline_mod_path,
                path_attr,
            });
        }
    }

    fn visit_item_fn(&mut self, item_fn: &'a syn::ItemFn) -> Result<(), RewriteError> {
        if self.record_test_exclusion(&item_fn.attrs)
            || self.record_inactive_cfg_exclusion(&item_fn.attrs, item_fn.span())
            || self.check_fn_body_exclusions(&item_fn.sig, item_fn.span())
        {
            return Ok(());
        }
        self.push_fn_sig(&item_fn.sig);
        self.tracker.push_fn(item_fn);
        let pushed_const_fn =
            self.enter_const_fn_if_const(Some(&item_fn.vis), &item_fn.sig, false)?;
        self.enter_fn_scope(&item_fn.sig, &item_fn.block)?;
        self.register_fn_value_node(
            &item_fn.sig,
            &item_fn.attrs,
            &item_fn.block,
            None,
            None,
            item_fn.span(),
        )?;
        self.worklist.push(WorkItem::PopItemPath);
        self.worklist.push(WorkItem::PopFnScope);
        if pushed_const_fn {
            self.worklist.push(WorkItem::PopConstFn);
        }
        if matches!(item_fn.sig.safety, syn::Safety::Unsafe(_)) {
            self.unsafe_depth = self.unsafe_depth.saturating_add(1);
            self.worklist.push(WorkItem::PopUnsafeScope);
        }
        let mut prim_frame = PrimitiveScopeFrame::fn_boundary();
        record_fn_sig_primitive_params(&item_fn.sig, &mut prim_frame);
        self.primitive_scopes.push(prim_frame);
        self.worklist.push(WorkItem::PopPrimitiveScope);
        self.const_env.push_block_scope();
        self.poison_fn_sig_params(&item_fn.sig);
        self.worklist.push(WorkItem::PopConstScope);
        self.worklist.push(WorkItem::Block(&item_fn.block));
        Ok(())
    }

    fn visit_item_enum(&mut self, item_enum: &'a syn::ItemEnum) {
        if self.record_test_exclusion(&item_enum.attrs)
            || self.record_inactive_cfg_exclusion(&item_enum.attrs, item_enum.span())
        {
            return;
        }
        self.worklist.push(WorkItem::Generics(&item_enum.generics));
        for variant in item_enum.variants.iter().rev() {
            if self.record_test_exclusion(&variant.attrs)
                || self.record_inactive_cfg_exclusion(&variant.attrs, variant.span())
            {
                continue;
            }
            if variant.discriminant.is_some() {
                self.record_skip(SkipMetricCategory::Const, variant.span());
            }
            self.push_non_test_field_types(variant.fields.iter());
        }
    }

    fn visit_struct_or_union_fields(
        &mut self,
        attrs: &[syn::Attribute],
        generics: &'a syn::Generics,
        fields: impl DoubleEndedIterator<Item = &'a syn::Field>,
        span: proc_macro2::Span,
    ) {
        if self.record_test_exclusion(attrs) || self.record_inactive_cfg_exclusion(attrs, span) {
            return;
        }
        self.worklist.push(WorkItem::Generics(generics));
        self.push_non_test_field_types(fields);
    }

    fn push_non_test_field_types(
        &mut self,
        fields: impl DoubleEndedIterator<Item = &'a syn::Field>,
    ) {
        for field in fields.rev() {
            if !self.record_test_exclusion(&field.attrs)
                && !self.record_inactive_cfg_exclusion(&field.attrs, field.span())
            {
                self.worklist.push(WorkItem::Type(&field.ty));
            }
        }
    }

    fn visit_item_impl(&mut self, item_impl: &'a syn::ItemImpl) {
        if self.record_test_exclusion(&item_impl.attrs)
            || self.record_inactive_cfg_exclusion(&item_impl.attrs, item_impl.span())
        {
            return;
        }
        self.worklist.push(WorkItem::Generics(&item_impl.generics));
        self.worklist.push(WorkItem::Type(&item_impl.self_ty));
        let enclosing_trait = if let Some((trait_path, _)) = &item_impl.trait_ {
            self.worklist.push(WorkItem::PathArgs(trait_path));
            trait_path.segments.last().map(|seg| seg.ident.to_string())
        } else {
            None
        };
        let enclosing_inherent_type = if enclosing_trait.is_none() {
            extract_inherent_base_type_ident(&item_impl.self_ty)
        } else {
            None
        };
        self.enclosing_trait_stack.push(enclosing_trait);
        self.enclosing_inherent_type_stack
            .push(enclosing_inherent_type);
        self.enclosing_generics_stack
            .push(EnclosingGenericScope::from_impl(item_impl));
        self.tracker.push_impl(item_impl);
        self.worklist.push(WorkItem::PopEnclosingGenerics);
        self.worklist.push(WorkItem::PopEnclosingInherentType);
        self.worklist.push(WorkItem::PopEnclosingTrait);
        self.worklist.push(WorkItem::PopItemPath);
        self.worklist
            .extend(item_impl.items.iter().rev().map(WorkItem::ImplItem));
    }

    fn visit_item_trait(&mut self, item_trait: &'a syn::ItemTrait) {
        if self.record_test_exclusion(&item_trait.attrs)
            || self.record_inactive_cfg_exclusion(&item_trait.attrs, item_trait.span())
        {
            return;
        }
        self.worklist.push(WorkItem::Generics(&item_trait.generics));
        self.push_trait_bounds(&item_trait.supertraits);
        self.enclosing_trait_stack
            .push(Some(item_trait.ident.to_string()));
        self.enclosing_generics_stack
            .push(EnclosingGenericScope::from_trait(item_trait));
        self.tracker.push_trait(item_trait);
        self.worklist.push(WorkItem::PopEnclosingGenerics);
        self.worklist.push(WorkItem::PopEnclosingTrait);
        self.worklist.push(WorkItem::PopItemPath);
        self.worklist
            .extend(item_trait.items.iter().rev().map(WorkItem::TraitItem));
    }

    fn visit_impl_item(&mut self, impl_item: &'a syn::ImplItem) -> Result<(), RewriteError> {
        match impl_item {
            syn::ImplItem::Fn(impl_fn) => {
                if self.record_test_exclusion(&impl_fn.attrs)
                    || self.record_inactive_cfg_exclusion(&impl_fn.attrs, impl_fn.span())
                    || self.check_fn_body_exclusions(&impl_fn.sig, impl_fn.span())
                {
                    return Ok(());
                }
                let enclosing_trait = self
                    .enclosing_trait_stack
                    .last()
                    .and_then(|opt| opt.clone());
                let enclosing_generics = self.enclosing_generics_stack.last().cloned();
                self.push_fn_sig(&impl_fn.sig);
                self.tracker.push_impl_fn(impl_fn);
                let pushed_const_fn =
                    self.enter_const_fn_if_const(Some(&impl_fn.vis), &impl_fn.sig, true)?;
                self.enter_fn_scope(&impl_fn.sig, &impl_fn.block)?;
                self.register_fn_value_node(
                    &impl_fn.sig,
                    &impl_fn.attrs,
                    &impl_fn.block,
                    enclosing_trait.as_deref(),
                    enclosing_generics.as_ref(),
                    impl_fn.span(),
                )?;
                self.worklist.push(WorkItem::PopItemPath);
                self.worklist.push(WorkItem::PopFnScope);
                if pushed_const_fn {
                    self.worklist.push(WorkItem::PopConstFn);
                }
                if matches!(impl_fn.sig.safety, syn::Safety::Unsafe(_)) {
                    self.unsafe_depth = self.unsafe_depth.saturating_add(1);
                    self.worklist.push(WorkItem::PopUnsafeScope);
                }
                let mut prim_frame = PrimitiveScopeFrame::fn_boundary();
                record_fn_sig_primitive_params(&impl_fn.sig, &mut prim_frame);
                self.primitive_scopes.push(prim_frame);
                self.worklist.push(WorkItem::PopPrimitiveScope);
                self.const_env.push_block_scope();
                self.poison_fn_sig_params(&impl_fn.sig);
                self.worklist.push(WorkItem::PopConstScope);
                self.worklist.push(WorkItem::Block(&impl_fn.block));
            }
            syn::ImplItem::Const(impl_const) => {
                self.visit_const_item(
                    &impl_const.attrs,
                    &impl_const.generics,
                    &impl_const.ty,
                    impl_const.span(),
                );
            }
            syn::ImplItem::Type(impl_type) => {
                self.visit_type_item(
                    &impl_type.attrs,
                    &impl_type.generics,
                    &impl_type.ty,
                    impl_type.span(),
                );
            }
            syn::ImplItem::Macro(impl_macro) => {
                self.visit_macro_attrs(&impl_macro.attrs, impl_macro.span());
            }
            _ => {}
        }
        Ok(())
    }

    fn visit_trait_item(&mut self, trait_item: &'a syn::TraitItem) -> Result<(), RewriteError> {
        match trait_item {
            syn::TraitItem::Fn(trait_fn) => self.visit_trait_fn(trait_fn)?,
            syn::TraitItem::Const(trait_const) => {
                if self.record_test_exclusion(&trait_const.attrs)
                    || self.record_inactive_cfg_exclusion(&trait_const.attrs, trait_const.span())
                {
                    return Ok(());
                }
                if trait_const.default.is_some() {
                    self.record_skip(SkipMetricCategory::Const, trait_const.span());
                }
                self.worklist
                    .push(WorkItem::Generics(&trait_const.generics));
                self.worklist.push(WorkItem::Type(&trait_const.ty));
            }
            syn::TraitItem::Type(trait_type) => {
                if self.record_test_exclusion(&trait_type.attrs)
                    || self.record_inactive_cfg_exclusion(&trait_type.attrs, trait_type.span())
                {
                    return Ok(());
                }
                self.worklist.push(WorkItem::Generics(&trait_type.generics));
                self.push_trait_bounds(&trait_type.bounds);
                if let Some((_, default_ty)) = &trait_type.default {
                    self.worklist.push(WorkItem::Type(default_ty));
                }
            }
            syn::TraitItem::Macro(trait_macro) => {
                self.visit_macro_attrs(&trait_macro.attrs, trait_macro.span());
            }
            _ => {}
        }
        Ok(())
    }

    fn visit_trait_fn(&mut self, trait_fn: &'a syn::TraitItemFn) -> Result<(), RewriteError> {
        if self.record_test_exclusion(&trait_fn.attrs)
            || self.record_inactive_cfg_exclusion(&trait_fn.attrs, trait_fn.span())
        {
            return Ok(());
        }
        let Some(default_block) = &trait_fn.default else {
            self.push_fn_sig(&trait_fn.sig);
            return Ok(());
        };
        if self.check_fn_body_exclusions(&trait_fn.sig, trait_fn.span()) {
            return Ok(());
        }
        let enclosing_trait = self
            .enclosing_trait_stack
            .last()
            .and_then(|opt| opt.clone());
        let enclosing_generics = self.enclosing_generics_stack.last().cloned();
        self.push_fn_sig(&trait_fn.sig);
        self.tracker.push_trait_fn(trait_fn);
        let pushed_const_fn = self.enter_const_fn_if_const(None, &trait_fn.sig, true)?;
        self.enter_fn_scope(&trait_fn.sig, default_block)?;
        self.register_fn_value_node(
            &trait_fn.sig,
            &trait_fn.attrs,
            default_block,
            enclosing_trait.as_deref(),
            enclosing_generics.as_ref(),
            trait_fn.span(),
        )?;
        self.worklist.push(WorkItem::PopItemPath);
        self.worklist.push(WorkItem::PopFnScope);
        if pushed_const_fn {
            self.worklist.push(WorkItem::PopConstFn);
        }
        if matches!(trait_fn.sig.safety, syn::Safety::Unsafe(_)) {
            self.unsafe_depth = self.unsafe_depth.saturating_add(1);
            self.worklist.push(WorkItem::PopUnsafeScope);
        }
        let mut prim_frame = PrimitiveScopeFrame::fn_boundary();
        record_fn_sig_primitive_params(&trait_fn.sig, &mut prim_frame);
        self.primitive_scopes.push(prim_frame);
        self.worklist.push(WorkItem::PopPrimitiveScope);
        self.const_env.push_block_scope();
        self.poison_fn_sig_params(&trait_fn.sig);
        self.worklist.push(WorkItem::PopConstScope);
        self.worklist.push(WorkItem::Block(default_block));
        Ok(())
    }

    fn visit_stmt(&mut self, stmt: &'a syn::Stmt) -> Result<(), RewriteError> {
        match stmt {
            syn::Stmt::Local(local) => {
                if self.record_test_exclusion(&local.attrs)
                    || self.record_inactive_cfg_exclusion(&local.attrs, local.span())
                {
                    return Ok(());
                }
                self.worklist.push(WorkItem::PoisonPat(&local.pat));
                if let Some(init) = &local.init {
                    if let Some((_, diverge)) = &init.diverge {
                        self.worklist.push(WorkItem::Expr(diverge, ExprCtx::NONE));
                        self.worklist
                            .push(WorkItem::Expr(&init.expr, ExprCtx::LET_ELSE_RIGHT_EDGE));
                    } else {
                        self.worklist
                            .push(WorkItem::Expr(&init.expr, ExprCtx::NONE));
                    }
                }
                self.worklist.push(WorkItem::Pat(&local.pat));
            }
            syn::Stmt::Item(item) => self.worklist.push(WorkItem::Item(item)),
            syn::Stmt::Expr(expr, _) => self
                .worklist
                .push(WorkItem::Expr(expr, ExprCtx::STMT_OR_ARM_START)),
            syn::Stmt::Macro(stmt_macro) => {
                if !self.record_test_exclusion(&stmt_macro.attrs)
                    && !self.record_inactive_cfg_exclusion(&stmt_macro.attrs, stmt_macro.span())
                {
                    self.visit_select_macro(&stmt_macro.mac, stmt_macro.span())?;
                }
            }
        }
        Ok(())
    }

    fn register_fn_value_node(
        &mut self,
        sig: &syn::Signature,
        attrs: &[syn::Attribute],
        block: &syn::Block,
        enclosing_trait: Option<&str>,
        enclosing_generics: Option<&EnclosingGenericScope>,
        item_span: proc_macro2::Span,
    ) -> Result<(), RewriteError> {
        if !self
            .config
            .registry
            .is_family_enabled(OperatorFamily::FnValue)
        {
            return Ok(());
        }
        let fn_plan = plan_fn_value(
            sig,
            attrs,
            block,
            enclosing_trait,
            enclosing_generics,
            self.line_index,
            sig.constness.is_some(),
        )?;
        for skip in fn_plan.skips {
            self.record_skip(skip, item_span);
        }
        if fn_plan.candidates.is_empty() {
            return Ok(());
        }

        let block_span = self.line_index.span_from_proc_macro2(block.span())?;
        let sig_span = self.line_index.span_from_proc_macro2(sig.span())?;
        let Some(sig_slice) = self.source_text.get(sig_span.start..sig_span.end) else {
            return Err(RewriteError::InvalidSpan {
                detail: "function signature span is out of bounds".to_owned(),
            });
        };
        let stream: TokenStream = sig_slice.parse().map_err(|err| RewriteError::SyntaxParse {
            detail: format!("failed to re-tokenize function signature span: {err}"),
        })?;
        let normalized_ast_context = normalize_ast_context(stream);
        let enclosing_item_path = self.tracker.current_path();
        let fn_tok_span = self.line_index.span_from_proc_macro2(sig.fn_token.span())?;
        let Some(location) = self.line_index.location_of_byte(fn_tok_span.start) else {
            return Err(RewriteError::InvalidSpan {
                detail: "fn token start does not map to a valid line/column".to_owned(),
            });
        };
        let Some(end_location) = self.line_index.location_of_byte(fn_tok_span.end) else {
            return Err(RewriteError::InvalidSpan {
                detail: "fn token end does not map to a valid line/column".to_owned(),
            });
        };
        let source_snippet = extract_source_snippet(
            self.source_text,
            self.line_index,
            fn_tok_span,
            location,
            OperatorKind::FnValue.source_token(),
        );

        let arms = self.allocate_mutant_arms_from_slice(
            OperatorKind::FnValue,
            block_span,
            location,
            end_location,
            &enclosing_item_path,
            &normalized_ast_context,
            &source_snippet,
            None,
            &fn_plan.candidates,
            false,
        )?;
        if arms.is_empty() {
            return Ok(());
        }

        let node_idx = self.nodes.len();
        self.nodes.push(PlannedNode {
            span: SourceSpan {
                start: fn_plan.insert_offset,
                end: fn_plan.insert_offset,
            },
            operator: OperatorKind::FnValue,
            kind: PlannedNodeKind::FnValuePrologue {
                sig_span,
                body_span: block_span,
            },
            weak_mutation_probed: false,
            needs_parens: false,
            arms,
            children: Vec::new(),
        });
        if let Some(&parent_idx) = self.parent_stack.last() {
            self.nodes[parent_idx].children.push(node_idx);
        } else {
            self.root_nodes.push(node_idx);
        }
        Ok(())
    }

    pub(super) fn register_planned_node(
        &mut self,
        operator: OperatorKind,
        span: SourceSpan,
        op_span: SourceSpan,
        suppress_replacement_label: Option<&str>,
        kind: PlannedNodeKind,
        needs_parens: bool,
    ) -> Result<Option<usize>, RewriteError> {
        self.register_planned_node_with_probe(
            operator,
            span,
            op_span,
            suppress_replacement_label,
            kind,
            false,
            needs_parens,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn register_planned_node_with_probe(
        &mut self,
        operator: OperatorKind,
        span: SourceSpan,
        op_span: SourceSpan,
        suppress_replacement_label: Option<&str>,
        kind: PlannedNodeKind,
        weak_mutation_probed: bool,
        needs_parens: bool,
    ) -> Result<Option<usize>, RewriteError> {
        let Some(slice) = self.source_text.get(span.start..span.end) else {
            return Err(RewriteError::InvalidSpan {
                detail: "expression span is out of bounds".to_owned(),
            });
        };
        let stream: TokenStream = slice.parse().map_err(|err| RewriteError::SyntaxParse {
            detail: format!("failed to re-tokenize expression span: {err}"),
        })?;
        let normalized_ast_context = normalize_ast_context(stream);
        let enclosing_item_path = self.tracker.current_path();
        let Some(location) = self.line_index.location_of_byte(op_span.start) else {
            return Err(RewriteError::InvalidSpan {
                detail: "operator start does not map to a valid line/column".to_owned(),
            });
        };
        let Some(end_location) = self.line_index.location_of_byte(op_span.end) else {
            return Err(RewriteError::InvalidSpan {
                detail: "operator end does not map to a valid line/column".to_owned(),
            });
        };
        let source_snippet = extract_source_snippet(
            self.source_text,
            self.line_index,
            op_span,
            location,
            operator.source_token(),
        );

        let replacements = self.config.registry.replacements(operator).to_vec();
        let arms = self.allocate_mutant_arms_from_slice(
            operator,
            span,
            location,
            end_location,
            &enclosing_item_path,
            &normalized_ast_context,
            &source_snippet,
            suppress_replacement_label,
            &replacements,
            weak_mutation_probed,
        )?;
        if arms.is_empty() {
            return Ok(None);
        }

        let node_idx = self.nodes.len();
        self.nodes.push(PlannedNode {
            span,
            operator,
            kind,
            weak_mutation_probed,
            needs_parens,
            arms,
            children: Vec::new(),
        });
        if let Some(&parent_idx) = self.parent_stack.last() {
            self.nodes[parent_idx].children.push(node_idx);
        } else {
            self.root_nodes.push(node_idx);
        }

        Ok(Some(node_idx))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn allocate_mutant_arms_from_slice(
        &mut self,
        operator: OperatorKind,
        span: SourceSpan,
        location: SourceLocation,
        end_location: SourceLocation,
        enclosing_item_path: &str,
        normalized_ast_context: &str,
        source_snippet: &str,
        suppress_replacement_label: Option<&str>,
        replacements: &[OperatorReplacement],
        weak_mutation_probed: bool,
    ) -> Result<Vec<PlannedArm>, RewriteError> {
        let mut arms = Vec::with_capacity(replacements.len());

        for replacement in replacements {
            if suppress_replacement_label == Some(replacement.label.as_ref()) {
                self.record_skip_lines(
                    SkipMetricCategory::DisjointBitflag,
                    location.line,
                    end_location.line,
                );
                continue;
            }
            let candidate_raw = if *self.next_id == 0 { 1 } else { *self.next_id };
            if candidate_raw > self.effective_limit {
                return Err(RewriteError::SiteLimitExceeded {
                    max_sites: self.effective_limit,
                });
            }
            let Ok(id) = MutantId::try_from(candidate_raw) else {
                return Err(RewriteError::SiteLimitExceeded {
                    max_sites: self.effective_limit,
                });
            };
            *self.next_id = candidate_raw.saturating_add(1);

            let site_occurrence_index = self.occurrences.next_index(
                enclosing_item_path,
                operator.source_token(),
                replacement.label.as_ref(),
                normalized_ast_context,
            );
            let fingerprint = compute_mutant_fingerprint(
                &self.config.package_name,
                self.rel_path.as_str(),
                enclosing_item_path,
                operator.source_token(),
                replacement.label.as_ref(),
                normalized_ast_context,
                site_occurrence_index,
            );

            let package = self.config.package_name.clone();
            let file = self.rel_path.clone();
            self.sites.push(MutantSite {
                id,
                fingerprint,
                package,
                file,
                enclosing_item_path: enclosing_item_path.to_owned(),
                operator,
                replacement: replacement.clone(),
                span,
                location,
                end_location,
                site_occurrence_index,
                normalized_ast_context: normalized_ast_context.to_owned(),
                source_snippet: source_snippet.to_owned(),
                weak_mutation_probed,
            });
            arms.push(PlannedArm {
                id,
                replacement: replacement.clone(),
            });
            let state = &mut *self.state;
            for &cf_idx in &state.const_fn_stack {
                state.const_fns[cf_idx].mutant_ids.push(id);
            }
            if let Some(&fn_idx) = state.fn_scope_stack.last() {
                state.fn_scopes[fn_idx].mutant_ids.push(id);
            }
        }

        Ok(arms)
    }
}

fn extract_inherent_base_type_ident(mut ty: &syn::Type) -> Option<String> {
    loop {
        match ty {
            syn::Type::Paren(paren) => ty = &paren.elem,
            syn::Type::Group(group) => ty = &group.elem,
            syn::Type::Path(tp) if tp.qself.is_none() => {
                return tp.path.segments.last().map(|seg| seg.ident.to_string());
            }
            _ => return None,
        }
    }
}

fn floor_char_boundary_compat(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary_compat(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

pub(super) fn extract_source_snippet(
    source_text: &str,
    line_index: &LineIndex,
    op_span: SourceSpan,
    op_location: SourceLocation,
    fallback_token: &str,
) -> String {
    let line_start = line_index.line_start_byte(op_location.line).unwrap_or(0);
    let line_end = source_text[line_start..]
        .find('\n')
        .map(|rel| line_start + rel)
        .unwrap_or(source_text.len());
    let raw_line = source_text[line_start..line_end].trim_end_matches('\r');
    let trimmed_start = raw_line.len() - raw_line.trim_start().len();
    let trimmed = raw_line.trim();
    let op_offset_in_trimmed = op_span
        .start
        .saturating_sub(line_start + trimmed_start)
        .min(trimmed.len());

    let scrubbed_full = sanitize_diagnostic_fragment(&scrub_secret_patterns(trimmed), usize::MAX);
    if scrubbed_full.len() <= MAX_SOURCE_SNIPPET_BYTES {
        return if scrubbed_full.is_empty() {
            fallback_token.to_owned()
        } else {
            scrubbed_full
        };
    }

    let prefix_end = floor_char_boundary_compat(trimmed, op_offset_in_trimmed);
    let prefix_scrubbed =
        sanitize_diagnostic_fragment(&scrub_secret_patterns(&trimmed[..prefix_end]), usize::MAX);
    let op_center = prefix_scrubbed.len().min(scrubbed_full.len());

    let half = MAX_SOURCE_SNIPPET_BYTES / 2;
    let mut start = op_center.saturating_sub(half);
    let mut end = (start + MAX_SOURCE_SNIPPET_BYTES).min(scrubbed_full.len());
    if end.saturating_sub(start) < MAX_SOURCE_SNIPPET_BYTES {
        start = end.saturating_sub(MAX_SOURCE_SNIPPET_BYTES);
    }
    start = ceil_char_boundary_compat(&scrubbed_full, start);
    end = floor_char_boundary_compat(&scrubbed_full, end);

    let window = scrubbed_full.get(start..end).map(str::trim).unwrap_or("");
    if window.is_empty() {
        fallback_token.to_owned()
    } else {
        window.to_owned()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use rstest::rstest;
    use turtles_model::WorkspaceRelPath;

    use super::super::{RewriteConfig, plan_file_mutations, rewrite_file};
    use crate::SourceFile;

    fn src(code: &str) -> SourceFile {
        let rel = WorkspaceRelPath::try_from("src/lib.rs").unwrap();
        SourceFile::from_text(rel, code.to_owned()).unwrap()
    }

    #[rstest]
    #[case::item_const("pub const C: i32 = 1 + 2;\n")]
    #[case::item_static("pub static S: i32 = 3 * 4;\n")]
    #[case::impl_item_const("pub struct A;\nimpl A { pub const K: i32 = 1 + 2; }\n")]
    #[case::trait_item_const("pub trait T { const K: i32 = 1 + 2; }\n")]
    #[case::variant_discriminant("pub enum E { A = 1 + 2, B = 3 * 4 }\n")]
    #[case::const_param_default("pub struct Buf<const N: usize = { 1 + 2 }>([u8; N]);\n")]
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
    #[case::match_guard(
        "pub fn f(x: Option<i32>) -> i32 { match x { Some(n) if let Some(m) = Some(n + 1) => m, None => 0 } }\n"
    )]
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
        use turtles_model::OperatorFamily;

        let source = src(code);
        let mut expr_only_cfg = RewriteConfig::new("demo");
        expr_only_cfg.registry = expr_only_cfg.registry.with_enabled_families(
            OperatorFamily::ALL
                .into_iter()
                .filter(|f| *f != OperatorFamily::FnValue)
                .collect(),
        );
        let mut next_id = 1;
        let out = rewrite_file(&source, &expr_only_cfg, &mut next_id, None).unwrap();
        assert!(
            out.active_sites.is_empty(),
            "expected 0 expression mutants for guarded code:\n{code}\ngot: {:?}",
            out.active_sites
        );
        assert_eq!(out.rewritten_source, code);
        assert_eq!(next_id, 1);

        let default_cfg = RewriteConfig::new("demo");
        let mut default_id = 1;
        let default_out = rewrite_file(&source, &default_cfg, &mut default_id, None).unwrap();
        assert!(
            default_out
                .active_sites
                .iter()
                .all(|s| s.operator == crate::operators::OperatorKind::FnValue),
            "guarded contexts must still emit zero expression mutants under default config:\n{code}\ngot: {:?}",
            default_out.active_sites
        );
    }

    #[test]
    fn allow_unsafe_opt_in_mutates_unsafe_sites_including_const_unsafe_fn() {
        let code = r#"
pub const unsafe fn always_const(x: i32) -> i32 { x + 1 }
pub unsafe fn danger(x: i32) -> i32 { x + 1 }
pub fn wrapper(x: i32) -> i32 { unsafe { x + 2 } }
"#;
        let source = src(code);
        let default_cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let default_out = rewrite_file(&source, &default_cfg, &mut next_id, None).unwrap();
        assert_eq!(default_out.active_sites.len(), 3);
        assert!(default_out.active_sites.iter().all(|s| {
            s.enclosing_item_path == "wrapper"
                && s.operator == crate::operators::OperatorKind::FnValue
        }));
        assert_eq!(default_out.skips().const_context, 0);
        assert_eq!(default_out.skips().unsafe_block, 3);
        assert_eq!(default_out.skip_breakdown().const_fns, 0);
        assert_eq!(default_out.skip_breakdown().unsafe_sites, 3);
        assert!(default_out.stripped_const_fns.is_empty());

        let opt_in_cfg = RewriteConfig::new("demo").with_allow_unsafe(true);
        let mut opt_id = 1;
        let opt_in_out = rewrite_file(&source, &opt_in_cfg, &mut opt_id, None).unwrap();
        assert_eq!(opt_in_out.active_sites.len(), 15);
        assert_eq!(opt_in_out.skips().const_context, 0);
        assert_eq!(opt_in_out.skips().unsafe_block, 0);
        assert_eq!(opt_in_out.stripped_const_fns.len(), 1);
        assert_eq!(opt_in_out.stripped_const_fns[0].fn_name, "always_const");
        assert!(
            opt_in_out
                .rewritten_source
                .contains("pub       unsafe fn always_const")
        );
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
