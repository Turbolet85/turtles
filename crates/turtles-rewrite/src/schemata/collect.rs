//! Iterative-worklist AST traversal driver, item/statement visiting, and mutant arm allocation.

use proc_macro2::TokenStream;
use syn::spanned::Spanned;
use turtles_model::{
    MAX_SOURCE_SNIPPET_BYTES, MAX_WORKSPACE_MUTANT_SITES, MutantId, SkipMetricCategory,
    WorkspaceRelPath, sanitize_diagnostic_fragment, scrub_secret_patterns,
};

use super::attrs::{expr_attrs, extract_path_attr, has_inactive_host_cfg, has_test_attr};
use super::{
    MutantSite, OutOfLineModDecl, PlannedArm, PlannedNode, PlannedNodeKind, RecordedSkip,
    RewriteConfig, RewritePlan,
};
use crate::RewriteError;
use crate::exclusions::SkipBreakdown;
use crate::fingerprint::{
    ItemPathTracker, SiteOccurrenceCounter, compute_mutant_fingerprint, normalize_ast_context,
};
use crate::operators::OperatorKind;
use crate::source::{LineIndex, SourceLocation, SourceSpan};

pub(super) enum WorkItem<'a> {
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

pub(super) struct PlanCollector<'a> {
    pub(super) source_text: &'a str,
    pub(super) rel_path: &'a WorkspaceRelPath,
    pub(super) line_index: &'a LineIndex,
    pub(super) config: &'a RewriteConfig,
    pub(super) effective_limit: u32,
    pub(super) next_id: &'a mut u32,
    pub(super) tracker: ItemPathTracker,
    pub(super) occurrences: SiteOccurrenceCounter,
    pub(super) sites: Vec<MutantSite>,
    pub(super) nodes: Vec<PlannedNode>,
    pub(super) root_nodes: Vec<usize>,
    pub(super) out_of_line_mods: Vec<OutOfLineModDecl>,
    pub(super) inline_mod_stack: Vec<String>,
    pub(super) parent_stack: Vec<usize>,
    pub(super) recorded_skips: Vec<RecordedSkip>,
    pub(super) skip_breakdown: SkipBreakdown,
    pub(super) excluded_test_items: u64,
    pub(super) worklist: Vec<WorkItem<'a>>,
}

pub(super) fn collect_plan(
    file: &syn::File,
    source_text: &str,
    rel_path: &WorkspaceRelPath,
    line_index: &LineIndex,
    config: &RewriteConfig,
    next_id: &mut u32,
) -> Result<RewritePlan, RewriteError> {
    let collector = PlanCollector {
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
        out_of_line_mods: Vec::new(),
        inline_mod_stack: Vec::new(),
        parent_stack: Vec::new(),
        recorded_skips: Vec::new(),
        skip_breakdown: SkipBreakdown::default(),
        excluded_test_items: 0,
        worklist: Vec::new(),
    };
    collector.run(file)
}

impl<'a> PlanCollector<'a> {
    fn run(mut self, file: &'a syn::File) -> Result<RewritePlan, RewriteError> {
        if !self.record_test_exclusion(&file.attrs)
            && !self.record_inactive_cfg_exclusion(&file.attrs, file.span())
        {
            self.worklist
                .extend(file.items.iter().rev().map(WorkItem::Item));
        }

        while let Some(work) = self.worklist.pop() {
            self.step(work)?;
        }

        let skips = self.skip_breakdown.to_skips_by_category();
        Ok(RewritePlan {
            file: self.rel_path.clone(),
            sites: self.sites,
            nodes: self.nodes,
            root_nodes: self.root_nodes,
            out_of_line_mods: self.out_of_line_mods,
            recorded_skips: self.recorded_skips,
            skip_breakdown: self.skip_breakdown,
            skips,
            excluded_test_items: self.excluded_test_items,
        })
    }

    fn step(&mut self, work: WorkItem<'a>) -> Result<(), RewriteError> {
        match work {
            WorkItem::PopItemPath => {
                self.tracker.pop();
            }
            WorkItem::PopInlineMod => {
                self.inline_mod_stack.pop();
            }
            WorkItem::PopParentNode => {
                self.parent_stack.pop();
            }
            WorkItem::Item(item) => self.visit_item(item),
            WorkItem::ImplItem(impl_item) => self.visit_impl_item(impl_item),
            WorkItem::TraitItem(trait_item) => self.visit_trait_item(trait_item),
            WorkItem::Block(block) => {
                self.worklist
                    .extend(block.stmts.iter().rev().map(WorkItem::Stmt));
            }
            WorkItem::Stmt(stmt) => self.visit_stmt(stmt),
            WorkItem::Expr(expr) => {
                let attrs = expr_attrs(expr);
                if !self.record_test_exclusion(attrs)
                    && !self.record_inactive_cfg_exclusion(attrs, expr.span())
                {
                    self.visit_expr(expr)?;
                }
            }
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
        if sig.constness.is_some() {
            self.record_skip(SkipMetricCategory::ConstFn, span);
            return true;
        }
        if matches!(sig.safety, syn::Safety::Unsafe(_)) && !self.config.allow_unsafe {
            self.record_skip(SkipMetricCategory::Unsafe, span);
            return true;
        }
        false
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

    fn visit_item(&mut self, item: &'a syn::Item) {
        match item {
            syn::Item::Mod(item_mod) => self.visit_item_mod(item_mod),
            syn::Item::Fn(item_fn) => self.visit_item_fn(item_fn),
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
            self.worklist.push(WorkItem::PopInlineMod);
            self.worklist.push(WorkItem::PopItemPath);
            self.worklist.extend(items.iter().rev().map(WorkItem::Item));
        } else {
            self.out_of_line_mods.push(OutOfLineModDecl {
                ident: item_mod.ident.to_string(),
                inline_mod_path: self.inline_mod_stack.clone(),
                path_attr,
            });
        }
    }

    fn visit_item_fn(&mut self, item_fn: &'a syn::ItemFn) {
        if self.record_test_exclusion(&item_fn.attrs)
            || self.record_inactive_cfg_exclusion(&item_fn.attrs, item_fn.span())
            || self.check_fn_body_exclusions(&item_fn.sig, item_fn.span())
        {
            return;
        }
        self.push_fn_sig(&item_fn.sig);
        self.tracker.push_fn(item_fn);
        self.worklist.push(WorkItem::PopItemPath);
        self.worklist.push(WorkItem::Block(&item_fn.block));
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
        if let Some((trait_path, _)) = &item_impl.trait_ {
            self.worklist.push(WorkItem::PathArgs(trait_path));
        }
        self.tracker.push_impl(item_impl);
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
        self.tracker.push_trait(item_trait);
        self.worklist.push(WorkItem::PopItemPath);
        self.worklist
            .extend(item_trait.items.iter().rev().map(WorkItem::TraitItem));
    }

    fn visit_impl_item(&mut self, impl_item: &'a syn::ImplItem) {
        match impl_item {
            syn::ImplItem::Fn(impl_fn) => {
                if self.record_test_exclusion(&impl_fn.attrs)
                    || self.record_inactive_cfg_exclusion(&impl_fn.attrs, impl_fn.span())
                    || self.check_fn_body_exclusions(&impl_fn.sig, impl_fn.span())
                {
                    return;
                }
                self.push_fn_sig(&impl_fn.sig);
                self.tracker.push_impl_fn(impl_fn);
                self.worklist.push(WorkItem::PopItemPath);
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
    }

    fn visit_trait_item(&mut self, trait_item: &'a syn::TraitItem) {
        match trait_item {
            syn::TraitItem::Fn(trait_fn) => self.visit_trait_fn(trait_fn),
            syn::TraitItem::Const(trait_const) => {
                if self.record_test_exclusion(&trait_const.attrs)
                    || self.record_inactive_cfg_exclusion(&trait_const.attrs, trait_const.span())
                {
                    return;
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
                    return;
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
    }

    fn visit_trait_fn(&mut self, trait_fn: &'a syn::TraitItemFn) {
        if self.record_test_exclusion(&trait_fn.attrs)
            || self.record_inactive_cfg_exclusion(&trait_fn.attrs, trait_fn.span())
        {
            return;
        }
        let Some(default_block) = &trait_fn.default else {
            self.push_fn_sig(&trait_fn.sig);
            return;
        };
        if self.check_fn_body_exclusions(&trait_fn.sig, trait_fn.span()) {
            return;
        }
        self.push_fn_sig(&trait_fn.sig);
        self.tracker.push_trait_fn(trait_fn);
        self.worklist.push(WorkItem::PopItemPath);
        self.worklist.push(WorkItem::Block(default_block));
    }

    fn visit_stmt(&mut self, stmt: &'a syn::Stmt) {
        match stmt {
            syn::Stmt::Local(local) => {
                if self.record_test_exclusion(&local.attrs)
                    || self.record_inactive_cfg_exclusion(&local.attrs, local.span())
                {
                    return;
                }
                if let Some(init) = &local.init {
                    if let Some((_, diverge)) = &init.diverge {
                        self.worklist.push(WorkItem::Expr(diverge));
                    }
                    self.worklist.push(WorkItem::Expr(&init.expr));
                }
                self.worklist.push(WorkItem::Pat(&local.pat));
            }
            syn::Stmt::Item(item) => self.worklist.push(WorkItem::Item(item)),
            syn::Stmt::Expr(expr, _) => self.worklist.push(WorkItem::Expr(expr)),
            syn::Stmt::Macro(stmt_macro) => {
                self.visit_macro_attrs(&stmt_macro.attrs, stmt_macro.span());
            }
        }
    }

    pub(super) fn register_planned_node(
        &mut self,
        operator: OperatorKind,
        span: SourceSpan,
        op_span: SourceSpan,
        suppress_replacement_label: Option<&str>,
        kind: PlannedNodeKind,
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

        let arms = self.allocate_mutant_arms(
            operator,
            span,
            location,
            end_location,
            &enclosing_item_path,
            &normalized_ast_context,
            &source_snippet,
            suppress_replacement_label,
        )?;
        if arms.is_empty() {
            return Ok(None);
        }

        let node_idx = self.nodes.len();
        self.nodes.push(PlannedNode {
            span,
            operator,
            kind,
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
    fn allocate_mutant_arms(
        &mut self,
        operator: OperatorKind,
        span: SourceSpan,
        location: SourceLocation,
        end_location: SourceLocation,
        enclosing_item_path: &str,
        normalized_ast_context: &str,
        source_snippet: &str,
        suppress_replacement_label: Option<&str>,
    ) -> Result<Vec<PlannedArm>, RewriteError> {
        let replacements = self.config.registry.replacements(operator);
        let mut arms = Vec::with_capacity(replacements.len());

        for &replacement in replacements {
            if suppress_replacement_label == Some(replacement.label) {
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
                replacement.label,
                normalized_ast_context,
            );
            let fingerprint = compute_mutant_fingerprint(
                &self.config.package_name,
                self.rel_path.as_str(),
                enclosing_item_path,
                operator.source_token(),
                replacement.label,
                normalized_ast_context,
                site_occurrence_index,
            );

            self.sites.push(MutantSite {
                id,
                fingerprint,
                package: self.config.package_name.clone(),
                file: self.rel_path.clone(),
                enclosing_item_path: enclosing_item_path.to_owned(),
                operator,
                replacement,
                span,
                location,
                end_location,
                site_occurrence_index,
                normalized_ast_context: normalized_ast_context.to_owned(),
                source_snippet: source_snippet.to_owned(),
            });
            arms.push(PlannedArm { id, replacement });
        }

        Ok(arms)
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

fn extract_source_snippet(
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
