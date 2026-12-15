//! Iterative catch-all pattern classification, match-arm deletion planning,
//! and boolean match-guard mutation planning on [`PlanCollector`].

use proc_macro2::TokenStream;
use syn::spanned::Spanned;
use turtles_model::{MAX_DELIMITER_NESTING_DEPTH, OperatorFamily, SkipMetricCategory};

use super::attrs::is_let_chain_operand;
use super::collect::{ExprCtx, PlanCollector, WorkItem, extract_source_snippet};
use super::purity::{
    PrimitiveScopeFrame, ProbeCandidate, is_weak_mutation_probe_eligible,
    record_pat_primitive_bindings,
};
use super::{PlannedNode, PlannedNodeKind};
use crate::RewriteError;
use crate::fingerprint::normalize_ast_context;
use crate::operators::{OperatorKind, OperatorReplacement};
use crate::source::SourceSpan;

enum CatchAllFrame<'a> {
    Or(syn::punctuated::Iter<'a, syn::Pat>, usize),
    Tuple(syn::punctuated::Iter<'a, syn::Pat>, usize),
}

fn is_catch_all_bare_ident(pat_ident: &syn::PatIdent) -> bool {
    if pat_ident.by_ref.is_some() || pat_ident.mutability.is_some() {
        return true;
    }
    let name = pat_ident.ident.to_string();
    let stripped = name.strip_prefix("r#").unwrap_or(&name);
    stripped
        .chars()
        .next()
        .is_some_and(|ch| ch == '_' || ch.is_lowercase())
}

/// Iteratively classifies whether `pat` is an unconditional catch-all pattern,
/// bounded by `MAX_DELIMITER_NESTING_DEPTH` (failing closed to `false` on overflow).
///
/// Bare uppercase identifiers (`None`, `Foo`, `MAX`) are rejected so unit enum variants
/// and constants are never misclassified as catch-all bindings.
pub(super) fn is_unconditional_catch_all(pat: &syn::Pat) -> bool {
    let mut frames: Vec<CatchAllFrame<'_>> = Vec::new();
    let mut cur_pat = pat;
    let mut cur_depth = 0usize;

    loop {
        let result = loop {
            if cur_depth > MAX_DELIMITER_NESTING_DEPTH {
                break false;
            }
            match cur_pat {
                syn::Pat::Wild(_) => break true,
                syn::Pat::Ident(pat_ident) => {
                    if let Some((_, subpat)) = &pat_ident.subpat {
                        cur_pat = subpat;
                        cur_depth += 1;
                    } else {
                        break is_catch_all_bare_ident(pat_ident);
                    }
                }
                syn::Pat::Paren(pat_paren) => {
                    cur_pat = &pat_paren.pat;
                    cur_depth += 1;
                }
                syn::Pat::Reference(pat_ref) => {
                    cur_pat = &pat_ref.pat;
                    cur_depth += 1;
                }
                syn::Pat::Or(pat_or) => {
                    let mut iter = pat_or.cases.iter();
                    if let Some(first) = iter.next() {
                        frames.push(CatchAllFrame::Or(iter, cur_depth + 1));
                        cur_pat = first;
                        cur_depth += 1;
                    } else {
                        break false;
                    }
                }
                syn::Pat::Tuple(pat_tuple) => {
                    let mut iter = pat_tuple.elems.iter();
                    if let Some(first) = iter.find(|elem| !matches!(elem, syn::Pat::Rest(_))) {
                        frames.push(CatchAllFrame::Tuple(iter, cur_depth + 1));
                        cur_pat = first;
                        cur_depth += 1;
                    } else {
                        break true;
                    }
                }
                _ => break false,
            }
        };

        loop {
            match frames.pop() {
                None => return result,
                Some(CatchAllFrame::Or(mut iter, depth)) => {
                    if result {
                        continue;
                    }
                    if let Some(next_pat) = iter.next() {
                        frames.push(CatchAllFrame::Or(iter, depth));
                        cur_pat = next_pat;
                        cur_depth = depth;
                        break;
                    }
                }
                Some(CatchAllFrame::Tuple(mut iter, depth)) => {
                    if !result {
                        continue;
                    }
                    if let Some(next_pat) = iter.find(|elem| !matches!(elem, syn::Pat::Rest(_))) {
                        frames.push(CatchAllFrame::Tuple(iter, depth));
                        cur_pat = next_pat;
                        cur_depth = depth;
                        break;
                    }
                }
            }
        }
    }
}

/// Iteratively extracts a bare boolean literal from `expr` (unwrapping `Paren` and `Group`).
pub(super) fn bool_lit_value(mut expr: &syn::Expr) -> Option<bool> {
    let mut depth = 0usize;
    loop {
        if depth > MAX_DELIMITER_NESTING_DEPTH {
            return None;
        }
        match expr {
            syn::Expr::Paren(paren) => {
                expr = &paren.expr;
                depth += 1;
            }
            syn::Expr::Group(group) => {
                expr = &group.expr;
                depth += 1;
            }
            syn::Expr::Lit(expr_lit) => {
                if let syn::Lit::Bool(lit_bool) = &expr_lit.lit {
                    return Some(lit_bool.value());
                }
                return None;
            }
            _ => return None,
        }
    }
}

/// Returns `(replacements, descend_into_guard)` for a boolean match guard expression.
///
/// Bare `true` / `false` guards emit only the opposite boolean and suppress redundant root
/// `BoolLiteral` descent when `OperatorFamily::MatchArmGuard` is enabled.
pub(super) fn match_guard_replacements(guard_expr: &syn::Expr) -> (Vec<OperatorReplacement>, bool) {
    match bool_lit_value(guard_expr) {
        Some(true) => (vec![OperatorReplacement::op("false")], false),
        Some(false) => (vec![OperatorReplacement::op("true")], false),
        None => (
            vec![
                OperatorReplacement::op("true"),
                OperatorReplacement::op("false"),
            ],
            true,
        ),
    }
}

impl<'a, 'src> PlanCollector<'a, 'src> {
    pub(super) fn visit_match_expr(
        &mut self,
        expr_match: &'a syn::ExprMatch,
    ) -> Result<(), RewriteError> {
        let mut active_arms: Vec<&'a syn::Arm> = Vec::with_capacity(expr_match.arms.len());
        for arm in &expr_match.arms {
            if !self.record_test_exclusion(&arm.attrs)
                && !self.record_inactive_cfg_exclusion(&arm.attrs, arm.span())
            {
                active_arms.push(arm);
            }
        }

        let has_catch_all = active_arms
            .last()
            .is_some_and(|arm| is_unconditional_catch_all(&arm.pat));
        let match_arm_enabled = self
            .config
            .registry
            .is_family_enabled(OperatorFamily::MatchArm);
        if !has_catch_all && !active_arms.is_empty() && match_arm_enabled {
            self.record_skip(SkipMetricCategory::NonSwitchable, expr_match.span());
        }

        let last_idx = active_arms.len().saturating_sub(1);
        for (idx, arm) in active_arms.into_iter().enumerate().rev() {
            let allow_arm_delete = has_catch_all && idx < last_idx && match_arm_enabled;
            self.worklist.push(WorkItem::MatchArm {
                arm,
                allow_arm_delete,
            });
        }
        self.worklist
            .push(WorkItem::Expr(&expr_match.expr, ExprCtx::NONE));
        Ok(())
    }

    pub(super) fn visit_match_arm(
        &mut self,
        arm: &'a syn::Arm,
        allow_arm_delete: bool,
    ) -> Result<(), RewriteError> {
        // In `syn 3.0`, match arm guards are wrapped inside `arm.pat` as `Pat::Guard`.
        if let syn::Pat::Guard(pat_guard) = &arm.pat {
            self.const_env.push_block_scope();
            self.const_env.poison_pat_bindings(&pat_guard.pat);
            let mut prim_frame = PrimitiveScopeFrame::block();
            record_pat_primitive_bindings(&pat_guard.pat, &mut prim_frame);
            self.primitive_scopes.push(prim_frame);
            self.worklist.push(WorkItem::PopPrimitiveScope);
            self.worklist.push(WorkItem::PopConstScope);
            if is_let_chain_operand(&pat_guard.guard) {
                self.record_skip(SkipMetricCategory::MatchGuard, pat_guard.span());
                self.worklist
                    .push(WorkItem::Expr(&arm.body, ExprCtx::STMT_OR_ARM_START));
                self.worklist.push(WorkItem::Pat(&pat_guard.pat));
                return Ok(());
            }

            // Push body first so it executes after guard `PopParentNode` items unwind `parent_stack`.
            self.worklist
                .push(WorkItem::Expr(&arm.body, ExprCtx::STMT_OR_ARM_START));

            if allow_arm_delete
                && let Some(bypass_idx) =
                    self.register_match_arm_guard_bypass(arm, &pat_guard.guard)?
            {
                self.parent_stack.push(bypass_idx);
                self.worklist.push(WorkItem::PopParentNode);
            }

            let mut descend_into_guard = true;
            if self
                .config
                .registry
                .is_family_enabled(OperatorFamily::MatchArmGuard)
            {
                let (replacements, should_descend) = match_guard_replacements(&pat_guard.guard);
                descend_into_guard = should_descend;
                if let Some(guard_idx) = self.register_match_arm_guard(pat_guard, &replacements)? {
                    self.parent_stack.push(guard_idx);
                    self.worklist.push(WorkItem::PopParentNode);
                }
            }

            if descend_into_guard {
                self.worklist
                    .push(WorkItem::Expr(&pat_guard.guard, ExprCtx::NONE));
            }
            self.worklist.push(WorkItem::Pat(&pat_guard.pat));
            return Ok(());
        }

        if allow_arm_delete {
            self.register_match_arm_insert(arm)?;
        }
        self.const_env.push_block_scope();
        self.const_env.poison_pat_bindings(&arm.pat);
        let mut prim_frame = PrimitiveScopeFrame::block();
        record_pat_primitive_bindings(&arm.pat, &mut prim_frame);
        self.primitive_scopes.push(prim_frame);
        self.worklist.push(WorkItem::PopPrimitiveScope);
        self.worklist.push(WorkItem::PopConstScope);
        self.worklist
            .push(WorkItem::Expr(&arm.body, ExprCtx::STMT_OR_ARM_START));
        self.worklist.push(WorkItem::Pat(&arm.pat));
        Ok(())
    }

    fn register_match_arm_insert(&mut self, arm: &'a syn::Arm) -> Result<(), RewriteError> {
        let arm_span = self.line_index.span_from_proc_macro2(arm.span())?;
        let arrow_span = self
            .line_index
            .span_from_proc_macro2(arm.fat_arrow_token.span())?;
        let splice_span = SourceSpan {
            start: arrow_span.start,
            end: arrow_span.start,
        };
        let replacements = [OperatorReplacement::delete("delete_arm")];
        self.register_match_node(
            OperatorKind::MatchArm,
            splice_span,
            arm_span,
            arrow_span,
            &replacements,
            PlannedNodeKind::MatchArmInsert,
            false,
        )?;
        Ok(())
    }

    fn register_match_arm_guard_bypass(
        &mut self,
        arm: &'a syn::Arm,
        guard: &'a syn::Expr,
    ) -> Result<Option<usize>, RewriteError> {
        let arm_span = self.line_index.span_from_proc_macro2(arm.span())?;
        let arrow_span = self
            .line_index
            .span_from_proc_macro2(arm.fat_arrow_token.span())?;
        let guard_span = self.line_index.span_from_proc_macro2(guard.span())?;
        let replacements = [OperatorReplacement::delete("delete_arm")];
        self.register_match_node(
            OperatorKind::MatchArm,
            guard_span,
            arm_span,
            arrow_span,
            &replacements,
            PlannedNodeKind::MatchArmGuardBypass,
            false,
        )
    }

    fn register_match_arm_guard(
        &mut self,
        pat_guard: &'a syn::PatGuard,
        replacements: &[OperatorReplacement],
    ) -> Result<Option<usize>, RewriteError> {
        let if_span = self
            .line_index
            .span_from_proc_macro2(pat_guard.if_token.span())?;
        let guard_span = self
            .line_index
            .span_from_proc_macro2(pat_guard.guard.span())?;
        if if_span.start > guard_span.start || guard_span.end < if_span.end {
            return Err(RewriteError::InvalidSpan {
                detail: "match guard `if` token span does not precede guard expression".to_owned(),
            });
        }
        let site_span = SourceSpan {
            start: if_span.start,
            end: guard_span.end,
        };
        let weak_mutation_probed = is_weak_mutation_probe_eligible(
            self.config.weak_mutation_enabled,
            self.unsafe_depth > 0,
            &self.primitive_scopes,
            ProbeCandidate::MatchArmGuard {
                guard: &pat_guard.guard,
                replacements,
            },
        );
        self.register_match_node(
            OperatorKind::MatchArmGuard,
            guard_span,
            site_span,
            if_span,
            replacements,
            PlannedNodeKind::MatchArmGuard,
            weak_mutation_probed,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn register_match_node(
        &mut self,
        operator: OperatorKind,
        node_span: SourceSpan,
        site_span: SourceSpan,
        op_span: SourceSpan,
        replacements: &[OperatorReplacement],
        kind: PlannedNodeKind,
        weak_mutation_probed: bool,
    ) -> Result<Option<usize>, RewriteError> {
        let Some(slice) = self.source_text.get(site_span.start..site_span.end) else {
            return Err(RewriteError::InvalidSpan {
                detail: "match arm or guard span is out of bounds".to_owned(),
            });
        };
        let stream: TokenStream = slice.parse().map_err(|err| RewriteError::SyntaxParse {
            detail: format!("failed to re-tokenize match arm or guard span: {err}"),
        })?;
        let normalized_ast_context = normalize_ast_context(stream);
        let enclosing_item_path = self.tracker.current_path();
        let Some(location) = self.line_index.location_of_byte(op_span.start) else {
            return Err(RewriteError::InvalidSpan {
                detail: "match operator start does not map to a valid line/column".to_owned(),
            });
        };
        let Some(end_location) = self.line_index.location_of_byte(op_span.end) else {
            return Err(RewriteError::InvalidSpan {
                detail: "match operator end does not map to a valid line/column".to_owned(),
            });
        };
        let source_snippet = extract_source_snippet(
            self.source_text,
            self.line_index,
            op_span,
            location,
            operator.source_token(),
        );

        let arms = self.allocate_mutant_arms_from_slice(
            operator,
            site_span,
            location,
            end_location,
            &enclosing_item_path,
            &normalized_ast_context,
            &source_snippet,
            None,
            replacements,
            weak_mutation_probed,
        )?;
        if arms.is_empty() {
            return Ok(None);
        }

        let node_idx = self.nodes.len();
        self.nodes.push(PlannedNode {
            span: node_span,
            operator,
            kind,
            weak_mutation_probed,
            needs_parens: false,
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
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;

    use rstest::rstest;
    use turtles_model::{HostCfg, MAX_DELIMITER_NESTING_DEPTH, OperatorFamily, WorkspaceRelPath};

    use super::{bool_lit_value, is_unconditional_catch_all, match_guard_replacements};
    use crate::operators::{OperatorKind, OperatorRegistry};
    use crate::schemata::{RewriteConfig, rewrite_file};
    use crate::source::SourceFile;

    fn src(code: &str) -> SourceFile {
        let rel = WorkspaceRelPath::try_from("src/lib.rs").unwrap();
        SourceFile::from_text(rel, code.to_owned()).unwrap()
    }

    fn parse_pat(pat_src: &str) -> syn::Pat {
        syn::parse::Parser::parse_str(syn::Pat::parse_multi_with_leading_vert, pat_src)
            .unwrap_or_else(|err| panic!("valid pattern {pat_src:?}: {err}"))
    }

    #[rstest]
    #[case::wild("_", true)]
    #[case::lowercase_ident("other", true)]
    #[case::underscore_ident("_other", true)]
    #[case::raw_lowercase_ident("r#type", true)]
    #[case::raw_underscore_ident("r#_val", true)]
    #[case::unicode_lowercase_ident("αβ", true)]
    #[case::ref_uppercase("ref Foo", true)]
    #[case::mut_uppercase("mut None", true)]
    #[case::ref_mut_uppercase("ref mut Bar", true)]
    #[case::at_wild("x @ _", true)]
    #[case::at_uppercase_with_wild("Foo @ _", true)]
    #[case::at_nested_tuple("pair @ (_, other)", true)]
    #[case::paren_wild("(_)", true)]
    #[case::ref_wild("&_", true)]
    #[case::ref_mut_wild("&mut other", true)]
    #[case::or_with_wild("1 | _", true)]
    #[case::or_with_ident("Some(1) | fallback", true)]
    #[case::or_nested_tuple("(1, _) | (_, _)", true)]
    #[case::empty_tuple("()", true)]
    #[case::rest_only_tuple("(..)", true)]
    #[case::tuple_all_catch_all("(_, x, .., _y)", true)]
    #[case::tuple_with_or_catch_all("((1 | _), (2 | x))", true)]
    #[case::uppercase_none("None", false)]
    #[case::uppercase_unit_variant("Foo", false)]
    #[case::uppercase_const("MAX", false)]
    #[case::raw_uppercase("r#None", false)]
    #[case::at_lit("x @ 1", false)]
    #[case::at_range("x @ 1..=5", false)]
    #[case::path_variant("Option::None", false)]
    #[case::literal_int("42", false)]
    #[case::literal_bool("true", false)]
    #[case::range("0..=10", false)]
    #[case::const_pat("const { 1 }", false)]
    #[case::macro_pat("id_pat!(_)", false)]
    #[case::tuple_with_macro("(id_pat!(_), _)", false)]
    #[case::tuple_with_lit("(1, _)", false)]
    #[case::tuple_with_uppercase("(None, _)", false)]
    #[case::struct_pat("Foo { a: _ }", false)]
    #[case::tuple_struct_pat("Some(_)", false)]
    #[case::slice_pat("[_, ..]", false)]
    #[case::or_all_non_catch_all("1 | 2 | None", false)]
    #[case::rest_bare("..", false)]
    fn catch_all_classification_matches_every_pattern_branch(
        #[case] pat_src: &str,
        #[case] expected: bool,
    ) {
        let pat = parse_pat(pat_src);
        assert_eq!(
            is_unconditional_catch_all(&pat),
            expected,
            "pattern {pat_src:?}"
        );
    }

    #[test]
    fn catch_all_rejects_guarded_wildcard_and_enforces_depth_128_fail_closed() {
        let arm: syn::Arm = syn::parse_str("_ if flag => 1").unwrap();
        assert!(!is_unconditional_catch_all(&arm.pat));

        // Build exact depth 128 and depth 129 nested `Pat::Paren` trees directly.
        let mut pat_128: syn::Pat = parse_pat("_");
        for _ in 0..MAX_DELIMITER_NESTING_DEPTH {
            pat_128 = syn::Pat::Paren(syn::PatParen {
                attrs: Vec::new(),
                paren_token: Default::default(),
                pat: Box::new(pat_128),
            });
        }
        assert!(is_unconditional_catch_all(&pat_128));

        let pat_129 = syn::Pat::Paren(syn::PatParen {
            attrs: Vec::new(),
            paren_token: Default::default(),
            pat: Box::new(pat_128),
        });
        assert!(!is_unconditional_catch_all(&pat_129));
    }

    #[test]
    fn bool_lit_value_and_match_guard_replacements_deduplicate_and_bound_depth() {
        let e_true: syn::Expr = syn::parse_str("((true))").unwrap();
        assert_eq!(bool_lit_value(&e_true), Some(true));
        let (reps_t, descend_t) = match_guard_replacements(&e_true);
        assert_eq!(
            reps_t.iter().map(|r| r.label.as_ref()).collect::<Vec<_>>(),
            vec!["false"]
        );
        assert!(!descend_t);

        let e_false: syn::Expr = syn::parse_str("false").unwrap();
        assert_eq!(bool_lit_value(&e_false), Some(false));
        let (reps_f, descend_f) = match_guard_replacements(&e_false);
        assert_eq!(
            reps_f.iter().map(|r| r.label.as_ref()).collect::<Vec<_>>(),
            vec!["true"]
        );
        assert!(!descend_f);

        let e_compound: syn::Expr = syn::parse_str("flag && true").unwrap();
        assert_eq!(bool_lit_value(&e_compound), None);
        let (reps_c, descend_c) = match_guard_replacements(&e_compound);
        assert_eq!(
            reps_c.iter().map(|r| r.label.as_ref()).collect::<Vec<_>>(),
            vec!["true", "false"]
        );
        assert!(descend_c);

        let e_int: syn::Expr = syn::parse_str("1").unwrap();
        assert_eq!(bool_lit_value(&e_int), None);

        let mut deep_expr: syn::Expr = syn::parse_str("true").unwrap();
        for _ in 0..=MAX_DELIMITER_NESTING_DEPTH {
            deep_expr = syn::Expr::Paren(syn::ExprParen {
                attrs: Vec::new(),
                paren_token: Default::default(),
                expr: Box::new(deep_expr),
            });
        }
        assert_eq!(bool_lit_value(&deep_expr), None);
    }

    #[test]
    fn family_isolation_bare_literal_dedup_and_combined_match_planning() {
        let code = r#"
pub fn classify(x: i32, flag: bool, opt: Option<i32>) -> i32 {
    match x {
        1 => 10,
        n if true => n,
        n if false => n,
        n if flag && n > 5 => n,
        n if let Some(v) = opt => n + v,
        _ => 0,
    }
}
"#;
        let source = src(code);

        // 1. MatchArm only: 4 arms before `_` (arm 0..=3); `if let` arm skipped as MatchGuard.
        let mut cfg_arm = RewriteConfig::new("demo");
        cfg_arm.registry = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::MatchArm].into_iter().collect());
        let mut id = 1;
        let out_arm = rewrite_file(&source, &cfg_arm, &mut id, None).unwrap();
        assert_eq!(out_arm.active_sites.len(), 4);
        assert!(
            out_arm.active_sites.iter().all(
                |s| s.operator == OperatorKind::MatchArm && s.replacement.label == "delete_arm"
            )
        );
        assert_eq!(out_arm.skip_breakdown().match_guard, 1);
        assert_eq!(out_arm.skip_breakdown().non_switchable, 0);
        syn::parse_file(&out_arm.rewritten_source).expect("MatchArm-only rewrite parses");

        // 2. MatchArmGuard only: `if true` (1), `if false` (1), `if flag && n > 5` (2) = 4 sites.
        let mut cfg_guard = RewriteConfig::new("demo");
        cfg_guard.registry = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::MatchArmGuard].into_iter().collect());
        let mut id = 1;
        let out_guard = rewrite_file(&source, &cfg_guard, &mut id, None).unwrap();
        assert_eq!(out_guard.active_sites.len(), 4);
        assert!(
            out_guard
                .active_sites
                .iter()
                .all(|s| s.operator == OperatorKind::MatchArmGuard)
        );
        let guard_labels: Vec<&str> = out_guard
            .active_sites
            .iter()
            .map(|s| s.replacement.label.as_ref())
            .collect();
        assert_eq!(guard_labels, vec!["false", "true", "true", "false"]);
        syn::parse_file(&out_guard.rewritten_source).expect("MatchArmGuard-only rewrite parses");

        // 3. BoolLiteral only: `MatchArmGuard` disabled so bare `if true` and `if false` still
        //    emit BoolTrue / BoolFalse mutants!
        let mut cfg_bool = RewriteConfig::new("demo");
        cfg_bool.registry = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::BoolLiteral].into_iter().collect());
        let mut id = 1;
        let out_bool = rewrite_file(&source, &cfg_bool, &mut id, None).unwrap();
        let bool_ops: Vec<OperatorKind> =
            out_bool.active_sites.iter().map(|s| s.operator).collect();
        assert_eq!(
            bool_ops,
            vec![OperatorKind::BoolTrue, OperatorKind::BoolFalse]
        );
        syn::parse_file(&out_bool.rewritten_source).expect("BoolLiteral-only rewrite parses");

        // 4. Combined MatchArm + MatchArmGuard + BoolLiteral + Logical + Comparison:
        //    zero BoolTrue/BoolFalse duplication on bare `if true`/`if false`, while `&&` and `>` mutate!
        let mut cfg_combo = RewriteConfig::new("demo");
        cfg_combo.registry = OperatorRegistry::default_v1().with_enabled_families(
            [
                OperatorFamily::MatchArm,
                OperatorFamily::MatchArmGuard,
                OperatorFamily::BoolLiteral,
                OperatorFamily::Logical,
                OperatorFamily::Comparison,
            ]
            .into_iter()
            .collect(),
        );
        let mut id = 1;
        let out_combo = rewrite_file(&source, &cfg_combo, &mut id, None).unwrap();
        assert!(
            !out_combo
                .active_sites
                .iter()
                .any(|s| matches!(s.operator, OperatorKind::BoolTrue | OperatorKind::BoolFalse)),
            "bare true/false guards must not duplicate BoolLiteral when MatchArmGuard is enabled"
        );
        let combo_ops: BTreeSet<OperatorKind> =
            out_combo.active_sites.iter().map(|s| s.operator).collect();
        assert_eq!(
            combo_ops,
            BTreeSet::from([
                OperatorKind::MatchArm,
                OperatorKind::MatchArmGuard,
                OperatorKind::And,
                OperatorKind::Gt,
            ])
        );
        syn::parse_file(&out_combo.rewritten_source).expect("combined rewrite parses");
    }

    #[test]
    fn inactive_cfg_catch_all_arm_is_not_treated_as_live_and_nested_matches_plan_cleanly() {
        let linux_cfg = HostCfg::parse_rustc_print_cfg(
            "unix\ntarget_os=\"linux\"\ntarget_family=\"unix\"\ntarget_arch=\"x86_64\"\n",
        );
        let code = r#"
pub enum Tri { A, B, C }

pub fn inactive_wildcard(t: Tri) -> i32 {
    match t {
        Tri::A => 1,
        Tri::B => 2,
        Tri::C => 3,
        #[cfg(windows)]
        _ => 0,
    }
}

pub fn nested_in_guard_and_body(x: i32, y: i32) -> i32 {
    match x {
        n if match y { 1 => true, _ => false } => match n {
            10 => 100,
            _ => n,
        },
        _ => 0,
    }
}
"#;
        let source = src(code);
        let mut cfg = RewriteConfig::new("demo").with_host_cfg(linux_cfg);
        cfg.registry = OperatorRegistry::default_v1().with_enabled_families(
            [OperatorFamily::MatchArm, OperatorFamily::MatchArmGuard]
                .into_iter()
                .collect(),
        );
        let mut id = 1;
        let out = rewrite_file(&source, &cfg, &mut id, None).unwrap();

        // `inactive_wildcard` has an inactive `#[cfg(windows)] _` arm -> non-catch-all!
        assert!(
            !out.active_sites
                .iter()
                .any(|s| s.enclosing_item_path == "inactive_wildcard"),
            "inactive #[cfg] wildcard must not unlock MatchArm mutations"
        );
        assert_eq!(out.skip_breakdown().inactive_cfg, 1);
        assert_eq!(out.skip_breakdown().non_switchable, 1);

        // `nested_in_guard_and_body` has:
        // - outer arm 0: 1 MatchArm (guard bypass) + 2 MatchArmGuard (`true`/`false`)
        // - inner match in guard (`1 => true, _ => false`): 1 MatchArm
        // - inner match in body (`10 => 100, _ => n`): 1 MatchArm
        let nested_sites: Vec<_> = out
            .active_sites
            .iter()
            .filter(|s| s.enclosing_item_path == "nested_in_guard_and_body")
            .collect();
        assert_eq!(
            nested_sites
                .iter()
                .filter(|s| s.operator == OperatorKind::MatchArm)
                .count(),
            3
        );
        assert_eq!(
            nested_sites
                .iter()
                .filter(|s| s.operator == OperatorKind::MatchArmGuard)
                .count(),
            2
        );
        assert_eq!(
            out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
            code.bytes().filter(|&b| b == b'\n').count()
        );
        syn::parse_file(&out.rewritten_source).expect("nested match rewrite parses");
    }
}
