//! `ConditionNegation` (`v4-07`) and `MethodSwap` (`v4-09`) AST collection on [`PlanCollector`].

use syn::spanned::Spanned;
use turtles_model::{MAX_DELIMITER_NESTING_DEPTH, OperatorFamily, SkipMetricCategory};

use super::PlannedNodeKind;
use super::attrs::is_let_chain_operand;
use super::collect::{ExprCtx, PlanCollector, WorkItem};
use crate::RewriteError;
use crate::operators::{OperandEvalStrategy, OperatorKind};
use crate::source::SourceSpan;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConditionClass {
    /// Normal boolean condition eligible for `ConditionNegation`.
    Eligible,
    /// Bare `if let` / `while let` pattern condition (recorded as `NonSwitchable`).
    BareLet,
    /// Let-chain `&&` condition (skip recorded by `visit_binary_expr` to avoid double-counting).
    LetChain,
    /// Top-level `!x`, `==`, `!=`, `true`, `false`, or depth > 128 (deduplicated/conservative).
    DeduplicatedOrOverDepth,
}

fn classify_condition(mut expr: &syn::Expr) -> ConditionClass {
    let mut depth = 0usize;
    loop {
        if depth > MAX_DELIMITER_NESTING_DEPTH {
            return ConditionClass::DeduplicatedOrOverDepth;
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
            syn::Expr::Let(_) => return ConditionClass::BareLet,
            syn::Expr::Binary(bin) => {
                if matches!(bin.op, syn::BinOp::And(_)) && is_let_chain_operand(expr) {
                    return ConditionClass::LetChain;
                }
                if matches!(bin.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_)) {
                    return ConditionClass::DeduplicatedOrOverDepth;
                }
                return ConditionClass::Eligible;
            }
            syn::Expr::Unary(un) if matches!(un.op, syn::UnOp::Not(_)) => {
                return ConditionClass::DeduplicatedOrOverDepth;
            }
            syn::Expr::Lit(expr_lit) if matches!(expr_lit.lit, syn::Lit::Bool(_)) => {
                return ConditionClass::DeduplicatedOrOverDepth;
            }
            _ => return ConditionClass::Eligible,
        }
    }
}

impl<'a, 'src> PlanCollector<'a, 'src> {
    pub(super) fn visit_if_expr(&mut self, expr_if: &'a syn::ExprIf) -> Result<(), RewriteError> {
        // LIFO order: else_branch runs in outer scope after then_branch pops its const scope.
        if let Some((_, else_branch)) = &expr_if.else_branch {
            self.worklist
                .push(WorkItem::Expr(else_branch, ExprCtx::NONE));
        }
        self.const_env.push_block_scope();
        self.worklist.push(WorkItem::PopConstScope);
        self.worklist.push(WorkItem::Block(&expr_if.then_branch));
        self.plan_condition_and_push(&expr_if.cond, expr_if.if_token.span())?;
        Ok(())
    }

    pub(super) fn visit_while_expr(
        &mut self,
        expr_while: &'a syn::ExprWhile,
    ) -> Result<(), RewriteError> {
        self.const_env.push_block_scope();
        self.worklist.push(WorkItem::PopConstScope);
        self.worklist.push(WorkItem::Block(&expr_while.body));
        self.plan_condition_and_push(&expr_while.cond, expr_while.while_token.span())?;
        Ok(())
    }

    fn plan_condition_and_push(
        &mut self,
        cond: &'a syn::Expr,
        keyword_span: proc_macro2::Span,
    ) -> Result<(), RewriteError> {
        let cond_neg_enabled = self
            .config
            .registry
            .is_family_enabled(OperatorFamily::ConditionNegation);

        match classify_condition(cond) {
            ConditionClass::BareLet => {
                if cond_neg_enabled {
                    self.record_skip(SkipMetricCategory::NonSwitchable, cond.span());
                }
            }
            ConditionClass::LetChain | ConditionClass::DeduplicatedOrOverDepth => {}
            ConditionClass::Eligible => {
                if !self
                    .config
                    .registry
                    .replacements(OperatorKind::ConditionNegation)
                    .is_empty()
                {
                    let node_span = self.line_index.span_from_proc_macro2(cond.span())?;
                    let op_span = self.line_index.span_from_proc_macro2(keyword_span)?;
                    if let Some(node_idx) = self.register_planned_node(
                        OperatorKind::ConditionNegation,
                        node_span,
                        op_span,
                        None,
                        PlannedNodeKind::ConditionNegation,
                        false,
                    )? {
                        self.parent_stack.push(node_idx);
                        self.worklist.push(WorkItem::PopParentNode);
                    }
                }
            }
        }

        self.worklist.push(WorkItem::Expr(cond, ExprCtx::NONE));
        Ok(())
    }

    pub(super) fn visit_method_call_expr(
        &mut self,
        call: &'a syn::ExprMethodCall,
        ctx: ExprCtx,
    ) -> Result<(), RewriteError> {
        let method_name = call.method.to_string();
        let maybe_kind = if call.turbofish.is_none() {
            OperatorKind::from_method_call(&method_name, call.args.len())
                .filter(|&kind| !self.config.registry.replacements(kind).is_empty())
        } else {
            None
        };

        if let Some(kind) = maybe_kind {
            let recv_span = self
                .line_index
                .span_from_proc_macro2(call.receiver.span())?;
            let op_span = self.line_index.span_from_proc_macro2(call.method.span())?;
            let close_span = self
                .line_index
                .span_from_proc_macro2(call.paren_token.span.close())?;
            let node_span = SourceSpan {
                start: recv_span.start,
                end: close_span.end,
            };
            let arg_span = match call.args.first() {
                Some(arg) => Some(self.line_index.span_from_proc_macro2(arg.span())?),
                None => None,
            };

            if recv_span.end > op_span.start || op_span.end > node_span.end {
                return Err(RewriteError::InvalidSpan {
                    detail: "method swap receiver/ident spans are out of order".to_owned(),
                });
            }
            if let Some(arg) = arg_span
                && (op_span.end > arg.start || arg.end > node_span.end)
            {
                return Err(RewriteError::InvalidSpan {
                    detail: "method swap argument span is out of order".to_owned(),
                });
            }

            let borrow_recv = matches!(kind.eval_strategy(), OperandEvalStrategy::MethodSwapBorrow);
            if let Some(node_idx) = self.register_planned_node(
                kind,
                node_span,
                op_span,
                None,
                PlannedNodeKind::MethodSwap {
                    recv_span,
                    arg_span,
                    borrow_recv,
                },
                ctx.needs_parens(),
            )? {
                self.parent_stack.push(node_idx);
                self.worklist.push(WorkItem::PopParentNode);
            }
        }

        if let Some(turbofish) = &call.turbofish {
            self.worklist.push(WorkItem::AngleArgs(turbofish));
        }
        self.push_exprs_rev(call.args.iter());
        self.worklist
            .push(WorkItem::Expr(&call.receiver, ctx.left_continuation()));
        Ok(())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;

    use turtles_model::{MAX_DELIMITER_NESTING_DEPTH, OperatorFamily, WorkspaceRelPath};

    use super::{ConditionClass, classify_condition};
    use crate::SourceFile;
    use crate::operators::{OperatorKind, OperatorRegistry};
    use crate::schemata::{RewriteConfig, rewrite_file};

    fn src(code: &str) -> SourceFile {
        let rel = WorkspaceRelPath::try_from("src/lib.rs").unwrap();
        SourceFile::from_text(rel, code.to_owned()).unwrap()
    }

    #[test]
    fn condition_negation_covers_if_else_if_while_dedup_and_if_let_skips() {
        let code = r#"
pub fn check(a: bool, b: bool, x: i32, y: i32, mut opt: Option<i32>) -> i32 {
    let mut acc = 0;
    if a {
        acc += 1;
    } else if b {
        acc += 2;
    } else if !a {
        acc += 3;
    } else if ((x == y)) {
        acc += 4;
    } else if x != y {
        acc += 5;
    } else if true {
        acc += 6;
    } else if (false) {
        acc += 7;
    }
    while x < y {
        break;
    }
    if let Some(v) = opt {
        acc += v;
    }
    while let Some(v) = opt.take() {
        acc += v;
    }
    if let Some(v) = opt && v > 0 {
        acc += v;
    }
    acc
}
"#;
        let source = src(code);
        let mut cfg = RewriteConfig::new("demo");
        cfg.registry = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::ConditionNegation].into_iter().collect());
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

        // Eligible: `if a`, `else if b`, `while x < y` = 3 sites (all deduplicated cases skipped).
        assert_eq!(out.active_sites.len(), 3);
        for site in &out.active_sites {
            assert_eq!(site.operator, OperatorKind::ConditionNegation);
            assert_eq!(site.replacement.label, "!cond");
            assert_eq!(
                site.location.line, site.end_location.line,
                "keyword token span must be single-line"
            );
        }
        // Non-switchable: bare `if let` (1) + bare `while let` (1) + let-chain `&&` (1) = 3 (no double-count!).
        assert_eq!(out.skip_breakdown().non_switchable, 3);
        assert_eq!(
            out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
            code.bytes().filter(|&b| b == b'\n').count()
        );
        syn::parse_file(&out.rewritten_source).expect("rewritten conditions parse");

        // Verify over-depth (>128) paren wrapper fails conservatively to DeduplicatedOrOverDepth.
        let mut deep: syn::Expr = syn::parse_str("flag").unwrap();
        for _ in 0..=MAX_DELIMITER_NESTING_DEPTH {
            deep = syn::Expr::Paren(syn::ExprParen {
                attrs: Vec::new(),
                paren_token: Default::default(),
                expr: Box::new(deep),
            });
        }
        assert_eq!(
            classify_condition(&deep),
            ConditionClass::DeduplicatedOrOverDepth
        );
    }

    #[test]
    fn method_swap_covers_all_12_variants_rejects_turbofish_and_wrong_arity() {
        let code = r#"
pub fn ops(a: u32, b: u32, opt: Option<String>, res: Result<String, String>, xs: &[i32]) -> bool {
    let _1 = a.saturating_add(b);
    let _2 = a.saturating_sub(b);
    let _3 = a.checked_add(b);
    let _4 = a.checked_sub(b);
    let _5 = a.wrapping_add(b);
    let _6 = a.wrapping_sub(b);
    let _7 = opt.is_some();
    let _8 = opt.is_none();
    let _9 = res.is_ok();
    let _10 = res.is_err();
    let _11 = a.min(b);
    let _12 = a.max(b);
    let _13 = xs.iter().min();
    let _14 = xs.iter().max();
    // Must NOT match: turbofish or wrong arity or unrelated method.
    let _skip1 = a.min::<u32>(b);
    let _skip2 = a.saturating_mul(b);
    let _skip3 = opt.is_some_and(|_| true);
    let _skip4 = custom_zero(a).saturating_add();
    let _skip5 = custom_two(a).min(b, 1);
    true
}
"#;
        let source = src(code);
        let mut cfg = RewriteConfig::new("demo");
        cfg.registry = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::MethodSwap].into_iter().collect());
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

        assert_eq!(out.active_sites.len(), 14);
        let ops: BTreeSet<OperatorKind> = out.active_sites.iter().map(|s| s.operator).collect();
        assert_eq!(ops.len(), 12);
        for site in &out.active_sites {
            assert_eq!(site.location.line, site.end_location.line);
        }
        assert_eq!(
            out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
            code.bytes().filter(|&b| b == b'\n').count()
        );
        syn::parse_file(&out.rewritten_source).expect("rewritten method swaps parse");

        // Disabling MethodSwap suppresses all 14 sites.
        let mut disabled_cfg = RewriteConfig::new("demo");
        disabled_cfg.registry = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::Arithmetic].into_iter().collect());
        let mut id2 = 1;
        let out_disabled = rewrite_file(&source, &disabled_cfg, &mut id2, None).unwrap();
        assert!(out_disabled.active_sites.is_empty());
    }
}
