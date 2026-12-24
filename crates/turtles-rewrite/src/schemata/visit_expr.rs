//! Decomposed `syn::Expr` traversal methods on [`PlanCollector`].

use syn::spanned::Spanned;
use turtles_model::SkipMetricCategory;

use super::PlannedNodeKind;
use super::attrs::{
    const_expr_has_skip_candidate, is_let_chain_operand, is_signed_min_int_literal,
};
use super::collect::{ExprCtx, PlanCollector, WorkItem};
use super::purity::{
    PrimitiveScopeFrame, ProbeCandidate, is_weak_mutation_probe_eligible,
    record_pat_primitive_bindings,
};
use crate::RewriteError;
use crate::bitflag::BitOrChainDecision;
use crate::operators::OperatorKind;
use crate::source::SourceSpan;

impl<'a, 'src> PlanCollector<'a, 'src> {
    pub(super) fn visit_expr(
        &mut self,
        expr: &'a syn::Expr,
        ctx: ExprCtx,
    ) -> Result<(), RewriteError> {
        let stays_in_bitor_chain = matches!(
            expr,
            syn::Expr::Binary(bin) if matches!(bin.op, syn::BinOp::BitOr(_))
        ) || matches!(expr, syn::Expr::Paren(_) | syn::Expr::Group(_));
        if !stays_in_bitor_chain && self.bitor_chain_stack.last().is_some_and(Option::is_some) {
            self.bitor_chain_stack.push(None);
            self.worklist.push(WorkItem::PopBitOrChain);
        }

        match expr {
            syn::Expr::Const(e) => self.record_skip(SkipMetricCategory::Const, e.span()),
            syn::Expr::Unsafe(e) => {
                if self.config.allow_unsafe {
                    self.unsafe_depth = self.unsafe_depth.saturating_add(1);
                    self.worklist.push(WorkItem::PopUnsafeScope);
                    self.worklist.push(WorkItem::Block(&e.block));
                } else {
                    self.record_skip(SkipMetricCategory::Unsafe, e.span());
                }
            }
            syn::Expr::Macro(e) => self.visit_select_macro(&e.mac, e.span())?,
            syn::Expr::RawAddr(e) => self.record_skip(SkipMetricCategory::NonSwitchable, e.span()),
            syn::Expr::Path(e) => self.push_qself_and_path(e.qself.as_ref(), &e.path),
            syn::Expr::Verbatim(_) | syn::Expr::Infer(_) | syn::Expr::Continue(_) => {}
            syn::Expr::Binary(bin) => self.visit_binary_expr(bin, ctx)?,
            syn::Expr::Unary(un) => self.visit_unary_expr(un, ctx)?,
            syn::Expr::Lit(expr_lit) => self.visit_bool_lit_expr(expr_lit, ctx)?,
            syn::Expr::Match(e) => self.visit_match_expr(e)?,
            syn::Expr::MethodCall(call) => self.visit_method_call_expr(call, ctx)?,
            syn::Expr::If(expr_if) => self.visit_if_expr(expr_if)?,
            syn::Expr::While(expr_while) => self.visit_while_expr(expr_while)?,
            syn::Expr::Struct(e) => self.visit_struct_expr(e),
            syn::Expr::Array(_)
            | syn::Expr::Assign(_)
            | syn::Expr::Call(_)
            | syn::Expr::Cast(_)
            | syn::Expr::Closure(_)
            | syn::Expr::Index(_)
            | syn::Expr::Repeat(_)
            | syn::Expr::Tuple(_) => self.visit_compound_expr(expr, ctx),
            _ => self.visit_control_flow_expr(expr, ctx),
        }
        Ok(())
    }

    pub(super) fn push_exprs_rev(&mut self, exprs: impl DoubleEndedIterator<Item = &'a syn::Expr>) {
        self.worklist
            .extend(exprs.rev().map(|expr| WorkItem::Expr(expr, ExprCtx::NONE)));
    }

    fn push_opt_expr(&mut self, expr: Option<&'a syn::Expr>) {
        self.push_opt_expr_ctx(expr, ExprCtx::NONE);
    }

    fn push_opt_expr_ctx(&mut self, expr: Option<&'a syn::Expr>, ctx: ExprCtx) {
        if let Some(expr) = expr {
            self.worklist.push(WorkItem::Expr(expr, ctx));
        }
    }

    fn visit_binary_expr(
        &mut self,
        bin: &'a syn::ExprBinary,
        ctx: ExprCtx,
    ) -> Result<(), RewriteError> {
        let is_let_chain_and = matches!(bin.op, syn::BinOp::And(_))
            && (is_let_chain_operand(&bin.left) || is_let_chain_operand(&bin.right));

        let maybe_kind = if is_let_chain_and {
            self.record_skip(SkipMetricCategory::NonSwitchable, bin.op.span());
            None
        } else {
            OperatorKind::from_syn_bin_op(&bin.op)
                .filter(|&kind| !self.config.registry.replacements(kind).is_empty())
        };

        let mut new_bitor_chain: Option<BitOrChainDecision> = None;

        if let Some(kind) = maybe_kind {
            let op_span = self.line_index.span_from_proc_macro2(bin.op.span())?;
            let lhs_span = self.line_index.span_from_proc_macro2(bin.left.span())?;
            let rhs_span = self.line_index.span_from_proc_macro2(bin.right.span())?;
            if lhs_span.end > rhs_span.start {
                return Err(RewriteError::InvalidSpan {
                    detail: "binary operand spans overlap or are out of order".to_owned(),
                });
            }
            let node_span = SourceSpan {
                start: lhs_span.start,
                end: rhs_span.end,
            };
            let suppress_replacement = if matches!(bin.op, syn::BinOp::BitOr(_)) {
                let decision = match self.bitor_chain_stack.last().copied().flatten() {
                    Some(existing) => existing,
                    None => {
                        let classified = crate::bitflag::classify_bitor_chain(
                            &bin.left,
                            &bin.right,
                            &self.const_env,
                        );
                        new_bitor_chain = Some(classified);
                        classified
                    }
                };
                match decision {
                    BitOrChainDecision::SuppressAllXor => Some("^"),
                    BitOrChainDecision::RejectTypedPathChain => {
                        if matches!(
                            (
                                crate::bitflag::eval_const_bitmask_in_env(
                                    &bin.left,
                                    &self.const_env,
                                ),
                                crate::bitflag::eval_const_bitmask_in_env(
                                    &bin.right,
                                    &self.const_env,
                                ),
                            ),
                            (Some(l), Some(r)) if (l & r) == 0
                        ) {
                            Some("^")
                        } else {
                            None
                        }
                    }
                    BitOrChainDecision::FallbackPerNode => {
                        if crate::bitflag::is_disjoint_constant_bitor_in_env(
                            &bin.left,
                            &bin.right,
                            &self.const_env,
                        ) {
                            Some("^")
                        } else {
                            None
                        }
                    }
                }
            } else {
                None
            };
            let replacements = self.config.registry.replacements(kind);
            let weak_mutation_probed = is_weak_mutation_probe_eligible(
                self.config.weak_mutation_enabled,
                self.unsafe_depth > 0,
                &self.primitive_scopes,
                ProbeCandidate::Binary {
                    operator: kind,
                    lhs: &bin.left,
                    rhs: &bin.right,
                    replacements,
                },
            );
            if let Some(node_idx) = self.register_planned_node_with_probe(
                kind,
                node_span,
                op_span,
                suppress_replacement,
                PlannedNodeKind::Binary { lhs_span, rhs_span },
                weak_mutation_probed,
                ctx.needs_parens(),
            )? {
                self.parent_stack.push(node_idx);
                self.worklist.push(WorkItem::PopParentNode);
            }
        }

        if let Some(decision) = new_bitor_chain {
            self.bitor_chain_stack.push(Some(decision));
            self.worklist.push(WorkItem::PopBitOrChain);
        }

        self.worklist
            .push(WorkItem::Expr(&bin.right, ctx.right_edge()));
        self.worklist
            .push(WorkItem::Expr(&bin.left, ctx.left_continuation()));
        Ok(())
    }

    fn visit_unary_expr(
        &mut self,
        un: &'a syn::ExprUnary,
        ctx: ExprCtx,
    ) -> Result<(), RewriteError> {
        let guarded_signed_min =
            matches!(un.op, syn::UnOp::Neg(_)) && is_signed_min_int_literal(&un.expr);
        let maybe_kind = if guarded_signed_min {
            self.record_skip(SkipMetricCategory::NonSwitchable, un.span());
            None
        } else {
            OperatorKind::from_syn_un_op(&un.op)
                .filter(|&kind| !self.config.registry.replacements(kind).is_empty())
        };

        if let Some(kind) = maybe_kind {
            let op_span = self.line_index.span_from_proc_macro2(un.op.span())?;
            let operand_span = self.line_index.span_from_proc_macro2(un.expr.span())?;
            if op_span.start > operand_span.start || operand_span.end < op_span.start {
                return Err(RewriteError::InvalidSpan {
                    detail: "unary operator span does not precede operand".to_owned(),
                });
            }
            let node_span = SourceSpan {
                start: op_span.start,
                end: operand_span.end,
            };
            if let Some(node_idx) = self.register_planned_node(
                kind,
                node_span,
                op_span,
                None,
                PlannedNodeKind::Unary { operand_span },
                ctx.needs_parens(),
            )? {
                self.parent_stack.push(node_idx);
                self.worklist.push(WorkItem::PopParentNode);
            }
        }

        self.worklist
            .push(WorkItem::Expr(&un.expr, ctx.right_edge()));
        Ok(())
    }

    fn visit_bool_lit_expr(
        &mut self,
        expr_lit: &'a syn::ExprLit,
        ctx: ExprCtx,
    ) -> Result<(), RewriteError> {
        if let syn::Lit::Bool(lit_bool) = &expr_lit.lit {
            let kind = OperatorKind::from_bool_lit(lit_bool.value());
            if !self.config.registry.replacements(kind).is_empty() {
                let node_span = self.line_index.span_from_proc_macro2(lit_bool.span())?;
                self.register_planned_node(
                    kind,
                    node_span,
                    node_span,
                    None,
                    PlannedNodeKind::BoolLit,
                    ctx.needs_parens(),
                )?;
            }
        }
        Ok(())
    }

    fn visit_struct_expr(&mut self, expr_struct: &'a syn::ExprStruct) {
        self.push_qself_and_path(expr_struct.qself.as_ref(), &expr_struct.path);
        self.push_opt_expr(expr_struct.rest.as_deref());
        for field in expr_struct.fields.iter().rev() {
            if !self.record_test_exclusion(&field.attrs)
                && !self.record_inactive_cfg_exclusion(&field.attrs, field.span())
            {
                self.worklist
                    .push(WorkItem::Expr(&field.expr, ExprCtx::NONE));
            }
        }
    }

    fn visit_compound_expr(&mut self, expr: &'a syn::Expr, ctx: ExprCtx) {
        match expr {
            syn::Expr::Array(e) => self.push_exprs_rev(e.elems.iter()),
            syn::Expr::Assign(e) => {
                self.worklist.push(WorkItem::Expr(&e.right, ExprCtx::NONE));
                self.worklist
                    .push(WorkItem::Expr(&e.left, ctx.left_continuation()));
            }
            syn::Expr::Call(e) => {
                self.push_exprs_rev(e.args.iter());
                self.worklist
                    .push(WorkItem::Expr(&e.func, ctx.left_continuation()));
            }
            syn::Expr::Cast(e) => {
                self.worklist.push(WorkItem::Type(&e.ty));
                self.worklist
                    .push(WorkItem::Expr(&e.expr, ctx.left_continuation()));
            }
            syn::Expr::Closure(e) => {
                self.const_env.push_block_scope();
                let mut prim_frame = PrimitiveScopeFrame::block();
                for pat in &e.inputs {
                    self.const_env.poison_pat_bindings(pat);
                    record_pat_primitive_bindings(pat, &mut prim_frame);
                }
                self.primitive_scopes.push(prim_frame);
                self.worklist.push(WorkItem::PopPrimitiveScope);
                self.worklist.push(WorkItem::PopConstScope);
                self.worklist.push(WorkItem::Expr(&e.body, ExprCtx::NONE));
                if let syn::ReturnType::Type(_, out_ty) = &e.output {
                    self.worklist.push(WorkItem::Type(out_ty));
                }
                self.worklist
                    .extend(e.inputs.iter().rev().map(WorkItem::Pat));
            }
            syn::Expr::Index(e) => {
                self.worklist.push(WorkItem::Expr(&e.index, ExprCtx::NONE));
                self.worklist
                    .push(WorkItem::Expr(&e.expr, ctx.left_continuation()));
            }
            syn::Expr::Repeat(e) => {
                if const_expr_has_skip_candidate(&e.len) {
                    self.record_skip(SkipMetricCategory::ArrayLen, e.len.span());
                }
                self.worklist.push(WorkItem::Expr(&e.expr, ExprCtx::NONE));
            }
            syn::Expr::Tuple(e) => self.push_exprs_rev(e.elems.iter()),
            _ => {}
        }
    }

    fn visit_control_flow_expr(&mut self, expr: &'a syn::Expr, ctx: ExprCtx) {
        match expr {
            syn::Expr::Async(e) => self.worklist.push(WorkItem::Block(&e.block)),
            syn::Expr::Await(e) => self
                .worklist
                .push(WorkItem::Expr(&e.base, ctx.left_continuation())),
            syn::Expr::Block(e) => self.worklist.push(WorkItem::Block(&e.block)),
            syn::Expr::Break(e) => self.push_opt_expr(e.expr.as_deref()),
            syn::Expr::Field(e) => self
                .worklist
                .push(WorkItem::Expr(&e.base, ctx.left_continuation())),
            syn::Expr::ForLoop(e) => {
                self.worklist.push(WorkItem::PopPrimitiveScope);
                self.worklist.push(WorkItem::PopConstScope);
                self.worklist.push(WorkItem::Block(&e.body));
                self.worklist
                    .push(WorkItem::PushBlockScopeAndPoisonPat(&e.pat));
                self.worklist.push(WorkItem::Expr(&e.expr, ExprCtx::NONE));
                self.worklist.push(WorkItem::Pat(&e.pat));
            }
            syn::Expr::Group(e) => self.worklist.push(WorkItem::Expr(&e.expr, ctx)),
            syn::Expr::Let(e) => {
                self.worklist.push(WorkItem::PoisonPat(&e.pat));
                self.worklist.push(WorkItem::Expr(&e.expr, ExprCtx::NONE));
                self.worklist.push(WorkItem::Pat(&e.pat));
            }
            syn::Expr::Loop(e) => self.worklist.push(WorkItem::Block(&e.body)),
            syn::Expr::Paren(e) => self.worklist.push(WorkItem::Expr(&e.expr, ExprCtx::NONE)),
            syn::Expr::Range(e) => {
                self.record_skip(SkipMetricCategory::NonSwitchable, e.span());
                self.push_opt_expr_ctx(e.end.as_deref(), ctx.range_end());
                self.push_opt_expr_ctx(e.start.as_deref(), ctx.left_continuation());
            }
            syn::Expr::Reference(e) => self
                .worklist
                .push(WorkItem::Expr(&e.expr, ctx.right_edge())),
            syn::Expr::Return(e) => self.push_opt_expr(e.expr.as_deref()),
            syn::Expr::Try(e) => self
                .worklist
                .push(WorkItem::Expr(&e.expr, ctx.left_continuation())),
            syn::Expr::TryBlock(e) => self.worklist.push(WorkItem::Block(&e.block)),
            syn::Expr::Yield(e) => self.push_opt_expr(e.expr.as_deref()),
            _ => {}
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use turtles_model::WorkspaceRelPath;

    use super::super::{RewriteConfig, rewrite_file};
    use crate::SourceFile;
    use crate::operators::OperatorKind;

    fn src(code: &str) -> SourceFile {
        let rel = WorkspaceRelPath::try_from("src/lib.rs").unwrap();
        SourceFile::from_text(rel, code.to_owned()).unwrap()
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
}
