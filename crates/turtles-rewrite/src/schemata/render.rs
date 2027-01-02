//! Topological post-order schemata rendering and attribution-span shifting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use turtles_model::{
    AttributionSpan, FnValuePrologueContext, MutantId, MutantSpanKind, MutatedFnScope,
    StrippedConstFnContext, StrippedConstFnKey,
};

use super::purity::compare_op_code;
use super::{PlannedArm, PlannedNode, PlannedNodeKind, RewriteOutput, RewritePlan};
use crate::RewriteError;
use crate::operators::OperandEvalStrategy;
use crate::source::{
    SourceFile, SourceSpan, TextEdit, pad_replacement_newlines, splice_line_preserving,
};

#[derive(Debug, Clone)]
struct RenderedSegment {
    text: String,
    spans: Vec<AttributionSpan>,
}

pub(super) fn render_plan_with_disabled_and_restored(
    source: &SourceFile,
    plan: &RewritePlan,
    disabled_ids: &BTreeSet<MutantId>,
    restored_const_fns: &BTreeSet<StrippedConstFnKey>,
) -> Result<RewriteOutput, RewriteError> {
    let text = source.text();
    let mut rendered: Vec<Option<RenderedSegment>> = vec![None; plan.nodes.len()];
    let mut probed_mutant_ids: BTreeSet<MutantId> = BTreeSet::new();

    // Nodes are recorded in pre-order (parent index < child index), so reverse index order
    // is a guaranteed topological post-order with zero recursion.
    for idx in (0..plan.nodes.len()).rev() {
        rendered[idx] = render_plan_node(
            text,
            plan,
            idx,
            disabled_ids,
            restored_const_fns,
            &mut rendered,
            &mut probed_mutant_ids,
        )?;
    }

    let root_segments = collect_root_segments(plan, &mut rendered);
    let edits: Vec<TextEdit> = root_segments
        .iter()
        .map(|(span, seg)| TextEdit {
            span: *span,
            replacement: seg.text.clone(),
        })
        .collect();

    let rewritten_source = splice_line_preserving(text, &edits)?;
    let (attribution_spans, edit_offsets) = build_attribution_spans(text, &root_segments)?;
    let fn_value_contexts =
        build_fn_value_contexts(plan, disabled_ids, &attribution_spans, &edit_offsets);
    let stripped_const_fns =
        build_stripped_const_fns(plan, disabled_ids, restored_const_fns, &edit_offsets);
    let mutated_fn_scopes = build_mutated_fn_scopes(plan, disabled_ids, &edit_offsets);

    let active_sites = plan
        .sites
        .iter()
        .filter(|site| !disabled_ids.contains(&site.id))
        .cloned()
        .collect();

    Ok(RewriteOutput {
        plan: plan.clone(),
        active_sites,
        probed_mutant_ids,
        edits,
        attribution_spans,
        fn_value_contexts,
        stripped_const_fns,
        mutated_fn_scopes,
        rewritten_source,
    })
}

fn render_plan_node(
    text: &str,
    plan: &RewritePlan,
    idx: usize,
    disabled_ids: &BTreeSet<MutantId>,
    restored_const_fns: &BTreeSet<StrippedConstFnKey>,
    rendered: &mut [Option<RenderedSegment>],
    probed_mutant_ids: &mut BTreeSet<MutantId>,
) -> Result<Option<RenderedSegment>, RewriteError> {
    let node = &plan.nodes[idx];
    if let PlannedNodeKind::ConstStrip { const_fn_idx } = node.kind {
        let planned = &plan.const_fns[const_fn_idx];
        let has_active_mutant = planned
            .mutant_ids
            .iter()
            .any(|id| !disabled_ids.contains(id));
        if !restored_const_fns.contains(&planned.key) && has_active_mutant {
            return Ok(Some(RenderedSegment {
                text: "     ".to_owned(),
                spans: Vec::new(),
            }));
        }
        return Ok(None);
    }

    let active_arms: Vec<PlannedArm> = node
        .arms
        .iter()
        .filter(|arm| !disabled_ids.contains(&arm.id))
        .cloned()
        .collect();

    let mut child_edits: Vec<(SourceSpan, RenderedSegment)> = Vec::new();
    for &child_idx in &node.children {
        if let Some(child_seg) = rendered[child_idx].take() {
            child_edits.push((plan.nodes[child_idx].span, child_seg));
        }
    }

    if active_arms.is_empty() {
        if child_edits.is_empty() {
            return Ok(None);
        }
        child_edits.sort_by_key(|(span, _)| (span.start, span.end));
        return Ok(Some(render_subslice(text, node.span, &child_edits)?));
    }

    Ok(Some(render_node(
        text,
        node,
        &active_arms,
        &child_edits,
        probed_mutant_ids,
    )?))
}

fn collect_root_segments(
    plan: &RewritePlan,
    rendered: &mut [Option<RenderedSegment>],
) -> Vec<(SourceSpan, RenderedSegment)> {
    let mut root_segments: Vec<(SourceSpan, RenderedSegment)> = Vec::new();
    for &root_idx in &plan.root_nodes {
        if let Some(segment) = rendered[root_idx].take() {
            root_segments.push((plan.nodes[root_idx].span, segment));
        }
    }
    root_segments.sort_by_key(|(span, _)| (span.start, span.end));
    root_segments
}

#[derive(Debug, Clone, Copy)]
struct EditOffsetEntry {
    orig_start: usize,
    orig_end: usize,
    out_start: usize,
    out_end: usize,
}

fn build_attribution_spans(
    text: &str,
    root_segments: &[(SourceSpan, RenderedSegment)],
) -> Result<(Vec<AttributionSpan>, Vec<EditOffsetEntry>), RewriteError> {
    let mut attribution_spans = Vec::new();
    let mut edit_offsets = Vec::with_capacity(root_segments.len());
    let mut orig_pos = 0usize;
    let mut out_pos = 0usize;
    for (span, seg) in root_segments {
        out_pos += span.start - orig_pos;
        let out_start = out_pos;
        attribution_spans.extend(shift_spans(&seg.spans, out_pos));
        let padded = pad_replacement_newlines(&text[span.start..span.end], &seg.text)?;
        out_pos += padded.len();
        edit_offsets.push(EditOffsetEntry {
            orig_start: span.start,
            orig_end: span.end,
            out_start,
            out_end: out_pos,
        });
        orig_pos = span.end;
    }
    Ok((attribution_spans, edit_offsets))
}

fn build_fn_value_contexts(
    plan: &RewritePlan,
    disabled_ids: &BTreeSet<MutantId>,
    attribution_spans: &[AttributionSpan],
    edit_offsets: &[EditOffsetEntry],
) -> Vec<FnValuePrologueContext> {
    let mut wrapper_by_rep: BTreeMap<MutantId, (usize, usize)> = BTreeMap::new();
    for span in attribution_spans {
        if let MutantSpanKind::NodeWrapper(ids) = &span.kind
            && let Some(&rep_id) = ids.first()
        {
            wrapper_by_rep.insert(rep_id, (span.start_byte, span.end_byte));
        }
    }

    let mut contexts = Vec::new();
    for node in &plan.nodes {
        let PlannedNodeKind::FnValuePrologue {
            sig_span,
            body_span,
        } = node.kind
        else {
            continue;
        };
        let active_arms: Vec<&PlannedArm> = node
            .arms
            .iter()
            .filter(|arm| !disabled_ids.contains(&arm.id))
            .collect();
        let Some(first_arm) = active_arms.first() else {
            continue;
        };
        let Some(&(prologue_start_byte, prologue_end_byte)) = wrapper_by_rep.get(&first_arm.id)
        else {
            continue;
        };
        let (sig_start_byte, sig_end_byte) = map_orig_span_to_rewritten(sig_span, edit_offsets);
        let (body_start_byte, body_end_byte) = map_orig_span_to_rewritten(body_span, edit_offsets);
        let all_prologue_ids = active_arms.iter().map(|arm| arm.id).collect();
        let default_fallback_ids = active_arms
            .iter()
            .filter(|arm| {
                let expr = arm
                    .replacement
                    .emitted_op
                    .as_deref()
                    .unwrap_or(arm.replacement.label.as_ref());
                expr.contains("::core::default::Default::default()")
            })
            .map(|arm| arm.id)
            .collect();
        let result_or_option_default_fallback_ids = active_arms
            .iter()
            .filter(|arm| {
                let expr = arm
                    .replacement
                    .emitted_op
                    .as_deref()
                    .unwrap_or(arm.replacement.label.as_ref());
                expr.contains("::core::default::Default::default()")
                    && (expr.starts_with("::core::result::Result::Ok(")
                        || expr.starts_with("::core::option::Option::Some("))
            })
            .map(|arm| arm.id)
            .collect();

        contexts.push(FnValuePrologueContext {
            sig_start_byte,
            sig_end_byte,
            body_start_byte,
            body_end_byte,
            prologue_start_byte,
            prologue_end_byte,
            default_fallback_ids,
            result_or_option_default_fallback_ids,
            all_prologue_ids,
        });
    }
    contexts
}

fn build_stripped_const_fns(
    plan: &RewritePlan,
    disabled_ids: &BTreeSet<MutantId>,
    restored_const_fns: &BTreeSet<StrippedConstFnKey>,
    edit_offsets: &[EditOffsetEntry],
) -> Vec<StrippedConstFnContext> {
    let mut stripped = Vec::new();
    for planned in &plan.const_fns {
        if restored_const_fns.contains(&planned.key) {
            continue;
        }
        let active_mutant_ids: Vec<MutantId> = planned
            .mutant_ids
            .iter()
            .copied()
            .filter(|id| !disabled_ids.contains(id))
            .collect();
        if active_mutant_ids.is_empty() {
            continue;
        }
        let (sig_start_byte, sig_end_byte) =
            map_orig_span_to_rewritten(planned.sig_span, edit_offsets);
        stripped.push(StrippedConstFnContext {
            key: planned.key.clone(),
            package_name: planned.package_name.clone(),
            canonical_path: planned.canonical_path.clone(),
            fn_name: planned.fn_name.clone(),
            is_associated: planned.is_associated,
            sig_start_byte,
            sig_end_byte,
            mutant_ids: active_mutant_ids,
        });
    }
    stripped
}

fn build_mutated_fn_scopes(
    plan: &RewritePlan,
    disabled_ids: &BTreeSet<MutantId>,
    edit_offsets: &[EditOffsetEntry],
) -> Vec<MutatedFnScope> {
    let mut scopes = Vec::new();
    for planned in &plan.fn_scopes {
        let active_mutant_ids: Vec<MutantId> = planned
            .mutant_ids
            .iter()
            .copied()
            .filter(|id| !disabled_ids.contains(id))
            .collect();
        if active_mutant_ids.is_empty() {
            continue;
        }
        let (sig_start_byte, _) = map_orig_span_to_rewritten(planned.sig_span, edit_offsets);
        let (body_start_byte, body_end_byte) =
            map_orig_span_to_rewritten(planned.body_span, edit_offsets);
        let body_start_byte = body_start_byte.max(sig_start_byte);
        let body_end_byte = body_end_byte.max(body_start_byte);
        scopes.push(MutatedFnScope {
            sig_start_byte,
            body_start_byte,
            body_end_byte,
            active_mutant_ids,
        });
    }
    scopes
}

fn map_orig_span_to_rewritten(span: SourceSpan, edits: &[EditOffsetEntry]) -> (usize, usize) {
    let out_start = map_orig_start_offset(span.start, edits);
    let out_end = map_orig_end_offset(span.end, edits);
    (out_start, out_end.max(out_start))
}

fn map_orig_start_offset(pos: usize, edits: &[EditOffsetEntry]) -> usize {
    let mut orig_cursor = 0usize;
    let mut out_cursor = 0usize;
    for edit in edits {
        if pos < edit.orig_start {
            return out_cursor + (pos - orig_cursor);
        }
        if pos < edit.orig_end {
            return edit.out_start;
        }
        orig_cursor = edit.orig_end;
        out_cursor = edit.out_end;
    }
    out_cursor + pos.saturating_sub(orig_cursor)
}

fn map_orig_end_offset(pos: usize, edits: &[EditOffsetEntry]) -> usize {
    let mut orig_cursor = 0usize;
    let mut out_cursor = 0usize;
    for edit in edits {
        if pos < edit.orig_start || (pos == edit.orig_start && edit.orig_start == edit.orig_end) {
            return out_cursor + (pos - orig_cursor);
        }
        if pos <= edit.orig_end {
            return edit.out_end;
        }
        orig_cursor = edit.orig_end;
        out_cursor = edit.out_end;
    }
    out_cursor + pos.saturating_sub(orig_cursor)
}

fn render_node(
    source: &str,
    node: &PlannedNode,
    active_arms: &[PlannedArm],
    child_edits: &[(SourceSpan, RenderedSegment)],
    probed_mutant_ids: &mut BTreeSet<MutantId>,
) -> Result<RenderedSegment, RewriteError> {
    let site_id = active_arms[0].id.get();
    let strategy = node.operator.eval_strategy();
    let orig_op = node.operator.source_token();
    let active_ids: Vec<MutantId> = active_arms.iter().map(|arm| arm.id).collect();

    let mut out = String::new();
    let mut spans = Vec::new();
    if node.needs_parens {
        out.push('(');
    }

    match (&node.kind, strategy) {
        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::ValueBinary) => {
            render_value_binary(
                source,
                *lhs_span,
                *rhs_span,
                child_edits,
                site_id,
                active_arms,
                orig_op,
                &mut out,
                &mut spans,
            )?;
        }
        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::EqualityFlip) => {
            render_equality_flip(
                source,
                *lhs_span,
                *rhs_span,
                child_edits,
                site_id,
                active_arms,
                orig_op,
                &mut out,
                &mut spans,
            )?;
        }
        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::BorrowCompare) => {
            let probe = node.weak_mutation_probed
                && active_arms.iter().all(|arm| {
                    let op = arm
                        .replacement
                        .emitted_op
                        .as_deref()
                        .unwrap_or(arm.replacement.label.as_ref());
                    compare_op_code(op).is_some()
                });
            render_borrow_compare(
                source,
                *lhs_span,
                *rhs_span,
                child_edits,
                site_id,
                active_arms,
                orig_op,
                probe,
                &mut out,
                &mut spans,
            )?;
            if probe {
                probed_mutant_ids.extend(active_arms.iter().map(|arm| arm.id));
            }
        }
        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::CompoundAssign) => {
            render_compound_assign(
                source,
                *lhs_span,
                *rhs_span,
                child_edits,
                site_id,
                active_arms,
                orig_op,
                &mut out,
                &mut spans,
            )?;
        }
        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::ShortCircuitAnd) => {
            let probe = node.weak_mutation_probed
                && active_arms.len() == 1
                && active_arms[0]
                    .replacement
                    .emitted_op
                    .as_deref()
                    .unwrap_or(active_arms[0].replacement.label.as_ref())
                    == "||";
            render_short_circuit(
                source,
                *lhs_span,
                *rhs_span,
                child_edits,
                site_id,
                active_arms[0].id,
                "==",
                probe,
                true,
                &mut out,
                &mut spans,
            )?;
            if probe {
                probed_mutant_ids.insert(active_arms[0].id);
            }
        }
        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::ShortCircuitOr) => {
            let probe = node.weak_mutation_probed
                && active_arms.len() == 1
                && active_arms[0]
                    .replacement
                    .emitted_op
                    .as_deref()
                    .unwrap_or(active_arms[0].replacement.label.as_ref())
                    == "&&";
            render_short_circuit(
                source,
                *lhs_span,
                *rhs_span,
                child_edits,
                site_id,
                active_arms[0].id,
                "!=",
                probe,
                false,
                &mut out,
                &mut spans,
            )?;
            if probe {
                probed_mutant_ids.insert(active_arms[0].id);
            }
        }
        (PlannedNodeKind::Unary { operand_span }, OperandEvalStrategy::UnaryDelete) => {
            render_unary_delete(
                source,
                node.span,
                *operand_span,
                child_edits,
                site_id,
                active_arms[0].id,
                orig_op,
                &mut out,
                &mut spans,
            )?;
        }
        (PlannedNodeKind::BoolLit, OperandEvalStrategy::BoolLiteralFlip) => {
            render_bool_lit(site_id, active_arms, orig_op, &mut out, &mut spans);
        }
        (PlannedNodeKind::FnValuePrologue { .. }, OperandEvalStrategy::FnValuePrologue) => {
            render_fn_value_prologue(site_id, active_arms, &mut out, &mut spans);
            let wrapper_end = out.len();
            out.push(' ');
            spans.push(AttributionSpan {
                start_byte: 0,
                end_byte: wrapper_end,
                kind: MutantSpanKind::NodeWrapper(active_ids),
            });
            return Ok(RenderedSegment { text: out, spans });
        }
        (PlannedNodeKind::MatchArmInsert, OperandEvalStrategy::MatchArmDelete) => {
            render_match_arm_insert(active_arms[0].id, &mut out, &mut spans);
        }
        (PlannedNodeKind::MatchArmGuardBypass, OperandEvalStrategy::MatchArmDelete) => {
            render_match_arm_guard_bypass(
                source,
                node.span,
                child_edits,
                active_arms[0].id,
                &mut out,
                &mut spans,
            )?;
        }
        (PlannedNodeKind::MatchArmGuard, OperandEvalStrategy::MatchArmGuard) => {
            let probe = node.weak_mutation_probed
                && active_arms.iter().all(|arm| {
                    let lit = arm
                        .replacement
                        .emitted_op
                        .as_deref()
                        .unwrap_or(arm.replacement.label.as_ref());
                    matches!(lit, "true" | "false")
                });
            render_match_arm_guard(
                source,
                node.span,
                child_edits,
                site_id,
                active_arms,
                probe,
                &mut out,
                &mut spans,
            )?;
            if probe {
                probed_mutant_ids.extend(active_arms.iter().map(|arm| arm.id));
            }
        }
        (PlannedNodeKind::ConditionNegation, OperandEvalStrategy::ConditionNegation) => {
            render_condition_negation(
                source,
                node.span,
                child_edits,
                site_id,
                active_arms[0].id,
                &mut out,
                &mut spans,
            )?;
        }
        (
            PlannedNodeKind::MethodSwap {
                recv_span,
                arg_span,
                borrow_recv,
            },
            OperandEvalStrategy::MethodSwapBorrow | OperandEvalStrategy::MethodSwapValue,
        ) => {
            render_method_swap(
                source,
                node.span,
                *recv_span,
                *arg_span,
                *borrow_recv,
                child_edits,
                site_id,
                active_arms,
                orig_op,
                &mut out,
                &mut spans,
            )?;
        }
        _ => {
            return Err(RewriteError::InvalidSpan {
                detail: "mismatched planned node kind and operator strategy".to_owned(),
            });
        }
    }

    if node.needs_parens {
        out.push(')');
    }

    spans.push(AttributionSpan {
        start_byte: 0,
        end_byte: out.len(),
        kind: MutantSpanKind::NodeWrapper(active_ids),
    });

    Ok(RenderedSegment { text: out, spans })
}

#[allow(clippy::too_many_arguments)]
fn render_value_binary(
    source: &str,
    lhs_span: SourceSpan,
    rhs_span: SourceSpan,
    child_edits: &[(SourceSpan, RenderedSegment)],
    site_id: u32,
    active_arms: &[PlannedArm],
    orig_op: &str,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) -> Result<(), RewriteError> {
    let (lhs, gap_nl, rhs) = render_binary_parts(source, lhs_span, rhs_span, child_edits)?;
    let _ = write!(
        out,
        "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_l = "
    );
    push_rendered_segment(&lhs, out, spans);
    let _ = write!(
        out,
        ";{gap_nl} #[allow(unused_parens, unused_braces)] let __turtles_r = "
    );
    push_rendered_segment(&rhs, out, spans);
    out.push_str(
        "; #[allow(arithmetic_overflow, unconditional_panic)] match ::__turtles_runtime::active_mutant() { ",
    );
    emit_binary_arms(active_arms, "__turtles_l", orig_op, out, spans);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_equality_flip(
    source: &str,
    lhs_span: SourceSpan,
    rhs_span: SourceSpan,
    child_edits: &[(SourceSpan, RenderedSegment)],
    site_id: u32,
    active_arms: &[PlannedArm],
    orig_op: &str,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) -> Result<(), RewriteError> {
    let is_single_negation = matches!(
        (orig_op, active_arms),
        ("==", [arm]) if arm.replacement.emitted_op.as_deref() == Some("!=")
    ) || matches!(
        (orig_op, active_arms),
        ("!=", [arm]) if arm.replacement.emitted_op.as_deref() == Some("==")
    );
    if !is_single_negation {
        return render_borrow_compare(
            source,
            lhs_span,
            rhs_span,
            child_edits,
            site_id,
            active_arms,
            orig_op,
            false,
            out,
            spans,
        );
    }

    let (lhs, gap_nl, rhs) = render_binary_parts(source, lhs_span, rhs_span, child_edits)?;
    let arm = &active_arms[0];
    let _ = write!(
        out,
        "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_v: bool = ("
    );
    push_rendered_segment(&lhs, out, spans);
    let _ = write!(out, ") {orig_op}{gap_nl} (");
    push_rendered_segment(&rhs, out, spans);
    out.push_str("); match ::__turtles_runtime::active_mutant() { ");
    let arm_start = out.len();
    let _ = write!(out, "{} => !__turtles_v", arm.id.get());
    let arm_end = out.len();
    spans.push(AttributionSpan {
        start_byte: arm_start,
        end_byte: arm_end,
        kind: MutantSpanKind::Arm(arm.id),
    });
    out.push_str(", _ => __turtles_v } }");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_borrow_compare(
    source: &str,
    lhs_span: SourceSpan,
    rhs_span: SourceSpan,
    child_edits: &[(SourceSpan, RenderedSegment)],
    site_id: u32,
    active_arms: &[PlannedArm],
    orig_op: &str,
    probe: bool,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) -> Result<(), RewriteError> {
    let (lhs, gap_nl, rhs) = render_binary_parts(source, lhs_span, rhs_span, child_edits)?;
    let _ = write!(
        out,
        "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_l = &("
    );
    push_rendered_segment(&lhs, out, spans);
    let _ = write!(
        out,
        ");{gap_nl} #[allow(unused_parens, unused_braces)] let __turtles_r = &("
    );
    push_rendered_segment(&rhs, out, spans);
    out.push_str("); match ::__turtles_runtime::active_mutant() { ");
    if !probe {
        emit_binary_arms(active_arms, "__turtles_l", orig_op, out, spans);
        return Ok(());
    }

    for arm in active_arms {
        let op = arm
            .replacement
            .emitted_op
            .as_deref()
            .unwrap_or(arm.replacement.label.as_ref());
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

    out.push_str("_ => { if ::__turtles_runtime::should_probe_divergence() { let __turtles_guard = ::__turtles_runtime::DivergenceUnwindGuard::new([");
    for (idx, arm) in active_arms.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{}u32", arm.id.get());
    }
    let _ = write!(
        out,
        "]); let __turtles_orig: bool = __turtles_l {orig_op} __turtles_r; {{ #[allow(unused_imports, unused_parens)] use ::__turtles_runtime::{{FallbackCompareProbe as _, PrimitiveCompareProbe as _}}; let __turtles_p = ::__turtles_runtime::CompareProbe(__turtles_l, __turtles_r); "
    );
    for arm in active_arms {
        let op = arm
            .replacement
            .emitted_op
            .as_deref()
            .unwrap_or(arm.replacement.label.as_ref());
        let op_code = compare_op_code(op).unwrap_or(u8::MAX);
        let _ = write!(
            out,
            "#[allow(unused_parens)] (&&__turtles_p).probe_ord_arm({}u32, __turtles_orig, {op_code}u8); ",
            arm.id.get()
        );
    }
    let _ = write!(
        out,
        "}} __turtles_guard.disarm(); __turtles_orig }} else {{ __turtles_l {orig_op} __turtles_r }} }} }} }}"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_compound_assign(
    source: &str,
    lhs_span: SourceSpan,
    rhs_span: SourceSpan,
    child_edits: &[(SourceSpan, RenderedSegment)],
    site_id: u32,
    active_arms: &[PlannedArm],
    orig_op: &str,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) -> Result<(), RewriteError> {
    let (lhs, gap_nl, rhs) = render_binary_parts(source, lhs_span, rhs_span, child_edits)?;
    let _ = write!(
        out,
        "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_r = "
    );
    push_rendered_segment(&rhs, out, spans);
    let _ = write!(
        out,
        ";{gap_nl} #[allow(unused_parens, unused_braces)] let __turtles_l = &mut ("
    );
    push_rendered_segment(&lhs, out, spans);
    out.push_str(
        "); #[allow(arithmetic_overflow, unconditional_panic)] match ::__turtles_runtime::active_mutant() { ",
    );
    emit_binary_arms(active_arms, "*__turtles_l", orig_op, out, spans);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_short_circuit(
    source: &str,
    lhs_span: SourceSpan,
    rhs_span: SourceSpan,
    child_edits: &[(SourceSpan, RenderedSegment)],
    site_id: u32,
    arm_id: MutantId,
    cmp_op: &str,
    probe: bool,
    is_and: bool,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) -> Result<(), RewriteError> {
    let (lhs, gap_nl, rhs) = render_binary_parts(source, lhs_span, rhs_span, child_edits)?;
    let mut_id = arm_id.get();
    if !probe {
        let _ = write!(
            out,
            "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_l: bool = "
        );
        push_rendered_segment(&lhs, out, spans);
        let _ = write!(out, ";{gap_nl} #[allow(unused_parens, unused_braces)] ");
        let arm_start = out.len();
        let _ = write!(
            out,
            "if __turtles_l {cmp_op} (::__turtles_runtime::active_mutant() == {mut_id}) {{ __turtles_l }}"
        );
        let arm_end = out.len();
        spans.push(AttributionSpan {
            start_byte: arm_start,
            end_byte: arm_end,
            kind: MutantSpanKind::Arm(arm_id),
        });
        out.push_str(" else { ");
        push_rendered_segment(&rhs, out, spans);
        out.push_str(" } }");
        return Ok(());
    }

    let diverge_cond = if is_and {
        "!__turtles_r"
    } else {
        "__turtles_r"
    };
    let _ = write!(
        out,
        "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_l: bool = "
    );
    push_rendered_segment(&lhs, out, spans);
    let _ = write!(
        out,
        ";{gap_nl} let __turtles_active = ::__turtles_runtime::active_mutant(); let __turtles_probe = __turtles_active == 0 && ::__turtles_runtime::should_probe_divergence(); #[allow(unused_parens, unused_braces)] "
    );
    let arm_start = out.len();
    let _ = write!(
        out,
        "if __turtles_l {cmp_op} (__turtles_active == {mut_id}) {{ if __turtles_probe {{ ::__turtles_runtime::record_divergence({mut_id}u32); }} __turtles_l }}"
    );
    let arm_end = out.len();
    spans.push(AttributionSpan {
        start_byte: arm_start,
        end_byte: arm_end,
        kind: MutantSpanKind::Arm(arm_id),
    });
    let _ = write!(
        out,
        " else {{ let __turtles_guard = if __turtles_probe {{ ::core::option::Option::Some(::__turtles_runtime::DivergenceUnwindGuard::new([{mut_id}u32])) }} else {{ ::core::option::Option::None }}; #[allow(unused_parens, unused_braces)] let __turtles_r: bool = {{ "
    );
    push_rendered_segment(&rhs, out, spans);
    let _ = write!(
        out,
        " }}; if let ::core::option::Option::Some(__turtles_ug) = __turtles_guard {{ if {diverge_cond} {{ ::__turtles_runtime::record_divergence({mut_id}u32); }} __turtles_ug.disarm(); }} __turtles_r }} }}"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_unary_delete(
    source: &str,
    node_span: SourceSpan,
    operand_span: SourceSpan,
    child_edits: &[(SourceSpan, RenderedSegment)],
    site_id: u32,
    arm_id: MutantId,
    orig_op: &str,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) -> Result<(), RewriteError> {
    let mut operand_edits: Vec<(SourceSpan, RenderedSegment)> = child_edits.to_vec();
    operand_edits.sort_by_key(|(span, _)| (span.start, span.end));
    let operand = render_subslice(source, operand_span, &operand_edits)?;
    let gap_nl = "\n".repeat(count_newlines(&source[node_span.start..operand_span.start]));
    let mut_id = arm_id.get();
    let _ = write!(
        out,
        "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_v = {gap_nl}"
    );
    push_rendered_segment(&operand, out, spans);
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
    Ok(())
}

fn render_fn_value_prologue(
    site_id: u32,
    active_arms: &[PlannedArm],
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) {
    let _ = write!(
        out,
        "{{ ::__turtles_runtime::record_reach({site_id}); match ::__turtles_runtime::active_mutant() {{ "
    );
    for arm in active_arms {
        let expr = arm
            .replacement
            .emitted_op
            .as_deref()
            .unwrap_or(arm.replacement.label.as_ref());
        let arm_start = out.len();
        let _ = write!(out, "{} => return {expr}", arm.id.get());
        let arm_end = out.len();
        spans.push(AttributionSpan {
            start_byte: arm_start,
            end_byte: arm_end,
            kind: MutantSpanKind::Arm(arm.id),
        });
        out.push_str(", ");
    }
    out.push_str("_ => {} } }");
}

fn render_bool_lit(
    site_id: u32,
    active_arms: &[PlannedArm],
    orig_op: &str,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) {
    let _ = write!(
        out,
        "{{ ::__turtles_runtime::record_reach({site_id}); match ::__turtles_runtime::active_mutant() {{ "
    );
    for arm in active_arms {
        let lit = arm
            .replacement
            .emitted_op
            .as_deref()
            .unwrap_or(arm.replacement.label.as_ref());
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

fn render_match_arm_insert(arm_id: MutantId, out: &mut String, spans: &mut Vec<AttributionSpan>) {
    out.push(' ');
    let arm_start = out.len();
    let _ = write!(
        out,
        "if ::__turtles_runtime::record_and_is_not_active({})",
        arm_id.get()
    );
    let arm_end = out.len();
    spans.push(AttributionSpan {
        start_byte: arm_start,
        end_byte: arm_end,
        kind: MutantSpanKind::Arm(arm_id),
    });
    out.push(' ');
}

fn render_match_arm_guard_bypass(
    source: &str,
    node_span: SourceSpan,
    child_edits: &[(SourceSpan, RenderedSegment)],
    arm_id: MutantId,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) -> Result<(), RewriteError> {
    let mut sorted_child_edits: Vec<(SourceSpan, RenderedSegment)> = child_edits.to_vec();
    sorted_child_edits.sort_by_key(|(span, _)| (span.start, span.end));
    let inner_guard = render_subslice(source, node_span, &sorted_child_edits)?;
    out.push_str("{ ");
    let arm_start = out.len();
    let _ = write!(
        out,
        "::__turtles_runtime::record_and_is_not_active({})",
        arm_id.get()
    );
    let arm_end = out.len();
    spans.push(AttributionSpan {
        start_byte: arm_start,
        end_byte: arm_end,
        kind: MutantSpanKind::Arm(arm_id),
    });
    out.push_str(" && { #[allow(unused_parens, unused_braces)] let __turtles_g: bool = ");
    push_rendered_segment(&inner_guard, out, spans);
    out.push_str("; __turtles_g } }");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_match_arm_guard(
    source: &str,
    node_span: SourceSpan,
    child_edits: &[(SourceSpan, RenderedSegment)],
    site_id: u32,
    active_arms: &[PlannedArm],
    probe: bool,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) -> Result<(), RewriteError> {
    let mut sorted_child_edits: Vec<(SourceSpan, RenderedSegment)> = child_edits.to_vec();
    sorted_child_edits.sort_by_key(|(span, _)| (span.start, span.end));
    let inner_guard = render_subslice(source, node_span, &sorted_child_edits)?;
    let _ = write!(
        out,
        "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] match ::__turtles_runtime::active_mutant() {{ "
    );
    for arm in active_arms {
        let lit = arm
            .replacement
            .emitted_op
            .as_deref()
            .unwrap_or(arm.replacement.label.as_ref());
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
    if !probe {
        out.push_str("_ => ");
        push_rendered_segment(&inner_guard, out, spans);
        out.push_str(" } }");
        return Ok(());
    }

    out.push_str("_ => { let __turtles_guard = if ::__turtles_runtime::should_probe_divergence() { ::core::option::Option::Some(::__turtles_runtime::DivergenceUnwindGuard::new([");
    for (idx, arm) in active_arms.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{}u32", arm.id.get());
    }
    out.push_str("])) } else { ::core::option::Option::None }; #[allow(unused_parens, unused_braces)] let __turtles_g: bool = { ");
    push_rendered_segment(&inner_guard, out, spans);
    out.push_str(" }; if let ::core::option::Option::Some(__turtles_ug) = __turtles_guard { ");
    for arm in active_arms {
        let lit = arm
            .replacement
            .emitted_op
            .as_deref()
            .unwrap_or(arm.replacement.label.as_ref());
        let cond = if lit == "true" {
            "!__turtles_g"
        } else {
            "__turtles_g"
        };
        let _ = write!(
            out,
            "if {cond} {{ ::__turtles_runtime::record_divergence({}u32); }} ",
            arm.id.get()
        );
    }
    out.push_str("__turtles_ug.disarm(); } __turtles_g } } }");
    Ok(())
}

fn render_condition_negation(
    source: &str,
    node_span: SourceSpan,
    child_edits: &[(SourceSpan, RenderedSegment)],
    site_id: u32,
    arm_id: MutantId,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) -> Result<(), RewriteError> {
    let mut sorted_child_edits: Vec<(SourceSpan, RenderedSegment)> = child_edits.to_vec();
    sorted_child_edits.sort_by_key(|(span, _)| (span.start, span.end));
    let cond = render_subslice(source, node_span, &sorted_child_edits)?;
    let _ = write!(
        out,
        "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_c: bool = ("
    );
    push_rendered_segment(&cond, out, spans);
    out.push_str("); match ::__turtles_runtime::active_mutant() { ");
    let arm_start = out.len();
    let _ = write!(out, "{} => !__turtles_c", arm_id.get());
    let arm_end = out.len();
    spans.push(AttributionSpan {
        start_byte: arm_start,
        end_byte: arm_end,
        kind: MutantSpanKind::Arm(arm_id),
    });
    out.push_str(", _ => __turtles_c } }");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_method_swap(
    source: &str,
    node_span: SourceSpan,
    recv_span: SourceSpan,
    arg_span: Option<SourceSpan>,
    borrow_recv: bool,
    child_edits: &[(SourceSpan, RenderedSegment)],
    site_id: u32,
    active_arms: &[PlannedArm],
    orig_method: &str,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) -> Result<(), RewriteError> {
    let mut recv_edits: Vec<(SourceSpan, RenderedSegment)> = Vec::new();
    let mut arg_edits: Vec<(SourceSpan, RenderedSegment)> = Vec::new();
    for (span, seg) in child_edits {
        if span.start >= recv_span.start && span.end <= recv_span.end {
            recv_edits.push((*span, seg.clone()));
        } else if let Some(arg) = arg_span
            && span.start >= arg.start
            && span.end <= arg.end
        {
            arg_edits.push((*span, seg.clone()));
        }
    }
    recv_edits.sort_by_key(|(span, _)| (span.start, span.end));
    arg_edits.sort_by_key(|(span, _)| (span.start, span.end));

    let recv = render_subslice(source, recv_span, &recv_edits)?;
    let _ = write!(
        out,
        "{{ ::__turtles_runtime::record_reach({site_id}); #[allow(unused_parens, unused_braces)] let __turtles_recv = "
    );
    if borrow_recv {
        out.push_str("&(");
        push_rendered_segment(&recv, out, spans);
        out.push_str(");");
    } else {
        push_rendered_segment(&recv, out, spans);
        out.push(';');
    }

    let (call_args, tail_start) = if let Some(arg_span) = arg_span {
        let mid_nl = "\n".repeat(count_newlines(&source[recv_span.end..arg_span.start]));
        let arg = render_subslice(source, arg_span, &arg_edits)?;
        let _ = write!(
            out,
            "{mid_nl} #[allow(unused_parens, unused_braces)] let __turtles_a0 = "
        );
        push_rendered_segment(&arg, out, spans);
        out.push(';');
        ("__turtles_a0", arg_span.end)
    } else {
        ("", recv_span.end)
    };

    let tail_nl = "\n".repeat(count_newlines(&source[tail_start..node_span.end]));
    out.push_str(" match ::__turtles_runtime::active_mutant() { ");
    for arm in active_arms {
        let rep_method = arm
            .replacement
            .emitted_op
            .as_deref()
            .unwrap_or(arm.replacement.label.as_ref());
        let arm_start = out.len();
        let _ = write!(
            out,
            "{} => __turtles_recv.{rep_method}({call_args})",
            arm.id.get()
        );
        let arm_end = out.len();
        spans.push(AttributionSpan {
            start_byte: arm_start,
            end_byte: arm_end,
            kind: MutantSpanKind::Arm(arm.id),
        });
        out.push_str(", ");
    }
    let _ = write!(
        out,
        "_ => __turtles_recv.{orig_method}({call_args}) }}{tail_nl} }}"
    );
    Ok(())
}

fn emit_binary_arms(
    active_arms: &[PlannedArm],
    lhs_expr: &str,
    orig_op: &str,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) {
    for arm in active_arms {
        let op = arm
            .replacement
            .emitted_op
            .as_deref()
            .unwrap_or(arm.replacement.label.as_ref());
        let arm_start = out.len();
        let _ = write!(out, "{} => {lhs_expr} {op} __turtles_r", arm.id.get());
        let arm_end = out.len();
        spans.push(AttributionSpan {
            start_byte: arm_start,
            end_byte: arm_end,
            kind: MutantSpanKind::Arm(arm.id),
        });
        out.push_str(", ");
    }
    let _ = write!(out, "_ => {lhs_expr} {orig_op} __turtles_r }} }}");
}

fn push_rendered_segment(
    seg: &RenderedSegment,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) {
    let offset = out.len();
    out.push_str(&seg.text);
    spans.extend(shift_spans(&seg.spans, offset));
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
    lhs_edits.sort_by_key(|(span, _)| (span.start, span.end));
    rhs_edits.sort_by_key(|(span, _)| (span.start, span.end));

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
        push_rendered_segment(replacement, &mut out, &mut spans);
        pos = span.end;
    }
    out.push_str(&source[pos..target_span.end]);
    Ok(RenderedSegment { text: out, spans })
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

const STAGE2_CONST_FN_INNER_ALLOW: &str =
    "#![allow(arithmetic_overflow, unconditional_panic, unused_parens, unused_braces)] ";

pub(super) fn render_single_mutant_const_safe(
    source: &SourceFile,
    plan: &RewritePlan,
    mutant_id: MutantId,
) -> Result<String, RewriteError> {
    let text = source.text();
    let Some((target_node, target_arm)) = plan.nodes.iter().find_map(|node| {
        node.arms
            .iter()
            .find(|arm| arm.id == mutant_id)
            .map(|arm| (node, arm))
    }) else {
        return Err(RewriteError::InvalidSpan {
            detail: format!("mutant id {} not found in rewrite plan", mutant_id.get()),
        });
    };

    let Some(enclosing_const_fn) = plan
        .const_fns
        .iter()
        .rev()
        .find(|cf| cf.mutant_ids.contains(&mutant_id))
    else {
        return Err(RewriteError::InvalidSpan {
            detail: format!(
                "mutant id {} is not enclosed by a planned const fn",
                mutant_id.get()
            ),
        });
    };

    let body_open_brace = match target_node.kind {
        PlannedNodeKind::FnValuePrologue { body_span, .. } => {
            if text.as_bytes().get(body_span.start) == Some(&b'{') {
                body_span.start
            } else {
                return Err(RewriteError::InvalidSpan {
                    detail: format!(
                        "const fn body opening brace missing for mutant id {}",
                        mutant_id.get()
                    ),
                });
            }
        }
        _ => find_const_fn_body_open_brace(text, enclosing_const_fn.sig_span.end).ok_or_else(
            || RewriteError::InvalidSpan {
                detail: format!(
                    "failed to locate const fn body opening brace for mutant id {}",
                    mutant_id.get()
                ),
            },
        )?,
    };

    let attr_insert_offset = body_open_brace + 1;
    if target_node.span.start < attr_insert_offset || target_node.span.end > text.len() {
        return Err(RewriteError::InvalidSpan {
            detail: format!(
                "mutant id {} span lies outside enclosing const fn body",
                mutant_id.get()
            ),
        });
    }

    let node_replacement = render_single_mutant_node_const_safe(text, target_node, target_arm)?;
    let edits = if target_node.span.start == attr_insert_offset {
        vec![TextEdit {
            span: target_node.span,
            replacement: format!("{STAGE2_CONST_FN_INNER_ALLOW}{node_replacement}"),
        }]
    } else {
        vec![
            TextEdit {
                span: SourceSpan {
                    start: attr_insert_offset,
                    end: attr_insert_offset,
                },
                replacement: STAGE2_CONST_FN_INNER_ALLOW.to_owned(),
            },
            TextEdit {
                span: target_node.span,
                replacement: node_replacement,
            },
        ]
    };

    splice_line_preserving(text, &edits)
}

fn find_const_fn_body_open_brace(text: &str, after_sig: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut idx = after_sig;
    while idx < len {
        let rest = text.get(idx..)?;
        if let Some(ch) = rest.chars().next()
            && ch.is_whitespace()
        {
            idx += ch.len_utf8();
            continue;
        }
        if bytes[idx] == b'/' && idx + 1 < len && bytes[idx + 1] == b'/' {
            idx += 2;
            while idx < len && bytes[idx] != b'\n' {
                idx += 1;
            }
            continue;
        }
        if bytes[idx] == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
            idx += 2;
            let mut depth = 1usize;
            while idx < len && depth > 0 {
                if bytes[idx] == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
                    depth += 1;
                    idx += 2;
                } else if bytes[idx] == b'*' && idx + 1 < len && bytes[idx + 1] == b'/' {
                    depth -= 1;
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            continue;
        }
        return (bytes[idx] == b'{').then_some(idx);
    }
    None
}

fn render_single_mutant_node_const_safe(
    source: &str,
    node: &PlannedNode,
    arm: &PlannedArm,
) -> Result<String, RewriteError> {
    let strategy = node.operator.eval_strategy();
    let rep = arm
        .replacement
        .emitted_op
        .as_deref()
        .unwrap_or(arm.replacement.label.as_ref());

    match (&node.kind, strategy) {
        (
            PlannedNodeKind::Binary { lhs_span, rhs_span },
            OperandEvalStrategy::ValueBinary
            | OperandEvalStrategy::EqualityFlip
            | OperandEvalStrategy::BorrowCompare
            | OperandEvalStrategy::ShortCircuitAnd
            | OperandEvalStrategy::ShortCircuitOr,
        ) => {
            let lhs = slice_span(source, *lhs_span)?;
            let rhs = slice_span(source, *rhs_span)?;
            let gap_nl = "\n".repeat(count_newlines(slice_span(
                source,
                SourceSpan {
                    start: lhs_span.end,
                    end: rhs_span.start,
                },
            )?));
            Ok(format!("(({lhs}) {rep}{gap_nl} ({rhs}))"))
        }
        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::CompoundAssign) => {
            let lhs = slice_span(source, *lhs_span)?;
            let rhs = slice_span(source, *rhs_span)?;
            let gap_nl = "\n".repeat(count_newlines(slice_span(
                source,
                SourceSpan {
                    start: lhs_span.end,
                    end: rhs_span.start,
                },
            )?));
            Ok(format!("({lhs} {rep}{gap_nl} ({rhs}))"))
        }
        (PlannedNodeKind::Unary { operand_span }, OperandEvalStrategy::UnaryDelete) => {
            let operand = slice_span(source, *operand_span)?;
            let gap_nl = "\n".repeat(count_newlines(slice_span(
                source,
                SourceSpan {
                    start: node.span.start,
                    end: operand_span.start,
                },
            )?));
            Ok(format!("({gap_nl}{operand})"))
        }
        (PlannedNodeKind::BoolLit, OperandEvalStrategy::BoolLiteralFlip) => Ok(rep.to_owned()),
        (PlannedNodeKind::FnValuePrologue { .. }, OperandEvalStrategy::FnValuePrologue) => {
            Ok(format!("if true {{ return {rep}; }} "))
        }
        (PlannedNodeKind::MatchArmInsert, OperandEvalStrategy::MatchArmDelete) => {
            Ok(" if false ".to_owned())
        }
        (PlannedNodeKind::MatchArmGuardBypass, OperandEvalStrategy::MatchArmDelete) => {
            let guard = slice_span(source, node.span)?;
            Ok(format!("(false && ({guard}))"))
        }
        (PlannedNodeKind::MatchArmGuard, OperandEvalStrategy::MatchArmGuard) => {
            let guard = slice_span(source, node.span)?;
            match rep {
                "true" => Ok(format!("(true || ({guard}))")),
                "false" => Ok(format!("(false && ({guard}))")),
                other => Ok(other.to_owned()),
            }
        }
        (PlannedNodeKind::ConditionNegation, OperandEvalStrategy::ConditionNegation) => {
            let cond = slice_span(source, node.span)?;
            Ok(format!("!({cond})"))
        }
        (
            PlannedNodeKind::MethodSwap {
                recv_span,
                arg_span,
                ..
            },
            OperandEvalStrategy::MethodSwapBorrow | OperandEvalStrategy::MethodSwapValue,
        ) => {
            let recv = slice_span(source, *recv_span)?;
            if let Some(arg_span) = arg_span {
                let mid_nl = "\n".repeat(count_newlines(slice_span(
                    source,
                    SourceSpan {
                        start: recv_span.end,
                        end: arg_span.start,
                    },
                )?));
                let arg = slice_span(source, *arg_span)?;
                let tail_nl = "\n".repeat(count_newlines(slice_span(
                    source,
                    SourceSpan {
                        start: arg_span.end,
                        end: node.span.end,
                    },
                )?));
                Ok(format!("(({recv}).{rep}({mid_nl}{arg}){tail_nl})"))
            } else {
                let tail_nl = "\n".repeat(count_newlines(slice_span(
                    source,
                    SourceSpan {
                        start: recv_span.end,
                        end: node.span.end,
                    },
                )?));
                Ok(format!("(({recv}).{rep}(){tail_nl})"))
            }
        }
        _ => Err(RewriteError::InvalidSpan {
            detail: "mismatched planned node kind and operator strategy".to_owned(),
        }),
    }
}

fn slice_span(source: &str, span: SourceSpan) -> Result<&str, RewriteError> {
    source
        .get(span.start..span.end)
        .ok_or_else(|| RewriteError::InvalidSpan {
            detail: format!(
                "source span {}..{} is out of bounds for length {}",
                span.start,
                span.end,
                source.len()
            ),
        })
}

fn count_newlines(text: &str) -> usize {
    text.bytes().filter(|&b| b == b'\n').count()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;
    use turtles_model::{AttributionSpan, MutantId, MutantSpanKind, WorkspaceRelPath};

    use super::super::{
        RewriteConfig, plan_file_mutations, rewrite_file, rewrite_file_with_disabled,
    };
    use crate::SourceFile;
    use crate::operators::OperatorKind;

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    fn src(code: &str) -> SourceFile {
        SourceFile::from_text(rel("src/lib.rs"), code.to_owned()).unwrap()
    }

    fn build_proptest_source(
        pre_lines: usize,
        gap_lines: usize,
        post_lines: usize,
        op_idx: usize,
        use_neg: bool,
        use_bool_flip: bool,
    ) -> String {
        let bin_ops = ["+", "-", "*", "/", "%", "==", "!=", "<", "&&", "||"];
        let op = bin_ops[op_idx];
        let gap = "\n".repeat(gap_lines);

        let mut code = String::new();
        for i in 0..pre_lines {
            code.push_str(&format!("// pre {i}\n"));
        }
        code.push_str("pub fn prop_fn(a: i32, b: i32, p: bool, q: bool) -> i32 {\n");
        code.push_str("    let sentinel_before = line!();\n");
        let expr = if matches!(op, "&&" | "||") {
            let rhs = if use_bool_flip { "true" } else { "q" };
            format!("if p\n{gap} {op}\n{gap} {rhs} {{ 1 }} else {{ 0 }}")
        } else if matches!(op, "==" | "!=" | "<") {
            format!("if a\n{gap} {op}\n{gap} b {{ 1 }} else {{ 0 }}")
        } else if use_neg {
            format!("-(a\n{gap} {op}\n{gap} b)")
        } else {
            format!("a\n{gap} {op}\n{gap} b")
        };
        code.push_str(&format!("    let val = {expr};\n"));
        code.push_str("    let sentinel_after = line!();\n");
        code.push_str("    val + (sentinel_before as i32) + (sentinel_after as i32)\n");
        code.push_str("}\n");
        for i in 0..post_lines {
            code.push_str(&format!("// post {i}\n"));
        }
        code
    }

    fn check_attribution_spans(
        rewritten: &str,
        spans: &[AttributionSpan],
        disabled: &BTreeSet<MutantId>,
    ) -> (BTreeSet<MutantId>, usize) {
        let mut arm_ids = BTreeSet::new();
        let mut wrapper_count = 0usize;
        for span in spans {
            let slice = &rewritten[span.start_byte..span.end_byte];
            match &span.kind {
                MutantSpanKind::Arm(id) => {
                    assert!(!disabled.contains(id));
                    arm_ids.insert(*id);
                    assert!(
                        slice.contains(&id.get().to_string()),
                        "arm slice {slice:?} must contain mutant id {}",
                        id.get()
                    );
                }
                MutantSpanKind::NodeWrapper(ids) => {
                    wrapper_count += 1;
                    assert!(!ids.is_empty());
                    assert!(ids.iter().all(|id| !disabled.contains(id)));
                    let is_bare_wrapper = slice.starts_with("{ ::__turtles_runtime::record_reach(")
                        && slice.ends_with('}');
                    let is_paren_wrapper = slice
                        .starts_with("({ ::__turtles_runtime::record_reach(")
                        && slice.ends_with("})");
                    assert!(
                        is_bare_wrapper || is_paren_wrapper,
                        "wrapper slice must cover exact switch block, got {slice:?}"
                    );
                }
            }
        }
        (arm_ids, wrapper_count)
    }

    #[test]
    fn selective_pruning_omits_disabled_arms_and_full_pruning_is_byte_identical() {
        let code = "pub fn calc(a: i32, b: i32, c: i32) -> i32 {\n    (a + b) * c\n}\n";
        let source = src(code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let plan = plan_file_mutations(&source, &cfg, &mut next_id).unwrap();
        assert_eq!(plan.site_count(), 7);

        // Disable all arms of outer `*`, keeping inner `+` and `FnValue` enabled.
        let outer_ids: BTreeSet<MutantId> = plan
            .sites()
            .iter()
            .filter(|s| s.operator == OperatorKind::Mul)
            .map(|s| s.id)
            .collect();
        let partial = rewrite_file_with_disabled(&source, &plan, &outer_ids).unwrap();
        assert_eq!(partial.active_sites.len(), 5);
        assert!(
            partial
                .active_sites
                .iter()
                .all(|s| { matches!(s.operator, OperatorKind::Add | OperatorKind::FnValue) })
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
            let code = build_proptest_source(
                pre_lines,
                gap_lines,
                post_lines,
                op_idx,
                use_neg,
                use_bool_flip,
            );
            let source = SourceFile::from_text(rel("src/prop.rs"), code.clone()).unwrap();
            let cfg = RewriteConfig::new("prop_pkg");
            let mut next_id = 1;
            let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

            prop_assert_eq!(
                out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
                code.bytes().filter(|&b| b == b'\n').count()
            );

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

            prop_assert!(syn::parse_file(&out.rewritten_source).is_ok());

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
    let eq = sum == y;
    x += y;
    let sc = (a && b) || !a;
    cmp && (eq || sc || true)
}
"#;
        let source = src(code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();
        assert!(!out.attribution_spans.is_empty());

        let (arm_ids, wrapper_count) = check_attribution_spans(
            &out.rewritten_source,
            &out.attribution_spans,
            &BTreeSet::new(),
        );
        let expected_ids: BTreeSet<MutantId> = out.active_sites.iter().map(|s| s.id).collect();
        assert_eq!(arm_ids, expected_ids);
        assert!(wrapper_count >= 7);

        let disabled: BTreeSet<MutantId> = [out.active_sites[0].id].into_iter().collect();
        let partial = rewrite_file_with_disabled(&source, &out.plan, &disabled).unwrap();
        let _ = check_attribution_spans(
            &partial.rewritten_source,
            &partial.attribution_spans,
            &disabled,
        );
    }

    #[test]
    fn match_arm_and_guard_selective_pruning_multiline_lines_and_attribution_spans() {
        let code = r#"pub fn route(x: i32, flag: bool) -> i32 {
    match x {
        1 => 10,
        n if n > 0
            && flag => n + 1,
        _ => 0,
    }
}
"#;
        let source = src(code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let plan = plan_file_mutations(&source, &cfg, &mut next_id).unwrap();
        let full = rewrite_file_with_disabled(&source, &plan, &BTreeSet::new()).unwrap();

        // Exact line count preservation even across multi-line guarded arm.
        assert_eq!(
            full.rewritten_source
                .bytes()
                .filter(|&b| b == b'\n')
                .count(),
            code.bytes().filter(|&b| b == b'\n').count()
        );
        syn::parse_file(&full.rewritten_source).expect("full match rewrite parses");

        let match_arm_ids: BTreeSet<MutantId> = plan
            .sites()
            .iter()
            .filter(|s| s.operator == OperatorKind::MatchArm)
            .map(|s| s.id)
            .collect();
        let match_guard_ids: BTreeSet<MutantId> = plan
            .sites()
            .iter()
            .filter(|s| s.operator == OperatorKind::MatchArmGuard)
            .map(|s| s.id)
            .collect();
        let inner_guard_ids: BTreeSet<MutantId> = plan
            .sites()
            .iter()
            .filter(|s| matches!(s.operator, OperatorKind::Gt | OperatorKind::And))
            .map(|s| s.id)
            .collect();
        assert_eq!(match_arm_ids.len(), 2);
        assert_eq!(match_guard_ids.len(), 2);
        assert_eq!(inner_guard_ids.len(), 4);

        // Verify AttributionSpan slices align with emitted arms and wrappers for all 3 match node kinds.
        let mut arm_ids = BTreeSet::new();
        for span in &full.attribution_spans {
            let slice = &full.rewritten_source[span.start_byte..span.end_byte];
            match &span.kind {
                MutantSpanKind::Arm(id) => {
                    arm_ids.insert(*id);
                    assert!(
                        slice.contains(&id.get().to_string()),
                        "arm slice {slice:?} must contain id {}",
                        id.get()
                    );
                    if match_arm_ids.contains(id) {
                        assert!(
                            slice.contains("record_and_is_not_active("),
                            "MatchArm arm slice must cover record_and_is_not_active, got {slice:?}"
                        );
                    }
                }
                MutantSpanKind::NodeWrapper(ids) => {
                    assert!(!ids.is_empty());
                    if ids.iter().all(|id| match_arm_ids.contains(id)) {
                        assert!(
                            slice.contains("record_and_is_not_active("),
                            "MatchArm NodeWrapper must cover bypass guard, got {slice:?}"
                        );
                    }
                }
            }
        }
        let expected_ids: BTreeSet<MutantId> = full.active_sites.iter().map(|s| s.id).collect();
        assert_eq!(arm_ids, expected_ids);

        // 1. Prune only MatchArm -> MatchArmGuard and inner guard ops remain active and parse cleanly.
        let no_arm = rewrite_file_with_disabled(&source, &plan, &match_arm_ids).unwrap();
        assert!(!no_arm.rewritten_source.contains("record_and_is_not_active"));
        assert!(
            no_arm
                .active_sites
                .iter()
                .any(|s| s.operator == OperatorKind::MatchArmGuard)
        );
        assert!(
            no_arm
                .active_sites
                .iter()
                .any(|s| s.operator == OperatorKind::Gt)
        );
        assert_eq!(
            no_arm
                .rewritten_source
                .bytes()
                .filter(|&b| b == b'\n')
                .count(),
            code.bytes().filter(|&b| b == b'\n').count()
        );
        syn::parse_file(&no_arm.rewritten_source).expect("pruned MatchArm parses");

        // 2. Prune only MatchArmGuard -> MatchArm bypass and inner guard ops remain active and parse cleanly.
        let no_guard = rewrite_file_with_disabled(&source, &plan, &match_guard_ids).unwrap();
        assert!(
            no_guard
                .rewritten_source
                .contains("record_and_is_not_active")
        );
        assert!(
            no_guard
                .active_sites
                .iter()
                .any(|s| s.operator == OperatorKind::MatchArm)
        );
        assert!(
            no_guard
                .active_sites
                .iter()
                .any(|s| s.operator == OperatorKind::Gt)
        );
        assert!(
            !no_guard
                .active_sites
                .iter()
                .any(|s| s.operator == OperatorKind::MatchArmGuard)
        );
        syn::parse_file(&no_guard.rewritten_source).expect("pruned MatchArmGuard parses");

        // 3. Prune only inner guard operators -> MatchArm and MatchArmGuard remain active.
        let no_inner = rewrite_file_with_disabled(&source, &plan, &inner_guard_ids).unwrap();
        assert!(
            no_inner
                .active_sites
                .iter()
                .any(|s| s.operator == OperatorKind::MatchArm)
        );
        assert!(
            no_inner
                .active_sites
                .iter()
                .any(|s| s.operator == OperatorKind::MatchArmGuard)
        );
        assert!(
            !no_inner
                .active_sites
                .iter()
                .any(|s| matches!(s.operator, OperatorKind::Gt | OperatorKind::And))
        );
        syn::parse_file(&no_inner.rewritten_source).expect("pruned inner guard ops parse");

        // 4. Full pruning restores original source byte-for-byte with zero edits and zero spans.
        let all_ids: BTreeSet<MutantId> = plan.sites().iter().map(|s| s.id).collect();
        let pruned = rewrite_file_with_disabled(&source, &plan, &all_ids).unwrap();
        assert_eq!(pruned.rewritten_source, code);
        assert!(pruned.edits.is_empty());
        assert!(pruned.attribution_spans.is_empty());
    }

    #[test]
    fn condition_negation_and_multiline_method_swap_preserve_lines_spans_and_pruning() {
        let code = r#"pub fn compute(a: u32, b: u32, opt: Option<String>, flag: bool) -> u32 {
    let sentinel_start = line!();
    let v = a
        .wrapping_add(
            b + (line!() as u32)
        )
        .saturating_sub(
            line!() as u32
        );
    if flag && opt.is_some() {
        v + sentinel_start
    } else {
        0
    }
}
"#;
        let source = src(code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let plan = plan_file_mutations(&source, &cfg, &mut next_id).unwrap();
        let full = rewrite_file_with_disabled(&source, &plan, &BTreeSet::new()).unwrap();

        // Exact line count and exact `line!()` positions for chained multiline method swaps.
        assert_eq!(
            full.rewritten_source
                .bytes()
                .filter(|&b| b == b'\n')
                .count(),
            code.bytes().filter(|&b| b == b'\n').count()
        );
        for needle in ["sentinel_start = line!()", "line!() as u32"] {
            let orig_lines: Vec<usize> = code
                .lines()
                .enumerate()
                .filter(|(_, l)| l.contains(needle))
                .map(|(i, _)| i)
                .collect();
            let out_lines: Vec<usize> = full
                .rewritten_source
                .lines()
                .enumerate()
                .filter(|(_, l)| l.contains(needle))
                .map(|(i, _)| i)
                .collect();
            assert_eq!(out_lines, orig_lines, "line mismatch for {needle:?}");
        }
        syn::parse_file(&full.rewritten_source).expect("rewritten cond/method source parses");

        let (arm_ids, wrapper_count) = check_attribution_spans(
            &full.rewritten_source,
            &full.attribution_spans,
            &BTreeSet::new(),
        );
        let expected_ids: BTreeSet<MutantId> = full.active_sites.iter().map(|s| s.id).collect();
        assert_eq!(arm_ids, expected_ids);
        assert!(wrapper_count >= 5);

        // Selectively disable ConditionNegation and MethodSwap while retaining inner operators.
        let disabled: BTreeSet<MutantId> = plan
            .sites()
            .iter()
            .filter(|s| {
                matches!(
                    s.operator,
                    OperatorKind::ConditionNegation
                        | OperatorKind::WrappingAdd
                        | OperatorKind::SaturatingSub
                        | OperatorKind::IsSome
                )
            })
            .map(|s| s.id)
            .collect();
        assert_eq!(disabled.len(), 4);
        let partial = rewrite_file_with_disabled(&source, &plan, &disabled).unwrap();
        assert!(
            partial
                .active_sites
                .iter()
                .all(|s| !disabled.contains(&s.id))
        );
        assert!(partial.rewritten_source.contains(".wrapping_add("));
        assert!(partial.rewritten_source.contains(".saturating_sub("));
        assert!(partial.rewritten_source.contains("opt.is_some()"));
        syn::parse_file(&partial.rewritten_source).expect("pruned cond/method source parses");

        let all_ids: BTreeSet<MutantId> = plan.sites().iter().map(|s| s.id).collect();
        let pruned = rewrite_file_with_disabled(&source, &plan, &all_ids).unwrap();
        assert_eq!(pruned.rewritten_source, code);
        assert!(pruned.edits.is_empty());
    }

    #[test]
    fn fn_value_prologue_contexts_track_exact_rewritten_offsets_across_resplicing() {
        let code = r#"pub struct Custom;

pub fn first(a: i32, b: i32) -> Option<Custom> {
    let _ = a + b;
    None
}

pub fn second(x: i32) -> Custom {
    let _ = x * 2;
    Custom
}
"#;
        let source = src(code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let plan = plan_file_mutations(&source, &cfg, &mut next_id).unwrap();
        let initial = rewrite_file_with_disabled(&source, &plan, &BTreeSet::new()).unwrap();

        assert_eq!(initial.fn_value_contexts.len(), 2);

        let ctx0 = &initial.fn_value_contexts[0];
        assert_eq!(
            &initial.rewritten_source[ctx0.sig_start_byte..ctx0.sig_end_byte],
            "fn first(a: i32, b: i32) -> Option<Custom>"
        );
        let body0 = &initial.rewritten_source[ctx0.body_start_byte..ctx0.body_end_byte];
        assert!(body0.starts_with('{') && body0.ends_with('}'));
        let prol0 = &initial.rewritten_source[ctx0.prologue_start_byte..ctx0.prologue_end_byte];
        assert!(prol0.starts_with("{ ::__turtles_runtime::record_reach(") && prol0.ends_with('}'));
        assert!(ctx0.prologue_start_byte > ctx0.body_start_byte);
        assert!(ctx0.prologue_end_byte < ctx0.body_end_byte);
        // `first` has two statements, so both `Option::None` and `Option::Some(Default::default())`
        // are emitted; only the `Some(Default::default())` arm is listed in `default_fallback_ids`.
        assert_eq!(ctx0.all_prologue_ids.len(), 2);
        assert_eq!(ctx0.default_fallback_ids.len(), 1);
        assert!(
            ctx0.all_prologue_ids
                .contains(&ctx0.default_fallback_ids[0])
        );

        let ctx1 = &initial.fn_value_contexts[1];
        assert_eq!(
            &initial.rewritten_source[ctx1.sig_start_byte..ctx1.sig_end_byte],
            "fn second(x: i32) -> Custom"
        );
        let body1 = &initial.rewritten_source[ctx1.body_start_byte..ctx1.body_end_byte];
        assert!(body1.starts_with('{') && body1.ends_with('}'));
        let prol1 = &initial.rewritten_source[ctx1.prologue_start_byte..ctx1.prologue_end_byte];
        assert!(prol1.contains("::core::default::Default::default()"));
        assert_eq!(ctx1.default_fallback_ids.len(), 1);

        // Selectively disable ONLY `first`'s Default fallback arm: `first` keeps `Option::None`
        // with empty `default_fallback_ids`, and `second`'s offsets shift cleanly.
        let disabled_default: BTreeSet<MutantId> =
            ctx0.default_fallback_ids.iter().copied().collect();
        let partial = rewrite_file_with_disabled(&source, &plan, &disabled_default).unwrap();
        assert_eq!(partial.fn_value_contexts.len(), 2);
        assert_eq!(partial.fn_value_contexts[0].all_prologue_ids.len(), 1);
        assert!(partial.fn_value_contexts[0].default_fallback_ids.is_empty());

        // Disable all of `first`'s FnValue arms: `first` disappears from contexts,
        // and `second`'s sig/body/prologue offsets shift accurately.
        let disabled_first: BTreeSet<MutantId> = ctx0.all_prologue_ids.iter().copied().collect();
        let respliced = rewrite_file_with_disabled(&source, &plan, &disabled_first).unwrap();
        assert_eq!(respliced.fn_value_contexts.len(), 1);
        let shifted = &respliced.fn_value_contexts[0];
        assert_eq!(
            &respliced.rewritten_source[shifted.sig_start_byte..shifted.sig_end_byte],
            "fn second(x: i32) -> Custom"
        );
        let shifted_body =
            &respliced.rewritten_source[shifted.body_start_byte..shifted.body_end_byte];
        assert!(shifted_body.starts_with('{') && shifted_body.ends_with('}'));
        let shifted_prol =
            &respliced.rewritten_source[shifted.prologue_start_byte..shifted.prologue_end_byte];
        assert!(
            shifted_prol.starts_with("{ ::__turtles_runtime::record_reach(")
                && shifted_prol.ends_with('}')
        );
        assert!(shifted.sig_start_byte < ctx1.sig_start_byte);

        // Disabling all mutants leaves zero fn_value_contexts.
        let all_ids: BTreeSet<MutantId> = plan.sites().iter().map(|s| s.id).collect();
        let none_left = rewrite_file_with_disabled(&source, &plan, &all_ids).unwrap();
        assert!(none_left.fn_value_contexts.is_empty());
    }

    #[test]
    fn render_single_mutant_const_safe_covers_all_node_kinds_preserves_lines_and_keeps_const() {
        let code = r#"pub const fn all_const_ops(mut x: i32, y: i32, flag: bool, opt: Option<i32>) -> i32 {
    let sentinel_start = line!();
    let a = x + y;
    let b = a == y;
    let c = a < y;
    let d = flag && b;
    let e = d || !flag;
    x += y;
    let neg = -x;
    let lit = if e && true { 1 } else { 0 };
    let wrapped = (a as u32)
        .wrapping_add(
            y as u32
        );
    let opt_flag = opt.is_some();
    let matched = match x {
        1 => 10,
        n if n > 0 && opt_flag => n,
        _ => 0,
    };
    let sentinel_end = line!();
    if c {
        neg + lit + (wrapped as i32) + matched + (sentinel_start as i32) + (sentinel_end as i32)
    } else {
        0
    }
}
"#;
        let source = src(code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let plan = plan_file_mutations(&source, &cfg, &mut next_id).unwrap();
        assert!(!plan.sites().is_empty());

        let orig_newlines = code.bytes().filter(|&b| b == b'\n').count();
        let orig_start_line = code
            .lines()
            .position(|l| l.contains("sentinel_start = line!()"))
            .unwrap();
        let orig_end_line = code
            .lines()
            .position(|l| l.contains("sentinel_end = line!()"))
            .unwrap();

        let mut saw_fn_value = false;
        let mut saw_binary = false;
        let mut saw_compound = false;
        let mut saw_unary = false;
        let mut saw_bool_lit = false;
        let mut saw_match_arm = false;
        let mut saw_match_guard = false;
        let mut saw_cond_neg = false;
        let mut saw_method_swap_arg = false;
        let mut saw_method_swap_noarg = false;

        for site in plan.sites() {
            let rendered = super::render_single_mutant_const_safe(&source, &plan, site.id).unwrap();
            assert!(
                rendered.contains("pub const fn all_const_ops"),
                "const keyword must stay intact for {:?}",
                site.operator
            );
            assert!(
                !rendered.contains("__turtles_runtime"),
                "Stage-2 single-mutant source must never reference __turtles_runtime"
            );
            assert!(
                !rendered.contains("#[allow("),
                "Stage-2 single-mutant source must never emit expression-position #[allow(...)]"
            );
            assert_eq!(
                rendered
                    .matches(super::STAGE2_CONST_FN_INNER_ALLOW.trim_end())
                    .count(),
                1,
                "exactly one block-level inner #![allow(...)] expected for {:?}",
                site.operator
            );
            assert_eq!(
                rendered.bytes().filter(|&b| b == b'\n').count(),
                orig_newlines,
                "line count must remain exact for {:?}",
                site.operator
            );
            assert_eq!(
                rendered
                    .lines()
                    .position(|l| l.contains("sentinel_start = line!()"))
                    .unwrap(),
                orig_start_line
            );
            assert_eq!(
                rendered
                    .lines()
                    .position(|l| l.contains("sentinel_end = line!()"))
                    .unwrap(),
                orig_end_line
            );
            syn::parse_file(&rendered).unwrap_or_else(|err| {
                panic!(
                    "rendered source for {:?} failed to parse: {err}\n{rendered}",
                    site.operator
                )
            });

            match site.operator {
                OperatorKind::FnValue => {
                    saw_fn_value = true;
                    assert!(rendered.contains("if true { return "));
                    assert!(!rendered.contains("{ if true { return "));
                }
                OperatorKind::Add => saw_binary = true,
                OperatorKind::AddAssign => saw_compound = true,
                OperatorKind::UnaryNeg => saw_unary = true,
                OperatorKind::BoolTrue => saw_bool_lit = true,
                OperatorKind::MatchArm => saw_match_arm = true,
                OperatorKind::MatchArmGuard => saw_match_guard = true,
                OperatorKind::ConditionNegation => saw_cond_neg = true,
                OperatorKind::WrappingAdd => saw_method_swap_arg = true,
                OperatorKind::IsSome => saw_method_swap_noarg = true,
                _ => {}
            }
        }

        assert!(saw_fn_value);
        assert!(saw_binary);
        assert!(saw_compound);
        assert!(saw_unary);
        assert!(saw_bool_lit);
        assert!(saw_match_arm);
        assert!(saw_match_guard);
        assert!(saw_cond_neg);
        assert!(saw_method_swap_arg);
        assert!(saw_method_swap_noarg);
    }

    #[test]
    fn render_single_mutant_const_safe_handles_adjacent_brace_comments_and_fail_closed_errors() {
        // Adjacent expression right after `{` with comment between signature and body.
        let adjacent_code = "pub const fn compact(x: i32) -> i32 /* body */ {x + 1}\n";
        let source = src(adjacent_code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 1;
        let plan = plan_file_mutations(&source, &cfg, &mut next_id).unwrap();
        for site in plan.sites() {
            let rendered = super::render_single_mutant_const_safe(&source, &plan, site.id).unwrap();
            assert!(!rendered.contains("__turtles_runtime"));
            assert_eq!(
                rendered
                    .matches(super::STAGE2_CONST_FN_INNER_ALLOW.trim_end())
                    .count(),
                1
            );
            syn::parse_file(&rendered).expect("adjacent brace render must parse cleanly");
        }

        // Line comment between signature and `{` plus existing inner attribute.
        let with_inner_attr = "pub const fn with_attr(x: i32) -> i32 // comment\n{\n    #![allow(dead_code)]\n    x + 1\n}\n";
        let attr_src = src(with_inner_attr);
        let mut attr_next = 1;
        let attr_plan = plan_file_mutations(&attr_src, &cfg, &mut attr_next).unwrap();
        for site in attr_plan.sites() {
            let rendered =
                super::render_single_mutant_const_safe(&attr_src, &attr_plan, site.id).unwrap();
            syn::parse_file(&rendered).expect("inner-attr const fn render must parse cleanly");
        }

        // Non-const function mutant must fail closed with RewriteError::InvalidSpan.
        let non_const_code = "pub fn runtime_only(x: i32) -> i32 { x + 1 }\n";
        let non_const_src = src(non_const_code);
        let mut non_const_next = 1;
        let non_const_plan =
            plan_file_mutations(&non_const_src, &cfg, &mut non_const_next).unwrap();
        let err = super::render_single_mutant_const_safe(
            &non_const_src,
            &non_const_plan,
            non_const_plan.sites()[0].id,
        )
        .unwrap_err();
        assert!(matches!(err, crate::RewriteError::InvalidSpan { .. }));

        // Unknown mutant ID fails closed with RewriteError::InvalidSpan.
        let missing_id = MutantId::try_from(9999).unwrap();
        let missing_err =
            super::render_single_mutant_const_safe(&source, &plan, missing_id).unwrap_err();
        assert!(matches!(
            missing_err,
            crate::RewriteError::InvalidSpan { .. }
        ));

        // Corrupted sig_span pointing away from `{` fails closed.
        let mut bad_plan = plan.clone();
        bad_plan.const_fns[0].sig_span.end = 0;
        let add_site = bad_plan
            .sites()
            .iter()
            .find(|s| s.operator == OperatorKind::Add)
            .unwrap()
            .id;
        let bad_brace_err =
            super::render_single_mutant_const_safe(&source, &bad_plan, add_site).unwrap_err();
        assert!(matches!(
            bad_brace_err,
            crate::RewriteError::InvalidSpan { .. }
        ));
    }

    #[test]
    fn weak_mutation_probes_pure_compare_short_circuit_and_guard_while_preserving_lines() {
        let code = r#"
pub fn pure_cmp(x: i32) -> bool {
    x < 5
}

pub fn pure_logic(a: bool, b: bool) -> bool {
    a && b || a
}

pub fn pure_guard(x: i32, flag: bool, other: bool) -> i32 {
    match x {
        n if flag && other => n,
        _ => 0,
    }
}

pub fn impure_and_generic<T: PartialOrd>(a: T, b: T, x: i32) -> bool {
    let _lit = 1 < 2;
    let _gen = a < b;
    let _impure = x < helper();
    let _unsafe = unsafe { x < 5 };
    _lit && _gen && _impure && _unsafe
}

fn helper() -> i32 { 5 }
"#;
        let source = src(code);
        let cfg = RewriteConfig::new("demo").with_allow_unsafe(true);
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

        assert_eq!(
            out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
            code.bytes().filter(|&b| b == b'\n').count(),
            "weak-mutation probes must preserve exact line count"
        );
        syn::parse_file(&out.rewritten_source).expect("probed source must parse cleanly");

        // `pure_cmp` (`x < 5`): all `<` comparison arms probed
        let pure_cmp_ids: Vec<MutantId> = out
            .active_sites
            .iter()
            .filter(|s| s.enclosing_item_path == "pure_cmp" && s.operator == OperatorKind::Lt)
            .map(|s| {
                assert!(s.weak_mutation_probed);
                s.id
            })
            .collect();
        assert!(!pure_cmp_ids.is_empty());
        for id in &pure_cmp_ids {
            assert!(out.probed_mutant_ids.contains(id));
        }

        // `pure_logic` (`a && b || a`): both `&&` and `||` probed
        let pure_logic_ids: Vec<MutantId> = out
            .active_sites
            .iter()
            .filter(|s| {
                s.enclosing_item_path == "pure_logic"
                    && matches!(s.operator, OperatorKind::And | OperatorKind::Or)
            })
            .map(|s| {
                assert!(s.weak_mutation_probed);
                s.id
            })
            .collect();
        assert_eq!(pure_logic_ids.len(), 2);
        for id in &pure_logic_ids {
            assert!(out.probed_mutant_ids.contains(id));
        }

        // `pure_guard`: MatchArmGuard probed
        let guard_ids: Vec<MutantId> = out
            .active_sites
            .iter()
            .filter(|s| {
                s.enclosing_item_path == "pure_guard" && s.operator == OperatorKind::MatchArmGuard
            })
            .map(|s| {
                assert!(s.weak_mutation_probed);
                s.id
            })
            .collect();
        assert_eq!(guard_ids.len(), 2);
        for id in &guard_ids {
            assert!(out.probed_mutant_ids.contains(id));
        }

        // `impure_and_generic`: literal `1 < 2`, generic `a < b`, impure `x < helper()`,
        // and `unsafe { x < 5 }` must NOT be probed!
        for site in out.active_sites.iter().filter(|s| {
            s.enclosing_item_path == "impure_and_generic" && s.operator == OperatorKind::Lt
        }) {
            assert!(
                !site.weak_mutation_probed,
                "site {:?} in impure_and_generic must not be probed",
                site.normalized_ast_context
            );
            assert!(!out.probed_mutant_ids.contains(&site.id));
        }

        assert!(out.rewritten_source.contains("should_probe_divergence()"));
        assert!(out.rewritten_source.contains("DivergenceUnwindGuard::new("));
        assert!(
            out.rewritten_source
                .contains("CompareProbe(__turtles_l, __turtles_r)")
        );

        // Disabling weak_mutation produces zero probed sites and zero probe runtime calls.
        let disabled_cfg = RewriteConfig::new("demo")
            .with_allow_unsafe(true)
            .with_weak_mutation_enabled(false);
        let mut disabled_next_id = 1;
        let disabled_out =
            rewrite_file(&source, &disabled_cfg, &mut disabled_next_id, None).unwrap();
        assert!(disabled_out.probed_mutant_ids.is_empty());
        assert!(
            disabled_out
                .active_sites
                .iter()
                .all(|s| !s.weak_mutation_probed)
        );
        assert!(
            !disabled_out
                .rewritten_source
                .contains("should_probe_divergence")
        );
        assert!(!disabled_out.rewritten_source.contains("record_divergence"));
    }

    #[test]
    fn context_driven_parenthesization_wraps_continuations_and_let_else_without_double_parens() {
        let code = r#"
pub fn stmt_cast(a: u32, b: u32) -> usize {
    a.min(b) as usize
}

pub fn let_else_right_edge(a: u32, b: u32) -> u32 {
    let Some(v) = a.checked_add(b) else {
        return 0;
    };
    v
}

pub fn no_extra_parens(a: i32, b: i32, opt: Option<i32>) -> usize {
    let y = a.min(b) as usize;
    let _abs = a.min(b).abs();
    let _user_paren = (a.min(b)) as usize;
    if opt.is_some() {
        return a.min(b) as usize;
    }
    y
}

pub fn user_paren_tail(a: u32, b: u32) -> usize {
    (a.min(b)) as usize
}

pub fn multiline_stmt_cast(a: u32, b: u32) -> (usize, u32) {
    let before = line!();
    let casted = {
        a
            .min(
                b
            ) as usize
    };
    let after = line!();
    (casted, before + after)
}
"#;
        let source = src(code);
        let mut cfg = RewriteConfig::new("demo");
        cfg.registry = crate::operators::OperatorRegistry::default_v1().with_enabled_families(
            [
                turtles_model::OperatorFamily::MethodSwap,
                turtles_model::OperatorFamily::Arithmetic,
                turtles_model::OperatorFamily::Unary,
                turtles_model::OperatorFamily::BoolLiteral,
            ]
            .into_iter()
            .collect(),
        );
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

        assert_eq!(
            out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
            code.bytes().filter(|&b| b == b'\n').count(),
            "parenthesization must emit zero extra newlines"
        );
        syn::parse_file(&out.rewritten_source).expect("rewritten parenthesized source must parse");

        let (arm_ids, _) = check_attribution_spans(
            &out.rewritten_source,
            &out.attribution_spans,
            &BTreeSet::new(),
        );
        let expected_ids: BTreeSet<MutantId> = out.active_sites.iter().map(|s| s.id).collect();
        assert_eq!(arm_ids, expected_ids);

        // Extract `NodeWrapper` slices per function to verify exact parenthesization decisions.
        let mut paren_wrappers = 0usize;
        let mut bare_wrappers = 0usize;
        for span in &out.attribution_spans {
            if let MutantSpanKind::NodeWrapper(_) = &span.kind {
                let slice = &out.rewritten_source[span.start_byte..span.end_byte];
                if slice.starts_with("({ ") {
                    paren_wrappers += 1;
                } else if slice.starts_with("{ ") {
                    bare_wrappers += 1;
                }
            }
        }
        // `stmt_cast`, `let_else_right_edge`, and `multiline_stmt_cast` wrap in parens (3 nodes).
        assert_eq!(
            paren_wrappers, 3,
            "expected exactly 3 parenthesized wrappers"
        );
        // `no_extra_parens` (5 method swaps including `opt.is_some()`) + `user_paren_tail` (1) + `before + after` (1) = 7 bare.
        assert_eq!(bare_wrappers, 7, "expected exactly 7 bare wrappers");

        // User-parenthesized `(a.min(b)) as usize` must never emit `((...))`.
        assert!(
            !out.rewritten_source.contains("(({"),
            "must never emit double parens around user-parenthesized expressions"
        );
        assert!(
            !out.rewritten_source.contains("}))"),
            "must never emit double closing parens"
        );
    }

    #[test]
    fn for_loop_range_end_and_mutated_fn_scopes_preserve_lines_and_spans() {
        let code = r#"
pub fn range_headers(k: usize) -> Result<usize, ()> {
    let mut total = 0;
    for i in 1..k.saturating_sub(1) {
        total += i;
    }
    for i in 1..=k.saturating_sub(1) {
        total += i;
    }
    for i in 1..k.saturating_sub(1) + 1 {
        total += i;
    }
    for i in 1..k.saturating_sub(1).min(10) {
        total += i;
    }
    for i in 1..k.saturating_sub(1) as usize {
        total += i;
    }
    for i in 1..k.checked_sub(1).ok_or(())? {
        total += i;
    }
    Ok(total)
}

pub fn with_nested_helper(x: i32) -> i32 {
    fn inner_only(y: i32) -> i32 {
        y + 1
    }
    inner_only(x) + 2
}

pub fn zero_mutants() -> i32 {
    const { 1 + 2 }
}
"#;
        let source = src(code);
        let mut cfg = RewriteConfig::new("demo");
        cfg.registry = crate::operators::OperatorRegistry::default_v1().with_enabled_families(
            [
                turtles_model::OperatorFamily::MethodSwap,
                turtles_model::OperatorFamily::Arithmetic,
            ]
            .into_iter()
            .collect(),
        );
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

        assert_eq!(
            out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
            code.bytes().filter(|&b| b == b'\n').count(),
            "range-end parenthesization must emit zero extra newlines"
        );
        syn::parse_file(&out.rewritten_source).expect("rewritten for-loop source must parse");

        // Every range-end mutant header must be parenthesized (`..({ ... })` or `..=({ ... })`),
        // without wrapping the entire `for i in (...)` iterator expression.
        assert!(out.rewritten_source.contains("for i in 1..({ "));
        assert!(out.rewritten_source.contains("for i in 1..=({ "));
        assert!(!out.rewritten_source.contains("for i in ("));

        // Zero-mutant function `zero_mutants` must be omitted from mutated_fn_scopes.
        assert_eq!(
            out.mutated_fn_scopes.len(),
            3,
            "expected scopes for range_headers, with_nested_helper, and inner_only"
        );
        for scope in &out.mutated_fn_scopes {
            assert!(!scope.active_mutant_ids.is_empty());
            assert!(scope.sig_start_byte < scope.body_start_byte);
            assert!(scope.body_start_byte < scope.body_end_byte);
            let slice = &out.rewritten_source[scope.sig_start_byte..scope.body_end_byte];
            assert!(slice.contains("fn "), "scope must start at fn signature");
            assert!(slice.ends_with('}'), "scope must end at closing brace");
        }

        // Verify MethodSwap-only mode still parenthesizes left-spine range ends when outer op is unmutated.
        let mut ms_cfg = RewriteConfig::new("demo");
        ms_cfg.registry = crate::operators::OperatorRegistry::default_v1().with_enabled_families(
            [turtles_model::OperatorFamily::MethodSwap]
                .into_iter()
                .collect(),
        );
        let mut ms_id = 1;
        let ms_out = rewrite_file(&source, &ms_cfg, &mut ms_id, None).unwrap();
        syn::parse_file(&ms_out.rewritten_source)
            .expect("method-swap-only range-end source must parse");
        assert!(ms_out.rewritten_source.contains("for i in 1..({ "));
        assert!(ms_out.rewritten_source.contains("for i in 1..=({ "));
        assert!(!ms_out.rewritten_source.contains("for i in ("));

        // Disabling every mutant inside `inner_only` omits its scope while keeping `with_nested_helper`.
        let inner_scope = out
            .mutated_fn_scopes
            .iter()
            .find(|s| {
                out.rewritten_source[s.sig_start_byte..s.body_end_byte]
                    .trim_start()
                    .starts_with("fn inner_only")
            })
            .expect("inner_only scope");
        let disabled: BTreeSet<MutantId> = inner_scope.active_mutant_ids.iter().copied().collect();
        let respliced = super::render_plan_with_disabled_and_restored(
            &source,
            &out.plan,
            &disabled,
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(respliced.mutated_fn_scopes.len(), 2);
        assert!(respliced.mutated_fn_scopes.iter().all(|s| {
            !respliced.rewritten_source[s.sig_start_byte..s.body_end_byte]
                .trim_start()
                .starts_with("fn inner_only")
                && s.active_mutant_ids.iter().all(|id| !disabled.contains(id))
        }));
    }

    #[test]
    fn result_and_option_default_fallbacks_are_distinguished_from_bare_and_tuple_defaults() {
        let code = r#"
pub struct NoDef(pub i32);

pub fn opt_no_def(x: i32) -> Option<NoDef> {
    if x > 0 { Some(NoDef(x)) } else { None }
}

pub fn res_no_def(x: i32) -> Result<NoDef, ()> {
    if x > 0 { Ok(NoDef(x)) } else { Err(()) }
}

pub fn bare_no_def(x: i32) -> NoDef {
    NoDef(x + 1)
}

pub fn vec_no_def(x: i32) -> Vec<NoDef> {
    vec![NoDef(x + 1)]
}

pub fn tuple_no_def(x: i32) -> (NoDef, i32) {
    (NoDef(x + 1), x)
}
"#;
        let source = src(code);
        let mut cfg = RewriteConfig::new("demo");
        cfg.registry = crate::operators::OperatorRegistry::default_v1().with_enabled_families(
            [turtles_model::OperatorFamily::FnValue]
                .into_iter()
                .collect(),
        );
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

        let fallback_labels_for = |fn_name: &str| -> Vec<String> {
            let ctx = out
                .fn_value_contexts
                .iter()
                .find(|ctx| {
                    out.rewritten_source[ctx.sig_start_byte..ctx.sig_end_byte]
                        .contains(&format!("fn {fn_name}"))
                })
                .unwrap_or_else(|| panic!("missing fn_value context for {fn_name}"));
            ctx.result_or_option_default_fallback_ids
                .iter()
                .map(|id| {
                    out.active_sites
                        .iter()
                        .find(|s| s.id == *id)
                        .unwrap()
                        .replacement
                        .emitted_op
                        .as_deref()
                        .unwrap()
                        .to_owned()
                })
                .collect()
        };

        let opt_ids = fallback_labels_for("opt_no_def");
        assert_eq!(opt_ids.len(), 1);
        assert!(opt_ids[0].starts_with("::core::option::Option::Some("));
        assert!(opt_ids[0].contains("::core::default::Default::default()"));

        let res_ids = fallback_labels_for("res_no_def");
        assert_eq!(res_ids.len(), 1);
        assert!(res_ids[0].starts_with("::core::result::Result::Ok("));
        assert!(res_ids[0].contains("::core::default::Default::default()"));

        assert!(fallback_labels_for("bare_no_def").is_empty());
        assert!(fallback_labels_for("vec_no_def").is_empty());
        assert!(fallback_labels_for("tuple_no_def").is_empty());
    }
}
