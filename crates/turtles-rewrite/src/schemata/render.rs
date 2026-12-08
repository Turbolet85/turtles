//! Topological post-order schemata rendering and attribution-span shifting.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use turtles_model::{AttributionSpan, MutantId, MutantSpanKind};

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

pub(super) fn render_plan_with_disabled(
    source: &SourceFile,
    plan: &RewritePlan,
    disabled_ids: &BTreeSet<MutantId>,
) -> Result<RewriteOutput, RewriteError> {
    let text = source.text();
    let mut rendered: Vec<Option<RenderedSegment>> = vec![None; plan.nodes.len()];

    // Nodes are recorded in pre-order (parent index < child index), so reverse index order
    // is a guaranteed topological post-order with zero recursion.
    for idx in (0..plan.nodes.len()).rev() {
        rendered[idx] = render_plan_node(text, plan, idx, disabled_ids, &mut rendered)?;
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
    let attribution_spans = build_attribution_spans(text, &root_segments)?;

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

fn render_plan_node(
    text: &str,
    plan: &RewritePlan,
    idx: usize,
    disabled_ids: &BTreeSet<MutantId>,
    rendered: &mut [Option<RenderedSegment>],
) -> Result<Option<RenderedSegment>, RewriteError> {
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
        if child_edits.is_empty() {
            return Ok(None);
        }
        child_edits.sort_by_key(|(span, _)| span.start);
        return Ok(Some(render_subslice(text, node.span, &child_edits)?));
    }

    Ok(Some(render_node(text, node, &active_arms, &child_edits)?))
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

fn build_attribution_spans(
    text: &str,
    root_segments: &[(SourceSpan, RenderedSegment)],
) -> Result<Vec<AttributionSpan>, RewriteError> {
    let mut attribution_spans = Vec::new();
    let mut orig_pos = 0usize;
    let mut out_pos = 0usize;
    for (span, seg) in root_segments {
        out_pos += span.start - orig_pos;
        attribution_spans.extend(shift_spans(&seg.spans, out_pos));
        let padded = pad_replacement_newlines(&text[span.start..span.end], &seg.text)?;
        out_pos += padded.len();
        orig_pos = span.end;
    }
    Ok(attribution_spans)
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
            render_borrow_compare(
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
            render_short_circuit(
                source,
                *lhs_span,
                *rhs_span,
                child_edits,
                site_id,
                active_arms[0].id,
                "==",
                &mut out,
                &mut spans,
            )?;
        }
        (PlannedNodeKind::Binary { lhs_span, rhs_span }, OperandEvalStrategy::ShortCircuitOr) => {
            render_short_circuit(
                source,
                *lhs_span,
                *rhs_span,
                child_edits,
                site_id,
                active_arms[0].id,
                "!=",
                &mut out,
                &mut spans,
            )?;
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
        ("==", [arm]) if arm.replacement.emitted_op == Some("!=")
    ) || matches!(
        (orig_op, active_arms),
        ("!=", [arm]) if arm.replacement.emitted_op == Some("==")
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
            out,
            spans,
        );
    }

    let (lhs, gap_nl, rhs) = render_binary_parts(source, lhs_span, rhs_span, child_edits)?;
    let arm = active_arms[0];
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
    emit_binary_arms(active_arms, "__turtles_l", orig_op, out, spans);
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
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) -> Result<(), RewriteError> {
    let (lhs, gap_nl, rhs) = render_binary_parts(source, lhs_span, rhs_span, child_edits)?;
    let mut_id = arm_id.get();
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
    operand_edits.sort_by_key(|(span, _)| span.start);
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

fn emit_binary_arms(
    active_arms: &[PlannedArm],
    lhs_expr: &str,
    orig_op: &str,
    out: &mut String,
    spans: &mut Vec<AttributionSpan>,
) {
    for arm in active_arms {
        let op = arm.replacement.emitted_op.unwrap_or(arm.replacement.label);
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
                    assert!(
                        slice.starts_with("{ ::__turtles_runtime::record_reach(")
                            && slice.ends_with('}'),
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
}
