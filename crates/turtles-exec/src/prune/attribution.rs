//! Multi-tier `rustc` compile-error-to-`MutantId` attribution and nested cascade deferral.

use std::collections::BTreeSet;
use std::path::Path;

use cargo_metadata::diagnostic::{Diagnostic, DiagnosticSpan};
use tracing::info_span;
use turtles_model::{
    AttributionSpan, MutantId, MutantSpanKind, StrippedConstFnKey, WorkspaceAttributionMap,
};

use super::diagnostics::{
    AttributedHit, ChildResolvedSpan, DiagMeta, NarrowedArmHit, ResolvedSpan, arm_hit_for_span,
    collect_child_resolved_spans, collect_sig_overlap_hits, collect_subset_arm_hits, diag_code_str,
    fn_context_default_hit, format_unattributable_diagnostic_detail, is_cascade_tolerable_code,
    is_default_trait_e0277, is_isolatable_unattributable_diagnostic, is_summary_diagnostic,
    is_tier2b_attributable_code, match_e0382_move_origin_wrapper_in_spans,
    matching_fn_context_for_wrapper, resolve_workspace_span, resolve_workspace_span_for_fn_scope,
    wide_arms_fallback_hit, wrapper_fallback_hit,
};
use super::{AttributionOutcome, MAX_DIAGNOSTIC_CHILD_DEPTH, format_mutant_ids};
use crate::const_fn_attr::attribute_e0015_diagnostic;

#[derive(Clone, Copy)]
struct AttrCtx<'a> {
    map: &'a WorkspaceAttributionMap,
    is_e0369: bool,
    is_e0308: bool,
    is_default_e0277: bool,
}

impl AttrCtx<'_> {
    fn meta(self, span: &ResolvedSpan) -> DiagMeta {
        self.meta_lines((span.line_start, span.line_end))
    }
    fn meta_lines(self, lines: (usize, usize)) -> DiagMeta {
        DiagMeta {
            is_e0369: self.is_e0369,
            is_e0308: self.is_e0308,
            is_default_e0277: self.is_default_e0277,
            line_range: Some(lines),
        }
    }
}

struct ResolvedDiagnosticSpans {
    primary: Vec<ResolvedSpan>,
    secondary: Vec<ResolvedSpan>,
    child_tagged: Vec<ChildResolvedSpan>,
    child: Vec<ResolvedSpan>,
    any_callee_bound_note: bool,
}

struct AttributionRoundState {
    round_hits: Vec<AttributedHit>,
    restored_const_fns: BTreeSet<StrippedConstFnKey>,
    stage2_routed_mutant_ids: BTreeSet<MutantId>,
    unattributable_error: bool,
    unattributable_detail: Option<String>,
    non_summary_error_count: usize,
    all_unattributable_are_cascade_codes: bool,
}

impl AttributionRoundState {
    fn new() -> Self {
        Self {
            round_hits: Vec::new(),
            restored_const_fns: BTreeSet::new(),
            stage2_routed_mutant_ids: BTreeSet::new(),
            unattributable_error: false,
            unattributable_detail: None,
            non_summary_error_count: 0,
            all_unattributable_are_cascade_codes: true,
        }
    }

    fn process_diagnostic(
        &mut self,
        workspace_root: &Path,
        diag: &Diagnostic,
        crate_target: Option<&str>,
        map: &WorkspaceAttributionMap,
    ) {
        if is_summary_diagnostic(diag) {
            return;
        }
        self.non_summary_error_count += 1;

        let code = diag_code_str(diag);
        if code == Some("E0015") {
            let matched = handle_e0015_diagnostic(
                workspace_root,
                diag,
                map,
                &mut self.restored_const_fns,
                &mut self.stage2_routed_mutant_ids,
            );
            if !matched {
                self.record_unattributable(workspace_root, diag, crate_target, false);
            }
            return;
        }

        let diag_hits = attribute_single_diagnostic(workspace_root, diag, code, map);
        if diag_hits.is_empty() {
            self.record_unattributable(
                workspace_root,
                diag,
                crate_target,
                is_cascade_tolerable_code(diag),
            );
        } else {
            self.round_hits.extend(diag_hits);
        }
    }

    fn record_unattributable(
        &mut self,
        workspace_root: &Path,
        diag: &Diagnostic,
        crate_target: Option<&str>,
        cascade_tolerable: bool,
    ) {
        self.unattributable_error = true;
        if !cascade_tolerable {
            self.all_unattributable_are_cascade_codes = false;
        }
        if self.unattributable_detail.is_none() {
            self.unattributable_detail = Some(format_unattributable_diagnostic_detail(
                workspace_root,
                diag,
                crate_target,
            ));
        }
    }
}

/// Attributes `rustc` error diagnostics to exact `MutantId`s using a resilient multi-tier pipeline:
/// 1. Tier 1 (Primary `Arm(id)` hit with wide-span narrowing via narrower primary/secondary/child spans)
/// 2. Tier 2a (All enclosing `NodeWrapper(ids)` + secondary/child `Arm(id)` hit)
/// 3. Tier 2b (Out-of-wrapper primary + direct secondary/child `Arm(id)` hit for type/trait/method/op/borrow codes)
/// 4. Tier 2c (Off-prologue `E0277` `Default`-trait fallback via enclosing `FnValuePrologueContext`)
/// 5. Tier 3 (Innermost primary `NodeWrapper(ids)` fallback)
///
/// Followed by inner-before-outer nested cascade deferral so poisoned outer inference preserves viable outer siblings.
pub fn attribute_compile_errors(
    workspace_root: &Path,
    diagnostics: &[Diagnostic],
    attribution_map: &WorkspaceAttributionMap,
) -> AttributionOutcome {
    attribute_compile_errors_with_targets(workspace_root, diagnostics, &[], attribution_map)
}

/// Variant of [`attribute_compile_errors`] that pairs each diagnostic with its Cargo target name
/// so unattributable diagnostics report POSIX repository-relative crate and source attribution
/// ahead of the 256-byte cap.
pub fn attribute_compile_errors_with_targets(
    workspace_root: &Path,
    diagnostics: &[Diagnostic],
    error_diagnostic_targets: &[Option<String>],
    attribution_map: &WorkspaceAttributionMap,
) -> AttributionOutcome {
    let attr_span = info_span!(
        "exec.attribute_compile_errors",
        "otel.kind" = "internal",
        pruned_count = tracing::field::Empty,
        const_fn_restored_count = tracing::field::Empty,
        const_fn_fallback_count = tracing::field::Empty,
        unattributable_error = tracing::field::Empty,
        pruned_mutant_ids = tracing::field::Empty,
    );
    let _entered = attr_span.enter();

    let mut state = AttributionRoundState::new();
    for (idx, diag) in diagnostics.iter().enumerate() {
        let target = error_diagnostic_targets.get(idx).and_then(Option::as_deref);
        state.process_diagnostic(workspace_root, diag, target, attribution_map);
    }
    let (mut attributed_ids, non_default_return_ids) = classify_non_deferred_hits(
        &state.round_hits,
        attribution_map,
        &state.stage2_routed_mutant_ids,
    );
    attributed_ids.retain(|id| !state.stage2_routed_mutant_ids.contains(id));
    let unattributable_cascade_only = state.unattributable_error
        && (!attributed_ids.is_empty()
            || !non_default_return_ids.is_empty()
            || !state.restored_const_fns.is_empty())
        && state.all_unattributable_are_cascade_codes;
    let pruned_csv = format_mutant_ids(&attributed_ids);
    attr_span.record("pruned_count", attributed_ids.len() as u64);
    attr_span.record(
        "const_fn_restored_count",
        state.restored_const_fns.len() as u64,
    );
    attr_span.record(
        "const_fn_fallback_count",
        state.stage2_routed_mutant_ids.len() as u64,
    );
    attr_span.record("unattributable_error", state.unattributable_error);
    attr_span.record("pruned_mutant_ids", pruned_csv.as_str());

    AttributionOutcome {
        attributed_ids,
        non_default_return_ids,
        restored_const_fns: state.restored_const_fns,
        stage2_routed_mutant_ids: state.stage2_routed_mutant_ids,
        unattributable_error: state.unattributable_error,
        unattributable_detail: state.unattributable_detail,
        non_summary_error_count: state.non_summary_error_count,
        unattributable_cascade_only,
    }
}

fn handle_e0015_diagnostic(
    workspace_root: &Path,
    diag: &Diagnostic,
    map: &WorkspaceAttributionMap,
    restored_const_fns: &mut BTreeSet<StrippedConstFnKey>,
    stage2_routed_mutant_ids: &mut BTreeSet<MutantId>,
) -> bool {
    let Some(contexts) = attribute_e0015_diagnostic(workspace_root, diag, map) else {
        return false;
    };
    for ctx in contexts {
        restored_const_fns.insert(ctx.key);
        stage2_routed_mutant_ids.extend(ctx.mutant_ids);
    }
    true
}

fn resolve_diagnostic_spans(
    workspace_root: &Path,
    diag: &Diagnostic,
    map: &WorkspaceAttributionMap,
) -> ResolvedDiagnosticSpans {
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    for span in &diag.spans {
        if let Some(r) = resolve_workspace_span(workspace_root, span, map) {
            if span.is_primary {
                primary.push(r);
            } else {
                secondary.push(r);
            }
        }
    }
    let mut child_tagged = Vec::new();
    let mut any_callee_bound_note = false;
    collect_child_resolved_spans(
        workspace_root,
        &diag.children,
        map,
        0,
        false,
        &mut child_tagged,
        &mut any_callee_bound_note,
    );
    let child = child_tagged.iter().map(|c| c.span.clone()).collect();
    ResolvedDiagnosticSpans {
        primary,
        secondary,
        child_tagged,
        child,
        any_callee_bound_note,
    }
}

fn attribute_single_diagnostic(
    workspace_root: &Path,
    diag: &Diagnostic,
    code: Option<&str>,
    map: &WorkspaceAttributionMap,
) -> Vec<AttributedHit> {
    let default_e0277 = is_default_trait_e0277(diag);
    let ctx = AttrCtx {
        map,
        is_e0369: code == Some("E0369"),
        is_e0308: code == Some("E0308"),
        is_default_e0277: default_e0277,
    };
    let resolved = resolve_diagnostic_spans(workspace_root, diag, map);
    let mut hits = try_tier1_primary_arms(ctx, &resolved);
    let primary_wrapper_ids = collect_primary_wrapper_ids(map, &resolved.primary);
    let primary_in_wrapper = !primary_wrapper_ids.is_empty();
    if hits.is_empty() && primary_in_wrapper {
        hits = try_tier2a_enclosing_wrapper(ctx, &resolved, &primary_wrapper_ids);
    }
    if hits.is_empty() && is_tier2b_attributable_code(diag) {
        hits = try_tier2b_out_of_wrapper(ctx, code, &resolved, primary_in_wrapper);
    }
    if hits.is_empty() && default_e0277 {
        hits = try_tier2c_default_fn_context(map, &resolved);
    }
    if hits.is_empty() {
        hits = try_tier3_innermost_wrapper(ctx, &resolved.primary);
    }
    hits
}

fn try_tier1_primary_arms(
    ctx: AttrCtx<'_>,
    resolved: &ResolvedDiagnosticSpans,
) -> Vec<AttributedHit> {
    let groups: Vec<(&ResolvedSpan, Vec<&AttributionSpan>)> = resolved
        .primary
        .iter()
        .filter_map(|span| {
            let arms = ctx.map.overlapping_arms(&span.file, span.start, span.end);
            (!arms.is_empty()).then_some((span, arms))
        })
        .collect();

    let mut hits = Vec::new();
    for (idx, (span, arms)) in groups.iter().enumerate() {
        attribute_primary_arm_group(ctx, idx, span, arms, &groups, resolved, &mut hits);
    }
    hits
}

fn attribute_primary_arm_group(
    ctx: AttrCtx<'_>,
    idx: usize,
    span: &ResolvedSpan,
    arms: &[&AttributionSpan],
    groups: &[(&ResolvedSpan, Vec<&AttributionSpan>)],
    resolved: &ResolvedDiagnosticSpans,
    hits: &mut Vec<AttributedHit>,
) {
    let meta = ctx.meta(span);
    if arms.len() == 1 {
        if let MutantSpanKind::Arm(id) = arms[0].kind {
            hits.push(arm_hit_for_span(ctx.map, &span.file, arms[0], id, meta));
        }
        return;
    }
    let Some(subset) = narrow_wide_primary_span(ctx.map, idx, arms, groups, resolved) else {
        hits.push(wide_arms_fallback_hit(ctx.map, &span.file, arms, meta));
        return;
    };
    for (hit_file, arm_span, id, hit_lines) in subset {
        hits.push(arm_hit_for_span(
            ctx.map,
            &hit_file,
            &arm_span,
            id,
            ctx.meta_lines(hit_lines),
        ));
    }
}

fn narrow_wide_primary_span(
    map: &WorkspaceAttributionMap,
    idx: usize,
    arms: &[&AttributionSpan],
    groups: &[(&ResolvedSpan, Vec<&AttributionSpan>)],
    resolved: &ResolvedDiagnosticSpans,
) -> Option<Vec<NarrowedArmHit>> {
    let wide_ids: BTreeSet<MutantId> = arms
        .iter()
        .filter_map(|arm| match arm.kind {
            MutantSpanKind::Arm(id) => Some(id),
            MutantSpanKind::NodeWrapper(_) => None,
        })
        .collect();

    let (narrowed, narrowed_ids) =
        collect_narrower_primary_hits(idx, arms.len(), &wide_ids, groups);
    if !narrowed.is_empty() && narrowed_ids.len() < wide_ids.len() {
        return Some(narrowed);
    }

    let sec_hits = collect_subset_arm_hits(map, &resolved.secondary, &wide_ids);
    if !sec_hits.is_empty() && sec_hits.len() < wide_ids.len() {
        return Some(sec_hits);
    }

    let child_hits = collect_subset_arm_hits(map, &resolved.child, &wide_ids);
    if !child_hits.is_empty() && child_hits.len() < wide_ids.len() {
        return Some(child_hits);
    }
    None
}

fn collect_narrower_primary_hits(
    idx: usize,
    arms_len: usize,
    wide_ids: &BTreeSet<MutantId>,
    groups: &[(&ResolvedSpan, Vec<&AttributionSpan>)],
) -> (Vec<NarrowedArmHit>, BTreeSet<MutantId>) {
    let mut narrowed = Vec::new();
    let mut narrowed_ids = BTreeSet::new();
    for (other_idx, (other_span, other_arms)) in groups.iter().enumerate() {
        if other_idx == idx || other_arms.len() >= arms_len {
            continue;
        }
        for arm in other_arms {
            if let MutantSpanKind::Arm(id) = arm.kind
                && wide_ids.contains(&id)
                && narrowed_ids.insert(id)
            {
                narrowed.push((
                    other_span.file.clone(),
                    (*arm).clone(),
                    id,
                    (other_span.line_start, other_span.line_end),
                ));
            }
        }
    }
    (narrowed, narrowed_ids)
}

fn collect_primary_wrapper_ids(
    map: &WorkspaceAttributionMap,
    primary: &[ResolvedSpan],
) -> BTreeSet<MutantId> {
    let mut ids = BTreeSet::new();
    for span in primary {
        for wrapper in map.enclosing_wrappers(&span.file, span.start, span.end) {
            if let MutantSpanKind::NodeWrapper(wrapper_ids) = &wrapper.kind {
                ids.extend(wrapper_ids.iter().copied());
            }
        }
    }
    ids
}

fn try_tier2a_enclosing_wrapper(
    ctx: AttrCtx<'_>,
    resolved: &ResolvedDiagnosticSpans,
    primary_wrapper_ids: &BTreeSet<MutantId>,
) -> Vec<AttributedHit> {
    let allowed = Some(primary_wrapper_ids);
    let hits = match_single_arm_across(ctx, resolved, allowed);
    if !hits.is_empty() {
        return hits;
    }
    match_wide_arms_across(ctx, resolved, allowed)
}

fn match_single_arm_across(
    ctx: AttrCtx<'_>,
    resolved: &ResolvedDiagnosticSpans,
    allowed_ids: Option<&BTreeSet<MutantId>>,
) -> Vec<AttributedHit> {
    let sec = match_single_arm_in_spans(ctx, &resolved.secondary, allowed_ids);
    if !sec.is_empty() {
        return sec;
    }
    match_single_arm_in_spans(ctx, &resolved.child, allowed_ids)
}

fn match_single_arm_in_spans(
    ctx: AttrCtx<'_>,
    spans: &[ResolvedSpan],
    allowed_ids: Option<&BTreeSet<MutantId>>,
) -> Vec<AttributedHit> {
    let mut hits = Vec::new();
    for span in spans {
        let arms = ctx.map.overlapping_arms(&span.file, span.start, span.end);
        if arms.len() == 1
            && let MutantSpanKind::Arm(id) = arms[0].kind
            && allowed_ids.is_none_or(|allowed| allowed.contains(&id))
        {
            hits.push(arm_hit_for_span(
                ctx.map,
                &span.file,
                arms[0],
                id,
                ctx.meta(span),
            ));
        }
    }
    hits
}

fn match_wide_arms_across(
    ctx: AttrCtx<'_>,
    resolved: &ResolvedDiagnosticSpans,
    allowed_ids: Option<&BTreeSet<MutantId>>,
) -> Vec<AttributedHit> {
    let sec = match_wide_arms_in_spans(ctx, &resolved.secondary, allowed_ids);
    if !sec.is_empty() {
        return sec;
    }
    match_wide_arms_in_spans(ctx, &resolved.child, allowed_ids)
}

fn match_wide_arms_in_spans(
    ctx: AttrCtx<'_>,
    spans: &[ResolvedSpan],
    allowed_ids: Option<&BTreeSet<MutantId>>,
) -> Vec<AttributedHit> {
    let mut hits = Vec::new();
    for span in spans {
        let arms = ctx.map.overlapping_arms(&span.file, span.start, span.end);
        if arms.len() <= 1 {
            continue;
        }
        let filtered: Vec<&AttributionSpan> = match allowed_ids {
            Some(allowed) => arms
                .into_iter()
                .filter(|arm| matches!(arm.kind, MutantSpanKind::Arm(id) if allowed.contains(&id)))
                .collect(),
            None => arms,
        };
        if !filtered.is_empty() {
            hits.push(wide_arms_fallback_hit(
                ctx.map,
                &span.file,
                &filtered,
                ctx.meta(span),
            ));
        }
    }
    hits
}

fn try_tier2b_out_of_wrapper(
    ctx: AttrCtx<'_>,
    code: Option<&str>,
    resolved: &ResolvedDiagnosticSpans,
    primary_in_wrapper: bool,
) -> Vec<AttributedHit> {
    let single = match_single_arm_across(ctx, resolved, None);
    if !single.is_empty() {
        return single;
    }
    if !primary_in_wrapper {
        let wide = match_wide_arms_across(ctx, resolved, None);
        if !wide.is_empty() {
            return wide;
        }
    }
    match code {
        Some("E0277") => {
            let sec = match_e0277_wrapper_in_spans(ctx, &resolved.secondary);
            if !sec.is_empty() {
                sec
            } else {
                match_e0277_wrapper_in_spans(ctx, &resolved.child)
            }
        }
        Some("E0382") => {
            let sec = match_e0382_move_origin_wrapper_in_spans(ctx.map, &resolved.secondary);
            if !sec.is_empty() {
                sec
            } else {
                match_e0382_move_origin_wrapper_in_spans(ctx.map, &resolved.child)
            }
        }
        _ => Vec::new(),
    }
}

fn match_e0277_wrapper_in_spans(ctx: AttrCtx<'_>, spans: &[ResolvedSpan]) -> Vec<AttributedHit> {
    let mut hits = Vec::new();
    for span in spans {
        let Some(wrapper) = ctx
            .map
            .enclosing_wrappers(&span.file, span.start, span.end)
            .into_iter()
            .next()
        else {
            continue;
        };
        let meta = ctx.meta(span);
        if ctx.is_default_e0277
            && let Some(fn_ctx) = matching_fn_context_for_wrapper(ctx.map, &span.file, wrapper)
            && !fn_ctx.default_fallback_ids.is_empty()
        {
            hits.push(fn_context_default_hit(
                ctx.map,
                &span.file,
                fn_ctx,
                meta.line_range,
            ));
        } else if let MutantSpanKind::NodeWrapper(ids) = &wrapper.kind
            && !ids.is_empty()
        {
            hits.push(wrapper_fallback_hit(
                ctx.map, &span.file, wrapper, ids, meta,
            ));
        }
    }
    hits
}

fn try_tier2c_default_fn_context(
    map: &WorkspaceAttributionMap,
    resolved: &ResolvedDiagnosticSpans,
) -> Vec<AttributedHit> {
    let primary_in_user_body = resolved.primary.iter().any(|span| {
        map.fn_contexts_for(&span.file)
            .iter()
            .any(|fn_ctx| fn_ctx.overlaps_body_outside_prologue(span.start, span.end))
    });
    if primary_in_user_body {
        return Vec::new();
    }

    if !resolved.any_callee_bound_note {
        let primary_hits = collect_sig_overlap_hits(map, &resolved.primary);
        if !primary_hits.is_empty() {
            return primary_hits;
        }
    }

    let sec_hits = collect_sig_overlap_hits(map, &resolved.secondary);
    if !sec_hits.is_empty() {
        return sec_hits;
    }

    let non_callee_children: Vec<ResolvedSpan> = resolved
        .child_tagged
        .iter()
        .filter(|child| !child.is_callee_bound)
        .map(|child| child.span.clone())
        .collect();
    collect_sig_overlap_hits(map, &non_callee_children)
}

fn try_tier3_innermost_wrapper(ctx: AttrCtx<'_>, primary: &[ResolvedSpan]) -> Vec<AttributedHit> {
    let mut hits = Vec::new();
    for span in primary {
        if let Some(wrapper) = ctx
            .map
            .enclosing_wrappers(&span.file, span.start, span.end)
            .into_iter()
            .next()
            && let MutantSpanKind::NodeWrapper(ids) = &wrapper.kind
            && !ids.is_empty()
        {
            hits.push(wrapper_fallback_hit(
                ctx.map,
                &span.file,
                wrapper,
                ids,
                ctx.meta(span),
            ));
        }
    }
    hits
}

fn classify_non_deferred_hits(
    round_hits: &[AttributedHit],
    map: &WorkspaceAttributionMap,
    stage2_routed: &BTreeSet<MutantId>,
) -> (BTreeSet<MutantId>, BTreeSet<MutantId>) {
    let mut seen_ids = BTreeSet::new();
    let mut unviable_ids = BTreeSet::new();
    for (idx, hit) in round_hits.iter().enumerate() {
        if round_hits
            .iter()
            .enumerate()
            .any(|(j, other)| j != idx && is_deferred_by(hit, other))
        {
            continue;
        }
        for &id in &hit.ids {
            seen_ids.insert(id);
            if !(hit.is_default_e0277
                && map.is_result_or_option_default_fallback(&hit.file, id)
                && !stage2_routed.contains(&id))
            {
                unviable_ids.insert(id);
            }
        }
    }
    let non_default_return_ids = seen_ids.difference(&unviable_ids).copied().collect();
    (unviable_ids, non_default_return_ids)
}

fn is_deferred_by(hit: &AttributedHit, other: &AttributedHit) -> bool {
    if other.file != hit.file {
        return false;
    }
    if hit.span.strictly_encloses(&other.span)
        || (hit.is_wrapper_fallback
            && !other.is_wrapper_fallback
            && hit
                .span
                .contains_range(other.span.start_byte, other.span.end_byte))
    {
        return true;
    }
    if !(hit.is_e0308 && other.is_e0369 && !other.is_wrapper_fallback) {
        return false;
    }
    let shared_outer =
        hit.outermost_wrapper.is_some() && hit.outermost_wrapper == other.outermost_wrapper;
    let lines_overlap = matches!(
        (hit.line_range, other.line_range),
        (Some((a_s, a_e)), Some((b_s, b_e))) if a_s <= b_e && b_s <= a_e
    );
    shared_outer || lines_overlap
}

fn collect_diagnostic_child_spans<'a>(
    children: &'a [Diagnostic],
    depth: usize,
    out: &mut Vec<&'a DiagnosticSpan>,
) {
    if depth >= MAX_DIAGNOSTIC_CHILD_DEPTH {
        return;
    }
    for child in children {
        out.extend(child.spans.iter());
        collect_diagnostic_child_spans(&child.children, depth + 1, out);
    }
}

fn isolate_fn_scope_ids_for_spans(
    workspace_root: &Path,
    spans: &[&DiagnosticSpan],
    attribution_map: &WorkspaceAttributionMap,
    already_disabled: &BTreeSet<MutantId>,
) -> BTreeSet<MutantId> {
    let mut ids = BTreeSet::new();
    for span in spans {
        let Some((rel, start, end)) =
            resolve_workspace_span_for_fn_scope(workspace_root, span, attribution_map)
        else {
            continue;
        };
        for scope in attribution_map.enclosing_mutated_fn_scopes(&rel, start, end) {
            let remaining: Vec<MutantId> = scope
                .active_mutant_ids
                .iter()
                .copied()
                .filter(|id| !already_disabled.contains(id))
                .collect();
            if !remaining.is_empty() {
                ids.extend(remaining);
                break;
            }
        }
    }
    ids
}

/// Maps isolatable unattributable diagnostics to the innermost enclosing
/// `MutatedFnScope` containing at least one remaining active mutant ID.
///
/// Returns an empty set immediately if any unattributable diagnostic is non-isolatable
/// (unstripped `E0015` or missing compile-time asset inclusion) so genuine baseline
/// failures abort fail-closed on iteration 0 with zero wasted rebuilds.
pub(super) fn collect_unattributable_fn_isolation_ids(
    workspace_root: &Path,
    diagnostics: &[Diagnostic],
    attribution_map: &WorkspaceAttributionMap,
    already_disabled: &BTreeSet<MutantId>,
) -> BTreeSet<MutantId> {
    let mut isolated = BTreeSet::new();
    for diag in diagnostics {
        if is_summary_diagnostic(diag) {
            continue;
        }
        let code = diag_code_str(diag);
        if code == Some("E0015") {
            if attribute_e0015_diagnostic(workspace_root, diag, attribution_map).is_none() {
                return BTreeSet::new();
            }
            continue;
        }
        if !attribute_single_diagnostic(workspace_root, diag, code, attribution_map).is_empty() {
            continue;
        }
        if !is_isolatable_unattributable_diagnostic(diag) {
            return BTreeSet::new();
        }

        let primary_spans: Vec<&DiagnosticSpan> =
            diag.spans.iter().filter(|s| s.is_primary).collect();
        let mut diag_ids = isolate_fn_scope_ids_for_spans(
            workspace_root,
            &primary_spans,
            attribution_map,
            already_disabled,
        );
        if diag_ids.is_empty() {
            let mut fallback: Vec<&DiagnosticSpan> =
                diag.spans.iter().filter(|s| !s.is_primary).collect();
            collect_diagnostic_child_spans(&diag.children, 0, &mut fallback);
            diag_ids = isolate_fn_scope_ids_for_spans(
                workspace_root,
                &fallback,
                attribution_map,
                already_disabled,
            );
        }
        isolated.extend(diag_ids);
    }
    isolated
}
