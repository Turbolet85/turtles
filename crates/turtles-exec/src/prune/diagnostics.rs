//! Diagnostic span resolution, `E0277` `Default`-trait classifiers, and `AttributedHit` builders.

use std::collections::BTreeSet;
use std::path::Path;

use cargo_metadata::diagnostic::{Diagnostic, DiagnosticSpan};
use turtles_model::{
    AttributionSpan, DEFAULT_MAX_DIAGNOSTIC_BYTES, FnValuePrologueContext, MutantId,
    MutantSpanKind, REDACTED_EXTERNAL_PATH, WorkspaceAttributionMap, WorkspaceRelPath,
    sanitize_diagnostic_with_paths, strip_backtrace_lines,
};

use super::{MAX_DIAGNOSTIC_CHILD_DEPTH, MAX_MACRO_EXPANSION_DEPTH};
use crate::workspace::lexical_relative;

#[derive(Clone)]
pub(super) struct ResolvedSpan {
    pub(super) file: WorkspaceRelPath,
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) line_start: usize,
    pub(super) line_end: usize,
    pub(super) is_move_origin: bool,
}

#[derive(Clone, Copy)]
pub(super) struct DiagMeta {
    pub(super) is_e0369: bool,
    pub(super) is_e0308: bool,
    pub(super) is_default_e0277: bool,
    pub(super) line_range: Option<(usize, usize)>,
}

pub(super) struct AttributedHit {
    pub(super) file: WorkspaceRelPath,
    pub(super) span: AttributionSpan,
    pub(super) ids: BTreeSet<MutantId>,
    pub(super) is_wrapper_fallback: bool,
    pub(super) is_e0369: bool,
    pub(super) is_e0308: bool,
    pub(super) is_default_e0277: bool,
    pub(super) line_range: Option<(usize, usize)>,
    pub(super) outermost_wrapper: Option<AttributionSpan>,
}

pub(super) struct ChildResolvedSpan {
    pub(super) span: ResolvedSpan,
    pub(super) is_callee_bound: bool,
}

pub(super) type NarrowedArmHit = (WorkspaceRelPath, AttributionSpan, MutantId, (usize, usize));

pub(super) fn is_tier2b_attributable_code(diag: &Diagnostic) -> bool {
    let Some(code) = diag.code.as_ref().map(|c| c.code.as_str()) else {
        return false;
    };
    matches!(
        code,
        "E0277"
            | "E0308"
            | "E0369"
            | "E0599"
            | "E0282"
            | "E0283"
            | "E0284"
            | "E0600"
            | "E0605"
            | "E0614"
            | "E0716"
            | "E0507"
            | "E0382"
            | "E0596"
            | "E0597"
            | "E0502"
            | "E0505"
    )
}

pub(super) fn is_cascade_tolerable_code(diag: &Diagnostic) -> bool {
    let Some(code) = diag.code.as_ref().map(|c| c.code.as_str()) else {
        return false;
    };
    matches!(
        code,
        "E0277"
            | "E0308"
            | "E0369"
            | "E0599"
            | "E0282"
            | "E0283"
            | "E0284"
            | "E0600"
            | "E0605"
            | "E0614"
    )
}

pub(super) fn diag_code_str(diag: &Diagnostic) -> Option<&str> {
    diag.code.as_ref().map(|c| c.code.as_str())
}

pub(super) fn is_e0382_move_origin_label(label: Option<&str>) -> bool {
    let Some(label) = label else {
        return false;
    };
    if label.starts_with("move occurs because") {
        return false;
    }
    label.contains("moved here") || label.contains("moved due to") || label.contains("moved into")
}

fn text_mentions_default_trait(text: &str) -> bool {
    const PATTERNS: &[&str] = &[
        ": Default`",
        "::Default`",
        "trait `Default`",
        "trait `core::default::Default`",
        "trait `std::default::Default`",
        "implement `Default`",
        "implement `core::default::Default`",
        "implement `std::default::Default`",
    ];
    PATTERNS.iter().any(|pat| text.contains(pat))
}

fn diagnostic_text_mentions_default(diag: &Diagnostic) -> bool {
    text_mentions_default_trait(&diag.message)
        || diag
            .spans
            .iter()
            .filter_map(|s| s.label.as_deref())
            .any(text_mentions_default_trait)
}

pub(super) fn is_default_trait_e0277(diag: &Diagnostic) -> bool {
    if diag_code_str(diag) != Some("E0277") {
        return false;
    }
    if diagnostic_text_mentions_default(diag) {
        return true;
    }

    let mut stack: Vec<(&Diagnostic, usize)> = diag.children.iter().map(|c| (c, 0usize)).collect();
    while let Some((child, depth)) = stack.pop() {
        if depth >= MAX_DIAGNOSTIC_CHILD_DEPTH {
            continue;
        }
        if diagnostic_text_mentions_default(child) {
            return true;
        }
        for nested in &child.children {
            stack.push((nested, depth + 1));
        }
    }
    false
}

pub(super) fn collect_child_resolved_spans(
    workspace_root: &Path,
    children: &[Diagnostic],
    attribution_map: &WorkspaceAttributionMap,
    depth: usize,
    inherited_callee_bound: bool,
    out: &mut Vec<ChildResolvedSpan>,
    any_callee_bound_note: &mut bool,
) {
    if depth >= MAX_DIAGNOSTIC_CHILD_DEPTH {
        return;
    }
    for child in children {
        let child_msg_callee_bound =
            inherited_callee_bound || child.message.starts_with("required by a bound in ");
        if child_msg_callee_bound {
            *any_callee_bound_note = true;
        }
        for span in &child.spans {
            let span_callee_bound = child_msg_callee_bound
                || span
                    .label
                    .as_deref()
                    .is_some_and(|lbl| lbl.starts_with("required by this bound in "));
            if span_callee_bound {
                *any_callee_bound_note = true;
            }
            if let Some(resolved) = resolve_workspace_span(workspace_root, span, attribution_map) {
                out.push(ChildResolvedSpan {
                    span: resolved,
                    is_callee_bound: span_callee_bound,
                });
            }
        }
        collect_child_resolved_spans(
            workspace_root,
            &child.children,
            attribution_map,
            depth + 1,
            child_msg_callee_bound,
            out,
            any_callee_bound_note,
        );
    }
}

pub(super) fn matching_fn_context_for_wrapper<'a>(
    attribution_map: &'a WorkspaceAttributionMap,
    file: &WorkspaceRelPath,
    wrapper: &AttributionSpan,
) -> Option<&'a FnValuePrologueContext> {
    attribution_map.fn_contexts_for(file).iter().find(|ctx| {
        ctx.prologue_start_byte == wrapper.start_byte && ctx.prologue_end_byte == wrapper.end_byte
    })
}

pub(super) fn outermost_enclosing_wrapper(
    attribution_map: &WorkspaceAttributionMap,
    file: &WorkspaceRelPath,
    start: usize,
    end: usize,
) -> Option<AttributionSpan> {
    attribution_map
        .enclosing_wrappers(file, start, end)
        .into_iter()
        .rfind(|w| w.contains_range(start, end))
        .cloned()
}

pub(super) fn fn_context_default_hit(
    attribution_map: &WorkspaceAttributionMap,
    file: &WorkspaceRelPath,
    ctx: &FnValuePrologueContext,
    line_range: Option<(usize, usize)>,
) -> AttributedHit {
    let outermost_wrapper = outermost_enclosing_wrapper(
        attribution_map,
        file,
        ctx.prologue_start_byte,
        ctx.prologue_end_byte,
    );
    AttributedHit {
        file: file.clone(),
        span: AttributionSpan {
            start_byte: ctx.prologue_start_byte,
            end_byte: ctx.prologue_end_byte,
            kind: MutantSpanKind::NodeWrapper(ctx.all_prologue_ids.clone()),
        },
        ids: ctx.default_fallback_ids.iter().copied().collect(),
        is_wrapper_fallback: false,
        is_e0369: false,
        is_e0308: false,
        is_default_e0277: true,
        line_range,
        outermost_wrapper,
    }
}

pub(super) fn arm_hit_for_span(
    attribution_map: &WorkspaceAttributionMap,
    file: &WorkspaceRelPath,
    arm_span: &AttributionSpan,
    id: MutantId,
    meta: DiagMeta,
) -> AttributedHit {
    let enclosing = attribution_map
        .enclosing_wrappers(file, arm_span.start_byte, arm_span.end_byte)
        .into_iter()
        .next()
        .cloned()
        .unwrap_or_else(|| arm_span.clone());
    let outermost_wrapper = outermost_enclosing_wrapper(
        attribution_map,
        file,
        arm_span.start_byte,
        arm_span.end_byte,
    );
    AttributedHit {
        file: file.clone(),
        span: enclosing,
        ids: BTreeSet::from([id]),
        is_wrapper_fallback: false,
        is_e0369: meta.is_e0369,
        is_e0308: meta.is_e0308,
        is_default_e0277: meta.is_default_e0277,
        line_range: meta.line_range,
        outermost_wrapper,
    }
}

pub(super) fn wide_arms_fallback_hit(
    attribution_map: &WorkspaceAttributionMap,
    file: &WorkspaceRelPath,
    arms: &[&AttributionSpan],
    meta: DiagMeta,
) -> AttributedHit {
    let mut ids = BTreeSet::new();
    let mut min_start = usize::MAX;
    let mut max_end = 0usize;
    for arm in arms {
        if let MutantSpanKind::Arm(id) = arm.kind {
            ids.insert(id);
        }
        let enclosing = attribution_map
            .enclosing_wrappers(file, arm.start_byte, arm.end_byte)
            .into_iter()
            .next()
            .unwrap_or(arm);
        min_start = min_start.min(enclosing.start_byte);
        max_end = max_end.max(enclosing.end_byte);
    }
    let wrapper_ids: Vec<MutantId> = ids.iter().copied().collect();
    let outermost_wrapper = outermost_enclosing_wrapper(attribution_map, file, min_start, max_end);
    AttributedHit {
        file: file.clone(),
        span: AttributionSpan {
            start_byte: min_start,
            end_byte: max_end,
            kind: MutantSpanKind::NodeWrapper(wrapper_ids),
        },
        ids,
        is_wrapper_fallback: true,
        is_e0369: meta.is_e0369,
        is_e0308: meta.is_e0308,
        is_default_e0277: meta.is_default_e0277,
        line_range: meta.line_range,
        outermost_wrapper,
    }
}

pub(super) fn wrapper_fallback_hit(
    attribution_map: &WorkspaceAttributionMap,
    file: &WorkspaceRelPath,
    wrapper: &AttributionSpan,
    ids: &[MutantId],
    meta: DiagMeta,
) -> AttributedHit {
    let outermost_wrapper =
        outermost_enclosing_wrapper(attribution_map, file, wrapper.start_byte, wrapper.end_byte);
    AttributedHit {
        file: file.clone(),
        span: wrapper.clone(),
        ids: ids.iter().copied().collect(),
        is_wrapper_fallback: true,
        is_e0369: meta.is_e0369,
        is_e0308: meta.is_e0308,
        is_default_e0277: meta.is_default_e0277,
        line_range: meta.line_range,
        outermost_wrapper,
    }
}

pub(super) fn match_e0382_move_origin_wrapper_in_spans(
    attribution_map: &WorkspaceAttributionMap,
    spans: &[ResolvedSpan],
) -> Vec<AttributedHit> {
    let mut hits = Vec::new();
    for span in spans {
        if !span.is_move_origin {
            continue;
        }
        if let Some(wrapper) = attribution_map
            .enclosing_wrappers(&span.file, span.start, span.end)
            .into_iter()
            .next()
            && let MutantSpanKind::NodeWrapper(ids) = &wrapper.kind
            && !ids.is_empty()
        {
            let meta = DiagMeta {
                is_e0369: false,
                is_e0308: false,
                is_default_e0277: false,
                line_range: Some((span.line_start, span.line_end)),
            };
            hits.push(wrapper_fallback_hit(
                attribution_map,
                &span.file,
                wrapper,
                ids,
                meta,
            ));
        }
    }
    hits
}

pub(super) fn collect_sig_overlap_hits(
    map: &WorkspaceAttributionMap,
    spans: &[ResolvedSpan],
) -> Vec<AttributedHit> {
    let mut hits = Vec::new();
    for span in spans {
        for fn_ctx in map.fn_contexts_for(&span.file) {
            if !fn_ctx.default_fallback_ids.is_empty() && fn_ctx.overlaps_sig(span.start, span.end)
            {
                hits.push(fn_context_default_hit(
                    map,
                    &span.file,
                    fn_ctx,
                    Some((span.line_start, span.line_end)),
                ));
            }
        }
    }
    hits
}

pub(super) fn collect_subset_arm_hits(
    attribution_map: &WorkspaceAttributionMap,
    candidate_spans: &[ResolvedSpan],
    allowed_ids: &BTreeSet<MutantId>,
) -> Vec<NarrowedArmHit> {
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();
    for span in candidate_spans {
        for arm in attribution_map.overlapping_arms(&span.file, span.start, span.end) {
            if let MutantSpanKind::Arm(id) = arm.kind
                && allowed_ids.contains(&id)
                && seen.insert(id)
            {
                hits.push((
                    span.file.clone(),
                    arm.clone(),
                    id,
                    (span.line_start, span.line_end),
                ));
            }
        }
    }
    hits
}

pub(super) fn is_summary_diagnostic(diag: &Diagnostic) -> bool {
    diag.code.is_none()
        && diag.spans.is_empty()
        && (diag.message.starts_with("aborting due to ")
            || diag.message.starts_with("could not compile "))
}

pub(super) fn resolve_workspace_span(
    workspace_root: &Path,
    span: &DiagnosticSpan,
    attribution_map: &WorkspaceAttributionMap,
) -> Option<ResolvedSpan> {
    let mut current = span;
    let mut depth = 0usize;
    let mut fallback_ws: Option<ResolvedSpan> = None;
    let orig_move_origin = is_e0382_move_origin_label(span.label.as_deref());
    loop {
        if let Some(rel) = normalize_diagnostic_file_path(workspace_root, &current.file_name)
            && attribution_map.spans_for(&rel).is_some()
        {
            let start = current.byte_start as usize;
            let end = current.byte_end as usize;
            let resolved = ResolvedSpan {
                file: rel.clone(),
                start,
                end,
                line_start: current.line_start,
                line_end: current.line_end,
                is_move_origin: orig_move_origin
                    || is_e0382_move_origin_label(current.label.as_deref()),
            };
            let hits_mutant = !attribution_map
                .overlapping_arms(&rel, start, end)
                .is_empty()
                || !attribution_map
                    .enclosing_wrappers(&rel, start, end)
                    .is_empty();
            if hits_mutant {
                return Some(resolved);
            }
            fallback_ws = Some(resolved);
        }
        if depth >= MAX_MACRO_EXPANSION_DEPTH {
            return fallback_ws;
        }
        let Some(expansion) = &current.expansion else {
            return fallback_ws;
        };
        current = &expansion.span;
        depth += 1;
    }
}

fn normalize_lexical_rel_posix(posix: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    for seg in posix.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            normal => stack.push(normal),
        }
    }
    if stack.is_empty() {
        return None;
    }
    Some(stack.join("/"))
}

pub(crate) fn normalize_diagnostic_file_path(
    workspace_root: &Path,
    raw_file_name: &str,
) -> Option<WorkspaceRelPath> {
    let posix = raw_file_name.replace('\\', "/");
    if posix.starts_with('/')
        || (posix.len() >= 2
            && posix.as_bytes()[0].is_ascii_alphabetic()
            && posix.as_bytes()[1] == b':')
    {
        let rel = match lexical_relative(workspace_root, Path::new(raw_file_name)) {
            Some(rel) => rel,
            None => lexical_relative(workspace_root, Path::new(&posix))?,
        };
        return WorkspaceRelPath::try_from(rel).ok();
    }
    let normalized = normalize_lexical_rel_posix(&posix)?;
    WorkspaceRelPath::try_from(normalized).ok()
}

fn is_escaping_non_placeholder_path(raw_file_name: &str) -> bool {
    let trimmed = raw_file_name.trim();
    if trimmed.is_empty() || trimmed.starts_with('<') {
        return false;
    }
    let posix = trimmed.replace('\\', "/");
    posix.starts_with('/')
        || (posix.len() >= 2
            && posix.as_bytes()[0].is_ascii_alphabetic()
            && posix.as_bytes()[1] == b':')
        || posix.split('/').any(|seg| seg == "..")
}

fn format_span_source_loc(workspace_root: &Path, span: &DiagnosticSpan) -> Option<String> {
    let mut current = span;
    let mut depth = 0usize;
    let mut fallback_external = false;
    loop {
        if !current.file_name.starts_with('<') {
            if let Some(rel) = normalize_diagnostic_file_path(workspace_root, &current.file_name) {
                return if current.line_start > 0 {
                    Some(format!(
                        "{}:{line}",
                        rel.as_str(),
                        line = current.line_start
                    ))
                } else {
                    Some(rel.as_str().to_owned())
                };
            }
            if is_escaping_non_placeholder_path(&current.file_name) {
                fallback_external = true;
            }
        }
        if depth >= MAX_MACRO_EXPANSION_DEPTH {
            break;
        }
        let Some(expansion) = &current.expansion else {
            break;
        };
        current = &expansion.span;
        depth += 1;
    }
    fallback_external.then(|| REDACTED_EXTERNAL_PATH.to_owned())
}

fn best_diagnostic_source_loc(workspace_root: &Path, diag: &Diagnostic) -> Option<String> {
    let mut fallback_external: Option<String> = None;
    for span in diag
        .spans
        .iter()
        .filter(|s| s.is_primary)
        .chain(diag.spans.iter().filter(|s| !s.is_primary))
    {
        if let Some(loc) = format_span_source_loc(workspace_root, span) {
            if loc == REDACTED_EXTERNAL_PATH {
                if fallback_external.is_none() {
                    fallback_external = Some(loc);
                }
            } else {
                return Some(loc);
            }
        }
    }
    fallback_external
}

/// Formats an unattributable compile-error diagnostic with sanitized crate target and
/// POSIX workspace-relative `file:line` attribution placed strictly ahead of
/// `DEFAULT_MAX_DIAGNOSTIC_BYTES`, while scrubbing escaping paths, secrets, control
/// sequences, and backtraces.
pub(crate) fn format_unattributable_diagnostic_detail(
    workspace_root: &Path,
    diag: &Diagnostic,
    crate_target: Option<&str>,
) -> String {
    let clean_crate = crate_target
        .map(|t| sanitize_diagnostic_with_paths(t, Some(workspace_root), 64))
        .filter(|s| !s.is_empty());
    let source_loc = best_diagnostic_source_loc(workspace_root, diag);
    let no_bt = strip_backtrace_lines(&diag.message);
    let clean_msg =
        sanitize_diagnostic_with_paths(&no_bt, Some(workspace_root), DEFAULT_MAX_DIAGNOSTIC_BYTES);

    let combined = match (clean_crate.as_deref(), source_loc.as_deref()) {
        (Some(crate_name), Some(loc)) if !clean_msg.is_empty() => {
            format!("{crate_name} ({loc}): {clean_msg}")
        }
        (Some(crate_name), Some(loc)) => format!("{crate_name} ({loc})"),
        (None, Some(loc)) if !clean_msg.is_empty() => format!("{loc}: {clean_msg}"),
        (None, Some(loc)) => loc.to_owned(),
        (Some(crate_name), None) if !clean_msg.is_empty() => format!("{crate_name}: {clean_msg}"),
        (Some(crate_name), None) => crate_name.to_owned(),
        (None, None) => clean_msg,
    };

    sanitize_diagnostic_with_paths(
        &combined,
        Some(workspace_root),
        DEFAULT_MAX_DIAGNOSTIC_BYTES,
    )
}

fn span_is_include_asset_macro(span: &DiagnosticSpan) -> bool {
    let mut current = span;
    let mut depth = 0usize;
    while let Some(expansion) = &current.expansion {
        let name = expansion.macro_decl_name.as_str();
        if matches!(name, "include_str!" | "include_bytes!" | "include!")
            || name.starts_with("include_str")
            || name.starts_with("include_bytes")
        {
            return true;
        }
        if depth >= MAX_MACRO_EXPANSION_DEPTH {
            break;
        }
        current = &expansion.span;
        depth += 1;
    }
    false
}

/// Returns `true` when an unattributable diagnostic is eligible for bounded
/// innermost-`MutatedFnScope` isolation. Excludes `E0015` and missing compile-time
/// asset inclusions (`include_str!`/`include_bytes!` `"couldn't read "`) so baseline
/// errors abort fail-closed immediately on iteration 0.
pub(super) fn is_isolatable_unattributable_diagnostic(diag: &Diagnostic) -> bool {
    if diag_code_str(diag) == Some("E0015") {
        return false;
    }
    if diag.code.is_none()
        && (diag.message.starts_with("couldn't read ")
            || diag.spans.iter().any(span_is_include_asset_macro))
    {
        return false;
    }
    true
}

pub(super) fn resolve_workspace_span_for_fn_scope(
    workspace_root: &Path,
    span: &DiagnosticSpan,
    attribution_map: &WorkspaceAttributionMap,
) -> Option<(WorkspaceRelPath, usize, usize)> {
    let mut current = span;
    let mut depth = 0usize;
    let mut fallback_ws: Option<(WorkspaceRelPath, usize, usize)> = None;
    loop {
        if !current.file_name.starts_with('<')
            && let Some(rel) = normalize_diagnostic_file_path(workspace_root, &current.file_name)
        {
            let start = current.byte_start as usize;
            let end = current.byte_end as usize;
            if !attribution_map
                .enclosing_mutated_fn_scopes(&rel, start, end)
                .is_empty()
            {
                return Some((rel, start, end));
            }
            if fallback_ws.is_none() {
                fallback_ws = Some((rel, start, end));
            }
        }
        if depth >= MAX_MACRO_EXPANSION_DEPTH {
            return fallback_ws;
        }
        let Some(expansion) = &current.expansion else {
            return fallback_ws;
        };
        current = &expansion.span;
        depth += 1;
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use cargo_metadata::diagnostic::{Diagnostic, DiagnosticSpan};
    use serde_json::json;

    use super::{MAX_MACRO_EXPANSION_DEPTH, is_isolatable_unattributable_diagnostic};

    fn make_span_with_macro(macro_name: &str, nested: Option<DiagnosticSpan>) -> DiagnosticSpan {
        let base_json = json!({
            "file_name": "src/lib.rs",
            "byte_start": 0,
            "byte_end": 10,
            "line_start": 1,
            "line_end": 1,
            "column_start": 1,
            "column_end": 11,
            "is_primary": true,
            "text": [],
            "label": null,
            "suggested_replacement": null,
            "suggestion_applicability": null,
            "expansion": {
                "span": {
                    "file_name": "src/lib.rs",
                    "byte_start": 0,
                    "byte_end": 10,
                    "line_start": 1,
                    "line_end": 1,
                    "column_start": 1,
                    "column_end": 11,
                    "is_primary": true,
                    "text": [],
                    "label": null,
                    "suggested_replacement": null,
                    "suggestion_applicability": null,
                    "expansion": null
                },
                "macro_decl_name": macro_name,
                "def_site_span": null
            }
        });
        let mut span: DiagnosticSpan = serde_json::from_value(base_json).unwrap();
        if let (Some(inner), Some(exp)) = (nested, span.expansion.as_deref_mut()) {
            exp.span = inner;
        }
        span
    }

    #[test]
    fn is_isolatable_excludes_include_asset_macros_and_bounds_expansion_depth() {
        for macro_name in [
            "include_str!",
            "include_bytes!",
            "include!",
            "include_str",
            "include_bytes",
        ] {
            let diag: Diagnostic = serde_json::from_value(json!({
                "message": "missing asset",
                "code": null,
                "level": "error",
                "spans": [serde_json::to_value(make_span_with_macro(macro_name, None)).unwrap()],
                "children": [],
                "rendered": null
            }))
            .unwrap();
            assert!(
                !is_isolatable_unattributable_diagnostic(&diag),
                "{macro_name} must not be isolatable"
            );
        }

        let benign: Diagnostic = serde_json::from_value(json!({
            "message": "type mismatch",
            "code": null,
            "level": "error",
            "spans": [serde_json::to_value(make_span_with_macro("custom_macro!", None)).unwrap()],
            "children": [],
            "rendered": null
        }))
        .unwrap();
        assert!(is_isolatable_unattributable_diagnostic(&benign));

        // Build an expansion chain exceeding MAX_MACRO_EXPANSION_DEPTH without an include macro.
        let mut deep = make_span_with_macro("custom_macro!", None);
        for _ in 0..=MAX_MACRO_EXPANSION_DEPTH {
            deep = make_span_with_macro("custom_macro!", Some(deep));
        }
        let deep_diag: Diagnostic = serde_json::from_value(json!({
            "message": "deep macro error",
            "code": null,
            "level": "error",
            "spans": [serde_json::to_value(deep).unwrap()],
            "children": [],
            "rendered": null
        }))
        .unwrap();
        assert!(is_isolatable_unattributable_diagnostic(&deep_diag));
    }
}
