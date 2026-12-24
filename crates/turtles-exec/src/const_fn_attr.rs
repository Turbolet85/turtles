//! Bounded, fail-closed `E0015` diagnostic-to-`StrippedConstFnContext` attribution.
//!
//! Combines two deterministic signals:
//! - **Signal A (free functions):** inspects `rustc`'s child note spans
//!   (`"function `<name>` is not const"`) up to `MAX_DIAGNOSTIC_CHILD_DEPTH`
//!   and matches them against `StrippedConstFnContext::overlaps_sig`. If a
//!   child definition note exists and points to an unstripped function,
//!   attribution fails closed immediately (`None`).
//! - **Signal B (associated functions & methods):** parses the backticked
//!   canonical callee path from `rustc`'s primary `E0015` message (stripping
//!   turbofish/generic segments and normalizing package hyphens to crate
//!   underscores) and requires a unique unambiguous match in
//!   `WorkspaceAttributionMap::all_stripped_const_fns()`.

use std::collections::BTreeSet;
use std::path::Path;

use cargo_metadata::diagnostic::{Diagnostic, DiagnosticSpan};
use turtles_model::{StrippedConstFnContext, StrippedConstFnKey, WorkspaceAttributionMap};

use crate::prune::{
    MAX_DIAGNOSTIC_CHILD_DEPTH, MAX_MACRO_EXPANSION_DEPTH, normalize_diagnostic_file_path,
};

const ASSOCIATED_PREFIX: &str = "cannot call non-const associated function `";
const METHOD_PREFIX: &str = "cannot call non-const method `";
const FUNCTION_PREFIX: &str = "cannot call non-const function `";
const MAX_CALLEE_ANGLE_DEPTH: usize = 128;

enum SignalAResult {
    Matched(Vec<StrippedConstFnContext>),
    UnstrippedOrExceeded,
    NoChildNote,
}

/// Attributes a single `rustc` `E0015` error diagnostic to the stripped `const fn`
/// declaration(s) whose Stage-1 `const` stripping caused the error.
///
/// Returns `None` (fail closed) whenever the diagnostic is a user-authored baseline
/// `E0015`, points to an unstripped function, exceeds `MAX_DIAGNOSTIC_CHILD_DEPTH`,
/// or cannot be uniquely disambiguated.
pub(crate) fn attribute_e0015_diagnostic(
    workspace_root: &Path,
    diag: &Diagnostic,
    attribution_map: &WorkspaceAttributionMap,
) -> Option<Vec<StrippedConstFnContext>> {
    if attribution_map.stripped_const_fn_count() == 0 {
        return None;
    }

    match try_signal_a(workspace_root, diag, attribution_map) {
        SignalAResult::Matched(matched) => return Some(matched),
        SignalAResult::UnstrippedOrExceeded => return None,
        SignalAResult::NoChildNote => {}
    }

    try_signal_b(diag, attribution_map)
}

fn is_not_const_child_note(message: &str) -> bool {
    message.starts_with("function ") && message.ends_with(" is not const")
}

fn match_span_to_stripped_const_fns(
    workspace_root: &Path,
    span: &DiagnosticSpan,
    attribution_map: &WorkspaceAttributionMap,
) -> Vec<StrippedConstFnContext> {
    let mut current = span;
    let mut depth = 0usize;
    loop {
        if let Some(rel) = normalize_diagnostic_file_path(workspace_root, &current.file_name) {
            let start = current.byte_start as usize;
            let end = current.byte_end as usize;
            let hits: Vec<StrippedConstFnContext> = attribution_map
                .stripped_const_fns_for(&rel)
                .iter()
                .filter(|ctx| ctx.overlaps_sig(start, end))
                .cloned()
                .collect();
            if !hits.is_empty() {
                return hits;
            }
        }
        if depth >= MAX_MACRO_EXPANSION_DEPTH {
            return Vec::new();
        }
        let Some(expansion) = &current.expansion else {
            return Vec::new();
        };
        current = &expansion.span;
        depth += 1;
    }
}

fn try_signal_a(
    workspace_root: &Path,
    diag: &Diagnostic,
    attribution_map: &WorkspaceAttributionMap,
) -> SignalAResult {
    let mut stack: Vec<(&Diagnostic, usize)> = diag.children.iter().map(|c| (c, 0usize)).collect();
    let mut saw_not_const_note = false;
    let mut seen_keys: BTreeSet<StrippedConstFnKey> = BTreeSet::new();
    let mut matched: Vec<StrippedConstFnContext> = Vec::new();

    while let Some((child, depth)) = stack.pop() {
        if depth >= MAX_DIAGNOSTIC_CHILD_DEPTH {
            return SignalAResult::UnstrippedOrExceeded;
        }
        if is_not_const_child_note(&child.message) {
            saw_not_const_note = true;
            let mut note_matched = false;
            for span in &child.spans {
                for ctx in match_span_to_stripped_const_fns(workspace_root, span, attribution_map) {
                    note_matched = true;
                    if seen_keys.insert(ctx.key.clone()) {
                        matched.push(ctx);
                    }
                }
            }
            if !note_matched {
                // Child note explicitly points to an unstripped function; fail closed.
                return SignalAResult::UnstrippedOrExceeded;
            }
        }
        for nested in &child.children {
            stack.push((nested, depth + 1));
        }
    }

    if !saw_not_const_note {
        SignalAResult::NoChildNote
    } else if matched.is_empty() {
        SignalAResult::UnstrippedOrExceeded
    } else {
        SignalAResult::Matched(matched)
    }
}

fn parse_e0015_callee_message(message: &str) -> Option<(bool, &str)> {
    let (expect_associated, rest) = if let Some(rest) = message.strip_prefix(ASSOCIATED_PREFIX) {
        (true, rest)
    } else if let Some(rest) = message.strip_prefix(METHOD_PREFIX) {
        (true, rest)
    } else {
        (false, message.strip_prefix(FUNCTION_PREFIX)?)
    };

    let close_tick = rest.find('`')?;
    let raw_callee = &rest[..close_tick];
    if raw_callee.is_empty() {
        return None;
    }
    Some((expect_associated, raw_callee))
}

fn is_valid_ident_segment(seg: &str) -> bool {
    let Some(first) = seg.chars().next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '#')
}

fn split_top_level_colons(input: &str, initial_depth: usize) -> Option<Vec<&str>> {
    let bytes = input.as_bytes();
    let mut depth = initial_depth;
    let mut seg_start = 0usize;
    let mut parts = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'<' => {
                depth = depth.checked_add(1)?;
                if depth > MAX_CALLEE_ANGLE_DEPTH {
                    return None;
                }
                i += 1;
            }
            b'>' => {
                if depth <= initial_depth {
                    return None;
                }
                depth -= 1;
                i += 1;
            }
            b':' if depth == initial_depth && i + 1 < bytes.len() && bytes[i + 1] == b':' => {
                parts.push(&input[seg_start..i]);
                i += 2;
                seg_start = i;
            }
            _ => {
                i += 1;
            }
        }
    }

    if depth != initial_depth {
        return None;
    }
    parts.push(&input[seg_start..]);
    Some(parts)
}

fn is_single_angle_group(seg: &str, initial_depth: usize) -> bool {
    let bytes = seg.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'<' || bytes[bytes.len() - 1] != b'>' {
        return false;
    }
    let mut depth = initial_depth;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'<' => {
                depth += 1;
                if depth > MAX_CALLEE_ANGLE_DEPTH {
                    return false;
                }
            }
            b'>' => {
                if depth <= initial_depth {
                    return false;
                }
                depth -= 1;
                if depth == initial_depth && idx + 1 != bytes.len() {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == initial_depth
}

fn has_top_level_as_clause(inner: &str) -> bool {
    let bytes = inner.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => depth = depth.saturating_add(1),
            b'>' => depth = depth.saturating_sub(1),
            b'a' if depth == 0
                && i > 0
                && bytes[i - 1].is_ascii_whitespace()
                && i + 2 < bytes.len()
                && bytes[i + 1] == b's'
                && bytes[i + 2].is_ascii_whitespace() =>
            {
                return true;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn strip_inline_generics(seg: &str, initial_depth: usize) -> Option<&str> {
    let Some(lt) = seg.find('<') else {
        if seg.contains('>') {
            return None;
        }
        return is_valid_ident_segment(seg).then_some(seg);
    };
    if lt == 0 {
        return None;
    }
    let head = &seg[..lt];
    let tail = &seg[lt..];
    if !is_valid_ident_segment(head) || !is_single_angle_group(tail, initial_depth) {
        return None;
    }
    Some(head)
}

fn parse_inherent_impl_type_ident(inner: &str) -> Option<&str> {
    let trimmed = inner.trim();
    if trimmed.is_empty() || has_top_level_as_clause(trimmed) {
        return None;
    }
    let path_body = trimmed.strip_prefix("::").unwrap_or(trimmed);
    let parts = split_top_level_colons(path_body, 1)?;
    let mut last_ident: Option<&str> = None;
    let mut prev_was_ident = false;

    for raw in parts {
        let part = raw.trim();
        if part.is_empty() {
            return None;
        }
        if part.starts_with('<') {
            if !prev_was_ident || !is_single_angle_group(part, 1) {
                return None;
            }
            let turbo_inner = &part[1..part.len() - 1];
            if has_top_level_as_clause(turbo_inner) {
                return None;
            }
            prev_was_ident = false;
            continue;
        }
        let ident = strip_inline_generics(part, 1)?;
        last_ident = Some(ident);
        prev_was_ident = true;
    }

    last_ident
}

fn parse_callee_segments(raw_callee: &str) -> Option<Vec<String>> {
    let trimmed = raw_callee.trim();
    if trimmed.is_empty() {
        return None;
    }
    let body = trimmed.strip_prefix("::").unwrap_or(trimmed);
    let raw_segments = split_top_level_colons(body, 0)?;
    let total = raw_segments.len();

    let mut segments: Vec<String> = Vec::with_capacity(total);
    let mut saw_inherent_impl = false;
    let mut prev_was_ident = false;

    for (idx, raw_seg) in raw_segments.into_iter().enumerate() {
        let seg = raw_seg.trim();
        if seg.is_empty() {
            return None;
        }
        if seg.starts_with('<') {
            if !is_single_angle_group(seg, 0) {
                return None;
            }
            let inner = &seg[1..seg.len() - 1];
            if let Some(impl_rest) = inner.strip_prefix("impl ") {
                if saw_inherent_impl || idx + 1 == total {
                    return None;
                }
                let base_ident = parse_inherent_impl_type_ident(impl_rest)?;
                segments.push(base_ident.to_owned());
                saw_inherent_impl = true;
                prev_was_ident = false;
            } else {
                // Trait-qualified paths like `<Foo as Bar>::baz` are never stripped in Stage 1.
                if !prev_was_ident || has_top_level_as_clause(inner) {
                    return None;
                }
                prev_was_ident = false;
            }
            continue;
        }
        let ident = strip_inline_generics(seg, 0)?;
        segments.push(ident.to_owned());
        prev_was_ident = true;
    }

    if segments.first().map(String::as_str) == Some("crate") {
        segments.remove(0);
    }
    if segments.is_empty() {
        return None;
    }
    Some(segments)
}

fn try_signal_b(
    diag: &Diagnostic,
    attribution_map: &WorkspaceAttributionMap,
) -> Option<Vec<StrippedConstFnContext>> {
    let (expect_associated, raw_callee) = parse_e0015_callee_message(&diag.message)?;
    let callee_segs = parse_callee_segments(raw_callee)?;
    if expect_associated && callee_segs.len() < 2 {
        return None;
    }
    let callee_fn = callee_segs.last()?.as_str();

    let callee_refs: Vec<&str> = callee_segs.iter().map(String::as_str).collect();

    let mut exact_full: Vec<&StrippedConstFnContext> = Vec::new();
    let mut exact_rel: Vec<&StrippedConstFnContext> = Vec::new();
    let mut suffix_matches: Vec<&StrippedConstFnContext> = Vec::new();
    let mut crate_reexport_suffix: Vec<&StrippedConstFnContext> = Vec::new();
    let mut crate_reexport_type_fn: Vec<&StrippedConstFnContext> = Vec::new();

    for ctx in attribution_map.all_stripped_const_fns() {
        if ctx.is_associated != expect_associated || ctx.fn_name != callee_fn {
            continue;
        }

        let crate_idents = attribution_map.crate_idents_for(&ctx.package_name);
        let rel_segs: Vec<&str> = ctx
            .canonical_path
            .split("::")
            .filter(|s| !s.is_empty())
            .collect();

        let matches_exact_full = crate_idents.iter().any(|ident| {
            callee_refs.len() == rel_segs.len() + 1
                && callee_refs[0] == ident.as_str()
                && callee_refs[1..] == rel_segs[..]
        });
        if matches_exact_full {
            exact_full.push(ctx);
            continue;
        }
        if callee_refs == rel_segs {
            exact_rel.push(ctx);
            continue;
        }
        let matches_suffix =
            callee_refs.len() <= rel_segs.len() && rel_segs.ends_with(&callee_refs);
        if matches_suffix {
            suffix_matches.push(ctx);
            continue;
        }
        if callee_refs.len() >= 2 && crate_idents.contains(callee_refs[0]) {
            if rel_segs.ends_with(&callee_refs[1..]) {
                crate_reexport_suffix.push(ctx);
            } else if expect_associated
                && callee_refs.len() >= 3
                && rel_segs.len() >= 2
                && rel_segs[rel_segs.len() - 2..] == callee_refs[callee_refs.len() - 2..]
            {
                crate_reexport_type_fn.push(ctx);
            }
        }
    }

    if !exact_full.is_empty() {
        return (exact_full.len() == 1).then(|| vec![exact_full[0].clone()]);
    }
    if !exact_rel.is_empty() {
        return (exact_rel.len() == 1).then(|| vec![exact_rel[0].clone()]);
    }
    if !suffix_matches.is_empty() {
        return (suffix_matches.len() == 1).then(|| vec![suffix_matches[0].clone()]);
    }
    if !crate_reexport_suffix.is_empty() {
        return (crate_reexport_suffix.len() == 1).then(|| vec![crate_reexport_suffix[0].clone()]);
    }
    if crate_reexport_type_fn.len() == 1 {
        return Some(vec![crate_reexport_type_fn[0].clone()]);
    }
    None
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
