//! Plain-text, pipe-safe, ANSI/OSC-free native human audit report renderer and
//! canonical JSON summary renderer.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use turtles_model::{
    DEFAULT_MAX_DIAGNOSTIC_BYTES, DryRunPreview, ExecutionMode, OutcomeRecord, RunReport, Verdict,
    normalize_relative_posix_paths_in_text, sanitize_diagnostic_fragment,
    sanitize_diagnostic_with_paths,
};

use crate::ReportError;

/// Maximum number of unique `file:line` locations displayed on the `--format human`
/// `cache_misses_timeout:` breakdown line before summarizing overflow as `+<R> more`.
pub const MAX_HUMAN_TIMEOUT_MISS_LOCATIONS: usize = 5;

fn sanitize(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

fn sanitize_posix_location_file(raw: &str) -> String {
    let scrubbed = sanitize_diagnostic_with_paths(raw, None, DEFAULT_MAX_DIAGNOSTIC_BYTES);
    normalize_relative_posix_paths_in_text(&scrubbed).replace('\\', "/")
}

fn format_timeout_miss_breakdown_line(
    outcomes: &[OutcomeRecord],
    cache_misses: u64,
) -> Option<String> {
    if cache_misses == 0 {
        return None;
    }

    let mut total_uncached_timeouts = 0usize;
    let mut by_location: BTreeMap<(String, u32), usize> = BTreeMap::new();
    for outcome in outcomes {
        if !outcome.cached && outcome.verdict == Verdict::Timeout {
            total_uncached_timeouts = total_uncached_timeouts.saturating_add(1);
            let file = sanitize_posix_location_file(outcome.file.as_str());
            *by_location.entry((file, outcome.line)).or_insert(0) += 1;
        }
    }
    if total_uncached_timeouts == 0 {
        return None;
    }

    let attributed = u64::try_from(total_uncached_timeouts)
        .unwrap_or(u64::MAX)
        .min(cache_misses);

    let mut entries: Vec<((String, u32), usize)> = by_location.into_iter().collect();
    entries.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.0.cmp(&b.0.0))
            .then_with(|| a.0.1.cmp(&b.0.1))
    });

    let mut parts: Vec<String> = entries
        .iter()
        .take(MAX_HUMAN_TIMEOUT_MISS_LOCATIONS)
        .map(|((file, line), count)| {
            if *count > 1 {
                format!("{file}:{line} ({count}x)")
            } else {
                format!("{file}:{line}")
            }
        })
        .collect();
    let overflow = entries
        .len()
        .saturating_sub(MAX_HUMAN_TIMEOUT_MISS_LOCATIONS);
    if overflow > 0 {
        parts.push(format!("+{overflow} more"));
    }

    Some(format!(
        "cache_misses_timeout: {attributed}/{cache_misses} misses from uncached timeout sites (timeouts are never cached; top locations: {})",
        parts.join(", ")
    ))
}

const fn execution_mode_str(mode: ExecutionMode) -> &'static str {
    mode.as_str()
}

const fn verdict_str(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Caught => "caught",
        Verdict::Missed => "missed",
        Verdict::NoCoverage => "no_coverage",
        Verdict::Timeout => "timeout",
        Verdict::Unviable => "unviable",
        Verdict::Equivalent => "equivalent",
        Verdict::Declined => "declined",
    }
}

/// Build-pruning and cache summary metrics rendered alongside a [`RunReport`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunSummaryMetrics {
    pub prune_rounds: u32,
    pub build_duration_ms: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
}

/// Renders a deterministic, pipe-safe, ANSI/OSC-free plain-text audit summary over a
/// [`RunReport`] and its [`OutcomeRecord`] slice.
pub fn render_human_report(report: &RunReport, outcomes: &[OutcomeRecord]) -> String {
    render_human_report_with_summary(report, outcomes, None)
}

/// Renders a deterministic, pipe-safe, ANSI/OSC-free plain-text audit summary over a
/// [`RunReport`], its [`OutcomeRecord`] slice, and optional [`RunSummaryMetrics`].
pub fn render_human_report_with_summary(
    report: &RunReport,
    outcomes: &[OutcomeRecord],
    summary: Option<&RunSummaryMetrics>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "turtles mutation report (schema v{}, mode: {}, exit: {})",
        report.schema_version,
        execution_mode_str(report.execution_mode),
        report.exit_code.as_i32()
    );

    let _ = write!(
        out,
        "baseline: ready={} passed={} tests={} duration_ms={}",
        report.baseline.ready,
        report.baseline.passed,
        report.baseline.tests_total,
        report.baseline.duration_ms
    );
    if !report.baseline.failed_tests.is_empty() {
        let _ = write!(out, " failed={}", report.baseline.failed_tests.len());
    }
    if !report.baseline.excluded_flaky_tests.is_empty() {
        let _ = write!(
            out,
            " excluded_flaky={}",
            report.baseline.excluded_flaky_tests.len()
        );
    }
    out.push('\n');

    if let Some(metrics) = summary {
        let _ = writeln!(
            out,
            "build: prune_rounds={} duration_ms={}",
            metrics.prune_rounds, metrics.build_duration_ms
        );
        let _ = writeln!(
            out,
            "cache: hits={} misses={}",
            metrics.cache_hits, metrics.cache_misses
        );
        if let Some(breakdown) = format_timeout_miss_breakdown_line(outcomes, metrics.cache_misses)
        {
            let _ = writeln!(out, "{breakdown}");
        }
    }

    let packages: Vec<String> = report.scope.packages.iter().map(|p| sanitize(p)).collect();
    let _ = write!(
        out,
        "scope: packages=[{}] diff_scoped={}",
        packages.join(", "),
        report.scope.diff_scoped
    );
    if !report.scope.test_packages.is_empty() {
        let vals: Vec<String> = report
            .scope
            .test_packages
            .iter()
            .map(|p| sanitize(p))
            .collect();
        let _ = write!(out, " test_packages=[{}]", vals.join(", "));
    }
    if report.scope.test_workspace {
        let _ = write!(out, " test_workspace=true");
    }
    if !report.scope.features.is_empty() {
        let vals: Vec<String> = report.scope.features.iter().map(|f| sanitize(f)).collect();
        let _ = write!(out, " features=[{}]", vals.join(", "));
    }
    if report.scope.all_features {
        let _ = write!(out, " all_features=true");
    }
    if report.scope.no_default_features {
        let _ = write!(out, " no_default_features=true");
    }
    if !report.scope.files.is_empty() {
        let files: Vec<String> = report
            .scope
            .files
            .iter()
            .map(|f| sanitize(f.as_str()))
            .collect();
        let _ = write!(out, " files=[{}]", files.join(", "));
    }
    if !report.scope.exclude_files.is_empty() {
        let vals: Vec<String> = report
            .scope
            .exclude_files
            .iter()
            .map(|p| sanitize(p.as_str()))
            .collect();
        let _ = write!(out, " exclude_files=[{}]", vals.join(", "));
    }
    if !report.scope.include_re.is_empty() {
        let vals: Vec<String> = report
            .scope
            .include_re
            .iter()
            .map(|p| sanitize(p.as_str()))
            .collect();
        let _ = write!(out, " include_re=[{}]", vals.join(", "));
    }
    if !report.scope.exclude_re.is_empty() {
        let vals: Vec<String> = report
            .scope
            .exclude_re
            .iter()
            .map(|p| sanitize(p.as_str()))
            .collect();
        let _ = write!(out, " exclude_re=[{}]", vals.join(", "));
    }
    if !report.scope.test_filters.is_empty() {
        let vals: Vec<String> = report
            .scope
            .test_filters
            .iter()
            .map(|p| sanitize(p.as_str()))
            .collect();
        let _ = write!(out, " test_filters=[{}]", vals.join(", "));
    }
    if !report.scope.exclude_tests.is_empty() {
        let vals: Vec<String> = report
            .scope
            .exclude_tests
            .iter()
            .map(|p| sanitize(p.as_str()))
            .collect();
        let _ = write!(out, " exclude_tests=[{}]", vals.join(", "));
    }
    if !report.scope.operators.is_empty() {
        let vals: Vec<&str> = report.scope.operators.iter().map(|f| f.as_str()).collect();
        let _ = write!(out, " operators=[{}]", vals.join(", "));
    }
    if !report.scope.exclude_operators.is_empty() {
        let vals: Vec<&str> = report
            .scope
            .exclude_operators
            .iter()
            .map(|f| f.as_str())
            .collect();
        let _ = write!(out, " exclude_operators=[{}]", vals.join(", "));
    }
    if report.scope.test_lib {
        let _ = write!(out, " test_lib=true");
    }
    if !report.scope.test_targets.is_empty() {
        let vals: Vec<String> = report
            .scope
            .test_targets
            .iter()
            .map(|t| sanitize(t))
            .collect();
        let _ = write!(out, " test_targets=[{}]", vals.join(", "));
    }
    if !report.scope.weak_mutation_enabled {
        let _ = write!(out, " weak_mutation=false");
    }
    if let Some(min_score) = report.scope.min_score {
        let _ = write!(out, " min_score={min_score}");
    }
    if report.scope.timeout_as_caught {
        let _ = write!(out, " timeout_as_caught=true");
    }
    if let Some(manifest_path) = &report.scope.manifest_path {
        let _ = write!(out, " manifest_path={}", sanitize(manifest_path.as_str()));
    }
    if !report.scope.extra_sibling_assets.is_empty() {
        let vals: Vec<String> = report
            .scope
            .extra_sibling_assets
            .iter()
            .map(|p| sanitize(p))
            .collect();
        let _ = write!(out, " extra_sibling_assets=[{}]", vals.join(", "));
    }
    if let Some(shard) = report.scope.shard {
        let _ = write!(out, " shard={shard}");
    }
    out.push('\n');

    let v = &report.verdicts;
    let _ = writeln!(
        out,
        "verdicts: total={} caught={} missed={} no_coverage={} timeout={} unviable={} equivalent={} declined={}",
        report.total,
        v.caught,
        v.missed,
        v.no_coverage,
        v.timeout,
        v.unviable,
        v.equivalent,
        v.declined
    );

    let formula = sanitize(&report.score_formula);
    let scored = v.scorable_total();
    let effective_caught = if report.scope.timeout_as_caught {
        v.caught.saturating_add(v.timeout)
    } else {
        v.caught
    };
    match report.mutation_score {
        Some(pct) => {
            let _ = writeln!(
                out,
                "score: {pct:.1}% ({effective_caught}/{scored}) [{formula}]"
            );
        }
        None => {
            let _ = writeln!(out, "score: n/a (0/0) [{formula}]");
        }
    }
    let format_opt_pct = |val: Option<f64>| match val {
        Some(pct) => format!("{pct:.1}%"),
        None => "n/a".to_owned(),
    };
    let _ = writeln!(
        out,
        "score_parity: killed_including_timeout={} caught_over_tested={}",
        format_opt_pct(report.killed_including_timeout),
        format_opt_pct(report.caught_over_tested),
    );

    let s = &report.skips_by_category;
    let _ = writeln!(
        out,
        "skips: total={} (const_context={}, array_length={}, pattern={}, match_guard={}, unsafe_block={}, macro_invocation={}, non_switchable_operator={}, disjoint_bitflag={}, inactive_cfg={}, fn_value_excluded={}, non_default_return={})",
        s.total(),
        s.const_context,
        s.array_length,
        s.pattern,
        s.match_guard,
        s.unsafe_block,
        s.macro_invocation,
        s.non_switchable_operator,
        s.disjoint_bitflag,
        s.inactive_cfg,
        s.fn_value_excluded,
        s.non_default_return
    );

    let e = &report.excluded_targets;
    let _ = writeln!(
        out,
        "excluded_targets: total={} (proc_macro={}, custom_build={}, test={}, example={}, bench={}, inline_test_items={})",
        e.total(),
        e.proc_macro,
        e.custom_build,
        e.test,
        e.example,
        e.bench,
        e.inline_test_items
    );

    if !report.user_exclusions.is_empty() {
        let ux = &report.user_exclusions;
        let _ = write!(
            out,
            "user_exclusions: files={} file_sites={} regex_sites={}",
            ux.files_excluded, ux.file_sites_excluded, ux.regex_sites_excluded
        );
        if ux.include_re_sites_excluded > 0 {
            let _ = write!(out, " include_re_sites={}", ux.include_re_sites_excluded);
        }
        out.push('\n');
    }

    let cf = &report.const_fallback;
    if cf.const_fns_stripped > 0
        || cf.const_fns_restored_e0015 > 0
        || cf.fallback_mutants_executed > 0
        || cf.fallback_e0080_caught > 0
        || cf.fallback_unviable > 0
        || cf.fallback_timeouts > 0
    {
        let _ = writeln!(
            out,
            "const_fallback: stripped={} restored_e0015={} executed={} e0080_caught={} unviable={} timeouts={}",
            cf.const_fns_stripped,
            cf.const_fns_restored_e0015,
            cf.fallback_mutants_executed,
            cf.fallback_e0080_caught,
            cf.fallback_unviable,
            cf.fallback_timeouts
        );
    }

    let wm = &report.weak_mutation;
    if !wm.enabled || wm.probed_sites > 0 {
        let _ = writeln!(
            out,
            "weak_mutation: enabled={} probed={} infected={} short_circuited={} ipc_fallback={}",
            wm.enabled,
            wm.probed_sites,
            wm.infected_sites,
            wm.uninfected_short_circuited,
            wm.ipc_fallback_full_exec
        );
    }

    if let Some(gate) = &report.verification_gate {
        let actual = match gate.actual_score {
            Some(pct) => format!("{pct:.1}%"),
            None => "n/a".to_owned(),
        };
        let _ = writeln!(
            out,
            "verification_gate: status={} min_score={:.1}% actual_score={actual}",
            gate.status,
            gate.min_score.get()
        );
    }

    if let Some(series_break) = &report.score_series_break {
        let reasons: Vec<&str> = series_break.reasons.iter().map(|r| r.as_str()).collect();
        let _ = writeln!(
            out,
            "score_series_break: {} -> {} (reasons: {})",
            series_break.previous_series_id.as_str(),
            series_break.current_series_id.as_str(),
            reasons.join(", ")
        );
    }

    if let Some(reason) = &report.declined_reason {
        let _ = writeln!(out, "declined_reason: {}", sanitize(reason));
    }

    let mut actionable: Vec<&OutcomeRecord> = outcomes
        .iter()
        .filter(|o| {
            matches!(
                o.verdict,
                Verdict::Missed | Verdict::NoCoverage | Verdict::Timeout | Verdict::Declined
            )
        })
        .collect();
    actionable.sort_by(|a, b| {
        a.file
            .as_str()
            .cmp(b.file.as_str())
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.mutant_id.cmp(&b.mutant_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });

    if !actionable.is_empty() {
        out.push_str("findings:\n");
        for rec in actionable {
            let file = sanitize(rec.file.as_str());
            let op = sanitize(&rec.operator);
            let rep = sanitize(&rec.replacement);
            let _ = write!(
                out,
                "  [{}] {}:{} {} -> {}",
                verdict_str(rec.verdict),
                file,
                rec.line,
                op,
                rep
            );
            if let Some(col) = rec.column {
                let _ = write!(out, " (col {col})");
            }
            if let Some(reason) = &rec.status_reason {
                let _ = write!(out, " — {}", sanitize(reason));
            }
            out.push('\n');
        }
    }

    out
}

/// Validates and renders a [`RunReport`] as canonical pretty-printed UTF-8 JSON ending with `\n`.
pub fn render_json_report(report: &RunReport) -> Result<String, ReportError> {
    let mut json = report.to_json_pretty()?;
    json.push('\n');
    Ok(json)
}

/// Renders a deterministic, pipe-safe, ANSI/OSC-free plain-text dry-run preview over
/// a [`DryRunPreview`] with workspace-relative POSIX paths.
pub fn render_human_preview(preview: &DryRunPreview) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "turtles mutation preview (schema v{}, mode: {})",
        preview.schema_version,
        execution_mode_str(preview.scope.mode),
    );

    let packages: Vec<String> = preview.scope.packages.iter().map(|p| sanitize(p)).collect();
    let _ = write!(
        out,
        "scope: packages=[{}] diff_scoped={}",
        packages.join(", "),
        preview.scope.diff_scoped
    );
    if !preview.scope.test_packages.is_empty() {
        let vals: Vec<String> = preview
            .scope
            .test_packages
            .iter()
            .map(|p| sanitize(p))
            .collect();
        let _ = write!(out, " test_packages=[{}]", vals.join(", "));
    }
    if preview.scope.test_workspace {
        let _ = write!(out, " test_workspace=true");
    }
    if !preview.scope.features.is_empty() {
        let vals: Vec<String> = preview.scope.features.iter().map(|f| sanitize(f)).collect();
        let _ = write!(out, " features=[{}]", vals.join(", "));
    }
    if preview.scope.all_features {
        let _ = write!(out, " all_features=true");
    }
    if preview.scope.no_default_features {
        let _ = write!(out, " no_default_features=true");
    }
    if !preview.scope.files.is_empty() {
        let vals: Vec<String> = preview
            .scope
            .files
            .iter()
            .map(|f| sanitize(f.as_str()))
            .collect();
        let _ = write!(out, " files=[{}]", vals.join(", "));
    }
    if !preview.scope.exclude_files.is_empty() {
        let vals: Vec<String> = preview
            .scope
            .exclude_files
            .iter()
            .map(|p| sanitize(p.as_str()))
            .collect();
        let _ = write!(out, " exclude_files=[{}]", vals.join(", "));
    }
    if !preview.scope.include_re.is_empty() {
        let vals: Vec<String> = preview
            .scope
            .include_re
            .iter()
            .map(|p| sanitize(p.as_str()))
            .collect();
        let _ = write!(out, " include_re=[{}]", vals.join(", "));
    }
    if !preview.scope.exclude_re.is_empty() {
        let vals: Vec<String> = preview
            .scope
            .exclude_re
            .iter()
            .map(|p| sanitize(p.as_str()))
            .collect();
        let _ = write!(out, " exclude_re=[{}]", vals.join(", "));
    }
    if !preview.scope.test_filters.is_empty() {
        let vals: Vec<String> = preview
            .scope
            .test_filters
            .iter()
            .map(|p| sanitize(p.as_str()))
            .collect();
        let _ = write!(out, " test_filters=[{}]", vals.join(", "));
    }
    if !preview.scope.exclude_tests.is_empty() {
        let vals: Vec<String> = preview
            .scope
            .exclude_tests
            .iter()
            .map(|p| sanitize(p.as_str()))
            .collect();
        let _ = write!(out, " exclude_tests=[{}]", vals.join(", "));
    }
    if !preview.scope.operators.is_empty() {
        let vals: Vec<&str> = preview.scope.operators.iter().map(|f| f.as_str()).collect();
        let _ = write!(out, " operators=[{}]", vals.join(", "));
    }
    if !preview.scope.exclude_operators.is_empty() {
        let vals: Vec<&str> = preview
            .scope
            .exclude_operators
            .iter()
            .map(|f| f.as_str())
            .collect();
        let _ = write!(out, " exclude_operators=[{}]", vals.join(", "));
    }
    if preview.scope.test_lib {
        let _ = write!(out, " test_lib=true");
    }
    if !preview.scope.test_targets.is_empty() {
        let vals: Vec<String> = preview
            .scope
            .test_targets
            .iter()
            .map(|t| sanitize(t))
            .collect();
        let _ = write!(out, " test_targets=[{}]", vals.join(", "));
    }
    if !preview.scope.weak_mutation_enabled {
        let _ = write!(out, " weak_mutation=false");
    }
    if let Some(min_score) = preview.scope.min_score {
        let _ = write!(out, " min_score={min_score}");
    }
    if preview.scope.timeout_as_caught {
        let _ = write!(out, " timeout_as_caught=true");
    }
    if let Some(manifest_path) = &preview.scope.manifest_path {
        let _ = write!(out, " manifest_path={}", sanitize(manifest_path.as_str()));
    }
    if !preview.scope.extra_sibling_assets.is_empty() {
        let vals: Vec<String> = preview
            .scope
            .extra_sibling_assets
            .iter()
            .map(|p| sanitize(p))
            .collect();
        let _ = write!(out, " extra_sibling_assets=[{}]", vals.join(", "));
    }
    if let Some(shard) = preview.scope.shard {
        let _ = write!(out, " shard={shard}");
    }
    out.push('\n');

    let _ = writeln!(
        out,
        "files: in_scope={} excluded={}",
        preview.in_scope_files.len(),
        preview.excluded_files.len()
    );
    let _ = writeln!(
        out,
        "mutants: candidates={} excluded_sites={}",
        preview.candidate_mutants.len(),
        preview.excluded_sites.len()
    );
    let ux = &preview.user_exclusions;
    let _ = write!(
        out,
        "user_exclusions: files={} file_sites={} regex_sites={}",
        ux.files_excluded, ux.file_sites_excluded, ux.regex_sites_excluded
    );
    if ux.include_re_sites_excluded > 0 {
        let _ = write!(out, " include_re_sites={}", ux.include_re_sites_excluded);
    }
    out.push('\n');

    let s = &preview.skips_by_category;
    let _ = writeln!(
        out,
        "skips: total={} (const_context={}, array_length={}, pattern={}, match_guard={}, unsafe_block={}, macro_invocation={}, non_switchable_operator={}, disjoint_bitflag={}, inactive_cfg={}, fn_value_excluded={})",
        s.total(),
        s.const_context,
        s.array_length,
        s.pattern,
        s.match_guard,
        s.unsafe_block,
        s.macro_invocation,
        s.non_switchable_operator,
        s.disjoint_bitflag,
        s.inactive_cfg,
        s.fn_value_excluded
    );

    let e = &preview.excluded_targets;
    let _ = writeln!(
        out,
        "excluded_targets: total={} (proc_macro={}, custom_build={}, test={}, example={}, bench={}, inline_test_items={})",
        e.total(),
        e.proc_macro,
        e.custom_build,
        e.test,
        e.example,
        e.bench,
        e.inline_test_items
    );

    if preview.would_decline {
        let _ = writeln!(out, "would_decline: true");
        if let Some(reason) = &preview.declined_reason {
            let _ = writeln!(out, "declined_reason: {}", sanitize(reason));
        }
    }

    if !preview.in_scope_files.is_empty() {
        out.push_str("in_scope_files:\n");
        for file in &preview.in_scope_files {
            let _ = writeln!(out, "  {}", sanitize(file.as_str()));
        }
    }

    if !preview.skips_by_file.is_empty() {
        out.push_str("skips_by_file:\n");
        for (file, fs) in &preview.skips_by_file {
            let _ = writeln!(
                out,
                "  {}: total={} (const_context={}, array_length={}, pattern={}, match_guard={}, unsafe_block={}, macro_invocation={}, non_switchable_operator={}, disjoint_bitflag={}, inactive_cfg={}, fn_value_excluded={}, non_default_return={})",
                sanitize(file.as_str()),
                fs.total(),
                fs.const_context,
                fs.array_length,
                fs.pattern,
                fs.match_guard,
                fs.unsafe_block,
                fs.macro_invocation,
                fs.non_switchable_operator,
                fs.disjoint_bitflag,
                fs.inactive_cfg,
                fs.fn_value_excluded,
                fs.non_default_return,
            );
        }
    }

    if !preview.excluded_files.is_empty() {
        out.push_str("excluded_files:\n");
        for file in &preview.excluded_files {
            let _ = writeln!(out, "  {}", sanitize(file.as_str()));
        }
    }

    if !preview.excluded_sites.is_empty() {
        out.push_str("excluded_sites:\n");
        for site in &preview.excluded_sites {
            let _ = writeln!(
                out,
                "  [{}] {}:{}:{} {} {} -> {}",
                site.reason.as_str(),
                sanitize(site.file.as_str()),
                site.line,
                site.column,
                sanitize(&site.enclosing_item_path),
                sanitize(&site.operator),
                sanitize(&site.replacement),
            );
        }
    }

    if !preview.candidate_mutants.is_empty() {
        out.push_str("candidates:\n");
        for site in &preview.candidate_mutants {
            let _ = writeln!(
                out,
                "  {}:{}:{} {} {} -> {}",
                sanitize(site.file.as_str()),
                site.line,
                site.column,
                sanitize(&site.enclosing_item_path),
                sanitize(&site.operator),
                sanitize(&site.replacement),
            );
        }
    }

    out
}

/// Validates and renders a [`DryRunPreview`] as canonical pretty-printed UTF-8 JSON ending with `\n`.
pub fn render_json_preview(preview: &DryRunPreview) -> Result<String, ReportError> {
    let mut json = preview.to_json_pretty()?;
    json.push('\n');
    Ok(json)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use turtles_model::{
        BaselineSummary, CanonicalTestKey, ConstFallbackSummary, DEFAULT_SCORE_FORMULA,
        ExcludedTargetsSummary, ExecutionMode, ExitCode, Fingerprint, GateStatus, MutantId,
        OUTCOME_SCHEMA_VERSION, OutcomeRecord, REPORT_SCHEMA_VERSION, Rfc3339Utc, RunReport,
        RunScope, ScoreSeriesBreak, ScoreSeriesBreakReason, ScoreThreshold, ShardSpec,
        SkipsByCategory, Verdict, VerdictSummary, VerificationGate, WeakMutationSummary,
        WorkspaceRelPath,
    };

    use super::{
        MAX_HUMAN_TIMEOUT_MISS_LOCATIONS, RunSummaryMetrics, render_human_report,
        render_human_report_with_summary, render_json_report, sanitize_posix_location_file,
        verdict_str,
    };
    use crate::ReportError;

    fn sample_report() -> RunReport {
        RunReport {
            schema_version: REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::try_from("2026-12-04T08:00:00Z").unwrap(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code: ExitCode::MissedMutant,
            baseline: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 4,
                failed_tests: vec![CanonicalTestKey::try_from("demo::tests::f1").unwrap()],
                excluded_flaky_tests: vec![
                    CanonicalTestKey::try_from("demo::tests::flaky1").unwrap(),
                ],
                duration_ms: 42,
            },
            scope: RunScope {
                mode: ExecutionMode::SingleBuildSchemata,
                shard: Some(ShardSpec::new(1, 2).unwrap()),
                shard_viable_total: None,
                shard_set_digest: None,
                packages: vec!["demo\x1b[31m".to_owned()],
                test_packages: vec![],
                test_workspace: false,
                features: vec![],
                all_features: false,
                no_default_features: false,
                files: vec![WorkspaceRelPath::try_from("src/lib.rs").unwrap()],
                exclude_files: vec![],
                include_re: vec![],
                exclude_re: vec![],
                test_filters: vec![],
                exclude_tests: vec![],
                operators: vec![],
                exclude_operators: vec![],
                diff_scoped: true,
                test_targets: vec![],
                test_lib: false,
                weak_mutation_enabled: true,
                min_score: None,
                timeout_as_caught: false,
                manifest_path: None,
                extra_sibling_assets: vec![],
            },
            verdicts: VerdictSummary {
                caught: 2,
                missed: 1,
                no_coverage: 1,
                timeout: 1,
                unviable: 1,
                equivalent: 1,
                declined: 1,
            },
            total: 8,
            score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
            mutation_score: Some(40.0),
            killed_including_timeout: Some(60.0),
            caught_over_tested: Some(200.0 / 3.0),
            skips_by_category: SkipsByCategory {
                disjoint_bitflag: 2,
                inactive_cfg: 3,
                fn_value_excluded: 4,
                non_default_return: 1,
                ..SkipsByCategory::default()
            },
            excluded_targets: ExcludedTargetsSummary::default(),
            user_exclusions: turtles_model::UserExclusionSummary::default(),
            score_series_break: Some(ScoreSeriesBreak {
                previous_series_id: Fingerprint::try_from("1".repeat(64)).unwrap(),
                current_series_id: Fingerprint::try_from("2".repeat(64)).unwrap(),
                reasons: vec![ScoreSeriesBreakReason::SkipRuleChanged],
            }),
            declined_reason: Some("budget exceeded".to_owned()),
            equivalent_ids: vec![],
            operator_set_digest: None,
            skip_rule_version: None,
            const_fallback: ConstFallbackSummary::default(),
            weak_mutation: WeakMutationSummary::default(),
            verification_gate: None,
        }
    }

    #[test]
    fn render_human_and_json_cover_all_sections_and_strip_ansi_osc() {
        let report = sample_report();
        let outcomes = vec![
            OutcomeRecord {
                schema_version: OUTCOME_SCHEMA_VERSION,
                mutant_id: Some(MutantId::try_from(1).unwrap()),
                fingerprint: Fingerprint::try_from("a".repeat(64)).unwrap(),
                cache_key: None,
                file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
                line: 5,
                column: Some(9),
                end_line: Some(5),
                end_column: Some(14),
                operator: "+".to_owned(),
                replacement: "-".to_owned(),
                verdict: Verdict::Caught,
                duration_ms: 10,
                killing_test: None,
                reaching_tests: vec![],
                cached: false,
                status_reason: None,
                source_snippet: Some("a + b".to_owned()),
                enclosing_item_path: Some("add".to_owned()),
                execution_mode: ExecutionMode::SingleBuildSchemata,
                not_infected: false,
            },
            OutcomeRecord {
                schema_version: OUTCOME_SCHEMA_VERSION,
                mutant_id: Some(MutantId::try_from(2).unwrap()),
                fingerprint: Fingerprint::try_from("b".repeat(64)).unwrap(),
                cache_key: None,
                file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
                line: 8,
                column: Some(4),
                end_line: Some(8),
                end_column: Some(9),
                operator: "\x1b[31m==\x1b[0m".to_owned(),
                replacement: "!=".to_owned(),
                verdict: Verdict::Missed,
                duration_ms: 12,
                killing_test: None,
                reaching_tests: vec![],
                cached: false,
                status_reason: None,
                source_snippet: Some("a == b".to_owned()),
                enclosing_item_path: Some("eq".to_owned()),
                execution_mode: ExecutionMode::SingleBuildSchemata,
                not_infected: false,
            },
            OutcomeRecord {
                schema_version: OUTCOME_SCHEMA_VERSION,
                mutant_id: None,
                fingerprint: Fingerprint::try_from("c".repeat(64)).unwrap(),
                cache_key: None,
                file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
                line: 12,
                column: None,
                end_line: None,
                end_column: None,
                operator: "*".to_owned(),
                replacement: "/".to_owned(),
                verdict: Verdict::Declined,
                duration_ms: 0,
                killing_test: None,
                reaching_tests: vec![],
                cached: false,
                status_reason: Some("cap hit".to_owned()),
                source_snippet: Some("a * b".to_owned()),
                enclosing_item_path: Some("mul".to_owned()),
                execution_mode: ExecutionMode::SingleBuildSchemata,
                not_infected: false,
            },
        ];

        let human = render_human_report(&report, &outcomes);
        assert!(!human.contains('\x1b'));
        assert!(!human.contains('\x07'));
        assert!(
            human.contains(
                "turtles mutation report (schema v4, mode: single_build_schemata, exit: 2)"
            )
        );
        assert!(human.contains("failed=1 excluded_flaky=1"));
        assert!(human.contains("files=[src/lib.rs]"));
        assert!(human.contains("shard=1/2"));
        assert!(human.contains("score: 40.0% (2/5) [caught / viable]"));
        assert!(
            human.contains("score_parity: killed_including_timeout=60.0% caught_over_tested=66.7%")
        );
        assert!(human.contains(
            "disjoint_bitflag=2, inactive_cfg=3, fn_value_excluded=4, non_default_return=1"
        ));
        assert!(human.contains("score_series_break:"));
        assert!(human.contains("declined_reason: budget exceeded"));
        assert!(human.contains("[missed] src/lib.rs:8 == -> != (col 4)"));
        assert!(human.contains("[declined] src/lib.rs:12 * -> / — cap hit"));

        // Zero-scored report with no optional sections or findings.
        let minimal = RunReport {
            baseline: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 1,
                failed_tests: vec![],
                excluded_flaky_tests: vec![],
                duration_ms: 1,
            },
            scope: RunScope {
                shard: None,
                files: vec![],
                ..report.scope.clone()
            },
            verdicts: VerdictSummary::default(),
            total: 0,
            score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
            mutation_score: None,
            killed_including_timeout: None,
            caught_over_tested: None,
            score_series_break: None,
            declined_reason: None,
            ..report.clone()
        };
        let min_human = render_human_report(&minimal, &[]);
        assert!(!min_human.contains("files=["));
        assert!(min_human.contains("score: n/a (0/0) [caught / viable]"));
        assert!(
            min_human.contains("score_parity: killed_including_timeout=n/a caught_over_tested=n/a")
        );
        assert!(!min_human.contains("findings:"));

        // JSON rendering + invalid schema rejection.
        let json = render_json_report(&minimal).unwrap();
        assert!(json.ends_with('\n'));
        assert!(json.contains("\"schema_version\": 4"));

        let mut invalid = minimal;
        invalid.schema_version = 99;
        assert!(matches!(
            render_json_report(&invalid),
            Err(ReportError::Schema(_))
        ));

        for (v, expected) in [
            (Verdict::Caught, "caught"),
            (Verdict::Missed, "missed"),
            (Verdict::NoCoverage, "no_coverage"),
            (Verdict::Timeout, "timeout"),
            (Verdict::Unviable, "unviable"),
            (Verdict::Equivalent, "equivalent"),
            (Verdict::Declined, "declined"),
        ] {
            assert_eq!(verdict_str(v), expected);
        }
    }

    #[test]
    fn render_human_with_summary_covers_none_zero_and_mixed_cache_metrics() {
        let report = sample_report();

        let without_summary = render_human_report_with_summary(&report, &[], None);
        assert_eq!(without_summary, render_human_report(&report, &[]));
        assert!(!without_summary.contains("\nbuild:"));
        assert!(!without_summary.contains("\ncache:"));

        let zero_summary = RunSummaryMetrics::default();
        let zero_rendered = render_human_report_with_summary(&report, &[], Some(&zero_summary));
        assert!(zero_rendered.contains("build: prune_rounds=0 duration_ms=0\n"));
        assert!(zero_rendered.contains("cache: hits=0 misses=0\n"));
        assert!(!zero_rendered.contains('\x1b'));
        assert!(!zero_rendered.contains('\x07'));

        let mixed = RunSummaryMetrics {
            prune_rounds: 2,
            build_duration_ms: 487,
            cache_hits: 3,
            cache_misses: 5,
        };
        let mixed_rendered = render_human_report_with_summary(&report, &[], Some(&mixed));
        let lines: Vec<&str> = mixed_rendered.lines().collect();
        let baseline_idx = lines
            .iter()
            .position(|l| l.starts_with("baseline:"))
            .expect("baseline line");
        assert_eq!(
            lines[baseline_idx + 1],
            "build: prune_rounds=2 duration_ms=487"
        );
        assert_eq!(lines[baseline_idx + 2], "cache: hits=3 misses=5");
        assert!(lines[baseline_idx + 3].starts_with("scope:"));
    }

    #[test]
    fn v5_render_export_human_report_renders_schema_v4_modes_fallback_weak_and_gate() {
        let mut report = sample_report();
        report.execution_mode = ExecutionMode::TwoStageHybrid;
        report.scope.mode = ExecutionMode::TwoStageHybrid;
        report.scope.test_targets = vec!["int_alpha".to_owned()];
        report.scope.weak_mutation_enabled = true;
        report.scope.min_score = Some(ScoreThreshold::try_from(80.0).unwrap());
        report.scope.manifest_path =
            Some(WorkspaceRelPath::try_from("crates/a/Cargo.toml").unwrap());
        report.scope.extra_sibling_assets = vec!["../shared/fixtures".to_owned()];
        report.const_fallback = ConstFallbackSummary {
            const_fns_stripped: 2,
            const_fns_restored_e0015: 1,
            fallback_mutants_executed: 3,
            fallback_e0080_caught: 1,
            fallback_unviable: 0,
            fallback_timeouts: 0,
        };
        report.weak_mutation = WeakMutationSummary {
            enabled: true,
            probed_sites: 5,
            infected_sites: 3,
            uninfected_short_circuited: 1,
            ipc_fallback_full_exec: 1,
        };
        report.verification_gate = Some(VerificationGate {
            min_score: ScoreThreshold::try_from(80.0).unwrap(),
            actual_score: Some(40.0),
            status: GateStatus::Failed,
        });

        let rendered = render_human_report(&report, &[]);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\x07'));
        assert!(
            rendered
                .contains("turtles mutation report (schema v4, mode: two_stage_hybrid, exit: 2)")
        );
        assert!(rendered.contains("test_targets=[int_alpha]"));
        assert!(rendered.contains("min_score=80"));
        assert!(rendered.contains("manifest_path=crates/a/Cargo.toml"));
        assert!(rendered.contains("extra_sibling_assets=[../shared/fixtures]"));
        assert!(rendered.contains(
            "const_fallback: stripped=2 restored_e0015=1 executed=3 e0080_caught=1 unviable=0 timeouts=0"
        ));
        assert!(rendered.contains(
            "weak_mutation: enabled=true probed=5 infected=3 short_circuited=1 ipc_fallback=1"
        ));
        assert!(
            rendered
                .contains("verification_gate: status=failed min_score=80.0% actual_score=40.0%")
        );
    }

    fn timeout_outcome(id: u32, file: &str, line: u32, cached: bool) -> OutcomeRecord {
        OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(MutantId::try_from(id).unwrap()),
            fingerprint: Fingerprint::try_from(format!("{id:064x}")).unwrap(),
            cache_key: None,
            file: WorkspaceRelPath::try_from(file).unwrap(),
            line,
            column: Some(1),
            end_line: Some(line),
            end_column: Some(2),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            verdict: Verdict::Timeout,
            duration_ms: 500,
            killing_test: None,
            reaching_tests: vec![],
            cached,
            status_reason: Some("timed out".to_owned()),
            source_snippet: None,
            enclosing_item_path: None,
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
        }
    }

    #[test]
    fn timeout_miss_breakdown_respects_summary_cache_misses_and_caching_guards() {
        let report = sample_report();
        let uncached = vec![timeout_outcome(1, "src/slow.rs", 10, false)];

        // summary = None omits build:, cache:, and cache_misses_timeout: (e.g. turtles merge).
        let no_summary = render_human_report_with_summary(&report, &uncached, None);
        assert!(!no_summary.contains("build:"));
        assert!(!no_summary.contains("cache:"));
        assert!(!no_summary.contains("cache_misses_timeout:"));

        // cache_misses == 0 omits cache_misses_timeout: even with uncached timeouts present.
        let zero_misses = RunSummaryMetrics {
            prune_rounds: 0,
            build_duration_ms: 0,
            cache_hits: 4,
            cache_misses: 0,
        };
        let zero_out = render_human_report_with_summary(&report, &uncached, Some(&zero_misses));
        assert!(!zero_out.contains("cache_misses_timeout:"));

        // Cached-only timeout outcomes with cache_misses > 0 omit cache_misses_timeout:.
        let cached_only = vec![timeout_outcome(2, "src/cached.rs", 20, true)];
        let nonzero_misses = RunSummaryMetrics {
            prune_rounds: 0,
            build_duration_ms: 0,
            cache_hits: 2,
            cache_misses: 3,
        };
        let cached_out =
            render_human_report_with_summary(&report, &cached_only, Some(&nonzero_misses));
        assert!(cached_out.contains("cache: hits=2 misses=3\n"));
        assert!(!cached_out.contains("cache_misses_timeout:"));
    }

    #[test]
    fn timeout_miss_breakdown_orders_clamps_caps_and_preserves_timeout_as_caught() {
        assert_eq!(MAX_HUMAN_TIMEOUT_MISS_LOCATIONS, 5);
        let mut report = sample_report();
        report.scope.timeout_as_caught = true;

        let outcomes = vec![
            timeout_outcome(1, "src/z.rs", 30, false),
            timeout_outcome(2, "src/dup.rs", 12, false),
            timeout_outcome(3, "src/dup.rs", 12, false),
            timeout_outcome(4, "src/a.rs", 20, false),
            timeout_outcome(5, "src/a.rs", 5, false),
            timeout_outcome(6, "src/b.rs", 1, false),
            timeout_outcome(7, "src/c.rs", 2, false),
            timeout_outcome(8, "src/d.rs", 3, false),
            timeout_outcome(9, "src/ignored_cached.rs", 99, true),
        ];

        // Clamping: 8 uncached timeouts vs 6 cache_misses -> 6/6.
        let summary = RunSummaryMetrics {
            prune_rounds: 0,
            build_duration_ms: 0,
            cache_hits: 10,
            cache_misses: 6,
        };
        let rendered = render_human_report_with_summary(&report, &outcomes, Some(&summary));
        let lines: Vec<&str> = rendered.lines().collect();
        let cache_idx = lines
            .iter()
            .position(|l| *l == "cache: hits=10 misses=6")
            .expect("exact cache line unchanged");
        assert_eq!(
            lines[cache_idx + 1],
            "cache_misses_timeout: 6/6 misses from uncached timeout sites (timeouts are never cached; top locations: src/dup.rs:12 (2x), src/a.rs:5, src/a.rs:20, src/b.rs:1, src/c.rs:2, +2 more)"
        );
        assert!(lines[cache_idx + 2].starts_with("scope:"));
        assert!(!lines[cache_idx + 1].contains("src/ignored_cached.rs"));
    }

    #[test]
    fn sanitize_posix_location_file_scrubs_host_paths_controls_backslashes_and_secrets() {
        assert_eq!(
            sanitize_posix_location_file(r"src\sub\mod.custom"),
            "src/sub/mod.custom"
        );
        assert_eq!(
            sanitize_posix_location_file(r"C:\Users\alice\repo\src\lib.rs"),
            "<external-path>"
        );
        assert_eq!(
            sanitize_posix_location_file("/home/alice/repo/src/lib.rs"),
            "<external-path>"
        );
        let dirty = "src/\x1b[31m\x1b]8;;https://evil.test\x07\u{0085}\u{202e}lib.rs";
        let clean = sanitize_posix_location_file(dirty);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\u{0085}'));
        assert!(!clean.contains('\u{202e}'));
        assert_eq!(clean, "src/lib.rs");

        let fake_tok = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        let with_secret = format!("src/{fake_tok}.rs");
        let scrubbed_secret = sanitize_posix_location_file(&with_secret);
        assert!(!scrubbed_secret.contains(&fake_tok));
        assert!(scrubbed_secret.contains("<redacted>"));
    }
}
