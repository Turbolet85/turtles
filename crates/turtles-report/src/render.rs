//! Plain-text, pipe-safe, ANSI/OSC-free native human audit report renderer and
//! canonical JSON summary renderer.

use std::fmt::Write as _;

use turtles_model::{
    DEFAULT_MAX_DIAGNOSTIC_BYTES, DryRunPreview, ExecutionMode, OutcomeRecord, RunReport, Verdict,
    sanitize_diagnostic_fragment,
};

use crate::ReportError;

fn sanitize(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

const fn execution_mode_str(mode: ExecutionMode) -> &'static str {
    match mode {
        ExecutionMode::SingleBuildSchemata => "single_build_schemata",
    }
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
    match report.mutation_score {
        Some(pct) => {
            let _ = writeln!(out, "score: {pct:.1}% ({}/{scored}) [{formula}]", v.caught);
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
        "skips: total={} (const_context={}, array_length={}, pattern={}, match_guard={}, unsafe_block={}, macro_invocation={}, non_switchable_operator={}, disjoint_bitflag={}, inactive_cfg={})",
        s.total(),
        s.const_context,
        s.array_length,
        s.pattern,
        s.match_guard,
        s.unsafe_block,
        s.macro_invocation,
        s.non_switchable_operator,
        s.disjoint_bitflag,
        s.inactive_cfg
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
        let _ = writeln!(
            out,
            "user_exclusions: files={} file_sites={} regex_sites={}",
            ux.files_excluded, ux.file_sites_excluded, ux.regex_sites_excluded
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
    let _ = writeln!(
        out,
        "user_exclusions: files={} file_sites={} regex_sites={}",
        ux.files_excluded, ux.file_sites_excluded, ux.regex_sites_excluded
    );

    let s = &preview.skips_by_category;
    let _ = writeln!(
        out,
        "skips: total={} (const_context={}, array_length={}, pattern={}, match_guard={}, unsafe_block={}, macro_invocation={}, non_switchable_operator={}, disjoint_bitflag={}, inactive_cfg={})",
        s.total(),
        s.const_context,
        s.array_length,
        s.pattern,
        s.match_guard,
        s.unsafe_block,
        s.macro_invocation,
        s.non_switchable_operator,
        s.disjoint_bitflag,
        s.inactive_cfg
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
                "  {}: total={} (const_context={}, array_length={}, pattern={}, match_guard={}, unsafe_block={}, macro_invocation={}, non_switchable_operator={}, disjoint_bitflag={}, inactive_cfg={})",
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
        BaselineSummary, CanonicalTestKey, DEFAULT_SCORE_FORMULA, ExcludedTargetsSummary,
        ExecutionMode, ExitCode, Fingerprint, MutantId, OUTCOME_SCHEMA_VERSION, OutcomeRecord,
        REPORT_SCHEMA_VERSION, Rfc3339Utc, RunReport, RunScope, ScoreSeriesBreak,
        ScoreSeriesBreakReason, ShardSpec, SkipsByCategory, Verdict, VerdictSummary,
        WorkspaceRelPath,
    };

    use super::{
        RunSummaryMetrics, render_human_report, render_human_report_with_summary,
        render_json_report, verdict_str,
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
                exclude_re: vec![],
                test_filters: vec![],
                exclude_tests: vec![],
                diff_scoped: true,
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
            },
        ];

        let human = render_human_report(&report, &outcomes);
        assert!(!human.contains('\x1b'));
        assert!(!human.contains('\x07'));
        assert!(
            human.contains(
                "turtles mutation report (schema v3, mode: single_build_schemata, exit: 2)"
            )
        );
        assert!(human.contains("failed=1 excluded_flaky=1"));
        assert!(human.contains("files=[src/lib.rs]"));
        assert!(human.contains("shard=1/2"));
        assert!(human.contains("score: 40.0% (2/5) [caught / viable]"));
        assert!(
            human.contains("score_parity: killed_including_timeout=60.0% caught_over_tested=66.7%")
        );
        assert!(human.contains("disjoint_bitflag=2, inactive_cfg=3"));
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
        assert!(json.contains("\"schema_version\": 3"));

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
}
