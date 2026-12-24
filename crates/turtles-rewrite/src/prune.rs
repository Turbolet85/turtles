//! Workspace-level confined source loader, out-of-line non-test module discovery,
//! initial schemata workspace rewriter, and `WorkspaceResplicer` implementing
//! `turtles_model::PruneResplicer`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use tracing::info_span;
use turtles_model::{
    EquivalentsLedger, ExcludeFilePattern, ExcludeRegexPattern, Fingerprint, HostCfg,
    IncludeRegexPattern, MAX_WORKSPACE_MUTANT_SITES, MutantId, PathContainmentError,
    PreviewExclusionReason, PruneResplicer, RespliceResult, SkipsByCategory, Stage2MutantPatch,
    StrippedConstFnKey, TurtlesError, UnviableBuildError, UserExclusionKind, UserExclusionSummary,
    WorkspaceAttributionMap, WorkspaceRelPath, is_symlink_or_reparse,
    validate_no_symlink_components,
};

use crate::RewriteError;
use crate::diff::DiffScope;
use crate::exclusions::SKIP_RULE_VERSION;
use crate::operators::OperatorRegistry;
use crate::schemata::{
    MutantSite, OutOfLineModDecl, RewriteConfig, RewriteMetrics, RewritePlan, plan_file_mutations,
    rewrite_file_with_disabled, rewrite_file_with_disabled_and_restored,
    rewrite_single_mutant_const_safe,
};
use crate::source::SourceFile;

/// Production Cargo target root to rewrite inside the scratch workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteTargetRoot {
    pub package_name: String,
    pub root_file: WorkspaceRelPath,
}

/// Workspace-wide mutation rewrite configuration.
#[derive(Debug, Clone)]
pub struct WorkspaceRewriteConfig {
    pub registry: OperatorRegistry,
    pub allow_unsafe: bool,
    pub weak_mutation_enabled: bool,
    pub max_workspace_sites: u32,
    pub skip_rule_version: u32,
    pub host_cfg: Option<HostCfg>,
    pub package_active_features: BTreeMap<String, BTreeSet<String>>,
    pub package_crate_names: BTreeMap<String, BTreeSet<String>>,
}

impl Default for WorkspaceRewriteConfig {
    fn default() -> Self {
        Self {
            registry: OperatorRegistry::default_v1(),
            allow_unsafe: false,
            weak_mutation_enabled: true,
            max_workspace_sites: MAX_WORKSPACE_MUTANT_SITES,
            skip_rule_version: SKIP_RULE_VERSION,
            host_cfg: None,
            package_active_features: BTreeMap::new(),
            package_crate_names: BTreeMap::new(),
        }
    }
}

/// Optional pre-splice filtering parameters for workspace rewriting.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceFilter {
    pub files: Option<BTreeSet<WorkspaceRelPath>>,
    pub exclude_files: Vec<ExcludeFilePattern>,
    pub include_re: Vec<IncludeRegexPattern>,
    pub exclude_re: Vec<ExcludeRegexPattern>,
    pub diff_scope: Option<DiffScope>,
    pub equivalents: Option<EquivalentsLedger>,
    pub max_mutants: Option<u32>,
}

/// An in-scope mutant site suppressed pre-splice by an `.turtles/equivalents.toml` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivalentSiteMatch {
    pub site: MutantSite,
    pub reason: String,
}

/// A mutant site excluded during read-only preview or pre-splice filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewSiteExclusion {
    pub site: MutantSite,
    pub reason: PreviewExclusionReason,
}

/// Result of a read-only zero-write workspace mutation preview pass.
#[derive(Debug, Clone)]
pub struct WorkspacePreviewSummary {
    pub in_scope_files: Vec<WorkspaceRelPath>,
    pub excluded_files: Vec<WorkspaceRelPath>,
    pub excluded_sites: Vec<PreviewSiteExclusion>,
    pub candidate_sites: Vec<MutantSite>,
    pub skips_by_category: SkipsByCategory,
    pub skips_by_file: BTreeMap<WorkspaceRelPath, SkipsByCategory>,
    pub user_exclusions: UserExclusionSummary,
    pub excluded_inline_test_items: u64,
    pub diff_matched_files: u64,
    pub would_decline: bool,
    pub declined_reason: Option<String>,
}

/// Aggregate summary of an initial workspace schemata rewrite pass.
#[derive(Debug, Clone)]
pub struct WorkspaceRewriteSummary {
    pub sites: Vec<MutantSite>,
    pub probed_mutant_ids: BTreeSet<MutantId>,
    pub max_mutant_id: u32,
    pub rewritten_files: Vec<WorkspaceRelPath>,
    pub skips_by_category: SkipsByCategory,
    pub excluded_inline_test_items: u64,
    pub user_exclusions: UserExclusionSummary,
    pub attribution_map: WorkspaceAttributionMap,
    pub equivalent_matches: Vec<EquivalentSiteMatch>,
    pub out_of_diff_count: u64,
    pub diff_matched_files: u64,
    pub const_fns_stripped: u64,
}

/// Result of a filtered workspace rewrite pass, distinguishing normal splicing from
/// pre-splice `max_mutants` declining.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum WorkspaceRewriteOutcome {
    Ready {
        resplicer: WorkspaceResplicer,
        summary: WorkspaceRewriteSummary,
    },
    Declined {
        reason: String,
        max_mutants: u32,
        candidate_sites: Vec<MutantSite>,
        equivalent_matches: Vec<EquivalentSiteMatch>,
        out_of_diff_count: u64,
        skips_by_category: SkipsByCategory,
        excluded_inline_test_items: u64,
        user_exclusions: UserExclusionSummary,
    },
}

/// Result of a read-only workspace AST scan for active mutant sites and fingerprints.
#[derive(Debug, Clone)]
pub struct WorkspaceScanSummary {
    pub sites: Vec<MutantSite>,
    pub fingerprints: BTreeSet<Fingerprint>,
    pub scanned_files: Vec<WorkspaceRelPath>,
    pub skips_by_category: SkipsByCategory,
    pub excluded_inline_test_items: u64,
}

#[derive(Debug, Clone)]
struct PlannedFileEntry {
    package_name: String,
    source: SourceFile,
    plan: RewritePlan,
    active_ids: Vec<MutantId>,
    stripped_const_fn_keys: BTreeSet<StrippedConstFnKey>,
}

struct PlannedWorkspaceFile {
    package_name: String,
    source: SourceFile,
    plan: RewritePlan,
    plan_elapsed_ms: f64,
}

fn plan_workspace_files(
    workspace_root: &Path,
    targets: &[RewriteTargetRoot],
    config: &WorkspaceRewriteConfig,
) -> Result<(Vec<PlannedWorkspaceFile>, SkipsByCategory, u64), RewriteError> {
    let mut queue: VecDeque<(String, WorkspaceRelPath, bool, Vec<String>)> = VecDeque::new();
    for target in targets {
        queue.push_back((
            target.package_name.clone(),
            target.root_file.clone(),
            true,
            Vec::new(),
        ));
    }

    let mut visited: BTreeSet<WorkspaceRelPath> = BTreeSet::new();
    let mut next_id = 1u32;
    let mut skips_by_category = SkipsByCategory::default();
    let mut excluded_inline_test_items = 0u64;
    let mut planned_files: Vec<PlannedWorkspaceFile> = Vec::new();

    while let Some((package_name, rel_path, is_crate_root, file_module_path)) = queue.pop_front() {
        if !visited.insert(rel_path.clone()) {
            continue;
        }

        let started = Instant::now();
        let source = SourceFile::load_confined(workspace_root, rel_path.clone())?;
        let host_cfg = match (
            config.host_cfg.as_ref(),
            config.package_active_features.get(&package_name),
        ) {
            (Some(host), Some(feats)) => Some(host.clone().with_active_features(feats.clone())),
            (None, Some(feats)) => Some(HostCfg::default().with_active_features(feats.clone())),
            (Some(host), None) => Some(host.clone()),
            (None, None) => None,
        };
        let file_cfg = RewriteConfig {
            package_name: package_name.clone(),
            registry: config.registry.clone(),
            max_workspace_sites: config.max_workspace_sites,
            allow_unsafe: config.allow_unsafe,
            weak_mutation_enabled: config.weak_mutation_enabled,
            skip_rule_version: config.skip_rule_version,
            host_cfg,
            file_module_path: file_module_path.clone(),
        };

        let plan = plan_file_mutations(&source, &file_cfg, &mut next_id)?;
        let plan_elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

        for decl in plan.out_of_line_mods() {
            if let Some(child_rel) =
                resolve_out_of_line_mod(workspace_root, &rel_path, is_crate_root, decl)?
                && !visited.contains(&child_rel)
            {
                let mut child_mod_path = file_module_path.clone();
                child_mod_path.extend(decl.inline_mod_path.iter().cloned());
                child_mod_path.push(decl.ident.clone());
                queue.push_back((package_name.clone(), child_rel, false, child_mod_path));
            }
        }

        merge_skips(&mut skips_by_category, plan.skips());
        excluded_inline_test_items =
            excluded_inline_test_items.saturating_add(plan.excluded_test_items());

        planned_files.push(PlannedWorkspaceFile {
            package_name,
            source,
            plan,
            plan_elapsed_ms,
        });
    }

    Ok((planned_files, skips_by_category, excluded_inline_test_items))
}

fn site_line_range(source: &SourceFile, site: &MutantSite) -> (u32, u32) {
    let start_line = source
        .line_index()
        .location_of_byte(site.span.start)
        .map(|loc| loc.line)
        .unwrap_or(site.location.line);
    let text = source.text();
    let end_offset = site.span.end.min(text.len());
    let last_char_offset = if end_offset > site.span.start {
        text[..end_offset]
            .char_indices()
            .next_back()
            .map(|(idx, _)| idx)
            .unwrap_or(site.span.start)
    } else {
        site.span.start
    };
    let end_line = source
        .line_index()
        .location_of_byte(last_char_offset)
        .map(|loc| loc.line)
        .unwrap_or(start_line)
        .max(start_line);
    (start_line, end_line)
}

/// Scans all non-test production source files reachable from `targets` strictly read-only
/// (confined no-follow reads, zero disk writes) and returns all active `MutantSite`s and their
/// fingerprints for `turtles equivalent prune`.
pub fn scan_workspace_active_sites(
    workspace_root: &Path,
    targets: &[RewriteTargetRoot],
    config: &WorkspaceRewriteConfig,
) -> Result<WorkspaceScanSummary, RewriteError> {
    let span = info_span!(
        "rewrite.scan_active_sites",
        "otel.kind" = "internal",
        count = tracing::field::Empty,
    );
    let _entered = span.enter();

    let (planned_files, skips_by_category, excluded_inline_test_items) =
        plan_workspace_files(workspace_root, targets, config)?;

    let mut sites = Vec::new();
    let mut fingerprints = BTreeSet::new();
    let mut scanned_files = Vec::with_capacity(planned_files.len());
    for entry in planned_files {
        scanned_files.push(entry.source.rel_path().clone());
        for site in entry.plan.sites() {
            fingerprints.insert(site.fingerprint.clone());
            sites.push(site.clone());
        }
    }

    span.record("count", sites.len() as u64);

    Ok(WorkspaceScanSummary {
        sites,
        fingerprints,
        scanned_files,
        skips_by_category,
        excluded_inline_test_items,
    })
}

struct FilteredWorkspacePlan {
    disabled_ids: BTreeSet<MutantId>,
    in_scope_files: Vec<WorkspaceRelPath>,
    excluded_files: Vec<WorkspaceRelPath>,
    excluded_sites: Vec<PreviewSiteExclusion>,
    candidate_sites: Vec<MutantSite>,
    pub equivalent_matches: Vec<EquivalentSiteMatch>,
    pub out_of_diff_count: u64,
    pub diff_matched_files: u64,
    skips_by_category: SkipsByCategory,
    skips_by_file: BTreeMap<WorkspaceRelPath, SkipsByCategory>,
    excluded_inline_test_items: u64,
    user_exclusions: UserExclusionSummary,
    declined: Option<(u32, String)>,
}

fn apply_workspace_filter(
    planned_files: &[PlannedWorkspaceFile],
    filter: &WorkspaceFilter,
    metrics: Option<&RewriteMetrics>,
) -> FilteredWorkspacePlan {
    let mut disabled_ids: BTreeSet<MutantId> = BTreeSet::new();
    let mut in_scope_files_set: BTreeSet<WorkspaceRelPath> = BTreeSet::new();
    let mut excluded_files_set: BTreeSet<WorkspaceRelPath> = BTreeSet::new();
    let mut excluded_sites: Vec<PreviewSiteExclusion> = Vec::new();
    let mut skips_by_category = SkipsByCategory::default();
    let mut skips_by_file: BTreeMap<WorkspaceRelPath, SkipsByCategory> = BTreeMap::new();
    let mut excluded_inline_test_items = 0u64;
    let mut user_exclusions = UserExclusionSummary::default();
    let mut out_of_diff_count = 0u64;
    let mut diff_matched_files = 0u64;
    let mut active_file_mask = vec![true; planned_files.len()];

    // Step 1: Positive `-f` file allowlist.
    {
        let span = info_span!(
            "rewrite.filter_file_scope",
            "otel.kind" = "internal",
            count = tracing::field::Empty,
        );
        let _entered = span.enter();
        let mut out_of_file_scope_count = 0u64;

        if let Some(allowed_files) = &filter.files {
            for (idx, entry) in planned_files.iter().enumerate() {
                let rel_path = entry.source.rel_path();
                if !allowed_files.contains(rel_path) {
                    active_file_mask[idx] = false;
                    for site in entry.plan.sites() {
                        disabled_ids.insert(site.id);
                        out_of_file_scope_count = out_of_file_scope_count.saturating_add(1);
                    }
                }
            }
        }
        span.record("count", out_of_file_scope_count);
    }

    // Step 2: Active `--in-diff` file and line-range intersection before negative exclusions.
    if let Some(diff_scope) = &filter.diff_scope {
        let span = info_span!(
            "rewrite.filter_diff_scope",
            "otel.kind" = "internal",
            count = tracing::field::Empty,
        );
        let _entered = span.enter();
        for (idx, entry) in planned_files.iter().enumerate() {
            if !active_file_mask[idx] {
                continue;
            }
            let rel_path = entry.source.rel_path();
            if diff_scope.changed_lines_for(rel_path).is_none() {
                active_file_mask[idx] = false;
                for site in entry.plan.sites() {
                    if disabled_ids.insert(site.id) {
                        out_of_diff_count = out_of_diff_count.saturating_add(1);
                    }
                }
                continue;
            }
            diff_matched_files = diff_matched_files.saturating_add(1);
            for site in entry.plan.sites() {
                if disabled_ids.contains(&site.id) {
                    continue;
                }
                let (start_line, end_line) = site_line_range(&entry.source, site);
                if !diff_scope.matches_line_range(&site.file, start_line, end_line) {
                    disabled_ids.insert(site.id);
                    out_of_diff_count = out_of_diff_count.saturating_add(1);
                }
            }
        }
        span.record("count", out_of_diff_count);
    }

    // Step 3: Negative `--exclude-file` exclusions and per-file skip attribution over active files.
    for (idx, entry) in planned_files.iter().enumerate() {
        if !active_file_mask[idx] {
            continue;
        }
        let rel_path = entry.source.rel_path();
        let matches_exclude_file = filter
            .exclude_files
            .iter()
            .any(|pattern| pattern.is_match(rel_path));
        if matches_exclude_file {
            excluded_files_set.insert(rel_path.clone());
            user_exclusions.files_excluded = user_exclusions.files_excluded.saturating_add(1);
            for site in entry.plan.sites() {
                if disabled_ids.contains(&site.id) {
                    continue;
                }
                disabled_ids.insert(site.id);
                user_exclusions.file_sites_excluded =
                    user_exclusions.file_sites_excluded.saturating_add(1);
                excluded_sites.push(PreviewSiteExclusion {
                    site: site.clone(),
                    reason: PreviewExclusionReason::ExcludeFile,
                });
            }
            continue;
        }

        in_scope_files_set.insert(rel_path.clone());
        let file_breakdown = match &filter.diff_scope {
            Some(diff_scope) => entry.plan.skip_breakdown_for_diff(diff_scope),
            None => *entry.plan.skip_breakdown(),
        };
        let file_skips = file_breakdown.to_skips_by_category();
        merge_skips(&mut skips_by_category, &file_skips);
        if !file_skips.is_empty() {
            skips_by_file.insert(rel_path.clone(), file_skips);
        }
        excluded_inline_test_items =
            excluded_inline_test_items.saturating_add(entry.plan.excluded_test_items());
        if let Some(metrics) = metrics {
            metrics.record_skips(&file_breakdown);
        }
    }
    if let Some(metrics) = metrics {
        metrics.record_user_exclusion(
            UserExclusionKind::ExcludeFile,
            user_exclusions.file_sites_excluded,
        );
    }

    // Step 4: Positive `--include-re` allowlist matching on remaining active sites.
    if !filter.include_re.is_empty() {
        let span = info_span!(
            "rewrite.filter_include_re",
            "otel.kind" = "internal",
            count = tracing::field::Empty,
        );
        let _entered = span.enter();
        for entry in planned_files {
            for site in entry.plan.sites() {
                if disabled_ids.contains(&site.id) {
                    continue;
                }
                let qualified = format!("{}::{}", site.package, site.enclosing_item_path);
                let matched = filter
                    .include_re
                    .iter()
                    .any(|re| re.is_match(&site.enclosing_item_path) || re.is_match(&qualified));
                if !matched {
                    disabled_ids.insert(site.id);
                    user_exclusions.include_re_sites_excluded =
                        user_exclusions.include_re_sites_excluded.saturating_add(1);
                    excluded_sites.push(PreviewSiteExclusion {
                        site: site.clone(),
                        reason: PreviewExclusionReason::IncludeRe,
                    });
                }
            }
        }
        if let Some(metrics) = metrics {
            metrics.record_user_exclusion(
                UserExclusionKind::IncludeRe,
                user_exclusions.include_re_sites_excluded,
            );
        }
        span.record("count", user_exclusions.include_re_sites_excluded);
    }

    // Step 5: Negative `--exclude-re` item/function path matching on remaining active sites.
    if !filter.exclude_re.is_empty() {
        let span = info_span!(
            "rewrite.filter_exclude_re",
            "otel.kind" = "internal",
            count = tracing::field::Empty,
        );
        let _entered = span.enter();
        for entry in planned_files {
            for site in entry.plan.sites() {
                if disabled_ids.contains(&site.id) {
                    continue;
                }
                let qualified = format!("{}::{}", site.package, site.enclosing_item_path);
                let matched = filter
                    .exclude_re
                    .iter()
                    .any(|re| re.is_match(&site.enclosing_item_path) || re.is_match(&qualified));
                if matched {
                    disabled_ids.insert(site.id);
                    user_exclusions.regex_sites_excluded =
                        user_exclusions.regex_sites_excluded.saturating_add(1);
                    excluded_sites.push(PreviewSiteExclusion {
                        site: site.clone(),
                        reason: PreviewExclusionReason::ExcludeRe,
                    });
                }
            }
        }
        if let Some(metrics) = metrics {
            metrics.record_user_exclusion(
                UserExclusionKind::ExcludeRe,
                user_exclusions.regex_sites_excluded,
            );
        }
        span.record("count", user_exclusions.regex_sites_excluded);
    }

    // Step 6: `.turtles/equivalents.toml` fingerprint suppression.
    let mut equivalent_matches: Vec<EquivalentSiteMatch> = Vec::new();
    if let Some(equivalents) = &filter.equivalents {
        let span = info_span!(
            "ledger.match_equivalents",
            "otel.kind" = "internal",
            count = tracing::field::Empty,
        );
        let _entered = span.enter();
        for entry in planned_files {
            for site in entry.plan.sites() {
                if disabled_ids.contains(&site.id) {
                    continue;
                }
                if let Some(ledger_entry) = equivalents.get(&site.fingerprint) {
                    disabled_ids.insert(site.id);
                    equivalent_matches.push(EquivalentSiteMatch {
                        site: site.clone(),
                        reason: ledger_entry.reason.clone(),
                    });
                    excluded_sites.push(PreviewSiteExclusion {
                        site: site.clone(),
                        reason: PreviewExclusionReason::Equivalent,
                    });
                }
            }
        }
        span.record("count", equivalent_matches.len() as u64);
    }

    // Step 7: Candidate sites and pre-splice `max_mutants` check.
    let candidate_sites: Vec<MutantSite> = planned_files
        .iter()
        .flat_map(|entry| entry.plan.sites().iter())
        .filter(|site| !disabled_ids.contains(&site.id))
        .cloned()
        .collect();

    let declined = filter.max_mutants.and_then(|cap| {
        (candidate_sites.len() > cap as usize).then(|| {
            (
                cap,
                format!(
                    "candidate mutant count {} exceeds max_mutants {cap}",
                    candidate_sites.len()
                ),
            )
        })
    });

    FilteredWorkspacePlan {
        disabled_ids,
        in_scope_files: in_scope_files_set.into_iter().collect(),
        excluded_files: excluded_files_set.into_iter().collect(),
        excluded_sites,
        candidate_sites,
        equivalent_matches,
        out_of_diff_count,
        diff_matched_files,
        skips_by_category,
        skips_by_file,
        excluded_inline_test_items,
        user_exclusions,
        declined,
    }
}

/// Performs a strictly read-only, zero-write workspace AST scan and applies the exact same
/// deterministic filtering pipeline (`-f` -> `--in-diff` -> `--exclude-file` -> `--exclude-re`
/// -> `equivalents.toml` -> `max_mutants`) without splicing or creating any files on disk.
pub fn preview_workspace_mutations(
    workspace_root: &Path,
    targets: &[RewriteTargetRoot],
    config: &WorkspaceRewriteConfig,
    filter: &WorkspaceFilter,
) -> Result<WorkspacePreviewSummary, RewriteError> {
    let (planned_files, _, _) = plan_workspace_files(workspace_root, targets, config)?;
    let filtered = apply_workspace_filter(&planned_files, filter, None);
    let (would_decline, declined_reason) = match filtered.declined {
        Some((_, reason)) => (true, Some(reason)),
        None => (false, None),
    };
    Ok(WorkspacePreviewSummary {
        in_scope_files: filtered.in_scope_files,
        excluded_files: filtered.excluded_files,
        excluded_sites: filtered.excluded_sites,
        candidate_sites: filtered.candidate_sites,
        skips_by_category: filtered.skips_by_category,
        skips_by_file: filtered.skips_by_file,
        user_exclusions: filtered.user_exclusions,
        excluded_inline_test_items: filtered.excluded_inline_test_items,
        diff_matched_files: filtered.diff_matched_files,
        would_decline,
        declined_reason,
    })
}

/// Stateful workspace rewriter and resplicer for iterative single-build pruning.
///
/// Retains pre-parsed `RewritePlan`s per file so subsequent pruning rounds re-render
/// and write updated scratch files via `SourceFile::write_spliced_confined` without re-parsing.
#[derive(Debug, Clone)]
pub struct WorkspaceResplicer {
    scratch_workspace_root: PathBuf,
    entries: Vec<PlannedFileEntry>,
    disabled_ids: BTreeSet<MutantId>,
    restored_const_fns: BTreeSet<StrippedConstFnKey>,
    attribution_map: WorkspaceAttributionMap,
}

impl WorkspaceResplicer {
    /// Discovers all non-test production source files reachable from `targets`, rewrites
    /// them with switch-native mutant schemata into `scratch_workspace_root`, and returns
    /// both the stateful resplicer and the workspace rewrite summary.
    pub fn rewrite_workspace(
        scratch_workspace_root: &Path,
        targets: &[RewriteTargetRoot],
        config: &WorkspaceRewriteConfig,
        metrics: Option<&RewriteMetrics>,
    ) -> Result<(Self, WorkspaceRewriteSummary), RewriteError> {
        match Self::rewrite_workspace_filtered(
            scratch_workspace_root,
            targets,
            config,
            &WorkspaceFilter::default(),
            metrics,
        )? {
            WorkspaceRewriteOutcome::Ready { resplicer, summary } => Ok((resplicer, summary)),
            WorkspaceRewriteOutcome::Declined { .. } => {
                unreachable!("unfiltered rewrite_workspace has max_mutants = None")
            }
        }
    }

    /// Plans every production target file first (keeping AST `site_occurrence_index` and
    /// line-independent BLAKE3 fingerprints invariant), applies `--in-diff` scoping and
    /// `.turtles/equivalents.toml` suppression, enforces `max_mutants` BEFORE splicing any
    /// scratch file, and finally splices only the remaining active candidate mutants.
    pub fn rewrite_workspace_filtered(
        scratch_workspace_root: &Path,
        targets: &[RewriteTargetRoot],
        config: &WorkspaceRewriteConfig,
        filter: &WorkspaceFilter,
        metrics: Option<&RewriteMetrics>,
    ) -> Result<WorkspaceRewriteOutcome, RewriteError> {
        let (planned_files, _, _) = plan_workspace_files(scratch_workspace_root, targets, config)?;
        let filtered = apply_workspace_filter(&planned_files, filter, metrics);

        if let Some((cap, reason)) = filtered.declined {
            return Ok(WorkspaceRewriteOutcome::Declined {
                reason,
                max_mutants: cap,
                candidate_sites: filtered.candidate_sites,
                equivalent_matches: filtered.equivalent_matches,
                out_of_diff_count: filtered.out_of_diff_count,
                skips_by_category: filtered.skips_by_category,
                excluded_inline_test_items: filtered.excluded_inline_test_items,
                user_exclusions: filtered.user_exclusions,
            });
        }

        let disabled_ids = filtered.disabled_ids;
        let skips_by_category = filtered.skips_by_category;
        let excluded_inline_test_items = filtered.excluded_inline_test_items;
        let user_exclusions = filtered.user_exclusions;
        let equivalent_matches = filtered.equivalent_matches;
        let out_of_diff_count = filtered.out_of_diff_count;
        let diff_matched_files = filtered.diff_matched_files;

        let mut sites: Vec<MutantSite> = Vec::new();
        let mut probed_mutant_ids: BTreeSet<MutantId> = BTreeSet::new();
        let mut rewritten_files: Vec<WorkspaceRelPath> = Vec::new();
        let mut attribution_map = WorkspaceAttributionMap::new();
        attribution_map.insert_package_crate_names(config.package_crate_names.clone());
        let mut entries: Vec<PlannedFileEntry> = Vec::with_capacity(planned_files.len());

        for planned in planned_files {
            let splice_started = Instant::now();
            let span = info_span!(
                "rewrite.file",
                "otel.kind" = "internal",
                count = tracing::field::Empty,
            );
            let _entered = span.enter();

            let rel_path = planned.source.rel_path().clone();
            let output = rewrite_file_with_disabled(&planned.source, &planned.plan, &disabled_ids)?;
            span.record("count", output.active_sites.len() as u64);

            if let Some(metrics) = metrics {
                let kloc = (planned.source.line_index().line_count().max(1) as f64) / 1000.0;
                let total_ms =
                    planned.plan_elapsed_ms + (splice_started.elapsed().as_secs_f64() * 1000.0);
                metrics.record_per_kloc_ms(total_ms / kloc);
            }

            if !output.edits.is_empty() {
                planned.source.write_spliced_confined(
                    scratch_workspace_root,
                    &output.edits,
                    None,
                )?;
                rewritten_files.push(rel_path.clone());
            }

            attribution_map.insert_with_fn_contexts(
                rel_path.clone(),
                output.attribution_spans,
                output.fn_value_contexts,
            );
            let stripped_const_fn_keys: BTreeSet<StrippedConstFnKey> = output
                .stripped_const_fns
                .iter()
                .map(|ctx| ctx.key.clone())
                .collect();
            attribution_map.insert_stripped_const_fns(rel_path.clone(), output.stripped_const_fns);
            attribution_map.insert_mutated_fn_scopes(rel_path, output.mutated_fn_scopes);
            let active_ids: Vec<MutantId> = output.active_sites.iter().map(|s| s.id).collect();
            probed_mutant_ids.extend(output.probed_mutant_ids);
            sites.extend(output.active_sites);

            entries.push(PlannedFileEntry {
                package_name: planned.package_name,
                source: planned.source,
                plan: output.plan,
                active_ids,
                stripped_const_fn_keys,
            });
        }

        let max_mutant_id = sites.iter().map(|s| s.id.get()).max().unwrap_or(0);
        let const_fns_stripped = attribution_map.stripped_const_fn_count() as u64;
        let summary = WorkspaceRewriteSummary {
            sites,
            probed_mutant_ids,
            max_mutant_id,
            rewritten_files,
            skips_by_category,
            excluded_inline_test_items,
            user_exclusions,
            attribution_map: attribution_map.clone(),
            equivalent_matches,
            out_of_diff_count,
            diff_matched_files,
            const_fns_stripped,
        };
        let resplicer = Self {
            scratch_workspace_root: scratch_workspace_root.to_path_buf(),
            entries,
            disabled_ids,
            restored_const_fns: BTreeSet::new(),
            attribution_map,
        };
        Ok(WorkspaceRewriteOutcome::Ready { resplicer, summary })
    }

    /// Renders runtime-free, const-safe single-mutant Stage-2 patches for every routed
    /// `MutantId` in `stage2_ids` alongside the converged Stage-1 clean source for each
    /// touched file so Stage-2 can restore files atomically via RAII after each build.
    #[allow(clippy::type_complexity)]
    pub fn render_stage2_mutant_patches(
        &self,
        stage2_ids: &BTreeSet<MutantId>,
    ) -> Result<
        (
            BTreeMap<MutantId, Stage2MutantPatch>,
            BTreeMap<WorkspaceRelPath, String>,
        ),
        RewriteError,
    > {
        let mut patches: BTreeMap<MutantId, Stage2MutantPatch> = BTreeMap::new();
        let mut clean_files: BTreeMap<WorkspaceRelPath, String> = BTreeMap::new();
        if stage2_ids.is_empty() {
            return Ok((patches, clean_files));
        }

        for entry in &self.entries {
            let owned_ids: Vec<MutantId> = entry
                .plan
                .sites()
                .iter()
                .map(|site| site.id)
                .filter(|id| stage2_ids.contains(id))
                .collect();
            if owned_ids.is_empty() {
                continue;
            }

            let rel_path = entry.source.rel_path().clone();
            let converged = rewrite_file_with_disabled_and_restored(
                &entry.source,
                &entry.plan,
                &self.disabled_ids,
                &self.restored_const_fns,
            )?;
            clean_files.insert(rel_path.clone(), converged.rewritten_source);

            for mutant_id in owned_ids {
                let mutated_source =
                    rewrite_single_mutant_const_safe(&entry.source, &entry.plan, mutant_id)?;
                patches.insert(
                    mutant_id,
                    Stage2MutantPatch {
                        mutant_id,
                        file: rel_path.clone(),
                        mutated_source,
                    },
                );
            }
        }

        if let Some(missing) = stage2_ids.iter().find(|id| !patches.contains_key(id)) {
            return Err(RewriteError::InvalidSpan {
                detail: format!(
                    "Stage-2 mutant id {} not found in any planned workspace file",
                    missing.get()
                ),
            });
        }

        Ok((patches, clean_files))
    }

    /// Renders `(uninstrumented_original_source, converged_stage1_source)` pairs strictly
    /// for files belonging to package(s) that own at least one mutant in `stage2_ids`.
    ///
    /// Scoping strictly to Stage-2-owning packages avoids dirtying or triggering Cargo
    /// recompiles of unrelated crates in multi-crate workspaces.
    pub fn render_stage2_uninstrumented_files(
        &self,
        stage2_ids: &BTreeSet<MutantId>,
    ) -> Result<BTreeMap<WorkspaceRelPath, (String, String)>, RewriteError> {
        let mut out: BTreeMap<WorkspaceRelPath, (String, String)> = BTreeMap::new();
        if stage2_ids.is_empty() {
            return Ok(out);
        }

        let mut stage2_packages: BTreeSet<&str> = BTreeSet::new();
        for entry in &self.entries {
            if entry
                .plan
                .sites()
                .iter()
                .any(|site| stage2_ids.contains(&site.id))
            {
                stage2_packages.insert(entry.package_name.as_str());
            }
        }
        if stage2_packages.is_empty() {
            return Ok(out);
        }

        for entry in &self.entries {
            if !stage2_packages.contains(entry.package_name.as_str()) {
                continue;
            }
            let converged = rewrite_file_with_disabled_and_restored(
                &entry.source,
                &entry.plan,
                &self.disabled_ids,
                &self.restored_const_fns,
            )?;
            out.insert(
                entry.source.rel_path().clone(),
                (entry.source.text().to_owned(), converged.rewritten_source),
            );
        }

        Ok(out)
    }
}

impl PruneResplicer for WorkspaceResplicer {
    fn resplice_disabled(
        &mut self,
        disabled_ids: &BTreeSet<MutantId>,
    ) -> Result<RespliceResult, TurtlesError> {
        let empty_restored = BTreeSet::new();
        self.resplice_with_restored_const_fns(disabled_ids, &empty_restored)
    }

    fn resplice_with_restored_const_fns(
        &mut self,
        disabled_ids: &BTreeSet<MutantId>,
        restored_const_fns: &BTreeSet<StrippedConstFnKey>,
    ) -> Result<RespliceResult, TurtlesError> {
        let span = info_span!(
            "rewrite.resplice_prune",
            "otel.kind" = "internal",
            count = tracing::field::Empty,
        );
        let _entered = span.enter();

        self.disabled_ids.extend(disabled_ids.iter().copied());
        self.restored_const_fns
            .extend(restored_const_fns.iter().cloned());

        let mut updated_files = Vec::new();
        for entry in &mut self.entries {
            let has_newly_disabled = entry
                .active_ids
                .iter()
                .any(|id| self.disabled_ids.contains(id));
            let has_newly_restored = entry
                .stripped_const_fn_keys
                .iter()
                .any(|key| self.restored_const_fns.contains(key));
            if !has_newly_disabled && !has_newly_restored {
                continue;
            }

            let output = rewrite_file_with_disabled_and_restored(
                &entry.source,
                &entry.plan,
                &self.disabled_ids,
                &self.restored_const_fns,
            )
            .map_err(map_rewrite_error)?;
            entry
                .source
                .write_spliced_confined(&self.scratch_workspace_root, &output.edits, None)
                .map_err(map_rewrite_error)?;

            entry.active_ids = output.active_sites.iter().map(|s| s.id).collect();
            entry.stripped_const_fn_keys = output
                .stripped_const_fns
                .iter()
                .map(|ctx| ctx.key.clone())
                .collect();
            let rel_path = entry.source.rel_path().clone();
            self.attribution_map.insert_with_fn_contexts(
                rel_path.clone(),
                output.attribution_spans,
                output.fn_value_contexts,
            );
            self.attribution_map
                .insert_stripped_const_fns(rel_path.clone(), output.stripped_const_fns);
            self.attribution_map
                .insert_mutated_fn_scopes(rel_path.clone(), output.mutated_fn_scopes);
            updated_files.push(rel_path);
        }

        let active_mutant_ids: Vec<MutantId> = self
            .entries
            .iter()
            .flat_map(|entry| entry.active_ids.iter().copied())
            .collect();

        span.record("count", updated_files.len() as u64);

        Ok(RespliceResult {
            updated_files,
            active_mutant_ids,
            attribution_map: self.attribution_map.clone(),
        })
    }
}

fn map_rewrite_error(err: RewriteError) -> TurtlesError {
    match err {
        RewriteError::Model(model_err) => model_err,
        other => TurtlesError::UnviableBuild(UnviableBuildError {
            detail: other.to_string(),
        }),
    }
}

fn merge_skips(dst: &mut SkipsByCategory, src: &SkipsByCategory) {
    dst.merge(src);
}

fn resolve_out_of_line_mod(
    scratch_workspace_root: &Path,
    current_file: &WorkspaceRelPath,
    is_crate_root: bool,
    decl: &OutOfLineModDecl,
) -> Result<Option<WorkspaceRelPath>, RewriteError> {
    let file_dir: Vec<String> = current_file
        .parent()
        .map(|p| p.segments().map(str::to_owned).collect())
        .unwrap_or_default();
    let is_dir_own = is_crate_root || current_file.file_name() == "mod.rs";

    let mut base_segments = file_dir.clone();
    if !is_dir_own {
        let stem = current_file
            .file_name()
            .strip_suffix(".rs")
            .unwrap_or(current_file.file_name());
        base_segments.push(stem.to_owned());
    }
    base_segments.extend(decl.inline_mod_path.iter().cloned());

    let mut candidates: Vec<WorkspaceRelPath> = Vec::new();
    if let Some(raw_path) = &decl.path_attr {
        let mut dir_with_inline = file_dir;
        dir_with_inline.extend(decl.inline_mod_path.iter().cloned());
        let primary = join_confined_rel(&dir_with_inline, raw_path)?;
        candidates.push(primary.clone());
        if !is_dir_own {
            let secondary = join_confined_rel(&base_segments, raw_path)?;
            if secondary != primary {
                candidates.push(secondary);
            }
        }
    } else {
        candidates.push(join_confined_rel(
            &base_segments,
            &format!("{}.rs", decl.ident),
        )?);
        candidates.push(join_confined_rel(
            &base_segments,
            &format!("{}/mod.rs", decl.ident),
        )?);
    }

    for candidate in candidates {
        match validate_no_symlink_components(scratch_workspace_root, &candidate) {
            Ok(full_path) => match fs::symlink_metadata(&full_path) {
                Ok(meta) if !is_symlink_or_reparse(&meta) && meta.file_type().is_file() => {
                    return Ok(Some(candidate));
                }
                Ok(meta) if is_symlink_or_reparse(&meta) => {
                    return Err(RewriteError::Model(TurtlesError::PathContainment(
                        PathContainmentError::SymlinkDetected {
                            path: candidate.as_str().to_owned(),
                        },
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(RewriteError::SourceIo {
                        path: candidate.as_str().to_owned(),
                        kind: err.kind(),
                    });
                }
            },
            Err(PathContainmentError::NotFound { .. }) => {}
            Err(other) => {
                return Err(RewriteError::Model(TurtlesError::PathContainment(other)));
            }
        }
    }

    Ok(None)
}

fn join_confined_rel(base: &[String], raw: &str) -> Result<WorkspaceRelPath, RewriteError> {
    let mut parts = base.to_vec();
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(RewriteError::Model(TurtlesError::PathContainment(
            PathContainmentError::InvalidRelativePath {
                reason: "module #[path] attribute must be relative".to_owned(),
            },
        )));
    }
    for segment in normalized.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(RewriteError::Model(TurtlesError::PathContainment(
                        PathContainmentError::InvalidRelativePath {
                            reason: "module #[path] escapes workspace root".to_owned(),
                        },
                    )));
                }
            }
            seg => parts.push(seg.to_owned()),
        }
    }
    let joined = parts.join("/");
    match WorkspaceRelPath::try_from(joined) {
        Ok(rel) => Ok(rel),
        Err(err) => Err(RewriteError::Model(TurtlesError::PathContainment(err))),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use turtles_model::{
        EquivalentEntry, EquivalentsLedger, MutantId, PathContainmentError, PruneResplicer,
        Rfc3339Utc, TurtlesError, WorkspaceRelPath,
    };

    use super::{
        RewriteTargetRoot, WorkspaceFilter, WorkspaceResplicer, WorkspaceRewriteConfig,
        WorkspaceRewriteOutcome, map_rewrite_error, scan_workspace_active_sites,
    };
    use crate::RewriteError;
    use crate::diff::DiffScope;
    use crate::schemata::RewriteMetrics;

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    #[test]
    fn rewrites_nested_modules_path_attrs_skips_cfg_test_and_resplices_surgically() {
        let scratch = tempfile::tempdir().unwrap();
        let src_dir = scratch.path().join("src");
        fs::create_dir_all(src_dir.join("sub")).unwrap();
        fs::create_dir_all(src_dir.join("custom")).unwrap();
        fs::create_dir_all(src_dir.join("inline_dir")).unwrap();

        let lib_orig = r#"
pub mod arith;
pub mod sub;
#[path = "custom/alt.rs"]
pub mod alt;
pub mod inline_dir {
    pub mod leaf;
}
#[cfg(test)]
mod skipped_tests;

pub fn root_add(a: i32, b: i32) -> i32 {
    a + b
}
"#;
        let arith_orig = "pub fn calc(a: i32, b: i32) -> i32 { a * b }\n";
        let sub_mod_orig = "pub mod deep;\npub fn sub_fn(a: i32, b: i32) -> i32 { a - b }\n";
        let sub_deep_orig = "pub fn deep_fn(x: bool) -> bool { !x }\n";
        let alt_orig = "pub fn alt_fn(a: i32, b: i32) -> bool { a < b }\n";
        let leaf_orig = "pub fn leaf_fn(a: bool, b: bool) -> bool { a && b }\n";
        let skipped_tests_orig = "pub fn should_not_mutate(a: i32, b: i32) -> i32 { a + b }\n";

        fs::write(src_dir.join("lib.rs"), lib_orig).unwrap();
        fs::write(src_dir.join("arith.rs"), arith_orig).unwrap();
        fs::write(src_dir.join("sub/mod.rs"), sub_mod_orig).unwrap();
        fs::write(src_dir.join("sub/deep.rs"), sub_deep_orig).unwrap();
        fs::write(src_dir.join("custom/alt.rs"), alt_orig).unwrap();
        fs::write(src_dir.join("inline_dir/leaf.rs"), leaf_orig).unwrap();
        fs::write(src_dir.join("skipped_tests.rs"), skipped_tests_orig).unwrap();

        let targets = vec![RewriteTargetRoot {
            package_name: "demo".to_owned(),
            root_file: rel("src/lib.rs"),
        }];
        let cfg = WorkspaceRewriteConfig::default();
        let (mut resplicer, summary) =
            WorkspaceResplicer::rewrite_workspace(scratch.path(), &targets, &cfg, None).unwrap();

        assert_eq!(summary.excluded_inline_test_items, 1);
        assert!(summary.rewritten_files.contains(&rel("src/lib.rs")));
        assert!(summary.rewritten_files.contains(&rel("src/arith.rs")));
        assert!(summary.rewritten_files.contains(&rel("src/sub/mod.rs")));
        assert!(summary.rewritten_files.contains(&rel("src/sub/deep.rs")));
        assert!(summary.rewritten_files.contains(&rel("src/custom/alt.rs")));
        assert!(
            summary
                .rewritten_files
                .contains(&rel("src/inline_dir/leaf.rs"))
        );
        assert!(
            !summary
                .rewritten_files
                .contains(&rel("src/skipped_tests.rs"))
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("skipped_tests.rs")).unwrap(),
            skipped_tests_orig
        );
        assert_eq!(summary.max_mutant_id as usize, summary.sites.len());

        // Surgically disable one arm in src/lib.rs while preserving its sibling arm.
        let lib_sites: Vec<MutantId> = summary
            .sites
            .iter()
            .filter(|s| s.file == rel("src/lib.rs"))
            .map(|s| s.id)
            .collect();
        assert!(lib_sites.len() >= 2);
        let first_disabled: BTreeSet<MutantId> = [lib_sites[0]].into_iter().collect();
        let step1 = resplicer.resplice_disabled(&first_disabled).unwrap();
        assert_eq!(step1.updated_files, vec![rel("src/lib.rs")]);
        assert!(!step1.active_mutant_ids.contains(&lib_sites[0]));
        assert!(step1.active_mutant_ids.contains(&lib_sites[1]));
        let after_step1 = fs::read_to_string(src_dir.join("lib.rs")).unwrap();
        assert!(after_step1.contains("__turtles_runtime"));

        // Disable remaining arms in src/lib.rs -> collapses back byte-for-byte to original.
        let all_lib_disabled: BTreeSet<MutantId> = lib_sites.into_iter().collect();
        let step2 = resplicer.resplice_disabled(&all_lib_disabled).unwrap();
        assert_eq!(step2.updated_files, vec![rel("src/lib.rs")]);
        assert_eq!(
            fs::read_to_string(src_dir.join("lib.rs")).unwrap(),
            lib_orig
        );
        assert!(
            step2
                .attribution_map
                .spans_for(&rel("src/lib.rs"))
                .unwrap()
                .is_empty()
        );

        // No-op resplice when already disabled updates zero files.
        let step3 = resplicer.resplice_disabled(&all_lib_disabled).unwrap();
        assert!(step3.updated_files.is_empty());
    }

    #[test]
    fn rejects_escaping_path_attr_and_maps_rewrite_errors_fail_closed() {
        let scratch = tempfile::tempdir().unwrap();
        fs::create_dir_all(scratch.path().join("src")).unwrap();
        fs::write(
            scratch.path().join("src/lib.rs"),
            "#[path = \"../../outside.rs\"]\nmod escaped;\n",
        )
        .unwrap();
        let targets = vec![RewriteTargetRoot {
            package_name: "demo".to_owned(),
            root_file: rel("src/lib.rs"),
        }];
        let err = WorkspaceResplicer::rewrite_workspace(
            scratch.path(),
            &targets,
            &WorkspaceRewriteConfig::default(),
            None,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            RewriteError::Model(TurtlesError::PathContainment(
                PathContainmentError::InvalidRelativePath { .. }
            ))
        ));

        // Absolute #[path = "/etc/passwd"] also fails closed.
        fs::write(
            scratch.path().join("src/lib.rs"),
            "#[path = \"/etc/passwd\"]\nmod abs_mod;\n",
        )
        .unwrap();
        let abs_err = WorkspaceResplicer::rewrite_workspace(
            scratch.path(),
            &targets,
            &WorkspaceRewriteConfig::default(),
            None,
        )
        .unwrap_err();
        assert!(matches!(
            abs_err,
            RewriteError::Model(TurtlesError::PathContainment(
                PathContainmentError::InvalidRelativePath { .. }
            ))
        ));

        // Missing cfg-gated out-of-line module file is skipped cleanly without error.
        fs::write(
            scratch.path().join("src/lib.rs"),
            "#[cfg(target_os = \"nonexistent\")]\nmod absent_os;\npub fn f(a: i32) -> i32 { a + 1 }\n",
        )
        .unwrap();
        let (_, summary) = WorkspaceResplicer::rewrite_workspace(
            scratch.path(),
            &targets,
            &WorkspaceRewriteConfig::default(),
            None,
        )
        .unwrap();
        assert!(!summary.sites.is_empty());

        // Error mapping preserves Model passthrough and wraps RewriteError as UnviableBuild.
        let model_err = map_rewrite_error(RewriteError::Model(TurtlesError::PathContainment(
            PathContainmentError::NotFound {
                path: "src/lib.rs".to_owned(),
            },
        )));
        assert!(matches!(model_err, TurtlesError::PathContainment(_)));

        let unviable_err = map_rewrite_error(RewriteError::SyntaxParse {
            detail: "bad syntax".to_owned(),
        });
        assert!(matches!(unviable_err, TurtlesError::UnviableBuild(_)));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_out_of_line_module_file() {
        use std::os::unix::fs::symlink;

        let scratch = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(
            outside.path().join("evil.rs"),
            "pub fn f(a: i32) -> i32 { a + 1 }\n",
        )
        .unwrap();
        fs::create_dir_all(scratch.path().join("src")).unwrap();
        fs::write(scratch.path().join("src/lib.rs"), "pub mod evil;\n").unwrap();
        symlink(
            outside.path().join("evil.rs"),
            scratch.path().join("src/evil.rs"),
        )
        .unwrap();

        let targets = vec![RewriteTargetRoot {
            package_name: "demo".to_owned(),
            root_file: rel("src/lib.rs"),
        }];
        let err = WorkspaceResplicer::rewrite_workspace(
            scratch.path(),
            &targets,
            &WorkspaceRewriteConfig::default(),
            None,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            RewriteError::Model(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ));
    }

    #[test]
    fn filtered_rewrite_handles_diff_equivalents_overlap_max_mutants_metrics_and_empty_edits() {
        let scratch = tempfile::tempdir().unwrap();
        let src_dir = scratch.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();

        let lib_src = "\
pub mod nomut;
pub fn in_diff(a: i32, b: i32) -> i32 {
    a + b
}
pub fn out_of_diff(a: i32, b: i32) -> i32 {
    a - b
}
";
        let nomut_src = "pub const ZERO: i32 = 0;\n";
        fs::write(src_dir.join("lib.rs"), lib_src).unwrap();
        fs::write(src_dir.join("nomut.rs"), nomut_src).unwrap();

        // Duplicate target root exercises the `!visited.insert(...)` deduplication path.
        let targets = vec![
            RewriteTargetRoot {
                package_name: "demo".to_owned(),
                root_file: rel("src/lib.rs"),
            },
            RewriteTargetRoot {
                package_name: "demo".to_owned(),
                root_file: rel("src/lib.rs"),
            },
        ];
        let cfg = WorkspaceRewriteConfig::default();

        let scan = scan_workspace_active_sites(scratch.path(), &targets, &cfg).unwrap();
        assert_eq!(
            scan.scanned_files,
            vec![rel("src/lib.rs"), rel("src/nomut.rs")]
        );
        let in_diff_sites: Vec<_> = scan
            .sites
            .iter()
            .filter(|s| s.enclosing_item_path == "in_diff")
            .collect();
        let out_diff_sites: Vec<_> = scan
            .sites
            .iter()
            .filter(|s| s.enclosing_item_path == "out_of_diff")
            .collect();
        assert!(in_diff_sites.len() >= 2);
        assert!(!out_diff_sites.is_empty());

        let diff_scope = DiffScope::parse_str(
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -3,1 +3,1 @@\n-    a * b\n+    a + b\n",
        )
        .unwrap();

        // Include both an already diff-excluded site (exercises `disabled_ids.contains` skip)
        // and one in-diff site (exercises equivalent suppression).
        let mut ledger = EquivalentsLedger::empty();
        for fp in [
            out_diff_sites[0].fingerprint.clone(),
            in_diff_sites[0].fingerprint.clone(),
        ] {
            ledger
                .upsert(EquivalentEntry {
                    fingerprint: fp,
                    reason: "equivalent test".to_owned(),
                    marked_at: Rfc3339Utc::try_from("2026-12-04T00:00:00Z").unwrap(),
                    file: Some(rel("src/lib.rs")),
                    package: Some("demo".to_owned()),
                    operator: None,
                })
                .unwrap();
        }

        let provider = SdkMeterProvider::builder().build();
        let meter = provider.meter("turtles-rewrite");
        let metrics = RewriteMetrics::new(&meter);

        // Declined pre-splice when candidate_sites.len() > max_mutants.
        let declined_filter = WorkspaceFilter {
            files: None,
            diff_scope: Some(diff_scope.clone()),
            equivalents: Some(ledger.clone()),
            max_mutants: Some(0),
            ..WorkspaceFilter::default()
        };
        let declined = WorkspaceResplicer::rewrite_workspace_filtered(
            scratch.path(),
            &targets,
            &cfg,
            &declined_filter,
            Some(&metrics),
        )
        .unwrap();
        assert!(matches!(declined, WorkspaceRewriteOutcome::Declined { .. }));
        assert_eq!(fs::read_to_string(src_dir.join("lib.rs")).unwrap(), lib_src);

        // Ready when candidate_sites.len() <= max_mutants; src/nomut.rs has 0 edits so not rewritten.
        let ready_filter = WorkspaceFilter {
            files: None,
            diff_scope: Some(diff_scope),
            equivalents: Some(ledger),
            max_mutants: Some(100),
            ..WorkspaceFilter::default()
        };
        let outcome = WorkspaceResplicer::rewrite_workspace_filtered(
            scratch.path(),
            &targets,
            &cfg,
            &ready_filter,
            Some(&metrics),
        )
        .unwrap();
        let WorkspaceRewriteOutcome::Ready { summary, .. } = outcome else {
            panic!("expected Ready outcome");
        };
        assert_eq!(summary.equivalent_matches.len(), 1);
        assert_eq!(summary.out_of_diff_count, out_diff_sites.len() as u64);
        assert_eq!(summary.rewritten_files, vec![rel("src/lib.rs")]);
        assert!(!summary.sites.is_empty());

        // Exercise file-scope filtering with metrics enabled (covers in-scope metrics branch and out-of-scope file disable).
        fs::write(src_dir.join("lib.rs"), lib_src).unwrap();
        let file_scoped = WorkspaceResplicer::rewrite_workspace_filtered(
            scratch.path(),
            &targets,
            &cfg,
            &WorkspaceFilter {
                files: Some(BTreeSet::from([rel("src/nomut.rs")])),
                diff_scope: None,
                equivalents: None,
                max_mutants: None,
                ..WorkspaceFilter::default()
            },
            Some(&metrics),
        )
        .unwrap();
        let WorkspaceRewriteOutcome::Ready {
            summary: nomut_summary,
            ..
        } = file_scoped
        else {
            panic!("expected Ready outcome");
        };
        assert!(nomut_summary.sites.is_empty());
        assert!(nomut_summary.rewritten_files.is_empty());
    }

    #[test]
    fn resolves_non_root_mods_secondary_path_attr_dir_collision_and_relative_segments() {
        let scratch = tempfile::tempdir().unwrap();
        let src_dir = scratch.path().join("src");
        fs::create_dir_all(src_dir.join("branch/dirmod.rs")).unwrap();
        fs::create_dir_all(src_dir.join("branch/dirmod")).unwrap();
        fs::create_dir_all(src_dir.join("sub")).unwrap();

        fs::write(src_dir.join("lib.rs"), "pub mod branch;\npub mod sub;\n").unwrap();
        // `src/branch.rs` is non-root and non-mod.rs (`is_dir_own == false`).
        fs::write(
            src_dir.join("branch.rs"),
            concat!(
                "pub mod child;\n",
                "pub mod dirmod;\n",
                "#[path = \"sec.rs\"]\n",
                "pub mod sec;\n",
                "#[path = \"./same//leaf.rs\"]\n",
                "pub mod same;\n",
                "pub fn b(x: i32) -> i32 { x + 1 }\n",
            ),
        )
        .unwrap();
        fs::create_dir_all(src_dir.join("same")).unwrap();
        fs::write(
            src_dir.join("branch/child.rs"),
            "pub fn c(x: i32) -> i32 { x - 1 }\n",
        )
        .unwrap();
        // `src/branch/dirmod.rs` is a directory, so resolution falls through to `dirmod/mod.rs`.
        fs::write(
            src_dir.join("branch/dirmod/mod.rs"),
            "pub fn d(x: i32) -> i32 { x * 2 }\n",
        )
        .unwrap();
        // `src/sec.rs` does not exist -> falls through to secondary candidate `src/branch/sec.rs`.
        fs::write(
            src_dir.join("branch/sec.rs"),
            "pub fn s(x: i32) -> i32 { x / 2 }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("same/leaf.rs"),
            "pub fn l(x: i32) -> i32 { x % 2 }\n",
        )
        .unwrap();
        // `src/sub/mod.rs` uses `../sibling.rs` which pops `"sub"` inside workspace root.
        fs::write(
            src_dir.join("sub/mod.rs"),
            "#[path = \"../sibling.rs\"]\npub mod sibling;\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("sibling.rs"),
            "pub fn sib(x: i32) -> i32 { x + 2 }\n",
        )
        .unwrap();

        let targets = vec![RewriteTargetRoot {
            package_name: "demo".to_owned(),
            root_file: rel("src/lib.rs"),
        }];
        let (_, summary) = WorkspaceResplicer::rewrite_workspace(
            scratch.path(),
            &targets,
            &WorkspaceRewriteConfig::default(),
            None,
        )
        .unwrap();
        assert!(summary.rewritten_files.contains(&rel("src/branch.rs")));
        assert!(
            summary
                .rewritten_files
                .contains(&rel("src/branch/child.rs"))
        );
        assert!(
            summary
                .rewritten_files
                .contains(&rel("src/branch/dirmod/mod.rs"))
        );
        assert!(summary.rewritten_files.contains(&rel("src/branch/sec.rs")));
        assert!(summary.rewritten_files.contains(&rel("src/same/leaf.rs")));
        assert!(summary.rewritten_files.contains(&rel("src/sibling.rs")));

        // `#[path = ".."]` from `src/lib.rs` pops `"src"`, leaving an empty joined path -> rejected.
        fs::write(
            src_dir.join("lib.rs"),
            "#[path = \"..\"]\nmod empty_join;\n",
        )
        .unwrap();
        let err = WorkspaceResplicer::rewrite_workspace(
            scratch.path(),
            &targets,
            &WorkspaceRewriteConfig::default(),
            None,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            RewriteError::Model(TurtlesError::PathContainment(
                PathContainmentError::InvalidRelativePath { .. }
            ))
        ));
    }

    #[test]
    fn operator_family_filtered_registry_propagates_through_preview_and_rewrite() {
        use turtles_model::OperatorFamily;

        use crate::operators::OperatorRegistry;
        use crate::prune::preview_workspace_mutations;

        let scratch = tempfile::tempdir().unwrap();
        let src_dir = scratch.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(
            src_dir.join("lib.rs"),
            "pub fn f(a: i32, b: i32, flag: bool) -> bool {\n    let s = a + b;\n    (s > 0) && !flag || true\n}\n",
        )
        .unwrap();

        let targets = vec![RewriteTargetRoot {
            package_name: "demo".to_owned(),
            root_file: rel("src/lib.rs"),
        }];
        let cfg = WorkspaceRewriteConfig {
            registry: OperatorRegistry::default_v1()
                .with_enabled_families([OperatorFamily::Arithmetic].into_iter().collect()),
            ..WorkspaceRewriteConfig::default()
        };

        let preview = preview_workspace_mutations(
            scratch.path(),
            &targets,
            &cfg,
            &WorkspaceFilter::default(),
        )
        .unwrap();
        assert!(!preview.candidate_sites.is_empty());
        assert!(
            preview
                .candidate_sites
                .iter()
                .all(|site| site.operator.family() == OperatorFamily::Arithmetic)
        );

        let (_, summary) =
            WorkspaceResplicer::rewrite_workspace(scratch.path(), &targets, &cfg, None).unwrap();
        assert_eq!(summary.sites.len(), preview.candidate_sites.len());
        assert!(
            summary
                .sites
                .iter()
                .all(|site| site.operator.family() == OperatorFamily::Arithmetic)
        );
    }

    #[test]
    fn workspace_site_cap_and_nested_trait_resplice() {
        use turtles_model::{ExitCode, MutantSpanKind};

        use crate::prune::preview_workspace_mutations;

        // 1. Multi-file global workspace mutant-site cap enforcement fails closed before splicing.
        {
            let scratch = tempfile::tempdir().unwrap();
            let src_dir = scratch.path().join("src");
            fs::create_dir_all(&src_dir).unwrap();

            let lib_orig = "pub mod extra;\npub fn first(a: i32, b: i32) -> i32 { a + b }\n";
            let extra_orig = "pub fn second(x: i32, y: i32) -> i32 { x + y + 1 }\n";
            fs::write(src_dir.join("lib.rs"), lib_orig).unwrap();
            fs::write(src_dir.join("extra.rs"), extra_orig).unwrap();

            let targets = vec![RewriteTargetRoot {
                package_name: "cap_demo".to_owned(),
                root_file: rel("src/lib.rs"),
            }];
            let capped_cfg = WorkspaceRewriteConfig {
                max_workspace_sites: 4,
                ..WorkspaceRewriteConfig::default()
            };

            let rewrite_err =
                WorkspaceResplicer::rewrite_workspace(scratch.path(), &targets, &capped_cfg, None)
                    .unwrap_err();
            assert!(matches!(
                rewrite_err,
                RewriteError::SiteLimitExceeded { max_sites: 4 }
            ));
            assert_eq!(rewrite_err.exit_code(), ExitCode::InternalOrUsageError);

            let scan_err =
                scan_workspace_active_sites(scratch.path(), &targets, &capped_cfg).unwrap_err();
            assert!(matches!(
                scan_err,
                RewriteError::SiteLimitExceeded { max_sites: 4 }
            ));

            let preview_err = preview_workspace_mutations(
                scratch.path(),
                &targets,
                &capped_cfg,
                &WorkspaceFilter::default(),
            )
            .unwrap_err();
            assert!(matches!(
                preview_err,
                RewriteError::SiteLimitExceeded { max_sites: 4 }
            ));

            // Scratch files must remain byte-for-byte untouched when cap aborts during planning.
            assert_eq!(
                fs::read_to_string(src_dir.join("lib.rs")).unwrap(),
                lib_orig
            );
            assert_eq!(
                fs::read_to_string(src_dir.join("extra.rs")).unwrap(),
                extra_orig
            );
        }

        // 2. Partial resplicing on nested binary operations inside a generic trait default method.
        {
            let scratch = tempfile::tempdir().unwrap();
            let src_dir = scratch.path().join("src");
            fs::create_dir_all(&src_dir).unwrap();

            let trait_orig = r#"use std::ops::Add;

pub trait Acc: Sized + Copy + Add<Output = Self> {
    fn double_add(self, rhs: Self) -> Self {
        (self + rhs) + self
    }
}
"#;
            fs::write(src_dir.join("lib.rs"), trait_orig).unwrap();

            let targets = vec![RewriteTargetRoot {
                package_name: "trait_demo".to_owned(),
                root_file: rel("src/lib.rs"),
            }];
            let (mut resplicer, summary) = WorkspaceResplicer::rewrite_workspace(
                scratch.path(),
                &targets,
                &WorkspaceRewriteConfig::default(),
                None,
            )
            .unwrap();

            // `(self + rhs) + self` has two nested `+` nodes, each producing multiple arms (`-`, `*`, ...).
            assert!(
                summary.sites.len() >= 4,
                "expected nested binary sites in trait default method, got {}",
                summary.sites.len()
            );

            let fn_value_ids: BTreeSet<MutantId> = summary
                .sites
                .iter()
                .filter(|s| s.operator == crate::OperatorKind::FnValue)
                .map(|s| s.id)
                .collect();
            assert!(
                fn_value_ids.is_empty(),
                "unbounded trait `Self` without `Default` must suppress Default::default() FnValue site"
            );
            assert_eq!(summary.skips_by_category.fn_value_excluded, 1);

            let initial_spans = summary
                .attribution_map
                .spans_for(&rel("src/lib.rs"))
                .expect("src/lib.rs spans");
            let initial_wrappers: Vec<_> = initial_spans
                .iter()
                .filter(|s| matches!(s.kind, MutantSpanKind::NodeWrapper(_)))
                .collect();
            assert_eq!(
                initial_wrappers.len(),
                2,
                "expected outer and inner NodeWrapper spans for `(self + rhs) + self`"
            );
            let expr_wrappers: Vec<_> = initial_wrappers
                .into_iter()
                .filter(|s| match &s.kind {
                    MutantSpanKind::NodeWrapper(ids) => {
                        ids.iter().all(|id| !fn_value_ids.contains(id))
                    }
                    MutantSpanKind::Arm(_) => false,
                })
                .collect();
            assert_eq!(
                expr_wrappers.len(),
                2,
                "expected outer and inner binary NodeWrapper spans for `(self + rhs) + self`"
            );
            let outer_wrapper = expr_wrappers.iter().max_by_key(|s| s.byte_len()).unwrap();
            let inner_wrapper = expr_wrappers.iter().min_by_key(|s| s.byte_len()).unwrap();
            assert!(
                outer_wrapper.strictly_encloses(inner_wrapper),
                "outer NodeWrapper must strictly enclose inner NodeWrapper"
            );

            // Disable only the `-` arm inside the inner expression; keep all other arms alive.
            let inner_ids: BTreeSet<MutantId> = match &inner_wrapper.kind {
                MutantSpanKind::NodeWrapper(ids) => ids.iter().copied().collect(),
                MutantSpanKind::Arm(_) => unreachable!(),
            };
            let disabled_inner_minus = summary
                .sites
                .iter()
                .find(|s| inner_ids.contains(&s.id) && s.replacement.label == "-")
                .expect("inner `-` arm")
                .id;
            let surviving_inner_sibling = summary
                .sites
                .iter()
                .find(|s| inner_ids.contains(&s.id) && s.id != disabled_inner_minus)
                .expect("surviving inner sibling")
                .id;

            let respliced = resplicer
                .resplice_disabled(&BTreeSet::from([disabled_inner_minus]))
                .unwrap();
            assert_eq!(respliced.updated_files, vec![rel("src/lib.rs")]);
            assert!(!respliced.active_mutant_ids.contains(&disabled_inner_minus));
            assert!(
                respliced
                    .active_mutant_ids
                    .contains(&surviving_inner_sibling)
            );
            assert_eq!(respliced.active_mutant_ids.len(), summary.sites.len() - 1);

            let updated_text = fs::read_to_string(src_dir.join("lib.rs")).unwrap();
            let updated_spans = respliced
                .attribution_map
                .spans_for(&rel("src/lib.rs"))
                .expect("updated src/lib.rs spans");

            // Every updated AttributionSpan must point to accurate byte offsets in the respliced text.
            for span in updated_spans {
                assert!(
                    span.start_byte < span.end_byte && span.end_byte <= updated_text.len(),
                    "span out of bounds: {span:?} vs len {}",
                    updated_text.len()
                );
                let slice = &updated_text[span.start_byte..span.end_byte];
                match &span.kind {
                    MutantSpanKind::Arm(id) => {
                        assert_ne!(*id, disabled_inner_minus);
                        assert!(
                            slice.starts_with(&format!("{} =>", id.get())),
                            "arm span for {} misaligned: {slice:?}",
                            id.get()
                        );
                    }
                    MutantSpanKind::NodeWrapper(ids) => {
                        assert!(!ids.contains(&disabled_inner_minus));
                        assert!(
                            slice.contains("__turtles_runtime"),
                            "wrapper span misaligned: {slice:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn render_stage2_mutant_patches_emits_const_safe_patches_and_converged_stage1_clean_files() {
        let scratch = tempfile::tempdir().unwrap();
        let src_dir = scratch.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();

        let lib_orig = r#"pub const fn runtime_only(x: i32) -> i32 {
    x + 1
}

pub const fn compile_time(x: i32) -> i32 {
    x * 2
}

pub const TABLE: i32 = compile_time(4);
"#;
        fs::write(src_dir.join("lib.rs"), lib_orig).unwrap();

        let targets = vec![RewriteTargetRoot {
            package_name: "stage2_demo".to_owned(),
            root_file: rel("src/lib.rs"),
        }];
        let (mut resplicer, summary) = WorkspaceResplicer::rewrite_workspace(
            scratch.path(),
            &targets,
            &WorkspaceRewriteConfig::default(),
            None,
        )
        .unwrap();

        // Empty stage2_ids yields empty maps.
        let (empty_patches, empty_clean) = resplicer
            .render_stage2_mutant_patches(&BTreeSet::new())
            .unwrap();
        assert!(empty_patches.is_empty());
        assert!(empty_clean.is_empty());

        // Restore `compile_time` as if Stage-1 hit E0015, keeping `runtime_only` in Stage-1.
        let compile_time_ctx = summary
            .attribution_map
            .all_stripped_const_fns()
            .find(|ctx| ctx.fn_name == "compile_time")
            .expect("compile_time stripped const fn")
            .clone();
        let stage2_ids: BTreeSet<MutantId> = compile_time_ctx.mutant_ids.iter().copied().collect();
        let restored = BTreeSet::from([compile_time_ctx.key.clone()]);
        resplicer
            .resplice_with_restored_const_fns(&stage2_ids, &restored)
            .unwrap();

        let (patches, clean_files) = resplicer.render_stage2_mutant_patches(&stage2_ids).unwrap();
        assert_eq!(patches.len(), stage2_ids.len());
        assert_eq!(clean_files.len(), 1);

        let clean_lib = clean_files
            .get(&rel("src/lib.rs"))
            .expect("clean src/lib.rs");
        assert!(clean_lib.contains("pub const fn compile_time"));
        assert!(clean_lib.contains("pub       fn runtime_only"));
        assert!(clean_lib.contains("__turtles_runtime"));

        for (&id, patch) in &patches {
            assert_eq!(patch.mutant_id, id);
            assert_eq!(patch.file, rel("src/lib.rs"));
            assert!(patch.mutated_source.contains("pub const fn compile_time"));
            assert!(patch.mutated_source.contains("pub const fn runtime_only"));
            assert!(!patch.mutated_source.contains("__turtles_runtime"));
            syn::parse_file(&patch.mutated_source).expect("stage2 patch must parse");
        }

        // Unknown mutant ID fails closed.
        let unknown = BTreeSet::from([MutantId::try_from(9999).unwrap()]);
        let err = resplicer
            .render_stage2_mutant_patches(&unknown)
            .unwrap_err();
        assert!(matches!(err, RewriteError::InvalidSpan { .. }));
    }

    #[test]
    fn render_stage2_uninstrumented_files_scopes_strictly_to_stage2_owning_packages() {
        let scratch = tempfile::tempdir().unwrap();
        let pkg_a_lib = scratch.path().join("crates/pkg_a/src/lib.rs");
        let pkg_a_sib = scratch.path().join("crates/pkg_a/src/helper.rs");
        let pkg_b_lib = scratch.path().join("crates/pkg_b/src/lib.rs");
        fs::create_dir_all(pkg_a_lib.parent().unwrap()).unwrap();
        fs::create_dir_all(pkg_b_lib.parent().unwrap()).unwrap();

        let orig_a_lib = "pub mod helper;\npub const fn cval(x: i32) -> i32 { x + 1 }\npub const K: i32 = cval(2);\n";
        let orig_a_sib = "pub fn sib_add(a: i32, b: i32) -> i32 { a + b }\n";
        let orig_b_lib = "pub fn unrelated(a: i32, b: i32) -> i32 { a * b }\n";
        fs::write(&pkg_a_lib, orig_a_lib).unwrap();
        fs::write(&pkg_a_sib, orig_a_sib).unwrap();
        fs::write(&pkg_b_lib, orig_b_lib).unwrap();

        let targets = vec![
            RewriteTargetRoot {
                package_name: "pkg_a".to_owned(),
                root_file: rel("crates/pkg_a/src/lib.rs"),
            },
            RewriteTargetRoot {
                package_name: "pkg_b".to_owned(),
                root_file: rel("crates/pkg_b/src/lib.rs"),
            },
        ];
        let (mut resplicer, summary) = WorkspaceResplicer::rewrite_workspace(
            scratch.path(),
            &targets,
            &WorkspaceRewriteConfig::default(),
            None,
        )
        .unwrap();

        let cval_ctx = summary
            .attribution_map
            .all_stripped_const_fns()
            .find(|ctx| ctx.fn_name == "cval")
            .expect("cval stripped const fn")
            .clone();
        let stage2_ids: BTreeSet<MutantId> = cval_ctx.mutant_ids.iter().copied().collect();
        let restored = BTreeSet::from([cval_ctx.key.clone()]);
        resplicer
            .resplice_with_restored_const_fns(&stage2_ids, &restored)
            .unwrap();

        let uninstrumented = resplicer
            .render_stage2_uninstrumented_files(&stage2_ids)
            .unwrap();
        assert!(uninstrumented.contains_key(&rel("crates/pkg_a/src/lib.rs")));
        assert!(uninstrumented.contains_key(&rel("crates/pkg_a/src/helper.rs")));
        assert!(
            !uninstrumented.contains_key(&rel("crates/pkg_b/src/lib.rs")),
            "unrelated package pkg_b must be omitted from Stage-2 uninstrumented map"
        );

        let (orig_sib_out, stage1_sib_out) = uninstrumented
            .get(&rel("crates/pkg_a/src/helper.rs"))
            .unwrap();
        assert_eq!(orig_sib_out, orig_a_sib);
        assert!(stage1_sib_out.contains("__turtles_runtime"));
        assert!(!orig_sib_out.contains("__turtles_runtime"));
    }

    #[test]
    fn include_re_allowlist_composes_with_exclude_re_and_tracks_diff_matched_files() {
        let scratch = tempfile::tempdir().unwrap();
        fs::create_dir_all(scratch.path().join("src")).unwrap();
        let src = "\
pub fn core_keep(a: i32, b: i32) -> i32 { a + b }
pub fn core_skip(a: i32, b: i32) -> i32 { a - b }
pub fn other_fn(a: i32, b: i32) -> i32 { a * b }
";
        fs::write(scratch.path().join("src/lib.rs"), src).unwrap();

        let targets = vec![RewriteTargetRoot {
            package_name: "demo".to_owned(),
            root_file: rel("src/lib.rs"),
        }];
        let filter = WorkspaceFilter {
            include_re: vec![turtles_model::IncludeRegexPattern::try_from("^demo::core_").unwrap()],
            exclude_re: vec![turtles_model::ExcludeRegexPattern::try_from("core_skip$").unwrap()],
            ..WorkspaceFilter::default()
        };
        let preview = super::preview_workspace_mutations(
            scratch.path(),
            &targets,
            &WorkspaceRewriteConfig::default(),
            &filter,
        )
        .unwrap();
        assert_eq!(preview.diff_matched_files, 0);
        assert!(preview.user_exclusions.include_re_sites_excluded > 0);
        assert!(preview.user_exclusions.regex_sites_excluded > 0);
        assert!(!preview.candidate_sites.is_empty());
        assert!(
            preview
                .candidate_sites
                .iter()
                .all(|s| s.enclosing_item_path == "core_keep")
        );
        assert!(preview.excluded_sites.iter().any(|s| s.reason
            == turtles_model::PreviewExclusionReason::IncludeRe
            && s.site.enclosing_item_path == "other_fn"));
        assert!(preview.excluded_sites.iter().any(|s| s.reason
            == turtles_model::PreviewExclusionReason::ExcludeRe
            && s.site.enclosing_item_path == "core_skip"));

        let zero_diff = DiffScope::parse_str(
            "--- i/src/unrelated.rs\n+++ w/src/unrelated.rs\n@@ -1 +1 @@\n-a\n+b\n",
        )
        .unwrap();
        let zero_preview = super::preview_workspace_mutations(
            scratch.path(),
            &targets,
            &WorkspaceRewriteConfig::default(),
            &WorkspaceFilter {
                diff_scope: Some(zero_diff),
                ..WorkspaceFilter::default()
            },
        )
        .unwrap();
        assert_eq!(zero_preview.diff_matched_files, 0);
        assert!(zero_preview.candidate_sites.is_empty());

        let matched_diff =
            DiffScope::parse_str("--- i/src/lib.rs\n+++ w/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n")
                .unwrap();
        let matched_preview = super::preview_workspace_mutations(
            scratch.path(),
            &targets,
            &WorkspaceRewriteConfig::default(),
            &WorkspaceFilter {
                diff_scope: Some(matched_diff),
                ..WorkspaceFilter::default()
            },
        )
        .unwrap();
        assert_eq!(matched_preview.diff_matched_files, 1);
    }

    #[test]
    fn workspace_rewrite_filters_feature_gated_mods_per_package_and_scan_fails_open() {
        let scratch = tempfile::tempdir().unwrap();
        fs::create_dir_all(scratch.path().join("pkg_a/src")).unwrap();
        fs::create_dir_all(scratch.path().join("pkg_b/src")).unwrap();

        fs::write(
            scratch.path().join("pkg_a/src/lib.rs"),
            "#[cfg(feature = \"alpha\")]\npub mod alpha_mod;\npub fn base_a(x: i32) -> i32 { x + 1 }\n",
        )
        .unwrap();
        fs::write(
            scratch.path().join("pkg_a/src/alpha_mod.rs"),
            "pub fn alpha_fn(x: i32) -> i32 { x * 2 }\n",
        )
        .unwrap();
        fs::write(
            scratch.path().join("pkg_b/src/lib.rs"),
            "#[cfg(feature = \"alpha\")]\npub mod alpha_mod;\npub fn base_b(x: i32) -> i32 { x + 1 }\n",
        )
        .unwrap();
        fs::write(
            scratch.path().join("pkg_b/src/alpha_mod.rs"),
            "pub fn alpha_b(x: i32) -> i32 { x - 2 }\n",
        )
        .unwrap();

        let targets = vec![
            RewriteTargetRoot {
                package_name: "pkg_a".to_owned(),
                root_file: rel("pkg_a/src/lib.rs"),
            },
            RewriteTargetRoot {
                package_name: "pkg_b".to_owned(),
                root_file: rel("pkg_b/src/lib.rs"),
            },
        ];

        // pkg_a has feature "alpha" enabled; pkg_b has an empty closed feature set.
        let mut package_active_features = BTreeMap::new();
        package_active_features.insert("pkg_a".to_owned(), BTreeSet::from(["alpha".to_owned()]));
        package_active_features.insert("pkg_b".to_owned(), BTreeSet::new());

        let preview = super::preview_workspace_mutations(
            scratch.path(),
            &targets,
            &WorkspaceRewriteConfig {
                package_active_features,
                ..WorkspaceRewriteConfig::default()
            },
            &WorkspaceFilter::default(),
        )
        .unwrap();
        assert!(preview.in_scope_files.contains(&rel("pkg_a/src/lib.rs")));
        assert!(
            preview
                .in_scope_files
                .contains(&rel("pkg_a/src/alpha_mod.rs"))
        );
        assert!(preview.in_scope_files.contains(&rel("pkg_b/src/lib.rs")));
        assert!(
            !preview
                .in_scope_files
                .contains(&rel("pkg_b/src/alpha_mod.rs"))
        );
        assert_eq!(preview.skips_by_category.inactive_cfg, 1);

        // Fail-open scan_workspace_active_sites with default config visits both alpha_mod files.
        let scan = super::scan_workspace_active_sites(
            scratch.path(),
            &targets,
            &WorkspaceRewriteConfig::default(),
        )
        .unwrap();
        assert!(scan.scanned_files.contains(&rel("pkg_a/src/alpha_mod.rs")));
        assert!(scan.scanned_files.contains(&rel("pkg_b/src/alpha_mod.rs")));
        assert_eq!(scan.skips_by_category.inactive_cfg, 0);
    }
}
