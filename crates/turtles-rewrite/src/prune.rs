//! Workspace-level confined source loader, out-of-line non-test module discovery,
//! initial schemata workspace rewriter, and `WorkspaceResplicer` implementing
//! `turtles_model::PruneResplicer`.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use tracing::info_span;
use turtles_model::{
    MAX_WORKSPACE_MUTANT_SITES, MutantId, PathContainmentError, PruneResplicer, RespliceResult,
    SkipsByCategory, TurtlesError, UnviableBuildError, WorkspaceAttributionMap, WorkspaceRelPath,
    is_symlink_or_reparse, validate_no_symlink_components,
};

use crate::RewriteError;
use crate::exclusions::SKIP_RULE_VERSION;
use crate::operators::OperatorRegistry;
use crate::schemata::{
    MutantSite, OutOfLineModDecl, RewriteConfig, RewriteMetrics, RewritePlan, rewrite_file,
    rewrite_file_with_disabled,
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
    pub max_workspace_sites: u32,
    pub skip_rule_version: u32,
}

impl Default for WorkspaceRewriteConfig {
    fn default() -> Self {
        Self {
            registry: OperatorRegistry::default_v1(),
            allow_unsafe: false,
            max_workspace_sites: MAX_WORKSPACE_MUTANT_SITES,
            skip_rule_version: SKIP_RULE_VERSION,
        }
    }
}

/// Aggregate summary of an initial workspace schemata rewrite pass.
#[derive(Debug, Clone)]
pub struct WorkspaceRewriteSummary {
    pub sites: Vec<MutantSite>,
    pub max_mutant_id: u32,
    pub rewritten_files: Vec<WorkspaceRelPath>,
    pub skips_by_category: SkipsByCategory,
    pub excluded_inline_test_items: u64,
    pub attribution_map: WorkspaceAttributionMap,
}

#[derive(Debug, Clone)]
struct PlannedFileEntry {
    source: SourceFile,
    plan: RewritePlan,
    active_ids: Vec<MutantId>,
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
        let mut queue: VecDeque<(String, WorkspaceRelPath, bool)> = VecDeque::new();
        for target in targets {
            queue.push_back((target.package_name.clone(), target.root_file.clone(), true));
        }

        let mut visited: BTreeSet<WorkspaceRelPath> = BTreeSet::new();
        let mut next_id = 1u32;
        let mut sites: Vec<MutantSite> = Vec::new();
        let mut rewritten_files: Vec<WorkspaceRelPath> = Vec::new();
        let mut skips_by_category = SkipsByCategory::default();
        let mut excluded_inline_test_items = 0u64;
        let mut attribution_map = WorkspaceAttributionMap::new();
        let mut entries: Vec<PlannedFileEntry> = Vec::new();

        while let Some((package_name, rel_path, is_crate_root)) = queue.pop_front() {
            if !visited.insert(rel_path.clone()) {
                continue;
            }

            let source = SourceFile::load_confined(scratch_workspace_root, rel_path.clone())?;
            let file_cfg = RewriteConfig {
                package_name: package_name.clone(),
                registry: config.registry.clone(),
                max_workspace_sites: config.max_workspace_sites,
                allow_unsafe: config.allow_unsafe,
                skip_rule_version: config.skip_rule_version,
            };

            let output = rewrite_file(&source, &file_cfg, &mut next_id, metrics)?;

            for decl in output.plan.out_of_line_mods() {
                if let Some(child_rel) =
                    resolve_out_of_line_mod(scratch_workspace_root, &rel_path, is_crate_root, decl)?
                    && !visited.contains(&child_rel)
                {
                    queue.push_back((package_name.clone(), child_rel, false));
                }
            }

            merge_skips(&mut skips_by_category, output.skips());
            excluded_inline_test_items =
                excluded_inline_test_items.saturating_add(output.excluded_test_items());

            if !output.edits.is_empty() {
                source.write_spliced_confined(scratch_workspace_root, &output.edits, None)?;
                rewritten_files.push(rel_path.clone());
            }

            attribution_map.insert(rel_path, output.attribution_spans);
            let active_ids: Vec<MutantId> = output.active_sites.iter().map(|s| s.id).collect();
            sites.extend(output.active_sites);

            entries.push(PlannedFileEntry {
                source,
                plan: output.plan,
                active_ids,
            });
        }

        let max_mutant_id = sites.iter().map(|s| s.id.get()).max().unwrap_or(0);
        let summary = WorkspaceRewriteSummary {
            sites,
            max_mutant_id,
            rewritten_files,
            skips_by_category,
            excluded_inline_test_items,
            attribution_map: attribution_map.clone(),
        };
        let resplicer = Self {
            scratch_workspace_root: scratch_workspace_root.to_path_buf(),
            entries,
            disabled_ids: BTreeSet::new(),
            attribution_map,
        };
        Ok((resplicer, summary))
    }
}

impl PruneResplicer for WorkspaceResplicer {
    fn resplice_disabled(
        &mut self,
        disabled_ids: &BTreeSet<MutantId>,
    ) -> Result<RespliceResult, TurtlesError> {
        let span = info_span!(
            "rewrite.resplice_prune",
            "otel.kind" = "internal",
            count = tracing::field::Empty,
        );
        let _entered = span.enter();

        self.disabled_ids.extend(disabled_ids.iter().copied());

        let mut updated_files = Vec::new();
        for entry in &mut self.entries {
            let needs_update = entry
                .active_ids
                .iter()
                .any(|id| self.disabled_ids.contains(id));
            if !needs_update {
                continue;
            }

            let output = rewrite_file_with_disabled(&entry.source, &entry.plan, &self.disabled_ids)
                .map_err(map_rewrite_error)?;
            entry
                .source
                .write_spliced_confined(&self.scratch_workspace_root, &output.edits, None)
                .map_err(map_rewrite_error)?;

            entry.active_ids = output.active_sites.iter().map(|s| s.id).collect();
            self.attribution_map
                .insert(entry.source.rel_path().clone(), output.attribution_spans);
            updated_files.push(entry.source.rel_path().clone());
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
    dst.const_context = dst.const_context.saturating_add(src.const_context);
    dst.array_length = dst.array_length.saturating_add(src.array_length);
    dst.pattern = dst.pattern.saturating_add(src.pattern);
    dst.match_guard = dst.match_guard.saturating_add(src.match_guard);
    dst.unsafe_block = dst.unsafe_block.saturating_add(src.unsafe_block);
    dst.macro_invocation = dst.macro_invocation.saturating_add(src.macro_invocation);
    dst.non_switchable_operator = dst
        .non_switchable_operator
        .saturating_add(src.non_switchable_operator);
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
    use std::collections::BTreeSet;
    use std::fs;

    use turtles_model::{
        MutantId, PathContainmentError, PruneResplicer, TurtlesError, WorkspaceRelPath,
    };

    use super::{RewriteTargetRoot, WorkspaceResplicer, WorkspaceRewriteConfig, map_rewrite_error};
    use crate::RewriteError;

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
}
