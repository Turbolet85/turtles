//! Multi-crate workspace package (`-p`) and file (`-f`) scope resolution.

use std::collections::BTreeSet;

use turtles_model::{
    ConfigError, DEFAULT_MAX_DIAGNOSTIC_BYTES, TurtlesError, WorkspaceRelPath,
    sanitize_diagnostic_fragment,
};

use crate::{ExecError, TargetWorkspace, WorkspaceMember};

/// Resolved package and file scope for a workspace mutation run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedWorkspaceScope {
    /// Canonical sorted unique packages represented by the run's scope (recorded in `RunScope.packages`).
    pub selected_packages: Vec<String>,
    /// Canonical sorted unique packages whose targets must be rewritten, runtime-injected, and compiled.
    pub build_packages: Vec<String>,
    /// Canonical sorted unique workspace-relative files explicitly selected via `-f` or `.turtles.toml`.
    pub selected_files: Vec<WorkspaceRelPath>,
    /// `true` when explicit `-p` / `-f` or `.turtles.toml` `packages` / `files` selectors were active.
    pub is_scoped: bool,
}

fn member_prefix_match_len(member: &WorkspaceMember, file: &WorkspaceRelPath) -> Option<usize> {
    match member.manifest_rel.parent() {
        Some(parent) => {
            let file_str = file.as_str();
            let parent_str = parent.as_str();
            if file_str.len() > parent_str.len()
                && file_str.starts_with(parent_str)
                && file_str.as_bytes()[parent_str.len()] == b'/'
            {
                Some(parent_str.len() + 1)
            } else {
                None
            }
        }
        None => Some(0),
    }
}

/// Resolves the owning [`WorkspaceMember`] for a workspace-relative file path.
///
/// Exact Cargo target root matches (`target.rel_path == *file`) take precedence;
/// otherwise the member with the longest matching `manifest_rel.parent()` directory
/// prefix wins (so nested workspace members take precedence over a root package).
pub fn find_member_for_file<'a>(
    workspace: &'a TargetWorkspace,
    file: &WorkspaceRelPath,
) -> Option<&'a WorkspaceMember> {
    if let Some(exact) = workspace
        .members
        .iter()
        .find(|member| member.targets.iter().any(|target| target.rel_path == *file))
    {
        return Some(exact);
    }

    let mut best: Option<(usize, &'a WorkspaceMember)> = None;
    for member in &workspace.members {
        let Some(len) = member_prefix_match_len(member, file) else {
            continue;
        };
        if best.is_none_or(|(best_len, _)| len > best_len) {
            best = Some((len, member));
        }
    }
    best.map(|(_, member)| member)
}

fn validate_requested_packages(
    workspace: &TargetWorkspace,
    requested_packages: &[String],
) -> Result<BTreeSet<String>, ExecError> {
    let known: BTreeSet<&str> = workspace.members.iter().map(|m| m.name.as_str()).collect();
    let mut canonical = BTreeSet::new();
    for package in requested_packages {
        if !known.contains(package.as_str()) {
            let safe = sanitize_diagnostic_fragment(package, DEFAULT_MAX_DIAGNOSTIC_BYTES);
            let detail = format!("unknown workspace package '{safe}'");
            tracing::error!(
                input_rejected_reason = "invalid_flag",
                package = %safe,
                exit_code = 1_i64,
                error = %detail,
                "workspace package scope validation rejected"
            );
            return Err(ExecError::Model(TurtlesError::Config(
                ConfigError::InvalidField {
                    field: "packages",
                    detail,
                },
            )));
        }
        canonical.insert(package.clone());
    }
    Ok(canonical)
}

fn owning_packages_for_files(
    workspace: &TargetWorkspace,
    files: &BTreeSet<WorkspaceRelPath>,
) -> BTreeSet<String> {
    let mut owners = BTreeSet::new();
    for file in files {
        if let Some(member) = find_member_for_file(workspace, file) {
            owners.insert(member.name.clone());
        }
    }
    owners
}

/// Resolves requested package and file selectors against discovered workspace members.
///
/// Fails closed with `ConfigError::InvalidField { field: "packages", .. }` if any
/// requested package does not exist in `workspace.members`. When both packages and files
/// are requested, `selected_packages` retains the requested package set while
/// `build_packages` holds their intersection with the files' owning members.
pub fn resolve_workspace_scope(
    workspace: &TargetWorkspace,
    requested_packages: &[String],
    requested_files: &[WorkspaceRelPath],
) -> Result<ResolvedWorkspaceScope, ExecError> {
    let req_pkgs = validate_requested_packages(workspace, requested_packages)?;
    let req_files: BTreeSet<WorkspaceRelPath> = requested_files.iter().cloned().collect();

    if req_pkgs.is_empty() && req_files.is_empty() {
        let all_pkgs: Vec<String> = workspace
            .members
            .iter()
            .map(|m| m.name.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        return Ok(ResolvedWorkspaceScope {
            selected_packages: all_pkgs.clone(),
            build_packages: all_pkgs,
            selected_files: Vec::new(),
            is_scoped: false,
        });
    }

    if req_files.is_empty() {
        let pkgs: Vec<String> = req_pkgs.into_iter().collect();
        return Ok(ResolvedWorkspaceScope {
            selected_packages: pkgs.clone(),
            build_packages: pkgs,
            selected_files: Vec::new(),
            is_scoped: true,
        });
    }

    let owning_pkgs = owning_packages_for_files(workspace, &req_files);
    let selected_files: Vec<WorkspaceRelPath> = req_files.into_iter().collect();

    if req_pkgs.is_empty() {
        let owners: Vec<String> = owning_pkgs.into_iter().collect();
        return Ok(ResolvedWorkspaceScope {
            selected_packages: owners.clone(),
            build_packages: owners,
            selected_files,
            is_scoped: true,
        });
    }

    let build_packages: Vec<String> = req_pkgs.intersection(&owning_pkgs).cloned().collect();
    let selected_packages: Vec<String> = req_pkgs.into_iter().collect();

    Ok(ResolvedWorkspaceScope {
        selected_packages,
        build_packages,
        selected_files,
        is_scoped: true,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use turtles_model::{ConfigError, ExitCode, TurtlesError, WorkspaceRelPath};

    use super::{ResolvedWorkspaceScope, find_member_for_file, resolve_workspace_scope};
    use crate::{
        ExcludedTargets, ExecError, MutationTarget, TargetKind, TargetWorkspace, WorkspaceMember,
    };

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    fn member(name: &str, manifest: &str, lib_path: &str) -> WorkspaceMember {
        WorkspaceMember {
            name: name.to_owned(),
            manifest_rel: rel(manifest),
            targets: vec![MutationTarget {
                name: name.to_owned(),
                kind: TargetKind::Lib,
                rel_path: rel(lib_path),
            }],
            extra_target_paths: Vec::new(),
            excluded: ExcludedTargets::default(),
            harness_false_targets: BTreeSet::new(),
        }
    }

    fn multi_crate_workspace(include_root_pkg: bool) -> TargetWorkspace {
        let mut members = vec![
            member("beta", "crates/beta/Cargo.toml", "crates/beta/src/lib.rs"),
            member(
                "alpha",
                "crates/alpha/Cargo.toml",
                "crates/alpha/src/lib.rs",
            ),
            member(
                "alpha-sub",
                "crates/alpha/sub/Cargo.toml",
                "crates/alpha/sub/src/lib.rs",
            ),
        ];
        if include_root_pkg {
            members.push(member("rootpkg", "Cargo.toml", "src/lib.rs"));
        }
        TargetWorkspace {
            root: PathBuf::from("/workspace"),
            has_lockfile: true,
            members,
            siblings: Vec::new(),
        }
    }

    #[test]
    fn unscoped_mode_selects_all_workspace_members_sorted_and_unscoped() {
        let ws = multi_crate_workspace(false);
        let scope = resolve_workspace_scope(&ws, &[], &[]).unwrap();
        assert_eq!(
            scope,
            ResolvedWorkspaceScope {
                selected_packages: vec![
                    "alpha".to_owned(),
                    "alpha-sub".to_owned(),
                    "beta".to_owned(),
                ],
                build_packages: vec![
                    "alpha".to_owned(),
                    "alpha-sub".to_owned(),
                    "beta".to_owned(),
                ],
                selected_files: vec![],
                is_scoped: false,
            }
        );
    }

    #[test]
    fn package_only_mode_sorts_deduplicates_and_rejects_unknown_packages() {
        let ws = multi_crate_workspace(false);
        let scope = resolve_workspace_scope(
            &ws,
            &["beta".to_owned(), "alpha".to_owned(), "beta".to_owned()],
            &[],
        )
        .unwrap();
        assert_eq!(
            scope,
            ResolvedWorkspaceScope {
                selected_packages: vec!["alpha".to_owned(), "beta".to_owned()],
                build_packages: vec!["alpha".to_owned(), "beta".to_owned()],
                selected_files: vec![],
                is_scoped: true,
            }
        );

        let err = resolve_workspace_scope(&ws, &["does-not-exist".to_owned()], &[]).unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
        assert!(matches!(
            err,
            ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
                field: "packages",
                ..
            }))
        ));

        let dirty_pkg = "\x1b[31mghost-pkg\x1b[0m\nspoof";
        let dirty_err = resolve_workspace_scope(&ws, &[dirty_pkg.to_owned()], &[]).unwrap_err();
        let rendered = dirty_err.to_string();
        assert!(rendered.contains("unknown workspace package 'ghost-pkg spoof'"));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\n'));
    }

    #[test]
    fn file_only_mode_derives_owning_members_with_longest_prefix_precedence() {
        let ws = multi_crate_workspace(true);

        // Exact target match.
        assert_eq!(
            find_member_for_file(&ws, &rel("crates/alpha/src/lib.rs")).map(|m| m.name.as_str()),
            Some("alpha")
        );
        // Nested member wins over shallower member and root package.
        assert_eq!(
            find_member_for_file(&ws, &rel("crates/alpha/sub/src/deep.rs"))
                .map(|m| m.name.as_str()),
            Some("alpha-sub")
        );
        // Non-target module inside root package falls back to root package.
        assert_eq!(
            find_member_for_file(&ws, &rel("src/helper.rs")).map(|m| m.name.as_str()),
            Some("rootpkg")
        );

        let scope = resolve_workspace_scope(
            &ws,
            &[],
            &[
                rel("crates/alpha/sub/src/deep.rs"),
                rel("crates/beta/src/util.rs"),
                rel("crates/beta/src/util.rs"),
            ],
        )
        .unwrap();
        assert_eq!(
            scope,
            ResolvedWorkspaceScope {
                selected_packages: vec!["alpha-sub".to_owned(), "beta".to_owned()],
                build_packages: vec!["alpha-sub".to_owned(), "beta".to_owned()],
                selected_files: vec![
                    rel("crates/alpha/sub/src/deep.rs"),
                    rel("crates/beta/src/util.rs"),
                ],
                is_scoped: true,
            }
        );

        // Virtual workspace file outside any member directory returns None / empty owners.
        let virtual_ws = multi_crate_workspace(false);
        assert!(find_member_for_file(&virtual_ws, &rel("README.md")).is_none());
        let orphan_scope = resolve_workspace_scope(&virtual_ws, &[], &[rel("README.md")]).unwrap();
        assert!(orphan_scope.selected_packages.is_empty());
        assert!(orphan_scope.build_packages.is_empty());
        assert_eq!(orphan_scope.selected_files, vec![rel("README.md")]);
        assert!(orphan_scope.is_scoped);
    }

    #[test]
    fn combined_package_and_file_mode_intersects_build_packages_and_preserves_selected_packages() {
        let ws = multi_crate_workspace(false);

        // Overlapping: `-p alpha -p beta -f crates/alpha/src/math.rs`
        let overlapping = resolve_workspace_scope(
            &ws,
            &["beta".to_owned(), "alpha".to_owned()],
            &[rel("crates/alpha/src/math.rs")],
        )
        .unwrap();
        assert_eq!(
            overlapping,
            ResolvedWorkspaceScope {
                selected_packages: vec!["alpha".to_owned(), "beta".to_owned()],
                build_packages: vec!["alpha".to_owned()],
                selected_files: vec![rel("crates/alpha/src/math.rs")],
                is_scoped: true,
            }
        );

        // Disjoint: `-p alpha -f crates/beta/src/lib.rs` -> empty build_packages.
        let disjoint =
            resolve_workspace_scope(&ws, &["alpha".to_owned()], &[rel("crates/beta/src/lib.rs")])
                .unwrap();
        assert_eq!(
            disjoint,
            ResolvedWorkspaceScope {
                selected_packages: vec!["alpha".to_owned()],
                build_packages: vec![],
                selected_files: vec![rel("crates/beta/src/lib.rs")],
                is_scoped: true,
            }
        );
    }
}
