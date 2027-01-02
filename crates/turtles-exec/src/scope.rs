//! Multi-crate workspace package (`-p`) and file (`-f`) scope resolution.

use std::collections::BTreeSet;
use std::path::Path;
use std::{fs, io};

use turtles_model::{
    ConfigError, DEFAULT_MAX_DIAGNOSTIC_BYTES, PathContainmentError, TurtlesError,
    WorkspaceRelPath, is_symlink_or_reparse, sanitize_diagnostic_fragment,
    validate_confined_dir_root,
};

use crate::{ExecError, TargetWorkspace, WorkspaceMember};

/// Resolved package and file scope for a workspace mutation run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedWorkspaceScope {
    /// Canonical sorted unique packages represented by the run's scope (recorded in `RunScope.packages`).
    pub selected_packages: Vec<String>,
    /// Canonical sorted unique packages whose targets must be rewritten, runtime-injected, and compiled.
    pub build_packages: Vec<String>,
    /// Canonical sorted unique packages to compile and test when `is_diff_narrowed` is active
    /// (owning packages plus transitive reverse workspace dependents).
    pub diff_test_packages: Vec<String>,
    /// Canonical sorted unique packages explicitly selected for test execution via `--test-package`.
    pub test_packages: Vec<String>,
    /// `true` when `--test-workspace` / `test_workspace = true` directs tests to run across all workspace members.
    pub test_workspace: bool,
    /// Canonical sorted unique integration test target names selected via `--test-target` / `.turtles.toml`.
    pub test_targets: Vec<String>,
    /// `true` when `--lib` / `test_lib = true` explicitly selects library unit test targets.
    pub test_lib: bool,
    /// Canonical sorted unique workspace-relative files explicitly selected via `-f` or `.turtles.toml`.
    pub selected_files: Vec<WorkspaceRelPath>,
    /// `true` when explicit `-p` / `-f` or `.turtles.toml` `packages` / `files` selectors were active.
    pub is_scoped: bool,
    /// `true` when unscoped `--in-diff` narrowed builds and runtime injection to the minimal
    /// affected workspace packages while keeping reverse-dependent test execution.
    pub is_diff_narrowed: bool,
    /// `true` when explicit `--test-package` or `.turtles.toml` `test_packages` selectors were active.
    pub is_test_scoped: bool,
}

impl ResolvedWorkspaceScope {
    /// Returns the package list to pass to `cargo test --no-run` (`Vec::new()` selects `--workspace`).
    pub fn cargo_test_packages(&self) -> Vec<String> {
        if self.test_workspace {
            Vec::new()
        } else if self.is_test_scoped {
            self.test_packages.clone()
        } else if self.is_scoped {
            self.build_packages.clone()
        } else if self.is_diff_narrowed {
            self.diff_test_packages.clone()
        } else {
            Vec::new()
        }
    }

    /// Maps [`Self::cargo_test_packages`] onto exact `<name>@<version>` Cargo
    /// package specifications so transitive self-dependencies never trigger
    /// ambiguous `-p <name>` errors.
    pub fn cargo_test_package_specs(&self, workspace: &TargetWorkspace) -> Vec<String> {
        self.cargo_test_packages()
            .into_iter()
            .map(|name| {
                workspace
                    .members
                    .iter()
                    .find(|m| m.name == name)
                    .map_or(name, WorkspaceMember::cargo_pkg_spec)
            })
            .collect()
    }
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

fn validate_requested_packages_for_field(
    workspace: &TargetWorkspace,
    requested_packages: &[String],
    field: &'static str,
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
                ConfigError::InvalidField { field, detail },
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

fn validate_requested_test_targets(
    workspace: &TargetWorkspace,
    effective_test_packages: Option<&[String]>,
    requested_test_targets: &[String],
) -> Result<Vec<String>, ExecError> {
    if requested_test_targets.is_empty() {
        return Ok(Vec::new());
    }

    let pkg_filter: Option<BTreeSet<&str>> =
        effective_test_packages.map(|pkgs| pkgs.iter().map(String::as_str).collect());
    let mut allowed: BTreeSet<&str> = BTreeSet::new();
    for member in &workspace.members {
        if pkg_filter
            .as_ref()
            .is_none_or(|pkgs| pkgs.contains(member.name.as_str()))
        {
            allowed.extend(member.integration_test_targets.iter().map(String::as_str));
        }
    }

    let mut canonical = BTreeSet::new();
    for target in requested_test_targets {
        if !allowed.contains(target.as_str()) {
            let safe = sanitize_diagnostic_fragment(target, DEFAULT_MAX_DIAGNOSTIC_BYTES);
            let detail = format!("unknown integration test target '{safe}' in selected test scope");
            tracing::error!(
                input_rejected_reason = "invalid_flag",
                exit_code = 1_i64,
                error = %detail,
                "workspace test target scope validation rejected"
            );
            return Err(ExecError::Model(TurtlesError::Config(
                ConfigError::InvalidField {
                    field: "test_targets",
                    detail,
                },
            )));
        }
        canonical.insert(target.clone());
    }

    Ok(canonical.into_iter().collect())
}

fn validate_test_lib(
    workspace: &TargetWorkspace,
    effective_test_packages: Option<&[String]>,
    test_lib: bool,
) -> Result<(), ExecError> {
    if !test_lib {
        return Ok(());
    }
    let pkg_filter: Option<BTreeSet<&str>> =
        effective_test_packages.map(|pkgs| pkgs.iter().map(String::as_str).collect());
    let has_lib = workspace.members.iter().any(|member| {
        pkg_filter
            .as_ref()
            .is_none_or(|pkgs| pkgs.contains(member.name.as_str()))
            && member.has_lib_target()
    });
    if !has_lib {
        let detail = "no library targets found in selected test scope".to_owned();
        tracing::error!(
            input_rejected_reason = "invalid_flag",
            exit_code = 1_i64,
            error = %detail,
            "workspace library test scope validation rejected"
        );
        return Err(ExecError::Model(TurtlesError::Config(
            ConfigError::InvalidField {
                field: "test_lib",
                detail,
            },
        )));
    }
    Ok(())
}

/// Validates every path component of every diff entry against `workspace_root`
/// without following symlinks (never calls `Path::canonicalize()`).
///
/// Fails closed with [`PathContainmentError::SymlinkDetected`] on any symlink or
/// reparse component (including intermediate directories) and
/// [`PathContainmentError::NotADirectory`] on non-directory prefixes, while
/// permitting `ErrorKind::NotFound` after existing prefix components pass so
/// deleted files and non-matching docs paths remain accepted.
pub fn validate_diff_entries_no_follow(
    workspace_root: &Path,
    diff_files: &BTreeSet<WorkspaceRelPath>,
) -> Result<(), ExecError> {
    validate_confined_dir_root(workspace_root)
        .map_err(|err| ExecError::Model(TurtlesError::PathContainment(err)))?;
    for rel in diff_files {
        let segments: Vec<&str> = rel.as_str().split('/').collect();
        let last_idx = segments.len().saturating_sub(1);
        let mut current = workspace_root.to_path_buf();
        let mut prefix = String::new();
        for (idx, seg) in segments.iter().enumerate() {
            current.push(seg);
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        return Err(ExecError::Model(TurtlesError::PathContainment(
                            PathContainmentError::SymlinkDetected { path: prefix },
                        )));
                    }
                    if idx < last_idx && !meta.file_type().is_dir() {
                        return Err(ExecError::Model(TurtlesError::PathContainment(
                            PathContainmentError::NotADirectory { path: prefix },
                        )));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                Err(err) => {
                    return Err(ExecError::Model(TurtlesError::PathContainment(
                        PathContainmentError::Io {
                            path: prefix,
                            kind: err.kind(),
                        },
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Resolves requested mutation package/file selectors and decoupled test-execution
/// package/workspace/target selectors against discovered workspace members.
///
/// Fails closed with `ConfigError::InvalidField` if `test_workspace` conflicts with
/// `requested_test_packages`, if any requested package or test package does not exist
/// in `workspace.members`, if any requested integration test target is absent from
/// the effective Cargo test package set, or if `test_lib` is requested when no member
/// in the effective Cargo test package set has a library target. Test-only packages
/// are never added to `build_packages`.
pub fn resolve_workspace_scope(
    workspace: &TargetWorkspace,
    requested_packages: &[String],
    requested_files: &[WorkspaceRelPath],
    requested_test_packages: &[String],
    test_workspace: bool,
    requested_test_targets: &[String],
    test_lib: bool,
) -> Result<ResolvedWorkspaceScope, ExecError> {
    resolve_workspace_scope_with_diff(
        workspace,
        requested_packages,
        requested_files,
        requested_test_packages,
        test_workspace,
        requested_test_targets,
        test_lib,
        None,
    )
}

/// Variant of [`resolve_workspace_scope`] supporting surgical package narrowing
/// for unscoped `--in-diff` runs while retaining transitive reverse workspace
/// dependents in `diff_test_packages`.
#[allow(clippy::too_many_arguments)]
pub fn resolve_workspace_scope_with_diff(
    workspace: &TargetWorkspace,
    requested_packages: &[String],
    requested_files: &[WorkspaceRelPath],
    requested_test_packages: &[String],
    test_workspace: bool,
    requested_test_targets: &[String],
    test_lib: bool,
    diff_files: Option<&BTreeSet<WorkspaceRelPath>>,
) -> Result<ResolvedWorkspaceScope, ExecError> {
    if test_workspace && !requested_test_packages.is_empty() {
        let detail = "test_workspace cannot be combined with test_packages".to_owned();
        tracing::error!(
            input_rejected_reason = "invalid_flag",
            exit_code = 1_i64,
            error = %detail,
            "workspace test scope conflict rejected"
        );
        return Err(ExecError::Model(TurtlesError::Config(
            ConfigError::InvalidField {
                field: "test_workspace",
                detail,
            },
        )));
    }

    let req_pkgs =
        validate_requested_packages_for_field(workspace, requested_packages, "packages")?;
    let req_test_pkgs =
        validate_requested_packages_for_field(workspace, requested_test_packages, "test_packages")?;
    let test_packages: Vec<String> = req_test_pkgs.into_iter().collect();
    let is_test_scoped = !test_packages.is_empty();
    let req_files: BTreeSet<WorkspaceRelPath> = requested_files.iter().cloned().collect();

    let mut scope = if req_pkgs.is_empty() && req_files.is_empty() {
        if let Some(changed_files) = diff_files {
            let owning_pkgs = owning_packages_for_files(workspace, changed_files);
            let diff_test_packages: Vec<String> = workspace
                .reverse_workspace_dependents(&owning_pkgs)
                .into_iter()
                .collect();
            let build_packages: Vec<String> = owning_pkgs.into_iter().collect();
            ResolvedWorkspaceScope {
                selected_packages: build_packages.clone(),
                build_packages,
                diff_test_packages,
                test_packages,
                test_workspace,
                test_targets: Vec::new(),
                test_lib,
                selected_files: Vec::new(),
                is_scoped: false,
                is_diff_narrowed: true,
                is_test_scoped,
            }
        } else {
            let all_pkgs: Vec<String> = workspace
                .members
                .iter()
                .map(|m| m.name.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            ResolvedWorkspaceScope {
                selected_packages: all_pkgs.clone(),
                build_packages: all_pkgs,
                diff_test_packages: Vec::new(),
                test_packages,
                test_workspace,
                test_targets: Vec::new(),
                test_lib,
                selected_files: Vec::new(),
                is_scoped: false,
                is_diff_narrowed: false,
                is_test_scoped,
            }
        }
    } else if req_files.is_empty() {
        let pkgs: Vec<String> = req_pkgs.into_iter().collect();
        ResolvedWorkspaceScope {
            selected_packages: pkgs.clone(),
            build_packages: pkgs,
            diff_test_packages: Vec::new(),
            test_packages,
            test_workspace,
            test_targets: Vec::new(),
            test_lib,
            selected_files: Vec::new(),
            is_scoped: true,
            is_diff_narrowed: false,
            is_test_scoped,
        }
    } else {
        let owning_pkgs = owning_packages_for_files(workspace, &req_files);
        let selected_files: Vec<WorkspaceRelPath> = req_files.into_iter().collect();

        if req_pkgs.is_empty() {
            let owners: Vec<String> = owning_pkgs.into_iter().collect();
            ResolvedWorkspaceScope {
                selected_packages: owners.clone(),
                build_packages: owners,
                diff_test_packages: Vec::new(),
                test_packages,
                test_workspace,
                test_targets: Vec::new(),
                test_lib,
                selected_files,
                is_scoped: true,
                is_diff_narrowed: false,
                is_test_scoped,
            }
        } else {
            let build_packages: Vec<String> =
                req_pkgs.intersection(&owning_pkgs).cloned().collect();
            let selected_packages: Vec<String> = req_pkgs.into_iter().collect();

            ResolvedWorkspaceScope {
                selected_packages,
                build_packages,
                diff_test_packages: Vec::new(),
                test_packages,
                test_workspace,
                test_targets: Vec::new(),
                test_lib,
                selected_files,
                is_scoped: true,
                is_diff_narrowed: false,
                is_test_scoped,
            }
        }
    };

    let effective_pkgs: Option<&[String]> = if scope.test_workspace {
        None
    } else if scope.is_test_scoped {
        Some(&scope.test_packages)
    } else if scope.is_scoped {
        Some(&scope.build_packages)
    } else if scope.is_diff_narrowed && !scope.diff_test_packages.is_empty() {
        Some(&scope.diff_test_packages)
    } else {
        None
    };
    validate_test_lib(workspace, effective_pkgs, test_lib)?;
    scope.test_targets =
        validate_requested_test_targets(workspace, effective_pkgs, requested_test_targets)?;

    Ok(scope)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use turtles_model::{ConfigError, ExitCode, TurtlesError, WorkspaceRelPath};

    use super::{
        ResolvedWorkspaceScope, find_member_for_file, resolve_workspace_scope,
        resolve_workspace_scope_with_diff, validate_diff_entries_no_follow,
    };
    use crate::{
        ExcludedTargets, ExecError, MutationTarget, TargetKind, TargetWorkspace, WorkspaceMember,
    };

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    fn member(name: &str, manifest: &str, lib_path: &str) -> WorkspaceMember {
        WorkspaceMember {
            name: name.to_owned(),
            version: "0.2.0".to_owned(),
            manifest_rel: rel(manifest),
            targets: vec![MutationTarget {
                name: name.to_owned(),
                kind: TargetKind::Lib,
                rel_path: rel(lib_path),
            }],
            extra_target_paths: Vec::new(),
            excluded: ExcludedTargets::default(),
            harness_false_targets: BTreeSet::new(),
            integration_test_targets: BTreeSet::new(),
            active_features: BTreeSet::new(),
            workspace_dependencies: BTreeSet::new(),
        }
    }

    fn member_with_tests(
        name: &str,
        manifest: &str,
        lib_path: &str,
        integration_tests: &[&str],
    ) -> WorkspaceMember {
        let mut m = member(name, manifest, lib_path);
        m.integration_test_targets = integration_tests.iter().map(|s| (*s).to_owned()).collect();
        m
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
            enclosing_ceiling: None,
            has_lockfile: true,
            members,
            siblings: Vec::new(),
        }
    }

    fn bin_only_member(name: &str, manifest: &str, bin_path: &str) -> WorkspaceMember {
        WorkspaceMember {
            name: name.to_owned(),
            version: "0.2.0".to_owned(),
            manifest_rel: rel(manifest),
            targets: vec![MutationTarget {
                name: name.to_owned(),
                kind: TargetKind::Bin,
                rel_path: rel(bin_path),
            }],
            extra_target_paths: Vec::new(),
            excluded: ExcludedTargets::default(),
            harness_false_targets: BTreeSet::new(),
            integration_test_targets: BTreeSet::new(),
            active_features: BTreeSet::new(),
            workspace_dependencies: BTreeSet::new(),
        }
    }

    #[test]
    fn v5_lib_target_selection_validates_lib_bin_mixed_and_multi_crate_scopes() {
        let lib_only_ws = TargetWorkspace {
            root: PathBuf::from("/workspace"),
            enclosing_ceiling: None,
            has_lockfile: true,
            members: vec![member_with_tests(
                "libcrate",
                "Cargo.toml",
                "src/lib.rs",
                &["it_a"],
            )],
            siblings: Vec::new(),
        };
        let lib_scope = resolve_workspace_scope(
            &lib_only_ws,
            &[],
            &[],
            &[],
            false,
            &["it_a".to_owned()],
            true,
        )
        .unwrap();
        assert!(lib_scope.test_lib);
        assert_eq!(lib_scope.test_targets, vec!["it_a"]);

        let bin_only_ws = TargetWorkspace {
            root: PathBuf::from("/workspace"),
            enclosing_ceiling: None,
            has_lockfile: true,
            members: vec![bin_only_member("binonly", "Cargo.toml", "src/main.rs")],
            siblings: Vec::new(),
        };
        let bin_err =
            resolve_workspace_scope(&bin_only_ws, &[], &[], &[], false, &[], true).unwrap_err();
        assert_eq!(bin_err.exit_code(), ExitCode::InternalOrUsageError);
        assert!(matches!(
            bin_err,
            ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
                field: "test_lib",
                ref detail,
            })) if detail == "no library targets found in selected test scope"
        ));

        let mixed_ws = TargetWorkspace {
            root: PathBuf::from("/workspace"),
            enclosing_ceiling: None,
            has_lockfile: true,
            members: vec![
                member(
                    "libpkg",
                    "crates/libpkg/Cargo.toml",
                    "crates/libpkg/src/lib.rs",
                ),
                bin_only_member(
                    "binpkg",
                    "crates/binpkg/Cargo.toml",
                    "crates/binpkg/src/main.rs",
                ),
            ],
            siblings: Vec::new(),
        };
        assert!(
            resolve_workspace_scope(&mixed_ws, &[], &[], &[], false, &[], true)
                .unwrap()
                .test_lib
        );
        let scoped_bin_err = resolve_workspace_scope(
            &mixed_ws,
            &["libpkg".to_owned()],
            &[],
            &["binpkg".to_owned()],
            false,
            &[],
            true,
        )
        .unwrap_err();
        assert!(matches!(
            scoped_bin_err,
            ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
                field: "test_lib",
                ..
            }))
        ));
        let tw_mixed =
            resolve_workspace_scope(&mixed_ws, &["binpkg".to_owned()], &[], &[], true, &[], true)
                .unwrap();
        assert!(tw_mixed.test_lib);
        let empty_err = resolve_workspace_scope(
            &mixed_ws,
            &["libpkg".to_owned()],
            &[rel("crates/binpkg/src/main.rs")],
            &[],
            false,
            &[],
            true,
        )
        .unwrap_err();
        assert!(matches!(
            empty_err,
            ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
                field: "test_lib",
                ..
            }))
        ));
    }

    #[test]
    fn unscoped_mode_selects_all_workspace_members_sorted_and_unscoped() {
        let ws = multi_crate_workspace(false);
        let scope = resolve_workspace_scope(&ws, &[], &[], &[], false, &[], false).unwrap();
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
                diff_test_packages: vec![],
                test_packages: vec![],
                test_workspace: false,
                test_targets: vec![],
                test_lib: false,
                selected_files: vec![],
                is_scoped: false,
                is_diff_narrowed: false,
                is_test_scoped: false,
            }
        );
        assert!(scope.cargo_test_packages().is_empty());
    }

    #[test]
    fn package_only_mode_sorts_deduplicates_and_rejects_unknown_packages() {
        let ws = multi_crate_workspace(false);
        let scope = resolve_workspace_scope(
            &ws,
            &["beta".to_owned(), "alpha".to_owned(), "beta".to_owned()],
            &[],
            &[],
            false,
            &[],
            false,
        )
        .unwrap();
        assert_eq!(
            scope,
            ResolvedWorkspaceScope {
                selected_packages: vec!["alpha".to_owned(), "beta".to_owned()],
                build_packages: vec!["alpha".to_owned(), "beta".to_owned()],
                diff_test_packages: vec![],
                test_packages: vec![],
                test_workspace: false,
                test_targets: vec![],
                test_lib: false,
                selected_files: vec![],
                is_scoped: true,
                is_diff_narrowed: false,
                is_test_scoped: false,
            }
        );
        assert_eq!(
            scope.cargo_test_packages(),
            vec!["alpha".to_owned(), "beta".to_owned()]
        );
        assert_eq!(
            scope.cargo_test_package_specs(&ws),
            vec!["alpha@0.2.0".to_owned(), "beta@0.2.0".to_owned()]
        );

        let err = resolve_workspace_scope(
            &ws,
            &["does-not-exist".to_owned()],
            &[],
            &[],
            false,
            &[],
            false,
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
        assert!(matches!(
            err,
            ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
                field: "packages",
                ..
            }))
        ));

        let dirty_pkg = "\x1b[31mghost-pkg\x1b[0m\nspoof";
        let dirty_err =
            resolve_workspace_scope(&ws, &[dirty_pkg.to_owned()], &[], &[], false, &[], false)
                .unwrap_err();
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
            &[],
            false,
            &[],
            false,
        )
        .unwrap();
        assert_eq!(
            scope,
            ResolvedWorkspaceScope {
                selected_packages: vec!["alpha-sub".to_owned(), "beta".to_owned()],
                build_packages: vec!["alpha-sub".to_owned(), "beta".to_owned()],
                diff_test_packages: vec![],
                test_packages: vec![],
                test_workspace: false,
                test_targets: vec![],
                test_lib: false,
                selected_files: vec![
                    rel("crates/alpha/sub/src/deep.rs"),
                    rel("crates/beta/src/util.rs"),
                ],
                is_scoped: true,
                is_diff_narrowed: false,
                is_test_scoped: false,
            }
        );

        // Virtual workspace file outside any member directory returns None / empty owners.
        let virtual_ws = multi_crate_workspace(false);
        assert!(find_member_for_file(&virtual_ws, &rel("README.md")).is_none());
        let orphan_scope = resolve_workspace_scope(
            &virtual_ws,
            &[],
            &[rel("README.md")],
            &[],
            false,
            &[],
            false,
        )
        .unwrap();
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
            &[],
            false,
            &[],
            false,
        )
        .unwrap();
        assert_eq!(
            overlapping,
            ResolvedWorkspaceScope {
                selected_packages: vec!["alpha".to_owned(), "beta".to_owned()],
                build_packages: vec!["alpha".to_owned()],
                diff_test_packages: vec![],
                test_packages: vec![],
                test_workspace: false,
                test_targets: vec![],
                test_lib: false,
                selected_files: vec![rel("crates/alpha/src/math.rs")],
                is_scoped: true,
                is_diff_narrowed: false,
                is_test_scoped: false,
            }
        );

        // Disjoint: `-p alpha -f crates/beta/src/lib.rs` -> empty build_packages.
        let disjoint = resolve_workspace_scope(
            &ws,
            &["alpha".to_owned()],
            &[rel("crates/beta/src/lib.rs")],
            &[],
            false,
            &[],
            false,
        )
        .unwrap();
        assert_eq!(
            disjoint,
            ResolvedWorkspaceScope {
                selected_packages: vec!["alpha".to_owned()],
                build_packages: vec![],
                diff_test_packages: vec![],
                test_packages: vec![],
                test_workspace: false,
                test_targets: vec![],
                test_lib: false,
                selected_files: vec![rel("crates/beta/src/lib.rs")],
                is_scoped: true,
                is_diff_narrowed: false,
                is_test_scoped: false,
            }
        );
    }

    #[test]
    fn test_scope_resolution_separates_mutation_and_test_packages_fail_closed() {
        let ws = multi_crate_workspace(false);

        // Decoupled `-p alpha --test-package beta --test-package alpha-sub` keeps build_packages strictly on `alpha`.
        let scoped_tests = resolve_workspace_scope(
            &ws,
            &["alpha".to_owned()],
            &[],
            &["beta".to_owned(), "alpha-sub".to_owned(), "beta".to_owned()],
            false,
            &[],
            false,
        )
        .unwrap();
        assert_eq!(scoped_tests.selected_packages, vec!["alpha"]);
        assert_eq!(scoped_tests.build_packages, vec!["alpha"]);
        assert_eq!(scoped_tests.test_packages, vec!["alpha-sub", "beta"]);
        assert!(!scoped_tests.test_workspace);
        assert!(scoped_tests.is_scoped);
        assert!(scoped_tests.is_test_scoped);
        assert_eq!(
            scoped_tests.cargo_test_packages(),
            vec!["alpha-sub", "beta"]
        );
        assert_eq!(
            scoped_tests.cargo_test_package_specs(&ws),
            vec!["alpha-sub@0.2.0", "beta@0.2.0"]
        );

        // `-p alpha --test-workspace` mutates only `alpha` while directing cargo test to `--workspace` (empty list).
        let ws_tests =
            resolve_workspace_scope(&ws, &["alpha".to_owned()], &[], &[], true, &[], false)
                .unwrap();
        assert_eq!(ws_tests.selected_packages, vec!["alpha"]);
        assert_eq!(ws_tests.build_packages, vec!["alpha"]);
        assert!(ws_tests.test_packages.is_empty());
        assert!(ws_tests.test_workspace);
        assert!(ws_tests.is_scoped);
        assert!(!ws_tests.is_test_scoped);
        assert!(ws_tests.cargo_test_packages().is_empty());

        // Conflicting `test_workspace = true` + `test_packages` fails closed.
        let conflict = resolve_workspace_scope(
            &ws,
            &["alpha".to_owned()],
            &[],
            &["beta".to_owned()],
            true,
            &[],
            false,
        )
        .unwrap_err();
        assert_eq!(conflict.exit_code(), ExitCode::InternalOrUsageError);
        assert!(matches!(
            conflict,
            ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
                field: "test_workspace",
                ..
            }))
        ));

        // Unknown test package fails closed with scrubbed error and `field = "test_packages"`.
        let dirty_test_pkg = "\x1b[31mphantom-test-pkg\x1b[0m\nspoof";
        let unknown = resolve_workspace_scope(
            &ws,
            &["alpha".to_owned()],
            &[],
            &[dirty_test_pkg.to_owned()],
            false,
            &[],
            false,
        )
        .unwrap_err();
        assert_eq!(unknown.exit_code(), ExitCode::InternalOrUsageError);
        assert!(matches!(
            unknown,
            ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
                field: "test_packages",
                ..
            }))
        ));
        let rendered = unknown.to_string();
        assert!(rendered.contains("unknown workspace package 'phantom-test-pkg spoof'"));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\n'));
    }

    #[test]
    fn test_target_allowlist_validates_against_effective_test_packages_and_rejects_unknown() {
        let ws = TargetWorkspace {
            root: PathBuf::from("/workspace"),
            enclosing_ceiling: None,
            has_lockfile: true,
            members: vec![
                member_with_tests(
                    "alpha",
                    "crates/alpha/Cargo.toml",
                    "crates/alpha/src/lib.rs",
                    &["alpha_it", "shared_it"],
                ),
                member_with_tests(
                    "beta",
                    "crates/beta/Cargo.toml",
                    "crates/beta/src/lib.rs",
                    &["beta_it", "shared_it"],
                ),
                member_with_tests(
                    "gamma",
                    "crates/gamma/Cargo.toml",
                    "crates/gamma/src/lib.rs",
                    &["gamma_it"],
                ),
            ],
            siblings: Vec::new(),
        };

        // 1. Unscoped: union across all workspace members; sorts and deduplicates.
        let unscoped = resolve_workspace_scope(
            &ws,
            &[],
            &[],
            &[],
            false,
            &[
                "gamma_it".to_owned(),
                "alpha_it".to_owned(),
                "gamma_it".to_owned(),
            ],
            false,
        )
        .unwrap();
        assert_eq!(unscoped.test_targets, vec!["alpha_it", "gamma_it"]);

        // 2. `--test-package beta`: accepts `beta_it` and `shared_it`, rejects `alpha_it`.
        let tp_ok = resolve_workspace_scope(
            &ws,
            &["alpha".to_owned()],
            &[],
            &["beta".to_owned()],
            false,
            &["shared_it".to_owned(), "beta_it".to_owned()],
            false,
        )
        .unwrap();
        assert_eq!(tp_ok.test_targets, vec!["beta_it", "shared_it"]);

        let tp_out_of_scope = resolve_workspace_scope(
            &ws,
            &["alpha".to_owned()],
            &[],
            &["beta".to_owned()],
            false,
            &["alpha_it".to_owned()],
            false,
        )
        .unwrap_err();
        assert_eq!(tp_out_of_scope.exit_code(), ExitCode::InternalOrUsageError);
        assert!(matches!(
            tp_out_of_scope,
            ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
                field: "test_targets",
                ..
            }))
        ));

        // 3. `-p alpha --test-workspace`: effective test packages span all members, so `gamma_it` succeeds.
        let tw_ok = resolve_workspace_scope(
            &ws,
            &["alpha".to_owned()],
            &[],
            &[],
            true,
            &["gamma_it".to_owned()],
            false,
        )
        .unwrap();
        assert_eq!(tw_ok.test_targets, vec!["gamma_it"]);

        // 4. `-p alpha` without `--test-package`/`--test-workspace`: accepts `alpha_it`, rejects `beta_it`.
        let p_ok = resolve_workspace_scope(
            &ws,
            &["alpha".to_owned()],
            &[],
            &[],
            false,
            &["alpha_it".to_owned()],
            false,
        )
        .unwrap();
        assert_eq!(p_ok.test_targets, vec!["alpha_it"]);

        let p_out_of_scope = resolve_workspace_scope(
            &ws,
            &["alpha".to_owned()],
            &[],
            &[],
            false,
            &["beta_it".to_owned()],
            false,
        )
        .unwrap_err();
        assert!(matches!(
            p_out_of_scope,
            ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
                field: "test_targets",
                ..
            }))
        ));

        // 5. Empty effective package set (disjoint `-p alpha -f crates/beta/src/lib.rs`): rejects any requested target.
        let empty_eff = resolve_workspace_scope(
            &ws,
            &["alpha".to_owned()],
            &[rel("crates/beta/src/lib.rs")],
            &[],
            false,
            &["alpha_it".to_owned()],
            false,
        )
        .unwrap_err();
        assert!(matches!(
            empty_eff,
            ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
                field: "test_targets",
                ..
            }))
        ));

        // 6. Unknown target with ANSI escape / newline is rejected and scrubbed cleanly.
        let dirty_target = "\x1b[31mphantom_it\x1b[0m\nspoof";
        let dirty_err =
            resolve_workspace_scope(&ws, &[], &[], &[], false, &[dirty_target.to_owned()], false)
                .unwrap_err();
        assert_eq!(dirty_err.exit_code(), ExitCode::InternalOrUsageError);
        assert!(matches!(
            dirty_err,
            ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
                field: "test_targets",
                ..
            }))
        ));
        let rendered = dirty_err.to_string();
        assert!(rendered.contains("unknown integration test target 'phantom_it spoof'"));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\n'));
    }

    #[test]
    fn v5_diff_surgical_scope_narrowing_and_precedence() {
        let mut core = member_with_tests(
            "core_lib",
            "crates/core_lib/Cargo.toml",
            "crates/core_lib/src/lib.rs",
            &["core_it"],
        );
        core.workspace_dependencies = BTreeSet::new();
        let mut consumer = member_with_tests(
            "consumer",
            "crates/consumer/Cargo.toml",
            "crates/consumer/src/lib.rs",
            &["consumer_it"],
        );
        consumer.workspace_dependencies = ["core_lib".to_owned()].into_iter().collect();
        let mut leaf = member_with_tests(
            "leaf_bin",
            "crates/leaf_bin/Cargo.toml",
            "crates/leaf_bin/src/main.rs",
            &["leaf_it"],
        );
        leaf.targets[0].kind = TargetKind::Bin;
        leaf.workspace_dependencies = ["consumer".to_owned()].into_iter().collect();
        let untouched = member_with_tests(
            "untouched",
            "crates/untouched/Cargo.toml",
            "crates/untouched/src/lib.rs",
            &["untouched_it"],
        );
        let ws = TargetWorkspace {
            root: PathBuf::from("/workspace"),
            enclosing_ceiling: None,
            has_lockfile: true,
            members: vec![core, consumer, leaf, untouched],
            siblings: Vec::new(),
        };

        // Shared lib diff narrows build_packages to core_lib while testing reverse dependents.
        let core_diff: BTreeSet<WorkspaceRelPath> =
            [rel("crates/core_lib/src/lib.rs")].into_iter().collect();
        let narrowed = resolve_workspace_scope_with_diff(
            &ws,
            &[],
            &[],
            &[],
            false,
            &["consumer_it".to_owned()],
            true,
            Some(&core_diff),
        )
        .unwrap();
        assert!(!narrowed.is_scoped);
        assert!(narrowed.is_diff_narrowed);
        assert_eq!(narrowed.selected_packages, vec!["core_lib"]);
        assert_eq!(narrowed.build_packages, vec!["core_lib"]);
        assert_eq!(
            narrowed.diff_test_packages,
            vec!["consumer", "core_lib", "leaf_bin"]
        );
        assert_eq!(
            narrowed.cargo_test_packages(),
            vec!["consumer", "core_lib", "leaf_bin"]
        );
        assert_eq!(narrowed.test_targets, vec!["consumer_it"]);

        // Test target from untouched crate is rejected under diff-narrowed scope.
        let rejected_target = resolve_workspace_scope_with_diff(
            &ws,
            &[],
            &[],
            &[],
            false,
            &["untouched_it".to_owned()],
            false,
            Some(&core_diff),
        )
        .unwrap_err();
        assert!(matches!(
            rejected_target,
            ExecError::Model(TurtlesError::Config(ConfigError::InvalidField {
                field: "test_targets",
                ..
            }))
        ));

        // Leaf crate diff narrows both build_packages and diff_test_packages to leaf_bin.
        let leaf_diff: BTreeSet<WorkspaceRelPath> =
            [rel("crates/leaf_bin/src/main.rs")].into_iter().collect();
        let leaf_scope = resolve_workspace_scope_with_diff(
            &ws,
            &[],
            &[],
            &[],
            false,
            &[],
            false,
            Some(&leaf_diff),
        )
        .unwrap();
        assert_eq!(leaf_scope.build_packages, vec!["leaf_bin"]);
        assert_eq!(leaf_scope.diff_test_packages, vec!["leaf_bin"]);
        assert!(
            resolve_workspace_scope_with_diff(
                &ws,
                &[],
                &[],
                &[],
                false,
                &[],
                true,
                Some(&leaf_diff),
            )
            .is_err()
        );

        // Precedence: --test-package and --test-workspace override diff_test_packages.
        let tp_override = resolve_workspace_scope_with_diff(
            &ws,
            &[],
            &[],
            &["consumer".to_owned()],
            false,
            &[],
            false,
            Some(&core_diff),
        )
        .unwrap();
        assert!(tp_override.is_diff_narrowed);
        assert_eq!(tp_override.cargo_test_packages(), vec!["consumer"]);

        let tw_override = resolve_workspace_scope_with_diff(
            &ws,
            &[],
            &[],
            &[],
            true,
            &["untouched_it".to_owned()],
            false,
            Some(&core_diff),
        )
        .unwrap();
        assert!(tw_override.is_diff_narrowed);
        assert!(tw_override.cargo_test_packages().is_empty());

        // Precedence: explicit -p and -f disable is_diff_narrowed.
        let pkg_override = resolve_workspace_scope_with_diff(
            &ws,
            &["core_lib".to_owned()],
            &[],
            &[],
            false,
            &[],
            false,
            Some(&core_diff),
        )
        .unwrap();
        assert!(pkg_override.is_scoped);
        assert!(!pkg_override.is_diff_narrowed);
        assert!(pkg_override.diff_test_packages.is_empty());
        assert_eq!(pkg_override.cargo_test_packages(), vec!["core_lib"]);

        let file_override = resolve_workspace_scope_with_diff(
            &ws,
            &[],
            &[rel("crates/core_lib/src/lib.rs")],
            &[],
            false,
            &[],
            false,
            Some(&core_diff),
        )
        .unwrap();
        assert!(file_override.is_scoped);
        assert!(!file_override.is_diff_narrowed);
        assert!(file_override.diff_test_packages.is_empty());

        // Empty or non-matching diff falls back to all workspace members for --lib / --test-target.
        let empty_diff: BTreeSet<WorkspaceRelPath> = BTreeSet::new();
        let docs_diff: BTreeSet<WorkspaceRelPath> = [rel("README.md")].into_iter().collect();
        for diff in [&empty_diff, &docs_diff] {
            let empty_scope = resolve_workspace_scope_with_diff(
                &ws,
                &[],
                &[],
                &[],
                false,
                &["untouched_it".to_owned()],
                true,
                Some(diff),
            )
            .unwrap();
            assert!(empty_scope.is_diff_narrowed);
            assert!(empty_scope.build_packages.is_empty());
            assert!(empty_scope.diff_test_packages.is_empty());
            assert!(empty_scope.cargo_test_packages().is_empty());
            assert_eq!(empty_scope.test_targets, vec!["untouched_it"]);
        }
    }

    #[test]
    fn v5_diff_surgical_validate_diff_entries_no_follow_checks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("crates/core/src")).unwrap();
        std::fs::write(root.join("crates/core/src/lib.rs"), "pub fn f() {}\n").unwrap();
        std::fs::write(root.join("plain_file"), "not a dir").unwrap();

        // Valid existing file and deleted / non-existent docs path pass.
        let ok_files: BTreeSet<WorkspaceRelPath> = [
            rel("crates/core/src/lib.rs"),
            rel("crates/core/src/deleted.rs"),
            rel("docs/nonexistent/guide.md"),
        ]
        .into_iter()
        .collect();
        validate_diff_entries_no_follow(root, &ok_files).unwrap();

        // Empty set still validates workspace root.
        validate_diff_entries_no_follow(root, &BTreeSet::new()).unwrap();

        // Non-directory prefix fails closed with NotADirectory.
        let not_dir: BTreeSet<WorkspaceRelPath> =
            [rel("plain_file/child.rs")].into_iter().collect();
        assert!(matches!(
            validate_diff_entries_no_follow(root, &not_dir),
            Err(ExecError::Model(TurtlesError::PathContainment(
                turtles_model::PathContainmentError::NotADirectory { .. }
            )))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let secret = outside.path().join("secret.rs");
            std::fs::write(&secret, "pub fn s() {}\n").unwrap();
            symlink(&secret, root.join("crates/core/src/link.rs")).unwrap();
            let link_file: BTreeSet<WorkspaceRelPath> =
                [rel("crates/core/src/link.rs")].into_iter().collect();
            assert!(matches!(
                validate_diff_entries_no_follow(root, &link_file),
                Err(ExecError::Model(TurtlesError::PathContainment(
                    turtles_model::PathContainmentError::SymlinkDetected { .. }
                )))
            ));

            // Intermediate symlinked directory also fails closed (even if leaf doesn't exist).
            symlink(outside.path(), root.join("crates/link_dir")).unwrap();
            let link_dir: BTreeSet<WorkspaceRelPath> =
                [rel("crates/link_dir/missing.rs")].into_iter().collect();
            assert!(matches!(
                validate_diff_entries_no_follow(root, &link_dir),
                Err(ExecError::Model(TurtlesError::PathContainment(
                    turtles_model::PathContainmentError::SymlinkDetected { .. }
                )))
            ));

            // Symlinked workspace root fails closed even when diff_files is empty.
            let link_root = outside.path().join("ws_link");
            symlink(root, &link_root).unwrap();
            assert!(matches!(
                validate_diff_entries_no_follow(&link_root, &BTreeSet::new()),
                Err(ExecError::Model(TurtlesError::PathContainment(
                    turtles_model::PathContainmentError::SymlinkDetected { .. }
                )))
            ));
        }
    }
}
