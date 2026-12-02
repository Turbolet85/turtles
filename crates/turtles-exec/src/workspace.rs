//! Target Cargo workspace graph discovery, production target selection, and
//! symlink-safe `../sibling` path-dependency validation.

use std::collections::{HashSet, VecDeque};
use std::env;
use std::path::{Component, Path, PathBuf};

use cargo_metadata::{Metadata, MetadataCommand, Package, TargetKind as CargoTargetKind};
use tracing::info_span;
use turtles_model::{
    DEFAULT_MAX_DIAGNOSTIC_BYTES, ExcludedTargetsSummary, MAX_CONFIG_BYTES, PathContainmentError,
    WorkspaceRelPath, open_confined_dir, open_confined_readonly, read_bounded_utf8,
    sanitize_diagnostic_with_paths, validate_confined_dir_root,
};

use crate::{ExecError, os_type_label};

/// Maximum recursion depth while inspecting sibling `Cargo.toml` manifests for
/// transitive local path dependencies.
pub const MAX_SIBLING_MANIFEST_DEPTH: usize = 16;

#[derive(Debug, Clone, Default)]
pub struct DiscoverOptions {
    /// Overrides the `cargo` binary used for `cargo metadata`; defaults to the
    /// ambient `CARGO` environment variable, then plain `cargo`.
    pub cargo_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Lib,
    Bin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationTarget {
    pub name: String,
    pub kind: TargetKind,
    pub rel_path: WorkspaceRelPath,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExcludedTargets {
    pub proc_macro: u32,
    pub custom_build: u32,
    pub test: u32,
    pub example: u32,
    pub bench: u32,
}

impl ExcludedTargets {
    pub const fn to_summary(&self) -> ExcludedTargetsSummary {
        ExcludedTargetsSummary {
            proc_macro: self.proc_macro as u64,
            custom_build: self.custom_build as u64,
            test: self.test as u64,
            example: self.example as u64,
            bench: self.bench as u64,
            inline_test_items: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceMember {
    pub name: String,
    pub manifest_rel: WorkspaceRelPath,
    pub targets: Vec<MutationTarget>,
    pub excluded: ExcludedTargets,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiblingDependency {
    /// Deterministic scratch directory slug (`00-<sanitized-name>`).
    pub slug: String,
    /// Package name declared in the sibling `Cargo.toml`.
    pub name: String,
    /// Anchored absolute source root of the sibling crate on the target filesystem.
    pub source_root: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetWorkspace {
    /// Anchored absolute target workspace root (never `Path::canonicalize()`d).
    pub root: PathBuf,
    pub has_lockfile: bool,
    pub members: Vec<WorkspaceMember>,
    pub siblings: Vec<SiblingDependency>,
}

impl TargetWorkspace {
    /// Aggregates non-production Cargo target exclusions across all workspace members
    /// into the shared `turtles-model` report DTO (`inline_test_items` starts at `0`
    /// for merging with rewrite-level inline test exclusions).
    pub fn excluded_targets_summary(&self) -> ExcludedTargetsSummary {
        let mut summary = ExcludedTargetsSummary::default();
        for member in &self.members {
            summary.merge(&member.excluded.to_summary());
        }
        summary
    }
}

/// Lexical prefix parts of a normalized absolute path: root key plus segments.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LexParts {
    root_key: String,
    segments: Vec<String>,
}

impl LexParts {
    fn parse(path: &Path) -> Option<Self> {
        let mut root_key: Option<String> = None;
        let mut segments: Vec<String> = Vec::new();
        for component in path.components() {
            match component {
                Component::Prefix(prefix) => {
                    root_key = Some(prefix.as_os_str().to_string_lossy().into_owned())
                }
                Component::RootDir => {
                    let key = root_key.get_or_insert_with(|| "/".to_owned());
                    if key.ends_with(':') {
                        key.push(std::path::MAIN_SEPARATOR);
                    }
                }
                Component::Normal(segment) => segments.push(segment.to_string_lossy().into_owned()),
                Component::ParentDir => {
                    segments.pop()?;
                }
                Component::CurDir => {}
            }
        }
        Some(Self {
            root_key: root_key?,
            segments,
        })
    }

    fn to_path(&self) -> PathBuf {
        let mut out = PathBuf::from(&self.root_key);
        for segment in &self.segments {
            out.push(segment);
        }
        out
    }
}

/// Resolves a relative manifest `path` dependency against `base` without
/// following symlinks or touching the filesystem. Absolute paths yield `None`.
pub(crate) fn lexical_resolve(base: &Path, rel: &str) -> Option<PathBuf> {
    let base_parts = LexParts::parse(base)?;
    let mut segments = base_parts.segments;
    for component in Path::new(rel).components() {
        match component {
            Component::Normal(segment) => {
                segments.push(segment.to_string_lossy().into_owned());
            }
            Component::ParentDir => {
                segments.pop()?;
            }
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(
        LexParts {
            root_key: base_parts.root_key,
            segments,
        }
        .to_path(),
    )
}

/// Lexically relative POSIX path from `from` to `to` (both anchored absolutes).
pub(crate) fn lexical_relative(from: &Path, to: &Path) -> Option<String> {
    let from_parts = LexParts::parse(from)?;
    let to_parts = LexParts::parse(to)?;
    if from_parts.root_key != to_parts.root_key {
        return None;
    }
    let mut common = 0usize;
    while common < from_parts.segments.len()
        && common < to_parts.segments.len()
        && from_parts.segments[common] == to_parts.segments[common]
    {
        common += 1;
    }
    let mut out: Vec<String> = Vec::new();
    for _ in common..from_parts.segments.len() {
        out.push("..".to_owned());
    }
    for segment in &to_parts.segments[common..] {
        out.push(segment.clone());
    }
    if out.is_empty() {
        Some(".".to_owned())
    } else {
        Some(out.join("/"))
    }
}

/// True when `path` lies inside (or equals) `root` lexically.
pub(crate) fn lexical_is_under(root: &Path, path: &Path) -> bool {
    match lexical_relative(root, path) {
        Some(rel) => !(rel == ".." || rel.starts_with("../")),
        None => false,
    }
}

/// Longest common lexical ancestor directory of two anchored absolutes.
pub(crate) fn lexical_common_ancestor(a: &Path, b: &Path) -> Option<PathBuf> {
    let a_parts = LexParts::parse(a)?;
    let b_parts = LexParts::parse(b)?;
    if a_parts.root_key != b_parts.root_key {
        return None;
    }
    let mut common = 0usize;
    while common < a_parts.segments.len()
        && common < b_parts.segments.len()
        && a_parts.segments[common] == b_parts.segments[common]
    {
        common += 1;
    }
    Some(
        LexParts {
            root_key: a_parts.root_key,
            segments: a_parts.segments[..common].to_vec(),
        }
        .to_path(),
    )
}

fn discovery_err(err: PathContainmentError) -> ExecError {
    ExecError::WorkspaceDiscovery {
        detail: err.to_string(),
    }
}

fn discovery_detail(root: &Path, raw: &str) -> String {
    sanitize_diagnostic_with_paths(raw, Some(root), DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

/// Anchors a possibly relative target root against the current directory
/// without calling `Path::canonicalize()`.
fn anchor_absolute(target_root: &Path) -> Result<PathBuf, ExecError> {
    if target_root.is_absolute() {
        return LexParts::parse(target_root)
            .map(|parts| parts.to_path())
            .ok_or_else(|| ExecError::WorkspaceDiscovery {
                detail: "target root escapes the filesystem root".to_owned(),
            });
    }
    let cwd = env::current_dir().map_err(|err| ExecError::WorkspaceDiscovery {
        detail: format!("working directory unavailable: {}", err.kind()),
    })?;
    lexical_resolve(&cwd, &target_root.to_string_lossy()).ok_or_else(|| {
        ExecError::WorkspaceDiscovery {
            detail: "target root escapes the filesystem root".to_owned(),
        }
    })
}

pub fn discover_workspace(
    target_root: &Path,
    options: &DiscoverOptions,
) -> Result<TargetWorkspace, ExecError> {
    let _span_guard = info_span!("exec.discover_workspace", "os.type" = os_type_label()).entered();

    let root = anchor_absolute(target_root)?;
    validate_confined_dir_root(&root).map_err(discovery_err)?;

    let manifest_rel = WorkspaceRelPath::try_from("Cargo.toml").map_err(discovery_err)?;
    open_confined_readonly(&root, &manifest_rel).map_err(discovery_err)?;

    let lockfile_rel = WorkspaceRelPath::try_from("Cargo.lock").map_err(discovery_err)?;
    let has_lockfile = match open_confined_readonly(&root, &lockfile_rel) {
        Ok(_) => true,
        Err(PathContainmentError::NotFound { .. }) => false,
        Err(err) => return Err(discovery_err(err)),
    };

    let mut cmd = MetadataCommand::new();
    if let Some(cargo) = &options.cargo_path {
        cmd.cargo_path(cargo);
    }
    cmd.manifest_path(root.join("Cargo.toml")).no_deps();
    let mut other_options = vec!["--offline".to_owned()];
    if has_lockfile {
        other_options.push("--locked".to_owned());
    }
    cmd.other_options(other_options);
    let metadata = cmd.exec().map_err(|err| ExecError::WorkspaceDiscovery {
        detail: discovery_detail(&root, &err.to_string()),
    })?;

    let members = collect_members(&metadata)?;
    let siblings = discover_siblings(&root, &metadata, &members)?;

    Ok(TargetWorkspace {
        root,
        has_lockfile,
        members,
        siblings,
    })
}

fn collect_members(metadata: &Metadata) -> Result<Vec<WorkspaceMember>, ExecError> {
    let workspace_root = metadata.workspace_root.as_std_path();

    let mut members = Vec::new();
    for member_id in &metadata.workspace_members {
        let package = metadata
            .packages
            .iter()
            .find(|package| &package.id == member_id)
            .ok_or_else(|| ExecError::WorkspaceDiscovery {
                detail: "workspace member missing from cargo metadata packages".to_owned(),
            })?;
        members.push(build_member(package, workspace_root)?);
    }

    members.sort_by(|a, b| a.manifest_rel.as_str().cmp(b.manifest_rel.as_str()));
    Ok(members)
}

fn build_member(package: &Package, workspace_root: &Path) -> Result<WorkspaceMember, ExecError> {
    let manifest_rel = rel_from_root(workspace_root, package.manifest_path.as_std_path())?;

    let mut targets = Vec::new();
    let mut excluded = ExcludedTargets::default();
    for target in &package.targets {
        let rel_path = rel_from_root(workspace_root, target.src_path.as_std_path())?;
        match classify_target(&target.kind)? {
            Classified::Production(kind) => targets.push(MutationTarget {
                name: target.name.clone(),
                kind,
                rel_path,
            }),
            Classified::Excluded(kind) => match kind {
                ExcludedKind::ProcMacro => excluded.proc_macro += 1,
                ExcludedKind::CustomBuild => excluded.custom_build += 1,
                ExcludedKind::Test => excluded.test += 1,
                ExcludedKind::Example => excluded.example += 1,
                ExcludedKind::Bench => excluded.bench += 1,
            },
        }
    }

    targets.sort_by(|a, b| {
        a.rel_path
            .as_str()
            .cmp(b.rel_path.as_str())
            .then_with(|| a.name.cmp(&b.name))
    });

    Ok(WorkspaceMember {
        name: package.name.as_ref().to_owned(),
        manifest_rel,
        targets,
        excluded,
    })
}

enum Classified {
    Production(TargetKind),
    Excluded(ExcludedKind),
}

enum ExcludedKind {
    ProcMacro,
    CustomBuild,
    Test,
    Example,
    Bench,
}

fn classify_target(kinds: &[CargoTargetKind]) -> Result<Classified, ExecError> {
    if kinds.is_empty() {
        return Err(ExecError::WorkspaceDiscovery {
            detail: "cargo target declares an empty kind list".to_owned(),
        });
    }
    for kind in kinds {
        match kind {
            CargoTargetKind::Test => return Ok(Classified::Excluded(ExcludedKind::Test)),
            CargoTargetKind::Bench => return Ok(Classified::Excluded(ExcludedKind::Bench)),
            CargoTargetKind::Example => return Ok(Classified::Excluded(ExcludedKind::Example)),
            CargoTargetKind::CustomBuild => {
                return Ok(Classified::Excluded(ExcludedKind::CustomBuild));
            }
            CargoTargetKind::ProcMacro => {
                return Ok(Classified::Excluded(ExcludedKind::ProcMacro));
            }
            CargoTargetKind::Bin
            | CargoTargetKind::Lib
            | CargoTargetKind::RLib
            | CargoTargetKind::DyLib
            | CargoTargetKind::CDyLib
            | CargoTargetKind::StaticLib => {}
            CargoTargetKind::Unknown(raw) => {
                return Err(ExecError::WorkspaceDiscovery {
                    detail: format!("unsupported cargo target kind '{raw}'"),
                });
            }
            _ => {
                return Err(ExecError::WorkspaceDiscovery {
                    detail: "unsupported cargo target kind".to_owned(),
                });
            }
        }
    }
    if kinds.iter().any(|k| matches!(k, CargoTargetKind::Bin)) {
        return Ok(Classified::Production(TargetKind::Bin));
    }
    Ok(Classified::Production(TargetKind::Lib))
}

fn rel_from_root(root: &Path, path: &Path) -> Result<WorkspaceRelPath, ExecError> {
    let rel = lexical_relative(root, path).ok_or_else(|| ExecError::WorkspaceDiscovery {
        detail: "path shares no common root with the workspace".to_owned(),
    })?;
    WorkspaceRelPath::try_from(rel).map_err(discovery_err)
}

fn read_manifest_toml(root: &Path, rel: &WorkspaceRelPath) -> Result<toml::Value, ExecError> {
    let file = open_confined_readonly(root, rel).map_err(discovery_err)?;
    let text =
        read_bounded_utf8(file, MAX_CONFIG_BYTES).map_err(|err| ExecError::WorkspaceDiscovery {
            detail: match err {
                turtles_model::ReadBoundedError::LimitExceeded { limit_bytes } => {
                    format!("manifest '{}' exceeded {limit_bytes} bytes", rel.as_str())
                }
                other => format!("manifest '{}' unreadable: {other}", rel.as_str()),
            },
        })?;
    toml::from_str(&text).map_err(|err| ExecError::WorkspaceDiscovery {
        detail: discovery_detail(root, &format!("manifest parse failed: {err}")),
    })
}

fn discover_siblings(
    root: &Path,
    metadata: &Metadata,
    members: &[WorkspaceMember],
) -> Result<Vec<SiblingDependency>, ExecError> {
    let meta_ws_root = metadata.workspace_root.as_std_path();
    let member_ids: HashSet<&cargo_metadata::PackageId> =
        metadata.workspace_members.iter().collect();

    let mut candidates: VecDeque<(PathBuf, String, usize)> = VecDeque::new();

    // 1. Inspect raw root and member Cargo.toml manifests directly under `root`
    // so `[workspace.dependencies]` and symlinked relative legs (e.g. `../link`)
    // are discovered before Cargo could canonicalize them away.
    let mut manifest_rels: Vec<WorkspaceRelPath> =
        vec![WorkspaceRelPath::try_from("Cargo.toml").map_err(discovery_err)?];
    for member in members {
        if member.manifest_rel.as_str() != "Cargo.toml" {
            manifest_rels.push(member.manifest_rel.clone());
        }
    }
    for manifest_rel in &manifest_rels {
        let manifest_value = read_manifest_toml(root, manifest_rel)?;
        let manifest_dir = match manifest_rel.parent() {
            Some(parent) => parent.to_confined_path(root),
            None => root.to_path_buf(),
        };
        for raw_path in local_path_deps(&manifest_value) {
            let resolved = lexical_resolve(&manifest_dir, &raw_path).ok_or_else(|| {
                ExecError::SiblingPathRejected {
                    path: raw_path.clone(),
                    detail: "declared path dependency escapes the filesystem root".to_owned(),
                }
            })?;
            if !lexical_is_under(root, &resolved) {
                candidates.push_back((resolved, raw_path, 0));
            }
        }
    }

    // 2. Also walk `cargo_metadata` dependency paths: compute lexical hops from
    // `metadata.workspace_root` and apply onto `root` so OS symlinks above the
    // common ancestor (e.g. macOS `/var -> /private/var`) remain transparent.
    for package in &metadata.packages {
        if !member_ids.contains(&package.id) {
            continue;
        }
        for dependency in &package.dependencies {
            if let Some(dep_path) = &dependency.path {
                let hops =
                    lexical_relative(meta_ws_root, dep_path.as_std_path()).ok_or_else(|| {
                        ExecError::SiblingPathRejected {
                            path: dependency.name.clone(),
                            detail: "declared path dependency shares no common root with workspace"
                                .to_owned(),
                        }
                    })?;
                let resolved =
                    lexical_resolve(root, &hops).ok_or_else(|| ExecError::SiblingPathRejected {
                        path: hops.clone(),
                        detail: "declared path dependency escapes the filesystem root".to_owned(),
                    })?;
                if !lexical_is_under(root, &resolved) {
                    candidates.push_back((resolved, hops, 0));
                }
            }
        }
    }

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut discovered: Vec<(String, PathBuf)> = Vec::new();

    while let Some((candidate, raw_label, depth)) = candidates.pop_front() {
        if depth > MAX_SIBLING_MANIFEST_DEPTH {
            return Err(ExecError::SiblingPathRejected {
                path: raw_label,
                detail: format!(
                    "sibling path-dependency inspection exceeded depth of {MAX_SIBLING_MANIFEST_DEPTH}"
                ),
            });
        }
        if !seen.insert(candidate.clone()) {
            continue;
        }

        let (name, manifest_value) = validate_sibling_manifest(root, &candidate, &raw_label)?;

        for raw_path in local_path_deps(&manifest_value) {
            let resolved = lexical_resolve(&candidate, &raw_path).ok_or_else(|| {
                ExecError::SiblingPathRejected {
                    path: raw_path.clone(),
                    detail: "transitive path dependency escapes the filesystem root".to_owned(),
                }
            })?;
            if !lexical_is_under(root, &resolved) {
                candidates.push_back((resolved, raw_path, depth + 1));
            }
        }

        discovered.push((name, candidate));
    }

    discovered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(discovered
        .into_iter()
        .enumerate()
        .map(|(index, (name, source_root))| SiblingDependency {
            slug: format!("{:02}-{}", index, slugify(&name)),
            name,
            source_root,
        })
        .collect())
}

/// Validates a declared `../sibling` path-dependency root fail-closed:
/// symlink-free common ancestor, symlink-free legs, and a readable regular
/// `Cargo.toml`. Returns the package name and parsed manifest value.
fn validate_sibling_manifest(
    workspace_root: &Path,
    sibling_root: &Path,
    raw_label: &str,
) -> Result<(String, toml::Value), ExecError> {
    let reject = |detail: String| ExecError::SiblingPathRejected {
        path: raw_label.to_owned(),
        detail,
    };

    let ancestor = lexical_common_ancestor(workspace_root, sibling_root).ok_or_else(|| {
        reject("sibling path dependency shares no common ancestor with the workspace".to_owned())
    })?;

    validate_confined_dir_root(&ancestor).map_err(|err| reject(err.to_string()))?;

    let leg_to_workspace = lexical_relative(&ancestor, workspace_root)
        .ok_or_else(|| reject("workspace leg of the common ancestor is unresolvable".to_owned()))?;
    let leg_to_sibling = lexical_relative(&ancestor, sibling_root)
        .ok_or_else(|| reject("sibling leg of the common ancestor is unresolvable".to_owned()))?;

    validate_leg(&ancestor, &leg_to_workspace, raw_label)?;
    validate_leg(&ancestor, &leg_to_sibling, raw_label)?;

    let manifest_rel =
        WorkspaceRelPath::try_from("Cargo.toml").map_err(|err| reject(err.to_string()))?;
    let manifest_file = open_confined_readonly(sibling_root, &manifest_rel)
        .map_err(|err| reject(err.to_string()))?;
    let manifest_text = read_bounded_utf8(manifest_file, MAX_CONFIG_BYTES).map_err(|err| {
        reject(match err {
            turtles_model::ReadBoundedError::LimitExceeded { limit_bytes } => {
                format!("sibling manifest exceeded {limit_bytes} bytes")
            }
            other => format!("sibling manifest unreadable: {other}"),
        })
    })?;
    let manifest_value: toml::Value = toml::from_str(&manifest_text).map_err(|err| {
        reject(discovery_detail(
            sibling_root,
            &format!("sibling manifest parse failed: {err}"),
        ))
    })?;

    let name = manifest_value
        .get("package")
        .and_then(|package| package.get("name"))
        .and_then(toml::Value::as_str)
        .ok_or_else(|| reject("sibling manifest lacks [package].name".to_owned()))?
        .to_owned();

    Ok((name, manifest_value))
}

fn validate_leg(ancestor: &Path, leg: &str, raw_label: &str) -> Result<(), ExecError> {
    if leg == "." {
        return Ok(());
    }
    let leg_rel =
        WorkspaceRelPath::try_from(leg).map_err(|err| ExecError::SiblingPathRejected {
            path: raw_label.to_owned(),
            detail: err.to_string(),
        })?;
    open_confined_dir(ancestor, &leg_rel).map_err(|err| ExecError::SiblingPathRejected {
        path: raw_label.to_owned(),
        detail: err.to_string(),
    })?;
    Ok(())
}

/// Extracts every local `path` dependency string from a manifest across the
/// `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`,
/// `[workspace.dependencies]`, and `[target.<cfg>.*dependencies]` tables.
pub(crate) fn local_path_deps(manifest: &toml::Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(tables) = manifest.as_table() else {
        return out;
    };
    for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = tables.get(key).and_then(toml::Value::as_table) {
            collect_path_strings(table, &mut out);
        }
    }
    if let Some(workspace) = tables.get("workspace").and_then(toml::Value::as_table)
        && let Some(table) = workspace
            .get("dependencies")
            .and_then(toml::Value::as_table)
    {
        collect_path_strings(table, &mut out);
    }
    if let Some(targets) = tables.get("target").and_then(toml::Value::as_table) {
        for cfg in targets.values() {
            let Some(cfg_table) = cfg.as_table() else {
                continue;
            };
            for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(table) = cfg_table.get(key).and_then(toml::Value::as_table) {
                    collect_path_strings(table, &mut out);
                }
            }
        }
    }
    out
}

fn collect_path_strings(table: &toml::value::Table, out: &mut Vec<String>) {
    for spec in table.values() {
        if let Some(path) = spec
            .as_table()
            .and_then(|spec_table| spec_table.get("path"))
            .and_then(toml::Value::as_str)
        {
            out.push(path.to_owned());
        }
    }
}

fn slugify(name: &str) -> String {
    let mut slug = String::with_capacity(name.len());
    let mut last_dash = true;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    slug
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs;
    use std::path::{Path, PathBuf};

    use rstest::rstest;

    use super::{
        DiscoverOptions, ExecError, TargetKind, discover_workspace, lexical_common_ancestor,
        lexical_is_under, lexical_relative, lexical_resolve, local_path_deps, slugify,
    };
    use turtles_model::WorkspaceRelPath;

    #[cfg(unix)]
    #[rstest]
    #[case::nested("/w/proj", "/w/sib", "/w", "proj", "sib")]
    #[case::deep_sibling("/w/proj", "/w/other/deep/sib", "/w", "proj", "other/deep/sib")]
    #[case::workspace_above("/w/a/proj", "/w/b/sib", "/w", "a/proj", "b/sib")]
    fn lexical_helpers_anchor_without_canonicalize(
        #[case] workspace: &str,
        #[case] sibling: &str,
        #[case] ancestor: &str,
        #[case] leg_a: &str,
        #[case] leg_b: &str,
    ) {
        let workspace = Path::new(workspace);
        let sibling = Path::new(sibling);
        assert_eq!(
            lexical_common_ancestor(workspace, sibling),
            Some(Path::new(ancestor).to_path_buf())
        );
        assert_eq!(
            lexical_relative(Path::new(ancestor), workspace),
            Some(leg_a.to_owned())
        );
        assert_eq!(
            lexical_relative(Path::new(ancestor), sibling),
            Some(leg_b.to_owned())
        );
        assert!(lexical_is_under(workspace, workspace));
        assert!(lexical_is_under(workspace, &workspace.join("crates/a")));
        assert!(!lexical_is_under(workspace, sibling));
        assert_eq!(lexical_relative(workspace, workspace), Some(".".to_owned()));
    }

    #[cfg(unix)]
    #[test]
    fn lexical_resolve_normalizes_parent_segments() {
        let base = Path::new("/w/proj/crates/a");
        assert_eq!(
            lexical_resolve(base, "../../.."),
            Some(Path::new("/w").to_path_buf())
        );
        assert_eq!(
            lexical_resolve(base, "../../../sib"),
            Some(Path::new("/w/sib").to_path_buf())
        );
        assert_eq!(lexical_resolve(base, "/abs"), None);
        assert_eq!(lexical_resolve(base, "../../../../.."), None);
        let _ = WorkspaceRelPath::try_from("Cargo.toml").unwrap();
    }

    #[test]
    fn slugify_sanitizes_package_names() {
        assert_eq!(slugify("my-sib"), "my-sib");
        assert_eq!(slugify("My_Sib!"), "my-sib");
        assert_eq!(slugify("--x--"), "x");
    }

    #[test]
    fn local_path_deps_walks_every_dependency_table() {
        let manifest = r#"
[dependencies]
sib = { path = "../../../sib" }
serde = "1"

[dev-dependencies]
devd = { path = "../devd" }

[build-dependencies]
buildd = { path = "../buildd" }

[workspace.dependencies]
wsdep = { path = "../wsdep" }

[target.'cfg(unix)'.dependencies]
unixdep = { path = "../unixdep" }

[target.'cfg(windows)'.dev-dependencies]
windev = { path = "../windev" }
"#;
        let value: toml::Value = toml::from_str(manifest).unwrap();
        let mut paths = local_path_deps(&value);
        paths.sort();
        assert_eq!(
            paths,
            vec![
                "../../../sib",
                "../buildd",
                "../devd",
                "../unixdep",
                "../windev",
                "../wsdep",
            ]
        );
    }

    fn write_crate(dir: &Path, name: &str, edition: &str) {
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"{edition}\"\n"),
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
    }

    #[test]
    fn discovers_single_crate_workspace_normalized_to_one_member() {
        let workspace = tempfile::tempdir().unwrap();
        write_crate(workspace.path(), "single", "2021");

        let discovered = discover_workspace(workspace.path(), &DiscoverOptions::default())
            .expect("single-crate discovery");
        assert!(!discovered.has_lockfile);
        assert_eq!(discovered.members.len(), 1);
        let member = &discovered.members[0];
        assert_eq!(member.name, "single");
        assert_eq!(member.manifest_rel.as_str(), "Cargo.toml");
        assert_eq!(member.targets.len(), 1);
        assert_eq!(member.targets[0].kind, TargetKind::Lib);
        assert_eq!(member.targets[0].rel_path.as_str(), "src/lib.rs");
        assert!(discovered.siblings.is_empty());
    }

    #[test]
    fn discovers_relative_root_and_honors_cargo_path() {
        let workspace = tempfile::tempdir().unwrap();
        write_crate(workspace.path(), "relroot", "2021");

        let cwd = env::current_dir().unwrap();
        if let Some(rel) = lexical_relative(&cwd, workspace.path()) {
            let discovered = discover_workspace(Path::new(&rel), &DiscoverOptions::default())
                .expect("relative root discovery");
            assert_eq!(discovered.root, workspace.path());
        }

        let cargo = env::var_os("CARGO")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("cargo"));
        let with_path = discover_workspace(
            workspace.path(),
            &DiscoverOptions {
                cargo_path: Some(cargo),
            },
        );
        assert!(with_path.is_ok());
    }

    #[test]
    fn discovery_fails_closed_on_missing_and_symlinked_roots() {
        let parent = tempfile::tempdir().unwrap();
        let missing = parent.path().join("missing");
        assert!(matches!(
            discover_workspace(&missing, &DiscoverOptions::default()),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real = parent.path().join("real");
            fs::create_dir_all(&real).unwrap();
            let link = parent.path().join("link");
            symlink(&real, &link).unwrap();
            assert!(matches!(
                discover_workspace(&link, &DiscoverOptions::default()),
                Err(ExecError::WorkspaceDiscovery { .. })
            ));
        }
    }
}
