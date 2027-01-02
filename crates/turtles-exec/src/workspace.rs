//! Target Cargo workspace graph discovery, production target selection, and
//! symlink-safe `../sibling` path-dependency validation.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::env;
use std::path::{Component, Path, PathBuf};

use cargo_metadata::{CargoOpt, Metadata, MetadataCommand, Package, TargetKind as CargoTargetKind};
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
    /// Optional workspace-relative path (relative to the enclosing invocation root)
    /// to a target workspace root `Cargo.toml`.
    pub manifest_path: Option<WorkspaceRelPath>,
    pub features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
    pub locked: bool,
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
    pub version: String,
    pub manifest_rel: WorkspaceRelPath,
    pub targets: Vec<MutationTarget>,
    pub extra_target_paths: Vec<WorkspaceRelPath>,
    pub excluded: ExcludedTargets,
    pub harness_false_targets: BTreeSet<(String, String)>,
    pub integration_test_targets: BTreeSet<String>,
    pub active_features: BTreeSet<String>,
    pub workspace_dependencies: BTreeSet<String>,
}

impl WorkspaceMember {
    /// Returns the unambiguous `<name>@<version>` Cargo package specification.
    pub fn cargo_pkg_spec(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }

    /// Returns `true` when this member declares a library production target.
    pub fn has_lib_target(&self) -> bool {
        self.targets.iter().any(|t| t.kind == TargetKind::Lib)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiblingDependency {
    /// Deterministic scratch directory slug (`00-<sanitized-name>`).
    pub slug: String,
    /// Package name declared in the sibling `Cargo.toml`.
    pub name: String,
    /// Anchored absolute source root of the sibling crate on the target filesystem.
    pub source_root: PathBuf,
    /// Enclosing parent workspace root when the sibling manifest inherits
    /// `*.workspace = true` fields from a parent workspace.
    pub parent_workspace_root: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetWorkspace {
    /// Anchored absolute target workspace root (never `Path::canonicalize()`d).
    pub root: PathBuf,
    /// Anchored enclosing invocation root when `--manifest-path` targets a nested
    /// workspace beneath the invocation root (`None` for root invocations).
    pub enclosing_ceiling: Option<PathBuf>,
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

    /// Aggregates non-production Cargo target exclusions strictly across workspace
    /// members whose package name is listed in `packages`.
    pub fn excluded_targets_summary_for_packages(
        &self,
        packages: &[String],
    ) -> ExcludedTargetsSummary {
        let allowed: BTreeSet<&str> = packages.iter().map(String::as_str).collect();
        let mut summary = ExcludedTargetsSummary::default();
        for member in &self.members {
            if allowed.contains(member.name.as_str()) {
                summary.merge(&member.excluded.to_summary());
            }
        }
        summary
    }

    /// Returns a map from workspace member package name to its resolved active Cargo features.
    pub fn member_active_features(&self) -> BTreeMap<String, BTreeSet<String>> {
        self.members
            .iter()
            .map(|member| (member.name.clone(), member.active_features.clone()))
            .collect()
    }

    /// Returns a deterministic, cycle-safe BFS closure containing all known packages
    /// in `seed_packages` plus every transitive workspace member that depends on any
    /// package in `seed_packages` (normal, dev, or build path dependencies).
    pub fn reverse_workspace_dependents(
        &self,
        seed_packages: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        if seed_packages.is_empty() {
            return BTreeSet::new();
        }
        let known: BTreeSet<&str> = self.members.iter().map(|m| m.name.as_str()).collect();
        let mut reverse: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for member in &self.members {
            for dep in &member.workspace_dependencies {
                if dep != &member.name && known.contains(dep.as_str()) {
                    reverse
                        .entry(dep.as_str())
                        .or_default()
                        .push(member.name.as_str());
                }
            }
        }
        let mut result = BTreeSet::new();
        let mut queue = VecDeque::new();
        for seed in seed_packages {
            if known.contains(seed.as_str()) && result.insert(seed.clone()) {
                queue.push_back(seed.as_str());
            }
        }
        while let Some(pkg) = queue.pop_front() {
            if let Some(dependents) = reverse.get(pkg) {
                for &dependent in dependents {
                    if result.insert(dependent.to_owned()) {
                        queue.push_back(dependent);
                    }
                }
            }
        }
        result
    }

    /// Resolves a compiled Cargo artifact's `manifest_path` to its owning
    /// [`WorkspaceMember`] using strictly lexical path matching (never
    /// `Path::canonicalize()`), normalizing Windows separators and macOS
    /// `/private` symlinked temp roots (`/var/folders/...` <-> `/private/var/folders/...`).
    pub fn find_member_by_manifest(
        &self,
        workspace_root: &Path,
        manifest_path: &Path,
    ) -> Option<&WorkspaceMember> {
        let rel = manifest_rel_from_workspace_root(workspace_root, manifest_path)?;
        self.members
            .iter()
            .find(|member| member.manifest_rel == rel)
    }

    /// Returns `true` when `member`'s `Cargo.toml` explicitly declares
    /// `harness = false` for `(target_kind, target_name)`, accounting for
    /// Cargo's `-` to `_` library target name normalization.
    pub fn is_harness_false(
        &self,
        member: &WorkspaceMember,
        target_kind: &str,
        target_name: &str,
    ) -> bool {
        if member
            .harness_false_targets
            .contains(&(target_kind.to_owned(), target_name.to_owned()))
        {
            return true;
        }
        if target_kind == "lib" {
            let normalized = target_name.replace('-', "_");
            return member
                .harness_false_targets
                .iter()
                .any(|(kind, name)| kind == "lib" && name.replace('-', "_") == normalized);
        }
        false
    }
}

fn strip_macos_private_prefix(raw: &str) -> &str {
    if raw.starts_with("/private/") {
        // Keep the leading `/` so the path remains rooted POSIX.
        &raw["/private".len()..]
    } else {
        raw
    }
}

fn manifest_rel_from_workspace_root(
    workspace_root: &Path,
    manifest_path: &Path,
) -> Option<WorkspaceRelPath> {
    if let Some(rel) = lexical_relative(workspace_root, manifest_path)
        && rel != ".."
        && !rel.starts_with("../")
        && let Ok(valid) = WorkspaceRelPath::try_from(rel)
    {
        return Some(valid);
    }

    let root_posix = workspace_root.to_string_lossy().replace('\\', "/");
    let manifest_posix = manifest_path.to_string_lossy().replace('\\', "/");

    if let Some(rel) = lexical_relative_posix_or_windows(&root_posix, &manifest_posix)
        && let Ok(valid) = WorkspaceRelPath::try_from(rel)
    {
        return Some(valid);
    }

    if root_posix.starts_with('/') && manifest_posix.starts_with('/') {
        let root_stripped = strip_macos_private_prefix(&root_posix);
        let manifest_stripped = strip_macos_private_prefix(&manifest_posix);
        if (root_stripped != root_posix || manifest_stripped != manifest_posix)
            && let Some(rel) = lexical_relative_posix_or_windows(root_stripped, manifest_stripped)
            && let Ok(valid) = WorkspaceRelPath::try_from(rel)
        {
            return Some(valid);
        }
    }

    None
}

fn parse_normalized_segments(raw: &str) -> Option<(String, Vec<String>)> {
    let (root_key, remainder) = if let Some(rest) = raw.strip_prefix('/') {
        ("/".to_owned(), rest)
    } else if raw.len() >= 3
        && raw.as_bytes()[0].is_ascii_alphabetic()
        && raw.as_bytes()[1] == b':'
        && raw.as_bytes()[2] == b'/'
    {
        (
            format!("{}:/", raw.as_bytes()[0].to_ascii_lowercase() as char),
            &raw[3..],
        )
    } else {
        return None;
    };

    let mut segments = Vec::new();
    for seg in remainder.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segments.pop()?;
        } else {
            segments.push(seg.to_owned());
        }
    }
    Some((root_key, segments))
}

fn lexical_relative_posix_or_windows(root_posix: &str, target_posix: &str) -> Option<String> {
    let (root_key, root_segs) = parse_normalized_segments(root_posix)?;
    let (target_key, target_segs) = parse_normalized_segments(target_posix)?;
    if root_key != target_key || target_segs.len() < root_segs.len() {
        return None;
    }
    let root_matches = root_segs
        .iter()
        .zip(target_segs.iter())
        .all(|(a, b)| a == b);
    if !root_matches {
        return None;
    }
    let tail = &target_segs[root_segs.len()..];
    if tail.is_empty() {
        None
    } else {
        Some(tail.join("/"))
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
                    if root_key.is_none() {
                        root_key = Some("/".to_owned());
                    }
                    if let Some(key) = root_key.as_mut()
                        && key.ends_with(':')
                    {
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
    discovery_msg(err.to_string())
}

fn discovery_msg(detail: impl Into<String>) -> ExecError {
    ExecError::WorkspaceDiscovery {
        detail: detail.into(),
    }
}

fn sibling_reject(path: &str, detail: impl Into<String>) -> ExecError {
    ExecError::SiblingPathRejected {
        path: path.to_owned(),
        detail: detail.into(),
    }
}

fn map_manifest_read_err(label: &str, err: turtles_model::ReadBoundedError) -> String {
    match err {
        turtles_model::ReadBoundedError::LimitExceeded { limit_bytes } => {
            format!("{label} exceeded {limit_bytes} bytes")
        }
        other => format!("{label} unreadable: {other}"),
    }
}

fn discovery_detail(root: &Path, raw: &str) -> String {
    sanitize_diagnostic_with_paths(raw, Some(root), DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

/// Anchors a possibly relative target root against the current directory
/// without calling `Path::canonicalize()`.
pub(crate) fn anchor_absolute(target_root: &Path) -> Result<PathBuf, ExecError> {
    if target_root.is_absolute() {
        return match LexParts::parse(target_root) {
            Some(parts) => Ok(parts.to_path()),
            None => Err(discovery_msg("target root escapes the filesystem root")),
        };
    }
    let cwd = match env::current_dir() {
        Ok(cwd) => cwd,
        Err(err) => {
            return Err(discovery_msg(format!(
                "working directory unavailable: {}",
                err.kind()
            )));
        }
    };
    match lexical_resolve(&cwd, &target_root.to_string_lossy()) {
        Some(path) => Ok(path),
        None => Err(discovery_msg("target root escapes the filesystem root")),
    }
}

/// Validates a confined `--manifest-path` relative to `enclosing_root` without
/// `Path::canonicalize()` or symlink traversal, returning the derived anchored
/// `effective_workspace_root` directory.
pub fn validate_manifest_path_no_follow(
    enclosing_root: &Path,
    manifest_rel: &WorkspaceRelPath,
) -> Result<PathBuf, ExecError> {
    if manifest_rel.file_name() != "Cargo.toml" {
        return Err(discovery_msg("manifest_path must end with Cargo.toml"));
    }
    let enclosing = anchor_absolute(enclosing_root)?;
    validate_confined_dir_root(&enclosing).map_err(discovery_err)?;
    let nested_dir_rel = manifest_rel.parent();
    if let Some(ref parent_rel) = nested_dir_rel {
        crate::enclosing::validate_nested_workspace_dir_rel(parent_rel)?;
    }
    open_confined_readonly(&enclosing, manifest_rel).map_err(discovery_err)?;
    let effective_workspace_root = match nested_dir_rel {
        Some(ref parent_rel) => parent_rel.to_confined_path(&enclosing),
        None => enclosing.clone(),
    };
    validate_confined_dir_root(&effective_workspace_root).map_err(discovery_err)?;
    if let Some(ref parent_rel) = nested_dir_rel {
        let _ = crate::enclosing::discover_enclosing_toolchain_files(&enclosing, parent_rel, None)?;
    }
    crate::enclosing::validate_workspace_root_toolchain_files_no_follow(&effective_workspace_root)?;
    Ok(effective_workspace_root)
}

fn lexical_roots_equal(expected: &Path, actual: &Path) -> bool {
    let expected_posix = expected.to_string_lossy().replace('\\', "/");
    let actual_posix = actual.to_string_lossy().replace('\\', "/");
    let exp_no_ext = expected_posix
        .strip_prefix("//?/")
        .unwrap_or(&expected_posix);
    let act_no_ext = actual_posix.strip_prefix("//?/").unwrap_or(&actual_posix);
    let exp_norm = strip_macos_private_prefix(exp_no_ext);
    let act_norm = strip_macos_private_prefix(act_no_ext);
    parse_normalized_segments(exp_norm) == parse_normalized_segments(act_norm)
}

pub fn discover_workspace(
    target_root: &Path,
    options: &DiscoverOptions,
) -> Result<TargetWorkspace, ExecError> {
    let _span_guard = info_span!("exec.discover_workspace", "os.type" = os_type_label()).entered();

    let (root, enclosing_ceiling) = match &options.manifest_path {
        Some(manifest_rel) => {
            let effective = validate_manifest_path_no_follow(target_root, manifest_rel)?;
            let ceiling = manifest_rel
                .parent()
                .map(|_| anchor_absolute(target_root))
                .transpose()?;
            (effective, ceiling)
        }
        None => {
            let anchored = anchor_absolute(target_root)?;
            validate_confined_dir_root(&anchored).map_err(discovery_err)?;
            let manifest_rel = WorkspaceRelPath::try_from("Cargo.toml").map_err(discovery_err)?;
            open_confined_readonly(&anchored, &manifest_rel).map_err(discovery_err)?;
            crate::enclosing::validate_workspace_root_toolchain_files_no_follow(&anchored)?;
            (anchored, None)
        }
    };

    let lockfile_rel = WorkspaceRelPath::try_from("Cargo.lock").map_err(discovery_err)?;
    let has_lockfile = match open_confined_readonly(&root, &lockfile_rel) {
        Ok(_) => true,
        Err(PathContainmentError::NotFound { .. }) => false,
        Err(err) => return Err(discovery_err(err)),
    };
    if options.locked && !has_lockfile {
        return Err(discovery_msg(
            "Cargo.lock is required when --locked is enabled",
        ));
    }

    let mut cmd = MetadataCommand::new();
    if let Some(cargo) = &options.cargo_path {
        cmd.cargo_path(cargo);
    }
    cmd.current_dir(&root);
    cmd.manifest_path(root.join("Cargo.toml"));
    if !options.locked {
        cmd.no_deps();
    }
    let normalized_features: Vec<String> = options
        .features
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if options.all_features {
        cmd.features(CargoOpt::AllFeatures);
    }
    if options.no_default_features {
        cmd.features(CargoOpt::NoDefaultFeatures);
    }
    if !normalized_features.is_empty() {
        cmd.features(CargoOpt::SomeFeatures(normalized_features.clone()));
    }
    let mut other_options = vec!["--offline".to_owned()];
    if has_lockfile {
        other_options.push("--locked".to_owned());
    }
    cmd.other_options(other_options);
    let metadata = match cmd.exec() {
        Ok(metadata) => metadata,
        Err(err) => return Err(discovery_msg(discovery_detail(&root, &err.to_string()))),
    };

    if options.manifest_path.is_some()
        && !lexical_roots_equal(&root, metadata.workspace_root.as_std_path())
    {
        return Err(discovery_msg(
            "manifest_path points to an inner member of an enclosing workspace; specify the workspace root Cargo.toml instead",
        ));
    }

    let active_features = resolve_active_workspace_features(
        &metadata,
        &normalized_features,
        options.all_features,
        options.no_default_features,
    );
    let members = collect_members(&root, &metadata, &active_features)?;
    let siblings = discover_siblings(&root, &metadata, &members)?;

    Ok(TargetWorkspace {
        root,
        enclosing_ceiling,
        has_lockfile,
        members,
        siblings,
    })
}

fn activate_dep_feature(
    pkg: &Package,
    member_name: &str,
    lhs: &str,
    rhs_feat: &str,
    member_packages: &BTreeMap<&str, &Package>,
    active_features: &mut BTreeMap<String, BTreeSet<String>>,
    active_deps: &mut BTreeMap<String, BTreeSet<String>>,
) -> bool {
    let (dep_key, is_weak) = match lhs.strip_suffix('?') {
        Some(prefix) => (prefix, true),
        None => (lhs, false),
    };
    let mut changed = false;
    if !is_weak {
        changed |= active_deps
            .entry(member_name.to_owned())
            .or_default()
            .insert(dep_key.to_owned());
        if pkg.features.contains_key(dep_key) {
            changed |= active_features
                .entry(member_name.to_owned())
                .or_default()
                .insert(dep_key.to_owned());
        }
    }
    if active_deps
        .get(member_name)
        .is_some_and(|set| set.contains(dep_key))
    {
        for dep in &pkg.dependencies {
            let key = dep.rename.as_deref().unwrap_or(dep.name.as_str());
            if key == dep_key
                && let Some(target_pkg) = member_packages.get(dep.name.as_str())
                && target_pkg.features.contains_key(rhs_feat)
            {
                changed |= active_features
                    .entry(dep.name.clone())
                    .or_default()
                    .insert(rhs_feat.to_owned());
            }
        }
    }
    changed
}

fn resolve_active_workspace_features(
    metadata: &Metadata,
    normalized_features: &[String],
    all_features: bool,
    no_default_features: bool,
) -> BTreeMap<String, BTreeSet<String>> {
    let member_ids: HashSet<&cargo_metadata::PackageId> =
        metadata.workspace_members.iter().collect();
    let member_packages: BTreeMap<&str, &Package> = metadata
        .packages
        .iter()
        .filter(|pkg| member_ids.contains(&pkg.id))
        .map(|pkg| (pkg.name.as_ref(), pkg))
        .collect();

    let mut active_features: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut active_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (&name, pkg) in &member_packages {
        let mut feats = BTreeSet::new();
        let mut deps = BTreeSet::new();
        for dep in &pkg.dependencies {
            let dep_key = dep.rename.as_deref().unwrap_or(dep.name.as_str());
            if !dep.optional || all_features {
                deps.insert(dep_key.to_owned());
            }
        }
        if all_features {
            feats.extend(pkg.features.keys().cloned());
        } else if !no_default_features && pkg.features.contains_key("default") {
            feats.insert("default".to_owned());
        }
        active_features.insert(name.to_owned(), feats);
        active_deps.insert(name.to_owned(), deps);
    }

    for spec in normalized_features {
        if let Some((lhs, feat)) = spec.split_once('/') {
            let target_name = lhs.strip_suffix('?').unwrap_or(lhs);
            if let Some(pkg) = member_packages.get(target_name)
                && pkg.features.contains_key(feat)
            {
                active_features
                    .entry(target_name.to_owned())
                    .or_default()
                    .insert(feat.to_owned());
            }
            for (&member_name, pkg) in &member_packages {
                activate_dep_feature(
                    pkg,
                    member_name,
                    lhs,
                    feat,
                    &member_packages,
                    &mut active_features,
                    &mut active_deps,
                );
            }
        } else {
            for (&name, pkg) in &member_packages {
                if pkg.features.contains_key(spec) {
                    active_features
                        .entry(name.to_owned())
                        .or_default()
                        .insert(spec.clone());
                }
            }
        }
    }

    loop {
        let mut changed = false;
        for (&name, pkg) in &member_packages {
            let cur_deps = active_deps.get(name).cloned().unwrap_or_default();
            for dep in &pkg.dependencies {
                let dep_key = dep.rename.as_deref().unwrap_or(dep.name.as_str());
                if !cur_deps.contains(dep_key) {
                    continue;
                }
                if let Some(target_pkg) = member_packages.get(dep.name.as_str()) {
                    let target_feats = active_features.entry(dep.name.clone()).or_default();
                    if dep.uses_default_features && target_pkg.features.contains_key("default") {
                        changed |= target_feats.insert("default".to_owned());
                    }
                    for df in &dep.features {
                        if target_pkg.features.contains_key(df) {
                            changed |= target_feats.insert(df.clone());
                        }
                    }
                }
            }

            let cur_feats = active_features.get(name).cloned().unwrap_or_default();
            for feat in &cur_feats {
                for entry in pkg.features.get(feat).into_iter().flatten() {
                    if let Some(dep_key) = entry.strip_prefix("dep:") {
                        changed |= active_deps
                            .entry(name.to_owned())
                            .or_default()
                            .insert(dep_key.to_owned());
                    } else if let Some((lhs, rhs_feat)) = entry.split_once('/') {
                        changed |= activate_dep_feature(
                            pkg,
                            name,
                            lhs,
                            rhs_feat,
                            &member_packages,
                            &mut active_features,
                            &mut active_deps,
                        );
                    } else if pkg.features.contains_key(entry) {
                        changed |= active_features
                            .entry(name.to_owned())
                            .or_default()
                            .insert(entry.clone());
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    for (&name, pkg) in &member_packages {
        let deps = &active_deps[name];
        let entry = active_features.entry(name.to_owned()).or_default();
        for dep in &pkg.dependencies {
            let dep_key = dep.rename.as_deref().unwrap_or(dep.name.as_str());
            if dep.optional && deps.contains(dep_key) && pkg.features.contains_key(dep_key) {
                entry.insert(dep_key.to_owned());
            }
        }
    }

    active_features
}

fn workspace_dep_dir_key(workspace_root: &Path, dep_path: &Path) -> Option<String> {
    let rel = lexical_relative(workspace_root, dep_path)?;
    if rel == ".." || rel.starts_with("../") {
        return None;
    }
    if rel == "." {
        Some(String::new())
    } else {
        Some(rel)
    }
}

fn collect_members(
    root: &Path,
    metadata: &Metadata,
    active_features: &BTreeMap<String, BTreeSet<String>>,
) -> Result<Vec<WorkspaceMember>, ExecError> {
    let workspace_root = metadata.workspace_root.as_std_path();
    let mut member_dirs: BTreeMap<String, String> = BTreeMap::new();
    let mut member_packages: Vec<&Package> = Vec::with_capacity(metadata.workspace_members.len());

    for member_id in &metadata.workspace_members {
        let Some(package) = metadata
            .packages
            .iter()
            .find(|package| &package.id == member_id)
        else {
            return Err(discovery_msg(
                "workspace member missing from cargo metadata packages",
            ));
        };
        let manifest_rel = rel_from_root(workspace_root, package.manifest_path.as_std_path())?;
        let dir_key = manifest_rel
            .parent()
            .map(|p| p.as_str().to_owned())
            .unwrap_or_default();
        member_dirs.insert(dir_key, package.name.as_ref().to_owned());
        member_packages.push(package);
    }

    let mut members = Vec::with_capacity(member_packages.len());
    for package in member_packages {
        let member_active = active_features.get(package.name.as_ref());
        members.push(build_member(
            root,
            package,
            workspace_root,
            member_active,
            &member_dirs,
        )?);
    }

    members.sort_by(|a, b| a.manifest_rel.as_str().cmp(b.manifest_rel.as_str()));
    Ok(members)
}

fn target_required_features_satisfied(
    required_features: &[String],
    active_features: Option<&BTreeSet<String>>,
) -> bool {
    required_features.is_empty()
        || active_features
            .is_some_and(|active| required_features.iter().all(|req| active.contains(req)))
}

fn build_member(
    root: &Path,
    package: &Package,
    workspace_root: &Path,
    active_features: Option<&BTreeSet<String>>,
    member_dirs: &BTreeMap<String, String>,
) -> Result<WorkspaceMember, ExecError> {
    let manifest_rel = rel_from_root(workspace_root, package.manifest_path.as_std_path())?;
    let manifest_value = read_manifest_toml(root, &manifest_rel)?;
    let harness_false_targets =
        extract_harness_false_targets(&manifest_value, package.name.as_ref());

    let mut workspace_dependencies = BTreeSet::new();
    for dep in &package.dependencies {
        if let Some(dep_path) = &dep.path
            && let Some(dir_key) = workspace_dep_dir_key(workspace_root, dep_path.as_std_path())
            && let Some(target_name) = member_dirs.get(&dir_key)
            && target_name != package.name.as_ref()
        {
            workspace_dependencies.insert(target_name.clone());
        }
    }

    let mut targets = Vec::new();
    let mut extra_target_paths = BTreeSet::new();
    let mut excluded = ExcludedTargets::default();
    let mut integration_test_targets = BTreeSet::new();
    for target in &package.targets {
        let rel_path = rel_from_root(workspace_root, target.src_path.as_std_path())?;
        match classify_target(&target.kind)? {
            Classified::Production(kind) => {
                if target_required_features_satisfied(&target.required_features, active_features) {
                    targets.push(MutationTarget {
                        name: target.name.clone(),
                        kind,
                        rel_path,
                    });
                } else {
                    extra_target_paths.insert(rel_path);
                }
            }
            Classified::Excluded(kind) => {
                extra_target_paths.insert(rel_path);
                match kind {
                    ExcludedKind::ProcMacro => excluded.proc_macro += 1,
                    ExcludedKind::CustomBuild => excluded.custom_build += 1,
                    ExcludedKind::Test => {
                        excluded.test += 1;
                        if target_required_features_satisfied(
                            &target.required_features,
                            active_features,
                        ) {
                            integration_test_targets.insert(target.name.clone());
                        }
                    }
                    ExcludedKind::Example => excluded.example += 1,
                    ExcludedKind::Bench => excluded.bench += 1,
                }
            }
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
        version: package.version.to_string(),
        manifest_rel,
        targets,
        extra_target_paths: extra_target_paths.into_iter().collect(),
        excluded,
        harness_false_targets,
        integration_test_targets,
        active_features: active_features.cloned().unwrap_or_default(),
        workspace_dependencies,
    })
}

fn extract_harness_false_targets(
    manifest: &toml::Value,
    package_name: &str,
) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    let Some(root_table) = manifest.as_table() else {
        return out;
    };

    if let Some(lib_table) = root_table.get("lib").and_then(toml::Value::as_table)
        && lib_table.get("harness").and_then(toml::Value::as_bool) == Some(false)
    {
        let name = lib_table
            .get("name")
            .and_then(toml::Value::as_str)
            .unwrap_or(package_name);
        out.insert(("lib".to_owned(), name.to_owned()));
    }

    for kind in ["bin", "test"] {
        if let Some(entries) = root_table.get(kind).and_then(toml::Value::as_array) {
            for entry in entries {
                let Some(table) = entry.as_table() else {
                    continue;
                };
                if table.get("harness").and_then(toml::Value::as_bool) != Some(false) {
                    continue;
                }
                let inferred_name = table
                    .get("name")
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| {
                        table
                            .get("path")
                            .and_then(toml::Value::as_str)
                            .and_then(|p| Path::new(p).file_stem())
                            .map(|s| s.to_string_lossy().into_owned())
                    })
                    .unwrap_or_else(|| package_name.to_owned());
                out.insert((kind.to_owned(), inferred_name));
            }
        }
    }

    out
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
    let Some(rel) = lexical_relative(root, path) else {
        return Err(discovery_msg(
            "path shares no common root with the workspace",
        ));
    };
    WorkspaceRelPath::try_from(rel).map_err(discovery_err)
}

fn read_manifest_toml(root: &Path, rel: &WorkspaceRelPath) -> Result<toml::Value, ExecError> {
    let file = open_confined_readonly(root, rel).map_err(discovery_err)?;
    let text = match read_bounded_utf8(file, MAX_CONFIG_BYTES) {
        Ok(text) => text,
        Err(err) => {
            return Err(discovery_msg(map_manifest_read_err(
                &format!("manifest '{}'", rel.as_str()),
                err,
            )));
        }
    };
    match toml::from_str(&text) {
        Ok(value) => Ok(value),
        Err(err) => Err(discovery_msg(discovery_detail(
            root,
            &format!("manifest parse failed: {err}"),
        ))),
    }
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
            let Some(resolved) = lexical_resolve(&manifest_dir, &raw_path) else {
                return Err(sibling_reject(
                    &raw_path,
                    "declared path dependency escapes the filesystem root",
                ));
            };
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
                let Some(hops) = lexical_relative(meta_ws_root, dep_path.as_std_path()) else {
                    return Err(sibling_reject(
                        &dependency.name,
                        "declared path dependency shares no common root with workspace",
                    ));
                };
                let Some(resolved) = lexical_resolve(root, &hops) else {
                    return Err(sibling_reject(
                        &hops,
                        "declared path dependency escapes the filesystem root",
                    ));
                };
                if !lexical_is_under(root, &resolved) {
                    candidates.push_back((resolved, hops, 0));
                }
            }
        }
    }

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut discovered: Vec<(String, PathBuf, Option<PathBuf>)> = Vec::new();

    while let Some((candidate, raw_label, depth)) = candidates.pop_front() {
        if depth > MAX_SIBLING_MANIFEST_DEPTH {
            return Err(sibling_reject(
                &raw_label,
                format!(
                    "sibling path-dependency inspection exceeded depth of {MAX_SIBLING_MANIFEST_DEPTH}"
                ),
            ));
        }
        if !seen.insert(candidate.clone()) {
            continue;
        }

        let (name, mut manifest_value) = validate_sibling_manifest(root, &candidate, &raw_label)?;
        let parent_workspace_root = crate::sibling_inherit::resolve_sibling_inheritance(
            &candidate,
            &mut manifest_value,
            &raw_label,
        )?;

        for raw_path in local_path_deps(&manifest_value) {
            let Some(resolved) = lexical_resolve(&candidate, &raw_path) else {
                return Err(sibling_reject(
                    &raw_path,
                    "transitive path dependency escapes the filesystem root",
                ));
            };
            if !lexical_is_under(root, &resolved) {
                candidates.push_back((resolved, raw_path, depth + 1));
            }
        }

        discovered.push((name, candidate, parent_workspace_root));
    }

    discovered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(discovered
        .into_iter()
        .enumerate()
        .map(
            |(index, (name, source_root, parent_workspace_root))| SiblingDependency {
                slug: format!("{:02}-{}", index, slugify(&name)),
                name,
                source_root,
                parent_workspace_root,
            },
        )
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
    let Some(ancestor) = lexical_common_ancestor(workspace_root, sibling_root) else {
        return Err(sibling_reject(
            raw_label,
            "sibling path dependency shares no common ancestor with the workspace",
        ));
    };

    if let Err(err) = validate_confined_dir_root(&ancestor) {
        return Err(sibling_reject(raw_label, err.to_string()));
    }

    let Some(leg_to_workspace) = lexical_relative(&ancestor, workspace_root) else {
        return Err(sibling_reject(
            raw_label,
            "workspace leg of the common ancestor is unresolvable",
        ));
    };
    let Some(leg_to_sibling) = lexical_relative(&ancestor, sibling_root) else {
        return Err(sibling_reject(
            raw_label,
            "sibling leg of the common ancestor is unresolvable",
        ));
    };

    validate_leg(&ancestor, &leg_to_workspace, raw_label)?;
    validate_leg(&ancestor, &leg_to_sibling, raw_label)?;

    let manifest_rel = match WorkspaceRelPath::try_from("Cargo.toml") {
        Ok(rel) => rel,
        Err(err) => return Err(sibling_reject(raw_label, err.to_string())),
    };
    let manifest_file = match open_confined_readonly(sibling_root, &manifest_rel) {
        Ok(file) => file,
        Err(err) => return Err(sibling_reject(raw_label, err.to_string())),
    };
    let manifest_text = match read_bounded_utf8(manifest_file, MAX_CONFIG_BYTES) {
        Ok(text) => text,
        Err(err) => {
            return Err(sibling_reject(
                raw_label,
                map_manifest_read_err("sibling manifest", err),
            ));
        }
    };
    let manifest_value: toml::Value = match toml::from_str(&manifest_text) {
        Ok(val) => val,
        Err(err) => {
            return Err(sibling_reject(
                raw_label,
                discovery_detail(
                    sibling_root,
                    &format!("sibling manifest parse failed: {err}"),
                ),
            ));
        }
    };

    let Some(name) = manifest_value
        .get("package")
        .and_then(|package| package.get("name"))
        .and_then(toml::Value::as_str)
    else {
        return Err(sibling_reject(
            raw_label,
            "sibling manifest lacks [package].name",
        ));
    };

    Ok((name.to_owned(), manifest_value))
}

fn validate_leg(ancestor: &Path, leg: &str, raw_label: &str) -> Result<(), ExecError> {
    if leg == "." {
        return Ok(());
    }
    let leg_rel = match WorkspaceRelPath::try_from(leg) {
        Ok(rel) => rel,
        Err(err) => return Err(sibling_reject(raw_label, err.to_string())),
    };
    if let Err(err) = open_confined_dir(ancestor, &leg_rel) {
        return Err(sibling_reject(raw_label, err.to_string()));
    }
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
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;
    use std::env;
    use std::fs;
    use std::path::{Path, PathBuf};

    use cargo_metadata::TargetKind as CargoTargetKind;
    #[cfg(unix)]
    use rstest::rstest;

    use super::{
        Classified, DiscoverOptions, ExcludedKind, ExecError, TargetKind, anchor_absolute,
        classify_target, discover_workspace, discovery_detail, lexical_common_ancestor,
        lexical_is_under, lexical_relative, lexical_resolve, local_path_deps, read_manifest_toml,
        rel_from_root, slugify, validate_leg, validate_sibling_manifest,
    };
    use turtles_model::{MAX_CONFIG_BYTES, WorkspaceRelPath};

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
                ..DiscoverOptions::default()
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

    #[test]
    fn workspace_discovery_and_sibling_validation_cover_error_branches() {
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        // Scrubbing in discovery_detail
        let detail = discovery_detail(
            &ws,
            &format!(
                "\x1b[31mfailed at {}\x1b[0m",
                ws.join("Cargo.toml").display()
            ),
        );
        assert!(!detail.contains('\x1b'));
        assert!(detail.contains("Cargo.toml"));

        // anchor_absolute escaping root
        assert!(matches!(
            anchor_absolute(Path::new("/../../escape")),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));

        // classify_target arms
        assert!(matches!(
            classify_target(&[]),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));
        assert!(matches!(
            classify_target(&[CargoTargetKind::Test]),
            Ok(Classified::Excluded(ExcludedKind::Test))
        ));
        assert!(matches!(
            classify_target(&[CargoTargetKind::Bench]),
            Ok(Classified::Excluded(ExcludedKind::Bench))
        ));
        assert!(matches!(
            classify_target(&[CargoTargetKind::Example]),
            Ok(Classified::Excluded(ExcludedKind::Example))
        ));
        assert!(matches!(
            classify_target(&[CargoTargetKind::CustomBuild]),
            Ok(Classified::Excluded(ExcludedKind::CustomBuild))
        ));
        assert!(matches!(
            classify_target(&[CargoTargetKind::ProcMacro]),
            Ok(Classified::Excluded(ExcludedKind::ProcMacro))
        ));
        assert!(matches!(
            classify_target(&[CargoTargetKind::Bin]),
            Ok(Classified::Production(TargetKind::Bin))
        ));
        assert!(matches!(
            classify_target(&[CargoTargetKind::Lib]),
            Ok(Classified::Production(TargetKind::Lib))
        ));
        assert!(matches!(
            classify_target(&[CargoTargetKind::Unknown("custom".to_owned())]),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));

        // rel_from_root outside workspace
        assert!(matches!(
            rel_from_root(&ws, &base.path().join("outside")),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));

        // read_manifest_toml oversized, invalid UTF-8, and malformed TOML
        let manifest_rel = WorkspaceRelPath::try_from("Cargo.toml").unwrap();
        fs::write(ws.join("Cargo.toml"), vec![b' '; MAX_CONFIG_BYTES + 1]).unwrap();
        assert!(matches!(
            read_manifest_toml(&ws, &manifest_rel),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));
        fs::write(ws.join("Cargo.toml"), [0xff_u8, 0xfe]).unwrap();
        assert!(matches!(
            read_manifest_toml(&ws, &manifest_rel),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));
        fs::write(ws.join("Cargo.toml"), "broken = [toml").unwrap();
        assert!(matches!(
            read_manifest_toml(&ws, &manifest_rel),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));
        // discover_workspace fails cleanly when cargo metadata fails on malformed Cargo.toml
        assert!(matches!(
            discover_workspace(&ws, &DiscoverOptions::default()),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));

        // validate_leg and validate_sibling_manifest error paths
        assert!(validate_leg(base.path(), ".", "../sib").is_ok());
        assert!(matches!(
            validate_leg(base.path(), "../bad", "../sib"),
            Err(ExecError::SiblingPathRejected { .. })
        ));
        assert!(matches!(
            validate_leg(base.path(), "no-such-leg", "../sib"),
            Err(ExecError::SiblingPathRejected { .. })
        ));

        let sib = base.path().join("sib");
        fs::create_dir_all(&sib).unwrap();
        // Missing sibling Cargo.toml
        assert!(matches!(
            validate_sibling_manifest(&ws, &sib, "../sib"),
            Err(ExecError::SiblingPathRejected { .. })
        ));
        // Oversized sibling Cargo.toml
        fs::write(sib.join("Cargo.toml"), vec![b' '; MAX_CONFIG_BYTES + 1]).unwrap();
        assert!(matches!(
            validate_sibling_manifest(&ws, &sib, "../sib"),
            Err(ExecError::SiblingPathRejected { .. })
        ));
        // Invalid UTF-8 sibling Cargo.toml
        fs::write(sib.join("Cargo.toml"), [0xff_u8, 0xfe]).unwrap();
        assert!(matches!(
            validate_sibling_manifest(&ws, &sib, "../sib"),
            Err(ExecError::SiblingPathRejected { .. })
        ));
        // Malformed TOML sibling Cargo.toml
        fs::write(sib.join("Cargo.toml"), "not = [toml").unwrap();
        assert!(matches!(
            validate_sibling_manifest(&ws, &sib, "../sib"),
            Err(ExecError::SiblingPathRejected { .. })
        ));
        // Nameless sibling Cargo.toml (missing [package].name)
        fs::write(sib.join("Cargo.toml"), "[package]\nversion = \"0.1.0\"\n").unwrap();
        assert!(matches!(
            validate_sibling_manifest(&ws, &sib, "../sib"),
            Err(ExecError::SiblingPathRejected { .. })
        ));
        // Valid sibling Cargo.toml
        fs::write(
            sib.join("Cargo.toml"),
            "[package]\nname = \"good-sib\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let (sib_name, _) = validate_sibling_manifest(&ws, &sib, "../sib").unwrap();
        assert_eq!(sib_name, "good-sib");
    }

    #[test]
    fn harness_false_extraction_and_lexical_manifest_lookup_handle_macos_private_and_windows() {
        let manifest: toml::Value = toml::from_str(
            r#"
[package]
name = "my-crate"
version = "0.1.0"

[lib]
harness = false

[[bin]]
name = "custom-bin"
harness = false

[[bin]]
name = "normal-bin"
harness = true

[[test]]
name = "custom_harness_test"
harness = false

[[test]]
path = "tests/inferred_test.rs"
harness = false
"#,
        )
        .unwrap();
        let harness_false = super::extract_harness_false_targets(&manifest, "my-crate");
        assert!(harness_false.contains(&("lib".to_owned(), "my-crate".to_owned())));
        assert!(harness_false.contains(&("bin".to_owned(), "custom-bin".to_owned())));
        assert!(!harness_false.contains(&("bin".to_owned(), "normal-bin".to_owned())));
        assert!(harness_false.contains(&("test".to_owned(), "custom_harness_test".to_owned())));
        assert!(harness_false.contains(&("test".to_owned(), "inferred_test".to_owned())));

        let member = super::WorkspaceMember {
            name: "my-crate".to_owned(),
            version: "0.1.0".to_owned(),
            manifest_rel: WorkspaceRelPath::try_from("crates/my-crate/Cargo.toml").unwrap(),
            targets: vec![],
            extra_target_paths: Vec::new(),
            excluded: super::ExcludedTargets::default(),
            harness_false_targets: harness_false,
            integration_test_targets: BTreeSet::new(),
            active_features: BTreeSet::new(),
            workspace_dependencies: BTreeSet::new(),
        };
        let ws = super::TargetWorkspace {
            root: PathBuf::from("/var/folders/tmp/ws"),
            enclosing_ceiling: None,
            has_lockfile: false,
            members: vec![member],
            siblings: vec![],
        };

        let found = ws
            .find_member_by_manifest(
                Path::new("/var/folders/tmp/scratch/workspace"),
                Path::new("/private/var/folders/tmp/scratch/workspace/crates/my-crate/Cargo.toml"),
            )
            .expect("macOS /private prefix must match lexically");
        assert_eq!(found.name, "my-crate");
        assert!(ws.is_harness_false(found, "lib", "my_crate"));
        assert!(ws.is_harness_false(found, "lib", "my-crate"));
        assert!(ws.is_harness_false(found, "bin", "custom-bin"));
        assert!(!ws.is_harness_false(found, "bin", "normal-bin"));
        assert!(ws.is_harness_false(found, "test", "custom_harness_test"));
        assert!(!ws.is_harness_false(found, "test", "other_test"));

        let found_reverse = ws
            .find_member_by_manifest(
                Path::new("/private/var/folders/tmp/scratch/workspace"),
                Path::new("/var/folders/tmp/scratch/workspace/crates/my-crate/Cargo.toml"),
            )
            .expect("reverse macOS /private lookup must match");
        assert_eq!(found_reverse.name, "my-crate");

        let found_win = ws
            .find_member_by_manifest(
                Path::new(r"C:\scratch\workspace"),
                Path::new(r"c:\scratch\workspace\crates\my-crate\Cargo.toml"),
            )
            .expect("Windows backslash/drive-case lookup must match");
        assert_eq!(found_win.name, "my-crate");

        assert!(
            ws.find_member_by_manifest(
                Path::new("/var/folders/tmp/scratch/workspace"),
                Path::new("/var/folders/tmp/other/crates/my-crate/Cargo.toml"),
            )
            .is_none()
        );
    }

    #[test]
    fn discovers_sorted_deduplicated_extra_target_paths_for_build_test_and_proc_macro() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        fs::create_dir_all(root.join("crates/app/src")).unwrap();
        fs::create_dir_all(root.join("crates/app/tests")).unwrap();
        fs::create_dir_all(root.join("crates/macros/src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/app\", \"crates/macros\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"custom_build.rs\"\n",
        )
        .unwrap();
        fs::write(root.join("crates/app/custom_build.rs"), "fn main() {}\n").unwrap();
        fs::write(
            root.join("crates/app/src/lib.rs"),
            "pub fn v() -> i32 { 1 }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/app/tests/smoke.rs"),
            "#[test]\nfn ok() { assert_eq!(app::v(), 1); }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/macros/Cargo.toml"),
            "[package]\nname = \"macros\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
        )
        .unwrap();
        fs::write(root.join("crates/macros/src/lib.rs"), "").unwrap();

        let discovered = discover_workspace(root, &DiscoverOptions::default())
            .expect("workspace with extra targets");
        assert_eq!(discovered.members.len(), 2);

        let app = discovered.members.iter().find(|m| m.name == "app").unwrap();
        let app_extra: Vec<&str> = app.extra_target_paths.iter().map(|p| p.as_str()).collect();
        assert_eq!(
            app_extra,
            vec!["crates/app/custom_build.rs", "crates/app/tests/smoke.rs"]
        );
        assert_eq!(app.excluded.custom_build, 1);
        assert_eq!(app.excluded.test, 1);

        let macros = discovered
            .members
            .iter()
            .find(|m| m.name == "macros")
            .unwrap();
        let macro_extra: Vec<&str> = macros
            .extra_target_paths
            .iter()
            .map(|p| p.as_str())
            .collect();
        assert_eq!(macro_extra, vec!["crates/macros/src/lib.rs"]);
        assert_eq!(macros.excluded.proc_macro, 1);

        let all_summary = discovered.excluded_targets_summary();
        assert_eq!(all_summary.proc_macro, 1);
        assert_eq!(all_summary.custom_build, 1);
        assert_eq!(all_summary.test, 1);

        let app_summary = discovered.excluded_targets_summary_for_packages(&["app".to_owned()]);
        assert_eq!(app_summary.proc_macro, 0);
        assert_eq!(app_summary.custom_build, 1);
        assert_eq!(app_summary.test, 1);

        let none_summary = discovered.excluded_targets_summary_for_packages(&["ghost".to_owned()]);
        assert!(none_summary.is_empty());
    }

    #[test]
    fn lexical_path_and_segment_edge_cases_cover_all_error_and_normalization_branches() {
        // parse_normalized_segments: relative/unanchored, repeated `/`, `.`, `..` pop & underflow, Windows drives.
        assert_eq!(super::parse_normalized_segments("rel/path"), None);
        assert_eq!(
            super::parse_normalized_segments("/a//./b/../c/./Cargo.toml"),
            Some((
                "/".to_owned(),
                vec!["a".into(), "c".into(), "Cargo.toml".into()]
            ))
        );
        assert_eq!(super::parse_normalized_segments("/a/../../escape"), None);
        assert_eq!(
            super::parse_normalized_segments("C:/ws/./sub/../Cargo.toml"),
            Some(("c:/".to_owned(), vec!["ws".into(), "Cargo.toml".into()]))
        );

        // lexical_relative_posix_or_windows: unanchored inputs, mismatched drives/roots, shorter target, equal paths.
        assert_eq!(
            super::lexical_relative_posix_or_windows("rel", "/a/b"),
            None
        );
        assert_eq!(super::lexical_relative_posix_or_windows("/a", "rel"), None);
        assert_eq!(
            super::lexical_relative_posix_or_windows("C:/a", "D:/a/b"),
            None
        );
        assert_eq!(
            super::lexical_relative_posix_or_windows("/a", "C:/a/b"),
            None
        );
        assert_eq!(
            super::lexical_relative_posix_or_windows("/a/b/c", "/a/b"),
            None
        );
        assert_eq!(
            super::lexical_relative_posix_or_windows("/a/b", "/a/b"),
            None
        );
        assert_eq!(
            super::lexical_relative_posix_or_windows("/a/b", "/a/b/c/Cargo.toml"),
            Some("c/Cargo.toml".to_owned())
        );

        // manifest_rel_from_workspace_root: /private mismatch returns None; non-slash root skips /private block.
        assert_eq!(
            super::manifest_rel_from_workspace_root(
                Path::new("/private/a/b"),
                Path::new("/other/c/Cargo.toml")
            ),
            None
        );
        assert_eq!(
            super::manifest_rel_from_workspace_root(
                Path::new("rel/root"),
                Path::new("/abs/Cargo.toml")
            ),
            None
        );

        // LexParts::parse CurDir, relative inputs to lexical_resolve / lexical_relative / lexical_is_under / lexical_common_ancestor.
        assert_eq!(super::LexParts::parse(Path::new("./rel")), None);
        assert_eq!(lexical_resolve(Path::new("rel"), "sub"), None);
        #[cfg(unix)]
        assert_eq!(
            lexical_resolve(Path::new("/w/proj"), "./sub"),
            Some(PathBuf::from("/w/proj/sub"))
        );
        assert_eq!(lexical_relative(Path::new("rel"), Path::new("/abs")), None);
        assert_eq!(lexical_relative(Path::new("/abs"), Path::new("rel")), None);
        assert!(!lexical_is_under(Path::new("rel"), Path::new("/abs")));
        assert_eq!(
            lexical_common_ancestor(Path::new("rel"), Path::new("/abs")),
            None
        );
        assert_eq!(
            lexical_common_ancestor(Path::new("/abs"), Path::new("rel")),
            None
        );

        // rel_from_root when lexical_relative yields None.
        assert!(matches!(
            rel_from_root(Path::new("rel"), Path::new("/abs")),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));

        // anchor_absolute deep relative root escape.
        assert!(matches!(
            anchor_absolute(Path::new(
                "../../../../../../../../../../../../../../../../../../../../escape"
            )),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));

        // validate_sibling_manifest with relative/no-common-ancestor paths.
        assert!(matches!(
            validate_sibling_manifest(Path::new("rel"), Path::new("/abs/sib"), "../sib"),
            Err(ExecError::SiblingPathRejected { .. })
        ));
    }

    #[test]
    fn extract_harness_false_and_local_path_deps_cover_malformed_and_fallback_toml() {
        // Non-table root TOML values.
        assert!(super::extract_harness_false_targets(&toml::Value::Integer(1), "pkg").is_empty());
        assert!(local_path_deps(&toml::Value::Integer(1)).is_empty());

        // [lib] explicit name + harness=true false-arm + non-table array element + fallback to package_name.
        let m_true: toml::Value = toml::from_str(
            r#"
bin = ["not-a-table", { harness = false }]
test = [{ harness = false }]

[lib]
name = "explicit_lib"
harness = true
"#,
        )
        .unwrap();
        let hf_true = super::extract_harness_false_targets(&m_true, "fallback_pkg");
        assert!(!hf_true.contains(&("lib".to_owned(), "explicit_lib".to_owned())));
        assert!(hf_true.contains(&("bin".to_owned(), "fallback_pkg".to_owned())));
        assert!(hf_true.contains(&("test".to_owned(), "fallback_pkg".to_owned())));

        let m_lib: toml::Value = toml::from_str(
            r#"
[lib]
name = "custom_lib_name"
harness = false
"#,
        )
        .unwrap();
        let hf_lib = super::extract_harness_false_targets(&m_lib, "ignored_pkg");
        assert!(hf_lib.contains(&("lib".to_owned(), "custom_lib_name".to_owned())));

        // [target] with non-table entry skipped cleanly.
        let m_target: toml::Value = toml::from_str(
            r#"
[target]
bad_entry = 123
"#,
        )
        .unwrap();
        assert!(local_path_deps(&m_target).is_empty());
    }

    #[test]
    fn discover_workspace_siblings_depth_escape_dedup_tiebreak_and_multi_bin() {
        // 1. Multi-[[bin]] sharing identical src/main.rs path exercises build_member name tie-break sort.
        {
            let dir = tempfile::tempdir().unwrap();
            let ws = dir.path().join("ws_bins");
            fs::create_dir_all(ws.join("src")).unwrap();
            fs::write(
                ws.join("Cargo.toml"),
                r#"[package]
name = "multi-bin"
version = "0.1.0"
edition = "2021"

[[bin]]
name = "z_bin"
path = "src/main.rs"

[[bin]]
name = "a_bin"
path = "src/main.rs"
"#,
            )
            .unwrap();
            fs::write(ws.join("src/main.rs"), "fn main() {}\n").unwrap();
            let discovered = discover_workspace(&ws, &DiscoverOptions::default()).unwrap();
            let names: Vec<&str> = discovered.members[0]
                .targets
                .iter()
                .map(|t| t.name.as_str())
                .collect();
            assert_eq!(names, vec!["a_bin", "z_bin"]);
        }

        // 2. Root workspace manifest [workspace.dependencies] escaping filesystem root -> SiblingPathRejected.
        {
            let dir = tempfile::tempdir().unwrap();
            let ws = dir.path().join("ws_esc");
            fs::create_dir_all(ws.join("crates/a/src")).unwrap();
            fs::write(
                ws.join("Cargo.toml"),
                r#"[workspace]
members = ["crates/a"]
resolver = "2"

[workspace.dependencies]
escape = { path = "../../../../../../../../../../../../../../../../../../../../escape" }
"#,
            )
            .unwrap();
            write_crate(&ws.join("crates/a"), "a", "2021");
            let err = discover_workspace(&ws, &DiscoverOptions::default()).unwrap_err();
            assert!(matches!(err, ExecError::SiblingPathRejected { .. }));
        }

        // 3. Transitive sibling chain exceeding MAX_SIBLING_MANIFEST_DEPTH (16) -> SiblingPathRejected.
        {
            let dir = tempfile::tempdir().unwrap();
            for idx in 0..=17usize {
                let sib = dir.path().join(format!("s{idx:02}"));
                let dep = if idx < 17 {
                    format!(
                        "\n[dependencies]\ns{:02} = {{ path = \"../s{:02}\" }}\n",
                        idx + 1,
                        idx + 1
                    )
                } else {
                    String::new()
                };
                fs::create_dir_all(sib.join("src")).unwrap();
                fs::write(
                    sib.join("Cargo.toml"),
                    format!(
                        "[package]\nname = \"s{idx:02}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{dep}"
                    ),
                )
                .unwrap();
                fs::write(sib.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
            }
            let ws = dir.path().join("ws_chain");
            fs::create_dir_all(ws.join("src")).unwrap();
            fs::write(
                ws.join("Cargo.toml"),
                "[package]\nname = \"ws_chain\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ns00 = { path = \"../s00\" }\n",
            )
            .unwrap();
            fs::write(ws.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
            let err = discover_workspace(&ws, &DiscoverOptions::default()).unwrap_err();
            assert!(matches!(err, ExecError::SiblingPathRejected { .. }));
        }

        // 4. Transitive sibling escaping root -> SiblingPathRejected.
        {
            let dir = tempfile::tempdir().unwrap();
            let sib = dir.path().join("sib_esc");
            fs::create_dir_all(sib.join("src")).unwrap();
            fs::write(
                sib.join("Cargo.toml"),
                "[package]\nname = \"sib_esc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nbad = { path = \"../../../../../../../../../../../../../../../../../../../../escape\" }\n",
            )
            .unwrap();
            fs::write(sib.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();

            let ws = dir.path().join("ws_sib_esc");
            fs::create_dir_all(ws.join("src")).unwrap();
            fs::write(
                ws.join("Cargo.toml"),
                "[package]\nname = \"ws_sib_esc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsib_esc = { path = \"../sib_esc\" }\n",
            )
            .unwrap();
            fs::write(ws.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
            let err = discover_workspace(&ws, &DiscoverOptions::default()).unwrap_err();
            assert!(matches!(err, ExecError::SiblingPathRejected { .. }));
        }

        // 5. Same-name siblings (path tie-break), deduplicated sibling, and transitive sibling pointing back into ws.
        {
            let dir = tempfile::tempdir().unwrap();
            let sib_z = dir.path().join("sib_z");
            let sib_a = dir.path().join("sib_a");
            fs::create_dir_all(sib_z.join("src")).unwrap();
            fs::write(
                sib_z.join("Cargo.toml"),
                "[package]\nname = \"same-name\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dev-dependencies]\nback = { path = \"../ws_dedup\" }\n",
            )
            .unwrap();
            fs::write(sib_z.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
            write_crate(&sib_a, "same-name", "2021");

            let ws = dir.path().join("ws_dedup");
            fs::create_dir_all(ws.join("crates/m1/src")).unwrap();
            fs::create_dir_all(ws.join("crates/m2/src")).unwrap();
            fs::write(
                ws.join("Cargo.toml"),
                "[workspace]\nmembers = [\"crates/m1\", \"crates/m2\"]\nresolver = \"2\"\n",
            )
            .unwrap();
            fs::write(
                ws.join("crates/m1/Cargo.toml"),
                "[package]\nname = \"m1\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndep_z = { package = \"same-name\", path = \"../../../sib_z\" }\ndep_a = { package = \"same-name\", path = \"../../../sib_a\" }\n",
            )
            .unwrap();
            fs::write(ws.join("crates/m1/src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
            fs::write(
                ws.join("crates/m2/Cargo.toml"),
                "[package]\nname = \"m2\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndep_a = { package = \"same-name\", path = \"../../../sib_a\" }\n",
            )
            .unwrap();
            fs::write(ws.join("crates/m2/src/lib.rs"), "pub fn v() -> i32 { 2 }\n").unwrap();

            let discovered = discover_workspace(&ws, &DiscoverOptions::default()).unwrap();
            assert_eq!(discovered.siblings.len(), 2);
            assert!(discovered.siblings[0].source_root.ends_with("sib_a"));
            assert!(discovered.siblings[1].source_root.ends_with("sib_z"));
        }

        // 6. Symlinked common ancestor rejected by validate_sibling_manifest (Unix).
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let dir = tempfile::tempdir().unwrap();
            let real_root = dir.path().join("real_root");
            fs::create_dir_all(real_root.join("ws")).unwrap();
            fs::create_dir_all(real_root.join("sib")).unwrap();
            let link_root = dir.path().join("link_root");
            symlink(&real_root, &link_root).unwrap();
            let err =
                validate_sibling_manifest(&link_root.join("ws"), &link_root.join("sib"), "../sib")
                    .unwrap_err();
            assert!(matches!(err, ExecError::SiblingPathRejected { .. }));
        }
    }

    #[test]
    fn active_workspace_features_covers_strong_weak_implicit_and_transitive_edges() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("feat_graph_ws");
        fs::create_dir_all(ws.join("crates/app/src/bin")).unwrap();
        fs::create_dir_all(ws.join("crates/dep_a/src/bin")).unwrap();
        fs::create_dir_all(ws.join("crates/dep_b/src/bin")).unwrap();

        fs::write(
            ws.join("Cargo.toml"),
            r#"[workspace]
members = ["crates/app", "crates/dep_a", "crates/dep_b"]
resolver = "2"
"#,
        )
        .unwrap();
        fs::write(
            ws.join("crates/dep_a/Cargo.toml"),
            r#"[package]
name = "dep_a"
version = "0.1.0"
edition = "2024"

[features]
default = ["a_def"]
a_def = []
from_dep = []

[[bin]]
name = "a_bin"
path = "src/bin/a_bin.rs"
required-features = ["a_def", "from_dep"]
"#,
        )
        .unwrap();
        fs::write(
            ws.join("crates/dep_a/src/lib.rs"),
            "pub fn a() -> i32 { 1 }\n",
        )
        .unwrap();
        fs::write(ws.join("crates/dep_a/src/bin/a_bin.rs"), "fn main() {}\n").unwrap();

        fs::write(
            ws.join("crates/dep_b/Cargo.toml"),
            r#"[package]
name = "dep_b"
version = "0.1.0"
edition = "2024"

[features]
default = []
strong_feat = []
weak_feat = []

[[bin]]
name = "b_strong"
path = "src/bin/b_strong.rs"
required-features = ["strong_feat"]

[[bin]]
name = "b_weak"
path = "src/bin/b_weak.rs"
required-features = ["weak_feat"]
"#,
        )
        .unwrap();
        fs::write(
            ws.join("crates/dep_b/src/lib.rs"),
            "pub fn b() -> i32 { 2 }\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/dep_b/src/bin/b_strong.rs"),
            "fn main() {}\n",
        )
        .unwrap();
        fs::write(ws.join("crates/dep_b/src/bin/b_weak.rs"), "fn main() {}\n").unwrap();

        fs::write(
            ws.join("crates/app/Cargo.toml"),
            r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"

[dependencies]
dep_a = { path = "../dep_a", features = ["from_dep"] }
dep_b = { path = "../dep_b", optional = true }
alias_b = { package = "dep_b", path = "../dep_b", default-features = false, optional = true }

[features]
default = []
via_strong = ["dep_b/strong_feat"]
via_weak = ["dep_b?/weak_feat"]
via_implicit = ["dep_b"]
via_alias = ["dep:alias_b", "alias_b/weak_feat"]
"#,
        )
        .unwrap();
        fs::write(
            ws.join("crates/app/src/lib.rs"),
            "pub fn app() -> i32 { 3 }\n",
        )
        .unwrap();

        // 1. Weak feature alone with --no-default-features: dep_a still gets default + from_dep via non-optional dep;
        //    dep_b remains inactive so b_weak is NOT enabled.
        let weak_only = discover_workspace(
            &ws,
            &DiscoverOptions {
                features: vec!["via_weak".to_owned()],
                no_default_features: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let dep_a_weak = weak_only
            .members
            .iter()
            .find(|m| m.name == "dep_a")
            .unwrap();
        assert!(dep_a_weak.targets.iter().any(|t| t.name == "a_bin"));
        let dep_b_weak = weak_only
            .members
            .iter()
            .find(|m| m.name == "dep_b")
            .unwrap();
        assert!(!dep_b_weak.targets.iter().any(|t| t.name == "b_weak"));
        assert!(!dep_b_weak.targets.iter().any(|t| t.name == "b_strong"));

        // 2. Strong dep feature + weak dep feature: activates dep_b, strong_feat, and weak_feat.
        let strong_and_weak = discover_workspace(
            &ws,
            &DiscoverOptions {
                features: vec!["via_strong".to_owned(), "via_weak".to_owned()],
                no_default_features: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let dep_b_sw = strong_and_weak
            .members
            .iter()
            .find(|m| m.name == "dep_b")
            .unwrap();
        assert!(dep_b_sw.targets.iter().any(|t| t.name == "b_strong"));
        assert!(dep_b_sw.targets.iter().any(|t| t.name == "b_weak"));

        // 3. Implicit optional dep feature + renamed optional dep (`default-features = false`) + CLI qualified forms.
        let implicit_and_cli = discover_workspace(
            &ws,
            &DiscoverOptions {
                features: vec![
                    "via_implicit".to_owned(),
                    "via_alias".to_owned(),
                    "alias_b/strong_feat".to_owned(),
                    "dep_b?/weak_feat".to_owned(),
                    "dep_b/strong_feat".to_owned(),
                ],
                no_default_features: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let dep_b_imp = implicit_and_cli
            .members
            .iter()
            .find(|m| m.name == "dep_b")
            .unwrap();
        assert!(dep_b_imp.targets.iter().any(|t| t.name == "b_strong"));
        assert!(dep_b_imp.targets.iter().any(|t| t.name == "b_weak"));

        // 4. `--all-features` activates optional dependencies and every member feature.
        let all_feats = discover_workspace(
            &ws,
            &DiscoverOptions {
                all_features: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let dep_b_all = all_feats
            .members
            .iter()
            .find(|m| m.name == "dep_b")
            .unwrap();
        assert!(dep_b_all.targets.iter().any(|t| t.name == "b_strong"));
        assert!(dep_b_all.targets.iter().any(|t| t.name == "b_weak"));
    }

    #[test]
    fn discover_workspace_locked_pkg_spec_and_inherited_sibling_paths() {
        // 1. Locked discovery requires Cargo.lock and enforces lockfile integrity without --no-deps.
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("locked_ws");
        write_crate(&ws, "locked-demo", "2021");

        // Missing Cargo.lock fails closed when locked == true.
        let missing_err = discover_workspace(
            &ws,
            &DiscoverOptions {
                locked: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap_err();
        assert!(matches!(missing_err, ExecError::WorkspaceDiscovery { .. }));

        // Valid up-to-date Cargo.lock succeeds when locked == true and populates version/cargo_pkg_spec().
        fs::write(
            ws.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"locked-demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let discovered = discover_workspace(
            &ws,
            &DiscoverOptions {
                locked: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        assert!(discovered.has_lockfile);
        assert_eq!(discovered.members[0].version, "0.1.0");
        assert_eq!(discovered.members[0].cargo_pkg_spec(), "locked-demo@0.1.0");

        // Stale Cargo.lock fails closed when locked == true.
        fs::write(
            ws.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"locked-demo\"\nversion = \"9.9.9\"\n",
        )
        .unwrap();
        let stale_err = discover_workspace(
            &ws,
            &DiscoverOptions {
                locked: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap_err();
        assert!(matches!(stale_err, ExecError::WorkspaceDiscovery { .. }));

        // 2. Nested standalone workspace depending on a parent-workspace sibling with inherited transitive dep.
        let repo = dir.path().join("monorepo");
        let nested_ws = repo.join("adapters");
        let shared = repo.join("crates/shared");
        let helper = repo.join("crates/helper");

        fs::create_dir_all(nested_ws.join("src")).unwrap();
        fs::create_dir_all(shared.join("src")).unwrap();
        fs::create_dir_all(helper.join("src")).unwrap();

        fs::write(
            repo.join("Cargo.toml"),
            r#"[workspace]
members = ["crates/shared", "crates/helper"]
exclude = ["adapters"]
resolver = "2"

[workspace.package]
version = "0.4.0"
edition = "2021"

[workspace.dependencies]
helper = { path = "crates/helper" }
"#,
        )
        .unwrap();
        fs::write(
            helper.join("Cargo.toml"),
            "[package]\nname = \"helper\"\nversion.workspace = true\nedition.workspace = true\n",
        )
        .unwrap();
        fs::write(helper.join("src/lib.rs"), "pub fn h() -> i32 { 2 }\n").unwrap();
        fs::write(
            shared.join("Cargo.toml"),
            "[package]\nname = \"shared\"\nversion.workspace = true\nedition.workspace = true\n\n[dependencies]\nhelper = { workspace = true }\n",
        )
        .unwrap();
        fs::write(
            shared.join("src/lib.rs"),
            "pub fn s() -> i32 { helper::h() + 1 }\n",
        )
        .unwrap();
        fs::write(
            nested_ws.join("Cargo.toml"),
            "[workspace]\n\n[package]\nname = \"adapter\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nshared = { path = \"../crates/shared\" }\n",
        )
        .unwrap();
        fs::write(
            nested_ws.join("src/lib.rs"),
            "pub fn a() -> i32 { shared::s() }\n",
        )
        .unwrap();

        let nested = discover_workspace(&nested_ws, &DiscoverOptions::default()).unwrap();
        let sib_names: Vec<&str> = nested.siblings.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(sib_names, vec!["helper", "shared"]);
        for sib in &nested.siblings {
            assert_eq!(sib.parent_workspace_root.as_deref(), Some(repo.as_path()));
        }
    }

    #[test]
    fn discovers_integration_test_targets_respecting_required_features() {
        assert!(!super::target_required_features_satisfied(
            &["extra_feat".to_owned()],
            None,
        ));
        assert!(super::target_required_features_satisfied(&[], None));

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("it_targets_ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join("tests")).unwrap();

        fs::write(
            ws.join("Cargo.toml"),
            r#"[package]
name = "it-demo"
version = "0.1.0"
edition = "2024"

[features]
default = ["default_feat"]
default_feat = []
extra_feat = []

[[test]]
name = "basic_it"
path = "tests/basic_it.rs"

[[test]]
name = "default_feat_it"
path = "tests/default_feat_it.rs"
required-features = ["default_feat"]

[[test]]
name = "extra_feat_it"
path = "tests/extra_feat_it.rs"
required-features = ["extra_feat"]
"#,
        )
        .unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
        fs::write(ws.join("tests/basic_it.rs"), "#[test] fn t() {}\n").unwrap();
        fs::write(ws.join("tests/default_feat_it.rs"), "#[test] fn t() {}\n").unwrap();
        fs::write(ws.join("tests/extra_feat_it.rs"), "#[test] fn t() {}\n").unwrap();

        // Default features: basic_it + default_feat_it active; extra_feat_it gated out.
        let default_ws = discover_workspace(&ws, &DiscoverOptions::default()).unwrap();
        assert_eq!(default_ws.members[0].excluded.test, 3);
        assert_eq!(
            default_ws.members[0].integration_test_targets,
            BTreeSet::from(["basic_it".to_owned(), "default_feat_it".to_owned()])
        );

        // --no-default-features: only unconditional basic_it active.
        let no_def_ws = discover_workspace(
            &ws,
            &DiscoverOptions {
                no_default_features: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        assert_eq!(no_def_ws.members[0].excluded.test, 3);
        assert_eq!(
            no_def_ws.members[0].integration_test_targets,
            BTreeSet::from(["basic_it".to_owned()])
        );

        // --no-default-features --features extra_feat: basic_it + extra_feat_it active.
        let extra_ws = discover_workspace(
            &ws,
            &DiscoverOptions {
                features: vec!["extra_feat".to_owned()],
                no_default_features: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            extra_ws.members[0].integration_test_targets,
            BTreeSet::from(["basic_it".to_owned(), "extra_feat_it".to_owned()])
        );

        // --all-features: all three integration-test targets active.
        let all_ws = discover_workspace(
            &ws,
            &DiscoverOptions {
                all_features: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            all_ws.members[0].integration_test_targets,
            BTreeSet::from([
                "basic_it".to_owned(),
                "default_feat_it".to_owned(),
                "extra_feat_it".to_owned(),
            ])
        );
    }

    #[test]
    fn manifest_path_discovers_nested_workspace_and_rejects_invalid_or_inner_member() {
        assert!(super::lexical_roots_equal(
            Path::new("/var/folders/x/nested"),
            Path::new("/private/var/folders/x/nested"),
        ));
        assert!(super::lexical_roots_equal(
            Path::new(r"\\?\C:\Work\nested"),
            Path::new(r"C:\Work\nested"),
        ));
        assert!(!super::lexical_roots_equal(
            Path::new("/work/enclosing/member"),
            Path::new("/work/enclosing"),
        ));

        let dir = tempfile::tempdir().unwrap();
        let enclosing = dir.path().join("enclosing");
        let nested = enclosing.join("nested");
        fs::create_dir_all(nested.join("src")).unwrap();
        fs::write(
            nested.join("Cargo.toml"),
            r#"[workspace]
members = ["."]

[package]
name = "nested-pkg"
version = "0.1.0"
edition = "2024"
"#,
        )
        .unwrap();
        fs::write(nested.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();

        // 1. Nested workspace discovery succeeds with manifest_path = "nested/Cargo.toml".
        let nested_rel = WorkspaceRelPath::try_from("nested/Cargo.toml").unwrap();
        let discovered = discover_workspace(
            &enclosing,
            &DiscoverOptions {
                manifest_path: Some(nested_rel.clone()),
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        assert_eq!(discovered.root, nested);
        assert_eq!(discovered.members.len(), 1);
        assert_eq!(discovered.members[0].name, "nested-pkg");

        // 2. Direct root manifest_path = "Cargo.toml" (parent() == None) succeeds.
        let root_rel = WorkspaceRelPath::try_from("Cargo.toml").unwrap();
        let direct = discover_workspace(
            &nested,
            &DiscoverOptions {
                manifest_path: Some(root_rel),
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        assert_eq!(direct.root, nested);

        // 3. Non-Cargo.toml manifest_path is rejected.
        let not_manifest = WorkspaceRelPath::try_from("nested/Other.toml").unwrap();
        let err = super::validate_manifest_path_no_follow(&enclosing, &not_manifest).unwrap_err();
        assert!(matches!(err, ExecError::WorkspaceDiscovery { .. }));

        // 4. Missing manifest_path is rejected.
        let missing_manifest = WorkspaceRelPath::try_from("missing/Cargo.toml").unwrap();
        let err = discover_workspace(
            &enclosing,
            &DiscoverOptions {
                manifest_path: Some(missing_manifest),
                ..DiscoverOptions::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::WorkspaceDiscovery { .. }));

        // 5. Inner member of a parent workspace is rejected fail-closed.
        let parent_ws = dir.path().join("parent_ws");
        let member_dir = parent_ws.join("crates/inner");
        fs::create_dir_all(member_dir.join("src")).unwrap();
        fs::write(
            parent_ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/inner\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            member_dir.join("Cargo.toml"),
            "[package]\nname = \"inner\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(member_dir.join("src/lib.rs"), "pub fn x() -> i32 { 2 }\n").unwrap();
        let inner_rel = WorkspaceRelPath::try_from("crates/inner/Cargo.toml").unwrap();
        let err = discover_workspace(
            &parent_ws,
            &DiscoverOptions {
                manifest_path: Some(inner_rel),
                ..DiscoverOptions::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, ExecError::WorkspaceDiscovery { ref detail } if detail.contains("inner member")),
            "expected inner member rejection, got {err:?}"
        );

        // 6. Symlinked manifest and symlinked directory are rejected without following.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let sym_manifest_dir = enclosing.join("sym_manifest");
            fs::create_dir_all(&sym_manifest_dir).unwrap();
            symlink(
                nested.join("Cargo.toml"),
                sym_manifest_dir.join("Cargo.toml"),
            )
            .unwrap();
            let sym_m_rel = WorkspaceRelPath::try_from("sym_manifest/Cargo.toml").unwrap();
            let err = super::validate_manifest_path_no_follow(&enclosing, &sym_m_rel).unwrap_err();
            assert!(matches!(err, ExecError::WorkspaceDiscovery { .. }));

            symlink(&nested, enclosing.join("sym_dir")).unwrap();
            let sym_d_rel = WorkspaceRelPath::try_from("sym_dir/Cargo.toml").unwrap();
            let err = super::validate_manifest_path_no_follow(&enclosing, &sym_d_rel).unwrap_err();
            assert!(matches!(err, ExecError::WorkspaceDiscovery { .. }));
        }
    }

    #[test]
    fn discover_workspace_exposes_active_features_and_respects_dep_syntax() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("app/src")).unwrap();
        fs::create_dir_all(root.join("core/src")).unwrap();
        fs::create_dir_all(root.join("implicit_opt/src")).unwrap();
        fs::create_dir_all(root.join("suppressed_opt/src")).unwrap();

        fs::write(
            root.join("Cargo.toml"),
            r#"[workspace]
members = ["app", "core", "implicit_opt", "suppressed_opt"]
resolver = "2"
"#,
        )
        .unwrap();

        fs::write(
            root.join("core/Cargo.toml"),
            r#"[package]
name = "core_lib"
version = "0.1.0"
edition = "2024"

[features]
default = ["base"]
base = []
extra = []
"#,
        )
        .unwrap();
        fs::write(root.join("core/src/lib.rs"), "pub fn c() -> i32 { 1 }\n").unwrap();

        fs::write(
            root.join("implicit_opt/Cargo.toml"),
            r#"[package]
name = "implicit_opt"
version = "0.1.0"
edition = "2024"
"#,
        )
        .unwrap();
        fs::write(
            root.join("implicit_opt/src/lib.rs"),
            "pub fn imp() -> i32 { 2 }\n",
        )
        .unwrap();

        fs::write(
            root.join("suppressed_opt/Cargo.toml"),
            r#"[package]
name = "suppressed_opt"
version = "0.1.0"
edition = "2024"
"#,
        )
        .unwrap();
        fs::write(
            root.join("suppressed_opt/src/lib.rs"),
            "pub fn sup() -> i32 { 3 }\n",
        )
        .unwrap();

        fs::write(
            root.join("app/Cargo.toml"),
            r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"

[features]
default = ["std_mode"]
std_mode = []
use_extra = ["core_lib/extra"]
use_suppressed = ["dep:suppressed_opt"]

[dependencies]
core_lib = { path = "../core" }
implicit_opt = { path = "../implicit_opt", optional = true }
suppressed_opt = { path = "../suppressed_opt", optional = true }
"#,
        )
        .unwrap();
        fs::write(root.join("app/src/lib.rs"), "pub fn a() -> i32 { 4 }\n").unwrap();

        // 1. Default features: app has default+std_mode, core_lib has default+base.
        let default_ws = discover_workspace(root, &DiscoverOptions::default()).unwrap();
        let default_map = default_ws.member_active_features();
        assert_eq!(
            default_map["app"],
            BTreeSet::from(["default".to_owned(), "std_mode".to_owned()])
        );
        assert_eq!(
            default_map["core_lib"],
            BTreeSet::from(["default".to_owned(), "base".to_owned()])
        );

        // 2. --no-default-features: app has empty set, core_lib still gets its default from dep edge.
        let no_def_ws = discover_workspace(
            root,
            &DiscoverOptions {
                no_default_features: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let no_def_map = no_def_ws.member_active_features();
        assert!(no_def_map["app"].is_empty());
        assert_eq!(
            no_def_map["core_lib"],
            BTreeSet::from(["default".to_owned(), "base".to_owned()])
        );

        // 3. Transitive feature + implicit optional dep + RFC 3143 dep: suppression.
        let feats_ws = discover_workspace(
            root,
            &DiscoverOptions {
                no_default_features: true,
                features: vec![
                    "use_extra".to_owned(),
                    "implicit_opt".to_owned(),
                    "use_suppressed".to_owned(),
                ],
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let feats_map = feats_ws.member_active_features();
        assert!(feats_map["app"].contains("use_extra"));
        assert!(feats_map["app"].contains("implicit_opt"));
        assert!(feats_map["app"].contains("use_suppressed"));
        assert!(
            !feats_map["app"].contains("suppressed_opt"),
            "RFC 3143 dep:suppressed_opt must NOT synthesize implicit feature 'suppressed_opt'"
        );
        assert!(feats_map["core_lib"].contains("extra"));

        // 4. --all-features: enables all declared + implicit features, still NOT dep:-suppressed name.
        let all_ws = discover_workspace(
            root,
            &DiscoverOptions {
                all_features: true,
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let all_map = all_ws.member_active_features();
        assert!(all_map["app"].contains("default"));
        assert!(all_map["app"].contains("std_mode"));
        assert!(all_map["app"].contains("use_extra"));
        assert!(all_map["app"].contains("implicit_opt"));
        assert!(all_map["app"].contains("use_suppressed"));
        assert!(!all_map["app"].contains("suppressed_opt"));
        assert!(all_map["core_lib"].contains("extra"));
    }

    #[test]
    fn nested_manifest_dir_validation_and_enclosing_ceiling() {
        let base = tempfile::tempdir().unwrap();
        let ceiling = base.path().join("repo");
        let nested = ceiling.join("apps/demo");
        fs::create_dir_all(nested.join("src")).unwrap();
        fs::write(
            nested.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(nested.join("src/lib.rs"), "pub fn f(x: i32) -> i32 { x }\n").unwrap();
        fs::write(
            ceiling.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"stable\"\n",
        )
        .unwrap();

        let nested_rel = WorkspaceRelPath::try_from("apps/demo/Cargo.toml").unwrap();
        let ws = discover_workspace(
            &ceiling,
            &DiscoverOptions {
                manifest_path: Some(nested_rel.clone()),
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        assert_eq!(ws.root, nested);
        assert_eq!(ws.enclosing_ceiling.as_deref(), Some(ceiling.as_path()));

        // Root manifest yields enclosing_ceiling = None.
        let root_ws = discover_workspace(
            &nested,
            &DiscoverOptions {
                manifest_path: Some(WorkspaceRelPath::try_from("Cargo.toml").unwrap()),
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        assert_eq!(root_ws.enclosing_ceiling, None);

        // Reserved segment fails closed pre-metadata.
        fs::create_dir_all(ceiling.join("target")).unwrap();
        fs::write(ceiling.join("target/Cargo.toml"), "").unwrap();
        assert!(matches!(
            super::validate_manifest_path_no_follow(
                &ceiling,
                &WorkspaceRelPath::try_from("target/Cargo.toml").unwrap()
            ),
            Err(ExecError::WorkspaceDiscovery { .. })
        ));

        // Symlinked enclosing rust-toolchain.toml fails closed pre-metadata.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            fs::remove_file(ceiling.join("rust-toolchain.toml")).unwrap();
            let outside = base.path().join("outside_tc.toml");
            fs::write(&outside, "[toolchain]\nchannel = \"stable\"\n").unwrap();
            symlink(&outside, ceiling.join("rust-toolchain.toml")).unwrap();
            assert!(matches!(
                super::validate_manifest_path_no_follow(&ceiling, &nested_rel),
                Err(ExecError::ScratchMirror { .. })
            ));
        }
    }

    #[test]
    fn v5_diff_surgical_reverse_dependents_graph_and_discovery() {
        let mk_member = |name: &str, manifest: &str, deps: &[&str]| super::WorkspaceMember {
            name: name.to_owned(),
            version: "0.1.0".to_owned(),
            manifest_rel: WorkspaceRelPath::try_from(manifest).unwrap(),
            targets: vec![],
            extra_target_paths: Vec::new(),
            excluded: super::ExcludedTargets::default(),
            harness_false_targets: BTreeSet::new(),
            integration_test_targets: BTreeSet::new(),
            active_features: BTreeSet::new(),
            workspace_dependencies: deps.iter().map(|s| (*s).to_owned()).collect(),
        };

        // Diamond + leaf + cycle + self-edge + unknown dep.
        let ws = super::TargetWorkspace {
            root: PathBuf::from("/ws"),
            enclosing_ceiling: None,
            has_lockfile: false,
            members: vec![
                mk_member("core", "crates/core/Cargo.toml", &["core", "ghost"]),
                mk_member("mid_a", "crates/mid_a/Cargo.toml", &["core"]),
                mk_member("mid_b", "crates/mid_b/Cargo.toml", &["core"]),
                mk_member("top", "crates/top/Cargo.toml", &["mid_a", "mid_b"]),
                mk_member("leaf", "crates/leaf/Cargo.toml", &[]),
                mk_member("cyc_a", "crates/cyc_a/Cargo.toml", &["cyc_b"]),
                mk_member("cyc_b", "crates/cyc_b/Cargo.toml", &["cyc_a"]),
            ],
            siblings: vec![],
        };

        let empty: BTreeSet<String> = BTreeSet::new();
        assert!(ws.reverse_workspace_dependents(&empty).is_empty());

        let unknown: BTreeSet<String> = ["missing".to_owned()].into_iter().collect();
        assert!(ws.reverse_workspace_dependents(&unknown).is_empty());

        let leaf_seed: BTreeSet<String> = ["leaf".to_owned()].into_iter().collect();
        assert_eq!(ws.reverse_workspace_dependents(&leaf_seed), leaf_seed);

        let core_seed: BTreeSet<String> = ["core".to_owned()].into_iter().collect();
        let core_rev = ws.reverse_workspace_dependents(&core_seed);
        let expected_core: BTreeSet<String> = ["core", "mid_a", "mid_b", "top"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(core_rev, expected_core);

        let cyc_seed: BTreeSet<String> = ["cyc_a".to_owned()].into_iter().collect();
        let expected_cyc: BTreeSet<String> =
            ["cyc_a", "cyc_b"].into_iter().map(str::to_owned).collect();
        assert_eq!(ws.reverse_workspace_dependents(&cyc_seed), expected_cyc);

        let multi_seed: BTreeSet<String> = ["leaf", "mid_a", "ghost"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let expected_multi: BTreeSet<String> = ["leaf", "mid_a", "top"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(ws.reverse_workspace_dependents(&multi_seed), expected_multi);

        // Discovery populates normal, dev, and build intra-workspace deps while ignoring siblings & self.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let ws_root = root.join("ws");
        let sib_root = root.join("sib");
        fs::create_dir_all(ws_root.join("crates/core/src")).unwrap();
        fs::create_dir_all(ws_root.join("crates/app/src")).unwrap();
        fs::create_dir_all(ws_root.join("crates/tester/src")).unwrap();
        fs::create_dir_all(sib_root.join("src")).unwrap();
        fs::write(
            sib_root.join("Cargo.toml"),
            "[package]\nname = \"sib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(sib_root.join("src/lib.rs"), "pub fn s() -> i32 { 1 }\n").unwrap();
        fs::write(
            ws_root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/core\", \"crates/app\", \"crates/tester\"]\nresolver = \"2\"\n\n[package]\nname = \"root_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ncore = { path = \"crates/core\" }\n",
        )
        .unwrap();
        fs::create_dir_all(ws_root.join("src")).unwrap();
        fs::write(
            ws_root.join("src/lib.rs"),
            "pub fn r() -> i32 { core::c() }\n",
        )
        .unwrap();
        fs::write(
            ws_root.join("crates/core/Cargo.toml"),
            "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nsib = { path = \"../../../sib\" }\n",
        )
        .unwrap();
        fs::write(
            ws_root.join("crates/core/src/lib.rs"),
            "pub fn c() -> i32 { sib::s() }\n",
        )
        .unwrap();
        fs::write(
            ws_root.join("crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nroot_pkg = { path = \"../..\" }\ncore = { path = \"../core\" }\n",
        )
        .unwrap();
        fs::write(
            ws_root.join("crates/app/src/lib.rs"),
            "pub fn a() -> i32 { root_pkg::r() + core::c() }\n",
        )
        .unwrap();
        fs::write(
            ws_root.join("crates/tester/Cargo.toml"),
            "[package]\nname = \"tester\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dev-dependencies]\napp = { path = \"../app\" }\n",
        )
        .unwrap();
        fs::write(
            ws_root.join("crates/tester/src/lib.rs"),
            "pub fn t() -> i32 { 0 }\n",
        )
        .unwrap();

        let discovered = discover_workspace(&ws_root, &DiscoverOptions::default()).unwrap();
        let deps_of = |name: &str| {
            discovered
                .members
                .iter()
                .find(|m| m.name == name)
                .unwrap()
                .workspace_dependencies
                .clone()
        };
        assert!(deps_of("core").is_empty());
        assert_eq!(
            deps_of("root_pkg"),
            ["core".to_owned()].into_iter().collect()
        );
        assert_eq!(
            deps_of("app"),
            ["core".to_owned(), "root_pkg".to_owned()]
                .into_iter()
                .collect()
        );
        assert_eq!(deps_of("tester"), ["app".to_owned()].into_iter().collect());
        let rev_root =
            discovered.reverse_workspace_dependents(&["root_pkg".to_owned()].into_iter().collect());
        assert_eq!(
            rev_root,
            ["app", "root_pkg", "tester"]
                .into_iter()
                .map(str::to_owned)
                .collect()
        );
        let rev_core =
            discovered.reverse_workspace_dependents(&["core".to_owned()].into_iter().collect());
        assert_eq!(
            rev_core,
            ["app", "core", "root_pkg", "tester"]
                .into_iter()
                .map(str::to_owned)
                .collect()
        );
    }

    #[test]
    fn v5_diff_surgical_workspace_dep_dir_key_edges() {
        let root = Path::new("/ws");
        assert_eq!(
            super::workspace_dep_dir_key(root, Path::new("/ws")),
            Some(String::new())
        );
        assert_eq!(
            super::workspace_dep_dir_key(root, Path::new("/ws/crates/a")),
            Some("crates/a".to_owned())
        );
        assert_eq!(
            super::workspace_dep_dir_key(root, Path::new("/other")),
            None
        );
        assert_eq!(
            super::workspace_dep_dir_key(root, Path::new("/ws/../sib")),
            None
        );
    }
}
