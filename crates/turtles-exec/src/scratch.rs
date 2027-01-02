//! Symlink-safe ephemeral scratch mirroring of a target workspace and its
//! declared `../sibling` path dependencies.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Meter};
use tempfile::{Builder, TempDir};
use tracing::{info_span, warn};
use turtles_model::{
    DEFAULT_MAX_DIAGNOSTIC_BYTES, MAX_CONFIG_BYTES, MAX_REACH_FILE_BYTES,
    MAX_WORKSPACE_MUTANT_SITES, PathContainmentError, WorkspaceRelPath, create_confined_dir_all,
    is_symlink_or_reparse, open_confined_readonly, open_confined_truncate_writable,
    open_confined_truncate_writable_with_mode, read_bounded_utf8, sanitize_diagnostic_with_paths,
    scrub_host_path, validate_confined_dir_root,
};

use crate::mirror_filter::{EntryAction, MirrorFilterError, WorkspaceMirrorFilter};
use crate::sibling_assets::{
    ENCLOSING_SCRATCH_SUBDIR, MirroredSiblingAssetPlan, SiblingAssetCaps,
    clear_readonly_for_teardown, copy_mirrored_sibling_assets,
};
use crate::workspace::{lexical_is_under, lexical_relative, lexical_resolve};
use crate::{ExecError, TargetWorkspace, os_type_label};

pub const DEFAULT_MAX_DIR_DEPTH: usize = 128;
pub const RUNTIME_CRATE_NAME: &str = "__turtles_runtime";

const RUNTIME_CARGO_TOML_TEMPLATE: &str = include_str!("../runtime_template/Cargo.toml.tmpl");
const RUNTIME_LIB_RS_TEMPLATE: &str = include_str!("../runtime_template/src/lib.rs");
const RUNTIME_CONFIG_RS_TEMPLATE: &str = include_str!("../runtime_template/src/config.rs");

#[derive(Debug, Clone)]
pub struct ScratchOptions {
    /// Parent directory for the ephemeral `turtles-scratch-*` dir; defaults to
    /// the ambient temporary directory.
    pub parent_dir: Option<PathBuf>,
    /// Maximum directory depth mirrored from any source root.
    pub max_dir_depth: usize,
    /// Optional pre-validated plan for read-only extra sibling assets mirrored
    /// beneath `<scratch>/enclosing/`.
    pub sibling_assets: Option<MirroredSiblingAssetPlan>,
    /// Pre-copy and runtime caps enforced when mirroring extra sibling assets.
    pub sibling_asset_caps: SiblingAssetCaps,
    /// Additional workspace-relative directory prefixes excluded from mirroring
    /// alongside `DEFAULT_CACHE_DIR` (e.g., a custom `--cache-dir`).
    pub excluded_workspace_dirs: Vec<String>,
}

impl Default for ScratchOptions {
    fn default() -> Self {
        Self {
            parent_dir: None,
            max_dir_depth: DEFAULT_MAX_DIR_DEPTH,
            sibling_assets: None,
            sibling_asset_caps: SiblingAssetCaps::default(),
            excluded_workspace_dirs: Vec::new(),
        }
    }
}

/// Caller-injected scratch instruments; zero SDK initialization happens here.
#[derive(Debug)]
pub struct ScratchMetrics {
    confinement_rejected_total: Counter<u64>,
    disk_ratio: Gauge<f64>,
}

impl ScratchMetrics {
    pub fn new(meter: &Meter) -> Self {
        let confinement_rejected_total = meter
            .u64_counter("exec.scratch.confinement_rejected_total")
            .with_description("Total scratch entries rejected for symlink or reparse confinement")
            .build();
        let disk_ratio = meter
            .f64_gauge("turtles.scratch.disk_ratio")
            .with_description("Ratio of mirrored scratch bytes to source bytes")
            .build();
        Self {
            confinement_rejected_total,
            disk_ratio,
        }
    }

    pub(crate) fn note_confinement_rejected(&self) {
        self.confinement_rejected_total
            .add(1, &[KeyValue::new("os.type", os_type_label())]);
    }

    pub fn record_disk_ratio(&self, ratio: f64) {
        self.disk_ratio
            .record(ratio, &[KeyValue::new("os.type", os_type_label())]);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScratchStats {
    pub files_copied: u64,
    pub dirs_created: u64,
    pub source_bytes: u64,
    pub scratch_bytes: u64,
    pub excluded_dirs: u64,
    pub mirrored_sibling_assets_files: u64,
    pub stat_index_hits: u64,
    pub stat_index_misses: u64,
}

impl ScratchStats {
    pub fn disk_ratio(&self) -> f64 {
        if self.source_bytes == 0 {
            return 1.0;
        }
        self.scratch_bytes as f64 / self.source_bytes as f64
    }
}

/// Metadata describing a runtime crate materialized into a scratch workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectedRuntime {
    pub crate_dir: PathBuf,
    pub max_mutant_id: u32,
    pub bitset_words: usize,
    pub updated_manifests: Vec<WorkspaceRelPath>,
    pub workspace_exclude_updated: bool,
}

#[derive(Debug)]
pub(crate) enum ScratchBacking {
    Ephemeral(TempDir),
    Reusable(crate::scratch_reuse::ReusableScratchGuard),
}

/// RAII scratch mirror: ephemeral instances remove the whole `turtles-scratch-*` tree on drop,
/// while locked reusable instances release their exclusive slot lock cleanly on drop.
#[derive(Debug)]
pub struct ScratchWorkspace {
    backing: ScratchBacking,
    workspace_rel_in_scratch: WorkspaceRelPath,
    sibling_rel_paths: BTreeMap<String, WorkspaceRelPath>,
    stats: ScratchStats,
}

impl Drop for ScratchWorkspace {
    fn drop(&mut self) {
        if let ScratchBacking::Ephemeral(temp) = &self.backing {
            let enclosing_dir = temp.path().join(ENCLOSING_SCRATCH_SUBDIR);
            let _ = clear_readonly_for_teardown(&enclosing_dir, temp.path(), None);
        }
    }
}

impl ScratchWorkspace {
    pub(crate) fn from_reusable(
        guard: crate::scratch_reuse::ReusableScratchGuard,
        workspace_rel_in_scratch: WorkspaceRelPath,
        sibling_rel_paths: BTreeMap<String, WorkspaceRelPath>,
        stats: ScratchStats,
    ) -> Self {
        Self {
            backing: ScratchBacking::Reusable(guard),
            workspace_rel_in_scratch,
            sibling_rel_paths,
            stats,
        }
    }

    pub fn scratch_root(&self) -> &Path {
        match &self.backing {
            ScratchBacking::Ephemeral(temp) => temp.path(),
            ScratchBacking::Reusable(guard) => guard.scratch_root(),
        }
    }

    pub fn is_reused(&self) -> bool {
        match &self.backing {
            ScratchBacking::Ephemeral(_) => false,
            ScratchBacking::Reusable(guard) => guard.is_reused(),
        }
    }

    /// Atomically transitions a locked reusable scratch slot from `"preparing"` to `"ready"`
    /// after build convergence; no-op for ephemeral scratch workspaces.
    pub fn mark_ready(&mut self) -> Result<(), ExecError> {
        match &mut self.backing {
            ScratchBacking::Ephemeral(_) => Ok(()),
            ScratchBacking::Reusable(guard) => guard.mark_ready(),
        }
    }

    /// Atomically transitions a locked reusable scratch slot from `"preparing"` to `"ready"`
    /// stamped with an optional warm scope key; no-op for ephemeral scratch workspaces.
    pub fn mark_ready_with_scope_key(
        &mut self,
        scope_key: Option<turtles_model::CacheKey>,
    ) -> Result<(), ExecError> {
        match &mut self.backing {
            ScratchBacking::Ephemeral(_) => Ok(()),
            ScratchBacking::Reusable(guard) => guard.mark_ready_with_scope_key(scope_key),
        }
    }

    /// Returns `(pool_dir, workspace_key, scratch_subdir, workspace_rel_in_scratch)` when
    /// backed by a reusable scratch pool slot, or `None` for ephemeral scratch.
    pub fn reusable_slot_identity(
        &self,
    ) -> Option<(
        &Path,
        &turtles_model::CacheKey,
        &WorkspaceRelPath,
        &WorkspaceRelPath,
    )> {
        match &self.backing {
            ScratchBacking::Ephemeral(_) => None,
            ScratchBacking::Reusable(guard) => {
                let (pool_dir, workspace_key, scratch_subdir) = guard.slot_identity();
                Some((
                    pool_dir,
                    workspace_key,
                    scratch_subdir,
                    &self.workspace_rel_in_scratch,
                ))
            }
        }
    }

    pub fn workspace_root(&self) -> PathBuf {
        self.workspace_rel_in_scratch
            .to_confined_path(self.scratch_root())
    }

    pub(crate) fn workspace_rel_in_scratch(&self) -> &WorkspaceRelPath {
        &self.workspace_rel_in_scratch
    }

    /// Dedicated `CARGO_TARGET_DIR` for builds inside the scratch mirror.
    pub fn cargo_target_dir(&self) -> PathBuf {
        self.scratch_root().join("target")
    }

    pub fn sibling_root(&self, slug: &str) -> PathBuf {
        match self.sibling_rel_paths.get(slug) {
            Some(rel) => rel.to_confined_path(self.scratch_root()),
            None => self.scratch_root().join("siblings").join(slug),
        }
    }

    pub fn runtime_crate_root(&self) -> PathBuf {
        self.scratch_root().join(RUNTIME_CRATE_NAME)
    }

    pub fn worker_tmp_root(&self) -> PathBuf {
        self.scratch_root()
            .join(crate::worker_tmp::WORKER_TMP_DIR_REL)
    }

    pub fn stats(&self) -> &ScratchStats {
        &self.stats
    }

    /// Recursively measures total regular-file bytes across the entire confined scratch tree
    /// without following symlinks or reparse points.
    pub fn measure_tree_bytes(&self) -> Result<u64, ExecError> {
        measure_confined_tree_bytes(self.scratch_root(), DEFAULT_MAX_DIR_DEPTH)
    }

    /// Recursively measures total regular-file bytes inside `<scratch>/target` without
    /// following symlinks or reparse points.
    pub fn measure_target_bytes(&self) -> Result<u64, ExecError> {
        measure_confined_tree_bytes(&self.cargo_target_dir(), DEFAULT_MAX_DIR_DEPTH)
    }

    /// Materializes `<scratch_root>/__turtles_runtime/` from the compile-time
    /// bundled template with `config.rs` sized for `max_mutant_id`, updates
    /// `[workspace].exclude` if present, and wires local path dependencies into
    /// each mutated scratch member manifest via confined no-follow writes.
    pub fn inject_runtime(
        &self,
        workspace: &TargetWorkspace,
        max_mutant_id: u32,
    ) -> Result<InjectedRuntime, ExecError> {
        self.inject_runtime_for_packages(workspace, None, max_mutant_id)
    }

    /// Materializes `<scratch_root>/__turtles_runtime/` and wires local path
    /// dependencies strictly into workspace members matching `packages` (or all
    /// members with production targets when `packages` is `None`), leaving
    /// untargeted member manifests untouched in scratch.
    pub fn inject_runtime_for_packages(
        &self,
        workspace: &TargetWorkspace,
        packages: Option<&BTreeSet<String>>,
        max_mutant_id: u32,
    ) -> Result<InjectedRuntime, ExecError> {
        let _span = info_span!("exec.inject_runtime", "os.type" = os_type_label()).entered();

        if max_mutant_id > MAX_WORKSPACE_MUTANT_SITES {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "max_mutant_id {max_mutant_id} exceeds MAX_WORKSPACE_MUTANT_SITES ({MAX_WORKSPACE_MUTANT_SITES})"
                ),
            });
        }

        let bitset_words = (max_mutant_id as usize / 64) + 1;
        let scratch_root = self.scratch_root();
        let workspace_dir = self.workspace_root();
        let runtime_crate_dir = self.runtime_crate_root();

        let runtime_src_rel =
            WorkspaceRelPath::try_from(format!("{RUNTIME_CRATE_NAME}/src")).map_err(containment)?;
        create_confined_dir_all(scratch_root, &runtime_src_rel).map_err(containment)?;

        let config_src = render_runtime_config(max_mutant_id);
        for (rel_str, content) in [
            (
                format!("{RUNTIME_CRATE_NAME}/Cargo.toml"),
                RUNTIME_CARGO_TOML_TEMPLATE,
            ),
            (
                format!("{RUNTIME_CRATE_NAME}/src/lib.rs"),
                RUNTIME_LIB_RS_TEMPLATE,
            ),
            (
                format!("{RUNTIME_CRATE_NAME}/src/config.rs"),
                config_src.as_str(),
            ),
        ] {
            let rel = WorkspaceRelPath::try_from(rel_str.as_str()).map_err(containment)?;
            let mut out =
                open_confined_truncate_writable(scratch_root, &rel).map_err(containment)?;
            if let Err(err) = out.write_all(content.as_bytes()) {
                return Err(scratch_io(rel.as_str(), &err));
            }
        }

        let mutated_members: Vec<&crate::WorkspaceMember> = workspace
            .members
            .iter()
            .filter(|m| {
                !m.targets.is_empty()
                    && packages.is_none_or(|allowed| allowed.contains(m.name.as_str()))
            })
            .collect();
        let root_is_mutated_member = mutated_members
            .iter()
            .any(|m| m.manifest_rel.as_str() == "Cargo.toml");

        let mut updated_manifests = Vec::new();
        let mut workspace_exclude_updated = false;

        // Update root `<workspace_rel_in_scratch>/Cargo.toml` once (handling both
        // `[workspace].exclude` and root-package `[dependencies]` in a single consistent write).
        let root_scratch_rel = WorkspaceRelPath::try_from(format!(
            "{}/Cargo.toml",
            self.workspace_rel_in_scratch.as_str()
        ))
        .map_err(containment)?;
        let mut root_doc = read_scratch_manifest_toml(scratch_root, &root_scratch_rel)?;
        let mut root_changed = false;

        if let Some(root_table) = root_doc.as_table_mut()
            && let Some(ws_val) = root_table.get_mut("workspace")
        {
            let Some(ws_table) = ws_val.as_table_mut() else {
                return Err(scratch_mirror(
                    "scratch root [workspace] entry is not a TOML table",
                ));
            };
            let Some(exclude_rel) = lexical_relative(&workspace_dir, &runtime_crate_dir) else {
                return Err(scratch_mirror(
                    "scratch runtime crate shares no common root with workspace",
                ));
            };
            if !ws_table.contains_key("exclude") {
                ws_table.insert("exclude".to_owned(), toml::Value::Array(Vec::new()));
            }
            let Some(exclude_arr) = ws_table
                .get_mut("exclude")
                .and_then(toml::Value::as_array_mut)
            else {
                return Err(scratch_mirror(
                    "scratch root [workspace].exclude is not a TOML array",
                ));
            };
            let already_excluded = exclude_arr
                .iter()
                .any(|entry| entry.as_str() == Some(exclude_rel.as_str()));
            if !already_excluded {
                exclude_arr.push(toml::Value::String(exclude_rel));
                root_changed = true;
            }
            workspace_exclude_updated = true;
        }

        if root_is_mutated_member {
            let Some(rel_to_runtime) = lexical_relative(&workspace_dir, &runtime_crate_dir) else {
                return Err(scratch_mirror(
                    "scratch runtime crate shares no common root with workspace",
                ));
            };
            if insert_runtime_dependency(&mut root_doc, &rel_to_runtime)? {
                root_changed = true;
            }
            updated_manifests.push(WorkspaceRelPath::try_from("Cargo.toml").map_err(containment)?);
        }

        if root_changed {
            write_scratch_manifest_toml(scratch_root, &root_scratch_rel, &root_doc)?;
        }

        for member in mutated_members {
            if member.manifest_rel.as_str() == "Cargo.toml" {
                continue;
            }
            let member_scratch_rel = WorkspaceRelPath::try_from(format!(
                "{}/{}",
                self.workspace_rel_in_scratch.as_str(),
                member.manifest_rel.as_str()
            ))
            .map_err(containment)?;
            let member_dir = match member.manifest_rel.parent() {
                Some(parent) => parent.to_confined_path(&workspace_dir),
                None => workspace_dir.clone(),
            };
            let Some(rel_to_runtime) = lexical_relative(&member_dir, &runtime_crate_dir) else {
                return Err(scratch_mirror(
                    "scratch runtime crate shares no common root with member",
                ));
            };
            let mut doc = read_scratch_manifest_toml(scratch_root, &member_scratch_rel)?;
            if insert_runtime_dependency(&mut doc, &rel_to_runtime)? {
                write_scratch_manifest_toml(scratch_root, &member_scratch_rel, &doc)?;
            }
            updated_manifests.push(member.manifest_rel.clone());
        }

        Ok(InjectedRuntime {
            crate_dir: runtime_crate_dir,
            max_mutant_id,
            bitset_words,
            updated_manifests,
            workspace_exclude_updated,
        })
    }

    /// Deterministically patches `<scratch>/workspace/Cargo.lock` so offline
    /// `cargo test --no-run --locked` accepts the scratch-injected
    /// `__turtles_runtime` crate while still failing closed on any stale or
    /// missing real dependency. Idempotent across reusable scratch slots.
    pub fn patch_lockfile_for_runtime(
        &self,
        workspace: &TargetWorkspace,
        injected: &InjectedRuntime,
    ) -> Result<(), ExecError> {
        let updated_set: HashSet<&WorkspaceRelPath> = injected.updated_manifests.iter().collect();
        let mutated_keys: BTreeSet<(&str, &str)> = workspace
            .members
            .iter()
            .filter(|m| updated_set.contains(&m.manifest_rel))
            .map(|m| (m.name.as_str(), m.version.as_str()))
            .collect();
        if mutated_keys.is_empty() {
            return Ok(());
        }

        let scratch_root = self.scratch_root();
        let lock_rel = WorkspaceRelPath::try_from(format!(
            "{}/Cargo.lock",
            self.workspace_rel_in_scratch.as_str()
        ))
        .map_err(containment)?;
        let mut file = open_confined_readonly(scratch_root, &lock_rel).map_err(containment)?;
        let text = match read_bounded_utf8(&mut file, MAX_REACH_FILE_BYTES) {
            Ok(text) => text,
            Err(err) => return Err(map_manifest_bounded_err(&lock_rel, err)),
        };
        drop(file);

        let mut doc: toml::Value = toml::from_str(&text)
            .map_err(|err| scratch_mirror(format!("scratch Cargo.lock parse failed: {err}")))?;
        let Some(packages) = doc
            .as_table_mut()
            .and_then(|table| table.get_mut("package"))
            .and_then(toml::Value::as_array_mut)
        else {
            return Err(scratch_mirror(
                "scratch Cargo.lock lacks [[package]] entries",
            ));
        };

        let mut runtime_pkg_present = false;
        let mut changed = false;
        let rt_prefix = format!("{RUNTIME_CRATE_NAME} ");

        for entry in packages.iter_mut() {
            let Some(table) = entry.as_table_mut() else {
                continue;
            };
            let is_local = !table.contains_key("source");
            let name = table
                .get("name")
                .and_then(toml::Value::as_str)
                .map(str::to_owned);
            let version = table
                .get("version")
                .and_then(toml::Value::as_str)
                .map(str::to_owned);
            let (Some(name), Some(version)) = (name, version) else {
                continue;
            };
            if is_local && name == RUNTIME_CRATE_NAME {
                runtime_pkg_present = true;
                continue;
            }
            if is_local && mutated_keys.contains(&(name.as_str(), version.as_str())) {
                if !table.contains_key("dependencies") {
                    table.insert("dependencies".to_owned(), toml::Value::Array(Vec::new()));
                }
                let Some(deps) = table
                    .get_mut("dependencies")
                    .and_then(toml::Value::as_array_mut)
                else {
                    return Err(scratch_mirror(
                        "scratch Cargo.lock package dependencies field is not a TOML array",
                    ));
                };
                let already_present = deps.iter().any(|dep| {
                    dep.as_str()
                        .is_some_and(|s| s == RUNTIME_CRATE_NAME || s.starts_with(&rt_prefix))
                });
                if !already_present {
                    deps.push(toml::Value::String(RUNTIME_CRATE_NAME.to_owned()));
                    deps.sort_by(|a, b| a.as_str().unwrap_or("").cmp(b.as_str().unwrap_or("")));
                    changed = true;
                }
            }
        }

        if !runtime_pkg_present {
            let mut rt_pkg = toml::map::Map::new();
            rt_pkg.insert(
                "name".to_owned(),
                toml::Value::String(RUNTIME_CRATE_NAME.to_owned()),
            );
            rt_pkg.insert(
                "version".to_owned(),
                toml::Value::String("0.1.0".to_owned()),
            );
            packages.push(toml::Value::Table(rt_pkg));
            changed = true;
        }

        if changed {
            write_scratch_manifest_toml(scratch_root, &lock_rel, &doc)?;
        }
        Ok(())
    }
}

pub(crate) fn measure_confined_tree_bytes(root: &Path, max_depth: usize) -> Result<u64, ExecError> {
    let root_meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(err) => return Err(scratch_io(".", &err)),
    };
    if is_symlink_or_reparse(&root_meta) || !root_meta.file_type().is_dir() {
        return Err(scratch_mirror(
            "measured scratch root must be a confined directory",
        ));
    }

    let mut total: u64 = 0;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => return Err(scratch_io(scrub_host_path(&dir, root), &err)),
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => return Err(scratch_io(scrub_host_path(&dir, root), &err)),
            };
            let full = entry.path();
            let meta = match fs::symlink_metadata(&full) {
                Ok(meta) => meta,
                Err(err) => return Err(scratch_io(scrub_host_path(&full, root), &err)),
            };
            if is_symlink_or_reparse(&meta) {
                return Err(scratch_mirror(format!(
                    "symlink or reparse point rejected at '{}'",
                    scrub_host_path(&full, root)
                )));
            }
            if meta.file_type().is_dir() {
                if depth >= max_depth {
                    return Err(scratch_mirror(format!(
                        "measured scratch directory depth exceeded {max_depth}"
                    )));
                }
                stack.push((full, depth + 1));
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

fn render_runtime_config(max_mutant_id: u32) -> String {
    if max_mutant_id == MAX_WORKSPACE_MUTANT_SITES {
        return RUNTIME_CONFIG_RS_TEMPLATE.to_owned();
    }
    format!(
        "pub(crate) const MAX_MUTANT_ID: u32 = {max_mutant_id};\npub(crate) const WORDS: usize = (MAX_MUTANT_ID as usize / 64) + 1;\n"
    )
}

pub(crate) fn scratch_io(path: impl Into<String>, err: &io::Error) -> ExecError {
    ExecError::ScratchIo {
        path: path.into(),
        kind: err.kind(),
    }
}

pub(crate) fn scratch_mirror(detail: impl Into<String>) -> ExecError {
    ExecError::ScratchMirror {
        detail: detail.into(),
    }
}

fn map_manifest_bounded_err(
    rel: &WorkspaceRelPath,
    err: turtles_model::ReadBoundedError,
) -> ExecError {
    ExecError::ScratchIo {
        path: rel.as_str().to_owned(),
        kind: match err {
            turtles_model::ReadBoundedError::LimitExceeded { .. } => io::ErrorKind::FileTooLarge,
            turtles_model::ReadBoundedError::InvalidUtf8 => io::ErrorKind::InvalidData,
            turtles_model::ReadBoundedError::Io { kind } => kind,
        },
    }
}

fn read_scratch_manifest_toml(
    scratch_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<toml::Value, ExecError> {
    let mut file = open_confined_readonly(scratch_root, rel).map_err(containment)?;
    let text = match read_bounded_utf8(&mut file, MAX_CONFIG_BYTES) {
        Ok(text) => text,
        Err(err) => return Err(map_manifest_bounded_err(rel, err)),
    };
    match toml::from_str(&text) {
        Ok(value) => Ok(value),
        Err(err) => Err(scratch_mirror(format!(
            "scratch manifest '{}' parse failed: {err}",
            rel.as_str()
        ))),
    }
}

fn write_scratch_manifest_toml(
    scratch_root: &Path,
    rel: &WorkspaceRelPath,
    value: &toml::Value,
) -> Result<(), ExecError> {
    let serialized = match toml::to_string(value) {
        Ok(s) => s,
        Err(err) => {
            return Err(scratch_mirror(format!(
                "scratch manifest serialization failed: {err}"
            )));
        }
    };
    let mut out = open_confined_truncate_writable(scratch_root, rel).map_err(containment)?;
    match out.write_all(serialized.as_bytes()) {
        Ok(()) => Ok(()),
        Err(err) => Err(scratch_io(rel.as_str(), &err)),
    }
}

fn insert_runtime_dependency(
    doc: &mut toml::Value,
    rel_to_runtime: &str,
) -> Result<bool, ExecError> {
    let Some(root_table) = doc.as_table_mut() else {
        return Err(scratch_mirror("scratch manifest root is not a TOML table"));
    };
    if !root_table.contains_key("dependencies") {
        root_table.insert(
            "dependencies".to_owned(),
            toml::Value::Table(toml::map::Map::new()),
        );
    }
    let Some(deps_table) = root_table
        .get_mut("dependencies")
        .and_then(toml::Value::as_table_mut)
    else {
        return Err(scratch_mirror(
            "scratch manifest [dependencies] is not a TOML table",
        ));
    };

    if let Some(existing) = deps_table.get(RUNTIME_CRATE_NAME) {
        let matches = match existing.as_table() {
            Some(t) => {
                t.len() == 1 && t.get("path").and_then(toml::Value::as_str) == Some(rel_to_runtime)
            }
            None => false,
        };
        if matches {
            return Ok(false);
        }
        return Err(ExecError::IpcContract {
            detail: format!(
                "target manifest already declares conflicting dependency '{RUNTIME_CRATE_NAME}'"
            ),
        });
    }

    let mut dep_spec = toml::map::Map::new();
    dep_spec.insert(
        "path".to_owned(),
        toml::Value::String(rel_to_runtime.to_owned()),
    );
    deps_table.insert(RUNTIME_CRATE_NAME.to_owned(), toml::Value::Table(dep_spec));
    Ok(true)
}

pub(crate) struct CopyCtx<'a> {
    pub(crate) options: &'a ScratchOptions,
    pub(crate) stats: &'a mut ScratchStats,
    pub(crate) metrics: Option<&'a ScratchMetrics>,
}

pub(crate) fn build_mirror_excluded_dirs(extra: &[String]) -> Vec<&str> {
    let mut excluded: Vec<&str> = Vec::with_capacity(1 + extra.len());
    excluded.push(turtles_model::DEFAULT_CACHE_DIR);
    for dir in extra {
        let trimmed = dir.trim_matches('/');
        if !trimmed.is_empty() && !excluded.contains(&trimmed) {
            excluded.push(trimmed);
        }
    }
    excluded
}

pub fn prepare_scratch(
    workspace: &TargetWorkspace,
    options: &ScratchOptions,
    metrics: Option<&ScratchMetrics>,
) -> Result<ScratchWorkspace, ExecError> {
    let _span_guard = info_span!("exec.prepare_scratch", "os.type" = os_type_label()).entered();

    let mut builder = Builder::new();
    builder.prefix("turtles-scratch-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let temp_res = match &options.parent_dir {
        Some(parent) => builder.tempdir_in(parent),
        None => builder.tempdir(),
    };
    let temp = match temp_res {
        Ok(temp) => temp,
        Err(err) => return Err(scratch_io(parent_label(options), &err)),
    };
    let scratch_root = temp.path().to_path_buf();

    verify_scratch_root_permissions(&scratch_root)?;

    let layout = crate::enclosing::resolve_enclosing_layout(
        workspace,
        options.sibling_assets.as_ref(),
        metrics,
    )?;
    let workspace_dir_rel = layout.workspace_rel_in_scratch.clone();
    let siblings_dir_rel = WorkspaceRelPath::try_from("siblings").map_err(containment)?;
    let target_dir_rel = WorkspaceRelPath::try_from("target").map_err(containment)?;
    create_confined_dir_all(&scratch_root, &workspace_dir_rel).map_err(containment)?;
    create_confined_dir_all(&scratch_root, &siblings_dir_rel).map_err(containment)?;
    create_confined_dir_all(&scratch_root, &target_dir_rel).map_err(containment)?;

    let workspace_dir = workspace_dir_rel.to_confined_path(&scratch_root);
    let target_dir = target_dir_rel.to_confined_path(&scratch_root);
    debug_assert!(target_dir.is_dir());

    let mut stats = ScratchStats {
        dirs_created: 3,
        ..ScratchStats::default()
    };

    {
        let mut ctx = CopyCtx {
            options,
            stats: &mut stats,
            metrics,
        };
        validate_source_root(&workspace.root, &ctx)?;
        let excluded_dirs = build_mirror_excluded_dirs(&options.excluded_workspace_dirs);
        let mut ws_filter = WorkspaceMirrorFilter::new(workspace, &excluded_dirs)
            .map_err(|err| map_mirror_filter_err(err, &ctx))?;
        copy_tree(
            &workspace.root,
            &workspace_dir,
            true,
            Some(&mut ws_filter),
            &mut ctx,
        )?;
        for sibling in &workspace.siblings {
            validate_source_root(&sibling.source_root, &ctx)?;
            let dest_rel = layout.sibling_dest_rel(&sibling.slug);
            create_confined_dir_all(&scratch_root, &dest_rel).map_err(containment)?;
            ctx.stats.dirs_created += 1;
            let dest = dest_rel.to_confined_path(&scratch_root);
            copy_tree(&sibling.source_root, &dest, false, None, &mut ctx)?;
        }
    }

    crate::enclosing::copy_enclosing_toolchain_files(&scratch_root, &layout, &mut stats, metrics)?;

    if let Some(plan) = &options.sibling_assets {
        copy_mirrored_sibling_assets(
            &scratch_root,
            plan,
            options.sibling_asset_caps,
            &mut stats,
            metrics,
        )?;
    }

    rewrite_scratch_manifests(
        workspace,
        &scratch_root,
        &workspace_dir_rel,
        &workspace_dir,
        &layout.sibling_rel_paths,
    )?;

    if let Some(metrics) = metrics {
        metrics.record_disk_ratio(stats.disk_ratio());
    }

    Ok(ScratchWorkspace {
        backing: ScratchBacking::Ephemeral(temp),
        workspace_rel_in_scratch: workspace_dir_rel,
        sibling_rel_paths: layout.sibling_rel_paths,
        stats,
    })
}

fn parent_label(options: &ScratchOptions) -> String {
    match &options.parent_dir {
        Some(parent) => scrub_host_path(parent, parent),
        None => "<temp-dir>".to_owned(),
    }
}

pub(crate) fn verify_scratch_root_permissions(scratch_root: &Path) -> Result<(), ExecError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = match fs::metadata(scratch_root) {
            Ok(meta) => meta,
            Err(err) => return Err(scratch_io(".", &err)),
        };
        let mode = meta.permissions().mode();
        if mode & 0o777 != 0o700 {
            return Err(scratch_mirror(format!(
                "scratch root permissions were {:#o} but 0700 is required",
                mode & 0o777
            )));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = scratch_root;
    }
    Ok(())
}

pub(crate) fn containment(err: PathContainmentError) -> ExecError {
    match err {
        PathContainmentError::NotFound { path } => ExecError::ScratchIo {
            path,
            kind: io::ErrorKind::NotFound,
        },
        PathContainmentError::Io { path, kind } => ExecError::ScratchIo { path, kind },
        other => scratch_mirror(other.to_string()),
    }
}

pub(crate) fn validate_source_root(root: &Path, ctx: &CopyCtx<'_>) -> Result<(), ExecError> {
    if let Err(err) = validate_confined_dir_root(root) {
        if matches!(err, PathContainmentError::SymlinkDetected { .. }) {
            if let Some(metrics) = ctx.metrics {
                metrics.note_confinement_rejected();
            }
            warn!(
                target: "turtles_exec",
                "scratch mirroring rejected symlinked source root"
            );
        }
        return Err(containment(err));
    }
    Ok(())
}

pub(crate) fn source_file_scratch_mode(src: &fs::File) -> io::Result<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = src.metadata()?;
        Ok(turtles_model::sanitize_scratch_file_mode(
            meta.permissions().mode(),
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = src;
        Ok(0o600)
    }
}

pub(crate) fn resolve_source_symlink_for_copy(
    source_root: &Path,
    child_rel: &str,
    allow_confined_file_symlinks: bool,
    ctx: &CopyCtx<'_>,
) -> Result<(WorkspaceRelPath, WorkspaceRelPath, fs::File, u64), ExecError> {
    let scrubbed = scrub_host_path(&source_root.join(child_rel), source_root);
    if allow_confined_file_symlinks
        && let Ok(link_rel) = WorkspaceRelPath::try_from(child_rel)
        && let Ok((target_rel, file, len)) =
            crate::confined_symlink::resolve_confined_workspace_file_symlink(source_root, &link_rel)
    {
        return Ok((link_rel, target_rel, file, len));
    }
    if let Some(metrics) = ctx.metrics {
        metrics.note_confinement_rejected();
    }
    warn!(
        target: "turtles_exec",
        "scratch mirroring rejected symlink or reparse point at {}", scrubbed
    );
    Err(scratch_mirror(format!(
        "symlink or reparse point rejected at '{scrubbed}'"
    )))
}

pub(crate) fn map_mirror_filter_err(err: MirrorFilterError, ctx: &CopyCtx<'_>) -> ExecError {
    match err {
        MirrorFilterError::SymlinkDetected { path } => {
            if let Some(metrics) = ctx.metrics {
                metrics.note_confinement_rejected();
            }
            warn!(
                target: "turtles_exec",
                "scratch mirroring rejected symlink or reparse point at {}", path
            );
            scratch_mirror(format!("symlink or reparse point rejected at '{path}'"))
        }
        MirrorFilterError::InvalidIgnoreFile { path, detail } => {
            if let Some(metrics) = ctx.metrics {
                metrics.note_confinement_rejected();
            }
            warn!(
                target: "turtles_exec",
                "scratch mirroring rejected invalid ignore file at {}: {}", path, detail
            );
            scratch_mirror(format!("invalid ignore file at '{path}': {detail}"))
        }
        MirrorFilterError::Io { path, kind } => ExecError::ScratchIo { path, kind },
    }
}

/// Iteratively mirrors `source_root` into `dest_root` with a no-follow
/// worklist bounded by `ctx.options.max_dir_depth`. When
/// `allow_confined_file_symlinks` is `true` (target workspace root only),
/// lexically confined intra-workspace relative regular-file symlinks are
/// copied as regular files in `dest_root` (creating zero symlinks in scratch);
/// all other symlinks and reparse points fail closed and unwind the TempDir.
pub(crate) fn copy_tree(
    source_root: &Path,
    dest_root: &Path,
    allow_confined_file_symlinks: bool,
    mut filter: Option<&mut WorkspaceMirrorFilter>,
    ctx: &mut CopyCtx<'_>,
) -> Result<(), ExecError> {
    let mut queue: Vec<(PathBuf, String, usize)> =
        vec![(source_root.to_path_buf(), String::new(), 0)];

    while let Some((dir, rel, scope_id)) = queue.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => return Err(scratch_io(scrub_host_path(&dir, source_root), &err)),
        };

        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => return Err(scratch_io(scrub_host_path(&dir, source_root), &err)),
            };
            let name = entry.file_name();
            let Some(name) = name.to_str().map(str::to_owned) else {
                reject_confinement(ctx, "<non-UTF-8 path entry>")?;
                continue;
            };

            let full = dir.join(&name);
            let meta = match fs::symlink_metadata(&full) {
                Ok(meta) => meta,
                Err(err) => return Err(scratch_io(scrub_host_path(&full, source_root), &err)),
            };
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if let Some(ws_filter) = filter.as_deref() {
                match ws_filter.check_entry(&dir, &rel, &name, &child_rel, &meta, scope_id) {
                    Ok(EntryAction::Keep) => {}
                    Ok(EntryAction::SkipDir) => {
                        ctx.stats.excluded_dirs += 1;
                        continue;
                    }
                    Ok(EntryAction::SkipEntry) => continue,
                    Err(err) => return Err(map_mirror_filter_err(err, ctx)),
                }
            }
            if is_symlink_or_reparse(&meta) {
                let (file_rel, _target_rel, mut src, src_len) = resolve_source_symlink_for_copy(
                    source_root,
                    &child_rel,
                    allow_confined_file_symlinks,
                    ctx,
                )?;
                let file_mode = match source_file_scratch_mode(&src) {
                    Ok(mode) => mode,
                    Err(err) => return Err(scratch_io(file_rel.as_str(), &err)),
                };
                let mut dst =
                    open_confined_truncate_writable_with_mode(dest_root, &file_rel, file_mode)
                        .map_err(containment)?;
                let copied = match io::copy(&mut src, &mut dst) {
                    Ok(copied) => copied,
                    Err(err) => return Err(scratch_io(file_rel.as_str(), &err)),
                };
                ctx.stats.files_copied += 1;
                ctx.stats.source_bytes += src_len;
                ctx.stats.scratch_bytes += copied;
                continue;
            }

            if meta.file_type().is_dir() {
                if filter.is_none() && ((rel.is_empty() && name == "target") || name == ".git") {
                    ctx.stats.excluded_dirs += 1;
                    continue;
                }
                let depth = child_rel.split('/').count();
                if depth > ctx.options.max_dir_depth {
                    return Err(scratch_mirror(format!(
                        "mirrored directory depth exceeded {}",
                        ctx.options.max_dir_depth
                    )));
                }
                let child_scope = if let Some(ws_filter) = filter.as_deref_mut() {
                    ws_filter
                        .enter_dir(&full, &child_rel, scope_id)
                        .map_err(|err| map_mirror_filter_err(err, ctx))?
                } else {
                    0
                };
                let child_rel =
                    WorkspaceRelPath::try_from(child_rel.as_str()).map_err(containment)?;
                create_confined_dir_all(dest_root, &child_rel).map_err(containment)?;
                ctx.stats.dirs_created += 1;
                queue.push((full, child_rel.as_str().to_owned(), child_scope));
            } else if meta.file_type().is_file() {
                let file_rel =
                    WorkspaceRelPath::try_from(child_rel.as_str()).map_err(containment)?;
                let mut src = match open_confined_readonly(source_root, &file_rel) {
                    Ok(src) => src,
                    Err(err) => return Err(source_containment(source_root, &file_rel, ctx, err)),
                };
                let file_mode = match source_file_scratch_mode(&src) {
                    Ok(mode) => mode,
                    Err(err) => return Err(scratch_io(file_rel.as_str(), &err)),
                };
                let mut dst =
                    open_confined_truncate_writable_with_mode(dest_root, &file_rel, file_mode)
                        .map_err(containment)?;
                let copied = match io::copy(&mut src, &mut dst) {
                    Ok(copied) => copied,
                    Err(err) => return Err(scratch_io(file_rel.as_str(), &err)),
                };
                ctx.stats.files_copied += 1;
                ctx.stats.source_bytes += meta.len();
                ctx.stats.scratch_bytes += copied;
            } else {
                reject_confinement(ctx, &name)?;
            }
        }
    }

    Ok(())
}

pub(crate) fn reject_confinement(ctx: &CopyCtx<'_>, label: &str) -> Result<(), ExecError> {
    if let Some(metrics) = ctx.metrics {
        metrics.note_confinement_rejected();
    }
    warn!(
        target: "turtles_exec",
        "scratch mirroring rejected special or unknown entry {}", label
    );
    Err(ExecError::ScratchMirror {
        detail: format!("special non-file non-directory entry rejected: '{label}'"),
    })
}

pub(crate) fn source_containment(
    source_root: &Path,
    rel: &WorkspaceRelPath,
    ctx: &CopyCtx<'_>,
    err: PathContainmentError,
) -> ExecError {
    match err {
        PathContainmentError::NotFound { path } => ExecError::ScratchIo {
            path,
            kind: io::ErrorKind::NotFound,
        },
        PathContainmentError::Io { path, kind } => ExecError::ScratchIo { path, kind },
        PathContainmentError::SymlinkDetected { path } => {
            if let Some(metrics) = ctx.metrics {
                metrics.note_confinement_rejected();
            }
            ExecError::ScratchMirror {
                detail: format!("symlink or reparse point rejected at '{path}'"),
            }
        }
        other => ExecError::ScratchMirror {
            detail: format!(
                "confined read failed for '{}': {other}",
                scrub_host_path(&rel.to_confined_path(source_root), source_root)
            ),
        },
    }
}

/// Rewrites every external `path` dependency entry in the mirrored workspace,
/// member, and sibling manifests onto the mirrored scratch layout, rejecting
/// undeclared external paths fail-closed.
pub(crate) fn rewrite_scratch_manifests(
    workspace: &TargetWorkspace,
    scratch_root: &Path,
    workspace_rel_in_scratch: &WorkspaceRelPath,
    workspace_dir: &Path,
    sibling_rel_paths: &BTreeMap<String, WorkspaceRelPath>,
) -> Result<(), ExecError> {
    struct ScratchManifest {
        /// Absolute mirrored manifest file path.
        file: PathBuf,
        /// Source manifest dir used to resolve copied `path` strings.
        source_dir: PathBuf,
        /// Path of the mirrored manifest relative to the scratch root.
        rel_to_scratch: String,
        /// Enclosing parent workspace root for siblings using `*.workspace = true`.
        parent_workspace_root: Option<PathBuf>,
    }

    let mut seen_manifests: HashSet<String> = HashSet::new();
    let mut manifests: Vec<ScratchManifest> = Vec::new();
    let mut push_manifest = |manifest: ScratchManifest| {
        if seen_manifests.insert(manifest.rel_to_scratch.clone()) {
            manifests.push(manifest);
        }
    };

    push_manifest(ScratchManifest {
        file: workspace_dir.join("Cargo.toml"),
        source_dir: workspace.root.clone(),
        rel_to_scratch: format!("{}/Cargo.toml", workspace_rel_in_scratch.as_str()),
        parent_workspace_root: None,
    });
    for member in &workspace.members {
        let source_dir = match member.manifest_rel.parent() {
            Some(parent) => parent.to_confined_path(&workspace.root),
            None => workspace.root.clone(),
        };
        push_manifest(ScratchManifest {
            file: member.manifest_rel.to_confined_path(workspace_dir),
            source_dir,
            rel_to_scratch: format!(
                "{}/{}",
                workspace_rel_in_scratch.as_str(),
                member.manifest_rel.as_str()
            ),
            parent_workspace_root: None,
        });
    }
    for sibling in &workspace.siblings {
        let sib_rel = sibling_rel_paths
            .get(&sibling.slug)
            .cloned()
            .unwrap_or_else(|| {
                WorkspaceRelPath::try_from(format!("siblings/{}", sibling.slug))
                    .expect("siblings/<slug> is always valid")
            });
        push_manifest(ScratchManifest {
            file: sib_rel.to_confined_path(scratch_root).join("Cargo.toml"),
            source_dir: sibling.source_root.clone(),
            rel_to_scratch: format!("{}/Cargo.toml", sib_rel.as_str()),
            parent_workspace_root: sibling.parent_workspace_root.clone(),
        });
    }

    for manifest in manifests {
        let rel =
            WorkspaceRelPath::try_from(manifest.rel_to_scratch.as_str()).map_err(containment)?;
        let mut file = open_confined_readonly(scratch_root, &rel).map_err(containment)?;
        let text = match read_bounded_utf8(&mut file, MAX_CONFIG_BYTES) {
            Ok(text) => text,
            Err(err) => return Err(map_manifest_bounded_err(&rel, err)),
        };
        drop(file);

        let mut value: toml::Value = match toml::from_str(&text) {
            Ok(value) => value,
            Err(err) => {
                return Err(scratch_mirror(sanitize_diagnostic_with_paths(
                    &format!("scratch manifest parse failed: {err}"),
                    Some(&manifest.source_dir),
                    DEFAULT_MAX_DIAGNOSTIC_BYTES,
                )));
            }
        };

        let mirror_dir = match manifest.file.parent() {
            Some(parent) => parent.to_path_buf(),
            None => workspace_dir.to_path_buf(),
        };
        let mut changed = false;
        if let Some(parent_ws_root) = manifest.parent_workspace_root.as_deref() {
            changed |= crate::sibling_inherit::materialize_sibling_from_parent(
                &mut value,
                &manifest.source_dir,
                parent_ws_root,
                &manifest.rel_to_scratch,
            )?;
        }
        rewrite_manifest_paths(
            &mut value,
            workspace,
            scratch_root,
            workspace_dir,
            sibling_rel_paths,
            &manifest.source_dir,
            &mirror_dir,
            &mut changed,
        )?;

        if changed {
            write_scratch_manifest_toml(scratch_root, &rel, &value)?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn rewrite_manifest_paths(
    value: &mut toml::Value,
    workspace: &TargetWorkspace,
    scratch_root: &Path,
    workspace_dir: &Path,
    sibling_rel_paths: &BTreeMap<String, WorkspaceRelPath>,
    source_manifest_dir: &Path,
    mirror_manifest_dir: &Path,
    changed: &mut bool,
) -> Result<(), ExecError> {
    let Some(tables) = value.as_table_mut() else {
        return Ok(());
    };
    for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(deps) = tables.get_mut(key) {
            rewrite_dep_table(
                deps,
                workspace,
                scratch_root,
                workspace_dir,
                sibling_rel_paths,
                source_manifest_dir,
                mirror_manifest_dir,
                changed,
            )?;
        }
    }
    if let Some(workspace_table) = tables.get_mut("workspace")
        && let Some(deps) = workspace_table
            .as_table_mut()
            .and_then(|table| table.get_mut("dependencies"))
    {
        rewrite_dep_table(
            deps,
            workspace,
            scratch_root,
            workspace_dir,
            sibling_rel_paths,
            source_manifest_dir,
            mirror_manifest_dir,
            changed,
        )?;
    }
    if let Some(targets) = tables.get_mut("target") {
        let Some(target_table) = targets.as_table_mut() else {
            return Ok(());
        };
        for (_, cfg) in target_table.iter_mut() {
            let Some(cfg_table) = cfg.as_table_mut() else {
                continue;
            };
            for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(deps) = cfg_table.get_mut(key) {
                    rewrite_dep_table(
                        deps,
                        workspace,
                        scratch_root,
                        workspace_dir,
                        sibling_rel_paths,
                        source_manifest_dir,
                        mirror_manifest_dir,
                        changed,
                    )?;
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn rewrite_dep_table(
    deps: &mut toml::Value,
    workspace: &TargetWorkspace,
    scratch_root: &Path,
    workspace_dir: &Path,
    sibling_rel_paths: &BTreeMap<String, WorkspaceRelPath>,
    source_manifest_dir: &Path,
    mirror_manifest_dir: &Path,
    changed: &mut bool,
) -> Result<(), ExecError> {
    let Some(table) = deps.as_table_mut() else {
        return Ok(());
    };
    for (_, spec) in table.iter_mut() {
        let Some(spec_table) = spec.as_table_mut() else {
            continue;
        };
        let Some(raw_path) = spec_table.get("path").and_then(toml::Value::as_str) else {
            continue;
        };
        let raw_path = raw_path.to_owned();
        let target_dir = resolve_dep_scratch_dir(
            workspace,
            scratch_root,
            workspace_dir,
            sibling_rel_paths,
            source_manifest_dir,
            &raw_path,
        )?;
        let Some(new_path) = lexical_relative(mirror_manifest_dir, &target_dir) else {
            return Err(ExecError::SiblingPathRejected {
                path: raw_path,
                detail: "mirrored dependency shares no common scratch root".to_owned(),
            });
        };
        if new_path != raw_path {
            spec_table.insert("path".to_owned(), toml::Value::String(new_path));
            *changed = true;
        }
    }
    Ok(())
}

fn resolve_dep_scratch_dir(
    workspace: &TargetWorkspace,
    scratch_root: &Path,
    workspace_dir: &Path,
    sibling_rel_paths: &BTreeMap<String, WorkspaceRelPath>,
    source_manifest_dir: &Path,
    raw_path: &str,
) -> Result<PathBuf, ExecError> {
    let Some(abs) = lexical_resolve(source_manifest_dir, raw_path) else {
        return Err(ExecError::SiblingPathRejected {
            path: raw_path.to_owned(),
            detail: "path escapes the filesystem root".to_owned(),
        });
    };

    if lexical_is_under(&workspace.root, &abs) {
        let rel = lexical_relative(&workspace.root, &abs).expect("checked under workspace root");
        return Ok(if rel == "." {
            workspace_dir.to_path_buf()
        } else {
            workspace_dir.join(rel)
        });
    }

    for sibling in &workspace.siblings {
        if lexical_is_under(&sibling.source_root, &abs) {
            let rel =
                lexical_relative(&sibling.source_root, &abs).expect("checked under sibling root");
            let sib_root = match sibling_rel_paths.get(&sibling.slug) {
                Some(dest_rel) => dest_rel.to_confined_path(scratch_root),
                None => scratch_root.join("siblings").join(&sibling.slug),
            };
            return Ok(if rel == "." {
                sib_root
            } else {
                sib_root.join(rel)
            });
        }
    }

    Err(ExecError::SiblingPathRejected {
        path: raw_path.to_owned(),
        detail: "undeclared external path dependency".to_owned(),
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::io;
    use std::path::PathBuf;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use turtles_model::{
        MAX_WORKSPACE_MUTANT_SITES, PathContainmentError, ReadBoundedError, WorkspaceRelPath,
    };

    use super::{
        CopyCtx, ScratchMetrics, ScratchOptions, ScratchStats, containment,
        insert_runtime_dependency, map_manifest_bounded_err, measure_confined_tree_bytes,
        parent_label, prepare_scratch, read_scratch_manifest_toml, reject_confinement,
        render_runtime_config, resolve_dep_scratch_dir, source_containment,
        source_file_scratch_mode,
    };
    #[cfg(unix)]
    use super::{validate_source_root, verify_scratch_root_permissions};
    use crate::{
        DiscoverOptions, ExecError, SiblingDependency, TargetWorkspace, discover_workspace,
    };

    #[test]
    fn disk_ratio_handles_zero_and_nonzero_source_bytes() {
        let empty = ScratchStats::default();
        assert!((empty.disk_ratio() - 1.0).abs() < f64::EPSILON);

        let populated = ScratchStats {
            source_bytes: 200,
            scratch_bytes: 150,
            ..ScratchStats::default()
        };
        assert!((populated.disk_ratio() - 0.75).abs() < f64::EPSILON);
    }

    #[test]
    fn prepare_scratch_enforces_max_dir_depth_and_cleans_up_tempdir() {
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        let scratch_parent = base.path().join("scratch-parent");
        fs::create_dir_all(ws.join("src/a/b/c")).unwrap();
        fs::create_dir_all(&scratch_parent).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"deep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(ws.join("src/a/b/c/leaf.rs"), "// leaf\n").unwrap();

        let discovered = discover_workspace(&ws, &DiscoverOptions::default()).unwrap();
        let err = prepare_scratch(
            &discovered,
            &ScratchOptions {
                parent_dir: Some(scratch_parent.clone()),
                max_dir_depth: 2,
                ..ScratchOptions::default()
            },
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ExecError::ScratchMirror { .. }));
        assert_eq!(
            fs::read_dir(&scratch_parent).unwrap().count(),
            0,
            "failed scratch prepare must clean up ephemeral tempdir"
        );
    }

    #[test]
    fn prepare_scratch_rejects_undeclared_external_path_dep() {
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"undecl\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nghost = { path = \"../ghost\" }\n",
        )
        .unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        // Bypass discover_workspace to construct a workspace missing `../ghost` in `siblings`.
        let forged = TargetWorkspace {
            root: ws,
            enclosing_ceiling: None,
            has_lockfile: false,
            members: Vec::new(),
            siblings: Vec::new(),
        };
        let err = prepare_scratch(&forged, &ScratchOptions::default(), None).unwrap_err();
        assert!(matches!(
            err,
            ExecError::SiblingPathRejected { path, .. } if path == "../ghost"
        ));
    }

    #[test]
    fn scratch_helpers_cover_confinement_manifest_permissions_and_error_paths() {
        assert_eq!(parent_label(&ScratchOptions::default()), "<temp-dir>");
        assert_eq!(
            parent_label(&ScratchOptions {
                parent_dir: Some(PathBuf::from("/tmp/example")),
                max_dir_depth: 8,
                ..ScratchOptions::default()
            }),
            "."
        );

        assert!(matches!(
            containment(PathContainmentError::NotFound {
                path: "a".to_owned()
            }),
            ExecError::ScratchIo {
                kind: io::ErrorKind::NotFound,
                ..
            }
        ));
        assert!(matches!(
            containment(PathContainmentError::Io {
                path: "a".to_owned(),
                kind: io::ErrorKind::PermissionDenied,
            }),
            ExecError::ScratchIo {
                kind: io::ErrorKind::PermissionDenied,
                ..
            }
        ));
        assert!(matches!(
            containment(PathContainmentError::SymlinkDetected {
                path: "a".to_owned()
            }),
            ExecError::ScratchMirror { .. }
        ));

        let rel = WorkspaceRelPath::try_from("workspace/Cargo.toml").unwrap();
        assert!(matches!(
            map_manifest_bounded_err(&rel, ReadBoundedError::LimitExceeded { limit_bytes: 10 }),
            ExecError::ScratchIo {
                kind: io::ErrorKind::FileTooLarge,
                ..
            }
        ));
        assert!(matches!(
            map_manifest_bounded_err(&rel, ReadBoundedError::InvalidUtf8),
            ExecError::ScratchIo {
                kind: io::ErrorKind::InvalidData,
                ..
            }
        ));
        assert!(matches!(
            map_manifest_bounded_err(
                &rel,
                ReadBoundedError::Io {
                    kind: io::ErrorKind::BrokenPipe,
                }
            ),
            ExecError::ScratchIo {
                kind: io::ErrorKind::BrokenPipe,
                ..
            }
        ));

        let provider = SdkMeterProvider::builder().build();
        let meter = provider.meter("scratch-test");
        let metrics = ScratchMetrics::new(&meter);
        let opts = ScratchOptions::default();
        let mut stats = ScratchStats::default();
        let ctx = CopyCtx {
            options: &opts,
            stats: &mut stats,
            metrics: Some(&metrics),
        };
        assert!(matches!(
            reject_confinement(&ctx, "fifo"),
            Err(ExecError::ScratchMirror { .. })
        ));

        let root = tempfile::tempdir().unwrap();
        let file_rel = WorkspaceRelPath::try_from("src/lib.rs").unwrap();
        assert!(matches!(
            source_containment(
                root.path(),
                &file_rel,
                &ctx,
                PathContainmentError::NotFound {
                    path: "src/lib.rs".to_owned(),
                }
            ),
            ExecError::ScratchIo {
                kind: io::ErrorKind::NotFound,
                ..
            }
        ));
        assert!(matches!(
            source_containment(
                root.path(),
                &file_rel,
                &ctx,
                PathContainmentError::Io {
                    path: "src/lib.rs".to_owned(),
                    kind: io::ErrorKind::PermissionDenied,
                }
            ),
            ExecError::ScratchIo {
                kind: io::ErrorKind::PermissionDenied,
                ..
            }
        ));
        assert!(matches!(
            source_containment(
                root.path(),
                &file_rel,
                &ctx,
                PathContainmentError::SymlinkDetected {
                    path: "src/lib.rs".to_owned(),
                }
            ),
            ExecError::ScratchMirror { .. }
        ));
        assert!(matches!(
            source_containment(
                root.path(),
                &file_rel,
                &ctx,
                PathContainmentError::NotAFile {
                    path: "src/lib.rs".to_owned(),
                }
            ),
            ExecError::ScratchMirror { .. }
        ));

        // render_runtime_config both branches
        assert!(render_runtime_config(MAX_WORKSPACE_MUTANT_SITES).contains("1_000_000"));
        assert!(render_runtime_config(128).contains("MAX_MUTANT_ID: u32 = 128"));

        // insert_runtime_dependency: new, idempotent, conflict, non-table
        let mut doc: toml::Value = toml::from_str("[package]\nname = \"a\"\n").unwrap();
        assert!(insert_runtime_dependency(&mut doc, "../__turtles_runtime").unwrap());
        assert!(!insert_runtime_dependency(&mut doc, "../__turtles_runtime").unwrap());
        assert!(matches!(
            insert_runtime_dependency(&mut doc, "../../other"),
            Err(ExecError::IpcContract { .. })
        ));
        let mut non_table_doc = toml::Value::Integer(1);
        assert!(matches!(
            insert_runtime_dependency(&mut non_table_doc, "../__turtles_runtime"),
            Err(ExecError::ScratchMirror { .. })
        ));
        let mut bad_deps: toml::Value = toml::from_str("dependencies = 123\n").unwrap();
        assert!(matches!(
            insert_runtime_dependency(&mut bad_deps, "../__turtles_runtime"),
            Err(ExecError::ScratchMirror { .. })
        ));

        // read_scratch_manifest_toml malformed TOML
        fs::create_dir_all(root.path().join("workspace")).unwrap();
        fs::write(root.path().join("workspace/Cargo.toml"), "invalid = [toml").unwrap();
        assert!(matches!(
            read_scratch_manifest_toml(root.path(), &rel),
            Err(ExecError::ScratchMirror { .. })
        ));

        // verify_scratch_root_permissions + validate_source_root on missing/symlink/bad-mode
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let missing = root.path().join("missing-dir");
            assert!(matches!(
                verify_scratch_root_permissions(&missing),
                Err(ExecError::ScratchIo {
                    kind: io::ErrorKind::NotFound,
                    ..
                })
            ));

            let loose = root.path().join("loose");
            fs::create_dir(&loose).unwrap();
            fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(
                verify_scratch_root_permissions(&loose),
                Err(ExecError::ScratchMirror { .. })
            ));

            let linked = root.path().join("linked-root");
            symlink(&loose, &linked).unwrap();
            assert!(matches!(
                validate_source_root(&linked, &ctx),
                Err(ExecError::ScratchMirror { .. })
            ));
        }

        // resolve_dep_scratch_dir edge cases
        let ws = TargetWorkspace {
            root: root.path().join("ws"),
            enclosing_ceiling: None,
            has_lockfile: false,
            members: vec![],
            siblings: vec![SiblingDependency {
                slug: "00-sib".to_owned(),
                name: "sib".to_owned(),
                source_root: root.path().join("sib"),
                parent_workspace_root: None,
            }],
        };
        let scratch_root = root.path().join("scratch");
        let ws_dir = scratch_root.join("workspace");
        let sib_dir = scratch_root.join("siblings");
        let sib_map = std::collections::BTreeMap::new();
        assert_eq!(
            resolve_dep_scratch_dir(&ws, &scratch_root, &ws_dir, &sib_map, &ws.root, ".").unwrap(),
            ws_dir
        );
        assert_eq!(
            resolve_dep_scratch_dir(
                &ws,
                &scratch_root,
                &ws_dir,
                &sib_map,
                &ws.root,
                "../sib/sub"
            )
            .unwrap(),
            sib_dir.join("00-sib/sub")
        );
        assert!(matches!(
            resolve_dep_scratch_dir(
                &ws,
                &scratch_root,
                &ws_dir,
                &sib_map,
                &ws.root,
                "../../../../../../../../../../../../../../escape"
            ),
            Err(ExecError::SiblingPathRejected { .. })
        ));

        // prepare_scratch failing tempdir_in on nonexistent parent_dir
        assert!(matches!(
            prepare_scratch(
                &ws,
                &ScratchOptions {
                    parent_dir: Some(root.path().join("no-such-parent")),
                    max_dir_depth: 16,
                    ..ScratchOptions::default()
                },
                None,
            ),
            Err(ExecError::ScratchIo {
                kind: io::ErrorKind::NotFound,
                ..
            })
        ));
    }

    #[test]
    fn scratch_measure_tree_and_target_bytes_handle_empty_populated_depth_and_symlinks() {
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"measure_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() -> i32 { 42 }\n").unwrap();

        let provider = SdkMeterProvider::builder().build();
        let meter = provider.meter("scratch-measure-test");
        let metrics = ScratchMetrics::new(&meter);
        metrics.record_disk_ratio(0.9);

        let discovered = discover_workspace(&ws, &DiscoverOptions::default()).unwrap();
        let scratch = prepare_scratch(&discovered, &ScratchOptions::default(), Some(&metrics))
            .expect("prepare scratch");

        assert_eq!(scratch.measure_target_bytes().expect("empty target dir"), 0);
        let initial_tree = scratch.measure_tree_bytes().expect("initial tree bytes");
        assert!(initial_tree >= scratch.stats().scratch_bytes);

        let nested = scratch.cargo_target_dir().join("debug/deps");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("artifact_a.bin"), vec![1u8; 128]).unwrap();
        fs::write(scratch.cargo_target_dir().join("root.bin"), vec![2u8; 64]).unwrap();

        assert_eq!(
            scratch.measure_target_bytes().expect("populated target"),
            192
        );
        assert_eq!(
            scratch.measure_tree_bytes().expect("populated tree"),
            initial_tree + 192
        );

        // Error branches: missing root, regular file root, depth limit exceeded
        assert!(matches!(
            measure_confined_tree_bytes(&base.path().join("does-not-exist"), 8),
            Err(ExecError::ScratchIo {
                kind: io::ErrorKind::NotFound,
                ..
            })
        ));
        let plain_file = base.path().join("plain.txt");
        fs::write(&plain_file, b"abc").unwrap();
        assert!(matches!(
            measure_confined_tree_bytes(&plain_file, 8),
            Err(ExecError::ScratchMirror { .. })
        ));
        assert!(matches!(
            measure_confined_tree_bytes(&scratch.cargo_target_dir(), 1),
            Err(ExecError::ScratchMirror { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let root_link = base.path().join("target-link");
            symlink(scratch.cargo_target_dir(), &root_link).unwrap();
            assert!(matches!(
                measure_confined_tree_bytes(&root_link, 8),
                Err(ExecError::ScratchMirror { .. })
            ));

            let child_link = scratch.cargo_target_dir().join("escaped.bin");
            symlink(&plain_file, &child_link).unwrap();
            assert!(matches!(
                scratch.measure_target_bytes(),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(&child_link).unwrap();
        }
    }

    #[test]
    fn source_file_scratch_mode_masks_to_safe_owner_writable_bits() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("probe.sh");
        fs::write(&file_path, b"#!/bin/sh\necho ok\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            for (mode, expected) in [
                (0o755, 0o755),
                (0o700, 0o700),
                (0o750, 0o750),
                (0o555, 0o755),
                (0o777, 0o755),
                (0o644, 0o644),
                (0o600, 0o600),
                (0o655, 0o655),
                (0o666, 0o644),
                (0o444, 0o644),
            ] {
                fs::set_permissions(&file_path, fs::Permissions::from_mode(mode)).unwrap();
                let handle = fs::File::open(&file_path).unwrap();
                assert_eq!(
                    source_file_scratch_mode(&handle).unwrap(),
                    expected,
                    "unexpected scratch mode for source mode {mode:#o}"
                );
            }
            fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        #[cfg(not(unix))]
        {
            let handle = fs::File::open(&file_path).unwrap();
            assert_eq!(source_file_scratch_mode(&handle).unwrap(), 0o600);
        }
    }

    #[test]
    fn patch_lockfile_for_runtime_patches_mutated_members_idempotently_and_validates_toml() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"lockdemo\"\nversion = \"0.3.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn f(x: i32) -> i32 { x + 1 }\n").unwrap();
        fs::write(
            ws.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"lockdemo\"\nversion = \"0.3.0\"\n",
        )
        .unwrap();

        let discovered = discover_workspace(&ws, &DiscoverOptions::default()).unwrap();
        let scratch = prepare_scratch(&discovered, &ScratchOptions::default(), None).unwrap();
        let injected = scratch.inject_runtime(&discovered, 4).unwrap();

        scratch
            .patch_lockfile_for_runtime(&discovered, &injected)
            .unwrap();
        let patched_once = fs::read_to_string(scratch.workspace_root().join("Cargo.lock")).unwrap();
        assert!(patched_once.contains("__turtles_runtime"));

        // Second call is idempotent (reusable scratch slot safety).
        scratch
            .patch_lockfile_for_runtime(&discovered, &injected)
            .unwrap();
        let patched_twice =
            fs::read_to_string(scratch.workspace_root().join("Cargo.lock")).unwrap();
        assert_eq!(patched_once, patched_twice);

        // Empty updated_manifests is a clean no-op.
        let mut empty_injected = injected.clone();
        empty_injected.updated_manifests.clear();
        scratch
            .patch_lockfile_for_runtime(&discovered, &empty_injected)
            .unwrap();

        // Malformed Cargo.lock fails closed.
        fs::write(scratch.workspace_root().join("Cargo.lock"), "version = 4\n").unwrap();
        assert!(matches!(
            scratch.patch_lockfile_for_runtime(&discovered, &injected),
            Err(ExecError::ScratchMirror { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn prepare_scratch_mirrors_confined_relative_file_symlink_as_regular_file() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(ws.join("crates/app/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/app\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(ws.join("README.md"), "# shared readme\n").unwrap();
        fs::write(
            ws.join("crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/app/src/lib.rs"),
            "pub const R: &str = include_str!(\"../README.md\");\n",
        )
        .unwrap();
        symlink("../../README.md", ws.join("crates/app/README.md")).unwrap();

        let discovered = discover_workspace(&ws, &DiscoverOptions::default()).unwrap();
        let scratch = prepare_scratch(&discovered, &ScratchOptions::default(), None).unwrap();

        let mirrored_readme = scratch.workspace_root().join("crates/app/README.md");
        let meta = fs::symlink_metadata(&mirrored_readme).unwrap();
        assert!(!meta.file_type().is_symlink());
        assert!(meta.file_type().is_file());
        assert_eq!(
            fs::read_to_string(&mirrored_readme).unwrap(),
            "# shared readme\n"
        );
    }

    #[test]
    fn prepare_scratch_enclosing_layout_mirrors_readonly_assets_and_patches_runtime_and_lockfile() {
        let dir = tempfile::tempdir().unwrap();
        let ceiling = dir.path().join("enclosing");
        let nested = ceiling.join("nested");
        let schemas = ceiling.join("schemas");
        fs::create_dir_all(nested.join("crates/app/src")).unwrap();
        fs::create_dir_all(&schemas).unwrap();
        fs::write(schemas.join("v1.json"), b"{\"ok\":true}\n").unwrap();
        fs::write(
            nested.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/app\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            nested.join("crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            nested.join("crates/app/src/lib.rs"),
            "pub fn f(x: i32) -> i32 { x + 1 }\n",
        )
        .unwrap();
        fs::write(
            nested.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let manifest_rel = WorkspaceRelPath::try_from("nested/Cargo.toml").unwrap();
        let discovered = discover_workspace(
            &ceiling,
            &DiscoverOptions {
                manifest_path: Some(manifest_rel),
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let plan = crate::sibling_assets::validate_and_collect_sibling_assets(
            &ceiling,
            &discovered.root,
            &["../schemas".to_owned()],
            crate::sibling_assets::SiblingAssetCaps::default(),
            None,
        )
        .unwrap()
        .unwrap();

        let scratch = prepare_scratch(
            &discovered,
            &ScratchOptions {
                sibling_assets: Some(plan),
                ..ScratchOptions::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(
            scratch.workspace_root(),
            scratch.scratch_root().join("enclosing/nested")
        );
        assert_eq!(scratch.stats().mirrored_sibling_assets_files, 1);
        assert_eq!(
            fs::read_to_string(scratch.workspace_root().join("../schemas/v1.json")).unwrap(),
            "{\"ok\":true}\n"
        );

        let injected = scratch.inject_runtime(&discovered, 8).unwrap();
        assert!(injected.workspace_exclude_updated);
        let root_toml = fs::read_to_string(scratch.workspace_root().join("Cargo.toml")).unwrap();
        assert!(root_toml.contains("../../__turtles_runtime"));
        let member_toml =
            fs::read_to_string(scratch.workspace_root().join("crates/app/Cargo.toml")).unwrap();
        assert!(member_toml.contains("../../../../__turtles_runtime"));

        scratch
            .patch_lockfile_for_runtime(&discovered, &injected)
            .unwrap();
        let lock_text = fs::read_to_string(scratch.workspace_root().join("Cargo.lock")).unwrap();
        assert!(lock_text.contains("__turtles_runtime"));
    }

    #[test]
    fn v5_11_12_scratch_mirror_filtering_and_root_ignore_fidelity() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(ws.join("src/target")).unwrap();
        fs::create_dir_all(ws.join("sub_ws/target/debug")).unwrap();
        fs::create_dir_all(ws.join("tools/.venv")).unwrap();
        fs::create_dir_all(ws.join("web/node_modules")).unwrap();
        fs::create_dir_all(ws.join("scripts/__pycache__")).unwrap();
        fs::create_dir_all(ws.join("checks/.mypy_cache")).unwrap();
        fs::create_dir_all(ws.join("ignored_gen")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nexclude = [\"sub_ws\"]\n[package]\nname = \"filt\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "pub mod target;\npub fn f() -> i32 { 1 }\n",
        )
        .unwrap();
        fs::write(ws.join("src/target/mod.rs"), "pub fn ok() -> i32 { 2 }\n").unwrap();
        fs::write(
            ws.join("sub_ws/Cargo.toml"),
            "[package]\nname = \"sub_ws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.join("sub_ws/src_note.txt"), "keep").unwrap();
        fs::write(ws.join("sub_ws/target/debug/blob"), vec![0u8; 4096]).unwrap();
        fs::write(ws.join("tools/.venv/bin_py"), "py").unwrap();
        fs::write(ws.join("web/node_modules/pkg.js"), "js").unwrap();
        fs::write(ws.join("scripts/__pycache__/x.pyc"), "pyc").unwrap();
        fs::write(ws.join("checks/.mypy_cache/y.json"), "{}").unwrap();
        fs::write(ws.join("ignored_gen/out.dat"), "gen").unwrap();
        fs::write(ws.join("drop.tmp"), "drop").unwrap();
        fs::write(ws.join(".gitignore"), ".*\ntarget/\nignored_gen/\n*.tmp\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("/nonexistent/outside", ws.join("tools/.venv/lib64")).unwrap();
            symlink("/nonexistent/outside", ws.join("web/node_modules/link")).unwrap();
            symlink("/nonexistent/outside", ws.join("sub_ws/target/debug/link")).unwrap();
            symlink("/nonexistent/outside", ws.join("ignored_gen/link")).unwrap();
        }

        let discovered = discover_workspace(&ws, &DiscoverOptions::default()).unwrap();
        let scratch = prepare_scratch(&discovered, &ScratchOptions::default(), None).unwrap();
        assert!(scratch.workspace_root().join(".gitignore").is_file());
        assert_eq!(
            fs::read_to_string(scratch.workspace_root().join(".gitignore")).unwrap(),
            ".*\ntarget/\nignored_gen/\n*.tmp\n"
        );
        assert!(scratch.workspace_root().join("src/target/mod.rs").is_file());
        assert!(!scratch.workspace_root().join("tools/.venv").exists());
        assert!(!scratch.workspace_root().join("web/node_modules").exists());
        assert!(
            !scratch
                .workspace_root()
                .join("scripts/__pycache__")
                .exists()
        );
        assert!(!scratch.workspace_root().join("checks/.mypy_cache").exists());
        assert!(!scratch.workspace_root().join("sub_ws/target").exists());
        assert!(!scratch.workspace_root().join("ignored_gen").exists());
        assert!(!scratch.workspace_root().join("drop.tmp").exists());
        assert!(scratch.stats().disk_ratio() <= 1.0);

        // Absent root .gitignore succeeds cleanly when ignored_gen/ has no symlinks,
        // and fails closed if ignored_gen/link is no longer ignored.
        fs::remove_file(ws.join(".gitignore")).unwrap();
        #[cfg(unix)]
        {
            assert!(matches!(
                prepare_scratch(&discovered, &ScratchOptions::default(), None),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(ws.join("ignored_gen/link")).unwrap();
        }
        let scratch_no_gi = prepare_scratch(&discovered, &ScratchOptions::default(), None).unwrap();
        assert!(!scratch_no_gi.workspace_root().join(".gitignore").exists());

        // Directory and oversized root .gitignore fail closed (with and without metrics).
        let meter = opentelemetry::global::meter("scratch-filt-test");
        let metrics = ScratchMetrics::new(&meter);
        fs::create_dir(ws.join(".gitignore")).unwrap();
        assert!(matches!(
            prepare_scratch(&discovered, &ScratchOptions::default(), Some(&metrics)),
            Err(ExecError::ScratchMirror { .. })
        ));
        assert!(matches!(
            prepare_scratch(&discovered, &ScratchOptions::default(), None),
            Err(ExecError::ScratchMirror { .. })
        ));
        fs::remove_dir(ws.join(".gitignore")).unwrap();
        fs::write(
            ws.join(".gitignore"),
            vec![b'x'; turtles_model::MAX_CONFIG_BYTES + 1],
        )
        .unwrap();
        assert!(matches!(
            prepare_scratch(&discovered, &ScratchOptions::default(), None),
            Err(ExecError::ScratchMirror { .. })
        ));
        fs::remove_file(ws.join(".gitignore")).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            fs::write(ws.join("real_gi"), "target/\n").unwrap();
            symlink("real_gi", ws.join(".gitignore")).unwrap();
            assert!(matches!(
                prepare_scratch(&discovered, &ScratchOptions::default(), Some(&metrics)),
                Err(ExecError::ScratchMirror { .. })
            ));
            assert!(matches!(
                prepare_scratch(&discovered, &ScratchOptions::default(), None),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(ws.join(".gitignore")).unwrap();

            // Escaping symlink in src/target/ fails closed even when target/ is ignored.
            fs::write(ws.join(".gitignore"), "target/\n").unwrap();
            symlink("/nonexistent/escape", ws.join("src/target/esc.rs")).unwrap();
            assert!(matches!(
                prepare_scratch(&discovered, &ScratchOptions::default(), Some(&metrics)),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(ws.join("src/target/esc.rs")).unwrap();

            // Symlinked nested .gitignore fails closed during walk.
            fs::create_dir_all(ws.join("nested")).unwrap();
            symlink("../real_gi", ws.join("nested/.gitignore")).unwrap();
            assert!(matches!(
                prepare_scratch(&discovered, &ScratchOptions::default(), Some(&metrics)),
                Err(ExecError::ScratchMirror { .. })
            ));
        }
    }

    #[test]
    fn nested_workspace_preserves_dir_toolchain_and_enclosing_siblings() {
        let base = tempfile::tempdir().unwrap();
        let ceiling = base.path().join("repo");
        let nested = ceiling.join("apps/demo");
        let sib_in = ceiling.join("libs/helper");
        let sib_out = base.path().join("external_dep");
        fs::create_dir_all(nested.join("src")).unwrap();
        fs::create_dir_all(sib_in.join("src")).unwrap();
        fs::create_dir_all(sib_out.join("src")).unwrap();
        fs::create_dir_all(ceiling.join("schemas")).unwrap();

        fs::write(
            ceiling.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"stable\"\n",
        )
        .unwrap();
        fs::write(ceiling.join("schemas/cfg.json"), "{}\n").unwrap();
        fs::write(
            sib_in.join("Cargo.toml"),
            "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            sib_in.join("src/lib.rs"),
            "pub const CFG: &str = include_str!(\"../../schemas/cfg.json\");\n",
        )
        .unwrap();
        fs::write(
            sib_out.join("Cargo.toml"),
            "[package]\nname = \"ext\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(sib_out.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
        fs::write(
            nested.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nhelper = { path = \"../../libs/helper\" }\next = { path = \"../../../external_dep\" }\n",
        )
        .unwrap();
        fs::write(
            nested.join("src/lib.rs"),
            "pub fn f() -> i32 { ext::v() }\n",
        )
        .unwrap();

        let ws = discover_workspace(
            &ceiling,
            &DiscoverOptions {
                manifest_path: Some(WorkspaceRelPath::try_from("apps/demo/Cargo.toml").unwrap()),
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        assert_eq!(
            scratch.workspace_root(),
            scratch.scratch_root().join("enclosing/apps/demo")
        );
        assert!(
            scratch
                .scratch_root()
                .join("enclosing/rust-toolchain.toml")
                .is_file()
        );
        let in_sib = ws.siblings.iter().find(|s| s.name == "helper").unwrap();
        let out_sib = ws.siblings.iter().find(|s| s.name == "ext").unwrap();
        assert_eq!(
            scratch.sibling_root(&in_sib.slug),
            scratch.scratch_root().join("enclosing/libs/helper")
        );
        assert_eq!(
            scratch.sibling_root(&out_sib.slug),
            scratch.scratch_root().join("siblings").join(&out_sib.slug)
        );

        let manifest_text =
            fs::read_to_string(scratch.workspace_root().join("Cargo.toml")).unwrap();
        assert!(manifest_text.contains("../../libs/helper"));
        assert!(manifest_text.contains(&format!("../../../siblings/{}", out_sib.slug)));
    }
}
