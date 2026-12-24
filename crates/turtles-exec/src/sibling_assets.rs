//! Confined read-only mirroring, validation, BLAKE3 hashing, and incremental
//! scratch synchronization for explicitly declared extra sibling assets.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use tracing::warn;
use turtles_model::{
    CacheKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, MAX_EXTRA_SIBLING_ASSETS, MAX_SIBLING_ASSET_DEPTH,
    MAX_SIBLING_ASSET_FILES, MAX_SIBLING_ASSET_PATH_BYTES, MAX_SIBLING_ASSET_TOTAL_BYTES,
    PathContainmentError, ReadBoundedError, WorkspaceRelPath, create_confined_dir_all,
    is_symlink_or_reparse, open_confined_dir, open_confined_readonly,
    open_confined_truncate_writable_with_mode, read_bounded, sanitize_diagnostic_fragment,
    scrub_host_path, validate_confined_dir_root, validate_extra_sibling_asset_path,
    validate_no_symlink_components,
};

use crate::ExecError;
use crate::cache::{empty_mirrored_sibling_assets_blake3, hash_mirrored_sibling_assets};
use crate::scratch::{ScratchMetrics, ScratchStats, containment, scratch_io, scratch_mirror};
use crate::workspace::{anchor_absolute, lexical_relative, lexical_resolve};

/// Scratch namespace hosting both the nested workspace mirror and read-only
/// mirrored extra sibling assets when enclosing layout is active.
pub(crate) const ENCLOSING_SCRATCH_SUBDIR: &str = "enclosing";

/// Pre-copy resource caps enforced before and during extra sibling asset
/// validation, hashing, and read-only mirroring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiblingAssetCaps {
    pub max_entries: usize,
    pub max_path_bytes: usize,
    pub max_depth: usize,
    pub max_files: usize,
    pub max_total_bytes: u64,
}

impl Default for SiblingAssetCaps {
    fn default() -> Self {
        Self {
            max_entries: MAX_EXTRA_SIBLING_ASSETS,
            max_path_bytes: MAX_SIBLING_ASSET_PATH_BYTES,
            max_depth: MAX_SIBLING_ASSET_DEPTH,
            max_files: MAX_SIBLING_ASSET_FILES,
            max_total_bytes: MAX_SIBLING_ASSET_TOTAL_BYTES,
        }
    }
}

/// A validated regular file belonging to a declared extra sibling asset,
/// addressed relative to the enclosing confinement ceiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSiblingAssetFile {
    pub rel_in_ceiling: WorkspaceRelPath,
    pub byte_len: u64,
    pub unix_executable: bool,
}

/// Immutable, pre-validated plan for mirroring extra sibling assets read-only
/// beneath `<scratch>/enclosing/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirroredSiblingAssetPlan {
    pub enclosing_ceiling: PathBuf,
    pub workspace_rel_in_ceiling: WorkspaceRelPath,
    pub declared_paths: Vec<String>,
    pub files: Vec<ValidatedSiblingAssetFile>,
    pub total_bytes: u64,
}

impl MirroredSiblingAssetPlan {
    /// Returns the workspace mirror path relative to `<scratch_root>`,
    /// e.g. `enclosing/nested`.
    pub(crate) fn workspace_rel_in_scratch(&self) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(format!(
            "{ENCLOSING_SCRATCH_SUBDIR}/{}",
            self.workspace_rel_in_ceiling.as_str()
        ))
        .expect("enclosing/<workspace_rel_in_ceiling> is always a valid WorkspaceRelPath")
    }
}

fn clean_diag(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

fn reject_confinement(metrics: Option<&ScratchMetrics>, reason: impl Into<String>) -> ExecError {
    let detail = clean_diag(&reason.into());
    if let Some(m) = metrics {
        m.note_confinement_rejected();
    }
    warn!(
        target: "turtles_exec::sibling_assets",
        reason = %detail,
        "extra sibling asset rejected by confinement policy"
    );
    scratch_mirror(detail)
}

fn reject_validation(reason: impl Into<String>) -> ExecError {
    let detail = clean_diag(&reason.into());
    warn!(
        target: "turtles_exec::sibling_assets",
        reason = %detail,
        "extra sibling asset rejected"
    );
    scratch_mirror(detail)
}

pub(crate) fn is_path_equal_or_nested(parent: &str, candidate: &str) -> bool {
    candidate == parent
        || candidate
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn source_file_is_executable(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

/// Validates declared extra sibling assets against `enclosing_ceiling` and
/// `effective_workspace_root` without following symlinks or writing to disk.
///
/// Returns `Ok(None)` when `declared_paths` is empty.
pub fn validate_and_collect_sibling_assets(
    enclosing_ceiling: &Path,
    effective_workspace_root: &Path,
    declared_paths: &[String],
    caps: SiblingAssetCaps,
    metrics: Option<&ScratchMetrics>,
) -> Result<Option<MirroredSiblingAssetPlan>, ExecError> {
    if declared_paths.is_empty() {
        return Ok(None);
    }
    if declared_paths.len() > caps.max_entries {
        return Err(reject_validation(format!(
            "extra_sibling_assets exceeds maximum of {} entries",
            caps.max_entries
        )));
    }

    let ceiling = anchor_absolute(enclosing_ceiling)?;
    let ws_root = anchor_absolute(effective_workspace_root)?;

    if let Err(err) = validate_confined_dir_root(&ceiling) {
        return Err(reject_confinement(
            metrics,
            format!("enclosing confinement root rejected: {err}"),
        ));
    }

    let ws_rel_raw = lexical_relative(&ceiling, &ws_root);
    let workspace_rel_in_ceiling = match ws_rel_raw.as_deref() {
        Some(".") => {
            return Err(reject_confinement(
                metrics,
                "extra_sibling_assets requires --manifest-path pointing to a nested workspace beneath the enclosing invocation root",
            ));
        }
        Some(rel) if rel != ".." && !rel.starts_with("../") => WorkspaceRelPath::try_from(rel)
            .map_err(|err| {
                reject_confinement(
                    metrics,
                    format!("target workspace path inside enclosing root is invalid: {err}"),
                )
            })?,
        _ => {
            return Err(reject_confinement(
                metrics,
                "target workspace root lies outside the enclosing confinement ceiling",
            ));
        }
    };

    if let Err(err) = open_confined_dir(&ceiling, &workspace_rel_in_ceiling) {
        return Err(reject_confinement(
            metrics,
            format!("target workspace path failed no-follow confinement: {err}"),
        ));
    }

    let canonical_declared: Vec<String> = declared_paths
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut collected: BTreeMap<WorkspaceRelPath, ValidatedSiblingAssetFile> = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    for raw in &canonical_declared {
        if raw.len() > caps.max_path_bytes {
            return Err(reject_validation(format!(
                "extra sibling asset path exceeds maximum of {} bytes",
                caps.max_path_bytes
            )));
        }
        if let Err(err) = validate_extra_sibling_asset_path(raw) {
            return Err(reject_validation(format!(
                "extra sibling asset path rejected: {err}"
            )));
        }

        let Some(resolved) = lexical_resolve(&ws_root, raw) else {
            return Err(reject_confinement(
                metrics,
                format!("extra sibling asset '{raw}' escapes the filesystem root"),
            ));
        };

        let asset_rel = match lexical_relative(&ceiling, &resolved).as_deref() {
            Some(rel) if rel != "." && rel != ".." && !rel.starts_with("../") => {
                WorkspaceRelPath::try_from(rel).map_err(|err| {
                    reject_confinement(
                        metrics,
                        format!("extra sibling asset '{raw}' resolved to invalid path: {err}"),
                    )
                })?
            }
            _ => {
                return Err(reject_confinement(
                    metrics,
                    format!(
                        "extra sibling asset '{raw}' escapes the enclosing confinement ceiling"
                    ),
                ));
            }
        };

        if is_path_equal_or_nested(workspace_rel_in_ceiling.as_str(), asset_rel.as_str())
            || is_path_equal_or_nested(asset_rel.as_str(), workspace_rel_in_ceiling.as_str())
        {
            return Err(reject_confinement(
                metrics,
                format!(
                    "extra sibling asset '{raw}' overlaps or encloses the target workspace; sibling assets must be strictly disjoint"
                ),
            ));
        }

        let asset_abs = match validate_no_symlink_components(&ceiling, &asset_rel) {
            Ok(abs) => abs,
            Err(err @ PathContainmentError::SymlinkDetected { .. }) => {
                return Err(reject_confinement(
                    metrics,
                    format!("extra sibling asset '{raw}' rejected: {err}"),
                ));
            }
            Err(err) => {
                return Err(reject_validation(format!(
                    "extra sibling asset '{raw}' rejected: {err}"
                )));
            }
        };

        let meta = match fs::symlink_metadata(&asset_abs) {
            Ok(meta) => meta,
            Err(err) => {
                return Err(reject_validation(format!(
                    "extra sibling asset '{raw}' unreadable: {}",
                    err.kind()
                )));
            }
        };

        if meta.file_type().is_file() {
            record_validated_file(
                &ceiling,
                &asset_rel,
                caps,
                metrics,
                &mut collected,
                &mut total_bytes,
            )?;
        } else if meta.file_type().is_dir() {
            open_confined_dir(&ceiling, &asset_rel).map_err(|err| {
                reject_confinement(
                    metrics,
                    format!(
                        "extra sibling asset '{}' rejected: {err}",
                        asset_rel.as_str()
                    ),
                )
            })?;
            collect_dir_files(
                &ceiling,
                &asset_abs,
                &asset_rel,
                caps,
                metrics,
                &mut collected,
                &mut total_bytes,
            )?;
        } else {
            return Err(reject_confinement(
                metrics,
                format!(
                    "extra sibling asset '{}' is not a regular file or directory",
                    asset_rel.as_str()
                ),
            ));
        }
    }

    Ok(Some(MirroredSiblingAssetPlan {
        enclosing_ceiling: ceiling,
        workspace_rel_in_ceiling,
        declared_paths: canonical_declared,
        files: collected.into_values().collect(),
        total_bytes,
    }))
}

fn record_validated_file(
    ceiling: &Path,
    file_rel: &WorkspaceRelPath,
    caps: SiblingAssetCaps,
    metrics: Option<&ScratchMetrics>,
    collected: &mut BTreeMap<WorkspaceRelPath, ValidatedSiblingAssetFile>,
    total_bytes: &mut u64,
) -> Result<(), ExecError> {
    if collected.contains_key(file_rel) {
        return Ok(());
    }
    let file = match open_confined_readonly(ceiling, file_rel) {
        Ok(file) => file,
        Err(err @ PathContainmentError::SymlinkDetected { .. }) => {
            return Err(reject_confinement(
                metrics,
                format!(
                    "extra sibling asset '{}' rejected: {err}",
                    file_rel.as_str()
                ),
            ));
        }
        Err(err) => {
            return Err(reject_validation(format!(
                "extra sibling asset '{}' rejected: {err}",
                file_rel.as_str()
            )));
        }
    };
    let meta = file.metadata().map_err(|err| {
        reject_validation(format!(
            "extra sibling asset '{}' metadata error: {}",
            file_rel.as_str(),
            err.kind()
        ))
    })?;

    if collected.len() >= caps.max_files {
        return Err(reject_validation(format!(
            "extra sibling assets exceed maximum of {} files",
            caps.max_files
        )));
    }
    let byte_len = meta.len();
    let next_total = total_bytes.saturating_add(byte_len);
    if next_total > caps.max_total_bytes {
        return Err(reject_validation(format!(
            "extra sibling assets exceed maximum total size of {} bytes",
            caps.max_total_bytes
        )));
    }

    *total_bytes = next_total;
    collected.insert(
        file_rel.clone(),
        ValidatedSiblingAssetFile {
            rel_in_ceiling: file_rel.clone(),
            byte_len,
            unix_executable: source_file_is_executable(&meta),
        },
    );
    Ok(())
}

fn collect_dir_files(
    ceiling: &Path,
    root_abs: &Path,
    root_rel: &WorkspaceRelPath,
    caps: SiblingAssetCaps,
    metrics: Option<&ScratchMetrics>,
    collected: &mut BTreeMap<WorkspaceRelPath, ValidatedSiblingAssetFile>,
    total_bytes: &mut u64,
) -> Result<(), ExecError> {
    let mut stack: Vec<(PathBuf, String, usize)> =
        vec![(root_abs.to_path_buf(), root_rel.as_str().to_owned(), 0)];

    while let Some((dir, rel, depth)) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => return Err(scratch_io(scrub_host_path(&dir, ceiling), &err)),
        };

        let mut child_names = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => return Err(scratch_io(scrub_host_path(&dir, ceiling), &err)),
            };
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return Err(reject_confinement(
                    metrics,
                    "extra sibling asset contains non-UTF-8 entry name",
                ));
            };
            child_names.push(name);
        }
        child_names.sort();

        for name in child_names {
            let full = dir.join(&name);
            let child_rel_str = format!("{rel}/{name}");
            let meta = match fs::symlink_metadata(&full) {
                Ok(meta) => meta,
                Err(err) => return Err(scratch_io(scrub_host_path(&full, ceiling), &err)),
            };
            if is_symlink_or_reparse(&meta) {
                return Err(reject_confinement(
                    metrics,
                    format!(
                        "symlink or reparse point rejected at extra sibling asset '{child_rel_str}'"
                    ),
                ));
            }
            let child_rel = WorkspaceRelPath::try_from(child_rel_str.as_str())
                .map_err(|err| reject_confinement(metrics, err.to_string()))?;

            if meta.file_type().is_dir() {
                let next_depth = depth + 1;
                if next_depth > caps.max_depth {
                    return Err(reject_validation(format!(
                        "extra sibling asset directory depth exceeded {}",
                        caps.max_depth
                    )));
                }
                if let Err(err) = open_confined_dir(ceiling, &child_rel) {
                    return Err(reject_confinement(
                        metrics,
                        format!(
                            "extra sibling asset directory '{}' rejected: {err}",
                            child_rel.as_str()
                        ),
                    ));
                }
                stack.push((full, child_rel_str, next_depth));
            } else if meta.file_type().is_file() {
                record_validated_file(ceiling, &child_rel, caps, metrics, collected, total_bytes)?;
            } else {
                return Err(reject_confinement(
                    metrics,
                    format!(
                        "extra sibling asset '{}' is not a regular file or directory",
                        child_rel.as_str()
                    ),
                ));
            }
        }
    }

    Ok(())
}

fn read_validated_asset_bytes(
    ceiling: &Path,
    file_rel: &WorkspaceRelPath,
    remaining_budget: u64,
    caps: SiblingAssetCaps,
    metrics: Option<&ScratchMetrics>,
) -> Result<Vec<u8>, ExecError> {
    let mut file = match open_confined_readonly(ceiling, file_rel) {
        Ok(file) => file,
        Err(
            err @ (PathContainmentError::SymlinkDetected { .. }
            | PathContainmentError::NotAFile { .. }
            | PathContainmentError::NotADirectory { .. }),
        ) => {
            return Err(reject_confinement(
                metrics,
                format!(
                    "extra sibling asset '{}' rejected: {err}",
                    file_rel.as_str()
                ),
            ));
        }
        Err(err) => return Err(containment(err)),
    };

    let limit = usize::try_from(remaining_budget).unwrap_or(usize::MAX);
    match read_bounded(&mut file, limit) {
        Ok(bytes) => Ok(bytes),
        Err(ReadBoundedError::LimitExceeded { .. }) => Err(reject_validation(format!(
            "extra sibling assets exceed maximum total size of {} bytes",
            caps.max_total_bytes
        ))),
        Err(ReadBoundedError::Io { kind }) => Err(ExecError::ScratchIo {
            path: file_rel.as_str().to_owned(),
            kind,
        }),
        Err(ReadBoundedError::InvalidUtf8) => unreachable!("read_bounded does not check UTF-8"),
    }
}

/// Computes the deterministic BLAKE3 digest over validated mirrored sibling assets
/// by re-opening every file no-follow with bounded reads.
///
/// Returns [`empty_mirrored_sibling_assets_blake3`] when `plan` is `None`.
pub fn hash_validated_sibling_assets(
    plan: Option<&MirroredSiblingAssetPlan>,
    caps: SiblingAssetCaps,
    metrics: Option<&ScratchMetrics>,
) -> Result<CacheKey, ExecError> {
    let Some(plan) = plan else {
        return Ok(empty_mirrored_sibling_assets_blake3());
    };

    if let Err(err) = validate_confined_dir_root(&plan.enclosing_ceiling) {
        return Err(reject_confinement(
            metrics,
            format!("enclosing confinement root rejected: {err}"),
        ));
    }
    if plan.files.len() > caps.max_files {
        return Err(reject_validation(format!(
            "extra sibling assets exceed maximum of {} files",
            caps.max_files
        )));
    }

    let mut total_bytes: u64 = 0;
    let mut entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(plan.files.len());
    for file_entry in &plan.files {
        let remaining = caps.max_total_bytes.saturating_sub(total_bytes);
        let bytes = read_validated_asset_bytes(
            &plan.enclosing_ceiling,
            &file_entry.rel_in_ceiling,
            remaining,
            caps,
            metrics,
        )?;
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        entries.push((file_entry.rel_in_ceiling.as_str().to_owned(), bytes));
    }

    Ok(hash_mirrored_sibling_assets(&entries))
}

#[cfg(unix)]
fn readonly_unix_mode(unix_executable: bool) -> u32 {
    if unix_executable { 0o500 } else { 0o400 }
}

fn set_open_file_readonly(
    file: &fs::File,
    rel: &WorkspaceRelPath,
    unix_executable: bool,
) -> Result<(), ExecError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = readonly_unix_mode(unix_executable);
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|err| scratch_io(rel.as_str(), &err))?;
    }
    #[cfg(not(unix))]
    {
        let _ = unix_executable;
        let mut perms = file
            .metadata()
            .map_err(|err| scratch_io(rel.as_str(), &err))?
            .permissions();
        perms.set_readonly(true);
        file.set_permissions(perms)
            .map_err(|err| scratch_io(rel.as_str(), &err))?;
    }
    Ok(())
}

pub(crate) fn mirrored_file_mode_matches(
    file: &fs::File,
    unix_executable: bool,
) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let actual = file.metadata()?.permissions().mode() & 0o7777;
        Ok(actual == readonly_unix_mode(unix_executable))
    }
    #[cfg(not(unix))]
    {
        let _ = unix_executable;
        Ok(file.metadata()?.permissions().readonly())
    }
}

fn make_regular_file_writable_no_follow(
    path: &Path,
    scrub_base: &Path,
    meta: &fs::Metadata,
) -> Result<(), ExecError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o200) == 0 {
            let rel = WorkspaceRelPath::try_from(scrub_host_path(path, scrub_base))
                .map_err(containment)?;
            let file = open_confined_readonly(scrub_base, &rel).map_err(containment)?;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    {
        if meta.permissions().readonly() {
            let mut perms = meta.permissions();
            // Non-Unix teardown: clear DOS FILE_ATTRIBUTE_READONLY on confined scratch copies
            // immediately prior to removal (Unix uses explicit owner-write mode 0o600 above).
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(path, perms)
                .map_err(|err| scratch_io(scrub_host_path(path, scrub_base), &err))?;
        }
    }
    Ok(())
}

fn walk_confined_teardown(
    root: &Path,
    scrub_base: &Path,
    remove: bool,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    let meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(scratch_io(scrub_host_path(root, scrub_base), &err)),
    };
    if is_symlink_or_reparse(&meta) {
        return Err(reject_confinement(
            metrics,
            format!(
                "symlink or reparse point rejected at '{}'",
                scrub_host_path(root, scrub_base)
            ),
        ));
    }
    if !meta.file_type().is_dir() {
        make_regular_file_writable_no_follow(root, scrub_base, &meta)?;
        if remove {
            fs::remove_file(root)
                .map_err(|err| scratch_io(scrub_host_path(root, scrub_base), &err))?;
        }
        return Ok(());
    }

    let mut stack = vec![root.to_path_buf()];
    let mut dirs_postorder = Vec::new();
    while let Some(dir) = stack.pop() {
        if remove {
            dirs_postorder.push(dir.clone());
        }
        let entries = fs::read_dir(&dir)
            .map_err(|err| scratch_io(scrub_host_path(&dir, scrub_base), &err))?;
        for entry in entries {
            let entry = entry.map_err(|err| scratch_io(scrub_host_path(&dir, scrub_base), &err))?;
            let full = entry.path();
            let child_meta = fs::symlink_metadata(&full)
                .map_err(|err| scratch_io(scrub_host_path(&full, scrub_base), &err))?;
            if is_symlink_or_reparse(&child_meta) {
                return Err(reject_confinement(
                    metrics,
                    format!(
                        "symlink or reparse point rejected at '{}'",
                        scrub_host_path(&full, scrub_base)
                    ),
                ));
            }
            if child_meta.file_type().is_dir() {
                stack.push(full);
            } else {
                make_regular_file_writable_no_follow(&full, scrub_base, &child_meta)?;
                if remove {
                    fs::remove_file(&full)
                        .map_err(|err| scratch_io(scrub_host_path(&full, scrub_base), &err))?;
                }
            }
        }
    }

    for dir in dirs_postorder.into_iter().rev() {
        fs::remove_dir(&dir).map_err(|err| scratch_io(scrub_host_path(&dir, scrub_base), &err))?;
    }
    Ok(())
}

/// Clears read-only attributes on regular files inside `root` without following
/// symlinks or reparse points so teardown or confined pruning succeeds on every OS.
pub(crate) fn clear_readonly_for_teardown(
    root: &Path,
    scrub_base: &Path,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    walk_confined_teardown(root, scrub_base, false, metrics)
}

pub(crate) fn remove_confined_asset_tree(
    root: &Path,
    scrub_base: &Path,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    walk_confined_teardown(root, scrub_base, true, metrics)
}

fn ensure_enclosing_parent_dirs_0700(
    scratch_root: &Path,
    dest_rel: &WorkspaceRelPath,
) -> Result<(), ExecError> {
    if let Some(parent_rel) = dest_rel.parent() {
        create_confined_dir_all(scratch_root, &parent_rel).map_err(containment)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut cur = scratch_root.to_path_buf();
            for seg in parent_rel.segments() {
                cur.push(seg);
                let rel_cur = WorkspaceRelPath::try_from(scrub_host_path(&cur, scratch_root))
                    .map_err(containment)?;
                let _ = open_confined_dir(scratch_root, &rel_cur).map_err(containment)?;
                let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(0o700));
            }
        }
    }
    Ok(())
}

pub(crate) fn write_readonly_mirrored_file(
    scratch_root: &Path,
    dest_rel: &WorkspaceRelPath,
    bytes: &[u8],
    unix_executable: bool,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    ensure_enclosing_parent_dirs_0700(scratch_root, dest_rel)?;
    let dest_abs = dest_rel.to_confined_path(scratch_root);
    remove_confined_asset_tree(&dest_abs, scratch_root, metrics)?;

    let mut dst = open_confined_truncate_writable_with_mode(scratch_root, dest_rel, 0o600)
        .map_err(containment)?;
    dst.write_all(bytes)
        .map_err(|err| scratch_io(dest_rel.as_str(), &err))?;
    set_open_file_readonly(&dst, dest_rel, unix_executable)?;
    Ok(())
}

/// Copies all validated sibling assets read-only under `<scratch_root>/enclosing/`.
pub(crate) fn copy_mirrored_sibling_assets(
    scratch_root: &Path,
    plan: &MirroredSiblingAssetPlan,
    caps: SiblingAssetCaps,
    stats: &mut ScratchStats,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    let mut total_bytes: u64 = 0;
    for file_entry in &plan.files {
        let remaining = caps.max_total_bytes.saturating_sub(total_bytes);
        let bytes = read_validated_asset_bytes(
            &plan.enclosing_ceiling,
            &file_entry.rel_in_ceiling,
            remaining,
            caps,
            metrics,
        )?;
        let dest_rel = WorkspaceRelPath::try_from(format!(
            "{ENCLOSING_SCRATCH_SUBDIR}/{}",
            file_entry.rel_in_ceiling.as_str()
        ))
        .map_err(containment)?;
        write_readonly_mirrored_file(
            scratch_root,
            &dest_rel,
            &bytes,
            file_entry.unix_executable,
            metrics,
        )?;
        let len = bytes.len() as u64;
        total_bytes = total_bytes.saturating_add(len);
        stats.files_copied += 1;
        stats.mirrored_sibling_assets_files += 1;
        stats.source_bytes += len;
        stats.scratch_bytes += len;
    }
    Ok(())
}

fn add_ancestor_dirs(live_dirs: &mut BTreeSet<String>, rel_str: &str) {
    let mut prefix = String::new();
    let mut parts = rel_str.split('/').peekable();
    while let Some(seg) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        live_dirs.insert(prefix.clone());
    }
}

/// Prunes stale entries under `<scratch_root>/enclosing/` while preserving the
/// workspace mirror, declared live extra sibling assets, enclosing-staged Cargo
/// sibling subtrees, and enclosing `rust-toolchain*` files.
pub(crate) fn prune_enclosing_stale_entries(
    scratch_root: &Path,
    ws_rel_str: &str,
    live_asset_files: &BTreeSet<String>,
    preserved_enclosing_subtrees: &BTreeSet<String>,
    preserved_enclosing_files: &BTreeSet<String>,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    let enclosing_rel =
        WorkspaceRelPath::try_from(ENCLOSING_SCRATCH_SUBDIR).map_err(containment)?;
    create_confined_dir_all(scratch_root, &enclosing_rel).map_err(containment)?;
    let enclosing_root = enclosing_rel.to_confined_path(scratch_root);

    let mut live_dirs: BTreeSet<String> = BTreeSet::new();
    add_ancestor_dirs(&mut live_dirs, ws_rel_str);
    for file in live_asset_files {
        add_ancestor_dirs(&mut live_dirs, file);
    }
    for sub in preserved_enclosing_subtrees {
        add_ancestor_dirs(&mut live_dirs, sub);
    }
    for file in preserved_enclosing_files {
        add_ancestor_dirs(&mut live_dirs, file);
    }

    let mut dirs_to_visit: Vec<(PathBuf, String)> = vec![(enclosing_root, String::new())];
    let mut stale_dirs: Vec<PathBuf> = Vec::new();
    while let Some((dir, rel)) = dirs_to_visit.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => return Err(scratch_io(scrub_host_path(&dir, scratch_root), &err)),
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => return Err(scratch_io(scrub_host_path(&dir, scratch_root), &err)),
            };
            let full = entry.path();
            let meta = match fs::symlink_metadata(&full) {
                Ok(meta) => meta,
                Err(err) => return Err(scratch_io(scrub_host_path(&full, scratch_root), &err)),
            };
            if is_symlink_or_reparse(&meta) {
                return Err(reject_confinement(
                    metrics,
                    format!(
                        "symlink or reparse point rejected at '{}'",
                        scrub_host_path(&full, scratch_root)
                    ),
                ));
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return Err(reject_confinement(
                    metrics,
                    "non-UTF-8 entry inside mirrored sibling assets directory",
                ));
            };
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            if child_rel == ws_rel_str || preserved_enclosing_subtrees.contains(&child_rel) {
                continue;
            }
            if meta.file_type().is_dir() {
                if live_dirs.contains(&child_rel) {
                    dirs_to_visit.push((full, child_rel));
                } else {
                    stale_dirs.push(full);
                }
            } else if !live_asset_files.contains(&child_rel)
                && !preserved_enclosing_files.contains(&child_rel)
            {
                remove_confined_asset_tree(&full, scratch_root, metrics)?;
            }
        }
    }
    for dir in stale_dirs {
        remove_confined_asset_tree(&dir, scratch_root, metrics)?;
    }

    Ok(())
}

/// Incrementally synchronizes read-only mirrored sibling assets under
/// `<scratch_root>/enclosing/` while leaving the workspace mirror subtree,
/// enclosing-staged Cargo siblings, and enclosing toolchain files untouched,
/// preserving mtimes on unchanged files, rewriting modified files cleanly,
/// pruning stale mirrored assets, and rejecting runtime symlinks.
pub(crate) fn sync_mirrored_sibling_assets_incremental(
    scratch_root: &Path,
    plan: &MirroredSiblingAssetPlan,
    caps: SiblingAssetCaps,
    preserved_enclosing_subtrees: &BTreeSet<String>,
    preserved_enclosing_files: &BTreeSet<String>,
    stats: &mut ScratchStats,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    let enclosing_rel =
        WorkspaceRelPath::try_from(ENCLOSING_SCRATCH_SUBDIR).map_err(containment)?;
    create_confined_dir_all(scratch_root, &enclosing_rel).map_err(containment)?;

    let mut live_files: BTreeSet<String> = BTreeSet::new();

    let mut total_bytes: u64 = 0;
    for file_entry in &plan.files {
        let rel_in_enclosing = file_entry.rel_in_ceiling.as_str();
        live_files.insert(rel_in_enclosing.to_owned());

        let remaining = caps.max_total_bytes.saturating_sub(total_bytes);
        let bytes = read_validated_asset_bytes(
            &plan.enclosing_ceiling,
            &file_entry.rel_in_ceiling,
            remaining,
            caps,
            metrics,
        )?;
        let len = bytes.len() as u64;
        total_bytes = total_bytes.saturating_add(len);

        let dest_rel =
            WorkspaceRelPath::try_from(format!("{ENCLOSING_SCRATCH_SUBDIR}/{rel_in_enclosing}"))
                .map_err(containment)?;
        let dest_abs = dest_rel.to_confined_path(scratch_root);

        let mut unchanged = false;
        match fs::symlink_metadata(&dest_abs) {
            Ok(dst_meta) => {
                if is_symlink_or_reparse(&dst_meta) {
                    return Err(reject_confinement(
                        metrics,
                        format!(
                            "symlink or reparse point rejected at '{}'",
                            dest_rel.as_str()
                        ),
                    ));
                }
                if dst_meta.file_type().is_file() && dst_meta.len() == len {
                    let mut existing =
                        open_confined_readonly(scratch_root, &dest_rel).map_err(containment)?;
                    let mode_ok = mirrored_file_mode_matches(&existing, file_entry.unix_executable)
                        .map_err(|err| scratch_io(dest_rel.as_str(), &err))?;
                    if mode_ok {
                        let mut existing_bytes = Vec::with_capacity(bytes.len());
                        existing
                            .read_to_end(&mut existing_bytes)
                            .map_err(|err| scratch_io(dest_rel.as_str(), &err))?;
                        if existing_bytes == bytes {
                            unchanged = true;
                        }
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(scratch_io(dest_rel.as_str(), &err)),
        }

        if unchanged {
            stats.mirrored_sibling_assets_files += 1;
            stats.source_bytes += len;
            stats.scratch_bytes += len;
        } else {
            write_readonly_mirrored_file(
                scratch_root,
                &dest_rel,
                &bytes,
                file_entry.unix_executable,
                metrics,
            )?;
            stats.files_copied += 1;
            stats.mirrored_sibling_assets_files += 1;
            stats.source_bytes += len;
            stats.scratch_bytes += len;
        }
    }

    prune_enclosing_stale_entries(
        scratch_root,
        plan.workspace_rel_in_ceiling.as_str(),
        &live_files,
        preserved_enclosing_subtrees,
        preserved_enclosing_files,
        metrics,
    )
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::sync::{Arc, Weak};
    use std::time::Duration;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::error::OTelSdkResult;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
    use opentelemetry_sdk::metrics::reader::MetricReader;
    use opentelemetry_sdk::metrics::{
        InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
    };

    use super::{
        SiblingAssetCaps, clear_readonly_for_teardown, copy_mirrored_sibling_assets,
        hash_validated_sibling_assets, sync_mirrored_sibling_assets_incremental,
        validate_and_collect_sibling_assets,
    };
    use crate::cache::empty_mirrored_sibling_assets_blake3;
    use crate::scratch::{ScratchMetrics, ScratchStats};

    #[derive(Debug, Clone)]
    struct TestManualReader(Arc<ManualReader>);

    impl TestManualReader {
        fn new() -> Self {
            Self(Arc::new(ManualReader::builder().build()))
        }

        fn counter_sum(&self, metric_name: &str) -> u64 {
            let mut rm = ResourceMetrics::default();
            self.collect(&mut rm).unwrap();
            let mut total = 0u64;
            for scope in rm.scope_metrics() {
                for metric in scope.metrics() {
                    if metric.name() == metric_name
                        && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
                    {
                        for dp in sum.data_points() {
                            total += dp.value();
                        }
                    }
                }
            }
            total
        }
    }

    impl MetricReader for TestManualReader {
        fn register_pipeline(&self, pipeline: Weak<Pipeline>) {
            self.0.register_pipeline(pipeline);
        }

        fn collect(&self, rm: &mut ResourceMetrics) -> OTelSdkResult {
            self.0.collect(rm)
        }

        fn force_flush(&self) -> OTelSdkResult {
            self.0.force_flush()
        }

        fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
            self.0.shutdown_with_timeout(timeout)
        }

        fn temporality(&self, kind: InstrumentKind) -> Temporality {
            self.0.temporality(kind)
        }
    }

    fn make_metrics() -> (TestManualReader, SdkMeterProvider, ScratchMetrics) {
        let reader = TestManualReader::new();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader.clone())
            .build();
        let metrics = ScratchMetrics::new(&provider.meter("turtles-exec"));
        (reader, provider, metrics)
    }

    #[test]
    fn collects_hashes_copies_syncs_and_prunes_readonly_sibling_assets() {
        let dir = tempfile::tempdir().unwrap();
        let ceiling = dir.path().join("enclosing");
        let ws = ceiling.join("nested");
        let schemas = ceiling.join("schemas");
        let fixtures = ceiling.join("fixtures/sub");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&schemas).unwrap();
        fs::create_dir_all(&fixtures).unwrap();
        fs::write(schemas.join("v1.json"), b"{\"v\":1}\n").unwrap();
        fs::write(fixtures.join("tool.sh"), b"#!/bin/sh\necho hi\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(fixtures.join("tool.sh"), fs::Permissions::from_mode(0o755))
                .unwrap();
        }

        // Empty list returns None and empty sentinel hash.
        let empty = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &[],
            SiblingAssetCaps::default(),
            None,
        )
        .unwrap();
        assert!(empty.is_none());
        assert_eq!(
            hash_validated_sibling_assets(None, SiblingAssetCaps::default(), None).unwrap(),
            empty_mirrored_sibling_assets_blake3()
        );

        let declared = vec![
            "../schemas/v1.json".to_owned(),
            "../fixtures".to_owned(),
            "../schemas/v1.json".to_owned(), // duplicate entry deduplicated
        ];
        let plan = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &declared,
            SiblingAssetCaps::default(),
            None,
        )
        .unwrap()
        .expect("expected mirrored plan");
        assert_eq!(plan.workspace_rel_in_ceiling.as_str(), "nested");
        assert_eq!(plan.workspace_rel_in_scratch().as_str(), "enclosing/nested");
        assert_eq!(plan.files.len(), 2);

        let hash_before =
            hash_validated_sibling_assets(Some(&plan), SiblingAssetCaps::default(), None).unwrap();
        assert_ne!(hash_before, empty_mirrored_sibling_assets_blake3());

        // Copy read-only into scratch_root/enclosing/.
        let scratch = tempfile::tempdir().unwrap();
        fs::create_dir_all(scratch.path().join("enclosing/nested")).unwrap();
        fs::write(scratch.path().join("enclosing/nested/keep.txt"), b"ws-file").unwrap();
        let mut stats = ScratchStats::default();
        copy_mirrored_sibling_assets(
            scratch.path(),
            &plan,
            SiblingAssetCaps::default(),
            &mut stats,
            None,
        )
        .unwrap();
        assert_eq!(stats.mirrored_sibling_assets_files, 2);

        let mirrored_json = scratch.path().join("enclosing/schemas/v1.json");
        let mirrored_sh = scratch.path().join("enclosing/fixtures/sub/tool.sh");
        assert_eq!(fs::read(&mirrored_json).unwrap(), b"{\"v\":1}\n");
        assert_eq!(fs::read(&mirrored_sh).unwrap(), b"#!/bin/sh\necho hi\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::symlink_metadata(&mirrored_json)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o400
            );
            assert_eq!(
                fs::symlink_metadata(&mirrored_sh)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o500
            );
        }

        // Incremental sync with no changes skips rewriting (files_copied == 0).
        let empty = std::collections::BTreeSet::new();
        let mut sync_stats = ScratchStats::default();
        sync_mirrored_sibling_assets_incremental(
            scratch.path(),
            &plan,
            SiblingAssetCaps::default(),
            &empty,
            &empty,
            &mut sync_stats,
            None,
        )
        .unwrap();
        assert_eq!(sync_stats.files_copied, 0);
        assert_eq!(sync_stats.mirrored_sibling_assets_files, 2);

        // Edit mirrored asset -> hash changes & incremental sync rewrites cleanly.
        fs::write(schemas.join("v1.json"), b"{\"v\":2}\n").unwrap();
        let hash_after =
            hash_validated_sibling_assets(Some(&plan), SiblingAssetCaps::default(), None).unwrap();
        assert_ne!(hash_before, hash_after);

        let mut edit_stats = ScratchStats::default();
        sync_mirrored_sibling_assets_incremental(
            scratch.path(),
            &plan,
            SiblingAssetCaps::default(),
            &empty,
            &empty,
            &mut edit_stats,
            None,
        )
        .unwrap();
        assert_eq!(edit_stats.files_copied, 1);
        assert_eq!(fs::read(&mirrored_json).unwrap(), b"{\"v\":2}\n");

        // Remove `../fixtures` from declared list -> incremental sync prunes stale dir while preserving workspace subtree.
        let plan_shrunk = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &["../schemas/v1.json".to_owned()],
            SiblingAssetCaps::default(),
            None,
        )
        .unwrap()
        .unwrap();
        let mut prune_stats = ScratchStats::default();
        sync_mirrored_sibling_assets_incremental(
            scratch.path(),
            &plan_shrunk,
            SiblingAssetCaps::default(),
            &empty,
            &empty,
            &mut prune_stats,
            None,
        )
        .unwrap();
        assert!(!scratch.path().join("enclosing/fixtures").exists());
        assert_eq!(
            fs::read(scratch.path().join("enclosing/nested/keep.txt")).unwrap(),
            b"ws-file"
        );

        clear_readonly_for_teardown(&scratch.path().join("enclosing"), scratch.path(), None)
            .unwrap();
    }

    #[test]
    fn rejects_confinement_escapes_without_manifest_path_overlaps_and_caps() {
        let dir = tempfile::tempdir().unwrap();
        let ceiling = dir.path().join("enclosing");
        let ws = ceiling.join("nested");
        let outside = dir.path().join("outside");
        fs::create_dir_all(ws.join("inside")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"secret").unwrap();
        fs::write(ws.join("inside/a.txt"), b"in-ws").unwrap();
        fs::create_dir_all(ceiling.join("assets/a/b/c")).unwrap();
        fs::write(ceiling.join("assets/a/b/c/deep.txt"), b"1234567890").unwrap();
        fs::write(ceiling.join("assets/one.txt"), b"12345").unwrap();
        fs::write(ceiling.join("assets/two.txt"), b"67890").unwrap();

        let (reader, _provider, metrics) = make_metrics();

        // 1. Without --manifest-path (ws == ceiling): clear, unambiguous diagnostic + confinement metric.
        let err = validate_and_collect_sibling_assets(
            &ceiling,
            &ceiling,
            &["../outside/secret.txt".to_owned()],
            SiblingAssetCaps::default(),
            Some(&metrics),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("--manifest-path"),
            "expected unambiguous --manifest-path guidance, got: {err}"
        );

        // 2. Escape above enclosing ceiling.
        let err = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &["../../outside/secret.txt".to_owned()],
            SiblingAssetCaps::default(),
            Some(&metrics),
        )
        .unwrap_err();
        assert!(err.to_string().contains("ceiling"));

        // 3. Disjointness: inside workspace, equal to workspace, or ancestor of workspace.
        for bad in ["inside/a.txt", "../nested", "."] {
            let err = validate_and_collect_sibling_assets(
                &ceiling,
                &ws,
                &[bad.to_owned()],
                SiblingAssetCaps::default(),
                Some(&metrics),
            )
            .unwrap_err();
            assert!(!err.to_string().is_empty());
        }

        // 4. Cap enforcement: max_entries, max_path_bytes, max_depth, max_files, max_total_bytes.
        let err = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &[
                "../assets/one.txt".to_owned(),
                "../assets/two.txt".to_owned(),
            ],
            SiblingAssetCaps {
                max_entries: 1,
                ..SiblingAssetCaps::default()
            },
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("maximum of 1 entries"));

        let err = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &["../assets/one.txt".to_owned()],
            SiblingAssetCaps {
                max_path_bytes: 5,
                ..SiblingAssetCaps::default()
            },
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("maximum of 5 bytes"));

        let err = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &["../assets".to_owned()],
            SiblingAssetCaps {
                max_depth: 2,
                ..SiblingAssetCaps::default()
            },
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("depth exceeded 2"));

        let err = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &["../assets".to_owned()],
            SiblingAssetCaps {
                max_files: 2,
                ..SiblingAssetCaps::default()
            },
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("maximum of 2 files"));

        let err = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &["../assets".to_owned()],
            SiblingAssetCaps {
                max_total_bytes: 12,
                ..SiblingAssetCaps::default()
            },
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("maximum total size of 12 bytes"));

        assert!(reader.counter_sum("exec.scratch.confinement_rejected_total") >= 3);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_at_validation_hash_copy_and_runtime_swap() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let ceiling = dir.path().join("enclosing");
        let ws = ceiling.join("nested");
        let assets = ceiling.join("assets");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&assets).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"top-secret").unwrap();
        fs::write(assets.join("real.txt"), b"ok").unwrap();
        symlink(outside.join("secret.txt"), assets.join("link.txt")).unwrap();

        let (reader, _provider, metrics) = make_metrics();

        // Pre-copy symlink rejection.
        let err = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &["../assets/link.txt".to_owned()],
            SiblingAssetCaps::default(),
            Some(&metrics),
        )
        .unwrap_err();
        assert!(err.to_string().contains("symlink"));

        // Nested directory symlink rejection.
        let err = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &["../assets".to_owned()],
            SiblingAssetCaps::default(),
            Some(&metrics),
        )
        .unwrap_err();
        assert!(err.to_string().contains("symlink"));

        // Runtime-generated symlink swap after validation fails closed during hashing & copying.
        fs::remove_file(assets.join("link.txt")).unwrap();
        let plan = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &["../assets/real.txt".to_owned()],
            SiblingAssetCaps::default(),
            Some(&metrics),
        )
        .unwrap()
        .unwrap();
        fs::remove_file(assets.join("real.txt")).unwrap();
        symlink(outside.join("secret.txt"), assets.join("real.txt")).unwrap();

        let before = reader.counter_sum("exec.scratch.confinement_rejected_total");
        assert!(
            hash_validated_sibling_assets(Some(&plan), SiblingAssetCaps::default(), Some(&metrics))
                .is_err()
        );
        let after_hash = reader.counter_sum("exec.scratch.confinement_rejected_total");
        assert_eq!(after_hash, before + 1);

        let scratch = tempfile::tempdir().unwrap();
        let mut stats = ScratchStats::default();
        assert!(
            copy_mirrored_sibling_assets(
                scratch.path(),
                &plan,
                SiblingAssetCaps::default(),
                &mut stats,
                Some(&metrics),
            )
            .is_err()
        );
        assert_eq!(
            reader.counter_sum("exec.scratch.confinement_rejected_total"),
            after_hash + 1
        );
    }

    #[test]
    fn covers_edge_validation_hash_caps_teardown_and_sync_branches() {
        let dir = tempfile::tempdir().unwrap();
        let ceiling = dir.path().join("enclosing");
        let ws = ceiling.join("deep/nested");
        let schemas = ceiling.join("schemas");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&schemas).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(schemas.join("v1.json"), b"{\"v\":1}").unwrap();

        // Invalid syntax, missing ceiling, ws outside ceiling, overlapping ancestor, missing asset.
        assert!(
            validate_and_collect_sibling_assets(
                &dir.path().join("missing_ceiling"),
                &ws,
                &["../../schemas".to_owned()],
                SiblingAssetCaps::default(),
                None,
            )
            .is_err()
        );
        assert!(
            validate_and_collect_sibling_assets(
                &ceiling,
                &outside,
                &["../enclosing/schemas".to_owned()],
                SiblingAssetCaps::default(),
                None,
            )
            .is_err()
        );
        assert!(
            validate_and_collect_sibling_assets(
                &ceiling,
                &ws,
                &["../a/../b".to_owned()],
                SiblingAssetCaps::default(),
                None,
            )
            .is_err()
        );
        assert!(
            validate_and_collect_sibling_assets(
                &ceiling,
                &ws,
                &["../../missing.json".to_owned()],
                SiblingAssetCaps::default(),
                None,
            )
            .is_err()
        );
        // Ancestor of nested workspace (`..` -> `deep`) must be rejected by disjointness.
        assert!(
            validate_and_collect_sibling_assets(
                &ceiling,
                &ws,
                &["../../deep".to_owned()],
                SiblingAssetCaps::default(),
                None,
            )
            .is_err()
        );

        // Overlapping dir + file deduplication exercises `collected.contains_key`.
        let plan = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &[
                "../../schemas".to_owned(),
                "../../schemas/v1.json".to_owned(),
            ],
            SiblingAssetCaps::default(),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan.files.len(), 1);

        // hash_validated_sibling_assets: max_files exceeded, runtime file growth > max_total_bytes, missing ceiling.
        assert!(
            hash_validated_sibling_assets(
                Some(&plan),
                SiblingAssetCaps {
                    max_files: 0,
                    ..SiblingAssetCaps::default()
                },
                None,
            )
            .is_err()
        );
        assert!(
            hash_validated_sibling_assets(
                Some(&plan),
                SiblingAssetCaps {
                    max_total_bytes: 2,
                    ..SiblingAssetCaps::default()
                },
                None,
            )
            .is_err()
        );
        let mut missing_plan = plan.clone();
        missing_plan.enclosing_ceiling = dir.path().join("nope");
        assert!(
            hash_validated_sibling_assets(Some(&missing_plan), SiblingAssetCaps::default(), None)
                .is_err()
        );

        // Incremental sync edge cases:
        // - stale regular file directly under `enclosing/` pruned
        // - existing file replaced by directory overwritten cleanly
        // - existing file with wrong mode rewritten cleanly
        // - clear_readonly_for_teardown on missing path and single file
        let scratch = tempfile::tempdir().unwrap();
        let enclosing_scratch = scratch.path().join("enclosing");
        fs::create_dir_all(enclosing_scratch.join("deep/nested")).unwrap();
        fs::write(enclosing_scratch.join("stale.txt"), b"stale").unwrap();
        fs::create_dir_all(enclosing_scratch.join("schemas/v1.json")).unwrap();
        let empty = std::collections::BTreeSet::new();
        let mut stats = ScratchStats::default();
        sync_mirrored_sibling_assets_incremental(
            scratch.path(),
            &plan,
            SiblingAssetCaps::default(),
            &empty,
            &empty,
            &mut stats,
            None,
        )
        .unwrap();
        assert!(!enclosing_scratch.join("stale.txt").exists());
        assert!(enclosing_scratch.join("schemas/v1.json").is_file());

        // Single-file teardown + missing-path teardown + mode mismatch rewrite.
        let mirrored_file = enclosing_scratch.join("schemas/v1.json");
        clear_readonly_for_teardown(&mirrored_file, scratch.path(), None).unwrap();
        clear_readonly_for_teardown(
            &enclosing_scratch.join("does-not-exist"),
            scratch.path(),
            None,
        )
        .unwrap();
        let mut mode_stats = ScratchStats::default();
        sync_mirrored_sibling_assets_incremental(
            scratch.path(),
            &plan,
            SiblingAssetCaps::default(),
            &empty,
            &empty,
            &mut mode_stats,
            None,
        )
        .unwrap();
        assert_eq!(mode_stats.files_copied, 1);

        // Symlink traps in scratch enclosing/ and ceiling-to-workspace leg.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let sym_ws_ceiling = dir.path().join("sym_ws_ceiling");
            fs::create_dir_all(&sym_ws_ceiling).unwrap();
            symlink(&ws, sym_ws_ceiling.join("linked_ws")).unwrap();
            assert!(
                validate_and_collect_sibling_assets(
                    &sym_ws_ceiling,
                    &sym_ws_ceiling.join("linked_ws"),
                    &["../schemas".to_owned()],
                    SiblingAssetCaps::default(),
                    None,
                )
                .is_err()
            );

            // Symlink trap at mirrored file path during sync.
            clear_readonly_for_teardown(&mirrored_file, scratch.path(), None).unwrap();
            fs::remove_file(&mirrored_file).unwrap();
            symlink(outside.join("x"), &mirrored_file).unwrap();
            assert!(
                sync_mirrored_sibling_assets_incremental(
                    scratch.path(),
                    &plan,
                    SiblingAssetCaps::default(),
                    &empty,
                    &empty,
                    &mut stats,
                    None,
                )
                .is_err()
            );
            assert!(clear_readonly_for_teardown(&mirrored_file, scratch.path(), None).is_err());
            assert!(clear_readonly_for_teardown(&enclosing_scratch, scratch.path(), None).is_err());
            fs::remove_file(&mirrored_file).unwrap();

            // Symlink trap in enclosing/ during prune walk.
            symlink(outside.join("y"), enclosing_scratch.join("trap_link")).unwrap();
            assert!(
                sync_mirrored_sibling_assets_incremental(
                    scratch.path(),
                    &plan,
                    SiblingAssetCaps::default(),
                    &empty,
                    &empty,
                    &mut stats,
                    None,
                )
                .is_err()
            );
            fs::remove_file(enclosing_scratch.join("trap_link")).unwrap();
        }
    }

    #[test]
    fn sync_preserves_enclosing_siblings_and_toolchain_files() {
        let dir = tempfile::tempdir().unwrap();
        let ceiling = dir.path().join("repo");
        let ws = ceiling.join("apps/nested");
        let schemas = ceiling.join("schemas");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&schemas).unwrap();
        fs::write(schemas.join("schema.json"), b"{}\n").unwrap();

        let plan = validate_and_collect_sibling_assets(
            &ceiling,
            &ws,
            &["../../schemas/schema.json".to_owned()],
            SiblingAssetCaps::default(),
            None,
        )
        .unwrap()
        .unwrap();

        let scratch = tempfile::tempdir().unwrap();
        let enc = scratch.path().join("enclosing");
        fs::create_dir_all(enc.join("apps/nested")).unwrap();
        fs::create_dir_all(enc.join("libs/shared")).unwrap();
        fs::write(enc.join("apps/nested/lib.rs"), b"ws").unwrap();
        fs::write(enc.join("libs/shared/lib.rs"), b"sib").unwrap();
        fs::write(enc.join("rust-toolchain.toml"), b"channel = \"1.89.0\"\n").unwrap();
        fs::write(enc.join("stale_extra.txt"), b"remove-me").unwrap();
        fs::create_dir_all(enc.join("stale_dir")).unwrap();
        fs::write(enc.join("stale_dir/x"), b"remove-me").unwrap();

        let preserved_subtrees = std::collections::BTreeSet::from(["libs/shared".to_owned()]);
        let preserved_files = std::collections::BTreeSet::from(["rust-toolchain.toml".to_owned()]);
        let mut stats = ScratchStats::default();
        sync_mirrored_sibling_assets_incremental(
            scratch.path(),
            &plan,
            SiblingAssetCaps::default(),
            &preserved_subtrees,
            &preserved_files,
            &mut stats,
            None,
        )
        .unwrap();

        assert!(enc.join("apps/nested/lib.rs").is_file());
        assert!(enc.join("libs/shared/lib.rs").is_file());
        assert!(enc.join("rust-toolchain.toml").is_file());
        assert!(enc.join("schemas/schema.json").is_file());
        assert!(!enc.join("stale_extra.txt").exists());
        assert!(!enc.join("stale_dir").exists());

        clear_readonly_for_teardown(&enc, scratch.path(), None).unwrap();
    }
}
