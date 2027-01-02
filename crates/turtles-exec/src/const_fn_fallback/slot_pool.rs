//! Confined `0700`/user-ACL per-worker Stage-2 slot pool (`stage2-slots/slot-1..=W`)
//! with zero-unsafe no-follow CoW/confined artifact and workspace seeding.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use turtles_model::{
    WorkspaceRelPath, is_symlink_or_reparse, open_confined_readonly,
    open_confined_truncate_writable_with_mode, scrub_host_path, validate_confined_dir_root,
};

use super::staging::write_confined_with_monotonic_mtime;
use crate::ExecError;
use crate::execute::ExecMetrics;
use crate::scratch::{
    DEFAULT_MAX_DIR_DEPTH, ScratchWorkspace, containment, scratch_io, scratch_mirror,
    verify_scratch_root_permissions,
};
use crate::sibling_assets::clear_readonly_for_teardown;
use crate::worker_tmp::{
    WORKER_TMP_DIR_REL, create_confined_dir_0700, remove_confined_dir_tree, verify_confined_dir,
};

/// Scratch-relative directory hosting isolated parallel Stage-2 worker slots.
pub const STAGE2_SLOTS_DIR_REL: &str = "stage2-slots";

const SKIPPED_TOP_LEVEL_ENTRIES: &[&str] = &[STAGE2_SLOTS_DIR_REL, WORKER_TMP_DIR_REL, "target"];
const CARGO_LOCK_ARTIFACT_NAME: &str = ".cargo-lock";

/// Exclusive confined workspace + `CARGO_TARGET_DIR` slot assigned to one Stage-2 worker.
#[derive(Debug)]
pub struct Stage2Slot {
    #[cfg(test)]
    slot_id: u64,
    #[cfg(test)]
    slot_root: PathBuf,
    workspace_root: PathBuf,
    cargo_target_dir: PathBuf,
    initial_mtime_floor: SystemTime,
}

impl Stage2Slot {
    /// Returns the 1-based identifier of this slot.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub const fn slot_id(&self) -> u64 {
        self.slot_id
    }

    /// Returns the confined root directory for this slot (`<scratch>/stage2-slots/slot-N`).
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub fn slot_root(&self) -> &Path {
        &self.slot_root
    }

    /// Returns the slot-local workspace root directory.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Returns the slot-local `CARGO_TARGET_DIR` directory.
    pub fn cargo_target_dir(&self) -> &Path {
        &self.cargo_target_dir
    }

    /// Returns the maximum source/artifact modification timestamp observed during seeding.
    pub const fn initial_mtime_floor(&self) -> SystemTime {
        self.initial_mtime_floor
    }
}

/// RAII pool managing `<scratch_root>/stage2-slots/slot-1..=W`.
///
/// Clears read-only attributes on mirrored `enclosing/` and `rust-toolchain*` files
/// via no-follow traversal and deletes `stage2-slots` deterministically on [`Drop`].
#[derive(Debug)]
pub struct Stage2SlotPool {
    scratch_root: PathBuf,
    slots_root: PathBuf,
    slots: Vec<Stage2Slot>,
}

impl Stage2SlotPool {
    /// Validates `scratch_root`, creates `0700`/user-ACL `stage2-slots/slot-1..=slot_count`,
    /// mirrors top-level scratch entries and `target/` (skipping `.cargo-lock`) via no-follow
    /// confined `std::io::copy`, and applies `uninstrumented_workspace_files` once per slot.
    pub fn create(
        scratch: &ScratchWorkspace,
        slot_count: usize,
        uninstrumented_workspace_files: &BTreeMap<WorkspaceRelPath, (String, String)>,
        metrics: Option<&ExecMetrics>,
    ) -> Result<Self, ExecError> {
        let scratch_root = scratch.scratch_root().to_path_buf();
        if let Err(err) = validate_confined_dir_root(&scratch_root) {
            record_confinement_rejected(metrics);
            return Err(scratch_mirror(err.to_string()));
        }
        if let Err(err) = verify_scratch_root_permissions(&scratch_root) {
            record_confinement_rejected(metrics);
            return Err(err);
        }
        if let Err(err) = verify_confined_dir(&scratch_root, ".") {
            record_confinement_rejected(metrics);
            return Err(err);
        }

        let slots_root = scratch_root.join(STAGE2_SLOTS_DIR_REL);
        if let Err(err) = create_confined_dir_0700(&slots_root, STAGE2_SLOTS_DIR_REL) {
            if matches!(err, ExecError::ScratchMirror { .. }) {
                record_confinement_rejected(metrics);
            }
            return Err(err);
        }

        // Construct pool guard before seeding slots so any failure tears down `stage2-slots`.
        let mut pool = Self {
            scratch_root: scratch_root.clone(),
            slots_root: slots_root.clone(),
            slots: Vec::with_capacity(slot_count),
        };

        let ws_rel = scratch.workspace_rel_in_scratch();
        let src_target = scratch_root.join("target");
        let target_exists = check_optional_confined_dir(&src_target, "target", metrics)?;

        for idx in 0..slot_count {
            let slot_id = (idx as u64) + 1;
            let slot_name = format!("slot-{slot_id}");
            let slot_rel_label = format!("{STAGE2_SLOTS_DIR_REL}/{slot_name}");
            let slot_root = slots_root.join(&slot_name);
            if let Err(err) = create_confined_dir_0700(&slot_root, &slot_rel_label) {
                if matches!(err, ExecError::ScratchMirror { .. }) {
                    record_confinement_rejected(metrics);
                }
                return Err(err);
            }

            let mut max_mtime = SystemTime::now();
            mirror_top_level_scratch_entries(&scratch_root, &slot_root, &mut max_mtime, metrics)?;

            let slot_target = slot_root.join("target");
            if let Err(err) =
                create_confined_dir_0700(&slot_target, &format!("{slot_rel_label}/target"))
            {
                if matches!(err, ExecError::ScratchMirror { .. }) {
                    record_confinement_rejected(metrics);
                }
                return Err(err);
            }

            if target_exists {
                mirror_confined_tree(
                    &src_target,
                    &slot_target,
                    "target",
                    true,
                    &mut max_mtime,
                    metrics,
                )?;
            }

            let slot_ws_root = ws_rel.to_confined_path(&slot_root);
            if !slot_ws_root.is_dir() {
                return Err(scratch_mirror(format!(
                    "stage-2 slot '{slot_rel_label}' is missing workspace root '{}'",
                    ws_rel.as_str()
                )));
            }

            let mut mtime_floor = max_mtime;
            let seed_started = max_mtime;
            for (rel_path, (uninstrumented, converged)) in uninstrumented_workspace_files {
                if rel_path.as_str() == "Cargo.lock" || uninstrumented == converged {
                    continue;
                }
                write_confined_with_monotonic_mtime(
                    &slot_ws_root,
                    rel_path,
                    uninstrumented,
                    seed_started,
                    &mut mtime_floor,
                )?;
            }

            pool.slots.push(Stage2Slot {
                #[cfg(test)]
                slot_id,
                #[cfg(test)]
                slot_root,
                workspace_root: slot_ws_root,
                cargo_target_dir: slot_target,
                initial_mtime_floor: mtime_floor,
            });
        }

        Ok(pool)
    }

    /// Returns all allocated slots in deterministic 1-based order.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub fn slots(&self) -> &[Stage2Slot] {
        &self.slots
    }

    /// Returns the exclusive slot for 1-based `slot_id`.
    pub fn slot(&self, slot_id: u64) -> Option<&Stage2Slot> {
        let idx = usize::try_from(slot_id.checked_sub(1)?).ok()?;
        self.slots.get(idx)
    }

    /// Returns the pool root path (`<scratch_root>/stage2-slots`).
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub fn slots_root(&self) -> &Path {
        &self.slots_root
    }
}

impl Drop for Stage2SlotPool {
    fn drop(&mut self) {
        let _ = clear_readonly_for_teardown(&self.slots_root, &self.scratch_root, None);
        let _ = remove_confined_dir_tree(&self.slots_root, STAGE2_SLOTS_DIR_REL);
    }
}

/// Removes any stale `<scratch_root>/stage2-slots` directory left behind by an
/// interrupted run before reusing a scratch slot, failing closed if `stage2-slots`
/// itself is a symlink/reparse point or non-directory.
pub(crate) fn purge_stale_stage2_slots(slots_root: &Path) -> Result<(), ExecError> {
    let meta = match fs::symlink_metadata(slots_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(scratch_io(STAGE2_SLOTS_DIR_REL, &err)),
    };
    if is_symlink_or_reparse(&meta) {
        return Err(scratch_mirror(
            "symlink or reparse point rejected at 'stage2-slots'",
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(scratch_mirror(
            "stale 'stage2-slots' entry is not a directory",
        ));
    }
    if let Some(parent) = slots_root.parent() {
        let _ = clear_readonly_for_teardown(slots_root, parent, None);
    }
    remove_confined_dir_tree(slots_root, STAGE2_SLOTS_DIR_REL)
}

fn record_confinement_rejected(metrics: Option<&ExecMetrics>) {
    if let Some(m) = metrics {
        m.record_confinement_rejected();
    }
}

fn check_optional_confined_dir(
    dir: &Path,
    label: &str,
    metrics: Option<&ExecMetrics>,
) -> Result<bool, ExecError> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(scratch_io(label, &err)),
    };
    if is_symlink_or_reparse(&meta) {
        record_confinement_rejected(metrics);
        return Err(scratch_mirror(format!(
            "symlink or reparse point rejected at '{label}'"
        )));
    }
    if !meta.file_type().is_dir() {
        record_confinement_rejected(metrics);
        return Err(scratch_mirror(format!(
            "expected directory at '{label}' for stage-2 seeding"
        )));
    }
    Ok(true)
}

fn mirror_top_level_scratch_entries(
    scratch_root: &Path,
    slot_root: &Path,
    max_mtime: &mut SystemTime,
    metrics: Option<&ExecMetrics>,
) -> Result<(), ExecError> {
    let entries = match fs::read_dir(scratch_root) {
        Ok(e) => e,
        Err(err) => return Err(scratch_io(".", &err)),
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => return Err(scratch_io(".", &err)),
        };
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            record_confinement_rejected(metrics);
            return Err(scratch_mirror(
                "non-UTF-8 entry rejected in scratch root during stage-2 seeding",
            ));
        };
        if SKIPPED_TOP_LEVEL_ENTRIES.contains(&name) {
            continue;
        }
        let src_path = entry.path();
        let meta = match fs::symlink_metadata(&src_path) {
            Ok(m) => m,
            Err(err) => return Err(scratch_io(name, &err)),
        };
        if is_symlink_or_reparse(&meta) {
            record_confinement_rejected(metrics);
            return Err(scratch_mirror(format!(
                "symlink or reparse point rejected at '{name}'"
            )));
        }
        if meta.file_type().is_dir() {
            let dst_dir = slot_root.join(name);
            create_slot_subdir(&dst_dir, name)?;
            mirror_confined_tree(&src_path, &dst_dir, name, false, max_mtime, metrics)?;
        } else if meta.file_type().is_file() {
            let rel = WorkspaceRelPath::try_from(name).map_err(containment)?;
            copy_confined_file(scratch_root, slot_root, &rel, &meta, max_mtime, metrics)?;
        } else {
            record_confinement_rejected(metrics);
            return Err(scratch_mirror(format!(
                "non-regular entry rejected at '{name}' during stage-2 seeding"
            )));
        }
    }
    Ok(())
}

fn mirror_confined_tree(
    src_root: &Path,
    dst_root: &Path,
    root_label: &str,
    skip_cargo_lock: bool,
    max_mtime: &mut SystemTime,
    metrics: Option<&ExecMetrics>,
) -> Result<(), ExecError> {
    let mut stack: Vec<(PathBuf, PathBuf, String, usize)> = vec![(
        src_root.to_path_buf(),
        dst_root.to_path_buf(),
        String::new(),
        0,
    )];

    while let Some((src_dir, dst_dir, rel_prefix, depth)) = stack.pop() {
        let dir_label = if rel_prefix.is_empty() {
            root_label.to_owned()
        } else {
            format!("{root_label}/{rel_prefix}")
        };
        let entries = match fs::read_dir(&src_dir) {
            Ok(e) => e,
            Err(err) => return Err(scratch_io(&dir_label, &err)),
        };

        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => return Err(scratch_io(&dir_label, &err)),
            };
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                record_confinement_rejected(metrics);
                return Err(scratch_mirror(format!(
                    "non-UTF-8 entry rejected inside '{dir_label}'"
                )));
            };
            if skip_cargo_lock && name == CARGO_LOCK_ARTIFACT_NAME {
                continue;
            }
            let child_rel_str = if rel_prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let child_label = format!("{root_label}/{child_rel_str}");
            let src_path = entry.path();
            let meta = match fs::symlink_metadata(&src_path) {
                Ok(m) => m,
                Err(err) => return Err(scratch_io(&child_label, &err)),
            };

            if is_symlink_or_reparse(&meta) {
                record_confinement_rejected(metrics);
                return Err(scratch_mirror(format!(
                    "symlink or reparse point rejected at '{child_label}'"
                )));
            }

            if meta.file_type().is_dir() {
                let next_depth = depth + 1;
                if next_depth > DEFAULT_MAX_DIR_DEPTH {
                    record_confinement_rejected(metrics);
                    return Err(scratch_mirror(format!(
                        "directory depth exceeded {DEFAULT_MAX_DIR_DEPTH} at '{child_label}'"
                    )));
                }
                let next_dst = dst_dir.join(name);
                create_slot_subdir(&next_dst, &child_label)?;
                stack.push((src_path, next_dst, child_rel_str, next_depth));
            } else if meta.file_type().is_file() {
                let rel =
                    WorkspaceRelPath::try_from(child_rel_str.as_str()).map_err(containment)?;
                copy_confined_file(src_root, dst_root, &rel, &meta, max_mtime, metrics)?;
            } else {
                record_confinement_rejected(metrics);
                return Err(scratch_mirror(format!(
                    "non-regular entry rejected at '{child_label}'"
                )));
            }
        }
    }

    Ok(())
}

fn create_slot_subdir(dir: &Path, label: &str) -> Result<(), ExecError> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let meta = match fs::symlink_metadata(dir) {
                Ok(m) => m,
                Err(e) => return Err(scratch_io(label, &e)),
            };
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                return Err(scratch_mirror(format!(
                    "confined destination '{label}' is not a directory"
                )));
            }
            Ok(())
        }
        Err(err) => Err(scratch_io(label, &err)),
    }
}

fn copy_confined_file(
    src_root: &Path,
    dst_root: &Path,
    rel: &WorkspaceRelPath,
    hint_meta: &fs::Metadata,
    max_mtime: &mut SystemTime,
    metrics: Option<&ExecMetrics>,
) -> Result<(), ExecError> {
    let mut src = match open_confined_readonly(src_root, rel) {
        Ok(file) => file,
        Err(err) => {
            record_confinement_rejected(metrics);
            return Err(scratch_mirror(format!(
                "source file rejected during stage-2 seeding ({}): {err}",
                scrub_host_path(&rel.to_confined_path(src_root), src_root)
            )));
        }
    };
    let src_meta = match src.metadata() {
        Ok(m) => m,
        Err(err) => return Err(scratch_io(rel.as_str(), &err)),
    };
    if is_symlink_or_reparse(&src_meta) || !src_meta.file_type().is_file() {
        record_confinement_rejected(metrics);
        return Err(scratch_mirror(format!(
            "source handle '{}' is not a regular file",
            rel.as_str()
        )));
    }

    let src_mtime = match src_meta.modified() {
        Ok(m) => Some(m),
        Err(_) => hint_meta.modified().ok(),
    };
    if let Some(m) = src_mtime {
        *max_mtime = (*max_mtime).max(m);
    }

    #[cfg(unix)]
    let (create_mode, readonly_mode) = {
        use std::os::unix::fs::PermissionsExt;
        let raw = src_meta.permissions().mode() & 0o777;
        let ro = ((raw & 0o200) == 0).then_some(if raw & 0o100 != 0 { 0o500 } else { 0o400 });
        (raw, ro)
    };
    #[cfg(not(unix))]
    let (create_mode, is_readonly) = (0o600_u32, src_meta.permissions().readonly());

    let mut dst = match open_confined_truncate_writable_with_mode(dst_root, rel, create_mode) {
        Ok(f) => f,
        Err(err) => {
            record_confinement_rejected(metrics);
            return Err(scratch_mirror(format!(
                "destination file rejected during stage-2 seeding ({}): {err}",
                rel.as_str()
            )));
        }
    };

    if let Err(err) = io::copy(&mut src, &mut dst) {
        return Err(scratch_io(rel.as_str(), &err));
    }
    if let Err(err) = dst.flush() {
        return Err(scratch_io(rel.as_str(), &err));
    }

    if let Some(mtime) = src_mtime {
        let _ = dst.set_modified(mtime);
    }

    #[cfg(unix)]
    if let Some(ro_mode) = readonly_mode {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = dst.set_permissions(fs::Permissions::from_mode(ro_mode)) {
            return Err(scratch_io(rel.as_str(), &err));
        }
    }
    #[cfg(not(unix))]
    if is_readonly {
        let mut perms = dst
            .metadata()
            .map_err(|err| scratch_io(rel.as_str(), &err))?
            .permissions();
        perms.set_readonly(true);
        dst.set_permissions(perms)
            .map_err(|err| scratch_io(rel.as_str(), &err))?;
    }

    Ok(())
}
