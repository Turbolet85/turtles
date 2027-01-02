//! Confined enclosing scratch layout resolution, nested workspace directory
//! validation, ceiling-bounded read-only `rust-toolchain*` propagation, and
//! enclosing-relative staging for disjoint in-ceiling Cargo sibling crates.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use tracing::warn;
use turtles_model::{
    CacheKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, FramedHasher, MAX_CONFIG_BYTES, ReadBoundedError,
    WorkspaceRelPath, create_confined_dir_all, is_symlink_or_reparse, open_confined_dir,
    open_confined_readonly, read_bounded, sanitize_diagnostic_fragment, validate_confined_dir_root,
};

use crate::ExecError;
use crate::scratch::{ScratchMetrics, ScratchStats, containment, scratch_io, scratch_mirror};
use crate::sibling_assets::{
    ENCLOSING_SCRATCH_SUBDIR, MirroredSiblingAssetPlan, is_path_equal_or_nested,
    mirrored_file_mode_matches, write_readonly_mirrored_file,
};
use crate::workspace::{TargetWorkspace, anchor_absolute, lexical_relative};

pub(crate) const TOOLCHAIN_FILENAMES: &[&str] = &["rust-toolchain.toml", "rust-toolchain"];

const RESERVED_SCRATCH_SEGMENTS: &[&str] = &[
    "workspace",
    "siblings",
    "target",
    "enclosing",
    "__turtles_runtime",
    "worker-tmp",
    "stage2-slots",
    ".git",
    ".turtles",
    "rust-toolchain",
    "rust-toolchain.toml",
];

fn clean_diag(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

fn reject_confinement(metrics: Option<&ScratchMetrics>, reason: &str) -> ExecError {
    let detail = clean_diag(reason);
    if let Some(m) = metrics {
        m.note_confinement_rejected();
    }
    warn!(
        target: "turtles_exec::enclosing",
        reason = %detail,
        "enclosing layout entry rejected by confinement policy"
    );
    scratch_mirror(detail)
}

fn is_windows_reserved_device_name(seg: &str) -> bool {
    let stem = seg
        .split('.')
        .next()
        .unwrap_or(seg)
        .trim_end_matches([' ', '.']);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates every segment of a nested `--manifest-path` parent directory
/// before creating scratch state, rejecting reserved scratch namespace and
/// toolchain collisions as well as Windows reserved device names.
pub(crate) fn validate_nested_workspace_dir_rel(rel: &WorkspaceRelPath) -> Result<(), ExecError> {
    for seg in rel.segments() {
        let lower = seg.to_ascii_lowercase();
        if RESERVED_SCRATCH_SEGMENTS.contains(&lower.as_str()) {
            return Err(ExecError::WorkspaceDiscovery {
                detail: format!(
                    "nested manifest_path segment '{seg}' collides with a reserved name"
                ),
            });
        }
        if is_windows_reserved_device_name(seg) {
            return Err(ExecError::WorkspaceDiscovery {
                detail: format!("nested manifest_path segment '{seg}' uses a reserved device name"),
            });
        }
    }
    Ok(())
}

/// Validated enclosing `rust-toolchain.toml` or `rust-toolchain` pin file
/// discovered strictly inside the invocation-root confinement ceiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnclosingToolchainFile {
    pub(crate) rel_in_ceiling: WorkspaceRelPath,
    pub(crate) byte_len: u64,
    pub(crate) content_blake3: CacheKey,
}

/// Resolved scratch layout mapping the target workspace, enclosing toolchain
/// pins, and declared Cargo sibling path dependencies into `<scratch>/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnclosingLayoutPlan {
    pub(crate) enclosing_ceiling: Option<PathBuf>,
    pub(crate) workspace_rel_in_ceiling: Option<WorkspaceRelPath>,
    pub(crate) workspace_rel_in_scratch: WorkspaceRelPath,
    pub(crate) toolchain_files: Vec<EnclosingToolchainFile>,
    pub(crate) sibling_rel_paths: BTreeMap<String, WorkspaceRelPath>,
    pub(crate) enclosing_sibling_subtrees: BTreeSet<String>,
    pub(crate) enclosing_toolchain_files: BTreeSet<String>,
}

impl EnclosingLayoutPlan {
    pub(crate) fn sibling_dest_rel(&self, slug: &str) -> WorkspaceRelPath {
        self.sibling_rel_paths[slug].clone()
    }
}

fn validate_and_read_toolchain_file(
    root: &Path,
    rel: &WorkspaceRelPath,
    metrics: Option<&ScratchMetrics>,
) -> Result<Option<Vec<u8>>, ExecError> {
    let abs = rel.to_confined_path(root);
    let meta = match fs::symlink_metadata(&abs) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(scratch_io(rel.as_str(), &err)),
    };
    if is_symlink_or_reparse(&meta) {
        return Err(reject_confinement(
            metrics,
            &format!(
                "symlink or reparse point rejected at toolchain file '{}'",
                rel.as_str()
            ),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(reject_confinement(
            metrics,
            &format!("toolchain file '{}' is not a regular file", rel.as_str()),
        ));
    }
    let mut file = match open_confined_readonly(root, rel) {
        Ok(file) => file,
        Err(err) => {
            return Err(reject_confinement(
                metrics,
                &format!("toolchain file rejected: {err}"),
            ));
        }
    };
    match read_bounded(&mut file, MAX_CONFIG_BYTES) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(ReadBoundedError::LimitExceeded { limit_bytes }) => Err(reject_confinement(
            metrics,
            &format!(
                "toolchain file '{}' exceeded {limit_bytes} bytes",
                rel.as_str()
            ),
        )),
        Err(ReadBoundedError::Io { kind }) => Err(ExecError::ScratchIo {
            path: rel.as_str().to_owned(),
            kind,
        }),
        Err(ReadBoundedError::InvalidUtf8) => unreachable!("read_bounded does not check UTF-8"),
    }
}

/// Validates target workspace root `rust-toolchain.toml` and `rust-toolchain`
/// files no-follow and size-capped before spawning `cargo metadata`.
pub(crate) fn validate_workspace_root_toolchain_files_no_follow(
    root: &Path,
) -> Result<(), ExecError> {
    for name in TOOLCHAIN_FILENAMES {
        let rel = WorkspaceRelPath::try_from(*name).map_err(containment)?;
        let _ = validate_and_read_toolchain_file(root, &rel, None)?;
    }
    Ok(())
}

/// Discovers and validates `rust-toolchain.toml` and `rust-toolchain` files
/// strictly along the lexical ancestor chain in `[ceiling, workspace_rel_in_ceiling.parent()]`.
pub(crate) fn discover_enclosing_toolchain_files(
    ceiling: &Path,
    workspace_rel_in_ceiling: &WorkspaceRelPath,
    metrics: Option<&ScratchMetrics>,
) -> Result<Vec<EnclosingToolchainFile>, ExecError> {
    let ceiling_abs = anchor_absolute(ceiling)?;
    if let Err(err) = validate_confined_dir_root(&ceiling_abs) {
        return Err(reject_confinement(
            metrics,
            &format!("enclosing confinement root rejected: {err}"),
        ));
    }

    let mut ancestors: Vec<Option<String>> = vec![None];
    if let Some(parent) = workspace_rel_in_ceiling.parent() {
        let mut prefix = String::new();
        for seg in parent.segments() {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            ancestors.push(Some(prefix.clone()));
        }
    }

    let mut found = Vec::new();
    for dir in ancestors {
        for name in TOOLCHAIN_FILENAMES {
            let rel_str = match &dir {
                Some(prefix) => format!("{prefix}/{name}"),
                None => (*name).to_owned(),
            };
            let rel = WorkspaceRelPath::try_from(rel_str.as_str()).map_err(containment)?;
            let Some(bytes) = validate_and_read_toolchain_file(&ceiling_abs, &rel, metrics)? else {
                continue;
            };
            let mut hasher = FramedHasher::new("turtles:enclosing-toolchain:v1");
            hasher.update_str(rel.as_str()).update_bytes(&bytes);
            found.push(EnclosingToolchainFile {
                rel_in_ceiling: rel,
                byte_len: bytes.len() as u64,
                content_blake3: hasher.finalize_cache_key(),
            });
        }
    }

    found.sort_by(|a, b| a.rel_in_ceiling.cmp(&b.rel_in_ceiling));
    Ok(found)
}

fn default_sibling_rel_map(workspace: &TargetWorkspace) -> BTreeMap<String, WorkspaceRelPath> {
    let mut map = BTreeMap::new();
    for sibling in &workspace.siblings {
        let rel = WorkspaceRelPath::try_from(format!("siblings/{}", sibling.slug))
            .expect("siblings/<slug> is always valid");
        map.insert(sibling.slug.clone(), rel);
    }
    map
}

fn paths_overlap(a: &str, b: &str) -> bool {
    is_path_equal_or_nested(a, b) || is_path_equal_or_nested(b, a)
}

/// Resolves scratch placement for the target workspace, enclosing toolchain
/// pins, and declared Cargo sibling path dependencies without `Path::canonicalize()`.
pub(crate) fn resolve_enclosing_layout(
    workspace: &TargetWorkspace,
    sibling_assets: Option<&MirroredSiblingAssetPlan>,
    metrics: Option<&ScratchMetrics>,
) -> Result<EnclosingLayoutPlan, ExecError> {
    let Some(ceiling_raw) = workspace.enclosing_ceiling.as_deref() else {
        if let Some(plan) = sibling_assets {
            return Ok(EnclosingLayoutPlan {
                enclosing_ceiling: Some(plan.enclosing_ceiling.clone()),
                workspace_rel_in_ceiling: Some(plan.workspace_rel_in_ceiling.clone()),
                workspace_rel_in_scratch: plan.workspace_rel_in_scratch(),
                toolchain_files: Vec::new(),
                sibling_rel_paths: default_sibling_rel_map(workspace),
                enclosing_sibling_subtrees: BTreeSet::new(),
                enclosing_toolchain_files: BTreeSet::new(),
            });
        }
        return Ok(EnclosingLayoutPlan {
            enclosing_ceiling: None,
            workspace_rel_in_ceiling: None,
            workspace_rel_in_scratch: WorkspaceRelPath::try_from("workspace")
                .map_err(containment)?,
            toolchain_files: Vec::new(),
            sibling_rel_paths: default_sibling_rel_map(workspace),
            enclosing_sibling_subtrees: BTreeSet::new(),
            enclosing_toolchain_files: BTreeSet::new(),
        });
    };

    let ceiling = anchor_absolute(ceiling_raw)?;
    if let Err(err) = validate_confined_dir_root(&ceiling) {
        return Err(reject_confinement(
            metrics,
            &format!("enclosing confinement root rejected: {err}"),
        ));
    }
    let ws_root = anchor_absolute(&workspace.root)?;

    let workspace_rel_in_ceiling = match lexical_relative(&ceiling, &ws_root).as_deref() {
        Some(rel) if rel != "." && rel != ".." && !rel.starts_with("../") => {
            WorkspaceRelPath::try_from(rel).map_err(containment)?
        }
        _ => {
            return Err(reject_confinement(
                metrics,
                "target workspace root lies outside the enclosing confinement ceiling",
            ));
        }
    };
    validate_nested_workspace_dir_rel(&workspace_rel_in_ceiling)?;
    let workspace_rel_in_scratch = WorkspaceRelPath::try_from(format!(
        "{ENCLOSING_SCRATCH_SUBDIR}/{}",
        workspace_rel_in_ceiling.as_str()
    ))
    .map_err(containment)?;

    let toolchain_files =
        discover_enclosing_toolchain_files(&ceiling, &workspace_rel_in_ceiling, metrics)?;
    let enclosing_toolchain_files: BTreeSet<String> = toolchain_files
        .iter()
        .map(|f| f.rel_in_ceiling.as_str().to_owned())
        .collect();

    let asset_paths: BTreeSet<&str> = sibling_assets
        .into_iter()
        .flat_map(|p| p.files.iter().map(|f| f.rel_in_ceiling.as_str()))
        .collect();
    for tc in &enclosing_toolchain_files {
        for asset in &asset_paths {
            if paths_overlap(tc, asset) {
                return Err(reject_confinement(
                    metrics,
                    &format!(
                        "extra sibling asset '{asset}' collides with enclosing toolchain file '{tc}'"
                    ),
                ));
            }
        }
    }

    let mut sibling_rel_paths = BTreeMap::new();
    let mut enclosing_sibling_subtrees = BTreeSet::new();
    let mut assigned_enclosing_siblings: Vec<String> = Vec::new();
    let ws_rel_str = workspace_rel_in_ceiling.as_str();

    for sibling in &workspace.siblings {
        let sib_abs = anchor_absolute(&sibling.source_root)?;
        let candidate_in_ceiling = match lexical_relative(&ceiling, &sib_abs).as_deref() {
            Some(rel) if rel != "." && rel != ".." && !rel.starts_with("../") => {
                WorkspaceRelPath::try_from(rel).ok()
            }
            _ => None,
        };

        let mut use_enclosing: Option<WorkspaceRelPath> = None;
        if let Some(sib_rel) = candidate_in_ceiling
            && open_confined_dir(&ceiling, &sib_rel).is_ok()
        {
            let sib_str = sib_rel.as_str();
            let overlaps_ws = paths_overlap(ws_rel_str, sib_str);
            let overlaps_other_sib = assigned_enclosing_siblings
                .iter()
                .any(|existing| paths_overlap(existing, sib_str));
            if !overlaps_ws && !overlaps_other_sib {
                use_enclosing = Some(sib_rel);
            }
        }

        if let Some(sib_rel) = use_enclosing {
            let sib_str = sib_rel.as_str();
            for tc in &enclosing_toolchain_files {
                if paths_overlap(sib_str, tc) {
                    return Err(reject_confinement(
                        metrics,
                        &format!(
                            "enclosing sibling '{sib_str}' collides with toolchain file '{tc}'"
                        ),
                    ));
                }
            }
            for asset in &asset_paths {
                if paths_overlap(sib_str, asset) {
                    return Err(reject_confinement(
                        metrics,
                        &format!(
                            "enclosing sibling '{sib_str}' overlaps extra sibling asset '{asset}'"
                        ),
                    ));
                }
            }
            assigned_enclosing_siblings.push(sib_str.to_owned());
            enclosing_sibling_subtrees.insert(sib_str.to_owned());
            let dest_rel =
                WorkspaceRelPath::try_from(format!("{ENCLOSING_SCRATCH_SUBDIR}/{sib_str}"))
                    .map_err(containment)?;
            sibling_rel_paths.insert(sibling.slug.clone(), dest_rel);
        } else {
            let dest_rel = WorkspaceRelPath::try_from(format!("siblings/{}", sibling.slug))
                .map_err(containment)?;
            sibling_rel_paths.insert(sibling.slug.clone(), dest_rel);
        }
    }

    Ok(EnclosingLayoutPlan {
        enclosing_ceiling: Some(ceiling),
        workspace_rel_in_ceiling: Some(workspace_rel_in_ceiling),
        workspace_rel_in_scratch,
        toolchain_files,
        sibling_rel_paths,
        enclosing_sibling_subtrees,
        enclosing_toolchain_files,
    })
}

/// Copies discovered enclosing `rust-toolchain*` files read-only into
/// `<scratch>/enclosing/`.
pub(crate) fn copy_enclosing_toolchain_files(
    scratch_root: &Path,
    layout: &EnclosingLayoutPlan,
    stats: &mut ScratchStats,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    let Some(ceiling) = layout.enclosing_ceiling.as_deref() else {
        return Ok(());
    };
    for entry in &layout.toolchain_files {
        let Some(bytes) =
            validate_and_read_toolchain_file(ceiling, &entry.rel_in_ceiling, metrics)?
        else {
            return Err(reject_confinement(
                metrics,
                &format!(
                    "enclosing toolchain file '{}' disappeared before scratch copy",
                    entry.rel_in_ceiling.as_str()
                ),
            ));
        };
        let dest_rel = WorkspaceRelPath::try_from(format!(
            "{ENCLOSING_SCRATCH_SUBDIR}/{}",
            entry.rel_in_ceiling.as_str()
        ))
        .map_err(containment)?;
        write_readonly_mirrored_file(scratch_root, &dest_rel, &bytes, false, metrics)?;
        let len = bytes.len() as u64;
        stats.files_copied += 1;
        stats.source_bytes += len;
        stats.scratch_bytes += len;
    }
    Ok(())
}

/// Incrementally synchronizes read-only enclosing `rust-toolchain*` files in
/// `<scratch>/enclosing/`, skipping unchanged files when mode and bytes match.
pub(crate) fn sync_enclosing_toolchain_files_incremental(
    scratch_root: &Path,
    layout: &EnclosingLayoutPlan,
    stats: &mut ScratchStats,
    metrics: Option<&ScratchMetrics>,
) -> Result<(), ExecError> {
    let Some(ceiling) = layout.enclosing_ceiling.as_deref() else {
        return Ok(());
    };
    let enclosing_rel =
        WorkspaceRelPath::try_from(ENCLOSING_SCRATCH_SUBDIR).map_err(containment)?;
    create_confined_dir_all(scratch_root, &enclosing_rel).map_err(containment)?;

    for entry in &layout.toolchain_files {
        let Some(bytes) =
            validate_and_read_toolchain_file(ceiling, &entry.rel_in_ceiling, metrics)?
        else {
            return Err(reject_confinement(
                metrics,
                &format!(
                    "enclosing toolchain file '{}' disappeared before scratch sync",
                    entry.rel_in_ceiling.as_str()
                ),
            ));
        };
        let len = bytes.len() as u64;
        let dest_rel = WorkspaceRelPath::try_from(format!(
            "{ENCLOSING_SCRATCH_SUBDIR}/{}",
            entry.rel_in_ceiling.as_str()
        ))
        .map_err(containment)?;
        let dest_abs = dest_rel.to_confined_path(scratch_root);

        let mut unchanged = false;
        match fs::symlink_metadata(&dest_abs) {
            Ok(dst_meta) => {
                if is_symlink_or_reparse(&dst_meta) {
                    return Err(reject_confinement(
                        metrics,
                        &format!(
                            "symlink or reparse point rejected at '{}'",
                            dest_rel.as_str()
                        ),
                    ));
                }
                if dst_meta.file_type().is_file() && dst_meta.len() == len {
                    let mut existing =
                        open_confined_readonly(scratch_root, &dest_rel).map_err(containment)?;
                    let mode_ok = match mirrored_file_mode_matches(&existing, false) {
                        Ok(ok) => ok,
                        Err(err) => return Err(scratch_io(dest_rel.as_str(), &err)),
                    };
                    if mode_ok {
                        let mut existing_bytes = Vec::with_capacity(bytes.len());
                        if let Err(err) = existing.read_to_end(&mut existing_bytes) {
                            return Err(scratch_io(dest_rel.as_str(), &err));
                        }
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
            stats.source_bytes += len;
            stats.scratch_bytes += len;
        } else {
            write_readonly_mirrored_file(scratch_root, &dest_rel, &bytes, false, metrics)?;
            stats.files_copied += 1;
            stats.source_bytes += len;
            stats.scratch_bytes += len;
        }
    }
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;

    use turtles_model::{MAX_CONFIG_BYTES, WorkspaceRelPath};

    use super::{
        copy_enclosing_toolchain_files, discover_enclosing_toolchain_files,
        resolve_enclosing_layout, sync_enclosing_toolchain_files_incremental,
        validate_nested_workspace_dir_rel, validate_workspace_root_toolchain_files_no_follow,
    };
    use crate::ExecError;
    use crate::scratch::ScratchStats;
    use crate::sibling_assets::{
        SiblingAssetCaps, clear_readonly_for_teardown, prune_enclosing_stale_entries,
        validate_and_collect_sibling_assets,
    };
    use crate::workspace::{SiblingDependency, TargetWorkspace};

    #[test]
    fn nested_workspace_dir_validation_rejects_reserved_and_windows_device_names() {
        for ok in ["nested", "apps/demo", "crates_v2/app_1", "console"] {
            let rel = WorkspaceRelPath::try_from(ok).unwrap();
            assert!(
                validate_nested_workspace_dir_rel(&rel).is_ok(),
                "expected valid nested dir {ok:?}"
            );
        }

        for bad in [
            "workspace",
            "siblings",
            "target",
            "enclosing",
            "__turtles_runtime",
            "worker-tmp",
            "stage2-slots",
            ".git",
            ".turtles",
            "rust-toolchain",
            "rust-toolchain.toml",
            "apps/ENCLOSING",
            "apps/TARGET",
            "apps/STAGE2-SLOTS",
            "CON",
            "prn.txt",
            "aux",
            "nul",
            "com1",
            "apps/LPT9.toml",
        ] {
            let rel = WorkspaceRelPath::try_from(bad).unwrap();
            assert!(
                matches!(
                    validate_nested_workspace_dir_rel(&rel),
                    Err(ExecError::WorkspaceDiscovery { .. })
                ),
                "expected rejection for reserved nested dir {bad:?}"
            );
        }
    }

    #[test]
    fn enclosing_toolchain_discovery_stops_at_ceiling_and_rejects_unsafe_entries() {
        let base = tempfile::tempdir().unwrap();
        let outer = base.path().join("outer");
        let ceiling = outer.join("repo");
        let mid = ceiling.join("apps");
        let nested = mid.join("service");
        fs::create_dir_all(&nested).unwrap();

        // Above ceiling — must be ignored.
        fs::write(
            outer.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"nightly\"\n",
        )
        .unwrap();
        // Inside ceiling and intermediate parent dir — both discovered.
        fs::write(
            ceiling.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.89.0\"\n",
        )
        .unwrap();
        fs::write(mid.join("rust-toolchain"), "1.89.0\n").unwrap();
        // Inside target workspace itself — NOT in enclosing list (handled by workspace mirror).
        fs::write(nested.join("rust-toolchain"), "1.89.0\n").unwrap();

        let ws_rel = WorkspaceRelPath::try_from("apps/service").unwrap();
        let found = discover_enclosing_toolchain_files(&ceiling, &ws_rel, None).unwrap();
        let names: Vec<&str> = found.iter().map(|f| f.rel_in_ceiling.as_str()).collect();
        assert_eq!(names, vec!["apps/rust-toolchain", "rust-toolchain.toml"]);

        // Validating workspace root toolchain succeeds.
        assert!(validate_workspace_root_toolchain_files_no_follow(&nested).is_ok());

        // Oversized enclosing toolchain file fails closed.
        let big_ceiling = base.path().join("big_repo");
        fs::create_dir_all(big_ceiling.join("nested")).unwrap();
        fs::write(
            big_ceiling.join("rust-toolchain.toml"),
            vec![b'x'; MAX_CONFIG_BYTES + 1],
        )
        .unwrap();
        assert!(matches!(
            discover_enclosing_toolchain_files(
                &big_ceiling,
                &WorkspaceRelPath::try_from("nested").unwrap(),
                None
            ),
            Err(ExecError::ScratchMirror { .. })
        ));

        // Directory masquerading as rust-toolchain fails closed.
        let dir_ceiling = base.path().join("dir_repo");
        fs::create_dir_all(dir_ceiling.join("nested")).unwrap();
        fs::create_dir_all(dir_ceiling.join("rust-toolchain")).unwrap();
        assert!(matches!(
            discover_enclosing_toolchain_files(
                &dir_ceiling,
                &WorkspaceRelPath::try_from("nested").unwrap(),
                None
            ),
            Err(ExecError::ScratchMirror { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_ceiling = base.path().join("sym_repo");
            fs::create_dir_all(sym_ceiling.join("nested")).unwrap();
            symlink(
                outer.join("rust-toolchain.toml"),
                sym_ceiling.join("rust-toolchain.toml"),
            )
            .unwrap();
            assert!(matches!(
                discover_enclosing_toolchain_files(
                    &sym_ceiling,
                    &WorkspaceRelPath::try_from("nested").unwrap(),
                    None
                ),
                Err(ExecError::ScratchMirror { .. })
            ));
        }
    }

    #[test]
    fn resolve_enclosing_layout_handles_disjoint_ancestor_overlapping_and_out_of_ceiling_siblings()
    {
        let base = tempfile::tempdir().unwrap();
        let ceiling = base.path().join("repo");
        let outside = base.path().join("outside_sib");
        let nested = ceiling.join("apps/web");
        let sib_ok = ceiling.join("libs/core");
        let sib_overlap = ceiling.join("libs/core/sub");
        let sib_child = nested.join("inner_dep");
        let schemas = ceiling.join("schemas");
        for d in [
            &nested,
            &sib_ok,
            &sib_overlap,
            &sib_child,
            &outside,
            &schemas,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(
            ceiling.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"stable\"\n",
        )
        .unwrap();
        fs::write(schemas.join("a.json"), "{}\n").unwrap();

        let ws = TargetWorkspace {
            root: nested.clone(),
            enclosing_ceiling: Some(ceiling.clone()),
            has_lockfile: false,
            members: Vec::new(),
            siblings: vec![
                SiblingDependency {
                    slug: "00-core".to_owned(),
                    name: "core".to_owned(),
                    source_root: sib_ok.clone(),
                    parent_workspace_root: None,
                },
                SiblingDependency {
                    slug: "01-sub".to_owned(),
                    name: "sub".to_owned(),
                    source_root: sib_overlap,
                    parent_workspace_root: None,
                },
                SiblingDependency {
                    slug: "02-ancestor".to_owned(),
                    name: "ancestor".to_owned(),
                    source_root: ceiling.clone(),
                    parent_workspace_root: None,
                },
                SiblingDependency {
                    slug: "03-child".to_owned(),
                    name: "child".to_owned(),
                    source_root: sib_child,
                    parent_workspace_root: None,
                },
                SiblingDependency {
                    slug: "04-outside".to_owned(),
                    name: "outside".to_owned(),
                    source_root: outside,
                    parent_workspace_root: None,
                },
            ],
        };

        let layout = resolve_enclosing_layout(&ws, None, None).unwrap();
        assert!(layout.enclosing_ceiling.is_some());
        assert_eq!(
            layout.workspace_rel_in_scratch.as_str(),
            "enclosing/apps/web"
        );
        assert_eq!(
            layout.sibling_dest_rel("00-core").as_str(),
            "enclosing/libs/core"
        );
        assert_eq!(
            layout.sibling_dest_rel("01-sub").as_str(),
            "siblings/01-sub"
        );
        assert_eq!(
            layout.sibling_dest_rel("02-ancestor").as_str(),
            "siblings/02-ancestor"
        );
        assert_eq!(
            layout.sibling_dest_rel("03-child").as_str(),
            "siblings/03-child"
        );
        assert_eq!(
            layout.sibling_dest_rel("04-outside").as_str(),
            "siblings/04-outside"
        );
        assert!(layout.enclosing_sibling_subtrees.contains("libs/core"));
        assert!(
            layout
                .enclosing_toolchain_files
                .contains("rust-toolchain.toml")
        );

        // Sibling overlapping an extra_sibling_asset fails closed.
        let asset_plan = validate_and_collect_sibling_assets(
            &ceiling,
            &nested,
            &["../../schemas".to_owned()],
            SiblingAssetCaps::default(),
            None,
        )
        .unwrap()
        .unwrap();
        let ws_overlap_asset = TargetWorkspace {
            root: nested.clone(),
            enclosing_ceiling: Some(ceiling.clone()),
            has_lockfile: false,
            members: Vec::new(),
            siblings: vec![SiblingDependency {
                slug: "00-schemas".to_owned(),
                name: "schemas".to_owned(),
                source_root: schemas.clone(),
                parent_workspace_root: None,
            }],
        };
        assert!(matches!(
            resolve_enclosing_layout(&ws_overlap_asset, Some(&asset_plan), None),
            Err(ExecError::ScratchMirror { .. })
        ));

        // Extra sibling asset overlapping an enclosing toolchain file fails closed.
        let tc_asset_plan = validate_and_collect_sibling_assets(
            &ceiling,
            &nested,
            &["../../rust-toolchain.toml".to_owned()],
            SiblingAssetCaps::default(),
            None,
        )
        .unwrap()
        .unwrap();
        let ws_empty = TargetWorkspace {
            root: nested,
            enclosing_ceiling: Some(ceiling.clone()),
            has_lockfile: false,
            members: Vec::new(),
            siblings: Vec::new(),
        };
        assert!(matches!(
            resolve_enclosing_layout(&ws_empty, Some(&tc_asset_plan), None),
            Err(ExecError::ScratchMirror { .. })
        ));

        // Copy + incremental sync + unchanged skip + edit rewrite + prune.
        let scratch = tempfile::tempdir().unwrap();
        let mut stats = ScratchStats::default();
        copy_enclosing_toolchain_files(scratch.path(), &layout, &mut stats, None).unwrap();
        assert_eq!(stats.files_copied, 1);

        let mut sync_stats = ScratchStats::default();
        sync_enclosing_toolchain_files_incremental(scratch.path(), &layout, &mut sync_stats, None)
            .unwrap();
        assert_eq!(sync_stats.files_copied, 0);

        fs::write(
            ceiling.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.89.0\"\n",
        )
        .unwrap();
        let mut edit_stats = ScratchStats::default();
        sync_enclosing_toolchain_files_incremental(scratch.path(), &layout, &mut edit_stats, None)
            .unwrap();
        assert_eq!(edit_stats.files_copied, 1);

        // Stale file inside enclosing/ is pruned while preserving workspace, sibling, and toolchain.
        fs::create_dir_all(scratch.path().join("enclosing/apps/web")).unwrap();
        fs::create_dir_all(scratch.path().join("enclosing/libs/core")).unwrap();
        fs::write(scratch.path().join("enclosing/stale.txt"), "old").unwrap();
        prune_enclosing_stale_entries(
            scratch.path(),
            "apps/web",
            &BTreeSet::new(),
            &layout.enclosing_sibling_subtrees,
            &layout.enclosing_toolchain_files,
            None,
        )
        .unwrap();
        assert!(!scratch.path().join("enclosing/stale.txt").exists());
        assert!(scratch.path().join("enclosing/apps/web").is_dir());
        assert!(scratch.path().join("enclosing/libs/core").is_dir());
        assert!(
            scratch
                .path()
                .join("enclosing/rust-toolchain.toml")
                .is_file()
        );

        clear_readonly_for_teardown(&scratch.path().join("enclosing"), scratch.path(), None)
            .unwrap();

        // Additional edge branches: non-enclosing with/without plan, outside ceiling,
        // disappeared toolchain, and runtime symlink traps.
        let non_enc_ws = TargetWorkspace {
            root: ceiling.join("apps/web"),
            enclosing_ceiling: None,
            has_lockfile: false,
            members: Vec::new(),
            siblings: Vec::new(),
        };
        let non_enc_plan = resolve_enclosing_layout(&non_enc_ws, None, None).unwrap();
        assert!(non_enc_plan.enclosing_ceiling.is_none());
        assert_eq!(non_enc_plan.workspace_rel_in_scratch.as_str(), "workspace");
        let with_asset_fallback =
            resolve_enclosing_layout(&non_enc_ws, Some(&asset_plan), None).unwrap();
        assert!(with_asset_fallback.enclosing_ceiling.is_some());

        let provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder().build();
        use opentelemetry::metrics::MeterProvider as _;
        let metrics = crate::scratch::ScratchMetrics::new(&provider.meter("enclosing-test"));
        let outside_ws = TargetWorkspace {
            root: base.path().join("outside_sib"),
            enclosing_ceiling: Some(ceiling.clone()),
            has_lockfile: false,
            members: Vec::new(),
            siblings: Vec::new(),
        };
        assert!(matches!(
            resolve_enclosing_layout(&outside_ws, None, Some(&metrics)),
            Err(ExecError::ScratchMirror { .. })
        ));

        let mut no_op_stats = ScratchStats::default();
        copy_enclosing_toolchain_files(scratch.path(), &non_enc_plan, &mut no_op_stats, None)
            .unwrap();
        sync_enclosing_toolchain_files_incremental(
            scratch.path(),
            &non_enc_plan,
            &mut no_op_stats,
            None,
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_ceiling = base.path().join("sym_ceiling_link");
            symlink(&ceiling, &sym_ceiling).unwrap();
            assert!(matches!(
                discover_enclosing_toolchain_files(
                    &sym_ceiling,
                    &WorkspaceRelPath::try_from("apps/web").unwrap(),
                    Some(&metrics),
                ),
                Err(ExecError::ScratchMirror { .. })
            ));
            let sym_ws = TargetWorkspace {
                root: sym_ceiling.join("apps/web"),
                enclosing_ceiling: Some(sym_ceiling),
                has_lockfile: false,
                members: Vec::new(),
                siblings: Vec::new(),
            };
            assert!(matches!(
                resolve_enclosing_layout(&sym_ws, None, Some(&metrics)),
                Err(ExecError::ScratchMirror { .. })
            ));

            // Runtime symlink trap at destination toolchain path during sync.
            let tc_dest = scratch.path().join("enclosing/rust-toolchain.toml");
            fs::remove_file(&tc_dest).unwrap();
            symlink(ceiling.join("schemas/a.json"), &tc_dest).unwrap();
            assert!(matches!(
                sync_enclosing_toolchain_files_incremental(
                    scratch.path(),
                    &layout,
                    &mut no_op_stats,
                    Some(&metrics),
                ),
                Err(ExecError::ScratchMirror { .. })
            ));
            fs::remove_file(&tc_dest).unwrap();
        }

        // Disappeared source toolchain file during copy/sync fails closed.
        fs::remove_file(ceiling.join("rust-toolchain.toml")).unwrap();
        assert!(matches!(
            copy_enclosing_toolchain_files(
                scratch.path(),
                &layout,
                &mut no_op_stats,
                Some(&metrics),
            ),
            Err(ExecError::ScratchMirror { .. })
        ));
        assert!(matches!(
            sync_enclosing_toolchain_files_incremental(
                scratch.path(),
                &layout,
                &mut no_op_stats,
                Some(&metrics),
            ),
            Err(ExecError::ScratchMirror { .. })
        ));
    }
}
