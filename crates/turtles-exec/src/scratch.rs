//! Symlink-safe ephemeral scratch mirroring of a target workspace and its
//! declared `../sibling` path dependencies.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Meter};
use tempfile::{Builder, TempDir};
use tracing::{info_span, warn};
use turtles_model::{
    DEFAULT_MAX_DIAGNOSTIC_BYTES, MAX_CONFIG_BYTES, PathContainmentError, WorkspaceRelPath,
    create_confined_dir_all, is_symlink_or_reparse, open_confined_readonly,
    open_confined_truncate_writable, read_bounded_utf8, sanitize_diagnostic_with_paths,
    scrub_host_path, validate_confined_dir_root,
};

use crate::workspace::{lexical_is_under, lexical_relative, lexical_resolve};
use crate::{ExecError, TargetWorkspace, os_type_label};

pub const DEFAULT_MAX_DIR_DEPTH: usize = 128;

#[derive(Debug, Clone)]
pub struct ScratchOptions {
    /// Parent directory for the ephemeral `turtles-scratch-*` dir; defaults to
    /// the ambient temporary directory.
    pub parent_dir: Option<PathBuf>,
    /// Maximum directory depth mirrored from any source root.
    pub max_dir_depth: usize,
}

impl Default for ScratchOptions {
    fn default() -> Self {
        Self {
            parent_dir: None,
            max_dir_depth: DEFAULT_MAX_DIR_DEPTH,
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

    fn note_confinement_rejected(&self) {
        self.confinement_rejected_total
            .add(1, &[KeyValue::new("os.type", os_type_label())]);
    }

    fn record_disk_ratio(&self, ratio: f64) {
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
}

impl ScratchStats {
    pub fn disk_ratio(&self) -> f64 {
        if self.source_bytes == 0 {
            return 1.0;
        }
        self.scratch_bytes as f64 / self.source_bytes as f64
    }
}

/// RAII scratch mirror: dropping it removes the whole `turtles-scratch-*` tree.
#[derive(Debug)]
pub struct ScratchWorkspace {
    temp: TempDir,
    stats: ScratchStats,
}

impl ScratchWorkspace {
    pub fn scratch_root(&self) -> &Path {
        self.temp.path()
    }

    pub fn workspace_root(&self) -> PathBuf {
        self.temp.path().join("workspace")
    }

    /// Dedicated `CARGO_TARGET_DIR` for builds inside the scratch mirror.
    pub fn cargo_target_dir(&self) -> PathBuf {
        self.temp.path().join("target")
    }

    pub fn sibling_root(&self, slug: &str) -> PathBuf {
        self.temp.path().join("siblings").join(slug)
    }

    pub fn stats(&self) -> &ScratchStats {
        &self.stats
    }
}

struct CopyCtx<'a> {
    options: &'a ScratchOptions,
    stats: &'a mut ScratchStats,
    metrics: Option<&'a ScratchMetrics>,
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
    let temp = match &options.parent_dir {
        Some(parent) => builder.tempdir_in(parent),
        None => builder.tempdir(),
    }
    .map_err(|err| ExecError::ScratchIo {
        path: parent_label(options),
        kind: err.kind(),
    })?;
    let scratch_root = temp.path().to_path_buf();

    verify_scratch_root_permissions(&scratch_root)?;

    let workspace_dir_rel = WorkspaceRelPath::try_from("workspace").map_err(containment)?;
    let siblings_dir_rel = WorkspaceRelPath::try_from("siblings").map_err(containment)?;
    let target_dir_rel = WorkspaceRelPath::try_from("target").map_err(containment)?;
    create_confined_dir_all(&scratch_root, &workspace_dir_rel).map_err(containment)?;
    create_confined_dir_all(&scratch_root, &siblings_dir_rel).map_err(containment)?;
    create_confined_dir_all(&scratch_root, &target_dir_rel).map_err(containment)?;

    let workspace_dir = workspace_dir_rel.to_confined_path(&scratch_root);
    let siblings_dir = siblings_dir_rel.to_confined_path(&scratch_root);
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
        copy_tree(&workspace.root, &workspace_dir, &mut ctx)?;
        for sibling in &workspace.siblings {
            validate_source_root(&sibling.source_root, &ctx)?;
            let slug_rel = WorkspaceRelPath::try_from(format!("siblings/{}", sibling.slug))
                .map_err(containment)?;
            create_confined_dir_all(&scratch_root, &slug_rel).map_err(containment)?;
            ctx.stats.dirs_created += 1;
            let dest = slug_rel.to_confined_path(&scratch_root);
            copy_tree(&sibling.source_root, &dest, &mut ctx)?;
        }
    }

    rewrite_scratch_manifests(workspace, &scratch_root, &workspace_dir, &siblings_dir)?;

    if let Some(metrics) = metrics {
        metrics.record_disk_ratio(stats.disk_ratio());
    }

    Ok(ScratchWorkspace { temp, stats })
}

fn parent_label(options: &ScratchOptions) -> String {
    match &options.parent_dir {
        Some(parent) => scrub_host_path(parent, parent),
        None => "<temp-dir>".to_owned(),
    }
}

fn verify_scratch_root_permissions(scratch_root: &Path) -> Result<(), ExecError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(scratch_root)
            .map_err(|err| ExecError::ScratchIo {
                path: ".".to_owned(),
                kind: err.kind(),
            })?
            .permissions()
            .mode();
        if mode & 0o777 != 0o700 {
            return Err(ExecError::ScratchMirror {
                detail: format!(
                    "scratch root permissions were {:#o} but 0700 is required",
                    mode & 0o777
                ),
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = scratch_root;
    }
    Ok(())
}

fn containment(err: PathContainmentError) -> ExecError {
    match err {
        PathContainmentError::NotFound { path } => ExecError::ScratchIo {
            path,
            kind: io::ErrorKind::NotFound,
        },
        PathContainmentError::Io { path, kind } => ExecError::ScratchIo { path, kind },
        other => ExecError::ScratchMirror {
            detail: other.to_string(),
        },
    }
}

fn validate_source_root(root: &Path, ctx: &CopyCtx<'_>) -> Result<(), ExecError> {
    validate_confined_dir_root(root).map_err(|err| {
        if matches!(err, PathContainmentError::SymlinkDetected { .. }) {
            if let Some(metrics) = ctx.metrics {
                metrics.note_confinement_rejected();
            }
            warn!(
                target: "turtles_exec",
                "scratch mirroring rejected symlinked source root"
            );
        }
        containment(err)
    })
}

/// Iteratively mirrors `source_root` into `dest_root` with a no-follow
/// worklist bounded by `ctx.options.max_dir_depth`. Symlinks and reparse
/// points anywhere under the tree reject fail-closed and unwind the TempDir.
fn copy_tree(source_root: &Path, dest_root: &Path, ctx: &mut CopyCtx<'_>) -> Result<(), ExecError> {
    let mut queue: Vec<(PathBuf, String)> = vec![(source_root.to_path_buf(), String::new())];

    while let Some((dir, rel)) = queue.pop() {
        let entries = fs::read_dir(&dir).map_err(|err| ExecError::ScratchIo {
            path: scrub_host_path(&dir, source_root),
            kind: err.kind(),
        })?;

        for entry in entries {
            let entry = entry.map_err(|err| ExecError::ScratchIo {
                path: scrub_host_path(&dir, source_root),
                kind: err.kind(),
            })?;
            let name = entry.file_name();
            let Some(name) = name.to_str().map(str::to_owned) else {
                reject_confinement(ctx, "<non-UTF-8 path entry>")?;
                continue;
            };

            let full = dir.join(&name);
            let meta = fs::symlink_metadata(&full).map_err(|err| ExecError::ScratchIo {
                path: scrub_host_path(&full, source_root),
                kind: err.kind(),
            })?;
            if is_symlink_or_reparse(&meta) {
                let scrubbed = scrub_host_path(&full, source_root);
                if let Some(metrics) = ctx.metrics {
                    metrics.note_confinement_rejected();
                }
                warn!(
                    target: "turtles_exec",
                    "scratch mirroring rejected symlink or reparse point at {}", scrubbed
                );
                return Err(ExecError::ScratchMirror {
                    detail: format!("symlink or reparse point rejected at '{scrubbed}'"),
                });
            }

            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };

            if meta.file_type().is_dir() {
                if (rel.is_empty() && name == "target")
                    || name == ".git"
                    || (rel == ".turtles" && name == "cache")
                {
                    ctx.stats.excluded_dirs += 1;
                    continue;
                }
                let depth = child_rel.split('/').count();
                if depth > ctx.options.max_dir_depth {
                    return Err(ExecError::ScratchMirror {
                        detail: format!(
                            "mirrored directory depth exceeded {}",
                            ctx.options.max_dir_depth
                        ),
                    });
                }
                let child_rel =
                    WorkspaceRelPath::try_from(child_rel.as_str()).map_err(containment)?;
                create_confined_dir_all(dest_root, &child_rel).map_err(containment)?;
                ctx.stats.dirs_created += 1;
                queue.push((full, child_rel.as_str().to_owned()));
            } else if meta.file_type().is_file() {
                let file_rel =
                    WorkspaceRelPath::try_from(child_rel.as_str()).map_err(containment)?;
                let mut src = open_confined_readonly(source_root, &file_rel)
                    .map_err(|err| source_containment(source_root, &file_rel, ctx, err))?;
                let mut dst =
                    open_confined_truncate_writable(dest_root, &file_rel).map_err(containment)?;
                let copied = io::copy(&mut src, &mut dst).map_err(|err| ExecError::ScratchIo {
                    path: file_rel.as_str().to_owned(),
                    kind: err.kind(),
                })?;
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

fn reject_confinement(ctx: &CopyCtx<'_>, label: &str) -> Result<(), ExecError> {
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

fn source_containment(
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
/// member, and sibling manifests onto the mirrored `siblings/<slug>` layout,
/// rejecting undeclared external paths fail-closed.
fn rewrite_scratch_manifests(
    workspace: &TargetWorkspace,
    scratch_root: &Path,
    workspace_dir: &Path,
    siblings_dir: &Path,
) -> Result<(), ExecError> {
    struct ScratchManifest {
        /// Absolute mirrored manifest file path.
        file: PathBuf,
        /// Source manifest dir used to resolve copied `path` strings.
        source_dir: PathBuf,
        /// Path of the mirrored manifest relative to the scratch root.
        rel_to_scratch: String,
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
        rel_to_scratch: "workspace/Cargo.toml".to_owned(),
    });
    for member in &workspace.members {
        let source_dir = match member.manifest_rel.parent() {
            Some(parent) => parent.to_confined_path(&workspace.root),
            None => workspace.root.clone(),
        };
        push_manifest(ScratchManifest {
            file: member.manifest_rel.to_confined_path(workspace_dir),
            source_dir,
            rel_to_scratch: format!("workspace/{}", member.manifest_rel.as_str()),
        });
    }
    for sibling in &workspace.siblings {
        push_manifest(ScratchManifest {
            file: siblings_dir.join(&sibling.slug).join("Cargo.toml"),
            source_dir: sibling.source_root.clone(),
            rel_to_scratch: format!("siblings/{}/Cargo.toml", sibling.slug),
        });
    }

    for manifest in manifests {
        let rel =
            WorkspaceRelPath::try_from(manifest.rel_to_scratch.as_str()).map_err(containment)?;
        let mut file = open_confined_readonly(scratch_root, &rel).map_err(containment)?;
        let text =
            read_bounded_utf8(&mut file, MAX_CONFIG_BYTES).map_err(|err| ExecError::ScratchIo {
                path: rel.as_str().to_owned(),
                kind: match err {
                    turtles_model::ReadBoundedError::LimitExceeded { .. } => {
                        io::ErrorKind::FileTooLarge
                    }
                    turtles_model::ReadBoundedError::InvalidUtf8 => io::ErrorKind::InvalidData,
                    turtles_model::ReadBoundedError::Io { kind } => kind,
                },
            })?;
        drop(file);

        let mut value: toml::Value =
            toml::from_str(&text).map_err(|err| ExecError::ScratchMirror {
                detail: sanitize_diagnostic_with_paths(
                    &format!("scratch manifest parse failed: {err}"),
                    Some(&manifest.source_dir),
                    DEFAULT_MAX_DIAGNOSTIC_BYTES,
                ),
            })?;

        let mirror_dir = manifest
            .file
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| workspace_dir.to_path_buf());
        let mut changed = false;
        rewrite_manifest_paths(
            &mut value,
            workspace,
            workspace_dir,
            siblings_dir,
            &manifest.source_dir,
            &mirror_dir,
            &mut changed,
        )?;

        if changed {
            let serialized = toml::to_string(&value).map_err(|err| ExecError::ScratchMirror {
                detail: format!("scratch manifest serialization failed: {err}"),
            })?;
            let mut out =
                open_confined_truncate_writable(scratch_root, &rel).map_err(containment)?;
            out.write_all(serialized.as_bytes())
                .map_err(|err| ExecError::ScratchIo {
                    path: rel.as_str().to_owned(),
                    kind: err.kind(),
                })?;
        }
    }

    Ok(())
}

fn rewrite_manifest_paths(
    value: &mut toml::Value,
    workspace: &TargetWorkspace,
    workspace_dir: &Path,
    siblings_dir: &Path,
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
                workspace_dir,
                siblings_dir,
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
            workspace_dir,
            siblings_dir,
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
                        workspace_dir,
                        siblings_dir,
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

fn rewrite_dep_table(
    deps: &mut toml::Value,
    workspace: &TargetWorkspace,
    workspace_dir: &Path,
    siblings_dir: &Path,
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
            workspace_dir,
            siblings_dir,
            source_manifest_dir,
            &raw_path,
        )?;
        let new_path = lexical_relative(mirror_manifest_dir, &target_dir).ok_or_else(|| {
            ExecError::SiblingPathRejected {
                path: raw_path.clone(),
                detail: "mirrored dependency shares no common scratch root".to_owned(),
            }
        })?;
        if new_path != raw_path {
            spec_table.insert("path".to_owned(), toml::Value::String(new_path));
            *changed = true;
        }
    }
    Ok(())
}

fn resolve_dep_scratch_dir(
    workspace: &TargetWorkspace,
    workspace_dir: &Path,
    siblings_dir: &Path,
    source_manifest_dir: &Path,
    raw_path: &str,
) -> Result<PathBuf, ExecError> {
    let abs = lexical_resolve(source_manifest_dir, raw_path).ok_or_else(|| {
        ExecError::SiblingPathRejected {
            path: raw_path.to_owned(),
            detail: "path escapes the filesystem root".to_owned(),
        }
    })?;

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
            let sib_root = siblings_dir.join(&sibling.slug);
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
mod tests {
    use std::fs;

    use super::{ScratchOptions, ScratchStats, prepare_scratch};
    use crate::{DiscoverOptions, ExecError, TargetWorkspace, discover_workspace};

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
}
