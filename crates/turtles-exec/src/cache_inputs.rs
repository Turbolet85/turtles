//! Dependency-aware, stray-file-immune workspace input fingerprinting with
//! bounded no-follow symlink confinement and pure-Rust static `.rs` asset discovery.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::{fs, io};

use tracing::{info_span, warn};
use turtles_model::{
    CacheKey, DEFAULT_CACHE_DIR, DEFAULT_MAX_DIAGNOSTIC_BYTES, DEFAULT_OUTPUT_DIR, FramedHasher,
    MAX_CACHE_SHARD_BYTES, MAX_CONFIG_BYTES, PathContainmentError, ReadBoundedError, TurtlesError,
    WorkspaceRelPath, is_symlink_or_reparse, open_confined_readonly, read_bounded,
    sanitize_diagnostic_fragment, scrub_host_path, validate_confined_dir_root,
};

use crate::cache::{CacheMetrics, WorkspaceSourceSnapshot};
use crate::cache_inputs_parallel::{bounded_hash_workers, run_parallel_batch};
use crate::mirror_filter::{EntryAction, MirrorFilterError, WorkspaceMirrorFilter};
use crate::scratch::DEFAULT_MAX_DIR_DEPTH;
use crate::workspace::{
    MAX_SIBLING_MANIFEST_DEPTH, TargetWorkspace, WorkspaceMember, lexical_is_under,
    lexical_relative, lexical_resolve, local_path_deps,
};
use crate::{ExecError, os_type_label};

pub(crate) const DEFAULT_HASH_WORKERS: usize = 4;

const DEFAULT_OUTPUT_ALT_REL: &str = ".turtles/output";
const CFG_FILES: &[&str] = &[
    "rust-toolchain.toml",
    "rust-toolchain",
    ".cargo/config.toml",
    ".cargo/config",
];
const STD_ROOT_DIRS: &[&str] = &["src", "tests", "benches", "examples"];

/// Length-framed BLAKE3 category digests partitioning hashed workspace and sibling
/// inputs so verdict cache misses map cleanly to auditable invalidation reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceCategoryDigests {
    pub manifests_blake3: CacheKey,
    pub cargo_config_blake3: CacheKey,
    pub toolchain_files_blake3: CacheKey,
    pub build_scripts_blake3: CacheKey,
    pub path_deps_blake3: CacheKey,
    pub test_sources_blake3: CacheKey,
    pub rust_sources_blake3: CacheKey,
    pub assets_blake3: CacheKey,
}

impl Default for SourceCategoryDigests {
    fn default() -> Self {
        Self::from_buckets(&Default::default())
    }
}

impl SourceCategoryDigests {
    fn from_buckets(b: &[Vec<(&str, &CacheKey)>; 8]) -> Self {
        Self {
            manifests_blake3: hash_cat("manifests", &b[0]),
            cargo_config_blake3: hash_cat("cargo-config", &b[1]),
            toolchain_files_blake3: hash_cat("toolchain-files", &b[2]),
            build_scripts_blake3: hash_cat("build-scripts", &b[3]),
            path_deps_blake3: hash_cat("path-deps", &b[4]),
            test_sources_blake3: hash_cat("test-sources", &b[5]),
            rust_sources_blake3: hash_cat("rust-sources", &b[6]),
            assets_blake3: hash_cat("assets", &b[7]),
        }
    }
}

fn hash_cat(label: &str, entries: &[(&str, &CacheKey)]) -> CacheKey {
    let mut h = FramedHasher::new("turtles:source-category:v1");
    h.update_str(label).update_u64(entries.len() as u64);
    for (rel, d) in entries {
        h.update_str(rel).update_str(d.as_str());
    }
    h.finalize_cache_key()
}

fn hash_file(rel: &str, bytes: &[u8]) -> CacheKey {
    let mut h = FramedHasher::new("turtles:source-file:v1");
    h.update_str(rel).update_bytes(bytes);
    h.finalize_cache_key()
}

fn reject_conf(err: PathContainmentError, m: Option<&CacheMetrics>) -> ExecError {
    if let Some(m) = m {
        m.record_confinement_rejected("workspace_source");
    }
    ExecError::Model(TurtlesError::PathContainment(err))
}

fn reject_symlink(rel: &str, m: Option<&CacheMetrics>) -> ExecError {
    let path = sanitize_diagnostic_fragment(rel, DEFAULT_MAX_DIAGNOSTIC_BYTES);
    warn!(path = %path, artifact = "workspace_source", "verdict cache source hashing rejected symlink");
    reject_conf(PathContainmentError::SymlinkDetected { path }, m)
}

fn map_filter_err(err: MirrorFilterError, m: Option<&CacheMetrics>) -> ExecError {
    match err {
        MirrorFilterError::SymlinkDetected { path } => reject_symlink(&path, m),
        MirrorFilterError::InvalidIgnoreFile { path, detail } => reject_conf(
            PathContainmentError::InvalidRelativePath {
                reason: format!("{path}: {detail}"),
            },
            m,
        ),
        MirrorFilterError::Io { path, kind } => ExecError::ScratchIo { path, kind },
    }
}

#[derive(Clone, Copy)]
struct WalkCtx<'a> {
    root: &'a Path,
    ex: Option<(&'a WorkspaceRelPath, &'a WorkspaceRelPath)>,
    m: Option<&'a CacheMetrics>,
    allow_confined_file_symlinks: bool,
}

impl WalkCtx<'_> {
    fn is_excluded(self, rel: &str) -> bool {
        if rel.split('/').next() == Some("target") || rel.split('/').any(|s| s == ".git") {
            return true;
        }
        self.ex.is_some_and(|(c, o)| {
            [
                c.as_str(),
                DEFAULT_CACHE_DIR,
                o.as_str(),
                DEFAULT_OUTPUT_DIR,
                DEFAULT_OUTPUT_ALT_REL,
            ]
            .iter()
            .any(|p| rel == *p || rel.starts_with(&format!("{p}/")))
        })
    }

    fn inspect(
        self,
        dir: &Path,
        rel: &str,
        scope_id: usize,
        filter: Option<&mut WorkspaceMirrorFilter>,
        entry: io::Result<fs::DirEntry>,
    ) -> Result<Option<(PathBuf, String, bool, usize)>, ExecError> {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                return Err(ExecError::ScratchIo {
                    path: scrub_host_path(dir, self.root),
                    kind: e.kind(),
                });
            }
        };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            let reason = "non-UTF-8 path entry rejected during source hashing".to_owned();
            return Err(reject_conf(
                PathContainmentError::InvalidRelativePath { reason },
                self.m,
            ));
        };
        let full = dir.join(&name);
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(e) => {
                return Err(ExecError::ScratchIo {
                    path: scrub_host_path(&full, self.root),
                    kind: e.kind(),
                });
            }
        };
        let child = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if let Some(ws_filter) = filter {
            let action = match ws_filter.check_entry(dir, rel, &name, &child, &meta, scope_id) {
                Ok(a) => a,
                Err(e) => return Err(map_filter_err(e, self.m)),
            };
            match action {
                EntryAction::Keep => {}
                EntryAction::SkipDir | EntryAction::SkipEntry => return Ok(None),
            }
            if is_symlink_or_reparse(&meta) {
                if !self.allow_confined_file_symlinks {
                    return Err(reject_symlink(&child, self.m));
                }
                let link_rel = match WorkspaceRelPath::try_from(child.as_str()) {
                    Ok(p) => p,
                    Err(e) => return Err(reject_conf(e, self.m)),
                };
                if crate::confined_symlink::resolve_confined_workspace_file_symlink(
                    self.root, &link_rel,
                )
                .is_err()
                {
                    return Err(reject_symlink(&child, self.m));
                }
                return Ok(Some((full, child, false, scope_id)));
            }
            if meta.file_type().is_dir() {
                if child.split('/').count() > DEFAULT_MAX_DIR_DEPTH {
                    let reason = format!("source directory depth exceeded {DEFAULT_MAX_DIR_DEPTH}");
                    return Err(ExecError::Model(TurtlesError::PathContainment(
                        PathContainmentError::InvalidRelativePath { reason },
                    )));
                }
                let child_scope = match ws_filter.enter_dir(&full, &child, scope_id) {
                    Ok(s) => s,
                    Err(e) => return Err(map_filter_err(e, self.m)),
                };
                return Ok(Some((full, child, true, child_scope)));
            }
            return Ok(meta
                .file_type()
                .is_file()
                .then_some((full, child, false, scope_id)));
        }
        if is_symlink_or_reparse(&meta) {
            if !self.allow_confined_file_symlinks {
                return Err(reject_symlink(&child, self.m));
            }
            let link_rel = match WorkspaceRelPath::try_from(child.as_str()) {
                Ok(p) => p,
                Err(e) => return Err(reject_conf(e, self.m)),
            };
            if crate::confined_symlink::resolve_confined_workspace_file_symlink(
                self.root, &link_rel,
            )
            .is_err()
            {
                return Err(reject_symlink(&child, self.m));
            }
            return Ok(Some((full, child, false, scope_id)));
        }
        if meta.file_type().is_dir() {
            if self.is_excluded(&child) {
                return Ok(None);
            }
            if child.split('/').count() > DEFAULT_MAX_DIR_DEPTH {
                let reason = format!("source directory depth exceeded {DEFAULT_MAX_DIR_DEPTH}");
                return Err(ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::InvalidRelativePath { reason },
                )));
            }
            return Ok(Some((full, child, true, scope_id)));
        }
        Ok(meta
            .file_type()
            .is_file()
            .then_some((full, child, false, scope_id)))
    }

    fn walk(
        self,
        start_dir: PathBuf,
        start_rel: String,
        mut filter: Option<&mut WorkspaceMirrorFilter>,
        mut on_file: impl FnMut(WorkspaceRelPath) -> Result<(), ExecError>,
    ) -> Result<(), ExecError> {
        let start_scope = if let Some(ws_filter) = filter.as_deref_mut() {
            match ws_filter.scope_for_dir(self.root, &start_rel) {
                Ok(s) => s,
                Err(e) => return Err(map_filter_err(e, self.m)),
            }
        } else {
            0
        };
        let mut stack = vec![(start_dir, start_rel, start_scope)];
        while let Some((dir, rel, scope_id)) = stack.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) => {
                    return Err(ExecError::ScratchIo {
                        path: scrub_host_path(&dir, self.root),
                        kind: e.kind(),
                    });
                }
            };
            for entry in entries {
                let Some((full, child, is_dir, child_scope)) =
                    self.inspect(&dir, &rel, scope_id, filter.as_deref_mut(), entry)?
                else {
                    continue;
                };
                if is_dir {
                    stack.push((full, child, child_scope));
                } else {
                    let p = match WorkspaceRelPath::try_from(child.as_str()) {
                        Ok(p) => p,
                        Err(e) => return Err(ExecError::Model(TurtlesError::PathContainment(e))),
                    };
                    on_file(p)?;
                }
            }
        }
        Ok(())
    }

    fn read_limited(
        self,
        rel: &WorkspaceRelPath,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, ExecError> {
        let is_ignore_file = rel.as_str().rsplit('/').next() == Some(".gitignore");
        let mut file = match open_confined_readonly(self.root, rel) {
            Ok(f) => f,
            Err(PathContainmentError::NotFound { .. }) => return Ok(None),
            Err(PathContainmentError::SymlinkDetected { .. })
                if self.allow_confined_file_symlinks && !is_ignore_file =>
            {
                match crate::confined_symlink::resolve_confined_workspace_file_symlink(
                    self.root, rel,
                ) {
                    Ok((_, f, _)) => f,
                    Err(_) => return Err(reject_symlink(rel.as_str(), self.m)),
                }
            }
            Err(err) => return Err(reject_conf(err, self.m)),
        };
        match read_bounded(&mut file, limit) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) => {
                let kind = match err {
                    ReadBoundedError::Io { kind } => kind,
                    _ => io::ErrorKind::InvalidData,
                };
                Err(ExecError::ScratchIo {
                    path: rel.as_str().to_owned(),
                    kind,
                })
            }
        }
    }

    fn read_manifest(self, rel: &WorkspaceRelPath) -> Result<Option<toml::Value>, ExecError> {
        let Some(bytes) = self.read_limited(rel, MAX_CONFIG_BYTES)? else {
            return Ok(None);
        };
        let text = match String::from_utf8(bytes) {
            Ok(t) => t,
            Err(_) => {
                return Err(ExecError::WorkspaceDiscovery {
                    detail: format!("manifest '{}' is not valid UTF-8", rel.as_str()),
                });
            }
        };
        match toml::from_str(&text) {
            Ok(val) => Ok(Some(val)),
            Err(e) => Err(ExecError::WorkspaceDiscovery {
                detail: format!("manifest '{}' parse failed: {e}", rel.as_str()),
            }),
        }
    }
}

#[derive(Default)]
struct State {
    files: BTreeMap<String, CacheKey>,
    queued_files: BTreeSet<WorkspaceRelPath>,
    scanned_rs: BTreeSet<String>,
    path_dep_dirs: BTreeSet<String>,
    build_scripts: BTreeSet<String>,
    test_targets: BTreeSet<String>,
}

struct HashedWorkspaceFile {
    rel: WorkspaceRelPath,
    digest: CacheKey,
    static_refs: Option<Vec<(bool, String, bool)>>,
}

struct SiblingHashTask {
    root: PathBuf,
    rel: WorkspaceRelPath,
    key: String,
    hash_label: String,
    max_bytes: usize,
}

struct Collector<'a> {
    ws: &'a TargetWorkspace,
    ctx: WalkCtx<'a>,
    filter: &'a mut WorkspaceMirrorFilter,
    st: State,
}

impl Collector<'_> {
    fn enqueue_regular(&mut self, rel: &WorkspaceRelPath) {
        let r = rel.as_str();
        if !self.st.files.contains_key(r) {
            self.st.queued_files.insert(rel.clone());
        }
    }

    fn flush_queued_waves(&mut self, jobs: usize) -> Result<(), ExecError> {
        while !self.st.queued_files.is_empty() {
            let pending = std::mem::take(&mut self.st.queued_files);
            let batch: Vec<(WorkspaceRelPath, bool)> = pending
                .into_iter()
                .filter(|rel| !self.st.files.contains_key(rel.as_str()))
                .map(|rel| {
                    let is_build = rel.as_str().rsplit('/').next() == Some("build.rs")
                        || self.st.build_scripts.contains(rel.as_str());
                    (rel, is_build)
                })
                .collect();
            if batch.is_empty() {
                break;
            }
            let ctx = self.ctx;
            let hashed = run_parallel_batch(&batch, jobs, |(rel, is_build)| {
                let Some(bytes) = ctx.read_limited(rel, MAX_CACHE_SHARD_BYTES)? else {
                    return Ok(None);
                };
                let r = rel.as_str();
                let digest = hash_file(r, &bytes);
                let static_refs = if r.ends_with(".rs") {
                    String::from_utf8(bytes)
                        .ok()
                        .map(|text| scan_rs_static_refs(&text, *is_build))
                } else {
                    None
                };
                Ok(Some(HashedWorkspaceFile {
                    rel: rel.clone(),
                    digest,
                    static_refs,
                }))
            })?;
            for entry in hashed.into_iter().flatten() {
                let r = entry.rel.as_str().to_owned();
                self.st.files.insert(r.clone(), entry.digest);
                if let Some(refs) = entry.static_refs
                    && self.st.scanned_rs.insert(r)
                {
                    let rs_dir = entry.rel.parent().map_or_else(
                        || self.ws.root.clone(),
                        |p| p.to_confined_path(&self.ws.root),
                    );
                    let m_dir = self.manifest_dir_for(&entry.rel);
                    for (from_m, path, allow_dir) in refs {
                        self.include_res(if from_m { &m_dir } else { &rs_dir }, &path, allow_dir)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn include(&mut self, rel: &WorkspaceRelPath, allow_dir: bool) -> Result<bool, ExecError> {
        let r = rel.as_str();
        let is_ignore_file = r.rsplit('/').next() == Some(".gitignore");
        if self.ctx.is_excluded(r)
            || (!allow_dir && (self.st.files.contains_key(r) || self.st.queued_files.contains(rel)))
        {
            return Ok(self.st.files.contains_key(r) || self.st.queued_files.contains(rel));
        }
        let full = rel.to_confined_path(&self.ws.root);
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(ExecError::ScratchIo {
                    path: scrub_host_path(&full, self.ctx.root),
                    kind: e.kind(),
                });
            }
        };
        if is_symlink_or_reparse(&meta) {
            if !self.ctx.allow_confined_file_symlinks || is_ignore_file {
                return Err(reject_symlink(r, self.ctx.m));
            }
            if crate::confined_symlink::resolve_confined_workspace_file_symlink(self.ctx.root, rel)
                .is_err()
            {
                return Err(reject_symlink(r, self.ctx.m));
            }
            self.enqueue_regular(rel);
            return Ok(true);
        }
        if meta.file_type().is_file() {
            self.enqueue_regular(rel);
            return Ok(true);
        }
        if allow_dir && meta.file_type().is_dir() {
            let mut found = Vec::new();
            self.ctx.walk(full, r.to_owned(), Some(self.filter), |f| {
                found.push(f);
                Ok(())
            })?;
            for f in found {
                self.enqueue_regular(&f);
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn resolve(&self, base: &Path, raw: &str) -> Option<WorkspaceRelPath> {
        let res = lexical_resolve(base, raw)?;
        let rel = lexical_is_under(&self.ws.root, &res)
            .then(|| lexical_relative(&self.ws.root, &res))??;
        (rel != ".")
            .then(|| WorkspaceRelPath::try_from(rel.as_str()).ok())?
            .filter(|r| !self.ctx.is_excluded(r.as_str()))
    }

    fn include_res(
        &mut self,
        base: &Path,
        raw: &str,
        allow_dir: bool,
    ) -> Result<Option<WorkspaceRelPath>, ExecError> {
        let Some(rel) = self.resolve(base, raw) else {
            return Ok(None);
        };
        Ok(self.include(&rel, allow_dir)?.then_some(rel))
    }

    fn collect_configs(&mut self) -> Result<(), ExecError> {
        for raw in ["Cargo.toml", "Cargo.lock", ".gitignore"]
            .into_iter()
            .chain(CFG_FILES.iter().copied())
        {
            if let Ok(rel) = WorkspaceRelPath::try_from(raw) {
                self.include(&rel, false)?;
            }
        }
        for m in &self.ws.members {
            let mut cur = m.manifest_rel.parent();
            while let Some(dir) = cur {
                for cfg in CFG_FILES {
                    if let Ok(rel) = WorkspaceRelPath::try_from(format!("{}/{cfg}", dir.as_str())) {
                        self.include(&rel, false)?;
                    }
                }
                cur = dir.parent();
            }
        }
        Ok(())
    }

    fn collect_member(&mut self, m: &WorkspaceMember) -> Result<(), ExecError> {
        let dir_rel = m.manifest_rel.parent();
        let dir_abs = dir_rel.as_ref().map_or_else(
            || self.ws.root.clone(),
            |d| d.to_confined_path(&self.ws.root),
        );
        if let Some(val) = self.ctx.read_manifest(&m.manifest_rel)? {
            self.record_manifest_refs(&val, &dir_abs, dir_rel.is_none())?;
        }
        if let Some(d) = &dir_rel {
            self.include(d, true)?;
        } else {
            if let Ok(rel) = WorkspaceRelPath::try_from("build.rs") {
                self.include(&rel, false)?;
            }
            for d in STD_ROOT_DIRS {
                if let Ok(rel) = WorkspaceRelPath::try_from(*d) {
                    self.include(&rel, true)?;
                }
            }
        }
        for t in m
            .targets
            .iter()
            .map(|t| &t.rel_path)
            .chain(m.extra_target_paths.iter())
        {
            self.include(t, false)?;
            if let Some(p) = t.parent()
                && !dir_rel.as_ref().is_some_and(|d| {
                    p.as_str() == d.as_str() || p.as_str().starts_with(&format!("{}/", d.as_str()))
                })
            {
                self.include(&p, true)?;
            }
        }
        Ok(())
    }

    fn record_root_pkg_refs(&mut self, pkg: &toml::Table, dir: &Path) -> Result<(), ExecError> {
        for key in ["readme", "license-file"] {
            if let Some(p) = pkg.get(key).and_then(toml::Value::as_str) {
                self.include_res(dir, p, false)?;
            }
        }
        for s in pkg
            .get("include")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
        {
            let t = s.trim_start_matches('/');
            if !t.is_empty() && !t.starts_with('!') && !t.contains(['*', '?', '[', ']']) {
                self.include_res(dir, t, true)?;
            }
        }
        Ok(())
    }

    fn record_manifest_refs(
        &mut self,
        manifest: &toml::Value,
        dir: &Path,
        is_root: bool,
    ) -> Result<(), ExecError> {
        if let Some(pkg) = manifest.get("package").and_then(toml::Value::as_table) {
            if let Some(b) = pkg.get("build").and_then(toml::Value::as_str)
                && let Some(rel) = self.include_res(dir, b, false)?
            {
                self.st.build_scripts.insert(rel.as_str().to_owned());
            }
            if is_root {
                self.record_root_pkg_refs(pkg, dir)?;
            }
        }
        for p in manifest
            .get("test")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|t| t.as_table()?.get("path")?.as_str())
        {
            if let Some(rel) = self.include_res(dir, p, false)? {
                self.st.test_targets.insert(rel.as_str().to_owned());
            }
        }
        Ok(())
    }

    fn collect_in_ws_path_deps(&mut self) -> Result<(), ExecError> {
        let member_dirs: BTreeSet<String> = self
            .ws
            .members
            .iter()
            .filter_map(|m| m.manifest_rel.parent().map(|p| p.as_str().to_owned()))
            .collect();
        let (mut seen, mut q) = (BTreeSet::new(), VecDeque::new());
        for rel in WorkspaceRelPath::try_from("Cargo.toml")
            .into_iter()
            .chain(self.ws.members.iter().map(|m| m.manifest_rel.clone()))
        {
            if seen.insert(rel.as_str().to_owned()) {
                q.push_back((rel, 0usize));
            }
        }
        while let Some((m_rel, depth)) = q.pop_front() {
            if depth > MAX_SIBLING_MANIFEST_DEPTH {
                return Err(ExecError::WorkspaceDiscovery {
                    detail: format!(
                        "in-workspace path-dependency depth exceeded {MAX_SIBLING_MANIFEST_DEPTH}"
                    ),
                });
            }
            self.enqueue_deps(&m_rel, depth, &member_dirs, &mut seen, &mut q)?;
        }
        Ok(())
    }

    fn enqueue_deps(
        &mut self,
        m_rel: &WorkspaceRelPath,
        depth: usize,
        member_dirs: &BTreeSet<String>,
        seen: &mut BTreeSet<String>,
        q: &mut VecDeque<(WorkspaceRelPath, usize)>,
    ) -> Result<(), ExecError> {
        let Some(val) = self.ctx.read_manifest(m_rel)? else {
            return Ok(());
        };
        let dir = m_rel.parent().map_or_else(
            || self.ws.root.clone(),
            |p| p.to_confined_path(&self.ws.root),
        );
        let mut deps = local_path_deps(&val);
        if let Some(patch) = val.get("patch").and_then(toml::Value::as_table) {
            for t in patch.values().filter_map(toml::Value::as_table) {
                deps.extend(
                    t.values()
                        .filter_map(|s| s.as_table()?.get("path")?.as_str().map(str::to_owned)),
                );
            }
        }
        for raw in deps {
            let Some(dep) = self.resolve(&dir, &raw) else {
                continue;
            };
            self.include(&dep, true)?;
            if !member_dirs.contains(dep.as_str()) {
                self.st.path_dep_dirs.insert(dep.as_str().to_owned());
            }
            if let Ok(child) = WorkspaceRelPath::try_from(format!("{}/Cargo.toml", dep.as_str()))
                && seen.insert(child.as_str().to_owned())
            {
                q.push_back((child, depth + 1));
            }
        }
        Ok(())
    }

    fn manifest_dir_for(&self, rs_rel: &WorkspaceRelPath) -> PathBuf {
        let best = self
            .ws
            .members
            .iter()
            .filter_map(|m| m.manifest_rel.parent())
            .filter(|p| rs_rel.as_str().starts_with(&format!("{}/", p.as_str())))
            .max_by_key(|p| p.as_str().len());
        if let Some(p) = best {
            return p.to_confined_path(&self.ws.root);
        }
        let mut cur = rs_rel.parent();
        while let Some(dir) = cur {
            let cand = dir.to_confined_path(&self.ws.root);
            if cand.join("Cargo.toml").is_file() {
                return cand;
            }
            cur = dir.parent();
        }
        self.ws.root.clone()
    }

    fn classify(&self, r: &str) -> usize {
        if self
            .st
            .path_dep_dirs
            .iter()
            .any(|d| r == d || r.starts_with(&format!("{d}/")))
        {
            return 4;
        }
        if matches!(r, ".cargo/config.toml" | ".cargo/config")
            || r.ends_with("/.cargo/config.toml")
            || r.ends_with("/.cargo/config")
        {
            return 1;
        }
        match r.rsplit('/').next().unwrap_or(r) {
            "rust-toolchain.toml" | "rust-toolchain" => 2,
            "Cargo.toml" => 0,
            "build.rs" => 3,
            _ if self.st.build_scripts.contains(r) => 3,
            _ if self.st.test_targets.contains(r)
                || (r.ends_with(".rs") && (r.starts_with("tests/") || r.contains("/tests/"))) =>
            {
                5
            }
            _ if r.ends_with(".rs") => 6,
            _ => 7,
        }
    }

    fn category_digests(&self, siblings: &BTreeMap<String, CacheKey>) -> SourceCategoryDigests {
        let mut b: [Vec<(&str, &CacheKey)>; 8] = Default::default();
        for (rel, d) in &self.st.files {
            if rel != "Cargo.lock" {
                b[self.classify(rel)].push((rel.as_str(), d));
            }
        }
        for (rel, d) in siblings {
            b[4].push((rel.as_str(), d));
        }
        SourceCategoryDigests::from_buckets(&b)
    }
}

pub(crate) fn collect_workspace_source_snapshot(
    ws: &TargetWorkspace,
    cache_dir: &WorkspaceRelPath,
    output_dir: &WorkspaceRelPath,
    metrics: Option<&CacheMetrics>,
) -> Result<WorkspaceSourceSnapshot, ExecError> {
    collect_workspace_source_snapshot_parallel(
        ws,
        cache_dir,
        output_dir,
        DEFAULT_HASH_WORKERS,
        metrics,
    )
}

pub(crate) fn collect_workspace_source_snapshot_parallel(
    ws: &TargetWorkspace,
    cache_dir: &WorkspaceRelPath,
    output_dir: &WorkspaceRelPath,
    jobs: usize,
    metrics: Option<&CacheMetrics>,
) -> Result<WorkspaceSourceSnapshot, ExecError> {
    let worker_count = bounded_hash_workers(jobs);
    let snapshot_span = info_span!(
        "cache.source_snapshot",
        "otel.kind" = "internal",
        "os.type" = os_type_label(),
        jobs = worker_count as u64,
        count = tracing::field::Empty,
    );
    let _span_guard = snapshot_span.enter();

    if let Err(e) = validate_confined_dir_root(&ws.root) {
        return Err(reject_conf(e, metrics));
    }
    let mut ws_filter = match WorkspaceMirrorFilter::new(
        ws,
        &[
            cache_dir.as_str(),
            DEFAULT_CACHE_DIR,
            output_dir.as_str(),
            DEFAULT_OUTPUT_DIR,
            DEFAULT_OUTPUT_ALT_REL,
        ],
    ) {
        Ok(f) => f,
        Err(e) => return Err(map_filter_err(e, metrics)),
    };
    let ctx = WalkCtx {
        root: &ws.root,
        ex: Some((cache_dir, output_dir)),
        m: metrics,
        allow_confined_file_symlinks: true,
    };
    ctx.walk(ws.root.clone(), String::new(), Some(&mut ws_filter), |_| {
        Ok(())
    })?;
    let mut c = Collector {
        ws,
        ctx,
        filter: &mut ws_filter,
        st: State::default(),
    };
    c.collect_configs()?;
    if let Some(ceiling) = ws.enclosing_ceiling.as_deref()
        && let Some(rel_raw) = lexical_relative(ceiling, &ws.root)
        && rel_raw != "."
        && rel_raw != ".."
        && !rel_raw.starts_with("../")
        && let Ok(ws_rel) = WorkspaceRelPath::try_from(rel_raw.as_str())
    {
        let tc_files =
            match crate::enclosing::discover_enclosing_toolchain_files(ceiling, &ws_rel, None) {
                Ok(f) => f,
                Err(err) => return Err(reject_symlink(&err.to_string(), metrics)),
            };
        for entry in tc_files {
            let mut file = match open_confined_readonly(ceiling, &entry.rel_in_ceiling) {
                Ok(f) => f,
                Err(e) => return Err(reject_conf(e, metrics)),
            };
            let bytes = match read_bounded(&mut file, MAX_CONFIG_BYTES) {
                Ok(b) => b,
                Err(err) => {
                    let kind = match err {
                        ReadBoundedError::Io { kind } => kind,
                        _ => io::ErrorKind::InvalidData,
                    };
                    return Err(ExecError::ScratchIo {
                        path: entry.rel_in_ceiling.as_str().to_owned(),
                        kind,
                    });
                }
            };
            let key = format!("__enclosing__/{}", entry.rel_in_ceiling.as_str());
            c.st.files.insert(key.clone(), hash_file(&key, &bytes));
        }
    }
    for m in &ws.members {
        c.collect_member(m)?;
    }
    c.collect_in_ws_path_deps()?;
    c.flush_queued_waves(worker_count)?;

    let mut sib_tasks: Vec<SiblingHashTask> = Vec::new();
    let mut siblings: Vec<&crate::SiblingDependency> = ws.siblings.iter().collect();
    siblings.sort_by(|a, b| a.slug.cmp(&b.slug).then(a.name.cmp(&b.name)));
    for sib in siblings {
        if let Err(e) = validate_confined_dir_root(&sib.source_root) {
            return Err(reject_conf(e, metrics));
        }
        let sctx = WalkCtx {
            root: &sib.source_root,
            ex: None,
            m: metrics,
            allow_confined_file_symlinks: false,
        };
        sctx.walk(sib.source_root.clone(), String::new(), None, |rel| {
            let key = format!("{}/{}", sib.slug, rel.as_str());
            let hash_label = rel.as_str().to_owned();
            sib_tasks.push(SiblingHashTask {
                root: sib.source_root.clone(),
                rel,
                key,
                hash_label,
                max_bytes: MAX_CACHE_SHARD_BYTES,
            });
            Ok(())
        })?;
        if let Some(parent_ws_root) = &sib.parent_workspace_root {
            if let Err(e) = validate_confined_dir_root(parent_ws_root) {
                return Err(reject_conf(e, metrics));
            }
            let manifest_rel = match WorkspaceRelPath::try_from("Cargo.toml") {
                Ok(p) => p,
                Err(e) => return Err(ExecError::Model(TurtlesError::PathContainment(e))),
            };
            let key = format!("{}/__parent_workspace_Cargo.toml", sib.slug);
            sib_tasks.push(SiblingHashTask {
                root: parent_ws_root.clone(),
                rel: manifest_rel,
                hash_label: key.clone(),
                key,
                max_bytes: MAX_CONFIG_BYTES,
            });
        }
    }

    let mut sib_hashes = BTreeMap::new();
    let sib_results = run_parallel_batch(&sib_tasks, worker_count, |task| {
        let sctx = WalkCtx {
            root: &task.root,
            ex: None,
            m: metrics,
            allow_confined_file_symlinks: false,
        };
        let Some(bytes) = sctx.read_limited(&task.rel, task.max_bytes)? else {
            return Ok(None);
        };
        Ok(Some((
            task.key.clone(),
            hash_file(&task.hash_label, &bytes),
        )))
    })?;
    for entry in sib_results.into_iter().flatten() {
        sib_hashes.insert(entry.0, entry.1);
    }

    let category_digests = c.category_digests(&sib_hashes);
    let workspace_file_hashes = c.st.files;
    let total_hashed = (workspace_file_hashes.len() + sib_hashes.len()) as u64;
    snapshot_span.record("count", total_hashed);

    let mut combined = FramedHasher::new("turtles:workspace-and-siblings:v1");
    for map in [&workspace_file_hashes, &sib_hashes] {
        combined.update_u64(map.len() as u64);
        for (rel, d) in map {
            combined.update_str(rel).update_str(d.as_str());
        }
    }
    Ok(WorkspaceSourceSnapshot {
        combined_sources_blake3: combined.finalize_cache_key(),
        workspace_file_hashes,
        sibling_file_hashes: sib_hashes,
        category_digests,
    })
}

fn parse_quoted(src: &str, start: usize) -> Option<(String, usize)> {
    let (b, mut i, mut out) = (src.as_bytes(), start + 1, String::new());
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            out.push(match b[i + 1] {
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                c => c as char,
            });
            i += 2;
        } else if b[i] == b'"' {
            return Some((out, i + 1));
        } else {
            let ch = src[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

fn parse_raw(src: &str, start: usize) -> Option<(String, usize)> {
    let b = src.as_bytes();
    let h = b[start + 1..].iter().take_while(|&&c| c == b'#').count();
    let cs = start + 1 + h;
    if b.get(cs) != Some(&b'"') {
        return None;
    }
    (cs + 1..b.len())
        .find(|&i| b[i] == b'"' && (0..h).all(|k| b.get(i + 1 + k) == Some(&b'#')))
        .map(|i| (src[cs + 1..i].to_owned(), i + 1 + h))
}

fn parse_lit(src: &str, i: usize) -> Option<(String, usize)> {
    match src.as_bytes().get(i)? {
        b'"' => parse_quoted(src, i),
        b'r' => parse_raw(src, i),
        _ => None,
    }
}

fn skip_block(b: &[u8], start: usize) -> usize {
    let (mut j, mut d) = (start + 2, 1usize);
    while j + 1 < b.len() && d > 0 {
        let step = if &b[j..j + 2] == b"/*" {
            d += 1;
            2
        } else if &b[j..j + 2] == b"*/" {
            d -= 1;
            2
        } else {
            1
        };
        j += step;
    }
    if d > 0 { b.len() } else { j }
}

fn strip_comments(src: &str) -> String {
    let (b, mut out, mut i) = (src.as_bytes(), String::with_capacity(src.len()), 0);
    while i < b.len() {
        if let Some((_, end)) = parse_lit(src, i) {
            out.push_str(&src[i..end]);
            i = end;
        } else if b.get(i..i + 2) == Some(b"//") {
            i = b[i..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(b.len(), |n| i + n);
        } else if b.get(i..i + 2) == Some(b"/*") {
            i = skip_block(b, i);
            out.push(' ');
        } else {
            let ch = src[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn balanced_group(src: &str, open_idx: usize) -> Option<(&str, usize)> {
    let b = src.as_bytes();
    let (open, close) = match *b.get(open_idx)? {
        b'(' => (b'(', b')'),
        b'[' => (b'[', b']'),
        b'{' => (b'{', b'}'),
        _ => return None,
    };
    let (mut i, mut d) = (open_idx + 1, 1usize);
    while i < b.len() && d > 0 {
        if let Some((_, end)) = parse_lit(src, i) {
            i = end;
            continue;
        }
        d = if b[i] == open {
            d + 1
        } else if b[i] == close {
            d - 1
        } else {
            d
        };
        if d == 0 {
            return Some((&src[open_idx + 1..i], i + 1));
        }
        i += 1;
    }
    None
}

fn extract_lits(src: &str) -> Vec<String> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i < src.len() {
        if let Some((lit, end)) = parse_lit(src, i) {
            out.push(lit);
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

fn skip_ws(b: &[u8], i: usize) -> usize {
    b[i..]
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .map_or(b.len(), |n| i + n)
}

fn push_ref(out: &mut Vec<(bool, String, bool)>, from_m: bool, raw: &str, allow_dir: bool) {
    if !raw.is_empty() {
        out.push((from_m, raw.replace('\\', "/"), allow_dir));
    }
}

fn scan_includes(s: &str, out: &mut Vec<(bool, String, bool)>) {
    let b = s.as_bytes();
    for name in ["include_str", "include_bytes", "include"] {
        let mut c = 0;
        while let Some(off) = s[c..].find(name) {
            let pos = c + off;
            c = pos + name.len();
            let bang = skip_ws(b, c);
            if (pos > 0 && (b[pos - 1].is_ascii_alphanumeric() || b[pos - 1] == b'_'))
                || b.get(bang) != Some(&b'!')
            {
                continue;
            }
            let Some((body, end)) = balanced_group(s, skip_ws(b, bang + 1)) else {
                continue;
            };
            c = end;
            let lits = extract_lits(body);
            match lits.iter().position(|x| x == "CARGO_MANIFEST_DIR") {
                Some(i) => push_ref(
                    out,
                    true,
                    lits[i + 1..].concat().trim_start_matches(['/', '\\']),
                    false,
                ),
                None => push_ref(out, false, &lits.concat(), false),
            }
        }
    }
}

fn scan_path_attrs(s: &str, out: &mut Vec<(bool, String, bool)>) {
    let mut c = 0;
    while let Some(off) = s[c..].find("#[") {
        let Some((body, end)) = balanced_group(s, c + off + 1) else {
            break;
        };
        c = end;
        if let Some(rest) = body.trim().strip_prefix("path") {
            let eq = skip_ws(rest.as_bytes(), 0);
            if rest.as_bytes().get(eq) == Some(&b'=')
                && let Some((lit, _)) = parse_lit(rest, skip_ws(rest.as_bytes(), eq + 1))
            {
                push_ref(out, false, &lit, false);
            }
        }
    }
}

fn scan_manifest_joins(s: &str, out: &mut Vec<(bool, String, bool)>) {
    let mut c = 0;
    while let Some(off) = s[c..].find("\"CARGO_MANIFEST_DIR\"") {
        let pos = c + off + 20;
        c = pos;
        let win = &s[pos..s[pos..]
            .find([';', '\n'])
            .map_or(s.len(), |n| pos + n)
            .min(pos + 256)];
        let (mut segs, mut w) = (Vec::new(), 0);
        while let Some(j) = win[w..].find(".join(") {
            let Some((arg, next)) = balanced_group(win, w + j + 5) else {
                break;
            };
            w = next;
            if let Some((lit, _)) = parse_lit(arg.trim(), 0)
                && !lit.is_empty()
            {
                segs.push(lit);
            }
        }
        push_ref(out, true, &segs.join("/"), true);
    }
}

fn scan_rerun(s: &str, out: &mut Vec<(bool, String, bool)>) {
    for lit in extract_lits(s) {
        for pfx in ["cargo::rerun-if-changed=", "cargo:rerun-if-changed="] {
            if let Some(i) = lit.find(pfx) {
                let p = lit[i + pfx.len()..].split_whitespace().next().unwrap_or("");
                if !p.contains('{') {
                    push_ref(out, true, p, true);
                }
            }
        }
    }
}

fn scan_rs_static_refs(source: &str, is_build: bool) -> Vec<(bool, String, bool)> {
    let s = strip_comments(source);
    let mut out = Vec::new();
    scan_includes(&s, &mut out);
    scan_path_attrs(&s, &mut out);
    scan_manifest_joins(&s, &mut out);
    if is_build {
        scan_rerun(&s, &mut out);
    }
    out
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::path::Path;
    use turtles_model::{PathContainmentError, TurtlesError, WorkspaceRelPath};

    use super::{
        SourceCategoryDigests, collect_workspace_source_snapshot, scan_rs_static_refs,
        strip_comments,
    };
    use crate::ExecError;
    use crate::workspace::{DiscoverOptions, discover_workspace};

    fn wf(r: &Path, p: &str, b: &str) {
        let f = r.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, b).unwrap();
    }

    fn snap(r: &Path) -> Result<crate::WorkspaceSourceSnapshot, ExecError> {
        let ws = discover_workspace(r, &DiscoverOptions::default()).unwrap();
        let c = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let o = WorkspaceRelPath::try_from("target/turtles").unwrap();
        collect_workspace_source_snapshot(&ws, &c, &o, None)
    }

    #[test]
    fn root_virtual_scanner_and_symlink_confinement_cover_all_inputs() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        wf(
            r,
            "Cargo.toml",
            "[package]\nname=\"s\"\nversion=\"0.1.0\"\nedition=\"2021\"\nbuild=\"scripts/b.rs\"\nreadme=\"README.md\"\nlicense-file=\"LICENSE\"\ninclude=[\"assets/t.txt\",\"src/**\"]\n[[test]]\nname=\"cit\"\npath=\"ct/it.rs\"\n",
        );
        wf(r, "README.md", "#s");
        wf(r, "LICENSE", "MIT");
        wf(
            r,
            "scripts/b.rs",
            "fn main(){println!(\"cargo::rerun-if-changed=gen/d\");println!(\"cargo:rerun-if-changed=no.txt\");}",
        );
        wf(r, "gen/d/seed.txt", "v1");
        wf(r, "assets/t.txt", "t1");
        wf(r, "ex/inc.txt", "i1");
        wf(r, "ex/b.bin", "b1");
        wf(r, "ex/m.rs", "pub const X: i32 = 1;");
        wf(r, "ex/j.dat", "j1");
        wf(r, "ct/it.rs", "#[test] fn ok(){}");
        wf(r, ".cargo/config.toml", "[build]\njobs=2\n");
        wf(
            r,
            "rust-toolchain.toml",
            "[toolchain]\nchannel=\"1.89.0\"\n",
        );
        wf(
            r,
            "src/lib.rs",
            "// include_str!(\"../s.txt\")\n/* /* n */ include_bytes!(\"../b\") */\n#[path=\"../ex/m.rs\"] mod m;\npub const A:&str=include_str!(\"../ex/inc.txt\");\npub const B:&[u8]=include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"),\"/ex/b.bin\"));\npub fn j()->std::path::PathBuf{std::path::Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"ex\").join(\"j.dat\")}\npub fn raw()->&'static str{r#\"hi /* ok */\"#}\n",
        );
        let b0 = snap(r).unwrap();
        for k in [
            "Cargo.toml",
            ".cargo/config.toml",
            "rust-toolchain.toml",
            "scripts/b.rs",
            "gen/d/seed.txt",
            "assets/t.txt",
            "ex/inc.txt",
            "ex/b.bin",
            "ex/m.rs",
            "ex/j.dat",
            "README.md",
            "LICENSE",
            "ct/it.rs",
        ] {
            assert!(b0.workspace_file_hash(k).is_some(), "missing {k}");
        }
        wf(r, "notes.txt", "1");
        wf(r, "scratch/dump.log", "x");
        assert_eq!(
            b0.combined_sources_blake3,
            snap(r).unwrap().combined_sources_blake3
        );
        wf(r, "gen/d/seed.txt", "v2");
        assert_ne!(
            b0.category_digests.assets_blake3,
            snap(r).unwrap().category_digests.assets_blake3
        );

        let vd = tempfile::tempdir().unwrap();
        let vr = vd.path();
        wf(
            vr,
            "Cargo.toml",
            "[workspace]\nmembers=[\"crates/app\"]\nexclude=[\"deps/h\"]\nresolver=\"2\"\n[patch.crates-io]\npd={path=\"vendor/pd\"}\n",
        );
        wf(
            vr,
            "crates/app/Cargo.toml",
            "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nh={path=\"../../deps/h\"}\n",
        );
        wf(vr, "crates/app/src/lib.rs", "pub fn f()->i32{h::h()}");
        wf(vr, "crates/.cargo/config", "[build]\njobs=1\n");
        wf(
            vr,
            "deps/h/Cargo.toml",
            "[package]\nname=\"h\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        );
        wf(vr, "deps/h/src/lib.rs", "pub fn h()->i32{1}");
        wf(
            vr,
            "vendor/pd/Cargo.toml",
            "[package]\nname=\"pd\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        );
        wf(vr, "vendor/pd/src/lib.rs", "pub fn p(){}");
        let v0 = snap(vr).unwrap();
        assert!(v0.workspace_file_hash("crates/.cargo/config").is_some());
        wf(vr, "deps/h/src/lib.rs", "pub fn h()->i32{2}");
        let v1 = snap(vr).unwrap();
        assert_ne!(
            v0.category_digests.path_deps_blake3,
            v1.category_digests.path_deps_blake3
        );
        wf(vr, "vendor/pd/src/lib.rs", "pub fn p(){let _=1;}");
        assert_ne!(
            v1.category_digests.path_deps_blake3,
            snap(vr).unwrap().category_digests.path_deps_blake3
        );
        let _ = SourceCategoryDigests::default();

        let src = "// include_str!(\"ig.txt\")\n/* /* n */ include!(\"ig.rs\") */\n#[path=\"sub/h.rs\"] mod h;\nconst S:&str=include_str!(r#\"a/raw.txt\"#);\nconst E:&str=include_bytes!(\"a/esc\\\\f.bin\");\nfn main(){println!(\"cargo:rerun-if-changed=d/in.csv\");}";
        assert!(!strip_comments(src).contains("ig.txt"));
        let paths: Vec<String> = scan_rs_static_refs(src, true)
            .into_iter()
            .map(|x| x.1)
            .collect();
        for p in ["sub/h.rs", "a/raw.txt", "a/esc/f.bin", "d/in.csv"] {
            assert!(paths.iter().any(|x| x == p));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let out = tempfile::tempdir().unwrap();
            wf(out.path(), "secret.txt", "s");
            for link_rel in ["root_link.txt", "stray_dir/nested_link.txt"] {
                let sd = tempfile::tempdir().unwrap();
                wf(
                    sd.path(),
                    "Cargo.toml",
                    "[package]\nname=\"sym\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                );
                wf(sd.path(), "src/lib.rs", "pub fn x(){}");
                let lp = sd.path().join(link_rel);
                fs::create_dir_all(lp.parent().unwrap()).unwrap();
                symlink(out.path().join("secret.txt"), &lp).unwrap();
                assert!(matches!(
                    snap(sd.path()).unwrap_err(),
                    ExecError::Model(TurtlesError::PathContainment(
                        PathContainmentError::SymlinkDetected { .. }
                    ))
                ));
            }

            // Confined intra-workspace relative regular-file symlink hashes target bytes and invalidates on edit.
            let cdir = tempfile::tempdir().unwrap();
            let cr = cdir.path();
            wf(
                cr,
                "Cargo.toml",
                "[workspace]\nmembers=[\"crates/app\"]\nresolver=\"2\"\n",
            );
            wf(cr, "README.md", "# v1\n");
            wf(
                cr,
                "crates/app/Cargo.toml",
                "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            );
            wf(
                cr,
                "crates/app/src/lib.rs",
                "pub const R: &str = include_str!(\"../README.md\");\n",
            );
            symlink("../../README.md", cr.join("crates/app/README.md")).unwrap();

            let s1 = snap(cr).unwrap();
            assert!(s1.workspace_file_hash("crates/app/README.md").is_some());
            wf(cr, "README.md", "# v2\n");
            let s2 = snap(cr).unwrap();
            assert_ne!(
                s1.workspace_file_hash("crates/app/README.md"),
                s2.workspace_file_hash("crates/app/README.md")
            );
            assert_ne!(s1.combined_sources_blake3, s2.combined_sources_blake3);
        }

        // Inherited sibling hashes enclosing parent workspace Cargo.toml for sound cache invalidation.
        let repo = tempfile::tempdir().unwrap();
        let rr = repo.path();
        wf(
            rr,
            "Cargo.toml",
            "[workspace]\nmembers=[\"crates/sib\"]\nexclude=[\"nested\"]\nresolver=\"2\"\n[workspace.package]\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        );
        wf(
            rr,
            "crates/sib/Cargo.toml",
            "[package]\nname=\"sib\"\nversion.workspace=true\nedition.workspace=true\n",
        );
        wf(rr, "crates/sib/src/lib.rs", "pub fn s() -> i32 { 1 }\n");
        wf(
            rr,
            "nested/Cargo.toml",
            "[workspace]\n[package]\nname=\"nested\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nsib={path=\"../crates/sib\"}\n",
        );
        wf(rr, "nested/src/lib.rs", "pub fn n() -> i32 { sib::s() }\n");
        let p1 = snap(&rr.join("nested")).unwrap();
        wf(
            rr,
            "Cargo.toml",
            "[workspace]\nmembers=[\"crates/sib\"]\nexclude=[\"nested\"]\nresolver=\"2\"\n[workspace.package]\nversion=\"0.2.0\"\nedition=\"2021\"\n",
        );
        let p2 = snap(&rr.join("nested")).unwrap();
        assert_ne!(
            p1.category_digests.path_deps_blake3,
            p2.category_digests.path_deps_blake3
        );
        assert_ne!(p1.combined_sources_blake3, p2.combined_sources_blake3);
    }

    #[test]
    fn v5_11_12_cache_inputs_filtering_and_root_ignore_hashing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        wf(
            root,
            "Cargo.toml",
            "[workspace]\nexclude = [\"sub_ws\"]\n[package]\nname = \"ci_filt\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        wf(
            root,
            "src/lib.rs",
            "pub mod target;\npub fn f() -> i32 { 1 }\n",
        );
        wf(root, "src/target/mod.rs", "pub fn ok() -> i32 { 2 }\n");
        wf(
            root,
            "sub_ws/Cargo.toml",
            "[package]\nname = \"sub_ws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        wf(root, "sub_ws/target/debug/blob", "big");
        wf(root, "tools/.venv/py", "py");
        wf(root, "web/node_modules/js", "js");
        wf(root, "scripts/__pycache__/x.pyc", "pyc");
        wf(root, "checks/.mypy_cache/y", "y");
        wf(root, "ignored_gen/out.dat", "gen");
        wf(root, "sibling_a/.gitignore", "local.txt\n");
        wf(root, "sibling_a/local.txt", "a");
        wf(root, "sibling_b/local.txt", "b");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("/nonexistent/outside", root.join("tools/.venv/link")).unwrap();
            symlink("/nonexistent/outside", root.join("web/node_modules/link")).unwrap();
            symlink(
                "/nonexistent/outside",
                root.join("sub_ws/target/debug/link"),
            )
            .unwrap();
        }

        // Absent root .gitignore succeeds cleanly and omits `.gitignore` key.
        let s_none = snap(root).unwrap();
        assert!(s_none.workspace_file_hash(".gitignore").is_none());

        // Adding root .gitignore skips ignored_gen/ even when it contains an escaping symlink
        // and hashes root .gitignore into assets_blake3 and combined_sources_blake3.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("/nonexistent/outside", root.join("ignored_gen/link")).unwrap();
        }
        wf(root, ".gitignore", "target/\nignored_gen/\n");
        let s_v1 = snap(root).unwrap();
        assert!(s_v1.workspace_file_hash(".gitignore").is_some());
        assert_ne!(
            s_none.category_digests.assets_blake3,
            s_v1.category_digests.assets_blake3
        );
        assert_ne!(s_none.combined_sources_blake3, s_v1.combined_sources_blake3);

        // Editing root .gitignore invalidates assets_blake3 and combined_sources_blake3.
        wf(root, ".gitignore", "target/\nignored_gen/\n*.tmp\n");
        let s_v2 = snap(root).unwrap();
        assert_ne!(
            s_v1.workspace_file_hash(".gitignore"),
            s_v2.workspace_file_hash(".gitignore")
        );
        assert_ne!(
            s_v1.category_digests.assets_blake3,
            s_v2.category_digests.assets_blake3
        );
        assert_ne!(s_v1.combined_sources_blake3, s_v2.combined_sources_blake3);

        // Deleting root .gitignore exposes ignored_gen/link (fail-closed) and restores
        // absent snapshot hash once removed.
        fs::remove_file(root.join(".gitignore")).unwrap();
        #[cfg(unix)]
        {
            assert!(matches!(
                snap(root),
                Err(ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                )))
            ));
            fs::remove_file(root.join("ignored_gen/link")).unwrap();
        }
        let s_del = snap(root).unwrap();
        assert_eq!(
            s_del.combined_sources_blake3,
            s_none.combined_sources_blake3
        );

        // Oversized and directory root .gitignore fail closed.
        wf(root, ".gitignore", "target/\n");
        fs::write(
            root.join(".gitignore"),
            vec![b'a'; turtles_model::MAX_CONFIG_BYTES + 1],
        )
        .unwrap();
        assert!(matches!(
            snap(root),
            Err(ExecError::Model(TurtlesError::PathContainment(
                PathContainmentError::InvalidRelativePath { .. }
            )))
        ));
        fs::remove_file(root.join(".gitignore")).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let meter = opentelemetry::global::meter("cache-inputs-filt-test");
            let metrics = crate::cache::CacheMetrics::new(&meter);
            let ws = discover_workspace(root, &DiscoverOptions::default()).unwrap();
            let c = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
            let o = WorkspaceRelPath::try_from("target/turtles").unwrap();

            // Symlinked root .gitignore fails closed (even intra-workspace relative symlink).
            wf(root, "real_gi", "target/\n");
            symlink("real_gi", root.join(".gitignore")).unwrap();
            assert!(matches!(
                collect_workspace_source_snapshot(&ws, &c, &o, Some(&metrics)),
                Err(ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                )))
            ));
            fs::remove_file(root.join(".gitignore")).unwrap();

            // Escaping symlink in src/target/ fails closed even when target/ is ignored.
            wf(root, ".gitignore", "target/\n");
            symlink("/nonexistent/escape", root.join("src/target/esc.rs")).unwrap();
            assert!(matches!(
                collect_workspace_source_snapshot(&ws, &c, &o, Some(&metrics)),
                Err(ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                )))
            ));
            fs::remove_file(root.join("src/target/esc.rs")).unwrap();

            // Symlinked nested .gitignore fails closed during walk.
            fs::create_dir_all(root.join("nested")).unwrap();
            symlink("../real_gi", root.join("nested/.gitignore")).unwrap();
            assert!(matches!(
                collect_workspace_source_snapshot(&ws, &c, &o, Some(&metrics)),
                Err(ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                )))
            ));
            fs::remove_file(root.join("nested/.gitignore")).unwrap();
        }
    }

    #[test]
    fn enclosing_toolchain_pins_hash_invalidate_and_reject_symlinks() {
        use crate::workspace::DiscoverOptions;
        use crate::workspace::discover_workspace;

        let base = tempfile::tempdir().unwrap();
        let ceiling = base.path().join("repo");
        let nested = ceiling.join("apps/svc");
        fs::create_dir_all(nested.join("src")).unwrap();
        fs::write(
            nested.join("Cargo.toml"),
            "[package]\nname = \"svc\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            nested.join("src/lib.rs"),
            "pub fn f(x: i32) -> i32 { x + 1 }\n",
        )
        .unwrap();
        fs::write(
            ceiling.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.89.0\"\n",
        )
        .unwrap();

        let ws = discover_workspace(
            &ceiling,
            &DiscoverOptions {
                manifest_path: Some(WorkspaceRelPath::try_from("apps/svc/Cargo.toml").unwrap()),
                ..DiscoverOptions::default()
            },
        )
        .unwrap();
        let c = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let o = WorkspaceRelPath::try_from("target/turtles").unwrap();

        let s1 = collect_workspace_source_snapshot(&ws, &c, &o, None).unwrap();
        assert!(
            s1.workspace_file_hashes
                .contains_key("__enclosing__/rust-toolchain.toml")
        );

        // Edit enclosing toolchain pin -> toolchain_files_blake3 and combined digest change.
        fs::write(
            ceiling.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.100.0\"\n",
        )
        .unwrap();
        let s2 = collect_workspace_source_snapshot(&ws, &c, &o, None).unwrap();
        assert_ne!(
            s1.category_digests.toolchain_files_blake3,
            s2.category_digests.toolchain_files_blake3
        );
        assert_ne!(s1.combined_sources_blake3, s2.combined_sources_blake3);

        // Add intermediate parent rust-toolchain -> changes digest again.
        fs::write(ceiling.join("apps/rust-toolchain"), "1.100.0\n").unwrap();
        let s3 = collect_workspace_source_snapshot(&ws, &c, &o, None).unwrap();
        assert_ne!(
            s2.category_digests.toolchain_files_blake3,
            s3.category_digests.toolchain_files_blake3
        );
        assert!(
            s3.workspace_file_hashes
                .contains_key("__enclosing__/apps/rust-toolchain")
        );

        // Delete enclosing pins -> changes digest again.
        fs::remove_file(ceiling.join("apps/rust-toolchain")).unwrap();
        fs::remove_file(ceiling.join("rust-toolchain.toml")).unwrap();
        let s4 = collect_workspace_source_snapshot(&ws, &c, &o, None).unwrap();
        assert_ne!(
            s3.category_digests.toolchain_files_blake3,
            s4.category_digests.toolchain_files_blake3
        );
        assert!(
            !s4.workspace_file_hashes
                .contains_key("__enclosing__/rust-toolchain.toml")
        );

        // Symlinked enclosing toolchain pin fails closed with storage.confinement.rejected_total.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let reader_meter = opentelemetry::global::meter("cache-inputs-enclosing-tc-test");
            let metrics = crate::cache::CacheMetrics::new(&reader_meter);
            let outside = base.path().join("outside_tc");
            fs::write(&outside, "[toolchain]\nchannel = \"stable\"\n").unwrap();
            symlink(&outside, ceiling.join("rust-toolchain.toml")).unwrap();
            assert!(matches!(
                collect_workspace_source_snapshot(&ws, &c, &o, Some(&metrics)),
                Err(ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                )))
            ));
        }
    }

    #[test]
    fn v5_parallel_snapshot_determinism_multiwave_siblings_and_fail_closed() {
        use super::collect_workspace_source_snapshot_parallel;

        let base = tempfile::tempdir().unwrap();
        let ws_root = base.path().join("ws");
        let sib_root = base.path().join("sib");
        wf(
            &sib_root,
            "Cargo.toml",
            "[package]\nname=\"sib\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        );
        wf(&sib_root, "src/lib.rs", "pub fn s() -> i32 { 7 }\n");
        wf(&sib_root, "src/extra.rs", "pub fn e() -> i32 { 8 }\n");
        wf(
            &ws_root,
            "Cargo.toml",
            "[package]\nname=\"par_demo\"\nversion=\"0.1.0\"\nedition=\"2024\"\n[dependencies]\nsib={path=\"../sib\"}\n",
        );
        wf(
            &ws_root,
            "src/lib.rs",
            "#[path=\"../wave1/m1.rs\"] mod m1;\npub const A: &str = include_str!(\"../wave1/a.txt\");\npub fn f() -> i32 { sib::s() + m1::v() }\n",
        );
        wf(
            &ws_root,
            "wave1/m1.rs",
            "#[path=\"../wave2/m2.rs\"] mod m2;\npub const B: &str = include_str!(\"../wave2/b.txt\");\npub fn v() -> i32 { m2::w() }\n",
        );
        wf(&ws_root, "wave1/a.txt", "wave1-a\n");
        wf(&ws_root, "wave2/m2.rs", "pub fn w() -> i32 { 1 }\n");
        wf(&ws_root, "wave2/b.txt", "wave2-b\n");
        wf(&ws_root, "stray/ignored.log", "stray-1\n");

        let ws = discover_workspace(&ws_root, &DiscoverOptions::default()).unwrap();
        let c = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
        let o = WorkspaceRelPath::try_from("target/turtles").unwrap();

        let s1 = collect_workspace_source_snapshot_parallel(&ws, &c, &o, 1, None).unwrap();
        assert!(s1.workspace_file_hash("wave1/m1.rs").is_some());
        assert!(s1.workspace_file_hash("wave2/m2.rs").is_some());
        assert!(s1.workspace_file_hash("wave2/b.txt").is_some());
        assert!(s1.sibling_file_hashes.contains_key("00-sib/src/lib.rs"));
        assert!(s1.sibling_file_hashes.contains_key("00-sib/src/extra.rs"));

        for jobs in [2, 4, 8] {
            let sn = collect_workspace_source_snapshot_parallel(&ws, &c, &o, jobs, None).unwrap();
            assert_eq!(sn, s1, "snapshot mismatch for jobs={jobs}");
        }

        // Stray file edit keeps digests unchanged across parallel runs.
        wf(&ws_root, "stray/ignored.log", "stray-2\n");
        let after_stray = collect_workspace_source_snapshot_parallel(&ws, &c, &o, 4, None).unwrap();
        assert_eq!(after_stray, s1);

        // Parallel sibling symlink rejection increments CacheMetrics confinement counter.
        #[cfg(unix)]
        {
            use opentelemetry::metrics::MeterProvider as _;
            use opentelemetry_sdk::error::OTelSdkResult;
            use opentelemetry_sdk::metrics::data::{
                AggregatedMetrics, MetricData, ResourceMetrics,
            };
            use opentelemetry_sdk::metrics::reader::MetricReader;
            use opentelemetry_sdk::metrics::{
                InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Temporality,
            };
            use std::os::unix::fs::symlink;
            use std::sync::{Arc, Weak};
            use std::time::Duration;

            #[derive(Debug, Clone)]
            struct LocalReader(Arc<ManualReader>);
            impl MetricReader for LocalReader {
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

            let reader = LocalReader(Arc::new(ManualReader::builder().build()));
            let provider = SdkMeterProvider::builder()
                .with_reader(reader.clone())
                .build();
            let metrics = crate::cache::CacheMetrics::new(&provider.meter("turtles-exec"));
            let outside = base.path().join("outside_secret.txt");
            fs::write(&outside, "secret").unwrap();
            let link_path = sib_root.join("src/esc.rs");
            symlink(&outside, &link_path).unwrap();
            let err = collect_workspace_source_snapshot_parallel(&ws, &c, &o, 4, Some(&metrics))
                .unwrap_err();
            assert!(matches!(
                err,
                ExecError::Model(TurtlesError::PathContainment(
                    PathContainmentError::SymlinkDetected { .. }
                ))
            ));
            let mut rm = ResourceMetrics::default();
            reader.collect(&mut rm).unwrap();
            let mut total = 0u64;
            for scope in rm.scope_metrics() {
                for metric in scope.metrics() {
                    if metric.name() == "storage.confinement.rejected_total"
                        && let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data()
                    {
                        for dp in sum.data_points() {
                            total += dp.value();
                        }
                    }
                }
            }
            assert!(
                total >= 1,
                "expected storage.confinement.rejected_total >= 1"
            );
            fs::remove_file(&link_path).unwrap();
        }
    }

    #[test]
    fn strip_comments_skips_nested_and_unclosed_block_comments() {
        let stripped = strip_comments(
            "/* outer /* inner */ include_str!(\"ignored.txt\") */ let x = include_str!(\"kept.txt\"); /* unclosed",
        );
        assert!(!stripped.contains("ignored.txt"));
        assert!(stripped.contains("kept.txt"));
    }
}
