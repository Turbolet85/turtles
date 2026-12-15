//! Dependency-aware, stray-file-immune workspace input fingerprinting with
//! bounded no-follow symlink confinement and pure-Rust static `.rs` asset discovery.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::{fs, io};

use tracing::warn;
use turtles_model::{
    CacheKey, DEFAULT_CACHE_DIR, DEFAULT_MAX_DIAGNOSTIC_BYTES, DEFAULT_OUTPUT_DIR, FramedHasher,
    MAX_CACHE_SHARD_BYTES, MAX_CONFIG_BYTES, PathContainmentError, ReadBoundedError, TurtlesError,
    WorkspaceRelPath, is_symlink_or_reparse, open_confined_readonly, read_bounded,
    sanitize_diagnostic_fragment, scrub_host_path, validate_confined_dir_root,
};

use crate::ExecError;
use crate::cache::{CacheMetrics, WorkspaceSourceSnapshot};
use crate::scratch::DEFAULT_MAX_DIR_DEPTH;
use crate::workspace::{
    MAX_SIBLING_MANIFEST_DEPTH, TargetWorkspace, WorkspaceMember, lexical_is_under,
    lexical_relative, lexical_resolve, local_path_deps,
};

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

    fn io_err(self, path: &Path, err: io::Error) -> ExecError {
        ExecError::ScratchIo {
            path: scrub_host_path(path, self.root),
            kind: err.kind(),
        }
    }

    fn inspect(
        self,
        dir: &Path,
        rel: &str,
        entry: io::Result<fs::DirEntry>,
    ) -> Result<Option<(PathBuf, String, bool)>, ExecError> {
        let entry = entry.map_err(|e| self.io_err(dir, e))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            let reason = "non-UTF-8 path entry rejected during source hashing".to_owned();
            return Err(reject_conf(
                PathContainmentError::InvalidRelativePath { reason },
                self.m,
            ));
        };
        let full = dir.join(&name);
        let meta = fs::symlink_metadata(&full).map_err(|e| self.io_err(&full, e))?;
        let child = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        if is_symlink_or_reparse(&meta) {
            if !self.allow_confined_file_symlinks {
                return Err(reject_symlink(&child, self.m));
            }
            let link_rel =
                WorkspaceRelPath::try_from(child.as_str()).map_err(|e| reject_conf(e, self.m))?;
            crate::confined_symlink::resolve_confined_workspace_file_symlink(self.root, &link_rel)
                .map_err(|_| reject_symlink(&child, self.m))?;
            return Ok(Some((full, child, false)));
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
            return Ok(Some((full, child, true)));
        }
        Ok(meta.file_type().is_file().then_some((full, child, false)))
    }

    fn walk(
        self,
        start_dir: PathBuf,
        start_rel: String,
        mut on_file: impl FnMut(WorkspaceRelPath) -> Result<(), ExecError>,
    ) -> Result<(), ExecError> {
        let mut stack = vec![(start_dir, start_rel)];
        while let Some((dir, rel)) = stack.pop() {
            for entry in fs::read_dir(&dir).map_err(|e| self.io_err(&dir, e))? {
                let Some((full, child, is_dir)) = self.inspect(&dir, &rel, entry)? else {
                    continue;
                };
                if is_dir {
                    stack.push((full, child));
                } else {
                    let p = WorkspaceRelPath::try_from(child.as_str())
                        .map_err(|e| ExecError::Model(TurtlesError::PathContainment(e)))?;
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
        let mut file = match open_confined_readonly(self.root, rel) {
            Ok(f) => f,
            Err(PathContainmentError::NotFound { .. }) => return Ok(None),
            Err(PathContainmentError::SymlinkDetected { .. })
                if self.allow_confined_file_symlinks =>
            {
                crate::confined_symlink::resolve_confined_workspace_file_symlink(self.root, rel)
                    .map_err(|_| reject_symlink(rel.as_str(), self.m))?
                    .1
            }
            Err(err) => return Err(reject_conf(err, self.m)),
        };
        read_bounded(&mut file, limit).map(Some).map_err(|err| {
            let kind = match err {
                ReadBoundedError::Io { kind } => kind,
                _ => io::ErrorKind::InvalidData,
            };
            ExecError::ScratchIo {
                path: rel.as_str().to_owned(),
                kind,
            }
        })
    }

    fn read_manifest(self, rel: &WorkspaceRelPath) -> Result<Option<toml::Value>, ExecError> {
        let Some(bytes) = self.read_limited(rel, MAX_CONFIG_BYTES)? else {
            return Ok(None);
        };
        let text = String::from_utf8(bytes).map_err(|_| ExecError::WorkspaceDiscovery {
            detail: format!("manifest '{}' is not valid UTF-8", rel.as_str()),
        })?;
        toml::from_str(&text)
            .map(Some)
            .map_err(|e| ExecError::WorkspaceDiscovery {
                detail: format!("manifest '{}' parse failed: {e}", rel.as_str()),
            })
    }
}

#[derive(Default)]
struct State {
    files: BTreeMap<String, CacheKey>,
    scanned_rs: BTreeSet<String>,
    rs_queue: VecDeque<(WorkspaceRelPath, String)>,
    path_dep_dirs: BTreeSet<String>,
    build_scripts: BTreeSet<String>,
    test_targets: BTreeSet<String>,
}

struct Collector<'a> {
    ws: &'a TargetWorkspace,
    ctx: WalkCtx<'a>,
    st: State,
}

impl Collector<'_> {
    fn hash_regular(&mut self, rel: &WorkspaceRelPath) -> Result<(), ExecError> {
        let r = rel.as_str();
        if self.st.files.contains_key(r) {
            return Ok(());
        }
        let Some(bytes) = self.ctx.read_limited(rel, MAX_CACHE_SHARD_BYTES)? else {
            return Ok(());
        };
        self.st.files.insert(r.to_owned(), hash_file(r, &bytes));
        if r.ends_with(".rs")
            && self.st.scanned_rs.insert(r.to_owned())
            && let Ok(t) = String::from_utf8(bytes)
        {
            self.st.rs_queue.push_back((rel.clone(), t));
        }
        Ok(())
    }

    fn include(&mut self, rel: &WorkspaceRelPath, allow_dir: bool) -> Result<bool, ExecError> {
        let r = rel.as_str();
        if self.ctx.is_excluded(r) || (!allow_dir && self.st.files.contains_key(r)) {
            return Ok(self.st.files.contains_key(r));
        }
        let full = rel.to_confined_path(&self.ws.root);
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(self.ctx.io_err(&full, e)),
        };
        if is_symlink_or_reparse(&meta) {
            if !self.ctx.allow_confined_file_symlinks {
                return Err(reject_symlink(r, self.ctx.m));
            }
            crate::confined_symlink::resolve_confined_workspace_file_symlink(self.ctx.root, rel)
                .map_err(|_| reject_symlink(r, self.ctx.m))?;
            self.hash_regular(rel)?;
            return Ok(true);
        }
        if meta.file_type().is_file() {
            self.hash_regular(rel)?;
            return Ok(true);
        }
        if allow_dir && meta.file_type().is_dir() {
            let mut found = Vec::new();
            self.ctx.walk(full, r.to_owned(), |f| {
                found.push(f);
                Ok(())
            })?;
            for f in found {
                self.hash_regular(&f)?;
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
        for raw in ["Cargo.toml", "Cargo.lock"]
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

    fn scan_rs_refs(&mut self) -> Result<(), ExecError> {
        while let Some((rs_rel, content)) = self.st.rs_queue.pop_front() {
            let rs_dir = rs_rel.parent().map_or_else(
                || self.ws.root.clone(),
                |p| p.to_confined_path(&self.ws.root),
            );
            let m_dir = self.manifest_dir_for(&rs_rel);
            let is_build = rs_rel.as_str().rsplit('/').next() == Some("build.rs")
                || self.st.build_scripts.contains(rs_rel.as_str());
            for (from_m, path, allow_dir) in scan_rs_static_refs(&content, is_build) {
                self.include_res(if from_m { &m_dir } else { &rs_dir }, &path, allow_dir)?;
            }
        }
        Ok(())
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
    validate_confined_dir_root(&ws.root).map_err(|e| reject_conf(e, metrics))?;
    let ctx = WalkCtx {
        root: &ws.root,
        ex: Some((cache_dir, output_dir)),
        m: metrics,
        allow_confined_file_symlinks: true,
    };
    ctx.walk(ws.root.clone(), String::new(), |_| Ok(()))?;
    let mut c = Collector {
        ws,
        ctx,
        st: State::default(),
    };
    c.collect_configs()?;
    for m in &ws.members {
        c.collect_member(m)?;
    }
    c.collect_in_ws_path_deps()?;
    c.scan_rs_refs()?;

    let mut sib_hashes = BTreeMap::new();
    let mut siblings: Vec<&crate::SiblingDependency> = ws.siblings.iter().collect();
    siblings.sort_by(|a, b| a.slug.cmp(&b.slug).then(a.name.cmp(&b.name)));
    for sib in siblings {
        validate_confined_dir_root(&sib.source_root).map_err(|e| reject_conf(e, metrics))?;
        let sctx = WalkCtx {
            root: &sib.source_root,
            ex: None,
            m: metrics,
            allow_confined_file_symlinks: false,
        };
        sctx.walk(sib.source_root.clone(), String::new(), |rel| {
            if let Some(bytes) = sctx.read_limited(&rel, MAX_CACHE_SHARD_BYTES)? {
                sib_hashes.insert(
                    format!("{}/{}", sib.slug, rel.as_str()),
                    hash_file(rel.as_str(), &bytes),
                );
            }
            Ok(())
        })?;
        if let Some(parent_ws_root) = &sib.parent_workspace_root {
            validate_confined_dir_root(parent_ws_root).map_err(|e| reject_conf(e, metrics))?;
            let pctx = WalkCtx {
                root: parent_ws_root,
                ex: None,
                m: metrics,
                allow_confined_file_symlinks: false,
            };
            let manifest_rel = WorkspaceRelPath::try_from("Cargo.toml")
                .map_err(|e| ExecError::Model(TurtlesError::PathContainment(e)))?;
            if let Some(bytes) = pctx.read_limited(&manifest_rel, MAX_CONFIG_BYTES)? {
                let key = format!("{}/__parent_workspace_Cargo.toml", sib.slug);
                sib_hashes.insert(key.clone(), hash_file(&key, &bytes));
            }
        }
    }
    let category_digests = c.category_digests(&sib_hashes);
    let workspace_file_hashes = c.st.files;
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
    use turtles_model::WorkspaceRelPath;
    #[cfg(unix)]
    use turtles_model::{PathContainmentError, TurtlesError};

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
}
