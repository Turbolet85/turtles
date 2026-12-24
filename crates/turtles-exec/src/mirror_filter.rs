//! Shared pure-Rust workspace exclusion and `.gitignore` filter used across
//! ephemeral scratch mirroring, reusable scratch sync, and cache-input hashing.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::{fs, io};

use turtles_model::{
    DEFAULT_MAX_DIAGNOSTIC_BYTES, MAX_CONFIG_BYTES, PathContainmentError, ReadBoundedError,
    WorkspaceRelPath, is_symlink_or_reparse, open_confined_readonly, read_bounded_utf8,
    sanitize_diagnostic_fragment,
};

use crate::workspace::{
    MAX_SIBLING_MANIFEST_DEPTH, TargetWorkspace, lexical_is_under, lexical_relative,
    lexical_resolve, local_path_deps,
};

/// Non-Rust toolchain and cache directories excluded before symlink checks.
pub(crate) const COMMON_NON_RUST_TOOLCHAIN_DIRS: &[&str] =
    &[".venv", "node_modules", "__pycache__", ".mypy_cache"];

/// Maximum byte size accepted for any single `.gitignore` file.
pub(crate) const MAX_GITIGNORE_FILE_BYTES: usize = MAX_CONFIG_BYTES;

/// Maximum cumulative parsed `.gitignore` rules across root and nested layers.
pub(crate) const MAX_GITIGNORE_RULES: usize = 4_096;

/// Maximum byte length accepted for a single raw `.gitignore` pattern line.
pub(crate) const MAX_GITIGNORE_PATTERN_BYTES: usize = 1_024;

/// Maximum wildcard tokens (`*`, `?`, `**`, `[...]`) accepted per pattern.
pub(crate) const MAX_GITIGNORE_WILDCARDS: usize = 64;

const CFG_FILES: &[&str] = &[
    "rust-toolchain.toml",
    "rust-toolchain",
    ".cargo/config.toml",
    ".cargo/config",
];
const STD_ROOT_DIRS: &[&str] = &["src", "tests", "benches", "examples"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MirrorFilterError {
    SymlinkDetected { path: String },
    InvalidIgnoreFile { path: String, detail: String },
    Io { path: String, kind: io::ErrorKind },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryAction {
    Keep,
    SkipDir,
    SkipEntry,
}

#[derive(Debug, Default)]
struct ProtectedScope {
    exact: BTreeSet<String>,
    subtrees: BTreeSet<String>,
    member_dirs: BTreeSet<String>,
    path_dep_dirs: BTreeSet<String>,
}

impl ProtectedScope {
    fn protect_exact_with_ancestors(&mut self, rel: &str) {
        if rel.is_empty() {
            return;
        }
        let mut cur = String::new();
        for seg in rel.split('/') {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(seg);
            self.exact.insert(cur.clone());
        }
    }

    fn protect_subtree_with_ancestors(&mut self, rel: &str) {
        if rel.is_empty() {
            return;
        }
        self.protect_exact_with_ancestors(rel);
        self.subtrees.insert(rel.to_owned());
    }

    fn is_protected(&self, rel: &str) -> bool {
        if self.exact.contains(rel) {
            return true;
        }
        self.subtrees
            .iter()
            .any(|root| rel == root || is_under_prefix(rel, root))
    }
}

#[derive(Debug, Clone)]
enum ClassItem {
    Single(char),
    Range(char, char),
}

#[derive(Debug, Clone)]
enum GlobToken {
    Literal(char),
    AnyChar,
    AnySeq,
    CharClass {
        negated: bool,
        items: Vec<ClassItem>,
    },
}

#[derive(Debug, Clone)]
enum PatternSeg {
    DoubleStar,
    Glob(Vec<GlobToken>),
}

#[derive(Debug, Clone)]
struct GitignoreRule {
    negated: bool,
    dir_only: bool,
    anchored: bool,
    trailing_double_star: bool,
    segs: Vec<PatternSeg>,
}

#[derive(Debug)]
struct IgnoreLayer {
    parent: Option<usize>,
    owner_rel: String,
    rules: Vec<GitignoreRule>,
}

#[derive(Debug)]
pub(crate) struct WorkspaceMirrorFilter {
    workspace_root: std::path::PathBuf,
    extra_excluded_prefixes: Vec<String>,
    protected: ProtectedScope,
    layers: Vec<IgnoreLayer>,
    dir_scopes: BTreeMap<String, usize>,
    total_rules: usize,
}

impl WorkspaceMirrorFilter {
    pub(crate) fn new(
        workspace: &TargetWorkspace,
        extra_excluded_prefixes: &[&str],
    ) -> Result<Self, MirrorFilterError> {
        let protected = build_protected_scope(workspace, extra_excluded_prefixes)?;
        let normalized_extras: Vec<String> = extra_excluded_prefixes
            .iter()
            .map(|p| p.trim_end_matches('/').to_owned())
            .filter(|p| !p.is_empty())
            .collect();

        let mut filter = Self {
            workspace_root: workspace.root.clone(),
            extra_excluded_prefixes: normalized_extras,
            protected,
            layers: vec![IgnoreLayer {
                parent: None,
                owner_rel: String::new(),
                rules: Vec::new(),
            }],
            dir_scopes: BTreeMap::new(),
            total_rules: 0,
        };

        let root_rules = load_gitignore_rules(&filter.workspace_root, "", &mut filter.total_rules)?;
        filter.layers[0].rules = root_rules;
        filter.dir_scopes.insert(String::new(), 0);
        Ok(filter)
    }

    pub(crate) fn check_entry(
        &self,
        parent_dir: &Path,
        parent_rel: &str,
        name: &str,
        child_rel: &str,
        meta: &fs::Metadata,
        scope_id: usize,
    ) -> Result<EntryAction, MirrorFilterError> {
        let is_symlink = is_symlink_or_reparse(meta);
        if name == ".gitignore" {
            if is_symlink {
                return Err(MirrorFilterError::SymlinkDetected {
                    path: scrubbed(child_rel),
                });
            }
            if !meta.file_type().is_file() {
                return Err(MirrorFilterError::InvalidIgnoreFile {
                    path: scrubbed(child_rel),
                    detail: "ignore file must be a regular file".to_owned(),
                });
            }
            if parent_rel.is_empty() {
                return Ok(EntryAction::Keep);
            }
        }

        let is_dir = !is_symlink && meta.file_type().is_dir();

        if !self.protected.is_protected(child_rel) {
            let is_builtin_excluded = (parent_rel.is_empty() && name == "target")
                || (name == ".git" && is_dir)
                || self.matches_extra_excluded(child_rel);
            let is_toolchain_dir =
                (is_dir || is_symlink) && COMMON_NON_RUST_TOOLCHAIN_DIRS.contains(&name);
            let is_nested_target = (is_dir || is_symlink)
                && self.is_nested_excluded_workspace_target(parent_dir, parent_rel, name);
            let is_gitignored = is_builtin_excluded
                || is_toolchain_dir
                || is_nested_target
                || self.is_ignored(scope_id, child_rel, is_dir);

            if is_gitignored {
                return Ok(if is_dir {
                    EntryAction::SkipDir
                } else {
                    EntryAction::SkipEntry
                });
            }
        }

        Ok(EntryAction::Keep)
    }

    pub(crate) fn enter_dir(
        &mut self,
        dir_path: &Path,
        dir_rel: &str,
        parent_scope_id: usize,
    ) -> Result<usize, MirrorFilterError> {
        if let Some(&cached) = self.dir_scopes.get(dir_rel) {
            return Ok(cached);
        }
        let ignore_path = dir_path.join(".gitignore");
        let meta = match fs::symlink_metadata(&ignore_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.dir_scopes.insert(dir_rel.to_owned(), parent_scope_id);
                return Ok(parent_scope_id);
            }
            Err(err) => {
                let rel = if dir_rel.is_empty() {
                    ".gitignore".to_owned()
                } else {
                    format!("{dir_rel}/.gitignore")
                };
                return Err(MirrorFilterError::Io {
                    path: scrubbed(&rel),
                    kind: err.kind(),
                });
            }
        };

        let ignore_rel = if dir_rel.is_empty() {
            ".gitignore".to_owned()
        } else {
            format!("{dir_rel}/.gitignore")
        };
        if is_symlink_or_reparse(&meta) {
            return Err(MirrorFilterError::SymlinkDetected {
                path: scrubbed(&ignore_rel),
            });
        }
        if !meta.file_type().is_file() {
            return Err(MirrorFilterError::InvalidIgnoreFile {
                path: scrubbed(&ignore_rel),
                detail: "ignore file must be a regular file".to_owned(),
            });
        }

        let rules = load_gitignore_rules(&self.workspace_root, dir_rel, &mut self.total_rules)?;
        let new_id = self.layers.len();
        self.layers.push(IgnoreLayer {
            parent: Some(parent_scope_id),
            owner_rel: dir_rel.to_owned(),
            rules,
        });
        self.dir_scopes.insert(dir_rel.to_owned(), new_id);
        Ok(new_id)
    }

    pub(crate) fn scope_for_dir(
        &mut self,
        workspace_root: &Path,
        dir_rel: &str,
    ) -> Result<usize, MirrorFilterError> {
        if dir_rel.is_empty() {
            return Ok(0);
        }
        if let Some(&cached) = self.dir_scopes.get(dir_rel) {
            return Ok(cached);
        }
        let mut cur_scope = 0usize;
        let mut cur_rel = String::new();
        let mut cur_dir = workspace_root.to_path_buf();
        for seg in dir_rel.split('/') {
            if !cur_rel.is_empty() {
                cur_rel.push('/');
            }
            cur_rel.push_str(seg);
            cur_dir.push(seg);
            cur_scope = self.enter_dir(&cur_dir, &cur_rel, cur_scope)?;
        }
        Ok(cur_scope)
    }

    fn matches_extra_excluded(&self, rel: &str) -> bool {
        self.extra_excluded_prefixes
            .iter()
            .any(|p| rel == p || is_under_prefix(rel, p))
    }

    fn is_nested_excluded_workspace_target(
        &self,
        parent_dir: &Path,
        parent_rel: &str,
        name: &str,
    ) -> bool {
        if parent_rel.is_empty()
            || name != "target"
            || self.protected.member_dirs.contains(parent_rel)
            || self.protected.path_dep_dirs.contains(parent_rel)
        {
            return false;
        }
        match fs::symlink_metadata(parent_dir.join("Cargo.toml")) {
            Ok(meta) => !is_symlink_or_reparse(&meta) && meta.file_type().is_file(),
            Err(_) => false,
        }
    }

    fn is_ignored(&self, scope_id: usize, child_rel: &str, is_dir: bool) -> bool {
        let mut chain = Vec::new();
        let mut cursor = Some(scope_id);
        while let Some(id) = cursor {
            chain.push(id);
            cursor = self.layers[id].parent;
        }
        chain.reverse();

        let mut ignored = false;
        for id in chain {
            let layer = &self.layers[id];
            let rel_to_layer = if layer.owner_rel.is_empty() {
                child_rel
            } else if let Some(rest) = child_rel
                .strip_prefix(&layer.owner_rel)
                .and_then(|s| s.strip_prefix('/'))
            {
                rest
            } else {
                continue;
            };
            for rule in &layer.rules {
                if rule_matches(rule, rel_to_layer, is_dir) {
                    ignored = !rule.negated;
                }
            }
        }
        ignored
    }
}

fn scrubbed(path: &str) -> String {
    sanitize_diagnostic_fragment(path, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

fn is_under_prefix(rel: &str, prefix: &str) -> bool {
    rel.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn build_protected_scope(
    workspace: &TargetWorkspace,
    extra_excluded_prefixes: &[&str],
) -> Result<ProtectedScope, MirrorFilterError> {
    let mut protected = ProtectedScope::default();
    for entry in [
        "Cargo.toml",
        "Cargo.lock",
        ".gitignore",
        ".turtles.toml",
        ".turtles",
        ".turtles/equivalents.toml",
    ]
    .into_iter()
    .chain(CFG_FILES.iter().copied())
    {
        protected.protect_exact_with_ancestors(entry);
    }

    for member in &workspace.members {
        protected.protect_exact_with_ancestors(member.manifest_rel.as_str());
        let dir_rel = member.manifest_rel.parent();
        if let Some(dir) = &dir_rel {
            let d = dir.as_str();
            protected.member_dirs.insert(d.to_owned());
            protected.protect_exact_with_ancestors(&format!("{d}/build.rs"));
            for cfg in CFG_FILES {
                protected.protect_exact_with_ancestors(&format!("{d}/{cfg}"));
            }
            for std_dir in STD_ROOT_DIRS {
                protected.protect_subtree_with_ancestors(&format!("{d}/{std_dir}"));
            }
            let mut ancestor = dir.parent();
            while let Some(anc) = ancestor {
                for cfg in CFG_FILES {
                    protected.protect_exact_with_ancestors(&format!("{}/{cfg}", anc.as_str()));
                }
                ancestor = anc.parent();
            }
        } else {
            protected.protect_exact_with_ancestors("build.rs");
            for std_dir in STD_ROOT_DIRS {
                protected.protect_subtree_with_ancestors(std_dir);
            }
        }

        for target in member
            .targets
            .iter()
            .map(|t| &t.rel_path)
            .chain(member.extra_target_paths.iter())
        {
            protected.protect_exact_with_ancestors(target.as_str());
            if let Some(parent) = target.parent() {
                let inside_member = dir_rel.as_ref().is_some_and(|d| {
                    parent.as_str() == d.as_str() || is_under_prefix(parent.as_str(), d.as_str())
                });
                if !inside_member {
                    protected.protect_subtree_with_ancestors(parent.as_str());
                }
            }
        }
    }

    discover_in_workspace_path_deps(workspace, extra_excluded_prefixes, &mut protected)?;
    Ok(protected)
}

fn discover_in_workspace_path_deps(
    workspace: &TargetWorkspace,
    extra_excluded_prefixes: &[&str],
    protected: &mut ProtectedScope,
) -> Result<(), MirrorFilterError> {
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::new();
    if let Ok(root_manifest) = WorkspaceRelPath::try_from("Cargo.toml") {
        seen.insert(root_manifest.as_str().to_owned());
        queue.push_back((root_manifest, 0usize));
    }
    for member in &workspace.members {
        if seen.insert(member.manifest_rel.as_str().to_owned()) {
            queue.push_back((member.manifest_rel.clone(), 0usize));
        }
    }

    while let Some((manifest_rel, depth)) = queue.pop_front() {
        if depth > MAX_SIBLING_MANIFEST_DEPTH {
            break;
        }
        let Some(manifest) = read_manifest_if_present(&workspace.root, &manifest_rel)? else {
            continue;
        };
        let manifest_dir = manifest_rel.parent().map_or_else(
            || workspace.root.clone(),
            |p| p.to_confined_path(&workspace.root),
        );

        let mut deps = local_path_deps(&manifest);
        if let Some(patch) = manifest.get("patch").and_then(toml::Value::as_table) {
            for table in patch.values().filter_map(toml::Value::as_table) {
                deps.extend(
                    table
                        .values()
                        .filter_map(|s| s.as_table()?.get("path")?.as_str().map(str::to_owned)),
                );
            }
        }

        for raw in deps {
            let Some(resolved) = lexical_resolve(&manifest_dir, &raw) else {
                continue;
            };
            if !lexical_is_under(&workspace.root, &resolved) {
                continue;
            }
            let Some(dep_rel) = lexical_relative(&workspace.root, &resolved) else {
                continue;
            };
            if dep_rel == "."
                || dep_rel.split('/').next() == Some("target")
                || dep_rel.split('/').any(|s| s == ".git")
                || extra_excluded_prefixes
                    .iter()
                    .map(|p| p.trim_end_matches('/'))
                    .filter(|p| !p.is_empty())
                    .any(|p| dep_rel == p || is_under_prefix(&dep_rel, p))
            {
                continue;
            }
            let Ok(dep_ws_rel) = WorkspaceRelPath::try_from(dep_rel.as_str()) else {
                continue;
            };
            protected.protect_subtree_with_ancestors(dep_ws_rel.as_str());
            if !protected.member_dirs.contains(dep_ws_rel.as_str()) {
                protected
                    .path_dep_dirs
                    .insert(dep_ws_rel.as_str().to_owned());
            }
            if let Ok(child_manifest) =
                WorkspaceRelPath::try_from(format!("{}/Cargo.toml", dep_ws_rel.as_str()))
                && seen.insert(child_manifest.as_str().to_owned())
            {
                queue.push_back((child_manifest, depth + 1));
            }
        }
    }

    Ok(())
}

fn read_manifest_if_present(
    workspace_root: &Path,
    manifest_rel: &WorkspaceRelPath,
) -> Result<Option<toml::Value>, MirrorFilterError> {
    let mut file = match open_confined_readonly(workspace_root, manifest_rel) {
        Ok(file) => file,
        Err(PathContainmentError::NotFound { .. }) => return Ok(None),
        Err(PathContainmentError::SymlinkDetected { path }) => {
            return Err(MirrorFilterError::SymlinkDetected {
                path: scrubbed(&path),
            });
        }
        Err(_) => return Ok(None),
    };
    let Ok(text) = read_bounded_utf8(&mut file, MAX_CONFIG_BYTES) else {
        return Ok(None);
    };
    Ok(toml::from_str(&text).ok())
}

fn load_gitignore_rules(
    workspace_root: &Path,
    dir_rel: &str,
    total_rules: &mut usize,
) -> Result<Vec<GitignoreRule>, MirrorFilterError> {
    let ignore_rel_str = if dir_rel.is_empty() {
        ".gitignore".to_owned()
    } else {
        format!("{dir_rel}/.gitignore")
    };
    let full = workspace_root.join(&ignore_rel_str);
    let meta = match fs::symlink_metadata(&full) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(MirrorFilterError::Io {
                path: scrubbed(&ignore_rel_str),
                kind: err.kind(),
            });
        }
    };
    if is_symlink_or_reparse(&meta) {
        return Err(MirrorFilterError::SymlinkDetected {
            path: scrubbed(&ignore_rel_str),
        });
    }
    if !meta.file_type().is_file() {
        return Err(MirrorFilterError::InvalidIgnoreFile {
            path: scrubbed(&ignore_rel_str),
            detail: "ignore file must be a regular file".to_owned(),
        });
    }

    let ws_rel = WorkspaceRelPath::try_from(ignore_rel_str.as_str()).map_err(|_| {
        MirrorFilterError::InvalidIgnoreFile {
            path: scrubbed(&ignore_rel_str),
            detail: "invalid ignore file relative path".to_owned(),
        }
    })?;
    let mut file = open_confined_readonly(workspace_root, &ws_rel).map_err(|err| match err {
        PathContainmentError::SymlinkDetected { path } => MirrorFilterError::SymlinkDetected {
            path: scrubbed(&path),
        },
        PathContainmentError::Io { path, kind } => MirrorFilterError::Io {
            path: scrubbed(&path),
            kind,
        },
        other => MirrorFilterError::InvalidIgnoreFile {
            path: scrubbed(&ignore_rel_str),
            detail: other.to_string(),
        },
    })?;

    let text = read_bounded_utf8(&mut file, MAX_GITIGNORE_FILE_BYTES).map_err(|err| match err {
        ReadBoundedError::LimitExceeded { limit_bytes } => MirrorFilterError::InvalidIgnoreFile {
            path: scrubbed(&ignore_rel_str),
            detail: format!("ignore file exceeded {limit_bytes} bytes"),
        },
        ReadBoundedError::InvalidUtf8 => MirrorFilterError::InvalidIgnoreFile {
            path: scrubbed(&ignore_rel_str),
            detail: "ignore file is not valid UTF-8".to_owned(),
        },
        ReadBoundedError::Io { kind } => MirrorFilterError::Io {
            path: scrubbed(&ignore_rel_str),
            kind,
        },
    })?;

    parse_gitignore(&text, &ignore_rel_str, total_rules)
}

fn parse_gitignore(
    text: &str,
    ignore_rel: &str,
    total_rules: &mut usize,
) -> Result<Vec<GitignoreRule>, MirrorFilterError> {
    let mut rules = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line = trim_unescaped_trailing_spaces(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() > MAX_GITIGNORE_PATTERN_BYTES {
            return Err(MirrorFilterError::InvalidIgnoreFile {
                path: scrubbed(ignore_rel),
                detail: format!(
                    "ignore pattern exceeded MAX_GITIGNORE_PATTERN_BYTES ({MAX_GITIGNORE_PATTERN_BYTES})"
                ),
            });
        }
        let rule = parse_gitignore_rule(line, ignore_rel)?;
        *total_rules += 1;
        if *total_rules > MAX_GITIGNORE_RULES {
            return Err(MirrorFilterError::InvalidIgnoreFile {
                path: scrubbed(ignore_rel),
                detail: format!(
                    "cumulative ignore rules exceeded MAX_GITIGNORE_RULES ({MAX_GITIGNORE_RULES})"
                ),
            });
        }
        rules.push(rule);
    }
    Ok(rules)
}

fn trim_unescaped_trailing_spaces(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        let mut backslashes = 0usize;
        let mut idx = end - 1;
        while idx > 0 && bytes[idx - 1] == b'\\' {
            backslashes += 1;
            idx -= 1;
        }
        if backslashes % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &line[..end]
}

fn has_unescaped_slash(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'/' {
            return true;
        }
        i += 1;
    }
    false
}

fn strip_unescaped_trailing_slash(s: &str) -> (&str, bool) {
    let bytes = s.as_bytes();
    let mut end = bytes.len();
    let mut stripped = false;
    while end > 0 && bytes[end - 1] == b'/' {
        let mut backslashes = 0usize;
        let mut idx = end - 1;
        while idx > 0 && bytes[idx - 1] == b'\\' {
            backslashes += 1;
            idx -= 1;
        }
        if backslashes % 2 == 1 {
            break;
        }
        stripped = true;
        end -= 1;
    }
    (&s[..end], stripped)
}

fn parse_gitignore_rule(line: &str, ignore_rel: &str) -> Result<GitignoreRule, MirrorFilterError> {
    let (negated, rest) = if let Some(after) = line.strip_prefix('!') {
        (true, after)
    } else {
        (false, line)
    };
    let (rest, dir_only) = strip_unescaped_trailing_slash(rest);
    let (leading_slash, rest) = if let Some(after) = rest.strip_prefix('/') {
        (true, after)
    } else {
        (false, rest)
    };
    let anchored = leading_slash || has_unescaped_slash(rest);

    let mut segs = Vec::new();
    let mut wildcards = 0usize;
    for raw_seg in split_unescaped_slashes(rest) {
        if raw_seg.is_empty() {
            continue;
        }
        if raw_seg == "**" {
            wildcards += 1;
            if wildcards > MAX_GITIGNORE_WILDCARDS {
                return Err(too_many_wildcards(ignore_rel));
            }
            if !matches!(segs.last(), Some(PatternSeg::DoubleStar)) {
                segs.push(PatternSeg::DoubleStar);
            }
        } else {
            let tokens = parse_glob_segment(raw_seg, ignore_rel, &mut wildcards)?;
            segs.push(PatternSeg::Glob(tokens));
        }
    }

    let trailing_double_star =
        segs.len() > 1 && matches!(segs.last(), Some(PatternSeg::DoubleStar));

    Ok(GitignoreRule {
        negated,
        dir_only,
        anchored,
        trailing_double_star,
        segs,
    })
}

fn too_many_wildcards(ignore_rel: &str) -> MirrorFilterError {
    MirrorFilterError::InvalidIgnoreFile {
        path: scrubbed(ignore_rel),
        detail: format!(
            "ignore pattern exceeded MAX_GITIGNORE_WILDCARDS ({MAX_GITIGNORE_WILDCARDS})"
        ),
    }
}

fn split_unescaped_slashes(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'/' {
            parts.push(&s[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

fn parse_glob_segment(
    seg: &str,
    ignore_rel: &str,
    wildcards: &mut usize,
) -> Result<Vec<GlobToken>, MirrorFilterError> {
    let chars: Vec<char> = seg.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '\\' if i + 1 < chars.len() => {
                tokens.push(GlobToken::Literal(chars[i + 1]));
                i += 2;
            }
            '*' => {
                *wildcards += 1;
                if *wildcards > MAX_GITIGNORE_WILDCARDS {
                    return Err(too_many_wildcards(ignore_rel));
                }
                if !matches!(tokens.last(), Some(GlobToken::AnySeq)) {
                    tokens.push(GlobToken::AnySeq);
                }
                i += 1;
            }
            '?' => {
                *wildcards += 1;
                if *wildcards > MAX_GITIGNORE_WILDCARDS {
                    return Err(too_many_wildcards(ignore_rel));
                }
                tokens.push(GlobToken::AnyChar);
                i += 1;
            }
            '[' => {
                if let Some((tok, next)) = parse_char_class(&chars, i) {
                    *wildcards += 1;
                    if *wildcards > MAX_GITIGNORE_WILDCARDS {
                        return Err(too_many_wildcards(ignore_rel));
                    }
                    tokens.push(tok);
                    i = next;
                } else {
                    tokens.push(GlobToken::Literal('['));
                    i += 1;
                }
            }
            ch => {
                tokens.push(GlobToken::Literal(ch));
                i += 1;
            }
        }
    }
    Ok(tokens)
}

fn parse_char_class(chars: &[char], open: usize) -> Option<(GlobToken, usize)> {
    let mut i = open + 1;
    let negated = if matches!(chars.get(i), Some('!' | '^')) {
        i += 1;
        true
    } else {
        false
    };
    let mut items = Vec::new();
    let first_idx = i;
    while i < chars.len() {
        if chars[i] == ']' && i > first_idx {
            return Some((GlobToken::CharClass { negated, items }, i + 1));
        }
        let start = if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            chars[i]
        } else {
            chars[i]
        };
        if i + 2 < chars.len() && chars[i + 1] == '-' && chars[i + 2] != ']' {
            let mut end_idx = i + 2;
            let end = if chars[end_idx] == '\\' && end_idx + 1 < chars.len() {
                end_idx += 1;
                chars[end_idx]
            } else {
                chars[end_idx]
            };
            items.push(ClassItem::Range(start, end));
            i = end_idx + 1;
        } else {
            items.push(ClassItem::Single(start));
            i += 1;
        }
    }
    None
}

fn rule_matches(rule: &GitignoreRule, rel_to_layer: &str, is_dir: bool) -> bool {
    if rule.dir_only && !is_dir {
        return false;
    }
    if rule.segs.is_empty() {
        return false;
    }
    let path_segs: Vec<&str> = rel_to_layer.split('/').collect();
    if !rule.anchored && rule.segs.len() == 1 {
        return match &rule.segs[0] {
            PatternSeg::DoubleStar => true,
            PatternSeg::Glob(tokens) => path_segs
                .last()
                .is_some_and(|name| match_glob_tokens(tokens, name)),
        };
    }

    if rule.trailing_double_star {
        let prefix_pat = &rule.segs[..rule.segs.len() - 1];
        for end in 1..path_segs.len() {
            if match_pattern_segs(prefix_pat, &path_segs[..end]) {
                return true;
            }
        }
        return false;
    }

    match_pattern_segs(&rule.segs, &path_segs)
}

fn match_pattern_segs(pat_segs: &[PatternSeg], path_segs: &[&str]) -> bool {
    let n = path_segs.len();
    let mut prev = vec![false; n + 1];
    let mut cur = vec![false; n + 1];
    prev[0] = true;

    for pat in pat_segs {
        cur.fill(false);
        match pat {
            PatternSeg::DoubleStar => {
                cur[0] = prev[0];
                for j in 1..=n {
                    cur[j] = prev[j] || cur[j - 1];
                }
            }
            PatternSeg::Glob(tokens) => {
                for j in 1..=n {
                    if prev[j - 1] && match_glob_tokens(tokens, path_segs[j - 1]) {
                        cur[j] = true;
                    }
                }
            }
        }
        std::mem::swap(&mut prev, &mut cur);
    }

    prev[n]
}

fn match_glob_tokens(tokens: &[GlobToken], text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut prev = vec![false; n + 1];
    let mut cur = vec![false; n + 1];
    prev[0] = true;

    for token in tokens {
        cur.fill(false);
        match token {
            GlobToken::AnySeq => {
                cur[0] = prev[0];
                for j in 1..=n {
                    cur[j] = prev[j] || cur[j - 1];
                }
            }
            GlobToken::AnyChar => {
                cur[1..=n].copy_from_slice(&prev[..n]);
            }
            GlobToken::Literal(expected) => {
                for j in 1..=n {
                    cur[j] = prev[j - 1] && chars[j - 1] == *expected;
                }
            }
            GlobToken::CharClass { negated, items } => {
                for j in 1..=n {
                    if prev[j - 1] && class_matches(*negated, items, chars[j - 1]) {
                        cur[j] = true;
                    }
                }
            }
        }
        std::mem::swap(&mut prev, &mut cur);
    }

    prev[n]
}

fn class_matches(negated: bool, items: &[ClassItem], ch: char) -> bool {
    let hit = items.iter().any(|item| match item {
        ClassItem::Single(c) => ch == *c,
        ClassItem::Range(lo, hi) => *lo <= ch && ch <= *hi,
    });
    if negated { !hit } else { hit }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::{
        COMMON_NON_RUST_TOOLCHAIN_DIRS, EntryAction, MAX_GITIGNORE_FILE_BYTES,
        MAX_GITIGNORE_PATTERN_BYTES, MAX_GITIGNORE_RULES, MAX_GITIGNORE_WILDCARDS,
        MirrorFilterError, WorkspaceMirrorFilter, parse_gitignore,
    };
    use crate::workspace::{DiscoverOptions, discover_workspace};

    fn write_file(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    fn seed_basic_workspace(root: &Path) {
        write_file(
            root,
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/app\"]\nexclude = [\"deps/local\", \"sub_ws\"]\nresolver = \"2\"\n",
        );
        write_file(
            root,
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nlocal = { path = \"../../deps/local\" }\n",
        );
        write_file(root, "crates/app/src/lib.rs", "pub fn f() -> i32 { 1 }\n");
        write_file(root, "crates/app/src/target/mod.rs", "pub fn t() {}\n");
        write_file(
            root,
            "deps/local/Cargo.toml",
            "[package]\nname = \"local\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(root, "deps/local/src/lib.rs", "pub fn l() -> i32 { 2 }\n");
        write_file(
            root,
            "sub_ws/Cargo.toml",
            "[package]\nname = \"sub_ws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(root, "sub_ws/src/lib.rs", "pub fn s() -> i32 { 3 }\n");
        fs::create_dir_all(root.join("sub_ws/target/debug")).unwrap();
    }

    #[test]
    fn parser_and_matcher_cover_gitignore_syntax_and_bounds() {
        let mut total = 0;
        let rules = parse_gitignore(
            "\n# comment\r\n\\#hash\r\n\\!bang\r\ntrailing   \r\nescaped\\ \r\nbuild/\r\n/root.log\r\n**/cache/**/tmp\r\nfoo/**\r\n*.py[co]\r\n[!0-9]?.txt\r\n[^a]b.rs\r\n[\\]-z]\r\nunclosed[abc\r\n!build/keep/\r\n",
            ".gitignore",
            &mut total,
        )
        .unwrap();
        assert_eq!(total, rules.len());
        assert!(rules.iter().any(|r| r.dir_only && !r.negated));
        assert!(rules.iter().any(|r| r.anchored && !r.negated));
        assert!(rules.iter().any(|r| r.trailing_double_star));
        assert!(rules.iter().any(|r| r.negated));

        // Pattern byte cap fails closed.
        let over_pat = "a".repeat(MAX_GITIGNORE_PATTERN_BYTES + 1);
        let mut count = 0;
        assert!(matches!(
            parse_gitignore(&over_pat, ".gitignore", &mut count),
            Err(MirrorFilterError::InvalidIgnoreFile { .. })
        ));

        // Wildcard cap fails closed.
        let over_wc = "*a".repeat(MAX_GITIGNORE_WILDCARDS + 1);
        let mut count = 0;
        assert!(matches!(
            parse_gitignore(&over_wc, ".gitignore", &mut count),
            Err(MirrorFilterError::InvalidIgnoreFile { .. })
        ));

        // Cumulative rule cap fails closed.
        let mut many = String::new();
        for i in 0..=MAX_GITIGNORE_RULES {
            many.push_str(&format!("file_{i}.tmp\n"));
        }
        let mut count = 0;
        assert!(matches!(
            parse_gitignore(&many, ".gitignore", &mut count),
            Err(MirrorFilterError::InvalidIgnoreFile { .. })
        ));
    }

    #[test]
    fn filter_protects_scope_skips_toolchain_nested_target_and_isolates_nested_ignore() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        seed_basic_workspace(root);
        write_file(
            root,
            ".gitignore",
            "target/\n.*\n*.tmp\n!keep.tmp\ngen_dir/\nfoo/**\n**/deep/skip/\n/only_root.txt\n",
        );
        write_file(root, "keep.tmp", "keep");
        write_file(root, "drop.tmp", "drop");
        write_file(root, "only_root.txt", "root");
        write_file(root, "sub/only_root.txt", "nested");
        fs::create_dir_all(root.join("gen_dir")).unwrap();
        fs::create_dir_all(root.join("foo/inner")).unwrap();
        fs::create_dir_all(root.join("a/deep/skip")).unwrap();
        fs::create_dir_all(root.join("sibling_a/sub")).unwrap();
        fs::create_dir_all(root.join("sibling_b/sub")).unwrap();
        write_file(root, "sibling_a/.gitignore", "local_only.txt\n");
        write_file(root, "sibling_a/local_only.txt", "x");
        write_file(root, "sibling_b/local_only.txt", "y");
        for tc in COMMON_NON_RUST_TOOLCHAIN_DIRS {
            fs::create_dir_all(root.join(format!("tools/{tc}"))).unwrap();
        }
        fs::create_dir_all(root.join(".turtles/cache")).unwrap();

        let ws = discover_workspace(root, &DiscoverOptions::default()).unwrap();
        let mut filter = WorkspaceMirrorFilter::new(&ws, &[".turtles/cache"]).unwrap();

        // Root .gitignore is protected even with `.*` rule.
        let gi_meta = fs::symlink_metadata(root.join(".gitignore")).unwrap();
        assert_eq!(
            filter
                .check_entry(root, "", ".gitignore", ".gitignore", &gi_meta, 0)
                .unwrap(),
            EntryAction::Keep
        );

        // src/target/ is protected even with `target/` in root .gitignore.
        let src_target_meta = fs::symlink_metadata(root.join("crates/app/src/target")).unwrap();
        assert_eq!(
            filter
                .check_entry(
                    &root.join("crates/app/src"),
                    "crates/app/src",
                    "target",
                    "crates/app/src/target",
                    &src_target_meta,
                    0,
                )
                .unwrap(),
            EntryAction::Keep
        );

        // Nested excluded workspace target/ is skipped.
        let sub_target_meta = fs::symlink_metadata(root.join("sub_ws/target")).unwrap();
        assert_eq!(
            filter
                .check_entry(
                    &root.join("sub_ws"),
                    "sub_ws",
                    "target",
                    "sub_ws/target",
                    &sub_target_meta,
                    0,
                )
                .unwrap(),
            EntryAction::SkipDir
        );

        // Common non-Rust toolchain dirs are skipped.
        for tc in COMMON_NON_RUST_TOOLCHAIN_DIRS {
            let p = root.join(format!("tools/{tc}"));
            let m = fs::symlink_metadata(&p).unwrap();
            assert_eq!(
                filter
                    .check_entry(
                        &root.join("tools"),
                        "tools",
                        tc,
                        &format!("tools/{tc}"),
                        &m,
                        0
                    )
                    .unwrap(),
                EntryAction::SkipDir
            );
        }

        // Extra excluded prefix `.turtles/cache` is skipped while `.turtles` stays walkable.
        let turtles_meta = fs::symlink_metadata(root.join(".turtles")).unwrap();
        assert_eq!(
            filter
                .check_entry(root, "", ".turtles", ".turtles", &turtles_meta, 0)
                .unwrap(),
            EntryAction::Keep
        );
        let cache_meta = fs::symlink_metadata(root.join(".turtles/cache")).unwrap();
        assert_eq!(
            filter
                .check_entry(
                    &root.join(".turtles"),
                    ".turtles",
                    "cache",
                    ".turtles/cache",
                    &cache_meta,
                    0,
                )
                .unwrap(),
            EntryAction::SkipDir
        );

        // Negation, anchored, and trailing double-star semantics.
        assert_eq!(
            filter
                .check_entry(
                    root,
                    "",
                    "keep.tmp",
                    "keep.tmp",
                    &fs::symlink_metadata(root.join("keep.tmp")).unwrap(),
                    0,
                )
                .unwrap(),
            EntryAction::Keep
        );
        assert_eq!(
            filter
                .check_entry(
                    root,
                    "",
                    "drop.tmp",
                    "drop.tmp",
                    &fs::symlink_metadata(root.join("drop.tmp")).unwrap(),
                    0,
                )
                .unwrap(),
            EntryAction::SkipEntry
        );
        assert_eq!(
            filter
                .check_entry(
                    root,
                    "",
                    "only_root.txt",
                    "only_root.txt",
                    &fs::symlink_metadata(root.join("only_root.txt")).unwrap(),
                    0,
                )
                .unwrap(),
            EntryAction::SkipEntry
        );
        assert_eq!(
            filter
                .check_entry(
                    &root.join("sub"),
                    "sub",
                    "only_root.txt",
                    "sub/only_root.txt",
                    &fs::symlink_metadata(root.join("sub/only_root.txt")).unwrap(),
                    0,
                )
                .unwrap(),
            EntryAction::Keep
        );
        // `foo/**` keeps `foo` itself and skips `foo/inner`.
        assert_eq!(
            filter
                .check_entry(
                    root,
                    "",
                    "foo",
                    "foo",
                    &fs::symlink_metadata(root.join("foo")).unwrap(),
                    0,
                )
                .unwrap(),
            EntryAction::Keep
        );
        assert_eq!(
            filter
                .check_entry(
                    &root.join("foo"),
                    "foo",
                    "inner",
                    "foo/inner",
                    &fs::symlink_metadata(root.join("foo/inner")).unwrap(),
                    0,
                )
                .unwrap(),
            EntryAction::SkipDir
        );

        // Nested `.gitignore` scoping does not leak between sibling directories.
        let scope_a = filter
            .enter_dir(&root.join("sibling_a"), "sibling_a", 0)
            .unwrap();
        let scope_b = filter
            .enter_dir(&root.join("sibling_b"), "sibling_b", 0)
            .unwrap();
        assert_ne!(scope_a, scope_b);
        assert_eq!(
            filter
                .check_entry(
                    &root.join("sibling_a"),
                    "sibling_a",
                    "local_only.txt",
                    "sibling_a/local_only.txt",
                    &fs::symlink_metadata(root.join("sibling_a/local_only.txt")).unwrap(),
                    scope_a,
                )
                .unwrap(),
            EntryAction::SkipEntry
        );
        assert_eq!(
            filter
                .check_entry(
                    &root.join("sibling_b"),
                    "sibling_b",
                    "local_only.txt",
                    "sibling_b/local_only.txt",
                    &fs::symlink_metadata(root.join("sibling_b/local_only.txt")).unwrap(),
                    scope_b,
                )
                .unwrap(),
            EntryAction::Keep
        );

        // scope_for_dir caches and resolves nested path directly.
        assert_eq!(
            filter.scope_for_dir(root, "sibling_a/sub").unwrap(),
            scope_a
        );
        assert_eq!(
            filter.scope_for_dir(root, "sibling_a/sub").unwrap(),
            scope_a
        );
        assert_eq!(filter.scope_for_dir(root, "").unwrap(), 0);
    }

    #[test]
    fn filter_rejects_oversized_non_regular_and_symlinked_gitignore_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        seed_basic_workspace(root);
        let ws = discover_workspace(root, &DiscoverOptions::default()).unwrap();

        // Oversized root .gitignore fails closed.
        fs::write(
            root.join(".gitignore"),
            vec![b'a'; MAX_GITIGNORE_FILE_BYTES + 1],
        )
        .unwrap();
        assert!(matches!(
            WorkspaceMirrorFilter::new(&ws, &[]),
            Err(MirrorFilterError::InvalidIgnoreFile { .. })
        ));

        // Directory root .gitignore fails closed.
        fs::remove_file(root.join(".gitignore")).unwrap();
        fs::create_dir(root.join(".gitignore")).unwrap();
        assert!(matches!(
            WorkspaceMirrorFilter::new(&ws, &[]),
            Err(MirrorFilterError::InvalidIgnoreFile { .. })
        ));
        fs::remove_dir(root.join(".gitignore")).unwrap();

        // Invalid UTF-8 root .gitignore fails closed.
        fs::write(root.join(".gitignore"), [0xff, 0xfe, 0xfd]).unwrap();
        assert!(matches!(
            WorkspaceMirrorFilter::new(&ws, &[]),
            Err(MirrorFilterError::InvalidIgnoreFile { .. })
        ));
        fs::remove_file(root.join(".gitignore")).unwrap();

        // Symlinked root and nested .gitignore fail closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            write_file(root, "real_ignore", "dist/\n");
            symlink("real_ignore", root.join(".gitignore")).unwrap();
            assert!(matches!(
                WorkspaceMirrorFilter::new(&ws, &[]),
                Err(MirrorFilterError::SymlinkDetected { .. })
            ));
            fs::remove_file(root.join(".gitignore")).unwrap();

            let mut filter = WorkspaceMirrorFilter::new(&ws, &[]).unwrap();
            fs::create_dir_all(root.join("nested")).unwrap();
            symlink("../real_ignore", root.join("nested/.gitignore")).unwrap();
            assert!(matches!(
                filter.enter_dir(&root.join("nested"), "nested", 0),
                Err(MirrorFilterError::SymlinkDetected { .. })
            ));
            let sym_meta = fs::symlink_metadata(root.join("nested/.gitignore")).unwrap();
            assert!(matches!(
                filter.check_entry(
                    &root.join("nested"),
                    "nested",
                    ".gitignore",
                    "nested/.gitignore",
                    &sym_meta,
                    0,
                ),
                Err(MirrorFilterError::SymlinkDetected { .. })
            ));
        }
    }

    #[test]
    fn gitignore_char_classes_cover_singles_ranges_and_negation() {
        use super::{ClassItem, class_matches};

        let mixed = [ClassItem::Single('x'), ClassItem::Range('a', 'c')];
        assert!(class_matches(false, &mixed, 'x'));
        assert!(class_matches(false, &mixed, 'b'));
        assert!(!class_matches(false, &mixed, 'z'));
        assert!(!class_matches(true, &mixed, 'x'));
        assert!(class_matches(true, &mixed, '9'));
    }
}
