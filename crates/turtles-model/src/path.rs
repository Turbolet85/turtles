use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::PathContainmentError;
use crate::sanitize::scrub_host_path;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
    ))
))]
compile_error!("Unsupported Unix target architecture for std-only O_NOFOLLOW");

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WorkspaceRelPath(String);

impl WorkspaceRelPath {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    pub fn file_name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or(&self.0)
    }

    pub fn parent(&self) -> Option<Self> {
        let (parent, _) = self.0.rsplit_once('/')?;
        Some(Self(parent.to_owned()))
    }

    pub fn to_confined_path(&self, workspace_root: &Path) -> PathBuf {
        let mut out = workspace_root.to_path_buf();
        for seg in self.segments() {
            out.push(seg);
        }
        out
    }
}

impl TryFrom<&str> for WorkspaceRelPath {
    type Error = PathContainmentError;

    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        validate_and_normalize_rel_path(raw).map(Self)
    }
}

impl TryFrom<String> for WorkspaceRelPath {
    type Error = PathContainmentError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::try_from(raw.as_str())
    }
}

impl TryFrom<&Path> for WorkspaceRelPath {
    type Error = PathContainmentError;

    fn try_from(path: &Path) -> Result<Self, Self::Error> {
        let Some(raw) = path.to_str() else {
            return Err(PathContainmentError::InvalidRelativePath {
                reason: "path is not valid UTF-8".to_owned(),
            });
        };
        Self::try_from(raw)
    }
}

impl FromStr for WorkspaceRelPath {
    type Err = PathContainmentError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl From<WorkspaceRelPath> for String {
    fn from(value: WorkspaceRelPath) -> Self {
        value.0
    }
}

impl AsRef<str> for WorkspaceRelPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WorkspaceRelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_and_normalize_rel_path(raw: &str) -> Result<String, PathContainmentError> {
    if raw.is_empty() {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "path must not be empty".to_owned(),
        });
    }

    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || raw.chars().any(|c| (0x80..=0x9f).contains(&u32::from(c)))
    {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "path contains NUL or control characters".to_owned(),
        });
    }

    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "absolute paths are forbidden".to_owned(),
        });
    }

    let raw_bytes = raw.as_bytes();
    if raw_bytes.len() >= 2 && raw_bytes[0].is_ascii_alphabetic() && raw_bytes[1] == b':' {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "drive-prefixed paths are forbidden".to_owned(),
        });
    }

    // Validate with std::path::Path components as an additional structural check.
    for component in Path::new(raw).components() {
        match component {
            Component::Normal(_) => {}
            Component::ParentDir => {
                return Err(PathContainmentError::InvalidRelativePath {
                    reason: "parent directory traversal ('..') is forbidden".to_owned(),
                });
            }
            Component::RootDir => {
                return Err(PathContainmentError::InvalidRelativePath {
                    reason: "root directory component is forbidden".to_owned(),
                });
            }
            Component::Prefix(_) => {
                return Err(PathContainmentError::InvalidRelativePath {
                    reason: "path prefix component is forbidden".to_owned(),
                });
            }
            Component::CurDir => {
                return Err(PathContainmentError::InvalidRelativePath {
                    reason: "current directory segment ('.') is forbidden".to_owned(),
                });
            }
        }
    }

    let mut normalized = Vec::new();
    for segment in raw.split(['/', '\\']) {
        if segment.is_empty() {
            return Err(PathContainmentError::InvalidRelativePath {
                reason: "empty path segment is forbidden".to_owned(),
            });
        }
        if segment == ".." {
            return Err(PathContainmentError::InvalidRelativePath {
                reason: "parent directory traversal ('..') is forbidden".to_owned(),
            });
        }
        if segment == "." {
            return Err(PathContainmentError::InvalidRelativePath {
                reason: "current directory segment ('.') is forbidden".to_owned(),
            });
        }
        normalized.push(segment);
    }

    if normalized.is_empty() {
        return Err(PathContainmentError::InvalidRelativePath {
            reason: "path must contain at least one segment".to_owned(),
        });
    }

    Ok(normalized.join("/"))
}

pub fn validate_no_symlink_components(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<PathBuf, PathContainmentError> {
    validate_workspace_root(workspace_root)?;

    let mut current = workspace_root.to_path_buf();
    let segments: Vec<&str> = rel.segments().collect();

    for (idx, seg) in segments.iter().enumerate() {
        current.push(seg);
        let meta = match fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(PathContainmentError::NotFound {
                    path: scrub_host_path(&current, workspace_root),
                });
            }
            Err(err) => {
                return Err(PathContainmentError::Io {
                    path: scrub_host_path(&current, workspace_root),
                    kind: err.kind(),
                });
            }
        };

        if is_symlink_or_reparse(&meta) {
            return Err(PathContainmentError::SymlinkDetected {
                path: scrub_host_path(&current, workspace_root),
            });
        }

        let is_last = idx + 1 == segments.len();
        if !is_last && !meta.file_type().is_dir() {
            return Err(PathContainmentError::NotADirectory {
                path: scrub_host_path(&current, workspace_root),
            });
        }
    }

    Ok(current)
}

pub fn validate_parent_no_symlink_components(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<(PathBuf, String), PathContainmentError> {
    validate_workspace_root(workspace_root)?;

    let parent_dir = match rel.parent() {
        Some(parent_rel) => open_confined_dir(workspace_root, &parent_rel)?,
        None => workspace_root.to_path_buf(),
    };

    let file_name = rel.file_name().to_owned();
    let target = parent_dir.join(&file_name);
    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(PathContainmentError::SymlinkDetected {
                    path: rel.as_str().to_owned(),
                });
            }
            if meta.file_type().is_dir() {
                return Err(PathContainmentError::NotAFile {
                    path: rel.as_str().to_owned(),
                });
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(PathContainmentError::Io {
                path: rel.as_str().to_owned(),
                kind: err.kind(),
            });
        }
    }

    Ok((parent_dir, file_name))
}

pub fn open_confined_readonly(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<File, PathContainmentError> {
    let target = validate_no_symlink_components(workspace_root, rel)?;
    let file = open_nofollow_readonly(&target, workspace_root)?;
    let meta = file.metadata().map_err(|err| PathContainmentError::Io {
        path: rel.as_str().to_owned(),
        kind: err.kind(),
    })?;

    if is_symlink_or_reparse(&meta) {
        return Err(PathContainmentError::SymlinkDetected {
            path: rel.as_str().to_owned(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(PathContainmentError::NotAFile {
            path: rel.as_str().to_owned(),
        });
    }

    Ok(file)
}

pub fn open_confined_dir(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<PathBuf, PathContainmentError> {
    let target = validate_no_symlink_components(workspace_root, rel)?;
    let meta = fs::symlink_metadata(&target).map_err(|err| PathContainmentError::Io {
        path: rel.as_str().to_owned(),
        kind: err.kind(),
    })?;

    if is_symlink_or_reparse(&meta) {
        return Err(PathContainmentError::SymlinkDetected {
            path: rel.as_str().to_owned(),
        });
    }
    if !meta.file_type().is_dir() {
        return Err(PathContainmentError::NotADirectory {
            path: rel.as_str().to_owned(),
        });
    }

    #[cfg(unix)]
    {
        let dir_handle = open_nofollow_readonly(&target, workspace_root)?;
        let handle_meta = dir_handle
            .metadata()
            .map_err(|err| PathContainmentError::Io {
                path: rel.as_str().to_owned(),
                kind: err.kind(),
            })?;
        if is_symlink_or_reparse(&handle_meta) {
            return Err(PathContainmentError::SymlinkDetected {
                path: rel.as_str().to_owned(),
            });
        }
        if !handle_meta.file_type().is_dir() {
            return Err(PathContainmentError::NotADirectory {
                path: rel.as_str().to_owned(),
            });
        }
    }

    Ok(target)
}

pub fn create_confined_dir_all(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<PathBuf, PathContainmentError> {
    validate_workspace_root(workspace_root)?;

    let mut current = workspace_root.to_path_buf();
    for seg in rel.segments() {
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(PathContainmentError::SymlinkDetected {
                        path: scrub_host_path(&current, workspace_root),
                    });
                }
                if !meta.file_type().is_dir() {
                    return Err(PathContainmentError::NotADirectory {
                        path: scrub_host_path(&current, workspace_root),
                    });
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if let Err(create_err) = fs::create_dir(&current)
                    && create_err.kind() != ErrorKind::AlreadyExists
                {
                    return Err(PathContainmentError::Io {
                        path: scrub_host_path(&current, workspace_root),
                        kind: create_err.kind(),
                    });
                }
                let meta = fs::symlink_metadata(&current).map_err(|meta_err| {
                    PathContainmentError::Io {
                        path: scrub_host_path(&current, workspace_root),
                        kind: meta_err.kind(),
                    }
                })?;
                if is_symlink_or_reparse(&meta) {
                    return Err(PathContainmentError::SymlinkDetected {
                        path: scrub_host_path(&current, workspace_root),
                    });
                }
                if !meta.file_type().is_dir() {
                    return Err(PathContainmentError::NotADirectory {
                        path: scrub_host_path(&current, workspace_root),
                    });
                }
            }
            Err(err) => {
                return Err(PathContainmentError::Io {
                    path: scrub_host_path(&current, workspace_root),
                    kind: err.kind(),
                });
            }
        }
    }

    open_confined_dir(workspace_root, rel)
}

pub fn open_confined_truncate_writable(
    workspace_root: &Path,
    rel: &WorkspaceRelPath,
) -> Result<File, PathContainmentError> {
    validate_workspace_root(workspace_root)?;

    let parent_dir = match rel.parent() {
        Some(parent_rel) => create_confined_dir_all(workspace_root, &parent_rel)?,
        None => workspace_root.to_path_buf(),
    };

    let target = parent_dir.join(rel.file_name());
    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(PathContainmentError::SymlinkDetected {
                    path: rel.as_str().to_owned(),
                });
            }
            if !meta.file_type().is_file() {
                return Err(PathContainmentError::NotAFile {
                    path: rel.as_str().to_owned(),
                });
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(PathContainmentError::Io {
                path: rel.as_str().to_owned(),
                kind: err.kind(),
            });
        }
    }

    let file = open_nofollow_truncate_writable(&target, workspace_root)?;
    let meta = file.metadata().map_err(|err| PathContainmentError::Io {
        path: rel.as_str().to_owned(),
        kind: err.kind(),
    })?;

    if is_symlink_or_reparse(&meta) {
        return Err(PathContainmentError::SymlinkDetected {
            path: rel.as_str().to_owned(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(PathContainmentError::NotAFile {
            path: rel.as_str().to_owned(),
        });
    }

    #[cfg(windows)]
    file.set_len(0).map_err(|err| PathContainmentError::Io {
        path: rel.as_str().to_owned(),
        kind: err.kind(),
    })?;

    Ok(file)
}

pub fn validate_confined_dir_root(dir: &Path) -> Result<(), PathContainmentError> {
    validate_workspace_root(dir)?;

    #[cfg(unix)]
    {
        let handle = open_nofollow_readonly(dir, dir)?;
        let meta = handle.metadata().map_err(|err| PathContainmentError::Io {
            path: ".".to_owned(),
            kind: err.kind(),
        })?;
        if is_symlink_or_reparse(&meta) {
            return Err(PathContainmentError::SymlinkDetected {
                path: ".".to_owned(),
            });
        }
        if !meta.file_type().is_dir() {
            return Err(PathContainmentError::NotADirectory {
                path: ".".to_owned(),
            });
        }
    }

    Ok(())
}

fn validate_workspace_root(workspace_root: &Path) -> Result<(), PathContainmentError> {
    let meta = fs::symlink_metadata(workspace_root).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            PathContainmentError::NotFound {
                path: ".".to_owned(),
            }
        } else {
            PathContainmentError::Io {
                path: ".".to_owned(),
                kind: err.kind(),
            }
        }
    })?;

    if is_symlink_or_reparse(&meta) {
        return Err(PathContainmentError::SymlinkDetected {
            path: ".".to_owned(),
        });
    }
    if !meta.file_type().is_dir() {
        return Err(PathContainmentError::NotADirectory {
            path: ".".to_owned(),
        });
    }
    Ok(())
}

fn open_nofollow_readonly(
    target: &Path,
    workspace_root: &Path,
) -> Result<File, PathContainmentError> {
    let mut opts = OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    opts.open(target).map_err(|err| {
        if is_symlink_open_error(&err) {
            PathContainmentError::SymlinkDetected {
                path: scrub_host_path(target, workspace_root),
            }
        } else if err.kind() == ErrorKind::NotFound {
            PathContainmentError::NotFound {
                path: scrub_host_path(target, workspace_root),
            }
        } else {
            PathContainmentError::Io {
                path: scrub_host_path(target, workspace_root),
                kind: err.kind(),
            }
        }
    })
}

fn open_nofollow_truncate_writable(
    target: &Path,
    workspace_root: &Path,
) -> Result<File, PathContainmentError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.truncate(true).custom_flags(O_NOFOLLOW);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Avoid truncate(true) before verifying the opened handle is not a reparse point.
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    opts.open(target).map_err(|err| {
        if is_symlink_open_error(&err) {
            PathContainmentError::SymlinkDetected {
                path: scrub_host_path(target, workspace_root),
            }
        } else if err.kind() == ErrorKind::NotFound {
            PathContainmentError::NotFound {
                path: scrub_host_path(target, workspace_root),
            }
        } else {
            PathContainmentError::Io {
                path: scrub_host_path(target, workspace_root),
                kind: err.kind(),
            }
        }
    })
}

pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

fn is_symlink_open_error(err: &std::io::Error) -> bool {
    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;
    #[cfg(target_os = "macos")]
    const ELOOP: i32 = 62;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        err.raw_os_error() == Some(ELOOP)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = err;
        false
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{WorkspaceRelPath, is_symlink_or_reparse, validate_confined_dir_root};
    use crate::error::PathContainmentError;

    #[test]
    fn normalizes_valid_relative_paths_and_rejects_traversal() {
        assert_eq!(
            WorkspaceRelPath::try_from("src/lib.rs").unwrap().as_str(),
            "src/lib.rs"
        );
        assert_eq!(
            WorkspaceRelPath::try_from("src\\nested\\mod.rs")
                .unwrap()
                .as_str(),
            "src/nested/mod.rs"
        );

        let rejected = [
            "",
            "/etc/passwd",
            "\\etc\\passwd",
            "../secret",
            "src/../secret",
            "src\\..\\secret",
            "src//lib.rs",
            "src/",
            "./src/lib.rs",
            "src/./lib.rs",
            "C:\\Windows\\System32",
            "C:foo",
            "src/bad\0name",
            "src/\x1b[31mred",
        ];
        for raw in rejected {
            assert!(
                WorkspaceRelPath::try_from(raw).is_err(),
                "expected rejection for {raw:?}"
            );
        }
    }

    #[test]
    fn validate_confined_dir_root_accepts_real_dirs_only() {
        let root = tempfile::tempdir().unwrap();
        assert!(validate_confined_dir_root(root.path()).is_ok());

        let file = root.path().join("plain.txt");
        fs::write(&file, b"x").unwrap();
        assert!(matches!(
            validate_confined_dir_root(&file),
            Err(PathContainmentError::NotADirectory { .. })
        ));

        assert!(matches!(
            validate_confined_dir_root(&root.path().join("missing")),
            Err(PathContainmentError::NotFound { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = root.path().join("linked");
            symlink(root.path(), &link).unwrap();
            assert!(matches!(
                validate_confined_dir_root(&link),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn is_symlink_or_reparse_flags_symlinks_only() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();

        let file = root.path().join("plain.txt");
        fs::write(&file, b"x").unwrap();
        assert!(!is_symlink_or_reparse(
            &fs::symlink_metadata(&file).unwrap()
        ));
        assert!(!is_symlink_or_reparse(
            &fs::symlink_metadata(root.path()).unwrap()
        ));

        let link = root.path().join("linked");
        symlink(&file, &link).unwrap();
        assert!(is_symlink_or_reparse(&fs::symlink_metadata(&link).unwrap()));

        let dangling = root.path().join("dangling");
        symlink(root.path().join("gone"), &dangling).unwrap();
        assert!(is_symlink_or_reparse(
            &fs::symlink_metadata(&dangling).unwrap()
        ));
    }
}
