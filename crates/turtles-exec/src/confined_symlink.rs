//! Lexical no-follow resolver for confined intra-workspace relative regular-file
//! symlinks. Never calls `Path::canonicalize()`.

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path};

use turtles_model::{
    PathContainmentError, WorkspaceRelPath, is_symlink_or_reparse, open_confined_dir,
    open_confined_readonly, validate_confined_dir_root,
};

use crate::workspace::{lexical_is_under, lexical_relative, lexical_resolve};

pub(crate) const MAX_SYMLINK_HOPS: usize = 16;

fn symlink_err(rel: &WorkspaceRelPath) -> PathContainmentError {
    PathContainmentError::SymlinkDetected {
        path: rel.as_str().to_owned(),
    }
}

fn map_link_io_err(path: &str, err: std::io::Error) -> PathContainmentError {
    if err.kind() == ErrorKind::NotFound {
        PathContainmentError::NotFound {
            path: path.to_owned(),
        }
    } else {
        PathContainmentError::Io {
            path: path.to_owned(),
            kind: err.kind(),
        }
    }
}

fn validate_relative_symlink_target(raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || raw.chars().any(|c| (0x80..=0x9f).contains(&u32::from(c)))
    {
        return false;
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return false;
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    for component in Path::new(raw).components() {
        if matches!(component, Component::RootDir | Component::Prefix(_)) {
            return false;
        }
    }
    true
}

/// Resolves an intra-workspace relative regular-file symlink iteratively without
/// `Path::canonicalize()`, verifying every intermediate directory component is a
/// real non-symlink directory and opening the resolved regular file atomically
/// via `open_confined_readonly` (`O_NOFOLLOW` / Windows reparse verification).
pub(crate) fn resolve_confined_workspace_file_symlink(
    workspace_root: &Path,
    link_rel: &WorkspaceRelPath,
) -> Result<(WorkspaceRelPath, fs::File, u64), PathContainmentError> {
    validate_confined_dir_root(workspace_root)?;
    if let Some(parent) = link_rel.parent() {
        open_confined_dir(workspace_root, &parent)?;
    }

    let initial_abs = link_rel.to_confined_path(workspace_root);
    let initial_meta = fs::symlink_metadata(&initial_abs)
        .map_err(|err| map_link_io_err(link_rel.as_str(), err))?;
    if !is_symlink_or_reparse(&initial_meta) {
        return Err(symlink_err(link_rel));
    }

    let mut visited: HashSet<WorkspaceRelPath> = HashSet::new();
    visited.insert(link_rel.clone());
    let mut current = link_rel.clone();

    for _ in 0..MAX_SYMLINK_HOPS {
        let current_abs = current.to_confined_path(workspace_root);
        let raw_target =
            fs::read_link(&current_abs).map_err(|err| map_link_io_err(current.as_str(), err))?;
        let Some(raw_str) = raw_target.to_str() else {
            return Err(symlink_err(link_rel));
        };
        if !validate_relative_symlink_target(raw_str) {
            return Err(symlink_err(link_rel));
        }

        let current_parent = match current.parent() {
            Some(parent) => parent.to_confined_path(workspace_root),
            None => workspace_root.to_path_buf(),
        };
        let Some(resolved_abs) = lexical_resolve(&current_parent, raw_str) else {
            return Err(symlink_err(link_rel));
        };
        if !lexical_is_under(workspace_root, &resolved_abs) {
            return Err(symlink_err(link_rel));
        }
        let Some(rel_str) = lexical_relative(workspace_root, &resolved_abs) else {
            return Err(symlink_err(link_rel));
        };
        if rel_str == "." {
            return Err(symlink_err(link_rel));
        }
        let target_rel =
            WorkspaceRelPath::try_from(rel_str.as_str()).map_err(|_| symlink_err(link_rel))?;

        if let Some(target_parent) = target_rel.parent() {
            open_confined_dir(workspace_root, &target_parent).map_err(|_| symlink_err(link_rel))?;
        }

        let target_abs = target_rel.to_confined_path(workspace_root);
        let meta = match fs::symlink_metadata(&target_abs) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Err(symlink_err(link_rel)),
            Err(err) => return Err(map_link_io_err(target_rel.as_str(), err)),
        };

        if is_symlink_or_reparse(&meta) {
            if !visited.insert(target_rel.clone()) {
                return Err(symlink_err(link_rel));
            }
            current = target_rel;
            continue;
        }
        if !meta.file_type().is_file() {
            return Err(symlink_err(link_rel));
        }

        let file = open_confined_readonly(workspace_root, &target_rel)?;
        let len = file
            .metadata()
            .map_err(|err| map_link_io_err(target_rel.as_str(), err))?
            .len();
        return Ok((target_rel, file, len));
    }

    Err(symlink_err(link_rel))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::io::Read;

    use turtles_model::{PathContainmentError, WorkspaceRelPath};

    #[cfg(unix)]
    use super::MAX_SYMLINK_HOPS;
    use super::{resolve_confined_workspace_file_symlink, validate_relative_symlink_target};

    #[test]
    fn relative_target_validator_rejects_empty_control_and_absolute_targets() {
        assert!(validate_relative_symlink_target("README.md"));
        assert!(validate_relative_symlink_target("../../README.md"));
        assert!(validate_relative_symlink_target("./sub/file.txt"));

        assert!(!validate_relative_symlink_target(""));
        assert!(!validate_relative_symlink_target("/etc/passwd"));
        assert!(!validate_relative_symlink_target("\\Windows\\win.ini"));
        assert!(!validate_relative_symlink_target("C:\\secret.txt"));
        assert!(!validate_relative_symlink_target("C:secret.txt"));
        assert!(!validate_relative_symlink_target("bad\0name"));
        assert!(!validate_relative_symlink_target("bad\nname"));
        assert!(!validate_relative_symlink_target("bad\x1bname"));
        assert!(!validate_relative_symlink_target("bad\u{0085}name"));
    }

    #[test]
    fn non_symlink_and_missing_paths_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("plain.txt"), "hello").unwrap();

        let plain = WorkspaceRelPath::try_from("plain.txt").unwrap();
        assert!(matches!(
            resolve_confined_workspace_file_symlink(dir.path(), &plain),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));

        let missing = WorkspaceRelPath::try_from("missing.txt").unwrap();
        assert!(matches!(
            resolve_confined_workspace_file_symlink(dir.path(), &missing),
            Err(PathContainmentError::NotFound { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn resolves_valid_single_and_multi_hop_intra_workspace_file_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        fs::create_dir_all(ws.join("crates/app/docs")).unwrap();
        fs::write(ws.join("README.md"), "# workspace readme\n").unwrap();

        // Single-hop relative symlink upward inside workspace.
        symlink("../../README.md", ws.join("crates/app/README.md")).unwrap();
        let link = WorkspaceRelPath::try_from("crates/app/README.md").unwrap();
        let (target_rel, mut file, len) =
            resolve_confined_workspace_file_symlink(ws, &link).unwrap();
        assert_eq!(target_rel.as_str(), "README.md");
        assert_eq!(len, "# workspace readme\n".len() as u64);
        let mut buf = String::new();
        file.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "# workspace readme\n");

        // Multi-hop relative symlink chain staying strictly inside workspace.
        symlink("../README.md", ws.join("crates/app/docs/hop1.md")).unwrap();
        symlink("docs/hop1.md", ws.join("crates/app/hop2.md")).unwrap();
        let multi = WorkspaceRelPath::try_from("crates/app/hop2.md").unwrap();
        let (target_rel, mut file, len) =
            resolve_confined_workspace_file_symlink(ws, &multi).unwrap();
        assert_eq!(target_rel.as_str(), "README.md");
        assert_eq!(len, "# workspace readme\n".len() as u64);
        let mut buf2 = String::new();
        file.read_to_string(&mut buf2).unwrap();
        assert_eq!(buf2, "# workspace readme\n");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_escape_absolute_dangling_cycles_hop_overflow_dir_and_intermediate_dir_symlinks() {
        use std::os::unix::fs::symlink;

        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        let outside = base.path().join("outside");
        fs::create_dir_all(ws.join("crates/app")).unwrap();
        fs::create_dir_all(ws.join("real_dir")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        fs::write(outside.join("secret.txt"), "SECRET").unwrap();
        fs::write(ws.join("README.md"), "ok").unwrap();
        fs::write(ws.join("real_dir/data.txt"), "data").unwrap();

        // 1. External relative escape via `..`.
        symlink(
            "../../../outside/secret.txt",
            ws.join("crates/app/escape.txt"),
        )
        .unwrap();
        assert!(matches!(
            resolve_confined_workspace_file_symlink(
                &ws,
                &WorkspaceRelPath::try_from("crates/app/escape.txt").unwrap()
            ),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));

        // 2. Absolute target (even when pointing inside workspace).
        symlink(ws.join("README.md"), ws.join("crates/app/abs.md")).unwrap();
        assert!(matches!(
            resolve_confined_workspace_file_symlink(
                &ws,
                &WorkspaceRelPath::try_from("crates/app/abs.md").unwrap()
            ),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));

        // 3. Dangling in-workspace relative symlink.
        symlink("../../nonexistent.md", ws.join("crates/app/dangling.md")).unwrap();
        assert!(matches!(
            resolve_confined_workspace_file_symlink(
                &ws,
                &WorkspaceRelPath::try_from("crates/app/dangling.md").unwrap()
            ),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));

        // 4. Self-cycle and mutual cycle.
        symlink("self_loop.md", ws.join("crates/app/self_loop.md")).unwrap();
        assert!(matches!(
            resolve_confined_workspace_file_symlink(
                &ws,
                &WorkspaceRelPath::try_from("crates/app/self_loop.md").unwrap()
            ),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));
        symlink("cycle_b.md", ws.join("crates/app/cycle_a.md")).unwrap();
        symlink("cycle_a.md", ws.join("crates/app/cycle_b.md")).unwrap();
        assert!(matches!(
            resolve_confined_workspace_file_symlink(
                &ws,
                &WorkspaceRelPath::try_from("crates/app/cycle_a.md").unwrap()
            ),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));

        // 5. Hop-limit overflow (MAX_SYMLINK_HOPS + 1 symlinks before regular file).
        fs::create_dir_all(ws.join("hops")).unwrap();
        fs::write(ws.join("hops/end.txt"), "end").unwrap();
        symlink("end.txt", ws.join("hops/h0.txt")).unwrap();
        for i in 1..=MAX_SYMLINK_HOPS {
            symlink(format!("h{}.txt", i - 1), ws.join(format!("hops/h{i}.txt"))).unwrap();
        }
        assert!(matches!(
            resolve_confined_workspace_file_symlink(
                &ws,
                &WorkspaceRelPath::try_from(format!("hops/h{MAX_SYMLINK_HOPS}.txt")).unwrap()
            ),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));

        // 6. Directory symlink and link resolving to workspace root `.`.
        symlink("real_dir", ws.join("dir_link")).unwrap();
        assert!(matches!(
            resolve_confined_workspace_file_symlink(
                &ws,
                &WorkspaceRelPath::try_from("dir_link").unwrap()
            ),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));
        symlink("../..", ws.join("crates/app/root_dot")).unwrap();
        assert!(matches!(
            resolve_confined_workspace_file_symlink(
                &ws,
                &WorkspaceRelPath::try_from("crates/app/root_dot").unwrap()
            ),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));

        // 7. Intermediate directory symlink along target path.
        symlink("dir_link/data.txt", ws.join("via_dir_link.txt")).unwrap();
        assert!(matches!(
            resolve_confined_workspace_file_symlink(
                &ws,
                &WorkspaceRelPath::try_from("via_dir_link.txt").unwrap()
            ),
            Err(PathContainmentError::SymlinkDetected { .. })
        ));

        // 8. Non-UTF-8 symlink target (Unix only).
        #[cfg(target_os = "linux")]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let bad_target = OsStr::from_bytes(b"bad_\xff_target.txt");
            symlink(bad_target, ws.join("non_utf8.txt")).unwrap();
            assert!(matches!(
                resolve_confined_workspace_file_symlink(
                    &ws,
                    &WorkspaceRelPath::try_from("non_utf8.txt").unwrap()
                ),
                Err(PathContainmentError::SymlinkDetected { .. })
            ));
        }
    }
}
