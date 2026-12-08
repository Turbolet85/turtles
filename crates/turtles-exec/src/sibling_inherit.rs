//! Confined parent-workspace discovery and `*.workspace = true` manifest
//! materialization for external `../sibling` path dependencies.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use turtles_model::{
    DEFAULT_MAX_DIAGNOSTIC_BYTES, MAX_CONFIG_BYTES, WorkspaceRelPath, is_symlink_or_reparse,
    open_confined_dir, open_confined_readonly, read_bounded_utf8, sanitize_diagnostic_with_paths,
    validate_confined_dir_root,
};

use crate::ExecError;
use crate::workspace::{lexical_is_under, lexical_relative, lexical_resolve};

const MAX_PARENT_WORKSPACE_WALK: usize = 64;
const DEP_SECTION_KEYS: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];

fn sibling_reject(path: &str, detail: impl Into<String>) -> ExecError {
    ExecError::SiblingPathRejected {
        path: path.to_owned(),
        detail: detail.into(),
    }
}

fn is_workspace_true(value: &toml::Value) -> bool {
    value
        .as_table()
        .and_then(|table| table.get("workspace"))
        .and_then(toml::Value::as_bool)
        == Some(true)
}

fn table_has_workspace_dep(table: &toml::map::Map<String, toml::Value>) -> bool {
    table.values().any(is_workspace_true)
}

/// Returns `true` when `manifest` declares any `*.workspace = true` inheritance
/// across `[package]`, `[lints]`, or any dependency table, or sets explicit
/// `[package].workspace`.
pub(crate) fn manifest_uses_workspace_inheritance(manifest: &toml::Value) -> bool {
    let Some(root) = manifest.as_table() else {
        return false;
    };
    if let Some(pkg) = root.get("package").and_then(toml::Value::as_table)
        && (pkg.contains_key("workspace") || pkg.values().any(is_workspace_true))
    {
        return true;
    }
    if let Some(lints) = root.get("lints")
        && is_workspace_true(lints)
    {
        return true;
    }
    for key in DEP_SECTION_KEYS {
        if let Some(deps) = root.get(key).and_then(toml::Value::as_table)
            && table_has_workspace_dep(deps)
        {
            return true;
        }
    }
    if let Some(targets) = root.get("target").and_then(toml::Value::as_table) {
        for cfg in targets.values() {
            let Some(cfg_table) = cfg.as_table() else {
                continue;
            };
            for key in DEP_SECTION_KEYS {
                if let Some(deps) = cfg_table.get(key).and_then(toml::Value::as_table)
                    && table_has_workspace_dep(deps)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn validate_parent_to_sibling_leg(
    parent_ws_root: &Path,
    sibling_root: &Path,
    raw_label: &str,
) -> Result<(), ExecError> {
    if let Err(err) = validate_confined_dir_root(parent_ws_root) {
        return Err(sibling_reject(raw_label, err.to_string()));
    }
    if !lexical_is_under(parent_ws_root, sibling_root) {
        return Err(sibling_reject(
            raw_label,
            "parent workspace root does not enclose sibling crate",
        ));
    }
    let Some(leg) = lexical_relative(parent_ws_root, sibling_root) else {
        return Err(sibling_reject(
            raw_label,
            "parent workspace leg to sibling crate is unresolvable",
        ));
    };
    if leg != "." {
        let leg_rel = WorkspaceRelPath::try_from(leg.as_str())
            .map_err(|err| sibling_reject(raw_label, err.to_string()))?;
        open_confined_dir(parent_ws_root, &leg_rel)
            .map_err(|err| sibling_reject(raw_label, err.to_string()))?;
    }
    Ok(())
}

fn read_parent_workspace_manifest(
    parent_ws_root: &Path,
    raw_label: &str,
) -> Result<toml::Value, ExecError> {
    let manifest_rel = WorkspaceRelPath::try_from("Cargo.toml")
        .map_err(|err| sibling_reject(raw_label, err.to_string()))?;
    let file = open_confined_readonly(parent_ws_root, &manifest_rel)
        .map_err(|err| sibling_reject(raw_label, err.to_string()))?;
    let text = read_bounded_utf8(file, MAX_CONFIG_BYTES).map_err(|err| {
        sibling_reject(
            raw_label,
            format!("parent workspace manifest unreadable: {err}"),
        )
    })?;
    toml::from_str(&text).map_err(|err| {
        sibling_reject(
            raw_label,
            sanitize_diagnostic_with_paths(
                &format!("parent workspace manifest parse failed: {err}"),
                Some(parent_ws_root),
                DEFAULT_MAX_DIAGNOSTIC_BYTES,
            ),
        )
    })
}

fn find_enclosing_parent_workspace(
    sibling_root: &Path,
    sibling_manifest: &toml::Value,
    raw_label: &str,
) -> Result<(PathBuf, toml::Value), ExecError> {
    if let Some(explicit) = sibling_manifest
        .get("package")
        .and_then(|pkg| pkg.get("workspace"))
        .and_then(toml::Value::as_str)
    {
        let Some(candidate) = lexical_resolve(sibling_root, explicit) else {
            return Err(sibling_reject(
                raw_label,
                "explicit [package].workspace path escapes filesystem root",
            ));
        };
        validate_parent_to_sibling_leg(&candidate, sibling_root, raw_label)?;
        let parent_manifest = read_parent_workspace_manifest(&candidate, raw_label)?;
        if parent_manifest
            .get("workspace")
            .and_then(toml::Value::as_table)
            .is_none()
        {
            return Err(sibling_reject(
                raw_label,
                "explicit [package].workspace manifest lacks [workspace] table",
            ));
        }
        return Ok((candidate, parent_manifest));
    }

    let mut cur = sibling_root.parent();
    for _ in 0..MAX_PARENT_WORKSPACE_WALK {
        let Some(candidate) = cur else {
            break;
        };
        let manifest_path = candidate.join("Cargo.toml");
        match fs::symlink_metadata(&manifest_path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(sibling_reject(
                        raw_label,
                        "symlinked parent workspace Cargo.toml rejected",
                    ));
                }
                validate_parent_to_sibling_leg(candidate, sibling_root, raw_label)?;
                let parent_manifest = read_parent_workspace_manifest(candidate, raw_label)?;
                if parent_manifest
                    .get("workspace")
                    .and_then(toml::Value::as_table)
                    .is_some()
                {
                    return Ok((candidate.to_path_buf(), parent_manifest));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(sibling_reject(
                    raw_label,
                    format!("parent workspace probe failed: {}", err.kind()),
                ));
            }
        }
        cur = candidate.parent();
    }

    Err(sibling_reject(
        raw_label,
        "sibling manifest uses workspace inheritance but no enclosing parent [workspace] was found",
    ))
}

fn materialize_dep_table(
    deps: &mut toml::map::Map<String, toml::Value>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    sibling_root: &Path,
    parent_ws_root: &Path,
    raw_label: &str,
) -> Result<bool, ExecError> {
    let mut changed = false;
    for (dep_key, spec) in deps.iter_mut() {
        if !is_workspace_true(spec) {
            continue;
        }
        let child_table = spec
            .as_table()
            .expect("checked workspace = true table")
            .clone();
        let Some(ws_spec) = ws_deps.and_then(|table| table.get(dep_key)) else {
            return Err(sibling_reject(
                raw_label,
                format!("inherited dependency '{dep_key}' missing from [workspace.dependencies]"),
            ));
        };

        let mut merged = match ws_spec {
            toml::Value::String(version) => {
                let mut map = toml::map::Map::new();
                map.insert("version".to_owned(), toml::Value::String(version.clone()));
                map
            }
            toml::Value::Table(table) => table.clone(),
            _ => {
                return Err(sibling_reject(
                    raw_label,
                    format!(
                        "inherited dependency '{dep_key}' in [workspace.dependencies] must be a string or table"
                    ),
                ));
            }
        };

        // Normalize Cargo's default-features / default_features inheritance: child overrides workspace.
        let child_default_features = child_table
            .get("default-features")
            .or_else(|| child_table.get("default_features"))
            .and_then(toml::Value::as_bool);
        if let Some(df) = child_default_features {
            merged.remove("default_features");
            merged.insert("default-features".to_owned(), toml::Value::Boolean(df));
        } else if let Some(ws_df) = merged.remove("default_features") {
            merged.entry("default-features".to_owned()).or_insert(ws_df);
        }

        // Union and deduplicate `features` arrays deterministically.
        let mut combined_features: Vec<String> = Vec::new();
        for source in [merged.get("features"), child_table.get("features")] {
            if let Some(arr) = source.and_then(toml::Value::as_array) {
                for item in arr {
                    let Some(feat) = item.as_str() else {
                        return Err(sibling_reject(
                            raw_label,
                            format!("non-string feature entry on inherited dependency '{dep_key}'"),
                        ));
                    };
                    if !combined_features.iter().any(|existing| existing == feat) {
                        combined_features.push(feat.to_owned());
                    }
                }
            }
        }
        if !combined_features.is_empty() {
            merged.insert(
                "features".to_owned(),
                toml::Value::Array(
                    combined_features
                        .into_iter()
                        .map(toml::Value::String)
                        .collect(),
                ),
            );
        }

        // Preserve child-specific modifiers (e.g. `optional`, `public`, etc.).
        for (k, v) in &child_table {
            if matches!(
                k.as_str(),
                "workspace" | "features" | "default-features" | "default_features"
            ) {
                continue;
            }
            merged.insert(k.clone(), v.clone());
        }

        // Rebase workspace-relative `path` onto `sibling_root` so transitive discovery
        // and scratch manifest path rewriting work identically to direct sibling paths.
        if let Some(ws_path) = merged.get("path").and_then(toml::Value::as_str) {
            let Some(target_abs) = lexical_resolve(parent_ws_root, ws_path) else {
                return Err(sibling_reject(
                    raw_label,
                    format!(
                        "inherited path dependency '{dep_key}' escapes filesystem root from parent workspace"
                    ),
                ));
            };
            let Some(rebased) = lexical_relative(sibling_root, &target_abs) else {
                return Err(sibling_reject(
                    raw_label,
                    format!(
                        "inherited path dependency '{dep_key}' shares no common root with sibling crate"
                    ),
                ));
            };
            merged.insert("path".to_owned(), toml::Value::String(rebased));
        }

        *spec = toml::Value::Table(merged);
        changed = true;
    }
    Ok(changed)
}

/// Materializes all `*.workspace = true` inheritance entries in `sibling_manifest`
/// from `parent_ws_manifest`, rebasing inherited `path` dependencies relative to
/// `sibling_root`.
pub(crate) fn materialize_sibling_manifest(
    sibling_manifest: &mut toml::Value,
    sibling_root: &Path,
    parent_ws_root: &Path,
    parent_ws_manifest: &toml::Value,
    raw_label: &str,
) -> Result<bool, ExecError> {
    let Some(root_table) = sibling_manifest.as_table_mut() else {
        return Ok(false);
    };
    let ws_table = parent_ws_manifest
        .get("workspace")
        .and_then(toml::Value::as_table);
    let ws_pkg = ws_table
        .and_then(|ws| ws.get("package"))
        .and_then(toml::Value::as_table);
    let ws_deps = ws_table
        .and_then(|ws| ws.get("dependencies"))
        .and_then(toml::Value::as_table);
    let ws_lints = ws_table
        .and_then(|ws| ws.get("lints"))
        .and_then(toml::Value::as_table);

    let mut changed = false;

    if let Some(pkg) = root_table
        .get_mut("package")
        .and_then(toml::Value::as_table_mut)
    {
        if pkg.remove("workspace").is_some() {
            changed = true;
        }
        let inherited_keys: Vec<String> = pkg
            .iter()
            .filter(|(_, v)| is_workspace_true(v))
            .map(|(k, _)| k.clone())
            .collect();
        for key in inherited_keys {
            let Some(ws_val) = ws_pkg.and_then(|table| table.get(&key)) else {
                return Err(sibling_reject(
                    raw_label,
                    format!("inherited [package].{key} missing from [workspace.package]"),
                ));
            };
            pkg.insert(key, ws_val.clone());
            changed = true;
        }
    }

    if let Some(lints) = root_table.get("lints")
        && is_workspace_true(lints)
    {
        let Some(ws_lints_table) = ws_lints else {
            return Err(sibling_reject(
                raw_label,
                "inherited [lints] missing from [workspace.lints]",
            ));
        };
        root_table.insert(
            "lints".to_owned(),
            toml::Value::Table(ws_lints_table.clone()),
        );
        changed = true;
    }

    for key in DEP_SECTION_KEYS {
        if let Some(deps) = root_table.get_mut(key).and_then(toml::Value::as_table_mut) {
            changed |=
                materialize_dep_table(deps, ws_deps, sibling_root, parent_ws_root, raw_label)?;
        }
    }

    if let Some(targets) = root_table
        .get_mut("target")
        .and_then(toml::Value::as_table_mut)
    {
        for (_, cfg) in targets.iter_mut() {
            let Some(cfg_table) = cfg.as_table_mut() else {
                continue;
            };
            for key in DEP_SECTION_KEYS {
                if let Some(deps) = cfg_table.get_mut(key).and_then(toml::Value::as_table_mut) {
                    changed |= materialize_dep_table(
                        deps,
                        ws_deps,
                        sibling_root,
                        parent_ws_root,
                        raw_label,
                    )?;
                }
            }
        }
    }

    Ok(changed)
}

/// Discovers an enclosing symlink-free parent workspace if `sibling_manifest`
/// uses `*.workspace = true` inheritance, materializes inherited fields in place
/// (so transitive path deps are exposed to `discover_siblings`), and returns the
/// enclosing parent workspace root.
pub(crate) fn resolve_sibling_inheritance(
    sibling_root: &Path,
    sibling_manifest: &mut toml::Value,
    raw_label: &str,
) -> Result<Option<PathBuf>, ExecError> {
    if !manifest_uses_workspace_inheritance(sibling_manifest) {
        return Ok(None);
    }
    let (parent_ws_root, parent_ws_manifest) =
        find_enclosing_parent_workspace(sibling_root, sibling_manifest, raw_label)?;
    materialize_sibling_manifest(
        sibling_manifest,
        sibling_root,
        &parent_ws_root,
        &parent_ws_manifest,
        raw_label,
    )?;
    Ok(Some(parent_ws_root))
}

/// Re-reads `parent_ws_root/Cargo.toml` through confined no-follow checks and
/// materializes inherited fields in a scratch sibling manifest.
pub(crate) fn materialize_sibling_from_parent(
    sibling_manifest: &mut toml::Value,
    sibling_root: &Path,
    parent_ws_root: &Path,
    raw_label: &str,
) -> Result<bool, ExecError> {
    validate_parent_to_sibling_leg(parent_ws_root, sibling_root, raw_label)?;
    let parent_ws_manifest = read_parent_workspace_manifest(parent_ws_root, raw_label)?;
    materialize_sibling_manifest(
        sibling_manifest,
        sibling_root,
        parent_ws_root,
        &parent_ws_manifest,
        raw_label,
    )
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::{
        manifest_uses_workspace_inheritance, materialize_sibling_from_parent,
        materialize_sibling_manifest, resolve_sibling_inheritance,
    };
    use crate::ExecError;

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn detects_and_materializes_package_deps_target_deps_and_lints() {
        let dir = tempfile::tempdir().unwrap();
        let parent_ws = dir.path().join("repo");
        let sibling_root = parent_ws.join("crates/shared");

        let parent_toml = r#"
[workspace]
members = ["crates/shared", "crates/helper"]
resolver = "2"

[workspace.package]
version = "1.4.2"
edition = "2021"
license = "MIT"
authors = ["dev@example.com"]

[workspace.dependencies]
simple = "0.5.0"
helper = { path = "crates/helper", package = "real-helper", default-features = false, features = ["a", "b"] }
winhelper = { path = "crates/winhelper" }

[workspace.lints.rust]
unsafe_code = "forbid"
"#;

        let sibling_toml = r#"
[package]
name = "shared"
workspace = "../.."
version.workspace = true
edition.workspace = true
license = { workspace = true }

[dependencies]
simple = { workspace = true, features = ["serde"] }
helper = { workspace = true, default-features = true, features = ["b", "c"], optional = true }

[target.'cfg(unix)'.dev-dependencies]
winhelper = { workspace = true }

[lints]
workspace = true
"#;

        write_file(&parent_ws.join("Cargo.toml"), parent_toml);
        write_file(&sibling_root.join("Cargo.toml"), sibling_toml);
        write_file(&sibling_root.join("src/lib.rs"), "pub fn ok() {}\n");

        let mut doc: toml::Value = toml::from_str(sibling_toml).unwrap();
        assert!(manifest_uses_workspace_inheritance(&doc));

        let discovered_parent =
            resolve_sibling_inheritance(&sibling_root, &mut doc, "../crates/shared")
                .unwrap()
                .expect("parent workspace discovered");
        assert_eq!(discovered_parent, parent_ws);
        assert!(!manifest_uses_workspace_inheritance(&doc));

        let pkg = doc["package"].as_table().unwrap();
        assert!(!pkg.contains_key("workspace"));
        assert_eq!(pkg["version"].as_str(), Some("1.4.2"));
        assert_eq!(pkg["edition"].as_str(), Some("2021"));
        assert_eq!(pkg["license"].as_str(), Some("MIT"));

        let simple = doc["dependencies"]["simple"].as_table().unwrap();
        assert_eq!(simple["version"].as_str(), Some("0.5.0"));
        assert_eq!(
            simple["features"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["serde"]
        );

        let helper = doc["dependencies"]["helper"].as_table().unwrap();
        assert_eq!(helper["path"].as_str(), Some("../helper"));
        assert_eq!(helper["package"].as_str(), Some("real-helper"));
        assert_eq!(helper["default-features"].as_bool(), Some(true));
        assert_eq!(helper["optional"].as_bool(), Some(true));
        assert_eq!(
            helper["features"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["a", "b", "c"]
        );

        let target_dep = doc["target"]["cfg(unix)"]["dev-dependencies"]["winhelper"]
            .as_table()
            .unwrap();
        assert_eq!(target_dep["path"].as_str(), Some("../winhelper"));

        assert_eq!(doc["lints"]["rust"]["unsafe_code"].as_str(), Some("forbid"));

        // Re-materializing via materialize_sibling_from_parent from a fresh doc matches.
        let mut scratch_doc: toml::Value = toml::from_str(sibling_toml).unwrap();
        assert!(
            materialize_sibling_from_parent(
                &mut scratch_doc,
                &sibling_root,
                &parent_ws,
                "siblings/00-shared/Cargo.toml",
            )
            .unwrap()
        );
        assert_eq!(scratch_doc, doc);
    }

    #[test]
    fn returns_none_for_plain_sibling_and_fails_closed_on_missing_parent_or_keys() {
        let dir = tempfile::tempdir().unwrap();
        let plain_root = dir.path().join("plain");
        let plain_toml = "[package]\nname = \"plain\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
        write_file(&plain_root.join("Cargo.toml"), plain_toml);
        let mut plain_doc: toml::Value = toml::from_str(plain_toml).unwrap();
        assert!(!manifest_uses_workspace_inheritance(&plain_doc));
        assert!(
            resolve_sibling_inheritance(&plain_root, &mut plain_doc, "../plain")
                .unwrap()
                .is_none()
        );

        // Missing enclosing parent workspace fails closed.
        let orphan_root = dir.path().join("orphan");
        let orphan_toml =
            "[package]\nname = \"orphan\"\nversion.workspace = true\nedition = \"2021\"\n";
        write_file(&orphan_root.join("Cargo.toml"), orphan_toml);
        let mut orphan_doc: toml::Value = toml::from_str(orphan_toml).unwrap();
        assert!(matches!(
            resolve_sibling_inheritance(&orphan_root, &mut orphan_doc, "../orphan").unwrap_err(),
            ExecError::SiblingPathRejected { .. }
        ));

        // Missing inherited key in parent [workspace.package] / [workspace.dependencies] / [workspace.lints].
        let parent_ws: toml::Value = toml::from_str("[workspace]\nmembers = []\n").unwrap();
        for bad_toml in [
            "[package]\nname = \"a\"\nversion.workspace = true\n",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[lints]\nworkspace = true\n",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\nmissing = { workspace = true }\n",
        ] {
            let mut bad_doc: toml::Value = toml::from_str(bad_toml).unwrap();
            assert!(matches!(
                materialize_sibling_manifest(
                    &mut bad_doc,
                    &orphan_root,
                    dir.path(),
                    &parent_ws,
                    "../a",
                )
                .unwrap_err(),
                ExecError::SiblingPathRejected { .. }
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_parent_manifest_and_symlinked_leg_to_sibling() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let real_ws = dir.path().join("real_ws");
        let real_crates = real_ws.join("real_crates");
        let real_sib = real_crates.join("sib");
        write_file(
            &real_ws.join("Cargo.toml"),
            "[workspace]\nmembers = []\n[workspace.package]\nversion = \"0.2.0\"\n",
        );
        let sib_toml = "[package]\nname = \"sib\"\nversion.workspace = true\nedition = \"2021\"\n";
        write_file(&real_sib.join("Cargo.toml"), sib_toml);

        // Symlinked intermediate leg `link_crates -> real_crates`.
        symlink(&real_crates, real_ws.join("link_crates")).unwrap();
        let mut doc: toml::Value = toml::from_str(sib_toml).unwrap();
        let err = resolve_sibling_inheritance(&real_ws.join("link_crates/sib"), &mut doc, "../sib")
            .unwrap_err();
        assert!(matches!(err, ExecError::SiblingPathRejected { .. }));

        // Symlinked parent Cargo.toml.
        let sym_ws = dir.path().join("sym_ws");
        let sym_sib = sym_ws.join("crates/sib");
        write_file(&sym_sib.join("Cargo.toml"), sib_toml);
        symlink(real_ws.join("Cargo.toml"), sym_ws.join("Cargo.toml")).unwrap();
        let mut doc2: toml::Value = toml::from_str(sib_toml).unwrap();
        let err2 = resolve_sibling_inheritance(&sym_sib, &mut doc2, "../sib").unwrap_err();
        assert!(matches!(err2, ExecError::SiblingPathRejected { .. }));
    }
}
