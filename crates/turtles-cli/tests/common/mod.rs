#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command as AssertCommand;
use serde_json::Value as JsonValue;
use turtles_model::{DEFAULT_MAX_DIAGNOSTIC_BYTES, FramedHasher, MAX_BASELINE_STDERR_BYTES};

pub fn turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_turtles"))
}

pub fn cargo_turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_cargo-turtles"))
}

pub fn turtles_bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_turtles"))
}

pub fn cargo_turtles_bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cargo-turtles"))
}

pub fn workspace_root() -> PathBuf {
    let manifest_dir = env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    manifest_dir
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

pub fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write fixture file");
}

pub fn slo_scale() -> f64 {
    if cfg!(debug_assertions) { 10.0 } else { 1.0 }
}

pub fn load_v2_validator() -> jsonschema::Validator {
    let schema_path =
        workspace_root().join("tests/schemas/mutation-testing-report-schema-v2.0.json");
    let raw = fs::read_to_string(&schema_path).expect("read vendored Stryker v2.0 schema");
    let schema_json: JsonValue = serde_json::from_str(&raw).expect("parse vendored v2.0 schema");
    jsonschema::validator_for(&schema_json).expect("compile vendored v2.0 schema offline")
}

pub fn build_git_stripped_path(clean_bin: &Path) -> OsString {
    fs::create_dir_all(clean_bin).expect("create clean_bin dir");
    let git_names: BTreeSet<&str> = if cfg!(windows) {
        ["git.exe", "git.cmd", "git.bat"].into_iter().collect()
    } else {
        ["git"].into_iter().collect()
    };

    let mut path_entries = Vec::new();
    if let Some(existing_path) = env::var_os("PATH") {
        for dir in env::split_paths(&existing_path) {
            let has_git = git_names.iter().any(|name| dir.join(name).exists());
            if !has_git {
                path_entries.push(dir);
            } else if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    let lower = fname.to_string_lossy().to_ascii_lowercase();
                    if git_names.contains(lower.as_str()) {
                        continue;
                    }
                    let src = entry.path();
                    if src.is_file() {
                        let dst = clean_bin.join(&fname);
                        if !dst.exists() {
                            #[cfg(unix)]
                            let _ = std::os::unix::fs::symlink(&src, &dst);
                            #[cfg(windows)]
                            let _ = fs::copy(&src, &dst);
                        }
                    }
                }
            }
        }
    }
    path_entries.push(clean_bin.to_path_buf());
    env::join_paths(&path_entries).expect("join git-stripped PATH")
}

pub fn snapshot_tree_blake3(root: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .expect("read_dir")
            .map(|e| e.expect("entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "target" {
                continue;
            }
            let full = dir.join(&name);
            let child_rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            if child_rel == ".turtles/cache" || child_rel.starts_with(".turtles/cache-") {
                continue;
            }
            let meta = fs::symlink_metadata(&full).expect("symlink_metadata");
            if meta.file_type().is_dir() {
                stack.push((full, child_rel));
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&full).expect("read file");
                let mut hasher = FramedHasher::new("turtles:test-tree-snapshot:v1");
                hasher.update_bytes(&bytes);
                map.insert(child_rel, hasher.finalize_hex());
            }
        }
    }
    map
}

pub fn hash_tree_blake3_excluding_outputs(root: &Path) -> BTreeMap<String, String> {
    let mut hashes = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .expect("read_dir")
            .map(|e| e.expect("entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if matches!(name.as_str(), "target" | ".turtles" | "out" | "exports") {
                continue;
            }
            let full = dir.join(&name);
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let meta = fs::symlink_metadata(&full).expect("symlink_metadata");
            if meta.file_type().is_dir() {
                stack.push((full, child_rel));
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&full).expect("read file");
                let mut hasher = FramedHasher::new("turtles.e2e.hash.v1");
                hasher.update_bytes(&bytes);
                hashes.insert(child_rel, hasher.finalize_hex());
            }
        }
    }
    hashes
}

pub fn assert_clean_single_line_stderr(stderr_bytes: &[u8]) {
    let stderr = std::str::from_utf8(stderr_bytes).expect("stderr must be UTF-8");
    let trimmed = stderr.trim_end_matches(['\r', '\n']);
    assert!(!trimmed.is_empty(), "expected non-empty stderr");
    assert_eq!(
        trimmed.lines().count(),
        1,
        "stderr must be a single sanitized line, got: {trimmed:?}"
    );
    assert!(
        stderr.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES,
        "stderr length {} exceeded {} bytes: {stderr:?}",
        stderr.len(),
        DEFAULT_MAX_DIAGNOSTIC_BYTES
    );
    assert!(
        !trimmed
            .bytes()
            .any(|b| b == 0x1b || b == 0x07 || b < 0x20 || b == 0x7f),
        "stderr contained control/escape bytes: {trimmed:?}"
    );
}

pub fn assert_clean_bounded_baseline_stderr(stderr_bytes: &[u8]) {
    let stderr = std::str::from_utf8(stderr_bytes).expect("baseline stderr must be UTF-8");
    let trimmed = stderr.trim_end_matches(['\r', '\n']);
    assert!(!trimmed.is_empty(), "expected non-empty baseline stderr");
    assert!(
        trimmed.len() <= MAX_BASELINE_STDERR_BYTES,
        "baseline stderr length {} exceeded {} bytes: {trimmed:?}",
        trimmed.len(),
        MAX_BASELINE_STDERR_BYTES
    );
    assert!(
        !trimmed.bytes().any(|b| b == 0x1b
            || b == 0x07
            || b == 0x0d
            || (b < 0x20 && b != b'\n')
            || b == 0x7f),
        "baseline stderr contained control/escape bytes: {trimmed:?}"
    );
    assert!(
        !trimmed.contains("stack backtrace:"),
        "baseline stderr must not leak backtraces: {trimmed:?}"
    );
}

pub fn assert_clean_clap_stderr(stderr_bytes: &[u8]) {
    let stderr = std::str::from_utf8(stderr_bytes).expect("stderr must be valid UTF-8");
    let trimmed = stderr.trim_end_matches(['\n', '\r']);
    assert!(!trimmed.is_empty(), "expected non-empty clap stderr");
    assert!(
        trimmed.starts_with("turtles: error: "),
        "clap stderr must start with a single turtles: error: prefix, got: {trimmed:?}"
    );
    assert!(
        !trimmed.contains("turtles: error: error:") && !trimmed.contains("error: error:"),
        "clap stderr must never duplicate error prefixes, got: {trimmed:?}"
    );
    assert!(
        trimmed.contains("Usage:") || trimmed.contains("For more information, try '--help'."),
        "clap stderr must preserve structured usage guidance, got: {trimmed:?}"
    );
    assert!(
        !trimmed
            .bytes()
            .any(|b| b == 0x1b || b == 0x07 || b == 0x7f || (b < 0x20 && b != b'\n' && b != b'\r')),
        "clap stderr contained raw control or escape bytes: {trimmed:?}"
    );
    assert!(
        !trimmed.chars().any(|c| {
            let code = u32::from(c);
            (0x80..=0x9f).contains(&code)
                || (0x202a..=0x202e).contains(&code)
                || (0x2066..=0x2069).contains(&code)
        }),
        "clap stderr contained C1 or Bidi control characters: {trimmed:?}"
    );
    assert!(
        !trimmed.contains("stack backtrace:")
            && !trimmed.contains("std::panicking")
            && !trimmed.contains("RUST_BACKTRACE"),
        "clap stderr leaked backtrace information: {trimmed:?}"
    );
}

pub fn parse_diagnostics_jsonl(path: &Path) -> Vec<JsonValue> {
    let raw = fs::read_to_string(path).expect("read diagnostics.jsonl");
    assert!(!raw.contains('\x1b'), "diagnostics.jsonl contained ESC");
    assert!(!raw.contains('\x07'), "diagnostics.jsonl contained BEL");
    serde_json::Deserializer::from_str(&raw)
        .into_iter::<JsonValue>()
        .map(|item| item.expect("valid JSON line in diagnostics.jsonl"))
        .collect()
}

pub fn parse_diagnostics_stream(path: &Path) -> Vec<JsonValue> {
    let raw = fs::read_to_string(path).expect("read diagnostics.jsonl");
    assert!(
        !raw.trim().is_empty(),
        "diagnostics.jsonl must not be empty"
    );
    serde_json::Deserializer::from_str(&raw)
        .into_iter::<JsonValue>()
        .map(|item| item.expect("every line in diagnostics.jsonl must be valid JSON"))
        .collect()
}

pub fn dp_has_str_attr(dp: &JsonValue, key: &str, expected: &str) -> bool {
    dp.get("attributes")
        .and_then(JsonValue::as_array)
        .is_some_and(|attrs| {
            attrs.iter().any(|a| {
                a.get("key").and_then(JsonValue::as_str) == Some(key)
                    && a.get("value")
                        .and_then(|v| v.get("stringValue"))
                        .and_then(JsonValue::as_str)
                        == Some(expected)
            })
        })
}

pub fn sum_metric_counter(
    records: &[JsonValue],
    metric_name: &str,
    attr: Option<(&str, &str)>,
) -> u64 {
    let mut total = 0u64;
    for rec in records {
        let Some(rms) = rec.get("resourceMetrics").and_then(JsonValue::as_array) else {
            continue;
        };
        for rm in rms {
            let Some(sms) = rm.get("scopeMetrics").and_then(JsonValue::as_array) else {
                continue;
            };
            for sm in sms {
                let Some(metrics) = sm.get("metrics").and_then(JsonValue::as_array) else {
                    continue;
                };
                for metric in metrics {
                    if metric.get("name").and_then(JsonValue::as_str) != Some(metric_name) {
                        continue;
                    }
                    let Some(dps) = metric
                        .get("sum")
                        .and_then(|s| s.get("dataPoints"))
                        .and_then(JsonValue::as_array)
                    else {
                        continue;
                    };
                    for dp in dps {
                        let matched = match attr {
                            Some((k, v)) => dp_has_str_attr(dp, k, v),
                            None => true,
                        };
                        if matched {
                            let val = dp
                                .get("asInt")
                                .and_then(|v| {
                                    v.as_u64()
                                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                                })
                                .unwrap_or(0);
                            total += val;
                        }
                    }
                }
            }
        }
    }
    total
}

pub fn histogram_sample_count(
    records: &[JsonValue],
    metric_name: &str,
    attr: Option<(&str, &str)>,
) -> u64 {
    let mut total = 0u64;
    for rec in records {
        let Some(rms) = rec.get("resourceMetrics").and_then(JsonValue::as_array) else {
            continue;
        };
        for rm in rms {
            let Some(sms) = rm.get("scopeMetrics").and_then(JsonValue::as_array) else {
                continue;
            };
            for sm in sms {
                let Some(metrics) = sm.get("metrics").and_then(JsonValue::as_array) else {
                    continue;
                };
                for metric in metrics {
                    if metric.get("name").and_then(JsonValue::as_str) != Some(metric_name) {
                        continue;
                    }
                    let Some(dps) = metric
                        .get("histogram")
                        .and_then(|h| h.get("dataPoints"))
                        .and_then(JsonValue::as_array)
                    else {
                        continue;
                    };
                    for dp in dps {
                        let matched = match attr {
                            Some((k, v)) => dp_has_str_attr(dp, k, v),
                            None => true,
                        };
                        if matched {
                            let count = dp
                                .get("count")
                                .and_then(|v| {
                                    v.as_u64()
                                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                                })
                                .unwrap_or(0);
                            total += count;
                        }
                    }
                }
            }
        }
    }
    total
}

pub fn metric_gauge_values(records: &[JsonValue], metric_name: &str) -> Vec<f64> {
    let mut out = Vec::new();
    for rec in records {
        let Some(rms) = rec.get("resourceMetrics").and_then(JsonValue::as_array) else {
            continue;
        };
        for rm in rms {
            let Some(sms) = rm.get("scopeMetrics").and_then(JsonValue::as_array) else {
                continue;
            };
            for sm in sms {
                let Some(metrics) = sm.get("metrics").and_then(JsonValue::as_array) else {
                    continue;
                };
                for metric in metrics {
                    if metric.get("name").and_then(JsonValue::as_str) != Some(metric_name) {
                        continue;
                    }
                    let Some(dps) = metric
                        .get("gauge")
                        .and_then(|g| g.get("dataPoints"))
                        .and_then(JsonValue::as_array)
                    else {
                        continue;
                    };
                    for dp in dps {
                        if let Some(v) = dp.get("asDouble").and_then(JsonValue::as_f64) {
                            out.push(v);
                        } else if let Some(v) = dp.get("asInt").and_then(|v| {
                            v.as_i64()
                                .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
                        }) {
                            out.push(v as f64);
                        }
                    }
                }
            }
        }
    }
    out
}

#[cfg(unix)]
pub fn try_create_escape_symlink(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).unwrap();
    true
}

#[cfg(windows)]
pub fn try_create_escape_symlink(target: &Path, link: &Path) -> bool {
    match std::os::windows::fs::symlink_file(target, link) {
        Ok(()) => true,
        Err(err) if err.raw_os_error() == Some(1314) => false,
        Err(err) => panic!("failed to create Windows symlink: {err}"),
    }
}

#[cfg(not(any(unix, windows)))]
pub fn try_create_escape_symlink(_target: &Path, _link: &Path) -> bool {
    false
}
