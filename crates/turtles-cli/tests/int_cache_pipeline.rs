use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use assert_cmd::Command as AssertCommand;
use serde_json::Value as JsonValue;
use turtles_cli::run_from_args_with_cancel;
use turtles_exec::CancellationToken;
use turtles_model::{DEFAULT_MAX_DIAGNOSTIC_BYTES, ExitCode, FramedHasher};

fn turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_turtles"))
}

fn cargo_turtles_bin() -> AssertCommand {
    AssertCommand::new(env!("CARGO_BIN_EXE_cargo-turtles"))
}

fn snapshot_tree_blake3(root: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap()).collect();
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
            if child_rel == ".turtles/cache" {
                continue;
            }
            let meta = fs::symlink_metadata(&full).unwrap();
            if meta.file_type().is_dir() {
                stack.push((full, child_rel));
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&full).unwrap();
                let mut hasher = FramedHasher::new("turtles:test-tree-snapshot:v1");
                hasher.update_bytes(&bytes);
                map.insert(child_rel, hasher.finalize_hex());
            }
        }
    }
    map
}

fn parse_diagnostics_jsonl(path: &Path) -> Vec<JsonValue> {
    let raw = fs::read_to_string(path).expect("read diagnostics.jsonl");
    assert!(!raw.contains('\x1b'), "diagnostics.jsonl contained ESC");
    assert!(!raw.contains('\x07'), "diagnostics.jsonl contained BEL");
    serde_json::Deserializer::from_str(&raw)
        .into_iter::<JsonValue>()
        .map(|item| item.expect("valid JSON line in diagnostics.jsonl"))
        .collect()
}

fn sum_metric_by_attr(
    records: &[JsonValue],
    metric_name: &str,
    attr_key: Option<&str>,
    attr_val: Option<&str>,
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
                        let matched = match (attr_key, attr_val) {
                            (Some(k), Some(v)) => dp
                                .get("attributes")
                                .and_then(JsonValue::as_array)
                                .is_some_and(|attrs| {
                                    attrs.iter().any(|a| {
                                        a.get("key").and_then(JsonValue::as_str) == Some(k)
                                            && a.get("value")
                                                .and_then(|val| val.get("stringValue"))
                                                .and_then(JsonValue::as_str)
                                                == Some(v)
                                    })
                                }),
                            _ => true,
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

fn count_spans_named(records: &[JsonValue], span_name: &str) -> usize {
    let mut count = 0usize;
    for rec in records {
        let Some(rss) = rec.get("resourceSpans").and_then(JsonValue::as_array) else {
            continue;
        };
        for rs in rss {
            let Some(sss) = rs.get("scopeSpans").and_then(JsonValue::as_array) else {
                continue;
            };
            for ss in sss {
                let Some(spans) = ss.get("spans").and_then(JsonValue::as_array) else {
                    continue;
                };
                for span in spans {
                    if span.get("name").and_then(JsonValue::as_str) == Some(span_name) {
                        count += 1;
                    }
                }
            }
        }
    }
    count
}

fn find_shard_ndjson(cache_v1: &Path) -> PathBuf {
    let mut found: Vec<PathBuf> = fs::read_dir(cache_v1)
        .expect("read cache v1 dir")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ndjson"))
        .collect();
    found.sort();
    assert_eq!(
        found.len(),
        1,
        "expected exactly 1 shard file in {cache_v1:?}"
    );
    found.remove(0)
}

fn write_basic_pkg(root: &Path, name: &str, lib_rs: &str) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), lib_rs).unwrap();
}

#[test]
fn cold_to_warm_cache_achieves_100_percent_hits_across_turtles_and_cargo_turtles() {
    let target = tempfile::tempdir().unwrap();
    write_basic_pkg(
        target.path(),
        "cache_warm_e2e",
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn verifies_add() {
        assert_eq!(super::add(2, 3), 5);
    }
}
"#,
    );
    let before = snapshot_tree_blake3(target.path());

    // 1. Cold run populates `.turtles/cache/v1/<pkg>-<hash16>.ndjson` + `.lock`.
    let cold_out = turtles_bin()
        .current_dir(target.path())
        .args(["run", "--output-dir", "target/turtles/cold"])
        .output()
        .unwrap();
    assert_eq!(
        cold_out.status.code(),
        Some(0),
        "cold run failed: stderr={:?}",
        String::from_utf8_lossy(&cold_out.stderr)
    );
    assert!(cold_out.stdout.is_empty());
    assert_eq!(snapshot_tree_blake3(target.path()), before);

    let v1_dir = target.path().join(".turtles/cache/v1");
    let shard_path = find_shard_ndjson(&v1_dir);
    let lock_path = shard_path.with_extension("lock");
    assert!(lock_path.is_file(), "persistent .lock sidecar must exist");

    let cold_diag =
        parse_diagnostics_jsonl(&target.path().join("target/turtles/cold/diagnostics.jsonl"));
    let cold_misses = sum_metric_by_attr(
        &cold_diag,
        "turtles.cache.verdicts_total",
        Some("result"),
        Some("miss"),
    );
    let cold_hits = sum_metric_by_attr(
        &cold_diag,
        "turtles.cache.verdicts_total",
        Some("result"),
        Some("hit"),
    );
    assert!(
        cold_misses >= 2,
        "expected cold misses >= 2, got {cold_misses}"
    );
    assert_eq!(cold_hits, 0);
    assert!(count_spans_named(&cold_diag, "ipc.mutant_exec") >= 2);

    // 2. Warm re-run via `turtles` -> 100% cache hit, 0 misses, 0 mutant test invocations, <= 3.5s scoring.
    let warm_out = turtles_bin()
        .current_dir(target.path())
        .args(["run", "--output-dir", "target/turtles/warm_turtles"])
        .output()
        .unwrap();
    assert_eq!(
        warm_out.status.code(),
        Some(0),
        "warm run failed: stderr={:?}",
        String::from_utf8_lossy(&warm_out.stderr)
    );
    assert!(warm_out.stdout.is_empty());
    assert_eq!(snapshot_tree_blake3(target.path()), before);

    let warm_diag = parse_diagnostics_jsonl(
        &target
            .path()
            .join("target/turtles/warm_turtles/diagnostics.jsonl"),
    );
    assert_eq!(
        sum_metric_by_attr(
            &warm_diag,
            "turtles.cache.verdicts_total",
            Some("result"),
            Some("miss"),
        ),
        0,
        "warm run must record zero cache misses"
    );
    assert_eq!(
        sum_metric_by_attr(
            &warm_diag,
            "turtles.cache.verdicts_total",
            Some("result"),
            Some("hit"),
        ),
        cold_misses
    );
    assert_eq!(
        count_spans_named(&warm_diag, "ipc.mutant_exec"),
        0,
        "warm 100%-hit run must execute zero mutant test subprocesses"
    );

    let heartbeat = warm_diag
        .iter()
        .find(|r| r.get("message").and_then(JsonValue::as_str) == Some("turtles.exec.heartbeat"))
        .expect("completion heartbeat on 100%-hit warm run");
    assert_eq!(heartbeat["fields"]["cache_hits"], cold_misses);
    assert_eq!(heartbeat["fields"]["total_mutants"], cold_misses);
    assert_eq!(heartbeat["fields"]["active_workers"], 0);

    let completed = warm_diag
        .iter()
        .find(|r| {
            r.get("fields")
                .and_then(|f| f.get("stage"))
                .and_then(JsonValue::as_str)
                == Some("mutant_execution_completed")
        })
        .expect("mutant_execution_completed event");
    let warm_scoring_ms = completed["fields"]["duration_ms"].as_u64().unwrap();
    assert!(
        warm_scoring_ms <= 3_500,
        "warm mutant-scoring stage latency {warm_scoring_ms}ms exceeded 3500ms budget"
    );

    // 3. Warm re-run via `cargo-turtles turtles` achieves identical 100% hit rate.
    let cargo_warm = cargo_turtles_bin()
        .current_dir(target.path())
        .args([
            "turtles",
            "run",
            "--output-dir",
            "target/turtles/warm_cargo",
        ])
        .output()
        .unwrap();
    assert_eq!(
        cargo_warm.status.code(),
        Some(0),
        "cargo-turtles warm run failed: stderr={:?}",
        String::from_utf8_lossy(&cargo_warm.stderr)
    );
    assert!(cargo_warm.stdout.is_empty());
    assert_eq!(snapshot_tree_blake3(target.path()), before);

    let cargo_diag = parse_diagnostics_jsonl(
        &target
            .path()
            .join("target/turtles/warm_cargo/diagnostics.jsonl"),
    );
    assert_eq!(
        sum_metric_by_attr(
            &cargo_diag,
            "turtles.cache.verdicts_total",
            Some("result"),
            Some("miss"),
        ),
        0
    );
    assert_eq!(
        sum_metric_by_attr(
            &cargo_diag,
            "turtles.cache.verdicts_total",
            Some("result"),
            Some("hit"),
        ),
        cold_misses
    );
    assert_eq!(count_spans_named(&cargo_diag, "ipc.mutant_exec"), 0);
}

#[test]
fn conservative_invalidation_corrupt_fallback_and_symlink_confinement_work_end_to_end() {
    let parent = tempfile::tempdir().unwrap();
    let sib_dir = parent.path().join("sib_dep");
    let ws_dir = parent.path().join("app_ws");
    fs::create_dir_all(sib_dir.join("src")).unwrap();
    fs::write(
        sib_dir.join("Cargo.toml"),
        "[package]\nname = \"sib_dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(sib_dir.join("src/lib.rs"), "pub fn bias() -> i32 { 10 }\n").unwrap();

    fs::create_dir_all(ws_dir.join("src")).unwrap();
    fs::write(
        ws_dir.join("Cargo.toml"),
        "[package]\nname = \"app_ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nsib_dep = { path = \"../sib_dep\" }\n",
    )
    .unwrap();
    fs::write(
        ws_dir.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app_ws\"\nversion = \"0.1.0\"\ndependencies = [\n \"sib_dep\",\n]\n\n[[package]]\nname = \"sib_dep\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        ws_dir.join("src/lib.rs"),
        r#"pub fn calc(a: i32, b: i32) -> i32 {
    (a + b) + sib_dep::bias()
}

#[cfg(test)]
mod tests {
    #[test]
    fn checks_calc() {
        assert_eq!(super::calc(2, 3), 15);
    }
}
"#,
    )
    .unwrap();

    // Cold run to seed cache.
    let seed = turtles_bin()
        .current_dir(&ws_dir)
        .args(["run", "--output-dir", "target/turtles/seed"])
        .output()
        .unwrap();
    assert_eq!(seed.status.code(), Some(0));

    // 1. RUSTFLAGS change invalidates cache.
    let rf_out = turtles_bin()
        .current_dir(&ws_dir)
        .env("RUSTFLAGS", "-C debug-assertions=yes")
        .args(["run", "--output-dir", "target/turtles/rf"])
        .output()
        .unwrap();
    assert_eq!(rf_out.status.code(), Some(0));
    let rf_diag = parse_diagnostics_jsonl(&ws_dir.join("target/turtles/rf/diagnostics.jsonl"));
    assert!(
        sum_metric_by_attr(
            &rf_diag,
            "turtles.cache.verdicts_total",
            Some("result"),
            Some("miss")
        ) > 0,
        "changing RUSTFLAGS must invalidate cached verdicts"
    );

    // 2. Sibling path-dependency source edit invalidates cache.
    fs::write(
        sib_dir.join("src/lib.rs"),
        "pub fn bias() -> i32 { 10 + 0 }\n",
    )
    .unwrap();
    let sib_out = turtles_bin()
        .current_dir(&ws_dir)
        .args(["run", "--output-dir", "target/turtles/sib"])
        .output()
        .unwrap();
    assert_eq!(sib_out.status.code(), Some(0));
    let sib_diag = parse_diagnostics_jsonl(&ws_dir.join("target/turtles/sib/diagnostics.jsonl"));
    assert!(
        sum_metric_by_attr(
            &sib_diag,
            "turtles.cache.verdicts_total",
            Some("result"),
            Some("miss")
        ) > 0,
        "editing ../sibling dependency must invalidate cached verdicts"
    );

    // 3. Reaching test edit invalidates cache.
    let src_now = fs::read_to_string(ws_dir.join("src/lib.rs")).unwrap();
    fs::write(
        ws_dir.join("src/lib.rs"),
        src_now.replace(
            "assert_eq!(super::calc(2, 3), 15);",
            "assert_eq!(super::calc(2, 3), 15);\n        assert_eq!(super::calc(1, 1), 12);",
        ),
    )
    .unwrap();
    let test_edit_out = turtles_bin()
        .current_dir(&ws_dir)
        .args(["run", "--output-dir", "target/turtles/test_edit"])
        .output()
        .unwrap();
    assert_eq!(test_edit_out.status.code(), Some(0));
    let test_edit_diag =
        parse_diagnostics_jsonl(&ws_dir.join("target/turtles/test_edit/diagnostics.jsonl"));
    assert!(
        sum_metric_by_attr(
            &test_edit_diag,
            "turtles.cache.verdicts_total",
            Some("result"),
            Some("miss")
        ) > 0,
        "editing reaching test must invalidate cached verdicts"
    );

    // 4. Non-runtime Cargo.lock change invalidates cache.
    let lock_now = fs::read_to_string(ws_dir.join("Cargo.lock")).unwrap();
    fs::write(
        ws_dir.join("Cargo.lock"),
        format!("{lock_now}\n[metadata]\nmarker = \"changed\"\n"),
    )
    .unwrap();
    let lock_out = turtles_bin()
        .current_dir(&ws_dir)
        .args(["run", "--output-dir", "target/turtles/lock_edit"])
        .output()
        .unwrap();
    assert_eq!(lock_out.status.code(), Some(0));
    let lock_diag =
        parse_diagnostics_jsonl(&ws_dir.join("target/turtles/lock_edit/diagnostics.jsonl"));
    assert!(
        sum_metric_by_attr(
            &lock_diag,
            "turtles.cache.verdicts_total",
            Some("result"),
            Some("miss")
        ) > 0,
        "editing Cargo.lock must invalidate cached verdicts"
    );

    // 5. Corrupt shard degrades safely via CacheCorruptError into live execution with WARN telemetry (silent under -q).
    let shard_path = find_shard_ndjson(&ws_dir.join(".turtles/cache/v1"));
    let corrupt_payload = format!(
        "{{corrupt}}\n{}{}\n{{\"truncated\":",
        "[".repeat(140),
        "]".repeat(140)
    );
    fs::write(&shard_path, &corrupt_payload).unwrap();

    let corrupt_out = turtles_bin()
        .current_dir(&ws_dir)
        .args(["run", "--output-dir", "target/turtles/corrupt"])
        .output()
        .unwrap();
    assert_eq!(corrupt_out.status.code(), Some(0));
    assert!(corrupt_out.stdout.is_empty());
    let corrupt_stderr = String::from_utf8_lossy(&corrupt_out.stderr);
    assert!(
        corrupt_stderr.contains("WARN"),
        "expected WARN on default stderr during corrupt shard fallback, got: {corrupt_stderr:?}"
    );
    assert!(!corrupt_stderr.contains('\x1b'));
    let corrupt_diag =
        parse_diagnostics_jsonl(&ws_dir.join("target/turtles/corrupt/diagnostics.jsonl"));
    assert!(
        sum_metric_by_attr(
            &corrupt_diag,
            "cache.corrupt_line_discarded_total",
            None,
            None
        ) >= 3
    );
    assert!(
        sum_metric_by_attr(
            &corrupt_diag,
            "json.depth_limit.rejected_total",
            Some("artifact"),
            Some("cache_ndjson")
        ) >= 1
    );

    // Same corrupt shard under `-q` must keep stderr strictly empty while still exiting 0.
    fs::write(&shard_path, &corrupt_payload).unwrap();
    let quiet_out = turtles_bin()
        .current_dir(&ws_dir)
        .args(["-q", "run", "--output-dir", "target/turtles/corrupt_quiet"])
        .output()
        .unwrap();
    assert_eq!(quiet_out.status.code(), Some(0));
    assert!(quiet_out.stdout.is_empty());
    assert!(quiet_out.stderr.is_empty());

    // 6. Symlinked `--cache-dir` fails closed with exit 1 and records storage.confinement.rejected_total.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), ws_dir.join("linked_cache")).unwrap();

        let sym_out = turtles_bin()
            .current_dir(&ws_dir)
            .args([
                "-q",
                "run",
                "--cache-dir",
                "linked_cache",
                "--output-dir",
                "target/turtles/symlink_reject",
            ])
            .output()
            .unwrap();
        assert_eq!(sym_out.status.code(), Some(1));
        assert!(sym_out.stdout.is_empty());
        let sym_stderr = String::from_utf8_lossy(&sym_out.stderr);
        assert!(sym_stderr.len() <= DEFAULT_MAX_DIAGNOSTIC_BYTES);
        assert!(!sym_stderr.contains(outside.path().to_string_lossy().as_ref()));
        assert!(
            fs::read_dir(outside.path()).unwrap().next().is_none(),
            "outside symlink target must remain untouched"
        );
        let sym_diag = parse_diagnostics_jsonl(
            &ws_dir.join("target/turtles/symlink_reject/diagnostics.jsonl"),
        );
        assert_eq!(
            sum_metric_by_attr(
                &sym_diag,
                "storage.confinement.rejected_total",
                Some("artifact"),
                Some("cache_dir")
            ),
            1
        );
    }
}

fn wait_for_file(path: PathBuf, timeout: Duration) -> bool {
    let (tx, rx) = mpsc::channel::<bool>();
    let watcher = thread::spawn(move || {
        let (_tick_tx, tick_rx) = mpsc::channel::<()>();
        let deadline = Instant::now() + timeout;
        while !path.exists() {
            let now = Instant::now();
            if now >= deadline {
                let _ = tx.send(false);
                return;
            }
            let slice = Duration::from_millis(10).min(deadline.saturating_duration_since(now));
            let _ = tick_rx.recv_timeout(slice);
        }
        let _ = tx.send(true);
    });
    let ready = rx
        .recv_timeout(timeout + Duration::from_secs(2))
        .unwrap_or(false);
    let _ = watcher.join();
    ready
}

#[test]
fn timeout_and_cancelled_runs_are_never_cached() {
    // 1. Timeout mutant is NEVER cached across back-to-back runs.
    let timeout_ws = tempfile::tempdir().unwrap();
    write_basic_pkg(
        timeout_ws.path(),
        "cache_no_timeout",
        r#"pub fn countdown(mut n: i32) -> i32 {
    let mut steps = 0;
    while n > 0 {
        n = n - 1;
        steps = steps + 1;
    }
    steps
}

#[cfg(test)]
mod tests {
    #[test]
    fn loops_finely() {
        assert_eq!(super::countdown(3), 3);
    }
}
"#,
    );

    let r1 = turtles_bin()
        .current_dir(timeout_ws.path())
        .args([
            "-q",
            "run",
            "--min-timeout-ms",
            "400",
            "--output-dir",
            "target/turtles/timeout_r1",
        ])
        .output()
        .unwrap();
    assert_eq!(
        r1.status.code(),
        Some(3),
        "expected exit 3 (timeout), stderr={:?}",
        String::from_utf8_lossy(&r1.stderr)
    );

    let r2 = turtles_bin()
        .current_dir(timeout_ws.path())
        .args([
            "-q",
            "run",
            "--min-timeout-ms",
            "400",
            "--output-dir",
            "target/turtles/timeout_r2",
        ])
        .output()
        .unwrap();
    assert_eq!(r2.status.code(), Some(3));
    let r2_diag = parse_diagnostics_jsonl(
        &timeout_ws
            .path()
            .join("target/turtles/timeout_r2/diagnostics.jsonl"),
    );
    assert!(
        sum_metric_by_attr(
            &r2_diag,
            "turtles.cache.verdicts_total",
            Some("result"),
            Some("miss")
        ) >= 1,
        "timed-out mutant must miss on re-run and never be cached"
    );

    // 2. Cancelled run does not persist partial cancelled mutant results.
    let cancel_ws = tempfile::tempdir().unwrap();
    let marker_file = cancel_ws.path().join("target/started.marker");
    fs::create_dir_all(cancel_ws.path().join("target")).unwrap();
    let marker_lit = marker_file.to_string_lossy().replace('\\', "\\\\");
    write_basic_pkg(
        cancel_ws.path(),
        "cache_no_cancel",
        &format!(
            r#"pub fn add(a: i32, b: i32) -> i32 {{
    a + b
}}

#[cfg(test)]
mod tests {{
    #[test]
    fn slow_on_mutant() {{
        if std::env::var("TURTLES_MUTANT_ID").ok().as_deref() != Some("0") {{
            let _ = std::fs::write("{marker_lit}", b"1");
            loop {{
                std::thread::park_timeout(std::time::Duration::from_millis(50));
            }}
        }}
        assert_eq!(super::add(2, 3), 5);
    }}
}}
"#
        ),
    );

    let cancel = CancellationToken::new();
    let cancel_clone = cancel.clone();
    let marker_for_thread = marker_file.clone();
    let canceller = thread::spawn(move || {
        if wait_for_file(marker_for_thread, Duration::from_secs(60)) {
            cancel_clone.cancel();
        }
    });

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = run_from_args_with_cancel(
        [
            "turtles",
            "-q",
            "run",
            "--jobs",
            "1",
            "--output-dir",
            "target/turtles/cancel_run",
        ],
        cancel_ws.path(),
        &mut stdout,
        &mut stderr,
        &cancel,
    );
    canceller.join().unwrap();
    assert_eq!(exit, ExitCode::InternalOrUsageError);

    let cancel_v1 = cancel_ws.path().join(".turtles/cache/v1");
    let ndjson_files: Vec<PathBuf> = fs::read_dir(&cancel_v1)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ndjson"))
        .collect();
    for shard in ndjson_files {
        assert!(
            fs::read_to_string(&shard).unwrap().trim().is_empty(),
            "cancelled run must not persist verdict entries"
        );
    }
}
