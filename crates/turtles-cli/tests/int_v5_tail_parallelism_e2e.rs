//! End-to-end verification of `matrix#v5-12` (fastest-first routing and intra-mutant
//! tail-straggler parallelism) across real compiled multi-binary workspaces and dual CLI
//! entry points (`turtles` and `cargo turtles`).

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::time::{Duration, Instant};

use common::{
    cargo_turtles_bin, hash_tree_blake3_excluding_outputs, metric_gauge_values, turtles_bin,
    write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{OutcomeRecord, RunReport, Verdict};

fn read_report(dir: &Path) -> RunReport {
    let raw = fs::read_to_string(dir.join("report.json")).expect("read report.json");
    serde_json::from_str(&raw).expect("parse RunReport")
}

fn read_outcomes(dir: &Path) -> Vec<OutcomeRecord> {
    let raw = fs::read_to_string(dir.join("outcomes.jsonl")).expect("read outcomes.jsonl");
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parse OutcomeRecord"))
        .collect()
}

/// Strictly parses every non-empty line independently as one JSON object so any
/// concurrent write interleaving fails immediately.
fn parse_strict_single_line_diagnostics(path: &Path) -> Vec<JsonValue> {
    let raw = fs::read_to_string(path).expect("read diagnostics.jsonl");
    assert!(
        !raw.trim().is_empty(),
        "diagnostics.jsonl must not be empty"
    );
    assert!(
        !raw.contains('\x1b'),
        "diagnostics.jsonl must not contain ESC"
    );
    assert!(
        !raw.contains('\x07'),
        "diagnostics.jsonl must not contain BEL"
    );
    let mut records = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        assert!(
            !line.trim().is_empty(),
            "diagnostics.jsonl line {} must not be blank",
            idx + 1
        );
        let parsed: JsonValue = serde_json::from_str(line).unwrap_or_else(|err| {
            panic!(
                "diagnostics.jsonl line {} is not valid single-line JSON (possible interleaving): {err}: {line}",
                idx + 1
            )
        });
        records.push(parsed);
    }
    records
}

fn collect_otlp_spans(records: &[JsonValue]) -> Vec<&JsonValue> {
    let mut out = Vec::new();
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
                out.extend(spans.iter());
            }
        }
    }
    out
}

fn span_int_attr(span: &JsonValue, key: &str) -> Option<u64> {
    span.get("attributes")
        .and_then(JsonValue::as_array)?
        .iter()
        .find(|attr| attr.get("key").and_then(JsonValue::as_str) == Some(key))
        .and_then(|attr| attr.get("value"))
        .and_then(|val| val.get("intValue").or_else(|| val.get("stringValue")))
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
}

fn json_u64(val: Option<&JsonValue>) -> Option<u64> {
    val.and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
    })
}

#[test]
fn v5_12_tail_straggler_parallelism_speedup_and_telemetry() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = tmp.path();

    write_file(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "tail_e2e_speedup"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &ws.join("src/lib.rs"),
        r#"pub fn check_tag(x: i32) -> bool {
    x == 1
}
"#,
    );
    // Four independent integration-test binaries each sleeping 500ms (> MAX_BATCH_BASELINE_MS = 250ms)
    // so every binary naturally enters Tier 2 on real baseline timings. Each calls check_tag(1)
    // so the mutant diverges (infected -> never weak-mutation short-circuited) yet survives.
    for suffix in ["a", "b", "c", "d"] {
        write_file(
            &ws.join(format!("tests/slow_{suffix}.rs")),
            &format!(
                r#"#[test]
fn slow_straggler_{suffix}() {{
    let _res = tail_e2e_speedup::check_tag(1);
    std::thread::sleep(std::time::Duration::from_millis(500));
}}
"#
            ),
        );
    }

    let before_hashes = hash_tree_blake3_excluding_outputs(ws);

    // 1. Serial run (-j 1) baseline measurement of mutant execution phase.
    let serial_out = turtles_bin()
        .current_dir(ws)
        .args([
            "run",
            "-j",
            "1",
            "--cache-dir",
            "target/turtles/cache-serial",
            "--operators",
            "comparison",
            "--output-dir",
            "target/turtles/serial",
        ])
        .output()
        .expect("run turtles -j 1");
    assert_eq!(
        serial_out.status.code(),
        Some(2),
        "expected exit 2 (MissedMutant) on serial run, stderr={}",
        String::from_utf8_lossy(&serial_out.stderr)
    );
    assert!(
        serial_out.stdout.is_empty(),
        "default run without --format must keep stdout empty"
    );

    let serial_dir = ws.join("target/turtles/serial");
    let serial_report = read_report(&serial_dir);
    let serial_outcomes = read_outcomes(&serial_dir);
    assert_eq!(serial_report.verdicts.missed, 1);
    assert_eq!(serial_outcomes.len(), 1);
    assert_eq!(serial_outcomes[0].verdict, Verdict::Missed);

    let serial_records =
        parse_strict_single_line_diagnostics(&serial_dir.join("diagnostics.jsonl"));
    let serial_completed = serial_records
        .iter()
        .find(|r| {
            r.get("fields")
                .and_then(|f| f.get("stage"))
                .and_then(JsonValue::as_str)
                == Some("mutant_execution_completed")
        })
        .expect("serial mutant_execution_completed event");
    let serial_exec_ms =
        json_u64(serial_completed["fields"].get("duration_ms")).expect("serial duration_ms field");
    assert!(
        serial_exec_ms >= 1_800,
        "expected serial 4x500ms mutant execution >= 1800ms, got {serial_exec_ms}ms"
    );
    assert!(
        serial_completed["fields"]
            .get("tail_parallel_slots")
            .is_none(),
        "serial -j 1 run must not emit tail_parallel_slots > 1"
    );

    // 2. Parallel run (-j 4 -v) verifying speedup, trace propagation, gauges, and non-interleaved JSONL.
    let par_out = turtles_bin()
        .current_dir(ws)
        .args([
            "-v",
            "run",
            "-j",
            "4",
            "--cache-dir",
            "target/turtles/cache-parallel",
            "--operators",
            "comparison",
            "--output-dir",
            "target/turtles/parallel",
        ])
        .output()
        .expect("run turtles -j 4 -v");
    assert_eq!(
        par_out.status.code(),
        Some(2),
        "expected exit 2 (MissedMutant) on parallel run, stderr={}",
        String::from_utf8_lossy(&par_out.stderr)
    );
    assert!(
        par_out.stdout.is_empty(),
        "default run without --format must keep stdout empty"
    );

    let par_dir = ws.join("target/turtles/parallel");
    let par_report = read_report(&par_dir);
    let par_outcomes = read_outcomes(&par_dir);
    assert_eq!(par_report.verdicts.missed, 1);
    assert_eq!(par_outcomes.len(), 1);
    assert_eq!(par_outcomes[0].verdict, Verdict::Missed);
    assert_eq!(par_outcomes[0].fingerprint, serial_outcomes[0].fingerprint);

    let par_records = parse_strict_single_line_diagnostics(&par_dir.join("diagnostics.jsonl"));
    let par_completed = par_records
        .iter()
        .find(|r| {
            r.get("fields")
                .and_then(|f| f.get("stage"))
                .and_then(JsonValue::as_str)
                == Some("mutant_execution_completed")
        })
        .expect("parallel mutant_execution_completed event");
    let par_exec_ms =
        json_u64(par_completed["fields"].get("duration_ms")).expect("parallel duration_ms field");
    let completed_slots = json_u64(par_completed["fields"].get("tail_parallel_slots"))
        .expect("mutant_execution_completed must emit tail_parallel_slots >= 2");
    assert!(
        completed_slots >= 2,
        "expected tail_parallel_slots >= 2 on mutant_execution_completed, got {completed_slots}"
    );
    assert!(
        par_exec_ms < serial_exec_ms * 3 / 4,
        "expected parallel -j 4 mutant execution ({par_exec_ms}ms) < 3/4 of serial -j 1 ({serial_exec_ms}ms)"
    );

    // Verify OTLP parent trace-context propagation: exec.mutant_dispatch -> exec.worker_dispatch -> ipc.mutant_exec.
    let spans = collect_otlp_spans(&par_records);
    let dispatch_span = spans
        .iter()
        .copied()
        .find(|s| s.get("name").and_then(JsonValue::as_str) == Some("exec.mutant_dispatch"))
        .expect("exec.mutant_dispatch span under -v");
    let dispatch_trace_id = dispatch_span["traceId"].as_str().expect("dispatch traceId");
    let dispatch_span_id = dispatch_span["spanId"].as_str().expect("dispatch spanId");

    let worker_spans: Vec<&JsonValue> = spans
        .iter()
        .copied()
        .filter(|s| s.get("name").and_then(JsonValue::as_str) == Some("exec.worker_dispatch"))
        .collect();
    assert_eq!(
        worker_spans.len(),
        4,
        "expected 4 exec.worker_dispatch spans for 4 slow test binaries"
    );

    let mut worker_span_ids = BTreeSet::new();
    let mut max_worker_tail_slots = 0u64;
    for ws_span in &worker_spans {
        assert_eq!(
            ws_span.get("traceId").and_then(JsonValue::as_str),
            Some(dispatch_trace_id),
            "exec.worker_dispatch must share traceId with exec.mutant_dispatch"
        );
        assert_eq!(
            ws_span.get("parentSpanId").and_then(JsonValue::as_str),
            Some(dispatch_span_id),
            "exec.worker_dispatch must have exec.mutant_dispatch as parent"
        );
        let sid = ws_span["spanId"].as_str().expect("worker spanId");
        worker_span_ids.insert(sid);
        let start_ns = json_u64(ws_span.get("startTimeUnixNano")).unwrap_or(0);
        let end_ns = json_u64(ws_span.get("endTimeUnixNano")).unwrap_or(0);
        assert!(
            start_ns > 0 && end_ns >= start_ns,
            "exec.worker_dispatch span must close cleanly (zero dangling spans)"
        );
        if let Some(slots) = span_int_attr(ws_span, "tail_parallel_slots") {
            max_worker_tail_slots = max_worker_tail_slots.max(slots);
        }
    }
    assert!(
        max_worker_tail_slots >= 2,
        "expected exec.worker_dispatch tail_parallel_slots >= 2, got {max_worker_tail_slots}"
    );

    let ipc_spans: Vec<&JsonValue> = spans
        .iter()
        .copied()
        .filter(|s| s.get("name").and_then(JsonValue::as_str) == Some("ipc.mutant_exec"))
        .collect();
    assert_eq!(
        ipc_spans.len(),
        4,
        "expected 4 ipc.mutant_exec spans for 4 slow test binaries"
    );
    for ipc_span in &ipc_spans {
        assert_eq!(
            ipc_span.get("traceId").and_then(JsonValue::as_str),
            Some(dispatch_trace_id),
            "ipc.mutant_exec must share traceId with exec.mutant_dispatch"
        );
        let parent_id = ipc_span
            .get("parentSpanId")
            .and_then(JsonValue::as_str)
            .expect("ipc.mutant_exec parentSpanId");
        assert!(
            worker_span_ids.contains(parent_id),
            "ipc.mutant_exec parentSpanId {parent_id} must link to an exec.worker_dispatch span"
        );
        let start_ns = json_u64(ipc_span.get("startTimeUnixNano")).unwrap_or(0);
        let end_ns = json_u64(ipc_span.get("endTimeUnixNano")).unwrap_or(0);
        assert!(
            start_ns > 0 && end_ns >= start_ns,
            "ipc.mutant_exec span must close cleanly (zero dangling spans)"
        );
    }

    // Active-worker gauge and completion heartbeat both reset to 0.
    let active_gauge_vals = metric_gauge_values(&par_records, "turtles.exec.active_workers");
    assert_eq!(
        active_gauge_vals.last().copied(),
        Some(0.0),
        "turtles.exec.active_workers gauge must reset to 0 on exit: {active_gauge_vals:?}"
    );
    let completion_hb = par_records
        .iter()
        .rev()
        .find(|r| r.get("message").and_then(JsonValue::as_str) == Some("turtles.exec.heartbeat"))
        .expect("completion turtles.exec.heartbeat log");
    assert_eq!(
        json_u64(completion_hb["fields"].get("active_workers")),
        Some(0),
        "completion heartbeat must report active_workers == 0"
    );

    // Target workspace immutability preserved.
    let after_hashes = hash_tree_blake3_excluding_outputs(ws);
    assert_eq!(before_hashes, after_hashes);
}

#[test]
fn v5_12_fastest_first_fail_fast_sibling_reap_and_cancel_races() {
    // Part A (`turtles` binary): fastest-first attribution and Batch-0 fast-probe gating
    // short-circuiting slower tail tests without launching them.
    let fast_tmp = tempfile::tempdir().expect("tempdir fast");
    let fast_ws = fast_tmp.path();
    let marker_tmp = tempfile::tempdir().expect("tempdir markers");
    let slow_marker = marker_tmp.path().join("slow_tail_should_not_run.marker");
    let slow_marker_lit = slow_marker.to_string_lossy().replace('\\', "/");

    write_file(
        &fast_ws.join("Cargo.toml"),
        r#"[package]
name = "fast_probe_e2e"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &fast_ws.join("src/lib.rs"),
        r#"pub fn check_tag(x: i32) -> bool {
    x == 1
}

#[cfg(test)]
mod tests {
    #[test]
    fn z_fast_killer() {
        assert!(super::check_tag(1));
    }
}
"#,
    );
    write_file(
        &fast_ws.join("tests/a_slow_tail.rs"),
        &format!(
            r#"#[test]
fn a_slow_tail_test() {{
    std::thread::sleep(std::time::Duration::from_millis(400));
    if std::env::var("TURTLES_MUTANT_ID").as_deref() != Ok("0") {{
        std::fs::write({slow_marker_lit:?}, "ran").expect("write slow marker");
    }}
    assert!(fast_probe_e2e::check_tag(1));
}}
"#
        ),
    );

    let fast_out = turtles_bin()
        .current_dir(fast_ws)
        .args([
            "run",
            "-j",
            "4",
            "--cache-dir",
            "target/turtles/cache-fast",
            "--operators",
            "comparison",
            "--output-dir",
            "target/turtles/fast",
        ])
        .output()
        .expect("run turtles fast-probe test");
    assert_eq!(
        fast_out.status.code(),
        Some(0),
        "fast probe must catch mutant (exit 0), stderr={}",
        String::from_utf8_lossy(&fast_out.stderr)
    );
    assert!(fast_out.stdout.is_empty());

    let fast_outcomes = read_outcomes(&fast_ws.join("target/turtles/fast"));
    assert_eq!(fast_outcomes.len(), 1);
    assert_eq!(fast_outcomes[0].verdict, Verdict::Caught);
    assert!(
        fast_outcomes[0]
            .killing_test
            .as_ref()
            .is_some_and(|k| k.as_str().ends_with("z_fast_killer")),
        "fastest-first routing must attribute kill to z_fast_killer, got {:?}",
        fast_outcomes[0].killing_test
    );
    assert!(
        !slow_marker.exists(),
        "Batch-0 fast-probe gating must not spawn slow tail binary when fast killer catches"
    );

    // Part B (`cargo turtles` binary): tail-parallel sibling process-group / JobObject
    // grandchild reaping on fail-fast kill verified via File::try_lock().
    let reap_tmp = tempfile::tempdir().expect("tempdir reap");
    let reap_ws = reap_tmp.path();
    let lock_path = marker_tmp.path().join("e2e_sibling_gc.lock");
    let ready_path = marker_tmp.path().join("e2e_sibling_gc.ready");
    let lock_lit = lock_path.to_string_lossy().replace('\\', "/");
    let ready_lit = ready_path.to_string_lossy().replace('\\', "/");

    write_file(
        &reap_ws.join("Cargo.toml"),
        r#"[package]
name = "tail_reap_e2e"
version = "0.1.0"
edition = "2024"
publish = false
"#,
    );
    write_file(
        &reap_ws.join("src/lib.rs"),
        r#"pub fn check_tag(x: i32) -> bool {
    x == 1
}
"#,
    );
    // Both integration test binaries sleep 350ms in baseline so both enter Tier 2 concurrently
    // at t = 0 under -j 4. Under mutant execution, `blocker_sibling` spawns a locking grandchild
    // and blocks forever, while `killer_sibling` waits for the grandchild lock marker and panics.
    write_file(
        &reap_ws.join("tests/blocker_sibling.rs"),
        &format!(
            r#"use std::fs::{{self, OpenOptions}};
use std::process::{{Command, Stdio}};
use std::sync::mpsc;

#[test]
fn slow_blocker_with_grandchild() {{
    if std::env::var_os("TURTLES_E2E_TAIL_GC_HOLD").is_some() {{
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open({lock_lit:?})
            .expect("open lock file");
        file.lock().expect("lock grandchild file");
        fs::write({ready_lit:?}, "ready").expect("write ready marker");
        let (_tx, rx) = mpsc::channel::<()>();
        let _ = rx.recv();
        drop(file);
        return;
    }}

    if tail_reap_e2e::check_tag(1) {{
        std::thread::sleep(std::time::Duration::from_millis(350));
    }} else {{
        let exe = std::env::current_exe().expect("current exe");
        let _gc = Command::new(exe)
            .args(["--exact", "slow_blocker_with_grandchild", "--nocapture"])
            .env("TURTLES_E2E_TAIL_GC_HOLD", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn grandchild");
        let (_tx, rx) = mpsc::channel::<()>();
        let _ = rx.recv();
    }}
}}
"#
        ),
    );
    write_file(
        &reap_ws.join("tests/killer_sibling.rs"),
        &format!(
            r#"use std::path::Path;
use std::time::{{Duration, Instant}};

#[test]
fn slow_killer_after_grandchild_ready() {{
    if tail_reap_e2e::check_tag(1) {{
        std::thread::sleep(std::time::Duration::from_millis(350));
    }} else {{
        let deadline = Instant::now() + Duration::from_secs(10);
        while !Path::new({ready_lit:?}).exists() && Instant::now() < deadline {{
            std::thread::sleep(Duration::from_millis(10));
        }}
        assert!(
            Path::new({ready_lit:?}).exists(),
            "grandchild lock ready marker must appear before killer panics"
        );
        panic!("caught mutant while sibling grandchild holds exclusive lock");
    }}
}}
"#
        ),
    );

    let before_reap = hash_tree_blake3_excluding_outputs(reap_ws);
    let reap_out = cargo_turtles_bin()
        .current_dir(reap_ws)
        .args([
            "turtles",
            "-v",
            "run",
            "-j",
            "4",
            "--cache-dir",
            "target/turtles/cache-reap",
            "--operators",
            "comparison",
            "--output-dir",
            "target/turtles/reap",
        ])
        .output()
        .expect("run cargo turtles reap test");
    assert_eq!(
        reap_out.status.code(),
        Some(0),
        "cargo turtles must catch mutant and reap sibling grandchild (exit 0), stderr={}",
        String::from_utf8_lossy(&reap_out.stderr)
    );
    assert!(reap_out.stdout.is_empty());

    let reap_dir = reap_ws.join("target/turtles/reap");
    let reap_outcomes = read_outcomes(&reap_dir);
    assert_eq!(reap_outcomes.len(), 1);
    assert_eq!(reap_outcomes[0].verdict, Verdict::Caught);
    assert!(
        ready_path.is_file(),
        "sibling grandchild must have acquired lock before cancellation"
    );

    // Grandchild must be reaped promptly by process-wrap ProcessGroup / JobObject teardown.
    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open lock file after cargo turtles exit");
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match probe.try_lock() {
            Ok(()) => break,
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                panic!("sibling grandchild process tree must be reaped on fail-fast kill: {err:?}")
            }
        }
    }

    let reap_records = parse_strict_single_line_diagnostics(&reap_dir.join("diagnostics.jsonl"));
    let reap_completed = reap_records
        .iter()
        .find(|r| {
            r.get("fields")
                .and_then(|f| f.get("stage"))
                .and_then(JsonValue::as_str)
                == Some("mutant_execution_completed")
        })
        .expect("reap mutant_execution_completed event");
    assert!(
        json_u64(reap_completed["fields"].get("tail_parallel_slots")).unwrap_or(0) >= 2,
        "expected tail_parallel_slots >= 2 during parallel sibling cancel run"
    );
    let reap_spans = collect_otlp_spans(&reap_records);
    assert!(
        reap_spans.iter().any(|s| {
            s.get("name").and_then(JsonValue::as_str) == Some("exec.cancel_siblings_fail_fast")
        }),
        "expected exec.cancel_siblings_fail_fast span on fail-fast sibling cancellation"
    );
    let gauge_vals = metric_gauge_values(&reap_records, "turtles.exec.active_workers");
    assert_eq!(gauge_vals.last().copied(), Some(0.0));

    let after_reap = hash_tree_blake3_excluding_outputs(reap_ws);
    assert_eq!(before_reap, after_reap);
}
