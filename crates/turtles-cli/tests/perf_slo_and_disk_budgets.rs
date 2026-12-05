use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime};

use clap_verbosity_flag::{InfoLevel, Verbosity};
use hdrhistogram::Histogram;
use serde_json::Value as JsonValue;
use serial_test::file_serial;
use turtles_cli::pipeline::{
    PipelineOptions, execute_sharded_workspace_run_with_metrics, prepare_and_prune_workspace,
    verify_baseline_and_build_reach_graph,
};
use turtles_cli::stand::{
    StandBudgetConfig, StandEnvConfig, StandParityInput, StandWorkspaceKind,
    copy_workspace_readonly_to_isolated_dir, evaluate_and_record_stand_parity,
    hash_readonly_tree_blake3, validate_mutation_exit_codes,
};
use turtles_cli::telemetry::os_type_label;
use turtles_cli::{DeploymentEnvironment, TelemetryConfig, init_stage1_scoped, run_from_args};
use turtles_exec::{
    CacheMetrics, CacheShardDescriptor, CancellationToken, ExecMetrics, MutantDescriptor,
    MutantRunConfig, ProcessBaselineCommandRunner, PruneMetrics, ScratchMetrics, SystemClock,
    VerdictCacheStore, execute_mutants_with_cache,
};
use turtles_model::{
    BaselineSummary, CACHE_ENTRY_SCHEMA_VERSION, CacheEntry, CacheKey, CliConfigOverrides,
    ExcludedTargetsSummary, ExecutionMode, ExitCode, Fingerprint, FramedHasher, MutantId,
    OUTCOME_SCHEMA_VERSION, OutcomeRecord, REPORT_SCHEMA_VERSION, ResolvedRunConfig, Rfc3339Utc,
    RunReport, RunScope, ShardSpec, SkipsByCategory, Verdict, VerdictSummary, WorkspaceRelPath,
    compute_viable_set_digest,
};
use turtles_report::{
    CargoMutantsDiffExport, MergeOutputPaths, ReportMetrics, merge_shard_inputs,
    parse_cargo_mutants_outcomes_json, write_run_artifacts_atomic,
};
use turtles_rewrite::{RewriteConfig, RewriteMetrics, SourceFile, rewrite_file};

fn slo_scale() -> f64 {
    if cfg!(debug_assertions) { 10.0 } else { 1.0 }
}

/// Allocates a temporary workspace on `/dev/shm` (tmpfs) on Linux when available so
/// tight-loop `sync_all()` microbenchmarks exercise the real syscall and confinement
/// paths without shared-VM hypervisor SSD `fsync` tail jitter, falling back to the
/// default system temp directory everywhere else.
fn perf_tempdir() -> tempfile::TempDir {
    #[cfg(target_os = "linux")]
    {
        let shm = Path::new("/dev/shm");
        if fs::symlink_metadata(shm).is_ok_and(|meta| meta.file_type().is_dir())
            && let Ok(dir) = tempfile::tempdir_in(shm)
        {
            return dir;
        }
    }
    tempfile::tempdir().expect("create perf tempdir")
}

fn parse_diagnostics_stream(path: &Path) -> Vec<JsonValue> {
    let raw = fs::read_to_string(path).expect("read diagnostics.jsonl");
    assert!(
        !raw.trim().is_empty(),
        "diagnostics.jsonl must not be empty"
    );
    serde_json::Deserializer::from_str(&raw)
        .into_iter::<JsonValue>()
        .map(|item| item.expect("valid JSON line in diagnostics.jsonl"))
        .collect()
}

fn dp_has_str_attr(dp: &JsonValue, key: &str, expected: &str) -> bool {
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

fn sum_metric_counter(records: &[JsonValue], metric_name: &str, attr: Option<(&str, &str)>) -> u64 {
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

fn metric_gauge_values(records: &[JsonValue], metric_name: &str) -> Vec<f64> {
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

fn histogram_sample_count(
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

fn collect_span_names(records: &[JsonValue]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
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
                    if let Some(name) = span.get("name").and_then(JsonValue::as_str) {
                        names.insert(name.to_owned());
                    }
                }
            }
        }
    }
    names
}

fn percentiles_ms(hist: &Histogram<u64>) -> (f64, f64, f64) {
    (
        hist.value_at_quantile(0.50) as f64 / 1000.0,
        hist.value_at_quantile(0.95) as f64 / 1000.0,
        hist.value_at_quantile(0.99) as f64 / 1000.0,
    )
}

fn generate_synthetic_kloc_source(fn_count: usize) -> String {
    let mut src = String::with_capacity(fn_count * 128);
    for idx in 0..fn_count {
        src.push_str(&format!(
            "pub fn compute_{idx}(a: i32, b: i32, flag: bool) -> i32 {{\n\
             \x20   let sum = a + b;\n\
             \x20   if flag && sum > {idx} {{\n\
             \x20       sum - a\n\
             \x20   }} else {{\n\
             \x20       sum + 1\n\
             \x20   }}\n\
             }}\n\n"
        ));
    }
    src
}

fn hash_tree_blake3(root: &Path, skip_top_dirs: &[&str]) -> String {
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .expect("read_dir")
            .map(|e| e.expect("dir entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if rel.is_empty() && skip_top_dirs.contains(&name.as_str()) {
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
                files.insert(child_rel, fs::read(&full).expect("read file"));
            }
        }
    }
    let mut hasher = FramedHasher::new("turtles:perf-tree-hash:v1");
    for (rel, bytes) in files {
        hasher.update_str(&rel).update_bytes(&bytes);
    }
    hasher.finalize_hex()
}

fn count_dirs_named(root: &Path, target_name: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let full = entry.path();
            let meta = fs::symlink_metadata(&full).expect("symlink_metadata");
            if meta.file_type().is_dir() {
                if entry.file_name().to_string_lossy() == target_name {
                    found.push(full.clone());
                }
                stack.push(full);
            }
        }
    }
    found
}

fn seed_perf_multi_crate_workspace(root: &Path, extra_helper_fns: usize) {
    fs::create_dir_all(root.join("crates/core_math/src")).unwrap();
    fs::create_dir_all(root.join("crates/app_calc/src")).unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_math\", \"crates/app_calc\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/core_math/Cargo.toml"),
        "[package]\nname = \"core_math\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();

    let mut core_src = String::from(
        "pub fn add_pair(a: i32, b: i32) -> i32 {\n\
             a + b\n\
         }\n\n\
         pub fn sub_pair(a: i32, b: i32) -> i32 {\n\
             a - b\n\
         }\n\n\
         pub fn is_positive(x: i32) -> bool {\n\
             x > 0\n\
         }\n\n",
    );
    for idx in 0..extra_helper_fns {
        core_src.push_str(&format!(
            "#[allow(dead_code)]\n\
             pub const fn helper_const_{idx}(x: i32) -> i32 {{\n\
                 x.wrapping_add({idx})\n\
             }}\n\n"
        ));
    }
    core_src.push_str(
        "#[cfg(test)]\n\
         mod tests {\n\
             use super::*;\n\n\
             #[test]\n\
             fn arithmetic_and_sign_checks() {\n\
                 assert_eq!(add_pair(4, 6), 10);\n\
                 assert_eq!(sub_pair(10, 3), 7);\n\
                 assert!(is_positive(1));\n\
                 assert!(!is_positive(0));\n\
                 assert!(!is_positive(-2));\n\
             }\n\
         }\n",
    );
    fs::write(root.join("crates/core_math/src/lib.rs"), core_src).unwrap();

    fs::write(
        root.join("crates/app_calc/Cargo.toml"),
        "[package]\nname = \"app_calc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\ncore_math = { path = \"../core_math\" }\n",
    )
    .unwrap();
    let mut app_src = String::from(
        "pub fn combine(a: i32, b: i32) -> i32 {\n\
             if core_math::is_positive(a) {\n\
                 core_math::add_pair(a, b)\n\
             } else {\n\
                 core_math::sub_pair(b, a)\n\
             }\n\
         }\n\n",
    );
    for idx in 0..extra_helper_fns {
        app_src.push_str(&format!(
            "#[allow(dead_code)]\n\
             pub const fn app_const_{idx}(x: i32) -> i32 {{\n\
                 core_math::helper_const_{idx}(x)\n\
             }}\n\n"
        ));
    }
    app_src.push_str(
        "#[cfg(test)]\n\
         mod tests {\n\
             use super::*;\n\n\
             #[test]\n\
             fn combine_both_paths() {\n\
                 assert_eq!(combine(3, 5), 8);\n\
                 assert_eq!(combine(-2, 5), 7);\n\
                 assert_eq!(combine(0, 4), 4);\n\
             }\n\
         }\n",
    );
    fs::write(root.join("crates/app_calc/src/lib.rs"), app_src).unwrap();
}

fn snapshot_binary_meta(paths: &[PathBuf]) -> Vec<(PathBuf, u64, SystemTime)> {
    paths
        .iter()
        .map(|p| {
            let meta = fs::symlink_metadata(p).expect("compiled test binary metadata");
            (
                p.clone(),
                meta.len(),
                meta.modified().expect("binary mtime"),
            )
        })
        .collect()
}

#[test]
#[file_serial(perf)]
fn perf_rewrite_per_kloc_latency_budget() {
    let scale = slo_scale();
    let source_text = generate_synthetic_kloc_source(160);
    let line_count = source_text.lines().count();
    assert!(
        line_count >= 1_000,
        "synthetic rewrite fixture must be >= 1,000 lines, got {line_count}"
    );
    let kloc = line_count as f64 / 1000.0;
    let source = SourceFile::from_text(
        WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
        source_text,
    )
    .expect("valid synthetic source");
    let cfg = RewriteConfig::new("perf_rewrite_pkg");

    let workspace = tempfile::tempdir().unwrap();
    let tcfg = TelemetryConfig {
        workspace_root: workspace.path().to_path_buf(),
        output_dir: WorkspaceRelPath::try_from("target/turtles/perf-rewrite").unwrap(),
        deployment_env: DeploymentEnvironment::Local,
        verbosity: Verbosity::<InfoLevel>::new(0, 0),
        enable_stderr: false,
    };
    let scoped = init_stage1_scoped(&tcfg).expect("init stage1 scoped");
    let diag_path = scoped.diagnostics_path().to_path_buf();
    let rewrite_metrics = RewriteMetrics::new(&scoped.meter("turtles-rewrite"));

    // Warm-up iteration.
    let mut warm_id = 1u32;
    let warm_out = rewrite_file(&source, &cfg, &mut warm_id, None).expect("warm rewrite");
    assert!(warm_out.sites().len() >= 100);

    let samples = 25usize;
    let mut hist = Histogram::<u64>::new(3).expect("hdrhistogram");
    for _ in 0..samples {
        let mut next_id = 1u32;
        let t0 = Instant::now();
        let out =
            rewrite_file(&source, &cfg, &mut next_id, Some(&rewrite_metrics)).expect("rewrite");
        let elapsed_us = t0.elapsed().as_micros() as f64;
        assert_eq!(out.sites().len(), warm_out.sites().len());
        let per_kloc_us = (elapsed_us / kloc).round().max(1.0) as u64;
        hist.record(per_kloc_us).expect("record sample");
    }

    scoped.shutdown();

    let records = parse_diagnostics_stream(&diag_path);
    assert_eq!(
        histogram_sample_count(&records, "turtles.rewrite.per_kloc_ms", None),
        samples as u64,
        "turtles.rewrite.per_kloc_ms must record every sample"
    );

    let (p50, p95, p99) = percentiles_ms(&hist);
    eprintln!(
        "perf_rewrite_per_kloc_latency_budget (scale={scale}x, lines={line_count}): p50={p50:.3}ms p95={p95:.3}ms p99={p99:.3}ms"
    );
    assert!(
        p50 <= 15.0 * scale,
        "rewrite p50 {p50:.3} ms/kloc exceeded budget {:.1} ms/kloc",
        15.0 * scale
    );
    assert!(
        p95 <= 25.0 * scale,
        "rewrite p95 {p95:.3} ms/kloc exceeded budget {:.1} ms/kloc",
        25.0 * scale
    );
    assert!(
        p99 <= 35.0 * scale,
        "rewrite p99 {p99:.3} ms/kloc exceeded budget {:.1} ms/kloc",
        35.0 * scale
    );
}

#[test]
#[file_serial(perf)]
fn perf_cache_compaction_1024_lines_latency_budget() {
    let scale = slo_scale();
    let workspace = perf_tempdir();
    let tcfg = TelemetryConfig {
        workspace_root: workspace.path().to_path_buf(),
        output_dir: WorkspaceRelPath::try_from("target/turtles/perf-cache").unwrap(),
        deployment_env: DeploymentEnvironment::Local,
        verbosity: Verbosity::<InfoLevel>::new(0, 0),
        enable_stderr: false,
    };
    let scoped = init_stage1_scoped(&tcfg).expect("init stage1 scoped");
    let diag_path = scoped.diagnostics_path().to_path_buf();
    let cache_metrics = CacheMetrics::new(&scoped.meter("turtles-exec"));

    let cache_dir = WorkspaceRelPath::try_from(".turtles/cache").unwrap();
    let warm_store =
        VerdictCacheStore::open(workspace.path(), &cache_dir, None).expect("open warmup cache");
    let shard = CacheShardDescriptor::new("perf_pkg", "lib", "perf_pkg");
    let shard_abs = warm_store
        .cache_root()
        .join(shard.shard_rel_path().as_str());

    // Build deterministic 1,024-line shard payload (256 unique keys x 4 lines each)
    // triggering automatic non-forced compaction (1024 >= 1024 and 1024 > 2 * 256).
    let mut payload = String::with_capacity(1024 * 180);
    for round in 0..4u32 {
        for key_idx in 0..256u32 {
            let mut hasher = FramedHasher::new("turtles:perf-cache-key:v1");
            hasher.update_u32(key_idx);
            let hex = hasher.finalize_hex();
            let cache_key = CacheKey::try_from(hex.clone()).expect("cache key");
            let fingerprint = Fingerprint::try_from(hex).expect("fingerprint");
            let entry = CacheEntry {
                schema_version: CACHE_ENTRY_SCHEMA_VERSION,
                cache_key,
                fingerprint,
                verdict: if (key_idx + round).is_multiple_of(2) {
                    Verdict::Caught
                } else {
                    Verdict::Missed
                },
                duration_ms: 12 + u64::from(round),
                killing_test: None,
                recorded_at: Rfc3339Utc::now_utc(),
            };
            payload.push_str(&serde_json::to_string(&entry).expect("serialize cache entry"));
            payload.push('\n');
        }
    }
    let payload_bytes = payload.into_bytes();

    // Two unmeasured warmup iterations to prime allocator and filesystem/dentry caches
    // without incrementing the measured compaction histogram sample count.
    for _ in 0..2 {
        fs::write(&shard_abs, &payload_bytes).expect("seed warmup 1024-line cache shard");
        let warm_res = warm_store
            .compact_shard(&shard, false)
            .expect("warmup compact shard");
        assert!(
            warm_res.compacted,
            "warmup 1024-line bloated shard must compact"
        );
    }
    drop(warm_store);

    let store = VerdictCacheStore::open(workspace.path(), &cache_dir, Some(cache_metrics))
        .expect("open cache store");

    let samples = 25usize;
    let mut hist = Histogram::<u64>::new(3).expect("hdrhistogram");
    for _ in 0..samples {
        fs::write(&shard_abs, &payload_bytes).expect("seed 1024-line cache shard");
        let t0 = Instant::now();
        let res = store.compact_shard(&shard, false).expect("compact shard");
        let elapsed_us = t0.elapsed().as_micros().max(1) as u64;
        assert!(res.compacted, "1024-line bloated shard must compact");
        assert_eq!(res.lines_before, 1024);
        assert_eq!(res.lines_after, 256);
        assert_eq!(res.live_keys, 256);
        hist.record(elapsed_us).expect("record sample");
    }

    scoped.shutdown();

    let records = parse_diagnostics_stream(&diag_path);
    assert_eq!(
        histogram_sample_count(&records, "turtles.cache.compact.duration_ms", None),
        samples as u64,
        "turtles.cache.compact.duration_ms must record every compaction sample"
    );

    let (p50, p95, p99) = percentiles_ms(&hist);
    eprintln!(
        "perf_cache_compaction_1024_lines_latency_budget (scale={scale}x): p50={p50:.3}ms p95={p95:.3}ms p99={p99:.3}ms"
    );
    assert!(
        p50 <= 10.0 * scale,
        "cache compact p50 {p50:.3}ms exceeded budget {:.1}ms",
        10.0 * scale
    );
    assert!(
        p95 <= 20.0 * scale,
        "cache compact p95 {p95:.3}ms exceeded budget {:.1}ms",
        20.0 * scale
    );
    assert!(
        p99 <= 30.0 * scale,
        "cache compact p99 {p99:.3}ms exceeded budget {:.1}ms",
        30.0 * scale
    );
}

#[test]
#[file_serial(perf)]
fn perf_shard_merge_8_shards_1000_mutants_latency_budget() {
    let scale = slo_scale();
    let workspace = perf_tempdir();
    let tcfg = TelemetryConfig {
        workspace_root: workspace.path().to_path_buf(),
        output_dir: WorkspaceRelPath::try_from("target/turtles/perf-merge").unwrap(),
        deployment_env: DeploymentEnvironment::Local,
        verbosity: Verbosity::<InfoLevel>::new(0, 0),
        enable_stderr: false,
    };
    let scoped = init_stage1_scoped(&tcfg).expect("init stage1 scoped");
    let diag_path = scoped.diagnostics_path().to_path_buf();
    let report_metrics = ReportMetrics::new(&scoped.meter("turtles-report"));

    let total_shards = 8u32;
    let total_mutants = 1_000usize;
    let per_shard = total_mutants / (total_shards as usize);

    let all_fingerprints: Vec<Fingerprint> = (0..total_mutants)
        .map(|i| {
            let mut hasher = FramedHasher::new("turtles:perf-merge-fp:v1");
            hasher.update_u64(i as u64);
            Fingerprint::try_from(hasher.finalize_hex()).expect("fingerprint")
        })
        .collect();
    let shard_set_digest = compute_viable_set_digest(
        all_fingerprints
            .iter()
            .enumerate()
            .map(|(i, fp)| (MutantId::try_from((i + 1) as u32).unwrap(), fp)),
    );

    let mut input_paths = Vec::with_capacity(total_shards as usize);
    for shard_idx in 1..=total_shards {
        let start = ((shard_idx - 1) as usize) * per_shard;
        let end = start + per_shard;
        let mut verdicts = VerdictSummary::default();
        let mut outcomes = Vec::with_capacity(per_shard);
        for (offset, fp) in all_fingerprints[start..end].iter().enumerate() {
            let id = (start + offset + 1) as u32;
            verdicts.record(Verdict::Caught);
            outcomes.push(OutcomeRecord {
                schema_version: OUTCOME_SCHEMA_VERSION,
                mutant_id: Some(MutantId::try_from(id).unwrap()),
                fingerprint: fp.clone(),
                cache_key: None,
                file: WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
                line: id,
                column: Some(5),
                end_line: Some(id),
                end_column: Some(6),
                operator: "+".to_owned(),
                replacement: "-".to_owned(),
                verdict: Verdict::Caught,
                duration_ms: 4,
                killing_test: None,
                reaching_tests: Vec::new(),
                cached: true,
                status_reason: None,
            });
        }
        let report = RunReport {
            schema_version: REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::now_utc(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code: ExitCode::Success,
            baseline: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 16,
                failed_tests: Vec::new(),
                excluded_flaky_tests: Vec::new(),
                duration_ms: 40,
            },
            scope: RunScope {
                mode: ExecutionMode::SingleBuildSchemata,
                shard: Some(ShardSpec::new(shard_idx, total_shards).unwrap()),
                shard_viable_total: Some(total_mutants as u64),
                shard_set_digest: Some(shard_set_digest.clone()),
                packages: vec!["perf_merge_pkg".to_owned()],
                files: vec![],
                diff_scoped: false,
            },
            verdicts,
            skips_by_category: SkipsByCategory::default(),
            excluded_targets: ExcludedTargetsSummary::default(),
            score_series_break: None,
            declined_reason: None,
            equivalent_ids: Vec::new(),
        };
        let shard_rel =
            WorkspaceRelPath::try_from(format!("shards/shard-{shard_idx}")).expect("shard rel");
        write_run_artifacts_atomic(workspace.path(), &shard_rel, &report, &outcomes)
            .expect("write shard artifacts");
        input_paths.push(shard_rel);
    }

    let output_paths =
        MergeOutputPaths::from_output_dir(WorkspaceRelPath::try_from("target/merged-out").unwrap())
            .expect("merge output paths");

    let samples = 25usize;
    let mut hist = Histogram::<u64>::new(3).expect("hdrhistogram");
    for _ in 0..samples {
        let t0 = Instant::now();
        let outcome = merge_shard_inputs(
            workspace.path(),
            &input_paths,
            &output_paths,
            &report_metrics,
        )
        .expect("merge 8 shards");
        let elapsed_us = t0.elapsed().as_micros().max(1) as u64;
        assert_eq!(outcome.shard_total, total_shards);
        assert_eq!(outcome.outcomes.len(), total_mutants);
        assert_eq!(outcome.report.verdicts.caught, total_mutants as u64);
        hist.record(elapsed_us).expect("record sample");
    }

    scoped.shutdown();

    let records = parse_diagnostics_stream(&diag_path);
    assert_eq!(
        histogram_sample_count(&records, "turtles.merge.duration_ms", None),
        samples as u64,
        "turtles.merge.duration_ms must record every merge sample"
    );

    let (p50, p95, p99) = percentiles_ms(&hist);
    eprintln!(
        "perf_shard_merge_8_shards_1000_mutants_latency_budget (scale={scale}x): p50={p50:.3}ms p95={p95:.3}ms p99={p99:.3}ms"
    );
    assert!(
        p50 <= 25.0 * scale,
        "shard merge p50 {p50:.3}ms exceeded budget {:.1}ms",
        25.0 * scale
    );
    assert!(
        p95 <= 40.0 * scale,
        "shard merge p95 {p95:.3}ms exceeded budget {:.1}ms",
        40.0 * scale
    );
    assert!(
        p99 <= 60.0 * scale,
        "shard merge p99 {p99:.3}ms exceeded budget {:.1}ms",
        60.0 * scale
    );
}

#[test]
#[file_serial(perf)]
fn perf_warm_cache_run_latency_and_zero_miss_budget() {
    let scale = slo_scale();
    let workspace = tempfile::tempdir().unwrap();
    seed_perf_multi_crate_workspace(workspace.path(), 0);

    // Cold CLI run warms the persistent verdict cache.
    let mut cold_stdout = Vec::new();
    let mut cold_stderr = Vec::new();
    let cold_code = run_from_args(
        ["turtles", "run", "--jobs", "2"],
        workspace.path(),
        &mut cold_stdout,
        &mut cold_stderr,
    );
    assert_eq!(
        cold_code,
        ExitCode::Success,
        "cold run stderr: {}",
        String::from_utf8_lossy(&cold_stderr)
    );
    assert!(cold_stdout.is_empty());

    let diag_path = workspace.path().join("target/turtles/diagnostics.jsonl");
    let samples = if cfg!(debug_assertions) {
        3usize
    } else {
        7usize
    };
    let mut hist = Histogram::<u64>::new(3).expect("hdrhistogram");

    for _ in 0..samples {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let t0 = Instant::now();
        let code = run_from_args(
            ["turtles", "run", "--jobs", "2"],
            workspace.path(),
            &mut stdout,
            &mut stderr,
        );
        let elapsed_us = t0.elapsed().as_micros().max(1) as u64;
        assert_eq!(
            code,
            ExitCode::Success,
            "warm run stderr: {}",
            String::from_utf8_lossy(&stderr)
        );
        assert!(stdout.is_empty(), "default warm run must keep stdout empty");

        let records = parse_diagnostics_stream(&diag_path);
        assert_eq!(
            sum_metric_counter(
                &records,
                "turtles.cache.verdicts_total",
                Some(("result", "miss")),
            ),
            0,
            "warm run must have zero cache misses"
        );
        assert!(
            sum_metric_counter(
                &records,
                "turtles.cache.verdicts_total",
                Some(("result", "hit")),
            ) > 0,
            "warm run must hit cache for all viable mutants"
        );
        assert_eq!(
            histogram_sample_count(
                &records,
                "turtles.run.warm.duration_ms",
                Some(("os.type", os_type_label())),
            ),
            1,
            "warm CLI run must record turtles.run.warm.duration_ms in diagnostics.jsonl"
        );
        let warm_disk_ratios = metric_gauge_values(&records, "turtles.scratch.disk_ratio");
        assert!(
            !warm_disk_ratios.is_empty() && warm_disk_ratios.iter().all(|&r| r <= 1.0),
            "warm run scratch disk_ratio must be recorded and <= 1.0: {warm_disk_ratios:?}"
        );
        let warm_spans = collect_span_names(&records);
        for forbidden_span in [
            "exec.cargo_build_no_run",
            "exec.baseline_run",
            "ipc.mutant_exec",
        ] {
            assert!(
                !warm_spans.contains(forbidden_span),
                "warm fast-path run must not execute {forbidden_span}; saw {warm_spans:?}"
            );
        }

        hist.record(elapsed_us).expect("record sample");
    }

    let (p50, p95, p99) = percentiles_ms(&hist);
    eprintln!(
        "perf_warm_cache_run_latency_and_zero_miss_budget (scale={scale}x, samples={samples}): p50={p50:.1}ms p95={p95:.1}ms p99={p99:.1}ms"
    );
    assert!(
        p50 <= 1500.0 * scale,
        "warm run p50 {p50:.1}ms exceeded budget {:.1}ms",
        1500.0 * scale
    );
    assert!(
        p95 <= 2500.0 * scale,
        "warm run p95 {p95:.1}ms exceeded budget {:.1}ms",
        2500.0 * scale
    );
    assert!(
        p99 <= 3500.0 * scale,
        "warm run p99 {p99:.1}ms exceeded budget {:.1}ms",
        3500.0 * scale
    );
}

#[test]
#[file_serial(perf)]
fn perf_single_build_zero_relink_and_multiworker_scratch_disk_budget() {
    let scale = slo_scale();
    let workspace = tempfile::tempdir().unwrap();
    // Include realistic const helper volume so workspace compilation dominates runtime crate size.
    seed_perf_multi_crate_workspace(workspace.path(), 120);
    let target_hash_before = hash_tree_blake3(workspace.path(), &["target", ".turtles"]);

    // Measure cold plain `cargo test --no-run` on an identically seeded uninstrumented workspace.
    let plain_ws = tempfile::tempdir().unwrap();
    seed_perf_multi_crate_workspace(plain_ws.path(), 120);
    let plain_target = tempfile::tempdir().unwrap();
    let plain_t0 = Instant::now();
    let plain_status = Command::new("cargo")
        .current_dir(plain_ws.path())
        .args(["test", "--no-run", "--offline"])
        .env("CARGO_TARGET_DIR", plain_target.path())
        .output()
        .expect("run plain cargo test --no-run");
    let plain_build_ms = plain_t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        plain_status.status.success(),
        "plain cargo test --no-run failed: {}",
        String::from_utf8_lossy(&plain_status.stderr)
    );

    let telemetry_ws = tempfile::tempdir().unwrap();
    let tcfg = TelemetryConfig {
        workspace_root: telemetry_ws.path().to_path_buf(),
        output_dir: WorkspaceRelPath::try_from("target/turtles/perf-build-disk").unwrap(),
        deployment_env: DeploymentEnvironment::Local,
        verbosity: Verbosity::<InfoLevel>::new(0, 0),
        enable_stderr: false,
    };
    let scoped = init_stage1_scoped(&tcfg).expect("init stage1 scoped");
    let diag_path = scoped.diagnostics_path().to_path_buf();
    let rewrite_metrics = RewriteMetrics::new(&scoped.meter("turtles-rewrite"));
    let exec_meter = scoped.meter("turtles-exec");
    let scratch_metrics = ScratchMetrics::new(&exec_meter);
    let prune_metrics = PruneMetrics::new(&exec_meter);
    let exec_metrics = ExecMetrics::new(&exec_meter);
    let cache_metrics = CacheMetrics::new(&exec_meter);

    let cancel = CancellationToken::new();
    let resolved_j1 = ResolvedRunConfig::resolve(
        None,
        &CliConfigOverrides {
            jobs: Some(1),
            ..CliConfigOverrides::default()
        },
    )
    .expect("resolve j1 config");
    let resolved_j4 = ResolvedRunConfig::resolve(
        None,
        &CliConfigOverrides {
            jobs: Some(4),
            ..CliConfigOverrides::default()
        },
    )
    .expect("resolve j4 config");

    // 1. Cold single-build preparation + pruning (holding PrunedWorkspaceBuild.scratch pre-teardown).
    let inst_t0 = Instant::now();
    let pruned = prepare_and_prune_workspace(
        workspace.path(),
        &resolved_j1,
        &PipelineOptions::default(),
        &cancel,
        Some(&rewrite_metrics),
        Some(&scratch_metrics),
        Some(&prune_metrics),
    )
    .expect("prepare_and_prune_workspace");
    let inst_build_ms = inst_t0.elapsed().as_secs_f64() * 1000.0;

    let build_overhead_ratio = inst_build_ms / plain_build_ms.max(1.0);
    scoped
        .instruments()
        .record_build_overhead_ratio(build_overhead_ratio);

    let mirror_disk_ratio = pruned.scratch.stats().disk_ratio();
    scratch_metrics.record_disk_ratio(mirror_disk_ratio);
    assert!(
        mirror_disk_ratio <= 1.0,
        "scratch mirror disk_ratio {mirror_disk_ratio:.4} exceeded 1.0"
    );

    let target_dirs = count_dirs_named(pruned.scratch.scratch_root(), "target");
    assert_eq!(
        target_dirs,
        vec![pruned.scratch.cargo_target_dir()],
        "expected exactly one <scratch>/target directory"
    );

    let target_bytes_pre = pruned
        .scratch
        .measure_target_bytes()
        .expect("measure_target_bytes pre");
    let tree_bytes_pre = pruned
        .scratch
        .measure_tree_bytes()
        .expect("measure_tree_bytes pre");
    assert!(target_bytes_pre > 0);
    assert!(tree_bytes_pre >= target_bytes_pre);

    let binary_paths: Vec<PathBuf> = pruned
        .prune
        .compiled_test_binaries
        .iter()
        .map(|b| b.executable.clone())
        .collect();
    assert!(!binary_paths.is_empty());
    let binary_meta_pre = snapshot_binary_meta(&binary_paths);

    // 2. Baseline + reach graph, then run identical viable mutants with --jobs 1 and --jobs 4
    // against the SAME single-build scratch target directory to prove zero rebuild/relink
    // and zero per-worker target multiplication.
    let verified = verify_baseline_and_build_reach_graph(pruned, &resolved_j1, &cancel)
        .expect("verify baseline");
    assert_eq!(
        hash_tree_blake3(workspace.path(), &["target", ".turtles"]),
        target_hash_before,
        "prepare/prune/baseline must never mutate target workspace"
    );

    let sites_by_id: BTreeMap<_, _> = verified
        .build
        .rewrite
        .sites
        .iter()
        .map(|s| (s.id, s))
        .collect();
    let descriptors: Vec<MutantDescriptor> = verified
        .build
        .prune
        .active_mutant_ids
        .iter()
        .map(|id| {
            let site = sites_by_id[id];
            MutantDescriptor {
                mutant_id: site.id,
                fingerprint: site.fingerprint.clone(),
                file: site.file.clone(),
                line: site.location.line,
                column: Some(site.location.column),
                end_line: Some(site.end_location.line),
                end_column: Some(site.end_location.column),
                operator: site.operator.source_token().to_owned(),
                replacement: site.replacement.label.to_owned(),
            }
        })
        .collect();
    assert!(!descriptors.is_empty());

    let clock = SystemClock::new();
    let run_j1 = execute_mutants_with_cache(
        &descriptors,
        &verified.baseline.reach_graph,
        &verified.baseline.timings,
        &verified.discovered_tests,
        &verified.build.scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig::from_run_config(&resolved_j1, "perf-j1"),
        &cancel,
        Some(&exec_metrics),
        None,
    )
    .expect("execute mutants jobs=1");
    assert_eq!(run_j1.exit_code, ExitCode::Success);
    let target_bytes_jobs_1 = verified
        .build
        .scratch
        .measure_target_bytes()
        .expect("measure_target_bytes after jobs=1");
    assert_eq!(target_bytes_jobs_1, target_bytes_pre);
    assert_eq!(
        snapshot_binary_meta(&binary_paths),
        binary_meta_pre,
        "jobs=1 mutant execution must not rebuild or relink compiled test binaries"
    );

    let run_j4 = execute_mutants_with_cache(
        &descriptors,
        &verified.baseline.reach_graph,
        &verified.baseline.timings,
        &verified.discovered_tests,
        &verified.build.scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig::from_run_config(&resolved_j4, "perf-j4"),
        &cancel,
        Some(&exec_metrics),
        None,
    )
    .expect("execute mutants jobs=4");
    assert_eq!(run_j4.exit_code, ExitCode::Success);
    let target_bytes_jobs_4 = verified
        .build
        .scratch
        .measure_target_bytes()
        .expect("measure_target_bytes after jobs=4");
    assert_eq!(
        count_dirs_named(verified.build.scratch.scratch_root(), "target"),
        vec![verified.build.scratch.cargo_target_dir()],
        "jobs=4 must keep exactly one <scratch>/target directory"
    );
    let multiworker_target_ratio = target_bytes_jobs_4 as f64 / target_bytes_jobs_1 as f64;
    assert!(
        multiworker_target_ratio <= 1.0,
        "jobs=4 vs jobs=1 target footprint ratio {multiworker_target_ratio:.4} exceeded 1.0"
    );
    assert_eq!(
        snapshot_binary_meta(&binary_paths),
        binary_meta_pre,
        "jobs=4 concurrent mutant execution must not rebuild or relink compiled test binaries"
    );
    drop(verified);

    // 3. Also exercise full execute_sharded_workspace_run_with_metrics path with --jobs 4.
    let pruned_sharded = prepare_and_prune_workspace(
        workspace.path(),
        &resolved_j4,
        &PipelineOptions::default(),
        &cancel,
        Some(&rewrite_metrics),
        Some(&scratch_metrics),
        Some(&prune_metrics),
    )
    .expect("prepare sharded j4");
    assert_eq!(
        count_dirs_named(pruned_sharded.scratch.scratch_root(), "target").len(),
        1
    );
    let sharded_artifacts = execute_sharded_workspace_run_with_metrics(
        pruned_sharded,
        workspace.path(),
        &resolved_j4,
        "perf-sharded-j4",
        &cancel,
        Some(&exec_metrics),
        Some(&cache_metrics),
        Some(&rewrite_metrics),
    )
    .expect("execute_sharded_workspace_run_with_metrics");
    assert_eq!(sharded_artifacts.report.exit_code, ExitCode::Success);

    scoped.shutdown();

    let records = parse_diagnostics_stream(&diag_path);
    assert_eq!(
        histogram_sample_count(
            &records,
            "turtles.build.overhead_ratio",
            Some(("os.type", os_type_label())),
        ),
        1,
        "turtles.build.overhead_ratio must be recorded with os.type label"
    );
    let disk_ratios = metric_gauge_values(&records, "turtles.scratch.disk_ratio");
    assert!(
        !disk_ratios.is_empty() && disk_ratios.iter().all(|&r| r <= 1.0),
        "turtles.scratch.disk_ratio must be <= 1.0: {disk_ratios:?}"
    );
    let active_workers = metric_gauge_values(&records, "turtles.exec.active_workers");
    assert_eq!(
        active_workers.last().copied(),
        Some(0.0),
        "turtles.exec.active_workers must return to 0 on exit"
    );

    assert_eq!(
        hash_tree_blake3(workspace.path(), &["target", ".turtles"]),
        target_hash_before,
        "target workspace source and manifest BLAKE3 hash must remain unchanged"
    );

    eprintln!(
        "perf_single_build_zero_relink_and_multiworker_scratch_disk_budget (scale={scale}x): plain_ms={plain_build_ms:.1} inst_ms={inst_build_ms:.1} overhead_ratio={build_overhead_ratio:.3}x mirror_disk_ratio={mirror_disk_ratio:.4} target_bytes_j1={target_bytes_jobs_1} target_bytes_j4={target_bytes_jobs_4} multiworker_ratio={multiworker_target_ratio:.4}"
    );
    assert!(
        build_overhead_ratio <= 2.0 * scale,
        "cold single-build overhead ratio {build_overhead_ratio:.3}x exceeded budget {:.1}x (plain={plain_build_ms:.1}ms, inst={inst_build_ms:.1}ms)",
        2.0 * scale
    );
}

fn seed_breakeven_multi_crate_fixture(root: &Path) {
    fs::create_dir_all(root.join("crates/be_core/src")).unwrap();
    fs::create_dir_all(root.join("crates/be_engine/src")).unwrap();
    fs::create_dir_all(root.join("crates/be_app/src")).unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/be_core\", \"crates/be_engine\", \"crates/be_app\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/be_core/Cargo.toml"),
        "[package]\nname = \"be_core\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/be_core/src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 { a + b }
pub fn sub(a: i32, b: i32) -> i32 { a - b }
pub fn mul(a: i32, b: i32) -> i32 { a * b }
pub fn div(a: i32, b: i32) -> i32 { a / b }
pub fn neg(x: i32) -> i32 { -x }
pub fn not_flag(f: bool) -> bool { !f }
pub fn gt(a: i32, b: i32) -> bool { a > b }
pub fn ge(a: i32, b: i32) -> bool { a >= b }
pub fn eq(a: i32, b: i32) -> bool { a == b }
pub fn and_both(a: bool, b: bool) -> bool { a && b }
pub fn or_either(a: bool, b: bool) -> bool { a || b }
pub fn weak_plus(a: i32, b: i32) -> i32 { a + b }
"#,
    )
    .unwrap();

    fs::write(
        root.join("crates/be_engine/Cargo.toml"),
        "[package]\nname = \"be_engine\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[dependencies]\nbe_core = { path = \"../be_core\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/be_engine/src/lib.rs"),
        r#"pub fn score(a: i32, b: i32, active: bool) -> i32 {
    let s = be_core::add(a, b);
    let d = be_core::sub(a, b);
    let p = be_core::mul(a, b);
    if active && be_core::gt(s, d) {
        p + 2
    } else {
        be_core::neg(d)
    }
}

pub fn in_range(x: i32, lo: i32, hi: i32) -> bool {
    be_core::and_both(be_core::ge(x, lo), x <= hi) && x != 0
}
"#,
    )
    .unwrap();

    fs::write(
        root.join("crates/be_app/Cargo.toml"),
        "[package]\nname = \"be_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[dependencies]\nbe_core = { path = \"../be_core\" }\nbe_engine = { path = \"../be_engine\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/be_app/src/lib.rs"),
        r#"pub fn dispatch(a: i32, b: i32) -> i32 {
    let base = be_engine::score(a, b, true);
    let q = be_core::div(base + 12, 3);
    if be_core::eq(a, b) || a < b {
        q - 1
    } else {
        q + 2
    }
}

#[cfg(test)]
mod tests {
    use super::dispatch;

    #[test]
    fn breakeven_fixture_checks() {
        assert_eq!(be_core::add(6, 4), 10);
        assert_eq!(be_core::sub(6, 4), 2);
        assert_eq!(be_core::mul(6, 4), 24);
        assert_eq!(be_core::div(24, 6), 4);
        assert_eq!(be_core::neg(5), -5);
        assert!(!be_core::not_flag(true));
        assert!(be_core::not_flag(false));
        assert!(be_core::gt(5, 3));
        assert!(!be_core::gt(3, 3));
        assert!(!be_core::gt(2, 3));
        assert!(be_core::ge(5, 3));
        assert!(be_core::ge(3, 3));
        assert!(!be_core::ge(2, 3));
        assert!(be_core::eq(4, 4));
        assert!(!be_core::eq(4, 5));
        assert!(be_core::and_both(true, true));
        assert!(!be_core::and_both(true, false));
        assert!(!be_core::and_both(false, true));
        assert!(be_core::or_either(true, false));
        assert!(be_core::or_either(false, true));
        assert!(!be_core::or_either(false, false));

        assert_eq!(be_engine::score(5, 3, true), 17);
        assert_eq!(be_engine::score(5, 3, false), -2);
        assert_eq!(be_engine::score(5, -2, true), -7);
        assert!(be_engine::in_range(4, 1, 8));
        assert!(be_engine::in_range(1, 1, 8));
        assert!(be_engine::in_range(8, 1, 8));
        assert!(!be_engine::in_range(0, -2, 2));
        assert!(!be_engine::in_range(9, 1, 8));

        assert_eq!(dispatch(5, 3), 11);
        assert_eq!(dispatch(3, 3), 6);
        assert_eq!(dispatch(2, 4), 6);
        assert_eq!(be_core::weak_plus(5, 0), 5);
    }
}
"#,
    )
    .unwrap();
}

#[test]
#[file_serial(perf)]
fn perf_breakeven_ratio_against_live_cargo_mutants_and_telemetry_budget() {
    let env_cfg = StandEnvConfig::from_env();
    let cm_available = Command::new("cargo")
        .args(["mutants", "--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !cm_available {
        if env_cfg.require_live_cargo_mutants {
            panic!(
                "TURTLES_REQUIRE_LIVE_CARGO_MUTANTS=1 is set but `cargo mutants --version` is unavailable"
            );
        }
        return;
    }

    let scale = slo_scale();
    let tmp = tempfile::tempdir().unwrap();
    let orig = tmp.path().join("orig_fixture");
    seed_breakeven_multi_crate_fixture(&orig);
    let orig_hash_before = hash_readonly_tree_blake3(&orig).expect("hash original fixture");

    let turtles_ws = tmp.path().join("turtles_ws");
    let turtles_target = tmp.path().join("turtles_target");
    copy_workspace_readonly_to_isolated_dir(&orig, &turtles_ws).expect("mirror turtles ws");

    let cm_ws = tmp.path().join("cm_ws");
    let cm_out = tmp.path().join("cm_out");
    let cm_target = tmp.path().join("cm_target");
    fs::create_dir_all(&cm_target).unwrap();
    copy_workspace_readonly_to_isolated_dir(&orig, &cm_ws).expect("mirror cm ws");

    let turtles_bin = PathBuf::from(env!("CARGO_BIN_EXE_turtles"));
    let turtles_t0 = Instant::now();
    let turtles_out = Command::new(&turtles_bin)
        .current_dir(&turtles_ws)
        .env("CARGO_TARGET_DIR", &turtles_target)
        .args([
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "out",
            "--export-cargo-mutants-diff",
            "out/cm-diff.json",
        ])
        .output()
        .expect("run turtles for break-even SLO");
    let turtles_ms = turtles_t0.elapsed().as_secs_f64() * 1000.0;
    let turtles_code = turtles_out.status.code().unwrap_or(-1);
    validate_mutation_exit_codes("turtles run", &[turtles_code]).unwrap_or_else(|e| {
        panic!(
            "turtles failed ({e}): {}",
            String::from_utf8_lossy(&turtles_out.stderr)
        )
    });

    let turtles_diff: CargoMutantsDiffExport =
        serde_json::from_str(&fs::read_to_string(turtles_ws.join("out/cm-diff.json")).unwrap())
            .unwrap();
    assert!(
        turtles_diff.outcomes.len() >= 20,
        "expected >= 20 mutants for break-even SLO, got {}",
        turtles_diff.outcomes.len()
    );

    let cm_t0 = Instant::now();
    let cm_run = Command::new("cargo")
        .args([
            "mutants",
            "--dir",
            cm_ws.to_str().unwrap(),
            "--output",
            cm_out.to_str().unwrap(),
            "--test-workspace=true",
            "--no-shuffle",
            "--jobs",
            "2",
        ])
        .env_remove("CARGO_TARGET_DIR")
        .env("TMPDIR", &cm_target)
        .output()
        .expect("run live cargo mutants for break-even SLO");
    let cm_ms = cm_t0.elapsed().as_secs_f64() * 1000.0;
    let cm_code = cm_run.status.code().unwrap_or(-1);
    validate_mutation_exit_codes("cargo mutants", &[cm_code]).unwrap_or_else(|e| {
        panic!(
            "cargo-mutants failed ({e}): {}",
            String::from_utf8_lossy(&cm_run.stderr)
        )
    });

    let cm_outcomes = parse_cargo_mutants_outcomes_json(
        fs::File::open(cm_out.join("mutants.out/outcomes.json"))
            .expect("open cargo-mutants outcomes.json"),
    )
    .expect("parse cargo-mutants outcomes.json");

    let telemetry_ws = tempfile::tempdir().unwrap();
    let tcfg = TelemetryConfig {
        workspace_root: telemetry_ws.path().to_path_buf(),
        output_dir: WorkspaceRelPath::try_from("target/turtles/perf-breakeven").unwrap(),
        deployment_env: DeploymentEnvironment::Local,
        verbosity: Verbosity::<InfoLevel>::new(0, 0),
        enable_stderr: false,
    };
    let scoped = init_stage1_scoped(&tcfg).expect("init stage1 scoped");
    let diag_path = scoped.diagnostics_path().to_path_buf();
    let report_metrics = ReportMetrics::new(&scoped.meter("turtles-report"));

    let mut budgets = StandBudgetConfig::default();
    budgets.max_breakeven_median *= scale;
    budgets.max_breakeven_max *= scale;

    let eval = evaluate_and_record_stand_parity(
        &StandParityInput {
            workspace_kind: StandWorkspaceKind::SyntheticStand,
            turtles_export: &turtles_diff,
            reference_outcomes: &cm_outcomes,
            turtles_median_ms: turtles_ms,
            cargo_mutants_median_ms: cm_ms,
            turtles_max_ms: None,
            cargo_mutants_max_ms: None,
            cold_overhead_ratio: None,
            warm_run_duration_ms: None,
            scratch_disk_ratio: None,
            in_diff_duration_secs: None,
            budgets,
        },
        Some(scoped.instruments()),
        Some(&report_metrics),
    )
    .expect("perf break-even ratio & parity budget");

    scoped.shutdown();

    let records = parse_diagnostics_stream(&diag_path);
    assert_eq!(
        histogram_sample_count(
            &records,
            "turtles.run.breakeven_ratio",
            Some(("os.type", os_type_label())),
        ),
        1,
        "turtles.run.breakeven_ratio must be recorded with os.type label"
    );
    assert_eq!(
        sum_metric_counter(&records, "turtles.parity.false_caught_total", None),
        0
    );
    assert_eq!(
        hash_readonly_tree_blake3(&orig).unwrap(),
        orig_hash_before,
        "original fixture BLAKE3 hash must remain unchanged"
    );
    assert!(eval.parity.matched_sites >= 10);
    assert_eq!(eval.parity.false_caught_count, 0);
    assert!(!eval.parity.unviable_exceeds_caught);

    eprintln!(
        "perf_breakeven_ratio_against_live_cargo_mutants_and_telemetry_budget (scale={scale}x): turtles_ms={turtles_ms:.1} cargo_mutants_ms={cm_ms:.1} breakeven_ratio={:.3}x matched_sites={} caught={} unviable={}",
        eval.breakeven_median_ratio,
        eval.parity.matched_sites,
        eval.parity.turtles_caught,
        eval.parity.turtles_unviable,
    );
}
