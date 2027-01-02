mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime};

use clap_verbosity_flag::{InfoLevel, Verbosity};
use common::{
    histogram_sample_count, metric_gauge_values, parse_diagnostics_stream, slo_scale,
    sum_metric_counter,
};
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

fn assert_zero_panics_and_schema_errors(records: &[JsonValue], label: &str) {
    assert_eq!(
        sum_metric_counter(records, "turtles.panics_total", None),
        0,
        "{label} must record 0 turtles.panics_total"
    );
    assert_eq!(
        sum_metric_counter(records, "report.schema_validation.error_total", None),
        0,
        "{label} must record 0 report.schema_validation.error_total"
    );
}

fn generate_synthetic_kloc_source(fn_count: usize) -> String {
    let mut src = String::with_capacity(fn_count * 320);
    src.push_str(
        "/// Synthetic 1 kLOC benchmark fixture covering 0.4.0 operator families.\n\
         pub struct EvalInput {\n\
         \x20   pub a: i32,\n\
         \x20   pub b: i32,\n\
         \x20   pub flag: bool,\n\
         \x20   pub tag: Option<u32>,\n\
         }\n\n",
    );
    for idx in 0..fn_count {
        if idx % 8 == 0 {
            src.push_str(&format!(
                "/// Evaluates extended 0.4.0 operator families for slice {idx}.\n\
                 pub fn compute_extended_{idx}(input: &EvalInput) -> i32 {{\n\
                 \x20   let mut acc = (input.a + input.b) | (input.a & 0x0f);\n\
                 \x20   acc += 1;\n\
                 \x20   let lo = input.a.unsigned_abs().saturating_add(input.b.unsigned_abs()).min(100) as i32;\n\
                 \x20   let chosen = match acc {{\n\
                 \x20       n if input.flag && n > {idx} => n - input.a,\n\
                 \x20       0 => 1,\n\
                 \x20       _ => lo,\n\
                 \x20   }};\n\
                 \x20   let enabled = true;\n\
                 \x20   if input.tag.is_some() && enabled {{ chosen }} else {{ lo }}\n\
                 }}\n\n"
            ));
        } else {
            src.push_str(&format!(
                "/// Computes bounded delta for item {idx}.\n\
                 /// Preserves line-preserving schemata layout.\n\
                 pub fn compute_{idx}(\n\
                 \x20   a: i32,\n\
                 \x20   b: i32,\n\
                 \x20   flag: bool,\n\
                 ) -> i32 {{\n\
                 \x20   let sum = a + b;\n\
                 \x20   if flag && sum > {idx} {{\n\
                 \x20       sum - a\n\
                 \x20   }} else {{\n\
                 \x20       sum + 1\n\
                 \x20   }}\n\
                 }}\n\n"
            ));
        }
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
             pub unsafe fn helper_const_{idx}(x: i32) -> i32 {{\n\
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
             pub unsafe fn app_const_{idx}(x: i32) -> i32 {{\n\
                 unsafe {{ core_math::helper_const_{idx}(x) }}\n\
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
    let source_text = generate_synthetic_kloc_source(80);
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
    assert!(warm_out.sites().len() >= 500);
    let warm_ops: BTreeSet<&str> = warm_out
        .sites()
        .iter()
        .map(|s| s.operator.source_token())
        .collect();
    for expected_op in [
        "fn",
        "=>",
        "if",
        "cond",
        "saturating_add",
        "is_some",
        "min",
        "|".trim(),
        "+=",
        "true",
    ] {
        assert!(
            warm_ops.contains(expected_op),
            "kloc rewrite fixture missing 0.4.0 operator '{expected_op}': {warm_ops:?}"
        );
    }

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
    assert_zero_panics_and_schema_errors(&records, "perf_rewrite_per_kloc");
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
    assert_zero_panics_and_schema_errors(&records, "perf_cache_compaction");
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
                source_snippet: Some("a + b".to_owned()),
                enclosing_item_path: Some(format!("fn_{id}")),
                verdict: Verdict::Caught,
                duration_ms: 4,
                killing_test: None,
                reaching_tests: Vec::new(),
                cached: true,
                status_reason: None,
                execution_mode: ExecutionMode::SingleBuildSchemata,
                not_infected: false,
            });
        }
        let total = verdicts.total();
        let mutation_score = verdicts.mutation_score();
        let killed_including_timeout = verdicts.killed_including_timeout_score();
        let caught_over_tested = verdicts.caught_over_tested_score();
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
                test_packages: vec![],
                test_workspace: false,
                features: vec![],
                all_features: false,
                no_default_features: false,
                files: vec![],
                exclude_files: vec![],
                include_re: vec![],
                exclude_re: vec![],
                test_filters: vec![],
                exclude_tests: vec![],
                operators: vec![],
                exclude_operators: vec![],
                diff_scoped: false,
                test_targets: vec![],
                test_lib: false,
                manifest_path: None,
                weak_mutation_enabled: true,
                min_score: None,
                timeout_as_caught: false,
                extra_sibling_assets: vec![],
            },
            verdicts,
            total,
            mutation_score,
            score_formula: turtles_model::DEFAULT_SCORE_FORMULA.to_owned(),
            killed_including_timeout,
            caught_over_tested,
            skips_by_category: SkipsByCategory::default(),
            excluded_targets: ExcludedTargetsSummary::default(),
            user_exclusions: turtles_model::UserExclusionSummary::default(),
            score_series_break: None,
            declined_reason: None,
            equivalent_ids: Vec::new(),
            operator_set_digest: None,
            skip_rule_version: None,
            const_fallback: turtles_model::ConstFallbackSummary::default(),
            weak_mutation: turtles_model::WeakMutationSummary::default(),
            verification_gate: None,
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
    assert_zero_panics_and_schema_errors(&records, "perf_shard_merge");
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
        assert_zero_panics_and_schema_errors(&records, "perf_warm_cache_run");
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

const COLD_BUILD_SAMPLES: usize = 3;

fn median_f64(values: &[f64]) -> f64 {
    assert!(!values.is_empty(), "median requires at least one sample");
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    sorted[sorted.len() / 2]
}

fn check_cold_overhead_budget(ratios: &[f64], scale: f64) -> Result<f64, String> {
    let median = median_f64(ratios);
    let ceiling = 2.0 * scale;
    if median <= ceiling {
        Ok(median)
    } else {
        Err(format!(
            "cold single-build median overhead ratio {median:.3}x exceeded budget {ceiling:.1}x (samples={ratios:?})"
        ))
    }
}

#[test]
fn perf_single_build_cold_overhead_median_absorbs_jitter_and_rejects_regression() {
    // Single scheduling jitter spike is absorbed by deterministic median-of-3.
    let jittered = [1.45, 2.65, 1.55];
    let median = check_cold_overhead_budget(&jittered, 1.0)
        .expect("single jitter outlier must be absorbed by median-of-3");
    assert!((median - 1.55).abs() < 1e-9);

    // Sustained > 2.0x regression is still rejected fail-closed.
    let regressed = [2.10, 1.90, 2.40];
    let err = check_cold_overhead_budget(&regressed, 1.0)
        .expect_err("sustained > 2.0x regression must fail");
    assert!(err.contains("2.100x"));
}

#[test]
#[file_serial(perf)]
fn perf_single_build_zero_relink_and_multiworker_scratch_disk_budget() {
    let scale = slo_scale();
    let workspace = tempfile::tempdir().unwrap();
    // Include realistic const helper volume so workspace compilation dominates runtime crate size.
    seed_perf_multi_crate_workspace(workspace.path(), 120);
    let target_hash_before = hash_tree_blake3(workspace.path(), &["target", ".turtles"]);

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

    // 1. Deterministic median-of-3 paired (plain, instrumented) cold-build sampling
    //    (retries = 0, no retry-on-failure), retaining the final converged scratch build.
    let mut sample_plain_ms = Vec::with_capacity(COLD_BUILD_SAMPLES);
    let mut sample_inst_ms = Vec::with_capacity(COLD_BUILD_SAMPLES);
    let mut sample_ratios = Vec::with_capacity(COLD_BUILD_SAMPLES);
    let mut final_pruned = None;
    let mut final_mirror_disk_ratio = 0.0_f64;

    for sample_idx in 0..COLD_BUILD_SAMPLES {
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
        let plain_ms = plain_t0.elapsed().as_secs_f64() * 1000.0;
        assert!(
            plain_status.status.success(),
            "plain cargo test --no-run sample {sample_idx} failed: {}",
            String::from_utf8_lossy(&plain_status.stderr)
        );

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
        let inst_ms = inst_t0.elapsed().as_secs_f64() * 1000.0;

        let ratio = inst_ms / plain_ms.max(1.0);
        let mirror_disk_ratio = pruned.scratch.stats().disk_ratio();
        scratch_metrics.record_disk_ratio(mirror_disk_ratio);
        assert!(
            mirror_disk_ratio <= 1.0,
            "scratch mirror disk_ratio {mirror_disk_ratio:.4} exceeded 1.0 on sample {sample_idx}"
        );

        sample_plain_ms.push(plain_ms);
        sample_inst_ms.push(inst_ms);
        sample_ratios.push(ratio);
        final_mirror_disk_ratio = mirror_disk_ratio;
        final_pruned = Some(pruned);
    }

    let pruned = final_pruned.expect("final cold-build scratch");
    let mirror_disk_ratio = final_mirror_disk_ratio;
    let build_overhead_ratio = median_f64(&sample_ratios);
    let plain_build_ms = median_f64(&sample_plain_ms);
    let inst_build_ms = median_f64(&sample_inst_ms);
    scoped
        .instruments()
        .record_build_overhead_ratio(build_overhead_ratio);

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
                replacement: site.replacement.label.as_ref().to_owned(),
                source_snippet: site.source_snippet.clone(),
                enclosing_item_path: site.enclosing_item_path.clone(),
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
    assert_zero_panics_and_schema_errors(&records, "perf_single_build_and_disk");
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
        "perf_single_build_zero_relink_and_multiworker_scratch_disk_budget (scale={scale}x): samples={sample_ratios:.3?} plain_median_ms={plain_build_ms:.1} inst_median_ms={inst_build_ms:.1} median_overhead_ratio={build_overhead_ratio:.3}x mirror_disk_ratio={mirror_disk_ratio:.4} target_bytes_j1={target_bytes_jobs_1} target_bytes_j4={target_bytes_jobs_4} multiworker_ratio={multiworker_target_ratio:.4}"
    );
    if let Err(msg) = check_cold_overhead_budget(&sample_ratios, scale) {
        panic!("{msg} (plain_median={plain_build_ms:.1}ms, inst_median={inst_build_ms:.1}ms)");
    }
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
pub fn mask_bits(a: u32, b: u32) -> u32 { (a & b) | (b ^ 0x03) }
pub fn accumulate(mut total: i32, step: i32) -> i32 { total += step; total }
pub fn default_flag(off: bool) -> bool { if off { false } else { true } }
pub fn format_label(id: i32) -> String { format!("be-{id}") }
pub fn positive_opt(x: i32) -> Option<i32> { if x > 0 { Some(x) } else { None } }
pub fn pair_vec(a: i32, b: i32) -> Vec<i32> { vec![a, b] }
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

pub fn classify_tier(level: i32, boost: bool) -> i32 {
    match level {
        n if boost && n > 0 => n + 10,
        1 => 100,
        _ => -1,
    }
}

pub fn bounded_mix(a: u32, b: u32, tag: Option<u32>) -> (u32, bool, u32) {
    (a.saturating_add(b), tag.is_some(), a.min(b))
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
        assert_eq!(be_core::mask_bits(0b0110, 0b0101), 0b0110);
        assert_eq!(be_core::mask_bits(0b0000, 0b0011), 0);
        assert_eq!(be_core::accumulate(10, 4), 14);
        assert_eq!(be_core::accumulate(-2, 5), 3);
        assert!(!be_core::default_flag(true));
        assert!(be_core::default_flag(false));
        assert_eq!(be_core::format_label(9), "be-9");
        assert_eq!(be_core::positive_opt(4), Some(4));
        assert_eq!(be_core::positive_opt(0), None);
        assert_eq!(be_core::pair_vec(2, 7), vec![2, 7]);
        assert_eq!(be_engine::classify_tier(3, true), 13);
        assert_eq!(be_engine::classify_tier(3, false), -1);
        assert_eq!(be_engine::classify_tier(0, true), -1);
        assert_eq!(be_engine::classify_tier(1, false), 100);
        assert_eq!(be_engine::classify_tier(9, false), -1);
        assert_eq!(be_engine::bounded_mix(10, 3, Some(1)), (13, true, 3));
        assert_eq!(be_engine::bounded_mix(2, 9, None), (11, false, 2));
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

    let turtles_run_records = parse_diagnostics_stream(&turtles_ws.join("out/diagnostics.jsonl"));
    assert_zero_panics_and_schema_errors(&turtles_run_records, "perf_breakeven_turtles_run");

    let records = parse_diagnostics_stream(&diag_path);
    assert_zero_panics_and_schema_errors(&records, "perf_breakeven_eval");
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
    assert!(eval.parity.matched_sites >= 25);
    assert!(
        eval.parity.matched_fn_value_sites > 0,
        "expected matched_fn_value_sites > 0, got {:?}",
        eval.parity
    );
    assert!(
        eval.parity.matched_match_arm_sites > 0,
        "expected matched_match_arm_sites > 0, got {:?}",
        eval.parity
    );
    assert!(
        eval.parity.matched_match_arm_guard_sites > 0,
        "expected matched_match_arm_guard_sites > 0, got {:?}",
        eval.parity
    );
    assert_eq!(eval.parity.false_caught_count, 0);
    assert!(!eval.parity.unviable_exceeds_caught);
    assert!(eval.breakeven_median_ratio <= 0.75 * scale);

    eprintln!(
        "perf_breakeven_ratio_against_live_cargo_mutants_and_telemetry_budget (scale={scale}x): turtles_ms={turtles_ms:.1} cargo_mutants_ms={cm_ms:.1} breakeven_ratio={:.3}x matched_sites={} fn_value={} match_arm={} match_arm_guard={} caught={} unviable={}",
        eval.breakeven_median_ratio,
        eval.parity.matched_sites,
        eval.parity.matched_fn_value_sites,
        eval.parity.matched_match_arm_sites,
        eval.parity.matched_match_arm_guard_sites,
        eval.parity.turtles_caught,
        eval.parity.turtles_unviable,
    );
}

#[test]
#[file_serial(perf)]
fn perf_hot_path_reach_all_new_operator_families_zero_syscall_and_accuracy() {
    let scale = slo_scale();
    let workspace = tempfile::tempdir().unwrap();
    fs::create_dir_all(workspace.path().join("src")).unwrap();
    fs::write(
        workspace.path().join("Cargo.toml"),
        "[package]\nname = \"hot_reach_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n",
    )
    .unwrap();
    fs::write(
        workspace.path().join("src/lib.rs"),
        r#"pub mod tokio {
    #[macro_export]
    macro_rules! __perf_tokio_select {
        (biased; $p:pat = $f:expr, if $g:expr => $b:expr, else => $e:expr $(,)?) => {{
            if $g {
                let $p = $f;
                $b
            } else {
                $e
            }
        }};
    }
    pub use __perf_tokio_select as select;
}

pub fn fn_val_target(x: i32) -> String {
    format!("val-{x}")
}

pub fn match_arm_target(code: i32) -> i32 {
    match code {
        1 => 10,
        2 => 20,
        _ => -1,
    }
}

pub fn match_guard_target(x: i32, ok: bool) -> i32 {
    match x {
        n if ok && n > 0 => n + 5,
        _ => -1,
    }
}

pub fn cond_neg_target(flag: bool, x: i32) -> i32 {
    if flag {
        x + 1
    } else {
        x - 1
    }
}

pub fn method_swap_target(a: u32, b: u32, tag: Option<u32>) -> (u32, bool, u32) {
    let s = a.saturating_add(b);
    let present = tag.is_some();
    let low = a.min(b);
    (s, present, low)
}

pub fn select_arm_target(flag: bool, x: i32, y: i32) -> i32 {
    tokio::select! {
        biased;
        v = x, if flag => v + y,
        else => x - y,
    }
}

pub fn unreached_family_target(a: i32, b: i32) -> i32 {
    if a > b {
        a + b
    } else {
        a - b
    }
}

#[cfg(test)]
mod tests {
    use std::hint::black_box;

    use super::*;

    #[test]
    fn hot_loop_10k_all_new_families() {
        let mut acc = 0i64;
        for i in 0..10_000i32 {
            let s = fn_val_target(black_box(i & 7));
            acc += s.len() as i64;
            acc += i64::from(match_arm_target(black_box((i % 3) + 1)));
            acc += i64::from(match_guard_target(black_box(i & 3), (i & 1) == 0));
            acc += i64::from(cond_neg_target((i & 1) == 0, black_box(i & 7)));
            let (m1, m2, m3) = method_swap_target(black_box(5), black_box(2), Some(1));
            acc += i64::from(m1) + i64::from(m2) + i64::from(m3);
            acc += i64::from(select_arm_target((i & 1) == 0, black_box(7), black_box(3)));
        }
        assert!(acc > 0);
    }

    #[test]
    fn only_fn_value() {
        assert_eq!(fn_val_target(42), "val-42");
    }

    #[test]
    fn only_match_arm() {
        assert_eq!(match_arm_target(1), 10);
        assert_eq!(match_arm_target(2), 20);
        assert_eq!(match_arm_target(9), -1);
    }

    #[test]
    fn only_match_guard() {
        assert_eq!(match_guard_target(3, true), 8);
        assert_eq!(match_guard_target(3, false), -1);
        assert_eq!(match_guard_target(0, true), -1);
    }

    #[test]
    fn only_cond_neg() {
        assert_eq!(cond_neg_target(true, 10), 11);
        assert_eq!(cond_neg_target(false, 10), 9);
    }

    #[test]
    fn only_method_swap() {
        assert_eq!(method_swap_target(10, 3, Some(1)), (13, true, 3));
        assert_eq!(method_swap_target(2, 9, None), (11, false, 2));
    }

    #[test]
    fn only_select_arm() {
        assert_eq!(select_arm_target(true, 7, 3), 10);
        assert_eq!(select_arm_target(false, 7, 3), 4);
    }
}
"#,
    )
    .unwrap();

    let target_hash_before = hash_tree_blake3(workspace.path(), &["target", ".turtles"]);

    let telemetry_ws = tempfile::tempdir().unwrap();
    let tcfg = TelemetryConfig {
        workspace_root: telemetry_ws.path().to_path_buf(),
        output_dir: WorkspaceRelPath::try_from("target/turtles/perf-hot-reach").unwrap(),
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

    let cancel = CancellationToken::new();
    let resolved = ResolvedRunConfig::resolve(
        None,
        &CliConfigOverrides {
            jobs: Some(2),
            ..CliConfigOverrides::default()
        },
    )
    .expect("resolve config");

    let pruned = prepare_and_prune_workspace(
        workspace.path(),
        &resolved,
        &PipelineOptions::default(),
        &cancel,
        Some(&rewrite_metrics),
        Some(&scratch_metrics),
        Some(&prune_metrics),
    )
    .expect("prepare_and_prune_workspace");

    let verified = verify_baseline_and_build_reach_graph(pruned, &resolved, &cancel)
        .expect("verify_baseline_and_build_reach_graph");

    // 1. Hot-loop 10,000-iteration baseline latency stays tightly bounded (zero repeat syscalls).
    let hot_timing = verified
        .baseline
        .timings
        .iter()
        .find(|(k, _)| k.as_str().ends_with("hot_loop_10k_all_new_families"))
        .map(|(_, t)| t.baseline_duration_ms)
        .expect("hot_loop_10k_all_new_families timing");
    let max_hot_ms = (2_000.0 * scale) as u64;
    eprintln!(
        "perf_hot_path_reach_all_new_operator_families_zero_syscall_and_accuracy (scale={scale}x): hot_loop_10k_ms={hot_timing} budget_ms={max_hot_ms}"
    );
    assert!(
        hot_timing <= max_hot_ms,
        "10k hot-loop baseline duration {hot_timing}ms exceeded budget {max_hot_ms}ms"
    );

    // 2. Deduplicated per-test reach-graph attribution for all 6 new 0.4.0 operator families.
    let active_ids: BTreeSet<MutantId> = verified
        .build
        .prune
        .active_mutant_ids
        .iter()
        .copied()
        .collect();
    let family_checks: [(&str, &str, &[&str]); 6] = [
        ("fn_val_target", "only_fn_value", &["fn"]),
        ("match_arm_target", "only_match_arm", &["=>"]),
        ("match_guard_target", "only_match_guard", &["if"]),
        ("cond_neg_target", "only_cond_neg", &["cond"]),
        (
            "method_swap_target",
            "only_method_swap",
            &["saturating_add", "is_some", "min"],
        ),
        ("select_arm_target", "only_select_arm", &["+", "-"]),
    ];
    let all_single_tests: [&str; 6] = [
        "only_fn_value",
        "only_match_arm",
        "only_match_guard",
        "only_cond_neg",
        "only_method_swap",
        "only_select_arm",
    ];

    for (fn_name, expected_single, expected_ops) in family_checks {
        let matching_sites: Vec<_> = verified
            .build
            .rewrite
            .sites
            .iter()
            .filter(|s| {
                active_ids.contains(&s.id)
                    && s.enclosing_item_path.contains(fn_name)
                    && expected_ops.contains(&s.operator.source_token())
            })
            .collect();
        assert!(
            !matching_sites.is_empty(),
            "expected active sites for {fn_name} with ops {expected_ops:?}"
        );
        for site in matching_sites {
            let reached = verified.baseline.reach_graph.tests_for_mutant(site.id);
            let unique: BTreeSet<&str> = reached.iter().map(|t| t.as_str()).collect();
            assert_eq!(
                unique.len(),
                reached.len(),
                "reach-graph must deduplicate repeated hits for {fn_name} site {}",
                site.id.get()
            );
            assert!(
                reached
                    .iter()
                    .any(|t| t.as_str().ends_with("hot_loop_10k_all_new_families")),
                "{fn_name} site {} must be reached by hot_loop_10k_all_new_families, got {reached:?}",
                site.id.get()
            );
            assert!(
                reached
                    .iter()
                    .any(|t| t.as_str().ends_with(expected_single)),
                "{fn_name} site {} must be reached by {expected_single}, got {reached:?}",
                site.id.get()
            );
            for other in all_single_tests {
                if other != expected_single {
                    assert!(
                        !reached.iter().any(|t| t.as_str().ends_with(other)),
                        "{fn_name} site {} must NOT be attributed to unrelated test {other}: {reached:?}",
                        site.id.get()
                    );
                }
            }
        }
    }

    // 3. Unreached function sites have zero reach in reach_graph.
    let unreached_sites: Vec<_> = verified
        .build
        .rewrite
        .sites
        .iter()
        .filter(|s| {
            active_ids.contains(&s.id) && s.enclosing_item_path.contains("unreached_family_target")
        })
        .collect();
    assert!(!unreached_sites.is_empty());
    for site in &unreached_sites {
        assert!(
            verified
                .baseline
                .reach_graph
                .tests_for_mutant(site.id)
                .is_empty(),
            "unreached site {} must have 0 reaching tests",
            site.id.get()
        );
    }

    // 4. Execute mutants and verify Caught across all 6 new families and NoCoverage (0ms) on unreached.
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
                replacement: site.replacement.label.as_ref().to_owned(),
                source_snippet: site.source_snippet.clone(),
                enclosing_item_path: site.enclosing_item_path.clone(),
            }
        })
        .collect();

    let clock = SystemClock::new();
    let exec_result = execute_mutants_with_cache(
        &descriptors,
        &verified.baseline.reach_graph,
        &verified.baseline.timings,
        &verified.discovered_tests,
        &verified.build.scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig::from_run_config(&resolved, "perf-hot-reach"),
        &cancel,
        Some(&exec_metrics),
        None,
    )
    .expect("execute_mutants_with_cache");
    assert_eq!(exec_result.exit_code, ExitCode::MissedMutant);

    for (fn_name, _, expected_ops) in family_checks {
        let caught_for_family = exec_result.outcomes.iter().any(|o| {
            o.verdict == Verdict::Caught
                && o.enclosing_item_path
                    .as_deref()
                    .is_some_and(|p| p.contains(fn_name))
                && expected_ops.contains(&o.operator.as_str())
                && !o.reaching_tests.is_empty()
        });
        assert!(
            caught_for_family,
            "expected at least one Caught outcome for {fn_name} ({expected_ops:?})"
        );
    }

    let unreached_outcomes: Vec<_> = exec_result
        .outcomes
        .iter()
        .filter(|o| {
            o.enclosing_item_path
                .as_deref()
                .is_some_and(|p| p.contains("unreached_family_target"))
        })
        .collect();
    assert!(!unreached_outcomes.is_empty());
    for outcome in unreached_outcomes {
        assert_eq!(outcome.verdict, Verdict::NoCoverage);
        assert_eq!(outcome.duration_ms, 0);
        assert!(outcome.reaching_tests.is_empty());
    }

    drop(verified);
    scoped.shutdown();

    let records = parse_diagnostics_stream(&diag_path);
    assert_zero_panics_and_schema_errors(&records, "perf_hot_path_reach");
    assert_eq!(
        hash_tree_blake3(workspace.path(), &["target", ".turtles"]),
        target_hash_before,
        "target workspace BLAKE3 hash must remain unchanged"
    );
}

fn seed_generic_trait_and_fn_value_perf_workspace(root: &Path, extra_helper_fns: usize) {
    fs::create_dir_all(root.join("crates/core_values/src")).unwrap();
    fs::create_dir_all(root.join("crates/app_traits/src")).unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_values\", \"crates/app_traits\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/core_values/Cargo.toml"),
        "[package]\nname = \"core_values\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n",
    )
    .unwrap();

    let mut core_src = String::from(
        r#"#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonDefault(pub i32);

pub fn id_unbounded<T>(x: T) -> T {
    x
}

pub fn opt_unbounded<T>(x: T) -> Option<T> {
    Some(x)
}

pub fn res_unbounded<T, E>(x: T) -> Result<T, E> {
    Ok(x)
}

pub struct BoxedVal<T>(pub T);

impl<T: Clone> BoxedVal<T> {
    pub fn clone_inner(&self) -> T {
        self.0.clone()
    }
}

pub fn concrete_int(a: i32, b: i32) -> i32 {
    a + b
}

pub fn concrete_diff(a: i32, b: i32) -> i32 {
    a - b
}

pub fn concrete_opt_int(x: i32) -> Option<i32> {
    if x > 0 {
        Some(x + 2)
    } else {
        None
    }
}

pub fn concrete_scaled(a: i32, b: i32) -> i32 {
    (a * b) + 3
}

pub fn concrete_bounded(a: u32, b: u32) -> u32 {
    a.saturating_add(b)
}

"#,
    );
    for idx in 0..extra_helper_fns {
        core_src.push_str(&format!(
            "#[allow(dead_code)]\n\
             pub unsafe fn core_helper_const_{idx}(x: i32) -> i32 {{\n\
                 x.wrapping_add({idx})\n\
             }}\n\n"
        ));
    }
    core_src.push_str(
        r#"#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_values_checks() {
        assert_eq!(id_unbounded(NonDefault(5)), NonDefault(5));
        assert_eq!(opt_unbounded(NonDefault(6)), Some(NonDefault(6)));
        assert_eq!(res_unbounded::<NonDefault, ()>(NonDefault(7)), Ok(NonDefault(7)));
        assert_eq!(BoxedVal(NonDefault(8)).clone_inner(), NonDefault(8));
        assert_eq!(concrete_int(4, 6), 10);
        assert_eq!(concrete_diff(10, 3), 7);
        assert_eq!(concrete_opt_int(5), Some(7));
        assert_eq!(concrete_opt_int(0), None);
        assert_eq!(concrete_opt_int(-2), None);
        assert_eq!(concrete_scaled(3, 4), 15);
        assert_eq!(concrete_bounded(10, 4), 14);
    }
}
"#,
    );
    fs::write(root.join("crates/core_values/src/lib.rs"), core_src).unwrap();

    fs::write(
        root.join("crates/app_traits/Cargo.toml"),
        "[package]\nname = \"app_traits\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n\
         [dependencies]\ncore_values = { path = \"../core_values\" }\n",
    )
    .unwrap();

    let mut app_src = String::from(
        r#"use std::ops::{Add, BitAnd, BitOr, Sub};

pub trait Integer:
    Copy
    + PartialEq
    + PartialOrd
    + BitAnd<Output = Self>
    + BitOr<Output = Self>
    + Add<Output = Self>
    + Sub<Output = Self>
{
}

impl Integer for u32 {}

pub trait Float: Copy + PartialEq + PartialOrd {
    type Unsigned: Integer;
    const EXPONENT_MASK: Self::Unsigned;
    fn to_bits(self) -> Self::Unsigned;

    fn is_inf_or_nan(self) -> bool {
        (self.to_bits() & Self::EXPONENT_MASK) == Self::EXPONENT_MASK
    }

    fn three_level_mask(self, other: Self, offset: Self::Unsigned) -> bool {
        ((self.to_bits() & other.to_bits()) + offset) == Self::EXPONENT_MASK
    }

    fn sibling_rhs_eq(self, other: Self, c: Self::Unsigned, d: Self::Unsigned) -> bool {
        (self.to_bits() & other.to_bits()) == (c + d)
    }
}

impl Float for f32 {
    type Unsigned = u32;
    const EXPONENT_MASK: u32 = 0x7f80_0000;
    fn to_bits(self) -> u32 {
        f32::to_bits(self)
    }
}

pub fn eval_pipeline(a: i32, b: i32, flag: bool) -> i32 {
    let base = if flag {
        core_values::concrete_int(a, b)
    } else {
        core_values::concrete_diff(a, b)
    };
    let opt = core_values::concrete_opt_int(base).unwrap_or(0);
    core_values::concrete_scaled(opt, 2)
}

"#,
    );
    for idx in 0..extra_helper_fns.min(40) {
        app_src.push_str(&format!(
            "#[allow(dead_code)]\n\
             pub unsafe fn app_helper_const_{idx}(x: i32) -> i32 {{\n\
                 unsafe {{ core_values::core_helper_const_{idx}(x) }}\n\
             }}\n\n"
        ));
    }
    app_src.push_str(
        r#"#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_traits_and_pipeline_checks() {
        assert_eq!(<f32 as Float>::to_bits(1.0_f32), 0x3f80_0000);
        assert!(f32::INFINITY.is_inf_or_nan());
        assert!(!1.0_f32.is_inf_or_nan());
        assert!(1.0_f32.three_level_mask(2.0_f32, 0x7f80_0000));
        assert!(!1.0_f32.three_level_mask(1.0_f32, 0));
        assert!(f32::from_bits(0x0f00).sibling_rhs_eq(f32::from_bits(0x0300), 0x0200, 0x0100));
        assert!(!f32::from_bits(0x0f00).sibling_rhs_eq(f32::from_bits(0x0300), 0x0100, 0x0100));
        assert_eq!(eval_pipeline(4, 3, true), 21);
        assert_eq!(eval_pipeline(10, 4, false), 19);
        assert_eq!(eval_pipeline(2, 5, false), 3);
    }
}
"#,
    );
    fs::write(root.join("crates/app_traits/src/lib.rs"), app_src).unwrap();
}

#[test]
#[file_serial(perf)]
fn perf_generic_trait_default_and_unbounded_fn_value_slo_and_disk_budget() {
    let scale = slo_scale();
    let workspace = tempfile::tempdir().unwrap();
    // Include realistic const helper volume in the unpruned core crate so workspace
    // compilation dominates runtime injection and the incremental leaf prune pass.
    seed_generic_trait_and_fn_value_perf_workspace(workspace.path(), 2400);
    let target_hash_before = hash_tree_blake3(workspace.path(), &["target", ".turtles"]);

    // Plain `cargo test --no-run --offline` baseline on an identically seeded uninstrumented workspace.
    let plain_ws = tempfile::tempdir().unwrap();
    seed_generic_trait_and_fn_value_perf_workspace(plain_ws.path(), 2400);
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
        output_dir: WorkspaceRelPath::try_from("target/turtles/perf-trait-e0369").unwrap(),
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

    // 1. Cold single-build overhead and zero-relink (`turtles.build.overhead_ratio`)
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

    assert!(
        pruned.prune.iterations >= 1 && pruned.prune.iterations <= resolved_j1.max_prune_iterations,
        "expected bounded associated-type E0369 pruning in 1..={}, got {}",
        resolved_j1.max_prune_iterations,
        pruned.prune.iterations
    );
    assert!(
        pruned.rewrite.skips_by_category.fn_value_excluded > 0,
        "expected fn_value_excluded > 0 on unbounded generic FnValue sites"
    );

    let build_overhead_ratio = inst_build_ms / plain_build_ms.max(1.0);
    scoped
        .instruments()
        .record_build_overhead_ratio(build_overhead_ratio);
    assert!(
        build_overhead_ratio <= 2.0 * scale,
        "cold single-build overhead ratio {build_overhead_ratio:.3}x exceeded budget {:.1}x (plain={plain_build_ms:.1}ms, inst={inst_build_ms:.1}ms)",
        2.0 * scale
    );

    let mirror_disk_ratio = pruned.scratch.stats().disk_ratio();
    scratch_metrics.record_disk_ratio(mirror_disk_ratio);
    assert!(
        mirror_disk_ratio <= 1.0,
        "scratch mirror disk_ratio {mirror_disk_ratio:.4} exceeded 1.0"
    );
    assert_eq!(
        count_dirs_named(pruned.scratch.scratch_root(), "target"),
        vec![pruned.scratch.cargo_target_dir()],
        "expected exactly one <scratch>/target directory"
    );

    let target_bytes_pre = pruned
        .scratch
        .measure_target_bytes()
        .expect("measure_target_bytes pre");
    assert!(target_bytes_pre > 0);
    let binary_paths: Vec<PathBuf> = pruned
        .prune
        .compiled_test_binaries
        .iter()
        .map(|b| b.executable.clone())
        .collect();
    assert!(!binary_paths.is_empty());
    let binary_meta_pre = snapshot_binary_meta(&binary_paths);
    let active_mutants = pruned.prune.active_mutant_ids.len();
    assert!(
        active_mutants >= 20,
        "expected >= 20 active mutants, got {active_mutants}"
    );

    let verified = verify_baseline_and_build_reach_graph(pruned, &resolved_j1, &cancel)
        .expect("verify baseline");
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
                replacement: site.replacement.label.as_ref().to_owned(),
                source_snippet: site.source_snippet.clone(),
                enclosing_item_path: site.enclosing_item_path.clone(),
            }
        })
        .collect();

    let clock = SystemClock::new();
    let run_j1 = execute_mutants_with_cache(
        &descriptors,
        &verified.baseline.reach_graph,
        &verified.baseline.timings,
        &verified.discovered_tests,
        &verified.build.scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig::from_run_config(&resolved_j1, "perf-trait-j1"),
        &cancel,
        Some(&exec_metrics),
        None,
    )
    .expect("execute mutants jobs=1");
    assert_eq!(run_j1.exit_code, ExitCode::Success);
    let target_bytes_j1 = verified
        .build
        .scratch
        .measure_target_bytes()
        .expect("measure_target_bytes jobs=1");
    assert_eq!(target_bytes_j1, target_bytes_pre);
    assert_eq!(
        snapshot_binary_meta(&binary_paths),
        binary_meta_pre,
        "jobs=1 must not relink compiled test binaries"
    );

    let run_j4 = execute_mutants_with_cache(
        &descriptors,
        &verified.baseline.reach_graph,
        &verified.baseline.timings,
        &verified.discovered_tests,
        &verified.build.scratch.workspace_root(),
        &ProcessBaselineCommandRunner,
        &clock,
        &MutantRunConfig::from_run_config(&resolved_j4, "perf-trait-j4"),
        &cancel,
        Some(&exec_metrics),
        None,
    )
    .expect("execute mutants jobs=4");
    assert_eq!(run_j4.exit_code, ExitCode::Success);
    let target_bytes_j4 = verified
        .build
        .scratch
        .measure_target_bytes()
        .expect("measure_target_bytes jobs=4");
    let multiworker_target_ratio = target_bytes_j4 as f64 / target_bytes_j1 as f64;
    assert!(
        multiworker_target_ratio <= 1.0,
        "multiworker target ratio {multiworker_target_ratio:.4} exceeded 1.0"
    );
    assert_eq!(
        snapshot_binary_meta(&binary_paths),
        binary_meta_pre,
        "jobs=4 must not relink compiled test binaries"
    );
    drop(verified);
    scoped.shutdown();

    let build_records = parse_diagnostics_stream(&diag_path);
    assert_zero_panics_and_schema_errors(&build_records, "perf_trait_single_build");
    assert_eq!(
        histogram_sample_count(
            &build_records,
            "turtles.build.overhead_ratio",
            Some(("os.type", os_type_label())),
        ),
        1
    );

    // 2. Warm cache latency (`turtles.run.warm.duration_ms`) + cold total timing for breakeven proof
    let cold_t0 = Instant::now();
    let mut cold_stdout = Vec::new();
    let mut cold_stderr = Vec::new();
    let cold_code = run_from_args(
        ["turtles", "run", "--jobs", "2"],
        workspace.path(),
        &mut cold_stdout,
        &mut cold_stderr,
    );
    let cold_total_ms = cold_t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        cold_code,
        ExitCode::Success,
        "cold CLI run stderr: {}",
        String::from_utf8_lossy(&cold_stderr)
    );
    assert!(cold_stdout.is_empty());

    let cli_diag_path = workspace.path().join("target/turtles/diagnostics.jsonl");
    let cold_cli_records = parse_diagnostics_stream(&cli_diag_path);
    assert_zero_panics_and_schema_errors(&cold_cli_records, "perf_trait_cold_cli");

    let samples = if cfg!(debug_assertions) {
        3usize
    } else {
        7usize
    };
    let mut warm_hist = Histogram::<u64>::new(3).expect("hdrhistogram");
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
            "warm CLI run stderr: {}",
            String::from_utf8_lossy(&stderr)
        );
        assert!(stdout.is_empty());

        let records = parse_diagnostics_stream(&cli_diag_path);
        assert_zero_panics_and_schema_errors(&records, "perf_trait_warm_cli");
        assert_eq!(
            sum_metric_counter(
                &records,
                "turtles.cache.verdicts_total",
                Some(("result", "miss")),
            ),
            0,
            "warm run must have 0 cache misses"
        );
        assert!(
            sum_metric_counter(
                &records,
                "turtles.cache.verdicts_total",
                Some(("result", "hit")),
            ) > 0,
            "warm run must hit cache"
        );
        assert_eq!(
            histogram_sample_count(
                &records,
                "turtles.run.warm.duration_ms",
                Some(("os.type", os_type_label())),
            ),
            1
        );
        let warm_disk_ratios = metric_gauge_values(&records, "turtles.scratch.disk_ratio");
        assert!(
            !warm_disk_ratios.is_empty() && warm_disk_ratios.iter().all(|&r| r <= 1.0),
            "warm run scratch disk_ratio must be <= 1.0: {warm_disk_ratios:?}"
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
        warm_hist.record(elapsed_us).expect("record warm sample");
    }

    let (p50, p95, p99) = percentiles_ms(&warm_hist);
    assert!(
        p50 <= 1500.0 * scale,
        "warm p50 {p50:.1}ms exceeded budget {:.1}ms",
        1500.0 * scale
    );
    assert!(
        p95 <= 2500.0 * scale,
        "warm p95 {p95:.1}ms exceeded budget {:.1}ms",
        2500.0 * scale
    );
    assert!(
        p99 <= 3500.0 * scale,
        "warm p99 {p99:.1}ms exceeded budget {:.1}ms",
        3500.0 * scale
    );

    // 3. Single-build breakeven proof (`turtles.run.breakeven_ratio`)
    let seq_rebuild_lower_bound_ms = (active_mutants as f64) * plain_build_ms.max(1.0);
    assert!(
        cold_total_ms <= 0.75 * scale * seq_rebuild_lower_bound_ms,
        "cold single-build total {cold_total_ms:.1}ms exceeded 0.75x sequential rebuild lower bound ({seq_rebuild_lower_bound_ms:.1}ms * {scale}x)"
    );

    let env_cfg = StandEnvConfig::from_env();
    let cm_available = Command::new("cargo")
        .args(["mutants", "--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !cm_available && env_cfg.require_live_cargo_mutants {
        panic!(
            "TURTLES_REQUIRE_LIVE_CARGO_MUTANTS=1 is set but `cargo mutants --version` is unavailable"
        );
    }
    if cm_available {
        let tmp = tempfile::tempdir().unwrap();
        let orig = tmp.path().join("orig_trait_fixture");
        seed_generic_trait_and_fn_value_perf_workspace(&orig, 120);
        let orig_hash = hash_readonly_tree_blake3(&orig).expect("hash orig");

        let turtles_ws = tmp.path().join("turtles_ws");
        let turtles_target = tmp.path().join("turtles_target");
        copy_workspace_readonly_to_isolated_dir(&orig, &turtles_ws).expect("mirror turtles ws");

        let cm_ws = tmp.path().join("cm_ws");
        let cm_out = tmp.path().join("cm_out");
        let cm_target = tmp.path().join("cm_target");
        fs::create_dir_all(&cm_target).unwrap();
        copy_workspace_readonly_to_isolated_dir(&orig, &cm_ws).expect("mirror cm ws");

        let turtles_bin = PathBuf::from(env!("CARGO_BIN_EXE_turtles"));
        let t_start = Instant::now();
        let t_out = Command::new(&turtles_bin)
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
            .expect("run turtles for live breakeven");
        let t_ms = t_start.elapsed().as_secs_f64() * 1000.0;
        let t_code = t_out.status.code().unwrap_or(-1);
        validate_mutation_exit_codes("turtles run", &[t_code]).unwrap_or_else(|e| {
            panic!(
                "turtles failed ({e}): {}",
                String::from_utf8_lossy(&t_out.stderr)
            )
        });
        let turtles_diff: CargoMutantsDiffExport =
            serde_json::from_str(&fs::read_to_string(turtles_ws.join("out/cm-diff.json")).unwrap())
                .unwrap();

        let cm_start = Instant::now();
        let cm_out_res = Command::new("cargo")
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
            .expect("run live cargo mutants");
        let cm_ms = cm_start.elapsed().as_secs_f64() * 1000.0;
        let cm_code = cm_out_res.status.code().unwrap_or(-1);
        validate_mutation_exit_codes("cargo mutants", &[cm_code]).unwrap_or_else(|e| {
            panic!(
                "cargo-mutants failed ({e}): {}",
                String::from_utf8_lossy(&cm_out_res.stderr)
            )
        });
        let cm_outcomes = parse_cargo_mutants_outcomes_json(
            fs::File::open(cm_out.join("mutants.out/outcomes.json"))
                .expect("open cargo-mutants outcomes.json"),
        )
        .expect("parse cargo-mutants outcomes.json");

        let eval_ws = tempfile::tempdir().unwrap();
        let eval_tcfg = TelemetryConfig {
            workspace_root: eval_ws.path().to_path_buf(),
            output_dir: WorkspaceRelPath::try_from("target/turtles/perf-trait-be").unwrap(),
            deployment_env: DeploymentEnvironment::Local,
            verbosity: Verbosity::<InfoLevel>::new(0, 0),
            enable_stderr: false,
        };
        let eval_scoped = init_stage1_scoped(&eval_tcfg).expect("init eval scoped");
        let eval_diag = eval_scoped.diagnostics_path().to_path_buf();
        let report_metrics = ReportMetrics::new(&eval_scoped.meter("turtles-report"));

        let mut budgets = StandBudgetConfig::default();
        budgets.max_cold_overhead_ratio *= scale;
        budgets.max_breakeven_median *= scale;
        budgets.max_breakeven_max *= scale;

        let eval = evaluate_and_record_stand_parity(
            &StandParityInput {
                workspace_kind: StandWorkspaceKind::SyntheticStand,
                turtles_export: &turtles_diff,
                reference_outcomes: &cm_outcomes,
                turtles_median_ms: t_ms,
                cargo_mutants_median_ms: cm_ms,
                turtles_max_ms: None,
                cargo_mutants_max_ms: None,
                cold_overhead_ratio: Some(build_overhead_ratio),
                warm_run_duration_ms: Some(p50),
                scratch_disk_ratio: Some(mirror_disk_ratio),
                in_diff_duration_secs: None,
                budgets,
            },
            Some(eval_scoped.instruments()),
            Some(&report_metrics),
        )
        .expect("live cargo-mutants breakeven & parity budget");
        eval_scoped.shutdown();

        let eval_records = parse_diagnostics_stream(&eval_diag);
        assert_zero_panics_and_schema_errors(&eval_records, "perf_trait_live_parity");
        assert_eq!(
            sum_metric_counter(&eval_records, "turtles.parity.false_caught_total", None),
            0
        );
        assert_eq!(eval.parity.false_caught_count, 0);
        assert!(!eval.parity.unviable_exceeds_caught);
        assert!(eval.breakeven_median_ratio <= 0.75 * scale);
        assert_eq!(hash_readonly_tree_blake3(&orig).unwrap(), orig_hash);
    }

    assert_eq!(
        hash_tree_blake3(workspace.path(), &["target", ".turtles"]),
        target_hash_before,
        "target workspace BLAKE3 hash must remain unchanged"
    );

    eprintln!(
        "perf_generic_trait_default_and_unbounded_fn_value_slo_and_disk_budget (scale={scale}x): plain_ms={plain_build_ms:.1} inst_ms={inst_build_ms:.1} overhead_ratio={build_overhead_ratio:.3}x mirror_disk_ratio={mirror_disk_ratio:.4} multiworker_ratio={multiworker_target_ratio:.4} warm_p50={p50:.1}ms warm_p95={p95:.1}ms warm_p99={p99:.1}ms cold_total_ms={cold_total_ms:.1}"
    );
}
