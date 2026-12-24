use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::Arc;

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::reader::MetricReader;
use opentelemetry_sdk::metrics::{ManualReader, SdkMeterProvider};
use proptest::prelude::*;
use turtles_model::{
    EquivalentEntry, EquivalentsLedger, ExcludeFilePattern, ExcludeRegexPattern,
    PreviewExclusionReason, PruneResplicer, Rfc3339Utc, WorkspaceRelPath,
};
use turtles_rewrite::{
    DiffScope, RewriteError, RewriteMetrics, RewriteTargetRoot, WorkspaceFilter,
    WorkspaceResplicer, WorkspaceRewriteConfig, WorkspaceRewriteOutcome,
    preview_workspace_mutations, scan_workspace_active_sites,
};

fn rel(raw: &str) -> WorkspaceRelPath {
    WorkspaceRelPath::try_from(raw).unwrap()
}

#[test]
fn diff_scoped_rewrite_preserves_fingerprints_and_splices_only_changed_lines() {
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();

    let lib_src = "\
pub fn first(a: i32, b: i32) -> i32 {
    a + b
}

pub fn second(a: i32, b: i32) -> i32 {
    a * b
}
";
    fs::write(ws.path().join("src/lib.rs"), lib_src).unwrap();

    let targets = vec![RewriteTargetRoot {
        package_name: "demo".to_owned(),
        root_file: rel("src/lib.rs"),
    }];
    let cfg = WorkspaceRewriteConfig::default();

    // Baseline read-only scan to capture canonical fingerprints before filtering.
    let scan = scan_workspace_active_sites(ws.path(), &targets, &cfg).unwrap();
    assert_eq!(scan.scanned_files, vec![rel("src/lib.rs")]);
    assert_eq!(
        fs::read_to_string(ws.path().join("src/lib.rs")).unwrap(),
        lib_src
    );

    let second_sites_baseline: Vec<_> = scan
        .sites
        .iter()
        .filter(|s| s.enclosing_item_path == "second")
        .collect();
    assert!(!second_sites_baseline.is_empty());

    // Diff touches only line 6 (`a * b` inside `second`), using CRLF line endings.
    let diff_crlf = concat!(
        "diff --git a/src/lib.rs b/src/lib.rs\r\n",
        "index 1111111..2222222 100644\r\n",
        "--- a/src/lib.rs\r\n",
        "+++ b/src/lib.rs\r\n",
        "@@ -5,3 +5,3 @@ pub fn second\r\n",
        " pub fn second(a: i32, b: i32) -> i32 {\r\n",
        "-    a - b\r\n",
        "+    a * b\r\n",
        " }\r\n",
    );
    let scope = DiffScope::parse_str(diff_crlf).unwrap();

    let outcome = WorkspaceResplicer::rewrite_workspace_filtered(
        ws.path(),
        &targets,
        &cfg,
        &WorkspaceFilter {
            files: None,
            diff_scope: Some(scope),
            equivalents: None,
            max_mutants: None,
            ..WorkspaceFilter::default()
        },
        None,
    )
    .unwrap();

    let WorkspaceRewriteOutcome::Ready {
        mut resplicer,
        summary,
    } = outcome
    else {
        panic!("expected Ready outcome");
    };

    assert!(summary.out_of_diff_count > 0);
    assert!(summary.equivalent_matches.is_empty());
    assert!(!summary.sites.is_empty());
    assert!(
        summary
            .sites
            .iter()
            .all(|site| site.enclosing_item_path == "second")
    );

    // Fingerprints and site_occurrence_index match the unfiltered full-file scan identically.
    let filtered_fps: BTreeSet<_> = summary
        .sites
        .iter()
        .map(|s| s.fingerprint.clone())
        .collect();
    let baseline_second_fps: BTreeSet<_> = second_sites_baseline
        .iter()
        .map(|s| s.fingerprint.clone())
        .collect();
    assert_eq!(filtered_fps, baseline_second_fps);

    // Resplicing one remaining active site must NOT re-enable the out-of-diff `first` sites.
    let one_disabled: BTreeSet<_> = [summary.sites[0].id].into_iter().collect();
    let respliced = resplicer.resplice_disabled(&one_disabled).unwrap();
    assert_eq!(respliced.active_mutant_ids.len() + 1, summary.sites.len());
}

#[test]
fn line_shift_preserves_fingerprint_and_equivalents_ledger_suppresses_pre_splice() {
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();

    let orig = "pub fn compute(x: i32, y: i32) -> i32 {\n    x + y\n}\n";
    fs::write(ws.path().join("src/lib.rs"), orig).unwrap();

    let targets = vec![RewriteTargetRoot {
        package_name: "demo".to_owned(),
        root_file: rel("src/lib.rs"),
    }];
    let cfg = WorkspaceRewriteConfig::default();

    let scan_before = scan_workspace_active_sites(ws.path(), &targets, &cfg).unwrap();
    assert!(scan_before.sites.len() >= 2);
    let target_fp = scan_before.sites[0].fingerprint.clone();

    // Prepend 25 comment lines; fingerprint must stay identical.
    let mut shifted = String::new();
    for i in 0..25 {
        shifted.push_str(&format!("// padding line {i}\n"));
    }
    shifted.push_str(orig);
    fs::write(ws.path().join("src/lib.rs"), &shifted).unwrap();

    let scan_after = scan_workspace_active_sites(ws.path(), &targets, &cfg).unwrap();
    assert!(scan_after.fingerprints.contains(&target_fp));

    let mut ledger = EquivalentsLedger::empty();
    ledger
        .upsert(EquivalentEntry {
            fingerprint: target_fp.clone(),
            reason: "proved equivalent after refactor".to_owned(),
            marked_at: Rfc3339Utc::try_from("2026-12-04T00:00:00Z").unwrap(),
            file: Some(rel("src/lib.rs")),
            package: Some("demo".to_owned()),
            operator: Some("+".to_owned()),
        })
        .unwrap();

    let outcome = WorkspaceResplicer::rewrite_workspace_filtered(
        ws.path(),
        &targets,
        &cfg,
        &WorkspaceFilter {
            files: None,
            diff_scope: None,
            equivalents: Some(ledger),
            max_mutants: None,
            ..WorkspaceFilter::default()
        },
        None,
    )
    .unwrap();

    let WorkspaceRewriteOutcome::Ready { summary, .. } = outcome else {
        panic!("expected Ready outcome");
    };

    assert_eq!(summary.equivalent_matches.len(), 1);
    assert_eq!(summary.equivalent_matches[0].site.fingerprint, target_fp);
    assert_eq!(
        summary.equivalent_matches[0].reason,
        "proved equivalent after refactor"
    );
    assert!(summary.sites.iter().all(|s| s.fingerprint != target_fp));
    assert_eq!(summary.sites.len() + 1, scan_after.sites.len());
}

#[test]
fn max_mutants_declines_pre_splice_without_mutating_scratch_files() {
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();

    let src = "pub fn ops(a: i32, b: i32) -> i32 {\n    (a + b) * (a - b)\n}\n";
    fs::write(ws.path().join("src/lib.rs"), src).unwrap();

    let targets = vec![RewriteTargetRoot {
        package_name: "demo".to_owned(),
        root_file: rel("src/lib.rs"),
    }];
    let cfg = WorkspaceRewriteConfig::default();

    let outcome = WorkspaceResplicer::rewrite_workspace_filtered(
        ws.path(),
        &targets,
        &cfg,
        &WorkspaceFilter {
            files: None,
            diff_scope: None,
            equivalents: None,
            max_mutants: Some(1),
            ..WorkspaceFilter::default()
        },
        None,
    )
    .unwrap();

    let WorkspaceRewriteOutcome::Declined {
        reason,
        max_mutants,
        candidate_sites,
        equivalent_matches,
        ..
    } = outcome
    else {
        panic!("expected Declined outcome");
    };

    assert_eq!(max_mutants, 1);
    assert!(candidate_sites.len() > 1);
    assert!(equivalent_matches.is_empty());
    assert!(reason.contains("exceeds max_mutants 1"));

    // Pre-splice decline MUST leave scratch file untouched byte-for-byte.
    assert_eq!(
        fs::read_to_string(ws.path().join("src/lib.rs")).unwrap(),
        src
    );
}

#[test]
fn diff_parser_rejects_traversal_and_control_bytes() {
    let bad = "--- a/src/lib.rs\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n";
    assert!(matches!(
        DiffScope::parse_str(bad),
        Err(RewriteError::InvalidDiffPath { .. })
    ));
}

#[test]
fn file_scope_filter_restricts_splicing_preserves_fingerprints_and_intersects_diff_and_equivalents()
{
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();

    let lib_src = "\
pub mod math;
pub const LIB_CONST: i32 = 1 + 2;
pub fn lib_fn(a: i32, b: i32) -> i32 {
    a + b
}
#[cfg(test)]
mod lib_tests {
    #[test]
    fn t() {}
}
";
    let math_src = "\
pub const MATH_CONST: i32 = 3 + 4;
pub fn math_add(a: i32, b: i32) -> i32 {
    a + b
}
pub fn math_mul(a: i32, b: i32) -> i32 {
    a * b
}
#[cfg(test)]
mod math_tests {
    #[test]
    fn t() {}
}
";
    fs::write(ws.path().join("src/lib.rs"), lib_src).unwrap();
    fs::write(ws.path().join("src/math.rs"), math_src).unwrap();

    let targets = vec![RewriteTargetRoot {
        package_name: "demo".to_owned(),
        root_file: rel("src/lib.rs"),
    }];
    let cfg = WorkspaceRewriteConfig::default();

    let baseline_scan = scan_workspace_active_sites(ws.path(), &targets, &cfg).unwrap();
    let baseline_math_sites: Vec<_> = baseline_scan
        .sites
        .iter()
        .filter(|s| s.file == rel("src/math.rs"))
        .cloned()
        .collect();
    assert!(!baseline_math_sites.is_empty());

    // File scope only: only src/math.rs is spliced; src/lib.rs stays untouched and its skips/tests are excluded.
    let math_only = BTreeSet::from([rel("src/math.rs")]);
    let outcome = WorkspaceResplicer::rewrite_workspace_filtered(
        ws.path(),
        &targets,
        &cfg,
        &WorkspaceFilter {
            files: Some(math_only.clone()),
            diff_scope: None,
            equivalents: None,
            max_mutants: None,
            ..WorkspaceFilter::default()
        },
        None,
    )
    .unwrap();
    let WorkspaceRewriteOutcome::Ready { summary, .. } = outcome else {
        panic!("expected Ready outcome");
    };
    assert_eq!(summary.rewritten_files, vec![rel("src/math.rs")]);
    assert_eq!(
        fs::read_to_string(ws.path().join("src/lib.rs")).unwrap(),
        lib_src
    );
    assert_eq!(summary.skips_by_category.const_context, 1);
    assert_eq!(summary.excluded_inline_test_items, 1);
    let math_fps: BTreeSet<_> = summary
        .sites
        .iter()
        .map(|s| s.fingerprint.clone())
        .collect();
    let expected_math_fps: BTreeSet<_> = baseline_math_sites
        .iter()
        .map(|s| s.fingerprint.clone())
        .collect();
    assert_eq!(math_fps, expected_math_fps);

    // Restore files and test combined file-scope + diff-scope + equivalents intersection.
    fs::write(ws.path().join("src/lib.rs"), lib_src).unwrap();
    fs::write(ws.path().join("src/math.rs"), math_src).unwrap();

    let diff_text = concat!(
        "--- a/src/math.rs\n",
        "+++ b/src/math.rs\n",
        "@@ -2,3 +2,3 @@ pub fn math_add\n",
        " pub fn math_add(a: i32, b: i32) -> i32 {\n",
        "-    a - b\n",
        "+    a + b\n",
        " }\n",
    );
    let diff_scope = DiffScope::parse_str(diff_text).unwrap();

    let add_sites: Vec<_> = baseline_math_sites
        .iter()
        .filter(|s| s.enclosing_item_path == "math_add")
        .collect();
    assert!(add_sites.len() >= 2);
    let suppressed_fp = add_sites[0].fingerprint.clone();
    let mut ledger = EquivalentsLedger::empty();
    ledger
        .upsert(EquivalentEntry {
            fingerprint: suppressed_fp.clone(),
            reason: "proved equivalent".to_owned(),
            marked_at: Rfc3339Utc::try_from("2026-12-04T00:00:00Z").unwrap(),
            file: Some(rel("src/math.rs")),
            package: Some("demo".to_owned()),
            operator: Some("+".to_owned()),
        })
        .unwrap();

    let combined = WorkspaceResplicer::rewrite_workspace_filtered(
        ws.path(),
        &targets,
        &cfg,
        &WorkspaceFilter {
            files: Some(math_only),
            diff_scope: Some(diff_scope),
            equivalents: Some(ledger),
            max_mutants: None,
            ..WorkspaceFilter::default()
        },
        None,
    )
    .unwrap();
    let WorkspaceRewriteOutcome::Ready {
        summary: combined_summary,
        ..
    } = combined
    else {
        panic!("expected Ready outcome");
    };
    assert_eq!(combined_summary.rewritten_files, vec![rel("src/math.rs")]);
    assert_eq!(combined_summary.equivalent_matches.len(), 1);
    assert!(
        combined_summary
            .sites
            .iter()
            .all(|s| s.file == rel("src/math.rs")
                && s.enclosing_item_path == "math_add"
                && s.fingerprint != suppressed_fp)
    );
    assert_eq!(combined_summary.sites.len() + 1, add_sites.len());
    // Out-of-file-scope sites in src/lib.rs are NOT double-counted as out_of_diff_count.
    let mul_sites_count = baseline_math_sites
        .iter()
        .filter(|s| s.enclosing_item_path == "math_mul")
        .count();
    assert_eq!(combined_summary.out_of_diff_count, mul_sites_count as u64);
}

#[derive(Debug, Clone)]
struct TestMetricReader(Arc<ManualReader>);

impl MetricReader for TestMetricReader {
    fn register_pipeline(&self, pipeline: std::sync::Weak<opentelemetry_sdk::metrics::Pipeline>) {
        self.0.register_pipeline(pipeline);
    }

    fn collect(&self, rm: &mut ResourceMetrics) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0.collect(rm)
    }

    fn force_flush(&self) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0.force_flush()
    }

    fn shutdown_with_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0.shutdown_with_timeout(timeout)
    }

    fn temporality(
        &self,
        kind: opentelemetry_sdk::metrics::InstrumentKind,
    ) -> opentelemetry_sdk::metrics::Temporality {
        self.0.temporality(kind)
    }
}

fn collect_skips_by_category_label(reader: &TestMetricReader) -> BTreeMap<String, u64> {
    let mut rm = ResourceMetrics::default();
    reader.collect(&mut rm).unwrap();
    let mut counts = BTreeMap::new();
    for metric in rm.scope_metrics().flat_map(|sm| sm.metrics()) {
        if metric.name() != "turtles.rewrite.skips_total" {
            continue;
        }
        if let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data() {
            for dp in sum.data_points() {
                for kv in dp.attributes() {
                    if kv.key.as_str() == "category" {
                        *counts.entry(kv.value.as_str().into_owned()).or_insert(0) += dp.value();
                    }
                }
            }
        }
    }
    counts
}

#[test]
fn negative_exclusions_and_readonly_preview_compose_with_file_diff_and_equivalents() {
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src/generated")).unwrap();

    let lib_src = "\
pub mod generated;
pub mod core;
pub fn root_keep(a: i32, b: i32) -> i32 {
    a + b
}
";
    let gen_src = "\
pub fn gen_calc(a: i32, b: i32) -> i32 {
    a * b
}
";
    let core_src = "\
pub fn legacy_skip(a: i32, b: i32) -> i32 {
    a - b
}
pub fn active_add(a: i32, b: i32) -> i32 {
    a + b
}
pub fn out_of_diff_fn(a: i32, b: i32) -> i32 {
    a * b
}
";
    fs::write(ws.path().join("src/lib.rs"), lib_src).unwrap();
    fs::write(ws.path().join("src/generated/mod.rs"), gen_src).unwrap();
    fs::write(ws.path().join("src/core.rs"), core_src).unwrap();

    let targets = vec![RewriteTargetRoot {
        package_name: "demo".to_owned(),
        root_file: rel("src/lib.rs"),
    }];
    let cfg = WorkspaceRewriteConfig::default();

    let scan = scan_workspace_active_sites(ws.path(), &targets, &cfg).unwrap();
    let active_add_sites: Vec<_> = scan
        .sites
        .iter()
        .filter(|s| s.file == rel("src/core.rs") && s.enclosing_item_path == "active_add")
        .collect();
    assert!(active_add_sites.len() >= 2);
    let eq_fp = active_add_sites[0].fingerprint.clone();

    let mut ledger = EquivalentsLedger::empty();
    ledger
        .upsert(EquivalentEntry {
            fingerprint: eq_fp.clone(),
            reason: "proved equivalent".to_owned(),
            marked_at: Rfc3339Utc::try_from("2026-12-06T00:00:00Z").unwrap(),
            file: Some(rel("src/core.rs")),
            package: Some("demo".to_owned()),
            operator: Some("+".to_owned()),
        })
        .unwrap();

    // Diff covers src/generated/mod.rs lines 1..=3 and src/core.rs lines 1..=6 (legacy_skip and active_add, excluding out_of_diff_fn).
    let diff_text = concat!(
        "--- a/src/generated/mod.rs\n",
        "+++ b/src/generated/mod.rs\n",
        "@@ -0,0 +1,3 @@\n",
        "+pub fn gen_calc(a: i32, b: i32) -> i32 {\n",
        "+    a * b\n",
        "+}\n",
        "--- a/src/core.rs\n",
        "+++ b/src/core.rs\n",
        "@@ -0,0 +1,6 @@\n",
        "+pub fn legacy_skip(a: i32, b: i32) -> i32 {\n",
        "+    a - b\n",
        "+}\n",
        "+pub fn active_add(a: i32, b: i32) -> i32 {\n",
        "+    a + b\n",
        "+}\n",
    );
    let diff_scope = DiffScope::parse_str(diff_text).unwrap();

    let filter = WorkspaceFilter {
        files: Some(BTreeSet::from([
            rel("src/generated/mod.rs"),
            rel("src/core.rs"),
        ])),
        exclude_files: vec![ExcludeFilePattern::try_from("src/generated/**").unwrap()],
        include_re: Vec::new(),
        exclude_re: vec![ExcludeRegexPattern::try_from("^demo::legacy_").unwrap()],
        diff_scope: Some(diff_scope),
        equivalents: Some(ledger),
        max_mutants: Some(10),
    };

    // 1. Read-only preview computes exact intersection with zero disk writes.
    let preview = preview_workspace_mutations(ws.path(), &targets, &cfg, &filter).unwrap();
    assert_eq!(preview.in_scope_files, vec![rel("src/core.rs")]);
    assert_eq!(preview.excluded_files, vec![rel("src/generated/mod.rs")]);
    assert_eq!(preview.user_exclusions.files_excluded, 1);
    assert!(preview.user_exclusions.file_sites_excluded >= 2);
    assert!(preview.user_exclusions.regex_sites_excluded >= 2);
    assert!(!preview.would_decline);
    assert!(preview.declined_reason.is_none());
    assert!(
        preview
            .excluded_sites
            .iter()
            .any(|s| s.reason == PreviewExclusionReason::ExcludeFile)
    );
    assert!(
        preview
            .excluded_sites
            .iter()
            .any(|s| s.reason == PreviewExclusionReason::ExcludeRe)
    );
    assert!(
        preview
            .excluded_sites
            .iter()
            .any(|s| s.reason == PreviewExclusionReason::Equivalent)
    );
    assert_eq!(preview.candidate_sites.len() + 1, active_add_sites.len());
    assert!(
        preview
            .candidate_sites
            .iter()
            .all(|s| s.enclosing_item_path == "active_add" && s.fingerprint != eq_fp)
    );

    // Target files untouched byte-for-byte after preview.
    assert_eq!(
        fs::read_to_string(ws.path().join("src/lib.rs")).unwrap(),
        lib_src
    );
    assert_eq!(
        fs::read_to_string(ws.path().join("src/generated/mod.rs")).unwrap(),
        gen_src
    );
    assert_eq!(
        fs::read_to_string(ws.path().join("src/core.rs")).unwrap(),
        core_src
    );

    // Preview with max_mutants = 0 reports would_decline = true without erroring or writing.
    let mut declining_filter = filter.clone();
    declining_filter.max_mutants = Some(0);
    let declined_preview =
        preview_workspace_mutations(ws.path(), &targets, &cfg, &declining_filter).unwrap();
    assert!(declined_preview.would_decline);
    assert!(declined_preview.declined_reason.is_some());

    // 2. Rewrite with identical filter emits closed-enum OTel `exclude_file` and `exclude_re` labels only.
    let reader = TestMetricReader(Arc::new(ManualReader::builder().build()));
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-rewrite-test");
    let metrics = RewriteMetrics::new(&meter);

    let outcome = WorkspaceResplicer::rewrite_workspace_filtered(
        ws.path(),
        &targets,
        &cfg,
        &filter,
        Some(&metrics),
    )
    .unwrap();
    let WorkspaceRewriteOutcome::Ready { summary, .. } = outcome else {
        panic!("expected Ready outcome");
    };
    assert_eq!(summary.rewritten_files, vec![rel("src/core.rs")]);
    assert_eq!(summary.user_exclusions, preview.user_exclusions);
    assert_eq!(summary.sites.len(), preview.candidate_sites.len());

    let skip_labels = collect_skips_by_category_label(&reader);
    assert_eq!(
        skip_labels.get("exclude_file").copied(),
        Some(summary.user_exclusions.file_sites_excluded)
    );
    assert_eq!(
        skip_labels.get("exclude_re").copied(),
        Some(summary.user_exclusions.regex_sites_excluded)
    );
    for key in skip_labels.keys() {
        assert!(
            !key.contains("generated") && !key.contains("legacy_"),
            "OTel label must never contain raw user pattern: {key}"
        );
    }
}

#[test]
fn diff_scoped_preview_restricts_inventory_exclusions_and_per_file_skips() {
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();

    // Untouched file with skips, an --exclude-file match, and an --exclude-re match.
    let untouched_src = "\
pub const UNTOUCHED_CONST: i32 = 1 + 2;
pub fn legacy_untouched(a: i32, b: i32) -> i32 {
    unsafe { a + b }
}
";
    // Touched file containing both out-of-diff skips/regex-excluded fn and in-diff skips/candidate fn.
    let active_src = "\
pub const OLD_CONST: i32 = 1 + 2;
pub fn legacy_old(a: i32, b: i32) -> i32 {
    a - b
}
pub fn active_fn(a: i32, b: i32) -> i32 {
    let guarded = unsafe { a + b };
    guarded + 1
}
pub fn legacy_new(a: i32, b: i32) -> i32 {
    a * b
}
";
    let lib_src = "\
pub mod untouched;
pub mod active;
pub const ROOT_CONST: i32 = 5 + 6;
pub fn root_fn(a: i32, b: i32) -> i32 {
    a + b
}
";
    fs::write(ws.path().join("src/lib.rs"), lib_src).unwrap();
    fs::write(ws.path().join("src/untouched.rs"), untouched_src).unwrap();
    fs::write(ws.path().join("src/active.rs"), active_src).unwrap();

    let targets = vec![RewriteTargetRoot {
        package_name: "demo".to_owned(),
        root_file: rel("src/lib.rs"),
    }];
    let cfg = WorkspaceRewriteConfig::default();

    // Diff touches only lines 5..=11 of src/active.rs (`active_fn` with unsafe block + `legacy_new`).
    // Lines 1..=4 of src/active.rs (`OLD_CONST` and `legacy_old`), plus src/lib.rs and src/untouched.rs, are out-of-diff.
    let diff_text = concat!(
        "--- a/src/active.rs\n",
        "+++ b/src/active.rs\n",
        "@@ -4,0 +5,7 @@ pub fn active_fn\n",
        "+pub fn active_fn(a: i32, b: i32) -> i32 {\n",
        "+    let guarded = unsafe { a + b };\n",
        "+    guarded + 1\n",
        "+}\n",
        "+pub fn legacy_new(a: i32, b: i32) -> i32 {\n",
        "+    a * b\n",
        "+}\n",
    );
    let diff_scope = DiffScope::parse_str(diff_text).unwrap();

    let filter = WorkspaceFilter {
        files: None,
        exclude_files: vec![ExcludeFilePattern::try_from("src/untouched.rs").unwrap()],
        include_re: Vec::new(),
        exclude_re: vec![ExcludeRegexPattern::try_from("legacy_").unwrap()],
        diff_scope: Some(diff_scope),
        equivalents: None,
        max_mutants: None,
    };

    let preview = preview_workspace_mutations(ws.path(), &targets, &cfg, &filter).unwrap();
    // Only src/active.rs is in the active diff.
    assert_eq!(preview.in_scope_files, vec![rel("src/active.rs")]);
    // src/untouched.rs is outside the diff, so it must NOT appear in excluded_files or files_excluded.
    assert!(preview.excluded_files.is_empty());
    assert_eq!(preview.user_exclusions.files_excluded, 0);
    assert_eq!(preview.user_exclusions.file_sites_excluded, 0);

    // Only `legacy_new` (in-diff) is counted in regex exclusions; `legacy_old` (out-of-diff) and `legacy_untouched` are excluded by diff first.
    assert!(preview.user_exclusions.regex_sites_excluded >= 2);
    assert!(
        preview
            .excluded_sites
            .iter()
            .all(|s| s.site.file == rel("src/active.rs")
                && s.site.enclosing_item_path == "legacy_new"
                && s.reason == PreviewExclusionReason::ExcludeRe)
    );

    // Only the in-diff unsafe block in src/active.rs is counted; OLD_CONST, ROOT_CONST, and UNTOUCHED_CONST are excluded.
    assert_eq!(preview.skips_by_category.unsafe_block, 1);
    assert_eq!(preview.skips_by_category.const_context, 0);
    assert_eq!(preview.skips_by_category.total(), 1);
    assert_eq!(preview.skips_by_file.len(), 1);
    assert_eq!(
        preview.skips_by_file.get(&rel("src/active.rs")),
        Some(&preview.skips_by_category)
    );

    // Only `active_fn`'s `guarded + 1` candidate sites remain.
    assert!(!preview.candidate_sites.is_empty());
    assert!(
        preview
            .candidate_sites
            .iter()
            .all(|s| s.file == rel("src/active.rs") && s.enclosing_item_path == "active_fn")
    );

    // Verify full parity with rewrite_workspace_filtered.
    let outcome =
        WorkspaceResplicer::rewrite_workspace_filtered(ws.path(), &targets, &cfg, &filter, None)
            .unwrap();
    let WorkspaceRewriteOutcome::Ready { summary, .. } = outcome else {
        panic!("expected Ready outcome");
    };
    assert_eq!(summary.skips_by_category, preview.skips_by_category);
    assert_eq!(summary.user_exclusions, preview.user_exclusions);
    assert_eq!(summary.sites.len(), preview.candidate_sites.len());
}

proptest! {
    #[test]
    fn diff_scope_crlf_and_lf_parse_identically_and_match_exact_added_lines(
        start_line in 1u32..=200u32,
        added_count in 1u32..=10u32,
    ) {
        let mut lf = format!(
            "--- a/src/prop.rs\n+++ b/src/prop.rs\n@@ -{start_line},0 +{start_line},{added_count} @@\n"
        );
        for i in 0..added_count {
            lf.push_str(&format!("+let v_{i} = {i};\n"));
        }
        let crlf = lf.replace('\n', "\r\n");

        let scope_lf = DiffScope::parse_str(&lf).unwrap();
        let scope_crlf = DiffScope::parse_str(&crlf).unwrap();
        prop_assert_eq!(&scope_lf, &scope_crlf);
        prop_assert_eq!(scope_lf.changed_line_count(), added_count as usize);

        let path = rel("src/prop.rs");
        let end_line = start_line + added_count - 1;
        prop_assert!(scope_lf.matches_line_range(&path, start_line, end_line));
        if start_line > 1 {
            prop_assert!(!scope_lf.matches_line_range(&path, 1, start_line - 1));
        }
        prop_assert!(!scope_lf.matches_line_range(&path, end_line + 1, end_line + 5));
    }
}

#[test]
fn mnemonic_diff_prefixes_and_include_re_compose_with_exclude_re_and_telemetry() {
    let ws = tempfile::tempdir().unwrap();
    fs::create_dir_all(ws.path().join("src/a")).unwrap();
    let lib_src = "pub mod a;\n";
    let mod_src = "\
pub fn allow_keep(x: i32, y: i32) -> i32 { x + y }
pub fn allow_drop(x: i32, y: i32) -> i32 { x - y }
pub fn outside_fn(x: i32, y: i32) -> i32 { x * y }
";
    fs::write(ws.path().join("src/lib.rs"), lib_src).unwrap();
    fs::write(ws.path().join("src/a/mod.rs"), mod_src).unwrap();

    let targets = vec![RewriteTargetRoot {
        package_name: "demo".to_owned(),
        root_file: rel("src/lib.rs"),
    }];
    let cfg = WorkspaceRewriteConfig::default();

    let diff = DiffScope::parse_str(concat!(
        "diff --git i/src/a/mod.rs w/src/a/mod.rs\n",
        "--- i/src/a/mod.rs\n",
        "+++ w/src/a/mod.rs\n",
        "@@ -0,0 +1,3 @@\n",
        "+pub fn allow_keep(x: i32, y: i32) -> i32 { x + y }\n",
        "+pub fn allow_drop(x: i32, y: i32) -> i32 { x - y }\n",
        "+pub fn outside_fn(x: i32, y: i32) -> i32 { x * y }\n",
    ))
    .unwrap();
    let filter = WorkspaceFilter {
        files: None,
        exclude_files: Vec::new(),
        include_re: vec![turtles_model::IncludeRegexPattern::try_from("^demo::allow_").unwrap()],
        exclude_re: vec![ExcludeRegexPattern::try_from("allow_drop$").unwrap()],
        diff_scope: Some(diff),
        equivalents: None,
        max_mutants: None,
    };

    let reader = TestMetricReader(Arc::new(ManualReader::builder().build()));
    let provider = SdkMeterProvider::builder()
        .with_reader(reader.clone())
        .build();
    let meter = provider.meter("turtles-rewrite-test");
    let metrics = RewriteMetrics::new(&meter);

    let outcome = WorkspaceResplicer::rewrite_workspace_filtered(
        ws.path(),
        &targets,
        &cfg,
        &filter,
        Some(&metrics),
    )
    .unwrap();
    let WorkspaceRewriteOutcome::Ready { summary, .. } = outcome else {
        panic!("expected Ready outcome");
    };
    assert_eq!(summary.diff_matched_files, 1);
    assert!(summary.user_exclusions.include_re_sites_excluded > 0);
    assert!(summary.user_exclusions.regex_sites_excluded > 0);
    assert!(
        summary
            .sites
            .iter()
            .all(|s| s.enclosing_item_path == "allow_keep")
    );
    let labels = collect_skips_by_category_label(&reader);
    assert_eq!(
        labels.get("include_re").copied(),
        Some(summary.user_exclusions.include_re_sites_excluded)
    );
    for key in labels.keys() {
        assert!(!key.contains("allow_"));
    }
}
