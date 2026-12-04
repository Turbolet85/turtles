use std::collections::BTreeSet;
use std::fs;

use proptest::prelude::*;
use turtles_model::{
    EquivalentEntry, EquivalentsLedger, PruneResplicer, Rfc3339Utc, WorkspaceRelPath,
};
use turtles_rewrite::{
    DiffScope, RewriteError, RewriteTargetRoot, WorkspaceFilter, WorkspaceResplicer,
    WorkspaceRewriteConfig, WorkspaceRewriteOutcome, scan_workspace_active_sites,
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
