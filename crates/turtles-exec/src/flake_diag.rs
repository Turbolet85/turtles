//! Deterministic cross-file single-test concurrency-flake anomaly detection.
//!
//! Operates strictly over live-executed (`!cached`) `Verdict::Caught` outcomes
//! from concurrent (`-j > 1`) mutant runs and emits non-mutating advisory
//! `tracing::warn!(target: "turtles_exec::flake_diag", ...)` diagnostics without
//! altering verdicts, exit codes, `report.json`, `outcomes.jsonl`, or cache keys.

use std::collections::{BTreeMap, BTreeSet};

use tracing::warn;
use turtles_model::{
    CanonicalTestKey, DEFAULT_MAX_DIAGNOSTIC_BYTES, OutcomeRecord, Verdict, WorkspaceRelPath,
    sanitize_diagnostic_fragment,
};

use crate::os_type_label;

/// Minimum discovered baseline tests required before cross-file flake detection activates,
/// eliminating false positives on single-test workspaces.
pub const FLAKE_SUSPECT_MIN_BASELINE_TESTS: usize = 2;

/// Minimum live-executed `Verdict::Caught` mutants required before flake detection activates.
pub const FLAKE_SUSPECT_MIN_CAUGHT_MUTANTS: usize = 4;

/// Minimum live-executed `Verdict::Caught` kills attributed to one test to qualify as suspect.
pub const FLAKE_SUSPECT_MIN_KILLS_BY_TEST: usize = 4;

/// Minimum distinct workspace-relative source files across which one test killed mutants.
pub const FLAKE_SUSPECT_MIN_DISTINCT_FILES: usize = 3;

/// Minimum fraction (`killed_mutants / total_caught_mutants`) required to flag a suspect test.
pub const FLAKE_SUSPECT_KILL_RATIO_THRESHOLD: f64 = 0.50;

/// Threshold configuration for [`detect_concurrency_flake_suspects`].
#[derive(Debug, Clone, PartialEq)]
pub struct FlakeDiagConfig {
    pub min_baseline_tests: usize,
    pub min_caught_mutants: usize,
    pub min_kills_by_test: usize,
    pub min_distinct_files: usize,
    pub kill_ratio_threshold: f64,
}

impl Default for FlakeDiagConfig {
    fn default() -> Self {
        Self {
            min_baseline_tests: FLAKE_SUSPECT_MIN_BASELINE_TESTS,
            min_caught_mutants: FLAKE_SUSPECT_MIN_CAUGHT_MUTANTS,
            min_kills_by_test: FLAKE_SUSPECT_MIN_KILLS_BY_TEST,
            min_distinct_files: FLAKE_SUSPECT_MIN_DISTINCT_FILES,
            kill_ratio_threshold: FLAKE_SUSPECT_KILL_RATIO_THRESHOLD,
        }
    }
}

/// Deterministic summary of a single test suspected of concurrency-induced cross-file kills.
#[derive(Debug, Clone, PartialEq)]
pub struct FlakeSuspect {
    pub test_key: CanonicalTestKey,
    pub killed_mutants: usize,
    pub total_caught_mutants: usize,
    pub distinct_files: usize,
    pub kill_ratio: f64,
}

/// Deterministically identifies tests that killed an anomalous fraction of live-executed
/// caught mutants across multiple distinct source files.
pub fn detect_concurrency_flake_suspects(
    outcomes: &[OutcomeRecord],
    baseline_tests_total: usize,
    config: &FlakeDiagConfig,
) -> Vec<FlakeSuspect> {
    if baseline_tests_total < config.min_baseline_tests {
        return Vec::new();
    }

    let mut total_live_caught = 0usize;
    let mut by_test: BTreeMap<&CanonicalTestKey, (usize, BTreeSet<&WorkspaceRelPath>)> =
        BTreeMap::new();

    for rec in outcomes {
        if rec.cached || rec.verdict != Verdict::Caught {
            continue;
        }
        total_live_caught += 1;
        if let Some(ref killing_test) = rec.killing_test {
            let entry = by_test
                .entry(killing_test)
                .or_insert_with(|| (0, BTreeSet::new()));
            entry.0 += 1;
            entry.1.insert(&rec.file);
        }
    }

    if total_live_caught == 0 || total_live_caught < config.min_caught_mutants {
        return Vec::new();
    }

    let mut suspects = Vec::new();
    for (test_key, (killed_mutants, files)) in by_test {
        let distinct_files = files.len();
        let kill_ratio = (killed_mutants as f64) / (total_live_caught as f64);
        if killed_mutants >= config.min_kills_by_test
            && distinct_files >= config.min_distinct_files
            && kill_ratio >= config.kill_ratio_threshold
        {
            suspects.push(FlakeSuspect {
                test_key: test_key.clone(),
                killed_mutants,
                total_caught_mutants: total_live_caught,
                distinct_files,
                kill_ratio,
            });
        }
    }

    suspects.sort_by(|a, b| {
        b.kill_ratio
            .total_cmp(&a.kill_ratio)
            .then_with(|| b.distinct_files.cmp(&a.distinct_files))
            .then_with(|| a.test_key.cmp(&b.test_key))
    });

    suspects
}

/// Emits allowlisted, host-scrubbed advisory `WARN` events for every detected [`FlakeSuspect`].
pub fn emit_concurrency_flake_warnings(
    suspects: &[FlakeSuspect],
    run_id: &str,
    jobs: usize,
    total_mutants: u64,
    worker_tmp_confined: bool,
) {
    for suspect in suspects {
        let clean_key =
            sanitize_diagnostic_fragment(suspect.test_key.as_str(), DEFAULT_MAX_DIAGNOSTIC_BYTES);
        warn!(
            target: "turtles_exec::flake_diag",
            run_id = %run_id,
            "os.type" = os_type_label(),
            stage = "flake_diagnostic",
            reason = "cross_file_single_test_collision",
            jobs = jobs as u64,
            total_mutants,
            count = suspect.killed_mutants as u64,
            worker_tmp_confined,
            flake_suspect_test_key = %clean_key,
            flake_suspect_kill_ratio = suspect.kill_ratio,
            "possible concurrency flake: '{}' killed {}/{} mutants across {} files under -j {}; re-run with --jobs 1 to verify",
            clean_key,
            suspect.killed_mutants,
            suspect.total_caught_mutants,
            suspect.distinct_files,
            jobs,
        );
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use turtles_model::{
        CanonicalTestKey, ExecutionMode, Fingerprint, MutantId, OUTCOME_SCHEMA_VERSION,
        OutcomeRecord, Verdict, WorkspaceRelPath, sanitize_diagnostic_fragment,
    };

    use super::{
        FLAKE_SUSPECT_KILL_RATIO_THRESHOLD, FLAKE_SUSPECT_MIN_BASELINE_TESTS,
        FLAKE_SUSPECT_MIN_CAUGHT_MUTANTS, FLAKE_SUSPECT_MIN_DISTINCT_FILES,
        FLAKE_SUSPECT_MIN_KILLS_BY_TEST, FlakeDiagConfig, FlakeSuspect,
        detect_concurrency_flake_suspects, emit_concurrency_flake_warnings,
    };

    fn key(raw: &str) -> CanonicalTestKey {
        CanonicalTestKey::try_from(raw).unwrap()
    }

    fn make_outcome(
        id: u32,
        file: &str,
        verdict: Verdict,
        cached: bool,
        killer: Option<&str>,
    ) -> OutcomeRecord {
        OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: Some(MutantId::try_from(id).unwrap()),
            fingerprint: Fingerprint::try_from("a".repeat(64)).unwrap(),
            cache_key: None,
            file: WorkspaceRelPath::try_from(file).unwrap(),
            line: id,
            column: Some(1),
            end_line: Some(id),
            end_column: Some(5),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            source_snippet: Some("a + b".to_owned()),
            enclosing_item_path: Some("demo::f".to_owned()),
            verdict,
            duration_ms: 5,
            killing_test: killer.map(key),
            reaching_tests: Vec::new(),
            cached,
            status_reason: None,
            execution_mode: ExecutionMode::SingleBuildSchemata,
            not_infected: false,
        }
    }

    #[test]
    fn below_threshold_and_cached_or_single_test_workspaces_stay_silent() {
        let cfg = FlakeDiagConfig::default();
        assert_eq!(cfg.min_baseline_tests, FLAKE_SUSPECT_MIN_BASELINE_TESTS);
        assert_eq!(cfg.min_caught_mutants, FLAKE_SUSPECT_MIN_CAUGHT_MUTANTS);
        assert_eq!(cfg.min_kills_by_test, FLAKE_SUSPECT_MIN_KILLS_BY_TEST);
        assert_eq!(cfg.min_distinct_files, FLAKE_SUSPECT_MIN_DISTINCT_FILES);
        assert_eq!(cfg.kill_ratio_threshold, FLAKE_SUSPECT_KILL_RATIO_THRESHOLD);

        let killer = "demo::lib::demo::tests::shared_collider";
        let four_across_three = vec![
            make_outcome(1, "src/a.rs", Verdict::Caught, false, Some(killer)),
            make_outcome(2, "src/b.rs", Verdict::Caught, false, Some(killer)),
            make_outcome(3, "src/c.rs", Verdict::Caught, false, Some(killer)),
            make_outcome(4, "src/a.rs", Verdict::Caught, false, Some(killer)),
        ];

        // 1. Single-test workspace (baseline_tests_total = 1) must stay silent.
        assert!(detect_concurrency_flake_suspects(&four_across_three, 1, &cfg).is_empty());

        // 2. Fewer than 4 live caught mutants stays silent.
        assert!(detect_concurrency_flake_suspects(&four_across_three[..3], 2, &cfg).is_empty());

        // 3. Cached-only caught outcomes are excluded from live total and suspect counts.
        let cached_only: Vec<OutcomeRecord> = four_across_three
            .iter()
            .cloned()
            .map(|mut rec| {
                rec.cached = true;
                rec
            })
            .collect();
        assert!(detect_concurrency_flake_suspects(&cached_only, 3, &cfg).is_empty());

        // 4. Fewer than 3 distinct files stays silent.
        let two_files = vec![
            make_outcome(1, "src/a.rs", Verdict::Caught, false, Some(killer)),
            make_outcome(2, "src/a.rs", Verdict::Caught, false, Some(killer)),
            make_outcome(3, "src/b.rs", Verdict::Caught, false, Some(killer)),
            make_outcome(4, "src/b.rs", Verdict::Caught, false, Some(killer)),
        ];
        assert!(detect_concurrency_flake_suspects(&two_files, 2, &cfg).is_empty());

        // 5. Ratio strictly below 0.50 (4/9) stays silent.
        let mut below_ratio = four_across_three.clone();
        for idx in 5..=9 {
            below_ratio.push(make_outcome(
                idx,
                "src/d.rs",
                Verdict::Caught,
                false,
                Some("demo::lib::demo::tests::other"),
            ));
        }
        assert!(detect_concurrency_flake_suspects(&below_ratio, 2, &cfg).is_empty());
    }

    #[test]
    fn exact_boundary_triggers_and_sorts_multiple_suspects_deterministically() {
        let cfg = FlakeDiagConfig::default();
        let k_a = "demo::lib::demo::tests::a_collider";
        let k_b = "demo::lib::demo::tests::b_collider";

        // Exact lower boundary: 2 baseline tests, 4/4 caught across 3 files.
        let boundary_4_of_4 = vec![
            make_outcome(1, "src/a.rs", Verdict::Caught, false, Some(k_a)),
            make_outcome(2, "src/b.rs", Verdict::Caught, false, Some(k_a)),
            make_outcome(3, "src/c.rs", Verdict::Caught, false, Some(k_a)),
            make_outcome(4, "src/a.rs", Verdict::Caught, false, Some(k_a)),
            make_outcome(5, "src/d.rs", Verdict::Missed, false, None),
        ];
        assert_eq!(
            detect_concurrency_flake_suspects(&boundary_4_of_4, 2, &cfg),
            vec![FlakeSuspect {
                test_key: key(k_a),
                killed_mutants: 4,
                total_caught_mutants: 4,
                distinct_files: 3,
                kill_ratio: 1.0,
            }]
        );

        // Exact 0.50 tie between two suspects: b_collider spans 4 files, a_collider spans 3 files -> b_collider first.
        let mut tie_distinct_files = vec![
            make_outcome(1, "src/a.rs", Verdict::Caught, false, Some(k_a)),
            make_outcome(2, "src/b.rs", Verdict::Caught, false, Some(k_a)),
            make_outcome(3, "src/c.rs", Verdict::Caught, false, Some(k_a)),
            make_outcome(4, "src/a.rs", Verdict::Caught, false, Some(k_a)),
            make_outcome(5, "src/a.rs", Verdict::Caught, false, Some(k_b)),
            make_outcome(6, "src/b.rs", Verdict::Caught, false, Some(k_b)),
            make_outcome(7, "src/c.rs", Verdict::Caught, false, Some(k_b)),
            make_outcome(8, "src/d.rs", Verdict::Caught, false, Some(k_b)),
        ];
        let ordered = detect_concurrency_flake_suspects(&tie_distinct_files, 3, &cfg);
        assert_eq!(ordered.len(), 2);
        assert_eq!(ordered[0].test_key, key(k_b));
        assert_eq!(ordered[0].distinct_files, 4);
        assert_eq!(ordered[0].kill_ratio, 0.50);
        assert_eq!(ordered[1].test_key, key(k_a));
        assert_eq!(ordered[1].distinct_files, 3);
        assert_eq!(ordered[1].kill_ratio, 0.50);

        // Exact tie on both ratio and distinct_files breaks deterministically by test_key ascending.
        tie_distinct_files[7].file = WorkspaceRelPath::try_from("src/a.rs").unwrap();
        let key_tie = detect_concurrency_flake_suspects(&tie_distinct_files, 3, &cfg);
        assert_eq!(key_tie.len(), 2);
        assert_eq!(key_tie[0].test_key, key(k_a));
        assert_eq!(key_tie[1].test_key, key(k_b));

        // Emit path runs cleanly and sanitizes fragments.
        emit_concurrency_flake_warnings(&key_tie, "run-flake", 2, 8, true);
        let scrubbed = sanitize_diagnostic_fragment("\x1b[31mdemo::test\x1b[0m\n", 256);
        assert_eq!(scrubbed, "demo::test");
        assert!(!scrubbed.contains('\x1b'));
    }
}
