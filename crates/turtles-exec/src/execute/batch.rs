//! Bounded contiguous same-binary multi-test batching, libtest failing-test
//! stdout parsing, and deterministic fastest-first winner attribution.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::Path;

use turtles_model::{CanonicalTestKey, MutantId, TestBaselineTiming};

use crate::ExecError;
use crate::baseline::DiscoveredBaselineTest;

/// Maximum number of tests grouped into a single test-binary invocation.
pub const MAX_BATCH_TESTS: usize = 16;

/// Maximum total UTF-8 byte length of argv flags and test names in a single batch.
pub const MAX_BATCH_ARGS_BYTES: usize = 8192;

/// Cumulative baseline duration ceiling (ms) for a multi-test batch so fast killers
/// are never queued behind a long chain of moderate tests.
pub const MAX_BATCH_BASELINE_MS: u64 = 250;

/// Duration-bucket spread multiplier: a test is only added to the current batch when
/// its baseline duration is `<= DURATION_BUCKET_FACTOR * max(batch_min_ms, DURATION_BUCKET_FLOOR_MS)`.
pub const DURATION_BUCKET_FACTOR: u64 = 4;

/// Minimum baseline floor (ms) used in duration-bucket spread checks so near-zero
/// tests (`0..=10ms`) batch naturally together.
pub const DURATION_BUCKET_FLOOR_MS: u64 = 10;

const MULTI_BATCH_BASE_ARGS_BYTES: usize =
    "--exact".len() + 1 + "--test-threads=1".len() + 1 + "--".len() + 1;

/// One reaching test scheduled inside a [`PlannedTestBatch`].
#[derive(Debug, Clone, Copy)]
pub(super) struct PlannedBatchTest<'a> {
    pub(super) key: &'a CanonicalTestKey,
    pub(super) discovered: &'a DiscoveredBaselineTest,
    pub(super) timing: &'a TestBaselineTiming,
    pub(super) effective_timeout_ms: u64,
}

/// A contiguous fastest-first slice of tests sharing one compiled test binary,
/// member working directory, and package name.
#[derive(Debug, Clone)]
pub(super) struct PlannedTestBatch<'a> {
    pub(super) executable: &'a Path,
    pub(super) member_dir: &'a Path,
    pub(super) package_name: &'a str,
    pub(super) tests: Vec<PlannedBatchTest<'a>>,
    pub(super) min_baseline_ms: u64,
    pub(super) total_baseline_ms: u64,
    pub(super) total_timeout_ms: u64,
    args_bytes: usize,
}

impl<'a> PlannedTestBatch<'a> {
    pub(super) fn single(first: PlannedBatchTest<'a>) -> Self {
        Self::new(first)
    }

    fn new(first: PlannedBatchTest<'a>) -> Self {
        let first_arg_bytes = MULTI_BATCH_BASE_ARGS_BYTES + first.discovered.test_name.len() + 1;
        Self {
            executable: first.discovered.executable.as_path(),
            member_dir: first.discovered.member_dir.as_path(),
            package_name: first.discovered.package_name.as_str(),
            min_baseline_ms: first.timing.baseline_duration_ms,
            total_baseline_ms: first.timing.baseline_duration_ms,
            total_timeout_ms: first.effective_timeout_ms,
            args_bytes: first_arg_bytes,
            tests: vec![first],
        }
    }

    fn can_accept(&self, next: &PlannedBatchTest<'a>) -> bool {
        if self.executable != next.discovered.executable.as_path()
            || self.member_dir != next.discovered.member_dir.as_path()
            || self.package_name != next.discovered.package_name.as_str()
        {
            return false;
        }
        if self.tests.len() >= MAX_BATCH_TESTS {
            return false;
        }
        let next_args_bytes = self
            .args_bytes
            .saturating_add(next.discovered.test_name.len())
            .saturating_add(1);
        if next_args_bytes > MAX_BATCH_ARGS_BYTES {
            return false;
        }
        let next_total_baseline = self
            .total_baseline_ms
            .saturating_add(next.timing.baseline_duration_ms);
        if next_total_baseline > MAX_BATCH_BASELINE_MS {
            return false;
        }
        let bucket_cap = DURATION_BUCKET_FACTOR
            .saturating_mul(self.min_baseline_ms.max(DURATION_BUCKET_FLOOR_MS));
        next.timing.baseline_duration_ms <= bucket_cap
    }

    fn push(&mut self, next: PlannedBatchTest<'a>) {
        self.min_baseline_ms = self.min_baseline_ms.min(next.timing.baseline_duration_ms);
        self.total_baseline_ms = self
            .total_baseline_ms
            .saturating_add(next.timing.baseline_duration_ms);
        self.total_timeout_ms = self
            .total_timeout_ms
            .saturating_add(next.effective_timeout_ms);
        self.args_bytes = self
            .args_bytes
            .saturating_add(next.discovered.test_name.len())
            .saturating_add(1);
        self.tests.push(next);
    }
}

/// Partitions fastest-first reaching tests into contiguous bounded same-binary batches.
pub(super) fn plan_same_binary_batches<'a>(
    mutant_id: MutantId,
    ordered_tests: &'a [CanonicalTestKey],
    timings: &'a BTreeMap<CanonicalTestKey, TestBaselineTiming>,
    discovered_tests: &'a BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    timeout_override_ms: Option<u64>,
) -> Result<Vec<PlannedTestBatch<'a>>, ExecError> {
    let mut batches: Vec<PlannedTestBatch<'a>> = Vec::new();

    for test_key in ordered_tests {
        let Some(timing) = timings.get(test_key) else {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "missing baseline timing for reaching test '{test_key}' on mutant {}",
                    mutant_id.get()
                ),
            });
        };
        let Some(discovered) = discovered_tests.get(test_key) else {
            return Err(ExecError::IpcContract {
                detail: format!(
                    "missing discovered test metadata for reaching test '{test_key}' on mutant {}",
                    mutant_id.get()
                ),
            });
        };
        let effective_timeout_ms = timeout_override_ms.map_or(timing.timeout_limit_ms, |cap| {
            timing.timeout_limit_ms.min(cap)
        });
        let item = PlannedBatchTest {
            key: test_key,
            discovered,
            timing,
            effective_timeout_ms,
        };

        if let Some(current) = batches.last_mut()
            && current.can_accept(&item)
        {
            current.push(item);
        } else {
            batches.push(PlannedTestBatch::new(item));
        }
    }

    Ok(batches)
}

/// Builds MSRV-safe `libtest` arguments for a single test or multi-test batch.
///
/// Multi-test batches pass `["--exact", "--test-threads=1", "--", name1, name2, ...]`
/// (never passing unstable/post-1.89 flags such as `--fail-fast`), isolating all test
/// names behind `"--"` so dash-prefixed names cannot be parsed as flags.
pub(super) fn build_batch_args(batch: &PlannedTestBatch<'_>) -> Vec<OsString> {
    if batch.tests.len() == 1 {
        let name = &batch.tests[0].discovered.test_name;
        if name.starts_with('-') {
            vec![
                OsString::from("--exact"),
                OsString::from("--"),
                OsString::from(name),
            ]
        } else {
            vec![OsString::from("--exact"), OsString::from(name)]
        }
    } else {
        let mut args = Vec::with_capacity(batch.tests.len() + 3);
        args.push(OsString::from("--exact"));
        args.push(OsString::from("--test-threads=1"));
        args.push(OsString::from("--"));
        for test in &batch.tests {
            args.push(OsString::from(&test.discovered.test_name));
        }
        args
    }
}

/// Parses failed test names from standard `libtest` stdout (`test <name> ... FAILED`
/// lines and the trailing `failures:` summary list).
pub(super) fn parse_libtest_failed_tests(stdout: &[u8]) -> BTreeSet<String> {
    let text = String::from_utf8_lossy(stdout);
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    let mut failed = BTreeSet::new();

    for line in &lines {
        if let Some(rest) = line.strip_prefix("test ")
            && let Some(name) = rest.strip_suffix(" ... FAILED")
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                failed.insert(trimmed.to_owned());
            }
        }
    }

    if let Some(last_failures_idx) = lines.iter().rposition(|line| line.trim() == "failures:") {
        let mut candidates = Vec::new();
        let mut saw_captured_header = false;
        for line in &lines[last_failures_idx + 1..] {
            let trimmed = line.trim();
            if trimmed.starts_with("test result:") {
                break;
            }
            if trimmed.starts_with("---- ") && trimmed.ends_with(" ----") {
                saw_captured_header = true;
                break;
            }
            if line.starts_with("    ")
                && !trimmed.is_empty()
                && !trimmed.contains(char::is_whitespace)
            {
                candidates.push(trimmed.to_owned());
            }
        }
        if !saw_captured_header {
            failed.extend(candidates);
        }
    }

    failed
}

/// Selects the earliest failing test in fastest-first batch order, preserving
/// deterministic fastest-first winner attribution even though `libtest` runs
/// batched tests alphabetically.
pub(super) fn select_fastest_failing_test<'a>(
    batch_tests: &[PlannedBatchTest<'a>],
    failed_names: &BTreeSet<String>,
) -> Option<(usize, &'a CanonicalTestKey)> {
    batch_tests
        .iter()
        .enumerate()
        .find(|(_, item)| failed_names.contains(&item.discovered.test_name))
        .map(|(idx, item)| (idx, item.key))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsString;
    use std::path::PathBuf;

    use turtles_model::{CanonicalTestKey, MutantId, TestBaselineTiming};

    use super::{
        MAX_BATCH_ARGS_BYTES, MAX_BATCH_TESTS, build_batch_args, parse_libtest_failed_tests,
        plan_same_binary_batches, select_fastest_failing_test,
    };
    use crate::baseline::DiscoveredBaselineTest;

    fn mid(raw: u32) -> MutantId {
        MutantId::try_from(raw).unwrap()
    }

    fn tkey(name: &str) -> CanonicalTestKey {
        CanonicalTestKey::from_parts("demo", "lib", "demo", name).unwrap()
    }

    fn make_disc(
        key: &CanonicalTestKey,
        bin: &str,
        pkg: &str,
        test_name: &str,
    ) -> DiscoveredBaselineTest {
        DiscoveredBaselineTest {
            key: key.clone(),
            package_name: pkg.to_owned(),
            executable: PathBuf::from(bin),
            member_dir: PathBuf::from("/scratch/ws"),
            test_name: test_name.to_owned(),
        }
    }

    fn make_timing(
        key: &CanonicalTestKey,
        baseline_ms: u64,
        timeout_ms: u64,
    ) -> TestBaselineTiming {
        TestBaselineTiming {
            test_key: key.clone(),
            baseline_duration_ms: baseline_ms,
            timeout_limit_ms: timeout_ms,
        }
    }

    #[test]
    fn groups_contiguous_same_binary_tests_and_splits_on_binary_and_duration_buckets() {
        let k1 = tkey("t_fast_1");
        let k2 = tkey("t_fast_2");
        let k3 = tkey("t_other_bin");
        let k4 = tkey("t_fast_3");
        let k5 = tkey("t_slow");

        let ordered = vec![k1.clone(), k2.clone(), k3.clone(), k4.clone(), k5.clone()];
        let timings = BTreeMap::from([
            (k1.clone(), make_timing(&k1, 5, 5_000)),
            (k2.clone(), make_timing(&k2, 12, 5_000)),
            (k3.clone(), make_timing(&k3, 15, 5_000)),
            (k4.clone(), make_timing(&k4, 18, 5_000)),
            (k5.clone(), make_timing(&k5, 120, 5_000)),
        ]);
        let discovered = BTreeMap::from([
            (k1.clone(), make_disc(&k1, "/bin/a", "demo", "t_fast_1")),
            (k2.clone(), make_disc(&k2, "/bin/a", "demo", "t_fast_2")),
            (k3.clone(), make_disc(&k3, "/bin/b", "demo", "t_other_bin")),
            (k4.clone(), make_disc(&k4, "/bin/a", "demo", "t_fast_3")),
            (k5.clone(), make_disc(&k5, "/bin/a", "demo", "t_slow")),
        ]);

        let batches =
            plan_same_binary_batches(mid(1), &ordered, &timings, &discovered, None).unwrap();
        // Batch 0: [k1, k2] (/bin/a, 5+12=17ms)
        // Batch 1: [k3] (/bin/b, interrupts contiguity!)
        // Batch 2: [k4] (/bin/a, 18ms)
        // Batch 3: [k5] (/bin/a, 120ms > 4*18=72ms -> split!)
        assert_eq!(batches.len(), 4);
        assert_eq!(batches[0].tests.len(), 2);
        assert_eq!(batches[0].total_baseline_ms, 17);
        assert_eq!(batches[0].total_timeout_ms, 10_000);
        assert_eq!(
            build_batch_args(&batches[0]),
            vec![
                OsString::from("--exact"),
                OsString::from("--test-threads=1"),
                OsString::from("--"),
                OsString::from("t_fast_1"),
                OsString::from("t_fast_2"),
            ]
        );
        assert_eq!(batches[1].tests.len(), 1);
        assert_eq!(batches[2].tests.len(), 1);
        assert_eq!(batches[3].tests.len(), 1);
    }

    #[test]
    fn enforces_max_batch_tests_max_args_bytes_and_dash_prefixed_isolation() {
        // 1. MAX_BATCH_TESTS cap (20 fast tests -> 16 + 4)
        let mut ordered = Vec::new();
        let mut timings = BTreeMap::new();
        let mut discovered = BTreeMap::new();
        for i in 0..20 {
            let name = format!("t_{i:02}");
            let k = tkey(&name);
            timings.insert(k.clone(), make_timing(&k, 2, 5_000));
            discovered.insert(k.clone(), make_disc(&k, "/bin/a", "demo", &name));
            ordered.push(k);
        }
        let batches =
            plan_same_binary_batches(mid(1), &ordered, &timings, &discovered, None).unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].tests.len(), MAX_BATCH_TESTS);
        assert_eq!(batches[1].tests.len(), 4);

        // 2. MAX_BATCH_ARGS_BYTES cap (3 valid keys x ~3.5 KiB > 8192 B budget)
        let long_a = format!("a_{}", "x".repeat(3_500));
        let long_b = format!("b_{}", "y".repeat(3_500));
        let long_c = format!("c_{}", "z".repeat(3_500));
        let ka = tkey(&long_a);
        let kb = tkey(&long_b);
        let kc = tkey(&long_c);
        let long_ordered = vec![ka.clone(), kb.clone(), kc.clone()];
        let long_timings = BTreeMap::from([
            (ka.clone(), make_timing(&ka, 1, 5_000)),
            (kb.clone(), make_timing(&kb, 1, 5_000)),
            (kc.clone(), make_timing(&kc, 1, 5_000)),
        ]);
        let long_disc = BTreeMap::from([
            (ka.clone(), make_disc(&ka, "/bin/a", "demo", &long_a)),
            (kb.clone(), make_disc(&kb, "/bin/a", "demo", &long_b)),
            (kc.clone(), make_disc(&kc, "/bin/a", "demo", &long_c)),
        ]);
        let long_batches =
            plan_same_binary_batches(mid(1), &long_ordered, &long_timings, &long_disc, None)
                .unwrap();
        assert_eq!(long_batches.len(), 2);
        assert!(long_batches[0].args_bytes <= MAX_BATCH_ARGS_BYTES);
        assert!(long_batches[1].args_bytes <= MAX_BATCH_ARGS_BYTES);

        // 3. Dash-prefixed single test name gets isolated after `--`
        let dash_key = tkey("-dash_test");
        let dash_timings = BTreeMap::from([(dash_key.clone(), make_timing(&dash_key, 1, 5_000))]);
        let dash_disc = BTreeMap::from([(
            dash_key.clone(),
            make_disc(&dash_key, "/bin/a", "demo", "-dash_test"),
        )]);
        let dash_batches = plan_same_binary_batches(
            mid(1),
            std::slice::from_ref(&dash_key),
            &dash_timings,
            &dash_disc,
            None,
        )
        .unwrap();
        assert_eq!(
            build_batch_args(&dash_batches[0]),
            vec![
                OsString::from("--exact"),
                OsString::from("--"),
                OsString::from("-dash_test"),
            ]
        );
    }

    #[test]
    fn parses_libtest_failures_and_attributes_fastest_first_winner_over_alphabetical_order() {
        let k_fast_z = tkey("tests::z_fast");
        let k_slow_a = tkey("tests::a_slow");
        let ordered = vec![k_fast_z.clone(), k_slow_a.clone()];
        let timings = BTreeMap::from([
            (k_fast_z.clone(), make_timing(&k_fast_z, 4, 5_000)),
            (k_slow_a.clone(), make_timing(&k_slow_a, 12, 5_000)),
        ]);
        let discovered = BTreeMap::from([
            (
                k_fast_z.clone(),
                make_disc(&k_fast_z, "/bin/a", "demo", "tests::z_fast"),
            ),
            (
                k_slow_a.clone(),
                make_disc(&k_slow_a, "/bin/a", "demo", "tests::a_slow"),
            ),
        ]);
        let batches =
            plan_same_binary_batches(mid(1), &ordered, &timings, &discovered, None).unwrap();
        assert_eq!(batches.len(), 1);

        // libtest executes alphabetically (`a_slow` before `z_fast`), both fail.
        let stdout = b"\
running 2 tests\r\n\
test tests::a_slow ... FAILED\r\n\
test tests::z_fast ... FAILED\r\n\
\r\n\
failures:\r\n\
\r\n\
---- tests::a_slow stdout ----\r\n\
    fake_indented_line\r\n\
thread 'tests::a_slow' panicked at src/lib.rs:10:5:\r\n\
\r\n\
failures:\r\n\
    tests::a_slow\r\n\
    tests::z_fast\r\n\
\r\n\
test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 5 filtered out\r\n";

        let failed = parse_libtest_failed_tests(stdout);
        assert_eq!(
            failed,
            BTreeSet::from(["tests::a_slow".to_owned(), "tests::z_fast".to_owned()])
        );
        // Fastest-first attribution MUST select `z_fast` (index 0), not `a_slow` (index 1).
        let (idx, winner) = select_fastest_failing_test(&batches[0].tests, &failed).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(winner, &k_fast_z);

        // Truncated/malformed output without matching test names returns None (triggers fallback).
        let truncated = b"failures:\n---- tests::a_slow stdout ----\n    ignored_line\n";
        let truncated_failed = parse_libtest_failed_tests(truncated);
        assert!(truncated_failed.is_empty());
        assert_eq!(
            select_fastest_failing_test(&batches[0].tests, &truncated_failed),
            None
        );
    }
}
