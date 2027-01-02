//! Bounded binary-grouped same-binary multi-test batching, adaptive soft-probe
//! timeout budgeting, libtest stdout parsing, and deterministic fastest-first
//! winner attribution.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::Path;

use turtles_model::{CanonicalTestKey, MutantId, TestBaselineTiming, TimeoutMultiplier};

use crate::ExecError;
use crate::baseline::DiscoveredBaselineTest;

/// Maximum number of tests grouped into a single test-binary invocation.
pub const MAX_BATCH_TESTS: usize = 64;

/// Maximum cross-OS UTF-8 byte length of executable path, quoting overhead, argv flags,
/// and test names in a single multi-test batch (strictly below Windows `CreateProcessW`'s
/// 32,767-char limit and Unix `ARG_MAX` with >= 8 KiB headroom).
pub const MAX_BATCH_ARGS_BYTES: usize = 24 * 1024;

/// Cumulative baseline duration ceiling (ms) for a multi-test batch so fast killers
/// are never queued behind a long chain of moderate tests.
pub const MAX_BATCH_BASELINE_MS: u64 = 250;

/// Duration-bucket spread multiplier: a test is only added to the current batch when
/// its baseline duration is `<= DURATION_BUCKET_FACTOR * max(batch_min_ms, DURATION_BUCKET_FLOOR_MS)`.
pub const DURATION_BUCKET_FACTOR: u64 = 4;

/// Minimum baseline floor (ms) used in duration-bucket spread checks so near-zero
/// tests (`0..=10ms`) batch naturally together.
pub const DURATION_BUCKET_FLOOR_MS: u64 = 10;

/// Maximum per-batch `libtest` `--test-threads=<N>` concurrency for Tier 2 slow batches.
pub const MAX_PARALLEL_TEST_THREADS: usize = 8;

/// Adaptive soft-probe timeout floor (ms) applied to initial multi-test batches.
/// Isolated single-test confirmation always uses the full `effective_timeout_ms`.
pub const ADAPTIVE_SOFT_TIMEOUT_FLOOR_MS: u64 = 1_000;

/// Adaptive soft-probe timeout floor (ms) applied to recursive bisect sub-batches.
/// Isolated single-test confirmation always uses the full `effective_timeout_ms`.
pub const ADAPTIVE_BISECT_FLOOR_MS: u64 = 250;

/// Conservative per-test quoting and separator overhead in argv byte accounting.
const ARG_QUOTE_OVERHEAD_BYTES: usize = 3;

/// Conservative executable path quoting and separator overhead in argv byte accounting.
const EXE_QUOTE_OVERHEAD_BYTES: usize = 4;

fn multi_batch_base_args_bytes(test_threads: usize) -> usize {
    "--exact".len() + 1 + format!("--test-threads={test_threads}").len() + 1 + "--".len() + 1
}

fn executable_base_args_bytes(executable: &Path, test_threads: usize) -> usize {
    executable
        .as_os_str()
        .len()
        .saturating_add(EXE_QUOTE_OVERHEAD_BYTES)
        .saturating_add(multi_batch_base_args_bytes(test_threads))
}

/// Computes bounded `--test-threads=<N>` concurrency for a planned test batch.
///
/// Tier 1 fast fail-fast batches, single-test invocations, `-j 1`, and single-CPU hosts
/// strictly use `--test-threads=1`. Tier 2 slow multi-test batches under `jobs >= 2` and
/// `available_cpus >= 2` use bounded parallelism (`>= 2` up to `MAX_PARALLEL_TEST_THREADS`
/// and `batch_len`) scaled by `available_cpus / effective_workers` to avoid oversubscription.
pub(super) fn compute_batch_test_threads(
    jobs: usize,
    effective_workers: usize,
    available_cpus: usize,
    batch_len: usize,
    is_slow_tier: bool,
) -> usize {
    if !is_slow_tier || batch_len <= 1 || jobs <= 1 || available_cpus <= 1 {
        return 1;
    }
    let per_worker = available_cpus / effective_workers.max(1);
    let upper = available_cpus.min(MAX_PARALLEL_TEST_THREADS);
    per_worker.max(2).min(upper).min(batch_len)
}

/// One reaching test scheduled inside a [`PlannedTestBatch`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct PlannedBatchTest<'a> {
    pub(crate) ordered_index: usize,
    pub(crate) key: &'a CanonicalTestKey,
    pub(crate) discovered: &'a DiscoveredBaselineTest,
    pub(crate) timing: &'a TestBaselineTiming,
    pub(crate) effective_timeout_ms: u64,
}

/// A bounded slice of tests sharing one compiled test binary, member working directory,
/// and package name.
#[derive(Debug, Clone)]
pub(crate) struct PlannedTestBatch<'a> {
    pub(crate) executable: &'a Path,
    pub(crate) member_dir: &'a Path,
    pub(crate) package_name: &'a str,
    pub(crate) tests: Vec<PlannedBatchTest<'a>>,
    pub(crate) min_baseline_ms: u64,
    pub(crate) max_baseline_ms: u64,
    pub(crate) total_baseline_ms: u64,
    pub(crate) sum_timeout_ms: u64,
    pub(crate) max_single_timeout_ms: u64,
    pub(crate) total_timeout_ms: u64,
    pub(crate) test_threads: usize,
    pub(crate) is_slow_tier: bool,
    args_bytes: usize,
}

impl<'a> PlannedTestBatch<'a> {
    pub(crate) fn single(first: PlannedBatchTest<'a>) -> Self {
        let is_slow_tier = first.timing.baseline_duration_ms > MAX_BATCH_BASELINE_MS;
        Self::new(first, 1, is_slow_tier)
    }

    /// Constructs a finalized multi-test bisect sub-batch using `soft_floor_ms`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_slice_with_floor(
        tests: &[PlannedBatchTest<'a>],
        jobs: usize,
        effective_workers: usize,
        available_cpus: usize,
        timeout_multiplier: TimeoutMultiplier,
        is_slow_tier: bool,
        soft_floor_ms: u64,
    ) -> Self {
        debug_assert!(!tests.is_empty());
        let reserved = if is_slow_tier {
            MAX_PARALLEL_TEST_THREADS
        } else {
            1
        };
        let mut batch = Self::new(tests[0], reserved, is_slow_tier);
        for &item in &tests[1..] {
            batch.push(item);
        }
        batch.finalize_schedule_with_floor(
            jobs,
            effective_workers,
            available_cpus,
            timeout_multiplier,
            soft_floor_ms,
        );
        batch
    }

    fn new(
        first: PlannedBatchTest<'a>,
        reserved_threads_for_budget: usize,
        is_slow_tier: bool,
    ) -> Self {
        let first_arg_bytes = executable_base_args_bytes(
            first.discovered.executable.as_path(),
            reserved_threads_for_budget,
        )
        .saturating_add(first.discovered.test_name.len())
        .saturating_add(ARG_QUOTE_OVERHEAD_BYTES);
        Self {
            executable: first.discovered.executable.as_path(),
            member_dir: first.discovered.member_dir.as_path(),
            package_name: first.discovered.package_name.as_str(),
            min_baseline_ms: first.timing.baseline_duration_ms,
            max_baseline_ms: first.timing.baseline_duration_ms,
            total_baseline_ms: first.timing.baseline_duration_ms,
            sum_timeout_ms: first.effective_timeout_ms,
            max_single_timeout_ms: first.effective_timeout_ms,
            total_timeout_ms: first.effective_timeout_ms.max(1),
            test_threads: 1,
            is_slow_tier,
            args_bytes: first_arg_bytes,
            tests: vec![first],
        }
    }

    fn can_accept_fast(&self, next: &PlannedBatchTest<'a>) -> bool {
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
            .saturating_add(ARG_QUOTE_OVERHEAD_BYTES);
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

    fn can_accept_slow(&self, next: &PlannedBatchTest<'a>) -> bool {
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
            .saturating_add(ARG_QUOTE_OVERHEAD_BYTES);
        if next_args_bytes > MAX_BATCH_ARGS_BYTES {
            return false;
        }
        let bucket_cap = DURATION_BUCKET_FACTOR
            .saturating_mul(self.min_baseline_ms.max(DURATION_BUCKET_FLOOR_MS));
        next.timing.baseline_duration_ms <= bucket_cap
    }

    fn push(&mut self, next: PlannedBatchTest<'a>) {
        self.min_baseline_ms = self.min_baseline_ms.min(next.timing.baseline_duration_ms);
        self.max_baseline_ms = self.max_baseline_ms.max(next.timing.baseline_duration_ms);
        self.total_baseline_ms = self
            .total_baseline_ms
            .saturating_add(next.timing.baseline_duration_ms);
        self.sum_timeout_ms = self
            .sum_timeout_ms
            .saturating_add(next.effective_timeout_ms);
        self.max_single_timeout_ms = self.max_single_timeout_ms.max(next.effective_timeout_ms);
        self.total_timeout_ms = self.sum_timeout_ms;
        self.args_bytes = self
            .args_bytes
            .saturating_add(next.discovered.test_name.len())
            .saturating_add(ARG_QUOTE_OVERHEAD_BYTES);
        self.tests.push(next);
    }

    fn finalize_schedule(
        &mut self,
        jobs: usize,
        effective_workers: usize,
        available_cpus: usize,
        timeout_multiplier: TimeoutMultiplier,
    ) {
        self.finalize_schedule_with_floor(
            jobs,
            effective_workers,
            available_cpus,
            timeout_multiplier,
            ADAPTIVE_SOFT_TIMEOUT_FLOOR_MS,
        );
    }

    fn finalize_schedule_with_floor(
        &mut self,
        jobs: usize,
        effective_workers: usize,
        available_cpus: usize,
        timeout_multiplier: TimeoutMultiplier,
        floor_ms: u64,
    ) {
        self.test_threads = compute_batch_test_threads(
            jobs,
            effective_workers,
            available_cpus,
            self.tests.len(),
            self.is_slow_tier,
        );
        self.args_bytes = executable_base_args_bytes(self.executable, self.test_threads)
            .saturating_add(
                self.tests
                    .iter()
                    .map(|t| {
                        t.discovered
                            .test_name
                            .len()
                            .saturating_add(ARG_QUOTE_OVERHEAD_BYTES)
                    })
                    .fold(0usize, usize::saturating_add),
            );
        if self.tests.len() <= 1 {
            self.total_timeout_ms = self
                .tests
                .first()
                .map_or(1, |t| t.effective_timeout_ms.max(1));
            return;
        }
        let effective_baseline_ms = if self.test_threads <= 1 {
            self.total_baseline_ms
        } else {
            self.total_baseline_ms
                .div_ceil(self.test_threads as u64)
                .max(self.max_baseline_ms)
        };
        let full_timeout_ms = crate::compute_test_timeout_ms(
            effective_baseline_ms,
            timeout_multiplier,
            self.max_single_timeout_ms,
        )
        .min(self.sum_timeout_ms);
        let soft_floor_ms = floor_ms.min(self.max_single_timeout_ms);
        self.total_timeout_ms = crate::compute_test_timeout_ms(
            effective_baseline_ms,
            timeout_multiplier,
            soft_floor_ms,
        )
        .min(full_timeout_ms)
        .max(1);
    }
}

/// Re-finalizes `--test-threads=<N>` and timeout budgets for a mutant's planned batches
/// once the pool's effective worker count is known (`jobs.min(total_batches).max(1)`).
pub(crate) fn finalize_batches_for_workers(
    batches: &mut [PlannedTestBatch<'_>],
    jobs: usize,
    effective_workers: usize,
    available_cpus: usize,
    timeout_multiplier: TimeoutMultiplier,
) {
    for batch in batches {
        batch.finalize_schedule(jobs, effective_workers, available_cpus, timeout_multiplier);
    }
}

/// Partitions fastest-first reaching tests into two-tier same-binary batches (or
/// fastest-first single-test batches when `single_test_only` is `true`):
///
/// - **Tier 1 (fast fail-fast):** Contiguous same-binary batches of tests with
///   `baseline_duration_ms <= MAX_BATCH_BASELINE_MS`, strictly `--test-threads=1`,
///   executed first so fast killers short-circuit immediately.
/// - **Tier 2 (parallel slow tier):** Remaining slower tests (`> MAX_BATCH_BASELINE_MS`)
///   grouped by `(executable, member_dir, package_name)` in fastest-first order,
///   partitioned by `MAX_BATCH_TESTS`, `MAX_BATCH_ARGS_BYTES`, and slow duration-bucket
///   spread, and scheduled with bounded `--test-threads=<N>` concurrency.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_same_binary_batches<'a>(
    mutant_id: MutantId,
    ordered_tests: &'a [CanonicalTestKey],
    timings: &'a BTreeMap<CanonicalTestKey, TestBaselineTiming>,
    discovered_tests: &'a BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
    timeout_override_ms: Option<u64>,
    timeout_multiplier: TimeoutMultiplier,
    jobs: usize,
    effective_workers: usize,
    available_cpus: usize,
    single_test_only: bool,
) -> Result<Vec<PlannedTestBatch<'a>>, ExecError> {
    let mut items: Vec<PlannedBatchTest<'a>> = Vec::with_capacity(ordered_tests.len());

    for (ordered_index, test_key) in ordered_tests.iter().enumerate() {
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
        items.push(PlannedBatchTest {
            ordered_index,
            key: test_key,
            discovered,
            timing,
            effective_timeout_ms,
        });
    }

    if single_test_only {
        return Ok(items.into_iter().map(PlannedTestBatch::single).collect());
    }

    let mut fast_by_binary: BTreeMap<(&'a Path, &'a Path, &'a str), Vec<PlannedBatchTest<'a>>> =
        BTreeMap::new();
    let mut slow_by_binary: BTreeMap<(&'a Path, &'a Path, &'a str), Vec<PlannedBatchTest<'a>>> =
        BTreeMap::new();

    for item in items {
        let bin_key = (
            item.discovered.executable.as_path(),
            item.discovered.member_dir.as_path(),
            item.discovered.package_name.as_str(),
        );
        if item.timing.baseline_duration_ms <= MAX_BATCH_BASELINE_MS {
            fast_by_binary.entry(bin_key).or_default().push(item);
        } else {
            slow_by_binary.entry(bin_key).or_default().push(item);
        }
    }

    // Tier 1: binary-grouped fast fail-fast batches (`--test-threads=1`).
    let mut fast_groups: Vec<Vec<PlannedBatchTest<'a>>> = fast_by_binary.into_values().collect();
    fast_groups.sort_by(|a, b| {
        a[0].timing
            .baseline_duration_ms
            .cmp(&b[0].timing.baseline_duration_ms)
            .then_with(|| a[0].ordered_index.cmp(&b[0].ordered_index))
            .then_with(|| a[0].key.cmp(b[0].key))
    });

    let mut batches: Vec<PlannedTestBatch<'a>> = Vec::new();
    for group in fast_groups {
        let start_idx = batches.len();
        for item in group {
            if batches.len() > start_idx
                && let Some(current) = batches.last_mut()
                && current.can_accept_fast(&item)
            {
                current.push(item);
            } else {
                batches.push(PlannedTestBatch::new(item, 1, false));
            }
        }
    }
    batches.sort_by(|a, b| {
        a.min_baseline_ms
            .cmp(&b.min_baseline_ms)
            .then_with(|| a.tests[0].ordered_index.cmp(&b.tests[0].ordered_index))
            .then_with(|| a.tests[0].key.cmp(b.tests[0].key))
    });
    finalize_batches_for_workers(
        &mut batches,
        jobs,
        effective_workers,
        available_cpus,
        timeout_multiplier,
    );

    // Tier 2: slow same-binary batches ordered by each batch's minimum baseline duration.
    let mut slow_groups: Vec<Vec<PlannedBatchTest<'a>>> = slow_by_binary.into_values().collect();
    slow_groups.sort_by(|a, b| {
        a[0].timing
            .baseline_duration_ms
            .cmp(&b[0].timing.baseline_duration_ms)
            .then_with(|| a[0].key.cmp(b[0].key))
    });

    let mut slow_batches: Vec<PlannedTestBatch<'a>> = Vec::new();
    for group in slow_groups {
        let start_idx = slow_batches.len();
        for item in group {
            if slow_batches.len() > start_idx
                && let Some(current) = slow_batches.last_mut()
                && current.can_accept_slow(&item)
            {
                current.push(item);
            } else {
                slow_batches.push(PlannedTestBatch::new(item, MAX_PARALLEL_TEST_THREADS, true));
            }
        }
    }

    slow_batches.sort_by(|a, b| {
        a.min_baseline_ms
            .cmp(&b.min_baseline_ms)
            .then_with(|| a.tests[0].key.cmp(b.tests[0].key))
    });

    finalize_batches_for_workers(
        &mut slow_batches,
        jobs,
        effective_workers,
        available_cpus,
        timeout_multiplier,
    );

    batches.extend(slow_batches);
    Ok(batches)
}

/// Builds MSRV-safe `libtest` arguments for a single test or multi-test batch.
///
/// Multi-test batches pass `["--exact", "--test-threads=<N>", "--", name1, name2, ...]`
/// (never passing unstable/post-1.89 flags such as `--fail-fast`), isolating all test
/// names behind `"--"` so dash-prefixed names cannot be parsed as flags.
pub(crate) fn build_batch_args(batch: &PlannedTestBatch<'_>) -> Vec<OsString> {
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
        args.push(OsString::from(format!(
            "--test-threads={}",
            batch.test_threads.max(1)
        )));
        args.push(OsString::from("--"));
        for test in &batch.tests {
            args.push(OsString::from(&test.discovered.test_name));
        }
        args
    }
}

/// Parses failed test names from standard `libtest` stdout (`test <name> ... FAILED`
/// lines and the trailing `failures:` summary list).
pub(crate) fn parse_libtest_failed_tests(stdout: &[u8]) -> BTreeSet<String> {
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

/// Parses passed test names from standard `libtest` stdout (`test <name> ... ok` lines)
/// regardless of completion order, stopping before any trailing `failures:` or
/// `test result:` section so captured test output cannot spoof passing tests.
pub(crate) fn parse_libtest_passed_tests(stdout: &[u8]) -> BTreeSet<String> {
    let text = String::from_utf8_lossy(stdout);
    let mut passed = BTreeSet::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed == "failures:" || trimmed.starts_with("test result:") {
            break;
        }
        if let Some(rest) = line.strip_prefix("test ")
            && let Some(name) = rest.strip_suffix(" ... ok")
        {
            let name_trimmed = name.trim();
            if !name_trimmed.is_empty() {
                passed.insert(name_trimmed.to_owned());
            }
        }
    }
    passed
}

/// Selects the earliest failing test in fastest-first batch order, preserving
/// deterministic fastest-first winner attribution even though `libtest` runs
/// batched tests alphabetically.
pub(crate) fn select_fastest_failing_test<'a>(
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

    use turtles_model::{CanonicalTestKey, MutantId, TestBaselineTiming, TimeoutMultiplier};

    use super::{
        ADAPTIVE_BISECT_FLOOR_MS, ADAPTIVE_SOFT_TIMEOUT_FLOOR_MS, MAX_BATCH_ARGS_BYTES,
        MAX_BATCH_TESTS, MAX_PARALLEL_TEST_THREADS, PlannedBatchTest, PlannedTestBatch,
        build_batch_args, compute_batch_test_threads, finalize_batches_for_workers,
        parse_libtest_failed_tests, parse_libtest_passed_tests, plan_same_binary_batches,
        select_fastest_failing_test,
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

        let mult = TimeoutMultiplier::default();
        let batches = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &discovered,
            None,
            mult,
            4,
            2,
            8,
            false,
        )
        .unwrap();
        // Group by binary first, then partition by duration bucket:
        // Batch 0: [k1(5), k2(12), k4(18)] (/bin/a, 5+12+18=35ms, soft floor = 1_000ms)
        // Batch 1: [k3(15)] (/bin/b, single -> 5_000ms)
        // Batch 2: [k5(120)] (/bin/a, 120ms > 4*10=40ms -> split, single -> 5_000ms)
        assert_eq!(batches.len(), 3);
        assert_eq!(batches[0].tests.len(), 3);
        assert_eq!(
            batches[0]
                .tests
                .iter()
                .map(|t| t.ordered_index)
                .collect::<Vec<_>>(),
            vec![0, 1, 3]
        );
        assert_eq!(batches[0].total_baseline_ms, 35);
        assert_eq!(batches[0].total_timeout_ms, ADAPTIVE_SOFT_TIMEOUT_FLOOR_MS);
        assert_eq!(
            build_batch_args(&batches[0]),
            vec![
                OsString::from("--exact"),
                OsString::from("--test-threads=1"),
                OsString::from("--"),
                OsString::from("t_fast_1"),
                OsString::from("t_fast_2"),
                OsString::from("t_fast_3"),
            ]
        );
        assert_eq!(batches[1].tests.len(), 1);
        assert_eq!(batches[1].tests[0].key, &k3);
        assert_eq!(batches[1].total_timeout_ms, 5_000);
        assert_eq!(batches[2].tests.len(), 1);
        assert_eq!(batches[2].tests[0].key, &k5);
        assert_eq!(batches[2].total_timeout_ms, 5_000);
    }

    #[test]
    fn enforces_max_batch_tests_max_args_bytes_and_dash_prefixed_isolation() {
        // 1. MAX_BATCH_TESTS cap (70 fast tests -> 64 + 6)
        assert_eq!(MAX_BATCH_TESTS, 64);
        assert_eq!(MAX_BATCH_ARGS_BYTES, 24 * 1024);
        let mut ordered = Vec::new();
        let mut timings = BTreeMap::new();
        let mut discovered = BTreeMap::new();
        for i in 0..70 {
            let name = format!("t_{i:02}");
            let k = tkey(&name);
            timings.insert(k.clone(), make_timing(&k, 2, 5_000));
            discovered.insert(k.clone(), make_disc(&k, "/bin/a", "demo", &name));
            ordered.push(k);
        }
        let mult = TimeoutMultiplier::default();
        let batches = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &discovered,
            None,
            mult,
            4,
            2,
            8,
            false,
        )
        .unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].tests.len(), MAX_BATCH_TESTS);
        assert_eq!(batches[1].tests.len(), 6);

        // 2. MAX_BATCH_ARGS_BYTES cap (8 valid keys x ~3.5 KiB > 24 KiB cross-OS budget)
        let mut long_ordered = Vec::new();
        let mut long_timings = BTreeMap::new();
        let mut long_disc = BTreeMap::new();
        for i in 0..8 {
            let long_name = format!("k{i}_{}", "x".repeat(3_500));
            let k = tkey(&long_name);
            long_timings.insert(k.clone(), make_timing(&k, 1, 5_000));
            long_disc.insert(k.clone(), make_disc(&k, "/bin/a", "demo", &long_name));
            long_ordered.push(k);
        }
        let long_batches = plan_same_binary_batches(
            mid(1),
            &long_ordered,
            &long_timings,
            &long_disc,
            None,
            mult,
            4,
            2,
            8,
            false,
        )
        .unwrap();
        assert_eq!(long_batches.len(), 2);
        assert!(long_batches[0].args_bytes <= MAX_BATCH_ARGS_BYTES);
        assert!(long_batches[1].args_bytes <= MAX_BATCH_ARGS_BYTES);
        assert_eq!(long_batches.iter().map(|b| b.tests.len()).sum::<usize>(), 8);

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
            mult,
            4,
            2,
            8,
            false,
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
        let mult = TimeoutMultiplier::default();
        let batches = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &discovered,
            None,
            mult,
            4,
            2,
            8,
            false,
        )
        .unwrap();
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

    #[test]
    fn plans_two_tier_parallel_slow_batches_and_bounds_test_threads() {
        // 1. Direct verification of compute_batch_test_threads bounds.
        assert_eq!(compute_batch_test_threads(4, 2, 8, 4, false), 1);
        assert_eq!(compute_batch_test_threads(4, 2, 8, 1, true), 1);
        assert_eq!(compute_batch_test_threads(1, 1, 8, 4, true), 1);
        assert_eq!(compute_batch_test_threads(4, 2, 1, 4, true), 1);
        assert_eq!(compute_batch_test_threads(4, 2, 8, 6, true), 4);
        assert_eq!(compute_batch_test_threads(4, 4, 8, 6, true), 2);
        assert_eq!(compute_batch_test_threads(8, 8, 4, 6, true), 2);
        assert_eq!(
            compute_batch_test_threads(2, 1, 32, 16, true),
            MAX_PARALLEL_TEST_THREADS
        );
        assert_eq!(compute_batch_test_threads(2, 1, 16, 3, true), 3);

        // 2. Two-tier scheduling: Tier 1 fast tests run first (`--test-threads=1`),
        //    then Tier 2 slow tests grouped by binary, split by slow duration bucket,
        //    with parallel-adjusted timeout budget and bounded `--test-threads=<N>`.
        let k_fast_1 = tkey("fast_1");
        let k_fast_2 = tkey("fast_2");
        let k_slow_a1 = tkey("slow_a1");
        let k_slow_b1 = tkey("slow_b1");
        let k_slow_a2 = tkey("slow_a2");
        let k_slow_b2 = tkey("slow_b2");
        let k_soak_a3 = tkey("soak_a3");

        let ordered = vec![
            k_fast_1.clone(),
            k_fast_2.clone(),
            k_slow_a1.clone(),
            k_slow_b1.clone(),
            k_slow_a2.clone(),
            k_slow_b2.clone(),
            k_soak_a3.clone(),
        ];
        let timings = BTreeMap::from([
            (k_fast_1.clone(), make_timing(&k_fast_1, 10, 5_000)),
            (k_fast_2.clone(), make_timing(&k_fast_2, 20, 5_000)),
            (k_slow_a1.clone(), make_timing(&k_slow_a1, 300, 5_000)),
            (k_slow_b1.clone(), make_timing(&k_slow_b1, 350, 5_000)),
            (k_slow_a2.clone(), make_timing(&k_slow_a2, 400, 7_000)),
            (k_slow_b2.clone(), make_timing(&k_slow_b2, 500, 6_000)),
            (k_soak_a3.clone(), make_timing(&k_soak_a3, 4_000, 20_000)),
        ]);
        let discovered = BTreeMap::from([
            (
                k_fast_1.clone(),
                make_disc(&k_fast_1, "/bin/a", "demo", "fast_1"),
            ),
            (
                k_fast_2.clone(),
                make_disc(&k_fast_2, "/bin/a", "demo", "fast_2"),
            ),
            (
                k_slow_a1.clone(),
                make_disc(&k_slow_a1, "/bin/a", "demo", "slow_a1"),
            ),
            (
                k_slow_b1.clone(),
                make_disc(&k_slow_b1, "/bin/b", "demo", "slow_b1"),
            ),
            (
                k_slow_a2.clone(),
                make_disc(&k_slow_a2, "/bin/a", "demo", "slow_a2"),
            ),
            (
                k_slow_b2.clone(),
                make_disc(&k_slow_b2, "/bin/b", "demo", "slow_b2"),
            ),
            (
                k_soak_a3.clone(),
                make_disc(&k_soak_a3, "/bin/a", "demo", "soak_a3"),
            ),
        ]);

        // With jobs=4, effective_workers=2, available_cpus=8:
        let mult = TimeoutMultiplier::default();
        let batches = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &discovered,
            None,
            mult,
            4,
            2,
            8,
            false,
        )
        .unwrap();
        assert_eq!(batches.len(), 4);

        assert_eq!(batches[0].tests.len(), 2);
        assert_eq!(batches[0].test_threads, 1);
        assert_eq!(batches[0].total_timeout_ms, ADAPTIVE_SOFT_TIMEOUT_FLOOR_MS);
        assert_eq!(
            build_batch_args(&batches[0])[1],
            OsString::from("--test-threads=1")
        );

        assert_eq!(batches[1].tests.len(), 2);
        assert_eq!(batches[1].tests[0].key, &k_slow_a1);
        assert_eq!(batches[1].tests[1].key, &k_slow_a2);
        assert_eq!(batches[1].test_threads, 2);
        // max(ceil(700/2), 400) * 5.0 = 2_000ms (adaptive soft probe capped at 7_000ms full)
        assert_eq!(batches[1].total_timeout_ms, 2_000);
        assert_eq!(
            build_batch_args(&batches[1]),
            vec![
                OsString::from("--exact"),
                OsString::from("--test-threads=2"),
                OsString::from("--"),
                OsString::from("slow_a1"),
                OsString::from("slow_a2"),
            ]
        );

        assert_eq!(batches[2].tests.len(), 2);
        assert_eq!(batches[2].tests[0].key, &k_slow_b1);
        assert_eq!(batches[2].tests[1].key, &k_slow_b2);
        assert_eq!(batches[2].test_threads, 2);
        // max(ceil(850/2), 500) * 5.0 = 2_500ms
        assert_eq!(batches[2].total_timeout_ms, 2_500);

        assert_eq!(batches[3].tests.len(), 1);
        assert_eq!(batches[3].tests[0].key, &k_soak_a3);
        assert_eq!(batches[3].test_threads, 1);
        assert_eq!(batches[3].total_timeout_ms, 20_000);

        // With jobs=1, Tier 2 strictly forces `--test-threads=1` and computes a baseline-scaled
        // adaptive soft-probe budget (700ms * 5.0 = 3_500ms).
        let serial_batches = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &discovered,
            None,
            mult,
            1,
            1,
            8,
            false,
        )
        .unwrap();
        assert_eq!(serial_batches[1].test_threads, 1);
        assert_eq!(serial_batches[1].total_timeout_ms, 3_500);
        assert_eq!(
            build_batch_args(&serial_batches[1])[1],
            OsString::from("--test-threads=1")
        );
    }

    #[test]
    fn batch_timeout_uses_single_floor_not_n_times_min_timeout() {
        let mult_default = TimeoutMultiplier::default(); // 5.0x

        // 1. 8-test and 16-test fast Tier-1 batches get adaptive 1_000ms soft-probe floor (not 40_000ms / 80_000ms).
        for count in [8usize, 16usize] {
            let mut ordered = Vec::new();
            let mut timings = BTreeMap::new();
            let mut discovered = BTreeMap::new();
            for i in 0..count {
                let name = format!("fast_{i:02}");
                let k = tkey(&name);
                timings.insert(k.clone(), make_timing(&k, 5, 5_000));
                discovered.insert(k.clone(), make_disc(&k, "/bin/a", "demo", &name));
                ordered.push(k);
            }
            let batches = plan_same_binary_batches(
                mid(1),
                &ordered,
                &timings,
                &discovered,
                None,
                mult_default,
                8,
                4,
                8,
                false,
            )
            .unwrap();
            assert_eq!(batches.len(), 1);
            assert_eq!(batches[0].tests.len(), count);
            assert_eq!(batches[0].test_threads, 1);
            assert_eq!(batches[0].total_timeout_ms, ADAPTIVE_SOFT_TIMEOUT_FLOOR_MS);
        }

        // 2. Baseline-dominated Tier-1 batch scales by timeout_multiplier above floor up to sum_timeout_ms.
        let mut scaled_ordered = Vec::new();
        let mut scaled_timings = BTreeMap::new();
        let mut scaled_disc = BTreeMap::new();
        for i in 0..8 {
            let name = format!("med_{i:02}");
            let k = tkey(&name);
            // 8 * 30ms = 240ms <= MAX_BATCH_BASELINE_MS (250ms); 240 * 5.0 = 1_200ms > 500ms floor.
            scaled_timings.insert(k.clone(), make_timing(&k, 30, 500));
            scaled_disc.insert(k.clone(), make_disc(&k, "/bin/a", "demo", &name));
            scaled_ordered.push(k);
        }
        let scaled_batches = plan_same_binary_batches(
            mid(1),
            &scaled_ordered,
            &scaled_timings,
            &scaled_disc,
            None,
            mult_default,
            4,
            2,
            8,
            false,
        )
        .unwrap();
        assert_eq!(scaled_batches.len(), 1);
        assert_eq!(scaled_batches[0].total_timeout_ms, 1_200);

        // 3. Single-test batch remains exact (including timeout_override_ms cap).
        let k_single = tkey("single_only");
        let single_timings =
            BTreeMap::from([(k_single.clone(), make_timing(&k_single, 10, 5_000))]);
        let single_disc = BTreeMap::from([(
            k_single.clone(),
            make_disc(&k_single, "/bin/a", "demo", "single_only"),
        )]);
        let single_exact = plan_same_binary_batches(
            mid(1),
            std::slice::from_ref(&k_single),
            &single_timings,
            &single_disc,
            None,
            mult_default,
            4,
            1,
            8,
            false,
        )
        .unwrap();
        assert_eq!(single_exact[0].total_timeout_ms, 5_000);
        let single_capped = plan_same_binary_batches(
            mid(1),
            std::slice::from_ref(&k_single),
            &single_timings,
            &single_disc,
            Some(1_250),
            mult_default,
            4,
            1,
            8,
            false,
        )
        .unwrap();
        assert_eq!(single_capped[0].total_timeout_ms, 1_250);

        // 4. Tier-2 parallel slow batch divides effective baseline by test_threads without multiplying min_timeout_ms.
        let mut slow_ordered = Vec::new();
        let mut slow_timings = BTreeMap::new();
        let mut slow_disc = BTreeMap::new();
        for i in 0..4 {
            let name = format!("slow_{i:02}");
            let k = tkey(&name);
            slow_timings.insert(k.clone(), make_timing(&k, 1_000, 5_000));
            slow_disc.insert(k.clone(), make_disc(&k, "/bin/a", "demo", &name));
            slow_ordered.push(k);
        }
        // Serial (jobs=1 -> test_threads=1): effective_baseline = 4_000ms * 5.0 = 20_000ms (capped at sum_timeout_ms = 20_000ms).
        let slow_serial = plan_same_binary_batches(
            mid(1),
            &slow_ordered,
            &slow_timings,
            &slow_disc,
            None,
            mult_default,
            1,
            1,
            4,
            false,
        )
        .unwrap();
        assert_eq!(slow_serial.len(), 1);
        assert_eq!(slow_serial[0].test_threads, 1);
        assert_eq!(slow_serial[0].total_timeout_ms, 20_000);

        // Parallel (jobs=4, effective_workers=1, cpus=4 -> test_threads=4):
        // effective_baseline = 4_000 / 4 = 1_000ms * 5.0 = 5_000ms (single floor).
        let slow_parallel = plan_same_binary_batches(
            mid(1),
            &slow_ordered,
            &slow_timings,
            &slow_disc,
            None,
            mult_default,
            4,
            1,
            4,
            false,
        )
        .unwrap();
        assert_eq!(slow_parallel.len(), 1);
        assert_eq!(slow_parallel[0].test_threads, 4);
        assert_eq!(slow_parallel[0].total_timeout_ms, 5_000);

        // Parallel with 2 threads on 4 x 1_000ms: effective_baseline = 2_000ms * 5.0 = 10_000ms.
        let slow_two_threads = plan_same_binary_batches(
            mid(1),
            &slow_ordered,
            &slow_timings,
            &slow_disc,
            None,
            mult_default,
            4,
            2,
            4,
            false,
        )
        .unwrap();
        assert_eq!(slow_two_threads.len(), 1);
        assert_eq!(slow_two_threads[0].test_threads, 2);
        assert_eq!(slow_two_threads[0].total_timeout_ms, 10_000);
    }

    #[test]
    fn single_test_only_emits_fastest_first_unbatched_entries_with_exact_timeouts() {
        let k_fast = tkey("tests::fast_unit");
        let k_mid = tkey("tests::mid_caller");
        let k_slow = tkey("tests::slow_caller");
        let ordered = vec![k_fast.clone(), k_mid.clone(), k_slow.clone()];
        let timings = BTreeMap::from([
            (k_fast.clone(), make_timing(&k_fast, 5, 5_000)),
            (k_mid.clone(), make_timing(&k_mid, 12, 6_000)),
            (k_slow.clone(), make_timing(&k_slow, 400, 7_500)),
        ]);
        let discovered = BTreeMap::from([
            (
                k_fast.clone(),
                make_disc(&k_fast, "/bin/a", "demo", "tests::fast_unit"),
            ),
            (
                k_mid.clone(),
                make_disc(&k_mid, "/bin/a", "demo", "tests::mid_caller"),
            ),
            (
                k_slow.clone(),
                make_disc(&k_slow, "/bin/a", "demo", "tests::slow_caller"),
            ),
        ]);
        let mult = TimeoutMultiplier::default();

        let single_batches = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &discovered,
            None,
            mult,
            4,
            2,
            8,
            true,
        )
        .unwrap();
        assert_eq!(single_batches.len(), 3);
        assert!(
            single_batches
                .iter()
                .all(|b| b.tests.len() == 1 && b.test_threads == 1)
        );
        assert_eq!(single_batches[0].tests[0].key, &k_fast);
        assert_eq!(single_batches[0].total_timeout_ms, 5_000);
        assert_eq!(single_batches[1].tests[0].key, &k_mid);
        assert_eq!(single_batches[1].total_timeout_ms, 6_000);
        assert_eq!(single_batches[2].tests[0].key, &k_slow);
        assert_eq!(single_batches[2].total_timeout_ms, 7_500);
        assert_eq!(
            build_batch_args(&single_batches[0]),
            vec![
                OsString::from("--exact"),
                OsString::from("tests::fast_unit")
            ]
        );

        let capped = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &discovered,
            Some(5_500),
            mult,
            4,
            2,
            8,
            true,
        )
        .unwrap();
        assert_eq!(capped[0].total_timeout_ms, 5_000);
        assert_eq!(capped[1].total_timeout_ms, 5_500);
        assert_eq!(capped[2].total_timeout_ms, 5_500);
    }

    #[test]
    fn ordered_index_and_slow_tier_preserved_across_tiers_and_single_test_only() {
        let k0 = tkey("tests::fast_0");
        let k1 = tkey("tests::fast_1");
        let k2 = tkey("tests::slow_a0");
        let k3 = tkey("tests::slow_b0");
        let k4 = tkey("tests::slow_a1");
        let k5 = tkey("tests::slow_b1");
        let ordered = vec![
            k0.clone(),
            k1.clone(),
            k2.clone(),
            k3.clone(),
            k4.clone(),
            k5.clone(),
        ];
        let timings = BTreeMap::from([
            (k0.clone(), make_timing(&k0, 5, 5_000)),
            (k1.clone(), make_timing(&k1, 250, 5_000)),
            (k2.clone(), make_timing(&k2, 300, 5_000)),
            (k3.clone(), make_timing(&k3, 320, 5_000)),
            (k4.clone(), make_timing(&k4, 340, 5_000)),
            (k5.clone(), make_timing(&k5, 360, 5_000)),
        ]);
        let discovered = BTreeMap::from([
            (k0.clone(), make_disc(&k0, "/bin/a", "demo", "fast_0")),
            (k1.clone(), make_disc(&k1, "/bin/b", "demo", "fast_1")),
            (k2.clone(), make_disc(&k2, "/bin/a", "demo", "slow_a0")),
            (k3.clone(), make_disc(&k3, "/bin/b", "demo", "slow_b0")),
            (k4.clone(), make_disc(&k4, "/bin/a", "demo", "slow_a1")),
            (k5.clone(), make_disc(&k5, "/bin/b", "demo", "slow_b1")),
        ]);
        let mult = TimeoutMultiplier::default();

        // Mixed Tier 1 (fast) + binary-grouped Tier 2 (slow) batches retain global ordered_index.
        let mut batches = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &discovered,
            None,
            mult,
            4,
            1,
            8,
            false,
        )
        .unwrap();
        assert_eq!(batches.len(), 4);
        assert!(!batches[0].is_slow_tier);
        assert_eq!(batches[0].tests[0].ordered_index, 0);
        assert!(!batches[1].is_slow_tier);
        assert_eq!(batches[1].tests[0].ordered_index, 1);

        // Tier 2 groups /bin/a [k2(2), k4(4)] before /bin/b [k3(3), k5(5)].
        assert!(batches[2].is_slow_tier);
        assert_eq!(
            batches[2]
                .tests
                .iter()
                .map(|t| t.ordered_index)
                .collect::<Vec<_>>(),
            vec![2, 4]
        );
        assert!(batches[3].is_slow_tier);
        assert_eq!(
            batches[3]
                .tests
                .iter()
                .map(|t| t.ordered_index)
                .collect::<Vec<_>>(),
            vec![3, 5]
        );

        // Re-finalizing for worker_count = 4 keeps Tier 1 at 1 thread and Tier 2 bounded cleanly.
        finalize_batches_for_workers(&mut batches, 4, 4, 8, mult);
        assert_eq!(batches[0].test_threads, 1);
        assert_eq!(batches[1].test_threads, 1);
        assert_eq!(batches[2].test_threads, 2);
        assert_eq!(batches[3].test_threads, 2);

        // single_test_only preserves 0..6 ordered_index and exact > MAX_BATCH_BASELINE_MS slow flag.
        let mut singles = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &discovered,
            None,
            mult,
            4,
            2,
            8,
            true,
        )
        .unwrap();
        assert_eq!(singles.len(), 6);
        for (idx, batch) in singles.iter().enumerate() {
            assert_eq!(batch.tests.len(), 1);
            assert_eq!(batch.tests[0].ordered_index, idx);
            assert_eq!(batch.is_slow_tier, idx >= 2);
            assert_eq!(batch.test_threads, 1);
        }
        finalize_batches_for_workers(&mut singles, 4, 4, 8, mult);
        assert!(singles.iter().all(|b| b.test_threads == 1));
    }

    #[test]
    fn parses_passed_tests_out_of_order_and_ignores_captured_failure_stdout() {
        let stdout = b"\
running 3 tests\r\n\
test tests::z_second ... ok\r\n\
test tests::a_first ... ok\r\n\
test tests::m_failed ... FAILED\r\n\
\r\n\
failures:\r\n\
\r\n\
---- tests::m_failed stdout ----\r\n\
test tests::spoofed_ok ... ok\r\n\
\r\n\
test result: FAILED. 2 passed; 1 failed; 0 ignored\r\n";

        let passed = parse_libtest_passed_tests(stdout);
        assert_eq!(
            passed,
            BTreeSet::from(["tests::a_first".to_owned(), "tests::z_second".to_owned()])
        );
    }

    #[test]
    fn binary_groups_interleaved_fast_tests_and_accounts_for_executable_path_budget() {
        // 1. Six interleaved fast tests across two binaries collapse into exactly 2 cohesive batches.
        let mut ordered = Vec::new();
        let mut timings = BTreeMap::new();
        let mut discovered = BTreeMap::new();
        for i in 0..6 {
            let bin = if i % 2 == 0 { "/bin/a" } else { "/bin/b" };
            let name = format!("interleaved_{i}");
            let k = tkey(&name);
            timings.insert(k.clone(), make_timing(&k, 5 + i as u64, 5_000));
            discovered.insert(k.clone(), make_disc(&k, bin, "demo", &name));
            ordered.push(k);
        }
        let mult = TimeoutMultiplier::default();
        let batches = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &discovered,
            None,
            mult,
            4,
            2,
            8,
            false,
        )
        .unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].executable, std::path::Path::new("/bin/a"));
        assert_eq!(
            batches[0]
                .tests
                .iter()
                .map(|t| t.ordered_index)
                .collect::<Vec<_>>(),
            vec![0, 2, 4]
        );
        assert_eq!(batches[1].executable, std::path::Path::new("/bin/b"));
        assert_eq!(
            batches[1]
                .tests
                .iter()
                .map(|t| t.ordered_index)
                .collect::<Vec<_>>(),
            vec![1, 3, 5]
        );

        // 2. Long executable path consumes argv byte budget and splits cleanly without dropping tests.
        let long_bin = format!("/scratch/{}/demo", "d".repeat(20_000));
        let mut exe_ordered = Vec::new();
        let mut exe_timings = BTreeMap::new();
        let mut exe_disc = BTreeMap::new();
        for i in 0..3 {
            let name = format!("t_{i}_{}", "n".repeat(2_000));
            let k = tkey(&name);
            exe_timings.insert(k.clone(), make_timing(&k, 2, 5_000));
            exe_disc.insert(k.clone(), make_disc(&k, &long_bin, "demo", &name));
            exe_ordered.push(k);
        }
        let exe_batches = plan_same_binary_batches(
            mid(1),
            &exe_ordered,
            &exe_timings,
            &exe_disc,
            None,
            mult,
            2,
            1,
            4,
            false,
        )
        .unwrap();
        assert_eq!(exe_batches.len(), 2);
        assert!(exe_batches[0].args_bytes <= MAX_BATCH_ARGS_BYTES);
        assert!(exe_batches[1].args_bytes <= MAX_BATCH_ARGS_BYTES);
        assert_eq!(exe_batches.iter().map(|b| b.tests.len()).sum::<usize>(), 3);

        // 3. Single oversized entry exceeding MAX_BATCH_ARGS_BYTES is still emitted (never dropped).
        let huge_bin = format!("/scratch/{}/demo", "p".repeat(MAX_BATCH_ARGS_BYTES + 100));
        let kh = tkey("solo");
        let h_timings = BTreeMap::from([(kh.clone(), make_timing(&kh, 1, 5_000))]);
        let h_disc = BTreeMap::from([(kh.clone(), make_disc(&kh, &huge_bin, "demo", "solo"))]);
        let solo_batches = plan_same_binary_batches(
            mid(1),
            std::slice::from_ref(&kh),
            &h_timings,
            &h_disc,
            None,
            mult,
            1,
            1,
            4,
            false,
        )
        .unwrap();
        assert_eq!(solo_batches.len(), 1);
        assert_eq!(solo_batches[0].tests.len(), 1);
    }

    #[test]
    fn parallel_skewed_max_baseline_floor_bisect_floor_and_overflow_safety() {
        // 1. Skewed parallel Tier-2 batch uses max(ceil(total/threads), max_baseline_ms).
        let mut ordered = Vec::new();
        let mut timings = BTreeMap::new();
        let mut discovered = BTreeMap::new();
        for (idx, dur) in [300u64, 300, 300, 1_000].into_iter().enumerate() {
            let name = format!("skew_{idx}");
            let k = tkey(&name);
            timings.insert(k.clone(), make_timing(&k, dur, 5_000));
            discovered.insert(k.clone(), make_disc(&k, "/bin/a", "demo", &name));
            ordered.push(k);
        }
        let mult = TimeoutMultiplier::default();
        let skewed = plan_same_binary_batches(
            mid(1),
            &ordered,
            &timings,
            &discovered,
            None,
            mult,
            4,
            1,
            4,
            false,
        )
        .unwrap();
        assert_eq!(skewed.len(), 1);
        assert_eq!(skewed[0].test_threads, 4);
        assert_eq!(skewed[0].max_baseline_ms, 1_000);
        // ceil(1900 / 4) = 475, max(475, 1000) = 1000, * 5.0 = 5_000ms (capped at max_single=5_000)
        assert_eq!(skewed[0].total_timeout_ms, 5_000);

        // 2. from_slice_with_floor uses ADAPTIVE_BISECT_FLOOR_MS (250ms) and stays overflow-safe.
        let k_a = tkey("bi_a");
        let k_b = tkey("bi_b");
        let t_a = make_timing(&k_a, 5, 5_000);
        let t_b = make_timing(&k_b, 5, 5_000);
        let d_a = make_disc(&k_a, "/bin/a", "demo", "bi_a");
        let d_b = make_disc(&k_b, "/bin/a", "demo", "bi_b");
        let slice = [
            PlannedBatchTest {
                ordered_index: 0,
                key: &k_a,
                discovered: &d_a,
                timing: &t_a,
                effective_timeout_ms: 5_000,
            },
            PlannedBatchTest {
                ordered_index: 1,
                key: &k_b,
                discovered: &d_b,
                timing: &t_b,
                effective_timeout_ms: 5_000,
            },
        ];
        let bisect_batch = PlannedTestBatch::from_slice_with_floor(
            &slice,
            4,
            1,
            4,
            mult,
            false,
            ADAPTIVE_BISECT_FLOOR_MS,
        );
        assert_eq!(bisect_batch.total_timeout_ms, ADAPTIVE_BISECT_FLOOR_MS);

        // Overflow-safe saturating arithmetic with u64::MAX baseline/timeout values.
        let t_huge_a = make_timing(&k_a, u64::MAX, u64::MAX);
        let t_huge_b = make_timing(&k_b, u64::MAX, u64::MAX);
        let huge_slice = [
            PlannedBatchTest {
                ordered_index: 0,
                key: &k_a,
                discovered: &d_a,
                timing: &t_huge_a,
                effective_timeout_ms: u64::MAX,
            },
            PlannedBatchTest {
                ordered_index: 1,
                key: &k_b,
                discovered: &d_b,
                timing: &t_huge_b,
                effective_timeout_ms: u64::MAX,
            },
        ];
        let huge_batch = PlannedTestBatch::from_slice_with_floor(
            &huge_slice,
            4,
            1,
            4,
            mult,
            true,
            ADAPTIVE_SOFT_TIMEOUT_FLOOR_MS,
        );
        assert_eq!(huge_batch.total_timeout_ms, u64::MAX);
    }
}
