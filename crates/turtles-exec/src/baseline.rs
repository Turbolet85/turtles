//! Fail-closed baseline test discovery, `jobs`-bounded parallel execution, opt-in
//! single-retry flake exclusion, deterministic `Clock`-backed timeout math, and
//! cross-crate reach graph construction.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use tracing::{error, info, info_span};
use turtles_model::{
    BaselineFailureError, BaselineSummary, BaselineVerificationOutcome, CanonicalTestKey,
    ConfigError, DEFAULT_MAX_DIAGNOSTIC_BYTES, DEFAULT_MIN_TIMEOUT_MS, FlakyBaselineError,
    MAX_BUILD_STDERR_BYTES, MAX_BUILD_STDOUT_BYTES, MutantId, ReachGraph, ResolvedRunConfig,
    TestBaselineTiming, TestFilterPattern, TimeoutMultiplier, TurtlesError,
    sanitize_diagnostic_with_paths,
};

use crate::baseline_excerpt::{
    extract_baseline_failure_summary, extract_baseline_stderr_summary,
    format_baseline_failure_detail, format_baseline_stderr_detail, is_generic_fallback_summary,
};
use crate::ipc::{
    ChildIpcEnv, ReachDir, ensure_reach_dir, extract_runtime_ipc_diagnostic, is_runtime_ipc_failure,
};
use crate::process::{
    IsolatedCommandOutput, IsolatedCommandSpec, run_isolated_command, termination_mechanism_label,
};
use crate::prune::{CompiledTestBinary, PruneBuildOutcome};
use crate::scratch::ScratchWorkspace;
use crate::workspace::TargetWorkspace;
use crate::{CancellationToken, ExecError, os_type_label};

/// Default per-test baseline timeout (5 minutes).
pub const DEFAULT_BASELINE_TEST_TIMEOUT_MS: u64 = 300_000;

/// Default timeout for `--list --format terse` test discovery invocations (30 seconds).
pub const DEFAULT_TEST_LIST_TIMEOUT_MS: u64 = 30_000;

fn default_jobs() -> usize {
    thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1)
        .max(1)
}

/// Execution-local configuration for baseline test discovery and verification.
#[derive(Debug, Clone)]
pub struct BaselineRunConfig {
    pub exclude_flaky: bool,
    pub timeout_multiplier: TimeoutMultiplier,
    pub min_timeout_ms: u64,
    pub baseline_test_timeout: Duration,
    pub list_timeout: Duration,
    pub jobs: usize,
    pub test_filters: Vec<TestFilterPattern>,
    pub exclude_tests: Vec<TestFilterPattern>,
}

impl Default for BaselineRunConfig {
    fn default() -> Self {
        Self {
            exclude_flaky: false,
            timeout_multiplier: TimeoutMultiplier::default(),
            min_timeout_ms: DEFAULT_MIN_TIMEOUT_MS,
            baseline_test_timeout: Duration::from_millis(DEFAULT_BASELINE_TEST_TIMEOUT_MS),
            list_timeout: Duration::from_millis(DEFAULT_TEST_LIST_TIMEOUT_MS),
            jobs: default_jobs(),
            test_filters: Vec::new(),
            exclude_tests: Vec::new(),
        }
    }
}

impl BaselineRunConfig {
    pub fn from_run_config(cfg: &ResolvedRunConfig) -> Self {
        let jobs = cfg
            .jobs
            .map(|j| usize::try_from(j).unwrap_or(usize::MAX))
            .unwrap_or_else(default_jobs)
            .max(1);
        Self {
            exclude_flaky: cfg.exclude_flaky,
            timeout_multiplier: cfg.timeout_multiplier,
            min_timeout_ms: cfg.min_timeout_ms,
            baseline_test_timeout: Duration::from_millis(
                DEFAULT_BASELINE_TEST_TIMEOUT_MS.max(cfg.min_timeout_ms),
            ),
            list_timeout: Duration::from_millis(DEFAULT_TEST_LIST_TIMEOUT_MS),
            jobs,
            test_filters: cfg.test_filters.clone(),
            exclude_tests: cfg.exclude_tests.clone(),
        }
    }
}

/// A single libtest unit or integration test discovered for baseline execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredBaselineTest {
    pub key: CanonicalTestKey,
    pub package_name: String,
    pub executable: PathBuf,
    pub member_dir: PathBuf,
    pub test_name: String,
}

/// Summary of libtest discovery across all compiled workspace test binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineDiscoveryOutcome {
    pub tests: Vec<DiscoveredBaselineTest>,
    pub skipped_ignored: u64,
    pub skipped_benchmarks: u64,
    pub skipped_harness_false: u64,
    pub skipped_other_kinds: u64,
    pub filtered_out_tests: u64,
}

/// Complete baseline verification result retaining discovered test binary metadata
/// for subsequent mutant execution without re-running `--list --format terse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineExecutionResult {
    pub outcome: BaselineVerificationOutcome,
    pub discovered_tests: BTreeMap<CanonicalTestKey, DiscoveredBaselineTest>,
}

/// Concise sanitized failure metadata recorded for each failing baseline test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineTestFailure {
    pub test_key: CanonicalTestKey,
    pub failure_summary: String,
    pub stderr_summary: String,
}

/// Structured outcome of baseline verification distinguishing passing suites from
/// fail-closed exit-4 baseline failures with populated [`BaselineSummary`] metadata.
#[derive(Debug)]
pub enum BaselineCheckOutcome {
    Passed(BaselineExecutionResult),
    Failed {
        summary: BaselineSummary,
        failures: Vec<BaselineTestFailure>,
        error: ExecError,
    },
}

/// Monotonic millisecond clock seam for deterministic timing and timeout math tests.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Production [`Clock`] anchored to a monotonic [`Instant`] with zero external dependencies.
#[derive(Debug, Clone)]
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// Computes a mutant's per-test timeout budget as
/// `max(ceil(baseline_duration_ms * multiplier), min_timeout_ms)` with saturating overflow protection.
pub fn compute_test_timeout_ms(
    baseline_duration_ms: u64,
    multiplier: TimeoutMultiplier,
    min_timeout_ms: u64,
) -> u64 {
    let scaled = (baseline_duration_ms as f64) * multiplier.get();
    let multiplied = if !scaled.is_finite() || scaled >= (u64::MAX as f64) {
        u64::MAX
    } else {
        scaled.ceil().max(0.0) as u64
    };
    multiplied.max(min_timeout_ms)
}

/// Narrow mockable seam executing isolated baseline discovery and test commands.
pub trait BaselineCommandRunner: Send + Sync {
    fn run_command(
        &self,
        spec: &IsolatedCommandSpec,
        cancel: &CancellationToken,
    ) -> Result<IsolatedCommandOutput, ExecError>;
}

/// Production [`BaselineCommandRunner`] backed strictly by [`run_isolated_command`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessBaselineCommandRunner;

impl BaselineCommandRunner for ProcessBaselineCommandRunner {
    fn run_command(
        &self,
        spec: &IsolatedCommandSpec,
        cancel: &CancellationToken,
    ) -> Result<IsolatedCommandOutput, ExecError> {
        run_isolated_command(spec, cancel)
    }
}

pub(crate) fn build_child_test_env(
    ipc_env: &ChildIpcEnv,
    member_dir: &Path,
    package_name: &str,
) -> (Vec<(OsString, OsString)>, Vec<OsString>) {
    let (mut env_set, mut env_remove) = ipc_env.to_isolated_env();
    env_remove.push(OsString::from("RUST_BACKTRACE"));
    env_remove.push(OsString::from("RUST_LIB_BACKTRACE"));
    env_set.push((
        OsString::from("CARGO_MANIFEST_DIR"),
        member_dir.as_os_str().to_os_string(),
    ));
    env_set.push((
        OsString::from("CARGO_PKG_NAME"),
        OsString::from(package_name),
    ));
    if let Some(cargo) = std::env::var_os("CARGO") {
        env_set.push((OsString::from("CARGO"), cargo));
    }
    (env_set, env_remove)
}

fn resolve_primary_target_kind(target_kinds: &[String]) -> Option<&'static str> {
    if target_kinds.iter().any(|k| k == "test") {
        Some("test")
    } else if target_kinds.iter().any(|k| k == "bin") {
        Some("bin")
    } else if target_kinds.iter().any(|k| {
        matches!(
            k.as_str(),
            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib"
        )
    }) {
        Some("lib")
    } else {
        None
    }
}

fn classify_list_output(
    out: &IsolatedCommandOutput,
    target_label: &str,
    workspace_root: &Path,
) -> Result<(), ExecError> {
    if out.cancelled {
        return Err(ExecError::Cancelled);
    }
    if is_runtime_ipc_failure(out.exit_code, &out.stderr) {
        return Err(ExecError::IpcContract {
            detail: extract_runtime_ipc_diagnostic(&out.stderr, Some(workspace_root)),
        });
    }
    if out.timed_out {
        return Err(ExecError::IpcContract {
            detail: format!("baseline test discovery timed out for {target_label}"),
        });
    }
    if let Some(stream) = out.output_limit_exceeded {
        return Err(ExecError::IpcContract {
            detail: format!("baseline test discovery {stream} exceeded cap for {target_label}"),
        });
    }
    if out.exit_code != Some(0) {
        let stderr_clean = sanitize_diagnostic_with_paths(
            String::from_utf8_lossy(&out.stderr).trim(),
            Some(workspace_root),
            DEFAULT_MAX_DIAGNOSTIC_BYTES,
        );
        let detail = if stderr_clean.is_empty() {
            format!(
                "baseline test discovery failed for {target_label} (exit {:?})",
                out.exit_code
            )
        } else {
            format!("baseline test discovery failed for {target_label}: {stderr_clean}")
        };
        return Err(ExecError::IpcContract { detail });
    }
    Ok(())
}

fn parse_terse_list(stdout: &[u8]) -> (Vec<String>, u64) {
    let text = String::from_utf8_lossy(stdout);
    let mut tests = Vec::new();
    let mut benchmarks = 0u64;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(name) = line.strip_suffix(": test") {
            tests.push(name.to_owned());
        } else if line.ends_with(": benchmark") {
            benchmarks += 1;
        }
    }
    (tests, benchmarks)
}

/// Discovers runnable libtest unit and integration tests from single-build test
/// artifacts, excluding doc-tests, `#[ignore]` tests, `: benchmark` entries,
/// non-`lib`/`bin`/`test` targets, and `harness = false` targets before spawning.
pub fn discover_baseline_tests(
    workspace: &TargetWorkspace,
    scratch: &ScratchWorkspace,
    compiled_test_binaries: &[CompiledTestBinary],
    runner: &dyn BaselineCommandRunner,
    config: &BaselineRunConfig,
    cancel: &CancellationToken,
) -> Result<BaselineDiscoveryOutcome, ExecError> {
    let scratch_ws_root = scratch.workspace_root();
    let mut tests = Vec::new();
    let mut seen_keys = BTreeSet::new();
    let mut skipped_ignored = 0u64;
    let mut skipped_benchmarks = 0u64;
    let mut skipped_harness_false = 0u64;
    let mut skipped_other_kinds = 0u64;
    let mut filtered_out_tests = 0u64;

    for bin in compiled_test_binaries {
        if cancel.is_cancelled() {
            return Err(ExecError::Cancelled);
        }

        let Some(member) = workspace.find_member_by_manifest(&scratch_ws_root, &bin.manifest_path)
        else {
            let scrubbed = sanitize_diagnostic_with_paths(
                &bin.manifest_path.to_string_lossy(),
                Some(&scratch_ws_root),
                DEFAULT_MAX_DIAGNOSTIC_BYTES,
            );
            return Err(ExecError::IpcContract {
                detail: format!(
                    "compiled test binary manifest '{scrubbed}' did not match any discovered workspace member"
                ),
            });
        };

        let Some(target_kind) = resolve_primary_target_kind(&bin.target_kinds) else {
            skipped_other_kinds += 1;
            continue;
        };

        if workspace.is_harness_false(member, target_kind, &bin.target_name) {
            skipped_harness_false += 1;
            continue;
        }

        let member_dir = match member.manifest_rel.parent() {
            Some(parent) => parent.to_confined_path(&scratch_ws_root),
            None => scratch_ws_root.clone(),
        };
        let target_label = format!("{}::{}::{}", member.name, target_kind, bin.target_name);
        let ipc_env = ChildIpcEnv::baseline(None);
        let (env_set, env_remove) = build_child_test_env(&ipc_env, &member_dir, &member.name);

        let list_spec = IsolatedCommandSpec {
            program: bin.executable.as_os_str().to_os_string(),
            args: vec![
                OsString::from("--list"),
                OsString::from("--format"),
                OsString::from("terse"),
            ],
            current_dir: member_dir.clone(),
            env_set: env_set.clone(),
            env_remove: env_remove.clone(),
            timeout: config.list_timeout,
            max_stdout_bytes: MAX_BUILD_STDOUT_BYTES,
            max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
        };
        let list_out = runner.run_command(&list_spec, cancel)?;
        classify_list_output(&list_out, &target_label, &scratch_ws_root)?;

        let (all_tests, bench_count) = parse_terse_list(&list_out.stdout);
        skipped_benchmarks += bench_count;

        let ignored_spec = IsolatedCommandSpec {
            program: bin.executable.as_os_str().to_os_string(),
            args: vec![
                OsString::from("--list"),
                OsString::from("--format"),
                OsString::from("terse"),
                OsString::from("--ignored"),
            ],
            current_dir: member_dir.clone(),
            env_set,
            env_remove,
            timeout: config.list_timeout,
            max_stdout_bytes: MAX_BUILD_STDOUT_BYTES,
            max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
        };
        let ignored_out = runner.run_command(&ignored_spec, cancel)?;
        classify_list_output(&ignored_out, &target_label, &scratch_ws_root)?;

        let (ignored_list, _) = parse_terse_list(&ignored_out.stdout);
        let ignored_set: BTreeSet<String> = ignored_list.into_iter().collect();

        for test_name in all_tests {
            if ignored_set.contains(&test_name) {
                skipped_ignored += 1;
                continue;
            }

            let key = CanonicalTestKey::from_parts(
                &member.name,
                target_kind,
                &bin.target_name,
                &test_name,
            )
            .map_err(|err| ExecError::IpcContract {
                detail: format!("invalid canonical test key for {target_label}: {err}"),
            })?;

            if !seen_keys.insert(key.clone()) {
                return Err(ExecError::IpcContract {
                    detail: format!("duplicate canonical test key discovered: {key}"),
                });
            }

            let included = config.test_filters.is_empty()
                || config
                    .test_filters
                    .iter()
                    .any(|pat| pat.is_match(key.as_str()) || pat.is_match(test_name.as_str()));
            let excluded = config
                .exclude_tests
                .iter()
                .any(|pat| pat.is_match(key.as_str()) || pat.is_match(test_name.as_str()));
            if !included || excluded {
                filtered_out_tests = filtered_out_tests.saturating_add(1);
                continue;
            }

            tests.push(DiscoveredBaselineTest {
                key,
                package_name: member.name.clone(),
                executable: bin.executable.clone(),
                member_dir: member_dir.clone(),
                test_name,
            });
        }
    }

    tests.sort_by(|a, b| a.key.cmp(&b.key));

    Ok(BaselineDiscoveryOutcome {
        tests,
        skipped_ignored,
        skipped_benchmarks,
        skipped_harness_false,
        skipped_other_kinds,
        filtered_out_tests,
    })
}

enum SingleTestOutcome {
    Passed {
        timing: TestBaselineTiming,
        reached_mutants: BTreeSet<MutantId>,
    },
    ExcludedFlaky {
        test_key: CanonicalTestKey,
    },
    Failed {
        test_key: CanonicalTestKey,
        failure_summary: String,
        stderr_summary: String,
    },
}

#[allow(clippy::too_many_arguments)]
fn run_single_baseline_test(
    idx: usize,
    test: &DiscoveredBaselineTest,
    reach_dir: &ReachDir,
    scratch_ws_root: &Path,
    workspace_root: &Path,
    prune_outcome: &PruneBuildOutcome,
    active_set: &BTreeSet<MutantId>,
    max_mutant_id: u32,
    runner: &dyn BaselineCommandRunner,
    clock: &dyn Clock,
    config: &BaselineRunConfig,
    cancel: &CancellationToken,
) -> Result<SingleTestOutcome, ExecError> {
    if cancel.is_cancelled() {
        return Err(ExecError::Cancelled);
    }

    let reach_file = reach_dir.create_reach_file(&format!("baseline-{idx}-attempt-0.reach"))?;
    let ipc_env =
        ChildIpcEnv::baseline(Some(&reach_file)).with_test_executable(test.executable.as_path());
    let (env_set, env_remove) =
        build_child_test_env(&ipc_env, &test.member_dir, &test.package_name);

    let spec = IsolatedCommandSpec {
        program: test.executable.as_os_str().to_os_string(),
        args: vec![OsString::from("--exact"), OsString::from(&test.test_name)],
        current_dir: test.member_dir.clone(),
        env_set,
        env_remove,
        timeout: config.baseline_test_timeout,
        max_stdout_bytes: MAX_BUILD_STDERR_BYTES,
        max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
    };

    let baseline_span = info_span!(
        "exec.baseline_run",
        "otel.kind" = "client",
        "os.type" = os_type_label(),
        test_key = %test.key,
        mutant_id = 0_u64,
        termination_mechanism = termination_mechanism_label(),
        reach_out_confined = true,
        reach_out_mode_ok = true,
        baseline_duration_ms = tracing::field::Empty,
        timeout_limit_ms = tracing::field::Empty,
        child_exit_signal = tracing::field::Empty,
        duration_ms = tracing::field::Empty,
    );
    let _entered = baseline_span.enter();

    let started_ms = clock.now_ms();
    let out = runner.run_command(&spec, cancel)?;
    let baseline_duration_ms = clock.now_ms().saturating_sub(started_ms);

    baseline_span.record("duration_ms", out.duration_ms);
    baseline_span.record("baseline_duration_ms", baseline_duration_ms);
    if let Some(sig) = out.exit_signal {
        baseline_span.record("child_exit_signal", i64::from(sig));
    }

    if out.cancelled {
        return Err(ExecError::Cancelled);
    }
    if is_runtime_ipc_failure(out.exit_code, &out.stderr) {
        return Err(ExecError::IpcContract {
            detail: extract_runtime_ipc_diagnostic(&out.stderr, Some(scratch_ws_root)),
        });
    }
    if let Some(stream) = out.output_limit_exceeded {
        return Err(ExecError::IpcContract {
            detail: format!("baseline test '{}' exceeded {stream} capture cap", test.key),
        });
    }

    if out.exit_code == Some(0) && !out.timed_out {
        let reached_mutants = {
            let _reach_span = info_span!(
                "ipc.reach_collect",
                "otel.kind" = "internal",
                "os.type" = os_type_label(),
                test_key = %test.key,
                mutant_id = 0_u64,
                reach_out_confined = true,
                reach_out_mode_ok = true,
            )
            .entered();
            let raw_reached = reach_file.read_reached(max_mutant_id)?;
            prune_outcome
                .attribution_map
                .expand_representative_reach(&raw_reached, active_set)
        };
        let timeout_limit_ms = compute_test_timeout_ms(
            baseline_duration_ms,
            config.timeout_multiplier,
            config.min_timeout_ms,
        );
        {
            let _timeout_span = info_span!(
                "exec.compute_test_timeout",
                "otel.kind" = "internal",
                "os.type" = os_type_label(),
                test_key = %test.key,
                baseline_duration_ms,
                timeout_multiplier = config.timeout_multiplier.get(),
                min_timeout_ms = config.min_timeout_ms,
                timeout_limit_ms,
            )
            .entered();
        }
        baseline_span.record("timeout_limit_ms", timeout_limit_ms);
        return Ok(SingleTestOutcome::Passed {
            timing: TestBaselineTiming {
                test_key: test.key.clone(),
                baseline_duration_ms,
                timeout_limit_ms,
            },
            reached_mutants,
        });
    }

    let workspace_roots = [scratch_ws_root, workspace_root];

    if !config.exclude_flaky {
        let failure_summary =
            extract_baseline_failure_summary(&test.test_name, &out, &workspace_roots);
        let stderr_summary =
            extract_baseline_stderr_summary(&test.test_name, &out, &workspace_roots);
        return Ok(SingleTestOutcome::Failed {
            test_key: test.key.clone(),
            failure_summary,
            stderr_summary,
        });
    }

    let retry_span = info_span!(
        "exec.flaky_retry",
        "otel.kind" = "client",
        "os.type" = os_type_label(),
        test_key = %test.key,
        mutant_id = 0_u64,
        termination_mechanism = termination_mechanism_label(),
        child_exit_signal = tracing::field::Empty,
        duration_ms = tracing::field::Empty,
    );
    let _retry_entered = retry_span.enter();

    let retry_ipc = ChildIpcEnv::baseline(None);
    let (retry_env_set, retry_env_remove) =
        build_child_test_env(&retry_ipc, &test.member_dir, &test.package_name);
    let retry_spec = IsolatedCommandSpec {
        program: test.executable.as_os_str().to_os_string(),
        args: vec![OsString::from("--exact"), OsString::from(&test.test_name)],
        current_dir: test.member_dir.clone(),
        env_set: retry_env_set,
        env_remove: retry_env_remove,
        timeout: config.baseline_test_timeout,
        max_stdout_bytes: MAX_BUILD_STDERR_BYTES,
        max_stderr_bytes: MAX_BUILD_STDERR_BYTES,
    };

    let retry_out = runner.run_command(&retry_spec, cancel)?;
    retry_span.record("duration_ms", retry_out.duration_ms);
    if let Some(sig) = retry_out.exit_signal {
        retry_span.record("child_exit_signal", i64::from(sig));
    }

    if retry_out.cancelled {
        return Err(ExecError::Cancelled);
    }
    if is_runtime_ipc_failure(retry_out.exit_code, &retry_out.stderr) {
        return Err(ExecError::IpcContract {
            detail: extract_runtime_ipc_diagnostic(&retry_out.stderr, Some(scratch_ws_root)),
        });
    }
    if let Some(stream) = retry_out.output_limit_exceeded {
        return Err(ExecError::IpcContract {
            detail: format!(
                "flaky retry for '{}' exceeded {stream} capture cap",
                test.key
            ),
        });
    }

    if retry_out.exit_code == Some(0) && !retry_out.timed_out {
        Ok(SingleTestOutcome::ExcludedFlaky {
            test_key: test.key.clone(),
        })
    } else {
        let retry_summary =
            extract_baseline_failure_summary(&test.test_name, &retry_out, &workspace_roots);
        let (failure_summary, stderr_summary) = if is_generic_fallback_summary(&retry_summary) {
            let initial_summary =
                extract_baseline_failure_summary(&test.test_name, &out, &workspace_roots);
            if is_generic_fallback_summary(&initial_summary) {
                (
                    retry_summary,
                    extract_baseline_stderr_summary(&test.test_name, &retry_out, &workspace_roots),
                )
            } else {
                (
                    initial_summary,
                    extract_baseline_stderr_summary(&test.test_name, &out, &workspace_roots),
                )
            }
        } else {
            (
                retry_summary,
                extract_baseline_stderr_summary(&test.test_name, &retry_out, &workspace_roots),
            )
        };
        Ok(SingleTestOutcome::Failed {
            test_key: test.key.clone(),
            failure_summary,
            stderr_summary,
        })
    }
}

fn format_test_keys_csv(keys: &[CanonicalTestKey]) -> String {
    keys.iter()
        .map(CanonicalTestKey::as_str)
        .collect::<Vec<_>>()
        .join(",")
}

fn record_baseline_fatal_error(
    first_fatal_err: &mut Option<ExecError>,
    err: ExecError,
    externally_cancelled: bool,
) {
    let replace = match first_fatal_err {
        None => true,
        Some(ExecError::Cancelled) => !matches!(err, ExecError::Cancelled) && !externally_cancelled,
        Some(_) => false,
    };
    if replace {
        *first_fatal_err = Some(err);
    }
}

/// Runs baseline test discovery, executes all discovered baseline tests across up
/// to `config.jobs` worker threads with isolated `0600` reach files, applies
/// fail-closed or opt-in single-retry flake handling, expands representative
/// reach IDs to all surviving siblings, and returns either [`BaselineCheckOutcome::Passed`]
/// or [`BaselineCheckOutcome::Failed`] carrying the populated [`BaselineSummary`] and
/// sanitized per-test failure summaries.
#[allow(clippy::too_many_arguments)]
pub fn run_baseline_checked(
    workspace: &TargetWorkspace,
    scratch: &ScratchWorkspace,
    prune_outcome: &PruneBuildOutcome,
    max_mutant_id: u32,
    runner: &dyn BaselineCommandRunner,
    clock: &dyn Clock,
    config: &BaselineRunConfig,
    cancel: &CancellationToken,
) -> Result<BaselineCheckOutcome, ExecError> {
    let baseline_started_ms = clock.now_ms();
    let discovery = discover_baseline_tests(
        workspace,
        scratch,
        &prune_outcome.compiled_test_binaries,
        runner,
        config,
        cancel,
    )?;

    if (!config.test_filters.is_empty() || !config.exclude_tests.is_empty())
        && discovery.tests.is_empty()
    {
        error!(
            input_rejected_reason = "invalid_flag",
            exit_code = 1_u64,
            "active test filters matched zero discovered tests"
        );
        return Err(ExecError::Model(TurtlesError::Config(
            ConfigError::InvalidField {
                field: "test_filters",
                detail: format!(
                    "active test filters matched zero discovered tests ({} discovered before filtering)",
                    discovery.filtered_out_tests
                ),
            },
        )));
    }

    let reach_dir = ensure_reach_dir(scratch)?;
    let scratch_ws_root = scratch.workspace_root();
    let workspace_root = workspace.root.as_path();
    let active_set: BTreeSet<MutantId> = prune_outcome.active_mutant_ids.iter().copied().collect();

    let total = discovery.tests.len();
    let slots: Vec<Mutex<Option<Result<SingleTestOutcome, ExecError>>>> =
        (0..total).map(|_| Mutex::new(None)).collect();

    if total > 0 {
        let worker_count = config.jobs.max(1).min(total).max(1);
        let next_idx = AtomicUsize::new(0);
        let local_cancel = cancel.child();
        let parent_span = tracing::Span::current();
        let dispatch = tracing::dispatcher::get_default(Clone::clone);

        thread::scope(|scope| {
            for _ in 0..worker_count {
                let worker_dispatch = dispatch.clone();
                let worker_span = parent_span.clone();
                let worker_cancel = &local_cancel;
                let next_idx_ref = &next_idx;
                let tests_ref = &discovery.tests;
                let reach_dir_ref = &reach_dir;
                let scratch_ws_root_ref = &scratch_ws_root;
                let active_set_ref = &active_set;
                let slots_ref = &slots;
                scope.spawn(move || {
                    tracing::dispatcher::with_default(&worker_dispatch, || {
                        let _span_guard = worker_span.enter();
                        loop {
                            if worker_cancel.is_cancelled() {
                                break;
                            }
                            let idx = next_idx_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= total {
                                break;
                            }
                            let res = run_single_baseline_test(
                                idx,
                                &tests_ref[idx],
                                reach_dir_ref,
                                scratch_ws_root_ref,
                                workspace_root,
                                prune_outcome,
                                active_set_ref,
                                max_mutant_id,
                                runner,
                                clock,
                                config,
                                worker_cancel,
                            );
                            if res.is_err() {
                                worker_cancel.cancel();
                            }
                            let mut guard =
                                slots_ref[idx].lock().unwrap_or_else(|p| p.into_inner());
                            *guard = Some(res);
                        }
                    });
                });
            }
        });
    }

    if cancel.is_cancelled() {
        return Err(ExecError::Cancelled);
    }

    let mut parsed_outcomes: Vec<SingleTestOutcome> = Vec::with_capacity(total);
    let mut first_fatal_err: Option<ExecError> = None;
    for slot in slots {
        let entry = slot.into_inner().unwrap_or_else(|p| p.into_inner());
        match entry {
            Some(Ok(outcome)) => parsed_outcomes.push(outcome),
            Some(Err(err)) => {
                record_baseline_fatal_error(&mut first_fatal_err, err, cancel.is_cancelled());
            }
            None => {}
        }
    }
    if let Some(err) = first_fatal_err {
        return Err(err);
    }

    let mut active_tests = Vec::new();
    let mut timings = BTreeMap::new();
    let mut test_to_mutants = BTreeMap::new();
    let mut failed_entries = Vec::new();
    let mut excluded_flaky_tests = Vec::new();

    for outcome in parsed_outcomes {
        match outcome {
            SingleTestOutcome::Passed {
                timing,
                reached_mutants,
            } => {
                let key = timing.test_key.clone();
                active_tests.push(key.clone());
                timings.insert(key.clone(), timing);
                test_to_mutants.insert(key, reached_mutants);
            }
            SingleTestOutcome::ExcludedFlaky { test_key } => {
                excluded_flaky_tests.push(test_key);
            }
            SingleTestOutcome::Failed {
                test_key,
                failure_summary,
                stderr_summary,
            } => {
                failed_entries.push(BaselineTestFailure {
                    test_key,
                    failure_summary,
                    stderr_summary,
                });
            }
        }
    }

    failed_entries.sort_by(|a, b| a.test_key.cmp(&b.test_key));
    excluded_flaky_tests.sort();

    let duration_ms = clock.now_ms().saturating_sub(baseline_started_ms);
    let flaky_csv = format_test_keys_csv(&excluded_flaky_tests);

    if !failed_entries.is_empty() {
        for failure in &failed_entries {
            error!(
                test_key = %failure.test_key,
                "baseline.failure_summary" = %failure.failure_summary,
                exclude_flaky = config.exclude_flaky,
                exit_code = 4_i64,
                "baseline test failed"
            );
        }

        let failed_tests: Vec<CanonicalTestKey> =
            failed_entries.iter().map(|f| f.test_key.clone()).collect();
        let failed_csv = format_test_keys_csv(&failed_tests);
        let aggregate_summary = failed_entries[0].failure_summary.as_str();
        error!(
            "baseline.ready" = true,
            "baseline.passed" = false,
            "baseline.failed_tests" = %failed_csv,
            "baseline.excluded_flaky_tests" = %flaky_csv,
            "baseline.failure_summary" = %aggregate_summary,
            exclude_flaky = config.exclude_flaky,
            exit_code = 4_i64,
            duration_ms,
            "baseline verification failed closed"
        );

        let detail = format_baseline_failure_detail(&failed_entries);
        let stderr_detail = format_baseline_stderr_detail(&failed_entries);
        let error = if config.exclude_flaky {
            ExecError::FlakyBaseline(FlakyBaselineError::with_stderr_detail(
                detail,
                stderr_detail,
            ))
        } else {
            ExecError::BaselineFailed(BaselineFailureError::with_stderr_detail(
                detail,
                stderr_detail,
            ))
        };
        let summary = BaselineSummary {
            ready: true,
            passed: false,
            tests_total: total as u64,
            failed_tests,
            excluded_flaky_tests,
            duration_ms,
        };
        return Ok(BaselineCheckOutcome::Failed {
            summary,
            failures: failed_entries,
            error,
        });
    }

    let reach_graph =
        ReachGraph::from_active_and_hits(&prune_outcome.active_mutant_ids, test_to_mutants);
    let summary = BaselineSummary {
        ready: true,
        passed: true,
        tests_total: total as u64,
        failed_tests: Vec::new(),
        excluded_flaky_tests,
        duration_ms,
    };

    info!(
        "baseline.ready" = true,
        "baseline.passed" = true,
        "baseline.failed_tests" = "",
        "baseline.excluded_flaky_tests" = %flaky_csv,
        exclude_flaky = config.exclude_flaky,
        duration_ms,
        "baseline verification passed"
    );

    let discovered_tests = discovery
        .tests
        .into_iter()
        .map(|test| (test.key.clone(), test))
        .collect();

    Ok(BaselineCheckOutcome::Passed(BaselineExecutionResult {
        outcome: BaselineVerificationOutcome {
            summary,
            active_tests,
            timings,
            reach_graph,
        },
        discovered_tests,
    }))
}

/// Runs baseline test discovery, executes all discovered baseline tests across up
/// to `config.jobs` worker threads with isolated `0600` reach files, applies
/// fail-closed or opt-in single-retry flake handling, expands representative
/// reach IDs to all surviving siblings, and returns both the deterministic
/// [`BaselineVerificationOutcome`] and the retained [`DiscoveredBaselineTest`] map.
#[allow(clippy::too_many_arguments)]
pub fn run_baseline_with_targets(
    workspace: &TargetWorkspace,
    scratch: &ScratchWorkspace,
    prune_outcome: &PruneBuildOutcome,
    max_mutant_id: u32,
    runner: &dyn BaselineCommandRunner,
    clock: &dyn Clock,
    config: &BaselineRunConfig,
    cancel: &CancellationToken,
) -> Result<BaselineExecutionResult, ExecError> {
    match run_baseline_checked(
        workspace,
        scratch,
        prune_outcome,
        max_mutant_id,
        runner,
        clock,
        config,
        cancel,
    )? {
        BaselineCheckOutcome::Passed(result) => Ok(result),
        BaselineCheckOutcome::Failed { error, .. } => Err(error),
    }
}

/// Runs baseline test discovery, executes all discovered baseline tests across up
/// to `config.jobs` worker threads with isolated `0600` reach files, applies
/// fail-closed or opt-in single-retry flake handling, expands representative
/// reach IDs to all surviving siblings, and returns a deterministic [`ReachGraph`].
#[allow(clippy::too_many_arguments)]
pub fn run_baseline_and_build_reach_graph(
    workspace: &TargetWorkspace,
    scratch: &ScratchWorkspace,
    prune_outcome: &PruneBuildOutcome,
    max_mutant_id: u32,
    runner: &dyn BaselineCommandRunner,
    clock: &dyn Clock,
    config: &BaselineRunConfig,
    cancel: &CancellationToken,
) -> Result<BaselineVerificationOutcome, ExecError> {
    run_baseline_with_targets(
        workspace,
        scratch,
        prune_outcome,
        max_mutant_id,
        runner,
        clock,
        config,
        cancel,
    )
    .map(|res| res.outcome)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::{BTreeSet, VecDeque};
    use std::ffi::OsString;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use turtles_model::{
        AttributionSpan, CanonicalTestKey, CliConfigOverrides, ExitCode, MAX_BUILD_STDERR_BYTES,
        MAX_BUILD_STDOUT_BYTES, MutantId, MutantSpanKind, ResolvedRunConfig, TimeoutMultiplier,
        WorkspaceAttributionMap, WorkspaceRelPath,
    };

    use super::{
        BaselineCommandRunner, BaselineRunConfig, Clock, DEFAULT_BASELINE_TEST_TIMEOUT_MS,
        DEFAULT_TEST_LIST_TIMEOUT_MS, ProcessBaselineCommandRunner, SystemClock,
        compute_test_timeout_ms, discover_baseline_tests, run_baseline_and_build_reach_graph,
    };
    use crate::ipc::{MUTANT_ID_ENV, REACH_OUT_ENV};
    use crate::process::{IsolatedCommandOutput, IsolatedCommandSpec};
    use crate::prune::{CompiledTestBinary, PruneBuildOutcome};
    use crate::scratch::{ScratchOptions, ScratchWorkspace, prepare_scratch};
    use crate::workspace::{DiscoverOptions, TargetWorkspace, discover_workspace};
    use crate::{CancellationToken, ExecError};

    mockall::mock! {
        pub BaselineCommandRunner {}
        impl BaselineCommandRunner for BaselineCommandRunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError>;
        }
    }

    struct FakeClock {
        ticks: Mutex<VecDeque<u64>>,
        fallback: AtomicU64,
    }

    impl FakeClock {
        fn new(values: impl IntoIterator<Item = u64>) -> Self {
            let queue: VecDeque<u64> = values.into_iter().collect();
            let last = queue.back().copied().unwrap_or(0);
            Self {
                ticks: Mutex::new(queue),
                fallback: AtomicU64::new(last),
            }
        }
    }

    impl Clock for FakeClock {
        fn now_ms(&self) -> u64 {
            let mut guard = self.ticks.lock().unwrap();
            if let Some(next) = guard.pop_front() {
                self.fallback.store(next, Ordering::Release);
                next
            } else {
                self.fallback.load(Ordering::Acquire)
            }
        }
    }

    fn mid(raw: u32) -> MutantId {
        MutantId::try_from(raw).unwrap()
    }

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    fn ok_output(stdout: &str) -> IsolatedCommandOutput {
        IsolatedCommandOutput {
            exit_code: Some(0),
            exit_signal: None,
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            timed_out: false,
            cancelled: false,
            output_limit_exceeded: None,
            duration_ms: 5,
        }
    }

    fn make_workspace_and_scratch() -> (tempfile::TempDir, TargetWorkspace, ScratchWorkspace) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("tests")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            r#"[package]
name = "mini-pkg"
version = "0.1.0"
edition = "2024"

[[test]]
name = "custom_harness"
harness = false
"#,
        )
        .unwrap();
        fs::write(dir.path().join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();
        fs::write(dir.path().join("tests/custom_harness.rs"), "fn main() {}\n").unwrap();

        let ws = discover_workspace(dir.path(), &DiscoverOptions::default()).unwrap();
        let scratch = prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap();
        (dir, ws, scratch)
    }

    fn lib_binary(scratch: &ScratchWorkspace) -> CompiledTestBinary {
        CompiledTestBinary {
            package_id: "path+file:///ws#mini-pkg@0.1.0".to_owned(),
            manifest_path: scratch.workspace_root().join("Cargo.toml"),
            target_name: "mini_pkg".to_owned(),
            target_kinds: vec!["lib".to_owned()],
            executable: scratch.cargo_target_dir().join("debug/deps/mini_pkg-bin"),
        }
    }

    fn sample_prune_outcome(bins: Vec<CompiledTestBinary>) -> PruneBuildOutcome {
        let mut map = WorkspaceAttributionMap::new();
        map.insert(
            rel("src/lib.rs"),
            vec![AttributionSpan {
                start_byte: 0,
                end_byte: 40,
                kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
            }],
        );
        PruneBuildOutcome {
            iterations: 0,
            build_duration_ms: 0,
            pruned_mutant_ids: BTreeSet::new(),
            active_mutant_ids: vec![mid(1), mid(2), mid(3)],
            compiled_test_binaries: bins,
            attribution_map: map,
        }
    }

    #[test]
    fn timeout_math_and_config_defaults_enforce_min_and_saturating_bounds() {
        let mult_5 = TimeoutMultiplier::try_from(5.0).unwrap();
        let mult_1_5 = TimeoutMultiplier::try_from(1.5).unwrap();
        assert_eq!(compute_test_timeout_ms(0, mult_5, 5_000), 5_000);
        assert_eq!(compute_test_timeout_ms(100, mult_5, 5_000), 5_000);
        assert_eq!(compute_test_timeout_ms(2_000, mult_5, 5_000), 10_000);
        assert_eq!(compute_test_timeout_ms(3_333, mult_1_5, 1_000), 5_000);
        assert_eq!(compute_test_timeout_ms(u64::MAX, mult_5, 5_000), u64::MAX);

        let sys_clock = SystemClock::default();
        let t0 = sys_clock.now_ms();
        let t1 = sys_clock.now_ms();
        assert!(t1 >= t0);

        let default_cfg = BaselineRunConfig::default();
        assert!(!default_cfg.exclude_flaky);
        assert!(default_cfg.jobs >= 1);
        assert_eq!(
            default_cfg.baseline_test_timeout,
            Duration::from_millis(DEFAULT_BASELINE_TEST_TIMEOUT_MS)
        );
        assert_eq!(
            default_cfg.list_timeout,
            Duration::from_millis(DEFAULT_TEST_LIST_TIMEOUT_MS)
        );

        let resolved = ResolvedRunConfig::resolve(
            None,
            &CliConfigOverrides {
                exclude_flaky: Some(true),
                min_timeout_ms: Some(400_000),
                jobs: Some(3),
                ..CliConfigOverrides::default()
            },
        )
        .unwrap();
        let from_resolved = BaselineRunConfig::from_run_config(&resolved);
        assert!(from_resolved.exclude_flaky);
        assert_eq!(from_resolved.jobs, 3);
        assert_eq!(
            from_resolved.baseline_test_timeout,
            Duration::from_millis(400_000)
        );

        // Verify ProcessBaselineCommandRunner delegates cleanly on pre-cancelled token.
        let cancel = CancellationToken::new();
        cancel.cancel();
        let runner = ProcessBaselineCommandRunner;
        let spec = IsolatedCommandSpec {
            program: OsString::from("noop"),
            args: vec![],
            current_dir: PathBuf::from("."),
            env_set: vec![],
            env_remove: vec![],
            timeout: Duration::from_secs(1),
            max_stdout_bytes: 64,
            max_stderr_bytes: 64,
        };
        assert!(runner.run_command(&spec, &cancel).unwrap().cancelled);
    }

    #[test]
    fn discovery_filters_ignored_benchmarks_harness_false_other_kinds_and_macos_private() {
        let (_dir, ws, scratch) = make_workspace_and_scratch();
        let cancel = CancellationToken::new();
        let cfg = BaselineRunConfig {
            jobs: 1,
            ..BaselineRunConfig::default()
        };

        // Construct bins: 1 valid lib, 1 harness=false test (must never be spawned), 1 example (skipped_other_kinds).
        let lib_bin = lib_binary(&scratch);
        let harness_false_bin = CompiledTestBinary {
            package_id: "path+file:///ws#mini-pkg@0.1.0".to_owned(),
            manifest_path: scratch.workspace_root().join("Cargo.toml"),
            target_name: "custom_harness".to_owned(),
            target_kinds: vec!["test".to_owned()],
            executable: scratch.cargo_target_dir().join("debug/deps/custom-bin"),
        };
        let example_bin = CompiledTestBinary {
            package_id: "path+file:///ws#mini-pkg@0.1.0".to_owned(),
            manifest_path: scratch.workspace_root().join("Cargo.toml"),
            target_name: "demo_example".to_owned(),
            target_kinds: vec!["example".to_owned()],
            executable: scratch.cargo_target_dir().join("debug/deps/example-bin"),
        };

        let mut runner = MockBaselineCommandRunner::new();
        let mut call = 0usize;
        runner
            .expect_run_command()
            .times(2)
            .returning(move |spec, _| {
                call += 1;
                assert_eq!(spec.max_stdout_bytes, MAX_BUILD_STDOUT_BYTES);
                assert_eq!(spec.max_stderr_bytes, MAX_BUILD_STDERR_BYTES);
                assert!(
                    spec.env_set
                        .iter()
                        .any(|(k, v)| k == "CARGO_PKG_NAME" && v == "mini-pkg")
                );
                assert!(spec.env_set.iter().any(|(k, _)| k == "CARGO_MANIFEST_DIR"));
                if call == 1 {
                    Ok(ok_output(
                        "b_test: test\r\na_test: test\r\nslow_ignored: test\r\nbench_it: benchmark\r\n",
                    ))
                } else {
                    Ok(ok_output("slow_ignored: test\r\n"))
                }
            });

        let outcome = discover_baseline_tests(
            &ws,
            &scratch,
            &[harness_false_bin, example_bin, lib_bin],
            &runner,
            &cfg,
            &cancel,
        )
        .unwrap();

        assert_eq!(outcome.skipped_harness_false, 1);
        assert_eq!(outcome.skipped_other_kinds, 1);
        assert_eq!(outcome.skipped_benchmarks, 1);
        assert_eq!(outcome.skipped_ignored, 1);
        assert_eq!(outcome.tests.len(), 2);
        assert_eq!(
            outcome.tests[0].key.as_str(),
            "mini-pkg::lib::mini_pkg::a_test"
        );
        assert_eq!(
            outcome.tests[1].key.as_str(),
            "mini-pkg::lib::mini_pkg::b_test"
        );
    }

    #[test]
    fn discovery_fails_closed_on_unmatched_manifest_and_subprocess_errors() {
        let (_dir, ws, scratch) = make_workspace_and_scratch();
        let cancel = CancellationToken::new();
        let cfg = BaselineRunConfig {
            jobs: 1,
            ..BaselineRunConfig::default()
        };

        // 1. Unmatched manifest fails closed (exit 1 IpcContract).
        let foreign_bin = CompiledTestBinary {
            package_id: "path+file:///other#other@0.1.0".to_owned(),
            manifest_path: PathBuf::from("/completely/outside/Cargo.toml"),
            target_name: "other".to_owned(),
            target_kinds: vec!["lib".to_owned()],
            executable: PathBuf::from("/completely/outside/bin"),
        };
        let mut runner = MockBaselineCommandRunner::new();
        runner.expect_run_command().times(0);
        let err = discover_baseline_tests(&ws, &scratch, &[foreign_bin], &runner, &cfg, &cancel)
            .unwrap_err();
        assert!(matches!(err, ExecError::IpcContract { .. }));
        assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);

        // 2. Subprocess error modes during --list: cancelled, exit-101 runtime IPC, timeout, output cap, non-zero.
        let lib_bin = lib_binary(&scratch);
        let failure_outputs = [
            (
                IsolatedCommandOutput {
                    exit_code: None,
                    exit_signal: None,
                    stdout: vec![],
                    stderr: vec![],
                    timed_out: false,
                    cancelled: true,
                    output_limit_exceeded: None,
                    duration_ms: 1,
                },
                true,
            ),
            (
                IsolatedCommandOutput {
                    exit_code: Some(101),
                    exit_signal: None,
                    stdout: vec![],
                    stderr: b"turtles-runtime: bad init\n".to_vec(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                    duration_ms: 1,
                },
                false,
            ),
            (
                IsolatedCommandOutput {
                    exit_code: None,
                    exit_signal: None,
                    stdout: vec![],
                    stderr: vec![],
                    timed_out: true,
                    cancelled: false,
                    output_limit_exceeded: None,
                    duration_ms: 1,
                },
                false,
            ),
            (
                IsolatedCommandOutput {
                    exit_code: None,
                    exit_signal: None,
                    stdout: vec![],
                    stderr: vec![],
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: Some("stdout"),
                    duration_ms: 1,
                },
                false,
            ),
            (
                IsolatedCommandOutput {
                    exit_code: Some(2),
                    exit_signal: None,
                    stdout: vec![],
                    stderr: b"usage error\n".to_vec(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                    duration_ms: 1,
                },
                false,
            ),
        ];

        for (out, expect_cancelled) in failure_outputs {
            let mut mock = MockBaselineCommandRunner::new();
            mock.expect_run_command()
                .times(1)
                .returning(move |_, _| Ok(out.clone()));
            let err = discover_baseline_tests(
                &ws,
                &scratch,
                std::slice::from_ref(&lib_bin),
                &mock,
                &cfg,
                &cancel,
            )
            .unwrap_err();
            if expect_cancelled {
                assert!(matches!(err, ExecError::Cancelled));
            } else {
                assert!(matches!(err, ExecError::IpcContract { .. }));
            }
            assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
        }

        // 3. Duplicate canonical test keys fail closed.
        let mut dup_runner = MockBaselineCommandRunner::new();
        let mut call = 0usize;
        dup_runner
            .expect_run_command()
            .times(2)
            .returning(move |_, _| {
                call += 1;
                if call == 1 {
                    Ok(ok_output("same_test: test\nsame_test: test\n"))
                } else {
                    Ok(ok_output(""))
                }
            });
        let dup_err =
            discover_baseline_tests(&ws, &scratch, &[lib_bin], &dup_runner, &cfg, &cancel)
                .unwrap_err();
        assert!(matches!(dup_err, ExecError::IpcContract { .. }));
    }

    #[test]
    fn baseline_run_expands_siblings_preserves_zero_reach_and_uses_fake_clock() {
        let (_dir, ws, scratch) = make_workspace_and_scratch();
        let cancel = CancellationToken::new();
        let prune = sample_prune_outcome(vec![lib_binary(&scratch)]);
        let cfg = BaselineRunConfig {
            exclude_flaky: false,
            timeout_multiplier: TimeoutMultiplier::try_from(4.0).unwrap(),
            min_timeout_ms: 5_000,
            jobs: 1,
            ..BaselineRunConfig::default()
        };

        // Ticks: baseline_start=100, t1_start=110, t1_end=2110 (2000ms -> 8000ms timeout),
        // t2_start=2120, t2_end=2150 (30ms -> min 5000ms), baseline_end=2200 (total 2100ms).
        let clock = FakeClock::new([100, 110, 2_110, 2_120, 2_150, 2_200]);

        let mut runner = MockBaselineCommandRunner::new();
        let mut call = 0usize;
        runner
            .expect_run_command()
            .times(4)
            .returning(move |spec, _| {
                call += 1;
                match call {
                    1 => Ok(ok_output("t_two: test\nt_one: test\n")),
                    2 => Ok(ok_output("")),
                    3 => {
                        // t_one reaches representative mutant 1 -> expands to {1, 2}.
                        assert_eq!(spec.max_stdout_bytes, MAX_BUILD_STDERR_BYTES);
                        assert_eq!(spec.max_stderr_bytes, MAX_BUILD_STDERR_BYTES);
                        assert!(
                            spec.env_set
                                .iter()
                                .any(|(k, v)| k == MUTANT_ID_ENV && v == "0")
                        );
                        let reach_path = spec
                            .env_set
                            .iter()
                            .find(|(k, _)| k == REACH_OUT_ENV)
                            .map(|(_, v)| PathBuf::from(v))
                            .expect("TURTLES_REACH_OUT must be set");
                        fs::write(&reach_path, "1\n").unwrap();
                        Ok(ok_output(""))
                    }
                    4 => {
                        // t_two reaches nothing.
                        Ok(ok_output(""))
                    }
                    _ => unreachable!(),
                }
            });

        let outcome = run_baseline_and_build_reach_graph(
            &ws, &scratch, &prune, 3, &runner, &clock, &cfg, &cancel,
        )
        .unwrap();

        assert!(outcome.summary.ready);
        assert!(outcome.summary.passed);
        assert_eq!(outcome.summary.tests_total, 2);
        assert!(outcome.summary.failed_tests.is_empty());
        assert!(outcome.summary.excluded_flaky_tests.is_empty());
        assert_eq!(outcome.summary.duration_ms, 2_100);

        let t1 = CanonicalTestKey::from_parts("mini-pkg", "lib", "mini_pkg", "t_one").unwrap();
        let t2 = CanonicalTestKey::from_parts("mini-pkg", "lib", "mini_pkg", "t_two").unwrap();
        assert_eq!(outcome.active_tests, vec![t1.clone(), t2.clone()]);
        assert_eq!(outcome.timings[&t1].baseline_duration_ms, 2_000);
        assert_eq!(outcome.timings[&t1].timeout_limit_ms, 8_000);
        assert_eq!(outcome.timings[&t2].baseline_duration_ms, 30);
        assert_eq!(outcome.timings[&t2].timeout_limit_ms, 5_000);

        // Representative 1 expanded to siblings {1, 2}; mutant 3 preserved natively as zero-reach.
        assert_eq!(
            outcome.reach_graph.tests_for_mutant(mid(1)),
            std::slice::from_ref(&t1)
        );
        assert_eq!(
            outcome.reach_graph.tests_for_mutant(mid(2)),
            std::slice::from_ref(&t1)
        );
        assert!(outcome.reach_graph.tests_for_mutant(mid(3)).is_empty());
        assert_eq!(outcome.reach_graph.zero_reach_mutants(), vec![mid(3)]);
    }

    #[test]
    fn baseline_run_fails_closed_and_handles_single_retry_flaky_exclusion_and_ipc_errors() {
        let (_dir, ws, scratch) = make_workspace_and_scratch();
        let cancel = CancellationToken::new();
        let prune = sample_prune_outcome(vec![lib_binary(&scratch)]);

        // 1. Default exclude_flaky = false aborts exit 4 on failing test (normal exit 101 panic).
        {
            let cfg = BaselineRunConfig {
                exclude_flaky: false,
                jobs: 1,
                ..BaselineRunConfig::default()
            };
            let clock = FakeClock::new([0, 10, 20, 30]);
            let mut runner = MockBaselineCommandRunner::new();
            let mut call = 0usize;
            runner.expect_run_command().times(3).returning(move |_, _| {
                call += 1;
                match call {
                    1 => Ok(ok_output("red_test: test\n")),
                    2 => Ok(ok_output("")),
                    3 => Ok(IsolatedCommandOutput {
                        exit_code: Some(101),
                        exit_signal: None,
                        stdout: vec![],
                        stderr: b"thread 'red_test' panicked at 'boom'\n".to_vec(),
                        timed_out: false,
                        cancelled: false,
                        output_limit_exceeded: None,
                        duration_ms: 5,
                    }),
                    _ => unreachable!(),
                }
            });
            let err = run_baseline_and_build_reach_graph(
                &ws, &scratch, &prune, 3, &runner, &clock, &cfg, &cancel,
            )
            .unwrap_err();
            assert!(matches!(err, ExecError::BaselineFailed(_)));
            assert_eq!(err.exit_code(), ExitCode::BaselineFailure);
            assert!(
                err.to_string()
                    .contains("mini-pkg::lib::mini_pkg::red_test")
            );
        }

        // 2. Opt-in exclude_flaky = true: single retry passes -> excluded_flaky_tests and omitted from reach graph.
        {
            let (_d2, ws2, scratch2) = make_workspace_and_scratch();
            let prune2 = sample_prune_outcome(vec![lib_binary(&scratch2)]);
            let cfg = BaselineRunConfig {
                exclude_flaky: true,
                jobs: 1,
                ..BaselineRunConfig::default()
            };
            let clock = FakeClock::new([0, 10, 20, 30, 40, 50]);
            let mut runner = MockBaselineCommandRunner::new();
            let mut call = 0usize;
            runner
                .expect_run_command()
                .times(5)
                .returning(move |spec, _| {
                    call += 1;
                    match call {
                        1 => Ok(ok_output("flaky_one: test\nsteady_one: test\n")),
                        2 => Ok(ok_output("")),
                        3 => Ok(IsolatedCommandOutput {
                            exit_code: Some(101),
                            exit_signal: None,
                            stdout: vec![],
                            stderr: b"transient failure\n".to_vec(),
                            timed_out: false,
                            cancelled: false,
                            output_limit_exceeded: None,
                            duration_ms: 4,
                        }),
                        4 => {
                            // Single retry runs with TURTLES_REACH_OUT removed.
                            assert!(spec.env_remove.contains(&OsString::from(REACH_OUT_ENV)));
                            Ok(ok_output(""))
                        }
                        5 => Ok(ok_output("")),
                        _ => unreachable!(),
                    }
                });
            let outcome = run_baseline_and_build_reach_graph(
                &ws2, &scratch2, &prune2, 3, &runner, &clock, &cfg, &cancel,
            )
            .unwrap();
            let flaky_key =
                CanonicalTestKey::from_parts("mini-pkg", "lib", "mini_pkg", "flaky_one").unwrap();
            let steady_key =
                CanonicalTestKey::from_parts("mini-pkg", "lib", "mini_pkg", "steady_one").unwrap();
            assert_eq!(outcome.summary.tests_total, 2);
            assert_eq!(outcome.summary.excluded_flaky_tests, vec![flaky_key]);
            assert_eq!(outcome.active_tests, vec![steady_key]);
        }

        // 3. Opt-in exclude_flaky = true: retry also fails -> FlakyBaseline (exit 4).
        {
            let (_d3, ws3, scratch3) = make_workspace_and_scratch();
            let prune3 = sample_prune_outcome(vec![lib_binary(&scratch3)]);
            let cfg = BaselineRunConfig {
                exclude_flaky: true,
                jobs: 1,
                ..BaselineRunConfig::default()
            };
            let clock = FakeClock::new([0, 10, 20, 30]);
            let mut runner = MockBaselineCommandRunner::new();
            let mut call = 0usize;
            runner.expect_run_command().times(4).returning(move |_, _| {
                call += 1;
                match call {
                    1 => Ok(ok_output("always_red: test\n")),
                    2 => Ok(ok_output("")),
                    3 | 4 => Ok(IsolatedCommandOutput {
                        exit_code: None,
                        exit_signal: Some(9),
                        stdout: vec![],
                        stderr: vec![],
                        timed_out: true,
                        cancelled: false,
                        output_limit_exceeded: None,
                        duration_ms: 50,
                    }),
                    _ => unreachable!(),
                }
            });
            let err = run_baseline_and_build_reach_graph(
                &ws3, &scratch3, &prune3, 3, &runner, &clock, &cfg, &cancel,
            )
            .unwrap_err();
            assert!(matches!(err, ExecError::FlakyBaseline(_)));
            assert_eq!(err.exit_code(), ExitCode::BaselineFailure);
        }

        // 4. Ruling R-20261202-0001: exit 101 + "turtles-runtime: " -> IpcContract (exit 1), even when exclude_flaky = true.
        for (attempt_err, expect_cancel) in [
            (
                IsolatedCommandOutput {
                    exit_code: Some(101),
                    exit_signal: None,
                    stdout: vec![],
                    stderr: b"turtles-runtime: invalid TURTLES_MUTANT_ID\n".to_vec(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                    duration_ms: 2,
                },
                false,
            ),
            (
                IsolatedCommandOutput {
                    exit_code: None,
                    exit_signal: None,
                    stdout: vec![],
                    stderr: vec![],
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: Some("stderr"),
                    duration_ms: 2,
                },
                false,
            ),
            (
                IsolatedCommandOutput {
                    exit_code: None,
                    exit_signal: None,
                    stdout: vec![],
                    stderr: vec![],
                    timed_out: false,
                    cancelled: true,
                    output_limit_exceeded: None,
                    duration_ms: 2,
                },
                true,
            ),
        ] {
            let (_dx, wsx, scratchx) = make_workspace_and_scratch();
            let prunex = sample_prune_outcome(vec![lib_binary(&scratchx)]);
            let cfg = BaselineRunConfig {
                exclude_flaky: true,
                jobs: 1,
                ..BaselineRunConfig::default()
            };
            let clock = FakeClock::new([0, 10, 20]);
            let mut runner = MockBaselineCommandRunner::new();
            let mut call = 0usize;
            runner.expect_run_command().times(3).returning(move |_, _| {
                call += 1;
                match call {
                    1 => Ok(ok_output("t_ipc: test\n")),
                    2 => Ok(ok_output("")),
                    3 => Ok(attempt_err.clone()),
                    _ => unreachable!(),
                }
            });
            let err = run_baseline_and_build_reach_graph(
                &wsx, &scratchx, &prunex, 3, &runner, &clock, &cfg, &cancel,
            )
            .unwrap_err();
            if expect_cancel {
                assert!(matches!(err, ExecError::Cancelled));
            } else {
                assert!(matches!(err, ExecError::IpcContract { .. }));
            }
            assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
        }

        // 5. Retry-phase IPC error / cap overflow / cancellation fail closed with exit 1.
        for (retry_out, expect_cancel) in [
            (
                IsolatedCommandOutput {
                    exit_code: Some(101),
                    exit_signal: None,
                    stdout: vec![],
                    stderr: b"turtles-runtime: retry ipc fail\n".to_vec(),
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: None,
                    duration_ms: 1,
                },
                false,
            ),
            (
                IsolatedCommandOutput {
                    exit_code: None,
                    exit_signal: None,
                    stdout: vec![],
                    stderr: vec![],
                    timed_out: false,
                    cancelled: false,
                    output_limit_exceeded: Some("stdout"),
                    duration_ms: 1,
                },
                false,
            ),
            (
                IsolatedCommandOutput {
                    exit_code: None,
                    exit_signal: None,
                    stdout: vec![],
                    stderr: vec![],
                    timed_out: false,
                    cancelled: true,
                    output_limit_exceeded: None,
                    duration_ms: 1,
                },
                true,
            ),
        ] {
            let (_dy, wsy, scratchy) = make_workspace_and_scratch();
            let pruney = sample_prune_outcome(vec![lib_binary(&scratchy)]);
            let cfg = BaselineRunConfig {
                exclude_flaky: true,
                jobs: 1,
                ..BaselineRunConfig::default()
            };
            let clock = FakeClock::new([0, 10, 20]);
            let mut runner = MockBaselineCommandRunner::new();
            let mut call = 0usize;
            runner.expect_run_command().times(4).returning(move |_, _| {
                call += 1;
                match call {
                    1 => Ok(ok_output("t_retry: test\n")),
                    2 => Ok(ok_output("")),
                    3 => Ok(IsolatedCommandOutput {
                        exit_code: Some(101),
                        exit_signal: None,
                        stdout: vec![],
                        stderr: b"normal panic\n".to_vec(),
                        timed_out: false,
                        cancelled: false,
                        output_limit_exceeded: None,
                        duration_ms: 1,
                    }),
                    4 => Ok(retry_out.clone()),
                    _ => unreachable!(),
                }
            });
            let err = run_baseline_and_build_reach_graph(
                &wsy, &scratchy, &pruney, 3, &runner, &clock, &cfg, &cancel,
            )
            .unwrap_err();
            if expect_cancel {
                assert!(matches!(err, ExecError::Cancelled));
            } else {
                assert!(matches!(err, ExecError::IpcContract { .. }));
            }
            assert_eq!(err.exit_code(), ExitCode::InternalOrUsageError);
        }
    }

    #[test]
    fn linked_baseline_cancel_preserves_originating_ipc_error_over_sibling_cancelled() {
        use std::sync::{Arc, Barrier};

        // 1. Direct helper precedence matrix (sibling Cancelled vs originating non-Cancelled vs external cancel).
        let mut slot = None;
        super::record_baseline_fatal_error(&mut slot, ExecError::Cancelled, false);
        super::record_baseline_fatal_error(
            &mut slot,
            ExecError::IpcContract {
                detail: "originating baseline ipc".to_owned(),
            },
            false,
        );
        assert!(matches!(slot, Some(ExecError::IpcContract { .. })));

        let mut ext_slot = None;
        super::record_baseline_fatal_error(&mut ext_slot, ExecError::Cancelled, true);
        super::record_baseline_fatal_error(
            &mut ext_slot,
            ExecError::IpcContract {
                detail: "late ipc after external cancel".to_owned(),
            },
            true,
        );
        assert!(matches!(ext_slot, Some(ExecError::Cancelled)));

        // 2. Parallel baseline workers: slot 0 (`a_waiter`) is cancelled by slot 1 (`b_ipc_fail`)
        //    via `local_cancel = cancel.child()`, and `IpcContract` wins over slot 0's `Cancelled`.
        let (_dir, ws, scratch) = make_workspace_and_scratch();
        let prune = sample_prune_outcome(vec![lib_binary(&scratch)]);
        let cfg = BaselineRunConfig {
            jobs: 2,
            ..BaselineRunConfig::default()
        };
        let clock = FakeClock::new([0, 10, 20, 30, 40]);

        struct ParallelIpcRaceRunner {
            barrier: Arc<Barrier>,
        }

        impl BaselineCommandRunner for ParallelIpcRaceRunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                if spec.args.iter().any(|a| a == "--list") {
                    if spec.args.iter().any(|a| a == "--ignored") {
                        return Ok(ok_output(""));
                    }
                    return Ok(ok_output("a_waiter: test\nb_ipc_fail: test\n"));
                }
                self.barrier.wait();
                if spec.args.iter().any(|a| a == "b_ipc_fail") {
                    Ok(IsolatedCommandOutput {
                        exit_code: Some(101),
                        exit_signal: None,
                        stdout: vec![],
                        stderr: b"turtles-runtime: fatal baseline ipc\n".to_vec(),
                        timed_out: false,
                        cancelled: false,
                        output_limit_exceeded: None,
                        duration_ms: 2,
                    })
                } else {
                    while !cancel.is_cancelled() {
                        std::thread::yield_now();
                    }
                    Ok(IsolatedCommandOutput {
                        exit_code: None,
                        exit_signal: None,
                        stdout: vec![],
                        stderr: vec![],
                        timed_out: false,
                        cancelled: true,
                        output_limit_exceeded: None,
                        duration_ms: 2,
                    })
                }
            }
        }

        let external_cancel = CancellationToken::new();
        let runner = ParallelIpcRaceRunner {
            barrier: Arc::new(Barrier::new(2)),
        };
        let err = run_baseline_and_build_reach_graph(
            &ws,
            &scratch,
            &prune,
            3,
            &runner,
            &clock,
            &cfg,
            &external_cancel,
        )
        .unwrap_err();
        assert!(
            matches!(err, ExecError::IpcContract { .. }),
            "expected originating IpcContract to beat sibling Cancelled, got {err:?}"
        );
        assert!(
            !external_cancel.is_cancelled(),
            "internal sibling abort must not mutate caller external CancellationToken"
        );

        // 3. External cancellation propagates immediately through `cancel.child()` into in-flight workers.
        let (_dir_ext, ws_ext, scratch_ext) = make_workspace_and_scratch();
        let prune_ext = sample_prune_outcome(vec![lib_binary(&scratch_ext)]);
        let (started_tx, started_rx) = crossbeam_channel::bounded::<()>(2);
        struct ExternalCancelRunner {
            started_tx: crossbeam_channel::Sender<()>,
        }
        impl BaselineCommandRunner for ExternalCancelRunner {
            fn run_command(
                &self,
                spec: &IsolatedCommandSpec,
                cancel: &CancellationToken,
            ) -> Result<IsolatedCommandOutput, ExecError> {
                if spec.args.iter().any(|a| a == "--list") {
                    if spec.args.iter().any(|a| a == "--ignored") {
                        return Ok(ok_output(""));
                    }
                    return Ok(ok_output("t_hang_1: test\nt_hang_2: test\n"));
                }
                let _ = self.started_tx.send(());
                while !cancel.is_cancelled() {
                    std::thread::yield_now();
                }
                Ok(IsolatedCommandOutput {
                    exit_code: None,
                    exit_signal: None,
                    stdout: vec![],
                    stderr: vec![],
                    timed_out: false,
                    cancelled: true,
                    output_limit_exceeded: None,
                    duration_ms: 2,
                })
            }
        }

        let ext_cancel = CancellationToken::new();
        let trigger = ext_cancel.clone();
        let canceller = std::thread::spawn(move || {
            if started_rx.recv().is_ok() {
                trigger.cancel();
            }
        });
        let ext_runner = ExternalCancelRunner { started_tx };
        let ext_err = run_baseline_and_build_reach_graph(
            &ws_ext,
            &scratch_ext,
            &prune_ext,
            3,
            &ext_runner,
            &clock,
            &cfg,
            &ext_cancel,
        )
        .unwrap_err();
        drop(ext_runner);
        canceller.join().unwrap();
        assert!(matches!(ext_err, ExecError::Cancelled));
    }

    #[test]
    fn baseline_checked_strips_backtrace_envs_populates_summary_and_propagates_excerpts() {
        let (_dir, ws, scratch) = make_workspace_and_scratch();
        let cancel = CancellationToken::new();
        let prune = sample_prune_outcome(vec![lib_binary(&scratch)]);

        // 1. Fail-closed run_baseline_checked verifies RUST_BACKTRACE/RUST_LIB_BACKTRACE stripping,
        //    populated BaselineSummary, sanitized per-test excerpt, and non-duplicated Display.
        let cfg = BaselineRunConfig {
            exclude_flaky: false,
            jobs: 1,
            ..BaselineRunConfig::default()
        };
        let clock = FakeClock::new([100, 110, 130, 145]);
        let mut runner = MockBaselineCommandRunner::new();
        let mut call = 0usize;
        let scratch_file = scratch.workspace_root().join("src/lib.rs");
        runner
            .expect_run_command()
            .times(3)
            .returning(move |spec, _| {
                assert!(spec.env_remove.contains(&OsString::from("RUST_BACKTRACE")));
                assert!(spec.env_remove.contains(&OsString::from("RUST_LIB_BACKTRACE")));
                call += 1;
                match call {
                    1 => Ok(ok_output("red_excerpt: test\n")),
                    2 => Ok(ok_output("")),
                    3 => Ok(IsolatedCommandOutput {
                        exit_code: Some(101),
                        exit_signal: None,
                        stdout: format!(
                            "---- red_excerpt stdout ----\nthread 'red_excerpt' panicked at {}:10:5:\nassertion failed: expected 2\nstack backtrace:\n  0: rust_begin_unwind\n",
                            scratch_file.display()
                        )
                        .into_bytes(),
                        stderr: Vec::new(),
                        timed_out: false,
                        cancelled: false,
                        output_limit_exceeded: None,
                        duration_ms: 20,
                    }),
                    _ => unreachable!(),
                }
            });

        let checked =
            super::run_baseline_checked(&ws, &scratch, &prune, 3, &runner, &clock, &cfg, &cancel)
                .unwrap();
        match checked {
            super::BaselineCheckOutcome::Failed {
                summary,
                failures,
                error,
            } => {
                assert!(summary.ready);
                assert!(!summary.passed);
                assert_eq!(summary.tests_total, 1);
                assert_eq!(summary.duration_ms, 45);
                assert_eq!(summary.failed_tests.len(), 1);
                assert_eq!(failures.len(), 1);
                assert!(failures[0].failure_summary.contains("src/lib.rs:10:5"));
                assert!(
                    failures[0]
                        .failure_summary
                        .contains("assertion failed: expected 2")
                );
                assert!(!failures[0].failure_summary.contains("stack backtrace:"));
                let rendered = error.to_string();
                assert!(rendered.starts_with(
                    "baseline test suite failed: mini-pkg::lib::mini_pkg::red_excerpt:"
                ));
                assert!(!rendered.contains("baseline tests failed:"));
            }
            super::BaselineCheckOutcome::Passed(_) => panic!("expected baseline failure"),
        }

        // 2. Persistent flaky retry falls back to initial attempt summary when retry has empty output,
        //    and preserves generic summary when both attempts lack diagnostics.
        for (initial_stdout, expected_substr) in [
            (
                "thread 'sticky' panicked at src/lib.rs:7:2:\ninitial panic detail\n",
                "initial panic detail",
            ),
            ("", "exited with status 101"),
        ] {
            let (_d2, ws2, scratch2) = make_workspace_and_scratch();
            let prune2 = sample_prune_outcome(vec![lib_binary(&scratch2)]);
            let cfg_flaky = BaselineRunConfig {
                exclude_flaky: true,
                jobs: 1,
                ..BaselineRunConfig::default()
            };
            let clock2 = FakeClock::new([0, 5, 10, 25]);
            let mut runner2 = MockBaselineCommandRunner::new();
            let mut c2 = 0usize;
            runner2
                .expect_run_command()
                .times(4)
                .returning(move |_, _| {
                    c2 += 1;
                    match c2 {
                        1 => Ok(ok_output("sticky: test\n")),
                        2 => Ok(ok_output("")),
                        3 => Ok(IsolatedCommandOutput {
                            exit_code: Some(101),
                            exit_signal: None,
                            stdout: initial_stdout.as_bytes().to_vec(),
                            stderr: Vec::new(),
                            timed_out: false,
                            cancelled: false,
                            output_limit_exceeded: None,
                            duration_ms: 5,
                        }),
                        4 => Ok(IsolatedCommandOutput {
                            exit_code: Some(101),
                            exit_signal: None,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            timed_out: false,
                            cancelled: false,
                            output_limit_exceeded: None,
                            duration_ms: 5,
                        }),
                        _ => unreachable!(),
                    }
                });
            let res = super::run_baseline_checked(
                &ws2, &scratch2, &prune2, 3, &runner2, &clock2, &cfg_flaky, &cancel,
            )
            .unwrap();
            match res {
                super::BaselineCheckOutcome::Failed {
                    summary,
                    failures,
                    error,
                } => {
                    assert!(summary.ready && !summary.passed);
                    assert_eq!(summary.tests_total, 1);
                    assert!(failures[0].failure_summary.contains(expected_substr));
                    assert!(matches!(error, ExecError::FlakyBaseline(_)));
                }
                super::BaselineCheckOutcome::Passed(_) => panic!("expected flaky baseline failure"),
            }
        }
    }
}
