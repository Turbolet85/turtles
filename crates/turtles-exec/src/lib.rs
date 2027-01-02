#![forbid(unsafe_code)]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use turtles_model::{
    BaselineFailureError, DEFAULT_MAX_DIAGNOSTIC_BYTES, ExitCode, FlakyBaselineError, MutantId,
    TimeoutError, TurtlesError, UnviableBuildError, Verdict, sanitize_diagnostic_fragment,
};

pub mod baseline;
pub mod baseline_excerpt;
pub mod cache;
pub mod cache_inputs;
mod cache_inputs_parallel;
mod confined_symlink;
mod const_fn_attr;
pub mod const_fn_fallback;
mod enclosing;
pub mod execute;
pub mod flake_diag;
pub mod host_cfg;
pub mod ipc;
mod mirror_filter;
pub mod process;
pub mod prune;
pub mod scope;
pub mod scratch;
pub mod scratch_reuse;
pub mod shard;
pub mod sibling_assets;
mod sibling_inherit;
pub mod warm_cache;
pub mod warm_compiled_scratch;
pub mod worker_tmp;
pub mod workspace;

pub use baseline::{
    BaselineCheckOutcome, BaselineCommandRunner, BaselineDiscoveryOutcome, BaselineDivergenceData,
    BaselineExecutionResult, BaselineRunConfig, BaselineTestFailure, Clock,
    DEFAULT_BASELINE_TEST_TIMEOUT_MS, DEFAULT_TEST_LIST_TIMEOUT_MS, DiscoveredBaselineTest,
    ProcessBaselineCommandRunner, SystemClock, compute_test_timeout_ms, discover_baseline_tests,
    run_baseline_and_build_reach_graph, run_baseline_checked, run_baseline_with_targets,
};
pub use baseline_excerpt::{
    extract_baseline_failure_summary, extract_baseline_stderr_summary,
    format_baseline_failure_detail, format_baseline_stderr_detail,
};
pub use cache::{
    AppendResult, CACHE_FORMAT_VERSION, CACHE_V1_SUBDIR, CARGO_BUILD_RUSTFLAGS_ENV,
    COMPACTION_BLOAT_FACTOR, COMPACTION_MIN_LINES, CacheInvalidationReason, CacheKeyEnvironment,
    CacheLookupOutcome, CacheMetrics, CacheShardDescriptor, CompactionResult, ShardSnapshot,
    VerdictCacheSession, VerdictCacheStore, WorkspaceSourceSnapshot,
    cargo_target_rustflags_env_name, compute_verdict_cache_key,
    empty_mirrored_sibling_assets_blake3, hash_effective_rustflags,
    hash_effective_rustflags_values, hash_mirrored_sibling_assets, hash_normalized_cargo_lock,
    hash_normalized_cargo_lock_str, hash_reaching_test_inputs, hash_workspace_and_sibling_sources,
    hash_workspace_and_sibling_sources_parallel, parse_rustc_host_triple,
    query_rustc_version_verbose, shard_for_workspace_file,
};
pub use cache_inputs::SourceCategoryDigests;
pub use const_fn_fallback::{
    CONST_EVAL_E0080_STATUS_REASON, ConstFnFallbackConfig, STAGE2_SLOTS_DIR_REL,
    Stage2BuildClassification, Stage2ExecutionOutcome, Stage2MutantTask,
    classify_stage2_build_diagnostics, execute_const_fn_fallback_mutants,
};
pub use execute::{
    DEFAULT_HEARTBEAT_INTERVAL_SECS, DEFAULT_PROGRESS_INTERVAL_SECS, ExecMetrics, MutantDescriptor,
    MutantExecutionOutcome, MutantRunConfig, ProgressSink, ProgressSnapshot,
    SingleBuildExecutionBackend, WeakMutationPlan, execute_mutants, execute_mutants_with_cache,
    execute_mutants_with_cache_and_sink, order_reaching_tests,
};
pub use flake_diag::{
    FLAKE_SUSPECT_KILL_RATIO_THRESHOLD, FLAKE_SUSPECT_MIN_BASELINE_TESTS,
    FLAKE_SUSPECT_MIN_CAUGHT_MUTANTS, FLAKE_SUSPECT_MIN_DISTINCT_FILES,
    FLAKE_SUSPECT_MIN_KILLS_BY_TEST, FlakeDiagConfig, FlakeSuspect,
    detect_concurrency_flake_suspects, emit_concurrency_flake_warnings,
};
pub use host_cfg::query_rustc_host_cfg;
pub use ipc::{
    CARGO_ENCODED_RUSTFLAGS_ENV, ChildIpcEnv, DIVERGENCE_OUT_ENV, DivergenceFileHandle,
    DivergenceReadOutcome, MUTANT_ID_ENV, REACH_DIR_REL, REACH_OUT_ENV, REACH_RUNNER_PID_ENV,
    REACH_TEST_EXE_ENV, RUNTIME_IPC_EXIT_CODE, RUNTIME_STDERR_PREFIX, RUSTFLAGS_ENV, ReachDir,
    ReachFileHandle, STRIPPED_OTEL_ENV_VARS, ensure_reach_dir, extract_runtime_ipc_diagnostic,
    has_runtime_ipc_stderr, hash_ambient_rustflags, hash_rustflags_pair, is_runtime_ipc_failure,
    read_divergence_file, read_reach_file,
};
pub use process::{
    ChildFaultKind, EarlyStopCommandOutput, IsolatedCommandOutput, IsolatedCommandSpec,
    LibtestEarlyStopPolicy, PipeReaderSlot, SubreaperTeardownStatus, classify_child_fault,
    reap_owned_subreaper_descendants, run_isolated_command, run_isolated_command_with_early_stop,
    run_isolated_command_with_early_stop_and_pipe_slot, run_isolated_command_with_pipe_slot,
    termination_mechanism_label,
};
pub use prune::{
    AttributionOutcome, CargoBuildOutput, CargoBuildRequest, CargoBuildRunner, CompiledTestBinary,
    ParsedCargoBuildMessages, ProcessCargoBuildRunner, PruneBuildOutcome, PruneConfig,
    PruneMetrics, attribute_compile_errors, parse_cargo_build_messages, prune_and_build_workspace,
};
pub use scope::{
    ResolvedWorkspaceScope, find_member_for_file, resolve_workspace_scope,
    resolve_workspace_scope_with_diff, validate_diff_entries_no_follow,
};
pub use scratch::{
    InjectedRuntime, RUNTIME_CRATE_NAME, ScratchMetrics, ScratchOptions, ScratchStats,
    ScratchWorkspace, prepare_scratch,
};
pub use scratch_reuse::{
    DEFAULT_SCRATCH_POOL_MAX_BYTES, DEFAULT_SCRATCH_POOL_SUBDIR, SCRATCH_SLOT_SCHEMA_VERSION,
    ScratchPoolCleanupStats, ScratchPoolEvictionStats, ScratchReuseFallbackReason,
    ScratchReuseOptions, ScratchReuseResult, cleanup_reusable_scratch_pool,
    ensure_confined_scratch_pool_dir, prepare_reusable_scratch,
};
pub use shard::{ShardMutantEntry, ShardPartition, partition_viable_mutants};
pub use sibling_assets::{
    MirroredSiblingAssetPlan, SiblingAssetCaps, ValidatedSiblingAssetFile,
    hash_validated_sibling_assets, validate_and_collect_sibling_assets,
};
pub use turtles_model::ExcludedTargetsSummary;
pub use warm_cache::{
    WARM_INDEX_SCHEMA_VERSION, WarmCacheResolution, WarmPartialProbeContext, WarmPartialResolution,
    WarmProbeOutcome, WarmProbeRequest, WarmRunSnapshot, WarmScopeDescriptor, WarmViableMutant,
    hash_equivalents_ledger, persist_warm_snapshot, resolve_warm_cache_prebuild,
    resolve_warm_cache_prebuild_with_compiled_scratch, resolve_warm_cache_prebuild_with_snapshot,
};
pub use warm_compiled_scratch::{
    VerifiedCompiledScratchLease, WarmCompiledBinary, WarmCompiledScratch, WarmDiscoveredTest,
    capture_compiled_scratch_metadata, verify_and_acquire_compiled_scratch,
};
pub use worker_tmp::{
    MAX_UNIX_WORKER_SLOT_PATH_BYTES, PREFERRED_UNIX_WORKER_SLOT_PATH_BYTES, TEMP_ENV, TMP_ENV,
    TMPDIR_ENV, WORKER_TMP_DIR_REL, WORKER_TMP_SHORT_PREFIX, WorkerTempPool, WorkerTempSlot,
};
pub use workspace::{
    DiscoverOptions, ExcludedTargets, MutationTarget, SiblingDependency, TargetKind,
    TargetWorkspace, WorkspaceMember, discover_workspace, validate_manifest_path_no_follow,
};

fn clean(raw: &str) -> String {
    sanitize_diagnostic_fragment(raw, DEFAULT_MAX_DIAGNOSTIC_BYTES)
}

pub(crate) const fn os_type_label() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "unknown"
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("execution cancelled")]
    Cancelled,
    #[error(transparent)]
    BaselineFailed(#[from] BaselineFailureError),
    #[error(transparent)]
    FlakyBaseline(#[from] FlakyBaselineError),
    #[error(transparent)]
    UnviableBuild(#[from] UnviableBuildError),
    #[error(transparent)]
    Timeout(#[from] TimeoutError),
    #[error("workspace discovery failed: {}", clean(.detail))]
    WorkspaceDiscovery { detail: String },
    #[error(
        "sibling path dependency '{}' rejected: {}",
        clean(.path),
        clean(.detail)
    )]
    SiblingPathRejected { path: String, detail: String },
    #[error("scratch mirroring failed: {}", clean(.detail))]
    ScratchMirror { detail: String },
    #[error("scratch I/O error on '{}': {kind}", clean(.path))]
    ScratchIo {
        path: String,
        kind: std::io::ErrorKind,
    },
    #[error("IPC contract violation: {}", clean(.detail))]
    IpcContract { detail: String },
    #[error("execution operation '{operation}' is not implemented in this build")]
    NotYetImplemented { operation: &'static str },
    #[error(transparent)]
    Model(#[from] TurtlesError),
}

impl ExecError {
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::Cancelled
            | Self::UnviableBuild(_)
            | Self::NotYetImplemented { .. }
            | Self::WorkspaceDiscovery { .. }
            | Self::SiblingPathRejected { .. }
            | Self::ScratchMirror { .. }
            | Self::ScratchIo { .. }
            | Self::IpcContract { .. } => ExitCode::InternalOrUsageError,
            Self::BaselineFailed(_) | Self::FlakyBaseline(_) => ExitCode::BaselineFailure,
            Self::Timeout(_) => ExitCode::Timeout,
            Self::Model(err) => err.exit_code(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    parent: Option<Arc<CancellationToken>>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn child(&self) -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            parent: Some(Arc::new(self.clone())),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        if self.cancelled.load(Ordering::Acquire) {
            return true;
        }
        let mut ancestor = self.parent.as_deref();
        while let Some(parent) = ancestor {
            if parent.cancelled.load(Ordering::Acquire) {
                return true;
            }
            ancestor = parent.parent.as_deref();
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionRequest {
    pub mutant_id: MutantId,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionOutcome {
    pub mutant_id: MutantId,
    pub verdict: Verdict,
    pub duration_ms: u64,
}

pub trait ExecutionBackend {
    fn name(&self) -> &'static str;

    fn execute_mutant(
        &self,
        request: &ExecutionRequest,
        cancel: &CancellationToken,
    ) -> Result<ExecutionOutcome, ExecError>;
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        CancellationToken, ExecError, ExecutionBackend, ExecutionOutcome, ExecutionRequest,
    };
    use turtles_model::{
        BaselineFailureError, ExitCode, FlakyBaselineError, MutantId, TimeoutError,
        UnviableBuildError, Verdict,
    };

    struct StubBackend;

    impl ExecutionBackend for StubBackend {
        fn name(&self) -> &'static str {
            "stub"
        }

        fn execute_mutant(
            &self,
            request: &ExecutionRequest,
            cancel: &CancellationToken,
        ) -> Result<ExecutionOutcome, ExecError> {
            if cancel.is_cancelled() {
                return Err(ExecError::Cancelled);
            }
            Ok(ExecutionOutcome {
                mutant_id: request.mutant_id,
                verdict: Verdict::Caught,
                duration_ms: 1,
            })
        }
    }

    #[test]
    fn cancellation_token_propagates_across_clones() {
        let token = CancellationToken::new();
        let clone = token.clone();
        assert!(!token.is_cancelled());
        assert!(!clone.is_cancelled());

        token.cancel();
        assert!(token.is_cancelled());
        assert!(clone.is_cancelled());

        let backend = StubBackend;
        let req = ExecutionRequest {
            mutant_id: MutantId::try_from(1).unwrap(),
            timeout_ms: 5_000,
        };
        assert_eq!(backend.name(), "stub");
        assert!(matches!(
            backend.execute_mutant(&req, &clone),
            Err(ExecError::Cancelled)
        ));
    }

    #[test]
    fn linked_child_cancellation_propagates_downward_without_mutating_parent() {
        let root = CancellationToken::new();
        let child = root.child();
        let child_clone = child.clone();
        let grandchild = child.child();

        assert!(!root.is_cancelled());
        assert!(!child.is_cancelled());
        assert!(!child_clone.is_cancelled());
        assert!(!grandchild.is_cancelled());

        // Cancelling child cancels clones and descendants, leaving root uncancelled.
        child.cancel();
        assert!(!root.is_cancelled());
        assert!(child.is_cancelled());
        assert!(child_clone.is_cancelled());
        assert!(grandchild.is_cancelled());

        // Cancelling root propagates immediately across multiple generations.
        let sibling = root.child();
        let sibling_grandchild = sibling.child();
        assert!(!sibling.is_cancelled());
        assert!(!sibling_grandchild.is_cancelled());

        root.cancel();
        assert!(root.is_cancelled());
        assert!(sibling.is_cancelled());
        assert!(sibling_grandchild.is_cancelled());
    }

    #[test]
    fn exec_error_maps_deterministically_to_exit_codes() {
        assert_eq!(
            ExecError::Cancelled.exit_code(),
            ExitCode::InternalOrUsageError
        );
        assert_eq!(
            ExecError::NotYetImplemented { operation: "run" }.exit_code(),
            ExitCode::InternalOrUsageError
        );
        assert_eq!(
            ExecError::from(BaselineFailureError::new("red")).exit_code(),
            ExitCode::BaselineFailure
        );
        assert_eq!(
            ExecError::from(FlakyBaselineError::new("flaky")).exit_code(),
            ExitCode::BaselineFailure
        );
        assert_eq!(
            ExecError::from(UnviableBuildError {
                detail: "build".to_owned()
            })
            .exit_code(),
            ExitCode::InternalOrUsageError
        );
        assert_eq!(
            ExecError::from(TimeoutError {
                detail: "slow".to_owned()
            })
            .exit_code(),
            ExitCode::Timeout
        );
        assert_eq!(
            ExecError::from(turtles_model::TurtlesError::from(TimeoutError {
                detail: "model timeout".to_owned()
            }))
            .exit_code(),
            ExitCode::Timeout
        );
        assert_eq!(
            ExecError::IpcContract {
                detail: "bad".to_owned()
            }
            .exit_code(),
            ExitCode::InternalOrUsageError
        );
    }

    #[test]
    fn workspace_and_scratch_errors_fail_closed_to_usage_exit_code() {
        let discovery = ExecError::WorkspaceDiscovery {
            detail: "\x1b[31mbad manifest\x1b[0m".to_owned(),
        };
        assert_eq!(discovery.exit_code(), ExitCode::InternalOrUsageError);
        assert_eq!(
            discovery.to_string(),
            "workspace discovery failed: bad manifest"
        );
        assert!(!discovery.to_string().contains('\x1b'));

        let rejected = ExecError::SiblingPathRejected {
            path: "../outside".to_owned(),
            detail: "undeclared external path".to_owned(),
        };
        assert_eq!(rejected.exit_code(), ExitCode::InternalOrUsageError);
        assert_eq!(
            rejected.to_string(),
            "sibling path dependency '../outside' rejected: undeclared external path"
        );

        let mirror = ExecError::ScratchMirror {
            detail: "symlink detected".to_owned(),
        };
        assert_eq!(mirror.exit_code(), ExitCode::InternalOrUsageError);

        let io = ExecError::ScratchIo {
            path: "workspace/src".to_owned(),
            kind: std::io::ErrorKind::PermissionDenied,
        };
        assert_eq!(io.exit_code(), ExitCode::InternalOrUsageError);
        assert_eq!(
            io.to_string(),
            "scratch I/O error on 'workspace/src': permission denied"
        );
    }
}
