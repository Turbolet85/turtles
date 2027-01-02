//! Single-build check-then-link compilation (`cargo check` pruning followed by a
//! single post-convergence `cargo test --no-run` link), bounded JSON diagnostic
//! parsing, 3-tier error-to-`MutantId` attribution, and bounded iterative pruning.

mod attribution;
mod cargo_build;
mod diagnostics;
mod loop_driver;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use cargo_metadata::diagnostic::Diagnostic;
use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Meter};
use turtles_model::{
    DEFAULT_MAX_PRUNE_ITERATIONS, MutantId, StrippedConstFnKey, WorkspaceAttributionMap,
};

pub use attribution::{attribute_compile_errors, attribute_compile_errors_with_targets};
#[cfg(test)]
pub(crate) use cargo_build::build_cargo_check_args;
pub use cargo_build::{CargoBuildRunner, ProcessCargoBuildRunner, parse_cargo_build_messages};
pub(crate) use diagnostics::{
    format_unattributable_diagnostic_detail, normalize_diagnostic_file_path,
};
pub use loop_driver::prune_and_build_workspace;

const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 600;
pub(crate) const MAX_DIAGNOSTIC_CHILD_DEPTH: usize = 16;
pub(crate) const MAX_MACRO_EXPANSION_DEPTH: usize = 64;

/// Configuration for the iterative single-build pruning loop.
#[derive(Debug, Clone)]
pub struct PruneConfig {
    pub max_prune_iterations: u32,
    pub build_timeout: Duration,
    pub cargo_path: Option<PathBuf>,
    pub offline: bool,
    pub locked: bool,
    pub packages: Vec<String>,
    pub test_targets: Vec<String>,
    pub test_lib: bool,
    pub features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
    /// When `true`, runs `cargo check --tests` during Stage-1 pruning rounds and links once
    /// after convergence. Set `true` when tentatively stripped `const fn` declarations risk
    /// cross-crate `E0015` restoration invalidating upstream `.rlib`/test binaries; set `false`
    /// on cold builds without stripped `const fn`s to avoid Cargo compiling dependencies and
    /// healthy workspace crates twice across disjoint `Check` and `Build` unit graphs.
    pub check_before_link: bool,
}

impl Default for PruneConfig {
    fn default() -> Self {
        Self {
            max_prune_iterations: DEFAULT_MAX_PRUNE_ITERATIONS,
            build_timeout: Duration::from_secs(DEFAULT_BUILD_TIMEOUT_SECS),
            cargo_path: None,
            offline: true,
            locked: false,
            packages: Vec::new(),
            test_targets: Vec::new(),
            test_lib: false,
            features: Vec::new(),
            all_features: false,
            no_default_features: false,
            check_before_link: true,
        }
    }
}

/// Request parameters passed to [`CargoBuildRunner::run_build_no_run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoBuildRequest {
    pub scratch_workspace_root: PathBuf,
    pub cargo_target_dir: PathBuf,
    pub cargo_path: Option<PathBuf>,
    pub offline: bool,
    pub locked: bool,
    pub timeout: Duration,
    pub packages: Vec<String>,
    pub test_targets: Vec<String>,
    pub test_lib: bool,
    pub features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
}

/// Raw output from a single `cargo test --workspace --no-run --message-format=json` build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoBuildOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub output_limit_exceeded: Option<&'static str>,
}

/// Test binary compiled by `cargo test --workspace --no-run --message-format=json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledTestBinary {
    pub package_id: String,
    pub manifest_path: PathBuf,
    pub target_name: String,
    pub target_kinds: Vec<String>,
    pub executable: PathBuf,
}

/// Parsed Cargo JSON build messages: compiler error diagnostics and compiled test binaries.
#[derive(Debug, Clone)]
pub struct ParsedCargoBuildMessages {
    pub error_diagnostics: Vec<Diagnostic>,
    pub error_diagnostic_targets: Vec<Option<String>>,
    pub compiled_test_binaries: Vec<CompiledTestBinary>,
}

/// Result of multi-tier attribution across a build's compiler error diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributionOutcome {
    pub attributed_ids: BTreeSet<MutantId>,
    pub non_default_return_ids: BTreeSet<MutantId>,
    pub restored_const_fns: BTreeSet<StrippedConstFnKey>,
    pub stage2_routed_mutant_ids: BTreeSet<MutantId>,
    pub unattributable_error: bool,
    pub unattributable_detail: Option<String>,
    pub non_summary_error_count: usize,
    pub unattributable_cascade_only: bool,
}

/// Successful convergence outcome of [`prune_and_build_workspace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneBuildOutcome {
    pub iterations: u32,
    pub build_duration_ms: u64,
    pub pruned_mutant_ids: BTreeSet<MutantId>,
    pub non_default_return_mutant_ids: BTreeSet<MutantId>,
    pub active_mutant_ids: Vec<MutantId>,
    pub compiled_test_binaries: Vec<CompiledTestBinary>,
    pub attribution_map: WorkspaceAttributionMap,
    pub const_fns_stripped: u64,
    pub const_fns_restored_e0015: BTreeSet<StrippedConstFnKey>,
    pub stage2_routed_mutant_ids: BTreeSet<MutantId>,
}

/// Caller-injected OpenTelemetry metrics handle for iterative pruning.
#[derive(Debug, Clone)]
pub struct PruneMetrics {
    verdicts_total: Counter<u64>,
}

impl PruneMetrics {
    pub fn new(meter: &Meter) -> Self {
        let verdicts_total = meter
            .u64_counter("turtles.verdicts_total")
            .with_description("Total mutant verdicts recorded by status")
            .build();
        Self { verdicts_total }
    }

    pub fn record_unviable(&self, count: u64) {
        if count > 0 {
            self.verdicts_total
                .add(count, &[KeyValue::new("status", "unviable")]);
        }
    }
}

pub(super) fn format_mutant_ids(ids: &BTreeSet<MutantId>) -> String {
    let mut out = String::new();
    for (idx, id) in ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&id.get().to_string());
    }
    out
}
