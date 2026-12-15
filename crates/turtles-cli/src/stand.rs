use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde_json::Value as JsonValue;
use turtles_model::{
    FramedHasher, MAX_JSON_NESTING_DEPTH, MAX_REPORT_JSON_BYTES, ReadBoundedError,
    exceeds_json_depth_limit, is_symlink_or_reparse, read_bounded,
};
use turtles_report::{
    CargoMutantsDiffExport, ExternalCargoMutantsOutcome, ParityComparison, ReportMetrics,
    compare_cargo_mutants_parity,
};

use crate::TelemetryInstruments;

pub const ENV_REAL_WORKSPACES_DIR: &str = "TURTLES_REAL_WORKSPACES_DIR";
pub const ENV_STAND_REFERENCE_DRIVER: &str = "TURTLES_STAND_REFERENCE_DRIVER";
pub const ENV_STAND_REFERENCE_SUITE: &str = "TURTLES_STAND_REFERENCE_SUITE";
pub const ENV_STAND_BLITZ_DOM: &str = "TURTLES_STAND_BLITZ_DOM";
pub const ENV_REQUIRE_LIVE_CARGO_MUTANTS: &str = "TURTLES_REQUIRE_LIVE_CARGO_MUTANTS";
pub const ENV_REQUIRE_HYPERFINE: &str = "TURTLES_REQUIRE_HYPERFINE";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StandWorkspaceKind {
    ReferenceDriver,
    ReferenceSuite,
    BlitzDom,
    SyntheticStand,
}

impl StandWorkspaceKind {
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::ReferenceDriver => "reference-driver",
            Self::ReferenceSuite => "reference-suite",
            Self::BlitzDom => "blitz-dom",
            Self::SyntheticStand => "synthetic-stand",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StandBudgetConfig {
    pub max_cold_overhead_ratio: f64,
    pub max_breakeven_median: f64,
    pub max_breakeven_p95: f64,
    pub max_breakeven_max: f64,
    pub max_scratch_disk_ratio: f64,
    pub max_reference_in_diff_secs: f64,
}

impl Default for StandBudgetConfig {
    fn default() -> Self {
        Self {
            max_cold_overhead_ratio: 2.0,
            max_breakeven_median: 0.75,
            max_breakeven_p95: 0.85,
            max_breakeven_max: 1.0,
            max_scratch_disk_ratio: 1.0,
            max_reference_in_diff_secs: 600.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandError {
    InvalidTarget { label: String, reason: String },
    SymlinkDetected { path: String },
    InputTooLarge { limit_bytes: usize },
    DepthLimitExceeded { max_depth: usize },
    InvalidHyperfineJson { detail: String },
    InvalidExitCode { command: String, exit_code: i32 },
    InvalidRatioInput { detail: String },
    BudgetExceeded { violations: Vec<String> },
    Io { path: String, kind: io::ErrorKind },
}

impl fmt::Display for StandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTarget { label, reason } => {
                write!(f, "invalid stand workspace target '{label}': {reason}")
            }
            Self::SymlinkDetected { path } => {
                write!(f, "symlink or reparse point rejected at '{path}'")
            }
            Self::InputTooLarge { limit_bytes } => {
                write!(
                    f,
                    "hyperfine JSON exceeded maximum size of {limit_bytes} bytes"
                )
            }
            Self::DepthLimitExceeded { max_depth } => {
                write!(
                    f,
                    "hyperfine JSON nesting depth exceeded maximum of {max_depth}"
                )
            }
            Self::InvalidHyperfineJson { detail } => {
                write!(f, "invalid hyperfine JSON: {detail}")
            }
            Self::InvalidExitCode { command, exit_code } => {
                write!(
                    f,
                    "command '{command}' exited with {exit_code}; expected exit code 0 or 2"
                )
            }
            Self::InvalidRatioInput { detail } => {
                write!(f, "invalid break-even ratio input: {detail}")
            }
            Self::BudgetExceeded { violations } => {
                write!(f, "stand parity budget exceeded: {}", violations.join("; "))
            }
            Self::Io { path, kind } => {
                write!(f, "stand I/O error at '{path}': {kind}")
            }
        }
    }
}

impl Error for StandError {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StandEnvConfig {
    pub real_workspaces_dir: Option<PathBuf>,
    pub reference_driver_override: Option<PathBuf>,
    pub reference_suite_override: Option<PathBuf>,
    pub blitz_dom_override: Option<PathBuf>,
    pub require_live_cargo_mutants: bool,
    pub require_hyperfine: bool,
}

fn non_empty_env_path(key: &str) -> Option<PathBuf> {
    let raw = std::env::var_os(key)?;
    if raw.is_empty() {
        None
    } else {
        Some(PathBuf::from(raw))
    }
}

fn flag_env_enabled(key: &str) -> bool {
    std::env::var(key).as_deref() == Ok("1")
}

impl StandEnvConfig {
    pub fn from_env() -> Self {
        Self {
            real_workspaces_dir: non_empty_env_path(ENV_REAL_WORKSPACES_DIR),
            reference_driver_override: non_empty_env_path(ENV_STAND_REFERENCE_DRIVER),
            reference_suite_override: non_empty_env_path(ENV_STAND_REFERENCE_SUITE),
            blitz_dom_override: non_empty_env_path(ENV_STAND_BLITZ_DOM),
            require_live_cargo_mutants: flag_env_enabled(ENV_REQUIRE_LIVE_CARGO_MUTANTS),
            require_hyperfine: flag_env_enabled(ENV_REQUIRE_HYPERFINE),
        }
    }

    pub fn has_staged_targets(&self) -> bool {
        self.real_workspaces_dir.is_some()
            || self.reference_driver_override.is_some()
            || self.reference_suite_override.is_some()
            || self.blitz_dom_override.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedStandTarget {
    pub kind: StandWorkspaceKind,
    pub root: PathBuf,
}

fn check_directory_no_symlink(path: &Path, label: &str) -> Result<(), StandError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) => {
            return Err(StandError::InvalidTarget {
                label: label.to_owned(),
                reason: format!("cannot stat directory: {}", err.kind()),
            });
        }
    };
    if is_symlink_or_reparse(&meta) {
        return Err(StandError::SymlinkDetected {
            path: label.to_owned(),
        });
    }
    if !meta.file_type().is_dir() {
        return Err(StandError::InvalidTarget {
            label: label.to_owned(),
            reason: "target path is not a directory".to_owned(),
        });
    }
    Ok(())
}

fn validate_stand_workspace_root(path: &Path, label: &str) -> Result<(), StandError> {
    check_directory_no_symlink(path, label)?;
    let manifest = path.join("Cargo.toml");
    let meta = match fs::symlink_metadata(&manifest) {
        Ok(meta) => meta,
        Err(err) => {
            return Err(StandError::InvalidTarget {
                label: label.to_owned(),
                reason: format!("missing Cargo.toml: {}", err.kind()),
            });
        }
    };
    if is_symlink_or_reparse(&meta) {
        return Err(StandError::SymlinkDetected {
            path: format!("{label}/Cargo.toml"),
        });
    }
    if !meta.file_type().is_file() {
        return Err(StandError::InvalidTarget {
            label: label.to_owned(),
            reason: "Cargo.toml is not a regular file".to_owned(),
        });
    }
    Ok(())
}

/// Resolves opt-in real-workspace stand targets without `Path::canonicalize()`.
///
/// Returns `Ok(vec![])` when no opt-in stand env var is configured so PR CI stays green.
/// Fails closed when any opt-in var is set and a target is missing, symlinked, non-directory,
/// or lacks a regular `Cargo.toml`.
pub fn resolve_staged_targets(cfg: &StandEnvConfig) -> Result<Vec<StagedStandTarget>, StandError> {
    if !cfg.has_staged_targets() {
        return Ok(Vec::new());
    }

    if let Some(ref base) = cfg.real_workspaces_dir {
        check_directory_no_symlink(base, ENV_REAL_WORKSPACES_DIR)?;
    }

    let specs = [
        (
            StandWorkspaceKind::ReferenceDriver,
            cfg.reference_driver_override.as_ref(),
        ),
        (
            StandWorkspaceKind::ReferenceSuite,
            cfg.reference_suite_override.as_ref(),
        ),
        (
            StandWorkspaceKind::BlitzDom,
            cfg.blitz_dom_override.as_ref(),
        ),
    ];

    let mut targets = Vec::new();
    for (kind, explicit) in specs {
        let candidate = match (explicit, cfg.real_workspaces_dir.as_ref()) {
            (Some(path), _) => Some(path.clone()),
            (None, Some(base)) => Some(base.join(kind.as_label())),
            (None, None) => None,
        };
        if let Some(root) = candidate {
            validate_stand_workspace_root(&root, kind.as_label())?;
            targets.push(StagedStandTarget { kind, root });
        }
    }

    Ok(targets)
}

fn should_skip_tree_entry(name: &str) -> bool {
    name == ".git" || name == "target"
}

fn io_err(path: &str, err: io::Error) -> StandError {
    StandError::Io {
        path: path.to_owned(),
        kind: err.kind(),
    }
}

fn read_sorted_dir_entries(dir: &Path, label: &str) -> Result<Vec<fs::DirEntry>, StandError> {
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(dir).map_err(|e| io_err(label, e))? {
        entries.push(entry_res.map_err(|e| io_err(label, e))?);
    }
    entries.sort_by_key(fs::DirEntry::file_name);
    Ok(entries)
}

/// Computes a deterministic, length-framed BLAKE3 hash over all regular files in `root`,
/// skipping `.git` and `target` directories and rejecting symlink/reparse entries.
pub fn hash_readonly_tree_blake3(root: &Path) -> Result<String, StandError> {
    check_directory_no_symlink(root, ".")?;

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];

    while let Some((dir, rel)) = stack.pop() {
        let dir_label = if rel.is_empty() { "." } else { rel.as_str() };
        let entries = read_sorted_dir_entries(&dir, dir_label)?;
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if should_skip_tree_entry(&name) {
                continue;
            }
            let full = dir.join(&name);
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let meta = fs::symlink_metadata(&full).map_err(|e| io_err(&child_rel, e))?;
            if is_symlink_or_reparse(&meta) {
                return Err(StandError::SymlinkDetected { path: child_rel });
            }
            if meta.file_type().is_dir() {
                stack.push((full, child_rel));
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&full).map_err(|e| io_err(&child_rel, e))?;
                files.insert(child_rel, bytes);
            }
        }
    }

    let mut hasher = FramedHasher::new("turtles:stand-readonly-tree:v1");
    for (rel, bytes) in files {
        hasher.update_str(&rel).update_bytes(&bytes);
    }
    Ok(hasher.finalize_hex())
}

/// Mirrors `src_root` read-only into `dst_root`, skipping `.git` and `target` directories and
/// rejecting symlinks or reparse points so original external repositories are never mutated.
pub fn copy_workspace_readonly_to_isolated_dir(
    src_root: &Path,
    dst_root: &Path,
) -> Result<u64, StandError> {
    check_directory_no_symlink(src_root, "src")?;
    match fs::symlink_metadata(dst_root) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(StandError::SymlinkDetected {
                    path: "dst".to_owned(),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(StandError::InvalidTarget {
                    label: "dst".to_owned(),
                    reason: "destination path is not a directory".to_owned(),
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dst_root).map_err(|e| io_err("dst", e))?;
        }
        Err(err) => return Err(io_err("dst", err)),
    }

    let mut copied_files = 0u64;
    let mut stack = vec![(
        src_root.to_path_buf(),
        dst_root.to_path_buf(),
        String::new(),
    )];

    while let Some((src_dir, dst_dir, rel)) = stack.pop() {
        let dir_label = if rel.is_empty() { "." } else { rel.as_str() };
        let entries = read_sorted_dir_entries(&src_dir, dir_label)?;
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if should_skip_tree_entry(&name) {
                continue;
            }
            let src_path = src_dir.join(&name);
            let dst_path = dst_dir.join(&name);
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let meta = fs::symlink_metadata(&src_path).map_err(|e| io_err(&child_rel, e))?;
            if is_symlink_or_reparse(&meta) {
                return Err(StandError::SymlinkDetected { path: child_rel });
            }
            if meta.file_type().is_dir() {
                fs::create_dir_all(&dst_path).map_err(|e| io_err(&child_rel, e))?;
                stack.push((src_path, dst_path, child_rel));
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&src_path).map_err(|e| io_err(&child_rel, e))?;
                fs::write(&dst_path, &bytes).map_err(|e| io_err(&child_rel, e))?;
                copied_files = copied_files.saturating_add(1);
            }
        }
    }

    Ok(copied_files)
}

pub fn compute_breakeven_ratio(turtles_ms: f64, cargo_mutants_ms: f64) -> Result<f64, StandError> {
    if !turtles_ms.is_finite() || turtles_ms < 0.0 {
        return Err(StandError::InvalidRatioInput {
            detail: "turtles duration must be finite and non-negative".to_owned(),
        });
    }
    if !cargo_mutants_ms.is_finite() || cargo_mutants_ms <= 0.0 {
        return Err(StandError::InvalidRatioInput {
            detail: "cargo-mutants duration must be finite and strictly positive".to_owned(),
        });
    }
    Ok(turtles_ms / cargo_mutants_ms)
}

#[derive(Debug, Clone, PartialEq)]
pub struct HyperfineCommandResult {
    pub command: String,
    pub median_secs: f64,
    pub max_secs: f64,
    pub times_secs: Vec<f64>,
    pub exit_codes: Vec<i32>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HyperfineReport {
    pub results: Vec<HyperfineCommandResult>,
}

fn require_finite_non_negative(
    obj: &serde_json::Map<String, JsonValue>,
    field: &str,
) -> Result<f64, StandError> {
    let val = obj
        .get(field)
        .and_then(JsonValue::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .ok_or_else(|| StandError::InvalidHyperfineJson {
            detail: format!("result missing finite non-negative '{field}'"),
        })?;
    Ok(val)
}

pub fn parse_hyperfine_json<R: Read>(reader: R) -> Result<HyperfineReport, StandError> {
    parse_hyperfine_json_with_limit(reader, MAX_REPORT_JSON_BYTES)
}

fn parse_hyperfine_json_with_limit<R: Read>(
    reader: R,
    limit_bytes: usize,
) -> Result<HyperfineReport, StandError> {
    let bytes = read_bounded(reader, limit_bytes).map_err(|err| match err {
        ReadBoundedError::LimitExceeded { limit_bytes } => {
            StandError::InputTooLarge { limit_bytes }
        }
        ReadBoundedError::Io { kind } => StandError::Io {
            path: "hyperfine.json".to_owned(),
            kind,
        },
        ReadBoundedError::InvalidUtf8 => StandError::InvalidHyperfineJson {
            detail: "invalid UTF-8".to_owned(),
        },
    })?;

    if exceeds_json_depth_limit(&bytes, MAX_JSON_NESTING_DEPTH) {
        return Err(StandError::DepthLimitExceeded {
            max_depth: MAX_JSON_NESTING_DEPTH,
        });
    }

    let root: JsonValue =
        serde_json::from_slice(&bytes).map_err(|err| StandError::InvalidHyperfineJson {
            detail: err.to_string(),
        })?;
    let results_arr = root
        .get("results")
        .and_then(JsonValue::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| StandError::InvalidHyperfineJson {
            detail: "missing non-empty 'results' array".to_owned(),
        })?;

    let mut results = Vec::with_capacity(results_arr.len());
    for item in results_arr {
        let obj = item
            .as_object()
            .ok_or_else(|| StandError::InvalidHyperfineJson {
                detail: "result entry must be a JSON object".to_owned(),
            })?;
        let command = obj
            .get("command")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| StandError::InvalidHyperfineJson {
                detail: "result missing non-empty string 'command'".to_owned(),
            })?
            .to_owned();
        let median_secs = require_finite_non_negative(obj, "median")?;
        let max_secs = require_finite_non_negative(obj, "max")?;

        let times_arr = obj
            .get("times")
            .and_then(JsonValue::as_array)
            .filter(|arr| !arr.is_empty())
            .ok_or_else(|| StandError::InvalidHyperfineJson {
                detail: "result missing non-empty 'times' array".to_owned(),
            })?;
        let mut times_secs = Vec::with_capacity(times_arr.len());
        for t in times_arr {
            let val = t
                .as_f64()
                .filter(|v| v.is_finite() && *v >= 0.0)
                .ok_or_else(|| StandError::InvalidHyperfineJson {
                    detail: "result 'times' contains non-finite or negative value".to_owned(),
                })?;
            times_secs.push(val);
        }

        let codes_arr = obj
            .get("exit_codes")
            .and_then(JsonValue::as_array)
            .filter(|arr| !arr.is_empty())
            .ok_or_else(|| StandError::InvalidHyperfineJson {
                detail: "result missing non-empty 'exit_codes' array".to_owned(),
            })?;
        let mut exit_codes = Vec::with_capacity(codes_arr.len());
        for c in codes_arr {
            let code = c
                .as_i64()
                .and_then(|v| i32::try_from(v).ok())
                .ok_or_else(|| StandError::InvalidHyperfineJson {
                    detail: "result 'exit_codes' contains non-integer value".to_owned(),
                })?;
            exit_codes.push(code);
        }

        if exit_codes.len() != times_secs.len() {
            return Err(StandError::InvalidHyperfineJson {
                detail: "result 'exit_codes' length must match 'times' length".to_owned(),
            });
        }

        results.push(HyperfineCommandResult {
            command,
            median_secs,
            max_secs,
            times_secs,
            exit_codes,
        });
    }

    Ok(HyperfineReport { results })
}

/// Validates that every recorded benchmark invocation exited strictly with `0` (all caught)
/// or `2` (missed mutants), rejecting tool errors (`1`), baseline failures (`4`), etc.
pub fn validate_mutation_exit_codes(command: &str, exit_codes: &[i32]) -> Result<(), StandError> {
    if exit_codes.is_empty() {
        return Err(StandError::InvalidHyperfineJson {
            detail: format!("command '{command}' recorded empty exit_codes"),
        });
    }
    for &code in exit_codes {
        if code != 0 && code != 2 {
            return Err(StandError::InvalidExitCode {
                command: command.to_owned(),
                exit_code: code,
            });
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct StandParityInput<'a> {
    pub workspace_kind: StandWorkspaceKind,
    pub turtles_export: &'a CargoMutantsDiffExport,
    pub reference_outcomes: &'a [ExternalCargoMutantsOutcome],
    pub turtles_median_ms: f64,
    pub cargo_mutants_median_ms: f64,
    pub turtles_max_ms: Option<f64>,
    pub cargo_mutants_max_ms: Option<f64>,
    pub cold_overhead_ratio: Option<f64>,
    pub warm_run_duration_ms: Option<f64>,
    pub scratch_disk_ratio: Option<f64>,
    pub in_diff_duration_secs: Option<f64>,
    pub budgets: StandBudgetConfig,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StandParityEvaluation {
    pub workspace_kind: StandWorkspaceKind,
    pub parity: ParityComparison,
    pub breakeven_median_ratio: f64,
    pub breakeven_max_ratio: Option<f64>,
}

fn check_optional_upper_budget(
    value: Option<f64>,
    limit: f64,
    name: &str,
    violations: &mut Vec<String>,
) {
    if let Some(actual) = value
        && (!actual.is_finite() || actual < 0.0 || actual > limit)
    {
        violations.push(format!("{name} {actual:.3} exceeded budget {limit:.3}"));
    }
}

/// Evaluates `cargo-mutants` parity and stand performance/disk budgets while emitting
/// `turtles.run.breakeven_ratio`, optional `turtles.build.overhead_ratio` /
/// `turtles.run.warm.duration_ms`, and `turtles.parity.false_caught_total`.
pub fn evaluate_and_record_stand_parity(
    input: &StandParityInput<'_>,
    telemetry: Option<&TelemetryInstruments>,
    report_metrics: Option<&ReportMetrics>,
) -> Result<StandParityEvaluation, StandError> {
    let breakeven_median_ratio =
        compute_breakeven_ratio(input.turtles_median_ms, input.cargo_mutants_median_ms)?;
    let breakeven_max_ratio = match (input.turtles_max_ms, input.cargo_mutants_max_ms) {
        (Some(t_max), Some(cm_max)) => Some(compute_breakeven_ratio(t_max, cm_max)?),
        _ => None,
    };

    let parity = compare_cargo_mutants_parity(
        input.turtles_export,
        input.reference_outcomes,
        input.workspace_kind.as_label(),
        report_metrics,
    );

    if let Some(inst) = telemetry {
        inst.record_breakeven_ratio(breakeven_median_ratio);
        if let Some(cold) = input.cold_overhead_ratio {
            inst.record_build_overhead_ratio(cold);
        }
        if let Some(warm) = input.warm_run_duration_ms {
            inst.record_warm_run_duration_ms(warm);
        }
    }

    let mut violations = Vec::new();
    if parity.false_caught_count > 0 {
        violations.push(format!(
            "false_caught_count={} ({})",
            parity.false_caught_count,
            parity.false_caught_details.join(", ")
        ));
    }
    if parity.unviable_exceeds_caught {
        violations.push(format!(
            "unviable {} exceeded caught {}",
            parity.turtles_unviable, parity.turtles_caught
        ));
    }
    if breakeven_median_ratio > input.budgets.max_breakeven_median {
        violations.push(format!(
            "breakeven_median_ratio {breakeven_median_ratio:.3} exceeded budget {:.3}",
            input.budgets.max_breakeven_median
        ));
    }
    check_optional_upper_budget(
        breakeven_max_ratio,
        input.budgets.max_breakeven_max,
        "breakeven_max_ratio",
        &mut violations,
    );
    check_optional_upper_budget(
        input.cold_overhead_ratio,
        input.budgets.max_cold_overhead_ratio,
        "cold_overhead_ratio",
        &mut violations,
    );
    check_optional_upper_budget(
        input.scratch_disk_ratio,
        input.budgets.max_scratch_disk_ratio,
        "scratch_disk_ratio",
        &mut violations,
    );
    if input.workspace_kind == StandWorkspaceKind::ReferenceDriver {
        check_optional_upper_budget(
            input.in_diff_duration_secs,
            input.budgets.max_reference_in_diff_secs,
            "reference_in_diff_secs",
            &mut violations,
        );
    }

    if !violations.is_empty() {
        return Err(StandError::BudgetExceeded { violations });
    }

    Ok(StandParityEvaluation {
        workspace_kind: input.workspace_kind,
        parity,
        breakeven_median_ratio,
        breakeven_max_ratio,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::io::{self, Read};
    use std::path::Path;

    use clap_verbosity_flag::{InfoLevel, Verbosity};
    use serde_json::Value as JsonValue;
    use turtles_model::{ExcludedTargetsSummary, SkipsByCategory, WorkspaceRelPath};
    use turtles_report::{
        CARGO_MUTANTS_COMPAT_VERSION, CARGO_MUTANTS_DIFF_SCHEMA_VERSION,
        CARGO_MUTANTS_SCORE_SERIES_NOTE, CargoMutantsDiffExport, CargoMutantsDiffOutcome,
        CargoMutantsNativeMetadata, CargoMutantsOutcomeSummary, ExternalCargoMutantsOutcome,
        ReportMetrics,
    };

    use super::{
        StandBudgetConfig, StandEnvConfig, StandError, StandParityInput, StandWorkspaceKind,
        compute_breakeven_ratio, copy_workspace_readonly_to_isolated_dir,
        evaluate_and_record_stand_parity, hash_readonly_tree_blake3, parse_hyperfine_json,
        parse_hyperfine_json_with_limit, resolve_staged_targets, validate_mutation_exit_codes,
    };
    use crate::telemetry::os_type_label;
    use crate::{DeploymentEnvironment, TelemetryConfig, init_stage1_scoped};

    fn seed_minimal_crate(root: &Path, name: &str) {
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();
    }

    fn sample_export(caught: u64, unviable: u64) -> CargoMutantsDiffExport {
        CargoMutantsDiffExport {
            schema_version: CARGO_MUTANTS_DIFF_SCHEMA_VERSION,
            cargo_mutants_compat_version: CARGO_MUTANTS_COMPAT_VERSION.to_owned(),
            caught_count: caught,
            missed_count: 1,
            timeout_count: 0,
            unviable_count: unviable,
            outcomes: vec![
                CargoMutantsDiffOutcome {
                    file: "src/lib.rs".to_owned(),
                    line: 1,
                    column: 5,
                    end_line: 1,
                    end_column: 6,
                    operator: "+".to_owned(),
                    replacement: "-".to_owned(),
                    summary: CargoMutantsOutcomeSummary::CaughtMutant,
                    turtles_verdict: "caught".to_owned(),
                    fingerprint: "a".repeat(64),
                    duration_ms: 4,
                },
                CargoMutantsDiffOutcome {
                    file: "src/lib.rs".to_owned(),
                    line: 2,
                    column: 5,
                    end_line: 2,
                    end_column: 6,
                    operator: "-".to_owned(),
                    replacement: "+".to_owned(),
                    summary: CargoMutantsOutcomeSummary::MissedMutant,
                    turtles_verdict: "missed".to_owned(),
                    fingerprint: "b".repeat(64),
                    duration_ms: 4,
                },
            ],
            native_metadata: CargoMutantsNativeMetadata {
                no_coverage_count: 0,
                equivalent_count: 0,
                declined_count: 0,
                skips_by_category: SkipsByCategory::default(),
                excluded_targets: ExcludedTargetsSummary::default(),
                score_series_break: None,
                declined_reason: None,
                operator_score_series_note: CARGO_MUTANTS_SCORE_SERIES_NOTE.to_owned(),
                non_executed: Vec::new(),
            },
        }
    }

    #[test]
    fn resolve_staged_targets_handles_unset_valid_and_fail_closed_cases() {
        // Unset config => empty Vec (keeps PR CI green).
        let empty = StandEnvConfig::default();
        assert!(!empty.has_staged_targets());
        assert!(resolve_staged_targets(&empty).unwrap().is_empty());

        // Exercise from_env() without mutating process env.
        let _ = StandEnvConfig::from_env();

        // All workspace kind labels match the parity_workspace telemetry attribute vocabulary.
        assert_eq!(
            StandWorkspaceKind::ReferenceDriver.as_label(),
            "reference-driver"
        );
        assert_eq!(
            StandWorkspaceKind::ReferenceSuite.as_label(),
            "reference-suite"
        );
        assert_eq!(StandWorkspaceKind::BlitzDom.as_label(), "blitz-dom");
        assert_eq!(
            StandWorkspaceKind::SyntheticStand.as_label(),
            "synthetic-stand"
        );

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("staged");
        seed_minimal_crate(&base.join("reference-driver"), "reference_driver");
        seed_minimal_crate(&base.join("reference-suite"), "reference_suite");
        seed_minimal_crate(&base.join("blitz-dom"), "blitz_dom");

        let from_base = StandEnvConfig {
            real_workspaces_dir: Some(base.clone()),
            ..StandEnvConfig::default()
        };
        assert!(from_base.has_staged_targets());
        let targets = resolve_staged_targets(&from_base).unwrap();
        assert_eq!(targets.len(), 3);
        assert_eq!(targets[0].kind, StandWorkspaceKind::ReferenceDriver);
        assert_eq!(targets[1].kind, StandWorkspaceKind::ReferenceSuite);
        assert_eq!(targets[2].kind, StandWorkspaceKind::BlitzDom);

        // Individual overrides without base dir resolve only configured repos.
        let single_suite = StandEnvConfig {
            reference_suite_override: Some(base.join("reference-suite")),
            ..StandEnvConfig::default()
        };
        let single_targets = resolve_staged_targets(&single_suite).unwrap();
        assert_eq!(single_targets.len(), 1);
        assert_eq!(single_targets[0].kind, StandWorkspaceKind::ReferenceSuite);

        let single_blitz = StandEnvConfig {
            blitz_dom_override: Some(base.join("blitz-dom")),
            ..StandEnvConfig::default()
        };
        assert_eq!(resolve_staged_targets(&single_blitz).unwrap().len(), 1);

        // Missing base dir fails closed.
        let missing_base = StandEnvConfig {
            real_workspaces_dir: Some(tmp.path().join("does-not-exist")),
            ..StandEnvConfig::default()
        };
        assert!(matches!(
            resolve_staged_targets(&missing_base),
            Err(StandError::InvalidTarget { .. })
        ));

        // Non-directory target fails closed.
        let regular_file = tmp.path().join("not_a_dir");
        fs::write(&regular_file, "x").unwrap();
        let non_dir_cfg = StandEnvConfig {
            reference_driver_override: Some(regular_file.clone()),
            ..StandEnvConfig::default()
        };
        assert!(matches!(
            resolve_staged_targets(&non_dir_cfg),
            Err(StandError::InvalidTarget { .. })
        ));

        // Directory missing Cargo.toml fails closed.
        let no_manifest = tmp.path().join("no_manifest");
        fs::create_dir_all(&no_manifest).unwrap();
        let no_manifest_cfg = StandEnvConfig {
            reference_driver_override: Some(no_manifest.clone()),
            ..StandEnvConfig::default()
        };
        assert!(matches!(
            resolve_staged_targets(&no_manifest_cfg),
            Err(StandError::InvalidTarget { .. })
        ));

        // Cargo.toml that is a directory (not regular file) fails closed.
        let dir_manifest = tmp.path().join("dir_manifest");
        fs::create_dir_all(dir_manifest.join("Cargo.toml")).unwrap();
        let dir_manifest_cfg = StandEnvConfig {
            reference_driver_override: Some(dir_manifest),
            ..StandEnvConfig::default()
        };
        assert!(matches!(
            resolve_staged_targets(&dir_manifest_cfg),
            Err(StandError::InvalidTarget { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // Symlinked target root fails closed.
            let sym_root = tmp.path().join("sym_reference_driver");
            symlink(base.join("reference-driver"), &sym_root).unwrap();
            let sym_cfg = StandEnvConfig {
                reference_driver_override: Some(sym_root),
                ..StandEnvConfig::default()
            };
            assert!(matches!(
                resolve_staged_targets(&sym_cfg),
                Err(StandError::SymlinkDetected { .. })
            ));

            // Symlinked Cargo.toml fails closed.
            let sym_manifest_ws = tmp.path().join("sym_manifest_ws");
            fs::create_dir_all(&sym_manifest_ws).unwrap();
            symlink(
                base.join("reference-driver/Cargo.toml"),
                sym_manifest_ws.join("Cargo.toml"),
            )
            .unwrap();
            let sym_manifest_cfg = StandEnvConfig {
                reference_driver_override: Some(sym_manifest_ws),
                ..StandEnvConfig::default()
            };
            assert!(matches!(
                resolve_staged_targets(&sym_manifest_cfg),
                Err(StandError::SymlinkDetected { .. })
            ));
        }
    }

    #[test]
    fn readonly_blake3_hash_and_isolated_copy_detect_mutations_and_skip_git_target() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src_ws");
        seed_minimal_crate(&src, "demo_tree");
        fs::create_dir_all(src.join(".git")).unwrap();
        fs::write(src.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::create_dir_all(src.join("target/debug")).unwrap();
        fs::write(src.join("target/debug/bin"), "ignored").unwrap();

        let h1 = hash_readonly_tree_blake3(&src).unwrap();
        // Mutating .git or target must not alter the source tree hash.
        fs::write(src.join("target/debug/bin"), "changed-target").unwrap();
        assert_eq!(hash_readonly_tree_blake3(&src).unwrap(), h1);

        // Copy into a not-yet-existing dst dir and into an existing dst dir.
        let dst_new = tmp.path().join("mirror_new");
        let count_new = copy_workspace_readonly_to_isolated_dir(&src, &dst_new).unwrap();
        assert_eq!(count_new, 2);
        assert!(!dst_new.join(".git").exists());
        assert!(!dst_new.join("target").exists());
        assert_eq!(hash_readonly_tree_blake3(&dst_new).unwrap(), h1);

        let dst_existing = tmp.path().join("mirror_existing");
        fs::create_dir_all(&dst_existing).unwrap();
        let count_existing = copy_workspace_readonly_to_isolated_dir(&src, &dst_existing).unwrap();
        assert_eq!(count_existing, 2);

        // Mutating a regular file in mirror changes its BLAKE3 hash while leaving src untouched.
        fs::write(
            dst_new.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a - b }\n",
        )
        .unwrap();
        assert_ne!(hash_readonly_tree_blake3(&dst_new).unwrap(), h1);
        assert_eq!(hash_readonly_tree_blake3(&src).unwrap(), h1);

        // Non-dir destination fails closed.
        let file_dst = tmp.path().join("file_dst");
        fs::write(&file_dst, "x").unwrap();
        assert!(matches!(
            copy_workspace_readonly_to_isolated_dir(&src, &file_dst),
            Err(StandError::InvalidTarget { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let sym_dst = tmp.path().join("sym_dst");
            symlink(&dst_existing, &sym_dst).unwrap();
            assert!(matches!(
                copy_workspace_readonly_to_isolated_dir(&src, &sym_dst),
                Err(StandError::SymlinkDetected { .. })
            ));

            let sym_src = tmp.path().join("sym_src");
            seed_minimal_crate(&sym_src, "sym_tree");
            symlink(src.join("Cargo.toml"), sym_src.join("src/escape.rs")).unwrap();
            assert!(matches!(
                hash_readonly_tree_blake3(&sym_src),
                Err(StandError::SymlinkDetected { .. })
            ));
            let isolated = tmp.path().join("sym_out");
            assert!(matches!(
                copy_workspace_readonly_to_isolated_dir(&sym_src, &isolated),
                Err(StandError::SymlinkDetected { .. })
            ));
        }
    }

    #[test]
    fn breakeven_ratio_hyperfine_parser_exit_codes_and_error_display_cover_all_branches() {
        assert!((compute_breakeven_ratio(300.0, 1000.0).unwrap() - 0.3).abs() < 1e-9);
        assert_eq!(compute_breakeven_ratio(0.0, 100.0).unwrap(), 0.0);
        for (t, cm) in [
            (-1.0, 100.0),
            (f64::NAN, 100.0),
            (f64::INFINITY, 100.0),
            (10.0, 0.0),
            (10.0, -5.0),
            (10.0, f64::NAN),
            (10.0, f64::INFINITY),
        ] {
            assert!(matches!(
                compute_breakeven_ratio(t, cm),
                Err(StandError::InvalidRatioInput { .. })
            ));
        }

        let valid_json = br#"{
            "results": [
                {
                    "command": "turtles run",
                    "median": 1.25,
                    "max": 1.5,
                    "times": [1.1, 1.25, 1.5],
                    "exit_codes": [0, 2, 0]
                },
                {
                    "command": "cargo mutants",
                    "median": 4.0,
                    "max": 4.5,
                    "times": [3.8, 4.0, 4.5],
                    "exit_codes": [2, 2, 2]
                }
            ]
        }"#;
        let parsed = parse_hyperfine_json(valid_json.as_slice()).unwrap();
        assert_eq!(parsed.results.len(), 2);
        assert_eq!(parsed.results[0].command, "turtles run");
        validate_mutation_exit_codes(&parsed.results[0].command, &parsed.results[0].exit_codes)
            .unwrap();
        validate_mutation_exit_codes(&parsed.results[1].command, &parsed.results[1].exit_codes)
            .unwrap();

        assert!(matches!(
            validate_mutation_exit_codes("turtles", &[]),
            Err(StandError::InvalidHyperfineJson { .. })
        ));
        assert!(matches!(
            validate_mutation_exit_codes("turtles", &[0, 1]),
            Err(StandError::InvalidExitCode { exit_code: 1, .. })
        ));
        assert!(matches!(
            validate_mutation_exit_codes("turtles", &[4]),
            Err(StandError::InvalidExitCode { exit_code: 4, .. })
        ));

        // Oversized input limit.
        assert!(matches!(
            parse_hyperfine_json_with_limit(b"{\"results\":[]}".as_slice(), 4),
            Err(StandError::InputTooLarge { limit_bytes: 4 })
        ));

        // I/O error reader.
        struct BrokenReader;
        impl Read for BrokenReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken"))
            }
        }
        assert!(matches!(
            parse_hyperfine_json(BrokenReader),
            Err(StandError::Io {
                kind: io::ErrorKind::BrokenPipe,
                ..
            })
        ));

        // Deep nesting > 128 rejected.
        let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
        assert!(matches!(
            parse_hyperfine_json(deep.as_bytes()),
            Err(StandError::DepthLimitExceeded { max_depth: 128 })
        ));

        // Malformed / missing field branches.
        for bad in [
            "{not json",
            "{}",
            r#"{"results":[]}"#,
            r#"{"results":[123]}"#,
            r#"{"results":[{"command":""}]}"#,
            r#"{"results":[{"command":"a","median":-1.0,"max":1.0,"times":[1.0],"exit_codes":[0]}]}"#,
            r#"{"results":[{"command":"a","median":1.0,"max":-1.0,"times":[1.0],"exit_codes":[0]}]}"#,
            r#"{"results":[{"command":"a","median":1.0,"max":1.0,"times":[],"exit_codes":[0]}]}"#,
            r#"{"results":[{"command":"a","median":1.0,"max":1.0,"times":[-1.0],"exit_codes":[0]}]}"#,
            r#"{"results":[{"command":"a","median":1.0,"max":1.0,"times":[1.0],"exit_codes":[]}]}"#,
            r#"{"results":[{"command":"a","median":1.0,"max":1.0,"times":[1.0],"exit_codes":["x"]}]}"#,
            r#"{"results":[{"command":"a","median":1.0,"max":1.0,"times":[1.0,2.0],"exit_codes":[0]}]}"#,
        ] {
            assert!(
                matches!(
                    parse_hyperfine_json(bad.as_bytes()),
                    Err(StandError::InvalidHyperfineJson { .. })
                ),
                "expected InvalidHyperfineJson for payload: {bad}"
            );
        }

        // Exercise Display on all StandError variants.
        let all_errors = [
            StandError::InvalidTarget {
                label: "reference-suite".to_owned(),
                reason: "missing".to_owned(),
            },
            StandError::SymlinkDetected {
                path: "a".to_owned(),
            },
            StandError::InputTooLarge { limit_bytes: 10 },
            StandError::DepthLimitExceeded { max_depth: 128 },
            StandError::InvalidHyperfineJson {
                detail: "bad".to_owned(),
            },
            StandError::InvalidExitCode {
                command: "cmd".to_owned(),
                exit_code: 1,
            },
            StandError::InvalidRatioInput {
                detail: "zero".to_owned(),
            },
            StandError::BudgetExceeded {
                violations: vec!["slow".to_owned()],
            },
            StandError::Io {
                path: "p".to_owned(),
                kind: io::ErrorKind::NotFound,
            },
        ];
        for err in all_errors {
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn evaluate_and_record_stand_parity_emits_telemetry_and_enforces_all_budgets() {
        let ws = tempfile::tempdir().unwrap();
        let tcfg = TelemetryConfig {
            workspace_root: ws.path().to_path_buf(),
            output_dir: WorkspaceRelPath::try_from("target/turtles/stand-unit").unwrap(),
            deployment_env: DeploymentEnvironment::Local,
            verbosity: Verbosity::<InfoLevel>::new(0, 0),
            enable_stderr: false,
        };
        let scoped = init_stage1_scoped(&tcfg).expect("init stage1 scoped");
        let diag_path = scoped.diagnostics_path().to_path_buf();
        let report_metrics = ReportMetrics::new(&scoped.meter("turtles-report"));

        let export = sample_export(5, 1);
        let healthy_ref = vec![
            ExternalCargoMutantsOutcome {
                package: "demo".to_owned(),
                file: "src/lib.rs".to_owned(),
                line: 1,
                column: 5,
                end_line: None,
                function_start_line: None,
                replacement: "-".to_owned(),
                genre: Some("BinaryOperator".to_owned()),
                summary: CargoMutantsOutcomeSummary::CaughtMutant,
            },
            ExternalCargoMutantsOutcome {
                package: "demo".to_owned(),
                file: "src/lib.rs".to_owned(),
                line: 2,
                column: 5,
                end_line: None,
                function_start_line: None,
                replacement: "+".to_owned(),
                genre: Some("BinaryOperator".to_owned()),
                summary: CargoMutantsOutcomeSummary::MissedMutant,
            },
        ];

        let ok_input = StandParityInput {
            workspace_kind: StandWorkspaceKind::ReferenceDriver,
            turtles_export: &export,
            reference_outcomes: &healthy_ref,
            turtles_median_ms: 400.0,
            cargo_mutants_median_ms: 1000.0,
            turtles_max_ms: Some(500.0),
            cargo_mutants_max_ms: Some(1000.0),
            cold_overhead_ratio: Some(1.4),
            warm_run_duration_ms: Some(250.0),
            scratch_disk_ratio: Some(0.8),
            in_diff_duration_secs: Some(45.0),
            budgets: StandBudgetConfig::default(),
        };
        let eval = evaluate_and_record_stand_parity(
            &ok_input,
            Some(scoped.instruments()),
            Some(&report_metrics),
        )
        .expect("healthy stand evaluation");
        assert_eq!(eval.workspace_kind, StandWorkspaceKind::ReferenceDriver);
        assert_eq!(eval.parity.matched_sites, 2);
        assert_eq!(eval.parity.false_caught_count, 0);
        assert!((eval.breakeven_median_ratio - 0.4).abs() < 1e-9);
        assert!((eval.breakeven_max_ratio.unwrap() - 0.5).abs() < 1e-9);

        // Breach case covering false_caught, unviable > caught, median/max breakeven, cold overhead,
        // scratch disk ratio, and reference-driver in-diff seconds cap simultaneously.
        let unhealthy_export = sample_export(1, 3);
        let false_caught_ref = vec![ExternalCargoMutantsOutcome {
            package: "demo".to_owned(),
            file: "src/lib.rs".to_owned(),
            line: 1,
            column: 5,
            end_line: None,
            function_start_line: None,
            replacement: "-".to_owned(),
            genre: Some("BinaryOperator".to_owned()),
            summary: CargoMutantsOutcomeSummary::MissedMutant,
        }];
        let bad_input = StandParityInput {
            workspace_kind: StandWorkspaceKind::ReferenceDriver,
            turtles_export: &unhealthy_export,
            reference_outcomes: &false_caught_ref,
            turtles_median_ms: 900.0,
            cargo_mutants_median_ms: 1000.0,
            turtles_max_ms: Some(1200.0),
            cargo_mutants_max_ms: Some(1000.0),
            cold_overhead_ratio: Some(2.5),
            warm_run_duration_ms: None,
            scratch_disk_ratio: Some(1.2),
            in_diff_duration_secs: Some(900.0),
            budgets: StandBudgetConfig::default(),
        };
        let err = evaluate_and_record_stand_parity(
            &bad_input,
            Some(scoped.instruments()),
            Some(&report_metrics),
        )
        .expect_err("breached budgets must fail closed");
        match err {
            StandError::BudgetExceeded { violations } => {
                assert_eq!(
                    violations.len(),
                    7,
                    "expected all 7 budget breaches: {violations:?}"
                );
            }
            other => panic!("unexpected error variant: {other:?}"),
        }

        // Also test None telemetry + non-reference-driver workspace + omitted optional max/cold/warm/disk.
        let minimal_input = StandParityInput {
            workspace_kind: StandWorkspaceKind::SyntheticStand,
            turtles_export: &export,
            reference_outcomes: &healthy_ref,
            turtles_median_ms: 300.0,
            cargo_mutants_median_ms: 1000.0,
            turtles_max_ms: None,
            cargo_mutants_max_ms: None,
            cold_overhead_ratio: None,
            warm_run_duration_ms: None,
            scratch_disk_ratio: None,
            in_diff_duration_secs: Some(999.0),
            budgets: StandBudgetConfig::default(),
        };
        let minimal_eval = evaluate_and_record_stand_parity(&minimal_input, None, None).unwrap();
        assert_eq!(minimal_eval.breakeven_max_ratio, None);

        scoped.shutdown();

        let raw = fs::read_to_string(&diag_path).expect("read diagnostics.jsonl");
        let records: Vec<JsonValue> = serde_json::Deserializer::from_str(&raw)
            .into_iter::<JsonValue>()
            .map(|r| r.expect("valid JSON record"))
            .collect();
        let metrics_text = records
            .iter()
            .find(|r| r.get("resourceMetrics").is_some())
            .expect("OTLP resourceMetrics")
            .to_string();
        assert!(metrics_text.contains("turtles.run.breakeven_ratio"));
        assert!(metrics_text.contains("turtles.build.overhead_ratio"));
        assert!(metrics_text.contains("turtles.run.warm.duration_ms"));
        assert!(metrics_text.contains("turtles.parity.false_caught_total"));
        assert!(metrics_text.contains(os_type_label()));
    }

    #[test]
    fn evaluate_and_record_stand_parity_verifies_fn_value_match_arm_and_guard_parity() {
        let ws = tempfile::tempdir().unwrap();
        let tcfg = TelemetryConfig {
            workspace_root: ws.path().to_path_buf(),
            output_dir: WorkspaceRelPath::try_from("target/turtles/stand-genre-unit").unwrap(),
            deployment_env: DeploymentEnvironment::Local,
            verbosity: Verbosity::<InfoLevel>::new(0, 0),
            enable_stderr: false,
        };
        let scoped = init_stage1_scoped(&tcfg).expect("init stage1 scoped");
        let diag_path = scoped.diagnostics_path().to_path_buf();
        let report_metrics = ReportMetrics::new(&scoped.meter("turtles-report"));

        let mut export = sample_export(4, 0);
        export.missed_count = 2;
        export.outcomes = vec![
            CargoMutantsDiffOutcome {
                file: "src/lib.rs".to_owned(),
                line: 10,
                column: 1,
                end_line: 10,
                end_column: 3,
                operator: "fn".to_owned(),
                replacement: "::std::string::String::from(\"xyzzy\")".to_owned(),
                summary: CargoMutantsOutcomeSummary::CaughtMutant,
                turtles_verdict: "caught".to_owned(),
                fingerprint: "a".repeat(64),
                duration_ms: 4,
            },
            CargoMutantsDiffOutcome {
                file: "src/lib.rs".to_owned(),
                line: 10,
                column: 1,
                end_line: 10,
                end_column: 3,
                operator: "fn".to_owned(),
                replacement: "::std::string::String::new()".to_owned(),
                summary: CargoMutantsOutcomeSummary::MissedMutant,
                turtles_verdict: "missed".to_owned(),
                fingerprint: "b".repeat(64),
                duration_ms: 4,
            },
            CargoMutantsDiffOutcome {
                file: "src/lib.rs".to_owned(),
                line: 22,
                column: 10,
                end_line: 22,
                end_column: 12,
                operator: "=>".to_owned(),
                replacement: "delete_arm".to_owned(),
                summary: CargoMutantsOutcomeSummary::CaughtMutant,
                turtles_verdict: "caught".to_owned(),
                fingerprint: "c".repeat(64),
                duration_ms: 4,
            },
            CargoMutantsDiffOutcome {
                file: "src/lib.rs".to_owned(),
                line: 30,
                column: 12,
                end_line: 30,
                end_column: 14,
                operator: "if".to_owned(),
                replacement: "true".to_owned(),
                summary: CargoMutantsOutcomeSummary::CaughtMutant,
                turtles_verdict: "caught".to_owned(),
                fingerprint: "d".repeat(64),
                duration_ms: 4,
            },
            CargoMutantsDiffOutcome {
                file: "src/lib.rs".to_owned(),
                line: 30,
                column: 12,
                end_line: 30,
                end_column: 14,
                operator: "if".to_owned(),
                replacement: "false".to_owned(),
                summary: CargoMutantsOutcomeSummary::MissedMutant,
                turtles_verdict: "missed".to_owned(),
                fingerprint: "e".repeat(64),
                duration_ms: 4,
            },
        ];

        let healthy_ref = vec![
            ExternalCargoMutantsOutcome {
                package: "demo".to_owned(),
                file: "src/lib.rs".to_owned(),
                line: 11,
                column: 5,
                end_line: Some(11),
                function_start_line: Some(10),
                replacement: "\"xyzzy\".into()".to_owned(),
                genre: Some("FnValue".to_owned()),
                summary: CargoMutantsOutcomeSummary::CaughtMutant,
            },
            ExternalCargoMutantsOutcome {
                package: "demo".to_owned(),
                file: "src/lib.rs".to_owned(),
                line: 11,
                column: 5,
                end_line: Some(11),
                function_start_line: Some(10),
                replacement: "String::new()".to_owned(),
                genre: Some("FnValue".to_owned()),
                summary: CargoMutantsOutcomeSummary::MissedMutant,
            },
            ExternalCargoMutantsOutcome {
                package: "demo".to_owned(),
                file: "src/lib.rs".to_owned(),
                line: 21,
                column: 9,
                end_line: Some(23),
                function_start_line: None,
                replacement: String::new(),
                genre: Some("MatchArm".to_owned()),
                summary: CargoMutantsOutcomeSummary::CaughtMutant,
            },
            ExternalCargoMutantsOutcome {
                package: "demo".to_owned(),
                file: "src/lib.rs".to_owned(),
                line: 30,
                column: 14,
                end_line: Some(30),
                function_start_line: None,
                replacement: "true".to_owned(),
                genre: Some("MatchArmGuard".to_owned()),
                summary: CargoMutantsOutcomeSummary::CaughtMutant,
            },
            ExternalCargoMutantsOutcome {
                package: "demo".to_owned(),
                file: "src/lib.rs".to_owned(),
                line: 30,
                column: 14,
                end_line: Some(30),
                function_start_line: None,
                replacement: "false".to_owned(),
                genre: Some("MatchArmGuard".to_owned()),
                summary: CargoMutantsOutcomeSummary::MissedMutant,
            },
        ];

        let ok_eval = evaluate_and_record_stand_parity(
            &StandParityInput {
                workspace_kind: StandWorkspaceKind::SyntheticStand,
                turtles_export: &export,
                reference_outcomes: &healthy_ref,
                turtles_median_ms: 350.0,
                cargo_mutants_median_ms: 1000.0,
                turtles_max_ms: None,
                cargo_mutants_max_ms: None,
                cold_overhead_ratio: None,
                warm_run_duration_ms: None,
                scratch_disk_ratio: None,
                in_diff_duration_secs: None,
                budgets: StandBudgetConfig::default(),
            },
            Some(scoped.instruments()),
            Some(&report_metrics),
        )
        .expect("healthy multi-genre stand parity");
        assert_eq!(ok_eval.parity.reference_compared_sites, 5);
        assert_eq!(ok_eval.parity.matched_sites, 5);
        assert_eq!(ok_eval.parity.matched_fn_value_sites, 2);
        assert_eq!(ok_eval.parity.matched_match_arm_sites, 1);
        assert_eq!(ok_eval.parity.matched_match_arm_guard_sites, 2);
        assert_eq!(ok_eval.parity.matched_caught_agreement, 3);
        assert_eq!(ok_eval.parity.matched_missed_agreement, 2);
        assert_eq!(ok_eval.parity.false_caught_count, 0);

        // False-caught on FnValue, MatchArm, and MatchArmGuard must fail closed via BudgetExceeded.
        let false_cases = [
            ExternalCargoMutantsOutcome {
                package: "demo".to_owned(),
                file: "src/lib.rs".to_owned(),
                line: 11,
                column: 5,
                end_line: Some(11),
                function_start_line: Some(10),
                replacement: "\"xyzzy\".into()".to_owned(),
                genre: Some("FnValue".to_owned()),
                summary: CargoMutantsOutcomeSummary::MissedMutant,
            },
            ExternalCargoMutantsOutcome {
                package: "demo".to_owned(),
                file: "src/lib.rs".to_owned(),
                line: 21,
                column: 9,
                end_line: Some(23),
                function_start_line: None,
                replacement: String::new(),
                genre: Some("MatchArm".to_owned()),
                summary: CargoMutantsOutcomeSummary::MissedMutant,
            },
            ExternalCargoMutantsOutcome {
                package: "demo".to_owned(),
                file: "src/lib.rs".to_owned(),
                line: 30,
                column: 14,
                end_line: Some(30),
                function_start_line: None,
                replacement: "true".to_owned(),
                genre: Some("MatchArmGuard".to_owned()),
                summary: CargoMutantsOutcomeSummary::MissedMutant,
            },
        ];

        for false_ref in false_cases {
            let err = evaluate_and_record_stand_parity(
                &StandParityInput {
                    workspace_kind: StandWorkspaceKind::SyntheticStand,
                    turtles_export: &export,
                    reference_outcomes: std::slice::from_ref(&false_ref),
                    turtles_median_ms: 350.0,
                    cargo_mutants_median_ms: 1000.0,
                    turtles_max_ms: None,
                    cargo_mutants_max_ms: None,
                    cold_overhead_ratio: None,
                    warm_run_duration_ms: None,
                    scratch_disk_ratio: None,
                    in_diff_duration_secs: None,
                    budgets: StandBudgetConfig::default(),
                },
                Some(scoped.instruments()),
                Some(&report_metrics),
            )
            .expect_err("false-caught must fail closed via StandError::BudgetExceeded");
            assert!(
                matches!(
                    err,
                    StandError::BudgetExceeded { ref violations }
                        if violations.iter().any(|v| v.contains("false_caught_count=1"))
                ),
                "unexpected error for {:?}: {err:?}",
                false_ref.genre
            );
        }

        scoped.shutdown();
        let raw = fs::read_to_string(&diag_path).expect("read diagnostics.jsonl");
        assert!(raw.contains("turtles.parity.false_caught_total"));
    }
}
