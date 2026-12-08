//! Pluggable audit exporters:
//! - Official Stryker `mutation-testing-report-schema` v2.0 exporter with confined 4 MiB-capped
//!   `files[path].source` loading (and `""` fallback when invoked offline without a workspace root).
//! - `cargo-mutants` v27.1.0 diff adapter and bounded parity comparator.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use tracing::info_span;
use turtles_model::{
    DEFAULT_MAX_DIAGNOSTIC_BYTES, ExcludedTargetsSummary, MAX_JSON_NESTING_DEPTH,
    MAX_REPORT_JSON_BYTES, MAX_SOURCE_FILE_BYTES, OutcomeRecord, PathContainmentError, RunReport,
    SchemaError, ScoreSeriesBreak, SkipsByCategory, Verdict, WorkspaceRelPath,
    exceeds_json_depth_limit, open_confined_readonly, read_bounded, read_bounded_utf8,
    sanitize_diagnostic_fragment, validate_confined_dir_root,
};

use crate::{ReportError, ReportMetrics, map_json_parse_err, write_bytes_atomic_confined};

/// Official Stryker `mutation-testing-report-schema` version emitted by the v2.0 exporter.
pub const MUTATION_TESTING_SCHEMA_V2_VERSION: &str = "2.0";

/// Schema version of the `turtles` `cargo-mutants` diff-adapter JSON artifact.
pub const CARGO_MUTANTS_DIFF_SCHEMA_VERSION: u32 = 1;

/// Pinned `cargo-mutants` reference version for verdict mapping and parity checks.
pub const CARGO_MUTANTS_COMPAT_VERSION: &str = "27.1.0";

/// Operator score-series notice recorded alongside `cargo-mutants` diff exports.
pub const CARGO_MUTANTS_SCORE_SERIES_NOTE: &str = "turtles uses switch-native operator/boolean-literal schemata; cargo-mutants also mutates whole function bodies (FnValue). Cross-tool percentages are not directly comparable; parity checks verify zero false-caught verdicts on shared operator mutations.";

/// Official Stryker v2.0 `MutantStatus` enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum V2MutantStatus {
    Killed,
    Survived,
    NoCoverage,
    CompileError,
    RuntimeError,
    Timeout,
    Ignored,
    Pending,
}

impl V2MutantStatus {
    pub const fn from_verdict(verdict: Verdict) -> Self {
        match verdict {
            Verdict::Caught => Self::Killed,
            Verdict::Missed => Self::Survived,
            Verdict::Timeout => Self::Timeout,
            Verdict::Unviable => Self::CompileError,
            Verdict::Equivalent => Self::Ignored,
            Verdict::NoCoverage => Self::NoCoverage,
            Verdict::Declined => Self::Pending,
        }
    }
}

/// 1-based line and column position per `mutation-testing-report-schema` v2.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2Position {
    pub line: u32,
    pub column: u32,
}

/// Inclusive start and exclusive end location per `mutation-testing-report-schema` v2.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2Location {
    pub start: V2Position,
    pub end: V2Position,
}

/// Single mutant entry inside a v2.0 `FileResult`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V2MutantResult {
    pub id: String,
    pub mutator_name: String,
    pub replacement: String,
    pub description: String,
    pub location: V2Location,
    pub status: V2MutantStatus,
    pub duration: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub covered_by: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub killed_by: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
}

/// Per-file mutation results entry per `mutation-testing-report-schema` v2.0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2FileResult {
    pub language: String,
    pub source: String,
    pub mutants: Vec<V2MutantResult>,
}

/// Score thresholds per `mutation-testing-report-schema` v2.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2Thresholds {
    pub high: u8,
    pub low: u8,
}

impl Default for V2Thresholds {
    fn default() -> Self {
        Self { high: 80, low: 60 }
    }
}

/// Framework metadata block per `mutation-testing-report-schema` v2.0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2FrameworkInfo {
    pub name: String,
    pub version: String,
}

/// Phase timing statistics (milliseconds) per `mutation-testing-report-schema` v2.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V2PerformanceStats {
    pub setup: u64,
    pub initial_run: u64,
    pub mutation: u64,
}

/// Free-format turtles run metadata embedded under v2.0 `config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2ReportConfig {
    pub turtles_report_schema_version: u32,
    pub packages: Vec<String>,
    pub diff_scoped: bool,
    pub exit_code: i32,
    pub skips_by_category: SkipsByCategory,
    pub excluded_targets: ExcludedTargetsSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score_series_break: Option<ScoreSeriesBreak>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declined_reason: Option<String>,
}

/// Top-level `mutation-testing-report-schema` v2.0 JSON report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationTestingV2Report {
    pub schema_version: String,
    pub thresholds: V2Thresholds,
    pub files: BTreeMap<String, V2FileResult>,
    pub framework: V2FrameworkInfo,
    pub performance: V2PerformanceStats,
    pub config: V2ReportConfig,
}

const fn is_confinement_error(err: &PathContainmentError) -> bool {
    matches!(
        err,
        PathContainmentError::SymlinkDetected { .. }
            | PathContainmentError::InvalidRelativePath { .. }
            | PathContainmentError::NotADirectory { .. }
            | PathContainmentError::NotAFile { .. }
    )
}

fn read_confined_source_file(
    workspace_root: &Path,
    rel_path: &WorkspaceRelPath,
    metrics: Option<&ReportMetrics>,
) -> Result<String, ReportError> {
    let file = match open_confined_readonly(workspace_root, rel_path) {
        Ok(file) => file,
        Err(err) => {
            if is_confinement_error(&err)
                && let Some(m) = metrics
            {
                m.record_confinement_rejected("export_v2_source");
            }
            return Err(ReportError::PathContainment(err));
        }
    };
    read_bounded_utf8(file, MAX_SOURCE_FILE_BYTES).map_err(ReportError::from)
}

fn build_v2_mutant_id(record: &OutcomeRecord) -> String {
    match record.mutant_id {
        Some(id) => format!("{}-{}", id.get(), &record.fingerprint.as_str()[..12]),
        None => record.fingerprint.as_str().to_owned(),
    }
}

/// Builds a `mutation-testing-report-schema` v2.0 report from a validated [`RunReport`] and
/// [`OutcomeRecord`] slice.
///
/// When `workspace_root` is `Some(root)`, every referenced `record.file` is re-validated as a
/// workspace-contained relative path and read via `open_confined_readonly` (rejecting symlinks and
/// traversal) capped at `MAX_SOURCE_FILE_BYTES` (4 MiB). When `workspace_root` is `None` (e.g.,
/// offline `turtles merge` without `--workspace-root`), `files[path].source` is emitted as `""`.
pub fn build_v2_report(
    report: &RunReport,
    outcomes: &[OutcomeRecord],
    workspace_root: Option<&Path>,
    metrics: Option<&ReportMetrics>,
) -> Result<MutationTestingV2Report, ReportError> {
    let _span = info_span!(
        "report.export_v2",
        "otel.kind" = "internal",
        exporter = "mutation_testing_schema_v2",
        count = outcomes.len() as u64,
    )
    .entered();

    if let Err(err) = report.validate() {
        if let Some(m) = metrics {
            m.record_schema_validation_error("report.json");
        }
        return Err(ReportError::Schema(err));
    }

    if let Some(root) = workspace_root
        && let Err(err) = validate_confined_dir_root(root)
    {
        if is_confinement_error(&err)
            && let Some(m) = metrics
        {
            m.record_confinement_rejected("export_v2_source");
        }
        return Err(ReportError::PathContainment(err));
    }

    let mut ordered: Vec<&OutcomeRecord> = outcomes.iter().collect();
    ordered.sort_by(|a, b| {
        a.file
            .as_str()
            .cmp(b.file.as_str())
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.mutant_id.cmp(&b.mutant_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });

    let mut grouped: BTreeMap<String, (WorkspaceRelPath, Vec<V2MutantResult>)> = BTreeMap::new();
    let mut total_mutation_ms: u64 = 0;

    for record in ordered {
        if let Err(err) = record.validate() {
            if let Some(m) = metrics {
                m.record_schema_validation_error("outcomes.jsonl");
            }
            return Err(ReportError::Schema(err));
        }

        // Re-validate every outcome file path as a confined POSIX workspace-relative path.
        let rel_path = match WorkspaceRelPath::try_from(record.file.as_str()) {
            Ok(rel) => rel,
            Err(err) => {
                if let Some(m) = metrics {
                    m.record_confinement_rejected("export_v2_source");
                }
                return Err(ReportError::PathContainment(err));
            }
        };

        let start_col = record.column.unwrap_or(1);
        let end_line = record.end_line.unwrap_or(record.line);
        let end_col = record.end_column.unwrap_or(start_col);
        let status = V2MutantStatus::from_verdict(record.verdict);

        let status_reason = match record.verdict {
            Verdict::Equivalent => Some(sanitize_diagnostic_fragment(
                record
                    .status_reason
                    .as_deref()
                    .unwrap_or("marked equivalent in ledger"),
                DEFAULT_MAX_DIAGNOSTIC_BYTES,
            )),
            Verdict::Declined => Some(sanitize_diagnostic_fragment(
                record
                    .status_reason
                    .as_deref()
                    .or(report.declined_reason.as_deref())
                    .unwrap_or("declined by safety budget"),
                DEFAULT_MAX_DIAGNOSTIC_BYTES,
            )),
            _ => record
                .status_reason
                .as_deref()
                .map(|r| sanitize_diagnostic_fragment(r, DEFAULT_MAX_DIAGNOSTIC_BYTES)),
        };

        let covered_by = if record.reaching_tests.is_empty() {
            None
        } else {
            Some(
                record
                    .reaching_tests
                    .iter()
                    .map(|t| t.as_str().to_owned())
                    .collect(),
            )
        };
        let killed_by = record
            .killing_test
            .as_ref()
            .map(|t| vec![t.as_str().to_owned()]);

        total_mutation_ms = total_mutation_ms.saturating_add(record.duration_ms);

        let mutant = V2MutantResult {
            id: build_v2_mutant_id(record),
            mutator_name: record.operator.clone(),
            replacement: record.replacement.clone(),
            description: format!(
                "replace `{}` with `{}`",
                record.operator, record.replacement
            ),
            location: V2Location {
                start: V2Position {
                    line: record.line,
                    column: start_col,
                },
                end: V2Position {
                    line: end_line,
                    column: end_col,
                },
            },
            status,
            duration: record.duration_ms,
            covered_by,
            killed_by,
            status_reason,
        };

        grouped
            .entry(rel_path.as_str().to_owned())
            .or_insert_with(|| (rel_path, Vec::new()))
            .1
            .push(mutant);
    }

    let mut files = BTreeMap::new();
    for (file_key, (rel_path, mutants)) in grouped {
        let source = match workspace_root {
            Some(root) => read_confined_source_file(root, &rel_path, metrics)?,
            None => String::new(),
        };
        files.insert(
            file_key,
            V2FileResult {
                language: "rust".to_owned(),
                source,
                mutants,
            },
        );
    }

    Ok(MutationTestingV2Report {
        schema_version: MUTATION_TESTING_SCHEMA_V2_VERSION.to_owned(),
        thresholds: V2Thresholds::default(),
        files,
        framework: V2FrameworkInfo {
            name: "turtles".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        },
        performance: V2PerformanceStats {
            setup: 0,
            initial_run: report.baseline.duration_ms,
            mutation: total_mutation_ms,
        },
        config: V2ReportConfig {
            turtles_report_schema_version: report.schema_version,
            packages: report.scope.packages.clone(),
            diff_scoped: report.scope.diff_scoped,
            exit_code: report.exit_code.as_i32(),
            skips_by_category: report.skips_by_category,
            excluded_targets: report.excluded_targets,
            score_series_break: report.score_series_break.clone(),
            declined_reason: report.declined_reason.clone(),
        },
    })
}

/// Serializes and atomically persists a [`MutationTestingV2Report`] inside `workspace_root`.
pub fn write_v2_export_atomic(
    workspace_root: &Path,
    export_rel_path: &WorkspaceRelPath,
    v2_report: &MutationTestingV2Report,
) -> Result<(), ReportError> {
    let mut json = serde_json::to_string_pretty(v2_report).map_err(map_json_parse_err)?;
    json.push('\n');
    write_bytes_atomic_confined(workspace_root, export_rel_path, json.as_bytes())
}

/// `cargo-mutants` v27.1.0 verdict summary mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CargoMutantsOutcomeSummary {
    CaughtMutant,
    MissedMutant,
    Timeout,
    Unviable,
}

impl CargoMutantsOutcomeSummary {
    pub const fn from_verdict(verdict: Verdict) -> Option<Self> {
        match verdict {
            Verdict::Caught => Some(Self::CaughtMutant),
            Verdict::Missed | Verdict::NoCoverage => Some(Self::MissedMutant),
            Verdict::Timeout => Some(Self::Timeout),
            Verdict::Unviable => Some(Self::Unviable),
            Verdict::Equivalent | Verdict::Declined => None,
        }
    }
}

/// Single mutant outcome entry emitted by the `cargo-mutants` v27.1.0 diff adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CargoMutantsDiffOutcome {
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub end_line: u32,
    pub end_column: u32,
    pub operator: String,
    pub replacement: String,
    pub summary: CargoMutantsOutcomeSummary,
    pub turtles_verdict: String,
    pub fingerprint: String,
    pub duration_ms: u64,
}

/// Non-executed native outcome (equivalent or declined) preserved in diff-adapter metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonExecutedDiffOutcome {
    pub file: String,
    pub line: u32,
    pub operator: String,
    pub replacement: String,
    pub turtles_verdict: String,
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
}

/// Native `turtles` metadata preserved losslessly inside a `cargo-mutants` diff export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CargoMutantsNativeMetadata {
    pub no_coverage_count: u64,
    pub equivalent_count: u64,
    pub declined_count: u64,
    pub skips_by_category: SkipsByCategory,
    pub excluded_targets: ExcludedTargetsSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score_series_break: Option<ScoreSeriesBreak>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declined_reason: Option<String>,
    pub operator_score_series_note: String,
    pub non_executed: Vec<NonExecutedDiffOutcome>,
}

/// Top-level `cargo-mutants` v27.1.0 diff-adapter JSON payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CargoMutantsDiffExport {
    pub schema_version: u32,
    pub cargo_mutants_compat_version: String,
    pub caught_count: u64,
    pub missed_count: u64,
    pub timeout_count: u64,
    pub unviable_count: u64,
    pub outcomes: Vec<CargoMutantsDiffOutcome>,
    pub native_metadata: CargoMutantsNativeMetadata,
}

const fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Caught => "caught",
        Verdict::Missed => "missed",
        Verdict::NoCoverage => "no_coverage",
        Verdict::Timeout => "timeout",
        Verdict::Unviable => "unviable",
        Verdict::Equivalent => "equivalent",
        Verdict::Declined => "declined",
    }
}

/// Builds a `cargo-mutants` v27.1.0 diff-adapter export mapping `caught -> CaughtMutant`,
/// `missed | no_coverage -> MissedMutant`, `timeout -> Timeout`, and `unviable -> Unviable`,
/// while preserving distinct `no_coverage`, `equivalent`, `declined`, `skips_by_category`,
/// `excluded_targets`, and `score_series_break` in `native_metadata`.
pub fn build_cargo_mutants_diff(
    report: &RunReport,
    outcomes: &[OutcomeRecord],
) -> Result<CargoMutantsDiffExport, ReportError> {
    report.validate()?;

    let mut ordered: Vec<&OutcomeRecord> = outcomes.iter().collect();
    ordered.sort_by(|a, b| {
        a.file
            .as_str()
            .cmp(b.file.as_str())
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.mutant_id.cmp(&b.mutant_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });

    let mut mapped_outcomes = Vec::new();
    let mut non_executed = Vec::new();
    let mut caught_count = 0u64;
    let mut missed_count = 0u64;
    let mut timeout_count = 0u64;
    let mut unviable_count = 0u64;

    for record in ordered {
        record.validate()?;
        if let Some(summary) = CargoMutantsOutcomeSummary::from_verdict(record.verdict) {
            match summary {
                CargoMutantsOutcomeSummary::CaughtMutant => caught_count += 1,
                CargoMutantsOutcomeSummary::MissedMutant => missed_count += 1,
                CargoMutantsOutcomeSummary::Timeout => timeout_count += 1,
                CargoMutantsOutcomeSummary::Unviable => unviable_count += 1,
            }
            let start_col = record.column.unwrap_or(1);
            mapped_outcomes.push(CargoMutantsDiffOutcome {
                file: record.file.as_str().to_owned(),
                line: record.line,
                column: start_col,
                end_line: record.end_line.unwrap_or(record.line),
                end_column: record.end_column.unwrap_or(start_col),
                operator: record.operator.clone(),
                replacement: record.replacement.clone(),
                summary,
                turtles_verdict: verdict_name(record.verdict).to_owned(),
                fingerprint: record.fingerprint.as_str().to_owned(),
                duration_ms: record.duration_ms,
            });
        } else {
            non_executed.push(NonExecutedDiffOutcome {
                file: record.file.as_str().to_owned(),
                line: record.line,
                operator: record.operator.clone(),
                replacement: record.replacement.clone(),
                turtles_verdict: verdict_name(record.verdict).to_owned(),
                fingerprint: record.fingerprint.as_str().to_owned(),
                status_reason: record.status_reason.clone(),
            });
        }
    }

    let _span = info_span!(
        "report.export_cargo_mutants_diff",
        "otel.kind" = "internal",
        exporter = "cargo_mutants_diff",
        count = mapped_outcomes.len() as u64,
        caught_count,
        unviable_count,
    )
    .entered();

    Ok(CargoMutantsDiffExport {
        schema_version: CARGO_MUTANTS_DIFF_SCHEMA_VERSION,
        cargo_mutants_compat_version: CARGO_MUTANTS_COMPAT_VERSION.to_owned(),
        caught_count,
        missed_count,
        timeout_count,
        unviable_count,
        outcomes: mapped_outcomes,
        native_metadata: CargoMutantsNativeMetadata {
            no_coverage_count: report.verdicts.no_coverage,
            equivalent_count: report.verdicts.equivalent,
            declined_count: report.verdicts.declined,
            skips_by_category: report.skips_by_category,
            excluded_targets: report.excluded_targets,
            score_series_break: report.score_series_break.clone(),
            declined_reason: report.declined_reason.clone(),
            operator_score_series_note: CARGO_MUTANTS_SCORE_SERIES_NOTE.to_owned(),
            non_executed,
        },
    })
}

/// Serializes and atomically persists a [`CargoMutantsDiffExport`] inside `workspace_root`.
pub fn write_cargo_mutants_diff_atomic(
    workspace_root: &Path,
    export_rel_path: &WorkspaceRelPath,
    export: &CargoMutantsDiffExport,
) -> Result<(), ReportError> {
    let mut json = serde_json::to_string_pretty(export).map_err(map_json_parse_err)?;
    json.push('\n');
    write_bytes_atomic_confined(workspace_root, export_rel_path, json.as_bytes())
}

/// Single parsed mutant entry from an external `cargo-mutants` v27.1.0 `outcomes.json` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalCargoMutantsOutcome {
    pub package: String,
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub replacement: String,
    pub genre: Option<String>,
    pub summary: CargoMutantsOutcomeSummary,
}

fn parse_external_summary(raw: &str) -> Option<CargoMutantsOutcomeSummary> {
    match raw {
        "CaughtMutant" => Some(CargoMutantsOutcomeSummary::CaughtMutant),
        "MissedMutant" => Some(CargoMutantsOutcomeSummary::MissedMutant),
        "Timeout" => Some(CargoMutantsOutcomeSummary::Timeout),
        "Unviable" => Some(CargoMutantsOutcomeSummary::Unviable),
        _ => None,
    }
}

/// Parses a bounded, depth-capped (`<= 128`) `cargo-mutants` v27.1.0 `outcomes.json` stream,
/// extracting mutant scenarios while ignoring `"Baseline"` entries.
pub fn parse_cargo_mutants_outcomes_json<R: Read>(
    reader: R,
) -> Result<Vec<ExternalCargoMutantsOutcome>, ReportError> {
    let bytes = read_bounded(reader, MAX_REPORT_JSON_BYTES)?;
    if exceeds_json_depth_limit(&bytes, MAX_JSON_NESTING_DEPTH) {
        return Err(ReportError::DepthLimitExceeded {
            artifact: "cargo_mutants_outcomes.json",
            max_depth: MAX_JSON_NESTING_DEPTH,
        });
    }
    let root: JsonValue = serde_json::from_slice(&bytes).map_err(map_json_parse_err)?;
    let Some(entries) = root.get("outcomes").and_then(JsonValue::as_array) else {
        return Err(ReportError::Schema(SchemaError::ParseFailed {
            detail: "cargo-mutants outcomes.json missing 'outcomes' array".to_owned(),
        }));
    };

    let mut parsed = Vec::new();
    for entry in entries {
        let Some(scenario) = entry.get("scenario") else {
            return Err(ReportError::Schema(SchemaError::ParseFailed {
                detail: "cargo-mutants outcome entry missing 'scenario'".to_owned(),
            }));
        };
        if scenario.as_str() == Some("Baseline") {
            continue;
        }
        let Some(mutant) = scenario.get("Mutant").and_then(JsonValue::as_object) else {
            return Err(ReportError::Schema(SchemaError::ParseFailed {
                detail: "cargo-mutants outcome scenario must be 'Baseline' or {'Mutant': {...}}"
                    .to_owned(),
            }));
        };
        let Some(summary_raw) = entry.get("summary").and_then(JsonValue::as_str) else {
            return Err(ReportError::Schema(SchemaError::ParseFailed {
                detail: "cargo-mutants mutant entry missing string 'summary'".to_owned(),
            }));
        };
        let Some(summary) = parse_external_summary(summary_raw) else {
            return Err(ReportError::Schema(SchemaError::InvariantViolation {
                detail: format!("unrecognized cargo-mutants summary '{summary_raw}'"),
            }));
        };
        let Some(file_raw) = mutant.get("file").and_then(JsonValue::as_str) else {
            return Err(ReportError::Schema(SchemaError::ParseFailed {
                detail: "cargo-mutants mutant missing 'file'".to_owned(),
            }));
        };
        let file = file_raw.replace('\\', "/");
        let package = mutant
            .get("package")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_owned();
        let replacement = mutant
            .get("replacement")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_owned();
        let genre = mutant
            .get("genre")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        let start = mutant
            .get("span")
            .and_then(|s| s.get("start"))
            .and_then(JsonValue::as_object);
        let line = start
            .and_then(|s| s.get("line"))
            .and_then(JsonValue::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v >= 1)
            .ok_or_else(|| {
                ReportError::Schema(SchemaError::InvariantViolation {
                    detail: "cargo-mutants mutant missing valid 1-based span.start.line".to_owned(),
                })
            })?;
        let column = start
            .and_then(|s| s.get("column"))
            .and_then(JsonValue::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v >= 1)
            .unwrap_or(1);

        parsed.push(ExternalCargoMutantsOutcome {
            package,
            file,
            line,
            column,
            replacement,
            genre,
            summary,
        });
    }

    Ok(parsed)
}

/// Result of comparing a `turtles` [`CargoMutantsDiffExport`] against `cargo-mutants` v27.1.0
/// reference outcomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParityComparison {
    pub turtles_caught: u64,
    pub turtles_missed_or_no_coverage: u64,
    pub turtles_timeout: u64,
    pub turtles_unviable: u64,
    pub matched_sites: u64,
    pub false_caught_count: u64,
    pub false_caught_details: Vec<String>,
    pub unviable_exceeds_caught: bool,
}

impl ParityComparison {
    pub const fn is_healthy(&self) -> bool {
        self.false_caught_count == 0 && !self.unviable_exceeds_caught
    }
}

/// Compares `turtles` diff-adapter verdicts against `cargo-mutants` v27.1.0 outcomes, checking for
/// false-caught verdicts (`turtles` reports `CaughtMutant` where `cargo-mutants` proved a matching
/// operator mutation survived as `MissedMutant`) and self-mutation health (`unviable <= caught`),
/// while recording `turtles.parity.false_caught_total` (`exporter: "cargo_mutants_diff"`).
pub fn compare_cargo_mutants_parity(
    turtles_export: &CargoMutantsDiffExport,
    reference_outcomes: &[ExternalCargoMutantsOutcome],
    workspace_label: &str,
    metrics: Option<&ReportMetrics>,
) -> ParityComparison {
    let mut matched_sites = 0u64;
    let mut false_caught_count = 0u64;
    let mut false_caught_details = Vec::new();

    for reference in reference_outcomes {
        // Skip FnValue whole-body replacements that do not exist in turtles' operator catalog.
        if reference.genre.as_deref() == Some("FnValue") {
            continue;
        }
        let ref_rep = reference.replacement.trim();
        let candidates: Vec<&CargoMutantsDiffOutcome> = turtles_export
            .outcomes
            .iter()
            .filter(|o| {
                o.file == reference.file
                    && o.line == reference.line
                    && (ref_rep.is_empty() || o.replacement.trim() == ref_rep)
            })
            .collect();

        if candidates.is_empty() {
            continue;
        }
        matched_sites = matched_sites.saturating_add(1);

        if reference.summary == CargoMutantsOutcomeSummary::MissedMutant {
            let any_missed_or_timeout = candidates.iter().any(|c| {
                matches!(
                    c.summary,
                    CargoMutantsOutcomeSummary::MissedMutant | CargoMutantsOutcomeSummary::Timeout
                )
            });
            let any_caught = candidates
                .iter()
                .any(|c| c.summary == CargoMutantsOutcomeSummary::CaughtMutant);
            if any_caught && !any_missed_or_timeout {
                false_caught_count = false_caught_count.saturating_add(1);
                false_caught_details.push(format!(
                    "{}:{} replacement '{}' caught by turtles but missed by cargo-mutants",
                    reference.file, reference.line, reference.replacement
                ));
            }
        }
    }

    let unviable_exceeds_caught = turtles_export.unviable_count > turtles_export.caught_count;

    if let Some(m) = metrics
        && false_caught_count > 0
    {
        m.record_false_caught("cargo_mutants_diff", false_caught_count);
    }

    let _span = info_span!(
        "report.export_cargo_mutants_diff",
        "otel.kind" = "internal",
        exporter = "cargo_mutants_diff",
        parity_workspace = workspace_label,
        caught_count = turtles_export.caught_count,
        unviable_count = turtles_export.unviable_count,
        false_caught_count,
    )
    .entered();

    ParityComparison {
        turtles_caught: turtles_export.caught_count,
        turtles_missed_or_no_coverage: turtles_export.missed_count,
        turtles_timeout: turtles_export.timeout_count,
        turtles_unviable: turtles_export.unviable_count,
        matched_sites,
        false_caught_count,
        false_caught_details,
        unviable_exceeds_caught,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use turtles_model::{
        BaselineSummary, CanonicalTestKey, DEFAULT_SCORE_FORMULA, ExcludedTargetsSummary,
        ExecutionMode, ExitCode, Fingerprint, MAX_SOURCE_FILE_BYTES, MutantId,
        OUTCOME_SCHEMA_VERSION, OutcomeRecord, PathContainmentError, REPORT_SCHEMA_VERSION,
        Rfc3339Utc, RunReport, RunScope, SkipsByCategory, Verdict, VerdictSummary,
        WorkspaceRelPath,
    };

    use super::{
        CargoMutantsOutcomeSummary, ExternalCargoMutantsOutcome,
        MUTATION_TESTING_SCHEMA_V2_VERSION, V2MutantStatus, build_cargo_mutants_diff,
        build_v2_report, compare_cargo_mutants_parity, is_confinement_error,
        parse_cargo_mutants_outcomes_json, verdict_name, write_cargo_mutants_diff_atomic,
        write_v2_export_atomic,
    };
    use crate::{ReportError, ReportMetrics};

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    fn sample_report() -> RunReport {
        RunReport {
            schema_version: REPORT_SCHEMA_VERSION,
            generated_at: Rfc3339Utc::try_from("2026-12-04T08:00:00Z").unwrap(),
            execution_mode: ExecutionMode::SingleBuildSchemata,
            exit_code: ExitCode::MissedMutant,
            baseline: BaselineSummary {
                ready: true,
                passed: true,
                tests_total: 2,
                failed_tests: vec![],
                excluded_flaky_tests: vec![],
                duration_ms: 15,
            },
            scope: RunScope {
                mode: ExecutionMode::SingleBuildSchemata,
                shard: None,
                shard_viable_total: None,
                shard_set_digest: None,
                packages: vec!["demo".to_owned()],
                test_packages: vec![],
                test_workspace: false,
                features: vec![],
                all_features: false,
                no_default_features: false,
                files: vec![],
                exclude_files: vec![],
                exclude_re: vec![],
                test_filters: vec![],
                exclude_tests: vec![],
                diff_scoped: false,
            },
            verdicts: VerdictSummary {
                caught: 1,
                missed: 1,
                no_coverage: 1,
                timeout: 1,
                unviable: 1,
                equivalent: 1,
                declined: 1,
            },
            total: 7,
            score_formula: DEFAULT_SCORE_FORMULA.to_owned(),
            mutation_score: Some(25.0),
            killed_including_timeout: Some(50.0),
            caught_over_tested: Some(50.0),
            skips_by_category: SkipsByCategory::default(),
            excluded_targets: ExcludedTargetsSummary::default(),
            user_exclusions: turtles_model::UserExclusionSummary::default(),
            score_series_break: None,
            declined_reason: Some("cap".to_owned()),
            equivalent_ids: vec![],
        }
    }

    fn make_outcome(
        id: Option<u32>,
        seed: u8,
        verdict: Verdict,
        reason: Option<&str>,
    ) -> OutcomeRecord {
        let ch = char::from(b'a' + (seed % 6));
        OutcomeRecord {
            schema_version: OUTCOME_SCHEMA_VERSION,
            mutant_id: id.map(|n| MutantId::try_from(n).unwrap()),
            fingerprint: Fingerprint::try_from(ch.to_string().repeat(64)).unwrap(),
            cache_key: None,
            file: rel("src/lib.rs"),
            line: u32::from(seed) + 1,
            column: Some(5),
            end_line: Some(u32::from(seed) + 1),
            end_column: Some(10),
            operator: "+".to_owned(),
            replacement: "-".to_owned(),
            verdict,
            duration_ms: 5,
            killing_test: (verdict == Verdict::Caught)
                .then(|| CanonicalTestKey::try_from("demo::tests::t1").unwrap()),
            reaching_tests: if verdict == Verdict::NoCoverage {
                vec![]
            } else {
                vec![CanonicalTestKey::try_from("demo::tests::t1").unwrap()]
            },
            cached: false,
            status_reason: reason.map(str::to_owned),
            source_snippet: Some("a + b".to_owned()),
            enclosing_item_path: Some(format!("fn_{seed}")),
        }
    }

    #[test]
    fn v2_exporter_maps_all_seven_verdicts_loads_confined_source_and_handles_offline_fallback() {
        let ws = tempfile::tempdir().unwrap();
        fs::create_dir_all(ws.path().join("src")).unwrap();
        fs::write(
            ws.path().join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();

        let provider = SdkMeterProvider::builder().build();
        let metrics = ReportMetrics::new(&provider.meter("turtles-report"));
        let report = sample_report();
        let outcomes = vec![
            make_outcome(Some(1), 0, Verdict::Caught, None),
            make_outcome(Some(2), 1, Verdict::Missed, None),
            make_outcome(Some(3), 2, Verdict::NoCoverage, None),
            make_outcome(Some(4), 3, Verdict::Timeout, None),
            make_outcome(Some(5), 4, Verdict::Unviable, None),
            make_outcome(None, 5, Verdict::Equivalent, None),
            make_outcome(None, 6, Verdict::Declined, None),
        ];

        let live = build_v2_report(&report, &outcomes, Some(ws.path()), Some(&metrics)).unwrap();
        assert_eq!(live.schema_version, MUTATION_TESTING_SCHEMA_V2_VERSION);
        let file = &live.files["src/lib.rs"];
        assert_eq!(file.language, "rust");
        assert!(file.source.contains("pub fn add"));
        assert_eq!(file.mutants.len(), 7);
        assert_eq!(file.mutants[0].status, V2MutantStatus::Killed);
        assert_eq!(file.mutants[1].status, V2MutantStatus::Survived);
        assert_eq!(file.mutants[2].status, V2MutantStatus::NoCoverage);
        assert_eq!(file.mutants[3].status, V2MutantStatus::Timeout);
        assert_eq!(file.mutants[4].status, V2MutantStatus::CompileError);
        assert_eq!(file.mutants[5].status, V2MutantStatus::Ignored);
        assert_eq!(
            file.mutants[5].status_reason.as_deref(),
            Some("marked equivalent in ledger")
        );
        assert_eq!(file.mutants[6].status, V2MutantStatus::Pending);
        assert_eq!(file.mutants[6].status_reason.as_deref(), Some("cap"));

        let out_rel = rel("out/stryker-v2.json");
        write_v2_export_atomic(ws.path(), &out_rel, &live).unwrap();
        assert!(ws.path().join("out/stryker-v2.json").is_file());

        // Offline merge (workspace_root = None) emits "" source.
        let offline = build_v2_report(&report, &outcomes, None, Some(&metrics)).unwrap();
        assert_eq!(offline.files["src/lib.rs"].source, "");

        // Error branches: invalid report, invalid outcome, invalid workspace_root, oversized source.
        let mut bad_report = report.clone();
        bad_report.schema_version = 99;
        assert!(matches!(
            build_v2_report(&bad_report, &outcomes, None, Some(&metrics)),
            Err(ReportError::Schema(_))
        ));

        let mut bad_outcome = outcomes[0].clone();
        bad_outcome.line = 0;
        assert!(matches!(
            build_v2_report(&report, &[bad_outcome], None, Some(&metrics)),
            Err(ReportError::Schema(_))
        ));

        let file_root = ws.path().join("not_a_dir");
        fs::write(&file_root, "x").unwrap();
        assert!(matches!(
            build_v2_report(&report, &outcomes, Some(&file_root), Some(&metrics)),
            Err(ReportError::PathContainment(
                PathContainmentError::NotADirectory { .. }
            ))
        ));

        let huge_bytes = vec![b'a'; MAX_SOURCE_FILE_BYTES + 1];
        fs::write(ws.path().join("src/lib.rs"), huge_bytes).unwrap();
        assert!(matches!(
            build_v2_report(&report, &outcomes, Some(ws.path()), Some(&metrics)),
            Err(ReportError::InputTooLarge {
                limit_bytes
            }) if limit_bytes == MAX_SOURCE_FILE_BYTES
        ));

        assert!(is_confinement_error(
            &PathContainmentError::SymlinkDetected {
                path: "a".to_owned()
            }
        ));
        assert!(!is_confinement_error(&PathContainmentError::NotFound {
            path: "a".to_owned()
        }));
    }

    #[test]
    fn cargo_mutants_diff_adapter_parser_and_parity_comparator_cover_all_branches() {
        let ws = tempfile::tempdir().unwrap();
        let provider = SdkMeterProvider::builder().build();
        let metrics = ReportMetrics::new(&provider.meter("turtles-report"));
        let report = sample_report();
        let outcomes = vec![
            make_outcome(Some(1), 0, Verdict::Caught, None),
            make_outcome(Some(2), 1, Verdict::Missed, None),
            make_outcome(Some(3), 2, Verdict::NoCoverage, None),
            make_outcome(Some(4), 3, Verdict::Timeout, None),
            make_outcome(Some(5), 4, Verdict::Unviable, None),
            make_outcome(None, 5, Verdict::Equivalent, Some("eq")),
            make_outcome(None, 6, Verdict::Declined, Some("cap")),
        ];

        let diff = build_cargo_mutants_diff(&report, &outcomes).unwrap();
        assert_eq!(diff.caught_count, 1);
        assert_eq!(diff.missed_count, 2);
        assert_eq!(diff.timeout_count, 1);
        assert_eq!(diff.unviable_count, 1);
        assert_eq!(diff.native_metadata.no_coverage_count, 1);
        assert_eq!(diff.native_metadata.equivalent_count, 1);
        assert_eq!(diff.native_metadata.declined_count, 1);
        assert_eq!(diff.native_metadata.non_executed.len(), 2);

        let diff_rel = rel("out/cargo-mutants-diff.json");
        write_cargo_mutants_diff_atomic(ws.path(), &diff_rel, &diff).unwrap();
        assert!(ws.path().join("out/cargo-mutants-diff.json").is_file());

        // Parse valid cargo-mutants 27.1.0 outcomes.json with Baseline + all 4 summaries.
        let cm_json = serde_json::json!({
            "outcomes": [
                { "scenario": "Baseline", "summary": "Success" },
                {
                    "scenario": { "Mutant": {
                        "package": "demo", "file": "src\\lib.rs",
                        "span": { "start": { "line": 1, "column": 5 }, "end": { "line": 1, "column": 6 } },
                        "replacement": "0", "genre": "FnValue"
                    }},
                    "summary": "MissedMutant"
                },
                {
                    "scenario": { "Mutant": {
                        "package": "demo", "file": "src/lib.rs",
                        "span": { "start": { "line": 1, "column": 5 }, "end": { "line": 1, "column": 6 } },
                        "replacement": "-", "genre": "BinaryOperator"
                    }},
                    "summary": "CaughtMutant"
                },
                {
                    "scenario": { "Mutant": {
                        "package": "demo", "file": "src/lib.rs",
                        "span": { "start": { "line": 2, "column": 5 }, "end": { "line": 2, "column": 6 } },
                        "replacement": "-", "genre": "BinaryOperator"
                    }},
                    "summary": "MissedMutant"
                },
                {
                    "scenario": { "Mutant": {
                        "package": "demo", "file": "src/lib.rs",
                        "span": { "start": { "line": 4, "column": 5 }, "end": { "line": 4, "column": 6 } },
                        "replacement": "-", "genre": "BinaryOperator"
                    }},
                    "summary": "Timeout"
                },
                {
                    "scenario": { "Mutant": {
                        "package": "demo", "file": "src/lib.rs",
                        "span": { "start": { "line": 5, "column": 5 }, "end": { "line": 5, "column": 6 } },
                        "replacement": "-", "genre": "BinaryOperator"
                    }},
                    "summary": "Unviable"
                }
            ]
        });
        let parsed =
            parse_cargo_mutants_outcomes_json(serde_json::to_vec(&cm_json).unwrap().as_slice())
                .unwrap();
        assert_eq!(parsed.len(), 5);
        assert_eq!(parsed[0].file, "src/lib.rs");

        // Healthy parity: FnValue is ignored, operator Caught/Missed/Timeout/Unviable agree.
        let healthy = compare_cargo_mutants_parity(&diff, &parsed, "unit", Some(&metrics));
        assert!(healthy.is_healthy());
        assert_eq!(healthy.false_caught_count, 0);
        assert_eq!(healthy.matched_sites, 4);

        // False-caught detection: reference claims line 1 `-` was MissedMutant while turtles caught it.
        let false_ref = vec![
            ExternalCargoMutantsOutcome {
                package: "demo".to_owned(),
                file: "src/lib.rs".to_owned(),
                line: 1,
                column: 5,
                replacement: "-".to_owned(),
                genre: Some("BinaryOperator".to_owned()),
                summary: CargoMutantsOutcomeSummary::MissedMutant,
            },
            ExternalCargoMutantsOutcome {
                package: "demo".to_owned(),
                file: "src/unmatched.rs".to_owned(),
                line: 99,
                column: 1,
                replacement: "*".to_owned(),
                genre: Some("BinaryOperator".to_owned()),
                summary: CargoMutantsOutcomeSummary::MissedMutant,
            },
        ];
        let bad = compare_cargo_mutants_parity(&diff, &false_ref, "unit-bad", Some(&metrics));
        assert!(!bad.is_healthy());
        assert_eq!(bad.false_caught_count, 1);
        assert_eq!(bad.false_caught_details.len(), 1);

        // Parser error branches: depth > 128, missing outcomes, bad scenario, unknown summary, missing file/line.
        let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
        assert!(matches!(
            parse_cargo_mutants_outcomes_json(deep.as_bytes()),
            Err(ReportError::DepthLimitExceeded { .. })
        ));
        for bad_payload in [
            r#"{}"#,
            r#"{"outcomes":[{}]}"#,
            r#"{"outcomes":[{"scenario":"Other","summary":"CaughtMutant"}]}"#,
            r#"{"outcomes":[{"scenario":{"Mutant":{}}}]}"#,
            r#"{"outcomes":[{"scenario":{"Mutant":{}},"summary":"UnknownSummary"}]}"#,
            r#"{"outcomes":[{"scenario":{"Mutant":{}},"summary":"CaughtMutant"}]}"#,
            r#"{"outcomes":[{"scenario":{"Mutant":{"file":"src/lib.rs","span":{"start":{"line":0}}}},"summary":"CaughtMutant"}]}"#,
        ] {
            assert!(matches!(
                parse_cargo_mutants_outcomes_json(bad_payload.as_bytes()),
                Err(ReportError::Schema(_))
            ));
        }

        for (v, expected) in [
            (Verdict::Caught, "caught"),
            (Verdict::Missed, "missed"),
            (Verdict::NoCoverage, "no_coverage"),
            (Verdict::Timeout, "timeout"),
            (Verdict::Unviable, "unviable"),
            (Verdict::Equivalent, "equivalent"),
            (Verdict::Declined, "declined"),
        ] {
            assert_eq!(verdict_name(v), expected);
        }
    }
}
