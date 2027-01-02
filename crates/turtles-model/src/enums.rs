use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Verdict {
    Caught,
    Missed,
    NoCoverage,
    Timeout,
    Unviable,
    Equivalent,
    Declined,
}

impl Verdict {
    pub const fn is_cacheable(self) -> bool {
        matches!(self, Self::Caught | Self::Missed | Self::NoCoverage)
    }

    pub const fn exit_code(self) -> ExitCode {
        match self {
            Self::Missed | Self::NoCoverage => ExitCode::MissedMutant,
            Self::Timeout => ExitCode::Timeout,
            Self::Caught | Self::Unviable | Self::Equivalent | Self::Declined => ExitCode::Success,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OperatorFamily {
    Arithmetic,
    Comparison,
    Logical,
    Bitwise,
    CompoundAssign,
    Unary,
    BoolLiteral,
    FnValue,
    MatchArm,
    MatchArmGuard,
    ConditionNegation,
    MethodSwap,
    SelectArm,
}

impl OperatorFamily {
    pub const ALL: [Self; 13] = [
        Self::Arithmetic,
        Self::Comparison,
        Self::Logical,
        Self::Bitwise,
        Self::CompoundAssign,
        Self::Unary,
        Self::BoolLiteral,
        Self::FnValue,
        Self::MatchArm,
        Self::MatchArmGuard,
        Self::ConditionNegation,
        Self::MethodSwap,
        Self::SelectArm,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Arithmetic => "arithmetic",
            Self::Comparison => "comparison",
            Self::Logical => "logical",
            Self::Bitwise => "bitwise",
            Self::CompoundAssign => "compound_assign",
            Self::Unary => "unary",
            Self::BoolLiteral => "bool_literal",
            Self::FnValue => "fn_value",
            Self::MatchArm => "match_arm",
            Self::MatchArmGuard => "match_arm_guard",
            Self::ConditionNegation => "condition_negation",
            Self::MethodSwap => "method_swap",
            Self::SelectArm => "select_arm",
        }
    }
}

impl fmt::Display for OperatorFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OperatorFamily {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "arithmetic" => Ok(Self::Arithmetic),
            "comparison" => Ok(Self::Comparison),
            "logical" => Ok(Self::Logical),
            "bitwise" => Ok(Self::Bitwise),
            "compound_assign" => Ok(Self::CompoundAssign),
            "unary" => Ok(Self::Unary),
            "bool_literal" => Ok(Self::BoolLiteral),
            "fn_value" => Ok(Self::FnValue),
            "match_arm" => Ok(Self::MatchArm),
            "match_arm_guard" => Ok(Self::MatchArmGuard),
            "condition_negation" => Ok(Self::ConditionNegation),
            "method_swap" => Ok(Self::MethodSwap),
            "select_arm" => Ok(Self::SelectArm),
            _ => Err("unknown operator family"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SkipCategory {
    ConstContext,
    ArrayLength,
    Pattern,
    MatchGuard,
    UnsafeBlock,
    MacroInvocation,
    NonSwitchableOperator,
    DisjointBitflag,
    InactiveCfg,
    FnValueExcluded,
    NonDefaultReturn,
}

impl SkipCategory {
    pub const ALL: [Self; 11] = [
        Self::ConstContext,
        Self::ArrayLength,
        Self::Pattern,
        Self::MatchGuard,
        Self::UnsafeBlock,
        Self::MacroInvocation,
        Self::NonSwitchableOperator,
        Self::DisjointBitflag,
        Self::InactiveCfg,
        Self::FnValueExcluded,
        Self::NonDefaultReturn,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConstContext => "const_context",
            Self::ArrayLength => "array_length",
            Self::Pattern => "pattern",
            Self::MatchGuard => "match_guard",
            Self::UnsafeBlock => "unsafe_block",
            Self::MacroInvocation => "macro_invocation",
            Self::NonSwitchableOperator => "non_switchable_operator",
            Self::DisjointBitflag => "disjoint_bitflag",
            Self::InactiveCfg => "inactive_cfg",
            Self::FnValueExcluded => "fn_value_excluded",
            Self::NonDefaultReturn => "non_default_return",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SkipMetricCategory {
    Const,
    Static,
    ConstFn,
    ArrayLen,
    Pattern,
    MatchGuard,
    Unsafe,
    Macro,
    NonSwitchable,
    DisjointBitflag,
    InactiveCfg,
    FnSignature,
    FnStubBody,
    FnTrivialBody,
    FnTupleCartesianCap,
    NonDefaultReturn,
}

impl SkipMetricCategory {
    pub const ALL: [Self; 16] = [
        Self::Const,
        Self::Static,
        Self::ConstFn,
        Self::ArrayLen,
        Self::Pattern,
        Self::MatchGuard,
        Self::Unsafe,
        Self::Macro,
        Self::NonSwitchable,
        Self::DisjointBitflag,
        Self::InactiveCfg,
        Self::FnSignature,
        Self::FnStubBody,
        Self::FnTrivialBody,
        Self::FnTupleCartesianCap,
        Self::NonDefaultReturn,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Const => "const",
            Self::Static => "static",
            Self::ConstFn => "const_fn",
            Self::ArrayLen => "array_len",
            Self::Pattern => "pattern",
            Self::MatchGuard => "match_guard",
            Self::Unsafe => "unsafe",
            Self::Macro => "macro",
            Self::NonSwitchable => "non_switchable",
            Self::DisjointBitflag => "disjoint_bitflag",
            Self::InactiveCfg => "inactive_cfg",
            Self::FnSignature => "fn_signature",
            Self::FnStubBody => "fn_stub_body",
            Self::FnTrivialBody => "fn_trivial_body",
            Self::FnTupleCartesianCap => "fn_tuple_cartesian_cap",
            Self::NonDefaultReturn => "non_default_return",
        }
    }

    pub const fn to_skip_category(self) -> SkipCategory {
        match self {
            Self::Const | Self::Static | Self::ConstFn => SkipCategory::ConstContext,
            Self::ArrayLen => SkipCategory::ArrayLength,
            Self::Pattern => SkipCategory::Pattern,
            Self::MatchGuard => SkipCategory::MatchGuard,
            Self::Unsafe => SkipCategory::UnsafeBlock,
            Self::Macro => SkipCategory::MacroInvocation,
            Self::NonSwitchable => SkipCategory::NonSwitchableOperator,
            Self::DisjointBitflag => SkipCategory::DisjointBitflag,
            Self::InactiveCfg => SkipCategory::InactiveCfg,
            Self::FnSignature
            | Self::FnStubBody
            | Self::FnTrivialBody
            | Self::FnTupleCartesianCap => SkipCategory::FnValueExcluded,
            Self::NonDefaultReturn => SkipCategory::NonDefaultReturn,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ScoreSeriesBreakReason {
    OperatorAdded,
    OperatorRemoved,
    SkipRuleChanged,
    SchemaVersionChanged,
}

impl ScoreSeriesBreakReason {
    pub const ALL: [Self; 4] = [
        Self::OperatorAdded,
        Self::OperatorRemoved,
        Self::SkipRuleChanged,
        Self::SchemaVersionChanged,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OperatorAdded => "operator_added",
            Self::OperatorRemoved => "operator_removed",
            Self::SkipRuleChanged => "skip_rule_changed",
            Self::SchemaVersionChanged => "schema_version_changed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum UserExclusionKind {
    ExcludeFile,
    IncludeRe,
    ExcludeRe,
}

impl UserExclusionKind {
    pub const ALL: [Self; 3] = [Self::ExcludeFile, Self::IncludeRe, Self::ExcludeRe];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExcludeFile => "exclude_file",
            Self::IncludeRe => "include_re",
            Self::ExcludeRe => "exclude_re",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PreviewExclusionReason {
    ExcludeFile,
    IncludeRe,
    ExcludeRe,
    Equivalent,
}

impl PreviewExclusionReason {
    pub const ALL: [Self; 4] = [
        Self::ExcludeFile,
        Self::IncludeRe,
        Self::ExcludeRe,
        Self::Equivalent,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExcludeFile => "exclude_file",
            Self::IncludeRe => "include_re",
            Self::ExcludeRe => "exclude_re",
            Self::Equivalent => "equivalent",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ExecutionMode {
    #[default]
    SingleBuildSchemata,
    ConstFnFallback,
    TwoStageHybrid,
}

impl ExecutionMode {
    pub const ALL: [Self; 3] = [
        Self::SingleBuildSchemata,
        Self::ConstFnFallback,
        Self::TwoStageHybrid,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleBuildSchemata => "single_build_schemata",
            Self::ConstFnFallback => "const_fn_fallback",
            Self::TwoStageHybrid => "two_stage_hybrid",
        }
    }
}

impl fmt::Display for ExecutionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ExecutionMode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "single_build_schemata" => Ok(Self::SingleBuildSchemata),
            "const_fn_fallback" => Ok(Self::ConstFnFallback),
            "two_stage_hybrid" => Ok(Self::TwoStageHybrid),
            _ => Err("unknown execution mode"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum GateStatus {
    Passed,
    Failed,
    Vacuous,
    NotEvaluated,
}

impl GateStatus {
    pub const ALL: [Self; 4] = [
        Self::Passed,
        Self::Failed,
        Self::Vacuous,
        Self::NotEvaluated,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Vacuous => "vacuous",
            Self::NotEvaluated => "not_evaluated",
        }
    }
}

impl fmt::Display for GateStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "u8"))]
#[repr(u8)]
pub enum ExitCode {
    Success = 0,
    InternalOrUsageError = 1,
    MissedMutant = 2,
    Timeout = 3,
    BaselineFailure = 4,
    Declined = 5,
}

impl ExitCode {
    pub const ALL: [Self; 6] = [
        Self::Success,
        Self::InternalOrUsageError,
        Self::MissedMutant,
        Self::Timeout,
        Self::BaselineFailure,
        Self::Declined,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    pub fn to_process_exit_code(self) -> std::process::ExitCode {
        std::process::ExitCode::from(self.as_u8())
    }

    // Precedence contract: 1 > 4 > 5 > 2 > 3 > 0
    pub const fn precedence(self) -> u8 {
        match self {
            Self::InternalOrUsageError => 5,
            Self::BaselineFailure => 4,
            Self::Declined => 3,
            Self::MissedMutant => 2,
            Self::Timeout => 1,
            Self::Success => 0,
        }
    }

    pub const fn combine(self, other: Self) -> Self {
        if self.precedence() >= other.precedence() {
            self
        } else {
            other
        }
    }
}

impl From<ExitCode> for u8 {
    fn from(value: ExitCode) -> Self {
        value.as_u8()
    }
}

impl TryFrom<u8> for ExitCode {
    type Error = &'static str;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Success),
            1 => Ok(Self::InternalOrUsageError),
            2 => Ok(Self::MissedMutant),
            3 => Ok(Self::Timeout),
            4 => Ok(Self::BaselineFailure),
            5 => Ok(Self::Declined),
            _ => Err("exit code must be in 0..=5"),
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::str::FromStr;

    use super::{
        ExecutionMode, ExitCode, GateStatus, OperatorFamily, PreviewExclusionReason,
        ScoreSeriesBreakReason, SkipCategory, SkipMetricCategory, UserExclusionKind, Verdict,
    };

    #[test]
    fn exit_code_precedence_is_strictly_1_4_5_2_3_0() {
        let ordered = [
            ExitCode::InternalOrUsageError,
            ExitCode::BaselineFailure,
            ExitCode::Declined,
            ExitCode::MissedMutant,
            ExitCode::Timeout,
            ExitCode::Success,
        ];

        for (i, &higher) in ordered.iter().enumerate() {
            for &lower in &ordered[i..] {
                assert_eq!(higher.combine(lower), higher);
                assert_eq!(lower.combine(higher), higher);
            }
        }
    }

    #[test]
    fn enums_serialize_in_snake_case() {
        assert_eq!(
            serde_json::to_string(&Verdict::NoCoverage).unwrap(),
            "\"no_coverage\""
        );
        let expected_execution_modes = [
            (ExecutionMode::SingleBuildSchemata, "single_build_schemata"),
            (ExecutionMode::ConstFnFallback, "const_fn_fallback"),
            (ExecutionMode::TwoStageHybrid, "two_stage_hybrid"),
        ];
        assert_eq!(ExecutionMode::ALL.len(), expected_execution_modes.len());
        assert_eq!(ExecutionMode::default(), ExecutionMode::SingleBuildSchemata);
        for (variant, expected) in expected_execution_modes {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(variant.to_string(), expected);
            assert_eq!(ExecutionMode::from_str(expected), Ok(variant));
            assert_eq!(
                serde_json::to_string(&variant).unwrap(),
                format!("\"{expected}\"")
            );
            let parsed: ExecutionMode = serde_json::from_str(&format!("\"{expected}\"")).unwrap();
            assert_eq!(parsed, variant);
        }
        for bad in ["", "single-build", "TwoStageHybrid", "unknown"] {
            assert!(ExecutionMode::from_str(bad).is_err());
        }

        let expected_gate_statuses = [
            (GateStatus::Passed, "passed"),
            (GateStatus::Failed, "failed"),
            (GateStatus::Vacuous, "vacuous"),
            (GateStatus::NotEvaluated, "not_evaluated"),
        ];
        assert_eq!(GateStatus::ALL.len(), expected_gate_statuses.len());
        for (variant, expected) in expected_gate_statuses {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(variant.to_string(), expected);
            assert_eq!(
                serde_json::to_string(&variant).unwrap(),
                format!("\"{expected}\"")
            );
            let parsed: GateStatus = serde_json::from_str(&format!("\"{expected}\"")).unwrap();
            assert_eq!(parsed, variant);
        }

        let expected_skip_categories = [
            (SkipCategory::ConstContext, "const_context"),
            (SkipCategory::ArrayLength, "array_length"),
            (SkipCategory::Pattern, "pattern"),
            (SkipCategory::MatchGuard, "match_guard"),
            (SkipCategory::UnsafeBlock, "unsafe_block"),
            (SkipCategory::MacroInvocation, "macro_invocation"),
            (
                SkipCategory::NonSwitchableOperator,
                "non_switchable_operator",
            ),
            (SkipCategory::DisjointBitflag, "disjoint_bitflag"),
            (SkipCategory::InactiveCfg, "inactive_cfg"),
            (SkipCategory::FnValueExcluded, "fn_value_excluded"),
            (SkipCategory::NonDefaultReturn, "non_default_return"),
        ];
        assert_eq!(SkipCategory::ALL.len(), expected_skip_categories.len());
        for (variant, expected) in expected_skip_categories {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(
                serde_json::to_string(&variant).unwrap(),
                format!("\"{expected}\"")
            );
            let parsed: SkipCategory = serde_json::from_str(&format!("\"{expected}\"")).unwrap();
            assert_eq!(parsed, variant);
        }

        let expected_metric_categories = [
            (
                SkipMetricCategory::Const,
                "const",
                SkipCategory::ConstContext,
            ),
            (
                SkipMetricCategory::Static,
                "static",
                SkipCategory::ConstContext,
            ),
            (
                SkipMetricCategory::ConstFn,
                "const_fn",
                SkipCategory::ConstContext,
            ),
            (
                SkipMetricCategory::ArrayLen,
                "array_len",
                SkipCategory::ArrayLength,
            ),
            (
                SkipMetricCategory::Pattern,
                "pattern",
                SkipCategory::Pattern,
            ),
            (
                SkipMetricCategory::MatchGuard,
                "match_guard",
                SkipCategory::MatchGuard,
            ),
            (
                SkipMetricCategory::Unsafe,
                "unsafe",
                SkipCategory::UnsafeBlock,
            ),
            (
                SkipMetricCategory::Macro,
                "macro",
                SkipCategory::MacroInvocation,
            ),
            (
                SkipMetricCategory::NonSwitchable,
                "non_switchable",
                SkipCategory::NonSwitchableOperator,
            ),
            (
                SkipMetricCategory::DisjointBitflag,
                "disjoint_bitflag",
                SkipCategory::DisjointBitflag,
            ),
            (
                SkipMetricCategory::InactiveCfg,
                "inactive_cfg",
                SkipCategory::InactiveCfg,
            ),
            (
                SkipMetricCategory::FnSignature,
                "fn_signature",
                SkipCategory::FnValueExcluded,
            ),
            (
                SkipMetricCategory::FnStubBody,
                "fn_stub_body",
                SkipCategory::FnValueExcluded,
            ),
            (
                SkipMetricCategory::FnTrivialBody,
                "fn_trivial_body",
                SkipCategory::FnValueExcluded,
            ),
            (
                SkipMetricCategory::FnTupleCartesianCap,
                "fn_tuple_cartesian_cap",
                SkipCategory::FnValueExcluded,
            ),
            (
                SkipMetricCategory::NonDefaultReturn,
                "non_default_return",
                SkipCategory::NonDefaultReturn,
            ),
        ];
        assert_eq!(
            SkipMetricCategory::ALL.len(),
            expected_metric_categories.len()
        );
        for (variant, expected, folded) in expected_metric_categories {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(variant.to_skip_category(), folded);
            assert_eq!(
                serde_json::to_string(&variant).unwrap(),
                format!("\"{expected}\"")
            );
            let parsed: SkipMetricCategory =
                serde_json::from_str(&format!("\"{expected}\"")).unwrap();
            assert_eq!(parsed, variant);
        }

        let expected_reasons = [
            (ScoreSeriesBreakReason::OperatorAdded, "operator_added"),
            (ScoreSeriesBreakReason::OperatorRemoved, "operator_removed"),
            (ScoreSeriesBreakReason::SkipRuleChanged, "skip_rule_changed"),
            (
                ScoreSeriesBreakReason::SchemaVersionChanged,
                "schema_version_changed",
            ),
        ];
        assert_eq!(ScoreSeriesBreakReason::ALL.len(), expected_reasons.len());
        for (variant, expected) in expected_reasons {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(
                serde_json::to_string(&variant).unwrap(),
                format!("\"{expected}\"")
            );
            let parsed: ScoreSeriesBreakReason =
                serde_json::from_str(&format!("\"{expected}\"")).unwrap();
            assert_eq!(parsed, variant);
        }

        let expected_user_exclusions = [
            (UserExclusionKind::ExcludeFile, "exclude_file"),
            (UserExclusionKind::IncludeRe, "include_re"),
            (UserExclusionKind::ExcludeRe, "exclude_re"),
        ];
        assert_eq!(UserExclusionKind::ALL.len(), expected_user_exclusions.len());
        for (variant, expected) in expected_user_exclusions {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(
                serde_json::to_string(&variant).unwrap(),
                format!("\"{expected}\"")
            );
            let parsed: UserExclusionKind =
                serde_json::from_str(&format!("\"{expected}\"")).unwrap();
            assert_eq!(parsed, variant);
        }

        let expected_preview_reasons = [
            (PreviewExclusionReason::ExcludeFile, "exclude_file"),
            (PreviewExclusionReason::IncludeRe, "include_re"),
            (PreviewExclusionReason::ExcludeRe, "exclude_re"),
            (PreviewExclusionReason::Equivalent, "equivalent"),
        ];
        assert_eq!(
            PreviewExclusionReason::ALL.len(),
            expected_preview_reasons.len()
        );
        for (variant, expected) in expected_preview_reasons {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(
                serde_json::to_string(&variant).unwrap(),
                format!("\"{expected}\"")
            );
            let parsed: PreviewExclusionReason =
                serde_json::from_str(&format!("\"{expected}\"")).unwrap();
            assert_eq!(parsed, variant);
        }
    }

    #[test]
    fn cacheable_verdicts_exclude_timeout_and_declined() {
        assert!(Verdict::Caught.is_cacheable());
        assert!(Verdict::Missed.is_cacheable());
        assert!(Verdict::NoCoverage.is_cacheable());
        assert!(!Verdict::Timeout.is_cacheable());
        assert!(!Verdict::Declined.is_cacheable());
        assert!(!Verdict::Unviable.is_cacheable());
        assert!(!Verdict::Equivalent.is_cacheable());
    }

    #[test]
    fn verdict_exit_code_and_exit_code_conversions_cover_all_variants() {
        assert_eq!(Verdict::Caught.exit_code(), ExitCode::Success);
        assert_eq!(Verdict::Unviable.exit_code(), ExitCode::Success);
        assert_eq!(Verdict::Equivalent.exit_code(), ExitCode::Success);
        assert_eq!(Verdict::Declined.exit_code(), ExitCode::Success);
        assert_eq!(Verdict::Missed.exit_code(), ExitCode::MissedMutant);
        assert_eq!(Verdict::NoCoverage.exit_code(), ExitCode::MissedMutant);
        assert_eq!(Verdict::Timeout.exit_code(), ExitCode::Timeout);

        for (code, expected_i32) in [
            (ExitCode::Success, 0),
            (ExitCode::InternalOrUsageError, 1),
            (ExitCode::MissedMutant, 2),
            (ExitCode::Timeout, 3),
            (ExitCode::BaselineFailure, 4),
            (ExitCode::Declined, 5),
        ] {
            assert_eq!(code.as_i32(), expected_i32);
            assert_eq!(u8::from(code), expected_i32 as u8);
            assert_eq!(ExitCode::try_from(expected_i32 as u8), Ok(code));
            let _ = code.to_process_exit_code();
        }
        assert!(ExitCode::try_from(6).is_err());
    }

    #[test]
    fn operator_family_roundtrip_ordering_and_strict_parsing() {
        let expected = [
            (OperatorFamily::Arithmetic, "arithmetic"),
            (OperatorFamily::Comparison, "comparison"),
            (OperatorFamily::Logical, "logical"),
            (OperatorFamily::Bitwise, "bitwise"),
            (OperatorFamily::CompoundAssign, "compound_assign"),
            (OperatorFamily::Unary, "unary"),
            (OperatorFamily::BoolLiteral, "bool_literal"),
            (OperatorFamily::FnValue, "fn_value"),
            (OperatorFamily::MatchArm, "match_arm"),
            (OperatorFamily::MatchArmGuard, "match_arm_guard"),
            (OperatorFamily::ConditionNegation, "condition_negation"),
            (OperatorFamily::MethodSwap, "method_swap"),
            (OperatorFamily::SelectArm, "select_arm"),
        ];
        assert_eq!(OperatorFamily::ALL.len(), expected.len());
        for (idx, (variant, name)) in expected.iter().enumerate() {
            assert_eq!(OperatorFamily::ALL[idx], *variant);
            assert_eq!(variant.as_str(), *name);
            assert_eq!(variant.to_string(), *name);
            assert_eq!(OperatorFamily::from_str(name), Ok(*variant));
            let json = serde_json::to_string(variant).unwrap();
            assert_eq!(json, format!("\"{name}\""));
            let parsed: OperatorFamily = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, *variant);
        }

        // Strict deterministic Ord matches ALL order.
        for pair in OperatorFamily::ALL.windows(2) {
            assert!(pair[0] < pair[1]);
        }

        // Reject empty, whitespace, uppercase, control characters, and unknown names.
        for bad in [
            "",
            " ",
            " arithmetic",
            "arithmetic ",
            "Arithmetic",
            "ARITHMETIC",
            "arithmetic\n",
            "arithmetic\x1b[31m",
            "fn-value",
            "unknown_family",
            "all",
        ] {
            assert!(
                OperatorFamily::from_str(bad).is_err(),
                "expected FromStr rejection for {bad:?}"
            );
            let quoted = serde_json::to_string(bad).unwrap();
            assert!(
                serde_json::from_str::<OperatorFamily>(&quoted).is_err(),
                "expected serde rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn fn_value_excluded_skip_enums_roundtrip_and_fold() {
        assert_eq!(SkipCategory::FnValueExcluded.as_str(), "fn_value_excluded");
        assert_eq!(
            serde_json::to_string(&SkipCategory::FnValueExcluded).unwrap(),
            "\"fn_value_excluded\""
        );
        for (metric, label) in [
            (SkipMetricCategory::FnSignature, "fn_signature"),
            (SkipMetricCategory::FnStubBody, "fn_stub_body"),
            (SkipMetricCategory::FnTrivialBody, "fn_trivial_body"),
            (
                SkipMetricCategory::FnTupleCartesianCap,
                "fn_tuple_cartesian_cap",
            ),
        ] {
            assert_eq!(metric.as_str(), label);
            assert_eq!(metric.to_skip_category(), SkipCategory::FnValueExcluded);
            let encoded = serde_json::to_string(&metric).unwrap();
            assert_eq!(encoded, format!("\"{label}\""));
            assert_eq!(
                serde_json::from_str::<SkipMetricCategory>(&encoded).unwrap(),
                metric
            );
        }
    }
}
