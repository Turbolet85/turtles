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
}

impl SkipCategory {
    pub const ALL: [Self; 9] = [
        Self::ConstContext,
        Self::ArrayLength,
        Self::Pattern,
        Self::MatchGuard,
        Self::UnsafeBlock,
        Self::MacroInvocation,
        Self::NonSwitchableOperator,
        Self::DisjointBitflag,
        Self::InactiveCfg,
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
}

impl SkipMetricCategory {
    pub const ALL: [Self; 11] = [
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
    ExcludeRe,
}

impl UserExclusionKind {
    pub const ALL: [Self; 2] = [Self::ExcludeFile, Self::ExcludeRe];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExcludeFile => "exclude_file",
            Self::ExcludeRe => "exclude_re",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PreviewExclusionReason {
    ExcludeFile,
    ExcludeRe,
    Equivalent,
}

impl PreviewExclusionReason {
    pub const ALL: [Self; 3] = [Self::ExcludeFile, Self::ExcludeRe, Self::Equivalent];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExcludeFile => "exclude_file",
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
    use super::{
        ExecutionMode, ExitCode, PreviewExclusionReason, ScoreSeriesBreakReason, SkipCategory,
        SkipMetricCategory, UserExclusionKind, Verdict,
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
        assert_eq!(
            serde_json::to_string(&ExecutionMode::SingleBuildSchemata).unwrap(),
            "\"single_build_schemata\""
        );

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
}
