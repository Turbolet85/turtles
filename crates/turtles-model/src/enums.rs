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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SkipCategory {
    UnsafeBlock,
    ConstOrStatic,
    PatternOrGuard,
    MacroInvocation,
    TestCode,
    ProcMacroOrBuildScript,
    AstBoundExceeded,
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
    UnviableBuild = 5,
}

impl ExitCode {
    pub const ALL: [Self; 6] = [
        Self::Success,
        Self::InternalOrUsageError,
        Self::MissedMutant,
        Self::Timeout,
        Self::BaselineFailure,
        Self::UnviableBuild,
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
            Self::UnviableBuild => 3,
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
            5 => Ok(Self::UnviableBuild),
            _ => Err("exit code must be in 0..=5"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ExecutionMode, ExitCode, SkipCategory, Verdict};

    #[test]
    fn exit_code_precedence_is_strictly_1_4_5_2_3_0() {
        let ordered = [
            ExitCode::InternalOrUsageError,
            ExitCode::BaselineFailure,
            ExitCode::UnviableBuild,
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
            serde_json::to_string(&SkipCategory::UnsafeBlock).unwrap(),
            "\"unsafe_block\""
        );
        assert_eq!(
            serde_json::to_string(&ExecutionMode::SingleBuildSchemata).unwrap(),
            "\"single_build_schemata\""
        );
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
}
