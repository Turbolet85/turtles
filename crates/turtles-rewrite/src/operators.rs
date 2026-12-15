//! Extensible switch-native mutation operator registry aligned with `cargo-mutants` v27.1.0.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use turtles_model::{Fingerprint, FramedHasher, OperatorFamily};

/// Canonical core `FnValue` replacement labels emitted in `OperatorRegistry::ordered_operator_pairs`
/// whenever `OperatorFamily::FnValue` is enabled.
pub const CORE_FN_VALUE_REPLACEMENT_LABELS: [&str; 13] = [
    "()",
    "true",
    "false",
    "0",
    "1",
    "-1",
    "0.0",
    "1.0",
    "-1.0",
    "::std::string::String::new()",
    "::std::string::String::from(\"xyzzy\")",
    "\"\"",
    "\"xyzzy\"",
];

/// Canonical recursive `FnValue` replacement templates emitted in
/// `OperatorRegistry::ordered_operator_pairs` whenever `OperatorFamily::FnValue` is enabled.
pub const RECURSIVE_FN_VALUE_REPLACEMENT_LABELS: [&str; 23] = [
    "::core::option::Option::None",
    "::core::option::Option::Some(_)",
    "::core::result::Result::Ok(_)",
    "::std::vec::Vec::new()",
    "::std::vec![_]",
    "::std::collections::HashMap::new()",
    "::std::collections::BTreeMap::new()",
    "::std::collections::HashSet::new()",
    "::std::collections::BTreeSet::new()",
    "::std::path::PathBuf::new()",
    "::std::path::PathBuf::from(\"xyzzy\")",
    "::std::ffi::OsString::new()",
    "::std::ffi::OsString::from(\"xyzzy\")",
    "::std::borrow::Cow::Borrowed(\"\")",
    "::std::borrow::Cow::Borrowed(\"xyzzy\")",
    "::std::borrow::Cow::Borrowed(&[])",
    "::std::borrow::Cow::Owned(::std::vec![_])",
    "::std::borrow::Cow::Borrowed(::std::path::Path::new(\"\"))",
    "::std::borrow::Cow::Borrowed(::std::path::Path::new(\"xyzzy\"))",
    "::std::borrow::Cow::Borrowed(::std::ffi::OsStr::new(\"\"))",
    "::std::borrow::Cow::Borrowed(::std::ffi::OsStr::new(\"xyzzy\"))",
    "(_, ...)",
    "::core::default::Default::default()",
];

/// Canonical `MatchArm` replacement labels emitted in `OperatorRegistry::ordered_operator_pairs`
/// whenever `OperatorFamily::MatchArm` is enabled.
pub const MATCH_ARM_REPLACEMENT_LABELS: [&str; 1] = ["delete_arm"];

/// Canonical `MatchArmGuard` replacement labels emitted in `OperatorRegistry::ordered_operator_pairs`
/// whenever `OperatorFamily::MatchArmGuard` is enabled.
pub const MATCH_ARM_GUARD_REPLACEMENT_LABELS: [&str; 2] = ["true", "false"];

/// Canonical `ConditionNegation` replacement labels emitted in `OperatorRegistry::ordered_operator_pairs`
/// whenever `OperatorFamily::ConditionNegation` is enabled.
pub const CONDITION_NEGATION_REPLACEMENT_LABELS: [&str; 1] = ["!cond"];

/// Canonical `SelectArm` replacement labels emitted in `OperatorRegistry::ordered_operator_pairs`
/// whenever `OperatorFamily::SelectArm` is enabled.
pub const SELECT_ARM_REPLACEMENT_LABELS: [&str; 1] = ["select_arm"];

/// Evaluation strategy controlling how a mutated expression renders its switch template
/// while preserving operand evaluation order, borrow soundness, and short-circuiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperandEvalStrategy {
    /// Evaluate `LHS` then `RHS` by value into temporary bindings and switch in a `match`.
    ValueBinary,
    /// Evaluate `(LHS) <op> (RHS)` once into a `bool` and negate when the equality mutant is active.
    EqualityFlip,
    /// Evaluate `&(LHS)` then `&(RHS)` by shared borrow (non-moving) and switch in a `match`.
    BorrowCompare,
    /// Evaluate `RHS` before `&mut (LHS)` (matching Rust compound-assignment evaluation order).
    CompoundAssign,
    /// Linear-size short-circuiting switch for `&&` -> `||`.
    ShortCircuitAnd,
    /// Linear-size short-circuiting switch for `||` -> `&&`.
    ShortCircuitOr,
    /// Evaluate the unary operand once and switch between deleting or retaining the unary op.
    UnaryDelete,
    /// Switch a boolean literal (`true`/`false`) to its flipped counterpart.
    BoolLiteralFlip,
    /// Single-line early-return prologue injected at function body entry.
    FnValuePrologue,
    /// Guard-based match arm bypass (`record_and_is_not_active(id)`).
    MatchArmDelete,
    /// Boolean match arm guard replacement (`true` / `false`) preserving inner guard expressions.
    MatchArmGuard,
    /// Evaluate `if`/`while` condition once into `bool` and negate when the mutant is active.
    ConditionNegation,
    /// Evaluate receiver once by shared borrow (`&(RECV)`) for symmetric method swaps.
    MethodSwapBorrow,
    /// Evaluate receiver (and optional argument) once by value for symmetric method swaps.
    MethodSwapValue,
    /// Bounded selective descent into `tokio::select!`/`futures::select!` arm bodies after `=>`.
    SelectArmDescent,
}

/// Switch-native mutation operator kinds covering all 28 `syn::BinOp` binary/compound
/// operators plus unary `!`/`-` deletion and boolean literal flips.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorKind {
    // Arithmetic binary (5)
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    // Equality comparison — strictly PartialEq-only (2)
    Eq,
    Ne,
    // Ordering comparison — PartialOrd (4)
    Lt,
    Le,
    Gt,
    Ge,
    // Short-circuit logical (2)
    And,
    Or,
    // Bitwise & shift binary (5)
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    // Compound assignment (10)
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
    RemAssign,
    BitAndAssign,
    BitOrAssign,
    BitXorAssign,
    ShlAssign,
    ShrAssign,
    // Unary deletion (2)
    UnaryNot,
    UnaryNeg,
    // Boolean literal flips (2)
    BoolTrue,
    BoolFalse,
    // Function body value replacement (dynamic per return type)
    FnValue,
    // Match arm deletion (guard-based bypass on catch-all matches)
    MatchArm,
    // Boolean match arm guard replacement
    MatchArmGuard,
    // Bare `if` / `else if` / `while` condition negation
    ConditionNegation,
    // Bounded selective descent into `tokio::select!` / `futures::select!` arm bodies
    SelectArm,
    // Symmetric same-signature stdlib method swaps (12)
    SaturatingAdd,
    SaturatingSub,
    CheckedAdd,
    CheckedSub,
    WrappingAdd,
    WrappingSub,
    IsSome,
    IsNone,
    IsOk,
    IsErr,
    MethodMin,
    MethodMax,
}

impl OperatorKind {
    /// Complete ordered list of every switch-native operator kind.
    pub const ALL: [Self; 32] = [
        Self::Add,
        Self::Sub,
        Self::Mul,
        Self::Div,
        Self::Rem,
        Self::Eq,
        Self::Ne,
        Self::Lt,
        Self::Le,
        Self::Gt,
        Self::Ge,
        Self::And,
        Self::Or,
        Self::BitAnd,
        Self::BitOr,
        Self::BitXor,
        Self::Shl,
        Self::Shr,
        Self::AddAssign,
        Self::SubAssign,
        Self::MulAssign,
        Self::DivAssign,
        Self::RemAssign,
        Self::BitAndAssign,
        Self::BitOrAssign,
        Self::BitXorAssign,
        Self::ShlAssign,
        Self::ShrAssign,
        Self::UnaryNot,
        Self::UnaryNeg,
        Self::BoolTrue,
        Self::BoolFalse,
    ];

    /// Maps a `syn::BinOp` onto its corresponding switch-native `OperatorKind`.
    pub fn from_syn_bin_op(op: &syn::BinOp) -> Option<Self> {
        match op {
            syn::BinOp::Add(_) => Some(Self::Add),
            syn::BinOp::Sub(_) => Some(Self::Sub),
            syn::BinOp::Mul(_) => Some(Self::Mul),
            syn::BinOp::Div(_) => Some(Self::Div),
            syn::BinOp::Rem(_) => Some(Self::Rem),
            syn::BinOp::And(_) => Some(Self::And),
            syn::BinOp::Or(_) => Some(Self::Or),
            syn::BinOp::BitXor(_) => Some(Self::BitXor),
            syn::BinOp::BitAnd(_) => Some(Self::BitAnd),
            syn::BinOp::BitOr(_) => Some(Self::BitOr),
            syn::BinOp::Shl(_) => Some(Self::Shl),
            syn::BinOp::Shr(_) => Some(Self::Shr),
            syn::BinOp::Eq(_) => Some(Self::Eq),
            syn::BinOp::Lt(_) => Some(Self::Lt),
            syn::BinOp::Le(_) => Some(Self::Le),
            syn::BinOp::Ne(_) => Some(Self::Ne),
            syn::BinOp::Ge(_) => Some(Self::Ge),
            syn::BinOp::Gt(_) => Some(Self::Gt),
            syn::BinOp::AddAssign(_) => Some(Self::AddAssign),
            syn::BinOp::SubAssign(_) => Some(Self::SubAssign),
            syn::BinOp::MulAssign(_) => Some(Self::MulAssign),
            syn::BinOp::DivAssign(_) => Some(Self::DivAssign),
            syn::BinOp::RemAssign(_) => Some(Self::RemAssign),
            syn::BinOp::BitXorAssign(_) => Some(Self::BitXorAssign),
            syn::BinOp::BitAndAssign(_) => Some(Self::BitAndAssign),
            syn::BinOp::BitOrAssign(_) => Some(Self::BitOrAssign),
            syn::BinOp::ShlAssign(_) => Some(Self::ShlAssign),
            syn::BinOp::ShrAssign(_) => Some(Self::ShrAssign),
            _ => None,
        }
    }

    /// Maps a `syn::UnOp` onto its switch-native `OperatorKind` (excluding dereference `*`).
    pub fn from_syn_un_op(op: &syn::UnOp) -> Option<Self> {
        match op {
            syn::UnOp::Not(_) => Some(Self::UnaryNot),
            syn::UnOp::Neg(_) => Some(Self::UnaryNeg),
            syn::UnOp::Deref(_) | _ => None,
        }
    }

    /// Maps a boolean literal value onto `BoolTrue` or `BoolFalse`.
    pub const fn from_bool_lit(value: bool) -> Self {
        if value {
            Self::BoolTrue
        } else {
            Self::BoolFalse
        }
    }

    /// Maps an exact stdlib method name and argument arity onto a symmetric `MethodSwap` operator.
    pub fn from_method_call(method_name: &str, arity: usize) -> Option<Self> {
        match (method_name, arity) {
            ("saturating_add", 1) => Some(Self::SaturatingAdd),
            ("saturating_sub", 1) => Some(Self::SaturatingSub),
            ("checked_add", 1) => Some(Self::CheckedAdd),
            ("checked_sub", 1) => Some(Self::CheckedSub),
            ("wrapping_add", 1) => Some(Self::WrappingAdd),
            ("wrapping_sub", 1) => Some(Self::WrappingSub),
            ("is_some", 0) => Some(Self::IsSome),
            ("is_none", 0) => Some(Self::IsNone),
            ("is_ok", 0) => Some(Self::IsOk),
            ("is_err", 0) => Some(Self::IsErr),
            ("min", 0 | 1) => Some(Self::MethodMin),
            ("max", 0 | 1) => Some(Self::MethodMax),
            _ => None,
        }
    }

    /// Returns the closed operator family owning this switch-native expression operator.
    pub const fn family(self) -> OperatorFamily {
        match self {
            Self::Add | Self::Sub | Self::Mul | Self::Div | Self::Rem => OperatorFamily::Arithmetic,
            Self::Eq | Self::Ne | Self::Lt | Self::Le | Self::Gt | Self::Ge => {
                OperatorFamily::Comparison
            }
            Self::And | Self::Or => OperatorFamily::Logical,
            Self::BitAnd | Self::BitOr | Self::BitXor | Self::Shl | Self::Shr => {
                OperatorFamily::Bitwise
            }
            Self::AddAssign
            | Self::SubAssign
            | Self::MulAssign
            | Self::DivAssign
            | Self::RemAssign
            | Self::BitAndAssign
            | Self::BitOrAssign
            | Self::BitXorAssign
            | Self::ShlAssign
            | Self::ShrAssign => OperatorFamily::CompoundAssign,
            Self::UnaryNot | Self::UnaryNeg => OperatorFamily::Unary,
            Self::BoolTrue | Self::BoolFalse => OperatorFamily::BoolLiteral,
            Self::FnValue => OperatorFamily::FnValue,
            Self::MatchArm => OperatorFamily::MatchArm,
            Self::MatchArmGuard => OperatorFamily::MatchArmGuard,
            Self::ConditionNegation => OperatorFamily::ConditionNegation,
            Self::SelectArm => OperatorFamily::SelectArm,
            Self::SaturatingAdd
            | Self::SaturatingSub
            | Self::CheckedAdd
            | Self::CheckedSub
            | Self::WrappingAdd
            | Self::WrappingSub
            | Self::IsSome
            | Self::IsNone
            | Self::IsOk
            | Self::IsErr
            | Self::MethodMin
            | Self::MethodMax => OperatorFamily::MethodSwap,
        }
    }

    /// Returns the canonical Rust source token representing this operator.
    pub const fn source_token(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Rem => "%",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::And => "&&",
            Self::Or => "||",
            Self::BitAnd => "&",
            Self::BitOr => "|",
            Self::BitXor => "^",
            Self::Shl => "<<",
            Self::Shr => ">>",
            Self::AddAssign => "+=",
            Self::SubAssign => "-=",
            Self::MulAssign => "*=",
            Self::DivAssign => "/=",
            Self::RemAssign => "%=",
            Self::BitAndAssign => "&=",
            Self::BitOrAssign => "|=",
            Self::BitXorAssign => "^=",
            Self::ShlAssign => "<<=",
            Self::ShrAssign => ">>=",
            Self::UnaryNot => "!",
            Self::UnaryNeg => "-",
            Self::BoolTrue => "true",
            Self::BoolFalse => "false",
            Self::FnValue => "fn",
            Self::MatchArm => "=>",
            Self::MatchArmGuard => "if",
            Self::ConditionNegation => "cond",
            Self::SelectArm => "select!",
            Self::SaturatingAdd => "saturating_add",
            Self::SaturatingSub => "saturating_sub",
            Self::CheckedAdd => "checked_add",
            Self::CheckedSub => "checked_sub",
            Self::WrappingAdd => "wrapping_add",
            Self::WrappingSub => "wrapping_sub",
            Self::IsSome => "is_some",
            Self::IsNone => "is_none",
            Self::IsOk => "is_ok",
            Self::IsErr => "is_err",
            Self::MethodMin => "min",
            Self::MethodMax => "max",
        }
    }

    /// Returns the operand evaluation strategy required for sound switch generation.
    pub const fn eval_strategy(self) -> OperandEvalStrategy {
        match self {
            Self::Add
            | Self::Sub
            | Self::Mul
            | Self::Div
            | Self::Rem
            | Self::BitAnd
            | Self::BitOr
            | Self::BitXor
            | Self::Shl
            | Self::Shr => OperandEvalStrategy::ValueBinary,
            Self::Eq | Self::Ne => OperandEvalStrategy::EqualityFlip,
            Self::Lt | Self::Le | Self::Gt | Self::Ge => OperandEvalStrategy::BorrowCompare,
            Self::AddAssign
            | Self::SubAssign
            | Self::MulAssign
            | Self::DivAssign
            | Self::RemAssign
            | Self::BitAndAssign
            | Self::BitOrAssign
            | Self::BitXorAssign
            | Self::ShlAssign
            | Self::ShrAssign => OperandEvalStrategy::CompoundAssign,
            Self::And => OperandEvalStrategy::ShortCircuitAnd,
            Self::Or => OperandEvalStrategy::ShortCircuitOr,
            Self::UnaryNot | Self::UnaryNeg => OperandEvalStrategy::UnaryDelete,
            Self::BoolTrue | Self::BoolFalse => OperandEvalStrategy::BoolLiteralFlip,
            Self::FnValue => OperandEvalStrategy::FnValuePrologue,
            Self::MatchArm => OperandEvalStrategy::MatchArmDelete,
            Self::MatchArmGuard => OperandEvalStrategy::MatchArmGuard,
            Self::ConditionNegation => OperandEvalStrategy::ConditionNegation,
            Self::SelectArm => OperandEvalStrategy::SelectArmDescent,
            Self::SaturatingAdd
            | Self::SaturatingSub
            | Self::CheckedAdd
            | Self::CheckedSub
            | Self::WrappingAdd
            | Self::WrappingSub
            | Self::IsSome
            | Self::IsNone
            | Self::IsOk
            | Self::IsErr => OperandEvalStrategy::MethodSwapBorrow,
            Self::MethodMin | Self::MethodMax => OperandEvalStrategy::MethodSwapValue,
        }
    }
}

/// A single mutation replacement arm registered for an `OperatorKind`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OperatorReplacement {
    /// Stable canonical label used in fingerprints, reports, and diagnostics.
    pub label: Cow<'static, str>,
    /// Rust operator, literal, or expression emitted inside the switch arm (`None` for unary deletion).
    pub emitted_op: Option<Cow<'static, str>>,
}

impl OperatorReplacement {
    pub const fn op(token: &'static str) -> Self {
        Self {
            label: Cow::Borrowed(token),
            emitted_op: Some(Cow::Borrowed(token)),
        }
    }

    pub const fn delete(label: &'static str) -> Self {
        Self {
            label: Cow::Borrowed(label),
            emitted_op: None,
        }
    }

    pub fn dynamic(
        label: impl Into<Cow<'static, str>>,
        emitted_expr: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            label: label.into(),
            emitted_op: Some(emitted_expr.into()),
        }
    }
}

/// Configurable registry mapping each `OperatorKind` to its ordered list of replacements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorRegistry {
    table: BTreeMap<OperatorKind, Vec<OperatorReplacement>>,
    enabled_families: BTreeSet<OperatorFamily>,
}

impl OperatorRegistry {
    /// Builds an empty registry with no active mutation replacements.
    pub fn empty() -> Self {
        Self {
            table: BTreeMap::new(),
            enabled_families: BTreeSet::new(),
        }
    }

    /// Returns the pinned v1 operator registry aligned with `cargo-mutants` v27.1.0,
    /// strictly separating `PartialEq` equality (`==`/`!=`) from `PartialOrd` ordering.
    pub fn default_v1() -> Self {
        let mut table: BTreeMap<OperatorKind, Vec<OperatorReplacement>> = BTreeMap::new();

        // Arithmetic binary
        table.insert(
            OperatorKind::Add,
            vec![OperatorReplacement::op("-"), OperatorReplacement::op("*")],
        );
        table.insert(
            OperatorKind::Sub,
            vec![OperatorReplacement::op("+"), OperatorReplacement::op("/")],
        );
        table.insert(
            OperatorKind::Mul,
            vec![OperatorReplacement::op("+"), OperatorReplacement::op("/")],
        );
        table.insert(
            OperatorKind::Div,
            vec![OperatorReplacement::op("*"), OperatorReplacement::op("%")],
        );
        table.insert(
            OperatorKind::Rem,
            vec![OperatorReplacement::op("/"), OperatorReplacement::op("+")],
        );

        // Equality comparison — strictly PartialEq-only (never requires PartialOrd)
        table.insert(OperatorKind::Eq, vec![OperatorReplacement::op("!=")]);
        table.insert(OperatorKind::Ne, vec![OperatorReplacement::op("==")]);

        // Ordering comparison — PartialOrd (implies PartialEq)
        table.insert(
            OperatorKind::Lt,
            vec![
                OperatorReplacement::op("=="),
                OperatorReplacement::op(">"),
                OperatorReplacement::op("<="),
            ],
        );
        table.insert(
            OperatorKind::Le,
            vec![OperatorReplacement::op("<"), OperatorReplacement::op(">")],
        );
        table.insert(
            OperatorKind::Gt,
            vec![
                OperatorReplacement::op("=="),
                OperatorReplacement::op("<"),
                OperatorReplacement::op(">="),
            ],
        );
        table.insert(
            OperatorKind::Ge,
            vec![OperatorReplacement::op(">"), OperatorReplacement::op("<")],
        );

        // Short-circuit logical
        table.insert(OperatorKind::And, vec![OperatorReplacement::op("||")]);
        table.insert(OperatorKind::Or, vec![OperatorReplacement::op("&&")]);

        // Bitwise & shift binary
        table.insert(
            OperatorKind::BitAnd,
            vec![OperatorReplacement::op("|"), OperatorReplacement::op("^")],
        );
        table.insert(
            OperatorKind::BitOr,
            vec![OperatorReplacement::op("&"), OperatorReplacement::op("^")],
        );
        table.insert(
            OperatorKind::BitXor,
            vec![OperatorReplacement::op("|"), OperatorReplacement::op("&")],
        );
        table.insert(OperatorKind::Shl, vec![OperatorReplacement::op(">>")]);
        table.insert(OperatorKind::Shr, vec![OperatorReplacement::op("<<")]);

        // Compound assignment
        table.insert(
            OperatorKind::AddAssign,
            vec![OperatorReplacement::op("-="), OperatorReplacement::op("*=")],
        );
        table.insert(
            OperatorKind::SubAssign,
            vec![OperatorReplacement::op("+="), OperatorReplacement::op("/=")],
        );
        table.insert(
            OperatorKind::MulAssign,
            vec![OperatorReplacement::op("+="), OperatorReplacement::op("/=")],
        );
        table.insert(
            OperatorKind::DivAssign,
            vec![OperatorReplacement::op("*="), OperatorReplacement::op("%=")],
        );
        table.insert(
            OperatorKind::RemAssign,
            vec![OperatorReplacement::op("/="), OperatorReplacement::op("+=")],
        );
        table.insert(
            OperatorKind::BitAndAssign,
            vec![OperatorReplacement::op("|="), OperatorReplacement::op("^=")],
        );
        table.insert(
            OperatorKind::BitOrAssign,
            vec![OperatorReplacement::op("&="), OperatorReplacement::op("^=")],
        );
        table.insert(
            OperatorKind::BitXorAssign,
            vec![OperatorReplacement::op("|="), OperatorReplacement::op("&=")],
        );
        table.insert(
            OperatorKind::ShlAssign,
            vec![OperatorReplacement::op(">>=")],
        );
        table.insert(
            OperatorKind::ShrAssign,
            vec![OperatorReplacement::op("<<=")],
        );

        // Unary deletion
        table.insert(
            OperatorKind::UnaryNot,
            vec![OperatorReplacement::delete("delete_not")],
        );
        table.insert(
            OperatorKind::UnaryNeg,
            vec![OperatorReplacement::delete("delete_neg")],
        );

        // Boolean literals
        table.insert(
            OperatorKind::BoolTrue,
            vec![OperatorReplacement::op("false")],
        );
        table.insert(
            OperatorKind::BoolFalse,
            vec![OperatorReplacement::op("true")],
        );

        // Bare `if` / `else if` / `while` condition negation
        table.insert(
            OperatorKind::ConditionNegation,
            vec![OperatorReplacement::op(
                CONDITION_NEGATION_REPLACEMENT_LABELS[0],
            )],
        );

        // Symmetric same-signature stdlib method swaps
        table.insert(
            OperatorKind::SaturatingAdd,
            vec![OperatorReplacement::op("saturating_sub")],
        );
        table.insert(
            OperatorKind::SaturatingSub,
            vec![OperatorReplacement::op("saturating_add")],
        );
        table.insert(
            OperatorKind::CheckedAdd,
            vec![OperatorReplacement::op("checked_sub")],
        );
        table.insert(
            OperatorKind::CheckedSub,
            vec![OperatorReplacement::op("checked_add")],
        );
        table.insert(
            OperatorKind::WrappingAdd,
            vec![OperatorReplacement::op("wrapping_sub")],
        );
        table.insert(
            OperatorKind::WrappingSub,
            vec![OperatorReplacement::op("wrapping_add")],
        );
        table.insert(
            OperatorKind::IsSome,
            vec![OperatorReplacement::op("is_none")],
        );
        table.insert(
            OperatorKind::IsNone,
            vec![OperatorReplacement::op("is_some")],
        );
        table.insert(OperatorKind::IsOk, vec![OperatorReplacement::op("is_err")]);
        table.insert(OperatorKind::IsErr, vec![OperatorReplacement::op("is_ok")]);
        table.insert(
            OperatorKind::MethodMin,
            vec![OperatorReplacement::op("max")],
        );
        table.insert(
            OperatorKind::MethodMax,
            vec![OperatorReplacement::op("min")],
        );

        Self {
            table,
            enabled_families: OperatorFamily::ALL.into_iter().collect(),
        }
    }

    /// Filters the active operator families honored by this registry.
    pub fn with_enabled_families(mut self, enabled: BTreeSet<OperatorFamily>) -> Self {
        self.enabled_families = enabled;
        self
    }

    /// Returns whether `family` is enabled in this registry.
    pub fn is_family_enabled(&self, family: OperatorFamily) -> bool {
        self.enabled_families.contains(&family)
    }

    /// Returns the set of enabled operator families.
    pub fn enabled_families(&self) -> &BTreeSet<OperatorFamily> {
        &self.enabled_families
    }

    /// Overrides the replacement list for a single `OperatorKind`.
    pub fn with_replacements(
        mut self,
        kind: OperatorKind,
        replacements: Vec<OperatorReplacement>,
    ) -> Self {
        if replacements.is_empty() {
            self.table.remove(&kind);
        } else {
            self.enabled_families.insert(kind.family());
            self.table.insert(kind, replacements);
        }
        self
    }

    /// Returns the ordered replacements registered for `kind` (empty slice if disabled).
    pub fn replacements(&self, kind: OperatorKind) -> &[OperatorReplacement] {
        if !self.is_family_enabled(kind.family()) {
            return &[];
        }
        self.table.get(&kind).map_or(&[], Vec::as_slice)
    }

    /// Returns sorted, deduplicated `(source_token, replacement_label)` pairs across all
    /// registered operators whose family is enabled.
    pub fn ordered_operator_pairs(&self) -> Vec<(&str, &str)> {
        let mut pairs: BTreeSet<(&str, &str)> = BTreeSet::new();
        for (&kind, replacements) in &self.table {
            if !self.is_family_enabled(kind.family()) {
                continue;
            }
            let token = kind.source_token();
            for replacement in replacements {
                pairs.insert((token, replacement.label.as_ref()));
            }
        }
        if self.is_family_enabled(OperatorFamily::FnValue) {
            let token = OperatorKind::FnValue.source_token();
            for &label in &CORE_FN_VALUE_REPLACEMENT_LABELS {
                pairs.insert((token, label));
            }
            for &label in &RECURSIVE_FN_VALUE_REPLACEMENT_LABELS {
                pairs.insert((token, label));
            }
        }
        if self.is_family_enabled(OperatorFamily::MatchArm) {
            let token = OperatorKind::MatchArm.source_token();
            for &label in &MATCH_ARM_REPLACEMENT_LABELS {
                pairs.insert((token, label));
            }
        }
        if self.is_family_enabled(OperatorFamily::MatchArmGuard) {
            let token = OperatorKind::MatchArmGuard.source_token();
            for &label in &MATCH_ARM_GUARD_REPLACEMENT_LABELS {
                pairs.insert((token, label));
            }
        }
        if self.is_family_enabled(OperatorFamily::SelectArm) {
            let token = OperatorKind::SelectArm.source_token();
            for &label in &SELECT_ARM_REPLACEMENT_LABELS {
                pairs.insert((token, label));
            }
        }
        pairs.into_iter().collect()
    }

    /// Computes a deterministic framed-BLAKE3 digest of all registered operator pairs.
    pub fn operator_set_digest(&self) -> Fingerprint {
        operator_pairs_digest(self.ordered_operator_pairs())
    }
}

/// Computes the canonical framed-BLAKE3 digest over `(source_token, replacement_label)` pairs.
pub fn operator_pairs_digest<'a, I>(pairs: I) -> Fingerprint
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let canonical: BTreeSet<(&'a str, &'a str)> = pairs.into_iter().collect();
    let mut hasher = FramedHasher::new("turtles.operator_registry.v1");
    let count = u64::try_from(canonical.len()).unwrap_or(u64::MAX);
    hasher.update_u64(count);
    for (token, label) in canonical {
        hasher.update_str(token).update_str(label);
    }
    hasher.finalize_fingerprint()
}

impl Default for OperatorRegistry {
    fn default() -> Self {
        Self::default_v1()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use rstest::rstest;

    use super::{
        OperandEvalStrategy, OperatorKind, OperatorRegistry, OperatorReplacement,
        operator_pairs_digest,
    };

    #[rstest]
    #[case::add(OperatorKind::Add, "+", OperandEvalStrategy::ValueBinary, &["-", "*"])]
    #[case::sub(OperatorKind::Sub, "-", OperandEvalStrategy::ValueBinary, &["+", "/"])]
    #[case::mul(OperatorKind::Mul, "*", OperandEvalStrategy::ValueBinary, &["+", "/"])]
    #[case::div(OperatorKind::Div, "/", OperandEvalStrategy::ValueBinary, &["*", "%"])]
    #[case::rem(OperatorKind::Rem, "%", OperandEvalStrategy::ValueBinary, &["/", "+"])]
    #[case::eq(OperatorKind::Eq, "==", OperandEvalStrategy::EqualityFlip, &["!="])]
    #[case::ne(OperatorKind::Ne, "!=", OperandEvalStrategy::EqualityFlip, &["=="])]
    #[case::lt(OperatorKind::Lt, "<", OperandEvalStrategy::BorrowCompare, &["==", ">", "<="])]
    #[case::le(OperatorKind::Le, "<=", OperandEvalStrategy::BorrowCompare, &["<", ">"])]
    #[case::gt(OperatorKind::Gt, ">", OperandEvalStrategy::BorrowCompare, &["==", "<", ">="])]
    #[case::ge(OperatorKind::Ge, ">=", OperandEvalStrategy::BorrowCompare, &[">", "<"])]
    #[case::and(OperatorKind::And, "&&", OperandEvalStrategy::ShortCircuitAnd, &["||"])]
    #[case::or(OperatorKind::Or, "||", OperandEvalStrategy::ShortCircuitOr, &["&&"])]
    #[case::bit_and(OperatorKind::BitAnd, "&", OperandEvalStrategy::ValueBinary, &["|", "^"])]
    #[case::bit_or(OperatorKind::BitOr, "|", OperandEvalStrategy::ValueBinary, &["&", "^"])]
    #[case::bit_xor(OperatorKind::BitXor, "^", OperandEvalStrategy::ValueBinary, &["|", "&"])]
    #[case::shl(OperatorKind::Shl, "<<", OperandEvalStrategy::ValueBinary, &[">>"])]
    #[case::shr(OperatorKind::Shr, ">>", OperandEvalStrategy::ValueBinary, &["<<"])]
    #[case::add_assign(OperatorKind::AddAssign, "+=", OperandEvalStrategy::CompoundAssign, &["-=", "*="])]
    #[case::sub_assign(OperatorKind::SubAssign, "-=", OperandEvalStrategy::CompoundAssign, &["+=", "/="])]
    #[case::mul_assign(OperatorKind::MulAssign, "*=", OperandEvalStrategy::CompoundAssign, &["+=", "/="])]
    #[case::div_assign(OperatorKind::DivAssign, "/=", OperandEvalStrategy::CompoundAssign, &["*=", "%="])]
    #[case::rem_assign(OperatorKind::RemAssign, "%=", OperandEvalStrategy::CompoundAssign, &["/=", "+="])]
    #[case::bit_and_assign(OperatorKind::BitAndAssign, "&=", OperandEvalStrategy::CompoundAssign, &["|=", "^="])]
    #[case::bit_or_assign(OperatorKind::BitOrAssign, "|=", OperandEvalStrategy::CompoundAssign, &["&=", "^="])]
    #[case::bit_xor_assign(OperatorKind::BitXorAssign, "^=", OperandEvalStrategy::CompoundAssign, &["|=", "&="])]
    #[case::shl_assign(OperatorKind::ShlAssign, "<<=", OperandEvalStrategy::CompoundAssign, &[">>="])]
    #[case::shr_assign(OperatorKind::ShrAssign, ">>=", OperandEvalStrategy::CompoundAssign, &["<<="])]
    #[case::unary_not(OperatorKind::UnaryNot, "!", OperandEvalStrategy::UnaryDelete, &["delete_not"])]
    #[case::unary_neg(OperatorKind::UnaryNeg, "-", OperandEvalStrategy::UnaryDelete, &["delete_neg"])]
    #[case::bool_true(OperatorKind::BoolTrue, "true", OperandEvalStrategy::BoolLiteralFlip, &["false"])]
    #[case::bool_false(OperatorKind::BoolFalse, "false", OperandEvalStrategy::BoolLiteralFlip, &["true"])]
    #[case::condition_negation(OperatorKind::ConditionNegation, "cond", OperandEvalStrategy::ConditionNegation, &["!cond"])]
    #[case::saturating_add(OperatorKind::SaturatingAdd, "saturating_add", OperandEvalStrategy::MethodSwapBorrow, &["saturating_sub"])]
    #[case::saturating_sub(OperatorKind::SaturatingSub, "saturating_sub", OperandEvalStrategy::MethodSwapBorrow, &["saturating_add"])]
    #[case::checked_add(OperatorKind::CheckedAdd, "checked_add", OperandEvalStrategy::MethodSwapBorrow, &["checked_sub"])]
    #[case::checked_sub(OperatorKind::CheckedSub, "checked_sub", OperandEvalStrategy::MethodSwapBorrow, &["checked_add"])]
    #[case::wrapping_add(OperatorKind::WrappingAdd, "wrapping_add", OperandEvalStrategy::MethodSwapBorrow, &["wrapping_sub"])]
    #[case::wrapping_sub(OperatorKind::WrappingSub, "wrapping_sub", OperandEvalStrategy::MethodSwapBorrow, &["wrapping_add"])]
    #[case::is_some(OperatorKind::IsSome, "is_some", OperandEvalStrategy::MethodSwapBorrow, &["is_none"])]
    #[case::is_none(OperatorKind::IsNone, "is_none", OperandEvalStrategy::MethodSwapBorrow, &["is_some"])]
    #[case::is_ok(OperatorKind::IsOk, "is_ok", OperandEvalStrategy::MethodSwapBorrow, &["is_err"])]
    #[case::is_err(OperatorKind::IsErr, "is_err", OperandEvalStrategy::MethodSwapBorrow, &["is_ok"])]
    #[case::method_min(OperatorKind::MethodMin, "min", OperandEvalStrategy::MethodSwapValue, &["max"])]
    #[case::method_max(OperatorKind::MethodMax, "max", OperandEvalStrategy::MethodSwapValue, &["min"])]
    fn default_v1_oracle_matches_exact_replacements_and_strategy(
        #[case] kind: OperatorKind,
        #[case] token: &str,
        #[case] expected_strategy: OperandEvalStrategy,
        #[case] expected_labels: &[&str],
    ) {
        let registry = OperatorRegistry::default_v1();
        assert_eq!(kind.source_token(), token);
        assert_eq!(kind.eval_strategy(), expected_strategy);

        let replacements = registry.replacements(kind);
        let labels: Vec<&str> = replacements.iter().map(|r| r.label.as_ref()).collect();
        assert_eq!(labels, expected_labels);

        for rep in replacements {
            match expected_strategy {
                OperandEvalStrategy::UnaryDelete => assert_eq!(rep.emitted_op, None),
                _ => assert_eq!(rep.emitted_op.as_deref(), Some(rep.label.as_ref())),
            }
        }
    }

    #[rstest]
    #[case("a + b", OperatorKind::Add)]
    #[case("a - b", OperatorKind::Sub)]
    #[case("a * b", OperatorKind::Mul)]
    #[case("a / b", OperatorKind::Div)]
    #[case("a % b", OperatorKind::Rem)]
    #[case("a == b", OperatorKind::Eq)]
    #[case("a != b", OperatorKind::Ne)]
    #[case("a < b", OperatorKind::Lt)]
    #[case("a <= b", OperatorKind::Le)]
    #[case("a > b", OperatorKind::Gt)]
    #[case("a >= b", OperatorKind::Ge)]
    #[case("a && b", OperatorKind::And)]
    #[case("a || b", OperatorKind::Or)]
    #[case("a & b", OperatorKind::BitAnd)]
    #[case("a | b", OperatorKind::BitOr)]
    #[case("a ^ b", OperatorKind::BitXor)]
    #[case("a << b", OperatorKind::Shl)]
    #[case("a >> b", OperatorKind::Shr)]
    #[case("a += b", OperatorKind::AddAssign)]
    #[case("a -= b", OperatorKind::SubAssign)]
    #[case("a *= b", OperatorKind::MulAssign)]
    #[case("a /= b", OperatorKind::DivAssign)]
    #[case("a %= b", OperatorKind::RemAssign)]
    #[case("a &= b", OperatorKind::BitAndAssign)]
    #[case("a |= b", OperatorKind::BitOrAssign)]
    #[case("a ^= b", OperatorKind::BitXorAssign)]
    #[case("a <<= b", OperatorKind::ShlAssign)]
    #[case("a >>= b", OperatorKind::ShrAssign)]
    fn syn_bin_op_round_trips_every_binary_operator(
        #[case] expr_src: &str,
        #[case] expected: OperatorKind,
    ) {
        let expr: syn::Expr = syn::parse_str(expr_src).expect("valid binary expression");
        let syn::Expr::Binary(bin) = expr else {
            panic!("expected Expr::Binary for {expr_src:?}");
        };
        assert_eq!(OperatorKind::from_syn_bin_op(&bin.op), Some(expected));
    }

    #[rstest]
    #[case("!x", Some(OperatorKind::UnaryNot))]
    #[case("-x", Some(OperatorKind::UnaryNeg))]
    #[case("*x", None)]
    fn syn_un_op_maps_not_and_neg_and_skips_deref(
        #[case] expr_src: &str,
        #[case] expected: Option<OperatorKind>,
    ) {
        let expr: syn::Expr = syn::parse_str(expr_src).expect("valid unary expression");
        let syn::Expr::Unary(un) = expr else {
            panic!("expected Expr::Unary for {expr_src:?}");
        };
        assert_eq!(OperatorKind::from_syn_un_op(&un.op), expected);
    }

    #[test]
    fn equality_operators_are_strictly_separated_from_ordering() {
        let registry = OperatorRegistry::default_v1();
        for eq_kind in [OperatorKind::Eq, OperatorKind::Ne] {
            for rep in registry.replacements(eq_kind) {
                assert!(
                    matches!(rep.label.as_ref(), "==" | "!="),
                    "PartialEq-only operator {eq_kind:?} must never emit PartialOrd replacement {:?}",
                    rep.label
                );
            }
        }
    }

    #[test]
    fn registry_covers_every_variant_and_supports_custom_overrides() {
        let default_reg = OperatorRegistry::default();
        assert_eq!(default_reg, OperatorRegistry::default_v1());
        for kind in OperatorKind::ALL {
            assert!(
                !default_reg.replacements(kind).is_empty(),
                "default_v1 must register replacements for {kind:?}"
            );
        }

        assert_eq!(OperatorKind::from_bool_lit(true), OperatorKind::BoolTrue);
        assert_eq!(OperatorKind::from_bool_lit(false), OperatorKind::BoolFalse);

        let custom = OperatorRegistry::empty()
            .with_replacements(OperatorKind::Add, vec![OperatorReplacement::op("-")])
            .with_replacements(OperatorKind::Sub, vec![]);
        assert_eq!(
            custom.replacements(OperatorKind::Add),
            &[OperatorReplacement::op("-")]
        );
        assert!(custom.replacements(OperatorKind::Sub).is_empty());
        assert!(custom.replacements(OperatorKind::Mul).is_empty());
    }

    #[test]
    fn operator_set_digest_is_deterministic_sensitive_and_collision_resistant() {
        let default_a = OperatorRegistry::default_v1();
        let default_b = OperatorRegistry::default_v1();
        let pairs_a = default_a.ordered_operator_pairs();
        assert!(!pairs_a.is_empty());
        assert!(pairs_a.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(
            default_a.operator_set_digest(),
            default_b.operator_set_digest()
        );

        let removed = OperatorRegistry::default_v1().with_replacements(OperatorKind::Add, vec![]);
        assert_ne!(
            default_a.operator_set_digest(),
            removed.operator_set_digest()
        );

        let added = OperatorRegistry::default_v1().with_replacements(
            OperatorKind::Eq,
            vec![OperatorReplacement::op("!="), OperatorReplacement::op("<")],
        );
        assert_ne!(default_a.operator_set_digest(), added.operator_set_digest());

        // Order and duplicate invariance.
        let d1 = operator_pairs_digest([("+", "-"), ("+", "*"), ("+", "-")]);
        let d2 = operator_pairs_digest([("+", "*"), ("+", "-")]);
        assert_eq!(d1, d2);

        // Framing collision resistance: ("+", "-*") vs ("+-", "*").
        let left = operator_pairs_digest([("+", "-*")]);
        let right = operator_pairs_digest([("+-", "*")]);
        assert_ne!(left, right);
    }

    #[test]
    fn operator_family_mapping_and_registry_filtering() {
        use std::collections::BTreeSet;
        use turtles_model::OperatorFamily;

        let default_reg = OperatorRegistry::default_v1();
        assert_eq!(default_reg.enabled_families().len(), 13);
        for family in OperatorFamily::ALL {
            assert!(default_reg.is_family_enabled(family));
        }

        let empty_reg = OperatorRegistry::empty();
        assert!(empty_reg.enabled_families().is_empty());
        assert!(!empty_reg.is_family_enabled(OperatorFamily::Arithmetic));

        let mut covered_families = BTreeSet::new();
        for kind in OperatorKind::ALL {
            covered_families.insert(kind.family());
        }
        assert_eq!(
            covered_families,
            [
                OperatorFamily::Arithmetic,
                OperatorFamily::Comparison,
                OperatorFamily::Logical,
                OperatorFamily::Bitwise,
                OperatorFamily::CompoundAssign,
                OperatorFamily::Unary,
                OperatorFamily::BoolLiteral,
            ]
            .into_iter()
            .collect()
        );

        let only_arith = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::Arithmetic].into_iter().collect());
        assert!(only_arith.is_family_enabled(OperatorFamily::Arithmetic));
        assert!(!only_arith.is_family_enabled(OperatorFamily::Logical));
        assert!(!only_arith.replacements(OperatorKind::Add).is_empty());
        assert!(only_arith.replacements(OperatorKind::And).is_empty());
        assert!(only_arith.replacements(OperatorKind::Eq).is_empty());
        assert!(only_arith.replacements(OperatorKind::UnaryNot).is_empty());
        assert!(only_arith.replacements(OperatorKind::BoolTrue).is_empty());
        assert_ne!(
            only_arith.operator_set_digest(),
            default_reg.operator_set_digest()
        );

        // Selecting FnValue exposes canonical FnValue pairs and distinguishes the digest.
        let only_fn_value = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::FnValue].into_iter().collect());
        assert!(only_fn_value.is_family_enabled(OperatorFamily::FnValue));
        assert_eq!(
            only_fn_value.ordered_operator_pairs().len(),
            super::CORE_FN_VALUE_REPLACEMENT_LABELS.len()
                + super::RECURSIVE_FN_VALUE_REPLACEMENT_LABELS.len()
        );
        assert!(
            only_fn_value
                .ordered_operator_pairs()
                .contains(&("fn", "()"))
        );
        assert!(
            only_fn_value
                .ordered_operator_pairs()
                .contains(&("fn", "::core::default::Default::default()"))
        );
        assert_eq!(OperatorKind::FnValue.family(), OperatorFamily::FnValue);
        assert_eq!(OperatorKind::FnValue.source_token(), "fn");
        assert_eq!(
            OperatorKind::FnValue.eval_strategy(),
            OperandEvalStrategy::FnValuePrologue
        );
        let without_fn_value = OperatorRegistry::default_v1().with_enabled_families(
            OperatorFamily::ALL
                .into_iter()
                .filter(|f| *f != OperatorFamily::FnValue)
                .collect(),
        );
        assert_ne!(
            default_reg.operator_set_digest(),
            without_fn_value.operator_set_digest()
        );
        let dynamic_rep = OperatorReplacement::dynamic(String::from("Some(0)"), "Some(0)");
        assert_eq!(dynamic_rep.label, "Some(0)");
        assert_eq!(dynamic_rep.emitted_op.as_deref(), Some("Some(0)"));

        // Selecting MatchArm or MatchArmGuard exposes their canonical pairs and distinguishes digests.
        let only_match_arm = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::MatchArm].into_iter().collect());
        assert!(only_match_arm.is_family_enabled(OperatorFamily::MatchArm));
        assert_eq!(
            only_match_arm.ordered_operator_pairs(),
            vec![("=>", "delete_arm")]
        );
        assert_eq!(OperatorKind::MatchArm.family(), OperatorFamily::MatchArm);
        assert_eq!(OperatorKind::MatchArm.source_token(), "=>");
        assert_eq!(
            OperatorKind::MatchArm.eval_strategy(),
            OperandEvalStrategy::MatchArmDelete
        );
        let without_match_arm = OperatorRegistry::default_v1().with_enabled_families(
            OperatorFamily::ALL
                .into_iter()
                .filter(|f| *f != OperatorFamily::MatchArm)
                .collect(),
        );
        assert_ne!(
            default_reg.operator_set_digest(),
            without_match_arm.operator_set_digest()
        );

        let only_match_guard = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::MatchArmGuard].into_iter().collect());
        assert!(only_match_guard.is_family_enabled(OperatorFamily::MatchArmGuard));
        assert_eq!(
            only_match_guard.ordered_operator_pairs(),
            vec![("if", "false"), ("if", "true")]
        );
        assert_eq!(
            OperatorKind::MatchArmGuard.family(),
            OperatorFamily::MatchArmGuard
        );
        assert_eq!(OperatorKind::MatchArmGuard.source_token(), "if");
        assert_eq!(
            OperatorKind::MatchArmGuard.eval_strategy(),
            OperandEvalStrategy::MatchArmGuard
        );
        let without_match_guard = OperatorRegistry::default_v1().with_enabled_families(
            OperatorFamily::ALL
                .into_iter()
                .filter(|f| *f != OperatorFamily::MatchArmGuard)
                .collect(),
        );
        assert_ne!(
            default_reg.operator_set_digest(),
            without_match_guard.operator_set_digest()
        );
        assert_ne!(
            only_match_arm.operator_set_digest(),
            only_match_guard.operator_set_digest()
        );

        // All 13 operator families now emit non-empty canonical pairs and distinct digests.
        let only_cond_neg = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::ConditionNegation].into_iter().collect());
        assert_eq!(
            only_cond_neg.ordered_operator_pairs(),
            vec![("cond", "!cond")]
        );
        assert_eq!(
            OperatorKind::ConditionNegation.family(),
            OperatorFamily::ConditionNegation
        );

        let only_select_arm = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::SelectArm].into_iter().collect());
        assert!(only_select_arm.is_family_enabled(OperatorFamily::SelectArm));
        assert_eq!(
            only_select_arm.ordered_operator_pairs(),
            vec![("select!", "select_arm")]
        );
        assert_eq!(OperatorKind::SelectArm.family(), OperatorFamily::SelectArm);
        assert_eq!(OperatorKind::SelectArm.source_token(), "select!");
        assert_eq!(
            OperatorKind::SelectArm.eval_strategy(),
            OperandEvalStrategy::SelectArmDescent
        );
        for kind in OperatorKind::ALL {
            assert!(only_select_arm.replacements(kind).is_empty());
        }

        let only_method_swap = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::MethodSwap].into_iter().collect());
        assert_eq!(only_method_swap.ordered_operator_pairs().len(), 12);
        assert!(
            only_method_swap
                .ordered_operator_pairs()
                .contains(&("saturating_add", "saturating_sub"))
        );
        assert!(
            only_method_swap
                .ordered_operator_pairs()
                .contains(&("min", "max"))
        );

        let mut single_family_digests = BTreeSet::new();
        for family in OperatorFamily::ALL {
            let reg = OperatorRegistry::default_v1()
                .with_enabled_families([family].into_iter().collect());
            assert!(
                !reg.ordered_operator_pairs().is_empty(),
                "family {family:?} must emit non-empty canonical operator pairs"
            );
            assert!(
                single_family_digests.insert(reg.operator_set_digest()),
                "family {family:?} must yield a unique operator_set_digest"
            );
        }
        assert!(empty_reg.ordered_operator_pairs().is_empty());
        assert!(!single_family_digests.contains(&empty_reg.operator_set_digest()));
    }

    #[rstest]
    #[case("saturating_add", 1, Some(OperatorKind::SaturatingAdd))]
    #[case("saturating_add", 0, None)]
    #[case("saturating_add", 2, None)]
    #[case("saturating_sub", 1, Some(OperatorKind::SaturatingSub))]
    #[case("checked_add", 1, Some(OperatorKind::CheckedAdd))]
    #[case("checked_sub", 1, Some(OperatorKind::CheckedSub))]
    #[case("wrapping_add", 1, Some(OperatorKind::WrappingAdd))]
    #[case("wrapping_sub", 1, Some(OperatorKind::WrappingSub))]
    #[case("is_some", 0, Some(OperatorKind::IsSome))]
    #[case("is_some", 1, None)]
    #[case("is_none", 0, Some(OperatorKind::IsNone))]
    #[case("is_ok", 0, Some(OperatorKind::IsOk))]
    #[case("is_err", 0, Some(OperatorKind::IsErr))]
    #[case("min", 0, Some(OperatorKind::MethodMin))]
    #[case("min", 1, Some(OperatorKind::MethodMin))]
    #[case("min", 2, None)]
    #[case("max", 0, Some(OperatorKind::MethodMax))]
    #[case("max", 1, Some(OperatorKind::MethodMax))]
    #[case("max", 2, None)]
    #[case("saturating_mul", 1, None)]
    fn from_method_call_enforces_exact_arity_and_name(
        #[case] name: &str,
        #[case] arity: usize,
        #[case] expected: Option<OperatorKind>,
    ) {
        assert_eq!(OperatorKind::from_method_call(name, arity), expected);
    }

    #[test]
    fn mut_ref_wrapping_add_rewrites_with_borrowed_receiver_and_preserves_newlines() {
        use turtles_model::{OperatorFamily, WorkspaceRelPath};

        use crate::{RewriteConfig, SourceFile, rewrite_file};

        let code = "pub fn splitmix64_next(state: &mut u64) -> u64 {\n    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);\n    *state\n}\n";
        let source = SourceFile::from_text(
            WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
            code.to_owned(),
        )
        .unwrap();
        let mut cfg = RewriteConfig::new("mut_ref_pkg");
        cfg.registry = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::MethodSwap].into_iter().collect());
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

        assert_eq!(out.active_sites.len(), 1);
        assert_eq!(out.active_sites[0].operator, OperatorKind::WrappingAdd);
        assert!(
            out.rewritten_source
                .contains("let __turtles_recv = &(state);"),
            "expected borrowed receiver binding in rewritten source:\n{}",
            out.rewritten_source
        );
        assert_eq!(
            out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
            code.bytes().filter(|&b| b == b'\n').count()
        );
    }
}
