//! Extensible switch-native mutation operator registry aligned with `cargo-mutants` v27.1.0.

use std::collections::{BTreeMap, BTreeSet};

use turtles_model::{Fingerprint, FramedHasher};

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
        }
    }
}

/// A single mutation replacement arm registered for an `OperatorKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperatorReplacement {
    /// Stable canonical label used in fingerprints, reports, and diagnostics.
    pub label: &'static str,
    /// Rust operator or literal token emitted inside the switch arm (`None` for unary deletion).
    pub emitted_op: Option<&'static str>,
}

impl OperatorReplacement {
    pub const fn op(token: &'static str) -> Self {
        Self {
            label: token,
            emitted_op: Some(token),
        }
    }

    pub const fn delete(label: &'static str) -> Self {
        Self {
            label,
            emitted_op: None,
        }
    }
}

/// Configurable registry mapping each `OperatorKind` to its ordered list of replacements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorRegistry {
    table: BTreeMap<OperatorKind, Vec<OperatorReplacement>>,
}

impl OperatorRegistry {
    /// Builds an empty registry with no active mutation replacements.
    pub fn empty() -> Self {
        Self {
            table: BTreeMap::new(),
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

        Self { table }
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
            self.table.insert(kind, replacements);
        }
        self
    }

    /// Returns the ordered replacements registered for `kind` (empty slice if disabled).
    pub fn replacements(&self, kind: OperatorKind) -> &[OperatorReplacement] {
        self.table.get(&kind).map_or(&[], Vec::as_slice)
    }

    /// Returns sorted, deduplicated `(source_token, replacement_label)` pairs across all
    /// registered operators.
    pub fn ordered_operator_pairs(&self) -> Vec<(&'static str, &'static str)> {
        let mut pairs: BTreeSet<(&'static str, &'static str)> = BTreeSet::new();
        for (&kind, replacements) in &self.table {
            let token = kind.source_token();
            for replacement in replacements {
                pairs.insert((token, replacement.label));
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
        let labels: Vec<&str> = replacements.iter().map(|r| r.label).collect();
        assert_eq!(labels, expected_labels);

        for rep in replacements {
            match expected_strategy {
                OperandEvalStrategy::UnaryDelete => assert_eq!(rep.emitted_op, None),
                _ => assert_eq!(rep.emitted_op, Some(rep.label)),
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
                    matches!(rep.label, "==" | "!="),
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
}
