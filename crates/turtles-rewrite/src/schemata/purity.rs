//! Iterative, depth-bounded two-tier AST purity classifier and lexical primitive
//! type resolver for weak-mutation divergence probes.

use std::collections::HashMap;

use turtles_model::MAX_DELIMITER_NESTING_DEPTH;

use super::attrs::expr_attrs;
use super::match_arm::bool_lit_value;
use crate::operators::{OperandEvalStrategy, OperatorKind, OperatorReplacement};

/// Maximum iterative AST traversal depth for purity and primitive-type classification.
pub const MAX_PURITY_AST_DEPTH: usize = MAX_DELIMITER_NESTING_DEPTH;

/// Syntactic Rust primitive base type recognized without semantic type inference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrimitiveBase {
    I8,
    I16,
    I32,
    I64,
    I128,
    Isize,
    U8,
    U16,
    U32,
    U64,
    U128,
    Usize,
    F32,
    F64,
    Char,
    Bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnsuffixedNumericKind {
    Int,
    Float,
}

impl PrimitiveBase {
    fn from_ident_str(ident: &str) -> Option<Self> {
        match ident {
            "i8" => Some(Self::I8),
            "i16" => Some(Self::I16),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            "i128" => Some(Self::I128),
            "isize" => Some(Self::Isize),
            "u8" => Some(Self::U8),
            "u16" => Some(Self::U16),
            "u32" => Some(Self::U32),
            "u64" => Some(Self::U64),
            "u128" => Some(Self::U128),
            "usize" => Some(Self::Usize),
            "f32" => Some(Self::F32),
            "f64" => Some(Self::F64),
            "char" => Some(Self::Char),
            "bool" => Some(Self::Bool),
            _ => None,
        }
    }

    fn from_int_suffix(suffix: &str) -> Option<Self> {
        match suffix {
            "i8" => Some(Self::I8),
            "i16" => Some(Self::I16),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            "i128" => Some(Self::I128),
            "isize" => Some(Self::Isize),
            "u8" => Some(Self::U8),
            "u16" => Some(Self::U16),
            "u32" => Some(Self::U32),
            "u64" => Some(Self::U64),
            "u128" => Some(Self::U128),
            "usize" => Some(Self::Usize),
            _ => None,
        }
    }

    fn from_float_suffix(suffix: &str) -> Option<Self> {
        match suffix {
            "f32" => Some(Self::F32),
            "f64" => Some(Self::F64),
            _ => None,
        }
    }

    const fn matches_unsuffixed(self, kind: UnsuffixedNumericKind) -> bool {
        match kind {
            UnsuffixedNumericKind::Int => matches!(
                self,
                Self::I8
                    | Self::I16
                    | Self::I32
                    | Self::I64
                    | Self::I128
                    | Self::Isize
                    | Self::U8
                    | Self::U16
                    | Self::U32
                    | Self::U64
                    | Self::U128
                    | Self::Usize
            ),
            UnsuffixedNumericKind::Float => matches!(self, Self::F32 | Self::F64),
        }
    }
}

/// Syntactic primitive type with immutable reference nesting depth (`&T`, `&&T`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PrimitiveKind {
    pub(crate) base: PrimitiveBase,
    pub(crate) ref_depth: u8,
}

/// One lexical scope frame mapping local identifiers to their syntactic primitive type
/// (or `None` when a shadowing/unannotated binding invalidates an outer primitive binding).
#[derive(Debug, Clone, Default)]
pub(crate) struct PrimitiveScopeFrame {
    pub(crate) bindings: HashMap<String, Option<PrimitiveKind>>,
    pub(crate) is_fn_boundary: bool,
}

impl PrimitiveScopeFrame {
    pub(crate) fn block() -> Self {
        Self {
            bindings: HashMap::new(),
            is_fn_boundary: false,
        }
    }

    pub(crate) fn fn_boundary() -> Self {
        Self {
            bindings: HashMap::new(),
            is_fn_boundary: true,
        }
    }
}

/// Iteratively parses a syntactic Rust primitive type (optionally behind immutable `&` refs).
pub(crate) fn parse_primitive_type(mut ty: &syn::Type) -> Option<PrimitiveKind> {
    let mut depth = 0usize;
    let mut ref_depth = 0u8;
    loop {
        if depth > MAX_PURITY_AST_DEPTH {
            return None;
        }
        match ty {
            syn::Type::Paren(p) => {
                ty = &p.elem;
                depth += 1;
            }
            syn::Type::Group(g) => {
                ty = &g.elem;
                depth += 1;
            }
            syn::Type::Reference(r) => {
                if r.mutability.is_some() {
                    return None;
                }
                ref_depth = ref_depth.checked_add(1)?;
                ty = &r.elem;
                depth += 1;
            }
            syn::Type::Path(tp) => {
                if tp.qself.is_some()
                    || tp.path.leading_colon.is_some()
                    || tp.path.segments.len() != 1
                {
                    return None;
                }
                let seg = &tp.path.segments[0];
                if !matches!(seg.arguments, syn::PathArguments::None) {
                    return None;
                }
                let base = PrimitiveBase::from_ident_str(&seg.ident.to_string())?;
                return Some(PrimitiveKind { base, ref_depth });
            }
            _ => return None,
        }
    }
}

/// Iteratively collects all bound identifiers in `pat` and records them into `frame`,
/// binding simple annotated `Pat::Type(ident: Prim)` entries and poisoning all other
/// bound identifiers to `None` so inner shadows hide outer primitive annotations.
pub(crate) fn record_pat_primitive_bindings(pat: &syn::Pat, frame: &mut PrimitiveScopeFrame) {
    let mut stack: Vec<(&syn::Pat, usize)> = vec![(pat, 0)];
    while let Some((cur, depth)) = stack.pop() {
        if depth > MAX_PURITY_AST_DEPTH {
            continue;
        }
        match cur {
            syn::Pat::Type(pat_type) => {
                if let Some(prim) = parse_primitive_type(&pat_type.ty)
                    && let Some(ident) = extract_simple_ident_pat(&pat_type.pat)
                {
                    frame.bindings.insert(ident, Some(prim));
                    continue;
                }
                stack.push((&pat_type.pat, depth + 1));
            }
            syn::Pat::Ident(pat_ident) => {
                frame.bindings.insert(pat_ident.ident.to_string(), None);
                if let Some((_, subpat)) = &pat_ident.subpat {
                    stack.push((subpat, depth + 1));
                }
            }
            syn::Pat::Paren(p) => stack.push((&p.pat, depth + 1)),
            syn::Pat::Reference(r) => stack.push((&r.pat, depth + 1)),
            syn::Pat::Tuple(t) => {
                for elem in &t.elems {
                    stack.push((elem, depth + 1));
                }
            }
            syn::Pat::TupleStruct(ts) => {
                for elem in &ts.elems {
                    stack.push((elem, depth + 1));
                }
            }
            syn::Pat::Struct(s) => {
                for field in &s.fields {
                    stack.push((&field.pat, depth + 1));
                }
            }
            syn::Pat::Slice(sl) => {
                for elem in &sl.elems {
                    stack.push((elem, depth + 1));
                }
            }
            syn::Pat::Or(or) => {
                for case in &or.cases {
                    stack.push((case, depth + 1));
                }
            }
            _ => {}
        }
    }
}

/// Extracts the bare identifier from a simple binding pattern (unwrapping `Paren` only).
pub(crate) fn extract_simple_ident_pat(mut pat: &syn::Pat) -> Option<String> {
    let mut depth = 0usize;
    loop {
        if depth > MAX_PURITY_AST_DEPTH {
            return None;
        }
        match pat {
            syn::Pat::Paren(p) => {
                pat = &p.pat;
                depth += 1;
            }
            syn::Pat::Ident(pi) if pi.subpat.is_none() => {
                return Some(pi.ident.to_string());
            }
            _ => return None,
        }
    }
}

/// Records typed function parameters into `frame` (preserving syntactic primitive annotations
/// on bare `ident: Prim` parameters and poisoning all other parameter bindings).
pub(crate) fn record_fn_sig_primitive_params(
    sig: &syn::Signature,
    frame: &mut PrimitiveScopeFrame,
) {
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pat_type) = arg {
            if let Some(prim) = parse_primitive_type(&pat_type.ty)
                && let Some(ident) = extract_simple_ident_pat(&pat_type.pat)
            {
                frame.bindings.insert(ident, Some(prim));
                continue;
            }
            record_pat_primitive_bindings(&pat_type.pat, frame);
        }
    }
}

/// Tier-1 purity check for expressions that a mutant may skip or replace (`ShortCircuitAnd`,
/// `ShortCircuitOr` `rhs`, and `MatchArmGuard` `guard`).
///
/// Allows strictly `Lit::Bool`, bare single-segment `Path`, `Paren`, `Group`, and built-in
/// `&&` / `||` over pure skippable bool expressions, bounded iteratively by `MAX_PURITY_AST_DEPTH`.
pub fn is_pure_skippable_bool_expr(expr: &syn::Expr) -> bool {
    let mut stack: Vec<(&syn::Expr, usize)> = vec![(expr, 0)];
    while let Some((cur, depth)) = stack.pop() {
        if depth > MAX_PURITY_AST_DEPTH {
            return false;
        }
        if !expr_attrs(cur).is_empty() {
            return false;
        }
        match cur {
            syn::Expr::Lit(lit) => {
                if !matches!(lit.lit, syn::Lit::Bool(_)) {
                    return false;
                }
            }
            syn::Expr::Path(ep) => {
                if ep.qself.is_some()
                    || ep.path.leading_colon.is_some()
                    || ep.path.segments.len() != 1
                    || !matches!(ep.path.segments[0].arguments, syn::PathArguments::None)
                {
                    return false;
                }
            }
            syn::Expr::Paren(p) => stack.push((&p.expr, depth + 1)),
            syn::Expr::Group(g) => stack.push((&g.expr, depth + 1)),
            syn::Expr::Binary(bin) if matches!(bin.op, syn::BinOp::And(_) | syn::BinOp::Or(_)) => {
                stack.push((&bin.right, depth + 1));
                stack.push((&bin.left, depth + 1));
            }
            _ => return false,
        }
    }
    true
}

/// Tier-2 purity check for `BorrowCompare` operands (`lhs`/`rhs`), which are evaluated identically
/// once in both baseline and mutant and whose comparison operator is compile-time gated by
/// `PurePrimitiveOrd` autoref specialization.
pub fn is_pure_compare_operand(expr: &syn::Expr) -> bool {
    let mut stack: Vec<(&syn::Expr, usize)> = vec![(expr, 0)];
    while let Some((cur, depth)) = stack.pop() {
        if depth > MAX_PURITY_AST_DEPTH {
            return false;
        }
        if !expr_attrs(cur).is_empty() {
            return false;
        }
        match cur {
            syn::Expr::Lit(_) => {}
            syn::Expr::Path(ep) => {
                if ep.qself.is_some()
                    || ep
                        .path
                        .segments
                        .iter()
                        .any(|seg| !matches!(seg.arguments, syn::PathArguments::None))
                {
                    return false;
                }
            }
            syn::Expr::Field(field) => stack.push((&field.base, depth + 1)),
            syn::Expr::Paren(p) => stack.push((&p.expr, depth + 1)),
            syn::Expr::Group(g) => stack.push((&g.expr, depth + 1)),
            syn::Expr::Reference(r) => {
                if r.mutability.is_some() {
                    return false;
                }
                stack.push((&r.expr, depth + 1));
            }
            syn::Expr::Cast(cast) => {
                let Some(prim) = parse_primitive_type(&cast.ty) else {
                    return false;
                };
                if prim.ref_depth != 0 {
                    return false;
                }
                stack.push((&cast.expr, depth + 1));
            }
            _ => return false,
        }
    }
    true
}

/// Public pure-expression predicate delegating to [`is_pure_compare_operand`].
pub fn is_pure_expr(expr: &syn::Expr) -> bool {
    is_pure_compare_operand(expr)
}

fn lookup_primitive_in_scopes(
    ident: &str,
    scopes: &[PrimitiveScopeFrame],
) -> Option<PrimitiveKind> {
    for frame in scopes.iter().rev() {
        if let Some(entry) = frame.bindings.get(ident) {
            return *entry;
        }
        if frame.is_fn_boundary {
            break;
        }
    }
    None
}

/// Iteratively resolves a syntactically known primitive type for `expr` within `scopes`.
pub(crate) fn resolve_known_primitive_type(
    mut expr: &syn::Expr,
    scopes: &[PrimitiveScopeFrame],
) -> Option<PrimitiveKind> {
    let mut depth = 0usize;
    let mut extra_refs = 0u8;
    loop {
        if depth > MAX_PURITY_AST_DEPTH {
            return None;
        }
        if !expr_attrs(expr).is_empty() {
            return None;
        }
        match expr {
            syn::Expr::Paren(p) => {
                expr = &p.expr;
                depth += 1;
            }
            syn::Expr::Group(g) => {
                expr = &g.expr;
                depth += 1;
            }
            syn::Expr::Reference(r) => {
                if r.mutability.is_some() {
                    return None;
                }
                extra_refs = extra_refs.checked_add(1)?;
                expr = &r.expr;
                depth += 1;
            }
            syn::Expr::Cast(cast) => {
                let prim = parse_primitive_type(&cast.ty)?;
                if prim.ref_depth != 0 {
                    return None;
                }
                return Some(PrimitiveKind {
                    base: prim.base,
                    ref_depth: extra_refs,
                });
            }
            syn::Expr::Lit(lit) => {
                let base = match &lit.lit {
                    syn::Lit::Bool(_) => PrimitiveBase::Bool,
                    syn::Lit::Char(_) => PrimitiveBase::Char,
                    syn::Lit::Byte(_) => PrimitiveBase::U8,
                    syn::Lit::Int(li) => PrimitiveBase::from_int_suffix(li.suffix())?,
                    syn::Lit::Float(lf) => PrimitiveBase::from_float_suffix(lf.suffix())?,
                    _ => return None,
                };
                return Some(PrimitiveKind {
                    base,
                    ref_depth: extra_refs,
                });
            }
            syn::Expr::Path(ep) => {
                if ep.qself.is_some()
                    || ep.path.leading_colon.is_some()
                    || ep.path.segments.len() != 1
                    || !matches!(ep.path.segments[0].arguments, syn::PathArguments::None)
                {
                    return None;
                }
                let ident = ep.path.segments[0].ident.to_string();
                let found = lookup_primitive_in_scopes(&ident, scopes)?;
                return Some(PrimitiveKind {
                    base: found.base,
                    ref_depth: found.ref_depth.checked_add(extra_refs)?,
                });
            }
            _ => return None,
        }
    }
}

fn unsuffixed_numeric_literal(mut expr: &syn::Expr) -> Option<(UnsuffixedNumericKind, u8)> {
    let mut depth = 0usize;
    let mut ref_depth = 0u8;
    loop {
        if depth > MAX_PURITY_AST_DEPTH {
            return None;
        }
        if !expr_attrs(expr).is_empty() {
            return None;
        }
        match expr {
            syn::Expr::Paren(p) => {
                expr = &p.expr;
                depth += 1;
            }
            syn::Expr::Group(g) => {
                expr = &g.expr;
                depth += 1;
            }
            syn::Expr::Reference(r) => {
                if r.mutability.is_some() {
                    return None;
                }
                ref_depth = ref_depth.checked_add(1)?;
                expr = &r.expr;
                depth += 1;
            }
            syn::Expr::Lit(lit) => match &lit.lit {
                syn::Lit::Int(li) if li.suffix().is_empty() => {
                    return Some((UnsuffixedNumericKind::Int, ref_depth));
                }
                syn::Lit::Float(lf) if lf.suffix().is_empty() => {
                    return Some((UnsuffixedNumericKind::Float, ref_depth));
                }
                _ => return None,
            },
            _ => return None,
        }
    }
}

/// Maps a comparison operator token to the runtime `CompareProbe::probe_ord_arm` opcode.
pub(crate) fn compare_op_code(op: &str) -> Option<u8> {
    match op {
        "==" => Some(0),
        "!=" => Some(1),
        "<" => Some(2),
        "<=" => Some(3),
        ">" => Some(4),
        ">=" => Some(5),
        _ => None,
    }
}

fn replacement_emitted_op(rep: &OperatorReplacement) -> &str {
    rep.emitted_op.as_deref().unwrap_or(rep.label.as_ref())
}

/// Probe candidate input for [`is_weak_mutation_probe_eligible`].
pub(crate) enum ProbeCandidate<'a> {
    Binary {
        operator: OperatorKind,
        lhs: &'a syn::Expr,
        rhs: &'a syn::Expr,
        replacements: &'a [OperatorReplacement],
    },
    MatchArmGuard {
        guard: &'a syn::Expr,
        replacements: &'a [OperatorReplacement],
    },
}

/// Determines whether a mutation site is sound and inference-safe to instrument with a
/// baseline-only weak-mutation local-divergence probe.
pub(crate) fn is_weak_mutation_probe_eligible(
    weak_mutation_enabled: bool,
    in_unsafe: bool,
    scopes: &[PrimitiveScopeFrame],
    candidate: ProbeCandidate<'_>,
) -> bool {
    if !weak_mutation_enabled || in_unsafe {
        return false;
    }

    match candidate {
        ProbeCandidate::Binary {
            operator,
            lhs,
            rhs,
            replacements,
        } => match operator.eval_strategy() {
            OperandEvalStrategy::BorrowCompare => {
                if !matches!(
                    operator,
                    OperatorKind::Lt | OperatorKind::Le | OperatorKind::Gt | OperatorKind::Ge
                ) {
                    return false;
                }
                if replacements.is_empty()
                    || !replacements
                        .iter()
                        .all(|rep| compare_op_code(replacement_emitted_op(rep)).is_some())
                {
                    return false;
                }
                if !is_pure_compare_operand(lhs) || !is_pure_compare_operand(rhs) {
                    return false;
                }
                let lhs_ty = resolve_known_primitive_type(lhs, scopes);
                let rhs_ty = resolve_known_primitive_type(rhs, scopes);
                match (lhs_ty, rhs_ty) {
                    (Some(l), Some(r)) => l == r,
                    (Some(known), None) => {
                        matches!(
                            unsuffixed_numeric_literal(rhs),
                            Some((num_kind, lit_refs))
                                if known.ref_depth == lit_refs
                                    && known.base.matches_unsuffixed(num_kind)
                        )
                    }
                    (None, Some(known)) => {
                        matches!(
                            unsuffixed_numeric_literal(lhs),
                            Some((num_kind, lit_refs))
                                if known.ref_depth == lit_refs
                                    && known.base.matches_unsuffixed(num_kind)
                        )
                    }
                    (None, None) => false,
                }
            }
            OperandEvalStrategy::ShortCircuitAnd => {
                replacements.len() == 1
                    && replacement_emitted_op(&replacements[0]) == "||"
                    && is_pure_skippable_bool_expr(lhs)
                    && is_pure_skippable_bool_expr(rhs)
            }
            OperandEvalStrategy::ShortCircuitOr => {
                replacements.len() == 1
                    && replacement_emitted_op(&replacements[0]) == "&&"
                    && is_pure_skippable_bool_expr(lhs)
                    && is_pure_skippable_bool_expr(rhs)
            }
            _ => false,
        },
        ProbeCandidate::MatchArmGuard {
            guard,
            replacements,
        } => {
            if bool_lit_value(guard).is_some() || replacements.is_empty() {
                return false;
            }
            if !replacements
                .iter()
                .all(|rep| matches!(replacement_emitted_op(rep), "true" | "false"))
            {
                return false;
            }
            is_pure_skippable_bool_expr(guard)
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use rstest::rstest;

    use super::{
        MAX_PURITY_AST_DEPTH, PrimitiveBase, PrimitiveKind, PrimitiveScopeFrame, ProbeCandidate,
        compare_op_code, is_pure_compare_operand, is_pure_expr, is_pure_skippable_bool_expr,
        is_weak_mutation_probe_eligible, parse_primitive_type, record_fn_sig_primitive_params,
        record_pat_primitive_bindings, resolve_known_primitive_type,
    };
    use crate::operators::{OperatorKind, OperatorReplacement};

    fn parse_expr(src: &str) -> syn::Expr {
        syn::parse_str(src).unwrap_or_else(|e| panic!("valid expr {src:?}: {e}"))
    }

    #[rstest]
    #[case::bool_true("true", true)]
    #[case::bool_false("false", true)]
    #[case::ident("flag", true)]
    #[case::paren_and("(a && (b || c))", true)]
    #[case::neg_rejected("-x", false)]
    #[case::not_rejected("!flag", false)]
    #[case::deref_rejected("*flag_ref", false)]
    #[case::add_rejected("a + b", false)]
    #[case::cmp_rejected("a < b", false)]
    #[case::call_rejected("f()", false)]
    #[case::method_rejected("x.is_empty()", false)]
    #[case::index_rejected("arr[0]", false)]
    #[case::field_rejected("s.flag", false)]
    #[case::multi_seg_path_rejected("foo::FLAG", false)]
    #[case::leading_colon_rejected("::FLAG", false)]
    #[case::block_rejected("{ true }", false)]
    #[case::macro_rejected("cfg!(unix)", false)]
    #[case::int_lit_rejected("1", false)]
    #[case::attr_rejected("#[allow(unused)] true", false)]
    fn purity_skippable_bool_expr_accepts_and_rejects_exact_forms(
        #[case] src: &str,
        #[case] expected: bool,
    ) {
        let expr = parse_expr(src);
        assert_eq!(is_pure_skippable_bool_expr(&expr), expected, "expr: {src}");
    }

    #[rstest]
    #[case::int_lit("42", true)]
    #[case::suffixed_lit("42u64", true)]
    #[case::float_lit("3.5f64", true)]
    #[case::char_lit("'a'", true)]
    #[case::bool_lit("true", true)]
    #[case::ident("x", true)]
    #[case::path("mod_a::CONST_VAL", true)]
    #[case::field("s.count", true)]
    #[case::nested_field("s.inner.val", true)]
    #[case::paren("((x))", true)]
    #[case::shared_ref("&x", true)]
    #[case::double_ref("&&5u32", true)]
    #[case::prim_cast("x as i64", true)]
    #[case::mut_ref_rejected("&mut x", false)]
    #[case::neg_rejected("-x", false)]
    #[case::not_rejected("!x", false)]
    #[case::deref_rejected("*x", false)]
    #[case::add_rejected("x + 1", false)]
    #[case::bitand_rejected("x & 1", false)]
    #[case::call_rejected("foo(x)", false)]
    #[case::method_rejected("x.len()", false)]
    #[case::index_rejected("a[i]", false)]
    #[case::block_rejected("{ x }", false)]
    #[case::closure_rejected("|| x", false)]
    #[case::assign_rejected("x = 1", false)]
    #[case::if_rejected("if c { 1 } else { 2 }", false)]
    #[case::match_rejected("match x { _ => 1 }", false)]
    #[case::macro_rejected("foo!(x)", false)]
    #[case::tuple_rejected("(x, y)", false)]
    #[case::array_rejected("[1, 2]", false)]
    #[case::range_rejected("0..10", false)]
    #[case::try_rejected("x?", false)]
    #[case::unsafe_rejected("unsafe { x }", false)]
    #[case::non_prim_cast_rejected("x as Custom", false)]
    #[case::ref_cast_rejected("x as &i32", false)]
    #[case::attr_rejected("#[allow(unused)] x", false)]
    #[case::turbofish_path_rejected("Foo::<i32>::BAR", false)]
    fn purity_compare_operand_accepts_and_rejects_exact_forms(
        #[case] src: &str,
        #[case] expected: bool,
    ) {
        let expr = parse_expr(src);
        assert_eq!(is_pure_compare_operand(&expr), expected, "expr: {src}");
        assert_eq!(is_pure_expr(&expr), expected, "is_pure_expr: {src}");
    }

    #[test]
    fn purity_enforces_exact_depth_128_vs_129_fail_closed_cutoff() {
        let mut expr_128 = parse_expr("flag");
        for _ in 0..MAX_PURITY_AST_DEPTH {
            expr_128 = syn::Expr::Paren(syn::ExprParen {
                attrs: Vec::new(),
                paren_token: Default::default(),
                expr: Box::new(expr_128),
            });
        }
        assert!(is_pure_skippable_bool_expr(&expr_128));
        assert!(is_pure_compare_operand(&expr_128));

        let expr_129 = syn::Expr::Paren(syn::ExprParen {
            attrs: Vec::new(),
            paren_token: Default::default(),
            expr: Box::new(expr_128),
        });
        assert!(!is_pure_skippable_bool_expr(&expr_129));
        assert!(!is_pure_compare_operand(&expr_129));
    }

    #[test]
    fn purity_primitive_resolution_scopes_shadowing_and_eligibility() {
        let sig: syn::Signature =
            syn::parse_str("fn f(x: i32, y: i32, z: &u64, g: T, fval: f32)").unwrap();
        let mut frame = PrimitiveScopeFrame::fn_boundary();
        record_fn_sig_primitive_params(&sig, &mut frame);

        let scopes = vec![frame.clone()];
        assert_eq!(
            resolve_known_primitive_type(&parse_expr("x"), &scopes),
            Some(PrimitiveKind {
                base: PrimitiveBase::I32,
                ref_depth: 0
            })
        );
        assert_eq!(
            resolve_known_primitive_type(&parse_expr("z"), &scopes),
            Some(PrimitiveKind {
                base: PrimitiveBase::U64,
                ref_depth: 1
            })
        );
        assert_eq!(
            resolve_known_primitive_type(&parse_expr("g"), &scopes),
            None
        );
        assert_eq!(
            resolve_known_primitive_type(&parse_expr("x as i64"), &scopes),
            Some(PrimitiveKind {
                base: PrimitiveBase::I64,
                ref_depth: 0
            })
        );
        assert_eq!(
            resolve_known_primitive_type(&parse_expr("&5u64"), &scopes),
            Some(PrimitiveKind {
                base: PrimitiveBase::U64,
                ref_depth: 1
            })
        );
        assert_eq!(
            resolve_known_primitive_type(&parse_expr("'a'"), &scopes),
            Some(PrimitiveKind {
                base: PrimitiveBase::Char,
                ref_depth: 0
            })
        );
        assert_eq!(
            resolve_known_primitive_type(&parse_expr("b'a'"), &scopes),
            Some(PrimitiveKind {
                base: PrimitiveBase::U8,
                ref_depth: 0
            })
        );

        let ord_reps = vec![OperatorReplacement::op("<="), OperatorReplacement::op("==")];
        // x < 5 (i32 + unsuffixed int literal) => eligible
        assert!(is_weak_mutation_probe_eligible(
            true,
            false,
            &scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::Lt,
                lhs: &parse_expr("x"),
                rhs: &parse_expr("5"),
                replacements: &ord_reps,
            }
        ));
        // 5 < x (symmetric) => eligible
        assert!(is_weak_mutation_probe_eligible(
            true,
            false,
            &scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::Lt,
                lhs: &parse_expr("5"),
                rhs: &parse_expr("x"),
                replacements: &ord_reps,
            }
        ));
        // fval < 1.5 (f32 + unsuffixed float literal) => eligible; fval < 5 (int lit) => rejected
        assert!(is_weak_mutation_probe_eligible(
            true,
            false,
            &scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::Lt,
                lhs: &parse_expr("fval"),
                rhs: &parse_expr("1.5"),
                replacements: &ord_reps,
            }
        ));
        assert!(!is_weak_mutation_probe_eligible(
            true,
            false,
            &scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::Lt,
                lhs: &parse_expr("fval"),
                rhs: &parse_expr("5"),
                replacements: &ord_reps,
            }
        ));
        // z < &5 (ref depth 1 matches) => eligible; z < 5 (ref depth mismatch) => rejected
        assert!(is_weak_mutation_probe_eligible(
            true,
            false,
            &scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::Lt,
                lhs: &parse_expr("z"),
                rhs: &parse_expr("&5"),
                replacements: &ord_reps,
            }
        ));
        assert!(!is_weak_mutation_probe_eligible(
            true,
            false,
            &scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::Lt,
                lhs: &parse_expr("z"),
                rhs: &parse_expr("5"),
                replacements: &ord_reps,
            }
        ));
        // Literal-only 1 < 2 => rejected
        assert!(!is_weak_mutation_probe_eligible(
            true,
            false,
            &scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::Lt,
                lhs: &parse_expr("1"),
                rhs: &parse_expr("2"),
                replacements: &ord_reps,
            }
        ));
        // Generic / unannotated locals => rejected
        assert!(!is_weak_mutation_probe_eligible(
            true,
            false,
            &scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::Lt,
                lhs: &parse_expr("g"),
                rhs: &parse_expr("g"),
                replacements: &ord_reps,
            }
        ));
        // Disabled or inside unsafe => rejected
        assert!(!is_weak_mutation_probe_eligible(
            false,
            false,
            &scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::Lt,
                lhs: &parse_expr("x"),
                rhs: &parse_expr("y"),
                replacements: &ord_reps,
            }
        ));
        assert!(!is_weak_mutation_probe_eligible(
            true,
            true,
            &scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::Lt,
                lhs: &parse_expr("x"),
                rhs: &parse_expr("y"),
                replacements: &ord_reps,
            }
        ));
        // Unrecognized replacement op => rejected
        assert!(!is_weak_mutation_probe_eligible(
            true,
            false,
            &scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::Lt,
                lhs: &parse_expr("x"),
                rhs: &parse_expr("y"),
                replacements: &[OperatorReplacement::op("+")],
            }
        ));

        // Shadowing `x` with an unannotated binding hides the outer `x: i32`.
        let mut inner = PrimitiveScopeFrame::block();
        let shadow_pat: syn::Pat =
            syn::parse::Parser::parse_str(syn::Pat::parse_single, "x").unwrap();
        record_pat_primitive_bindings(&shadow_pat, &mut inner);
        let shadowed_scopes = vec![frame, inner];
        assert_eq!(
            resolve_known_primitive_type(&parse_expr("x"), &shadowed_scopes),
            None
        );

        // Short-circuit && / || and MatchArmGuard checks
        assert!(is_weak_mutation_probe_eligible(
            true,
            false,
            &shadowed_scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::And,
                lhs: &parse_expr("a"),
                rhs: &parse_expr("b"),
                replacements: &[OperatorReplacement::op("||")],
            }
        ));
        assert!(!is_weak_mutation_probe_eligible(
            true,
            false,
            &shadowed_scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::And,
                lhs: &parse_expr("a"),
                rhs: &parse_expr("b"),
                replacements: &[OperatorReplacement::op("||"), OperatorReplacement::op("&&")],
            }
        ));
        assert!(is_weak_mutation_probe_eligible(
            true,
            false,
            &shadowed_scopes,
            ProbeCandidate::Binary {
                operator: OperatorKind::Or,
                lhs: &parse_expr("a"),
                rhs: &parse_expr("b"),
                replacements: &[OperatorReplacement::op("&&")],
            }
        ));
        assert!(is_weak_mutation_probe_eligible(
            true,
            false,
            &shadowed_scopes,
            ProbeCandidate::MatchArmGuard {
                guard: &parse_expr("a && b"),
                replacements: &[
                    OperatorReplacement::op("true"),
                    OperatorReplacement::op("false"),
                ],
            }
        ));
        // Literal guard is excluded
        assert!(!is_weak_mutation_probe_eligible(
            true,
            false,
            &shadowed_scopes,
            ProbeCandidate::MatchArmGuard {
                guard: &parse_expr("true"),
                replacements: &[OperatorReplacement::op("false")],
            }
        ));

        assert_eq!(compare_op_code("=="), Some(0));
        assert_eq!(compare_op_code("!="), Some(1));
        assert_eq!(compare_op_code("<"), Some(2));
        assert_eq!(compare_op_code("<="), Some(3));
        assert_eq!(compare_op_code(">"), Some(4));
        assert_eq!(compare_op_code(">="), Some(5));
        assert_eq!(compare_op_code("+"), None);

        // Parse primitive type edge cases
        let ty_mut: syn::Type = syn::parse_str("&mut i32").unwrap();
        assert_eq!(parse_primitive_type(&ty_mut), None);
        let ty_ref: syn::Type = syn::parse_str("(&i128)").unwrap();
        assert_eq!(
            parse_primitive_type(&ty_ref),
            Some(PrimitiveKind {
                base: PrimitiveBase::I128,
                ref_depth: 1
            })
        );
    }
}
