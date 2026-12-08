//! Pure, depth-bounded constant bitmask evaluation for disjoint bitflag detection.
//!
//! When both operands of a bitwise OR (`lhs | rhs`) evaluate statically to non-negative
//! integer bitmasks with zero overlapping bits (`(lhs & rhs) == 0`), mutating `|` to `^`
//! produces a mathematically equivalent expression (`lhs | rhs == lhs ^ rhs`). Suppressing
//! only `| -> ^` while retaining `| -> &` eliminates redundant equivalent mutants without
//! risking false positives on dynamic or overlapping expressions.

use std::collections::BTreeSet;

use turtles_model::MAX_DELIMITER_NESTING_DEPTH;

const MAX_AST_RECURSION_DEPTH: usize = MAX_DELIMITER_NESTING_DEPTH;

const COMPOSITE_MASK_TOKENS: &[&str] = &[
    "ALL", "EMPTY", "NONE", "DEFAULT", "MASK", "ACCMODE", "RWMODE", "FULL",
];

/// Evaluates a pure, constant non-negative integer bitmask AST expression.
///
/// Conservatively returns `None` for variables, path constants (`FOO | BAR`), function
/// calls, unary negation/inversion, overflowing shifts or casts, or nesting deeper than
/// `MAX_AST_RECURSION_DEPTH`.
pub fn eval_const_bitmask(expr: &syn::Expr) -> Option<u128> {
    eval_const_bitmask_depth(expr, 0)
}

/// Returns `true` iff both `lhs` and `rhs` statically evaluate to disjoint constant
/// non-negative bitmasks (`(l & r) == 0`) or form a provably disjoint typed constant-path
/// bitflag chain (e.g., `OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW`).
pub fn is_disjoint_constant_bitor(lhs: &syn::Expr, rhs: &syn::Expr) -> bool {
    if matches!(
        (eval_const_bitmask(lhs), eval_const_bitmask(rhs)),
        (Some(l), Some(r)) if (l & r) == 0
    ) {
        return true;
    }
    is_disjoint_typed_const_path_bitor(lhs, rhs)
}

#[derive(Debug, PartialEq, Eq)]
struct ConstPathPrefix {
    leading_colon: bool,
    segments: Vec<String>,
}

fn is_disjoint_typed_const_path_bitor(lhs: &syn::Expr, rhs: &syn::Expr) -> bool {
    let mut expected_prefix: Option<ConstPathPrefix> = None;
    let mut seen_idents: BTreeSet<String> = BTreeSet::new();

    if !collect_typed_const_path_leaves(lhs, 0, &mut expected_prefix, &mut seen_idents) {
        return false;
    }
    if !collect_typed_const_path_leaves(rhs, 0, &mut expected_prefix, &mut seen_idents) {
        return false;
    }
    seen_idents.len() >= 2
}

fn collect_typed_const_path_leaves(
    expr: &syn::Expr,
    depth: usize,
    expected_prefix: &mut Option<ConstPathPrefix>,
    seen_idents: &mut BTreeSet<String>,
) -> bool {
    if depth > MAX_AST_RECURSION_DEPTH {
        return false;
    }

    match expr {
        syn::Expr::Paren(paren) => {
            collect_typed_const_path_leaves(&paren.expr, depth + 1, expected_prefix, seen_idents)
        }
        syn::Expr::Group(group) => {
            collect_typed_const_path_leaves(&group.expr, depth + 1, expected_prefix, seen_idents)
        }
        syn::Expr::Binary(bin) if matches!(bin.op, syn::BinOp::BitOr(_)) => {
            collect_typed_const_path_leaves(&bin.left, depth + 1, expected_prefix, seen_idents)
                && collect_typed_const_path_leaves(
                    &bin.right,
                    depth + 1,
                    expected_prefix,
                    seen_idents,
                )
        }
        syn::Expr::Path(expr_path) => {
            let Some((prefix, ident)) = parse_typed_bitflag_const_path(expr_path) else {
                return false;
            };
            match expected_prefix {
                Some(existing) if *existing != prefix => return false,
                None => *expected_prefix = Some(prefix),
                Some(_) => {}
            }
            seen_idents.insert(ident)
        }
        _ => false,
    }
}

fn parse_typed_bitflag_const_path(expr_path: &syn::ExprPath) -> Option<(ConstPathPrefix, String)> {
    if expr_path.qself.is_none() && expr_path.path.segments.len() >= 2 {
        if expr_path
            .path
            .segments
            .iter()
            .any(|seg| !matches!(seg.arguments, syn::PathArguments::None))
        {
            return None;
        }
        let seg_count = expr_path.path.segments.len();
        let last_ident = expr_path.path.segments.last()?.ident.to_string();
        if !is_strict_screaming_snake_bitflag(&last_ident) {
            return None;
        }
        let prefix_segments: Vec<String> = expr_path
            .path
            .segments
            .iter()
            .take(seg_count - 1)
            .map(|seg| seg.ident.to_string())
            .collect();
        Some((
            ConstPathPrefix {
                leading_colon: expr_path.path.leading_colon.is_some(),
                segments: prefix_segments,
            },
            last_ident,
        ))
    } else {
        None
    }
}

fn is_strict_screaming_snake_bitflag(ident: &str) -> bool {
    let bytes = ident.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_uppercase() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return false;
    }
    !ident
        .split('_')
        .any(|part| COMPOSITE_MASK_TOKENS.contains(&part))
}

fn eval_const_bitmask_depth(expr: &syn::Expr, depth: usize) -> Option<u128> {
    if depth > MAX_AST_RECURSION_DEPTH {
        return None;
    }

    match expr {
        syn::Expr::Lit(expr_lit) => match &expr_lit.lit {
            syn::Lit::Int(lit_int) => {
                let value = lit_int.base10_parse::<u128>().ok()?;
                check_int_type_bounds(value, lit_int.suffix())
            }
            _ => None,
        },
        syn::Expr::Paren(paren) => eval_const_bitmask_depth(&paren.expr, depth + 1),
        syn::Expr::Group(group) => eval_const_bitmask_depth(&group.expr, depth + 1),
        syn::Expr::Cast(cast) => {
            let value = eval_const_bitmask_depth(&cast.expr, depth + 1)?;
            let ty_ident = extract_primitive_type_ident(&cast.ty)?;
            check_int_type_bounds(value, &ty_ident)
        }
        syn::Expr::Binary(bin) => {
            let lhs = eval_const_bitmask_depth(&bin.left, depth + 1)?;
            let rhs = eval_const_bitmask_depth(&bin.right, depth + 1)?;
            match bin.op {
                syn::BinOp::Shl(_) => {
                    if rhs >= 128 {
                        return None;
                    }
                    let shift = rhs as u32;
                    let shifted = lhs << shift;
                    // Reject shift expressions that truncate non-zero high bits.
                    if (shifted >> shift) != lhs {
                        return None;
                    }
                    Some(shifted)
                }
                syn::BinOp::BitOr(_) => Some(lhs | rhs),
                syn::BinOp::BitAnd(_) => Some(lhs & rhs),
                syn::BinOp::BitXor(_) => Some(lhs ^ rhs),
                _ => None,
            }
        }
        _ => None,
    }
}

fn extract_primitive_type_ident(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(tp) if tp.qself.is_none() && tp.path.leading_colon.is_none() => {
            if tp.path.segments.len() != 1 {
                return None;
            }
            let seg = tp.path.segments.first()?;
            if !matches!(seg.arguments, syn::PathArguments::None) {
                return None;
            }
            Some(seg.ident.to_string())
        }
        _ => None,
    }
}

fn check_int_type_bounds(value: u128, ty_name: &str) -> Option<u128> {
    let fits = match ty_name {
        "" | "u128" => true,
        "u8" => value <= u128::from(u8::MAX),
        "u16" => value <= u128::from(u16::MAX),
        "u32" => value <= u128::from(u32::MAX),
        "u64" => value <= u128::from(u64::MAX),
        "usize" => value <= u128::from(u32::MAX),
        "i8" => value <= i8::MAX as u128,
        "i16" => value <= i16::MAX as u128,
        "i32" => value <= i32::MAX as u128,
        "i64" => value <= i64::MAX as u128,
        "i128" => value <= i128::MAX as u128,
        "isize" => value <= i32::MAX as u128,
        _ => false,
    };
    fits.then_some(value)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{MAX_AST_RECURSION_DEPTH, eval_const_bitmask, is_disjoint_constant_bitor};

    fn parse_expr(src: &str) -> syn::Expr {
        syn::parse_str::<syn::Expr>(src).expect("valid Rust expression")
    }

    fn check_bitor(src: &str) -> bool {
        let expr = parse_expr(src);
        let syn::Expr::Binary(bin) = expr else {
            panic!("expected binary expression: {src}");
        };
        assert!(matches!(bin.op, syn::BinOp::BitOr(_)));
        is_disjoint_constant_bitor(&bin.left, &bin.right)
    }

    #[test]
    fn evaluates_disjoint_constant_bitmasks_across_radices_shifts_casts_and_chains() {
        assert_eq!(eval_const_bitmask(&parse_expr("0x01")), Some(1));
        assert_eq!(eval_const_bitmask(&parse_expr("0b0100_0000u32")), Some(64));
        assert_eq!(eval_const_bitmask(&parse_expr("0o10u16")), Some(8));
        assert_eq!(eval_const_bitmask(&parse_expr("1 << 4")), Some(16));
        assert_eq!(
            eval_const_bitmask(&parse_expr("((1u32 << 0) | (1u32 << 2)) as u64")),
            Some(0b0101)
        );
        assert_eq!(
            eval_const_bitmask(&parse_expr("(0b1111 & 0b0101) ^ 0b0001")),
            Some(0b0100)
        );
        assert_eq!(
            eval_const_bitmask(&parse_expr("1u128 << 127")),
            Some(1u128 << 127)
        );

        assert!(check_bitor("0x01 | 0x02"));
        assert!(check_bitor("0b0001 | 0b0010"));
        assert!(check_bitor("0b0001_u32 | 0b0010_u32 | 0b0100_u32"));
        assert!(check_bitor("(1 << 0) | (1 << 1) | (1 << 7)"));
        assert!(check_bitor("(1u8 as u32) | (4u16 as u32)"));
        assert!(check_bitor("0 | 0x10"));
    }

    #[test]
    fn rejects_overlapping_dynamic_path_constants_overflows_and_excessive_depth() {
        // Overlapping constant bitflags must remain mutated.
        assert!(!check_bitor("0b11 | 0b01"));
        assert!(!check_bitor("3 | 1"));
        assert!(!check_bitor("0x01 | 0x02 | 0x03"));
        assert!(!check_bitor("(1 << 2) | 4"));

        // Dynamic variables, path constants, calls, unary ops, and non-bitwise ops are conservative None.
        assert!(!check_bitor("x | 1"));
        assert!(!check_bitor("1 | y"));
        assert!(!check_bitor("FLAG_A | FLAG_B"));
        assert!(!check_bitor("foo() | 0x02"));
        assert!(!check_bitor("(-1i32) | 0x02"));
        assert!(!check_bitor("(!0u32) | 0x02"));
        assert!(!check_bitor("(1 + 2) | 4"));

        // Shift overflow and cast truncation return None.
        assert_eq!(eval_const_bitmask(&parse_expr("1u128 << 128")), None);
        assert_eq!(eval_const_bitmask(&parse_expr("0x100u128 << 120")), None);
        assert_eq!(eval_const_bitmask(&parse_expr("256u32 as u8")), None);
        assert_eq!(eval_const_bitmask(&parse_expr("128u32 as i8")), None);
        assert_eq!(
            eval_const_bitmask(&parse_expr("1 as std::ffi::c_int")),
            None
        );
        assert_eq!(eval_const_bitmask(&parse_expr("1 as f32")), None);
        assert_eq!(eval_const_bitmask(&parse_expr("true")), None);

        // Excessive nesting depth fails conservatively without stack overflow.
        let mut expr = parse_expr("1u32");
        for _ in 0..=(MAX_AST_RECURSION_DEPTH + 1) {
            expr = syn::Expr::Paren(syn::ExprParen {
                attrs: Vec::new(),
                paren_token: Default::default(),
                expr: Box::new(expr),
            });
        }
        assert_eq!(eval_const_bitmask(&expr), None);
    }

    #[test]
    fn recognizes_disjoint_typed_constant_bitflag_paths_and_rejects_masks_duplicates_dynamics() {
        // Recognized typed constant-path bitflag chains (>= 2 segments, uniform prefix, distinct SCREAMING_SNAKE_CASE).
        assert!(check_bitor(
            "OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW"
        ));
        assert!(check_bitor(
            "ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS"
        ));
        assert!(check_bitor("PipeFlags::CLOEXEC | PipeFlags::NONBLOCK"));
        assert!(check_bitor("PollFlags::IN | PollFlags::OUT"));
        assert!(check_bitor("libc::O_RDONLY | libc::O_CLOEXEC"));
        assert!(check_bitor(
            "rustix::fs::OFlags::WRONLY | (rustix::fs::OFlags::CREATE | rustix::fs::OFlags::TRUNC)"
        ));
        assert!(check_bitor("::libc::O_RDONLY | ::libc::O_NONBLOCK"));

        // Rejected: duplicates in chain.
        assert!(!check_bitor("OFlags::CLOEXEC | OFlags::CLOEXEC"));
        assert!(!check_bitor(
            "OFlags::RDONLY | OFlags::CLOEXEC | OFlags::RDONLY"
        ));

        // Rejected: composite / mask constant names (exact or `_`-delimited component).
        for mask_case in [
            "OFlags::ALL | OFlags::CLOEXEC",
            "OFlags::EMPTY | OFlags::CLOEXEC",
            "OFlags::NONE | OFlags::CLOEXEC",
            "OFlags::DEFAULT | OFlags::CLOEXEC",
            "OFlags::DEFAULT_FLAGS | OFlags::CLOEXEC",
            "OFlags::MASK | OFlags::CLOEXEC",
            "OFlags::READ_MASK | OFlags::CLOEXEC",
            "libc::O_ACCMODE | libc::O_CLOEXEC",
            "OFlags::RWMODE | OFlags::CLOEXEC",
            "OFlags::FULL | OFlags::CLOEXEC",
            "OFlags::FULL_ACCESS | OFlags::CLOEXEC",
        ] {
            assert!(
                !check_bitor(mask_case),
                "must reject mask case: {mask_case}"
            );
        }

        // Rejected: unqualified 1-segment paths, dynamic/lowercase operands, mixed prefixes, calls, generics, leading-colon mismatch.
        for rejected_case in [
            "FOO | BAR",
            "flags | OFlags::NONBLOCK",
            "OFlags::NONBLOCK | flags",
            "OFlags::CLOEXEC | PipeFlags::NONBLOCK",
            "::libc::O_RDONLY | libc::O_CLOEXEC",
            "OFlags::empty() | OFlags::CLOEXEC",
            "OFlags::cloexec | OFlags::NONBLOCK",
            "OFlags::_HIDDEN | OFlags::CLOEXEC",
            "OFlags::<u32>::RDONLY | OFlags::<u32>::CLOEXEC",
            "<T as Trait>::FLAG_A | <T as Trait>::FLAG_B",
            "OFlags::RDONLY | 0x02",
        ] {
            assert!(
                !check_bitor(rejected_case),
                "must reject non-disjoint or non-typed-const case: {rejected_case}"
            );
        }

        // Excessive parenthesis nesting depth fails closed conservatively.
        let mut deep_lhs = parse_expr("OFlags::RDONLY");
        for _ in 0..=(MAX_AST_RECURSION_DEPTH + 1) {
            deep_lhs = syn::Expr::Paren(syn::ExprParen {
                attrs: Vec::new(),
                paren_token: Default::default(),
                expr: Box::new(deep_lhs),
            });
        }
        let rhs = parse_expr("OFlags::CLOEXEC");
        assert!(!is_disjoint_constant_bitor(&deep_lhs, &rhs));
    }
}
