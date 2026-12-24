//! Attribute predicates, expression guards, and iterative const-context skip scanning.

use turtles_model::{CfgEval, HostCfg, MAX_DELIMITER_NESTING_DEPTH};

use crate::operators::OperatorKind;

pub(super) fn extract_path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    for attr in attrs {
        if attr.path().is_ident("path")
            && let syn::Meta::NameValue(nv) = &attr.meta
            && let syn::Expr::Lit(expr_lit) = &nv.value
            && let syn::Lit::Str(lit_str) = &expr_lit.lit
        {
            return Some(lit_str.value());
        }
    }
    None
}

/// Returns `true` if `attrs` marks a test item or test-only configuration (`#[test]`,
/// `#[cfg(test)]`, `#[cfg_attr(..., test)]`, etc.), while leaving `#[cfg(not(test))]` active.
pub(super) fn has_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(is_test_attr)
}

fn path_ends_with_test(path: &syn::Path) -> bool {
    matches!(path.segments.last(), Some(seg) if seg.ident == "test")
}

fn ignore_nested_meta(_meta: syn::meta::ParseNestedMeta<'_>) -> syn::Result<()> {
    Ok(())
}

fn drain_meta_payload(meta: &syn::meta::ParseNestedMeta<'_>) {
    if meta.input.peek(syn::Token![=]) {
        if let Ok(value) = meta.value() {
            let _ = value.parse::<syn::Expr>();
        }
    } else if meta.input.peek(syn::token::Paren) {
        let _ = meta.parse_nested_meta(ignore_nested_meta);
    }
}

fn is_test_attr(attr: &syn::Attribute) -> bool {
    let path = attr.path();
    if path_ends_with_test(path) {
        return true;
    }

    if path.is_ident("cfg") {
        let mut is_cfg_test = false;
        let _ = attr.parse_nested_meta(|meta| {
            if cfg_meta_mentions_test(&meta) {
                is_cfg_test = true;
            }
            Ok(())
        });
        return is_cfg_test;
    }

    if path.is_ident("cfg_attr") {
        let mut arg_index = 0usize;
        let mut has_applied_test = false;
        let _ = attr.parse_nested_meta(|meta| {
            if arg_index > 0 && path_ends_with_test(&meta.path) {
                has_applied_test = true;
            }
            // Drain any nested list/value so subsequent top-level `cfg_attr` arguments parse cleanly.
            drain_meta_payload(&meta);
            arg_index += 1;
            Ok(())
        });
        return has_applied_test;
    }

    false
}

fn cfg_meta_mentions_test(meta: &syn::meta::ParseNestedMeta<'_>) -> bool {
    if meta.path.is_ident("test") {
        return true;
    }
    if meta.path.is_ident("not") {
        // Consume `not(...)` without treating `cfg(not(test))` as a test item.
        let _ = meta.parse_nested_meta(ignore_nested_meta);
        return false;
    }
    if meta.path.is_ident("all") || meta.path.is_ident("any") {
        let mut found = false;
        let _ = meta.parse_nested_meta(|inner| {
            if cfg_meta_mentions_test(&inner) {
                found = true;
            }
            Ok(())
        });
        return found;
    }
    drain_meta_payload(meta);
    false
}

pub(super) fn has_inactive_host_cfg(attrs: &[syn::Attribute], host_cfg: Option<&HostCfg>) -> bool {
    let Some(host_cfg) = host_cfg else {
        return false;
    };
    attrs
        .iter()
        .filter(|attr| attr.path().is_ident("cfg"))
        .any(|attr| eval_cfg_attr(attr, host_cfg).is_definitely_inactive())
}

fn eval_cfg_attr(attr: &syn::Attribute, host_cfg: &HostCfg) -> CfgEval {
    let mut results = Vec::new();
    let parsed = attr.parse_nested_meta(|meta| {
        results.push(eval_cfg_meta(&meta, host_cfg, 0)?);
        Ok(())
    });
    match parsed {
        Ok(()) if results.len() == 1 => results[0],
        _ => CfgEval::Unknown,
    }
}

fn eval_cfg_meta(
    meta: &syn::meta::ParseNestedMeta<'_>,
    host_cfg: &HostCfg,
    depth: usize,
) -> syn::Result<CfgEval> {
    if depth >= MAX_DELIMITER_NESTING_DEPTH {
        return Err(meta.error("cfg predicate nesting depth exceeded"));
    }

    if meta.path.is_ident("all") && meta.input.peek(syn::token::Paren) {
        let mut items = Vec::new();
        meta.parse_nested_meta(|inner| {
            items.push(eval_cfg_meta(&inner, host_cfg, depth + 1)?);
            Ok(())
        })?;
        return Ok(CfgEval::all(items));
    }

    if meta.path.is_ident("any") && meta.input.peek(syn::token::Paren) {
        let mut items = Vec::new();
        meta.parse_nested_meta(|inner| {
            items.push(eval_cfg_meta(&inner, host_cfg, depth + 1)?);
            Ok(())
        })?;
        return Ok(CfgEval::any(items));
    }

    if meta.path.is_ident("not") && meta.input.peek(syn::token::Paren) {
        let mut items = Vec::new();
        meta.parse_nested_meta(|inner| {
            items.push(eval_cfg_meta(&inner, host_cfg, depth + 1)?);
            Ok(())
        })?;
        return Ok(if items.len() == 1 {
            items[0].not()
        } else {
            CfgEval::Unknown
        });
    }

    if meta.input.peek(syn::Token![=]) {
        let value = meta.value()?;
        let expr: syn::Expr = value.parse()?;
        if let Some(key) = meta.path.get_ident()
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(lit_str),
                ..
            }) = expr
        {
            return Ok(host_cfg.eval_key_value(&key.to_string(), &lit_str.value()));
        }
        return Ok(CfgEval::Unknown);
    }

    if meta.input.peek(syn::token::Paren) {
        meta.parse_nested_meta(ignore_nested_meta)?;
        return Ok(CfgEval::Unknown);
    }

    if let Some(ident) = meta.path.get_ident() {
        return Ok(host_cfg.eval_flag(&ident.to_string()));
    }

    Ok(CfgEval::Unknown)
}

pub(super) fn expr_attrs(expr: &syn::Expr) -> &[syn::Attribute] {
    match expr {
        syn::Expr::Array(e) => &e.attrs,
        syn::Expr::Assign(e) => &e.attrs,
        syn::Expr::Async(e) => &e.attrs,
        syn::Expr::Await(e) => &e.attrs,
        syn::Expr::Binary(e) => &e.attrs,
        syn::Expr::Block(e) => &e.attrs,
        syn::Expr::Break(e) => &e.attrs,
        syn::Expr::Call(e) => &e.attrs,
        syn::Expr::Cast(e) => &e.attrs,
        syn::Expr::Closure(e) => &e.attrs,
        syn::Expr::Const(e) => &e.attrs,
        syn::Expr::Continue(e) => &e.attrs,
        syn::Expr::Field(e) => &e.attrs,
        syn::Expr::ForLoop(e) => &e.attrs,
        syn::Expr::Group(e) => &e.attrs,
        syn::Expr::If(e) => &e.attrs,
        syn::Expr::Index(e) => &e.attrs,
        syn::Expr::Infer(e) => &e.attrs,
        syn::Expr::Let(e) => &e.attrs,
        syn::Expr::Lit(e) => &e.attrs,
        syn::Expr::Loop(e) => &e.attrs,
        syn::Expr::Macro(e) => &e.attrs,
        syn::Expr::Match(e) => &e.attrs,
        syn::Expr::MethodCall(e) => &e.attrs,
        syn::Expr::Paren(e) => &e.attrs,
        syn::Expr::Path(e) => &e.attrs,
        syn::Expr::Range(e) => &e.attrs,
        syn::Expr::RawAddr(e) => &e.attrs,
        syn::Expr::Reference(e) => &e.attrs,
        syn::Expr::Repeat(e) => &e.attrs,
        syn::Expr::Return(e) => &e.attrs,
        syn::Expr::Struct(e) => &e.attrs,
        syn::Expr::Try(e) => &e.attrs,
        syn::Expr::TryBlock(e) => &e.attrs,
        syn::Expr::Tuple(e) => &e.attrs,
        syn::Expr::Unary(e) => &e.attrs,
        syn::Expr::Unsafe(e) => &e.attrs,
        syn::Expr::While(e) => &e.attrs,
        syn::Expr::Yield(e) => &e.attrs,
        _ => &[],
    }
}

/// Iteratively checks whether `expr` is an `Expr::Let` or a `&&`-chain containing an `Expr::Let`.
pub(super) fn is_let_chain_operand(root: &syn::Expr) -> bool {
    let mut stack = vec![root];
    while let Some(expr) = stack.pop() {
        match expr {
            syn::Expr::Let(_) => return true,
            syn::Expr::Binary(bin) if matches!(bin.op, syn::BinOp::And(_)) => {
                stack.push(&bin.left);
                stack.push(&bin.right);
            }
            syn::Expr::Group(group) => stack.push(&group.expr),
            syn::Expr::Paren(paren) => stack.push(&paren.expr),
            _ => {}
        }
    }
    false
}

/// Guards `UnaryNeg` deletion on positive integer literals matching a signed-integer
/// minimum boundary so `let __turtles_v = <lit>;` never triggers `literal out of range`.
pub(super) fn is_signed_min_int_literal(mut expr: &syn::Expr) -> bool {
    loop {
        match expr {
            syn::Expr::Group(g) => expr = &g.expr,
            syn::Expr::Paren(p) => expr = &p.expr,
            syn::Expr::Lit(expr_lit) => {
                if let syn::Lit::Int(lit_int) = &expr_lit.lit {
                    return matches!(
                        lit_int.base10_digits(),
                        "128"
                            | "32768"
                            | "2147483648"
                            | "9223372036854775808"
                            | "170141183460469231731687303715884105728"
                    );
                }
                return false;
            }
            _ => return false,
        }
    }
}

pub(super) fn is_non_switchable_pat_lit(pat_lit: &syn::PatLit) -> bool {
    match &pat_lit.lit {
        syn::Lit::Bool(_) => true,
        syn::Lit::Int(lit_int) => lit_int.base10_digits().starts_with('-'),
        syn::Lit::Float(lit_float) => lit_float.base10_digits().starts_with('-'),
        _ => false,
    }
}

/// Iteratively checks whether a const expression contains any operator, boolean literal,
/// or non-switchable construct that would otherwise be a mutation candidate.
pub(super) fn const_expr_has_skip_candidate(root: &syn::Expr) -> bool {
    let mut stack: Vec<&syn::Expr> = vec![root];
    while let Some(expr) = stack.pop() {
        if const_expr_step(expr, &mut stack) {
            return true;
        }
    }
    false
}

fn const_expr_step<'a>(expr: &'a syn::Expr, stack: &mut Vec<&'a syn::Expr>) -> bool {
    match expr {
        syn::Expr::Binary(bin) => {
            if OperatorKind::from_syn_bin_op(&bin.op).is_some() {
                return true;
            }
            stack.push(&bin.left);
            stack.push(&bin.right);
            false
        }
        syn::Expr::Unary(un) => {
            if OperatorKind::from_syn_un_op(&un.op).is_some() {
                return true;
            }
            stack.push(&un.expr);
            false
        }
        syn::Expr::Lit(expr_lit) => matches!(expr_lit.lit, syn::Lit::Bool(_)),
        syn::Expr::Macro(_) | syn::Expr::Range(_) | syn::Expr::RawAddr(_) | syn::Expr::Const(_) => {
            true
        }
        syn::Expr::Block(b) => const_block_has_skip_candidate(&b.block, stack),
        other => {
            push_const_expr_children(other, stack);
            false
        }
    }
}

fn const_block_has_skip_candidate<'a>(
    block: &'a syn::Block,
    stack: &mut Vec<&'a syn::Expr>,
) -> bool {
    for stmt in &block.stmts {
        match stmt {
            syn::Stmt::Expr(e, _) => stack.push(e),
            syn::Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    stack.push(&init.expr);
                    stack.extend(init.diverge.iter().map(|(_, d)| d.as_ref()));
                }
            }
            syn::Stmt::Macro(_) => return true,
            syn::Stmt::Item(_) => {}
        }
    }
    false
}

fn push_block_expr_stmts<'a>(block: &'a syn::Block, stack: &mut Vec<&'a syn::Expr>) {
    for stmt in &block.stmts {
        if let syn::Stmt::Expr(se, _) = stmt {
            stack.push(se);
        }
    }
}

fn push_const_expr_children<'a>(expr: &'a syn::Expr, stack: &mut Vec<&'a syn::Expr>) {
    match expr {
        syn::Expr::Paren(e) => stack.push(&e.expr),
        syn::Expr::Group(e) => stack.push(&e.expr),
        syn::Expr::Cast(e) => stack.push(&e.expr),
        syn::Expr::Reference(e) => stack.push(&e.expr),
        syn::Expr::Field(e) => stack.push(&e.base),
        syn::Expr::Index(e) => {
            stack.push(&e.expr);
            stack.push(&e.index);
        }
        syn::Expr::Call(e) => {
            stack.push(&e.func);
            stack.extend(e.args.iter());
        }
        syn::Expr::MethodCall(e) => {
            stack.push(&e.receiver);
            stack.extend(e.args.iter());
        }
        syn::Expr::Array(e) => stack.extend(e.elems.iter()),
        syn::Expr::Repeat(e) => {
            stack.push(&e.expr);
            stack.push(&e.len);
        }
        syn::Expr::Tuple(e) => stack.extend(e.elems.iter()),
        syn::Expr::If(e) => {
            stack.push(&e.cond);
            push_block_expr_stmts(&e.then_branch, stack);
            stack.extend(e.else_branch.iter().map(|(_, branch)| branch.as_ref()));
        }
        syn::Expr::Match(e) => {
            stack.push(&e.expr);
            stack.extend(e.arms.iter().map(|arm| arm.body.as_ref()));
        }
        syn::Expr::Struct(e) => {
            stack.extend(e.fields.iter().map(|field| &field.expr));
            stack.extend(e.rest.as_deref());
        }
        syn::Expr::Assign(e) => {
            stack.push(&e.left);
            stack.push(&e.right);
        }
        syn::Expr::Try(e) => stack.push(&e.expr),
        syn::Expr::Unsafe(e) => push_block_expr_stmts(&e.block, stack),
        _ => {}
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use turtles_model::HostCfg;

    use super::{const_expr_has_skip_candidate, has_inactive_host_cfg, has_test_attr};

    #[test]
    fn const_expr_has_skip_candidate_covers_all_expr_variants() {
        let positive_cases = [
            "1 + 2",
            "!true",
            "-1",
            "true",
            "mac!()",
            "0..4",
            "&raw const X",
            "const { 1 }",
            "{ let x = 1 + 2; x }",
            "{ let Some(x) = y else { panic!() }; x }",
            "{ mac!(); 1 }",
            "(1 + 2)",
            "(1 + 2) as usize",
            "&(1 + 2)",
            "s.field_base(1 + 2).x",
            "arr[1 + 2]",
            "f(1 + 2)",
            "[1 + 2]",
            "[0; 1 + 2]",
            "(0, 1 + 2)",
            "if true { 1 } else { 2 }",
            "if c { 1 + 2 } else { 3 }",
            "if c { 1 } else { 2 + 3 }",
            "match x { _ => 1 + 2 }",
            "S { a: 1 + 2, ..base }",
            "S { a: 1, ..f(2 + 3) }",
            "x = 1 + 2",
            "f(1 + 2)?",
            "unsafe { 1 + 2 }",
            "*(&1 + &2)",
        ];
        for expr_src in positive_cases {
            let expr: syn::Expr = syn::parse_str(expr_src).expect(expr_src);
            assert!(
                const_expr_has_skip_candidate(&expr),
                "expected skip candidate for {expr_src}"
            );
        }

        let negative_cases = [
            "42",
            "N",
            "{ fn inner() {} let x = 1; x }",
            "S { a: 1, ..base }",
            "if c { 1 } else { 2 }",
            "match x { _ => 1 }",
            "unsafe { 1 }",
            "*p",
        ];
        for expr_src in negative_cases {
            let expr: syn::Expr = syn::parse_str(expr_src).expect(expr_src);
            assert!(
                !const_expr_has_skip_candidate(&expr),
                "expected no skip candidate for {expr_src}"
            );
        }
    }

    #[test]
    fn test_attr_detection_handles_cfg_combinators_and_cfg_attr_variants() {
        let check = |src_item: &str| -> bool {
            let item: syn::ItemFn = syn::parse_str(src_item).expect(src_item);
            has_test_attr(&item.attrs)
        };

        assert!(check("#[test] fn f() {}"));
        assert!(check("#[core::prelude::v1::test] fn f() {}"));
        assert!(check("#[cfg(test)] fn f() {}"));
        assert!(check("#[cfg(all(unix, test))] fn f() {}"));
        assert!(check("#[cfg(any(feature = \"x\", test))] fn f() {}"));
        assert!(check("#[cfg_attr(target_os = \"linux\", test)] fn f() {}"));
        assert!(check("#[cfg_attr(all(unix), test)] fn f() {}"));

        assert!(!check("#[cfg(not(test))] fn f() {}"));
        assert!(!check("#[cfg(feature = \"x\")] fn f() {}"));
        assert!(!check("#[cfg(target_os = \"linux\")] fn f() {}"));
        assert!(!check("#[cfg(custom(nested))] fn f() {}"));
        assert!(!check("#[cfg_attr(all(unix), allow(dead_code))] fn f() {}"));
        assert!(!check("#[allow(dead_code)] fn f() {}"));
    }

    #[test]
    fn inactive_host_cfg_uses_kleene_logic_and_fails_open_on_unknown() {
        let linux = HostCfg::parse_rustc_print_cfg(
            "unix\ntarget_os=\"linux\"\ntarget_family=\"unix\"\ntarget_arch=\"x86_64\"\n",
        );
        let is_inactive = |src_item: &str| -> bool {
            let item: syn::ItemFn = syn::parse_str(src_item).expect(src_item);
            has_inactive_host_cfg(&item.attrs, Some(&linux))
        };

        // Definitely inactive on Linux.
        assert!(is_inactive("#[cfg(windows)] fn f() {}"));
        assert!(is_inactive("#[cfg(target_os = \"macos\")] fn f() {}"));
        assert!(is_inactive("#[cfg(not(unix))] fn f() {}"));
        assert!(is_inactive("#[cfg(not(target_os = \"linux\"))] fn f() {}"));
        assert!(is_inactive(
            "#[cfg(all(windows, feature = \"serde\"))] fn f() {}"
        ));
        assert!(is_inactive(
            "#[cfg(any(windows, target_os = \"macos\"))] fn f() {}"
        ));
        assert!(is_inactive(
            "#[cfg(unix)] #[cfg(target_os = \"macos\")] fn f() {}"
        ));

        // Active or fail-open on unknown/dynamic predicates.
        assert!(!is_inactive("#[cfg(unix)] fn f() {}"));
        assert!(!is_inactive("#[cfg(not(windows))] fn f() {}"));
        assert!(!is_inactive("#[cfg(target_os = \"linux\")] fn f() {}"));
        assert!(!is_inactive("#[cfg(feature = \"serde\")] fn f() {}"));
        assert!(!is_inactive("#[cfg(not(feature = \"serde\"))] fn f() {}"));
        assert!(!is_inactive(
            "#[cfg(all(unix, feature = \"serde\"))] fn f() {}"
        ));
        assert!(!is_inactive(
            "#[cfg(any(windows, feature = \"serde\"))] fn f() {}"
        ));
        assert!(!is_inactive("#[cfg(debug_assertions)] fn f() {}"));
        assert!(!is_inactive("#[cfg(custom_flag)] fn f() {}"));
        assert!(!is_inactive("#[cfg(custom(nested))] fn f() {}"));
        assert!(!is_inactive(
            "#[cfg_attr(windows, allow(dead_code))] fn f() {}"
        ));

        // None host_cfg disables inactive cfg filtering cleanly.
        let win_fn: syn::ItemFn = syn::parse_str("#[cfg(windows)] fn f() {}").unwrap();
        assert!(!has_inactive_host_cfg(&win_fn.attrs, None));
    }

    #[test]
    fn inactive_host_cfg_evaluates_features_and_preserves_test_precedence() {
        let with_alpha = HostCfg::parse_rustc_print_cfg(
            "unix\ntarget_os=\"linux\"\ntarget_family=\"unix\"\ntarget_arch=\"x86_64\"\n",
        )
        .with_active_features(std::collections::BTreeSet::from(["alpha".to_owned()]));

        let is_inactive = |src_item: &str| -> bool {
            let item: syn::ItemFn = syn::parse_str(src_item).expect(src_item);
            has_inactive_host_cfg(&item.attrs, Some(&with_alpha))
        };
        let is_test = |src_item: &str| -> bool {
            let item: syn::ItemFn = syn::parse_str(src_item).expect(src_item);
            has_test_attr(&item.attrs)
        };

        // Direct and negated feature predicates.
        assert!(!is_inactive("#[cfg(feature = \"alpha\")] fn f() {}"));
        assert!(is_inactive("#[cfg(feature = \"beta\")] fn f() {}"));
        assert!(is_inactive("#[cfg(not(feature = \"alpha\"))] fn f() {}"));
        assert!(!is_inactive("#[cfg(not(feature = \"beta\"))] fn f() {}"));

        // Compound boolean expressions with Kleene fail-open unknown atoms.
        assert!(is_inactive(
            "#[cfg(all(unix, feature = \"beta\"))] fn f() {}"
        ));
        assert!(!is_inactive(
            "#[cfg(all(unix, feature = \"alpha\"))] fn f() {}"
        ));
        assert!(!is_inactive(
            "#[cfg(any(feature = \"beta\", feature = \"alpha\"))] fn f() {}"
        ));
        assert!(is_inactive(
            "#[cfg(any(feature = \"beta\", windows))] fn f() {}"
        ));
        assert!(!is_inactive(
            "#[cfg(any(feature = \"beta\", custom_flag))] fn f() {}"
        ));
        assert!(!is_inactive(
            "#[cfg(all(feature = \"alpha\", debug_assertions))] fn f() {}"
        ));
        assert!(is_inactive(
            "#[cfg(all(feature = \"beta\", debug_assertions))] fn f() {}"
        ));

        // Compound `test` precedence: `test` items are classified as test items,
        // while `not(test)` stays eligible for inactive-feature skipping.
        assert!(is_test("#[cfg(all(test, feature = \"beta\"))] fn f() {}"));
        assert!(is_test("#[cfg(any(test, feature = \"beta\"))] fn f() {}"));
        assert!(is_test("#[cfg(feature = \"beta\")] #[cfg(test)] fn f() {}"));
        assert!(!is_test(
            "#[cfg(all(not(test), feature = \"beta\"))] fn f() {}"
        ));
        assert!(is_inactive(
            "#[cfg(all(not(test), feature = \"beta\"))] fn f() {}"
        ));
        assert!(!is_inactive(
            "#[cfg(all(not(test), feature = \"alpha\"))] fn f() {}"
        ));
    }
}
