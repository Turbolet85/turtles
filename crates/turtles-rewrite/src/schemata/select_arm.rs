//! Bounded selective descent into `tokio::select!` and `futures::select!` arm bodies (`v4-08`).

use proc_macro2::{TokenStream, TokenTree};
use syn::Token;
use syn::parse::{ParseStream, Parser};
use syn::spanned::Spanned;
use turtles_model::{MAX_DELIMITER_NESTING_DEPTH, OperatorFamily, SkipMetricCategory};

use super::collect::{ExprCtx, PlanCollector, WorkItem};
use crate::RewriteError;

struct SelectArmEntry {
    attrs: Vec<syn::Attribute>,
    pat: Option<syn::Pat>,
    body: syn::Expr,
    span: proc_macro2::Span,
}

fn is_supported_select_macro_path(path: &syn::Path) -> bool {
    if path.segments.len() != 2 {
        return false;
    }
    let first = &path.segments[0];
    let second = &path.segments[1];
    if !matches!(first.arguments, syn::PathArguments::None)
        || !matches!(second.arguments, syn::PathArguments::None)
    {
        return false;
    }
    (first.ident == "tokio" || first.ident == "futures") && second.ident == "select"
}

fn max_token_delimiter_depth(tokens: TokenStream) -> Option<usize> {
    let mut stack = vec![(tokens.into_iter(), 0usize)];
    let mut max_depth = 0usize;

    while let Some((mut iter, depth)) = stack.pop() {
        while let Some(tree) = iter.next() {
            if let TokenTree::Group(group) = tree {
                let next_depth = depth.saturating_add(1);
                if next_depth > MAX_DELIMITER_NESTING_DEPTH {
                    return None;
                }
                if next_depth > max_depth {
                    max_depth = next_depth;
                }
                stack.push((iter, depth));
                stack.push((group.stream().into_iter(), next_depth));
                break;
            }
        }
    }

    Some(max_depth)
}

fn expr_requires_comma(expr: &syn::Expr) -> bool {
    let is_block_like = matches!(
        expr,
        syn::Expr::Block(_)
            | syn::Expr::If(_)
            | syn::Expr::Match(_)
            | syn::Expr::Loop(_)
            | syn::Expr::While(_)
            | syn::Expr::ForLoop(_)
            | syn::Expr::Unsafe(_)
            | syn::Expr::TryBlock(_)
            | syn::Expr::Const(_)
            | syn::Expr::Async(_)
    ) || matches!(
        expr,
        syn::Expr::Macro(mac) if matches!(mac.mac.delimiter, syn::MacroDelimiter::Brace(_))
    );
    !is_block_like
}

fn peek_special_branch_ident(input: ParseStream<'_>) -> bool {
    if !input.peek2(Token![=>]) {
        return false;
    }
    let fork = input.fork();
    match fork.parse::<syn::Ident>() {
        Ok(ident) => ident == "complete" || ident == "default",
        Err(_) => false,
    }
}

fn parse_select_arms(input: ParseStream<'_>) -> syn::Result<Vec<SelectArmEntry>> {
    // Optional leading `biased;` directive.
    if input.peek2(Token![;]) {
        let fork = input.fork();
        if let Ok(ident) = fork.parse::<syn::Ident>()
            && ident == "biased"
        {
            let _biased: syn::Ident = input.parse()?;
            let _semi: Token![;] = input.parse()?;
        }
    }

    let mut arms = Vec::new();
    while !input.is_empty() {
        let attrs = input.call(syn::Attribute::parse_outer)?;
        let header_span = attrs
            .first()
            .map(Spanned::span)
            .unwrap_or_else(|| input.span());

        let pat = if input.peek(Token![else]) && input.peek2(Token![=>]) {
            let _else_tok: Token![else] = input.parse()?;
            let _arrow: Token![=>] = input.parse()?;
            None
        } else if peek_special_branch_ident(input) {
            let _kw: syn::Ident = input.parse()?;
            let _arrow: Token![=>] = input.parse()?;
            None
        } else {
            let pat = syn::Pat::parse_multi_with_leading_vert(input)?;
            let _eq: Token![=] = input.parse()?;
            let _fut: syn::Expr = input.parse()?;
            if input.peek(Token![,]) && input.peek2(Token![if]) {
                let _comma: Token![,] = input.parse()?;
                let _if_tok: Token![if] = input.parse()?;
                let _guard: syn::Expr = input.parse()?;
            } else if input.peek(Token![if]) {
                let _if_tok: Token![if] = input.parse()?;
                let _guard: syn::Expr = input.parse()?;
            }
            let _arrow: Token![=>] = input.parse()?;
            Some(pat)
        };

        let body: syn::Expr = input.parse()?;
        let arm_span = header_span.join(body.span()).unwrap_or_else(|| body.span());

        if expr_requires_comma(&body) {
            if !input.is_empty() {
                let _comma: Token![,] = input.parse()?;
            }
        } else if input.peek(Token![,]) {
            let _comma: Token![,] = input.parse()?;
        }

        arms.push(SelectArmEntry {
            attrs,
            pat,
            body,
            span: arm_span,
        });
    }

    if arms.is_empty() {
        return Err(input.error("select! macro must contain at least one arm"));
    }

    Ok(arms)
}

impl<'a, 'src> PlanCollector<'a, 'src> {
    pub(super) fn visit_select_macro(
        &mut self,
        mac: &syn::Macro,
        macro_span: proc_macro2::Span,
    ) -> Result<(), RewriteError> {
        if !is_supported_select_macro_path(&mac.path)
            || !self
                .config
                .registry
                .is_family_enabled(OperatorFamily::SelectArm)
            || mac.tokens.is_empty()
        {
            self.record_skip(SkipMetricCategory::Macro, macro_span);
            return Ok(());
        }

        let Some(token_depth) = max_token_delimiter_depth(mac.tokens.clone()) else {
            self.record_skip(SkipMetricCategory::Macro, macro_span);
            return Ok(());
        };
        let next_select_depth = self.select_depth.saturating_add(1);
        if next_select_depth.saturating_add(token_depth) > MAX_DELIMITER_NESTING_DEPTH {
            self.record_skip(SkipMetricCategory::Macro, macro_span);
            return Ok(());
        }

        let Ok(arms) = parse_select_arms.parse2(mac.tokens.clone()) else {
            self.record_skip(SkipMetricCategory::Macro, macro_span);
            return Ok(());
        };

        for arm in arms {
            if self.record_test_exclusion(&arm.attrs)
                || self.record_inactive_cfg_exclusion(&arm.attrs, arm.span)
            {
                continue;
            }
            self.const_env.push_block_scope();
            if let Some(pat) = &arm.pat {
                self.const_env.poison_pat_bindings(pat);
            }
            self.select_depth = next_select_depth;
            let res = {
                let mut sub = PlanCollector {
                    state: &mut *self.state,
                    worklist: vec![WorkItem::Expr(&arm.body, ExprCtx::STMT_OR_ARM_START)],
                };
                sub.drain_worklist()
            };
            self.select_depth = next_select_depth.saturating_sub(1);
            self.const_env.pop_scope();
            res?;
        }

        Ok(())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use turtles_model::{HostCfg, MAX_DELIMITER_NESTING_DEPTH, OperatorFamily, WorkspaceRelPath};

    use super::{is_supported_select_macro_path, max_token_delimiter_depth};
    use crate::SourceFile;
    use crate::operators::{OperatorKind, OperatorRegistry};
    use crate::schemata::{RewriteConfig, rewrite_file};

    fn src(code: &str) -> SourceFile {
        let rel = WorkspaceRelPath::try_from("src/lib.rs").unwrap();
        SourceFile::from_text(rel, code.to_owned()).unwrap()
    }

    #[test]
    fn supported_select_macro_path_matches_exact_two_segment_paths() {
        for ok in [
            "tokio::select",
            "::tokio::select",
            "futures::select",
            "::futures::select",
        ] {
            let p: syn::Path = syn::parse_str(ok).unwrap();
            assert!(is_supported_select_macro_path(&p), "must match {ok}");
        }
        for bad in [
            "select",
            "my_tokio::select",
            "tokio::select_biased",
            "a::tokio::select",
            "tokio::<u8>::select",
            "futures::select::<u8>",
        ] {
            let p: syn::Path = syn::parse_str(bad).unwrap();
            assert!(!is_supported_select_macro_path(&p), "must reject {bad}");
        }
    }

    #[test]
    fn select_arm_descends_into_tokio_and_futures_arms_in_stmt_and_expr_positions() {
        let linux_cfg = HostCfg::parse_rustc_print_cfg(
            "unix\ntarget_os=\"linux\"\ntarget_family=\"unix\"\ntarget_arch=\"x86_64\"\n",
        );
        let code = r#"
pub fn run_selects(flag: bool, a: i32, b: i32) -> i32 {
    let mut acc = 0;
    tokio::select! {
        biased;
        v = make_fut(a + 100), if a > 0 => {
            acc += v + 1;
            let _u = unsafe { v + 99 };
            let _c = const { 1 + 2 };
        }
        #[cfg(test)]
        _ = test_fut() => { acc += 10; }
        #[cfg(windows)]
        _ = win_fut() => { acc += 20; }
        else => acc += 2,
    };

    let picked = ::futures::select! {
        x = next_val(b * 2) => {
            tokio::select! {
                y = inner_fut() => x + y,
                else => 0,
            }
        }
        complete => b - 1,
        default => a * 3,
    };

    if flag { acc + picked } else { picked }
}
"#;
        let source = src(code);
        let mut cfg = RewriteConfig::new("demo").with_host_cfg(linux_cfg);
        cfg.registry = OperatorRegistry::default_v1().with_enabled_families(
            [
                OperatorFamily::SelectArm,
                OperatorFamily::Arithmetic,
                OperatorFamily::CompoundAssign,
                OperatorFamily::Comparison,
            ]
            .into_iter()
            .collect(),
        );
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

        // Future (`a + 100`, `b * 2`) and guard (`a > 0`) MUST NOT be mutated!
        assert!(
            !out.active_sites
                .iter()
                .any(|s| s.operator == OperatorKind::Gt),
            "guard `a > 0` must not be mutated"
        );
        assert!(
            !out.active_sites
                .iter()
                .any(|s| s.normalized_ast_context.contains("100")),
            "future expr `a + 100` must not be mutated"
        );
        // Bodies after `=>` MUST be mutated (`v + 1`, `acc += ...`, nested `x + y`, `b - 1`, `a * 3`).
        assert!(
            out.active_sites
                .iter()
                .any(|s| s.normalized_ast_context == "v + 1")
        );
        assert!(
            out.active_sites
                .iter()
                .any(|s| s.normalized_ast_context == "x + y")
        );
        assert!(
            out.active_sites
                .iter()
                .any(|s| s.normalized_ast_context == "b - 1")
        );
        assert!(
            out.active_sites
                .iter()
                .any(|s| s.normalized_ast_context == "a * 3")
        );
        // Default `unsafe` and `const` skips preserved inside arm bodies; test & inactive cfg arms honored.
        assert_eq!(out.skip_breakdown().unsafe_sites, 1);
        assert_eq!(out.skip_breakdown().const_items, 1);
        assert_eq!(out.skip_breakdown().inactive_cfg, 1);
        assert_eq!(out.excluded_test_items(), 1);
        assert_eq!(out.skip_breakdown().macro_sites, 0);
        assert_eq!(
            out.rewritten_source.bytes().filter(|&b| b == b'\n').count(),
            code.bytes().filter(|&b| b == b'\n').count()
        );
        syn::parse_file(&out.rewritten_source).expect("rewritten select! arms parse");

        // Disabling SelectArm turns both outer `select!` macros into Macro skips.
        let mut disabled_cfg = RewriteConfig::new("demo");
        disabled_cfg.registry = OperatorRegistry::default_v1()
            .with_enabled_families([OperatorFamily::Arithmetic].into_iter().collect());
        let mut id2 = 1;
        let out_disabled = rewrite_file(&source, &disabled_cfg, &mut id2, None).unwrap();
        assert_eq!(out_disabled.skip_breakdown().macro_sites, 2);
        assert!(
            !out_disabled
                .active_sites
                .iter()
                .any(|s| s.normalized_ast_context == "v + 1")
        );
    }

    #[test]
    fn malformed_empty_unsupported_and_over_nested_select_macros_fail_closed_to_macro_skip() {
        let code = r#"
pub fn bad_macros(x: i32) {
    tokio::select! {}
    tokio::select! { biased; }
    tokio::select! { not valid syntax @@@ }
    tokio::select! { a = f() => x + 1 b = g() => x + 2 }
    custom::select! { a = f() => x + 1 }
    println!("{}", x + 1);
}
"#;
        let source = src(code);
        let mut cfg = RewriteConfig::new("demo");
        cfg.registry = OperatorRegistry::default_v1().with_enabled_families(
            [OperatorFamily::SelectArm, OperatorFamily::Arithmetic]
                .into_iter()
                .collect(),
        );
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

        assert!(out.active_sites.is_empty());
        assert_eq!(out.skip_breakdown().macro_sites, 6);

        // Over-depth (>128) delimiter token stream fails closed.
        let mut deep = String::new();
        for _ in 0..=MAX_DELIMITER_NESTING_DEPTH {
            deep.push('(');
        }
        deep.push('1');
        for _ in 0..=MAX_DELIMITER_NESTING_DEPTH {
            deep.push(')');
        }
        let tokens: proc_macro2::TokenStream = deep.parse().unwrap();
        assert_eq!(max_token_delimiter_depth(tokens), None);
    }

    #[test]
    fn select_arm_pattern_binding_poisons_outer_const_bitflag() {
        let code = r#"
const FLAG_A: u32 = 0x01;
const FLAG_B: u32 = 0x02;

pub fn select_shadow() -> u32 {
    let ok = FLAG_A | FLAG_B;
    let shadowed = tokio::select! {
        FLAG_A = fut() => FLAG_A | FLAG_B,
        else => 0,
    };
    ok + shadowed
}
"#;
        let source = src(code);
        let mut cfg = RewriteConfig::new("demo");
        cfg.registry = OperatorRegistry::default_v1().with_enabled_families(
            [OperatorFamily::SelectArm, OperatorFamily::Bitwise]
                .into_iter()
                .collect(),
        );
        let mut next_id = 1;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();

        // Outer `FLAG_A | FLAG_B` suppresses `^` (1 site: `&`, 1 disjoint_bitflag skip).
        // Inner arm binds `FLAG_A`, poisoning it, so inner `FLAG_A | FLAG_B` keeps BOTH `&` and `^` (2 sites).
        assert_eq!(out.skip_breakdown().disjoint_bitflag, 1);
        assert_eq!(out.active_sites.len(), 3);
    }
}
