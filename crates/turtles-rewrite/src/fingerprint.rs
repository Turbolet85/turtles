//! Deterministic, line-independent AST+BLAKE3 structural site fingerprinting.

use std::collections::BTreeMap;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use turtles_model::{Fingerprint, SiteFingerprintInput, compute_site_fingerprint};

/// Current schema version baked into every mutant site fingerprint.
pub const FINGERPRINT_VERSION: u32 = 1;

/// Iteratively normalizes a `proc_macro2::TokenStream` into canonical single-space token text,
/// stripping all spans, comments, punctuation spacing differences, and arbitrary formatting.
pub fn normalize_ast_context(tokens: TokenStream) -> String {
    enum Work {
        Iter(proc_macro2::token_stream::IntoIter),
        Close(&'static str),
    }

    let mut out = String::new();
    let mut stack = vec![Work::Iter(tokens.into_iter())];

    while let Some(top) = stack.last_mut() {
        match top {
            Work::Close(delim) => {
                push_token(&mut out, delim);
                stack.pop();
            }
            Work::Iter(iter) => match iter.next() {
                Some(TokenTree::Group(group)) => {
                    let (open, close) = match group.delimiter() {
                        Delimiter::Parenthesis => (Some("("), Some(")")),
                        Delimiter::Bracket => (Some("["), Some("]")),
                        Delimiter::Brace => (Some("{"), Some("}")),
                        Delimiter::None => (None, None),
                    };
                    if let Some(open) = open {
                        push_token(&mut out, open);
                    }
                    if let Some(close) = close {
                        stack.push(Work::Close(close));
                    }
                    stack.push(Work::Iter(group.stream().into_iter()));
                }
                Some(TokenTree::Ident(ident)) => {
                    push_token(&mut out, &ident.to_string());
                }
                Some(TokenTree::Punct(punct)) => {
                    // Emit each punctuation char independently of `Spacing` so
                    // formatting differences like `a&&!b` vs `a && !b` normalize identically.
                    let mut buf = [0u8; 4];
                    let s = punct.as_char().encode_utf8(&mut buf);
                    push_token(&mut out, s);
                }
                Some(TokenTree::Literal(lit)) => {
                    push_token(&mut out, &lit.to_string());
                }
                None => {
                    stack.pop();
                }
            },
        }
    }

    out
}

fn push_token(out: &mut String, token: &str) {
    if !out.is_empty() {
        out.push(' ');
    }
    out.push_str(token);
}

/// Formats a canonical, whitespace- and line-independent `Item::Impl` path segment
/// (e.g. `"Foo"` for inherent impls or `"<Foo as Display>"` for trait impls).
pub fn format_impl_path_segment(item_impl: &syn::ItemImpl) -> String {
    let self_ty = format_syn_type(&item_impl.self_ty);
    if let Some((trait_path, _)) = &item_impl.trait_ {
        let trait_str = format_syn_path(trait_path);
        format!("<{self_ty} as {trait_str}>")
    } else {
        self_ty
    }
}

fn format_syn_path(path: &syn::Path) -> String {
    let mut out = String::new();
    if path.leading_colon.is_some() {
        out.push_str("::");
    }
    for (idx, seg) in path.segments.iter().enumerate() {
        if idx > 0 {
            out.push_str("::");
        }
        out.push_str(&seg.ident.to_string());
        if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
            out.push('<');
            for (arg_idx, arg) in args.args.iter().enumerate() {
                if arg_idx > 0 {
                    out.push(',');
                }
                match arg {
                    syn::GenericArgument::Type(ty) => out.push_str(&format_syn_type(ty)),
                    syn::GenericArgument::Lifetime(lt) => {
                        out.push('\'');
                        out.push_str(&lt.ident.to_string());
                    }
                    syn::GenericArgument::Const(_) => out.push('_'),
                    syn::GenericArgument::AssocType(assoc) => {
                        out.push_str(&assoc.ident.to_string());
                        out.push('=');
                        out.push_str(&format_syn_type(&assoc.ty));
                    }
                    _ => out.push('_'),
                }
            }
            out.push('>');
        }
    }
    out
}

fn format_syn_type(root: &syn::Type) -> String {
    enum Step<'a> {
        Type(&'a syn::Type),
        Literal(&'static str),
        Path(&'a syn::Path),
    }

    let mut out = String::new();
    let mut stack = vec![Step::Type(root)];

    while let Some(step) = stack.pop() {
        match step {
            Step::Literal(text) => out.push_str(text),
            Step::Path(path) => out.push_str(&format_syn_path(path)),
            Step::Type(ty) => match ty {
                syn::Type::Path(tp) => {
                    if let Some(qself) = &tp.qself {
                        stack.push(Step::Path(&tp.path));
                        stack.push(Step::Literal(">::"));
                        stack.push(Step::Type(&qself.ty));
                        stack.push(Step::Literal("<"));
                    } else {
                        stack.push(Step::Path(&tp.path));
                    }
                }
                syn::Type::Reference(tr) => {
                    stack.push(Step::Type(&tr.elem));
                    if tr.mutability.is_some() {
                        stack.push(Step::Literal("mut "));
                    }
                    stack.push(Step::Literal("&"));
                }
                syn::Type::Ptr(tp) => {
                    stack.push(Step::Type(&tp.elem));
                    match tp.mutability {
                        syn::PointerMutability::Mut(_) => stack.push(Step::Literal("*mut ")),
                        syn::PointerMutability::Const(_) => stack.push(Step::Literal("*const ")),
                    }
                }
                syn::Type::Slice(ts) => {
                    stack.push(Step::Literal("]"));
                    stack.push(Step::Type(&ts.elem));
                    stack.push(Step::Literal("["));
                }
                syn::Type::Array(ta) => {
                    stack.push(Step::Literal(";_]"));
                    stack.push(Step::Type(&ta.elem));
                    stack.push(Step::Literal("["));
                }
                syn::Type::Tuple(tt) => {
                    stack.push(Step::Literal(")"));
                    for (idx, elem) in tt.elems.iter().enumerate().rev() {
                        stack.push(Step::Type(elem));
                        if idx > 0 {
                            stack.push(Step::Literal(","));
                        }
                    }
                    stack.push(Step::Literal("("));
                }
                syn::Type::Paren(tp) => stack.push(Step::Type(&tp.elem)),
                syn::Type::Group(tg) => stack.push(Step::Type(&tg.elem)),
                syn::Type::Never(_) => out.push('!'),
                _ => out.push('_'),
            },
        }
    }

    out
}

/// Tracks the `"::"`-delimited enclosing Rust item path during AST traversal
/// (`Item::Mod`, `Item::Fn`, nested `Item::Fn`, `Item::Impl` + `ImplItem::Fn`,
/// and `Item::Trait` + `TraitItem::Fn`) without embedding line numbers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ItemPathTracker {
    segments: Vec<String>,
}

impl ItemPathTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, segment: impl Into<String>) {
        self.segments.push(segment.into());
    }

    pub fn push_mod(&mut self, item_mod: &syn::ItemMod) {
        self.push(item_mod.ident.to_string());
    }

    pub fn push_fn(&mut self, item_fn: &syn::ItemFn) {
        self.push(item_fn.sig.ident.to_string());
    }

    pub fn push_impl(&mut self, item_impl: &syn::ItemImpl) {
        self.push(format_impl_path_segment(item_impl));
    }

    pub fn push_impl_fn(&mut self, impl_fn: &syn::ImplItemFn) {
        self.push(impl_fn.sig.ident.to_string());
    }

    pub fn push_trait(&mut self, item_trait: &syn::ItemTrait) {
        self.push(item_trait.ident.to_string());
    }

    pub fn push_trait_fn(&mut self, trait_fn: &syn::TraitItemFn) {
        self.push(trait_fn.sig.ident.to_string());
    }

    pub fn pop(&mut self) -> Option<String> {
        self.segments.pop()
    }

    pub fn depth(&self) -> usize {
        self.segments.len()
    }

    pub fn current_path(&self) -> String {
        self.segments.join("::")
    }
}

/// Assigns deterministic 0-based `site_occurrence_index` counters for duplicate sites
/// sharing `(enclosing_item_path, operator, replacement, normalized_ast_context)` in AST order.
#[derive(Debug, Clone, Default)]
pub struct SiteOccurrenceCounter {
    counts: BTreeMap<(String, String, String, String), u32>,
}

impl SiteOccurrenceCounter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next_index(
        &mut self,
        enclosing_item_path: &str,
        operator: &str,
        replacement: &str,
        normalized_ast_context: &str,
    ) -> u32 {
        let key = (
            enclosing_item_path.to_owned(),
            operator.to_owned(),
            replacement.to_owned(),
            normalized_ast_context.to_owned(),
        );
        let entry = self.counts.entry(key).or_insert(0);
        let current = *entry;
        *entry = entry.saturating_add(1);
        current
    }
}

/// Computes the deterministic BLAKE3 site fingerprint by delegating to
/// `turtles_model::compute_site_fingerprint`.
pub fn compute_mutant_fingerprint(
    package: &str,
    normalized_posix_file: &str,
    enclosing_item_path: &str,
    operator: &str,
    replacement: &str,
    normalized_ast_context: &str,
    site_occurrence_index: u32,
) -> Fingerprint {
    compute_site_fingerprint(&SiteFingerprintInput {
        fingerprint_version: FINGERPRINT_VERSION,
        package,
        normalized_posix_file,
        enclosing_item_path,
        operator,
        replacement,
        normalized_ast_context,
        site_occurrence_index,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};
    use proptest::prelude::*;

    use super::{
        FINGERPRINT_VERSION, ItemPathTracker, SiteOccurrenceCounter, compute_mutant_fingerprint,
        format_impl_path_segment, format_syn_path, format_syn_type, normalize_ast_context,
    };

    #[test]
    fn normalize_ast_context_strips_comments_whitespace_and_spans() {
        let stream_a: TokenStream = "a + b && !c".parse().unwrap();
        let stream_b: TokenStream = "a /* comment */ + // line\n   b&&!c".parse().unwrap();
        assert_eq!(
            normalize_ast_context(stream_a),
            normalize_ast_context(stream_b)
        );

        let grouped_a: TokenStream = "(a + b) * c".parse().unwrap();
        let grouped_b: TokenStream = "a + (b * c)".parse().unwrap();
        assert_ne!(
            normalize_ast_context(grouped_a),
            normalize_ast_context(grouped_b)
        );
    }

    #[test]
    fn item_path_tracker_covers_modules_nested_fns_impls_and_default_trait_methods() {
        let file: syn::File = syn::parse_str(
            r#"
            mod outer_mod {
                pub fn top_fn() {
                    fn nested_helper() {}
                }

                pub struct Point;

                impl Point {
                    pub fn norm(&self) {}
                }

                pub trait Scorer {
                    fn default_score(&self) -> i32 {
                        1 + 2
                    }
                }

                impl Scorer for Point {
                    fn default_score(&self) -> i32 {
                        3 + 4
                    }
                }
            }
            "#,
        )
        .unwrap();

        let mut tracker = ItemPathTracker::new();
        assert_eq!(tracker.current_path(), "");

        let syn::Item::Mod(item_mod) = &file.items[0] else {
            panic!("expected mod");
        };
        tracker.push_mod(item_mod);
        assert_eq!(tracker.current_path(), "outer_mod");

        let (_, items) = item_mod.content.as_ref().unwrap();

        // Free function + nested fn inside fn
        let syn::Item::Fn(top_fn) = &items[0] else {
            panic!("expected fn");
        };
        tracker.push_fn(top_fn);
        assert_eq!(tracker.current_path(), "outer_mod::top_fn");
        let syn::Stmt::Item(syn::Item::Fn(nested_fn)) = &top_fn.block.stmts[0] else {
            panic!("expected nested fn");
        };
        tracker.push_fn(nested_fn);
        assert_eq!(tracker.current_path(), "outer_mod::top_fn::nested_helper");
        tracker.pop();
        tracker.pop();

        // Inherent impl method
        let syn::Item::Impl(inherent_impl) = &items[2] else {
            panic!("expected inherent impl");
        };
        tracker.push_impl(inherent_impl);
        let syn::ImplItem::Fn(norm_fn) = &inherent_impl.items[0] else {
            panic!("expected impl fn");
        };
        tracker.push_impl_fn(norm_fn);
        assert_eq!(tracker.current_path(), "outer_mod::Point::norm");
        tracker.pop();
        tracker.pop();

        // Trait default method
        let syn::Item::Trait(item_trait) = &items[3] else {
            panic!("expected trait");
        };
        tracker.push_trait(item_trait);
        let syn::TraitItem::Fn(trait_fn) = &item_trait.items[0] else {
            panic!("expected trait fn");
        };
        tracker.push_trait_fn(trait_fn);
        assert_eq!(tracker.current_path(), "outer_mod::Scorer::default_score");
        tracker.pop();
        tracker.pop();

        // Trait impl method
        let syn::Item::Impl(trait_impl) = &items[4] else {
            panic!("expected trait impl");
        };
        tracker.push_impl(trait_impl);
        let syn::ImplItem::Fn(impl_trait_fn) = &trait_impl.items[0] else {
            panic!("expected trait impl fn");
        };
        tracker.push_impl_fn(impl_trait_fn);
        assert_eq!(
            tracker.current_path(),
            "outer_mod::<Point as Scorer>::default_score"
        );
        tracker.pop();
        tracker.pop();

        tracker.pop();
        assert_eq!(tracker.depth(), 0);
        assert_eq!(tracker.current_path(), "");
    }

    #[test]
    fn occurrence_counter_disambiguates_duplicate_sites_and_avoids_collisions() {
        assert_eq!(FINGERPRINT_VERSION, 1);

        let mut counter = SiteOccurrenceCounter::new();
        let idx0 = counter.next_index("math::dup", "+", "-", "x + 1");
        let idx1 = counter.next_index("math::dup", "+", "-", "x + 1");
        let idx_other_rep = counter.next_index("math::dup", "+", "*", "x + 1");
        assert_eq!(idx0, 0);
        assert_eq!(idx1, 1);
        assert_eq!(idx_other_rep, 0);

        let fp0 =
            compute_mutant_fingerprint("pkg", "src/lib.rs", "math::dup", "+", "-", "x + 1", idx0);
        let fp1 =
            compute_mutant_fingerprint("pkg", "src/lib.rs", "math::dup", "+", "-", "x + 1", idx1);
        let fp_other = compute_mutant_fingerprint(
            "pkg",
            "src/lib.rs",
            "math::dup",
            "+",
            "*",
            "x + 1",
            idx_other_rep,
        );
        assert_ne!(fp0, fp1);
        assert_ne!(fp0, fp_other);
        assert_ne!(fp1, fp_other);
    }

    #[test]
    fn format_syn_path_and_type_cover_all_supported_rust_type_forms() {
        let p_leading: syn::Path = syn::parse_str("::core::iter::Iterator<Item = u32>").unwrap();
        assert_eq!(
            format_syn_path(&p_leading),
            "::core::iter::Iterator<Item=u32>"
        );

        let p_args: syn::Path = syn::parse_str("Matrix<'a, i32, 4, Output: Clone>").unwrap();
        assert_eq!(format_syn_path(&p_args), "Matrix<'a,i32,_,_>");

        let cases = [
            ("<Foo as Bar>::Assoc", "<Foo>::Bar::Assoc"),
            ("&'a str", "&str"),
            ("&'a mut [u8]", "&mut [u8]"),
            ("*const u8", "*const u8"),
            ("*mut [i32; 4]", "*mut [i32;_]"),
            ("(u8, u16, u32)", "(u8,u16,u32)"),
            ("(bool)", "bool"),
            ("!", "!"),
            ("fn(i32) -> i32", "_"),
        ];
        for (ty_src, expected) in cases {
            let ty: syn::Type = syn::parse_str(ty_src).expect("valid type");
            assert_eq!(format_syn_type(&ty), expected, "for type {ty_src}");
        }

        let impl_item: syn::ItemImpl =
            syn::parse_str("impl<'a> ::core::fmt::Display for &'a mut (i32, [u8; 2]) {}").unwrap();
        assert_eq!(
            format_impl_path_segment(&impl_item),
            "<&mut (i32,[u8;_]) as ::core::fmt::Display>"
        );

        // Exercise Bracket, Brace, and None group delimiters in normalize_ast_context
        let bracket_brace: TokenStream = "arr[0] { x }".parse().unwrap();
        assert_eq!(normalize_ast_context(bracket_brace), "arr [ 0 ] { x }");
        let none_group = TokenStream::from(TokenTree::Group(Group::new(
            Delimiter::None,
            "a + b".parse().unwrap(),
        )));
        assert_eq!(normalize_ast_context(none_group), "a + b");
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn proptest_fingerprint_is_line_shift_and_whitespace_invariant(
            leading_blank_lines in 0usize..25,
            comment_lines in 0usize..10,
            spaces_before_op in 0usize..6,
            spaces_after_op in 0usize..6,
            lhs in "[a-z][a-z0-9_]{0,6}",
            rhs in "[a-z][a-z0-9_]{0,6}",
            op_idx in 0usize..5,
        ) {
            let ops = ["+", "-", "*", "/", "%"];
            let reps = ["-", "+", "+", "*", "/"];
            let op = ops[op_idx];
            let rep = reps[op_idx];

            let base_expr = format!("{lhs} {op} {rhs}");
            let mut shifted_expr = String::new();
            for _ in 0..leading_blank_lines {
                shifted_expr.push('\n');
            }
            for idx in 0..comment_lines {
                shifted_expr.push_str(&format!("// leading comment {idx}\n"));
            }
            shifted_expr.push_str(&format!(
                "{lhs}{}/* mid */{}{op}{}{rhs}",
                " ".repeat(spaces_before_op),
                " ".repeat(spaces_before_op),
                " ".repeat(spaces_after_op),
            ));

            let base_stream: TokenStream = base_expr.parse().unwrap();
            let shifted_stream: TokenStream = shifted_expr.parse().unwrap();

            let base_ctx = normalize_ast_context(base_stream);
            let shifted_ctx = normalize_ast_context(shifted_stream);
            prop_assert_eq!(&base_ctx, &shifted_ctx);

            let fp_base = compute_mutant_fingerprint(
                "pkg",
                "src/lib.rs",
                "sample",
                op,
                rep,
                &base_ctx,
                0,
            );
            let fp_shifted = compute_mutant_fingerprint(
                "pkg",
                "src/lib.rs",
                "sample",
                op,
                rep,
                &shifted_ctx,
                0,
            );
            prop_assert_eq!(&fp_base, &fp_shifted);

            // Different occurrence index must produce a distinct fingerprint.
            let fp_next = compute_mutant_fingerprint(
                "pkg",
                "src/lib.rs",
                "sample",
                op,
                rep,
                &base_ctx,
                1,
            );
            prop_assert_ne!(&fp_base, &fp_next);
        }
    }
}
