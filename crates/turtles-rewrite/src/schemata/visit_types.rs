//! Decomposed pattern, type, generics, and path-argument traversal on [`PlanCollector`].

use syn::spanned::Spanned;
use turtles_model::SkipMetricCategory;

use super::attrs::{const_expr_has_skip_candidate, is_non_switchable_pat_lit};
use super::collect::{PlanCollector, WorkItem};

impl<'a, 'src> PlanCollector<'a, 'src> {
    pub(super) fn push_qself_and_path(
        &mut self,
        qself: Option<&'a syn::QSelf>,
        path: &'a syn::Path,
    ) {
        if let Some(qself) = qself {
            self.worklist.push(WorkItem::Type(&qself.ty));
        }
        self.worklist.push(WorkItem::PathArgs(path));
    }

    pub(super) fn push_trait_bounds(
        &mut self,
        bounds: &'a syn::punctuated::Punctuated<syn::TypeParamBound, syn::Token![+]>,
    ) {
        for bound in bounds.iter().rev() {
            if let syn::TypeParamBound::Trait(tb) = bound {
                self.worklist.push(WorkItem::PathArgs(&tb.path));
            }
        }
    }

    pub(super) fn visit_pat(&mut self, pat: &'a syn::Pat) {
        match pat {
            // Record match guard once on `Pat::Guard` and descend into the guarded pattern only.
            syn::Pat::Guard(pat_guard) => {
                self.record_skip(SkipMetricCategory::MatchGuard, pat_guard.span());
                self.worklist.push(WorkItem::Pat(&pat_guard.pat));
            }
            syn::Pat::Lit(pat_lit) => {
                if is_non_switchable_pat_lit(pat_lit) {
                    self.record_skip(SkipMetricCategory::Pattern, pat_lit.span());
                }
            }
            syn::Pat::Range(_) | syn::Pat::Const(_) => {
                self.record_skip(SkipMetricCategory::Pattern, pat.span());
            }
            syn::Pat::Macro(_) => self.record_skip(SkipMetricCategory::Macro, pat.span()),
            syn::Pat::Type(pat_type) => {
                self.worklist.push(WorkItem::Type(&pat_type.ty));
                self.worklist.push(WorkItem::Pat(&pat_type.pat));
            }
            syn::Pat::Ident(pat_ident) => {
                if let Some((_, subpat)) = &pat_ident.subpat {
                    self.worklist.push(WorkItem::Pat(subpat));
                }
            }
            syn::Pat::Or(pat_or) => self
                .worklist
                .extend(pat_or.cases.iter().rev().map(WorkItem::Pat)),
            syn::Pat::Paren(pat_paren) => self.worklist.push(WorkItem::Pat(&pat_paren.pat)),
            syn::Pat::Reference(pat_ref) => self.worklist.push(WorkItem::Pat(&pat_ref.pat)),
            syn::Pat::Slice(pat_slice) => self
                .worklist
                .extend(pat_slice.elems.iter().rev().map(WorkItem::Pat)),
            syn::Pat::Struct(pat_struct) => self.visit_pat_struct(pat_struct),
            syn::Pat::Tuple(pat_tuple) => self
                .worklist
                .extend(pat_tuple.elems.iter().rev().map(WorkItem::Pat)),
            syn::Pat::TupleStruct(pat_ts) => {
                self.push_qself_and_path(pat_ts.qself.as_ref(), &pat_ts.path);
                self.worklist
                    .extend(pat_ts.elems.iter().rev().map(WorkItem::Pat));
            }
            syn::Pat::Path(pat_path) => {
                self.push_qself_and_path(pat_path.qself.as_ref(), &pat_path.path);
            }
            syn::Pat::Wild(_) | syn::Pat::Rest(_) | syn::Pat::Verbatim(_) | _ => {}
        }
    }

    fn visit_pat_struct(&mut self, pat_struct: &'a syn::PatStruct) {
        self.push_qself_and_path(pat_struct.qself.as_ref(), &pat_struct.path);
        for field in pat_struct.fields.iter().rev() {
            if !self.record_test_exclusion(&field.attrs)
                && !self.record_inactive_cfg_exclusion(&field.attrs, field.span())
            {
                self.worklist.push(WorkItem::Pat(&field.pat));
            }
        }
    }

    pub(super) fn visit_type(&mut self, ty: &'a syn::Type) {
        match ty {
            syn::Type::Array(arr) => {
                if const_expr_has_skip_candidate(&arr.len) {
                    self.record_skip(SkipMetricCategory::ArrayLen, arr.len.span());
                }
                self.worklist.push(WorkItem::Type(&arr.elem));
            }
            syn::Type::Macro(_) => self.record_skip(SkipMetricCategory::Macro, ty.span()),
            syn::Type::Path(tp) => self.push_qself_and_path(tp.qself.as_ref(), &tp.path),
            syn::Type::Reference(tr) => self.worklist.push(WorkItem::Type(&tr.elem)),
            syn::Type::Ptr(tp) => self.worklist.push(WorkItem::Type(&tp.elem)),
            syn::Type::Slice(ts) => self.worklist.push(WorkItem::Type(&ts.elem)),
            syn::Type::Paren(tp) => self.worklist.push(WorkItem::Type(&tp.elem)),
            syn::Type::Group(tg) => self.worklist.push(WorkItem::Type(&tg.elem)),
            syn::Type::Tuple(tt) => self
                .worklist
                .extend(tt.elems.iter().rev().map(WorkItem::Type)),
            syn::Type::FnPtr(tf) => {
                if let syn::ReturnType::Type(_, out) = &tf.output {
                    self.worklist.push(WorkItem::Type(out));
                }
                self.worklist
                    .extend(tf.inputs.iter().rev().map(|arg| WorkItem::Type(&arg.ty)));
            }
            syn::Type::ImplTrait(tit) => self.push_trait_bounds(&tit.bounds),
            syn::Type::TraitObject(tto) => self.push_trait_bounds(&tto.bounds),
            syn::Type::Infer(_) | syn::Type::Never(_) | syn::Type::Verbatim(_) | _ => {}
        }
    }

    pub(super) fn visit_generics(&mut self, generics: &'a syn::Generics) {
        if let Some(where_clause) = &generics.where_clause {
            self.visit_where_clause(where_clause);
        }
        for param in generics.params.iter().rev() {
            self.visit_generic_param(param);
        }
    }

    fn visit_where_clause(&mut self, where_clause: &'a syn::WhereClause) {
        for pred in where_clause.predicates.iter().rev() {
            if let syn::WherePredicate::Type(pt) = pred {
                self.worklist.push(WorkItem::Type(&pt.bounded_ty));
                self.push_trait_bounds(&pt.bounds);
            }
        }
    }

    fn visit_generic_param(&mut self, param: &'a syn::GenericParam) {
        match param {
            syn::GenericParam::Const(cp) => {
                if let Some((_, default_expr)) = &cp.default
                    && const_expr_has_skip_candidate(default_expr)
                {
                    self.record_skip(SkipMetricCategory::Const, default_expr.span());
                }
                self.worklist.push(WorkItem::Type(&cp.ty));
            }
            syn::GenericParam::Type(tp) => {
                if let Some((_, default_ty)) = &tp.default {
                    self.worklist.push(WorkItem::Type(default_ty));
                }
                self.push_trait_bounds(&tp.bounds);
            }
            syn::GenericParam::Lifetime(_) => {}
        }
    }

    pub(super) fn visit_path_args(&mut self, path: &'a syn::Path) {
        for seg in path.segments.iter().rev() {
            match &seg.arguments {
                syn::PathArguments::AngleBracketed(ab) => {
                    self.worklist.push(WorkItem::AngleArgs(ab));
                }
                syn::PathArguments::Parenthesized(p) => {
                    if let syn::ReturnType::Type(_, out) = &p.output {
                        self.worklist.push(WorkItem::Type(out));
                    }
                    self.worklist
                        .extend(p.inputs.iter().rev().map(|arg| WorkItem::Type(&arg.ty)));
                }
                syn::PathArguments::None => {}
            }
        }
    }

    pub(super) fn visit_angle_args(&mut self, args: &'a syn::AngleBracketedGenericArguments) {
        for arg in args.args.iter().rev() {
            self.visit_generic_arg(arg);
        }
    }

    fn visit_generic_arg(&mut self, arg: &'a syn::GenericArgument) {
        match arg {
            syn::GenericArgument::Type(ty) => self.worklist.push(WorkItem::Type(ty)),
            syn::GenericArgument::Const(expr) => {
                if const_expr_has_skip_candidate(expr) {
                    self.record_skip(SkipMetricCategory::Const, expr.span());
                }
            }
            syn::GenericArgument::AssocType(assoc) => {
                self.worklist.push(WorkItem::Type(&assoc.ty));
                self.push_opt_angle_args(assoc.generics.as_ref());
            }
            syn::GenericArgument::AssocConst(assoc) => {
                if const_expr_has_skip_candidate(&assoc.value) {
                    self.record_skip(SkipMetricCategory::Const, assoc.value.span());
                }
                self.push_opt_angle_args(assoc.generics.as_ref());
            }
            syn::GenericArgument::Constraint(constraint) => {
                self.push_trait_bounds(&constraint.bounds);
                self.push_opt_angle_args(constraint.generics.as_ref());
            }
            syn::GenericArgument::Lifetime(_) | _ => {}
        }
    }

    fn push_opt_angle_args(&mut self, generics: Option<&'a syn::AngleBracketedGenericArguments>) {
        if let Some(generics) = generics {
            self.worklist.push(WorkItem::AngleArgs(generics));
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use turtles_model::WorkspaceRelPath;

    use super::super::{RewriteConfig, rewrite_file};
    use crate::SourceFile;

    fn src(code: &str) -> SourceFile {
        let rel = WorkspaceRelPath::try_from("src/lib.rs").unwrap();
        SourceFile::from_text(rel, code.to_owned()).unwrap()
    }

    #[test]
    fn visitor_covers_items_generics_types_patterns_and_control_flow_expressions() {
        let code = r#"
#[cfg(test)]
use std::fmt;
#[cfg(test)]
extern crate core as core_test;
#[cfg(test)]
extern "C" {}

mod inner_mod {
    #[cfg(test)]
    const SKIP_C: i32 = 1;
    #[cfg(test)]
    static SKIP_S: i32 = 1;
    #[cfg(test)]
    macro_rules_call!();
    #[cfg(test)]
    struct SkipStruct;
    #[cfg(test)]
    enum SkipEnum { A }
    #[cfg(test)]
    union SkipUnion { a: u8 }
    #[cfg(test)]
    type SkipTy = u8;
    #[cfg(test)]
    trait SkipTr {}
    #[cfg(test)]
    impl SkipStruct {}

    pub struct Holder<'a, T: Clone = [u8; 1 + 1], const N: usize = { 2 + 2 }>
    where
        T: Iterator<Item = [u8; 1 + 1]>,
    {
        pub data: &'a [T; 1 + 1],
        #[cfg(test)]
        pub test_only: u8,
    }

    pub enum Choice {
        A([u8; 1 + 1]),
        B = 1 + 2,
        #[cfg(test)]
        TestVar,
        C {
            #[cfg(test)]
            ignored: u8,
            kept: *const [u8; 1 + 1],
        },
    }

    pub union RawU {
        pub a: [u8; 1 + 1],
        #[cfg(test)]
        pub b: u8,
    }

    pub type FnAlias = fn([u8; 1 + 1]) -> ([u8; 2 + 2], (u8,), !, *mut u8, dyn Iterator<Item = u8>);
    pub type MacTy = my_ty_mac!();
    pub type AssocBound<T> = <T as TraitWithAssoc<Item: Clone, K = { 1 + 1 }>>::Assoc;

    pub trait SuperTr: Clone + Fn([u8; 1 + 1]) -> [u8; 2 + 2] {
        #[cfg(test)]
        fn skipped_method(&self);
        #[cfg(test)]
        const SKIP_CONST: u8 = 1;
        #[cfg(test)]
        type SkipAssoc;
        #[cfg(test)]
        skipped_trait_mac!();

        type Assoc: Clone = [u8; 1 + 1];
        const DEF: i32 = 1 + 2;
        fn abstract_sig(self: Box<Self>, x: impl Clone) -> i32;
        trait_mac!();
    }

    impl SuperTr for u8 {
        #[cfg(test)]
        fn skipped_impl_fn(&self) {}
        #[cfg(test)]
        const SKIP_IMPL_CONST: u8 = 1;
        #[cfg(test)]
        type SkipImplTy = u8;
        #[cfg(test)]
        skipped_impl_mac!();

        type Assoc = [u8; 1 + 1];
        const DEF: i32 = 1 + 2;
        fn abstract_sig(self: Box<Self>, _x: impl Clone) -> i32 {
            1 + 2
        }
        impl_mac!();
    }

    pub fn rich_control_flow(
        items: &[i32],
        opt: Option<i32>,
        mut acc: i32,
        pair: (i32, i32),
    ) -> i32 {
        #[cfg(test)]
        let _ignored_local = 1 + 2;
        let Some(seed) = opt else {
            return acc + 1;
        };
        let arr = [seed + 1, 2];
        let idx_val = arr[0 + 1];
        acc = idx_val + pair.0;
        let _tuple = (acc + 1, (acc + 2));
        let _cast = (acc + 1) as i64;
        let _ref = &(acc + 1);
        let _raw = &raw const acc;
        let _closure = |(a, b): (i32, i32)| -> i32 { a + b };
        let _m = items.iter().collect::<Vec<&i32>>();
        let _q = <i32 as Clone>::clone(&acc);
        let _st = DemoStruct {
            a: acc + 1,
            #[cfg(test)]
            b: 1 + 2,
            ..base_struct(acc + 2)
        };
        for x in 0..(acc + 1) {
            acc += x;
        }
        while acc > 10 {
            acc -= 1;
            break;
        }
        let looped = loop {
            if acc == 0 {
                continue;
            }
            break acc + 1;
        };
        let _matched = match looped {
            #[cfg(test)]
            0 => 99 + 1,
            true_or_neg @ (-1 | -2..=0) if true_or_neg > 0 => true_or_neg + 1,
            n if let Some(v) = opt => n + v,
            pat_mac!() => 0,
            const { 1 + 1 } => 2,
            other => other + 1,
        };
        let _pat_forms = |(&r, [a, ..], DemoStruct { a: sa, #[cfg(test)] b: _sb, .. }, TupleS(ts), (p)): (&i32, [i32; 2], DemoStruct, TupleS, (i32,))| {
            r + a + sa + ts + p
        };
        let _lit_pats = match (true, -1.5_f64) {
            (true, -1.5) => 1 + 1,
            _ => 0,
        };
        #[cfg(test)]
        {
            let _ = 1 + 2;
        }
        stmt_mac!();
        #[cfg(test)]
        skipped_stmt_mac!();
        let _fut = async { fallible(acc + 1).await? };
        _matched
    }
}
"#;
        let source = src(code);
        let cfg = RewriteConfig::new("demo");
        let mut next_id = 0;
        let out = rewrite_file(&source, &cfg, &mut next_id, None).unwrap();
        assert_eq!(out.plan.file().as_str(), "src/lib.rs");
        assert!(!out.sites().is_empty());
        assert!(out.excluded_test_items() > 0);
        assert!(out.skips().const_context > 0);
        assert!(out.skips().array_length > 0);
        assert!(out.skips().pattern > 0);
        assert!(out.skips().match_guard > 0);
        assert!(out.skips().macro_invocation > 0);
        assert!(out.skips().non_switchable_operator > 0);
        assert!(next_id > 1);
    }
}
