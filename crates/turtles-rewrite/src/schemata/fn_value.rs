//! Modular `FnValue` return-type classification, bounded recursive candidate
//! synthesis, anti-noise/trivial-body filtering, and inner-attribute-safe
//! prologue placement.

use turtles_model::SkipMetricCategory;

use super::fn_value_generics::{EnclosingGenericScope, FnGenericScope};
use super::fn_value_trivial::{
    is_btreemap_type_segments, is_btreeset_type_segments, is_cow_type_segments,
    is_hashmap_type_segments, is_hashset_type_segments, is_option_type_segments,
    is_osstr_type_segments, is_osstring_type_segments, is_path_type_segments,
    is_pathbuf_type_segments, is_string_type_segments, is_stub_macro_body, is_vec_type_segments,
    trivial_candidate_label,
};
use super::fn_value_tuple::synthesize_candidates;
use crate::RewriteError;
use crate::operators::OperatorReplacement;
use crate::source::LineIndex;

/// Maximum return-type nesting depth accepted by recursive `FnValue` planning.
/// Types nested deeper than this fail closed under `SkipMetricCategory::FnSignature`.
pub const MAX_FN_VALUE_TYPE_DEPTH: usize = 128;

/// Deterministic upper bound on `FnValue` replacement candidates emitted per function.
pub const MAX_FN_VALUE_CANDIDATES_PER_FN: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CowKind {
    Str,
    Slice(Option<Box<ReturnTypeSpec>>),
    Path,
    OsStr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ReturnTypeSpec {
    Unit,
    Bool,
    SignedInt,
    UnsignedInt,
    Float,
    String,
    SharedStr,
    Option(Option<Box<ReturnTypeSpec>>),
    Result(Option<Box<ReturnTypeSpec>>),
    Vec(Option<Box<ReturnTypeSpec>>),
    HashMap,
    BTreeMap,
    HashSet,
    BTreeSet,
    PathBuf,
    OsString,
    Cow(CowKind),
    Tuple(Vec<ReturnTypeSpec>),
    DefaultFallback,
}

#[derive(Debug, Clone)]
pub(super) struct FnValuePlan {
    pub(super) candidates: Vec<OperatorReplacement>,
    pub(super) skips: Vec<SkipMetricCategory>,
    pub(super) insert_offset: usize,
}

/// Plans recursive `FnValue` replacement candidates and closed-enum anti-noise skips
/// for a function or method body.
pub(super) fn plan_fn_value(
    sig: &syn::Signature,
    attrs: &[syn::Attribute],
    block: &syn::Block,
    enclosing_trait: Option<&str>,
    enclosing_generics: Option<&EnclosingGenericScope>,
    line_index: &LineIndex,
    is_const_fn: bool,
) -> Result<FnValuePlan, RewriteError> {
    let generic_scope = FnGenericScope::build(sig, enclosing_generics);
    if is_excluded_trait_method(enclosing_trait, &sig.ident.to_string())
        || generic_scope.depth_exceeded()
        || exceeds_return_type_depth(&sig.output, MAX_FN_VALUE_TYPE_DEPTH)
        || is_excluded_return_type(&sig.output)
    {
        return Ok(FnValuePlan {
            candidates: Vec::new(),
            skips: vec![SkipMetricCategory::FnSignature],
            insert_offset: 0,
        });
    }

    if is_stub_macro_body(block) {
        return Ok(FnValuePlan {
            candidates: Vec::new(),
            skips: vec![SkipMetricCategory::FnStubBody],
            insert_offset: 0,
        });
    }

    let mut skipped_unbounded_generic = false;
    let Some(spec) = classify_return_type(
        &sig.output,
        &generic_scope,
        &mut skipped_unbounded_generic,
        is_const_fn,
    ) else {
        let skips = if skipped_unbounded_generic {
            vec![SkipMetricCategory::FnSignature]
        } else {
            Vec::new()
        };
        return Ok(FnValuePlan {
            candidates: Vec::new(),
            skips,
            insert_offset: 0,
        });
    };

    let synthesis = synthesize_candidates(&spec, MAX_FN_VALUE_CANDIDATES_PER_FN, is_const_fn);
    if synthesis.candidates.is_empty() {
        let skips = if skipped_unbounded_generic {
            vec![SkipMetricCategory::FnSignature]
        } else {
            Vec::new()
        };
        return Ok(FnValuePlan {
            candidates: Vec::new(),
            skips,
            insert_offset: 0,
        });
    }

    let trivial_label = trivial_candidate_label(&spec, block);
    let mut candidates = Vec::with_capacity(synthesis.candidates.len());
    let mut skips = Vec::new();
    if skipped_unbounded_generic {
        skips.push(SkipMetricCategory::FnSignature);
    }
    if synthesis.tuple_cartesian_capped {
        skips.push(SkipMetricCategory::FnTupleCartesianCap);
    }
    for candidate in synthesis.candidates {
        if trivial_label.as_deref() == Some(candidate.replacement.label.as_ref()) {
            skips.push(SkipMetricCategory::FnTrivialBody);
        } else {
            candidates.push(candidate.replacement);
        }
    }

    let insert_offset = if candidates.is_empty() {
        0
    } else {
        compute_prologue_insert_offset(attrs, block, line_index)?
    };

    Ok(FnValuePlan {
        candidates,
        skips,
        insert_offset,
    })
}

fn is_excluded_trait_method(enclosing_trait: Option<&str>, fn_name: &str) -> bool {
    matches!(
        (enclosing_trait, fn_name),
        (Some("Default"), "default") | (Some("Debug" | "Display"), "fmt")
    )
}

fn exceeds_return_type_depth(output: &syn::ReturnType, max_depth: usize) -> bool {
    match output {
        syn::ReturnType::Default => false,
        syn::ReturnType::Type(_, ty) => exceeds_type_nesting_depth(ty, max_depth),
    }
}

enum DepthWork<'a> {
    Type(&'a syn::Type, usize),
    Path(&'a syn::Path, usize),
    AngleArgs(&'a syn::AngleBracketedGenericArguments, usize),
}

fn exceeds_type_nesting_depth(ty: &syn::Type, max_depth: usize) -> bool {
    let mut stack = vec![DepthWork::Type(ty, 0)];
    while let Some(item) = stack.pop() {
        match item {
            DepthWork::Type(cur, depth) => {
                if depth > max_depth {
                    return true;
                }
                let next = depth + 1;
                match cur {
                    syn::Type::Paren(paren) => stack.push(DepthWork::Type(&paren.elem, next)),
                    syn::Type::Group(group) => stack.push(DepthWork::Type(&group.elem, next)),
                    syn::Type::Reference(reference) => {
                        stack.push(DepthWork::Type(&reference.elem, next));
                    }
                    syn::Type::Ptr(ptr) => stack.push(DepthWork::Type(&ptr.elem, next)),
                    syn::Type::Slice(slice) => stack.push(DepthWork::Type(&slice.elem, next)),
                    syn::Type::Array(array) => stack.push(DepthWork::Type(&array.elem, next)),
                    syn::Type::Tuple(tuple) => {
                        for elem in &tuple.elems {
                            stack.push(DepthWork::Type(elem, next));
                        }
                    }
                    syn::Type::Path(type_path) => {
                        if let Some(qself) = &type_path.qself {
                            stack.push(DepthWork::Type(&qself.ty, next));
                        }
                        stack.push(DepthWork::Path(&type_path.path, next));
                    }
                    syn::Type::ImplTrait(impl_trait) => {
                        for bound in &impl_trait.bounds {
                            if let syn::TypeParamBound::Trait(trait_bound) = bound {
                                stack.push(DepthWork::Path(&trait_bound.path, next));
                            }
                        }
                    }
                    syn::Type::TraitObject(trait_obj) => {
                        for bound in &trait_obj.bounds {
                            if let syn::TypeParamBound::Trait(trait_bound) = bound {
                                stack.push(DepthWork::Path(&trait_bound.path, next));
                            }
                        }
                    }
                    syn::Type::FnPtr(bare_fn) => {
                        for input in &bare_fn.inputs {
                            stack.push(DepthWork::Type(&input.ty, next));
                        }
                        if let syn::ReturnType::Type(_, ret_ty) = &bare_fn.output {
                            stack.push(DepthWork::Type(ret_ty, next));
                        }
                    }
                    _ => {}
                }
            }
            DepthWork::Path(path, child_depth) => {
                for segment in &path.segments {
                    match &segment.arguments {
                        syn::PathArguments::AngleBracketed(ab) => {
                            stack.push(DepthWork::AngleArgs(ab, child_depth));
                        }
                        syn::PathArguments::Parenthesized(paren) => {
                            for input in &paren.inputs {
                                stack.push(DepthWork::Type(&input.ty, child_depth));
                            }
                            if let syn::ReturnType::Type(_, ret_ty) = &paren.output {
                                stack.push(DepthWork::Type(ret_ty, child_depth));
                            }
                        }
                        syn::PathArguments::None => {}
                    }
                }
            }
            DepthWork::AngleArgs(ab, child_depth) => {
                for arg in &ab.args {
                    match arg {
                        syn::GenericArgument::Type(inner_ty) => {
                            stack.push(DepthWork::Type(inner_ty, child_depth));
                        }
                        syn::GenericArgument::AssocType(assoc) => {
                            stack.push(DepthWork::Type(&assoc.ty, child_depth));
                            if let Some(generics) = &assoc.generics {
                                if child_depth > max_depth {
                                    return true;
                                }
                                stack.push(DepthWork::AngleArgs(generics, child_depth + 1));
                            }
                        }
                        syn::GenericArgument::Constraint(constraint) => {
                            if child_depth > max_depth {
                                return true;
                            }
                            if let Some(generics) = &constraint.generics {
                                stack.push(DepthWork::AngleArgs(generics, child_depth + 1));
                            }
                            for bound in &constraint.bounds {
                                if let syn::TypeParamBound::Trait(trait_bound) = bound {
                                    stack.push(DepthWork::Path(&trait_bound.path, child_depth + 1));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    false
}

fn unwrap_type_parens(mut ty: &syn::Type) -> &syn::Type {
    loop {
        match ty {
            syn::Type::Paren(paren) => ty = &paren.elem,
            syn::Type::Group(group) => ty = &group.elem,
            _ => return ty,
        }
    }
}

fn is_excluded_return_type(output: &syn::ReturnType) -> bool {
    let syn::ReturnType::Type(_, ty) = output else {
        return false;
    };
    match unwrap_type_parens(ty) {
        syn::Type::ImplTrait(_) | syn::Type::Ptr(_) | syn::Type::Never(_) => true,
        syn::Type::Reference(reference) => reference.mutability.is_some(),
        _ => false,
    }
}

fn classify_return_type(
    output: &syn::ReturnType,
    scope: &FnGenericScope,
    skipped_unbounded_generic: &mut bool,
    is_const_fn: bool,
) -> Option<ReturnTypeSpec> {
    let syn::ReturnType::Type(_, ty) = output else {
        return Some(ReturnTypeSpec::Unit);
    };
    classify_type(ty, scope, skipped_unbounded_generic, is_const_fn)
}

fn try_default_fallback(
    ty: &syn::Type,
    scope: &FnGenericScope,
    skipped_unbounded_generic: &mut bool,
    is_const_fn: bool,
) -> Option<ReturnTypeSpec> {
    if is_const_fn {
        return None;
    }
    match scope.type_requires_unbounded_default(ty) {
        Ok(false) => Some(ReturnTypeSpec::DefaultFallback),
        Ok(true) | Err(_) => {
            *skipped_unbounded_generic = true;
            None
        }
    }
}

fn classify_type(
    ty: &syn::Type,
    scope: &FnGenericScope,
    skipped_unbounded_generic: &mut bool,
    is_const_fn: bool,
) -> Option<ReturnTypeSpec> {
    match unwrap_type_parens(ty) {
        syn::Type::Tuple(tuple) => {
            if tuple.elems.is_empty() {
                return Some(ReturnTypeSpec::Unit);
            }
            let mut elems = Vec::with_capacity(tuple.elems.len());
            for elem in &tuple.elems {
                elems.push(classify_type(
                    elem,
                    scope,
                    skipped_unbounded_generic,
                    is_const_fn,
                )?);
            }
            Some(ReturnTypeSpec::Tuple(elems))
        }
        syn::Type::Reference(reference) if reference.mutability.is_none() => {
            if is_plain_str_type(&reference.elem) {
                Some(ReturnTypeSpec::SharedStr)
            } else {
                None
            }
        }
        syn::Type::Path(type_path) => {
            if type_path.qself.is_some() {
                return try_default_fallback(ty, scope, skipped_unbounded_generic, is_const_fn);
            }
            classify_path_type(
                ty,
                &type_path.path,
                scope,
                skipped_unbounded_generic,
                is_const_fn,
            )
        }
        _ => None,
    }
}

fn classify_path_type(
    full_ty: &syn::Type,
    path: &syn::Path,
    scope: &FnGenericScope,
    skipped_unbounded_generic: &mut bool,
    is_const_fn: bool,
) -> Option<ReturnTypeSpec> {
    let leading_colon = path.leading_colon.is_some();
    let segments: Vec<&syn::PathSegment> = path.segments.iter().collect();
    let Some(last) = segments.last() else {
        return try_default_fallback(full_ty, scope, skipped_unbounded_generic, is_const_fn);
    };

    if !leading_colon && segments.len() == 1 && matches!(last.arguments, syn::PathArguments::None) {
        match last.ident.to_string().as_str() {
            "bool" => return Some(ReturnTypeSpec::Bool),
            "i8" | "i16" | "i32" | "i64" | "i128" | "isize" => {
                return Some(ReturnTypeSpec::SignedInt);
            }
            "u8" | "u16" | "u32" | "u64" | "u128" | "usize" => {
                return Some(ReturnTypeSpec::UnsignedInt);
            }
            "f32" | "f64" => return Some(ReturnTypeSpec::Float),
            "String" => return Some(ReturnTypeSpec::String),
            "PathBuf" => return Some(ReturnTypeSpec::PathBuf),
            "OsString" => return Some(ReturnTypeSpec::OsString),
            _ => {}
        }
    }

    if is_string_type_segments(leading_colon, &segments) {
        return Some(ReturnTypeSpec::String);
    }
    if is_pathbuf_type_segments(leading_colon, &segments) {
        return Some(ReturnTypeSpec::PathBuf);
    }
    if is_osstring_type_segments(leading_colon, &segments) {
        return Some(ReturnTypeSpec::OsString);
    }

    if is_option_type_segments(leading_colon, &segments)
        && let Some(type_args) = extract_angle_type_args(&last.arguments, false)
        && type_args.len() == 1
    {
        return Some(ReturnTypeSpec::Option(
            classify_type(type_args[0], scope, skipped_unbounded_generic, is_const_fn)
                .map(Box::new),
        ));
    }

    if last.ident == "Result"
        && let Some(type_args) = extract_angle_type_args(&last.arguments, true)
        && matches!(type_args.len(), 1 | 2)
    {
        return Some(ReturnTypeSpec::Result(
            classify_type(type_args[0], scope, skipped_unbounded_generic, is_const_fn)
                .map(Box::new),
        ));
    }

    if is_vec_type_segments(leading_colon, &segments)
        && let Some(type_args) = extract_angle_type_args(&last.arguments, false)
        && type_args.len() == 1
    {
        return Some(ReturnTypeSpec::Vec(
            classify_type(type_args[0], scope, skipped_unbounded_generic, is_const_fn)
                .map(Box::new),
        ));
    }

    if is_hashmap_type_segments(leading_colon, &segments)
        && let Some(type_args) = extract_angle_type_args(&last.arguments, false)
        && type_args.len() == 2
    {
        return Some(ReturnTypeSpec::HashMap);
    }

    if is_btreemap_type_segments(leading_colon, &segments)
        && let Some(type_args) = extract_angle_type_args(&last.arguments, false)
        && type_args.len() == 2
    {
        return Some(ReturnTypeSpec::BTreeMap);
    }

    if is_hashset_type_segments(leading_colon, &segments)
        && let Some(type_args) = extract_angle_type_args(&last.arguments, false)
        && type_args.len() == 1
    {
        return Some(ReturnTypeSpec::HashSet);
    }

    if is_btreeset_type_segments(leading_colon, &segments)
        && let Some(type_args) = extract_angle_type_args(&last.arguments, false)
        && type_args.len() == 1
    {
        return Some(ReturnTypeSpec::BTreeSet);
    }

    if is_cow_type_segments(leading_colon, &segments)
        && let Some(type_args) = extract_angle_type_args(&last.arguments, true)
        && type_args.len() == 1
    {
        return classify_cow_borrowed(
            full_ty,
            type_args[0],
            scope,
            skipped_unbounded_generic,
            is_const_fn,
        );
    }

    try_default_fallback(full_ty, scope, skipped_unbounded_generic, is_const_fn)
}

fn classify_cow_borrowed(
    full_ty: &syn::Type,
    ty: &syn::Type,
    scope: &FnGenericScope,
    skipped_unbounded_generic: &mut bool,
    is_const_fn: bool,
) -> Option<ReturnTypeSpec> {
    match unwrap_type_parens(ty) {
        inner if is_plain_str_type(inner) => Some(ReturnTypeSpec::Cow(CowKind::Str)),
        syn::Type::Slice(slice) => Some(ReturnTypeSpec::Cow(CowKind::Slice(
            classify_type(&slice.elem, scope, skipped_unbounded_generic, is_const_fn).map(Box::new),
        ))),
        syn::Type::Path(type_path) if type_path.qself.is_none() => {
            let leading_colon = type_path.path.leading_colon.is_some();
            let segments: Vec<&syn::PathSegment> = type_path.path.segments.iter().collect();
            if is_path_type_segments(leading_colon, &segments) {
                Some(ReturnTypeSpec::Cow(CowKind::Path))
            } else if is_osstr_type_segments(leading_colon, &segments) {
                Some(ReturnTypeSpec::Cow(CowKind::OsStr))
            } else {
                try_default_fallback(full_ty, scope, skipped_unbounded_generic, is_const_fn)
            }
        }
        _ => try_default_fallback(full_ty, scope, skipped_unbounded_generic, is_const_fn),
    }
}

fn extract_angle_type_args(
    arguments: &syn::PathArguments,
    allow_lifetimes: bool,
) -> Option<Vec<&syn::Type>> {
    let syn::PathArguments::AngleBracketed(ab) = arguments else {
        return None;
    };
    let mut types = Vec::new();
    for arg in &ab.args {
        match arg {
            syn::GenericArgument::Type(ty) => types.push(ty),
            syn::GenericArgument::Lifetime(_) if allow_lifetimes => {}
            _ => return None,
        }
    }
    Some(types)
}

fn is_plain_str_type(ty: &syn::Type) -> bool {
    let syn::Type::Path(type_path) = unwrap_type_parens(ty) else {
        return false;
    };
    type_path.qself.is_none()
        && type_path.path.leading_colon.is_none()
        && type_path.path.segments.len() == 1
        && matches!(
            type_path.path.segments[0].arguments,
            syn::PathArguments::None
        )
        && type_path.path.segments[0].ident == "str"
}

fn compute_prologue_insert_offset(
    attrs: &[syn::Attribute],
    block: &syn::Block,
    line_index: &LineIndex,
) -> Result<usize, RewriteError> {
    let open_brace = line_index.span_from_proc_macro2(block.brace_token.span.open())?;
    let mut insert_offset = open_brace.end;
    for attr in attrs {
        if matches!(attr.style, syn::AttrStyle::Inner(_)) {
            let close_bracket =
                line_index.span_from_proc_macro2(attr.bracket_token.span.close())?;
            if close_bracket.end > insert_offset {
                insert_offset = close_bracket.end;
            }
        }
    }
    Ok(insert_offset)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use rstest::rstest;
    use turtles_model::SkipMetricCategory;

    use super::{MAX_FN_VALUE_CANDIDATES_PER_FN, MAX_FN_VALUE_TYPE_DEPTH, plan_fn_value};
    use crate::source::LineIndex;

    fn plan_item_fn(code: &str, enclosing_trait: Option<&str>) -> super::FnValuePlan {
        let file = syn::parse_file(code).expect("valid rust item");
        let syn::Item::Fn(item_fn) = &file.items[0] else {
            panic!("expected Item::Fn");
        };
        let line_index = LineIndex::new(code);
        plan_fn_value(
            &item_fn.sig,
            &item_fn.attrs,
            &item_fn.block,
            enclosing_trait,
            None,
            &line_index,
            item_fn.sig.constness.is_some(),
        )
        .expect("plan_fn_value")
    }

    #[rstest]
    #[case::default_unit("pub fn f(x: &mut i32) { *x += 1; }\n", &["()"])]
    #[case::explicit_unit("pub fn f(x: &mut i32) -> () { *x += 1; }\n", &["()"])]
    #[case::bool("pub fn f(x: bool) -> bool { !x }\n", &["true", "false"])]
    #[case::i8("pub fn f(x: i8) -> i8 { x + 1 }\n", &["0", "1", "-1"])]
    #[case::i16("pub fn f(x: i16) -> i16 { x + 1 }\n", &["0", "1", "-1"])]
    #[case::i32("pub fn f(x: i32) -> i32 { x + 1 }\n", &["0", "1", "-1"])]
    #[case::i64("pub fn f(x: i64) -> i64 { x + 1 }\n", &["0", "1", "-1"])]
    #[case::i128("pub fn f(x: i128) -> i128 { x + 1 }\n", &["0", "1", "-1"])]
    #[case::isize("pub fn f(x: isize) -> isize { x + 1 }\n", &["0", "1", "-1"])]
    #[case::u8("pub fn f(x: u8) -> u8 { x + 1 }\n", &["0", "1"])]
    #[case::u16("pub fn f(x: u16) -> u16 { x + 1 }\n", &["0", "1"])]
    #[case::u32("pub fn f(x: u32) -> u32 { x + 1 }\n", &["0", "1"])]
    #[case::u64("pub fn f(x: u64) -> u64 { x + 1 }\n", &["0", "1"])]
    #[case::u128("pub fn f(x: u128) -> u128 { x + 1 }\n", &["0", "1"])]
    #[case::usize("pub fn f(x: usize) -> usize { x + 1 }\n", &["0", "1"])]
    #[case::f32("pub fn f(x: f32) -> f32 { x + 1.0 }\n", &["0.0", "1.0", "-1.0"])]
    #[case::f64("pub fn f(x: f64) -> f64 { x + 1.0 }\n", &["0.0", "1.0", "-1.0"])]
    #[case::string_short("pub fn f(s: &str) -> String { format!(\"{s}!\") }\n", &["::std::string::String::new()", "::std::string::String::from(\"xyzzy\")"])]
    #[case::string_std("pub fn f(s: &str) -> ::std::string::String { format!(\"{s}!\") }\n", &["::std::string::String::new()", "::std::string::String::from(\"xyzzy\")"])]
    #[case::string_alloc("pub fn f(s: &str) -> alloc::string::String { format!(\"{s}!\") }\n", &["::std::string::String::new()", "::std::string::String::from(\"xyzzy\")"])]
    #[case::shared_str("pub fn f<'a>(s: &'a str) -> &'a str { s }\n", &["\"\"", "\"xyzzy\""])]
    #[case::static_str("pub fn f(flag: bool) -> &'static str { if flag { \"a\" } else { \"b\" } }\n", &["\"\"", "\"xyzzy\""])]
    #[case::async_i32("pub async fn f(x: i32) -> i32 { x + 1 }\n", &["0", "1", "-1"])]
    fn fn_value_classifies_all_core_return_types(#[case] code: &str, #[case] expected: &[&str]) {
        let plan = plan_item_fn(code, None);
        let labels: Vec<&str> = plan.candidates.iter().map(|c| c.label.as_ref()).collect();
        assert_eq!(labels, expected);
        assert!(plan.skips.is_empty());
        assert!(plan.insert_offset > 0);
    }

    #[rstest]
    #[case::impl_trait(
        "pub fn f() -> impl core::fmt::Debug { 1 }\n",
        None,
        SkipMetricCategory::FnSignature
    )]
    #[case::async_impl_trait(
        "pub async fn f() -> impl core::fmt::Debug { 1 }\n",
        None,
        SkipMetricCategory::FnSignature
    )]
    #[case::mut_ref(
        "pub fn f(x: &mut i32) -> &mut i32 { x }\n",
        None,
        SkipMetricCategory::FnSignature
    )]
    #[case::mut_str(
        "pub fn f(s: &mut str) -> &mut str { s }\n",
        None,
        SkipMetricCategory::FnSignature
    )]
    #[case::const_ptr(
        "pub fn f(x: &i32) -> *const i32 { x }\n",
        None,
        SkipMetricCategory::FnSignature
    )]
    #[case::mut_ptr(
        "pub fn f(x: &mut i32) -> *mut i32 { x }\n",
        None,
        SkipMetricCategory::FnSignature
    )]
    #[case::never("pub fn f() -> ! { loop {} }\n", None, SkipMetricCategory::FnSignature)]
    #[case::default_trait(
        "fn default() -> i32 { 42 }\n",
        Some("Default"),
        SkipMetricCategory::FnSignature
    )]
    #[case::debug_trait(
        "fn fmt(&self) -> () { () }\n",
        Some("Debug"),
        SkipMetricCategory::FnSignature
    )]
    #[case::display_trait(
        "fn fmt(&self) -> () { () }\n",
        Some("Display"),
        SkipMetricCategory::FnSignature
    )]
    #[case::todo_stub(
        "pub fn f() -> i32 { todo!() }\n",
        None,
        SkipMetricCategory::FnStubBody
    )]
    #[case::unimplemented_stub(
        "pub fn f() -> i32 { unimplemented!(\"later\") }\n",
        None,
        SkipMetricCategory::FnStubBody
    )]
    #[case::unreachable_stub(
        "pub fn f() -> i32 { unreachable!(); }\n",
        None,
        SkipMetricCategory::FnStubBody
    )]
    fn fn_value_records_signature_and_stub_skips(
        #[case] code: &str,
        #[case] enclosing_trait: Option<&str>,
        #[case] expected_skip: SkipMetricCategory,
    ) {
        let plan = plan_item_fn(code, enclosing_trait);
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.skips, vec![expected_skip]);
    }

    #[rstest]
    #[case::empty_unit("pub fn f() {}\n", &[])]
    #[case::explicit_unit("pub fn f() -> () { () }\n", &[])]
    #[case::return_unit("pub fn f() { return; }\n", &[])]
    #[case::bool_true("pub fn f() -> bool { true }\n", &["false"])]
    #[case::bool_false_return("pub fn f() -> bool { return false; }\n", &["true"])]
    #[case::int_zero_typed("pub fn f() -> i32 { 0i32 }\n", &["1", "-1"])]
    #[case::int_neg_one("pub fn f() -> i64 { -1_i64 }\n", &["0", "1"])]
    #[case::uint_one("pub fn f() -> usize { 1usize }\n", &["0"])]
    #[case::float_neg_one("pub fn f() -> f64 { -1.0f64 }\n", &["0.0", "1.0"])]
    #[case::str_empty("pub fn f() -> &'static str { \"\" }\n", &["\"xyzzy\""])]
    #[case::str_xyzzy("pub fn f() -> &'static str { \"xyzzy\" }\n", &["\"\""])]
    #[case::string_new("pub fn f() -> String { String::new() }\n", &["::std::string::String::from(\"xyzzy\")"])]
    #[case::string_from_empty("pub fn f() -> String { ::std::string::String::from(\"\") }\n", &["::std::string::String::from(\"xyzzy\")"])]
    #[case::string_to_string("pub fn f() -> String { \"\".to_string() }\n", &["::std::string::String::from(\"xyzzy\")"])]
    #[case::string_to_owned("pub fn f() -> String { \"xyzzy\".to_owned() }\n", &["::std::string::String::new()"])]
    #[case::string_into("pub fn f() -> String { \"xyzzy\".into() }\n", &["::std::string::String::new()"])]
    fn fn_value_deduplicates_trivial_bodies_and_keeps_siblings(
        #[case] code: &str,
        #[case] expected_remaining: &[&str],
    ) {
        let plan = plan_item_fn(code, None);
        let labels: Vec<&str> = plan.candidates.iter().map(|c| c.label.as_ref()).collect();
        assert_eq!(labels, expected_remaining);
        assert_eq!(plan.skips, vec![SkipMetricCategory::FnTrivialBody]);
    }

    #[test]
    fn fn_value_leaves_unhandled_return_types_without_skip_and_places_after_inner_attrs() {
        for unhandled in [
            "pub fn f(b: &[u8]) -> &[u8] { b }\n",
            "pub fn f(p: &std::path::Path) -> &std::path::Path { p }\n",
            "pub fn f(a: [i32; 2]) -> [i32; 2] { a }\n",
            "pub fn f(g: fn() -> i32) -> fn() -> i32 { g }\n",
        ] {
            let plan = plan_item_fn(unhandled, None);
            assert!(
                plan.candidates.is_empty(),
                "expected 0 candidates for {unhandled}"
            );
            assert!(plan.skips.is_empty(), "expected 0 skips for {unhandled}");
        }

        let with_inner_attr = "pub fn f(x: i32) -> i32 {\n    #![allow(unused_variables)]\n    let y = x;\n    x + 1\n}\n";
        let attr_plan = plan_item_fn(with_inner_attr, None);
        assert_eq!(attr_plan.candidates.len(), 3);
        let attr_end = with_inner_attr.find("]\n").unwrap() + 1;
        assert_eq!(attr_plan.insert_offset, attr_end);
    }

    #[rstest]
    #[case::option_i32(
        "pub fn f(x: i32) -> Option<i32> { Some(x + 1) }\n",
        &[
            "::core::option::Option::None",
            "::core::option::Option::Some(0)",
            "::core::option::Option::Some(1)",
            "::core::option::Option::Some(-1)",
        ]
    )]
    #[case::option_nested_bool(
        "pub fn f(b: bool) -> ::core::option::Option<std::option::Option<bool>> { Some(Some(!b)) }\n",
        &[
            "::core::option::Option::None",
            "::core::option::Option::Some(::core::option::Option::None)",
            "::core::option::Option::Some(::core::option::Option::Some(true))",
            "::core::option::Option::Some(::core::option::Option::Some(false))",
        ]
    )]
    #[case::result_two_arg(
        "pub fn f(x: i32) -> Result<i32, &'static str> { Ok(x + 1) }\n",
        &[
            "::core::result::Result::Ok(0)",
            "::core::result::Result::Ok(1)",
            "::core::result::Result::Ok(-1)",
        ]
    )]
    #[case::result_unit(
        "pub fn f(x: &mut i32) -> std::io::Result<()> { *x += 1; Ok(()) }\n",
        &["::core::result::Result::Ok(())"]
    )]
    #[case::result_alias_one_arg(
        "pub fn f(x: bool) -> anyhow::Result<bool> { Ok(!x) }\n",
        &[
            "::core::result::Result::Ok(true)",
            "::core::result::Result::Ok(false)",
        ]
    )]
    #[case::result_lifetime_alias(
        "pub fn f<'a>(s: &'a str) -> crate::Result<'a, &'a str> { Ok(s) }\n",
        &[
            "::core::result::Result::Ok(\"\")",
            "::core::result::Result::Ok(\"xyzzy\")",
        ]
    )]
    #[case::vec_u8(
        "pub fn f(x: u8) -> Vec<u8> { vec![x + 1] }\n",
        &["::std::vec::Vec::new()", "::std::vec![0]", "::std::vec![1]"]
    )]
    #[case::vec_custom_alloc_bounded(
        "pub fn f<A: Default>(v: Vec<u8, A>) -> Vec<u8, A> { v }\n",
        &["::core::default::Default::default()"]
    )]
    #[case::hashmap_2(
        "pub fn f(m: std::collections::HashMap<String, i32>) -> std::collections::HashMap<String, i32> { m }\n",
        &["::std::collections::HashMap::new()"]
    )]
    #[case::hashmap_3_custom_hasher_bounded(
        "pub fn f<S: Default>(m: HashMap<String, i32, S>) -> HashMap<String, i32, S> { m }\n",
        &["::core::default::Default::default()"]
    )]
    #[case::btreemap_2(
        "pub fn f(m: alloc::collections::BTreeMap<i32, i32>) -> alloc::collections::BTreeMap<i32, i32> { m }\n",
        &["::std::collections::BTreeMap::new()"]
    )]
    #[case::hashset_1(
        "pub fn f(s: HashSet<i32>) -> HashSet<i32> { s }\n",
        &["::std::collections::HashSet::new()"]
    )]
    #[case::hashset_2_custom_hasher_bounded(
        "pub fn f<S: Default>(s: HashSet<i32, S>) -> HashSet<i32, S> { s }\n",
        &["::core::default::Default::default()"]
    )]
    #[case::btreeset_1(
        "pub fn f(s: BTreeSet<i32>) -> BTreeSet<i32> { s }\n",
        &["::std::collections::BTreeSet::new()"]
    )]
    #[case::pathbuf(
        "pub fn f(p: &str) -> std::path::PathBuf { PathBuf::from(p) }\n",
        &["::std::path::PathBuf::new()", "::std::path::PathBuf::from(\"xyzzy\")"]
    )]
    #[case::osstring(
        "pub fn f(p: &str) -> std::ffi::OsString { OsString::from(p) }\n",
        &["::std::ffi::OsString::new()", "::std::ffi::OsString::from(\"xyzzy\")"]
    )]
    #[case::cow_str(
        "pub fn f<'a>(s: &'a str) -> std::borrow::Cow<'a, str> { Cow::Borrowed(s) }\n",
        &["::std::borrow::Cow::Borrowed(\"\")", "::std::borrow::Cow::Borrowed(\"xyzzy\")"]
    )]
    #[case::cow_slice(
        "pub fn f<'a>(s: &'a [u8]) -> Cow<'a, [u8]> { Cow::Borrowed(s) }\n",
        &[
            "::std::borrow::Cow::Borrowed(&[])",
            "::std::borrow::Cow::Owned(::std::vec![0])",
            "::std::borrow::Cow::Owned(::std::vec![1])",
        ]
    )]
    #[case::cow_path(
        "pub fn f<'a>(p: &'a Path) -> Cow<'a, Path> { Cow::Borrowed(p) }\n",
        &[
            "::std::borrow::Cow::Borrowed(::std::path::Path::new(\"\"))",
            "::std::borrow::Cow::Borrowed(::std::path::Path::new(\"xyzzy\"))",
        ]
    )]
    #[case::cow_osstr(
        "pub fn f<'a>(s: &'a OsStr) -> Cow<'a, OsStr> { Cow::Borrowed(s) }\n",
        &[
            "::std::borrow::Cow::Borrowed(::std::ffi::OsStr::new(\"\"))",
            "::std::borrow::Cow::Borrowed(::std::ffi::OsStr::new(\"xyzzy\"))",
        ]
    )]
    #[case::cow_other(
        "pub fn f<'a>(c: Cow<'a, CStr>) -> Cow<'a, CStr> { c }\n",
        &["::core::default::Default::default()"]
    )]
    #[case::one_tuple(
        "pub fn f(x: i32) -> (i32,) { (x + 1,) }\n",
        &["(0,)", "(1,)", "(-1,)"]
    )]
    #[case::two_tuple(
        "pub fn f(b: bool, x: u8) -> (bool, u8) { (!b, x + 1) }\n",
        &["(true, 0)", "(true, 1)", "(false, 0)", "(false, 1)"]
    )]
    #[case::default_named(
        "pub fn f(v: MyStruct) -> MyStruct { v }\n",
        &["::core::default::Default::default()"]
    )]
    #[case::default_generic_and_qself_bounded(
        "pub fn f<T: Trait>(v: <T as Trait>::Assoc) -> <T as Trait>::Assoc where <T as Trait>::Assoc: Default { v }\n",
        &["::core::default::Default::default()"]
    )]
    fn fn_value_recursive_option_result_collections_tuples_and_default(
        #[case] code: &str,
        #[case] expected: &[&str],
    ) {
        let plan = plan_item_fn(code, None);
        let labels: Vec<&str> = plan.candidates.iter().map(|c| c.label.as_ref()).collect();
        assert_eq!(labels, expected);
        assert!(plan.skips.is_empty());
        assert!(plan.insert_offset > 0);
    }

    #[test]
    fn fn_value_recursive_caps_depth_128_and_candidates_12() {
        use turtles_model::WorkspaceRelPath;

        use crate::SourceFile;
        use crate::operators::OperatorKind;
        use crate::schemata::{RewriteConfig, plan_file_mutations};

        assert_eq!(MAX_FN_VALUE_TYPE_DEPTH, 128);
        assert_eq!(MAX_FN_VALUE_CANDIDATES_PER_FN, 12);

        let plan_via_worker = |code: &str| {
            let source = SourceFile::from_text(
                WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
                code.to_owned(),
            )
            .unwrap();
            let cfg = RewriteConfig::new("depth_test");
            let mut next_id = 1;
            plan_file_mutations(&source, &cfg, &mut next_id).unwrap()
        };

        // Wide tuple (3^12 would explode without incremental cap) stops at exactly 12 candidates.
        let wide_tuple = "pub fn wide(x: i32) -> (i32, i32, i32, i32, i32, i32, i32, i32, i32, i32, i32, i32) { (x, x, x, x, x, x, x, x, x, x, x, x) }\n";
        let wide_plan = plan_item_fn(wide_tuple, None);
        assert_eq!(wide_plan.candidates.len(), MAX_FN_VALUE_CANDIDATES_PER_FN);
        assert!(wide_plan.skips.is_empty());

        // Depth 128: Option<...128...<bool>...> is allowed and capped at 12 candidates.
        let depth_128_ty = format!(
            "{}bool{}",
            "Option<".repeat(MAX_FN_VALUE_TYPE_DEPTH),
            ">".repeat(MAX_FN_VALUE_TYPE_DEPTH)
        );
        let code_128 = format!("pub fn deep_ok() -> {depth_128_ty} {{ None }}\n");
        let plan_128 = plan_via_worker(&code_128);
        let fn_sites_128 = plan_128
            .sites()
            .iter()
            .filter(|s| s.operator == OperatorKind::FnValue)
            .count();
        // `None` trivial body suppresses 1 of the 12 candidates -> 11 remaining + 1 FnTrivialBody.
        assert_eq!(fn_sites_128, MAX_FN_VALUE_CANDIDATES_PER_FN - 1);
        assert_eq!(plan_128.skip_breakdown().fn_trivial_body, 1);
        assert_eq!(plan_128.skip_breakdown().fn_signature, 0);

        // Depth 129: Option<...129...<bool>...> fails closed with FnSignature and 0 candidates.
        let depth_129_ty = format!(
            "{}bool{}",
            "Option<".repeat(MAX_FN_VALUE_TYPE_DEPTH + 1),
            ">".repeat(MAX_FN_VALUE_TYPE_DEPTH + 1)
        );
        let code_129 = format!("pub fn deep_fail() -> {depth_129_ty} {{ None }}\n");
        let plan_129 = plan_via_worker(&code_129);
        assert!(plan_129.sites().is_empty());
        assert_eq!(plan_129.skip_breakdown().fn_signature, 1);

        // Depth 129 with generic named wrapper also fails closed without recursion.
        let wrap_129_ty = format!(
            "{}i32{}",
            "Wrap<".repeat(MAX_FN_VALUE_TYPE_DEPTH + 1),
            ">".repeat(MAX_FN_VALUE_TYPE_DEPTH + 1)
        );
        let code_wrap_129 =
            format!("pub fn wrap_fail(v: {wrap_129_ty}) -> {wrap_129_ty} {{ v }}\n");
        let plan_wrap_129 = plan_via_worker(&code_wrap_129);
        assert!(plan_wrap_129.sites().is_empty());
        assert_eq!(plan_wrap_129.skip_breakdown().fn_signature, 1);
    }

    #[test]
    fn fn_value_recursive_trivial_body_dedup_and_inner_exclusions() {
        // Inner excluded types keep safe outer empty/None variant.
        let opt_mut = plan_item_fn(
            "pub fn f(x: &mut i32) -> Option<&mut i32> { Some(x) }\n",
            None,
        );
        assert_eq!(
            opt_mut
                .candidates
                .iter()
                .map(|c| c.label.as_ref())
                .collect::<Vec<_>>(),
            vec!["::core::option::Option::None"]
        );
        assert!(opt_mut.skips.is_empty());

        let vec_mut = plan_item_fn("pub fn f(x: &mut i32) -> Vec<&mut i32> { vec![x] }\n", None);
        assert_eq!(
            vec_mut
                .candidates
                .iter()
                .map(|c| c.label.as_ref())
                .collect::<Vec<_>>(),
            vec!["::std::vec::Vec::new()"]
        );
        assert!(vec_mut.skips.is_empty());

        // Result<&mut T, E> and tuples with unconstructible elements emit 0 candidates (no Default fallback).
        for zero_cand in [
            "pub fn f(x: &mut i32) -> Result<&mut i32, ()> { Ok(x) }\n",
            "pub fn f(x: &mut i32) -> (i32, &mut i32) { (1, x) }\n",
            "pub fn f(x: &mut i32) -> (i32, Result<&mut i32, ()>) { (1, Ok(x)) }\n",
        ] {
            let plan = plan_item_fn(zero_cand, None);
            assert!(
                plan.candidates.is_empty(),
                "expected 0 candidates for {zero_cand}"
            );
            assert!(plan.skips.is_empty(), "expected 0 skips for {zero_cand}");
        }

        // Recursive trivial-body dedup suppresses only the matching candidate with FnTrivialBody.
        let cases: &[(&str, &[&str])] = &[
            (
                "pub fn f() -> Option<i32> { None }\n",
                &[
                    "::core::option::Option::Some(0)",
                    "::core::option::Option::Some(1)",
                    "::core::option::Option::Some(-1)",
                ],
            ),
            (
                "pub fn f() -> Option<i32> { Some(0) }\n",
                &[
                    "::core::option::Option::None",
                    "::core::option::Option::Some(1)",
                    "::core::option::Option::Some(-1)",
                ],
            ),
            (
                "pub fn f() -> Result<bool, ()> { Ok(true) }\n",
                &["::core::result::Result::Ok(false)"],
            ),
            (
                "pub fn f() -> Vec<u8> { Vec::new() }\n",
                &["::std::vec![0]", "::std::vec![1]"],
            ),
            (
                "pub fn f() -> Vec<u8> { vec![] }\n",
                &["::std::vec![0]", "::std::vec![1]"],
            ),
            (
                "pub fn f() -> Vec<u8> { vec![1] }\n",
                &["::std::vec::Vec::new()", "::std::vec![0]"],
            ),
            (
                "pub fn f() -> HashMap<String, i32> { HashMap::new() }\n",
                &[],
            ),
            (
                "pub fn f() -> BTreeMap<i32, i32> { BTreeMap::new() }\n",
                &[],
            ),
            ("pub fn f() -> HashSet<i32> { HashSet::new() }\n", &[]),
            ("pub fn f() -> BTreeSet<i32> { BTreeSet::new() }\n", &[]),
            (
                "pub fn f() -> PathBuf { PathBuf::new() }\n",
                &["::std::path::PathBuf::from(\"xyzzy\")"],
            ),
            (
                "pub fn f() -> OsString { OsString::from(\"xyzzy\") }\n",
                &["::std::ffi::OsString::new()"],
            ),
            (
                "pub fn f() -> Cow<'static, str> { Cow::Borrowed(\"\") }\n",
                &["::std::borrow::Cow::Borrowed(\"xyzzy\")"],
            ),
            (
                "pub fn f() -> Cow<'static, [u8]> { Cow::Owned(vec![0]) }\n",
                &[
                    "::std::borrow::Cow::Borrowed(&[])",
                    "::std::borrow::Cow::Owned(::std::vec![1])",
                ],
            ),
            ("pub fn f() -> (u8,) { (0,) }\n", &["(1,)"]),
            (
                "pub fn f() -> (bool, u8) { (false, 1) }\n",
                &["(true, 0)", "(true, 1)", "(false, 0)"],
            ),
            ("pub fn f() -> MyType { Default::default() }\n", &[]),
            ("pub fn f() -> MyType { MyType::default() }\n", &[]),
            ("pub fn f() -> Self { Self::default() }\n", &[]),
        ];

        for &(code, expected) in cases {
            let plan = plan_item_fn(code, None);
            let labels: Vec<&str> = plan.candidates.iter().map(|c| c.label.as_ref()).collect();
            assert_eq!(labels, expected, "case: {code}");
            assert_eq!(
                plan.skips,
                vec![SkipMetricCategory::FnTrivialBody],
                "case: {code}"
            );
        }
    }

    #[rstest]
    #[case::vec_custom_alloc(
        "pub fn f<A>(v: Vec<u8, A>) -> Vec<u8, A> { v }\n",
        &[],
        &[SkipMetricCategory::FnSignature]
    )]
    #[case::hashmap_3_custom_hasher(
        "pub fn f<S>(m: HashMap<String, i32, S>) -> HashMap<String, i32, S> { m }\n",
        &[],
        &[SkipMetricCategory::FnSignature]
    )]
    #[case::hashset_2_custom_hasher(
        "pub fn f<S>(s: HashSet<i32, S>) -> HashSet<i32, S> { s }\n",
        &[],
        &[SkipMetricCategory::FnSignature]
    )]
    #[case::default_generic_and_qself(
        "pub fn f<T: Trait>(v: <T as Trait>::Assoc) -> <T as Trait>::Assoc { v }\n",
        &[],
        &[SkipMetricCategory::FnSignature]
    )]
    #[case::bare_generic(
        "pub fn f<T>(v: T) -> T { v }\n",
        &[],
        &[SkipMetricCategory::FnSignature]
    )]
    #[case::result_unbounded_ok(
        "pub fn f<T, E>(v: T) -> Result<T, E> { Ok(v) }\n",
        &[],
        &[SkipMetricCategory::FnSignature]
    )]
    #[case::tuple_with_unbounded(
        "pub fn f<T>(v: T) -> (i32, T) { (1, v) }\n",
        &[],
        &[SkipMetricCategory::FnSignature]
    )]
    #[case::option_unbounded_keeps_none(
        "pub fn f<T>(v: T) -> Option<T> { Some(v) }\n",
        &["::core::option::Option::None"],
        &[SkipMetricCategory::FnSignature]
    )]
    #[case::vec_unbounded_keeps_new(
        "pub fn f<T>(v: T) -> Vec<T> { vec![v] }\n",
        &["::std::vec::Vec::new()"],
        &[SkipMetricCategory::FnSignature]
    )]
    #[case::cow_slice_unbounded_keeps_empty(
        "pub fn f<'a, T>(s: &'a [T]) -> Cow<'a, [T]> { Cow::Borrowed(s) }\n",
        &["::std::borrow::Cow::Borrowed(&[])"],
        &[SkipMetricCategory::FnSignature]
    )]
    #[case::result_option_unbounded_keeps_ok_none(
        "pub fn f<T, E>(v: T) -> Result<Option<T>, E> { Ok(Some(v)) }\n",
        &["::core::result::Result::Ok(::core::option::Option::None)"],
        &[SkipMetricCategory::FnSignature]
    )]
    #[case::hashmap_unbounded_kv_keeps_new(
        "pub fn f<K, V>(m: HashMap<K, V>) -> HashMap<K, V> { m }\n",
        &["::std::collections::HashMap::new()"],
        &[]
    )]
    #[case::btreemap_unbounded_kv_keeps_new(
        "pub fn f<K, V>(m: BTreeMap<K, V>) -> BTreeMap<K, V> { m }\n",
        &["::std::collections::BTreeMap::new()"],
        &[]
    )]
    #[case::hashset_unbounded_t_keeps_new(
        "pub fn f<T>(s: HashSet<T>) -> HashSet<T> { s }\n",
        &["::std::collections::HashSet::new()"],
        &[]
    )]
    #[case::btreeset_unbounded_t_keeps_new(
        "pub fn f<T>(s: BTreeSet<T>) -> BTreeSet<T> { s }\n",
        &["::std::collections::BTreeSet::new()"],
        &[]
    )]
    #[case::result_concrete_ok_unbounded_err(
        "pub fn f<E>(x: i32) -> Result<i32, E> { Ok(x + 1) }\n",
        &[
            "::core::result::Result::Ok(0)",
            "::core::result::Result::Ok(1)",
            "::core::result::Result::Ok(-1)",
        ],
        &[]
    )]
    #[case::option_bounded_keeps_none_and_some_default(
        "pub fn f<T: Default>(v: T) -> Option<T> { Some(v) }\n",
        &[
            "::core::option::Option::None",
            "::core::option::Option::Some(::core::default::Default::default())",
        ],
        &[]
    )]
    fn fn_value_generics_suppresses_unbounded_default_and_preserves_concrete_siblings(
        #[case] code: &str,
        #[case] expected_candidates: &[&str],
        #[case] expected_skips: &[SkipMetricCategory],
    ) {
        let plan = plan_item_fn(code, None);
        let labels: Vec<&str> = plan.candidates.iter().map(|c| c.label.as_ref()).collect();
        assert_eq!(labels, expected_candidates, "case: {code}");
        assert_eq!(plan.skips, expected_skips, "case: {code}");
    }

    #[test]
    fn fn_value_generics_enclosing_impl_trait_nested_free_fn_and_depth_caps() {
        use turtles_model::WorkspaceRelPath;

        use crate::SourceFile;
        use crate::operators::OperatorKind;
        use crate::schemata::{RewriteConfig, plan_file_mutations};

        let plan_code = |code: &str| {
            let source = SourceFile::from_text(
                WorkspaceRelPath::try_from("src/lib.rs").unwrap(),
                code.to_owned(),
            )
            .unwrap();
            let cfg = RewriteConfig::new("gen_test");
            let mut next_id = 1;
            plan_file_mutations(&source, &cfg, &mut next_id).unwrap()
        };

        let code = r#"
pub struct Concrete;
pub struct Wrap<T>(pub T);

impl Concrete {
    pub fn make(&self) -> Self { Self }
}

impl<T> Wrap<T> {
    pub fn unbounded_self(&self) -> Self { todo_like(self) }
    pub fn unbounded_inner(&self) -> T { extract(self) }
    pub fn bounded_self(&self) -> Self where T: Default { Self(T::default()) }
    pub fn opt_inner(&self) -> Option<T> { None }
    pub fn nested_free_does_not_inherit(&self) -> i32 {
        fn inner_concrete(v: T) -> T { v }
        let _ = inner_concrete;
        42
    }
}

pub trait UnboundedTrait {
    fn produce(&self) -> Self { make_one(self) }
}

pub trait BoundedTrait: Default {
    fn produce(&self) -> Self { make_one(self) }
}
"#;
        let plan = plan_code(code);
        let fn_sites: Vec<(&str, &str)> = plan
            .sites()
            .iter()
            .filter(|s| s.operator == OperatorKind::FnValue)
            .map(|s| (s.enclosing_item_path.as_str(), s.replacement.label.as_ref()))
            .collect();

        // Concrete::make emits Default::default()
        assert!(fn_sites.contains(&("Concrete::make", "::core::default::Default::default()")));
        // Wrap<T>::unbounded_self and Wrap<T>::unbounded_inner emit zero FnValue sites
        assert!(
            !fn_sites
                .iter()
                .any(|(p, _)| *p == "Wrap<T>::unbounded_self")
        );
        assert!(
            !fn_sites
                .iter()
                .any(|(p, _)| *p == "Wrap<T>::unbounded_inner")
        );
        // Wrap<T>::bounded_self emits Default::default()
        assert!(fn_sites.contains(&(
            "Wrap<T>::bounded_self",
            "::core::default::Default::default()"
        )));
        // Wrap<T>::nested_free_does_not_inherit::inner_concrete is a free fn (`T` is not a generic param of `inner_concrete`)
        assert!(fn_sites.contains(&(
            "Wrap<T>::nested_free_does_not_inherit::inner_concrete",
            "::core::default::Default::default()"
        )));
        // UnboundedTrait::produce suppressed; BoundedTrait::produce emits Default::default()
        assert!(
            !fn_sites
                .iter()
                .any(|(p, _)| *p == "UnboundedTrait::produce")
        );
        assert!(fn_sites.contains(&(
            "BoundedTrait::produce",
            "::core::default::Default::default()"
        )));
        // Unbounded skips accounted under FnSignature:
        // unbounded_self + unbounded_inner + opt_inner (Some suppressed) + UnboundedTrait::produce = 4
        assert_eq!(plan.skip_breakdown().fn_signature, 4);

        // Depth 128 where-clause passes; depth 129 where-clause fails closed under FnSignature.
        let ty_128 = format!(
            "{}T{}",
            "Wrap<".repeat(MAX_FN_VALUE_TYPE_DEPTH),
            ">".repeat(MAX_FN_VALUE_TYPE_DEPTH)
        );
        let ok_where =
            format!("pub fn f<T>(x: {ty_128}) -> {ty_128} where {ty_128}: Default {{ x }}\n");
        let plan_128 = plan_code(&ok_where);
        assert_eq!(plan_128.sites().len(), 1);
        assert_eq!(plan_128.skip_breakdown().fn_signature, 0);

        let ty_129 = format!(
            "{}T{}",
            "Wrap<".repeat(MAX_FN_VALUE_TYPE_DEPTH + 1),
            ">".repeat(MAX_FN_VALUE_TYPE_DEPTH + 1)
        );
        let fail_where = format!("pub fn f<T>(x: T) -> T where {ty_129}: Default {{ x }}\n");
        let plan_129 = plan_code(&fail_where);
        assert!(plan_129.sites().is_empty());
        assert_eq!(plan_129.skip_breakdown().fn_signature, 1);
    }

    #[test]
    fn fn_value_tuple_default_cap_records_skip_and_preserves_trivial_and_generic_skips() {
        let mixed = plan_item_fn(
            "pub fn f(b: bool, x: u8, v: MyStruct) -> (bool, u8, MyStruct) { (!b, x + 1, v) }\n",
            None,
        );
        let mixed_labels: Vec<&str> = mixed.candidates.iter().map(|c| c.label.as_ref()).collect();
        assert_eq!(
            mixed_labels,
            vec!["(true, 0, ::core::default::Default::default())"]
        );
        assert_eq!(mixed.skips, vec![SkipMetricCategory::FnTupleCartesianCap]);

        // Trivial body matching the canonical fallback candidate records both FnTupleCartesianCap and FnTrivialBody.
        let trivial_mixed = plan_item_fn(
            "pub fn f() -> (i32, MyType) { (0, MyType::default()) }\n",
            None,
        );
        assert!(trivial_mixed.candidates.is_empty());
        assert_eq!(
            trivial_mixed.skips,
            vec![
                SkipMetricCategory::FnTupleCartesianCap,
                SkipMetricCategory::FnTrivialBody,
            ]
        );

        // Single-combination fallback tuple emits 1 candidate without FnTupleCartesianCap.
        let single_fallback = plan_item_fn(
            "pub fn f(a: CustomA, b: CustomB) -> (CustomA, CustomB) { (a, b) }\n",
            None,
        );
        let single_labels: Vec<&str> = single_fallback
            .candidates
            .iter()
            .map(|c| c.label.as_ref())
            .collect();
        assert_eq!(
            single_labels,
            vec!["(::core::default::Default::default(), ::core::default::Default::default())"]
        );
        assert!(single_fallback.skips.is_empty());

        // Tuple containing Option<MyStruct> preserves concrete None variants plus 1 capped fallback.
        let opt_tuple = plan_item_fn(
            "pub fn f(v: MyStruct, x: i32) -> (Option<MyStruct>, i32) { (Some(v), x + 1) }\n",
            None,
        );
        let opt_labels: Vec<&str> = opt_tuple
            .candidates
            .iter()
            .map(|c| c.label.as_ref())
            .collect();
        assert_eq!(
            opt_labels,
            vec![
                "(::core::option::Option::None, 0)",
                "(::core::option::Option::None, 1)",
                "(::core::option::Option::None, -1)",
                "(::core::option::Option::Some(::core::default::Default::default()), 0)",
            ]
        );
        assert_eq!(
            opt_tuple.skips,
            vec![SkipMetricCategory::FnTupleCartesianCap]
        );
    }

    #[test]
    fn const_fn_planning_synthesizes_only_msrv_189_const_safe_candidates() {
        let cases: &[(&str, &[&str], &[SkipMetricCategory])] = &[
            (
                "pub const fn add(a: i32, b: i32) -> i32 { a + b }\n",
                &["0", "1", "-1"],
                &[],
            ),
            (
                "pub const fn empty_str(flag: bool) -> &'static str { if flag { \"a\" } else { \"b\" } }\n",
                &["\"\"", "\"xyzzy\""],
                &[],
            ),
            (
                "pub const fn make_string(s: String) -> String { s }\n",
                &["::std::string::String::new()"],
                &[],
            ),
            (
                "pub const fn make_vec(v: Vec<u8>) -> Vec<u8> { v }\n",
                &["::std::vec::Vec::new()"],
                &[],
            ),
            (
                "pub const fn make_btreemap(m: BTreeMap<i32, i32>) -> BTreeMap<i32, i32> { m }\n",
                &["::std::collections::BTreeMap::new()"],
                &[],
            ),
            (
                "pub const fn make_btreeset(s: BTreeSet<i32>) -> BTreeSet<i32> { s }\n",
                &["::std::collections::BTreeSet::new()"],
                &[],
            ),
            (
                "pub const fn make_cow_str(s: Cow<'static, str>) -> Cow<'static, str> { s }\n",
                &[
                    "::std::borrow::Cow::Borrowed(\"\")",
                    "::std::borrow::Cow::Borrowed(\"xyzzy\")",
                ],
                &[],
            ),
            (
                "pub const fn make_cow_slice(s: Cow<'static, [u8]>) -> Cow<'static, [u8]> { s }\n",
                &["::std::borrow::Cow::Borrowed(&[])"],
                &[],
            ),
            (
                "pub const fn make_opt_custom(v: Option<MyStruct>) -> Option<MyStruct> { v }\n",
                &["::core::option::Option::None"],
                &[],
            ),
            (
                "pub const fn make_custom(v: MyStruct) -> MyStruct { v }\n",
                &[],
                &[],
            ),
            (
                "pub const fn make_hashmap(m: HashMap<i32, i32>) -> HashMap<i32, i32> { m }\n",
                &[],
                &[],
            ),
            (
                "pub const fn make_pathbuf(p: PathBuf) -> PathBuf { p }\n",
                &[],
                &[],
            ),
            (
                "pub const fn make_osstring(s: OsString) -> OsString { s }\n",
                &[],
                &[],
            ),
            (
                "pub const fn make_tuple_custom(x: i32, v: MyStruct) -> (i32, MyStruct) { (x, v) }\n",
                &[],
                &[],
            ),
            (
                "pub const fn make_tuple_const(b: bool, x: u8) -> (bool, u8) { (!b, x + 1) }\n",
                &["(true, 0)", "(true, 1)", "(false, 0)", "(false, 1)"],
                &[],
            ),
            (
                "pub const fn trivial_zero() -> i32 { 0 }\n",
                &["1", "-1"],
                &[SkipMetricCategory::FnTrivialBody],
            ),
            (
                "pub const fn stub_const() -> i32 { todo!() }\n",
                &[],
                &[SkipMetricCategory::FnStubBody],
            ),
            (
                "pub const fn excluded_ptr(p: *const i32) -> *const i32 { p }\n",
                &[],
                &[SkipMetricCategory::FnSignature],
            ),
        ];

        for &(code, expected, expected_skips) in cases {
            let plan = plan_item_fn(code, None);
            let labels: Vec<&str> = plan.candidates.iter().map(|c| c.label.as_ref()).collect();
            assert_eq!(labels, expected, "case: {code}");
            assert_eq!(plan.skips, expected_skips, "case: {code}");
        }
    }
}
