//! Stub-macro body detection and depth-bounded recursive trivial-body
//! deduplication for `FnValue` return-type replacements.

use super::fn_value::{CowKind, MAX_FN_VALUE_TYPE_DEPTH, ReturnTypeSpec};

pub(super) fn is_stub_macro_body(block: &syn::Block) -> bool {
    let [stmt] = block.stmts.as_slice() else {
        return false;
    };
    match stmt {
        syn::Stmt::Macro(stmt_macro) => is_stub_macro_path(&stmt_macro.mac.path),
        syn::Stmt::Expr(expr, _) => is_stub_macro_expr(expr),
        _ => false,
    }
}

fn is_stub_macro_expr(mut expr: &syn::Expr) -> bool {
    loop {
        match expr {
            syn::Expr::Paren(paren) => expr = &paren.expr,
            syn::Expr::Group(group) => expr = &group.expr,
            syn::Expr::Block(block_expr)
                if block_expr.attrs.is_empty() && block_expr.label.is_none() =>
            {
                return is_stub_macro_body(&block_expr.block);
            }
            syn::Expr::Macro(expr_macro) => return is_stub_macro_path(&expr_macro.mac.path),
            _ => return false,
        }
    }
}

fn is_stub_macro_path(path: &syn::Path) -> bool {
    let Some(last) = path.segments.last() else {
        return false;
    };
    if !matches!(last.arguments, syn::PathArguments::None) {
        return false;
    }
    matches!(
        last.ident.to_string().as_str(),
        "todo" | "unimplemented" | "unreachable"
    )
}

enum TrivialBody<'a> {
    EmptyUnit,
    Expr(&'a syn::Expr),
}

fn extract_trivial_body(block: &syn::Block) -> Option<TrivialBody<'_>> {
    match block.stmts.as_slice() {
        [] => Some(TrivialBody::EmptyUnit),
        [syn::Stmt::Expr(expr, _)] => unwrap_trivial_expr(expr),
        _ => None,
    }
}

fn unwrap_trivial_expr(mut expr: &syn::Expr) -> Option<TrivialBody<'_>> {
    loop {
        match expr {
            syn::Expr::Paren(paren) => expr = &paren.expr,
            syn::Expr::Group(group) => expr = &group.expr,
            syn::Expr::Block(block_expr)
                if block_expr.attrs.is_empty() && block_expr.label.is_none() =>
            {
                return extract_trivial_body(&block_expr.block);
            }
            syn::Expr::Return(ret) => match &ret.expr {
                None => return Some(TrivialBody::EmptyUnit),
                Some(inner) => expr = inner,
            },
            _ => return Some(TrivialBody::Expr(expr)),
        }
    }
}

fn unwrap_value_expr(mut expr: &syn::Expr) -> &syn::Expr {
    loop {
        match expr {
            syn::Expr::Paren(paren) => expr = &paren.expr,
            syn::Expr::Group(group) => expr = &group.expr,
            _ => return expr,
        }
    }
}

pub(super) fn trivial_candidate_label(spec: &ReturnTypeSpec, block: &syn::Block) -> Option<String> {
    let body = extract_trivial_body(block)?;
    match (spec, body) {
        (ReturnTypeSpec::Unit, TrivialBody::EmptyUnit) => Some("()".to_owned()),
        (_, TrivialBody::Expr(expr)) => match_trivial_expr(spec, expr, 0),
        _ => None,
    }
}

fn match_trivial_expr(spec: &ReturnTypeSpec, expr: &syn::Expr, depth: usize) -> Option<String> {
    if depth > MAX_FN_VALUE_TYPE_DEPTH {
        return None;
    }
    let expr = unwrap_value_expr(expr);
    match spec {
        ReturnTypeSpec::Unit => match expr {
            syn::Expr::Tuple(tuple) if tuple.elems.is_empty() => Some("()".to_owned()),
            _ => None,
        },
        ReturnTypeSpec::Bool => match expr {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Bool(lit_bool),
                ..
            }) => Some(if lit_bool.value { "true" } else { "false" }.to_owned()),
            _ => None,
        },
        ReturnTypeSpec::SignedInt => match_trivial_signed_int(expr).map(str::to_owned),
        ReturnTypeSpec::UnsignedInt => match_trivial_unsigned_int(expr).map(str::to_owned),
        ReturnTypeSpec::Float => match_trivial_float(expr).map(str::to_owned),
        ReturnTypeSpec::SharedStr => match extract_str_lit(expr) {
            Some("") => Some("\"\"".to_owned()),
            Some("xyzzy") => Some("\"xyzzy\"".to_owned()),
            _ => None,
        },
        ReturnTypeSpec::String => match_trivial_string(expr).map(str::to_owned),
        ReturnTypeSpec::Option(inner) => match_trivial_option(inner.as_deref(), expr, depth),
        ReturnTypeSpec::Result(inner) => match_trivial_result(inner.as_deref(), expr, depth),
        ReturnTypeSpec::Vec(inner) => match_trivial_vec(inner.as_deref(), expr, depth),
        ReturnTypeSpec::HashMap => {
            if is_zero_arg_assoc_call(expr, "new", is_hashmap_type_segments) {
                Some("::std::collections::HashMap::new()".to_owned())
            } else {
                None
            }
        }
        ReturnTypeSpec::BTreeMap => {
            if is_zero_arg_assoc_call(expr, "new", is_btreemap_type_segments) {
                Some("::std::collections::BTreeMap::new()".to_owned())
            } else {
                None
            }
        }
        ReturnTypeSpec::HashSet => {
            if is_zero_arg_assoc_call(expr, "new", is_hashset_type_segments) {
                Some("::std::collections::HashSet::new()".to_owned())
            } else {
                None
            }
        }
        ReturnTypeSpec::BTreeSet => {
            if is_zero_arg_assoc_call(expr, "new", is_btreeset_type_segments) {
                Some("::std::collections::BTreeSet::new()".to_owned())
            } else {
                None
            }
        }
        ReturnTypeSpec::PathBuf => match_trivial_pathbuf(expr).map(str::to_owned),
        ReturnTypeSpec::OsString => match_trivial_osstring(expr).map(str::to_owned),
        ReturnTypeSpec::Cow(kind) => match_trivial_cow(kind, expr, depth),
        ReturnTypeSpec::Tuple(elem_specs) => match_trivial_tuple(elem_specs, expr, depth),
        ReturnTypeSpec::DefaultFallback => {
            if is_default_call(expr) {
                Some("::core::default::Default::default()".to_owned())
            } else {
                None
            }
        }
    }
}

fn match_trivial_signed_int(expr: &syn::Expr) -> Option<&'static str> {
    match unwrap_value_expr(expr) {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(int_lit),
            ..
        }) => match int_lit.base10_parse::<i128>().ok()? {
            0 => Some("0"),
            1 => Some("1"),
            _ => None,
        },
        syn::Expr::Unary(syn::ExprUnary {
            op: syn::UnOp::Neg(_),
            expr: inner,
            ..
        }) => match unwrap_value_expr(inner) {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Int(int_lit),
                ..
            }) => match int_lit.base10_parse::<i128>().ok()? {
                0 => Some("0"),
                1 => Some("-1"),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

fn match_trivial_unsigned_int(expr: &syn::Expr) -> Option<&'static str> {
    match unwrap_value_expr(expr) {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(int_lit),
            ..
        }) => match int_lit.base10_parse::<u128>().ok()? {
            0 => Some("0"),
            1 => Some("1"),
            _ => None,
        },
        _ => None,
    }
}

fn match_trivial_float(expr: &syn::Expr) -> Option<&'static str> {
    match unwrap_value_expr(expr) {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Float(float_lit),
            ..
        }) => {
            let val = float_lit.base10_parse::<f64>().ok()?;
            if val == 0.0 {
                Some("0.0")
            } else if val == 1.0 {
                Some("1.0")
            } else {
                None
            }
        }
        syn::Expr::Unary(syn::ExprUnary {
            op: syn::UnOp::Neg(_),
            expr: inner,
            ..
        }) => match unwrap_value_expr(inner) {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Float(float_lit),
                ..
            }) => {
                let val = float_lit.base10_parse::<f64>().ok()?;
                if val == 0.0 {
                    Some("0.0")
                } else if val == 1.0 {
                    Some("-1.0")
                } else {
                    None
                }
            }
            _ => None,
        },
        _ => None,
    }
}

fn extract_str_lit(expr: &syn::Expr) -> Option<&'static str> {
    let syn::Expr::Lit(syn::ExprLit {
        lit: syn::Lit::Str(str_lit),
        ..
    }) = unwrap_value_expr(expr)
    else {
        return None;
    };
    match str_lit.value().as_str() {
        "" => Some(""),
        "xyzzy" => Some("xyzzy"),
        _ => None,
    }
}

fn match_trivial_string(expr: &syn::Expr) -> Option<&'static str> {
    match unwrap_value_expr(expr) {
        syn::Expr::Call(call) => {
            let (leading_colon, prefix, method) = split_unqualified_call_path(&call.func)?;
            if !is_string_type_segments(leading_colon, &prefix) {
                return None;
            }
            match (method.as_str(), call.args.len()) {
                ("new", 0) => Some("::std::string::String::new()"),
                ("from", 1) => match extract_str_lit(&call.args[0]) {
                    Some("") => Some("::std::string::String::new()"),
                    Some("xyzzy") => Some("::std::string::String::from(\"xyzzy\")"),
                    _ => None,
                },
                _ => None,
            }
        }
        syn::Expr::MethodCall(method_call) if method_call.args.is_empty() => {
            let method = method_call.method.to_string();
            if !matches!(method.as_str(), "to_string" | "to_owned" | "into") {
                return None;
            }
            match extract_str_lit(&method_call.receiver) {
                Some("") => Some("::std::string::String::new()"),
                Some("xyzzy") => Some("::std::string::String::from(\"xyzzy\")"),
                _ => None,
            }
        }
        _ => None,
    }
}

fn match_trivial_option(
    inner: Option<&ReturnTypeSpec>,
    expr: &syn::Expr,
    depth: usize,
) -> Option<String> {
    match unwrap_value_expr(expr) {
        syn::Expr::Path(expr_path) if expr_path.qself.is_none() => {
            let segments: Vec<&syn::PathSegment> = expr_path.path.segments.iter().collect();
            let last = segments.last()?;
            if !matches!(last.arguments, syn::PathArguments::None) || last.ident != "None" {
                return None;
            }
            let prefix = &segments[..segments.len() - 1];
            let valid = prefix.is_empty() && expr_path.path.leading_colon.is_none()
                || is_option_type_segments(expr_path.path.leading_colon.is_some(), prefix);
            if valid {
                Some("::core::option::Option::None".to_owned())
            } else {
                None
            }
        }
        syn::Expr::Call(call) if call.args.len() == 1 => {
            let inner_spec = inner?;
            let (leading_colon, prefix, variant) = split_unqualified_call_path(&call.func)?;
            if variant != "Some" {
                return None;
            }
            let valid = (prefix.is_empty() && !leading_colon)
                || is_option_type_segments(leading_colon, &prefix);
            if !valid {
                return None;
            }
            let inner_label = match_trivial_expr(inner_spec, &call.args[0], depth + 1)?;
            Some(format!("::core::option::Option::Some({inner_label})"))
        }
        _ => None,
    }
}

fn match_trivial_result(
    inner: Option<&ReturnTypeSpec>,
    expr: &syn::Expr,
    depth: usize,
) -> Option<String> {
    let syn::Expr::Call(call) = unwrap_value_expr(expr) else {
        return None;
    };
    if call.args.len() != 1 {
        return None;
    }
    let inner_spec = inner?;
    let (leading_colon, prefix, variant) = split_unqualified_call_path(&call.func)?;
    if variant != "Ok" {
        return None;
    }
    let valid = (prefix.is_empty() && !leading_colon)
        || prefix.last().is_some_and(|seg| seg.ident == "Result");
    if !valid {
        return None;
    }
    let inner_label = match_trivial_expr(inner_spec, &call.args[0], depth + 1)?;
    Some(format!("::core::result::Result::Ok({inner_label})"))
}

fn match_trivial_vec(
    inner: Option<&ReturnTypeSpec>,
    expr: &syn::Expr,
    depth: usize,
) -> Option<String> {
    match unwrap_value_expr(expr) {
        syn::Expr::Call(_) if is_zero_arg_assoc_call(expr, "new", is_vec_type_segments) => {
            Some("::std::vec::Vec::new()".to_owned())
        }
        syn::Expr::Macro(expr_macro) => {
            let elems = parse_vec_macro_args(&expr_macro.mac)?;
            match elems.as_slice() {
                [] => Some("::std::vec::Vec::new()".to_owned()),
                [elem] => {
                    let inner_spec = inner?;
                    let inner_label = match_trivial_expr(inner_spec, elem, depth + 1)?;
                    Some(format!("::std::vec![{inner_label}]"))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn match_trivial_pathbuf(expr: &syn::Expr) -> Option<&'static str> {
    let syn::Expr::Call(call) = unwrap_value_expr(expr) else {
        return None;
    };
    let (leading_colon, prefix, method) = split_unqualified_call_path(&call.func)?;
    if !is_pathbuf_type_segments(leading_colon, &prefix) {
        return None;
    }
    match (method.as_str(), call.args.len()) {
        ("new", 0) => Some("::std::path::PathBuf::new()"),
        ("from", 1) => match extract_str_lit(&call.args[0]) {
            Some("") => Some("::std::path::PathBuf::new()"),
            Some("xyzzy") => Some("::std::path::PathBuf::from(\"xyzzy\")"),
            _ => None,
        },
        _ => None,
    }
}

fn match_trivial_osstring(expr: &syn::Expr) -> Option<&'static str> {
    let syn::Expr::Call(call) = unwrap_value_expr(expr) else {
        return None;
    };
    let (leading_colon, prefix, method) = split_unqualified_call_path(&call.func)?;
    if !is_osstring_type_segments(leading_colon, &prefix) {
        return None;
    }
    match (method.as_str(), call.args.len()) {
        ("new", 0) => Some("::std::ffi::OsString::new()"),
        ("from", 1) => match extract_str_lit(&call.args[0]) {
            Some("") => Some("::std::ffi::OsString::new()"),
            Some("xyzzy") => Some("::std::ffi::OsString::from(\"xyzzy\")"),
            _ => None,
        },
        _ => None,
    }
}

fn match_trivial_cow(kind: &CowKind, expr: &syn::Expr, depth: usize) -> Option<String> {
    let syn::Expr::Call(call) = unwrap_value_expr(expr) else {
        return None;
    };
    if call.args.len() != 1 {
        return None;
    }
    let (leading_colon, prefix, variant) = split_unqualified_call_path(&call.func)?;
    if !is_cow_type_segments(leading_colon, &prefix) {
        return None;
    }
    let arg = unwrap_value_expr(&call.args[0]);
    match (variant.as_str(), kind) {
        ("Borrowed", CowKind::Str) => match extract_str_lit(arg) {
            Some("") => Some("::std::borrow::Cow::Borrowed(\"\")".to_owned()),
            Some("xyzzy") => Some("::std::borrow::Cow::Borrowed(\"xyzzy\")".to_owned()),
            _ => None,
        },
        ("Borrowed", CowKind::Slice(_)) => {
            if is_empty_slice_ref(arg) {
                Some("::std::borrow::Cow::Borrowed(&[])".to_owned())
            } else {
                None
            }
        }
        ("Owned", CowKind::Slice(inner)) => {
            let syn::Expr::Macro(expr_macro) = arg else {
                return None;
            };
            let elems = parse_vec_macro_args(&expr_macro.mac)?;
            let [elem] = elems.as_slice() else {
                return None;
            };
            let inner_spec = inner.as_deref()?;
            let inner_label = match_trivial_expr(inner_spec, elem, depth + 1)?;
            Some(format!(
                "::std::borrow::Cow::Owned(::std::vec![{inner_label}])"
            ))
        }
        ("Borrowed", CowKind::Path) => match match_path_or_osstr_new(arg, is_path_type_segments) {
            Some("") => {
                Some("::std::borrow::Cow::Borrowed(::std::path::Path::new(\"\"))".to_owned())
            }
            Some("xyzzy") => {
                Some("::std::borrow::Cow::Borrowed(::std::path::Path::new(\"xyzzy\"))".to_owned())
            }
            _ => None,
        },
        ("Borrowed", CowKind::OsStr) => {
            match match_path_or_osstr_new(arg, is_osstr_type_segments) {
                Some("") => {
                    Some("::std::borrow::Cow::Borrowed(::std::ffi::OsStr::new(\"\"))".to_owned())
                }
                Some("xyzzy") => Some(
                    "::std::borrow::Cow::Borrowed(::std::ffi::OsStr::new(\"xyzzy\"))".to_owned(),
                ),
                _ => None,
            }
        }
        _ => None,
    }
}

fn match_trivial_tuple(
    elem_specs: &[ReturnTypeSpec],
    expr: &syn::Expr,
    depth: usize,
) -> Option<String> {
    let syn::Expr::Tuple(tuple) = unwrap_value_expr(expr) else {
        return None;
    };
    if tuple.elems.len() != elem_specs.len() {
        return None;
    }
    let mut parts = Vec::with_capacity(elem_specs.len());
    for (spec, elem_expr) in elem_specs.iter().zip(tuple.elems.iter()) {
        parts.push(match_trivial_expr(spec, elem_expr, depth + 1)?);
    }
    if parts.len() == 1 {
        Some(format!("({},)", parts[0]))
    } else {
        Some(format!("({})", parts.join(", ")))
    }
}

fn is_default_call(expr: &syn::Expr) -> bool {
    let syn::Expr::Call(call) = unwrap_value_expr(expr) else {
        return false;
    };
    if !call.args.is_empty() {
        return false;
    }
    let syn::Expr::Path(func_path) = unwrap_value_expr(&call.func) else {
        return false;
    };
    let Some(last) = func_path.path.segments.last() else {
        return false;
    };
    if last.ident != "default" || !matches!(last.arguments, syn::PathArguments::None) {
        return false;
    }
    func_path.qself.is_some() || func_path.path.segments.len() >= 2
}

fn split_unqualified_call_path(func: &syn::Expr) -> Option<(bool, Vec<&syn::PathSegment>, String)> {
    let syn::Expr::Path(func_path) = unwrap_value_expr(func) else {
        return None;
    };
    if func_path.qself.is_some() {
        return None;
    }
    let segments: Vec<&syn::PathSegment> = func_path.path.segments.iter().collect();
    let last = segments.last()?;
    if !matches!(last.arguments, syn::PathArguments::None) {
        return None;
    }
    let prefix = segments[..segments.len() - 1].to_vec();
    Some((
        func_path.path.leading_colon.is_some(),
        prefix,
        last.ident.to_string(),
    ))
}

fn is_zero_arg_assoc_call(
    expr: &syn::Expr,
    method_name: &str,
    prefix_match: fn(bool, &[&syn::PathSegment]) -> bool,
) -> bool {
    let syn::Expr::Call(call) = unwrap_value_expr(expr) else {
        return false;
    };
    if !call.args.is_empty() {
        return false;
    }
    let Some((leading_colon, prefix, method)) = split_unqualified_call_path(&call.func) else {
        return false;
    };
    method == method_name && prefix_match(leading_colon, &prefix)
}

fn match_path_or_osstr_new(
    expr: &syn::Expr,
    prefix_match: fn(bool, &[&syn::PathSegment]) -> bool,
) -> Option<&'static str> {
    let syn::Expr::Call(call) = unwrap_value_expr(expr) else {
        return None;
    };
    if call.args.len() != 1 {
        return None;
    }
    let (leading_colon, prefix, method) = split_unqualified_call_path(&call.func)?;
    if method != "new" || !prefix_match(leading_colon, &prefix) {
        return None;
    }
    extract_str_lit(&call.args[0])
}

fn is_empty_slice_ref(expr: &syn::Expr) -> bool {
    let syn::Expr::Reference(reference) = unwrap_value_expr(expr) else {
        return false;
    };
    if reference.mutability.is_some() {
        return false;
    }
    matches!(
        unwrap_value_expr(&reference.expr),
        syn::Expr::Array(arr) if arr.elems.is_empty()
    )
}

fn parse_vec_macro_args(mac: &syn::Macro) -> Option<Vec<syn::Expr>> {
    if !is_vec_macro_path(&mac.path) {
        return None;
    }
    if mac.tokens.is_empty() {
        return Some(Vec::new());
    }
    let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
    let elems = syn::parse::Parser::parse2(parser, mac.tokens.clone()).ok()?;
    Some(elems.into_iter().collect())
}

fn is_vec_macro_path(path: &syn::Path) -> bool {
    if path
        .segments
        .iter()
        .any(|seg| !matches!(seg.arguments, syn::PathArguments::None))
    {
        return false;
    }
    match path.segments.len() {
        1 => path.leading_colon.is_none() && path.segments[0].ident == "vec",
        2 => {
            (path.segments[0].ident == "std" || path.segments[0].ident == "alloc")
                && path.segments[1].ident == "vec"
        }
        _ => false,
    }
}

fn non_final_segments_have_no_args(segments: &[&syn::PathSegment]) -> bool {
    segments
        .iter()
        .take(segments.len().saturating_sub(1))
        .all(|seg| matches!(seg.arguments, syn::PathArguments::None))
}

fn all_segments_have_no_args(segments: &[&syn::PathSegment]) -> bool {
    segments
        .iter()
        .all(|seg| matches!(seg.arguments, syn::PathArguments::None))
}

pub(super) fn is_string_type_segments(leading_colon: bool, segments: &[&syn::PathSegment]) -> bool {
    if !all_segments_have_no_args(segments) {
        return false;
    }
    match segments.len() {
        1 => !leading_colon && segments[0].ident == "String",
        3 => {
            (segments[0].ident == "std" || segments[0].ident == "alloc")
                && segments[1].ident == "string"
                && segments[2].ident == "String"
        }
        _ => false,
    }
}

pub(super) fn is_option_type_segments(leading_colon: bool, segments: &[&syn::PathSegment]) -> bool {
    if !non_final_segments_have_no_args(segments) {
        return false;
    }
    match segments.len() {
        1 => !leading_colon && segments[0].ident == "Option",
        3 => {
            (segments[0].ident == "core" || segments[0].ident == "std")
                && segments[1].ident == "option"
                && segments[2].ident == "Option"
        }
        _ => false,
    }
}

pub(super) fn is_vec_type_segments(leading_colon: bool, segments: &[&syn::PathSegment]) -> bool {
    if !non_final_segments_have_no_args(segments) {
        return false;
    }
    match segments.len() {
        1 => !leading_colon && segments[0].ident == "Vec",
        3 => {
            (segments[0].ident == "std" || segments[0].ident == "alloc")
                && segments[1].ident == "vec"
                && segments[2].ident == "Vec"
        }
        _ => false,
    }
}

pub(super) fn is_hashmap_type_segments(
    leading_colon: bool,
    segments: &[&syn::PathSegment],
) -> bool {
    if !non_final_segments_have_no_args(segments) {
        return false;
    }
    match segments.len() {
        1 => !leading_colon && segments[0].ident == "HashMap",
        3 => {
            segments[0].ident == "std"
                && segments[1].ident == "collections"
                && segments[2].ident == "HashMap"
        }
        4 => {
            segments[0].ident == "std"
                && segments[1].ident == "collections"
                && segments[2].ident == "hash_map"
                && segments[3].ident == "HashMap"
        }
        _ => false,
    }
}

pub(super) fn is_btreemap_type_segments(
    leading_colon: bool,
    segments: &[&syn::PathSegment],
) -> bool {
    if !non_final_segments_have_no_args(segments) {
        return false;
    }
    match segments.len() {
        1 => !leading_colon && segments[0].ident == "BTreeMap",
        3 => {
            (segments[0].ident == "std" || segments[0].ident == "alloc")
                && segments[1].ident == "collections"
                && segments[2].ident == "BTreeMap"
        }
        4 => {
            (segments[0].ident == "std" || segments[0].ident == "alloc")
                && segments[1].ident == "collections"
                && segments[2].ident == "btree_map"
                && segments[3].ident == "BTreeMap"
        }
        _ => false,
    }
}

pub(super) fn is_hashset_type_segments(
    leading_colon: bool,
    segments: &[&syn::PathSegment],
) -> bool {
    if !non_final_segments_have_no_args(segments) {
        return false;
    }
    match segments.len() {
        1 => !leading_colon && segments[0].ident == "HashSet",
        3 => {
            segments[0].ident == "std"
                && segments[1].ident == "collections"
                && segments[2].ident == "HashSet"
        }
        4 => {
            segments[0].ident == "std"
                && segments[1].ident == "collections"
                && segments[2].ident == "hash_set"
                && segments[3].ident == "HashSet"
        }
        _ => false,
    }
}

pub(super) fn is_btreeset_type_segments(
    leading_colon: bool,
    segments: &[&syn::PathSegment],
) -> bool {
    if !non_final_segments_have_no_args(segments) {
        return false;
    }
    match segments.len() {
        1 => !leading_colon && segments[0].ident == "BTreeSet",
        3 => {
            (segments[0].ident == "std" || segments[0].ident == "alloc")
                && segments[1].ident == "collections"
                && segments[2].ident == "BTreeSet"
        }
        4 => {
            (segments[0].ident == "std" || segments[0].ident == "alloc")
                && segments[1].ident == "collections"
                && segments[2].ident == "btree_set"
                && segments[3].ident == "BTreeSet"
        }
        _ => false,
    }
}

pub(super) fn is_pathbuf_type_segments(
    leading_colon: bool,
    segments: &[&syn::PathSegment],
) -> bool {
    if !all_segments_have_no_args(segments) {
        return false;
    }
    match segments.len() {
        1 => !leading_colon && segments[0].ident == "PathBuf",
        3 => {
            segments[0].ident == "std"
                && segments[1].ident == "path"
                && segments[2].ident == "PathBuf"
        }
        _ => false,
    }
}

pub(super) fn is_osstring_type_segments(
    leading_colon: bool,
    segments: &[&syn::PathSegment],
) -> bool {
    if !all_segments_have_no_args(segments) {
        return false;
    }
    match segments.len() {
        1 => !leading_colon && segments[0].ident == "OsString",
        3 => {
            segments[0].ident == "std"
                && segments[1].ident == "ffi"
                && segments[2].ident == "OsString"
        }
        4 => {
            segments[0].ident == "std"
                && segments[1].ident == "ffi"
                && segments[2].ident == "os_str"
                && segments[3].ident == "OsString"
        }
        _ => false,
    }
}

pub(super) fn is_cow_type_segments(leading_colon: bool, segments: &[&syn::PathSegment]) -> bool {
    if !non_final_segments_have_no_args(segments) {
        return false;
    }
    match segments.len() {
        1 => !leading_colon && segments[0].ident == "Cow",
        3 => {
            (segments[0].ident == "std" || segments[0].ident == "alloc")
                && segments[1].ident == "borrow"
                && segments[2].ident == "Cow"
        }
        _ => false,
    }
}

pub(super) fn is_path_type_segments(leading_colon: bool, segments: &[&syn::PathSegment]) -> bool {
    if !all_segments_have_no_args(segments) {
        return false;
    }
    match segments.len() {
        1 => !leading_colon && segments[0].ident == "Path",
        3 => {
            segments[0].ident == "std" && segments[1].ident == "path" && segments[2].ident == "Path"
        }
        _ => false,
    }
}

pub(super) fn is_osstr_type_segments(leading_colon: bool, segments: &[&syn::PathSegment]) -> bool {
    if !all_segments_have_no_args(segments) {
        return false;
    }
    match segments.len() {
        1 => !leading_colon && segments[0].ident == "OsStr",
        3 => {
            segments[0].ident == "std" && segments[1].ident == "ffi" && segments[2].ident == "OsStr"
        }
        4 => {
            segments[0].ident == "std"
                && segments[1].ident == "ffi"
                && segments[2].ident == "os_str"
                && segments[3].ident == "OsStr"
        }
        _ => false,
    }
}
