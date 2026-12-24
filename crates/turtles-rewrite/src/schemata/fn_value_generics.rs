//! Strictly iterative, 128-level depth-bounded generic-scope extraction and
//! explicit `Default`-bound checking for `FnValue` fallback suppression.

use std::collections::BTreeSet;

use super::fn_value::MAX_FN_VALUE_TYPE_DEPTH;

/// Marker error returned when a type, path, or bound exceeds `MAX_FN_VALUE_TYPE_DEPTH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DepthLimitExceeded;

#[derive(Debug, Clone, PartialEq, Eq)]
enum SelfKind {
    None,
    Trait {
        self_is_default: bool,
    },
    Impl {
        self_ty_param_refs: BTreeSet<String>,
        self_ty_proj_keys: Vec<String>,
        self_ty_has_opaque_generic_proj: bool,
        self_ty_key: Option<String>,
        self_is_default: bool,
    },
}

/// Generic type-parameter scope captured from an immediately enclosing `impl` or `trait`.
#[derive(Debug, Clone)]
pub(super) struct EnclosingGenericScope {
    type_params: BTreeSet<String>,
    default_bounded_params: BTreeSet<String>,
    default_bounded_type_keys: BTreeSet<String>,
    self_kind: SelfKind,
    depth_exceeded: bool,
}

impl EnclosingGenericScope {
    pub(super) fn from_impl(item_impl: &syn::ItemImpl) -> Self {
        let mut type_params = BTreeSet::new();
        let mut default_bounded_params = BTreeSet::new();
        let mut default_bounded_type_keys = BTreeSet::new();
        let mut self_is_default = false;
        let mut depth_exceeded = false;

        collect_generics(
            &item_impl.generics,
            &mut type_params,
            &mut default_bounded_params,
            &mut default_bounded_type_keys,
            &mut self_is_default,
            &mut depth_exceeded,
            false,
        );

        if let Some((trait_path, _)) = &item_impl.trait_
            && check_path_depth(trait_path, MAX_FN_VALUE_TYPE_DEPTH).is_err()
        {
            depth_exceeded = true;
        }

        let self_ty_key = match canonicalize_type_key(&item_impl.self_ty, MAX_FN_VALUE_TYPE_DEPTH) {
            Ok(key) => key,
            Err(DepthLimitExceeded) => {
                depth_exceeded = true;
                None
            }
        };

        let mut self_ty_param_refs = BTreeSet::new();
        let mut self_ty_proj_keys = Vec::new();
        let mut self_ty_has_opaque_generic_proj = false;
        if collect_impl_self_ty_refs(
            &item_impl.self_ty,
            &type_params,
            &mut self_ty_param_refs,
            &mut self_ty_proj_keys,
            &mut self_ty_has_opaque_generic_proj,
            MAX_FN_VALUE_TYPE_DEPTH,
        )
        .is_err()
        {
            depth_exceeded = true;
        }

        Self {
            type_params,
            default_bounded_params,
            default_bounded_type_keys,
            self_kind: SelfKind::Impl {
                self_ty_param_refs,
                self_ty_proj_keys,
                self_ty_has_opaque_generic_proj,
                self_ty_key,
                self_is_default,
            },
            depth_exceeded,
        }
    }

    pub(super) fn from_trait(item_trait: &syn::ItemTrait) -> Self {
        let mut type_params = BTreeSet::new();
        let mut default_bounded_params = BTreeSet::new();
        let mut default_bounded_type_keys = BTreeSet::new();
        let mut self_is_default = bounds_include_default(&item_trait.supertraits);
        let mut depth_exceeded =
            check_bounds_depth(&item_trait.supertraits, MAX_FN_VALUE_TYPE_DEPTH).is_err();

        collect_generics(
            &item_trait.generics,
            &mut type_params,
            &mut default_bounded_params,
            &mut default_bounded_type_keys,
            &mut self_is_default,
            &mut depth_exceeded,
            false,
        );

        Self {
            type_params,
            default_bounded_params,
            default_bounded_type_keys,
            self_kind: SelfKind::Trait { self_is_default },
            depth_exceeded,
        }
    }
}

/// Merged generic type-parameter and `Default`-bound scope for a single function or method.
#[derive(Debug, Clone)]
pub(super) struct FnGenericScope {
    type_params: BTreeSet<String>,
    default_bounded_params: BTreeSet<String>,
    default_bounded_type_keys: BTreeSet<String>,
    self_kind: SelfKind,
    depth_exceeded: bool,
}

impl FnGenericScope {
    pub(super) fn build(sig: &syn::Signature, enclosing: Option<&EnclosingGenericScope>) -> Self {
        let (
            mut type_params,
            mut default_bounded_params,
            mut default_bounded_type_keys,
            mut self_kind,
            mut depth_exceeded,
        ) = match enclosing {
            Some(enc) => (
                enc.type_params.clone(),
                enc.default_bounded_params.clone(),
                enc.default_bounded_type_keys.clone(),
                enc.self_kind.clone(),
                enc.depth_exceeded,
            ),
            None => (
                BTreeSet::new(),
                BTreeSet::new(),
                BTreeSet::new(),
                SelfKind::None,
                false,
            ),
        };

        let mut fn_self_is_default = false;
        collect_generics(
            &sig.generics,
            &mut type_params,
            &mut default_bounded_params,
            &mut default_bounded_type_keys,
            &mut fn_self_is_default,
            &mut depth_exceeded,
            true,
        );

        if fn_self_is_default {
            match &mut self_kind {
                SelfKind::Trait { self_is_default }
                | SelfKind::Impl {
                    self_is_default, ..
                } => {
                    *self_is_default = true;
                }
                SelfKind::None => {}
            }
        }

        Self {
            type_params,
            default_bounded_params,
            default_bounded_type_keys,
            self_kind,
            depth_exceeded,
        }
    }

    pub(super) const fn depth_exceeded(&self) -> bool {
        self.depth_exceeded
    }

    /// Returns `Ok(true)` when synthesizing `::core::default::Default::default()` for `ty`
    /// would depend on an unbounded in-scope generic type parameter, unbounded `Self`, or
    /// unbounded generic associated-type projection.
    pub(super) fn type_requires_unbounded_default(
        &self,
        ty: &syn::Type,
    ) -> Result<bool, DepthLimitExceeded> {
        if self.depth_exceeded {
            return Err(DepthLimitExceeded);
        }

        let mut stack = vec![ScanWork::Type(ty, 0)];
        while let Some(item) = stack.pop() {
            match item {
                ScanWork::Type(cur, depth) => {
                    if depth > MAX_FN_VALUE_TYPE_DEPTH {
                        return Err(DepthLimitExceeded);
                    }
                    if !self.default_bounded_type_keys.is_empty()
                        && let Some(key) =
                            canonicalize_type_key(cur, MAX_FN_VALUE_TYPE_DEPTH - depth)?
                        && self.default_bounded_type_keys.contains(&key)
                    {
                        continue;
                    }
                    let next = depth + 1;
                    match cur {
                        syn::Type::Paren(paren) => stack.push(ScanWork::Type(&paren.elem, next)),
                        syn::Type::Group(group) => stack.push(ScanWork::Type(&group.elem, next)),
                        syn::Type::Reference(reference) => {
                            stack.push(ScanWork::Type(&reference.elem, next));
                        }
                        syn::Type::Ptr(ptr) => stack.push(ScanWork::Type(&ptr.elem, next)),
                        syn::Type::Slice(slice) => stack.push(ScanWork::Type(&slice.elem, next)),
                        syn::Type::Array(array) => stack.push(ScanWork::Type(&array.elem, next)),
                        syn::Type::Tuple(tuple) => {
                            for elem in &tuple.elems {
                                stack.push(ScanWork::Type(elem, next));
                            }
                        }
                        syn::Type::FnPtr(bare_fn) => {
                            for input in &bare_fn.inputs {
                                stack.push(ScanWork::Type(&input.ty, next));
                            }
                            if let syn::ReturnType::Type(_, ret_ty) = &bare_fn.output {
                                stack.push(ScanWork::Type(ret_ty, next));
                            }
                        }
                        syn::Type::ImplTrait(impl_trait) => {
                            for bound in &impl_trait.bounds {
                                if let syn::TypeParamBound::Trait(tb) = bound {
                                    stack.push(ScanWork::PathArgs(&tb.path, next));
                                }
                            }
                        }
                        syn::Type::TraitObject(trait_obj) => {
                            for bound in &trait_obj.bounds {
                                if let syn::TypeParamBound::Trait(tb) = bound {
                                    stack.push(ScanWork::PathArgs(&tb.path, next));
                                }
                            }
                        }
                        syn::Type::Path(type_path) => {
                            if let Some(qself) = &type_path.qself {
                                if self.type_references_generic_root(
                                    &qself.ty,
                                    MAX_FN_VALUE_TYPE_DEPTH.saturating_sub(next),
                                )? {
                                    return Ok(true);
                                }
                                stack.push(ScanWork::Type(&qself.ty, next));
                                stack.push(ScanWork::PathArgs(&type_path.path, next));
                                continue;
                            }

                            let path = &type_path.path;
                            if path.leading_colon.is_none()
                                && let Some(first) = path.segments.first()
                            {
                                let first_name = first.ident.to_string();
                                if path.segments.len() == 1
                                    && matches!(first.arguments, syn::PathArguments::None)
                                {
                                    if first_name == "Self" {
                                        if self.self_requires_unbounded_default() {
                                            return Ok(true);
                                        }
                                        continue;
                                    }
                                    if self.type_params.contains(&first_name) {
                                        if !self.default_bounded_params.contains(&first_name) {
                                            return Ok(true);
                                        }
                                        continue;
                                    }
                                } else if path.segments.len() >= 2
                                    && matches!(first.arguments, syn::PathArguments::None)
                                {
                                    if first_name == "Self" && self.self_is_generic() {
                                        return Ok(true);
                                    }
                                    if self.type_params.contains(&first_name) {
                                        return Ok(true);
                                    }
                                }
                            }

                            stack.push(ScanWork::PathArgs(path, next));
                        }
                        _ => {}
                    }
                }
                ScanWork::PathArgs(path, child_depth) => {
                    for seg in &path.segments {
                        match &seg.arguments {
                            syn::PathArguments::AngleBracketed(ab) => {
                                stack.push(ScanWork::AngleArgs(ab, child_depth));
                            }
                            syn::PathArguments::Parenthesized(paren) => {
                                for input in &paren.inputs {
                                    stack.push(ScanWork::Type(&input.ty, child_depth));
                                }
                                if let syn::ReturnType::Type(_, ret_ty) = &paren.output {
                                    stack.push(ScanWork::Type(ret_ty, child_depth));
                                }
                            }
                            syn::PathArguments::None => {}
                        }
                    }
                }
                ScanWork::AngleArgs(ab, child_depth) => {
                    for arg in &ab.args {
                        match arg {
                            syn::GenericArgument::Type(inner_ty) => {
                                stack.push(ScanWork::Type(inner_ty, child_depth));
                            }
                            syn::GenericArgument::AssocType(assoc) => {
                                stack.push(ScanWork::Type(&assoc.ty, child_depth));
                                if let Some(generics) = &assoc.generics {
                                    if child_depth > MAX_FN_VALUE_TYPE_DEPTH {
                                        return Err(DepthLimitExceeded);
                                    }
                                    stack.push(ScanWork::AngleArgs(generics, child_depth + 1));
                                }
                            }
                            syn::GenericArgument::Constraint(constraint) => {
                                if child_depth > MAX_FN_VALUE_TYPE_DEPTH {
                                    return Err(DepthLimitExceeded);
                                }
                                if let Some(generics) = &constraint.generics {
                                    stack.push(ScanWork::AngleArgs(generics, child_depth + 1));
                                }
                                for bound in &constraint.bounds {
                                    if let syn::TypeParamBound::Trait(tb) = bound {
                                        stack.push(ScanWork::PathArgs(&tb.path, child_depth + 1));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        Ok(false)
    }

    fn self_is_generic(&self) -> bool {
        match &self.self_kind {
            SelfKind::None => false,
            SelfKind::Trait { .. } => true,
            SelfKind::Impl {
                self_ty_param_refs,
                self_ty_proj_keys,
                self_ty_has_opaque_generic_proj,
                ..
            } => {
                !self_ty_param_refs.is_empty()
                    || !self_ty_proj_keys.is_empty()
                    || *self_ty_has_opaque_generic_proj
            }
        }
    }

    fn self_requires_unbounded_default(&self) -> bool {
        match &self.self_kind {
            SelfKind::None => false,
            SelfKind::Trait { self_is_default } => {
                !*self_is_default && !self.default_bounded_type_keys.contains("Self")
            }
            SelfKind::Impl {
                self_ty_param_refs,
                self_ty_proj_keys,
                self_ty_has_opaque_generic_proj,
                self_ty_key,
                self_is_default,
            } => {
                if *self_is_default || self.default_bounded_type_keys.contains("Self") {
                    return false;
                }
                if let Some(key) = self_ty_key
                    && self.default_bounded_type_keys.contains(key)
                {
                    return false;
                }
                if *self_ty_has_opaque_generic_proj {
                    return true;
                }
                if self_ty_proj_keys
                    .iter()
                    .any(|proj| !self.default_bounded_type_keys.contains(proj))
                {
                    return true;
                }
                self_ty_param_refs
                    .iter()
                    .any(|param| !self.default_bounded_params.contains(param))
            }
        }
    }

    fn type_references_generic_root(
        &self,
        ty: &syn::Type,
        max_depth: usize,
    ) -> Result<bool, DepthLimitExceeded> {
        let mut stack = vec![ScanWork::Type(ty, 0)];
        while let Some(item) = stack.pop() {
            match item {
                ScanWork::Type(cur, depth) => {
                    if depth > max_depth {
                        return Err(DepthLimitExceeded);
                    }
                    let next = depth + 1;
                    match cur {
                        syn::Type::Paren(paren) => stack.push(ScanWork::Type(&paren.elem, next)),
                        syn::Type::Group(group) => stack.push(ScanWork::Type(&group.elem, next)),
                        syn::Type::Reference(reference) => {
                            stack.push(ScanWork::Type(&reference.elem, next));
                        }
                        syn::Type::Ptr(ptr) => stack.push(ScanWork::Type(&ptr.elem, next)),
                        syn::Type::Slice(slice) => stack.push(ScanWork::Type(&slice.elem, next)),
                        syn::Type::Array(array) => stack.push(ScanWork::Type(&array.elem, next)),
                        syn::Type::Tuple(tuple) => {
                            for elem in &tuple.elems {
                                stack.push(ScanWork::Type(elem, next));
                            }
                        }
                        syn::Type::Path(type_path) => {
                            if let Some(qself) = &type_path.qself {
                                stack.push(ScanWork::Type(&qself.ty, next));
                            }
                            if type_path.qself.is_none()
                                && type_path.path.leading_colon.is_none()
                                && let Some(first) = type_path.path.segments.first()
                                && matches!(first.arguments, syn::PathArguments::None)
                            {
                                let first_name = first.ident.to_string();
                                if (first_name == "Self" && self.self_is_generic())
                                    || self.type_params.contains(&first_name)
                                {
                                    return Ok(true);
                                }
                            }
                            stack.push(ScanWork::PathArgs(&type_path.path, next));
                        }
                        _ => {}
                    }
                }
                ScanWork::PathArgs(path, child_depth) => {
                    for seg in &path.segments {
                        if let syn::PathArguments::AngleBracketed(ab) = &seg.arguments {
                            stack.push(ScanWork::AngleArgs(ab, child_depth));
                        }
                    }
                }
                ScanWork::AngleArgs(ab, child_depth) => {
                    for arg in &ab.args {
                        match arg {
                            syn::GenericArgument::Type(inner_ty) => {
                                stack.push(ScanWork::Type(inner_ty, child_depth));
                            }
                            syn::GenericArgument::AssocType(assoc) => {
                                stack.push(ScanWork::Type(&assoc.ty, child_depth));
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        Ok(false)
    }
}

enum ScanWork<'a> {
    Type(&'a syn::Type, usize),
    PathArgs(&'a syn::Path, usize),
    AngleArgs(&'a syn::AngleBracketedGenericArguments, usize),
}

fn collect_generics(
    generics: &syn::Generics,
    type_params: &mut BTreeSet<String>,
    default_bounded_params: &mut BTreeSet<String>,
    default_bounded_type_keys: &mut BTreeSet<String>,
    self_is_default: &mut bool,
    depth_exceeded: &mut bool,
    clear_shadowed_default: bool,
) {
    for param in &generics.params {
        match param {
            syn::GenericParam::Type(tp) => {
                let name = tp.ident.to_string();
                type_params.insert(name.clone());
                if clear_shadowed_default {
                    default_bounded_params.remove(&name);
                }
                if check_bounds_depth(&tp.bounds, MAX_FN_VALUE_TYPE_DEPTH).is_err() {
                    *depth_exceeded = true;
                }
                if let Some((_, default_ty)) = &tp.default
                    && check_type_depth(default_ty, MAX_FN_VALUE_TYPE_DEPTH).is_err()
                {
                    *depth_exceeded = true;
                }
                if bounds_include_default(&tp.bounds) {
                    default_bounded_params.insert(name);
                }
            }
            syn::GenericParam::Const(cp) => {
                if check_type_depth(&cp.ty, MAX_FN_VALUE_TYPE_DEPTH).is_err() {
                    *depth_exceeded = true;
                }
            }
            syn::GenericParam::Lifetime(_) => {}
        }
    }

    if let Some(where_clause) = &generics.where_clause {
        for pred in &where_clause.predicates {
            let syn::WherePredicate::Type(pred_ty) = pred else {
                continue;
            };
            if check_type_depth(&pred_ty.bounded_ty, MAX_FN_VALUE_TYPE_DEPTH).is_err()
                || check_bounds_depth(&pred_ty.bounds, MAX_FN_VALUE_TYPE_DEPTH).is_err()
            {
                *depth_exceeded = true;
            }
            if !bounds_include_default(&pred_ty.bounds) {
                continue;
            }

            if let Some(bare) = bare_unwrapped_ident(&pred_ty.bounded_ty, MAX_FN_VALUE_TYPE_DEPTH) {
                if bare == "Self" {
                    *self_is_default = true;
                    default_bounded_type_keys.insert("Self".to_owned());
                    continue;
                }
                if type_params.contains(&bare) {
                    default_bounded_params.insert(bare);
                    continue;
                }
            }

            match canonicalize_type_key(&pred_ty.bounded_ty, MAX_FN_VALUE_TYPE_DEPTH) {
                Ok(Some(key)) => {
                    default_bounded_type_keys.insert(key);
                }
                Ok(None) => {}
                Err(DepthLimitExceeded) => {
                    *depth_exceeded = true;
                }
            }
        }
    }
}

fn bare_unwrapped_ident(mut ty: &syn::Type, max_depth: usize) -> Option<String> {
    let mut depth = 0usize;
    loop {
        if depth > max_depth {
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
            syn::Type::Path(tp)
                if tp.qself.is_none()
                    && tp.path.leading_colon.is_none()
                    && tp.path.segments.len() == 1
                    && matches!(tp.path.segments[0].arguments, syn::PathArguments::None) =>
            {
                return Some(tp.path.segments[0].ident.to_string());
            }
            _ => return None,
        }
    }
}

fn collect_impl_self_ty_refs(
    ty: &syn::Type,
    type_params: &BTreeSet<String>,
    param_refs: &mut BTreeSet<String>,
    proj_keys: &mut Vec<String>,
    has_opaque_generic_proj: &mut bool,
    max_depth: usize,
) -> Result<(), DepthLimitExceeded> {
    if type_params.is_empty() {
        return check_type_depth(ty, max_depth);
    }

    let mut stack = vec![ScanWork::Type(ty, 0)];
    while let Some(item) = stack.pop() {
        match item {
            ScanWork::Type(cur, depth) => {
                if depth > max_depth {
                    return Err(DepthLimitExceeded);
                }
                let next = depth + 1;
                match cur {
                    syn::Type::Paren(p) => stack.push(ScanWork::Type(&p.elem, next)),
                    syn::Type::Group(g) => stack.push(ScanWork::Type(&g.elem, next)),
                    syn::Type::Reference(r) => stack.push(ScanWork::Type(&r.elem, next)),
                    syn::Type::Ptr(p) => stack.push(ScanWork::Type(&p.elem, next)),
                    syn::Type::Slice(s) => stack.push(ScanWork::Type(&s.elem, next)),
                    syn::Type::Array(a) => stack.push(ScanWork::Type(&a.elem, next)),
                    syn::Type::Tuple(t) => {
                        for elem in &t.elems {
                            stack.push(ScanWork::Type(elem, next));
                        }
                    }
                    syn::Type::FnPtr(f) => {
                        for input in &f.inputs {
                            stack.push(ScanWork::Type(&input.ty, next));
                        }
                        if let syn::ReturnType::Type(_, ret) = &f.output {
                            stack.push(ScanWork::Type(ret, next));
                        }
                    }
                    syn::Type::Path(tp) => {
                        if let Some(qself) = &tp.qself {
                            if type_mentions_any_param(
                                &qself.ty,
                                type_params,
                                max_depth.saturating_sub(next),
                            )? {
                                match canonicalize_type_key(cur, max_depth.saturating_sub(depth))? {
                                    Some(k) => proj_keys.push(k),
                                    None => *has_opaque_generic_proj = true,
                                }
                            } else {
                                stack.push(ScanWork::Type(&qself.ty, next));
                                stack.push(ScanWork::PathArgs(&tp.path, next));
                            }
                            continue;
                        }
                        if tp.path.leading_colon.is_none()
                            && let Some(first) = tp.path.segments.first()
                            && matches!(first.arguments, syn::PathArguments::None)
                        {
                            let name = first.ident.to_string();
                            if type_params.contains(&name) {
                                if tp.path.segments.len() == 1 {
                                    param_refs.insert(name);
                                } else {
                                    match canonicalize_type_key(
                                        cur,
                                        max_depth.saturating_sub(depth),
                                    )? {
                                        Some(k) => proj_keys.push(k),
                                        None => *has_opaque_generic_proj = true,
                                    }
                                }
                                continue;
                            }
                        }
                        stack.push(ScanWork::PathArgs(&tp.path, next));
                    }
                    _ => {}
                }
            }
            ScanWork::PathArgs(path, child_depth) => {
                for seg in &path.segments {
                    match &seg.arguments {
                        syn::PathArguments::AngleBracketed(ab) => {
                            stack.push(ScanWork::AngleArgs(ab, child_depth));
                        }
                        syn::PathArguments::Parenthesized(paren) => {
                            for input in &paren.inputs {
                                stack.push(ScanWork::Type(&input.ty, child_depth));
                            }
                            if let syn::ReturnType::Type(_, ret) = &paren.output {
                                stack.push(ScanWork::Type(ret, child_depth));
                            }
                        }
                        syn::PathArguments::None => {}
                    }
                }
            }
            ScanWork::AngleArgs(ab, child_depth) => {
                for arg in &ab.args {
                    match arg {
                        syn::GenericArgument::Type(inner_ty) => {
                            stack.push(ScanWork::Type(inner_ty, child_depth));
                        }
                        syn::GenericArgument::AssocType(assoc) => {
                            stack.push(ScanWork::Type(&assoc.ty, child_depth));
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(())
}

fn type_mentions_any_param(
    ty: &syn::Type,
    type_params: &BTreeSet<String>,
    max_depth: usize,
) -> Result<bool, DepthLimitExceeded> {
    let mut stack = vec![ScanWork::Type(ty, 0)];
    while let Some(item) = stack.pop() {
        match item {
            ScanWork::Type(cur, depth) => {
                if depth > max_depth {
                    return Err(DepthLimitExceeded);
                }
                let next = depth + 1;
                match cur {
                    syn::Type::Paren(p) => stack.push(ScanWork::Type(&p.elem, next)),
                    syn::Type::Group(g) => stack.push(ScanWork::Type(&g.elem, next)),
                    syn::Type::Reference(r) => stack.push(ScanWork::Type(&r.elem, next)),
                    syn::Type::Ptr(p) => stack.push(ScanWork::Type(&p.elem, next)),
                    syn::Type::Slice(s) => stack.push(ScanWork::Type(&s.elem, next)),
                    syn::Type::Array(a) => stack.push(ScanWork::Type(&a.elem, next)),
                    syn::Type::Tuple(t) => {
                        for elem in &t.elems {
                            stack.push(ScanWork::Type(elem, next));
                        }
                    }
                    syn::Type::Path(tp) => {
                        if let Some(qself) = &tp.qself {
                            stack.push(ScanWork::Type(&qself.ty, next));
                        }
                        if tp.qself.is_none()
                            && tp.path.leading_colon.is_none()
                            && let Some(first) = tp.path.segments.first()
                            && matches!(first.arguments, syn::PathArguments::None)
                            && type_params.contains(&first.ident.to_string())
                        {
                            return Ok(true);
                        }
                        stack.push(ScanWork::PathArgs(&tp.path, next));
                    }
                    _ => {}
                }
            }
            ScanWork::PathArgs(path, child_depth) => {
                for seg in &path.segments {
                    if let syn::PathArguments::AngleBracketed(ab) = &seg.arguments {
                        stack.push(ScanWork::AngleArgs(ab, child_depth));
                    }
                }
            }
            ScanWork::AngleArgs(ab, child_depth) => {
                for arg in &ab.args {
                    if let syn::GenericArgument::Type(inner_ty) = arg {
                        stack.push(ScanWork::Type(inner_ty, child_depth));
                    }
                }
            }
        }
    }
    Ok(false)
}

fn bounds_include_default<'a>(bounds: impl IntoIterator<Item = &'a syn::TypeParamBound>) -> bool {
    bounds.into_iter().any(is_default_trait_bound)
}

fn is_default_trait_bound(bound: &syn::TypeParamBound) -> bool {
    let syn::TypeParamBound::Trait(trait_bound) = bound else {
        return false;
    };
    if trait_bound.maybe.is_some() || trait_bound.modifiers.require_empty().is_err() {
        return false;
    }
    let path = &trait_bound.path;
    if path
        .segments
        .iter()
        .any(|seg| !matches!(seg.arguments, syn::PathArguments::None))
    {
        return false;
    }
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    matches!(
        (path.leading_colon.is_some(), refs.as_slice()),
        (false, ["Default"])
            | (false | true, ["core", "default", "Default"])
            | (false | true, ["std", "default", "Default"])
    )
}

fn check_type_depth(ty: &syn::Type, max_depth: usize) -> Result<(), DepthLimitExceeded> {
    check_depth_worklist(vec![ScanWork::Type(ty, 0)], max_depth)
}

fn check_path_depth(path: &syn::Path, max_depth: usize) -> Result<(), DepthLimitExceeded> {
    check_depth_worklist(vec![ScanWork::PathArgs(path, 0)], max_depth)
}

fn check_bounds_depth<'a>(
    bounds: impl IntoIterator<Item = &'a syn::TypeParamBound>,
    max_depth: usize,
) -> Result<(), DepthLimitExceeded> {
    let mut initial = Vec::new();
    for bound in bounds {
        if let syn::TypeParamBound::Trait(tb) = bound {
            initial.push(ScanWork::PathArgs(&tb.path, 0));
        }
    }
    check_depth_worklist(initial, max_depth)
}

fn check_depth_worklist(
    mut stack: Vec<ScanWork<'_>>,
    max_depth: usize,
) -> Result<(), DepthLimitExceeded> {
    while let Some(item) = stack.pop() {
        match item {
            ScanWork::Type(cur, depth) => {
                if depth > max_depth {
                    return Err(DepthLimitExceeded);
                }
                let next = depth + 1;
                match cur {
                    syn::Type::Paren(p) => stack.push(ScanWork::Type(&p.elem, next)),
                    syn::Type::Group(g) => stack.push(ScanWork::Type(&g.elem, next)),
                    syn::Type::Reference(r) => stack.push(ScanWork::Type(&r.elem, next)),
                    syn::Type::Ptr(p) => stack.push(ScanWork::Type(&p.elem, next)),
                    syn::Type::Slice(s) => stack.push(ScanWork::Type(&s.elem, next)),
                    syn::Type::Array(a) => stack.push(ScanWork::Type(&a.elem, next)),
                    syn::Type::Tuple(t) => {
                        for elem in &t.elems {
                            stack.push(ScanWork::Type(elem, next));
                        }
                    }
                    syn::Type::Path(tp) => {
                        if let Some(qself) = &tp.qself {
                            stack.push(ScanWork::Type(&qself.ty, next));
                        }
                        stack.push(ScanWork::PathArgs(&tp.path, next));
                    }
                    syn::Type::ImplTrait(it) => {
                        for bound in &it.bounds {
                            if let syn::TypeParamBound::Trait(tb) = bound {
                                stack.push(ScanWork::PathArgs(&tb.path, next));
                            }
                        }
                    }
                    syn::Type::TraitObject(to) => {
                        for bound in &to.bounds {
                            if let syn::TypeParamBound::Trait(tb) = bound {
                                stack.push(ScanWork::PathArgs(&tb.path, next));
                            }
                        }
                    }
                    syn::Type::FnPtr(f) => {
                        for input in &f.inputs {
                            stack.push(ScanWork::Type(&input.ty, next));
                        }
                        if let syn::ReturnType::Type(_, ret) = &f.output {
                            stack.push(ScanWork::Type(ret, next));
                        }
                    }
                    _ => {}
                }
            }
            ScanWork::PathArgs(path, child_depth) => {
                for seg in &path.segments {
                    match &seg.arguments {
                        syn::PathArguments::AngleBracketed(ab) => {
                            stack.push(ScanWork::AngleArgs(ab, child_depth));
                        }
                        syn::PathArguments::Parenthesized(paren) => {
                            for input in &paren.inputs {
                                stack.push(ScanWork::Type(&input.ty, child_depth));
                            }
                            if let syn::ReturnType::Type(_, ret) = &paren.output {
                                stack.push(ScanWork::Type(ret, child_depth));
                            }
                        }
                        syn::PathArguments::None => {}
                    }
                }
            }
            ScanWork::AngleArgs(ab, child_depth) => {
                for arg in &ab.args {
                    match arg {
                        syn::GenericArgument::Type(inner_ty) => {
                            stack.push(ScanWork::Type(inner_ty, child_depth));
                        }
                        syn::GenericArgument::AssocType(assoc) => {
                            stack.push(ScanWork::Type(&assoc.ty, child_depth));
                            if let Some(generics) = &assoc.generics {
                                if child_depth > max_depth {
                                    return Err(DepthLimitExceeded);
                                }
                                stack.push(ScanWork::AngleArgs(generics, child_depth + 1));
                            }
                        }
                        syn::GenericArgument::Constraint(constraint) => {
                            if child_depth > max_depth {
                                return Err(DepthLimitExceeded);
                            }
                            if let Some(generics) = &constraint.generics {
                                stack.push(ScanWork::AngleArgs(generics, child_depth + 1));
                            }
                            for bound in &constraint.bounds {
                                if let syn::TypeParamBound::Trait(tb) = bound {
                                    stack.push(ScanWork::PathArgs(&tb.path, child_depth + 1));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(())
}

enum CanonOp<'a> {
    Type(&'a syn::Type, usize),
    PathSegments {
        leading_colon: bool,
        segments: Vec<&'a syn::PathSegment>,
        child_depth: usize,
    },
    AngleArgs(&'a syn::AngleBracketedGenericArguments, usize),
    Lit(&'static str),
    Ident(&'a syn::Ident),
    String(String),
}

/// Iteratively serializes a `syn::Type` into a canonical key without `quote` or recursion.
/// Returns `Ok(None)` for opaque type forms that cannot be canonically keyed.
pub(super) fn canonicalize_type_key(
    ty: &syn::Type,
    max_depth: usize,
) -> Result<Option<String>, DepthLimitExceeded> {
    let mut out = String::new();
    let mut ops = vec![CanonOp::Type(ty, 0)];

    while let Some(op) = ops.pop() {
        match op {
            CanonOp::Lit(s) => out.push_str(s),
            CanonOp::Ident(ident) => out.push_str(&ident.to_string()),
            CanonOp::String(s) => out.push_str(&s),
            CanonOp::Type(cur, depth) => {
                if depth > max_depth {
                    return Err(DepthLimitExceeded);
                }
                let next = depth + 1;
                match cur {
                    syn::Type::Paren(p) => ops.push(CanonOp::Type(&p.elem, next)),
                    syn::Type::Group(g) => ops.push(CanonOp::Type(&g.elem, next)),
                    syn::Type::Never(_) => out.push('!'),
                    syn::Type::Reference(r) => {
                        ops.push(CanonOp::Type(&r.elem, next));
                        if r.mutability.is_some() {
                            ops.push(CanonOp::Lit("mut "));
                        }
                        if let Some(lt) = &r.lifetime {
                            ops.push(CanonOp::Lit(" "));
                            ops.push(CanonOp::String(format!("'{}", lt.ident)));
                        }
                        ops.push(CanonOp::Lit("&"));
                    }
                    syn::Type::Ptr(p) => {
                        ops.push(CanonOp::Type(&p.elem, next));
                        if matches!(p.mutability, syn::PointerMutability::Mut(_)) {
                            ops.push(CanonOp::Lit("*mut "));
                        } else {
                            ops.push(CanonOp::Lit("*const "));
                        }
                    }
                    syn::Type::Slice(s) => {
                        ops.push(CanonOp::Lit("]"));
                        ops.push(CanonOp::Type(&s.elem, next));
                        ops.push(CanonOp::Lit("["));
                    }
                    syn::Type::Array(a) => {
                        let Some(len_key) = canonicalize_simple_const_expr(&a.len) else {
                            return Ok(None);
                        };
                        ops.push(CanonOp::Lit("]"));
                        ops.push(CanonOp::String(len_key));
                        ops.push(CanonOp::Lit(";"));
                        ops.push(CanonOp::Type(&a.elem, next));
                        ops.push(CanonOp::Lit("["));
                    }
                    syn::Type::Tuple(t) => {
                        if t.elems.is_empty() {
                            out.push_str("()");
                        } else if t.elems.len() == 1 {
                            ops.push(CanonOp::Lit(",)"));
                            ops.push(CanonOp::Type(&t.elems[0], next));
                            ops.push(CanonOp::Lit("("));
                        } else {
                            ops.push(CanonOp::Lit(")"));
                            for (idx, elem) in t.elems.iter().enumerate().rev() {
                                ops.push(CanonOp::Type(elem, next));
                                if idx > 0 {
                                    ops.push(CanonOp::Lit(","));
                                }
                            }
                            ops.push(CanonOp::Lit("("));
                        }
                    }
                    syn::Type::Path(tp) => {
                        let all_segs: Vec<&syn::PathSegment> = tp.path.segments.iter().collect();
                        if let Some(qself) = &tp.qself {
                            let pos = qself.position.min(all_segs.len());
                            let tail_segs = all_segs[pos..].to_vec();
                            if !tail_segs.is_empty() {
                                ops.push(CanonOp::PathSegments {
                                    leading_colon: true,
                                    segments: tail_segs,
                                    child_depth: next,
                                });
                            }
                            ops.push(CanonOp::Lit(">"));
                            if pos > 0 {
                                let trait_segs = all_segs[..pos].to_vec();
                                ops.push(CanonOp::PathSegments {
                                    leading_colon: tp.path.leading_colon.is_some(),
                                    segments: trait_segs,
                                    child_depth: next,
                                });
                                ops.push(CanonOp::Lit(" as "));
                            }
                            ops.push(CanonOp::Type(&qself.ty, next));
                            ops.push(CanonOp::Lit("<"));
                        } else {
                            ops.push(CanonOp::PathSegments {
                                leading_colon: tp.path.leading_colon.is_some(),
                                segments: all_segs,
                                child_depth: next,
                            });
                        }
                    }
                    _ => return Ok(None),
                }
            }
            CanonOp::PathSegments {
                leading_colon,
                segments,
                child_depth,
            } => {
                for (idx, seg) in segments.iter().enumerate().rev() {
                    match &seg.arguments {
                        syn::PathArguments::None => {}
                        syn::PathArguments::AngleBracketed(ab) => {
                            ops.push(CanonOp::AngleArgs(ab, child_depth));
                        }
                        syn::PathArguments::Parenthesized(paren) => {
                            if let syn::ReturnType::Type(_, ret) = &paren.output {
                                ops.push(CanonOp::Type(ret, child_depth));
                                ops.push(CanonOp::Lit("->"));
                            }
                            ops.push(CanonOp::Lit(")"));
                            for (i, input) in paren.inputs.iter().enumerate().rev() {
                                ops.push(CanonOp::Type(&input.ty, child_depth));
                                if i > 0 {
                                    ops.push(CanonOp::Lit(","));
                                }
                            }
                            ops.push(CanonOp::Lit("("));
                        }
                    }
                    ops.push(CanonOp::Ident(&seg.ident));
                    if idx > 0 || leading_colon {
                        ops.push(CanonOp::Lit("::"));
                    }
                }
            }
            CanonOp::AngleArgs(ab, child_depth) => {
                ops.push(CanonOp::Lit(">"));
                for (idx, arg) in ab.args.iter().enumerate().rev() {
                    match arg {
                        syn::GenericArgument::Type(inner_ty) => {
                            ops.push(CanonOp::Type(inner_ty, child_depth));
                        }
                        syn::GenericArgument::Lifetime(lt) => {
                            ops.push(CanonOp::String(format!("'{}", lt.ident)));
                        }
                        syn::GenericArgument::Const(expr) => {
                            let Some(expr_key) = canonicalize_simple_const_expr(expr) else {
                                return Ok(None);
                            };
                            ops.push(CanonOp::String(expr_key));
                        }
                        syn::GenericArgument::AssocType(assoc) => {
                            ops.push(CanonOp::Type(&assoc.ty, child_depth));
                            ops.push(CanonOp::Lit("="));
                            if let Some(generics) = &assoc.generics {
                                if child_depth > max_depth {
                                    return Err(DepthLimitExceeded);
                                }
                                ops.push(CanonOp::AngleArgs(generics, child_depth + 1));
                            }
                            ops.push(CanonOp::Ident(&assoc.ident));
                        }
                        _ => return Ok(None),
                    }
                    if idx > 0 {
                        ops.push(CanonOp::Lit(","));
                    }
                }
                ops.push(CanonOp::Lit("<"));
            }
        }
    }

    Ok(Some(out))
}

fn canonicalize_simple_const_expr(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Lit(expr_lit) => match &expr_lit.lit {
            syn::Lit::Int(i) => Some(i.base10_digits().to_owned()),
            syn::Lit::Bool(b) => Some(if b.value { "true" } else { "false" }.to_owned()),
            syn::Lit::Char(c) => Some(format!("{:?}", c.value())),
            _ => None,
        },
        syn::Expr::Path(ep)
            if ep.qself.is_none()
                && ep
                    .path
                    .segments
                    .iter()
                    .all(|s| matches!(s.arguments, syn::PathArguments::None)) =>
        {
            let mut key = String::new();
            if ep.path.leading_colon.is_some() {
                key.push_str("::");
            }
            for (i, seg) in ep.path.segments.iter().enumerate() {
                if i > 0 {
                    key.push_str("::");
                }
                key.push_str(&seg.ident.to_string());
            }
            Some(key)
        }
        _ => None,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        DepthLimitExceeded, EnclosingGenericScope, FnGenericScope, MAX_FN_VALUE_TYPE_DEPTH,
        canonicalize_type_key,
    };

    fn parse_fn_sig(code: &str) -> syn::Signature {
        let file = syn::parse_file(code).expect("valid rust");
        let syn::Item::Fn(f) = file.items.into_iter().next().expect("at least one item") else {
            panic!("expected Item::Fn");
        };
        f.sig
    }

    fn return_ty(sig: &syn::Signature) -> &syn::Type {
        let syn::ReturnType::Type(_, ty) = &sig.output else {
            panic!("expected explicit return type");
        };
        ty
    }

    #[test]
    fn fn_value_generics_free_fn_inline_and_where_bounds() {
        let unbounded = parse_fn_sig("pub fn f<T>(x: T) -> T { x }\n");
        let scope = FnGenericScope::build(&unbounded, None);
        assert!(!scope.depth_exceeded());
        assert_eq!(
            scope.type_requires_unbounded_default(return_ty(&unbounded)),
            Ok(true)
        );

        for bounded_src in [
            "pub fn f<T: Default>(x: T) -> T { x }\n",
            "pub fn f<T: Clone + core::default::Default>(x: T) -> T { x }\n",
            "pub fn f<T: ::core::default::Default>(x: T) -> T { x }\n",
            "pub fn f<T: std::default::Default>(x: T) -> T { x }\n",
            "pub fn f<T: ::std::default::Default>(x: T) -> T { x }\n",
            "pub fn f<T>(x: T) -> T where T: Default { x }\n",
            "pub fn f<T>(x: T) -> Wrap<T> where T: Default { Wrap(x) }\n",
            "pub fn f<T>(x: T) -> Wrap<T> where Wrap<T>: Default { Wrap(x) }\n",
            "pub fn f<T: Trait>(x: <T as Trait>::Assoc) -> <T as Trait>::Assoc where <T as Trait>::Assoc: Default { x }\n",
            "pub fn f<F: FnOnce()>(x: F::Output) -> F::Output where F::Output: Default { x }\n",
            "pub fn f<T>(x: (i32, T)) -> (i32, T) where (i32, T): Default { x }\n",
            "pub fn f(x: Concrete) -> Concrete { x }\n",
        ] {
            let sig = parse_fn_sig(bounded_src);
            let sc = FnGenericScope::build(&sig, None);
            assert_eq!(
                sc.type_requires_unbounded_default(return_ty(&sig)),
                Ok(false),
                "expected bounded/concrete for: {bounded_src}"
            );
        }

        for unbounded_src in [
            "pub fn f<T: Clone>(x: T) -> Wrap<T> { Wrap(x) }\n",
            "pub fn f<T: Default + Trait>(x: T::Assoc) -> T::Assoc { x }\n",
            "pub fn f<T: Default + Trait>(x: <T as Trait>::Assoc) -> <T as Trait>::Assoc { x }\n",
            "pub fn f<T: ?Default>(x: T) -> T { x }\n",
            "pub fn f<T: Default<i32>>(x: T) -> T { x }\n",
            "pub fn f<T: ::Default>(x: T) -> T { x }\n",
            "pub fn f<T>(x: Box<T>) -> Box<T> { x }\n",
            "pub fn f<T>(x: (i32, T)) -> (i32, T) { x }\n",
        ] {
            let sig = parse_fn_sig(unbounded_src);
            let sc = FnGenericScope::build(&sig, None);
            assert_eq!(
                sc.type_requires_unbounded_default(return_ty(&sig)),
                Ok(true),
                "expected unbounded for: {unbounded_src}"
            );
        }
    }

    #[test]
    fn fn_value_generics_impl_and_trait_self_semantics_and_shadowing() {
        // Concrete impl: Self is unaffected.
        let file = syn::parse_file(
            "impl Concrete { pub fn make(&self) -> Self { Self } pub fn assoc(&self) -> Self::Out { todo!() } }\n",
        )
        .unwrap();
        let syn::Item::Impl(imp) = &file.items[0] else {
            panic!("expected impl");
        };
        let enc = EnclosingGenericScope::from_impl(imp);
        for item in &imp.items {
            let syn::ImplItem::Fn(m) = item else {
                continue;
            };
            let sc = FnGenericScope::build(&m.sig, Some(&enc));
            assert_eq!(
                sc.type_requires_unbounded_default(return_ty(&m.sig)),
                Ok(false)
            );
        }

        // Generic impl<T> Wrap<T>: unbounded Self/T suppressed; where T: Default / Self: Default / Wrap<T>: Default allowed.
        let gen_file = syn::parse_file(
            r#"
            impl<T> Wrap<T> {
                pub fn unbounded_self(&self) -> Self { todo!() }
                pub fn unbounded_t(&self) -> T { todo!() }
                pub fn bounded_t(&self) -> Self where T: Default { todo!() }
                pub fn bounded_self(&self) -> Self where Self: Default { todo!() }
                pub fn bounded_wrap(&self) -> Self where Wrap<T>: Default { todo!() }
            }
            "#,
        )
        .unwrap();
        let syn::Item::Impl(gen_imp) = &gen_file.items[0] else {
            panic!("expected impl");
        };
        let gen_enc = EnclosingGenericScope::from_impl(gen_imp);
        let expected = [true, true, false, false, false];
        for (item, exp) in gen_imp.items.iter().zip(expected) {
            let syn::ImplItem::Fn(m) = item else {
                panic!("expected method");
            };
            let sc = FnGenericScope::build(&m.sig, Some(&gen_enc));
            assert_eq!(
                sc.type_requires_unbounded_default(return_ty(&m.sig)),
                Ok(exp),
                "method {}",
                m.sig.ident
            );
        }

        // Defensive shadowing of a bounded outer type param clears inherited Default status.
        let shadow_file = syn::parse_file(
            r#"
            impl<T: Default> Wrap<T> {
                pub fn ok(&self) -> T { T::default() }
                pub fn shadowed<T>(&self) -> T { todo!() }
            }
            "#,
        )
        .unwrap();
        let syn::Item::Impl(shadow_imp) = &shadow_file.items[0] else {
            panic!("expected impl");
        };
        let shadow_enc = EnclosingGenericScope::from_impl(shadow_imp);
        let syn::ImplItem::Fn(ok_m) = &shadow_imp.items[0] else {
            panic!();
        };
        let syn::ImplItem::Fn(sh_m) = &shadow_imp.items[1] else {
            panic!();
        };
        assert_eq!(
            FnGenericScope::build(&ok_m.sig, Some(&shadow_enc))
                .type_requires_unbounded_default(return_ty(&ok_m.sig)),
            Ok(false)
        );
        assert_eq!(
            FnGenericScope::build(&sh_m.sig, Some(&shadow_enc))
                .type_requires_unbounded_default(return_ty(&sh_m.sig)),
            Ok(true)
        );

        // Trait without Default supertrait: Self is unbounded unless method adds `where Self: Default`.
        let trait_file = syn::parse_file(
            r#"
            trait Foo {
                type Assoc;
                fn a(&self) -> Self { todo!() }
                fn b(&self) -> Self where Self: Default { Self::default() }
                fn c(&self) -> Self::Assoc { todo!() }
                fn d(&self) -> Self::Assoc where Self::Assoc: Default { Default::default() }
            }
            "#,
        )
        .unwrap();
        let syn::Item::Trait(tr) = &trait_file.items[0] else {
            panic!("expected trait");
        };
        let tr_enc = EnclosingGenericScope::from_trait(tr);
        let tr_fns: Vec<&syn::TraitItemFn> = tr
            .items
            .iter()
            .filter_map(|it| match it {
                syn::TraitItem::Fn(f) => Some(f),
                _ => None,
            })
            .collect();
        let tr_expected = [true, false, true, false];
        for (m, exp) in tr_fns.iter().zip(tr_expected) {
            let sc = FnGenericScope::build(&m.sig, Some(&tr_enc));
            assert_eq!(
                sc.type_requires_unbounded_default(return_ty(&m.sig)),
                Ok(exp),
                "trait method {}",
                m.sig.ident
            );
        }

        // Trait WITH Default supertrait: Self is bounded, but Self::Assoc still needs explicit bound.
        let sup_file = syn::parse_file(
            r#"
            trait Bar: Clone + Default {
                type Assoc;
                fn make(&self) -> Self { Self::default() }
                fn assoc(&self) -> Self::Assoc { todo!() }
            }
            "#,
        )
        .unwrap();
        let syn::Item::Trait(sup_tr) = &sup_file.items[0] else {
            panic!("expected trait");
        };
        let sup_enc = EnclosingGenericScope::from_trait(sup_tr);
        let sup_fns: Vec<&syn::TraitItemFn> = sup_tr
            .items
            .iter()
            .filter_map(|it| match it {
                syn::TraitItem::Fn(f) => Some(f),
                _ => None,
            })
            .collect();
        assert_eq!(
            FnGenericScope::build(&sup_fns[0].sig, Some(&sup_enc))
                .type_requires_unbounded_default(return_ty(&sup_fns[0].sig)),
            Ok(false)
        );
        assert_eq!(
            FnGenericScope::build(&sup_fns[1].sig, Some(&sup_enc))
                .type_requires_unbounded_default(return_ty(&sup_fns[1].sig)),
            Ok(true)
        );
    }

    #[test]
    fn fn_value_generics_depth_128_passes_and_depth_129_fails_closed() {
        std::thread::Builder::new()
            .name("fn-value-generics-depth-test".to_owned())
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let ty_128_src = format!(
                    "{}T{}",
                    "Wrap<".repeat(MAX_FN_VALUE_TYPE_DEPTH),
                    ">".repeat(MAX_FN_VALUE_TYPE_DEPTH)
                );
                let code_128 =
                    format!("pub fn f<T: Default>(x: {ty_128_src}) -> {ty_128_src} {{ x }}\n");
                let sig_128 = parse_fn_sig(&code_128);
                let sc_128 = FnGenericScope::build(&sig_128, None);
                assert!(!sc_128.depth_exceeded());
                assert_eq!(
                    sc_128.type_requires_unbounded_default(return_ty(&sig_128)),
                    Ok(false)
                );

                let code_128_unb =
                    format!("pub fn f<T>(x: {ty_128_src}) -> {ty_128_src} {{ x }}\n");
                let sig_128_unb = parse_fn_sig(&code_128_unb);
                let sc_128_unb = FnGenericScope::build(&sig_128_unb, None);
                assert!(!sc_128_unb.depth_exceeded());
                assert_eq!(
                    sc_128_unb.type_requires_unbounded_default(return_ty(&sig_128_unb)),
                    Ok(true)
                );

                let ty_129_src = format!(
                    "{}T{}",
                    "Wrap<".repeat(MAX_FN_VALUE_TYPE_DEPTH + 1),
                    ">".repeat(MAX_FN_VALUE_TYPE_DEPTH + 1)
                );
                let code_129 =
                    format!("pub fn f<T: Default>(x: {ty_129_src}) -> {ty_129_src} {{ x }}\n");
                let sig_129 = parse_fn_sig(&code_129);
                let sc_129 = FnGenericScope::build(&sig_129, None);
                assert!(!sc_129.depth_exceeded());
                assert_eq!(
                    sc_129.type_requires_unbounded_default(return_ty(&sig_129)),
                    Err(DepthLimitExceeded)
                );

                // Depth-129 inside a where clause fails closed on FnGenericScope::build.
                let where_129 =
                    format!("pub fn f<T>(x: T) -> T where {ty_129_src}: Default {{ x }}\n");
                let sig_w129 = parse_fn_sig(&where_129);
                let sc_w129 = FnGenericScope::build(&sig_w129, None);
                assert!(sc_w129.depth_exceeded());
                assert_eq!(
                    sc_w129.type_requires_unbounded_default(return_ty(&sig_w129)),
                    Err(DepthLimitExceeded)
                );

                // Canonical key sanity check across compound forms.
                let ty_qself: syn::Type =
                    syn::parse_str("<T as core::iter::Iterator>::Item").unwrap();
                assert_eq!(
                    canonicalize_type_key(&ty_qself, MAX_FN_VALUE_TYPE_DEPTH).unwrap(),
                    Some("<T as core::iter::Iterator>::Item".to_owned())
                );
                let ty_tuple: syn::Type = syn::parse_str("(i32, [T; 4])").unwrap();
                assert_eq!(
                    canonicalize_type_key(&ty_tuple, MAX_FN_VALUE_TYPE_DEPTH).unwrap(),
                    Some("(i32,[T;4])".to_owned())
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn type_mentions_any_param_covers_compound_types_and_depth_limit() {
        let params: std::collections::BTreeSet<String> = ["T".to_owned()].into_iter().collect();
        for hit_src in [
            "T",
            "(T)",
            "&T",
            "*const T",
            "[T]",
            "[T; 4]",
            "(i32, T)",
            "Option<T>",
            "<T as core::iter::Iterator>::Item",
        ] {
            let ty: syn::Type = syn::parse_str(hit_src).unwrap();
            assert_eq!(
                super::type_mentions_any_param(&ty, &params, MAX_FN_VALUE_TYPE_DEPTH),
                Ok(true),
                "expected hit for {hit_src}"
            );
        }
        for miss_src in ["i32", "Option<u64>", "&str", "Vec<String>"] {
            let ty: syn::Type = syn::parse_str(miss_src).unwrap();
            assert_eq!(
                super::type_mentions_any_param(&ty, &params, MAX_FN_VALUE_TYPE_DEPTH),
                Ok(false),
                "expected miss for {miss_src}"
            );
        }
        let nested_ty: syn::Type = syn::parse_str("&&T").unwrap();
        assert_eq!(
            super::type_mentions_any_param(&nested_ty, &params, 1),
            Err(DepthLimitExceeded)
        );
    }
}
