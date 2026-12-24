//! Pure, depth-bounded constant bitmask evaluation for disjoint bitflag detection.
//!
//! When both operands of a bitwise OR (`lhs | rhs`) evaluate statically to non-negative
//! integer bitmasks with zero overlapping bits (`(lhs & rhs) == 0`), mutating `|` to `^`
//! produces a mathematically equivalent expression (`lhs | rhs == lhs ^ rhs`). Suppressing
//! only `| -> ^` while retaining `| -> &` eliminates redundant equivalent mutants without
//! risking false positives on dynamic or overlapping expressions.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use turtles_model::MAX_DELIMITER_NESTING_DEPTH;

const MAX_AST_RECURSION_DEPTH: usize = MAX_DELIMITER_NESTING_DEPTH;

/// Maximum per-call AST/const evaluation steps permitted when resolving module-local
/// `const` bitflags in [`eval_const_bitmask_in_env`].
pub const MAX_CONST_EVAL_STEPS: usize = 256;

const COMPOSITE_MASK_TOKENS: &[&str] = &[
    "ALL", "EMPTY", "NONE", "DEFAULT", "MASK", "ACCMODE", "RWMODE", "FULL", "RW", "RWX", "RWXU",
    "RWXG", "RWXO", "ANY", "BOTH",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BitOrChainDecision {
    SuppressAllXor,
    FallbackPerNode,
    RejectTypedPathChain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    Module,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConstBitmaskOp {
    Shl,
    BitOr,
    BitAnd,
    BitXor,
}

#[derive(Debug, Clone)]
enum ConstBitmaskExpr {
    Lit(u128),
    Cast {
        expr: Box<ConstBitmaskExpr>,
        ty_ident: String,
    },
    Binary {
        op: ConstBitmaskOp,
        left: Box<ConstBitmaskExpr>,
        right: Box<ConstBitmaskExpr>,
    },
    Path {
        segments: Vec<String>,
    },
}

fn lower_const_bitmask_expr(expr: &syn::Expr, depth: usize) -> Option<ConstBitmaskExpr> {
    if depth > MAX_AST_RECURSION_DEPTH {
        return None;
    }
    match expr {
        syn::Expr::Lit(expr_lit) => match &expr_lit.lit {
            syn::Lit::Int(lit_int) => {
                let value = lit_int.base10_parse::<u128>().ok()?;
                let checked = check_int_type_bounds(value, lit_int.suffix())?;
                Some(ConstBitmaskExpr::Lit(checked))
            }
            _ => None,
        },
        syn::Expr::Paren(paren) => lower_const_bitmask_expr(&paren.expr, depth + 1),
        syn::Expr::Group(group) => lower_const_bitmask_expr(&group.expr, depth + 1),
        syn::Expr::Cast(cast) => {
            let inner = lower_const_bitmask_expr(&cast.expr, depth + 1)?;
            let ty_ident = extract_primitive_type_ident(&cast.ty)?;
            Some(ConstBitmaskExpr::Cast {
                expr: Box::new(inner),
                ty_ident,
            })
        }
        syn::Expr::Binary(bin) => {
            let op = match bin.op {
                syn::BinOp::Shl(_) => ConstBitmaskOp::Shl,
                syn::BinOp::BitOr(_) => ConstBitmaskOp::BitOr,
                syn::BinOp::BitAnd(_) => ConstBitmaskOp::BitAnd,
                syn::BinOp::BitXor(_) => ConstBitmaskOp::BitXor,
                _ => return None,
            };
            let left = lower_const_bitmask_expr(&bin.left, depth + 1)?;
            let right = lower_const_bitmask_expr(&bin.right, depth + 1)?;
            Some(ConstBitmaskExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            })
        }
        syn::Expr::Path(expr_path) => {
            let segments = extract_local_const_segments(expr_path)?;
            Some(ConstBitmaskExpr::Path { segments })
        }
        _ => None,
    }
}

fn extract_local_const_segments(expr_path: &syn::ExprPath) -> Option<Vec<String>> {
    if expr_path.qself.is_some()
        || expr_path.path.leading_colon.is_some()
        || expr_path.path.segments.is_empty()
        || expr_path
            .path
            .segments
            .iter()
            .any(|seg| !matches!(seg.arguments, syn::PathArguments::None))
    {
        return None;
    }
    Some(
        expr_path
            .path
            .segments
            .iter()
            .map(|seg| seg.ident.to_string())
            .collect(),
    )
}

#[derive(Debug, Clone)]
enum ConstEntry {
    Unique {
        ty_ident: Option<String>,
        expr: ConstBitmaskExpr,
    },
    Poisoned,
}

#[derive(Debug, Clone)]
struct ScopeFrame {
    parent: Option<usize>,
    kind: ScopeKind,
    consts: BTreeMap<String, ConstEntry>,
    submodules: BTreeMap<String, Option<usize>>,
    poisoned_all: bool,
}

impl ScopeFrame {
    fn new(parent: Option<usize>, kind: ScopeKind) -> Self {
        Self {
            parent,
            kind,
            consts: BTreeMap::new(),
            submodules: BTreeMap::new(),
            poisoned_all: false,
        }
    }
}

/// Lifetime-free lexical scope environment for resolving module-local `const` integer
/// bitmasks with shadowing, ambiguity poisoning, and cycle-safe bounded evaluation.
#[derive(Debug, Clone)]
pub struct ConstBitflagEnv {
    frames: Vec<ScopeFrame>,
    current: usize,
}

impl Default for ConstBitflagEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl ConstBitflagEnv {
    /// Creates a new environment anchored at the root module scope.
    pub fn new() -> Self {
        Self {
            frames: vec![ScopeFrame::new(None, ScopeKind::Module)],
            current: 0,
        }
    }

    /// Pushes and enters a new child module scope under the current scope.
    pub fn push_module_scope(&mut self) {
        let parent = self.current;
        let child_id = self.frames.len();
        self.frames
            .push(ScopeFrame::new(Some(parent), ScopeKind::Module));
        self.current = child_id;
    }

    /// Pushes and enters a new child lexical block scope under the current scope.
    pub fn push_block_scope(&mut self) {
        let parent = self.current;
        let child_id = self.frames.len();
        self.frames
            .push(ScopeFrame::new(Some(parent), ScopeKind::Block));
        self.current = child_id;
    }

    /// Restores the parent scope (no-op if already at the root module scope).
    pub fn pop_scope(&mut self) {
        if let Some(parent) = self.frames[self.current].parent {
            self.current = parent;
        }
    }

    /// Registers a named inline submodule under the current scope and enters its scope.
    ///
    /// Duplicate active submodule names in the same scope poison the parent's lookup entry
    /// so cross-module references fail closed, while still entering a fresh balanced scope.
    pub fn register_submodule(&mut self, name: impl Into<String>) {
        let name = name.into();
        let parent = self.current;
        let child_id = self.frames.len();
        self.frames
            .push(ScopeFrame::new(Some(parent), ScopeKind::Module));
        match self.frames[parent].submodules.entry(name) {
            Entry::Vacant(vacant) => {
                vacant.insert(Some(child_id));
            }
            Entry::Occupied(mut occupied) => {
                occupied.insert(None);
            }
        }
        self.current = child_id;
    }

    /// Enters a previously registered unique submodule by name (returning `true`), or pushes
    /// a fresh child module scope if the submodule was poisoned or not pre-registered (`false`).
    pub(crate) fn enter_submodule_scope(&mut self, name: &str) -> bool {
        if let Some(Some(child_id)) = self.frames[self.current].submodules.get(name).copied() {
            self.current = child_id;
            true
        } else {
            self.push_module_scope();
            false
        }
    }

    /// Registers an active `const` item in the current scope.
    ///
    /// Duplicate active names or non-primitive / generic constants poison the binding in
    /// the current scope so outer definitions are shadowed and evaluation fails closed.
    pub fn register_const_item(&mut self, item: &syn::ItemConst) {
        let name = item.ident.to_string();
        if name == "_" {
            return;
        }
        let ty_ident = if item.generics.params.is_empty() {
            extract_primitive_type_ident(&item.ty)
                .filter(|ty| !ty.is_empty() && check_int_type_bounds(0, ty).is_some())
        } else {
            None
        };
        let lowered = if ty_ident.is_some() {
            lower_const_bitmask_expr(&item.expr, 0)
        } else {
            None
        };
        let frame = &mut self.frames[self.current];
        match frame.consts.entry(name) {
            Entry::Vacant(vacant) => {
                if let (Some(ty), Some(expr)) = (ty_ident, lowered) {
                    vacant.insert(ConstEntry::Unique {
                        ty_ident: Some(ty),
                        expr,
                    });
                } else {
                    vacant.insert(ConstEntry::Poisoned);
                }
            }
            Entry::Occupied(mut occupied) => {
                occupied.insert(ConstEntry::Poisoned);
            }
        }
    }

    /// Poisons an identifier in the current scope (e.g., shadowed by a local binding or parameter).
    pub fn poison_ident(&mut self, ident: &str) {
        if ident == "_" {
            return;
        }
        self.frames[self.current]
            .consts
            .insert(ident.to_owned(), ConstEntry::Poisoned);
    }

    /// Iteratively poisons every identifier bound by `pat` in the current scope up to
    /// `MAX_DELIMITER_NESTING_DEPTH`. Deeper patterns fail closed by poisoning the scope.
    pub fn poison_pat_bindings(&mut self, pat: &syn::Pat) {
        let mut stack: Vec<(&syn::Pat, usize)> = vec![(pat, 0)];
        while let Some((cur, depth)) = stack.pop() {
            if depth > MAX_AST_RECURSION_DEPTH {
                self.frames[self.current].poisoned_all = true;
                return;
            }
            match cur {
                syn::Pat::Ident(pat_ident) => {
                    self.poison_ident(&pat_ident.ident.to_string());
                    if let Some((_, subpat)) = &pat_ident.subpat {
                        stack.push((subpat, depth + 1));
                    }
                }
                syn::Pat::Or(pat_or) => {
                    for case in &pat_or.cases {
                        stack.push((case, depth + 1));
                    }
                }
                syn::Pat::Paren(pat_paren) => stack.push((&pat_paren.pat, depth + 1)),
                syn::Pat::Reference(pat_ref) => stack.push((&pat_ref.pat, depth + 1)),
                syn::Pat::Slice(pat_slice) => {
                    for elem in &pat_slice.elems {
                        stack.push((elem, depth + 1));
                    }
                }
                syn::Pat::Struct(pat_struct) => {
                    for field in &pat_struct.fields {
                        stack.push((&field.pat, depth + 1));
                    }
                }
                syn::Pat::Tuple(pat_tuple) => {
                    for elem in &pat_tuple.elems {
                        stack.push((elem, depth + 1));
                    }
                }
                syn::Pat::TupleStruct(pat_ts) => {
                    for elem in &pat_ts.elems {
                        stack.push((elem, depth + 1));
                    }
                }
                syn::Pat::Type(pat_type) => stack.push((&pat_type.pat, depth + 1)),
                syn::Pat::Const(_)
                | syn::Pat::Lit(_)
                | syn::Pat::Macro(_)
                | syn::Pat::Path(_)
                | syn::Pat::Range(_)
                | syn::Pat::Rest(_)
                | syn::Pat::Verbatim(_)
                | syn::Pat::Wild(_)
                | _ => {}
            }
        }
    }

    fn enclosing_module(&self, mut scope_id: usize) -> usize {
        loop {
            if self.frames[scope_id].kind == ScopeKind::Module {
                return scope_id;
            }
            match self.frames[scope_id].parent {
                Some(parent) => scope_id = parent,
                None => return scope_id,
            }
        }
    }

    fn parent_module(&self, module_scope: usize) -> Option<usize> {
        let mut cur = self.frames[module_scope].parent?;
        loop {
            if self.frames[cur].kind == ScopeKind::Module {
                return Some(cur);
            }
            cur = self.frames[cur].parent?;
        }
    }

    fn resolve_const_segments(
        &self,
        scope_id: usize,
        segs: &[String],
    ) -> Option<(usize, String, &ConstEntry)> {
        if segs.is_empty() {
            return None;
        }

        if segs.len() == 1 {
            let ident = &segs[0];
            if matches!(ident.as_str(), "self" | "super" | "crate") {
                return None;
            }
            let mut cur = scope_id;
            loop {
                let frame = &self.frames[cur];
                if frame.poisoned_all {
                    return None;
                }
                if let Some(entry) = frame.consts.get(ident) {
                    return Some((cur, ident.clone(), entry));
                }
                if frame.kind == ScopeKind::Module {
                    return None;
                }
                cur = frame.parent?;
            }
        }

        let last = segs.last()?.as_str();
        let prefix = &segs[..segs.len() - 1];
        if prefix[0] == "crate" {
            return None;
        }

        let (mut target_mod, rest): (usize, &[String]) = if prefix[0] == "self" {
            (self.enclosing_module(scope_id), &prefix[1..])
        } else if prefix[0] == "super" {
            let mut m = self.enclosing_module(scope_id);
            let mut idx = 0;
            while idx < prefix.len() && prefix[idx] == "super" {
                m = self.parent_module(m)?;
                idx += 1;
            }
            (m, &prefix[idx..])
        } else {
            // Walk block scopes up to the enclosing module to find the first submodule segment.
            let mut cur = scope_id;
            let first = &prefix[0];
            let found_child = loop {
                let frame = &self.frames[cur];
                if frame.poisoned_all {
                    return None;
                }
                if let Some(sub) = frame.submodules.get(first) {
                    break (*sub)?;
                }
                if frame.kind == ScopeKind::Module {
                    return None;
                }
                cur = frame.parent?;
            };
            (found_child, &prefix[1..])
        };

        for seg in rest {
            if seg == "self" || seg == "super" || seg == "crate" {
                return None;
            }
            let child = (*self.frames[target_mod].submodules.get(seg)?)?;
            target_mod = child;
        }

        let frame = &self.frames[target_mod];
        if frame.poisoned_all {
            return None;
        }
        let entry = frame.consts.get(last)?;
        Some((target_mod, last.to_owned(), entry))
    }

    fn resolve_const_path(
        &self,
        scope_id: usize,
        expr_path: &syn::ExprPath,
    ) -> Option<(usize, String, &ConstEntry)> {
        let segs = extract_local_const_segments(expr_path)?;
        self.resolve_const_segments(scope_id, &segs)
    }

    fn path_touches_local_binding(&self, scope_id: usize, expr_path: &syn::ExprPath) -> bool {
        if expr_path.qself.is_some()
            || expr_path.path.leading_colon.is_some()
            || expr_path.path.segments.is_empty()
            || expr_path
                .path
                .segments
                .iter()
                .any(|seg| !matches!(seg.arguments, syn::PathArguments::None))
        {
            return false;
        }

        let segs: Vec<String> = expr_path
            .path
            .segments
            .iter()
            .map(|seg| seg.ident.to_string())
            .collect();

        if segs.len() == 1 {
            let ident = &segs[0];
            let mut cur = scope_id;
            loop {
                let frame = &self.frames[cur];
                if frame.poisoned_all || frame.consts.contains_key(ident) {
                    return true;
                }
                if frame.kind == ScopeKind::Module {
                    return false;
                }
                let Some(parent) = frame.parent else {
                    return false;
                };
                cur = parent;
            }
        }

        let first = segs[0].as_str();
        if first == "crate" {
            return false;
        }
        if first == "self" {
            let m = self.enclosing_module(scope_id);
            return if segs.len() == 2 {
                self.frames[m].consts.contains_key(&segs[1])
            } else {
                self.frames[m].submodules.contains_key(&segs[1])
            };
        }
        if first == "super" {
            let mut m = self.enclosing_module(scope_id);
            let mut idx = 0;
            while idx + 1 < segs.len() && segs[idx] == "super" {
                let Some(pm) = self.parent_module(m) else {
                    return false;
                };
                m = pm;
                idx += 1;
            }
            if idx >= segs.len() {
                return false;
            }
            return if idx + 1 == segs.len() {
                self.frames[m].consts.contains_key(&segs[idx])
            } else {
                self.frames[m].submodules.contains_key(&segs[idx])
            };
        }

        let mut cur = scope_id;
        loop {
            let frame = &self.frames[cur];
            if frame.poisoned_all || frame.submodules.contains_key(first) {
                return true;
            }
            if frame.kind == ScopeKind::Module {
                return false;
            }
            let Some(parent) = frame.parent else {
                return false;
            };
            cur = parent;
        }
    }
}

struct ConstEvalState {
    steps: usize,
    memo: BTreeMap<(usize, String), Option<u128>>,
    visiting: BTreeSet<(usize, String)>,
}

impl ConstEvalState {
    fn new() -> Self {
        Self {
            steps: 0,
            memo: BTreeMap::new(),
            visiting: BTreeSet::new(),
        }
    }

    fn bump_step(&mut self) -> bool {
        self.steps = self.steps.saturating_add(1);
        self.steps <= MAX_CONST_EVAL_STEPS
    }
}

/// Evaluates a pure, constant non-negative integer bitmask AST expression.
///
/// Conservatively returns `None` for variables, path constants (`FOO | BAR`), function
/// calls, unary negation/inversion, overflowing shifts or casts, or nesting deeper than
/// `MAX_AST_RECURSION_DEPTH`.
pub fn eval_const_bitmask(expr: &syn::Expr) -> Option<u128> {
    eval_const_bitmask_depth(expr, 0)
}

/// Evaluates a constant non-negative integer bitmask AST expression with cycle-safe,
/// step-bounded resolution against lexical module/block `const` bindings in `env`.
pub fn eval_const_bitmask_in_env(expr: &syn::Expr, env: &ConstBitflagEnv) -> Option<u128> {
    let mut state = ConstEvalState::new();
    eval_const_bitmask_depth_in_env(expr, env, env.current, &mut state, 0)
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

/// Returns `true` iff `lhs | rhs` is provably disjoint under lexical `const` bindings
/// in `env`, or (when neither side references a local const/module binding) forms a
/// provably disjoint typed constant-path bitflag chain.
pub fn is_disjoint_constant_bitor_in_env(
    lhs: &syn::Expr,
    rhs: &syn::Expr,
    env: &ConstBitflagEnv,
) -> bool {
    match (
        eval_const_bitmask_in_env(lhs, env),
        eval_const_bitmask_in_env(rhs, env),
    ) {
        (Some(l), Some(r)) => (l & r) == 0,
        _ => {
            if expr_references_local_const_or_module(lhs, env)
                || expr_references_local_const_or_module(rhs, env)
            {
                return false;
            }
            is_disjoint_typed_const_path_bitor(lhs, rhs)
        }
    }
}

/// Classifies a maximal `lhs | rhs` chain once at its root so every `|` in a pure
/// disjoint typed-path chain suppresses `| -> ^` in O(N) while tainted typed-path chains
/// (duplicates, composites, mixed prefixes, mixed `.bits()`/plain forms, local bindings,
/// or dynamic operands) fail closed without falsely suppressing inner `|` subexpressions.
pub(crate) fn classify_bitor_chain(
    lhs: &syn::Expr,
    rhs: &syn::Expr,
    env: &ConstBitflagEnv,
) -> BitOrChainDecision {
    if eval_const_bitmask_in_env(lhs, env).is_some()
        && eval_const_bitmask_in_env(rhs, env).is_some()
    {
        return BitOrChainDecision::FallbackPerNode;
    }

    if !expr_references_local_const_or_module(lhs, env)
        && !expr_references_local_const_or_module(rhs, env)
        && is_disjoint_typed_const_path_bitor(lhs, rhs)
    {
        return BitOrChainDecision::SuppressAllXor;
    }

    if bitor_chain_has_typed_leaf_or_exceeds_bounds(lhs, rhs) {
        BitOrChainDecision::RejectTypedPathChain
    } else {
        BitOrChainDecision::FallbackPerNode
    }
}

fn expr_references_local_const_or_module(root: &syn::Expr, env: &ConstBitflagEnv) -> bool {
    let mut stack: Vec<(&syn::Expr, usize)> = vec![(root, 0)];
    let mut leaves = 0usize;
    while let Some((cur, depth)) = stack.pop() {
        if depth > MAX_AST_RECURSION_DEPTH {
            return true;
        }
        match cur {
            syn::Expr::Paren(paren) => stack.push((&paren.expr, depth + 1)),
            syn::Expr::Group(group) => stack.push((&group.expr, depth + 1)),
            syn::Expr::Binary(bin) if matches!(bin.op, syn::BinOp::BitOr(_)) => {
                stack.push((&bin.right, depth + 1));
                stack.push((&bin.left, depth + 1));
            }
            syn::Expr::MethodCall(call)
                if call.turbofish.is_none() && call.args.is_empty() && call.method == "bits" =>
            {
                stack.push((&call.receiver, depth + 1));
            }
            syn::Expr::Path(expr_path) => {
                leaves = leaves.saturating_add(1);
                if leaves > MAX_CONST_EVAL_STEPS
                    || env.path_touches_local_binding(env.current, expr_path)
                {
                    return true;
                }
            }
            _ => {
                leaves = leaves.saturating_add(1);
                if leaves > MAX_CONST_EVAL_STEPS {
                    return true;
                }
            }
        }
    }
    false
}

#[derive(Debug, PartialEq, Eq)]
struct ConstPathPrefix {
    leading_colon: bool,
    segments: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypedBitflagLeafForm {
    Plain,
    BitsCall,
}

fn is_disjoint_typed_const_path_bitor(lhs: &syn::Expr, rhs: &syn::Expr) -> bool {
    let mut expected_prefix: Option<ConstPathPrefix> = None;
    let mut expected_form: Option<TypedBitflagLeafForm> = None;
    let mut seen_idents: BTreeSet<String> = BTreeSet::new();
    let mut leaf_count = 0usize;

    if !collect_typed_const_path_leaves(
        lhs,
        &mut expected_prefix,
        &mut expected_form,
        &mut seen_idents,
        &mut leaf_count,
    ) {
        return false;
    }
    if !collect_typed_const_path_leaves(
        rhs,
        &mut expected_prefix,
        &mut expected_form,
        &mut seen_idents,
        &mut leaf_count,
    ) {
        return false;
    }
    seen_idents.len() >= 2
}

fn collect_typed_const_path_leaves(
    root: &syn::Expr,
    expected_prefix: &mut Option<ConstPathPrefix>,
    expected_form: &mut Option<TypedBitflagLeafForm>,
    seen_idents: &mut BTreeSet<String>,
    leaf_count: &mut usize,
) -> bool {
    let mut stack: Vec<(&syn::Expr, usize)> = vec![(root, 0)];
    while let Some((cur, depth)) = stack.pop() {
        if depth > MAX_AST_RECURSION_DEPTH {
            return false;
        }
        match cur {
            syn::Expr::Paren(paren) => stack.push((&paren.expr, depth + 1)),
            syn::Expr::Group(group) => stack.push((&group.expr, depth + 1)),
            syn::Expr::Binary(bin) if matches!(bin.op, syn::BinOp::BitOr(_)) => {
                stack.push((&bin.right, depth + 1));
                stack.push((&bin.left, depth + 1));
            }
            _ => {
                *leaf_count = leaf_count.saturating_add(1);
                if *leaf_count > MAX_CONST_EVAL_STEPS {
                    return false;
                }
                let Some((prefix, ident, form)) = parse_typed_bitflag_leaf(cur) else {
                    return false;
                };
                match expected_prefix {
                    Some(existing) if *existing != prefix => return false,
                    None => *expected_prefix = Some(prefix),
                    Some(_) => {}
                }
                match expected_form {
                    Some(existing) if *existing != form => return false,
                    None => *expected_form = Some(form),
                    Some(_) => {}
                }
                if !seen_idents.insert(ident) {
                    return false;
                }
            }
        }
    }
    true
}

fn bitor_chain_has_typed_leaf_or_exceeds_bounds(lhs: &syn::Expr, rhs: &syn::Expr) -> bool {
    let mut stack: Vec<(&syn::Expr, usize)> = vec![(rhs, 0), (lhs, 0)];
    let mut leaf_count = 0usize;
    while let Some((cur, depth)) = stack.pop() {
        if depth > MAX_AST_RECURSION_DEPTH {
            return true;
        }
        match cur {
            syn::Expr::Paren(paren) => stack.push((&paren.expr, depth + 1)),
            syn::Expr::Group(group) => stack.push((&group.expr, depth + 1)),
            syn::Expr::Binary(bin) if matches!(bin.op, syn::BinOp::BitOr(_)) => {
                stack.push((&bin.right, depth + 1));
                stack.push((&bin.left, depth + 1));
            }
            _ => {
                leaf_count = leaf_count.saturating_add(1);
                if leaf_count > MAX_CONST_EVAL_STEPS || parse_typed_bitflag_leaf(cur).is_some() {
                    return true;
                }
            }
        }
    }
    false
}

fn parse_typed_bitflag_leaf(
    expr: &syn::Expr,
) -> Option<(ConstPathPrefix, String, TypedBitflagLeafForm)> {
    match expr {
        syn::Expr::Path(expr_path) => parse_typed_bitflag_const_path(expr_path)
            .map(|(prefix, ident)| (prefix, ident, TypedBitflagLeafForm::Plain)),
        syn::Expr::MethodCall(call)
            if call.turbofish.is_none() && call.args.is_empty() && call.method == "bits" =>
        {
            let syn::Expr::Path(expr_path) = &*call.receiver else {
                return None;
            };
            parse_typed_bitflag_const_path(expr_path)
                .map(|(prefix, ident)| (prefix, ident, TypedBitflagLeafForm::BitsCall))
        }
        _ => None,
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
            eval_const_binary_op(&bin.op, lhs, rhs)
        }
        _ => None,
    }
}

fn eval_const_bitmask_depth_in_env(
    expr: &syn::Expr,
    env: &ConstBitflagEnv,
    scope_id: usize,
    state: &mut ConstEvalState,
    depth: usize,
) -> Option<u128> {
    if depth > MAX_AST_RECURSION_DEPTH || !state.bump_step() {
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
        syn::Expr::Paren(paren) => {
            eval_const_bitmask_depth_in_env(&paren.expr, env, scope_id, state, depth + 1)
        }
        syn::Expr::Group(group) => {
            eval_const_bitmask_depth_in_env(&group.expr, env, scope_id, state, depth + 1)
        }
        syn::Expr::Cast(cast) => {
            let value =
                eval_const_bitmask_depth_in_env(&cast.expr, env, scope_id, state, depth + 1)?;
            let ty_ident = extract_primitive_type_ident(&cast.ty)?;
            check_int_type_bounds(value, &ty_ident)
        }
        syn::Expr::Binary(bin) => {
            let lhs = eval_const_bitmask_depth_in_env(&bin.left, env, scope_id, state, depth + 1)?;
            let rhs = eval_const_bitmask_depth_in_env(&bin.right, env, scope_id, state, depth + 1)?;
            eval_const_binary_op(&bin.op, lhs, rhs)
        }
        syn::Expr::Path(expr_path) => {
            let (target_scope, ident, entry) = env.resolve_const_path(scope_id, expr_path)?;
            eval_const_entry(target_scope, ident, entry, env, state, depth)
        }
        _ => None,
    }
}

fn eval_const_entry(
    target_scope: usize,
    ident: String,
    entry: &ConstEntry,
    env: &ConstBitflagEnv,
    state: &mut ConstEvalState,
    depth: usize,
) -> Option<u128> {
    let ConstEntry::Unique { ty_ident, expr } = entry else {
        return None;
    };
    let key = (target_scope, ident);
    if let Some(&cached) = state.memo.get(&key) {
        return cached;
    }
    if !state.visiting.insert(key.clone()) {
        return None;
    }
    let raw = eval_lowered_const_expr(expr, env, target_scope, state, depth + 1);
    state.visiting.remove(&key);
    let bounded = raw.and_then(|value| match ty_ident {
        Some(ty) => check_int_type_bounds(value, ty),
        None => Some(value),
    });
    state.memo.insert(key, bounded);
    bounded
}

fn eval_lowered_const_expr(
    expr: &ConstBitmaskExpr,
    env: &ConstBitflagEnv,
    scope_id: usize,
    state: &mut ConstEvalState,
    depth: usize,
) -> Option<u128> {
    if depth > MAX_AST_RECURSION_DEPTH || !state.bump_step() {
        return None;
    }
    match expr {
        ConstBitmaskExpr::Lit(v) => Some(*v),
        ConstBitmaskExpr::Cast { expr, ty_ident } => {
            let value = eval_lowered_const_expr(expr, env, scope_id, state, depth + 1)?;
            check_int_type_bounds(value, ty_ident)
        }
        ConstBitmaskExpr::Binary { op, left, right } => {
            let lhs = eval_lowered_const_expr(left, env, scope_id, state, depth + 1)?;
            let rhs = eval_lowered_const_expr(right, env, scope_id, state, depth + 1)?;
            match op {
                ConstBitmaskOp::Shl => eval_checked_shl(lhs, rhs),
                ConstBitmaskOp::BitOr => Some(lhs | rhs),
                ConstBitmaskOp::BitAnd => Some(lhs & rhs),
                ConstBitmaskOp::BitXor => Some(lhs ^ rhs),
            }
        }
        ConstBitmaskExpr::Path { segments } => {
            let (target_scope, ident, entry) = env.resolve_const_segments(scope_id, segments)?;
            eval_const_entry(target_scope, ident, entry, env, state, depth)
        }
    }
}

fn eval_checked_shl(lhs: u128, rhs: u128) -> Option<u128> {
    if rhs >= 128 {
        return None;
    }
    let shift = rhs as u32;
    let shifted = lhs << shift;
    if (shifted >> shift) != lhs {
        return None;
    }
    Some(shifted)
}

fn eval_const_binary_op(op: &syn::BinOp, lhs: u128, rhs: u128) -> Option<u128> {
    match op {
        syn::BinOp::Shl(_) => eval_checked_shl(lhs, rhs),
        syn::BinOp::BitOr(_) => Some(lhs | rhs),
        syn::BinOp::BitAnd(_) => Some(lhs & rhs),
        syn::BinOp::BitXor(_) => Some(lhs ^ rhs),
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
    use super::{
        BitOrChainDecision, ConstBitflagEnv, MAX_AST_RECURSION_DEPTH, MAX_CONST_EVAL_STEPS,
        classify_bitor_chain, eval_const_bitmask, eval_const_bitmask_in_env,
        is_disjoint_constant_bitor, is_disjoint_constant_bitor_in_env,
    };

    fn parse_expr(src: &str) -> syn::Expr {
        syn::parse_str::<syn::Expr>(src).expect("valid Rust expression")
    }

    fn parse_const(src: &str) -> syn::ItemConst {
        syn::parse_str::<syn::ItemConst>(src).expect("valid Rust const item")
    }

    fn check_bitor_in_env(src: &str, env: &ConstBitflagEnv) -> bool {
        let expr = parse_expr(src);
        let syn::Expr::Binary(bin) = expr else {
            panic!("expected binary expression: {src}");
        };
        assert!(matches!(bin.op, syn::BinOp::BitOr(_)));
        is_disjoint_constant_bitor_in_env(&bin.left, &bin.right, env)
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

    #[test]
    fn const_bitflag_env_resolves_disjoint_chained_and_scoped_consts() {
        let mut env = ConstBitflagEnv::default();
        env.register_const_item(&parse_const("const READ: u32 = 1 << 0;"));
        env.register_const_item(&parse_const("const WRITE: u32 = 1 << 1;"));
        env.register_const_item(&parse_const("const RW: u32 = READ | WRITE;"));
        env.register_const_item(&parse_const("const EXEC: u32 = 1 << 2;"));
        env.register_const_item(&parse_const("const _: u32 = 0xff;"));

        assert_eq!(
            eval_const_bitmask_in_env(&parse_expr("READ"), &env),
            Some(1)
        );
        assert_eq!(eval_const_bitmask_in_env(&parse_expr("RW"), &env), Some(3));
        assert_eq!(
            eval_const_bitmask_in_env(&parse_expr("self::EXEC"), &env),
            Some(4)
        );
        assert!(check_bitor_in_env("READ | WRITE", &env));
        assert!(check_bitor_in_env("RW | EXEC", &env));
        assert!(check_bitor_in_env("self::READ | self::EXEC", &env));
        assert!(!check_bitor_in_env("RW | READ", &env));
        assert!(!check_bitor_in_env("READ | READ", &env));

        // Submodule and `super::` resolution.
        env.register_submodule("flags");
        env.register_const_item(&parse_const("pub const A: u32 = 0x10;"));
        env.register_const_item(&parse_const("pub const B: u32 = 0x20;"));
        env.register_const_item(&parse_const("pub const OVERLAP: u32 = 0x18;"));
        env.register_const_item(&parse_const("pub const FROM_SUPER: u32 = super::EXEC;"));

        env.register_submodule("sub");
        env.register_const_item(&parse_const("pub const C: u32 = 0x40;"));
        assert!(check_bitor_in_env("super::A | C", &env));
        assert!(check_bitor_in_env("super::super::READ | C", &env));
        assert!(!check_bitor_in_env("READ | C", &env));
        env.pop_scope();

        assert!(check_bitor_in_env("A | B", &env));
        assert!(check_bitor_in_env("FROM_SUPER | A", &env));
        assert!(check_bitor_in_env("sub::C | A", &env));
        // Block scope inside submodule still resolves `self::` and `super::` to modules.
        env.push_block_scope();
        env.poison_ident("A");
        assert!(!check_bitor_in_env("A | B", &env));
        assert!(check_bitor_in_env("self::A | super::READ", &env));
        env.pop_scope();
        env.pop_scope();

        // From root scope: `flags::A | flags::B` is disjoint, `flags::A | flags::OVERLAP` is NOT
        // (and must NOT fall back to typed const-path heuristic!).
        assert!(check_bitor_in_env("flags::A | flags::B", &env));
        assert!(check_bitor_in_env("flags::A | flags::sub::C", &env));
        assert!(!check_bitor_in_env("flags::A | flags::OVERLAP", &env));
        // Unrelated external bitflag paths still fall back to typed const-path heuristic.
        assert!(check_bitor_in_env("OFlags::RDONLY | OFlags::CLOEXEC", &env));
    }

    #[test]
    fn const_bitflag_env_handles_cycles_diamond_dag_budgets_shadowing_and_overflow() {
        // Direct and mutual cycles fail closed without hanging.
        let mut env = ConstBitflagEnv::new();
        env.register_const_item(&parse_const("const SELF_CYC: u32 = SELF_CYC | 1;"));
        env.register_const_item(&parse_const("const MUT_A: u32 = MUT_B;"));
        env.register_const_item(&parse_const("const MUT_B: u32 = MUT_A;"));
        env.register_const_item(&parse_const("const GOOD: u32 = 0x01;"));
        assert_eq!(
            eval_const_bitmask_in_env(&parse_expr("SELF_CYC"), &env),
            None
        );
        assert_eq!(eval_const_bitmask_in_env(&parse_expr("MUT_A"), &env), None);
        assert!(!check_bitor_in_env("SELF_CYC | GOOD", &env));
        assert!(!check_bitor_in_env("MUT_A | GOOD", &env));

        // Duplicate active const poisons to ambiguous.
        let mut dup_env = ConstBitflagEnv::new();
        dup_env.register_const_item(&parse_const("const FLAG: u32 = 0x01;"));
        dup_env.register_const_item(&parse_const("const FLAG: u32 = 0x02;"));
        dup_env.register_const_item(&parse_const("const OTHER: u32 = 0x04;"));
        assert_eq!(
            eval_const_bitmask_in_env(&parse_expr("FLAG"), &dup_env),
            None
        );
        assert!(!check_bitor_in_env("FLAG | OTHER", &dup_env));

        // Duplicate active submodule poisons submodule path lookup.
        dup_env.register_submodule("m");
        dup_env.register_const_item(&parse_const("pub const X: u32 = 0x01;"));
        dup_env.pop_scope();
        dup_env.register_submodule("m");
        dup_env.register_const_item(&parse_const("pub const X: u32 = 0x02;"));
        dup_env.pop_scope();
        assert_eq!(
            eval_const_bitmask_in_env(&parse_expr("m::X"), &dup_env),
            None
        );
        assert!(!check_bitor_in_env("m::X | m::Y", &dup_env));

        // Pattern binding shadowing poisons outer const in block scope.
        let mut shadow_env = ConstBitflagEnv::new();
        shadow_env.register_const_item(&parse_const("const A: u32 = 0x01;"));
        shadow_env.register_const_item(&parse_const("const B: u32 = 0x02;"));
        shadow_env.push_block_scope();
        let pat: syn::Pat =
            syn::parse::Parser::parse_str(syn::Pat::parse_multi_with_leading_vert, "(A, ref _x)")
                .expect("valid pat");
        shadow_env.poison_pat_bindings(&pat);
        assert!(!check_bitor_in_env("A | B", &shadow_env));
        shadow_env.pop_scope();
        assert!(check_bitor_in_env("A | B", &shadow_env));

        // Declared type bound & shift overflow rejected.
        let mut ovf_env = ConstBitflagEnv::new();
        ovf_env.register_const_item(&parse_const("const TOO_BIG_U8: u8 = 1 << 8;"));
        ovf_env.register_const_item(&parse_const("const TOO_BIG_I8: i8 = 128;"));
        ovf_env.register_const_item(&parse_const("const NON_PRIM: MyFlags = 1;"));
        ovf_env.register_const_item(&parse_const("const OK_U8: u8 = 0x01;"));
        assert_eq!(
            eval_const_bitmask_in_env(&parse_expr("TOO_BIG_U8"), &ovf_env),
            None
        );
        assert_eq!(
            eval_const_bitmask_in_env(&parse_expr("TOO_BIG_I8"), &ovf_env),
            None
        );
        assert_eq!(
            eval_const_bitmask_in_env(&parse_expr("NON_PRIM"), &ovf_env),
            None
        );
        assert!(!check_bitor_in_env("TOO_BIG_U8 | OK_U8", &ovf_env));
        assert!(!check_bitor_in_env("NON_PRIM | OK_U8", &ovf_env));

        // Diamond DAG of depth 18 succeeds cleanly thanks to memoization (would be 2^18 without memo).
        let mut dag_env = ConstBitflagEnv::new();
        dag_env.register_const_item(&parse_const("const D0: u32 = 1;"));
        for i in 1..=18 {
            let item = format!("const D{i}: u32 = D{} | D{};", i - 1, i - 1);
            dag_env.register_const_item(&parse_const(&item));
        }
        assert_eq!(
            eval_const_bitmask_in_env(&parse_expr("D18"), &dag_env),
            Some(1)
        );

        // Step budget exhaustion (MAX_CONST_EVAL_STEPS) fails closed without panic.
        let mut wide_expr = String::from("0u32");
        for _ in 0..MAX_CONST_EVAL_STEPS {
            wide_expr.push_str(" | 0u32");
        }
        assert_eq!(
            eval_const_bitmask_in_env(&parse_expr(&wide_expr), &ConstBitflagEnv::new()),
            None
        );

        // 128-depth chain exhaustion fails closed.
        let mut deep_env = ConstBitflagEnv::new();
        deep_env.register_const_item(&parse_const("const K0: u32 = 1;"));
        for i in 1..=(MAX_AST_RECURSION_DEPTH + 2) {
            let item = format!("const K{i}: u32 = K{};", i - 1);
            deep_env.register_const_item(&parse_const(&item));
        }
        let deepest = format!("K{}", MAX_AST_RECURSION_DEPTH + 2);
        assert_eq!(
            eval_const_bitmask_in_env(&parse_expr(&deepest), &deep_env),
            None
        );
    }

    fn classify_expr(src: &str, env: &ConstBitflagEnv) -> BitOrChainDecision {
        let expr = parse_expr(src);
        let syn::Expr::Binary(bin) = expr else {
            panic!("expected binary expression: {src}");
        };
        assert!(matches!(bin.op, syn::BinOp::BitOr(_)));
        classify_bitor_chain(&bin.left, &bin.right, env)
    }

    #[test]
    fn multi_operand_disjoint_oflags_resolve_flags_and_uniform_bits_chains_suppress_all_xor() {
        let env = ConstBitflagEnv::new();

        for valid_chain in [
            "OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW",
            "OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::NONBLOCK",
            "OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC",
            "OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW",
            "ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV",
            "ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV",
            "OFlags::RDONLY.bits() | OFlags::CLOEXEC.bits() | OFlags::NOFOLLOW.bits()",
            "rustix::fs::OFlags::RDONLY.bits() | (rustix::fs::OFlags::CLOEXEC.bits() | rustix::fs::OFlags::DIRECTORY.bits())",
        ] {
            assert!(
                check_bitor(valid_chain),
                "expected disjoint chain to pass: {valid_chain}"
            );
            assert_eq!(
                classify_expr(valid_chain, &env),
                BitOrChainDecision::SuppressAllXor,
                "expected SuppressAllXor for: {valid_chain}"
            );
        }
    }

    #[test]
    fn multi_operand_tainted_chains_fail_closed_with_reject_decision() {
        let env = ConstBitflagEnv::new();

        for tainted_chain in [
            // Duplicates in 3+ operand chains
            "OFlags::RDONLY | OFlags::CLOEXEC | OFlags::RDONLY",
            "OFlags::RDONLY.bits() | OFlags::CLOEXEC.bits() | OFlags::RDONLY.bits()",
            // Newly added COMPOSITE_MASK_TOKENS
            "Mode::RW | Mode::CLOEXEC",
            "Mode::RWX | Mode::CLOEXEC",
            "Mode::RWXU | Mode::CLOEXEC",
            "Mode::RWXG | Mode::CLOEXEC",
            "Mode::RWXO | Mode::CLOEXEC",
            "Flags::ANY | Flags::READ",
            "Flags::BOTH | Flags::READ",
            "OFlags::RDONLY | OFlags::CLOEXEC | OFlags::RWX",
            "OFlags::RDONLY | OFlags::CLOEXEC | OFlags::ALL",
            // Mixed prefixes
            "OFlags::RDONLY | OFlags::CLOEXEC | ResolveFlags::BENEATH",
            // Mixed `.bits()` and plain forms
            "OFlags::RDONLY.bits() | OFlags::CLOEXEC.bits() | OFlags::NOFOLLOW",
            "OFlags::RDONLY | OFlags::CLOEXEC.bits()",
            // Valid typed leaves tainted by invalid `.bits()` forms (turbofish, args, non-bits method)
            "OFlags::RDONLY.bits() | OFlags::CLOEXEC.bits() | OFlags::NOFOLLOW.bits::<u32>()",
            "OFlags::RDONLY.bits() | OFlags::CLOEXEC.bits() | OFlags::NOFOLLOW.bits(1)",
            "OFlags::RDONLY.bits() | OFlags::CLOEXEC.bits() | OFlags::NOFOLLOW.raw()",
            // Dynamic operands tainted with typed flags
            "OFlags::RDONLY | OFlags::CLOEXEC | dyn_flags",
            "dyn_flags | OFlags::RDONLY | OFlags::CLOEXEC",
        ] {
            assert!(
                !check_bitor(tainted_chain),
                "tainted chain must not pass disjoint check: {tainted_chain}"
            );
            assert_eq!(
                classify_expr(tainted_chain, &env),
                BitOrChainDecision::RejectTypedPathChain,
                "tainted chain must return RejectTypedPathChain: {tainted_chain}"
            );
        }

        // Invalid `.bits()` forms with zero valid typed leaves stay non-disjoint under FallbackPerNode.
        for non_leaf_bits_case in [
            "OFlags::RDONLY.bits::<u32>() | OFlags::CLOEXEC.bits::<u32>()",
            "OFlags::RDONLY.bits(1) | OFlags::CLOEXEC.bits(1)",
            "OFlags::RDONLY.raw() | OFlags::CLOEXEC.raw()",
        ] {
            assert!(!check_bitor(non_leaf_bits_case));
            assert_eq!(
                classify_expr(non_leaf_bits_case, &env),
                BitOrChainDecision::FallbackPerNode
            );
        }

        // Pure numeric and dynamic-only chains use FallbackPerNode so numeric sub-pairs check `(l & r) == 0`.
        assert_eq!(
            classify_expr("0x01 | 0x02 | 0x03", &env),
            BitOrChainDecision::FallbackPerNode
        );
        assert_eq!(
            classify_expr("0x01 | 0x02 | dyn_flags", &env),
            BitOrChainDecision::FallbackPerNode
        );
    }

    #[test]
    fn multi_operand_local_binding_shadowing_on_bits_and_iterative_depth_leaf_bounds() {
        // Local submodule shadows `.bits()` typed-path heuristic and fails closed as RejectTypedPathChain.
        let mut env = ConstBitflagEnv::new();
        env.register_submodule("LocalFlags");
        env.register_const_item(&parse_const("pub const A: CustomMask = CustomMask(1);"));
        env.register_const_item(&parse_const("pub const B: CustomMask = CustomMask(2);"));
        env.pop_scope();
        assert!(!check_bitor_in_env(
            "LocalFlags::A.bits() | LocalFlags::B.bits()",
            &env
        ));
        assert_eq!(
            classify_expr("LocalFlags::A.bits() | LocalFlags::B.bits()", &env),
            BitOrChainDecision::RejectTypedPathChain
        );

        // Exact depth 128 succeeds; depth 129 fails closed.
        let wrap_parens = |mut expr: syn::Expr, count: usize| {
            for _ in 0..count {
                expr = syn::Expr::Paren(syn::ExprParen {
                    attrs: Vec::new(),
                    paren_token: Default::default(),
                    expr: Box::new(expr),
                });
            }
            expr
        };
        let rhs = parse_expr("OFlags::CLOEXEC");
        let depth_128_lhs = wrap_parens(parse_expr("OFlags::RDONLY"), MAX_AST_RECURSION_DEPTH);
        assert!(is_disjoint_constant_bitor(&depth_128_lhs, &rhs));
        assert_eq!(
            classify_bitor_chain(&depth_128_lhs, &rhs, &ConstBitflagEnv::new()),
            BitOrChainDecision::SuppressAllXor
        );

        let depth_129_lhs = wrap_parens(parse_expr("OFlags::RDONLY"), MAX_AST_RECURSION_DEPTH + 1);
        assert!(!is_disjoint_constant_bitor(&depth_129_lhs, &rhs));
        assert_eq!(
            classify_bitor_chain(&depth_129_lhs, &rhs, &ConstBitflagEnv::new()),
            BitOrChainDecision::RejectTypedPathChain
        );

        // Balanced binary tree with 256 distinct leaves succeeds; 257 leaves exceeds MAX_CONST_EVAL_STEPS.
        fn build_balanced_bitor(start: usize, count: usize) -> syn::Expr {
            if count == 1 {
                return parse_expr(&format!("OFlags::FLAG_{start}"));
            }
            let left_count = count / 2;
            let right_count = count - left_count;
            syn::Expr::Binary(syn::ExprBinary {
                attrs: Vec::new(),
                left: Box::new(build_balanced_bitor(start, left_count)),
                op: syn::BinOp::BitOr(Default::default()),
                right: Box::new(build_balanced_bitor(start + left_count, right_count)),
            })
        }

        let syn::Expr::Binary(ok_256) = build_balanced_bitor(0, MAX_CONST_EVAL_STEPS) else {
            unreachable!();
        };
        assert!(is_disjoint_constant_bitor(&ok_256.left, &ok_256.right));
        assert_eq!(
            classify_bitor_chain(&ok_256.left, &ok_256.right, &ConstBitflagEnv::new()),
            BitOrChainDecision::SuppressAllXor
        );

        let syn::Expr::Binary(too_many_257) = build_balanced_bitor(0, MAX_CONST_EVAL_STEPS + 1)
        else {
            unreachable!();
        };
        assert!(!is_disjoint_constant_bitor(
            &too_many_257.left,
            &too_many_257.right
        ));
        assert_eq!(
            classify_bitor_chain(
                &too_many_257.left,
                &too_many_257.right,
                &ConstBitflagEnv::new()
            ),
            BitOrChainDecision::RejectTypedPathChain
        );
    }

    #[test]
    fn push_module_scope_isolates_child_const_bindings_from_parent() {
        let mut env = ConstBitflagEnv::new();
        env.register_const_item(&parse_const("const A: u32 = 1;"));

        env.push_module_scope();
        env.register_const_item(&parse_const("const B: u32 = 2;"));
        assert_eq!(eval_const_bitmask_in_env(&parse_expr("B"), &env), Some(2));
        env.pop_scope();

        assert_eq!(eval_const_bitmask_in_env(&parse_expr("B"), &env), None);
        assert_eq!(eval_const_bitmask_in_env(&parse_expr("A"), &env), Some(1));
    }
}
