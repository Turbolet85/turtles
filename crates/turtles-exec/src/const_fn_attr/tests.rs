use std::path::Path;

use cargo_metadata::diagnostic::Diagnostic;
use serde_json::{Value, json};
use turtles_model::{
    MutantId, StrippedConstFnContext, StrippedConstFnKey, WorkspaceAttributionMap, WorkspaceRelPath,
};

use super::{MAX_CALLEE_ANGLE_DEPTH, attribute_e0015_diagnostic};
use crate::prune::MAX_DIAGNOSTIC_CHILD_DEPTH;

fn mid(raw: u32) -> MutantId {
    MutantId::try_from(raw).unwrap()
}

fn rel(raw: &str) -> WorkspaceRelPath {
    WorkspaceRelPath::try_from(raw).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn make_ctx(
    file: &str,
    package_name: &str,
    canonical_path: &str,
    fn_name: &str,
    is_associated: bool,
    const_start: usize,
    sig_start: usize,
    sig_end: usize,
    ids: &[u32],
) -> StrippedConstFnContext {
    StrippedConstFnContext {
        key: StrippedConstFnKey {
            file: rel(file),
            orig_const_start: const_start,
            orig_const_end: const_start + 5,
        },
        package_name: package_name.to_owned(),
        canonical_path: canonical_path.to_owned(),
        fn_name: fn_name.to_owned(),
        is_associated,
        sig_start_byte: sig_start,
        sig_end_byte: sig_end,
        mutant_ids: ids.iter().copied().map(mid).collect(),
    }
}

fn make_span_json(file: &str, byte_start: usize, byte_end: usize, is_primary: bool) -> Value {
    json!({
        "file_name": file,
        "byte_start": byte_start,
        "byte_end": byte_end,
        "line_start": 1,
        "line_end": 1,
        "column_start": 1,
        "column_end": 10,
        "is_primary": is_primary,
        "text": [],
        "label": null,
        "suggested_replacement": null,
        "suggestion_applicability": null,
        "expansion": null
    })
}

fn make_e0015_diag(message: &str, primary_span: Value, children: Vec<Value>) -> Diagnostic {
    serde_json::from_value(json!({
        "message": message,
        "code": { "code": "E0015", "explanation": null },
        "level": "error",
        "spans": [primary_span],
        "children": children,
        "rendered": null
    }))
    .expect("valid diagnostic JSON")
}

fn make_not_const_child(fn_label: &str, file: &str, start: usize, end: usize) -> Value {
    json!({
        "message": format!("function `{fn_label}` is not const"),
        "code": null,
        "level": "note",
        "spans": [make_span_json(file, start, end, true)],
        "children": [],
        "rendered": null
    })
}

#[test]
fn signal_a_attributes_free_fns_across_same_file_cross_module_cross_crate_generic_and_unsafe() {
    let ws = Path::new("/tmp/ws");
    let mut map = WorkspaceAttributionMap::new();

    let same_file = make_ctx("src/lib.rs", "app", "add", "add", false, 4, 0, 35, &[1, 2]);
    let cross_mod = make_ctx(
        "src/math.rs",
        "app",
        "math::mul",
        "mul",
        false,
        10,
        6,
        40,
        &[3],
    );
    let cross_crate = make_ctx(
        "crates/core-lib/src/lib.rs",
        "core-lib",
        "generic_id",
        "generic_id",
        false,
        4,
        0,
        48,
        &[4, 5],
    );
    let const_unsafe = make_ctx(
        "src/unsafe_mod.rs",
        "app",
        "unsafe_mod::danger",
        "danger",
        false,
        4,
        0,
        42,
        &[6],
    );

    map.insert_stripped_const_fns(rel("src/lib.rs"), vec![same_file.clone()]);
    map.insert_stripped_const_fns(rel("src/math.rs"), vec![cross_mod.clone()]);
    map.insert_stripped_const_fns(rel("crates/core-lib/src/lib.rs"), vec![cross_crate.clone()]);
    map.insert_stripped_const_fns(rel("src/unsafe_mod.rs"), vec![const_unsafe.clone()]);

    // Same-file free fn.
    let d_same = make_e0015_diag(
        "cannot call non-const function `add` in constants",
        make_span_json("src/lib.rs", 100, 108, true),
        vec![make_not_const_child("add", "src/lib.rs", 0, 35)],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_same, &map),
        Some(vec![same_file])
    );

    // Cross-module free fn.
    let d_mod = make_e0015_diag(
        "cannot call non-const function `math::mul` in constants",
        make_span_json("src/lib.rs", 120, 132, true),
        vec![make_not_const_child("mul", "src/math.rs", 6, 40)],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_mod, &map),
        Some(vec![cross_mod])
    );

    // Cross-crate generic free fn with absolute workspace path in child note span.
    let d_crate = make_e0015_diag(
        "cannot call non-const function `core_lib::generic_id::<u32>` in constants",
        make_span_json("src/lib.rs", 150, 175, true),
        vec![make_not_const_child(
            "generic_id",
            "/tmp/ws/crates/core-lib/src/lib.rs",
            0,
            48,
        )],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_crate, &map),
        Some(vec![cross_crate])
    );

    // `const unsafe fn` stripped under `--allow-unsafe`.
    let d_unsafe = make_e0015_diag(
        "cannot call non-const function `unsafe_mod::danger` in constants",
        make_span_json("src/lib.rs", 200, 220, true),
        vec![make_not_const_child("danger", "src/unsafe_mod.rs", 0, 42)],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_unsafe, &map),
        Some(vec![const_unsafe])
    );

    // Unstripped baseline free fn in same file fails closed (even though another fn is stripped).
    let d_baseline = make_e0015_diag(
        "cannot call non-const function `add` in constants",
        make_span_json("src/lib.rs", 250, 260, true),
        vec![make_not_const_child("add", "src/lib.rs", 80, 105)],
    );
    assert_eq!(attribute_e0015_diagnostic(ws, &d_baseline, &map), None);
}

#[test]
fn signal_b_attributes_associated_fns_methods_turbofish_and_disambiguates_modules_and_crates() {
    let ws = Path::new("/tmp/ws");
    let mut map = WorkspaceAttributionMap::new();

    let assoc_a = make_ctx(
        "crates/core-a/src/mod_x.rs",
        "core-a",
        "mod_x::Calc::compute",
        "compute",
        true,
        4,
        0,
        40,
        &[10, 11],
    );
    let assoc_b = make_ctx(
        "crates/core-a/src/mod_y.rs",
        "core-a",
        "mod_y::Calc::compute",
        "compute",
        true,
        4,
        0,
        40,
        &[12],
    );
    let assoc_crate_b = make_ctx(
        "crates/core-b/src/mod_x.rs",
        "core-b",
        "mod_x::Calc::compute",
        "compute",
        true,
        4,
        0,
        40,
        &[13],
    );
    let method_unique = make_ctx(
        "crates/core-a/src/lib.rs",
        "core-a",
        "Boxed::get",
        "get",
        true,
        4,
        0,
        36,
        &[14],
    );

    map.insert_stripped_const_fns(rel("crates/core-a/src/mod_x.rs"), vec![assoc_a.clone()]);
    map.insert_stripped_const_fns(rel("crates/core-a/src/mod_y.rs"), vec![assoc_b.clone()]);
    map.insert_stripped_const_fns(
        rel("crates/core-b/src/mod_x.rs"),
        vec![assoc_crate_b.clone()],
    );
    map.insert_stripped_const_fns(rel("crates/core-a/src/lib.rs"), vec![method_unique.clone()]);

    // Method with turbofish generics stripped cleanly.
    let d_method = make_e0015_diag(
        "cannot call non-const method `Boxed::<i32>::get::<u8>` in constants",
        make_span_json("crates/core-a/src/lib.rs", 90, 105, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_method, &map),
        Some(vec![method_unique])
    );

    // Module-disambiguated duplicate type (`mod_y::Calc::compute`).
    let d_mod_y = make_e0015_diag(
        "cannot call non-const associated function `mod_y::Calc::compute` in constants",
        make_span_json("crates/core-a/src/lib.rs", 110, 130, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_mod_y, &map),
        Some(vec![assoc_b])
    );

    // Crate-disambiguated duplicate type (`core_a::mod_x::Calc::compute` vs `core_b::mod_x::Calc::compute`).
    let d_crate_a = make_e0015_diag(
        "cannot call non-const associated function `core_a::mod_x::Calc::<u32>::compute` in constants",
        make_span_json("crates/app/src/lib.rs", 50, 80, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_crate_a, &map),
        Some(vec![assoc_a])
    );

    let d_crate_b = make_e0015_diag(
        "cannot call non-const associated function `core_b::mod_x::Calc::compute` in constants",
        make_span_json("crates/app/src/lib.rs", 50, 80, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_crate_b, &map),
        Some(vec![assoc_crate_b])
    );

    // Ambiguous unqualified `Calc::compute` and ambiguous `mod_x::Calc::compute` (present in both core-a and core-b) fail closed.
    let d_ambig_short = make_e0015_diag(
        "cannot call non-const associated function `Calc::compute` in constants",
        make_span_json("crates/core-a/src/lib.rs", 140, 155, true),
        vec![],
    );
    assert_eq!(attribute_e0015_diagnostic(ws, &d_ambig_short, &map), None);

    let d_ambig_mod = make_e0015_diag(
        "cannot call non-const associated function `mod_x::Calc::compute` in constants",
        make_span_json("crates/core-a/src/lib.rs", 140, 155, true),
        vec![],
    );
    assert_eq!(attribute_e0015_diagnostic(ws, &d_ambig_mod, &map), None);

    // Trait-qualified path, unknown stdlib path, and non-call E0015 fail closed.
    for msg in [
        "cannot call non-const associated function `<Calc as Trait>::compute` in constants",
        "cannot call non-const method `core::option::Option::<i32>::unwrap` in constants",
        "cannot call non-const operator in constants",
    ] {
        let d = make_e0015_diag(msg, make_span_json("src/lib.rs", 1, 5, true), vec![]);
        assert_eq!(attribute_e0015_diagnostic(ws, &d, &map), None, "msg: {msg}");
    }
}

#[test]
fn depth_cap_and_empty_map_fail_closed() {
    let ws = Path::new("/tmp/ws");
    let ctx = make_ctx("src/lib.rs", "app", "add", "add", false, 4, 0, 35, &[1]);

    let empty_map = WorkspaceAttributionMap::new();
    let simple = make_e0015_diag(
        "cannot call non-const function `add` in constants",
        make_span_json("src/lib.rs", 100, 108, true),
        vec![make_not_const_child("add", "src/lib.rs", 0, 35)],
    );
    assert_eq!(attribute_e0015_diagnostic(ws, &simple, &empty_map), None);

    let mut map = WorkspaceAttributionMap::new();
    map.insert_stripped_const_fns(rel("src/lib.rs"), vec![ctx]);

    // Nest children beyond MAX_DIAGNOSTIC_CHILD_DEPTH -> must fail closed (`None`).
    let mut nested = make_not_const_child("add", "src/lib.rs", 0, 35);
    for _ in 0..=MAX_DIAGNOSTIC_CHILD_DEPTH {
        nested = json!({
            "message": "note wrapper",
            "code": null,
            "level": "note",
            "spans": [],
            "children": [nested],
            "rendered": null
        });
    }
    let deep_diag = make_e0015_diag(
        "cannot call non-const function `add` in constants",
        make_span_json("src/lib.rs", 100, 108, true),
        vec![nested],
    );
    assert_eq!(attribute_e0015_diagnostic(ws, &deep_diag, &map), None);
}

#[test]
fn signal_b_free_fn_fallback_handles_crate_prefix_and_rejects_ambiguous_names() {
    let ws = Path::new("/tmp/ws");
    let mut map = WorkspaceAttributionMap::new();
    let f_alpha = make_ctx(
        "src/alpha.rs",
        "demo-pkg",
        "alpha::helper",
        "helper",
        false,
        4,
        0,
        30,
        &[21],
    );
    let f_beta = make_ctx(
        "src/beta.rs",
        "demo-pkg",
        "beta::helper",
        "helper",
        false,
        4,
        0,
        30,
        &[22],
    );
    map.insert_stripped_const_fns(rel("src/alpha.rs"), vec![f_alpha.clone()]);
    map.insert_stripped_const_fns(rel("src/beta.rs"), vec![f_beta]);

    // Leading `crate::` prefix disambiguates `alpha::helper` when Signal A has no child note.
    let d_crate_rel = make_e0015_diag(
        "cannot call non-const function `crate::alpha::helper` in constants",
        make_span_json("src/lib.rs", 10, 30, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_crate_rel, &map),
        Some(vec![f_alpha])
    );

    // Unqualified `helper` matches both `alpha::helper` and `beta::helper` -> fail closed.
    let d_ambig = make_e0015_diag(
        "cannot call non-const function `helper` in constants",
        make_span_json("src/lib.rs", 10, 20, true),
        vec![],
    );
    assert_eq!(attribute_e0015_diagnostic(ws, &d_ambig, &map), None);
}

#[test]
fn signal_b_qualified_inherent_impl_disambiguates_duplicate_methods_and_fails_closed() {
    let ws = Path::new("/tmp/ws");
    let mut map = WorkspaceAttributionMap::new();

    let item_from_fields = make_ctx(
        "src/builder.rs",
        "app",
        "builder::Item::from_fields",
        "from_fields",
        true,
        4,
        0,
        55,
        &[30, 31],
    );
    let item_get = make_ctx(
        "src/builder.rs",
        "app",
        "builder::Item::get",
        "get",
        true,
        64,
        60,
        95,
        &[32],
    );
    let builder_from_fields = make_ctx(
        "src/builder.rs",
        "app",
        "builder::Builder::from_fields",
        "from_fields",
        true,
        104,
        100,
        155,
        &[33],
    );
    let root_nested = make_ctx(
        "src/lib.rs",
        "app",
        "Nested::at_root",
        "at_root",
        true,
        4,
        0,
        40,
        &[34],
    );
    let generic_make = make_ctx(
        "src/builder.rs",
        "app",
        "builder::GenericRoot::make",
        "make",
        true,
        164,
        160,
        205,
        &[35],
    );
    let slice_first = make_ctx(
        "src/sub.rs",
        "app",
        "sub::SliceBox::first",
        "first",
        true,
        4,
        0,
        45,
        &[36],
    );
    let dep_item_from_fields = make_ctx(
        "crates/dep-crate/src/builder.rs",
        "dep-crate",
        "builder::Item::from_fields",
        "from_fields",
        true,
        4,
        0,
        55,
        &[37],
    );
    let free_helper = make_ctx(
        "src/builder.rs",
        "app",
        "builder::helper_fn",
        "helper_fn",
        false,
        214,
        210,
        250,
        &[38],
    );

    map.insert_stripped_const_fns(
        rel("src/builder.rs"),
        vec![
            item_from_fields.clone(),
            item_get.clone(),
            builder_from_fields.clone(),
            generic_make.clone(),
            free_helper.clone(),
        ],
    );
    map.insert_stripped_const_fns(rel("src/lib.rs"), vec![root_nested.clone()]);
    map.insert_stripped_const_fns(rel("src/sub.rs"), vec![slice_first.clone()]);

    // Qualified inherent impl disambiguates Item::from_fields vs Builder::from_fields in src/builder.rs.
    let d_item_ff = make_e0015_diag(
        "cannot call non-const associated function `builder::<impl Item>::from_fields` in constants",
        make_span_json("src/lib.rs", 200, 230, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_item_ff, &map),
        Some(vec![item_from_fields.clone()])
    );

    let d_item_get = make_e0015_diag(
        "cannot call non-const method `builder::<impl Item>::get` in constants",
        make_span_json("src/lib.rs", 200, 230, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_item_get, &map),
        Some(vec![item_get])
    );

    let d_builder_ff = make_e0015_diag(
        "cannot call non-const associated function `builder::<impl Builder>::from_fields` in constants",
        make_span_json("src/lib.rs", 200, 230, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_builder_ff, &map),
        Some(vec![builder_from_fields])
    );

    // Crate-root generic inherent impl, generic method with turbofish, lifetime/const-generic impl,
    // and path-qualified `<impl crate::Item>`.
    let d_root_nested = make_e0015_diag(
        "cannot call non-const associated function `<impl Nested<u32>>::at_root` in constants",
        make_span_json("src/lib.rs", 240, 270, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_root_nested, &map),
        Some(vec![root_nested])
    );

    let d_generic_make = make_e0015_diag(
        "cannot call non-const associated function `builder::<impl GenericRoot<u32>>::make::<u8>` in constants",
        make_span_json("src/lib.rs", 280, 320, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_generic_make, &map),
        Some(vec![generic_make])
    );

    let d_slice_first = make_e0015_diag(
        "cannot call non-const method `sub::<impl SliceBox<'_, 4>>::first` in constants",
        make_span_json("src/lib.rs", 320, 360, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_slice_first, &map),
        Some(vec![slice_first])
    );

    let d_crate_item = make_e0015_diag(
        "cannot call non-const associated function `builder::<impl crate::Item>::from_fields` in constants",
        make_span_json("src/lib.rs", 360, 400, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_crate_item, &map),
        Some(vec![item_from_fields])
    );

    // Signal A child-note span with `tests/../src/builder.rs` resolves via lexical normalization.
    let d_signal_a_rel = make_e0015_diag(
        "cannot call non-const function `builder::helper_fn` in constants",
        make_span_json("tests/e2e.rs", 10, 30, true),
        vec![make_not_const_child(
            "helper_fn",
            "tests/../src/builder.rs",
            210,
            250,
        )],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_signal_a_rel, &map),
        Some(vec![free_helper])
    );

    // Fail-closed cases: unstripped, trait-qualified, non-path self types, duplicate/trailing impl,
    // unbalanced angle brackets, and angle depth exceeding MAX_CALLEE_ANGLE_DEPTH.
    let deep_open = "G<".repeat(MAX_CALLEE_ANGLE_DEPTH);
    let deep_close = ">".repeat(MAX_CALLEE_ANGLE_DEPTH);
    let over_depth_msg = format!(
        "cannot call non-const associated function `builder::<impl {deep_open}u8{deep_close}>::from_fields` in constants"
    );
    for msg in [
        "cannot call non-const associated function `builder::<impl Other>::from_fields` in constants",
        "cannot call non-const associated function `<Item as Trait>::from_fields` in constants",
        "cannot call non-const associated function `builder::<Item as Trait>::from_fields` in constants",
        "cannot call non-const associated function `builder::<impl Item as Trait>::from_fields` in constants",
        "cannot call non-const method `<impl [u8]>::len` in constants",
        "cannot call non-const method `<impl dyn Trait>::run` in constants",
        "cannot call non-const method `<impl &Item>::get` in constants",
        "cannot call non-const associated function `<impl Item>::<impl Builder>::from_fields` in constants",
        "cannot call non-const associated function `builder::<impl Item>` in constants",
        "cannot call non-const associated function `builder::<impl Item<u32>::from_fields` in constants",
        over_depth_msg.as_str(),
    ] {
        let d = make_e0015_diag(msg, make_span_json("src/lib.rs", 1, 5, true), vec![]);
        assert_eq!(attribute_e0015_diagnostic(ws, &d, &map), None, "msg: {msg}");
    }

    // Cross-crate disambiguation vs genuine multi-package ambiguity.
    map.insert_stripped_const_fns(
        rel("crates/dep-crate/src/builder.rs"),
        vec![dep_item_from_fields.clone()],
    );
    let d_cross_crate = make_e0015_diag(
        "cannot call non-const associated function `dep_crate::builder::<impl Item>::from_fields` in constants",
        make_span_json("src/lib.rs", 400, 440, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_cross_crate, &map),
        Some(vec![dep_item_from_fields])
    );

    // Unqualified `builder::<impl Item>::from_fields` now matches both `app` and `dep-crate` -> fail closed.
    assert_eq!(attribute_e0015_diagnostic(ws, &d_item_ff, &map), None);
}

#[test]
fn signal_b_cross_crate_reexports_and_custom_lib_names_attribute_and_fail_closed() {
    use std::collections::{BTreeMap, BTreeSet};

    let ws = Path::new("/tmp/ws");
    let mut map = WorkspaceAttributionMap::new();

    let edge_as_u16 = make_ctx(
        "crates/demo-proto/src/swarm.rs",
        "demo-proto",
        "swarm::EdgeId::as_u16",
        "as_u16",
        true,
        4,
        0,
        42,
        &[41, 42],
    );
    let free_helper = make_ctx(
        "crates/demo-proto/src/swarm.rs",
        "demo-proto",
        "swarm::free_helper",
        "free_helper",
        false,
        54,
        50,
        90,
        &[43],
    );
    let custom_lib_fn = make_ctx(
        "crates/custom-pkg/src/wire.rs",
        "custom-pkg",
        "wire::Packet::tag",
        "tag",
        true,
        4,
        0,
        38,
        &[44],
    );

    map.insert_stripped_const_fns(
        rel("crates/demo-proto/src/swarm.rs"),
        vec![edge_as_u16.clone(), free_helper.clone()],
    );
    map.insert_stripped_const_fns(
        rel("crates/custom-pkg/src/wire.rs"),
        vec![custom_lib_fn.clone()],
    );
    let mut crate_names = BTreeMap::new();
    crate_names.insert(
        "custom-pkg".to_owned(),
        BTreeSet::from(["wire_rt".to_owned()]),
    );
    map.insert_package_crate_names(crate_names);

    // Tier 4a: crate-root re-export `demo_proto::EdgeId::as_u16` and `<impl EdgeId>`
    for msg in [
        "cannot call non-const method `demo_proto::EdgeId::as_u16` in constants",
        "cannot call non-const method `demo_proto::<impl EdgeId>::as_u16` in constants",
        "cannot call non-const associated function `demo_proto::EdgeId::as_u16` in constants",
    ] {
        let d = make_e0015_diag(
            msg,
            make_span_json("crates/app/src/lib.rs", 1, 10, true),
            vec![],
        );
        assert_eq!(
            attribute_e0015_diagnostic(ws, &d, &map),
            Some(vec![edge_as_u16.clone()]),
            "msg: {msg}"
        );
    }

    // Tier 4a: crate-root re-exported free function `demo_proto::free_helper`
    let d_free = make_e0015_diag(
        "cannot call non-const function `demo_proto::free_helper` in constants",
        make_span_json("crates/app/src/lib.rs", 1, 10, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_free, &map),
        Some(vec![free_helper])
    );

    // Tier 4b: secondary re-export module `demo_proto::api::EdgeId::as_u16`
    let d_secondary_reexport = make_e0015_diag(
        "cannot call non-const method `demo_proto::api::EdgeId::as_u16` in constants",
        make_span_json("crates/app/src/lib.rs", 1, 10, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_secondary_reexport, &map),
        Some(vec![edge_as_u16.clone()])
    );

    // Custom `[lib] name` crate identifier (both exact, root re-export, and secondary re-export)
    for msg in [
        "cannot call non-const method `wire_rt::wire::Packet::tag` in constants",
        "cannot call non-const method `wire_rt::Packet::tag` in constants",
        "cannot call non-const method `wire_rt::prelude::Packet::tag` in constants",
    ] {
        let d = make_e0015_diag(
            msg,
            make_span_json("crates/app/src/lib.rs", 1, 10, true),
            vec![],
        );
        assert_eq!(
            attribute_e0015_diagnostic(ws, &d, &map),
            Some(vec![custom_lib_fn.clone()]),
            "msg: {msg}"
        );
    }

    // Trait-qualified path and unstripped function fail closed.
    for msg in [
        "cannot call non-const method `demo_proto::<EdgeId as core::fmt::Debug>::as_u16` in constants",
        "cannot call non-const method `demo_proto::Other::as_u16` in constants",
        "cannot call non-const method `unknown_crate::EdgeId::as_u16` in constants",
    ] {
        let d = make_e0015_diag(
            msg,
            make_span_json("crates/app/src/lib.rs", 1, 10, true),
            vec![],
        );
        assert_eq!(attribute_e0015_diagnostic(ws, &d, &map), None, "msg: {msg}");
    }

    // Duplicate `EdgeId::as_u16` inside the same crate makes re-export ambiguous -> fail closed.
    let dup_edge = make_ctx(
        "crates/demo-proto/src/alt.rs",
        "demo-proto",
        "alt::EdgeId::as_u16",
        "as_u16",
        true,
        4,
        0,
        42,
        &[45],
    );
    map.insert_stripped_const_fns(rel("crates/demo-proto/src/alt.rs"), vec![dup_edge]);
    let d_ambig_root = make_e0015_diag(
        "cannot call non-const method `demo_proto::EdgeId::as_u16` in constants",
        make_span_json("crates/app/src/lib.rs", 1, 10, true),
        vec![],
    );
    assert_eq!(attribute_e0015_diagnostic(ws, &d_ambig_root, &map), None);
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_secondary_reexport, &map),
        None
    );

    // Exact crate-qualified path still resolves uniquely despite the second module.
    let d_exact_swarm = make_e0015_diag(
        "cannot call non-const method `demo_proto::swarm::EdgeId::as_u16` in constants",
        make_span_json("crates/app/src/lib.rs", 1, 10, true),
        vec![],
    );
    assert_eq!(
        attribute_e0015_diagnostic(ws, &d_exact_swarm, &map),
        Some(vec![edge_as_u16])
    );
}
