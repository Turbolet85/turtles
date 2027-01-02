//! End-to-end dual-CLI (`turtles` / `cargo-turtles`) integration tests for `FnValue`
//! single-build execution, per-test reach (`no_coverage`), isolated unviable pruning,
//! `--operators fn_value` / `--exclude-operators fn_value`, dry-run preview,
//! Stryker v2.0 schema parity, and untouched target workspace hashes.

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::Path;

use common::{
    cargo_turtles_bin, hash_tree_blake3_excluding_outputs, load_v2_validator, turtles_bin,
    write_file,
};
use serde_json::Value as JsonValue;
use turtles_model::{DryRunPreview, ExitCode, OperatorFamily, Verdict};
use turtles_report::{read_outcomes_jsonl, read_report_json};

fn seed_fn_value_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        r#"[package]
name = "fn_value_e2e"
version = "0.1.0"
edition = "2024"
"#,
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"use std::fmt;

pub fn bump(slot: &mut i32) {
    *slot += 7;
}

pub fn is_even(n: i32) -> bool {
    n % 2 == 0
}

pub fn add_i32(a: i32, b: i32) -> i32 {
    a + b
}

pub fn make_greeting(name: &str) -> String {
    format!("hello {name}")
}

pub fn pick_label<'a>(s: &'a str) -> &'a str {
    s
}

pub async fn async_double(x: i32) -> i32 {
    x * 2
}

pub struct Meter(pub i32);

impl Meter {
    pub fn scaled(&self, factor: i32) -> i32 {
        self.0 * factor
    }
}

pub trait Scorer {
    fn base(&self) -> i32;
    fn bonus(&self) -> i32 {
        self.base() + 5
    }
}

impl Scorer for Meter {
    fn base(&self) -> i32 {
        self.0 + 1
    }
}

impl Default for Meter {
    fn default() -> Self {
        Self(10)
    }
}

impl fmt::Debug for Meter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Meter({})", self.0)
    }
}

impl fmt::Display for Meter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

// Weakly tested: caller only checks > 0, so FnValue `return 1` is missed while `0` and `-1` are caught.
pub fn positive_only(x: i32) -> i32 {
    x + 10
}

// Uncovered function: zero tests reach it -> native `no_coverage` with zero test executions.
pub fn never_called(x: i32) -> i32 {
    x + 3
}

// Anti-noise exclusions.
pub fn opaque_ret() -> impl fmt::Debug {
    42i32
}

pub fn mut_ref_ret(x: &mut i32) -> &mut i32 {
    x
}

pub fn stub_unimpl() -> i32 {
    todo!()
}

pub fn trivial_zero() -> i32 {
    0i32
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::*;

    fn poll_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        match pin!(fut).poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("expected ready future"),
        }
    }

    #[test]
    fn covers_core_fn_values() {
        let mut s = 0;
        bump(&mut s);
        assert_eq!(s, 7);
        assert!(is_even(4));
        assert!(!is_even(5));
        assert_eq!(add_i32(4, 5), 9);
        assert_eq!(add_i32(10, 2), 12);
        assert_eq!(make_greeting("world"), "hello world");
        assert_eq!(pick_label("alpha"), "alpha");
        assert_eq!(poll_ready(async_double(6)), 12);
        let m = Meter(3);
        assert_eq!(m.scaled(4), 12);
        assert_eq!(m.base(), 4);
        assert_eq!(m.bonus(), 9);
        assert_eq!(Meter::default().0, 10);
        assert_eq!(format!("{m:?}|{m}"), "Meter(3)|3");
        let _ = opaque_ret();
        let mut v = 1;
        *mut_ref_ret(&mut v) = 2;
        assert_eq!(v, 2);
        assert_eq!(trivial_zero(), 0);
        assert!(positive_only(5) > 0);
    }
}
"#,
    );
}

#[test]
fn fn_value_dual_cli_reach_no_coverage_filtering_preview_and_stryker_v2_e2e() {
    let ws = tempfile::tempdir().unwrap();
    seed_fn_value_workspace(ws.path());
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Dry-run preview (JSON & human) reports `fn_value_excluded` and writes zero files.
    let dry_json = turtles_bin()
        .current_dir(ws.path())
        .args(["run", "--dry-run", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(
        dry_json.status.code(),
        Some(0),
        "dry-run json stderr: {}",
        String::from_utf8_lossy(&dry_json.stderr)
    );
    let preview = DryRunPreview::from_json_reader(dry_json.stdout.as_slice()).unwrap();
    // Default::default + Debug::fmt + Display::fmt + opaque_ret + mut_ref_ret (5 fn_signature)
    // + stub_unimpl (1 fn_stub_body) + trivial_zero (1 fn_trivial_body) = 7.
    assert_eq!(preview.skips_by_category.fn_value_excluded, 7);
    assert!(preview.candidate_mutants.iter().any(|m| m.operator == "fn"));

    let dry_human = cargo_turtles_bin()
        .current_dir(ws.path())
        .args(["turtles", "run", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(dry_human.status.code(), Some(0));
    let dry_human_text = std::str::from_utf8(&dry_human.stdout).unwrap();
    assert!(dry_human_text.contains("fn_value_excluded=7"));
    assert!(!ws.path().join("target").exists());
    assert!(!ws.path().join(".turtles").exists());

    // 2. Full dual-CLI run via `turtles` with `--operators fn_value` and Stryker v2.0 export.
    let v2_path = "target/turtles/fn-only/stryker-v2.json";
    let fn_only = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--operators",
            "fn_value",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/fn-only",
            "--export-v2",
            v2_path,
        ])
        .output()
        .unwrap();
    assert_eq!(
        fn_only.status.code(),
        Some(ExitCode::MissedMutant.as_i32()),
        "fn_only stderr: {}",
        String::from_utf8_lossy(&fn_only.stderr)
    );
    assert!(fn_only.stdout.is_empty());

    let fn_report = read_report_json(
        fs::File::open(ws.path().join("target/turtles/fn-only/report.json")).unwrap(),
    )
    .unwrap();
    let fn_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/fn-only/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(fn_report.scope.operators, vec![OperatorFamily::FnValue]);
    assert_eq!(fn_report.skips_by_category.fn_value_excluded, 7);
    assert_eq!(fn_report.verdicts.unviable, 0);
    assert!(fn_outcomes.iter().all(|o| o.operator == "fn"));

    // Covered functions have their FnValue mutants caught.
    for covered in [
        "bump",
        "is_even",
        "add_i32",
        "make_greeting",
        "pick_label",
        "async_double",
        "Meter::scaled",
        "Scorer::bonus",
        "<Meter as Scorer>::base",
    ] {
        let sites: Vec<_> = fn_outcomes
            .iter()
            .filter(|o| o.enclosing_item_path.as_deref() == Some(covered))
            .collect();
        assert!(!sites.is_empty(), "expected FnValue sites for {covered}");
        assert!(
            sites.iter().all(|o| o.verdict == Verdict::Caught),
            "expected all FnValue mutants caught for {covered}, got: {sites:?}"
        );
    }

    // Weakly tested `positive_only` catches `0` and `-1` and misses `1`.
    assert!(fn_outcomes.iter().any(|o| {
        o.enclosing_item_path.as_deref() == Some("positive_only")
            && o.replacement == "1"
            && o.verdict == Verdict::Missed
    }));

    // Uncovered `never_called` records native `no_coverage` with zero test executions.
    let unreached: Vec<_> = fn_outcomes
        .iter()
        .filter(|o| o.enclosing_item_path.as_deref() == Some("never_called"))
        .collect();
    assert_eq!(unreached.len(), 3);
    for rec in &unreached {
        assert_eq!(rec.verdict, Verdict::NoCoverage);
        assert!(rec.reaching_tests.is_empty());
        assert_eq!(rec.duration_ms, 0);
        assert!(rec.killing_test.is_none());
    }

    // Excluded functions emit zero outcomes.
    for excluded in [
        "<Meter as Default>::default",
        "<Meter as fmt::Debug>::fmt",
        "<Meter as fmt::Display>::fmt",
        "opaque_ret",
        "mut_ref_ret",
        "stub_unimpl",
    ] {
        assert!(
            !fn_outcomes
                .iter()
                .any(|o| o.enclosing_item_path.as_deref() == Some(excluded)),
            "excluded function {excluded} must emit zero outcomes"
        );
    }

    // Vendored offline Stryker v2.0 schema validation passes with zero errors.
    let v2_raw = fs::read_to_string(ws.path().join(v2_path)).unwrap();
    let v2_json: JsonValue = serde_json::from_str(&v2_raw).unwrap();
    let validator = load_v2_validator();
    let errors: Vec<String> = validator
        .iter_errors(&v2_json)
        .map(|e| e.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "Stryker v2.0 schema validation failed on FnValue export: {errors:?}"
    );

    // 3. `cargo-turtles` with `--exclude-operators fn_value` emits zero `fn` mutants and zero `fn_value_excluded` skips.
    let no_fn = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--exclude-operators",
            "fn_value",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/no-fn",
        ])
        .output()
        .unwrap();
    assert!(matches!(no_fn.status.code(), Some(0 | 2)));
    let no_fn_report = read_report_json(
        fs::File::open(ws.path().join("target/turtles/no-fn/report.json")).unwrap(),
    )
    .unwrap();
    let no_fn_outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/no-fn/outcomes.jsonl")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        no_fn_report.scope.exclude_operators,
        vec![OperatorFamily::FnValue]
    );
    assert_eq!(no_fn_report.skips_by_category.fn_value_excluded, 0);
    assert!(no_fn_outcomes.iter().all(|o| o.operator != "fn"));
    assert!(no_fn_outcomes.iter().any(|o| o.operator == "+"));

    // Target workspace remains byte-for-byte untouched.
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);
}

#[test]
fn fn_value_unviable_prologue_prunes_in_isolation_without_collapsing_body_mutants() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        r#"[package]
name = "fn_value_prune_iso"
version = "0.1.0"
edition = "2024"
"#,
    );
    // Local `String` shadows `std::string::String`, so the `FnValue` prologue returning
    // `::std::string::String::{new, from}` fails typecheck and must be pruned cleanly
    // while the body `+` expression mutants remain viable and caught!
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"#[derive(Debug, PartialEq, Eq)]
pub struct String(pub i32);

pub fn shadowed_string(a: i32, b: i32) -> String {
    String(a + b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kills_body_add() {
        assert_eq!(shadowed_string(3, 4), String(7));
        assert_eq!(shadowed_string(10, 2), String(12));
    }
}
"#,
    );
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    let out = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/iso",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(ExitCode::Success.as_i32()),
        "isolated prune stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());

    let report =
        read_report_json(fs::File::open(ws.path().join("target/turtles/iso/report.json")).unwrap())
            .unwrap();
    let outcomes = read_outcomes_jsonl(
        fs::File::open(ws.path().join("target/turtles/iso/outcomes.jsonl")).unwrap(),
    )
    .unwrap();

    assert_eq!(report.verdicts.unviable, 2);
    assert_eq!(report.verdicts.caught, 2);
    assert_eq!(report.verdicts.missed, 0);
    assert_eq!(report.mutation_score, Some(100.0));

    let unviable_ops: Vec<_> = outcomes
        .iter()
        .filter(|o| o.verdict == Verdict::Unviable)
        .map(|o| o.operator.as_str())
        .collect();
    assert_eq!(unviable_ops, vec!["fn", "fn"]);

    let caught_ops: Vec<_> = outcomes
        .iter()
        .filter(|o| o.verdict == Verdict::Caught)
        .map(|o| o.operator.as_str())
        .collect();
    assert_eq!(caught_ops, vec!["+", "+"]);

    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);
}

#[test]
fn v4_02_recursive_fn_value_and_isolated_non_default_pruning_e2e() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        r#"[package]
name = "fn_value_v4_02_e2e"
version = "0.1.0"
edition = "2024"
"#,
    );

    let depth_129_ty = format!("{}bool{}", "Option<".repeat(129), ">".repeat(129));
    let lib_src = format!(
        r#"#![recursion_limit = "256"]

use std::borrow::Cow;
use std::collections::{{BTreeMap, BTreeSet, HashMap, HashSet}};
use std::ffi::{{OsStr, OsString}};
use std::path::{{Path, PathBuf}};

pub mod app {{
    pub type Result<T> = std::result::Result<T, &'static str>;
}}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct GoodDefault(pub i32);

#[derive(Debug, PartialEq, Eq)]
pub struct NoDefault(pub i32);

pub fn opt_i32(x: i32) -> Option<i32> {{
    Some(x + 5)
}}

pub fn opt_no_default(x: i32) -> Option<NoDefault> {{
    Some(NoDefault(x + 1))
}}

pub fn res_two(x: i32) -> Result<i32, &'static str> {{
    Ok(x + 4)
}}

pub fn res_alias(x: i32) -> app::Result<i32> {{
    Ok(x + 6)
}}

pub fn res_io_unit(slot: &mut i32) -> std::io::Result<()> {{
    *slot += 9;
    Ok(())
}}

pub fn vec_i32(x: i32) -> Vec<i32> {{
    vec![x + 2, x + 3]
}}

pub fn vec_no_default(x: i32) -> Vec<NoDefault> {{
    vec![NoDefault(x + 1)]
}}

pub fn make_hashmap() -> HashMap<String, i32> {{
    let mut m = HashMap::new();
    m.insert("k".to_owned(), 7);
    m
}}

pub fn make_btreemap() -> BTreeMap<i32, i32> {{
    let mut m = BTreeMap::new();
    m.insert(1, 2);
    m
}}

pub fn make_hashset() -> HashSet<i32> {{
    let mut s = HashSet::new();
    s.insert(5);
    s
}}

pub fn make_btreeset() -> BTreeSet<i32> {{
    let mut s = BTreeSet::new();
    s.insert(6);
    s
}}

pub fn make_pathbuf() -> PathBuf {{
    PathBuf::from("alpha/beta")
}}

pub fn make_osstring() -> OsString {{
    OsString::from("gamma")
}}

pub fn make_cow_str() -> Cow<'static, str> {{
    Cow::Borrowed("hello")
}}

pub fn make_cow_slice() -> Cow<'static, [i32]> {{
    Cow::Owned(vec![4, 5])
}}

pub fn make_cow_path() -> Cow<'static, Path> {{
    Cow::Borrowed(Path::new("p/q"))
}}

pub fn make_cow_osstr() -> Cow<'static, OsStr> {{
    Cow::Borrowed(OsStr::new("osv"))
}}

pub fn tuple_one(x: i32) -> (i32,) {{
    (x + 10,)
}}

pub fn tuple_triple(x: i32) -> (i32, i32, i32) {{
    (x + 10, x + 20, x + 30)
}}

pub fn make_good_default(a: i32, b: i32) -> GoodDefault {{
    GoodDefault(a + b)
}}

pub fn make_no_default(a: i32, b: i32) -> NoDefault {{
    NoDefault(a + b)
}}

pub fn over_nested_129(flag: bool) -> {depth_129_ty} {{
    if flag {{ None }} else {{ Some(None) }}
}}

#[cfg(test)]
mod tests {{
    use super::*;

    #[test]
    fn covers_all_v4_02_return_types() {{
        assert_eq!(opt_i32(4), Some(9));
        assert_eq!(opt_no_default(4), Some(NoDefault(5)));
        assert_eq!(opt_no_default(10), Some(NoDefault(11)));
        assert_eq!(res_two(4), Ok(8));
        assert_eq!(res_alias(4), Ok(10));
        let mut s = 0;
        res_io_unit(&mut s).unwrap();
        assert_eq!(s, 9);
        assert_eq!(vec_i32(4), vec![6, 7]);
        assert_eq!(vec_no_default(4), vec![NoDefault(5)]);
        assert_eq!(vec_no_default(10), vec![NoDefault(11)]);
        assert_eq!(make_hashmap().get("k"), Some(&7));
        assert_eq!(make_btreemap().get(&1), Some(&2));
        assert!(make_hashset().contains(&5));
        assert!(make_btreeset().contains(&6));
        assert_eq!(make_pathbuf(), PathBuf::from("alpha/beta"));
        assert_eq!(make_osstring(), OsString::from("gamma"));
        assert_eq!(make_cow_str(), "hello");
        assert_eq!(&*make_cow_slice(), &[4, 5]);
        assert_eq!(&*make_cow_path(), Path::new("p/q"));
        assert_eq!(&*make_cow_osstr(), OsStr::new("osv"));
        assert_eq!(tuple_one(5), (15,));
        assert_eq!(tuple_triple(5), (15, 25, 35));
        assert_eq!(make_good_default(3, 4), GoodDefault(7));
        assert_eq!(make_good_default(10, 2), GoodDefault(12));
        assert_eq!(make_no_default(3, 4), NoDefault(7));
        assert_eq!(make_no_default(10, 2), NoDefault(12));
        assert!(over_nested_129(true).is_none());
        assert!(over_nested_129(false).is_some());
    }}
}}
"#
    );
    write_file(&ws.path().join("src/lib.rs"), &lib_src);
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Run via `turtles` with full operator suite + Stryker v2.0 export.
    let v2_path = "target/turtles/v4-02-turtles/stryker-v2.json";
    let run_turtles = turtles_bin()
        .current_dir(ws.path())
        .args([
            "-q",
            "run",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/v4-02-turtles",
            "--export-v2",
            v2_path,
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_turtles.status.code(),
        Some(ExitCode::Success.as_i32()),
        "turtles v4-02 run stderr: {}",
        String::from_utf8_lossy(&run_turtles.stderr)
    );
    assert!(run_turtles.stdout.is_empty());

    let report = read_report_json(
        fs::File::open(ws.path().join("target/turtles/v4-02-turtles/report.json")).unwrap(),
    )
    .unwrap();
    let outcomes = read_outcomes_jsonl(
        fs::File::open(
            ws.path()
                .join("target/turtles/v4-02-turtles/outcomes.jsonl"),
        )
        .unwrap(),
    )
    .unwrap();

    // 129-level over-nested return type failed closed under fn_value_excluded with 0 outcomes.
    assert_eq!(report.skips_by_category.fn_value_excluded, 1);
    assert!(!outcomes.iter().any(
        |o| o.enclosing_item_path.as_deref() == Some("over_nested_129") && o.operator == "fn"
    ));

    // Isolated Tier-1 E0277 pruning:
    // - `opt_no_default`: `Option::Some(Default::default())` classified under `non_default_return == 1`
    //   (zero `Unviable` outcome), sibling `Option::None` + body `+` Caught!
    // - `vec_no_default`: `vec![Default::default()]` pruned as Unviable, sibling `Vec::new()` + body `+` Caught!
    // - `make_no_default`: `Default::default()` pruned as Unviable, body `+` mutants Caught!
    assert_eq!(report.skips_by_category.non_default_return, 1);
    assert_eq!(report.verdicts.unviable, 2);
    assert_eq!(report.verdicts.missed, 0);
    assert_eq!(report.mutation_score, Some(100.0));

    let opt_nd_fn: Vec<_> = outcomes
        .iter()
        .filter(|o| {
            o.enclosing_item_path.as_deref() == Some("opt_no_default") && o.operator == "fn"
        })
        .collect();
    assert_eq!(opt_nd_fn.len(), 1);
    assert!(opt_nd_fn.iter().any(|o| {
        o.replacement == "::core::option::Option::None" && o.verdict == Verdict::Caught
    }));
    assert!(!opt_nd_fn.iter().any(|o| o.verdict == Verdict::Unviable));

    let vec_nd_fn: Vec<_> = outcomes
        .iter()
        .filter(|o| {
            o.enclosing_item_path.as_deref() == Some("vec_no_default") && o.operator == "fn"
        })
        .collect();
    assert_eq!(vec_nd_fn.len(), 2);
    assert!(
        vec_nd_fn
            .iter()
            .any(|o| { o.replacement == "::std::vec::Vec::new()" && o.verdict == Verdict::Caught })
    );
    assert!(vec_nd_fn.iter().any(|o| {
        o.replacement == "::std::vec![::core::default::Default::default()]"
            && o.verdict == Verdict::Unviable
    }));

    let make_nd: Vec<_> = outcomes
        .iter()
        .filter(|o| o.enclosing_item_path.as_deref() == Some("make_no_default"))
        .collect();
    assert!(make_nd.iter().any(|o| {
        o.operator == "fn"
            && o.replacement == "::core::default::Default::default()"
            && o.verdict == Verdict::Unviable
    }));
    assert_eq!(
        make_nd
            .iter()
            .filter(|o| o.operator == "+" && o.verdict == Verdict::Caught)
            .count(),
        2
    );

    // Viable Default::default(), tuple cap (12), and all collections/wrappers are caught.
    assert!(outcomes.iter().any(|o| {
        o.enclosing_item_path.as_deref() == Some("make_good_default")
            && o.operator == "fn"
            && o.replacement == "::core::default::Default::default()"
            && o.verdict == Verdict::Caught
    }));
    let triple_fn_count = outcomes
        .iter()
        .filter(|o| o.enclosing_item_path.as_deref() == Some("tuple_triple") && o.operator == "fn")
        .count();
    assert_eq!(triple_fn_count, 12);

    // Offline Stryker v2.0 schema validation passes with zero errors.
    let v2_raw = fs::read_to_string(ws.path().join(v2_path)).unwrap();
    let v2_json: JsonValue = serde_json::from_str(&v2_raw).unwrap();
    let validator = load_v2_validator();
    let errors: Vec<String> = validator
        .iter_errors(&v2_json)
        .map(|e| e.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "Stryker v2.0 schema validation failed on v4-02 export: {errors:?}"
    );

    // 2. Dual-CLI parity via `cargo-turtles` with `--operators fn_value`.
    let run_cargo = cargo_turtles_bin()
        .current_dir(ws.path())
        .args([
            "turtles",
            "-q",
            "run",
            "--operators",
            "fn_value",
            "--jobs",
            "2",
            "--output-dir",
            "target/turtles/v4-02-cargo",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_cargo.status.code(),
        Some(ExitCode::Success.as_i32()),
        "cargo-turtles v4-02 run stderr: {}",
        String::from_utf8_lossy(&run_cargo.stderr)
    );
    let cargo_report = read_report_json(
        fs::File::open(ws.path().join("target/turtles/v4-02-cargo/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(cargo_report.skips_by_category.fn_value_excluded, 1);
    assert_eq!(cargo_report.skips_by_category.non_default_return, 1);
    assert_eq!(cargo_report.verdicts.unviable, 2);
    assert_eq!(cargo_report.verdicts.missed, 0);

    // Target workspace remains byte-for-byte untouched.
    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);
}

#[test]
fn unbounded_generic_fn_value_dual_cli_dry_run_and_full_run_e2e() {
    let ws = tempfile::tempdir().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        r#"[package]
name = "unbounded_generic_e2e"
version = "0.1.0"
edition = "2024"
"#,
    );
    let lib_src = r#"#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoDefault(pub i32);

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WithDefault(pub i32);

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Boxed<T>(pub T);

pub fn id_unbounded<T>(x: T) -> T {
    x
}

pub fn opt_unbounded<T>(x: T) -> Option<T> {
    Some(x)
}

pub fn vec_unbounded<T>(x: T) -> Vec<T> {
    vec![x]
}

pub fn res_unbounded<T, E>(x: T) -> Result<T, E> {
    Ok(x)
}

pub fn res_i32_ok<E>(x: i32) -> Result<i32, E> {
    Ok(x + 5)
}

pub fn id_bounded<T: Default>(x: T) -> T {
    x
}

impl<T: Clone> Boxed<T> {
    pub fn clone_self(&self) -> Self {
        Self(self.0.clone())
    }

    pub fn clone_self_bounded(&self) -> Self
    where
        T: Default,
    {
        Self(self.0.clone())
    }
}

pub trait Maker: Sized + Clone {
    fn make(&self) -> Self {
        self.clone()
    }
}

pub trait DefaultMaker: Default + Clone {
    fn make_def(&self) -> Self {
        self.clone()
    }
}

impl Maker for NoDefault {}
impl DefaultMaker for WithDefault {}

pub fn line_probe() -> u32 {
    line!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_unbounded_and_bounded_generics() {
        let nd = NoDefault(7);
        let wd = WithDefault(9);
        assert_eq!(id_unbounded(nd.clone()), NoDefault(7));
        assert_eq!(opt_unbounded(nd.clone()), Some(NoDefault(7)));
        assert_eq!(vec_unbounded(nd.clone()), vec![NoDefault(7)]);
        assert_eq!(res_unbounded::<NoDefault, ()>(nd.clone()), Ok(NoDefault(7)));
        assert_eq!(res_i32_ok::<NoDefault>(4), Ok(9));
        assert_eq!(id_bounded(wd.clone()), WithDefault(9));
        assert_eq!(Boxed(nd.clone()).clone_self(), Boxed(NoDefault(7)));
        assert_eq!(Boxed(wd.clone()).clone_self_bounded(), Boxed(WithDefault(9)));
        assert_eq!(nd.make(), NoDefault(7));
        assert_eq!(wd.make_def(), WithDefault(9));
        assert_eq!(line_probe(), 63);
    }
}
"#;
    write_file(&ws.path().join("src/lib.rs"), lib_src);
    let before = hash_tree_blake3_excluding_outputs(ws.path());

    // 1. Dual-CLI `--dry-run` preview (zero disk writes).
    let dry_json = turtles_bin()
        .current_dir(ws.path())
        .args([
            "run",
            "--dry-run",
            "--format",
            "json",
            "--operators",
            "fn_value",
        ])
        .output()
        .unwrap();
    assert_eq!(
        dry_json.status.code(),
        Some(0),
        "dry-run json stderr: {}",
        String::from_utf8_lossy(&dry_json.stderr)
    );
    let preview = DryRunPreview::from_json_reader(dry_json.stdout.as_slice()).unwrap();
    // Unbounded skips: id_unbounded, opt_unbounded (Some suppressed), vec_unbounded (vec![default] suppressed),
    // res_unbounded, Boxed::clone_self, Maker::make = 6.
    assert_eq!(preview.skips_by_category.fn_value_excluded, 6);

    let preview_reps = |path: &str| -> Vec<&str> {
        preview
            .candidate_mutants
            .iter()
            .filter(|m| m.enclosing_item_path == path && m.operator == "fn")
            .map(|m| m.replacement.as_str())
            .collect()
    };
    assert!(preview_reps("id_unbounded").is_empty());
    assert!(preview_reps("res_unbounded").is_empty());
    assert!(preview_reps("Boxed<T>::clone_self").is_empty());
    assert!(preview_reps("Maker::make").is_empty());
    assert_eq!(
        preview_reps("opt_unbounded"),
        vec!["::core::option::Option::None"]
    );
    assert_eq!(
        preview_reps("vec_unbounded"),
        vec!["::std::vec::Vec::new()"]
    );
    assert_eq!(
        preview_reps("res_i32_ok"),
        vec![
            "::core::result::Result::Ok(0)",
            "::core::result::Result::Ok(1)",
            "::core::result::Result::Ok(-1)",
        ]
    );
    assert_eq!(
        preview_reps("id_bounded"),
        vec!["::core::default::Default::default()"]
    );
    assert_eq!(
        preview_reps("Boxed<T>::clone_self_bounded"),
        vec!["::core::default::Default::default()"]
    );
    assert_eq!(
        preview_reps("DefaultMaker::make_def"),
        vec!["::core::default::Default::default()"]
    );

    let dry_cargo = cargo_turtles_bin()
        .current_dir(ws.path())
        .args(["turtles", "run", "--dry-run", "--operators", "fn_value"])
        .output()
        .unwrap();
    assert_eq!(dry_cargo.status.code(), Some(0));
    assert!(
        std::str::from_utf8(&dry_cargo.stdout)
            .unwrap()
            .contains("fn_value_excluded=6")
    );
    assert!(!ws.path().join("target").exists());
    assert!(!ws.path().join(".turtles").exists());

    // 2. Full dual-CLI runs via `turtles` and `cargo-turtles`: zero unviable mutants, 100% caught, exact lines.
    for (label, mut cmd) in [
        ("turtles", turtles_bin()),
        ("cargo-turtles", cargo_turtles_bin()),
    ] {
        let out_dir = format!("target/turtles/unb-{label}");
        if label == "cargo-turtles" {
            cmd.arg("turtles");
        }
        let out = cmd
            .current_dir(ws.path())
            .args([
                "-q",
                "run",
                "--operators",
                "fn_value",
                "--jobs",
                "2",
                "--output-dir",
                &out_dir,
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(ExitCode::Success.as_i32()),
            "{label} run stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());

        let report =
            read_report_json(fs::File::open(ws.path().join(&out_dir).join("report.json")).unwrap())
                .unwrap();
        let outcomes = read_outcomes_jsonl(
            fs::File::open(ws.path().join(&out_dir).join("outcomes.jsonl")).unwrap(),
        )
        .unwrap();
        assert_eq!(report.skips_by_category.fn_value_excluded, 6);
        assert_eq!(report.verdicts.unviable, 0);
        assert_eq!(report.verdicts.missed, 0);
        assert_eq!(report.verdicts.no_coverage, 0);
        assert_eq!(report.mutation_score, Some(100.0));
        assert!(outcomes.iter().all(|o| o.verdict == Verdict::Caught));
        assert!(outcomes.iter().any(|o| {
            o.enclosing_item_path.as_deref() == Some("opt_unbounded")
                && o.replacement == "::core::option::Option::None"
        }));
        assert!(outcomes.iter().any(|o| {
            o.enclosing_item_path.as_deref() == Some("res_i32_ok")
                && o.replacement == "::core::result::Result::Ok(0)"
        }));
        assert!(
            !outcomes
                .iter()
                .any(|o| o.enclosing_item_path.as_deref() == Some("res_unbounded"))
        );
    }

    assert_eq!(hash_tree_blake3_excluding_outputs(ws.path()), before);
}
