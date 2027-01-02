#[cfg_attr(coverage_nightly, coverage(off))]
mod cargo_and_loop;
#[cfg_attr(coverage_nightly, coverage(off))]
mod e0015_and_e0369_guards;
#[cfg_attr(coverage_nightly, coverage(off))]
mod e0277_fn_context;
#[cfg_attr(coverage_nightly, coverage(off))]
mod e0369_nested;
#[cfg_attr(coverage_nightly, coverage(off))]
mod resilient_attribution;

use std::collections::BTreeSet;
use std::fs;

use serde_json::json;
use turtles_model::{
    AttributionSpan, FnValuePrologueContext, MutantId, MutantSpanKind, PruneResplicer,
    RespliceResult, TurtlesError, WorkspaceAttributionMap, WorkspaceRelPath,
};

use super::{CargoBuildOutput, CargoBuildRequest, CargoBuildRunner};
use crate::{
    CancellationToken, DiscoverOptions, ExecError, ScratchOptions, ScratchWorkspace,
    discover_workspace, prepare_scratch,
};

mockall::mock! {
    pub CargoBuildRunner {}
    impl CargoBuildRunner for CargoBuildRunner {
        fn run_build_no_run(
            &self,
            request: &CargoBuildRequest,
            cancel: &CancellationToken,
        ) -> Result<CargoBuildOutput, ExecError>;
        fn run_check_tests(
            &self,
            request: &CargoBuildRequest,
            cancel: &CancellationToken,
        ) -> Result<CargoBuildOutput, ExecError>;
    }
}

mockall::mock! {
    pub TestResplicer {}
    impl PruneResplicer for TestResplicer {
        fn resplice_disabled(
            &mut self,
            disabled_ids: &BTreeSet<MutantId>,
        ) -> Result<RespliceResult, TurtlesError>;
    }
}

fn mid(raw: u32) -> MutantId {
    MutantId::try_from(raw).unwrap()
}

fn rel(raw: &str) -> WorkspaceRelPath {
    WorkspaceRelPath::try_from(raw).unwrap()
}

fn make_scratch() -> ScratchWorkspace {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"mini\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(dir.path().join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();
    let ws = discover_workspace(dir.path(), &DiscoverOptions::default()).unwrap();
    prepare_scratch(&ws, &ScratchOptions::default(), None).unwrap()
}

fn compiler_error_line(message: &str, code: Option<&str>, spans: Vec<serde_json::Value>) -> String {
    json!({
        "reason": "compiler-message",
        "package_id": "path+file:///ws#mini@0.1.0",
        "manifest_path": "/ws/Cargo.toml",
        "target": {
            "kind": ["lib"],
            "crate_types": ["lib"],
            "name": "mini",
            "src_path": "/ws/src/lib.rs",
            "edition": "2024",
            "doc": true,
            "doctest": true,
            "test": true
        },
        "message": {
            "rendered": message,
            "children": [],
            "code": code.map(|c| json!({ "code": c, "explanation": null })),
            "level": "error",
            "message": message,
            "spans": spans
        }
    })
    .to_string()
}

fn span_json(
    file_name: &str,
    byte_start: u32,
    byte_end: u32,
    is_primary: bool,
    expansion: Option<serde_json::Value>,
) -> serde_json::Value {
    json!({
        "file_name": file_name,
        "byte_start": byte_start,
        "byte_end": byte_end,
        "line_start": 1,
        "line_end": 1,
        "column_start": 1,
        "column_end": 2,
        "is_primary": is_primary,
        "text": [],
        "label": null,
        "suggested_replacement": null,
        "suggestion_applicability": null,
        "expansion": expansion
    })
}

fn span_json_with_label(
    file_name: &str,
    byte_start: u32,
    byte_end: u32,
    is_primary: bool,
    label: Option<&str>,
    expansion: Option<serde_json::Value>,
) -> serde_json::Value {
    json!({
        "file_name": file_name,
        "byte_start": byte_start,
        "byte_end": byte_end,
        "line_start": 1,
        "line_end": 1,
        "column_start": 1,
        "column_end": 2,
        "is_primary": is_primary,
        "text": [],
        "label": label,
        "suggested_replacement": null,
        "suggestion_applicability": null,
        "expansion": expansion
    })
}

fn span_json_at_line(
    file_name: &str,
    byte_start: u32,
    byte_end: u32,
    line_start: usize,
    line_end: usize,
    is_primary: bool,
    expansion: Option<serde_json::Value>,
) -> serde_json::Value {
    json!({
        "file_name": file_name,
        "byte_start": byte_start,
        "byte_end": byte_end,
        "line_start": line_start,
        "line_end": line_end,
        "column_start": 1,
        "column_end": 2,
        "is_primary": is_primary,
        "text": [],
        "label": null,
        "suggested_replacement": null,
        "suggestion_applicability": null,
        "expansion": expansion
    })
}

fn test_artifact_line(exe: &str) -> String {
    json!({
        "reason": "compiler-artifact",
        "package_id": "path+file:///ws#mini@0.1.0",
        "manifest_path": "/ws/Cargo.toml",
        "target": {
            "kind": ["lib"],
            "crate_types": ["lib"],
            "name": "mini",
            "src_path": "/ws/src/lib.rs",
            "edition": "2024",
            "doc": true,
            "doctest": true,
            "test": true
        },
        "profile": {
            "opt_level": "0",
            "debuginfo": 2,
            "debug_assertions": true,
            "overflow_checks": true,
            "test": true
        },
        "features": [],
        "filenames": [exe],
        "executable": exe,
        "fresh": false
    })
    .to_string()
}

fn compiler_error_line_with_children(
    message: &str,
    code: Option<&str>,
    spans: Vec<serde_json::Value>,
    children: Vec<serde_json::Value>,
) -> String {
    json!({
        "reason": "compiler-message",
        "package_id": "path+file:///ws#mini@0.1.0",
        "manifest_path": "/ws/Cargo.toml",
        "target": {
            "kind": ["lib"],
            "crate_types": ["lib"],
            "name": "mini",
            "src_path": "/ws/src/lib.rs",
            "edition": "2024",
            "doc": true,
            "doctest": true,
            "test": true
        },
        "message": {
            "rendered": message,
            "children": children,
            "code": code.map(|c| json!({ "code": c, "explanation": null })),
            "level": "error",
            "message": message,
            "spans": spans
        }
    })
    .to_string()
}

fn child_diag_json(
    level: &str,
    message: &str,
    spans: Vec<serde_json::Value>,
    children: Vec<serde_json::Value>,
) -> serde_json::Value {
    json!({
        "rendered": null,
        "children": children,
        "code": null,
        "level": level,
        "message": message,
        "spans": spans
    })
}

fn sample_map() -> WorkspaceAttributionMap {
    let mut map = WorkspaceAttributionMap::new();
    map.insert(
        rel("src/lib.rs"),
        vec![
            AttributionSpan {
                start_byte: 10,
                end_byte: 100,
                kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
            },
            AttributionSpan {
                start_byte: 40,
                end_byte: 60,
                kind: MutantSpanKind::Arm(mid(1)),
            },
            AttributionSpan {
                start_byte: 62,
                end_byte: 82,
                kind: MutantSpanKind::Arm(mid(2)),
            },
        ],
    );
    map
}

fn nested_and_prologue_map() -> WorkspaceAttributionMap {
    let mut map = WorkspaceAttributionMap::new();
    map.insert(
        rel("src/lib.rs"),
        vec![
            AttributionSpan {
                start_byte: 10,
                end_byte: 55,
                kind: MutantSpanKind::NodeWrapper(vec![mid(10), mid(11)]),
            },
            AttributionSpan {
                start_byte: 18,
                end_byte: 34,
                kind: MutantSpanKind::Arm(mid(10)),
            },
            AttributionSpan {
                start_byte: 36,
                end_byte: 52,
                kind: MutantSpanKind::Arm(mid(11)),
            },
            AttributionSpan {
                start_byte: 60,
                end_byte: 80,
                kind: MutantSpanKind::Arm(mid(12)),
            },
            AttributionSpan {
                start_byte: 100,
                end_byte: 320,
                kind: MutantSpanKind::NodeWrapper(vec![mid(1), mid(2)]),
            },
            AttributionSpan {
                start_byte: 130,
                end_byte: 230,
                kind: MutantSpanKind::NodeWrapper(vec![mid(3), mid(4)]),
            },
            AttributionSpan {
                start_byte: 150,
                end_byte: 175,
                kind: MutantSpanKind::Arm(mid(3)),
            },
            AttributionSpan {
                start_byte: 180,
                end_byte: 210,
                kind: MutantSpanKind::Arm(mid(4)),
            },
            AttributionSpan {
                start_byte: 250,
                end_byte: 275,
                kind: MutantSpanKind::Arm(mid(1)),
            },
            AttributionSpan {
                start_byte: 280,
                end_byte: 305,
                kind: MutantSpanKind::Arm(mid(2)),
            },
            AttributionSpan {
                start_byte: 400,
                end_byte: 480,
                kind: MutantSpanKind::NodeWrapper(vec![mid(5), mid(6)]),
            },
            AttributionSpan {
                start_byte: 420,
                end_byte: 445,
                kind: MutantSpanKind::Arm(mid(5)),
            },
            AttributionSpan {
                start_byte: 450,
                end_byte: 470,
                kind: MutantSpanKind::Arm(mid(6)),
            },
        ],
    );
    map
}

fn fn_context_sample_map() -> WorkspaceAttributionMap {
    let mut map = WorkspaceAttributionMap::new();
    map.insert_with_fn_contexts(
        rel("src/lib.rs"),
        vec![
            AttributionSpan {
                start_byte: 62,
                end_byte: 130,
                kind: MutantSpanKind::NodeWrapper(vec![mid(10), mid(11)]),
            },
            AttributionSpan {
                start_byte: 75,
                end_byte: 95,
                kind: MutantSpanKind::Arm(mid(10)),
            },
            AttributionSpan {
                start_byte: 98,
                end_byte: 122,
                kind: MutantSpanKind::Arm(mid(11)),
            },
        ],
        vec![FnValuePrologueContext {
            sig_start_byte: 25,
            sig_end_byte: 60,
            body_start_byte: 61,
            body_end_byte: 240,
            prologue_start_byte: 62,
            prologue_end_byte: 130,
            default_fallback_ids: vec![mid(11)],
            result_or_option_default_fallback_ids: Vec::new(),
            all_prologue_ids: vec![mid(10), mid(11)],
        }],
    );
    map
}
