use std::fs;

use rstest::rstest;
#[cfg(unix)]
use turtles_model::PathContainmentError;
use turtles_model::{
    DeclinedError, MAX_CONSECUTIVE_UNARY_OPS, MAX_DELIMITER_NESTING_DEPTH, MAX_SOURCE_FILE_BYTES,
    RespliceHook, TurtlesError, WorkspaceRelPath,
};
use turtles_rewrite::{
    LineIndex, RewriteError, SourceFile, SourceSpan, TextEdit, pad_replacement_newlines,
    splice_line_preserving,
};

fn rel(raw: &str) -> WorkspaceRelPath {
    WorkspaceRelPath::try_from(raw).expect("valid relative path")
}

struct RecordingHook {
    events: Vec<(String, &'static str, Option<u32>)>,
    fail_before: bool,
}

impl RecordingHook {
    fn new(fail_before: bool) -> Self {
        Self {
            events: Vec::new(),
            fail_before,
        }
    }
}

impl RespliceHook for RecordingHook {
    fn before_resplice(&mut self, file: &WorkspaceRelPath) -> Result<(), TurtlesError> {
        self.events.push((file.as_str().to_owned(), "before", None));
        if self.fail_before {
            return Err(TurtlesError::Declined(DeclinedError {
                detail: "hook declined resplice".to_owned(),
            }));
        }
        Ok(())
    }

    fn after_resplice(
        &mut self,
        file: &WorkspaceRelPath,
        sites_spliced: u32,
    ) -> Result<(), TurtlesError> {
        self.events
            .push((file.as_str().to_owned(), "after", Some(sites_spliced)));
        Ok(())
    }
}

#[rstest]
#[case::lf("\n")]
#[case::crlf("\r\n")]
fn confined_load_proc_macro2_spans_and_multiline_splice_preserve_line_numbers(#[case] eol: &str) {
    let target_repo = tempfile::tempdir().unwrap();
    let scratch_repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(target_repo.path().join("src")).unwrap();
    fs::create_dir_all(scratch_repo.path().join("src")).unwrap();

    let source_text = [
        "// résumé 🦀 header",
        "pub fn alpha(x: i32) -> i32 {",
        "    let v = x",
        "        + 1;",
        "    v",
        "}",
        "pub fn untouched_anchor() -> u32 { line!() }",
        "pub fn beta(flag: bool) -> bool {",
        "    flag",
        "}",
        "pub fn trailing_anchor() -> u32 { line!() }",
        "",
    ]
    .join(eol);

    let rel_path = rel("src/lib.rs");
    let target_file = target_repo.path().join("src/lib.rs");
    let scratch_file = scratch_repo.path().join("src/lib.rs");
    fs::write(&target_file, &source_text).unwrap();
    fs::write(&scratch_file, &source_text).unwrap();

    let loaded = SourceFile::load_confined(target_repo.path(), rel_path.clone()).unwrap();
    assert_eq!(loaded.text(), source_text);
    assert_eq!(loaded.rel_path(), &rel_path);

    // Map real proc_macro2 token spans across LF/CRLF/UTF-8 and verify exact slices.
    let stream: proc_macro2::TokenStream = loaded.text().parse().expect("parse TokenStream");
    let mut beta_ident_span: Option<SourceSpan> = None;
    for tree in stream {
        if let proc_macro2::TokenTree::Ident(ident) = tree {
            let span = loaded
                .line_index()
                .span_from_proc_macro2(ident.span())
                .unwrap();
            assert_eq!(&loaded.text()[span.start..span.end], ident.to_string());
            if ident == "beta" {
                beta_ident_span = Some(span);
            }
        }
    }
    let beta_span = beta_ident_span.expect("found beta ident span");

    // Multi-line edit shrinking 2 lines (`let v = x\n        + 1;`) to 1 line:
    // pad_replacement_newlines must preserve the exact newline count so line 7 & 11 stay fixed.
    let multiline_start = loaded.text().find("let v = x").unwrap();
    let multiline_end = loaded.text().find("+ 1;").unwrap() + "+ 1;".len();
    let original_multiline = &loaded.text()[multiline_start..multiline_end];
    assert_eq!(
        pad_replacement_newlines(original_multiline, "let v = 0;").unwrap(),
        "let v = 0;\n"
    );

    // Supply edits in reverse byte order to verify deterministic sorting.
    let edits = vec![
        TextEdit {
            span: beta_span,
            replacement: "beta_mut".to_owned(),
        },
        TextEdit {
            span: SourceSpan {
                start: multiline_start,
                end: multiline_end,
            },
            replacement: "let v = 0;".to_owned(),
        },
    ];

    let mut hook = RecordingHook::new(false);
    let spliced = loaded
        .write_spliced_confined(scratch_repo.path(), &edits, Some(&mut hook))
        .unwrap();

    assert_eq!(
        hook.events,
        vec![
            ("src/lib.rs".to_owned(), "before", None),
            ("src/lib.rs".to_owned(), "after", Some(2)),
        ]
    );

    let orig_idx = loaded.line_index();
    let spliced_idx = LineIndex::new(&spliced);
    assert_eq!(spliced_idx.newline_count(), orig_idx.newline_count());
    assert_eq!(spliced_idx.line_count(), orig_idx.line_count());

    for anchor in ["pub fn untouched_anchor()", "pub fn trailing_anchor()"] {
        let orig_offset = loaded.text().find(anchor).unwrap();
        let new_offset = spliced.find(anchor).unwrap();
        assert_eq!(
            spliced_idx.location_of_byte(new_offset),
            orig_idx.location_of_byte(orig_offset),
            "anchor {anchor:?} must remain on exact same 1-based line and column"
        );
    }

    // Scratch file carries the spliced contents while target repo remains untouched.
    assert_eq!(fs::read_to_string(&scratch_file).unwrap(), spliced);
    assert_eq!(fs::read_to_string(&target_file).unwrap(), source_text);
}

#[test]
fn resplice_hook_failure_aborts_before_modifying_scratch_file() {
    let target_repo = tempfile::tempdir().unwrap();
    let scratch_repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(target_repo.path().join("src")).unwrap();
    fs::create_dir_all(scratch_repo.path().join("src")).unwrap();

    let original = "pub fn keep() -> i32 { 1 }\n";
    let rel_path = rel("src/lib.rs");
    fs::write(target_repo.path().join("src/lib.rs"), original).unwrap();
    fs::write(scratch_repo.path().join("src/lib.rs"), original).unwrap();

    let loaded = SourceFile::load_confined(target_repo.path(), rel_path).unwrap();
    let edit = TextEdit {
        span: SourceSpan { start: 23, end: 24 },
        replacement: "2".to_owned(),
    };

    let mut declining_hook = RecordingHook::new(true);
    let err = loaded
        .write_spliced_confined(scratch_repo.path(), &[edit], Some(&mut declining_hook))
        .unwrap_err();
    assert!(matches!(
        err,
        RewriteError::Model(TurtlesError::Declined(_))
    ));
    assert_eq!(
        declining_hook.events,
        vec![("src/lib.rs".to_owned(), "before", None)]
    );
    assert_eq!(
        fs::read_to_string(scratch_repo.path().join("src/lib.rs")).unwrap(),
        original,
        "declined before_resplice must leave scratch file unchanged"
    );
}

#[test]
fn invalid_edits_and_oversized_or_deeply_nested_sources_fail_closed() {
    let workspace = tempfile::tempdir().unwrap();
    fs::create_dir_all(workspace.path().join("src")).unwrap();

    // > 4 MiB source file rejected
    fs::write(
        workspace.path().join("src/huge.rs"),
        vec![b' '; MAX_SOURCE_FILE_BYTES + 1],
    )
    .unwrap();
    assert!(matches!(
        SourceFile::load_confined(workspace.path(), rel("src/huge.rs")),
        Err(RewriteError::SourceTooLarge { limit_bytes }) if limit_bytes == MAX_SOURCE_FILE_BYTES
    ));

    // > 128 delimiter nesting depth rejected
    let deep = format!(
        "fn f() {{ let _ = {}1{}; }}\n",
        "(".repeat(MAX_DELIMITER_NESTING_DEPTH),
        ")".repeat(MAX_DELIMITER_NESTING_DEPTH),
    );
    fs::write(workspace.path().join("src/deep.rs"), deep).unwrap();
    assert!(matches!(
        SourceFile::load_confined(workspace.path(), rel("src/deep.rs")),
        Err(RewriteError::DelimiterNestingExceeded { max_depth }) if max_depth == MAX_DELIMITER_NESTING_DEPTH
    ));

    // > 128 consecutive unary ops rejected
    let unary = format!(
        "fn f(x: bool) -> bool {{ {}x }}\n",
        "!".repeat(MAX_CONSECUTIVE_UNARY_OPS + 1)
    );
    fs::write(workspace.path().join("src/unary.rs"), unary).unwrap();
    assert!(matches!(
        SourceFile::load_confined(workspace.path(), rel("src/unary.rs")),
        Err(RewriteError::ConsecutiveUnaryOpsExceeded { max_ops }) if max_ops == MAX_CONSECUTIVE_UNARY_OPS
    ));

    // Spliced output exceeding MAX_SOURCE_FILE_BYTES rejected
    let tiny = "a";
    let giant = "x".repeat(MAX_SOURCE_FILE_BYTES + 1);
    assert!(matches!(
        splice_line_preserving(
            tiny,
            &[TextEdit {
                span: SourceSpan { start: 0, end: 1 },
                replacement: giant,
            }]
        ),
        Err(RewriteError::SourceTooLarge { limit_bytes }) if limit_bytes == MAX_SOURCE_FILE_BYTES
    ));

    // Overlapping and newline-growing edits rejected without calling hook
    let loaded = SourceFile::from_text(rel("src/lib.rs"), "pub fn f() {}\n".to_owned()).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let mut hook = RecordingHook::new(false);
    let err = loaded
        .write_spliced_confined(
            scratch.path(),
            &[TextEdit {
                span: SourceSpan { start: 0, end: 3 },
                replacement: "pub\n".to_owned(),
            }],
            Some(&mut hook),
        )
        .unwrap_err();
    assert!(matches!(err, RewriteError::LineCountMismatch { .. }));
    assert!(hook.events.is_empty());
}

#[cfg(unix)]
#[test]
fn confined_load_and_write_reject_symlinks_without_touching_targets() {
    use std::os::unix::fs::symlink;

    let base = tempfile::tempdir().unwrap();
    let target_repo = base.path().join("target_repo");
    let scratch_repo = base.path().join("scratch_repo");
    let outside = base.path().join("outside");
    fs::create_dir_all(target_repo.join("src")).unwrap();
    fs::create_dir_all(scratch_repo.join("src")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let secret = outside.join("secret.rs");
    let secret_content = "pub fn secret() {}\n";
    fs::write(&secret, secret_content).unwrap();

    // 1. Symlinked file on confined read is rejected.
    symlink(&secret, target_repo.join("src/linked.rs")).unwrap();
    let read_err = SourceFile::load_confined(&target_repo, rel("src/linked.rs")).unwrap_err();
    assert!(
        matches!(
            read_err,
            RewriteError::Model(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ),
        "expected SymlinkDetected on read, got: {read_err:?}"
    );

    // 2. Symlinked parent directory on confined read is rejected.
    symlink(&outside, target_repo.join("linked_dir")).unwrap();
    let dir_err = SourceFile::load_confined(&target_repo, rel("linked_dir/secret.rs")).unwrap_err();
    assert!(matches!(
        dir_err,
        RewriteError::Model(TurtlesError::PathContainment(
            PathContainmentError::SymlinkDetected { .. }
        ))
    ));

    // 3. Symlinked destination file on confined write is rejected and leaves target untouched.
    let valid_src = "pub fn ok() -> i32 { 1 }\n";
    fs::write(target_repo.join("src/real.rs"), valid_src).unwrap();
    let loaded = SourceFile::load_confined(&target_repo, rel("src/real.rs")).unwrap();

    symlink(&secret, scratch_repo.join("src/real.rs")).unwrap();
    let mut hook = RecordingHook::new(false);
    let write_err = loaded
        .write_spliced_confined(
            &scratch_repo,
            &[TextEdit {
                span: SourceSpan { start: 21, end: 22 },
                replacement: "2".to_owned(),
            }],
            Some(&mut hook),
        )
        .unwrap_err();
    assert!(
        matches!(
            write_err,
            RewriteError::Model(TurtlesError::PathContainment(
                PathContainmentError::SymlinkDetected { .. }
            ))
        ),
        "expected SymlinkDetected on write, got: {write_err:?}"
    );
    assert_eq!(
        fs::read_to_string(&secret).unwrap(),
        secret_content,
        "symlink target outside scratch must never be overwritten"
    );
}
