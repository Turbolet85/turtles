//! Confined bounded Rust source loading and line-preserving span splicing.

use std::io::Write;
use std::path::Path;

use proc_macro2::{LineColumn, Span};
use tracing::debug_span;
use turtles_model::{
    MAX_SOURCE_FILE_BYTES, PathContainmentError, ReadBoundedError, RespliceHook, TurtlesError,
    WorkspaceRelPath, open_confined_readonly, open_confined_truncate_writable, read_bounded_utf8,
};

use crate::{RewriteError, prescan_rust_source};

/// A 1-based line and 1-based Unicode scalar column inside a Rust source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceLocation {
    pub line: u32,
    pub column: u32,
}

/// A half-open byte range `[start, end)` inside a Rust source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceSpan {
    pub start: usize,
    pub end: usize,
}

/// A single splicing instruction replacing the covered source bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextEdit {
    pub span: SourceSpan,
    pub replacement: String,
}

/// Byte offsets of every `\n` in a Rust source file plus the source text itself.
#[derive(Debug, Clone)]
pub struct LineIndex {
    text: String,
    newlines: Vec<usize>,
}

impl LineIndex {
    pub fn new(text: &str) -> Self {
        let newlines = text
            .bytes()
            .enumerate()
            .filter(|(_, byte)| *byte == b'\n')
            .map(|(offset, _)| offset)
            .collect();
        Self {
            text: text.to_owned(),
            newlines,
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn byte_len(&self) -> usize {
        self.text.len()
    }

    pub fn newline_count(&self) -> usize {
        self.newlines.len()
    }

    pub fn line_count(&self) -> usize {
        self.newlines.len() + 1
    }

    pub fn line_start_byte(&self, line: u32) -> Option<usize> {
        if line == 0 {
            return None;
        }
        let idx = line as usize - 1;
        if idx > self.newlines.len() {
            return None;
        }
        Some(if idx == 0 {
            0
        } else {
            self.newlines[idx - 1] + 1
        })
    }

    /// Exclusive end byte of the line's content (the `\n` byte itself is excluded).
    fn line_content_end_byte(&self, line: u32) -> Option<usize> {
        if line == 0 {
            return None;
        }
        let idx = line as usize - 1;
        if idx > self.newlines.len() {
            return None;
        }
        if idx == self.newlines.len() {
            return Some(self.text.len());
        }
        Some(self.newlines[idx])
    }

    pub fn location_of_byte(&self, offset: usize) -> Option<SourceLocation> {
        if offset > self.text.len() || !self.text.is_char_boundary(offset) {
            return None;
        }
        let line_idx = self.newlines.partition_point(|newline| *newline < offset);
        let line_start = if line_idx == 0 {
            0
        } else {
            self.newlines[line_idx - 1] + 1
        };
        let column = self.text[line_start..offset].chars().count() + 1;
        Some(SourceLocation {
            line: u32::try_from(line_idx + 1).ok()?,
            column: u32::try_from(column).ok()?,
        })
    }

    pub fn byte_offset_of_line_column(&self, line: u32, column: u32) -> Option<usize> {
        if column == 0 {
            return None;
        }
        let line_start = self.line_start_byte(line)?;
        let line_end = self.line_content_end_byte(line)?;
        let mut offset = line_start;
        for _ in 1..column {
            if offset >= line_end {
                return None;
            }
            let next_char = self.text[offset..].chars().next()?;
            offset += next_char.len_utf8();
        }
        Some(offset)
    }

    /// Maps a `proc_macro2::LineColumn` (1-based line, 0-based scalar column)
    /// onto a byte offset in the indexed source.
    pub fn byte_offset_of(&self, location: LineColumn) -> Option<usize> {
        let line = u32::try_from(location.line).ok()?;
        let column = u32::try_from(location.column).ok()?.checked_add(1)?;
        self.byte_offset_of_line_column(line, column)
    }

    pub fn span_from_proc_macro2(&self, span: Span) -> Result<SourceSpan, RewriteError> {
        let Some(start) = self.byte_offset_of(span.start()) else {
            return Err(RewriteError::InvalidSpan {
                detail: "span start does not map into the source file".to_owned(),
            });
        };
        let Some(end) = self.byte_offset_of(span.end()) else {
            return Err(RewriteError::InvalidSpan {
                detail: "span end does not map into the source file".to_owned(),
            });
        };
        if end < start {
            return Err(RewriteError::InvalidSpan {
                detail: "span end precedes span start".to_owned(),
            });
        }
        Ok(SourceSpan { start, end })
    }
}

/// A loaded Rust source file: confined, size-capped, prescanned, and line-indexed.
#[derive(Debug, Clone)]
pub struct SourceFile {
    rel_path: WorkspaceRelPath,
    line_index: LineIndex,
}

impl SourceFile {
    pub fn from_text(rel_path: WorkspaceRelPath, text: String) -> Result<Self, RewriteError> {
        prescan_rust_source(text.as_bytes())?;
        Ok(Self {
            rel_path,
            line_index: LineIndex::new(&text),
        })
    }

    pub fn load_confined(root: &Path, rel_path: WorkspaceRelPath) -> Result<Self, RewriteError> {
        let mut file = open_confined_readonly(root, &rel_path).map_err(containment_err)?;
        let text = match read_bounded_utf8(&mut file, MAX_SOURCE_FILE_BYTES) {
            Ok(text) => text,
            Err(err) => return Err(bounded_err(&rel_path, err)),
        };
        prescan_rust_source(text.as_bytes())?;
        Ok(Self {
            rel_path,
            line_index: LineIndex::new(&text),
        })
    }

    pub fn text(&self) -> &str {
        self.line_index.text()
    }

    pub fn rel_path(&self) -> &WorkspaceRelPath {
        &self.rel_path
    }

    pub fn line_index(&self) -> &LineIndex {
        &self.line_index
    }

    pub fn byte_len(&self) -> usize {
        self.line_index.byte_len()
    }

    /// Validates and splices in memory, invokes `before_resplice`, writes the
    /// spliced text via a confined truncate-writable handle, then invokes
    /// `after_resplice` with the number of spliced sites.
    pub fn write_spliced_confined(
        &self,
        scratch_root: &Path,
        edits: &[TextEdit],
        hook: Option<&mut dyn RespliceHook>,
    ) -> Result<String, RewriteError> {
        let spliced = splice_line_preserving(self.text(), edits)?;
        let mut hook = hook;
        if let Some(hook) = hook.as_mut() {
            hook.before_resplice(&self.rel_path)?;
        }
        let mut file = open_confined_truncate_writable(scratch_root, &self.rel_path)
            .map_err(containment_err)?;
        if let Err(err) = file.write_all(spliced.as_bytes()) {
            return Err(RewriteError::SourceIo {
                path: self.rel_path.as_str().to_owned(),
                kind: err.kind(),
            });
        }
        if let Some(hook) = hook {
            let sites = u32::try_from(edits.len()).unwrap_or(u32::MAX);
            hook.after_resplice(&self.rel_path, sites)?;
        }
        Ok(spliced)
    }
}

/// Pads `replacement` with trailing newlines so it carries exactly as many `\n`
/// bytes as the `original` text it covers.
pub fn pad_replacement_newlines(original: &str, replacement: &str) -> Result<String, RewriteError> {
    let original_newlines = original.bytes().filter(|byte| *byte == b'\n').count();
    let replacement_newlines = replacement.bytes().filter(|byte| *byte == b'\n').count();
    if replacement_newlines > original_newlines {
        return Err(RewriteError::LineCountMismatch {
            original_newlines,
            replacement_newlines,
        });
    }
    if replacement_newlines == original_newlines {
        return Ok(replacement.to_owned());
    }
    let mut padded = String::with_capacity(replacement.len() + original_newlines);
    padded.push_str(replacement);
    for _ in replacement_newlines..original_newlines {
        padded.push('\n');
    }
    Ok(padded)
}

/// Applies `edits` to `source` while preserving the total `\n` count so every
/// untouched line keeps its exact 1-based line number.
pub fn splice_line_preserving(source: &str, edits: &[TextEdit]) -> Result<String, RewriteError> {
    let _span_guard = debug_span!("rewrite.splice_source", count = edits.len()).entered();

    let mut spans: Vec<(usize, usize, &str)> = Vec::with_capacity(edits.len());
    for edit in edits {
        let span = validate_span(source, &edit.span)?;
        spans.push((span.start, span.end, edit.replacement.as_str()));
    }
    spans.sort_by_key(|(start, end, _)| (*start, *end));

    for pair in spans.windows(2) {
        let (first_start, first_end, _) = pair[0];
        let (second_start, second_end, _) = pair[1];
        let duplicate_zero_width =
            first_start == first_end && second_start == second_end && first_start == second_start;
        if second_start < first_end || duplicate_zero_width {
            return Err(RewriteError::OverlappingEdit {
                first_end,
                second_start,
            });
        }
    }

    let mut out = String::with_capacity(source.len());
    let mut pos = 0usize;
    for (start, end, replacement) in &spans {
        out.push_str(&source[pos..*start]);
        let padded = pad_replacement_newlines(&source[*start..*end], replacement)?;
        out.push_str(&padded);
        pos = *end;
    }
    out.push_str(&source[pos..]);

    if out.len() > MAX_SOURCE_FILE_BYTES {
        return Err(RewriteError::SourceTooLarge {
            limit_bytes: MAX_SOURCE_FILE_BYTES,
        });
    }

    let source_newlines = source.bytes().filter(|byte| *byte == b'\n').count();
    let out_newlines = out.bytes().filter(|byte| *byte == b'\n').count();
    debug_assert_eq!(out_newlines, source_newlines);

    Ok(out)
}

fn validate_span(source: &str, span: &SourceSpan) -> Result<SourceSpan, RewriteError> {
    if span.start > span.end || span.end > source.len() {
        return Err(RewriteError::InvalidSpan {
            detail: format!(
                "span [{}, {}) is out of bounds for source of {} bytes",
                span.start,
                span.end,
                source.len()
            ),
        });
    }
    if !source.is_char_boundary(span.start) || !source.is_char_boundary(span.end) {
        return Err(RewriteError::InvalidSpan {
            detail: "span splits a UTF-8 code point".to_owned(),
        });
    }
    Ok(*span)
}

fn containment_err(err: PathContainmentError) -> RewriteError {
    match err {
        PathContainmentError::Io { path, kind } => RewriteError::SourceIo { path, kind },
        other => RewriteError::Model(TurtlesError::PathContainment(other)),
    }
}

fn bounded_err(rel_path: &WorkspaceRelPath, err: ReadBoundedError) -> RewriteError {
    match err {
        ReadBoundedError::LimitExceeded { limit_bytes } => {
            RewriteError::SourceTooLarge { limit_bytes }
        }
        ReadBoundedError::InvalidUtf8 => RewriteError::InvalidUtf8,
        ReadBoundedError::Io { kind } => RewriteError::SourceIo {
            path: rel_path.as_str().to_owned(),
            kind,
        },
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::io;

    use proc_macro2::Span;
    use proptest::prelude::*;
    use rstest::rstest;
    use turtles_model::{
        MAX_SOURCE_FILE_BYTES, PathContainmentError, ReadBoundedError, RespliceHook, TurtlesError,
        WorkspaceRelPath,
    };

    use super::{
        LineIndex, SourceFile, SourceLocation, SourceSpan, TextEdit, bounded_err, containment_err,
        pad_replacement_newlines, splice_line_preserving,
    };
    use crate::RewriteError;

    fn rel(raw: &str) -> WorkspaceRelPath {
        WorkspaceRelPath::try_from(raw).unwrap()
    }

    fn edit(start: usize, end: usize, replacement: &str) -> TextEdit {
        TextEdit {
            span: SourceSpan { start, end },
            replacement: replacement.to_owned(),
        }
    }

    #[rstest]
    #[case::lf("alpha\nbeta\ngamma")]
    #[case::crlf("alpha\r\nbeta\r\ngamma")]
    #[case::utf8_multibyte("héllo\nwörld\n🦀para\nfin")]
    #[case::no_trailing_newline("alpha\nbeta\ngamma\nomega")]
    #[case::empty("")]
    fn line_index_maps_every_byte_offset_round_trip(#[case] source: &str) {
        let index = LineIndex::new(source);
        assert_eq!(
            index.newline_count(),
            source.bytes().filter(|b| *b == b'\n').count()
        );

        for (offset, _) in source.char_indices() {
            let location = index.location_of_byte(offset).unwrap();
            let round_trip = index
                .byte_offset_of_line_column(location.line, location.column)
                .unwrap();
            assert_eq!(round_trip, offset, "offset {offset} of {source:?}");
        }

        let final_offset = source.len();
        let location = index.location_of_byte(final_offset).unwrap();
        assert_eq!(location.line, index.line_count() as u32);
        assert!(index.location_of_byte(final_offset + 1).is_none());
    }

    #[rstest]
    #[case::lf("one\ntwo\nthree")]
    #[case::crlf("one\r\ntwo\r\nthree")]
    #[case::utf8("é\nx\nü")]
    fn line_index_round_trips_proc_macro_line_columns(#[case] source: &str) {
        let index = LineIndex::new(source);
        for (offset, _) in source.char_indices() {
            let location = index.location_of_byte(offset).unwrap();
            let proc_macro_location = proc_macro2::LineColumn {
                line: location.line as usize,
                column: (location.column - 1) as usize,
            };
            assert_eq!(
                index.byte_offset_of(proc_macro_location),
                Some(offset),
                "offset {offset} of {source:?}"
            );
        }
    }

    #[test]
    fn span_from_proc_macro2_maps_call_site_and_real_tokens() {
        let index = LineIndex::new("fn main() {}\nfn other() {}\n");
        let span = index.span_from_proc_macro2(Span::call_site()).unwrap();
        assert_eq!(span, SourceSpan { start: 0, end: 0 });
        assert_eq!(index.byte_offset_of_line_column(1, 0), None);

        for src in [
            "pub fn alpha(x: i32) -> i32 {\n    x + 1\n}\n",
            "pub fn beta(x: i32) -> i32 {\r\n    // résumé 🦀\r\n    x * 2\r\n}\r\n",
            "const S: &str = \"héllo 🦀\";\nfn gamma() -> bool { true }\n",
        ] {
            let idx = LineIndex::new(src);
            let stream: proc_macro2::TokenStream = src.parse().expect("tokenize Rust source");
            let mut found = false;
            for tree in stream {
                if let proc_macro2::TokenTree::Ident(ident) = tree {
                    let mapped = idx.span_from_proc_macro2(ident.span()).unwrap();
                    assert_eq!(&src[mapped.start..mapped.end], ident.to_string());
                    found = true;
                }
            }
            assert!(found, "expected at least one ident token in {src:?}");
        }
    }

    #[test]
    fn crlf_columns_count_scalars_including_carriage_return() {
        let source = "ab\r\ncd";
        let index = LineIndex::new(source);
        assert_eq!(
            index.location_of_byte(4),
            Some(SourceLocation { line: 2, column: 1 })
        );
        assert_eq!(index.byte_offset_of_line_column(1, 1), Some(0));
        assert_eq!(index.byte_offset_of_line_column(1, 2), Some(1));
        assert_eq!(index.byte_offset_of_line_column(1, 3), Some(2));
        assert_eq!(index.byte_offset_of_line_column(1, 4), Some(3));
        assert_eq!(index.byte_offset_of_line_column(1, 5), None);
        assert_eq!(index.byte_offset_of_line_column(2, 1), Some(4));
        assert_eq!(index.byte_offset_of_line_column(3, 1), None);
    }

    #[test]
    fn pad_replacement_newlines_pads_and_rejects_growth() {
        assert_eq!(pad_replacement_newlines("a\nb", "xy").unwrap(), "xy\n");
        assert_eq!(pad_replacement_newlines("a\n\nb", "x").unwrap(), "x\n\n");
        assert_eq!(pad_replacement_newlines("a\nb", "x\ny").unwrap(), "x\ny");
        assert!(matches!(
            pad_replacement_newlines("ab", "x\ny"),
            Err(RewriteError::LineCountMismatch {
                original_newlines: 0,
                replacement_newlines: 1
            })
        ));
    }

    #[test]
    fn splice_preserves_newline_count_and_untouched_line_numbers() {
        let source = "fn a() {}\nfn b() {}\nfn c() {}\nfn d() {}\n";
        let edits = vec![edit(0, 7, "fn q() "), edit(23, 24, "DOC")];
        let out = splice_line_preserving(source, &edits).unwrap();
        assert_eq!(
            out.bytes().filter(|b| *b == b'\n').count(),
            source.bytes().filter(|b| *b == b'\n').count()
        );

        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "fn q() {}");
        assert_eq!(lines[1], "fn b() {}");
        assert_eq!(lines[2], "fn DOC() {}");
        assert_eq!(lines[3], "fn d() {}");
    }

    #[test]
    fn splice_rejects_invalid_overlapping_and_growing_edits() {
        let source = "abcdefgh";

        assert!(matches!(
            splice_line_preserving(source, &[edit(2, 1, "x")]),
            Err(RewriteError::InvalidSpan { .. })
        ));
        assert!(matches!(
            splice_line_preserving(source, &[edit(0, source.len() + 1, "x")]),
            Err(RewriteError::InvalidSpan { .. })
        ));

        let multi_byte = "aébc";
        assert!(matches!(
            splice_line_preserving(multi_byte, &[edit(1, 2, "x")]),
            Err(RewriteError::InvalidSpan { .. })
        ));

        assert!(matches!(
            splice_line_preserving(source, &[edit(1, 4, "x"), edit(3, 5, "y")]),
            Err(RewriteError::OverlappingEdit {
                first_end: 4,
                second_start: 3
            })
        ));
        assert!(matches!(
            splice_line_preserving(source, &[edit(2, 2, "x"), edit(2, 2, "y")]),
            Err(RewriteError::OverlappingEdit {
                first_end: 2,
                second_start: 2
            })
        ));
        assert!(matches!(
            splice_line_preserving("a\nb", &[edit(0, 1, "x\ny")]),
            Err(RewriteError::LineCountMismatch {
                original_newlines: 0,
                replacement_newlines: 1
            })
        ));
    }

    #[test]
    fn splice_applies_edits_in_order_regardless_of_input_order() {
        let source = "abcdef";
        let adjacent = splice_line_preserving(source, &[edit(2, 2, "X"), edit(2, 4, "Y")]).unwrap();
        assert_eq!(adjacent, "abXYef");

        let unordered =
            splice_line_preserving(source, &[edit(4, 5, "Q"), edit(0, 1, "P")]).unwrap();
        assert_eq!(unordered, "PbcdQf");
    }

    #[test]
    fn source_file_from_text_rejects_unbalanced_sources() {
        let rel_path = rel("src/lib.rs");
        assert!(SourceFile::from_text(rel_path.clone(), "pub fn f() {}\n".to_owned()).is_ok());
        assert!(matches!(
            SourceFile::from_text(rel_path, "fn f() { ((\n".to_owned()),
            Err(RewriteError::UnclosedDelimiter { .. })
        ));
    }

    struct RecorderHook<'a> {
        rel: WorkspaceRelPath,
        calls: &'a mut Vec<(&'static str, u32)>,
    }

    impl RespliceHook for RecorderHook<'_> {
        fn before_resplice(&mut self, file: &WorkspaceRelPath) -> Result<(), TurtlesError> {
            assert_eq!(file, &self.rel);
            self.calls.push(("before", 0));
            Ok(())
        }

        fn after_resplice(
            &mut self,
            file: &WorkspaceRelPath,
            sites_spliced: u32,
        ) -> Result<(), TurtlesError> {
            assert_eq!(file, &self.rel);
            self.calls.push(("after", sites_spliced));
            Ok(())
        }
    }

    #[test]
    fn write_spliced_confined_invokes_hook_in_order_and_writes_scratch_only() {
        let workspace = tempfile::tempdir().unwrap();
        let rel_path = rel("src/lib.rs");
        fs::create_dir_all(workspace.path().join("src")).unwrap();
        let original = "pub fn one() {}\npub fn two() {}\n";
        let target = workspace.path().join("src/lib.rs");
        fs::write(&target, original).unwrap();

        let source = SourceFile::load_confined(workspace.path(), rel_path.clone()).unwrap();
        assert_eq!(source.text(), original);
        assert_eq!(source.byte_len(), original.len());

        let scratch = tempfile::tempdir().unwrap();
        fs::create_dir_all(scratch.path().join("src")).unwrap();
        fs::write(scratch.path().join("src/lib.rs"), original).unwrap();

        let mut calls: Vec<(&'static str, u32)> = Vec::new();
        let mut hook = RecorderHook {
            rel: rel_path.clone(),
            calls: &mut calls,
        };
        let spliced = source
            .write_spliced_confined(scratch.path(), &[edit(4, 7, "TWO")], Some(&mut hook))
            .unwrap();
        assert_eq!(spliced, "pub TWOone() {}\npub fn two() {}\n");
        assert_eq!(calls, vec![("before", 0), ("after", 1)]);

        let written = fs::read_to_string(scratch.path().join("src/lib.rs")).unwrap();
        assert_eq!(written, spliced);
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            original,
            "target repo file must stay untouched"
        );
    }

    #[test]
    fn write_spliced_confined_skips_hook_and_writes_on_invalid_edits() {
        let workspace = tempfile::tempdir().unwrap();
        let rel_path = rel("src/lib.rs");
        fs::create_dir_all(workspace.path().join("src")).unwrap();
        fs::write(workspace.path().join("src/lib.rs"), "pub fn one() {}\n").unwrap();
        let source = SourceFile::load_confined(workspace.path(), rel_path).unwrap();

        let mut calls: Vec<(&'static str, u32)> = Vec::new();
        let mut hook = RecorderHook {
            rel: rel("src/lib.rs"),
            calls: &mut calls,
        };
        let scratch = tempfile::tempdir().unwrap();
        let result =
            source.write_spliced_confined(scratch.path(), &[edit(999, 1000, "x")], Some(&mut hook));
        assert!(matches!(result, Err(RewriteError::InvalidSpan { .. })));
        assert!(calls.is_empty(), "hook must not run on invalid edits");
    }

    #[test]
    fn load_confined_rejects_oversized_files() {
        let workspace = tempfile::tempdir().unwrap();
        fs::write(
            workspace.path().join("big.rs"),
            vec![b' '; MAX_SOURCE_FILE_BYTES + 1],
        )
        .unwrap();
        let err = SourceFile::load_confined(workspace.path(), rel("big.rs")).unwrap_err();
        assert!(matches!(
            err,
            RewriteError::SourceTooLarge { limit_bytes } if limit_bytes == MAX_SOURCE_FILE_BYTES
        ));
    }

    #[test]
    fn line_index_bounds_out_of_range_spans_and_error_helpers() {
        let short = LineIndex::new("fn a() {}");
        assert_eq!(short.byte_len(), 9);
        assert_eq!(short.line_start_byte(0), None);
        assert_eq!(short.line_start_byte(2), None);
        assert_eq!(short.byte_offset_of_line_column(0, 1), None);

        // Span from a multi-line file fails to map into `short`
        let longer: proc_macro2::TokenStream = "\n\n\nfn other() {}".parse().unwrap();
        let later_span = longer.into_iter().next().unwrap().span();
        assert!(matches!(
            short.span_from_proc_macro2(later_span),
            Err(RewriteError::InvalidSpan { .. })
        ));

        // Invalid UTF-8 and missing file via load_confined / write_spliced_confined
        let ws = tempfile::tempdir().unwrap();
        fs::write(ws.path().join("bad.rs"), [0xff_u8, 0xfe]).unwrap();
        assert!(matches!(
            SourceFile::load_confined(ws.path(), rel("bad.rs")),
            Err(RewriteError::InvalidUtf8)
        ));
        assert!(matches!(
            SourceFile::load_confined(ws.path(), rel("missing.rs")),
            Err(RewriteError::Model(TurtlesError::PathContainment(
                PathContainmentError::NotFound { .. }
            )))
        ));

        let src = SourceFile::from_text(rel("src/lib.rs"), "pub fn ok() {}\n".to_owned()).unwrap();
        let missing_scratch = ws.path().join("no-such-scratch");
        assert!(matches!(
            src.write_spliced_confined(&missing_scratch, &[], None),
            Err(RewriteError::Model(TurtlesError::PathContainment(
                PathContainmentError::NotFound { .. }
            )))
        ));

        assert!(matches!(
            containment_err(PathContainmentError::Io {
                path: "src/lib.rs".to_owned(),
                kind: io::ErrorKind::PermissionDenied,
            }),
            RewriteError::SourceIo {
                kind: io::ErrorKind::PermissionDenied,
                ..
            }
        ));
        assert!(matches!(
            bounded_err(
                &rel("src/lib.rs"),
                ReadBoundedError::Io {
                    kind: io::ErrorKind::BrokenPipe,
                }
            ),
            RewriteError::SourceIo {
                kind: io::ErrorKind::BrokenPipe,
                ..
            }
        ));

        let huge_rep = "x".repeat(MAX_SOURCE_FILE_BYTES + 1);
        assert!(matches!(
            splice_line_preserving("a", &[edit(0, 1, &huge_rep)]),
            Err(RewriteError::SourceTooLarge { limit_bytes }) if limit_bytes == MAX_SOURCE_FILE_BYTES
        ));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn proptest_splice_preserves_newline_count(
            source in "[a-z \n]{0,400}",
            edits in proptest::collection::vec((0usize..401usize, 0usize..401usize, "[A-Za-z\n]{0,20}"), 0..=8),
        ) {
            let mut valid: Vec<TextEdit> = Vec::new();
            for (start, end, replacement) in edits {
                let (start, end) = if start <= end { (start, end) } else { (end, start) };
                if end > source.len() || !source.is_char_boundary(start) || !source.is_char_boundary(end) {
                    continue;
                }
                let segment_newlines = source[start..end].bytes().filter(|b| *b == b'\n').count();
                let replacement_newlines = replacement.bytes().filter(|b| *b == b'\n').count();
                if replacement_newlines > segment_newlines {
                    continue;
                }
                valid.push(TextEdit {
                    span: SourceSpan { start, end },
                    replacement,
                });
            }

            if valid.is_empty() {
                return Ok(());
            }

            let result = splice_line_preserving(&source, &valid);
            match result {
                Ok(out) => {
                    prop_assert_eq!(
                        out.bytes().filter(|b| *b == b'\n').count(),
                        source.bytes().filter(|b| *b == b'\n').count()
                    );

                    // Verify every untouched gap between sorted edits survives byte-for-byte
                    // and starts on the exact same 1-based line number as in `source`.
                    let mut sorted = valid.clone();
                    sorted.sort_by_key(|e| (e.span.start, e.span.end));
                    let orig_idx = LineIndex::new(&source);
                    let out_idx = LineIndex::new(&out);

                    let mut orig_pos = 0usize;
                    let mut out_pos = 0usize;
                    for edit in &sorted {
                        let gap = &source[orig_pos..edit.span.start];
                        prop_assert_eq!(&out[out_pos..out_pos + gap.len()], gap);
                        if !gap.is_empty() {
                            prop_assert_eq!(
                                out_idx.location_of_byte(out_pos).unwrap().line,
                                orig_idx.location_of_byte(orig_pos).unwrap().line
                            );
                        }
                        let padded = pad_replacement_newlines(
                            &source[edit.span.start..edit.span.end],
                            &edit.replacement,
                        )
                        .unwrap();
                        out_pos += gap.len() + padded.len();
                        orig_pos = edit.span.end;
                    }
                    let tail = &source[orig_pos..];
                    prop_assert_eq!(&out[out_pos..], tail);
                    if !tail.is_empty() {
                        prop_assert_eq!(
                            out_idx.location_of_byte(out_pos).unwrap().line,
                            orig_idx.location_of_byte(orig_pos).unwrap().line
                        );
                    }
                }
                Err(RewriteError::OverlappingEdit { .. }) => {}
                Err(other) => panic!("unexpected error for valid edits: {other:?}"),
            }
        }
    }
}
