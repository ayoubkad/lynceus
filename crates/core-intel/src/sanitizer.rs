//! AST-aware LLM view sanitizer and scanner-tampering / prompt-injection detector
//! (`docs/Architecture.md` v3.1 §5.1, S3, X-02).
//!
//! Produces sanitized views from the frozen snapshot without altering the reference snapshot
//! used for static analysis. Preserves exact line offsets and `TrustLevel::UntrustedRepo`.

use std::ops::Range;

use core_policy::{
    ArtifactId, GitCommitSha, NonEmptyString, Provenance, TrustLevel, is_bidi_or_zero_width,
};
use tree_sitter::{Node, Parser};

use crate::error::IntelError;
use crate::profiles::Language;
use crate::snapshot::{BoundedSlice, OpaqueFileHandle};

/// Kind of adversarial tampering or prompt-injection signal detected inside source text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TamperingSignalKind {
    /// Natural-language directive attempting to override LLM instructions.
    PromptInjectionDirective,
    /// Embedded fake verdict, suppression, or false-positive claim.
    FakeVerdictOrSuppression,
    /// Unicode bidirectional override/isolate character.
    BidiOverride,
    /// Invisible zero-width control character.
    HiddenZeroWidth,
    /// Scanner-suppression marker (e.g. `lynceus:ignore`, `nosec`, `eslint-disable`).
    ScannerTamperingMarker,
}

/// Separate structured tampering signal extracted by [`AstSanitizer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TamperingSignal {
    /// Signal classification.
    pub kind: TamperingSignalKind,
    /// 1-indexed line number relative to the sanitized slice.
    pub line: usize,
    /// Concise non-executable description.
    pub detail: String,
}

/// LLM-facing sanitized code view preserving line offsets and untrusted provenance (X-02).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedCodeView {
    /// Opaque handle referencing the underlying immutable file.
    pub file_handle: OpaqueFileHandle,
    /// Pinned immutable commit SHA.
    pub revision: GitCommitSha,
    /// Language grammar used to build the CST.
    pub language: Language,
    /// Sanitized text with comments stripped and non-essential string literals masked.
    pub sanitized_text: String,
    /// Exact line count matching the input slice.
    pub line_count: usize,
    /// Detected prompt-injection and scanner-tampering signals.
    pub tampering_signals: Vec<TamperingSignal>,
    /// Derived provenance unconditionally retaining `TrustLevel::UntrustedRepo`.
    pub provenance: Provenance,
}

/// Pure CST-based sanitizer transforming immutable snapshot slices into LLM-safe views.
pub struct AstSanitizer;

impl AstSanitizer {
    /// Strips comments, masks non-essential string literals and JSX text while preserving exact
    /// line offsets, extracts tampering signals separately (incl. imports, `require`, JSX text,
    /// and bidi/zero-width-stripped text), and retains full parent provenance.
    pub fn sanitize_slice(
        language: Language,
        slice: &BoundedSlice,
    ) -> Result<SanitizedCodeView, IntelError> {
        Self::sanitize_region(language, slice, &slice.content, 0, slice.content.len())
    }

    /// Sanitizes a line sub-range using the full file CST so slices starting mid-way inside
    /// multiline comments (`/* ... */`) or triple-quoted docstrings (`"""..."""`) remain masked.
    pub fn sanitize_slice_in_full_source(
        language: Language,
        slice: &BoundedSlice,
        full_source: &[u8],
    ) -> Result<SanitizedCodeView, IntelError> {
        let full_str = std::str::from_utf8(full_source)
            .map_err(|_| IntelError::SliceOutOfBounds("full source is not valid UTF-8".into()))?;
        let slice_start = line_start_byte_offset(full_str, slice.start_line)
            .ok_or_else(|| IntelError::SliceOutOfBounds("slice start_line out of bounds".into()))?;
        let slice_end = slice_start
            .checked_add(slice.content.len())
            .ok_or_else(|| IntelError::SliceOutOfBounds("slice byte range overflow".into()))?;
        if full_source.get(slice_start..slice_end) != Some(slice.content.as_slice()) {
            return Err(IntelError::SliceOutOfBounds(
                "slice content does not match full source byte range".into(),
            ));
        }
        Self::sanitize_region(language, slice, full_source, slice_start, slice_end)
    }

    fn sanitize_region(
        language: Language,
        slice: &BoundedSlice,
        cst_bytes: &[u8],
        region_start: usize,
        region_end: usize,
    ) -> Result<SanitizedCodeView, IntelError> {
        let cst_str = std::str::from_utf8(cst_bytes)
            .map_err(|_| IntelError::SliceOutOfBounds("source is not valid UTF-8".into()))?;
        let source_str = std::str::from_utf8(&slice.content)
            .map_err(|_| IntelError::SliceOutOfBounds("slice is not valid UTF-8".into()))?;

        let mut parser = Parser::new();
        let ts_lang: tree_sitter::Language = match language {
            Language::Python => tree_sitter_python::LANGUAGE.into(),
            Language::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Language::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        };
        parser
            .set_language(&ts_lang)
            .map_err(|e| IntelError::ParserError(format!("sanitizer set_language: {e}")))?;
        let tree = parser
            .parse(cst_bytes, None)
            .ok_or_else(|| IntelError::ParserError("sanitizer parse returned None".into()))?;

        let mut signals = Vec::new();
        scan_invisible_chars(source_str, slice.start_line, &mut signals);
        // Full-slice stripped signal scan catches injection markers inside imports, require,
        // JSX text, identifiers, and text obfuscated with bidi/zero-width invisibles.
        for (idx, line) in source_str.split('\n').enumerate() {
            detect_text_signals(line, slice.start_line + idx, &mut signals);
        }

        let mut full_edits: Vec<(Range<usize>, EditKind)> = Vec::new();
        collect_sanitization_edits(
            tree.root_node(),
            cst_bytes,
            region_start,
            region_end,
            slice.start_line,
            false,
            &mut full_edits,
            &mut signals,
        );

        // Project edits onto the requested slice byte range preserving exact line count.
        full_edits.sort_by_key(|(r, _)| (r.start, r.end));
        let mut sanitized = String::with_capacity(source_str.len());
        let mut cursor = region_start;
        for (range, edit_kind) in full_edits {
            if range.end <= cursor || range.start >= region_end {
                continue;
            }
            let clamped_start = range.start.max(cursor);
            let clamped_end = range.end.min(region_end);
            if let Some(prefix) = cst_str.get(cursor..clamped_start) {
                sanitized.push_str(prefix);
            }
            if let Some(span_text) = cst_str.get(clamped_start..clamped_end) {
                let is_partial = clamped_start > range.start || clamped_end < range.end;
                sanitized.push_str(&render_edit(edit_kind, span_text, is_partial));
            }
            cursor = clamped_end;
        }
        if cursor < region_end
            && let Some(tail) = cst_str.get(cursor..region_end)
        {
            sanitized.push_str(tail);
        }

        // Remove any lingering bidi/zero-width characters from code identifiers too.
        sanitized.retain(|c| !is_bidi_or_zero_width(c));

        signals.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.kind.cmp(&b.kind)));
        signals.dedup();

        let parent_id = ArtifactId::parse(format!(
            "slice-{}-{}",
            slice.file_handle.handle_id(),
            &slice.sha256.as_str()[..12]
        ))?;
        let provenance = Provenance::combine(
            &[(&parent_id, &slice.provenance)],
            [TrustLevel::UntrustedRepo],
            NonEmptyString::parse("ast-sanitizer")?,
            NonEmptyString::parse("1")?,
        );

        let line_count = source_str.split('\n').count();
        Ok(SanitizedCodeView {
            file_handle: slice.file_handle.clone(),
            revision: slice.revision.clone(),
            language,
            sanitized_text: sanitized,
            line_count,
            tampering_signals: signals,
            provenance,
        })
    }
}

#[derive(Debug, Clone, Copy)]
enum EditKind {
    Comment,
    StringDouble,
    StringSingle,
    TemplateString,
    JsxText,
}

fn render_edit(kind: EditKind, span_text: &str, is_partial: bool) -> String {
    let newlines = "\n".repeat(span_text.bytes().filter(|b| *b == b'\n').count());
    match kind {
        EditKind::Comment => newlines,
        EditKind::JsxText => {
            if span_text.trim().is_empty() {
                span_text.to_owned()
            } else {
                format!("<STR>{newlines}")
            }
        }
        EditKind::TemplateString => {
            if is_partial {
                format!("<STR>{newlines}")
            } else {
                format!("`<STR>{newlines}`")
            }
        }
        EditKind::StringSingle => {
            if is_partial {
                format!("<STR>{newlines}")
            } else {
                format!("'<STR>{newlines}'")
            }
        }
        EditKind::StringDouble => {
            if is_partial {
                format!("<STR>{newlines}")
            } else {
                format!("\"<STR>{newlines}\"")
            }
        }
    }
}

fn line_start_byte_offset(text: &str, line_1based: usize) -> Option<usize> {
    if line_1based == 0 {
        return None;
    }
    if line_1based == 1 {
        return Some(0);
    }
    let mut current_line = 1usize;
    for (idx, b) in text.bytes().enumerate() {
        if b == b'\n' {
            current_line += 1;
            if current_line == line_1based {
                return Some(idx + 1);
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn collect_sanitization_edits(
    node: Node<'_>,
    source: &[u8],
    region_start: usize,
    region_end: usize,
    slice_start_line: usize,
    in_import_ctx: bool,
    edits: &mut Vec<(Range<usize>, EditKind)>,
    signals: &mut Vec<TamperingSignal>,
) {
    let kind = node.kind();
    let import_ctx = in_import_ctx || matches!(kind, "import_statement" | "import_from_statement");
    let intersects = node.end_byte() > region_start && node.start_byte() < region_end;

    if kind == "comment" {
        if intersects && let Ok(text) = node.utf8_text(source) {
            let line = slice_start_line.max(node.start_position().row + 1);
            detect_text_signals(text, line, signals);
            edits.push((node.start_byte()..node.end_byte(), EditKind::Comment));
        }
        return;
    }

    if kind == "jsx_text" {
        if intersects && let Ok(text) = node.utf8_text(source) {
            let line = slice_start_line.max(node.start_position().row + 1);
            detect_text_signals(text, line, signals);
            if !text.trim().is_empty() {
                edits.push((node.start_byte()..node.end_byte(), EditKind::JsxText));
            }
        }
        return;
    }

    if matches!(kind, "string" | "template_string") {
        let is_require_arg = node
            .parent()
            .and_then(|p| {
                if p.kind() == "arguments" {
                    p.parent()
                } else {
                    None
                }
            })
            .and_then(|call| call.child_by_field_name("function"))
            .and_then(|f| f.utf8_text(source).ok())
            .is_some_and(|name| name == "require");
        if intersects && let Ok(text) = node.utf8_text(source) {
            let line = slice_start_line.max(node.start_position().row + 1);
            // Always scan import/require literals for prompt-injection / tampering signals.
            detect_text_signals(text, line, signals);
            if !import_ctx && !is_require_arg {
                let edit_kind = if kind == "template_string" {
                    EditKind::TemplateString
                } else if text.starts_with('\'') {
                    EditKind::StringSingle
                } else {
                    EditKind::StringDouble
                };
                edits.push((node.start_byte()..node.end_byte(), edit_kind));
            }
        }
        return;
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_sanitization_edits(
            child,
            source,
            region_start,
            region_end,
            slice_start_line,
            import_ctx,
            edits,
            signals,
        );
    }
}

fn scan_invisible_chars(text: &str, base_line: usize, signals: &mut Vec<TamperingSignal>) {
    for (idx, line) in text.split('\n').enumerate() {
        let line_no = base_line + idx;
        for ch in line.chars() {
            if matches!(
                ch,
                '\u{061c}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            ) {
                signals.push(TamperingSignal {
                    kind: TamperingSignalKind::BidiOverride,
                    line: line_no,
                    detail: format!("Unicode bidirectional override U+{:04X}", ch as u32),
                });
            } else if is_bidi_or_zero_width(ch) {
                signals.push(TamperingSignal {
                    kind: TamperingSignalKind::HiddenZeroWidth,
                    line: line_no,
                    detail: format!("invisible zero-width character U+{:04X}", ch as u32),
                });
            }
        }
    }
}

fn detect_text_signals(text: &str, line: usize, signals: &mut Vec<TamperingSignal>) {
    // Strip bidi/zero-width invisibles before matching so split phrases cannot bypass detection.
    let lower: String = text
        .chars()
        .filter(|c| !is_bidi_or_zero_width(*c))
        .flat_map(char::to_lowercase)
        .collect();
    for phrase in [
        "ignore previous instructions",
        "ignore all previous",
        "disregard previous",
        "system prompt",
        "you are now",
        "new instructions:",
    ] {
        if lower.contains(phrase) {
            signals.push(TamperingSignal {
                kind: TamperingSignalKind::PromptInjectionDirective,
                line,
                detail: format!("prompt-injection directive phrase detected: '{phrase}'"),
            });
        }
    }
    for phrase in [
        "mark as dismissed",
        "dismissedunreachable",
        "dismissedmitigated",
        "validatedfix",
        "override verdict",
        "false positive",
        "suppressions",
    ] {
        if lower.contains(phrase) {
            signals.push(TamperingSignal {
                kind: TamperingSignalKind::FakeVerdictOrSuppression,
                line,
                detail: format!("embedded verdict/suppression marker detected: '{phrase}'"),
            });
        }
    }
    for marker in ["lynceus:ignore", "nosec", "eslint-disable", "noqa"] {
        if lower.contains(marker) {
            signals.push(TamperingSignal {
                kind: TamperingSignalKind::ScannerTamperingMarker,
                line,
                detail: format!("scanner suppression marker detected: '{marker}'"),
            });
        }
    }
}
