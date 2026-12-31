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
    /// Strips comments, masks non-essential string literals while preserving exact line
    /// offsets, extracts tampering signals separately, and retains full parent provenance.
    pub fn sanitize_slice(
        language: Language,
        slice: &BoundedSlice,
    ) -> Result<SanitizedCodeView, IntelError> {
        let source_str = std::str::from_utf8(&slice.content)
            .map_err(|_| IntelError::SliceOutOfBounds("slice is not valid UTF-8".into()))?;
        let source_bytes = source_str.as_bytes();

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
            .parse(source_bytes, None)
            .ok_or_else(|| IntelError::ParserError("sanitizer parse returned None".into()))?;

        let mut signals = Vec::new();
        scan_invisible_chars(source_str, slice.start_line, &mut signals);

        let mut edits: Vec<(Range<usize>, String)> = Vec::new();
        collect_sanitization_edits(
            tree.root_node(),
            source_bytes,
            slice.start_line,
            false,
            &mut edits,
            &mut signals,
        );

        // Apply non-overlapping edits cleanly in byte order.
        edits.sort_by_key(|(r, _)| (r.start, r.end));
        let mut sanitized = String::with_capacity(source_str.len());
        let mut cursor = 0usize;
        for (range, replacement) in edits {
            if range.start < cursor || range.end > source_bytes.len() {
                continue;
            }
            if let Some(prefix) = source_str.get(cursor..range.start) {
                sanitized.push_str(prefix);
            }
            sanitized.push_str(&replacement);
            cursor = range.end;
        }
        if let Some(tail) = source_str.get(cursor..) {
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

fn collect_sanitization_edits(
    node: Node<'_>,
    source: &[u8],
    base_line: usize,
    in_import_ctx: bool,
    edits: &mut Vec<(Range<usize>, String)>,
    signals: &mut Vec<TamperingSignal>,
) {
    let kind = node.kind();
    let import_ctx = in_import_ctx || matches!(kind, "import_statement" | "import_from_statement");

    if kind == "comment" {
        if let Ok(text) = node.utf8_text(source) {
            let line = base_line + node.start_position().row;
            detect_text_signals(text, line, signals);
            let newline_pad = "\n".repeat(text.bytes().filter(|b| *b == b'\n').count());
            edits.push((node.start_byte()..node.end_byte(), newline_pad));
        }
        return;
    }

    if !import_ctx && matches!(kind, "string" | "template_string") {
        // Check if parent is a `require("literal")` call argument to preserve module path.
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
        if !is_require_arg && let Ok(text) = node.utf8_text(source) {
            let line = base_line + node.start_position().row;
            detect_text_signals(text, line, signals);
            let newlines = "\n".repeat(text.bytes().filter(|b| *b == b'\n').count());
            let masked = if kind == "template_string" {
                format!("`<STR>{newlines}`")
            } else if text.starts_with('\'') {
                format!("'<STR>{newlines}'")
            } else {
                format!("\"<STR>{newlines}\"")
            };
            edits.push((node.start_byte()..node.end_byte(), masked));
            return;
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_sanitization_edits(child, source, base_line, import_ctx, edits, signals);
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
    let lower = text.to_ascii_lowercase();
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
