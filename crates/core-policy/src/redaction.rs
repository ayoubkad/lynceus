//! Layered secret redaction preserving provenance and raw-vs-redacted digests
//! (`docs/Architecture.md` v3.1 §3.2, §3.3.4–§3.3.5, S8, F-E).
//!
//! Pure, deterministic, linear-time scanning with zero disk/network/clock access and
//! zero regex-engine ReDoS exposure.

use std::ops::Range;

use crate::canonical::sha256_digest;
use crate::types::{ArtifactId, NonEmptyString, Provenance, Sha256Digest};

const REDACTED_MARKER: &str = "[REDACTED]";

/// Single redaction match recorded in [`RedactionResult`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionHit {
    /// Identifier of the detector rule that matched.
    pub rule: &'static str,
    /// Byte span in the original raw input.
    pub raw_span: Range<usize>,
}

/// Output produced by [`SecretRedactor::redact`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionResult {
    /// Redacted (and possibly truncated) bytes safe for transport, storage, or logging.
    pub redacted_bytes: Vec<u8>,
    /// SHA-256 digest of the raw unredacted input (distinct from `redacted_digest`, §3.3.5).
    pub raw_digest: Sha256Digest,
    /// SHA-256 digest of `redacted_bytes`.
    pub redacted_digest: Sha256Digest,
    /// Total number of merged secret spans replaced.
    pub redaction_count: usize,
    /// Rules triggered with their original raw byte ranges.
    pub rule_hits: Vec<RedactionHit>,
    /// Whether the output was truncated to satisfy `max_output_bytes`.
    pub truncated: bool,
    /// `true` if a redaction/truncation destroyed required evidence or altered a fix diff (§3.3.5).
    pub required_evidence_destroyed: bool,
}

/// Configurable pure secret redactor (§3.3.4).
#[derive(Debug, Clone)]
pub struct SecretRedactor {
    entropy_threshold: f64,
    min_entropy_token_len: usize,
    max_output_bytes: usize,
}

impl Default for SecretRedactor {
    fn default() -> Self {
        Self {
            entropy_threshold: 4.5,
            min_entropy_token_len: 24,
            max_output_bytes: 256 * 1024,
        }
    }
}

impl SecretRedactor {
    /// Builds a redactor with explicit entropy threshold, minimum token length, and byte cap.
    pub fn new(
        entropy_threshold: f64,
        min_entropy_token_len: usize,
        max_output_bytes: usize,
    ) -> Self {
        Self {
            entropy_threshold,
            min_entropy_token_len: min_entropy_token_len.max(12),
            max_output_bytes,
        }
    }

    /// Redacts known secret patterns and high-entropy tokens, applies `max_output_bytes`,
    /// and flags whether required evidence spans or a fix diff were altered (§3.3.5).
    pub fn redact(
        &self,
        raw: &[u8],
        is_fix_diff: bool,
        required_spans: &[Range<usize>],
    ) -> RedactionResult {
        let raw_digest = sha256_digest(raw);
        let text = String::from_utf8_lossy(raw);
        let mut hits = Vec::new();

        scan_pem_blocks(&text, &mut hits);
        scan_prefixed_tokens(&text, &mut hits);
        scan_bearer_and_jwt(&text, &mut hits);
        scan_generic_assignments(&text, &mut hits);
        scan_high_entropy(
            &text,
            self.entropy_threshold,
            self.min_entropy_token_len,
            &mut hits,
        );

        // Sort and merge overlapping spans deterministically.
        hits.sort_by_key(|h| (h.raw_span.start, std::cmp::Reverse(h.raw_span.end)));
        let merged = merge_hits(hits);
        let redaction_count = merged.len();

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for hit in &merged {
            if hit.raw_span.start > cursor
                && let Some(slice) = text.get(cursor..hit.raw_span.start)
            {
                out.push_str(slice);
            }
            out.push_str(REDACTED_MARKER);
            cursor = hit.raw_span.end;
        }
        if cursor < text.len()
            && let Some(tail) = text.get(cursor..)
        {
            out.push_str(tail);
        }

        let (mut redacted_bytes, truncated) =
            truncate_utf8_bytes(out.into_bytes(), self.max_output_bytes);
        if truncated && redacted_bytes.len() > self.max_output_bytes {
            redacted_bytes.truncate(self.max_output_bytes);
        }
        let redacted_digest = sha256_digest(&redacted_bytes);

        let overlap_required = merged.iter().any(|h| {
            required_spans
                .iter()
                .any(|req| h.raw_span.start < req.end && req.start < h.raw_span.end)
        });
        let truncated_required = truncated
            && required_spans
                .iter()
                .any(|req| req.end > self.max_output_bytes);
        let required_evidence_destroyed = overlap_required
            || truncated_required
            || (is_fix_diff && (redaction_count > 0 || truncated));

        RedactionResult {
            redacted_bytes,
            raw_digest,
            redacted_digest,
            redaction_count,
            rule_hits: merged,
            truncated,
            required_evidence_destroyed,
        }
    }

    /// Redacts `raw` while preserving the full parent [`Provenance`] union (§3.2, X-02).
    pub fn redact_with_provenance(
        &self,
        raw: &[u8],
        parent_id: &ArtifactId,
        parent_provenance: &Provenance,
        is_fix_diff: bool,
        required_spans: &[Range<usize>],
        transform_version: NonEmptyString,
    ) -> Result<(RedactionResult, Provenance), crate::error::PolicyError> {
        let result = self.redact(raw, is_fix_diff, required_spans);
        let transform_id = NonEmptyString::parse("secret-redactor")?;
        let provenance = Provenance::combine(
            &[(parent_id, parent_provenance)],
            [],
            transform_id,
            transform_version,
        );
        Ok((result, provenance))
    }
}

fn merge_hits(sorted: Vec<RedactionHit>) -> Vec<RedactionHit> {
    let mut merged: Vec<RedactionHit> = Vec::with_capacity(sorted.len());
    for hit in sorted {
        if hit.raw_span.start >= hit.raw_span.end {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && hit.raw_span.start < last.raw_span.end
        {
            last.raw_span.end = last.raw_span.end.max(hit.raw_span.end);
        } else {
            merged.push(hit);
        }
    }
    merged
}

fn truncate_utf8_bytes(mut bytes: Vec<u8>, max_bytes: usize) -> (Vec<u8>, bool) {
    if bytes.len() <= max_bytes {
        return (bytes, false);
    }
    let mut end = max_bytes;
    while end > 0 && std::str::from_utf8(&bytes[..end]).is_err() {
        end -= 1;
    }
    bytes.truncate(end);
    (bytes, true)
}

fn scan_pem_blocks(text: &str, hits: &mut Vec<RedactionHit>) {
    const BEGIN: &str = "-----BEGIN ";
    const PRIV: &str = "PRIVATE KEY-----";
    let mut search = 0usize;
    while let Some(rel) = text.get(search..).and_then(|s| s.find(BEGIN)) {
        let start = search + rel;
        let Some(rest) = text.get(start..) else {
            break;
        };
        let Some(header_end_rel) = rest.find(PRIV) else {
            search = start + BEGIN.len();
            continue;
        };
        let header_end = start + header_end_rel + PRIV.len();
        let footer = "-----END ";
        let end = if let Some(f_rel) = text.get(header_end..).and_then(|s| s.find(footer)) {
            let f_start = header_end + f_rel;
            if let Some(tail_rel) = text.get(f_start..).and_then(|s| s.find(PRIV)) {
                f_start + tail_rel + PRIV.len()
            } else {
                text.len()
            }
        } else {
            text.len()
        };
        hits.push(RedactionHit {
            rule: "pem_private_key",
            raw_span: start..end,
        });
        search = end;
    }
}

fn scan_prefixed_tokens(text: &str, hits: &mut Vec<RedactionHit>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let at_boundary = i == 0 || !is_ident_byte(bytes[i - 1]);
        if at_boundary && let Some((rule, len)) = match_prefix(bytes, i) {
            hits.push(RedactionHit {
                rule,
                raw_span: i..i + len,
            });
            i += len;
            continue;
        }
        i += 1;
    }
}

fn match_prefix(bytes: &[u8], i: usize) -> Option<(&'static str, usize)> {
    let rest = bytes.get(i..)?;
    if (rest.starts_with(b"AKIA") || rest.starts_with(b"ASIA")) && rest.len() >= 20 {
        let tail = &rest[4..20];
        if tail
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            let end_ok = rest.get(20).is_none_or(|b| !is_ident_byte(*b));
            if end_ok {
                return Some(("aws_access_key", 20));
            }
        }
    }
    for prefix in [
        b"ghp_".as_slice(),
        b"gho_".as_slice(),
        b"ghs_".as_slice(),
        b"ghu_".as_slice(),
        b"ghr_".as_slice(),
    ] {
        if rest.starts_with(prefix) {
            let len = take_while(rest, prefix.len(), is_token_body_byte);
            if len >= prefix.len() + 20 {
                return Some(("github_token", len));
            }
        }
    }
    if rest.starts_with(b"github_pat_") {
        let len = take_while(rest, 11, is_token_body_byte);
        if len >= 31 {
            return Some(("github_pat", len));
        }
    }
    if rest.starts_with(b"sk-") {
        let len = take_while(rest, 3, |b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
        });
        if len >= 23 {
            return Some(("provider_sk_key", len));
        }
    }
    if rest.starts_with(b"AIza") && rest.len() >= 39 {
        let len = take_while(rest, 4, |b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
        });
        if len == 39 {
            return Some(("google_api_key", 39));
        }
    }
    None
}

fn scan_bearer_and_jwt(text: &str, hits: &mut Vec<RedactionHit>) {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = lower.get(pos..).and_then(|s| s.find("bearer ")) {
        let start = pos + rel + 7;
        let Some(rest) = bytes.get(start..) else {
            break;
        };
        let len = take_while(rest, 0, |b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b'+' | b'/' | b'=')
        });
        if len >= 12 && !is_placeholder(&bytes[start..start + len]) {
            hits.push(RedactionHit {
                rule: "bearer_token",
                raw_span: start..start + len,
            });
        }
        pos = start + len.max(1);
    }

    // JWT: three base64url segments starting with "eyJ".
    let mut i = 0usize;
    while let Some(rel) = text.get(i..).and_then(|s| s.find("eyJ")) {
        let start = i + rel;
        let at_boundary = start == 0 || !is_ident_byte(bytes[start - 1]);
        if !at_boundary {
            i = start + 3;
            continue;
        }
        let Some(rest) = bytes.get(start..) else {
            break;
        };
        let len = take_while(rest, 0, |b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
        });
        let candidate = &rest[..len];
        let dot_count = candidate.iter().filter(|b| **b == b'.').count();
        if dot_count == 2 && len >= 30 {
            let mut parts = candidate.split(|b| *b == b'.');
            let ok = parts.next().is_some_and(|p| p.len() >= 8)
                && parts.next().is_some_and(|p| p.len() >= 8)
                && parts.next().is_some_and(|p| p.len() >= 8);
            if ok {
                hits.push(RedactionHit {
                    rule: "jwt_token",
                    raw_span: start..start + len,
                });
                i = start + len;
                continue;
            }
        }
        i = start + 3;
    }
}

fn scan_generic_assignments(text: &str, hits: &mut Vec<RedactionHit>) {
    const KEYS: &[&str] = &[
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "password",
        "passwd",
        "secret",
        "token",
    ];
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    for &key in KEYS {
        let mut pos = 0usize;
        while let Some(rel) = lower.get(pos..).and_then(|s| s.find(key)) {
            let kstart = pos + rel;
            let kend = kstart + key.len();
            pos = kend;
            if kstart > 0 && bytes[kstart - 1].is_ascii_alphanumeric() {
                continue;
            }
            if bytes.get(kend).is_some_and(|b| b.is_ascii_alphanumeric()) {
                continue;
            }
            let mut idx = kend;
            // Allow optional closing quote on JSON keys (e.g. `"api_key": "..."`).
            if matches!(bytes.get(idx), Some(b'"' | b'\'')) {
                idx += 1;
            }
            while matches!(bytes.get(idx), Some(b' ' | b'\t')) {
                idx += 1;
            }
            if !matches!(bytes.get(idx), Some(b'=' | b':')) {
                continue;
            }
            idx += 1;
            while matches!(bytes.get(idx), Some(b' ' | b'\t')) {
                idx += 1;
            }
            let quote = match bytes.get(idx) {
                Some(q @ (b'"' | b'\'')) => {
                    idx += 1;
                    Some(*q)
                }
                _ => None,
            };
            let vstart = idx;
            let vend = if let Some(q) = quote {
                let mut e = vstart;
                while let Some(&b) = bytes.get(e) {
                    if b == q || b == b'\n' || b == b'\r' {
                        break;
                    }
                    e += 1;
                }
                e
            } else {
                let Some(rest) = bytes.get(vstart..) else {
                    continue;
                };
                vstart
                    + take_while(rest, 0, |b| {
                        !matches!(
                            b,
                            b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' | b')' | b'}' | b']'
                        )
                    })
            };
            if vend >= vstart + 6 && !is_placeholder(&bytes[vstart..vend]) {
                hits.push(RedactionHit {
                    rule: "generic_secret_assignment",
                    raw_span: vstart..vend,
                });
            }
        }
    }
}

fn scan_high_entropy(text: &str, threshold: f64, min_len: usize, hits: &mut Vec<RedactionHit>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_entropy_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_entropy_byte(bytes[i]) {
            i += 1;
        }
        let tok = &bytes[start..i];
        if tok.len() < min_len || tok.len() > 512 {
            continue;
        }
        // False-positive guards: SHA-256 hex digests, Git commit SHAs, UUIDs, placeholders.
        if is_hex_digest(tok) || is_uuid(tok) || is_placeholder(tok) {
            continue;
        }
        // Require at least 3 character classes to avoid flagging snake_case identifiers or prose URLs.
        if char_class_count(tok) < 3 {
            continue;
        }
        if shannon_entropy(tok) >= threshold {
            hits.push(RedactionHit {
                rule: "high_entropy_token",
                raw_span: start..i,
            });
        }
    }
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for c in counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn char_class_count(bytes: &[u8]) -> u8 {
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut sym = false;
    for &b in bytes {
        if b.is_ascii_lowercase() {
            lower = true;
        } else if b.is_ascii_uppercase() {
            upper = true;
        } else if b.is_ascii_digit() {
            digit = true;
        } else {
            sym = true;
        }
    }
    u8::from(lower) + u8::from(upper) + u8::from(digit) + u8::from(sym)
}

fn is_hex_digest(bytes: &[u8]) -> bool {
    (bytes.len() == 40 || bytes.len() == 64)
        && bytes
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f' | b'A'..=b'F'))
}

fn is_uuid(bytes: &[u8]) -> bool {
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(idx, &b)| {
        if matches!(idx, 8 | 13 | 18 | 23) {
            b == b'-'
        } else {
            b.is_ascii_hexdigit()
        }
    })
}

fn is_placeholder(bytes: &[u8]) -> bool {
    bytes.starts_with(b"[REDACTED")
        || (bytes.starts_with(b"${") && bytes.ends_with(b"}"))
        || (bytes.starts_with(b"<") && bytes.ends_with(b">"))
        || bytes.eq_ignore_ascii_case(b"changeme")
        || bytes.eq_ignore_ascii_case(b"example")
}

fn take_while(slice: &[u8], start: usize, pred: impl Fn(u8) -> bool) -> usize {
    let mut idx = start;
    while let Some(&b) = slice.get(idx) {
        if pred(b) {
            idx += 1;
        } else {
            break;
        }
    }
    idx
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn is_token_body_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn is_entropy_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
}
