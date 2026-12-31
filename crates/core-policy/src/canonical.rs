//! Strict JSON parser, RFC 8785 (JCS) serializer, SHA-256 helper, and domain codecs
//! (`docs/Architecture.md` v3.1 §9.1–§9.2).
//!
//! Enforces:
//! - Rejects duplicate object keys.
//! - Rejects floating-point numbers (`.` / `e` / `E` / `-0`).
//! - Rejects integers outside `[-9007199254740991, 9007199254740991]`.
//! - Rejects lone UTF-16 surrogates and invalid UTF-8 / control characters.
//! - Rejects unknown object fields for the selected schema version.
//! - Sorts object keys by UTF-16 code units per RFC 8785 §3.2.3.
//! - Sorts set-like collections deterministically while preserving ordered arrays (X-08).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use crate::coverage::{CoverageCheck, CoverageIssue, CoverageReport};
use crate::error::PolicyError;
use crate::fsm::{BaseAssessmentSnapshot, TransitionEffect};
use crate::ports::{SealEnvelope, StoredTransition};
use crate::types::{
    ArtifactId, ArtifactKind, ArtifactRecord, AssertionResult, AttemptId, BaseAssessment,
    BundleMitigation, BundleObligation, BundlePatch, CandidateId, Caveat, CheckResult,
    ComparisonId, CompletionStatus, CoverageStatus, DecisionRuleId, DependencyRecord,
    DependencyTreatment, EVIDENCE_BUNDLE_SCHEMA_V3_1, EventId, EvidenceBundle, Fact, FactClaim,
    FactStatus, FinalVerdict, GitCommitSha, IncidentCode, MitigationStatus, NonEmptyString,
    ObligationKind, OpaqueSymbolId, PatchStatus, PolicyVersion, ProofOrigin, Provenance, Relevance,
    RemediationAdvice, RepoId, Reproducibility, RunRecord, SafeJsonInt, Seal, Sha256Digest,
    SourceType, TargetResolution, TestRecord, TestStatus, TrustLevel, UncertaintyCode,
    UncertaintyReason, VerdictSubject,
};

const MAX_NESTING_DEPTH: usize = 64;

/// Strict JSON value tree without floating-point representation (§9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JcsValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// JSON safe integer (`[-9007199254740991, 9007199254740991]`).
    Int(SafeJsonInt),
    /// Valid Unicode scalar string.
    String(String),
    /// Ordered JSON array (order MUST be preserved by JCS).
    Array(Vec<Self>),
    /// JSON object with unique keys.
    Object(BTreeMap<String, Self>),
}

/// Computes lowercase 64-hex SHA-256 digest of `bytes`.
pub fn sha256_digest(bytes: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let raw = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in raw {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        hex.push(HEX[usize::from(b >> 4)] as char);
        hex.push(HEX[usize::from(b & 0x0f)] as char);
    }
    // `hex` is guaranteed to be exactly 64 lowercase ASCII hex digits.
    match Sha256Digest::parse(hex) {
        Ok(d) => d,
        Err(_) => unreachable!("SHA-256 formatter always outputs 64 lowercase hex characters"),
    }
}

/// Parses strict JSON enforcing UTF-8, byte limit, depth limit, no duplicates, no floats,
/// safe integer range, and valid Unicode escapes.
pub fn parse_strict_json(bytes: &[u8], max_bytes: usize) -> Result<JcsValue, PolicyError> {
    if bytes.len() > max_bytes {
        return Err(PolicyError::InvalidCanonicalJson(format!(
            "payload size {} exceeds limit {}",
            bytes.len(),
            max_bytes
        )));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| PolicyError::InvalidCanonicalJson(format!("invalid UTF-8: {e}")))?;
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(PolicyError::InvalidCanonicalJson(
            "unexpected trailing content".into(),
        ));
    }
    Ok(value)
}

/// Serializes a [`JcsValue`] to canonical RFC 8785 (JCS) UTF-8 bytes.
pub fn to_jcs_bytes(value: &JcsValue) -> Vec<u8> {
    let mut out = Vec::new();
    write_jcs(value, &mut out);
    out
}

fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn write_jcs(value: &JcsValue, out: &mut Vec<u8>) {
    match value {
        JcsValue::Null => out.extend_from_slice(b"null"),
        JcsValue::Bool(true) => out.extend_from_slice(b"true"),
        JcsValue::Bool(false) => out.extend_from_slice(b"false"),
        JcsValue::Int(n) => out.extend_from_slice(n.get().to_string().as_bytes()),
        JcsValue::String(s) => write_jcs_string(s, out),
        JcsValue::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs(item, out);
            }
            out.push(b']');
        }
        JcsValue::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| cmp_utf16(a, b));
            out.push(b'{');
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_string(key, out);
                out.push(b':');
                if let Some(val) = map.get(key) {
                    write_jcs(val, out);
                }
            }
            out.push(b'}');
        }
    }
}

fn write_jcs_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend_from_slice(b"\\u00");
                out.push(HEX[((code >> 4) & 0x0f) as usize]);
                out.push(HEX[(code & 0x0f) as usize]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), PolicyError> {
        match self.next() {
            Some(b) if b == expected => Ok(()),
            _ => Err(PolicyError::InvalidCanonicalJson(format!(
                "expected '{}' at byte {}",
                expected as char, self.pos
            ))),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JcsValue) -> Result<JcsValue, PolicyError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(PolicyError::InvalidCanonicalJson(format!(
                "invalid literal at byte {}",
                self.pos
            )))
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JcsValue, PolicyError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(PolicyError::InvalidCanonicalJson(
                "nesting depth exceeded".into(),
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_literal(b"null", JcsValue::Null),
            Some(b't') => self.parse_literal(b"true", JcsValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JcsValue::Bool(false)),
            Some(b'"') => self.parse_string().map(JcsValue::String),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            _ => Err(PolicyError::InvalidCanonicalJson(format!(
                "unexpected token at byte {}",
                self.pos
            ))),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JcsValue, PolicyError> {
        self.expect_byte(b'[')?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JcsValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => return Ok(JcsValue::Array(items)),
                _ => {
                    return Err(PolicyError::InvalidCanonicalJson(
                        "expected ',' or ']' in array".into(),
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JcsValue, PolicyError> {
        self.expect_byte(b'{')?;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JcsValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(PolicyError::InvalidCanonicalJson(
                    "expected string object key".into(),
                ));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect_byte(b':')?;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(PolicyError::InvalidCanonicalJson(format!(
                    "duplicate object key: {key:?}"
                )));
            }
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JcsValue::Object(map)),
                _ => {
                    return Err(PolicyError::InvalidCanonicalJson(
                        "expected ',' or '}' in object".into(),
                    ));
                }
            }
        }
    }

    fn parse_int(&mut self) -> Result<JcsValue, PolicyError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(PolicyError::InvalidCanonicalJson(
                        "leading zero in integer".into(),
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(PolicyError::InvalidCanonicalJson(
                    "invalid number token".into(),
                ));
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(PolicyError::InvalidCanonicalJson(
                "floating-point numbers are forbidden by Lynceus JCS profile".into(),
            ));
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| PolicyError::InvalidCanonicalJson("invalid number slice".into()))?;
        let text = std::str::from_utf8(slice)
            .map_err(|e| PolicyError::InvalidCanonicalJson(e.to_string()))?;
        if text == "-0" {
            return Err(PolicyError::InvalidCanonicalJson(
                "negative zero is forbidden".into(),
            ));
        }
        let raw = text
            .parse::<i64>()
            .map_err(|_| PolicyError::InvalidCanonicalJson(format!("integer overflow: {text}")))?;
        Ok(JcsValue::Int(SafeJsonInt::parse(raw)?))
    }

    fn parse_string(&mut self) -> Result<String, PolicyError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(out),
                b'\\' => match self.next() {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'/') => out.push('/'),
                    Some(b'b') => out.push('\u{08}'),
                    Some(b'f') => out.push('\u{0c}'),
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(b'u') => {
                        let unit = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&unit) {
                            if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                                return Err(PolicyError::InvalidCanonicalJson(
                                    "lone high UTF-16 surrogate".into(),
                                ));
                            }
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(PolicyError::InvalidCanonicalJson(
                                    "invalid low UTF-16 surrogate".into(),
                                ));
                            }
                            let combined = 0x10000
                                + (((u32::from(unit) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(combined).ok_or_else(|| {
                                PolicyError::InvalidCanonicalJson(
                                    "invalid surrogate code point".into(),
                                )
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&unit) {
                            return Err(PolicyError::InvalidCanonicalJson(
                                "lone low UTF-16 surrogate".into(),
                            ));
                        } else {
                            let ch = char::from_u32(u32::from(unit)).ok_or_else(|| {
                                PolicyError::InvalidCanonicalJson("invalid unicode escape".into())
                            })?;
                            out.push(ch);
                        }
                    }
                    _ => {
                        return Err(PolicyError::InvalidCanonicalJson(
                            "invalid escape sequence".into(),
                        ));
                    }
                },
                c if c < 0x20 => {
                    return Err(PolicyError::InvalidCanonicalJson(
                        "unescaped control character in string".into(),
                    ));
                }
                c if c < 0x80 => out.push(c as char),
                first => {
                    // Validated UTF-8 input guarantees the remaining bytes belong to one scalar char.
                    let start = self.pos - 1;
                    let width = match first {
                        0xC2..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        0xF0..=0xF4 => 4,
                        _ => {
                            return Err(PolicyError::InvalidCanonicalJson(
                                "invalid UTF-8 lead byte".into(),
                            ));
                        }
                    };
                    let end = start + width;
                    let slice = self.bytes.get(start..end).ok_or_else(|| {
                        PolicyError::InvalidCanonicalJson("truncated UTF-8 sequence".into())
                    })?;
                    let ch_str = std::str::from_utf8(slice).map_err(|e| {
                        PolicyError::InvalidCanonicalJson(format!("invalid UTF-8: {e}"))
                    })?;
                    out.push_str(ch_str);
                    self.pos = end;
                }
            }
        }
        Err(PolicyError::InvalidCanonicalJson(
            "unterminated string".into(),
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, PolicyError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| PolicyError::InvalidCanonicalJson("truncated \\uXXXX escape".into()))?;
        self.pos += 4;
        let text = std::str::from_utf8(slice)
            .map_err(|_| PolicyError::InvalidCanonicalJson("invalid \\uXXXX escape".into()))?;
        u16::from_str_radix(text, 16)
            .map_err(|_| PolicyError::InvalidCanonicalJson(format!("invalid hex escape: {text}")))
    }
}

/// Validates a strict UTC RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`).
pub fn validate_rfc3339_utc(raw: &str) -> Result<(), PolicyError> {
    let b = raw.as_bytes();
    if b.len() < 20 || !raw.ends_with('Z') || b.get(10) != Some(&b'T') {
        return Err(PolicyError::InvalidTimestamp(raw.to_owned()));
    }
    if b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
    {
        return Err(PolicyError::InvalidTimestamp(raw.to_owned()));
    }
    let parse_u32 = |range: std::ops::Range<usize>| -> Result<u32, PolicyError> {
        let s = raw
            .get(range)
            .ok_or_else(|| PolicyError::InvalidTimestamp(raw.to_owned()))?;
        if !s.bytes().all(|c| c.is_ascii_digit()) {
            return Err(PolicyError::InvalidTimestamp(raw.to_owned()));
        }
        s.parse::<u32>()
            .map_err(|_| PolicyError::InvalidTimestamp(raw.to_owned()))
    };
    let year = parse_u32(0..4)?;
    let month = parse_u32(5..7)?;
    let day = parse_u32(8..10)?;
    let hour = parse_u32(11..13)?;
    let min = parse_u32(14..16)?;
    let sec = parse_u32(17..19)?;

    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(PolicyError::InvalidTimestamp(raw.to_owned())),
    };
    if day == 0 || day > max_day || hour > 23 || min > 59 || sec > 59 {
        return Err(PolicyError::InvalidTimestamp(raw.to_owned()));
    }
    if b.len() > 20 {
        if b.get(19) != Some(&b'.') {
            return Err(PolicyError::InvalidTimestamp(raw.to_owned()));
        }
        let frac = &b[20..b.len() - 1];
        if frac.is_empty() || frac.len() > 9 || !frac.iter().all(u8::is_ascii_digit) {
            return Err(PolicyError::InvalidTimestamp(raw.to_owned()));
        }
    }
    Ok(())
}

// --- Strict schema helpers ---

fn expect_object<'a>(
    val: &'a JcsValue,
    ctx: &str,
) -> Result<&'a BTreeMap<String, JcsValue>, PolicyError> {
    match val {
        JcsValue::Object(m) => Ok(m),
        _ => Err(PolicyError::InvalidSchema(format!(
            "{ctx}: expected object"
        ))),
    }
}

fn expect_exact_keys(
    obj: &BTreeMap<String, JcsValue>,
    ctx: &str,
    required: &[&str],
    optional: &[&str],
) -> Result<(), PolicyError> {
    for &req in required {
        if !obj.contains_key(req) {
            return Err(PolicyError::InvalidSchema(format!(
                "{ctx}: missing required field '{req}'"
            )));
        }
    }
    for key in obj.keys() {
        let k = key.as_str();
        if !required.contains(&k) && !optional.contains(&k) {
            return Err(PolicyError::InvalidSchema(format!(
                "{ctx}: unknown field '{k}'"
            )));
        }
    }
    Ok(())
}

fn req_val<'a>(
    obj: &'a BTreeMap<String, JcsValue>,
    ctx: &str,
    key: &str,
) -> Result<&'a JcsValue, PolicyError> {
    obj.get(key)
        .ok_or_else(|| PolicyError::InvalidSchema(format!("{ctx}: missing '{key}'")))
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, JcsValue>,
    ctx: &str,
    key: &str,
) -> Result<&'a str, PolicyError> {
    match req_val(obj, ctx, key)? {
        JcsValue::String(s) => Ok(s.as_str()),
        _ => Err(PolicyError::InvalidSchema(format!(
            "{ctx}.{key}: expected string"
        ))),
    }
}

fn opt_str<'a>(
    obj: &'a BTreeMap<String, JcsValue>,
    ctx: &str,
    key: &str,
) -> Result<Option<&'a str>, PolicyError> {
    match obj.get(key) {
        None | Some(JcsValue::Null) => Ok(None),
        Some(JcsValue::String(s)) => Ok(Some(s.as_str())),
        _ => Err(PolicyError::InvalidSchema(format!(
            "{ctx}.{key}: expected string or null"
        ))),
    }
}

fn req_bool(obj: &BTreeMap<String, JcsValue>, ctx: &str, key: &str) -> Result<bool, PolicyError> {
    match req_val(obj, ctx, key)? {
        JcsValue::Bool(b) => Ok(*b),
        _ => Err(PolicyError::InvalidSchema(format!(
            "{ctx}.{key}: expected bool"
        ))),
    }
}

fn req_u64(obj: &BTreeMap<String, JcsValue>, ctx: &str, key: &str) -> Result<u64, PolicyError> {
    match req_val(obj, ctx, key)? {
        JcsValue::Int(n) => u64::try_from(n.get()).map_err(|_| {
            PolicyError::InvalidSchema(format!("{ctx}.{key}: expected non-negative integer"))
        }),
        _ => Err(PolicyError::InvalidSchema(format!(
            "{ctx}.{key}: expected integer"
        ))),
    }
}

fn req_array<'a>(
    obj: &'a BTreeMap<String, JcsValue>,
    ctx: &str,
    key: &str,
) -> Result<&'a [JcsValue], PolicyError> {
    match req_val(obj, ctx, key)? {
        JcsValue::Array(a) => Ok(a.as_slice()),
        _ => Err(PolicyError::InvalidSchema(format!(
            "{ctx}.{key}: expected array"
        ))),
    }
}

fn int_val(n: u64) -> Result<JcsValue, PolicyError> {
    let i = i64::try_from(n).map_err(|_| PolicyError::IntegerOutOfSafeRange(i64::MAX))?;
    Ok(JcsValue::Int(SafeJsonInt::parse(i)?))
}

fn opt_str_val(v: Option<&str>) -> JcsValue {
    match v {
        Some(s) => JcsValue::String(s.to_owned()),
        None => JcsValue::Null,
    }
}

// --- Enum codecs ---

fn trust_to_str(t: TrustLevel) -> &'static str {
    match t {
        TrustLevel::UntrustedIntel => "UntrustedIntel",
        TrustLevel::UntrustedRepo => "UntrustedRepo",
        TrustLevel::UntrustedSandboxOutput => "UntrustedSandboxOutput",
        TrustLevel::UntrustedModel => "UntrustedModel",
    }
}

fn parse_trust(s: &str) -> Result<TrustLevel, PolicyError> {
    match s {
        "UntrustedIntel" => Ok(TrustLevel::UntrustedIntel),
        "UntrustedRepo" => Ok(TrustLevel::UntrustedRepo),
        "UntrustedSandboxOutput" => Ok(TrustLevel::UntrustedSandboxOutput),
        "UntrustedModel" => Ok(TrustLevel::UntrustedModel),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown TrustLevel: {s}"
        ))),
    }
}

fn source_type_to_str(t: SourceType) -> &'static str {
    match t {
        SourceType::Sarif => "Sarif",
        SourceType::Osv => "Osv",
        SourceType::Ghsa => "Ghsa",
        SourceType::AiFlow => "AiFlow",
    }
}

fn parse_source_type(s: &str) -> Result<SourceType, PolicyError> {
    match s {
        "Sarif" => Ok(SourceType::Sarif),
        "Osv" => Ok(SourceType::Osv),
        "Ghsa" => Ok(SourceType::Ghsa),
        "AiFlow" => Ok(SourceType::AiFlow),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown SourceType: {s}"
        ))),
    }
}

fn target_res_to_str(t: TargetResolution) -> &'static str {
    match t {
        TargetResolution::Resolved => "Resolved",
        TargetResolution::Missing => "Missing",
        TargetResolution::Ambiguous => "Ambiguous",
    }
}

fn parse_target_res(s: &str) -> Result<TargetResolution, PolicyError> {
    match s {
        "Resolved" => Ok(TargetResolution::Resolved),
        "Missing" => Ok(TargetResolution::Missing),
        "Ambiguous" => Ok(TargetResolution::Ambiguous),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown TargetResolution: {s}"
        ))),
    }
}

fn verdict_to_str(v: FinalVerdict) -> &'static str {
    match v {
        FinalVerdict::ConfirmedReachable => "ConfirmedReachable",
        FinalVerdict::DemonstratedImpact => "DemonstratedImpact",
        FinalVerdict::ValidatedFix => "ValidatedFix",
        FinalVerdict::DismissedUnreachable => "DismissedUnreachable",
        FinalVerdict::DismissedMitigated => "DismissedMitigated",
        FinalVerdict::NeedsHumanReview => "NeedsHumanReview",
    }
}

fn parse_verdict(s: &str) -> Result<FinalVerdict, PolicyError> {
    match s {
        "ConfirmedReachable" => Ok(FinalVerdict::ConfirmedReachable),
        "DemonstratedImpact" => Ok(FinalVerdict::DemonstratedImpact),
        "ValidatedFix" => Ok(FinalVerdict::ValidatedFix),
        "DismissedUnreachable" => Ok(FinalVerdict::DismissedUnreachable),
        "DismissedMitigated" => Ok(FinalVerdict::DismissedMitigated),
        "NeedsHumanReview" => Ok(FinalVerdict::NeedsHumanReview),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown FinalVerdict: {s}"
        ))),
    }
}

fn subject_to_str(s: VerdictSubject) -> &'static str {
    match s {
        VerdictSubject::Base => "Base",
        VerdictSubject::Patched => "Patched",
    }
}

fn parse_subject(s: &str) -> Result<VerdictSubject, PolicyError> {
    match s {
        "Base" => Ok(VerdictSubject::Base),
        "Patched" => Ok(VerdictSubject::Patched),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown VerdictSubject: {s}"
        ))),
    }
}

fn origin_to_str(o: ProofOrigin) -> &'static str {
    match o {
        ProofOrigin::None => "None",
        ProofOrigin::Static => "Static",
        ProofOrigin::RuntimeObserved => "RuntimeObserved",
        ProofOrigin::Both => "Both",
    }
}

fn parse_origin(s: &str) -> Result<ProofOrigin, PolicyError> {
    match s {
        "None" => Ok(ProofOrigin::None),
        "Static" => Ok(ProofOrigin::Static),
        "RuntimeObserved" => Ok(ProofOrigin::RuntimeObserved),
        "Both" => Ok(ProofOrigin::Both),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown ProofOrigin: {s}"
        ))),
    }
}

fn coverage_status_to_str(s: CoverageStatus) -> &'static str {
    match s {
        CoverageStatus::Incomplete => "Incomplete",
        CoverageStatus::Indeterminate => "Indeterminate",
        CoverageStatus::CompleteWithinScope => "CompleteWithinScope",
    }
}

fn parse_coverage_status(s: &str) -> Result<CoverageStatus, PolicyError> {
    match s {
        "Incomplete" => Ok(CoverageStatus::Incomplete),
        "Indeterminate" => Ok(CoverageStatus::Indeterminate),
        "CompleteWithinScope" => Ok(CoverageStatus::CompleteWithinScope),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown CoverageStatus: {s}"
        ))),
    }
}

fn check_result_to_str(r: CheckResult) -> &'static str {
    match r {
        CheckResult::Satisfied => "Satisfied",
        CheckResult::Failed => "Failed",
        CheckResult::Unknown => "Unknown",
        CheckResult::NotApplicable => "NotApplicable",
    }
}

fn parse_check_result(s: &str) -> Result<CheckResult, PolicyError> {
    match s {
        "Satisfied" => Ok(CheckResult::Satisfied),
        "Failed" => Ok(CheckResult::Failed),
        "Unknown" => Ok(CheckResult::Unknown),
        "NotApplicable" => Ok(CheckResult::NotApplicable),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown CheckResult: {s}"
        ))),
    }
}

fn relevance_to_str(r: Relevance) -> &'static str {
    match r {
        Relevance::Relevant => "Relevant",
        Relevance::NotRelevant => "NotRelevant",
        Relevance::Unknown => "Unknown",
    }
}

fn parse_relevance(s: &str) -> Result<Relevance, PolicyError> {
    match s {
        "Relevant" => Ok(Relevance::Relevant),
        "NotRelevant" => Ok(Relevance::NotRelevant),
        "Unknown" => Ok(Relevance::Unknown),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown Relevance: {s}"
        ))),
    }
}

fn treatment_to_str(t: DependencyTreatment) -> &'static str {
    match t {
        DependencyTreatment::Analyzed => "Analyzed",
        DependencyTreatment::Modeled => "Modeled",
        DependencyTreatment::ExcludedWithProof => "ExcludedWithProof",
        DependencyTreatment::Unresolved => "Unresolved",
    }
}

fn parse_treatment(s: &str) -> Result<DependencyTreatment, PolicyError> {
    match s {
        "Analyzed" => Ok(DependencyTreatment::Analyzed),
        "Modeled" => Ok(DependencyTreatment::Modeled),
        "ExcludedWithProof" => Ok(DependencyTreatment::ExcludedWithProof),
        "Unresolved" => Ok(DependencyTreatment::Unresolved),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown DependencyTreatment: {s}"
        ))),
    }
}

fn obligation_to_str(o: ObligationKind) -> &'static str {
    match o {
        ObligationKind::FilesAndConfigurations => "FilesAndConfigurations",
        ObligationKind::EntryPoints => "EntryPoints",
        ObligationKind::Dependencies => "Dependencies",
        ObligationKind::Resolution => "Resolution",
        ObligationKind::IndirectCalls => "IndirectCalls",
        ObligationKind::GraphClosure => "GraphClosure",
        ObligationKind::DataflowAndAliases => "DataflowAndAliases",
    }
}

fn parse_obligation(s: &str) -> Result<ObligationKind, PolicyError> {
    match s {
        "FilesAndConfigurations" => Ok(ObligationKind::FilesAndConfigurations),
        "EntryPoints" => Ok(ObligationKind::EntryPoints),
        "Dependencies" => Ok(ObligationKind::Dependencies),
        "Resolution" => Ok(ObligationKind::Resolution),
        "IndirectCalls" => Ok(ObligationKind::IndirectCalls),
        "GraphClosure" => Ok(ObligationKind::GraphClosure),
        "DataflowAndAliases" => Ok(ObligationKind::DataflowAndAliases),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown ObligationKind: {s}"
        ))),
    }
}

fn mitigation_status_to_str(s: MitigationStatus) -> &'static str {
    match s {
        MitigationStatus::NotInvoked => "NotInvoked",
        MitigationStatus::Verified => "Verified",
        MitigationStatus::Refuted => "Refuted",
        MitigationStatus::Incomplete => "Incomplete",
    }
}

fn parse_mitigation_status(s: &str) -> Result<MitigationStatus, PolicyError> {
    match s {
        "NotInvoked" => Ok(MitigationStatus::NotInvoked),
        "Verified" => Ok(MitigationStatus::Verified),
        "Refuted" => Ok(MitigationStatus::Refuted),
        "Incomplete" => Ok(MitigationStatus::Incomplete),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown MitigationStatus: {s}"
        ))),
    }
}

fn patch_status_to_str(s: PatchStatus) -> &'static str {
    match s {
        PatchStatus::NotRequested => "NotRequested",
        PatchStatus::Unavailable => "Unavailable",
        PatchStatus::AttemptedUnvalidated => "AttemptedUnvalidated",
        PatchStatus::Validated => "Validated",
    }
}

fn parse_patch_status(s: &str) -> Result<PatchStatus, PolicyError> {
    match s {
        "NotRequested" => Ok(PatchStatus::NotRequested),
        "Unavailable" => Ok(PatchStatus::Unavailable),
        "AttemptedUnvalidated" => Ok(PatchStatus::AttemptedUnvalidated),
        "Validated" => Ok(PatchStatus::Validated),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown PatchStatus: {s}"
        ))),
    }
}

fn test_status_to_str(s: TestStatus) -> &'static str {
    match s {
        TestStatus::Pass => "Pass",
        TestStatus::Fail => "Fail",
        TestStatus::Inconclusive => "Inconclusive",
        TestStatus::NotRun => "NotRun",
        TestStatus::NotApplicable => "NotApplicable",
    }
}

fn parse_test_status(s: &str) -> Result<TestStatus, PolicyError> {
    match s {
        "Pass" => Ok(TestStatus::Pass),
        "Fail" => Ok(TestStatus::Fail),
        "Inconclusive" => Ok(TestStatus::Inconclusive),
        "NotRun" => Ok(TestStatus::NotRun),
        "NotApplicable" => Ok(TestStatus::NotApplicable),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown TestStatus: {s}"
        ))),
    }
}

fn repro_to_str(r: Reproducibility) -> &'static str {
    match r {
        Reproducibility::Reproducible => "Reproducible",
        Reproducibility::NonReproducible => "NonReproducible",
    }
}

fn parse_repro(s: &str) -> Result<Reproducibility, PolicyError> {
    match s {
        "Reproducible" => Ok(Reproducibility::Reproducible),
        "NonReproducible" => Ok(Reproducibility::NonReproducible),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown Reproducibility: {s}"
        ))),
    }
}

fn completion_to_str(c: CompletionStatus) -> &'static str {
    match c {
        CompletionStatus::Completed => "Completed",
        CompletionStatus::TimedOut => "TimedOut",
        CompletionStatus::Cancelled => "Cancelled",
        CompletionStatus::Crashed => "Crashed",
        CompletionStatus::InfraFailed => "InfraFailed",
    }
}

fn parse_completion(s: &str) -> Result<CompletionStatus, PolicyError> {
    match s {
        "Completed" => Ok(CompletionStatus::Completed),
        "TimedOut" => Ok(CompletionStatus::TimedOut),
        "Cancelled" => Ok(CompletionStatus::Cancelled),
        "Crashed" => Ok(CompletionStatus::Crashed),
        "InfraFailed" => Ok(CompletionStatus::InfraFailed),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown CompletionStatus: {s}"
        ))),
    }
}

fn assertion_to_str(a: AssertionResult) -> &'static str {
    match a {
        AssertionResult::Pass => "Pass",
        AssertionResult::Fail => "Fail",
        AssertionResult::Inconclusive => "Inconclusive",
    }
}

fn parse_assertion(s: &str) -> Result<AssertionResult, PolicyError> {
    match s {
        "Pass" => Ok(AssertionResult::Pass),
        "Fail" => Ok(AssertionResult::Fail),
        "Inconclusive" => Ok(AssertionResult::Inconclusive),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown AssertionResult: {s}"
        ))),
    }
}

fn incident_to_str(c: IncidentCode) -> &'static str {
    match c {
        IncidentCode::Cancelled => "Cancelled",
        IncidentCode::Timeout => "Timeout",
        IncidentCode::BudgetExhausted => "BudgetExhausted",
        IncidentCode::IsolationCheckFailed => "IsolationCheckFailed",
        IncidentCode::CircuitBreakerOpen => "CircuitBreakerOpen",
        IncidentCode::InfraError => "InfraError",
        IncidentCode::ModelOutputInvalid => "ModelOutputInvalid",
        IncidentCode::Interrupted => "Interrupted",
    }
}

fn parse_incident(s: &str) -> Result<IncidentCode, PolicyError> {
    match s {
        "Cancelled" => Ok(IncidentCode::Cancelled),
        "Timeout" => Ok(IncidentCode::Timeout),
        "BudgetExhausted" => Ok(IncidentCode::BudgetExhausted),
        "IsolationCheckFailed" => Ok(IncidentCode::IsolationCheckFailed),
        "CircuitBreakerOpen" => Ok(IncidentCode::CircuitBreakerOpen),
        "InfraError" => Ok(IncidentCode::InfraError),
        "ModelOutputInvalid" => Ok(IncidentCode::ModelOutputInvalid),
        "Interrupted" => Ok(IncidentCode::Interrupted),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown IncidentCode: {s}"
        ))),
    }
}

fn uncertainty_to_str(c: UncertaintyCode) -> &'static str {
    match c {
        UncertaintyCode::CoverageGap => "CoverageGap",
        UncertaintyCode::TargetUnresolved => "TargetUnresolved",
        UncertaintyCode::MitigationIncomplete => "MitigationIncomplete",
        UncertaintyCode::ConflictingEvidence => "ConflictingEvidence",
        UncertaintyCode::UnverifiedClaim => "UnverifiedClaim",
        UncertaintyCode::ModelOutputInvalid => "ModelOutputInvalid",
        UncertaintyCode::InfraError => "InfraError",
        UncertaintyCode::Timeout => "Timeout",
        UncertaintyCode::BudgetExhausted => "BudgetExhausted",
        UncertaintyCode::Cancelled => "Cancelled",
        UncertaintyCode::InconclusiveObservation => "InconclusiveObservation",
        UncertaintyCode::FixUnvalidated => "FixUnvalidated",
    }
}

fn parse_uncertainty(s: &str) -> Result<UncertaintyCode, PolicyError> {
    match s {
        "CoverageGap" => Ok(UncertaintyCode::CoverageGap),
        "TargetUnresolved" => Ok(UncertaintyCode::TargetUnresolved),
        "MitigationIncomplete" => Ok(UncertaintyCode::MitigationIncomplete),
        "ConflictingEvidence" => Ok(UncertaintyCode::ConflictingEvidence),
        "UnverifiedClaim" => Ok(UncertaintyCode::UnverifiedClaim),
        "ModelOutputInvalid" => Ok(UncertaintyCode::ModelOutputInvalid),
        "InfraError" => Ok(UncertaintyCode::InfraError),
        "Timeout" => Ok(UncertaintyCode::Timeout),
        "BudgetExhausted" => Ok(UncertaintyCode::BudgetExhausted),
        "Cancelled" => Ok(UncertaintyCode::Cancelled),
        "InconclusiveObservation" => Ok(UncertaintyCode::InconclusiveObservation),
        "FixUnvalidated" => Ok(UncertaintyCode::FixUnvalidated),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown UncertaintyCode: {s}"
        ))),
    }
}

fn claim_to_str(c: FactClaim) -> &'static str {
    match c {
        FactClaim::StaticReachableWitness => "StaticReachableWitness",
        FactClaim::StaticAbsenceProof => "StaticAbsenceProof",
        FactClaim::RuntimeReachable => "RuntimeReachable",
        FactClaim::RuntimeImpact => "RuntimeImpact",
        FactClaim::MitigationControlVerified => "MitigationControlVerified",
        FactClaim::AttributionDisputed => "AttributionDisputed",
    }
}

fn parse_claim(s: &str) -> Result<FactClaim, PolicyError> {
    match s {
        "StaticReachableWitness" => Ok(FactClaim::StaticReachableWitness),
        "StaticAbsenceProof" => Ok(FactClaim::StaticAbsenceProof),
        "RuntimeReachable" => Ok(FactClaim::RuntimeReachable),
        "RuntimeImpact" => Ok(FactClaim::RuntimeImpact),
        "MitigationControlVerified" => Ok(FactClaim::MitigationControlVerified),
        "AttributionDisputed" => Ok(FactClaim::AttributionDisputed),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown FactClaim: {s}"
        ))),
    }
}

fn fact_status_to_str(s: FactStatus) -> &'static str {
    match s {
        FactStatus::Admissible => "Admissible",
        FactStatus::Excluded => "Excluded",
    }
}

fn parse_fact_status(s: &str) -> Result<FactStatus, PolicyError> {
    match s {
        "Admissible" => Ok(FactStatus::Admissible),
        "Excluded" => Ok(FactStatus::Excluded),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown FactStatus: {s}"
        ))),
    }
}

fn artifact_kind_to_str(k: ArtifactKind) -> &'static str {
    match k {
        ArtifactKind::CoverageReport => "CoverageReport",
        ArtifactKind::StaticEvidence => "StaticEvidence",
        ArtifactKind::RunRecord => "RunRecord",
        ArtifactKind::PatchDiff => "PatchDiff",
        ArtifactKind::BundleManifest => "BundleManifest",
        ArtifactKind::SealEnvelope => "SealEnvelope",
        ArtifactKind::RemediationGuidance => "RemediationGuidance",
        ArtifactKind::TransitionPrefix => "TransitionPrefix",
    }
}

fn parse_artifact_kind(s: &str) -> Result<ArtifactKind, PolicyError> {
    match s {
        "CoverageReport" => Ok(ArtifactKind::CoverageReport),
        "StaticEvidence" => Ok(ArtifactKind::StaticEvidence),
        "RunRecord" => Ok(ArtifactKind::RunRecord),
        "PatchDiff" => Ok(ArtifactKind::PatchDiff),
        "BundleManifest" => Ok(ArtifactKind::BundleManifest),
        "SealEnvelope" => Ok(ArtifactKind::SealEnvelope),
        "RemediationGuidance" => Ok(ArtifactKind::RemediationGuidance),
        "TransitionPrefix" => Ok(ArtifactKind::TransitionPrefix),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown ArtifactKind: {s}"
        ))),
    }
}

// --- Provenance codec ---

/// Encodes [`Provenance`] to canonical [`JcsValue`] (sorted unique `origins` and `parent_refs`).
pub fn provenance_to_jcs(p: &Provenance) -> JcsValue {
    let mut m = BTreeMap::new();
    m.insert(
        "origins".into(),
        JcsValue::Array(
            p.origins()
                .iter()
                .map(|t| JcsValue::String(trust_to_str(*t).into()))
                .collect(),
        ),
    );
    m.insert(
        "parent_refs".into(),
        JcsValue::Array(
            p.parent_refs()
                .iter()
                .map(|id| JcsValue::String(id.as_str().into()))
                .collect(),
        ),
    );
    m.insert(
        "transform_id".into(),
        JcsValue::String(p.transform_id().as_str().into()),
    );
    m.insert(
        "transform_version".into(),
        JcsValue::String(p.transform_version().as_str().into()),
    );
    JcsValue::Object(m)
}

/// Decodes [`Provenance`] strictly rejecting unknown fields.
pub fn provenance_from_jcs(val: &JcsValue) -> Result<Provenance, PolicyError> {
    let obj = expect_object(val, "provenance")?;
    expect_exact_keys(
        obj,
        "provenance",
        &[
            "origins",
            "parent_refs",
            "transform_id",
            "transform_version",
        ],
        &[],
    )?;
    let mut origins = BTreeSet::new();
    for item in req_array(obj, "provenance", "origins")? {
        match item {
            JcsValue::String(s) => {
                origins.insert(parse_trust(s)?);
            }
            _ => {
                return Err(PolicyError::InvalidSchema(
                    "provenance.origins: expected string".into(),
                ));
            }
        }
    }
    let mut parent_refs = BTreeSet::new();
    for item in req_array(obj, "provenance", "parent_refs")? {
        match item {
            JcsValue::String(s) => {
                parent_refs.insert(ArtifactId::parse(s.as_str())?);
            }
            _ => {
                return Err(PolicyError::InvalidSchema(
                    "provenance.parent_refs: expected string".into(),
                ));
            }
        }
    }
    Ok(Provenance::new(
        origins,
        parent_refs,
        NonEmptyString::parse(req_str(obj, "provenance", "transform_id")?)?,
        NonEmptyString::parse(req_str(obj, "provenance", "transform_version")?)?,
    ))
}

// --- CoverageReport codec ---

/// Encodes [`CoverageReport`] canonically as RFC 8785 JCS bytes (preserving check/dep/issue order).
pub fn encode_coverage_report(report: &CoverageReport) -> Result<Vec<u8>, PolicyError> {
    let mut m = BTreeMap::new();
    m.insert(
        "report_id".into(),
        JcsValue::String(report.report_id.as_str().into()),
    );
    m.insert(
        "entry_inventory_verified".into(),
        JcsValue::Bool(report.entry_inventory_verified),
    );
    m.insert("partial".into(), JcsValue::Bool(report.partial));
    m.insert(
        "checks".into(),
        JcsValue::Array(
            report
                .checks
                .iter()
                .map(|c| {
                    let mut cm = BTreeMap::new();
                    cm.insert(
                        "obligation".into(),
                        JcsValue::String(obligation_to_str(c.obligation).into()),
                    );
                    cm.insert(
                        "subject_id".into(),
                        JcsValue::String(c.subject_id.as_str().into()),
                    );
                    cm.insert(
                        "result".into(),
                        JcsValue::String(check_result_to_str(c.result).into()),
                    );
                    cm.insert(
                        "relevance".into(),
                        JcsValue::String(relevance_to_str(c.relevance).into()),
                    );
                    let mut refs: BTreeSet<&str> =
                        c.evidence_refs.iter().map(ArtifactId::as_str).collect();
                    cm.insert(
                        "evidence_refs".into(),
                        JcsValue::Array(
                            refs.drain_all()
                                .into_iter()
                                .map(|s: &str| JcsValue::String(s.into()))
                                .collect(),
                        ),
                    );
                    cm.insert(
                        "reason".into(),
                        opt_str_val(c.reason.as_ref().map(NonEmptyString::as_str)),
                    );
                    JcsValue::Object(cm)
                })
                .collect(),
        ),
    );
    m.insert(
        "dependencies".into(),
        JcsValue::Array(
            report
                .dependencies
                .iter()
                .map(|d| {
                    let mut dm = BTreeMap::new();
                    dm.insert("id".into(), JcsValue::String(d.id.as_str().into()));
                    dm.insert(
                        "relevance".into(),
                        JcsValue::String(relevance_to_str(d.relevance).into()),
                    );
                    dm.insert(
                        "treatment".into(),
                        JcsValue::String(treatment_to_str(d.treatment).into()),
                    );
                    dm.insert(
                        "evidence_ref".into(),
                        opt_str_val(d.evidence_ref.as_ref().map(ArtifactId::as_str)),
                    );
                    JcsValue::Object(dm)
                })
                .collect(),
        ),
    );
    m.insert(
        "issues".into(),
        JcsValue::Array(
            report
                .issues
                .iter()
                .map(|i| {
                    let mut im = BTreeMap::new();
                    im.insert("id".into(), JcsValue::String(i.id.as_str().into()));
                    im.insert(
                        "site_or_module".into(),
                        JcsValue::String(i.site_or_module.as_str().into()),
                    );
                    im.insert("is_failure".into(), JcsValue::Bool(i.is_failure));
                    im.insert(
                        "relevance".into(),
                        JcsValue::String(relevance_to_str(i.relevance).into()),
                    );
                    im.insert(
                        "justification_ref".into(),
                        opt_str_val(i.justification_ref.as_ref().map(ArtifactId::as_str)),
                    );
                    JcsValue::Object(im)
                })
                .collect(),
        ),
    );
    Ok(to_jcs_bytes(&JcsValue::Object(m)))
}

/// Strictly decodes [`CoverageReport`] from RFC 8785 JSON bytes.
pub fn decode_coverage_report(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<CoverageReport, PolicyError> {
    let val = parse_strict_json(bytes, max_bytes)?;
    let obj = expect_object(&val, "coverage_report")?;
    expect_exact_keys(
        obj,
        "coverage_report",
        &[
            "report_id",
            "entry_inventory_verified",
            "partial",
            "checks",
            "dependencies",
            "issues",
        ],
        &[],
    )?;
    let mut checks = Vec::new();
    for item in req_array(obj, "coverage_report", "checks")? {
        let co = expect_object(item, "coverage_check")?;
        expect_exact_keys(
            co,
            "coverage_check",
            &[
                "obligation",
                "subject_id",
                "result",
                "relevance",
                "evidence_refs",
            ],
            &["reason"],
        )?;
        let mut evidence_refs = Vec::new();
        for ev in req_array(co, "coverage_check", "evidence_refs")? {
            match ev {
                JcsValue::String(s) => evidence_refs.push(ArtifactId::parse(s.as_str())?),
                _ => {
                    return Err(PolicyError::InvalidSchema(
                        "coverage_check.evidence_refs: expected string".into(),
                    ));
                }
            }
        }
        checks.push(CoverageCheck {
            obligation: parse_obligation(req_str(co, "coverage_check", "obligation")?)?,
            subject_id: NonEmptyString::parse(req_str(co, "coverage_check", "subject_id")?)?,
            result: parse_check_result(req_str(co, "coverage_check", "result")?)?,
            relevance: parse_relevance(req_str(co, "coverage_check", "relevance")?)?,
            evidence_refs,
            reason: opt_str(co, "coverage_check", "reason")?
                .map(NonEmptyString::parse)
                .transpose()?,
        });
    }
    let mut dependencies = Vec::new();
    for item in req_array(obj, "coverage_report", "dependencies")? {
        let dp = expect_object(item, "dependency")?;
        expect_exact_keys(
            dp,
            "dependency",
            &["id", "relevance", "treatment"],
            &["evidence_ref"],
        )?;
        dependencies.push(DependencyRecord {
            id: NonEmptyString::parse(req_str(dp, "dependency", "id")?)?,
            relevance: parse_relevance(req_str(dp, "dependency", "relevance")?)?,
            treatment: parse_treatment(req_str(dp, "dependency", "treatment")?)?,
            evidence_ref: opt_str(dp, "dependency", "evidence_ref")?
                .map(ArtifactId::parse)
                .transpose()?,
        });
    }
    let mut issues = Vec::new();
    for item in req_array(obj, "coverage_report", "issues")? {
        let io = expect_object(item, "issue")?;
        expect_exact_keys(
            io,
            "issue",
            &["id", "site_or_module", "is_failure", "relevance"],
            &["justification_ref"],
        )?;
        issues.push(CoverageIssue {
            id: NonEmptyString::parse(req_str(io, "issue", "id")?)?,
            site_or_module: NonEmptyString::parse(req_str(io, "issue", "site_or_module")?)?,
            is_failure: req_bool(io, "issue", "is_failure")?,
            relevance: parse_relevance(req_str(io, "issue", "relevance")?)?,
            justification_ref: opt_str(io, "issue", "justification_ref")?
                .map(ArtifactId::parse)
                .transpose()?,
        });
    }
    Ok(CoverageReport {
        report_id: NonEmptyString::parse(req_str(obj, "coverage_report", "report_id")?)?,
        entry_inventory_verified: req_bool(obj, "coverage_report", "entry_inventory_verified")?,
        checks,
        dependencies,
        issues,
        partial: req_bool(obj, "coverage_report", "partial")?,
    })
}

trait DrainAll<T> {
    fn drain_all(&mut self) -> Vec<T>;
}

impl<T: Ord> DrainAll<T> for BTreeSet<T> {
    fn drain_all(&mut self) -> Vec<T> {
        std::mem::take(self).into_iter().collect()
    }
}

// --- Seal & SealEnvelope codecs ---

/// Builds canonical JCS bytes of a [`SealEnvelope`] (without the detached `signature` field).
pub fn encode_seal_envelope_unsigned(env: &SealEnvelope) -> Result<Vec<u8>, PolicyError> {
    validate_rfc3339_utc(env.sealed_at_rfc3339.as_str())?;
    let mut m = BTreeMap::new();
    m.insert("domain".into(), JcsValue::String(env.domain.clone()));
    m.insert(
        "canonicalization_version".into(),
        JcsValue::String(env.canonicalization_version.clone()),
    );
    m.insert(
        "hash_algorithm".into(),
        JcsValue::String(env.hash_algorithm.clone()),
    );
    m.insert(
        "signature_algorithm".into(),
        JcsValue::String(env.signature_algorithm.clone()),
    );
    m.insert(
        "key_id".into(),
        JcsValue::String(env.key_id.as_str().into()),
    );
    m.insert(
        "sealed_at".into(),
        JcsValue::String(env.sealed_at_rfc3339.as_str().into()),
    );
    m.insert(
        "bundle_digest".into(),
        JcsValue::String(env.bundle_digest.as_str().into()),
    );
    Ok(to_jcs_bytes(&JcsValue::Object(m)))
}

/// Encodes a detached [`Seal`] as canonical RFC 8785 JSON bytes.
pub fn encode_seal(seal: &Seal) -> Result<Vec<u8>, PolicyError> {
    validate_rfc3339_utc(seal.sealed_at_rfc3339.as_str())?;
    let mut m = BTreeMap::new();
    m.insert("domain".into(), JcsValue::String(seal.domain.clone()));
    m.insert(
        "canonicalization_version".into(),
        JcsValue::String(seal.canonicalization_version.clone()),
    );
    m.insert(
        "hash_algorithm".into(),
        JcsValue::String(seal.hash_algorithm.clone()),
    );
    m.insert(
        "signature_algorithm".into(),
        JcsValue::String(seal.signature_algorithm.clone()),
    );
    m.insert(
        "key_id".into(),
        JcsValue::String(seal.key_id.as_str().into()),
    );
    m.insert(
        "sealed_at".into(),
        JcsValue::String(seal.sealed_at_rfc3339.as_str().into()),
    );
    m.insert(
        "bundle_digest".into(),
        JcsValue::String(seal.bundle_digest.as_str().into()),
    );
    m.insert(
        "signature".into(),
        JcsValue::String(seal.signature_b64.as_str().into()),
    );
    Ok(to_jcs_bytes(&JcsValue::Object(m)))
}

/// Strictly decodes a detached [`Seal`] from JSON bytes.
pub fn decode_seal(bytes: &[u8], max_bytes: usize) -> Result<Seal, PolicyError> {
    let val = parse_strict_json(bytes, max_bytes)?;
    let obj = expect_object(&val, "seal")?;
    expect_exact_keys(
        obj,
        "seal",
        &[
            "domain",
            "canonicalization_version",
            "hash_algorithm",
            "signature_algorithm",
            "key_id",
            "sealed_at",
            "bundle_digest",
            "signature",
        ],
        &[],
    )?;
    let sealed_at = req_str(obj, "seal", "sealed_at")?;
    validate_rfc3339_utc(sealed_at)?;
    Ok(Seal {
        domain: req_str(obj, "seal", "domain")?.to_owned(),
        canonicalization_version: req_str(obj, "seal", "canonicalization_version")?.to_owned(),
        hash_algorithm: req_str(obj, "seal", "hash_algorithm")?.to_owned(),
        signature_algorithm: req_str(obj, "seal", "signature_algorithm")?.to_owned(),
        key_id: NonEmptyString::parse(req_str(obj, "seal", "key_id")?)?,
        sealed_at_rfc3339: NonEmptyString::parse(sealed_at)?,
        bundle_digest: Sha256Digest::parse(req_str(obj, "seal", "bundle_digest")?)?,
        signature_b64: NonEmptyString::parse(req_str(obj, "seal", "signature")?)?,
    })
}

// --- Transition prefix codec (ordered array, NEVER sorted) ---

/// Serializes an ordered transition effect to canonical JSON string (for SQLite & prefix artifact).
pub fn encode_transition_effect(effect: &TransitionEffect) -> Result<String, PolicyError> {
    let val = transition_effect_to_jcs(effect);
    String::from_utf8(to_jcs_bytes(&val))
        .map_err(|e| PolicyError::InvalidCanonicalJson(e.to_string()))
}

/// Strictly decodes a [`TransitionEffect`] from canonical JSON string.
pub fn decode_transition_effect(raw: &str) -> Result<TransitionEffect, PolicyError> {
    let val = parse_strict_json(raw.as_bytes(), 64 * 1024)?;
    transition_effect_from_jcs(&val)
}

fn state_to_str(s: crate::fsm::PipelineState) -> &'static str {
    use crate::fsm::{PipelineState, SandboxPurpose};
    match s {
        PipelineState::Queued => "Queued",
        PipelineState::Analyzing => "Analyzing",
        PipelineState::UnknownCoverageGap => "UnknownCoverageGap",
        PipelineState::StaticReachable => "StaticReachable",
        PipelineState::Investigating => "Investigating",
        PipelineState::MitigationPendingVerification => "MitigationPendingVerification",
        PipelineState::LikelyReachable => "LikelyReachable",
        PipelineState::SandboxPending(SandboxPurpose::Reachability) => {
            "SandboxPending(Reachability)"
        }
        PipelineState::SandboxPending(SandboxPurpose::Mitigation) => "SandboxPending(Mitigation)",
        PipelineState::SandboxPending(SandboxPurpose::Fix) => "SandboxPending(Fix)",
        PipelineState::Deciding => "Deciding",
        PipelineState::Sealing => "Sealing",
        PipelineState::PublicationBlocked => "PublicationBlocked",
        PipelineState::Finalized => "Finalized",
        PipelineState::Aborted => "Aborted",
    }
}

pub(crate) fn state_name(s: crate::fsm::PipelineState) -> &'static str {
    state_to_str(s)
}

pub(crate) fn parse_state_name(s: &str) -> Result<crate::fsm::PipelineState, PolicyError> {
    use crate::fsm::{PipelineState, SandboxPurpose};
    match s {
        "Queued" => Ok(PipelineState::Queued),
        "Analyzing" => Ok(PipelineState::Analyzing),
        "UnknownCoverageGap" => Ok(PipelineState::UnknownCoverageGap),
        "StaticReachable" => Ok(PipelineState::StaticReachable),
        "Investigating" => Ok(PipelineState::Investigating),
        "MitigationPendingVerification" => Ok(PipelineState::MitigationPendingVerification),
        "LikelyReachable" => Ok(PipelineState::LikelyReachable),
        "SandboxPending(Reachability)" => {
            Ok(PipelineState::SandboxPending(SandboxPurpose::Reachability))
        }
        "SandboxPending(Mitigation)" => {
            Ok(PipelineState::SandboxPending(SandboxPurpose::Mitigation))
        }
        "SandboxPending(Fix)" => Ok(PipelineState::SandboxPending(SandboxPurpose::Fix)),
        "Deciding" => Ok(PipelineState::Deciding),
        "Sealing" => Ok(PipelineState::Sealing),
        "PublicationBlocked" => Ok(PipelineState::PublicationBlocked),
        "Finalized" => Ok(PipelineState::Finalized),
        "Aborted" => Ok(PipelineState::Aborted),
        _ => Err(PolicyError::InvalidSchema(format!(
            "unknown PipelineState: {s}"
        ))),
    }
}

pub(crate) fn base_snapshot_to_jcs(snap: &BaseAssessmentSnapshot) -> JcsValue {
    let mut m = BTreeMap::new();
    m.insert(
        "rule_id".into(),
        JcsValue::String(snap.rule_id.as_str().into()),
    );
    m.insert(
        "verdict".into(),
        JcsValue::String(verdict_to_str(snap.verdict).into()),
    );
    m.insert(
        "proof_origin".into(),
        JcsValue::String(origin_to_str(snap.proof_origin).into()),
    );
    JcsValue::Object(m)
}

pub(crate) fn base_snapshot_from_jcs(
    val: &JcsValue,
) -> Result<BaseAssessmentSnapshot, PolicyError> {
    let o = expect_object(val, "base_assessment_snapshot")?;
    expect_exact_keys(
        o,
        "base_assessment_snapshot",
        &["rule_id", "verdict", "proof_origin"],
        &[],
    )?;
    let rule_s = req_str(o, "base_assessment_snapshot", "rule_id")?;
    let rule_id = DecisionRuleId::from_policy_label(rule_s)
        .ok_or_else(|| PolicyError::InvalidSchema(format!("unknown rule_id: {rule_s}")))?;
    let verdict = parse_verdict(req_str(o, "base_assessment_snapshot", "verdict")?)?;
    let proof_origin = parse_origin(req_str(o, "base_assessment_snapshot", "proof_origin")?)?;
    validate_base_snapshot_tuple(rule_id, verdict, proof_origin)?;
    Ok(BaseAssessmentSnapshot {
        rule_id,
        verdict,
        proof_origin,
    })
}

fn validate_base_snapshot_tuple(
    rule_id: DecisionRuleId,
    verdict: FinalVerdict,
    proof_origin: ProofOrigin,
) -> Result<(), PolicyError> {
    if rule_id == DecisionRuleId::RFix || verdict == FinalVerdict::ValidatedFix {
        return Err(PolicyError::InvalidSchema(
            "BaseAssessmentSnapshot cannot be R-Fix or ValidatedFix".into(),
        ));
    }
    let valid = matches!(
        (rule_id, verdict, proof_origin),
        (
            DecisionRuleId::RConflict,
            FinalVerdict::NeedsHumanReview,
            ProofOrigin::None
        ) | (
            DecisionRuleId::RImpact,
            FinalVerdict::DemonstratedImpact,
            ProofOrigin::RuntimeObserved | ProofOrigin::Both
        ) | (
            DecisionRuleId::RMitigation,
            FinalVerdict::NeedsHumanReview,
            ProofOrigin::None
        ) | (
            DecisionRuleId::RProtected,
            FinalVerdict::DismissedMitigated,
            ProofOrigin::Both
        ) | (
            DecisionRuleId::RAbsence,
            FinalVerdict::DismissedUnreachable,
            ProofOrigin::Static
        ) | (
            DecisionRuleId::RReachable,
            FinalVerdict::ConfirmedReachable,
            ProofOrigin::Static | ProofOrigin::RuntimeObserved | ProofOrigin::Both
        ) | (
            DecisionRuleId::RDefault,
            FinalVerdict::NeedsHumanReview,
            ProofOrigin::None
        )
    );
    if !valid {
        return Err(PolicyError::InvalidSchema(
            "BaseAssessmentSnapshot rule_id/verdict/proof_origin mismatch".into(),
        ));
    }
    Ok(())
}

fn transition_effect_to_jcs(effect: &TransitionEffect) -> JcsValue {
    let mut m = BTreeMap::new();
    match effect {
        TransitionEffect::Moved { to } => {
            m.insert("kind".into(), JcsValue::String("Moved".into()));
            m.insert("to".into(), JcsValue::String(state_to_str(*to).into()));
        }
        TransitionEffect::SchedulingClosed { to } => {
            m.insert("kind".into(), JcsValue::String("SchedulingClosed".into()));
            m.insert("to".into(), JcsValue::String(state_to_str(*to).into()));
        }
        TransitionEffect::FixStarted { frozen_base } => {
            m.insert("kind".into(), JcsValue::String("FixStarted".into()));
            m.insert("frozen_base".into(), base_snapshot_to_jcs(frozen_base));
        }
        TransitionEffect::SealRetry { retry_count } => {
            m.insert("kind".into(), JcsValue::String("SealRetry".into()));
            m.insert(
                "retry_count".into(),
                JcsValue::Int(match SafeJsonInt::parse(i64::from(*retry_count)) {
                    Ok(v) => v,
                    Err(_) => unreachable!("u32 always fits in SafeJsonInt"),
                }),
            );
        }
        TransitionEffect::VerdictFinalized => {
            m.insert("kind".into(), JcsValue::String("VerdictFinalized".into()));
        }
        TransitionEffect::PublicationAborted => {
            m.insert("kind".into(), JcsValue::String("PublicationAborted".into()));
        }
    }
    JcsValue::Object(m)
}

fn transition_effect_from_jcs(val: &JcsValue) -> Result<TransitionEffect, PolicyError> {
    let o = expect_object(val, "transition_effect")?;
    match req_str(o, "transition_effect", "kind")? {
        "Moved" => {
            expect_exact_keys(o, "transition_effect", &["kind", "to"], &[])?;
            Ok(TransitionEffect::Moved {
                to: parse_state_name(req_str(o, "transition_effect", "to")?)?,
            })
        }
        "SchedulingClosed" => {
            expect_exact_keys(o, "transition_effect", &["kind", "to"], &[])?;
            Ok(TransitionEffect::SchedulingClosed {
                to: parse_state_name(req_str(o, "transition_effect", "to")?)?,
            })
        }
        "FixStarted" => {
            expect_exact_keys(o, "transition_effect", &["kind", "frozen_base"], &[])?;
            Ok(TransitionEffect::FixStarted {
                frozen_base: base_snapshot_from_jcs(req_val(
                    o,
                    "transition_effect",
                    "frozen_base",
                )?)?,
            })
        }
        "SealRetry" => {
            expect_exact_keys(o, "transition_effect", &["kind", "retry_count"], &[])?;
            let rc = u32::try_from(req_u64(o, "transition_effect", "retry_count")?)
                .map_err(|_| PolicyError::InvalidSchema("retry_count overflow".into()))?;
            Ok(TransitionEffect::SealRetry { retry_count: rc })
        }
        "VerdictFinalized" => {
            expect_exact_keys(o, "transition_effect", &["kind"], &[])?;
            Ok(TransitionEffect::VerdictFinalized)
        }
        "PublicationAborted" => {
            expect_exact_keys(o, "transition_effect", &["kind"], &[])?;
            Ok(TransitionEffect::PublicationAborted)
        }
        other => Err(PolicyError::InvalidSchema(format!(
            "unknown TransitionEffect kind: {other}"
        ))),
    }
}

/// Encodes ordered transitions prefix (`1..=frozen_seq`) preserving exact sequence order (X-08).
pub fn encode_transitions_prefix(transitions: &[StoredTransition]) -> Result<Vec<u8>, PolicyError> {
    let mut arr = Vec::with_capacity(transitions.len());
    for t in transitions {
        let mut m = BTreeMap::new();
        m.insert(
            "attempt_id".into(),
            JcsValue::String(t.attempt_id.as_str().into()),
        );
        m.insert("seq".into(), int_val(t.seq)?);
        m.insert(
            "event_id".into(),
            JcsValue::String(t.event_id.as_str().into()),
        );
        m.insert(
            "payload_digest".into(),
            JcsValue::String(t.payload_digest.as_str().into()),
        );
        m.insert("effect".into(), transition_effect_to_jcs(&t.effect));
        arr.push(JcsValue::Object(m));
    }
    Ok(to_jcs_bytes(&JcsValue::Array(arr)))
}

/// Strictly decodes an ordered transitions prefix artifact.
pub fn decode_transitions_prefix(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<Vec<StoredTransition>, PolicyError> {
    let val = parse_strict_json(bytes, max_bytes)?;
    let arr = match &val {
        JcsValue::Array(a) => a,
        _ => {
            return Err(PolicyError::InvalidSchema(
                "transitions_prefix: expected array".into(),
            ));
        }
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let o = expect_object(item, "transition")?;
        expect_exact_keys(
            o,
            "transition",
            &["attempt_id", "seq", "event_id", "payload_digest", "effect"],
            &[],
        )?;
        out.push(StoredTransition {
            attempt_id: AttemptId::parse(req_str(o, "transition", "attempt_id")?)?,
            seq: req_u64(o, "transition", "seq")?,
            event_id: EventId::parse(req_str(o, "transition", "event_id")?)?,
            payload_digest: Sha256Digest::parse(req_str(o, "transition", "payload_digest")?)?,
            effect: transition_effect_from_jcs(req_val(o, "transition", "effect")?)?,
        });
    }
    Ok(out)
}

// --- RunRecord, TestRecord, EvidenceBundle codecs ---

fn run_to_jcs(r: &RunRecord) -> JcsValue {
    let mut m = BTreeMap::new();
    m.insert("run_id".into(), JcsValue::String(r.run_id.as_str().into()));
    m.insert(
        "comparison_id".into(),
        opt_str_val(r.comparison_id.as_ref().map(ComparisonId::as_str)),
    );
    m.insert(
        "subject".into(),
        JcsValue::String(subject_to_str(r.subject).into()),
    );
    m.insert(
        "tree_digest".into(),
        JcsValue::String(r.tree_digest.as_str().into()),
    );
    m.insert(
        "patch_digest".into(),
        opt_str_val(r.patch_digest.as_ref().map(Sha256Digest::as_str)),
    );
    m.insert(
        "test_digest".into(),
        JcsValue::String(r.test_digest.as_str().into()),
    );
    m.insert(
        "stimulus_digest".into(),
        JcsValue::String(r.stimulus_digest.as_str().into()),
    );
    m.insert(
        "oracle_digest".into(),
        JcsValue::String(r.oracle_digest.as_str().into()),
    );
    m.insert(
        "environment_digest".into(),
        JcsValue::String(r.environment_digest.as_str().into()),
    );
    m.insert(
        "reproducibility".into(),
        JcsValue::String(repro_to_str(r.reproducibility).into()),
    );
    m.insert(
        "completion".into(),
        JcsValue::String(completion_to_str(r.completion).into()),
    );
    m.insert(
        "assertion_result".into(),
        JcsValue::String(assertion_to_str(r.assertion_result).into()),
    );
    m.insert(
        "availability_control_passed".into(),
        JcsValue::Bool(r.availability_control_passed),
    );
    m.insert(
        "expected_ref".into(),
        JcsValue::String(r.expected_ref.as_str().into()),
    );
    m.insert(
        "observed_ref".into(),
        opt_str_val(r.observed_ref.as_ref().map(ArtifactId::as_str)),
    );
    JcsValue::Object(m)
}

fn run_from_jcs(val: &JcsValue) -> Result<RunRecord, PolicyError> {
    let o = expect_object(val, "run")?;
    expect_exact_keys(
        o,
        "run",
        &[
            "run_id",
            "subject",
            "tree_digest",
            "test_digest",
            "stimulus_digest",
            "oracle_digest",
            "environment_digest",
            "reproducibility",
            "completion",
            "assertion_result",
            "availability_control_passed",
            "expected_ref",
        ],
        &["comparison_id", "patch_digest", "observed_ref"],
    )?;
    Ok(RunRecord {
        run_id: NonEmptyString::parse(req_str(o, "run", "run_id")?)?,
        comparison_id: opt_str(o, "run", "comparison_id")?
            .map(ComparisonId::parse)
            .transpose()?,
        subject: parse_subject(req_str(o, "run", "subject")?)?,
        tree_digest: Sha256Digest::parse(req_str(o, "run", "tree_digest")?)?,
        patch_digest: opt_str(o, "run", "patch_digest")?
            .map(Sha256Digest::parse)
            .transpose()?,
        test_digest: Sha256Digest::parse(req_str(o, "run", "test_digest")?)?,
        stimulus_digest: Sha256Digest::parse(req_str(o, "run", "stimulus_digest")?)?,
        oracle_digest: Sha256Digest::parse(req_str(o, "run", "oracle_digest")?)?,
        environment_digest: Sha256Digest::parse(req_str(o, "run", "environment_digest")?)?,
        reproducibility: parse_repro(req_str(o, "run", "reproducibility")?)?,
        completion: parse_completion(req_str(o, "run", "completion")?)?,
        assertion_result: parse_assertion(req_str(o, "run", "assertion_result")?)?,
        availability_control_passed: req_bool(o, "run", "availability_control_passed")?,
        expected_ref: ArtifactId::parse(req_str(o, "run", "expected_ref")?)?,
        observed_ref: opt_str(o, "run", "observed_ref")?
            .map(ArtifactId::parse)
            .transpose()?,
    })
}

fn test_record_to_jcs(t: &TestRecord) -> Result<JcsValue, PolicyError> {
    let mut m = BTreeMap::new();
    m.insert(
        "test_digest".into(),
        opt_str_val(t.test_digest.as_ref().map(Sha256Digest::as_str)),
    );
    m.insert(
        "oracle_digest".into(),
        opt_str_val(t.oracle_digest.as_ref().map(Sha256Digest::as_str)),
    );
    m.insert(
        "status".into(),
        JcsValue::String(test_status_to_str(t.status).into()),
    );
    m.insert(
        "run_refs".into(),
        JcsValue::Array(
            t.runs
                .iter()
                .map(|r| JcsValue::String(r.run_id.as_str().into()))
                .collect(),
        ),
    );
    m.insert("test_count".into(), int_val(t.test_count as u64)?);
    m.insert(
        "reason".into(),
        opt_str_val(t.reason.as_ref().map(NonEmptyString::as_str)),
    );
    Ok(JcsValue::Object(m))
}

fn test_record_from_jcs(
    val: &JcsValue,
    runs_by_id: &BTreeMap<NonEmptyString, RunRecord>,
) -> Result<TestRecord, PolicyError> {
    let o = expect_object(val, "test_record")?;
    expect_exact_keys(
        o,
        "test_record",
        &["status", "run_refs", "test_count"],
        &["test_digest", "oracle_digest", "reason"],
    )?;
    let mut runs = Vec::new();
    for rr in req_array(o, "test_record", "run_refs")? {
        let rid = match rr {
            JcsValue::String(s) => NonEmptyString::parse(s.as_str())?,
            _ => {
                return Err(PolicyError::InvalidSchema(
                    "test_record.run_refs: expected string".into(),
                ));
            }
        };
        let found = runs_by_id.get(&rid).ok_or_else(|| {
            PolicyError::InvalidSchema(format!("test_record references unknown run_id: {rid}"))
        })?;
        runs.push(found.clone());
    }
    let count = usize::try_from(req_u64(o, "test_record", "test_count")?)
        .map_err(|_| PolicyError::InvalidSchema("test_count overflow".into()))?;
    Ok(TestRecord {
        test_digest: opt_str(o, "test_record", "test_digest")?
            .map(Sha256Digest::parse)
            .transpose()?,
        oracle_digest: opt_str(o, "test_record", "oracle_digest")?
            .map(Sha256Digest::parse)
            .transpose()?,
        status: parse_test_status(req_str(o, "test_record", "status")?)?,
        runs,
        test_count: count,
        reason: opt_str(o, "test_record", "reason")?
            .map(NonEmptyString::parse)
            .transpose()?,
    })
}

/// Encodes an [`EvidenceBundle`] to deterministic RFC 8785 (JCS) bytes (§9.2, X-08).
///
/// Set-like collections are sorted & deduplicated; ordered arrays (`validated_path_ids`, `runs`)
/// preserve their exact order.
pub fn encode_evidence_bundle(bundle: &EvidenceBundle) -> Result<Vec<u8>, PolicyError> {
    if bundle.schema_version.as_str() != EVIDENCE_BUNDLE_SCHEMA_V3_1 {
        return Err(PolicyError::InvalidSchema(format!(
            "unsupported schema_version: {}",
            bundle.schema_version
        )));
    }
    let mut m = BTreeMap::new();
    m.insert(
        "schema_version".into(),
        JcsValue::String(bundle.schema_version.as_str().into()),
    );
    m.insert(
        "attempt_id".into(),
        JcsValue::String(bundle.attempt_id.as_str().into()),
    );
    m.insert(
        "candidate_id".into(),
        JcsValue::String(bundle.candidate_id.as_str().into()),
    );
    m.insert(
        "source_type".into(),
        JcsValue::String(source_type_to_str(bundle.source_type).into()),
    );
    m.insert(
        "source_record_digest".into(),
        JcsValue::String(bundle.source_record_digest.as_str().into()),
    );
    m.insert(
        "repo_id".into(),
        JcsValue::String(bundle.repo_id.as_str().into()),
    );
    m.insert(
        "repo_revision".into(),
        JcsValue::String(bundle.repo_revision.as_str().into()),
    );
    m.insert(
        "base_tree_digest".into(),
        JcsValue::String(bundle.base_tree_digest.as_str().into()),
    );
    m.insert(
        "scope_digest".into(),
        JcsValue::String(bundle.scope_digest.as_str().into()),
    );
    m.insert(
        "target_resolution".into(),
        JcsValue::String(target_res_to_str(bundle.target_resolution).into()),
    );
    m.insert(
        "target_symbol_id".into(),
        opt_str_val(bundle.target_symbol_id.as_ref().map(OpaqueSymbolId::as_str)),
    );
    m.insert(
        "policy_version".into(),
        JcsValue::String(bundle.policy_version.as_str().into()),
    );
    m.insert(
        "policy_digest".into(),
        JcsValue::String(bundle.policy_digest.as_str().into()),
    );
    m.insert(
        "decision_rule_id".into(),
        JcsValue::String(bundle.decision_rule_id.as_str().into()),
    );
    m.insert(
        "isolation_profile".into(),
        JcsValue::String(bundle.isolation_profile.as_str().into()),
    );
    m.insert("static_only".into(), JcsValue::Bool(bundle.static_only));
    m.insert(
        "verdict".into(),
        JcsValue::String(verdict_to_str(bundle.verdict).into()),
    );
    m.insert(
        "subject".into(),
        JcsValue::String(subject_to_str(bundle.subject).into()),
    );
    m.insert("advisory".into(), JcsValue::Bool(bundle.advisory));
    m.insert(
        "review_required".into(),
        JcsValue::Bool(bundle.review_required),
    );
    m.insert(
        "proof_origin".into(),
        JcsValue::String(origin_to_str(bundle.proof_origin).into()),
    );

    let mut ba = BTreeMap::new();
    ba.insert(
        "verdict".into(),
        JcsValue::String(verdict_to_str(bundle.base_assessment.verdict).into()),
    );
    ba.insert(
        "proof_origin".into(),
        JcsValue::String(origin_to_str(bundle.base_assessment.proof_origin).into()),
    );
    ba.insert(
        "rule_id".into(),
        JcsValue::String(bundle.base_assessment.rule_id.as_str().into()),
    );
    ba.insert(
        "evidence_refs".into(),
        JcsValue::Array(
            bundle
                .base_assessment
                .evidence_refs
                .iter()
                .map(|r| JcsValue::String(r.as_str().into()))
                .collect(),
        ),
    );
    m.insert("base_assessment".into(), JcsValue::Object(ba));

    let mut facts = bundle.facts.clone();
    facts.sort();
    facts.dedup();
    m.insert(
        "facts".into(),
        JcsValue::Array(
            facts
                .into_iter()
                .map(|f| {
                    let mut fm = BTreeMap::new();
                    fm.insert(
                        "attempt_id".into(),
                        JcsValue::String(f.attempt_id.as_str().into()),
                    );
                    fm.insert(
                        "candidate_id".into(),
                        JcsValue::String(f.candidate_id.as_str().into()),
                    );
                    fm.insert(
                        "repo_revision".into(),
                        JcsValue::String(f.repo_revision.as_str().into()),
                    );
                    fm.insert(
                        "base_tree_digest".into(),
                        JcsValue::String(f.base_tree_digest.as_str().into()),
                    );
                    fm.insert(
                        "scope_digest".into(),
                        JcsValue::String(f.scope_digest.as_str().into()),
                    );
                    fm.insert(
                        "claim".into(),
                        JcsValue::String(claim_to_str(f.claim).into()),
                    );
                    fm.insert(
                        "subject".into(),
                        JcsValue::String(subject_to_str(f.subject).into()),
                    );
                    fm.insert(
                        "origin".into(),
                        JcsValue::String(origin_to_str(f.origin).into()),
                    );
                    fm.insert(
                        "status".into(),
                        JcsValue::String(fact_status_to_str(f.status).into()),
                    );
                    fm.insert(
                        "evidence_refs".into(),
                        JcsValue::Array(
                            f.evidence_refs
                                .iter()
                                .map(|r| JcsValue::String(r.as_str().into()))
                                .collect(),
                        ),
                    );
                    JcsValue::Object(fm)
                })
                .collect(),
        ),
    );

    let mut caveats = bundle.caveats.clone();
    caveats.sort();
    caveats.dedup();
    m.insert(
        "caveats".into(),
        JcsValue::Array(
            caveats
                .into_iter()
                .map(|c| {
                    let mut cm = BTreeMap::new();
                    cm.insert("code".into(), JcsValue::String(c.code.as_str().into()));
                    cm.insert(
                        "subject".into(),
                        JcsValue::String(c.subject.as_str().into()),
                    );
                    cm.insert(
                        "evidence_id".into(),
                        JcsValue::String(c.evidence_id.as_str().into()),
                    );
                    cm.insert("detail".into(), JcsValue::String(c.detail.as_str().into()));
                    JcsValue::Object(cm)
                })
                .collect(),
        ),
    );

    let mut uncs = bundle.uncertainty_reasons.clone();
    uncs.sort();
    uncs.dedup();
    m.insert(
        "uncertainty_reasons".into(),
        JcsValue::Array(
            uncs.into_iter()
                .map(|u| {
                    let mut um = BTreeMap::new();
                    um.insert(
                        "code".into(),
                        JcsValue::String(uncertainty_to_str(u.code).into()),
                    );
                    um.insert(
                        "subject".into(),
                        JcsValue::String(u.subject.as_str().into()),
                    );
                    um.insert("evidence_id".into(), JcsValue::String(u.evidence_id));
                    um.insert(
                        "affected_claims".into(),
                        JcsValue::Array(
                            u.affected_claims
                                .iter()
                                .map(|c| JcsValue::String(c.as_str().into()))
                                .collect(),
                        ),
                    );
                    JcsValue::Object(um)
                })
                .collect(),
        ),
    );

    m.insert(
        "coverage_status".into(),
        JcsValue::String(coverage_status_to_str(bundle.coverage_status).into()),
    );
    let mut assumptions = bundle.coverage_assumptions.clone();
    assumptions.sort();
    assumptions.dedup();
    m.insert(
        "coverage_assumptions".into(),
        JcsValue::Array(
            assumptions
                .into_iter()
                .map(|s| JcsValue::String(s.as_str().into()))
                .collect(),
        ),
    );
    m.insert(
        "coverage_report_ref".into(),
        JcsValue::String(bundle.coverage_report_ref.as_str().into()),
    );
    // Preserve exact path order (X-08).
    m.insert(
        "validated_path_ids".into(),
        JcsValue::Array(
            bundle
                .validated_path_ids
                .iter()
                .map(|path| {
                    JcsValue::Array(
                        path.iter()
                            .map(|p| JcsValue::String(p.as_str().into()))
                            .collect(),
                    )
                })
                .collect(),
        ),
    );
    m.insert(
        "static_certificate_ref".into(),
        opt_str_val(
            bundle
                .static_certificate_ref
                .as_ref()
                .map(ArtifactId::as_str),
        ),
    );
    m.insert(
        "mitigation_symbol_id".into(),
        opt_str_val(
            bundle
                .mitigation_symbol_id
                .as_ref()
                .map(OpaqueSymbolId::as_str),
        ),
    );

    let mut mm = BTreeMap::new();
    mm.insert(
        "status".into(),
        JcsValue::String(mitigation_status_to_str(bundle.mitigation.status).into()),
    );
    mm.insert(
        "invoked_and_anchored".into(),
        JcsValue::Bool(bundle.mitigation.invoked_and_anchored),
    );
    mm.insert(
        "validated_path_count".into(),
        int_val(bundle.mitigation.validated_path_count)?,
    );
    mm.insert(
        "dominance_ref".into(),
        opt_str_val(
            bundle
                .mitigation
                .dominance_ref
                .as_ref()
                .map(ArtifactId::as_str),
        ),
    );
    mm.insert(
        "all_paths_ref".into(),
        opt_str_val(
            bundle
                .mitigation
                .all_paths_ref
                .as_ref()
                .map(ArtifactId::as_str),
        ),
    );
    mm.insert(
        "control_run_ref".into(),
        opt_str_val(
            bundle
                .mitigation
                .control_run_ref
                .as_ref()
                .map(NonEmptyString::as_str),
        ),
    );
    m.insert("mitigation".into(), JcsValue::Object(mm));

    let mut pm = BTreeMap::new();
    pm.insert(
        "status".into(),
        JcsValue::String(patch_status_to_str(bundle.patch.status).into()),
    );
    pm.insert(
        "diff_digest".into(),
        opt_str_val(bundle.patch.diff_digest.as_ref().map(Sha256Digest::as_str)),
    );
    pm.insert(
        "applied_tree_digest".into(),
        opt_str_val(
            bundle
                .patch
                .applied_tree_digest
                .as_ref()
                .map(Sha256Digest::as_str),
        ),
    );
    pm.insert(
        "application_ref".into(),
        opt_str_val(
            bundle
                .patch
                .application_ref
                .as_ref()
                .map(ArtifactId::as_str),
        ),
    );
    m.insert("patch".into(), JcsValue::Object(pm));

    let mut rem = bundle.remediation.clone();
    rem.sort_by_key(RemediationAdvice::tier);
    let mut seen_tiers = BTreeSet::new();
    let mut rem_arr = Vec::with_capacity(rem.len());
    for item in rem {
        if !seen_tiers.insert(item.tier()) {
            return Err(PolicyError::DuplicateRemediationTier);
        }
        let mut rm = BTreeMap::new();
        rm.insert("tier".into(), int_val(item.tier() as u64)?);
        match item {
            RemediationAdvice::Tier1Upgrade {
                package,
                installed,
                fixed_range,
                fixed_version,
                direct,
            } => {
                rm.insert("package".into(), JcsValue::String(package));
                rm.insert("installed".into(), JcsValue::String(installed));
                rm.insert("fixed_range".into(), JcsValue::String(fixed_range));
                rm.insert(
                    "fixed_version".into(),
                    opt_str_val(fixed_version.as_deref()),
                );
                rm.insert("direct".into(), JcsValue::Bool(direct));
            }
            RemediationAdvice::Tier2VerifiedPatch {
                patch_ref,
                diff_digest,
            } => {
                rm.insert(
                    "patch_ref".into(),
                    JcsValue::String(patch_ref.as_str().into()),
                );
                rm.insert(
                    "diff_digest".into(),
                    JcsValue::String(diff_digest.as_str().into()),
                );
            }
            RemediationAdvice::Tier3UnverifiedGuidance { guidance_ref } => {
                rm.insert(
                    "guidance_ref".into(),
                    JcsValue::String(guidance_ref.as_str().into()),
                );
            }
        }
        rem_arr.push(JcsValue::Object(rm));
    }
    m.insert("remediation".into(), JcsValue::Array(rem_arr));

    m.insert(
        "comparison_id".into(),
        opt_str_val(bundle.comparison_id.as_ref().map(ComparisonId::as_str)),
    );
    m.insert(
        "regression_scope_ref".into(),
        opt_str_val(bundle.regression_scope_ref.as_ref().map(ArtifactId::as_str)),
    );

    let mut before = BTreeMap::new();
    before.insert(
        "security".into(),
        test_record_to_jcs(&bundle.before_security)?,
    );
    before.insert(
        "regression".into(),
        test_record_to_jcs(&bundle.before_regression)?,
    );
    m.insert("before".into(), JcsValue::Object(before));

    let mut after = BTreeMap::new();
    after.insert(
        "security".into(),
        test_record_to_jcs(&bundle.after_security)?,
    );
    after.insert(
        "regression".into(),
        test_record_to_jcs(&bundle.after_regression)?,
    );
    m.insert("after".into(), JcsValue::Object(after));

    // Preserve exact run order (X-08).
    m.insert(
        "runs".into(),
        JcsValue::Array(bundle.runs.iter().map(run_to_jcs).collect()),
    );
    m.insert(
        "incidents".into(),
        JcsValue::Array(
            bundle
                .incidents
                .iter()
                .map(|i| JcsValue::String(incident_to_str(*i).into()))
                .collect(),
        ),
    );

    let mut obs = bundle.obligations.clone();
    obs.sort();
    obs.dedup();
    m.insert(
        "obligations".into(),
        JcsValue::Array(
            obs.into_iter()
                .map(|o| {
                    let mut om = BTreeMap::new();
                    om.insert("name".into(), JcsValue::String(o.name.as_str().into()));
                    om.insert("open".into(), JcsValue::Bool(o.open));
                    om.insert(
                        "required_for_dismissal".into(),
                        JcsValue::Bool(o.required_for_dismissal),
                    );
                    om.insert(
                        "affected_by_failure".into(),
                        JcsValue::Bool(o.affected_by_failure),
                    );
                    JcsValue::Object(om)
                })
                .collect(),
        ),
    );
    m.insert(
        "budgets_ref".into(),
        JcsValue::String(bundle.budgets_ref.as_str().into()),
    );
    m.insert(
        "routing_ref".into(),
        opt_str_val(bundle.routing_ref.as_ref().map(ArtifactId::as_str)),
    );
    m.insert(
        "transitions_ref".into(),
        JcsValue::String(bundle.transitions_ref.as_str().into()),
    );
    m.insert("frozen_seq".into(), int_val(bundle.frozen_seq)?);

    // Sort artifacts by stable logical ID; reject duplicates.
    let mut arts = bundle.artifacts.clone();
    arts.sort_by(|a, b| a.id.cmp(&b.id));
    let mut seen_art_ids = BTreeSet::new();
    let mut arts_arr = Vec::with_capacity(arts.len());
    for a in arts {
        if !seen_art_ids.insert(a.id.clone()) {
            return Err(PolicyError::InvalidSchema(format!(
                "duplicate artifact id in bundle: {}",
                a.id
            )));
        }
        let mut am = BTreeMap::new();
        am.insert("id".into(), JcsValue::String(a.id.as_str().into()));
        am.insert(
            "kind".into(),
            JcsValue::String(artifact_kind_to_str(a.kind).into()),
        );
        am.insert("digest".into(), JcsValue::String(a.digest.as_str().into()));
        am.insert("length".into(), int_val(a.length)?);
        am.insert("provenance".into(), provenance_to_jcs(&a.provenance));
        arts_arr.push(JcsValue::Object(am));
    }
    m.insert("artifacts".into(), JcsValue::Array(arts_arr));

    Ok(to_jcs_bytes(&JcsValue::Object(m)))
}

/// Strictly decodes an [`EvidenceBundle`] rejecting unknown fields, duplicate keys, floats,
/// invalid Unicode, and out-of-range integers (§9.2, §9.3).
pub fn decode_evidence_bundle(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<EvidenceBundle, PolicyError> {
    let val = parse_strict_json(bytes, max_bytes)?;
    let o = expect_object(&val, "evidence_bundle")?;
    let schema_version = NonEmptyString::parse(req_str(o, "evidence_bundle", "schema_version")?)?;
    if schema_version.as_str() != EVIDENCE_BUNDLE_SCHEMA_V3_1 {
        return Err(PolicyError::InvalidSchema(format!(
            "unsupported schema_version: {schema_version}"
        )));
    }
    expect_exact_keys(
        o,
        "evidence_bundle",
        &[
            "schema_version",
            "attempt_id",
            "candidate_id",
            "source_type",
            "source_record_digest",
            "repo_id",
            "repo_revision",
            "base_tree_digest",
            "scope_digest",
            "target_resolution",
            "policy_version",
            "policy_digest",
            "decision_rule_id",
            "isolation_profile",
            "static_only",
            "verdict",
            "subject",
            "advisory",
            "review_required",
            "proof_origin",
            "base_assessment",
            "facts",
            "caveats",
            "uncertainty_reasons",
            "coverage_status",
            "coverage_assumptions",
            "coverage_report_ref",
            "validated_path_ids",
            "mitigation",
            "patch",
            "remediation",
            "before",
            "after",
            "runs",
            "incidents",
            "obligations",
            "budgets_ref",
            "transitions_ref",
            "frozen_seq",
            "artifacts",
        ],
        &[
            "target_symbol_id",
            "static_certificate_ref",
            "mitigation_symbol_id",
            "comparison_id",
            "regression_scope_ref",
            "routing_ref",
        ],
    )?;

    let rule_s = req_str(o, "evidence_bundle", "decision_rule_id")?;
    let decision_rule_id = DecisionRuleId::from_policy_label(rule_s)
        .ok_or_else(|| PolicyError::InvalidSchema(format!("unknown decision_rule_id: {rule_s}")))?;

    let bao = expect_object(
        req_val(o, "evidence_bundle", "base_assessment")?,
        "base_assessment",
    )?;
    expect_exact_keys(
        bao,
        "base_assessment",
        &["verdict", "proof_origin", "rule_id", "evidence_refs"],
        &[],
    )?;
    let ba_rule_s = req_str(bao, "base_assessment", "rule_id")?;
    let ba_rule_id = DecisionRuleId::from_policy_label(ba_rule_s)
        .ok_or_else(|| PolicyError::InvalidSchema(format!("unknown base rule_id: {ba_rule_s}")))?;
    let mut ba_refs = BTreeSet::new();
    for ev in req_array(bao, "base_assessment", "evidence_refs")? {
        match ev {
            JcsValue::String(s) => {
                ba_refs.insert(ArtifactId::parse(s.as_str())?);
            }
            _ => {
                return Err(PolicyError::InvalidSchema(
                    "base_assessment.evidence_refs: expected string".into(),
                ));
            }
        }
    }
    let base_assessment = BaseAssessment {
        verdict: parse_verdict(req_str(bao, "base_assessment", "verdict")?)?,
        proof_origin: parse_origin(req_str(bao, "base_assessment", "proof_origin")?)?,
        rule_id: ba_rule_id,
        evidence_refs: ba_refs,
    };

    let mut facts = Vec::new();
    for item in req_array(o, "evidence_bundle", "facts")? {
        let fo = expect_object(item, "fact")?;
        expect_exact_keys(
            fo,
            "fact",
            &[
                "attempt_id",
                "candidate_id",
                "repo_revision",
                "base_tree_digest",
                "scope_digest",
                "claim",
                "subject",
                "origin",
                "status",
                "evidence_refs",
            ],
            &[],
        )?;
        let mut refs = BTreeSet::new();
        for ev in req_array(fo, "fact", "evidence_refs")? {
            match ev {
                JcsValue::String(s) => {
                    refs.insert(ArtifactId::parse(s.as_str())?);
                }
                _ => {
                    return Err(PolicyError::InvalidSchema(
                        "fact.evidence_refs: expected string".into(),
                    ));
                }
            }
        }
        facts.push(Fact {
            attempt_id: AttemptId::parse(req_str(fo, "fact", "attempt_id")?)?,
            candidate_id: CandidateId::parse(req_str(fo, "fact", "candidate_id")?)?,
            repo_revision: GitCommitSha::parse(req_str(fo, "fact", "repo_revision")?)?,
            base_tree_digest: Sha256Digest::parse(req_str(fo, "fact", "base_tree_digest")?)?,
            scope_digest: Sha256Digest::parse(req_str(fo, "fact", "scope_digest")?)?,
            claim: parse_claim(req_str(fo, "fact", "claim")?)?,
            subject: parse_subject(req_str(fo, "fact", "subject")?)?,
            origin: parse_origin(req_str(fo, "fact", "origin")?)?,
            status: parse_fact_status(req_str(fo, "fact", "status")?)?,
            evidence_refs: refs,
        });
    }

    let mut caveats = Vec::new();
    for item in req_array(o, "evidence_bundle", "caveats")? {
        let co = expect_object(item, "caveat")?;
        expect_exact_keys(
            co,
            "caveat",
            &["code", "subject", "evidence_id", "detail"],
            &[],
        )?;
        caveats.push(Caveat {
            code: NonEmptyString::parse(req_str(co, "caveat", "code")?)?,
            subject: NonEmptyString::parse(req_str(co, "caveat", "subject")?)?,
            evidence_id: ArtifactId::parse(req_str(co, "caveat", "evidence_id")?)?,
            detail: NonEmptyString::parse(req_str(co, "caveat", "detail")?)?,
        });
    }

    let mut uncertainty_reasons = Vec::new();
    for item in req_array(o, "evidence_bundle", "uncertainty_reasons")? {
        let uo = expect_object(item, "uncertainty_reason")?;
        expect_exact_keys(
            uo,
            "uncertainty_reason",
            &["code", "subject", "evidence_id", "affected_claims"],
            &[],
        )?;
        let mut affected = BTreeSet::new();
        for ac in req_array(uo, "uncertainty_reason", "affected_claims")? {
            match ac {
                JcsValue::String(s) => {
                    affected.insert(NonEmptyString::parse(s.as_str())?);
                }
                _ => {
                    return Err(PolicyError::InvalidSchema(
                        "affected_claims: expected string".into(),
                    ));
                }
            }
        }
        uncertainty_reasons.push(UncertaintyReason {
            code: parse_uncertainty(req_str(uo, "uncertainty_reason", "code")?)?,
            subject: NonEmptyString::parse(req_str(uo, "uncertainty_reason", "subject")?)?,
            evidence_id: req_str(uo, "uncertainty_reason", "evidence_id")?.to_owned(),
            affected_claims: affected,
        });
    }

    let mut coverage_assumptions = Vec::new();
    for item in req_array(o, "evidence_bundle", "coverage_assumptions")? {
        match item {
            JcsValue::String(s) => coverage_assumptions.push(NonEmptyString::parse(s.as_str())?),
            _ => {
                return Err(PolicyError::InvalidSchema(
                    "coverage_assumptions: expected string".into(),
                ));
            }
        }
    }

    let mut validated_path_ids = Vec::new();
    for item in req_array(o, "evidence_bundle", "validated_path_ids")? {
        let path_arr = match item {
            JcsValue::Array(a) => a,
            _ => {
                return Err(PolicyError::InvalidSchema(
                    "validated_path_ids: expected array".into(),
                ));
            }
        };
        let mut path = Vec::with_capacity(path_arr.len());
        for p in path_arr {
            match p {
                JcsValue::String(s) => path.push(NonEmptyString::parse(s.as_str())?),
                _ => {
                    return Err(PolicyError::InvalidSchema(
                        "validated_path_ids item: expected string".into(),
                    ));
                }
            }
        }
        validated_path_ids.push(path);
    }

    let mo = expect_object(req_val(o, "evidence_bundle", "mitigation")?, "mitigation")?;
    expect_exact_keys(
        mo,
        "mitigation",
        &["status", "invoked_and_anchored", "validated_path_count"],
        &["dominance_ref", "all_paths_ref", "control_run_ref"],
    )?;
    let mitigation = BundleMitigation {
        status: parse_mitigation_status(req_str(mo, "mitigation", "status")?)?,
        invoked_and_anchored: req_bool(mo, "mitigation", "invoked_and_anchored")?,
        validated_path_count: req_u64(mo, "mitigation", "validated_path_count")?,
        dominance_ref: opt_str(mo, "mitigation", "dominance_ref")?
            .map(ArtifactId::parse)
            .transpose()?,
        all_paths_ref: opt_str(mo, "mitigation", "all_paths_ref")?
            .map(ArtifactId::parse)
            .transpose()?,
        control_run_ref: opt_str(mo, "mitigation", "control_run_ref")?
            .map(NonEmptyString::parse)
            .transpose()?,
    };

    let po = expect_object(req_val(o, "evidence_bundle", "patch")?, "patch")?;
    expect_exact_keys(
        po,
        "patch",
        &["status"],
        &["diff_digest", "applied_tree_digest", "application_ref"],
    )?;
    let patch = BundlePatch {
        status: parse_patch_status(req_str(po, "patch", "status")?)?,
        diff_digest: opt_str(po, "patch", "diff_digest")?
            .map(Sha256Digest::parse)
            .transpose()?,
        applied_tree_digest: opt_str(po, "patch", "applied_tree_digest")?
            .map(Sha256Digest::parse)
            .transpose()?,
        application_ref: opt_str(po, "patch", "application_ref")?
            .map(ArtifactId::parse)
            .transpose()?,
    };

    let mut remediation = Vec::new();
    let mut seen_tiers = BTreeSet::new();
    for item in req_array(o, "evidence_bundle", "remediation")? {
        let ro = expect_object(item, "remediation")?;
        let tier = req_u64(ro, "remediation", "tier")?;
        if !seen_tiers.insert(tier) {
            return Err(PolicyError::DuplicateRemediationTier);
        }
        let advice = match tier {
            1 => {
                expect_exact_keys(
                    ro,
                    "remediation[tier=1]",
                    &["tier", "package", "installed", "fixed_range", "direct"],
                    &["fixed_version"],
                )?;
                RemediationAdvice::tier1_upgrade(
                    req_str(ro, "remediation[tier=1]", "package")?,
                    req_str(ro, "remediation[tier=1]", "installed")?,
                    req_str(ro, "remediation[tier=1]", "fixed_range")?,
                    opt_str(ro, "remediation[tier=1]", "fixed_version")?.map(str::to_owned),
                    req_bool(ro, "remediation[tier=1]", "direct")?,
                )?
            }
            2 => {
                expect_exact_keys(
                    ro,
                    "remediation[tier=2]",
                    &["tier", "patch_ref", "diff_digest"],
                    &[],
                )?;
                RemediationAdvice::Tier2VerifiedPatch {
                    patch_ref: ArtifactId::parse(req_str(ro, "remediation[tier=2]", "patch_ref")?)?,
                    diff_digest: Sha256Digest::parse(req_str(
                        ro,
                        "remediation[tier=2]",
                        "diff_digest",
                    )?)?,
                }
            }
            3 => {
                expect_exact_keys(ro, "remediation[tier=3]", &["tier", "guidance_ref"], &[])?;
                RemediationAdvice::Tier3UnverifiedGuidance {
                    guidance_ref: ArtifactId::parse(req_str(
                        ro,
                        "remediation[tier=3]",
                        "guidance_ref",
                    )?)?,
                }
            }
            other => {
                return Err(PolicyError::InvalidSchema(format!(
                    "invalid remediation tier: {other}"
                )));
            }
        };
        remediation.push(advice);
    }

    let mut runs = Vec::new();
    let mut runs_by_id = BTreeMap::new();
    for item in req_array(o, "evidence_bundle", "runs")? {
        let r = run_from_jcs(item)?;
        if runs_by_id.insert(r.run_id.clone(), r.clone()).is_some() {
            return Err(PolicyError::InvalidSchema(format!(
                "duplicate run_id: {}",
                r.run_id
            )));
        }
        runs.push(r);
    }

    let bo = expect_object(req_val(o, "evidence_bundle", "before")?, "before")?;
    expect_exact_keys(bo, "before", &["security", "regression"], &[])?;
    let before_security = test_record_from_jcs(req_val(bo, "before", "security")?, &runs_by_id)?;
    let before_regression =
        test_record_from_jcs(req_val(bo, "before", "regression")?, &runs_by_id)?;

    let ao = expect_object(req_val(o, "evidence_bundle", "after")?, "after")?;
    expect_exact_keys(ao, "after", &["security", "regression"], &[])?;
    let after_security = test_record_from_jcs(req_val(ao, "after", "security")?, &runs_by_id)?;
    let after_regression = test_record_from_jcs(req_val(ao, "after", "regression")?, &runs_by_id)?;

    let mut incidents = BTreeSet::new();
    for item in req_array(o, "evidence_bundle", "incidents")? {
        match item {
            JcsValue::String(s) => {
                incidents.insert(parse_incident(s)?);
            }
            _ => {
                return Err(PolicyError::InvalidSchema(
                    "incidents: expected string".into(),
                ));
            }
        }
    }

    let mut obligations = Vec::new();
    for item in req_array(o, "evidence_bundle", "obligations")? {
        let oo = expect_object(item, "obligation")?;
        expect_exact_keys(
            oo,
            "obligation",
            &[
                "name",
                "open",
                "required_for_dismissal",
                "affected_by_failure",
            ],
            &[],
        )?;
        obligations.push(BundleObligation {
            name: NonEmptyString::parse(req_str(oo, "obligation", "name")?)?,
            open: req_bool(oo, "obligation", "open")?,
            required_for_dismissal: req_bool(oo, "obligation", "required_for_dismissal")?,
            affected_by_failure: req_bool(oo, "obligation", "affected_by_failure")?,
        });
    }

    let mut artifacts = Vec::new();
    for item in req_array(o, "evidence_bundle", "artifacts")? {
        let ao = expect_object(item, "artifact")?;
        expect_exact_keys(
            ao,
            "artifact",
            &["id", "kind", "digest", "length", "provenance"],
            &[],
        )?;
        artifacts.push(ArtifactRecord {
            id: ArtifactId::parse(req_str(ao, "artifact", "id")?)?,
            kind: parse_artifact_kind(req_str(ao, "artifact", "kind")?)?,
            digest: Sha256Digest::parse(req_str(ao, "artifact", "digest")?)?,
            length: req_u64(ao, "artifact", "length")?,
            provenance: provenance_from_jcs(req_val(ao, "artifact", "provenance")?)?,
        });
    }

    Ok(EvidenceBundle {
        schema_version,
        attempt_id: AttemptId::parse(req_str(o, "evidence_bundle", "attempt_id")?)?,
        candidate_id: CandidateId::parse(req_str(o, "evidence_bundle", "candidate_id")?)?,
        source_type: parse_source_type(req_str(o, "evidence_bundle", "source_type")?)?,
        source_record_digest: Sha256Digest::parse(req_str(
            o,
            "evidence_bundle",
            "source_record_digest",
        )?)?,
        repo_id: RepoId::parse(req_str(o, "evidence_bundle", "repo_id")?)?,
        repo_revision: GitCommitSha::parse(req_str(o, "evidence_bundle", "repo_revision")?)?,
        base_tree_digest: Sha256Digest::parse(req_str(o, "evidence_bundle", "base_tree_digest")?)?,
        scope_digest: Sha256Digest::parse(req_str(o, "evidence_bundle", "scope_digest")?)?,
        target_resolution: parse_target_res(req_str(o, "evidence_bundle", "target_resolution")?)?,
        target_symbol_id: opt_str(o, "evidence_bundle", "target_symbol_id")?
            .map(OpaqueSymbolId::parse)
            .transpose()?,
        policy_version: PolicyVersion::parse(req_str(o, "evidence_bundle", "policy_version")?)?,
        policy_digest: Sha256Digest::parse(req_str(o, "evidence_bundle", "policy_digest")?)?,
        decision_rule_id,
        isolation_profile: NonEmptyString::parse(req_str(
            o,
            "evidence_bundle",
            "isolation_profile",
        )?)?,
        static_only: req_bool(o, "evidence_bundle", "static_only")?,
        verdict: parse_verdict(req_str(o, "evidence_bundle", "verdict")?)?,
        subject: parse_subject(req_str(o, "evidence_bundle", "subject")?)?,
        advisory: req_bool(o, "evidence_bundle", "advisory")?,
        review_required: req_bool(o, "evidence_bundle", "review_required")?,
        proof_origin: parse_origin(req_str(o, "evidence_bundle", "proof_origin")?)?,
        base_assessment,
        facts,
        caveats,
        uncertainty_reasons,
        coverage_status: parse_coverage_status(req_str(o, "evidence_bundle", "coverage_status")?)?,
        coverage_assumptions,
        coverage_report_ref: ArtifactId::parse(req_str(
            o,
            "evidence_bundle",
            "coverage_report_ref",
        )?)?,
        validated_path_ids,
        static_certificate_ref: opt_str(o, "evidence_bundle", "static_certificate_ref")?
            .map(ArtifactId::parse)
            .transpose()?,
        mitigation_symbol_id: opt_str(o, "evidence_bundle", "mitigation_symbol_id")?
            .map(OpaqueSymbolId::parse)
            .transpose()?,
        mitigation,
        patch,
        remediation,
        comparison_id: opt_str(o, "evidence_bundle", "comparison_id")?
            .map(ComparisonId::parse)
            .transpose()?,
        regression_scope_ref: opt_str(o, "evidence_bundle", "regression_scope_ref")?
            .map(ArtifactId::parse)
            .transpose()?,
        before_security,
        before_regression,
        after_security,
        after_regression,
        runs,
        incidents,
        obligations,
        budgets_ref: ArtifactId::parse(req_str(o, "evidence_bundle", "budgets_ref")?)?,
        routing_ref: opt_str(o, "evidence_bundle", "routing_ref")?
            .map(ArtifactId::parse)
            .transpose()?,
        transitions_ref: ArtifactId::parse(req_str(o, "evidence_bundle", "transitions_ref")?)?,
        frozen_seq: req_u64(o, "evidence_bundle", "frozen_seq")?,
        artifacts,
    })
}

// --- Thin bridge codecs reusing normative field schemas above ---

/// Parses a strict JSON [`TransitionEnvelope`] (used by `core-napi::submitTransition`).
pub fn decode_transition_envelope(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<crate::fsm::TransitionEnvelope, PolicyError> {
    use crate::fsm::{AttemptEvent, TransitionEnvelope};
    let val = parse_strict_json(bytes, max_bytes)?;
    let o = expect_object(&val, "transition_envelope")?;
    expect_exact_keys(
        o,
        "transition_envelope",
        &[
            "attempt_id",
            "event_id",
            "expected_state",
            "expected_seq",
            "payload_digest",
            "event",
        ],
        &["mitigation_status"],
    )?;
    let event_s = req_str(o, "transition_envelope", "event")?;
    let event = match event_s {
        "StartAnalysis" => AttemptEvent::StartAnalysis,
        "AnalysisCompleted" => AttemptEvent::AnalysisCompleted,
        "MitigationInvoked" => AttemptEvent::MitigationInvoked,
        "HypothesisLikelyReachable" => AttemptEvent::HypothesisLikelyReachable,
        "InvestigationFinished" => AttemptEvent::InvestigationFinished,
        "EvaluateMitigationPlan" => AttemptEvent::EvaluateMitigationPlan,
        "EvaluateReachabilityPlan" => AttemptEvent::EvaluateReachabilityPlan,
        "MitigationCheckFinished" => {
            let ms = opt_str(o, "transition_envelope", "mitigation_status")?.ok_or_else(|| {
                PolicyError::InvalidSchema(
                    "MitigationCheckFinished requires mitigation_status".into(),
                )
            })?;
            AttemptEvent::MitigationCheckFinished(parse_mitigation_status(ms)?)
        }
        "ReachabilityCheckFinished" => AttemptEvent::ReachabilityCheckFinished,
        "DecideNext" => AttemptEvent::DecideNext,
        "FixCheckFinished" => AttemptEvent::FixCheckFinished,
        "CompleteSealing" => AttemptEvent::CompleteSealing,
        "RetrySealing" => AttemptEvent::RetrySealing,
        "AbandonPublication" => AttemptEvent::AbandonPublication,
        "PriorityStop" => AttemptEvent::PriorityStop,
        other => {
            return Err(PolicyError::InvalidSchema(format!(
                "unknown AttemptEvent: {other}"
            )));
        }
    };
    Ok(TransitionEnvelope {
        attempt_id: AttemptId::parse(req_str(o, "transition_envelope", "attempt_id")?)?,
        event_id: EventId::parse(req_str(o, "transition_envelope", "event_id")?)?,
        expected_state: parse_state_name(req_str(o, "transition_envelope", "expected_state")?)?,
        expected_seq: req_u64(o, "transition_envelope", "expected_seq")?,
        payload_digest: Sha256Digest::parse(req_str(o, "transition_envelope", "payload_digest")?)?,
        event,
    })
}

/// Parses a strict JSON [`TransitionGuards`] (used by `core-napi::submitTransition`).
pub fn decode_transition_guards(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<crate::fsm::TransitionGuards, PolicyError> {
    use crate::fsm::TransitionGuards;
    let val = parse_strict_json(bytes, max_bytes)?;
    let o = expect_object(&val, "transition_guards")?;
    expect_exact_keys(
        o,
        "transition_guards",
        &[],
        &[
            "investigation_allowed",
            "target_resolved",
            "coverage_complete",
            "absence_proven",
            "feasible_path_proven",
            "mitigation_check_authorized",
            "reachability_sandbox_authorized",
            "fix_check_eligible",
            "base_assessment",
            "seal_commit_succeeded",
            "frozen_content_reproducible",
        ],
    )?;
    let opt_bool = |k: &str| -> Result<bool, PolicyError> {
        match o.get(k) {
            None | Some(JcsValue::Null) => Ok(false),
            Some(JcsValue::Bool(b)) => Ok(*b),
            _ => Err(PolicyError::InvalidSchema(format!(
                "transition_guards.{k}: expected bool"
            ))),
        }
    };
    let base_assessment = match o.get("base_assessment") {
        None | Some(JcsValue::Null) => None,
        Some(v) => Some(base_snapshot_from_jcs(v)?),
    };
    Ok(TransitionGuards {
        investigation_allowed: opt_bool("investigation_allowed")?,
        target_resolved: opt_bool("target_resolved")?,
        coverage_complete: opt_bool("coverage_complete")?,
        absence_proven: opt_bool("absence_proven")?,
        feasible_path_proven: opt_bool("feasible_path_proven")?,
        mitigation_check_authorized: opt_bool("mitigation_check_authorized")?,
        reachability_sandbox_authorized: opt_bool("reachability_sandbox_authorized")?,
        fix_check_eligible: opt_bool("fix_check_eligible")?,
        base_assessment,
        seal_commit_succeeded: opt_bool("seal_commit_succeeded")?,
        frozen_content_reproducible: opt_bool("frozen_content_reproducible")?,
    })
}

/// Converts an [`AttemptContext`] into canonical [`JcsValue`].
pub fn attempt_context_to_jcs(ctx: &crate::fsm::AttemptContext) -> Result<JcsValue, PolicyError> {
    let mut m = BTreeMap::new();
    m.insert(
        "attempt_id".into(),
        JcsValue::String(ctx.attempt_id.as_str().into()),
    );
    m.insert(
        "state".into(),
        JcsValue::String(state_name(ctx.state).into()),
    );
    m.insert("seq".into(), int_val(ctx.seq)?);
    m.insert(
        "scheduling_closed".into(),
        JcsValue::Bool(ctx.scheduling_closed),
    );
    m.insert("fix_started".into(), JcsValue::Bool(ctx.fix_started));
    m.insert(
        "frozen_base_assessment".into(),
        ctx.frozen_base_assessment
            .as_ref()
            .map(base_snapshot_to_jcs)
            .unwrap_or(JcsValue::Null),
    );
    m.insert(
        "seal_retry_count".into(),
        int_val(u64::from(ctx.seal_retry_count))?,
    );
    m.insert(
        "max_seal_retries".into(),
        int_val(u64::from(ctx.max_seal_retries))?,
    );
    m.insert(
        "frozen_seq".into(),
        match ctx.frozen_seq {
            Some(s) => int_val(s)?,
            None => JcsValue::Null,
        },
    );
    Ok(JcsValue::Object(m))
}

/// Converts a [`TransitionEffect`] into canonical [`JcsValue`].
pub fn transition_effect_value(effect: &TransitionEffect) -> JcsValue {
    transition_effect_to_jcs(effect)
}

/// Parses a strict JSON [`crate::decision::PolicySpec`].
pub fn decode_policy_spec_jcs(val: &JcsValue) -> Result<crate::decision::PolicySpec, PolicyError> {
    let o = expect_object(val, "policy")?;
    expect_exact_keys(
        o,
        "policy",
        &[
            "version",
            "digest",
            "max_seal_retries",
            "allow_unverified_guidance_tier3",
            "is_watch_mode",
        ],
        &[],
    )?;
    let max_seal_retries = u32::try_from(req_u64(o, "policy", "max_seal_retries")?)
        .map_err(|_| PolicyError::InvalidSchema("max_seal_retries overflow".into()))?;
    Ok(crate::decision::PolicySpec {
        version: PolicyVersion::parse(req_str(o, "policy", "version")?)?,
        digest: Sha256Digest::parse(req_str(o, "policy", "digest")?)?,
        max_seal_retries,
        allow_unverified_guidance_tier3: req_bool(o, "policy", "allow_unverified_guidance_tier3")?,
        is_watch_mode: req_bool(o, "policy", "is_watch_mode")?,
    })
}

/// Decodes a strict JSON [`crate::decision::DecisionInput`] reusing exact bundle field schemas.
pub fn decode_decision_input(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<crate::decision::DecisionInput, PolicyError> {
    use crate::decision::{DecisionInput, FixComparisonInput, MitigationEvidence, ObligationState};
    let val = parse_strict_json(bytes, max_bytes)?;
    let o = expect_object(&val, "decision_input")?;
    expect_exact_keys(
        o,
        "decision_input",
        &[
            "attempt_id",
            "candidate_id",
            "repo_revision",
            "base_tree_digest",
            "scope_digest",
            "target_resolution",
            "policy",
            "coverage",
            "facts",
            "obligations",
            "incidents",
            "static_only",
            "patch_status",
            "remediation",
            "caveats",
            "uncertainty_reasons",
        ],
        &[
            "target_symbol_id",
            "mitigation",
            "frozen_base_assessment",
            "fix_comparison",
            "runs",
        ],
    )?;
    let cov_bytes = to_jcs_bytes(req_val(o, "decision_input", "coverage")?);
    let coverage = decode_coverage_report(&cov_bytes, max_bytes)?;

    let mut runs_by_id = BTreeMap::new();
    if let Some(runs_val) = o.get("runs")
        && !matches!(runs_val, JcsValue::Null)
    {
        let arr = match runs_val {
            JcsValue::Array(a) => a,
            _ => {
                return Err(PolicyError::InvalidSchema(
                    "decision_input.runs: expected array".into(),
                ));
            }
        };
        for item in arr {
            let r = run_from_jcs(item)?;
            runs_by_id.insert(r.run_id.clone(), r);
        }
    }

    let mut facts = Vec::new();
    for item in req_array(o, "decision_input", "facts")? {
        facts.push(fact_from_jcs(item)?);
    }

    let mut obligations = Vec::new();
    for item in req_array(o, "decision_input", "obligations")? {
        let oo = expect_object(item, "obligation")?;
        expect_exact_keys(
            oo,
            "obligation",
            &[
                "name",
                "open",
                "required_for_dismissal",
                "affected_by_failure",
            ],
            &[],
        )?;
        obligations.push(ObligationState {
            name: NonEmptyString::parse(req_str(oo, "obligation", "name")?)?,
            open: req_bool(oo, "obligation", "open")?,
            required_for_dismissal: req_bool(oo, "obligation", "required_for_dismissal")?,
            affected_by_failure: req_bool(oo, "obligation", "affected_by_failure")?,
        });
    }

    let mut incidents = BTreeSet::new();
    for item in req_array(o, "decision_input", "incidents")? {
        match item {
            JcsValue::String(s) => {
                incidents.insert(parse_incident(s)?);
            }
            _ => {
                return Err(PolicyError::InvalidSchema(
                    "incidents: expected string".into(),
                ));
            }
        }
    }

    let mitigation = match o.get("mitigation") {
        None | Some(JcsValue::Null) => None,
        Some(mv) => {
            let mo = expect_object(mv, "mitigation")?;
            expect_exact_keys(
                mo,
                "mitigation",
                &["status", "invoked_and_anchored", "validated_path_count"],
                &["dominance_ref", "all_paths_ref", "control_run_ref"],
            )?;
            let control_run = match opt_str(mo, "mitigation", "control_run_ref")? {
                Some(rid) => {
                    let key = NonEmptyString::parse(rid)?;
                    Some(runs_by_id.get(&key).cloned().ok_or_else(|| {
                        PolicyError::InvalidSchema(format!("unknown control_run_ref: {rid}"))
                    })?)
                }
                None => None,
            };
            let validated_path_count =
                usize::try_from(req_u64(mo, "mitigation", "validated_path_count")?).map_err(
                    |_| PolicyError::InvalidSchema("validated_path_count overflow".into()),
                )?;
            Some(MitigationEvidence {
                invoked_and_anchored: req_bool(mo, "mitigation", "invoked_and_anchored")?,
                validated_path_count,
                dominance_ref: opt_str(mo, "mitigation", "dominance_ref")?
                    .map(ArtifactId::parse)
                    .transpose()?,
                all_paths_ref: opt_str(mo, "mitigation", "all_paths_ref")?
                    .map(ArtifactId::parse)
                    .transpose()?,
                control_run,
                status: parse_mitigation_status(req_str(mo, "mitigation", "status")?)?,
            })
        }
    };

    let frozen_base_assessment = match o.get("frozen_base_assessment") {
        None | Some(JcsValue::Null) => None,
        Some(bv) => Some(base_assessment_from_jcs(bv)?),
    };

    let fix_comparison = match o.get("fix_comparison") {
        None | Some(JcsValue::Null) => None,
        Some(fv) => {
            let fo = expect_object(fv, "fix_comparison")?;
            expect_exact_keys(
                fo,
                "fix_comparison",
                &[
                    "comparison_id",
                    "diff_digest",
                    "applied_tree_digest",
                    "before_security",
                    "before_regression",
                    "after_security",
                    "after_regression",
                ],
                &[],
            )?;
            Some(FixComparisonInput {
                comparison_id: ComparisonId::parse(req_str(
                    fo,
                    "fix_comparison",
                    "comparison_id",
                )?)?,
                diff_digest: Sha256Digest::parse(req_str(fo, "fix_comparison", "diff_digest")?)?,
                applied_tree_digest: Sha256Digest::parse(req_str(
                    fo,
                    "fix_comparison",
                    "applied_tree_digest",
                )?)?,
                before_security: test_record_from_jcs(
                    req_val(fo, "fix_comparison", "before_security")?,
                    &runs_by_id,
                )?,
                before_regression: test_record_from_jcs(
                    req_val(fo, "fix_comparison", "before_regression")?,
                    &runs_by_id,
                )?,
                after_security: test_record_from_jcs(
                    req_val(fo, "fix_comparison", "after_security")?,
                    &runs_by_id,
                )?,
                after_regression: test_record_from_jcs(
                    req_val(fo, "fix_comparison", "after_regression")?,
                    &runs_by_id,
                )?,
            })
        }
    };

    let mut remediation = Vec::new();
    for item in req_array(o, "decision_input", "remediation")? {
        remediation.push(remediation_from_jcs(item)?);
    }

    let mut caveats = Vec::new();
    for item in req_array(o, "decision_input", "caveats")? {
        caveats.push(caveat_from_jcs(item)?);
    }

    let mut uncertainty_reasons = Vec::new();
    for item in req_array(o, "decision_input", "uncertainty_reasons")? {
        uncertainty_reasons.push(uncertainty_from_jcs(item)?);
    }

    Ok(DecisionInput {
        attempt_id: AttemptId::parse(req_str(o, "decision_input", "attempt_id")?)?,
        candidate_id: CandidateId::parse(req_str(o, "decision_input", "candidate_id")?)?,
        repo_revision: GitCommitSha::parse(req_str(o, "decision_input", "repo_revision")?)?,
        base_tree_digest: Sha256Digest::parse(req_str(o, "decision_input", "base_tree_digest")?)?,
        scope_digest: Sha256Digest::parse(req_str(o, "decision_input", "scope_digest")?)?,
        target_resolution: parse_target_res(req_str(o, "decision_input", "target_resolution")?)?,
        target_symbol_id: opt_str(o, "decision_input", "target_symbol_id")?
            .map(OpaqueSymbolId::parse)
            .transpose()?,
        policy: decode_policy_spec_jcs(req_val(o, "decision_input", "policy")?)?,
        coverage,
        facts,
        obligations,
        incidents,
        static_only: req_bool(o, "decision_input", "static_only")?,
        mitigation,
        frozen_base_assessment,
        patch_status: parse_patch_status(req_str(o, "decision_input", "patch_status")?)?,
        fix_comparison,
        remediation,
        caveats,
        uncertainty_reasons,
    })
}

/// Encodes a [`crate::decision::DecisionOutput`] to canonical RFC 8785 JSON bytes.
pub fn encode_decision_output(
    out: &crate::decision::DecisionOutput,
) -> Result<Vec<u8>, PolicyError> {
    let mut m = BTreeMap::new();
    m.insert(
        "coverage_status".into(),
        JcsValue::String(coverage_status_to_str(out.coverage_status).into()),
    );
    m.insert(
        "verdict".into(),
        JcsValue::String(verdict_to_str(out.verdict).into()),
    );
    m.insert(
        "subject".into(),
        JcsValue::String(subject_to_str(out.subject).into()),
    );
    m.insert(
        "decision_rule_id".into(),
        JcsValue::String(out.decision_rule_id.as_str().into()),
    );
    m.insert(
        "proof_origin".into(),
        JcsValue::String(origin_to_str(out.proof_origin).into()),
    );
    m.insert("advisory".into(), JcsValue::Bool(out.advisory));
    m.insert(
        "review_required".into(),
        JcsValue::Bool(out.review_required),
    );
    m.insert(
        "base_assessment".into(),
        base_assessment_to_jcs(&out.base_assessment),
    );
    m.insert(
        "mitigation_status".into(),
        JcsValue::String(mitigation_status_to_str(out.mitigation_status).into()),
    );
    m.insert(
        "patch_status".into(),
        JcsValue::String(patch_status_to_str(out.patch_status).into()),
    );
    m.insert(
        "facts".into(),
        JcsValue::Array(out.facts.iter().map(fact_to_jcs).collect()),
    );
    m.insert(
        "caveats".into(),
        JcsValue::Array(out.caveats.iter().map(caveat_to_jcs).collect()),
    );
    m.insert(
        "uncertainty_reasons".into(),
        JcsValue::Array(
            out.uncertainty_reasons
                .iter()
                .map(uncertainty_to_jcs)
                .collect(),
        ),
    );
    let mut rem_arr = Vec::with_capacity(out.remediation.len());
    for item in &out.remediation {
        rem_arr.push(remediation_to_jcs(item)?);
    }
    m.insert("remediation".into(), JcsValue::Array(rem_arr));
    Ok(to_jcs_bytes(&JcsValue::Object(m)))
}

/// Encodes a [`RunRecord`] to canonical [`JcsValue`].
pub fn run_record_to_jcs(r: &RunRecord) -> JcsValue {
    run_to_jcs(r)
}

/// Decodes a [`RunRecord`] from canonical [`JcsValue`].
pub fn run_record_from_jcs(val: &JcsValue) -> Result<RunRecord, PolicyError> {
    run_from_jcs(val)
}

/// Decodes an [`ArtifactKind`] string label.
pub fn parse_artifact_kind_label(s: &str) -> Result<ArtifactKind, PolicyError> {
    parse_artifact_kind(s)
}

fn base_assessment_to_jcs(ba: &BaseAssessment) -> JcsValue {
    let mut m = BTreeMap::new();
    m.insert(
        "verdict".into(),
        JcsValue::String(verdict_to_str(ba.verdict).into()),
    );
    m.insert(
        "proof_origin".into(),
        JcsValue::String(origin_to_str(ba.proof_origin).into()),
    );
    m.insert(
        "rule_id".into(),
        JcsValue::String(ba.rule_id.as_str().into()),
    );
    m.insert(
        "evidence_refs".into(),
        JcsValue::Array(
            ba.evidence_refs
                .iter()
                .map(|r| JcsValue::String(r.as_str().into()))
                .collect(),
        ),
    );
    JcsValue::Object(m)
}

fn base_assessment_from_jcs(val: &JcsValue) -> Result<BaseAssessment, PolicyError> {
    let bao = expect_object(val, "base_assessment")?;
    expect_exact_keys(
        bao,
        "base_assessment",
        &["verdict", "proof_origin", "rule_id", "evidence_refs"],
        &[],
    )?;
    let rule_s = req_str(bao, "base_assessment", "rule_id")?;
    let rule_id = DecisionRuleId::from_policy_label(rule_s)
        .ok_or_else(|| PolicyError::InvalidSchema(format!("unknown base rule_id: {rule_s}")))?;
    let mut refs = BTreeSet::new();
    for ev in req_array(bao, "base_assessment", "evidence_refs")? {
        match ev {
            JcsValue::String(s) => {
                refs.insert(ArtifactId::parse(s.as_str())?);
            }
            _ => {
                return Err(PolicyError::InvalidSchema(
                    "base_assessment.evidence_refs: expected string".into(),
                ));
            }
        }
    }
    Ok(BaseAssessment {
        verdict: parse_verdict(req_str(bao, "base_assessment", "verdict")?)?,
        proof_origin: parse_origin(req_str(bao, "base_assessment", "proof_origin")?)?,
        rule_id,
        evidence_refs: refs,
    })
}

fn fact_to_jcs(f: &Fact) -> JcsValue {
    let mut fm = BTreeMap::new();
    fm.insert(
        "attempt_id".into(),
        JcsValue::String(f.attempt_id.as_str().into()),
    );
    fm.insert(
        "candidate_id".into(),
        JcsValue::String(f.candidate_id.as_str().into()),
    );
    fm.insert(
        "repo_revision".into(),
        JcsValue::String(f.repo_revision.as_str().into()),
    );
    fm.insert(
        "base_tree_digest".into(),
        JcsValue::String(f.base_tree_digest.as_str().into()),
    );
    fm.insert(
        "scope_digest".into(),
        JcsValue::String(f.scope_digest.as_str().into()),
    );
    fm.insert(
        "claim".into(),
        JcsValue::String(claim_to_str(f.claim).into()),
    );
    fm.insert(
        "subject".into(),
        JcsValue::String(subject_to_str(f.subject).into()),
    );
    fm.insert(
        "origin".into(),
        JcsValue::String(origin_to_str(f.origin).into()),
    );
    fm.insert(
        "status".into(),
        JcsValue::String(fact_status_to_str(f.status).into()),
    );
    fm.insert(
        "evidence_refs".into(),
        JcsValue::Array(
            f.evidence_refs
                .iter()
                .map(|r| JcsValue::String(r.as_str().into()))
                .collect(),
        ),
    );
    JcsValue::Object(fm)
}

fn fact_from_jcs(item: &JcsValue) -> Result<Fact, PolicyError> {
    let fo = expect_object(item, "fact")?;
    expect_exact_keys(
        fo,
        "fact",
        &[
            "attempt_id",
            "candidate_id",
            "repo_revision",
            "base_tree_digest",
            "scope_digest",
            "claim",
            "subject",
            "origin",
            "status",
            "evidence_refs",
        ],
        &[],
    )?;
    let mut refs = BTreeSet::new();
    for ev in req_array(fo, "fact", "evidence_refs")? {
        match ev {
            JcsValue::String(s) => {
                refs.insert(ArtifactId::parse(s.as_str())?);
            }
            _ => {
                return Err(PolicyError::InvalidSchema(
                    "fact.evidence_refs: expected string".into(),
                ));
            }
        }
    }
    Ok(Fact {
        attempt_id: AttemptId::parse(req_str(fo, "fact", "attempt_id")?)?,
        candidate_id: CandidateId::parse(req_str(fo, "fact", "candidate_id")?)?,
        repo_revision: GitCommitSha::parse(req_str(fo, "fact", "repo_revision")?)?,
        base_tree_digest: Sha256Digest::parse(req_str(fo, "fact", "base_tree_digest")?)?,
        scope_digest: Sha256Digest::parse(req_str(fo, "fact", "scope_digest")?)?,
        claim: parse_claim(req_str(fo, "fact", "claim")?)?,
        subject: parse_subject(req_str(fo, "fact", "subject")?)?,
        origin: parse_origin(req_str(fo, "fact", "origin")?)?,
        status: parse_fact_status(req_str(fo, "fact", "status")?)?,
        evidence_refs: refs,
    })
}

fn caveat_to_jcs(c: &Caveat) -> JcsValue {
    let mut cm = BTreeMap::new();
    cm.insert("code".into(), JcsValue::String(c.code.as_str().into()));
    cm.insert(
        "subject".into(),
        JcsValue::String(c.subject.as_str().into()),
    );
    cm.insert(
        "evidence_id".into(),
        JcsValue::String(c.evidence_id.as_str().into()),
    );
    cm.insert("detail".into(), JcsValue::String(c.detail.as_str().into()));
    JcsValue::Object(cm)
}

fn caveat_from_jcs(item: &JcsValue) -> Result<Caveat, PolicyError> {
    let co = expect_object(item, "caveat")?;
    expect_exact_keys(
        co,
        "caveat",
        &["code", "subject", "evidence_id", "detail"],
        &[],
    )?;
    Ok(Caveat {
        code: NonEmptyString::parse(req_str(co, "caveat", "code")?)?,
        subject: NonEmptyString::parse(req_str(co, "caveat", "subject")?)?,
        evidence_id: ArtifactId::parse(req_str(co, "caveat", "evidence_id")?)?,
        detail: NonEmptyString::parse(req_str(co, "caveat", "detail")?)?,
    })
}

fn uncertainty_to_jcs(u: &UncertaintyReason) -> JcsValue {
    let mut um = BTreeMap::new();
    um.insert(
        "code".into(),
        JcsValue::String(uncertainty_to_str(u.code).into()),
    );
    um.insert(
        "subject".into(),
        JcsValue::String(u.subject.as_str().into()),
    );
    um.insert(
        "evidence_id".into(),
        JcsValue::String(u.evidence_id.clone()),
    );
    um.insert(
        "affected_claims".into(),
        JcsValue::Array(
            u.affected_claims
                .iter()
                .map(|c| JcsValue::String(c.as_str().into()))
                .collect(),
        ),
    );
    JcsValue::Object(um)
}

fn uncertainty_from_jcs(item: &JcsValue) -> Result<UncertaintyReason, PolicyError> {
    let uo = expect_object(item, "uncertainty_reason")?;
    expect_exact_keys(
        uo,
        "uncertainty_reason",
        &["code", "subject", "evidence_id", "affected_claims"],
        &[],
    )?;
    let mut affected = BTreeSet::new();
    for ac in req_array(uo, "uncertainty_reason", "affected_claims")? {
        match ac {
            JcsValue::String(s) => {
                affected.insert(NonEmptyString::parse(s.as_str())?);
            }
            _ => {
                return Err(PolicyError::InvalidSchema(
                    "affected_claims: expected string".into(),
                ));
            }
        }
    }
    Ok(UncertaintyReason {
        code: parse_uncertainty(req_str(uo, "uncertainty_reason", "code")?)?,
        subject: NonEmptyString::parse(req_str(uo, "uncertainty_reason", "subject")?)?,
        evidence_id: req_str(uo, "uncertainty_reason", "evidence_id")?.to_owned(),
        affected_claims: affected,
    })
}

fn remediation_to_jcs(item: &RemediationAdvice) -> Result<JcsValue, PolicyError> {
    let mut rm = BTreeMap::new();
    rm.insert("tier".into(), int_val(item.tier() as u64)?);
    match item {
        RemediationAdvice::Tier1Upgrade {
            package,
            installed,
            fixed_range,
            fixed_version,
            direct,
        } => {
            rm.insert("package".into(), JcsValue::String(package.clone()));
            rm.insert("installed".into(), JcsValue::String(installed.clone()));
            rm.insert("fixed_range".into(), JcsValue::String(fixed_range.clone()));
            rm.insert(
                "fixed_version".into(),
                opt_str_val(fixed_version.as_deref()),
            );
            rm.insert("direct".into(), JcsValue::Bool(*direct));
        }
        RemediationAdvice::Tier2VerifiedPatch {
            patch_ref,
            diff_digest,
        } => {
            rm.insert(
                "patch_ref".into(),
                JcsValue::String(patch_ref.as_str().into()),
            );
            rm.insert(
                "diff_digest".into(),
                JcsValue::String(diff_digest.as_str().into()),
            );
        }
        RemediationAdvice::Tier3UnverifiedGuidance { guidance_ref } => {
            rm.insert(
                "guidance_ref".into(),
                JcsValue::String(guidance_ref.as_str().into()),
            );
        }
    }
    Ok(JcsValue::Object(rm))
}

fn remediation_from_jcs(item: &JcsValue) -> Result<RemediationAdvice, PolicyError> {
    let ro = expect_object(item, "remediation")?;
    let tier = req_u64(ro, "remediation", "tier")?;
    match tier {
        1 => {
            expect_exact_keys(
                ro,
                "remediation[tier=1]",
                &["tier", "package", "installed", "fixed_range", "direct"],
                &["fixed_version"],
            )?;
            RemediationAdvice::tier1_upgrade(
                req_str(ro, "remediation[tier=1]", "package")?,
                req_str(ro, "remediation[tier=1]", "installed")?,
                req_str(ro, "remediation[tier=1]", "fixed_range")?,
                opt_str(ro, "remediation[tier=1]", "fixed_version")?.map(str::to_owned),
                req_bool(ro, "remediation[tier=1]", "direct")?,
            )
        }
        2 => {
            expect_exact_keys(
                ro,
                "remediation[tier=2]",
                &["tier", "patch_ref", "diff_digest"],
                &[],
            )?;
            Ok(RemediationAdvice::Tier2VerifiedPatch {
                patch_ref: ArtifactId::parse(req_str(ro, "remediation[tier=2]", "patch_ref")?)?,
                diff_digest: Sha256Digest::parse(req_str(
                    ro,
                    "remediation[tier=2]",
                    "diff_digest",
                )?)?,
            })
        }
        3 => {
            expect_exact_keys(ro, "remediation[tier=3]", &["tier", "guidance_ref"], &[])?;
            Ok(RemediationAdvice::Tier3UnverifiedGuidance {
                guidance_ref: ArtifactId::parse(req_str(
                    ro,
                    "remediation[tier=3]",
                    "guidance_ref",
                )?)?,
            })
        }
        other => Err(PolicyError::InvalidSchema(format!(
            "invalid remediation tier: {other}"
        ))),
    }
}
