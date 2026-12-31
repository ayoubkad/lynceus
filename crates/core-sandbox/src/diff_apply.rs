//! Scoped unified diff validation and ephemeral patched-copy application
//! (`docs/Architecture.md` v3.1 §3.3.5, §7.3).
//!
//! Applies authorized patches solely to an in-memory ephemeral copy — never mutating `/repo-ro`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Component;

use core_policy::{
    JcsValue, SafeJsonInt, SecretRedactor, Sha256Digest, sha256_digest, to_jcs_bytes,
};

use crate::error::SandboxError;

/// Authorized unified patch diff scoped to explicit allowed repository-relative paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedPatchDiff {
    /// Raw unified diff UTF-8 bytes.
    pub unified_diff: Vec<u8>,
    /// Allowed repository-relative target file paths that this diff may modify.
    pub allowed_paths: BTreeSet<String>,
}

/// Verified result of applying an [`AuthorizedPatchDiff`] to a base file map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedPatchCopy {
    /// SHA-256 digest of the verified unified diff bytes.
    pub diff_digest: Sha256Digest,
    /// Canonical SHA-256 digest of the resulting patched tree.
    pub applied_tree_digest: Sha256Digest,
    /// Patched file contents ready to be written into the ephemeral `/work` copy.
    pub patched_files: BTreeMap<String, Vec<u8>>,
    /// Relative paths actually modified.
    pub modified_paths: Vec<String>,
}

/// Validates redaction integrity, scope boundaries, and exact context matching, then applies
/// `diff` to an ephemeral copy of `base_files` (§3.3.5, §7.3).
pub fn validate_and_apply_diff(
    base_files: &BTreeMap<String, Vec<u8>>,
    diff: &AuthorizedPatchDiff,
    redactor: &SecretRedactor,
) -> Result<AppliedPatchCopy, SandboxError> {
    if diff.unified_diff.is_empty() {
        return Err(SandboxError::PatchRejected("patch diff is empty".into()));
    }
    // §3.3.5: Any redaction or truncation inside a fix diff invalidates ValidatedFix.
    let redact_check = redactor.redact(&diff.unified_diff, true, &[]);
    if redact_check.required_evidence_destroyed {
        return Err(SandboxError::PatchRejected(
            "fix diff altered by secret redaction or truncation (§3.3.5)".into(),
        ));
    }

    let diff_text = std::str::from_utf8(&diff.unified_diff)
        .map_err(|_| SandboxError::PatchRejected("patch diff must be valid UTF-8".into()))?;
    let file_patches = parse_unified_diff(diff_text)?;
    if file_patches.is_empty() {
        return Err(SandboxError::PatchRejected(
            "patch diff contains no file hunks".into(),
        ));
    }

    let mut patched_files = base_files.clone();
    let base_tree_digest = compute_tree_digest(base_files)?;
    let mut modified_paths = Vec::new();

    for fp in file_patches {
        validate_rel_path(&fp.path)?;
        if fp.path.split('/').any(|s| s.eq_ignore_ascii_case(".git")) {
            return Err(SandboxError::PatchRejected(
                "patch diff must not touch .git/".into(),
            ));
        }
        if !diff.allowed_paths.contains(&fp.path) {
            return Err(SandboxError::PatchRejected(format!(
                "patch touches out-of-scope file '{}'",
                fp.path
            )));
        }
        let original = patched_files.get(&fp.path).ok_or_else(|| {
            SandboxError::PatchRejected(format!(
                "patch target file '{}' does not exist in base snapshot",
                fp.path
            ))
        })?;
        let orig_text = std::str::from_utf8(original).map_err(|_| {
            SandboxError::PatchRejected(format!("base file '{}' is not valid UTF-8", fp.path))
        })?;
        let updated = apply_hunks(orig_text, &fp.hunks, &fp.path)?;
        patched_files.insert(fp.path.clone(), updated.into_bytes());
        modified_paths.push(fp.path);
    }

    modified_paths.sort();
    let diff_digest = sha256_digest(&diff.unified_diff);
    let applied_tree_digest = compute_tree_digest(&patched_files)?;
    if applied_tree_digest == base_tree_digest {
        return Err(SandboxError::PatchRejected(
            "no-op patch diff leaves tree unchanged".into(),
        ));
    }

    Ok(AppliedPatchCopy {
        diff_digest,
        applied_tree_digest,
        patched_files,
        modified_paths,
    })
}

/// Computes canonical SHA-256 digest over a sorted file map `(path, sha256, size_bytes)`.
pub fn compute_tree_digest(
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Sha256Digest, SandboxError> {
    let mut arr = Vec::with_capacity(files.len());
    for (path, bytes) in files {
        let mut obj = BTreeMap::new();
        obj.insert("path".to_owned(), JcsValue::String(path.clone()));
        obj.insert(
            "sha256".to_owned(),
            JcsValue::String(sha256_digest(bytes).as_str().to_owned()),
        );
        let len = i64::try_from(bytes.len())
            .map_err(|_| SandboxError::PatchRejected("file size overflow".into()))?;
        obj.insert(
            "size_bytes".to_owned(),
            JcsValue::Int(SafeJsonInt::parse(len)?),
        );
        arr.push(JcsValue::Object(obj));
    }
    Ok(sha256_digest(&to_jcs_bytes(&JcsValue::Array(arr))))
}

struct FilePatch {
    path: String,
    hunks: Vec<Hunk>,
}

struct Hunk {
    old_start: usize,
    old_count: usize,
    lines: Vec<(char, String)>,
}

fn parse_unified_diff(text: &str) -> Result<Vec<FilePatch>, SandboxError> {
    let lines: Vec<&str> = text.lines().collect();
    let mut patches = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        if let Some(old_raw) = line.strip_prefix("--- ") {
            let Some(new_line) = lines.get(i + 1) else {
                return Err(SandboxError::PatchRejected("missing '+++' header".into()));
            };
            let Some(new_raw) = new_line.strip_prefix("+++ ") else {
                return Err(SandboxError::PatchRejected(
                    "expected '+++' after '---'".into(),
                ));
            };
            let old_path = strip_diff_prefix(old_raw);
            let new_path = strip_diff_prefix(new_raw);
            if old_path != new_path {
                return Err(SandboxError::PatchRejected(format!(
                    "file renames/mismatched headers forbidden in P0 patch diff ('{old_path}' vs '{new_path}')"
                )));
            }
            i += 2;
            let mut hunks = Vec::new();
            while i < lines.len() && lines[i].starts_with("@@ ") {
                let (old_start, old_count, new_count) = parse_hunk_header(lines[i])?;
                i += 1;
                let mut old_remaining = old_count;
                let mut new_remaining = new_count;
                let mut hunk_lines = Vec::new();
                while old_remaining > 0 || new_remaining > 0 {
                    let Some(&hl) = lines.get(i) else {
                        return Err(SandboxError::PatchRejected(
                            "truncated hunk: fewer lines than declared in header".into(),
                        ));
                    };
                    let Some(prefix) = hl.chars().next() else {
                        return Err(SandboxError::PatchRejected("empty line inside hunk".into()));
                    };
                    match prefix {
                        ' ' => {
                            if old_remaining == 0 || new_remaining == 0 {
                                return Err(SandboxError::PatchRejected(
                                    "hunk context line exceeds declared count".into(),
                                ));
                            }
                            old_remaining -= 1;
                            new_remaining -= 1;
                            hunk_lines.push((prefix, hl[1..].to_owned()));
                        }
                        '-' => {
                            if old_remaining == 0 {
                                return Err(SandboxError::PatchRejected(
                                    "hunk deletion line exceeds declared old count".into(),
                                ));
                            }
                            old_remaining -= 1;
                            hunk_lines.push((prefix, hl[1..].to_owned()));
                        }
                        '+' => {
                            if new_remaining == 0 {
                                return Err(SandboxError::PatchRejected(
                                    "hunk addition line exceeds declared new count".into(),
                                ));
                            }
                            new_remaining -= 1;
                            hunk_lines.push((prefix, hl[1..].to_owned()));
                        }
                        '\\' => {} // "\ No newline at end of file"
                        _ => {
                            return Err(SandboxError::PatchRejected(format!(
                                "invalid hunk line prefix '{prefix}'"
                            )));
                        }
                    }
                    i += 1;
                }
                // Consume trailing "\ No newline at end of file" immediately following hunk end.
                while lines.get(i).is_some_and(|l| l.starts_with('\\')) {
                    i += 1;
                }
                hunks.push(Hunk {
                    old_start,
                    old_count,
                    lines: hunk_lines,
                });
            }
            if hunks.is_empty() {
                return Err(SandboxError::PatchRejected(format!(
                    "no hunks found for '{new_path}'"
                )));
            }
            patches.push(FilePatch {
                path: new_path.to_owned(),
                hunks,
            });
        } else {
            i += 1;
        }
    }
    Ok(patches)
}

fn strip_diff_prefix(raw: &str) -> &str {
    let trimmed = raw.split('\t').next().unwrap_or(raw).trim();
    trimmed
        .strip_prefix("a/")
        .or_else(|| trimmed.strip_prefix("b/"))
        .unwrap_or(trimmed)
}

fn parse_hunk_header(header: &str) -> Result<(usize, usize, usize), SandboxError> {
    let body = header
        .strip_prefix("@@ ")
        .and_then(|s| s.split(" @@").next())
        .ok_or_else(|| SandboxError::PatchRejected(format!("malformed hunk header '{header}'")))?;
    let mut parts = body.split_whitespace();
    let old_part = parts
        .next()
        .and_then(|s| s.strip_prefix('-'))
        .ok_or_else(|| SandboxError::PatchRejected(format!("malformed old range in '{header}'")))?;
    let new_part = parts
        .next()
        .and_then(|s| s.strip_prefix('+'))
        .ok_or_else(|| SandboxError::PatchRejected(format!("malformed new range in '{header}'")))?;
    let (start_s, count_s) = match old_part.split_once(',') {
        Some((s, c)) => (s, c),
        None => (old_part, "1"),
    };
    let (_, new_count_s) = match new_part.split_once(',') {
        Some((s, c)) => (s, c),
        None => (new_part, "1"),
    };
    let start: usize = start_s
        .parse()
        .map_err(|_| SandboxError::PatchRejected("invalid hunk start line".into()))?;
    let old_count: usize = count_s
        .parse()
        .map_err(|_| SandboxError::PatchRejected("invalid hunk old line count".into()))?;
    let new_count: usize = new_count_s
        .parse()
        .map_err(|_| SandboxError::PatchRejected("invalid hunk new line count".into()))?;
    if start == 0 {
        return Err(SandboxError::PatchRejected(
            "hunk start must be >= 1".into(),
        ));
    }
    Ok((start, old_count, new_count))
}

fn apply_hunks(original: &str, hunks: &[Hunk], path: &str) -> Result<String, SandboxError> {
    let orig_lines: Vec<String> = original.split('\n').map(str::to_owned).collect();
    let mut out = Vec::new();
    let mut cursor = 0usize;

    for hunk in hunks {
        let start_idx = hunk.old_start - 1;
        if start_idx < cursor || start_idx > orig_lines.len() {
            return Err(SandboxError::PatchRejected(format!(
                "hunk start {} out of bounds for '{path}'",
                hunk.old_start
            )));
        }
        out.extend_from_slice(&orig_lines[cursor..start_idx]);
        let mut old_consumed = 0usize;
        let mut idx = start_idx;

        for (op, text) in &hunk.lines {
            match op {
                ' ' => {
                    let Some(actual) = orig_lines.get(idx) else {
                        return Err(SandboxError::PatchRejected(format!(
                            "context line past EOF in '{path}'"
                        )));
                    };
                    if actual != text {
                        return Err(SandboxError::PatchRejected(format!(
                            "context mismatch in '{path}' at line {}",
                            idx + 1
                        )));
                    }
                    out.push(actual.clone());
                    idx += 1;
                    old_consumed += 1;
                }
                '-' => {
                    let Some(actual) = orig_lines.get(idx) else {
                        return Err(SandboxError::PatchRejected(format!(
                            "deletion past EOF in '{path}'"
                        )));
                    };
                    if actual != text {
                        return Err(SandboxError::PatchRejected(format!(
                            "deletion mismatch in '{path}' at line {}",
                            idx + 1
                        )));
                    }
                    idx += 1;
                    old_consumed += 1;
                }
                '+' => {
                    out.push(text.clone());
                }
                _ => {
                    return Err(SandboxError::PatchRejected(
                        "unsupported hunk operator".into(),
                    ));
                }
            }
        }
        if old_consumed != hunk.old_count {
            return Err(SandboxError::PatchRejected(format!(
                "hunk old count mismatch in '{path}': expected {}, got {old_consumed}",
                hunk.old_count
            )));
        }
        cursor = idx;
    }

    if cursor < orig_lines.len() {
        out.extend_from_slice(&orig_lines[cursor..]);
    }
    Ok(out.join("\n"))
}

fn validate_rel_path(path: &str) -> Result<(), SandboxError> {
    if path.is_empty() || path.starts_with('/') || path.contains('\\') || path.contains('\0') {
        return Err(SandboxError::PatchRejected(format!(
            "unsafe patch path '{path}'"
        )));
    }
    for comp in std::path::Path::new(path).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(SandboxError::PatchRejected(format!(
                "disallowed path component in patch '{path}'"
            )));
        }
    }
    Ok(())
}
