//! Scoped unified diff validation and ephemeral patched-copy application
//! (`docs/Architecture.md` v3.1 §3.3.5, §7.3).
//!
//! Applies authorized patches solely to an in-memory ephemeral copy — never mutating `/repo-ro`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use core_policy::{
    JcsValue, SafeJsonInt, SecretRedactor, Sha256Digest, sha256_digest, to_jcs_bytes,
};

use crate::error::SandboxError;
use crate::spec::validate_existing_snapshot_dir;

const MAX_SNAPSHOT_FILES: usize = 10_000;
const MAX_SINGLE_SNAPSHOT_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOTAL_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;
/// Maximum permitted unified diff size (256 KiB hard ceiling, matching `PatchGeneratorOutputSchema`).
pub const MAX_DIFF_BYTES: usize = 262_144;

/// Owned ephemeral patched copy directory removed unconditionally on drop (§7.3).
pub struct EphemeralPatchedDir {
    path: PathBuf,
}

impl EphemeralPatchedDir {
    /// Returns the canonical path of the ephemeral patched directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralPatchedDir {
    fn drop(&mut self) {
        remove_readonly_patched_tree(&self.path);
    }
}

/// Snapshot regular file contents paired with repository-relative executable paths.
pub type SnapshotContents = (BTreeMap<String, Vec<u8>>, BTreeSet<String>);

/// Reads all regular files from an immutable snapshot directory without following symlinks,
/// returning `(files_by_rel_path, executable_rel_paths)`.
pub fn read_snapshot_files(
    snapshot_dir: &Path,
    bound_snapshot_root: Option<&Path>,
) -> Result<SnapshotContents, SandboxError> {
    let canon_root = validate_existing_snapshot_dir(snapshot_dir, bound_snapshot_root)?;
    let mut files = BTreeMap::new();
    let mut executables = BTreeSet::new();
    let mut total_bytes = 0usize;
    collect_snapshot_dir_recursive(
        &canon_root,
        &canon_root,
        &mut files,
        &mut executables,
        &mut total_bytes,
    )?;
    Ok((files, executables))
}

fn collect_snapshot_dir_recursive(
    root: &Path,
    dir: &Path,
    files: &mut BTreeMap<String, Vec<u8>>,
    executables: &mut BTreeSet<String>,
    total_bytes: &mut usize,
) -> Result<(), SandboxError> {
    let read_dir = fs::read_dir(dir)
        .map_err(|e| SandboxError::PatchRejected(format!("cannot read snapshot dir: {e}")))?;
    let mut entries: Vec<_> = read_dir
        .collect::<Result<_, _>>()
        .map_err(|e| SandboxError::PatchRejected(format!("snapshot dir entry error: {e}")))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(".git"))
        {
            return Err(SandboxError::PatchRejected(
                "snapshot directory must not contain .git/".into(),
            ));
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| SandboxError::PatchRejected(format!("snapshot stat failed: {e}")))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            // Never follow symlinks inside snapshot directories.
            continue;
        }
        if ft.is_dir() {
            collect_snapshot_dir_recursive(root, &path, files, executables, total_bytes)?;
            continue;
        }
        if !ft.is_file() {
            return Err(SandboxError::PatchRejected(
                "snapshot contains non-regular file entry".into(),
            ));
        }
        if files.len() >= MAX_SNAPSHOT_FILES {
            return Err(SandboxError::PatchRejected(
                "snapshot file count exceeds limit".into(),
            ));
        }
        let len = usize::try_from(meta.len())
            .map_err(|_| SandboxError::PatchRejected("snapshot file length overflow".into()))?;
        if len > MAX_SINGLE_SNAPSHOT_FILE_BYTES {
            return Err(SandboxError::PatchRejected(
                "snapshot file exceeds single-file size limit".into(),
            ));
        }
        *total_bytes = total_bytes
            .checked_add(len)
            .ok_or_else(|| SandboxError::PatchRejected("snapshot size overflow".into()))?;
        if *total_bytes > MAX_TOTAL_SNAPSHOT_BYTES {
            return Err(SandboxError::PatchRejected(
                "snapshot total size exceeds limit".into(),
            ));
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|_| SandboxError::PatchRejected("snapshot prefix error".into()))?
            .to_str()
            .ok_or_else(|| {
                SandboxError::PatchRejected("snapshot entry path must be valid UTF-8".into())
            })?
            .replace('\\', "/");
        validate_rel_path(&rel)?;
        let bytes = fs::read(&path)
            .map_err(|e| SandboxError::PatchRejected(format!("cannot read snapshot file: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 != 0 {
                executables.insert(rel.clone());
            }
        }
        files.insert(rel, bytes);
    }
    Ok(())
}

/// Materializes an [`AppliedPatchCopy`] into a dedicated CSPRNG-named ephemeral read-only
/// directory under the canonicalized system temp dir (`0o555` dirs, `0o444`/`0o555` files so
/// non-root container UIDs such as `65532` can read `/repo-ro:ro` on native Linux Docker).
/// Automatically restores write bits and removes on drop (§7.3).
pub fn materialize_ephemeral_patched_dir(
    applied: &AppliedPatchCopy,
    executable_paths: &BTreeSet<String>,
) -> Result<EphemeralPatchedDir, SandboxError> {
    materialize_ephemeral_readonly_dir_inner(
        "lynceus-patched",
        &applied.patched_files,
        executable_paths,
    )
}

/// Materializes an immutable read-only file map into a dedicated CSPRNG-named ephemeral
/// directory (`0o555` dirs, `0o444`/`0o555` files) readable by non-root container `uid=65532`
/// on native Linux Docker while allowing the source `RepoSession` snapshot dir to remain `0o700`.
pub fn materialize_ephemeral_readonly_dir(
    files: &BTreeMap<String, Vec<u8>>,
    executable_paths: &BTreeSet<String>,
) -> Result<EphemeralPatchedDir, SandboxError> {
    materialize_ephemeral_readonly_dir_inner("lynceus-ro", files, executable_paths)
}

fn materialize_ephemeral_readonly_dir_inner(
    prefix: &str,
    files: &BTreeMap<String, Vec<u8>>,
    executable_paths: &BTreeSet<String>,
) -> Result<EphemeralPatchedDir, SandboxError> {
    let mut rand_bytes = [0u8; 16];
    getrandom::fill(&mut rand_bytes).map_err(|e| {
        SandboxError::PatchRejected(format!("csprng failed for patched temp dir: {e}"))
    })?;
    let mut suffix = String::with_capacity(32);
    for b in rand_bytes {
        suffix.push(hex_nibble(b >> 4));
        suffix.push(hex_nibble(b & 0x0f));
    }
    let tmp_root = fs::canonicalize(std::env::temp_dir())
        .map_err(|e| SandboxError::PatchRejected(format!("cannot canonicalize temp dir: {e}")))?;
    let dir_path = tmp_root.join(format!("{prefix}-{suffix}"));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        // Private while populating; sealed to 0o555 (non-writable, readable by uid=65532) before return.
        builder.mode(0o700);
    }
    builder.create(&dir_path).map_err(|e| {
        SandboxError::PatchRejected(format!("cannot create ephemeral patched dir: {e}"))
    })?;
    let guard = EphemeralPatchedDir { path: dir_path };

    for (rel, bytes) in files {
        validate_rel_path(rel)?;
        if rel.split('/').any(|s| s.eq_ignore_ascii_case(".git")) {
            return Err(SandboxError::PatchRejected(
                "patched file must not touch .git/".into(),
            ));
        }
        let target = guard.path.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                SandboxError::PatchRejected(format!("cannot create patched parent dir: {e}"))
            })?;
        }
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        let file_mode = {
            use std::os::unix::fs::OpenOptionsExt;
            let mode = if executable_paths.contains(rel) {
                0o555
            } else {
                0o444
            };
            opts.mode(mode);
            mode
        };
        let mut file = opts
            .open(&target)
            .map_err(|e| SandboxError::PatchRejected(format!("cannot write patched file: {e}")))?;
        file.write_all(bytes)
            .map_err(|e| SandboxError::PatchRejected(format!("cannot flush patched file: {e}")))?;
        // Explicitly apply permissions so a restrictive process umask cannot strip o+r/o+x.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(file_mode)).map_err(|e| {
                SandboxError::PatchRejected(format!("cannot chmod patched file '{rel}': {e}"))
            })?;
        }
    }

    #[cfg(unix)]
    set_dirs_readonly_readable_no_follow(&guard.path)?;

    Ok(guard)
}

#[cfg(unix)]
fn set_dirs_readonly_readable_no_follow(dir: &Path) -> Result<(), SandboxError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| SandboxError::PatchRejected(format!("cannot stat patched dir: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(dir)
        .map_err(|e| SandboxError::PatchRejected(format!("cannot read patched dir: {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            SandboxError::PatchRejected(format!("cannot iterate patched dir entry: {e}"))
        })?;
        set_dirs_readonly_readable_no_follow(&entry.path())?;
    }
    // Bottom-up chmod so parent stays writable until child directories are sealed.
    fs::set_permissions(dir, fs::Permissions::from_mode(0o555))
        .map_err(|e| SandboxError::PatchRejected(format!("cannot chmod patched dir 0555: {e}")))
}

fn hex_nibble(v: u8) -> char {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    HEX[usize::from(v & 0x0f)] as char
}

fn remove_readonly_patched_tree(root: &Path) {
    #[cfg(unix)]
    make_dirs_writable_no_follow(root);
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
fn make_dirs_writable_no_follow(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return;
    }
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            make_dirs_writable_no_follow(&entry.path());
        }
    }
}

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

/// Strictly normalizes a repository-relative path: strips an optional leading `/repo-ro/`
/// mount prefix, collapses repeated `/`, and lexically resolves `.` and `..` without allowing
/// escape above repository root. Rejects empty, NUL, backslash, or non-`/repo-ro/` absolute paths.
pub fn normalize_repo_rel_path(raw: &str) -> Result<String, SandboxError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(SandboxError::PatchRejected(format!(
            "unsafe repo path '{raw}'"
        )));
    }
    let stripped = if let Some(rest) = raw.strip_prefix("/repo-ro/") {
        rest
    } else if raw.starts_with('/') {
        return Err(SandboxError::PatchRejected(format!(
            "absolute path outside /repo-ro/ is forbidden: '{raw}'"
        )));
    } else {
        raw
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() {
                return Err(SandboxError::PatchRejected(format!(
                    "path escapes repository root: '{raw}'"
                )));
            }
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(SandboxError::PatchRejected(format!(
            "repo path resolves to empty root: '{raw}'"
        )));
    }
    Ok(parts.join("/"))
}

/// Returns `true` when `rel_path` targets protected Git/CI metadata or Python auto-loaded
/// test/runner configuration that patches must never touch.
pub fn is_protected_patch_path(rel_path: &str) -> bool {
    let mut iter = rel_path.split('/');
    if iter
        .clone()
        .any(|s| s.eq_ignore_ascii_case(".git") || s.eq_ignore_ascii_case(".github"))
    {
        return true;
    }
    iter.next_back().is_some_and(|name| {
        let lower = name.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            ".gitmodules"
                | ".gitattributes"
                | ".gitignore"
                | "conftest.py"
                | "sitecustomize.py"
                | "usercustomize.py"
                | "pytest.ini"
        ) || lower.ends_with(".pth")
    })
}

/// Validates redaction integrity, scope boundaries, and exact context matching, then applies
/// `diff` to an ephemeral copy of `base_files` (§3.3.5, §7.3).
pub fn validate_and_apply_diff(
    base_files: &BTreeMap<String, Vec<u8>>,
    diff: &AuthorizedPatchDiff,
    redactor: &SecretRedactor,
) -> Result<AppliedPatchCopy, SandboxError> {
    let empty_forbidden = BTreeSet::new();
    validate_and_apply_diff_with_forbidden(base_files, diff, &empty_forbidden, redactor)
}

/// Same as [`validate_and_apply_diff`], additionally rejecting any path listed in
/// `forbidden_paths` (such as test/harness files referenced by `security_command` / `regression_command`).
pub fn validate_and_apply_diff_with_forbidden(
    base_files: &BTreeMap<String, Vec<u8>>,
    diff: &AuthorizedPatchDiff,
    forbidden_paths: &BTreeSet<String>,
    redactor: &SecretRedactor,
) -> Result<AppliedPatchCopy, SandboxError> {
    if diff.unified_diff.is_empty() {
        return Err(SandboxError::PatchRejected("patch diff is empty".into()));
    }
    if diff.unified_diff.len() > MAX_DIFF_BYTES {
        return Err(SandboxError::PatchRejected(format!(
            "patch diff exceeds maximum size ({MAX_DIFF_BYTES} bytes)"
        )));
    }
    // §3.3.5: Any redaction or truncation (including escaped forms) invalidates ValidatedFix.
    let redact_check = redactor.redact(&diff.unified_diff, true, &[]);
    if redact_check.required_evidence_destroyed || redact_check.redaction_count > 0 {
        return Err(SandboxError::PatchRejected(
            "fix diff altered by secret redaction or truncation (§3.3.5)".into(),
        ));
    }

    let diff_text = std::str::from_utf8(&diff.unified_diff)
        .map_err(|_| SandboxError::PatchRejected("patch diff must be valid UTF-8".into()))?;
    if diff_has_escaped_secret(diff_text, redactor) {
        return Err(SandboxError::PatchRejected(
            "fix diff contains escaped secret material or excessive escape nesting (§3.3.5)".into(),
        ));
    }
    let file_patches = parse_unified_diff(diff_text)?;
    if file_patches.is_empty() {
        return Err(SandboxError::PatchRejected(
            "patch diff contains no file hunks".into(),
        ));
    }

    let mut forbidden_lower = BTreeSet::new();
    for raw_forbidden in forbidden_paths {
        let norm = normalize_repo_rel_path(raw_forbidden)?;
        forbidden_lower.insert(norm.to_ascii_lowercase());
    }

    let mut patched_files = base_files.clone();
    let base_tree_digest = compute_tree_digest(base_files)?;
    let mut modified_paths = Vec::new();
    let mut seen_paths = BTreeSet::new();

    for fp in file_patches {
        validate_rel_path(&fp.path)?;
        if is_protected_patch_path(&fp.path) {
            return Err(SandboxError::PatchRejected(format!(
                "patch diff must not touch protected metadata path '{}'",
                fp.path
            )));
        }
        if !seen_paths.insert(fp.path.clone()) {
            return Err(SandboxError::PatchRejected(format!(
                "duplicate diff block for file '{}'",
                fp.path
            )));
        }
        if forbidden_lower.contains(&fp.path.to_ascii_lowercase()) {
            return Err(SandboxError::PatchRejected(format!(
                "patch touches forbidden harness/protected file '{}'",
                fp.path
            )));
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

/// Verifies byte-for-byte that every repo-relative harness file present in `base_files`
/// has the exact same SHA-256 digest in `patched_dir` before executing `after.*` checks (§7.3).
/// Fails closed if any `harness_paths` entry cannot be lexically normalized or escapes root.
pub fn verify_harness_dir_unchanged(
    patched_dir: &Path,
    base_files: &BTreeMap<String, Vec<u8>>,
    harness_paths: &BTreeSet<String>,
) -> Result<(), SandboxError> {
    let mut base_by_lower: BTreeMap<String, Vec<(&str, &Vec<u8>)>> = BTreeMap::new();
    for (k, v) in base_files {
        base_by_lower
            .entry(k.to_ascii_lowercase())
            .or_default()
            .push((k.as_str(), v));
    }
    for raw_rel in harness_paths {
        let norm = normalize_repo_rel_path(raw_rel)?;
        let Some(matches) = base_by_lower.get(&norm.to_ascii_lowercase()) else {
            continue;
        };
        for &(actual_rel, base_bytes) in matches {
            validate_rel_path(actual_rel)?;
            let candidate = patched_dir.join(actual_rel);
            let meta = fs::symlink_metadata(&candidate).map_err(|e| {
                SandboxError::PatchRejected(format!(
                    "harness file '{actual_rel}' missing or unreadable in patched copy: {e}"
                ))
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(SandboxError::PatchRejected(format!(
                    "harness file '{actual_rel}' in patched copy is not a regular file"
                )));
            }
            let patched_bytes = fs::read(&candidate).map_err(|e| {
                SandboxError::PatchRejected(format!(
                    "failed to read patched harness '{actual_rel}': {e}"
                ))
            })?;
            if sha256_digest(&patched_bytes) != sha256_digest(base_bytes) {
                return Err(SandboxError::PatchRejected(format!(
                    "harness file '{actual_rel}' digest changed in patched copy (self-certification blocked)"
                )));
            }
        }
    }
    Ok(())
}

fn diff_has_escaped_secret(input: &str, redactor: &SecretRedactor) -> bool {
    const MAX_PASSES: usize = 8;
    if !input.contains('\\') {
        return false;
    }
    let mut cur = input.to_owned();
    for pass in 0..MAX_PASSES {
        let Some(next) = decode_escapes_once_for_diff(&cur) else {
            if cur.contains('\\')
                && (input.contains("\\u") || input.contains("\\U") || input.contains("\\x"))
            {
                let stripped = cur.replace('\\', "");
                let r = redactor.redact(stripped.as_bytes(), true, &[]);
                return r.redaction_count > 0 || r.required_evidence_destroyed;
            }
            return false;
        };
        let r = redactor.redact(next.as_bytes(), true, &[]);
        if r.redaction_count > 0 || r.required_evidence_destroyed {
            return true;
        }
        cur = next;
        if pass + 1 == MAX_PASSES && decode_escapes_once_for_diff(&cur).is_some() {
            return true;
        }
    }
    if cur.contains('\\')
        && (input.contains("\\u") || input.contains("\\U") || input.contains("\\x"))
    {
        let stripped = cur.replace('\\', "");
        let r = redactor.redact(stripped.as_bytes(), true, &[]);
        return r.redaction_count > 0 || r.required_evidence_destroyed;
    }
    false
}

fn decode_hex_slice(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    u32::from_str_radix(s, 16).ok()
}

fn decode_escapes_once_for_diff(input: &str) -> Option<String> {
    if !input.contains('\\') {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut changed = false;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && let Some(&next) = bytes.get(i + 1)
        {
            if next == b'\\' {
                out.push('\\');
                i += 2;
                changed = true;
                continue;
            }
            if next == b'\n' {
                i += 2;
                changed = true;
                continue;
            }
            if next == b'\r' && bytes.get(i + 2) == Some(&b'\n') {
                i += 3;
                changed = true;
                continue;
            }
            if next == b'U'
                && let Some(hex) = bytes.get(i + 2..i + 10)
                && let Some(cp) = decode_hex_slice(hex)
                && let Some(ch) = char::from_u32(cp)
            {
                out.push(ch);
                i += 10;
                changed = true;
                continue;
            }
            if (b'0'..=b'7').contains(&next) {
                let mut val = u32::from(next - b'0');
                let mut len = 1usize;
                while len < 3
                    && let Some(&d) = bytes.get(i + 1 + len)
                    && (b'0'..=b'7').contains(&d)
                {
                    let next_val = val * 8 + u32::from(d - b'0');
                    if next_val > 0o377 {
                        break;
                    }
                    val = next_val;
                    len += 1;
                }
                if let Some(ch) = char::from_u32(val) {
                    out.push(ch);
                    i += 1 + len;
                    changed = true;
                    continue;
                }
            }
            if next == b'x'
                && let Some(hex) = bytes.get(i + 2..i + 4)
                && let Some(cp) = decode_hex_slice(hex)
                && let Some(ch) = char::from_u32(cp)
            {
                out.push(ch);
                i += 4;
                changed = true;
                continue;
            }
            if next == b'u' && bytes.get(i + 2) == Some(&b'{') {
                let mut end = i + 3;
                while end < bytes.len() && end - (i + 3) <= 6 && bytes[end] != b'}' {
                    end += 1;
                }
                if end > i + 3
                    && end - (i + 3) <= 6
                    && bytes.get(end) == Some(&b'}')
                    && let Some(hex) = bytes.get(i + 3..end)
                    && let Some(cp) = decode_hex_slice(hex)
                    && let Some(ch) = char::from_u32(cp)
                {
                    out.push(ch);
                    i = end + 1;
                    changed = true;
                    continue;
                }
            }
            if next == b'u'
                && let Some(hex) = bytes.get(i + 2..i + 6)
                && let Some(code_u32) = decode_hex_slice(hex)
                && let Ok(code) = u16::try_from(code_u32)
            {
                if (0xD800..=0xDBFF).contains(&code)
                    && bytes.get(i + 6) == Some(&b'\\')
                    && bytes.get(i + 7) == Some(&b'u')
                    && let Some(low_hex) = bytes.get(i + 8..i + 12)
                    && let Some(low_u32) = decode_hex_slice(low_hex)
                    && let Ok(low) = u16::try_from(low_u32)
                    && (0xDC00..=0xDFFF).contains(&low)
                {
                    let cp = 0x10000 + (u32::from(code - 0xD800) << 10) + u32::from(low - 0xDC00);
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                        i += 12;
                        changed = true;
                        continue;
                    }
                }
                if let Some(ch) = char::from_u32(u32::from(code)) {
                    out.push(ch);
                    i += 6;
                    changed = true;
                    continue;
                }
            }
        }
        let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    changed.then_some(out)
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
    if text.contains('\0') {
        return Err(SandboxError::PatchRejected(
            "patch diff must not contain NUL bytes".into(),
        ));
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut patches = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        if is_forbidden_diff_header(line) {
            return Err(SandboxError::PatchRejected(format!(
                "disallowed diff header line '{line}'"
            )));
        }
        if let Some(old_raw) = line.strip_prefix("--- ") {
            let Some(new_line) = lines.get(i + 1) else {
                return Err(SandboxError::PatchRejected("missing '+++' header".into()));
            };
            let Some(new_raw) = new_line.strip_prefix("+++ ") else {
                return Err(SandboxError::PatchRejected(
                    "expected '+++' after '---'".into(),
                ));
            };
            let old_trimmed = old_raw.split('\t').next().unwrap_or(old_raw).trim();
            let new_trimmed = new_raw.split('\t').next().unwrap_or(new_raw).trim();
            if old_trimmed == "/dev/null" || new_trimmed == "/dev/null" {
                return Err(SandboxError::PatchRejected(
                    "file creation/deletion (/dev/null) is forbidden in P0 patch diff".into(),
                ));
            }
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

fn is_forbidden_diff_header(line: &str) -> bool {
    line.starts_with("new file mode ")
        || line.starts_with("deleted file mode ")
        || line.starts_with("old mode ")
        || line.starts_with("new mode ")
        || line.starts_with("rename from ")
        || line.starts_with("rename to ")
        || line.starts_with("copy from ")
        || line.starts_with("copy to ")
        || line == "GIT binary patch"
        || line.starts_with("Binary files ")
        || (line.starts_with("index ") && line.contains("120000"))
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
