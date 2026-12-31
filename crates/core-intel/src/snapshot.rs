//! Immutable Git snapshot materialization and capability-scoped `RepoSession`
//! (`docs/Architecture.md` v3.1 §3.2, §4.1, S7, X-01).
//!
//! Reads exclusively from Git objects using hardened `git` plumbing flags that disable
//! hooks, repo/global/system config, fsmonitor, replace objects, and smudge/clean filters.
//! Uncommitted working-tree edits are strictly out of scope.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use core_policy::{
    ArtifactId, GitCommitSha, JcsValue, NonEmptyString, OpaqueSymbolId, Provenance, RepoId,
    SafeJsonInt, SessionId, Sha256Digest, TrustLevel, sha256_digest, to_jcs_bytes,
};

use crate::error::IntelError;

const MAX_SINGLE_BLOB_BYTES: usize = 64 * 1024 * 1024;
const MAX_TOTAL_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;
const LFS_POINTER_PREFIX: &[u8] = b"version https://git-lfs.github.com/spec/v1\n";

/// Kind of entry recorded inside the canonical snapshot manifest (§4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SnapshotEntryKind {
    /// Regular non-executable file blob (`100644`).
    Blob,
    /// Executable file blob (`100755`).
    ExecutableBlob,
    /// Internal validated symlink (`120000`). Never dereferenced into host paths.
    Symlink,
    /// Git submodule gitlink (`160000`). Surfaces as an explicit coverage gap.
    Submodule,
}

impl SnapshotEntryKind {
    /// Canonical string label included in `base_tree_digest` JCS manifest.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::ExecutableBlob => "executable_blob",
            Self::Symlink => "symlink",
            Self::Submodule => "submodule",
        }
    }
}

/// Canonical manifest entry for one tracked path at the pinned commit (§4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotManifestEntry {
    /// Normalized repository-relative path using `/` separators.
    pub path: String,
    /// Entry classification.
    pub kind: SnapshotEntryKind,
    /// Raw Git tree mode string (e.g. `"100644"`, `"100755"`, `"120000"`, `"160000"`).
    pub mode: String,
    /// Lowercase SHA-256 of entry content (file bytes, symlink target bytes, or gitlink SHA bytes).
    pub sha256: Sha256Digest,
    /// Content length in bytes.
    pub size_bytes: u64,
}

/// Category of snapshot completeness gap surfaced for coverage evaluation (§4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SnapshotGapKind {
    /// Tracked git submodule (`160000`) whose contents are not materialized.
    Submodule,
    /// Tracked Git LFS pointer stub whose referenced binary object is absent.
    LfsPointer,
    /// Declared generated file missing from the immutable commit snapshot.
    GeneratedFileMissing,
    /// Internal symlink kept unfollowed in the materialized snapshot.
    InternalSymlink,
}

/// Explicit snapshot gap reported to `coverage` so missing content is never silently ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotGap {
    /// Repository-relative path where the gap occurs.
    pub path: String,
    /// Gap classification.
    pub kind: SnapshotGapKind,
    /// Human-readable explanation.
    pub detail: String,
}

/// Opaque, session- and revision-bound file handle exposed to higher layers (§3.2).
///
/// Deliberately omits any filesystem path so models never observe host paths.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpaqueFileHandle {
    session_id: SessionId,
    revision: GitCommitSha,
    handle_id: String,
}

impl OpaqueFileHandle {
    /// Returns the owning session identifier.
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Returns the bound immutable commit revision.
    pub fn revision(&self) -> &GitCommitSha {
        &self.revision
    }

    /// Returns the opaque handle identifier string.
    pub fn handle_id(&self) -> &str {
        &self.handle_id
    }
}

/// Bounded read slice returned by [`RepoSession::read_bounded_slice`] (§3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedSlice {
    /// Opaque handle referencing the sliced file.
    pub file_handle: OpaqueFileHandle,
    /// Pinned commit SHA matching the active session.
    pub revision: GitCommitSha,
    /// First included 1-indexed line number.
    pub start_line: usize,
    /// Last included 1-indexed line number (inclusive).
    pub end_line: usize,
    /// Bounded UTF-8 bytes from the immutable snapshot.
    pub content: Vec<u8>,
    /// Whether `max_bytes` truncated the requested line range.
    pub truncated: bool,
    /// SHA-256 of the returned `content` bytes.
    pub sha256: Sha256Digest,
    /// Provenance carrying `TrustLevel::UntrustedRepo`.
    pub provenance: Provenance,
}

/// Registered location of an [`OpaqueSymbolId`] within the pinned commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolLocation {
    /// Logical repository-relative path.
    pub logical_path: String,
    /// Qualified symbol name (e.g. `module.Class.method`).
    pub qualified_name: String,
    /// First 1-indexed line number of the symbol definition.
    pub start_line: usize,
    /// Last 1-indexed line number of the symbol definition.
    pub end_line: usize,
}

/// Capability-scoped immutable repository snapshot session (§3.2, §4.1).
///
/// `RepoSession::open_trusted_repo` is the sole entry point for opening a repository.
/// All reads come strictly from the materialized immutable snapshot, never the working tree.
pub struct RepoSession {
    session_id: SessionId,
    repo_id: RepoId,
    repo_revision: GitCommitSha,
    base_tree_digest: Sha256Digest,
    snapshot_dir: PathBuf,
    entries: Vec<SnapshotManifestEntry>,
    handle_to_path: BTreeMap<String, String>,
    path_to_handle: BTreeMap<String, String>,
    path_to_entry: BTreeMap<String, SnapshotManifestEntry>,
    symbol_registry: BTreeMap<OpaqueSymbolId, SymbolLocation>,
    gaps: Vec<SnapshotGap>,
    gitattributes_export_rules: Vec<String>,
    closed: bool,
}

impl RepoSession {
    /// Opens a trusted repository at `revision`, materializes an immutable read-only
    /// snapshot without `.git/` or host private files, and verifies snapshot integrity (X-01).
    pub fn open_trusted_repo(
        repo_root: &Path,
        revision: &str,
        snapshot_root: &Path,
    ) -> Result<Self, IntelError> {
        if !repo_root.is_dir() {
            return Err(IntelError::InvalidInput(
                "repository root does not exist or is not a directory".into(),
            ));
        }
        if revision.trim().is_empty() || revision.starts_with('-') {
            return Err(IntelError::InvalidInput(
                "revision must be non-empty and must not start with '-'".into(),
            ));
        }
        fs::create_dir_all(snapshot_root)
            .map_err(|e| IntelError::Io(format!("create snapshot root: {e}")))?;

        let canonical_repo = fs::canonicalize(repo_root)
            .map_err(|e| IntelError::Io(format!("canonicalize repo root: {e}")))?;
        let canonical_snap_root = fs::canonicalize(snapshot_root)
            .map_err(|e| IntelError::Io(format!("canonicalize snapshot root: {e}")))?;

        let repo_id_hash = sha256_digest(canonical_repo.to_string_lossy().as_bytes());
        let repo_id = RepoId::parse(format!("repo-{}", &repo_id_hash.as_str()[..16]))?;
        let session_id = generate_session_id()?;

        let commit_sha_raw = resolve_commit_sha(&canonical_repo, revision)?;
        let repo_revision = GitCommitSha::parse(commit_sha_raw)?;

        let tree_entries = read_git_tree_entries(&canonical_repo, repo_revision.as_str())?;

        // Build snapshot directory unique to this session.
        let snapshot_dir = canonical_snap_root.join(format!(
            "{}-{}",
            &repo_id_hash.as_str()[..12],
            session_id.as_str()
        ));
        if snapshot_dir.exists() {
            return Err(IntelError::SnapshotRejected(
                "snapshot directory already exists for session".into(),
            ));
        }
        fs::create_dir_all(&snapshot_dir)
            .map_err(|e| IntelError::Io(format!("create snapshot dir: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&snapshot_dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| IntelError::Io(format!("chmod snapshot dir 0700: {e}")))?;
        }

        let result = materialize_tree(
            &canonical_repo,
            &snapshot_dir,
            &tree_entries,
            &session_id,
            &repo_revision,
        );
        let (entries, handle_to_path, path_to_handle, path_to_entry, gaps, export_rules) =
            match result {
                Ok(data) => data,
                Err(err) => {
                    let _ = remove_readonly_tree(&snapshot_dir);
                    return Err(err);
                }
            };

        let base_tree_digest = compute_manifest_digest(&entries)?;

        // Reconcile the materialized snapshot strictly against the Git tree manifest.
        if let Err(err) = reconcile_dir_with_manifest(&snapshot_dir, &entries) {
            let _ = remove_readonly_tree(&snapshot_dir);
            return Err(err);
        }

        // Apply read-only permissions on materialized files (Unix).
        apply_readonly_permissions(&snapshot_dir, &entries)?;

        Ok(Self {
            session_id,
            repo_id,
            repo_revision,
            base_tree_digest,
            snapshot_dir,
            entries,
            handle_to_path,
            path_to_handle,
            path_to_entry,
            symbol_registry: BTreeMap::new(),
            gaps,
            gitattributes_export_rules: export_rules,
            closed: false,
        })
    }

    /// Returns the active session ID.
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Returns the logical repository ID (derived from digest, never exposes host path).
    pub fn repo_id(&self) -> &RepoId {
        &self.repo_id
    }

    /// Returns the pinned immutable commit SHA.
    pub fn repo_revision(&self) -> &GitCommitSha {
        &self.repo_revision
    }

    /// Returns the canonical SHA-256 `base_tree_digest` (§4.1).
    pub fn base_tree_digest(&self) -> &Sha256Digest {
        &self.base_tree_digest
    }

    /// Returns the ordered canonical manifest entries.
    pub fn manifest(&self) -> &[SnapshotManifestEntry] {
        &self.entries
    }

    /// Returns all snapshot completeness gaps (submodules, LFS pointers, internal symlinks).
    pub fn gaps(&self) -> &[SnapshotGap] {
        &self.gaps
    }

    /// Returns any `.gitattributes` lines declaring `export-ignore` or `export-subst` (§4.1).
    pub fn gitattributes_export_rules(&self) -> &[String] {
        &self.gitattributes_export_rules
    }

    /// Returns `true` after [`Self::close`] has invalidated session capabilities.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Returns the materialized read-only snapshot path for trusted Rust components only.
    ///
    /// NEVER pass this path to TypeScript model contexts or prompts (§3.2).
    pub fn snapshot_dir_for_rust_runtime(&self) -> &Path {
        &self.snapshot_dir
    }

    /// Records an additional gap (such as a declared-but-missing generated file).
    pub fn record_gap(&mut self, gap: SnapshotGap) {
        self.gaps.push(gap);
        self.gaps
            .sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.kind.cmp(&b.kind)));
    }

    /// Resolves a repository-relative logical path to a session-bound opaque handle.
    pub fn resolve_logical_path(&self, logical_path: &str) -> Result<OpaqueFileHandle, IntelError> {
        self.ensure_open()?;
        let normalized = validate_relative_path(logical_path)?;
        let handle_id = self
            .path_to_handle
            .get(&normalized)
            .ok_or_else(|| IntelError::SliceOutOfBounds(format!("unknown file: {normalized}")))?;
        Ok(OpaqueFileHandle {
            session_id: self.session_id.clone(),
            revision: self.repo_revision.clone(),
            handle_id: handle_id.clone(),
        })
    }

    /// Returns the logical path mapped to `handle` for internal Rust analyzers only.
    pub fn logical_path_for_handle<'a>(
        &'a self,
        handle: &OpaqueFileHandle,
    ) -> Result<&'a str, IntelError> {
        self.verify_handle(handle)?;
        self.handle_to_path
            .get(&handle.handle_id)
            .map(String::as_str)
            .ok_or_else(|| IntelError::InvalidCapabilityHandle("unknown file handle".into()))
    }

    /// Returns the verified manifest SHA-256 digest of the file bound to `handle`.
    pub fn file_digest(&self, handle: &OpaqueFileHandle) -> Result<&Sha256Digest, IntelError> {
        let path = self.logical_path_for_handle(handle)?;
        self.path_to_entry
            .get(path)
            .map(|e| &e.sha256)
            .ok_or_else(|| IntelError::InvalidCapabilityHandle("missing manifest entry".into()))
    }

    /// Reads the complete verified bytes of a tracked file blob (bounded by `max_bytes`),
    /// verifying SHA-256 against the immutable manifest.
    pub fn read_file_bytes(
        &self,
        handle: &OpaqueFileHandle,
        max_bytes: usize,
    ) -> Result<Vec<u8>, IntelError> {
        let path = self.logical_path_for_handle(handle)?;
        let entry = self
            .path_to_entry
            .get(path)
            .ok_or_else(|| IntelError::InvalidCapabilityHandle("missing manifest entry".into()))?;
        if !matches!(
            entry.kind,
            SnapshotEntryKind::Blob | SnapshotEntryKind::ExecutableBlob
        ) {
            return Err(IntelError::SliceOutOfBounds(format!(
                "entry '{path}' is not a regular blob"
            )));
        }
        if entry.size_bytes > max_bytes as u64 {
            return Err(IntelError::SliceOutOfBounds(format!(
                "file size {} exceeds limit {max_bytes}",
                entry.size_bytes
            )));
        }
        let disk_path = self.snapshot_dir.join(path);
        let bytes = read_regular_no_symlink(&disk_path, max_bytes)?;
        let actual = sha256_digest(&bytes);
        if actual != entry.sha256 {
            return Err(IntelError::SnapshotRejected(format!(
                "snapshot blob integrity mismatch for '{path}'"
            )));
        }
        Ok(bytes)
    }

    /// Reads a bounded 1-indexed line slice from the immutable snapshot, returning zero raw
    /// filesystem paths and attaching `TrustLevel::UntrustedRepo` provenance (§3.2).
    pub fn read_bounded_slice(
        &self,
        handle: &OpaqueFileHandle,
        start_line: usize,
        end_line: usize,
        max_bytes: usize,
    ) -> Result<BoundedSlice, IntelError> {
        if start_line == 0 || end_line < start_line {
            return Err(IntelError::SliceOutOfBounds(
                "line range must be 1-indexed with end_line >= start_line".into(),
            ));
        }
        let full = self.read_file_bytes(handle, MAX_SINGLE_BLOB_BYTES)?;
        let text = std::str::from_utf8(&full)
            .map_err(|_| IntelError::SliceOutOfBounds("file content is not valid UTF-8".into()))?;

        let mut selected = String::new();
        let mut actual_end = start_line - 1;
        for (idx, line) in text.split('\n').enumerate() {
            let line_no = idx + 1;
            if line_no < start_line {
                continue;
            }
            if line_no > end_line {
                break;
            }
            if line_no > start_line {
                selected.push('\n');
            }
            selected.push_str(line);
            actual_end = line_no;
        }
        if actual_end < start_line {
            return Err(IntelError::SliceOutOfBounds(format!(
                "start_line {start_line} past end of file"
            )));
        }

        let (content, truncated) = truncate_utf8_bytes(selected.into_bytes(), max_bytes);
        let sha256 = sha256_digest(&content);
        let parent_ref = ArtifactId::parse(format!(
            "snap-{}-{}",
            &self.base_tree_digest.as_str()[..12],
            handle.handle_id
        ))?;
        let provenance = Provenance::new(
            [TrustLevel::UntrustedRepo],
            [parent_ref],
            NonEmptyString::parse("snapshot-bounded-slice")?,
            NonEmptyString::parse("1")?,
        );

        Ok(BoundedSlice {
            file_handle: handle.clone(),
            revision: self.repo_revision.clone(),
            start_line,
            end_line: actual_end,
            content,
            truncated,
            sha256,
            provenance,
        })
    }

    /// Registers an AST symbol under a deterministic [`OpaqueSymbolId`] bound to the
    /// pinned commit revision, path, qualified name, and line span (§3.2).
    pub fn register_symbol(
        &mut self,
        file_handle: &OpaqueFileHandle,
        qualified_name: &str,
        start_line: usize,
        end_line: usize,
    ) -> Result<OpaqueSymbolId, IntelError> {
        let logical_path = self.logical_path_for_handle(file_handle)?.to_owned();
        let sym_id = deterministic_symbol_id(
            &self.repo_revision,
            &logical_path,
            qualified_name,
            start_line,
            end_line,
        )?;
        self.symbol_registry.insert(
            sym_id.clone(),
            SymbolLocation {
                logical_path,
                qualified_name: qualified_name.to_owned(),
                start_line,
                end_line,
            },
        );
        Ok(sym_id)
    }

    /// Resolves an [`OpaqueSymbolId`] registered in this session.
    pub fn lookup_symbol(&self, symbol_id: &OpaqueSymbolId) -> Option<&SymbolLocation> {
        if self.closed {
            return None;
        }
        self.symbol_registry.get(symbol_id)
    }

    /// Reconciles an externally produced archive directory (e.g., from `git archive`)
    /// against this session's canonical Git tree manifest (§4.1, X-01).
    ///
    /// Detects divergence caused by `.gitattributes` `export-ignore` (missing files),
    /// `export-subst` (modified content), or injected extra files, rejecting admission.
    pub fn verify_archive_reconciliation(&self, archive_dir: &Path) -> Result<(), IntelError> {
        if !archive_dir.is_dir() {
            return Err(IntelError::SnapshotRejected(
                "archive path is not a directory".into(),
            ));
        }
        reconcile_dir_with_manifest(archive_dir, &self.entries)
    }

    /// Invalidates all capability handles issued by this session and best-effort removes
    /// the owned read-only materialized snapshot directory (§3.2).
    pub fn close(&mut self) {
        self.closed = true;
        let _ = remove_readonly_tree(&self.snapshot_dir);
    }

    /// Closes the session and removes the temporary materialized snapshot directory,
    /// returning any cleanup error explicitly.
    pub fn close_and_cleanup(mut self) -> Result<(), IntelError> {
        self.closed = true;
        remove_readonly_tree(&self.snapshot_dir)
    }

    fn ensure_open(&self) -> Result<(), IntelError> {
        if self.closed {
            return Err(IntelError::InvalidCapabilityHandle(
                "session has been closed".into(),
            ));
        }
        Ok(())
    }

    fn verify_handle(&self, handle: &OpaqueFileHandle) -> Result<(), IntelError> {
        self.ensure_open()?;
        if handle.session_id != self.session_id {
            return Err(IntelError::InvalidCapabilityHandle(
                "handle belongs to a different session".into(),
            ));
        }
        if handle.revision != self.repo_revision {
            return Err(IntelError::InvalidCapabilityHandle(
                "handle belongs to a different revision".into(),
            ));
        }
        Ok(())
    }
}

impl Drop for RepoSession {
    fn drop(&mut self) {
        self.closed = true;
        let _ = remove_readonly_tree(&self.snapshot_dir);
    }
}

/// Computes a deterministic [`OpaqueSymbolId`] from immutable AST identity fields.
pub fn deterministic_symbol_id(
    revision: &GitCommitSha,
    logical_path: &str,
    qualified_name: &str,
    start_line: usize,
    end_line: usize,
) -> Result<OpaqueSymbolId, IntelError> {
    let mut map = BTreeMap::new();
    map.insert(
        "end_line".to_owned(),
        JcsValue::Int(SafeJsonInt::parse(end_line as i64)?),
    );
    map.insert("path".to_owned(), JcsValue::String(logical_path.to_owned()));
    map.insert(
        "qualified".to_owned(),
        JcsValue::String(qualified_name.to_owned()),
    );
    map.insert(
        "revision".to_owned(),
        JcsValue::String(revision.as_str().to_owned()),
    );
    map.insert(
        "start_line".to_owned(),
        JcsValue::Int(SafeJsonInt::parse(start_line as i64)?),
    );
    let digest = sha256_digest(&to_jcs_bytes(&JcsValue::Object(map)));
    Ok(OpaqueSymbolId::parse(format!(
        "sym_{}",
        &digest.as_str()[..24]
    ))?)
}

fn generate_session_id() -> Result<SessionId, IntelError> {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).map_err(|e| IntelError::Io(format!("CSPRNG failed: {e}")))?;
    let mut hex = String::with_capacity(32);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in buf {
        hex.push(HEX[usize::from(b >> 4)] as char);
        hex.push(HEX[usize::from(b & 0x0f)] as char);
    }
    Ok(SessionId::parse(format!("sess-{hex}"))?)
}

fn hardened_git(repo_root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    } else {
        cmd.env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin");
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("LC_ALL", "C")
        .current_dir(repo_root)
        .args([
            "--no-replace-objects",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.symlinks=false",
            "-c",
            "filter.lfs.smudge=",
            "-c",
            "filter.lfs.clean=",
            "-c",
            "filter.lfs.process=",
            "-c",
            "filter.lfs.required=false",
            "-c",
            "protocol.allow=never",
        ]);
    cmd
}

fn resolve_commit_sha(repo_root: &Path, revision: &str) -> Result<String, IntelError> {
    let target = format!("{revision}^{{commit}}");
    let out = hardened_git(repo_root)
        .args(["rev-parse", "--verify", "--end-of-options", &target])
        .output()
        .map_err(|e| IntelError::GitFailed(format!("spawn git rev-parse: {e}")))?;
    if !out.status.success() {
        return Err(IntelError::GitFailed(format!(
            "cannot resolve revision '{revision}': {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

struct RawTreeEntry {
    mode: String,
    obj_type: String,
    obj_sha: String,
    path: String,
}

fn read_git_tree_entries(
    repo_root: &Path,
    commit_sha: &str,
) -> Result<Vec<RawTreeEntry>, IntelError> {
    let out = hardened_git(repo_root)
        .args(["ls-tree", "-r", "-z", commit_sha])
        .output()
        .map_err(|e| IntelError::GitFailed(format!("spawn git ls-tree: {e}")))?;
    if !out.status.success() {
        return Err(IntelError::GitFailed(format!(
            "git ls-tree failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let mut entries = Vec::new();
    let mut seen_lower: BTreeMap<String, String> = BTreeMap::new();
    for record in out.stdout.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        let tab = record
            .iter()
            .position(|b| *b == b'\t')
            .ok_or_else(|| IntelError::GitFailed("malformed ls-tree record (no tab)".into()))?;
        let header = std::str::from_utf8(&record[..tab])
            .map_err(|_| IntelError::GitFailed("non-UTF8 ls-tree header".into()))?;
        let raw_path = std::str::from_utf8(&record[tab + 1..])
            .map_err(|_| IntelError::GitFailed("non-UTF8 path in git tree".into()))?;
        let mut parts = header.split(' ');
        let mode = parts
            .next()
            .ok_or_else(|| IntelError::GitFailed("missing mode in ls-tree".into()))?;
        let obj_type = parts
            .next()
            .ok_or_else(|| IntelError::GitFailed("missing type in ls-tree".into()))?;
        let obj_sha = parts
            .next()
            .ok_or_else(|| IntelError::GitFailed("missing sha in ls-tree".into()))?;
        if parts.next().is_some() {
            return Err(IntelError::GitFailed(
                "extra token in ls-tree header".into(),
            ));
        }
        let path = validate_relative_path(raw_path)?;
        if has_git_control_segment(&path) {
            return Err(IntelError::SnapshotRejected(format!(
                "refusing .git path in snapshot: {path}"
            )));
        }
        let lower = path.to_ascii_lowercase();
        if let Some(prev) = seen_lower.insert(lower, path.clone()) {
            return Err(IntelError::SnapshotRejected(format!(
                "case-colliding paths in git tree: '{prev}' and '{path}'"
            )));
        }
        entries.push(RawTreeEntry {
            mode: mode.to_owned(),
            obj_type: obj_type.to_owned(),
            obj_sha: obj_sha.to_owned(),
            path,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn read_git_blob(repo_root: &Path, obj_sha: &str) -> Result<Vec<u8>, IntelError> {
    if obj_sha.is_empty()
        || !obj_sha
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(IntelError::GitFailed("invalid git object sha".into()));
    }
    let mut child = hardened_git(repo_root)
        .args(["cat-file", "blob", obj_sha])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| IntelError::GitFailed(format!("spawn git cat-file: {e}")))?;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| IntelError::GitFailed("missing git cat-file stdout".into()))?;
    let mut buf = Vec::new();
    let mut limited = (&mut stdout).take((MAX_SINGLE_BLOB_BYTES + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| IntelError::GitFailed(format!("read git cat-file: {e}")))?;
    if buf.len() > MAX_SINGLE_BLOB_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Err(IntelError::SnapshotRejected(
            "blob exceeds MAX_SINGLE_BLOB_BYTES".into(),
        ));
    }
    let status = child
        .wait()
        .map_err(|e| IntelError::GitFailed(format!("wait git cat-file: {e}")))?;
    if !status.success() {
        return Err(IntelError::GitFailed(format!(
            "git cat-file blob failed for {obj_sha}"
        )));
    }
    Ok(buf)
}

type MaterializedTuple = (
    Vec<SnapshotManifestEntry>,
    BTreeMap<String, String>,
    BTreeMap<String, String>,
    BTreeMap<String, SnapshotManifestEntry>,
    Vec<SnapshotGap>,
    Vec<String>,
);

fn materialize_tree(
    repo_root: &Path,
    snapshot_dir: &Path,
    tree_entries: &[RawTreeEntry],
    _session_id: &SessionId,
    revision: &GitCommitSha,
) -> Result<MaterializedTuple, IntelError> {
    let mut entries = Vec::with_capacity(tree_entries.len());
    let mut handle_to_path = BTreeMap::new();
    let mut path_to_handle = BTreeMap::new();
    let mut path_to_entry = BTreeMap::new();
    let mut gaps = Vec::new();
    let mut export_rules = Vec::new();
    let mut total_bytes = 0usize;

    for raw in tree_entries {
        if has_git_control_segment(&raw.path) {
            return Err(IntelError::SnapshotRejected(format!(
                "refusing .git path in snapshot: {}",
                raw.path
            )));
        }

        let manifest_entry = match raw.mode.as_str() {
            "160000" if raw.obj_type == "commit" => {
                let sha = sha256_digest(raw.obj_sha.as_bytes());
                gaps.push(SnapshotGap {
                    path: raw.path.clone(),
                    kind: SnapshotGapKind::Submodule,
                    detail: format!("unmaterialized git submodule at commit {}", raw.obj_sha),
                });
                SnapshotManifestEntry {
                    path: raw.path.clone(),
                    kind: SnapshotEntryKind::Submodule,
                    mode: raw.mode.clone(),
                    sha256: sha,
                    size_bytes: raw.obj_sha.len() as u64,
                }
            }
            "120000" if raw.obj_type == "blob" => {
                let target_bytes = read_git_blob(repo_root, &raw.obj_sha)?;
                let target_str = std::str::from_utf8(&target_bytes).map_err(|_| {
                    IntelError::SnapshotRejected(format!(
                        "non-UTF8 symlink target at '{}'",
                        raw.path
                    ))
                })?;
                validate_symlink_stays_inside_root(&raw.path, target_str)?;
                let sha = sha256_digest(&target_bytes);
                gaps.push(SnapshotGap {
                    path: raw.path.clone(),
                    kind: SnapshotGapKind::InternalSymlink,
                    detail: "internal symlink recorded without dereferencing".into(),
                });
                SnapshotManifestEntry {
                    path: raw.path.clone(),
                    kind: SnapshotEntryKind::Symlink,
                    mode: raw.mode.clone(),
                    sha256: sha,
                    size_bytes: target_bytes.len() as u64,
                }
            }
            "100644" | "100755" if raw.obj_type == "blob" => {
                let bytes = read_git_blob(repo_root, &raw.obj_sha)?;
                total_bytes = total_bytes
                    .checked_add(bytes.len())
                    .ok_or_else(|| IntelError::SnapshotRejected("snapshot size overflow".into()))?;
                if total_bytes > MAX_TOTAL_SNAPSHOT_BYTES {
                    return Err(IntelError::SnapshotRejected(
                        "snapshot exceeds MAX_TOTAL_SNAPSHOT_BYTES".into(),
                    ));
                }
                if is_lfs_pointer(&bytes) {
                    gaps.push(SnapshotGap {
                        path: raw.path.clone(),
                        kind: SnapshotGapKind::LfsPointer,
                        detail: "Git LFS pointer stub present without materialized object".into(),
                    });
                }
                if raw.path == ".gitattributes" || raw.path.ends_with("/.gitattributes") {
                    for line in String::from_utf8_lossy(&bytes).lines() {
                        let trimmed = line.trim();
                        if !trimmed.starts_with('#')
                            && (trimmed.contains("export-ignore")
                                || trimmed.contains("export-subst"))
                        {
                            export_rules.push(format!("{}: {trimmed}", raw.path));
                        }
                    }
                }
                write_snapshot_file(snapshot_dir, &raw.path, &bytes)?;
                let sha = sha256_digest(&bytes);
                let kind = if raw.mode == "100755" {
                    SnapshotEntryKind::ExecutableBlob
                } else {
                    SnapshotEntryKind::Blob
                };
                SnapshotManifestEntry {
                    path: raw.path.clone(),
                    kind,
                    mode: raw.mode.clone(),
                    sha256: sha,
                    size_bytes: bytes.len() as u64,
                }
            }
            other => {
                return Err(IntelError::SnapshotRejected(format!(
                    "unsupported git tree entry mode '{other}' type '{}' at '{}'",
                    raw.obj_type, raw.path
                )));
            }
        };

        let handle_id = deterministic_file_handle_id(revision, &raw.path);
        handle_to_path.insert(handle_id.clone(), raw.path.clone());
        path_to_handle.insert(raw.path.clone(), handle_id);
        path_to_entry.insert(raw.path.clone(), manifest_entry.clone());
        entries.push(manifest_entry);
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    gaps.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.kind.cmp(&b.kind)));
    Ok((
        entries,
        handle_to_path,
        path_to_handle,
        path_to_entry,
        gaps,
        export_rules,
    ))
}

fn deterministic_file_handle_id(revision: &GitCommitSha, logical_path: &str) -> String {
    let mut map = BTreeMap::new();
    map.insert("path".to_owned(), JcsValue::String(logical_path.to_owned()));
    map.insert(
        "revision".to_owned(),
        JcsValue::String(revision.as_str().to_owned()),
    );
    let digest = sha256_digest(&to_jcs_bytes(&JcsValue::Object(map)));
    format!("file_{}", &digest.as_str()[..24])
}

fn compute_manifest_digest(entries: &[SnapshotManifestEntry]) -> Result<Sha256Digest, IntelError> {
    let mut arr = Vec::with_capacity(entries.len());
    for entry in entries {
        let mut obj = BTreeMap::new();
        obj.insert(
            "kind".to_owned(),
            JcsValue::String(entry.kind.as_str().to_owned()),
        );
        obj.insert("mode".to_owned(), JcsValue::String(entry.mode.clone()));
        obj.insert("path".to_owned(), JcsValue::String(entry.path.clone()));
        obj.insert(
            "sha256".to_owned(),
            JcsValue::String(entry.sha256.as_str().to_owned()),
        );
        let size = i64::try_from(entry.size_bytes)
            .map_err(|_| IntelError::SnapshotRejected("file size overflow".into()))?;
        obj.insert(
            "size_bytes".to_owned(),
            JcsValue::Int(SafeJsonInt::parse(size)?),
        );
        arr.push(JcsValue::Object(obj));
    }
    Ok(sha256_digest(&to_jcs_bytes(&JcsValue::Array(arr))))
}

fn validate_relative_path(raw: &str) -> Result<String, IntelError> {
    if raw.is_empty() || raw.contains('\0') || raw.starts_with('/') || raw.contains('\\') {
        return Err(IntelError::SnapshotRejected(format!(
            "unsafe relative path: '{raw}'"
        )));
    }
    let path = Path::new(raw);
    let mut segments = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| IntelError::SnapshotRejected("non-UTF8 path segment".into()))?;
                if s.is_empty() {
                    return Err(IntelError::SnapshotRejected("empty path segment".into()));
                }
                segments.push(s);
            }
            _ => {
                return Err(IntelError::SnapshotRejected(format!(
                    "disallowed path component in '{raw}'"
                )));
            }
        }
    }
    if segments.is_empty() {
        return Err(IntelError::SnapshotRejected("empty path".into()));
    }
    Ok(segments.join("/"))
}

fn has_git_control_segment(path: &str) -> bool {
    path.split('/').any(|seg| seg.eq_ignore_ascii_case(".git"))
}

fn validate_symlink_stays_inside_root(link_path: &str, target: &str) -> Result<(), IntelError> {
    let bytes = target.as_bytes();
    let has_win_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if target.is_empty()
        || target.contains('\0')
        || target.starts_with('/')
        || target.contains('\\')
        || has_win_drive
    {
        return Err(IntelError::SnapshotRejected(format!(
            "symlink '{link_path}' escapes snapshot root via absolute or invalid target '{target}'"
        )));
    }
    let mut depth_stack: Vec<&str> = link_path.split('/').collect();
    // Remove symlink filename itself, keeping parent directory segments.
    depth_stack.pop();
    for comp in target.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                if depth_stack.pop().is_none() {
                    return Err(IntelError::SnapshotRejected(format!(
                        "symlink '{link_path}' escapes snapshot root via target '{target}'"
                    )));
                }
            }
            seg => depth_stack.push(seg),
        }
    }
    Ok(())
}

fn is_lfs_pointer(bytes: &[u8]) -> bool {
    if bytes.len() > 1024 || !bytes.starts_with(LFS_POINTER_PREFIX) {
        return false;
    }
    let text = String::from_utf8_lossy(bytes);
    text.lines().any(|l| l.starts_with("oid sha256:"))
        && text.lines().any(|l| l.starts_with("size "))
}

fn write_snapshot_file(root: &Path, rel_path: &str, bytes: &[u8]) -> Result<(), IntelError> {
    let dest = root.join(rel_path);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| IntelError::Io(format!("create snapshot parent dir: {e}")))?;
        let canon_root = fs::canonicalize(root)
            .map_err(|e| IntelError::Io(format!("canonicalize snapshot root: {e}")))?;
        let canon_parent = fs::canonicalize(parent)
            .map_err(|e| IntelError::Io(format!("canonicalize snapshot parent: {e}")))?;
        if !canon_parent.starts_with(&canon_root) {
            return Err(IntelError::SnapshotRejected(format!(
                "materialized parent escapes snapshot root for '{rel_path}'"
            )));
        }
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dest)
        .map_err(|e| IntelError::Io(format!("create snapshot file '{rel_path}': {e}")))?;
    file.write_all(bytes)
        .map_err(|e| IntelError::Io(format!("write snapshot file '{rel_path}': {e}")))?;
    file.sync_all()
        .map_err(|e| IntelError::Io(format!("sync snapshot file '{rel_path}': {e}")))?;
    Ok(())
}

fn read_regular_no_symlink(path: &Path, max_bytes: usize) -> Result<Vec<u8>, IntelError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| IntelError::Io(format!("stat snapshot file: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(IntelError::SnapshotRejected(
            "expected regular non-symlink file in snapshot".into(),
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(IntelError::SliceOutOfBounds(format!(
            "file length {} exceeds limit {max_bytes}",
            meta.len()
        )));
    }
    let file =
        fs::File::open(path).map_err(|e| IntelError::Io(format!("open snapshot file: {e}")))?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    let mut limited = file.take((max_bytes + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| IntelError::Io(format!("read snapshot file: {e}")))?;
    if buf.len() > max_bytes {
        return Err(IntelError::SliceOutOfBounds(
            "file exceeded max_bytes while reading".into(),
        ));
    }
    Ok(buf)
}

fn reconcile_dir_with_manifest(
    dir: &Path,
    expected: &[SnapshotManifestEntry],
) -> Result<(), IntelError> {
    let mut expected_blobs: BTreeMap<&str, &SnapshotManifestEntry> = BTreeMap::new();
    for entry in expected {
        if matches!(
            entry.kind,
            SnapshotEntryKind::Blob | SnapshotEntryKind::ExecutableBlob
        ) {
            expected_blobs.insert(entry.path.as_str(), entry);
        }
    }

    let mut actual_files = BTreeMap::new();
    collect_files(dir, dir, &mut actual_files)?;

    for (&path, &exp) in &expected_blobs {
        let Some((digest, len)) = actual_files.remove(path) else {
            return Err(IntelError::SnapshotRejected(format!(
                "archive divergence: missing expected file '{path}' (possible export-ignore)"
            )));
        };
        if len != exp.size_bytes || digest != exp.sha256 {
            return Err(IntelError::SnapshotRejected(format!(
                "archive divergence: content mismatch for '{path}' (possible export-subst)"
            )));
        }
    }
    if let Some((extra, _)) = actual_files.into_iter().next() {
        return Err(IntelError::SnapshotRejected(format!(
            "archive divergence: unexpected extra file '{extra}'"
        )));
    }
    Ok(())
}

fn collect_files(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<String, (Sha256Digest, u64)>,
) -> Result<(), IntelError> {
    for item in fs::read_dir(current)
        .map_err(|e| IntelError::Io(format!("read_dir during reconciliation: {e}")))?
    {
        let entry = item.map_err(|e| IntelError::Io(format!("dir entry error: {e}")))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| IntelError::Io(format!("symlink_metadata error: {e}")))?;
        let rel = path
            .strip_prefix(root)
            .map_err(|_| IntelError::SnapshotRejected("path escaped root".into()))?;
        let rel_str = rel
            .components()
            .map(|c| {
                c.as_os_str()
                    .to_str()
                    .ok_or_else(|| IntelError::SnapshotRejected("non-UTF8 path in dir".into()))
            })
            .collect::<Result<Vec<_>, _>>()?
            .join("/");
        if has_git_control_segment(&rel_str) {
            return Err(IntelError::SnapshotRejected(
                "archive/snapshot contains forbidden .git entry".into(),
            ));
        }
        if meta.file_type().is_symlink() {
            // Skip internal symlinks only if declared; fail on unexpected symlinks.
            return Err(IntelError::SnapshotRejected(format!(
                "unexpected symlink '{rel_str}' in materialized dir"
            )));
        } else if meta.file_type().is_dir() {
            collect_files(root, &path, out)?;
        } else if meta.file_type().is_file() {
            let bytes = read_regular_no_symlink(&path, MAX_SINGLE_BLOB_BYTES)?;
            out.insert(rel_str, (sha256_digest(&bytes), bytes.len() as u64));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn apply_readonly_permissions(
    snapshot_dir: &Path,
    entries: &[SnapshotManifestEntry],
) -> Result<(), IntelError> {
    use std::os::unix::fs::PermissionsExt;
    for entry in entries {
        if matches!(
            entry.kind,
            SnapshotEntryKind::Blob | SnapshotEntryKind::ExecutableBlob
        ) {
            let p = snapshot_dir.join(&entry.path);
            let mode = if entry.kind == SnapshotEntryKind::ExecutableBlob {
                0o555
            } else {
                0o444
            };
            fs::set_permissions(&p, fs::Permissions::from_mode(mode))
                .map_err(|e| IntelError::Io(format!("chmod readonly '{}': {e}", entry.path)))?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn apply_readonly_permissions(
    snapshot_dir: &Path,
    entries: &[SnapshotManifestEntry],
) -> Result<(), IntelError> {
    for entry in entries {
        if matches!(
            entry.kind,
            SnapshotEntryKind::Blob | SnapshotEntryKind::ExecutableBlob
        ) {
            let p = snapshot_dir.join(&entry.path);
            let mut perms = fs::metadata(&p)
                .map_err(|e| IntelError::Io(format!("metadata '{}': {e}", entry.path)))?
                .permissions();
            perms.set_readonly(true);
            fs::set_permissions(&p, perms)
                .map_err(|e| IntelError::Io(format!("set readonly '{}': {e}", entry.path)))?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn make_tree_writable(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_dir() {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            if let Ok(rd) = fs::read_dir(dir) {
                for item in rd.flatten() {
                    make_tree_writable(&item.path());
                }
            }
        } else if meta.file_type().is_file() {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o600));
        }
    }
}

#[cfg(not(unix))]
fn make_tree_writable(dir: &Path) {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        let mut perms = meta.permissions();
        perms.set_readonly(false);
        let _ = fs::set_permissions(dir, perms);
        if meta.file_type().is_dir()
            && let Ok(rd) = fs::read_dir(dir)
        {
            for item in rd.flatten() {
                make_tree_writable(&item.path());
            }
        }
    }
}

fn remove_readonly_tree(dir: &Path) -> Result<(), IntelError> {
    if !dir.exists() {
        return Ok(());
    }
    make_tree_writable(dir);
    fs::remove_dir_all(dir).map_err(|e| IntelError::Io(format!("cleanup snapshot dir: {e}")))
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
