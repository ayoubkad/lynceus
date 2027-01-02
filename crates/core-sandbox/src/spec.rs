//! Hardened ephemeral container specification enforcing `docs/Architecture.md` v3.1 §7.1 (A5).

use std::collections::BTreeMap;
use std::path::Path;

use core_policy::{AttemptId, JcsValue, SessionId, Sha256Digest, sha256_digest, to_jcs_bytes};

use crate::error::SandboxError;

/// Prefix applied to every container created by Lynceus for tracking & reconciliation (X-09).
pub const LABEL_MANAGED: &str = "io.lynceus.managed";
/// Session identifier label.
pub const LABEL_SESSION_ID: &str = "io.lynceus.session_id";
/// Attempt identifier label.
pub const LABEL_ATTEMPT_ID: &str = "io.lynceus.attempt_id";
/// Run purpose label (`canary`, `mitigation`, `reachability`, `fix_before`, `fix_after`).
pub const LABEL_PURPOSE: &str = "io.lynceus.purpose";

/// Maximum permitted `/work` tmpfs size (2 GiB hard ceiling).
pub const MAX_WORK_TMPFS_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Maximum permitted memory quota (8 GiB hard ceiling).
pub const MAX_MEMORY_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Maximum permitted stdout/stderr capture size (16 MiB).
pub const MAX_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

/// Mandatory resource quotas enforced on every sandbox container (§7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceQuotas {
    /// Linux CFS CPU quota in microseconds per `cpu_period_us`.
    pub cpu_quota_us: i64,
    /// Linux CFS CPU period in microseconds (typically `100_000`).
    pub cpu_period_us: i64,
    /// Hard memory cap in bytes (also applied to `memory_swap` to forbid swap escape).
    pub memory_bytes: u64,
    /// Hard process/thread count limit.
    pub pids_limit: i64,
    /// Hard size limit of the `/work` tmpfs mount in bytes.
    pub work_tmpfs_bytes: u64,
    /// Whether `/work` tmpfs sets `noexec` (configurable per test runner requirements).
    pub work_tmpfs_noexec: bool,
    /// Hard stdout/stderr capture ceiling in bytes.
    pub max_output_bytes: usize,
    /// Monotonic wall-clock execution deadline in milliseconds.
    pub timeout_ms: u64,
}

impl ResourceQuotas {
    /// Conservative default quotas suitable for isolated unit/PoC verification runs.
    pub const fn default_p0() -> Self {
        Self {
            cpu_quota_us: 100_000,
            cpu_period_us: 100_000,
            memory_bytes: 512 * 1024 * 1024,
            pids_limit: 128,
            work_tmpfs_bytes: 128 * 1024 * 1024,
            work_tmpfs_noexec: true,
            max_output_bytes: 1024 * 1024,
            timeout_ms: 30_000,
        }
    }

    /// Validates that every quota is strictly positive and within hard bounds.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.cpu_quota_us <= 0 || self.cpu_period_us <= 0 {
            return Err(SandboxError::InvalidContainerSpec(
                "CPU quota and period must be strictly positive".into(),
            ));
        }
        if self.memory_bytes == 0 || self.memory_bytes > MAX_MEMORY_BYTES {
            return Err(SandboxError::InvalidContainerSpec(
                "memory_bytes must be within (0, 8 GiB]".into(),
            ));
        }
        if self.pids_limit <= 0 {
            return Err(SandboxError::InvalidContainerSpec(
                "pids_limit must be strictly positive".into(),
            ));
        }
        if self.work_tmpfs_bytes == 0 || self.work_tmpfs_bytes > MAX_WORK_TMPFS_BYTES {
            return Err(SandboxError::InvalidContainerSpec(
                "work_tmpfs_bytes must be within (0, 2 GiB]".into(),
            ));
        }
        if self.max_output_bytes == 0 || self.max_output_bytes > MAX_CAPTURE_BYTES {
            return Err(SandboxError::InvalidContainerSpec(
                "max_output_bytes must be within (0, 16 MiB]".into(),
            ));
        }
        if self.timeout_ms == 0 {
            return Err(SandboxError::InvalidContainerSpec(
                "timeout_ms must be strictly positive".into(),
            ));
        }
        Ok(())
    }
}

/// Complete hardened container specification validated prior to every Docker call (§7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardenedContainerSpec {
    /// Image reference strictly pinned by `@sha256:<64-hex-digest>`.
    pub image_digest_ref: String,
    /// Shell-free argv vector executed directly as entrypoint/command.
    pub argv: Vec<String>,
    /// Explicit numeric non-root UID (`> 0`).
    pub uid: u32,
    /// Explicit numeric non-root GID (`> 0`).
    pub gid: u32,
    /// Host path to the verified read-only snapshot mounted at `/repo-ro:ro`.
    pub repo_ro_host_path: String,
    /// Mandatory resource quotas.
    pub quotas: ResourceQuotas,
    /// Non-secret synthetic environment variables passed to the test runner.
    pub env: BTreeMap<String, String>,
    /// Tracking labels applied to the container.
    pub labels: BTreeMap<String, String>,
}

impl HardenedContainerSpec {
    /// Constructs a validated [`HardenedContainerSpec`] with mandatory Lynceus tracking labels.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        image_digest_ref: impl Into<String>,
        argv: Vec<String>,
        uid: u32,
        gid: u32,
        repo_ro_host_path: &Path,
        quotas: ResourceQuotas,
        env: BTreeMap<String, String>,
        session_id: &SessionId,
        attempt_id: &AttemptId,
        purpose: &str,
    ) -> Result<Self, SandboxError> {
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_MANAGED.to_owned(), "true".to_owned());
        labels.insert(LABEL_SESSION_ID.to_owned(), session_id.as_str().to_owned());
        labels.insert(LABEL_ATTEMPT_ID.to_owned(), attempt_id.as_str().to_owned());
        labels.insert(LABEL_PURPOSE.to_owned(), purpose.to_owned());

        let spec = Self {
            image_digest_ref: image_digest_ref.into(),
            argv,
            uid,
            gid,
            repo_ro_host_path: repo_ro_host_path.to_string_lossy().into_owned(),
            quotas,
            env,
            labels,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Verifies every §7.1 isolation invariant (fails closed on any violation).
    pub fn validate(&self) -> Result<(), SandboxError> {
        validate_pinned_image_ref(&self.image_digest_ref)?;
        if self.uid == 0 || self.gid == 0 {
            return Err(SandboxError::InvalidContainerSpec(
                "sandbox container must run as non-root numeric UID/GID (> 0)".into(),
            ));
        }
        if self.argv.is_empty() || self.argv[0].trim().is_empty() {
            return Err(SandboxError::InvalidContainerSpec(
                "argv must be non-empty".into(),
            ));
        }
        if self.argv.iter().any(|arg| arg.contains('\0')) {
            return Err(SandboxError::InvalidContainerSpec(
                "argv must not contain NUL bytes (§7.1)".into(),
            ));
        }
        if is_shell_wrapper(&self.argv) {
            return Err(SandboxError::InvalidContainerSpec(
                "shell-wrapped argv (sh -c / bash -c) is forbidden in sandbox (§7.1)".into(),
            ));
        }
        validate_repo_ro_path(&self.repo_ro_host_path)?;
        for key in self.env.keys() {
            if is_forbidden_secret_env_key(key) {
                return Err(SandboxError::InvalidContainerSpec(format!(
                    "forbidden secret environment variable '{key}' in sandbox (§7.1)"
                )));
            }
        }
        if self.labels.get(LABEL_MANAGED).map(String::as_str) != Some("true") {
            return Err(SandboxError::InvalidContainerSpec(
                "sandbox container must carry io.lynceus.managed=true label".into(),
            ));
        }
        self.quotas.validate()
    }

    /// Formats the tmpfs mount option string for `/work`.
    pub fn work_tmpfs_options(&self) -> String {
        let exec_flag = if self.quotas.work_tmpfs_noexec {
            ",noexec"
        } else {
            ""
        };
        format!(
            "rw,nosuid,nodev{exec_flag},size={},mode=1700",
            self.quotas.work_tmpfs_bytes
        )
    }

    /// Computes a canonical SHA-256 fingerprint of the security-relevant profile parameters.
    ///
    /// Any change to image digest, UID/GID, or quotas invalidates the cached startup canary (§7.1).
    pub fn profile_digest(&self, daemon_id: &str) -> Sha256Digest {
        let mut map = BTreeMap::new();
        map.insert("cap_drop".to_owned(), JcsValue::String("ALL".to_owned()));
        map.insert(
            "cpu_period_us".to_owned(),
            JcsValue::String(self.quotas.cpu_period_us.to_string()),
        );
        map.insert(
            "cpu_quota_us".to_owned(),
            JcsValue::String(self.quotas.cpu_quota_us.to_string()),
        );
        map.insert(
            "daemon_id".to_owned(),
            JcsValue::String(daemon_id.to_owned()),
        );
        map.insert("gid".to_owned(), JcsValue::String(self.gid.to_string()));
        map.insert(
            "image".to_owned(),
            JcsValue::String(self.image_digest_ref.clone()),
        );
        map.insert(
            "max_output_bytes".to_owned(),
            JcsValue::String(self.quotas.max_output_bytes.to_string()),
        );
        map.insert(
            "memory_bytes".to_owned(),
            JcsValue::String(self.quotas.memory_bytes.to_string()),
        );
        map.insert("network".to_owned(), JcsValue::String("none".to_owned()));
        map.insert("no_new_privileges".to_owned(), JcsValue::Bool(true));
        map.insert(
            "pids_limit".to_owned(),
            JcsValue::String(self.quotas.pids_limit.to_string()),
        );
        map.insert("readonly_rootfs".to_owned(), JcsValue::Bool(true));
        map.insert(
            "timeout_ms".to_owned(),
            JcsValue::String(self.quotas.timeout_ms.to_string()),
        );
        map.insert("uid".to_owned(), JcsValue::String(self.uid.to_string()));
        map.insert(
            "work_tmpfs".to_owned(),
            JcsValue::String(self.work_tmpfs_options()),
        );
        sha256_digest(&to_jcs_bytes(&JcsValue::Object(map)))
    }
}

/// Validates that `image_ref` carries a strict `@sha256:<64-lowercase-hex>` digest pin
/// and a clean lowercase repository path without traversal (`..`), empty segments (`//`),
/// leading/trailing `/`, tags (`:`), or control characters.
pub fn validate_pinned_image_ref(image_ref: &str) -> Result<(), SandboxError> {
    if image_ref.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(SandboxError::InvalidContainerSpec(format!(
            "image '{image_ref}' must not contain whitespace or control characters (§7.1)"
        )));
    }
    let Some((repo, digest)) = image_ref.split_once("@sha256:") else {
        return Err(SandboxError::InvalidContainerSpec(format!(
            "image '{image_ref}' must be pinned by @sha256:<64-hex-digest> (§7.1)"
        )));
    };
    if repo.is_empty()
        || repo.starts_with('/')
        || repo.ends_with('/')
        || repo.contains("//")
        || repo.contains(':')
        || repo.contains('@')
        || repo.contains('\\')
    {
        return Err(SandboxError::InvalidContainerSpec(format!(
            "image repository '{repo}' is malformed (§7.1)"
        )));
    }
    for seg in repo.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.starts_with('.')
            || seg.ends_with('.')
            || !seg.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
        {
            return Err(SandboxError::InvalidContainerSpec(format!(
                "image repository '{repo}' contains invalid segment '{seg}' (§7.1)"
            )));
        }
    }
    Sha256Digest::parse(digest).map_err(|_| {
        SandboxError::InvalidContainerSpec(format!("image '{image_ref}' has invalid sha256 digest"))
    })?;
    Ok(())
}

fn validate_repo_ro_path(raw: &str) -> Result<(), SandboxError> {
    if raw.trim().is_empty()
        || raw.contains(':')
        || raw.contains("//")
        || raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || contains_container_socket(raw)
    {
        return Err(SandboxError::InvalidContainerSpec(
            "repo_ro_host_path must be a clean snapshot path without ':', control bytes, or container socket"
                .into(),
        ));
    }
    let repo_path = Path::new(raw);
    if !repo_path.is_absolute() {
        return Err(SandboxError::InvalidContainerSpec(
            "repo_ro_host_path must be an absolute snapshot path (§7.1)".into(),
        ));
    }

    let mut normal_segments: Vec<String> = Vec::new();
    for comp in repo_path.components() {
        match comp {
            std::path::Component::RootDir => {}
            std::path::Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    SandboxError::InvalidContainerSpec(
                        "repo_ro_host_path must be valid UTF-8 (§7.1)".into(),
                    )
                })?;
                normal_segments.push(s.to_owned());
            }
            _ => {
                return Err(SandboxError::InvalidContainerSpec(
                    "repo_ro_host_path must not contain '.', '..', or prefix components (§7.1)"
                        .into(),
                ));
            }
        }
    }
    reject_forbidden_segments(&normal_segments)?;

    // Walk every component with symlink_metadata, rejecting any symlinked parent or target.
    let mut cur = std::path::PathBuf::from("/");
    let mut deepest_existing: Option<std::path::PathBuf> = None;
    for seg in &normal_segments {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if !is_macos_os_root_firmlink(&cur) {
                        return Err(SandboxError::InvalidContainerSpec(
                            "repo_ro_host_path must not traverse or target a symlink (§7.1)".into(),
                        ));
                    }
                    deepest_existing = Some(cur.clone());
                } else if !meta.file_type().is_dir() {
                    return Err(SandboxError::InvalidContainerSpec(
                        "repo_ro_host_path and every parent must be a directory (§7.1)".into(),
                    ));
                } else {
                    deepest_existing = Some(cur.clone());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(SandboxError::InvalidContainerSpec(format!(
                    "repo_ro_host_path metadata check failed: {err}"
                )));
            }
        }
    }

    if let Some(existing) = deepest_existing
        && let Ok(canon) = std::fs::canonicalize(&existing)
    {
        let canon_str = canon.to_string_lossy();
        if contains_container_socket(&canon_str) {
            return Err(SandboxError::InvalidContainerSpec(
                "repo_ro_host_path resolves to a container socket path (§7.1)".into(),
            ));
        }
        let canon_segments: Vec<String> = canon
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => s.to_str().map(str::to_owned),
                _ => None,
            })
            .collect();
        // If `existing` is the full path (not just a shallow existing prefix like `/tmp`),
        // verify canonical segments are also not root/system/dotdirs.
        if existing == repo_path {
            reject_forbidden_segments(&canon_segments)?;
        }
    }
    Ok(())
}

fn reject_forbidden_segments(segments: &[String]) -> Result<(), SandboxError> {
    if segments.len() < 2 {
        return Err(SandboxError::InvalidContainerSpec(
            "repo_ro_host_path must be a strict non-root snapshot directory (§7.1)".into(),
        ));
    }
    let first = segments[0].to_ascii_lowercase();
    let second = segments[1].to_ascii_lowercase();
    let third = segments.get(2).map(|s| s.to_ascii_lowercase());
    let is_system = matches!(
        first.as_str(),
        "etc"
            | "usr"
            | "bin"
            | "sbin"
            | "boot"
            | "dev"
            | "proc"
            | "sys"
            | "lib"
            | "lib64"
            | "run"
            | "root"
            | "system"
            | "library"
    ) || (first == "private"
        && matches!(second.as_str(), "etc" | "var" | "tmp")
        && segments.len() == 2)
        || (first == "private" && second == "etc")
        || (first == "var" && matches!(second.as_str(), "run" | "log" | "db" | "root"))
        || (first == "private"
            && second == "var"
            && matches!(third.as_deref(), Some("run" | "log" | "db" | "root")));
    if is_system {
        return Err(SandboxError::InvalidContainerSpec(
            "repo_ro_host_path must not reference a host system directory (§7.1)".into(),
        ));
    }
    for seg in segments {
        let lower = seg.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            ".git" | ".ssh" | ".aws" | ".gnupg" | ".kube" | ".docker"
        ) {
            return Err(SandboxError::InvalidContainerSpec(
                "repo_ro_host_path must not traverse sensitive dot-directories (§7.1)".into(),
            ));
        }
    }
    Ok(())
}

/// On macOS, `/tmp -> private/tmp` and `/var -> private/var` are OS-owned root firmlinks.
/// Verify the exact link target and confirm the target itself is a real directory.
fn is_macos_os_root_firmlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let expected = match path.to_str() {
            Some("/tmp") => "private/tmp",
            Some("/var") => "private/var",
            _ => return false,
        };
        let Ok(target) = std::fs::read_link(path) else {
            return false;
        };
        if target != Path::new(expected) {
            return false;
        }
        let resolved = Path::new("/").join(expected);
        std::fs::symlink_metadata(resolved)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

/// Validates that `path` exists on disk as a real non-symlinked snapshot directory and,
/// when `bound_snapshot_root` is provided (from an opened `RepoSession`), strictly resides
/// at or inside that owned snapshot root (§3.2, §7.1).
pub fn validate_existing_snapshot_dir(
    path: &Path,
    bound_snapshot_root: Option<&Path>,
) -> Result<std::path::PathBuf, SandboxError> {
    let raw = path.to_str().ok_or_else(|| {
        SandboxError::InvalidContainerSpec("repo_ro_host_path must be valid UTF-8 (§7.1)".into())
    })?;
    validate_repo_ro_path(raw)?;
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        SandboxError::InvalidContainerSpec(format!(
            "repo_ro_host_path does not exist or cannot be inspected: {e}"
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(SandboxError::InvalidContainerSpec(
            "repo_ro_host_path must be an existing non-symlinked directory (§7.1)".into(),
        ));
    }
    let canon = std::fs::canonicalize(path).map_err(|e| {
        SandboxError::InvalidContainerSpec(format!("cannot canonicalize repo_ro_host_path: {e}"))
    })?;
    if let Some(root) = bound_snapshot_root {
        let canon_root = std::fs::canonicalize(root).map_err(|e| {
            SandboxError::InvalidContainerSpec(format!("cannot canonicalize snapshot root: {e}"))
        })?;
        if !canon.starts_with(&canon_root) {
            return Err(SandboxError::InvalidContainerSpec(
                "repo_ro_host_path is outside the owned RepoSession snapshot root (§3.2, §7.1)"
                    .into(),
            ));
        }
    }
    Ok(canon)
}

fn contains_container_socket(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    ["docker.sock", "containerd.sock", "podman.sock", "crio.sock"]
        .iter()
        .any(|sock| lower.contains(sock))
}

fn basename_ci(raw: &str) -> String {
    raw.rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase()
}

fn is_shell_binary(prog: &str) -> bool {
    matches!(
        prog,
        "sh" | "bash"
            | "ash"
            | "dash"
            | "zsh"
            | "ksh"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
            | "pwsh.exe"
    )
}

fn is_exec_wrapper(prog: &str) -> bool {
    matches!(
        prog,
        "env" | "nohup" | "timeout" | "stdbuf" | "nice" | "command" | "exec" | "setsid" | "busybox"
    )
}

fn is_shell_exec_flag(arg: &str, prog: &str) -> bool {
    if arg.eq_ignore_ascii_case("/c") || arg == "-c" {
        return true;
    }
    if matches!(prog, "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe") {
        let lower = arg.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "-command" | "-encodedcommand" | "-enc" | "-c"
        ) {
            return true;
        }
    }
    // Combined short flags such as `-ec`, `-xc`, `-lc`, `-ceu`.
    if let Some(flags) = arg.strip_prefix('-')
        && !flags.is_empty()
        && !flags.starts_with('-')
        && flags.bytes().all(|b| b.is_ascii_alphabetic())
        && flags.bytes().any(|b| b == b'c')
    {
        return true;
    }
    false
}

fn is_shell_wrapper(argv: &[String]) -> bool {
    let mut idx = 0usize;
    while idx < argv.len() {
        let prog = basename_ci(&argv[idx]);
        if is_exec_wrapper(&prog) {
            idx += 1;
            // Skip wrapper options, KEY=VAL env assignments, and numeric timeout duration args.
            while idx < argv.len() {
                let tok = argv[idx].as_str();
                if tok == "--" {
                    idx += 1;
                    break;
                }
                if prog == "env" && tok.contains('=') && !tok.starts_with('-') {
                    idx += 1;
                    continue;
                }
                if prog == "env" && is_env_split_string_flag(tok) {
                    return true;
                }
                if prog == "timeout" && is_timeout_duration(tok) {
                    idx += 1;
                    continue;
                }
                if tok.starts_with('-') && tok.len() > 1 {
                    let long_takes_value = matches!(
                        tok,
                        "--unset"
                            | "--chdir"
                            | "--argv0"
                            | "--signal"
                            | "--kill-after"
                            | "--adjustment"
                            | "--input"
                            | "--output"
                            | "--error"
                    );
                    if long_takes_value {
                        idx += 2;
                        continue;
                    }
                    match classify_wrapper_short_flags(&prog, tok) {
                        ShortFlagOutcome::ForbiddenSplitString => return true,
                        ShortFlagOutcome::ConsumesNextArg if idx + 1 < argv.len() => idx += 2,
                        ShortFlagOutcome::ConsumesNextArg | ShortFlagOutcome::Continue => idx += 1,
                    }
                    continue;
                }
                break;
            }
            continue;
        }
        if is_shell_binary(&prog) {
            return argv
                .iter()
                .skip(idx + 1)
                .any(|arg| is_shell_exec_flag(arg, &prog));
        }
        return false;
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShortFlagOutcome {
    Continue,
    ConsumesNextArg,
    ForbiddenSplitString,
}

fn classify_wrapper_short_flags(prog: &str, tok: &str) -> ShortFlagOutcome {
    let Some(flags) = tok.strip_prefix('-') else {
        return ShortFlagOutcome::Continue;
    };
    if flags.starts_with('-') || flags.is_empty() {
        return ShortFlagOutcome::Continue;
    }
    let bytes = flags.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if prog == "env" && b == b'S' {
            return ShortFlagOutcome::ForbiddenSplitString;
        }
        let takes_value = match prog {
            "env" => matches!(b, b'u' | b'C' | b'a'),
            "timeout" => matches!(b, b's' | b'k'),
            "nice" => b == b'n',
            "exec" => b == b'a',
            "stdbuf" => matches!(b, b'i' | b'o' | b'e'),
            _ => false,
        };
        if takes_value {
            return if i + 1 == bytes.len() {
                ShortFlagOutcome::ConsumesNextArg
            } else {
                ShortFlagOutcome::Continue
            };
        }
    }
    ShortFlagOutcome::Continue
}

fn is_timeout_duration(tok: &str) -> bool {
    let num = tok.strip_suffix(['s', 'm', 'h', 'd']).unwrap_or(tok);
    !num.is_empty()
        && num.bytes().any(|b| b.is_ascii_digit())
        && num.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

fn is_env_split_string_flag(tok: &str) -> bool {
    tok == "--split-string" || tok.starts_with("--split-string=")
}

fn is_forbidden_secret_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    for needle in [
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTH",
        "DATABASE_URL",
        "STRIPE_KEY",
        "SSH_AUTH_SOCK",
        "SIGNING_KEY",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "AWS_",
        "GCP_",
        "AZURE_",
        "OPENAI_",
        "ANTHROPIC_",
        "GEMINI_",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GH_",
        "GITHUB_",
        "DOCKER_HOST",
        "LYNCEUS_OPERATOR_KEY",
    ] {
        if upper.contains(needle) {
            return true;
        }
    }
    upper.ends_with("_KEY") || upper.ends_with("_DSN") || upper.ends_with("_DATABASE_URL")
}
