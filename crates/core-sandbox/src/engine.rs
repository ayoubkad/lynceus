//! Hexagonal `ContainerEngine` port and sole `bollard` Docker adapter
//! (`docs/Architecture.md` v3.1 §2, §7.1).

use std::collections::HashMap;
use std::time::Duration;

use bollard::Docker;
use bollard::models::{ContainerCreateBody, HostConfig, ResourcesUlimits};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, KillContainerOptionsBuilder, ListContainersOptionsBuilder,
    LogsOptionsBuilder, RemoveContainerOptionsBuilder, WaitContainerOptionsBuilder,
};
use futures_util::StreamExt;
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};

use crate::error::SandboxError;
use crate::spec::{
    HardenedContainerSpec, LABEL_MANAGED, ResourceQuotas, validate_pinned_image_ref,
};

/// Diagnostic output and exit status collected from an ephemeral container execution.
///
/// NOTE (§7.2, E-D): `stdout`, `stderr`, and `exit_code == 0` are strictly UNTRUSTED diagnostic
/// data and MUST NEVER establish `TestStatus::Pass` without an independent oracle assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawContainerExecution {
    /// Process exit code returned by Docker (`None` if killed or timed out).
    pub exit_code: Option<i64>,
    /// Bounded raw stdout bytes.
    pub stdout: Vec<u8>,
    /// Bounded raw stderr bytes.
    pub stderr: Vec<u8>,
    /// Whether stdout/stderr exceeded `max_output_bytes`.
    pub output_truncated: bool,
    /// Whether execution was terminated due to timeout.
    pub timed_out: bool,
    /// Whether container was terminated by cgroup OOM killer.
    pub oom_killed: bool,
}

/// Summary of a Lynceus-managed container returned by `list_managed_containers` (X-09).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerInfo {
    /// Docker container ID.
    pub id: String,
    /// Container name if assigned.
    pub name: Option<String>,
    /// Container state string (e.g. `running`, `exited`, `created`).
    pub state: String,
    /// Labels attached to the container.
    pub labels: HashMap<String, String>,
}

/// Effective runtime isolation state observed for a canary container (§7.1, X-09).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryProbeReport {
    /// Effective numeric UID observed inside the canary container.
    pub effective_uid: u32,
    /// Effective numeric GID observed inside the canary container.
    pub effective_gid: u32,
    /// Write attempt error code observed on `/repo-ro` (`"EACCES"` or `"EROFS"` expected).
    pub repo_ro_write_errno: Option<String>,
    /// Whether an external default network route exists inside the canary (`false` required).
    pub has_default_route: bool,
    /// Whether a controlled egress probe against the canary target was actively blocked.
    pub egress_blocked: bool,
    /// `true` if blocking was only a DNS resolution failure (INSUFFICIENT per §7.1!).
    pub dns_failure_only: bool,
    /// Whether rootfs read-only enforcement was confirmed.
    pub readonly_rootfs_enforced: bool,
    /// Whether `--cap-drop=ALL` enforcement was confirmed.
    pub cap_drop_all_enforced: bool,
    /// Whether `no-new-privileges` enforcement was confirmed.
    pub no_new_privs_enforced: bool,
    /// Whether memory limit cgroup enforcement was confirmed.
    pub memory_limit_enforced: bool,
    /// Whether PIDs limit cgroup enforcement was confirmed.
    pub pids_limit_enforced: bool,
}

/// Hexagonal outbound port isolating Docker daemon interaction (§2, §7.1, X-13).
pub trait ContainerEngine: Send + Sync {
    /// Stable daemon identifier included in the startup canary profile fingerprint.
    fn daemon_id(&self) -> Result<String, SandboxError>;

    /// Verifies that a digest-pinned image exists locally without silently pulling floating tags.
    fn verify_image_available(&self, _image_digest_ref: &str) -> Result<(), SandboxError> {
        Ok(())
    }

    /// Creates a hardened ephemeral container from a pre-validated [`HardenedContainerSpec`].
    fn create_container(
        &self,
        name: &str,
        spec: &HardenedContainerSpec,
    ) -> Result<String, SandboxError>;

    /// Starts a previously created container.
    fn start_container(&self, id: &str) -> Result<(), SandboxError>;

    /// Waits for completion within `timeout_ms` and collects bounded diagnostic output.
    fn wait_and_collect(
        &self,
        id: &str,
        timeout_ms: u64,
        max_output_bytes: usize,
    ) -> Result<RawContainerExecution, SandboxError>;

    /// Runs the isolation canary probe inside the created canary container and returns
    /// direct observations of all host guarantees (§7.1, X-09).
    fn execute_canary_probe(
        &self,
        id: &str,
        timeout_ms: u64,
    ) -> Result<CanaryProbeReport, SandboxError>;

    /// Variant of [`Self::execute_canary_probe`] enforcing observed cgroup limits against `quotas`.
    fn execute_canary_probe_with_quotas(
        &self,
        id: &str,
        quotas: &ResourceQuotas,
    ) -> Result<CanaryProbeReport, SandboxError> {
        self.execute_canary_probe(id, quotas.timeout_ms)
    }

    /// Force-kills a container (idempotent if already stopped).
    fn kill_container(&self, id: &str) -> Result<(), SandboxError>;

    /// Force-removes a container and its anonymous volumes.
    fn remove_container(&self, id: &str) -> Result<(), SandboxError>;

    /// Lists all containers carrying `io.lynceus.managed=true` (for X-09 startup reconciliation).
    fn list_managed_containers(&self) -> Result<Vec<ContainerInfo>, SandboxError>;
}

/// Sole production adapter communicating with the Docker daemon via `bollard` (§2, §7.1).
pub struct BollardContainerEngine {
    docker: Docker,
    runtime: Runtime,
}

/// Validates an optional `DOCKER_HOST` environment value strictly accepting local
/// `unix://` absolute socket URLs only (rejects `tcp://`, `http://`, `https://`, `ssh://`,
/// query/fragment components, ASCII control characters, null bytes, and `..` traversal).
pub fn parse_local_docker_host(raw: Option<&str>) -> Result<String, SandboxError> {
    match raw {
        Some(value) if !value.is_empty() => {
            if contains_ctl_or_nul(value) {
                return Err(SandboxError::DaemonError(format!(
                    "invalid DOCKER_HOST containing control or NUL byte: '{value:?}'"
                )));
            }
            if value.trim().is_empty() {
                return Err(SandboxError::DaemonError(
                    "DOCKER_HOST must not be whitespace-only".into(),
                ));
            }
            let Some(path) = value.strip_prefix("unix://") else {
                return Err(SandboxError::DaemonError(format!(
                    "non-local DOCKER_HOST '{value}' rejected; only unix:// local socket allowed"
                )));
            };
            validate_unix_socket_path(path, value)?;
            Ok(path.to_owned())
        }
        _ => Ok("/var/run/docker.sock".to_owned()),
    }
}

fn contains_ctl_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
}

fn validate_unix_socket_path(path: &str, original: &str) -> Result<(), SandboxError> {
    if path.is_empty()
        || !path.starts_with('/')
        || path.contains("://")
        || path.contains('?')
        || path.contains('#')
        || contains_ctl_or_nul(path)
        || std::path::Path::new(path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(SandboxError::DaemonError(format!(
            "invalid unix DOCKER_HOST socket path '{original:?}'"
        )));
    }
    Ok(())
}

fn is_allowed_os_symlink_dir(path: &std::path::Path) -> bool {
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
        if target != std::path::Path::new(expected) {
            return false;
        }
        let resolved = std::path::Path::new("/").join(expected);
        std::fs::symlink_metadata(resolved)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if path == std::path::Path::new("/var/run") {
            let Ok(meta) = std::fs::symlink_metadata(path) else {
                return false;
            };
            if meta.uid() != 0 {
                return false;
            }
            return std::fs::read_link(path).is_ok_and(|t| {
                t == std::path::Path::new("/run") || t == std::path::Path::new("../run")
            });
        }
        false
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = path;
        false
    }
}

#[cfg(unix)]
fn validate_unix_socket_file(socket_path: &str) -> Result<(), SandboxError> {
    use std::os::unix::fs::FileTypeExt;
    validate_unix_socket_path(socket_path, socket_path)?;
    let path = std::path::Path::new(socket_path);
    let mut cur = std::path::PathBuf::from("/");
    let components: Vec<_> = path.components().collect();
    for (idx, comp) in components.iter().enumerate() {
        let std::path::Component::Normal(seg) = comp else {
            continue;
        };
        cur.push(seg);
        let is_target = idx + 1 == components.len();
        let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
            SandboxError::DaemonError(format!(
                "docker unix socket path '{}' unavailable: {e}",
                cur.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            if !is_target && is_allowed_os_symlink_dir(&cur) {
                continue;
            }
            return Err(SandboxError::DaemonError(format!(
                "docker unix socket path '{}' must not be or traverse a symlink",
                cur.display()
            )));
        }
        if is_target {
            if !meta.file_type().is_socket() {
                return Err(SandboxError::DaemonError(format!(
                    "docker unix socket path '{socket_path}' is not a Unix domain socket"
                )));
            }
        } else if !meta.file_type().is_dir() {
            return Err(SandboxError::DaemonError(format!(
                "docker unix socket parent '{}' is not a directory",
                cur.display()
            )));
        }
    }
    Ok(())
}

/// Self-contained shell-free Python 3 isolation canary probe verifying §7.1 runtime guarantees.
pub fn default_python_canary_argv() -> Vec<String> {
    let script = concat!(
        "import errno, os, socket\n",
        "print(f'UID={os.getuid()}')\n",
        "print(f'GID={os.getgid()}')\n",
        "def probe_write(p):\n",
        "    try:\n",
        "        f = open(p, 'w')\n",
        "        f.close()\n",
        "        try:\n",
        "            os.unlink(p)\n",
        "        except OSError:\n",
        "            pass\n",
        "        return 'WRITABLE'\n",
        "    except OSError as e:\n",
        "        return errno.errorcode.get(e.errno, 'ERR')\n",
        "print(f'RO_WRITE_ERRNO={probe_write(\"/repo-ro/.lynceus-canary-probe\")}')\n",
        "print(f'ROOTFS_RO_ERRNO={probe_write(\"/.lynceus-rootfs-probe\")}')\n",
        "has_default = False\n",
        "try:\n",
        "    with open('/proc/net/route', 'r') as rf:\n",
        "        for ln in list(rf)[1:]:\n",
        "            cols = ln.split()\n",
        "            if len(cols) >= 2 and cols[1] == '00000000':\n",
        "                has_default = True\n",
        "except OSError:\n",
        "    has_default = True\n",
        "print('DEFAULT_ROUTE=' + ('present' if has_default else 'none'))\n",
        "egress = 'OPEN'\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
        "s.settimeout(2.0)\n",
        "try:\n",
        "    s.connect(('192.0.2.1', 443))\n",
        "except socket.gaierror:\n",
        "    egress = 'DNS_ONLY'\n",
        "except OSError as e:\n",
        "    blocked = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM, errno.EADDRNOTAVAIL, errno.ENETDOWN}\n",
        "    egress = 'BLOCKED' if e.errno in blocked else 'OTHER'\n",
        "finally:\n",
        "    s.close()\n",
        "print(f'EGRESS_RESULT={egress}')\n",
        "cap_eff = 'ffffffffffffffff'\n",
        "nnp = '0'\n",
        "try:\n",
        "    with open('/proc/self/status', 'r') as sf:\n",
        "        for ln in sf:\n",
        "            if ln.startswith('CapEff:'):\n",
        "                cap_eff = ln.split(':', 1)[1].strip()\n",
        "            elif ln.startswith('NoNewPrivs:'):\n",
        "                nnp = ln.split(':', 1)[1].strip()\n",
        "except OSError:\n",
        "    pass\n",
        "print(f'CAP_EFF={cap_eff}')\n",
        "print(f'NO_NEW_PRIVS={nnp}')\n",
        "def read_limit(paths):\n",
        "    for p in paths:\n",
        "        try:\n",
        "            v = open(p, 'r').read().strip()\n",
        "            if v.isdigit():\n",
        "                return v\n",
        "        except OSError:\n",
        "            pass\n",
        "    return '0'\n",
        "print(f'CGROUP_MEM_LIMIT={read_limit([\"/sys/fs/cgroup/memory.max\", \"/sys/fs/cgroup/memory/memory.limit_in_bytes\"])}')\n",
        "print(f'CGROUP_PIDS_LIMIT={read_limit([\"/sys/fs/cgroup/pids.max\", \"/sys/fs/cgroup/pids/pids.max\"])}')\n",
    );
    vec!["python3".to_owned(), "-c".to_owned(), script.to_owned()]
}

impl BollardContainerEngine {
    /// Connects either to an explicit validated Unix socket path (no symlinks, no remote schemes)
    /// or to the local Docker daemon via `connect_local`.
    pub fn connect_local_or_socket(explicit_socket: Option<&str>) -> Result<Self, SandboxError> {
        match explicit_socket {
            Some(path) => {
                #[cfg(unix)]
                {
                    Self::connect_explicit_unix(path)
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    Err(SandboxError::DaemonError(
                        "explicit Unix docker_socket is only supported on Unix hosts".into(),
                    ))
                }
            }
            None => Self::connect_local(),
        }
    }

    /// Connects strictly to an explicit bare absolute local Unix domain socket path,
    /// rejecting remote schemes (`tcp://`, `http://`, `unix://`), symlinks, and non-sockets.
    #[cfg(unix)]
    pub fn connect_explicit_unix(socket_path: &str) -> Result<Self, SandboxError> {
        validate_unix_socket_file(socket_path)?;
        Self::connect_unix(socket_path)
    }

    /// Connects to the local Docker daemon strictly via a Unix domain socket on Unix,
    /// rejecting non-local `DOCKER_HOST` TCP/HTTP/TLS/SSH URLs.
    pub fn connect_local() -> Result<Self, SandboxError> {
        #[cfg(unix)]
        {
            let env_host = std::env::var("DOCKER_HOST").ok();
            let socket_path = parse_local_docker_host(env_host.as_deref())?;
            Self::connect_unix(&socket_path)
        }
        #[cfg(not(unix))]
        {
            let docker = Docker::connect_with_local_defaults().map_err(|e| {
                SandboxError::DaemonError(format!("connect docker local defaults: {e}"))
            })?;
            let runtime = RuntimeBuilder::new_current_thread()
                .enable_time()
                .enable_io()
                .build()
                .map_err(|e| SandboxError::DaemonError(format!("create tokio runtime: {e}")))?;
            Ok(Self { docker, runtime })
        }
    }

    /// Connects explicitly to a Unix domain socket path (no TCP/TLS remote daemon).
    ///
    /// Uses Docker Engine API v1.44 (broadly supported across Docker 25–29+, whereas
    /// `bollard 0.22`'s `API_DEFAULT_VERSION` 1.57 is rejected with HTTP 400 by older daemons).
    #[cfg(unix)]
    pub fn connect_unix(socket_path: &str) -> Result<Self, SandboxError> {
        const COMPAT_API_VERSION: &bollard::ClientVersion = &bollard::ClientVersion {
            major_version: 1,
            minor_version: 44,
        };
        validate_unix_socket_file(socket_path)?;
        let docker = Docker::connect_with_unix(socket_path, 30, COMPAT_API_VERSION)
            .map_err(|e| SandboxError::DaemonError(format!("connect docker unix socket: {e}")))?;
        let runtime = RuntimeBuilder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .map_err(|e| SandboxError::DaemonError(format!("create tokio runtime: {e}")))?;
        Ok(Self { docker, runtime })
    }

    /// Translates a validated [`HardenedContainerSpec`] into a `bollard` `ContainerCreateBody`.
    pub fn build_create_body(
        spec: &HardenedContainerSpec,
    ) -> Result<ContainerCreateBody, SandboxError> {
        spec.validate()?;
        let mut tmpfs = HashMap::new();
        tmpfs.insert("/work".to_owned(), spec.work_tmpfs_options());
        let tmp_bytes = spec.quotas.work_tmpfs_bytes.min(64 * 1024 * 1024);
        tmpfs.insert(
            "/tmp".to_owned(),
            format!("rw,nosuid,nodev,noexec,size={tmp_bytes},mode=1777"),
        );

        let binds = vec![format!("{}:/repo-ro:ro,rprivate", spec.repo_ro_host_path)];
        let env: Vec<String> = spec.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let labels: HashMap<String, String> = spec
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let memory = i64::try_from(spec.quotas.memory_bytes)
            .map_err(|_| SandboxError::InvalidContainerSpec("memory_bytes overflow".into()))?;
        let fsize = i64::try_from(spec.quotas.work_tmpfs_bytes)
            .map_err(|_| SandboxError::InvalidContainerSpec("work_tmpfs_bytes overflow".into()))?;
        let ulimits = vec![
            ResourcesUlimits {
                name: Some("nofile".to_owned()),
                soft: Some(256),
                hard: Some(256),
            },
            ResourcesUlimits {
                name: Some("fsize".to_owned()),
                soft: Some(fsize),
                hard: Some(fsize),
            },
        ];

        let host_config = HostConfig {
            network_mode: Some("none".to_owned()),
            readonly_rootfs: Some(true),
            cap_drop: Some(vec!["ALL".to_owned()]),
            security_opt: Some(vec!["no-new-privileges:true".to_owned()]),
            privileged: Some(false),
            binds: Some(binds),
            tmpfs: Some(tmpfs),
            cpu_quota: Some(spec.quotas.cpu_quota_us),
            cpu_period: Some(spec.quotas.cpu_period_us),
            memory: Some(memory),
            memory_swap: Some(memory),
            oom_kill_disable: Some(false),
            pids_limit: Some(spec.quotas.pids_limit),
            ulimits: Some(ulimits),
            ipc_mode: Some("private".to_owned()),
            auto_remove: Some(false),
            ..Default::default()
        };

        Ok(ContainerCreateBody {
            image: Some(spec.image_digest_ref.clone()),
            cmd: Some(spec.argv.clone()),
            user: Some(format!("{}:{}", spec.uid, spec.gid)),
            env: Some(env),
            labels: Some(labels),
            network_disabled: Some(true),
            working_dir: Some("/work".to_owned()),
            host_config: Some(host_config),
            ..Default::default()
        })
    }

    fn execute_canary_probe_inner(
        &self,
        id: &str,
        timeout_ms: u64,
        expected_quotas: Option<&ResourceQuotas>,
    ) -> Result<CanaryProbeReport, SandboxError> {
        let docker = &self.docker;
        let inspect = self.runtime.block_on(async {
            docker
                .inspect_container(id, None)
                .await
                .map_err(|e| SandboxError::DaemonError(format!("inspect canary failed: {e}")))
        })?;
        let hc = inspect.host_config.unwrap_or_default();
        let hc_not_privileged = hc.privileged != Some(true);
        let hc_readonly_rootfs = hc.readonly_rootfs.unwrap_or(false) && hc_not_privileged;
        let hc_cap_drop_all = hc
            .cap_drop
            .as_deref()
            .is_some_and(|caps| caps.iter().any(|c| c == "ALL"));
        let hc_no_new_privs = hc.security_opt.as_deref().is_some_and(|opts| {
            let has_enable = opts.iter().any(|o| {
                matches!(
                    o.as_str(),
                    "no-new-privileges" | "no-new-privileges:true" | "no-new-privileges=true"
                )
            });
            let has_conflict = opts.iter().any(|o| {
                let lower = o.to_ascii_lowercase();
                lower.contains("unconfined")
                    || lower == "no-new-privileges:false"
                    || lower == "no-new-privileges=false"
                    || ((lower.starts_with("no-new-privileges:")
                        || lower.starts_with("no-new-privileges="))
                        && !matches!(
                            o.as_str(),
                            "no-new-privileges:true" | "no-new-privileges=true"
                        ))
            });
            has_enable && !has_conflict
        });
        let max_mem_u64 = expected_quotas.map(|q| q.memory_bytes);
        let max_pids_i64 = expected_quotas.map(|q| q.pids_limit);
        let hc_mem_val = hc
            .memory
            .and_then(|m| u64::try_from(m).ok())
            .filter(|&m| m > 0);
        let hc_pids_val = hc.pids_limit.filter(|&p| p > 0);
        let hc_memory_limit = match (hc_mem_val, max_mem_u64) {
            (Some(actual), Some(expected)) => actual <= expected,
            (Some(_), None) => true,
            (None, _) => false,
        };
        let hc_pids_limit = match (hc_pids_val, max_pids_i64) {
            (Some(actual), Some(expected)) => actual <= expected,
            (Some(_), None) => true,
            (None, _) => false,
        };
        let network_none = hc.network_mode.as_deref() == Some("none");

        let exec = self.wait_and_collect(id, timeout_ms, 64 * 1024)?;
        if exec.timed_out || exec.oom_killed || exec.output_truncated || exec.exit_code != Some(0) {
            return Err(SandboxError::IsolationCheckFailed(format!(
                "canary probe did not exit cleanly (exit_code={:?}, timed_out={}, oom_killed={}, output_truncated={})",
                exec.exit_code, exec.timed_out, exec.oom_killed, exec.output_truncated
            )));
        }

        let out = String::from_utf8_lossy(&exec.stdout);
        let mut uid = 0u32;
        let mut gid = 0u32;
        let mut ro_errno = None;
        let mut rootfs_ro_errno: Option<String> = None;
        let mut has_default_route = true;
        let mut egress_blocked = false;
        let mut dns_only = false;
        let mut rt_cap_eff_zero = false;
        let mut rt_no_new_privs = false;
        let mut rt_mem_val: Option<u64> = None;
        let mut rt_pids_val: Option<i64> = None;

        let mut seen_keys = std::collections::BTreeSet::new();
        let mut mark_seen = |key: &'static str| -> Result<(), SandboxError> {
            if !seen_keys.insert(key) {
                return Err(SandboxError::IsolationCheckFailed(format!(
                    "duplicate canary output key '{key}'"
                )));
            }
            Ok(())
        };
        for line in out.lines() {
            if let Some(v) = line.strip_prefix("UID=") {
                mark_seen("UID")?;
                uid = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("GID=") {
                mark_seen("GID")?;
                gid = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("RO_WRITE_ERRNO=") {
                mark_seen("RO_WRITE_ERRNO")?;
                let t = v.trim();
                if !t.is_empty() {
                    ro_errno = Some(t.to_owned());
                }
            } else if let Some(v) = line.strip_prefix("ROOTFS_RO_ERRNO=") {
                mark_seen("ROOTFS_RO_ERRNO")?;
                let t = v.trim();
                if !t.is_empty() {
                    rootfs_ro_errno = Some(t.to_owned());
                }
            } else if let Some(v) = line.strip_prefix("DEFAULT_ROUTE=") {
                mark_seen("DEFAULT_ROUTE")?;
                has_default_route = v.trim() != "none";
            } else if let Some(v) = line.strip_prefix("EGRESS_RESULT=") {
                mark_seen("EGRESS_RESULT")?;
                let t = v.trim();
                egress_blocked = t == "BLOCKED";
                dns_only = t == "DNS_ONLY";
            } else if let Some(v) = line.strip_prefix("CAP_EFF=") {
                mark_seen("CAP_EFF")?;
                rt_cap_eff_zero = u64::from_str_radix(v.trim(), 16).is_ok_and(|mask| mask == 0);
            } else if let Some(v) = line.strip_prefix("NO_NEW_PRIVS=") {
                mark_seen("NO_NEW_PRIVS")?;
                rt_no_new_privs = v.trim() == "1";
            } else if let Some(v) = line.strip_prefix("CGROUP_MEM_LIMIT=") {
                mark_seen("CGROUP_MEM_LIMIT")?;
                rt_mem_val = v.trim().parse::<u64>().ok();
            } else if let Some(v) = line.strip_prefix("CGROUP_PIDS_LIMIT=") {
                mark_seen("CGROUP_PIDS_LIMIT")?;
                rt_pids_val = v.trim().parse::<i64>().ok();
            }
        }

        if !network_none {
            has_default_route = true;
            egress_blocked = false;
        }
        let rt_rootfs_ro = matches!(rootfs_ro_errno.as_deref(), Some("EROFS" | "EACCES"));
        let pids_cap = max_pids_i64.or(hc_pids_val);
        let rt_mem_limited = match (rt_mem_val, max_mem_u64, hc_mem_val) {
            (Some(n), Some(expected), Some(hc_mem)) => {
                let expected_cap = expected.saturating_add(4096);
                let hc_cap = hc_mem.saturating_add(4096);
                n > 0 && n <= expected_cap && hc_mem > 0 && hc_mem <= expected_cap && n <= hc_cap
            }
            (Some(n), Some(expected), None) => n > 0 && n <= expected.saturating_add(4096),
            (Some(n), None, Some(hc_mem)) => n > 0 && n <= hc_mem.saturating_add(4096),
            (Some(n), None, None) => n > 0 && n < (1u64 << 40),
            (None, _, _) => false,
        };
        let rt_pids_limited = match (rt_pids_val, pids_cap) {
            (Some(n), Some(cap)) => n > 0 && n <= cap,
            (Some(n), None) => n > 0,
            (None, _) => false,
        };

        Ok(CanaryProbeReport {
            effective_uid: uid,
            effective_gid: gid,
            repo_ro_write_errno: ro_errno,
            has_default_route,
            egress_blocked,
            dns_failure_only: dns_only,
            readonly_rootfs_enforced: hc_readonly_rootfs && rt_rootfs_ro,
            cap_drop_all_enforced: hc_cap_drop_all && rt_cap_eff_zero,
            no_new_privs_enforced: hc_no_new_privs && rt_no_new_privs,
            memory_limit_enforced: hc_memory_limit && rt_mem_limited,
            pids_limit_enforced: hc_pids_limit && rt_pids_limited,
        })
    }
}

impl ContainerEngine for BollardContainerEngine {
    fn daemon_id(&self) -> Result<String, SandboxError> {
        let docker = &self.docker;
        self.runtime.block_on(async {
            let info = docker
                .info()
                .await
                .map_err(|e| SandboxError::DaemonError(format!("docker info failed: {e}")))?;
            Ok(info.id.unwrap_or_else(|| "unknown-daemon".to_owned()))
        })
    }

    fn verify_image_available(&self, image_digest_ref: &str) -> Result<(), SandboxError> {
        validate_pinned_image_ref(image_digest_ref)?;
        let Some((expected_repo, expected_hex)) = image_digest_ref.split_once("@sha256:") else {
            return Err(SandboxError::InvalidContainerSpec(
                "image must be pinned by @sha256:<64-hex-digest>".into(),
            ));
        };
        let expected_id = format!("sha256:{expected_hex}");
        let official_alias = if !expected_repo.contains('/') {
            Some((
                format!("docker.io/library/{expected_repo}@{expected_id}"),
                format!("library/{expected_repo}@{expected_id}"),
            ))
        } else {
            None
        };
        let docker = &self.docker;
        self.runtime.block_on(async {
            let info = docker
                .inspect_image(
                    image_digest_ref,
                    None::<bollard::query_parameters::InspectImageOptions>,
                )
                .await
                .map_err(|e| {
                SandboxError::DaemonError(format!(
                    "pinned local image '{image_digest_ref}' unavailable (refusing silent pull): {e}"
                ))
            })?;
            let id_matches = info.id.as_deref() == Some(expected_id.as_str());
            let repo_digests = info.repo_digests.as_deref().unwrap_or(&[]);
            let digest_matches = repo_digests.iter().any(|d| {
                d == image_digest_ref
                    || official_alias
                        .as_ref()
                        .is_some_and(|(full, short)| d == full || d == short)
            });
            let accepted = if !repo_digests.is_empty() {
                digest_matches
            } else {
                id_matches
            };
            if !accepted {
                return Err(SandboxError::DaemonError(format!(
                    "local image '{image_digest_ref}' digest does not match expected pin"
                )));
            }
            Ok(())
        })
    }

    fn create_container(
        &self,
        name: &str,
        spec: &HardenedContainerSpec,
    ) -> Result<String, SandboxError> {
        let body = Self::build_create_body(spec)?;
        let opts = CreateContainerOptionsBuilder::default().name(name).build();
        let docker = &self.docker;
        self.runtime.block_on(async {
            let resp = docker
                .create_container(Some(opts), body)
                .await
                .map_err(|e| SandboxError::DaemonError(format!("create_container failed: {e}")))?;
            Ok(resp.id)
        })
    }

    fn start_container(&self, id: &str) -> Result<(), SandboxError> {
        let docker = &self.docker;
        self.runtime.block_on(async {
            docker
                .start_container(id, None)
                .await
                .map_err(|e| SandboxError::DaemonError(format!("start_container failed: {e}")))?;
            Ok(())
        })
    }

    fn wait_and_collect(
        &self,
        id: &str,
        timeout_ms: u64,
        max_output_bytes: usize,
    ) -> Result<RawContainerExecution, SandboxError> {
        let docker = &self.docker;
        self.runtime.block_on(async {
            let wait_opts = WaitContainerOptionsBuilder::default()
                .condition("not-running")
                .build();
            let mut wait_stream = docker.wait_container(id, Some(wait_opts));
            let wait_res =
                tokio::time::timeout(Duration::from_millis(timeout_ms), wait_stream.next()).await;

            let (exit_code, timed_out) = match wait_res {
                Ok(Some(Ok(resp))) => (Some(resp.status_code), false),
                Ok(Some(Err(bollard::errors::Error::DockerContainerWaitError { error, code })))
                    if error.is_empty() =>
                {
                    (Some(code), false)
                }
                Ok(Some(Err(e))) => {
                    return Err(SandboxError::DaemonError(format!(
                        "wait_container failed: {e}"
                    )));
                }
                Ok(None) => (None, false),
                Err(_) => {
                    let _ = docker
                        .kill_container(
                            id,
                            Some(
                                KillContainerOptionsBuilder::default()
                                    .signal("SIGKILL")
                                    .build(),
                            ),
                        )
                        .await;
                    (None, true)
                }
            };

            let log_opts = LogsOptionsBuilder::default()
                .stdout(true)
                .stderr(true)
                .build();
            let mut log_stream = docker.logs(id, Some(log_opts));
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut stdout_full = false;
            let mut stderr_full = false;
            let mut output_truncated = false;
            let mut total_drained_bytes = 0usize;
            let hard_drain_cap = max_output_bytes.saturating_mul(4).max(65_536);
            let log_read = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
                while let Some(chunk) = log_stream.next().await {
                    match chunk {
                        Ok(bollard::container::LogOutput::StdOut { message }) => {
                            total_drained_bytes = total_drained_bytes.saturating_add(message.len());
                            append_bounded(
                                &mut stdout,
                                &message,
                                max_output_bytes,
                                &mut output_truncated,
                            );
                            if stdout.len() >= max_output_bytes {
                                stdout_full = true;
                            }
                        }
                        Ok(bollard::container::LogOutput::StdErr { message }) => {
                            total_drained_bytes = total_drained_bytes.saturating_add(message.len());
                            append_bounded(
                                &mut stderr,
                                &message,
                                max_output_bytes,
                                &mut output_truncated,
                            );
                            if stderr.len() >= max_output_bytes {
                                stderr_full = true;
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            return Err(SandboxError::DaemonError(format!(
                                "read logs failed: {e}"
                            )));
                        }
                    }
                    if (stdout_full && stderr_full)
                        || (total_drained_bytes >= hard_drain_cap && (stdout_full || stderr_full))
                    {
                        output_truncated = true;
                        break;
                    }
                }
                Ok(())
            })
            .await;
            match log_read {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    return Err(SandboxError::Timeout(
                        "container log stream exceeded timeout_ms".into(),
                    ));
                }
            }

            let oom_killed = docker
                .inspect_container(id, None)
                .await
                .ok()
                .and_then(|c| c.state)
                .and_then(|s| s.oom_killed)
                .unwrap_or(false);

            Ok(RawContainerExecution {
                exit_code,
                stdout,
                stderr,
                output_truncated,
                timed_out,
                oom_killed,
            })
        })
    }

    fn execute_canary_probe(
        &self,
        id: &str,
        timeout_ms: u64,
    ) -> Result<CanaryProbeReport, SandboxError> {
        self.execute_canary_probe_inner(id, timeout_ms, None)
    }

    fn execute_canary_probe_with_quotas(
        &self,
        id: &str,
        quotas: &ResourceQuotas,
    ) -> Result<CanaryProbeReport, SandboxError> {
        self.execute_canary_probe_inner(id, quotas.timeout_ms, Some(quotas))
    }

    fn kill_container(&self, id: &str) -> Result<(), SandboxError> {
        let docker = &self.docker;
        self.runtime.block_on(async {
            match docker
                .kill_container(
                    id,
                    Some(
                        KillContainerOptionsBuilder::default()
                            .signal("SIGKILL")
                            .build(),
                    ),
                )
                .await
            {
                Ok(()) => Ok(()),
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404 | 409,
                    ..
                }) => Ok(()),
                Err(e) => Err(SandboxError::DaemonError(format!(
                    "kill_container failed: {e}"
                ))),
            }
        })
    }

    fn remove_container(&self, id: &str) -> Result<(), SandboxError> {
        let docker = &self.docker;
        self.runtime.block_on(async {
            let opts = RemoveContainerOptionsBuilder::default()
                .force(true)
                .v(true)
                .build();
            match docker.remove_container(id, Some(opts)).await {
                Ok(()) => Ok(()),
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                }) => Ok(()),
                Err(e) => Err(SandboxError::DaemonError(format!(
                    "remove_container failed: {e}"
                ))),
            }
        })
    }

    fn list_managed_containers(&self) -> Result<Vec<ContainerInfo>, SandboxError> {
        let docker = &self.docker;
        self.runtime.block_on(async {
            let mut filters = HashMap::new();
            filters.insert("label".to_owned(), vec![format!("{LABEL_MANAGED}=true")]);
            let opts = ListContainersOptionsBuilder::default()
                .all(true)
                .filters(&filters)
                .build();
            let items = docker
                .list_containers(Some(opts))
                .await
                .map_err(|e| SandboxError::DaemonError(format!("list_containers failed: {e}")))?;
            Ok(items
                .into_iter()
                .map(|c| ContainerInfo {
                    id: c.id.unwrap_or_default(),
                    name: c.names.and_then(|mut n| {
                        if n.is_empty() {
                            None
                        } else {
                            Some(n.remove(0))
                        }
                    }),
                    state: c
                        .state
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "unknown".to_owned()),
                    labels: c.labels.unwrap_or_default(),
                })
                .collect())
        })
    }
}

fn append_bounded(buf: &mut Vec<u8>, chunk: &[u8], limit: usize, truncated: &mut bool) {
    if buf.len() >= limit {
        *truncated = true;
        return;
    }
    let remaining = limit - buf.len();
    if chunk.len() > remaining {
        buf.extend_from_slice(&chunk[..remaining]);
        *truncated = true;
    } else {
        buf.extend_from_slice(chunk);
    }
}
