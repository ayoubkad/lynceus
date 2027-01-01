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
use crate::spec::{HardenedContainerSpec, LABEL_MANAGED};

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
                return Ok("/var/run/docker.sock".to_owned());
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

impl BollardContainerEngine {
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
    #[cfg(unix)]
    pub fn connect_unix(socket_path: &str) -> Result<Self, SandboxError> {
        validate_unix_socket_path(socket_path, socket_path)?;
        let docker = Docker::connect_with_unix(socket_path, 30, bollard::API_DEFAULT_VERSION)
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
            let mut output_truncated = false;
            let log_read = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
                while let Some(chunk) = log_stream.next().await {
                    match chunk {
                        Ok(bollard::container::LogOutput::StdOut { message }) => {
                            append_bounded(
                                &mut stdout,
                                &message,
                                max_output_bytes,
                                &mut output_truncated,
                            );
                        }
                        Ok(bollard::container::LogOutput::StdErr { message }) => {
                            append_bounded(
                                &mut stderr,
                                &message,
                                max_output_bytes,
                                &mut output_truncated,
                            );
                        }
                        Ok(_) => {}
                        Err(e) => {
                            return Err(SandboxError::DaemonError(format!(
                                "read logs failed: {e}"
                            )));
                        }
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
        let docker = &self.docker;
        let inspect = self.runtime.block_on(async {
            docker
                .inspect_container(id, None)
                .await
                .map_err(|e| SandboxError::DaemonError(format!("inspect canary failed: {e}")))
        })?;
        let hc = inspect.host_config.unwrap_or_default();
        let hc_readonly_rootfs = hc.readonly_rootfs.unwrap_or(false);
        let hc_cap_drop_all = hc
            .cap_drop
            .as_deref()
            .is_some_and(|caps| caps.iter().any(|c| c == "ALL"));
        let hc_no_new_privs = hc
            .security_opt
            .as_deref()
            .is_some_and(|opts| opts.iter().any(|o| o.contains("no-new-privileges")));
        let hc_memory_limit = hc.memory.is_some_and(|m| m > 0);
        let hc_pids_limit = hc.pids_limit.is_some_and(|p| p > 0);
        let network_none = hc.network_mode.as_deref() == Some("none");

        let exec = self.wait_and_collect(id, timeout_ms, 64 * 1024)?;
        if exec.timed_out || exec.exit_code != Some(0) {
            return Err(SandboxError::IsolationCheckFailed(format!(
                "canary probe did not exit cleanly (exit_code={:?}, timed_out={})",
                exec.exit_code, exec.timed_out
            )));
        }

        let out = String::from_utf8_lossy(&exec.stdout);
        let mut uid = 0u32;
        let mut gid = 0u32;
        let mut ro_errno = None;
        let mut has_default_route = true;
        let mut egress_blocked = false;
        let mut dns_only = false;
        let mut rt_cap_eff_zero = false;
        let mut rt_no_new_privs = false;
        let mut rt_mem_limited = false;
        let mut rt_pids_limited = false;

        for line in out.lines() {
            if let Some(v) = line.strip_prefix("UID=") {
                uid = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("GID=") {
                gid = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("RO_WRITE_ERRNO=") {
                let t = v.trim();
                if !t.is_empty() {
                    ro_errno = Some(t.to_owned());
                }
            } else if let Some(v) = line.strip_prefix("DEFAULT_ROUTE=") {
                has_default_route = v.trim() != "none";
            } else if let Some(v) = line.strip_prefix("EGRESS_RESULT=") {
                let t = v.trim();
                egress_blocked = t == "BLOCKED";
                dns_only = t == "DNS_ONLY";
            } else if let Some(v) = line.strip_prefix("CAP_EFF=") {
                rt_cap_eff_zero = u64::from_str_radix(v.trim(), 16).is_ok_and(|mask| mask == 0);
            } else if let Some(v) = line.strip_prefix("NO_NEW_PRIVS=") {
                rt_no_new_privs = v.trim() == "1";
            } else if let Some(v) = line.strip_prefix("CGROUP_MEM_LIMIT=") {
                rt_mem_limited = v.trim().parse::<u64>().is_ok_and(|n| n > 0);
            } else if let Some(v) = line.strip_prefix("CGROUP_PIDS_LIMIT=") {
                rt_pids_limited = v.trim().parse::<u64>().is_ok_and(|n| n > 0);
            }
        }

        if !network_none {
            has_default_route = true;
            egress_blocked = false;
        }

        Ok(CanaryProbeReport {
            effective_uid: uid,
            effective_gid: gid,
            repo_ro_write_errno: ro_errno,
            has_default_route,
            egress_blocked,
            dns_failure_only: dns_only,
            readonly_rootfs_enforced: hc_readonly_rootfs,
            cap_drop_all_enforced: hc_cap_drop_all && rt_cap_eff_zero,
            no_new_privs_enforced: hc_no_new_privs && rt_no_new_privs,
            memory_limit_enforced: hc_memory_limit && rt_mem_limited,
            pids_limit_enforced: hc_pids_limit && rt_pids_limited,
        })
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
