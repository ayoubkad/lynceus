//! Wave 2 audit regression suite for `crates/core-sandbox` (`docs/Architecture.md` v3.1).
//!
//! Covers: `F-07a` (diff `.git` case-insensitive), `F-11a`, `F-11b`, `F-11c`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use core_policy::{
    ArtifactId, AttemptId, ComparisonId, SecretRedactor, SessionId, VerdictSubject, sha256_digest,
};
use core_sandbox::{
    AuthorizedPatchDiff, BollardContainerEngine, CanaryProbeReport, CircuitBreaker,
    ComparisonSeries, ContainerEngine, ContainerInfo, EvaluationContext, HardenedContainerSpec,
    OracleSpec, RawContainerExecution, RepairTracker, ResourceQuotas, SandboxError, SandboxRunner,
    validate_and_apply_diff,
};

const PINNED_IMAGE: &str =
    "lynceus-runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn base_spec() -> HardenedContainerSpec {
    HardenedContainerSpec::build(
        PINNED_IMAGE,
        vec!["python3".into(), "/repo-ro/test.py".into()],
        65532,
        65532,
        Path::new("/tmp/wave2-snap"),
        ResourceQuotas::default_p0(),
        BTreeMap::new(),
        &SessionId::parse("sess-w2").unwrap(),
        &AttemptId::parse("att-w2").unwrap(),
        "reachability",
    )
    .unwrap()
}

// --- F-11a: shell wrappers, secret env vars, profile_digest, symlink/socket repo_ro ---

#[test]
fn f_11a_spec_blocks_shell_chains_secret_envs_sockets_symlinks_and_hashes_all_quotas() {
    let spec = base_spec();

    // 1. Case-insensitive shells, combined short flags, wrapper chains.
    for blocked in [
        vec!["SH", "-ec", "id"],
        vec!["BASH", "-xc", "id"],
        vec!["/usr/bin/env", "bash", "-lc", "id"],
        vec!["env", "FOO=1", "dash", "-ceu", "id"],
        vec!["busybox", "sh", "-c", "id"],
        vec!["nohup", "timeout", "5", "zsh", "-c", "id"],
        vec!["PWSH", "-Command", "whoami"],
    ] {
        let mut bad = spec.clone();
        bad.argv = blocked.into_iter().map(str::to_owned).collect();
        assert!(
            matches!(bad.validate(), Err(SandboxError::InvalidContainerSpec(_))),
            "expected shell wrapper blocked: {:?}",
            bad.argv
        );
    }

    // 2. Broad secret env variable blocking.
    for key in [
        "DATABASE_URL",
        "STRIPE_KEY",
        "SSH_AUTH_SOCK",
        "SIGNING_KEY",
        "MY_CUSTOM_KEY",
        "SVC_CREDENTIAL_DATA",
        "APP_AUTH_HEADER",
        "POSTGRES_DSN",
        "AWS_REGION",
        "GCP_PROJECT",
        "AZURE_CLIENT_ID",
    ] {
        let mut bad = spec.clone();
        bad.env.insert(key.into(), "val".into());
        assert!(
            matches!(bad.validate(), Err(SandboxError::InvalidContainerSpec(_))),
            "expected forbidden env key blocked: {key}"
        );
    }

    // 3. profile_digest includes cpu_quota_us, cpu_period_us, timeout_ms, max_output_bytes.
    let base_dig = spec.profile_digest("d1");
    let mut c1 = spec.clone();
    c1.quotas.cpu_quota_us = 50_000;
    assert_ne!(base_dig, c1.profile_digest("d1"), "cpu_quota_us missing");

    let mut c2 = spec.clone();
    c2.quotas.cpu_period_us = 200_000;
    assert_ne!(base_dig, c2.profile_digest("d1"), "cpu_period_us missing");

    let mut c3 = spec.clone();
    c3.quotas.timeout_ms = 60_000;
    assert_ne!(base_dig, c3.profile_digest("d1"), "timeout_ms missing");

    let mut c4 = spec.clone();
    c4.quotas.max_output_bytes = 512 * 1024;
    assert_ne!(
        base_dig,
        c4.profile_digest("d1"),
        "max_output_bytes missing"
    );

    // 4. Container sockets and symlinks rejected.
    for sock in [
        "/run/containerd/containerd.sock",
        "/run/podman/podman.sock",
        "/var/run/crio/crio.sock",
    ] {
        let mut bad = spec.clone();
        bad.repo_ro_host_path = sock.into();
        assert!(
            matches!(bad.validate(), Err(SandboxError::InvalidContainerSpec(_))),
            "expected socket rejected: {sock}"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("lynceus-f11a-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("real")).unwrap();
        let link = dir.join("sym");
        symlink(dir.join("real"), &link).unwrap();
        let mut bad = spec.clone();
        bad.repo_ro_host_path = link.to_string_lossy().into_owned();
        assert!(
            matches!(bad.validate(), Err(SandboxError::InvalidContainerSpec(_))),
            "expected symlink repo_ro_host_path rejected"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

// --- F-11b: HostConfig hardening (:ro,rprivate, ulimits, oom_kill_disable=false) ---

#[test]
fn f_11b_host_config_enforces_rprivate_ulimits_and_oom_kill_disable_false() {
    let spec = base_spec();
    let body = BollardContainerEngine::build_create_body(&spec).unwrap();
    let hc = body.host_config.unwrap();
    assert_eq!(hc.oom_kill_disable, Some(false));
    assert_eq!(
        hc.binds.unwrap()[0],
        format!("{}:/repo-ro:ro,rprivate", spec.repo_ro_host_path)
    );
    let ulimits = hc.ulimits.expect("expected ulimits configured");
    assert!(
        ulimits.iter().any(|u| u.name.as_deref() == Some("nofile")),
        "missing nofile ulimit: {ulimits:?}"
    );
    assert!(
        ulimits.iter().any(|u| u.name.as_deref() == Some("fsize")),
        "missing fsize ulimit: {ulimits:?}"
    );
}

// --- F-11c & F-07a: historical comparison_ids, CleanupUnconfirmed on exec Err, SQL --- hunk, no-op, .GIT ---

#[derive(Default)]
struct FailingExecAndRemoveEngine {
    state: Arc<Mutex<BTreeMap<String, ContainerInfo>>>,
}

impl ContainerEngine for FailingExecAndRemoveEngine {
    fn daemon_id(&self) -> Result<String, SandboxError> {
        Ok("d-fail".into())
    }
    fn create_container(
        &self,
        name: &str,
        spec: &HardenedContainerSpec,
    ) -> Result<String, SandboxError> {
        let id = if name.contains("canary") {
            "cid-canary".to_owned()
        } else {
            "cid-run".to_owned()
        };
        let labels: HashMap<String, String> = spec
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        self.state.lock().unwrap().insert(
            id.clone(),
            ContainerInfo {
                id: id.clone(),
                name: Some(name.to_owned()),
                state: "created".into(),
                labels,
            },
        );
        Ok(id)
    }
    fn start_container(&self, id: &str) -> Result<(), SandboxError> {
        if id == "cid-run" {
            Err(SandboxError::DaemonError("exec start failed".into()))
        } else {
            Ok(())
        }
    }
    fn wait_and_collect(
        &self,
        _id: &str,
        _timeout_ms: u64,
        _max_output_bytes: usize,
    ) -> Result<RawContainerExecution, SandboxError> {
        Ok(RawContainerExecution {
            exit_code: Some(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
            output_truncated: false,
            timed_out: false,
            oom_killed: false,
        })
    }
    fn execute_canary_probe(
        &self,
        _id: &str,
        _timeout_ms: u64,
    ) -> Result<CanaryProbeReport, SandboxError> {
        Ok(CanaryProbeReport {
            effective_uid: 65532,
            effective_gid: 65532,
            repo_ro_write_errno: Some("EROFS".into()),
            has_default_route: false,
            egress_blocked: true,
            dns_failure_only: false,
            readonly_rootfs_enforced: true,
            cap_drop_all_enforced: true,
            no_new_privs_enforced: true,
            memory_limit_enforced: true,
            pids_limit_enforced: true,
        })
    }
    fn kill_container(&self, _id: &str) -> Result<(), SandboxError> {
        Ok(())
    }
    fn remove_container(&self, id: &str) -> Result<(), SandboxError> {
        if id == "cid-run" {
            Err(SandboxError::DaemonError("rm refused".into()))
        } else {
            self.state.lock().unwrap().remove(id);
            Ok(())
        }
    }
    fn list_managed_containers(&self) -> Result<Vec<ContainerInfo>, SandboxError> {
        Ok(self.state.lock().unwrap().values().cloned().collect())
    }
}

#[test]
fn f_11c_and_f_07a_repair_id_reuse_cleanup_unconfirmed_sql_diff_noop_and_dotgit() {
    // 1. RepairTracker forbids reusing archived comparison_id (cmp-1 -> cmp-2 -> cmp-1).
    let d1 = sha256_digest(b"1");
    let d2 = sha256_digest(b"2");
    let d3 = sha256_digest(b"3");
    let d4 = sha256_digest(b"4");
    let series = ComparisonSeries::new(
        ComparisonId::parse("cmp-1").unwrap(),
        d1.clone(),
        d2.clone(),
        d3.clone(),
        d1.clone(),
        d2.clone(),
        d3.clone(),
        d4.clone(),
        2,
        None,
    )
    .unwrap();
    let mut tracker = RepairTracker::new(series);
    let t_new_1 = sha256_digest(b"t-new-1");
    let t_new_2 = sha256_digest(b"t-new-2");
    assert!(
        tracker
            .apply_repair(
                ComparisonId::parse("cmp-2").unwrap(),
                t_new_1,
                d2.clone(),
                d3.clone(),
                d4.clone(),
                2,
            )
            .unwrap()
    );
    assert!(
        matches!(
            tracker.apply_repair(
                ComparisonId::parse("cmp-1").unwrap(),
                t_new_2,
                d2,
                d3,
                d4,
                2,
            ),
            Err(SandboxError::RepairRejected(_))
        ),
        "expected reused archived comparison_id 'cmp-1' rejected"
    );

    // 2. CleanupUnconfirmed surfaces even when execution returns Err.
    let engine = FailingExecAndRemoveEngine::default();
    let breaker = CircuitBreaker::new(3, 5_000).unwrap();
    let mut runner = SandboxRunner::new(engine, breaker);
    let spec = base_spec();
    let att = AttemptId::parse("att-w2").unwrap();
    runner
        .verify_session_isolation(&att, &spec, "canary-w2")
        .unwrap();
    let tree = sha256_digest(b"tree");
    let td = sha256_digest(b"td");
    let env_d = sha256_digest(b"env");
    let oracle = OracleSpec {
        oracle_id: "o1".into(),
        property_name: "prop".into(),
        stimulus_digest: sha256_digest(b"stim"),
        expected_pass_signal_digest: sha256_digest(b"pass"),
        expected_fail_signal_digest: sha256_digest(b"fail"),
        require_liveness: true,
        expected_ref: ArtifactId::parse("exp-1").unwrap(),
    };
    let ctx = EvaluationContext {
        run_id: "r1",
        comparison_id: None,
        subject: VerdictSubject::Base,
        tree_digest: &tree,
        patch_digest: None,
        test_digest: &td,
        environment_digest: &env_d,
        reproducible: true,
    };
    let err = runner
        .execute_verified_run(100, &att, "run-w2", &spec, &ctx, &oracle, None)
        .unwrap_err();
    assert!(
        matches!(err, SandboxError::CleanupUnconfirmed { .. }),
        "expected CleanupUnconfirmed surfaced over exec error, got {err:?}"
    );

    // 3. Unified diff deleting a SQL `-- ` comment line (`--- comment`) applies cleanly.
    let redactor = SecretRedactor::default();
    let base_sql = BTreeMap::from([(
        "query.sql".to_owned(),
        b"-- old comment\nSELECT 1;\n".to_vec(),
    )]);
    let sql_diff = AuthorizedPatchDiff {
        unified_diff: b"--- a/query.sql\n+++ b/query.sql\n@@ -1,2 +1,2 @@\n--- old comment\n+-- new comment\n SELECT 1;\n".to_vec(),
        allowed_paths: BTreeSet::from(["query.sql".to_owned()]),
    };
    let applied = validate_and_apply_diff(&base_sql, &sql_diff, &redactor).unwrap();
    assert_eq!(
        applied.patched_files["query.sql"],
        b"-- new comment\nSELECT 1;\n"
    );

    // 4. No-op diff rejected.
    let noop_diff = AuthorizedPatchDiff {
        unified_diff:
            b"--- a/query.sql\n+++ b/query.sql\n@@ -1,2 +1,2 @@\n -- old comment\n SELECT 1;\n"
                .to_vec(),
        allowed_paths: BTreeSet::from(["query.sql".to_owned()]),
    };
    assert!(
        matches!(
            validate_and_apply_diff(&base_sql, &noop_diff, &redactor),
            Err(SandboxError::PatchRejected(_))
        ),
        "expected no-op diff rejected"
    );

    // 5. Case-insensitive `.GIT` path rejected in patch diff (F-07a).
    let base_git = BTreeMap::from([(".GIT/config".to_owned(), b"a\n".to_vec())]);
    let git_diff = AuthorizedPatchDiff {
        unified_diff: b"--- a/.GIT/config\n+++ b/.GIT/config\n@@ -1,1 +1,1 @@\n-a\n+b\n".to_vec(),
        allowed_paths: BTreeSet::from([".GIT/config".to_owned()]),
    };
    assert!(
        matches!(
            validate_and_apply_diff(&base_git, &git_diff, &redactor),
            Err(SandboxError::PatchRejected(_))
        ),
        "expected .GIT/config patch rejected"
    );
}

#[test]
fn connect_local_rejects_non_unix_docker_host_urls() {
    use core_sandbox::parse_local_docker_host;

    for bad in [
        "tcp://127.0.0.1:2375",
        "tcp://docker.remote.example:2376",
        "http://127.0.0.1:2375",
        "https://daemon.example:2376",
        "ssh://user@remote",
        "unix://relative/docker.sock",
        "unix://",
    ] {
        let err = parse_local_docker_host(Some(bad)).unwrap_err();
        assert!(
            matches!(err, SandboxError::DaemonError(_)),
            "expected DaemonError for DOCKER_HOST='{bad}', got {err:?}"
        );
    }

    assert_eq!(
        parse_local_docker_host(None).unwrap(),
        "/var/run/docker.sock"
    );
    assert_eq!(
        parse_local_docker_host(Some("")).unwrap(),
        "/var/run/docker.sock"
    );
    assert_eq!(
        parse_local_docker_host(Some("unix:///var/run/docker.sock")).unwrap(),
        "/var/run/docker.sock"
    );

    #[cfg(unix)]
    {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args(["--ignored", "--exact", "connect_local_non_unix_env_child"])
            .env("DOCKER_HOST", "tcp://127.0.0.1:2375")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "child test failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[cfg(unix)]
#[test]
#[ignore = "invoked via subprocess with DOCKER_HOST set"]
fn connect_local_non_unix_env_child() {
    let res = BollardContainerEngine::connect_local();
    match res {
        Err(SandboxError::DaemonError(msg)) => {
            assert!(
                msg.contains("only unix:// local socket allowed"),
                "unexpected error message: {msg}"
            );
        }
        Err(other) => panic!("expected DaemonError, got {other:?}"),
        Ok(_) => panic!("connect_local unexpectedly accepted tcp:// DOCKER_HOST"),
    }
}

#[test]
fn durable_persisted_container_ids_reconciled_across_restart() {
    use core_sandbox::ResourceRegistry;

    let engine = FailingExecAndRemoveEngine::default();
    let att = AttemptId::parse("att-restart-1").unwrap();
    // Simulate a restart: empty in-memory registry, persisted orphan ID exists in DB.
    let mut restarted_registry = ResourceRegistry::new();
    let err = restarted_registry
        .reconcile_abandoned_with_persisted(&engine, &[(att.clone(), "cid-run".to_owned())])
        .unwrap_err();
    match err {
        SandboxError::CleanupUnconfirmed { container_ids, .. } => {
            assert_eq!(container_ids, vec!["cid-run".to_owned()]);
        }
        other => panic!("expected CleanupUnconfirmed, got {other:?}"),
    }

    // Now test a removable persisted container ID across restart.
    let mut clean_registry = ResourceRegistry::new();
    let report = clean_registry
        .reconcile_abandoned_with_persisted(&engine, &[(att, "cid-removable".to_owned())])
        .unwrap();
    assert_eq!(report.discovered_orphans, vec!["cid-removable".to_owned()]);
    assert_eq!(report.removed_containers, vec!["cid-removable".to_owned()]);
    assert!(report.failed_removals.is_empty());
}

// --- Wave 3A / A-07 & A-21e ---

#[test]
fn a_07_spec_rejects_root_system_dotdirs_and_symlinked_parents() {
    let spec = base_spec();
    for bad_path in [
        "/",
        "/tmp",
        "/var",
        "/etc",
        "/etc/ssl",
        "/private/etc/ssh",
        "/usr/local",
        "/Users/example/.ssh",
        "/tmp/repo/.git",
        "/tmp/snap/../etc",
        "relative/snap",
    ] {
        let mut bad = spec.clone();
        bad.repo_ro_host_path = bad_path.into();
        assert!(
            matches!(bad.validate(), Err(SandboxError::InvalidContainerSpec(_))),
            "expected repo_ro_host_path rejected: {bad_path}"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let base = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("lynceus-a07-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("real/child")).unwrap();
        let sym_parent = base.join("sym_parent");
        symlink(base.join("real"), &sym_parent).unwrap();
        let mut bad = spec;
        bad.repo_ro_host_path = sym_parent.join("child").to_string_lossy().into_owned();
        assert!(
            matches!(bad.validate(), Err(SandboxError::InvalidContainerSpec(_))),
            "expected symlinked parent rejected: {}",
            bad.repo_ro_host_path
        );
        let _ = fs::remove_dir_all(&base);
    }
}

#[test]
fn a_07_spec_blocks_env_split_string_and_flag_args_before_shell() {
    let spec = base_spec();
    for blocked in [
        vec!["env", "-S", "sh -c id"],
        vec!["/usr/bin/env", "--split-string=bash -c id"],
        vec!["env", "--split-string", "sh -c id"],
        vec!["env", "-iS", "sh -c id"],
        vec!["env", "-iSsh -c id"],
        vec!["env", "-iu", "FOO", "sh", "-c", "id"],
        vec!["env", "-iC", "/work", "bash", "-c", "id"],
        vec!["env", "-ia", "fake", "sh", "-c", "id"],
        vec!["env", "--unset", "FOO", "bash", "-c", "id"],
        vec!["env", "--chdir", "/work", "sh", "-c", "id"],
        vec!["env", "-a", "fake", "sh", "-c", "id"],
        vec!["timeout", "5", "sh", "-c", "id"],
        vec!["timeout", "--signal", "KILL", "5", "sh", "-c", "id"],
        vec!["timeout", "-vs", "KILL", "5", "sh", "-c", "id"],
        vec!["nice", "--adjustment", "5", "bash", "-c", "id"],
        vec!["stdbuf", "--output", "0", "dash", "-c", "id"],
        vec!["stdbuf", "-i0", "-o", "0", "dash", "-c", "id"],
        vec!["timeout", "-vk", "5", "10", "sh", "-c", "id"],
    ] {
        let mut bad = spec.clone();
        bad.argv = blocked.into_iter().map(str::to_owned).collect();
        assert!(
            matches!(bad.validate(), Err(SandboxError::InvalidContainerSpec(_))),
            "expected shell wrapper bypass blocked: {:?}",
            bad.argv
        );
    }

    // Legitimate non-shell invocations through env remain allowed (including -uSECRET).
    let mut ok = spec.clone();
    ok.argv = vec![
        "env".into(),
        "FOO=1".into(),
        "python3".into(),
        "/repo-ro/test.py".into(),
    ];
    assert_eq!(ok.validate(), Ok(()));
    let mut ok_unset = spec;
    ok_unset.argv = vec![
        "env".into(),
        "-uSECRET".into(),
        "python3".into(),
        "/repo-ro/test.py".into(),
    ];
    assert_eq!(ok_unset.validate(), Ok(()));
}

#[test]
fn a_21e_parse_local_docker_host_rejects_query_fragment_ctl_nul_and_parent_dir() {
    use core_sandbox::parse_local_docker_host;

    for bad in [
        "unix:///var/run/docker.sock?foo=bar",
        "unix:///var/run/docker.sock#frag",
        "unix:///var/run/../tmp/docker.sock",
        "unix:///var/run/docker.sock\n",
        "unix:///var/run/docker.sock\r",
        "unix:///var/run/docker.sock\t",
        "unix:///var/run/docker.sock\0ignored",
        "unix:///var/run/dock\x07er.sock",
        "unix:///var/run/docker.sock\x7f",
        "   \n",
    ] {
        let err = parse_local_docker_host(Some(bad)).unwrap_err();
        assert!(
            matches!(err, SandboxError::DaemonError(_)),
            "expected DaemonError for DOCKER_HOST='{bad:?}', got {err:?}"
        );
    }

    assert_eq!(
        parse_local_docker_host(Some("unix:///run/user/1000/docker.sock")).unwrap(),
        "/run/user/1000/docker.sock"
    );
}

// --- Wave 4A / A9 / W-F: HalfOpen probe release on non-daemon error ---

#[test]
fn a_09_circuit_breaker_half_open_releases_probe_on_non_daemon_error() {
    use core_sandbox::{BreakerState, CircuitBreaker};

    let mut breaker = CircuitBreaker::new(2, 100).unwrap();
    breaker.record_error(&SandboxError::DaemonError("d1".into()), 10);
    breaker.record_error(&SandboxError::DaemonError("d2".into()), 20);
    assert_eq!(breaker.state(), BreakerState::Open { opened_at_ms: 20 });
    assert_eq!(breaker.consecutive_failures(), 2);

    for (idx, non_daemon) in [
        SandboxError::Timeout("probe timeout".into()),
        SandboxError::CleanupUnconfirmed {
            container_ids: vec!["c-1".into()],
            detail: "stuck".into(),
        },
        SandboxError::Io("hook io".into()),
    ]
    .into_iter()
    .enumerate()
    {
        let now = 120 + (idx as u64) * 10;
        assert_eq!(breaker.before_call(now), Ok(true));
        assert_eq!(
            breaker.state(),
            BreakerState::HalfOpen {
                probe_in_flight: true
            }
        );
        // Concurrent second caller is still blocked while probe is in flight.
        assert!(matches!(
            breaker.before_call(now),
            Err(SandboxError::CircuitBreakerOpen { .. })
        ));
        breaker.record_error(&non_daemon, now);
        assert_eq!(
            breaker.state(),
            BreakerState::HalfOpen {
                probe_in_flight: false
            },
            "non-daemon error {non_daemon:?} must release probe_in_flight"
        );
        assert_eq!(breaker.consecutive_failures(), 2);
    }

    // Recovery probe succeeds and closes circuit.
    assert_eq!(breaker.before_call(200), Ok(true));
    breaker.record_success();
    assert_eq!(breaker.state(), BreakerState::Closed);
    assert_eq!(breaker.consecutive_failures(), 0);
}
