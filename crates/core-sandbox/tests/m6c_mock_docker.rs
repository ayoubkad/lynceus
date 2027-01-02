//! M6C deterministic mock Unix-socket Docker Engine tests and live Docker `#[ignore]` tests
//! (`docs/Architecture.md` v3.1 §7.1–§7.3, A5, A6, A7, A8, E-D, E-E, E-F, X-06, X-09).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(unix)]
mod unix_mock {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use core_policy::{
        ArtifactId, AttemptId, CompletionStatus, SecretRedactor, SessionId, TestStatus,
        VerdictSubject, sha256_digest,
    };
    use core_sandbox::{
        AuthorizedPatchDiff, BollardContainerEngine, CircuitBreaker, ContainerEngine,
        EvaluationContext, HardenedContainerSpec, OracleSpec, RawContainerExecution,
        ResourceQuotas, SandboxError, default_python_canary_argv, evaluate_observation,
        is_protected_patch_path, materialize_ephemeral_patched_dir, parse_local_docker_host,
        read_snapshot_files, run_isolation_canary, validate_and_apply_diff,
        validate_and_apply_diff_with_forbidden, verify_harness_dir_unchanged,
    };

    const PINNED_IMAGE: &str =
        "python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn unique_tmp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Keep path short enough for Unix domain socket sun_path limits (~104 bytes on macOS).
        let dir = PathBuf::from(format!(
            "/tmp/ly-m6c-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[derive(Default)]
    struct MockDockerState {
        created_bodies: Vec<String>,
        killed_ids: Vec<String>,
        removed_ids: Vec<String>,
        image_inspect_status: u16,
        image_inspect_body: Option<String>,
        wait_delay_ms: u64,
        wait_status_code: i64,
        stdout_payload: Vec<u8>,
        stderr_payload: Vec<u8>,
        single_stream_flood_chunks: usize,
        canary_stdout: String,
        host_config_override: Option<String>,
        fail_start_status: Option<u16>,
        next_cid: u64,
    }

    struct MockDockerServer {
        socket_path: PathBuf,
        state: Arc<Mutex<MockDockerState>>,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl MockDockerServer {
        fn start(dir: &Path, initial: MockDockerState) -> Self {
            let socket_path = dir.join("d.sock");
            let listener = UnixListener::bind(&socket_path).unwrap();
            listener.set_nonblocking(true).unwrap();
            let state = Arc::new(Mutex::new(initial));
            let stop = Arc::new(AtomicBool::new(false));
            let st_bg = Arc::clone(&state);
            let stop_bg = Arc::clone(&stop);

            let handle = thread::spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let st_conn = Arc::clone(&st_bg);
                            thread::spawn(move || handle_conn(stream, st_conn));
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                socket_path,
                state,
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for MockDockerServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            let _ = fs::remove_file(&self.socket_path);
        }
    }

    fn read_http_request(
        stream: &mut std::os::unix::net::UnixStream,
    ) -> Option<(String, String, String)> {
        let mut reader = BufReader::new(stream.try_clone().ok()?);
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).ok()? == 0 {
            return None;
        }
        let mut parts = request_line.split_whitespace();
        let method = parts.next()?.to_owned();
        let target = parts.next()?.to_owned();
        let mut content_length = 0usize;
        let mut chunked = false;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).ok()?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            let lower = line.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("content-length:") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
                chunked = true;
            }
        }
        let mut body = Vec::new();
        if chunked {
            loop {
                let mut size_line = String::new();
                if reader.read_line(&mut size_line).ok()? == 0 {
                    break;
                }
                let hex = size_line.trim().split(';').next().unwrap_or("0");
                let sz = usize::from_str_radix(hex, 16).unwrap_or(0);
                if sz == 0 {
                    let mut trail = String::new();
                    let _ = reader.read_line(&mut trail);
                    break;
                }
                let mut chunk = vec![0u8; sz];
                reader.read_exact(&mut chunk).ok()?;
                body.extend_from_slice(&chunk);
                let mut crlf = [0u8; 2];
                let _ = reader.read_exact(&mut crlf);
            }
        } else if content_length > 0 {
            body.resize(content_length, 0);
            reader.read_exact(&mut body).ok()?;
        }
        Some((method, target, String::from_utf8_lossy(&body).into_owned()))
    }

    fn write_http_response(
        stream: &mut std::os::unix::net::UnixStream,
        status: u16,
        content_type: &str,
        body: &[u8],
    ) {
        let reason = match status {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            404 => "Not Found",
            500 => "Internal Server Error",
            _ => "Status",
        };
        let header = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(header.as_bytes());
        if !body.is_empty() {
            let _ = stream.write_all(body);
        }
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
    }

    fn docker_multiplex_frame(stream_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        out.push(stream_type);
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn handle_conn(mut stream: std::os::unix::net::UnixStream, state: Arc<Mutex<MockDockerState>>) {
        let Some((method, target, body)) = read_http_request(&mut stream) else {
            return;
        };
        let path_only = target.split('?').next().unwrap_or(&target);
        // Strip optional /vX.Y prefix added by bollard.
        let normalized = if path_only.starts_with("/v") {
            match path_only[1..].find('/') {
                Some(idx) => &path_only[1 + idx..],
                None => path_only,
            }
        } else {
            path_only
        };

        if method == "GET" && normalized == "/info" {
            write_http_response(
                &mut stream,
                200,
                "application/json",
                br#"{"ID":"mock-daemon-m6c"}"#,
            );
            return;
        }
        if method == "GET" && normalized.starts_with("/images/") && normalized.ends_with("/json") {
            let status = {
                let st = state.lock().unwrap();
                if st.image_inspect_status == 0 {
                    200
                } else {
                    st.image_inspect_status
                }
            };
            if status == 200 {
                let resp = state.lock().unwrap().image_inspect_body.clone().unwrap_or_else(|| {
                    format!(
                        r#"{{"Id":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","RepoDigests":["{PINNED_IMAGE}"]}}"#
                    )
                });
                write_http_response(&mut stream, 200, "application/json", resp.as_bytes());
            } else {
                write_http_response(
                    &mut stream,
                    status,
                    "application/json",
                    br#"{"message":"No such image"}"#,
                );
            }
            return;
        }
        if method == "POST" && normalized == "/containers/create" {
            let cid = {
                let mut st = state.lock().unwrap();
                st.next_cid += 1;
                st.created_bodies.push(body);
                format!("mock-cid-{}", st.next_cid)
            };
            let resp = format!(r#"{{"Id":"{cid}","Warnings":[]}}"#);
            write_http_response(&mut stream, 201, "application/json", resp.as_bytes());
            return;
        }
        if method == "POST" && normalized.ends_with("/start") {
            let fail = state.lock().unwrap().fail_start_status;
            if let Some(code) = fail {
                write_http_response(
                    &mut stream,
                    code,
                    "application/json",
                    br#"{"message":"start failure"}"#,
                );
            } else {
                write_http_response(&mut stream, 204, "application/json", b"");
            }
            return;
        }
        if method == "GET"
            && normalized.starts_with("/containers/")
            && normalized.ends_with("/json")
        {
            let override_hc = state.lock().unwrap().host_config_override.clone();
            let hc = override_hc.unwrap_or_else(|| {
                r#"{"NetworkMode":"none","ReadonlyRootfs":true,"Privileged":false,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true"],"Memory":536870912,"MemorySwap":536870912,"PidsLimit":128}"#.to_owned()
            });
            let resp = format!(r#"{{"State":{{"OOMKilled":false}},"HostConfig":{hc}}}"#);
            write_http_response(&mut stream, 200, "application/json", resp.as_bytes());
            return;
        }
        if method == "POST" && normalized.ends_with("/wait") {
            let (delay, code) = {
                let st = state.lock().unwrap();
                (st.wait_delay_ms, st.wait_status_code)
            };
            if delay > 0 {
                thread::sleep(Duration::from_millis(delay));
            }
            let resp = format!(r#"{{"StatusCode":{code}}}"#);
            write_http_response(&mut stream, 200, "application/json", resp.as_bytes());
            return;
        }
        if method == "GET" && normalized.ends_with("/logs") {
            let (stdout, stderr, flood_chunks) = {
                let st = state.lock().unwrap();
                if st.single_stream_flood_chunks > 0 {
                    (Vec::new(), Vec::new(), st.single_stream_flood_chunks)
                } else if !st.canary_stdout.is_empty() && st.stdout_payload.is_empty() {
                    (st.canary_stdout.as_bytes().to_vec(), Vec::new(), 0)
                } else {
                    (st.stdout_payload.clone(), st.stderr_payload.clone(), 0)
                }
            };
            if flood_chunks > 0 {
                let header = "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(header.as_bytes());
                let chunk = docker_multiplex_frame(1, &vec![b'A'; 65_536]);
                for _ in 0..flood_chunks {
                    if stream.write_all(&chunk).is_err() {
                        break;
                    }
                    let _ = stream.flush();
                    thread::sleep(Duration::from_millis(40));
                }
                let _ = stream.shutdown(std::net::Shutdown::Write);
                return;
            }
            let mut framed = Vec::new();
            if !stdout.is_empty() {
                framed.extend_from_slice(&docker_multiplex_frame(1, &stdout));
            }
            if !stderr.is_empty() {
                framed.extend_from_slice(&docker_multiplex_frame(2, &stderr));
            }
            write_http_response(
                &mut stream,
                200,
                "application/vnd.docker.multiplexed-stream",
                &framed,
            );
            return;
        }
        if method == "POST" && normalized.ends_with("/kill") {
            let id = normalized
                .trim_start_matches("/containers/")
                .trim_end_matches("/kill")
                .to_owned();
            state.lock().unwrap().killed_ids.push(id);
            write_http_response(&mut stream, 204, "application/json", b"");
            return;
        }
        if method == "DELETE" && normalized.starts_with("/containers/") {
            let id = normalized.trim_start_matches("/containers/").to_owned();
            state.lock().unwrap().removed_ids.push(id);
            write_http_response(&mut stream, 204, "application/json", b"");
            return;
        }
        write_http_response(
            &mut stream,
            404,
            "application/json",
            br#"{"message":"not found"}"#,
        );
    }

    fn good_canary_stdout() -> String {
        [
            "UID=65532",
            "GID=65532",
            "RO_WRITE_ERRNO=EROFS",
            "ROOTFS_RO_ERRNO=EROFS",
            "DEFAULT_ROUTE=none",
            "EGRESS_RESULT=BLOCKED",
            "CAP_EFF=0000000000000000",
            "NO_NEW_PRIVS=1",
            "CGROUP_MEM_LIMIT=536870912",
            "CGROUP_PIDS_LIMIT=128",
            "",
        ]
        .join("\n")
    }

    fn sample_spec(snap: &Path, purpose: &str) -> HardenedContainerSpec {
        let argv = if purpose == "canary" {
            default_python_canary_argv()
        } else {
            vec!["python3".into(), "/repo-ro/test.py".into()]
        };
        HardenedContainerSpec::build(
            PINNED_IMAGE,
            argv,
            65532,
            65532,
            snap,
            ResourceQuotas {
                timeout_ms: 2_000,
                max_output_bytes: 1_024,
                ..ResourceQuotas::default_p0()
            },
            BTreeMap::new(),
            &SessionId::parse("sess-m6c").unwrap(),
            &AttemptId::parse("att-m6c").unwrap(),
            purpose,
        )
        .unwrap()
    }

    #[test]
    fn m6c_socket_validation_rejects_symlinks_regular_files_and_remote_schemes() {
        let dir = unique_tmp_dir("sock");
        let regular = dir.join("not-a-sock");
        fs::write(&regular, b"nope").unwrap();
        let real_sock = dir.join("real.sock");
        let _listener = UnixListener::bind(&real_sock).unwrap();
        let sym_sock = dir.join("sym.sock");
        std::os::unix::fs::symlink(&real_sock, &sym_sock).unwrap();

        for bad in [
            "tcp://127.0.0.1:2375",
            "http://127.0.0.1:2375",
            "unix:///var/run/docker.sock",
            "/tmp/../var/run/docker.sock",
            regular.to_str().unwrap(),
            sym_sock.to_str().unwrap(),
        ] {
            let err = BollardContainerEngine::connect_explicit_unix(bad);
            assert!(
                matches!(err, Err(SandboxError::DaemonError(_))),
                "expected DaemonError for '{bad}'"
            );
        }
        assert!(BollardContainerEngine::connect_explicit_unix(real_sock.to_str().unwrap()).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6c_mock_docker_canary_enforces_hardening_image_pin_and_cleanup() {
        let dir = unique_tmp_dir("can");
        let snap = dir.join("snap");
        fs::create_dir_all(&snap).unwrap();
        let server = MockDockerServer::start(
            &dir,
            MockDockerState {
                canary_stdout: good_canary_stdout(),
                ..Default::default()
            },
        );
        let engine =
            BollardContainerEngine::connect_explicit_unix(server.socket_path.to_str().unwrap())
                .unwrap();
        let mut reg = core_sandbox::ResourceRegistry::new();
        let mut breaker = CircuitBreaker::new(3, 5_000).unwrap();
        let spec = sample_spec(&snap, "canary");
        let aid = AttemptId::parse("att-m6c").unwrap();
        let verified =
            run_isolation_canary(&engine, &mut reg, &mut breaker, &aid, &spec, "ly-canary")
                .unwrap();
        assert_eq!(verified.report.effective_uid, 65532);
        assert!(verified.report.readonly_rootfs_enforced);
        assert!(verified.report.egress_blocked);

        let st = server.state.lock().unwrap();
        assert_eq!(st.created_bodies.len(), 1);
        let body = &st.created_bodies[0];
        assert!(body.contains(r#""NetworkMode":"none""#));
        assert!(body.contains(r#""ReadonlyRootfs":true"#));
        assert!(body.contains(r#""CapDrop":["ALL"]"#));
        assert!(body.contains("no-new-privileges:true"));
        assert!(body.contains(r#""Privileged":false"#));
        assert!(body.contains(r#""User":"65532:65532""#));
        assert!(body.contains(r#""MemorySwap":536870912"#));
        assert!(body.contains(r#""PidsLimit":128"#));
        assert!(body.contains(r#""/tmp":"#));
        assert!(body.contains(r#""/work":"#));
        assert_eq!(st.removed_ids, vec!["mock-cid-1".to_owned()]);
        drop(st);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6c_mock_docker_canary_fails_closed_when_image_missing_or_rootfs_writable() {
        let dir = unique_tmp_dir("canfail");
        let snap = dir.join("snap");
        fs::create_dir_all(&snap).unwrap();

        // Missing pinned image MUST fail closed without pulling.
        let s1 = MockDockerServer::start(
            &dir,
            MockDockerState {
                image_inspect_status: 404,
                canary_stdout: good_canary_stdout(),
                ..Default::default()
            },
        );
        let e1 = BollardContainerEngine::connect_explicit_unix(s1.socket_path.to_str().unwrap())
            .unwrap();
        let mut r1 = core_sandbox::ResourceRegistry::new();
        let mut b1 = CircuitBreaker::new(3, 5_000).unwrap();
        let aid = AttemptId::parse("att-m6c").unwrap();
        let err = run_isolation_canary(
            &e1,
            &mut r1,
            &mut b1,
            &aid,
            &sample_spec(&snap, "canary"),
            "c1",
        );
        assert!(matches!(err, Err(SandboxError::IsolationCheckFailed(_))));
        assert!(b1.is_session_disabled());
        assert!(s1.state.lock().unwrap().created_bodies.is_empty());
        drop(s1);

        // Runtime ROOTFS_RO_ERRNO != EROFS/EACCES MUST fail closed.
        let s2 = MockDockerServer::start(
            &dir,
            MockDockerState {
                canary_stdout: good_canary_stdout()
                    .replace("ROOTFS_RO_ERRNO=EROFS", "ROOTFS_RO_ERRNO=WRITABLE"),
                ..Default::default()
            },
        );
        let e2 = BollardContainerEngine::connect_explicit_unix(s2.socket_path.to_str().unwrap())
            .unwrap();
        let mut r2 = core_sandbox::ResourceRegistry::new();
        let mut b2 = CircuitBreaker::new(3, 5_000).unwrap();
        let err2 = run_isolation_canary(
            &e2,
            &mut r2,
            &mut b2,
            &aid,
            &sample_spec(&snap, "canary"),
            "c2",
        );
        assert!(matches!(err2, Err(SandboxError::IsolationCheckFailed(_))));
        assert!(b2.is_session_disabled());
        assert_eq!(
            s2.state.lock().unwrap().removed_ids,
            vec!["mock-cid-1".to_owned()]
        );
        drop(s2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6c_mock_docker_wait_timeout_kills_removes_and_bounds_log_bombs() {
        let dir = unique_tmp_dir("to");
        let snap = dir.join("snap");
        fs::create_dir_all(&snap).unwrap();

        let huge_stdout = vec![b'A'; 4096];
        let huge_stderr = vec![b'B'; 4096];
        let server = MockDockerServer::start(
            &dir,
            MockDockerState {
                wait_delay_ms: 400,
                wait_status_code: 0,
                stdout_payload: huge_stdout,
                stderr_payload: huge_stderr,
                ..Default::default()
            },
        );
        let engine =
            BollardContainerEngine::connect_explicit_unix(server.socket_path.to_str().unwrap())
                .unwrap();
        let spec = sample_spec(&snap, "fix_after");
        let cid = engine.create_container("to-test", &spec).unwrap();
        engine.start_container(&cid).unwrap();
        let exec = engine.wait_and_collect(&cid, 120, 128).unwrap();
        assert!(exec.timed_out);
        assert!(exec.output_truncated);
        assert_eq!(exec.stdout.len(), 128);
        assert_eq!(exec.stderr.len(), 128);
        engine.kill_container(&cid).unwrap();
        engine.remove_container(&cid).unwrap();
        let st = server.state.lock().unwrap();
        assert!(st.killed_ids.contains(&cid));
        assert!(st.removed_ids.contains(&cid));
        drop(st);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6c_mock_docker_wait_nonzero_exit_is_not_daemon_error() {
        let dir = unique_tmp_dir("nz");
        let snap = dir.join("snap");
        fs::create_dir_all(&snap).unwrap();
        let server = MockDockerServer::start(
            &dir,
            MockDockerState {
                wait_status_code: 1,
                stdout_payload: b"assertion reproduced".to_vec(),
                ..Default::default()
            },
        );
        let engine =
            BollardContainerEngine::connect_explicit_unix(server.socket_path.to_str().unwrap())
                .unwrap();
        let spec = sample_spec(&snap, "fix_before");
        let cid = engine.create_container("nz-test", &spec).unwrap();
        engine.start_container(&cid).unwrap();
        let exec = engine.wait_and_collect(&cid, 2_000, 1_024).unwrap();
        assert_eq!(exec.exit_code, Some(1));
        assert!(!exec.timed_out);
        assert_eq!(exec.stdout, b"assertion reproduced");
        engine.remove_container(&cid).unwrap();
        drop(server);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6c_diff_apply_rejects_symlinks_binary_renames_creates_deletes_and_oversize() {
        let mut base = BTreeMap::new();
        base.insert("app.py".to_owned(), b"x = 1\n".to_vec());
        let allowed = BTreeSet::from(["app.py".to_owned()]);
        let red = SecretRedactor::default();

        let cases = [
            "diff --git a/app.py b/app.py\nnew file mode 120000\n--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
            "diff --git a/app.py b/app.py\nold mode 100644\nnew mode 120000\n--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
            "diff --git a/app.py b/app.py\nGIT binary patch\nliteral 0\n",
            "Binary files a/app.py and b/app.py differ\n",
            "diff --git a/app.py b/other.py\nrename from app.py\nrename to other.py\n--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
            "diff --git a/app.py b/app.py\ndeleted file mode 100644\n--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
            "--- /dev/null\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
        ];
        for diff in cases {
            let err = validate_and_apply_diff(
                &base,
                &AuthorizedPatchDiff {
                    unified_diff: diff.as_bytes().to_vec(),
                    allowed_paths: allowed.clone(),
                },
                &red,
            );
            assert!(
                matches!(err, Err(SandboxError::PatchRejected(_))),
                "expected PatchRejected for diff:\n{diff}"
            );
        }

        // Oversized diff (> 256 KiB).
        let huge = format!(
            "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+{}\n",
            "a".repeat(300_000)
        );
        let err_big = validate_and_apply_diff(
            &base,
            &AuthorizedPatchDiff {
                unified_diff: huge.into_bytes(),
                allowed_paths: allowed,
            },
            &red,
        );
        assert!(matches!(err_big, Err(SandboxError::PatchRejected(_))));

        // Secret inside unified diff MUST be rejected.
        let secret_diff = "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 'ghp_1234567890abcdefghijklmnopqrstuvwx'\n";
        let err_sec = validate_and_apply_diff(
            &base,
            &AuthorizedPatchDiff {
                unified_diff: secret_diff.as_bytes().to_vec(),
                allowed_paths: BTreeSet::from(["app.py".to_owned()]),
            },
            &red,
        );
        assert!(matches!(err_sec, Err(SandboxError::PatchRejected(_))));
    }

    #[test]
    fn m6c_spec_rejects_nul_in_argv() {
        let dir = unique_tmp_dir("nul");
        let snap = dir.join("snap");
        fs::create_dir_all(&snap).unwrap();
        let mut spec = sample_spec(&snap, "fix_before");
        spec.argv = vec!["python3".into(), "bad\0arg".into()];
        assert!(matches!(
            spec.validate(),
            Err(SandboxError::InvalidContainerSpec(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6c_red_m6c05_m6c18a_docker_host_whitespace_and_symlink_rejected() {
        // Whitespace-only DOCKER_HOST must fail closed (never silently fall back to /var/run/docker.sock).
        assert!(
            matches!(
                parse_local_docker_host(Some("   ")),
                Err(SandboxError::DaemonError(_))
            ),
            "whitespace-only DOCKER_HOST must be rejected"
        );
        // connect_unix (used by connect_local via DOCKER_HOST) must reject symlinked Unix sockets.
        let dir = unique_tmp_dir("symenv");
        let real_sock = dir.join("real.sock");
        let _listener = UnixListener::bind(&real_sock).unwrap();
        let sym_sock = dir.join("sym.sock");
        std::os::unix::fs::symlink(&real_sock, &sym_sock).unwrap();
        let err = BollardContainerEngine::connect_unix(sym_sock.to_str().unwrap());
        assert!(
            matches!(err, Err(SandboxError::DaemonError(_))),
            "connect_unix must reject symlinked Unix sockets"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6c_red_m6c06_m6c13_canary_fails_closed_on_missing_rootfs_econnrefused_nnp_false_and_quota_mismatch()
     {
        let dir = unique_tmp_dir("canstrict");
        let snap = dir.join("snap");
        fs::create_dir_all(&snap).unwrap();
        let aid = AttemptId::parse("att-m6c").unwrap();

        let cases = [
            (
                "missing-rootfs-ro",
                good_canary_stdout()
                    .lines()
                    .filter(|l| !l.starts_with("ROOTFS_RO_ERRNO="))
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n",
                None,
            ),
            (
                "nnp-false-hostconfig",
                good_canary_stdout(),
                Some(
                    r#"{"NetworkMode":"none","ReadonlyRootfs":true,"Privileged":false,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:false"],"Memory":536870912,"MemorySwap":536870912,"PidsLimit":128}"#
                        .to_owned(),
                ),
            ),
            (
                "cgroup-mem-exceeds-quota",
                good_canary_stdout().replace("CGROUP_MEM_LIMIT=536870912", "CGROUP_MEM_LIMIT=1073741824"),
                None,
            ),
            (
                "cgroup-pids-exceeds-quota",
                good_canary_stdout().replace("CGROUP_PIDS_LIMIT=128", "CGROUP_PIDS_LIMIT=512"),
                None,
            ),
            (
                "truncated-canary-stdout",
                format!("{}{}\n", good_canary_stdout(), "X".repeat(70_000)),
                None,
            ),
        ];

        for (label, canary_stdout, hc_override) in cases {
            let server = MockDockerServer::start(
                &dir,
                MockDockerState {
                    canary_stdout,
                    host_config_override: hc_override,
                    ..Default::default()
                },
            );
            let engine =
                BollardContainerEngine::connect_explicit_unix(server.socket_path.to_str().unwrap())
                    .unwrap();
            let mut reg = core_sandbox::ResourceRegistry::new();
            let mut breaker = CircuitBreaker::new(3, 5_000).unwrap();
            let res = run_isolation_canary(
                &engine,
                &mut reg,
                &mut breaker,
                &aid,
                &sample_spec(&snap, "canary"),
                &format!("c-{label}"),
            );
            assert!(
                matches!(res, Err(SandboxError::IsolationCheckFailed(_))),
                "[{label}] expected IsolationCheckFailed, got {res:?}"
            );
            assert!(
                breaker.is_session_disabled(),
                "[{label}] session must disable"
            );
            drop(server);
        }

        // ECONNREFUSED must NOT be accepted as network-blocked in default_python_canary_argv.
        let canary_argv = default_python_canary_argv().join(" ");
        assert!(
            !canary_argv.contains("errno.ECONNREFUSED"),
            "canary probe must not treat ECONNREFUSED as proof of network confinement"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6c_red_m6c08_single_stream_stdout_flood_breaks_early_as_truncated() {
        let dir = unique_tmp_dir("flood");
        let snap = dir.join("snap");
        fs::create_dir_all(&snap).unwrap();
        let server = MockDockerServer::start(
            &dir,
            MockDockerState {
                single_stream_flood_chunks: 30, // ~1.2s at 40ms/chunk on stdout only, 0 stderr
                ..Default::default()
            },
        );
        let engine =
            BollardContainerEngine::connect_explicit_unix(server.socket_path.to_str().unwrap())
                .unwrap();
        let spec = sample_spec(&snap, "fix_before");
        let cid = engine.create_container("flood-test", &spec).unwrap();
        engine.start_container(&cid).unwrap();
        let started = std::time::Instant::now();
        let exec = engine.wait_and_collect(&cid, 800, 128).expect(
            "single-stream flood must break early with output_truncated=true instead of timing out",
        );
        let elapsed = started.elapsed();
        assert!(exec.output_truncated);
        assert_eq!(exec.stdout.len(), 128);
        assert!(
            elapsed < Duration::from_millis(700),
            "took too long: {elapsed:?}"
        );
        engine.remove_container(&cid).unwrap();
        drop(server);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m6c_red_m6c12_m6c17_m6c18b_image_traversal_repo_mismatch_and_hostile_diffs() {
        let dir = unique_tmp_dir("hostile");
        let snap = dir.join("snap");
        fs::create_dir_all(&snap).unwrap();
        fs::write(snap.join("app.py"), b"x = 1\n").unwrap();
        let target_outside = dir.join("outside.py");
        fs::write(&target_outside, b"x = 1\n").unwrap();
        std::os::unix::fs::symlink(&target_outside, snap.join("link.py")).unwrap();

        // 1. Image traversal refs rejected by spec validation.
        for bad_img in [
            "../evil@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "foo/../evil@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "foo//bar@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "/leading@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "trailing/@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            let err = core_sandbox::validate_pinned_image_ref(bad_img);
            assert!(
                matches!(err, Err(SandboxError::InvalidContainerSpec(_))),
                "expected InvalidContainerSpec for '{bad_img}', got {err:?}"
            );
        }

        // 2. verify_image_available rejects repo mismatch even when digest suffix matches.
        let s_mismatch = MockDockerServer::start(
            &dir,
            MockDockerState {
                image_inspect_body: Some(
                    r#"{"Id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","RepoDigests":["evil.example/other@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]}"#
                        .to_owned(),
                ),
                ..Default::default()
            },
        );
        let e_mismatch =
            BollardContainerEngine::connect_explicit_unix(s_mismatch.socket_path.to_str().unwrap())
                .unwrap();
        assert!(
            matches!(
                e_mismatch.verify_image_available(PINNED_IMAGE),
                Err(SandboxError::DaemonError(_))
            ),
            "verify_image_available must reject unrelated repo digest match"
        );
        drop(s_mismatch);

        // 3. Pre-existing symlink target, mode change, duplicate file block, .gitmodules/.gitattributes, escaped secret.
        let (snap_files, _) = read_snapshot_files(&snap, None).unwrap();
        let red = SecretRedactor::default();
        let symlink_diff = "--- a/link.py\n+++ b/link.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n";
        assert!(matches!(
            validate_and_apply_diff(
                &snap_files,
                &AuthorizedPatchDiff {
                    unified_diff: symlink_diff.as_bytes().to_vec(),
                    allowed_paths: BTreeSet::from(["link.py".to_owned()]),
                },
                &red,
            ),
            Err(SandboxError::PatchRejected(_))
        ));

        let mut base = BTreeMap::new();
        base.insert("app.py".to_owned(), b"x = 1\n".to_vec());
        base.insert(".gitmodules".to_owned(), b"[submodule \"a\"]\n".to_vec());
        base.insert(".gitattributes".to_owned(), b"* text=auto\n".to_vec());

        let hostile_diffs = [
            (
                "setuid-mode",
                "diff --git a/app.py b/app.py\nold mode 100644\nnew mode 104755\n--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
                "app.py",
            ),
            (
                "duplicate-file-block",
                "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 2\n+x = 3\n",
                "app.py",
            ),
            (
                "gitmodules",
                "--- a/.gitmodules\n+++ b/.gitmodules\n@@ -1,1 +1,1 @@\n-[submodule \"a\"]\n+[submodule \"b\"]\n",
                ".gitmodules",
            ),
            (
                "gitattributes",
                "--- a/.gitattributes\n+++ b/.gitattributes\n@@ -1,1 +1,1 @@\n-* text=auto\n+* -text\n",
                ".gitattributes",
            ),
            (
                "escaped-secret",
                "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = \"ghp_\\u0041BCDEFGHIJKLMNOPQRSTUVWXYZ1234567890\"\n",
                "app.py",
            ),
        ];
        for (label, diff, target) in hostile_diffs {
            let err = validate_and_apply_diff(
                &base,
                &AuthorizedPatchDiff {
                    unified_diff: diff.as_bytes().to_vec(),
                    allowed_paths: BTreeSet::from([target.to_owned()]),
                },
                &red,
            );
            assert!(
                matches!(err, Err(SandboxError::PatchRejected(_))),
                "[{label}] expected PatchRejected, got {err:?}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pass2a_p1_1_canary_duplicate_keys_and_contradictory_security_opt_fail_closed() {
        let dir = unique_tmp_dir("pass2a-p1-1");
        let snap = dir.join("snap");
        fs::create_dir_all(&snap).unwrap();
        let aid = AttemptId::parse("att-p1-1").unwrap();

        let cases = [
            (
                "dup-rootfs-ro",
                format!(
                    "ROOTFS_RO_ERRNO=EPERM\n{}",
                    good_canary_stdout()
                ),
                None,
            ),
            (
                "dup-uid",
                format!("UID=0\n{}", good_canary_stdout()),
                None,
            ),
            (
                "dup-egress-result",
                format!("EGRESS_RESULT=OPEN\n{}", good_canary_stdout()),
                None,
            ),
            (
                "dup-cgroup-mem-limit",
                format!("CGROUP_MEM_LIMIT=999999999999\n{}", good_canary_stdout()),
                None,
            ),
            (
                "contradictory-security-opt-nnp",
                good_canary_stdout(),
                Some(
                    r#"{"NetworkMode":"none","ReadonlyRootfs":true,"Privileged":false,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true","no-new-privileges:false"],"Memory":536870912,"MemorySwap":536870912,"PidsLimit":128}"#
                        .to_owned(),
                ),
            ),
            (
                "contradictory-security-opt-nnp-eq-false",
                good_canary_stdout(),
                Some(
                    r#"{"NetworkMode":"none","ReadonlyRootfs":true,"Privileged":false,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true","no-new-privileges=false"],"Memory":536870912,"MemorySwap":536870912,"PidsLimit":128}"#
                        .to_owned(),
                ),
            ),
            (
                "contradictory-security-opt-unconfined",
                good_canary_stdout(),
                Some(
                    r#"{"NetworkMode":"none","ReadonlyRootfs":true,"Privileged":false,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true","seccomp=unconfined"],"Memory":536870912,"MemorySwap":536870912,"PidsLimit":128}"#
                        .to_owned(),
                ),
            ),
        ];

        for (label, canary_stdout, hc_override) in cases {
            let server = MockDockerServer::start(
                &dir,
                MockDockerState {
                    canary_stdout,
                    host_config_override: hc_override,
                    ..Default::default()
                },
            );
            let engine =
                BollardContainerEngine::connect_explicit_unix(server.socket_path.to_str().unwrap())
                    .unwrap();
            let mut reg = core_sandbox::ResourceRegistry::new();
            let mut breaker = CircuitBreaker::new(3, 5_000).unwrap();
            let res = run_isolation_canary(
                &engine,
                &mut reg,
                &mut breaker,
                &aid,
                &sample_spec(&snap, "canary"),
                &format!("c-{label}"),
            );
            assert!(
                matches!(res, Err(SandboxError::IsolationCheckFailed(ref m)) if m.contains("duplicate") || m.contains("no_new_privs") || m.contains("no-new-privileges") || m.contains("security_opt") || m.contains("SecurityOpt")),
                "[{label}] expected duplicate/security_opt IsolationCheckFailed, got {res:?}"
            );
            assert!(
                breaker.is_session_disabled(),
                "[{label}] breaker must disable session on canary failure"
            );
            drop(server);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pass2a_p1_2_verify_image_rejects_cross_repo_digest_even_when_id_matches() {
        let dir = unique_tmp_dir("pass2a-p1-2");
        let server = MockDockerServer::start(
            &dir,
            MockDockerState {
                image_inspect_body: Some(
                    r#"{"Id":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","RepoDigests":["evil.example/other@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]}"#
                        .to_owned(),
                ),
                ..Default::default()
            },
        );
        let engine =
            BollardContainerEngine::connect_explicit_unix(server.socket_path.to_str().unwrap())
                .unwrap();
        let err = engine.verify_image_available(PINNED_IMAGE);
        assert!(
            matches!(err, Err(SandboxError::DaemonError(ref m)) if m.contains("digest does not match")),
            "cross-repo RepoDigests must be rejected even when info.id == expected_id, got {err:?}"
        );
        drop(server);
        // Also reject namespaced repo accepting `library/<ns/repo>@sha256:...`.
        let ns_img =
            "org/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let server2 = MockDockerServer::start(
            &dir,
            MockDockerState {
                image_inspect_body: Some(
                    r#"{"Id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","RepoDigests":["library/org/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]}"#
                        .to_owned(),
                ),
                ..Default::default()
            },
        );
        let engine2 =
            BollardContainerEngine::connect_explicit_unix(server2.socket_path.to_str().unwrap())
                .unwrap();
        let err2 = engine2.verify_image_available(ns_img);
        assert!(
            matches!(err2, Err(SandboxError::DaemonError(ref m)) if m.contains("digest does not match")),
            "namespaced image must not accept library/<ns/repo> alias, got {err2:?}"
        );
        drop(server2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pass2a_p1_3_protected_python_files_case_insensitive_forbidden_and_normalizer_fail_closed() {
        for protected in [
            "conftest.py",
            "tests/CONFTEST.PY",
            "sitecustomize.py",
            "usercustomize.py",
            "pytest.ini",
            "pkg/custom.pth",
            "pkg/CUSTOM.PTH",
        ] {
            assert!(
                is_protected_patch_path(protected),
                "expected '{protected}' to be protected"
            );
        }

        let red = SecretRedactor::default();
        let mut base = BTreeMap::new();
        base.insert("sec_check.py".to_owned(), b"assert True\n".to_vec());
        let diff =
            "--- a/sec_check.py\n+++ b/sec_check.py\n@@ -1,1 +1,1 @@\n-assert True\n+assert 1\n";
        let patch = AuthorizedPatchDiff {
            unified_diff: diff.as_bytes().to_vec(),
            allowed_paths: BTreeSet::from(["sec_check.py".to_owned()]),
        };

        // Case-insensitive forbidden_paths rejects patching sec_check.py via SEC_CHECK.PY.
        let err_case = validate_and_apply_diff_with_forbidden(
            &base,
            &patch,
            &BTreeSet::from(["SEC_CHECK.PY".to_owned()]),
            &red,
        );
        assert!(
            matches!(err_case, Err(SandboxError::PatchRejected(_))),
            "SEC_CHECK.PY in forbidden_paths must block sec_check.py, got {err_case:?}"
        );

        // Escaping forbidden_paths entry must fail closed even when patch targets app.py.
        let mut base2 = BTreeMap::new();
        base2.insert("app.py".to_owned(), b"x = 1\n".to_vec());
        let app_patch = AuthorizedPatchDiff {
            unified_diff: b"--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n".to_vec(),
            allowed_paths: BTreeSet::from(["app.py".to_owned()]),
        };
        for bad in [
            "../escape.py",
            "/repo-ro/../../etc/passwd",
            "/etc/passwd",
            "",
        ] {
            let err_bad = validate_and_apply_diff_with_forbidden(
                &base2,
                &app_patch,
                &BTreeSet::from([bad.to_owned()]),
                &red,
            );
            assert!(
                matches!(err_bad, Err(SandboxError::PatchRejected(_))),
                "invalid forbidden_paths entry '{bad}' must fail closed, got {err_bad:?}"
            );
        }

        // verify_harness_dir_unchanged fails closed on escaping path and matches case-insensitively.
        let dir = unique_tmp_dir("pass2a-p1-3");
        fs::write(dir.join("sec_check.py"), b"assert False\n").unwrap();
        let err_esc =
            verify_harness_dir_unchanged(&dir, &base, &BTreeSet::from(["../escape.py".to_owned()]));
        assert!(
            matches!(err_esc, Err(SandboxError::PatchRejected(_))),
            "verify_harness_dir_unchanged must fail closed on escaping path, got {err_esc:?}"
        );
        let err_tampered_case =
            verify_harness_dir_unchanged(&dir, &base, &BTreeSet::from(["SEC_CHECK.PY".to_owned()]));
        assert!(
            matches!(err_tampered_case, Err(SandboxError::PatchRejected(_))),
            "verify_harness_dir_unchanged must detect tampered sec_check.py via SEC_CHECK.PY, got {err_tampered_case:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pass2a_linux_ci_materialized_patched_dir_is_readable_by_non_root_uid_65532() {
        use std::os::unix::fs::PermissionsExt;
        let red = SecretRedactor::default();
        let mut base = BTreeMap::new();
        base.insert("pkg/app.py".to_owned(), b"x = 1\n".to_vec());
        base.insert("run.sh".to_owned(), b"#!/bin/sh\necho hi\n".to_vec());
        let diff = "--- a/pkg/app.py\n+++ b/pkg/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n";
        let applied = validate_and_apply_diff(
            &base,
            &AuthorizedPatchDiff {
                unified_diff: diff.as_bytes().to_vec(),
                allowed_paths: BTreeSet::from(["pkg/app.py".to_owned()]),
            },
            &red,
        )
        .unwrap();
        let execs = BTreeSet::from(["run.sh".to_owned()]);
        let guard = materialize_ephemeral_patched_dir(&applied, &execs).unwrap();
        let root_mode = fs::symlink_metadata(guard.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let sub_mode = fs::symlink_metadata(guard.path().join("pkg"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::symlink_metadata(guard.path().join("pkg/app.py"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let exec_mode = fs::symlink_metadata(guard.path().join("run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(root_mode & 0o555, 0o555, "root dir mode={root_mode:o}");
        assert_eq!(
            root_mode & 0o222,
            0,
            "root dir must not be writable: {root_mode:o}"
        );
        assert_eq!(sub_mode & 0o555, 0o555, "sub dir mode={sub_mode:o}");
        assert_eq!(
            sub_mode & 0o222,
            0,
            "sub dir must not be writable: {sub_mode:o}"
        );
        assert_eq!(file_mode, 0o444, "regular file mode={file_mode:o}");
        assert_eq!(exec_mode, 0o555, "exec file mode={exec_mode:o}");
        let saved_path = guard.path().to_path_buf();
        drop(guard);
        assert!(
            !saved_path.exists(),
            "Drop must remove 0o555 materialized dir cleanly"
        );
    }

    #[test]
    fn pass2a_p2_1_oracle_negative_exit_code_classifies_as_crashed_inconclusive() {
        let dg = sha256_digest(b"x");
        let oracle = OracleSpec {
            oracle_id: "orc-neg".into(),
            property_name: "sec".into(),
            stimulus_digest: dg.clone(),
            expected_pass_signal_digest: sha256_digest(b"pass"),
            expected_fail_signal_digest: sha256_digest(b"fail"),
            require_liveness: false,
            expected_ref: ArtifactId::parse("exp-1").unwrap(),
        };
        let ctx = EvaluationContext {
            run_id: "run-neg",
            comparison_id: None,
            subject: VerdictSubject::Base,
            tree_digest: &dg,
            patch_digest: None,
            test_digest: &dg,
            environment_digest: &dg,
            reproducible: true,
        };
        let raw = RawContainerExecution {
            exit_code: Some(-1),
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: false,
            oom_killed: false,
            output_truncated: false,
        };
        let eval =
            evaluate_observation(&ctx, &oracle, &raw, None, &SecretRedactor::default()).unwrap();
        assert_eq!(eval.run_record.completion, CompletionStatus::Crashed);
        assert_eq!(eval.test_status, TestStatus::Inconclusive);
    }

    #[test]
    fn pass2a_p2_2_diff_apply_decodes_extended_escapes_and_rejects_hunk_nul() {
        let red = SecretRedactor::default();
        let mut base = BTreeMap::new();
        base.insert("app.py".to_owned(), b"x = 1\n".to_vec());
        let cases = [
            (
                "upper-U-escape",
                "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = \"gh\\U00000070_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n",
            ),
            (
                "octal-escape",
                "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = \"g\\150p_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n",
            ),
            (
                "backslash-lf-continuation",
                "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = \"gh\\\np_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n",
            ),
            (
                "backslash-crlf-continuation",
                "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = \"gh\\\r\np_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n",
            ),
            (
                "hunk-body-nul",
                "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = \"a\0b\"\n",
            ),
        ];
        for (label, diff) in cases {
            let err = validate_and_apply_diff(
                &base,
                &AuthorizedPatchDiff {
                    unified_diff: diff.as_bytes().to_vec(),
                    allowed_paths: BTreeSet::from(["app.py".to_owned()]),
                },
                &red,
            );
            assert!(
                matches!(err, Err(SandboxError::PatchRejected(_))),
                "[{label}] expected PatchRejected, got {err:?}"
            );
        }
    }

    #[test]
    #[ignore = "requires live Docker daemon and pinned local image (LYNCEUS_DOCKER_TEST_IMAGE)"]
    fn m6c_live_docker_isolation_canary_passes_and_cleans_up() {
        let image = std::env::var("LYNCEUS_DOCKER_TEST_IMAGE").expect(
            "set LYNCEUS_DOCKER_TEST_IMAGE to a digest-pinned local python3 image@sha256:...",
        );
        let socket = std::env::var("LYNCEUS_DOCKER_SOCKET").ok();
        let engine = match socket.as_deref() {
            Some(s) => BollardContainerEngine::connect_explicit_unix(s).unwrap(),
            None => BollardContainerEngine::connect_local().unwrap(),
        };
        let dir = unique_tmp_dir("live");
        let snap = dir.join("snap");
        fs::create_dir_all(&snap).unwrap();
        fs::write(snap.join("probe.txt"), b"readonly\n").unwrap();
        let spec = HardenedContainerSpec::build(
            image,
            default_python_canary_argv(),
            65532,
            65532,
            &snap,
            ResourceQuotas {
                timeout_ms: 15_000,
                max_output_bytes: 65_536,
                work_tmpfs_bytes: 64 * 1024 * 1024,
                work_tmpfs_noexec: true,
                ..ResourceQuotas::default_p0()
            },
            BTreeMap::new(),
            &SessionId::parse("sess-live").unwrap(),
            &AttemptId::parse("att-live").unwrap(),
            "canary",
        )
        .unwrap();
        let mut reg = core_sandbox::ResourceRegistry::new();
        let mut breaker = CircuitBreaker::new(3, 5_000).unwrap();
        let aid = AttemptId::parse("att-live").unwrap();
        let verified = run_isolation_canary(
            &engine,
            &mut reg,
            &mut breaker,
            &aid,
            &spec,
            "lynceus-live-canary",
        )
        .unwrap();
        assert_eq!(verified.report.effective_uid, 65532);
        assert!(verified.report.readonly_rootfs_enforced);
        assert!(verified.report.egress_blocked);
        assert!(!verified.report.dns_failure_only);
        assert!(!verified.report.has_default_route);
        assert!(verified.report.cap_drop_all_enforced);
        assert!(verified.report.no_new_privs_enforced);
        assert!(verified.report.memory_limit_enforced);
        assert!(verified.report.pids_limit_enforced);
        assert!(engine.list_managed_containers().unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
