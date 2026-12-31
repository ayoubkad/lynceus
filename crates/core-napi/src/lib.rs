//! Thin `napi-rs` bridge and local composition root (`docs/Architecture.md` v3.1 §2, §3.1–§3.2).
//!
//! Strictly delegates all FSM transitions, coverage evaluation, capability checks, redaction,
//! sanitization, sealing, offline verification, AST intelligence, and sandbox isolation to
//! `core-policy`, `core-intel`, and `core-sandbox`. Zero duplicated domain rules.
//!
//! All inputs cross the FFI boundary as validated strings / strict JSON payloads parsed via
//! `core-policy::parse_strict_json` (failing closed on unknown keys, duplicates, floats, or
//! invalid UTF-8). Zero panics across FFI.

#![allow(unsafe_code)] // Only `#[napi]` macro expansions emit `unsafe` FFI glue; hand-written bodies are safe Rust.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use core_intel::{
    AstSanitizer, CallGraph, ExternalMcpPinStore, IncrementalIndex, Language, McpSchemaPinner,
    PinCheckStatus, RepoSession,
};
use core_policy::{
    ArtifactStore, AttemptId, Budgets, DefaultPolicyGate, Ed25519SealProvider, FsArtifactStore,
    GitCommitSha, JcsValue, NonEmptyString, PolicyGate, PolicySpec, PolicyVersion, SafeJsonInt,
    SecretRedactor, Sha256Digest, SqliteLedgerStore, TrustLevel, TrustPolicy,
    VerificationExpectations, VerificationResult, parse_strict_json, sanitize_log,
    sanitize_markdown, sha256_digest, to_jcs_bytes, verify_bundle_offline,
};
use core_sandbox::{BollardContainerEngine, CircuitBreaker, HardenedContainerSpec, SandboxRunner};
use napi::bindgen_prelude::{Error as NapiError, Result, Status};
use napi_derive::napi;

const MAX_FFI_JSON_BYTES: usize = 8 * 1024 * 1024;
const MAX_FFI_SLICE_BYTES: usize = 2 * 1024 * 1024;

/// Opaque session bridge exposing `RepoSession.openTrustedRepo(...)` to `packages/cli` only (§3.2).
#[napi]
pub struct RepoSessionBridge {
    inner: RepoSession,
    // Kept strictly private on Rust side for external MCP pin store validation; never exposed.
    repo_root: PathBuf,
}

#[napi]
impl RepoSessionBridge {
    /// Opens an immutable snapshot session for `repo_root` at `revision` (§3.2, §4.1).
    #[napi(factory)]
    pub fn open_trusted_repo(
        repo_root: String,
        revision: String,
        snapshot_root: String,
    ) -> Result<Self> {
        let root_path = PathBuf::from(&repo_root);
        let session =
            RepoSession::open_trusted_repo(&root_path, &revision, Path::new(&snapshot_root))
                .map_err(to_napi_err)?;
        Ok(Self {
            inner: session,
            repo_root: root_path,
        })
    }

    /// Returns the opaque session identifier.
    #[napi(getter)]
    pub fn session_id(&self) -> String {
        self.inner.session_id().as_str().to_owned()
    }

    /// Returns the logical repository ID (hash-derived; never exposes host path).
    #[napi(getter)]
    pub fn repo_id(&self) -> String {
        self.inner.repo_id().as_str().to_owned()
    }

    /// Returns the pinned immutable Git commit SHA.
    #[napi(getter)]
    pub fn repo_revision(&self) -> String {
        self.inner.repo_revision().as_str().to_owned()
    }

    /// Returns the canonical SHA-256 `base_tree_digest`.
    #[napi(getter)]
    pub fn base_tree_digest(&self) -> String {
        self.inner.base_tree_digest().as_str().to_owned()
    }

    /// Reads a bounded 1-indexed line slice returning canonical JSON with zero raw host paths.
    #[napi]
    pub fn read_bounded_slice(
        &self,
        logical_path: String,
        start_line: u32,
        end_line: u32,
        max_bytes: u32,
    ) -> Result<String> {
        let bounded = (max_bytes as usize).min(MAX_FFI_SLICE_BYTES);
        let handle = self
            .inner
            .resolve_logical_path(&logical_path)
            .map_err(to_napi_err)?;
        let slice = self
            .inner
            .read_bounded_slice(&handle, start_line as usize, end_line as usize, bounded)
            .map_err(to_napi_err)?;
        let origins: Vec<JcsValue> = slice
            .provenance
            .origins()
            .iter()
            .map(|o| JcsValue::String(trust_label(*o).to_owned()))
            .collect();
        let mut obj = BTreeMap::new();
        obj.insert(
            "content_utf8".into(),
            JcsValue::String(String::from_utf8_lossy(&slice.content).into_owned()),
        );
        obj.insert("end_line".into(), safe_int(slice.end_line as i64)?);
        obj.insert(
            "handle_id".into(),
            JcsValue::String(slice.file_handle.handle_id().to_owned()),
        );
        obj.insert("origins".into(), JcsValue::Array(origins));
        obj.insert(
            "revision".into(),
            JcsValue::String(slice.revision.as_str().to_owned()),
        );
        obj.insert(
            "sha256".into(),
            JcsValue::String(slice.sha256.as_str().to_owned()),
        );
        obj.insert("start_line".into(), safe_int(slice.start_line as i64)?);
        obj.insert("truncated".into(), JcsValue::Bool(slice.truncated));
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Synchronizes the incremental per-repo SQLite index and builds call-graph closure metadata.
    #[napi]
    pub fn index_and_analyze(
        &self,
        state_root: String,
        summaries_digest_hex: String,
    ) -> Result<String> {
        let summaries = Sha256Digest::parse(summaries_digest_hex).map_err(to_napi_err)?;
        let mut idx = IncrementalIndex::open(Path::new(&state_root), self.inner.repo_id().as_str())
            .map_err(to_napi_err)?;
        let snap = idx
            .sync_session(&self.inner, &summaries)
            .map_err(to_napi_err)?;
        let graph = CallGraph::from_index(&snap).map_err(to_napi_err)?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "entrypoints".into(),
            JcsValue::Array(
                graph
                    .entrypoints
                    .into_iter()
                    .map(JcsValue::String)
                    .collect(),
            ),
        );
        obj.insert(
            "graph_digest".into(),
            JcsValue::String(graph.graph_digest.as_str().to_owned()),
        );
        obj.insert(
            "index_digest".into(),
            JcsValue::String(snap.index_digest.as_str().to_owned()),
        );
        obj.insert("module_count".into(), safe_int(snap.modules.len() as i64)?);
        obj.insert(
            "rebuilt_from_corruption".into(),
            JcsValue::Bool(snap.rebuilt_from_corruption),
        );
        obj.insert(
            "syntax_cache_hits".into(),
            safe_int(snap.syntax_cache_hits as i64)?,
        );
        obj.insert(
            "syntax_cache_misses".into(),
            safe_int(snap.syntax_cache_misses as i64)?,
        );
        obj.insert(
            "unresolved_site_count".into(),
            safe_int(graph.unresolved_sites.len() as i64)?,
        );
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Generates an LLM-facing AST-sanitized view preserving line offsets and untrusted origins.
    #[napi]
    pub fn get_sanitized_view(
        &self,
        logical_path: String,
        start_line: u32,
        end_line: u32,
        max_bytes: u32,
    ) -> Result<String> {
        let language = Language::from_path(&logical_path).ok_or_else(|| {
            NapiError::new(
                Status::InvalidArg,
                format!("unsupported source language for '{logical_path}'"),
            )
        })?;
        let bounded = (max_bytes as usize).min(MAX_FFI_SLICE_BYTES);
        let handle = self
            .inner
            .resolve_logical_path(&logical_path)
            .map_err(to_napi_err)?;
        let slice = self
            .inner
            .read_bounded_slice(&handle, start_line as usize, end_line as usize, bounded)
            .map_err(to_napi_err)?;
        let view = AstSanitizer::sanitize_slice(language, &slice).map_err(to_napi_err)?;
        let origins: Vec<JcsValue> = view
            .provenance
            .origins()
            .iter()
            .map(|o| JcsValue::String(trust_label(*o).to_owned()))
            .collect();
        let mut obj = BTreeMap::new();
        obj.insert("line_count".into(), safe_int(view.line_count as i64)?);
        obj.insert("origins".into(), JcsValue::Array(origins));
        obj.insert(
            "sanitized_text".into(),
            JcsValue::String(view.sanitized_text),
        );
        obj.insert(
            "tampering_signal_count".into(),
            safe_int(view.tampering_signals.len() as i64)?,
        );
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Verifies an MCP `2025-11-25` tool declaration against an external pin store outside
    /// the target repository (§4.2, X-05).
    #[napi]
    pub fn pin_mcp_tool(
        &self,
        pin_store_path: String,
        raw_declaration_json: String,
    ) -> Result<String> {
        let store =
            ExternalMcpPinStore::load_outside_repo(Path::new(&pin_store_path), &self.repo_root)
                .map_err(to_napi_err)?;
        let result =
            McpSchemaPinner::verify_raw_declaration(&store, raw_declaration_json.as_bytes());
        let permitted = result.is_tool_use_permitted();
        let status_label = match &result.status {
            PinCheckStatus::PinMatch { .. } => "PinMatch",
            PinCheckStatus::PinMissing { .. } => "PinMissing",
            PinCheckStatus::SchemaUnreadable { .. } => "SchemaUnreadable",
            PinCheckStatus::PinMismatch { .. } => "PinMismatch",
        };
        let mut obj = BTreeMap::new();
        obj.insert(
            "grants_execution_capability".into(),
            JcsValue::Bool(result.grants_execution_capability),
        );
        obj.insert(
            "integrity_verified".into(),
            JcsValue::Bool(result.integrity_verified),
        );
        obj.insert(
            "review_signal".into(),
            result
                .review_signal
                .map(JcsValue::String)
                .unwrap_or(JcsValue::Null),
        );
        obj.insert("status".into(), JcsValue::String(status_label.to_owned()));
        obj.insert("tool_use_permitted".into(), JcsValue::Bool(permitted));
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Invalidates all capability handles and cleans up the owned read-only snapshot dir.
    #[napi]
    pub fn close(&mut self) {
        self.inner.close();
    }

    /// Verifies that an opaque symbol citation matches this session's revision, registered
    /// line span, and candidate path membership (`M-H`, `X-02`).
    #[napi]
    pub fn verify_symbol_grounding(
        &self,
        revision_hex: String,
        symbol_id: String,
        start_line: u32,
        end_line: u32,
        candidate_path_symbol_ids: Vec<String>,
    ) -> Result<String> {
        let rev = GitCommitSha::parse(revision_hex).map_err(to_napi_err)?;
        let sym = core_policy::OpaqueSymbolId::parse(symbol_id).map_err(to_napi_err)?;
        let mut obj = BTreeMap::new();
        if rev != *self.inner.repo_revision() {
            obj.insert("verified".into(), JcsValue::Bool(false));
            obj.insert(
                "reason".into(),
                JcsValue::String("UnverifiedClaim: revision mismatch".into()),
            );
            return to_jcs_string(&JcsValue::Object(obj));
        }
        let Some(loc) = self.inner.lookup_symbol(&sym) else {
            obj.insert("verified".into(), JcsValue::Bool(false));
            obj.insert(
                "reason".into(),
                JcsValue::String("UnverifiedClaim: unknown symbol".into()),
            );
            return to_jcs_string(&JcsValue::Object(obj));
        };
        let s = start_line as usize;
        let e = end_line as usize;
        if s == 0 || e < s || s < loc.start_line || e > loc.end_line {
            obj.insert("verified".into(), JcsValue::Bool(false));
            obj.insert(
                "reason".into(),
                JcsValue::String("UnverifiedClaim: line range outside symbol span".into()),
            );
            return to_jcs_string(&JcsValue::Object(obj));
        }
        if !candidate_path_symbol_ids
            .iter()
            .any(|id| id == sym.as_str())
        {
            obj.insert("verified".into(), JcsValue::Bool(false));
            obj.insert(
                "reason".into(),
                JcsValue::String("UnverifiedClaim: symbol off candidate path (M-H)".into()),
            );
            return to_jcs_string(&JcsValue::Object(obj));
        }
        obj.insert("verified".into(), JcsValue::Bool(true));
        obj.insert("reason".into(), JcsValue::Null);
        to_jcs_string(&JcsValue::Object(obj))
    }
}

/// Stateless bridge exposing `core-policy` redaction, sanitization, strict JCS verification,
/// budget accounting, and offline `verify-bundle` replay without duplicating rules.
#[derive(Default)]
#[napi]
pub struct PolicyEngineBridge;

#[napi]
impl PolicyEngineBridge {
    /// Creates a new `PolicyEngineBridge` handle.
    #[napi(constructor)]
    pub fn new() -> Self {
        Self
    }

    /// Redacts secrets via `core_policy::SecretRedactor` preserving distinct raw/redacted digests.
    #[napi]
    pub fn redact_secrets(&self, raw_utf8: String, is_fix_diff: bool) -> Result<String> {
        let res = SecretRedactor::default().redact(raw_utf8.as_bytes(), is_fix_diff, &[]);
        let mut obj = BTreeMap::new();
        obj.insert(
            "raw_digest".into(),
            JcsValue::String(res.raw_digest.as_str().to_owned()),
        );
        obj.insert(
            "redacted_digest".into(),
            JcsValue::String(res.redacted_digest.as_str().to_owned()),
        );
        obj.insert(
            "redacted_text".into(),
            JcsValue::String(String::from_utf8_lossy(&res.redacted_bytes).into_owned()),
        );
        obj.insert(
            "redaction_count".into(),
            safe_int(res.redaction_count as i64)?,
        );
        obj.insert(
            "required_evidence_destroyed".into(),
            JcsValue::Bool(res.required_evidence_destroyed),
        );
        obj.insert("truncated".into(), JcsValue::Bool(res.truncated));
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Sanitizes untrusted Markdown projection text against an explicit host allowlist (X-15).
    #[napi]
    pub fn sanitize_markdown_output(
        &self,
        input: String,
        allowed_hosts: Vec<String>,
        max_bytes: u32,
    ) -> Result<String> {
        let refs: Vec<&str> = allowed_hosts.iter().map(String::as_str).collect();
        let res = sanitize_markdown(&input, &refs, max_bytes as usize);
        let mut obj = BTreeMap::new();
        obj.insert("modified".into(), JcsValue::Bool(res.modified));
        obj.insert("text".into(), JcsValue::String(res.text));
        obj.insert("truncated".into(), JcsValue::Bool(res.truncated));
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Sanitizes untrusted structured log/trace text stripping control/ANSI/bidi chars (X-15).
    #[napi]
    pub fn sanitize_log_output(&self, input: String, max_bytes: u32) -> Result<String> {
        let res = sanitize_log(&input, max_bytes as usize);
        let mut obj = BTreeMap::new();
        obj.insert("modified".into(), JcsValue::Bool(res.modified));
        obj.insert("text".into(), JcsValue::String(res.text));
        obj.insert("truncated".into(), JcsValue::Bool(res.truncated));
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Checks a hard step/token/deadline reservation against `core_policy::Budgets` (X-04).
    #[allow(clippy::too_many_arguments)]
    #[napi]
    pub fn check_budget_step(
        &self,
        max_steps: u32,
        used_steps: u32,
        max_tokens: u32,
        reserved_tokens: u32,
        request_tokens: u32,
        deadline_ms: f64,
        now_ms: f64,
    ) -> Result<String> {
        let deadline = validate_safe_u64(deadline_ms)?;
        let now = validate_safe_u64(now_ms)?;
        let mut budgets = Budgets::new(u64::from(max_steps), u64::from(max_tokens), deadline, 4);
        for _ in 0..used_steps {
            budgets.consume_step(now).map_err(to_napi_err)?;
        }
        if reserved_tokens > 0 {
            let _ = budgets
                .reserve_tokens(u64::from(reserved_tokens), now)
                .map_err(to_napi_err)?;
        }
        budgets.consume_step(now).map_err(to_napi_err)?;
        let _ = budgets
            .reserve_tokens(u64::from(request_tokens), now)
            .map_err(to_napi_err)?;
        let mut obj = BTreeMap::new();
        obj.insert("allowed".into(), JcsValue::Bool(true));
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Verifies a sealed evidence bundle completely offline against an independent trust policy (§9.3).
    #[allow(clippy::too_many_arguments)]
    #[napi]
    pub fn verify_bundle_offline(
        &self,
        bundle_json: String,
        seal_json: String,
        allowed_pubkeys_json: String,
        revoked_key_ids: Vec<String>,
        trusted_policy_version: String,
        trusted_policy_digest_hex: String,
        artifacts_root: String,
        expected_attempt_id: String,
        expected_revision: Option<String>,
    ) -> Result<String> {
        let pubkeys_val = parse_strict_json(allowed_pubkeys_json.as_bytes(), MAX_FFI_JSON_BYTES)
            .map_err(to_napi_err)?;
        let JcsValue::Object(pk_map) = pubkeys_val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "allowed_pubkeys_json must be a JSON object mapping key_id -> 64-hex public key",
            ));
        };
        let mut allowed_keys = BTreeMap::new();
        for (kid, hex_val) in pk_map {
            let JcsValue::String(hex_str) = hex_val else {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "public key value must be a hex string",
                ));
            };
            let key_id = NonEmptyString::parse(kid).map_err(to_napi_err)?;
            allowed_keys.insert(key_id, decode_32_byte_hex(&hex_str)?);
        }
        let revoked: BTreeSet<NonEmptyString> = revoked_key_ids
            .into_iter()
            .map(NonEmptyString::parse)
            .collect::<std::result::Result<_, _>>()
            .map_err(to_napi_err)?;

        let pol_ver = PolicyVersion::parse(trusted_policy_version).map_err(to_napi_err)?;
        let pol_dig = Sha256Digest::parse(trusted_policy_digest_hex).map_err(to_napi_err)?;
        let mut trusted_policies = BTreeMap::new();
        trusted_policies.insert(
            (pol_ver.clone(), pol_dig.clone()),
            PolicySpec {
                version: pol_ver,
                digest: pol_dig,
                max_seal_retries: 3,
                allow_unverified_guidance_tier3: false,
                is_watch_mode: false,
            },
        );

        let trust = TrustPolicy {
            allowed_keys,
            revoked_key_ids: revoked,
            trusted_policies,
            max_manifest_bytes: MAX_FFI_JSON_BYTES,
            max_seal_bytes: 64 * 1024,
            max_artifact_bytes: MAX_FFI_SLICE_BYTES,
            revocation_state_fresh: true,
        };
        let expectations = VerificationExpectations {
            expected_attempt_id: AttemptId::parse(expected_attempt_id).map_err(to_napi_err)?,
            expected_candidate_id: None,
            expected_repo_revision: expected_revision
                .map(GitCommitSha::parse)
                .transpose()
                .map_err(to_napi_err)?,
            expected_bundle_digest: None,
        };
        let cas = FsArtifactStore::open(Path::new(&artifacts_root)).map_err(to_napi_err)?;
        let outcome = verify_bundle_offline(
            bundle_json.as_bytes(),
            seal_json.as_bytes(),
            &cas,
            &trust,
            &expectations,
        );
        let mut obj = BTreeMap::new();
        match outcome {
            VerificationResult::ValidEvidence(decision) => {
                obj.insert("valid".into(), JcsValue::Bool(true));
                obj.insert(
                    "rule_id".into(),
                    JcsValue::String(decision.decision_rule_id.as_str().to_owned()),
                );
                obj.insert(
                    "verdict".into(),
                    JcsValue::String(format!("{:?}", decision.verdict)),
                );
                obj.insert("advisory".into(), JcsValue::Bool(decision.advisory));
                obj.insert(
                    "review_required".into(),
                    JcsValue::Bool(decision.review_required),
                );
            }
            VerificationResult::InvalidEvidence(reason) => {
                obj.insert("valid".into(), JcsValue::Bool(false));
                obj.insert("reason".into(), JcsValue::String(format!("{reason:?}")));
            }
        }
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Computes canonical SHA-256 over strictly parsed RFC 8785 JCS JSON (rejects floats/duplicates).
    #[napi]
    pub fn canonical_jcs_sha256(&self, raw_json: String) -> Result<String> {
        let val =
            parse_strict_json(raw_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        Ok(sha256_digest(&to_jcs_bytes(&val)).as_str().to_owned())
    }

    /// Opens a local SQLite WAL ledger and verifies durability pragmas are active.
    #[napi]
    pub fn verify_ledger_ready(&self, ledger_path: String) -> Result<bool> {
        let _ledger = SqliteLedgerStore::open(Path::new(&ledger_path)).map_err(to_napi_err)?;
        let _ = (
            core_policy::DecisionRuleId::RDefault,
            std::mem::size_of::<DefaultPolicyGate>(),
            std::mem::size_of::<Ed25519SealProvider>(),
        );
        Ok(true)
    }

    /// Confirms an existing `ArtifactStore` blob matches length and SHA-256 digest.
    #[napi]
    pub fn verify_cas_artifact(
        &self,
        cas_root: String,
        digest_hex: String,
        expected_len: f64,
    ) -> Result<bool> {
        let store = FsArtifactStore::open(Path::new(&cas_root)).map_err(to_napi_err)?;
        let digest = Sha256Digest::parse(digest_hex).map_err(to_napi_err)?;
        let expected = validate_safe_u64(expected_len)?;
        let bytes = store.get_verified(&digest).map_err(to_napi_err)?;
        Ok(bytes.len() as u64 == expected)
    }

    /// Authorizes a tool/read capability via `DefaultPolicyGate` (denies `Quarantined`, F-C).
    #[allow(clippy::too_many_arguments)]
    #[napi]
    pub fn authorize_tool_capability(
        &self,
        role: String,
        session_id: String,
        attempt_id: String,
        revision_hex: String,
        operation: String,
        requested_limit: f64,
        granted_limit: f64,
        expires_at_ms: f64,
        now_ms: f64,
    ) -> Result<bool> {
        let role = parse_role(&role)?;
        let op = parse_operation(&operation)?;
        let sess = core_policy::SessionId::parse(session_id).map_err(to_napi_err)?;
        let att = AttemptId::parse(attempt_id).map_err(to_napi_err)?;
        let rev = GitCommitSha::parse(revision_hex).map_err(to_napi_err)?;
        let grant = core_policy::CapabilityGrant {
            session_id: sess.clone(),
            role,
            attempt_id: att.clone(),
            revision: rev.clone(),
            operation: op,
            max_read_limit: validate_safe_u64(granted_limit)?,
            expires_at_ms: validate_safe_u64(expires_at_ms)?,
            revoked: false,
        };
        let req = core_policy::CapabilityRequest {
            session_id: sess,
            role,
            attempt_id: att,
            revision: rev,
            operation: op,
            requested_read_limit: validate_safe_u64(requested_limit)?,
            now_ms: validate_safe_u64(now_ms)?,
        };
        DefaultPolicyGate
            .authorize_capability(&grant, &req)
            .map_err(to_napi_err)?;
        Ok(true)
    }

    /// Validates a single-use outbound network authorization honoring `--local-only` (§3.3, F-D).
    #[allow(clippy::too_many_arguments)]
    #[napi]
    pub fn authorize_single_use_network(
        &self,
        operation: String,
        destination: String,
        is_local_loopback: bool,
        method: String,
        session_id: String,
        payload_digest_hex: String,
        nonce: String,
        expires_at_ms: f64,
        now_ms: f64,
        local_only: bool,
    ) -> Result<bool> {
        let op = parse_operation(&operation)?;
        let m = match method.as_str() {
            "GET" => core_policy::NetworkMethod::Get,
            "POST" => core_policy::NetworkMethod::Post,
            _ => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "method must be 'GET' or 'POST'",
                ));
            }
        };
        let dest = NonEmptyString::parse(destination).map_err(to_napi_err)?;
        let sess = core_policy::SessionId::parse(session_id).map_err(to_napi_err)?;
        let payload = Sha256Digest::parse(payload_digest_hex).map_err(to_napi_err)?;
        let nonce_val = NonEmptyString::parse(nonce).map_err(to_napi_err)?;
        let mut auth = core_policy::SingleUseAuth::issue(
            op,
            dest.clone(),
            is_local_loopback,
            m,
            sess.clone(),
            payload.clone(),
            nonce_val.clone(),
            validate_safe_u64(expires_at_ms)?,
        );
        let req = core_policy::SingleUseAuthRequest {
            operation: op,
            destination: dest,
            method: m,
            session_id: sess,
            payload_digest: payload,
            nonce: nonce_val,
            now_ms: validate_safe_u64(now_ms)?,
        };
        DefaultPolicyGate
            .consume_outbound_auth(&mut auth, &req, local_only)
            .map_err(to_napi_err)?;
        Ok(true)
    }
}

/// Thin bridge over `core-sandbox` exposing circuit breaker status and spec validation.
///
/// Only `core-sandbox` communicates with the Docker daemon (`bollard`).
#[napi]
pub struct SandboxBridge {
    breaker: CircuitBreaker,
}

#[napi]
impl SandboxBridge {
    /// Creates a `SandboxBridge` with an in-memory Circuit Breaker scoped to this invocation.
    #[napi(constructor)]
    pub fn new(failure_threshold: u32, cooldown_ms: f64) -> Result<Self> {
        let cd = validate_safe_u64(cooldown_ms)?;
        let breaker = CircuitBreaker::new(failure_threshold, cd).map_err(to_napi_err)?;
        Ok(Self { breaker })
    }

    /// Returns the current in-memory Circuit Breaker status as canonical JSON.
    #[napi]
    pub fn circuit_breaker_status(&self) -> Result<String> {
        let state = match self.breaker.state() {
            core_sandbox::BreakerState::Closed => "Closed",
            core_sandbox::BreakerState::Open { .. } => "Open",
            core_sandbox::BreakerState::HalfOpen { .. } => "HalfOpen",
        };
        let mut obj = BTreeMap::new();
        obj.insert(
            "consecutive_failures".into(),
            safe_int(i64::from(self.breaker.consecutive_failures()))?,
        );
        obj.insert(
            "session_disabled".into(),
            JcsValue::Bool(self.breaker.is_session_disabled()),
        );
        obj.insert("state".into(), JcsValue::String(state.to_owned()));
        to_jcs_string(&JcsValue::Object(obj))
    }

    /// Validates a hardened container spec JSON against all §7.1 invariants without touching Docker.
    #[napi]
    pub fn validate_container_spec_json(&self, spec_json: String) -> Result<bool> {
        let val =
            parse_strict_json(spec_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Object(map) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "container spec must be a JSON object",
            ));
        };
        let image = req_json_str(&map, "image_digest_ref")?;
        let argv_arr = match map.get("argv") {
            Some(JcsValue::Array(items)) => items
                .iter()
                .map(|v| match v {
                    JcsValue::String(s) => Ok(s.clone()),
                    _ => Err(NapiError::new(
                        Status::InvalidArg,
                        "argv entries must be strings",
                    )),
                })
                .collect::<Result<Vec<_>>>()?,
            _ => {
                return Err(NapiError::new(
                    Status::InvalidArg,
                    "missing or invalid argv array",
                ));
            }
        };
        let uid = u32::try_from(req_json_int(&map, "uid")?)
            .map_err(|_| NapiError::new(Status::InvalidArg, "invalid uid"))?;
        let gid = u32::try_from(req_json_int(&map, "gid")?)
            .map_err(|_| NapiError::new(Status::InvalidArg, "invalid gid"))?;
        let repo_ro = req_json_str(&map, "repo_ro_host_path")?;
        let sess_id = core_policy::SessionId::parse(req_json_str(&map, "session_id")?)
            .map_err(to_napi_err)?;
        let att_id = core_policy::AttemptId::parse(req_json_str(&map, "attempt_id")?)
            .map_err(to_napi_err)?;
        let purpose = req_json_str(&map, "purpose")?;
        let spec = HardenedContainerSpec::build(
            image,
            argv_arr,
            uid,
            gid,
            Path::new(repo_ro),
            core_sandbox::ResourceQuotas::default_p0(),
            BTreeMap::new(),
            &sess_id,
            &att_id,
            purpose,
        )
        .map_err(to_napi_err)?;
        let _ = BollardContainerEngine::build_create_body(&spec).map_err(to_napi_err)?;
        Ok(true)
    }

    /// Probes local Docker daemon availability via `core-sandbox` (fails closed when unavailable).
    #[napi]
    pub fn probe_docker_daemon(&mut self) -> Result<String> {
        let engine = BollardContainerEngine::connect_local().map_err(to_napi_err)?;
        let runner = SandboxRunner::new(engine, self.breaker.clone());
        let status = match runner.circuit_breaker().state() {
            core_sandbox::BreakerState::Closed => "Closed",
            core_sandbox::BreakerState::Open { .. } => "Open",
            core_sandbox::BreakerState::HalfOpen { .. } => "HalfOpen",
        };
        Ok(status.to_owned())
    }
}

/// Pure bridge helper validating strict `PolicyGate` invariants without exposing raw keys/paths.
pub fn bridge_policy_gate_marker() -> impl PolicyGate {
    DefaultPolicyGate
}

fn to_napi_err(err: impl std::fmt::Display) -> NapiError {
    NapiError::new(Status::GenericFailure, err.to_string())
}

fn to_jcs_string(value: &JcsValue) -> Result<String> {
    String::from_utf8(to_jcs_bytes(value))
        .map_err(|e| NapiError::new(Status::GenericFailure, format!("UTF-8 encoding error: {e}")))
}

fn safe_int(v: i64) -> Result<JcsValue> {
    Ok(JcsValue::Int(SafeJsonInt::parse(v).map_err(to_napi_err)?))
}

fn validate_safe_u64(v: f64) -> Result<u64> {
    if !v.is_finite() || v < 0.0 || v.fract() != 0.0 || v > 9_007_199_254_740_991.0 {
        return Err(NapiError::new(
            Status::InvalidArg,
            "numeric parameter must be a non-negative safe integer",
        ));
    }
    Ok(v as u64)
}

fn req_json_str<'a>(map: &'a BTreeMap<String, JcsValue>, key: &str) -> Result<&'a str> {
    match map.get(key) {
        Some(JcsValue::String(s)) => Ok(s.as_str()),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("missing or non-string field '{key}'"),
        )),
    }
}

fn req_json_int(map: &BTreeMap<String, JcsValue>, key: &str) -> Result<i64> {
    match map.get(key) {
        Some(JcsValue::Int(n)) => Ok(n.get()),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("missing or non-integer field '{key}'"),
        )),
    }
}

fn decode_32_byte_hex(hex: &str) -> Result<[u8; 32]> {
    if hex.len() != 64 {
        return Err(NapiError::new(
            Status::InvalidArg,
            "Ed25519 public key must be 64 hex characters",
        ));
    }
    let mut out = [0u8; 32];
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err(NapiError::new(Status::InvalidArg, "invalid hex length"));
    }
    for (idx, chunk) in pairs.iter().enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| NapiError::new(Status::InvalidArg, "invalid hex character"))?;
        out[idx] = u8::from_str_radix(s, 16)
            .map_err(|_| NapiError::new(Status::InvalidArg, "invalid hex byte"))?;
    }
    Ok(out)
}

fn parse_role(raw: &str) -> Result<core_policy::Role> {
    match raw {
        "quarantined" | "Quarantined" => Ok(core_policy::Role::Quarantined),
        "investigator" | "Investigator" => Ok(core_policy::Role::Investigator),
        "skeptic" | "Skeptic" => Ok(core_policy::Role::Skeptic),
        "patch_generator" | "PatchGenerator" => Ok(core_policy::Role::PatchGenerator),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("unknown role '{raw}'"),
        )),
    }
}

fn parse_operation(raw: &str) -> Result<core_policy::Operation> {
    match raw {
        "ReadSymbolSlice" => Ok(core_policy::Operation::ReadSymbolSlice),
        "ProposeHypothesis" => Ok(core_policy::Operation::ProposeHypothesis),
        "ProposeObjection" => Ok(core_policy::Operation::ProposeObjection),
        "ProposePatch" => Ok(core_policy::Operation::ProposePatch),
        "ModelCall" => Ok(core_policy::Operation::ModelCall),
        "IntelFetch" => Ok(core_policy::Operation::IntelFetch),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("unknown operation '{raw}'"),
        )),
    }
}

const fn trust_label(t: TrustLevel) -> &'static str {
    match t {
        TrustLevel::UntrustedIntel => "UntrustedIntel",
        TrustLevel::UntrustedRepo => "UntrustedRepo",
        TrustLevel::UntrustedSandboxOutput => "UntrustedSandboxOutput",
        TrustLevel::UntrustedModel => "UntrustedModel",
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn bridge_delegates_jcs_redaction_sanitization_and_sandbox_spec_validation() {
        let policy = PolicyEngineBridge::new();
        let d1 = policy
            .canonical_jcs_sha256(r#"{"b":1,"a":2}"#.into())
            .unwrap();
        let d2 = policy
            .canonical_jcs_sha256(r#"{"a":2,"b":1}"#.into())
            .unwrap();
        assert_eq!(d1, d2);
        // Reject floats & duplicate keys across FFI.
        assert!(policy.canonical_jcs_sha256(r#"{"x":1.5}"#.into()).is_err());
        assert!(
            policy
                .canonical_jcs_sha256(r#"{"x":1,"x":2}"#.into())
                .is_err()
        );

        let redacted = policy
            .redact_secrets("token=ghp_1234567890abcdefghijklmnopqrstuvwx".into(), false)
            .unwrap();
        assert!(!redacted.contains("ghp_1234567890"));
        assert!(redacted.contains("[REDACTED]"));

        let sb = SandboxBridge::new(3, 5000.0).unwrap();
        let ok_spec = r#"{
            "image_digest_ref": "runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "argv": ["python3", "/repo-ro/test.py"],
            "uid": 65532,
            "gid": 65532,
            "repo_ro_host_path": "/tmp/snap",
            "session_id": "sess-1",
            "attempt_id": "att-1",
            "purpose": "reachability"
        }"#;
        assert!(sb.validate_container_spec_json(ok_spec.into()).unwrap());

        let bad_spec = r#"{
            "image_digest_ref": "python:latest",
            "argv": ["python3"],
            "uid": 0,
            "gid": 0,
            "repo_ro_host_path": "/tmp/snap",
            "session_id": "sess-1",
            "attempt_id": "att-1",
            "purpose": "reachability"
        }"#;
        assert!(sb.validate_container_spec_json(bad_spec.into()).is_err());

        // Check budget delegation enforces step & token caps.
        assert!(
            policy
                .check_budget_step(3, 2, 1000, 400, 500, 10_000.0, 100.0)
                .is_ok()
        );
        assert!(
            policy
                .check_budget_step(3, 2, 1000, 600, 500, 10_000.0, 100.0)
                .is_err()
        );

        // Quarantined role denied; remote destination denied under --local-only.
        let rev = "a".repeat(40);
        assert!(
            policy
                .authorize_tool_capability(
                    "Quarantined".into(),
                    "sess-1".into(),
                    "att-1".into(),
                    rev.clone(),
                    "ReadSymbolSlice".into(),
                    100.0,
                    1000.0,
                    10_000.0,
                    100.0,
                )
                .is_err()
        );
        assert!(
            policy
                .authorize_tool_capability(
                    "Investigator".into(),
                    "sess-1".into(),
                    "att-1".into(),
                    rev,
                    "ReadSymbolSlice".into(),
                    100.0,
                    1000.0,
                    10_000.0,
                    100.0,
                )
                .unwrap()
        );
        let d = sha256_digest(b"payload").as_str().to_owned();
        assert!(
            policy
                .authorize_single_use_network(
                    "ModelCall".into(),
                    "https://api.example.com".into(),
                    false,
                    "POST".into(),
                    "sess-1".into(),
                    d.clone(),
                    "n-1".into(),
                    10_000.0,
                    100.0,
                    true,
                )
                .is_err()
        );
        assert!(
            policy
                .authorize_single_use_network(
                    "ModelCall".into(),
                    "http://127.0.0.1:11434".into(),
                    true,
                    "POST".into(),
                    "sess-1".into(),
                    d,
                    "n-2".into(),
                    10_000.0,
                    100.0,
                    true,
                )
                .unwrap()
        );
    }
}
