//! Safe Rust bridge implementation for `core-napi` (`#![deny(unsafe_code)]`).
//!
//! All hand-written state management, strict JSON parsing, policy gating, AST grounding
//! delegation, offline bundle verification, and Docker ping probing live here so
//! `unsafe_code = "deny"` holds strictly across every line of hand-written code (`F-18a`).

#![deny(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use core_intel::{
    AstGroundingValidator, AstSanitizer, CallGraph, CitationClaim, ExternalMcpPinStore,
    GroundingResult, IncrementalIndex, IndexSnapshot, Language, McpSchemaPinner, PathWitness,
    PinCheckStatus, RepoSession,
};
use core_policy::{
    ArtifactStore, AttemptId, Budgets, CapabilityGrant, CapabilityRequest, DefaultPolicyGate,
    FsArtifactStore, GitCommitSha, JcsValue, NetworkMethod, NonEmptyString, OpaqueSymbolId,
    Operation, PolicyGate, PolicySpec, PolicyVersion, Role, SafeJsonInt, SecretRedactor, SessionId,
    Sha256Digest, SingleUseAuth, SingleUseAuthRequest, SqliteLedgerStore, TrustLevel, TrustPolicy,
    VerificationExpectations, VerificationResult, parse_strict_json, sanitize_log,
    sanitize_markdown, sha256_digest, to_jcs_bytes, verify_bundle_offline,
};
use core_sandbox::{
    BollardContainerEngine, BreakerState, CircuitBreaker, ContainerEngine, HardenedContainerSpec,
    ResourceQuotas,
};
use napi::bindgen_prelude::{Error as NapiError, Result, Status};

pub(crate) const MAX_FFI_JSON_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_FFI_SLICE_BYTES: usize = 2 * 1024 * 1024;
const MAX_FFI_FULL_SOURCE_BYTES: usize = 16 * 1024 * 1024;

pub(crate) struct RepoSessionState {
    inner: RepoSession,
    // Kept strictly private on Rust side for external MCP pin store validation; never exposed.
    repo_root: PathBuf,
    // Latest synchronized index snapshot enabling strict AstGroundingValidator delegation.
    last_index: Option<IndexSnapshot>,
}

impl RepoSessionState {
    pub(crate) fn open_trusted_repo(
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
            last_index: None,
        })
    }

    pub(crate) fn session_id(&self) -> String {
        self.inner.session_id().as_str().to_owned()
    }

    pub(crate) fn repo_id(&self) -> String {
        self.inner.repo_id().as_str().to_owned()
    }

    pub(crate) fn repo_revision(&self) -> String {
        self.inner.repo_revision().as_str().to_owned()
    }

    pub(crate) fn base_tree_digest(&self) -> String {
        self.inner.base_tree_digest().as_str().to_owned()
    }

    pub(crate) fn read_bounded_slice(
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

    pub(crate) fn index_and_analyze(
        &mut self,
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
        self.last_index = Some(snap);
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn get_sanitized_view(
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
        let full_bytes = self
            .inner
            .read_file_bytes(&handle, MAX_FFI_FULL_SOURCE_BYTES)
            .map_err(to_napi_err)?;
        let slice = self
            .inner
            .read_bounded_slice(&handle, start_line as usize, end_line as usize, bounded)
            .map_err(to_napi_err)?;
        // Parse full-file CST so multiline comment/docstring sub-ranges remain masked (F-09).
        let view = AstSanitizer::sanitize_slice_in_full_source(language, &slice, &full_bytes)
            .map_err(to_napi_err)?;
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

    pub(crate) fn pin_mcp_tool(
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

    pub(crate) fn close(&mut self) {
        self.last_index = None;
        self.inner.close();
    }

    /// Delegates strictly to `core_intel::AstGroundingValidator::verify_citation` (F-04a).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_symbol_grounding(
        &self,
        revision_hex: String,
        symbol_id: String,
        start_line: u32,
        end_line: u32,
        candidate_path_symbol_ids: Vec<String>,
        is_mitigation_claim: bool,
        tracked_var: Option<String>,
        tracked_tainted_vars: Vec<String>,
    ) -> Result<String> {
        let Some(index) = self.last_index.as_ref() else {
            let mut obj = BTreeMap::new();
            obj.insert("verified".into(), JcsValue::Bool(false));
            obj.insert(
                "reason".into(),
                JcsValue::String("UnverifiedClaim: index_and_analyze has not run".into()),
            );
            return to_jcs_string(&JcsValue::Object(obj));
        };
        let rev = GitCommitSha::parse(revision_hex).map_err(to_napi_err)?;
        let sym = OpaqueSymbolId::parse(symbol_id).map_err(to_napi_err)?;
        let chain: Vec<OpaqueSymbolId> = candidate_path_symbol_ids
            .into_iter()
            .map(OpaqueSymbolId::parse)
            .collect::<std::result::Result<_, _>>()
            .map_err(to_napi_err)?;
        let path_witness = PathWitness {
            entry_symbol: String::new(),
            target_symbol: String::new(),
            edges: Vec::new(),
            symbol_chain: chain,
            is_feasible_static: true,
            over_approximated_reason: None,
        };
        let claim = CitationClaim {
            revision: rev,
            symbol_id: sym,
            start_line: start_line as usize,
            end_line: end_line as usize,
            edge: None,
            is_mitigation_claim,
            tracked_var,
        };
        let tracked_refs: Vec<&str> = tracked_tainted_vars.iter().map(String::as_str).collect();
        let outcome = AstGroundingValidator::verify_citation(
            &self.inner,
            index,
            &path_witness,
            &claim,
            &tracked_refs,
        );
        let mut obj = BTreeMap::new();
        match outcome {
            GroundingResult::Verified {
                connected_to_tainted_value,
                ..
            } => {
                obj.insert(
                    "connected_to_tainted_value".into(),
                    JcsValue::Bool(connected_to_tainted_value),
                );
                obj.insert("reason".into(), JcsValue::Null);
                obj.insert("verified".into(), JcsValue::Bool(true));
            }
            GroundingResult::UnverifiedClaim { reason } => {
                obj.insert("reason".into(), JcsValue::String(reason));
                obj.insert("verified".into(), JcsValue::Bool(false));
            }
        }
        to_jcs_string(&JcsValue::Object(obj))
    }
}

#[derive(Default)]
struct MutablePolicyState {
    grants: BTreeMap<String, CapabilityGrant>,
    outbound_auths: BTreeMap<String, SingleUseAuth>,
    consumed_nonces: BTreeSet<String>,
    budgets: Option<Budgets>,
}

/// Stateful host-side policy bridge holding issued grants, single-use auths, consumed nonces,
/// and cumulative budgets behind a `Mutex` so callers cannot self-issue or replay (F-04a).
#[derive(Default)]
pub(crate) struct PolicyEngineState {
    inner: Mutex<MutablePolicyState>,
}

impl PolicyEngineState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn redact_secrets(&self, raw_utf8: String, is_fix_diff: bool) -> Result<String> {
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

    pub(crate) fn sanitize_markdown_output(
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

    pub(crate) fn sanitize_log_output(&self, input: String, max_bytes: u32) -> Result<String> {
        let res = sanitize_log(&input, max_bytes as usize);
        let mut obj = BTreeMap::new();
        obj.insert("modified".into(), JcsValue::Bool(res.modified));
        obj.insert("text".into(), JcsValue::String(res.text));
        obj.insert("truncated".into(), JcsValue::Bool(res.truncated));
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn init_budget(
        &self,
        max_steps: u32,
        max_tokens: u32,
        deadline_ms: f64,
        closing_steps: u32,
    ) -> Result<bool> {
        let deadline = validate_safe_u64(deadline_ms)?;
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        st.budgets = Some(Budgets::new(
            u64::from(max_steps),
            u64::from(max_tokens),
            deadline,
            u64::from(closing_steps),
        ));
        Ok(true)
    }

    pub(crate) fn check_budget_step(&self, request_tokens: u32, now_ms: f64) -> Result<String> {
        let now = validate_safe_u64(now_ms)?;
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        let budgets = st.budgets.as_ref().ok_or_else(|| {
            NapiError::new(
                Status::GenericFailure,
                "budget not initialized; call initBudget first",
            )
        })?;
        // Clone so a rejected token reservation never leaves used_steps incremented.
        let mut candidate = budgets.clone();
        candidate.consume_step(now).map_err(to_napi_err)?;
        let _ = candidate
            .reserve_tokens(u64::from(request_tokens), now)
            .map_err(to_napi_err)?;
        let used_steps = candidate.used_steps();
        st.budgets = Some(candidate);
        let mut obj = BTreeMap::new();
        obj.insert("allowed".into(), JcsValue::Bool(true));
        obj.insert("used_steps".into(), safe_int(used_steps as i64)?);
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn issue_capability_grant(&self, grant_json: String) -> Result<bool> {
        let val =
            parse_strict_json(grant_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Object(map) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "grant_json must be a JSON object",
            ));
        };
        expect_exact_keys(
            &map,
            &[
                "grant_id",
                "session_id",
                "role",
                "attempt_id",
                "revision_hex",
                "operation",
                "max_read_limit",
                "expires_at_ms",
            ],
        )?;
        let grant_id = req_json_str(&map, "grant_id")?.to_owned();
        let grant = CapabilityGrant {
            session_id: SessionId::parse(req_json_str(&map, "session_id")?).map_err(to_napi_err)?,
            role: parse_role(req_json_str(&map, "role")?)?,
            attempt_id: AttemptId::parse(req_json_str(&map, "attempt_id")?).map_err(to_napi_err)?,
            revision: GitCommitSha::parse(req_json_str(&map, "revision_hex")?)
                .map_err(to_napi_err)?,
            operation: parse_operation(req_json_str(&map, "operation")?)?,
            max_read_limit: req_json_u64(&map, "max_read_limit")?,
            expires_at_ms: req_json_u64(&map, "expires_at_ms")?,
            revoked: false,
        };
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        if st.grants.contains_key(&grant_id) {
            return Err(NapiError::new(
                Status::InvalidArg,
                "grant_id already exists",
            ));
        }
        st.grants.insert(grant_id, grant);
        Ok(true)
    }

    pub(crate) fn revoke_capability_grant(&self, grant_id: String) -> Result<bool> {
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        if let Some(grant) = st.grants.get_mut(&grant_id) {
            grant.revoked = true;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn authorize_tool_capability(
        &self,
        grant_id: String,
        role: String,
        session_id: String,
        attempt_id: String,
        revision_hex: String,
        operation: String,
        requested_limit: f64,
        now_ms: f64,
    ) -> Result<bool> {
        let st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        let grant = st
            .grants
            .get(&grant_id)
            .ok_or_else(|| NapiError::new(Status::GenericFailure, "unknown capability grant_id"))?;
        let req = CapabilityRequest {
            session_id: SessionId::parse(session_id).map_err(to_napi_err)?,
            role: parse_role(&role)?,
            attempt_id: AttemptId::parse(attempt_id).map_err(to_napi_err)?,
            revision: GitCommitSha::parse(revision_hex).map_err(to_napi_err)?,
            operation: parse_operation(&operation)?,
            requested_read_limit: validate_safe_u64(requested_limit)?,
            now_ms: validate_safe_u64(now_ms)?,
        };
        DefaultPolicyGate
            .authorize_capability(grant, &req)
            .map_err(to_napi_err)?;
        Ok(true)
    }

    pub(crate) fn issue_single_use_network_auth(&self, auth_json: String) -> Result<bool> {
        let val =
            parse_strict_json(auth_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        let JcsValue::Object(map) = val else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "auth_json must be a JSON object",
            ));
        };
        expect_exact_keys(
            &map,
            &[
                "operation",
                "destination",
                "is_local_loopback",
                "method",
                "session_id",
                "payload_digest_hex",
                "nonce",
                "expires_at_ms",
            ],
        )?;
        let nonce_raw = req_json_str(&map, "nonce")?.to_owned();
        let auth = SingleUseAuth::issue(
            parse_operation(req_json_str(&map, "operation")?)?,
            NonEmptyString::parse(req_json_str(&map, "destination")?).map_err(to_napi_err)?,
            req_json_bool(&map, "is_local_loopback")?,
            parse_method(req_json_str(&map, "method")?)?,
            SessionId::parse(req_json_str(&map, "session_id")?).map_err(to_napi_err)?,
            Sha256Digest::parse(req_json_str(&map, "payload_digest_hex")?).map_err(to_napi_err)?,
            NonEmptyString::parse(nonce_raw.clone()).map_err(to_napi_err)?,
            req_json_u64(&map, "expires_at_ms")?,
        );
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        if st.outbound_auths.contains_key(&nonce_raw) || st.consumed_nonces.contains(&nonce_raw) {
            return Err(NapiError::new(
                Status::InvalidArg,
                "single-use auth nonce already issued or consumed",
            ));
        }
        st.outbound_auths.insert(nonce_raw, auth);
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn authorize_single_use_network(
        &self,
        operation: String,
        destination: String,
        method: String,
        session_id: String,
        payload_digest_hex: String,
        nonce: String,
        now_ms: f64,
        local_only: bool,
    ) -> Result<bool> {
        let mut st = self
            .inner
            .lock()
            .map_err(|_| NapiError::new(Status::GenericFailure, "policy state lock poisoned"))?;
        if st.consumed_nonces.contains(&nonce) {
            return Err(NapiError::new(
                Status::GenericFailure,
                "authorization denied: nonce already consumed",
            ));
        }
        let auth = st.outbound_auths.get_mut(&nonce).ok_or_else(|| {
            NapiError::new(
                Status::GenericFailure,
                "authorization denied: unissued single-use network nonce",
            )
        })?;
        let req = SingleUseAuthRequest {
            operation: parse_operation(&operation)?,
            destination: NonEmptyString::parse(destination).map_err(to_napi_err)?,
            method: parse_method(&method)?,
            session_id: SessionId::parse(session_id).map_err(to_napi_err)?,
            payload_digest: Sha256Digest::parse(payload_digest_hex).map_err(to_napi_err)?,
            nonce: NonEmptyString::parse(nonce.clone()).map_err(to_napi_err)?,
            now_ms: validate_safe_u64(now_ms)?,
        };
        DefaultPolicyGate
            .consume_outbound_auth(auth, &req, local_only)
            .map_err(to_napi_err)?;
        st.consumed_nonces.insert(nonce);
        Ok(true)
    }

    /// Verifies a sealed evidence bundle completely offline using a full caller-supplied
    /// `TrustPolicy` JSON (zero hardcoded `revocation_state_fresh` or `PolicySpec` defaults, F-04b).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_bundle_offline(
        &self,
        bundle_json: String,
        seal_json: String,
        trust_policy_json: String,
        artifacts_root: String,
        expected_attempt_id: String,
        expected_candidate_id: Option<String>,
        expected_revision: Option<String>,
        expected_bundle_digest_hex: Option<String>,
    ) -> Result<String> {
        let trust = parse_trust_policy_json(&trust_policy_json)?;
        let expectations = VerificationExpectations {
            expected_attempt_id: AttemptId::parse(expected_attempt_id).map_err(to_napi_err)?,
            expected_candidate_id: expected_candidate_id
                .map(core_policy::CandidateId::parse)
                .transpose()
                .map_err(to_napi_err)?,
            expected_repo_revision: expected_revision
                .map(GitCommitSha::parse)
                .transpose()
                .map_err(to_napi_err)?,
            expected_bundle_digest: expected_bundle_digest_hex
                .map(Sha256Digest::parse)
                .transpose()
                .map_err(to_napi_err)?,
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
                obj.insert("advisory".into(), JcsValue::Bool(decision.advisory));
                obj.insert(
                    "review_required".into(),
                    JcsValue::Bool(decision.review_required),
                );
                obj.insert(
                    "rule_id".into(),
                    JcsValue::String(decision.decision_rule_id.as_str().to_owned()),
                );
                obj.insert("valid".into(), JcsValue::Bool(true));
                obj.insert(
                    "verdict".into(),
                    JcsValue::String(format!("{:?}", decision.verdict)),
                );
            }
            VerificationResult::InvalidEvidence(reason) => {
                obj.insert("reason".into(), JcsValue::String(format!("{reason:?}")));
                obj.insert("valid".into(), JcsValue::Bool(false));
            }
        }
        to_jcs_string(&JcsValue::Object(obj))
    }

    pub(crate) fn canonical_jcs_sha256(&self, raw_json: String) -> Result<String> {
        let val =
            parse_strict_json(raw_json.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
        Ok(sha256_digest(&to_jcs_bytes(&val)).as_str().to_owned())
    }

    pub(crate) fn verify_ledger_ready(&self, ledger_path: String) -> Result<bool> {
        let _ledger = SqliteLedgerStore::open(Path::new(&ledger_path)).map_err(to_napi_err)?;
        Ok(true)
    }

    pub(crate) fn verify_cas_artifact(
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
}

pub(crate) struct SandboxState {
    breaker: CircuitBreaker,
}

impl SandboxState {
    pub(crate) fn new(failure_threshold: u32, cooldown_ms: f64) -> Result<Self> {
        let cd = validate_safe_u64(cooldown_ms)?;
        let breaker = CircuitBreaker::new(failure_threshold, cd).map_err(to_napi_err)?;
        Ok(Self { breaker })
    }

    pub(crate) fn circuit_breaker_status(&self) -> Result<String> {
        let state = match self.breaker.state() {
            BreakerState::Closed => "Closed",
            BreakerState::Open { .. } => "Open",
            BreakerState::HalfOpen { .. } => "HalfOpen",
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

    pub(crate) fn validate_container_spec_json(&self, spec_json: String) -> Result<bool> {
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
        let sess_id = SessionId::parse(req_json_str(&map, "session_id")?).map_err(to_napi_err)?;
        let att_id = AttemptId::parse(req_json_str(&map, "attempt_id")?).map_err(to_napi_err)?;
        let purpose = req_json_str(&map, "purpose")?;
        let spec = HardenedContainerSpec::build(
            image,
            argv_arr,
            uid,
            gid,
            Path::new(repo_ro),
            ResourceQuotas::default_p0(),
            BTreeMap::new(),
            &sess_id,
            &att_id,
            purpose,
        )
        .map_err(to_napi_err)?;
        let _ = BollardContainerEngine::build_create_body(&spec).map_err(to_napi_err)?;
        Ok(true)
    }

    /// Actively pings the local Docker daemon via `ContainerEngine::daemon_id` (F-04b).
    pub(crate) fn probe_docker_daemon(&mut self, now_ms: f64) -> Result<String> {
        let now = validate_safe_u64(now_ms)?;
        let engine = match BollardContainerEngine::connect_local() {
            Ok(e) => e,
            Err(err) => {
                self.breaker.record_error(&err, now);
                return Err(to_napi_err(err));
            }
        };
        self.ping_engine(&engine, now)
    }

    #[cfg(all(test, unix))]
    fn probe_docker_socket(&mut self, socket_path: &str, now_ms: u64) -> Result<String> {
        let engine = match BollardContainerEngine::connect_unix(socket_path) {
            Ok(e) => e,
            Err(err) => {
                self.breaker.record_error(&err, now_ms);
                return Err(to_napi_err(err));
            }
        };
        self.ping_engine(&engine, now_ms)
    }

    fn ping_engine(&mut self, engine: &dyn ContainerEngine, now_ms: u64) -> Result<String> {
        match engine.daemon_id() {
            Ok(_id) => {
                self.breaker.record_success();
                self.circuit_breaker_status()
            }
            Err(err) => {
                self.breaker.record_error(&err, now_ms);
                Err(to_napi_err(err))
            }
        }
    }
}

fn parse_trust_policy_json(raw: &str) -> Result<TrustPolicy> {
    let val = parse_strict_json(raw.as_bytes(), MAX_FFI_JSON_BYTES).map_err(to_napi_err)?;
    let JcsValue::Object(map) = val else {
        return Err(NapiError::new(
            Status::InvalidArg,
            "trust_policy_json must be a JSON object",
        ));
    };
    expect_exact_keys(
        &map,
        &[
            "allowed_keys",
            "revoked_key_ids",
            "trusted_policies",
            "max_manifest_bytes",
            "max_seal_bytes",
            "max_artifact_bytes",
            "revocation_state_fresh",
        ],
    )?;

    let JcsValue::Object(pk_map) = map.get("allowed_keys").ok_or_else(|| {
        NapiError::new(Status::InvalidArg, "missing required field 'allowed_keys'")
    })?
    else {
        return Err(NapiError::new(
            Status::InvalidArg,
            "allowed_keys must be a JSON object",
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
        let key_id = NonEmptyString::parse(kid.clone()).map_err(to_napi_err)?;
        allowed_keys.insert(key_id, decode_32_byte_hex(hex_str)?);
    }

    let JcsValue::Array(rev_arr) = map.get("revoked_key_ids").ok_or_else(|| {
        NapiError::new(
            Status::InvalidArg,
            "missing required field 'revoked_key_ids'",
        )
    })?
    else {
        return Err(NapiError::new(
            Status::InvalidArg,
            "revoked_key_ids must be an array",
        ));
    };
    let mut revoked_key_ids = BTreeSet::new();
    for item in rev_arr {
        let JcsValue::String(s) = item else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "revoked_key_ids entries must be strings",
            ));
        };
        revoked_key_ids.insert(NonEmptyString::parse(s.clone()).map_err(to_napi_err)?);
    }

    let JcsValue::Array(pol_arr) = map.get("trusted_policies").ok_or_else(|| {
        NapiError::new(
            Status::InvalidArg,
            "missing required field 'trusted_policies'",
        )
    })?
    else {
        return Err(NapiError::new(
            Status::InvalidArg,
            "trusted_policies must be an array",
        ));
    };
    let mut trusted_policies = BTreeMap::new();
    for item in pol_arr {
        let JcsValue::Object(pm) = item else {
            return Err(NapiError::new(
                Status::InvalidArg,
                "trusted_policies entries must be objects",
            ));
        };
        expect_exact_keys(
            pm,
            &[
                "version",
                "digest",
                "max_seal_retries",
                "allow_unverified_guidance_tier3",
                "is_watch_mode",
            ],
        )?;
        let version = PolicyVersion::parse(req_json_str(pm, "version")?).map_err(to_napi_err)?;
        let digest = Sha256Digest::parse(req_json_str(pm, "digest")?).map_err(to_napi_err)?;
        let max_seal_retries = u32::try_from(req_json_u64(pm, "max_seal_retries")?)
            .map_err(|_| NapiError::new(Status::InvalidArg, "invalid max_seal_retries"))?;
        let spec = PolicySpec {
            version: version.clone(),
            digest: digest.clone(),
            max_seal_retries,
            allow_unverified_guidance_tier3: req_json_bool(pm, "allow_unverified_guidance_tier3")?,
            is_watch_mode: req_json_bool(pm, "is_watch_mode")?,
        };
        trusted_policies.insert((version, digest), spec);
    }

    let max_manifest_bytes = usize::try_from(req_json_u64(&map, "max_manifest_bytes")?)
        .map_err(|_| NapiError::new(Status::InvalidArg, "invalid max_manifest_bytes"))?;
    let max_seal_bytes = usize::try_from(req_json_u64(&map, "max_seal_bytes")?)
        .map_err(|_| NapiError::new(Status::InvalidArg, "invalid max_seal_bytes"))?;
    let max_artifact_bytes = usize::try_from(req_json_u64(&map, "max_artifact_bytes")?)
        .map_err(|_| NapiError::new(Status::InvalidArg, "invalid max_artifact_bytes"))?;
    let revocation_state_fresh = req_json_bool(&map, "revocation_state_fresh")?;

    Ok(TrustPolicy {
        allowed_keys,
        revoked_key_ids,
        trusted_policies,
        max_manifest_bytes,
        max_seal_bytes,
        max_artifact_bytes,
        revocation_state_fresh,
    })
}

fn expect_exact_keys(map: &BTreeMap<String, JcsValue>, required: &[&str]) -> Result<()> {
    for &key in required {
        if !map.contains_key(key) {
            return Err(NapiError::new(
                Status::InvalidArg,
                format!("missing required field '{key}'"),
            ));
        }
    }
    for key in map.keys() {
        if !required.contains(&key.as_str()) {
            return Err(NapiError::new(
                Status::InvalidArg,
                format!("unknown field '{key}'"),
            ));
        }
    }
    Ok(())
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

fn req_json_u64(map: &BTreeMap<String, JcsValue>, key: &str) -> Result<u64> {
    let n = req_json_int(map, key)?;
    u64::try_from(n)
        .map_err(|_| NapiError::new(Status::InvalidArg, format!("field '{key}' must be >= 0")))
}

fn req_json_bool(map: &BTreeMap<String, JcsValue>, key: &str) -> Result<bool> {
    match map.get(key) {
        Some(JcsValue::Bool(b)) => Ok(*b),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("missing or non-boolean field '{key}'"),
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

fn parse_role(raw: &str) -> Result<Role> {
    match raw {
        "quarantined" | "Quarantined" => Ok(Role::Quarantined),
        "investigator" | "Investigator" => Ok(Role::Investigator),
        "skeptic" | "Skeptic" => Ok(Role::Skeptic),
        "patch_generator" | "PatchGenerator" => Ok(Role::PatchGenerator),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("unknown role '{raw}'"),
        )),
    }
}

fn parse_operation(raw: &str) -> Result<Operation> {
    match raw {
        "ReadSymbolSlice" => Ok(Operation::ReadSymbolSlice),
        "ProposeHypothesis" => Ok(Operation::ProposeHypothesis),
        "ProposeObjection" => Ok(Operation::ProposeObjection),
        "ProposePatch" => Ok(Operation::ProposePatch),
        "ModelCall" => Ok(Operation::ModelCall),
        "IntelFetch" => Ok(Operation::IntelFetch),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            format!("unknown operation '{raw}'"),
        )),
    }
}

fn parse_method(raw: &str) -> Result<NetworkMethod> {
    match raw {
        "GET" => Ok(NetworkMethod::Get),
        "POST" => Ok(NetworkMethod::Post),
        _ => Err(NapiError::new(
            Status::InvalidArg,
            "method must be 'GET' or 'POST'",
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
    fn bridge_delegates_jcs_redaction_sanitization_stateful_policy_and_probe() {
        let policy = PolicyEngineState::new();
        let d1 = policy
            .canonical_jcs_sha256(r#"{"b":1,"a":2}"#.into())
            .unwrap();
        let d2 = policy
            .canonical_jcs_sha256(r#"{"a":2,"b":1}"#.into())
            .unwrap();
        assert_eq!(d1, d2);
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

        // Stateful budget accumulation prevents resetting used_steps.
        assert!(policy.check_budget_step(100, 100.0).is_err());
        assert!(policy.init_budget(2, 1000, 10_000.0, 2).unwrap());
        assert!(policy.check_budget_step(600, 100.0).is_ok());
        assert!(policy.check_budget_step(500, 100.0).is_err());
        assert!(policy.check_budget_step(100, 100.0).is_ok());
        assert!(policy.check_budget_step(10, 100.0).is_err());

        // Capability grants must be pre-issued and respect revocation and Quarantined denial.
        let rev = "a".repeat(40);
        assert!(
            policy
                .authorize_tool_capability(
                    "unissued".into(),
                    "Investigator".into(),
                    "sess-1".into(),
                    "att-1".into(),
                    rev.clone(),
                    "ReadSymbolSlice".into(),
                    100.0,
                    100.0,
                )
                .is_err()
        );
        let q_grant = format!(
            r#"{{"grant_id":"g-q","session_id":"sess-1","role":"Quarantined","attempt_id":"att-1","revision_hex":"{rev}","operation":"ReadSymbolSlice","max_read_limit":1000,"expires_at_ms":10000}}"#
        );
        assert!(policy.issue_capability_grant(q_grant).unwrap());
        assert!(
            policy
                .authorize_tool_capability(
                    "g-q".into(),
                    "Quarantined".into(),
                    "sess-1".into(),
                    "att-1".into(),
                    rev.clone(),
                    "ReadSymbolSlice".into(),
                    100.0,
                    100.0,
                )
                .is_err()
        );
        let ok_grant = format!(
            r#"{{"grant_id":"g-ok","session_id":"sess-1","role":"Investigator","attempt_id":"att-1","revision_hex":"{rev}","operation":"ReadSymbolSlice","max_read_limit":1000,"expires_at_ms":10000}}"#
        );
        assert!(policy.issue_capability_grant(ok_grant).unwrap());
        assert!(
            policy
                .authorize_tool_capability(
                    "g-ok".into(),
                    "Investigator".into(),
                    "sess-1".into(),
                    "att-1".into(),
                    rev.clone(),
                    "ReadSymbolSlice".into(),
                    100.0,
                    100.0,
                )
                .unwrap()
        );
        assert!(policy.revoke_capability_grant("g-ok".into()).unwrap());
        assert!(
            policy
                .authorize_tool_capability(
                    "g-ok".into(),
                    "Investigator".into(),
                    "sess-1".into(),
                    "att-1".into(),
                    rev,
                    "ReadSymbolSlice".into(),
                    100.0,
                    100.0,
                )
                .is_err()
        );

        // Single-use outbound auth: unissued fails, remote in local-only fails, replay fails.
        let payload_dg = sha256_digest(b"payload").as_str().to_owned();
        assert!(
            policy
                .authorize_single_use_network(
                    "ModelCall".into(),
                    "http://127.0.0.1:11434".into(),
                    "POST".into(),
                    "sess-1".into(),
                    payload_dg.clone(),
                    "n-missing".into(),
                    100.0,
                    true,
                )
                .is_err()
        );
        let remote_auth = format!(
            r#"{{"operation":"ModelCall","destination":"https://api.example.com","is_local_loopback":false,"method":"POST","session_id":"sess-1","payload_digest_hex":"{payload_dg}","nonce":"n-rem","expires_at_ms":10000}}"#
        );
        assert!(policy.issue_single_use_network_auth(remote_auth).unwrap());
        assert!(
            policy
                .authorize_single_use_network(
                    "ModelCall".into(),
                    "https://api.example.com".into(),
                    "POST".into(),
                    "sess-1".into(),
                    payload_dg.clone(),
                    "n-rem".into(),
                    100.0,
                    true,
                )
                .is_err()
        );
        let local_auth = format!(
            r#"{{"operation":"ModelCall","destination":"http://127.0.0.1:11434","is_local_loopback":true,"method":"POST","session_id":"sess-1","payload_digest_hex":"{payload_dg}","nonce":"n-loc","expires_at_ms":10000}}"#
        );
        assert!(policy.issue_single_use_network_auth(local_auth).unwrap());
        assert!(
            policy
                .authorize_single_use_network(
                    "ModelCall".into(),
                    "http://127.0.0.1:11434".into(),
                    "POST".into(),
                    "sess-1".into(),
                    payload_dg.clone(),
                    "n-loc".into(),
                    100.0,
                    true,
                )
                .unwrap()
        );
        // Replay MUST fail.
        assert!(
            policy
                .authorize_single_use_network(
                    "ModelCall".into(),
                    "http://127.0.0.1:11434".into(),
                    "POST".into(),
                    "sess-1".into(),
                    payload_dg,
                    "n-loc".into(),
                    100.0,
                    true,
                )
                .is_err()
        );

        // Full TrustPolicy JSON rejects missing revocation_state_fresh.
        assert!(
            parse_trust_policy_json(
                r#"{"allowed_keys":{},"revoked_key_ids":[],"trusted_policies":[],"max_manifest_bytes":1024,"max_seal_bytes":1024,"max_artifact_bytes":1024}"#
            )
            .is_err()
        );

        // Sandbox validation & unreachable Docker socket ping failure.
        let mut sb = SandboxState::new(3, 5000.0).unwrap();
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

        #[cfg(unix)]
        {
            assert!(
                sb.probe_docker_socket("/nonexistent/lynceus-missing-docker.sock", 100)
                    .is_err()
            );
            assert!(sb.breaker.consecutive_failures() >= 1);
        }
    }
}
