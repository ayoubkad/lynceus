//! Thin `napi-rs` export layer (`docs/Architecture.md` v3.1 §2, §3.1–§3.2).
//!
//! All hand-written bridge logic lives in [`bridge`] under `#![deny(unsafe_code)]`.
//! This file contains strictly the thin `#[napi]` macro glue whose expansions emit
//! `extern "C"` FFI stubs (`F-18a`).

#![allow(unsafe_code)] // Strictly scoped to `#[napi]` proc-macro expansions; `bridge.rs` enforces `#![deny(unsafe_code)]`.

mod bridge;

use bridge::{PolicyEngineState, RepoSessionState, SandboxState};
use core_policy::{DefaultPolicyGate, PolicyGate};
use napi::bindgen_prelude::Result;
use napi_derive::napi;

/// Opaque session bridge exposing `RepoSession.openTrustedRepo(...)` to `packages/cli` only (§3.2).
#[napi]
pub struct RepoSessionBridge {
    inner: RepoSessionState,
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
        Ok(Self {
            inner: RepoSessionState::open_trusted_repo(repo_root, revision, snapshot_root)?,
        })
    }

    /// Returns the opaque session identifier.
    #[napi(getter)]
    pub fn session_id(&self) -> String {
        self.inner.session_id()
    }

    /// Returns the logical repository ID (hash-derived; never exposes host path).
    #[napi(getter)]
    pub fn repo_id(&self) -> String {
        self.inner.repo_id()
    }

    /// Returns the pinned immutable Git commit SHA.
    #[napi(getter)]
    pub fn repo_revision(&self) -> String {
        self.inner.repo_revision()
    }

    /// Returns the canonical SHA-256 `base_tree_digest`.
    #[napi(getter)]
    pub fn base_tree_digest(&self) -> String {
        self.inner.base_tree_digest()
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
        self.inner
            .read_bounded_slice(logical_path, start_line, end_line, max_bytes)
    }

    /// Synchronizes the incremental per-repo SQLite index and builds call-graph closure metadata.
    #[napi]
    pub fn index_and_analyze(
        &mut self,
        state_root: String,
        summaries_digest_hex: String,
    ) -> Result<String> {
        self.inner
            .index_and_analyze(state_root, summaries_digest_hex)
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
        self.inner
            .get_sanitized_view(logical_path, start_line, end_line, max_bytes)
    }

    /// Verifies an MCP `2025-11-25` tool declaration against an external pin store outside
    /// the target repository (§4.2, X-05).
    #[napi]
    pub fn pin_mcp_tool(
        &self,
        pin_store_path: String,
        raw_declaration_json: String,
    ) -> Result<String> {
        self.inner
            .pin_mcp_tool(pin_store_path, raw_declaration_json)
    }

    /// Invalidates all capability handles and cleans up the owned read-only snapshot dir.
    #[napi]
    pub fn close(&mut self) {
        self.inner.close();
    }

    /// Verifies an opaque symbol citation via `core_intel::AstGroundingValidator` (`M-H`, `X-02`).
    #[allow(clippy::too_many_arguments)]
    #[napi]
    pub fn verify_symbol_grounding(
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
        self.inner.verify_symbol_grounding(
            revision_hex,
            symbol_id,
            start_line,
            end_line,
            candidate_path_symbol_ids,
            is_mitigation_claim,
            tracked_var,
            tracked_tainted_vars,
        )
    }
}

/// Stateful bridge exposing `core-policy` grants, single-use network auths, budgets,
/// redaction, sanitization, strict JCS verification, and offline `verify-bundle` replay.
#[derive(Default)]
#[napi]
pub struct PolicyEngineBridge {
    inner: PolicyEngineState,
}

#[napi]
impl PolicyEngineBridge {
    /// Creates a new stateful `PolicyEngineBridge` handle.
    #[napi(constructor)]
    pub fn new() -> Self {
        Self {
            inner: PolicyEngineState::new(),
        }
    }

    /// Redacts secrets via `core_policy::SecretRedactor` preserving distinct raw/redacted digests.
    #[napi]
    pub fn redact_secrets(&self, raw_utf8: String, is_fix_diff: bool) -> Result<String> {
        self.inner.redact_secrets(raw_utf8, is_fix_diff)
    }

    /// Sanitizes untrusted Markdown projection text against an explicit host allowlist (X-15).
    #[napi]
    pub fn sanitize_markdown_output(
        &self,
        input: String,
        allowed_hosts: Vec<String>,
        max_bytes: u32,
    ) -> Result<String> {
        self.inner
            .sanitize_markdown_output(input, allowed_hosts, max_bytes)
    }

    /// Sanitizes untrusted structured log/trace text stripping control/ANSI/bidi chars (X-15).
    #[napi]
    pub fn sanitize_log_output(&self, input: String, max_bytes: u32) -> Result<String> {
        self.inner.sanitize_log_output(input, max_bytes)
    }

    /// Initializes the stateful `core_policy::Budgets` tracker for this bridge instance (X-04).
    #[napi]
    pub fn init_budget(
        &self,
        max_steps: u32,
        max_tokens: u32,
        deadline_ms: f64,
        closing_steps: u32,
    ) -> Result<bool> {
        self.inner
            .init_budget(max_steps, max_tokens, deadline_ms, closing_steps)
    }

    /// Consumes one step and reserves tokens cumulatively on the active `Budgets` instance (X-04).
    #[napi]
    pub fn check_budget_step(&self, request_tokens: u32, now_ms: f64) -> Result<String> {
        self.inner.check_budget_step(request_tokens, now_ms)
    }

    /// Registers a host-issued capability grant on the bridge (cannot be self-issued at call time).
    #[napi]
    pub fn issue_capability_grant(&self, grant_json: String) -> Result<bool> {
        self.inner.issue_capability_grant(grant_json)
    }

    /// Revokes a previously issued capability grant.
    #[napi]
    pub fn revoke_capability_grant(&self, grant_id: String) -> Result<bool> {
        self.inner.revoke_capability_grant(grant_id)
    }

    /// Authorizes a tool/read capability against a pre-issued grant (denies `Quarantined`, F-C).
    #[allow(clippy::too_many_arguments)]
    #[napi]
    pub fn authorize_tool_capability(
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
        self.inner.authorize_tool_capability(
            grant_id,
            role,
            session_id,
            attempt_id,
            revision_hex,
            operation,
            requested_limit,
            now_ms,
        )
    }

    /// Registers a single-use outbound network authorization nonce on the bridge (§3.3, F-D).
    #[napi]
    pub fn issue_single_use_network_auth(&self, auth_json: String) -> Result<bool> {
        self.inner.issue_single_use_network_auth(auth_json)
    }

    /// Consumes a previously issued single-use outbound network authorization honoring `--local-only`.
    #[allow(clippy::too_many_arguments)]
    #[napi]
    pub fn authorize_single_use_network(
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
        self.inner.authorize_single_use_network(
            operation,
            destination,
            method,
            session_id,
            payload_digest_hex,
            nonce,
            now_ms,
            local_only,
        )
    }

    /// Verifies a sealed evidence bundle completely offline against a full caller `TrustPolicy` JSON (§9.3).
    #[allow(clippy::too_many_arguments)]
    #[napi]
    pub fn verify_bundle_offline(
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
        self.inner.verify_bundle_offline(
            bundle_json,
            seal_json,
            trust_policy_json,
            artifacts_root,
            expected_attempt_id,
            expected_candidate_id,
            expected_revision,
            expected_bundle_digest_hex,
        )
    }

    /// Computes canonical SHA-256 over strictly parsed RFC 8785 JCS JSON (rejects floats/duplicates).
    #[napi]
    pub fn canonical_jcs_sha256(&self, raw_json: String) -> Result<String> {
        self.inner.canonical_jcs_sha256(raw_json)
    }

    /// Opens a local SQLite WAL ledger and verifies durability pragmas are active.
    #[napi]
    pub fn verify_ledger_ready(&self, ledger_path: String) -> Result<bool> {
        self.inner.verify_ledger_ready(ledger_path)
    }

    /// Confirms an existing `ArtifactStore` blob matches length and SHA-256 digest.
    #[napi]
    pub fn verify_cas_artifact(
        &self,
        cas_root: String,
        digest_hex: String,
        expected_len: f64,
    ) -> Result<bool> {
        self.inner
            .verify_cas_artifact(cas_root, digest_hex, expected_len)
    }
}

/// Thin bridge over `core-sandbox` exposing circuit breaker status, spec validation, and active Docker ping.
#[napi]
pub struct SandboxBridge {
    inner: SandboxState,
}

#[napi]
impl SandboxBridge {
    /// Creates a `SandboxBridge` with an in-memory Circuit Breaker scoped to this invocation.
    #[napi(constructor)]
    pub fn new(failure_threshold: u32, cooldown_ms: f64) -> Result<Self> {
        Ok(Self {
            inner: SandboxState::new(failure_threshold, cooldown_ms)?,
        })
    }

    /// Returns the current in-memory Circuit Breaker status as canonical JSON.
    #[napi]
    pub fn circuit_breaker_status(&self) -> Result<String> {
        self.inner.circuit_breaker_status()
    }

    /// Validates a hardened container spec JSON against all §7.1 invariants without touching Docker.
    #[napi]
    pub fn validate_container_spec_json(&self, spec_json: String) -> Result<bool> {
        self.inner.validate_container_spec_json(spec_json)
    }

    /// Actively pings the local Docker daemon via `core-sandbox` (fails closed when unavailable).
    #[napi]
    pub fn probe_docker_daemon(&mut self, now_ms: f64) -> Result<String> {
        self.inner.probe_docker_daemon(now_ms)
    }
}

/// Pure bridge helper validating strict `PolicyGate` invariants without exposing raw keys/paths.
pub fn bridge_policy_gate_marker() -> impl PolicyGate {
    DefaultPolicyGate
}
