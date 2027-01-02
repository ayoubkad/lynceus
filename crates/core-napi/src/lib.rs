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

    /// Lists immutable snapshot manifest entries without exposing raw host paths (§4.1).
    #[napi]
    pub fn list_manifest_entries(&self) -> Result<String> {
        self.inner.list_manifest_entries()
    }

    /// Returns inventory summary from the latest synchronized index snapshot.
    #[napi]
    pub fn get_index_inventory(&self) -> Result<String> {
        self.inner.get_index_inventory()
    }

    /// Executes deterministic 3-tier CVE target resolution against the pinned index (§4.2, W-E).
    #[napi]
    pub fn resolve_cve_targets(&mut self, advisory_json: String) -> Result<String> {
        self.inner.resolve_cve_targets(advisory_json)
    }

    /// Discovers AI-native dataflow candidates statically without executing target code (§4.2).
    #[napi]
    pub fn discover_ai_flows(&mut self) -> Result<String> {
        self.inner.discover_ai_flows()
    }

    /// Evaluates call-graph closure, path witnesses, 7-obligation coverage, and zero-token gate (§4.4).
    #[napi]
    pub fn evaluate_static_coverage(&mut self, input_json: String) -> Result<String> {
        self.inner.evaluate_static_coverage(input_json)
    }

    /// Resolves an opaque symbol handle to snapshot-relative metadata without exposing host paths.
    #[napi]
    pub fn lookup_symbol_location(&self, symbol_id: String) -> Result<String> {
        self.inner.lookup_symbol_location(symbol_id)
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

    /// Alias exposing `issueToolCapability` directly for tool-grant registration (F-C).
    #[napi]
    pub fn issue_tool_capability(&self, grant_json: String) -> Result<bool> {
        self.inner.issue_capability_grant(grant_json)
    }

    /// Reserves a conservative token upper bound and consumes one active step (X-04).
    #[napi]
    pub fn reserve_budget_tokens(&self, bound: u32, now_ms: f64) -> Result<String> {
        self.inner.reserve_budget_tokens(bound, now_ms)
    }

    /// Settles a token reservation ticket; omitting attested usage retains conservative reservation (X-04).
    #[napi]
    pub fn settle_budget_tokens(
        &self,
        ticket_id: String,
        attested_tokens: Option<u32>,
    ) -> Result<String> {
        self.inner.settle_budget_tokens(ticket_id, attested_tokens)
    }

    /// Consumes one step from the isolated closing envelope (§5.3, X-04).
    #[napi]
    pub fn consume_closing_step(&self) -> Result<String> {
        self.inner.consume_closing_step()
    }

    /// Initializes an Ed25519 operator keypair (`0600` on Unix) refusing overwrite (§11.1).
    #[napi]
    pub fn init_operator_key(&self, key_path: String, key_id: String) -> Result<String> {
        self.inner.init_operator_key(key_path, key_id)
    }

    /// Loads operator public key metadata after validating `0600` and non-symlink key file (§10.1).
    #[napi]
    pub fn load_operator_public_key(&self, key_path: String, key_id: String) -> Result<String> {
        self.inner.load_operator_public_key(key_path, key_id)
    }

    /// Creates a new attempt in `Queued` inside the SQLite WAL ledger (§6.1, §10.2).
    #[napi]
    pub fn create_attempt(
        &self,
        ledger_path: String,
        attempt_id: String,
        max_seal_retries: u32,
    ) -> Result<String> {
        self.inner
            .create_attempt(ledger_path, attempt_id, max_seal_retries)
    }

    /// Loads current attempt state projection and sealed-verdict presence.
    #[napi]
    pub fn load_attempt_state(&self, ledger_path: String, attempt_id: String) -> Result<String> {
        self.inner.load_attempt_state(ledger_path, attempt_id)
    }

    /// Applies an optimistic-concurrency FSM transition envelope atomically in SQLite (§6.2).
    #[napi]
    pub fn submit_transition(
        &self,
        ledger_path: String,
        envelope_json: String,
        guards_json: String,
    ) -> Result<String> {
        self.inner
            .submit_transition(ledger_path, envelope_json, guards_json)
    }

    /// Atomically validates, redacts, writes a CAS blob, and links it to `attempt_artifacts` pre-seal.
    #[napi]
    pub fn put_and_link_artifact(&self, request_json: String) -> Result<String> {
        self.inner.put_and_link_artifact(request_json)
    }

    /// Cleanly transitions a non-terminal attempt to `Aborted` via existing FSM transitions (§6.1–§6.2).
    /// Leaves `Finalized`, `Aborted`, and `PublicationBlocked` attempts untouched.
    #[napi]
    pub fn abort_attempt(
        &self,
        ledger_path: String,
        attempt_id: String,
        reason: String,
    ) -> Result<String> {
        self.inner.abort_attempt(ledger_path, attempt_id, reason)
    }

    /// Transitions a `Sealing` attempt cleanly to `PublicationBlocked` via
    /// `CompleteSealing(seal_commit_succeeded = false)` (§6.1).
    #[napi]
    pub fn block_publication(
        &self,
        ledger_path: String,
        attempt_id: String,
        reason: String,
    ) -> Result<String> {
        self.inner
            .block_publication(ledger_path, attempt_id, reason)
    }

    /// Runs the pure deterministic `core-policy` decision matrix (§8.1–§8.2).
    ///
    /// When both `ledger_path` and `cas_root` are supplied, verifies referenced fact artifacts
    /// exist in CAS and caches the base assessment write-once scoped to `(canonical_ledger_path, attempt_id)`.
    #[napi]
    pub fn evaluate_decision(
        &self,
        input_json: String,
        ledger_path: Option<String>,
        cas_root: Option<String>,
    ) -> Result<String> {
        self.inner
            .evaluate_decision(input_json, ledger_path, cas_root)
    }

    /// Returns the RFC 8785 JCS SHA-256 digest of the built-in dependency summary catalog (A3).
    #[napi]
    pub fn builtin_summaries_digest(&self) -> String {
        self.inner.builtin_summaries_digest()
    }

    /// Persists filtered CAS artifacts, freezes transition prefix, signs Ed25519 seal, and commits (§10.3).
    #[napi]
    pub fn seal_and_publish(&self, request_json: String) -> Result<String> {
        self.inner.seal_and_publish(request_json)
    }

    /// Reads back manifest and detached seal exclusively from a `Finalized` attempt (§1.2, §10.3).
    #[napi]
    pub fn load_sealed_bundle(
        &self,
        ledger_path: String,
        cas_root: String,
        attempt_id: String,
    ) -> Result<String> {
        self.inner
            .load_sealed_bundle(ledger_path, cas_root, attempt_id)
    }

    /// Runs deterministic crash recovery for an attempt per §10.4 (X-07).
    #[napi]
    pub fn recover_attempt(&self, request_json: String) -> Result<String> {
        self.inner.recover_attempt(request_json)
    }

    /// Persists an active sandbox container ID in the durable `sandbox_containers` table (X-09).
    #[napi]
    pub fn register_sandbox_container(
        &self,
        ledger_path: String,
        attempt_id: String,
        container_id: String,
        purpose: String,
        created_at_ms: f64,
    ) -> Result<bool> {
        self.inner.register_sandbox_container(
            ledger_path,
            attempt_id,
            container_id,
            purpose,
            created_at_ms,
        )
    }

    /// Lists all active sandbox containers persisted in the durable ledger (X-09).
    #[napi]
    pub fn list_active_sandbox_containers(&self, ledger_path: String) -> Result<String> {
        self.inner.list_active_sandbox_containers(ledger_path)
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

    /// Binds this `SandboxBridge` to the owned immutable snapshot root of an opened
    /// `RepoSessionBridge` so containers cannot mount paths outside that snapshot (§3.2, §7.1).
    #[napi]
    pub fn bind_session(&mut self, session: &RepoSessionBridge) -> Result<()> {
        self.inner.bind_session(&session.inner)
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

    /// Runs the hardened startup isolation canary against the local Docker daemon (§7.1, X-09).
    #[napi]
    pub fn run_isolation_canary(&mut self, request_json: String) -> Result<String> {
        self.inner.run_isolation_canary(request_json)
    }

    /// Executes a mitigation, reachability, or fix-comparison sandbox check (§7.1–§7.3).
    #[napi]
    pub fn run_sandbox_check(&mut self, request_json: String) -> Result<String> {
        self.inner.run_sandbox_check(request_json)
    }

    /// Returns the shell-free canonical Python 3 isolation canary argv vector as JSON (§7.1).
    #[napi]
    pub fn default_canary_argv(&self) -> Result<String> {
        self.inner.default_canary_argv()
    }

    /// Validates and previews a unified diff strictly against the bound immutable snapshot.
    #[napi]
    pub fn validate_and_apply_patch_preview(&self, request_json: String) -> Result<String> {
        self.inner.validate_and_apply_patch_preview(request_json)
    }

    /// Computes canonical SHA-256 test digest over argv AND referenced snapshot harness files (§7.3).
    #[napi]
    pub fn compute_test_command_digest(&self, argv_json: String) -> Result<String> {
        self.inner.compute_test_command_digest(argv_json)
    }

    /// Reconciles abandoned containers across process restarts using durable `sandbox_containers` (X-09).
    #[napi]
    pub fn reconcile_abandoned_containers(
        &mut self,
        ledger_path: String,
        now_ms: f64,
        docker_socket: Option<String>,
    ) -> Result<String> {
        self.inner
            .reconcile_abandoned_containers(ledger_path, now_ms, docker_socket)
    }
}

/// Pure bridge helper validating strict `PolicyGate` invariants without exposing raw keys/paths.
pub fn bridge_policy_gate_marker() -> impl PolicyGate {
    DefaultPolicyGate
}
