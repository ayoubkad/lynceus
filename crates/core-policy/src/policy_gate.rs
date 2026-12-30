//! Capability grants, single-use egress authorizations, and hard budgets (`docs/Architecture.md` §3.2–3.3, §5.3).

use crate::error::PolicyError;
use crate::types::{AttemptId, GitCommitSha, NonEmptyString, Role, SessionId, Sha256Digest};

/// Operations gated by Rust capabilities (§3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation {
    /// Read a bounded slice of an opaque symbol.
    ReadSymbolSlice,
    /// Submit an investigative hypothesis with AST anchors.
    ProposeHypothesis,
    /// Submit a skeptic objection referencing validated anchors.
    ProposeObjection,
    /// Propose a bounded patch diff against the base revision.
    ProposePatch,
    /// Request an authorized outbound LLM call.
    ModelCall,
    /// Request an authorized intel import call (SARIF/OSV/GHSA).
    IntelFetch,
}

/// HTTP methods permitted by a [`SingleUseAuth`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkMethod {
    /// HTTP GET.
    Get,
    /// HTTP POST.
    Post,
}

/// Capability grant issued by Rust and bound to a session, role, attempt, and revision (§3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityGrant {
    /// Bound session identifier.
    pub session_id: SessionId,
    /// Bound role (`Quarantined` cannot hold executable/tool grants).
    pub role: Role,
    /// Bound attempt identifier.
    pub attempt_id: AttemptId,
    /// Bound immutable Git commit revision.
    pub revision: GitCommitSha,
    /// Permitted operation.
    pub operation: Operation,
    /// Maximum read units/bytes allowed per call.
    pub max_read_limit: u64,
    /// Expiry timestamp in monotonic milliseconds supplied by caller.
    pub expires_at_ms: u64,
    /// Whether this capability was revoked (e.g., on session close).
    pub revoked: bool,
}

/// Request checked against a [`CapabilityGrant`] (F-C).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityRequest {
    /// Session presenting the capability.
    pub session_id: SessionId,
    /// Role presenting the capability.
    pub role: Role,
    /// Attempt being operated on.
    pub attempt_id: AttemptId,
    /// Revision being accessed.
    pub revision: GitCommitSha,
    /// Requested operation.
    pub operation: Operation,
    /// Requested read size.
    pub requested_read_limit: u64,
    /// Caller-supplied monotonic timestamp (keeps `core-policy` pure).
    pub now_ms: u64,
}

/// Single-use authorization binding outbound payload digest, destination, and nonce (§3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleUseAuth {
    /// Authorized operation.
    pub operation: Operation,
    /// Operator-configured destination identifier.
    pub destination: NonEmptyString,
    /// Whether this destination is on approved local loopback (`--local-only` compliance).
    pub is_local_loopback: bool,
    /// Authorized HTTP method.
    pub method: NetworkMethod,
    /// Bound session identifier.
    pub session_id: SessionId,
    /// SHA-256 digest of the redacted outbound payload.
    pub payload_digest: Sha256Digest,
    /// Unique nonce preventing replay.
    pub nonce: NonEmptyString,
    /// Expiry in monotonic milliseconds.
    pub expires_at_ms: u64,
    /// Atomic consumption marker.
    consumed: bool,
}

impl SingleUseAuth {
    /// Issues a fresh unconsumed single-use authorization.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit binding fields mirror §3.3 contract"
    )]
    pub fn issue(
        operation: Operation,
        destination: NonEmptyString,
        is_local_loopback: bool,
        method: NetworkMethod,
        session_id: SessionId,
        payload_digest: Sha256Digest,
        nonce: NonEmptyString,
        expires_at_ms: u64,
    ) -> Self {
        Self {
            operation,
            destination,
            is_local_loopback,
            method,
            session_id,
            payload_digest,
            nonce,
            expires_at_ms,
            consumed: false,
        }
    }

    /// Returns `true` if this authorization has already been consumed.
    pub const fn is_consumed(&self) -> bool {
        self.consumed
    }

    /// Marks the authorization consumed after verifying request bindings and `--local-only`.
    pub fn consume(
        &mut self,
        request: &SingleUseAuthRequest,
        local_only: bool,
    ) -> Result<(), PolicyError> {
        if self.consumed {
            return Err(PolicyError::AuthorizationDenied(
                "authorization already consumed",
            ));
        }
        if request.now_ms >= self.expires_at_ms {
            return Err(PolicyError::AuthorizationDenied("authorization expired"));
        }
        if local_only && !self.is_local_loopback {
            return Err(PolicyError::AuthorizationDenied(
                "remote destination blocked by --local-only",
            ));
        }
        if request.operation != self.operation
            || request.destination != self.destination
            || request.method != self.method
            || request.session_id != self.session_id
            || request.payload_digest != self.payload_digest
            || request.nonce != self.nonce
        {
            return Err(PolicyError::AuthorizationDenied(
                "authorization binding mismatch",
            ));
        }
        self.consumed = true;
        Ok(())
    }
}

/// Request parameters validated atomically when consuming a [`SingleUseAuth`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleUseAuthRequest {
    /// Requested operation.
    pub operation: Operation,
    /// Destination identifier.
    pub destination: NonEmptyString,
    /// HTTP method.
    pub method: NetworkMethod,
    /// Active session ID.
    pub session_id: SessionId,
    /// SHA-256 digest of redacted payload bytes.
    pub payload_digest: Sha256Digest,
    /// Nonce.
    pub nonce: NonEmptyString,
    /// Monotonic timestamp supplied by caller.
    pub now_ms: u64,
}

/// Conservative token reservation ticket settled once attested usage arrives (§5.3, X-04).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenReservation {
    reserved: u64,
    settled: bool,
}

impl TokenReservation {
    /// Reserved token ceiling held until settlement.
    pub const fn reserved(self) -> u64 {
        self.reserved
    }
}

/// Hard per-attempt budgets plus an isolated closing envelope without model calls (§5.3, X-04).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Budgets {
    max_steps: u64,
    used_steps: u64,
    max_tokens: u64,
    committed_tokens: u64,
    reserved_tokens: u64,
    deadline_ms: u64,
    closing_envelope_steps: u64,
    used_closing_steps: u64,
}

impl Budgets {
    /// Creates budgets with explicit caps and an isolated closing envelope.
    pub const fn new(
        max_steps: u64,
        max_tokens: u64,
        deadline_ms: u64,
        closing_envelope_steps: u64,
    ) -> Self {
        Self {
            max_steps,
            used_steps: 0,
            max_tokens,
            committed_tokens: 0,
            reserved_tokens: 0,
            deadline_ms,
            closing_envelope_steps,
            used_closing_steps: 0,
        }
    }

    /// Consumes one active work step before launching work, enforcing deadline and cap.
    pub fn consume_step(&mut self, now_ms: u64) -> Result<(), PolicyError> {
        if now_ms >= self.deadline_ms {
            return Err(PolicyError::BudgetExhausted("wall-clock deadline exceeded"));
        }
        if self.used_steps >= self.max_steps {
            return Err(PolicyError::BudgetExhausted("max_steps reached"));
        }
        self.used_steps += 1;
        Ok(())
    }

    /// Reserves a conservative token upper bound before launching a concurrent model call.
    pub fn reserve_tokens(
        &mut self,
        bound: u64,
        now_ms: u64,
    ) -> Result<TokenReservation, PolicyError> {
        if now_ms >= self.deadline_ms {
            return Err(PolicyError::BudgetExhausted("wall-clock deadline exceeded"));
        }
        let total = self
            .committed_tokens
            .saturating_add(self.reserved_tokens)
            .saturating_add(bound);
        if total > self.max_tokens {
            return Err(PolicyError::BudgetExhausted(
                "max_tokens reservation exceeded",
            ));
        }
        self.reserved_tokens = self.reserved_tokens.saturating_add(bound);
        Ok(TokenReservation {
            reserved: bound,
            settled: false,
        })
    }

    /// Settles a prior reservation. If `attested_usage` is `None`, the conservative reservation
    /// is retained permanently so unknown usage can never bypass `max_tokens` (§5.3).
    pub fn settle_tokens(
        &mut self,
        reservation: &mut TokenReservation,
        attested_usage: Option<u64>,
    ) -> Result<(), PolicyError> {
        if reservation.settled {
            return Err(PolicyError::BudgetExhausted(
                "token reservation already settled",
            ));
        }
        reservation.settled = true;
        let charge = attested_usage.unwrap_or(reservation.reserved);
        self.reserved_tokens = self.reserved_tokens.saturating_sub(reservation.reserved);
        self.committed_tokens = self.committed_tokens.saturating_add(charge);
        if self.committed_tokens > self.max_tokens {
            return Err(PolicyError::BudgetExhausted(
                "attested tokens exceeded max_tokens",
            ));
        }
        Ok(())
    }

    /// Consumes one step from the isolated closing envelope (arbitration, cleanup, sealing).
    pub fn consume_closing_step(&mut self) -> Result<(), PolicyError> {
        if self.used_closing_steps >= self.closing_envelope_steps {
            return Err(PolicyError::BudgetExhausted("closing envelope exhausted"));
        }
        self.used_closing_steps += 1;
        Ok(())
    }

    /// Returns total committed plus still-reserved tokens.
    pub const fn accounted_tokens(&self) -> u64 {
        self.committed_tokens.saturating_add(self.reserved_tokens)
    }

    /// Returns active steps consumed.
    pub const fn used_steps(&self) -> u64 {
        self.used_steps
    }

    /// Returns closing envelope steps consumed.
    pub const fn used_closing_steps(&self) -> u64 {
        self.used_closing_steps
    }
}

/// Port trait enforcing role, capability, and single-use outbound authorizations (§2.1, §3.2–3.3).
pub trait PolicyGate {
    /// Checks whether a capability grant authorizes `request`.
    fn authorize_capability(
        &self,
        grant: &CapabilityGrant,
        request: &CapabilityRequest,
    ) -> Result<(), PolicyError>;

    /// Atomically verifies and consumes a single-use outbound authorization.
    fn consume_outbound_auth(
        &self,
        auth: &mut SingleUseAuth,
        request: &SingleUseAuthRequest,
        local_only: bool,
    ) -> Result<(), PolicyError>;
}

/// Pure default implementation of [`PolicyGate`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPolicyGate;

impl PolicyGate for DefaultPolicyGate {
    fn authorize_capability(
        &self,
        grant: &CapabilityGrant,
        request: &CapabilityRequest,
    ) -> Result<(), PolicyError> {
        if grant.role == Role::Quarantined || request.role == Role::Quarantined {
            return Err(PolicyError::CapabilityDenied(
                "quarantined role has zero tool access",
            ));
        }
        if grant.revoked {
            return Err(PolicyError::CapabilityDenied("capability revoked"));
        }
        if request.now_ms >= grant.expires_at_ms {
            return Err(PolicyError::CapabilityDenied("capability expired"));
        }
        if grant.session_id != request.session_id {
            return Err(PolicyError::CapabilityDenied("session mismatch"));
        }
        if grant.role != request.role {
            return Err(PolicyError::CapabilityDenied("role mismatch"));
        }
        if grant.attempt_id != request.attempt_id {
            return Err(PolicyError::CapabilityDenied("attempt mismatch"));
        }
        if grant.revision != request.revision {
            return Err(PolicyError::CapabilityDenied("revision mismatch"));
        }
        if grant.operation != request.operation {
            return Err(PolicyError::CapabilityDenied("operation mismatch"));
        }
        if request.requested_read_limit > grant.max_read_limit {
            return Err(PolicyError::CapabilityDenied("read limit exceeded"));
        }
        Ok(())
    }

    fn consume_outbound_auth(
        &self,
        auth: &mut SingleUseAuth,
        request: &SingleUseAuthRequest,
        local_only: bool,
    ) -> Result<(), PolicyError> {
        auth.consume(request, local_only)
    }
}
