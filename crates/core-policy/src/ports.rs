//! Hexagonal outbound port traits owned by `core-policy` (`docs/Architecture.md` §2.1).
//!
//! Concrete adapters (SQLite WAL ledger, SHA-256 CAS, Ed25519 signer) belong in
//! separate adapter modules/crates outside the pure decision engine.

use crate::error::PolicyError;
use crate::fsm::{AttemptContext, TransitionEffect, TransitionEnvelope, TransitionGuards};
use crate::types::{
    ArtifactId, ArtifactKind, ArtifactRecord, AttemptId, NonEmptyString, Provenance, Seal,
    Sha256Digest,
};

/// Append-only transition record stored by a [`LedgerStore`] adapter (§10.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTransition {
    /// Attempt identifier.
    pub attempt_id: AttemptId,
    /// Monotonic sequence number (`(attempt_id, seq)` unique).
    pub seq: u64,
    /// Idempotent event identifier (`(attempt_id, event_id)` unique).
    pub event_id: crate::types::EventId,
    /// SHA-256 digest of the event payload.
    pub payload_digest: Sha256Digest,
    /// Applied transition effect.
    pub effect: TransitionEffect,
}

/// Immutable finalized verdict record published once per attempt (§10.2, §10.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedVerdictRecord {
    /// Attempt identifier (unique primary key in `sealed_verdicts`).
    pub attempt_id: AttemptId,
    /// CAS reference to the canonical RFC 8785 manifest.
    pub manifest_digest: Sha256Digest,
    /// Detached seal envelope.
    pub seal: Seal,
    /// Frozen transition sequence covered by the manifest.
    pub frozen_seq: u64,
}

/// Port contract for the append-only transition ledger (§2.1, §10.2, §10.3).
pub trait LedgerStore {
    /// Loads the current projection of an attempt, or `None` if absent.
    fn load_attempt(&self, attempt_id: &AttemptId) -> Result<Option<AttemptContext>, PolicyError>;

    /// Creates an admitted attempt in `Queued` state if absent.
    fn create_attempt(&mut self, ctx: AttemptContext) -> Result<(), PolicyError>;

    /// Appends an event under optimistic concurrency (`expected_state`, `expected_seq`).
    ///
    /// Strict duplicates return the memoized effect without advancing `seq`.
    /// Divergent event ID reuse returns [`PolicyError::DivergentEventReuse`].
    fn append_event(
        &mut self,
        envelope: &TransitionEnvelope,
        guards: &TransitionGuards,
    ) -> Result<(AttemptContext, TransitionEffect), PolicyError>;

    /// Atomically publishes the single sealed verdict and appends `Finalized` (§10.3 step 4).
    ///
    /// Must reject any second verdict for the same `attempt_id`.
    fn seal_final_verdict(
        &mut self,
        record: SealedVerdictRecord,
        final_envelope: &TransitionEnvelope,
        guards: &TransitionGuards,
    ) -> Result<AttemptContext, PolicyError>;

    /// Loads the published sealed verdict for an attempt, if finalized.
    fn load_verdict(
        &self,
        attempt_id: &AttemptId,
    ) -> Result<Option<SealedVerdictRecord>, PolicyError>;

    /// Lists committed transitions up to `max_seq` (inclusive) in sequence order.
    fn load_transitions_prefix(
        &self,
        attempt_id: &AttemptId,
        max_seq: u64,
    ) -> Result<Vec<StoredTransition>, PolicyError>;
}

/// Port contract for the immutable SHA-256 content-addressed store (§2.1, §10.3).
pub trait ArtifactStore {
    /// Stores bytes immutably without overwrite.
    ///
    /// If the digest already exists, implementations MUST verify content and length equality
    /// before reusing it, returning [`PolicyError::ArtifactIntegrityConflict`] on mismatch.
    fn put_immutable(
        &mut self,
        id: ArtifactId,
        kind: ArtifactKind,
        bytes: &[u8],
        expected_digest: &Sha256Digest,
        provenance: Provenance,
    ) -> Result<ArtifactRecord, PolicyError>;

    /// Reads and verifies exact digest and byte length for an existing object.
    fn get_verified(&self, digest: &Sha256Digest) -> Result<Vec<u8>, PolicyError>;

    /// Returns `true` if an object with `digest` exists.
    fn exists(&self, digest: &Sha256Digest) -> Result<bool, PolicyError>;
}

/// Envelope fields signed by a [`SealProvider`] (without the detached `signature` field, §9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealEnvelope {
    /// Domain separation tag (`"EvidenceBundle"`).
    pub domain: String,
    /// Canonicalization version (`"RFC8785"`).
    pub canonicalization_version: String,
    /// Hash algorithm (`"sha256"`).
    pub hash_algorithm: String,
    /// Signature algorithm (`"ed25519"`).
    pub signature_algorithm: String,
    /// Operator key identifier.
    pub key_id: NonEmptyString,
    /// Frozen RFC 3339 UTC timestamp.
    pub sealed_at_rfc3339: NonEmptyString,
    /// SHA-256 digest of `JCS(EvidenceBundle)`.
    pub bundle_digest: Sha256Digest,
}

/// Port contract for cryptographic envelope signing and offline verification (§2.1, §9.2).
pub trait SealProvider {
    /// Returns the public key identifier of the active signer.
    fn public_key_id(&self) -> &NonEmptyString;

    /// Signs a canonicalized envelope using Ed25519 and returns the detached [`Seal`].
    fn sign_envelope(&self, envelope: &SealEnvelope) -> Result<Seal, PolicyError>;

    /// Verifies a detached [`Seal`] against an independently trusted public key identifier.
    fn verify_envelope(
        &self,
        expected_key_id: &NonEmptyString,
        bundle_digest: &Sha256Digest,
        seal: &Seal,
    ) -> Result<(), PolicyError>;
}
