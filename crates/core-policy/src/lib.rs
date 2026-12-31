//! Pure deterministic domain core for Lynceus (`docs/Architecture.md` v3.1).
//!
//! This crate defines:
//! - Validated domain identifiers, digests, provenance, and verdict types ([`types`]).
//! - Coverage recalculation across all seven obligations ([`coverage`]).
//! - Capability enforcement, single-use egress authorizations, and hard budgets ([`policy_gate`]).
//! - Deterministic `PipelineState` transition engine with optimistic concurrency ([`fsm`]).
//! - Pure decision matrix `R-Conflict` through `R-Default` plus `R-Fix` ([`decision`]).
//! - Hexagonal outbound port traits: [`LedgerStore`], [`ArtifactStore`], [`SealProvider`],
//!   [`PolicyGate`], and [`DecisionEngine`] ([`ports`]).
//! - Strict RFC 8785 (JCS) canonical JSON and domain codecs ([`canonical`]).
//! - Pure secret redaction and Markdown/log sanitizers ([`redaction`], [`output_sanitize`]).
//! - Local adapters ([`storage`], [`sealing`]) and independent offline verifier ([`verifier`]).
//!
//! By architectural invariant (§2), the pure decision engine and domain modules perform
//! zero disk, network, environment, or wall-clock I/O.

pub mod canonical;
pub mod coverage;
pub mod decision;
pub mod error;
pub mod fsm;
pub mod output_sanitize;
pub mod policy_gate;
pub mod ports;
pub mod redaction;
pub mod sealing;
pub mod storage;
pub mod types;
pub mod verifier;

pub use canonical::{
    JcsValue, attempt_context_to_jcs, decode_coverage_report, decode_decision_input,
    decode_evidence_bundle, decode_policy_spec_jcs, decode_seal, decode_transition_envelope,
    decode_transition_guards, decode_transitions_prefix, encode_coverage_report,
    encode_decision_output, encode_evidence_bundle, encode_seal, encode_seal_envelope_unsigned,
    encode_transitions_prefix, parse_artifact_kind_label, parse_strict_json, provenance_from_jcs,
    provenance_to_jcs, run_record_from_jcs, run_record_to_jcs, sha256_digest, to_jcs_bytes,
    transition_effect_value, validate_rfc3339_utc,
};
pub use coverage::{
    CertificateKey, CoverageCheck, CoverageIssue, CoverageReport, can_reuse_certificate,
    recompute_coverage_status,
};
pub use decision::{
    DecisionEngine, DecisionInput, DecisionOutput, FixComparisonInput, MitigationEvidence,
    ObligationState, PolicySpec, PureDecisionEngine,
};
pub use error::PolicyError;
pub use fsm::{
    AttemptContext, AttemptEvent, BaseAssessmentSnapshot, PipelineState, SandboxPurpose,
    TransitionEffect, TransitionEnvelope, TransitionGuards, TransitionOutcome, apply_transition,
};
pub use output_sanitize::{
    SanitizedOutput, is_bidi_or_zero_width, sanitize_log, sanitize_markdown,
};
pub use policy_gate::{
    Budgets, CapabilityGrant, CapabilityRequest, DefaultPolicyGate, NetworkMethod, Operation,
    PolicyGate, SingleUseAuth, SingleUseAuthRequest, TokenReservation,
};
pub use ports::{
    ArtifactStore, LedgerStore, SealEnvelope, SealProvider, SealedVerdictRecord, StoredTransition,
};
pub use redaction::{RedactionHit, RedactionResult, SecretRedactor};
pub use sealing::{
    Ed25519SealProvider, SEAL_CANONICALIZATION, SEAL_DOMAIN, SEAL_HASH_ALGORITHM,
    SEAL_SIGNATURE_ALGORITHM, verify_seal_with_public_key,
};
pub use storage::{
    FsArtifactStore, RecoveryAction, SealIntentRecord, SqliteLedgerStore, publish_bundle_atomic,
    publish_bundle_atomic_verified,
};
pub use types::{
    ArtifactId, ArtifactKind, ArtifactRecord, AssertionResult, AttemptId, BaseAssessment,
    BundleMitigation, BundleObligation, BundlePatch, CandidateId, Caveat, CheckResult,
    ComparisonId, CompletionStatus, CoverageStatus, DecisionRuleId, DependencyRecord,
    DependencyTreatment, EVIDENCE_BUNDLE_SCHEMA_V3_1, EventId, EvidenceBundle, Fact, FactClaim,
    FactStatus, FinalVerdict, GitCommitSha, IncidentCode, MitigationStatus, NonEmptyString,
    ObligationKind, OpaqueSymbolId, PatchStatus, PolicyVersion, ProofOrigin, Provenance, Relevance,
    RemediationAdvice, RemediationTier, RepoId, Reproducibility, Role, RunRecord, SafeJsonInt,
    Seal, SessionId, Sha256Digest, SourceType, TargetResolution, TestRecord, TestStatus,
    Tier1Upgrade, TrustLevel, UncertaintyCode, UncertaintyReason, VerdictSubject,
};
pub use verifier::{
    InvalidEvidenceReason, TrustPolicy, VerificationExpectations, VerificationResult,
    verify_bundle_offline,
};
