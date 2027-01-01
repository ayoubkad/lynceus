//! Validated domain newtypes, enums, provenance, and evidence records (`docs/Architecture.md` v3.1).

use std::collections::BTreeSet;
use std::fmt;

use crate::error::PolicyError;

/// Maximum safe IEEE-754 integer permitted by the Lynceus RFC 8785 profile (§9.2).
pub const MAX_SAFE_JSON_INT: i64 = 9_007_199_254_740_991;
/// Minimum safe IEEE-754 integer permitted by the Lynceus RFC 8785 profile (§9.2).
pub const MIN_SAFE_JSON_INT: i64 = -9_007_199_254_740_991;

/// Macro generating validated non-empty string newtypes with private inner fields.
macro_rules! non_empty_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Parses and validates a non-empty identifier without leading/trailing-only whitespace.
            pub fn parse(raw: impl Into<String>) -> Result<Self, PolicyError> {
                let s = raw.into();
                if s.trim().is_empty() {
                    return Err(PolicyError::EmptyField(stringify!($name)));
                }
                Ok(Self(s))
            }

            /// Borrows the underlying identifier string.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

non_empty_id!(
    AttemptId,
    "Unique identifier for a single verification attempt (§4.1)."
);
non_empty_id!(
    CandidateId,
    "Unique identifier for an admitted finding candidate (§4.1)."
);
non_empty_id!(
    RepoId,
    "Logical identifier for a registered repository (§4.1)."
);
non_empty_id!(
    SessionId,
    "Unique identifier for an opened `RepoSession` (§3.2)."
);
non_empty_id!(
    EventId,
    "Idempotent transition event identifier scoped to an attempt (§6.2)."
);
non_empty_id!(
    ComparisonId,
    "Identifier binding a 2x2 fix comparison series (§7.3)."
);
non_empty_id!(
    ArtifactId,
    "Logical artifact identifier within an evidence bundle (§9.1)."
);
non_empty_id!(
    RuleId,
    "Identifier for an analysis rule, validation rule, or finding rule."
);
non_empty_id!(
    PolicyVersion,
    "Version string of a pinned Lynceus policy (§1.1, §8.1)."
);
non_empty_id!(
    OpaqueSymbolId,
    "Opaque Rust-issued symbol handle exposed to models (§3.2)."
);
non_empty_id!(NonEmptyString, "General validated non-empty string value.");

/// Lowercase 64-character hexadecimal SHA-256 digest (§9.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Digest(String);

impl Sha256Digest {
    /// Validates that `raw` is exactly 64 lowercase hexadecimal ASCII digits.
    pub fn parse(raw: impl Into<String>) -> Result<Self, PolicyError> {
        let s = raw.into();
        if s.len() == 64 && s.bytes().all(is_lower_hex) {
            Ok(Self(s))
        } else {
            Err(PolicyError::InvalidSha256Digest(s))
        }
    }

    /// Borrows the digest hex string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Pinned immutable Git commit SHA (40-hex SHA-1 or 64-hex SHA-256 object format, §4.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GitCommitSha(String);

impl GitCommitSha {
    /// Validates a full lowercase hexadecimal commit identifier.
    pub fn parse(raw: impl Into<String>) -> Result<Self, PolicyError> {
        let s = raw.into();
        if (s.len() == 40 || s.len() == 64) && s.bytes().all(is_lower_hex) {
            Ok(Self(s))
        } else {
            Err(PolicyError::InvalidGitCommitSha(s))
        }
    }

    /// Borrows the commit SHA string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GitCommitSha {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Integer guaranteed to lie within `[-9007199254740991, 9007199254740991]` (§9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafeJsonInt(i64);

impl SafeJsonInt {
    /// Parses an `i64` into the safe RFC 8785 integer range.
    pub fn parse(value: i64) -> Result<Self, PolicyError> {
        if (MIN_SAFE_JSON_INT..=MAX_SAFE_JSON_INT).contains(&value) {
            Ok(Self(value))
        } else {
            Err(PolicyError::IntegerOutOfSafeRange(value))
        }
    }

    /// Returns the validated integer value.
    pub const fn get(self) -> i64 {
        self.0
    }
}

const fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

/// Origin trust classification for provenance taint tracking (§3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrustLevel {
    /// External advisory or alert feed (`SARIF`, `OSV`, `GHSA`).
    UntrustedIntel,
    /// Content read from the analyzed target repository.
    UntrustedRepo,
    /// Output emitted by untrusted code executing in the sandbox.
    UntrustedSandboxOutput,
    /// Response produced by an LLM role.
    UntrustedModel,
}

/// Immutable provenance chain attached to every artifact (§3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    origins: BTreeSet<TrustLevel>,
    parent_refs: BTreeSet<ArtifactId>,
    transform_id: NonEmptyString,
    transform_version: NonEmptyString,
}

impl Provenance {
    /// Constructs provenance for an artifact from its origins, parent references, and transform.
    pub fn new(
        origins: impl IntoIterator<Item = TrustLevel>,
        parent_refs: impl IntoIterator<Item = ArtifactId>,
        transform_id: NonEmptyString,
        transform_version: NonEmptyString,
    ) -> Self {
        Self {
            origins: origins.into_iter().collect(),
            parent_refs: parent_refs.into_iter().collect(),
            transform_id,
            transform_version,
        }
    }

    /// Returns the union of origins contributing to this artifact.
    pub fn origins(&self) -> &BTreeSet<TrustLevel> {
        &self.origins
    }

    /// Returns parent artifact references.
    pub fn parent_refs(&self) -> &BTreeSet<ArtifactId> {
        &self.parent_refs
    }

    /// Returns the transform identifier that produced this artifact.
    pub fn transform_id(&self) -> &NonEmptyString {
        &self.transform_id
    }

    /// Returns the transform version that produced this artifact.
    pub fn transform_version(&self) -> &NonEmptyString {
        &self.transform_version
    }

    /// Combines multiple parent provenances by taking the union of all origins and parents.
    ///
    /// Sanitization transforms MUST call this so taint is never dropped (X-02).
    pub fn combine(
        parents: &[(&ArtifactId, &Provenance)],
        extra_origins: impl IntoIterator<Item = TrustLevel>,
        transform_id: NonEmptyString,
        transform_version: NonEmptyString,
    ) -> Self {
        let mut origins: BTreeSet<TrustLevel> = extra_origins.into_iter().collect();
        let mut parent_refs = BTreeSet::new();
        for (id, prov) in parents {
            origins.extend(prov.origins.iter().copied());
            parent_refs.insert((*id).clone());
            parent_refs.extend(prov.parent_refs.iter().cloned());
        }
        Self {
            origins,
            parent_refs,
            transform_id,
            transform_version,
        }
    }

    /// Returns `true` if the artifact carries any untrusted origin.
    pub fn is_tainted(&self) -> bool {
        !self.origins.is_empty()
    }
}

/// Dual-LLM role identifiers (§5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// Quarantined extractor: zero tools, zero shared memory.
    Quarantined,
    /// Structured hypothesis investigator.
    Investigator,
    /// Independent skeptic challenging hypotheses and citing mitigations.
    Skeptic,
    /// Minimal patch generator operating only after demonstrated impact.
    PatchGenerator,
}

/// Admission source pathway (§4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceType {
    /// SARIF 2.1.0 alert ingestion (`verify`).
    Sarif,
    /// OSV advisory ingestion (`verify`).
    Osv,
    /// GitHub Security Advisory ingestion (`verify`).
    Ghsa,
    /// AI-native dataflow discovery (`scan-ai`).
    AiFlow,
}

/// Deterministic target resolution outcome (§4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetResolution {
    /// Exactly one target symbol is established in the pinned index.
    Resolved,
    /// No target symbol could be identified.
    Missing,
    /// Multiple targets match or a required reference was inaccessible.
    Ambiguous,
}

/// Final publishable verdict emitted by `core-policy` (§8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FinalVerdict {
    /// Static feasible witness or runtime access observed, no higher rule matched.
    ConfirmedReachable,
    /// Harmful behavior observed on the unmodified base revision.
    DemonstratedImpact,
    /// Impact reproduced on base and eliminated on patched copy with matching regression pass.
    ValidatedFix,
    /// Advisory-only exhaustive proof of unreachability within complete scope.
    DismissedUnreachable,
    /// Advisory-only verified universal dominating mitigation on base within complete scope.
    DismissedMitigated,
    /// Default fail-closed verdict keeping the alert open for human review.
    NeedsHumanReview,
}

impl FinalVerdict {
    /// Returns `true` only for the two advisory dismissal verdicts (§8.2, §9.1).
    pub const fn is_advisory(self) -> bool {
        matches!(self, Self::DismissedUnreachable | Self::DismissedMitigated)
    }
}

/// Decision rule identifiers ordered by §8.1 priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DecisionRuleId {
    /// Rule 1: `R-Conflict`.
    RConflict,
    /// Rule 2: `R-Impact`.
    RImpact,
    /// Rule 3: `R-Mitigation`.
    RMitigation,
    /// Rule 4: `R-Protected` (v3 alias: `R-Mitigated`).
    RProtected,
    /// Rule 5: `R-Absence` (v3 alias: `R-Unreachable`).
    RAbsence,
    /// Rule 6: `R-Reachable`.
    RReachable,
    /// Rule 7: `R-Default`.
    RDefault,
    /// Post-base rule: `R-Fix`.
    RFix,
}

impl DecisionRuleId {
    /// Returns the normative v3.1 identifier string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RConflict => "R-Conflict",
            Self::RImpact => "R-Impact",
            Self::RMitigation => "R-Mitigation",
            Self::RProtected => "R-Protected",
            Self::RAbsence => "R-Absence",
            Self::RReachable => "R-Reachable",
            Self::RDefault => "R-Default",
            Self::RFix => "R-Fix",
        }
    }

    /// Parses a v3.1 rule ID or its documented v3 replay alias (§8.1).
    pub fn from_policy_label(label: &str) -> Option<Self> {
        match label {
            "R-Conflict" => Some(Self::RConflict),
            "R-Impact" => Some(Self::RImpact),
            "R-Mitigation" => Some(Self::RMitigation),
            "R-Protected" | "R-Mitigated" => Some(Self::RProtected),
            "R-Absence" | "R-Unreachable" => Some(Self::RAbsence),
            "R-Reachable" => Some(Self::RReachable),
            "R-Default" => Some(Self::RDefault),
            "R-Fix" => Some(Self::RFix),
            _ => None,
        }
    }
}

/// Proof origin supporting the chosen verdict (§8.1, §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProofOrigin {
    /// No proof origin backs the verdict (`NeedsHumanReview`).
    None,
    /// Static analysis proof only.
    Static,
    /// Runtime sandbox observation only.
    RuntimeObserved,
    /// Both independent static proof and matching runtime observation.
    Both,
}

/// Subject revision evaluated by a verdict (§8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerdictSubject {
    /// Unmodified pinned base revision (rules 1–7).
    Base,
    /// Ephemeral patched copy (`R-Fix` only).
    Patched,
}

/// Finalized mitigation obligation status (§7.2, §9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MitigationStatus {
    /// No relevant mitigation was invoked.
    NotInvoked,
    /// Verified universal, dominating, and observed on base within complete scope.
    Verified,
    /// Refuted by observed impact on the unmodified base.
    Refuted,
    /// Invoked/anchored but incomplete, interrupted, or unproven.
    Incomplete,
}

/// Finalized patch status (§9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PatchStatus {
    /// No patch comparison was requested.
    NotRequested,
    /// No admissible patch could be produced.
    Unavailable,
    /// Patch was attempted but not validated (forces `review_required = true`).
    AttemptedUnvalidated,
    /// Patch passed diff validation and the full 2x2 comparison matrix.
    Validated,
}

/// Test outcome recorded in `before` / `after` comparison slots (§7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TestStatus {
    /// Property or regression suite passed.
    Pass,
    /// Property violation or regression failure was observed.
    Fail,
    /// Oracle could not attribute a reliable result (E-D, V-E).
    Inconclusive,
    /// Test was not executed.
    NotRun,
    /// Test does not apply.
    NotApplicable,
}

/// Signed remediation advice tiers (§11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RemediationTier {
    /// Tier 1: deterministic dependency upgrade advice verified against lockfile and advisory.
    Tier1DeterministicUpgrade = 1,
    /// Tier 2: verified patch diff backed by `ValidatedFix`.
    Tier2VerifiedPatch = 2,
    /// Tier 3: unverified guidance requiring review (forbidden in `watch`).
    Tier3UnverifiedGuidance = 3,
}

/// Aggregated coverage status (§4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CoverageStatus {
    /// At least one relevant obligation/check failed.
    Incomplete,
    /// No relevant failure, but at least one relevant obligation or issue is unknown.
    Indeterminate,
    /// All applicable obligations are satisfied within scope with verified inventory.
    CompleteWithinScope,
}

/// Outcome of an individual coverage check (§4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CheckResult {
    /// Obligation satisfied with evidence references.
    Satisfied,
    /// Obligation failed.
    Failed,
    /// Obligation unknown or missing justification.
    Unknown,
    /// Obligation inapplicable (requires justification).
    NotApplicable,
}

/// Treatment recorded for an inventoried dependency (§4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DependencyTreatment {
    /// Source directly analyzed.
    Analyzed,
    /// Behavior modeled via versioned summary.
    Modeled,
    /// Excluded with documented proof of irrelevance.
    ExcludedWithProof,
    /// Unresolved dependency (blocks dismissal if relevant).
    Unresolved,
}

/// Relevance of a coverage issue, module, or dependency (§4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Relevance {
    /// Relevant to the candidate's claims.
    Relevant,
    /// Proven unrelated to the candidate across all variants.
    NotRelevant,
    /// Unknown relevance (treated as `Relevant` per §4.4).
    Unknown,
}

/// The seven mandatory coverage obligations (§4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObligationKind {
    /// Obligation 1: files and configurations reconciled with manifest.
    FilesAndConfigurations = 1,
    /// Obligation 2: entry points verified.
    EntryPoints = 2,
    /// Obligation 3: dependencies inventoried and separated by usage.
    Dependencies = 3,
    /// Obligation 4: call/symbol resolution.
    Resolution = 4,
    /// Obligation 5: indirect calls bounded conservatively.
    IndirectCalls = 5,
    /// Obligation 6: graph closure reconciled forward and backward.
    GraphClosure = 6,
    /// Obligation 7: dataflow and alias analysis (incl. dominance claims).
    DataflowAndAliases = 7,
}

impl ObligationKind {
    /// All seven obligations in normative order.
    pub const ALL: [Self; 7] = [
        Self::FilesAndConfigurations,
        Self::EntryPoints,
        Self::Dependencies,
        Self::Resolution,
        Self::IndirectCalls,
        Self::GraphClosure,
        Self::DataflowAndAliases,
    ];
}

/// Dependency record within a `CoverageReport` (§4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyRecord {
    /// Dependency identifier.
    pub id: NonEmptyString,
    /// Relevance to the candidate (unknown is treated as relevant).
    pub relevance: Relevance,
    /// How the dependency was handled.
    pub treatment: DependencyTreatment,
    /// Evidence reference (required for `ExcludedWithProof`).
    pub evidence_ref: Option<ArtifactId>,
}

/// Typed incident codes affecting attempt obligations or publication (§6.2, §7.1, §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IncidentCode {
    /// Attempt was cancelled by operator or signal.
    Cancelled,
    /// Wall-clock deadline expired.
    Timeout,
    /// Step or token budget exhausted.
    BudgetExhausted,
    /// Docker isolation check failed for the session (§7.1).
    IsolationCheckFailed,
    /// Sandbox circuit breaker is open (§7.1).
    CircuitBreakerOpen,
    /// Other blocking infrastructure error.
    InfraError,
    /// Model failed schema validation after maximum corrections (§5.2).
    ModelOutputInvalid,
    /// Process was restarted during active work (§10.4).
    Interrupted,
}

impl IncidentCode {
    /// Returns `true` when this incident blocks advisory dismissals (§8.2).
    pub const fn blocks_dismissal(self) -> bool {
        true
    }
}

/// Typed uncertainty reason codes attached to bundles and reviews (§9.1, §12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UncertaintyCode {
    /// Relevant coverage gap or indeterminate obligation.
    CoverageGap,
    /// Target could not be resolved uniquely.
    TargetUnresolved,
    /// Invoked mitigation remained incomplete or unproven.
    MitigationIncomplete,
    /// Autonomous admissible proofs conflicted.
    ConflictingEvidence,
    /// Model claim cited an invalid, missing, or off-path AST symbol (M-H, X-02).
    UnverifiedClaim,
    /// Model output failed strict schema validation after bounded retries.
    ModelOutputInvalid,
    /// Sandbox or daemon infrastructure error.
    InfraError,
    /// Execution exceeded wall-clock deadline.
    Timeout,
    /// Attempt budget exhausted.
    BudgetExhausted,
    /// Attempt cancelled before completion.
    Cancelled,
    /// Observation was not reproducible or lacked independent oracle.
    InconclusiveObservation,
    /// Attempted fix was not validated.
    FixUnvalidated,
}

/// Claim represented by an admissible fact (§8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FactClaim {
    /// Static proof establishing a feasible path to the target.
    StaticReachableWitness,
    /// Static exhaustive proof establishing no path exists from any admissible entrypoint.
    StaticAbsenceProof,
    /// Independent runtime observation showing the target was reached.
    RuntimeReachable,
    /// Independent runtime observation showing harmful impact on base.
    RuntimeImpact,
    /// Independent observation confirming a mitigation blocks/neutralizes the value on base.
    MitigationControlVerified,
    /// Disputed attribution affecting the decision (`R-Conflict`).
    AttributionDisputed,
}

/// Verification status of a fact (§8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FactStatus {
    /// Admissible, filtered, and validated fact.
    Admissible,
    /// Excluded (e.g., non-reproducible env, missing oracle, or stripped by redactor).
    Excluded,
}

/// Immutable fact submitted to the pure decision engine (§8.1, §9.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fact {
    /// Attempt this fact belongs to.
    pub attempt_id: AttemptId,
    /// Candidate this fact belongs to.
    pub candidate_id: CandidateId,
    /// Pinned Git commit revision.
    pub repo_revision: GitCommitSha,
    /// Pinned base tree digest.
    pub base_tree_digest: Sha256Digest,
    /// Scope digest under which the fact was produced.
    pub scope_digest: Sha256Digest,
    /// Claim established by this fact.
    pub claim: FactClaim,
    /// Subject revision (must be `Base` for base rules).
    pub subject: VerdictSubject,
    /// Proof origin of the fact.
    pub origin: ProofOrigin,
    /// Admissibility status.
    pub status: FactStatus,
    /// Sorted unique evidence artifact references.
    pub evidence_refs: BTreeSet<ArtifactId>,
}

/// Deterministic caveat retained on the decision bundle (§8.2, §9.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Caveat {
    /// Machine-readable caveat code.
    pub code: NonEmptyString,
    /// Subject affected by the caveat.
    pub subject: NonEmptyString,
    /// Supporting evidence artifact ID.
    pub evidence_id: ArtifactId,
    /// Short bounded detail string.
    pub detail: NonEmptyString,
}

/// Deterministic uncertainty reason retained on the decision bundle (§8.2, §9.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UncertaintyReason {
    /// Reason code.
    pub code: UncertaintyCode,
    /// Pipeline phase or subject label.
    pub subject: NonEmptyString,
    /// Supporting evidence artifact ID (empty string allowed only when no artifact exists).
    pub evidence_id: String,
    /// Affected claims.
    pub affected_claims: BTreeSet<NonEmptyString>,
}

/// Environment reproducibility rating for a sandbox run (§7.2, V-E).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reproducibility {
    /// Reproducible pinned environment.
    Reproducible,
    /// Non-reproducible environment (observations excluded from verdicts).
    NonReproducible,
}

/// Execution completion state of a sandbox run (§7.1, §9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompletionStatus {
    /// Completed within limits.
    Completed,
    /// Exceeded timeout.
    TimedOut,
    /// Cancelled before completion.
    Cancelled,
    /// Crashed or exceeded memory/PID quota.
    Crashed,
    /// Infrastructure error prevented execution.
    InfraFailed,
}

/// Independent out-of-band oracle assertion outcome (§7.2, E-D).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssertionResult {
    /// Oracle verified property passed with availability control.
    Pass,
    /// Oracle observed property violation with availability control.
    Fail,
    /// Missing collector, missing availability control, or unattributable signal.
    Inconclusive,
}

/// Record of one sandbox run bound to a specific environment digest (§9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRecord {
    /// Run identifier.
    pub run_id: NonEmptyString,
    /// Comparison series identifier (required for `R-Fix`).
    pub comparison_id: Option<ComparisonId>,
    /// Subject revision executed.
    pub subject: VerdictSubject,
    /// Tree digest mounted read-only or copied to `/work`.
    pub tree_digest: Sha256Digest,
    /// Applied diff digest if `subject == Patched`.
    pub patch_digest: Option<Sha256Digest>,
    /// Digest of the test suite/case executed.
    pub test_digest: Sha256Digest,
    /// Digest of the stimulus.
    pub stimulus_digest: Sha256Digest,
    /// Digest of the out-of-band oracle definition.
    pub oracle_digest: Sha256Digest,
    /// Digest representing image, runtime, runner, config, deps, fixtures, service state, profile.
    pub environment_digest: Sha256Digest,
    /// Whether the execution environment was reproducible.
    pub reproducibility: Reproducibility,
    /// Completion status.
    pub completion: CompletionStatus,
    /// Independent oracle outcome (exit code/stdout alone NEVER establish Pass/Fail).
    pub assertion_result: AssertionResult,
    /// Positive availability control check observed on the same run.
    pub availability_control_passed: bool,
    /// Reference to the expected specification artifact.
    pub expected_ref: ArtifactId,
    /// Reference to the observed oracle artifact (required for Pass/Fail).
    pub observed_ref: Option<ArtifactId>,
}

/// Summary record for one of the four `before`/`after` comparison slots (§9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestRecord {
    /// Test digest (required for `Pass`/`Fail`).
    pub test_digest: Option<Sha256Digest>,
    /// Oracle digest (required for `Pass`/`Fail`).
    pub oracle_digest: Option<Sha256Digest>,
    /// Outcome status.
    pub status: TestStatus,
    /// Backing run records.
    pub runs: Vec<RunRecord>,
    /// Non-empty regression suite count (must be `>= 1` for regression `Pass`).
    pub test_count: usize,
    /// Optional reason when `NotRun`, `NotApplicable`, or `Inconclusive`.
    pub reason: Option<NonEmptyString>,
}

/// Immutable base assessment preserved even after `R-Fix` (§8.1, §8.2, §9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseAssessment {
    /// Base verdict (never `ValidatedFix`).
    pub verdict: FinalVerdict,
    /// Proof origin for the base verdict.
    pub proof_origin: ProofOrigin,
    /// Winning rule among rules 1–7.
    pub rule_id: DecisionRuleId,
    /// Sorted evidence artifact references supporting the base verdict.
    pub evidence_refs: BTreeSet<ArtifactId>,
}

/// Validated Level 1 deterministic upgrade entry with private fields (§11.2, W-C).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tier1Upgrade {
    package: String,
    installed: String,
    fixed_range: String,
    fixed_version: Option<String>,
    direct: bool,
}

impl Tier1Upgrade {
    /// Validates strict npm/PyPI package identifier, SemVer 2.0.0 / PEP 440 version, and
    /// specifier range grammars on Tier 1 display fields (no free text, whitespace, or control chars; W-C).
    pub fn new(
        package: impl Into<String>,
        installed: impl Into<String>,
        fixed_range: impl Into<String>,
        fixed_version: Option<String>,
        direct: bool,
    ) -> Result<Self, PolicyError> {
        let package = validate_package_name("package", package.into())?;
        let installed = validate_version("installed", installed.into())?;
        let fixed_range = validate_version_range("fixed_range", fixed_range.into())?;
        let fixed_version = match fixed_version {
            Some(v) => Some(validate_version("fixed_version", v)?),
            None => None,
        };
        Ok(Self {
            package,
            installed,
            fixed_range,
            fixed_version,
            direct,
        })
    }

    /// Borrows the validated package identifier token.
    pub fn package(&self) -> &str {
        &self.package
    }

    /// Borrows the validated installed version token.
    pub fn installed(&self) -> &str {
        &self.installed
    }

    /// Borrows the validated fixed version range token.
    pub fn fixed_range(&self) -> &str {
        &self.fixed_range
    }

    /// Borrows the optional validated exact fixed version token.
    pub fn fixed_version(&self) -> Option<&str> {
        self.fixed_version.as_deref()
    }

    /// Returns whether dependency is direct (`true`) or transitive (`false`).
    pub const fn direct(&self) -> bool {
        self.direct
    }
}

/// Signed remediation advice item (§11.2, W-C).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum RemediationAdvice {
    /// Level 1 deterministic upgrade with strictly formatted private fields (no prose/whitespace).
    Tier1Upgrade(Tier1Upgrade),
    /// Level 2 verified patch backed by `ValidatedFix`.
    Tier2VerifiedPatch {
        /// Reference to the verified diff artifact.
        patch_ref: ArtifactId,
        /// Digest of the verified diff.
        diff_digest: Sha256Digest,
    },
    /// Level 3 unverified guidance (explicitly labeled, forbidden in `watch`).
    Tier3UnverifiedGuidance {
        /// Reference to the filtered guidance artifact.
        guidance_ref: ArtifactId,
    },
}

impl RemediationAdvice {
    /// Validates strict npm/PyPI package identifier, SemVer 2.0.0 / PEP 440 version, and
    /// specifier range grammars on Tier 1 display fields (no free text, whitespace, or control chars; W-C).
    pub fn tier1_upgrade(
        package: impl Into<String>,
        installed: impl Into<String>,
        fixed_range: impl Into<String>,
        fixed_version: Option<String>,
        direct: bool,
    ) -> Result<Self, PolicyError> {
        Tier1Upgrade::new(package, installed, fixed_range, fixed_version, direct)
            .map(Self::Tier1Upgrade)
    }

    /// Returns the tier of this advice entry.
    pub const fn tier(&self) -> RemediationTier {
        match self {
            Self::Tier1Upgrade(_) => RemediationTier::Tier1DeterministicUpgrade,
            Self::Tier2VerifiedPatch { .. } => RemediationTier::Tier2VerifiedPatch,
            Self::Tier3UnverifiedGuidance { .. } => RemediationTier::Tier3UnverifiedGuidance,
        }
    }
}

fn validate_package_name(field: &'static str, value: String) -> Result<String, PolicyError> {
    if value.is_empty() || value.len() > 128 {
        return Err(PolicyError::InvalidRemediationField { field, value });
    }
    let valid = if let Some(rest) = value.strip_prefix('@') {
        // Scoped npm package: `@<scope>/<name>`, lowercase ASCII only, no leading `.`/`_`/`-`.
        if let Some((scope, name)) = rest.split_once('/') {
            !name.contains('/') && is_npm_segment(scope) && is_npm_segment(name)
        } else {
            false
        }
    } else {
        // Unscoped npm or PyPI (PEP 508) package identifier.
        is_unscoped_pkg_name(&value)
    };
    if valid {
        Ok(value)
    } else {
        Err(PolicyError::InvalidRemediationField { field, value })
    }
}

fn is_npm_segment(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    let Some(&last) = bytes.last() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return false;
    }
    !s.contains("..")
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn is_unscoped_pkg_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    let Some(&last) = bytes.last() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && last.is_ascii_alphanumeric()
        && !s.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_version(field: &'static str, value: String) -> Result<String, PolicyError> {
    if !value.is_empty() && value.len() <= 128 && is_valid_version(&value) {
        Ok(value)
    } else {
        Err(PolicyError::InvalidRemediationField { field, value })
    }
}

fn validate_version_range(field: &'static str, value: String) -> Result<String, PolicyError> {
    if value.is_empty() || value.len() > 128 {
        return Err(PolicyError::InvalidRemediationField { field, value });
    }
    let valid = value.split(',').all(is_valid_range_clause);
    if valid {
        Ok(value)
    } else {
        Err(PolicyError::InvalidRemediationField { field, value })
    }
}

fn is_valid_range_clause(clause: &str) -> bool {
    if clause.is_empty() {
        return false;
    }
    if let Some(rest) = clause.strip_prefix("===") {
        return is_valid_version(rest);
    }
    if let Some(rest) = clause
        .strip_prefix("==")
        .or_else(|| clause.strip_prefix("!="))
    {
        return is_valid_version(rest) || is_valid_pep440_wildcard(rest);
    }
    if let Some(rest) = clause.strip_prefix("~=") {
        return is_valid_pep440_compatible(rest);
    }
    if let Some(rest) = clause
        .strip_prefix(">=")
        .or_else(|| clause.strip_prefix("<="))
        .or_else(|| clause.strip_prefix('>'))
        .or_else(|| clause.strip_prefix('<'))
    {
        return is_valid_version(rest);
    }
    if let Some(rest) = clause
        .strip_prefix('^')
        .or_else(|| clause.strip_prefix('~'))
        .or_else(|| clause.strip_prefix('='))
    {
        return is_valid_semver(rest);
    }
    is_valid_version(clause)
}

fn is_valid_version(s: &str) -> bool {
    is_valid_semver(s) || is_valid_pep440(s)
}

fn is_non_leading_zero_uint(s: &str) -> bool {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    s.len() == 1 || !s.starts_with('0')
}

fn is_valid_semver(s: &str) -> bool {
    if s.is_empty() || !s.is_ascii() {
        return false;
    }
    let (without_build, build) = match s.split_once('+') {
        Some((l, r)) => (l, Some(r)),
        None => (s, None),
    };
    if let Some(b) = build
        && (b.contains('+')
            || b.is_empty()
            || !b.split('.').all(|id| {
                !id.is_empty() && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            }))
    {
        return false;
    }
    let (core, pre) = match without_build.split_once('-') {
        Some((l, r)) => (l, Some(r)),
        None => (without_build, None),
    };
    if let Some(p) = pre
        && (p.is_empty()
            || !p.split('.').all(|id| {
                if id.is_empty() || !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
                    return false;
                }
                if id.bytes().all(|c| c.is_ascii_digit()) {
                    is_non_leading_zero_uint(id)
                } else {
                    true
                }
            }))
    {
        return false;
    }
    let mut parts = core.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    parts.next().is_none()
        && is_non_leading_zero_uint(major)
        && is_non_leading_zero_uint(minor)
        && is_non_leading_zero_uint(patch)
}

fn is_valid_pep440(s: &str) -> bool {
    parse_pep440_release_count(s).is_some()
}

fn is_valid_pep440_compatible(s: &str) -> bool {
    if s.contains('+') {
        return false;
    }
    parse_pep440_release_count(s).is_some_and(|n| n >= 2)
}

fn is_valid_pep440_wildcard(s: &str) -> bool {
    let Some(prefix) = s.strip_suffix(".*") else {
        return false;
    };
    !prefix.is_empty() && prefix.split('.').all(is_non_leading_zero_uint)
}

fn parse_pep440_release_count(s: &str) -> Option<usize> {
    if s.is_empty() || !s.is_ascii() || s.contains('!') {
        return None;
    }
    let (main, local) = match s.split_once('+') {
        Some((l, r)) => (l, Some(r)),
        None => (s, None),
    };
    if let Some(loc) = local
        && (loc.is_empty()
            || loc.contains('+')
            || !loc
                .split(['.', '-', '_'])
                .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric())))
    {
        return None;
    }

    // Release segment: N(.N)* with no leading zeros.
    let mut rem = main;
    let mut release_count = 0usize;
    loop {
        let len = take_ascii_digits(rem);
        if len == 0 || !is_non_leading_zero_uint(&rem[..len]) {
            return None;
        }
        release_count += 1;
        rem = &rem[len..];
        if let Some(after_dot) = rem.strip_prefix('.')
            && after_dot.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            rem = after_dot;
            continue;
        }
        break;
    }

    // Optional pre-release: [._-]?(alpha|beta|preview|pre|rc|a|b|c)[._-]?N
    rem = consume_pep440_pre(rem);
    // Optional post-release: -N | [._-]?(post|rev|r)[._-]?N
    rem = consume_pep440_post(rem);
    // Optional dev-release: [._-]?dev[._-]?N
    rem = consume_pep440_dev(rem);

    if rem.is_empty() {
        Some(release_count)
    } else {
        None
    }
}

fn take_ascii_digits(s: &str) -> usize {
    s.bytes().take_while(u8::is_ascii_digit).count()
}

fn strip_opt_sep(s: &str) -> &str {
    s.strip_prefix(['.', '-', '_']).unwrap_or(s)
}

fn strip_tag_ci<'a>(s: &'a str, tags: &[&str]) -> Option<&'a str> {
    let bytes = s.as_bytes();
    for &tag in tags {
        let tb = tag.as_bytes();
        if let Some(prefix) = bytes.get(..tb.len())
            && prefix.eq_ignore_ascii_case(tb)
        {
            return Some(&s[tb.len()..]);
        }
    }
    None
}

fn consume_pep440_pre(s: &str) -> &str {
    let after_sep = strip_opt_sep(s);
    const PRE_TAGS: &[&str] = &["preview", "alpha", "beta", "pre", "rc", "a", "b", "c"];
    if let Some(after_tag) = strip_tag_ci(after_sep, PRE_TAGS) {
        let after_tag_sep = strip_opt_sep(after_tag);
        let digits = take_ascii_digits(after_tag_sep);
        if digits > 0 && is_non_leading_zero_uint(&after_tag_sep[..digits]) {
            return &after_tag_sep[digits..];
        }
    }
    s
}

fn consume_pep440_post(s: &str) -> &str {
    if let Some(after_dash) = s.strip_prefix('-') {
        let digits = take_ascii_digits(after_dash);
        if digits > 0 && is_non_leading_zero_uint(&after_dash[..digits]) {
            return &after_dash[digits..];
        }
    }
    let after_sep = strip_opt_sep(s);
    const POST_TAGS: &[&str] = &["post", "rev", "r"];
    if let Some(after_tag) = strip_tag_ci(after_sep, POST_TAGS) {
        let after_tag_sep = strip_opt_sep(after_tag);
        let digits = take_ascii_digits(after_tag_sep);
        if digits > 0 && is_non_leading_zero_uint(&after_tag_sep[..digits]) {
            return &after_tag_sep[digits..];
        }
    }
    s
}

fn consume_pep440_dev(s: &str) -> &str {
    let after_sep = strip_opt_sep(s);
    if let Some(after_tag) = strip_tag_ci(after_sep, &["dev"]) {
        let after_tag_sep = strip_opt_sep(after_tag);
        let digits = take_ascii_digits(after_tag_sep);
        if digits > 0 && is_non_leading_zero_uint(&after_tag_sep[..digits]) {
            return &after_tag_sep[digits..];
        }
    }
    s
}

/// Content-addressed artifact kind stored in CAS (§9.1, §10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactKind {
    /// Coverage report JSON.
    CoverageReport,
    /// Static witness or certificate.
    StaticEvidence,
    /// Sandbox run oracle record.
    RunRecord,
    /// Patch diff payload.
    PatchDiff,
    /// Sealed evidence bundle manifest JSON (RFC 8785 JCS).
    BundleManifest,
    /// Detached Ed25519 seal envelope JSON.
    SealEnvelope,
    /// Filtered remediation guidance payload.
    RemediationGuidance,
    /// Canonical ordered transition prefix up to `frozen_seq` (§10.3).
    TransitionPrefix,
}

/// Metadata entry for an immutable CAS object (§9.1, §10.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactRecord {
    /// Logical artifact identifier.
    pub id: ArtifactId,
    /// Artifact kind.
    pub kind: ArtifactKind,
    /// SHA-256 digest of the stored filtered bytes.
    pub digest: Sha256Digest,
    /// Byte length of the stored filtered bytes.
    pub length: u64,
    /// Provenance lineage (never dropped across sanitization).
    pub provenance: Provenance,
}

/// Detached cryptographic seal metadata (§9.1, §9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seal {
    /// Domain separation label (must be `"EvidenceBundle"`).
    pub domain: String,
    /// Canonicalization version (must be `"RFC8785"`).
    pub canonicalization_version: String,
    /// Digest algorithm (must be `"sha256"`).
    pub hash_algorithm: String,
    /// Signature algorithm (must be `"ed25519"`).
    pub signature_algorithm: String,
    /// Identifier of the signing public key.
    pub key_id: NonEmptyString,
    /// RFC 3339 UTC timestamp frozen when sealing starts.
    pub sealed_at_rfc3339: NonEmptyString,
    /// SHA-256 digest of `JCS(EvidenceBundle)`.
    pub bundle_digest: Sha256Digest,
    /// Standard Base64-encoded Ed25519 signature over `JCS(envelope without signature)`.
    pub signature_b64: NonEmptyString,
}

/// Normative `schema_version` for v3.1 evidence bundles (§9.1).
pub const EVIDENCE_BUNDLE_SCHEMA_V3_1: &str = "lynceus-bundle/v3.1";

/// Mitigation section recorded inside a sealed [`EvidenceBundle`] (§9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleMitigation {
    /// Finalized status (`NotInvoked`, `Verified`, `Refuted`, or `Incomplete`).
    pub status: MitigationStatus,
    /// Whether an anchored mitigation was invoked.
    pub invoked_and_anchored: bool,
    /// Number of validated paths evaluated for mitigation.
    pub validated_path_count: u64,
    /// Optional dominance proof reference.
    pub dominance_ref: Option<ArtifactId>,
    /// Optional all-paths universality proof reference.
    pub all_paths_ref: Option<ArtifactId>,
    /// Optional control run on the unmodified base.
    pub control_run_ref: Option<NonEmptyString>,
}

/// Patch section recorded inside a sealed [`EvidenceBundle`] (§9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlePatch {
    /// Finalized status (`NotRequested`, `Unavailable`, `AttemptedUnvalidated`, or `Validated`).
    pub status: PatchStatus,
    /// Optional diff digest (required for `Validated`).
    pub diff_digest: Option<Sha256Digest>,
    /// Optional resulting tree digest (required for `Validated`).
    pub applied_tree_digest: Option<Sha256Digest>,
    /// Optional artifact reference for patch application evidence.
    pub application_ref: Option<ArtifactId>,
}

/// Obligation snapshot recorded inside a sealed [`EvidenceBundle`] (§9.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BundleObligation {
    /// Obligation name.
    pub name: NonEmptyString,
    /// Whether still open.
    pub open: bool,
    /// Whether required for dismissal rules.
    pub required_for_dismissal: bool,
    /// Whether impacted by failure/incident/budget exhaustion.
    pub affected_by_failure: bool,
}

/// Complete canonical evidence bundle manifest excluding the detached [`Seal`] (§9.1, §9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceBundle {
    /// Schema version string (`"lynceus-bundle/v3.1"`).
    pub schema_version: NonEmptyString,
    /// Unique attempt identifier.
    pub attempt_id: AttemptId,
    /// Candidate identifier.
    pub candidate_id: CandidateId,
    /// Admission source pathway.
    pub source_type: SourceType,
    /// Digest of the original imported source record.
    pub source_record_digest: Sha256Digest,
    /// Repository identifier.
    pub repo_id: RepoId,
    /// Pinned Git commit SHA.
    pub repo_revision: GitCommitSha,
    /// Pinned base tree digest.
    pub base_tree_digest: Sha256Digest,
    /// Scope digest.
    pub scope_digest: Sha256Digest,
    /// Target resolution outcome.
    pub target_resolution: TargetResolution,
    /// Opaque target symbol handle (if resolved).
    pub target_symbol_id: Option<OpaqueSymbolId>,
    /// Pinned policy version.
    pub policy_version: PolicyVersion,
    /// Pinned policy digest.
    pub policy_digest: Sha256Digest,
    /// Winning decision rule ID.
    pub decision_rule_id: DecisionRuleId,
    /// Isolation profile label (e.g. `"core-napi"`).
    pub isolation_profile: NonEmptyString,
    /// Whether run was intentional `--static-only`.
    pub static_only: bool,
    /// Final verdict.
    pub verdict: FinalVerdict,
    /// Subject evaluated (`Patched` only for `R-Fix`).
    pub subject: VerdictSubject,
    /// Advisory flag (`true` only for `Dismissed*`).
    pub advisory: bool,
    /// Whether human review is required.
    pub review_required: bool,
    /// Proof origin for final verdict.
    pub proof_origin: ProofOrigin,
    /// Preserved base assessment.
    pub base_assessment: BaseAssessment,
    /// Sorted unique facts.
    pub facts: Vec<Fact>,
    /// Sorted unique caveats.
    pub caveats: Vec<Caveat>,
    /// Sorted unique uncertainty reasons.
    pub uncertainty_reasons: Vec<UncertaintyReason>,
    /// Recomputed coverage status.
    pub coverage_status: CoverageStatus,
    /// Sorted coverage assumptions.
    pub coverage_assumptions: Vec<NonEmptyString>,
    /// CAS reference to the canonical `CoverageReport` artifact.
    pub coverage_report_ref: ArtifactId,
    /// Ordered static/dynamic validated path IDs (order MUST be preserved, X-08).
    pub validated_path_ids: Vec<Vec<NonEmptyString>>,
    /// Optional static certificate artifact reference.
    pub static_certificate_ref: Option<ArtifactId>,
    /// Optional mitigation symbol handle.
    pub mitigation_symbol_id: Option<OpaqueSymbolId>,
    /// Mitigation details.
    pub mitigation: BundleMitigation,
    /// Patch details.
    pub patch: BundlePatch,
    /// Sorted remediation advice entries (at most one per tier).
    pub remediation: Vec<RemediationAdvice>,
    /// Optional comparison series identifier.
    pub comparison_id: Option<ComparisonId>,
    /// Optional regression scope reference.
    pub regression_scope_ref: Option<ArtifactId>,
    /// Base security test slot.
    pub before_security: TestRecord,
    /// Base regression test slot.
    pub before_regression: TestRecord,
    /// Patched security test slot.
    pub after_security: TestRecord,
    /// Patched regression test slot.
    pub after_regression: TestRecord,
    /// Ordered list of all referenced run records (order preserved, X-08).
    pub runs: Vec<RunRecord>,
    /// Sorted unique incident codes.
    pub incidents: BTreeSet<IncidentCode>,
    /// Sorted unique obligations.
    pub obligations: Vec<BundleObligation>,
    /// Budgets artifact reference.
    pub budgets_ref: ArtifactId,
    /// Optional model routing artifact reference.
    pub routing_ref: Option<ArtifactId>,
    /// Transition prefix artifact reference (`1..=frozen_seq`).
    pub transitions_ref: ArtifactId,
    /// Frozen transition sequence covered by this manifest (§10.3).
    pub frozen_seq: u64,
    /// Sorted unique inventory of referenced CAS artifacts (excluding manifest and seal).
    pub artifacts: Vec<ArtifactRecord>,
}
