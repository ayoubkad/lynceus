# Architecture of the Evidence-Based Security Verification CLI (`lynceus`)

**Document status.** Frozen normative architecture specification (**v3 Baseline**). The decisions, state transitions, data schemas, trust boundaries, and acceptance criteria in this document define the mandatory behavior of the implementation. No experimental validation of the product is presumed.

**Scope.** `lynceus` is a local-first, proof-carrying security verification CLI that processes SARIF 2.1.0, OSV, and GHSA alerts as well as candidates produced by the dataflow graph of AI applications (LLM, RAG, MCP). A candidate associates an alert with a specific target (the *sink*, a sensitive operation) in a pinned Git revision. Reachability establishes that an input can lead to the target. Impact additionally establishes an observed vulnerable behavior. A mitigation is a protection already present in the initial revision. A fix modifies an isolated copy of that revision.

**Normative keywords.** `MUST` and `MUST NOT` express mandatory requirements. `PROHIBITED` excludes the transition or effect described.

**Explicit assumptions.** The operator provides an identifiable Git revision and a trusted configuration stored outside the analyzed repository. Analyzer capabilities, host isolation mechanisms, and evidence storage MUST be verified on the host before relying on them. An unproven capability cannot satisfy an evidence obligation. The threat model in §4 specifies which components must remain trusted.

---

## Monorepo Architecture

```text
lynceus/
├── Cargo.toml                       # Rust workspace root (edition 2024)
├── package.json                     # pnpm workspace root + scripts
├── pnpm-workspace.yaml              # TypeScript package declarations
├── eslint.config.mjs                # Disciplinary guardrail (no-restricted-imports)
├── docs/
│   └── Architecture.md              # Frozen v3 normative specification
├── crates/                          # Deterministic core (Rust)
│   ├── core-policy/                 # FSM, CoverageReport, EvidenceBundle, DecisionEngine, PolicyGate, SQLite WAL, Ed25519
│   ├── core-intel/                  # Tree-sitter, AST Sanitizer, Call Graph, AI-Native Discovery, MCP Pinning
│   ├── core-sandbox/                # Hardened Docker runner (bollard), /work tmpfs, Startup Self-Test, Circuit Breaker
│   └── core-napi/                   # Thin napi-rs facade exposing opaque RepoSession
├── packages/                        # Orchestration, transports & CLI (TypeScript)
│   ├── agent-runtime/               # Roles (Investigator/Skeptic/Quarantined/PatchGen), Zod — ZERO direct I/O
│   ├── model-transport/             # Multi-LLM adapters (Cloud + Ollama/MLX) under single-use Rust authorization
│   ├── intake/                      # Raw SARIF / OSV / GHSA transport handed to Rust for validation
│   ├── notifier/                    # Desktop / GitHub Issue / Webhook delivery under single-use Rust authorization
│   └── cli/                         # Privileged `lynceus` entry point (`init`, `verify`, `scan-ai`, `watch`, `verify-bundle`)
└── benchmarks/
    ├── cve-reachability/            # Controlled true positives + false positives
    ├── ai-native/                   # Indirect Prompt Injection, MCP abuse, RAG SSRF / Cross-Tenant
    └── adversarial/                 # Adversarial resilience tests targeting Lynceus itself
```

---

## 1. P0 — State Machine, Mitigation Guard, and Concurrency

### a. Normative Decision

Phase 3 MUST produce `MitigationPendingVerification` whenever a protection is proposed and AST-anchored on a candidate path. Only `core-policy` may commit a state transition or finalize a verdict. The TypeScript runtime proposes events. Phase 4 verifies the protection on the initial revision. If any mitigation obligation remains indeterminate, the verdict MUST NOT be a dismissal and MUST preserve all positive evidence already acquired.

**Dismissal invariant.** No dismissal verdict (`DismissedUnreachable`, `DismissedMitigated`) is emitted without evidence of the required kind. This rule applies to advisory annotations, retries, and exports.

**Anti-downgrade guard.** `core-policy` MUST NOT enter `MitigationPendingVerification` on a bare textual claim from the Skeptic. The proposed guard symbol MUST first pass AST anchoring on a candidate path; otherwise, it is recorded as an `UnverifiedClaim` and does not trigger `R-Mitigation`. Furthermore, failing dismissal guards in `MitigationPendingVerification` due to incomplete coverage MUST NOT block `SandboxPending(Reachability)` when a testable impact hypothesis exists; `MitigationIncomplete` is recorded to prohibit dismissal while impact verification proceeds.

### b. Specification

#### Identity and States

An attempt begins upon admission of a normalized candidate. `core-policy` binds `attempt_id` to `candidate_id`, repository identity, `repo_revision`, `base_tree_digest`, target, scope, and policy digest. Invalid input prior to admission produces a traceable ingestion error and never results in a security dismissal.

The states below are `PipelineState` values. `Finalized` holds a reference to a sealed verdict. All other states carry no publishable `FinalVerdict`. Proven facts, uncertainties, caveats, and test purpose are tracked separately and never cleared by a transition.

| Source state | Event and guard | Target state and mandatory effect |
|---|---|---|
| Admission | Candidate validated by Rust (external intake or AI discovery) | `Queued`. Freeze identity and open the attempt log. |
| `Queued` | Index and scope requested | `Analyzing`. Build `CoverageReport` (§2). For AI discovery, revalidate the pre-supplied path. |
| `Analyzing` | Relevant coverage incomplete or unknown (takes precedence even if a static path was found) | `UnknownCoverageGap`. Preserve already validated paths and prohibit dismissals. |
| `Analyzing` | Complete coverage and absence of path proven | `Deciding` with static unreachability certificate. |
| `Analyzing` | Complete coverage and feasible path validated | `StaticReachable`. Record the static witness. |
| `Analyzing` | Any other completed analysis (e.g., possible path without established feasibility) | `Investigating`. Mark unresolved obligations. |
| `StaticReachable`, `UnknownCoverageGap` | Investigation authorized by policy | `Investigating`. Investigator proposes, Rust verifies AST anchoring, Skeptic receives validated items only. |
| `StaticReachable`, `UnknownCoverageGap` | Investigation not requested or not authorized by policy (e.g., `--static-only`) | `Deciding`. Preserve static witness and coverage status without recording an error or cancellation. |
| `Investigating` | AST-anchored protection on a candidate path invoked to justify dismissal | `MitigationPendingVerification`. Open the mitigation obligation before any dismissal conclusion. |
| `Investigating` | No pending mitigation and unrefuted testable hypothesis | `LikelyReachable`. Prepare a reachability or impact test. |
| `Investigating` | Investigation finished with no further verification requested | `Deciding`. Preserve independent facts and stopping reasons. |
| `MitigationPendingVerification` | Complete coverage, dominance, and universal protection established; test authorized | `SandboxPending(Mitigation)`. Test on unpatched base. |
| `MitigationPendingVerification` | Guard missing, uncertain, or coverage incomplete, AND testable impact hypothesis exists and is authorized | `SandboxPending(Reachability)`. Record `MitigationIncomplete` (prohibiting dismissal) and proceed to test impact on base. |
| `MitigationPendingVerification` | Guard missing, uncertain, or test unavailable, AND no impact test is authorized | `Deciding` with `MitigationIncomplete` and mandatory review. |
| `LikelyReachable` | Test authorized | `SandboxPending(Reachability)`. Test on unpatched base. |
| `LikelyReachable` | Test impossible | `Deciding` with typed cause and available evidence. |
| `SandboxPending(Mitigation)` | Test completion, error, or interruption | `Deciding`. Classify control as `Verified`, `Refuted`, or `Incomplete`. |
| `SandboxPending(Reachability)` | Test completion, error, or interruption | `Deciding`. Retain only admissible observations per §5. |
| `Deciding` | `DemonstratedImpact` established on base, fix requested and available, no fix attempt started | `SandboxPending(Fix)`. Freeze `base_assessment` and run §3 comparison. Takes precedence over closure. |
| `SandboxPending(Fix)` | Comparison completed, impossible, or interrupted | `Deciding`. Attach results without modifying `base_assessment`. |
| `Deciding` | No remaining work (all artifacts already redacted per §3.b) | `Sealing`. Apply §5 matrix deterministically and prepare canonical bundle. |
| `Sealing` | Write, signature, and read-back verification atomically validated | `Finalized`. Make verdict and bundle identifier exportable together. |
| `Sealing` | Sealing or persistence failure | `PublicationBlocked`. Keep alert open and report technical error. |
| `PublicationBlocked` | Operator/system retry with identical content, verifiable log, and `retry_count < max_seal_retries` | `Sealing`. Retry publication idempotently. |
| `PublicationBlocked` | Content lost, `max_seal_retries` exhausted, or operator aborts | `Aborted`. Alert kept open for human handling; no verdict published. |
| `Finalized`, `Aborted` | Any subsequent business event | No transition. A new evaluation opens a new `attempt_id`. |

**Stops, cancellation, and concurrency.** From `Queued`, `Analyzing`, `UnknownCoverageGap`, `StaticReachable`, `Investigating`, `LikelyReachable`, `MitigationPendingVerification`, or any `SandboxPending` variant, a cancellation, failure, or budget exhaustion interrupts active work and transitions to `Deciding` with a typed cause before any new scheduling. An in-flight mitigation becomes `Incomplete`; an interrupted fix remains `AttemptedUnvalidated`. Already-verified standalone positive proofs (`DemonstratedImpact`, `ConfirmedReachable`) are preserved. From any non-terminal state, if `core-policy` cannot establish attempt identity or recover a consistent log, it transitions to `PublicationBlocked` and prohibits publication. On restart, `core-policy` first checks whether a seal is already finalized; otherwise it applies the interruption rule to the last durable state (or `PublicationBlocked` if sealing had started).

Each event carries `attempt_id`, expected state, and expected `seq`. Rust verifies and commits the transition and its redacted artifacts in one atomic transaction. An identical duplicate returns the recorded effect. Late callbacks, concurrent sequence numbers, or out-of-table transitions are rejected and logged without mutating state. Bounded test repairs stay within `SandboxPending` and record each run in `runs[]`; modifying a test updates `test_digest` and restarts before/after comparison.

**Forbidden transitions.** No shortcut from investigation, a model output, or a waiting state to a final verdict. No direct transition from `MitigationPendingVerification` to a dismissal. No substitution of a post-patch test for the check of an existing mitigation. Phase 5 export rereads the sealed bundle without recomputing or altering the verdict.

#### Evidence Obligations

- **Unreachability.** `CoverageReport.status == CompleteWithinScope`, `target_resolution == Resolved`, and exhaustive traversal connects no admissible entry point to the target.
- **Dominance.** For every admitted path to the target, under sound dataflow/aliasing analysis (§2), Rust establishes that before any sensitive use, the guard applies to the tainted value in question. On the rejection branch, flow terminates; on the transformation branch, only the controlled value reaches the target. Unjustified reassignment invalidates the proof.
- **Universality.** `CompleteWithinScope`, non-empty path set, and every path to the target (including returns and error branches) is dominated by the guard.
- **Observation.** The trusted sandbox oracle attests that the control input reached the identified guard and was rejected/neutralized per a pre-defined assertion, alongside a liveness check confirming path availability. Missing output, crashes, or mere absence of impact leave verification `Incomplete`.

### c. Acceptance Criteria

| Case | Input or event | Required result |
|---|---|---|
| M-A | Skeptic cites an AST-anchored symbol on the path in phase 3 | `MitigationPendingVerification` recorded. No dismissal export possible. |
| M-B | A branch bypasses the guard, or the controlled value is replaced | `NeedsHumanReview` even if a point test passes. |
| M-C | All static conditions established, then mitigation check times out | `NeedsHumanReview` with `MitigationIncomplete` and `Timeout`, even with a proven static path. |
| M-D | Guard protects all paths under `CompleteWithinScope` and control check attributes rejection to guard on base | Advisory `DismissedMitigated` after sealing, absent conflict. |
| M-E | Control check observes impact despite proposed guard | Mitigation `Refuted`; `DemonstratedImpact` on base if observation is valid. |
| M-F | Late callback after closure, or two events claim the same `seq` | Single transition committed; no second verdict for the attempt. |
| M-G | Bundle write fails after verdict calculation | `PublicationBlocked`, no verdict published. Idempotent retry up to `max_seal_retries`. |
| M-H | Skeptic cites a non-existent or off-path symbol under `UnknownCoverageGap` with a valid static witness | Recorded as `UnverifiedClaim`; does not trigger `R-Mitigation` or downgrade `ConfirmedReachable`. |

---

## 2. P0 — Graph Completeness and Advisory Dismissal Scope

### a. Normative Decision

`core-intel` MUST produce a `CoverageReport` per candidate and per scope. `core-policy` recomputes its status from the mandatory obligations and their justifications. Any uncertainty capable of affecting reachability, dominance, or protection effectiveness prohibits **both** dismissals. Unknown relevance is treated as `Relevant`.

`Dismissed*` verdicts remain **advisory-only**. The CLI and SARIF export MUST keep the original alert visible, attach an annotation, and omit automatic `suppressions`, closures, exclusions, or severity downgrades until an independent benchmark evaluation approves a new policy version.

### b. Specification

#### Mandatory Coverage Obligations

| Obligation | Justification required to conclude `Satisfied` |
|---|---|
| 1. Files & configurations | Reconcile revision manifest and declared configurations against indexed files; identify ignored/missing generated files, parse errors, and unexamined variants. |
| 2. Entry points | Reconcile build, registration, and exposure declarations against resolved symbols (CLI commands, routes, exported functions, jobs, event handlers, callbacks, AI/MCP tools). Justify inapplicable categories. |
| 3. Dependencies | Inventory internal code, direct/transitive libraries, native/generated components, dynamic plugins, and external services; distinguish build/test/runtime usage. |
| 4. Resolution | Analyze source or apply a versioned summary for every relevant dependency covering calls, returns, callbacks, and data effects. Opaque components remain gaps unless excluded with proof. |
| 5. Indirect calls | Establish conservative target sets for dynamic dispatch, reflection, dynamic imports, DI, decorators, and callbacks, linking registration to invocation; otherwise record site and cause. |
| 6. Graph closure | Reconcile forward and backward traversals with unresolved sites across the manifest until fixed point; document any early termination. |
| 7. Dataflow & aliasing soundness | Required whenever `Dominance` is evaluated: verify that aliasing, mutable shared state, and exception paths cannot bypass or reassign the guarded value; otherwise `Dominance` remains `Indeterminate`. |

#### Logical Coverage Contract

```text
CoverageReport {
  report_id, candidate_id, repo_revision
  target_resolution: Resolved | Missing | Ambiguous
  target_symbol_id?
  scope: { manifest_digest, build_variants[], configurations[], languages[],
           module_ids[], expected_files[], entry_sources[], exclusions[] }
  analyzers[]: { id, version, supported_constructs[], rules_digest }
  modules[]: { id, expected_files[], indexed_files[], entry_ids[],
               dependency_ids[], checks[], status }
  entries[]: { id, kind, source_ref, configuration, symbol_id?, resolution, evidence_refs[] }
  dependencies[]: { id, kind, usage, version_or_digest?, treatment, summary_ref?, evidence_refs[] }
  indirect_calls[]: { site_id, kind, possible_targets[], completeness_check }
  gaps[]: Issue
  uncertainties[]: Issue
  checks[]: { obligation, subject_id, result, evidence_refs[], reason? }
  graph_digest?, path_refs[], traversal_ref?, status
}
Issue { id, site_or_module, cause, affected_claims[], relevance, justification_ref? }
result    = Satisfied | Failed | Unknown | NotApplicable
relevance = Relevant | Unknown | ExcludedWithProof
treatment = Analyzed | Modeled | ExcludedWithProof | Unresolved
status    = CompleteWithinScope | Incomplete | Indeterminate
```

An empty `gaps[]` list never serves on its own as a completeness certificate. `Incomplete` takes precedence over `Indeterminate`, which takes precedence over `CompleteWithinScope`. Any change to revision, manifest, analyzer, summary, or configuration invalidates certificate reuse.

### c. Acceptance Criteria

| Case | Condition | Required result |
|---|---|---|
| C-A | No gaps reported, entry-point inventory unverified | `Indeterminate`, no dismissal. |
| C-B | Unresolved relevant callback outside known backward traversal | `Incomplete`, `UnknownCoverageGap`, no dismissal even if a guard test succeeds. |
| C-C | Opaque transitive dependency with unknown influence | Both dismissals prohibited; manual exclusion does not lift block. |
| C-D | Incomplete module proven independent across all variants | Gap remains visible; other satisfied obligations allow `CompleteWithinScope` for candidate. |
| C-E | All obligations satisfied, `target_resolution == Resolved`, no path reaches target | Advisory `DismissedUnreachable`; SARIF alert visible without `suppressions`. |
| C-F | New configuration adds an entry point | Old certificate rejected; new attempt re-evaluates paths and dominance. |

---

## 3. P0 — Verifiable, Sealed EvidenceBundle

### a. Normative Decision

Rust MUST bind every verdict—including `NeedsHumanReview`—to a sealed evidence manifest, its content-addressed artifacts, and the exact policy version. It preserves `base_assessment` (including its `rule_id`) even when the final verdict is `ValidatedFix`, and embeds structured `remediation` metadata so all reports and notifications project strictly from signed data.

### b. Specification

#### Data Schema

```text
EvidenceBundle {
  schema_version, attempt_id, candidate_id, source_type, source_record_digest
  repo_id, repo_revision, base_tree_digest
  target_resolution: Resolved | Missing | Ambiguous, target_symbol_id?
  policy_version, policy_digest, decision_rule_id, isolation_profile
  verdict, subject: Base | Patched, advisory, review_required
  caveats[]: { code, detail, evidence_refs[] }
  base_assessment: { verdict, proof_origin, rule_id, evidence_refs[] }
  proof_origin: Static | RuntimeObserved | Both | None
  facts[]: { claim, subject, origin, status, evidence_refs[] }
  uncertainty_reasons[]: { code, phase, subject, affected_claims[], evidence_refs[] }
  coverage_status, coverage_assumptions[], coverage_report_ref
  validated_path_ids[][], static_certificate_ref?, mitigation_symbol_id?
  mitigation: { status, dominance_ref?, all_paths_ref?, control_run_ref? }
  patch: { status, kind?, diff_digest?, applied_tree_digest?, application_ref? }
  remediation: { tier, upgrade?: { package, installed, fixed_range, relation },
                 patch_ref?, unverified_guidance_ref? }
  before: { security: TestRecord, regression: TestRecord }
  after:  { security: TestRecord, regression: TestRecord }
  runs[]: Run
  transitions_ref, artifacts[]: { id, kind, digest, length }
}
TestRecord { test_id?, test_digest?, oracle_digest?, status, run_refs[], reason? }
Run {
  run_id, purpose, subject, tree_digest, patch_digest?, test_digest, oracle_digest
  environment: { image_digest, runtime_id, runner_digest, config_digest,
                 dependency_manifest_digest, installed_dependencies_digest,
                 fixtures_digest, service_state_ref, sandbox_profile_digest }
  reproducibility, completion, assertion_result, expected_ref, observed_ref?
  sandbox_exit_code?, sandbox_infra_error?, tainted_stderr_excerpt?
}
Seal { canonicalization_version, hash_algorithm, bundle_digest,
       signature_algorithm, key_id, sealed_at, signature }
```

- **Separation of `mitigation.control_run_ref` and `before.security`:** Mitigation verification runs are referenced exclusively by `mitigation.control_run_ref`. `before.security` is reserved strictly for the baseline security test paired with `after.security` using identical `test_digest` and `oracle_digest`.
- **Redaction before `Deciding`:** `SecretRedactor` scrubs sensitive data from every artifact **at recording time before `Deciding`**. The decision engine evaluates only redacted, export-ready artifacts, eliminating any backward transition from `Sealing`.

#### Before-and-After Modification Comparison

Each `TestRecord` entry is `Pass`, `Fail`, `Inconclusive`, `NotRun`, or `NotApplicable`. For `ValidatedFix`, the security oracle expresses an identical safety property before and after modification, and the regression suite MUST be a policy-defined, non-empty, digest-pinned **reference regression scope** (either the full repository suite or the affected module and its direct dependents):

| Artifact | Unpatched base | Modified copy in `/work` |
|---|---|---|
| Security test | `before.security = Fail` with expected violation reproduced and impact demonstrated | `after.security = Pass` with the same stimulus and the property restored |
| Reference regression suite | `before.regression = Pass` on the pinned reference regression scope | `after.regression = Pass` on the identical pinned scope, with no test removed or skipped |

If `CoverageGap` exists alongside `DemonstratedImpact`, `ValidatedFix` is scoped explicitly to the verified stimulus/oracle and records the coverage limitation in `caveats[]`.

#### Canonicalization, Signing, and Offline Verification

1. **Canonical JSON (RFC 8785 JCS):** The manifest excluding `Seal` is serialized using **RFC 8785 (JCS)**. Floating-point numbers are PROHIBITED at the schema level; integers are constrained to IEEE-754 safe bounds ($[-2^{53}+1, 2^{53}-1]$), with larger integers encoded as decimal strings. Sets are sorted by stable identifier before serialization. Unknown or duplicate fields are rejected.
2. **Signature (`Seal`):** The signing service signs the canonical encoding of `(domain="EvidenceBundle", canonicalization_version, hash_algorithm="sha256", signature_algorithm="ed25519", key_id, sealed_at, bundle_digest)`. `sealed_at` (RFC 3339 UTC) enables offline verification against key-revocation timestamps.
3. **Append-only ledger & projections:** The ledger atomically publishes `(attempt_id, manifest, artifacts, seal)` after read-back validation. Markdown, SARIF, and notifications are projections referenced by digest.
4. **Offline audit (`lynceus verify-bundle`):** Verifies key authorization and revocation window against `sealed_at`, signature, SHA-256 digests, byte lengths, reference resolution, `CoverageReport` status recomputation, and §5 policy replay. Any discrepancy yields `InvalidEvidence` (never a verdict) and keeps the alert open.

### c. Acceptance Criteria

| Case | Test fixture manipulation | Required result |
|---|---|---|
| E-A | Intact export, known policy and valid key | Reader reproduces identical candidate, origins, `rule_id`, and verdict. |
| E-B | Modify verdict, policy, revision, remediation, or artifact and recompute digests without authorized signature | `InvalidEvidence`. No consumable decision. |
| E-C | Remove `CoverageReport`, substitute revoked/unknown key, or present another attempt's bundle | Rejected even if remaining export is consistent. |
| E-D | Process exits 0 without assertion; `stderr` claims success | `Inconclusive`. No observed success. |
| E-E | Post-fix security test passes; pinned regression scope missing, modified, or interrupted | `ValidatedFix` prohibited. Reason and `base_assessment` preserved. |
| E-F | Violation reproduced on base, comparison satisfies table, diff verified | `ValidatedFix` on copy; `DemonstratedImpact` and base `rule_id` preserved in `base_assessment`. |
| E-G | Attempt to rewrite ledger, or signer unavailable | Rewrite rejected, or `PublicationBlocked`. No downgrade to unsigned export. |

---

## 4. P0 — Trust Boundaries, Snapshots, Budgets, and Isolation

### a. Normative Decision

`packages/agent-runtime` orchestrates roles and validates shapes with zero direct I/O. Rust owns authoritative state, budgets, capabilities, evidence validation, and verdicts. All network transports (`model-transport`, `intake`, `notifier`) are separated from `agent-runtime`, and `core-policy` is the sole authority authorizing outbound communications.

The single-process `core-napi` profile requires trusting the TypeScript runtime and its dependencies. When compromise of that runtime is in scope, the isolated `core-rpc` profile is MANDATORY and MUST fail closed on startup if OS confinement cannot be verified.

### b. Specification

#### Immutable Snapshot (TOCTOU Prevention)

To prevent Time-of-Check-to-Time-of-Use (TOCTOU) races against a live developer working tree, `RepoSession.openTrustedRepo(repo_root, revision)` MUST read exclusively from an **immutable Git snapshot** of `revision` (directly from the Git object database or an isolated read-only `git archive` staging directory from which `base_tree_digest` is computed). Live mutable working-tree files are never read directly during verification.

#### Mandatory Budgets (Denial-of-Wallet Protection)

`core-policy` enforces three mandatory per-attempt resource budgets:
- `max_steps`: maximum state transitions / tool invocations.
- `max_tokens`: maximum cumulative input + output tokens across all LLM roles.
- `max_wall_clock_ms`: maximum elapsed wall-clock time per attempt.

Exhausting any budget triggers immediate interruption to `Deciding` with `BudgetExhausted`.

#### Component Responsibilities & 3-Domain Isolation (`core-rpc`)

| Component | Responsibility and boundary |
|---|---|
| `packages/cli` | Trusted startup, repo/revision/profile selection, `RepoSession.openTrustedRepo`, verified projection export. |
| `packages/agent-runtime` | Role routing, Zod validation, action/state proposals. Zero direct FS, network, secret, or Docker access (CI-enforced via ESLint `no-restricted-imports` + DI). |
| `packages/model-transport` | Cloud + local LLM protocol adapters. Consumes only single-use Rust-authorized requests; holds provider secrets isolated from `agent-runtime`. |
| `packages/intake` | SARIF reads and OSV/GHSA transport under Rust network policy; passes raw payloads to Rust as `UntrustedIntel`. |
| `packages/notifier` | Desktop, GitHub Issue, and pre-approved Webhook delivery under single-use Rust authorization; holds notification secrets isolated from `agent-runtime`. |
| `core-intel` & `core-policy` | Immutable snapshot indexing, AST sanitization, coverage, opaque IDs, role/budget/taint enforcement, `SecretRedactor`, sealing. |
| `core-sandbox` | Sole holder of Docker control privileges. Read-only snapshot mount, ephemeral `/work` tmpfs, offline dependencies, unprivileged user, `--cap-drop=ALL`, strict CPU/RAM/PID/timeout quotas, zero Docker socket or host secrets. |

In the isolated **`core-rpc`** profile, the trusted launcher starts **three separate OS privilege domains**:
1. **`rust-supervisor`:** Holds snapshot read access, `ledger.sqlite`, CAS, Ed25519 signer, Docker control, and policy authorization.
2. **`ts-agent-runtime`:** Dedicated unprivileged identity with zero network sockets, zero repository/secret/ledger filesystem access, communicating solely over an authenticated private Unix socket.
3. **`trusted-egress-transport`:** Hosts `model-transport`, `intake`, and `notifier` with allowlisted network egress and destination secrets only; zero access to repository files, Docker, or signing keys.

#### Authorizing Outbound Exchanges & Output Sanitization

1. Rust denies by default and issues a single-use authorization bound to `(operation, destination, method, session_id, payload_digest)`. Transports reject un-reauthorized redirects and never fall back to unauthorized providers.
2. In `--local-only` mode, models are restricted to explicitly approved loopback endpoints, and remote `intake` and remote `notifier` targets are disabled unless an explicitly authorized local mirror/target is configured. The sandbox remains `--network=none` in all modes.
3. `SecretRedactor` scrubs credentials before outbound model/notification payloads and JSONL trace writes. Markdown exporters strip external images (`![]()`) and restrict links to allowlisted domains.
4. **Retention vs. Append-Only:** Ephemeral JSONL traces (`repos/<repo_id_hash>/traces/`) support configurable TTL purging. `ledger.sqlite` and `objects/sha256/` remain append-only under a separate archival policy.

### c. Acceptance Criteria

| Case | Check | Required result |
|---|---|---|
| F-A | Introduce forbidden I/O import into `packages/agent-runtime` | CI failure (disciplinary). |
| F-B | From isolated `ts-agent-runtime` identity, attempt to read canary repo file, dummy secret, Docker socket, or open network socket | Denied by OS even outside `PolicyBoundTools`. |
| F-C | Present supervisor with out-of-context role, cross-session ID, or consumed authorization | Logged refusal; no operation or transition. |
| F-D | Request remote model, remote advisory, or remote webhook in `--local-only` mode (including via redirect) | No remote connection; reason preserved. |
| F-E | Send approved model request containing dummy secret | Transport receives redacted payload only. |
| F-F | Start isolated profile without verifiable confinement or channel authentication | Explicit abort; no single-process fallback. |

---

## 5. P1 — Deterministic Verdict Arbitration & Proof Origin

### a. Normative Decision

The engine maintains six `FinalVerdict` values. It first determines `base_assessment` on the initial revision, then evaluates `R-Fix`. A single primary verdict is emitted per attempt. An incident invalidates dependent observations without erasing already-verified standalone positive proofs. Any infrastructure incident or cancellation prohibits both dismissals.

### b. Taxonomy & Priority Matrix

| Verdict | Subject and precondition | Allowed `proof_origin` | Effect |
|---|---|---|---|
| `ConfirmedReachable` | Base. Feasible static witness or observed reach, no demonstrated impact, no verified protection | `Static`, `RuntimeObserved`, or `Both` | Keep alert open; record origin and caveats. |
| `DemonstratedImpact` | Base. Valid run establishes reach and vulnerable behavior per oracle | `RuntimeObserved` or `Both` | Preserve impact finding scoped to evaluated environment. |
| `ValidatedFix` | Modified copy. Impact on base, verified diff, full §3 comparison | `RuntimeObserved` | Attach to diff; preserve `base_assessment`. |
| `DismissedUnreachable` | Base. Static absence certificate under `CompleteWithinScope`, no blocking incident | `Static` | Advisory only. |
| `DismissedMitigated` | Base. Dominance + universality under `CompleteWithinScope` + observed sandbox check | `Both` mandatory | Advisory only. |
| `NeedsHumanReview` | Base. Review mandated or no admissible conclusion, with explicit reason(s) | `None` (retained fact origins in `facts`) | Keep alert open and surface remaining checks. |

**First matching rule** (evaluated deterministically in order, independent of arrival order):

| Rule | Condition on the base | Selected diagnosis |
|---|---|---|
| `R-Conflict` | Incompatible admissible evidence (e.g., valid absence cert + positive witness, or fully verified mitigation + valid impact) or disputed evidence identity affecting the decision | `NeedsHumanReview` |
| `R-Impact` | Impact demonstrated by a valid run (any incomplete mitigation proposal is marked `Refuted` on the exploited path) | `DemonstratedImpact` |
| `R-Mitigation` | AST-anchored protection invoked where an obligation remains indeterminate (with no demonstrated impact) | `NeedsHumanReview` (preserve positive facts) |
| `R-Mitigated` | Mitigation fully verified and dismissal authorized | `DismissedMitigated` |
| `R-Unreachable` | Unreachability proven and dismissal authorized | `DismissedUnreachable` |
| `R-Reachable` | Independent reachability proof (even with `CoverageGap`, `InfraError`, `Timeout`, `PartialEvidence`, `BudgetExhausted`, or `Cancelled`) | `ConfirmedReachable` |
| `R-Default` | Any remaining combination (including explicit cancellation without standalone positive proof) | `NeedsHumanReview` |

**Cancellation rule:** Explicit cancellation stops in-flight work, prohibits `Dismissed*` and uncompleted `ValidatedFix`, and records `Cancelled` with `review_required = true`, but does NOT erase an already-verified `DemonstratedImpact` or `ConfirmedReachable`.

**`review_required` vs. `caveats[]`:** `review_required` is `true` for `NeedsHumanReview`, `Cancelled`, `InfraError`/`Timeout` on an open obligation, or `AttemptedUnvalidated` fix. Non-blocking coverage limitations that do not invalidate a standalone positive witness are recorded in `caveats[]`.

**Fix arbitration (`R-Fix`):** Replaces the primary verdict with `ValidatedFix` (`subject = Patched`) only if `base_assessment.verdict == DemonstratedImpact` and all §3 comparison conditions are met.

### c. Acceptance Criteria

| Case | Facts provided to the engine | Required result |
|---|---|---|
| V-A | Feasible static witness, `--static-only` (no investigation/run requested) | `ConfirmedReachable / Static`, `review_required = false`. |
| V-B | Observed reach alone, then with independent static witness | `ConfirmedReachable / RuntimeObserved`, then `Both`. |
| V-C | Service outage with, then without, standalone static proof | `ConfirmedReachable / Static` (`InfraError`, `review_required = true`), then `NeedsHumanReview`. |
| V-D | Mitigation test interrupted despite static proof (no impact) | `R-Mitigation` overrides `R-Reachable`; witness retained in `facts`. |
| V-E | Impact observation from non-reproducible environment | Observation invalidated; without other proof, `NeedsHumanReview`. |
| V-F | Valid absence certificate and valid positive observation on same base | `R-Conflict`, alert preserved. |
| V-G | Valid impact on base, then timeout or cancellation during fix regressions | `DemonstratedImpact` on base, fix unvalidated, `review_required = true`. |
| V-H | Isolated negative check without sufficient coverage or witness | `NeedsHumanReview`. |
| V-I | Same admissible facts presented in different order | Identical rule, verdict, origins, and reasons. |
| V-J | Valid `DemonstratedImpact` alongside an incomplete mitigation proposal | `R-Impact` overrides `R-Mitigation`; `DemonstratedImpact` emitted and mitigation marked `Refuted`. |

---

## 6. CLI Workflows, CVE Symbol Resolution & Watch Mode

### a. Command Surface (`verify` vs `watch`)

| Command | Mode | Role |
|---|---|---|
| `lynceus init` | Setup | Creates operator config and Ed25519 keys outside any target repo (`~/.config/lynceus/`). |
| `lynceus verify` | One-shot | Verifies findings on a pinned revision (`--repo`, `--rev`) from `--sarif`, `--cve`, or `--source osv`. |
| `lynceus scan-ai` | One-shot | Runs AI-native discovery (§8) through `core-intel` and converges into Phase 3. |
| `lynceus watch` | Scheduled Delta | Monitors registered repos (`watch add/install/status`) via OS timers (`launchd`, `systemd`, Task Scheduler) or CI `cron`, invoking `verify` only on deltas. |
| `lynceus verify-bundle` | Offline Audit | Re-verifies signatures, `sealed_at` revocation window, SHA-256 digests, coverage status, and §5 rules. |

### b. CVE Target Symbol Resolution

Before Phase 2 reachability, `core-policy` and `core-intel` resolve the affected target symbol via a three-tier hierarchy:

1. **Structured Advisory Imports (0 tokens):** Extract `affected_functions` or `imports` directly from OSV/GHSA metadata.
2. **Fix Commit Diff Extraction:** When no symbol is listed but a fix commit reference exists, fetch the diff **only from `core-policy`-allowlisted hosts** (e.g., `github.com`, `gitlab.com`; disabled in `--local-only`). Extract modified functions via AST diff (or tool-less Quarantined Extractor) and **verify that the extracted symbol exists in the AST of the installed dependency version**.
3. **Fail-Closed Ambiguity:** If neither yields an unambiguous, AST-verified target symbol, set `target_resolution = Ambiguous` (dismissals prohibited; resolves to `NeedsHumanReview`).

### c. Delta Tracking & Zero-Token Gate in `watch`

- `ledger.sqlite` maintains:
  - `watched_repos(repo_id, path, branch, repo_revision, lockfile_sha256, index_digest, last_checked_at)`
  - `advisory_seen(repo_id, advisory_id, advisory_digest, modified_at, first_seen_at, last_notified_verdict)`
- **Snapshot rule:** `watch` evaluates the pinned `HEAD` via Git object snapshot (§4.b), never executes `git pull`, and never mutates the working tree.
- **Re-evaluation triggers:** A cycle re-evaluates an advisory when (1) it is unseen, (2) its `advisory_digest` or `modified_at` changed, (3) `lockfile_sha256` changed, or (4) `repo_revision` or `index_digest` changed (re-running the zero-token static gate on previously `DismissedUnreachable` advisories to catch newly introduced call sites).
- **Zero-Token Gate & Notification Trigger:** Advisories resolving to `DismissedUnreachable` under `CompleteWithinScope` are recorded silently with zero LLM tokens. Notifications fire **exclusively after `Finalized` sealing** for `DemonstratedImpact`, `ConfirmedReachable`, `NeedsHumanReview`, and `ValidatedFix` (silent for `DismissedUnreachable`, and silent for `DismissedMitigated` unless opted in).

---

## 7. Remediation Tiers & Safe Notification Contract

### a. Three-Tier Remediation Model (`RemediationAdvice`)

All remediation metadata is embedded in `EvidenceBundle.remediation` before sealing:

| Tier | Source & Validation | Verification level | Allowed in `watch` | Allowed in `verify` |
|---|---|---|---|---|
| **1. Deterministic Upgrade** | OSV/GHSA `fixed` range + lockfile relation (direct vs transitive). `fixed_version` MUST pass a **Strict Grammar Validator** (SemVer / PEP 440 only; no whitespace/newlines/free text). | Deterministic metadata (no LLM) | Yes (one-line summary) | Yes (full details) |
| **2. Sandbox-Validated Fix** | `Patch Generator` diff passing §3 `before/after` security and pinned regression checks | `ValidatedFix` (`RuntimeObserved`) | Reference only (`ValidatedFix available`) | Yes (unified diff + `patch_digest`) |
| **3. Unverified Guidance** | Agent workaround when no upgrade exists or Docker is unavailable | `UNVERIFIED — Review Required` | **Forbidden** | Yes (explicitly labeled unverified) |

### b. Safe Notification Boundary

- Neither `packages/agent-runtime` nor any LLM may send notifications or control notification text.
- Notifications are rendered exclusively from a deterministic `core-policy` template after `Finalized` sealing and dispatched via `packages/notifier` under single-use Rust authorization.
- **Privacy & Redaction:** Payloads contain only structured, redacted fields (`advisory_id`, `repo_id`, `verdict`, `proof_origin`, validated `deterministic_upgrade`). `local_bundle_path` is permitted **only** in local Desktop notifications; outbound Webhooks and GitHub Issues receive only `attempt_id` + `bundle_digest` (or a configured CI artifact URL). Raw code snippets, advisory prose, and `stderr` excerpts are prohibited.

---

## 8. AI-Native Discovery, AST Sanitizer & Multi-LLM Layer

### a. AI-Native Discovery (`scan-ai`) & MCP Pinning

- **AI Dataflow Primitives (`core-intel`):** Tree-sitter queries tag `UNTRUSTED_SOURCE` (HTTP inputs, RAG documents, external webhooks), `LLM_CALL` (model invocation sinks), `RETRIEVER` (vector/search queries), and `TOOL_SINK` (MCP tool handlers, shell/HTTP/SQL executors) to build the AI Dataflow Graph and emit `FindingCandidate`s that converge into Phase 3.
- **MCP Schema Pinning:** `core-intel` hashes declared MCP tool schemas (SHA-256) against pinned baselines to detect schema drift or rug-pull tool description changes, while `core-policy` enforces least-privilege tool validation independently of schema stability.
- **AST Sanitizer:** Before any code slice crosses `core-napi` to `agent-runtime`, `core-intel` strips comments and non-critical string literals via Tree-sitter and flags scanner-tampering / prompt-injection patterns as findings.

### b. Multi-LLM & Role-Based Routing

- **Model-Agnostic Abstraction:** `packages/model-transport` supports native cloud APIs (Anthropic, OpenAI, Google) and OpenAI-compatible local servers (Ollama, MLX, vLLM) via a unified `ModelAdapter` contract.
- **Role-Based Routing & Cross-Model Skeptic:** Operators can assign distinct models per role (`quarantined`, `investigator`, `skeptic`, `patch_generator`) in `~/.config/lynceus/config.yaml`. Running `skeptic` on a different model family than `investigator` mitigates self-confirmation bias.
- **Local-Model Compatibility:** `agent-runtime` supports dual tool-calling (`native` tool calls vs `JSON-Action` structured fallback) and Zod schema normalization with a capped 2-attempt auto-repair loop before failing closed to `NeedsHumanReview`.

---

## 9. Local Storage Layout, Sandbox Resilience & Operational Criteria

### a. Storage Separation (v0.1 Local-First)

Target repositories remain strictly **read-only**. All state, indexes, keys, and sealed artifacts live outside the repository under Rust ownership:

- **`~/.config/lynceus/`:** Operator `config.yaml` and Ed25519 keys (`operator.key` with `0600` permissions, `operator.pub`).
- **`~/.local/share/lynceus/ledger.sqlite`:** Atomic **SQLite WAL** ledger (`PRAGMA synchronous = FULL`) storing `attempts`, `transitions`, `artifacts`, `sealed_verdicts`, `watched_repos`, and `advisory_seen`, with DB triggers enforcing append-only immutability on `transitions` and `sealed_verdicts`.
- **`~/.local/share/lynceus/objects/sha256/`:** Content-Addressed Storage (CAS) holding immutable `CoverageReport`, `Run`, `Patch`, and canonical `EvidenceBundle` artifacts keyed by SHA-256.
- **`~/.local/share/lynceus/repos/<repo_id_hash>/`:** Per-repository isolated `index.sqlite` (incremental Tree-sitter cache keyed by file SHA-256) and TTL-purged, `SecretRedactor`-scrubbed JSONL traces.

### b. Sandbox Startup Self-Test, Failure Isolation & Circuit Breaker

- **Startup Isolation Self-Test:** Before executing any Phase 4 verification in a session, `core-sandbox` runs a lightweight canary container verifying that `--network=none` blocks egress and the unprivileged user cannot write to `/repo-ro`. If the self-test fails, sandbox execution is disabled for the session with `InfraError(IsolationCheckFailed)`.
- **Per-Attempt Isolation:** A container crash, OOM, or timeout on one candidate triggers mandatory container teardown, records `InfraError` or `Timeout` for that attempt, and allows remaining candidates in the scan to proceed.
- **Bounded Repair Loops:** Test syntax/import repairs are capped (2–3 attempts) via the Quarantined Extractor on `UntrustedSandboxOutput`; Zod schema repairs are capped (2 attempts). Modifying a test updates `test_digest` and restarts `before/after` comparison.
- **In-Memory Docker Circuit Breaker:** `core-sandbox` maintains an **in-memory per-invocation** three-state Circuit Breaker (`Closed` → `Open` → `Half-Open`). When consecutive daemon/infrastructure failures reach the threshold, the breaker opens and short-circuits remaining sandbox calls to `InfraError(CircuitBreakerOpen)` without stalling or ever bypassing `R-Mitigation`.

### c. Operational Acceptance Criteria (`W-A..W-F`)

| Case | Scenario | Required result |
|---|---|---|
| W-A | New CVE affects an unused function under `CompleteWithinScope` during `watch` | Recorded silently in `advisory_seen`; 0 LLM tokens; no notification. |
| W-B | Code commit introduces a call to a previously `DismissedUnreachable` CVE without changing lockfile | `index_digest` change triggers zero-token static re-check; candidate escalates and notifies upon `Finalized`. |
| W-C | OSV advisory contains malicious prose in `fixed_version` | Strict Grammar Validator rejects the string; omitted from notification; logged safely. |
| W-D | Outbound Slack/GitHub notification generated on `DemonstratedImpact` | Dispatched via `packages/notifier` with single-use Rust auth; contains `attempt_id` + `bundle_digest`, zero local paths, zero raw code/LLM prose. |
| W-E | Fix commit URL points to a non-allowlisted host or runs under `--local-only` | Blocked by `core-policy`; `target_resolution = Ambiguous` → `NeedsHumanReview`. |
| W-F | Docker daemon crashes 3 consecutive times during a 20-candidate scan | Circuit Breaker opens in-memory; remaining candidates short-circuit to `InfraError(CircuitBreakerOpen)` and preserve independent static witnesses. |

---

## Open Items (Post-v0.1)

- **Coverage profiles.** Define authoritative inventory sources, admissible dependency summaries, and verifiable feasibility rules per supported language/framework (starting with Python and TypeScript).
- **Independent evaluation.** Appoint evaluators, freeze the benchmark corpus, ground truth, and reliability criteria before any change to advisory dismissal status.
- **Observations & oracles.** Define structured oracle collectors per alert category and reproducible offline service fixtures.
- **Key lifecycle & enterprise backends.** Define Ed25519 key rotation/revocation, long-term archival retention for `ledger.sqlite`/CAS, and optional enterprise backends (KMS/Sigstore, PostgreSQL, S3 Object Lock).
- **Isolated profile (`core-rpc`).** Specify OS-specific confinement mechanisms and startup checks before claiming structural resistance to TypeScript runtime compromise.