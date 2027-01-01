# lynceus

Proof-carrying security verification and AI-native vulnerability discovery CLI, built as a Rust + TypeScript monorepo.

`lynceus` verifies whether security alerts (SARIF, OSV, GHSA) and AI/MCP dataflows are actually reachable, exploitable, or mitigated in your repository—without silently dropping findings when static analysis is incomplete.

- **Deterministic policy over LLM judgment:** Rust (`core-policy`) owns state transitions, taint/provenance rules, coverage aggregation, and final verdicts. LLMs propose hypotheses and patches; they cannot emit verdicts or bypass gates.
- **Fail-closed reachability & mitigation:** Incomplete call graphs (`UnknownCoverageGap`) block automatic dismissals. Dismissals (`DismissedUnreachable`, `DismissedMitigated`) remain advisory-only with SARIF auto-suppressions disabled.
- **Verifiable, sealed evidence:** Every verdict—including `NeedsHumanReview`—is bound to a canonical RFC 8785 (JCS), SHA-256 and Ed25519-signed `EvidenceBundle` that can be audited completely offline.

---

## Release Scope & Qualification Status (`v0.1.0`)

- **Verified E2E in `v0.1.0`:**
  - Static and offline verification pipeline (`init`, `verify --static-only`, `scan-ai`, `verify-bundle`).
  - Immutable Git snapshots (`RepoSession.openTrustedRepo`).
  - RFC 8785 JCS canonicalization, detached Ed25519 sealing, and independent offline bundle audit.
  - Durable SQLite WAL (`synchronous=FULL`, append-only triggers) ledger and content-addressed storage (`FsArtifactStore`).
  - Advisory-only SARIF 2.1.0 projection (zero emitted `suppressions[]`) and Rust-sanitized Markdown projection.
  - Out-of-repo MCP `2025-11-25` tool schema pinning.
- **Unit/Contract Verified (Full CLI Wiring & Live Qualification Planned for `v0.1.1`):**
  - Dynamic Dual-LLM role orchestration (`Investigator` / `Skeptic` / `PatchGenerator` loops and pre-seal `evaluateDecision(ledgerPath, casRoot)` artifact linking for `FixStarted`).
  - Live Docker sandbox execution and isolation canary qualification (`core-sandbox`).
  - Remote HTTP advisory intake (`AuthorizedIntakeHttpPort` for live `--source osv|ghsa` fetching without `--advisory-file`).
  - Automated Tier 1–3 `remediation[]` generation.
  - Reachability/AI-native/adversarial benchmark suites (`benchmarks/` planned for `v0.1.1`).
- **Deferred by Design:**
  - `watch` + `notifier` (`v0.2`).
  - OS-isolated multi-process `core-rpc` profile (`v1.0`).

---

## Architecture

`lynceus` splits deterministic security-critical work in **Rust** from LLM orchestration and CLI ergonomics in **TypeScript**, connected via a thin `napi-rs` session handle (`RepoSessionBridge`).

```text
lynceus/
├── crates/                          # Deterministic Rust core
│   ├── core-policy/                 # FSM, CoverageReport, DecisionEngine, PolicyGate, Sealing, WAL/CAS
│   ├── core-intel/                  # Tree-sitter parser, AST Sanitizer, Call Graph, AI Dataflow, MCP pin
│   ├── core-sandbox/                # Hardened Docker runner (bollard), CircuitBreaker, oracle & patch diff
│   └── core-napi/                   # Thin napi-rs bridge (#![deny(unsafe_code)] in bridge.rs)
├── packages/                        # TypeScript orchestration & CLI
│   ├── agent-runtime/               # Investigator / Skeptic / Quarantined roles, Zod — ZERO direct I/O
│   ├── model-transport/             # LLM provider adapters executing Rust-authorized requests only
│   ├── intake/                      # Strict SARIF / OSV / GHSA parsers & local file loaders
│   └── cli/                         # Privileged `lynceus` CLI entrypoint + Markdown/SARIF projections
└── docs/
    └── Architecture.md              # Normative architecture specification (v3.1)
```

### Module Status

| Module | Language | Responsibility | Status (`v0.1.0`) |
| :--- | :--- | :--- | :--- |
| `crates/core-policy` | Rust | Deterministic decision matrix (`R-Conflict` → `R-Fix`), invariants, SQLite WAL + CAS, Ed25519 sealing, offline verifier | Implemented & E2E verified |
| `crates/core-intel` | Rust | Tree-sitter indexing (Python/TS/TSX), incremental schema-v2 cache, AST sanitization, `CoverageReport`, AI attack-surface graph, MCP pinning | Implemented & E2E verified |
| `crates/core-napi` | Rust | `RepoSessionBridge`, `PolicyEngineBridge`, `SandboxBridge` native bindings | Implemented & E2E verified |
| `crates/core-sandbox` | Rust | Ephemeral Docker runner, `CircuitBreaker`, isolation canary, oracle & diff validation | Implemented (unit/contract verified; live Docker qualification in `v0.1.1`) |
| `packages/agent-runtime` | TypeScript | Role schemas, Zod strict validation, bounded repair loops (zero I/O enforced via ESLint) | Implemented (unit/contract verified; full dynamic CLI wiring in `v0.1.1`) |
| `packages/model-transport` | TypeScript | Anthropic / OpenAI / Google / local OpenAI-compatible adapters under single-use Rust authorization | Implemented (loopback & contract verified) |
| `packages/intake` | TypeScript | Strict UTF-8 / duplicate-key-rejecting SARIF 2.1.0 & local OSV/GHSA loaders | Implemented (local E2E verified; remote HTTP intake in `v0.1.1`) |
| `packages/cli` | TypeScript | User commands (`init`, `verify`, `scan-ai`, `verify-bundle`) and sanitized report exporters | Implemented & E2E verified (`--static-only`) |

See [docs/Architecture.md](docs/Architecture.md) for the full normative specification (state transitions, coverage obligations, `EvidenceBundle` schema, and threat model).

---

## Verdict & Proof Model

Every attempt resolves deterministically in `core-policy` to a single `FinalVerdict` with an explicit `proof_origin`:

| Verdict | Subject | Allowed `proof_origin` | Behavior |
| :--- | :--- | :--- | :--- |
| `ConfirmedReachable` | Base | `Static`, `RuntimeObserved`, `Both` | Alert preserved; records origin and any open review obligations. |
| `DemonstratedImpact` | Base | `RuntimeObserved`, `Both` | Alert preserved with observed vulnerable behavior under the tested environment. |
| `ValidatedFix` | Patched copy | `RuntimeObserved` | Requires reproduced failure on base (`before.security = Fail`), fix verified (`after.security = Pass`), and identical regression suite passing before and after. Base impact remains recorded in `base_assessment`. |
| `DismissedUnreachable` | Base | `Static` | Advisory only. Requires `CompleteWithinScope` coverage and exhaustive absence proof. |
| `DismissedMitigated` | Base | `Both` | Advisory only. Requires `CompleteWithinScope` coverage, dominance, all-path universality, and observed sandbox control check on the base revision. |
| `NeedsHumanReview` | Base | `None` | Alert preserved with typed uncertainty reasons (`CoverageGap`, `MitigationIncomplete`, `InfraError`, `Timeout`, `ConflictingEvidence`, etc.). |

---

## Quickstart

### Prerequisites

- **Building from source:** Rust toolchain (edition 2024), Node.js 22+, and `pnpm` (`10.33.2`)
- **Optional:** Docker (for `core-sandbox` live qualification planned in `v0.1.1`)

### Build & Test Workspace

```bash
git clone https://github.com/<your-handle>/lynceus.git
cd lynceus
pnpm install --frozen-lockfile

# Run Rust fmt/clippy/tests + native build + ESLint/tsc + TypeScript tests
pnpm run check
```

### CLI Workflow

```bash
# 1. Initialize local config.json, trust-policy.json, and Ed25519 signing key outside the target repo
node packages/cli/dist/main.js init

# 2. Verify findings from a SARIF report against a pinned revision (static + local-only)
node packages/cli/dist/main.js verify \
  --repo . --rev HEAD \
  --sarif semgrep.sarif \
  --static-only --local-only \
  --out-dir ./audit-out

# 3. Verify findings from a local OSV or GHSA advisory file
node packages/cli/dist/main.js verify \
  --repo . --rev HEAD \
  --source osv --advisory-file advisory.json \
  --static-only --local-only \
  --out-dir ./audit-out

# 4. Run AI-native discovery (MCP, RAG, LLM tool chains) in strict local-only mode
node packages/cli/dist/main.js scan-ai \
  --repo . --rev HEAD \
  --static-only --local-only \
  --out-dir ./audit-out

# 5. Independently verify an exported EvidenceBundle directory offline
node packages/cli/dist/main.js verify-bundle \
  --bundle ./audit-out/bundles/<attempt-id> \
  --trust-policy ~/.config/lynceus/trust-policy.json \
  --expected-attempt <attempt-id> \
  --expected-rev <commit-sha>
```

### Operator Configuration (`~/.config/lynceus/config.json`)

`lynceus init` creates `~/.config/lynceus/config.json`, `trust-policy.json`, `operator.pub`, and `operator.key` (`0600`, exclusive non-symlink creation, strictly outside any Git repository):

```json
{
  "key_id": "operator-v1",
  "key_path": "/Users/you/.config/lynceus/operator.key",
  "public_key_hex": "<64-hex-ed25519-public-key>",
  "state_dir": "/Users/you/.local/share/lynceus",
  "policy": {
    "version": "lynceus-policy/v3.1",
    "digest": "<64-hex-policy-digest>",
    "max_seal_retries": 3,
    "allow_unverified_guidance_tier3": false,
    "is_watch_mode": false
  },
  "approved_markdown_hosts": []
}
```

---

## Security & Trust Boundaries

`lynceus` is designed to analyze untrusted repositories, pull requests, and advisories safely:

- **AST Sanitization:** Comments and non-critical string literals are stripped via Tree-sitter before model inspection; scanner-tampering patterns are flagged as findings.
- **Role & Capability Separation:** Quarantined extractors have zero tools and zero grants (rejected at both issuance and authorization in Rust). Investigator and Skeptic only access bounded read slices via opaque `symbol_id` handles validated by Rust. Sandbox `stderr` is always treated as untrusted data.
- **Secret Redaction & Output Filtering:** `SecretRedactor` scrubs credentials (PEM/PGP private keys, HTTP Basic/Bearer, URL credentials, JWTs, high-entropy windows) before model transport or CAS persistence. Markdown exporters strip external images, active HTML, and C1/bidi control characters, restricting links to allowlisted domains.
- **Supply Chain Hygiene:** `pnpm-workspace.yaml` enforces `ignoreScripts: true`; `packages/agent-runtime` compiles with `"types": []` and strict AST zero-I/O ESLint rules.
- **Execution Profiles:** The `v0.1.0` single-process `core-napi` CLI enforces runtime I/O separation disciplinarily (dependency injection + CI `no-restricted-imports`/`no-restricted-syntax`). Multi-process OS isolation (`core-rpc`) is planned for `v1.0`.

---

## Roadmap

| Milestone | Scope |
| :--- | :--- |
| **v0.1.0** | `core-policy` decision engine + SQLite WAL + Ed25519 sealing + offline verifier, `core-intel` (Python/TS/TSX Tree-sitter), `core-napi`, CLI (`init`, `verify --static-only`, `scan-ai`, `verify-bundle`), unit/contract-verified `core-sandbox`, `agent-runtime`, `model-transport`, and `intake`. |
| **v0.1.1** | Full dynamic Dual-LLM CLI wiring (incl. pre-seal artifact registration for `FixStarted`), live Docker sandbox qualification, remote HTTP advisory intake (`AuthorizedIntakeHttpPort`), automated Tier 1–3 `remediation[]` generation, and benchmark suites (`cve-reachability`, `ai-native`, `adversarial`). |
| **v0.2** | `watch` + `notifier`, GitHub Action wrapper, OSV/GHSA fix-diff extraction. |
| **v0.3** | Static local HTML report viewer, framework-specific coverage profiles, optional SCIP enrichment. |
| **v1.0** | Isolated `core-rpc` multi-process profile, LLM-to-Semgrep verified rule compiler, read-only MCP server mode for coding agents. |

---

## Contributing & License

Contributions and false-positive/false-negative test fixtures are welcome. Run `pnpm run check` before opening a pull request so both Rust policy invariants and TypeScript boundary rules pass.

This project is licensed under the [MIT License](LICENSE).
