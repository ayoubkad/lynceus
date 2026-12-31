# lynceus

Proof-carrying security verification and AI-native vulnerability discovery CLI, built as a Rust + TypeScript monorepo.

`lynceus` verifies whether security alerts (SARIF, OSV, GHSA) and AI/MCP dataflows are actually reachable, exploitable, or mitigated in your repository—without silently dropping findings when static analysis is incomplete.

- **Deterministic policy over LLM judgment:** Rust (`core-policy`) owns state transitions, taint/provenance rules, coverage aggregation, and final verdicts. LLMs propose hypotheses and patches; they cannot emit verdicts or bypass gates.
- **Fail-closed reachability & mitigation:** Incomplete call graphs (`UnknownCoverageGap`) block automatic dismissals. Dismissals (`DismissedUnreachable`, `DismissedMitigated`) remain advisory-only with SARIF auto-suppressions disabled during the MVP.
- **Verifiable, sealed evidence:** Every verdict—including `NeedsHumanReview`—is bound to a canonical, SHA-256 and Ed25519-signed `EvidenceBundle` that can be audited offline.

---

## Core Capabilities

| Capability | What it does |
| :--- | :--- |
| **Alert Triage & Reachability (`verify`)** | Ingests SARIF 2.1.0, OSV, and GHSA alerts, reconciles repository scope into a `CoverageReport`, and traces paths from entrypoints to target sinks. |
| **AI-Native Discovery (`scan-ai`)** | Maps untrusted sources, LLM calls, RAG retrievers, and MCP/tool sinks with Tree-sitter to surface indirect prompt injection to tool abuse, unsafe MCP handlers, RAG SSRF, cross-tenant retrieval leaks, and insecure output handling. |
| **Sandboxed Verification** | Runs reachability, mitigation, impact, and patch-vs-regression checks inside ephemeral Docker containers (`--network=none`, read-only repo mount, ephemeral `/work`, strict CPU/RAM/PID/timeout quotas, zero host secrets). |
| **Offline Proof Verification (`verify-bundle`)** | Re-verifies bundle signatures, artifact digests, coverage status, and deterministic decision rules independently from the CLI run. |
| **Multi-LLM & Local-First** | Works with any cloud or OpenAI-compatible local server (Ollama, MLX, vLLM, Anthropic, OpenAI, Google), supports role-based routing (including cross-model Investigator/Skeptic), and enforces `--local-only` across both models and intel sources. |

---

## Architecture

`lynceus` splits deterministic security-critical work in **Rust** from LLM orchestration and CLI ergonomics in **TypeScript**, connected via a thin `napi-rs` session handle (`RepoSession`).

```text
lynceus/
├── crates/                          # Deterministic Rust core
│   ├── core-policy/                 # FSM, CoverageReport, DecisionEngine, PolicyGate, Sealing
│   ├── core-intel/                  # Tree-sitter parser, AST Sanitizer, Call Graph, AI Dataflow
│   ├── core-sandbox/                # Hardened Docker runner (bollard) + /work tmpfs overlay
│   └── core-napi/                   # Thin napi-rs bridge exposing opaque RepoSession
├── packages/                        # TypeScript orchestration & CLI
│   ├── agent-runtime/               # Investigator / Skeptic / Quarantined roles, Zod — ZERO direct I/O
│   ├── model-transport/             # LLM provider adapters executing Rust-authorized requests only
│   ├── intake/                      # Raw SARIF / OSV / GHSA transport handed to Rust for validation
│   └── cli/                         # Privileged `lynceus` CLI entrypoint + Markdown/SARIF projections
├── benchmarks/                      # CVE reachability, AI-native, and adversarial self-defense suites
└── docs/
    └── Architecture.md              # Normative architecture specification
```

### Module Status

| Module | Language | Responsibility | Status |
| :--- | :--- | :--- | :--- |
| `crates/core-policy` | Rust | Deterministic decision matrix (`R-Conflict` → `R-Fix`), invariants, bundle sealing | In Progress (v0.1) |
| `crates/core-intel` | Rust | Tree-sitter indexing, AST sanitization, `CoverageReport`, AI attack-surface graph | Planned (v0.1) |
| `crates/core-napi` | Rust | `RepoSession` native bindings and generated `.d.ts` contracts | Planned (v0.1) |
| `crates/core-sandbox` | Rust | Ephemeral Docker runner, offline dependency mount, structured oracle collection | Planned (v0.1) |
| `packages/agent-runtime` | TypeScript | Role prompts, Zod validation, bounded loops (I/O blocked in CI via ESLint) | Planned (v0.1) |
| `packages/model-transport` | TypeScript | Cloud + local OpenAI-compatible adapters under single-use Rust authorization | Planned (v0.1) |
| `packages/intake` | TypeScript | SARIF reader and OSV/GHSA fetcher routed through `core-policy` | Planned (v0.1) |
| `packages/cli` | TypeScript | User commands (`init`, `verify`, `scan-ai`, `verify-bundle`) and report exporters | Planned (v0.1) |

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

- **Building from source:** Rust toolchain (edition 2024), Node.js 22+ (or Bun), and `pnpm`
- **Optional (recommended):** Docker (required for Phase 4 sandboxed verification; without it, `lynceus` falls back safely to static witnesses or `NeedsHumanReview` with `InfraError`)

### Build & Test Workspace

```bash
git clone https://github.com/<your-handle>/lynceus.git
cd lynceus
pnpm install

# Run Rust policy & unit tests + TypeScript boundary lint checks
pnpm run check
```

### CLI Workflow

```bash
# 1. Initialize local config and operator Ed25519 signing key outside the target repo
lynceus init

# 2. Verify findings from a SARIF report against a pinned revision
lynceus verify --repo . --rev HEAD --sarif semgrep.sarif --out ./audit-out

# 3. Run AI-native discovery (MCP, RAG, LLM tool chains) in strict local-only mode
lynceus scan-ai --repo . --rev HEAD --local-only --out ./audit-out

# 4. Independently verify an exported EvidenceBundle offline
lynceus verify-bundle ./audit-out/bundle.json --pubkey ~/.config/lynceus/keys/pub.pem
```

### Multi-LLM Configuration (`~/.config/lynceus/config.yaml`)

```yaml
llm:
  default:
    provider: openai-compatible
    base_url: http://localhost:11434/v1
    model: qwen2.5-coder:14b
  routing:
    quarantined:
      provider: openai-compatible
      base_url: http://localhost:8080/v1  # Ollama, mlx_lm.server, or vLLM
      model: llama-3.1-8b-instruct
    investigator:
      provider: anthropic
      model: claude-sonnet-4-5
    skeptic:
      provider: google
      model: gemini-2.5-pro
```

---

## Security & Trust Boundaries

`lynceus` is designed to analyze untrusted repositories, pull requests, and advisories safely:

- **AST Sanitization:** Comments and non-critical string literals are stripped via Tree-sitter before model inspection; scanner-tampering patterns are flagged as findings.
- **Role & Capability Separation:** Quarantined extractors and patch generators have zero tools. Investigator and Skeptic only access bounded read slices via opaque `symbol_id` handles validated by Rust. Sandbox `stderr` is always treated as untrusted data.
- **Secret Redaction & Output Filtering:** `SecretRedactor` scrubs credentials before model transport or JSONL trace persistence. Markdown exporters strip external images and restrict links to allowlisted domains.
- **Execution Profiles:** The default single-process `core-napi` CLI enforces runtime I/O separation disciplinarily (dependency injection + CI `no-restricted-imports`). When compromise of the TypeScript runtime itself is in scope, the architecture supports an isolated `core-rpc` profile over a private Unix socket with separate OS privileges.

---

## Roadmap

| Milestone | Scope |
| :--- | :--- |
| **v0.1** | `core-policy` decision engine + SQLite WAL journal + Ed25519 sealing, `core-intel` (Python/TS Tree-sitter), `core-napi`, CLI (`verify`, `scan-ai`, `verify-bundle`), hardened Docker runner. |
| **v0.2** | GitHub Action wrapper, OSV/GHSA fix-diff extraction, expanded benchmark suites (`cve-reachability`, `ai-native`, `adversarial`). |
| **v0.3** | Static local HTML report viewer, framework-specific coverage profiles, optional SCIP enrichment for inter-file resolution. |
| **v1.0** | Isolated `core-rpc` multi-process profile, LLM-to-Semgrep verified rule compiler, read-only MCP server mode for coding agents. |

---

## Contributing & License

Contributions, benchmark cases, and false-positive/false-negative test fixtures are welcome. Run `pnpm run check` before opening a pull request so both Rust policy invariants and TypeScript boundary rules pass.

This project is licensed under the [MIT License](LICENSE).
