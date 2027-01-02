# AGENTS.md — Lynceus Engineering Rules

## Source of Truth
- `docs/Architecture.md` (v3.1) is the normative specification and **strictly overrides** every installed skill, README summary, and default convention.
- Read relevant sections of `docs/Architecture.md` before changing policy, state transitions, storage durability, sandboxing, or proof schemas.
- Track v0.1 (P0) delivery order (§1.1): types → decision matrix & reference tests → WAL ledger, CAS & Ed25519 sealing → `core-intel` & `core-napi` → `agent-runtime`, `model-transport`, `intake`, `cli` → `core-sandbox`.

## Explicit Skill Overrides
- **`sarif-parsing`:** NEVER emit SARIF `suppressions[]`, alter original alert severity/state, or auto-exclude findings (§1.2, §8.2). Lynceus dismissals (`DismissedUnreachable`, `DismissedMitigated`) are strictly advisory under a Lynceus namespace.
- **`pnpm`:** NEVER use `curl ... | sh` (or download-and-execute install scripts), `dangerouslyAllowAllBuilds: true`, or unpinned/auto-approved lifecycle scripts in CI or local config (§3.3). Prefer pinned tool versions, `--frozen-lockfile`, and explicit dependency build approvals.
- **`hexagonal-architecture`:** Implement core ports (`LedgerStore`, `ArtifactStore`, `SealProvider`, `DecisionEngine`, `PolicyGate`) as **Rust traits and pure functions in `crates/core-policy`** (§2.1). Keep adapters and composition outside the pure domain.
- **`zod`:** Reject unknown keys (`.strict()` / `z.strictObject`), never trust `JSON.parse`, use `safeParse`, and enforce the same schema for `tool_calls` and `JSON-Action` fallback (§5.2).
- **`mcp-implementation-security-review`:** Treat MCP declarations as untrusted data; pin canonical SHA-256 hashes out-of-repo (§4.2).

## Hard Architectural Boundaries
- `crates/core-policy`'s `DecisionEngine` MUST stay pure: **no disk, network, environment, or wall-clock access**. Pass timestamps and policy snapshots explicitly.
- `packages/agent-runtime` MUST have **zero direct I/O** (enforced via `eslint.config.mjs` `no-restricted-imports` and `no-restricted-globals`).
- Only `packages/cli` requests `RepoSession.openTrustedRepo(repo_root, revision)` (§3.2). Models never receive raw filesystem paths, shell commands, secrets, or executable URLs.
- Only `crates/core-sandbox` talks to the Docker daemon (`--network=none`, read-only rootfs, `/repo-ro:ro`, bounded `/work` tmpfs, non-root, `--cap-drop=ALL`, `no-new-privileges`, zero host secrets) (§7.1).
- Do **NOT** scaffold v0.2 (`watch`, `notifier`) or v1.0 (`core-rpc`) features until explicitly requested.

## Core Security & Proof Invariants
- Fail closed: missing/unknown coverage obligations produce `Indeterminate` / `Incomplete`, blocking both `Dismissed*` verdicts (§4.4, §8.2).
- Rust owns FSM transitions and verdicts; TypeScript and LLM outputs are untrusted data (§1.2).
- `Quarantined` role has zero tools and zero shared memory (§5.1).
- `ValidatedFix` applies to the patched copy only and requires reproduced base failure (`before.security = Fail`), passing fix (`after.security = Pass`), and matching unchanged regression suite (`Pass` → `Pass`), preserving `base_assessment` (§7.3, §8.1).
- SQLite ledger requires `journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`, and append-only triggers forbidding `UPDATE`/`DELETE`/`INSERT OR REPLACE` (§10.1–10.2).
- Canonical JSON follows RFC 8785 (JCS) with no floats and safe integers (`±9007199254740991`); sign Ed25519 envelopes detached (§9.2).
- Enforce `--local-only` across network adapters, model servers, and intel sources (§3.3). Never add silent provider fallbacks or redirects.

## Code & Style Rules
- Rust Edition 2024: forbid `unsafe` in `core-policy`, no `unwrap()`/`expect()`/`panic!` in non-test code, validated private-field newtypes ("parse, don't validate").
- TypeScript: strict config (`tsconfig.base.json`), no `any` at boundaries.
- Do not modify existing secrets, keys, or signed evidence history in place.

## Verification Discipline
- Never claim a requirement, invariant, or §12 acceptance case passes without running the actual verification commands and reporting their output (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, plus JS lint/typecheck once Node dependencies are installed).
- If a tool or network dependency is unavailable, report the gap explicitly rather than assuming pass.
- An unavailable component or failed check never produces a favorable verdict by default (§1.1).

## Strict Testing & Anti-Reward-Hacking Rules
1. **Spec-Driven, Never Implementation-Mirroring:** Derive assertions from `docs/Architecture.md` (v3.1), never by copying or re-running production logic. Use independent golden vectors for crypto, JCS canonicalization, and parsers.
2. **No Weak Assertions:** Never assert only `is_ok()`, `is_err()`, or truthiness. Assert exact error variants, key output fields, AND verify zero state mutation after every rejected operation.
3. **Immutable Test Gate (No Silent Weakening):** When a test fails, NEVER relax, skip, or delete assertions to make CI green. Fix production code; if a test genuinely contradicts `docs/Architecture.md`, stop and ask for explicit approval first.
4. **Mandatory Edge & Adversarial Matrix:** Security-critical, parser, and state-machine code MUST test boundary values (empty, 0, max, max+1), malformed/hostile inputs, unauthorized paths, and order-independence/idempotency.
5. **Real Contracts Over Heavy Mocks:** Run shared contract suites against both in-memory fakes and real adapters (SQLite, CAS, filesystem, compiled `core-napi` binary).
6. **Property & Mutation Gate:** Validate pure policy, parser, redactor, and state-machine strength with property-based tests (`proptest` in Rust, `fast-check` in TypeScript) and mutation testing (`cargo-mutants` in Rust; Stryker once TS packages land in M5).

## Verification, Iteration & Security-Preservation Protocol
Apply with **Verification Discipline** and **Strict Testing & Anti-Reward-Hacking Rules** (esp. Immutable Test Gate, No Weak Assertions, Property & Mutation Gate). Do not restate or weaken those clauses.

1. **Pre-Task Security Invariant Pinning**
   - Before writing code, list the change's non-negotiable invariants: input validation, authorization/capability checks, secret redaction, error handling, fail-closed paths (see **Core Security & Proof Invariants**).
   - After every edit round, inspect `git diff` and confirm no prior validation, error handler, or fail-closed guard was deleted, weakened, or bypassed (**Security-Degradation Check**).

2. **Bounded Iteration Cap (Max 3 Rounds)**
   - Cap sequential `Build -> Test -> Fix` cycles at **<= 3 rounds**. After round 3, returns diminish and unguided refinement degrades security.
   - If an issue persists after 2–3 rounds, stop sequential patching. Either (a) restart from a clean context with a root-cause architectural redesign, or (b) run 2–3 independent parallel attempts and keep the strongest verified solution.

3. **Topic-Split Read-Only Audit Protocol (Starting at Pass 1)**
   - Every audit session MUST run in a **fresh, zero-context session** (never the author's conversation), strictly **READ-ONLY**: `git status --short` unchanged; PoC scripts isolated in `/tmp`; cite exact `file:line` and live command/PoC evidence.
   - **Pass 1 — 3 independent parallel sessions:**

     | Session | Concern |
     | --- | --- |
     | Pass 1A (Security, Isolation & Secrets) | Trust boundaries; path/symlink/URL/argv/sandbox attacks; end-to-end secret redaction; governance invariants; Security-Degradation Check on `git diff`. |
     | Pass 1B (Functional Soundness, State Machines & Atomicity) | Domain invariants; verdict/evidence/digest binding; crash/CAS/SQLite/container atomicity; Rust↔TS contract parity. |
     | Pass 1C (Edge Cases, Test Strength, Runtime & CI) | Sequential release gates (never overlap `build:native` and `pnpm test`); vacuous/weak assertion audit; resource/cross-platform limits (macOS vs Linux CI); CI hygiene; parsers/validators missing property/fuzz tests. |

   - **Consolidated Fix Round (`RED -> GREEN`):** Fix all `1A + 1B + 1C` findings with failing regression tests first, then confirm zero prior guards were weakened.
   - **Pass 2 — 2 independent parallel sessions (Fix-of-Fix & Second-Order Audit):**

     | Session | Concern |
     | --- | --- |
     | Pass 2A (Rust Core, Sandbox & N-API) | Adjacent bypass variants against Pass 1 fixes; second-order Rust/isolation/atomicity defects. |
     | Pass 2B (TypeScript Runtime, CLI, Contracts & CI) | Adjacent bypass variants; cross-layer drift; test strength; CI readiness. |

   - **Merge Gate:** `APPROVE FOR MERGE` requires **both** Pass 2A and Pass 2B to pass with `0 P0`, `0 P1`, and all sequential release gates green (`0 failed`, `0 skipped`).

4. **Runtime Verification Beyond SAST & Functional Tests**
   - Passing linters, static analyzers (`clippy`/`eslint`), or happy-path functional tests alone is not security proof.
   - Require adversarial runtime verification (negative/bypass PoCs, tamper checks, live sandbox/E2E where applicable) and property-based/fuzz testing (`proptest`) on security-critical parsers, redactors, and diff/lockfile validators. See Property & Mutation Gate and Mandatory Edge & Adversarial Matrix.

5. **Human Review Gate**
   - Security-sensitive boundary changes (auth, policy, redaction, sandbox isolation, signing/sealing, CI supply chain) require explicit human sign-off before merge.
