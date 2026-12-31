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
