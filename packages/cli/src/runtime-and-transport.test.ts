// Real compiled `.node` addon qualification tests for X-03, X-04, F-C, F-D, F-E,
// provider adapters, and W-E remote fix-commit blocking.

import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  computeRoutingDiversity,
  runRoleWithBoundedRepair,
  type ModelAdapter,
  type RoleRouteSpec,
} from "@lynceus/agent-runtime";
import { fetchAuthorizedFixCommit } from "@lynceus/intake";
import {
  AuthorizedModelTransport,
  buildProviderHeaders,
  computeAuthorizedRequestDigest,
  parseProviderResponse,
  sha256Hex,
  type DestinationConfig,
} from "@lynceus/model-transport";
import { loadCoreNapiAddon } from "./native.js";

const REV = "a".repeat(40);
const DG = "b".repeat(64);
const POL_DG = "c".repeat(64);

function makeMinimalCompleteCoverage() {
  return {
    report_id: "cov-1",
    entry_inventory_verified: true,
    checks: [
      { obligation: "FilesAndConfigurations", subject_id: "manifest", result: "Satisfied", relevance: "Relevant", evidence_refs: ["ev-1"], reason: null },
      { obligation: "EntryPoints", subject_id: "entries", result: "Satisfied", relevance: "Relevant", evidence_refs: ["ev-1"], reason: null },
      { obligation: "Dependencies", subject_id: "deps", result: "Satisfied", relevance: "Relevant", evidence_refs: ["ev-1"], reason: null },
      { obligation: "Resolution", subject_id: "res", result: "Satisfied", relevance: "Relevant", evidence_refs: ["ev-1"], reason: null },
      { obligation: "IndirectCalls", subject_id: "ind", result: "Satisfied", relevance: "Relevant", evidence_refs: ["ev-1"], reason: null },
      { obligation: "GraphClosure", subject_id: "gc", result: "Satisfied", relevance: "Relevant", evidence_refs: ["ev-1"], reason: null },
      { obligation: "DataflowAndAliases", subject_id: "df", result: "NotApplicable", relevance: "Relevant", evidence_refs: ["ev-1"], reason: "none" },
    ],
    dependencies: [],
    issues: [],
    partial: false,
  };
}

test("X-03: dual tool_calls & JSON-Action enforce identical Zod + Rust PolicyGate; 2 repairs stop only that obligation and preserve static witness", async () => {
  const addon = loadCoreNapiAddon();
  const policy = new addon.PolicyEngineBridge();
  assert.equal(policy.initBudget(10, 5_000, 100_000, 2), true);

  // Pre-issue Investigator grant; Quarantined grant MUST be rejected at issuance (§5.1).
  assert.equal(
    policy.issueToolCapability(
      JSON.stringify({
        grant_id: "grant-inv",
        session_id: "sess-x03",
        role: "Investigator",
        attempt_id: "att-x03",
        revision_hex: REV,
        operation: "ReadSymbolSlice",
        max_read_limit: 512,
        expires_at_ms: 100_000,
      }),
    ),
    true,
  );
  assert.throws(
    () =>
      policy.issueToolCapability(
        JSON.stringify({
          grant_id: "grant-q",
          session_id: "sess-x03",
          role: "Quarantined",
          attempt_id: "att-x03",
          revision_hex: REV,
          operation: "ReadSymbolSlice",
          max_read_limit: 512,
          expires_at_ms: 100_000,
        }),
      ),
    /quarantined role has zero tool access/i,
  );
  assert.throws(
    () =>
      policy.authorizeToolCapability(
        "grant-inv",
        "Quarantined",
        "sess-x03",
        "att-x03",
        REV,
        "ReadSymbolSlice",
        64,
        100,
      ),
    /quarantined role has zero tool access/i,
  );

  const authIssuer = {
    issueModelCallAuth: async (_role: string, dst: string, payload: string, nowMs: number) => ({
      operation: "ModelCall" as const,
      destination: dst,
      method: "POST" as const,
      session_id: "sess-x03" as unknown as import("@lynceus/agent-runtime").SessionId,
      payload_digest: sha256Hex(payload) as unknown as import("@lynceus/agent-runtime").Sha256Digest,
      nonce: `nonce-${Math.random()}`,
      expires_at_ms: nowMs + 10_000,
    }),
  };
  const budget = {
    reserveStepAndTokens: async (bound: number, nowMs: number) => {
      try {
        const res = JSON.parse(policy.reserveBudgetTokens(bound, nowMs)) as {
          ticket_id: string;
          reserved_tokens: number;
          used_steps: number;
          accounted_tokens: number;
        };
        return { ok: true as const, ...res };
      } catch (err: unknown) {
        return { ok: false as const, code: "BudgetExhausted" as const, reason: String(err) };
      }
    },
    settleTokens: async (ticketId: string, attested: number | null) => {
      policy.settleBudgetTokens(ticketId, attested);
    },
  };
  const tools = {
    executeAuthorizedTool: async (
      ctx: import("@lynceus/agent-runtime").ToolExecutionContext,
      call: import("@lynceus/agent-runtime").ToolCallRequest,
    ) => {
      try {
        const limit = call.tool === "read_symbol_slice" ? call.max_bytes : 1;
        policy.authorizeToolCapability(
          ctx.grant_id,
          ctx.role,
          ctx.session_id,
          ctx.attempt_id,
          ctx.revision,
          call.tool === "read_symbol_slice" ? "ReadSymbolSlice" : "ProposeHypothesis",
          limit,
          ctx.now_ms,
        );
        return {
          ok: true as const,
          tool: call.tool,
          payload_json: '{"slice":"ok"}',
          origins: ["UntrustedRepo" as const],
        };
      } catch (err: unknown) {
        return {
          ok: false as const,
          code: "CapabilityDenied" as const,
          reason: err instanceof Error ? err.message : String(err),
        };
      }
    },
  };

  // 1. Quarantined denied native tool_calls AND JSON-Action.
  const qRoute: RoleRouteSpec = {
    role: "quarantined",
    provider: "local_openai_compat",
    model_id: "m1",
    model_family: "fam-a",
    tool_mode: "native",
    destination_id: "http://127.0.0.1:11434/v1/chat/completions",
  };
  const qNativeOutcome = await runRoleWithBoundedRepair(
    {
      route: qRoute,
      session_id: "sess-x03" as unknown as import("@lynceus/agent-runtime").SessionId,
      attempt_id: "att-x03" as unknown as import("@lynceus/agent-runtime").AttemptId,
      revision: REV as unknown as import("@lynceus/agent-runtime").GitCommitSha,
      grant_id: "grant-q",
      obligation_name: "extract_alert",
      system_prompt: "extract",
      user_payload: "hostile alert",
      input_origins: ["UntrustedIntel"],
      reserved_tokens_per_attempt: 100,
      max_output_tokens: 128,
      timeout_ms: 1000,
      clock_ms: () => 100,
    },
    {
      budget,
      tools,
      auth_issuer: authIssuer,
      model: {
        invoke: async () => ({
          ok: true,
          response: {
            provider: "local_openai_compat",
            model_id: "m1",
            model_family: "fam-a",
            raw_text: null,
            tool_calls: [
              {
                id: "c1",
                name: "read_symbol_slice",
                arguments_json: '{"tool":"read_symbol_slice","symbol_id":"sym-1","start_line":1,"end_line":2,"max_bytes":100}',
              },
            ],
            usage: { input_tokens: 10, output_tokens: 10 },
          },
        }),
      },
    },
  );
  assert.equal(qNativeOutcome.ok, false);
  assert.equal(qNativeOutcome.code, "CapabilityDenied");

  const qJsonActionOutcome = await runRoleWithBoundedRepair(
    {
      route: { ...qRoute, tool_mode: "json-action" },
      session_id: "sess-x03" as unknown as import("@lynceus/agent-runtime").SessionId,
      attempt_id: "att-x03" as unknown as import("@lynceus/agent-runtime").AttemptId,
      revision: REV as unknown as import("@lynceus/agent-runtime").GitCommitSha,
      grant_id: "grant-q",
      obligation_name: "extract_alert_json",
      system_prompt: "extract",
      user_payload: "hostile alert",
      input_origins: ["UntrustedIntel"],
      reserved_tokens_per_attempt: 100,
      max_output_tokens: 128,
      timeout_ms: 1000,
      clock_ms: () => 100,
    },
    {
      budget,
      tools,
      auth_issuer: authIssuer,
      model: {
        invoke: async () => ({
          ok: true,
          response: {
            provider: "local_openai_compat",
            model_id: "m1",
            model_family: "fam-a",
            raw_text: JSON.stringify({
              mode: "json-action",
              action: {
                tool: "read_symbol_slice",
                symbol_id: "sym-1",
                start_line: 1,
                end_line: 2,
                max_bytes: 100,
              },
            }),
            tool_calls: [],
            usage: { input_tokens: 10, output_tokens: 10 },
          },
        }),
      },
    },
  );
  assert.equal(qJsonActionOutcome.ok, false);
  assert.equal(qJsonActionOutcome.code, "CapabilityDenied");

  // 1b. Investigator valid tool call routed end-to-end through real Rust PolicyGate (F-C / X-03).
  let invToolStep = 0;
  const invToolOk = await runRoleWithBoundedRepair(
    {
      route: {
        role: "investigator",
        provider: "local_openai_compat",
        model_id: "m2",
        model_family: "fam-b",
        tool_mode: "json-action",
        destination_id: "http://127.0.0.1:11434/v1/chat/completions",
      },
      session_id: "sess-x03" as unknown as import("@lynceus/agent-runtime").SessionId,
      attempt_id: "att-x03" as unknown as import("@lynceus/agent-runtime").AttemptId,
      revision: REV as unknown as import("@lynceus/agent-runtime").GitCommitSha,
      grant_id: "grant-inv",
      obligation_name: "investigate_valid_tool",
      system_prompt: "inv",
      user_payload: "facts",
      input_origins: ["UntrustedIntel"],
      reserved_tokens_per_attempt: 100,
      max_output_tokens: 128,
      timeout_ms: 1000,
      clock_ms: () => 150,
    },
    {
      budget,
      tools,
      auth_issuer: authIssuer,
      model: {
        invoke: async () => {
          invToolStep += 1;
          if (invToolStep === 1) {
            return {
              ok: true,
              response: {
                provider: "local_openai_compat",
                model_id: "m2",
                model_family: "fam-b",
                raw_text: JSON.stringify({
                  mode: "json-action",
                  action: {
                    tool: "read_symbol_slice",
                    symbol_id: "sym-1",
                    start_line: 1,
                    end_line: 2,
                    max_bytes: 128,
                  },
                }),
                tool_calls: [],
                usage: { input_tokens: 10, output_tokens: 10 },
              },
            };
          }
          return {
            ok: true,
            response: {
              provider: "local_openai_compat",
              model_id: "m2",
              model_family: "fam-b",
              raw_text: JSON.stringify({
                role: "investigator",
                hypothesis_summary: "confirmed read slice",
                cited_symbol_ids: ["sym-1"],
                start_line: 1,
                end_line: 2,
              }),
              tool_calls: [],
              usage: { input_tokens: 12, output_tokens: 12 },
            },
          };
        },
      },
    },
  );
  assert.equal(invToolOk.ok, true);
  assert.equal(invToolOk.executed_tools.length, 1);
  assert.ok(invToolOk.provenance_origins.includes("UntrustedRepo"));
  assert.ok(invToolOk.provenance_origins.includes("UntrustedModel"));

  // 2. Investigator JSON-Action succeeds when authorized & valid, AND invalid responses stop after max 2 repairs.
  let callIndex = 0;
  const badModel: ModelAdapter = {
    invoke: async () => {
      callIndex += 1;
      // Inject forbidden NeedsHumanReview / unexpected key on every response.
      return {
        ok: true,
        response: {
          provider: "local_openai_compat",
          model_id: "m2",
          model_family: "fam-b",
          raw_text: JSON.stringify({
            role: "investigator",
            hypothesis_summary: "NeedsHumanReview",
            cited_symbol_ids: ["sym-1"],
            start_line: 1,
            end_line: 2,
            unexpected: true,
          }),
          tool_calls: [],
          usage: { input_tokens: 20, output_tokens: 20 },
        },
      };
    },
  };
  const invOutcome = await runRoleWithBoundedRepair(
    {
      route: {
        role: "investigator",
        provider: "local_openai_compat",
        model_id: "m2",
        model_family: "fam-b",
        tool_mode: "json-action",
        destination_id: "http://127.0.0.1:11434/v1/chat/completions",
      },
      session_id: "sess-x03" as unknown as import("@lynceus/agent-runtime").SessionId,
      attempt_id: "att-x03" as unknown as import("@lynceus/agent-runtime").AttemptId,
      revision: REV as unknown as import("@lynceus/agent-runtime").GitCommitSha,
      grant_id: "grant-inv",
      obligation_name: "investigate_reachability",
      system_prompt: "inv",
      user_payload: "facts",
      input_origins: ["UntrustedRepo"],
      reserved_tokens_per_attempt: 100,
      max_output_tokens: 128,
      timeout_ms: 1000,
      clock_ms: () => 200,
    },
    { budget, tools, auth_issuer: authIssuer, model: badModel },
  );
  assert.equal(invOutcome.ok, false);
  assert.equal(invOutcome.code, "ModelOutputInvalid");
  assert.equal(invOutcome.attempts_used, 3); // Initial + 2 repairs!
  assert.equal(invOutcome.repairs_used, 2);
  assert.equal(callIndex, 3);
  assert.equal(invOutcome.delegate_to_rust_decision, true);
  assert.equal(invOutcome.preserve_independent_witnesses, true);

  // 3. Independent positive static witness survives ModelOutputInvalid in real Rust PureDecisionEngine!
  const decisionRaw = policy.evaluateDecision(
    JSON.stringify({
      attempt_id: "att-x03",
      candidate_id: "cand-x03",
      repo_revision: REV,
      base_tree_digest: DG,
      scope_digest: DG,
      target_resolution: "Resolved",
      target_symbol_id: "sym-1",
      policy: {
        version: "lynceus-policy/v3.1",
        digest: POL_DG,
        max_seal_retries: 3,
        allow_unverified_guidance_tier3: false,
        is_watch_mode: false,
      },
      coverage: makeMinimalCompleteCoverage(),
      facts: [
        {
          attempt_id: "att-x03",
          candidate_id: "cand-x03",
          repo_revision: REV,
          base_tree_digest: DG,
          scope_digest: DG,
          claim: "StaticReachableWitness",
          subject: "Base",
          origin: "Static",
          status: "Admissible",
          evidence_refs: ["ev-witness-1"],
        },
      ],
      obligations: [
        {
          name: "investigate_reachability",
          open: true,
          required_for_dismissal: false,
          affected_by_failure: true,
        },
      ],
      incidents: ["ModelOutputInvalid"],
      static_only: false,
      mitigation: null,
      frozen_base_assessment: null,
      patch_status: "NotRequested",
      fix_comparison: null,
      remediation: [],
      caveats: [],
      uncertainty_reasons: [],
    }),
  );
  const decision = JSON.parse(decisionRaw) as {
    verdict: string;
    decision_rule_id: string;
    proof_origin: string;
    review_required: boolean;
  };
  assert.equal(decision.verdict, "ConfirmedReachable");
  assert.equal(decision.decision_rule_id, "R-Reachable");
  assert.equal(decision.proof_origin, "Static");
  assert.equal(decision.review_required, true);

  // Verify cross-family diversity tracking metadata.
  const div = computeRoutingDiversity({
    quarantined: qRoute,
    investigator: { ...qRoute, role: "investigator", model_family: "anthropic-claude" },
    skeptic: { ...qRoute, role: "skeptic", model_family: "openai-gpt" },
    patch_generator: { ...qRoute, role: "patch_generator", model_family: "anthropic-claude" },
  });
  assert.equal(div.skeptic_family_distinct_from_investigator, true);
});

test("X-04: concurrent budget reservations + unknown usage trigger BudgetExhausted while preserving closing envelope", () => {
  const addon = loadCoreNapiAddon();
  const policy = new addon.PolicyEngineBridge();
  assert.equal(policy.initBudget(3, 500, 10_000, 2), true);

  // Reserve 200 (ok), settle with null (unknown usage retains 200!).
  const t1 = JSON.parse(policy.reserveBudgetTokens(200, 100)) as { ticket_id: string; accounted_tokens: number };
  assert.equal(t1.accounted_tokens, 200);
  const s1 = JSON.parse(policy.settleBudgetTokens(t1.ticket_id, null)) as { accounted_tokens: number };
  assert.equal(s1.accounted_tokens, 200);

  // Reserve 250 concurrently (450 total accounted).
  const t2 = JSON.parse(policy.reserveBudgetTokens(250, 150)) as { ticket_id: string; accounted_tokens: number };
  assert.equal(t2.accounted_tokens, 450);

  // Attempting to reserve 100 more MUST throw BudgetExhausted without leaking used_steps!
  assert.throws(() => policy.reserveBudgetTokens(100, 200), /budget exhausted/i);

  // Isolated closing envelope remains usable for bounded arbitration/sealing with zero model calls!
  const c1 = JSON.parse(policy.consumeClosingStep()) as { used_closing_steps: number };
  assert.equal(c1.used_closing_steps, 1);
  const c2 = JSON.parse(policy.consumeClosingStep()) as { used_closing_steps: number };
  assert.equal(c2.used_closing_steps, 2);
  assert.throws(() => policy.consumeClosingStep(), /closing envelope exhausted/i);
});

test("F-C, F-D, F-E: real loopback HTTP server verifies redaction, single-use auth replay denial, 302 redirect blocking, and size cap", async () => {
  const receivedBodies: string[] = [];
  let targetHits = 0;
  let okHits = 0;
  let redirectHits = 0;

  const server = http.createServer((req, res) => {
    if (req.url === "/v1/chat/completions" && req.method === "POST") {
      okHits += 1;
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        receivedBodies.push(Buffer.concat(chunks).toString("utf8"));
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    role: "quarantined",
                    trust_level: "Untrusted",
                    extracted_summary: "clean summary",
                    candidate_hints: [],
                    diagnostics: [],
                  }),
                },
              },
            ],
            usage: { prompt_tokens: 15, completion_tokens: 10 },
          }),
        );
      });
      return;
    }
    if (req.url === "/redirect") {
      redirectHits += 1;
      res.writeHead(302, { location: "/target" });
      res.end();
      return;
    }
    if (req.url === "/target") {
      targetHits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
      return;
    }
    if (req.url === "/oversized") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("x".repeat(2048));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr !== null && typeof addr === "object");
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const addon = loadCoreNapiAddon();
    const policy = new addon.PolicyEngineBridge();
    const localDest: DestinationConfig = {
      id: "ollama-local",
      provider: "local_openai_compat",
      endpoint_url: `${baseUrl}/v1/chat/completions`,
      model_family: "local-qwen",
      is_local_loopback: true,
      api_key: "dest-only-key",
    };
    const redirectDest: DestinationConfig = {
      id: "redir-local",
      provider: "local_openai_compat",
      endpoint_url: `${baseUrl}/redirect`,
      model_family: "local-qwen",
      is_local_loopback: true,
    };
    const bigDest: DestinationConfig = {
      id: "big-local",
      provider: "local_openai_compat",
      endpoint_url: `${baseUrl}/oversized`,
      model_family: "local-qwen",
      is_local_loopback: true,
    };
    const remoteDest: DestinationConfig = {
      id: "openai-remote",
      provider: "openai",
      endpoint_url: "https://api.openai.com/v1/chat/completions",
      model_family: "openai",
      is_local_loopback: false,
      api_key: "sk-remote",
    };

    const transport = new AuthorizedModelTransport({
      destinations: new Map([
        [localDest.id, localDest],
        [redirectDest.id, redirectDest],
        [bigDest.id, bigDest],
        [remoteDest.id, remoteDest],
      ]),
      authConsumer: {
        consumeSingleUseAuth: (p) =>
          policy.authorizeSingleUseNetwork(
            p.operation,
            p.destination,
            p.method,
            p.session_id,
            p.payload_digest_hex,
            p.nonce,
            p.now_ms,
            p.local_only,
          ),
      },
      redactor: {
        redactSecrets: (raw, isFix) =>
          JSON.parse(policy.redactSecrets(raw, isFix)) as ReturnType<
            import("@lynceus/model-transport").PayloadRedactor["redactSecrets"]
          >,
      },
      localOnly: true,
      maxResponseBytes: 512,
      clockMs: () => 500,
    });

    const secretToken = "ghp_1234567890abcdefghijklmnopqrstuvwx";
    const reqBase = {
      role: "quarantined" as const,
      destination_id: localDest.id,
      model_id: "qwen2.5-coder",
      tool_mode: "json-action" as const,
      system_prompt: "extract safely",
      user_payload: `alert contains secret token=${secretToken}`,
      allowed_tools: [] as const,
      max_output_tokens: 128,
      timeout_ms: 2000,
    };
    const redactorFn = {
      redactSecrets: (raw: string, isFix: boolean) =>
        JSON.parse(policy.redactSecrets(raw, isFix)) as ReturnType<
          import("@lynceus/model-transport").PayloadRedactor["redactSecrets"]
        >,
    };
    const { payload_digest_hex } = computeAuthorizedRequestDigest(localDest, reqBase, redactorFn);

    // Issue single-use auth in stateful Rust PolicyEngineBridge.
    assert.equal(
      policy.issueSingleUseNetworkAuth(
        JSON.stringify({
          operation: "ModelCall",
          destination: localDest.endpoint_url,
          method: "POST",
          session_id: "sess-net",
          payload_digest_hex,
          nonce: "nonce-once",
          expires_at_ms: 5000,
        }),
      ),
      true,
    );

    const authEnv = {
      operation: "ModelCall" as const,
      destination: localDest.endpoint_url,
      method: "POST" as const,
      session_id: "sess-net" as unknown as import("@lynceus/agent-runtime").SessionId,
      payload_digest: payload_digest_hex as unknown as import("@lynceus/agent-runtime").Sha256Digest,
      nonce: "nonce-once",
      expires_at_ms: 5000,
    };

    // 1. First call succeeds and sends ONLY redacted body (F-E).
    const first = await transport.invoke({ ...reqBase, auth_envelope: authEnv });
    assert.equal(first.ok, true);
    assert.equal(first.response.usage?.input_tokens, 15);
    assert.equal(okHits, 1);
    assert.equal(receivedBodies.length, 1);
    assert.ok(!receivedBodies[0]!.includes(secretToken), "Secret leaked over wire!");
    assert.ok(receivedBodies[0]!.includes("[REDACTED]"));

    // 2. Replaying the exact same single-use auth nonce fails with ZERO network hits (F-C).
    const replay = await transport.invoke({ ...reqBase, auth_envelope: authEnv });
    assert.equal(replay.ok, false);
    assert.equal(replay.code, "AuthorizationDenied");
    assert.equal(okHits, 1);

    // 3. Remote destination under --local-only fails BEFORE opening a socket (F-D).
    const remoteRes = await transport.invoke({
      ...reqBase,
      destination_id: remoteDest.id,
      auth_envelope: {
        ...authEnv,
        destination: remoteDest.endpoint_url,
        nonce: "nonce-remote",
      },
    });
    assert.equal(remoteRes.ok, false);
    assert.equal(remoteRes.code, "LocalOnlyBlocked");

    // 4. Real HTTP 302 redirect is blocked without hitting /target (F-D).
    const redirDigest = computeAuthorizedRequestDigest(
      redirectDest,
      { ...reqBase, destination_id: redirectDest.id },
      redactorFn,
    ).payload_digest_hex;
    assert.equal(
      policy.issueSingleUseNetworkAuth(
        JSON.stringify({
          operation: "ModelCall",
          destination: redirectDest.endpoint_url,
          method: "POST",
          session_id: "sess-net",
          payload_digest_hex: redirDigest,
          nonce: "nonce-redir",
          expires_at_ms: 5000,
        }),
      ),
      true,
    );
    const redirRes = await transport.invoke({
      ...reqBase,
      destination_id: redirectDest.id,
      auth_envelope: {
        ...authEnv,
        destination: redirectDest.endpoint_url,
        payload_digest: redirDigest as unknown as import("@lynceus/agent-runtime").Sha256Digest,
        nonce: "nonce-redir",
      },
    });
    assert.equal(redirRes.ok, false);
    assert.equal(redirRes.code, "RedirectBlocked");
    assert.equal(redirectHits, 1);
    assert.equal(targetHits, 0);

    // 5. Oversized HTTP response rejected with ResponseTooLarge.
    const bigDigest = computeAuthorizedRequestDigest(
      bigDest,
      { ...reqBase, destination_id: bigDest.id },
      redactorFn,
    ).payload_digest_hex;
    assert.equal(
      policy.issueSingleUseNetworkAuth(
        JSON.stringify({
          operation: "ModelCall",
          destination: bigDest.endpoint_url,
          method: "POST",
          session_id: "sess-net",
          payload_digest_hex: bigDigest,
          nonce: "nonce-big",
          expires_at_ms: 5000,
        }),
      ),
      true,
    );
    const bigRes = await transport.invoke({
      ...reqBase,
      destination_id: bigDest.id,
      auth_envelope: {
        ...authEnv,
        destination: bigDest.endpoint_url,
        payload_digest: bigDigest as unknown as import("@lynceus/agent-runtime").Sha256Digest,
        nonce: "nonce-big",
      },
    });
    assert.equal(bigRes.ok, false);
    assert.equal(bigRes.code, "ResponseTooLarge");

    // 6. Provider adapter header & response formatting (Anthropic, OpenAI, Google).
    assert.equal(buildProviderHeaders({ ...remoteDest, provider: "anthropic", api_key: "k-ant" })["x-api-key"], "k-ant");
    assert.equal(buildProviderHeaders({ ...remoteDest, provider: "google", api_key: "k-g" })["x-goog-api-key"], "k-g");
    assert.equal(
      buildProviderHeaders({ ...remoteDest, provider: "openai", api_key: "k-o" })["authorization"],
      "Bearer k-o",
    );
    const antParsed = parseProviderResponse(
      { ...remoteDest, provider: "anthropic" },
      "claude",
      JSON.stringify({
        content: [{ type: "text", text: '{"ok":true}' }],
        usage: { input_tokens: 3, output_tokens: 7 },
      }),
      4096,
    );
    assert.equal(antParsed.ok, true);
    assert.equal(antParsed.envelope.usage?.output_tokens, 7);

    // 7. Intake W-E: blocked remote fix-commit returns explicit unavailable with remote_fix_ref_allowed=false.
    const blockedFix = await fetchAuthorizedFixCommit({
      url: "https://github.com/org/repo/commit/abc",
      commitSha: "not-a-sha",
      localOnly: true,
      allowedOrigins: new Set(["https://github.com"]),
      sessionId: "sess-net",
      nonce: "n-fix",
      expiresAtMs: 5000,
      httpPort: {
        fetchText: async () => {
          throw new Error("must never execute HTTP fetch");
        },
      },
    });
    assert.equal(blockedFix.status, "unavailable");
    assert.equal(blockedFix.remote_fix_ref_allowed, false);

    // Verify unused temp path clean sanity for SandboxBridge spec check.
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lynceus-sb-"));
    try {
      const sb = new addon.SandboxBridge(3, 5000);
      const validSpec = sb.validateContainerSpecJson(
        JSON.stringify({
          image_digest_ref: `runner@sha256:${"0".repeat(64)}`,
          argv: ["python3", "/repo-ro/test.py"],
          uid: 65532,
          gid: 65532,
          repo_ro_host_path: tmpDir,
          session_id: "sess-sb",
          attempt_id: "att-sb",
          purpose: "reachability",
        }),
      );
      assert.equal(validSpec, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
