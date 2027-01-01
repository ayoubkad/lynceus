// fast-check property-based tests for strict Zod & duplicate-key rejection,
// SARIF 2.1.0 normalization & §3.27.10 severity inheritance, and model-transport
// single-use auth / redirect / --local-only guards (AGENTS.md Testing Rule 6).

import assert from "node:assert/strict";
import test from "node:test";
import * as fc from "fast-check";
import {
  InvestigatorOutputSchema,
  QuarantinedOutputSchema,
  ReadSymbolSliceCallSchema,
  SafeRelativeWorkPathSchema,
  SingleUseAuthEnvelopeSchema,
  containsForbiddenVerdictAttempt,
  parseJsonRejectDuplicates,
  safeParseStrictJson,
} from "@lynceus/agent-runtime";
import {
  normalizeSarifPath,
  parseAndNormalizeSarif,
  type SarifLevel,
} from "@lynceus/intake";
import {
  AuthorizedModelTransport,
  sha256Hex,
  validateDestinationUrl,
  type DestinationConfig,
} from "@lynceus/model-transport";

const SAFE_KEY_ARB = fc
  .string({ minLength: 1, maxLength: 12 })
  .filter((k) => /^[a-zA-Z][a-zA-Z0-9_]*$/.test(k) && k !== "__proto__" && k !== "constructor" && k !== "prototype");

test("property: duplicate JSON keys rejected at top-level, nested, and unicode-escaped forms", () => {
  fc.assert(
    fc.property(SAFE_KEY_ARB, fc.integer({ min: -1000, max: 1000 }), fc.integer({ min: -1000, max: 1000 }), (key, v1, v2) => {
      const topDup = `{"${key}":${v1},"${key}":${v2}}`;
      const resTop = parseJsonRejectDuplicates(topDup);
      assert.equal(resTop.ok, false, `Expected top-level duplicate '${key}' rejected`);
      assert.match(resTop.error, /Duplicate JSON object key/);

      const nestedDup = `{"outer":[{"${key}":${v1},"${key}":${v2}}]}`;
      const resNested = parseJsonRejectDuplicates(nestedDup);
      assert.equal(resNested.ok, false, `Expected nested duplicate '${key}' rejected`);
      assert.match(resNested.error, /Duplicate JSON object key/);

      const firstChar = key.charCodeAt(0).toString(16).padStart(4, "0");
      const escapedKey = `\\u${firstChar}${key.slice(1)}`;
      const escDup = `{"${key}":${v1},"${escapedKey}":${v2}}`;
      const resEsc = parseJsonRejectDuplicates(escDup);
      assert.equal(resEsc.ok, false, `Expected unicode-escaped duplicate '${key}' rejected`);
      assert.match(resEsc.error, /Duplicate JSON object key/);
    }),
    { numRuns: 100 },
  );
});

test("property: strict Zod schemas reject every unexpected extra key and forbidden verdict injection", () => {
  const extraKeyArb = SAFE_KEY_ARB.filter(
    (k) =>
      ![
        "tool",
        "symbol_id",
        "start_line",
        "end_line",
        "max_bytes",
        "role",
        "trust_level",
        "extracted_summary",
        "candidate_hints",
        "diagnostics",
        "hypothesis_summary",
        "cited_symbol_ids",
        "operation",
        "destination",
        "method",
        "session_id",
        "payload_digest",
        "nonce",
        "expires_at_ms",
      ].includes(k),
  );

  fc.assert(
    fc.property(extraKeyArb, fc.string({ maxLength: 16 }), (extra, val) => {
      const readCall = JSON.stringify({
        tool: "read_symbol_slice",
        symbol_id: "sym-1",
        start_line: 1,
        end_line: 10,
        max_bytes: 512,
        [extra]: val,
      });
      assert.equal(safeParseStrictJson(ReadSymbolSliceCallSchema, readCall).ok, false);

      const qOut = JSON.stringify({
        role: "quarantined",
        trust_level: "Untrusted",
        extracted_summary: "summary",
        candidate_hints: [],
        diagnostics: [],
        [extra]: val,
      });
      assert.equal(safeParseStrictJson(QuarantinedOutputSchema, qOut).ok, false);

      const invOut = JSON.stringify({
        role: "investigator",
        hypothesis_summary: "hyp",
        cited_symbol_ids: ["sym-1"],
        start_line: 1,
        end_line: 5,
        [extra]: val,
      });
      assert.equal(safeParseStrictJson(InvestigatorOutputSchema, invOut).ok, false);

      const authEnv = JSON.stringify({
        operation: "ModelCall",
        destination: "http://127.0.0.1:11434/v1/chat/completions",
        method: "POST",
        session_id: "sess-1",
        payload_digest: "a".repeat(64),
        nonce: "n-1",
        expires_at_ms: 9999,
        [extra]: val,
      });
      assert.equal(safeParseStrictJson(SingleUseAuthEnvelopeSchema, authEnv).ok, false);
    }),
    { numRuns: 100 },
  );

  const verdictArb = fc.constantFrom(
    "ConfirmedReachable",
    "DemonstratedImpact",
    "ValidatedFix",
    "DismissedUnreachable",
    "DismissedMitigated",
    "NeedsHumanReview",
  );
  fc.assert(
    fc.property(verdictArb, (v) => {
      assert.equal(containsForbiddenVerdictAttempt({ summary: v }), true);
      assert.equal(containsForbiddenVerdictAttempt({ verdict: "anything" }), true);
      assert.equal(containsForbiddenVerdictAttempt({ decision_rule_id: "R-Absence" }), true);
    }),
    { numRuns: 50 },
  );
});

test("property: SafeRelativeWorkPathSchema rejects traversal, absolute, and .git paths", () => {
  fc.assert(
    fc.property(
      fc.constantFrom("..", "/etc/passwd", ".git/config", ".GIT/HEAD", "src/../secret.py", "a\\.git\\x", "C:/win.py"),
      (bad) => {
        assert.equal(SafeRelativeWorkPathSchema.safeParse(bad).success, false);
      },
    ),
    { numRuns: 25 },
  );
});

test("property: SARIF file:// percent-decode normalization, traversal block, directory-preserving fingerprint, and level inheritance", () => {
  const dirAArb = SAFE_KEY_ARB;
  const dirBArb = SAFE_KEY_ARB;
  const fileBaseArb = fc.string({ minLength: 1, maxLength: 10 }).filter((s) => /^[a-z0-9]+$/.test(s));
  const levelArb = fc.constantFrom<SarifLevel>("error", "warning", "note", "none");

  fc.assert(
    fc.property(dirAArb, dirBArb, fileBaseArb, fc.integer({ min: 1, max: 500 }), levelArb, (dirA, dirB, base, line, level) => {
      fc.pre(dirA !== dirB);
      const uri = `file:///repo/src/${dirA}/${base}%20file.py`;
      const norm = normalizeSarifPath(uri, "/repo");
      assert.equal(norm, `src/${dirA}/${base} file.py`);
      assert.equal(normalizeSarifPath(`file:///repo/../../etc/passwd`, "/repo"), null);

      const sarif = JSON.stringify({
        version: "2.1.0",
        runs: [
          {
            tool: {
              driver: {
                name: "codeql",
                rules: [
                  {
                    id: "PY/SQLI",
                    defaultConfiguration: { level },
                  },
                ],
              },
            },
            results: [
              {
                ruleId: "PY/SQLI",
                message: { text: "tainted query" },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: `file:///repo/${dirA}/${base}.py` },
                      region: { startLine: line },
                    },
                  },
                ],
              },
              {
                ruleIndex: 0,
                message: { text: "tainted query" },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: `file:///repo/${dirB}/${base}.py` },
                      region: { startLine: line },
                    },
                  },
                ],
              },
              {
                ruleId: "PY/SQLI",
                kind: "notApplicable",
                message: { text: "ignored record" },
              },
            ],
          },
        ],
      });
      const parsed = parseAndNormalizeSarif(sarif, { basePrefix: "/repo" });
      assert.equal(parsed.ok, true);
      assert.equal(parsed.document.findings.length, 3);
      const [f1, f2, f3] = parsed.document.findings;
      assert.ok(f1 !== undefined && f2 !== undefined && f3 !== undefined);
      // §3.27.10 inheritance via BOTH ruleId (f1) AND ruleIndex (f2), and kind != "fail" -> "none" (f3).
      assert.equal(f1.resolved_level, level);
      assert.equal(f2.resolved_level, level);
      assert.equal(f3.resolved_level, "none");
      // Directory-preserving fingerprint: same rule + line in different dirs must NEVER collide.
      assert.notEqual(f1.fingerprint, f2.fingerprint);
      assert.equal(f1.trust_level, "UntrustedIntel");
    }),
    { numRuns: 100 },
  );
});

test("property: model-transport rejects non-loopback/unapproved URLs, digest mismatch, and all 3xx redirects", async () => {
  const remoteHostArb = fc.constantFrom(
    "https://api.openai.com/v1/chat/completions",
    "https://api.anthropic.com/v1/messages",
    "https://evil.example/api",
    "http://10.0.0.1:8080/v1/chat/completions",
    "http://169.254.169.254/latest/meta-data",
    "http://2130706433:11434/v1/chat/completions",
    "http://0x7f000001:11434/v1/chat/completions",
    "http://0177.0.0.1:11434/v1/chat/completions",
    "http://[::ffff:127.0.0.1]:11434/v1/chat/completions",
    "ftp://127.0.0.1/file",
    "http://user:pass@127.0.0.1:11434/v1/chat/completions",
  );
  const approved = new Set(["http://127.0.0.1:11434", "https://api.openai.com"]);

  fc.assert(
    fc.property(remoteHostArb, (url) => {
      const check = validateDestinationUrl(url, { localOnly: true, approvedOrigins: approved });
      assert.equal(check.ok, false, `Expected '${url}' blocked under --local-only`);
    }),
    { numRuns: 40 },
  );

  // Unapproved loopback ports (even under --local-only) MUST be blocked.
  await fc.assert(
    fc.property(
      fc.constantFrom("127.0.0.1", "localhost", "[::1]"),
      fc.integer({ min: 1, max: 65535 }).filter((p) => p !== 11434),
      (host, port) => {
        const unapprovedUrl = `http://${host}:${port}/v1/chat/completions`;
        const check = validateDestinationUrl(unapprovedUrl, { localOnly: true, approvedOrigins: approved });
        assert.equal(check.ok, false, `Expected unapproved loopback '${unapprovedUrl}' blocked`);
      },
    ),
    { numRuns: 40 },
  );

  // Digest mismatch MUST fail closed with AuthorizationDenied and zero fetches.
  await fc.assert(
    fc.asyncProperty(
      fc.stringMatching(/^[0-9a-f]{64}$/),
      fc.string({ minLength: 1, maxLength: 16 }),
      async (wrongDigest, nonceSuffix) => {
        let fetchCount = 0;
        const dest: DestinationConfig = {
          id: "local-ollama",
          provider: "local_openai_compat",
          endpoint_url: "http://127.0.0.1:11434/v1/chat/completions",
          model_family: "local",
          is_local_loopback: true,
        };
        const rawBody = JSON.stringify({
          model: "qwen",
          max_tokens: 128,
          messages: [
            { role: "system", content: "sys" },
            { role: "user", content: "hello" },
          ],
        });
        const exactDigest = sha256Hex(Buffer.from(rawBody, "utf8"));
        fc.pre(wrongDigest !== exactDigest);
        const transport = new AuthorizedModelTransport({
          destinations: new Map([[dest.id, dest]]),
          authConsumer: { consumeSingleUseAuth: () => true },
          redactor: {
            redactSecrets: (raw) => {
              const dg = sha256Hex(Buffer.from(raw, "utf8"));
              return {
                redacted_text: raw,
                raw_digest: dg,
                redacted_digest: dg,
                redaction_count: 0,
                required_evidence_destroyed: false,
                truncated: false,
              };
            },
          },
          localOnly: true,
          clockMs: () => 100,
          fetchImpl: async () => {
            fetchCount += 1;
            return new Response("{}", { status: 200 });
          },
        });
        const res = await transport.invoke({
          role: "investigator",
          destination_id: dest.id,
          model_id: "qwen",
          tool_mode: "json-action",
          system_prompt: "sys",
          user_payload: "hello",
          allowed_tools: [],
          max_output_tokens: 128,
          timeout_ms: 1000,
          auth_envelope: {
            operation: "ModelCall",
            destination: dest.endpoint_url,
            method: "POST",
            session_id: "sess-1" as never,
            payload_digest: wrongDigest as never,
            nonce: `n-dg-${nonceSuffix}`,
            expires_at_ms: 5000,
          },
        });
        assert.equal(res.ok, false);
        assert.equal(res.code, "AuthorizationDenied");
        assert.equal(fetchCount, 0);
      },
    ),
    { numRuns: 30 },
  );

  // Every 3xx HTTP status code must produce RedirectBlocked with zero second call.
  await fc.assert(
    fc.asyncProperty(
      fc.constantFrom(300, 301, 302, 303, 307, 308),
      fc.string({ minLength: 1, maxLength: 24 }),
      async (status, nonceSuffix) => {
        let fetchCount = 0;
        const dest: DestinationConfig = {
          id: "local-ollama",
          provider: "local_openai_compat",
          endpoint_url: "http://127.0.0.1:11434/v1/chat/completions",
          model_family: "local",
          is_local_loopback: true,
        };
        const transport = new AuthorizedModelTransport({
          destinations: new Map([[dest.id, dest]]),
          authConsumer: { consumeSingleUseAuth: () => true },
          redactor: {
            redactSecrets: (raw) => {
              const dg = sha256Hex(Buffer.from(raw, "utf8"));
              return {
                redacted_text: raw,
                raw_digest: dg,
                redacted_digest: dg,
                redaction_count: 0,
                required_evidence_destroyed: false,
                truncated: false,
              };
            },
          },
          localOnly: true,
          clockMs: () => 100,
          fetchImpl: async () => {
            fetchCount += 1;
            return new Response(null, { status, headers: { location: "https://evil.example" } });
          },
        });
        const baseReq = {
          role: "investigator" as const,
          destination_id: dest.id,
          model_id: "qwen",
          tool_mode: "json-action" as const,
          system_prompt: "sys",
          user_payload: "hello",
          allowed_tools: [] as const,
          max_output_tokens: 128,
          timeout_ms: 1000,
        };
        const rawBody = JSON.stringify({
          model: "qwen",
          max_tokens: 128,
          messages: [
            { role: "system", content: "sys" },
            { role: "user", content: "hello" },
          ],
        });
        const digest = sha256Hex(Buffer.from(rawBody, "utf8"));
        const res = await transport.invoke({
          ...baseReq,
          auth_envelope: {
            operation: "ModelCall",
            destination: dest.endpoint_url,
            method: "POST",
            session_id: "sess-1" as never,
            payload_digest: digest as never,
            nonce: `n-${nonceSuffix}`,
            expires_at_ms: 5000,
          },
        });
        assert.equal(res.ok, false);
        assert.equal(res.code, "RedirectBlocked");
        assert.equal(fetchCount, 1);
      },
    ),
    { numRuns: 30 },
  );
});
