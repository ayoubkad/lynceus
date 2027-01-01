// M6B RED -> GREEN tests for Dynamic Dual-LLM Orchestration, Model Routing Config,
// Pre-Seal Artifact Linking, and Real Rust PolicyGate Wiring
// (docs/Architecture.md v3.1 §3.2–§3.3, §4.4, §5.1–§5.3, §6.1, §8.1–§8.2, §9.3, §10.3).

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  runRoleWithBoundedRepair,
  type AttemptId,
  type GitCommitSha,
  type SessionId,
  type Sha256Digest,
} from "@lynceus/agent-runtime";
import { validateStrictHttpAuthority } from "@lynceus/intake";
import { buildProviderHeaders, validateDestinationUrl } from "@lynceus/model-transport";
import { ModelEndpointUrlSchema, ModelsConfigSchema, resolveModelsConfigToProvider } from "./config.js";
import { loadCoreNapiAddon } from "./native.js";
import {
  batchHasSecret,
  parseSealedManifestCaveats,
  redactCaveatDetail,
  toCanonicalJcsJson,
} from "./pipeline.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI_BIN = path.join(HERE, "main.js");

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runGit(cwd: string, args: string[]): string {
  const out = spawnSync("git", args, {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "Lynceus Test",
      GIT_AUTHOR_EMAIL: "test@example.invalid",
      GIT_COMMITTER_NAME: "Lynceus Test",
      GIT_COMMITTER_EMAIL: "test@example.invalid",
    },
  });
  assert.equal(out.status, 0, `git ${args.join(" ")} failed: ${out.stderr}`);
  return out.stdout.trim();
}

function runCliAsync(
  args: string[],
  envOverrides?: Record<string, string | undefined>,
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  const env: NodeJS.ProcessEnv = { ...process.env };
  if (envOverrides !== undefined) {
    for (const [k, v] of Object.entries(envOverrides)) {
      if (v === undefined) delete env[k];
      else env[k] = v;
    }
  }
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_BIN, ...args], { env });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk: string) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (code) => {
      resolve({ status: code, stdout, stderr });
    });
  });
}

function createFixturePythonRepo(dir: string): string {
  runGit(dir, ["init", "-b", "main"]);
  fs.writeFileSync(
    path.join(dir, "app.py"),
    [
      "def main():",
      "    return run_query('ok')",
      "",
      "def run_query(user_input):",
      "    return user_input",
      "",
      "def unused_dead():",
      "    return 'never'",
      "",
      "if __name__ == '__main__':",
      "    main()",
      "",
    ].join("\n"),
    "utf8",
  );
  runGit(dir, ["add", "."]);
  runGit(dir, ["commit", "-m", "initial"]);
  return runGit(dir, ["rev-parse", "HEAD"]);
}

function createFixtureAiRepo(dir: string): string {
  runGit(dir, ["init", "-b", "main"]);
  fs.writeFileSync(
    path.join(dir, "agent.py"),
    [
      "def handle_request(request):",
      "    data = request.args.get('q')",
      "    reply = client.chat.completions.create(messages=[{'role': 'user', 'content': data}])",
      "    return subprocess.run(reply)",
      "",
    ].join("\n"),
    "utf8",
  );
  runGit(dir, ["add", "."]);
  runGit(dir, ["commit", "-m", "initial ai"]);
  return runGit(dir, ["rev-parse", "HEAD"]);
}

function writeSarif(sarifPath: string, ruleId: string, file: string, startLine: number): void {
  fs.writeFileSync(
    sarifPath,
    JSON.stringify({
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "codeql", rules: [{ id: ruleId }] } },
          results: [
            {
              ruleId,
              message: { text: `finding ${ruleId}` },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: file },
                    region: { startLine },
                  },
                },
              ],
            },
          ],
        },
      ],
    }),
    "utf8",
  );
}

function writeModelsIntoConfig(
  cfgDir: string,
  models: Record<string, unknown>,
): void {
  const cfgPath = path.join(cfgDir, "config.json");
  const current = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as Record<string, unknown>;
  current["models"] = models;
  fs.writeFileSync(cfgPath, `${JSON.stringify(current, null, 2)}\n`, "utf8");
}

interface CapturedRequest {
  readonly url: string;
  readonly bodyText: string;
  readonly payload: {
    readonly model?: string;
    readonly messages?: ReadonlyArray<{ readonly role: string; readonly content: string }>;
  };
}

async function startLoopbackOpenAiServer(
  handler: (req: CapturedRequest, index: number) => {
    readonly status?: number;
    readonly content: string | null;
    readonly usage?: { readonly prompt_tokens: number; readonly completion_tokens: number };
  },
): Promise<{
  readonly endpoint: string;
  readonly requests: CapturedRequest[];
  readonly close: () => Promise<void>;
}> {
  const requests: CapturedRequest[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const bodyText = Buffer.concat(chunks).toString("utf8");
      const payload = JSON.parse(bodyText) as CapturedRequest["payload"];
      const captured: CapturedRequest = { url: req.url ?? "", bodyText, payload };
      const idx = requests.length;
      requests.push(captured);
      const reply = handler(captured, idx);
      const status = reply.status ?? 200;
      res.writeHead(status, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          choices: [{ message: { content: reply.content } }],
          usage: reply.usage ?? { prompt_tokens: 15, completion_tokens: 20, total_tokens: 35 },
        }),
      );
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr !== null && typeof addr === "object");
  return {
    endpoint: `http://127.0.0.1:${addr.port}/v1/chat/completions`,
    requests,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

function extractTargetSymbolId(promptText: string): string {
  const match = /"target_symbol_id"\s*:\s*"([^"]+)"/.exec(promptText);
  assert.ok(match !== null && match[1] !== undefined, `missing target_symbol_id in prompt: ${promptText}`);
  return match[1];
}

function extractTargetLines(promptText: string): { readonly start: number; readonly end: number } {
  const sm = /"start_line"\s*:\s*(\d+)/.exec(promptText);
  const em = /"end_line"\s*:\s*(\d+)/.exec(promptText);
  assert.ok(sm?.[1] !== undefined && em?.[1] !== undefined, `missing line span in prompt: ${promptText}`);
  return { start: Number(sm[1]), end: Number(em[1]) };
}

function extractRoleFromSystem(req: CapturedRequest): string {
  const sys = req.payload.messages?.find((m) => m.role === "system")?.content ?? "";
  if (sys.includes("ROLE:investigator")) return "investigator";
  if (sys.includes("ROLE:skeptic")) return "skeptic";
  if (sys.includes("ROLE:patch_generator")) return "patch_generator";
  return "unknown";
}

function buildModelsBlock(
  endpoint: string,
  extra?: {
    readonly patchGenerator?: boolean;
    readonly budgets?: Record<string, number>;
  },
): Record<string, unknown> {
  const block: Record<string, unknown> = {
    investigator: {
      provider: "openai_compatible",
      endpoint,
      model_id: "local-inv",
      model_family: "family-a",
      tool_mode: "json-action",
    },
    skeptic: {
      provider: "openai_compatible",
      endpoint,
      model_id: "local-sk",
      model_family: "family-b",
      tool_mode: "json-action",
    },
  };
  if (extra?.patchGenerator === true) {
    block["patch_generator"] = {
      provider: "openai_compatible",
      endpoint,
      model_id: "local-patch",
      model_family: "family-c",
      tool_mode: "json-action",
    };
  }
  if (extra?.budgets !== undefined) {
    block["budgets"] = extra.budgets;
  }
  return block;
}

function listAllBundleFilesText(bundleDir: string): string {
  const texts: string[] = [];
  const walk = (cur: string): void => {
    for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.isFile()) texts.push(fs.readFileSync(full, "utf8"));
    }
  };
  walk(bundleDir);
  return texts.join("\n");
}

// --- 1. Zero-Token Static Gate Short-Circuit (NO --static-only) ---

test("M6B: verify without --static-only short-circuits unreachable CompleteWithinScope with 0 model calls", async () => {
  const tmp = createTempDir("lynceus-m6b-zerotok-");
  const srv = await startLoopbackOpenAiServer(() => ({ content: "{}" }));
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    const outDir = path.join(tmp, "out");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    writeModelsIntoConfig(cfg, buildModelsBlock(srv.endpoint));

    const sarifPath = path.join(tmp, "dead.sarif");
    writeSarif(sarifPath, "PY/DEAD", "app.py", 7);

    // NO --static-only passed; Zero-Token Static Gate MUST still short-circuit first!
    const res = await runCliAsync([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--sarif",
      sarifPath,
      "--config-dir",
      cfg,
      "--local-only",
      "--out-dir",
      outDir,
      "--format",
      "json",
    ]);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout) as {
      model_calls_made: number;
      results: Array<{ technical_status: string; verdict: string; bundle_dir: string }>;
    };
    assert.equal(report.model_calls_made, 0);
    assert.equal(srv.requests.length, 0);
    assert.equal(report.results[0]?.technical_status, "Finalized");
    assert.equal(report.results[0]?.verdict, "DismissedUnreachable");

    // Verify offline cleanly.
    const bundleDir = report.results[0]?.bundle_dir;
    assert.ok(bundleDir !== undefined && bundleDir !== null);
    const vb = await runCliAsync([
      "verify-bundle",
      "--bundle",
      bundleDir,
      "--trust-policy",
      path.join(cfg, "trust-policy.json"),
    ]);
    assert.equal(vb.status, 0, vb.stdout + vb.stderr);
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 2. Full Dynamic Dual-LLM E2E (verify) + read_symbol_slice + grounding + verify-bundle + 1-byte tamper ---

test("M6B: full dynamic Dual-LLM verify E2E with real PolicyGate, grounding, pre-seal link, verify-bundle, and 1-byte CAS tamper", async () => {
  const tmp = createTempDir("lynceus-m6b-verify-e2e-");
  let invTurn = 0;
  const srv = await startLoopbackOpenAiServer((req) => {
    const role = extractRoleFromSystem(req);
    const userMsg = req.payload.messages?.find((m) => m.role === "user")?.content ?? "";
    const symId = extractTargetSymbolId(userMsg);
    const lines = extractTargetLines(userMsg);

    if (role === "investigator") {
      invTurn += 1;
      if (invTurn === 1) {
        return {
          content: JSON.stringify({
            mode: "json-action",
            action: {
              tool: "read_symbol_slice",
              symbol_id: symId,
              start_line: lines.start,
              end_line: lines.end,
              max_bytes: 1024,
            },
          }),
        };
      }
      // Verify the bounded sanitized snippet was delivered back to Investigator.
      assert.match(userMsg, /run_query/);
      return {
        content: JSON.stringify({
          role: "investigator",
          hypothesis_summary: "Reachable input flows into run_query without sanitization.",
          cited_symbol_ids: [symId],
          start_line: lines.start,
          end_line: lines.end,
        }),
      };
    }
    assert.equal(role, "skeptic");
    return {
      content: JSON.stringify({
        role: "skeptic",
        objection_summary: "No anchored validation guard found on the path.",
        cited_symbol_ids: [symId],
      }),
    };
  });

  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    const outDir = path.join(tmp, "out");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    writeModelsIntoConfig(cfg, buildModelsBlock(srv.endpoint));

    const sarifPath = path.join(tmp, "reach.sarif");
    writeSarif(sarifPath, "PY/REACH", "app.py", 5);

    const res = await runCliAsync([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--sarif",
      sarifPath,
      "--config-dir",
      cfg,
      "--local-only",
      "--out-dir",
      outDir,
      "--format",
      "json",
    ]);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout) as {
      static_only: boolean;
      model_calls_made: number;
      results: Array<{
        technical_status: string;
        verdict: string;
        bundle_dir: string;
      }>;
    };
    assert.equal(report.static_only, false);
    assert.equal(report.model_calls_made, 3); // inv tool-call + inv final + skeptic
    assert.equal(srv.requests.length, 3);
    const r0 = report.results[0];
    assert.ok(r0 !== undefined);
    assert.equal(r0.technical_status, "Finalized");
    assert.equal(r0.verdict, "ConfirmedReachable");

    // Verify zero raw host repo path leaked to model prompts.
    for (const req of srv.requests) {
      assert.equal(req.bodyText.includes(repo), false);
    }

    // Confirm dynamic artifacts exist in manifest and pass verify-bundle offline.
    const tpPath = path.join(cfg, "trust-policy.json");
    const vbOk = await runCliAsync([
      "verify-bundle",
      "--bundle",
      r0.bundle_dir,
      "--trust-policy",
      tpPath,
    ]);
    assert.equal(vbOk.status, 0, vbOk.stdout + vbOk.stderr);

    const manifest = JSON.parse(
      fs.readFileSync(path.join(r0.bundle_dir, "manifest.json"), "utf8"),
    ) as { artifacts: ReadonlyArray<{ id: string; digest: string }> };
    const dynArt = manifest.artifacts.find((a) => a.id.startsWith("grounding-"));
    assert.ok(dynArt !== undefined, "expected grounding-* artifact in sealed bundle");
    const invArt = manifest.artifacts.find((a) => a.id.startsWith("inv-report-"));
    assert.ok(invArt !== undefined, "expected inv-report-* artifact in sealed bundle");
    const skArt = manifest.artifacts.find((a) => a.id.startsWith("skeptic-report-"));
    assert.ok(skArt !== undefined, "expected skeptic-report-* artifact in sealed bundle");

    // 1-byte tamper on dynamic artifact in bundle CAS MUST fail verify-bundle with exit 2 (ArtifactIntegrityMismatch).
    const dynBlobPath = path.join(
      r0.bundle_dir,
      "objects",
      "sha256",
      dynArt.digest.slice(0, 2),
      dynArt.digest,
    );
    const bytes = fs.readFileSync(dynBlobPath);
    bytes[0] = (bytes[0] ?? 0) ^ 0xff;
    fs.writeFileSync(dynBlobPath, bytes);

    const vbTampered = await runCliAsync([
      "verify-bundle",
      "--bundle",
      r0.bundle_dir,
      "--trust-policy",
      tpPath,
    ]);
    assert.equal(vbTampered.status, 2);
    assert.match(vbTampered.stdout, /ArtifactIntegrityMismatch/);
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 3. Full Dynamic Dual-LLM E2E (scan-ai) ---

test("M6B: full dynamic Dual-LLM scan-ai E2E seals and verifies offline cleanly", async () => {
  const tmp = createTempDir("lynceus-m6b-scanai-");
  const srv = await startLoopbackOpenAiServer((req) => {
    const role = extractRoleFromSystem(req);
    const userMsg = req.payload.messages?.find((m) => m.role === "user")?.content ?? "";
    const symId = extractTargetSymbolId(userMsg);
    const lines = extractTargetLines(userMsg);
    if (role === "investigator") {
      return {
        content: JSON.stringify({
          role: "investigator",
          hypothesis_summary: "Untrusted request flows through LLM completion into subprocess.run.",
          cited_symbol_ids: [symId],
          start_line: lines.start,
          end_line: lines.end,
        }),
      };
    }
    return {
      content: JSON.stringify({
        role: "skeptic",
        objection_summary: "No verified output validation guards subprocess.run.",
        cited_symbol_ids: [symId],
      }),
    };
  });

  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "ai-repo");
    const outDir = path.join(tmp, "out");
    fs.mkdirSync(repo);
    const rev = createFixtureAiRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    writeModelsIntoConfig(cfg, buildModelsBlock(srv.endpoint));

    const res = await runCliAsync([
      "scan-ai",
      "--repo",
      repo,
      "--rev",
      rev,
      "--config-dir",
      cfg,
      "--local-only",
      "--out-dir",
      outDir,
      "--format",
      "json",
    ]);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout) as {
      command: string;
      static_only: boolean;
      model_calls_made: number;
      results: Array<{ technical_status: string; verdict: string; bundle_dir: string }>;
    };
    assert.equal(report.command, "scan-ai");
    assert.equal(report.static_only, false);
    assert.ok(report.model_calls_made >= 2);
    const r0 = report.results[0];
    assert.ok(r0 !== undefined);
    assert.equal(r0.technical_status, "Finalized");
    assert.equal(r0.verdict, "NeedsHumanReview");

    const vb = await runCliAsync([
      "verify-bundle",
      "--bundle",
      r0.bundle_dir,
      "--trust-policy",
      path.join(cfg, "trust-policy.json"),
    ]);
    assert.equal(vb.status, 0, vb.stdout + vb.stderr);
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 4. Adversarial: Hallucinated/ungrounded symbol claim rejected by verifySymbolGrounding ---

test("M6B: hallucinated symbol and ungrounded mitigation claims are rejected without upgrading verdict", async () => {
  const tmp = createTempDir("lynceus-m6b-halluc-");
  const srv = await startLoopbackOpenAiServer((req) => {
    const role = extractRoleFromSystem(req);
    const userMsg = req.payload.messages?.find((m) => m.role === "user")?.content ?? "";
    const lines = extractTargetLines(userMsg);
    if (role === "investigator") {
      return {
        content: JSON.stringify({
          role: "investigator",
          hypothesis_summary: "Claims fake symbol.",
          cited_symbol_ids: ["sym-hallucinated-9999"],
          start_line: lines.start,
          end_line: lines.end,
        }),
      };
    }
    return {
      content: JSON.stringify({
        role: "skeptic",
        objection_summary: "Claims fake mitigation guard.",
        cited_symbol_ids: ["sym-fake-guard"],
        mitigation_symbol_id: "sym-fake-guard",
        tracked_var: "user_input",
      }),
    };
  });

  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    const outDir = path.join(tmp, "out");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    writeModelsIntoConfig(cfg, buildModelsBlock(srv.endpoint));

    const sarifPath = path.join(tmp, "reach.sarif");
    writeSarif(sarifPath, "PY/REACH", "app.py", 5);

    const res = await runCliAsync([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--sarif",
      sarifPath,
      "--config-dir",
      cfg,
      "--local-only",
      "--out-dir",
      outDir,
      "--format",
      "json",
    ]);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout) as {
      results: Array<{
        technical_status: string;
        verdict: string;
        decision_rule_id: string;
        caveats: ReadonlyArray<{ code: string }>;
        bundle_dir: string;
      }>;
    };
    const r0 = report.results[0];
    assert.ok(r0 !== undefined);
    assert.equal(r0.technical_status, "Finalized");
    // Ungrounded mitigation MUST NOT yield DismissedMitigated or R-Mitigation!
    assert.equal(r0.verdict, "ConfirmedReachable");
    assert.equal(r0.decision_rule_id, "R-Reachable");
    assert.ok(r0.caveats.some((c) => c.code === "UnverifiedClaim"));
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 5. Adversarial: Quarantined role tool issuance & authorization rejected by real Rust PolicyGate ---

test("M6B: Quarantined role tool capability issuance and authorization rejected by real Rust PolicyGate", () => {
  const addon = loadCoreNapiAddon();
  const policy = new addon.PolicyEngineBridge();
  const rev = "a".repeat(40);
  const qGrant = JSON.stringify({
    grant_id: "g-quar",
    session_id: "sess-1",
    role: "Quarantined",
    attempt_id: "att-1",
    revision_hex: rev,
    operation: "ReadSymbolSlice",
    max_read_limit: 512,
    expires_at_ms: 100_000,
  });
  assert.throws(() => policy.issueToolCapability(qGrant), /quarantined/i);
  assert.throws(
    () =>
      policy.authorizeToolCapability(
        "g-quar",
        "Quarantined",
        "sess-1",
        "att-1",
        rev,
        "ReadSymbolSlice",
        64,
        100,
      ),
    /unknown|quarantined/i,
  );
  // Even presenting a valid Investigator grant as Quarantined MUST be denied.
  const invGrant = JSON.stringify({
    grant_id: "g-inv",
    session_id: "sess-1",
    role: "Investigator",
    attempt_id: "att-1",
    revision_hex: rev,
    operation: "ReadSymbolSlice",
    max_read_limit: 512,
    expires_at_ms: 100_000,
  });
  assert.equal(policy.issueToolCapability(invGrant), true);
  assert.throws(
    () =>
      policy.authorizeToolCapability(
        "g-inv",
        "Quarantined",
        "sess-1",
        "att-1",
        rev,
        "ReadSymbolSlice",
        64,
        100,
      ),
    /quarantined/i,
  );
});

// --- 6. Adversarial: Secret in model output triggers RedactionBlocked with ZERO raw secret persisted ---

test("M6B: secret token in model output triggers RedactionBlocked with zero raw secret in CAS, bundle, or stdout", async () => {
  const tmp = createTempDir("lynceus-m6b-secret-");
  const leakedSecret = "ghp_999988887777666655554444333322221111";
  const srv = await startLoopbackOpenAiServer((req) => {
    const userMsg = req.payload.messages?.find((m) => m.role === "user")?.content ?? "";
    const symId = extractTargetSymbolId(userMsg);
    const lines = extractTargetLines(userMsg);
    return {
      content: JSON.stringify({
        role: "investigator",
        hypothesis_summary: `leaked ${leakedSecret} in output`,
        cited_symbol_ids: [symId],
        start_line: lines.start,
        end_line: lines.end,
      }),
    };
  });

  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    const outDir = path.join(tmp, "out");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    writeModelsIntoConfig(cfg, buildModelsBlock(srv.endpoint));

    const sarifPath = path.join(tmp, "reach.sarif");
    writeSarif(sarifPath, "PY/REACH", "app.py", 5);

    const res = await runCliAsync([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--sarif",
      sarifPath,
      "--config-dir",
      cfg,
      "--local-only",
      "--out-dir",
      outDir,
      "--format",
      "json",
    ]);
    assert.equal(res.status, 0, res.stderr);
    // Immediate stop: Skeptic MUST NOT be called after Investigator triggered RedactionBlocked!
    assert.equal(srv.requests.length, 1);
    assert.equal(res.stdout.includes(leakedSecret), false);
    assert.equal(res.stderr.includes(leakedSecret), false);

    const report = JSON.parse(res.stdout) as {
      results: Array<{
        technical_status: string;
        caveats: ReadonlyArray<{ code: string }>;
        bundle_dir: string;
      }>;
    };
    const r0 = report.results[0];
    assert.ok(r0 !== undefined);
    assert.equal(r0.technical_status, "Finalized");
    assert.ok(r0.caveats.some((c) => c.code === "RedactionBlocked"));

    // Verify ZERO raw secret in bundle directory or state CAS.
    assert.equal(listAllBundleFilesText(r0.bundle_dir).includes(leakedSecret), false);
    const cfgObj = JSON.parse(fs.readFileSync(path.join(cfg, "config.json"), "utf8")) as {
      state_dir: string;
    };
    assert.equal(
      listAllBundleFilesText(path.join(cfgObj.state_dir, "objects", "sha256")).includes(leakedSecret),
      false,
    );
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 7. Adversarial: Budget cap (checkBudgetStep) + consumeClosingStep stops runaway loops ---

test("M6B: budget cap and consumeClosingStep enforce hard limits and stop runaway loops", async () => {
  const addon = loadCoreNapiAddon();
  const bPolicy = new addon.PolicyEngineBridge();
  assert.equal(bPolicy.initBudget(1, 500, Date.now() + 60_000, 1), true);
  const step1 = JSON.parse(bPolicy.checkBudgetStep(200, Date.now())) as {
    allowed: boolean;
    used_steps: number;
    accounted_tokens: number;
  };
  assert.equal(step1.allowed, true);
  assert.equal(step1.used_steps, 1);
  assert.equal(step1.accounted_tokens, 200);
  // Second step exceeds max_steps=1.
  assert.throws(() => bPolicy.checkBudgetStep(10, Date.now()), /max_steps|BudgetExhausted/i);
  // Closing step allowed once, then exhausted.
  const cs = JSON.parse(bPolicy.consumeClosingStep()) as { used_closing_steps: number };
  assert.equal(cs.used_closing_steps, 1);
  assert.throws(() => bPolicy.consumeClosingStep(), /closing envelope/i);

  // Runaway Investigator loop capped by config.models.budgets.max_steps = 1.
  const tmp = createTempDir("lynceus-m6b-budget-");
  const srv = await startLoopbackOpenAiServer(() => ({
    content: "not-json-runaway-response",
    usage: { prompt_tokens: 100, completion_tokens: 50 },
  }));
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    const outDir = path.join(tmp, "out");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    writeModelsIntoConfig(
      cfg,
      buildModelsBlock(srv.endpoint, {
        budgets: {
          max_steps: 1,
          max_total_tokens: 10_000,
          timeout_ms: 10_000,
          max_response_bytes: 1_048_576,
        },
      }),
    );

    const sarifPath = path.join(tmp, "reach.sarif");
    writeSarif(sarifPath, "PY/REACH", "app.py", 5);

    const res = await runCliAsync([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--sarif",
      sarifPath,
      "--config-dir",
      cfg,
      "--local-only",
      "--out-dir",
      outDir,
      "--format",
      "json",
    ]);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout) as {
      model_calls_made: number;
      results: Array<{
        technical_status: string;
        caveats: ReadonlyArray<{ code: string }>;
        review_required: boolean;
      }>;
    };
    assert.equal(report.model_calls_made, 1);
    assert.equal(srv.requests.length, 1);
    assert.equal(report.results[0]?.technical_status, "Finalized");
    assert.equal(report.results[0]?.review_required, true);
    assert.ok(report.results[0]?.caveats.some((c) => c.code === "BudgetExhausted"));
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 8. Adversarial: --local-only with remote endpoint fails closed with LocalOnlyViolation ---

test("M6B: --local-only with remote model endpoint fails closed with LocalOnlyViolation before any auth nonce or socket", async () => {
  const tmp = createTempDir("lynceus-m6b-localonly-");
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    writeModelsIntoConfig(cfg, {
      investigator: {
        provider: "openai",
        endpoint: "https://api.openai.com/v1/chat/completions",
        model_id: "gpt-4o-mini",
        api_key_env: "OPENAI_API_KEY",
      },
      skeptic: {
        provider: "openai",
        endpoint: "https://api.openai.com/v1/chat/completions",
        model_id: "gpt-4o-mini",
        api_key_env: "OPENAI_API_KEY",
      },
    });
    const sarifPath = path.join(tmp, "reach.sarif");
    writeSarif(sarifPath, "PY/REACH", "app.py", 5);

    const res = await runCliAsync(
      [
        "verify",
        "--repo",
        repo,
        "--rev",
        rev,
        "--sarif",
        sarifPath,
        "--config-dir",
        cfg,
        "--local-only",
      ],
      { OPENAI_API_KEY: "sk-fake-never-used" },
    );
    assert.equal(res.status, 1);
    assert.match(res.stderr, /LocalOnlyViolation/);
    assert.equal(res.stderr.includes("sk-fake-never-used"), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 9. Adversarial: inline secret fields & malformed model routing rejected with exit 1 ---

test("M6B: inline api_key, token, secret, authorization, and plaintext remote endpoint in config.json exit 1", async () => {
  const tmp = createTempDir("lynceus-m6b-inline-sec-");
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    const sarifPath = path.join(tmp, "reach.sarif");
    writeSarif(sarifPath, "PY/REACH", "app.py", 5);

    for (const secretField of ["api_key", "token", "secret", "authorization"]) {
      writeModelsIntoConfig(cfg, {
        investigator: {
          provider: "openai_compatible",
          endpoint: "http://127.0.0.1:11434/v1/chat/completions",
          model_id: "qwen",
          [secretField]: "inline-bad-literal",
        },
        skeptic: {
          provider: "openai_compatible",
          endpoint: "http://127.0.0.1:11434/v1/chat/completions",
          model_id: "llama",
        },
      });
      const res = await runCliAsync([
        "verify",
        "--repo",
        repo,
        "--rev",
        rev,
        "--sarif",
        sarifPath,
        "--config-dir",
        cfg,
        "--local-only",
      ]);
      assert.equal(res.status, 1, `expected exit 1 for inline ${secretField}`);
      assert.equal(res.stderr.includes("inline-bad-literal"), false);
      assert.match(res.stderr, new RegExp(secretField, "i"));
    }

    // Remote plaintext http:// endpoint rejected.
    writeModelsIntoConfig(cfg, {
      investigator: {
        provider: "openai",
        endpoint: "http://api.openai.com/v1/chat/completions",
        model_id: "gpt-4o",
        api_key_env: "OPENAI_API_KEY",
      },
      skeptic: {
        provider: "openai",
        endpoint: "https://api.openai.com/v1/chat/completions",
        model_id: "gpt-4o",
        api_key_env: "OPENAI_API_KEY",
      },
    });
    const httpRemote = await runCliAsync([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--sarif",
      sarifPath,
      "--config-dir",
      cfg,
    ]);
    assert.equal(httpRemote.status, 1);
    assert.match(httpRemote.stderr, /https/i);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 10. Soundness: PatchGenerator in M6B NEVER emits ValidatedFix or Tier2VerifiedPatch ---

test("M6B: PatchGenerator produces unvalidated PatchProposal artifact only, never ValidatedFix or Tier2VerifiedPatch", async () => {
  const tmp = createTempDir("lynceus-m6b-patch-");
  const srv = await startLoopbackOpenAiServer((req) => {
    const role = extractRoleFromSystem(req);
    const userMsg = req.payload.messages?.find((m) => m.role === "user")?.content ?? "";
    const symId = extractTargetSymbolId(userMsg);
    const lines = extractTargetLines(userMsg);
    if (role === "investigator") {
      return {
        content: JSON.stringify({
          role: "investigator",
          hypothesis_summary: "Reachable query input.",
          cited_symbol_ids: [symId],
          start_line: lines.start,
          end_line: lines.end,
        }),
      };
    }
    if (role === "skeptic") {
      return {
        content: JSON.stringify({
          role: "skeptic",
          objection_summary: "No verified guard.",
          cited_symbol_ids: [symId],
        }),
      };
    }
    assert.equal(role, "patch_generator");
    return {
      content: JSON.stringify({
        role: "patch_generator",
        rationale: "Validate user_input before returning (unvalidated pending M6C sandbox).",
        unified_diff: "--- a/app.py\n+++ b/app.py\n@@ -4,2 +4,2 @@\n def run_query(user_input):\n-    return user_input\n+    return str(user_input)\n",
        target_paths: ["app.py"],
      }),
    };
  });

  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    const outDir = path.join(tmp, "out");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    writeModelsIntoConfig(cfg, buildModelsBlock(srv.endpoint, { patchGenerator: true }));

    const sarifPath = path.join(tmp, "reach.sarif");
    writeSarif(sarifPath, "PY/REACH", "app.py", 5);

    const res = await runCliAsync([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--sarif",
      sarifPath,
      "--config-dir",
      cfg,
      "--local-only",
      "--out-dir",
      outDir,
      "--format",
      "json",
    ]);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout) as {
      model_calls_made: number;
      results: Array<{
        technical_status: string;
        verdict: string;
        review_required: boolean;
        remediation: ReadonlyArray<{ tier: number }>;
        bundle_dir: string;
      }>;
    };
    assert.equal(report.model_calls_made, 3);
    const r0 = report.results[0];
    assert.ok(r0 !== undefined);
    assert.equal(r0.technical_status, "Finalized");
    assert.equal(r0.verdict, "ConfirmedReachable");
    assert.equal(r0.review_required, true);
    assert.equal(r0.remediation.some((rem) => rem.tier === 2), false);

    const manifest = JSON.parse(
      fs.readFileSync(path.join(r0.bundle_dir, "manifest.json"), "utf8"),
    ) as {
      patch: { status: string };
      artifacts: ReadonlyArray<{ id: string }>;
    };
    assert.equal(manifest.patch.status, "AttemptedUnvalidated");
    assert.ok(manifest.artifacts.some((a) => a.id.startsWith("patch-proposal-")));

    const vb = await runCliAsync([
      "verify-bundle",
      "--bundle",
      r0.bundle_dir,
      "--trust-policy",
      path.join(cfg, "trust-policy.json"),
    ]);
    assert.equal(vb.status, 0, vb.stdout + vb.stderr);
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 11. M6B-01: Skeptic self-attested tracked_var cannot spoof mitigation grounding ---

test("M6B-01: Skeptic claiming unrelated guarded variable fails closed without R-Mitigation", async () => {
  const tmp = createTempDir("lynceus-m6b-01-");
  const srv = await startLoopbackOpenAiServer((req) => {
    const role = extractRoleFromSystem(req);
    const userMsg = req.payload.messages?.find((m) => m.role === "user")?.content ?? "";
    const symId = extractTargetSymbolId(userMsg);
    const lines = extractTargetLines(userMsg);
    if (role === "investigator") {
      return {
        content: JSON.stringify({
          role: "investigator",
          hypothesis_summary: "Reachable input flows to return.",
          cited_symbol_ids: [symId],
          start_line: lines.start,
          end_line: lines.end,
        }),
      };
    }
    return {
      content: JSON.stringify({
        role: "skeptic",
        objection_summary: "Claims unrelated_flag sanitizes user_input.",
        cited_symbol_ids: [symId],
        mitigation_symbol_id: symId,
        tracked_var: "unrelated_flag",
      }),
    };
  });
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    const outDir = path.join(tmp, "out");
    fs.mkdirSync(repo);
    runGit(repo, ["init", "-b", "main"]);
    fs.writeFileSync(
      path.join(repo, "app.py"),
      [
        "def main():",
        "    return run_query('ok', 'clean')",
        "",
        "def sanitize(val):",
        "    return val",
        "",
        "def run_query(user_input, unrelated_flag):",
        "    clean = sanitize(unrelated_flag)",
        "    return user_input + clean",
        "",
        "if __name__ == '__main__':",
        "    main()",
        "",
      ].join("\n"),
      "utf8",
    );
    runGit(repo, ["add", "."]);
    runGit(repo, ["commit", "-m", "init"]);
    const rev = runGit(repo, ["rev-parse", "HEAD"]);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    writeModelsIntoConfig(cfg, buildModelsBlock(srv.endpoint));
    const sarifPath = path.join(tmp, "mit.sarif");
    writeSarif(sarifPath, "PY/MIT", "app.py", 9);

    const res = await runCliAsync([
      "verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath,
      "--config-dir", cfg, "--local-only", "--out-dir", outDir, "--format", "json",
    ]);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout) as {
      results: Array<{ technical_status: string; verdict: string; decision_rule_id: string; bundle_dir: string }>;
    };
    const r0 = report.results[0];
    assert.ok(r0 !== undefined);
    assert.equal(r0.technical_status, "Finalized");
    assert.notEqual(r0.decision_rule_id, "R-Mitigation");
    const manifest = JSON.parse(
      fs.readFileSync(path.join(r0.bundle_dir, "manifest.json"), "utf8"),
    ) as { mitigation: { invoked_and_anchored: boolean; status: string }; mitigation_symbol_id: string | null };
    assert.equal(manifest.mitigation.invoked_and_anchored, false);
    assert.equal(manifest.mitigation_symbol_id, null);
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 12. M6B-02: JSON-escaped secrets in tool_call, model output, and PatchDiff ---

test("M6B-02: JSON-escaped secrets in symbol_id, Investigator output, and PatchDiff leak nowhere", async () => {
  const rawSec = "ghp_abcdefghij12345678901234567890";
  const escSec = "ghp_\\u0061bcdefghij12345678901234567890";
  const scenarios: ReadonlyArray<{ readonly name: string; readonly reply: (u: string, role: string) => string }> = [
    {
      name: "tool_call-symbol_id",
      reply: () =>
        `{"mode":"json-action","action":{"tool":"read_symbol_slice","symbol_id":"${escSec}","start_line":1,"end_line":2,"max_bytes":100}}`,
    },
    {
      name: "investigator-output",
      reply: (u) => {
        const symId = extractTargetSymbolId(u);
        const lines = extractTargetLines(u);
        return `{"role":"investigator","hypothesis_summary":"tok ${escSec}","cited_symbol_ids":["${symId}"],"start_line":${lines.start},"end_line":${lines.end}}`;
      },
    },
    {
      name: "patch-diff",
      reply: (u, role) => {
        const symId = extractTargetSymbolId(u);
        const lines = extractTargetLines(u);
        if (role === "investigator") {
          return JSON.stringify({
            role: "investigator",
            hypothesis_summary: "reachable",
            cited_symbol_ids: [symId],
            start_line: lines.start,
            end_line: lines.end,
          });
        }
        if (role === "skeptic") {
          return JSON.stringify({
            role: "skeptic",
            objection_summary: "no guard",
            cited_symbol_ids: [symId],
          });
        }
        return `{"role":"patch_generator","rationale":"fix","unified_diff":"--- a/app.py\\n+++ b/app.py\\n+T=${escSec}\\n","target_paths":["app.py"]}`;
      },
    },
  ];
  for (const sc of scenarios) {
    const tmp = createTempDir(`lynceus-m6b-02-${sc.name}-`);
    const srv = await startLoopbackOpenAiServer((req) => {
      const role = extractRoleFromSystem(req);
      const userMsg = req.payload.messages?.find((m) => m.role === "user")?.content ?? "";
      return { content: sc.reply(userMsg, role) };
    });
    try {
      const cfg = path.join(tmp, "cfg");
      const repo = path.join(tmp, "repo");
      const outDir = path.join(tmp, "out");
      fs.mkdirSync(repo);
      const rev = createFixturePythonRepo(repo);
      assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
      writeModelsIntoConfig(cfg, buildModelsBlock(srv.endpoint, { patchGenerator: sc.name === "patch-diff" }));
      const sarifPath = path.join(tmp, "reach.sarif");
      writeSarif(sarifPath, "PY/REACH", "app.py", 5);

      const res = await runCliAsync([
        "verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath,
        "--config-dir", cfg, "--local-only", "--out-dir", outDir, "--format", "json",
      ]);
      assert.equal(res.status, 0, `${sc.name}: ${res.stderr}`);
      for (const txt of [res.stdout, res.stderr, fs.readFileSync(path.join(outDir, "report.json"), "utf8")]) {
        assert.equal(txt.includes(rawSec), false, `${sc.name}: raw secret leaked`);
        assert.equal(txt.includes(escSec), false, `${sc.name}: escaped secret leaked`);
      }
      const report = JSON.parse(res.stdout) as {
        results: Array<{ technical_status: string; caveats: ReadonlyArray<{ code: string }>; bundle_dir: string }>;
      };
      const r0 = report.results[0];
      assert.ok(r0 !== undefined);
      assert.equal(r0.technical_status, "Finalized");
      assert.ok(r0.caveats.some((c) => c.code === "RedactionBlocked"), `${sc.name}: expected RedactionBlocked caveat`);
      const cfgObj = JSON.parse(fs.readFileSync(path.join(cfg, "config.json"), "utf8")) as { state_dir: string };
      for (const blobText of [
        listAllBundleFilesText(r0.bundle_dir),
        listAllBundleFilesText(path.join(cfgObj.state_dir, "objects", "sha256")),
      ]) {
        assert.equal(blobText.includes(rawSec), false, `${sc.name}: raw secret on disk`);
        assert.equal(blobText.includes(escSec), false, `${sc.name}: escaped secret on disk`);
      }
    } finally {
      await srv.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

// --- 13. M6B-04: DynamicProvidersUnconfigured leaves 0 stranded Analyzing rows ---

test("M6B-04: DynamicProvidersUnconfigured exits 1 with zero stranded attempts in ledger", async () => {
  const tmp = createTempDir("lynceus-m6b-04-");
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    const cfgObj = JSON.parse(fs.readFileSync(path.join(cfg, "config.json"), "utf8")) as { state_dir: string };
    const sarifPath = path.join(tmp, "reach.sarif");
    writeSarif(sarifPath, "PY/REACH", "app.py", 5);

    const res = await runCliAsync([
      "verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath, "--config-dir", cfg, "--local-only",
    ]);
    assert.equal(res.status, 1);
    assert.match(res.stderr, /DynamicProvidersUnconfigured/);
    const rows = spawnSync(
      "sqlite3",
      [path.join(cfgObj.state_dir, "ledger.sqlite"), "SELECT COUNT(*) FROM attempts WHERE state != 'Finalized' AND state != 'Aborted';"],
      { encoding: "utf8" },
    );
    assert.equal(rows.status, 0, rows.stderr);
    assert.equal(rows.stdout.trim(), "0", `expected 0 stranded attempts, got ${rows.stdout.trim()}`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 14. M6B-05: URL validator parity between intake and model-transport ---

test("M6B-05: validateDestinationUrl matches validateStrictHttpAuthority on hostile URLs", () => {
  const hostile = [
    "http://api.openai.com/v1",
    "http://0.0.0.0:11434/v1",
    "http://[::]:11434/v1",
    "http://[0:0:0:0:0:ffff:127.0.0.1]:11434/v1",
    "http://[::127.0.0.1]:11434/v1",
    "http://[64:ff9b::127.0.0.1]:11434/v1",
    "http://localhost.:11434/v1",
    "https://localhost.:11434/v1",
    "https://127.0.0.1.:11434/v1",
    "http://127.0.0.1:11434/v1?",
    "http://127.0.0.1:11434/v1#",
    "http://127.0.0.1:11434/v1?#",
    "http://user@127.0.0.1:11434/v1",
    "http://127.1:11434/v1",
    "http://0x7f000001:11434/v1",
  ];
  for (const url of hostile) {
    let origin = "";
    try {
      origin = new URL(url).origin;
    } catch {
      // Malformed URL
    }
    const intakeRes = validateStrictHttpAuthority(url);
    const mtRes = validateDestinationUrl(url, { localOnly: false, approvedOrigins: new Set([origin]) });
    assert.equal(intakeRes.ok, false, `intake should reject ${url}`);
    assert.equal(mtRes.ok, false, `model-transport should reject ${url}`);
  }
  const okUrls: ReadonlyArray<readonly [string, boolean]> = [
    ["http://127.0.0.1:11434/v1", true],
    ["http://[::1]:11434/v1", true],
    ["http://localhost:11434/v1", true],
    ["https://api.openai.com/v1/chat/completions", false],
  ];
  for (const [url, expectLoop] of okUrls) {
    const origin = new URL(url).origin;
    const intakeRes = validateStrictHttpAuthority(url);
    const mtRes = validateDestinationUrl(url, { localOnly: false, approvedOrigins: new Set([origin]) });
    assert.equal(intakeRes.ok, true, `intake should accept ${url}`);
    assert.equal(mtRes.ok, true, `model-transport should accept ${url}`);
    if (intakeRes.ok && mtRes.ok) {
      assert.equal(intakeRes.isLoopback, expectLoop);
      assert.equal(mtRes.isLoopback, expectLoop);
    }
  }
});

// --- 15. M6B-06 & M6B-10: whitespace API key rejected & normalized inline secret guard ---

test("M6B-06 & M6B-10: whitespace API_KEY rejected and bearer_token / x_api_key / accessToken hit inline secret guard", async () => {
  const tmp = createTempDir("lynceus-m6b-06-");
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    const sarifPath = path.join(tmp, "reach.sarif");
    writeSarif(sarifPath, "PY/REACH", "app.py", 5);

    writeModelsIntoConfig(cfg, {
      investigator: {
        provider: "openai",
        endpoint: "https://api.openai.com/v1/chat/completions",
        model_id: "gpt-4o",
        api_key_env: "OPENAI_API_KEY",
      },
      skeptic: {
        provider: "openai",
        endpoint: "https://api.openai.com/v1/chat/completions",
        model_id: "gpt-4o",
        api_key_env: "OPENAI_API_KEY",
      },
    });
    const wsRes = await runCliAsync(
      ["verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath, "--config-dir", cfg],
      { OPENAI_API_KEY: "   " },
    );
    assert.equal(wsRes.status, 1);
    assert.match(wsRes.stderr, /OPENAI_API_KEY|whitespace|Missing required environment/i);

    for (const key of ["bearer_token", "x_api_key", "accessToken", "passwd", "auth_header", "headers"]) {
      writeModelsIntoConfig(cfg, {
        investigator: {
          provider: "openai_compatible",
          endpoint: "http://127.0.0.1:11434/v1/chat/completions",
          model_id: "qwen",
          [key]: "inline-secret-never-shown",
        },
        skeptic: {
          provider: "openai_compatible",
          endpoint: "http://127.0.0.1:11434/v1/chat/completions",
          model_id: "llama",
        },
      });
      const res = await runCliAsync([
        "verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath, "--config-dir", cfg, "--local-only",
      ]);
      assert.equal(res.status, 1, `expected exit 1 for ${key}`);
      assert.equal(res.stderr.includes("inline-secret-never-shown"), false);
      assert.match(res.stderr, /Inline secret field/i, `expected inline secret guard error for ${key}, got: ${res.stderr}`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 16. M6B-08: Skeptic cannot invoke read_symbol_slice ---

test("M6B-08: Skeptic attempting read_symbol_slice is denied with CapabilityDenied", async () => {
  const tmp = createTempDir("lynceus-m6b-08-");
  const srv = await startLoopbackOpenAiServer((req) => {
    const role = extractRoleFromSystem(req);
    const userMsg = req.payload.messages?.find((m) => m.role === "user")?.content ?? "";
    const symId = extractTargetSymbolId(userMsg);
    const lines = extractTargetLines(userMsg);
    if (role === "investigator") {
      return {
        content: JSON.stringify({
          role: "investigator",
          hypothesis_summary: "reachable",
          cited_symbol_ids: [symId],
          start_line: lines.start,
          end_line: lines.end,
        }),
      };
    }
    return {
      content: JSON.stringify({
        mode: "json-action",
        action: { tool: "read_symbol_slice", symbol_id: symId, start_line: lines.start, end_line: lines.end, max_bytes: 256 },
      }),
    };
  });
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    writeModelsIntoConfig(cfg, buildModelsBlock(srv.endpoint));
    const sarifPath = path.join(tmp, "reach.sarif");
    writeSarif(sarifPath, "PY/REACH", "app.py", 5);

    const res = await runCliAsync([
      "verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath, "--config-dir", cfg, "--local-only", "--format", "json",
    ]);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout) as {
      results: Array<{ technical_status: string; caveats: ReadonlyArray<{ code: string }> }>;
    };
    assert.equal(report.results[0]?.technical_status, "Finalized");
    assert.ok(report.results[0]?.caveats.some((c) => c.code === "CapabilityDenied"));
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 17. M6B-09: strict RFC 8785 toCanonicalJcsJson rejections ---

test("M6B-09: toCanonicalJcsJson rejects -0, undefined object key, lone surrogate, Date, and depth > 64", () => {
  assert.throws(() => toCanonicalJcsJson(-0), /-0/);
  assert.throws(() => toCanonicalJcsJson({ a: undefined }), /undefined/i);
  assert.throws(() => toCanonicalJcsJson("\uD800"), /surrogate/i);
  assert.throws(() => toCanonicalJcsJson(new Date(0)), /plain object/i);
  let deep: Record<string, unknown> = { leaf: 1 };
  for (let i = 0; i < 66; i += 1) deep = { n: deep };
  assert.throws(() => toCanonicalJcsJson(deep), /depth/i);
  assert.equal(toCanonicalJcsJson({ "\uE000": 2, "\u{1F600}": 1 }), '{"\u{1F600}":1,"\uE000":2}');
});

// --- 18. M6B-13: HTTP 500 loop produces TransportError caveat (not ModelOutputInvalid) ---

test("M6B-13: HTTP 500 exhaustion emits TransportError caveat while failing closed", async () => {
  const tmp = createTempDir("lynceus-m6b-13-");
  const srv = await startLoopbackOpenAiServer(() => ({ status: 500, content: "boom" }));
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    writeModelsIntoConfig(cfg, buildModelsBlock(srv.endpoint));
    const sarifPath = path.join(tmp, "reach.sarif");
    writeSarif(sarifPath, "PY/REACH", "app.py", 5);

    const res = await runCliAsync([
      "verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath, "--config-dir", cfg, "--local-only", "--format", "json",
    ]);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout) as {
      results: Array<{ technical_status: string; review_required: boolean; caveats: ReadonlyArray<{ code: string }> }>;
    };
    const r0 = report.results[0];
    assert.ok(r0 !== undefined);
    assert.equal(r0.technical_status, "Finalized");
    assert.equal(r0.review_required, true);
    assert.ok(r0.caveats.some((c) => c.code === "TransportError"), `expected TransportError, got ${JSON.stringify(r0.caveats)}`);
    assert.equal(r0.caveats.some((c) => c.code === "ModelOutputInvalid"), false);
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// --- 19. Additional Pass 1 gaps: mixed --local-only, wrong line span, repo source secret masking, null raw_text loop ---

test("M6B coverage: mixed --local-only, wrong line span, repo source secret masking, and null raw_text tool loop", async () => {
  // (a) Mixed-role --local-only (loopback investigator + remote skeptic) exits 1 before snapshots.
  {
    const tmp = createTempDir("lynceus-m6b-mix-");
    try {
      const cfg = path.join(tmp, "cfg");
      const repo = path.join(tmp, "repo");
      fs.mkdirSync(repo);
      const rev = createFixturePythonRepo(repo);
      assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
      const cfgObj = JSON.parse(fs.readFileSync(path.join(cfg, "config.json"), "utf8")) as { state_dir: string };
      writeModelsIntoConfig(cfg, {
        investigator: { provider: "openai_compatible", endpoint: "http://127.0.0.1:11434/v1/chat/completions", model_id: "qwen" },
        skeptic: { provider: "openai", endpoint: "https://api.openai.com/v1/chat/completions", model_id: "gpt-4o", api_key_env: "OPENAI_API_KEY" },
      });
      const sarifPath = path.join(tmp, "r.sarif");
      writeSarif(sarifPath, "PY/R", "app.py", 5);
      const res = await runCliAsync(
        ["verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath, "--config-dir", cfg, "--local-only"],
        { OPENAI_API_KEY: "sk-never-used" },
      );
      assert.equal(res.status, 1);
      assert.match(res.stderr, /LocalOnlyViolation/);
      assert.equal(res.stderr.includes("sk-never-used"), false);
      assert.equal(fs.existsSync(path.join(cfgObj.state_dir, "snapshots")), false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
  // (b) Wrong line span (1..1) on real symbol rejected as UnverifiedClaim.
  {
    const tmp = createTempDir("lynceus-m6b-span-");
    const srv = await startLoopbackOpenAiServer((req) => {
      const role = extractRoleFromSystem(req);
      const userMsg = req.payload.messages?.find((m) => m.role === "user")?.content ?? "";
      const symId = extractTargetSymbolId(userMsg);
      if (role === "investigator") {
        return { content: JSON.stringify({ role: "investigator", hypothesis_summary: "bad span", cited_symbol_ids: [symId], start_line: 1, end_line: 1 }) };
      }
      return { content: JSON.stringify({ role: "skeptic", objection_summary: "ok", cited_symbol_ids: [symId] }) };
    });
    try {
      const cfg = path.join(tmp, "cfg");
      const repo = path.join(tmp, "repo");
      fs.mkdirSync(repo);
      const rev = createFixturePythonRepo(repo);
      assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
      writeModelsIntoConfig(cfg, buildModelsBlock(srv.endpoint));
      const sarifPath = path.join(tmp, "r.sarif");
      writeSarif(sarifPath, "PY/R", "app.py", 5);
      const res = await runCliAsync([
        "verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath, "--config-dir", cfg, "--local-only", "--format", "json",
      ]);
      assert.equal(res.status, 0, res.stderr);
      const report = JSON.parse(res.stdout) as { results: Array<{ caveats: ReadonlyArray<{ code: string }> }> };
      assert.ok(report.results[0]?.caveats.some((c) => c.code === "UnverifiedClaim"));
    } finally {
      await srv.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
  // (c) Secrets in repo source are masked before outbound HTTP.
  {
    const tmp = createTempDir("lynceus-m6b-srcsec-");
    const sGhp = "ghp_11112222333344445555666677778888";
    const sAkia = "AKIAIOSFODNN7EXAMPLE";
    const sSk = "sk-proj1234567890abcdefghijklmnop";
    let turn = 0;
    const srv = await startLoopbackOpenAiServer((req) => {
      const role = extractRoleFromSystem(req);
      const userMsg = req.payload.messages?.find((m) => m.role === "user")?.content ?? "";
      const symId = extractTargetSymbolId(userMsg);
      const lines = extractTargetLines(userMsg);
      if (role === "investigator") {
        turn += 1;
        if (turn === 1) {
          return { content: JSON.stringify({ mode: "json-action", action: { tool: "read_symbol_slice", symbol_id: symId, start_line: lines.start, end_line: lines.end, max_bytes: 1024 } }) };
        }
        return { content: JSON.stringify({ role: "investigator", hypothesis_summary: "ok", cited_symbol_ids: [symId], start_line: lines.start, end_line: lines.end }) };
      }
      return { content: JSON.stringify({ role: "skeptic", objection_summary: "ok", cited_symbol_ids: [symId] }) };
    });
    try {
      const cfg = path.join(tmp, "cfg");
      const repo = path.join(tmp, "repo");
      fs.mkdirSync(repo);
      runGit(repo, ["init", "-b", "main"]);
      fs.writeFileSync(
        path.join(repo, "app.py"),
        `def main():\n    return run_query('ok')\ndef run_query(x):\n    a = '${sGhp}'\n    b = '${sAkia}'\n    c = '${sSk}'\n    return x\nif __name__ == '__main__':\n    main()\n`,
        "utf8",
      );
      runGit(repo, ["add", "."]);
      runGit(repo, ["commit", "-m", "init"]);
      const rev = runGit(repo, ["rev-parse", "HEAD"]);
      assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
      writeModelsIntoConfig(cfg, buildModelsBlock(srv.endpoint));
      const sarifPath = path.join(tmp, "r.sarif");
      writeSarif(sarifPath, "PY/R", "app.py", 7);
      const res = await runCliAsync([
        "verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath, "--config-dir", cfg, "--local-only", "--format", "json",
      ]);
      assert.equal(res.status, 0, res.stderr);
      const outbound = srv.requests.map((r) => r.bodyText).join("\n");
      assert.equal(outbound.includes(sGhp), false);
      assert.equal(outbound.includes(sAkia), false);
      assert.equal(outbound.includes(sSk), false);
    } finally {
      await srv.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
  // (d) Runaway native raw_text: null + repeated tool_call capped at 3.
  {
    const tmp = createTempDir("lynceus-m6b-null-");
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const payload = JSON.parse(Buffer.concat(chunks).toString("utf8")) as CapturedRequest["payload"];
        const userMsg = payload.messages?.find((m) => m.role === "user")?.content ?? "";
        const symId = extractTargetSymbolId(userMsg);
        const lines = extractTargetLines(userMsg);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            choices: [{
              message: {
                content: null,
                tool_calls: [{
                  id: "tc1",
                  type: "function",
                  function: {
                    name: "read_symbol_slice",
                    arguments: JSON.stringify({ tool: "read_symbol_slice", symbol_id: symId, start_line: lines.start, end_line: lines.end, max_bytes: 256 }),
                  },
                }],
              },
            }],
            usage: { prompt_tokens: 10, completion_tokens: 10, total_tokens: 20 },
          }),
        );
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    assert.ok(addr !== null && typeof addr === "object");
    const ep = `http://127.0.0.1:${addr.port}/v1/chat/completions`;
    try {
      const cfg = path.join(tmp, "cfg");
      const repo = path.join(tmp, "repo");
      fs.mkdirSync(repo);
      const rev = createFixturePythonRepo(repo);
      assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
      writeModelsIntoConfig(cfg, {
        investigator: { provider: "openai_compatible", endpoint: ep, model_id: "inv", model_family: "a", tool_mode: "native" },
        skeptic: { provider: "openai_compatible", endpoint: ep, model_id: "sk", model_family: "b", tool_mode: "native" },
        budgets: { max_steps: 10, max_total_tokens: 50_000, timeout_ms: 10_000, max_response_bytes: 1_048_576 },
      });
      const sarifPath = path.join(tmp, "r.sarif");
      writeSarif(sarifPath, "PY/R", "app.py", 5);
      const res = await runCliAsync([
        "verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath, "--config-dir", cfg, "--local-only", "--format", "json",
      ]);
      assert.equal(res.status, 0, res.stderr);
      const report = JSON.parse(res.stdout) as { model_calls_made: number; results: Array<{ review_required: boolean; caveats: ReadonlyArray<{ code: string }> }> };
      assert.equal(report.model_calls_made, 3);
      assert.equal(report.results[0]?.review_required, true);
      assert.ok(report.results[0]?.caveats.some((c) => c.code === "ModelOutputInvalid"));
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

// --- 20. Pass 2 RED regressions (M6B-P2-02..M6B-P2-10) ---

test("M6B-P2-02: double-backslash, hex, triple-escaped, and 10x nested escapes in tool call, output, and PatchDiff leak nowhere", async () => {
  const variants: ReadonlyArray<{ readonly tag: string; readonly rawCheck: string; readonly encoded: string }> = [
    { tag: "dbl-bs", rawCheck: "ghp_\\\\u0061bcdefghij12345678901234567890", encoded: "ghp_\\\\u0061bcdefghij12345678901234567890" },
    { tag: "hex", rawCheck: "ghp_\\x61bcdefghij12345678901234567890", encoded: "ghp_\\x61bcdefghij12345678901234567890" },
    { tag: "triple", rawCheck: "ghp_\\u005cu005cu0061bcdefghij12345678901234567890", encoded: "ghp_\\u005cu005cu0061bcdefghij12345678901234567890" },
    { tag: "braced", rawCheck: "ghp_\\u{61}bcdefghij12345678901234567890", encoded: "ghp_\\u{61}bcdefghij12345678901234567890" },
    { tag: "deep10", rawCheck: `ghp_${"\\u005c".repeat(10)}u0061bcdefghij12345678901234567890`, encoded: `ghp_${"\\u005c".repeat(10)}u0061bcdefghij12345678901234567890` },
  ];
  for (const v of variants) {
    const tmp = createTempDir(`lynceus-p2-02-${v.tag}-`);
    const srv = await startLoopbackOpenAiServer((req) => {
      const role = extractRoleFromSystem(req);
      const userMsg = req.payload.messages?.find((m) => m.role === "user")?.content ?? "";
      const symId = extractTargetSymbolId(userMsg);
      const lines = extractTargetLines(userMsg);
      if (role === "investigator") {
        return {
          content: JSON.stringify({
            role: "investigator",
            hypothesis_summary: "reachable",
            cited_symbol_ids: [symId],
            start_line: lines.start,
            end_line: lines.end,
          }),
        };
      }
      if (role === "skeptic") {
        return {
          content: JSON.stringify({
            role: "skeptic",
            objection_summary: "no guard",
            cited_symbol_ids: [symId],
          }),
        };
      }
      return {
        content: JSON.stringify({
          role: "patch_generator",
          rationale: "fix",
          unified_diff: `--- a/app.py\n+++ b/app.py\n+T=${v.encoded}\n`,
          target_paths: ["app.py"],
        }),
      };
    });
    try {
      const cfg = path.join(tmp, "cfg");
      const repo = path.join(tmp, "repo");
      const outDir = path.join(tmp, "out");
      fs.mkdirSync(repo);
      const rev = createFixturePythonRepo(repo);
      assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
      writeModelsIntoConfig(cfg, buildModelsBlock(srv.endpoint, { patchGenerator: true }));
      const sarifPath = path.join(tmp, "r.sarif");
      writeSarif(sarifPath, "PY/R", "app.py", 5);
      const res = await runCliAsync([
        "verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath,
        "--config-dir", cfg, "--local-only", "--out-dir", outDir, "--format", "json",
      ]);
      assert.equal(res.status, 0, `${v.tag}: ${res.stderr}`);
      const report = JSON.parse(res.stdout) as {
        results: Array<{ technical_status: string; caveats: ReadonlyArray<{ code: string }>; bundle_dir: string }>;
      };
      const r0 = report.results[0];
      assert.ok(r0 !== undefined);
      assert.equal(r0.technical_status, "Finalized");
      assert.ok(r0.caveats.some((c) => c.code === "RedactionBlocked"), `${v.tag}: expected RedactionBlocked, got ${JSON.stringify(r0.caveats)}`);
      assert.equal(res.stdout.includes(v.rawCheck), false, `${v.tag}: leaked in stdout`);
      assert.equal(res.stderr.includes(v.rawCheck), false, `${v.tag}: leaked in stderr`);
      assert.equal(listAllBundleFilesText(r0.bundle_dir).includes(v.rawCheck), false, `${v.tag}: leaked in bundle`);
    } finally {
      await srv.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test("M6B-P2-03: validateDestinationUrl, validateStrictHttpAuthority, and ModelEndpointUrlSchema strip userinfo, ?query, #fragment, and control chars", () => {
  const secret = "SECRET_LEAK_PROBE_9876";
  const hostile = [
    `http://bad host/v1?api_key=${secret}`,
    `http://127.0.0.1:11434/v1?api_key=${secret}#`,
    `http://127.0.0.1:0/v1?api_key=${secret}`,
    `http://user@127.0.0.1:11434/v1#${secret}`,
    `http://[::1/v1?token=${secret}`,
    `https://user:${secret}@bad host/v1`,
    `https://user:${secret}@127.0.0.1:11434/v1?`,
    `https://user:${secret}@127.0.0.1:11434/v1#`,
    `https://user:${secret}@127.0.0.1:11434/v1?#`,
    `https://user:${secret}@127.0.0.1:11434/v1\t`,
    `https://user:${secret}@bad\nhost/v1`,
    `https://user:${secret}@bad\\host/v1`,
    `bad://user:${secret}@foo bar`,
    `user:${secret}@bad host/v1`,
  ];
  for (const url of hostile) {
    const resDest = validateDestinationUrl(url, { localOnly: false, approvedOrigins: new Set() });
    assert.equal(resDest.ok, false, `validateDestinationUrl expected reject for ${JSON.stringify(url)}`);
    assert.equal(resDest.reason.includes(secret), false, `validateDestinationUrl leaked secret for ${JSON.stringify(url)}: ${resDest.reason}`);
    assert.equal(resDest.reason.includes(`user:${secret}@`), false, `validateDestinationUrl leaked userinfo for ${JSON.stringify(url)}: ${resDest.reason}`);
    assert.equal(/[\u0000-\u001f\u007f]/.test(resDest.reason), false, `validateDestinationUrl echoed control char for ${JSON.stringify(url)}`);

    const resIntake = validateStrictHttpAuthority(url);
    assert.equal(resIntake.ok, false, `validateStrictHttpAuthority expected reject for ${JSON.stringify(url)}`);
    assert.equal(resIntake.reason.includes(secret), false, `validateStrictHttpAuthority leaked secret for ${JSON.stringify(url)}: ${resIntake.reason}`);
    assert.equal(resIntake.reason.includes(`user:${secret}@`), false, `validateStrictHttpAuthority leaked userinfo for ${JSON.stringify(url)}: ${resIntake.reason}`);
    assert.equal(/[\u0000-\u001f\u007f]/.test(resIntake.reason), false, `validateStrictHttpAuthority echoed control char for ${JSON.stringify(url)}`);

    const resSchema = ModelEndpointUrlSchema.safeParse(url);
    assert.equal(resSchema.success, false, `ModelEndpointUrlSchema expected reject for ${JSON.stringify(url)}`);
    const schemaMsg = resSchema.error.issues.map((i) => i.message).join("; ");
    assert.equal(schemaMsg.includes(secret), false, `ModelEndpointUrlSchema leaked secret for ${JSON.stringify(url)}: ${schemaMsg}`);
    assert.equal(schemaMsg.includes(`user:${secret}@`), false, `ModelEndpointUrlSchema leaked userinfo for ${JSON.stringify(url)}: ${schemaMsg}`);
    assert.equal(/[\u0000-\u001f\u007f]/.test(schemaMsg), false, `ModelEndpointUrlSchema echoed control char for ${JSON.stringify(url)}`);
  }
});

test("M6B-P2-2: sealed manifest read-back honors max_manifest_bytes (>2 MiB)", () => {
  const sealedCaveat = [{ code: "Sealed", subject: "s", evidence_id: "ev-1", detail: "redacted (#2)" }];
  const fallbackCaveat = [{ code: "PreSeal", subject: "s", evidence_id: "ev-1", detail: "fallback" }];
  const largeManifest = JSON.stringify({ pad: "a".repeat(2_200_000), caveats: sealedCaveat });
  assert.ok(Buffer.byteLength(largeManifest, "utf8") > 2 * 1024 * 1024);
  const actual = parseSealedManifestCaveats(largeManifest, 8 * 1024 * 1024, fallbackCaveat);
  assert.deepEqual(JSON.parse(JSON.stringify(actual)), sealedCaveat);
});

test("M6B-P2-3: TS redaction helpers fail closed on truncated=true", () => {
  const truncatingRedactor = {
    redactSecrets: (raw: string) => ({
      redacted_text: raw.slice(0, 8),
      raw_digest: "0".repeat(64),
      redacted_digest: "1".repeat(64),
      redaction_count: 0,
      required_evidence_destroyed: false,
      truncated: true,
    }),
  };
  assert.equal(batchHasSecret(["clean-but-truncated"], truncatingRedactor, false), true);
  assert.equal(redactCaveatDetail("clean-but-truncated", truncatingRedactor), "[REDACTED_TRUNCATED]");
});

test("M6B-P2-04: non-ASCII, internal-space, and loopback whitespace-only API keys fail closed cleanly", () => {
  const remoteModels = ModelsConfigSchema.parse({
    investigator: {
      provider: "openai",
      endpoint: "https://api.openai.com/v1/chat/completions",
      model_id: "gpt-4o",
      api_key_env: "OPENAI_API_KEY",
    },
    skeptic: {
      provider: "openai",
      endpoint: "https://api.openai.com/v1/chat/completions",
      model_id: "gpt-4o",
      api_key_env: "OPENAI_API_KEY",
    },
  });
  for (const badKey of ["sk-日本語", "sk-🚀", "sk-éàü", "sk-abc def"]) {
    assert.throws(
      () => resolveModelsConfigToProvider(remoteModels, { localOnly: false, env: { OPENAI_API_KEY: badKey } }),
      /printable|ASCII/i,
    );
    assert.throws(
      () =>
        buildProviderHeaders({
          id: "d1",
          provider: "openai",
          endpoint_url: "https://api.openai.com/v1/chat/completions",
          model_family: "gpt",
          is_local_loopback: false,
          api_key: badKey,
        }),
      /printable|ASCII/i,
    );
  }
  const localModels = ModelsConfigSchema.parse({
    investigator: {
      provider: "openai_compatible",
      endpoint: "http://127.0.0.1:11434/v1/chat/completions",
      model_id: "qwen",
      api_key_env: "LOCAL_KEY",
    },
    skeptic: {
      provider: "openai_compatible",
      endpoint: "http://127.0.0.1:11434/v1/chat/completions",
      model_id: "llama",
    },
  });
  assert.throws(
    () => resolveModelsConfigToProvider(localModels, { localOnly: true, env: { LOCAL_KEY: "   " } }),
    /whitespace/i,
  );
});

test("M6B-P2-06: toCanonicalJcsJson rejects sparse arrays", () => {
  const sparse = [1, 2, 3];
  delete sparse[1];
  assert.throws(() => toCanonicalJcsJson(sparse), /sparse|hole|undefined/i);
});

test("M6B-P2-08: rejected sealAndPublish in verify CLI transitions attempt out of Sealing to PublicationBlocked", async () => {
  const tmp = createTempDir("lynceus-p2-08-");
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    const tpPath = path.join(cfg, "trust-policy.json");
    const tp = JSON.parse(fs.readFileSync(tpPath, "utf8")) as { revocation_state_fresh: boolean };
    tp.revocation_state_fresh = false;
    fs.writeFileSync(tpPath, JSON.stringify(tp, null, 2), "utf8");
    const sarifPath = path.join(tmp, "r.sarif");
    writeSarif(sarifPath, "PY/DEAD", "app.py", 7);

    const res = await runCliAsync([
      "verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath,
      "--config-dir", cfg, "--static-only", "--local-only",
    ]);
    assert.equal(res.status, 2, res.stdout + res.stderr);
    const parsed = JSON.parse(res.stdout) as {
      results: Array<{ attempt_id: string; technical_status: string; verdict: string | null }>;
    };
    const r0 = parsed.results[0];
    assert.ok(r0 !== undefined);
    assert.equal(r0.technical_status, "PublicationBlocked");
    assert.equal(r0.verdict, null);
    const cfgObj = JSON.parse(fs.readFileSync(path.join(cfg, "config.json"), "utf8")) as { state_dir: string };
    const st = spawnSync(
      "sqlite3",
      [path.join(cfgObj.state_dir, "ledger.sqlite"), `SELECT state FROM attempts WHERE attempt_id = '${r0.attempt_id}';`],
      { encoding: "utf8" },
    );
    assert.equal(st.status, 0, st.stderr);
    assert.equal(st.stdout.trim(), "PublicationBlocked", `expected persisted PublicationBlocked (not Sealing), got '${st.stdout.trim()}'`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("M6B-P2-10: timeout_ms 30_001 exits 1 and mixed [500, badJson, 500] emits ModelOutputInvalid", async () => {
  const tmp = createTempDir("lynceus-p2-10-");
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    fs.mkdirSync(repo);
    const rev = createFixturePythonRepo(repo);
    assert.equal((await runCliAsync(["init", "--config-dir", cfg])).status, 0);
    writeModelsIntoConfig(
      cfg,
      buildModelsBlock("http://127.0.0.1:11434/v1/chat/completions", {
        budgets: {
          max_steps: 4,
          max_total_tokens: 10_000,
          timeout_ms: 30_001,
          max_response_bytes: 1_048_576,
        },
      }),
    );
    const sarifPath = path.join(tmp, "r.sarif");
    writeSarif(sarifPath, "PY/R", "app.py", 5);
    const res = await runCliAsync([
      "verify", "--repo", repo, "--rev", rev, "--sarif", sarifPath, "--config-dir", cfg, "--local-only",
    ]);
    assert.equal(res.status, 1, `expected exit 1 for timeout_ms 30_001, got ${res.status}: ${res.stderr}`);
    assert.match(res.stderr, /timeout_ms|30000/i);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  let idx = 0;
  let seq = 0;
  const responses = [
    { ok: false as const, code: "TransportError" as const, reason: "Provider HTTP error 500" },
    {
      ok: true as const,
      response: {
        provider: "openai",
        model_id: "m",
        model_family: "f",
        raw_text: "not-json",
        tool_calls: [],
        usage: null,
      },
    },
    { ok: false as const, code: "TransportError" as const, reason: "Provider HTTP error 500" },
  ];
  const out = await runRoleWithBoundedRepair(
    {
      route: { role: "investigator", provider: "openai", model_id: "m", model_family: "f", tool_mode: "json-action", destination_id: "d1" },
      session_id: "s1" as SessionId,
      attempt_id: "a1" as AttemptId,
      revision: "a".repeat(40) as GitCommitSha,
      grant_id: "g1",
      obligation_name: "inv",
      system_prompt: "sys",
      user_payload: "usr",
      input_origins: ["UntrustedRepo"],
      reserved_tokens_per_attempt: 10,
      max_output_tokens: 100,
      timeout_ms: 1000,
      clock_ms: () => 1000,
    },
    {
      model: { invoke: async () => responses[idx++] ?? responses[2]! },
      tools: { executeAuthorizedTool: async () => ({ ok: false, code: "CapabilityDenied", reason: "none" }) },
      budget: {
        reserveStepAndTokens: async () => ({ ok: true, ticket_id: `t-${seq++}`, reserved_tokens: 10, used_steps: seq, accounted_tokens: 10 }),
        settleTokens: async () => {},
      },
      auth_issuer: {
        issueModelCallAuth: async () => ({
          operation: "ModelCall",
          destination: "http://127.0.0.1:11434/v1",
          method: "POST",
          session_id: "s1" as SessionId,
          payload_digest: "0".repeat(64) as Sha256Digest,
          nonce: `n-${seq++}`,
          expires_at_ms: 999999,
        }),
      },
    },
  );
  assert.equal(out.ok, false);
  assert.equal(out.code, "ModelOutputInvalid");
  assert.equal(out.attempts_used, 3);
});
