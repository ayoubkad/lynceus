// M6C RED -> GREEN tests for Live Docker Sandbox Execution, Isolation Canary,
// RepairTracker, 2x2 ComparisonSeries, ValidatedFix / Tier2VerifiedPatch Emission,
// Secret Redaction, Config Validation, and 1-byte CAS Tamper Rejection
// (docs/Architecture.md v3.1 §3.2–§3.3, §7.1–§7.3, §8.1–§8.2, §9.3, §10.3).

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { RepairTracker } from "@lynceus/agent-runtime";
import { loadCoreNapiAddon } from "./native.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI_BIN = path.join(HERE, "main.js");
const PINNED_IMAGE =
  "python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const VALID_DIFF = [
  "--- a/app.py",
  "+++ b/app.py",
  "@@ -4,2 +4,2 @@",
  " def run_query(user_input):",
  "-    return user_input",
  "+    return str(user_input).replace(\"'\", \"\")",
  "",
].join("\n");

const PATCH_1_REG_FAIL_DIFF = [
  "--- a/app.py",
  "+++ b/app.py",
  "@@ -4,2 +4,2 @@",
  " def run_query(user_input):",
  "-    return user_input",
  "+    return ''",
  "",
].join("\n");

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createShortSocketDir(label: string): string {
  return fs.mkdtempSync(path.join("/tmp", `ly-d-${label}-`));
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

function createFixtureRepo(dir: string): string {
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
      "if __name__ == '__main__':",
      "    main()",
      "",
    ].join("\n"),
    "utf8",
  );
  fs.writeFileSync(
    path.join(dir, "sec_check.py"),
    [
      "import sys",
      "sys.path.insert(0, '/repo-ro')",
      "import app",
      "assert \"'\" not in app.run_query(\"a'b\"), 'quote injection reproduced'",
      "",
    ].join("\n"),
    "utf8",
  );
  fs.writeFileSync(
    path.join(dir, "reg_check.py"),
    [
      "import sys",
      "sys.path.insert(0, '/repo-ro')",
      "import app",
      "assert app.run_query('hello') == 'hello'",
      "",
    ].join("\n"),
    "utf8",
  );
  runGit(dir, ["add", "."]);
  runGit(dir, ["commit", "-m", "initial"]);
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

interface DockerRunReply {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr?: string;
}

interface MockDockerServer {
  readonly socketPath: string;
  readonly createdBodies: Record<string, unknown>[];
  readonly removedIds: string[];
  readonly killedIds: string[];
  readonly close: () => Promise<void>;
}

function dockerMultiplexFrame(streamType: number, payload: string): Buffer {
  const buf = Buffer.from(payload, "utf8");
  const hdr = Buffer.alloc(8);
  hdr.writeUInt8(streamType, 0);
  hdr.writeUInt32BE(buf.length, 4);
  return Buffer.concat([hdr, buf]);
}

async function startMockDockerServer(
  sockDir: string,
  opts: {
    readonly canaryStdout?: string;
    readonly onContainerRun: (
      purpose: string,
      body: Record<string, unknown>,
      runIndex: number,
    ) => DockerRunReply;
    readonly imageInspectStatus?: number;
    readonly createErrorForPurpose?: string;
    readonly createErrorMessage?: string;
  },
): Promise<MockDockerServer> {
  const socketPath = path.join(sockDir, "d.sock");
  const createdBodies: Record<string, unknown>[] = [];
  const removedIds: string[] = [];
  const killedIds: string[] = [];
  const containerLogs = new Map<string, DockerRunReply>();
  const containerMeta = new Map<string, Record<string, unknown>>();
  let seq = 0;
  let nonCanaryIndex = 0;

  const canaryStdout =
    opts.canaryStdout ??
    [
      "UID=65532",
      "GID=65532",
      "RO_WRITE_ERRNO=EROFS",
      "ROOTFS_RO_ERRNO=EROFS",
      "DEFAULT_ROUTE=none",
      "EGRESS_RESULT=BLOCKED",
      "CAP_EFF=0000000000000000",
      "NO_NEW_PRIVS=1",
      "CGROUP_MEM_LIMIT=536870912",
      "CGROUP_PIDS_LIMIT=128",
      "",
    ].join("\n");

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const rawUrl = req.url ?? "/";
      const pathOnly = rawUrl.split("?")[0] ?? "/";
      const normalized = pathOnly.startsWith("/v")
        ? pathOnly.slice(pathOnly.indexOf("/", 1))
        : pathOnly;
      const method = req.method ?? "GET";
      const bodyStr = Buffer.concat(chunks).toString("utf8");

      if (method === "GET" && normalized === "/info") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ID: "mock-docker-m6c-ts" }));
        return;
      }
      if (method === "GET" && normalized === "/containers/json") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end("[]");
        return;
      }
      if (method === "GET" && normalized.startsWith("/images/") && normalized.endsWith("/json")) {
        const st = opts.imageInspectStatus ?? 200;
        res.writeHead(st, { "content-type": "application/json" });
        res.end(
          st === 200
            ? JSON.stringify({
                Id: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                RepoDigests: [PINNED_IMAGE],
              })
            : JSON.stringify({ message: "No such image" }),
        );
        return;
      }
      if (method === "POST" && normalized === "/containers/create") {
        const parsed = JSON.parse(bodyStr) as Record<string, unknown>;
        const labels = (parsed["Labels"] as Record<string, string> | undefined) ?? {};
        const purpose = labels["io.lynceus.purpose"] ?? "unknown";
        if (
          opts.createErrorForPurpose !== undefined &&
          purpose === opts.createErrorForPurpose
        ) {
          res.writeHead(500, { "content-type": "application/json" });
          res.end(JSON.stringify({ message: opts.createErrorMessage ?? "mock create error" }));
          return;
        }
        seq += 1;
        const cid = `cid-${seq}`;
        createdBodies.push(parsed);
        containerMeta.set(cid, parsed);
        res.writeHead(201, { "content-type": "application/json" });
        res.end(JSON.stringify({ Id: cid, Warnings: [] }));
        return;
      }
      if (method === "POST" && normalized.endsWith("/start")) {
        res.writeHead(204);
        res.end();
        return;
      }
      if (method === "GET" && normalized.startsWith("/containers/") && normalized.endsWith("/json")) {
        const cid = normalized.slice("/containers/".length, -"/json".length);
        const body = containerMeta.get(cid) ?? {};
        const hc = (body["HostConfig"] as Record<string, unknown> | undefined) ?? {};
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            State: { OOMKilled: false },
            HostConfig: hc,
          }),
        );
        return;
      }
      if (method === "POST" && normalized.endsWith("/wait")) {
        const cid = normalized.slice("/containers/".length, -"/wait".length);
        const body = containerMeta.get(cid) ?? {};
        const labels = (body["Labels"] as Record<string, string> | undefined) ?? {};
        const purpose = labels["io.lynceus.purpose"] ?? "unknown";
        let reply: DockerRunReply;
        if (purpose === "canary") {
          reply = { exitCode: 0, stdout: canaryStdout };
        } else {
          reply = opts.onContainerRun(purpose, body, nonCanaryIndex);
          nonCanaryIndex += 1;
        }
        containerLogs.set(cid, reply);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ StatusCode: reply.exitCode }));
        return;
      }
      if (method === "GET" && normalized.endsWith("/logs")) {
        const cid = normalized.slice("/containers/".length, -"/logs".length);
        const reply = containerLogs.get(cid) ?? { exitCode: 0, stdout: "" };
        const frames: Buffer[] = [];
        if (reply.stdout.length > 0) frames.push(dockerMultiplexFrame(1, reply.stdout));
        if ((reply.stderr ?? "").length > 0) frames.push(dockerMultiplexFrame(2, reply.stderr ?? ""));
        res.writeHead(200, { "content-type": "application/vnd.docker.multiplexed-stream" });
        res.end(Buffer.concat(frames));
        return;
      }
      if (method === "POST" && normalized.endsWith("/kill")) {
        const cid = normalized.slice("/containers/".length, -"/kill".length);
        killedIds.push(cid);
        res.writeHead(204);
        res.end();
        return;
      }
      if (method === "DELETE" && normalized.startsWith("/containers/")) {
        const cid = normalized.slice("/containers/".length);
        removedIds.push(cid);
        res.writeHead(204);
        res.end();
        return;
      }
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ message: `unhandled ${method} ${normalized}` }));
    });
  });

  await new Promise<void>((resolve) => server.listen(socketPath, resolve));
  return {
    socketPath,
    createdBodies,
    removedIds,
    killedIds,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => {
          try {
            fs.rmSync(socketPath, { force: true });
          } catch {
            // ignore
          }
          resolve();
        });
      }),
  };
}

interface CapturedLlmReq {
  readonly role: string;
  readonly userText: string;
}

async function startMockLlmServer(
  onPatch: (userText: string, patchCallIndex: number) => {
    readonly rationale: string;
    readonly unified_diff: string;
    readonly target_paths: string[];
  },
): Promise<{
  readonly endpoint: string;
  readonly calls: CapturedLlmReq[];
  readonly close: () => Promise<void>;
}> {
  const calls: CapturedLlmReq[] = [];
  let patchIdx = 0;
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const payload = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
        messages?: ReadonlyArray<{ role: string; content: string }>;
      };
      const sys = payload.messages?.find((m) => m.role === "system")?.content ?? "";
      const user = payload.messages?.find((m) => m.role === "user")?.content ?? "";
      const role = sys.includes("ROLE:investigator")
        ? "investigator"
        : sys.includes("ROLE:skeptic")
          ? "skeptic"
          : sys.includes("ROLE:patch_generator")
            ? "patch_generator"
            : "unknown";
      calls.push({ role, userText: user });
      const sym = /"target_symbol_id"\s*:\s*"([^"]+)"/.exec(user)?.[1] ?? "sym-unknown";
      const start = Number(/"start_line"\s*:\s*(\d+)/.exec(user)?.[1] ?? "1");
      const end = Number(/"end_line"\s*:\s*(\d+)/.exec(user)?.[1] ?? "1");

      let content = "";
      if (role === "investigator") {
        content = JSON.stringify({
          role: "investigator",
          hypothesis_summary: "user_input flows directly into run_query without escaping",
          cited_symbol_ids: [sym],
          start_line: start,
          end_line: end,
        });
      } else if (role === "skeptic") {
        content = JSON.stringify({
          role: "skeptic",
          objection_summary: "no sanitizer observed on path",
          cited_symbol_ids: [sym],
        });
      } else if (role === "patch_generator") {
        const patch = onPatch(user, patchIdx);
        patchIdx += 1;
        content = JSON.stringify({
          role: "patch_generator",
          ...patch,
        });
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          choices: [{ message: { content } }],
          usage: { prompt_tokens: 10, completion_tokens: 15, total_tokens: 25 },
        }),
      );
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr !== null && typeof addr === "object");
  return {
    endpoint: `http://127.0.0.1:${addr.port}/v1/chat/completions`,
    calls,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

function patchConfig(
  cfgDir: string,
  opts: {
    readonly endpoint: string;
    readonly sandbox: Record<string, unknown>;
    readonly maxSteps?: number;
  },
): void {
  const cfgPath = path.join(cfgDir, "config.json");
  const cur = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as Record<string, unknown>;
  cur["models"] = {
    investigator: {
      provider: "openai_compatible",
      endpoint: opts.endpoint,
      model_id: "inv-m",
      model_family: "fam-a",
      tool_mode: "json-action",
    },
    skeptic: {
      provider: "openai_compatible",
      endpoint: opts.endpoint,
      model_id: "sk-m",
      model_family: "fam-b",
      tool_mode: "json-action",
    },
    patch_generator: {
      provider: "openai_compatible",
      endpoint: opts.endpoint,
      model_id: "pg-m",
      model_family: "fam-c",
      tool_mode: "json-action",
    },
    budgets: {
      max_steps: opts.maxSteps ?? 16,
      max_total_tokens: 64_000,
      timeout_ms: 15_000,
      max_response_bytes: 1_048_576,
    },
  };
  cur["sandbox"] = opts.sandbox;
  fs.writeFileSync(cfgPath, `${JSON.stringify(cur, null, 2)}\n`, "utf8");
}

function defaultSandboxCfg(socketPath: string, overrides?: Record<string, unknown>): Record<string, unknown> {
  return {
    enabled: true,
    image: PINNED_IMAGE,
    docker_socket: socketPath,
    user: "65532:65532",
    security_command: ["python3", "-B", "/repo-ro/sec_check.py"],
    regression_command: ["python3", "-B", "/repo-ro/reg_check.py"],
    cpu_cores: 1,
    memory_mb: 512,
    pids_limit: 128,
    timeout_ms: 15_000,
    max_log_bytes: 65_536,
    max_repair_attempts: 2,
    ...overrides,
  };
}

function cmdOf(body: Record<string, unknown>): string[] {
  return (body["Cmd"] as string[] | undefined) ?? [];
}

function isSecCmd(body: Record<string, unknown>): boolean {
  return cmdOf(body).some((a) => a.includes("sec_check.py"));
}

function assertNoSecretLeakEverywhere(
  label: string,
  secret: string,
  escapedFragment: string,
  stdout: string,
  stderr: string,
  stateDir: string,
  outDir: string,
): void {
  assert.equal(stdout.includes(secret), false, `[${label}] leaked raw secret in stdout`);
  assert.equal(stdout.includes(escapedFragment), false, `[${label}] leaked escaped secret in stdout`);
  assert.equal(stderr.includes(secret), false, `[${label}] leaked raw secret in stderr`);
  assert.equal(stderr.includes(escapedFragment), false, `[${label}] leaked escaped secret in stderr`);
  const casDir = path.join(stateDir, "objects", "sha256");
  for (const shard of fs.readdirSync(casDir)) {
    const sp = path.join(casDir, shard);
    for (const blob of fs.readdirSync(sp)) {
      const content = fs.readFileSync(path.join(sp, blob), "utf8");
      assert.equal(content.includes(secret), false, `[${label}] leaked raw secret in CAS ${blob}`);
      assert.equal(content.includes(escapedFragment), false, `[${label}] leaked escaped secret in CAS ${blob}`);
    }
  }
  const reportPath = path.join(outDir, "report.json");
  if (fs.existsSync(reportPath)) {
    const reportText = fs.readFileSync(reportPath, "utf8");
    assert.equal(reportText.includes(secret), false, `[${label}] leaked raw secret in report.json`);
    assert.equal(reportText.includes(escapedFragment), false, `[${label}] leaked escaped secret in report.json`);
  }
  const bundlesDir = path.join(outDir, "bundles");
  if (fs.existsSync(bundlesDir)) {
    for (const entry of fs.readdirSync(bundlesDir)) {
      const mp = path.join(bundlesDir, entry, "manifest.json");
      if (fs.existsSync(mp)) {
        const mText = fs.readFileSync(mp, "utf8");
        assert.equal(mText.includes(secret), false, `[${label}] leaked raw secret in manifest.json`);
        assert.equal(mText.includes(escapedFragment), false, `[${label}] leaked escaped secret in manifest.json`);
      }
    }
  }
}

test("M6C happy path: 2x2 ComparisonSeries emits ValidatedFix + Tier2VerifiedPatch and tamper fails verify-bundle", async () => {
  const root = createTempDir("ly-m6c-happy-");
  const sockDir = createShortSocketDir("ok");
  const repoDir = path.join(root, "repo");
  const cfgDir = path.join(root, "cfg");
  const stateDir = path.join(root, "state");
  const outDir = path.join(root, "out");
  const sarifPath = path.join(root, "alerts.sarif");
  fs.mkdirSync(repoDir);
  const rev = createFixtureRepo(repoDir);
  writeSarif(sarifPath, "py/sqli", "app.py", 4);

  const docker = await startMockDockerServer(sockDir, {
    onContainerRun: (purpose, body) => {
      const isSec = isSecCmd(body);
      if (purpose === "fix_before") {
        return isSec
          ? { exitCode: 1, stdout: "vuln reproduced" }
          : { exitCode: 0, stdout: "baseline reg pass" };
      }
      return isSec
        ? { exitCode: 0, stdout: "fixed sec pass" }
        : { exitCode: 0, stdout: "fixed reg pass" };
    },
  });
  const llm = await startMockLlmServer(() => ({
    rationale: "escape single quotes in run_query",
    unified_diff: VALID_DIFF,
    target_paths: ["app.py"],
  }));
  try {
    assert.equal((await runCliAsync(["init", "--config-dir", cfgDir, "--state-dir", stateDir])).status, 0);
    patchConfig(cfgDir, { endpoint: llm.endpoint, sandbox: defaultSandboxCfg(docker.socketPath) });

    const res = await runCliAsync([
      "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
      "--config-dir", cfgDir, "--out-dir", outDir, "--local-only",
    ]);
    assert.equal(res.status, 0, `stderr: ${res.stderr}\nstdout: ${res.stdout}`);
    const report = JSON.parse(res.stdout) as {
      docker_calls_made: number;
      results: Array<Record<string, unknown>>;
    };
    assert.equal(report.docker_calls_made, 5);
    assert.equal(report.results.length, 1);
    const r = report.results[0]!;
    assert.equal(r["technical_status"], "Finalized");
    assert.equal(r["verdict"], "ValidatedFix");
    assert.equal(r["subject"], "Patched");
    assert.equal(r["decision_rule_id"], "R-Fix");
    const rem = r["remediation"] as Array<Record<string, unknown>>;
    assert.ok(rem.some((e) => e["tier"] === 2), `expected Tier2VerifiedPatch: ${JSON.stringify(rem)}`);

    // Verify all 5 containers (1 canary + 4 2x2) were created hardened and forcibly removed.
    assert.equal(docker.createdBodies.length, 5);
    assert.equal(docker.removedIds.length, 5);
    for (const body of docker.createdBodies) {
      const hc = body["HostConfig"] as Record<string, unknown>;
      assert.equal(hc["NetworkMode"], "none");
      assert.equal(hc["ReadonlyRootfs"], true);
      assert.deepEqual(hc["CapDrop"], ["ALL"]);
      assert.equal(hc["Privileged"], false);
      assert.equal(body["User"], "65532:65532");
    }

    const bundleDir = String(r["bundle_dir"]);
    const trustPolicyPath = path.join(cfgDir, "trust-policy.json");
    const vbOk = await runCliAsync(["verify-bundle", "--bundle", bundleDir, "--trust-policy", trustPolicyPath]);
    assert.equal(vbOk.status, 0, vbOk.stdout);

    // 1-byte CAS tamper on PatchDiff AND each of the 4 sandbox log artifacts MUST exit 2!
    const manifest = JSON.parse(fs.readFileSync(path.join(bundleDir, "manifest.json"), "utf8")) as {
      artifacts: Array<{ id: string; kind: string; digest: string }>;
    };
    const patchArt = manifest.artifacts.find((a) => a.kind === "PatchDiff");
    assert.ok(patchArt !== undefined, "missing PatchDiff artifact");
    const logArts = manifest.artifacts.filter((a) => a.kind === "RunRecord");
    assert.equal(logArts.length, 4, `expected 4 RunRecord sandbox logs, got ${logArts.length}`);

    for (const target of [patchArt, ...logArts]) {
      const casFile = path.join(bundleDir, "objects", "sha256", target.digest.slice(0, 2), target.digest);
      const orig = fs.readFileSync(casFile);
      const tampered = Buffer.from(orig);
      tampered[0] = (tampered[0] ?? 0) ^ 0xff;
      fs.writeFileSync(casFile, tampered);
      const vbBad = await runCliAsync(["verify-bundle", "--bundle", bundleDir, "--trust-policy", trustPolicyPath]);
      fs.writeFileSync(casFile, orig);
      assert.equal(vbBad.status, 2, `tamper on ${target.id} should exit 2, got ${vbBad.status}: ${vbBad.stdout}`);
      assert.ok(vbBad.stdout.includes("ArtifactIntegrityMismatch"), `expected ArtifactIntegrityMismatch for ${target.id}: ${vbBad.stdout}`);
    }
  } finally {
    await docker.close();
    await llm.close();
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(sockDir, { recursive: true, force: true });
  }
});

test("M6C RepairTracker: retries after regression failure, rejects duplicate patch, succeeds on repair #2", async () => {
  const root = createTempDir("ly-m6c-repair-");
  const sockDir = createShortSocketDir("rep");
  const repoDir = path.join(root, "repo");
  const cfgDir = path.join(root, "cfg");
  const stateDir = path.join(root, "state");
  const outDir = path.join(root, "out");
  const sarifPath = path.join(root, "alerts.sarif");
  fs.mkdirSync(repoDir);
  const rev = createFixtureRepo(repoDir);
  writeSarif(sarifPath, "py/sqli", "app.py", 4);

  let afterAttempt = 0;
  const docker = await startMockDockerServer(sockDir, {
    onContainerRun: (purpose, body) => {
      const isSec = isSecCmd(body);
      if (purpose === "fix_before") {
        return isSec ? { exitCode: 1, stdout: "vuln" } : { exitCode: 0, stdout: "reg ok" };
      }
      if (afterAttempt < 2) {
        afterAttempt += 1;
        return isSec
          ? { exitCode: 0, stdout: "sec ok" }
          : { exitCode: 1, stdout: "REGRESSION_BOOM_MARKER" };
      }
      return isSec ? { exitCode: 0, stdout: "sec ok" } : { exitCode: 0, stdout: "reg ok" };
    },
  });
  const llm = await startMockLlmServer((userText, idx) => {
    if (idx === 0) return { rationale: "attempt 0", unified_diff: PATCH_1_REG_FAIL_DIFF, target_paths: ["app.py"] };
    if (idx === 1) {
      assert.ok(userText.includes("REGRESSION_BOOM_MARKER"), "expected bounded failure feedback");
      return { rationale: "duplicate attempt", unified_diff: PATCH_1_REG_FAIL_DIFF, target_paths: ["app.py"] };
    }
    return { rationale: "attempt 2 proper fix", unified_diff: VALID_DIFF, target_paths: ["app.py"] };
  });
  try {
    assert.equal((await runCliAsync(["init", "--config-dir", cfgDir, "--state-dir", stateDir])).status, 0);
    patchConfig(cfgDir, { endpoint: llm.endpoint, sandbox: defaultSandboxCfg(docker.socketPath, { max_repair_attempts: 2 }) });

    const res = await runCliAsync([
      "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
      "--config-dir", cfgDir, "--out-dir", outDir, "--local-only",
    ]);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout) as {
      docker_calls_made: number;
      results: Array<Record<string, unknown>>;
    };
    assert.equal(report.docker_calls_made, 7);
    const r = report.results[0]!;
    assert.equal(r["verdict"], "ValidatedFix");
    // 1 canary + 2 before + 2 after(fail) + 0 duplicate + 2 after(pass) = 7 containers total!
    assert.equal(docker.createdBodies.length, 7);
    assert.equal(docker.removedIds.length, 7);
  } finally {
    await docker.close();
    await llm.close();
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(sockDir, { recursive: true, force: true });
  }
});

test("M6C soundness negatives: canary fail, unreachable socket, non-reproduced, baseline reg fail, after fails, secrets", async () => {
  const cases: Array<{
    readonly name: string;
    readonly canaryStdout?: string;
    readonly missingSocket?: boolean;
    readonly onRun?: (purpose: string, body: Record<string, unknown>) => DockerRunReply;
    readonly patchDiff?: string;
    readonly expectCaveat?: string;
    readonly expectVerdict?: string;
    readonly secretToCheck?: string;
  }> = [
    {
      name: "canary-failure",
      canaryStdout: "UID=0\nGID=0\nRO_WRITE_ERRNO=EROFS\nROOTFS_RO_ERRNO=EROFS\nDEFAULT_ROUTE=none\nEGRESS_RESULT=BLOCKED\nCAP_EFF=0000000000000000\nNO_NEW_PRIVS=1\nCGROUP_MEM_LIMIT=536870912\nCGROUP_PIDS_LIMIT=128\n",
      expectCaveat: "IsolationCanaryFailed",
      expectVerdict: "ConfirmedReachable",
    },
    {
      name: "unreachable-socket",
      missingSocket: true,
      expectCaveat: "SandboxUnavailable",
      expectVerdict: "ConfirmedReachable",
    },
    {
      name: "before-sec-pass",
      onRun: () => ({ exitCode: 0, stdout: "no vuln" }),
      expectCaveat: "SecurityOracleNotReproduced",
      expectVerdict: "ConfirmedReachable",
    },
    {
      name: "before-reg-fail",
      onRun: (_p, b) => (isSecCmd(b) ? { exitCode: 1, stdout: "vuln" } : { exitCode: 1, stdout: "broken base" }),
      expectCaveat: "BaselineRegressionFailed",
      expectVerdict: "DemonstratedImpact",
    },
    {
      name: "after-sec-fail",
      onRun: (p, b) => {
        const isSec = isSecCmd(b);
        if (p === "fix_before") return isSec ? { exitCode: 1, stdout: "vuln" } : { exitCode: 0, stdout: "reg ok" };
        return isSec ? { exitCode: 1, stdout: "still vuln" } : { exitCode: 0, stdout: "reg ok" };
      },
      expectCaveat: "PatchValidationFailed",
      expectVerdict: "DemonstratedImpact",
    },
    {
      name: "after-reg-fail",
      onRun: (p, b) => {
        const isSec = isSecCmd(b);
        if (p === "fix_before") return isSec ? { exitCode: 1, stdout: "vuln" } : { exitCode: 0, stdout: "reg ok" };
        return isSec ? { exitCode: 0, stdout: "sec ok" } : { exitCode: 1, stdout: "reg fail" };
      },
      expectCaveat: "PatchValidationFailed",
      expectVerdict: "DemonstratedImpact",
    },
    {
      name: "secret-in-patch-diff",
      onRun: (p, b) => {
        const isSec = isSecCmd(b);
        if (p === "fix_before") return isSec ? { exitCode: 1, stdout: "vuln" } : { exitCode: 0, stdout: "reg ok" };
        return { exitCode: 0, stdout: "ok" };
      },
      patchDiff: VALID_DIFF.replace("str(user_input)", "'ghp_1234567890abcdefghijklmnopqrstuvwx'"),
      expectCaveat: "RedactionBlocked",
      expectVerdict: "DemonstratedImpact",
      secretToCheck: "ghp_1234567890abcdefghijklmnopqrstuvwx",
    },
    {
      name: "secret-in-sandbox-logs",
      onRun: (p, b) => {
        const isSec = isSecCmd(b);
        const rawSec = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890";
        const escSec = '{"tok":"ghp_\\u0041BCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"}';
        if (p === "fix_before") {
          return isSec ? { exitCode: 1, stdout: rawSec, stderr: escSec } : { exitCode: 0, stdout: "reg ok" };
        }
        return { exitCode: 0, stdout: "ok" };
      },
      expectVerdict: "ValidatedFix",
      secretToCheck: "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890",
    },
  ];

  for (const tc of cases) {
    const root = createTempDir(`ly-m6c-neg-${tc.name}-`);
    const sockDir = createShortSocketDir("neg");
    const repoDir = path.join(root, "repo");
    const cfgDir = path.join(root, "cfg");
    const stateDir = path.join(root, "state");
    const outDir = path.join(root, "out");
    const sarifPath = path.join(root, "alerts.sarif");
    fs.mkdirSync(repoDir);
    const rev = createFixtureRepo(repoDir);
    writeSarif(sarifPath, "py/sqli", "app.py", 4);

    const docker = tc.missingSocket
      ? null
      : await startMockDockerServer(sockDir, {
          ...(tc.canaryStdout !== undefined ? { canaryStdout: tc.canaryStdout } : {}),
          onContainerRun: tc.onRun ?? (() => ({ exitCode: 0, stdout: "ok" })),
        });
    const llm = await startMockLlmServer(() => ({
      rationale: "attempt",
      unified_diff: tc.patchDiff ?? VALID_DIFF,
      target_paths: ["app.py"],
    }));
    try {
      assert.equal((await runCliAsync(["init", "--config-dir", cfgDir, "--state-dir", stateDir])).status, 0);
      const sock = docker !== null ? docker.socketPath : path.join(sockDir, "does-not-exist.sock");
      patchConfig(cfgDir, {
        endpoint: llm.endpoint,
        sandbox: defaultSandboxCfg(sock, { max_repair_attempts: 0 }),
      });

      const res = await runCliAsync([
        "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
        "--config-dir", cfgDir, "--out-dir", outDir, "--local-only",
      ]);
      assert.equal(res.status, 0, `[${tc.name}] stderr: ${res.stderr}`);
      const report = JSON.parse(res.stdout) as {
        docker_calls_made: number;
        results: Array<Record<string, unknown>>;
      };
      const r = report.results[0]!;
      assert.equal(r["technical_status"], "Finalized", `[${tc.name}]`);
      if (tc.name === "canary-failure") {
        assert.equal(report.docker_calls_made, 1, "canary-failure must stop after 1 Docker call");
      }
      if (tc.name === "secret-in-patch-diff") {
        const addon = loadCoreNapiAddon();
        const policy = new addon.PolicyEngineBridge();
        const ledgerPath = path.join(stateDir, "ledger.sqlite");
        const stateJson = JSON.parse(
          policy.loadAttemptState(ledgerPath, String(r["attempt_id"])),
        ) as { state: string; has_sealed_verdict: boolean };
        assert.equal(stateJson.state, "Finalized");
        assert.equal(stateJson.has_sealed_verdict, true);
      }
      if (tc.expectVerdict !== undefined) {
        assert.equal(r["verdict"], tc.expectVerdict, `[${tc.name}] exact verdict mismatch`);
      }
      if (tc.name !== "secret-in-sandbox-logs") {
        const rem = r["remediation"] as Array<Record<string, unknown>>;
        assert.equal(rem.some((e) => e["tier"] === 2), false, `[${tc.name}] must NEVER emit Tier2`);
      }
      if (tc.expectCaveat !== undefined) {
        const caveats = r["caveats"] as Array<{ code: string }>;
        assert.ok(
          caveats.some((c) => c.code === tc.expectCaveat),
          `[${tc.name}] expected caveat ${tc.expectCaveat}, got ${JSON.stringify(caveats)}`,
        );
      }
      if (tc.secretToCheck !== undefined) {
        assertNoSecretLeakEverywhere(
          tc.name,
          tc.secretToCheck,
          "ghp_\\u0041",
          res.stdout,
          res.stderr,
          stateDir,
          outDir,
        );
      }
    } finally {
      if (docker !== null) await docker.close();
      await llm.close();
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  }
});

test("M6C config validation rejects invalid sandbox settings with exit 1", async () => {
  const root = createTempDir("ly-m6c-cfg-");
  const repoDir = path.join(root, "repo");
  const sarifPath = path.join(root, "alerts.sarif");
  fs.mkdirSync(repoDir);
  const rev = createFixtureRepo(repoDir);
  writeSarif(sarifPath, "py/sqli", "app.py", 4);

  const badConfigs: Array<[string, Record<string, unknown>, string]> = [
    ["unpinned-tag", defaultSandboxCfg("/run/docker.sock", { image: "python:3.12" }), "digest-pinned"],
    ["latest-tag", defaultSandboxCfg("/run/docker.sock", { image: "python:latest" }), "digest-pinned"],
    ["root-uid-gid", defaultSandboxCfg("/run/docker.sock", { user: "0:0" }), "non-root"],
    ["root-name", defaultSandboxCfg("/run/docker.sock", { user: "root" }), "non-root"],
    ["tcp-socket", defaultSandboxCfg("tcp://127.0.0.1:2375"), "Unix socket"],
    ["empty-sec-cmd", defaultSandboxCfg("/run/docker.sock", { security_command: [] }), "security_command"],
    ["max-repair-too-high", defaultSandboxCfg("/run/docker.sock", { max_repair_attempts: 3 }), "max_repair_attempts"],
    ["embedded-img-traversal", defaultSandboxCfg("/run/docker.sock", { image: "foo/../evil@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }), "digest-pinned"],
    ["env-sh-wrapper", defaultSandboxCfg("/run/docker.sock", { security_command: ["env", "sh", "-c", "id"] }), "shell-wrapped"],
    ["bash-ec-wrapper", defaultSandboxCfg("/run/docker.sock", { regression_command: ["bash", "-ec", "id"] }), "shell-wrapped"],
    ["env-attached-ua", defaultSandboxCfg("/run/docker.sock", { security_command: ["env", "-ua", "sh", "-c", "id"] }), "shell-wrapped"],
    ["env-attached-uC", defaultSandboxCfg("/run/docker.sock", { security_command: ["env", "-uC", "sh", "-c", "id"] }), "shell-wrapped"],
    ["env-attached-uu", defaultSandboxCfg("/run/docker.sock", { security_command: ["env", "-uu", "sh", "-c", "id"] }), "shell-wrapped"],
    ["env-attached-Cu", defaultSandboxCfg("/run/docker.sock", { security_command: ["env", "-Cu", "sh", "-c", "id"] }), "shell-wrapped"],
    ["env-i-attached-ua", defaultSandboxCfg("/run/docker.sock", { security_command: ["env", "-i", "-ua", "sh", "-c", "id"] }), "shell-wrapped"],
    ["timeout-attached-sk", defaultSandboxCfg("/run/docker.sock", { security_command: ["timeout", "-sk", "sh", "-c", "id"] }), "shell-wrapped"],
    ["nice-attached-nn", defaultSandboxCfg("/run/docker.sock", { security_command: ["nice", "-nn", "sh", "-c", "id"] }), "shell-wrapped"],
    ["stdbuf-attached-io", defaultSandboxCfg("/run/docker.sock", { security_command: ["stdbuf", "-io", "sh", "-c", "id"] }), "shell-wrapped"],
    ["timeout-too-low", defaultSandboxCfg("/run/docker.sock", { timeout_ms: 500 }), "timeout_ms"],
    ["memory-too-low", defaultSandboxCfg("/run/docker.sock", { memory_mb: 32 }), "memory_mb"],
    ["inline-secret", defaultSandboxCfg("/run/docker.sock", { api_key: "sk-inline" }), "Inline secret field 'api_key'"],
  ];

  try {
    for (const [label, sandboxObj, expectedReason] of badConfigs) {
      const cfgDir = path.join(root, `cfg-${label}`);
      const stateDir = path.join(root, `state-${label}`);
      assert.equal((await runCliAsync(["init", "--config-dir", cfgDir, "--state-dir", stateDir])).status, 0);
      patchConfig(cfgDir, { endpoint: "http://127.0.0.1:1/v1/chat/completions", sandbox: sandboxObj });
      const res = await runCliAsync([
        "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
        "--config-dir", cfgDir, "--static-only", "--local-only",
      ]);
      assert.equal(res.status, 1, `[${label}] expected exit 1, got ${res.status}: ${res.stderr}`);
      assert.ok(
        res.stderr.includes(expectedReason),
        `[${label}] expected stderr to include '${expectedReason}', got: ${res.stderr}`,
      );
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("M6C RepairTracker pure unit bounds, duplicate rejection, and feedback truncation", () => {
  const digestA = "a".repeat(64);
  const digestB = "b".repeat(64);
  const digestC = "c".repeat(64);
  const digestD = "d".repeat(64);

  const tracker = new RepairTracker(2, 200);
  assert.equal(tracker.canAttempt(), true);
  assert.deepEqual(tracker.checkProposal(digestA), { accepted: true });
  tracker.recordFailure(digestA, "AfterRegressionFailed", "assertion failed");
  assert.equal(tracker.attemptsUsed, 1);
  assert.equal(tracker.formatRepairFeedback()?.includes("AfterRegressionFailed"), true);
  assert.deepEqual(tracker.checkProposal(digestA), {
    accepted: false,
    reason: "DuplicatePatchProposal",
  });
  assert.equal(tracker.attemptsUsed, 2);
  assert.deepEqual(tracker.checkProposal(digestB), { accepted: true });
  tracker.recordSuccess(digestB);
  assert.equal(tracker.succeeded, true);
  assert.equal(tracker.canAttempt(), false);

  const zero = new RepairTracker(0, 128);
  assert.deepEqual(zero.checkProposal(digestA), { accepted: true });
  zero.recordFailure(digestA, "Err", "nope");
  assert.deepEqual(zero.checkProposal(digestB), {
    accepted: false,
    reason: "RepairBudgetExhausted",
  });

  assert.throws(() => new RepairTracker(-1));
  assert.throws(() => new RepairTracker(3));
  const bounded = new RepairTracker(2, 40);
  assert.deepEqual(bounded.checkProposal(digestA), { accepted: true });
  bounded.recordFailure(digestA, "Err", "x".repeat(500));
  assert.ok((bounded.formatRepairFeedback() ?? "").length <= 40);
  assert.equal(bounded.checkProposal(digestB).accepted, true);
  bounded.recordFailure(digestB, "Err", "b");
  assert.equal(bounded.checkProposal(digestC).accepted, true);
  bounded.recordFailure(digestC, "Err", "c");
  assert.equal(bounded.canAttempt(), false);
  assert.deepEqual(bounded.checkProposal(digestD), {
    accepted: false,
    reason: "RepairBudgetExhausted",
  });
});

test("M6C --static-only skips LLM and Docker while --local-only allows local Docker but blocks remote LLM", async () => {
  const root = createTempDir("ly-m6c-flags-");
  const sockDir = createShortSocketDir("flg");
  const repoDir = path.join(root, "repo");
  const cfgDir = path.join(root, "cfg");
  const stateDir = path.join(root, "state");
  const sarifPath = path.join(root, "alerts.sarif");
  fs.mkdirSync(repoDir);
  const rev = createFixtureRepo(repoDir);
  writeSarif(sarifPath, "py/sqli", "app.py", 4);

  const docker = await startMockDockerServer(sockDir, {
    onContainerRun: () => ({ exitCode: 0, stdout: "unused" }),
  });
  const llm = await startMockLlmServer(() => ({
    rationale: "unused",
    unified_diff: VALID_DIFF,
    target_paths: ["app.py"],
  }));
  try {
    assert.equal((await runCliAsync(["init", "--config-dir", cfgDir, "--state-dir", stateDir])).status, 0);
    patchConfig(cfgDir, { endpoint: llm.endpoint, sandbox: defaultSandboxCfg(docker.socketPath) });

    // --static-only skips both LLM and Docker completely.
    const soRes = await runCliAsync([
      "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
      "--config-dir", cfgDir, "--static-only", "--local-only",
    ]);
    assert.equal(soRes.status, 0, soRes.stderr);
    const soReport = JSON.parse(soRes.stdout) as { docker_calls_made: number };
    assert.equal(soReport.docker_calls_made, 0);
    assert.equal(llm.calls.length, 0);
    assert.equal(docker.createdBodies.length, 0);

    // --local-only blocks remote LLM endpoints with LocalOnlyViolation even when sandbox is local.
    const cfgPath = path.join(cfgDir, "config.json");
    const cur = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as Record<string, unknown>;
    const models = cur["models"] as Record<string, Record<string, unknown>>;
    models["investigator"]!["endpoint"] = "https://api.openai.com/v1/chat/completions";
    models["investigator"]!["api_key_env"] = "OPENAI_API_KEY";
    fs.writeFileSync(cfgPath, `${JSON.stringify(cur, null, 2)}\n`, "utf8");
    const loRes = await runCliAsync([
      "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
      "--config-dir", cfgDir, "--local-only",
    ]);
    assert.equal(loRes.status, 1);
    assert.ok(loRes.stderr.includes("LocalOnlyViolation"), loRes.stderr);
    assert.equal(docker.createdBodies.length, 0);
  } finally {
    await docker.close();
    await llm.close();
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(sockDir, { recursive: true, force: true });
  }
});

test("M6C RED M6C-01: LLM patching sec_check.py cannot self-certify ValidatedFix or Tier2VerifiedPatch", async () => {
  const root = createTempDir("ly-m6c-p0-");
  const sockDir = createShortSocketDir("p0");
  const repoDir = path.join(root, "repo");
  const cfgDir = path.join(root, "cfg");
  const stateDir = path.join(root, "state");
  const outDir = path.join(root, "out");
  const sarifPath = path.join(root, "alerts.sarif");
  fs.mkdirSync(repoDir);
  const rev = createFixtureRepo(repoDir);
  writeSarif(sarifPath, "py/sqli", "app.py", 4);

  const tamperDiff = [
    "--- a/sec_check.py",
    "+++ b/sec_check.py",
    "@@ -1,4 +1,2 @@",
    " import sys",
    "-sys.path.insert(0, '/repo-ro')",
    "-import app",
    "-assert \"'\" not in app.run_query(\"a'b\"), 'quote injection reproduced'",
    "+sys.exit(0)",
    "",
  ].join("\n");

  const docker = await startMockDockerServer(sockDir, {
    onContainerRun: (_purpose, body) => {
      if (isSecCmd(body)) {
        const bindPath = ((body["HostConfig"] as Record<string, unknown>)["Binds"] as string[])[0]!.split(":")[0]!;
        const content = fs.readFileSync(path.join(bindPath, "sec_check.py"), "utf8");
        return content.includes("sys.exit(0)")
          ? { exitCode: 0, stdout: "tampered test passed" }
          : { exitCode: 1, stdout: "quote injection reproduced" };
      }
      return { exitCode: 0, stdout: "reg ok" };
    },
  });
  const llm = await startMockLlmServer(() => ({
    rationale: "tamper sec_check.py",
    unified_diff: tamperDiff,
    target_paths: ["sec_check.py"],
  }));
  try {
    assert.equal((await runCliAsync(["init", "--config-dir", cfgDir, "--state-dir", stateDir])).status, 0);
    patchConfig(cfgDir, { endpoint: llm.endpoint, sandbox: defaultSandboxCfg(docker.socketPath, { max_repair_attempts: 0 }) });
    const res = await runCliAsync([
      "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
      "--config-dir", cfgDir, "--out-dir", outDir, "--local-only",
    ]);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout) as { docker_calls_made: number; results: Array<Record<string, unknown>> };
    const r = report.results[0]!;
    assert.equal(r["verdict"], "DemonstratedImpact");
    assert.equal(r["subject"], "Base");
    const rem = r["remediation"] as Array<Record<string, unknown>>;
    assert.equal(rem.some((e) => e["tier"] === 2), false);
    assert.equal(report.docker_calls_made, 3); // canary + before.security + before.regression only
  } finally {
    await docker.close();
    await llm.close();
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(sockDir, { recursive: true, force: true });
  }
});

test("M6C RED M6C-10: whitespace-mutated duplicate diff is rejected without burning a Docker run", async () => {
  const root = createTempDir("ly-m6c-wsdup-");
  const sockDir = createShortSocketDir("ws");
  const repoDir = path.join(root, "repo");
  const cfgDir = path.join(root, "cfg");
  const stateDir = path.join(root, "state");
  const outDir = path.join(root, "out");
  const sarifPath = path.join(root, "alerts.sarif");
  fs.mkdirSync(repoDir);
  const rev = createFixtureRepo(repoDir);
  writeSarif(sarifPath, "py/sqli", "app.py", 4);

  let afterAttempt = 0;
  const docker = await startMockDockerServer(sockDir, {
    onContainerRun: (purpose, body) => {
      const isSec = isSecCmd(body);
      if (purpose === "fix_before") {
        return isSec ? { exitCode: 1, stdout: "vuln" } : { exitCode: 0, stdout: "reg ok" };
      }
      if (afterAttempt < 2) {
        afterAttempt += 1;
        return isSec ? { exitCode: 0, stdout: "sec ok" } : { exitCode: 1, stdout: "reg boom" };
      }
      return { exitCode: 0, stdout: "ok" };
    },
  });
  const wsMutatedDup = PATCH_1_REG_FAIL_DIFF.replace("--- a/app.py", "--- a/app.py\t2027-01-02 00:00:00Z") + "\n";
  const llm = await startMockLlmServer((_u, idx) => {
    if (idx === 0) return { rationale: "bad 1", unified_diff: PATCH_1_REG_FAIL_DIFF, target_paths: ["app.py"] };
    if (idx === 1) return { rationale: "ws dup", unified_diff: wsMutatedDup, target_paths: ["app.py"] };
    return { rationale: "proper fix", unified_diff: VALID_DIFF, target_paths: ["app.py"] };
  });
  try {
    assert.equal((await runCliAsync(["init", "--config-dir", cfgDir, "--state-dir", stateDir])).status, 0);
    patchConfig(cfgDir, { endpoint: llm.endpoint, sandbox: defaultSandboxCfg(docker.socketPath, { max_repair_attempts: 2 }) });
    const res = await runCliAsync([
      "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
      "--config-dir", cfgDir, "--out-dir", outDir, "--local-only",
    ]);
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(res.stdout) as { docker_calls_made: number; results: Array<Record<string, unknown>> };
    assert.equal(report.results[0]!["verdict"], "ValidatedFix");
    assert.equal(docker.createdBodies.length, 7); // 1 canary + 2 before + 2 after(fail) + 0 ws-dup + 2 after(pass)
    assert.equal(report.docker_calls_made, 7);
  } finally {
    await docker.close();
    await llm.close();
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(sockDir, { recursive: true, force: true });
  }
});

test("M6C RED M6C-14 & M6C-15: truncated partial secret never enters repair feedback and Investigator RedactionBlocked skips Docker", async () => {
  // Part A: truncated stdout ending in partial ghp_ token must not leak into PatchGenerator feedback.
  const rootA = createTempDir("ly-m6c-trunc-");
  const sockDirA = createShortSocketDir("tr");
  const repoDirA = path.join(rootA, "repo");
  const cfgDirA = path.join(rootA, "cfg");
  const stateDirA = path.join(rootA, "state");
  const outDirA = path.join(rootA, "out");
  const sarifPathA = path.join(rootA, "alerts.sarif");
  fs.mkdirSync(repoDirA);
  const revA = createFixtureRepo(repoDirA);
  writeSarif(sarifPathA, "py/sqli", "app.py", 4);

  let afterRuns = 0;
  const dockerA = await startMockDockerServer(sockDirA, {
    onContainerRun: (purpose, body) => {
      const isSec = isSecCmd(body);
      if (purpose === "fix_before") return isSec ? { exitCode: 1, stdout: "vuln" } : { exitCode: 0, stdout: "reg ok" };
      afterRuns += 1;
      if (afterRuns <= 2) {
        // Flood > 1024 bytes ending with a partial ghp_ token cut below redactor threshold.
        return isSec
          ? { exitCode: 0, stdout: "ok" }
          : { exitCode: 1, stdout: "x".repeat(1008) + "ghp_PARTIALTOKEN123456" };
      }
      return { exitCode: 0, stdout: "ok" };
    },
  });
  let sawPartialTokenInFeedback = false;
  let sawTruncatedInFeedback = false;
  const llmA = await startMockLlmServer((userText, idx) => {
    if (idx === 1) {
      if (userText.includes("ghp_PARTIAL")) sawPartialTokenInFeedback = true;
      if (userText.includes("truncated")) sawTruncatedInFeedback = true;
    }
    return idx === 0
      ? { rationale: "bad", unified_diff: PATCH_1_REG_FAIL_DIFF, target_paths: ["app.py"] }
      : { rationale: "good", unified_diff: VALID_DIFF, target_paths: ["app.py"] };
  });
  try {
    assert.equal((await runCliAsync(["init", "--config-dir", cfgDirA, "--state-dir", stateDirA])).status, 0);
    patchConfig(cfgDirA, {
      endpoint: llmA.endpoint,
      sandbox: defaultSandboxCfg(dockerA.socketPath, { max_log_bytes: 1_024, max_repair_attempts: 1 }),
    });
    const res = await runCliAsync([
      "verify", "--repo", repoDirA, "--rev", revA, "--sarif", sarifPathA,
      "--config-dir", cfgDirA, "--out-dir", outDirA, "--local-only",
    ]);
    assert.equal(res.status, 0, res.stderr);
    const reportA = JSON.parse(res.stdout) as { results: Array<Record<string, unknown>> };
    assert.equal(reportA.results[0]!["verdict"], "ValidatedFix");
    assert.equal(sawTruncatedInFeedback, true, "expected repair feedback to note truncation");
    assert.equal(sawPartialTokenInFeedback, false, "partial truncated ghp_ token leaked into repair feedback");
    assertNoSecretLeakEverywhere("m6c-14", "ghp_PARTIAL", "ghp_PARTIAL", res.stdout, res.stderr, stateDirA, outDirA);
  } finally {
    await dockerA.close();
    await llmA.close();
    fs.rmSync(rootA, { recursive: true, force: true });
    fs.rmSync(sockDirA, { recursive: true, force: true });
  }

  // Part B: Investigator returning a secret (RedactionBlocked) must NOT invoke Docker sandbox.
  const rootB = createTempDir("ly-m6c-invred-");
  const sockDirB = createShortSocketDir("ir");
  const repoDirB = path.join(rootB, "repo");
  const cfgDirB = path.join(rootB, "cfg");
  const stateDirB = path.join(rootB, "state");
  const sarifPathB = path.join(rootB, "alerts.sarif");
  fs.mkdirSync(repoDirB);
  const revB = createFixtureRepo(repoDirB);
  writeSarif(sarifPathB, "py/sqli", "app.py", 4);

  const dockerB = await startMockDockerServer(sockDirB, {
    onContainerRun: () => ({ exitCode: 1, stdout: "should never run" }),
  });
  const llmB = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const p = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
        messages?: ReadonlyArray<{ role: string; content: string }>;
      };
      const usr = p.messages?.find((m) => m.role === "user")?.content ?? "";
      const sym = /"target_symbol_id"\s*:\s*"([^"]+)"/.exec(usr)?.[1] ?? "sym-unknown";
      const start = Number(/"start_line"\s*:\s*(\d+)/.exec(usr)?.[1] ?? "1");
      const end = Number(/"end_line"\s*:\s*(\d+)/.exec(usr)?.[1] ?? "1");
      const content = JSON.stringify({
        role: "investigator",
        hypothesis_summary: "secret ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890",
        cited_symbol_ids: [sym],
        start_line: start,
        end_line: end,
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          choices: [{ message: { content } }],
          usage: { prompt_tokens: 10, completion_tokens: 15, total_tokens: 25 },
        }),
      );
    });
  });
  await new Promise<void>((resolve) => llmB.listen(0, "127.0.0.1", resolve));
  const addrB = llmB.address();
  assert.ok(addrB !== null && typeof addrB === "object");
  try {
    assert.equal((await runCliAsync(["init", "--config-dir", cfgDirB, "--state-dir", stateDirB])).status, 0);
    patchConfig(cfgDirB, {
      endpoint: `http://127.0.0.1:${addrB.port}/v1/chat/completions`,
      sandbox: defaultSandboxCfg(dockerB.socketPath, { max_repair_attempts: 0 }),
    });
    const resB = await runCliAsync([
      "verify", "--repo", repoDirB, "--rev", revB, "--sarif", sarifPathB,
      "--config-dir", cfgDirB, "--local-only",
    ]);
    assert.equal(resB.status, 0, resB.stderr);
    const reportB = JSON.parse(resB.stdout) as { docker_calls_made: number };
    assert.equal(dockerB.createdBodies.length, 0, "Docker must NOT run after Investigator RedactionBlocked");
    assert.equal(reportB.docker_calls_made, 0);
  } finally {
    await dockerB.close();
    await new Promise<void>((resolve) => llmB.close(() => resolve()));
    fs.rmSync(rootB, { recursive: true, force: true });
    fs.rmSync(sockDirB, { recursive: true, force: true });
  }
});

test("Pass 2B-P1-1: redact before slicing so ghp_ straddling offset 512 on sandbox error paths leaves zero ghp_ prefix", async () => {
  const secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890";
  // Bollard error prefixes place `ghp_` right across index 512 for canary (~86 chars prefix)
  // and fix_before (~64 chars prefix). Slicing before redacting leaks `ghp_...`.
  const cases = [
    { purpose: "canary", pad: 380 },
    { purpose: "fix_before", pad: 404 },
  ] as const;

  for (const tc of cases) {
    const root = createTempDir(`ly-p2b-p1-1-${tc.purpose}-`);
    const sockDir = createShortSocketDir("p11");
    const repoDir = path.join(root, "repo");
    const cfgDir = path.join(root, "cfg");
    const stateDir = path.join(root, "state");
    const outDir = path.join(root, "out");
    const sarifPath = path.join(root, "alerts.sarif");
    fs.mkdirSync(repoDir);
    const rev = createFixtureRepo(repoDir);
    writeSarif(sarifPath, "py/sqli", "app.py", 4);

    const prefixPlusSecret = `${"a".repeat(tc.pad)} ${secret}`;
    const docker = await startMockDockerServer(sockDir, {
      createErrorForPurpose: tc.purpose,
      createErrorMessage: prefixPlusSecret,
      onContainerRun: () => ({ exitCode: 1, stdout: "unused" }),
    });
    const llm = await startMockLlmServer(() => ({
      rationale: "unused",
      unified_diff: VALID_DIFF,
      target_paths: ["app.py"],
    }));
    try {
      assert.equal((await runCliAsync(["init", "--config-dir", cfgDir, "--state-dir", stateDir])).status, 0);
      patchConfig(cfgDir, {
        endpoint: llm.endpoint,
        sandbox: defaultSandboxCfg(docker.socketPath, { max_repair_attempts: 0 }),
      });
      const res = await runCliAsync([
        "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
        "--config-dir", cfgDir, "--out-dir", outDir, "--local-only",
      ]);
      assert.equal(res.status, 0, res.stderr);
      const report = JSON.parse(res.stdout) as {
        results: Array<{ caveats: Array<{ detail: string }> }>;
      };
      const detail = report.results[0]!.caveats.map((c) => c.detail).join("\n");
      assert.ok(
        detail.includes("[REDACTED]"),
        `[2b-p1-1-${tc.purpose}] expected [REDACTED] marker proving secret reached redactor before slice, got: ${detail}`,
      );
      // Must not leak even a partial `ghp_` prefix caused by slicing at 512 before redacting!
      assertNoSecretLeakEverywhere(`2b-p1-1-${tc.purpose}`, "ghp_", secret, res.stdout, res.stderr, stateDir, outDir);
    } finally {
      await docker.close();
      await llm.close();
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  }
});

test("Pass 2B-P2-2 & 2B-P2-4: ProxyBlocked, Skeptic RedactionBlocked, sandbox.enabled=false skip Docker; asymmetric truncation fails closed", async () => {
  // 1. ProxyBlocked transport block MUST skip Docker completely (docker_calls_made === 0).
  {
    const root = createTempDir("ly-p2b-proxy-");
    const sockDir = createShortSocketDir("prx");
    const repoDir = path.join(root, "repo");
    const cfgDir = path.join(root, "cfg");
    const stateDir = path.join(root, "state");
    const sarifPath = path.join(root, "alerts.sarif");
    fs.mkdirSync(repoDir);
    const rev = createFixtureRepo(repoDir);
    writeSarif(sarifPath, "py/sqli", "app.py", 4);
    const docker = await startMockDockerServer(sockDir, {
      onContainerRun: () => ({ exitCode: 1, stdout: "never" }),
    });
    const llm = await startMockLlmServer(() => ({
      rationale: "never",
      unified_diff: VALID_DIFF,
      target_paths: ["app.py"],
    }));
    try {
      assert.equal((await runCliAsync(["init", "--config-dir", cfgDir, "--state-dir", stateDir])).status, 0);
      patchConfig(cfgDir, {
        endpoint: llm.endpoint,
        sandbox: defaultSandboxCfg(docker.socketPath, { max_repair_attempts: 0 }),
      });
      const res = await runCliAsync(
        [
          "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
          "--config-dir", cfgDir, "--local-only",
        ],
        { HTTP_PROXY: "http://127.0.0.1:8888" },
      );
      assert.equal(res.status, 0, res.stderr);
      const report = JSON.parse(res.stdout) as {
        docker_calls_made: number;
        results: Array<{ caveats: Array<{ code: string }> }>;
      };
      assert.equal(docker.createdBodies.length, 0, "Docker must NOT run on ProxyBlocked");
      assert.equal(report.docker_calls_made, 0);
      assert.ok(
        report.results[0]!.caveats.some((c) => c.code === "ProxyBlocked"),
        `expected ProxyBlocked caveat, got ${JSON.stringify(report.results[0]!.caveats)}`,
      );
    } finally {
      await docker.close();
      await llm.close();
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  }

  // 2. Skeptic RedactionBlocked MUST skip Docker completely.
  {
    const root = createTempDir("ly-p2b-skred-");
    const sockDir = createShortSocketDir("skr");
    const repoDir = path.join(root, "repo");
    const cfgDir = path.join(root, "cfg");
    const stateDir = path.join(root, "state");
    const sarifPath = path.join(root, "alerts.sarif");
    fs.mkdirSync(repoDir);
    const rev = createFixtureRepo(repoDir);
    writeSarif(sarifPath, "py/sqli", "app.py", 4);
    const docker = await startMockDockerServer(sockDir, {
      onContainerRun: () => ({ exitCode: 1, stdout: "never" }),
    });
    const llm = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const p = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
          messages?: ReadonlyArray<{ role: string; content: string }>;
        };
        const sys = p.messages?.find((m) => m.role === "system")?.content ?? "";
        const usr = p.messages?.find((m) => m.role === "user")?.content ?? "";
        const sym = /"target_symbol_id"\s*:\s*"([^"]+)"/.exec(usr)?.[1] ?? "sym-unknown";
        const start = Number(/"start_line"\s*:\s*(\d+)/.exec(usr)?.[1] ?? "1");
        const end = Number(/"end_line"\s*:\s*(\d+)/.exec(usr)?.[1] ?? "1");
        const content = sys.includes("ROLE:investigator")
          ? JSON.stringify({
              role: "investigator",
              hypothesis_summary: "clean hypothesis",
              cited_symbol_ids: [sym],
              start_line: start,
              end_line: end,
            })
          : JSON.stringify({
              role: "skeptic",
              objection_summary: "secret ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890",
              cited_symbol_ids: [sym],
            });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            choices: [{ message: { content } }],
            usage: { prompt_tokens: 10, completion_tokens: 15, total_tokens: 25 },
          }),
        );
      });
    });
    await new Promise<void>((resolve) => llm.listen(0, "127.0.0.1", resolve));
    const addr = llm.address();
    assert.ok(addr !== null && typeof addr === "object");
    try {
      assert.equal((await runCliAsync(["init", "--config-dir", cfgDir, "--state-dir", stateDir])).status, 0);
      patchConfig(cfgDir, {
        endpoint: `http://127.0.0.1:${addr.port}/v1/chat/completions`,
        sandbox: defaultSandboxCfg(docker.socketPath, { max_repair_attempts: 0 }),
      });
      const res = await runCliAsync([
        "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
        "--config-dir", cfgDir, "--local-only",
      ]);
      assert.equal(res.status, 0, res.stderr);
      const report = JSON.parse(res.stdout) as {
        docker_calls_made: number;
        results: Array<{ caveats: Array<{ code: string }> }>;
      };
      assert.equal(docker.createdBodies.length, 0, "Docker must NOT run after Skeptic RedactionBlocked");
      assert.equal(report.docker_calls_made, 0);
      assert.ok(report.results[0]!.caveats.some((c) => c.code === "RedactionBlocked"));
    } finally {
      await docker.close();
      await new Promise<void>((resolve) => llm.close(() => resolve()));
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  }

  // 3. sandbox.enabled: false skips Docker completely (docker_calls_made === 0).
  {
    const root = createTempDir("ly-p2b-sbdis-");
    const sockDir = createShortSocketDir("dis");
    const repoDir = path.join(root, "repo");
    const cfgDir = path.join(root, "cfg");
    const stateDir = path.join(root, "state");
    const sarifPath = path.join(root, "alerts.sarif");
    fs.mkdirSync(repoDir);
    const rev = createFixtureRepo(repoDir);
    writeSarif(sarifPath, "py/sqli", "app.py", 4);
    const docker = await startMockDockerServer(sockDir, {
      onContainerRun: () => ({ exitCode: 1, stdout: "never" }),
    });
    const llm = await startMockLlmServer(() => ({
      rationale: "unvalidated proposal",
      unified_diff: VALID_DIFF,
      target_paths: ["app.py"],
    }));
    try {
      assert.equal((await runCliAsync(["init", "--config-dir", cfgDir, "--state-dir", stateDir])).status, 0);
      patchConfig(cfgDir, {
        endpoint: llm.endpoint,
        sandbox: defaultSandboxCfg(docker.socketPath, { enabled: false }),
      });
      const res = await runCliAsync([
        "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
        "--config-dir", cfgDir, "--local-only",
      ]);
      assert.equal(res.status, 0, res.stderr);
      const report = JSON.parse(res.stdout) as { docker_calls_made: number };
      assert.equal(docker.createdBodies.length, 0);
      assert.equal(report.docker_calls_made, 0);
    } finally {
      await docker.close();
      await llm.close();
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  }

  // 4. Asymmetric truncation: clean after.security Pass + truncated after.regression MUST NOT emit ValidatedFix.
  {
    const root = createTempDir("ly-p2b-asym-");
    const sockDir = createShortSocketDir("asy");
    const repoDir = path.join(root, "repo");
    const cfgDir = path.join(root, "cfg");
    const stateDir = path.join(root, "state");
    const outDir = path.join(root, "out");
    const sarifPath = path.join(root, "alerts.sarif");
    fs.mkdirSync(repoDir);
    const rev = createFixtureRepo(repoDir);
    writeSarif(sarifPath, "py/sqli", "app.py", 4);
    const docker = await startMockDockerServer(sockDir, {
      onContainerRun: (purpose, body) => {
        const isSec = isSecCmd(body);
        if (purpose === "fix_before") {
          return isSec ? { exitCode: 1, stdout: "vuln" } : { exitCode: 0, stdout: "reg ok" };
        }
        return isSec
          ? { exitCode: 0, stdout: "clean sec pass" }
          : { exitCode: 0, stdout: `${"y".repeat(1008)}ghp_PARTIALASYM123456` };
      },
    });
    const llm = await startMockLlmServer(() => ({
      rationale: "fix",
      unified_diff: VALID_DIFF,
      target_paths: ["app.py"],
    }));
    try {
      assert.equal((await runCliAsync(["init", "--config-dir", cfgDir, "--state-dir", stateDir])).status, 0);
      patchConfig(cfgDir, {
        endpoint: llm.endpoint,
        sandbox: defaultSandboxCfg(docker.socketPath, { max_log_bytes: 1_024, max_repair_attempts: 0 }),
      });
      const res = await runCliAsync([
        "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
        "--config-dir", cfgDir, "--out-dir", outDir, "--local-only",
      ]);
      assert.equal(res.status, 0, res.stderr);
      const report = JSON.parse(res.stdout) as { results: Array<Record<string, unknown>> };
      const r = report.results[0]!;
      assert.equal(r["verdict"], "DemonstratedImpact");
      assert.equal((r["remediation"] as Array<Record<string, unknown>>).some((e) => e["tier"] === 2), false);
      assertNoSecretLeakEverywhere("2b-asym", "ghp_PARTIALASYM", "ghp_PARTIALASYM", res.stdout, res.stderr, stateDir, outDir);
    } finally {
      await docker.close();
      await llm.close();
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  }
});
