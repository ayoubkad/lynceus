// Live Docker E2E verification script (`pnpm run test:docker`, outside `pnpm test`).
// Pins a real minimal python:3.12-alpine image by immutable @sha256 digest, runs the real
// hardened isolation canary + 2x2 ValidatedFix pipeline against the live Docker daemon,
// and verifies the resulting bundle offline with `lynceus verify-bundle`.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..");
const CLI_BIN = path.join(REPO_ROOT, "packages", "cli", "dist", "main.js");

function execChecked(cmd, args, cwd) {
  const res = spawnSync(cmd, args, {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "Lynceus Docker E2E",
      GIT_AUTHOR_EMAIL: "test@example.invalid",
      GIT_COMMITTER_NAME: "Lynceus Docker E2E",
      GIT_COMMITTER_EMAIL: "test@example.invalid",
    },
  });
  if (res.status !== 0) {
    throw new Error(`${cmd} ${args.join(" ")} failed (exit ${res.status}):\n${res.stderr}\n${res.stdout}`);
  }
  return res.stdout.trim();
}

function runCliAsync(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_BIN, ...args], { env: process.env });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (c) => { stdout += c; });
    child.stderr.on("data", (c) => { stderr += c; });
    child.on("error", reject);
    child.on("close", (code) => resolve({ status: code, stdout, stderr }));
  });
}

function resolvePinnedImage() {
  const fromEnv = process.env["LYNCEUS_DOCKER_TEST_IMAGE"];
  if (fromEnv && /@sha256:[0-9a-f]{64}$/.test(fromEnv)) {
    return fromEnv;
  }
  const tag = "python:3.12-alpine";
  execChecked("docker", ["pull", tag]);
  const repoDigestsRaw = execChecked("docker", [
    "image",
    "inspect",
    tag,
    "--format",
    "{{json .RepoDigests}}",
  ]);
  const digests = JSON.parse(repoDigestsRaw);
  const pinned = Array.isArray(digests)
    ? digests.find((d) => typeof d === "string" && /^[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}$/.test(d))
    : undefined;
  if (!pinned) {
    throw new Error(`Unable to resolve @sha256 pinned digest for ${tag}: ${repoDigestsRaw}`);
  }
  return pinned;
}

function resolveDockerSocket() {
  if (process.env["LYNCEUS_DOCKER_SOCKET"]) {
    return process.env["LYNCEUS_DOCKER_SOCKET"];
  }
  if (fs.existsSync("/run/docker.sock")) {
    return "/run/docker.sock";
  }
  return undefined;
}

async function main() {
  // Confirm Docker daemon is reachable before starting.
  execChecked("docker", ["info", "--format", "{{.ID}}"]);
  const pinnedImage = resolvePinnedImage();
  const dockerSocket = resolveDockerSocket();
  console.log(`Live Docker E2E using pinned image: ${pinnedImage}`);

  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lynceus-docker-e2e-"));
  const repoDir = path.join(root, "repo");
  const cfgDir = path.join(root, "cfg");
  const stateDir = path.join(root, "state");
  const outDir = path.join(root, "out");
  const sarifPath = path.join(root, "alerts.sarif");
  fs.mkdirSync(repoDir);

  const validDiff = [
    "--- a/app.py",
    "+++ b/app.py",
    "@@ -4,2 +4,2 @@",
    " def run_query(user_input):",
    "-    return user_input",
    "+    return str(user_input).replace(\"'\", \"\")",
    "",
  ].join("\n");

  const llmServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const payload = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      const sys = payload.messages?.find((m) => m.role === "system")?.content ?? "";
      const user = payload.messages?.find((m) => m.role === "user")?.content ?? "";
      const sym = /"target_symbol_id"\s*:\s*"([^"]+)"/.exec(user)?.[1] ?? "sym-unknown";
      const start = Number(/"start_line"\s*:\s*(\d+)/.exec(user)?.[1] ?? "1");
      const end = Number(/"end_line"\s*:\s*(\d+)/.exec(user)?.[1] ?? "1");
      let content = "";
      if (sys.includes("ROLE:investigator")) {
        content = JSON.stringify({
          role: "investigator",
          hypothesis_summary: "raw quote passes through run_query",
          cited_symbol_ids: [sym],
          start_line: start,
          end_line: end,
        });
      } else if (sys.includes("ROLE:skeptic")) {
        content = JSON.stringify({
          role: "skeptic",
          objection_summary: "no quote sanitization present",
          cited_symbol_ids: [sym],
        });
      } else {
        content = JSON.stringify({
          role: "patch_generator",
          rationale: "strip single quotes",
          unified_diff: validDiff,
          target_paths: ["app.py"],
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

  try {
    await new Promise((resolve) => llmServer.listen(0, "127.0.0.1", resolve));
    const addr = llmServer.address();
    const endpoint = `http://127.0.0.1:${addr.port}/v1/chat/completions`;

    // Fixture repo with real Python security check (exits 1 on vulnerable code, 0 on fixed)
    // and real regression check (exits 0 on both).
    fs.writeFileSync(
      path.join(repoDir, "app.py"),
      [
        "def main():",
        "    return run_query('ok')",
        "",
        "def run_query(user_input):",
        "    return user_input",
        "",
      ].join("\n"),
      "utf8",
    );
    fs.writeFileSync(
      path.join(repoDir, "sec_check.py"),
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
      path.join(repoDir, "reg_check.py"),
      [
        "import sys",
        "sys.path.insert(0, '/repo-ro')",
        "import app",
        "assert app.run_query('hello') == 'hello'",
        "",
      ].join("\n"),
      "utf8",
    );
    execChecked("git", ["init", "-b", "main"], repoDir);
    execChecked("git", ["add", "."], repoDir);
    execChecked("git", ["commit", "-m", "fixture"], repoDir);
    const rev = execChecked("git", ["rev-parse", "HEAD"], repoDir);

    fs.writeFileSync(
      sarifPath,
      JSON.stringify({
        version: "2.1.0",
        runs: [
          {
            tool: { driver: { name: "codeql", rules: [{ id: "py/sqli" }] } },
            results: [
              {
                ruleId: "py/sqli",
                message: { text: "sqli" },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: "app.py" },
                      region: { startLine: 4 },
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

    assert.equal((await runCliAsync(["init", "--config-dir", cfgDir, "--state-dir", stateDir])).status, 0);
    const cfgPath = path.join(cfgDir, "config.json");
    const cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
    cfg.models = {
      investigator: { provider: "openai_compatible", endpoint, model_id: "inv", model_family: "a", tool_mode: "json-action" },
      skeptic: { provider: "openai_compatible", endpoint, model_id: "sk", model_family: "b", tool_mode: "json-action" },
      patch_generator: { provider: "openai_compatible", endpoint, model_id: "pg", model_family: "c", tool_mode: "json-action" },
    };
    cfg.sandbox = {
      enabled: true,
      image: pinnedImage,
      ...(dockerSocket ? { docker_socket: dockerSocket } : {}),
      user: "65532:65532",
      security_command: ["python3", "-B", "/repo-ro/sec_check.py"],
      regression_command: ["python3", "-B", "/repo-ro/reg_check.py"],
      cpu_cores: 1,
      memory_mb: 256,
      pids_limit: 64,
      timeout_ms: 15_000,
      max_log_bytes: 65_536,
      max_repair_attempts: 1,
    };
    fs.writeFileSync(cfgPath, `${JSON.stringify(cfg, null, 2)}\n`, "utf8");

    const res = await runCliAsync([
      "verify", "--repo", repoDir, "--rev", rev, "--sarif", sarifPath,
      "--config-dir", cfgDir, "--out-dir", outDir, "--local-only",
    ]);
    assert.equal(res.status, 0, `verify failed:\n${res.stderr}\n${res.stdout}`);
    const report = JSON.parse(res.stdout);
    const r = report.results[0];
    assert.equal(r.technical_status, "Finalized");
    assert.equal(r.verdict, "ValidatedFix");
    assert.equal(r.subject, "Patched");
    assert.equal(r.decision_rule_id, "R-Fix");
    assert.ok(r.remediation.some((e) => e.tier === 2));
    assert.equal(report.docker_calls_made, 5);

    const vb = await runCliAsync([
      "verify-bundle",
      "--bundle",
      r.bundle_dir,
      "--trust-policy",
      path.join(cfgDir, "trust-policy.json"),
    ]);
    assert.equal(vb.status, 0, vb.stdout);

    // Assert exact sealed manifest invariants: base_assessment=DemonstratedImpact, patch=Validated, non-null digests.
    const manifest = JSON.parse(fs.readFileSync(path.join(r.bundle_dir, "manifest.json"), "utf8"));
    assert.equal(manifest.base_assessment?.verdict, "DemonstratedImpact");
    assert.equal(manifest.patch?.status, "Validated");
    assert.match(String(manifest.patch?.diff_digest ?? ""), /^[0-9a-f]{64}$/);
    assert.match(String(manifest.patch?.applied_tree_digest ?? ""), /^[0-9a-f]{64}$/);

    // Confirm zero orphaned Lynceus containers remain.
    const leftover = execChecked("docker", ["ps", "-a", "--filter", "label=io.lynceus.managed=true", "-q"]);
    assert.equal(leftover, "", `orphaned containers left behind: ${leftover}`);
    console.log("Live Docker E2E PASSED (ValidatedFix + Tier2VerifiedPatch + verify-bundle exit 0 + 0 orphans).");
  } finally {
    try {
      const leftover = spawnSync(
        "docker",
        ["ps", "-aq", "--filter", "label=io.lynceus.managed=true"],
        { encoding: "utf8" },
      );
      if (leftover.status === 0) {
        const ids = leftover.stdout.split(/\s+/).filter((s) => s.length > 0);
        if (ids.length > 0) {
          spawnSync("docker", ["rm", "-f", ...ids], { stdio: "ignore" });
        }
      }
    } catch {
      // Best-effort container cleanup in finally.
    }
    await new Promise((resolve) => llmServer.close(() => resolve()));
    fs.rmSync(root, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
