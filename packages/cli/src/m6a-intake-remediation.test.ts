// M6A RED → GREEN tests for OSV 1.x compatibility, Rust-authorized HTTP intake,
// real TrustPolicy enforcement in sealAndPublish, and signed Tier 1/3 remediation[]
// (docs/Architecture.md v3.1 §3.3, §4.2, §4.4, §8.3, §11.2, A2, A3, D5, D8, W-C, W-E).

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { parseGhsaAdvisory, parseOsvAdvisory } from "@lynceus/intake";
import { createAuthorizedIntakeHttpPort, validateIntakeDestinationUrl } from "./intake-http.js";
import { loadCoreNapiAddon } from "./native.js";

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

function runCli(
  args: string[],
  envOverrides?: Record<string, string | undefined>,
): { status: number | null; stdout: string; stderr: string } {
  const env: NodeJS.ProcessEnv = { ...process.env };
  if (envOverrides !== undefined) {
    for (const [k, v] of Object.entries(envOverrides)) {
      if (v === undefined) delete env[k];
      else env[k] = v;
    }
  }
  const out = spawnSync(process.execPath, [CLI_BIN, ...args], {
    encoding: "utf8",
    env,
  });
  return { status: out.status, stdout: out.stdout, stderr: out.stderr };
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

function createTsFixtureWithDeps(
  dir: string,
  deps: Record<string, string>,
  lockPackages: Record<string, { version: string }>,
): string {
  runGit(dir, ["init", "-b", "main"]);
  fs.writeFileSync(
    path.join(dir, "package.json"),
    JSON.stringify({ name: "demo", dependencies: deps }, null, 2),
    "utf8",
  );
  fs.writeFileSync(
    path.join(dir, "package-lock.json"),
    JSON.stringify(
      {
        name: "demo",
        lockfileVersion: 3,
        requires: true,
        packages: {
          "": { name: "demo", dependencies: deps },
          ...lockPackages,
        },
      },
      null,
      2,
    ),
    "utf8",
  );
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(dir, "src", "app.ts"),
    [
      "export function main() {",
      "  return activeHandler('ok');",
      "}",
      "export function activeHandler(input: string) {",
      "  return input;",
      "}",
      "function deadHelper() {",
      "  return 'unreachable';",
      "}",
      "",
    ].join("\n"),
    "utf8",
  );
  runGit(dir, ["add", "."]);
  runGit(dir, ["commit", "-m", "fixture"]);
  return runGit(dir, ["rev-parse", "HEAD"]);
}

function createPythonFixture(dir: string): string {
  runGit(dir, ["init", "-b", "main"]);
  fs.writeFileSync(
    path.join(dir, "app.py"),
    [
      "def main():",
      "    return vuln_fn('x')",
      "",
      "def vuln_fn(val):",
      "    return val",
      "",
      "def dead_fn():",
      "    return 'unused'",
      "",
      "if __name__ == '__main__':",
      "    main()",
      "",
    ].join("\n"),
    "utf8",
  );
  fs.writeFileSync(
    path.join(dir, "Pipfile.lock"),
    JSON.stringify({
      default: {
        certifi: { version: "==2024.7.4" },
      },
      develop: {},
    }),
    "utf8",
  );
  runGit(dir, ["add", "."]);
  runGit(dir, ["commit", "-m", "py-fixture"]);
  return runGit(dir, ["rev-parse", "HEAD"]);
}

function startLoopbackServer(
  handler: http.RequestListener,
): Promise<{ readonly url: string; readonly close: () => Promise<void> }> {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (addr === null || typeof addr === "string") {
        reject(new Error("Unexpected server address"));
        return;
      }
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise<void>((res, rej) => {
            server.close((err) => (err ? rej(err) : res()));
          }),
      });
    });
  });
}

test("M6A: OSV 1.x full real-world payload parses all affected[] entries and rejects javascript: URLs", () => {
  const realWorldOsv = JSON.stringify({
    schema_version: "1.6.0",
    id: "GHSA-xxxx-yyyy-zzzz",
    modified: "2026-11-01T12:00:00Z",
    published: "2026-10-15T08:00:00Z",
    withdrawn: "2026-12-01T00:00:00Z",
    aliases: ["CVE-2026-9999"],
    related: ["CVE-2026-9998"],
    summary: "Demo multi-affected OSV advisory",
    details: "Full OSV 1.x schema fields",
    severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
    credits: [{ name: "Researcher", contact: ["https://example.com/contact"], type: "FINDER" }],
    database_specific: { severity: "HIGH", cwe_ids: ["CWE-94"] },
    ecosystem_specific: { source_feed: "osv" },
    affected: [
      {
        package: { name: "pkg-alpha", ecosystem: "npm" },
        versions: ["1.0.0"],
        ranges: [
          {
            type: "SEMVER",
            repo: "https://github.com/example/pkg-alpha",
            events: [{ introduced: "0" }, { fixed: "1.0.5" }],
          },
        ],
        database_specific: { source: "https://example.com/alpha" },
        ecosystem_specific: { affected_functions: ["alphaFn"] },
      },
      {
        package: { name: "pkg-beta", ecosystem: "PyPI" },
        versions: ["2.0.0"],
        ranges: [
          {
            type: "ECOSYSTEM",
            events: [{ introduced: "0" }, { fixed: "2.1.0" }],
          },
        ],
        ecosystem_specific: {
          imports: [{ path: "beta.core", symbols: ["betaFn"] }],
        },
      },
    ],
    references: [{ type: "ADVISORY", url: "https://nvd.nist.gov/vuln/detail/CVE-2026-9999" }],
  });

  const ok = parseOsvAdvisory(realWorldOsv);
  assert.equal(ok.ok, true, ok.ok ? "" : ok.error);
  if (!ok.ok) return;
  assert.equal(ok.advisory.advisory_id, "GHSA-xxxx-yyyy-zzzz");
  assert.ok(ok.advisory.affected_functions.includes("alphaFn"));
  assert.ok(ok.advisory.affected_functions.includes("betaFn"));
  assert.ok(ok.advisory.affected_imports.includes("beta.core"));

  const badJsUrl = JSON.stringify({
    schema_version: "1.6.0",
    id: "OSV-BAD-1",
    references: [{ type: "ADVISORY", url: "javascript:alert(1)" }],
  });
  assert.equal(parseOsvAdvisory(badJsUrl).ok, false);
});

test("M6A: CLI loopback HTTP intake enforces auth, blocks 302 & proxy & --local-only, handles Tier 2 W-E, and emits signed Tier 1 remediation", async () => {
  const tmp = createTempDir("lynceus-m6a-http-");
  const commitSha = "a".repeat(40);
  const requests: string[] = [];
  const server = await startLoopbackServer((req, res) => {
    const reqUrl = req.url ?? "/";
    requests.push(reqUrl);
    if (reqUrl === "/v1/vulns/OSV-M6A-T1") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          schema_version: "1.6.0",
          id: "OSV-M6A-T1",
          summary: "Upgrade certifi",
          affected: [
            {
              package: { name: "certifi", ecosystem: "PyPI" },
              versions: ["2024.7.4"],
              ranges: [
                {
                  type: "ECOSYSTEM",
                  events: [{ introduced: "0" }, { fixed: "2024.8.30" }],
                },
              ],
              ecosystem_specific: { affected_functions: ["vuln_fn"] },
            },
          ],
        }),
      );
      return;
    }
    if (reqUrl === "/v1/vulns/OSV-M6A-302") {
      res.writeHead(302, { location: "/v1/vulns/OSV-M6A-T1" });
      res.end();
      return;
    }
    if (reqUrl === "/v1/vulns/OSV-M6A-T2") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          schema_version: "1.6.0",
          id: "OSV-M6A-T2",
          summary: "Needs fix commit diff",
          references: [
            {
              type: "FIX",
              url: `${server.url}/commit/${commitSha}`,
            },
          ],
        }),
      );
      return;
    }
    if (reqUrl === `/commit/${commitSha}`) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          logical_path: "app.py",
          before_source: "def vuln_fn(val):\n    return val\n",
          after_source: "def vuln_fn(val):\n    return str(val).strip()\n",
        }),
      );
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    const outDir = path.join(tmp, "out");
    fs.mkdirSync(repo);
    const rev = createPythonFixture(repo);
    assert.equal(runCli(["init", "--config-dir", cfg]).status, 0);
    const trustPolicyPath = path.join(cfg, "trust-policy.json");

    // 1. Loopback advisory fetch + Tier 1 remediation emission + offline verify-bundle!
    const okRun = await runCliAsync([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--source",
      "osv",
      "--advisory-id",
      "OSV-M6A-T1",
      "--advisory-base-url",
      `${server.url}/v1/vulns`,
      "--config-dir",
      cfg,
      "--static-only",
      "--local-only",
      "--out-dir",
      outDir,
      "--format",
      "json",
    ]);
    assert.equal(okRun.status, 0, okRun.stderr);
    const okReport = JSON.parse(okRun.stdout) as {
      results: Array<{
        attempt_id: string;
        verdict: string;
        bundle_dir: string;
        remediation: Array<Record<string, unknown>>;
      }>;
    };
    assert.equal(okReport.results.length, 1);
    const r0 = okReport.results[0];
    assert.ok(r0 !== undefined);
    assert.equal(r0.remediation.length, 1, `expected Tier 1 remediation: ${JSON.stringify(r0)}`);
    assert.equal(r0.remediation[0]?.["tier"], 1);
    assert.equal(r0.remediation[0]?.["package"], "certifi");
    assert.equal(r0.remediation[0]?.["installed"], "2024.7.4");
    assert.equal(r0.remediation[0]?.["fixed_version"], "2024.8.30");

    const vb = runCli([
      "verify-bundle",
      "--bundle",
      r0.bundle_dir,
      "--trust-policy",
      trustPolicyPath,
      "--expected-attempt",
      r0.attempt_id,
      "--expected-rev",
      rev,
    ]);
    assert.equal(vb.status, 0, `${vb.stdout}\n${vb.stderr}`);

    // 2. 302 redirect MUST be rejected!
    const redirRun = await runCliAsync([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--source",
      "osv",
      "--advisory-id",
      "OSV-M6A-302",
      "--advisory-base-url",
      `${server.url}/v1/vulns`,
      "--config-dir",
      cfg,
      "--static-only",
      "--local-only",
    ]);
    assert.equal(redirRun.status, 1);
    assert.match(redirRun.stderr, /redirect/i);

    // 3. Proxy env var MUST be rejected before outbound call!
    const proxyRun = await runCliAsync(
      [
        "verify",
        "--repo",
        repo,
        "--rev",
        rev,
        "--source",
        "osv",
        "--advisory-id",
        "OSV-M6A-T1",
        "--advisory-base-url",
        `${server.url}/v1/vulns`,
        "--config-dir",
        cfg,
        "--static-only",
        "--local-only",
      ],
      { http_proxy: "http://127.0.0.1:9999" },
    );
    assert.equal(proxyRun.status, 1);
    assert.match(proxyRun.stderr, /proxy/i);

    // 4. --local-only blocks non-loopback remote advisory URL BEFORE any socket!
    const remoteBlocked = await runCliAsync([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--source",
      "osv",
      "--advisory-id",
      "OSV-REMOTE-1",
      "--advisory-base-url",
      "https://api.osv.dev/v1/vulns",
      "--config-dir",
      cfg,
      "--static-only",
      "--local-only",
    ]);
    assert.equal(remoteBlocked.status, 1);
    assert.match(remoteBlocked.stderr, /LocalOnlyViolation/i);

    // 5. Tier 2 fix-commit fetch resolves target via loopback when origin explicitly allowed!
    const t2Run = await runCliAsync([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--source",
      "osv",
      "--advisory-id",
      "OSV-M6A-T2",
      "--advisory-base-url",
      `${server.url}/v1/vulns`,
      "--allowed-fix-origin",
      server.url,
      "--config-dir",
      cfg,
      "--static-only",
      "--local-only",
    ]);
    assert.equal(t2Run.status, 0, t2Run.stderr);
    const t2Report = JSON.parse(t2Run.stdout) as {
      results: Array<{ target_resolution: string; verdict: string }>;
    };
    assert.equal(t2Report.results[0]?.target_resolution, "Resolved");
    assert.ok(requests.includes(`/commit/${commitSha}`));

    // 6. Tier 2 fix-commit fetch blocked when origin is not allowlisted -> Ambiguous + NeedsHumanReview (W-E).
    const t2BlockedRun = await runCliAsync([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--source",
      "osv",
      "--advisory-id",
      "OSV-M6A-T2",
      "--advisory-base-url",
      `${server.url}/v1/vulns`,
      "--config-dir",
      cfg,
      "--static-only",
      "--local-only",
    ]);
    assert.equal(t2BlockedRun.status, 0, t2BlockedRun.stderr);
    const t2BlockedReport = JSON.parse(t2BlockedRun.stdout) as {
      results: Array<{ target_resolution: string; verdict: string }>;
    };
    assert.equal(t2BlockedReport.results[0]?.target_resolution, "Ambiguous");
    assert.equal(t2BlockedReport.results[0]?.verdict, "NeedsHumanReview");
  } finally {
    await server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("M6A: A3 pinned+summarized dep achieves DismissedUnreachable with 0 tokens, unsummarized flips to NeedsHumanReview", () => {
  const tmp = createTempDir("lynceus-m6a-a3-");
  try {
    const cfg = path.join(tmp, "cfg");
    const repoOk = path.join(tmp, "repo-ok");
    const repoBad = path.join(tmp, "repo-bad");
    fs.mkdirSync(repoOk);
    fs.mkdirSync(repoBad);
    assert.equal(runCli(["init", "--config-dir", cfg]).status, 0);

    const revOk = createTsFixtureWithDeps(
      repoOk,
      { "is-number": "^7.0.0" },
      { "node_modules/is-number": { version: "7.0.0" } },
    );
    const revBad = createTsFixtureWithDeps(
      repoBad,
      { "is-number": "^7.0.0", "unknown-pkg": "^1.0.0" },
      {
        "node_modules/is-number": { version: "7.0.0" },
        "node_modules/unknown-pkg": { version: "1.0.0" },
      },
    );

    const sarif = (repoDir: string) =>
      JSON.stringify({
        version: "2.1.0",
        runs: [
          {
            tool: { driver: { name: "test" } },
            results: [
              {
                ruleId: "TS/DEAD-FN",
                message: { text: "Dead helper check" },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: path.join(repoDir, "src", "app.ts") },
                      region: { startLine: 8 },
                    },
                  },
                ],
              },
            ],
          },
        ],
      });

    const sarifOk = path.join(tmp, "ok.sarif");
    const sarifBad = path.join(tmp, "bad.sarif");
    fs.writeFileSync(sarifOk, sarif(repoOk), "utf8");
    fs.writeFileSync(sarifBad, sarif(repoBad), "utf8");

    const okRes = runCli([
      "verify",
      "--repo",
      repoOk,
      "--rev",
      revOk,
      "--sarif",
      sarifOk,
      "--config-dir",
      cfg,
      "--static-only",
      "--local-only",
      "--format",
      "json",
    ]);
    assert.equal(okRes.status, 0, okRes.stderr);
    const okJson = JSON.parse(okRes.stdout) as {
      model_calls_made: number;
      results: Array<{ coverage_status: string; verdict: string }>;
    };
    assert.equal(okJson.model_calls_made, 0);
    assert.equal(okJson.results[0]?.coverage_status, "CompleteWithinScope");
    assert.equal(okJson.results[0]?.verdict, "DismissedUnreachable");

    const badRes = runCli([
      "verify",
      "--repo",
      repoBad,
      "--rev",
      revBad,
      "--sarif",
      sarifBad,
      "--config-dir",
      cfg,
      "--static-only",
      "--local-only",
      "--format",
      "json",
    ]);
    assert.equal(badRes.status, 0, badRes.stderr);
    const badJson = JSON.parse(badRes.stdout) as {
      model_calls_made: number;
      results: Array<{ coverage_status: string; verdict: string }>;
    };
    assert.equal(badJson.model_calls_made, 0);
    assert.notEqual(badJson.results[0]?.coverage_status, "CompleteWithinScope");
    assert.equal(badJson.results[0]?.verdict, "NeedsHumanReview");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("M6A: Tier 3 remediation requires explicit opt-in and trust-policy authorization and verifies offline", () => {
  const tmp = createTempDir("lynceus-m6a-t3-");
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    const outNoT3 = path.join(tmp, "out-no-t3");
    const outYesT3 = path.join(tmp, "out-yes-t3");
    fs.mkdirSync(repo);
    const rev = createPythonFixture(repo);
    assert.equal(runCli(["init", "--config-dir", cfg]).status, 0);

    // Advisory with NO valid fixed version (free-text W-C) -> Tier 1 skipped, Tier 3 only when opted in!
    const advPath = path.join(tmp, "adv.json");
    fs.writeFileSync(
      advPath,
      JSON.stringify({
        schema_version: "1.6.0",
        id: "OSV-M6A-T3",
        summary: "Sanitize untrusted input before processing",
        affected: [
          {
            package: { name: "certifi", ecosystem: "PyPI" },
            ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "upgrade soon please" }] }],
            ecosystem_specific: { affected_functions: ["vuln_fn"] },
          },
        ],
      }),
      "utf8",
    );

    // Default (no opt-in): zero Tier 1 (malformed W-C) AND zero Tier 3!
    const defaultRun = runCli([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--source",
      "osv",
      "--advisory-file",
      advPath,
      "--config-dir",
      cfg,
      "--static-only",
      "--local-only",
      "--out-dir",
      outNoT3,
      "--format",
      "json",
    ]);
    assert.equal(defaultRun.status, 0, defaultRun.stderr);
    const defaultJson = JSON.parse(defaultRun.stdout) as {
      results: Array<{ remediation: Array<Record<string, unknown>>; caveats: Array<Record<string, unknown>> }>;
    };
    assert.equal(defaultJson.results[0]?.remediation.length, 0);
    assert.ok(
      defaultJson.results[0]?.caveats.some((c) => c["code"] === "Tier1ValidationFailed"),
      "malformed fixed version must emit Tier1ValidationFailed caveat (W-C)",
    );

    // Requesting --allow-tier3-guidance while trust-policy forbids it MUST fail closed!
    const deniedRun = runCli([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--source",
      "osv",
      "--advisory-file",
      advPath,
      "--allow-tier3-guidance",
      "--config-dir",
      cfg,
      "--static-only",
      "--local-only",
    ]);
    assert.equal(deniedRun.status, 1);
    assert.match(deniedRun.stderr, /tier.?3/i);

    // Update operator config + trust-policy with allow_unverified_guidance_tier3: true & matching digest.
    const cfgPath = path.join(cfg, "config.json");
    const tpPath = path.join(cfg, "trust-policy.json");
    const cfgObj = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as {
      policy: {
        version: string;
        digest: string;
        max_seal_retries: number;
        allow_unverified_guidance_tier3: boolean;
        is_watch_mode: boolean;
      };
    };
    const tpObj = JSON.parse(fs.readFileSync(tpPath, "utf8")) as {
      trusted_policies: Array<typeof cfgObj.policy>;
    };
    const updatedPolicy = {
      ...cfgObj.policy,
      allow_unverified_guidance_tier3: true,
    };
    const addon = loadCoreNapiAddon();
    const bridge = new addon.PolicyEngineBridge();
    updatedPolicy.digest = bridge.canonicalJcsSha256(
      JSON.stringify({
        version: updatedPolicy.version,
        max_seal_retries: updatedPolicy.max_seal_retries,
        allow_unverified_guidance_tier3: true,
        is_watch_mode: false,
      }),
    );
    cfgObj.policy = updatedPolicy;
    tpObj.trusted_policies = [updatedPolicy];
    fs.writeFileSync(cfgPath, JSON.stringify(cfgObj, null, 2), "utf8");
    fs.writeFileSync(tpPath, JSON.stringify(tpObj, null, 2), "utf8");

    const yesRun = runCli([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--source",
      "osv",
      "--advisory-file",
      advPath,
      "--allow-tier3-guidance",
      "--config-dir",
      cfg,
      "--static-only",
      "--local-only",
      "--out-dir",
      outYesT3,
      "--format",
      "json",
    ]);
    assert.equal(yesRun.status, 0, yesRun.stderr);
    const yesJson = JSON.parse(yesRun.stdout) as {
      results: Array<{
        attempt_id: string;
        bundle_dir: string;
        remediation: Array<Record<string, unknown>>;
      }>;
    };
    const r = yesJson.results[0];
    assert.ok(r !== undefined);
    assert.equal(r.remediation.length, 1);
    assert.equal(r.remediation[0]?.["tier"], 3);

    const vb = runCli([
      "verify-bundle",
      "--bundle",
      r.bundle_dir,
      "--trust-policy",
      tpPath,
      "--expected-attempt",
      r.attempt_id,
      "--expected-rev",
      rev,
    ]);
    assert.equal(vb.status, 0, `${vb.stdout}\n${vb.stderr}`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("M6A: createAuthorizedIntakeHttpPort consumes single-use Rust auth, blocks replay, and CLI blocks revoked key in trust-policy.json", async () => {
  const addon = loadCoreNapiAddon();
  const policy = new addon.PolicyEngineBridge();
  const consumed: Array<{ nonce: string; dest: string }> = [];
  const server = await startLoopbackServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"id":"OSV-REPLAY-1"}');
  });
  try {
    const port = createAuthorizedIntakeHttpPort({
      policy,
      allowedOrigins: new Set([server.url]),
      onAuthConsumed: (nonce, dest) => consumed.push({ nonce, dest }),
    });
    const emptyDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const resp = await port.fetchText({
      url: `${server.url}/ok`,
      method: "GET",
      localOnly: true,
      maxBytes: 1024,
      payloadDigestHex: emptyDigest,
      sessionId: "sess-replay",
      nonce: "nonce-once-1",
      expiresAtMs: Date.now() + 30_000,
    });
    assert.equal(resp.ok, true);
    assert.equal(consumed.length, 1);
    // Replaying the already-consumed nonce directly against Rust MUST fail!
    assert.throws(() =>
      policy.authorizeSingleUseNetwork(
        "IntelFetch",
        `${server.url}/ok`,
        "GET",
        "sess-replay",
        emptyDigest,
        "nonce-once-1",
        Date.now(),
        true,
      ),
    );

    // Revoking the operator key in trust-policy.json blocks CLI verify sealing cleanly.
    const tmp = createTempDir("lynceus-m6a-revoked-cli-");
    try {
      const cfg = path.join(tmp, "cfg");
      const repo = path.join(tmp, "repo");
      fs.mkdirSync(repo);
      const rev = createPythonFixture(repo);
      assert.equal(runCli(["init", "--config-dir", cfg]).status, 0);
      const cfgObj = JSON.parse(fs.readFileSync(path.join(cfg, "config.json"), "utf8")) as {
        key_id: string;
      };
      const tpPath = path.join(cfg, "trust-policy.json");
      const tpObj = JSON.parse(fs.readFileSync(tpPath, "utf8")) as {
        revoked_key_ids: string[];
      };
      tpObj.revoked_key_ids = [cfgObj.key_id];
      fs.writeFileSync(tpPath, JSON.stringify(tpObj, null, 2), "utf8");

      const sarifPath = path.join(tmp, "s.sarif");
      fs.writeFileSync(
        sarifPath,
        JSON.stringify({
          version: "2.1.0",
          runs: [
            {
              tool: { driver: { name: "t" } },
              results: [
                {
                  ruleId: "PY/TEST",
                  message: { text: "m" },
                  locations: [
                    {
                      physicalLocation: {
                        artifactLocation: { uri: "app.py" },
                        region: { startLine: 5 },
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
      const revokedRun = runCli([
        "verify",
        "--repo",
        repo,
        "--rev",
        rev,
        "--sarif",
        sarifPath,
        "--config-dir",
        cfg,
        "--static-only",
        "--local-only",
      ]);
      assert.equal(revokedRun.status, 2, `${revokedRun.stdout}\n${revokedRun.stderr}`);
      const revokedJson = JSON.parse(revokedRun.stdout) as {
        results: Array<{ technical_status: string; verdict: string | null; error_reason?: string }>;
      };
      assert.equal(revokedJson.results[0]?.technical_status, "PublicationBlocked");
      assert.equal(revokedJson.results[0]?.verdict, null);
      assert.match(revokedJson.results[0]?.error_reason ?? "", /revok/i);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  } finally {
    await server.close();
  }
});

test("M6A RED: Tier 1 precedence/GHSA ecosystem, URL IPv6/HTTPS hardening, stream errors, advisory-id, OSV determinism, and Tier 3 redaction+tamper", async () => {
  // M6A-09 & M6A-10: expanded IPv4-mapped IPv6, [::], 0.0.0.0, and remote plaintext http:// rejected.
  for (const badUrl of [
    "http://[0:0:0:0:0:ffff:127.0.0.1]/v1/vulns",
    "http://[0:0:0:0:0:ffff:7f00:1]/v1/vulns",
    "https://[::ffff:127.0.0.1]/v1/vulns",
    "http://[::]/v1/vulns",
    "http://0.0.0.0/v1/vulns",
    "http://api.osv.dev/v1/vulns",
    "http://github.com/org/repo/commit/" + "a".repeat(40),
  ]) {
    const check = validateIntakeDestinationUrl(badUrl);
    assert.equal(check.ok, false, `expected URL to be rejected: ${badUrl} -> ${JSON.stringify(check)}`);
    const osvRes = parseOsvAdvisory(
      JSON.stringify({
        schema_version: "1.6.0",
        id: "OSV-URL-BAD",
        references: [{ type: "FIX", url: badUrl }],
      }),
    );
    assert.equal(osvRes.ok, false, `expected OSV parser to reject URL: ${badUrl}`);
  }
  assert.equal(validateIntakeDestinationUrl("http://127.0.0.1:8080/v1/vulns").ok, true);
  assert.equal(validateIntakeDestinationUrl("http://[::1]:8080/v1/vulns").ok, true);
  assert.equal(validateIntakeDestinationUrl("http://localhost:8080/v1/vulns").ok, true);
  assert.equal(validateIntakeDestinationUrl("https://api.osv.dev/v1/vulns").ok, true);

  // M6A-11, chunked > maxBytes cancel+release, and invalid UTF-8 response body.
  const addon = loadCoreNapiAddon();
  const policy = new addon.PolicyEngineBridge();
  const emptyDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

  const errStreamPort = createAuthorizedIntakeHttpPort({
    policy,
    env: {},
    allowedOrigins: new Set(["https://api.osv.dev"]),
    fetchImpl: async () =>
      new Response(
        new ReadableStream({
          start(ctrl) {
            ctrl.error(new Error("boom secret?token=supersecret"));
          },
        }),
        { status: 200 },
      ),
  });
  const streamErrRes = await errStreamPort.fetchText({
    url: "https://api.osv.dev/v1/vulns/OSV-STREAM?api_key=leak",
    method: "GET",
    localOnly: false,
    maxBytes: 1024,
    payloadDigestHex: emptyDigest,
    sessionId: "s-stream",
    nonce: "n-stream-err",
    expiresAtMs: Date.now() + 10_000,
  });
  assert.equal(streamErrRes.ok, false);
  if (!streamErrRes.ok) {
    assert.match(streamErrRes.reason, /^TransportError:/);
    assert.doesNotMatch(streamErrRes.reason, /supersecret|api_key=leak/);
  }

  let cancelled = false;
  let released = false;
  const bigChunkPort = createAuthorizedIntakeHttpPort({
    policy,
    env: {},
    allowedOrigins: new Set(["https://api.osv.dev"]),
    fetchImpl: async () => {
      const stream = new ReadableStream({
        pull(ctrl) {
          ctrl.enqueue(new Uint8Array(600));
        },
        cancel() {
          cancelled = true;
        },
      });
      const origGetReader = stream.getReader.bind(stream);
      stream.getReader = () => {
        const reader = origGetReader();
        const origRelease = reader.releaseLock.bind(reader);
        reader.releaseLock = () => {
          released = true;
          origRelease();
        };
        return reader;
      };
      return new Response(stream, { status: 200 });
    },
  });
  const bigRes = await bigChunkPort.fetchText({
    url: "https://api.osv.dev/v1/vulns/OSV-BIG",
    method: "GET",
    localOnly: false,
    maxBytes: 1024,
    payloadDigestHex: emptyDigest,
    sessionId: "s-big",
    nonce: "n-big-chunk",
    expiresAtMs: Date.now() + 10_000,
  });
  assert.equal(bigRes.ok, false);
  if (!bigRes.ok) assert.match(bigRes.reason, /^ResponseTooLarge:/);
  assert.equal(cancelled, true);
  assert.equal(released, true);

  const badUtf8Port = createAuthorizedIntakeHttpPort({
    policy,
    env: {},
    allowedOrigins: new Set(["https://api.osv.dev"]),
    fetchImpl: async () => new Response(new Uint8Array([0xff, 0xfe]), { status: 200 }),
  });
  const utf8Res = await badUtf8Port.fetchText({
    url: "https://api.osv.dev/v1/vulns/OSV-UTF8",
    method: "GET",
    localOnly: false,
    maxBytes: 1024,
    payloadDigestHex: emptyDigest,
    sessionId: "s-utf8",
    nonce: "n-bad-utf8",
    expiresAtMs: Date.now() + 10_000,
  });
  assert.equal(utf8Res.ok, false);
  if (!utf8Res.ok) assert.match(utf8Res.reason, /UTF-8/);

  // M6A-14: fixCommitSha must prefer the matched fixRef URL SHA over another affected[] entry's SHA.
  const refSha = "1".repeat(40);
  const otherSha = "9".repeat(40);
  const multiOsv = parseOsvAdvisory(
    JSON.stringify({
      schema_version: "1.6.0",
      id: "OSV-SHA-SCOPE",
      affected: [
        {
          package: { name: "pkg-a", ecosystem: "npm" },
          ranges: [{ type: "GIT", events: [{ introduced: "0" }, { fixed: otherSha }] }],
        },
        {
          package: { name: "pkg-b", ecosystem: "PyPI" },
          ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }],
        },
      ],
      references: [{ type: "FIX", url: `https://github.com/org/pkg-b/commit/${refSha}` }],
    }),
  );
  assert.equal(multiOsv.ok, true);
  if (multiOsv.ok) {
    assert.equal(multiOsv.advisory.fix_commit_sha, refSha);
  }

  // M6A-07 parser: GHSA without ecosystem stays null; explicit ecosystem is preserved.
  const ghsaNoEco = parseGhsaAdvisory(
    JSON.stringify({
      ghsa_id: "GHSA-no-eco",
      package_name: "lodash",
      first_patched_version: "4.17.21",
      affected_functions: ["vuln_fn"],
    }),
  );
  assert.equal(ghsaNoEco.ok, true);
  if (ghsaNoEco.ok) assert.equal(ghsaNoEco.advisory.affected_entries[0]?.ecosystem, null);
  const ghsaWithEco = parseGhsaAdvisory(
    JSON.stringify({
      ghsa_id: "GHSA-with-eco",
      ecosystem: "npm",
      package_name: "lodash",
      first_patched_version: "4.17.21",
      affected_functions: ["vuln_fn"],
    }),
  );
  assert.equal(ghsaWithEco.ok, true);
  if (ghsaWithEco.ok) assert.equal(ghsaWithEco.advisory.affected_entries[0]?.ecosystem, "npm");

  // CLI checks: M6A-06, M6A-07, M6A-13, M6A-15h, and Tier 3 redaction/XSS + manifest + 1-byte tamper.
  const tmp = createTempDir("lynceus-m6a-red-");
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    fs.mkdirSync(repo);
    runGit(repo, ["init", "-b", "main"]);
    fs.writeFileSync(
      path.join(repo, "app.py"),
      "def main():\n    return vuln_fn('x')\n\ndef vuln_fn(v):\n    return v\n\nif __name__ == '__main__':\n    main()\n",
    );
    fs.writeFileSync(
      path.join(repo, "Pipfile.lock"),
      JSON.stringify({
        default: {
          certifi: { version: "==2025.1.1" },
          idna: { version: "==3.7" },
          lodash: { version: "==1.0.0" },
        },
        develop: {},
      }),
    );
    runGit(repo, ["add", "."]);
    runGit(repo, ["commit", "-m", "py"]);
    const rev = runGit(repo, ["rev-parse", "HEAD"]);
    assert.equal(runCli(["init", "--config-dir", cfg]).status, 0);

    // M6A-13: --advisory-id '.' and --advisory-base-url with query/fragment rejected with exit 1.
    for (const [id, base, rx] of [
      [".", "https://api.osv.dev/v1/vulns", /advisory-id/i],
      ["OSV-1", "https://api.osv.dev/v1/vulns?x=1", /query|fragment/i],
      ["OSV-1", "https://api.osv.dev/v1/vulns#frag", /query|fragment/i],
    ] as const) {
      const r = runCli([
        "verify",
        "--repo",
        repo,
        "--rev",
        rev,
        "--source",
        "osv",
        "--advisory-id",
        id,
        "--advisory-base-url",
        base,
        "--config-dir",
        cfg,
        "--static-only",
        "--local-only",
      ]);
      assert.equal(r.status, 1, `expected exit 1 for ${id} / ${base}: ${r.stderr}`);
      assert.match(r.stderr, rx);
    }

    // M6A-06: Downgrade (installed 2025.1.1 > fixed 2024.8.30) MUST emit 0 Tier 1 entries.
    const advDown = path.join(tmp, "down.json");
    fs.writeFileSync(
      advDown,
      JSON.stringify({
        schema_version: "1.6.0",
        id: "OSV-DOWN",
        affected: [
          {
            package: { name: "certifi", ecosystem: "PyPI" },
            ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2024.8.30" }] }],
            ecosystem_specific: { affected_functions: ["vuln_fn"] },
          },
        ],
      }),
    );
    const downRes = runCli([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--source",
      "osv",
      "--advisory-file",
      advDown,
      "--config-dir",
      cfg,
      "--static-only",
      "--local-only",
    ]);
    assert.equal(downRes.status, 0, downRes.stderr);
    const downJson = JSON.parse(downRes.stdout) as { results: Array<{ remediation: unknown[] }> };
    assert.equal(downJson.results[0]?.remediation.length, 0);

    // M6A-06: No-op (installed 3.7 == fixed 3.7) MUST emit 0 Tier 1 entries.
    const advEq = path.join(tmp, "eq.json");
    fs.writeFileSync(
      advEq,
      JSON.stringify({
        schema_version: "1.6.0",
        id: "OSV-EQ",
        affected: [
          {
            package: { name: "idna", ecosystem: "PyPI" },
            ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "3.7" }] }],
            ecosystem_specific: { affected_functions: ["vuln_fn"] },
          },
        ],
      }),
    );
    const eqRes = runCli([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--source",
      "osv",
      "--advisory-file",
      advEq,
      "--config-dir",
      cfg,
      "--static-only",
      "--local-only",
    ]);
    assert.equal(eqRes.status, 0, eqRes.stderr);
    const eqJson = JSON.parse(eqRes.stdout) as { results: Array<{ remediation: unknown[] }> };
    assert.equal(eqJson.results[0]?.remediation.length, 0);

    // M6A-07: GHSA without ecosystem OR with ecosystem=npm MUST NOT match PyPI:lodash==1.0.0.
    for (const extra of [{}, { ecosystem: "npm" }]) {
      const advG = path.join(tmp, `ghsa-${"ecosystem" in extra ? "npm" : "none"}.json`);
      fs.writeFileSync(
        advG,
        JSON.stringify({
          ghsa_id: "GHSA-cross-eco",
          ...extra,
          package_name: "lodash",
          vulnerable_version_range: "< 4.17.21",
          first_patched_version: "4.17.21",
          affected_functions: ["vuln_fn"],
        }),
      );
      const gRes = runCli([
        "verify",
        "--repo",
        repo,
        "--rev",
        rev,
        "--source",
        "ghsa",
        "--advisory-file",
        advG,
        "--config-dir",
        cfg,
        "--static-only",
        "--local-only",
      ]);
      assert.equal(gRes.status, 0, gRes.stderr);
      const gJson = JSON.parse(gRes.stdout) as { results: Array<{ remediation: unknown[] }> };
      assert.equal(gJson.results[0]?.remediation.length, 0);
    }

    // Tier 3 secret redaction + XSS sanitization + manifest.artifacts[] + 1-byte CAS tamper (exit 2).
    const cfgPath = path.join(cfg, "config.json");
    const tpPath = path.join(cfg, "trust-policy.json");
    const cfgObj = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as {
      policy: {
        version: string;
        digest: string;
        max_seal_retries: number;
        allow_unverified_guidance_tier3: boolean;
        is_watch_mode: boolean;
      };
    };
    const tpObj = JSON.parse(fs.readFileSync(tpPath, "utf8")) as {
      trusted_policies: Array<typeof cfgObj.policy>;
    };
    const updatedPolicy = { ...cfgObj.policy, allow_unverified_guidance_tier3: true };
    updatedPolicy.digest = policy.canonicalJcsSha256(
      JSON.stringify({
        version: updatedPolicy.version,
        max_seal_retries: updatedPolicy.max_seal_retries,
        allow_unverified_guidance_tier3: true,
        is_watch_mode: false,
      }),
    );
    cfgObj.policy = updatedPolicy;
    tpObj.trusted_policies = [updatedPolicy];
    fs.writeFileSync(cfgPath, JSON.stringify(cfgObj, null, 2), "utf8");
    fs.writeFileSync(tpPath, JSON.stringify(tpObj, null, 2), "utf8");

    const advXss = path.join(tmp, "xss.json");
    fs.writeFileSync(
      advXss,
      JSON.stringify({
        schema_version: "1.6.0",
        id: "OSV-T3-XSS",
        summary:
          "Leak ghp_1234567890abcdef1234567890abcdef1234 AKIAIOSFODNN7EXAMPLE <script>alert(1)</script> ![x](https://evil.example/p.png)",
        affected: [
          {
            package: { name: "certifi", ecosystem: "PyPI" },
            ecosystem_specific: { affected_functions: ["vuln_fn"] },
          },
        ],
      }),
    );
    const outXss = path.join(tmp, "out-xss");
    const xssRun = runCli([
      "verify",
      "--repo",
      repo,
      "--rev",
      rev,
      "--source",
      "osv",
      "--advisory-file",
      advXss,
      "--allow-tier3-guidance",
      "--config-dir",
      cfg,
      "--static-only",
      "--local-only",
      "--out-dir",
      outXss,
      "--format",
      "json",
    ]);
    assert.equal(xssRun.status, 0, xssRun.stderr);
    const xssJson = JSON.parse(xssRun.stdout) as {
      results: Array<{ bundle_dir: string; remediation: Array<Record<string, unknown>> }>;
    };
    const bDir = xssJson.results[0]?.bundle_dir;
    assert.ok(bDir !== undefined);
    const manifest = JSON.parse(fs.readFileSync(path.join(bDir, "manifest.json"), "utf8")) as {
      artifacts: Array<{ id: string; kind: string; digest: string }>;
    };
    const guidArt = manifest.artifacts.find((a) => a.kind === "RemediationGuidance");
    assert.ok(guidArt !== undefined, "RemediationGuidance must appear in manifest.artifacts[]");
    const blobPath = path.join(bDir, "objects", "sha256", guidArt.digest.slice(0, 2), guidArt.digest);
    const blobText = fs.readFileSync(blobPath, "utf8");
    assert.doesNotMatch(blobText, /ghp_|AKIAIOSFODNN7EXAMPLE|<script>|evil\.example/);
    assert.match(blobText, /\[REDACTED\]/);
    assert.equal(
      runCli(["verify-bundle", "--bundle", bDir, "--trust-policy", tpPath]).status,
      0,
    );
    const buf = fs.readFileSync(blobPath);
    buf[0] = (buf[0] ?? 0) ^ 1;
    fs.writeFileSync(blobPath, buf);
    const tamperRes = runCli(["verify-bundle", "--bundle", bDir, "--trust-policy", tpPath]);
    assert.equal(tamperRes.status, 2);
    assert.match(tamperRes.stdout, /ArtifactIntegrityMismatch/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Pass 2 RED: P2-04/P2-09b BigInt PEP440 & minimal fix, P2-06 trailing ?/#, P2-08/P2-11a/g getReader/timeout/redaction/IPv6, P2-09a .patch/.diff SHA, P2-11e GHSA trim, P2-11c _certifi_ & determinism", async () => {
  // P2-09a: fixRef <sha>.patch / <sha>.diff extraction (case-sensitive lowercase 40-hex).
  const refSha = "a".repeat(40);
  const unrelatedSha = "b".repeat(40);
  for (const suffix of [".patch", ".diff", ""]) {
    const res = parseOsvAdvisory(
      JSON.stringify({
        schema_version: "1.6.0",
        id: "OSV-P209A",
        affected: [
          {
            package: { name: "pkg-x", ecosystem: "npm" },
            ranges: [{ type: "GIT", events: [{ introduced: "0" }, { fixed: unrelatedSha }] }],
          },
          {
            package: { name: "pkg-y", ecosystem: "PyPI" },
            ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }],
          },
        ],
        references: [{ type: "FIX", url: `https://github.com/org/repo/commit/${refSha}${suffix}` }],
      }),
    );
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.advisory.fix_commit_sha, refSha, `suffix='${suffix}'`);
    }
  }
  const upperRef = "A".repeat(40);
  const upperRes = parseOsvAdvisory(
    JSON.stringify({
      schema_version: "1.6.0",
      id: "OSV-P209A-UPPER",
      references: [{ type: "FIX", url: `https://github.com/org/repo/commit/${upperRef}.patch` }],
    }),
  );
  assert.equal(upperRes.ok, true);
  if (upperRes.ok) {
    assert.equal(upperRes.advisory.fix_commit_sha, null);
  }

  // P2-11c (M6A-14): shuffled affected[] order produces identical normalized fields.
  const affA = {
    package: { name: "alpha", ecosystem: "npm" },
    versions: ["1.0.1", "1.0.0"],
    ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.2" }] }],
    ecosystem_specific: { affected_functions: ["fnA", "fnZ"] },
  };
  const affB = {
    package: { name: "beta", ecosystem: "PyPI" },
    versions: ["2.0.0"],
    ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.1.0" }] }],
    ecosystem_specific: { imports: [{ path: "beta.mod", symbols: ["fnB"] }] },
  };
  const parsedAB = parseOsvAdvisory(
    JSON.stringify({ schema_version: "1.6.0", id: "OSV-DET", affected: [affA, affB] }),
  );
  const parsedBA = parseOsvAdvisory(
    JSON.stringify({ schema_version: "1.6.0", id: "OSV-DET", affected: [affB, affA] }),
  );
  assert.equal(parsedAB.ok, true);
  assert.equal(parsedBA.ok, true);
  if (parsedAB.ok && parsedBA.ok) {
    assert.deepEqual(parsedAB.advisory.affected_entries, parsedBA.advisory.affected_entries);
    assert.deepEqual(parsedAB.advisory.affected_packages, parsedBA.advisory.affected_packages);
    assert.deepEqual(parsedAB.advisory.ecosystems, parsedBA.advisory.ecosystems);
    assert.deepEqual(parsedAB.advisory.fixed_versions, parsedBA.advisory.fixed_versions);
    assert.deepEqual(parsedAB.advisory.affected_functions, parsedBA.advisory.affected_functions);
    assert.deepEqual(parsedAB.advisory.affected_imports, parsedBA.advisory.affected_imports);
  }

  // P2-11e: GHSA whitespace-only ecosystem rejected.
  for (const badEco of ["", "   ", "\t\n"]) {
    const r = parseGhsaAdvisory(
      JSON.stringify({
        ghsa_id: "GHSA-ws-eco",
        ecosystem: badEco,
        package_name: "lodash",
      }),
    );
    assert.equal(r.ok, false, `whitespace ecosystem '${JSON.stringify(badEco)}' must fail`);
  }

  // P2-11a + P2-08 (redacted authority errors): extra special IPv6, bare '.', and no query/fragment leakage.
  for (const badUrl of [
    "http://./foo?secret=topsecret#frag",
    "http://[::127.0.0.1]/v1/vulns?secret=topsecret#frag",
    "http://[0:0:0:0:0:0:7f00:1]/v1/vulns?secret=topsecret",
    "http://[64:ff9b::127.0.0.1]/v1/vulns?secret=topsecret",
    "ftp://evil.example/path?secret=topsecret#frag",
    "http://bad_host/path?secret=topsecret#frag",
    "http://[::1:bad/path?secret=topsecret",
  ]) {
    const check = validateIntakeDestinationUrl(badUrl);
    assert.equal(check.ok, false, `must reject ${badUrl}`);
    if (!check.ok) {
      assert.doesNotMatch(check.reason, /topsecret|frag|\?|#/, `reason leaked query/fragment for ${badUrl}: ${check.reason}`);
    }
  }

  // P2-08 + P2-11g: throwing getReader() caught as TransportError; abort/AbortError mapped to Timeout.
  const addon = loadCoreNapiAddon();
  const policy = new addon.PolicyEngineBridge();
  const emptyDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

  const throwingReaderPort = createAuthorizedIntakeHttpPort({
    policy,
    env: {},
    allowedOrigins: new Set(["https://api.osv.dev"]),
    fetchImpl: async () => {
      const stream = new ReadableStream({
        start(ctrl) {
          ctrl.enqueue(new Uint8Array([1]));
        },
      });
      stream.getReader = (() => {
        throw new Error("reader-boom secret=leaked");
      }) as typeof stream.getReader;
      return new Response(stream, { status: 200 });
    },
  });
  const trRes = await throwingReaderPort.fetchText({
    url: "https://api.osv.dev/v1/vulns/OSV-GR?api_key=leak",
    method: "GET",
    localOnly: false,
    maxBytes: 1024,
    payloadDigestHex: emptyDigest,
    sessionId: "s-gr",
    nonce: "n-gr-throw",
    expiresAtMs: Date.now() + 10_000,
  });
  assert.equal(trRes.ok, false);
  if (!trRes.ok) {
    assert.match(trRes.reason, /^TransportError:/);
    assert.doesNotMatch(trRes.reason, /reader-boom|leaked|api_key=leak/);
  }

  const abortStreamPort = createAuthorizedIntakeHttpPort({
    policy,
    env: {},
    timeoutMs: 120,
    allowedOrigins: new Set(["https://api.osv.dev"]),
    fetchImpl: async (_url, init) => {
      const stream = new ReadableStream({
        pull(_ctrl) {
          return new Promise((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () => {
              const err = new Error("aborted");
              err.name = "AbortError";
              reject(err);
            });
          });
        },
      });
      return new Response(stream, { status: 200 });
    },
  });
  const timeoutRes = await abortStreamPort.fetchText({
    url: "https://api.osv.dev/v1/vulns/OSV-TIMEOUT?token=secret",
    method: "GET",
    localOnly: false,
    maxBytes: 1024,
    payloadDigestHex: emptyDigest,
    sessionId: "s-to",
    nonce: "n-stream-timeout",
    expiresAtMs: Date.now() + 10_000,
  });
  assert.equal(timeoutRes.ok, false);
  if (!timeoutRes.ok) {
    assert.match(timeoutRes.reason, /^Timeout:/);
    assert.doesNotMatch(timeoutRes.reason, /token=secret/);
  }

  // CLI checks: P2-06 (trailing ?/#), P2-04 (PyPI post/BigInt), P2-09b (minimal fixed version), P2-11c (_certifi_).
  const tmp = createTempDir("lynceus-p2-cli-");
  try {
    const cfg = path.join(tmp, "cfg");
    assert.equal(runCli(["init", "--config-dir", cfg]).status, 0);

    // PyPI repo fixture testing post releases, rev/r/-1, rc1, epoch, and _certifi_.
    const pyRepo = path.join(tmp, "py-repo");
    fs.mkdirSync(pyRepo);
    runGit(pyRepo, ["init", "-b", "main"]);
    fs.writeFileSync(
      path.join(pyRepo, "app.py"),
      "def main():\n    return vuln_fn('x')\n\ndef vuln_fn(v):\n    return v\n\nif __name__ == '__main__':\n    main()\n",
    );
    fs.writeFileSync(
      path.join(pyRepo, "Pipfile.lock"),
      JSON.stringify({
        default: {
          "pkg-dash-post": { version: "==1.0.0-post1" },
          "pkg-dot-post": { version: "==1.0.0.post1" },
          "pkg-num-post": { version: "==1.0.0-1" },
          "pkg-rev-post": { version: "==1.0.0-rev1" },
          "pkg-r-post": { version: "==1.0.0-r1" },
          "pkg-final": { version: "==1.0.0" },
          "pkg-rc": { version: "==1.0.0-rc1" },
          "pkg-epoch": { version: "==1!0.1.0" },
          certifi: { version: "==2024.7.4" },
        },
        develop: {},
      }),
    );
    runGit(pyRepo, ["add", "."]);
    runGit(pyRepo, ["commit", "-m", "py-p2"]);
    const pyRev = runGit(pyRepo, ["rev-parse", "HEAD"]);

    // P2-06: bare trailing ? and # on --advisory-base-url MUST fail with exit 1.
    for (const badBase of [
      "https://api.osv.dev/v1/vulns?",
      "https://api.osv.dev/v1/vulns#",
    ]) {
      const r = runCli([
        "verify",
        "--repo",
        pyRepo,
        "--rev",
        pyRev,
        "--source",
        "osv",
        "--advisory-id",
        "OSV-1",
        "--advisory-base-url",
        badBase,
        "--config-dir",
        cfg,
        "--static-only",
        "--local-only",
      ]);
      assert.equal(r.status, 1, `expected exit 1 for ${badBase}: ${r.stderr}`);
      assert.match(r.stderr, /query|fragment/i);
    }

    const runAdv = (repo: string, rev: string, id: string, eco: string, pkg: string, fixedEvents: string[]) => {
      const advPath = path.join(tmp, `${id}.json`);
      fs.writeFileSync(
        advPath,
        JSON.stringify({
          schema_version: "1.6.0",
          id,
          affected: [
            {
              package: { name: pkg, ecosystem: eco },
              ranges: [
                {
                  type: eco === "PyPI" ? "ECOSYSTEM" : "SEMVER",
                  events: [{ introduced: "0" }, ...fixedEvents.map((f) => ({ fixed: f }))],
                },
              ],
              ecosystem_specific: { affected_functions: ["vuln_fn"] },
            },
          ],
        }),
      );
      const res = runCli([
        "verify",
        "--repo",
        repo,
        "--rev",
        rev,
        "--source",
        "osv",
        "--advisory-file",
        advPath,
        "--config-dir",
        cfg,
        "--static-only",
        "--local-only",
      ]);
      assert.equal(res.status, 0, `${id}: ${res.stderr}`);
      const first = (
        JSON.parse(res.stdout) as {
          results: Array<{
            remediation: Array<Record<string, unknown>>;
            caveats: Array<{ code: string; detail: string }>;
          }>;
        }
      ).results[0];
      assert.ok(
        first !== undefined && !first.caveats.some((c) => c.code === "Tier1ValidationFailed"),
        `${id}: unexpected Tier1ValidationFailed caveat (missing pin or unparseable version): ${JSON.stringify(first?.caveats)}`,
      );
      return first.remediation;
    };

    // P2-04: PEP 440 post releases MUST sort > 1.0.0 (zero downgrade Tier 1!).
    for (const pkg of ["pkg-dash-post", "pkg-dot-post", "pkg-num-post", "pkg-rev-post", "pkg-r-post"]) {
      const rem = runAdv(pyRepo, pyRev, `OSV-P204-${pkg}`, "PyPI", pkg, ["1.0.0"]);
      assert.equal(rem.length, 0, `PyPI ${pkg} (> 1.0.0) must NOT emit downgrade to 1.0.0: ${JSON.stringify(rem)}`);
    }
    // Epoch 1!0.1.0 > 999.0.0 -> zero downgrade!
    assert.equal(runAdv(pyRepo, pyRev, "OSV-P204-epoch", "PyPI", "pkg-epoch", ["999.0.0"]).length, 0);
    // Final 1.0.0 < 1.0.0-post1 -> valid upgrade!
    const upPost = runAdv(pyRepo, pyRev, "OSV-P204-up-post", "PyPI", "pkg-final", ["1.0.0-post1"]);
    assert.equal(upPost.length, 1);
    assert.equal(upPost[0]?.["fixed_version"], "1.0.0-post1");
    // Pre-release 1.0.0-rc1 < 1.0.0 -> valid upgrade!
    const upRc = runAdv(pyRepo, pyRev, "OSV-P204-up-rc", "PyPI", "pkg-rc", ["1.0.0"]);
    assert.equal(upRc.length, 1);
    assert.equal(upRc[0]?.["fixed_version"], "1.0.0");
    // M6A-15h: leading/trailing underscores on _certifi_ match certifi!
    const certifiRem = runAdv(pyRepo, pyRev, "OSV-M6A15H", "PyPI", "_certifi_", ["2024.8.30"]);
    assert.equal(certifiRem.length, 1);
    assert.equal(certifiRem[0]?.["package"], "certifi");
    assert.equal(certifiRem[0]?.["fixed_version"], "2024.8.30");

    // npm fixture for BigInt (> 2^53 - 1) and P2-09b minimal fix selection.
    const npmRepo = path.join(tmp, "npm-repo");
    fs.mkdirSync(npmRepo);
    createTsFixtureWithDeps(
      npmRepo,
      { "big-low": "9007199254740992.0.0", "big-high": "9007199254740993.0.0", "multi-fix": "1.0.0" },
      {
        "node_modules/big-low": { version: "9007199254740992.0.0" },
        "node_modules/big-high": { version: "9007199254740993.0.0" },
        "node_modules/multi-fix": { version: "1.0.0" },
      },
    );
    const npmRev = runGit(npmRepo, ["rev-parse", "HEAD"]);
    // Override src/app.ts to have vuln_fn? No, OSV references activeHandler or just matches anyway on non-dismissed verdict!
    const bigUp = runAdv(npmRepo, npmRev, "OSV-P204-big-up", "npm", "big-low", ["9007199254740993.0.0"]);
    assert.equal(bigUp.length, 1, "9007199254740992.0.0 < 9007199254740993.0.0 must emit upgrade");
    assert.equal(bigUp[0]?.["fixed_version"], "9007199254740993.0.0");
    const bigDown = runAdv(npmRepo, npmRev, "OSV-P204-big-down", "npm", "big-high", ["9007199254740992.0.0"]);
    assert.equal(bigDown.length, 0, "9007199254740993.0.0 > 9007199254740992.0.0 must NOT emit downgrade");

    // P2-09b: selects minimal fixed version 1.2.0 instead of lexicographically-first 1.10.0.
    const minFix = runAdv(npmRepo, npmRev, "OSV-P209B-min", "npm", "multi-fix", ["1.10.0", "1.2.0"]);
    assert.equal(minFix.length, 1);
    assert.equal(minFix[0]?.["fixed_version"], "1.2.0");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("P2-C: PEP 440 pre-release + post/dev precedence ordering", () => {
  const tmp = createTempDir("lynceus-p2c-");
  try {
    const cfg = path.join(tmp, "cfg");
    const repo = path.join(tmp, "repo");
    fs.mkdirSync(repo);
    assert.equal(runCli(["init", "--config-dir", cfg]).status, 0);
    runGit(repo, ["init", "-b", "main"]);
    fs.writeFileSync(
      path.join(repo, "app.py"),
      "def main():\n    return vuln_fn('x')\n\ndef vuln_fn(v):\n    return v\n\nif __name__ == '__main__':\n    main()\n",
    );
    fs.writeFileSync(
      path.join(repo, "Pipfile.lock"),
      JSON.stringify({
        default: {
          "pkg-rc-dev": { version: "==1.0.0rc1.dev1" },
          "pkg-rc-plain": { version: "==1.0.0rc1" },
          "pkg-rc-post-dev": { version: "==1.0.0rc1.post1.dev1" },
          "pkg-rc-post": { version: "==1.0.0rc1.post1" },
        },
        develop: {},
      }),
    );
    runGit(repo, ["add", "."]);
    runGit(repo, ["commit", "-m", "p2c"]);
    const rev = runGit(repo, ["rev-parse", "HEAD"]);

    const runAdv = (id: string, pkg: string, fixed: string) => {
      const advPath = path.join(tmp, `${id}.json`);
      fs.writeFileSync(
        advPath,
        JSON.stringify({
          schema_version: "1.6.0",
          id,
          affected: [
            {
              package: { name: pkg, ecosystem: "PyPI" },
              ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed }] }],
              ecosystem_specific: { affected_functions: ["vuln_fn"] },
            },
          ],
        }),
      );
      const res = runCli([
        "verify",
        "--repo",
        repo,
        "--rev",
        rev,
        "--source",
        "osv",
        "--advisory-file",
        advPath,
        "--config-dir",
        cfg,
        "--static-only",
        "--local-only",
      ]);
      assert.equal(res.status, 0, `${id}: ${res.stderr}`);
      const first = (
        JSON.parse(res.stdout) as {
          results: Array<{
            remediation: Array<Record<string, unknown>>;
            caveats: Array<{ code: string; detail: string }>;
          }>;
        }
      ).results[0];
      assert.ok(
        first !== undefined && !first.caveats.some((c) => c.code === "Tier1ValidationFailed"),
        `${id}: unexpected Tier1ValidationFailed caveat: ${JSON.stringify(first?.caveats)}`,
      );
      return first.remediation;
    };

    // 1.0.0rc1.dev1 < 1.0.0rc1 < 1.0.0rc1.post1.dev1 < 1.0.0rc1.post1
    const rcPostToRc = runAdv("OSV-P2C-down-1", "pkg-rc-post", "1.0.0rc1");
    assert.equal(rcPostToRc.length, 0, `1.0.0rc1.post1 -> 1.0.0rc1 must NOT downgrade: ${JSON.stringify(rcPostToRc)}`);

    const rcPostToPostDev = runAdv("OSV-P2C-down-2", "pkg-rc-post", "1.0.0rc1.post1.dev1");
    assert.equal(rcPostToPostDev.length, 0, `1.0.0rc1.post1 -> 1.0.0rc1.post1.dev1 must NOT downgrade`);

    const postDevToRc = runAdv("OSV-P2C-down-3", "pkg-rc-post-dev", "1.0.0rc1");
    assert.equal(postDevToRc.length, 0, `1.0.0rc1.post1.dev1 -> 1.0.0rc1 must NOT downgrade`);

    const rcToPost = runAdv("OSV-P2C-up-1", "pkg-rc-plain", "1.0.0rc1.post1");
    assert.equal(rcToPost.length, 1);
    assert.equal(rcToPost[0]?.["fixed_version"], "1.0.0rc1.post1");

    const devToRc = runAdv("OSV-P2C-up-2", "pkg-rc-dev", "1.0.0rc1");
    assert.equal(devToRc.length, 1);
    assert.equal(devToRc[0]?.["fixed_version"], "1.0.0rc1");

    const postDevToPost = runAdv("OSV-P2C-up-3", "pkg-rc-post-dev", "1.0.0rc1.post1");
    assert.equal(postDevToPost.length, 1);
    assert.equal(postDevToPost[0]?.["fixed_version"], "1.0.0rc1.post1");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
