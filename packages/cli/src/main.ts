#!/usr/bin/env node
// Lynceus v0.1 CLI entrypoint (`init`, `verify`, `scan-ai`, `verify-bundle`).
// v0.2 `watch` is intentionally NOT implemented in v0.1.

import { initOperatorEnvironment } from "./config.js";
import { loadCoreNapiAddon } from "./native.js";
import { runVerifyBundleCommand, runVerifyOrScanAiPipeline } from "./pipeline.js";

const ALLOWED_FLAGS: Readonly<Record<string, ReadonlySet<string>>> = {
  init: new Set(["config-dir", "state-dir"]),
  verify: new Set([
    "repo",
    "rev",
    "sarif",
    "cve",
    "source",
    "advisory-file",
    "advisory-id",
    "advisory-base-url",
    "allowed-fix-origin",
    "allow-tier3-guidance",
    "config-dir",
    "static-only",
    "local-only",
    "resume-attempt",
    "out-dir",
    "format",
  ]),
  "scan-ai": new Set([
    "repo",
    "rev",
    "mcp-pins",
    "mcp-declarations",
    "allow-tier3-guidance",
    "config-dir",
    "static-only",
    "local-only",
    "resume-attempt",
    "out-dir",
    "format",
  ]),
  "verify-bundle": new Set([
    "bundle",
    "trust-policy",
    "expected-attempt",
    "expected-candidate",
    "expected-rev",
    "expected-bundle-digest",
  ]),
};

function parseFlags(command: string, args: readonly string[]): Map<string, string | true> {
  const allowed = ALLOWED_FLAGS[command];
  const out = new Map<string, string | true>();
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token === undefined || !token.startsWith("--")) {
      throw new Error(`Unexpected positional argument: '${token ?? ""}'`);
    }
    const name = token.slice(2);
    if (allowed !== undefined && !allowed.has(name)) {
      throw new Error(`Unknown flag '--${name}' for command '${command}'`);
    }
    const next = args[i + 1];
    if (next !== undefined && !next.startsWith("--")) {
      out.set(name, next);
      i += 1;
    } else {
      out.set(name, true);
    }
  }
  return out;
}

function getStringFlag(flags: Map<string, string | true>, key: string): string | undefined {
  const v = flags.get(key);
  return typeof v === "string" ? v : undefined;
}

function requireStringFlag(flags: Map<string, string | true>, key: string): string {
  const v = getStringFlag(flags, key);
  if (v === undefined || v.length === 0) {
    throw new Error(`Missing required flag --${key}`);
  }
  return v;
}

function hasFailedCandidate(
  results: ReadonlyArray<{ readonly technical_status: string }>,
): boolean {
  return results.some(
    (r) =>
      r.technical_status === "PublicationBlocked" ||
      r.technical_status === "Aborted" ||
      r.technical_status === "InvalidEvidence",
  );
}

async function main(argv: readonly string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (command === undefined || command === "--help" || command === "-h") {
    process.stdout.write(
      [
        "Lynceus v0.1 CLI",
        "Commands:",
        "  init          [--config-dir <dir>] [--state-dir <dir>]",
        "  verify        --repo <path> --rev <rev> (--sarif <file> | --cve <id> | --source <osv|ghsa> (--advisory-file <file> | --advisory-id <id>)) [--advisory-base-url <url>] [--allowed-fix-origin <origin>] [--allow-tier3-guidance] [--config-dir <dir>] [--static-only] [--local-only] [--resume-attempt <id>] [--out-dir <dir>] [--format <json|markdown|sarif>]",
        "  scan-ai       --repo <path> --rev <rev> [--mcp-pins <file>] [--mcp-declarations <file>] [--allow-tier3-guidance] [--config-dir <dir>] [--static-only] [--local-only] [--resume-attempt <id>] [--out-dir <dir>] [--format <json|markdown>]",
        "  verify-bundle --bundle <dir> --trust-policy <file> [--expected-attempt <id>] [--expected-candidate <id>] [--expected-rev <sha>] [--expected-bundle-digest <sha256>]",
        "",
      ].join("\n"),
    );
    return 0;
  }

  if (ALLOWED_FLAGS[command] === undefined) {
    throw new Error(`Unknown command '${command}'. Valid v0.1 commands: init, verify, scan-ai, verify-bundle`);
  }

  const flags = parseFlags(command, rest);
  switch (command) {
    case "init": {
      const addon = loadCoreNapiAddon();
      const policy = new addon.PolicyEngineBridge();
      const configDir = getStringFlag(flags, "config-dir");
      const stateDir = getStringFlag(flags, "state-dir");
      const res = initOperatorEnvironment(policy, {
        ...(configDir !== undefined ? { configDir } : {}),
        ...(stateDir !== undefined ? { stateDir } : {}),
      });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return 0;
    }
    case "verify": {
      const repoPath = requireStringFlag(flags, "repo");
      const rev = requireStringFlag(flags, "rev");
      const sarifPath = getStringFlag(flags, "sarif");
      const cveId = getStringFlag(flags, "cve");
      const advisoryFile = getStringFlag(flags, "advisory-file");
      const advisoryId = getStringFlag(flags, "advisory-id");
      const advisoryBaseUrl = getStringFlag(flags, "advisory-base-url");
      const allowedFixOrigin = getStringFlag(flags, "allowed-fix-origin");
      const resumeAttemptId = getStringFlag(flags, "resume-attempt");
      const sourceRaw = getStringFlag(flags, "source");
      const source =
        sourceRaw === "osv" || sourceRaw === "ghsa" ? sourceRaw : undefined;
      if (sourceRaw !== undefined && source === undefined) {
        throw new Error("--source must be 'osv' or 'ghsa'");
      }
      if (advisoryFile !== undefined && source === undefined) {
        throw new Error("--advisory-file requires --source <osv|ghsa>");
      }
      if (advisoryId !== undefined && source === undefined) {
        throw new Error("--advisory-id requires --source <osv|ghsa>");
      }
      if (advisoryFile !== undefined && advisoryId !== undefined) {
        throw new Error("Pass either --advisory-file or --advisory-id, not both");
      }
      if (source !== undefined && advisoryFile === undefined && advisoryId === undefined && cveId === undefined && sarifPath === undefined) {
        throw new Error(
          `--source '${source}' requires --advisory-file <file> or --advisory-id <id>`,
        );
      }
      const formatRaw = getStringFlag(flags, "format") ?? "json";
      if (formatRaw !== "json" && formatRaw !== "markdown" && formatRaw !== "sarif") {
        throw new Error("--format must be 'json', 'markdown', or 'sarif'");
      }
      const configDir = getStringFlag(flags, "config-dir");
      const outDir = getStringFlag(flags, "out-dir");
      const report = await runVerifyOrScanAiPipeline("verify", {
        repoPath,
        rev,
        ...(configDir !== undefined ? { configDir } : {}),
        ...(sarifPath !== undefined ? { sarifPath } : {}),
        ...(cveId !== undefined ? { cveId } : {}),
        ...(advisoryFile !== undefined ? { advisoryFile } : {}),
        ...(advisoryId !== undefined ? { advisoryId } : {}),
        ...(advisoryBaseUrl !== undefined ? { advisoryBaseUrl } : {}),
        ...(allowedFixOrigin !== undefined ? { allowedFixOrigins: [allowedFixOrigin] } : {}),
        ...(source !== undefined ? { source } : {}),
        ...(resumeAttemptId !== undefined ? { resumeAttemptId } : {}),
        allowTier3Guidance: flags.get("allow-tier3-guidance") === true,
        staticOnly: flags.get("static-only") === true,
        localOnly: flags.get("local-only") === true,
        ...(outDir !== undefined ? { outDir } : {}),
        format: formatRaw,
      });
      process.stdout.write(report.rendered_output);
      return hasFailedCandidate(report.results) ? 2 : 0;
    }
    case "scan-ai": {
      const repoPath = requireStringFlag(flags, "repo");
      const rev = requireStringFlag(flags, "rev");
      const formatRaw = getStringFlag(flags, "format") ?? "json";
      if (formatRaw !== "json" && formatRaw !== "markdown") {
        throw new Error("--format for scan-ai must be 'json' or 'markdown'");
      }
      const configDir = getStringFlag(flags, "config-dir");
      const outDir = getStringFlag(flags, "out-dir");
      const mcpPinsPath = getStringFlag(flags, "mcp-pins");
      const mcpDeclarationsPath = getStringFlag(flags, "mcp-declarations");
      const resumeAttemptId = getStringFlag(flags, "resume-attempt");
      const report = await runVerifyOrScanAiPipeline("scan-ai", {
        repoPath,
        rev,
        ...(configDir !== undefined ? { configDir } : {}),
        ...(outDir !== undefined ? { outDir } : {}),
        ...(mcpPinsPath !== undefined ? { mcpPinsPath } : {}),
        ...(mcpDeclarationsPath !== undefined ? { mcpDeclarationsPath } : {}),
        ...(resumeAttemptId !== undefined ? { resumeAttemptId } : {}),
        allowTier3Guidance: flags.get("allow-tier3-guidance") === true,
        staticOnly: flags.get("static-only") === true,
        localOnly: flags.get("local-only") === true,
        format: formatRaw,
      });
      process.stdout.write(report.rendered_output);
      return hasFailedCandidate(report.results) ? 2 : 0;
    }
    case "verify-bundle": {
      const bundleDir = requireStringFlag(flags, "bundle");
      const trustPolicyPath = requireStringFlag(flags, "trust-policy");
      const expectedAttemptId = getStringFlag(flags, "expected-attempt");
      const expectedCandidateId = getStringFlag(flags, "expected-candidate");
      const expectedRev = getStringFlag(flags, "expected-rev");
      const expectedBundleDigest = getStringFlag(flags, "expected-bundle-digest");
      const outcome = runVerifyBundleCommand({
        bundleDir,
        trustPolicyPath,
        ...(expectedAttemptId !== undefined ? { expectedAttemptId } : {}),
        ...(expectedCandidateId !== undefined ? { expectedCandidateId } : {}),
        ...(expectedRev !== undefined ? { expectedRev } : {}),
        ...(expectedBundleDigest !== undefined ? { expectedBundleDigest } : {}),
      });
      process.stdout.write(`${JSON.stringify(outcome, null, 2)}\n`);
      return outcome.valid ? 0 : 2;
    }
    default:
      throw new Error(`Unknown command '${command}'. Valid v0.1 commands: init, verify, scan-ai, verify-bundle`);
  }
}

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err: unknown) => {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`lynceus error: ${message}\n`);
    process.exitCode = 1;
  });
