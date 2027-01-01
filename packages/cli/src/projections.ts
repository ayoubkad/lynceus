// Verified projections & self-contained bundle export
// (docs/Architecture.md v3.1 §1.2, §3.3.6, §8.2, §9.3, C-E, D2, X-15).
//
// Invariants:
// - Verdicts are exported ONLY from `Finalized` attempts after offline re-verification.
// - Markdown text is sanitized exclusively via Rust `sanitizeMarkdownOutput` (X-15).
// - Advisory SARIF preserves original alerts & severity verbatim, attaches metadata under
//   `properties.lynceus`, and NEVER emits `suppressions[]` (C-E / D2).

import fs from "node:fs";
import path from "node:path";
import type { NormalizedSarifDocument } from "@lynceus/intake";
import type { PolicyEngineBridgeHandle } from "./native.js";

export interface ExportedCandidateResult {
  readonly attempt_id: string;
  readonly candidate_id: string;
  readonly source_id: string;
  readonly source_type: string;
  readonly technical_status: "Finalized" | "PublicationBlocked" | "Aborted" | "InvalidEvidence";
  readonly target_resolution: string;
  readonly verdict: string | null;
  readonly subject: string | null;
  readonly decision_rule_id: string | null;
  readonly proof_origin: string | null;
  readonly advisory: boolean | null;
  readonly review_required: boolean;
  readonly coverage_status: string | null;
  readonly caveats: readonly Record<string, unknown>[];
  readonly uncertainty_reasons: readonly Record<string, unknown>[];
  readonly remediation: readonly Record<string, unknown>[];
  readonly bundle_digest: string | null;
  readonly bundle_dir: string | null;
  readonly summary_text?: string;
  readonly error_reason?: string;
}

/**
 * Exports a self-contained offline-verifiable bundle directory containing `manifest.json`,
 * `seal.json`, and every referenced CAS blob under `objects/sha256/<shard>/<digest>`.
 */
export function exportVerifiedBundleDirectory(
  casRoot: string,
  outDir: string,
  attemptId: string,
  manifestJson: string,
  sealJson: string,
): string {
  const bundleDir = path.join(outDir, "bundles", attemptId);
  const objectsDir = path.join(bundleDir, "objects", "sha256");
  fs.mkdirSync(objectsDir, { recursive: true });

  const manifestObj = JSON.parse(manifestJson) as {
    artifacts?: ReadonlyArray<{ digest: string; length: number }>;
  };
  for (const art of manifestObj.artifacts ?? []) {
    const shard = art.digest.slice(0, 2);
    const src = path.join(casRoot, shard, art.digest);
    const dstDir = path.join(objectsDir, shard);
    const dst = path.join(dstDir, art.digest);
    fs.mkdirSync(dstDir, { recursive: true });
    if (!fs.existsSync(dst)) {
      fs.copyFileSync(src, dst);
    }
  }
  fs.writeFileSync(path.join(bundleDir, "manifest.json"), manifestJson, "utf8");
  fs.writeFileSync(path.join(bundleDir, "seal.json"), sealJson, "utf8");
  return bundleDir;
}

/** Renders a sanitized Markdown projection using Rust `sanitizeMarkdownOutput` (X-15). */
export function renderSanitizedMarkdown(
  policy: PolicyEngineBridgeHandle,
  results: readonly ExportedCandidateResult[],
  allowedHosts: readonly string[],
): string {
  const clean = (text: string): string => {
    const raw = policy.sanitizeMarkdownOutput(text, [...allowedHosts], 4096);
    const parsed = JSON.parse(raw) as { text: string };
    return parsed.text;
  };
  const lines: string[] = [
    "# Lynceus Verification Report",
    "",
    "| Attempt | Source | Technical Status | Verdict | Proof Origin | Review Required | Bundle Digest |",
    "|---|---|---|---|---|---|---|",
  ];
  for (const r of results) {
    lines.push(
      `| ${clean(r.attempt_id)} | ${clean(r.source_id)} | ${clean(r.technical_status)} | ${clean(r.verdict ?? "none")} | ${clean(r.proof_origin ?? "none")} | ${r.review_required ? "true" : "false"} | ${clean(r.bundle_digest ?? "none")} |`,
    );
  }
  lines.push("");
  for (const r of results) {
    lines.push(`## ${clean(r.source_id)} (\`${clean(r.attempt_id)}\`)`);
    lines.push("");
    lines.push(`- **Technical status:** ${clean(r.technical_status)}`);
    lines.push(`- **Verdict:** ${clean(r.verdict ?? "none")} (advisory=${String(r.advisory ?? false)})`);
    lines.push(`- **Rule:** ${clean(r.decision_rule_id ?? "none")}`);
    if (r.summary_text !== undefined && r.summary_text.length > 0) {
      lines.push(`- **Summary:** ${clean(r.summary_text)}`);
    }
    lines.push(`- **Coverage:** ${clean(r.coverage_status ?? "unknown")}`);
    lines.push(`- **Review required:** ${String(r.review_required)}`);
    lines.push(`- **Caveats:** ${r.caveats.length}`);
    for (const c of r.caveats) {
      lines.push(`  - ${clean(String(c["code"] ?? ""))}: ${clean(String(c["detail"] ?? ""))}`);
    }
    lines.push(`- **Remediation entries:** ${r.remediation.length}`);
    for (const rem of r.remediation) {
      const tierVal = rem["tier"];
      if (tierVal === 1) {
        const pkg = clean(String(rem["package"] ?? ""));
        const inst = clean(String(rem["installed"] ?? ""));
        const range = clean(String(rem["fixed_range"] ?? ""));
        const fixedVer =
          typeof rem["fixed_version"] === "string" ? clean(rem["fixed_version"]) : "unspecified";
        lines.push(
          `  - Tier 1 (deterministic upgrade): ${pkg} ${inst} -> ${fixedVer} (${range})`,
        );
      } else if (tierVal === 3) {
        const ref = clean(String(rem["guidance_ref"] ?? ""));
        lines.push(`  - Tier 3 (Non vérifié, revue requise): unverified=true ref=${ref}`);
      } else {
        lines.push(`  - Tier ${clean(String(tierVal ?? ""))}: ${clean(JSON.stringify(rem))}`);
      }
    }
    lines.push("");
  }
  return `${lines.join("\n")}\n`;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Produces an advisory-only SARIF 2.1.0 projection (§8.2, C-E, D2, A-08):
 * - Preserves all original run metadata, results, rule IDs, messages, locations,
 *   pre-existing `properties`, pre-existing `suppressions[]`, and severity VERBATIM.
 * - Merges Lynceus metadata strictly under `result.properties.lynceus`.
 * - NEVER emits any new `suppressions[]` or modifies user decisions.
 */
export function renderAdvisorySarif(
  sourceSarif: NormalizedSarifDocument,
  resultsByKey: ReadonlyMap<string, ExportedCandidateResult>,
): Record<string, unknown> {
  const runs = sourceSarif.raw_log.runs.map((run, runIndex) => {
    const newResults = run.results.map((result, resultIndex) => {
      const key = `${runIndex}:${resultIndex}`;
      const matched = resultsByKey.get(key);
      // Preserve every pre-existing field verbatim (including user-supplied suppressions[] and properties).
      const cloned: Record<string, unknown> = { ...result };
      if (matched !== undefined && matched.technical_status === "Finalized") {
        const existingProps = isPlainRecord(result["properties"]) ? result["properties"] : {};
        cloned["properties"] = {
          ...existingProps,
          lynceus: {
            attempt_id: matched.attempt_id,
            candidate_id: matched.candidate_id,
            bundle_digest: matched.bundle_digest,
            technical_status: matched.technical_status,
            verdict: matched.verdict,
            advisory: matched.advisory,
            proof_origin: matched.proof_origin,
            decision_rule_id: matched.decision_rule_id,
            review_required: matched.review_required,
            caveats: matched.caveats,
          },
        };
      }
      return cloned;
    });
    return {
      ...run,
      results: newResults,
    };
  });

  return {
    ...sourceSarif.raw_log,
    version: "2.1.0",
    $schema:
      sourceSarif.raw_log.$schema ??
      "https://json.schemastore.org/sarif-2.1.0.json",
    runs,
  };
}
