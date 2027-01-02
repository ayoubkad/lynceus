// Strongly typed loader for the real compiled `crates/core-napi/lynceus_core_napi.node`
// binary (docs/Architecture.md v3.1 §2, §3.1–§3.2). ZERO JS-stub fallback.

import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface RepoSessionBridgeHandle {
  readonly sessionId: string;
  readonly repoId: string;
  readonly repoRevision: string;
  readonly baseTreeDigest: string;
  readBoundedSlice(logicalPath: string, startLine: number, endLine: number, maxBytes: number): string;
  indexAndAnalyze(stateRoot: string, summariesDigestHex: string): string;
  getSanitizedView(logicalPath: string, startLine: number, endLine: number, maxBytes: number): string;
  pinMcpTool(pinStorePath: string, rawDeclarationJson: string): string;
  verifySymbolGrounding(
    revisionHex: string,
    symbolId: string,
    startLine: number,
    endLine: number,
    candidatePathSymbolIds: string[],
    isMitigationClaim: boolean,
    trackedVar: string | null | undefined,
    trackedTaintedVars: string[],
  ): string;
  listManifestEntries(): string;
  getIndexInventory(): string;
  resolveCveTargets(advisoryJson: string): string;
  discoverAiFlows(): string;
  evaluateStaticCoverage(inputJson: string): string;
  lookupSymbolLocation(symbolId: string): string;
  close(): void;
}

export interface PolicyEngineBridgeHandle {
  redactSecrets(rawUtf8: string, isFixDiff: boolean): string;
  sanitizeMarkdownOutput(input: string, allowedHosts: string[], maxBytes: number): string;
  sanitizeLogOutput(input: string, maxBytes: number): string;
  initBudget(maxSteps: number, maxTokens: number, deadlineMs: number, closingSteps: number): boolean;
  checkBudgetStep(requestTokens: number, nowMs: number): string;
  reserveBudgetTokens(bound: number, nowMs: number): string;
  settleBudgetTokens(ticketId: string, attestedTokens: number | null | undefined): string;
  consumeClosingStep(): string;
  issueCapabilityGrant(grantJson: string): boolean;
  issueToolCapability(grantJson: string): boolean;
  revokeCapabilityGrant(grantId: string): boolean;
  authorizeToolCapability(
    grantId: string,
    role: string,
    sessionId: string,
    attemptId: string,
    revisionHex: string,
    operation: string,
    requestedLimit: number,
    nowMs: number,
  ): boolean;
  issueSingleUseNetworkAuth(authJson: string): boolean;
  authorizeSingleUseNetwork(
    operation: string,
    destination: string,
    method: string,
    sessionId: string,
    payloadDigestHex: string,
    nonce: string,
    nowMs: number,
    localOnly: boolean,
  ): boolean;
  verifyBundleOffline(
    bundleJson: string,
    sealJson: string,
    trustPolicyJson: string,
    artifactsRoot: string,
    expectedAttemptId: string,
    expectedCandidateId: string | null | undefined,
    expectedRevision: string | null | undefined,
    expectedBundleDigestHex: string | null | undefined,
  ): string;
  canonicalJcsSha256(rawJson: string): string;
  verifyLedgerReady(ledgerPath: string): boolean;
  verifyCasArtifact(casRoot: string, digestHex: string, expectedLen: number): boolean;
  builtinSummariesDigest(): string;
  initOperatorKey(keyPath: string, keyId: string): string;
  loadOperatorPublicKey(keyPath: string, keyId: string): string;
  createAttempt(ledgerPath: string, attemptId: string, maxSealRetries: number): string;
  loadAttemptState(ledgerPath: string, attemptId: string): string;
  submitTransition(ledgerPath: string, envelopeJson: string, guardsJson: string): string;
  putAndLinkArtifact(requestJson: string): string;
  abortAttempt(ledgerPath: string, attemptId: string, reason: string): string;
  blockPublication(ledgerPath: string, attemptId: string, reason: string): string;
  evaluateDecision(
    inputJson: string,
    ledgerPath?: string | null,
    casRoot?: string | null,
  ): string;
  sealAndPublish(requestJson: string): string;
  loadSealedBundle(ledgerPath: string, casRoot: string, attemptId: string): string;
  recoverAttempt(requestJson: string): string;
  registerSandboxContainer(
    ledgerPath: string,
    attemptId: string,
    containerId: string,
    purpose: string,
    createdAtMs: number,
  ): boolean;
  listActiveSandboxContainers(ledgerPath: string): string;
}

export interface SandboxBridgeHandle {
  bindSession(session: RepoSessionBridgeHandle): void;
  defaultCanaryArgv(): string;
  circuitBreakerStatus(): string;
  validateContainerSpecJson(specJson: string): boolean;
  validateAndApplyPatchPreview(requestJson: string): string;
  computeTestCommandDigest(argvJson: string): string;
  probeDockerDaemon(nowMs: number): string;
  runIsolationCanary(requestJson: string): string;
  runSandboxCheck(requestJson: string): string;
  reconcileAbandonedContainers(
    ledgerPath: string,
    nowMs: number,
    dockerSocket?: string | null,
  ): string;
}

export interface NativeAddon {
  readonly RepoSessionBridge: {
    openTrustedRepo(repoRoot: string, revision: string, snapshotRoot: string): RepoSessionBridgeHandle;
  };
  readonly PolicyEngineBridge: new () => PolicyEngineBridgeHandle;
  readonly SandboxBridge: new (failureThreshold: number, cooldownMs: number) => SandboxBridgeHandle;
}

let cachedAddon: NativeAddon | null = null;

function resolveNativeAddonPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  // packages/cli/dist -> repoRoot/crates/core-napi/lynceus_core_napi.node
  return path.resolve(here, "..", "..", "..", "crates", "core-napi", "lynceus_core_napi.node");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

/**
 * Loads and validates the real compiled `core-napi` `.node` addon.
 * Fails loudly if the native binary is missing or malformed (zero JS stub fallback).
 */
export function loadCoreNapiAddon(explicitPath?: string): NativeAddon {
  if (explicitPath === undefined && cachedAddon !== null) {
    return cachedAddon;
  }
  const addonPath = explicitPath ?? resolveNativeAddonPath();
  const req = createRequire(import.meta.url);
  const loaded: unknown = req(addonPath);
  if (!isRecord(loaded)) {
    throw new Error(`Native addon at '${addonPath}' did not export an object`);
  }
  const repoCtor = loaded["RepoSessionBridge"];
  const policyCtor = loaded["PolicyEngineBridge"];
  const sandboxCtor = loaded["SandboxBridge"];
  if (
    (typeof repoCtor !== "function" && typeof repoCtor !== "object") ||
    repoCtor === null ||
    typeof (repoCtor as Record<string, unknown>)["openTrustedRepo"] !== "function" ||
    typeof policyCtor !== "function" ||
    typeof sandboxCtor !== "function"
  ) {
    throw new Error(
      `Native addon at '${addonPath}' is missing required exports (RepoSessionBridge, PolicyEngineBridge, SandboxBridge)`,
    );
  }
  const validated = loaded as unknown as NativeAddon;
  if (explicitPath === undefined) {
    cachedAddon = validated;
  }
  return validated;
}
