// Public surface of `@lynceus/cli`.

export {
  assertOutsideGitRepo,
  defaultConfigDir,
  defaultStateDir,
  initOperatorEnvironment,
  loadOperatorConfig,
  OperatorConfigSchema,
  TrustPolicyFileSchema,
  type InitResult,
  type OperatorConfig,
  type TrustPolicyFile,
} from "./config.js";

export {
  createAuthorizedIntakeHttpPort,
  IntakeFetchError,
  validateIntakeDestinationUrl,
  type AuthorizedIntakeHttpPortOptions,
} from "./intake-http.js";

export {
  loadCoreNapiAddon,
  type NativeAddon,
  type PolicyEngineBridgeHandle,
  type RepoSessionBridgeHandle,
  type SandboxBridgeHandle,
} from "./native.js";

export {
  runVerifyBundleCommand,
  runVerifyOrScanAiPipeline,
  type PipelineReport,
  type PipelineVerifyOptions,
  type VerifyBundleCommandOptions,
  type VerifyBundleOutcome,
} from "./pipeline.js";

export {
  exportVerifiedBundleDirectory,
  renderAdvisorySarif,
  renderSanitizedMarkdown,
  type ExportedCandidateResult,
} from "./projections.js";
