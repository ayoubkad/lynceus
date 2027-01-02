// Public surface of `@lynceus/cli`.

export {
  assertModelsAllowedUnderLocalOnly,
  assertOutsideGitRepo,
  DEFAULT_MODEL_BUDGETS,
  defaultConfigDir,
  defaultStateDir,
  initOperatorEnvironment,
  loadOperatorConfig,
  LocalOnlyViolationError,
  ModelBudgetsSchema,
  ModelEndpointUrlSchema,
  ModelProviderSchema,
  ModelRoleProfileSchema,
  ModelsConfigSchema,
  OperatorConfigSchema,
  parseNumericSandboxUser,
  resolveModelsConfigToProvider,
  SandboxConfigSchema,
  TrustPolicyFileSchema,
  type ConfigModelProvider,
  type InitResult,
  type ModelBudgetsConfig,
  type ModelRoleProfile,
  type ModelsConfig,
  type OperatorConfig,
  type ResolvedModelsRouting,
  type SandboxConfig,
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
