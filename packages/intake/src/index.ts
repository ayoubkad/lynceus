// Public surface of `@lynceus/intake`.

export {
  DEFAULT_MAX_SARIF_BYTES,
  SarifLogSchema,
  computeSarifFingerprint,
  loadSarifFile,
  normalizeSarifPath,
  parseAndNormalizeSarif,
  parseStrictIntakeJson,
  readRegularFileNoFollow,
  resolveSarifLevel,
  type NormalizedSarifDocument,
  type NormalizedSarifFinding,
  type SarifLevel,
  type SarifLog,
  type SarifResult,
  type SarifRun,
} from "./sarif.js";

export {
  fetchAuthorizedFixCommit,
  loadLocalAdvisoryFile,
  parseGhsaAdvisory,
  parseOsvAdvisory,
  validateStrictHttpAuthority,
  type AuthorizedIntakeHttpPort,
  type FixCommitFetchOutcome,
  type NormalizedAdvisoryInput,
  type NormalizedAffectedEntry,
} from "./advisory.js";
