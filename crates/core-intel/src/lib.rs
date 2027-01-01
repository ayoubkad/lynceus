//! Immutable Git snapshots, incremental SQLite index, Tree-sitter Python/TypeScript
//! profiles, call graph closure, 7-obligation coverage reporting, deterministic 3-tier CVE
//! target resolution, AST sanitization/grounding, AI-native flow discovery, and MCP
//! `2025-11-25` schema pinning (`docs/Architecture.md` v3.1 §3.2, §4, §5.1).
//!
//! By architectural invariant (§2), `core-intel` performs zero network I/O, downloads zero
//! runtime grammars, and emits candidate facts only — never security verdicts.

pub mod ai_discovery;
pub mod coverage;
pub mod cve_resolution;
pub mod error;
pub mod graph;
pub mod grounding;
pub mod index;
pub mod mcp_pinning;
pub mod profiles;
pub mod sanitizer;
pub mod snapshot;
pub mod summaries;

pub use ai_discovery::{AiFlowRecord, AiNativeDiscovery};
pub use coverage::{
    CoverageBuildInput, IntelCoverageBundle, StaticUnreachabilityCertificate,
    build_coverage_report, build_coverage_report_with_catalog,
};
pub use cve_resolution::{
    AdvisoryTargetInput, FindingCandidate, FixDiffInput, ResolutionTier, ResolvedTarget,
    resolve_cve_targets,
};
pub use error::IntelError;
pub use graph::{
    CallGraph, DataflowSoundness, GraphClosureReport, GraphSymbol, PathWitness,
    evaluate_dataflow_soundness,
};
pub use grounding::{AstGroundingValidator, CitationClaim, GroundingResult};
pub use index::{IncrementalIndex, IndexSnapshot, ResolvedCallEdge, SemanticModuleEntry};
pub use mcp_pinning::{
    ExternalMcpPinStore, ExternalPinKey, MCP_PROTOCOL_VERSION_2025_11_25, McpSchemaPinner,
    McpToolDeclaration, PinCheckResult, PinCheckStatus,
};
pub use profiles::{
    AiPrimitiveKind, AiPrimitiveSite, AnalyzerProfile, DynamicConstructGap, GuardSite,
    InventorySummary, Language, ParsedAssignment, ParsedCall, ParsedControlFlow, ParsedImport,
    ParsedSymbol, SymbolKind, SyntaxSummary, module_id_from_path, parse_file_syntax,
};
pub use sanitizer::{AstSanitizer, SanitizedCodeView, TamperingSignal, TamperingSignalKind};
pub use snapshot::{
    BoundedSlice, OpaqueFileHandle, RepoSession, SnapshotEntryKind, SnapshotGap, SnapshotGapKind,
    SnapshotManifestEntry, SymbolLocation, deterministic_symbol_id,
};
pub use summaries::{
    DeclaredDependency, DependencySummaryCatalog, DependencySummaryEntry, ResolvedDependency,
    is_exact_pinned_version, normalize_package_name, version_matches_constraint,
};
