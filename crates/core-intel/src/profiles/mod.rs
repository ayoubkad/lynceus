//! Versioned Tree-sitter P0 language profiles (`docs/Architecture.md` v3.1 §4.3).
//!
//! All grammars are statically linked (`tree-sitter-python`, `tree-sitter-typescript`) with
//! zero runtime downloads (`--local-only`).

use std::collections::BTreeMap;

use core_policy::{JcsValue, Sha256Digest, sha256_digest, to_jcs_bytes};

use crate::error::IntelError;

pub mod python;
pub mod typescript;

/// Parser crate version used in syntax cache keys (§4.3).
pub const PARSER_VERSION: &str = "tree-sitter-0.26.13";
/// Query/extractor rules version used in syntax cache keys (§4.3).
pub const QUERY_VERSION: &str = "lynceus-extract-1";

/// Supported P0 source languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Language {
    /// Python source (`.py`).
    Python,
    /// TypeScript source (`.ts`, `.mts`, `.cts`).
    TypeScript,
    /// TypeScript JSX source (`.tsx`).
    Tsx,
}

impl Language {
    /// Determines language from a repository-relative path extension.
    pub fn from_path(path: &str) -> Option<Self> {
        if path.ends_with(".py") {
            Some(Self::Python)
        } else if path.ends_with(".tsx") {
            Some(Self::Tsx)
        } else if path.ends_with(".ts") || path.ends_with(".mts") || path.ends_with(".cts") {
            Some(Self::TypeScript)
        } else {
            None
        }
    }

    /// Canonical lowercase label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
        }
    }

    /// Pinned grammar crate version.
    pub const fn grammar_version(self) -> &'static str {
        match self {
            Self::Python => "tree-sitter-python-0.25.0",
            Self::TypeScript | Self::Tsx => "tree-sitter-typescript-0.23.2",
        }
    }
}

/// Versioned analyzer profile descriptor emitted into `CoverageReport.analyzers[]` (§4.3–§4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzerProfile {
    /// Analyzer identifier.
    pub id: String,
    /// Profile semantic version.
    pub version: String,
    /// Target language.
    pub language: Language,
    /// Pinned grammar crate version.
    pub grammar_version: String,
    /// Pinned parser version.
    pub parser_version: String,
    /// Extractor/query rules version.
    pub query_version: String,
    /// Supported syntactic constructs.
    pub supported_constructs: Vec<String>,
    /// Canonical SHA-256 over profile fields and supported constructs.
    pub rules_digest: Sha256Digest,
}

impl AnalyzerProfile {
    /// Builds the P0 Python profile descriptor.
    pub fn python_p0() -> Self {
        Self::build(
            "lynceus-python-p0",
            "0.1.0",
            Language::Python,
            vec![
                "assignments_and_reassignments",
                "class_and_function_defs",
                "decorators_and_routes",
                "direct_calls",
                "dynamic_construct_gaps",
                "imports_and_from_imports",
                "mcp_tool_decorators",
                "try_except_and_early_returns",
            ],
        )
    }

    /// Builds the P0 TypeScript/TSX profile descriptor.
    pub fn typescript_p0(language: Language) -> Self {
        let id = if language == Language::Tsx {
            "lynceus-tsx-p0"
        } else {
            "lynceus-typescript-p0"
        };
        Self::build(
            id,
            "0.1.0",
            language,
            vec![
                "assignments_and_reassignments",
                "direct_calls",
                "dynamic_construct_gaps",
                "es_imports_and_exports",
                "functions_classes_arrows",
                "mcp_tool_registrations",
                "require_calls",
                "routes_and_cli_entries",
                "try_catch_and_early_returns",
            ],
        )
    }

    fn build(id: &str, version: &str, language: Language, constructs: Vec<&str>) -> Self {
        let mut supported_constructs: Vec<String> =
            constructs.into_iter().map(str::to_owned).collect();
        supported_constructs.sort();
        let mut map = BTreeMap::new();
        map.insert("id".to_owned(), JcsValue::String(id.to_owned()));
        map.insert("version".to_owned(), JcsValue::String(version.to_owned()));
        map.insert(
            "language".to_owned(),
            JcsValue::String(language.as_str().to_owned()),
        );
        map.insert(
            "grammar_version".to_owned(),
            JcsValue::String(language.grammar_version().to_owned()),
        );
        map.insert(
            "parser_version".to_owned(),
            JcsValue::String(PARSER_VERSION.to_owned()),
        );
        map.insert(
            "query_version".to_owned(),
            JcsValue::String(QUERY_VERSION.to_owned()),
        );
        map.insert(
            "supported_constructs".to_owned(),
            JcsValue::Array(
                supported_constructs
                    .iter()
                    .map(|c| JcsValue::String(c.clone()))
                    .collect(),
            ),
        );
        let rules_digest = sha256_digest(&to_jcs_bytes(&JcsValue::Object(map)));
        Self {
            id: id.to_owned(),
            version: version.to_owned(),
            language,
            grammar_version: language.grammar_version().to_owned(),
            parser_version: PARSER_VERSION.to_owned(),
            query_version: QUERY_VERSION.to_owned(),
            supported_constructs,
            rules_digest,
        }
    }
}

/// Kind of extracted AST symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SymbolKind {
    /// Module-level synthetic container.
    Module,
    /// Class definition.
    Class,
    /// Function definition.
    Function,
    /// Method inside a class.
    Method,
    /// Arrow or function expression bound to a variable/export.
    ArrowFunction,
}

impl SymbolKind {
    /// Canonical string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::Class => "class",
            Self::Function => "function",
            Self::Method => "method",
            Self::ArrowFunction => "arrow_function",
        }
    }

    /// Parses canonical string representation.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "module" => Some(Self::Module),
            "class" => Some(Self::Class),
            "function" => Some(Self::Function),
            "method" => Some(Self::Method),
            "arrow_function" => Some(Self::ArrowFunction),
            _ => None,
        }
    }
}

/// Extracted symbol definition with exact 1-indexed line/column spans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSymbol {
    /// Short local symbol name.
    pub name: String,
    /// Module-qualified symbol name (e.g. `app.routes.handle_upload`).
    pub qualified_name: String,
    /// Symbol kind.
    pub kind: SymbolKind,
    /// First 1-indexed line number.
    pub start_line: usize,
    /// First 1-indexed column number.
    pub start_col: usize,
    /// Last 1-indexed line number.
    pub end_line: usize,
    /// Last 1-indexed column number.
    pub end_col: usize,
    /// Whether the symbol is exported/public.
    pub exported: bool,
    /// Whether the symbol is a detected entrypoint.
    pub is_entrypoint: bool,
    /// Kind of entrypoint if `is_entrypoint` is `true`.
    pub entrypoint_kind: Option<String>,
    /// Whether the symbol registers or decorates an MCP tool.
    pub is_mcp_tool: bool,
    /// Declared MCP tool name if detected.
    pub mcp_tool_name: Option<String>,
    /// Decorators attached to the symbol (Python).
    pub decorators: Vec<String>,
    /// SHA-256 digest of the normalized function/class body text (for Tier 2 fix diffs).
    pub body_digest: Sha256Digest,
}

/// Extracted import, `require`, or ES re-export statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedImport {
    /// Module specifier as written in source.
    pub raw_module: String,
    /// Imported symbol names (`*` for wildcard/namespace).
    pub imported_names: Vec<String>,
    /// Optional local alias bound to the import (or namespace alias for `export * as ns from`).
    pub local_alias: Option<String>,
    /// Re-export bindings `(source_name, exported_name)` for `export ... from` statements.
    /// Empty for regular imports.
    pub reexports: Vec<(String, String)>,
    /// 1-indexed source line number.
    pub line: usize,
    /// `true` for dynamic `import(expr)`, non-literal `require(expr)`, `importlib`, `__import__`.
    pub is_dynamic: bool,
}

/// Extracted call expression site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCall {
    /// Qualified name of enclosing caller symbol (or module name for top-level).
    pub caller_symbol: String,
    /// Raw callee expression text (e.g. `helper`, `svc.process`, `handlers[k]`).
    pub callee_expr: String,
    /// 1-indexed source line number.
    pub line: usize,
    /// `true` for indirect, computed/bracket, or dynamic calls.
    pub is_indirect_or_dynamic: bool,
    /// Optional explanation when `is_indirect_or_dynamic` is `true`.
    pub reason: Option<String>,
}

/// Local variable assignment, reassignment, aliasing, or shared mutable write (§4.4 Obligation 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAssignment {
    /// Enclosing symbol qualified name.
    pub scope_symbol: String,
    /// Target identifier or attribute expression.
    pub target_var: String,
    /// Right-hand expression text (bounded).
    pub value_expr: String,
    /// 1-indexed line number.
    pub line: usize,
    /// `true` when `target_var` was previously assigned in the same scope.
    pub is_reassignment: bool,
    /// `true` when RHS is a plain identifier reference (aliasing another variable).
    pub is_alias: bool,
    /// `true` when mutating attribute/subscript/global shared state.
    pub is_shared_mutable: bool,
}

/// Guard/check site inside a function for dominance analysis (§4.4 Obligation 7, §7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardSite {
    /// Guard call or predicate name.
    pub name: String,
    /// Identifier passed to or inspected by the guard, if statically recoverable.
    pub guarded_var: Option<String>,
    /// 1-indexed line number.
    pub line: usize,
    /// Whether the guard branch appears to terminate early (`return` / `raise` / `throw`).
    pub terminates_on_fail: bool,
}

/// Per-function control-flow summary for Obligation 7 soundness checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedControlFlow {
    /// Enclosing symbol qualified name.
    pub scope_symbol: String,
    /// Whether early `return` exists inside conditional branches.
    pub has_early_return: bool,
    /// Whether `try`/`except`/`catch` or `raise`/`throw` exists.
    pub has_exception_branch: bool,
    /// Whether an `if` branch skips the remaining body without calling a guard.
    pub has_unconditional_bypass_branch: bool,
    /// Detected guard sites inside this scope.
    pub guards: Vec<GuardSite>,
}

/// Unresolved dynamic construct or opaque site surfaced as a coverage gap (§4.3–§4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicConstructGap {
    /// Deterministic site identifier (`<logical_path>:<line>:<kind>`).
    pub site_id: String,
    /// Construct kind (e.g. `dynamic_import`, `eval`, `computed_call`, `getattr`).
    pub kind: String,
    /// 1-indexed line number.
    pub line: usize,
    /// Explanation of why resolution is incomplete/conservative.
    pub detail: String,
}

/// AI-native flow primitive category (§4.2, `scan-ai`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AiPrimitiveKind {
    /// Untrusted external input (`UNTRUSTED_SOURCE`).
    UntrustedSource,
    /// Model invocation (`LLM_CALL`).
    LlmCall,
    /// Vector database / RAG retrieval (`RETRIEVER`).
    Retriever,
    /// Sensitive tool/command/SQL/FS/SSRF sink (`TOOL_SINK`).
    ToolSink,
}

impl AiPrimitiveKind {
    /// Normative §4.2 category name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UntrustedSource => "UNTRUSTED_SOURCE",
            Self::LlmCall => "LLM_CALL",
            Self::Retriever => "RETRIEVER",
            Self::ToolSink => "TOOL_SINK",
        }
    }

    /// Parses normative §4.2 category name.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "UNTRUSTED_SOURCE" => Some(Self::UntrustedSource),
            "LLM_CALL" => Some(Self::LlmCall),
            "RETRIEVER" => Some(Self::Retriever),
            "TOOL_SINK" => Some(Self::ToolSink),
            _ => None,
        }
    }
}

/// Single AI-native flow primitive detected statically in source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiPrimitiveSite {
    /// Primitive category.
    pub kind: AiPrimitiveKind,
    /// Enclosing symbol qualified name.
    pub scope_symbol: String,
    /// Matched call/expression text.
    pub expr: String,
    /// 1-indexed source line number.
    pub line: usize,
    /// 1-indexed source column number.
    pub col: usize,
}

/// Complete syntax-level extraction summary cached per `(file_sha256, language, versions)` (§4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxSummary {
    /// Source language.
    pub language: Language,
    /// Whether Tree-sitter reported any syntax `ERROR` / `MISSING` nodes.
    pub has_syntax_errors: bool,
    /// Extracted symbols sorted deterministically.
    pub symbols: Vec<ParsedSymbol>,
    /// Extracted imports sorted deterministically.
    pub imports: Vec<ParsedImport>,
    /// Extracted calls sorted deterministically.
    pub calls: Vec<ParsedCall>,
    /// Extracted assignments/reassignments sorted deterministically.
    pub assignments: Vec<ParsedAssignment>,
    /// Per-scope control-flow summaries sorted deterministically.
    pub control_flow: Vec<ParsedControlFlow>,
    /// Dynamic/unresolved constructs sorted deterministically.
    pub dynamic_gaps: Vec<DynamicConstructGap>,
    /// AI-native flow primitives sorted deterministically.
    pub ai_primitives: Vec<AiPrimitiveSite>,
}

/// Repository-level inventory metadata extracted from manifest/lock/config files (§4.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InventorySummary {
    /// Detected Python metadata/lockfile paths.
    pub python_manifests: Vec<String>,
    /// Detected TypeScript/Node metadata/lockfile paths.
    pub ts_manifests: Vec<String>,
    /// Detected `tsconfig.json` files and their alias/include configurations.
    pub tsconfig_files: Vec<String>,
    /// Declared path aliases extracted from `tsconfig.json` (`paths` entries).
    pub unresolved_tsconfig_aliases: Vec<String>,
    /// Detected native binary extensions (`.so`, `.pyd`, `.node`).
    pub native_extensions: Vec<String>,
    /// Declared package dependencies parsed from manifests/lockfiles.
    pub declared_dependencies: Vec<String>,
    /// Structured declared dependencies extracted from manifests (`package.json`, `pyproject.toml`, `requirements*.txt`).
    pub declared_dep_records: Vec<crate::summaries::DeclaredDependency>,
    /// Exact pinned dependencies parsed from lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `Pipfile.lock`, `uv.lock`, `poetry.lock`).
    pub resolved_dependencies: Vec<crate::summaries::ResolvedDependency>,
    /// CLI bin entry names declared in `package.json`.
    pub declared_cli_bins: Vec<String>,
    /// Unparseable or unreadable manifest/tsconfig gaps requiring fail-closed coverage.
    pub manifest_gaps: Vec<String>,
    /// JavaScript files (`.js`/`.mjs`/`.cjs`/`.jsx`) present in snapshot but not indexed by P0 TS profile.
    pub unindexed_js_files: Vec<String>,
    /// Canonical SHA-256 over configuration files influencing semantic resolution.
    pub config_digest: String,
    /// Canonical SHA-256 over dependency versions/summaries influencing resolution.
    pub dependencies_digest: String,
}

/// Parses a single source file using the pinned Tree-sitter P0 grammar for `language`.
pub fn parse_file_syntax(
    logical_path: &str,
    language: Language,
    source: &[u8],
) -> Result<SyntaxSummary, IntelError> {
    let mut summary = match language {
        Language::Python => python::extract_python(logical_path, source)?,
        Language::TypeScript => typescript::extract_typescript(logical_path, source, false)?,
        Language::Tsx => typescript::extract_typescript(logical_path, source, true)?,
    };
    normalize_syntax_summary(&mut summary);
    Ok(summary)
}

/// Computes canonical module identifier from repository-relative logical path.
pub fn module_id_from_path(logical_path: &str) -> String {
    let stripped = logical_path
        .strip_suffix(".py")
        .or_else(|| logical_path.strip_suffix(".tsx"))
        .or_else(|| logical_path.strip_suffix(".mts"))
        .or_else(|| logical_path.strip_suffix(".cts"))
        .or_else(|| logical_path.strip_suffix(".ts"))
        .unwrap_or(logical_path);
    let stripped = stripped
        .strip_suffix("/__init__")
        .or_else(|| stripped.strip_suffix("/index"))
        .unwrap_or(stripped);
    stripped.replace('/', ".")
}

pub(crate) fn normalize_syntax_summary(summary: &mut SyntaxSummary) {
    summary.symbols.sort_by(|a, b| {
        a.qualified_name
            .cmp(&b.qualified_name)
            .then_with(|| a.start_line.cmp(&b.start_line))
            .then_with(|| a.start_col.cmp(&b.start_col))
    });
    for sym in &mut summary.symbols {
        sym.decorators.sort();
        sym.decorators.dedup();
    }
    summary.imports.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.raw_module.cmp(&b.raw_module))
            .then_with(|| a.imported_names.cmp(&b.imported_names))
            .then_with(|| a.reexports.cmp(&b.reexports))
    });
    for imp in &mut summary.imports {
        imp.reexports.sort();
        imp.reexports.dedup();
    }
    summary.calls.sort_by(|a, b| {
        a.caller_symbol
            .cmp(&b.caller_symbol)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.callee_expr.cmp(&b.callee_expr))
    });
    summary.assignments.sort_by(|a, b| {
        a.scope_symbol
            .cmp(&b.scope_symbol)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.target_var.cmp(&b.target_var))
    });
    summary
        .control_flow
        .sort_by(|a, b| a.scope_symbol.cmp(&b.scope_symbol));
    for cf in &mut summary.control_flow {
        cf.guards
            .sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.name.cmp(&b.name)));
    }
    summary.dynamic_gaps.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.site_id.cmp(&b.site_id))
    });
    summary.ai_primitives.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.col.cmp(&b.col))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.scope_symbol.cmp(&b.scope_symbol))
            .then_with(|| a.expr.cmp(&b.expr))
    });
}

pub(crate) fn node_text<'a>(node: tree_sitter::Node<'_>, source: &'a [u8]) -> &'a str {
    node.utf8_text(source).unwrap_or("")
}

pub(crate) fn bounded_expr(text: &str) -> String {
    const LIMIT: usize = 120;
    let trimmed = text.trim();
    if trimmed.len() <= LIMIT {
        trimmed.to_owned()
    } else {
        let mut end = LIMIT;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        trimmed[..end].to_owned()
    }
}

pub(crate) fn normalized_body_digest(text: &str) -> Sha256Digest {
    let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
    sha256_digest(normalized.as_bytes())
}

pub(crate) fn classify_ai_primitive(expr_lower: &str) -> Option<AiPrimitiveKind> {
    if matches_any(
        expr_lower,
        &[
            "request.json",
            "request.args",
            "request.form",
            "request.data",
            "request.get_json",
            "request.query_params",
            "req.body",
            "req.query",
            "req.params",
            "webhook_body",
            "untrusted_input",
            "user_prompt",
            "external_doc",
            "read_external",
        ],
    ) {
        return Some(AiPrimitiveKind::UntrustedSource);
    }
    if matches_any(
        expr_lower,
        &[
            "openai",
            "anthropic",
            "genai",
            "generate_content",
            "chat.completions",
            "messages.create",
            "llm.invoke",
            "chain.invoke",
            "ollama",
            "litellm",
            "chatopenai",
            "chatanthropic",
        ],
    ) {
        return Some(AiPrimitiveKind::LlmCall);
    }
    if matches_any(
        expr_lower,
        &[
            "chroma",
            "qdrant",
            "pinecone",
            "pgvector",
            "retriever",
            "similarity_search",
            "vector_store",
            "vectorstore",
            "query_collection",
        ],
    ) {
        return Some(AiPrimitiveKind::Retriever);
    }
    if matches_any(
        expr_lower,
        &[
            "subprocess.",
            "os.system",
            "os.popen",
            "child_process",
            "execsync",
            "spawnsync",
            "execfile",
            "cursor.execute",
            "db.execute",
            "db.query",
            "fs.writefile",
            "writefilesync",
            "requests.get",
            "requests.post",
            "httpx.get",
            "httpx.post",
            "axios.",
            "fetch(",
            "shutil.rmtree",
        ],
    ) || expr_lower == "fetch"
        || expr_lower == "exec"
        || expr_lower == "spawn"
    {
        return Some(AiPrimitiveKind::ToolSink);
    }
    None
}

pub(crate) fn is_guard_call_name(callee_lower: &str) -> bool {
    matches_any(
        callee_lower,
        &[
            "validate",
            "sanitize",
            "authorize",
            "check_auth",
            "check_permission",
            "is_allowed",
            "is_valid",
            "verify_",
            "escape",
            "allowlist",
            "guard",
            "assert_",
        ],
    )
}

pub(crate) fn matches_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}
