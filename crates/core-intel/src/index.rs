//! Incremental content-addressed per-repository SQLite index (`docs/Architecture.md` v3.1
//! §4.3, A4, X-10).
//!
//! Uses a two-level cache key:
//! - Syntax key: `(file_sha256, language, grammar_version, parser_version, query_version)`.
//! - Semantic key: `(module_id, logical_path, syntax_key, config_digest, summaries_digest, dependencies_digest)`.
//!
//! File renames reuse syntax cache entries while forcing semantic re-resolution. Dependent
//! modules are invalidated to a fixed point. `index.sqlite` is strictly reconstructible:
//! corruption or schema mismatch triggers a clean rebuild from the frozen `RepoSession`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use core_policy::{
    JcsValue, SafeJsonInt, Sha256Digest, parse_strict_json, sha256_digest, to_jcs_bytes,
};
use rusqlite::{Connection, params};

use crate::error::IntelError;
use crate::profiles::{
    AiPrimitiveKind, AiPrimitiveSite, AnalyzerProfile, DynamicConstructGap, GuardSite,
    InventorySummary, Language, PARSER_VERSION, ParsedAssignment, ParsedCall, ParsedControlFlow,
    ParsedImport, ParsedSymbol, QUERY_VERSION, SymbolKind, SyntaxSummary, module_id_from_path,
    parse_file_syntax,
};
use crate::snapshot::{RepoSession, SnapshotEntryKind};

const INDEX_SCHEMA_VERSION: i64 = 2;
const MAX_SOURCE_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CACHE_PAYLOAD_BYTES: usize = 32 * 1024 * 1024;

/// Resolved call edge linking caller and callee qualified symbols across indexed modules.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolvedCallEdge {
    /// Qualified caller symbol.
    pub caller_qualified: String,
    /// Qualified callee symbol.
    pub callee_qualified: String,
    /// 1-indexed call site line number.
    pub line: usize,
    /// `true` when edge comes from a conservative/indirect resolution (not a feasible witness).
    pub is_conservative_indirect: bool,
    /// Owning target module ID.
    pub target_module_id: String,
    /// Logical source file containing the call site.
    pub source_file: String,
}

/// Complete semantic record for a single indexed module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticModuleEntry {
    /// Canonical module identifier.
    pub module_id: String,
    /// Repository-relative logical path.
    pub logical_path: String,
    /// Content SHA-256 of the source file at the pinned commit.
    pub file_sha256: Sha256Digest,
    /// Source language.
    pub language: Language,
    /// Whether syntax parsing reported any errors.
    pub has_syntax_errors: bool,
    /// Extracted symbols (sorted deterministically).
    pub symbols: Vec<ParsedSymbol>,
    /// Extracted imports (sorted deterministically).
    pub imports: Vec<ParsedImport>,
    /// Resolved call edges originating from this module (sorted deterministically).
    pub resolved_edges: Vec<ResolvedCallEdge>,
    /// Unresolved dynamic/indirect construct gaps (sorted deterministically).
    pub unresolved_sites: Vec<DynamicConstructGap>,
    /// Unresolved non-stdlib external imports observed in this module.
    pub unresolved_imports: Vec<String>,
    /// Qualified symbol names of detected entrypoints.
    pub entrypoints: Vec<String>,
    /// Detected MCP tool names registered in this module.
    pub mcp_tools: Vec<String>,
    /// AI-native flow primitives found in this module.
    pub ai_primitives: Vec<AiPrimitiveSite>,
    /// Assignments/reassignments/aliases tracked for Obligation 7.
    pub assignments: Vec<ParsedAssignment>,
    /// Control-flow/guard summaries tracked for Obligation 7.
    pub control_flow: Vec<ParsedControlFlow>,
    /// Module IDs this module directly depends on.
    pub dependency_module_ids: Vec<String>,
    /// Computed semantic cache key digest.
    pub semantic_key_digest: Sha256Digest,
}

/// Output produced by [`IncrementalIndex::sync_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexSnapshot {
    /// Canonical SHA-256 over all sorted semantic module entries (excludes cache counters).
    pub index_digest: Sha256Digest,
    /// Semantic entries keyed by canonical `module_id`.
    pub modules: BTreeMap<String, SemanticModuleEntry>,
    /// Number of syntax cache hits during this sync.
    pub syntax_cache_hits: usize,
    /// Number of syntax cache misses (fresh Tree-sitter parses) during this sync.
    pub syntax_cache_misses: usize,
    /// Number of semantic cache hits during this sync.
    pub semantic_cache_hits: usize,
    /// Number of semantic cache misses (re-resolutions) during this sync.
    pub semantic_cache_misses: usize,
    /// `true` if `index.sqlite` was corrupt or schema-mismatched and rebuilt cleanly.
    pub rebuilt_from_corruption: bool,
    /// Parsed manifest/lockfile/tsconfig inventory summary.
    pub inventory: InventorySummary,
    /// Active analyzer profiles matching indexed languages.
    pub analyzer_profiles: Vec<AnalyzerProfile>,
}

/// Per-repository SQLite WAL incremental index (§4.3, §10.1).
pub struct IncrementalIndex {
    db_path: PathBuf,
    conn: Connection,
    rebuilt_from_corruption: bool,
}

impl IncrementalIndex {
    /// Opens or initializes `<state_root>/repos/<repo_id_hash>/index.sqlite`.
    ///
    /// Automatically detects SQLite corruption or schema mismatch and rebuilds cleanly (X-10).
    pub fn open(state_root: &Path, repo_id_str: &str) -> Result<Self, IntelError> {
        let repo_hash = sha256_digest(repo_id_str.as_bytes());
        let dir = state_root.join("repos").join(&repo_hash.as_str()[..24]);
        fs::create_dir_all(&dir).map_err(|e| IntelError::Io(format!("create index dir: {e}")))?;
        let db_path = dir.join("index.sqlite");

        let mut rebuilt = false;
        let conn = match open_and_verify_db(&db_path) {
            Ok(c) => c,
            Err(_) => {
                rebuilt = true;
                let _ = fs::remove_file(&db_path);
                let _ = fs::remove_file(dir.join("index.sqlite-wal"));
                let _ = fs::remove_file(dir.join("index.sqlite-shm"));
                open_and_verify_db(&db_path)?
            }
        };

        Ok(Self {
            db_path,
            conn,
            rebuilt_from_corruption: rebuilt,
        })
    }

    /// Returns the filesystem path of `index.sqlite` (for tests/diagnostics).
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Synchronizes the index against a frozen [`RepoSession`] and optional versioned
    /// dependency summaries digest, reusing syntax cache on renames and invalidating
    /// dependent modules to a fixed point (X-10).
    pub fn sync_session(
        &mut self,
        session: &RepoSession,
        summaries_digest: &Sha256Digest,
    ) -> Result<IndexSnapshot, IntelError> {
        let rebuilt_from_corruption = self.rebuilt_from_corruption;
        self.rebuilt_from_corruption = false;

        let inventory = extract_inventory(session)?;
        let config_digest = &inventory.config_digest;
        let deps_digest = &inventory.dependencies_digest;

        let mut syntax_hits = 0usize;
        let mut syntax_misses = 0usize;
        let mut languages_seen = BTreeSet::new();

        struct FileWork {
            module_id: String,
            logical_path: String,
            file_sha256: Sha256Digest,
            language: Language,
            syntax_key: Sha256Digest,
            syntax: SyntaxSummary,
        }

        let mut files: BTreeMap<String, FileWork> = BTreeMap::new();
        for entry in session.manifest() {
            if !matches!(
                entry.kind,
                SnapshotEntryKind::Blob | SnapshotEntryKind::ExecutableBlob
            ) {
                continue;
            }
            let Some(language) = Language::from_path(&entry.path) else {
                continue;
            };
            languages_seen.insert(language);
            let module_id = module_id_from_path(&entry.path);
            let syntax_key = compute_syntax_key(&entry.sha256, language);

            let cached_syntax = self.load_syntax_cache(&syntax_key, &module_id, &entry.path)?;
            let syntax = if let Some(hit) = cached_syntax {
                syntax_hits += 1;
                hit
            } else {
                syntax_misses += 1;
                let handle = session.resolve_logical_path(&entry.path)?;
                let source = session.read_file_bytes(&handle, MAX_SOURCE_FILE_BYTES)?;
                let parsed = parse_file_syntax(&entry.path, language, &source)?;
                self.store_syntax_cache(
                    &syntax_key,
                    &entry.sha256,
                    language,
                    &module_id,
                    &entry.path,
                    &parsed,
                )?;
                parsed
            };

            files.insert(
                module_id.clone(),
                FileWork {
                    module_id,
                    logical_path: entry.path.clone(),
                    file_sha256: entry.sha256.clone(),
                    language,
                    syntax_key,
                    syntax,
                },
            );
        }

        // Build global module-to-exported-symbols map so import resolution is deterministic.
        let mut exports_by_module: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for (mod_id, fw) in &files {
            let mut exps = BTreeMap::new();
            for sym in &fw.syntax.symbols {
                if sym.exported {
                    exps.insert(sym.name.clone(), sym.qualified_name.clone());
                }
            }
            exports_by_module.insert(mod_id.clone(), exps);
        }

        // Compute direct dependency module IDs and per-module semantic keys.
        let mut raw_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut reverse_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (mod_id, fw) in &files {
            let mut deps = BTreeSet::new();
            for imp in &fw.syntax.imports {
                if imp.is_dynamic {
                    continue;
                }
                if let Some(target_mod) =
                    resolve_import_module(mod_id, &fw.logical_path, &imp.raw_module, &files)
                {
                    deps.insert(target_mod.clone());
                    reverse_deps
                        .entry(target_mod)
                        .or_default()
                        .insert(mod_id.clone());
                }
            }
            raw_deps.insert(mod_id.clone(), deps.into_iter().collect());
        }

        // Load existing semantic cache rows to detect changes and support fixed-point invalidation.
        let mut cached_semantic: BTreeMap<String, (String, SemanticModuleEntry)> =
            self.load_all_semantic_cache()?;
        let mut dirty: BTreeSet<String> = BTreeSet::new();

        // Remove modules deleted or renamed away.
        let stale_ids: Vec<String> = cached_semantic
            .keys()
            .filter(|id| !files.contains_key(*id))
            .cloned()
            .collect();
        for stale in &stale_ids {
            cached_semantic.remove(stale);
        }

        // Compute base semantic keys (without transitive dep signatures first).
        let mut dep_sig_map: BTreeMap<String, Sha256Digest> = BTreeMap::new();
        for (mod_id, fw) in &files {
            let mut exps_json = Vec::new();
            if let Some(exps) = exports_by_module.get(mod_id) {
                for (k, v) in exps {
                    exps_json.push(JcsValue::String(format!("{k}={v}")));
                }
            }
            let mut obj = BTreeMap::new();
            obj.insert("exports".to_owned(), JcsValue::Array(exps_json));
            obj.insert(
                "syntax_key".to_owned(),
                JcsValue::String(fw.syntax_key.as_str().to_owned()),
            );
            dep_sig_map.insert(
                mod_id.clone(),
                sha256_digest(&to_jcs_bytes(&JcsValue::Object(obj))),
            );
        }

        // Compute final semantic keys incorporating resolved dependency signatures.
        let mut sem_keys: BTreeMap<String, Sha256Digest> = BTreeMap::new();
        for (mod_id, fw) in &files {
            let deps = raw_deps.get(mod_id).map(Vec::as_slice).unwrap_or(&[]);
            let key = compute_semantic_key(
                mod_id,
                &fw.logical_path,
                &fw.syntax_key,
                config_digest,
                summaries_digest.as_str(),
                deps_digest,
                deps,
                &dep_sig_map,
            );
            let is_match = cached_semantic
                .get(mod_id)
                .is_some_and(|(stored_key, entry)| {
                    stored_key == key.as_str() && entry.logical_path == fw.logical_path
                });
            if !is_match {
                dirty.insert(mod_id.clone());
            }
            sem_keys.insert(mod_id.clone(), key);
        }

        // Fixed-point invalidation: propagate dirtiness to all reverse dependents.
        let mut queue: Vec<String> = dirty.iter().cloned().collect();
        while let Some(changed_mod) = queue.pop() {
            if let Some(rdeps) = reverse_deps.get(&changed_mod) {
                for rdep in rdeps {
                    if dirty.insert(rdep.clone()) {
                        queue.push(rdep.clone());
                    }
                }
            }
        }

        // Resolve dirty modules and reuse clean cached entries.
        let mut semantic_hits = 0usize;
        let mut semantic_misses = 0usize;
        let mut final_modules: BTreeMap<String, SemanticModuleEntry> = BTreeMap::new();

        for (mod_id, fw) in &files {
            let sem_key = sem_keys
                .get(mod_id)
                .cloned()
                .ok_or_else(|| IntelError::IndexError("missing semantic key".into()))?;
            if !dirty.contains(mod_id)
                && let Some((_, entry)) = cached_semantic.remove(mod_id)
            {
                semantic_hits += 1;
                final_modules.insert(mod_id.clone(), entry);
                continue;
            }
            semantic_misses += 1;
            let deps = raw_deps.get(mod_id).cloned().unwrap_or_default();
            let entry = resolve_module_semantics(
                fw.module_id.clone(),
                fw.logical_path.clone(),
                fw.file_sha256.clone(),
                fw.language,
                &fw.syntax,
                deps,
                sem_key.clone(),
                &exports_by_module,
                &files
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.logical_path.as_str()))
                    .collect(),
            );
            final_modules.insert(mod_id.clone(), entry);
        }

        // Persist updated semantic cache transactionally.
        self.persist_semantic_changes(&stale_ids, &dirty, &final_modules)?;

        let index_digest = compute_index_digest(&final_modules)?;
        let mut analyzer_profiles = Vec::new();
        for lang in languages_seen {
            let profile = match lang {
                Language::Python => AnalyzerProfile::python_p0(),
                Language::TypeScript | Language::Tsx => AnalyzerProfile::typescript_p0(lang),
            };
            analyzer_profiles.push(profile);
        }

        Ok(IndexSnapshot {
            index_digest,
            modules: final_modules,
            syntax_cache_hits: syntax_hits,
            syntax_cache_misses: syntax_misses,
            semantic_cache_hits: semantic_hits,
            semantic_cache_misses: semantic_misses,
            rebuilt_from_corruption,
            inventory,
            analyzer_profiles,
        })
    }

    fn load_syntax_cache(
        &self,
        syntax_key: &Sha256Digest,
        target_module_id: &str,
        target_logical_path: &str,
    ) -> Result<Option<SyntaxSummary>, IntelError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT origin_module_id, origin_logical_path, payload_jcs \
                 FROM syntax_cache WHERE syntax_key = ?1",
            )
            .map_err(|e| IntelError::IndexError(format!("prepare syntax lookup: {e}")))?;
        let mut rows = stmt
            .query(params![syntax_key.as_str()])
            .map_err(|e| IntelError::IndexError(format!("query syntax cache: {e}")))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| IntelError::IndexError(format!("read syntax row: {e}")))?
        {
            let origin_module: String = row
                .get(0)
                .map_err(|e| IntelError::IndexError(format!("decode origin_module_id: {e}")))?;
            let origin_path: String = row
                .get(1)
                .map_err(|e| IntelError::IndexError(format!("decode origin_logical_path: {e}")))?;
            let json_str: String = row
                .get(2)
                .map_err(|e| IntelError::IndexError(format!("decode syntax col: {e}")))?;
            let val = parse_strict_json(json_str.as_bytes(), MAX_CACHE_PAYLOAD_BYTES)
                .map_err(|e| IntelError::IndexError(format!("corrupt syntax cache JSON: {e}")))?;
            let mut decoded = decode_syntax_summary(&val)?;
            if origin_module != target_module_id || origin_path != target_logical_path {
                rebase_syntax_summary(
                    &mut decoded,
                    &origin_module,
                    target_module_id,
                    &origin_path,
                    target_logical_path,
                );
            }
            Ok(Some(decoded))
        } else {
            Ok(None)
        }
    }

    fn store_syntax_cache(
        &self,
        syntax_key: &Sha256Digest,
        file_sha256: &Sha256Digest,
        language: Language,
        origin_module_id: &str,
        origin_logical_path: &str,
        summary: &SyntaxSummary,
    ) -> Result<(), IntelError> {
        let encoded = to_jcs_bytes(&encode_syntax_summary(summary)?);
        let payload = String::from_utf8(encoded)
            .map_err(|_| IntelError::IndexError("non-UTF8 encoded syntax cache".into()))?;
        self.conn
            .execute(
                "INSERT INTO syntax_cache \
                 (syntax_key, file_sha256, language, grammar_version, parser_version, query_version, origin_module_id, origin_logical_path, payload_jcs) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(syntax_key) DO UPDATE SET \
                 origin_module_id = excluded.origin_module_id, \
                 origin_logical_path = excluded.origin_logical_path, \
                 payload_jcs = excluded.payload_jcs",
                params![
                    syntax_key.as_str(),
                    file_sha256.as_str(),
                    language.as_str(),
                    language.grammar_version(),
                    PARSER_VERSION,
                    QUERY_VERSION,
                    origin_module_id,
                    origin_logical_path,
                    payload,
                ],
            )
            .map_err(|e| IntelError::IndexError(format!("write syntax cache: {e}")))?;
        Ok(())
    }

    fn load_all_semantic_cache(
        &self,
    ) -> Result<BTreeMap<String, (String, SemanticModuleEntry)>, IntelError> {
        let mut stmt = self
            .conn
            .prepare("SELECT module_id, semantic_key, payload_jcs FROM semantic_cache")
            .map_err(|e| IntelError::IndexError(format!("prepare semantic load: {e}")))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| IntelError::IndexError(format!("query semantic cache: {e}")))?;
        let mut out = BTreeMap::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| IntelError::IndexError(format!("read semantic row: {e}")))?
        {
            let module_id: String = row
                .get(0)
                .map_err(|e| IntelError::IndexError(format!("decode module_id: {e}")))?;
            let sem_key: String = row
                .get(1)
                .map_err(|e| IntelError::IndexError(format!("decode semantic_key: {e}")))?;
            let json_str: String = row
                .get(2)
                .map_err(|e| IntelError::IndexError(format!("decode semantic payload: {e}")))?;
            let val = parse_strict_json(json_str.as_bytes(), MAX_CACHE_PAYLOAD_BYTES)
                .map_err(|e| IntelError::IndexError(format!("corrupt semantic JSON: {e}")))?;
            let entry = decode_semantic_entry(&val)?;
            out.insert(module_id, (sem_key, entry));
        }
        Ok(out)
    }

    fn persist_semantic_changes(
        &mut self,
        stale_ids: &[String],
        dirty: &BTreeSet<String>,
        final_modules: &BTreeMap<String, SemanticModuleEntry>,
    ) -> Result<(), IntelError> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| IntelError::IndexError(format!("begin semantic tx: {e}")))?;
        for stale in stale_ids {
            tx.execute(
                "DELETE FROM semantic_cache WHERE module_id = ?1",
                params![stale],
            )
            .map_err(|e| IntelError::IndexError(format!("delete stale module: {e}")))?;
        }
        for mod_id in dirty {
            if let Some(entry) = final_modules.get(mod_id) {
                let encoded = to_jcs_bytes(&encode_semantic_entry(entry)?);
                let payload = String::from_utf8(encoded)
                    .map_err(|_| IntelError::IndexError("non-UTF8 semantic payload".into()))?;
                tx.execute(
                    "INSERT INTO semantic_cache (module_id, logical_path, file_sha256, semantic_key, payload_jcs) \
                     VALUES (?1, ?2, ?3, ?4, ?5) \
                     ON CONFLICT(module_id) DO UPDATE SET \
                     logical_path = excluded.logical_path, \
                     file_sha256 = excluded.file_sha256, \
                     semantic_key = excluded.semantic_key, \
                     payload_jcs = excluded.payload_jcs",
                    params![
                        entry.module_id,
                        entry.logical_path,
                        entry.file_sha256.as_str(),
                        entry.semantic_key_digest.as_str(),
                        payload,
                    ],
                )
                .map_err(|e| IntelError::IndexError(format!("upsert semantic cache: {e}")))?;
            }
        }
        tx.commit()
            .map_err(|e| IntelError::IndexError(format!("commit semantic tx: {e}")))?;
        Ok(())
    }
}

fn open_and_verify_db(path: &Path) -> Result<Connection, IntelError> {
    let conn =
        Connection::open(path).map_err(|e| IntelError::IndexError(format!("open sqlite: {e}")))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| IntelError::IndexError(format!("busy_timeout: {e}")))?;

    let check: String = conn
        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
        .map_err(|e| IntelError::IndexError(format!("integrity_check failed: {e}")))?;
    if check != "ok" {
        return Err(IntelError::IndexError(format!(
            "sqlite integrity_check returned '{check}'"
        )));
    }

    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))
        .map_err(|e| IntelError::IndexError(format!("set WAL mode: {e}")))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(IntelError::IndexError(format!(
            "expected WAL journal_mode, got '{mode}'"
        )));
    }
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(|e| IntelError::IndexError(format!("enable foreign_keys: {e}")))?;

    let has_meta: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='index_meta'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| IntelError::IndexError(format!("check index_meta: {e}")))?;

    if has_meta == 1 {
        let ver: i64 = conn
            .query_row(
                "SELECT value FROM index_meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| IntelError::IndexError(format!("read schema_version: {e}")))?;
        if ver != INDEX_SCHEMA_VERSION {
            return Err(IntelError::IndexError(format!(
                "unsupported index schema version {ver}"
            )));
        }
    } else {
        conn.execute_batch(
            "CREATE TABLE index_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
             CREATE TABLE syntax_cache (
                 syntax_key TEXT PRIMARY KEY,
                 file_sha256 TEXT NOT NULL,
                 language TEXT NOT NULL,
                 grammar_version TEXT NOT NULL,
                 parser_version TEXT NOT NULL,
                 query_version TEXT NOT NULL,
                 origin_module_id TEXT NOT NULL,
                 origin_logical_path TEXT NOT NULL,
                 payload_jcs TEXT NOT NULL
             );
             CREATE TABLE semantic_cache (
                 module_id TEXT PRIMARY KEY,
                 logical_path TEXT NOT NULL,
                 file_sha256 TEXT NOT NULL,
                 semantic_key TEXT NOT NULL,
                 payload_jcs TEXT NOT NULL
             );",
        )
        .map_err(|e| IntelError::IndexError(format!("create index schema: {e}")))?;
        conn.execute(
            "INSERT INTO index_meta (key, value) VALUES ('schema_version', ?1)",
            params![INDEX_SCHEMA_VERSION],
        )
        .map_err(|e| IntelError::IndexError(format!("insert schema_version: {e}")))?;
    }

    Ok(conn)
}

fn rebase_module_prefix(value: &mut String, from_mod: &str, to_mod: &str) {
    if value.as_str() == from_mod {
        value.clear();
        value.push_str(to_mod);
    } else if let Some(rest) = value
        .strip_prefix(from_mod)
        .and_then(|s| s.strip_prefix('.'))
    {
        *value = format!("{to_mod}.{rest}");
    }
}

fn rebase_path_prefix(value: &mut String, from_path: &str, to_path: &str) {
    if let Some(rest) = value
        .strip_prefix(from_path)
        .and_then(|s| s.strip_prefix(':'))
    {
        *value = format!("{to_path}:{rest}");
    }
}

fn rebase_syntax_summary(
    summary: &mut SyntaxSummary,
    from_mod: &str,
    to_mod: &str,
    from_path: &str,
    to_path: &str,
) {
    for sym in &mut summary.symbols {
        rebase_module_prefix(&mut sym.qualified_name, from_mod, to_mod);
    }
    for call in &mut summary.calls {
        rebase_module_prefix(&mut call.caller_symbol, from_mod, to_mod);
    }
    for assign in &mut summary.assignments {
        rebase_module_prefix(&mut assign.scope_symbol, from_mod, to_mod);
    }
    for cf in &mut summary.control_flow {
        rebase_module_prefix(&mut cf.scope_symbol, from_mod, to_mod);
    }
    for gap in &mut summary.dynamic_gaps {
        rebase_path_prefix(&mut gap.site_id, from_path, to_path);
    }
    for ai in &mut summary.ai_primitives {
        rebase_module_prefix(&mut ai.scope_symbol, from_mod, to_mod);
    }
    crate::profiles::normalize_syntax_summary(summary);
}

fn compute_syntax_key(file_sha256: &Sha256Digest, language: Language) -> Sha256Digest {
    let mut obj = BTreeMap::new();
    obj.insert(
        "file_sha256".to_owned(),
        JcsValue::String(file_sha256.as_str().to_owned()),
    );
    obj.insert(
        "grammar_version".to_owned(),
        JcsValue::String(language.grammar_version().to_owned()),
    );
    obj.insert(
        "language".to_owned(),
        JcsValue::String(language.as_str().to_owned()),
    );
    obj.insert(
        "parser_version".to_owned(),
        JcsValue::String(PARSER_VERSION.to_owned()),
    );
    obj.insert(
        "query_version".to_owned(),
        JcsValue::String(QUERY_VERSION.to_owned()),
    );
    sha256_digest(&to_jcs_bytes(&JcsValue::Object(obj)))
}

#[allow(clippy::too_many_arguments)]
fn compute_semantic_key(
    module_id: &str,
    logical_path: &str,
    syntax_key: &Sha256Digest,
    config_digest: &str,
    summaries_digest: &str,
    deps_digest: &str,
    deps: &[String],
    dep_sig_map: &BTreeMap<String, Sha256Digest>,
) -> Sha256Digest {
    let mut dep_sigs = Vec::new();
    for dep in deps {
        let sig = dep_sig_map
            .get(dep)
            .map(|d| d.as_str())
            .unwrap_or("missing");
        dep_sigs.push(JcsValue::String(format!("{dep}:{sig}")));
    }
    let mut obj = BTreeMap::new();
    obj.insert(
        "config_digest".to_owned(),
        JcsValue::String(config_digest.to_owned()),
    );
    obj.insert("dependencies".to_owned(), JcsValue::Array(dep_sigs));
    obj.insert(
        "dependencies_digest".to_owned(),
        JcsValue::String(deps_digest.to_owned()),
    );
    obj.insert(
        "logical_path".to_owned(),
        JcsValue::String(logical_path.to_owned()),
    );
    obj.insert(
        "module_id".to_owned(),
        JcsValue::String(module_id.to_owned()),
    );
    obj.insert(
        "summaries_digest".to_owned(),
        JcsValue::String(summaries_digest.to_owned()),
    );
    obj.insert(
        "syntax_key".to_owned(),
        JcsValue::String(syntax_key.as_str().to_owned()),
    );
    sha256_digest(&to_jcs_bytes(&JcsValue::Object(obj)))
}

fn resolve_import_module<T>(
    from_module: &str,
    from_path: &str,
    raw_spec: &str,
    modules: &BTreeMap<String, T>,
) -> Option<String> {
    if raw_spec.is_empty() {
        return None;
    }
    // Exact Python module name match (e.g. `app.utils` or `pkg.sub`).
    if modules.contains_key(raw_spec) {
        return Some(raw_spec.to_owned());
    }
    // Relative TS/JS import (e.g. `./helper`, `../lib/util`).
    if raw_spec.starts_with('.') {
        let parent = Path::new(from_path)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let mut parts: Vec<&str> = if parent.is_empty() {
            Vec::new()
        } else {
            parent.split('/').filter(|s| !s.is_empty()).collect()
        };
        for seg in raw_spec.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                s => parts.push(s),
            }
        }
        let joined = parts.join("/");
        let stripped = joined
            .strip_suffix(".js")
            .or_else(|| joined.strip_suffix(".ts"))
            .or_else(|| joined.strip_suffix(".tsx"))
            .unwrap_or(&joined);
        let candidate = module_id_from_path(stripped);
        if modules.contains_key(&candidate) {
            return Some(candidate);
        }
        // Check Python relative dot prefix (e.g. `.helper`).
        let py_rel = raw_spec.trim_start_matches('.');
        let up_dots = raw_spec.len() - py_rel.len();
        let mut mod_parts: Vec<&str> = from_module.split('.').collect();
        for _ in 0..up_dots {
            mod_parts.pop();
        }
        if !py_rel.is_empty() {
            mod_parts.push(py_rel);
        }
        let py_cand = mod_parts.join(".");
        if modules.contains_key(&py_cand) {
            return Some(py_cand);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resolve_module_semantics(
    module_id: String,
    logical_path: String,
    file_sha256: Sha256Digest,
    language: Language,
    syntax: &SyntaxSummary,
    deps: Vec<String>,
    semantic_key_digest: Sha256Digest,
    exports_by_module: &BTreeMap<String, BTreeMap<String, String>>,
    all_module_paths: &BTreeMap<&str, &str>,
) -> SemanticModuleEntry {
    // Build local symbol & import binding tables.
    let mut local_symbols: BTreeMap<&str, &str> = BTreeMap::new();
    for sym in &syntax.symbols {
        local_symbols.insert(sym.name.as_str(), sym.qualified_name.as_str());
    }
    let mut imported_symbols: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut module_aliases: BTreeMap<String, String> = BTreeMap::new();
    let mut unresolved_imports = BTreeSet::new();

    for imp in &syntax.imports {
        if imp.is_dynamic {
            unresolved_imports.insert(imp.raw_module.clone());
            continue;
        }
        if let Some(target_mod) = resolve_import_module(
            &module_id,
            &logical_path,
            &imp.raw_module,
            exports_by_module,
        ) {
            if let Some(alias) = &imp.local_alias {
                module_aliases.insert(alias.clone(), target_mod.clone());
            } else if imp.imported_names.is_empty() {
                let short = imp
                    .raw_module
                    .rsplit(['.', '/'])
                    .next()
                    .unwrap_or(&imp.raw_module);
                module_aliases.insert(short.to_owned(), target_mod.clone());
            }
            if let Some(exps) = exports_by_module.get(&target_mod) {
                for name in &imp.imported_names {
                    if name == "*" {
                        for (exp_name, qname) in exps {
                            imported_symbols
                                .insert(exp_name.clone(), (target_mod.clone(), qname.clone()));
                        }
                    } else if let Some(qname) = exps.get(name) {
                        imported_symbols.insert(name.clone(), (target_mod.clone(), qname.clone()));
                    }
                }
            }
        } else if !is_known_stdlib_or_builtin(&imp.raw_module, language) {
            unresolved_imports.insert(imp.raw_module.clone());
        }
    }

    let mut resolved_edges = Vec::new();
    for call in &syntax.calls {
        let callee = call.callee_expr.as_str();
        // 1. Direct local symbol call `foo()`.
        if let Some(qname) = local_symbols.get(callee) {
            resolved_edges.push(ResolvedCallEdge {
                caller_qualified: call.caller_symbol.clone(),
                callee_qualified: (*qname).to_owned(),
                line: call.line,
                is_conservative_indirect: call.is_indirect_or_dynamic,
                target_module_id: module_id.clone(),
                source_file: logical_path.clone(),
            });
            continue;
        }
        // 2. Directly imported symbol call `bar()`.
        if let Some((target_mod, qname)) = imported_symbols.get(callee) {
            resolved_edges.push(ResolvedCallEdge {
                caller_qualified: call.caller_symbol.clone(),
                callee_qualified: qname.clone(),
                line: call.line,
                is_conservative_indirect: call.is_indirect_or_dynamic,
                target_module_id: target_mod.clone(),
                source_file: logical_path.clone(),
            });
            continue;
        }
        // 3. Qualified attribute call `mod_alias.fn()` or `self.method()` / `this.method()`.
        if let Some((recv, member)) = callee.split_once('.') {
            if matches!(recv, "self" | "this") {
                if let Some((cls, _)) = call.caller_symbol.rsplit_once('.') {
                    let cand = format!("{cls}.{member}");
                    if syntax.symbols.iter().any(|s| s.qualified_name == cand) {
                        resolved_edges.push(ResolvedCallEdge {
                            caller_qualified: call.caller_symbol.clone(),
                            callee_qualified: cand,
                            line: call.line,
                            is_conservative_indirect: call.is_indirect_or_dynamic,
                            target_module_id: module_id.clone(),
                            source_file: logical_path.clone(),
                        });
                        continue;
                    }
                }
            } else if let Some(target_mod) = module_aliases.get(recv)
                && let Some(exps) = exports_by_module.get(target_mod)
                && let Some(qname) = exps.get(member)
            {
                resolved_edges.push(ResolvedCallEdge {
                    caller_qualified: call.caller_symbol.clone(),
                    callee_qualified: qname.clone(),
                    line: call.line,
                    is_conservative_indirect: call.is_indirect_or_dynamic,
                    target_module_id: target_mod.clone(),
                    source_file: logical_path.clone(),
                });
                continue;
            } else if let Some((cls_mod, cls_qname)) = imported_symbols.get(recv) {
                let cand = format!("{cls_qname}.{member}");
                if all_module_paths.contains_key(cls_mod.as_str()) {
                    resolved_edges.push(ResolvedCallEdge {
                        caller_qualified: call.caller_symbol.clone(),
                        callee_qualified: cand,
                        line: call.line,
                        is_conservative_indirect: true,
                        target_module_id: cls_mod.clone(),
                        source_file: logical_path.clone(),
                    });
                }
            }
        }
    }

    resolved_edges.sort();
    resolved_edges.dedup();

    let mut entrypoints: Vec<String> = syntax
        .symbols
        .iter()
        .filter(|s| s.is_entrypoint)
        .map(|s| s.qualified_name.clone())
        .collect();
    entrypoints.sort();
    entrypoints.dedup();

    let mut mcp_tools: Vec<String> = syntax
        .symbols
        .iter()
        .filter_map(|s| s.mcp_tool_name.clone())
        .collect();
    mcp_tools.sort();
    mcp_tools.dedup();

    SemanticModuleEntry {
        module_id,
        logical_path,
        file_sha256,
        language,
        has_syntax_errors: syntax.has_syntax_errors,
        symbols: syntax.symbols.clone(),
        imports: syntax.imports.clone(),
        resolved_edges,
        unresolved_sites: syntax.dynamic_gaps.clone(),
        unresolved_imports: unresolved_imports.into_iter().collect(),
        entrypoints,
        mcp_tools,
        ai_primitives: syntax.ai_primitives.clone(),
        assignments: syntax.assignments.clone(),
        control_flow: syntax.control_flow.clone(),
        dependency_module_ids: deps,
        semantic_key_digest,
    }
}

fn is_known_stdlib_or_builtin(spec: &str, language: Language) -> bool {
    match language {
        Language::Python => matches!(
            spec,
            "os" | "sys"
                | "re"
                | "json"
                | "math"
                | "typing"
                | "pathlib"
                | "collections"
                | "itertools"
                | "functools"
                | "dataclasses"
                | "datetime"
                | "hashlib"
                | "hmac"
                | "subprocess"
                | "shutil"
                | "logging"
                | "argparse"
                | "asyncio"
                | "io"
                | "time"
                | "uuid"
        ),
        Language::TypeScript | Language::Tsx => {
            spec.starts_with("node:")
                || matches!(
                    spec,
                    "fs" | "path"
                        | "crypto"
                        | "http"
                        | "https"
                        | "os"
                        | "child_process"
                        | "url"
                        | "util"
                )
        }
    }
}

fn extract_inventory(session: &RepoSession) -> Result<InventorySummary, IntelError> {
    let mut inv = InventorySummary::default();
    let mut config_items: BTreeMap<String, JcsValue> = BTreeMap::new();
    let mut dep_items: BTreeSet<String> = BTreeSet::new();

    for entry in session.manifest() {
        let p = entry.path.as_str();
        let file_name = p.rsplit('/').next().unwrap_or(p);
        if p.ends_with(".so") || p.ends_with(".pyd") || p.ends_with(".node") {
            inv.native_extensions.push(p.to_owned());
            dep_items.insert(format!("native:{p}:{}", entry.sha256.as_str()));
            continue;
        }
        let is_py_manifest = matches!(
            file_name,
            "pyproject.toml" | "uv.lock" | "poetry.lock" | "Pipfile.lock"
        ) || (file_name.starts_with("requirements")
            && file_name.ends_with(".txt"));
        let is_ts_manifest = matches!(
            file_name,
            "package.json" | "pnpm-workspace.yaml" | "pnpm-lock.yaml" | "package-lock.json"
        );
        let is_tsconfig = file_name == "tsconfig.json" || file_name.starts_with("tsconfig.");

        let lower_p = p.to_ascii_lowercase();
        if matches!(
            entry.kind,
            SnapshotEntryKind::Blob | SnapshotEntryKind::ExecutableBlob
        ) && (lower_p.ends_with(".js")
            || lower_p.ends_with(".mjs")
            || lower_p.ends_with(".cjs")
            || lower_p.ends_with(".jsx"))
        {
            inv.unindexed_js_files.push(p.to_owned());
        }
        if is_py_manifest {
            inv.python_manifests.push(p.to_owned());
            config_items.insert(
                p.to_owned(),
                JcsValue::String(entry.sha256.as_str().to_owned()),
            );
            dep_items.insert(format!("py:{p}:{}", entry.sha256.as_str()));
            match session
                .resolve_logical_path(p)
                .and_then(|h| session.read_file_bytes(&h, 4 * 1024 * 1024))
            {
                Ok(bytes) => {
                    if file_name.starts_with("requirements") {
                        for line in String::from_utf8_lossy(&bytes).lines() {
                            let trimmed = line.trim();
                            if !trimmed.is_empty()
                                && !trimmed.starts_with('#')
                                && !trimmed.starts_with('-')
                            {
                                inv.declared_dependencies.push(trimmed.to_owned());
                            }
                        }
                    } else if file_name == "pyproject.toml" {
                        match parse_pyproject_dependencies(&bytes) {
                            Ok(deps) => inv.declared_dependencies.extend(deps),
                            Err(_) => inv.manifest_gaps.push(format!("unparseable-manifest:{p}")),
                        }
                    } else if matches!(file_name, "uv.lock" | "poetry.lock") {
                        match parse_lock_packages(&bytes) {
                            Ok(deps) => inv.declared_dependencies.extend(deps),
                            Err(_) => inv.manifest_gaps.push(format!("unparseable-manifest:{p}")),
                        }
                    }
                }
                Err(_) => {
                    inv.manifest_gaps.push(format!("unreadable-manifest:{p}"));
                }
            }
        }
        if is_ts_manifest {
            inv.ts_manifests.push(p.to_owned());
            config_items.insert(
                p.to_owned(),
                JcsValue::String(entry.sha256.as_str().to_owned()),
            );
            dep_items.insert(format!("ts:{p}:{}", entry.sha256.as_str()));
            if file_name == "package.json" {
                match session
                    .resolve_logical_path(p)
                    .and_then(|h| session.read_file_bytes(&h, 1024 * 1024))
                    .and_then(|bytes| {
                        parse_strict_json(&bytes, 1024 * 1024)
                            .map_err(|e| IntelError::IndexError(e.to_string()))
                    }) {
                    Ok(JcsValue::Object(map)) => {
                        for section in ["dependencies", "devDependencies", "optionalDependencies"] {
                            if let Some(JcsValue::Object(deps)) = map.get(section) {
                                for (name, ver) in deps {
                                    let ver_s = match ver {
                                        JcsValue::String(s) => s.as_str(),
                                        _ => "*",
                                    };
                                    inv.declared_dependencies.push(format!("{name}@{ver_s}"));
                                }
                            }
                        }
                        if let Some(JcsValue::Object(bins)) = map.get("bin") {
                            for bin_name in bins.keys() {
                                inv.declared_cli_bins.push(bin_name.clone());
                            }
                        }
                    }
                    _ => inv.manifest_gaps.push(format!("unparseable-manifest:{p}")),
                }
            }
        }
        if is_tsconfig && p.ends_with(".json") {
            inv.tsconfig_files.push(p.to_owned());
            config_items.insert(
                p.to_owned(),
                JcsValue::String(entry.sha256.as_str().to_owned()),
            );
            match session
                .resolve_logical_path(p)
                .and_then(|h| session.read_file_bytes(&h, 1024 * 1024))
                .and_then(|bytes| strip_jsonc_comments_and_trailing_commas(&bytes))
                .and_then(|cleaned| {
                    parse_strict_json(&cleaned, 1024 * 1024)
                        .map_err(|e| IntelError::IndexError(e.to_string()))
                }) {
                Ok(JcsValue::Object(map)) => {
                    if let Some(JcsValue::Object(opts)) = map.get("compilerOptions")
                        && let Some(JcsValue::Object(paths)) = opts.get("paths")
                    {
                        for alias in paths.keys() {
                            inv.unresolved_tsconfig_aliases.push(format!("{p}:{alias}"));
                        }
                    }
                }
                _ => {
                    inv.manifest_gaps.push(format!("unparseable-tsconfig:{p}"));
                    inv.unresolved_tsconfig_aliases
                        .push(format!("{p}:<unparseable>"));
                }
            }
        }
    }

    inv.python_manifests.sort();
    inv.ts_manifests.sort();
    inv.tsconfig_files.sort();
    inv.unresolved_tsconfig_aliases.sort();
    inv.unresolved_tsconfig_aliases.dedup();
    inv.native_extensions.sort();
    inv.declared_dependencies.sort();
    inv.declared_dependencies.dedup();
    inv.declared_cli_bins.sort();
    inv.declared_cli_bins.dedup();
    inv.manifest_gaps.sort();
    inv.manifest_gaps.dedup();
    inv.unindexed_js_files.sort();
    inv.unindexed_js_files.dedup();
    inv.config_digest = sha256_digest(&to_jcs_bytes(&JcsValue::Object(config_items)))
        .as_str()
        .to_owned();
    let dep_arr = dep_items.into_iter().map(JcsValue::String).collect();
    inv.dependencies_digest = sha256_digest(&to_jcs_bytes(&JcsValue::Array(dep_arr)))
        .as_str()
        .to_owned();
    Ok(inv)
}

fn find_toml_array_end(
    fragment: &str,
    mut in_quote: Option<u8>,
    mut bracket_depth: usize,
) -> (Option<usize>, Option<u8>, usize) {
    let bytes = fragment.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => in_quote = Some(b),
                b'[' => bracket_depth += 1,
                b']' => {
                    bracket_depth = bracket_depth.saturating_sub(1);
                    if bracket_depth == 0 {
                        return (Some(i), in_quote, bracket_depth);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    (None, in_quote, bracket_depth)
}

fn parse_pyproject_dependencies(bytes: &[u8]) -> Result<Vec<String>, IntelError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| IntelError::IndexError("pyproject.toml is not valid UTF-8".into()))?;
    let mut deps = Vec::new();
    let mut section = String::new();
    let mut in_dep_array = false;
    let mut array_in_quote: Option<u8> = None;
    let mut array_bracket_depth = 0usize;
    let mut array_buf = String::new();

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if in_dep_array {
            array_buf.push(' ');
            array_buf.push_str(line);
            let (end_idx, next_quote, next_depth) =
                find_toml_array_end(line, array_in_quote, array_bracket_depth);
            array_in_quote = next_quote;
            array_bracket_depth = next_depth;
            if let Some(end) = end_idx {
                let prefix_len = array_buf.len() - line.len() + end + 1;
                extract_toml_quoted_items(&array_buf[..prefix_len], &mut deps)?;
                in_dep_array = false;
                array_in_quote = None;
                array_bracket_depth = 0;
                array_buf.clear();
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some(end) = rest.find(']') else {
                return Err(IntelError::IndexError(
                    "unclosed TOML table header in pyproject.toml".into(),
                ));
            };
            section = rest[..end].trim().to_owned();
            continue;
        }
        let in_project = section == "project";
        let in_opt_deps = section == "project.optional-dependencies";
        let in_dep_groups = section == "dependency-groups";
        let in_poetry_deps = section == "tool.poetry.dependencies"
            || (section.starts_with("tool.poetry.group.") && section.ends_with(".dependencies"));

        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().trim_matches(['"', '\'']);
            let val = v.trim();
            if (in_project && key == "dependencies") || in_opt_deps || in_dep_groups {
                if val.starts_with('[') {
                    let (end_idx, next_quote, next_depth) = find_toml_array_end(val, None, 0);
                    if let Some(end) = end_idx {
                        extract_toml_quoted_items(&val[..=end], &mut deps)?;
                    } else {
                        in_dep_array = true;
                        array_in_quote = next_quote;
                        array_bracket_depth = next_depth;
                        array_buf.push_str(val);
                    }
                }
            } else if in_poetry_deps && !key.eq_ignore_ascii_case("python") {
                deps.push(key.to_owned());
            }
        }
    }
    if in_dep_array {
        return Err(IntelError::IndexError(
            "unclosed dependency array in pyproject.toml".into(),
        ));
    }
    Ok(deps)
}

fn parse_lock_packages(bytes: &[u8]) -> Result<Vec<String>, IntelError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| IntelError::IndexError("lockfile is not valid UTF-8".into()))?;
    let mut deps = Vec::new();
    let mut in_pkg = false;
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;

    let flush = |name: &mut Option<String>, ver: &mut Option<String>, out: &mut Vec<String>| {
        if let Some(n) = name.take() {
            if let Some(v) = ver.take() {
                out.push(format!("{n}=={v}"));
            } else {
                out.push(n);
            }
        } else {
            ver.take();
        }
    };

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("[[") {
            let Some(end) = rest.find("]]") else {
                return Err(IntelError::IndexError(
                    "unclosed TOML array-of-tables header in lockfile".into(),
                ));
            };
            flush(&mut cur_name, &mut cur_ver, &mut deps);
            in_pkg = rest[..end].trim() == "package";
            continue;
        }
        if line.starts_with('[') {
            if !line.contains(']') {
                return Err(IntelError::IndexError(
                    "unclosed TOML table header in lockfile".into(),
                ));
            }
            flush(&mut cur_name, &mut cur_ver, &mut deps);
            in_pkg = false;
            continue;
        }
        if in_pkg && let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key == "name" {
                cur_name = unquote_toml_str(val);
            } else if key == "version" {
                cur_ver = unquote_toml_str(val);
            }
        }
    }
    flush(&mut cur_name, &mut cur_ver, &mut deps);
    Ok(deps)
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if matches!(b, b'"' | b'\'') {
            in_quote = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn unquote_toml_str(val: &str) -> Option<String> {
    let v = val.trim();
    if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        Some(v[1..v.len() - 1].to_owned())
    } else {
        None
    }
}

fn extract_toml_quoted_items(buf: &str, out: &mut Vec<String>) -> Result<(), IntelError> {
    let bytes = buf.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let q = b;
            let start = i + 1;
            i += 1;
            while i < bytes.len() {
                if q == b'"' && bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    break;
                }
                i += 1;
            }
            if i >= bytes.len() {
                return Err(IntelError::IndexError(
                    "unclosed string inside TOML dependency array".into(),
                ));
            }
            let item = &buf[start..i];
            if !item.trim().is_empty() {
                out.push(item.trim().to_owned());
            }
        }
        i += 1;
    }
    Ok(())
}

fn strip_jsonc_comments_and_trailing_commas(bytes: &[u8]) -> Result<Vec<u8>, IntelError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| IntelError::IndexError("tsconfig is not valid UTF-8".into()))?;
    let sb = text.as_bytes();
    let mut no_comments = Vec::with_capacity(sb.len());
    let mut in_str = false;
    let mut i = 0usize;

    while i < sb.len() {
        let b = sb[i];
        if in_str {
            no_comments.push(b);
            if b == b'\\' && i + 1 < sb.len() {
                no_comments.push(sb[i + 1]);
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            no_comments.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && sb.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < sb.len() && sb[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && sb.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut closed = false;
            while i + 1 < sb.len() {
                if sb[i] == b'*' && sb[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(IntelError::IndexError(
                    "unclosed block comment in tsconfig.json".into(),
                ));
            }
            continue;
        }
        no_comments.push(b);
        i += 1;
    }

    // Remove trailing commas immediately before `}` or `]` outside strings.
    let mut out = Vec::with_capacity(no_comments.len());
    let mut in_str = false;
    let mut j = 0usize;
    while j < no_comments.len() {
        let b = no_comments[j];
        if in_str {
            out.push(b);
            if b == b'\\' && j + 1 < no_comments.len() {
                out.push(no_comments[j + 1]);
                j += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push(b);
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < no_comments.len() && no_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if matches!(no_comments.get(k), Some(b'}' | b']')) {
                j += 1;
                continue;
            }
        }
        out.push(b);
        j += 1;
    }
    Ok(out)
}

fn compute_index_digest(
    modules: &BTreeMap<String, SemanticModuleEntry>,
) -> Result<Sha256Digest, IntelError> {
    let mut arr = Vec::with_capacity(modules.len());
    for entry in modules.values() {
        arr.push(encode_semantic_entry(entry)?);
    }
    Ok(sha256_digest(&to_jcs_bytes(&JcsValue::Array(arr))))
}

// --- Strict JCS encoders/decoders for index.sqlite cache entries (zero serde) ---

fn jcs_int(v: usize) -> Result<JcsValue, IntelError> {
    let i = i64::try_from(v).map_err(|_| IntelError::IndexError("integer overflow".into()))?;
    Ok(JcsValue::Int(SafeJsonInt::parse(i)?))
}

fn get_str<'a>(map: &'a BTreeMap<String, JcsValue>, key: &str) -> Result<&'a str, IntelError> {
    match map.get(key) {
        Some(JcsValue::String(s)) => Ok(s.as_str()),
        _ => Err(IntelError::IndexError(format!(
            "missing/invalid string '{key}'"
        ))),
    }
}

fn get_opt_str(map: &BTreeMap<String, JcsValue>, key: &str) -> Result<Option<String>, IntelError> {
    match map.get(key) {
        Some(JcsValue::Null) | None => Ok(None),
        Some(JcsValue::String(s)) => Ok(Some(s.clone())),
        _ => Err(IntelError::IndexError(format!(
            "invalid optional string '{key}'"
        ))),
    }
}

fn get_bool(map: &BTreeMap<String, JcsValue>, key: &str) -> Result<bool, IntelError> {
    match map.get(key) {
        Some(JcsValue::Bool(b)) => Ok(*b),
        _ => Err(IntelError::IndexError(format!(
            "missing/invalid bool '{key}'"
        ))),
    }
}

fn get_usize(map: &BTreeMap<String, JcsValue>, key: &str) -> Result<usize, IntelError> {
    match map.get(key) {
        Some(JcsValue::Int(n)) if n.get() >= 0 => usize::try_from(n.get())
            .map_err(|_| IntelError::IndexError(format!("usize overflow '{key}'"))),
        _ => Err(IntelError::IndexError(format!(
            "missing/invalid int '{key}'"
        ))),
    }
}

fn get_obj<'a>(v: &'a JcsValue, ctx: &str) -> Result<&'a BTreeMap<String, JcsValue>, IntelError> {
    match v {
        JcsValue::Object(m) => Ok(m),
        _ => Err(IntelError::IndexError(format!("expected object in {ctx}"))),
    }
}

fn get_arr<'a>(
    map: &'a BTreeMap<String, JcsValue>,
    key: &str,
) -> Result<&'a [JcsValue], IntelError> {
    match map.get(key) {
        Some(JcsValue::Array(a)) => Ok(a.as_slice()),
        _ => Err(IntelError::IndexError(format!(
            "missing/invalid array '{key}'"
        ))),
    }
}

fn encode_opt_str(opt: &Option<String>) -> JcsValue {
    match opt {
        Some(s) => JcsValue::String(s.clone()),
        None => JcsValue::Null,
    }
}

fn encode_str_vec(items: &[String]) -> JcsValue {
    JcsValue::Array(items.iter().map(|s| JcsValue::String(s.clone())).collect())
}

fn decode_str_vec(map: &BTreeMap<String, JcsValue>, key: &str) -> Result<Vec<String>, IntelError> {
    get_arr(map, key)?
        .iter()
        .map(|v| match v {
            JcsValue::String(s) => Ok(s.clone()),
            _ => Err(IntelError::IndexError(format!(
                "expected string element in '{key}'"
            ))),
        })
        .collect()
}

fn encode_symbol(s: &ParsedSymbol) -> Result<JcsValue, IntelError> {
    let mut m = BTreeMap::new();
    m.insert(
        "body_digest".into(),
        JcsValue::String(s.body_digest.as_str().into()),
    );
    m.insert("decorators".into(), encode_str_vec(&s.decorators));
    m.insert("end_col".into(), jcs_int(s.end_col)?);
    m.insert("end_line".into(), jcs_int(s.end_line)?);
    m.insert("entrypoint_kind".into(), encode_opt_str(&s.entrypoint_kind));
    m.insert("exported".into(), JcsValue::Bool(s.exported));
    m.insert("is_entrypoint".into(), JcsValue::Bool(s.is_entrypoint));
    m.insert("is_mcp_tool".into(), JcsValue::Bool(s.is_mcp_tool));
    m.insert("kind".into(), JcsValue::String(s.kind.as_str().into()));
    m.insert("mcp_tool_name".into(), encode_opt_str(&s.mcp_tool_name));
    m.insert("name".into(), JcsValue::String(s.name.clone()));
    m.insert(
        "qualified_name".into(),
        JcsValue::String(s.qualified_name.clone()),
    );
    m.insert("start_col".into(), jcs_int(s.start_col)?);
    m.insert("start_line".into(), jcs_int(s.start_line)?);
    Ok(JcsValue::Object(m))
}

fn decode_symbol(v: &JcsValue) -> Result<ParsedSymbol, IntelError> {
    let m = get_obj(v, "symbol")?;
    let kind = SymbolKind::parse(get_str(m, "kind")?)
        .ok_or_else(|| IntelError::IndexError("unknown symbol kind".into()))?;
    Ok(ParsedSymbol {
        name: get_str(m, "name")?.to_owned(),
        qualified_name: get_str(m, "qualified_name")?.to_owned(),
        kind,
        start_line: get_usize(m, "start_line")?,
        start_col: get_usize(m, "start_col")?,
        end_line: get_usize(m, "end_line")?,
        end_col: get_usize(m, "end_col")?,
        exported: get_bool(m, "exported")?,
        is_entrypoint: get_bool(m, "is_entrypoint")?,
        entrypoint_kind: get_opt_str(m, "entrypoint_kind")?,
        is_mcp_tool: get_bool(m, "is_mcp_tool")?,
        mcp_tool_name: get_opt_str(m, "mcp_tool_name")?,
        decorators: decode_str_vec(m, "decorators")?,
        body_digest: Sha256Digest::parse(get_str(m, "body_digest")?)?,
    })
}

fn encode_import(i: &ParsedImport) -> Result<JcsValue, IntelError> {
    let mut m = BTreeMap::new();
    m.insert("imported_names".into(), encode_str_vec(&i.imported_names));
    m.insert("is_dynamic".into(), JcsValue::Bool(i.is_dynamic));
    m.insert("line".into(), jcs_int(i.line)?);
    m.insert("local_alias".into(), encode_opt_str(&i.local_alias));
    m.insert("raw_module".into(), JcsValue::String(i.raw_module.clone()));
    Ok(JcsValue::Object(m))
}

fn decode_import(v: &JcsValue) -> Result<ParsedImport, IntelError> {
    let m = get_obj(v, "import")?;
    Ok(ParsedImport {
        raw_module: get_str(m, "raw_module")?.to_owned(),
        imported_names: decode_str_vec(m, "imported_names")?,
        local_alias: get_opt_str(m, "local_alias")?,
        line: get_usize(m, "line")?,
        is_dynamic: get_bool(m, "is_dynamic")?,
    })
}

fn encode_call(c: &ParsedCall) -> Result<JcsValue, IntelError> {
    let mut m = BTreeMap::new();
    m.insert(
        "callee_expr".into(),
        JcsValue::String(c.callee_expr.clone()),
    );
    m.insert(
        "caller_symbol".into(),
        JcsValue::String(c.caller_symbol.clone()),
    );
    m.insert(
        "is_indirect_or_dynamic".into(),
        JcsValue::Bool(c.is_indirect_or_dynamic),
    );
    m.insert("line".into(), jcs_int(c.line)?);
    m.insert("reason".into(), encode_opt_str(&c.reason));
    Ok(JcsValue::Object(m))
}

fn decode_call(v: &JcsValue) -> Result<ParsedCall, IntelError> {
    let m = get_obj(v, "call")?;
    Ok(ParsedCall {
        caller_symbol: get_str(m, "caller_symbol")?.to_owned(),
        callee_expr: get_str(m, "callee_expr")?.to_owned(),
        line: get_usize(m, "line")?,
        is_indirect_or_dynamic: get_bool(m, "is_indirect_or_dynamic")?,
        reason: get_opt_str(m, "reason")?,
    })
}

fn encode_assignment(a: &ParsedAssignment) -> Result<JcsValue, IntelError> {
    let mut m = BTreeMap::new();
    m.insert("is_alias".into(), JcsValue::Bool(a.is_alias));
    m.insert("is_reassignment".into(), JcsValue::Bool(a.is_reassignment));
    m.insert(
        "is_shared_mutable".into(),
        JcsValue::Bool(a.is_shared_mutable),
    );
    m.insert("line".into(), jcs_int(a.line)?);
    m.insert(
        "scope_symbol".into(),
        JcsValue::String(a.scope_symbol.clone()),
    );
    m.insert("target_var".into(), JcsValue::String(a.target_var.clone()));
    m.insert("value_expr".into(), JcsValue::String(a.value_expr.clone()));
    Ok(JcsValue::Object(m))
}

fn decode_assignment(v: &JcsValue) -> Result<ParsedAssignment, IntelError> {
    let m = get_obj(v, "assignment")?;
    Ok(ParsedAssignment {
        scope_symbol: get_str(m, "scope_symbol")?.to_owned(),
        target_var: get_str(m, "target_var")?.to_owned(),
        value_expr: get_str(m, "value_expr")?.to_owned(),
        line: get_usize(m, "line")?,
        is_reassignment: get_bool(m, "is_reassignment")?,
        is_alias: get_bool(m, "is_alias")?,
        is_shared_mutable: get_bool(m, "is_shared_mutable")?,
    })
}

fn encode_cf(cf: &ParsedControlFlow) -> Result<JcsValue, IntelError> {
    let guards = cf
        .guards
        .iter()
        .map(|g| {
            let mut gm = BTreeMap::new();
            gm.insert("guarded_var".into(), encode_opt_str(&g.guarded_var));
            gm.insert("line".into(), jcs_int(g.line)?);
            gm.insert("name".into(), JcsValue::String(g.name.clone()));
            gm.insert(
                "terminates_on_fail".into(),
                JcsValue::Bool(g.terminates_on_fail),
            );
            Ok(JcsValue::Object(gm))
        })
        .collect::<Result<Vec<_>, IntelError>>()?;
    let mut m = BTreeMap::new();
    m.insert("guards".into(), JcsValue::Array(guards));
    m.insert(
        "has_early_return".into(),
        JcsValue::Bool(cf.has_early_return),
    );
    m.insert(
        "has_exception_branch".into(),
        JcsValue::Bool(cf.has_exception_branch),
    );
    m.insert(
        "has_unconditional_bypass_branch".into(),
        JcsValue::Bool(cf.has_unconditional_bypass_branch),
    );
    m.insert(
        "scope_symbol".into(),
        JcsValue::String(cf.scope_symbol.clone()),
    );
    Ok(JcsValue::Object(m))
}

fn decode_cf(v: &JcsValue) -> Result<ParsedControlFlow, IntelError> {
    let m = get_obj(v, "control_flow")?;
    let guards = get_arr(m, "guards")?
        .iter()
        .map(|gv| {
            let gm = get_obj(gv, "guard")?;
            Ok(GuardSite {
                name: get_str(gm, "name")?.to_owned(),
                guarded_var: get_opt_str(gm, "guarded_var")?,
                line: get_usize(gm, "line")?,
                terminates_on_fail: get_bool(gm, "terminates_on_fail")?,
            })
        })
        .collect::<Result<Vec<_>, IntelError>>()?;
    Ok(ParsedControlFlow {
        scope_symbol: get_str(m, "scope_symbol")?.to_owned(),
        has_early_return: get_bool(m, "has_early_return")?,
        has_exception_branch: get_bool(m, "has_exception_branch")?,
        has_unconditional_bypass_branch: get_bool(m, "has_unconditional_bypass_branch")?,
        guards,
    })
}

fn encode_gap(g: &DynamicConstructGap) -> Result<JcsValue, IntelError> {
    let mut m = BTreeMap::new();
    m.insert("detail".into(), JcsValue::String(g.detail.clone()));
    m.insert("kind".into(), JcsValue::String(g.kind.clone()));
    m.insert("line".into(), jcs_int(g.line)?);
    m.insert("site_id".into(), JcsValue::String(g.site_id.clone()));
    Ok(JcsValue::Object(m))
}

fn decode_gap(v: &JcsValue) -> Result<DynamicConstructGap, IntelError> {
    let m = get_obj(v, "dynamic_gap")?;
    Ok(DynamicConstructGap {
        site_id: get_str(m, "site_id")?.to_owned(),
        kind: get_str(m, "kind")?.to_owned(),
        line: get_usize(m, "line")?,
        detail: get_str(m, "detail")?.to_owned(),
    })
}

fn encode_ai(a: &AiPrimitiveSite) -> Result<JcsValue, IntelError> {
    let mut m = BTreeMap::new();
    m.insert("col".into(), jcs_int(a.col)?);
    m.insert("expr".into(), JcsValue::String(a.expr.clone()));
    m.insert("kind".into(), JcsValue::String(a.kind.as_str().into()));
    m.insert("line".into(), jcs_int(a.line)?);
    m.insert(
        "scope_symbol".into(),
        JcsValue::String(a.scope_symbol.clone()),
    );
    Ok(JcsValue::Object(m))
}

fn decode_ai(v: &JcsValue) -> Result<AiPrimitiveSite, IntelError> {
    let m = get_obj(v, "ai_primitive")?;
    let kind = AiPrimitiveKind::parse(get_str(m, "kind")?)
        .ok_or_else(|| IntelError::IndexError("unknown AI primitive kind".into()))?;
    Ok(AiPrimitiveSite {
        kind,
        scope_symbol: get_str(m, "scope_symbol")?.to_owned(),
        expr: get_str(m, "expr")?.to_owned(),
        line: get_usize(m, "line")?,
        col: get_usize(m, "col")?,
    })
}

fn parse_lang(raw: &str) -> Result<Language, IntelError> {
    match raw {
        "python" => Ok(Language::Python),
        "typescript" => Ok(Language::TypeScript),
        "tsx" => Ok(Language::Tsx),
        _ => Err(IntelError::IndexError(format!("unknown language '{raw}'"))),
    }
}

fn encode_syntax_summary(s: &SyntaxSummary) -> Result<JcsValue, IntelError> {
    let mut m = BTreeMap::new();
    m.insert(
        "ai_primitives".into(),
        JcsValue::Array(
            s.ai_primitives
                .iter()
                .map(encode_ai)
                .collect::<Result<_, _>>()?,
        ),
    );
    m.insert(
        "assignments".into(),
        JcsValue::Array(
            s.assignments
                .iter()
                .map(encode_assignment)
                .collect::<Result<_, _>>()?,
        ),
    );
    m.insert(
        "calls".into(),
        JcsValue::Array(s.calls.iter().map(encode_call).collect::<Result<_, _>>()?),
    );
    m.insert(
        "control_flow".into(),
        JcsValue::Array(
            s.control_flow
                .iter()
                .map(encode_cf)
                .collect::<Result<_, _>>()?,
        ),
    );
    m.insert(
        "dynamic_gaps".into(),
        JcsValue::Array(
            s.dynamic_gaps
                .iter()
                .map(encode_gap)
                .collect::<Result<_, _>>()?,
        ),
    );
    m.insert(
        "has_syntax_errors".into(),
        JcsValue::Bool(s.has_syntax_errors),
    );
    m.insert(
        "imports".into(),
        JcsValue::Array(
            s.imports
                .iter()
                .map(encode_import)
                .collect::<Result<_, _>>()?,
        ),
    );
    m.insert(
        "language".into(),
        JcsValue::String(s.language.as_str().into()),
    );
    m.insert(
        "symbols".into(),
        JcsValue::Array(
            s.symbols
                .iter()
                .map(encode_symbol)
                .collect::<Result<_, _>>()?,
        ),
    );
    Ok(JcsValue::Object(m))
}

fn decode_syntax_summary(v: &JcsValue) -> Result<SyntaxSummary, IntelError> {
    let m = get_obj(v, "syntax_summary")?;
    Ok(SyntaxSummary {
        language: parse_lang(get_str(m, "language")?)?,
        has_syntax_errors: get_bool(m, "has_syntax_errors")?,
        symbols: get_arr(m, "symbols")?
            .iter()
            .map(decode_symbol)
            .collect::<Result<_, _>>()?,
        imports: get_arr(m, "imports")?
            .iter()
            .map(decode_import)
            .collect::<Result<_, _>>()?,
        calls: get_arr(m, "calls")?
            .iter()
            .map(decode_call)
            .collect::<Result<_, _>>()?,
        assignments: get_arr(m, "assignments")?
            .iter()
            .map(decode_assignment)
            .collect::<Result<_, _>>()?,
        control_flow: get_arr(m, "control_flow")?
            .iter()
            .map(decode_cf)
            .collect::<Result<_, _>>()?,
        dynamic_gaps: get_arr(m, "dynamic_gaps")?
            .iter()
            .map(decode_gap)
            .collect::<Result<_, _>>()?,
        ai_primitives: get_arr(m, "ai_primitives")?
            .iter()
            .map(decode_ai)
            .collect::<Result<_, _>>()?,
    })
}

fn encode_semantic_entry(e: &SemanticModuleEntry) -> Result<JcsValue, IntelError> {
    let edges = e
        .resolved_edges
        .iter()
        .map(|edge| {
            let mut em = BTreeMap::new();
            em.insert(
                "callee_qualified".into(),
                JcsValue::String(edge.callee_qualified.clone()),
            );
            em.insert(
                "caller_qualified".into(),
                JcsValue::String(edge.caller_qualified.clone()),
            );
            em.insert(
                "is_conservative_indirect".into(),
                JcsValue::Bool(edge.is_conservative_indirect),
            );
            em.insert("line".into(), jcs_int(edge.line)?);
            em.insert(
                "source_file".into(),
                JcsValue::String(edge.source_file.clone()),
            );
            em.insert(
                "target_module_id".into(),
                JcsValue::String(edge.target_module_id.clone()),
            );
            Ok(JcsValue::Object(em))
        })
        .collect::<Result<Vec<_>, IntelError>>()?;

    let mut m = BTreeMap::new();
    m.insert(
        "ai_primitives".into(),
        JcsValue::Array(
            e.ai_primitives
                .iter()
                .map(encode_ai)
                .collect::<Result<_, _>>()?,
        ),
    );
    m.insert(
        "assignments".into(),
        JcsValue::Array(
            e.assignments
                .iter()
                .map(encode_assignment)
                .collect::<Result<_, _>>()?,
        ),
    );
    m.insert(
        "control_flow".into(),
        JcsValue::Array(
            e.control_flow
                .iter()
                .map(encode_cf)
                .collect::<Result<_, _>>()?,
        ),
    );
    m.insert(
        "dependency_module_ids".into(),
        encode_str_vec(&e.dependency_module_ids),
    );
    m.insert("entrypoints".into(), encode_str_vec(&e.entrypoints));
    m.insert(
        "file_sha256".into(),
        JcsValue::String(e.file_sha256.as_str().into()),
    );
    m.insert(
        "has_syntax_errors".into(),
        JcsValue::Bool(e.has_syntax_errors),
    );
    m.insert(
        "imports".into(),
        JcsValue::Array(
            e.imports
                .iter()
                .map(encode_import)
                .collect::<Result<_, _>>()?,
        ),
    );
    m.insert(
        "language".into(),
        JcsValue::String(e.language.as_str().into()),
    );
    m.insert(
        "logical_path".into(),
        JcsValue::String(e.logical_path.clone()),
    );
    m.insert("mcp_tools".into(), encode_str_vec(&e.mcp_tools));
    m.insert("module_id".into(), JcsValue::String(e.module_id.clone()));
    m.insert("resolved_edges".into(), JcsValue::Array(edges));
    m.insert(
        "semantic_key_digest".into(),
        JcsValue::String(e.semantic_key_digest.as_str().into()),
    );
    m.insert(
        "symbols".into(),
        JcsValue::Array(
            e.symbols
                .iter()
                .map(encode_symbol)
                .collect::<Result<_, _>>()?,
        ),
    );
    m.insert(
        "unresolved_imports".into(),
        encode_str_vec(&e.unresolved_imports),
    );
    m.insert(
        "unresolved_sites".into(),
        JcsValue::Array(
            e.unresolved_sites
                .iter()
                .map(encode_gap)
                .collect::<Result<_, _>>()?,
        ),
    );
    Ok(JcsValue::Object(m))
}

fn decode_semantic_entry(v: &JcsValue) -> Result<SemanticModuleEntry, IntelError> {
    let m = get_obj(v, "semantic_entry")?;
    let resolved_edges = get_arr(m, "resolved_edges")?
        .iter()
        .map(|ev| {
            let em = get_obj(ev, "resolved_edge")?;
            Ok(ResolvedCallEdge {
                caller_qualified: get_str(em, "caller_qualified")?.to_owned(),
                callee_qualified: get_str(em, "callee_qualified")?.to_owned(),
                line: get_usize(em, "line")?,
                is_conservative_indirect: get_bool(em, "is_conservative_indirect")?,
                target_module_id: get_str(em, "target_module_id")?.to_owned(),
                source_file: get_str(em, "source_file")?.to_owned(),
            })
        })
        .collect::<Result<Vec<_>, IntelError>>()?;

    Ok(SemanticModuleEntry {
        module_id: get_str(m, "module_id")?.to_owned(),
        logical_path: get_str(m, "logical_path")?.to_owned(),
        file_sha256: Sha256Digest::parse(get_str(m, "file_sha256")?)?,
        language: parse_lang(get_str(m, "language")?)?,
        has_syntax_errors: get_bool(m, "has_syntax_errors")?,
        symbols: get_arr(m, "symbols")?
            .iter()
            .map(decode_symbol)
            .collect::<Result<_, _>>()?,
        imports: get_arr(m, "imports")?
            .iter()
            .map(decode_import)
            .collect::<Result<_, _>>()?,
        resolved_edges,
        unresolved_sites: get_arr(m, "unresolved_sites")?
            .iter()
            .map(decode_gap)
            .collect::<Result<_, _>>()?,
        unresolved_imports: decode_str_vec(m, "unresolved_imports")?,
        entrypoints: decode_str_vec(m, "entrypoints")?,
        mcp_tools: decode_str_vec(m, "mcp_tools")?,
        ai_primitives: get_arr(m, "ai_primitives")?
            .iter()
            .map(decode_ai)
            .collect::<Result<_, _>>()?,
        assignments: get_arr(m, "assignments")?
            .iter()
            .map(decode_assignment)
            .collect::<Result<_, _>>()?,
        control_flow: get_arr(m, "control_flow")?
            .iter()
            .map(decode_cf)
            .collect::<Result<_, _>>()?,
        dependency_module_ids: decode_str_vec(m, "dependency_module_ids")?,
        semantic_key_digest: Sha256Digest::parse(get_str(m, "semantic_key_digest")?)?,
    })
}
