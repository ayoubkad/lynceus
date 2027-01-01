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

use crate::summaries::{
    DeclaredDependency, ResolvedDependency, is_exact_pinned_pypi_version, is_exact_pinned_version,
    normalize_package_name,
};

const INDEX_SCHEMA_VERSION: i64 = 4;
const MAX_SOURCE_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CACHE_PAYLOAD_BYTES: usize = 32 * 1024 * 1024;
const MAX_LOCKFILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_LOCKFILE_ENTRIES: usize = 50_000;
const MAX_LOCKFILE_DEPTH: usize = 32;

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

        let mut inventory = self.extract_inventory_cached(session)?;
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
        impl HasSyntaxAndPath for FileWork {
            fn syntax(&self) -> &SyntaxSummary {
                &self.syntax
            }
            fn logical_path(&self) -> &str {
                &self.logical_path
            }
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

        // Build global module-to-exported-symbols map and propagate TS re-exports to fixed point.
        let mut exports_by_module: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut namespace_exports: BTreeMap<(String, String), String> = BTreeMap::new();
        for (mod_id, fw) in &files {
            let mut exps = BTreeMap::new();
            for sym in &fw.syntax.symbols {
                if sym.exported {
                    exps.insert(sym.name.clone(), sym.qualified_name.clone());
                }
            }
            exports_by_module.insert(mod_id.clone(), exps);
        }
        if propagate_reexports(&files, &mut exports_by_module, &mut namespace_exports) {
            inventory
                .manifest_gaps
                .push("reexport-propagation-truncated".to_owned());
            inventory.manifest_gaps.sort();
            inventory.manifest_gaps.dedup();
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
            for ((ns_mod, ns_name), target_mod) in &namespace_exports {
                if ns_mod == mod_id {
                    exps_json.push(JcsValue::String(format!("ns:{ns_name}={target_mod}")));
                }
            }
            exps_json.sort_by(|a, b| match (a, b) {
                (JcsValue::String(sa), JcsValue::String(sb)) => sa.cmp(sb),
                _ => std::cmp::Ordering::Equal,
            });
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
                &namespace_exports,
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
             );
             CREATE TABLE lockfile_entries (
                 lockfile_path TEXT NOT NULL,
                 lockfile_sha256 TEXT NOT NULL,
                 ecosystem TEXT NOT NULL,
                 package_name TEXT NOT NULL,
                 version TEXT NOT NULL,
                 direct INTEGER NOT NULL,
                 PRIMARY KEY (lockfile_path, ecosystem, package_name, version)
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

fn propagate_reexports<T>(
    files: &BTreeMap<String, T>,
    exports_by_module: &mut BTreeMap<String, BTreeMap<String, String>>,
    namespace_exports: &mut BTreeMap<(String, String), String>,
) -> bool
where
    T: HasSyntaxAndPath,
{
    let max_iters = files.len().clamp(1, 32);
    let mut truncated = false;
    for iter_idx in 0..max_iters {
        let mut changed = false;
        for (mod_id, fw) in files {
            for imp in &fw.syntax().imports {
                if imp.is_dynamic || imp.reexports.is_empty() {
                    continue;
                }
                let Some(target_mod) =
                    resolve_import_module(mod_id, fw.logical_path(), &imp.raw_module, files)
                else {
                    continue;
                };
                let target_exps = exports_by_module
                    .get(&target_mod)
                    .cloned()
                    .unwrap_or_default();
                let mod_exps = exports_by_module.entry(mod_id.clone()).or_default();
                for (src_name, exp_name) in &imp.reexports {
                    if src_name == "*" && exp_name == "*" {
                        for (k, v) in &target_exps {
                            if !mod_exps.contains_key(k) {
                                mod_exps.insert(k.clone(), v.clone());
                                changed = true;
                            }
                        }
                    } else if src_name == "*" {
                        let key = (mod_id.clone(), exp_name.clone());
                        if let std::collections::btree_map::Entry::Vacant(e) =
                            namespace_exports.entry(key)
                        {
                            e.insert(target_mod.clone());
                            changed = true;
                        }
                    } else if let Some(qname) = target_exps.get(src_name)
                        && !mod_exps.contains_key(exp_name)
                    {
                        mod_exps.insert(exp_name.clone(), qname.clone());
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
        if iter_idx + 1 == max_iters {
            truncated = true;
        }
    }
    truncated
}

trait HasSyntaxAndPath {
    fn syntax(&self) -> &SyntaxSummary;
    fn logical_path(&self) -> &str;
}

impl IncrementalIndex {
    fn load_lockfile_cache(
        &self,
        lockfile_path: &str,
        lockfile_sha256: &str,
    ) -> Result<Option<Vec<ResolvedDependency>>, IntelError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT ecosystem, package_name, version, direct FROM lockfile_entries \
                 WHERE lockfile_path = ?1 AND lockfile_sha256 = ?2 \
                 ORDER BY ecosystem, package_name, version",
            )
            .map_err(|e| IntelError::IndexError(format!("prepare lockfile cache lookup: {e}")))?;
        let mut rows = stmt
            .query(params![lockfile_path, lockfile_sha256])
            .map_err(|e| IntelError::IndexError(format!("query lockfile cache: {e}")))?;
        let mut out = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| IntelError::IndexError(format!("read lockfile row: {e}")))?
        {
            let ecosystem: String = row
                .get(0)
                .map_err(|e| IntelError::IndexError(format!("decode lock ecosystem: {e}")))?;
            let name: String = row
                .get(1)
                .map_err(|e| IntelError::IndexError(format!("decode lock name: {e}")))?;
            let version: String = row
                .get(2)
                .map_err(|e| IntelError::IndexError(format!("decode lock version: {e}")))?;
            let direct_int: i64 = row
                .get(3)
                .map_err(|e| IntelError::IndexError(format!("decode lock direct: {e}")))?;
            out.push(ResolvedDependency {
                ecosystem,
                name,
                version,
                source_file: lockfile_path.to_owned(),
                direct: direct_int != 0,
            });
        }
        if out.is_empty() {
            Ok(None)
        } else {
            Ok(Some(out))
        }
    }

    fn persist_lockfile_cache(
        &self,
        active_lockfiles: &BTreeMap<String, (String, Vec<ResolvedDependency>)>,
    ) -> Result<(), IntelError> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| IntelError::IndexError(format!("begin lockfile cache tx: {e}")))?;
        let mut existing_paths = Vec::new();
        {
            let mut stmt = tx
                .prepare("SELECT DISTINCT lockfile_path FROM lockfile_entries")
                .map_err(|e| IntelError::IndexError(format!("list cached lockfiles: {e}")))?;
            let mut rows = stmt
                .query([])
                .map_err(|e| IntelError::IndexError(format!("query cached lockfiles: {e}")))?;
            while let Some(row) = rows
                .next()
                .map_err(|e| IntelError::IndexError(format!("read lockfile path: {e}")))?
            {
                let p: String = row
                    .get(0)
                    .map_err(|e| IntelError::IndexError(format!("decode lockfile path: {e}")))?;
                existing_paths.push(p);
            }
        }
        for stale in existing_paths {
            if !active_lockfiles.contains_key(&stale) {
                tx.execute(
                    "DELETE FROM lockfile_entries WHERE lockfile_path = ?1",
                    params![stale],
                )
                .map_err(|e| IntelError::IndexError(format!("delete stale lockfile: {e}")))?;
            }
        }
        for (lock_path, (sha, entries)) in active_lockfiles {
            tx.execute(
                "DELETE FROM lockfile_entries WHERE lockfile_path = ?1",
                params![lock_path],
            )
            .map_err(|e| IntelError::IndexError(format!("refresh lockfile rows: {e}")))?;
            for dep in entries {
                tx.execute(
                    "INSERT INTO lockfile_entries \
                     (lockfile_path, lockfile_sha256, ecosystem, package_name, version, direct) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                     ON CONFLICT(lockfile_path, ecosystem, package_name, version) DO UPDATE SET \
                     lockfile_sha256 = excluded.lockfile_sha256, \
                     direct = MAX(lockfile_entries.direct, excluded.direct)",
                    params![
                        lock_path,
                        sha,
                        dep.ecosystem,
                        dep.name,
                        dep.version,
                        if dep.direct { 1i64 } else { 0i64 },
                    ],
                )
                .map_err(|e| IntelError::IndexError(format!("insert lockfile entry: {e}")))?;
            }
        }
        tx.commit()
            .map_err(|e| IntelError::IndexError(format!("commit lockfile cache tx: {e}")))?;
        Ok(())
    }

    fn extract_inventory_cached(
        &self,
        session: &RepoSession,
    ) -> Result<InventorySummary, IntelError> {
        extract_inventory_inner(session, Some(self))
    }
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
    namespace_exports: &BTreeMap<(String, String), String>,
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
                    } else if let Some(ns_target) =
                        namespace_exports.get(&(target_mod.clone(), name.clone()))
                    {
                        module_aliases.insert(name.clone(), ns_target.clone());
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

fn extract_inventory_inner(
    session: &RepoSession,
    cache: Option<&IncrementalIndex>,
) -> Result<InventorySummary, IntelError> {
    let mut inv = InventorySummary::default();
    let mut config_items: BTreeMap<String, JcsValue> = BTreeMap::new();
    let mut dep_items: BTreeSet<String> = BTreeSet::new();
    let mut active_lockfiles: BTreeMap<String, (String, Vec<ResolvedDependency>)> = BTreeMap::new();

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
            if file_name == "Pipfile.lock" {
                let cached = cache.and_then(|c| {
                    c.load_lockfile_cache(p, entry.sha256.as_str())
                        .ok()
                        .flatten()
                });
                if let Some(entries) = cached {
                    for dep in &entries {
                        inv.declared_dependencies
                            .push(format!("{}=={}", dep.name, dep.version));
                    }
                    inv.resolved_dependencies.extend(entries.clone());
                    active_lockfiles
                        .insert(p.to_owned(), (entry.sha256.as_str().to_owned(), entries));
                } else {
                    match session
                        .resolve_logical_path(p)
                        .and_then(|h| session.read_file_bytes(&h, MAX_LOCKFILE_BYTES))
                        .and_then(|bytes| parse_pipfile_lock(p, &bytes))
                    {
                        Ok(entries) => {
                            for dep in &entries {
                                inv.declared_dependencies
                                    .push(format!("{}=={}", dep.name, dep.version));
                            }
                            inv.resolved_dependencies.extend(entries.clone());
                            active_lockfiles
                                .insert(p.to_owned(), (entry.sha256.as_str().to_owned(), entries));
                        }
                        Err(_) => inv.manifest_gaps.push(format!("unparseable-manifest:{p}")),
                    }
                }
            } else {
                match session
                    .resolve_logical_path(p)
                    .and_then(|h| session.read_file_bytes(&h, MAX_LOCKFILE_BYTES))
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
                                    if let Some(rec) = parse_python_declared_dep(trimmed, p, true) {
                                        inv.declared_dep_records.push(rec);
                                    }
                                }
                            }
                        } else if file_name == "pyproject.toml" {
                            match parse_pyproject_dependencies(&bytes) {
                                Ok(deps) => {
                                    for d in &deps {
                                        if let Some(rec) = parse_python_declared_dep(d, p, true) {
                                            inv.declared_dep_records.push(rec);
                                        }
                                    }
                                    inv.declared_dependencies.extend(deps);
                                }
                                Err(_) => {
                                    inv.manifest_gaps.push(format!("unparseable-manifest:{p}"))
                                }
                            }
                        } else if matches!(file_name, "uv.lock" | "poetry.lock") {
                            match parse_lock_packages(&bytes) {
                                Ok(deps) => {
                                    let mut locked = Vec::new();
                                    for d in &deps {
                                        if let Some((name, ver)) = d.split_once("==")
                                            && is_exact_pinned_pypi_version(ver)
                                        {
                                            locked.push(ResolvedDependency {
                                                ecosystem: "PyPI".to_owned(),
                                                name: normalize_package_name("PyPI", name),
                                                version: ver.trim().to_owned(),
                                                source_file: p.to_owned(),
                                                direct: false,
                                            });
                                        }
                                    }
                                    inv.declared_dependencies.extend(deps);
                                    inv.resolved_dependencies.extend(locked.clone());
                                    active_lockfiles.insert(
                                        p.to_owned(),
                                        (entry.sha256.as_str().to_owned(), locked),
                                    );
                                }
                                Err(_) => {
                                    inv.manifest_gaps.push(format!("unparseable-manifest:{p}"))
                                }
                            }
                        }
                    }
                    Err(_) => {
                        inv.manifest_gaps.push(format!("unreadable-manifest:{p}"));
                    }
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
                                    inv.declared_dep_records.push(DeclaredDependency {
                                        ecosystem: "npm".to_owned(),
                                        name: normalize_package_name("npm", name),
                                        version_spec: ver_s.to_owned(),
                                        source_file: p.to_owned(),
                                        direct: true,
                                    });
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
            } else if file_name == "package-lock.json" {
                let cached = cache.and_then(|c| {
                    c.load_lockfile_cache(p, entry.sha256.as_str())
                        .ok()
                        .flatten()
                });
                if let Some(entries) = cached {
                    for dep in &entries {
                        inv.declared_dependencies
                            .push(format!("{}@{}", dep.name, dep.version));
                    }
                    inv.resolved_dependencies.extend(entries.clone());
                    active_lockfiles
                        .insert(p.to_owned(), (entry.sha256.as_str().to_owned(), entries));
                } else {
                    match session
                        .resolve_logical_path(p)
                        .and_then(|h| session.read_file_bytes(&h, MAX_LOCKFILE_BYTES))
                        .and_then(|bytes| parse_package_lock_json(p, &bytes))
                    {
                        Ok(entries) => {
                            for dep in &entries {
                                inv.declared_dependencies
                                    .push(format!("{}@{}", dep.name, dep.version));
                            }
                            inv.resolved_dependencies.extend(entries.clone());
                            active_lockfiles
                                .insert(p.to_owned(), (entry.sha256.as_str().to_owned(), entries));
                        }
                        Err(_) => inv.manifest_gaps.push(format!("unparseable-manifest:{p}")),
                    }
                }
            } else if file_name == "pnpm-lock.yaml" {
                let cached = cache.and_then(|c| {
                    c.load_lockfile_cache(p, entry.sha256.as_str())
                        .ok()
                        .flatten()
                });
                if let Some(entries) = cached {
                    for dep in &entries {
                        inv.declared_dependencies
                            .push(format!("{}@{}", dep.name, dep.version));
                    }
                    inv.resolved_dependencies.extend(entries.clone());
                    active_lockfiles
                        .insert(p.to_owned(), (entry.sha256.as_str().to_owned(), entries));
                } else {
                    match session
                        .resolve_logical_path(p)
                        .and_then(|h| session.read_file_bytes(&h, MAX_LOCKFILE_BYTES))
                        .and_then(|bytes| parse_pnpm_lock_yaml(p, &bytes))
                    {
                        Ok(entries) => {
                            for dep in &entries {
                                inv.declared_dependencies
                                    .push(format!("{}@{}", dep.name, dep.version));
                            }
                            inv.resolved_dependencies.extend(entries.clone());
                            active_lockfiles
                                .insert(p.to_owned(), (entry.sha256.as_str().to_owned(), entries));
                        }
                        Err(_) => inv.manifest_gaps.push(format!("unparseable-manifest:{p}")),
                    }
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

    if let Some(c) = cache {
        c.persist_lockfile_cache(&active_lockfiles)?;
    }

    inv.python_manifests.sort();
    inv.ts_manifests.sort();
    inv.tsconfig_files.sort();
    inv.unresolved_tsconfig_aliases.sort();
    inv.unresolved_tsconfig_aliases.dedup();
    inv.native_extensions.sort();
    inv.declared_dependencies.sort();
    inv.declared_dependencies.dedup();
    inv.declared_dep_records.sort();
    inv.declared_dep_records.dedup();
    inv.resolved_dependencies.sort();
    inv.resolved_dependencies.dedup();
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

fn parse_python_declared_dep(
    spec: &str,
    source_file: &str,
    direct: bool,
) -> Option<DeclaredDependency> {
    let trimmed = spec.split(';').next()?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let split_idx = trimmed
        .find(['=', '<', '>', '!', '~', '[', '@', ' '])
        .unwrap_or(trimmed.len());
    let name_raw = trimmed[..split_idx].trim();
    if name_raw.is_empty() {
        return None;
    }
    let ver_spec = trimmed[split_idx..].trim();
    Some(DeclaredDependency {
        ecosystem: "PyPI".to_owned(),
        name: normalize_package_name("PyPI", name_raw),
        version_spec: ver_spec.to_owned(),
        source_file: source_file.to_owned(),
        direct,
    })
}

fn parse_package_lock_json(
    source_file: &str,
    bytes: &[u8],
) -> Result<Vec<ResolvedDependency>, IntelError> {
    if bytes.len() > MAX_LOCKFILE_BYTES {
        return Err(IntelError::IndexError(
            "package-lock.json exceeds size cap".into(),
        ));
    }
    let val = parse_strict_json(bytes, MAX_LOCKFILE_BYTES)
        .map_err(|e| IntelError::IndexError(format!("package-lock.json parse error: {e}")))?;
    let JcsValue::Object(root) = val else {
        return Err(IntelError::IndexError(
            "package-lock.json root must be an object".into(),
        ));
    };
    let lock_ver = match root.get("lockfileVersion") {
        Some(JcsValue::Int(n)) => n.get(),
        _ => {
            return Err(IntelError::IndexError(
                "package-lock.json missing integer lockfileVersion".into(),
            ));
        }
    };
    if !matches!(lock_ver, 1..=3) {
        return Err(IntelError::IndexError(format!(
            "unsupported package-lock.json lockfileVersion {lock_ver}"
        )));
    }
    let mut direct_names = BTreeSet::new();
    let mut out = BTreeMap::<(String, String), ResolvedDependency>::new();

    if let Some(JcsValue::Object(pkgs)) = root.get("packages") {
        if let Some(JcsValue::Object(root_pkg)) = pkgs.get("") {
            for sec in ["dependencies", "devDependencies", "optionalDependencies"] {
                if let Some(JcsValue::Object(sec_map)) = root_pkg.get(sec) {
                    for name in sec_map.keys() {
                        direct_names.insert(normalize_package_name("npm", name));
                    }
                }
            }
        }
        for (pkg_key, pkg_val) in pkgs {
            if pkg_key.is_empty() {
                continue;
            }
            if out.len() >= MAX_LOCKFILE_ENTRIES {
                return Err(IntelError::IndexError(
                    "package-lock.json entry count exceeds cap".into(),
                ));
            }
            let JcsValue::Object(pm) = pkg_val else {
                return Err(IntelError::IndexError(
                    "package-lock.json packages entry must be an object".into(),
                ));
            };
            if let Some(link_val) = pm.get("link")
                && !matches!(link_val, JcsValue::Bool(false))
            {
                return Err(IntelError::IndexError(format!(
                    "package-lock.json entry '{pkg_key}' is a local link or has invalid link field"
                )));
            }
            if let Some(resolved_val) = pm.get("resolved") {
                let JcsValue::String(resolved) = resolved_val else {
                    return Err(IntelError::IndexError(format!(
                        "package-lock.json entry '{pkg_key}' has non-string resolved field"
                    )));
                };
                if !is_registry_npm_resolved(resolved) {
                    return Err(IntelError::IndexError(format!(
                        "package-lock.json entry '{pkg_key}' has non-registry resolved '{resolved}'"
                    )));
                }
            }
            let Some(JcsValue::String(ver)) = pm.get("version") else {
                return Err(IntelError::IndexError(format!(
                    "package-lock.json entry '{pkg_key}' missing version string"
                )));
            };
            if !is_exact_pinned_version(ver) {
                return Err(IntelError::IndexError(format!(
                    "package-lock.json entry '{pkg_key}' has non-exact version '{ver}'"
                )));
            }
            let raw_name = pkg_key
                .rsplit("node_modules/")
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    IntelError::IndexError(format!(
                        "package-lock.json invalid package key '{pkg_key}'"
                    ))
                })?;
            let norm_name = normalize_package_name("npm", raw_name);
            if let Some(name_val) = pm.get("name") {
                let JcsValue::String(alias_name) = name_val else {
                    return Err(IntelError::IndexError(format!(
                        "package-lock.json entry '{pkg_key}' has non-string name field"
                    )));
                };
                if normalize_package_name("npm", alias_name) != norm_name {
                    return Err(IntelError::IndexError(format!(
                        "package-lock.json entry '{pkg_key}' aliases '{alias_name}'"
                    )));
                }
            }
            let is_direct = pkg_key.matches("node_modules/").count() == 1
                && (direct_names.is_empty() || direct_names.contains(&norm_name));
            out.entry((norm_name.clone(), ver.clone()))
                .and_modify(|e| {
                    if is_direct {
                        e.direct = true;
                    }
                })
                .or_insert_with(|| ResolvedDependency {
                    ecosystem: "npm".to_owned(),
                    name: norm_name,
                    version: ver.clone(),
                    source_file: source_file.to_owned(),
                    direct: is_direct,
                });
        }
        return Ok(out.into_values().collect());
    }

    if let Some(JcsValue::Object(deps)) = root.get("dependencies") {
        collect_npm_v1_dependencies(deps, source_file, 0, &mut out)?;
        return Ok(out.into_values().collect());
    }

    Err(IntelError::IndexError(
        "package-lock.json missing both 'packages' and 'dependencies'".into(),
    ))
}

fn is_registry_npm_resolved(resolved: &str) -> bool {
    if resolved.is_empty()
        || resolved.trim() != resolved
        || !resolved.starts_with("https://")
        || resolved.contains('\\')
        || resolved.contains('?')
        || resolved.contains('#')
        || resolved
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x21 || b == 0x7f)
    {
        return false;
    }
    let after_scheme = &resolved["https://".len()..];
    let Some((authority, path_rest)) = after_scheme.split_once('/') else {
        return false;
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('%')
        || !matches!(authority, "registry.npmjs.org" | "registry.yarnpkg.com")
    {
        return false;
    }
    let path_lower = path_rest.to_ascii_lowercase();
    !path_rest.is_empty()
        && path_rest.len() > ".tgz".len()
        && !path_rest.contains("..")
        && !path_lower.ends_with(".git")
        && !path_lower.contains(".git/")
        && path_lower.ends_with(".tgz")
}

fn collect_npm_v1_dependencies(
    deps: &BTreeMap<String, JcsValue>,
    source_file: &str,
    depth: usize,
    out: &mut BTreeMap<(String, String), ResolvedDependency>,
) -> Result<(), IntelError> {
    if depth > MAX_LOCKFILE_DEPTH {
        return Err(IntelError::IndexError(
            "package-lock.json v1 dependency nesting exceeded cap".into(),
        ));
    }
    for (raw_name, val) in deps {
        if out.len() >= MAX_LOCKFILE_ENTRIES {
            return Err(IntelError::IndexError(
                "package-lock.json entry count exceeds cap".into(),
            ));
        }
        let JcsValue::Object(dm) = val else {
            return Err(IntelError::IndexError(
                "package-lock.json v1 dependency must be an object".into(),
            ));
        };
        let Some(JcsValue::String(ver)) = dm.get("version") else {
            return Err(IntelError::IndexError(format!(
                "package-lock.json v1 dependency '{raw_name}' missing version string"
            )));
        };
        let ver_lower = ver.to_ascii_lowercase();
        if ver_lower.starts_with("file:")
            || ver_lower.starts_with("link:")
            || ver_lower.starts_with("git+")
            || ver_lower.starts_with("git://")
            || ver_lower.starts_with("http://")
            || ver_lower.starts_with("https://")
            || ver_lower.starts_with("github:")
            || ver_lower.starts_with("gitlab:")
            || ver_lower.starts_with("bitbucket:")
            || ver_lower.starts_with("ssh://")
        {
            return Err(IntelError::IndexError(format!(
                "package-lock.json v1 dependency '{raw_name}' uses local/git/URL version '{ver}'"
            )));
        }
        if let Some(resolved_val) = dm.get("resolved") {
            let JcsValue::String(resolved) = resolved_val else {
                return Err(IntelError::IndexError(format!(
                    "package-lock.json v1 dependency '{raw_name}' has non-string resolved field"
                )));
            };
            if !is_registry_npm_resolved(resolved) {
                return Err(IntelError::IndexError(format!(
                    "package-lock.json v1 dependency '{raw_name}' has non-registry resolved '{resolved}'"
                )));
            }
        }
        if !is_exact_pinned_version(ver) {
            return Err(IntelError::IndexError(format!(
                "package-lock.json v1 dependency '{raw_name}' has non-exact version '{ver}'"
            )));
        }
        let norm_name = normalize_package_name("npm", raw_name);
        if let Some(name_val) = dm.get("name") {
            let JcsValue::String(alias_name) = name_val else {
                return Err(IntelError::IndexError(format!(
                    "package-lock.json v1 dependency '{raw_name}' has non-string name field"
                )));
            };
            if normalize_package_name("npm", alias_name) != norm_name {
                return Err(IntelError::IndexError(format!(
                    "package-lock.json v1 dependency '{raw_name}' aliases '{alias_name}'"
                )));
            }
        }
        let is_direct = depth == 0;
        out.entry((norm_name.clone(), ver.clone()))
            .and_modify(|e| {
                if is_direct {
                    e.direct = true;
                }
            })
            .or_insert_with(|| ResolvedDependency {
                ecosystem: "npm".to_owned(),
                name: norm_name,
                version: ver.clone(),
                source_file: source_file.to_owned(),
                direct: is_direct,
            });
        if let Some(JcsValue::Object(nested)) = dm.get("dependencies") {
            collect_npm_v1_dependencies(nested, source_file, depth + 1, out)?;
        }
    }
    Ok(())
}

fn parse_pipfile_lock(
    source_file: &str,
    bytes: &[u8],
) -> Result<Vec<ResolvedDependency>, IntelError> {
    if bytes.len() > MAX_LOCKFILE_BYTES {
        return Err(IntelError::IndexError(
            "Pipfile.lock exceeds size cap".into(),
        ));
    }
    let val = parse_strict_json(bytes, MAX_LOCKFILE_BYTES)
        .map_err(|e| IntelError::IndexError(format!("Pipfile.lock parse error: {e}")))?;
    let JcsValue::Object(root) = val else {
        return Err(IntelError::IndexError(
            "Pipfile.lock root must be an object".into(),
        ));
    };
    let mut saw_section = false;
    let mut out = BTreeMap::<(String, String), ResolvedDependency>::new();
    for section in ["default", "develop"] {
        let Some(sec_val) = root.get(section) else {
            continue;
        };
        saw_section = true;
        let JcsValue::Object(sec_map) = sec_val else {
            return Err(IntelError::IndexError(format!(
                "Pipfile.lock section '{section}' must be an object"
            )));
        };
        for (raw_name, meta_val) in sec_map {
            if out.len() >= MAX_LOCKFILE_ENTRIES {
                return Err(IntelError::IndexError(
                    "Pipfile.lock entry count exceeds cap".into(),
                ));
            }
            let JcsValue::Object(meta) = meta_val else {
                return Err(IntelError::IndexError(format!(
                    "Pipfile.lock entry '{raw_name}' must be an object"
                )));
            };
            // M6A-05 / P2-03: fail closed on any editable value other than false or non-registry source overrides.
            if let Some(ed) = meta.get("editable")
                && !matches!(ed, JcsValue::Bool(false))
            {
                return Err(IntelError::IndexError(format!(
                    "Pipfile.lock entry '{raw_name}' uses editable or non-boolean editable field"
                )));
            }
            if [
                "path",
                "git",
                "file",
                "hg",
                "svn",
                "bzr",
                "ref",
                "url",
                "subdirectory",
                "vcs",
                "uri",
                "index",
            ]
            .iter()
            .any(|k| meta.contains_key(*k))
            {
                return Err(IntelError::IndexError(format!(
                    "Pipfile.lock entry '{raw_name}' uses non-registry source override"
                )));
            }
            let Some(JcsValue::String(ver_raw)) = meta.get("version") else {
                return Err(IntelError::IndexError(format!(
                    "Pipfile.lock entry '{raw_name}' missing version string"
                )));
            };
            let Some(stripped) = ver_raw.strip_prefix("==") else {
                return Err(IntelError::IndexError(format!(
                    "Pipfile.lock entry '{raw_name}' version must start with '=='"
                )));
            };
            if !is_exact_pinned_pypi_version(stripped) {
                return Err(IntelError::IndexError(format!(
                    "Pipfile.lock entry '{raw_name}' has invalid pinned version '{stripped}'"
                )));
            }
            let norm_name = normalize_package_name("PyPI", raw_name);
            out.entry((norm_name.clone(), stripped.to_owned()))
                .or_insert_with(|| ResolvedDependency {
                    ecosystem: "PyPI".to_owned(),
                    name: norm_name,
                    version: stripped.to_owned(),
                    source_file: source_file.to_owned(),
                    direct: true,
                });
        }
    }
    if !saw_section {
        return Err(IntelError::IndexError(
            "Pipfile.lock missing both 'default' and 'develop' sections".into(),
        ));
    }
    Ok(out.into_values().collect())
}

fn parse_pnpm_lock_yaml(
    source_file: &str,
    bytes: &[u8],
) -> Result<Vec<ResolvedDependency>, IntelError> {
    if bytes.len() > MAX_LOCKFILE_BYTES {
        return Err(IntelError::IndexError(
            "pnpm-lock.yaml exceeds size cap".into(),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| IntelError::IndexError("pnpm-lock.yaml is not valid UTF-8".into()))?;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TopSection {
        None,
        Importers,
        Packages,
        PatchedDependencies,
        Other,
    }

    let mut lock_version: Option<String> = None;
    let mut saw_known_section = false;
    let mut section = TopSection::None;
    let mut seen_top_keys = BTreeSet::<String>::new();
    let mut in_importer_dep_group = false;
    let mut importer_dep_group_indent = 0usize;
    let mut current_dep: Option<(String, Option<String>, Option<String>)> = None;
    let mut current_dep_indent = 0usize;
    let mut in_package_header = false;
    let mut in_pkg_resolution = false;
    let mut seen_package_keys = BTreeSet::<String>::new();
    let mut out = BTreeMap::<(String, String), ResolvedDependency>::new();

    let flush_importer_dep = |cur: &mut Option<(String, Option<String>, Option<String>)>,
                              out_map: &mut BTreeMap<(String, String), ResolvedDependency>|
     -> Result<(), IntelError> {
        let Some((dep_name, spec_opt, ver_opt)) = cur.take() else {
            return Ok(());
        };
        if let Some(spec_val) = spec_opt.as_deref()
            && (is_patched_pnpm_marker(spec_val) || is_local_pnpm_spec(spec_val))
        {
            return Err(IntelError::IndexError(format!(
                "pnpm-lock.yaml importer '{dep_name}' uses patched or local specifier '{spec_val}'"
            )));
        }
        if let Some(ver_raw) = ver_opt.as_deref() {
            if is_patched_pnpm_marker(ver_raw) || is_local_pnpm_spec(ver_raw) {
                return Err(IntelError::IndexError(format!(
                    "pnpm-lock.yaml importer '{dep_name}' uses patched or local version '{ver_raw}'"
                )));
            }
            let clean_ver = strip_pnpm_peer_suffix(ver_raw);
            if is_exact_pinned_version(&clean_ver) {
                insert_pnpm_dep(out_map, &dep_name, &clean_ver, source_file, true)?;
            }
        }
        Ok(())
    };

    for raw_line in text.lines() {
        let stripped_comment = strip_yaml_comment(raw_line)?;
        if stripped_comment.trim().is_empty() || matches!(stripped_comment.trim(), "---" | "...") {
            continue;
        }
        let leading_tabs = stripped_comment.bytes().take_while(|b| *b == b'\t').count();
        let leading_spaces = stripped_comment.bytes().take_while(|b| *b == b' ').count();
        if leading_tabs > 0 || stripped_comment[leading_spaces..].starts_with('\t') {
            return Err(IntelError::IndexError(
                "pnpm-lock.yaml forbids tab indentation".into(),
            ));
        }
        let trimmed = stripped_comment.trim();
        if has_unquoted_yaml_anchor_or_alias(trimmed) {
            return Err(IntelError::IndexError(
                "pnpm-lock.yaml forbids YAML anchors/aliases (&/*)".into(),
            ));
        }
        if trimmed.starts_with('-') {
            return Err(IntelError::IndexError(
                "pnpm-lock.yaml forbids unsupported YAML sequence syntax".into(),
            ));
        }
        let (raw_key, raw_val) = split_yaml_mapping_line(trimmed)?;
        let key = unquote_yaml_scalar(raw_key)?;
        let val = raw_val.trim();
        if key == "<<" {
            return Err(IntelError::IndexError(
                "pnpm-lock.yaml forbids YAML merge keys (<<)".into(),
            ));
        }
        let allow_pkg_metadata_flow = section == TopSection::Packages
            && in_package_header
            && leading_spaces >= 4
            && matches!(
                key.as_str(),
                "resolution"
                    | "engines"
                    | "peerDependencies"
                    | "peerDependenciesMeta"
                    | "dependencies"
                    | "optionalDependencies"
            );
        if !allow_pkg_metadata_flow && has_unquoted_yaml_flow(trimmed) {
            return Err(IntelError::IndexError(
                "pnpm-lock.yaml forbids unsupported YAML flow syntax".into(),
            ));
        }

        if leading_spaces == 0 {
            flush_importer_dep(&mut current_dep, &mut out)?;
            in_importer_dep_group = false;
            in_package_header = false;
            in_pkg_resolution = false;
            if matches!(
                key.as_str(),
                "lockfileVersion" | "importers" | "packages" | "patchedDependencies"
            ) && !seen_top_keys.insert(key.clone())
            {
                return Err(IntelError::IndexError(format!(
                    "duplicate top-level key '{key}' in pnpm-lock.yaml"
                )));
            }
            if key == "lockfileVersion" {
                let v = unquote_yaml_scalar(val)?;
                if v.is_empty() || !v.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                    return Err(IntelError::IndexError(format!(
                        "invalid pnpm lockfileVersion '{v}'"
                    )));
                }
                lock_version = Some(v);
                section = TopSection::Other;
            } else if key == "importers" {
                if !val.is_empty() {
                    return Err(IntelError::IndexError(
                        "pnpm-lock.yaml 'importers' section header must have empty value".into(),
                    ));
                }
                saw_known_section = true;
                section = TopSection::Importers;
            } else if key == "packages" {
                if !val.is_empty() {
                    return Err(IntelError::IndexError(
                        "pnpm-lock.yaml 'packages' section header must have empty value".into(),
                    ));
                }
                saw_known_section = true;
                section = TopSection::Packages;
            } else if key == "patchedDependencies" {
                if !val.is_empty() {
                    return Err(IntelError::IndexError(
                        "pnpm-lock.yaml 'patchedDependencies' section header must have empty value"
                            .into(),
                    ));
                }
                section = TopSection::PatchedDependencies;
            } else {
                section = TopSection::Other;
            }
            continue;
        }

        if leading_spaces == 1 || !leading_spaces.is_multiple_of(2) {
            return Err(IntelError::IndexError(format!(
                "unexpected odd indentation ({leading_spaces}) in pnpm-lock.yaml"
            )));
        }

        match section {
            TopSection::Importers => {
                if in_importer_dep_group && leading_spaces <= importer_dep_group_indent {
                    flush_importer_dep(&mut current_dep, &mut out)?;
                    in_importer_dep_group = false;
                }
                if !in_importer_dep_group {
                    if matches!(
                        key.as_str(),
                        "dependencies" | "devDependencies" | "optionalDependencies"
                    ) {
                        if !val.is_empty() {
                            return Err(IntelError::IndexError(format!(
                                "pnpm-lock.yaml '{key}' mapping must have empty value"
                            )));
                        }
                        in_importer_dep_group = true;
                        importer_dep_group_indent = leading_spaces;
                        current_dep = None;
                    }
                    continue;
                }
                if let Some((dep_name, spec_opt, ver_opt)) = current_dep.as_mut()
                    && leading_spaces > current_dep_indent
                {
                    if key == "specifier" {
                        let spec_val = unquote_yaml_scalar(val)?;
                        if spec_opt.replace(spec_val).is_some() {
                            return Err(IntelError::IndexError(format!(
                                "duplicate specifier for pnpm-lock.yaml importer '{dep_name}'"
                            )));
                        }
                    } else if key == "version" {
                        let ver_raw = unquote_yaml_scalar(val)?;
                        if ver_opt.replace(ver_raw).is_some() {
                            return Err(IntelError::IndexError(format!(
                                "duplicate version for pnpm-lock.yaml importer '{dep_name}'"
                            )));
                        }
                    }
                    continue;
                }
                // Direct child of dependencies/devDependencies/optionalDependencies: flush prior dep first.
                flush_importer_dep(&mut current_dep, &mut out)?;
                current_dep_indent = leading_spaces;
                if val.is_empty() {
                    current_dep = Some((key, None, None));
                } else {
                    // v5 shorthand: `pkg: 1.2.3`
                    let ver_raw = unquote_yaml_scalar(val)?;
                    if is_patched_pnpm_marker(&ver_raw) || is_local_pnpm_spec(&ver_raw) {
                        return Err(IntelError::IndexError(format!(
                            "pnpm-lock.yaml importer '{key}' uses patched or local version '{ver_raw}'"
                        )));
                    }
                    let clean_ver = strip_pnpm_peer_suffix(&ver_raw);
                    if is_exact_pinned_version(&clean_ver) {
                        insert_pnpm_dep(&mut out, &key, &clean_ver, source_file, true)?;
                    }
                }
            }
            TopSection::Packages => {
                // Package header keys MUST sit at indent 2; metadata requires a preceding header.
                if leading_spaces == 2 {
                    if !val.is_empty() {
                        return Err(IntelError::IndexError(
                            "pnpm-lock.yaml package header must have empty value".into(),
                        ));
                    }
                    if !seen_package_keys.insert(key.clone()) {
                        return Err(IntelError::IndexError(format!(
                            "duplicate package key '{key}' in pnpm-lock.yaml"
                        )));
                    }
                    in_package_header = true;
                    in_pkg_resolution = false;
                    match parse_pnpm_package_key_with_patch(&key) {
                        Some((name, ver, false)) => {
                            insert_pnpm_dep(&mut out, &name, &ver, source_file, false)?;
                        }
                        Some((_, _, true)) => {
                            return Err(IntelError::IndexError(format!(
                                "pnpm-lock.yaml contains locally patched package '{key}'"
                            )));
                        }
                        None => {
                            return Err(IntelError::IndexError(format!(
                                "pnpm-lock.yaml contains non-exact or invalid package key '{key}'"
                            )));
                        }
                    }
                } else if !in_package_header {
                    return Err(IntelError::IndexError(
                        "unexpected indentation under pnpm-lock.yaml packages section".into(),
                    ));
                } else if leading_spaces == 4 {
                    if key == "resolution" {
                        in_pkg_resolution = true;
                        if !val.is_empty() {
                            validate_pnpm_resolution_flow(val)?;
                            in_pkg_resolution = false;
                        }
                    } else {
                        in_pkg_resolution = false;
                        if matches!(key.as_str(), "id" | "version") && !val.is_empty() {
                            let fv = unquote_yaml_scalar(val)?;
                            if is_local_pnpm_spec(&fv) || is_patched_pnpm_marker(&fv) {
                                return Err(IntelError::IndexError(format!(
                                    "pnpm-lock.yaml package metadata '{key}' uses local/patched value '{fv}'"
                                )));
                            }
                        }
                    }
                } else if in_pkg_resolution && leading_spaces >= 6 {
                    let fv = unquote_yaml_scalar(val)?;
                    validate_pnpm_resolution_field(&key, &fv)?;
                }
            }
            TopSection::PatchedDependencies => {
                // P2-01: fail closed on ANY entry under patchedDependencies (bare, range, scoped, quoted, or versioned).
                return Err(IntelError::IndexError(format!(
                    "pnpm-lock.yaml forbids patchedDependencies entry '{key}'"
                )));
            }
            TopSection::None | TopSection::Other => {}
        }
    }
    flush_importer_dep(&mut current_dep, &mut out)?;

    if lock_version.is_none() || !saw_known_section {
        return Err(IntelError::IndexError(
            "pnpm-lock.yaml missing lockfileVersion or importers/packages section".into(),
        ));
    }
    Ok(out.into_values().collect())
}

fn insert_pnpm_dep(
    out: &mut BTreeMap<(String, String), ResolvedDependency>,
    raw_name: &str,
    ver: &str,
    source_file: &str,
    direct: bool,
) -> Result<(), IntelError> {
    if out.len() >= MAX_LOCKFILE_ENTRIES {
        return Err(IntelError::IndexError(
            "pnpm-lock.yaml entry count exceeds cap".into(),
        ));
    }
    let norm = normalize_package_name("npm", raw_name);
    out.entry((norm.clone(), ver.to_owned()))
        .and_modify(|e| {
            if direct {
                e.direct = true;
            }
        })
        .or_insert_with(|| ResolvedDependency {
            ecosystem: "npm".to_owned(),
            name: norm,
            version: ver.to_owned(),
            source_file: source_file.to_owned(),
            direct,
        });
    Ok(())
}

fn validate_pnpm_resolution_field(field_key: &str, field_val: &str) -> Result<(), IntelError> {
    match field_key {
        "tarball" => {
            if !is_registry_npm_resolved(field_val) {
                return Err(IntelError::IndexError(format!(
                    "pnpm-lock.yaml resolution tarball '{field_val}' is not an official npm registry tarball"
                )));
            }
            Ok(())
        }
        "type" => {
            if !field_val.eq_ignore_ascii_case("tarball") {
                return Err(IntelError::IndexError(format!(
                    "pnpm-lock.yaml forbids non-tarball resolution type '{field_val}'"
                )));
            }
            Ok(())
        }
        "directory" | "path" | "git" | "repo" | "commit" | "requested" | "url" | "file"
        | "link" => Err(IntelError::IndexError(format!(
            "pnpm-lock.yaml forbids non-registry resolution field '{field_key}'"
        ))),
        _ => Ok(()),
    }
}

fn validate_pnpm_resolution_flow(raw: &str) -> Result<(), IntelError> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return Err(IntelError::IndexError(
            "pnpm-lock.yaml resolution flow mapping must be enclosed in '{...}'".into(),
        ));
    };
    let bytes = inner.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut start = 0usize;
    let mut i = 0usize;
    let mut entries = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if q == b'\'' && b == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' => in_quote = Some(b),
                b'{' | b'}' | b'[' | b']' => {
                    return Err(IntelError::IndexError(
                        "pnpm-lock.yaml forbids nested flow syntax inside resolution".into(),
                    ));
                }
                b',' => {
                    entries.push(inner[start..i].trim());
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if in_quote.is_some() {
        return Err(IntelError::IndexError(
            "unclosed quote inside pnpm-lock.yaml resolution flow mapping".into(),
        ));
    }
    entries.push(inner[start..].trim());
    for entry in entries {
        if entry.is_empty() {
            continue;
        }
        let (rk, rv) = split_yaml_mapping_line(entry)?;
        let k = unquote_yaml_scalar(rk)?;
        let v = unquote_yaml_scalar(rv)?;
        validate_pnpm_resolution_field(&k, &v)?;
    }
    Ok(())
}

fn is_local_pnpm_spec(spec: &str) -> bool {
    let lower = spec.trim().to_ascii_lowercase();
    lower.starts_with("link:")
        || lower.starts_with("file:")
        || lower.starts_with("workspace:")
        || lower.starts_with("patch:")
        || lower.starts_with("npm:")
        || lower.starts_with("git+")
        || lower.starts_with("git://")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("github:")
        || lower.starts_with("gitlab:")
        || lower.starts_with("bitbucket:")
        || lower.starts_with("ssh://")
}

fn is_patched_pnpm_marker(spec: &str) -> bool {
    let lower = spec.to_ascii_lowercase();
    lower.starts_with("patch:")
        || lower.contains("@patch:")
        || lower.contains("patch_hash=")
        || lower.contains("_patch_hash=")
}

fn has_unquoted_yaml_anchor_or_alias(line: &str) -> bool {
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
            if q == b'\'' && b == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            in_quote = Some(b);
        } else if (b == b'&' || b == b'*')
            && (i == 0
                || bytes[i - 1].is_ascii_whitespace()
                || matches!(bytes[i - 1], b':' | b',' | b'{' | b'[' | b'('))
        {
            return true;
        }
        i += 1;
    }
    false
}

fn has_unquoted_yaml_flow(line: &str) -> bool {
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
            if q == b'\'' && b == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            in_quote = Some(b);
        } else if matches!(b, b'{' | b'}' | b'[' | b']') {
            return true;
        }
        i += 1;
    }
    false
}

fn strip_pnpm_peer_suffix(ver: &str) -> String {
    let before_paren = ver.split('(').next().unwrap_or(ver);
    let before_underscore = before_paren.split('_').next().unwrap_or(before_paren);
    before_underscore.trim().to_owned()
}

fn parse_pnpm_package_key_with_patch(key: &str) -> Option<(String, String, bool)> {
    let trimmed = key.trim();
    let lower = trimmed.to_ascii_lowercase();
    if [
        "file:",
        "link:",
        "git+",
        "git://",
        "workspace:",
        "http://",
        "https://",
        "github:",
        "gitlab:",
        "bitbucket:",
        "ssh://",
    ]
    .iter()
    .any(|m| lower.contains(m))
    {
        return None;
    }
    let is_patched = is_patched_pnpm_marker(trimmed);
    // M6A-08: strip peer/patch suffix BEFORE calling rfind('@') so v6/v9 peer suffixes
    // like `pkg@1.2.3(react@18.2.0)` split at the package version `@`, not inside `(...)`.
    let stripped = strip_pnpm_peer_suffix(trimmed);
    if let Some(after_slash) = stripped.strip_prefix('/') {
        // v6 style: `/@scope/pkg@1.2.3` or `/pkg@1.2.3`
        if let Some(at_pos) = after_slash.rfind('@')
            && at_pos > 0
        {
            let name = &after_slash[..at_pos];
            let ver = after_slash[at_pos + 1..].trim();
            if is_exact_pinned_version(ver) {
                return Some((name.to_owned(), ver.to_owned(), is_patched));
            }
        }
        // v5 style: `/@scope/pkg/1.2.3` or `/pkg/1.2.3`
        let parts: Vec<&str> = after_slash.split('/').collect();
        if parts.len() == 2 && is_exact_pinned_version(parts[1]) {
            return Some((parts[0].to_owned(), parts[1].to_owned(), is_patched));
        } else if parts.len() == 3 && parts[0].starts_with('@') && is_exact_pinned_version(parts[2])
        {
            return Some((
                format!("{}/{}", parts[0], parts[1]),
                parts[2].to_owned(),
                is_patched,
            ));
        }
        return None;
    }
    // v9 style: `pkg@1.2.3` or `@scope/pkg@1.2.3`
    let at_pos = stripped.rfind('@')?;
    if at_pos == 0 {
        return None;
    }
    let name = &stripped[..at_pos];
    let ver = stripped[at_pos + 1..].trim();
    if is_exact_pinned_version(ver) {
        Some((name.to_owned(), ver.to_owned(), is_patched))
    } else {
        None
    }
}

fn strip_yaml_comment(line: &str) -> Result<&str, IntelError> {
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
            if q == b'\'' && b == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            in_quote = Some(b);
        } else if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return Ok(&line[..i]);
        }
        i += 1;
    }
    if in_quote.is_some() {
        return Err(IntelError::IndexError(
            "unclosed quote in pnpm-lock.yaml".into(),
        ));
    }
    Ok(line)
}

fn split_yaml_mapping_line(trimmed: &str) -> Result<(&str, &str), IntelError> {
    let bytes = trimmed.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if q == b'\'' && b == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            in_quote = Some(b);
        } else if b == b':' && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()) {
            return Ok((trimmed[..i].trim(), trimmed[i + 1..].trim()));
        }
        i += 1;
    }
    Err(IntelError::IndexError(
        "malformed YAML mapping line in pnpm-lock.yaml".into(),
    ))
}

fn unquote_yaml_scalar(raw: &str) -> Result<String, IntelError> {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return Ok(s[1..s.len() - 1].replace("''", "'"));
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        return Ok(s[1..s.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\"));
    }
    if s.starts_with('\'') || s.starts_with('"') {
        return Err(IntelError::IndexError(
            "unclosed quoted scalar in pnpm-lock.yaml".into(),
        ));
    }
    Ok(s.to_owned())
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

fn is_official_pypi_registry_url(url: &str) -> bool {
    matches!(
        url.trim().trim_end_matches('/'),
        "https://pypi.org/simple" | "https://pypi.python.org/simple"
    )
}

fn validate_toml_inline_source(raw: &str) -> Result<(), IntelError> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return Err(IntelError::IndexError(
            "lockfile package source must be a valid TOML inline table".into(),
        ));
    };
    let bytes = inner.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut start = 0usize;
    let mut i = 0usize;
    let mut entries = Vec::new();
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
                b'{' | b'}' | b'[' | b']' => {
                    return Err(IntelError::IndexError(
                        "lockfile package source forbids nested TOML collections".into(),
                    ));
                }
                b',' => {
                    entries.push(inner[start..i].trim());
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if in_quote.is_some() {
        return Err(IntelError::IndexError(
            "unclosed quote inside lockfile package source".into(),
        ));
    }
    entries.push(inner[start..].trim());
    let mut saw_registry = false;
    for entry in entries {
        if entry.is_empty() {
            continue;
        }
        let Some((rk, rv)) = entry.split_once('=') else {
            return Err(IntelError::IndexError(
                "malformed entry inside lockfile package source".into(),
            ));
        };
        let key = rk.trim().trim_matches(['"', '\'']);
        let val = unquote_toml_str(rv).ok_or_else(|| {
            IntelError::IndexError(format!(
                "lockfile package source field '{key}' must be a quoted string"
            ))
        })?;
        if key == "registry" && is_official_pypi_registry_url(&val) {
            saw_registry = true;
        } else {
            return Err(IntelError::IndexError(format!(
                "lockfile package uses non-registry source '{key}'"
            )));
        }
    }
    if !saw_registry {
        return Err(IntelError::IndexError(
            "lockfile package source must specify an official PyPI registry".into(),
        ));
    }
    Ok(())
}

fn strip_toml_comment_strict(line: &str) -> Result<&str, IntelError> {
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if q == b'"' && b == b'\\' {
                if i + 1 >= bytes.len() {
                    return Err(IntelError::IndexError(
                        "dangling escape sequence in TOML lockfile".into(),
                    ));
                }
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if bytes[i..].starts_with(b"\"\"\"") || bytes[i..].starts_with(b"'''") {
            return Err(IntelError::IndexError(
                "unsupported multiline triple-quoted string in TOML lockfile".into(),
            ));
        } else if matches!(b, b'"' | b'\'') {
            in_quote = Some(b);
        } else if b == b'#' {
            return Ok(&line[..i]);
        }
        i += 1;
    }
    if in_quote.is_some() {
        return Err(IntelError::IndexError(
            "unclosed string literal in TOML lockfile".into(),
        ));
    }
    Ok(line)
}

fn parse_toml_header_inner<'a>(
    line: &'a str,
    open: &str,
    close: &str,
) -> Result<&'a str, IntelError> {
    let Some(rest) = line.strip_prefix(open) else {
        return Err(IntelError::IndexError("malformed TOML header".into()));
    };
    let bytes = rest.as_bytes();
    let close_bytes = close.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if q == b'"' && b == b'\\' {
                return Err(IntelError::IndexError(
                    "escaped character in TOML table header key is unsupported".into(),
                ));
            }
            if b == q {
                in_quote = None;
            }
        } else if matches!(b, b'"' | b'\'') {
            in_quote = Some(b);
        } else if bytes[i..].starts_with(close_bytes) {
            if !rest[i + close.len()..].trim().is_empty() {
                return Err(IntelError::IndexError(
                    "unexpected trailing tokens after TOML header".into(),
                ));
            }
            return Ok(rest[..i].trim());
        }
        i += 1;
    }
    Err(IntelError::IndexError(
        "unclosed TOML table header in lockfile".into(),
    ))
}

fn parse_toml_key_path(raw: &str) -> Result<Vec<String>, IntelError> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut segments = Vec::new();
    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(IntelError::IndexError(
                "empty or trailing-dot TOML key path in lockfile".into(),
            ));
        }
        let seg = match bytes[i] {
            b'"' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        return Err(IntelError::IndexError(
                            "escaped character inside TOML key is unsupported".into(),
                        ));
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(IntelError::IndexError(
                        "unclosed basic quoted TOML key in lockfile".into(),
                    ));
                }
                let s = &raw[start..i];
                i += 1;
                if s.is_empty() {
                    return Err(IntelError::IndexError(
                        "empty quoted TOML key segment in lockfile".into(),
                    ));
                }
                s.to_owned()
            }
            b'\'' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(IntelError::IndexError(
                        "unclosed literal quoted TOML key in lockfile".into(),
                    ));
                }
                let s = &raw[start..i];
                i += 1;
                if s.is_empty() {
                    return Err(IntelError::IndexError(
                        "empty literal quoted TOML key segment in lockfile".into(),
                    ));
                }
                s.to_owned()
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-'))
                {
                    i += 1;
                }
                if i == start {
                    return Err(IntelError::IndexError(
                        "invalid character in TOML bare key in lockfile".into(),
                    ));
                }
                raw[start..i].to_owned()
            }
        };
        if segments.len() >= MAX_LOCKFILE_DEPTH {
            return Err(IntelError::IndexError(
                "TOML key path exceeded maximum nesting depth".into(),
            ));
        }
        segments.push(seg);
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            return Ok(segments);
        }
        if bytes[i] == b'.' {
            i += 1;
            continue;
        }
        return Err(IntelError::IndexError(
            "unexpected character after TOML key segment in lockfile".into(),
        ));
    }
}

fn split_toml_kv_line(line: &str) -> Result<Option<(&str, &str)>, IntelError> {
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if q == b'"' && b == b'\\' {
                if i + 1 >= bytes.len() {
                    return Err(IntelError::IndexError(
                        "dangling escape sequence in TOML lockfile".into(),
                    ));
                }
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if matches!(b, b'"' | b'\'') {
            in_quote = Some(b);
        } else if b == b'=' {
            return Ok(Some((line[..i].trim(), line[i + 1..].trim())));
        }
        i += 1;
    }
    Ok(None)
}

fn parse_lock_packages(bytes: &[u8]) -> Result<Vec<String>, IntelError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| IntelError::IndexError("lockfile is not valid UTF-8".into()))?;
    let mut deps = Vec::new();
    let mut in_pkg = false;
    let mut in_pkg_source = false;
    let mut pkg_source_inline_seen = false;
    let mut pkg_source_dotted_seen = false;
    let mut pkg_source_table_seen = false;
    let mut pkg_source_dotted_keys = BTreeSet::<String>::new();
    let mut pkg_source_saw_url = false;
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
    let finish_pkg_source = |in_src: &mut bool, saw_url: &mut bool| -> Result<(), IntelError> {
        if *in_src && !*saw_url {
            return Err(IntelError::IndexError(
                "lockfile [package.source] missing required official PyPI url/registry".into(),
            ));
        }
        *in_src = false;
        *saw_url = false;
        Ok(())
    };

    for raw_line in text.lines() {
        let line = strip_toml_comment_strict(raw_line)?.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("[[") {
            let inner = parse_toml_header_inner(line, "[[", "]]")?;
            let header_path = parse_toml_key_path(inner)?;
            finish_pkg_source(&mut in_pkg_source, &mut pkg_source_saw_url)?;
            flush(&mut cur_name, &mut cur_ver, &mut deps);
            if header_path.len() >= 2 && header_path[0] == "package" && header_path[1] == "source" {
                return Err(IntelError::IndexError(
                    "lockfile forbids [[package.source]] array-of-tables".into(),
                ));
            }
            in_pkg = header_path.len() == 1 && header_path[0] == "package";
            if in_pkg {
                pkg_source_inline_seen = false;
                pkg_source_dotted_seen = false;
                pkg_source_table_seen = false;
                pkg_source_dotted_keys.clear();
            }
            continue;
        }
        if line.starts_with('[') {
            let inner = parse_toml_header_inner(line, "[", "]")?;
            let header_path = parse_toml_key_path(inner)?;
            finish_pkg_source(&mut in_pkg_source, &mut pkg_source_saw_url)?;
            flush(&mut cur_name, &mut cur_ver, &mut deps);
            in_pkg = false;
            if header_path.len() == 2 && header_path[0] == "package" && header_path[1] == "source" {
                if pkg_source_inline_seen || pkg_source_dotted_seen || pkg_source_table_seen {
                    return Err(IntelError::IndexError(
                        "duplicate source definition for lockfile package".into(),
                    ));
                }
                pkg_source_table_seen = true;
                in_pkg_source = true;
                pkg_source_saw_url = false;
                continue;
            }
            if header_path.len() > 2 && header_path[0] == "package" && header_path[1] == "source" {
                return Err(IntelError::IndexError(
                    "lockfile forbids nested [package.source.*] table".into(),
                ));
            }
            continue;
        }
        if in_pkg {
            let Some((raw_key, val)) = split_toml_kv_line(line)? else {
                continue;
            };
            if val.starts_with('{') && !val.ends_with('}') {
                return Err(IntelError::IndexError(
                    "unsupported multiline or unclosed inline table in lockfile".into(),
                ));
            }
            let key_path = parse_toml_key_path(raw_key)?;
            match key_path.as_slice() {
                [k] if k == "name" => {
                    cur_name = unquote_toml_str(val);
                }
                [k] if k == "version" => {
                    cur_ver = unquote_toml_str(val);
                }
                [k] if k == "source" => {
                    if pkg_source_inline_seen || pkg_source_dotted_seen || pkg_source_table_seen {
                        return Err(IntelError::IndexError(
                            "duplicate source definition for lockfile package".into(),
                        ));
                    }
                    pkg_source_inline_seen = true;
                    validate_toml_inline_source(val)?;
                }
                [k, sub] if k == "source" => {
                    if pkg_source_inline_seen || pkg_source_table_seen {
                        return Err(IntelError::IndexError(
                            "duplicate source definition for lockfile package".into(),
                        ));
                    }
                    pkg_source_dotted_seen = true;
                    if !pkg_source_dotted_keys.insert(sub.clone()) {
                        return Err(IntelError::IndexError(format!(
                            "duplicate dotted source.{sub} definition in lockfile"
                        )));
                    }
                    if sub == "registry" {
                        let s = unquote_toml_str(val).ok_or_else(|| {
                            IntelError::IndexError(
                                "lockfile source.registry must be a quoted string".into(),
                            )
                        })?;
                        if !is_official_pypi_registry_url(&s) {
                            return Err(IntelError::IndexError(format!(
                                "lockfile source.registry uses non-PyPI URL '{s}'"
                            )));
                        }
                    } else {
                        return Err(IntelError::IndexError(format!(
                            "lockfile package uses non-registry source '{sub}'"
                        )));
                    }
                }
                [k, ..] if k == "source" => {
                    return Err(IntelError::IndexError(
                        "lockfile package forbids nested source.* key".into(),
                    ));
                }
                [k, ..]
                    if matches!(
                        k.as_str(),
                        "git"
                            | "path"
                            | "directory"
                            | "editable"
                            | "url"
                            | "file"
                            | "virtual"
                            | "hg"
                            | "svn"
                            | "bzr"
                            | "vcs"
                            | "uri"
                    ) =>
                {
                    return Err(IntelError::IndexError(format!(
                        "lockfile package uses non-registry field '{k}'"
                    )));
                }
                _ => {}
            }
        } else if in_pkg_source {
            let Some((raw_key, val)) = split_toml_kv_line(line)? else {
                return Err(IntelError::IndexError(
                    "malformed line inside lockfile [package.source]".into(),
                ));
            };
            if val.starts_with('{') && !val.ends_with('}') {
                return Err(IntelError::IndexError(
                    "unsupported multiline or unclosed inline table in [package.source]".into(),
                ));
            }
            let key_path = parse_toml_key_path(raw_key)?;
            let [key] = key_path.as_slice() else {
                return Err(IntelError::IndexError(
                    "lockfile [package.source] forbids dotted or nested keys".into(),
                ));
            };
            match key.as_str() {
                "type" => {
                    let s = unquote_toml_str(val).ok_or_else(|| {
                        IntelError::IndexError(
                            "lockfile [package.source].type must be a string".into(),
                        )
                    })?;
                    if !s.eq_ignore_ascii_case("registry") {
                        return Err(IntelError::IndexError(format!(
                            "lockfile [package.source] forbids non-registry type '{s}'"
                        )));
                    }
                }
                "registry" | "url" => {
                    let s = unquote_toml_str(val).ok_or_else(|| {
                        IntelError::IndexError(format!(
                            "lockfile [package.source].{key} must be a string"
                        ))
                    })?;
                    if !is_official_pypi_registry_url(&s) {
                        return Err(IntelError::IndexError(format!(
                            "lockfile [package.source].{key} uses non-PyPI URL '{s}'"
                        )));
                    }
                    pkg_source_saw_url = true;
                }
                _ => {
                    return Err(IntelError::IndexError(format!(
                        "lockfile [package.source] forbids non-registry field '{key}'"
                    )));
                }
            }
        }
    }
    finish_pkg_source(&mut in_pkg_source, &mut pkg_source_saw_url)?;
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
    let reexports: Vec<JcsValue> = i
        .reexports
        .iter()
        .map(|(src, exp)| {
            JcsValue::Array(vec![
                JcsValue::String(src.clone()),
                JcsValue::String(exp.clone()),
            ])
        })
        .collect();
    let mut m = BTreeMap::new();
    m.insert("imported_names".into(), encode_str_vec(&i.imported_names));
    m.insert("is_dynamic".into(), JcsValue::Bool(i.is_dynamic));
    m.insert("line".into(), jcs_int(i.line)?);
    m.insert("local_alias".into(), encode_opt_str(&i.local_alias));
    m.insert("raw_module".into(), JcsValue::String(i.raw_module.clone()));
    m.insert("reexports".into(), JcsValue::Array(reexports));
    Ok(JcsValue::Object(m))
}

fn decode_import(v: &JcsValue) -> Result<ParsedImport, IntelError> {
    let m = get_obj(v, "import")?;
    let reexports = match m.get("reexports") {
        None => Vec::new(),
        Some(JcsValue::Array(arr)) => arr
            .iter()
            .map(|pair| match pair {
                JcsValue::Array(items) if items.len() == 2 => match (&items[0], &items[1]) {
                    (JcsValue::String(s), JcsValue::String(e)) => Ok((s.clone(), e.clone())),
                    _ => Err(IntelError::IndexError(
                        "reexport pair must be strings".into(),
                    )),
                },
                _ => Err(IntelError::IndexError(
                    "reexport entry must be 2-element array".into(),
                )),
            })
            .collect::<Result<Vec<_>, IntelError>>()?,
        _ => return Err(IntelError::IndexError("reexports must be an array".into())),
    };
    Ok(ParsedImport {
        raw_module: get_str(m, "raw_module")?.to_owned(),
        imported_names: decode_str_vec(m, "imported_names")?,
        local_alias: get_opt_str(m, "local_alias")?,
        reexports,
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
