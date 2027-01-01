//! Durable local SQLite WAL append-only ledger (`docs/Architecture.md` v3.1 §10.1–§10.4).
//!
//! Enforces:
//! - `PRAGMA journal_mode = WAL` (read-back verified)
//! - `PRAGMA synchronous = FULL` (read-back verified)
//! - `PRAGMA foreign_keys = ON` (read-back verified)
//! - Bounded `busy_timeout`
//! - Append-only triggers forbidding `UPDATE`, `DELETE`, and `INSERT OR REPLACE`
//!   on `transitions` and `sealed_verdicts` (E-G)
//! - Non-circular `seal_intents` + atomic single-transaction verdict publication (§10.3)
//! - Deterministic crash recovery (§10.4)
//!
//! Does NOT include v0.2 tables (`watched_repos`, `advisory_seen`, `notification_outbox`).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::canonical::{
    base_snapshot_from_jcs, base_snapshot_to_jcs, decode_seal, decode_transition_effect,
    encode_evidence_bundle, encode_seal, encode_transition_effect, encode_transitions_prefix,
    parse_state_name, parse_strict_json, provenance_to_jcs, sha256_digest, state_name,
    to_jcs_bytes,
};
use crate::error::PolicyError;
use crate::fsm::{
    AttemptContext, AttemptEvent, BaseAssessmentSnapshot, PipelineState, TransitionEffect,
    TransitionEnvelope, TransitionGuards, apply_transition,
};
use crate::ports::{
    ArtifactStore, LedgerStore, SealEnvelope, SealProvider, SealedVerdictRecord, StoredTransition,
};
use crate::sealing::{
    SEAL_CANONICALIZATION, SEAL_DOMAIN, SEAL_HASH_ALGORITHM, SEAL_SIGNATURE_ALGORITHM,
};
use crate::types::{
    ArtifactId, ArtifactKind, ArtifactRecord, AttemptId, EventId, EvidenceBundle, NonEmptyString,
    Provenance, Sha256Digest, TrustLevel,
};
use crate::verifier::{
    InvalidEvidenceReason, TrustPolicy, VerificationExpectations, VerificationResult,
    verify_bundle_offline,
};

const BUSY_TIMEOUT_MS: u64 = 5_000;

/// Durable sealing intent persisted before calling the signer (§10.2, §10.3).
///
/// Ensures `PublicationBlocked → Sealing` retries reproduce the exact same `bundle_digest`,
/// `key_id`, `sealed_at`, and `frozen_seq` without circularity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealIntentRecord {
    /// Attempt identifier.
    pub attempt_id: AttemptId,
    /// Transition sequence frozen before sealing.
    pub frozen_seq: u64,
    /// Selected operator signing key ID.
    pub key_id: NonEmptyString,
    /// Frozen RFC 3339 UTC timestamp.
    pub sealed_at_rfc3339: NonEmptyString,
    /// SHA-256 digest of the canonical `EvidenceBundle` manifest bytes.
    pub bundle_digest: Sha256Digest,
    /// CAS digest of the manifest bytes (identical to `bundle_digest`).
    pub manifest_digest: Sha256Digest,
    /// CAS digest of the ordered transition prefix artifact (`1..=frozen_seq`).
    pub transitions_digest: Sha256Digest,
}

/// Deterministic crash-recovery recommendation per §10.4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Existing finalized verdict verified cleanly offline.
    FinalizedVerified,
    /// Finalized verdict exists but failed offline verification (never rewritten!).
    CorruptedFinalized(InvalidEvidenceReason),
    /// Working state was interrupted and moved to `Deciding` with `scheduling_closed = true`.
    InterruptedToDeciding(AttemptContext),
    /// Attempt is in `Deciding`; replay pure arbitration without external calls.
    ResumeDeciding,
    /// Final verdict was already committed (lost-ack case, X-07).
    AlreadyFinalized(SealedVerdictRecord),
    /// Sealing/publication stopped before commit; retry identical frozen intent.
    RetrySealingFromIntent(SealIntentRecord),
    /// Publication cannot be safely retried; transition to `Aborted` (alert stays open).
    AbortPublication,
    /// Attempt is already terminally `Aborted`.
    Aborted,
    /// Database integrity check failed or state is inconsistent.
    LedgerUnreadable(String),
}

/// SQLite-backed implementation of [`LedgerStore`] (§10.1–§10.4).
pub struct SqliteLedgerStore {
    conn: Connection,
}

impl SqliteLedgerStore {
    /// Opens or initializes a file-backed SQLite WAL ledger, verifying durability pragmas
    /// (`WAL`, `synchronous=FULL`, `foreign_keys=ON`) via read-back on every open.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| PolicyError::AdapterFailure(format!("ledger dir create: {e}")))?;
        }
        let conn = Connection::open(path)
            .map_err(|e| PolicyError::AdapterFailure(format!("sqlite open: {e}")))?;
        Self::configure_and_migrate(conn)
    }

    fn configure_and_migrate(conn: Connection) -> Result<Self, PolicyError> {
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|e| PolicyError::AdapterFailure(format!("busy_timeout: {e}")))?;

        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
            .map_err(|e| PolicyError::AdapterFailure(format!("set journal_mode=WAL: {e}")))?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(PolicyError::DurabilityCheckFailed(
                "PRAGMA journal_mode read-back was not 'wal'",
            ));
        }

        conn.execute_batch(
            "PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;",
        )
        .map_err(|e| PolicyError::AdapterFailure(format!("set pragmas: {e}")))?;

        let synchronous: i64 = conn
            .query_row("PRAGMA synchronous;", [], |row| row.get(0))
            .map_err(|e| PolicyError::AdapterFailure(format!("read synchronous: {e}")))?;
        // SQLite encodes FULL = 2.
        if synchronous != 2 {
            return Err(PolicyError::DurabilityCheckFailed(
                "PRAGMA synchronous read-back was not FULL (2)",
            ));
        }

        let fk: i64 = conn
            .query_row("PRAGMA foreign_keys;", [], |row| row.get(0))
            .map_err(|e| PolicyError::AdapterFailure(format!("read foreign_keys: {e}")))?;
        if fk != 1 {
            return Err(PolicyError::DurabilityCheckFailed(
                "PRAGMA foreign_keys read-back was not ON (1)",
            ));
        }

        let rt: i64 = conn
            .query_row("PRAGMA recursive_triggers;", [], |row| row.get(0))
            .map_err(|e| PolicyError::AdapterFailure(format!("read recursive_triggers: {e}")))?;
        if rt != 1 {
            return Err(PolicyError::DurabilityCheckFailed(
                "PRAGMA recursive_triggers read-back was not ON (1)",
            ));
        }

        // Schema strictly scoped to v0.1 P0 (§10.2). No v0.2 tables here.
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS attempts (
                attempt_id TEXT PRIMARY KEY,
                state TEXT NOT NULL,
                seq INTEGER NOT NULL,
                scheduling_closed INTEGER NOT NULL,
                fix_started INTEGER NOT NULL,
                frozen_base_json TEXT,
                seal_retry_count INTEGER NOT NULL,
                max_seal_retries INTEGER NOT NULL,
                frozen_seq INTEGER
            );

            CREATE TABLE IF NOT EXISTS transitions (
                attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
                seq INTEGER NOT NULL,
                event_id TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                from_state TEXT NOT NULL,
                to_state TEXT NOT NULL,
                effect_json TEXT NOT NULL,
                UNIQUE(attempt_id, seq),
                UNIQUE(attempt_id, event_id)
            );

            CREATE TABLE IF NOT EXISTS artifacts (
                digest TEXT PRIMARY KEY,
                artifact_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                length INTEGER NOT NULL,
                provenance_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS attempt_artifacts (
                attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
                artifact_id TEXT NOT NULL,
                digest TEXT NOT NULL REFERENCES artifacts(digest),
                PRIMARY KEY(attempt_id, artifact_id)
            );

            CREATE TABLE IF NOT EXISTS seal_intents (
                attempt_id TEXT PRIMARY KEY REFERENCES attempts(attempt_id),
                frozen_seq INTEGER NOT NULL,
                key_id TEXT NOT NULL,
                sealed_at TEXT NOT NULL,
                bundle_digest TEXT NOT NULL,
                manifest_digest TEXT NOT NULL,
                transitions_digest TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sealed_verdicts (
                attempt_id TEXT PRIMARY KEY REFERENCES attempts(attempt_id),
                manifest_digest TEXT NOT NULL,
                bundle_digest TEXT NOT NULL,
                seal_json TEXT NOT NULL,
                frozen_seq INTEGER NOT NULL
            );

            -- Durable v0.1 container resource registry surviving crashes/restarts (X-09).
            CREATE TABLE IF NOT EXISTS sandbox_containers (
                container_id TEXT PRIMARY KEY,
                attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
                purpose TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                removed_at_ms INTEGER,
                state TEXT NOT NULL CHECK(state IN ('active', 'removed'))
            );

            CREATE TRIGGER IF NOT EXISTS transitions_no_update
            BEFORE UPDATE ON transitions
            BEGIN
                SELECT RAISE(ABORT, 'transitions is append-only');
            END;

            CREATE TRIGGER IF NOT EXISTS transitions_no_delete
            BEFORE DELETE ON transitions
            BEGIN
                SELECT RAISE(ABORT, 'transitions is append-only');
            END;

            -- Blocks INSERT OR REPLACE even when recursive_triggers is OFF on an external connection.
            CREATE TRIGGER IF NOT EXISTS transitions_no_replace
            BEFORE INSERT ON transitions
            WHEN EXISTS (
                SELECT 1 FROM transitions
                WHERE (attempt_id = NEW.attempt_id AND seq = NEW.seq)
                   OR (attempt_id = NEW.attempt_id AND event_id = NEW.event_id)
            )
            BEGIN
                SELECT RAISE(ABORT, 'transitions is append-only (replace forbidden)');
            END;

            CREATE TRIGGER IF NOT EXISTS sealed_verdicts_no_update
            BEFORE UPDATE ON sealed_verdicts
            BEGIN
                SELECT RAISE(ABORT, 'sealed_verdicts is append-only');
            END;

            CREATE TRIGGER IF NOT EXISTS sealed_verdicts_no_delete
            BEFORE DELETE ON sealed_verdicts
            BEGIN
                SELECT RAISE(ABORT, 'sealed_verdicts is append-only');
            END;

            -- Blocks INSERT OR REPLACE even when recursive_triggers is OFF on an external connection.
            CREATE TRIGGER IF NOT EXISTS sealed_verdicts_no_replace
            BEFORE INSERT ON sealed_verdicts
            WHEN EXISTS (
                SELECT 1 FROM sealed_verdicts
                WHERE attempt_id = NEW.attempt_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'sealed_verdicts is append-only (replace forbidden)');
            END;
            "#,
        )
        .map_err(|e| PolicyError::AdapterFailure(format!("schema migration: {e}")))?;

        Ok(Self { conn })
    }

    /// Reads back active durability pragmas (`journal_mode`, `synchronous`, `foreign_keys`).
    pub fn durability_pragmas(&self) -> Result<(String, i64, i64), PolicyError> {
        let jm: String = self
            .conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        let sync: i64 = self
            .conn
            .query_row("PRAGMA synchronous;", [], |r| r.get(0))
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        let fk: i64 = self
            .conn
            .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        Ok((jm, sync, fk))
    }

    /// Records artifact metadata and links it to an attempt without overwriting existing rows.
    pub fn record_artifact_link(
        &mut self,
        attempt_id: &AttemptId,
        rec: &ArtifactRecord,
    ) -> Result<(), PolicyError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        let prov_bytes = to_jcs_bytes(&provenance_to_jcs(&rec.provenance));
        let prov_json = std::str::from_utf8(&prov_bytes)
            .map_err(|e| PolicyError::InvalidCanonicalJson(e.to_string()))?;
        let kind_str = format!("{:?}", rec.kind);

        let existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT length, kind FROM artifacts WHERE digest = ?1",
                params![rec.digest.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;

        if let Some((len, k)) = existing {
            if len as u64 != rec.length || k != kind_str {
                return Err(PolicyError::ArtifactIntegrityConflict(
                    "ledger artifact row conflicts with existing digest",
                ));
            }
        } else {
            tx.execute(
                "INSERT INTO artifacts (digest, artifact_id, kind, length, provenance_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    rec.digest.as_str(),
                    rec.id.as_str(),
                    kind_str,
                    i64::try_from(rec.length)
                        .map_err(|_| PolicyError::IntegerOutOfSafeRange(i64::MAX))?,
                    prov_json
                ],
            )
            .map_err(|e| PolicyError::AdapterFailure(format!("insert artifact: {e}")))?;
        }

        let linked: Option<String> = tx
            .query_row(
                "SELECT digest FROM attempt_artifacts WHERE attempt_id = ?1 AND artifact_id = ?2",
                params![attempt_id.as_str(), rec.id.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;

        if let Some(existing_digest) = linked {
            if existing_digest != rec.digest.as_str() {
                return Err(PolicyError::ArtifactIntegrityConflict(
                    "attempt artifact_id already linked to a different digest",
                ));
            }
        } else {
            tx.execute(
                "INSERT INTO attempt_artifacts (attempt_id, artifact_id, digest) VALUES (?1, ?2, ?3)",
                params![attempt_id.as_str(), rec.id.as_str(), rec.digest.as_str()],
            )
            .map_err(|e| PolicyError::AdapterFailure(format!("insert attempt_artifact: {e}")))?;
        }
        tx.commit()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))
    }

    /// Persists a frozen [`SealIntentRecord`] once; retries verify byte-identical reuse (§10.3).
    pub fn record_seal_intent(&mut self, intent: &SealIntentRecord) -> Result<(), PolicyError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;

        if let Some(existing) = load_seal_intent_tx(&tx, &intent.attempt_id)? {
            if &existing != intent {
                return Err(PolicyError::ArtifactIntegrityConflict(
                    "existing seal_intent differs from retry intent",
                ));
            }
            return Ok(());
        }

        tx.execute(
            "INSERT INTO seal_intents
                (attempt_id, frozen_seq, key_id, sealed_at, bundle_digest, manifest_digest, transitions_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                intent.attempt_id.as_str(),
                i64::try_from(intent.frozen_seq)
                    .map_err(|_| PolicyError::IntegerOutOfSafeRange(i64::MAX))?,
                intent.key_id.as_str(),
                intent.sealed_at_rfc3339.as_str(),
                intent.bundle_digest.as_str(),
                intent.manifest_digest.as_str(),
                intent.transitions_digest.as_str(),
            ],
        )
        .map_err(|e| PolicyError::AdapterFailure(format!("insert seal_intent: {e}")))?;
        tx.commit()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))
    }

    /// Loads a persisted [`SealIntentRecord`], if present.
    pub fn load_seal_intent(
        &self,
        attempt_id: &AttemptId,
    ) -> Result<Option<SealIntentRecord>, PolicyError> {
        load_seal_intent_conn(&self.conn, attempt_id)
    }

    /// Looks up the SHA-256 digest of an artifact linked to `attempt_id`, if present.
    pub fn lookup_artifact_digest(
        &self,
        attempt_id: &AttemptId,
        artifact_id: &ArtifactId,
    ) -> Result<Option<Sha256Digest>, PolicyError> {
        let row: Option<String> = self
            .conn
            .query_row(
                "SELECT digest FROM attempt_artifacts WHERE attempt_id = ?1 AND artifact_id = ?2",
                params![attempt_id.as_str(), artifact_id.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        row.map(Sha256Digest::parse).transpose()
    }

    /// Looks up `(digest, kind, length)` for an artifact already linked to `attempt_id`.
    pub fn lookup_artifact_meta(
        &self,
        attempt_id: &AttemptId,
        artifact_id: &ArtifactId,
    ) -> Result<Option<(Sha256Digest, String, u64)>, PolicyError> {
        let row: Option<(String, String, i64)> = self
            .conn
            .query_row(
                "SELECT aa.digest, a.kind, a.length
                 FROM attempt_artifacts aa
                 JOIN artifacts a ON a.digest = aa.digest
                 WHERE aa.attempt_id = ?1 AND aa.artifact_id = ?2",
                params![attempt_id.as_str(), artifact_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        match row {
            None => Ok(None),
            Some((dg, kind, len)) => Ok(Some((
                Sha256Digest::parse(dg)?,
                kind,
                u64::try_from(len).map_err(|_| PolicyError::IntegerOutOfSafeRange(len))?,
            ))),
        }
    }

    /// Looks up `(kind, length)` for an existing `artifacts` row keyed by `digest`.
    pub fn lookup_digest_meta(
        &self,
        digest: &Sha256Digest,
    ) -> Result<Option<(String, u64)>, PolicyError> {
        let row: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT kind, length FROM artifacts WHERE digest = ?1",
                params![digest.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        match row {
            None => Ok(None),
            Some((kind, len)) => Ok(Some((
                kind,
                u64::try_from(len).map_err(|_| PolicyError::IntegerOutOfSafeRange(len))?,
            ))),
        }
    }

    /// Persists an active sandbox container ID linked to `attempt_id` so orphan
    /// reconciliation works across process restarts (X-09).
    pub fn register_sandbox_container(
        &mut self,
        attempt_id: &AttemptId,
        container_id: &str,
        purpose: &str,
        created_at_ms: u64,
    ) -> Result<(), PolicyError> {
        let cid = NonEmptyString::parse(container_id)?;
        let purp = NonEmptyString::parse(purpose)?;
        let created_i64 = i64::try_from(created_at_ms)
            .map_err(|_| PolicyError::IntegerOutOfSafeRange(i64::MAX))?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT attempt_id, state FROM sandbox_containers WHERE container_id = ?1",
                params![cid.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        if let Some((owner, state)) = existing {
            if owner == attempt_id.as_str() && state == "active" {
                return Ok(());
            }
            return Err(PolicyError::AdapterFailure(format!(
                "sandbox container '{}' already registered (owner='{owner}', state='{state}')",
                cid.as_str()
            )));
        }
        tx.execute(
            "INSERT INTO sandbox_containers
                (container_id, attempt_id, purpose, created_at_ms, removed_at_ms, state)
             VALUES (?1, ?2, ?3, ?4, NULL, 'active')",
            params![
                cid.as_str(),
                attempt_id.as_str(),
                purp.as_str(),
                created_i64
            ],
        )
        .map_err(|e| PolicyError::AdapterFailure(format!("insert sandbox_container: {e}")))?;
        tx.commit()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))
    }

    /// Marks a persisted sandbox container as confirmed removed (X-09).
    pub fn mark_sandbox_container_removed(
        &mut self,
        container_id: &str,
        removed_at_ms: u64,
    ) -> Result<bool, PolicyError> {
        let removed_i64 = i64::try_from(removed_at_ms)
            .map_err(|_| PolicyError::IntegerOutOfSafeRange(i64::MAX))?;
        let changed = self
            .conn
            .execute(
                "UPDATE sandbox_containers
                 SET state = 'removed', removed_at_ms = ?1
                 WHERE container_id = ?2 AND state = 'active'",
                params![removed_i64, container_id],
            )
            .map_err(|e| PolicyError::AdapterFailure(format!("update sandbox_container: {e}")))?;
        Ok(changed > 0)
    }

    /// Lists all sandbox containers still marked `'active'` in the durable ledger (X-09).
    pub fn list_active_sandbox_containers(
        &self,
    ) -> Result<Vec<(AttemptId, String, String, u64)>, PolicyError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT attempt_id, container_id, purpose, created_at_ms
                 FROM sandbox_containers
                 WHERE state = 'active'
                 ORDER BY created_at_ms ASC, container_id ASC",
            )
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (aid, cid, purpose, created) =
                row.map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
            let created_u64 = u64::try_from(created)
                .map_err(|_| PolicyError::AdapterFailure("negative created_at_ms".into()))?;
            out.push((AttemptId::parse(aid)?, cid, purpose, created_u64));
        }
        Ok(out)
    }

    /// Verifies basic SQLite integrity (`quick_check`) and `attempts` vs `transitions` seq parity.
    pub fn check_integrity(&self) -> Result<(), PolicyError> {
        let check: String = self
            .conn
            .query_row("PRAGMA quick_check;", [], |r| r.get(0))
            .map_err(|e| PolicyError::AdapterFailure(format!("quick_check failed: {e}")))?;
        if !check.eq_ignore_ascii_case("ok") {
            return Err(PolicyError::AdapterFailure(format!(
                "sqlite quick_check: {check}"
            )));
        }
        let mut stmt = self
            .conn
            .prepare("SELECT attempt_id, seq FROM attempts")
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        for row in rows {
            let (id, seq) = row.map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
            let max_tr: i64 = self
                .conn
                .query_row(
                    "SELECT COALESCE(MAX(seq), 0) FROM transitions WHERE attempt_id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
            if max_tr != seq {
                return Err(PolicyError::AdapterFailure(format!(
                    "attempt '{id}' seq ({seq}) mismatches max transition seq ({max_tr})"
                )));
            }
        }
        Ok(())
    }

    /// Performs deterministic crash recovery for one attempt per §10.4.
    pub fn recover_attempt(
        &mut self,
        attempt_id: &AttemptId,
        cas: &dyn ArtifactStore,
        trust_policy: &TrustPolicy,
        expectations: &VerificationExpectations,
        interrupt_event_id: EventId,
        interrupt_payload_digest: Sha256Digest,
    ) -> Result<RecoveryAction, PolicyError> {
        if let Err(e) = self.check_integrity() {
            return Ok(RecoveryAction::LedgerUnreadable(e.to_string()));
        }
        let Some(ctx) = self.load_attempt(attempt_id)? else {
            return Err(PolicyError::NotFound("attempt"));
        };

        match ctx.state {
            PipelineState::Finalized => {
                let Some(verdict) = self.load_verdict(attempt_id)? else {
                    return Ok(RecoveryAction::LedgerUnreadable(
                        "Finalized attempt missing sealed_verdicts row".into(),
                    ));
                };
                let manifest_bytes = match cas.get_verified(&verdict.manifest_digest) {
                    Ok(b) => b,
                    Err(e) => {
                        let manifest_id = ArtifactId::parse("manifest")?;
                        let reason = match e {
                            PolicyError::NotFound(_) => {
                                InvalidEvidenceReason::ArtifactMissing(manifest_id)
                            }
                            _ => InvalidEvidenceReason::ArtifactIntegrityMismatch(manifest_id),
                        };
                        return Ok(RecoveryAction::CorruptedFinalized(reason));
                    }
                };
                let seal_bytes = match encode_seal(&verdict.seal) {
                    Ok(b) => b,
                    Err(e) => {
                        return Ok(RecoveryAction::CorruptedFinalized(
                            InvalidEvidenceReason::CanonicalJsonInvalid(e.to_string()),
                        ));
                    }
                };
                match verify_bundle_offline(
                    &manifest_bytes,
                    &seal_bytes,
                    cas,
                    trust_policy,
                    expectations,
                ) {
                    VerificationResult::ValidEvidence(_) => Ok(RecoveryAction::FinalizedVerified),
                    VerificationResult::InvalidEvidence(reason) => {
                        Ok(RecoveryAction::CorruptedFinalized(reason))
                    }
                }
            }
            s if s.is_working() => {
                let env = TransitionEnvelope {
                    attempt_id: attempt_id.clone(),
                    event_id: interrupt_event_id,
                    expected_state: ctx.state,
                    expected_seq: ctx.seq,
                    payload_digest: interrupt_payload_digest,
                    event: AttemptEvent::PriorityStop,
                };
                let (next, _) = self.append_event(&env, &TransitionGuards::default())?;
                Ok(RecoveryAction::InterruptedToDeciding(next))
            }
            PipelineState::Deciding => Ok(RecoveryAction::ResumeDeciding),
            PipelineState::Sealing | PipelineState::PublicationBlocked => {
                // Always check for an already-committed final verdict first (lost-ack recovery, X-07).
                if let Some(existing) = self.load_verdict(attempt_id)? {
                    return Ok(RecoveryAction::AlreadyFinalized(existing));
                }
                match self.load_seal_intent(attempt_id)? {
                    Some(intent)
                        if Some(intent.frozen_seq) == ctx.frozen_seq
                            && ctx.seal_retry_count < ctx.max_seal_retries
                            && cas.get_verified(&intent.transitions_digest).is_ok_and(
                                |bytes| {
                                    !bytes.is_empty()
                                        && bytes.len() <= trust_policy.max_artifact_bytes
                                },
                            ) =>
                    {
                        Ok(RecoveryAction::RetrySealingFromIntent(intent))
                    }
                    _ => Ok(RecoveryAction::AbortPublication),
                }
            }
            PipelineState::Aborted => Ok(RecoveryAction::Aborted),
            _ => Ok(RecoveryAction::LedgerUnreadable(
                "unhandled attempt state".into(),
            )),
        }
    }

    #[cfg(test)]
    #[expect(
        dead_code,
        reason = "helper exposed to integration tests via raw sqlite path"
    )]
    fn connection_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
}

fn load_attempt_conn(
    conn: &Connection,
    attempt_id: &AttemptId,
) -> Result<Option<AttemptContext>, PolicyError> {
    type AttemptRow = (String, i64, i64, i64, Option<String>, i64, i64, Option<i64>);
    let row: Option<AttemptRow> = conn
        .query_row(
            "SELECT state, seq, scheduling_closed, fix_started, frozen_base_json,
                    seal_retry_count, max_seal_retries, frozen_seq
             FROM attempts WHERE attempt_id = ?1",
            params![attempt_id.as_str()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()
        .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;

    let Some((
        state_s,
        seq,
        scheduling_closed,
        fix_started,
        frozen_base_json,
        seal_retry_count,
        max_seal_retries,
        frozen_seq,
    )) = row
    else {
        return Ok(None);
    };

    let state = parse_state_name(&state_s)?;
    let frozen_base_assessment: Option<BaseAssessmentSnapshot> = match frozen_base_json {
        Some(raw) => {
            let val = parse_strict_json(raw.as_bytes(), 64 * 1024)?;
            Some(base_snapshot_from_jcs(&val)?)
        }
        None => None,
    };

    let mut stmt = conn
        .prepare(
            "SELECT event_id, payload_digest, effect_json FROM transitions
             WHERE attempt_id = ?1 ORDER BY seq ASC",
        )
        .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
    let mut processed_events = BTreeMap::new();
    let iter = stmt
        .query_map(params![attempt_id.as_str()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
    for item in iter {
        let (eid, pd, eff_json) = item.map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        processed_events.insert(
            EventId::parse(eid)?,
            (
                Sha256Digest::parse(pd)?,
                decode_transition_effect(&eff_json)?,
            ),
        );
    }

    Ok(Some(AttemptContext {
        attempt_id: attempt_id.clone(),
        state,
        seq: u64::try_from(seq).map_err(|_| PolicyError::AdapterFailure("negative seq".into()))?,
        scheduling_closed: scheduling_closed != 0,
        fix_started: fix_started != 0,
        frozen_base_assessment,
        seal_retry_count: u32::try_from(seal_retry_count)
            .map_err(|_| PolicyError::AdapterFailure("invalid seal_retry_count".into()))?,
        max_seal_retries: u32::try_from(max_seal_retries)
            .map_err(|_| PolicyError::AdapterFailure("invalid max_seal_retries".into()))?,
        frozen_seq: match frozen_seq {
            Some(s) => Some(
                u64::try_from(s)
                    .map_err(|_| PolicyError::AdapterFailure("negative frozen_seq".into()))?,
            ),
            None => None,
        },
        processed_events,
    }))
}

fn load_seal_intent_conn(
    conn: &Connection,
    attempt_id: &AttemptId,
) -> Result<Option<SealIntentRecord>, PolicyError> {
    let row = conn
        .query_row(
            "SELECT frozen_seq, key_id, sealed_at, bundle_digest, manifest_digest, transitions_digest
             FROM seal_intents WHERE attempt_id = ?1",
            params![attempt_id.as_str()],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            },
        )
        .optional()
        .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
    match row {
        Some((fs, kid, sa, bd, md, td)) => Ok(Some(SealIntentRecord {
            attempt_id: attempt_id.clone(),
            frozen_seq: u64::try_from(fs)
                .map_err(|_| PolicyError::AdapterFailure("negative frozen_seq".into()))?,
            key_id: NonEmptyString::parse(kid)?,
            sealed_at_rfc3339: NonEmptyString::parse(sa)?,
            bundle_digest: Sha256Digest::parse(bd)?,
            manifest_digest: Sha256Digest::parse(md)?,
            transitions_digest: Sha256Digest::parse(td)?,
        })),
        None => Ok(None),
    }
}

fn load_seal_intent_tx(
    tx: &rusqlite::Transaction<'_>,
    attempt_id: &AttemptId,
) -> Result<Option<SealIntentRecord>, PolicyError> {
    load_seal_intent_conn(tx, attempt_id)
}

fn encode_frozen_base(
    snap: &Option<BaseAssessmentSnapshot>,
) -> Result<Option<String>, PolicyError> {
    match snap {
        Some(s) => {
            let bytes = to_jcs_bytes(&base_snapshot_to_jcs(s));
            Ok(Some(String::from_utf8(bytes).map_err(|e| {
                PolicyError::InvalidCanonicalJson(e.to_string())
            })?))
        }
        None => Ok(None),
    }
}

fn apply_and_persist_in_tx(
    tx: &rusqlite::Transaction<'_>,
    envelope: &TransitionEnvelope,
    guards: &TransitionGuards,
) -> Result<(AttemptContext, TransitionEffect, bool), PolicyError> {
    let current =
        load_attempt_conn(tx, &envelope.attempt_id)?.ok_or(PolicyError::NotFound("attempt"))?;
    let outcome = apply_transition(&current, envelope, guards)?;
    if outcome.replayed_duplicate {
        return Ok((outcome.context, outcome.effect, true));
    }
    let effect_json = encode_transition_effect(&outcome.effect)?;
    tx.execute(
        "INSERT INTO transitions
            (attempt_id, seq, event_id, payload_digest, from_state, to_state, effect_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            envelope.attempt_id.as_str(),
            i64::try_from(outcome.context.seq)
                .map_err(|_| PolicyError::IntegerOutOfSafeRange(i64::MAX))?,
            envelope.event_id.as_str(),
            envelope.payload_digest.as_str(),
            state_name(current.state),
            state_name(outcome.context.state),
            effect_json,
        ],
    )
    .map_err(|e| PolicyError::AdapterFailure(format!("insert transition: {e}")))?;

    let frozen_base_json = encode_frozen_base(&outcome.context.frozen_base_assessment)?;
    let frozen_seq_i64 = match outcome.context.frozen_seq {
        Some(s) => {
            Some(i64::try_from(s).map_err(|_| PolicyError::IntegerOutOfSafeRange(i64::MAX))?)
        }
        None => None,
    };

    let updated = tx
        .execute(
            "UPDATE attempts
             SET state = ?1, seq = ?2, scheduling_closed = ?3, fix_started = ?4,
                 frozen_base_json = ?5, seal_retry_count = ?6, frozen_seq = ?7
             WHERE attempt_id = ?8 AND seq = ?9 AND state = ?10",
            params![
                state_name(outcome.context.state),
                i64::try_from(outcome.context.seq)
                    .map_err(|_| PolicyError::IntegerOutOfSafeRange(i64::MAX))?,
                i64::from(outcome.context.scheduling_closed),
                i64::from(outcome.context.fix_started),
                frozen_base_json,
                i64::from(outcome.context.seal_retry_count),
                frozen_seq_i64,
                envelope.attempt_id.as_str(),
                i64::try_from(current.seq)
                    .map_err(|_| PolicyError::IntegerOutOfSafeRange(i64::MAX))?,
                state_name(current.state),
            ],
        )
        .map_err(|e| PolicyError::AdapterFailure(format!("update attempt projection: {e}")))?;
    if updated != 1 {
        return Err(PolicyError::ConcurrencyConflict {
            expected_state: current.state,
            actual_state: current.state,
            expected_seq: current.seq,
            actual_seq: current.seq,
        });
    }
    Ok((outcome.context, outcome.effect, false))
}

impl LedgerStore for SqliteLedgerStore {
    fn load_attempt(&self, attempt_id: &AttemptId) -> Result<Option<AttemptContext>, PolicyError> {
        load_attempt_conn(&self.conn, attempt_id)
    }

    fn create_attempt(&mut self, ctx: AttemptContext) -> Result<(), PolicyError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM attempts WHERE attempt_id = ?1",
                params![ctx.attempt_id.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        if exists.is_some() {
            return Err(PolicyError::AdapterFailure("attempt already exists".into()));
        }
        let frozen_base_json = encode_frozen_base(&ctx.frozen_base_assessment)?;
        let frozen_seq_i64 = match ctx.frozen_seq {
            Some(s) => {
                Some(i64::try_from(s).map_err(|_| PolicyError::IntegerOutOfSafeRange(i64::MAX))?)
            }
            None => None,
        };
        tx.execute(
            "INSERT INTO attempts
                (attempt_id, state, seq, scheduling_closed, fix_started, frozen_base_json,
                 seal_retry_count, max_seal_retries, frozen_seq)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                ctx.attempt_id.as_str(),
                state_name(ctx.state),
                i64::try_from(ctx.seq).map_err(|_| PolicyError::IntegerOutOfSafeRange(i64::MAX))?,
                i64::from(ctx.scheduling_closed),
                i64::from(ctx.fix_started),
                frozen_base_json,
                i64::from(ctx.seal_retry_count),
                i64::from(ctx.max_seal_retries),
                frozen_seq_i64,
            ],
        )
        .map_err(|e| PolicyError::AdapterFailure(format!("insert attempt: {e}")))?;
        tx.commit()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))
    }

    fn append_event(
        &mut self,
        envelope: &TransitionEnvelope,
        guards: &TransitionGuards,
    ) -> Result<(AttemptContext, TransitionEffect), PolicyError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        let (ctx, eff, _) = apply_and_persist_in_tx(&tx, envelope, guards)?;
        tx.commit()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        Ok((ctx, eff))
    }

    fn seal_final_verdict(
        &mut self,
        record: SealedVerdictRecord,
        final_envelope: &TransitionEnvelope,
        guards: &TransitionGuards,
    ) -> Result<AttemptContext, PolicyError> {
        if record.attempt_id != final_envelope.attempt_id {
            return Err(PolicyError::AttemptMismatch {
                expected: final_envelope.attempt_id.clone(),
                actual: record.attempt_id,
            });
        }
        if record.manifest_digest != record.seal.bundle_digest {
            return Err(PolicyError::ArtifactIntegrityConflict(
                "seal_final_verdict manifest_digest does not match seal.bundle_digest",
            ));
        }
        if final_envelope.payload_digest != record.manifest_digest {
            return Err(PolicyError::ArtifactIntegrityConflict(
                "seal_final_verdict envelope payload_digest does not match manifest_digest",
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;

        let already: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM sealed_verdicts WHERE attempt_id = ?1",
                params![record.attempt_id.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        if already.is_some() {
            return Err(PolicyError::VerdictAlreadySealed(record.attempt_id));
        }

        let (ctx, _, _) = apply_and_persist_in_tx(&tx, final_envelope, guards)?;
        if ctx.state != PipelineState::Finalized {
            return Err(PolicyError::InvalidTransition {
                from: ctx.state,
                reason: "seal_final_verdict must reach Finalized",
            });
        }
        if Some(record.frozen_seq) != ctx.frozen_seq {
            return Err(PolicyError::InvalidTransition {
                from: ctx.state,
                reason: "seal_final_verdict frozen_seq does not match attempt frozen_seq",
            });
        }

        let seal_bytes = encode_seal(&record.seal)?;
        let seal_json = std::str::from_utf8(&seal_bytes)
            .map_err(|e| PolicyError::InvalidCanonicalJson(e.to_string()))?;

        tx.execute(
            "INSERT INTO sealed_verdicts
                (attempt_id, manifest_digest, bundle_digest, seal_json, frozen_seq)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                record.attempt_id.as_str(),
                record.manifest_digest.as_str(),
                record.seal.bundle_digest.as_str(),
                seal_json,
                i64::try_from(record.frozen_seq)
                    .map_err(|_| PolicyError::IntegerOutOfSafeRange(i64::MAX))?,
            ],
        )
        .map_err(|e| PolicyError::AdapterFailure(format!("insert sealed_verdict: {e}")))?;

        tx.commit()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        Ok(ctx)
    }

    fn load_verdict(
        &self,
        attempt_id: &AttemptId,
    ) -> Result<Option<SealedVerdictRecord>, PolicyError> {
        let row = self
            .conn
            .query_row(
                "SELECT manifest_digest, seal_json, frozen_seq
                 FROM sealed_verdicts WHERE attempt_id = ?1",
                params![attempt_id.as_str()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        match row {
            Some((md, sj, fs)) => Ok(Some(SealedVerdictRecord {
                attempt_id: attempt_id.clone(),
                manifest_digest: Sha256Digest::parse(md)?,
                seal: decode_seal(sj.as_bytes(), 64 * 1024)?,
                frozen_seq: u64::try_from(fs)
                    .map_err(|_| PolicyError::AdapterFailure("negative frozen_seq".into()))?,
            })),
            None => Ok(None),
        }
    }

    fn load_transitions_prefix(
        &self,
        attempt_id: &AttemptId,
        max_seq: u64,
    ) -> Result<Vec<StoredTransition>, PolicyError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT seq, event_id, payload_digest, effect_json
                 FROM transitions
                 WHERE attempt_id = ?1 AND seq <= ?2
                 ORDER BY seq ASC",
            )
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        let max_i64 =
            i64::try_from(max_seq).map_err(|_| PolicyError::IntegerOutOfSafeRange(i64::MAX))?;
        let rows = stmt
            .query_map(params![attempt_id.as_str(), max_i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (seq, eid, pd, eff_json) =
                row.map_err(|e| PolicyError::AdapterFailure(e.to_string()))?;
            out.push(StoredTransition {
                attempt_id: attempt_id.clone(),
                seq: u64::try_from(seq)
                    .map_err(|_| PolicyError::AdapterFailure("negative seq".into()))?,
                event_id: EventId::parse(eid)?,
                payload_digest: Sha256Digest::parse(pd)?,
                effect: decode_transition_effect(&eff_json)?,
            });
        }
        Ok(out)
    }
}

/// Orchestrates non-circular atomic publication across ledger, CAS, and signer (§10.3).
///
/// If signing or CAS persistence fails, transitions the attempt to `PublicationBlocked`
/// (never downgrading to an unsigned verdict). Returns `(sealed_record, manifest_bytes, seal_bytes)`.
pub fn publish_bundle_atomic(
    ledger: &mut SqliteLedgerStore,
    cas: &mut dyn ArtifactStore,
    signer: &dyn SealProvider,
    bundle_without_transitions: &EvidenceBundle,
    sealed_at_rfc3339: NonEmptyString,
    seal_event_id: EventId,
    block_event_id: EventId,
) -> Result<(SealedVerdictRecord, Vec<u8>, Vec<u8>), PolicyError> {
    publish_bundle_atomic_inner(
        ledger,
        cas,
        signer,
        bundle_without_transitions,
        sealed_at_rfc3339,
        seal_event_id,
        block_event_id,
        None,
    )
}

/// Variant of [`publish_bundle_atomic`] that runs full offline bundle verification
/// (`verify_bundle_offline`) against the materialized CAS artifacts, manifest, seal,
/// and transition prefix BEFORE committing `Finalized` in SQLite (§9.3, §10.3).
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors publish_bundle_atomic plus explicit pre-commit verification policy"
)]
pub fn publish_bundle_atomic_verified(
    ledger: &mut SqliteLedgerStore,
    cas: &mut dyn ArtifactStore,
    signer: &dyn SealProvider,
    bundle_without_transitions: &EvidenceBundle,
    sealed_at_rfc3339: NonEmptyString,
    seal_event_id: EventId,
    block_event_id: EventId,
    trust_policy: &TrustPolicy,
    expectations: &VerificationExpectations,
) -> Result<(SealedVerdictRecord, Vec<u8>, Vec<u8>), PolicyError> {
    publish_bundle_atomic_inner(
        ledger,
        cas,
        signer,
        bundle_without_transitions,
        sealed_at_rfc3339,
        seal_event_id,
        block_event_id,
        Some((trust_policy, expectations)),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared atomic publication implementation"
)]
fn publish_bundle_atomic_inner(
    ledger: &mut SqliteLedgerStore,
    cas: &mut dyn ArtifactStore,
    signer: &dyn SealProvider,
    bundle_without_transitions: &EvidenceBundle,
    sealed_at_rfc3339: NonEmptyString,
    seal_event_id: EventId,
    block_event_id: EventId,
    verify_cfg: Option<(&TrustPolicy, &VerificationExpectations)>,
) -> Result<(SealedVerdictRecord, Vec<u8>, Vec<u8>), PolicyError> {
    let attempt_id = &bundle_without_transitions.attempt_id;
    let ctx = ledger
        .load_attempt(attempt_id)?
        .ok_or(PolicyError::NotFound("attempt"))?;
    if ctx.state != PipelineState::Sealing {
        return Err(PolicyError::InvalidTransition {
            from: ctx.state,
            reason: "publish_bundle_atomic requires attempt in Sealing state",
        });
    }
    let frozen_seq = ctx.frozen_seq.ok_or(PolicyError::InvalidTransition {
        from: ctx.state,
        reason: "missing frozen_seq in Sealing state",
    })?;

    // 1. Freeze transitions prefix up to `frozen_seq` (excluding future Finalized/retry rows).
    let prefix = ledger.load_transitions_prefix(attempt_id, frozen_seq)?;
    let prefix_bytes = encode_transitions_prefix(&prefix)?;
    let prefix_digest = sha256_digest(&prefix_bytes);
    let prefix_prov = Provenance::new(
        Vec::<TrustLevel>::new(),
        Vec::<ArtifactId>::new(),
        NonEmptyString::parse("ledger-prefix")?,
        NonEmptyString::parse("1.0")?,
    );

    let prefix_rec = match cas.put_immutable(
        bundle_without_transitions.transitions_ref.clone(),
        ArtifactKind::TransitionPrefix,
        &prefix_bytes,
        &prefix_digest,
        prefix_prov,
    ) {
        Ok(r) => r,
        Err(err) => {
            block_publication(ledger, &ctx, block_event_id, &prefix_digest)?;
            return Err(err);
        }
    };
    ledger.record_artifact_link(attempt_id, &prefix_rec)?;

    // Assemble final manifest containing the verified `transitions_ref` artifact
    // (replacing any stale or duplicate pre-existing entry with the same ID).
    let mut bundle = bundle_without_transitions.clone();
    bundle.frozen_seq = frozen_seq;
    bundle.artifacts.retain(|a| a.id != prefix_rec.id);
    bundle.artifacts.push(prefix_rec);

    let manifest_bytes = encode_evidence_bundle(&bundle)?;
    let bundle_digest = sha256_digest(&manifest_bytes);

    // 2. Persist immutable seal intent before calling the signer (idempotent on retry).
    let intent = SealIntentRecord {
        attempt_id: attempt_id.clone(),
        frozen_seq,
        key_id: signer.public_key_id().clone(),
        sealed_at_rfc3339: sealed_at_rfc3339.clone(),
        bundle_digest: bundle_digest.clone(),
        manifest_digest: bundle_digest.clone(),
        transitions_digest: prefix_digest.clone(),
    };
    ledger.record_seal_intent(&intent)?;

    // 3. Sign detached envelope (on failure → PublicationBlocked, never unsigned!).
    let seal = match signer.sign_envelope(&SealEnvelope {
        domain: SEAL_DOMAIN.to_owned(),
        canonicalization_version: SEAL_CANONICALIZATION.to_owned(),
        hash_algorithm: SEAL_HASH_ALGORITHM.to_owned(),
        signature_algorithm: SEAL_SIGNATURE_ALGORITHM.to_owned(),
        key_id: intent.key_id.clone(),
        sealed_at_rfc3339: intent.sealed_at_rfc3339.clone(),
        bundle_digest: bundle_digest.clone(),
    }) {
        Ok(s) => s,
        Err(err) => {
            block_publication(ledger, &ctx, block_event_id, &bundle_digest)?;
            return Err(err);
        }
    };
    let seal_bytes = encode_seal(&seal)?;
    let seal_digest = sha256_digest(&seal_bytes);

    // 4. Write manifest and detached seal to CAS + read-back verify.
    let empty_prov = Provenance::new(
        Vec::<TrustLevel>::new(),
        Vec::<ArtifactId>::new(),
        NonEmptyString::parse("sealer")?,
        NonEmptyString::parse("1.0")?,
    );
    if let Err(err) = cas
        .put_immutable(
            ArtifactId::parse("manifest")?,
            ArtifactKind::BundleManifest,
            &manifest_bytes,
            &bundle_digest,
            empty_prov.clone(),
        )
        .and_then(|_| {
            cas.put_immutable(
                ArtifactId::parse("seal")?,
                ArtifactKind::SealEnvelope,
                &seal_bytes,
                &seal_digest,
                empty_prov,
            )
        })
        .and_then(|_| {
            let _ = cas.get_verified(&bundle_digest)?;
            let _ = cas.get_verified(&seal_digest)?;
            Ok(())
        })
    {
        block_publication(ledger, &ctx, block_event_id, &bundle_digest)?;
        return Err(err);
    }

    // 4b. Pre-commit offline verification before committing Finalized in SQLite.
    if let Some((trust_policy, expectations)) = verify_cfg
        && let VerificationResult::InvalidEvidence(reason) = verify_bundle_offline(
            &manifest_bytes,
            &seal_bytes,
            cas,
            trust_policy,
            expectations,
        )
    {
        block_publication(ledger, &ctx, block_event_id, &bundle_digest)?;
        return Err(PolicyError::InvalidSchema(format!(
            "pre-commit offline bundle verification failed: {reason:?}"
        )));
    }

    // 5. Commit sealed verdict + Finalized transition + attempt projection atomically.
    let record = SealedVerdictRecord {
        attempt_id: attempt_id.clone(),
        manifest_digest: bundle_digest.clone(),
        seal,
        frozen_seq,
    };
    let final_env = TransitionEnvelope {
        attempt_id: attempt_id.clone(),
        event_id: seal_event_id,
        expected_state: PipelineState::Sealing,
        expected_seq: ctx.seq,
        payload_digest: bundle_digest,
        event: AttemptEvent::CompleteSealing,
    };
    let guards = TransitionGuards {
        seal_commit_succeeded: true,
        ..TransitionGuards::default()
    };
    ledger.seal_final_verdict(record.clone(), &final_env, &guards)?;
    Ok((record, manifest_bytes, seal_bytes))
}

fn block_publication(
    ledger: &mut SqliteLedgerStore,
    ctx: &AttemptContext,
    event_id: EventId,
    payload_digest: &Sha256Digest,
) -> Result<(), PolicyError> {
    let env = TransitionEnvelope {
        attempt_id: ctx.attempt_id.clone(),
        event_id,
        expected_state: PipelineState::Sealing,
        expected_seq: ctx.seq,
        payload_digest: payload_digest.clone(),
        event: AttemptEvent::CompleteSealing,
    };
    let guards = TransitionGuards {
        seal_commit_succeeded: false,
        ..TransitionGuards::default()
    };
    let _ = ledger.append_event(&env, &guards)?;
    Ok(())
}
