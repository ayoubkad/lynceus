//! Local storage adapters implementing `core-policy` hexagonal ports (§2.1, §10).

pub mod cas;
pub mod sqlite_ledger;

pub use cas::FsArtifactStore;
pub use sqlite_ledger::{
    RecoveryAction, SealIntentRecord, SqliteLedgerStore, publish_bundle_atomic,
    publish_bundle_atomic_verified,
};
