//! Active container resource registry and startup orphan reconciliation
//! (`docs/Architecture.md` v3.1 §7.1, X-09).

use std::collections::{BTreeMap, BTreeSet};

use core_policy::AttemptId;

use crate::engine::ContainerEngine;
use crate::error::SandboxError;

/// Summary returned by [`ResourceRegistry::reconcile_abandoned_containers`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReconciliationReport {
    /// Orphaned container IDs discovered on the daemon.
    pub discovered_orphans: Vec<String>,
    /// Orphaned container IDs confirmed killed and removed.
    pub removed_containers: Vec<String>,
    /// Orphaned container IDs whose removal failed or remained unconfirmed.
    pub failed_removals: Vec<String>,
}

/// Tracks active ephemeral containers per `attempt_id` and guarantees forced teardown.
#[derive(Debug, Default)]
pub struct ResourceRegistry {
    active_by_attempt: BTreeMap<AttemptId, BTreeSet<String>>,
}

impl ResourceRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a newly created container ID under `attempt_id`.
    pub fn register(&mut self, attempt_id: &AttemptId, container_id: impl Into<String>) {
        self.active_by_attempt
            .entry(attempt_id.clone())
            .or_default()
            .insert(container_id.into());
    }

    /// Removes a container ID after confirmed teardown.
    pub fn unregister(&mut self, attempt_id: &AttemptId, container_id: &str) {
        if let Some(set) = self.active_by_attempt.get_mut(attempt_id) {
            set.remove(container_id);
            if set.is_empty() {
                self.active_by_attempt.remove(attempt_id);
            }
        }
    }

    /// Returns all currently registered active container IDs.
    pub fn active_container_ids(&self) -> Vec<String> {
        self.active_by_attempt
            .values()
            .flat_map(|s| s.iter().cloned())
            .collect()
    }

    /// Forces kill + removal + verification of a single container, returning
    /// [`SandboxError::CleanupUnconfirmed`] if removal cannot be verified (X-09).
    pub fn teardown_container(
        &mut self,
        engine: &dyn ContainerEngine,
        attempt_id: &AttemptId,
        container_id: &str,
    ) -> Result<(), SandboxError> {
        let _ = engine.kill_container(container_id);
        let remove_res = engine.remove_container(container_id);
        if let Err(err) = remove_res {
            return Err(SandboxError::CleanupUnconfirmed {
                container_ids: vec![container_id.to_owned()],
                detail: err.to_string(),
            });
        }
        self.unregister(attempt_id, container_id);
        Ok(())
    }

    /// Detects and forcibly removes any Lynceus-managed container not actively tracked
    /// by this registry (abandoned containers left behind by crashes/restarts, X-09).
    ///
    /// Emits [`SandboxError::CleanupUnconfirmed`] when any orphan fails to clean up so
    /// operators are alerted explicitly.
    pub fn reconcile_abandoned_containers(
        &mut self,
        engine: &dyn ContainerEngine,
    ) -> Result<ReconciliationReport, SandboxError> {
        let active: BTreeSet<String> = self.active_container_ids().into_iter().collect();
        let managed = engine.list_managed_containers()?;
        let mut report = ReconciliationReport::default();

        for container in managed {
            if active.contains(&container.id) {
                continue;
            }
            report.discovered_orphans.push(container.id.clone());
            let _ = engine.kill_container(&container.id);
            match engine.remove_container(&container.id) {
                Ok(()) => report.removed_containers.push(container.id),
                Err(_) => report.failed_removals.push(container.id),
            }
        }

        if !report.failed_removals.is_empty() {
            return Err(SandboxError::CleanupUnconfirmed {
                container_ids: report.failed_removals.clone(),
                detail:
                    "failed to remove abandoned Lynceus containers during startup reconciliation"
                        .into(),
            });
        }

        // Confirm none remain on the daemon.
        let remaining = engine.list_managed_containers()?;
        let still_present: Vec<String> = remaining
            .into_iter()
            .filter(|c| !active.contains(&c.id))
            .map(|c| c.id)
            .collect();
        if !still_present.is_empty() {
            return Err(SandboxError::CleanupUnconfirmed {
                container_ids: still_present,
                detail: "abandoned containers remained visible after removal".into(),
            });
        }

        Ok(report)
    }
}
