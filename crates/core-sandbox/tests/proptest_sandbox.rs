//! Deterministic property-based tests for `core-sandbox` state machines
//! (`docs/Architecture.md` v3.1 §7.1, §7.3, W-F, X-06, X-09).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core_policy::{ComparisonId, Sha256Digest, sha256_digest};
use core_sandbox::{
    BreakerState, CircuitBreaker, ComparisonSeries, MAX_REPAIRS_AFTER_INITIAL, RepairTracker,
    SandboxError,
};
use proptest::prelude::*;

fn d(tag: u8) -> Sha256Digest {
    sha256_digest(&[tag])
}

#[derive(Debug, Clone)]
struct RepairOp {
    cmp_id_tag: u8,
    sec_test_tag: u8,
    sec_oracle_tag: u8,
    reg_test_tag: u8,
    reg_oracle_tag: u8,
    reg_count: usize,
}

fn arb_repair_op() -> impl Strategy<Value = RepairOp> {
    (0u8..4, 0u8..3, 0u8..2, 0u8..3, 0u8..2, 0usize..=4).prop_map(
        |(cmp_id_tag, sec_test_tag, sec_oracle_tag, reg_test_tag, reg_oracle_tag, reg_count)| {
            RepairOp {
                cmp_id_tag,
                sec_test_tag,
                sec_oracle_tag,
                reg_test_tag,
                reg_oracle_tag,
                reg_count,
            }
        },
    )
}

#[derive(Debug, Clone)]
enum BreakerOp {
    BeforeCall(u64),
    RecordSuccess,
    RecordDaemonError(u64),
    RecordNonDaemonError(u8, u64),
    RecordIsolationFailure,
}

fn arb_breaker_op() -> impl Strategy<Value = BreakerOp> {
    prop_oneof![
        (0u64..20_000).prop_map(BreakerOp::BeforeCall),
        Just(BreakerOp::RecordSuccess),
        (0u64..20_000).prop_map(BreakerOp::RecordDaemonError),
        (0u8..7, 0u64..20_000).prop_map(|(k, t)| BreakerOp::RecordNonDaemonError(k, t)),
        Just(BreakerOp::RecordIsolationFailure),
    ]
}

fn non_daemon_error(kind: u8) -> SandboxError {
    match kind {
        0 => SandboxError::InvalidContainerSpec("bad spec".into()),
        1 => SandboxError::Timeout("timed out".into()),
        2 => SandboxError::PatchRejected("bad patch".into()),
        3 => SandboxError::RepairRejected("bad repair".into()),
        4 => SandboxError::ComparisonInvalid("bad cmp".into()),
        5 => SandboxError::CleanupUnconfirmed {
            container_ids: vec!["c1".into()],
            detail: "stuck".into(),
        },
        _ => SandboxError::Io("io".into()),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    // Rejected repair requests NEVER mutate repairs_used, active_series, or archived_series.
    #[test]
    fn repair_tracker_rejections_never_mutate_state_and_cap_holds(
        ops in prop::collection::vec(arb_repair_op(), 0..=12),
    ) {
        let initial_id = ComparisonId::parse("cmp-0").unwrap();
        let initial = ComparisonSeries::new(
            initial_id.clone(),
            d(100),
            d(101),
            d(102),
            d(0),
            d(10),
            d(0),
            d(20),
            2,
            None,
        )
        .unwrap();
        let mut tracker = RepairTracker::new(initial);
        let mut seen_ids = std::collections::BTreeSet::from([initial_id]);

        for op in ops {
            let before_used = tracker.repairs_used;
            let before_active = tracker.active_series.clone();
            let before_archived = tracker.archived_series.clone();

            let cmp_id = ComparisonId::parse(format!("cmp-{}", op.cmp_id_tag)).unwrap();
            let sec_test = d(op.sec_test_tag);
            let sec_oracle = d(10 + op.sec_oracle_tag);
            let reg_test = d(op.reg_test_tag);
            let reg_oracle = d(20 + op.reg_oracle_tag);

            let oracle_changed = sec_oracle != before_active.security_oracle_digest
                || reg_oracle != before_active.regression_oracle_digest;
            let test_changed = sec_test != before_active.security_test_digest
                || reg_test != before_active.regression_suite_digest;
            let id_reused = seen_ids.contains(&cmp_id);

            let res = tracker.apply_repair(
                cmp_id.clone(),
                sec_test,
                sec_oracle,
                reg_test,
                reg_oracle,
                op.reg_count,
            );

            match res {
                Err(err) => {
                    // Exact zero-state-mutation guarantee on every rejection.
                    prop_assert_eq!(tracker.repairs_used, before_used);
                    prop_assert_eq!(&tracker.active_series, &before_active);
                    prop_assert_eq!(&tracker.archived_series, &before_archived);

                    if before_used >= MAX_REPAIRS_AFTER_INITIAL
                        || oracle_changed
                        || (test_changed && id_reused)
                        || (!test_changed && op.reg_count != before_active.regression_test_count)
                    {
                        prop_assert!(
                            matches!(err, SandboxError::RepairRejected(_)),
                            "expected RepairRejected, got {err:?}"
                        );
                    } else {
                        prop_assert!(
                            matches!(err, SandboxError::ComparisonInvalid(_)),
                            "expected ComparisonInvalid for zero regression count, got {err:?}"
                        );
                    }
                }
                Ok(reset) => {
                    prop_assert!(before_used < MAX_REPAIRS_AFTER_INITIAL);
                    prop_assert!(!oracle_changed);
                    prop_assert_eq!(reset, test_changed);
                    prop_assert_eq!(tracker.repairs_used, before_used + 1);
                    if reset {
                        prop_assert!(!id_reused);
                        seen_ids.insert(cmp_id.clone());
                        prop_assert_eq!(tracker.archived_series.len(), before_archived.len() + 1);
                        prop_assert_eq!(tracker.archived_series.last(), Some(&before_active));
                        prop_assert!(!tracker.active_series.is_complete());
                        prop_assert_eq!(&tracker.active_series.comparison_id, &cmp_id);
                    } else {
                        prop_assert_eq!(&tracker.archived_series, &before_archived);
                    }
                }
            }
            prop_assert!(tracker.repairs_used <= MAX_REPAIRS_AFTER_INITIAL);
        }
    }

    // CircuitBreaker: functional failures never increment daemon failure counter,
    // and IsolationCheckFailed permanently blocks runs regardless of cooldown/probes.
    #[test]
    fn circuit_breaker_ignores_non_daemon_errors_and_canary_disable_is_permanent(
        threshold in 1u32..=6,
        cooldown_ms in 1u64..=5_000,
        ops in prop::collection::vec(arb_breaker_op(), 0..=24),
    ) {
        let mut breaker = CircuitBreaker::new(threshold, cooldown_ms).unwrap();
        let mut disabled = false;

        for op in ops {
            match op {
                BreakerOp::RecordNonDaemonError(kind, now_ms) => {
                    let prev_state = breaker.state();
                    let prev_failures = breaker.consecutive_failures();
                    let prev_disabled = breaker.is_session_disabled();
                    let err = non_daemon_error(kind);
                    prop_assert!(!err.counts_toward_circuit_breaker());
                    breaker.record_error(&err, now_ms);
                    let expected_state = if prev_state == (BreakerState::HalfOpen { probe_in_flight: true }) {
                        BreakerState::HalfOpen { probe_in_flight: false }
                    } else {
                        prev_state
                    };
                    prop_assert_eq!(breaker.state(), expected_state);
                    prop_assert_eq!(breaker.consecutive_failures(), prev_failures);
                    prop_assert_eq!(breaker.is_session_disabled(), prev_disabled);
                }
                BreakerOp::RecordIsolationFailure => {
                    breaker.record_error(
                        &SandboxError::IsolationCheckFailed("canary failed".into()),
                        0,
                    );
                    disabled = true;
                    prop_assert!(breaker.is_session_disabled());
                }
                BreakerOp::RecordSuccess => {
                    breaker.record_success();
                    prop_assert_eq!(breaker.consecutive_failures(), 0);
                    prop_assert_eq!(breaker.state(), BreakerState::Closed);
                    prop_assert_eq!(breaker.is_session_disabled(), disabled);
                }
                BreakerOp::RecordDaemonError(now_ms) => {
                    let prev_state = breaker.state();
                    let prev_failures = breaker.consecutive_failures();
                    breaker.record_error(&SandboxError::DaemonError("boom".into()), now_ms);
                    match prev_state {
                        BreakerState::Closed => {
                            prop_assert_eq!(
                                breaker.consecutive_failures(),
                                prev_failures.saturating_add(1)
                            );
                            if prev_failures.saturating_add(1) >= threshold {
                                prop_assert_eq!(
                                    breaker.state(),
                                    BreakerState::Open { opened_at_ms: now_ms }
                                );
                            } else {
                                prop_assert_eq!(breaker.state(), BreakerState::Closed);
                            }
                        }
                        BreakerState::HalfOpen { .. } => {
                            prop_assert_eq!(
                                breaker.state(),
                                BreakerState::Open { opened_at_ms: now_ms }
                            );
                        }
                        BreakerState::Open { opened_at_ms } => {
                            prop_assert_eq!(breaker.state(), BreakerState::Open { opened_at_ms });
                            prop_assert_eq!(breaker.consecutive_failures(), prev_failures);
                        }
                    }
                    prop_assert_eq!(breaker.is_session_disabled(), disabled);
                }
                BreakerOp::BeforeCall(now_ms) => {
                    let prev_state = breaker.state();
                    let res = breaker.before_call(now_ms);
                    if disabled {
                        prop_assert!(
                            matches!(res, Err(SandboxError::IsolationCheckFailed(_))),
                            "disabled session must always fail with IsolationCheckFailed, got {res:?}"
                        );
                        prop_assert_eq!(breaker.state(), prev_state);
                    } else {
                        match prev_state {
                            BreakerState::Closed => {
                                prop_assert_eq!(res, Ok(false));
                                prop_assert_eq!(breaker.state(), BreakerState::Closed);
                            }
                            BreakerState::Open { opened_at_ms } => {
                                let elapsed = now_ms.saturating_sub(opened_at_ms);
                                if elapsed >= cooldown_ms {
                                    prop_assert_eq!(res, Ok(true));
                                    prop_assert_eq!(
                                        breaker.state(),
                                        BreakerState::HalfOpen { probe_in_flight: true }
                                    );
                                } else {
                                    prop_assert_eq!(
                                        res,
                                        Err(SandboxError::CircuitBreakerOpen {
                                            remaining_cooldown_ms: cooldown_ms - elapsed
                                        })
                                    );
                                    prop_assert_eq!(breaker.state(), prev_state);
                                }
                            }
                            BreakerState::HalfOpen { probe_in_flight: true } => {
                                prop_assert_eq!(
                                    res,
                                    Err(SandboxError::CircuitBreakerOpen {
                                        remaining_cooldown_ms: cooldown_ms
                                    })
                                );
                                prop_assert_eq!(breaker.state(), prev_state);
                            }
                            BreakerState::HalfOpen { probe_in_flight: false } => {
                                prop_assert_eq!(res, Ok(true));
                                prop_assert_eq!(
                                    breaker.state(),
                                    BreakerState::HalfOpen { probe_in_flight: true }
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
