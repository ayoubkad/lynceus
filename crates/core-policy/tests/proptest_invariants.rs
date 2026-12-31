//! Deterministic property-based tests for `core-policy` invariants
//! (`docs/Architecture.md` v3.1 §3.2, §3.3.5, §4.4, §8.1–§8.2, §9.2).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use core_policy::{
    ArtifactId, AssertionResult, AttemptId, CandidateId, Caveat, CheckResult, CompletionStatus,
    CoverageCheck, CoverageIssue, CoverageReport, CoverageStatus, DecisionEngine, DecisionInput,
    DependencyRecord, DependencyTreatment, Fact, FactClaim, FactStatus, GitCommitSha, IncidentCode,
    JcsValue, MitigationEvidence, MitigationStatus, NonEmptyString, ObligationKind,
    ObligationState, OpaqueSymbolId, PatchStatus, PolicyError, PolicySpec, PolicyVersion,
    ProofOrigin, Provenance, PureDecisionEngine, Relevance, Reproducibility, RunRecord,
    SafeJsonInt, SecretRedactor, Sha256Digest, TargetResolution, TrustLevel, UncertaintyCode,
    UncertaintyReason, VerdictSubject, parse_strict_json, recompute_coverage_status, sha256_digest,
    to_jcs_bytes,
    types::{MAX_SAFE_JSON_INT, MIN_SAFE_JSON_INT},
};
use proptest::prelude::*;

fn digest(ch: char) -> Sha256Digest {
    Sha256Digest::parse(std::iter::repeat_n(ch, 64).collect::<String>()).unwrap()
}

fn sha(ch: char) -> GitCommitSha {
    GitCommitSha::parse(std::iter::repeat_n(ch, 40).collect::<String>()).unwrap()
}

fn ne(s: &str) -> NonEmptyString {
    NonEmptyString::parse(s).unwrap()
}

fn aid(s: &str) -> ArtifactId {
    ArtifactId::parse(s).unwrap()
}

fn arb_trust_level() -> impl Strategy<Value = TrustLevel> {
    prop_oneof![
        Just(TrustLevel::UntrustedIntel),
        Just(TrustLevel::UntrustedRepo),
        Just(TrustLevel::UntrustedSandboxOutput),
        Just(TrustLevel::UntrustedModel),
    ]
}

fn arb_relevance() -> impl Strategy<Value = Relevance> {
    prop_oneof![
        Just(Relevance::Relevant),
        Just(Relevance::NotRelevant),
        Just(Relevance::Unknown),
    ]
}

fn arb_check_result() -> impl Strategy<Value = CheckResult> {
    prop_oneof![
        Just(CheckResult::Satisfied),
        Just(CheckResult::Failed),
        Just(CheckResult::Unknown),
        Just(CheckResult::NotApplicable),
    ]
}

fn arb_treatment() -> impl Strategy<Value = DependencyTreatment> {
    prop_oneof![
        Just(DependencyTreatment::Analyzed),
        Just(DependencyTreatment::Modeled),
        Just(DependencyTreatment::ExcludedWithProof),
        Just(DependencyTreatment::Unresolved),
    ]
}

fn arb_obligation() -> impl Strategy<Value = ObligationKind> {
    prop_oneof![
        Just(ObligationKind::FilesAndConfigurations),
        Just(ObligationKind::EntryPoints),
        Just(ObligationKind::Dependencies),
        Just(ObligationKind::Resolution),
        Just(ObligationKind::IndirectCalls),
        Just(ObligationKind::GraphClosure),
        Just(ObligationKind::DataflowAndAliases),
    ]
}

fn arb_fact_claim() -> impl Strategy<Value = FactClaim> {
    prop_oneof![
        Just(FactClaim::StaticReachableWitness),
        Just(FactClaim::StaticAbsenceProof),
        Just(FactClaim::RuntimeReachable),
        Just(FactClaim::RuntimeImpact),
        Just(FactClaim::MitigationControlVerified),
        Just(FactClaim::AttributionDisputed),
    ]
}

fn arb_proof_origin() -> impl Strategy<Value = ProofOrigin> {
    prop_oneof![
        Just(ProofOrigin::None),
        Just(ProofOrigin::Static),
        Just(ProofOrigin::RuntimeObserved),
        Just(ProofOrigin::Both),
    ]
}

fn arb_incident() -> impl Strategy<Value = IncidentCode> {
    prop_oneof![
        Just(IncidentCode::Cancelled),
        Just(IncidentCode::Timeout),
        Just(IncidentCode::BudgetExhausted),
        Just(IncidentCode::IsolationCheckFailed),
        Just(IncidentCode::CircuitBreakerOpen),
        Just(IncidentCode::InfraError),
        Just(IncidentCode::ModelOutputInvalid),
        Just(IncidentCode::Interrupted),
    ]
}

fn arb_uncertainty_code() -> impl Strategy<Value = UncertaintyCode> {
    prop_oneof![
        Just(UncertaintyCode::CoverageGap),
        Just(UncertaintyCode::TargetUnresolved),
        Just(UncertaintyCode::MitigationIncomplete),
        Just(UncertaintyCode::ConflictingEvidence),
        Just(UncertaintyCode::UnverifiedClaim),
        Just(UncertaintyCode::ModelOutputInvalid),
        Just(UncertaintyCode::InfraError),
        Just(UncertaintyCode::Timeout),
        Just(UncertaintyCode::BudgetExhausted),
        Just(UncertaintyCode::Cancelled),
        Just(UncertaintyCode::InconclusiveObservation),
        Just(UncertaintyCode::FixUnvalidated),
    ]
}

fn arb_fact() -> impl Strategy<Value = Fact> {
    (
        arb_fact_claim(),
        prop_oneof![Just(VerdictSubject::Base), Just(VerdictSubject::Patched)],
        arb_proof_origin(),
        prop_oneof![Just(FactStatus::Admissible), Just(FactStatus::Excluded)],
        prop::collection::btree_set(0u8..8, 1..=3),
    )
        .prop_map(|(claim, subject, origin, status, refs)| Fact {
            attempt_id: AttemptId::parse("att-prop").unwrap(),
            candidate_id: CandidateId::parse("cand-prop").unwrap(),
            repo_revision: sha('a'),
            base_tree_digest: digest('b'),
            scope_digest: digest('c'),
            claim,
            subject,
            origin,
            status,
            evidence_refs: refs.into_iter().map(|i| aid(&format!("ev-{i}"))).collect(),
        })
}

fn arb_obligation_state() -> impl Strategy<Value = ObligationState> {
    (0u8..6, any::<bool>(), any::<bool>(), any::<bool>()).prop_map(
        |(idx, open, required_for_dismissal, affected_by_failure)| ObligationState {
            name: ne(&format!("ob-{idx}")),
            open,
            required_for_dismissal,
            affected_by_failure,
        },
    )
}

fn arb_caveat() -> impl Strategy<Value = Caveat> {
    (0u8..6, 0u8..4, 0u8..4).prop_map(|(code, subj, ev)| Caveat {
        code: ne(&format!("cav-{code}")),
        subject: ne(&format!("subj-{subj}")),
        evidence_id: aid(&format!("cev-{ev}")),
        detail: ne(&format!("detail-{code}")),
    })
}

fn arb_uncertainty() -> impl Strategy<Value = UncertaintyReason> {
    (arb_uncertainty_code(), 0u8..4, 0u8..4).prop_map(|(code, subj, ev)| UncertaintyReason {
        code,
        subject: ne(&format!("phase-{subj}")),
        evidence_id: format!("uev-{ev}"),
        affected_claims: BTreeSet::new(),
    })
}

fn arb_coverage_check() -> impl Strategy<Value = CoverageCheck> {
    (
        arb_obligation(),
        0u8..4,
        arb_check_result(),
        arb_relevance(),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(obligation, subj, result, relevance, has_ev, has_reason)| CoverageCheck {
                obligation,
                subject_id: ne(&format!("mod-{subj}")),
                result,
                relevance,
                evidence_refs: if has_ev {
                    vec![aid(&format!("cov-ev-{subj}"))]
                } else {
                    vec![]
                },
                reason: if has_reason {
                    Some(ne("justified"))
                } else {
                    None
                },
            },
        )
}

fn arb_dependency_record() -> impl Strategy<Value = DependencyRecord> {
    (0u8..5, arb_relevance(), arb_treatment(), any::<bool>()).prop_map(
        |(id, relevance, treatment, has_ev)| DependencyRecord {
            id: ne(&format!("dep-{id}")),
            relevance,
            treatment,
            evidence_ref: if has_ev {
                Some(aid(&format!("dep-ev-{id}")))
            } else {
                None
            },
        },
    )
}

fn arb_coverage_issue() -> impl Strategy<Value = CoverageIssue> {
    (0u8..5, any::<bool>(), arb_relevance(), any::<bool>()).prop_map(
        |(id, is_failure, relevance, has_just)| CoverageIssue {
            id: ne(&format!("iss-{id}")),
            site_or_module: ne(&format!("site-{id}")),
            is_failure,
            relevance,
            justification_ref: if has_just {
                Some(aid(&format!("just-{id}")))
            } else {
                None
            },
        },
    )
}

fn arb_coverage_report() -> impl Strategy<Value = CoverageReport> {
    (
        any::<bool>(),
        any::<bool>(),
        prop::collection::vec(arb_coverage_check(), 0..=12),
        prop::collection::vec(arb_dependency_record(), 0..=5),
        prop::collection::vec(arb_coverage_issue(), 0..=5),
    )
        .prop_map(
            |(entry_inventory_verified, partial, checks, dependencies, issues)| CoverageReport {
                report_id: ne("cov-prop"),
                entry_inventory_verified,
                checks,
                dependencies,
                issues,
                partial,
            },
        )
}

fn complete_coverage() -> CoverageReport {
    CoverageReport {
        report_id: ne("cov-complete"),
        entry_inventory_verified: true,
        checks: ObligationKind::ALL
            .into_iter()
            .map(|obligation| CoverageCheck {
                obligation,
                subject_id: ne("mod:root"),
                result: CheckResult::Satisfied,
                relevance: Relevance::Relevant,
                evidence_refs: vec![aid("ev-cov")],
                reason: None,
            })
            .collect(),
        dependencies: vec![DependencyRecord {
            id: ne("dep:core"),
            relevance: Relevance::Relevant,
            treatment: DependencyTreatment::Analyzed,
            evidence_ref: Some(aid("ev-dep")),
        }],
        issues: vec![],
        partial: false,
    }
}

fn arb_mitigation() -> impl Strategy<Value = Option<MitigationEvidence>> {
    prop_oneof![
        Just(None),
        (
            any::<bool>(),
            0usize..=2,
            any::<bool>(),
            any::<bool>(),
            prop_oneof![
                Just(MitigationStatus::NotInvoked),
                Just(MitigationStatus::Verified),
                Just(MitigationStatus::Refuted),
                Just(MitigationStatus::Incomplete),
            ],
            any::<bool>(),
        )
            .prop_map(
                |(invoked, path_count, has_dom, has_all, status, has_ctrl)| {
                    Some(MitigationEvidence {
                        invoked_and_anchored: invoked,
                        validated_path_count: path_count,
                        dominance_ref: has_dom.then(|| aid("dom-1")),
                        all_paths_ref: has_all.then(|| aid("all-1")),
                        control_run: has_ctrl.then(|| RunRecord {
                            run_id: ne("mit-ctrl"),
                            comparison_id: None,
                            subject: VerdictSubject::Base,
                            tree_digest: digest('b'),
                            patch_digest: None,
                            test_digest: digest('7'),
                            stimulus_digest: digest('5'),
                            oracle_digest: digest('6'),
                            environment_digest: digest('3'),
                            reproducibility: Reproducibility::Reproducible,
                            completion: CompletionStatus::Completed,
                            assertion_result: AssertionResult::Pass,
                            availability_control_passed: true,
                            expected_ref: aid("exp-1"),
                            observed_ref: Some(aid("obs-mit")),
                        }),
                        status,
                    })
                }
            ),
    ]
}

fn arb_jcs_value() -> impl Strategy<Value = JcsValue> {
    let leaf = prop_oneof![
        Just(JcsValue::Null),
        any::<bool>().prop_map(JcsValue::Bool),
        (MIN_SAFE_JSON_INT..=MAX_SAFE_JSON_INT)
            .prop_map(|n| JcsValue::Int(SafeJsonInt::parse(n).unwrap())),
        arb_jcs_string().prop_map(JcsValue::String),
    ];
    leaf.prop_recursive(4, 64, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..=6).prop_map(JcsValue::Array),
            prop::collection::btree_map(arb_jcs_string(), inner, 0..=6).prop_map(JcsValue::Object),
        ]
    })
}

fn arb_jcs_string() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            any::<char>(),
            Just('"'),
            Just('\\'),
            Just('\n'),
            Just('\r'),
            Just('\t'),
            Just('\u{0000}'),
            Just('\u{0008}'),
            Just('\u{000c}'),
            Just('\u{001f}'),
            Just('\u{e000}'),
            Just('\u{1f600}'),
            Just('\u{ffff}'),
            Just('\u{10000}'),
        ],
        0..=16,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

fn permute<T: Clone>(items: &[T], perm: &[usize]) -> Vec<T> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut out = items.to_vec();
    for (i, &swap_seed) in perm.iter().enumerate() {
        let pos = i % out.len();
        let target = swap_seed % out.len();
        out.swap(pos, target);
    }
    out
}

fn replace_unknown_with_relevant(report: &CoverageReport) -> CoverageReport {
    let norm = |r: Relevance| match r {
        Relevance::Unknown => Relevance::Relevant,
        other => other,
    };
    CoverageReport {
        report_id: report.report_id.clone(),
        entry_inventory_verified: report.entry_inventory_verified,
        checks: report
            .checks
            .iter()
            .map(|c| CoverageCheck {
                relevance: norm(c.relevance),
                ..c.clone()
            })
            .collect(),
        dependencies: report
            .dependencies
            .iter()
            .map(|d| DependencyRecord {
                relevance: norm(d.relevance),
                ..d.clone()
            })
            .collect(),
        issues: report
            .issues
            .iter()
            .map(|i| CoverageIssue {
                relevance: norm(i.relevance),
                ..i.clone()
            })
            .collect(),
        partial: report.partial,
    }
}

fn encode_json_string_for_test(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    // 1. PureDecisionEngine order-independence (§8.1, V-I).
    #[test]
    fn decision_engine_is_order_independent_and_sorts_outputs(
        facts in prop::collection::vec(arb_fact(), 0..=10),
        obligations in prop::collection::vec(arb_obligation_state(), 0..=6),
        caveats in prop::collection::vec(arb_caveat(), 0..=6),
        uncertainties in prop::collection::vec(arb_uncertainty(), 0..=6),
        incidents in prop::collection::btree_set(arb_incident(), 0..=3),
        mitigation in arb_mitigation(),
        static_only in any::<bool>(),
        target_res in prop_oneof![
            Just(TargetResolution::Resolved),
            Just(TargetResolution::Missing),
            Just(TargetResolution::Ambiguous),
        ],
        use_complete_cov in any::<bool>(),
        perm_facts in prop::collection::vec(0usize..16, 0..=16),
        perm_obs in prop::collection::vec(0usize..16, 0..=12),
        perm_cavs in prop::collection::vec(0usize..16, 0..=12),
        perm_uncs in prop::collection::vec(0usize..16, 0..=12),
    ) {
        let mut cov = complete_coverage();
        if !use_complete_cov {
            cov.entry_inventory_verified = false;
        }
        let make_input = |f: Vec<Fact>, o: Vec<ObligationState>, c: Vec<Caveat>, u: Vec<UncertaintyReason>| {
            DecisionInput {
                attempt_id: AttemptId::parse("att-prop").unwrap(),
                candidate_id: CandidateId::parse("cand-prop").unwrap(),
                repo_revision: sha('a'),
                base_tree_digest: digest('b'),
                scope_digest: digest('c'),
                target_resolution: target_res,
                target_symbol_id: (target_res == TargetResolution::Resolved)
                    .then(|| OpaqueSymbolId::parse("sym-prop").unwrap()),
                policy: PolicySpec {
                    version: PolicyVersion::parse("v3.1").unwrap(),
                    digest: digest('d'),
                    max_seal_retries: 3,
                    allow_unverified_guidance_tier3: false,
                    is_watch_mode: false,
                },
                coverage: cov.clone(),
                facts: f,
                obligations: o,
                incidents: incidents.clone(),
                static_only,
                mitigation: mitigation.clone(),
                frozen_base_assessment: None,
                patch_status: PatchStatus::NotRequested,
                fix_comparison: None,
                remediation: Vec::new(),
                caveats: c,
                uncertainty_reasons: u,
            }
        };

        let a = PureDecisionEngine.evaluate(&make_input(
            facts.clone(),
            obligations.clone(),
            caveats.clone(),
            uncertainties.clone(),
        )).unwrap();
        let b = PureDecisionEngine.evaluate(&make_input(
            permute(&facts, &perm_facts),
            permute(&obligations, &perm_obs),
            permute(&caveats, &perm_cavs),
            permute(&uncertainties, &perm_uncs),
        )).unwrap();

        prop_assert_eq!(a.verdict, b.verdict);
        prop_assert_eq!(a.decision_rule_id, b.decision_rule_id);
        prop_assert_eq!(a.proof_origin, b.proof_origin);
        prop_assert_eq!(a.review_required, b.review_required);
        prop_assert_eq!(a.advisory, b.advisory);
        prop_assert_eq!(&a.base_assessment, &b.base_assessment);
        prop_assert_eq!(a.mitigation_status, b.mitigation_status);
        prop_assert_eq!(a.patch_status, b.patch_status);
        prop_assert_eq!(a.coverage_status, b.coverage_status);
        prop_assert_eq!(&a.facts, &b.facts);
        prop_assert_eq!(&a.caveats, &b.caveats);
        prop_assert_eq!(&a.uncertainty_reasons, &b.uncertainty_reasons);
        // Advisory invariant (§9.1).
        prop_assert_eq!(a.advisory, a.verdict.is_advisory());
        // Strict ascending deduplicated order.
        prop_assert!(a.caveats.windows(2).all(|w| w[0] < w[1]));
        prop_assert!(a.uncertainty_reasons.windows(2).all(|w| w[0] < w[1]));
        prop_assert!(a.facts.windows(2).all(|w| w[0] < w[1]));
    }

    // 3. SecretRedactor & Provenance::combine invariants (§3.2, §3.3.4–3.3.5).
    #[test]
    fn redactor_preserves_untrusted_provenance_and_never_panics(
        raw in prop::collection::vec(any::<u8>(), 0..=256),
        parent_origins in prop::collection::btree_set(arb_trust_level(), 0..=4),
        extra_origins in prop::collection::btree_set(arb_trust_level(), 0..=4),
        max_bytes in 0usize..=300,
        span_start in 0usize..=256,
        span_len in 0usize..=64,
        is_fix_diff in any::<bool>(),
    ) {
        let redactor = SecretRedactor::new(4.5, 24, max_bytes);
        let parent_id = aid("raw-parent");
        let parent_prov = Provenance::new(
            parent_origins.iter().copied(),
            [aid("grandparent")],
            ne("ingest"),
            ne("1"),
        );
        let req_span: Range<usize> = span_start..span_start.saturating_add(span_len);
        let (res, derived) = redactor
            .redact_with_provenance(
                &raw,
                &parent_id,
                &parent_prov,
                is_fix_diff,
                &[req_span],
                ne("1"),
            )
            .unwrap();

        prop_assert!(res.redacted_bytes.len() <= max_bytes);
        prop_assert_eq!(res.raw_digest, sha256_digest(&raw));
        prop_assert_eq!(res.redacted_digest, sha256_digest(&res.redacted_bytes));
        prop_assert!(std::str::from_utf8(&res.redacted_bytes).is_ok());

        for origin in &parent_origins {
            prop_assert!(derived.origins().contains(origin));
        }
        prop_assert!(derived.parent_refs().contains(&parent_id));
        prop_assert!(derived.parent_refs().contains(&aid("grandparent")));

        if is_fix_diff && (res.redaction_count > 0 || res.truncated) {
            prop_assert!(res.required_evidence_destroyed);
        }

        // Provenance::combine preserves full union regardless of order.
        let p2_id = aid("parent-2");
        let p2 = Provenance::new(extra_origins.iter().copied(), [], ne("model"), ne("2"));
        let c1 = Provenance::combine(
            &[(&parent_id, &parent_prov), (&p2_id, &p2)],
            [],
            ne("merge"),
            ne("1"),
        );
        let c2 = Provenance::combine(
            &[(&p2_id, &p2), (&parent_id, &parent_prov)],
            [],
            ne("merge"),
            ne("1"),
        );
        prop_assert_eq!(c1.origins(), c2.origins());
        prop_assert_eq!(c1.parent_refs(), c2.parent_refs());
        for origin in parent_origins.union(&extra_origins) {
            prop_assert!(c1.origins().contains(origin));
        }
    }

    #[test]
    fn redaction_inside_fix_diff_always_invalidates(
        prefix in "([a-zA-Z0-9 _\\-\\n]{0,24}[ \\t\\n'\"=:,;()])?",
        secret_body in "[A-Za-z0-9]{20,30}",
        suffix in "[a-zA-Z0-9 _\\-\\n]{0,32}",
    ) {
        let token = format!("ghp_{secret_body}");
        let diff = format!("--- a/f.py\n+++ b/f.py\n+{prefix}{token}{suffix}\n");
        let redactor = SecretRedactor::default();
        let res = redactor.redact(diff.as_bytes(), true, &[]);
        prop_assert!(res.redaction_count >= 1);
        prop_assert!(res.required_evidence_destroyed);
        prop_assert_ne!(res.raw_digest, res.redacted_digest);
        let out = String::from_utf8(res.redacted_bytes).unwrap();
        prop_assert!(!out.contains(&token));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    // 2. JcsValue parser/serializer round-trip, determinism, and UTF-16 ordering (§9.2).
    #[test]
    fn jcs_round_trip_is_deterministic_and_utf16_sorted(val in arb_jcs_value()) {
        let bytes1 = to_jcs_bytes(&val);
        let parsed = parse_strict_json(&bytes1, bytes1.len() + 64).unwrap();
        let bytes2 = to_jcs_bytes(&parsed);
        prop_assert_eq!(parsed, val);
        prop_assert_eq!(bytes1, bytes2);
    }

    #[test]
    fn jcs_object_keys_always_sort_by_utf16_code_units(
        k1 in arb_jcs_string(),
        k2 in arb_jcs_string(),
    ) {
        prop_assume!(k1 != k2);
        let mut map = BTreeMap::new();
        map.insert(k1.clone(), JcsValue::Int(SafeJsonInt::parse(1).unwrap()));
        map.insert(k2.clone(), JcsValue::Int(SafeJsonInt::parse(2).unwrap()));
        let canonical = String::from_utf8(to_jcs_bytes(&JcsValue::Object(map))).unwrap();
        let e1 = encode_json_string_for_test(&k1);
        let e2 = encode_json_string_for_test(&k2);
        let (first, second) = match k1.encode_utf16().cmp(k2.encode_utf16()) {
            std::cmp::Ordering::Less => (format!("{e1}:1"), format!("{e2}:2")),
            std::cmp::Ordering::Greater => (format!("{e2}:2"), format!("{e1}:1")),
            std::cmp::Ordering::Equal => unreachable!("k1 != k2 assumed"),
        };
        prop_assert_eq!(canonical, format!("{{{first},{second}}}"));
    }

    #[test]
    fn jcs_rejects_arbitrary_floats_and_exponents(
        int_part in -10_000i64..=10_000,
        frac_part in 0u64..=999_999,
        exp in -50i32..=50,
        use_exp in any::<bool>(),
        upper_e in any::<bool>(),
    ) {
        let raw = if use_exp {
            let e = if upper_e { 'E' } else { 'e' };
            format!("{int_part}{e}{exp}")
        } else {
            format!("{int_part}.{frac_part}")
        };
        let err = parse_strict_json(raw.as_bytes(), 1024).unwrap_err();
        prop_assert!(
            matches!(err, PolicyError::InvalidCanonicalJson(_)),
            "expected InvalidCanonicalJson for {raw:?}, got {err:?}"
        );
    }

    #[test]
    fn jcs_rejects_negative_zero_in_any_position(
        ws in "[ \t\r\n]{0,3}",
        wrap in 0u8..3,
    ) {
        let raw = match wrap {
            0 => format!("{ws}-0{ws}"),
            1 => format!("{{\"k\":{ws}-0{ws}}}"),
            _ => format!("[{ws}-0{ws}]"),
        };
        let err = parse_strict_json(raw.as_bytes(), 1024).unwrap_err();
        prop_assert!(
            matches!(err, PolicyError::InvalidCanonicalJson(_)),
            "expected InvalidCanonicalJson for {raw:?}, got {err:?}"
        );
    }

    #[test]
    fn jcs_rejects_duplicate_object_keys(
        key in arb_jcs_string(),
        v1 in -1000i64..=1000,
        v2 in -1000i64..=1000,
    ) {
        let ek = encode_json_string_for_test(&key);
        let raw = format!("{{{ek}:{v1},{ek}:{v2}}}");
        let err = parse_strict_json(raw.as_bytes(), raw.len() + 64).unwrap_err();
        prop_assert!(
            matches!(err, PolicyError::InvalidCanonicalJson(_)),
            "expected InvalidCanonicalJson for duplicate key {key:?}, got {err:?}"
        );
    }

    #[test]
    fn jcs_rejects_lone_utf16_surrogates(
        high in 0xD800u16..=0xDBFF,
        low in 0xDC00u16..=0xDFFF,
        non_low in prop_oneof![0x0020u16..=0xDBFF, 0xE000u16..=0xFFFF],
        kind in 0u8..3,
    ) {
        let raw = match kind {
            0 => format!("\"\\u{high:04x}\""),
            1 => format!("\"\\u{high:04x}\\u{non_low:04x}\""),
            _ => format!("\"\\u{low:04x}\""),
        };
        let err = parse_strict_json(raw.as_bytes(), 1024).unwrap_err();
        prop_assert!(
            matches!(err, PolicyError::InvalidCanonicalJson(_)),
            "expected InvalidCanonicalJson for lone surrogate {raw:?}, got {err:?}"
        );
    }

    #[test]
    fn jcs_rejects_integers_outside_safe_range(
        offset in 1i64..=1_000_000_000_000_000,
        negative in any::<bool>(),
    ) {
        let out_of_range = if negative {
            MIN_SAFE_JSON_INT.saturating_sub(offset)
        } else {
            MAX_SAFE_JSON_INT.saturating_add(offset)
        };
        let raw = out_of_range.to_string();
        let err = parse_strict_json(raw.as_bytes(), 1024).unwrap_err();
        prop_assert!(
            matches!(err, PolicyError::IntegerOutOfSafeRange(v) if v == out_of_range),
            "expected IntegerOutOfSafeRange({out_of_range}), got {err:?}"
        );
        prop_assert_eq!(
            SafeJsonInt::parse(out_of_range),
            Err(PolicyError::IntegerOutOfSafeRange(out_of_range))
        );
    }

    #[test]
    fn jcs_arbitrary_bytes_never_panic_and_valid_results_round_trip(
        raw in prop::collection::vec(any::<u8>(), 0..=128),
    ) {
        if let Ok(val) = parse_strict_json(&raw, 128) {
            let encoded = to_jcs_bytes(&val);
            prop_assert!(std::str::from_utf8(&encoded).is_ok());
            let reparsed = parse_strict_json(&encoded, encoded.len() + 1).unwrap();
            prop_assert_eq!(reparsed, val);
        }
    }

    // 4. recompute_coverage_status monotone precedence and Unknown == Relevant (§4.4).
    #[test]
    fn coverage_unknown_relevance_equals_relevant(report in arb_coverage_report()) {
        let normalized = replace_unknown_with_relevant(&report);
        prop_assert_eq!(
            recompute_coverage_status(&report),
            recompute_coverage_status(&normalized)
        );
    }

    #[test]
    fn coverage_precedence_is_monotone(
        report in arb_coverage_report(),
        failure_rel in prop_oneof![Just(Relevance::Relevant), Just(Relevance::Unknown)],
        unc_rel in prop_oneof![Just(Relevance::Relevant), Just(Relevance::Unknown)],
        use_issue_for_fail in any::<bool>(),
    ) {
        let base_status = recompute_coverage_status(&report);

        // Adding a relevant non-failure uncertainty can never improve status
        // and never overrides Incomplete.
        let mut with_unc = report.clone();
        with_unc.issues.push(CoverageIssue {
            id: ne("extra-unc"),
            site_or_module: ne("site:extra"),
            is_failure: false,
            relevance: unc_rel,
            justification_ref: None,
        });
        let unc_status = recompute_coverage_status(&with_unc);
        match base_status {
            CoverageStatus::Incomplete => prop_assert_eq!(unc_status, CoverageStatus::Incomplete),
            CoverageStatus::Indeterminate | CoverageStatus::CompleteWithinScope => {
                prop_assert_eq!(unc_status, CoverageStatus::Indeterminate);
            }
        }

        // Adding a relevant failure ALWAYS forces Incomplete regardless of prior status.
        let mut with_fail = report.clone();
        if use_issue_for_fail {
            with_fail.issues.push(CoverageIssue {
                id: ne("extra-fail"),
                site_or_module: ne("site:fail"),
                is_failure: true,
                relevance: failure_rel,
                justification_ref: None,
            });
        } else {
            with_fail.checks.push(CoverageCheck {
                obligation: ObligationKind::Resolution,
                subject_id: ne("mod:fail"),
                result: CheckResult::Failed,
                relevance: failure_rel,
                evidence_refs: vec![aid("ev-f")],
                reason: None,
            });
        }
        prop_assert_eq!(recompute_coverage_status(&with_fail), CoverageStatus::Incomplete);
    }
}
