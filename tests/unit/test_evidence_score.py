"""Evidence score E_d slot arithmetic (ARCHITECTURE §7.1, TASKS T2.6). Test-first.

E_d is a weighted mean of slot scores in [0, 1]. Injection findings are not an input to any slot,
so they cannot raise E_d, and they cannot lower it either.
"""

from __future__ import annotations

import dataclasses

import pytest

from warden.governance.evidence_score import (
    BenignEvidence,
    MaliciousEvidence,
    benign_score,
    malicious_score,
)

MALICIOUS_WEIGHTS = {
    "corroboration": 0.30,
    "trusted_anchor": 0.20,
    "knowledge_grounding": 0.15,
    "external_corroboration": 0.20,
    "integrity": 0.15,
}
BENIGN_WEIGHTS = {"trusted_benign_anchor": 0.5, "no_malicious_behaviors": 0.3, "context_match": 0.2}


def _full() -> MaliciousEvidence:
    return MaliciousEvidence(
        distinct_supporting=2,
        trusted_anchor=True,
        kb_grounded_fraction=1.0,
        external="strong",
        dropped_claims=0,
        total_claims=3,
        verifier_retries=0,
        degraded_with_taint=False,
    )


def _slot(slots: list, name: str) -> float:  # type: ignore[type-arg]
    return next(slot.score for slot in slots if slot.slot == name)


def test_complete_evidence_scores_exactly_one() -> None:
    score, _ = malicious_score(_full(), MALICIOUS_WEIGHTS)
    assert score == pytest.approx(1.0)


def test_weighted_mean_matches_hand_computed_value() -> None:
    evidence = dataclasses.replace(
        _full(), distinct_supporting=1, trusted_anchor=False, external="weak", dropped_claims=1
    )
    # corroboration 0.5, anchor 0, grounding 1.0, external 0.5, integrity 2/3
    expected = (0.30 * 0.5 + 0.20 * 0 + 0.15 * 1.0 + 0.20 * 0.5 + 0.15 * (2 / 3)) / 1.0
    score, _ = malicious_score(evidence, MALICIOUS_WEIGHTS)
    assert score == pytest.approx(expected)


def test_corroboration_saturates_at_two_independent_supports() -> None:
    _, slots = malicious_score(
        dataclasses.replace(_full(), distinct_supporting=5), MALICIOUS_WEIGHTS
    )
    assert _slot(slots, "corroboration") == 1.0
    _, slots = malicious_score(
        dataclasses.replace(_full(), distinct_supporting=1), MALICIOUS_WEIGHTS
    )
    assert _slot(slots, "corroboration") == 0.5


@pytest.mark.parametrize(("external", "expected"), [("strong", 1.0), ("weak", 0.5), ("none", 0.0)])
def test_external_corroboration_levels(external: str, expected: float) -> None:
    evidence = dataclasses.replace(_full(), external=external)  # type: ignore[arg-type]
    _, slots = malicious_score(evidence, MALICIOUS_WEIGHTS)
    assert _slot(slots, "external_corroboration") == expected


def test_dropped_claims_reduce_integrity_proportionally() -> None:
    evidence = dataclasses.replace(_full(), dropped_claims=1, total_claims=4)
    _, slots = malicious_score(evidence, MALICIOUS_WEIGHTS)
    assert _slot(slots, "integrity") == pytest.approx(0.75)


def test_more_than_one_verifier_retry_forces_integrity_to_zero() -> None:
    evidence = dataclasses.replace(_full(), verifier_retries=2)
    score, slots = malicious_score(evidence, MALICIOUS_WEIGHTS)
    assert _slot(slots, "integrity") == 0.0
    assert score < 1.0


def test_degraded_classifier_with_taint_forces_integrity_to_zero() -> None:
    evidence = dataclasses.replace(_full(), degraded_with_taint=True)
    _, slots = malicious_score(evidence, MALICIOUS_WEIGHTS)
    assert _slot(slots, "integrity") == 0.0


def test_no_verified_claims_gives_zero_integrity() -> None:
    evidence = dataclasses.replace(_full(), total_claims=0, dropped_claims=0)
    _, slots = malicious_score(evidence, MALICIOUS_WEIGHTS)
    assert _slot(slots, "integrity") == 0.0


def test_every_slot_is_reported_with_its_weight_and_a_reason() -> None:
    _, slots = malicious_score(_full(), MALICIOUS_WEIGHTS)
    assert {slot.slot for slot in slots} == set(MALICIOUS_WEIGHTS)
    for slot in slots:
        assert slot.weight == MALICIOUS_WEIGHTS[slot.slot]
        assert slot.reason


def test_benign_score_weights_anchor_behaviour_and_context() -> None:
    evidence = BenignEvidence(
        trusted_benign_anchor=True, no_malicious_behaviors=True, context_match=False
    )
    score, _ = benign_score(evidence, BENIGN_WEIGHTS)
    assert score == pytest.approx(0.5 + 0.3)


def test_benign_score_is_one_only_when_every_slot_holds() -> None:
    evidence = BenignEvidence(
        trusted_benign_anchor=True, no_malicious_behaviors=True, context_match=True
    )
    score, _ = benign_score(evidence, BENIGN_WEIGHTS)
    assert score == pytest.approx(1.0)


def test_injection_findings_have_no_input_channel() -> None:
    names = {field.name for field in dataclasses.fields(MaliciousEvidence)}
    assert not any("inject" in name or "finding" in name for name in names)
