"""Evidence score E_d (ARCHITECTURE §7.1, FR-AGT-09, ADR-011). Deterministic, no model input.

Inputs are plain numbers and flags that the citation verifier and the evidence gatherer have
already verified. Each slot is scored in [0, 1] and E_d is the weighted mean. There is no parameter
for injection findings: the sentinel's output cannot raise or lower the score.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from warden.models.gate import SlotResult

ExternalLevel = Literal["strong", "weak", "none"]

_EXTERNAL_SCORE: dict[ExternalLevel, float] = {"strong": 1.0, "weak": 0.5, "none": 0.0}
_CORROBORATION_SATURATION = 2


@dataclass(frozen=True)
class MaliciousEvidence:
    distinct_supporting: int  # verified supports_malicious claims with distinct events or kinds
    trusted_anchor: bool  # a verified malicious claim is anchored in T0 (or FA-tagged T1 + rule)
    kb_grounded_fraction: float  # fraction of malicious claims whose KB refs passed verification
    external: ExternalLevel  # TI hit on a target-tied IOC, or tactic sequence on the host
    dropped_claims: int
    total_claims: int
    verifier_retries: int
    degraded_with_taint: bool  # classifier unavailable AND rules found taint


@dataclass(frozen=True)
class BenignEvidence:
    trusted_benign_anchor: bool  # benign claim anchored in T0, asset context, allowlist or TI
    no_malicious_behaviors: bool  # no high-risk behaviour tags survived verification
    context_match: bool  # asset role, allowlist or prior benign history matches


def _weighted(
    scores: dict[str, tuple[float, str]], weights: Mapping[str, float]
) -> tuple[float, list[SlotResult]]:
    total_weight = sum(weights[name] for name in scores)
    if total_weight <= 0:
        raise ValueError("slot weights must have a positive sum")
    slots = [
        SlotResult(slot=name, weight=weights[name], score=score, reason=reason)
        for name, (score, reason) in scores.items()
    ]
    e_d = sum(weights[name] * score for name, (score, _) in scores.items()) / total_weight
    return min(1.0, max(0.0, e_d)), slots


def malicious_score(
    evidence: MaliciousEvidence, weights: Mapping[str, float]
) -> tuple[float, list[SlotResult]]:
    corroboration = min(1.0, evidence.distinct_supporting / _CORROBORATION_SATURATION)
    anchor = 1.0 if evidence.trusted_anchor else 0.0
    grounding = min(1.0, max(0.0, evidence.kb_grounded_fraction))
    external = _EXTERNAL_SCORE[evidence.external]

    if evidence.total_claims == 0:
        integrity = 0.0
        integrity_reason = "no verified claims to rate integrity on"
    elif evidence.verifier_retries > 1 or evidence.degraded_with_taint:
        integrity = 0.0
        integrity_reason = (
            "forced to 0: verifier needed more than one retry or classifier degraded with taint"
        )
    else:
        integrity = 1.0 - evidence.dropped_claims / evidence.total_claims
        integrity_reason = f"{evidence.dropped_claims} of {evidence.total_claims} claims dropped"

    scores = {
        "corroboration": (
            corroboration,
            f"{evidence.distinct_supporting} independent supporting claim(s)",
        ),
        "trusted_anchor": (anchor, "anchored in T0 evidence" if anchor else "no trusted anchor"),
        "knowledge_grounding": (grounding, f"{grounding:.2f} of malicious claims KB-grounded"),
        "external_corroboration": (external, f"external signal: {evidence.external}"),
        "integrity": (integrity, integrity_reason),
    }
    return _weighted(scores, weights)


def benign_score(
    evidence: BenignEvidence, weights: Mapping[str, float]
) -> tuple[float, list[SlotResult]]:
    scores = {
        "trusted_benign_anchor": (
            1.0 if evidence.trusted_benign_anchor else 0.0,
            "benign claim has a trusted anchor"
            if evidence.trusted_benign_anchor
            else "no trusted anchor",
        ),
        "no_malicious_behaviors": (
            1.0 if evidence.no_malicious_behaviors else 0.0,
            "no high-risk behaviours"
            if evidence.no_malicious_behaviors
            else "high-risk behaviour present",
        ),
        "context_match": (
            1.0 if evidence.context_match else 0.0,
            "asset or allowlist context matches" if evidence.context_match else "no context match",
        ),
    }
    return _weighted(scores, weights)
