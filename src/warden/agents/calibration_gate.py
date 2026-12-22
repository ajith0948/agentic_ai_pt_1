"""``gate`` node: calibration & safety gate (TASKS T7.5 🛡, ARCHITECTURE §5.1 node 5, §7.1, §7.3,
FR-AGT-09, FR-AGT-12, FR-GOV-02, NFR-04).

Deterministic and test-first, like every other security-critical module (CLAUDE.md rules 2, 7).
The hard arithmetic -- the weighted mean per slot, saturation, forcing integrity to 0 -- already
exists and is already tested (T2.6's ``governance/evidence_score.py``, ``malicious_score`` /
``benign_score``, taking plain ``MaliciousEvidence``/``BenignEvidence`` dataclasses). This module's
own job is the two things that module explicitly leaves to "the citation verifier and the evidence
gatherer [who] have already verified" the inputs for: (1) deriving those dataclasses' fields from
``TriageState``, and (2) ARCHITECTURE §7.3's decision table on top of the resulting E_d.

Deriving the evidence dataclasses (field-by-field, matching their own docstrings in
``evidence_score.py`` exactly):

- ``distinct_supporting`` / ``trusted_anchor`` / ``kb_grounded_fraction`` / ``external`` all read
  only **verified** ``supports_malicious`` claims (``claim_id`` not in
  ``verification.dropped_claim_ids``), except ``kb_grounded_fraction``'s denominator, which the
  dataclass names "malicious claims" (not "verified"): every malicious claim counts, and the
  numerator is those whose KB refs did not fail with ``E_KB_INVALID``/``E_KB_UNSUPPORTED``
  specifically (a claim dropped for some *other* reason still counts as KB-grounded).
- Every one of these **excludes** evidence of kind ``"injection_finding"`` from the sources it
  reads (ARCHITECTURE §6.2: injection evidence "is excluded from containment slots to defeat
  adversary A3") -- the same exclusion ``evidence_score.py`` already guarantees has no field to
  smuggle it back in (``test_injection_findings_have_no_input_channel``). A verdict backed only by
  injection evidence therefore scores near-zero on every slot and falls out through the ordinary
  "E_d < escalate_threshold" row below, with no separate rule needed.
- ``trusted_anchor``: true if a verified malicious claim is anchored in T0 evidence/field, or a T1
  field that the Field Analyst tagged (``FieldAnalysis.behaviors`` non-empty) belonging to one of
  the alert's own ``trigger_event_ids`` (the concrete reading of "a rule matched the same field").
- ``external``: "strong" if a VirusTotal result (``malicious >= 3``) or an AbuseIPDB result
  (``abuse_confidence >= 75``) on an IOC a verified malicious claim's evidence_refs actually touch,
  or >= 2 distinct ATT&CK tactics (``KBChunk.tactics``) across the claims' own KB refs; "weak" for
  a TI hit or tactic below that bar but still present; else "none". ARCHITECTURE's "in time order"
  qualifier on the tactic count is not separately checked here -- nothing in state records a
  tactic's own timestamp distinct from its claim's, so this is documented as a simplification
  rather than invented.
- ``verifier_retries``: ``max(0, state["verify_attempts"] - 1)`` (an attempt count, not a retry
  count; the first pass is attempt 1, zero retries).
- ``degraded_with_taint``: ``not taint.classifier_available and bool(taint.findings)``.
- ``trusted_benign_anchor``: true if >= 1 verified ``supports_benign`` claim exists at all -- R3
  (§6.1) is already enforced by ``citation_verifier`` before a benign claim can survive, so this is
  exactly "is there a verified benign claim," not a second independent check of the same rule.
- ``no_malicious_behaviors``: true unless a field analysis (the quarantined Field Analyst's own,
  independent signal -- not the adjudicator's claims) carries a behaviour tag that names a real
  technique (every ``BehaviorTag`` except ``none``/``benign_admin_pattern``). This is deliberately
  a *different*, more holistic check than "no verified malicious claim" (which §7.4's own
  verdict-level check already guarantees for any `benign` verdict reaching this node): it catches
  the Field Analyst having independently flagged something the Adjudicator still called benign.
- ``context_match``: true if an asset evidence item is not ``crown_jewel`` and its ``criticality``
  is low/medium (no separate "allowlist" mechanism exists in the codebase to check against, so
  asset role is the only implemented signal here), or a ``prior_alerts`` evidence item shows a
  clean benign history (``verdict_counts["benign"] > 0`` and ``verdict_counts.get("malicious", 0)
  == 0``).

Decision table (ARCHITECTURE §7.3, first match wins; row numbers match the table there):
1. ``state["errors"]`` (graph-wide ``NodeError``s -- a different channel from
   ``VerificationReport.errors``, which already feeds the integrity slot above) non-empty, or no
   verification was ever produced, or ``not verification.ok`` -> ``needs_human``. Reaching this node
   with ``verification.ok`` false should never happen once T7.8 wires the
   ``citation_verifier -->|ok| gate`` edge, but this node re-checks it anyway rather than trusting
   that invariant -- the same defense-in-depth every security module in this codebase uses.
2. benign, E_d_benign >= ``benign_close_threshold``, no taint findings anywhere in the case, and the
   alert's own host asset is not crown-jewel -> ``auto_close``.
3. benign otherwise -> ``escalate``.
4. malicious/suspicious with no recommended actions, or E_d < ``escalate_threshold`` ->
   ``escalate``.
5. actions present, E_d < ``contain_threshold`` -> ``escalate`` (actions listed as insufficient).
6. actions present, E_d >= ``contain_threshold``, every action tier 0, ``auto_execute_enabled``, no
   action's target is crown-jewel, **and no taint findings** -> ``auto_execute``. The taint guard is
   not a separate table row in ARCHITECTURE §7.3's text, but §6.2 says an injection finding "can...
   force escalation" generally, not only through row 2's benign path; extending that same guard to
   the one other fully-automatic outcome is the conservative, fail-closed reading (CLAUDE.md rule
   3), documented here as a deliberate extension rather than a literal transcription.
7. otherwise -> ``request_approval``.

Deferral input (ARCHITECTURE §17.7, FR-FUS-03). ``apply_deferral`` runs *after* the table above and
can only tighten its result; no row is reordered or relaxed. ``None`` means no fusion result exists
(plain v1 behaviour). A caller whose fusion step failed must not pass ``None``: it must end the case
at ``needs_human``.

| table result        | ``auto_close`` | ``escalate`` | ``human``                        |
|---------------------|----------------|--------------|----------------------------------|
| ``auto_close``      | same           | ``escalate`` | ``needs_human``                  |
| ``auto_execute``    | same           | ``escalate`` | ``needs_human``                  |
| ``escalate``        | same           | same         | ``needs_human``                  |
| ``request_approval``| same           | same         | ``needs_human``; same if tier >= 2 |
| ``needs_human``     | same           | same         | same                             |

Any other value gives ``needs_human`` (reason ``unknown_deferral``).

Fusion at run time (ARCHITECTURE §17.7, TASKS V5.4). A caller that passes
``configurable["fusion"]`` (a ``FusionArtifact``) with ``ml_score`` (and ``rule_risk`` where the
suite has one) gets the deferral applied to the table. ``RunConfig.cascade`` requires it, and lets
the graph come here without agents when the ML probability is outside the two ML-only thresholds:
such a case is escalated or left to a person, never closed, since no citation was checked. A fusion
step that cannot run raises, so the case ends at ``needs_human``.

Graph wiring note: wired into ``graph/build.py``'s ``DEFAULT_STAGES`` as ``"gate"`` (T7.8), reached
from ``citation_verifier`` once ``verification.ok``; ``routing.route_gate`` is this node's own
outgoing edge (ARCHITECTURE §5.2's ``GATE_NEXT`` table).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal, get_args

from langchain_core.runnables import RunnableConfig

from warden.agents.base import node
from warden.fusion.conformal import decide as defer
from warden.fusion.stacker import attack_score, signal_row
from warden.governance.evidence_score import (
    BenignEvidence,
    MaliciousEvidence,
    benign_score,
    malicious_score,
)
from warden.governance.policy_engine import LoadedPolicy, load_policy
from warden.models.bench_v2 import BinaryLabel
from warden.models.events import NormalizedEvent, Tier
from warden.models.evidence import EvidenceItem
from warden.models.field_analysis import BehaviorTag, FieldAnalysis
from warden.models.fusion import DeferralDecision, FusionArtifact
from warden.models.gate import GateDecision, GateOutcome, GateReason, SlotResult
from warden.models.ml import MLAlertScore
from warden.models.risk import RuleRisk
from warden.models.state import TriageState
from warden.models.verdict import ActionRequest, Claim, Verdict
from warden.paths import get_paths

ExternalLevel = Literal["strong", "weak", "none"]

_HIGH_RISK_BEHAVIORS = frozenset(BehaviorTag) - {BehaviorTag.NONE, BehaviorTag.BENIGN_ADMIN_PATTERN}
_TI_KINDS = frozenset({"ti_ip", "ti_hash", "ti_domain"})
_BENIGN_ASSET_CRITICALITY = frozenset({"low", "medium"})


def _field_by_handle(events: list[NormalizedEvent], handle: str) -> tuple[str, Tier] | None:
    for event in events:
        for field in event.fields.values():
            if field.handle == handle:
                return event.event_id, field.tier
    return None


def _evidence_by_id(evidence: list[EvidenceItem], evidence_id: str) -> EvidenceItem | None:
    return next((item for item in evidence if item.evidence_id == evidence_id), None)


def _verified_claims(verdict: Verdict, dropped_claim_ids: list[str], *, stance: str) -> list[Claim]:
    return [
        claim
        for claim in verdict.claims
        if claim.claim_id not in dropped_claim_ids and claim.stance == stance
    ]


def _distinct_supporting(
    claims: list[Claim], *, events: list[NormalizedEvent], evidence: list[EvidenceItem]
) -> int:
    keys: set[tuple[str, str]] = set()
    for claim in claims:
        for ref in claim.evidence_refs:
            if ref.evidence_id is not None:
                item = _evidence_by_id(evidence, ref.evidence_id)
                if item is not None and item.kind != "injection_finding":
                    keys.add(("kind", item.kind))
            elif ref.handle is not None:
                found = _field_by_handle(events, ref.handle)
                if found is not None:
                    keys.add(("event", found[0]))
    return len(keys)


def _trusted_anchor(
    claims: list[Claim],
    *,
    events: list[NormalizedEvent],
    evidence: list[EvidenceItem],
    field_analyses: list[FieldAnalysis],
    trigger_event_ids: list[str],
) -> bool:
    analyzed_handles = {fa.handle for fa in field_analyses if fa.behaviors}
    for claim in claims:
        for ref in claim.evidence_refs:
            if ref.evidence_id is not None:
                item = _evidence_by_id(evidence, ref.evidence_id)
                if item is not None and item.kind != "injection_finding" and item.tier is Tier.T0:
                    return True
            elif ref.handle is not None:
                found = _field_by_handle(events, ref.handle)
                if found is None:
                    continue
                event_id, tier = found
                if tier is Tier.T0:
                    return True
                if (
                    tier is Tier.T1
                    and ref.handle in analyzed_handles
                    and event_id in trigger_event_ids
                ):
                    return True
    return False


def _kb_grounded_fraction(malicious_claims: list[Claim], verification_errors: list[Any]) -> float:
    if not malicious_claims:
        return 0.0
    bad_codes = {"E_KB_INVALID", "E_KB_UNSUPPORTED"}
    failed_ids = {error.claim_id for error in verification_errors if error.code in bad_codes}
    grounded = sum(1 for claim in malicious_claims if claim.claim_id not in failed_ids)
    return grounded / len(malicious_claims)


def _external_level(
    claims: list[Claim],
    *,
    evidence: list[EvidenceItem],
    kb_chunks_by_id: dict[str, Any],
) -> ExternalLevel:
    tied_handles = {ref.handle for claim in claims for ref in claim.evidence_refs if ref.handle}
    tied_evidence_ids = {
        ref.evidence_id for claim in claims for ref in claim.evidence_refs if ref.evidence_id
    }
    strong = False
    weak = False
    for item in evidence:
        if item.kind not in _TI_KINDS:
            continue
        if not (set(item.handles) & tied_handles) and item.evidence_id not in tied_evidence_ids:
            continue
        tool = item.source_tool or ""
        if tool.startswith("intel.virustotal"):
            count = item.summary.get("malicious", 0)
            strong = strong or count >= 3
            weak = weak or (0 < count < 3)
        elif tool == "intel.abuseipdb":
            confidence = item.summary.get("abuse_confidence", 0)
            strong = strong or confidence >= 75
            weak = weak or (0 < confidence < 75)

    tactics: set[str] = set()
    for claim in claims:
        for kb_ref in claim.kb_refs:
            chunk = kb_chunks_by_id.get(kb_ref.chunk_id)
            if chunk is not None:
                tactics.update(chunk.tactics)

    if strong or len(tactics) >= 2:
        return "strong"
    if weak or len(tactics) == 1:
        return "weak"
    return "none"


def _no_malicious_behaviors(field_analyses: list[FieldAnalysis]) -> bool:
    return not any(tag in _HIGH_RISK_BEHAVIORS for fa in field_analyses for tag in fa.behaviors)


def _context_match(evidence: list[EvidenceItem]) -> bool:
    for item in evidence:
        if item.kind == "asset":
            if (
                not item.summary.get("crown_jewel", True)
                and item.summary.get("criticality") in _BENIGN_ASSET_CRITICALITY
            ):
                return True
        elif item.kind == "prior_alerts":
            counts = item.summary.get("verdict_counts", {})
            if counts.get("benign", 0) > 0 and counts.get("malicious", 0) == 0:
                return True
    return False


def _host_handle(state: TriageState) -> str | None:
    host = state["alert"].host
    for handle, field in state.get("handles", {}).items():
        if handle.startswith("$H") and field.value == host:
            return handle
    return None


def _is_crown_jewel(evidence: list[EvidenceItem], handle: str | None) -> bool:
    if handle is None:
        return True  # fail closed: the asset cannot be identified
    for item in evidence:
        if item.kind == "asset" and handle in item.handles:
            return bool(item.summary.get("crown_jewel", True))
    return True  # fail closed: no asset evidence at all for this handle


def _malicious_evidence(state: TriageState, verdict: Verdict) -> MaliciousEvidence:
    verification = state["verification"]
    events = state.get("events", [])
    evidence = state.get("evidence", [])
    field_analyses = state.get("field_analyses", [])
    all_malicious = [c for c in verdict.claims if c.stance == "supports_malicious"]
    verified_malicious = _verified_claims(
        verdict, verification.dropped_claim_ids, stance="supports_malicious"
    )
    kb_chunks_by_id = {chunk.chunk_id: chunk for chunk in state.get("kb_context", [])}
    taint = state.get("taint")
    return MaliciousEvidence(
        distinct_supporting=_distinct_supporting(
            verified_malicious, events=events, evidence=evidence
        ),
        trusted_anchor=_trusted_anchor(
            verified_malicious,
            events=events,
            evidence=evidence,
            field_analyses=field_analyses,
            trigger_event_ids=state["alert"].trigger_event_ids,
        ),
        kb_grounded_fraction=_kb_grounded_fraction(all_malicious, verification.errors),
        external=_external_level(
            verified_malicious, evidence=evidence, kb_chunks_by_id=kb_chunks_by_id
        ),
        dropped_claims=len(verification.dropped_claim_ids),
        total_claims=len(verdict.claims),
        verifier_retries=max(0, state.get("verify_attempts", 1) - 1),
        degraded_with_taint=bool(taint and not taint.classifier_available and taint.findings),
    )


def _benign_evidence(state: TriageState, verdict: Verdict) -> BenignEvidence:
    verification = state["verification"]
    verified_benign = _verified_claims(
        verdict, verification.dropped_claim_ids, stance="supports_benign"
    )
    return BenignEvidence(
        trusted_benign_anchor=bool(verified_benign),
        no_malicious_behaviors=_no_malicious_behaviors(state.get("field_analyses", [])),
        context_match=_context_match(state.get("evidence", [])),
    )


def _action_explanation(action: ActionRequest, policy: LoadedPolicy) -> str:
    spec = policy.action_spec(action.action)
    if spec is None:
        return f"action {action.action!r} is not in the policy catalogue -- dropped"
    return f"action {action.action!r} targets {action.target_handle} (tier {spec.tier})"


def _catalogued_actions(actions: list[ActionRequest], policy: LoadedPolicy) -> list[ActionRequest]:
    return [a for a in actions if policy.action_spec(a.action) is not None]


def _slot_lines(slots: list[SlotResult]) -> list[str]:
    return [
        f"{slot.slot} (weight {slot.weight:.2f}, score {slot.score:.2f}): {slot.reason}"
        for slot in slots
    ]


def _needs_signature(decision: GateDecision, policy: LoadedPolicy) -> bool:
    specs = [policy.action_spec(a.action) for a in decision.actions]
    return any(spec is not None and spec.tier >= 2 for spec in specs)


def _tightened(
    decision: GateDecision, outcome: GateOutcome, line: str, reason: GateReason | None = None
) -> GateDecision:
    """``decision`` raised to ``outcome``. A ``needs_human`` case carries no runnable action."""
    update: dict[str, Any] = {
        "outcome": outcome,
        "reason": reason,
        "explanation": [*decision.explanation, line],
    }
    if outcome == "needs_human":
        update["actions"] = []
    return decision.model_copy(update=update)


def apply_deferral(
    decision: GateDecision, deferral: DeferralDecision | None, policy: LoadedPolicy
) -> GateDecision:
    """Tighten a gate decision with the fusion layer's deferral (table in the module docstring).

    The result is never looser than ``decision``. The value of an unknown deferral is not echoed.
    """
    if deferral is None or decision.outcome == "needs_human":
        return decision
    if not isinstance(deferral, str) or deferral not in get_args(DeferralDecision):
        return _tightened(
            decision, "needs_human", "unknown_deferral: needs a human", "unknown_deferral"
        )
    if deferral == "escalate" and decision.outcome in ("auto_close", "auto_execute"):
        return _tightened(decision, "escalate", "deferral is escalate -- raised to escalate")
    if deferral == "human":
        # A destructive action keeps its signed-approval path; a person decides it either way.
        if decision.outcome == "request_approval" and _needs_signature(decision, policy):
            return decision
        return _tightened(
            decision, "needs_human", "uncertain_band: needs a human", "uncertain_band"
        )
    return decision


def decide(
    state: TriageState, policy: LoadedPolicy, deferral: DeferralDecision | None = None
) -> GateDecision:
    """The §7.3 table, then ``apply_deferral`` (§17.7). Same precondition as ``_table_decision``."""
    return apply_deferral(_table_decision(state, policy), deferral, policy)


def _table_decision(state: TriageState, policy: LoadedPolicy) -> GateDecision:
    """ARCHITECTURE §7.3's decision table, given a case already past the §5.1 ``errors``/
    ``verification.ok`` short-circuit ``gate`` applies below. Public so tests can exercise the
    table directly against a hand-built ``LoadedPolicy`` (e.g. ``auto_execute_enabled=True``)
    without needing a second policy file on disk -- ``gate`` itself always loads the real one.
    """
    verdict = state["verdict"]
    evidence = state.get("evidence", [])
    taint = state.get("taint")
    has_taint = bool(taint and taint.findings)

    if verdict.verdict == "benign":
        benign_evidence = _benign_evidence(state, verdict)
        e_d, slots = benign_score(benign_evidence, policy.config.slots.benign)
        host_crown_jewel = _is_crown_jewel(evidence, _host_handle(state))
        explanation = _slot_lines(slots)
        if (
            e_d >= policy.config.thresholds.benign_close_threshold
            and not has_taint
            and not host_crown_jewel
        ):
            outcome: str = "auto_close"
            explanation.append(
                f"benign, E_d={e_d:.2f} >= benign_close_threshold, no taint -> auto_close"
            )
        else:
            outcome = "escalate"
            explanation.append(
                f"benign but E_d={e_d:.2f}, taint={has_taint}, crown_jewel={host_crown_jewel} "
                "-- escalated for review"
            )
        return GateDecision(
            outcome=outcome,
            evidence_score=e_d,
            slots=slots,
            actions=[],
            policy_version=policy.sha256,
            explanation=explanation,
        )

    malicious_evidence = _malicious_evidence(state, verdict)
    e_d, slots = malicious_score(malicious_evidence, policy.config.slots.malicious)
    explanation = _slot_lines(slots)
    actions = _catalogued_actions(verdict.recommended_actions, policy)
    explanation.extend(_action_explanation(a, policy) for a in verdict.recommended_actions)

    if not actions:
        explanation.append("no recommended actions -- escalated")
        return GateDecision(
            outcome="escalate",
            evidence_score=e_d,
            slots=slots,
            actions=actions,
            policy_version=policy.sha256,
            explanation=explanation,
        )
    if e_d < policy.config.thresholds.escalate_threshold:
        explanation.append(f"E_d={e_d:.2f} below escalate_threshold -- escalated")
        return GateDecision(
            outcome="escalate",
            evidence_score=e_d,
            slots=slots,
            actions=actions,
            policy_version=policy.sha256,
            explanation=explanation,
        )
    if e_d < policy.config.thresholds.contain_threshold:
        explanation.append(
            f"E_d={e_d:.2f} below contain_threshold -- actions shown as insufficient evidence, "
            "not recommended"
        )
        return GateDecision(
            outcome="escalate",
            evidence_score=e_d,
            slots=slots,
            actions=actions,
            policy_version=policy.sha256,
            explanation=explanation,
        )

    tiers = [policy.action_spec(a.action) for a in actions]
    all_tier0 = all(spec is not None and spec.tier == 0 for spec in tiers)
    any_crown_jewel = any(_is_crown_jewel(evidence, a.target_handle) for a in actions)
    if all_tier0 and policy.config.auto_execute_enabled and not any_crown_jewel and not has_taint:
        explanation.append(
            f"E_d={e_d:.2f} >= contain_threshold, every action tier 0, auto_execute_enabled, "
            "no crown-jewel target, no taint -- auto_execute"
        )
        outcome = "auto_execute"
    else:
        explanation.append(
            f"E_d={e_d:.2f} >= contain_threshold but needs a human: tier0={all_tier0}, "
            f"auto_execute_enabled={policy.config.auto_execute_enabled}, "
            f"crown_jewel_target={any_crown_jewel}, taint={has_taint}"
        )
        outcome = "request_approval"
    return GateDecision(
        outcome=outcome,
        evidence_score=e_d,
        slots=slots,
        actions=actions,
        policy_version=policy.sha256,
        explanation=explanation,
    )


def gate_short_circuit(state: TriageState, policy: LoadedPolicy) -> GateDecision | None:
    """``needs_human`` if a prior node errored or the case never passed citation verification;
    ``None`` if the case may proceed to a real gate decision.

    Extracted so the eval harness's W-gate ablation (TASKS T9.4, ``eval/ablations.py``) can reuse
    this exact fail-closed check: REQUIREMENTS §6.3's "auto-execute everything" ablation replaces
    the *threshold table* below, not this check -- a case that already failed closed upstream must
    stay closed under every ablation, not just the default configuration (CLAUDE.md rule 3).
    """
    verification = state.get("verification")
    graph_errors = state.get("errors", [])
    if not (graph_errors or verification is None or not verification.ok):
        return None
    reason = (
        "a prior node reported an error"
        if graph_errors
        else "no verification report was produced"
        if verification is None
        else "the verdict did not pass citation verification"
    )
    return GateDecision(
        outcome="needs_human",
        evidence_score=0.0,
        slots=[],
        actions=[],
        policy_version=policy.sha256,
        explanation=[reason],
    )


def evaluate(
    state: TriageState, policy: LoadedPolicy, deferral: DeferralDecision | None = None
) -> GateDecision:
    """The whole gate: the fail-closed short circuit, then the table and the deferral."""
    short_circuit = gate_short_circuit(state, policy)
    if short_circuit is not None:
        return short_circuit
    return decide(state, policy, deferral)


class FusionUnavailable(RuntimeError):
    """The fusion step was asked for and cannot run. The message holds no case value."""


def _fusion(configurable: Mapping[str, Any], alert_id: str) -> tuple[FusionArtifact, MLAlertScore]:
    artifact, ml = configurable.get("fusion"), configurable.get("ml_score")
    if not isinstance(artifact, FusionArtifact):
        raise FusionUnavailable("no fitted fusion layer")
    if not isinstance(ml, MLAlertScore) or ml.alert_id != alert_id:
        raise FusionUnavailable("no ML score of this alert")
    return artifact, ml


def cascade_skips(state: TriageState, configurable: Mapping[str, Any]) -> bool:
    """Whether the ML probability is outside the uncertain band of the ML-only thresholds."""
    artifact, ml = _fusion(configurable, state["alert"].alert_id)
    return defer(ml.probability, artifact.ml_thresholds) != "human"


def fused_deferral(state: TriageState, configurable: Mapping[str, Any]) -> DeferralDecision:
    """The deferral on the fused score of this case. Raises if it cannot be computed: the caller
    must never treat that as "no deferral"."""
    alert_id = state["alert"].alert_id
    artifact, ml = _fusion(configurable, alert_id)
    risk = configurable.get("rule_risk")
    if risk is None and artifact.uses_risk:
        raise FusionUnavailable("the fusion layer needs a rule risk score")
    if risk is not None and (not isinstance(risk, RuleRisk) or risk.alert_id != alert_id):
        raise FusionUnavailable("not a rule risk score of this alert")
    verdict = state.get("verdict")
    opinion: BinaryLabel | None = None
    if verdict is not None:
        if verdict.verdict in ("malicious", "suspicious"):
            opinion = "attack"
        elif verdict.verdict == "benign":
            opinion = "benign"
    row = signal_row(
        alert_id,
        risk=None if risk is None else risk.score,
        ml_probability=ml.probability,
        opinion=opinion,
    )
    decision = defer(attack_score(artifact.stacker, row), artifact.thresholds)
    # Thresholds fitted on another model's probabilities never close an alert.
    if decision == "auto_close" and ml.model_version != artifact.ml_model_version:
        return "human"
    return decision


def signal_decision(deferral: DeferralDecision, policy: LoadedPolicy) -> GateDecision:
    """The decision on a case the agents did not look at: escalate it, or ask a person."""
    escalate = deferral == "escalate"
    return GateDecision(
        outcome="escalate" if escalate else "needs_human",
        evidence_score=0.0,
        slots=[],
        actions=[],
        policy_version=policy.sha256,
        explanation=[
            f"agents skipped (cascade), deferral is {deferral} -- "
            + ("escalate" if escalate else "needs a human: never closed without a citation check")
        ],
        reason="uncertain_band" if deferral == "human" else None,
    )


@node("gate")
def gate(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    policy = load_policy(get_paths().config / "policy.yaml")
    settings = config["configurable"]
    run_config = state.get("run_config")
    cascade = run_config is not None and run_config.cascade
    skipped = (
        cascade
        and not state.get("errors")
        and state.get("verification") is None
        and state.get("verdict") is None
    )
    if skipped and cascade_skips(state, settings):
        return {"gate": signal_decision(fused_deferral(state, settings), policy)}
    decision = gate_short_circuit(state, policy)
    if decision is None:
        deferral = None
        if cascade or "fusion" in settings:
            deferral = fused_deferral(state, settings)
        decision = decide(state, policy, deferral)
    return {"gate": decision}
