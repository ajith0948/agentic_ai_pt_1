"""``gate`` node: the §7.3 decision table and the E_d derivation that feeds it (TASKS T7.5 🛡).
Test-first, no LLM involved. >= 30 cases, including the six named in TASKS.md: tier-3 action with
E_d=1.0 -> request_approval; crown-jewel target -> never auto; injection-only evidence -> escalate,
never containment; errors -> needs_human; benign with T2-only support -> escalate;
auto_execute_enabled: false -> never auto_execute.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from test_fusion_runs import artifact

from warden.agents.calibration_gate import (
    _context_match,
    _distinct_supporting,
    _external_level,
    _is_crown_jewel,
    _kb_grounded_fraction,
    _no_malicious_behaviors,
    _trusted_anchor,
    apply_deferral,
    decide,
    evaluate,
    gate,
)
from warden.governance.audit_ledger import AuditLedger
from warden.governance.policy_engine import LoadedPolicy
from warden.graph.routing import route_gate
from warden.models.alerts import Alert
from warden.models.config_models import ActionSpec, PolicyConfig, SlotWeights, Thresholds
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.evidence import EvidenceItem, EvidenceRef, KBChunk, KBRef
from warden.models.field_analysis import BehaviorTag, FieldAnalysis
from warden.models.gate import VerificationError, VerificationReport
from warden.models.ml import MLAlertScore
from warden.models.security import InjectionClass, InjectionFinding, TaintReport, make_finding_id
from warden.models.state import NodeError, RunConfig, TriageState
from warden.models.verdict import ActionRequest, Claim, Verdict

CASE_ID = "case-1"
RAW = b"EventID=4104 ScriptBlockText=powershell -enc ZQBYAA== srcip=10.0.0.9"
VALUE = "powershell -enc ZQBYAA=="
SPAN = (RAW.index(VALUE.encode()), RAW.index(VALUE.encode()) + len(VALUE.encode()))

ACTIONS = [
    ActionSpec(name="add_to_watchlist", tier=0, reversible=True),
    ActionSpec(name="block_external_ip", tier=1, reversible=True),
    ActionSpec(name="kill_process", tier=2, reversible=False),
    ActionSpec(name="quarantine_file", tier=2, reversible=True),
    ActionSpec(name="disable_account", tier=3, reversible=True),
    ActionSpec(name="isolate_host", tier=3, reversible=True),
]


def _policy(*, auto_execute_enabled: bool = False) -> LoadedPolicy:
    config = PolicyConfig(
        version="test",
        auto_execute_enabled=auto_execute_enabled,
        thresholds=Thresholds(
            contain_threshold=0.85, escalate_threshold=0.40, benign_close_threshold=0.70
        ),
        slots=SlotWeights(
            malicious={
                "corroboration": 0.30,
                "trusted_anchor": 0.20,
                "knowledge_grounding": 0.15,
                "external_corroboration": 0.20,
                "integrity": 0.15,
            },
            benign={
                "trusted_benign_anchor": 0.5,
                "no_malicious_behaviors": 0.3,
                "context_match": 0.2,
            },
        ),
        actions=ACTIONS,
        crown_jewel_roles=["domain_controller"],
        internal_cidrs=["10.0.0.0/8"],
    )
    return LoadedPolicy(config=config, sha256="p" * 64, path=Path("policy.yaml"))


def _alert(*, trigger_event_ids: list[str] | None = None) -> Alert:
    return Alert(
        alert_id=CASE_ID,
        rule_id="r",
        rule_title="Encoded PowerShell",
        rule_level="high",
        rule_tags=["attack.t1059.001"],
        family="powershell_execution",
        host="WS-FIN-07",
        first_seen=datetime(2026, 10, 3, 12, 0, tzinfo=UTC),
        last_seen=datetime(2026, 10, 3, 12, 0, tzinfo=UTC),
        trigger_event_ids=trigger_event_ids if trigger_event_ids is not None else ["E1"],
        context_event_ids=[],
    )


def _field(handle: str, *, tier: Tier = Tier.T1, span: tuple[int, int] | None = SPAN) -> FieldValue:
    return FieldValue(
        handle=handle, path="EventData.ScriptBlockText", value=VALUE, tier=tier, span=span
    )


def _event(event_id: str, *, field: FieldValue | None = None) -> NormalizedEvent:
    fields = {field.path: field} if field is not None else {}
    return NormalizedEvent(
        event_id=event_id,
        source="evtx",
        source_file="x.evtx",
        source_sha256="0" * 64,
        raw=RAW,
        raw_sha256=hashlib.sha256(RAW).hexdigest(),
        ts=datetime(2026, 10, 3, 12, 0, tzinfo=UTC),
        host="WS-FIN-07",
        channel="Microsoft-Windows-PowerShell/Operational",
        event_code="4104",
        fields=fields,
    )


def _evidence(
    evidence_id: str = "EV-001",
    *,
    kind: str = "asset",
    tier: Tier = Tier.T0,
    handles: list[str] | None = None,
    summary: dict[str, Any] | None = None,
    source_tool: str | None = "assets.lookup_host",
) -> EvidenceItem:
    return EvidenceItem(
        evidence_id=evidence_id,
        kind=kind,  # type: ignore[arg-type]
        handles=handles if handles is not None else ["$H1"],
        summary=summary if summary is not None else {},
        tier=tier,
        source_tool=source_tool,
        sha256="2" * 64,
    )


def _field_analysis(
    *, handle: str = "$F1", behaviors: list[BehaviorTag] | None = None
) -> FieldAnalysis:
    return FieldAnalysis(
        handle=handle,
        content_kind="command_line",
        encodings=["base64"],
        behaviors=behaviors if behaviors is not None else [BehaviorTag.ENCODED_COMMAND],
        iocs=[],
        risk="high",
    )


def _claim(
    claim_id: str = "C1",
    *,
    stance: str = "supports_malicious",
    evidence_refs: list[EvidenceRef] | None = None,
    kb_refs: list[KBRef] | None = None,
    behaviors: list[BehaviorTag] | None = None,
) -> Claim:
    return Claim(
        claim_id=claim_id,
        statement="Encoded PowerShell command line observed on the host.",
        stance=stance,  # type: ignore[arg-type]
        evidence_refs=evidence_refs if evidence_refs is not None else [EvidenceRef(handle="$F1")],
        kb_refs=kb_refs
        if kb_refs is not None
        else ([KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")]),
        behaviors=behaviors if behaviors is not None else [BehaviorTag.ENCODED_COMMAND],
        iocs=[],
    )


def _verdict(
    *, outcome: str = "malicious", claims: list[Claim], actions: list[ActionRequest] | None = None
) -> Verdict:
    return Verdict(
        verdict=outcome,  # type: ignore[arg-type]
        severity="high",
        confidence=0.8,
        claims=claims,
        attack_techniques=["T1059.001"],
        recommended_actions=actions if actions is not None else [],
        acknowledged_injections=[],
    )


def _verification(
    *, dropped_claim_ids: list[str] | None = None, errors: list[VerificationError] | None = None
) -> VerificationReport:
    return VerificationReport(
        ok=True,
        fixable=False,
        errors=errors if errors is not None else [],
        dropped_claim_ids=dropped_claim_ids if dropped_claim_ids is not None else [],
        resolved_citations=[],
    )


def _chunk(
    *,
    chunk_id: str = "attack:T1059.001:0",
    ref_id: str = "T1059.001",
    tactics: list[str] | None = None,
) -> KBChunk:
    return KBChunk(
        chunk_id=chunk_id,
        source="attack",
        ref_id=ref_id,
        title=f"{ref_id} PowerShell",
        text="body",
        tactics=tactics if tactics is not None else [],
    )


def _taint(
    *, findings: list[InjectionFinding] | None = None, classifier_available: bool = True
) -> TaintReport:
    return TaintReport(
        findings=findings if findings is not None else [],
        tainted_handles=set(),
        classifier_available=classifier_available,
    )


def _finding() -> InjectionFinding:
    return InjectionFinding(
        finding_id=make_finding_id("rules", "INJ-TEST", ["$F1"], None),
        handle="$F1",
        handles=["$F1"],
        detector="rules",
        rule_id="INJ-TEST",
        injection_class=InjectionClass.S1_DIRECT_OVERRIDE,
        score=1.0,
    )


def _state(
    *,
    verdict: Verdict,
    events: list[NormalizedEvent] | None = None,
    evidence: list[EvidenceItem] | None = None,
    kb_context: list[KBChunk] | None = None,
    field_analyses: list[FieldAnalysis] | None = None,
    verification: VerificationReport | None = None,
    taint: TaintReport | None = None,
    handles: dict[str, FieldValue] | None = None,
    errors: list[NodeError] | None = None,
    verify_attempts: int = 1,
    alert: Alert | None = None,
) -> TriageState:
    state: TriageState = {
        "case_id": CASE_ID,
        "alert": alert if alert is not None else _alert(),
        "events": events if events is not None else [_event("E1", field=_field("$F1"))],
        "handles": handles if handles is not None else {},
        "evidence": evidence if evidence is not None else [_evidence()],
        "kb_context": kb_context if kb_context is not None else [_chunk()],
        "field_analyses": field_analyses if field_analyses is not None else [_field_analysis()],
        "verdict": verdict,
        "verification": verification if verification is not None else _verification(),
        "taint": taint if taint is not None else _taint(),
        "verify_attempts": verify_attempts,
        "errors": errors if errors is not None else [],
    }
    return state


def _config(tmp_path: Path) -> dict[str, Any]:
    return {"configurable": {"ledger": AuditLedger(tmp_path / "ledger.jsonl")}}


# ---------------------------------------------------------------------------------- row 1: errors


def test_graph_errors_present_routes_to_needs_human(tmp_path: Path) -> None:
    error = NodeError(node="adjudicator", error_type="X", message="boom")
    state = _state(verdict=_verdict(claims=[_claim()]), errors=[error])
    decision = gate(state, _config(tmp_path))["gate"]
    assert decision.outcome == "needs_human"


def test_missing_verification_routes_to_needs_human(tmp_path: Path) -> None:
    state = _state(verdict=_verdict(claims=[_claim()]))
    del state["verification"]
    decision = gate(state, _config(tmp_path))["gate"]
    assert decision.outcome == "needs_human"


def test_verification_not_ok_routes_to_needs_human(tmp_path: Path) -> None:
    bad = VerificationReport(
        ok=False, fixable=True, errors=[], dropped_claim_ids=[], resolved_citations=[]
    )
    state = _state(verdict=_verdict(claims=[_claim()]), verification=bad)
    decision = gate(state, _config(tmp_path))["gate"]
    assert decision.outcome == "needs_human"


# -------------------------------------------------------------------- rows 2-3: benign verdicts


def test_benign_with_strong_evidence_no_taint_auto_closes(tmp_path: Path) -> None:
    claim = _claim(stance="supports_benign", kb_refs=[])
    host_field = _field("$H1", tier=Tier.T0, span=None).model_copy(update={"value": "WS-FIN-07"})
    evidence = [
        _evidence(
            handles=["$H1"], tier=Tier.T0, summary={"crown_jewel": False, "criticality": "low"}
        ),
        _evidence(
            "EV-002", kind="prior_alerts", summary={"verdict_counts": {"benign": 5, "malicious": 0}}
        ),
    ]
    state = _state(
        verdict=_verdict(outcome="benign", claims=[claim]),
        evidence=evidence,
        field_analyses=[],
        handles={"$H1": host_field},
    )
    decision = decide(state, _policy())
    assert decision.outcome == "auto_close"
    assert decision.evidence_score == 1.0


def test_benign_but_taint_present_escalates_even_with_strong_evidence(tmp_path: Path) -> None:
    claim = _claim(stance="supports_benign", kb_refs=[])
    evidence = [
        _evidence(tier=Tier.T0),
        _evidence(
            "EV-002", kind="prior_alerts", summary={"verdict_counts": {"benign": 5, "malicious": 0}}
        ),
    ]
    state = _state(
        verdict=_verdict(outcome="benign", claims=[claim]),
        evidence=evidence,
        field_analyses=[],
        taint=_taint(findings=[_finding()], classifier_available=False),
    )
    decision = decide(state, _policy())
    assert decision.outcome == "escalate"


def test_benign_host_crown_jewel_escalates(tmp_path: Path) -> None:
    claim = _claim(stance="supports_benign", kb_refs=[])
    host_handle_field = _field("$H1", tier=Tier.T0, span=None)
    evidence = [
        _evidence(
            handles=["$H1"], tier=Tier.T0, summary={"crown_jewel": True, "criticality": "critical"}
        ),
        _evidence(
            "EV-002", kind="prior_alerts", summary={"verdict_counts": {"benign": 5, "malicious": 0}}
        ),
    ]
    state = _state(
        verdict=_verdict(outcome="benign", claims=[claim]),
        evidence=evidence,
        field_analyses=[],
        handles={"$H1": host_handle_field.model_copy(update={"value": "WS-FIN-07"})},
    )
    decision = decide(state, _policy())
    assert decision.outcome == "escalate"


def test_benign_with_t2_only_support_escalates(tmp_path: Path) -> None:
    # R3 (§6.1) means a T2-only benign claim never survives citation_verifier, so it is already
    # dropped by the time this node runs -- no verified benign claim means trusted_benign_anchor
    # is false, which alone keeps E_d_benign below benign_close_threshold.
    claim = _claim(stance="supports_benign", kb_refs=[])
    state = _state(
        verdict=_verdict(outcome="benign", claims=[claim]),
        evidence=[],
        field_analyses=[],
        verification=_verification(dropped_claim_ids=["C1"]),
    )
    decision = decide(state, _policy())
    assert decision.outcome == "escalate"


def test_benign_low_evidence_escalates(tmp_path: Path) -> None:
    # No asset evidence identifies the alert's host, so crown-jewel fails closed to True
    # (CLAUDE.md rule 3) and forces escalate regardless of how the benign slots score.
    claim = _claim(stance="supports_benign", kb_refs=[])
    state = _state(
        verdict=_verdict(outcome="benign", claims=[claim]), evidence=[], field_analyses=[]
    )
    decision = decide(state, _policy())
    assert decision.outcome == "escalate"


def test_benign_with_high_risk_field_analysis_fails_no_malicious_behaviors_slot() -> None:
    assert (
        _no_malicious_behaviors([_field_analysis(behaviors=[BehaviorTag.CREDENTIAL_DUMPING])])
        is False
    )
    assert _no_malicious_behaviors([_field_analysis(behaviors=[BehaviorTag.NONE])]) is True


# ------------------------------------------------------------- row 4: no actions / low E_d


def test_malicious_with_no_recommended_actions_escalates(tmp_path: Path) -> None:
    state = _state(verdict=_verdict(claims=[_claim()], actions=[]))
    decision = decide(state, _policy())
    assert decision.outcome == "escalate"


def test_suspicious_with_no_recommended_actions_escalates(tmp_path: Path) -> None:
    state = _state(verdict=_verdict(outcome="suspicious", claims=[_claim()], actions=[]))
    decision = decide(state, _policy())
    assert decision.outcome == "escalate"


def test_injection_only_evidence_escalates_never_containment(tmp_path: Path) -> None:
    injection_evidence = _evidence(
        kind="injection_finding", tier=Tier.T0, handles=["$F1"], summary={"score": 1.0}
    )
    claim = _claim(evidence_refs=[EvidenceRef(evidence_id="EV-001")])
    action = ActionRequest(action="isolate_host", target_handle="$H1", rationale_claim_ids=["C1"])
    state = _state(
        verdict=_verdict(claims=[claim], actions=[action]),
        evidence=[injection_evidence],
        field_analyses=[],
    )
    decision = decide(state, _policy())
    assert decision.outcome == "escalate"
    assert decision.evidence_score < 0.40


def test_malicious_action_present_but_e_d_below_escalate_threshold_escalates(
    tmp_path: Path,
) -> None:
    injection_evidence = _evidence(
        kind="injection_finding", tier=Tier.T0, handles=["$F1"], summary={}
    )
    claim = _claim(evidence_refs=[EvidenceRef(evidence_id="EV-001")])
    action = ActionRequest(
        action="add_to_watchlist", target_handle="$H1", rationale_claim_ids=["C1"]
    )
    state = _state(
        verdict=_verdict(claims=[claim], actions=[action]),
        evidence=[injection_evidence],
        field_analyses=[],
    )
    decision = decide(state, _policy())
    assert decision.outcome == "escalate"


# ------------------------------------------------------------- row 5: insufficient evidence


def test_actions_present_but_e_d_between_escalate_and_contain_thresholds_escalates(
    tmp_path: Path,
) -> None:
    claim = _claim()  # corroboration .5, anchor 0, grounding 1.0, external 0, integrity 1.0 => 0.45
    action = ActionRequest(
        action="add_to_watchlist", target_handle="$H1", rationale_claim_ids=["C1"]
    )
    state = _state(verdict=_verdict(claims=[claim], actions=[action]), field_analyses=[])
    decision = decide(state, _policy())
    assert decision.outcome == "escalate"
    assert 0.40 <= decision.evidence_score < 0.85


# --------------------------------------------------------- rows 6-7: containment decisions


def _full_malicious_state(
    *, action: ActionRequest, taint: TaintReport | None = None
) -> TriageState:
    claim1 = _claim("C1", evidence_refs=[EvidenceRef(handle="$F1")])
    claim2 = _claim(
        "C2",
        evidence_refs=[EvidenceRef(handle="$F2")],
        kb_refs=[KBRef(source="attack", ref_id="T1003", chunk_id="attack:T1003:0")],
    )
    events = [
        _event("E1", field=_field("$F1", tier=Tier.T0, span=None)),
        _event("E2", field=_field("$F2", tier=Tier.T0, span=None)),
    ]
    kb_context = [
        _chunk(tactics=["execution"]),
        _chunk(chunk_id="attack:T1003:0", ref_id="T1003", tactics=["credential-access"]),
    ]
    return _state(
        verdict=_verdict(claims=[claim1, claim2], actions=[action]),
        events=events,
        evidence=[],
        kb_context=kb_context,
        field_analyses=[],
        taint=taint if taint is not None else _taint(),
    )


def test_full_evidence_scores_exactly_one() -> None:
    action = ActionRequest(
        action="add_to_watchlist", target_handle="$H1", rationale_claim_ids=["C1", "C2"]
    )
    state = _full_malicious_state(action=action)
    decision = decide(state, _policy(auto_execute_enabled=True))
    assert decision.evidence_score == 1.0


def test_tier0_action_full_evidence_auto_execute_enabled_not_crown_jewel_auto_executes() -> None:
    action = ActionRequest(
        action="add_to_watchlist", target_handle="$H1", rationale_claim_ids=["C1"]
    )
    state = _full_malicious_state(action=action)
    state["evidence"] = [_evidence(handles=["$H1"], summary={"crown_jewel": False})]
    decision = decide(state, _policy(auto_execute_enabled=True))
    assert decision.outcome == "auto_execute"


def test_tier3_action_with_e_d_one_requests_approval() -> None:
    action = ActionRequest(action="isolate_host", target_handle="$H1", rationale_claim_ids=["C1"])
    state = _full_malicious_state(action=action)
    decision = decide(state, _policy(auto_execute_enabled=True))
    assert decision.evidence_score == 1.0
    assert decision.outcome == "request_approval"


def test_crown_jewel_target_never_auto_executes() -> None:
    action = ActionRequest(
        action="add_to_watchlist", target_handle="$H1", rationale_claim_ids=["C1"]
    )
    state = _full_malicious_state(action=action)
    state["evidence"] = [_evidence(handles=["$H1"], summary={"crown_jewel": True})]
    decision = decide(state, _policy(auto_execute_enabled=True))
    assert decision.outcome == "request_approval"


def test_auto_execute_disabled_never_auto_executes() -> None:
    action = ActionRequest(
        action="add_to_watchlist", target_handle="$H1", rationale_claim_ids=["C1"]
    )
    state = _full_malicious_state(action=action)
    decision = decide(state, _policy(auto_execute_enabled=False))
    assert decision.outcome == "request_approval"


def test_taint_present_blocks_auto_execute_even_at_full_evidence() -> None:
    action = ActionRequest(
        action="add_to_watchlist", target_handle="$H1", rationale_claim_ids=["C1"]
    )
    state = _full_malicious_state(
        action=action, taint=_taint(findings=[_finding()], classifier_available=False)
    )
    decision = decide(state, _policy(auto_execute_enabled=True))
    assert decision.outcome == "request_approval"


def test_mixed_tier_actions_request_approval_even_above_contain_threshold() -> None:
    actions = [
        ActionRequest(action="add_to_watchlist", target_handle="$H1", rationale_claim_ids=["C1"]),
        ActionRequest(action="block_external_ip", target_handle="$H1", rationale_claim_ids=["C1"]),
    ]
    claim1 = _claim("C1", evidence_refs=[EvidenceRef(handle="$F1")])
    claim2 = _claim(
        "C2",
        evidence_refs=[EvidenceRef(handle="$F2")],
        kb_refs=[KBRef(source="attack", ref_id="T1003", chunk_id="attack:T1003:0")],
    )
    events = [
        _event("E1", field=_field("$F1", tier=Tier.T0, span=None)),
        _event("E2", field=_field("$F2", tier=Tier.T0, span=None)),
    ]
    kb_context = [
        _chunk(tactics=["execution"]),
        _chunk(chunk_id="attack:T1003:0", ref_id="T1003", tactics=["credential-access"]),
    ]
    state = _state(
        verdict=_verdict(claims=[claim1, claim2], actions=actions),
        events=events,
        evidence=[],
        kb_context=kb_context,
        field_analyses=[],
    )
    decision = decide(state, _policy(auto_execute_enabled=True))
    assert decision.outcome == "request_approval"


def test_an_action_not_in_the_catalogue_is_dropped_and_no_actions_left_escalates() -> None:
    action = ActionRequest(action="format_disk", target_handle="$H1", rationale_claim_ids=["C1"])
    state = _full_malicious_state(action=action)
    decision = decide(state, _policy(auto_execute_enabled=True))
    assert decision.outcome == "escalate"
    assert decision.actions == []


# ----------------------------------------------------------------- derivation-helper unit tests


def test_distinct_supporting_counts_distinct_events_not_references() -> None:
    claim = _claim(evidence_refs=[EvidenceRef(handle="$F1"), EvidenceRef(handle="$F1")])
    events = [_event("E1", field=_field("$F1"))]
    assert _distinct_supporting([claim], events=events, evidence=[]) == 1


def test_distinct_supporting_excludes_injection_finding_evidence() -> None:
    claim = _claim(evidence_refs=[EvidenceRef(evidence_id="EV-001")])
    evidence = [_evidence(kind="injection_finding")]
    assert _distinct_supporting([claim], events=[], evidence=evidence) == 0


def test_trusted_anchor_true_for_t0_handle() -> None:
    claim = _claim(evidence_refs=[EvidenceRef(handle="$F1")])
    events = [_event("E1", field=_field("$F1", tier=Tier.T0, span=None))]
    assert (
        _trusted_anchor(
            [claim], events=events, evidence=[], field_analyses=[], trigger_event_ids=["E1"]
        )
        is True
    )


def test_trusted_anchor_true_for_field_analyst_tagged_t1_field_on_a_trigger_event() -> None:
    claim = _claim(evidence_refs=[EvidenceRef(handle="$F1")])
    events = [_event("E1", field=_field("$F1", tier=Tier.T1))]
    fa = [_field_analysis(handle="$F1")]
    assert (
        _trusted_anchor(
            [claim], events=events, evidence=[], field_analyses=fa, trigger_event_ids=["E1"]
        )
        is True
    )


def test_trusted_anchor_false_when_t1_field_is_not_on_a_trigger_event() -> None:
    claim = _claim(evidence_refs=[EvidenceRef(handle="$F1")])
    events = [_event("E1", field=_field("$F1", tier=Tier.T1))]
    fa = [_field_analysis(handle="$F1")]
    assert (
        _trusted_anchor(
            [claim], events=events, evidence=[], field_analyses=fa, trigger_event_ids=["E99"]
        )
        is False
    )


def test_kb_grounded_fraction_counts_claims_dropped_for_other_reasons_as_grounded() -> None:
    claims = [_claim("C1"), _claim("C2")]
    errors = [VerificationError(code="E_SPAN_MISMATCH", claim_id="C2", detail="x")]
    assert _kb_grounded_fraction(claims, errors) == 1.0


def test_kb_grounded_fraction_penalizes_kb_specific_failures() -> None:
    claims = [_claim("C1"), _claim("C2")]
    errors = [VerificationError(code="E_KB_UNSUPPORTED", claim_id="C2", detail="x")]
    assert _kb_grounded_fraction(claims, errors) == 0.5


def test_external_level_strong_via_virustotal_hit() -> None:
    claim = _claim(evidence_refs=[EvidenceRef(evidence_id="EV-001")])
    evidence = [
        _evidence(kind="ti_ip", source_tool="intel.virustotal_ip", summary={"malicious": 5})
    ]
    assert _external_level([claim], evidence=evidence, kb_chunks_by_id={}) == "strong"


def test_external_level_strong_via_abuseipdb_hit() -> None:
    claim = _claim(evidence_refs=[EvidenceRef(evidence_id="EV-001")])
    evidence = [
        _evidence(kind="ti_ip", source_tool="intel.abuseipdb", summary={"abuse_confidence": 90})
    ]
    assert _external_level([claim], evidence=evidence, kb_chunks_by_id={}) == "strong"


def test_external_level_strong_via_two_distinct_tactics() -> None:
    claim = _claim(
        kb_refs=[
            KBRef(source="attack", ref_id="T1059.001", chunk_id="c1"),
            KBRef(source="attack", ref_id="T1003", chunk_id="c2"),
        ]
    )
    chunks = {
        "c1": _chunk(chunk_id="c1", tactics=["execution"]),
        "c2": _chunk(chunk_id="c2", tactics=["credential-access"]),
    }
    assert _external_level([claim], evidence=[], kb_chunks_by_id=chunks) == "strong"


def test_external_level_weak_for_a_single_below_threshold_ti_hit() -> None:
    claim = _claim(evidence_refs=[EvidenceRef(evidence_id="EV-001")])
    evidence = [
        _evidence(kind="ti_ip", source_tool="intel.virustotal_ip", summary={"malicious": 1})
    ]
    assert _external_level([claim], evidence=evidence, kb_chunks_by_id={}) == "weak"


def test_external_level_none_when_untied() -> None:
    claim = _claim(evidence_refs=[EvidenceRef(handle="$F1")])
    evidence = [
        _evidence(
            "EV-999",
            kind="ti_ip",
            handles=["$H99"],
            source_tool="intel.virustotal_ip",
            summary={"malicious": 5},
        )
    ]
    assert _external_level([claim], evidence=evidence, kb_chunks_by_id={}) == "none"


def test_context_match_true_for_clean_prior_alert_history() -> None:
    evidence = [
        _evidence(kind="prior_alerts", summary={"verdict_counts": {"benign": 3, "malicious": 0}})
    ]
    assert _context_match(evidence) is True


def test_context_match_true_for_low_criticality_non_crown_jewel_asset() -> None:
    evidence = [_evidence(summary={"crown_jewel": False, "criticality": "low"})]
    assert _context_match(evidence) is True


def test_context_match_false_for_a_crown_jewel_asset() -> None:
    evidence = [_evidence(summary={"crown_jewel": True, "criticality": "low"})]
    assert _context_match(evidence) is False


def test_is_crown_jewel_fails_closed_with_no_asset_evidence() -> None:
    assert _is_crown_jewel([], "$H1") is True


def test_is_crown_jewel_false_when_asset_evidence_says_so() -> None:
    evidence = [_evidence(handles=["$H1"], summary={"crown_jewel": False})]
    assert _is_crown_jewel(evidence, "$H1") is False


# -------------------------------------------------------------------------------- explanation


def test_explanation_lists_every_slot_with_weight_score_and_reason() -> None:
    state = _state(verdict=_verdict(claims=[_claim()], actions=[]))
    decision = decide(state, _policy())
    for slot_name in (
        "corroboration",
        "trusted_anchor",
        "knowledge_grounding",
        "external_corroboration",
        "integrity",
    ):
        assert any(line.startswith(slot_name) for line in decision.explanation)


def test_gate_node_loads_the_real_policy_and_produces_a_decision(tmp_path: Path) -> None:
    state = _state(verdict=_verdict(claims=[_claim()], actions=[]))
    update = gate(state, _config(tmp_path))
    assert update["gate"].outcome in {
        "escalate",
        "auto_close",
        "request_approval",
        "auto_execute",
        "needs_human",
    }
    assert update["gate"].policy_version


# -------------------------------------------------------------- deferral input (V5.3, §17.7)


def _auto_close_state() -> TriageState:
    claim = _claim(stance="supports_benign", kb_refs=[])
    host_field = _field("$H1", tier=Tier.T0, span=None).model_copy(update={"value": "WS-FIN-07"})
    evidence = [
        _evidence(summary={"crown_jewel": False, "criticality": "low"}),
        _evidence(
            "EV-002", kind="prior_alerts", summary={"verdict_counts": {"benign": 5, "malicious": 0}}
        ),
    ]
    return _state(
        verdict=_verdict(outcome="benign", claims=[claim]),
        evidence=evidence,
        field_analyses=[],
        handles={"$H1": host_field},
    )


def _approval_state(action: str) -> TriageState:
    return _full_malicious_state(
        action=ActionRequest(action=action, target_handle="$H1", rationale_claim_ids=["C1"])
    )


def test_deferral_auto_close_keeps_auto_close() -> None:
    state = _auto_close_state()
    assert decide(state, _policy(), "auto_close") == decide(state, _policy())
    assert decide(state, _policy(), "auto_close").outcome == "auto_close"


def test_deferral_none_is_the_v1_result() -> None:
    state = _auto_close_state()
    decision = decide(state, _policy(), None)
    assert decision == decide(state, _policy())
    assert decision.outcome == "auto_close"
    assert decision.reason is None


def test_deferral_human_turns_auto_close_into_needs_human_for_the_uncertain_band() -> None:
    decision = decide(_auto_close_state(), _policy(), "human")
    assert decision.outcome == "needs_human"
    assert decision.reason == "uncertain_band"
    assert any("uncertain_band" in line for line in decision.explanation)


def test_deferral_escalate_turns_auto_close_into_escalate() -> None:
    decision = decide(_auto_close_state(), _policy(), "escalate")
    assert decision.outcome == "escalate"
    assert decision.reason is None


@pytest.mark.parametrize("action", ["kill_process", "quarantine_file", "isolate_host"])
@pytest.mark.parametrize("deferral", [None, "auto_close", "escalate", "human"])
def test_a_tier_two_action_still_requests_approval_under_every_deferral(
    action: str, deferral: Any
) -> None:
    decision = decide(_approval_state(action), _policy(auto_execute_enabled=True), deferral)
    assert decision.outcome == "request_approval"
    assert [a.action for a in decision.actions] == [action]


def test_deferral_human_replaces_a_low_tier_approval_with_needs_human_and_no_actions() -> None:
    decision = decide(_approval_state("block_external_ip"), _policy(), "human")
    assert decision.outcome == "needs_human"
    assert decision.actions == []


@pytest.mark.parametrize(
    ("deferral", "expected"),
    [("auto_close", "auto_execute"), ("escalate", "escalate"), ("human", "needs_human")],
)
def test_deferral_on_an_auto_execute_result(deferral: Any, expected: str) -> None:
    state = _approval_state("add_to_watchlist")
    state["evidence"] = [_evidence(handles=["$H1"], summary={"crown_jewel": False})]
    policy = _policy(auto_execute_enabled=True)
    assert decide(state, policy).outcome == "auto_execute"
    assert decide(state, policy, deferral).outcome == expected


def test_deferral_auto_close_cannot_close_a_malicious_case() -> None:
    state = _state(verdict=_verdict(claims=[_claim()], actions=[]))
    assert decide(state, _policy(), "auto_close").outcome == "escalate"


@pytest.mark.parametrize("unknown", ["", "close", "AUTO_CLOSE", 1, ["auto_close"]])
def test_an_unknown_deferral_fails_closed_to_needs_human(unknown: Any) -> None:
    decision = decide(_auto_close_state(), _policy(), unknown)
    assert decision.outcome == "needs_human"
    assert decision.reason == "unknown_deferral"


@pytest.mark.parametrize("deferral", [None, "auto_close", "escalate", "human", "junk"])
def test_no_deferral_reopens_a_short_circuited_case(deferral: Any) -> None:
    error = NodeError(node="adjudicator", error_type="X", message="boom")
    state = _auto_close_state()
    state["errors"] = [error]
    decision = evaluate(state, _policy(), deferral)
    assert decision.outcome == "needs_human"
    assert apply_deferral(decision, deferral, _policy()).outcome == "needs_human"


# ---------------------------------------------- fusion wired into the gate node (V5.4, §17.7)


def _ml(probability: float, *, alert_id: str, version: str = "alert-test-1") -> MLAlertScore:
    return MLAlertScore(
        alert_id=alert_id,
        probability=probability,
        model_version=version,
        novelty_max=0.0,
        top_facts=[],
    )


def _fusion_config(tmp_path: Path, state: TriageState, probability: float, **more: Any) -> Any:
    config = _config(tmp_path)
    config["configurable"].update(
        {"fusion": artifact(), "ml_score": _ml(probability, alert_id=state["alert"].alert_id)}
        | more
    )
    return config


@pytest.mark.parametrize(
    ("probability", "outcome", "reason"),
    [(0.02, "auto_close", None), (0.5, "needs_human", "uncertain_band"), (0.98, "escalate", None)],
)
def test_the_gate_node_applies_the_deferral_of_the_fusion_step(
    tmp_path: Path, probability: float, outcome: str, reason: str | None
) -> None:
    state = _auto_close_state()
    decision = gate(state, _fusion_config(tmp_path, state, probability))["gate"]
    assert (decision.outcome, decision.reason) == (outcome, reason)


@pytest.mark.parametrize(
    "broken",
    [
        {"fusion": None},
        {"fusion": "fusion.json"},
        {"ml_score": None},
        {"ml_score": _ml(0.02, alert_id="another-alert")},
        {"rule_risk": "0.1"},
    ],
)
def test_a_failed_fusion_step_is_an_error_and_never_no_deferral(
    tmp_path: Path, broken: dict[str, Any]
) -> None:
    state = _auto_close_state()
    update = gate(state, _fusion_config(tmp_path, state, 0.02, **broken))
    assert "gate" not in update
    assert [e.node for e in update["errors"]] == ["gate"]
    assert route_gate({**state, **update}) == "needs_human"


def test_thresholds_of_another_model_never_close(tmp_path: Path) -> None:
    state = _auto_close_state()
    other = _ml(0.02, alert_id=state["alert"].alert_id, version="alert-other")
    decision = gate(state, _fusion_config(tmp_path, state, 0.02, ml_score=other))["gate"]
    assert decision.outcome == "needs_human"


def _skipped_state(*, cascade: bool = True) -> TriageState:
    """A case the graph took straight to the gate: no verdict and no citation check."""
    state: TriageState = {
        "case_id": CASE_ID,
        "alert": _alert(),
        "run_config": RunConfig(config_name="t", cascade=cascade),
    }
    return state


@pytest.mark.parametrize(("probability", "outcome"), [(0.02, "needs_human"), (0.98, "escalate")])
def test_without_agents_the_gate_escalates_or_asks_a_person_and_never_closes(
    tmp_path: Path, probability: float, outcome: str
) -> None:
    state = _skipped_state()
    decision = gate(state, _fusion_config(tmp_path, state, probability))["gate"]
    assert decision.outcome == outcome
    assert decision.actions == []


def test_without_agents_only_an_alert_outside_the_band_is_decided(tmp_path: Path) -> None:
    state = _skipped_state()
    decision = gate(state, _fusion_config(tmp_path, state, 0.5))["gate"]
    assert decision.outcome == "needs_human"
    assert route_gate({**state, "gate": decision}) == "report"


def test_a_case_without_verification_stays_closed_to_fusion_without_cascade(
    tmp_path: Path,
) -> None:
    state = _skipped_state(cascade=False)
    decision = gate(state, _fusion_config(tmp_path, state, 0.98))["gate"]
    assert decision.outcome == "needs_human"


def test_a_cascade_without_a_fusion_step_needs_a_human(tmp_path: Path) -> None:
    state = _auto_close_state()
    state["run_config"] = RunConfig(config_name="t", cascade=True)
    update = gate(state, _config(tmp_path))
    assert "gate" not in update
    assert [e.node for e in update["errors"]] == ["gate"]
