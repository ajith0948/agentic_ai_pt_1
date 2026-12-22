"""``citation_verifier`` node: one test per ``VerificationErrorCode``, the T2-only-benign-claim
rejection, and the resolved-citation shape (TASKS T7.4 🛡). Test-first, no LLM involved -- this
module is pure deterministic code over the case's own trustworthy state.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

from warden.agents.citation_verifier import citation_verifier
from warden.governance.audit_ledger import AuditLedger
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.evidence import EvidenceItem, EvidenceRef, KBChunk, KBRef
from warden.models.field_analysis import BehaviorTag, ExtractedIOC, FieldAnalysis
from warden.models.state import TriageState
from warden.models.verdict import ActionRequest, Claim, Verdict

CASE_ID = "case-1"
RAW = b"EventID=4104 ScriptBlockText=powershell -enc ZQBYAA== srcip=10.0.0.9"
VALUE = "powershell -enc ZQBYAA=="
SPAN = (RAW.index(VALUE.encode()), RAW.index(VALUE.encode()) + len(VALUE.encode()))


def _alert(*, rule_tags: list[str] | None = None) -> Alert:
    return Alert(
        alert_id=CASE_ID,
        rule_id="r",
        rule_title="Encoded PowerShell",
        rule_level="high",
        rule_tags=rule_tags if rule_tags is not None else ["attack.t1059.001"],
        family="powershell_execution",
        host="WS-FIN-07",
        first_seen=datetime(2026, 10, 3, 12, 0, tzinfo=UTC),
        last_seen=datetime(2026, 10, 3, 12, 0, tzinfo=UTC),
        trigger_event_ids=[],
        context_event_ids=[],
    )


def _field(
    *, handle: str = "$F1", tier: Tier = Tier.T1, span: tuple[int, int] | None = SPAN
) -> FieldValue:
    return FieldValue(
        handle=handle, path="EventData.ScriptBlockText", value=VALUE, tier=tier, span=span
    )


def _event(
    *, field: FieldValue | None = None, extra_fields: dict[str, FieldValue] | None = None
) -> NormalizedEvent:
    fields: dict[str, FieldValue] = dict(extra_fields or {})
    if field is not None:
        fields[field.path] = field
    return NormalizedEvent(
        event_id="E1",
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
) -> EvidenceItem:
    return EvidenceItem(
        evidence_id=evidence_id,
        kind=kind,  # type: ignore[arg-type]
        handles=handles if handles is not None else ["$H1"],
        summary=summary if summary is not None else {"found": True},
        tier=tier,
        source_tool="assets.lookup_host",
        sha256="2" * 64,
    )


def _chunk(
    *, chunk_id: str = "attack:T1059.001:0", ref_id: str = "T1059.001", deprecated: bool = False
) -> KBChunk:
    return KBChunk(
        chunk_id=chunk_id,
        source="attack",
        ref_id=ref_id,
        title=f"{ref_id} PowerShell",
        text="body",
        tactics=[],
        deprecated=deprecated,
    )


def _field_analysis(
    *, handle: str = "$F1", behaviors: list[BehaviorTag] | None = None
) -> FieldAnalysis:
    return FieldAnalysis(
        handle=handle,
        content_kind="command_line",
        encodings=["base64"],
        behaviors=behaviors if behaviors is not None else [BehaviorTag.ENCODED_COMMAND],
        iocs=[ExtractedIOC(type="ipv4", value="10.0.0.9", source_handle=handle)],
        risk="high",
    )


def _claim(
    claim_id: str = "C1",
    *,
    stance: str = "supports_malicious",
    evidence_refs: list[EvidenceRef] | None = None,
    kb_refs: list[KBRef] | None = None,
    behaviors: list[BehaviorTag] | None = None,
    iocs: list[str] | None = None,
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
        iocs=iocs if iocs is not None else [],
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


def _state(
    *,
    verdict: Verdict,
    events: list[NormalizedEvent] | None = None,
    evidence: list[EvidenceItem] | None = None,
    kb_context: list[KBChunk] | None = None,
    field_analyses: list[FieldAnalysis] | None = None,
    alert: Alert | None = None,
) -> TriageState:
    return {
        "case_id": CASE_ID,
        "alert": alert if alert is not None else _alert(),
        "events": events if events is not None else [_event(field=_field())],
        "evidence": evidence if evidence is not None else [_evidence()],
        "kb_context": kb_context if kb_context is not None else [_chunk()],
        "field_analyses": field_analyses if field_analyses is not None else [_field_analysis()],
        "verdict": verdict,
    }


def _config(tmp_path: Any) -> dict[str, Any]:
    return {"configurable": {"ledger": AuditLedger(tmp_path / "ledger.jsonl")}}


def _codes(report: Any) -> set[str]:
    return {error.code for error in report.errors}


def test_a_fully_verified_malicious_claim_is_ok_with_resolved_citations(tmp_path: Any) -> None:
    verdict = _verdict(claims=[_claim()])
    update = citation_verifier(_state(verdict=verdict), _config(tmp_path))
    report = update["verification"]
    assert report.ok is True
    assert report.fixable is False
    assert report.errors == []
    assert report.dropped_claim_ids == []
    assert update["verify_attempts"] == 1

    by_claim = [c for c in report.resolved_citations if c.claim_id == "C1"]
    event_citation = next(c for c in by_claim if c.event_id is not None)
    assert event_citation.event_id == "E1"
    assert event_citation.path == "EventData.ScriptBlockText"
    assert tuple(event_citation.span) == SPAN
    assert event_citation.raw_sha256 == hashlib.sha256(RAW[SPAN[0] : SPAN[1]]).hexdigest()
    kb_citation = next(c for c in by_claim if c.kb_ref is not None)
    assert kb_citation.kb_ref == "T1059.001"


def test_verify_attempts_increments_across_calls(tmp_path: Any) -> None:
    verdict = _verdict(claims=[_claim()])
    state = _state(verdict=verdict)
    first = citation_verifier(state, _config(tmp_path))
    state["verify_attempts"] = first["verify_attempts"]
    second = citation_verifier(state, _config(tmp_path))
    assert second["verify_attempts"] == 2


def test_unknown_handle_produces_e_ref_unknown(tmp_path: Any) -> None:
    claim = _claim(evidence_refs=[EvidenceRef(handle="$F99")])
    update = citation_verifier(_state(verdict=_verdict(claims=[claim])), _config(tmp_path))
    report = update["verification"]
    assert "E_REF_UNKNOWN" in _codes(report)
    assert report.dropped_claim_ids == ["C1"]


def test_unknown_evidence_id_produces_e_ref_unknown(tmp_path: Any) -> None:
    claim = _claim(evidence_refs=[EvidenceRef(evidence_id="EV-999")])
    update = citation_verifier(_state(verdict=_verdict(claims=[claim])), _config(tmp_path))
    assert "E_REF_UNKNOWN" in _codes(update["verification"])


def test_a_field_with_no_span_produces_e_span_mismatch(tmp_path: Any) -> None:
    field = _field(span=None)
    update = citation_verifier(
        _state(verdict=_verdict(claims=[_claim()]), events=[_event(field=field)]),
        _config(tmp_path),
    )
    assert "E_SPAN_MISMATCH" in _codes(update["verification"])


def test_a_span_pointing_at_the_wrong_bytes_produces_e_span_mismatch(tmp_path: Any) -> None:
    field = _field(span=(0, 5))  # "Event" -- does not match VALUE
    update = citation_verifier(
        _state(verdict=_verdict(claims=[_claim()]), events=[_event(field=field)]),
        _config(tmp_path),
    )
    assert "E_SPAN_MISMATCH" in _codes(update["verification"])


def test_an_ioc_absent_from_every_referenced_field_or_evidence_produces_e_ioc_unsupported(
    tmp_path: Any,
) -> None:
    claim = _claim(iocs=["203.0.113.99"])
    update = citation_verifier(_state(verdict=_verdict(claims=[claim])), _config(tmp_path))
    assert "E_IOC_UNSUPPORTED" in _codes(update["verification"])


def test_a_technique_id_listed_as_an_ioc_is_still_dropped_but_told_where_it_belongs(
    tmp_path: Any,
) -> None:
    """Observed with the local model: a technique id (``T1059.001``) written into ``iocs``. The
    claim must still be dropped -- an ATT&CK id is not an indicator found in the evidence -- but
    the retry gets a concrete correction instead of a bare "not found"."""
    claim = _claim(iocs=["T1059.001"])
    update = citation_verifier(_state(verdict=_verdict(claims=[claim])), _config(tmp_path))
    report = update["verification"]
    (error,) = [e for e in report.errors if e.code == "E_IOC_UNSUPPORTED"]
    assert "kb_refs" in error.detail
    assert report.dropped_claim_ids == ["C1"]
    assert report.ok is False


def test_a_real_missing_ioc_gets_no_technique_hint(tmp_path: Any) -> None:
    claim = _claim(iocs=["203.0.113.99"])
    update = citation_verifier(_state(verdict=_verdict(claims=[claim])), _config(tmp_path))
    (error,) = [e for e in update["verification"].errors if e.code == "E_IOC_UNSUPPORTED"]
    assert "kb_refs" not in error.detail


def test_an_ioc_present_in_evidence_summary_is_accepted(tmp_path: Any) -> None:
    claim = _claim(
        iocs=["203.0.113.99"],
        evidence_refs=[EvidenceRef(handle="$F1"), EvidenceRef(evidence_id="EV-001")],
    )
    evidence = [_evidence(summary={"ip": "203.0.113.99"})]
    update = citation_verifier(
        _state(verdict=_verdict(claims=[claim]), evidence=evidence), _config(tmp_path)
    )
    assert "E_IOC_UNSUPPORTED" not in _codes(update["verification"])


def test_a_behavior_unsupported_by_field_analysis_or_rule_hit_produces_e_behavior_unsupported(
    tmp_path: Any,
) -> None:
    claim = _claim(behaviors=[BehaviorTag.CREDENTIAL_DUMPING])
    update = citation_verifier(
        _state(verdict=_verdict(claims=[claim]), alert=_alert(rule_tags=["attack.t1059.001"])),
        _config(tmp_path),
    )
    assert "E_BEHAVIOR_UNSUPPORTED" in _codes(update["verification"])


def test_a_behavior_grounded_only_by_a_rule_hit_is_accepted(tmp_path: Any) -> None:
    # credential_dumping maps to T1003/T1003.001/T1003.002; the rule's own tag grounds it even
    # though the field analysis itself only tagged encoded_command.
    claim = _claim(
        behaviors=[BehaviorTag.CREDENTIAL_DUMPING],
        kb_refs=[KBRef(source="attack", ref_id="T1003", chunk_id="attack:T1003:0")],
    )
    update = citation_verifier(
        _state(
            verdict=_verdict(claims=[claim]),
            alert=_alert(rule_tags=["attack.t1003"]),
            kb_context=[_chunk(chunk_id="attack:T1003:0", ref_id="T1003")],
        ),
        _config(tmp_path),
    )
    assert "E_BEHAVIOR_UNSUPPORTED" not in _codes(update["verification"])


def test_an_unknown_kb_chunk_id_produces_e_kb_invalid(tmp_path: Any) -> None:
    claim = _claim(kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:nope:0")])
    update = citation_verifier(_state(verdict=_verdict(claims=[claim])), _config(tmp_path))
    assert "E_KB_INVALID" in _codes(update["verification"])


def test_a_deprecated_chunk_produces_e_kb_invalid(tmp_path: Any) -> None:
    claim = _claim()
    update = citation_verifier(
        _state(verdict=_verdict(claims=[claim]), kb_context=[_chunk(deprecated=True)]),
        _config(tmp_path),
    )
    assert "E_KB_INVALID" in _codes(update["verification"])


def test_a_valid_but_ungrounded_technique_produces_e_kb_unsupported(tmp_path: Any) -> None:
    # The chunk is real and active, but neither the rule's own tags nor the claim's behaviours
    # name T1003 -- this is the anti-hallucination check.
    claim = _claim(
        behaviors=[],
        kb_refs=[KBRef(source="attack", ref_id="T1003", chunk_id="attack:T1003:0")],
    )
    update = citation_verifier(
        _state(
            verdict=_verdict(claims=[claim]),
            alert=_alert(rule_tags=["attack.t1059.001"]),
            kb_context=[_chunk(chunk_id="attack:T1003:0", ref_id="T1003")],
        ),
        _config(tmp_path),
    )
    assert "E_KB_UNSUPPORTED" in _codes(update["verification"])


def test_t2_only_benign_claim_is_rejected_with_e_stance(tmp_path: Any) -> None:
    field = _field(tier=Tier.T2)
    claim = _claim(stance="supports_benign", kb_refs=[])
    update = citation_verifier(
        _state(
            verdict=_verdict(outcome="benign", claims=[claim]),
            events=[_event(field=field)],
            evidence=[],
            field_analyses=[],
        ),
        _config(tmp_path),
    )
    report = update["verification"]
    assert "E_STANCE" in _codes(report)
    assert report.ok is False


def test_a_benign_claim_anchored_in_t0_evidence_satisfies_r3(tmp_path: Any) -> None:
    claim = _claim(
        stance="supports_benign",
        kb_refs=[],
        evidence_refs=[EvidenceRef(evidence_id="EV-001")],
    )
    update = citation_verifier(
        _state(
            verdict=_verdict(outcome="benign", claims=[claim]),
            evidence=[_evidence(tier=Tier.T0)],
        ),
        _config(tmp_path),
    )
    assert "E_STANCE" not in _codes(update["verification"])
    assert update["verification"].ok is True


def test_malicious_verdict_with_no_verified_malicious_claim_produces_e_output_schema(
    tmp_path: Any,
) -> None:
    update = citation_verifier(_state(verdict=_verdict(claims=[])), _config(tmp_path))
    report = update["verification"]
    assert "E_OUTPUT_SCHEMA" in _codes(report)
    assert report.ok is False
    assert report.fixable is True


def test_benign_verdict_with_a_high_risk_verified_malicious_claim_produces_e_output_schema(
    tmp_path: Any,
) -> None:
    malicious = _claim(claim_id="C1")  # verifies cleanly; carries ENCODED_COMMAND (high-risk)
    benign = _claim(
        claim_id="C2",
        stance="supports_benign",
        kb_refs=[],
        evidence_refs=[EvidenceRef(evidence_id="EV-001")],
        behaviors=[],
    )
    update = citation_verifier(
        _state(
            verdict=_verdict(outcome="benign", claims=[malicious, benign]),
            evidence=[_evidence(tier=Tier.T0)],
        ),
        _config(tmp_path),
    )
    report = update["verification"]
    assert "E_OUTPUT_SCHEMA" in _codes(report)
    assert report.dropped_claim_ids == []  # both claims individually verify fine
    assert report.ok is False


def test_an_action_citing_an_unverified_claim_produces_e_output_schema(tmp_path: Any) -> None:
    action = ActionRequest(
        action="isolate_host", target_handle="$H1", rationale_claim_ids=["C-missing"]
    )
    update = citation_verifier(
        _state(verdict=_verdict(claims=[_claim()], actions=[action])), _config(tmp_path)
    )
    assert "E_OUTPUT_SCHEMA" in _codes(update["verification"])


def test_a_dropped_claim_does_not_block_a_verdict_that_other_claims_still_support(
    tmp_path: Any,
) -> None:
    good = _claim(claim_id="C1")
    bad = _claim(claim_id="C2", evidence_refs=[EvidenceRef(handle="$F99")])
    update = citation_verifier(_state(verdict=_verdict(claims=[good, bad])), _config(tmp_path))
    report = update["verification"]
    assert report.dropped_claim_ids == ["C2"]
    assert "E_REF_UNKNOWN" in _codes(report)  # recorded for scoring/retry-prompt use
    assert report.ok is True  # C1 alone still supports the malicious verdict
    assert report.fixable is False
