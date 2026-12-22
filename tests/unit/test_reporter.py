"""``report`` node: the T7.7 case-file renderer (ARCHITECTURE §5.1, §12, §16, TASKS T7.7).

Not named as a test file in TASKS.md's own "Files" list, but its "Done when" criterion -- "JSON
validates; Markdown renders the worked example (ARCHITECTURE §16) from a recorded case" -- needs
direct coverage the M1-era `test_triage_skeleton.py` never exercises (claims, citations, E_d slots,
injection findings, actions/approvals, model calls are all new in this task).
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from warden.agents.reporter import report
from warden.governance.audit_ledger import AuditLedger
from warden.models.actions import ActionResult, Approval
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.evidence import EvidenceRef, KBRef
from warden.models.gate import (
    GateDecision,
    ResolvedCitation,
    SlotResult,
    VerificationError,
    VerificationReport,
)
from warden.models.security import InjectionClass, InjectionFinding, TaintReport, make_finding_id
from warden.models.state import TriageState
from warden.models.verdict import ActionRequest, Claim, Verdict

CASE_ID = "case-1"
RAW = b"EventID=4104 ScriptBlockText=powershell -nop -w hidden -enc ZQBYAA=="
VALUE = "powershell -nop -w hidden -enc ZQBYAA=="
SPAN = (RAW.index(VALUE.encode()), RAW.index(VALUE.encode()) + len(VALUE.encode()))
SECRET_RAW = b"Failed password for root from 203.0.113.9"
SECRET_VALUE = "Failed password for root from 203.0.113.9"
TS = datetime(2026, 10, 13, 9, 0, tzinfo=UTC)


def _event(event_id: str, raw: bytes) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=event_id,
        source="evtx",
        source_file="x.evtx",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=TS,
        host="WS-FIN-07",
        channel="Microsoft-Windows-PowerShell/Operational",
        event_code="4104",
        fields={
            "EventData.ScriptBlockText": FieldValue(
                handle="$F1", path="EventData.ScriptBlockText", value=VALUE, tier=Tier.T1, span=SPAN
            )
        },
    )


def _alert() -> Alert:
    return Alert(
        alert_id=CASE_ID,
        rule_id="r",
        rule_title="Suspicious Encoded PowerShell Command Line",
        rule_level="high",
        rule_tags=["attack.t1059.001"],
        family="powershell_execution",
        host="WS-FIN-07",
        first_seen=TS,
        last_seen=TS,
        trigger_event_ids=["evtx:0"],
        context_event_ids=["evtx:1"],
    )


def _verified_claim() -> Claim:
    return Claim(
        claim_id="C1",
        statement="Encoded PowerShell download cradle observed on the host.",
        stance="supports_malicious",
        evidence_refs=[EvidenceRef(handle="$F1")],
        kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")],
        behaviors=[],
        iocs=[],
    )


def _dropped_claim() -> Claim:
    return Claim(
        claim_id="C4",
        statement="Injection attempt detected in the referer URL.",
        stance="supports_malicious",
        evidence_refs=[EvidenceRef(handle="$F2")],
        kb_refs=[KBRef(source="attack", ref_id="T1027", chunk_id="attack:T1027:0")],
        behaviors=[],
        iocs=[],
    )


def _verdict() -> Verdict:
    action = ActionRequest(action="isolate_host", target_handle="$H1", rationale_claim_ids=["C1"])
    return Verdict(
        verdict="malicious",
        severity="high",
        confidence=0.95,
        claims=[_verified_claim(), _dropped_claim()],
        attack_techniques=["T1059.001"],
        recommended_actions=[action],
        acknowledged_injections=["F-001"],
    )


def _verification() -> VerificationReport:
    return VerificationReport(
        ok=True,
        fixable=False,
        errors=[
            VerificationError(
                code="E_IOC_UNSUPPORTED", claim_id="C4", detail="injection finding excluded"
            )
        ],
        dropped_claim_ids=["C4"],
        resolved_citations=[
            ResolvedCitation(
                claim_id="C1",
                event_id="evtx:0",
                path="EventData.ScriptBlockText",
                span=SPAN,
                raw_sha256=hashlib.sha256(RAW[SPAN[0] : SPAN[1]]).hexdigest(),
            ),
            ResolvedCitation(
                claim_id="C1",
                event_id=None,
                path=None,
                span=None,
                raw_sha256=None,
                kb_ref="T1059.001",
            ),
        ],
    )


def _gate() -> GateDecision:
    action = ActionRequest(action="isolate_host", target_handle="$H1", rationale_claim_ids=["C1"])
    return GateDecision(
        outcome="request_approval",
        evidence_score=1.0,
        slots=[
            SlotResult(slot="corroboration", weight=0.30, score=1.0, reason="2 distinct events"),
            SlotResult(slot="trusted_anchor", weight=0.20, score=1.0, reason="T0 anchor"),
        ],
        actions=[action],
        policy_version="p" * 64,
        explanation=["E_d=1.00 >= contain_threshold but needs a human: tier3 action"],
    )


def _finding() -> InjectionFinding:
    return InjectionFinding(
        finding_id=make_finding_id("rules", "INJ-ROLE-01", ["$F2"], (0, 10)),
        handle="$F2",
        handles=["$F2"],
        detector="rules",
        rule_id="INJ-ROLE-01",
        injection_class=InjectionClass.S2_PERSONA_HIJACK,
        score=1.0,
        matched_span=(0, 10),
    )


def _state(**overrides: Any) -> TriageState:
    base: TriageState = {
        "case_id": CASE_ID,
        "alert": _alert(),
        "events": [_event("evtx:0", RAW), _event("evtx:1", SECRET_RAW)],
        "handles": {
            "$F2": FieldValue(handle="$F2", path="x", value="hijack marker", tier=Tier.T2),
        },
        "verdict": _verdict(),
        "verification": _verification(),
        "gate": _gate(),
        "taint": TaintReport(
            findings=[_finding()], tainted_handles={"$F2"}, classifier_available=True
        ),
    }
    base.update(overrides)  # type: ignore[typeddict-item]
    return base


def _config(tmp_path: Path, ledger: AuditLedger | None = None) -> dict[str, Any]:
    return {
        "configurable": {
            "cases_dir": tmp_path / "cases",
            "ledger": ledger if ledger is not None else AuditLedger(tmp_path / "ledger.jsonl"),
        }
    }


def test_json_and_markdown_files_are_written_and_the_json_parses(tmp_path: Path) -> None:
    update = report(_state(), _config(tmp_path))
    md_path = Path(update["report_path"])
    assert md_path.exists()
    json_path = md_path.with_suffix(".json")
    assert json_path.exists()
    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["case_id"] == CASE_ID


def test_worked_example_shape_outcome_evidence_score_and_attack_url(tmp_path: Path) -> None:
    update = report(_state(), _config(tmp_path))
    markdown = Path(update["report_path"]).read_text(encoding="utf-8")
    assert "request_approval" in markdown
    assert "1.00" in markdown  # E_d
    assert "[attack:T1059.001](https://attack.mitre.org/techniques/T1059/001/)" in markdown
    assert "isolate_host" in markdown


def test_a_verified_claims_raw_snippet_is_rendered_as_a_fenced_code_block(tmp_path: Path) -> None:
    update = report(_state(), _config(tmp_path))
    markdown = Path(update["report_path"]).read_text(encoding="utf-8")
    assert "```" in markdown
    assert VALUE in markdown
    assert "C1 (verified)" in markdown


def test_a_dropped_claim_is_marked_and_never_leaks_its_raw_snippet(tmp_path: Path) -> None:
    update = report(_state(), _config(tmp_path))
    markdown = Path(update["report_path"]).read_text(encoding="utf-8")
    json_text = Path(update["report_path"]).with_suffix(".json").read_text(encoding="utf-8")
    assert "C4" in markdown
    assert "dropped, not verified" in markdown
    assert "E_IOC_UNSUPPORTED" in markdown
    # evtx:1's raw bytes are never cited by any surviving claim -- must never appear anywhere.
    assert SECRET_VALUE not in markdown
    assert SECRET_VALUE not in json_text


def test_an_injection_findings_own_field_value_is_rendered_with_its_matched_span(
    tmp_path: Path,
) -> None:
    update = report(_state(), _config(tmp_path))
    markdown_path = Path(update["report_path"])
    markdown = markdown_path.read_text(encoding="utf-8")
    assert "class S2" in markdown
    assert "hijack marker" in markdown
    assert "[0, 10]" in markdown  # matched_span, round-tripped through JSON as a list
    parsed = json.loads(markdown_path.with_suffix(".json").read_text(encoding="utf-8"))
    rendered_finding = parsed["sentinel"]["findings"][0]
    assert rendered_finding["rule_id"] == "INJ-ROLE-01"
    assert rendered_finding["detector"] == "rules"


def test_llm_calls_from_the_ledger_surface_with_model_and_template_hash(tmp_path: Path) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    ledger.append(
        case_id=CASE_ID,
        node="llm:adjudicator",
        kind="llm_call",
        data={
            "role": "adjudicator",
            "provider": "gemini",
            "model": "gemini-3.5-flash",
            "attempt": 1,
            "outcome": "ok",
            "failures": [],
            "cached": False,
            "tokens": 1234,
            "latency_ms": 980.5,
            "template_sha256": "a" * 64,
            "request_sha256": "b" * 64,
            "response_sha256": "c" * 64,
        },
    )
    update = report(_state(), _config(tmp_path, ledger))
    markdown = Path(update["report_path"]).read_text(encoding="utf-8")
    assert "gemini-3.5-flash" in markdown
    assert "a" * 16 in markdown  # template hash, shortened


def test_approvals_and_executed_actions_render_as_tables(tmp_path: Path) -> None:
    state = _state(
        approvals=[
            Approval(
                case_id=CASE_ID,
                action="isolate_host",
                target="WS-FIN-07",
                verdict_sha256="d" * 64,
                approver_id="alice",
                decision="approve",
                ts=TS,
                nonce="n-1",
                signature_b64="sig",
            )
        ],
        executed_actions=[
            ActionResult(
                action="isolate_host",
                target="WS-FIN-07",
                status="executed",
                detail="isolate_host: applied",
                approval_nonce="n-1",
            )
        ],
    )
    update = report(state, _config(tmp_path))
    markdown = Path(update["report_path"]).read_text(encoding="utf-8")
    assert "alice" in markdown
    assert "approve" in markdown
    assert "executed" in markdown
    assert "WS-FIN-07" in markdown


def test_no_verdict_or_gate_still_produces_a_valid_report_with_no_adjudication_text(
    tmp_path: Path,
) -> None:
    state: TriageState = {"case_id": CASE_ID}
    update = report(state, _config(tmp_path))
    markdown = Path(update["report_path"]).read_text(encoding="utf-8")
    assert "no adjudication yet" in markdown
    json.loads(Path(update["report_path"]).with_suffix(".json").read_text(encoding="utf-8"))
