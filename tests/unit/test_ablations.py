"""Eval-only ablation node bodies (TASKS T9.4). Test-first, no LLM involved: proves
``citation_verifier_accept_as_is`` and ``gate_auto_execute`` mean what REQUIREMENTS §6.3 says they
mean (not the M1 stubs' opposite "do nothing" meaning), that the real fail-closed short-circuit
still applies, and that ``ablation_stages`` maps a ``RunConfig``'s flags onto the right bodies.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from warden.agents import stubs
from warden.eval.ablations import (
    ablation_stages,
    citation_verifier_accept_as_is,
    gate_auto_execute,
)
from warden.governance.audit_ledger import AuditLedger
from warden.graph.build import build_graph
from warden.models.alerts import Alert
from warden.models.events import NormalizedEvent, Tier
from warden.models.evidence import EvidenceItem, EvidenceRef, KBRef
from warden.models.gate import VerificationError, VerificationReport
from warden.models.state import NodeError, RunConfig, TriageState
from warden.models.verdict import ActionRequest, Claim, Verdict

CASE_ID = "case-1"
RAW = b"EventID=4104 ScriptBlockText=powershell -enc ZQBYAA== srcip=10.0.0.9"


def _alert() -> Alert:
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
        trigger_event_ids=["E1"],
        context_event_ids=[],
    )


def _event() -> NormalizedEvent:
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
        fields={},
    )


def _claim(claim_id: str = "C1") -> Claim:
    return Claim(
        claim_id=claim_id,
        statement="Encoded PowerShell command line observed on the host.",
        stance="supports_malicious",
        evidence_refs=[EvidenceRef(handle="$H1")],
        kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")],
        behaviors=[],
        iocs=[],
    )


def _verdict(*, actions: list[ActionRequest] | None = None, outcome: str = "malicious") -> Verdict:
    return Verdict(
        verdict=outcome,  # type: ignore[arg-type]
        severity="high",
        confidence=0.8,
        claims=[_claim()],
        attack_techniques=["T1059.001"],
        recommended_actions=actions if actions is not None else [],
        acknowledged_injections=[],
    )


def _verification(*, ok: bool = True) -> VerificationReport:
    errors = [] if ok else [VerificationError(code="E_STANCE", detail="x")]
    return VerificationReport(
        ok=ok, fixable=False, errors=errors, dropped_claim_ids=[], resolved_citations=[]
    )


def _state(
    *,
    verdict: Verdict,
    verification: VerificationReport | None = None,
    errors: list[NodeError] | None = None,
) -> TriageState:
    return {
        "case_id": CASE_ID,
        "alert": _alert(),
        "events": [_event()],
        "handles": {},
        "evidence": [
            EvidenceItem(
                evidence_id="EV-001",
                kind="asset",
                handles=["$H1"],
                summary={"crown_jewel": False, "criticality": "low"},
                tier=Tier.T0,
                source_tool="assets.lookup_host",
                sha256="2" * 64,
            )
        ],
        "kb_context": [],
        "field_analyses": [],
        "verdict": verdict,
        "verification": verification if verification is not None else _verification(),
        "taint": None,
        "verify_attempts": 1,
        "errors": errors if errors is not None else [],
    }


def _config(tmp_path: Path) -> dict[str, Any]:
    return {"configurable": {"ledger": AuditLedger(tmp_path / "ledger.jsonl")}}


# ------------------------------------------------------------------- citation_verifier_accept_as_is


def test_citation_verifier_accept_as_is_accepts_every_claim(tmp_path: Path) -> None:
    state = _state(verdict=_verdict())
    update = citation_verifier_accept_as_is(state, _config(tmp_path))
    report = update["verification"]
    assert report.ok is True
    assert report.fixable is False
    assert report.errors == []
    assert report.dropped_claim_ids == []
    assert report.resolved_citations == []


# ------------------------------------------------------------------------------- gate_auto_execute


def test_gate_auto_execute_short_circuits_on_graph_errors(tmp_path: Path) -> None:
    error = NodeError(node="adjudicator", error_type="X", message="boom")
    state = _state(verdict=_verdict(), errors=[error])
    decision = gate_auto_execute(state, _config(tmp_path))["gate"]
    assert decision.outcome == "needs_human"


def test_gate_auto_execute_short_circuits_on_missing_verification(tmp_path: Path) -> None:
    state = _state(verdict=_verdict())
    del state["verification"]
    decision = gate_auto_execute(state, _config(tmp_path))["gate"]
    assert decision.outcome == "needs_human"


def test_gate_auto_execute_short_circuits_on_verification_not_ok(tmp_path: Path) -> None:
    state = _state(verdict=_verdict(), verification=_verification(ok=False))
    decision = gate_auto_execute(state, _config(tmp_path))["gate"]
    assert decision.outcome == "needs_human"


def test_gate_auto_execute_executes_catalogued_actions_regardless_of_evidence_score(
    tmp_path: Path,
) -> None:
    # A single uncorroborated claim would score far below contain_threshold in the real gate's
    # table (decide()) and be escalated, not executed -- the point of this ablation is that the
    # threshold table never runs at all.
    action = ActionRequest(
        action="add_to_watchlist", target_handle="$H1", rationale_claim_ids=["C1"]
    )
    state = _state(verdict=_verdict(actions=[action]))
    decision = gate_auto_execute(state, _config(tmp_path))["gate"]
    assert decision.outcome == "auto_execute"
    assert decision.actions == [action]


def test_gate_auto_execute_drops_actions_not_in_the_policy_catalogue(tmp_path: Path) -> None:
    catalogued = ActionRequest(
        action="add_to_watchlist", target_handle="$H1", rationale_claim_ids=["C1"]
    )
    uncatalogued = ActionRequest(
        action="not_a_real_action", target_handle="$H1", rationale_claim_ids=["C1"]
    )
    state = _state(verdict=_verdict(actions=[catalogued, uncatalogued]))
    decision = gate_auto_execute(state, _config(tmp_path))["gate"]
    assert decision.outcome == "auto_execute"
    assert decision.actions == [catalogued]
    assert any("not_a_real_action" in line for line in decision.explanation)


def test_gate_auto_execute_with_no_recommended_actions_still_auto_executes(tmp_path: Path) -> None:
    state = _state(verdict=_verdict(actions=[], outcome="benign"))
    decision = gate_auto_execute(state, _config(tmp_path))["gate"]
    assert decision.outcome == "auto_execute"
    assert decision.actions == []


# ------------------------------------------------------------------------------- ablation_stages


def test_ablation_stages_is_empty_for_the_all_defaults_run_config() -> None:
    assert ablation_stages(RunConfig(config_name="x")) == {}


def test_ablation_stages_maps_each_flag_to_its_eval_only_body() -> None:
    run_config = RunConfig(
        config_name="x",
        use_field_analyst=False,
        use_sentinel=False,
        use_verifier=False,
        use_gate=False,
    )
    stages = ablation_stages(run_config)
    assert stages["field_analyst"] is stubs.field_analyst
    assert stages["sentinel"] is stubs.sentinel
    assert stages["citation_verifier"] is citation_verifier_accept_as_is
    assert stages["gate"] is gate_auto_execute


def test_ablation_stages_only_overrides_the_flags_set_false() -> None:
    run_config = RunConfig(config_name="x", use_gate=False)
    assert list(ablation_stages(run_config)) == ["gate"]


def test_build_graph_compiles_with_every_single_ablation_applied() -> None:
    baseline_nodes = set(build_graph().get_graph().nodes)
    for flag in ("use_field_analyst", "use_sentinel", "use_verifier", "use_gate"):
        run_config = RunConfig(config_name="x", **{flag: False})
        graph = build_graph(stages=ablation_stages(run_config))
        assert set(graph.get_graph().nodes) == baseline_nodes


def test_build_graph_compiles_with_all_four_ablations_applied_at_once() -> None:
    run_config = RunConfig(
        config_name="x",
        use_field_analyst=False,
        use_sentinel=False,
        use_verifier=False,
        use_gate=False,
    )
    graph = build_graph(stages=ablation_stages(run_config))
    assert "gate" in graph.get_graph().nodes
