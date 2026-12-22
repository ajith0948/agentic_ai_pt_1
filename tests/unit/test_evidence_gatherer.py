"""``gather`` node: turning tool-call outcomes into evidence (TASKS T6.5, ARCHITECTURE §10.1, §14).

The pure helpers (``step_provenance``, ``kind_for``, ``evidence_for``) are tested directly, then
the node itself against a fake broker that plays back scripted outcomes in step order -- the same
shape ``tools.playbooks.run_plan`` already drives a real ``ToolBroker`` through.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from warden.agents.evidence_gatherer import evidence_for, gather, kind_for, step_provenance
from warden.governance.audit_ledger import AuditLedger
from warden.models.events import FieldValue, Tier
from warden.models.field_analysis import ExtractedIOC
from warden.models.state import InvestigationPlan, PlannedStep, StepOutcome, TriageState
from warden.models.tools import AssetRecord, SearchEventsResult
from warden.tools.validation import RefusalReason, ToolCallRefused

CASE_ID = "case-1"
_WINDOW_START = datetime(2026, 10, 3, 11, 55, tzinfo=UTC)
_WINDOW_END = datetime(2026, 10, 3, 12, 5, tzinfo=UTC)


def _field(handle: str, tier: Tier) -> FieldValue:
    return FieldValue(handle=handle, path=f"p.{handle}", value="v", tier=tier)


HANDLE_TIERS: dict[str, Tier] = {"$H1": Tier.T0, "$U1": Tier.T1, "$F9": Tier.T2}
IOCS_BY_VALUE: dict[str, ExtractedIOC] = {
    "203.0.113.50": ExtractedIOC(type="ipv4", value="203.0.113.50", source_handle="$F9"),
    "evil.example.net": ExtractedIOC(type="domain", value="evil.example.net", source_handle="$U1"),
}


def _step(tool: str, args: dict[str, Any], **kw: Any) -> PlannedStep:
    return PlannedStep(tool=tool, args=args, **kw)


class _FakeBroker:
    """Plays back one scripted outcome per call, in the order ``run_plan`` makes them."""

    def __init__(self, replies: list[BaseModel | ToolCallRefused]) -> None:
        self._replies = replies
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def call(self, node: str, tool: str, arguments: Mapping[str, Any]) -> BaseModel:
        reply = self._replies[len(self.calls)]
        self.calls.append((node, tool, dict(arguments)))
        if isinstance(reply, ToolCallRefused):
            raise reply
        return reply


# --------------------------------------------------------------------------- step_provenance


def test_a_handle_argument_contributes_its_own_tier() -> None:
    step = _step("assets.lookup_host", {"case_id": CASE_ID, "host": "$H1"})
    handles, tier = step_provenance(step, HANDLE_TIERS, IOCS_BY_VALUE)
    assert handles == ["$H1"]
    assert tier is Tier.T0


def test_a_handle_the_case_fields_do_not_hold_is_never_trusted() -> None:
    # The alert's own host can have a handle that no event field carries (``scope_from_events``).
    step = _step("assets.lookup_host", {"case_id": CASE_ID, "host": "$H7"})
    assert step_provenance(step, HANDLE_TIERS, IOCS_BY_VALUE) == ([], Tier.T2)


def test_an_ioc_argument_contributes_its_source_handles_tier() -> None:
    step = _step("intel.virustotal_ip", {"value": "203.0.113.50"})
    handles, tier = step_provenance(step, HANDLE_TIERS, IOCS_BY_VALUE)
    assert handles == ["$F9"]
    assert tier is Tier.T2  # the IOC's source handle, $F9, is T2


def test_the_tier_is_the_worst_of_every_input_not_the_best() -> None:
    step = _step(
        "siem.logon_history",
        {"case_id": CASE_ID, "user": "$U1", "host": "$H1", "window_minutes": 30},
    )
    handles, tier = step_provenance(step, HANDLE_TIERS, IOCS_BY_VALUE)
    assert handles == ["$H1", "$U1"]
    assert tier is Tier.T1  # max(T0, T1), never T0


def test_literal_arguments_contribute_no_tier() -> None:
    step = _step(
        "siem.prior_alerts",
        {"case_id": CASE_ID, "host": "$H1", "rule_id": "some-rule", "lookback_days": 30},
    )
    handles, tier = step_provenance(step, HANDLE_TIERS, IOCS_BY_VALUE)
    assert handles == ["$H1"]
    assert tier is Tier.T0  # rule_id and lookback_days are trusted literals, not handles


def test_an_unknown_source_handle_fails_closed_to_t2() -> None:
    orphan = {"x": ExtractedIOC(type="domain", value="x", source_handle="$F404")}
    step = _step("intel.virustotal_domain", {"value": "x"})
    _handles, tier = step_provenance(step, HANDLE_TIERS, orphan)
    assert tier is Tier.T2


# --------------------------------------------------------------------------- kind_for


@pytest.mark.parametrize(
    ("tool", "kind"),
    [
        ("siem.search_events", "event_field"),
        ("siem.process_tree", "process_tree"),
        ("siem.prior_alerts", "prior_alerts"),
        ("siem.logon_history", "logon_history"),
        ("assets.lookup_host", "asset"),
        ("assets.lookup_user", "asset"),
    ],
)
def test_siem_and_assets_kind_follows_the_tool(tool: str, kind: str) -> None:
    assert kind_for(tool, _step(tool, {}), IOCS_BY_VALUE) == kind


@pytest.mark.parametrize(
    ("tool", "value", "kind"),
    [
        ("intel.virustotal_ip", "203.0.113.50", "ti_ip"),
        ("intel.local_ti", "203.0.113.50", "ti_ip"),
        ("intel.virustotal_domain", "evil.example.net", "ti_domain"),
        ("intel.local_ti", "evil.example.net", "ti_domain"),
    ],
)
def test_intel_kind_follows_the_iocs_own_type_not_the_tool(
    tool: str, value: str, kind: str
) -> None:
    assert kind_for(tool, _step(tool, {"value": value}), IOCS_BY_VALUE) == kind


def test_an_intel_call_whose_value_is_not_a_known_ioc_has_no_kind() -> None:
    with pytest.raises(ValueError, match="no evidence kind"):
        kind_for("intel.local_ti", _step("intel.local_ti", {"value": "unknown"}), IOCS_BY_VALUE)


# --------------------------------------------------------------------------- evidence_for

HANDLES: dict[str, FieldValue] = {
    "$H1": _field("$H1", Tier.T0),
    "$U1": _field("$U1", Tier.T1),
    "$F9": _field("$F9", Tier.T2),
}


def test_an_ok_outcome_becomes_evidence_with_the_tools_kind_and_a_summary_digest() -> None:
    step = _step("assets.lookup_host", {"case_id": CASE_ID, "host": "$H1"})
    result = AssetRecord(
        handle="$H1",
        kind="host",
        found=True,
        name=None,
        role=None,
        criticality="unknown",
        owner=None,
        crown_jewel=False,
    )
    outcome = StepOutcome(index=0, tool="assets.lookup_host", status="ok", result=result)
    item = evidence_for(0, outcome, step, HANDLES, IOCS_BY_VALUE)
    assert item.evidence_id == "EV-001"
    assert item.kind == "asset"
    assert item.handles == ["$H1"]
    assert item.tier is Tier.T0
    assert item.source_tool == "assets.lookup_host"
    assert item.summary == result.model_dump(mode="json")
    assert len(item.sha256) == 64


def test_a_refused_outcome_becomes_unavailable_evidence_not_a_dropped_step() -> None:
    step = _step("intel.virustotal_ip", {"value": "203.0.113.50"})
    outcome = StepOutcome(
        index=2, tool="intel.virustotal_ip", status="refused", refusal="server_refused"
    )
    item = evidence_for(2, outcome, step, HANDLES, IOCS_BY_VALUE)
    assert item.evidence_id == "EV-003"
    assert item.kind == "unavailable"
    assert item.handles == ["$F9"]  # the IOC's source handle, even though the call never ran
    assert item.tier is Tier.T2
    assert item.summary == {"tool": "intel.virustotal_ip", "refusal": "server_refused"}


# --------------------------------------------------------------------------- gather() the node


def _plan(steps: list[PlannedStep]) -> InvestigationPlan:
    return InvestigationPlan(
        family="web_attack", playbook_sha256="0" * 64, steps=steps, plan_sha256="1" * 64
    )


def _search_result() -> SearchEventsResult:
    return SearchEventsResult(
        host_handle="$H1",
        window_start=_WINDOW_START,
        window_end=_WINDOW_END,
        events=[],
        total=0,
        truncated=False,
    )


def test_gather_converts_every_outcome_and_flags_needs_human_on_any_refusal(
    tmp_path: Path,
) -> None:
    steps = [
        _step("siem.search_events", {"case_id": CASE_ID, "host": "$H1", "window_minutes": 10}),
        _step("intel.virustotal_ip", {"value": "203.0.113.50"}),
    ]
    broker = _FakeBroker(
        [
            _search_result(),
            ToolCallRefused(RefusalReason.SERVER_ERROR, "boom"),
        ]
    )
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    state: TriageState = {
        "case_id": CASE_ID,
        "plan": _plan(steps),
        "handles": HANDLES,
        "field_analyses": [],
    }
    config = {"configurable": {"broker": broker, "ledger": ledger}}

    update = gather(state, config)

    evidence = update["evidence"]
    assert [item.kind for item in evidence] == ["event_field", "unavailable"]
    assert [item.evidence_id for item in evidence] == ["EV-001", "EV-002"]
    assert update["errors"][0].node == "gather"
    assert "intel.virustotal_ip" in update["errors"][0].message

    # The fake broker does not ledger its own calls (the real ToolBroker does; that ordering --
    # "plan" before any "tool_call" -- is covered with a real broker in the stdio integration test).
    # Here it is enough that `run_plan`'s own "plan" entry still lands before the node wrapper's.
    kinds = [entry.kind for entry in ledger.read_all()]
    assert kinds == ["plan", "node"]


def test_gather_with_no_refusals_sets_no_errors(tmp_path: Path) -> None:
    steps = [_step("siem.search_events", {"case_id": CASE_ID, "host": "$H1", "window_minutes": 10})]
    broker = _FakeBroker([_search_result()])
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    state: TriageState = {
        "case_id": CASE_ID,
        "plan": _plan(steps),
        "handles": HANDLES,
        "field_analyses": [],
    }
    update = gather(state, {"configurable": {"broker": broker, "ledger": ledger}})
    assert not update.get("errors")
    assert len(update["evidence"]) == 1
