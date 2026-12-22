"""``plan`` + ``gather`` through the real stdio servers and the Tool Broker (TASKS T6.5).

Three of the shipped playbooks, run end to end against the synthetic case in ``conftest.py``: the
``plan`` node picks the playbook by family and resolves it, then the ``gather`` node runs it through
a real ``ToolBroker`` (``siem`` and ``assets`` servers, local subprocesses, no network) and converts
the outcomes into evidence. The case carries no verified IOCs, so every family's ``intel.*`` steps
skip (``has_field``, no values); the ``ti_*`` kinds that come from an IOC lookup are covered instead
by the fake-broker unit tests in ``test_evidence_gatherer.py``. This test is about the parts that
need a real broker: the plan preceding its calls in the ledger, and each family's siem/assets steps
landing as the right evidence kinds.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from warden.agents.evidence_gatherer import gather
from warden.agents.planner import plan
from warden.governance.audit_ledger import AuditLedger
from warden.ingest.event_store import EventStore
from warden.ingest.handles import assign_handles
from warden.llm.cassette import Cassette
from warden.models.state import TriageState
from warden.paths import get_paths
from warden.tools.broker import ServerSpec, StdioTransport, ToolBroker
from warden.tools.case import scope_from_events
from warden.tools.playbooks import load_playbook_file
from warden.tools.validation import load_tool_policy

REAL = get_paths()
POLICY = load_tool_policy(REAL.config / "tool_policy.yaml")
CASE_ID = "case-1"
FAMILIES = ("powershell_execution", "generic", "persistence")
EXPECTED_KINDS = {"event_field", "process_tree", "asset", "prior_alerts"}


def _servers(data_dir: Path) -> dict[str, ServerSpec]:
    env = {"WARDEN_DATA_DIR": str(data_dir)}
    return {
        "siem": ServerSpec(args=("-m", "warden.tools.servers.siem_server"), env=env),
        "assets": ServerSpec(args=("-m", "warden.tools.servers.assets_server"), env=env),
    }


def _state(case_data_dir: Path, family: str) -> TriageState:
    store = EventStore(case_data_dir / "warden.sqlite")
    alert = store.get_alert(CASE_ID)
    assert alert is not None
    alert = alert.model_copy(update={"family": family})
    events = assign_handles(
        store.normalized_events([*alert.trigger_event_ids, *alert.context_event_ids])
    )
    handles = {field.handle: field for event in events for field in event.fields.values()}
    return {
        "case_id": CASE_ID,
        "alert": alert,
        "events": events,
        "handles": handles,
        "field_analyses": [],
    }


@pytest.mark.parametrize("family", FAMILIES)
def test_plan_then_gather_produces_the_families_evidence_kinds(
    family: str, case_data_dir: Path, tmp_path: Path
) -> None:
    loaded = load_playbook_file(REAL.config / "playbooks" / f"{family}.yaml", POLICY)
    state = _state(case_data_dir, family)
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    plan_config = {
        "configurable": {"playbooks": {family: loaded}, "policy": POLICY, "ledger": ledger}
    }

    plan_update = plan(state, plan_config)
    assert not plan_update.get("errors"), plan_update.get("errors")
    state["plan"] = plan_update["plan"]

    scope = scope_from_events(CASE_ID, state["alert"], state["events"])
    transport = StdioTransport(_servers(case_data_dir), cwd=REAL.root)
    cassette = Cassette(tmp_path / "llm.sqlite", mode="live")
    with ToolBroker(
        policy=POLICY, scope=scope, cassette=cassette, ledger=ledger, transport=transport
    ) as broker:
        gather_update = gather(state, {"configurable": {"broker": broker, "ledger": ledger}})

    assert not gather_update.get("errors"), gather_update.get("errors")
    kinds = {item.kind for item in gather_update["evidence"]}
    assert kinds == EXPECTED_KINDS

    entries = ledger.read_all()
    tool_call_indices = [i for i, e in enumerate(entries) if e.kind == "tool_call"]
    plan_index = next(i for i, e in enumerate(entries) if e.kind == "plan")
    assert tool_call_indices, "expected at least one tool_call entry"
    assert plan_index < min(tool_call_indices)
