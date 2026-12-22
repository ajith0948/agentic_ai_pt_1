"""``plan`` node: playbook selection and resolution (TASKS T6.5, ARCHITECTURE §10.1).

Exercised by calling the node directly (see ``agents/planner.py``'s module docstring for why it is
not yet wired into the graph). The case fixture is the one in ``tests/conftest.py``: family
``powershell_execution``, host ``WS-FIN-07``, one trigger event (``evtx:0``) that carries a process
GUID but no user name.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from warden.agents.planner import plan
from warden.governance.audit_ledger import AuditLedger
from warden.ingest.event_store import EventStore
from warden.ingest.handles import assign_handles
from warden.models.config_models import Playbook, PlaybookStep, ToolPolicyConfig
from warden.models.field_analysis import ExtractedIOC, FieldAnalysis
from warden.models.state import TriageState
from warden.tools.playbooks import DEFAULT_FAMILY, LoadedPlaybook

CASE_ID = "case-1"
POLICY = ToolPolicyConfig(
    node_allowlist={
        "gather": [
            "siem.search_events",
            "assets.lookup_host",
            "assets.lookup_user",
            "intel.virustotal_ip",
        ]
    },
    internal_cidrs=["10.0.0.0/8"],
)


def _loaded(family: str, steps: list[PlaybookStep]) -> LoadedPlaybook:
    return LoadedPlaybook(playbook=Playbook(family=family, steps=steps), sha256="0" * 64)


WEB_ATTACK = _loaded(
    "web_attack", [PlaybookStep(tool="assets.lookup_host", args={"host": "$alert.host"})]
)
GENERIC = _loaded(
    DEFAULT_FAMILY,
    [PlaybookStep(tool="siem.search_events", args={"host": "$alert.host", "window_minutes": 15})],
)
PLAYBOOKS = {"web_attack": WEB_ATTACK, DEFAULT_FAMILY: GENERIC}


def _state(
    case_data_dir: Path, *, family: str, field_analyses: list[FieldAnalysis] | None = None
) -> TriageState:
    store = EventStore(case_data_dir / "warden.sqlite")
    alert = store.get_alert(CASE_ID)
    assert alert is not None
    alert = alert.model_copy(update={"family": family})
    events = assign_handles(
        store.normalized_events([*alert.trigger_event_ids, *alert.context_event_ids])
    )
    handles = {field.handle: field for event in events for field in event.fields.values()}
    state: TriageState = {
        "case_id": CASE_ID,
        "alert": alert,
        "events": events,
        "handles": handles,
    }
    if field_analyses is not None:
        state["field_analyses"] = field_analyses
    return state


def _config(tmp_path: Path, playbooks: dict[str, LoadedPlaybook] | None = None) -> dict[str, Any]:
    return {
        "configurable": {
            "playbooks": playbooks if playbooks is not None else PLAYBOOKS,
            "policy": POLICY,
            "ledger": AuditLedger(tmp_path / "ledger.jsonl"),
        }
    }


def test_the_playbook_is_chosen_by_the_alerts_family(case_data_dir: Path, tmp_path: Path) -> None:
    state = _state(case_data_dir, family="web_attack")
    update = plan(state, _config(tmp_path))
    assert update["plan"].family == "web_attack"
    assert update["plan"].playbook_sha256 == WEB_ATTACK.sha256
    assert not update.get("errors")


def test_a_known_family_resolves_even_when_the_default_playbook_is_not_loaded(
    case_data_dir: Path, tmp_path: Path
) -> None:
    # Regression: `.get(key, default)` evaluates `default` eagerly, so it would raise here even
    # though `alert.family` itself resolves -- the lookup must stay lazy about the fallback.
    state = _state(case_data_dir, family="web_attack")
    update = plan(state, _config(tmp_path, {"web_attack": WEB_ATTACK}))
    assert update["plan"].family == "web_attack"
    assert not update.get("errors")


def test_an_unknown_family_falls_back_to_the_default_playbook(
    case_data_dir: Path, tmp_path: Path
) -> None:
    state = _state(case_data_dir, family="no_such_family")
    update = plan(state, _config(tmp_path))
    assert update["plan"].family == DEFAULT_FAMILY
    assert update["plan"].playbook_sha256 == GENERIC.sha256
    assert not update.get("errors")


def test_verified_iocs_from_field_analyses_reach_the_plan(
    case_data_dir: Path, tmp_path: Path
) -> None:
    ioc_playbook = _loaded(
        "web_attack",
        [
            PlaybookStep(
                tool="intel.virustotal_ip",
                args={"value": "$iocs.ipv4"},
                when="has_field",
                max=3,
            )
        ],
    )
    analyses = [
        FieldAnalysis(
            handle="$F1",
            content_kind="command_line",
            encodings=["none"],
            behaviors=[],
            iocs=[ExtractedIOC(type="ipv4", value="203.0.113.50", source_handle="$F1")],
            risk="medium",
        )
    ]
    state = _state(case_data_dir, family="web_attack", field_analyses=analyses)
    update = plan(state, _config(tmp_path, {"web_attack": ioc_playbook, DEFAULT_FAMILY: GENERIC}))
    assert len(update["plan"].steps) == 1
    assert update["plan"].steps[0].args == {"value": "203.0.113.50"}
    assert not update.get("errors")


def test_tools_the_run_marks_unavailable_are_left_out_of_the_plan_with_a_note(
    case_data_dir: Path, tmp_path: Path
) -> None:
    ioc_playbook = _loaded(
        "web_attack",
        [
            PlaybookStep(
                tool="intel.virustotal_ip", args={"value": "$iocs.ipv4"}, when="has_field", max=3
            ),
            PlaybookStep(tool="assets.lookup_host", args={"host": "$alert.host"}),
        ],
    )
    analyses = [
        FieldAnalysis(
            handle="$F1",
            content_kind="other",
            encodings=["none"],
            behaviors=[],
            iocs=[ExtractedIOC(type="ipv4", value="203.0.113.50", source_handle="$F1")],
            risk="low",
        )
    ]
    state = _state(case_data_dir, family="web_attack", field_analyses=analyses)
    config = _config(tmp_path, {"web_attack": ioc_playbook, DEFAULT_FAMILY: GENERIC})
    config["configurable"]["unavailable_tools"] = frozenset({"intel.virustotal_ip"})

    update = plan(state, config)

    assert [step.tool for step in update["plan"].steps] == ["assets.lookup_host"]
    assert [(n.tool, n.reason) for n in update["plan"].notes] == [
        ("intel.virustotal_ip", "tool_unavailable")
    ]
    assert not update.get("errors")


def test_without_an_unavailable_tools_entry_every_planned_tool_is_kept(
    case_data_dir: Path, tmp_path: Path
) -> None:
    # the replay and test configurations never set the key: nothing may be skipped silently
    state = _state(case_data_dir, family="web_attack")
    update = plan(state, _config(tmp_path))
    assert [step.tool for step in update["plan"].steps] == ["assets.lookup_host"]
    assert update["plan"].notes == []


def test_an_always_step_with_no_resolvable_reference_fails_closed(
    case_data_dir: Path, tmp_path: Path
) -> None:
    # $trigger.user needs EventData.TargetUserName on a trigger event; evtx:0 (the only trigger
    # event in this case) has none, so an "always" step on it cannot be planned.
    needs_user = _loaded(
        "web_attack", [PlaybookStep(tool="assets.lookup_user", args={"user": "$trigger.user"})]
    )
    state = _state(case_data_dir, family="web_attack")
    update = plan(state, _config(tmp_path, {"web_attack": needs_user, DEFAULT_FAMILY: GENERIC}))
    assert "plan" not in update
    assert update["errors"][0].node == "plan"


def test_the_plan_is_ledgered_by_the_node_wrapper(case_data_dir: Path, tmp_path: Path) -> None:
    state = _state(case_data_dir, family="web_attack")
    config = _config(tmp_path)
    plan(state, config)
    ledger: AuditLedger = config["configurable"]["ledger"]
    entries = ledger.read_all()
    assert [entry.node for entry in entries] == ["plan"]
    assert entries[0].kind == "node"
