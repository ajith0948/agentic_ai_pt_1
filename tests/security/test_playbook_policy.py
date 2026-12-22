"""Playbooks against the tool gate (TASKS T5.5, FR-TOOL-02, FR-AGT-04). Test-first.

Every call a shipped playbook plans must pass ``check_call``, the same gate every call passes. A
playbook cannot widen the gate: literals are still checked when the call is made, and no playbook
step may reach a response tool.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal

import pytest
import yaml

from warden.ingest.event_store import EventStore
from warden.models.events import NormalizedEvent
from warden.models.field_analysis import ExtractedIOC
from warden.paths import get_paths
from warden.tools.case import CaseScope, load_case_scope
from warden.tools.playbooks import load_playbook_file, load_playbooks, resolve_plan
from warden.tools.validation import RefusalReason, ToolCallRefused, check_call, load_tool_policy

REAL = get_paths()
POLICY = load_tool_policy(REAL.config / "tool_policy.yaml")
PLAYBOOK_DIR = REAL.config / "playbooks"
CASE_ID = "case-1"
CASE_RULE = "5f1d8c2e-9a4b-4c1e-8f7a-2b3c4d5e6f70"
HANDLE = re.compile(r"\$[HUPI]\d{1,6}")


def _ioc(kind: Literal["sha256", "ipv4", "domain"], value: str) -> ExtractedIOC:
    return ExtractedIOC(type=kind, value=value, source_handle="$F1")


IOCS = [
    _ioc("sha256", "a" * 64),
    _ioc("ipv4", "203.0.113.7"),
    _ioc("domain", "updates.example.net"),
]
IOC_VALUES = {ioc.value for ioc in IOCS}


@pytest.fixture
def scope(case_data_dir: Path) -> CaseScope:
    return load_case_scope(EventStore(case_data_dir / "warden.sqlite"), CASE_ID)


@pytest.fixture
def trigger(case_data_dir: Path) -> list[NormalizedEvent]:
    return EventStore(case_data_dir / "warden.sqlite").normalized_events(["evtx:0"])


def _planned_calls(
    scope: CaseScope, trigger: list[NormalizedEvent]
) -> list[tuple[str, str, dict[str, Any]]]:
    """(family, tool, arguments) for every call every shipped playbook plans for the case."""
    calls: list[tuple[str, str, dict[str, Any]]] = []
    for family, item in load_playbooks(PLAYBOOK_DIR, POLICY).items():
        plan = resolve_plan(
            item,
            scope,
            trigger_events=trigger,
            iocs=IOCS,
            internal_cidrs=POLICY.internal_cidrs,
        )
        calls.extend((family, step.tool, dict(step.args)) for step in plan.steps)
    return calls


def test_every_planned_call_of_every_shipped_playbook_passes_the_gate(
    scope: CaseScope, trigger: list[NormalizedEvent]
) -> None:
    calls = _planned_calls(scope, trigger)
    assert calls, "the shipped playbooks plan no calls for the synthetic case"
    for _family, tool, arguments in calls:
        check_call(POLICY, node="gather", tool=tool, arguments=arguments, scope=scope, iocs=IOCS)


def test_no_shipped_playbook_names_a_response_tool() -> None:
    for family, item in load_playbooks(PLAYBOOK_DIR, POLICY).items():
        tools = [step.tool for step in item.playbook.steps] + item.playbook.extra_query_menu
        assert tools, family
        assert all(not tool.startswith("response.") for tool in tools), family
        assert all(tool in POLICY.node_allowlist["gather"] for tool in tools), family


def test_every_planned_argument_is_a_handle_a_validated_ioc_or_a_typed_value(
    scope: CaseScope, trigger: list[NormalizedEvent]
) -> None:
    for family, _tool, arguments in _planned_calls(scope, trigger):
        for name, value in arguments.items():
            if isinstance(value, str) and value.startswith("$"):
                assert HANDLE.fullmatch(value), (family, name, value)
            elif isinstance(value, str):
                assert value in IOC_VALUES | {CASE_ID, CASE_RULE}, (family, name)
            elif isinstance(value, list):
                assert all(item.isdigit() for item in value), (family, name)
            else:
                assert isinstance(value, int), (family, name)


def test_every_shipped_fan_out_is_bounded_by_ten() -> None:
    for family, item in load_playbooks(PLAYBOOK_DIR, POLICY).items():
        for step in item.playbook.steps:
            fans_out = any(str(value).startswith("$iocs.") for value in step.args.values())
            if fans_out:
                assert step.max is not None, (family, step.tool)
                assert step.max <= 10, (family, step.tool)


def test_a_literal_out_of_range_is_still_refused_when_the_call_is_made(
    tmp_path: Path, scope: CaseScope, trigger: list[NormalizedEvent]
) -> None:
    # The loader does not check literal ranges. The gate does, at call time, for every call.
    body = {
        "family": "powershell_execution",
        "steps": [
            {
                "tool": "siem.search_events",
                "args": {"host": "$alert.host", "window_minutes": 5000},
            }
        ],
        "extra_query_menu": [],
    }
    path = tmp_path / "powershell_execution.yaml"
    path.write_text(yaml.safe_dump(body), encoding="utf-8")
    loaded = load_playbook_file(path, POLICY)
    plan = resolve_plan(
        loaded, scope, trigger_events=trigger, iocs=IOCS, internal_cidrs=POLICY.internal_cidrs
    )
    step = plan.steps[0]
    with pytest.raises(ToolCallRefused) as refused:
        check_call(
            POLICY,
            node="gather",
            tool=step.tool,
            arguments=dict(step.args),
            scope=scope,
            iocs=IOCS,
        )
    assert refused.value.reason is RefusalReason.BAD_ARGUMENT
