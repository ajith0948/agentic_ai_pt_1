"""A playbook run through the real stdio servers and the Tool Broker (TASKS T5.5). Test-first.

The plan is ledgered before its first call. A refused step is recorded and the other steps still
run. A recorded run replays with no server started, and the plan is the same when planned again.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from warden.governance.audit_ledger import AuditLedger
from warden.ingest.event_store import EventStore
from warden.llm.cassette import Cassette
from warden.models.events import NormalizedEvent
from warden.models.field_analysis import ExtractedIOC
from warden.models.state import InvestigationPlan
from warden.paths import get_paths
from warden.tools.broker import ServerSpec, StdioTransport, ToolBroker
from warden.tools.case import CaseScope, load_case_scope
from warden.tools.playbooks import LoadedPlaybook, load_playbook_file, resolve_plan, run_plan
from warden.tools.validation import load_tool_policy

REAL = get_paths()
POLICY = load_tool_policy(REAL.config / "tool_policy.yaml")
CASE_ID = "case-1"
DOMAIN = "evil.example.net"
IOCS = [ExtractedIOC(type="domain", value=DOMAIN, source_handle="$F1")]
PLAYBOOK: dict[str, Any] = {
    "family": "powershell_execution",
    "steps": [
        {"tool": "siem.process_tree", "args": {"process": "$trigger.process"}, "when": "has_field"},
        {"tool": "siem.search_events", "args": {"host": "$alert.host", "window_minutes": 5}},
        {"tool": "assets.lookup_host", "args": {"host": "$alert.host"}},
        {
            "tool": "intel.local_ti",
            "args": {"value": "$iocs.domain"},
            "when": "has_field",
            "max": 3,
        },
        {
            "tool": "siem.prior_alerts",
            "args": {"host": "$alert.host", "rule_id": "$alert.rule_id", "lookback_days": 30},
        },
    ],
    "extra_query_menu": ["siem.logon_history"],
}
TI_FIXTURE = {"evil.example.net": {"verdict": "malicious", "score": 90}}


@pytest.fixture
def scope(case_data_dir: Path) -> CaseScope:
    return load_case_scope(EventStore(case_data_dir / "warden.sqlite"), CASE_ID)


@pytest.fixture
def trigger(case_data_dir: Path) -> list[NormalizedEvent]:
    return EventStore(case_data_dir / "warden.sqlite").normalized_events(["evtx:0"])


@pytest.fixture
def playbook(tmp_path: Path) -> LoadedPlaybook:
    path = tmp_path / "powershell_execution.yaml"
    path.write_text(yaml.safe_dump(PLAYBOOK, sort_keys=False), encoding="utf-8")
    return load_playbook_file(path, POLICY)


def _write_ti(data_dir: Path) -> None:
    (data_dir / "ti").mkdir(exist_ok=True)
    (data_dir / "ti" / "local_ti.json").write_text(json.dumps(TI_FIXTURE), encoding="utf-8")


def _servers(data_dir: Path) -> dict[str, ServerSpec]:
    env = {"WARDEN_DATA_DIR": str(data_dir)}
    return {
        "siem": ServerSpec(args=("-m", "warden.tools.servers.siem_server"), env=env),
        "assets": ServerSpec(args=("-m", "warden.tools.servers.assets_server"), env=env),
        "intel": ServerSpec(args=("-m", "warden.tools.servers.intel_server"), env=env),
    }


def _plan(
    playbook: LoadedPlaybook, scope: CaseScope, trigger: list[NormalizedEvent]
) -> InvestigationPlan:
    return resolve_plan(
        playbook,
        scope,
        trigger_events=trigger,
        iocs=IOCS,
        internal_cidrs=POLICY.internal_cidrs,
    )


def _broker(
    scope: CaseScope,
    *,
    transport: StdioTransport,
    cassette: Cassette,
    ledger: AuditLedger,
) -> ToolBroker:
    return ToolBroker(
        policy=POLICY,
        scope=scope,
        iocs=IOCS,
        cassette=cassette,
        ledger=ledger,
        transport=transport,
    )


def test_the_plan_is_ledgered_before_its_first_call_and_every_step_succeeds(
    case_data_dir: Path,
    playbook: LoadedPlaybook,
    scope: CaseScope,
    trigger: list[NormalizedEvent],
    tmp_path: Path,
) -> None:
    _write_ti(case_data_dir)
    plan = _plan(playbook, scope, trigger)
    assert len(plan.steps) == 5
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=REAL.root)
    cassette = Cassette(tmp_path / "llm.sqlite", mode="live")
    with _broker(scope, transport=transport, cassette=cassette, ledger=ledger) as broker:
        run = run_plan(plan, broker=broker, ledger=ledger, case_id=CASE_ID)

    entries = ledger.read_all()
    assert [entry.kind for entry in entries] == ["plan"] + ["tool_call"] * len(plan.steps)
    assert entries[0].data["playbook_sha256"] == playbook.sha256
    assert entries[0].data["plan_sha256"] == plan.plan_sha256
    assert [outcome.status for outcome in run.outcomes] == ["ok"] * len(plan.steps)
    assert run.needs_human is False
    assert ledger.verify().ok


def test_a_refused_step_is_recorded_and_the_other_steps_still_run(
    case_data_dir: Path,
    playbook: LoadedPlaybook,
    scope: CaseScope,
    trigger: list[NormalizedEvent],
    tmp_path: Path,
) -> None:
    # No TI fixture: the local TI step is refused by the intel server, and the rest must still run.
    plan = _plan(playbook, scope, trigger)
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=REAL.root)
    cassette = Cassette(tmp_path / "llm.sqlite", mode="live")
    with _broker(scope, transport=transport, cassette=cassette, ledger=ledger) as broker:
        run = run_plan(plan, broker=broker, ledger=ledger, case_id=CASE_ID)

    statuses = [(outcome.tool, outcome.status) for outcome in run.outcomes]
    assert statuses.count(("intel.local_ti", "refused")) == 1
    assert [status for _tool, status in statuses].count("ok") == len(plan.steps) - 1
    refused = [outcome for outcome in run.outcomes if outcome.status == "refused"]
    assert [outcome.refusal for outcome in refused] == ["server_refused"]
    assert run.needs_human is True


def test_a_recorded_run_replays_without_starting_a_server(
    case_data_dir: Path,
    playbook: LoadedPlaybook,
    scope: CaseScope,
    trigger: list[NormalizedEvent],
    tmp_path: Path,
) -> None:
    _write_ti(case_data_dir)
    path = tmp_path / "llm.sqlite"
    plan = _plan(playbook, scope, trigger)
    recorder = StdioTransport(_servers(case_data_dir), cwd=REAL.root)
    first_ledger = AuditLedger(tmp_path / "first.jsonl")
    with _broker(
        scope, transport=recorder, cassette=Cassette(path, mode="record"), ledger=first_ledger
    ) as first_broker:
        first = run_plan(plan, broker=first_broker, ledger=first_ledger, case_id=CASE_ID)

    # No servers at all: a live call would be refused with NO_SERVER, so a pass proves the replay.
    silent = StdioTransport({}, cwd=REAL.root)
    replay_ledger = AuditLedger(tmp_path / "replay.jsonl")
    with _broker(
        scope, transport=silent, cassette=Cassette(path, mode="replay"), ledger=replay_ledger
    ) as second_broker:
        replanned = _plan(playbook, scope, trigger)
        second = run_plan(replanned, broker=second_broker, ledger=replay_ledger, case_id=CASE_ID)

    assert replanned.plan_sha256 == plan.plan_sha256
    assert second.outcomes == first.outcomes
    assert second.needs_human is first.needs_human is False
    assert silent.opened == 0
    tool_calls = [entry for entry in replay_ledger.read_all() if entry.kind == "tool_call"]
    assert [entry.data["source"] for entry in tool_calls] == ["cassette"] * len(plan.steps)
