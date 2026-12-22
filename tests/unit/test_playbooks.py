"""Playbook loading and plan resolution (TASKS T5.5, ARCHITECTURE §10.1). Test-first.

The shipped config is loaded, so these tests check what actually runs. Broken playbooks are written
into temporary folders. The case is the synthetic one from tests/conftest.py.
"""

from __future__ import annotations

import hashlib
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import pytest
import yaml
from pydantic import ValidationError

from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.config_models import PlaybookStep
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.field_analysis import ExtractedIOC
from warden.models.state import InvestigationPlan
from warden.paths import get_paths
from warden.tools.case import CaseScope, load_case_scope, scope_from_events
from warden.tools.playbooks import (
    LoadedPlaybook,
    PlaybookError,
    load_playbook_file,
    load_playbooks,
    resolve_plan,
)
from warden.tools.validation import load_tool_policy

REAL = get_paths()
POLICY = load_tool_policy(REAL.config / "tool_policy.yaml")
PLAYBOOK_DIR = REAL.config / "playbooks"
CASE_ID = "case-1"
CASE_HOST = "WS-FIN-07"
TRIGGER_GUID = "{00000000-0000-0000-0000-000000000001}"  # the ProcessGuid of the trigger, evtx:0
TRIGGER_IMAGE = "C:\\Windows\\System32\\WindowsPowerShell\\powershell.exe"  # raw T1 on the trigger
FAMILIES = {
    "powershell_execution",
    "credential_access",
    "suspicious_process_lolbin",
    "persistence",
    "web_attack",
    "auth_brute_force",
    "generic",
}
HASH = "a" * 64
PUBLIC_IP = "203.0.113.7"
INTERNAL_IP = "10.1.2.3"
DOMAIN = "updates.example.net"


def _ioc(kind: Literal["sha256", "ipv4", "domain"], value: str) -> ExtractedIOC:
    return ExtractedIOC(type=kind, value=value, source_handle="$F1")


IOCS = [
    _ioc("sha256", HASH),
    _ioc("ipv4", PUBLIC_IP),
    _ioc("ipv4", INTERNAL_IP),
    _ioc("domain", DOMAIN),
]


@pytest.fixture
def scope(case_data_dir: Path) -> CaseScope:
    return load_case_scope(EventStore(case_data_dir / "warden.sqlite"), CASE_ID)


@pytest.fixture
def trigger(case_data_dir: Path) -> list[NormalizedEvent]:
    return EventStore(case_data_dir / "warden.sqlite").normalized_events(["evtx:0"])


@pytest.fixture
def powershell() -> LoadedPlaybook:
    return load_playbooks(PLAYBOOK_DIR, POLICY)["powershell_execution"]


def _write(folder: Path, family: str, steps: list[dict[str, Any]], menu: list[str]) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    body = {"family": family, "steps": steps, "extra_query_menu": menu}
    path = folder / f"{family}.yaml"
    path.write_text(yaml.safe_dump(body, sort_keys=False), encoding="utf-8")
    return path


def _load_single(
    folder: Path, steps: list[dict[str, Any]], menu: list[str] | None = None
) -> LoadedPlaybook:
    path = _write(folder, "powershell_execution", steps, menu or [])
    return load_playbook_file(path, POLICY)


def _args_for(plan: InvestigationPlan, tool: str) -> list[dict[str, Any]]:
    return [dict(step.args) for step in plan.steps if step.tool == tool]


def _resolve(
    loaded: LoadedPlaybook,
    scope: CaseScope,
    trigger: list[NormalizedEvent],
    iocs: list[ExtractedIOC],
) -> InvestigationPlan:
    return resolve_plan(
        loaded,
        scope,
        trigger_events=trigger,
        iocs=iocs,
        internal_cidrs=POLICY.internal_cidrs,
    )


# --- loading the shipped playbooks ----------------------------------------------------------------


def test_the_shipped_playbooks_load_one_per_family() -> None:
    loaded = load_playbooks(PLAYBOOK_DIR, POLICY)
    assert set(loaded) == FAMILIES
    for family, item in loaded.items():
        assert item.playbook.family == family
        assert len(item.sha256) == 64


def test_a_missing_family_stops_the_load(tmp_path: Path) -> None:
    folder = tmp_path / "playbooks"
    shutil.copytree(PLAYBOOK_DIR, folder)
    (folder / "persistence.yaml").unlink()
    with pytest.raises(PlaybookError, match="no playbook for"):
        load_playbooks(folder, POLICY)


def test_a_file_must_name_its_own_family(tmp_path: Path) -> None:
    folder = tmp_path / "playbooks"
    shutil.copytree(PLAYBOOK_DIR, folder)
    (folder / "web_attack.yaml").write_text(
        (folder / "persistence.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    with pytest.raises(PlaybookError, match="names family"):
        load_playbooks(folder, POLICY)


# --- refusals at load time ----------------------------------------------------------------


def test_a_step_must_be_allowlisted_for_the_gather_node(tmp_path: Path) -> None:
    steps = [{"tool": "kb.search", "args": {"query": "powershell"}}]
    with pytest.raises(PlaybookError, match="not allowlisted"):
        _load_single(tmp_path, steps)


def test_an_unknown_tool_is_refused(tmp_path: Path) -> None:
    with pytest.raises(PlaybookError, match="unknown tool"):
        _load_single(tmp_path, [{"tool": "siem.delete_everything", "args": {}}])


def test_a_response_tool_is_refused_because_no_playbook_may_call_one(tmp_path: Path) -> None:
    # response.* tools exist (TASKS T5.6) but are allowlisted only for the execute node, never
    # for a playbook's gather/retrieve_kb steps: response actions are approval-gated, not planned.
    with pytest.raises(PlaybookError, match="not allowlisted"):
        _load_single(tmp_path, [{"tool": "response.isolate_host", "args": {}}])


def test_a_reference_must_fit_the_argument_it_fills(tmp_path: Path) -> None:
    steps = [{"tool": "siem.process_tree", "args": {"process": "$alert.host"}}]
    with pytest.raises(PlaybookError, match="cannot fill process"):
        _load_single(tmp_path / "a", steps)
    steps = [{"tool": "assets.lookup_host", "args": {"host": "$trigger.process"}}]
    with pytest.raises(PlaybookError, match="cannot fill host"):
        _load_single(tmp_path / "b", steps)


def test_an_ioc_reference_must_be_a_type_the_argument_accepts(tmp_path: Path) -> None:
    steps = [
        {
            "tool": "intel.virustotal_ip",
            "args": {"value": "$iocs.sha256"},
            "when": "has_field",
            "max": 3,
        }
    ]
    with pytest.raises(PlaybookError, match="cannot fill value"):
        _load_single(tmp_path, steps)


def test_case_id_is_supplied_by_the_case_not_the_playbook(tmp_path: Path) -> None:
    steps = [{"tool": "assets.lookup_host", "args": {"case_id": CASE_ID, "host": "$alert.host"}}]
    with pytest.raises(PlaybookError, match="case_id"):
        _load_single(tmp_path, steps)


def test_a_required_argument_must_be_present(tmp_path: Path) -> None:
    with pytest.raises(PlaybookError, match="missing"):
        _load_single(tmp_path, [{"tool": "siem.process_tree", "args": {}}])


def test_an_unexpected_argument_is_refused(tmp_path: Path) -> None:
    steps = [{"tool": "assets.lookup_host", "args": {"host": "$alert.host", "owner": "x"}}]
    with pytest.raises(PlaybookError, match="unexpected"):
        _load_single(tmp_path, steps)


def test_the_extra_query_menu_must_be_allowlisted(tmp_path: Path) -> None:
    steps = [{"tool": "assets.lookup_host", "args": {"host": "$alert.host"}}]
    with pytest.raises(PlaybookError, match="not allowlisted"):
        _load_single(tmp_path, steps, menu=["kb.search"])


# --- the playbook model -------------------------------------------------------------------


def test_an_unknown_reference_is_refused_by_the_model() -> None:
    with pytest.raises(ValidationError):
        PlaybookStep(tool="siem.process_tree", args={"process": "$trigger.ProcessGuid"})


def test_a_literal_that_looks_like_a_reference_is_refused_by_the_model() -> None:
    with pytest.raises(ValidationError):
        PlaybookStep(tool="kb.search", args={"query": "$secret"})


def test_an_unknown_ioc_type_is_not_a_reference() -> None:
    with pytest.raises(ValidationError):
        PlaybookStep(tool="intel.local_ti", args={"value": "$iocs.url"}, max=3, when="has_field")


def test_an_ioc_fan_out_needs_a_bound() -> None:
    with pytest.raises(ValidationError, match="needs max"):
        PlaybookStep(tool="intel.virustotal_hash", args={"value": "$iocs.sha256"})


def test_a_bound_without_a_fan_out_is_refused() -> None:
    with pytest.raises(ValidationError, match="max applies"):
        PlaybookStep(tool="siem.process_tree", args={"process": "$trigger.process"}, max=3)


def test_a_bound_is_at_most_ten() -> None:
    with pytest.raises(ValidationError):
        PlaybookStep(tool="intel.virustotal_hash", args={"value": "$iocs.sha256"}, max=11)


def test_a_step_takes_at_most_one_ioc_reference() -> None:
    with pytest.raises(ValidationError, match="at most one"):
        PlaybookStep(
            tool="intel.local_ti",
            args={"value": "$iocs.domain", "host": "$iocs.ipv4"},
            max=3,
        )


# --- resolution: handles, fan-out, bounds, skips ------------------------------------------


def test_the_plan_resolves_handles_and_keeps_typed_literals(
    powershell: LoadedPlaybook, scope: CaseScope, trigger: list[NormalizedEvent]
) -> None:
    plan = _resolve(powershell, scope, trigger, IOCS)
    process = scope.handle_for("P", TRIGGER_GUID)
    host = scope.handle_for("H", CASE_HOST)
    assert process is not None
    assert host is not None
    assert _args_for(plan, "siem.process_tree") == [{"case_id": CASE_ID, "process": process}]
    assert _args_for(plan, "siem.search_events") == [
        {"case_id": CASE_ID, "host": host, "window_minutes": 15, "event_codes": ["3", "11", "22"]}
    ]
    assert plan.family == "powershell_execution"
    assert plan.playbook_sha256 == powershell.sha256


def test_ioc_fan_out_is_sorted_unique_and_capped_with_a_note(
    powershell: LoadedPlaybook, scope: CaseScope, trigger: list[NormalizedEvent]
) -> None:
    hashes = [
        _ioc("sha256", "f" * 64),
        _ioc("sha256", "b" * 64),
        _ioc("sha256", "b" * 64),
        _ioc("sha256", "c" * 64),
        _ioc("sha256", "d" * 64),
        _ioc("sha256", "e" * 64),
    ]
    plan = _resolve(powershell, scope, trigger, hashes)
    values = [args["value"] for args in _args_for(plan, "intel.virustotal_hash")]
    assert values == ["b" * 64, "c" * 64, "d" * 64]  # sorted, unique, and the first three only
    capped = [(note.tool, note.count) for note in plan.notes if note.reason == "capped"]
    assert capped == [("intel.virustotal_hash", 2)]


def test_internal_addresses_are_dropped_from_ip_steps_and_counted(
    powershell: LoadedPlaybook, scope: CaseScope, trigger: list[NormalizedEvent]
) -> None:
    plan = _resolve(powershell, scope, trigger, IOCS)
    values = [args["value"] for args in _args_for(plan, "intel.virustotal_ip")]
    assert values == [PUBLIC_IP]
    internal = [(note.tool, note.count) for note in plan.notes if note.reason == "internal_address"]
    assert internal == [("intel.virustotal_ip", 1)]


def test_a_has_field_step_is_skipped_when_its_field_is_absent(
    powershell: LoadedPlaybook, scope: CaseScope
) -> None:
    plan = _resolve(powershell, scope, [], IOCS)
    assert _args_for(plan, "siem.process_tree") == []
    assert [(note.index, note.reason) for note in plan.notes if note.index == 0] == [
        (0, "no_field")
    ]


def test_an_always_step_with_an_unresolved_handle_stops_the_plan(
    tmp_path: Path, scope: CaseScope
) -> None:
    steps = [{"tool": "siem.process_tree", "args": {"process": "$trigger.process"}}]
    loaded = _load_single(tmp_path, steps)
    with pytest.raises(PlaybookError, match="does not resolve"):
        _resolve(loaded, scope, [], IOCS)


def test_an_ioc_step_with_no_values_is_skipped_with_a_note(
    powershell: LoadedPlaybook, scope: CaseScope, trigger: list[NormalizedEvent]
) -> None:
    plan = _resolve(powershell, scope, trigger, [])
    assert _args_for(plan, "intel.virustotal_hash") == []
    assert any(
        note.tool == "intel.virustotal_hash" and note.reason == "no_values" for note in plan.notes
    )


def test_a_step_whose_tool_is_unavailable_is_skipped_with_one_note_per_step(
    powershell: LoadedPlaybook, scope: CaseScope, trigger: list[NormalizedEvent]
) -> None:
    """Regression (2026-10-25, first real backlog run): a playbook step for a keyed provider whose
    key is not configured can only fail, and any failed call is ``needs_human`` -- so every alert
    with an IP ended there before an agent ran. A step the deployment cannot run is not planned;
    the plan says so, in a note, the same way ``no_field`` and ``no_values`` do."""
    plan = resolve_plan(
        powershell,
        scope,
        trigger_events=trigger,
        iocs=IOCS,
        internal_cidrs=POLICY.internal_cidrs,
        unavailable_tools={"intel.virustotal_ip"},
    )

    assert _args_for(plan, "intel.virustotal_ip") == []
    skipped = [(note.tool, note.count) for note in plan.notes if note.reason == "tool_unavailable"]
    assert skipped == [("intel.virustotal_ip", 0)]  # one note for the step, not one per IOC
    # the other IOC steps are untouched
    assert [args["value"] for args in _args_for(plan, "intel.virustotal_hash")] == [HASH]


def test_with_every_tool_available_the_plan_and_its_digest_are_unchanged(
    powershell: LoadedPlaybook, scope: CaseScope, trigger: list[NormalizedEvent]
) -> None:
    default = _resolve(powershell, scope, trigger, IOCS)
    explicit = resolve_plan(
        powershell,
        scope,
        trigger_events=trigger,
        iocs=IOCS,
        internal_cidrs=POLICY.internal_cidrs,
        unavailable_tools=(),
    )

    assert explicit.plan_sha256 == default.plan_sha256
    assert not [note for note in default.notes if note.reason == "tool_unavailable"]


def test_an_unavailable_tool_is_in_the_plan_digest_so_a_replay_cannot_drift(
    powershell: LoadedPlaybook, scope: CaseScope, trigger: list[NormalizedEvent]
) -> None:
    available = _resolve(powershell, scope, trigger, IOCS)
    skipped = resolve_plan(
        powershell,
        scope,
        trigger_events=trigger,
        iocs=IOCS,
        internal_cidrs=POLICY.internal_cidrs,
        unavailable_tools={"intel.virustotal_ip"},
    )

    assert skipped.plan_sha256 != available.plan_sha256


def test_the_auth_brute_force_playbook_keeps_its_local_steps_when_both_ip_lookups_are_off(
    scope: CaseScope, case_data_dir: Path
) -> None:
    """The real shape of the blocked backlog: an SSH brute force with a public source IP and no
    threat-intel keys. Only the two cloud lookups may disappear."""
    loaded = load_playbooks(PLAYBOOK_DIR, POLICY)["auth_brute_force"]
    logon = EventStore(case_data_dir / "warden.sqlite").normalized_events(["evtx:2"])
    both_off = {"intel.abuseipdb_ip", "intel.virustotal_ip"}

    plan = resolve_plan(
        loaded,
        scope,
        trigger_events=logon,
        iocs=IOCS,
        internal_cidrs=POLICY.internal_cidrs,
        unavailable_tools=both_off,
    )
    full = _resolve(loaded, scope, logon, IOCS)

    assert both_off.isdisjoint({step.tool for step in plan.steps})
    assert {step.tool for step in full.steps} - {step.tool for step in plan.steps} == both_off
    assert {step.tool for step in plan.steps} == {step.tool for step in full.steps} - both_off
    assert {n.tool for n in plan.notes if n.reason == "tool_unavailable"} == both_off


def test_a_user_reference_resolves_to_the_user_on_the_trigger_logon(
    scope: CaseScope, case_data_dir: Path
) -> None:
    loaded = load_playbooks(PLAYBOOK_DIR, POLICY)["auth_brute_force"]
    logon = EventStore(case_data_dir / "warden.sqlite").normalized_events(["evtx:2"])
    plan = _resolve(loaded, scope, logon, IOCS)
    user = scope.handle_for("U", "alice")
    host = scope.handle_for("H", CASE_HOST)
    assert user is not None
    assert host is not None
    assert _args_for(plan, "assets.lookup_user") == [{"case_id": CASE_ID, "user": user}]
    assert _args_for(plan, "siem.logon_history") == [
        {"case_id": CASE_ID, "user": user, "host": host, "window_minutes": 30}
    ]


# --- auth_brute_force against a real SSH-sourced case, not the shared Windows/EVTX fixture --------

SSH_CASE_ID = "case-ssh-1"
SSH_HOST = "web01"
SSH_IP = "203.0.113.9"
SSH_TS = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)


def _ssh_alert(trigger_id: str) -> Alert:
    return Alert(
        alert_id=SSH_CASE_ID,
        rule_id="WARDEN-CUSTOM-ssh-bruteforce",
        rule_title="SSH brute force",
        rule_level="high",
        rule_tags=["attack.credential_access", "attack.t1110"],
        family="auth_brute_force",
        host=SSH_HOST,
        first_seen=SSH_TS,
        last_seen=SSH_TS,
        trigger_event_ids=[trigger_id],
        context_event_ids=[],
    )


def _ssh_event(event_id: str, *, with_host_field: bool) -> NormalizedEvent:
    raw = f"<ssh {event_id}>".encode()
    fields = {
        "user": FieldValue(handle="$F1", path="user", value="root", tier=Tier.T2),
        "src_ip": FieldValue(handle="$F1", path="src_ip", value=SSH_IP, tier=Tier.T1),
        "auth_result": FieldValue(handle="$F1", path="auth_result", value="failure", tier=Tier.T1),
    }
    if with_host_field:
        fields["host"] = FieldValue(handle="$F1", path="host", value=SSH_HOST, tier=Tier.T0)
    return NormalizedEvent(
        event_id=event_id,
        source="ssh",
        source_file="auth.log",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=SSH_TS,
        host=SSH_HOST,
        channel=None,
        event_code=None,
        fields=fields,
    )


@pytest.fixture
def auth_brute_force() -> LoadedPlaybook:
    return load_playbooks(PLAYBOOK_DIR, POLICY)["auth_brute_force"]


def test_auth_brute_force_alert_host_resolves_against_a_real_ssh_sourced_case(
    auth_brute_force: LoadedPlaybook,
) -> None:
    # Regression: the SSH loader used to parse the syslog header's host only into RawRecord.host,
    # never into fields["host"] (ssh_loader.py), so assign_handles -- which reads only event.fields,
    # never record.host -- minted no $H handle for any SSH-sourced case, and $alert.host raised
    # PlaybookError for every real auth_brute_force alert (the user's exact reported bug).
    trigger = _ssh_event("ssh:0", with_host_field=True)
    alert = _ssh_alert(trigger.event_id)
    scope = scope_from_events(SSH_CASE_ID, alert, [trigger])
    host = scope.handle_for("H", SSH_HOST)
    assert host is not None
    plan = _resolve(auth_brute_force, scope, [trigger], [])
    # event_codes is omitted, not a hardcoded Windows logon-code filter: syslog has no event_code
    # concept, so a Windows-only filter here would silently retrieve zero evidence for SSH alerts.
    assert _args_for(plan, "siem.search_events") == [
        {"case_id": SSH_CASE_ID, "host": host, "window_minutes": 15}
    ]


def test_the_alert_host_resolves_when_no_event_field_holds_it(
    auth_brute_force: LoadedPlaybook,
) -> None:
    # An access log has no host field, so the host is known from the alert record alone.
    trigger = _ssh_event("ssh:0", with_host_field=False)
    alert = _ssh_alert(trigger.event_id)
    plan = _resolve(
        auth_brute_force, scope_from_events(SSH_CASE_ID, alert, [trigger]), [trigger], []
    )
    assert _args_for(plan, "siem.search_events") == [
        {"case_id": SSH_CASE_ID, "host": "$H1", "window_minutes": 15}
    ]
    assert SSH_HOST not in plan.model_dump_json()


def test_auth_brute_force_alert_host_raises_cleanly_when_the_alert_names_no_host(
    auth_brute_force: LoadedPlaybook,
) -> None:
    # A case with no host at all must still fail closed with a clean PlaybookError -- never a
    # crash, a skipped evidence step, or a bypassed safety gate.
    trigger = _ssh_event("ssh:0", with_host_field=False)
    alert = _ssh_alert(trigger.event_id).model_copy(update={"host": ""})
    scope = scope_from_events(SSH_CASE_ID, alert, [trigger])
    assert scope.handle_for("H", "") is None
    with pytest.raises(PlaybookError, match=r"\$alert\.host does not resolve"):
        _resolve(auth_brute_force, scope, [trigger], [])


def test_the_plan_is_the_same_whatever_the_order_of_its_inputs(
    powershell: LoadedPlaybook, scope: CaseScope, trigger: list[NormalizedEvent]
) -> None:
    forward = _resolve(powershell, scope, trigger, IOCS)
    backward = _resolve(powershell, scope, list(reversed(trigger)), list(reversed(IOCS)))
    again = _resolve(powershell, scope, trigger, IOCS)
    assert forward.plan_sha256 == backward.plan_sha256 == again.plan_sha256
    assert forward == again


def test_the_plan_holds_no_raw_case_text(
    powershell: LoadedPlaybook, scope: CaseScope, trigger: list[NormalizedEvent]
) -> None:
    dumped = _resolve(powershell, scope, trigger, IOCS).model_dump_json()
    assert TRIGGER_IMAGE not in dumped
    assert TRIGGER_GUID not in dumped
