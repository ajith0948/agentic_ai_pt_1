"""SIEM tools over the case scope: windows, handles, withheld values (TASKS T5.1). Test-first.

Expected results follow the synthetic case in ``tests/conftest.py``. The window is the case span
(12:00 to 12:02) plus or minus five minutes, so 11:55 to 12:07, on the case host.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.tools import siem_tools
from warden.tools.case import CaseScope, ToolRefusedError, load_case_scope

CASE_ID = "case-1"
CASE_HOST = "WS-FIN-07"
CASE_RULE = "5f1d8c2e-9a4b-4c1e-8f7a-2b3c4d5e6f70"


def _guid(n: int) -> str:
    return f"{{00000000-0000-0000-0000-{n:012d}}}"


def _handle(scope: CaseScope, kind: str, value: str) -> str:
    handle = scope.handle_for(kind, value)
    assert handle is not None, f"no {kind} handle for {value!r}"
    return handle


@pytest.fixture
def case(case_data_dir: Path) -> tuple[EventStore, CaseScope]:
    store = EventStore(case_data_dir / "warden.sqlite")
    return store, load_case_scope(store, CASE_ID)


def test_search_returns_the_case_host_inside_the_window(
    case: tuple[EventStore, CaseScope],
) -> None:
    store, scope = case
    result = siem_tools.search_events(
        store, scope, host=_handle(scope, "H", CASE_HOST), window_minutes=5, event_codes=None
    )
    ids = {event.event_id for event in result.events}
    # 4 is an hour out, and 5 is on another host. 3 and 6 are in the store but not in the case.
    assert ids == {"evtx:0", "evtx:1", "evtx:2", "evtx:3", "evtx:6"}
    assert result.total == 5
    assert result.truncated is False


def test_search_filters_by_event_code(case: tuple[EventStore, CaseScope]) -> None:
    store, scope = case
    result = siem_tools.search_events(
        store, scope, host=_handle(scope, "H", CASE_HOST), window_minutes=5, event_codes=["4624"]
    )
    assert [event.event_id for event in result.events] == ["evtx:2"]


def test_search_output_carries_no_raw_or_field_text(case: tuple[EventStore, CaseScope]) -> None:
    store, scope = case
    result = siem_tools.search_events(
        store, scope, host=_handle(scope, "H", CASE_HOST), window_minutes=5, event_codes=None
    )
    dumped = json.dumps(result.model_dump(mode="json"))
    assert "Event 0" not in dumped  # the raw bytes of evtx:0
    assert "powershell.exe" not in dumped  # a T1 field value


def test_search_refuses_a_window_outside_the_limits(case: tuple[EventStore, CaseScope]) -> None:
    store, scope = case
    host = _handle(scope, "H", CASE_HOST)
    with pytest.raises(ValidationError):
        siem_tools.search_events(store, scope, host=host, window_minutes=0, event_codes=None)
    with pytest.raises(ValidationError):
        siem_tools.search_events(store, scope, host=host, window_minutes=1441, event_codes=None)


def test_search_refuses_an_event_code_that_is_not_digits(
    case: tuple[EventStore, CaseScope],
) -> None:
    store, scope = case
    with pytest.raises(ValidationError):
        siem_tools.search_events(
            store,
            scope,
            host=_handle(scope, "H", CASE_HOST),
            window_minutes=5,
            event_codes=["4624 OR 1=1"],
        )


def test_search_refuses_a_user_handle_where_a_host_is_expected(
    case: tuple[EventStore, CaseScope],
) -> None:
    store, scope = case
    with pytest.raises(ToolRefusedError, match="host handle"):
        siem_tools.search_events(
            store,
            scope,
            host=_handle(scope, "U", "alice"),
            window_minutes=5,
            event_codes=None,
        )


def test_process_tree_links_children_and_withholds_values_outside_the_case(
    case: tuple[EventStore, CaseScope],
) -> None:
    store, scope = case
    result = siem_tools.process_tree(store, scope, process=_handle(scope, "P", _guid(1)))
    by_id = {process.event_id: process for process in result.processes}
    assert set(by_id) == {"evtx:0", "evtx:1", "evtx:3"}
    # evtx:3 is a child of G1, but its own GUID G3 has no handle, so it is withheld and counted.
    child = by_id["evtx:3"]
    assert child.process_handle is None
    assert child.parent_handle == _handle(scope, "P", _guid(1))
    assert child.unresolved_links == 1
    assert by_id["evtx:1"].process_handle == _handle(scope, "P", _guid(2))
    assert by_id["evtx:1"].unresolved_links == 0
    # The withheld GUID must not appear anywhere in the output.
    assert "000000000003" not in result.model_dump_json()


def test_process_tree_refuses_a_host_handle(case: tuple[EventStore, CaseScope]) -> None:
    store, scope = case
    with pytest.raises(ToolRefusedError, match="process handle"):
        siem_tools.process_tree(store, scope, process=_handle(scope, "H", CASE_HOST))


def test_prior_alerts_counts_earlier_alerts_and_never_the_case_itself(
    case: tuple[EventStore, CaseScope],
) -> None:
    store, scope = case
    result = siem_tools.prior_alerts(
        store,
        scope,
        host=_handle(scope, "H", CASE_HOST),
        rule_id=CASE_RULE,
        lookback_days=30,
    )
    # case-0 (2026-10-01) counts. case-1 is stored at the same instant as the window end, so it
    # must not be counted. Without the one-microsecond guard the total would be 2.
    assert result.verdict_counts == {"unreviewed": 1}


def test_prior_alerts_refuses_a_malformed_rule_id(case: tuple[EventStore, CaseScope]) -> None:
    store, scope = case
    with pytest.raises(ValidationError):
        siem_tools.prior_alerts(
            store,
            scope,
            host=_handle(scope, "H", CASE_HOST),
            rule_id="rule'; --",
            lookback_days=30,
        )


def test_logon_history_counts_by_type_and_outcome_for_the_case_user(
    case: tuple[EventStore, CaseScope],
) -> None:
    store, scope = case
    result = siem_tools.logon_history(
        store,
        scope,
        user=_handle(scope, "U", "alice"),
        host=_handle(scope, "H", CASE_HOST),
        window_minutes=5,
    )
    assert result.total == 1
    assert result.by_logon_type == {"3": 1}
    assert result.by_outcome == {"0x0": 1}


def test_logon_history_refuses_a_user_outside_the_case(
    case: tuple[EventStore, CaseScope],
) -> None:
    store, scope = case
    with pytest.raises(ToolRefusedError, match="does not resolve"):
        siem_tools.logon_history(
            store,
            scope,
            user="$U9",
            host=_handle(scope, "H", CASE_HOST),
            window_minutes=5,
        )


# --- real evidence retrieval for an SSH-sourced case, end to end through EventStore/LocalSiem -----

SSH_CASE_ID = "case-ssh-1"
SSH_HOST = "web01"
SSH_BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)


def _ssh_event(index: int, minutes: int, *, host: str = SSH_HOST) -> NormalizedEvent:
    raw = f"<ssh {index}>".encode()
    return NormalizedEvent(
        event_id=f"ssh:{index}",
        source="ssh",
        source_file="auth.log",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=SSH_BASE + timedelta(minutes=minutes),
        host=host,
        channel=None,
        event_code=None,
        fields={
            "host": FieldValue(handle="$F1", path="host", value=host, tier=Tier.T0),
            "user": FieldValue(handle="$F1", path="user", value="root", tier=Tier.T2),
            "src_ip": FieldValue(handle="$F1", path="src_ip", value="203.0.113.9", tier=Tier.T1),
            "auth_result": FieldValue(
                handle="$F1", path="auth_result", value="failure", tier=Tier.T1
            ),
        },
    )


@pytest.fixture
def ssh_case(tmp_path: Path) -> tuple[EventStore, CaseScope]:
    store = EventStore(tmp_path / "ssh.sqlite")
    store.insert_events(
        [
            _ssh_event(0, 0),  # inside the window, on the case host
            _ssh_event(1, 60),  # an hour out: outside any reasonable window
            _ssh_event(2, 1, host="OTHER-HOST"),  # right time, wrong host
        ]
    )
    store.store_alerts(
        [
            Alert(
                alert_id=SSH_CASE_ID,
                rule_id="WARDEN-CUSTOM-ssh-bruteforce",
                rule_title="SSH brute force",
                rule_level="high",
                rule_tags=["attack.credential_access", "attack.t1110"],
                family="auth_brute_force",
                host=SSH_HOST,
                first_seen=SSH_BASE,
                last_seen=SSH_BASE,
                trigger_event_ids=["ssh:0"],
                context_event_ids=[],
            )
        ]
    )
    return store, load_case_scope(store, SSH_CASE_ID)


def test_search_events_retrieves_real_evidence_for_an_ssh_sourced_case(
    ssh_case: tuple[EventStore, CaseScope],
) -> None:
    # End-to-end proof of the A1 fix: assign_handles now mints a $H handle for the SSH "host"
    # field (ssh_loader.py), so $alert.host resolves, and the auth_brute_force playbook's
    # siem.search_events step (event_codes omitted, not a hardcoded Windows filter) returns the
    # real matching SSH event through the genuine EventStore/LocalSiem path -- never a mock.
    store, scope = ssh_case
    result = siem_tools.search_events(
        store, scope, host=_handle(scope, "H", SSH_HOST), window_minutes=15, event_codes=None
    )
    assert [event.event_id for event in result.events] == ["ssh:0"]
    assert result.total == 1
