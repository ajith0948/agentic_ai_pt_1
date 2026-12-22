"""Deterministic handles (TASKS T1.5, FR-SEC-06, 🛡). Test-first.

Handles are the only way untrusted text is referred to downstream. They must be stable: the same
case gives the same handle map no matter how the events were ordered when they arrived.
"""

from __future__ import annotations

import hashlib
import random
from datetime import UTC, datetime, timedelta

from warden.ingest.handles import assign_handles
from warden.models.events import FieldValue, NormalizedEvent, Tier


def _event(
    index: int, fields: list[tuple[str, str]], *, host: str = "WS-FIN-07"
) -> NormalizedEvent:
    raw = f"record {index}".encode()
    return NormalizedEvent(
        event_id=f"evtx:{index}",
        source="evtx",
        source_file="fixture.evtx",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC) + timedelta(seconds=index),
        host=host,
        fields={
            path: FieldValue(handle="$F1", path=path, value=value, tier=Tier.T1)
            for path, value in fields
        },
    )


def _case() -> list[NormalizedEvent]:
    return [
        _event(
            0,
            [
                ("EventData.CommandLine", "cmd.exe /c whoami"),
                ("EventData.ProcessGuid", "{g-1}"),
                ("Computer", "WS-FIN-07"),
            ],
        ),
        _event(
            1,
            [
                ("EventData.CommandLine", "powershell.exe -enc AAAA"),
                ("EventData.ProcessGuid", "{g-2}"),
                ("EventData.TargetUserName", "alice"),
                ("EventData.IpAddress", "203.0.113.9"),
                ("Computer", "WS-FIN-07"),
            ],
        ),
    ]


def _map(events: list[NormalizedEvent]) -> dict[str, dict[str, str]]:
    return {e.event_id: {path: f.handle for path, f in e.fields.items()} for e in events}


def test_shuffled_input_gives_the_identical_handle_map() -> None:
    events = _case()
    shuffled = list(events)
    random.Random(20261003).shuffle(shuffled)
    assert _map(assign_handles(events)) == _map(assign_handles(shuffled))


def test_the_same_host_is_one_entity_with_one_handle_across_events() -> None:
    handled = assign_handles(_case())
    hosts = {e.fields["Computer"].handle for e in handled}
    assert hosts == {"$H1"}


def test_field_handles_are_unique_per_field_instance() -> None:
    handled = assign_handles(_case())
    field_handles = [
        f.handle for e in handled for f in e.fields.values() if f.handle.startswith("$F")
    ]
    assert len(field_handles) == len(set(field_handles))
    assert field_handles[0] == "$F1"


def test_process_user_and_ip_fields_get_their_own_handle_kinds() -> None:
    handled = {e.event_id: e for e in assign_handles(_case())}
    second = handled["evtx:1"]
    assert second.fields["EventData.ProcessGuid"].handle.startswith("$P")
    assert second.fields["EventData.TargetUserName"].handle.startswith("$U")
    assert second.fields["EventData.IpAddress"].handle.startswith("$I")
    assert second.fields["EventData.CommandLine"].handle.startswith("$F")


def test_sudo_and_session_users_are_the_same_entity_as_login_users() -> None:
    events = [
        _event(0, [("user", "alice")]),
        _event(1, [("actor_user", "alice"), ("target_user", "root")]),
    ]
    login, sudo = assign_handles(events)
    assert login.fields["user"].handle == sudo.fields["actor_user"].handle == "$U1"
    assert sudo.fields["target_user"].handle == "$U2"


def test_handles_are_assigned_in_time_order() -> None:
    handled = assign_handles(_case())
    first_event = next(e for e in handled if e.event_id == "evtx:0")
    assert first_event.fields["EventData.CommandLine"].handle == "$F1"
