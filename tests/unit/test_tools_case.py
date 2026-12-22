"""Case scope for the tool servers: per-case handles, refusals that fail closed (TASKS T5.1).

The scope must produce the same handles as ``load_case`` does, or a handle the verifier accepts
would mean something else to a tool. Every refusal is a ``ToolRefusedError``. Argument checks raise
``ValidationError``, which is a ``ValueError``.

The case constants below must match the synthetic case in ``tests/conftest.py``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from warden.ingest.event_store import EventStore
from warden.ingest.handles import assign_handles
from warden.models.alerts import Alert
from warden.tools.case import (
    CaseScope,
    ToolRefusedError,
    load_case_scope,
    resolve,
    scope_from_events,
)

CASE_ID = "case-1"
CASE_HOST = "WS-FIN-07"


def _guid(n: int) -> str:
    return f"{{00000000-0000-0000-0000-{n:012d}}}"


def _store(data_dir: Path) -> EventStore:
    return EventStore(data_dir / "warden.sqlite")


def _handle(scope: CaseScope, kind: str, value: str) -> str:
    handle = scope.handle_for(kind, value)
    assert handle is not None, f"no {kind} handle for {value!r}"
    return handle


def test_the_scope_assigns_the_same_handles_as_load_case(case_data_dir: Path) -> None:
    scope = load_case_scope(_store(case_data_dir), CASE_ID)
    # The host is the first entity in the case, by event time, so it gets $H1.
    assert _handle(scope, "H", CASE_HOST) == "$H1"
    assert _handle(scope, "U", "alice").startswith("$U")


def test_values_outside_the_case_have_no_handle(case_data_dir: Path) -> None:
    scope = load_case_scope(_store(case_data_dir), CASE_ID)
    assert scope.handle_for("U", "bob") is None  # evtx:6 is in the store, not in the case
    assert scope.handle_for("P", _guid(3)) is None  # evtx:3 is in the store, not in the case
    assert scope.handle_for("H", "OTHER-HOST") is None


def test_an_alert_host_that_no_event_holds_gets_the_next_free_handle(case_data_dir: Path) -> None:
    store = _store(case_data_dir)
    known = load_case_scope(store, CASE_ID)
    alert = known.alert.model_copy(update={"host": "web-01"})
    events = store.normalized_events([*alert.trigger_event_ids, *alert.context_event_ids])
    scope = scope_from_events(CASE_ID, alert, events)
    hosts = [handle for handle in known.values if handle.startswith("$H")]
    assert _handle(scope, "H", "web-01") == f"$H{len(hosts) + 1}"
    assert resolve(scope, f"$H{len(hosts) + 1}", "H") == "web-01"
    # Every handle the events give keeps its meaning, or an evidence reference would change.
    assert {h: scope.values[h] for h in known.values} == known.values


def test_an_alert_without_a_host_gets_no_host_handle(case_data_dir: Path) -> None:
    store = _store(case_data_dir)
    known = load_case_scope(store, CASE_ID)
    alert = known.alert.model_copy(update={"host": ""})
    scope = scope_from_events(CASE_ID, alert, [])
    assert scope.values == {}
    assert scope.handle_for("H", "") is None


def test_an_unknown_case_is_refused(case_data_dir: Path) -> None:
    with pytest.raises(ToolRefusedError, match="no case"):
        load_case_scope(_store(case_data_dir), "case-404")


def test_a_case_whose_events_are_missing_from_the_store_is_refused(case_data_dir: Path) -> None:
    store = _store(case_data_dir)
    store.store_alerts(
        [
            Alert(
                alert_id="case-broken",
                rule_id="5f1d8c2e-9a4b-4c1e-8f7a-2b3c4d5e6f70",
                rule_title="t",
                rule_level="low",
                rule_tags=[],
                family="f",
                host=CASE_HOST,
                first_seen=datetime(2026, 10, 3, 12, 0, tzinfo=UTC),
                last_seen=datetime(2026, 10, 3, 12, 0, tzinfo=UTC),
                trigger_event_ids=["evtx:99"],
                context_event_ids=[],
            )
        ]
    )
    with pytest.raises(ToolRefusedError, match="missing"):
        load_case_scope(store, "case-broken")


def test_a_case_id_with_path_characters_is_rejected(case_data_dir: Path) -> None:
    with pytest.raises(ValidationError):
        load_case_scope(_store(case_data_dir), "../etc")


def test_resolve_returns_the_value_for_a_handle_of_the_right_kind(case_data_dir: Path) -> None:
    scope = load_case_scope(_store(case_data_dir), CASE_ID)
    assert resolve(scope, _handle(scope, "H", CASE_HOST), "H") == CASE_HOST


def test_resolve_refuses_a_handle_of_the_wrong_kind(case_data_dir: Path) -> None:
    scope = load_case_scope(_store(case_data_dir), CASE_ID)
    with pytest.raises(ToolRefusedError, match="host handle"):
        resolve(scope, _handle(scope, "U", "alice"), "H")


def test_resolve_refuses_a_handle_outside_the_case(case_data_dir: Path) -> None:
    scope = load_case_scope(_store(case_data_dir), CASE_ID)
    with pytest.raises(ToolRefusedError, match="does not resolve"):
        resolve(scope, "$H9", "H")


@pytest.mark.parametrize("handle", ["H1", "$X1", "$H", "$H1 ", "$h1", "$H1; DROP"])
def test_resolve_refuses_a_malformed_handle(case_data_dir: Path, handle: str) -> None:
    scope = load_case_scope(_store(case_data_dir), CASE_ID)
    with pytest.raises(ToolRefusedError):
        resolve(scope, handle, "H")


def test_scope_from_events_matches_load_case_scope_given_the_same_events(
    case_data_dir: Path,
) -> None:
    """``planner.py``'s ``plan`` node builds a scope this way, from events already in state."""
    store = _store(case_data_dir)
    alert = store.get_alert(CASE_ID)
    assert alert is not None
    events = store.normalized_events([*alert.trigger_event_ids, *alert.context_event_ids])
    from_store = load_case_scope(store, CASE_ID)
    from_events = scope_from_events(CASE_ID, alert, events)
    assert from_events == from_store


def test_scope_from_events_is_stable_when_the_events_already_carry_handles(
    case_data_dir: Path,
) -> None:
    """Re-handling already-handled events (as ``load_case`` leaves them) changes nothing."""
    store = _store(case_data_dir)
    alert = store.get_alert(CASE_ID)
    assert alert is not None
    events = store.normalized_events([*alert.trigger_event_ids, *alert.context_event_ids])
    already_handled = assign_handles(events)
    assert scope_from_events(CASE_ID, alert, already_handled) == scope_from_events(
        CASE_ID, alert, events
    )
