"""Event store and local SIEM adapter (TASKS T1.6, FR-ING-06). Test-first.

``events`` is the canonical store with raw bytes. ``logs`` is the wide, Sigma-shaped projection that
rules query. Column names come from field names, so they must be validated before they reach SQL.
"""

from __future__ import annotations

import hashlib
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from warden.ingest.event_store import EventStore, sigma_name
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.siem.local import LocalSiem


def _event(
    index: int,
    fields: dict[str, str],
    *,
    host: str = "WS-FIN-07",
    minutes: int = 0,
    event_code: str = "1",
) -> NormalizedEvent:
    raw = f"<Event {index}>".encode()
    ts = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC) + timedelta(minutes=minutes, seconds=index)
    return NormalizedEvent(
        event_id=f"evtx:{index}",
        source="evtx",
        source_file="fixture.evtx",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=ts,
        host=host,
        channel="Microsoft-Windows-Sysmon/Operational",
        event_code=event_code,
        fields={
            path: FieldValue(handle="$F1", path=path, value=value, tier=Tier.T1)
            for path, value in fields.items()
        },
    )


@pytest.fixture
def store(tmp_path: Path) -> EventStore:
    return EventStore(tmp_path / "warden.sqlite")


def test_insert_counts_events_and_keeps_raw_bytes_exact(store: EventStore) -> None:
    event = _event(0, {"EventData.CommandLine": "cmd.exe /c whoami"})
    store.insert_events([event])
    assert store.count() == 1
    (row,) = store.get_events([event.event_id])
    assert row.raw == event.raw
    assert row.raw_sha256 == event.raw_sha256


def test_sigma_projection_uses_leaf_names_and_keeps_webserver_names(store: EventStore) -> None:
    store.insert_events(
        [
            _event(
                0,
                {"EventData.CommandLine": "cmd", "cs-uri-query": "q=1", "EventID": "1"},
            )
        ]
    )
    columns = store.logs_columns()
    assert {"CommandLine", "cs-uri-query", "EventID"} <= columns


def test_sigma_name_strips_only_the_eventdata_prefix() -> None:
    assert sigma_name("EventData.Image") == "Image"
    assert sigma_name("cs-uri-query") == "cs-uri-query"
    assert sigma_name("EventID") == "EventID"


def test_ensure_columns_adds_a_missing_rule_field_as_null(store: EventStore) -> None:
    store.insert_events([_event(0, {"EventData.CommandLine": "cmd"})])
    store.ensure_columns(["ParentImage"])
    assert "ParentImage" in store.logs_columns()
    assert store.logs_value("evtx:0", "ParentImage") is None


@pytest.mark.parametrize("bad", ['Image"; DROP TABLE logs; --', "a b", "", "1abc"])
def test_column_names_that_could_break_sql_are_rejected(store: EventStore, bad: str) -> None:
    with pytest.raises(ValueError, match="column"):
        store.ensure_columns([bad])


def test_host_and_window_search_returns_only_matching_events(store: EventStore) -> None:
    store.insert_events(
        [
            _event(0, {"EventID": "1"}, host="WS-FIN-07", minutes=0),
            _event(1, {"EventID": "1"}, host="WS-HR-02", minutes=0),
            _event(2, {"EventID": "1"}, host="WS-FIN-07", minutes=30),
        ]
    )
    siem = LocalSiem(store)
    start = datetime(2026, 10, 3, 11, 59, tzinfo=UTC)
    end = datetime(2026, 10, 3, 12, 10, tzinfo=UTC)
    hits = siem.search_events("WS-FIN-07", start, end, event_codes=None)
    assert [hit.event_id for hit in hits] == ["evtx:0"]


def test_event_code_filter_applies_to_the_window_search(store: EventStore) -> None:
    store.insert_events(
        [
            _event(0, {"EventID": "1"}, event_code="1"),
            _event(1, {"EventID": "3"}, event_code="3"),
        ]
    )
    siem = LocalSiem(store)
    hits = siem.search_events(
        "WS-FIN-07",
        datetime(2026, 10, 3, 0, 0, tzinfo=UTC),
        datetime(2026, 10, 4, 0, 0, tzinfo=UTC),
        event_codes=["3"],
    )
    assert [hit.event_id for hit in hits] == ["evtx:1"]


def test_process_tree_returns_children_of_a_process_guid(store: EventStore) -> None:
    store.insert_events(
        [
            _event(0, {"EventData.ProcessGuid": "{parent}"}),
            _event(
                1,
                {"EventData.ProcessGuid": "{child}", "EventData.ParentProcessGuid": "{parent}"},
            ),
            _event(2, {"EventData.ProcessGuid": "{unrelated}"}),
        ]
    )
    siem = LocalSiem(store)
    tree = siem.process_tree("{parent}")
    assert {event.event_id for event in tree} == {"evtx:0", "evtx:1"}


def test_logon_history_matches_user_on_a_host(store: EventStore) -> None:
    store.insert_events(
        [
            _event(0, {"EventData.TargetUserName": "alice"}),
            _event(1, {"EventData.TargetUserName": "bob"}),
        ]
    )
    siem = LocalSiem(store)
    hits = siem.logon_history(
        "alice",
        "WS-FIN-07",
        datetime(2026, 10, 3, 0, 0, tzinfo=UTC),
        datetime(2026, 10, 4, 0, 0, tzinfo=UTC),
    )
    assert [hit.event_id for hit in hits] == ["evtx:0"]


def test_prior_alerts_counts_by_verdict_for_the_same_host_and_rule_in_the_lookback(
    store: EventStore,
) -> None:
    store.record_alert(
        alert_id="a1",
        rule_id="R1",
        host="WS-FIN-07",
        created=datetime(2026, 9, 30, tzinfo=UTC),
        verdict="benign",
    )
    store.record_alert(  # 32 days before as_of, so outside a 30-day lookback
        alert_id="a2",
        rule_id="R1",
        host="WS-FIN-07",
        created=datetime(2026, 9, 1, tzinfo=UTC),
        verdict="malicious",
    )
    store.record_alert(  # different host
        alert_id="a3",
        rule_id="R1",
        host="WS-HR-02",
        created=datetime(2026, 10, 2, tzinfo=UTC),
        verdict="benign",
    )
    store.record_alert(  # different rule
        alert_id="a4",
        rule_id="R2",
        host="WS-FIN-07",
        created=datetime(2026, 10, 2, tzinfo=UTC),
        verdict="malicious",
    )
    store.record_alert(  # not yet reviewed
        alert_id="a5",
        rule_id="R1",
        host="WS-FIN-07",
        created=datetime(2026, 10, 1, tzinfo=UTC),
        verdict=None,
    )
    siem = LocalSiem(store)
    as_of = datetime(2026, 10, 3, tzinfo=UTC)
    assert siem.prior_alerts("WS-FIN-07", "R1", 30, as_of=as_of) == {
        "benign": 1,
        "unreviewed": 1,
    }


def test_projected_events_returns_requested_values_for_filtered_events(store: EventStore) -> None:
    store.insert_events(
        [
            _event(0, {"EventID": "1", "EventData.Image": "a.exe"}, minutes=0),
            _event(1, {"EventID": "3", "EventData.Image": "b.exe"}, minutes=0),
            _event(2, {"EventID": "1", "EventData.Image": "c.exe"}, host="WS-HR-02"),
            _event(3, {"EventID": "1", "EventData.Image": "d.exe"}, minutes=30),
        ]
    )
    rows = store.projected_events(
        columns=["Image", "NeverSeen"],
        host="WS-FIN-07",
        start=datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC),
        end=datetime(2026, 10, 3, 12, 10, 0, tzinfo=UTC),
        where={"EventID": ["1"]},
    )
    assert [row.event.event_id for row in rows] == ["evtx:0"]
    assert rows[0].values == {"Image": "a.exe", "NeverSeen": None}


def test_projected_events_for_a_column_no_event_has_is_empty_not_an_error(
    store: EventStore,
) -> None:
    store.insert_events([_event(0, {"EventID": "1"})])
    assert store.projected_events(where={"NeverSeen": ["x"]}) == []


def test_projected_events_needs_both_time_bounds_or_neither(store: EventStore) -> None:
    with pytest.raises(ValueError, match="both start and end"):
        store.projected_events(start=datetime(2026, 10, 3, tzinfo=UTC))


@pytest.mark.slow
def test_host_window_query_is_under_200_ms_on_100k_events(store: EventStore) -> None:
    hosts = [f"WS-{n:03d}" for n in range(50)]
    events = [
        _event(
            i,
            {"EventID": "1", "EventData.CommandLine": f"cmd {i}"},
            host=hosts[i % 50],
            minutes=i // 50,
        )
        for i in range(100_000)
    ]
    store.insert_events(events)
    assert store.count() == 100_000
    siem = LocalSiem(store)
    started = time.perf_counter()
    hits = siem.search_events(
        "WS-007",
        datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC),
        datetime(2026, 10, 3, 12, 30, 0, tzinfo=UTC),
        event_codes=None,
    )
    elapsed = time.perf_counter() - started
    assert hits
    assert elapsed < 0.2, f"host+window query took {elapsed:.3f}s"


def _alert(alert_id: str, *, minutes: int) -> Alert:
    when = datetime(2026, 10, 3, 12, 0, tzinfo=UTC) + timedelta(minutes=minutes)
    return Alert(
        alert_id=alert_id,
        rule_id="r",
        rule_title="title",
        rule_level="medium",
        rule_tags=[],
        family="web",
        host="h1",
        first_seen=when,
        last_seen=when,
        trigger_event_ids=[f"a.log:{minutes}"],
        context_event_ids=[],
    )


def _corrupt(store: EventStore, alert_id: str) -> None:
    with store.connect() as db:
        db.execute("UPDATE alerts SET payload = '{' WHERE alert_id = ?", (alert_id,))


def test_iter_alerts_yields_in_load_order_and_skips_rows_without_a_payload(
    store: EventStore,
) -> None:
    store.store_alerts([_alert("c", minutes=1), _alert("b", minutes=2), _alert("a", minutes=2)])
    store.record_alert(alert_id="bare", rule_id="r", host="h1", created=datetime.now(UTC))

    assert [alert.alert_id for alert in store.iter_alerts()] == ["c", "a", "b"]
    assert list(store.iter_alerts()) == store.load_alerts()
    assert store.alert_ids() == ["c", "a", "b"]


def test_iter_alerts_keeps_only_the_asked_ids_in_the_same_order(store: EventStore) -> None:
    store.store_alerts([_alert(name, minutes=n) for n, name in enumerate("abcd")])

    assert [a.alert_id for a in store.iter_alerts({"d", "b", "unknown"})] == ["b", "d"]
    assert list(store.iter_alerts(set())) == []


def test_iter_alerts_reads_one_alert_at_a_time(store: EventStore) -> None:
    store.store_alerts([_alert("a", minutes=0), _alert("b", minutes=1)])
    _corrupt(store, "b")

    alerts = store.iter_alerts()

    assert next(alerts).alert_id == "a"  # the second payload has not been parsed yet
    with pytest.raises(ValueError, match="Invalid JSON"):
        next(alerts)


def test_iter_alerts_locks_nothing_between_two_alerts_and_refuses_a_vanished_one(
    store: EventStore,
) -> None:
    store.store_alerts([_alert(name, minutes=n) for n, name in enumerate("abc")])
    alerts = store.iter_alerts()
    next(alerts)

    with store.connect() as db:
        db.execute("PRAGMA busy_timeout = 0")
        db.execute("DELETE FROM alerts WHERE alert_id = 'b'")

    with pytest.raises(ValueError, match="removed"):
        next(alerts)
