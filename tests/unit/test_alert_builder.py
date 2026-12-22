"""Alert builder: dedup, context, process trees and persistence (TASKS T1.8, FR-DET-02/03)."""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from warden.cli import app
from warden.detection.alert_builder import AlertError, build_alerts, run_detection
from warden.detection.custom_detectors import DETECTORS
from warden.governance.detection_history import DetectionHistoryStore
from warden.governance.run_history import RunHistoryStore
from warden.ingest.event_store import EventStore
from warden.models.detection import Hit
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.paths import WardenPaths, get_paths

BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
RULE = "11111111-2222-4333-8444-555555555555"
SSH_RULE = "WARDEN-CUSTOM-SSH-BRUTE-FORCE"


def _event(
    source: str,
    index: int,
    seconds: float,
    *,
    fields: dict[str, str] | None = None,
    host: str = "WS-FIN-07",
) -> NormalizedEvent:
    raw = f"<{source} {index}>".encode()
    return NormalizedEvent(
        event_id=f"{source}:{index}",
        source=source,  # type: ignore[arg-type]
        source_file=f"{source}.log",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=BASE + timedelta(seconds=seconds),
        host=host,
        channel=None,
        event_code=None,
        fields={
            path: FieldValue(handle="$F1", path=path, value=value, tier=Tier.T1)
            for path, value in (fields or {}).items()
        },
    )


def _hit(event: NormalizedEvent, *, family: str | None = "powershell_execution") -> Hit:
    return Hit(
        rule_id=RULE,
        title="Test rule",
        level="high",
        tags=["attack.execution"],
        family=family,
        event_id=event.event_id,
        host=event.host,
        source=event.source,
        ts=event.ts,
    )


@pytest.fixture
def store(tmp_path: Path) -> EventStore:
    return EventStore(tmp_path / "warden.sqlite")


def test_hits_in_one_ten_minute_bucket_fold_into_one_alert(store: EventStore) -> None:
    events = [_event("evtx", i, i) for i in range(50)]
    store.insert_events(events)
    (alert,) = build_alerts(store, [_hit(event) for event in events])
    assert len(alert.trigger_event_ids) == 50
    assert alert.first_seen == BASE
    assert alert.last_seen == BASE + timedelta(seconds=49)


def test_hits_in_different_ten_minute_buckets_make_separate_alerts(store: EventStore) -> None:
    events = [_event("evtx", 0, 0), _event("evtx", 1, 600)]  # 12:00 and 12:10 buckets
    store.insert_events(events)
    alerts = build_alerts(store, [_hit(event) for event in events])
    assert len(alerts) == 2


def test_alert_ids_are_the_same_on_every_run(store: EventStore) -> None:
    events = [_event("evtx", i, i) for i in range(3)]
    store.insert_events(events)
    hits = [_hit(event) for event in events]
    assert [a.alert_id for a in build_alerts(store, hits)] == [
        a.alert_id for a in build_alerts(store, hits)
    ]


def test_context_is_the_ten_minute_window_on_the_same_host(store: EventStore) -> None:
    trigger = _event("ssh", 0, 0, host="WS-FIN-07")
    before_edge = _event("ssh", 1, -599, host="WS-FIN-07")
    after_edge = _event("ssh", 2, 599, host="WS-FIN-07")
    outside_before = _event("ssh", 3, -601, host="WS-FIN-07")
    outside_after = _event("ssh", 4, 601, host="WS-FIN-07")
    other_host = _event("ssh", 5, 60, host="WS-HR-02")
    store.insert_events(
        [trigger, before_edge, after_edge, outside_before, outside_after, other_host]
    )
    (alert,) = build_alerts(store, [_hit(trigger)])
    assert alert.trigger_event_ids == ["ssh:0"]
    assert alert.context_event_ids == ["ssh:1", "ssh:2"]


def test_windows_context_is_the_trigger_process_tree_only(store: EventStore) -> None:
    def proc(index: int, seconds: float, guid: str | None, parent: str | None) -> NormalizedEvent:
        fields = {"EventData.ProcessGuid": guid} if guid else {}
        if parent:
            fields["EventData.ParentProcessGuid"] = parent
        return _event("evtx", index, seconds, fields=fields)

    trigger = proc(0, 0, "{G1}", "{G0}")  # the process that fired the rule
    parent = proc(1, -60, "{G0}", "{G-1}")  # its parent: part of the tree
    child = proc(2, 30, "{G2}", "{G1}")  # child of the trigger
    grandchild = proc(3, 90, "{G3}", "{G2}")  # descendant of the child
    unrelated = proc(4, 10, "{GX}", "{GY}")  # another process on the same host
    no_process = _event("evtx", 5, 20, fields={"EventData.TargetUserName": "alice"})
    store.insert_events([trigger, parent, child, grandchild, unrelated, no_process])
    (alert,) = build_alerts(store, [_hit(trigger)])
    assert alert.context_event_ids == ["evtx:1", "evtx:2", "evtx:3"]


def test_a_hit_without_a_family_is_refused_rather_than_written(store: EventStore) -> None:
    event = _event("evtx", 0, 0)
    store.insert_events([event])
    with pytest.raises(AlertError):
        build_alerts(store, [_hit(event, family=None)])


def test_alerts_round_trip_through_the_store(store: EventStore) -> None:
    events = [_event("evtx", 0, 0), _event("evtx", 1, 700)]
    store.insert_events(events)
    alerts = build_alerts(store, [_hit(event) for event in events])
    store.store_alerts(alerts)
    loaded = store.load_alerts()
    assert sorted(loaded, key=lambda a: a.alert_id) == sorted(alerts, key=lambda a: a.alert_id)


def test_re_detection_keeps_a_verdict_already_recorded(store: EventStore) -> None:
    event = _event("evtx", 0, 0)
    store.insert_events([event])
    (alert,) = build_alerts(store, [_hit(event)])
    store.store_alerts([alert])
    store.record_alert(
        alert_id=alert.alert_id,
        rule_id=alert.rule_id,
        host=alert.host,
        created=alert.first_seen,
        verdict="benign",
    )
    store.store_alerts([alert])
    verdicts = store.alert_verdicts(
        host=alert.host, rule_id=alert.rule_id, start=BASE, end=BASE + timedelta(hours=1)
    )
    assert verdicts == {"benign": 1}


def test_an_old_database_gains_the_payload_column(tmp_path: Path) -> None:
    path = tmp_path / "old.sqlite"
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TABLE alerts (alert_id TEXT PRIMARY KEY, rule_id TEXT NOT NULL,"
            " host TEXT NOT NULL, created TEXT NOT NULL, verdict TEXT)"
        )
        db.execute(
            "INSERT INTO alerts VALUES ('old', 'R', 'h', '2026-10-03T12:00:00.000000+00:00',"
            " 'benign')"
        )
    store = EventStore(path)
    event = _event("evtx", 0, 0)
    store.insert_events([event])
    (alert,) = build_alerts(store, [_hit(event)])
    store.store_alerts([alert])
    with store.connect() as db:
        columns = {row[1] for row in db.execute("PRAGMA table_info(alerts)")}
    assert "payload" in columns
    assert store.load_alerts() == [alert]


def test_threshold_triggers_fold_into_one_alert_with_every_failure(store: EventStore) -> None:
    events = [
        _event(
            "ssh",
            i,
            i * 10,
            fields={"src_ip": "203.0.113.9", "auth_result": "failure", "user": "root"},
            host="web01",
        )
        for i in range(12)
    ]
    store.insert_events(events)
    run = run_detection(store, [], families={}, detectors=DETECTORS)
    (alert,) = run.alerts
    assert alert.rule_id == SSH_RULE
    assert len(alert.trigger_event_ids) == 12
    assert run.hits == 12


def test_detect_writes_alerts_and_a_second_run_adds_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = get_paths()
    paths = WardenPaths(root=project.root, data=tmp_path / "data", approver_key_dir=tmp_path / "k")
    monkeypatch.setattr("warden.cli.get_paths", lambda: paths)
    events = [
        _event(
            "ssh",
            i,
            i * 10,
            fields={"src_ip": "203.0.113.9", "auth_result": "failure", "user": "root"},
            host="web01",
        )
        for i in range(12)
    ]
    EventStore(paths.warden_db).insert_events(events)

    first = CliRunner().invoke(app, ["detect"])
    assert first.exit_code == 0, first.output
    assert "alerts written" in first.output
    ids = sorted(alert.alert_id for alert in EventStore(paths.warden_db).load_alerts())

    second = CliRunner().invoke(app, ["detect"])
    assert second.exit_code == 0, second.output
    again = sorted(alert.alert_id for alert in EventStore(paths.warden_db).load_alerts())
    assert again == ids
    rule_ids = {alert.rule_id for alert in EventStore(paths.warden_db).load_alerts()}
    assert SSH_RULE in rule_ids
    assert "7f3c2a1e-9b4d-4e8a-8c1f-2d6b5a9e0c31" in rule_ids


def test_detect_persists_a_detection_run_record_and_a_run_history_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``warden detect`` used to print its per-rule results and discard them -- this is the fix
    for the three-method dashboard effort, confirming the real CLI command now records both a
    structured ``DetectionRunRecord`` (for the Rule Detection page's rule/category/severity/time
    breakdown) and a ``RunRecord`` (the same operational-history mechanism Experiments already
    shows for triage/ingest/ledger-verify -- previously declared but never actually used for a
    "detect" entry)."""
    project = get_paths()
    paths = WardenPaths(root=project.root, data=tmp_path / "data", approver_key_dir=tmp_path / "k")
    monkeypatch.setattr("warden.cli.get_paths", lambda: paths)
    events = [
        _event(
            "ssh",
            i,
            i * 10,
            fields={"src_ip": "203.0.113.9", "auth_result": "failure", "user": "root"},
            host="web01",
        )
        for i in range(12)
    ]
    EventStore(paths.warden_db).insert_events(events)

    result = CliRunner().invoke(app, ["detect"])
    assert result.exit_code == 0, result.output

    (detection_record,) = DetectionHistoryStore(paths.detection_runs_file).list_all()
    # Both the custom threshold detector and the custom Sigma rule fire on this event set
    # (confirmed by the pre-existing test_detect_writes_alerts_and_a_second_run_adds_none above),
    # so this is two alerts and 24 total hits (12 from each engine), not one of each.
    assert detection_record.alerts_written == 2
    assert detection_record.total_hits == 24
    assert any(r.rule_id == SSH_RULE and r.hits == 12 for r in detection_record.rule_results)

    all_runs = RunHistoryStore(paths.run_history_file).list_all()
    (run_record,) = [r for r in all_runs if r.run_type == "detect"]
    assert run_record.status == "success"
    assert run_record.command == ["uv", "run", "warden", "detect"]
    assert "alerts written" in run_record.detail
