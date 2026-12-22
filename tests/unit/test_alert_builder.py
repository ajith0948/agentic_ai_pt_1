"""Alert builder: dedup, context, process trees and persistence (TASKS T1.8, FR-DET-02/03)."""

from __future__ import annotations

import hashlib
import random
import sqlite3
import tracemalloc
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sigma.rule import SigmaRule
from typer.testing import CliRunner

from warden.canonical import sha256_hex
from warden.cli import app
from warden.detection.alert_builder import AlertError, AlertStaging, build_alerts, run_detection
from warden.detection.custom_detectors import DETECTORS, bursting_events
from warden.detection.sigma_runner import run_rules
from warden.governance.detection_history import DetectionHistoryStore
from warden.governance.run_history import RunHistoryStore
from warden.ingest.event_store import EventStore, ProjectedEvent
from warden.models.alerts import Alert
from warden.models.detection import Hit, ThresholdDetector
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


# --- Memory-bounded detection (TASKS V1.7). The reference below is the in-memory algorithm the
# streaming one replaced, written over the store's public reads. ---

SIGMA_RULE = """
title: Evil command line
id: 22222222-2222-4333-8444-555555555555
status: test
logsource:
    category: process_creation
detection:
    selection:
        CommandLine|contains: evil
    condition: selection
level: high
tags:
    - attack.execution
"""
SIGMA_WEB_RULE = """
title: Admin path
id: 33333333-2222-4333-8444-555555555555
status: test
logsource:
    category: webserver
detection:
    selection:
        cs-uri-stem|contains: /admin
    condition: selection
level: low
"""
FAMILIES = {
    "22222222-2222-4333-8444-555555555555": "powershell_execution",
    "33333333-2222-4333-8444-555555555555": "web_attack",
}
# An event can be both a counted event and the follow-up of this rule.
OVERLAP = ThresholdDetector(
    rule_id="WARDEN-CUSTOM-TEST-OVERLAP",
    title="Errors then an error",
    level="low",
    tags=[],
    family="web_attack",
    source="apache",
    where={"sc-status": ["404", "500"]},
    followed_by={"sc-status": ["500", "200"]},
    key="c-ip",
    skip_missing_key=True,
    threshold=6,
    window_seconds=45,
)


def _generated(seed: int, scale: int = 1) -> list[NormalizedEvent]:
    """Many hits per group: ties on time, window and bucket edges, missing keys, process trees."""
    rng = random.Random(seed)  # noqa: S311 -- reproducible test data, not cryptographic
    events: list[NormalizedEvent] = []

    def add(source: str, fields: dict[str, str], host: str) -> None:
        # Whole multiples of five seconds, so ties and exact window edges are common.
        seconds = rng.randrange(0, 1500 * scale, 5)
        events.append(_event(source, len(events), seconds, fields=fields, host=host))

    for _ in range(1200 * scale):
        fields = {
            "sc-status": rng.choice(["200", "404", "404", "404", "403", "500", "503"]),
            "cs-method": rng.choice(["GET", "POST"]),
            "cs-uri-stem": rng.choice(["/", "/LOGIN", "/wp-login.php", "/admin/x", "/a"]),
        }
        address = rng.choice(["198.51.100.1", "198.51.100.2", "198.51.100.3", "é", None])
        if address:
            fields["c-ip"] = address
        add("apache", fields, rng.choice(["web01", "web02", "Web01"]))
    for _ in range(300 * scale):
        fields = {
            "auth_result": rng.choice(["failure", "failure", "invalid_user", "success"]),
            "src_ip": rng.choice(["203.0.113.1", "203.0.113.2"]),
        }
        add("ssh", fields, "web01")
    for _ in range(80 * scale):
        fields = {"session_kind": "dovecot", "session_action": "auth_failure"}
        add("ssh", {**fields, "src_ip": "203.0.113.3"}, "mail01")
    for _ in range(200 * scale):
        guid = f"{{G{rng.randrange(30)}}}"
        fields = {
            "EventData.ProcessGuid": guid,
            "EventData.ParentProcessGuid": f"{{G{rng.randrange(30)}}}",
            "EventData.CommandLine": rng.choice(["evil.exe", "calc.exe", "calc.exe"]),
        }
        add("evtx", fields, "WS-FIN-07")
    return events


def _rules() -> list[SigmaRule]:
    return [SigmaRule.from_yaml(SIGMA_RULE), SigmaRule.from_yaml(SIGMA_WEB_RULE)]


def _reference_flagged(store: EventStore, detector: ThresholdDetector) -> list[str] | None:
    """Ids of a detector's hits, or None when it cannot count and reports an error."""

    def matching(where: dict[str, list[str]]) -> list[ProjectedEvent]:
        columns = [detector.key, *detector.contains]
        return store.projected_events(source=detector.source, columns=columns, where=where)

    rows = [
        row
        for row in matching(detector.where)
        if all(
            any(part.lower() in (row.values[column] or "").lower() for part in parts)
            for column, parts in detector.contains.items()
        )
    ]
    follow = matching(detector.followed_by) if detector.followed_by else []
    if not detector.skip_missing_key and any(r.values[detector.key] is None for r in rows + follow):
        return None
    window = timedelta(seconds=detector.window_seconds)
    found: dict[str, datetime] = {}
    for key in {row.values[detector.key] for row in rows} - {None}:
        members = [row for row in rows if row.values[detector.key] == key]
        if detector.followed_by:
            for last in (row for row in follow if row.values[detector.key] == key):
                before = [
                    row
                    for row in members
                    if last.event.ts - window <= row.event.ts <= last.event.ts
                ]
                if len(before) >= detector.threshold:
                    found.update((r.event.event_id, r.event.ts) for r in [*before, last])
            continue
        pairs = [(row.event.event_id, row.event.ts) for row in members]
        burst = set(bursting_events(pairs, window=window, threshold=detector.threshold))
        found.update(pair for pair in pairs if pair[0] in burst)
    return sorted(found, key=lambda event_id: (found[event_id], event_id))


def _reference(
    store: EventStore, detectors: tuple[ThresholdDetector, ...]
) -> tuple[int, list[tuple[str, int, list[str]]], list[Alert]]:
    """(hits, per-rule (rule_id, hits, event_ids), alerts) computed with everything in memory."""
    per_rule = [
        (r.rule_id, r.hits, r.event_ids) for r in run_rules(store, _rules(), families=FAMILIES)
    ]
    meta = {
        str(rule.id): (rule.title, str(rule.level), [str(t) for t in rule.tags])
        for rule in _rules()
    }
    families = dict(FAMILIES)
    for detector in detectors:
        ids = _reference_flagged(store, detector)
        per_rule.append((detector.rule_id, len(ids or []), ids or []))
        meta[detector.rule_id] = (detector.title, detector.level, list(detector.tags))
        families[detector.rule_id] = detector.family
    groups: dict[tuple[str, str, int], list[tuple[datetime, str, str]]] = {}
    for rule_id, _, ids in per_rule:
        for event in store.get_events(ids):
            key = (rule_id, event.host, int(event.ts.timestamp()) // 600)
            groups.setdefault(key, []).append((event.ts, event.event_id, event.source))
    alerts = []
    for (rule_id, host, bucket), members in groups.items():
        members.sort()
        triggers = [event_id for _, event_id, _ in members]
        rows = store.projected_events(
            columns=["ProcessGuid", "ParentProcessGuid"],
            host=host,
            start=members[0][0] - timedelta(minutes=10),
            end=members[-1][0] + timedelta(minutes=10),
        )
        tree = None
        if any(source == "evtx" for _, _, source in members):
            tree = _reference_tree(rows, set(triggers))
        start = datetime.fromtimestamp(bucket * 600, tz=UTC)
        title, level, tags = meta[rule_id]
        alerts.append(
            Alert(
                alert_id=sha256_hex(f"{rule_id}|{host}|{start.isoformat()}".encode())[:32],
                rule_id=rule_id,
                rule_title=title,
                rule_level=level,  # type: ignore[arg-type]
                rule_tags=tags,
                family=families[rule_id],
                host=host,
                first_seen=members[0][0],
                last_seen=members[-1][0],
                trigger_event_ids=triggers,
                context_event_ids=[
                    row.event.event_id
                    for row in rows
                    if row.event.event_id not in triggers
                    and (tree is None or row.values["ProcessGuid"] in tree)
                ],
            )
        )
    alerts.sort(key=lambda a: (a.first_seen, a.rule_id, a.host))
    return sum(n for _, n, _ in per_rule), per_rule, alerts


def _reference_tree(rows: list[ProjectedEvent], trigger_ids: set[str]) -> set[str]:
    parent = {
        r.values["ProcessGuid"]: r.values["ParentProcessGuid"]
        for r in rows
        if r.values["ProcessGuid"] and r.values["ParentProcessGuid"]
    }
    roots = set()
    for row in rows:
        guid = row.values["ProcessGuid"]
        if guid is None or row.event.event_id not in trigger_ids:
            continue
        seen = {guid}
        while guid in parent and parent[guid] not in seen:
            guid = parent[guid]
            seen.add(guid)
        roots.add(guid)
    children: dict[str, set[str]] = {}
    for r in rows:
        child, up = r.values["ProcessGuid"], r.values["ParentProcessGuid"]
        if child and up:
            children.setdefault(up, set()).add(child)
    tree: set[str] = set()
    stack = list(roots)
    while stack:
        guid = stack.pop()
        if guid not in tree:
            tree.add(guid)
            stack.extend(children.get(guid, ()))
    return tree


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_streamed_detection_equals_the_in_memory_result(
    store: EventStore, monkeypatch: pytest.MonkeyPatch, seed: int
) -> None:
    monkeypatch.setattr("warden.detection.alert_builder.SINK_BATCH_IDS", 200)
    store.insert_events(_generated(seed))
    detectors = (*DETECTORS, OVERLAP)
    hits, per_rule, expected = _reference(store, detectors)
    assert {a.rule_id for a in expected} == {rule_id for rule_id, n, _ in per_rule if n}
    assert len(expected) > 20
    assert max(len(a.trigger_event_ids) for a in expected) > 50

    run = run_detection(store, _rules(), families=FAMILIES, detectors=detectors)
    assert list(run.alerts) == expected
    assert run.hits == hits
    assert [(r.rule_id, r.hits, r.event_ids) for r in run.results] == per_rule

    batches: list[list[Alert]] = []
    bounded = run_detection(
        store, _rules(), families=FAMILIES, detectors=detectors, sink=batches.append
    )
    streamed = [alert for batch in batches for alert in batch]
    assert sorted(streamed, key=lambda a: (a.first_seen, a.rule_id, a.host)) == expected
    assert len(batches) > 1
    assert list(bounded.alerts) == []
    assert bounded.hits == hits
    assert [(r.rule_id, r.hits, r.event_ids) for r in bounded.results] == [
        (rule_id, n, []) for rule_id, n, _ in per_rule
    ]


def test_a_detector_that_cannot_count_still_reports_its_error_when_streamed(
    store: EventStore,
) -> None:
    events = [
        _event("ssh", i, i, fields={"src_ip": "203.0.113.9", "auth_result": "failure"})
        for i in range(12)
    ]
    events.append(_event("ssh", 99, 1, fields={"auth_result": "failure"}))
    store.insert_events(events)
    batches: list[list[Alert]] = []
    run = run_detection(store, [], families={}, detectors=DETECTORS, sink=batches.append)
    (result,) = [r for r in run.results if r.rule_id == SSH_RULE]
    assert result.error == "1 matching events have no src_ip field"
    assert (result.hits, run.hits, batches) == (0, 0, [])


def test_streamed_detection_never_loads_every_match_at_once(
    store: EventStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    store.insert_events(_generated(1))

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a whole result set was loaded")

    monkeypatch.setattr(EventStore, "projected_events", refuse)
    monkeypatch.setattr(EventStore, "get_events", refuse)
    batches: list[list[Alert]] = []
    run_detection(store, _rules(), families=FAMILIES, sink=batches.append)
    assert batches


def test_memory_does_not_grow_with_the_number_of_hits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The batch and chunk sizes are fixed bounds far above this data: shrink them to see the rest.
    monkeypatch.setattr("warden.detection.alert_builder.SINK_BATCH_IDS", 1)
    monkeypatch.setattr("warden.detection.alert_builder._SPOOL_ROWS", 100)

    def peak(scale: int) -> int:
        store = EventStore(tmp_path / f"{scale}.sqlite")
        # The same density over a longer time: more hits and alerts, no bigger alert.
        store.insert_events(_generated(1, scale))
        tracemalloc.start()
        try:
            run = run_detection(store, _rules(), families=FAMILIES, sink=lambda batch: None)
            assert run.hits > 800 * scale
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    peak(1)  # imports and caches
    assert peak(16) < 2 * peak(2)


def test_a_streamed_hit_without_a_family_is_refused_before_any_alert(store: EventStore) -> None:
    store.insert_events(_generated(1))
    batches: list[list[Alert]] = []
    with pytest.raises(AlertError):
        run_detection(store, _rules(), families={}, sink=batches.append)
    assert batches == []


def test_staged_alerts_replace_the_stored_ones_only_when_asked(store: EventStore) -> None:
    events = [_event("evtx", 0, 0), _event("evtx", 1, 700), _event("evtx", 2, 1400)]
    store.insert_events(events)
    old, *new = build_alerts(store, [_hit(event) for event in events])
    store.store_alerts([old])
    with AlertStaging() as staged:
        staged.add([new[1]])
        staged.add([new[0]])
        assert store.load_alerts() == [old]
        stored = staged.replace(store)
        assert store.load_alerts() == new
    assert (len(stored), list(stored), stored[1]) == (2, new, new[1])
    assert stored[:1] == new[:1]
