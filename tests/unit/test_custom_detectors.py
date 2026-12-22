"""Threshold detectors: SSH brute force and web 4xx scans (TASKS T1.8, FR-DET-01)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

from warden.detection.custom_detectors import DETECTORS, bursting_events, run_threshold_detectors
from warden.detection.families import FAMILY_NAMES
from warden.ingest.event_store import EventStore
from warden.models.events import FieldValue, NormalizedEvent, Tier

BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
SSH_RULE = "WARDEN-CUSTOM-SSH-BRUTE-FORCE"
WEB_RULE = "WARDEN-CUSTOM-WEB-4XX-SCAN"


def _event(
    source: str, index: int, seconds: float, fields: dict[str, str], host: str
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
            for path, value in fields.items()
        },
    )


def _ssh(index: int, seconds: float, ip: str, result: str = "failure") -> NormalizedEvent:
    fields = {"user": "root", "src_ip": ip, "auth_result": result}
    return _event("ssh", index, seconds, fields, host="web01")


def _web(index: int, seconds: float, ip: str, status: int) -> NormalizedEvent:
    fields = {"c-ip": ip, "sc-status": str(status), "cs-uri-stem": "/admin"}
    return _event("apache", index, seconds, fields, host="unknown")


def _fired(tmp_path: Path, events: list[NormalizedEvent], rule_id: str) -> list[str]:
    store = EventStore(tmp_path / "s.sqlite")
    store.insert_events(events)
    results, _ = run_threshold_detectors(store)
    (result,) = [item for item in results if item.rule_id == rule_id]
    assert result.error is None, result.error
    return result.event_ids


def test_nine_failures_in_five_minutes_do_not_fire(tmp_path: Path) -> None:
    events = [_ssh(i, i * 10, "203.0.113.9") for i in range(9)]
    assert _fired(tmp_path, events, SSH_RULE) == []


def test_ten_failures_in_five_minutes_fire_and_name_every_trigger(tmp_path: Path) -> None:
    events = [_ssh(i, i * 10, "203.0.113.9") for i in range(10)]
    assert _fired(tmp_path, events, SSH_RULE) == [f"ssh:{i}" for i in range(10)]


def test_failures_spread_beyond_the_window_do_not_fire(tmp_path: Path) -> None:
    # Ten failures 40 s apart span six minutes; no five-minute window holds ten of them.
    events = [_ssh(i, i * 40, "203.0.113.9") for i in range(10)]
    assert _fired(tmp_path, events, SSH_RULE) == []


def test_failures_from_different_sources_do_not_combine(tmp_path: Path) -> None:
    events = [_ssh(i, i, "203.0.113.9") for i in range(5)]
    events += [_ssh(i + 5, i, "203.0.113.10") for i in range(5)]
    assert _fired(tmp_path, events, SSH_RULE) == []


def test_successful_logins_do_not_count_as_failures(tmp_path: Path) -> None:
    events = [_ssh(i, i, "10.0.0.7", result="success") for i in range(12)]
    assert _fired(tmp_path, events, SSH_RULE) == []


def test_invalid_user_attempts_count_as_failures(tmp_path: Path) -> None:
    events = [_ssh(i, i, "203.0.113.9", result="invalid_user") for i in range(10)]
    assert len(_fired(tmp_path, events, SSH_RULE)) == 10


def test_forty_nine_4xx_in_a_minute_do_not_fire_and_200s_never_count(tmp_path: Path) -> None:
    events = [_web(i, 0, "198.51.100.7", 404) for i in range(49)]
    events += [_web(i + 49, 0, "198.51.100.7", 200) for i in range(20)]
    assert _fired(tmp_path, events, WEB_RULE) == []


def test_fifty_4xx_in_a_minute_fire(tmp_path: Path) -> None:
    events = [_web(i, i % 60, "198.51.100.7", 404 + i % 3) for i in range(50)]
    assert len(_fired(tmp_path, events, WEB_RULE)) == 50


def test_fifty_4xx_spread_over_two_minutes_do_not_fire(tmp_path: Path) -> None:
    events = [_web(i, i * 3, "198.51.100.7", 404) for i in range(50)]
    assert _fired(tmp_path, events, WEB_RULE) == []


def test_an_event_without_its_grouping_field_is_reported_not_counted(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "s.sqlite")
    store.insert_events([_event("ssh", 0, 0, {"auth_result": "failure"}, host="web01")])
    results, hits = run_threshold_detectors(store)
    (result,) = [item for item in results if item.rule_id == SSH_RULE]
    assert result.error is not None
    assert result.hits == 0
    assert hits == []


def test_a_burst_is_inclusive_at_the_window_edge() -> None:
    events = [("a", BASE), ("b", BASE + timedelta(seconds=300))]
    assert bursting_events(events, window=timedelta(seconds=300), threshold=2) == ["a", "b"]
    assert bursting_events(events, window=timedelta(seconds=299), threshold=2) == []


def test_burst_input_order_does_not_change_the_result() -> None:
    events = [(f"e{i}", BASE + timedelta(seconds=i)) for i in range(10)]
    forward = bursting_events(events, window=timedelta(seconds=60), threshold=10)
    backward = bursting_events(list(reversed(events)), window=timedelta(seconds=60), threshold=10)
    assert forward == backward == [f"e{i}" for i in range(10)]


def test_the_shipped_detectors_use_the_spec_thresholds_and_known_families() -> None:
    by_id = {detector.rule_id: detector for detector in DETECTORS}
    assert set(by_id) == {SSH_RULE, WEB_RULE}
    assert (by_id[SSH_RULE].threshold, by_id[SSH_RULE].window_seconds) == (10, 300)
    assert (by_id[WEB_RULE].threshold, by_id[WEB_RULE].window_seconds) == (50, 60)
    assert all(detector.family in FAMILY_NAMES for detector in DETECTORS)
