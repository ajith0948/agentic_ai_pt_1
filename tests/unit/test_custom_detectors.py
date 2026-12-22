"""Threshold detectors and the custom single-event rules (TASKS T1.8, V1.5, FR-DET-01)."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from warden.detection.custom_detectors import DETECTORS, bursting_events, run_threshold_detectors
from warden.detection.families import FAMILY_NAMES
from warden.detection.sigma_runner import load_rules, run_rules
from warden.ingest.event_store import EventStore
from warden.models.detection import Hit
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.paths import get_paths

BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
SSH_RULE = "WARDEN-CUSTOM-SSH-BRUTE-FORCE"
WEB_RULE = "WARDEN-CUSTOM-WEB-4XX-SCAN"
ERROR_RULE = "WARDEN-CUSTOM-WEB-5XX-BURST"
LOGIN_RULE = "WARDEN-CUSTOM-WEB-LOGIN-POST-BURST"
MAIL_RULE = "WARDEN-CUSTOM-MAIL-LOGIN-FAILURES"
AFTER_RULE = "WARDEN-CUSTOM-SSH-SUCCESS-AFTER-FAILURES"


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
    tmp_path.mkdir(exist_ok=True)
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
    assert set(by_id) == {SSH_RULE, WEB_RULE, ERROR_RULE, LOGIN_RULE, MAIL_RULE, AFTER_RULE}
    assert (by_id[SSH_RULE].threshold, by_id[SSH_RULE].window_seconds) == (10, 300)
    assert (by_id[WEB_RULE].threshold, by_id[WEB_RULE].window_seconds) == (50, 60)
    assert (by_id[ERROR_RULE].threshold, by_id[ERROR_RULE].window_seconds) == (14, 120)
    assert (by_id[LOGIN_RULE].threshold, by_id[LOGIN_RULE].window_seconds) == (8, 30)
    assert (by_id[MAIL_RULE].threshold, by_id[MAIL_RULE].window_seconds) == (8, 180)
    assert (by_id[AFTER_RULE].threshold, by_id[AFTER_RULE].window_seconds) == (5, 240)
    assert all(detector.family in FAMILY_NAMES for detector in DETECTORS)


def _errors(count: int, status: int = 500, step: float = 1) -> list[NormalizedEvent]:
    return [_web(i, i * step, "198.51.100.7", status) for i in range(count)]


def test_fourteen_5xx_in_two_minutes_fire_and_thirteen_do_not(tmp_path: Path) -> None:
    assert len(_fired(tmp_path, _errors(14, 503), ERROR_RULE)) == 14
    assert _fired(tmp_path / "below", _errors(13), ERROR_RULE) == []


def test_4xx_responses_are_not_server_errors(tmp_path: Path) -> None:
    assert _fired(tmp_path, _errors(14, 404), ERROR_RULE) == []


def _post(index: int, seconds: float, stem: str, method: str = "POST") -> NormalizedEvent:
    fields = {"c-ip": "198.51.100.7", "cs-method": method, "cs-uri-stem": stem, "sc-status": "200"}
    return _event("apache", index, seconds, fields, host="unknown")


def test_eight_login_posts_in_thirty_seconds_fire_and_seven_do_not(tmp_path: Path) -> None:
    events = [_post(i, i, "/app/Login.php") for i in range(8)]
    assert len(_fired(tmp_path, events, LOGIN_RULE)) == 8
    assert _fired(tmp_path / "below", events[:7], LOGIN_RULE) == []


def test_only_posts_to_a_login_path_count_as_login_attempts(tmp_path: Path) -> None:
    events = [_post(i, i, "/login", method="GET") for i in range(8)]
    events += [_post(i + 8, i, "/upload") for i in range(8)]
    # A request line of "-" has neither method nor path.
    events.append(_event("apache", 99, 0, {"c-ip": "198.51.100.7", "sc-status": "408"}, "unknown"))
    assert _fired(tmp_path, events, LOGIN_RULE) == []


def _mail(index: int, seconds: float) -> NormalizedEvent:
    fields = {
        "session_kind": "dovecot",
        "session_action": "auth_failure",
        "user": "u",
        "src_ip": "203.0.113.9",
    }
    return _event("ssh", index, seconds, fields, host="mail01")


def test_eight_mail_login_failures_fire_and_seven_do_not(tmp_path: Path) -> None:
    events = [_mail(i, i * 20) for i in range(8)]
    assert len(_fired(tmp_path, events, MAIL_RULE)) == 8
    assert _fired(tmp_path / "below", events[:7], MAIL_RULE) == []
    assert _fired(tmp_path / "ssh", events, SSH_RULE) == []


def _attempts(failures: int, success_at: float) -> list[NormalizedEvent]:
    events = [_ssh(i, i * 10, "203.0.113.9") for i in range(failures)]
    return [*events, _ssh(100, success_at, "203.0.113.9", result="success")]


def test_a_success_after_five_failures_fires_and_after_four_does_not(tmp_path: Path) -> None:
    fired = _fired(tmp_path, _attempts(5, 60), AFTER_RULE)
    assert fired == [*(f"ssh:{i}" for i in range(5)), "ssh:100"]
    assert _fired(tmp_path / "below", _attempts(4, 60), AFTER_RULE) == []


def test_a_success_outside_the_window_or_before_the_failures_does_not_fire(
    tmp_path: Path,
) -> None:
    assert _fired(tmp_path, _attempts(5, 241), AFTER_RULE) == []
    assert _fired(tmp_path / "early", _attempts(5, -1), AFTER_RULE) == []
    other = [*_attempts(5, 60)[:5], _ssh(100, 60, "203.0.113.10", result="success")]
    assert _fired(tmp_path / "other", other, AFTER_RULE) == []


@pytest.mark.parametrize("rule_id", ["ERROR", "LOGIN", "MAIL", "AFTER"])
def test_a_new_detector_skips_a_keyless_event_and_counts_the_rest(
    rule_id: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    cases = {
        "ERROR": (ERROR_RULE, _errors(14), "c-ip"),
        "LOGIN": (LOGIN_RULE, [_post(i, i, "/login") for i in range(8)], "c-ip"),
        "MAIL": (MAIL_RULE, [_mail(i, i) for i in range(8)], "src_ip"),
        "AFTER": (AFTER_RULE, _attempts(5, 60), "src_ip"),
    }
    full_id, events, key = cases[rule_id]
    keyless = events[0].model_copy(
        update={
            "event_id": "keyless:1",
            "fields": {k: v for k, v in events[0].fields.items() if k != key},
        }
    )
    fired = _fired(tmp_path, [*events, keyless], full_id)
    assert len(fired) == len(events)
    assert "keyless:1" not in fired
    assert "not counted" in caplog.text


def _rules_hit(tmp_path: Path, events: list[NormalizedEvent]) -> dict[str, list[str]]:
    """Title -> event ids for the custom single-event rules, run by the real Sigma runner."""
    store = EventStore(tmp_path / "s.sqlite")
    store.insert_events(events)
    rules = load_rules(get_paths().config / "sigma" / "custom")
    results = run_rules(store, rules, families={})
    assert [result.error for result in results if result.error] == []
    return {result.title: result.event_ids for result in results if result.hits}


def _session(index: int, **fields: str) -> NormalizedEvent:
    return _event("ssh", index, index, fields, host="web01")


def test_the_linux_rules_fire_on_their_own_events_only(tmp_path: Path) -> None:
    def sudo(index: int, command: str, action: str = "command") -> NormalizedEvent:
        return _session(index, session_kind="sudo", session_action=action, sudo_command=command)

    events = [
        _session(0, session_kind="su", session_action="opened", target_user="root"),
        _session(1, session_kind="su", session_action="opened", target_user="alice"),
        _session(2, session_kind="su", session_action="closed", target_user="root"),
        sudo(3, "/bin/bash"),
        sudo(4, "/bin/sh -c id"),
        sudo(5, "/usr/local/bin/backup.sh"),
        sudo(6, "/bin/bash", action="denied"),
        _ssh(7, 7, "203.0.113.9", result="success"),
        _ssh(8, 8, "203.0.113.9"),
    ]
    assert _rules_hit(tmp_path, events) == {
        "Successful su to root": ["ssh:0"],
        "Sudo to a shell": ["ssh:3", "ssh:4"],
        "Sudo command executed": ["ssh:3", "ssh:4", "ssh:5"],
        "SSH login succeeded": ["ssh:7"],
        "SSH Failed Password Attempt (WARDEN custom)": ["ssh:8"],
    }


def test_the_web_rules_fire_on_their_own_requests_only(tmp_path: Path) -> None:
    stems = [
        "/site/uploads/a.PHP",
        "/uploads/photo.jpg",
        "/tools/a.php",
        "/admin/index.html",
        "/wp-admin/",
        "/badminton",
    ]
    events = [_post(i, i, stem, method="GET") for i, stem in enumerate(stems)]
    assert _rules_hit(tmp_path, events) == {
        "Script requested under an uploads path": ["apache:0"],
        "Administration path accessed": ["apache:3", "apache:4"],
    }


def test_hits_sent_to_a_sink_are_the_listed_hits(tmp_path: Path) -> None:
    events = [_ssh(i, i, "203.0.113.9") for i in range(30)]
    events.append(_ssh(30, 31, "203.0.113.9", result="success"))
    events += [_web(i + 31, i % 5, "198.51.100.7", 404) for i in range(60)]
    store = EventStore(tmp_path / "s.sqlite")
    store.insert_events(events)
    results, hits = run_threshold_detectors(store)
    sent: list[Hit] = []

    def sink(found: Iterable[Hit]) -> int:
        before = len(sent)
        sent.extend(found)
        return len(sent) - before

    bounded, held = run_threshold_detectors(store, sink=sink, keep_ids=False)
    assert held == []
    assert [(r.rule_id, r.hits, r.event_ids) for r in bounded] == [
        (r.rule_id, r.hits, []) for r in results
    ]
    key = lambda hit: (hit.rule_id, hit.ts, hit.event_id)  # noqa: E731
    assert sorted(sent, key=key) == sorted(hits, key=key)
