"""Sign-ins are judged by counting (ARCHITECTURE §17.14)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from warden.hosts.signins import sign_in_finding
from warden.ingest.event_store import EventStore
from warden.models.events import FieldValue, NormalizedEvent, Tier

START = datetime(2026, 3, 1, 8, tzinfo=UTC)
INSIDE, OUTSIDE = "10.0.0.7", "8.8.4.4"


def _event(number: int, seconds: float, **fields: str) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=f"{number:032x}",
        source="ssh",
        source_file="auth.log",
        source_sha256="0" * 64,
        raw=b"x",
        raw_sha256=hashlib.sha256(b"x").hexdigest(),
        ts=START + timedelta(seconds=seconds),
        host="srv",
        channel=None,
        event_code=None,
        fields={
            name: FieldValue(handle=f"$F{n}", path=name, value=value, tier=Tier.T2, span=None)
            for n, (name, value) in enumerate(fields.items(), 1)
        },
    )


def _failures(count: int, *, every: float, names: int = 1, src: str = INSIDE):
    return [
        _event(n, n * every, auth_result="failure", src_ip=src, user=f"u{n % names}")
        for n in range(count)
    ]


def test_many_names_are_guessing() -> None:
    assert sign_in_finding(_failures(12, every=30, names=4)) == "password_guessing"


def test_many_tries_a_minute_are_guessing() -> None:
    assert sign_in_finding(_failures(30, every=1)) == "password_guessing"


def test_slow_failures_from_the_internet_are_guessing() -> None:
    assert sign_in_finding(_failures(10, every=25, src=OUTSIDE)) == "password_guessing"


@pytest.mark.parametrize("source", ["", "not-an-address"])
def test_a_source_that_is_no_address_counts_as_outside(source: str) -> None:
    assert sign_in_finding(_failures(10, every=25, src=source)) == "password_guessing"


def test_one_name_slowly_from_inside_is_an_old_password() -> None:
    events = [
        _event(
            n,
            n * 20,
            session_action="auth_failure",
            session_kind="dovecot",
            src_ip=INSIDE,
            user="ann",
        )
        for n in range(15)
    ]
    assert sign_in_finding(events) == "repeated_old_password"


def test_failures_of_several_sources_are_not_added_up() -> None:
    events = _failures(4, every=9, names=4) + [
        _event(100 + n, n * 9, auth_result="failure", src_ip="10.0.0.8", user=f"v{n}")
        for n in range(4)
    ]
    assert sign_in_finding(events) == "few_failures"


def test_an_alert_about_something_else_is_not_judged() -> None:
    events = [_event(1, 0, session_kind="sudo", session_action="command", sudo_command="id")]
    assert sign_in_finding(events) is None


def test_a_sign_in_after_guessing_is_found_in_the_store(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "w.sqlite")
    success = _event(500, 3600, auth_result="success", src_ip=INSIDE, user="u1")
    store.insert_events([*_failures(9, every=60), success])
    assert sign_in_finding([success], store) == "sign_in_after_guessing"
    other = _event(501, 3600, auth_result="success", src_ip="10.0.0.9", user="u1")
    store.insert_events([other])
    assert sign_in_finding([other], store) == "ordinary_sign_in"


def test_old_failures_do_not_count(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "w.sqlite")
    success = _event(500, 3 * 86400, auth_result="success", src_ip=INSIDE, user="u1")
    store.insert_events([*_failures(9, every=60), success])
    assert sign_in_finding([success], store) == "ordinary_sign_in"


def test_a_store_without_sign_ins_is_no_error(tmp_path: Path) -> None:
    success = _event(500, 0, auth_result="success", src_ip=INSIDE, user="u1")
    assert sign_in_finding([success], EventStore(tmp_path / "w.sqlite")) == "ordinary_sign_in"
