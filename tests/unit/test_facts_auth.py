"""Auth facts (ARCHITECTURE §17.3, §17.9, TASKS V2.3)."""

import hashlib
import time
from datetime import UTC, datetime, timedelta

import pytest

from warden.facts.auth import auth_facts
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.facts import Bucket, SessionKind, SourceScope, SudoCommandClass, WindowBucket

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)


def ev(index: int, seconds: float = 0, **fields: str) -> NormalizedEvent:
    raw = f"line {index}".encode()
    return NormalizedEvent(
        event_id=f"ssh:{index}",
        source="ssh",
        source_file="auth.log",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=T0 + timedelta(seconds=seconds),
        host="h",
        fields={
            k: FieldValue(path=k, value=v, tier=Tier(2), handle="$F1") for k, v in fields.items()
        },
    )


def fail(i: int, user: str = "a", ip: str = "203.0.113.5", result: str = "failure", s: float = 0):
    return ev(i, s, user=user, src_ip=ip, auth_result=result)


def test_brute_force_then_success() -> None:
    events = [fail(i, user=f"u{i % 4}", s=i) for i in range(12)]
    events.append(ev(12, 100, user="u1", src_ip="203.0.113.5", auth_result="success"))
    facts = auth_facts(events)
    assert facts is not None
    assert facts.session is SessionKind.ssh
    assert facts.failures is Bucket.b10_49
    assert facts.distinct_users is Bucket.b2_4
    assert facts.invalid_users is Bucket.b0
    assert facts.success_after_failures is True
    assert facts.source_scope is SourceScope.external
    assert facts.window is WindowBucket.m1_5
    assert facts.target_privileged is False
    assert facts.sudo_command is SudoCommandClass.none


def test_event_order_is_by_timestamp_not_by_list_position() -> None:
    success = ev(5, 50, user="a", src_ip="203.0.113.5", auth_result="success")
    assert auth_facts([success, fail(1, s=1)]).success_after_failures is True
    early = ev(0, 0, user="a", src_ip="203.0.113.5", auth_result="success")
    assert auth_facts([fail(1, s=10), early]).success_after_failures is False


def test_success_from_another_source_does_not_count() -> None:
    other = ev(2, 5, user="a", src_ip="198.51.100.9", auth_result="success")
    assert auth_facts([fail(1), other]).success_after_failures is False


@pytest.mark.parametrize(
    ("ip", "scope"),
    [
        ("10.1.2.3", SourceScope.internal),
        ("192.168.0.9", SourceScope.internal),
        ("::ffff:10.0.0.1", SourceScope.internal),
        ("127.0.0.1", SourceScope.loopback),
        ("::1", SourceScope.loopback),
        ("8.8.8.8", SourceScope.external),
        ("somehost.example", SourceScope.unknown),
        ("", SourceScope.unknown),
    ],
)
def test_source_scope(ip: str, scope: SourceScope) -> None:
    assert auth_facts([fail(0, ip=ip)]).source_scope is scope


def test_external_wins_over_internal() -> None:
    assert auth_facts([fail(0, ip="10.0.0.1"), fail(1)]).source_scope is SourceScope.external


def test_invalid_users_are_distinct_names() -> None:
    events = [fail(i, user=f"x{i % 2}", result="invalid_user") for i in range(6)]
    facts = auth_facts(events)
    assert facts.failures is Bucket.b5_9
    assert facts.invalid_users is Bucket.b2_4


def test_one_event_has_a_window() -> None:
    facts = auth_facts([fail(0)])
    assert facts.window is WindowBucket.under_1m
    assert facts.failures is Bucket.b1


@pytest.mark.parametrize(
    ("seconds", "window"),
    [
        (59, WindowBucket.under_1m),
        (60, WindowBucket.m1_5),
        (300, WindowBucket.m5_30),
        (1800, WindowBucket.over_30m),
    ],
)
def test_window_edges(seconds: int, window: WindowBucket) -> None:
    assert auth_facts([fail(0), fail(1, s=seconds)]).window is window


def test_dovecot_failures_count_without_auth_result() -> None:
    events = [
        ev(
            i,
            i,
            session_kind="dovecot",
            session_action="auth_failure",
            user="root",
            src_ip="8.8.8.8",
        )
        for i in range(3)
    ]
    facts = auth_facts(events)
    assert facts.session is SessionKind.other
    assert facts.failures is Bucket.b2_4
    assert facts.target_privileged is True


@pytest.mark.parametrize(
    ("kind", "session"),
    [
        ("su", SessionKind.su),
        ("sudo", SessionKind.sudo),
        ("cron", SessionKind.cron),
        ("sshd", SessionKind.ssh),
        ("logind", SessionKind.other),
    ],
)
def test_session_kind(kind: str, session: SessionKind) -> None:
    assert auth_facts([ev(0, session_kind=kind, session_action="opened")]).session is session


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("/bin/bash", SudoCommandClass.shell),
        ("/usr/bin/env FOO=1 sh -c id", SudoCommandClass.shell),
        ("/usr/bin/su -", SudoCommandClass.shell),
        ("/usr/bin/apt-get install nmap", SudoCommandClass.package_manager),
        ("/bin/cat /etc/shadow", SudoCommandClass.sensitive_file_read),
        ("/usr/bin/systemctl restart nginx", SudoCommandClass.service_control),
        ("/usr/sbin/useradd mallory", SudoCommandClass.user_management),
        ("/usr/bin/true", SudoCommandClass.other),
        ("/bin/cat /var/log/syslog", SudoCommandClass.other),
        ("", SudoCommandClass.other),
    ],
)
def test_sudo_command(command: str, expected: SudoCommandClass) -> None:
    event = ev(
        0,
        session_kind="sudo",
        session_action="command",
        actor_user="bob",
        target_user="root",
        sudo_command=command,
    )
    facts = auth_facts([event])
    assert facts.sudo_command is expected
    assert facts.session is SessionKind.sudo
    assert facts.target_privileged is True


def test_no_auth_events_gives_none() -> None:
    assert auth_facts([]) is None
    assert auth_facts([ev(0, CommandLine="whoami")]) is None


HOSTILE = [
    "",
    "\x00\udcff",
    "a" * 60_000,
    "/" * 60_000,
    " " * 60_000,
    "A=1 " * 15_000,
    "cat " + "/.ssh" * 12_000,
    "1.1." * 15_000,
    "::" * 30_000,
]


@pytest.mark.parametrize("text", HOSTILE, ids=range(len(HOSTILE)))
def test_arbitrary_text_never_raises_and_is_fast(text: str) -> None:
    names = [
        "user",
        "src_ip",
        "auth_result",
        "session_kind",
        "session_action",
        "actor_user",
        "target_user",
        "sudo_command",
    ]
    events = [ev(0, **{name: text for name in names}), fail(1, user=text, ip=text)]
    start = time.perf_counter()
    assert auth_facts(events) is not None
    assert time.perf_counter() - start < 2
