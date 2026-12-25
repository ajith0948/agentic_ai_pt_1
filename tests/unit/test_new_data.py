"""The test on recordings the project had never used: labels, sampling and counting (no model)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

import pytest

from warden.eval import new_data as nd
from warden.ingest.loaders.evtx_loader import record_from_xml
from warden.models.alerts import Alert
from warden.models.new_data import NewAlert, NewResult


def _alert(number: int, label: Literal["attack", "benign"], group: str, recording: str) -> NewAlert:
    when = datetime(2026, 1, 1, tzinfo=UTC)
    alert = Alert(
        alert_id=f"{number:032x}",
        rule_id="r",
        rule_title=group,
        rule_level="low",
        rule_tags=[],
        family="f",
        host="h",
        first_seen=when,
        last_seen=when,
        trigger_event_ids=["e:0"],
        context_event_ids=[],
    )
    return NewAlert(part="p", recording=recording, group=group, label=label, alert=alert)


def test_a_winlogbeat_record_becomes_the_event_windows_writes() -> None:
    text = nd.ecs_to_xml(
        {
            "@timestamp": "2024-11-04T23:48:15.278Z",
            "winlog": {
                "event_id": 1,
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "computer_name": "pc",
                "event_data": {"CommandLine": 'a "<b>" & c', "Image": "x.exe"},
            },
        }
    )
    assert text is not None
    record = record_from_xml(0, text, "f")
    assert record.event_code == "1"
    assert record.host == "pc"
    assert record.fields["EventData.CommandLine"].value == 'a "<b>" & c'


def test_a_linux_record_is_no_windows_event() -> None:
    assert nd.ecs_to_xml({"@timestamp": "x", "auditd": {}}) is None


def test_a_sealed_recording_is_never_opened() -> None:
    names = [f"T{n}" for n in range(1000, 1100)]
    sealed = [name for name in names if nd.is_sealed(name)]
    assert 30 < len(sealed) < 70
    folder = "x/attacks_by_category_atomic_and_tools_removed/impact/a"
    for name in names:
        found = nd.recording_of(f"{folder}/{name}-1_Security.evtx")
        assert found == (None if name in sealed else f"atomic/{name}-1")


def test_a_technique_is_open_or_sealed_as_a_whole() -> None:
    folder = "x/attacks_by_category_atomic_and_tools_removed/impact/a"
    found = {nd.recording_of(f"{folder}/T1059.001-{n}_Security.evtx") is None for n in range(9)}
    assert len(found) == 1


def test_other_members_are_no_recording() -> None:
    assert nd.recording_of("x/README.md") is None
    assert nd.recording_of("x/Antivirus/a.evtx") is None


def test_no_group_and_no_recording_dominates_the_sample() -> None:
    alerts = [_alert(n, "attack", f"g{n % 3}", f"r{n % 20}") for n in range(200)]
    alerts += [_alert(1000 + n, "benign", f"g{n}", f"r{n}") for n in range(200)]
    caps: nd.Caps = {"attack": (4, 2), "benign": (4, 2)}
    chosen = nd.pick(alerts, per_label=50, caps=caps)
    attacks = [a for a in chosen if a.label == "attack"]
    assert len(attacks) == 12
    assert sum(a.label == "benign" for a in chosen) == 50
    assert chosen == nd.pick(alerts[::-1], per_label=50, caps=caps)


def test_an_audit_log_gives_the_request_and_the_first_named_rule() -> None:
    entry = (
        "--1a-A--\n[x]\n--1a-B--\nPOST /a.php?id=1 HTTP/1.1\nHost: h\n\n--1a-C--\nq=<script>\n"
        "--1a-F--\nHTTP/1.1 403 Forbidden\n\n"
        '--1a-H--\nMessage: [id "949110"] [id "941100"]\n\n--1a-Z--\n'
    )
    [(rule, request)] = list(nd.parse_audit(entry + "\n--2b-A--\n[x]\n--2b-Z--\n"))
    assert rule == "941100"
    assert (request.method, request.uri, request.host) == ("POST", "/a.php?id=1", "h")
    assert (request.req_body, request.rsp_status, request.label) == ("q=<script>", 403, "Attack")


@pytest.mark.parametrize(
    ("url", "odd"), [("/a?q=%27or", True), ("/a?q=..%2Fb", True), ("/shop/shoes?size=9", False)]
)
def test_odd_requests(url: str, odd: bool) -> None:
    assert nd.looks_odd(url, "") is odd


def test_no_answer_counts_as_wrong() -> None:
    rows = [
        NewResult(
            alert_id=str(n),
            part="p",
            recording="r",
            group=f"g{n}",
            label=label,
            ml=None,
            team="attack",
            guess=guess,
            why="",
        )
        for n, (label, guess) in enumerate(
            [("attack", "attack"), ("benign", None), ("benign", "benign"), ("attack", "benign")]
        )
    ]
    ml, team, guess = nd.score(rows, draws=50)
    assert "right 0/4" in ml
    assert "no answer 4" in ml
    assert "right 2/4" in team
    assert "false alarms 2/2" in team
    assert "right 2/4" in guess
    assert "attacks found 1/2" in guess
