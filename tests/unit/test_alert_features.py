"""The alert feature frame and its guard against label leakage (ARCHITECTURE §17.5, TASKS V3.1)."""

from __future__ import annotations

import hashlib
import random
import re
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import pandas as pd
import pytest
from hypothesis import given
from hypothesis import strategies as st

from warden.facts.build import build_alert_facts, flatten
from warden.ml.alert_features import (
    BANNED_COLUMNS,
    TEXT_FIELDS,
    TEXT_FIELDS_FULL,
    _identifier_pattern,
    build_alert_frame,
)
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.facts import AlertFacts, ContextFacts
from warden.models.risk import RuleRisk

T0 = datetime(2031, 7, 19, 13, 47, 11, tzinfo=UTC)


def _event(
    number: int,
    fields: dict[str, str],
    *,
    host: str = "host-1",
    source_file: str = "test",
    source_id: str = "src",
    seconds: int = 0,
) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=f"{source_id}:{number}",
        source="json",
        source_file=source_file,
        source_sha256="0" * 64,
        raw=b"x",
        raw_sha256=hashlib.sha256(b"x").hexdigest(),
        ts=T0 + timedelta(seconds=seconds),
        host=host,
        fields={
            path: FieldValue(handle=f"$F{i}", path=path, value=value, tier=Tier.T2)
            for i, (path, value) in enumerate(fields.items(), start=1)
        },
    )


def _alert(
    events: list[NormalizedEvent],
    *,
    alert_id: str = "a1",
    rule_id: str = "r1",
    rule_title: str = "title",
    host: str = "host-1",
    context: list[NormalizedEvent] | None = None,
) -> Alert:
    return Alert(
        alert_id=alert_id,
        rule_id=rule_id,
        rule_title=rule_title,
        rule_level="medium",
        rule_tags=["attack.execution"],
        family="execution",
        host=host,
        first_seen=T0,
        last_seen=T0,
        trigger_event_ids=[e.event_id for e in events],
        context_event_ids=[e.event_id for e in context or []],
    )


def _risk(alert_id: str = "a1", score: float = 0.45) -> RuleRisk:
    return RuleRisk(
        alert_id=alert_id,
        score=score,
        level_weight=0.45,
        distinct_rules=1,
        distinct_tactics=1,
        repeats=1,
    )


def _frame(alert: Alert, events: list[NormalizedEvent], **kwargs: Any) -> pd.DataFrame:
    facts = build_alert_facts(alert, events, [], None)
    return build_alert_frame(
        [alert],
        {alert.alert_id: events},
        {alert.alert_id: facts},
        {alert.alert_id: _risk(alert.alert_id)},
        {alert.alert_id: (0.7, 0.5)},
        **kwargs,
    )


def _everything(frame: pd.DataFrame) -> str:
    return (frame.to_csv() + " ".join(map(str, frame.columns))).lower()


def _process_event(number: int = 1, command: str = "whoami /all", **kwargs: Any) -> NormalizedEvent:
    fields = {
        "EventData.Image": "C:\\Windows\\System32\\cmd.exe",
        "EventData.CommandLine": command,
    }
    return _event(number, fields, **kwargs)


def test_contract_constants() -> None:
    assert TEXT_FIELDS == (
        "CommandLine",
        "ParentCommandLine",
        "cs-uri-stem",
        "cs-uri-query",
        "cs-user-agent",
    )
    assert (*TEXT_FIELDS, "http-request-params", "http-request-body") == TEXT_FIELDS_FULL
    assert frozenset(
        {"host", "user", "src_ip", "c-ip", "hour", "weekday", "source_file", "event_id",
         "rule_id", "rule_title", "external_rule_name", "dst_ip", "src_port", "dst_port", "xff"}
    ) == BANNED_COLUMNS  # fmt: skip


def test_no_column_is_or_starts_with_a_banned_name() -> None:
    event = _process_event()
    frame = _frame(_alert([event]), [event])
    for column in frame.columns:
        assert column not in BANNED_COLUMNS
        assert not column.startswith(tuple(BANNED_COLUMNS))
    assert "rule_id" not in frame.columns
    assert "rule_title" not in frame.columns
    assert "alert_id" not in frame.columns
    assert list(frame.index) == [0]


def test_fact_and_score_columns() -> None:
    event = _process_event()
    alert = _alert([event])
    frame = _frame(alert, [event])
    row = frame.iloc[0]
    for item in flatten(build_alert_facts(alert, [event], [], None)):
        assert row[f"{item.group}.{item.name}={item.value}"] == 1
    assert row["process.binary=cmd"] == 1
    assert row["process.binary=powershell"] == 0
    assert (row["rule_level"], row["family"]) == ("medium", "execution")
    assert (row["risk_score"], row["novelty_max"], row["novelty_mean"]) == (0.45, 0.7, 0.5)
    assert frame.columns[-1] == "text"
    assert frame.columns.is_unique


def test_a_group_with_no_facts_is_all_zeros() -> None:
    event = _event(1, {"EventData.QueryName": "a.test"})
    frame = _frame(_alert([event]), [event])
    for prefix in ("process.", "auth.", "web.", "http."):
        columns = [c for c in frame.columns if c.startswith(prefix)]
        assert columns
        assert int(frame[columns].to_numpy().sum()) == 0
    assert frame.iloc[0]["text"] == ""


def test_column_order_is_the_same_for_any_data() -> None:
    process = _process_event()
    web = _event(1, {"cs-method": "GET", "cs-uri-stem": "/admin", "sc-status": "200"})
    first = _frame(_alert([process]), [process])
    second = _frame(_alert([web]), [web])
    empty = build_alert_frame([], {}, {}, {}, {})
    assert list(first.columns) == list(second.columns) == list(empty.columns)
    assert len(empty) == 0


def test_rows_follow_the_order_of_the_alerts() -> None:
    one, two = _process_event(1, "first"), _process_event(2, "second")
    alerts = [_alert([two], alert_id="b"), _alert([one], alert_id="a")]
    events = {"a": [one], "b": [two]}
    frame = build_alert_frame(
        alerts,
        events,
        {a.alert_id: build_alert_facts(a, events[a.alert_id], [], None) for a in alerts},
        {"a": _risk("a", 0.1), "b": _risk("b", 0.9)},
        {"a": (0.1, 0.1), "b": (0.2, 0.2)},
    )
    assert list(frame["text"]) == ["second", "first"]
    assert list(frame["risk_score"]) == [0.9, 0.1]


def test_text_holds_only_text_fields_of_trigger_events() -> None:
    later = _event(
        2,
        {"cs-uri-stem": "/b", "cs-uri-query": "q=1", "cs-user-agent": "agent", "cs-referer": "REF"},
        seconds=5,
    )
    first = _event(
        1,
        {
            "EventData.CommandLine": "cmd /c dir",
            "EventData.ParentCommandLine": "explorer",
            "EventData.Image": "IMAGEMARK",
            "EventData.CurrentDirectory": "DIRMARK",
            "http-request-body": "BODYMARK",
        },
    )
    context = _process_event(3, "CONTEXTMARK", seconds=9)
    frame = _frame(_alert([later, first], context=[context]), [later, context, first])
    assert frame.iloc[0]["text"] == "cmd /c dir\nexplorer\n/b\nq=1\nagent"


def test_full_variant_adds_request_params_and_body() -> None:
    event = _event(
        1,
        {"cs-uri-stem": "/a", "http-request-params": "p=1", "http-request-body": "b=2",
         "http-response-body": "RESPONSEMARK"},
    )  # fmt: skip
    frame = _frame(_alert([event]), [event], text_fields=TEXT_FIELDS_FULL)
    assert frame.iloc[0]["text"] == "/a\np=1\nb=2"


@pytest.mark.parametrize("text_fields", [TEXT_FIELDS, TEXT_FIELDS_FULL])
def test_user_agent_versions_become_one_placeholder(text_fields: tuple[str, ...]) -> None:
    """A client version can follow the label of a data set; the product and payload stay."""
    agent = (
        "python-requests/2.25.1 Mozilla/5.0 (Mac OS X 10_15_7; x64) sqlmap/1.7#stable "
        "() { :; }; cat /etc/passwd"
    )
    event = _event(
        1,
        {
            "cs-uri-stem": "/a/1.2.3",
            "cs-uri-query": "v=2.25.1&id=1+union+select+1,2",
            "cs-user-agent": agent,
            "http-request-params": "p=10.5",
        },
    )
    text = _frame(_alert([event]), [event], text_fields=text_fields).iloc[0]["text"]
    lines = [
        "/a/1.2.3",
        "v=2.25.1&id=1+union+select+1,2",
        "python-requests/<ver> Mozilla/<ver> (Mac OS X <ver>; x<ver>) sqlmap/<ver>#stable "
        "() { :; }; cat /etc/passwd",
    ]
    if text_fields == TEXT_FIELDS_FULL:
        lines.append("p=10.5")  # only the user agent is rewritten
    assert text == "\n".join(lines)


def test_two_builds_of_a_client_give_the_same_text() -> None:
    texts = []
    for agent in ("python-requests/2.22.0", "python-requests/2.23.0", "python-requests/3"):
        event = _event(1, {"cs-user-agent": agent})
        texts.append(_frame(_alert([event]), [event]).iloc[0]["text"])
    assert texts == ["python-requests/<ver>"] * 3


def test_identifiers_in_a_user_agent_are_removed_before_its_versions() -> None:
    agent = "agent/1.0 web01-box 203.0.113.77 2001:db8:aa::5 2031-07-19T13:47:11Z"
    event = _event(1, {"cs-user-agent": agent}, host="web01-box")
    text = _frame(_alert([event], host="web01-box"), [event]).iloc[0]["text"]
    assert text == "agent/<ver> <id> <ip> <ip> <time>"


@pytest.mark.parametrize("unit", ["1", "1.", "1_", ".1", "1._", "a1.1 ", "\u0661."])
def test_a_hostile_user_agent_is_handled_quickly(unit: str) -> None:
    hostile = (unit * (65_000 // len(unit) + 1))[:65_000]
    events = [_event(n, {"cs-user-agent": hostile}) for n in range(1, 9)]
    started = time.perf_counter()
    text = _frame(_alert(events), events).iloc[0]["text"]
    assert time.perf_counter() - started < 2.0
    assert not re.search(r"\d", text)


def test_text_fields_outside_the_contract_are_refused() -> None:
    event = _process_event()
    with pytest.raises(ValueError, match="text_fields"):
        _frame(_alert([event]), [event], text_fields=("CommandLine", "user"))


# Each marker sits where its value normally lives, and is also echoed inside the command line.
_IDENTIFIERS = {
    "alert_id": "ZZalertZZ",
    "rule_id": "ZZruleidZZ",
    "rule_title": "ZZruletitleZZ",
    "host": "ZZhostZZ.corp.local",
    "short_host": "ZZhostZZ",
    "file_name": "ZZfileZZ.evtx",
    "file_path": "ZZsuiteZZ/ZZsplitZZ/ZZfileZZ.evtx",
    "source_id": "ZZgroupZZ",
    "event_id": "ZZgroupZZ:1",
    "user": "ZZuserZZ",
    "domain_user": "ZZdomainZZ\\ZZacctZZ",
    "account": "ZZacctZZ",
    "workstation": "ZZworkstationZZ",
    "external_rule_name": "甲乙丙丁戊",
    "cs_host": "ZZvhostZZ.test",
}
_ADDRESSES_AND_TIMES = (
    "203.0.113.77",
    "198.51.100.23",
    "192.0.2.201",
    "2001:db8:aa::5",
    "fe80::1ff:fe23:4567:890a",
    "2031-07-19T13:47:11.123Z",
    "2031-07-19 13:47:11+00:00",
    "2031-07-19",
    "19/Jul/2031:13:47:11 +0000",
    "Jul 19 13:47:11",
)


def test_no_identifier_address_or_time_reaches_the_frame() -> None:
    m = _IDENTIFIERS
    echoed = " ; ".join([*m.values(), *_ADDRESSES_AND_TIMES])
    event = _event(
        1,
        {
            "EventData.CommandLine": f"run.exe {echoed}",
            "EventData.ParentCommandLine": f"C:\\Users\\{m['user']}\\p.exe \\\\{m['host'].upper()}",
            "EventData.User": m["domain_user"],
            "user": m["user"],
            "EventData.WorkstationName": m["workstation"],
            "external_rule_name": m["external_rule_name"],
            "cs-host": m["cs_host"],
            "src_ip": "203.0.113.77",
            "c-ip": "198.51.100.23",
            "dst_ip": "192.0.2.201",
            "xff": "2001:db8:aa::5",
        },
        host=m["host"],
        source_file=m["file_path"],
        source_id=m["source_id"],
    )
    alert = _alert(
        [event],
        alert_id=m["alert_id"],
        rule_id=m["rule_id"],
        rule_title=m["rule_title"],
        host=m["host"],
    )
    frame = _frame(alert, [event])
    seen = _everything(frame)
    for name, marker in m.items():
        assert marker.lower() not in seen, name
    for marker in _ADDRESSES_AND_TIMES:
        assert marker.lower() not in seen, marker
    assert "zz" not in seen
    assert "run.exe" in frame.iloc[0]["text"]


def test_redaction_keeps_the_attack_content() -> None:
    command = (
        "[Convert]::FromBase64String('x'); [Text.Encoding]::ASCII; "
        "C:\\Windows\\System32\\config\\SYSTEM HKLM\\SYSTEM\\Run webshell.php"
    )
    event = _event(
        1,
        {"EventData.CommandLine": command, "EventData.User": "NT AUTHORITY\\SYSTEM", "user": "web"},
    )
    frame = _frame(_alert([event]), [event])
    assert frame.iloc[0]["text"] == command


@pytest.mark.parametrize("missing", ["events", "facts", "risk", "novelty"])
def test_a_missing_input_is_an_error(missing: str) -> None:
    event = _process_event()
    alert = _alert([event])
    inputs: dict[str, dict[str, Any]] = {
        "events": {"a1": [event]},
        "facts": {"a1": build_alert_facts(alert, [event], [], None)},
        "risk": {"a1": _risk()},
        "novelty": {"a1": (0.0, 0.0)},
    }
    inputs[missing] = {}
    with pytest.raises(ValueError, match=missing):
        build_alert_frame([alert], *inputs.values())


def test_inconsistent_inputs_are_errors() -> None:
    event = _process_event()
    alert = _alert([event])
    facts = build_alert_facts(alert, [event], [], None)
    events, risk, novelty = {"a1": [event]}, {"a1": _risk()}, {"a1": (0.0, 0.0)}
    other = AlertFacts(
        alert_id="zz",
        family="execution",
        process=[],
        auth=None,
        web=None,
        http=None,
        context=ContextFacts.model_validate(facts.context.model_dump()),
    )
    with pytest.raises(ValueError, match="facts"):
        build_alert_frame([alert], events, {"a1": other}, risk, novelty)
    with pytest.raises(ValueError, match="risk"):
        build_alert_frame([alert], events, {"a1": facts}, {"a1": _risk("zz")}, novelty)
    with pytest.raises(ValueError, match="trigger"):
        build_alert_frame([alert], {"a1": []}, {"a1": facts}, risk, novelty)
    with pytest.raises(ValueError, match="novelty"):
        build_alert_frame([alert], events, {"a1": facts}, risk, {"a1": (float("nan"), 0.0)})


@pytest.mark.parametrize(
    "unit",
    [
        "1.",
        "1.1.1.",
        ":",
        "a:",
        "ffff:",
        "::",
        "2031-07-19T",
        "19/Jul/",
        "Jul 1 ",
        "ZZhostZZ",
        "aaa",
        "\\",
        "甲\x00\ud800",
    ],
)
def test_hostile_text_is_handled_quickly(unit: str) -> None:
    hostile = (unit * (60_000 // len(unit) + 1))[:60_000]
    event = _event(
        1,
        {"EventData.CommandLine": hostile, "cs-uri-query": hostile, "user": "aaaaaaaaaa"},
        host="ZZhostZZ",
    )
    alert = _alert([event])
    facts = build_alert_facts(_alert([_process_event()]), [_process_event()], [], None)
    started = time.perf_counter()
    build_alert_frame([alert], {"a1": [event]}, {"a1": facts}, {"a1": _risk()}, {"a1": (0.0, 0.0)})
    assert time.perf_counter() - started < 2.0


def test_leaving_out_absent_identifiers_changes_no_text() -> None:
    names = [
        "Kiss-Host-01",
        "bob",
        "SYSOP",
        "\u00c9ric",
        "ab.cd-efgh",
        "unused-machine",
        "straSSe1",
    ]
    letters = ["k", "K", "\u212a", "i", "\u0130", "\u0131", "s", "\u017f", "\u00e9", "\u00df"]
    pieces = [*names, *(n.upper() for n in names), *(n.lower() for n in names), *letters, " ", "-"]
    pieces += ["\u212aIss-hoSt-01", "\u017fy\u017fop", "K\u0131\u017fs-Host-01"]
    every = "|".join(  # the alternation over all the names, as the text would need it
        re.escape(n) if len(n) >= 8 else rf"(?<![A-Za-z0-9]){re.escape(n)}(?![A-Za-z0-9])"
        for n in sorted(names, key=lambda n: (-len(n), n))
    )
    rng = random.Random(0)  # noqa: S311
    for _ in range(2000):
        text = "".join(rng.choices(pieces, k=6))
        pattern = _identifier_pattern(set(names), text)
        found = text if pattern is None else pattern.sub("<id>", text)
        assert found == re.sub(every, "<id>", text, flags=re.IGNORECASE)


def test_hostile_identifiers_are_handled_quickly() -> None:
    fields = {"EventData.CommandLine": "a" * 60_000, "user": "a" * 59_999 + "b"}
    fields |= {f"x{i}.user": "a" * 200 + str(i) for i in range(50)}
    event = _event(1, fields, host="(a+)+$")
    alert = _alert([event], host="(a+)+$")
    started = time.perf_counter()
    _frame(alert, [event])
    assert time.perf_counter() - started < 2.0


def test_event_ids_of_a_file_the_text_does_not_mention_cost_one_search() -> None:
    text = "GET /index.php?id=1 " * 50_000
    names = {f"gather/web/logs/access.log:{line}" for line in range(200_000)}
    started = time.perf_counter()
    assert _identifier_pattern(names, text) is None
    assert time.perf_counter() - started < 5


@given(
    text=st.text(alphabet="aAb:1 ", max_size=30),
    names=st.sets(st.text(alphabet="aAb:1", min_size=3, max_size=6), max_size=6),
)
def test_every_identifier_in_the_text_is_kept(text: str, names: set[str]) -> None:
    found = _identifier_pattern(names, text)
    expected = {name for name in names if name.lower() in text.lower()}
    kept = set() if found is None else {n for n in names if re.escape(n) in found.pattern}
    assert expected <= kept
    assert (found is None) == (not expected)
