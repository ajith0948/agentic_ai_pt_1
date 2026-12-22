"""build_alert_facts, flatten and other_share (ARCHITECTURE §17.3, TASKS V2.4)."""

from __future__ import annotations

import hashlib
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from warden.facts.build import build_alert_facts, flatten, other_share
from warden.models import facts as f
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.security import InjectionClass, InjectionFinding, TaintReport

T0 = datetime(2000, 1, 1, tzinfo=UTC)


def _event(number: int, fields: dict[str, str], seconds: int = 0) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=f"test:{number}",
        source="json",
        source_file="test",
        source_sha256="0" * 64,
        raw=b"x",
        raw_sha256=hashlib.sha256(b"x").hexdigest(),
        ts=T0 + timedelta(seconds=seconds),
        host="host-1",
        fields={
            path: FieldValue(handle=f"$F{i}", path=path, value=value, tier=Tier.T2)
            for i, (path, value) in enumerate(fields.items(), start=1)
        },
    )


def _alert(
    alert_id: str = "a1",
    *,
    triggers: list[str] | None = None,
    context: list[str] | None = None,
    rule_id: str = "r1",
    host: str = "host-1",
    tags: list[str] | None = None,
    at: timedelta = timedelta(0),
) -> Alert:
    return Alert(
        alert_id=alert_id,
        rule_id=rule_id,
        rule_title="title",
        rule_level="medium",
        rule_tags=tags or [],
        family="execution",
        host=host,
        first_seen=T0 + at,
        last_seen=T0 + at,
        trigger_event_ids=triggers if triggers is not None else ["test:1"],
        context_event_ids=context or [],
    )


def _image(number: int, name: str, seconds: int = 0, command: str = "") -> NormalizedEvent:
    return _event(
        number,
        {"EventData.Image": f"C:\\Windows\\System32\\{name}", "EventData.CommandLine": command},
        seconds,
    )


def test_no_process_auth_or_web_events_still_yields_context() -> None:
    facts = build_alert_facts(_alert(), [_event(1, {"EventData.QueryName": "a.test"})], [], None)
    assert facts.alert_id == "a1"
    assert facts.family == "execution"
    assert facts.process == []
    assert (facts.auth, facts.web, facts.http) == (None, None, None)
    assert facts.context.model_dump(mode="json") == {
        "trigger_events": "1",
        "context_events": "0",
        "distinct_rules_on_entity": "1",
        "distinct_tactics_on_entity": "0",
        "repeat_alerts_24h": "0",
        "injection_findings": "0",
    }


def test_one_process_entry_per_trigger_event_in_time_order_at_most_five() -> None:
    events = [_image(n, "cmd.exe", seconds=10 - n) for n in range(1, 8)]
    events[6] = _image(7, "whoami.exe", seconds=0)  # the earliest
    events.append(_image(8, "mshta.exe"))  # context: not a process entry
    alert = _alert(triggers=[f"test:{n}" for n in range(1, 8)], context=["test:8"])
    facts = build_alert_facts(alert, events, [], None)
    assert [p.binary.value for p in facts.process] == ["whoami", "cmd", "cmd", "cmd", "cmd"]
    assert facts.context.trigger_events is f.Bucket.b5_9


def test_a_flagged_process_is_not_pushed_out_by_harmless_ones() -> None:
    events = [_image(n, "cmd.exe", seconds=n) for n in range(1, 8)]
    events.append(_image(8, "vssadmin.exe", 8, "vssadmin delete shadows /all"))
    facts = build_alert_facts(_alert(triggers=[f"test:{n}" for n in range(1, 9)]), events, [], None)
    assert [p.binary.value for p in facts.process] == ["cmd", "cmd", "cmd", "cmd", "vssadmin"]


def test_auth_and_web_count_trigger_and_context_events_only() -> None:
    failed = {"auth_result": "failure", "session_kind": "sshd", "user": "u"}
    web = {"cs-uri-stem": "/admin", "cs-method": "GET", "sc-status": "200"}
    events = [_event(1, failed), _event(2, failed), _event(3, web), _event(4, failed)]
    facts = build_alert_facts(_alert(context=["test:2", "test:3"]), events, [], None)
    assert facts.auth is not None
    assert facts.auth.failures is f.Bucket.b2_4
    assert facts.web is not None
    assert facts.web.requests is f.Bucket.b1


def test_http_prefers_the_trigger_event_that_carries_a_payload() -> None:
    plain = {"cs-method": "GET", "http-request-body": "hello"}
    hostile = {"cs-method": "POST", "http-request-body": "q=1' UNION SELECT a FROM users--"}
    events = [_event(1, plain), _event(2, hostile, seconds=5)]
    facts = build_alert_facts(_alert(triggers=["test:1", "test:2"]), events, [], None)
    assert facts.http is not None
    assert facts.http.method is f.HttpMethod.post
    only_context = build_alert_facts(_alert(triggers=["test:1"]), events, [], None)
    assert only_context.http is not None
    assert only_context.http.method is f.HttpMethod.get


def test_a_missing_trigger_event_is_an_error() -> None:
    with pytest.raises(ValueError, match="trigger event"):
        build_alert_facts(_alert(triggers=["test:9"]), [_event(1, {})], [], None)


def test_neighbours_are_other_alerts_on_the_same_host_within_24_hours() -> None:
    alert = _alert(tags=["attack.execution", "attack.t1059"])
    neighbours = [
        alert,  # never its own neighbour
        _alert("a2", tags=["attack.persistence"], at=timedelta(hours=1)),  # repeat
        _alert("a2", at=timedelta(hours=1)),  # the same id again
        _alert("a3", rule_id="r2", at=-timedelta(hours=24)),
        _alert("a4", rule_id="r3", host="host-2", tags=["attack.impact"]),
        _alert("a5", rule_id="r4", at=timedelta(hours=24, seconds=1)),
    ]
    context = build_alert_facts(alert, [_event(1, {})], neighbours, None).context
    assert context.repeat_alerts_24h is f.Bucket.b1
    assert context.distinct_rules_on_entity is f.Bucket.b2_4
    assert context.distinct_tactics_on_entity is f.Bucket.b2_4


def test_injection_findings_are_counted() -> None:
    finding = InjectionFinding(
        finding_id="INJ-1",
        handle="$F1",
        handles=["$F1"],
        detector="rules",
        rule_id=None,
        injection_class=next(iter(InjectionClass)),
        score=1.0,
    )
    taint = TaintReport(findings=[finding] * 3, tainted_handles={"$F1"}, classifier_available=False)
    facts = build_alert_facts(_alert(), [_event(1, {})], [], taint)
    assert facts.context.injection_findings is f.Bucket.b2_4


def test_long_hostile_text_is_quick_and_does_not_raise() -> None:
    hostile = ("' or \\..\\ <script $( /etc/ -enc " * 2000)[:60_000]
    paths = (
        "EventData.Image",
        "EventData.CommandLine",
        "cs-uri-stem",
        "cs-uri-query",
        "cs-user-agent",
        "http-request-body",
        "http-response-body",
        "user",
        "sudo_command",
        "src_ip",
    )
    events = [_event(1, dict.fromkeys(paths, hostile))]
    started = time.perf_counter()
    build_alert_facts(_alert(), events, [], None)
    assert time.perf_counter() - started < 5.0


# --- flatten ------------------------------------------------------------------------------------


def _context() -> f.ContextFacts:
    return f.ContextFacts(
        trigger_events="1",
        context_events="0",
        distinct_rules_on_entity="1",
        distinct_tactics_on_entity="0",
        repeat_alerts_24h="0",
        injection_findings="0",
    )


def _facts(**changes: Any) -> f.AlertFacts:
    values: dict[str, Any] = {
        "alert_id": "a1",
        "family": "execution",
        "process": [],
        "auth": None,
        "web": None,
        "http": None,
        "context": _context(),
    }
    return f.AlertFacts(**(values | changes))


def _process(**changes: Any) -> f.ProcessFacts:
    values: dict[str, Any] = {
        "binary": "other",
        "parent": "shell",
        "flags": ["no_profile", "encoded_command"],
        "target_path": "none",
    }
    return f.ProcessFacts(**(values | changes))


def test_flatten_gives_numbered_ids_in_a_stable_order() -> None:
    facts = _facts(process=[_process()])
    items = flatten(facts)
    assert [(i.fact_id, i.group, i.name, i.value) for i in items[:6]] == [
        ("X1", "process", "binary", "other"),
        ("X2", "process", "parent", "shell"),
        ("X3", "process", "flags", "encoded_command"),
        ("X4", "process", "flags", "no_profile"),
        ("X5", "process", "target_path", "none"),
        ("X6", "context", "trigger_events", "1"),
    ]
    assert [i.fact_id for i in items] == [f"X{n}" for n in range(1, len(items) + 1)]
    assert flatten(f.AlertFacts.model_validate_json(facts.model_dump_json())) == items


def test_flatten_writes_bools_as_true_and_false_and_skips_empty_lists() -> None:
    web = f.WebFacts(
        uri_classes=[],
        agent="browser",
        methods=[],
        requests="1",
        distinct_uris="1",
        share_4xx="none",
        share_5xx="none",
        request_rate="<1/s",
        success_on_sensitive=True,
    )
    items = flatten(_facts(web=web))
    named = {i.name: i.value for i in items if i.group == "web"}
    assert named["success_on_sensitive"] == "true"
    assert "uri_classes" not in named
    assert "methods" not in named


# --- other_share --------------------------------------------------------------------------------


def test_other_share_is_over_the_facts_whose_vocabulary_has_other() -> None:
    # binary, parent and target_path can be "other" (flags cannot): 2 of 6 are.
    facts = [
        _facts(process=[_process(binary="other", target_path="other")]),
        _facts(process=[_process(binary="cmd", target_path="temp")]),
    ]
    assert other_share(facts) == pytest.approx(2 / 6)


def test_other_share_is_zero_without_such_facts() -> None:
    assert other_share([]) == 0.0
    assert other_share([_facts()]) == 0.0
