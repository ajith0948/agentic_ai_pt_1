"""What the web dashboard shows (ARCHITECTURE §12.9)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from test_shadow import _solved_cases
from test_shadow_hosts import _HostModel, _install, server_logs

from warden.agents.host_team import GUESSING
from warden.console import collect
from warden.console.scoring import priority, score
from warden.eval.shadow import run_shadow
from warden.models.console import ConsoleItem

__all__ = ["server_logs"]  # a fixture used below


def _item(name: str, **changes: Any) -> ConsoleItem:
    values: dict[str, Any] = {
        "item_id": name,
        "kind": "servers",
        "source": "s",
        "system": "web",
        "title": "t",
        "attack_type": "Scanner or probe",
        "group": "scan",
        "verdict": "attack",
        "rules": None,
        "ml": None,
        "agents": "attack",
        "truth": None,
        "score": 60,
        "priority": "medium",
    }
    return ConsoleItem.model_validate(values | changes)


def test_the_score_counts_the_layers_that_agree() -> None:
    assert score("benign", "attack", "attack", "attack") == 0
    assert score("attack", None, None, "attack") == 60
    assert score("attack", None, "attack", "attack") == 80
    assert score("attack", "attack", "attack", "attack") == 100
    assert [priority(p) for p in (0, 40, 60, 80, 100)] == [
        None,
        "low",
        "medium",
        "high",
        "critical",
    ]


def test_no_answer_is_never_low_or_harmless() -> None:
    points = score("person", None, None, None)
    assert priority(points) == "medium"


@pytest.mark.parametrize(
    ("why", "vote"),
    [
        ("ML score +10.0; expert rule: Suspicious Processes Spawned by WinRM", "attack"),
        ("ML score -0.2; a pattern real visitors almost never send: scanner", "attack"),
        ("many login tries: password guessing", "attack"),
        ("sign-ins counted: password guessing", "attack"),
        ("sign-ins counted: ordinary sign in", None),
        ("sign-ins counted: few failures", None),
        ("sign-ins counted: repeated old password", None),
        ("sign-ins counted: sign in after guessing", "attack"),
        ("ML score +4.1; ML is sure: attack", None),
        ("reader: attack, person_or_script, looks_around", None),
    ],
)
def test_the_rules_vote_only_on_a_known_sign(why: str, vote: str | None) -> None:
    assert collect.rules_vote(why) == vote


def test_the_words_for_guessing_are_those_of_the_host_team() -> None:
    assert {word.replace("_", " ") for word in GUESSING if word} == set(collect._GUESSING)


def test_the_kind_of_a_web_attack_comes_from_the_strongest_sign() -> None:
    why = "ML score +2.0 on the worst value (path); known attack patterns there: {}; ML is sure"
    assert collect.web_type(why.format("sql_injection"))[0] == "SQL or query injection"
    both = collect.web_type(why.format("script_injection, sql_injection"))
    assert both == ("Script injection (XSS)", "web_injection")
    assert collect.web_type(why.format("none")) == ("Other web attack", "other")


def test_text_is_one_short_line_without_tricks() -> None:
    assert collect.clean("a\r\nb\u202ec\x1b[31m") == "a b c [31m"
    assert len(collect.clean("x" * 10_000)) == 400


def test_an_incident_ends_after_an_hour_of_silence_and_holds_no_harmless_alert() -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    rows = [
        _item("a", when=start),
        _item("b", when=start + timedelta(minutes=50), score=100, priority="critical"),
        _item("c", when=start + timedelta(minutes=55), verdict="benign", score=0, priority=None),
        _item("d", when=start + timedelta(hours=3)),
        _item("e", when=start, system="mail", verdict="person", score=50),
    ]
    items, incidents = collect.group_incidents("run", rows)
    assert sorted(i.items for i in incidents) == [["a", "b"], ["d"], ["e"]]
    assert incidents[0].priority == "critical"
    assert {i.item_id for i in items if i.incident is None} == {"c"}
    assert [i.verdict for i in incidents if i.items == ["e"]] == ["person"]
    assert collect.group_incidents("run", rows)[1] == incidents  # ids stay the same


def test_an_own_run_shows_each_layers_own_answer(tmp_data_dir: Path, server_logs: Path) -> None:
    _solved_cases(tmp_data_dir)
    _install()
    report = run_shadow(server_logs, agents=True, invoke=_HostModel("attack"))
    assert [n.run_id for n in collect.run_names()] == [report.run_id]
    run = collect.load_run(report.run_id)
    assert run.kind == "own"
    assert {i.item_id for i in run.items} == set(report.sampled_ids)
    assert all(i.truth is None for i in run.items)
    assert all(i.evidence and i.kind == "servers" for i in run.items)
    counted = [i for i in run.items if "password guessing" in i.why]
    assert counted
    assert {(i.rules, i.agents) for i in counted} == {("attack", None)}  # no agent was asked
    assert {i.agents for i in run.items if "reader:" in i.why} == {"attack"}
    assert {i.source_ip for i in counted} == {"8.8.4.4"}


def test_a_run_without_agents_calls_nothing_harmless(tmp_data_dir: Path, server_logs: Path) -> None:
    report = run_shadow(server_logs)
    assert {i.verdict for i in collect.load_run(report.run_id).items} == {"person"}


def test_a_failed_model_is_shown_as_needs_a_person(tmp_data_dir: Path, server_logs: Path) -> None:
    _solved_cases(tmp_data_dir)
    _install()
    report = run_shadow(server_logs, agents=True, invoke=_HostModel("benign", down=True))
    failed = [i for i in collect.load_run(report.run_id).items if "no answer" in i.why]
    assert failed
    assert {i.verdict for i in failed} == {"person"}


@pytest.mark.parametrize("name", ["", "..", "../hosts", "public-test", "nothing"])
def test_only_a_listed_run_can_be_read(tmp_data_dir: Path, name: str) -> None:
    with pytest.raises(collect.ConsoleError, match="no such run"):
        collect.load_run(name)


def test_a_broken_run_is_an_error_that_quotes_nothing(tmp_data_dir: Path) -> None:
    folder = tmp_data_dir / "shadow" / "20260101T000000Z-abc"
    folder.mkdir(parents=True)
    (folder / collect.REPORT).write_text('{"run_id": "SECRET"}', encoding="utf-8")
    with pytest.raises(collect.ConsoleError) as caught:
        collect.load_run(folder.name)
    assert "SECRET" not in str(caught.value)


def _web_answer(number: int, label: str, combined: str | None) -> dict[str, Any]:
    why = "ML score +1.0 on the worst value (path); known attack patterns there: file_access"
    row = {"source": "vyykaaa", "number": number, "group": "g", "kind": "k", "label": label}
    return row | {
        "ml": "attack",
        "ml_score": 1.0,
        "reader": combined,
        "combined": combined,
        "why": why,
    }


def test_the_public_test_counts_no_answer_as_wrong(tmp_data_dir: Path) -> None:
    folder = tmp_data_dir / "bench_v2" / "web_general" / "final_3"
    rows = [("attack", "attack"), ("attack", None), ("benign", "attack"), ("benign", "benign")]
    answers = [_web_answer(n, label, found) for n, (label, found) in enumerate(rows)]
    request = {"method": "GET", "url": "/a?b=<script>"}
    samples = [
        {"source": "vyykaaa", "group": "g", "label": label, "request": request} for label, _ in rows
    ]
    for name, content in (("answers", answers), ("samples", samples)):
        (folder / name).mkdir(parents=True)
        text = "\n".join(json.dumps(row) for row in content)
        (folder / name / "vyykaaa.jsonl").write_text(text, encoding="utf-8")
    run = collect.load_run(collect.TEST_RUN)
    assert [i.verdict for i in run.items] == ["attack", "person", "attack", "benign"]
    assert run.items[0].evidence == "GET /a?b=<script>"
    result = next(r for r in collect.sealed_results() if r.kind == "web")
    assert (result.alerts, result.combined) == (4, 2)
    assert (result.attacks, result.attacks_found, result.false_alarms) == (2, 1, 1)


def test_the_published_windows_and_server_results_are_shown(tmp_data_dir: Path) -> None:
    rows = collect.sealed_results()
    for kind, alerts, right in (("windows", 187, 180), ("servers", 199, 162)):
        own = [r for r in rows if r.kind == kind]
        assert (sum(r.alerts for r in own), sum(r.combined for r in own)) == (alerts, right)
