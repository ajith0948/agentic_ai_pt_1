"""The Windows and server layer (ARCHITECTURE §17.14): clues, ML, readers of sealed sources."""

from __future__ import annotations

import io
from datetime import UTC, datetime
from pathlib import Path

import pytest
from host_samples import harmless_starts, hostile_starts, rules, start

from warden.eval import host_general, host_learning, host_sealed
from warden.hosts import event_model as em
from warden.hosts.expert_signs import ExpertSignError, ExpertSigns
from warden.hosts.installed import expert_signs
from warden.models.alerts import Alert
from warden.models.host_learning import HostResult
from warden.models.host_signals import ExpertRule, ExpertRules
from warden.models.new_data import NewAlert

SAVE_SAM = start("C:\\Windows\\System32\\reg.exe", "reg save HKLM\\SAM s", "C:\\Windows\\cmd.exe")
NOTEPAD = start("C:\\Windows\\notepad.exe", "notepad a.txt", "C:\\Windows\\explorer.exe")


def training_events() -> list[em.TrainingEvent]:
    found = []
    for attack, events in ((True, hostile_starts()), (False, harmless_starts())):
        for number, event in enumerate(events):
            parts, _ = em.distinct([event])
            found.append(
                em.TrainingEvent(
                    shown=parts.shown[0],
                    rules=(),
                    attack=attack,
                    source=f"{attack}{number % 2}",
                    group="start",
                    alert=number % 3 != 0,
                )
            )
    return found


def test_a_rule_matches_its_event_only() -> None:
    signs = ExpertSigns(rules("CommandLine LIKE '%save HKLM\\SAM%' ESCAPE '|'"))
    first, second = signs.matches([SAVE_SAM, NOTEPAD])
    assert [rule.rule_id for rule in first] == ["r1"]
    assert second == ()


def test_matches_do_not_stay_for_the_next_alert() -> None:
    signs = ExpertSigns(rules("CommandLine LIKE '%SAM%'"))
    signs.matches([SAVE_SAM])
    assert signs.matches([NOTEPAD]) == [()]
    assert signs.matches([]) == []


def test_log_text_cannot_become_sql() -> None:
    signs = ExpertSigns(rules("CommandLine LIKE '%SAM%'"))
    evil = start("C:\\a.exe", "x'); DROP TABLE logs; --", "C:\\b.exe")
    assert signs.matches([evil]) == [()]
    assert signs.matches([SAVE_SAM])[0]


@pytest.mark.parametrize("where", ["no such ( sql", "MissingColumn = 1"])
def test_an_unusable_rule_is_refused_at_once(where: str) -> None:
    with pytest.raises(ExpertSignError):
        ExpertSigns(rules(where))


def test_an_unusable_field_name_is_refused() -> None:
    rule = ExpertRule(
        rule_id="r", title="t", author="", level="high", tactics=(), fields=('a" TEXT',), where="1"
    )
    with pytest.raises(ExpertSignError):
        ExpertSigns(ExpertRules(source="s", licence="l", version="v", left_out=(), rules=(rule,)))


def test_the_shipped_rules_run_and_know_a_plain_attack() -> None:
    signs = expert_signs()
    known = start(
        "C:\\Windows\\System32\\reg.exe",
        "reg save HKLM\\SAM C:\\temp\\sam.hiv",
        "C:\\Windows\\System32\\cmd.exe",
        OriginalFileName="reg.exe",
    )
    attack, harmless = signs.matches([known, NOTEPAD])
    assert attack
    assert harmless == ()
    assert all(rule.level in ("high", "critical") for rule in signs.rules)


def test_names_ids_and_numbers_are_blanked() -> None:
    one = em.words(
        ("e", (("CommandLine", r"C:\Users\ann\a.exe 123 {0f0f0f0f-1111-2222-3333-444444444444}"),))
    )
    two = em.words(
        ("e", (("CommandLine", r"C:\Users\bob\a.exe 98 {aaaaaaaa-5555-6666-7777-888888888888}"),))
    )
    assert one == two


def test_a_publisher_name_is_no_clue() -> None:
    plain = em.words(("e", (("Image", "C:\\a.exe"),)))
    assert em.words(("e", (("Image", "C:\\a.exe"), ("Company", "Microsoft")))) == plain


def test_training_separates_and_survives_saving(tmp_path: Path) -> None:
    model = em.fit(training_events())
    signs = ExpertSigns(rules("CommandLine LIKE '%never%'"))
    assert model.score(signs, [hostile_starts()[0]]).score > 0
    assert model.score(signs, [harmless_starts()[0]]).score < 0
    both = [harmless_starts()[0], hostile_starts()[0]]
    assert model.score(signs, both).score == model.score(signs, both[1:]).score  # the worst counts
    em.save(model, tmp_path)
    again = em.load(tmp_path)
    assert again.version == model.version
    assert again.score(signs, both) == model.score(signs, both)


def test_a_changed_model_file_is_refused(tmp_path: Path) -> None:
    path = em.save(em.fit(training_events()), tmp_path)
    path.write_bytes(path.read_bytes() + b"x")
    with pytest.raises(em.EventModelError):
        em.load(tmp_path)


def test_training_needs_both_kinds() -> None:
    with pytest.raises(em.EventModelError):
        em.fit([row for row in training_events() if row.attack])


def test_of_a_mixed_recording_only_known_attacks_are_learned() -> None:
    rule = rules("1").rules
    found = [
        em.TrainingEvent(("e", ()), own, attack=True, source=source, group="g", alert=True)
        for source, own in (("otrf", ()), ("otrf", rule), ("splunk", ()))
    ]
    assert host_learning.learnable(found) == found[1:]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_exported_events_are_read_in_pieces(encoding: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(host_sealed, "_CHUNK", 7)
    events = [f"<Event xmlns='x'><A>é{n}</A></Event>" for n in range(5)]
    text = "<?xml version='1.0'?><Events>" + "".join(events) + "</Events>"
    assert list(host_sealed._xml_events(io.BytesIO(text.encode(encoding)))) == events


def test_a_shown_message_becomes_fields() -> None:
    message = "Process Create:\nRuleName: -\nImage: C:\\a.exe\nCommandLine: a.exe http://x:80\nodd"
    assert host_sealed.message_fields(message) == {
        "RuleName": "-",
        "Image": "C:\\a.exe",
        "CommandLine": "a.exe http://x:80",
    }


def test_labels_of_a_mixed_alert() -> None:
    assert host_sealed.label_by_events(["", "attack"]) == "attack"
    assert host_sealed.label_by_events(["", "contaminated"]) is None
    assert host_sealed.label_by_events(["", ""]) == "benign"


def _alert(number: int, part: str, label: str, rule: str, recording: str = "r") -> NewAlert:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    return NewAlert(
        part=part,
        recording=recording,
        group=f"{part}/{rule}",
        label=label,
        alert=Alert(
            alert_id=f"{number:032x}",
            rule_id="r",
            rule_title=rule,
            rule_level="low",
            rule_tags=[],
            family="f",
            host="h",
            first_seen=now,
            last_seen=now,
            trigger_event_ids=["e"],
            context_event_ids=[],
        ),
    )


def test_the_sample_is_shared_between_sources_and_capped() -> None:
    rows = [_alert(n, "atlasv2", "attack", f"rule{n % 9}") for n in range(90)]
    rows += [_alert(200 + n, "techniques", "attack", "one", f"atomic/T{n}") for n in range(40)]
    rows += [_alert(300 + n, "comiset", "benign", "same") for n in range(80)]
    chosen = host_general.pick(rows, "windows", per_label=30)
    names = [host_general.source_of(row) for row in chosen]
    assert names.count("atlasv2") == 20  # the other source has no more than ten of one rule
    assert names.count("atomic") == 10
    assert names.count("comiset") == 30
    assert host_general.pick(rows[::-1], "windows", per_label=30) == chosen


def test_no_answer_counts_as_wrong() -> None:
    def row(label: str, guess: str | None) -> HostResult:
        return HostResult(
            suite="windows",
            source="s",
            recording="r",
            group="g",
            alert_id="a",
            label=label,
            ml=None,
            team=guess,
            guess=guess,
            why="",
        )

    lines = host_general.summary([row("attack", "attack"), row("benign", None)])
    assert "| all | 2 | 0.0% | 50.0% | **50.0%**" in lines[2]


def test_nothing_sealed_opens_without_a_freeze(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(host_general, "freeze_path", lambda: tmp_path / "none.json")
    with pytest.raises(host_general.HostGeneralError, match="nothing is frozen"):
        host_general.build_sealed("comiset")
