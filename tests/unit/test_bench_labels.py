"""Label joins and the alert label rule (TASKS V1.3, ARCHITECTURE §17.2).

These labels are the benchmark's ground truth: a doubtful input raises, it never becomes benign.
"""

from __future__ import annotations

import gzip
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from warden.eval.bench_v2.labels import (
    apply_label_rules,
    join_ait,
    label_alert,
    load_ait_labels,
    load_label_rules,
    read_event_labels,
    write_event_labels,
)
from warden.models.alerts import Alert
from warden.models.bench_v2 import EventLabel, EventLine, LabelRule

WEBLOGS = Path(__file__).resolve().parents[2] / "data" / "raw" / "weblog-realworld"
ACCESS = "gather/web/logs/apache2/a-access.log"


def _line(line_no: int, source_file: str = ACCESS, event_id: str | None = None) -> EventLine:
    return EventLine(
        event_id=event_id or f"{source_file}:{line_no - 1}",
        source_file=source_file,
        line_no=line_no,
    )


def _row(line: int, *labels: str) -> str:
    return json.dumps({"line": line, "labels": list(labels), "rules": {}})


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return path


def _tree(root: Path, label_rows: list[str], log_lines: int = 5) -> Path:
    _write(root / ACCESS, "".join(f"line {i}\n" for i in range(1, log_lines + 1)))
    labels = root / "labels"
    _write(
        labels / "web" / "logs" / "apache2" / "a-access.log", "".join(r + "\n" for r in label_rows)
    )
    return labels


# load_ait_labels


def test_load_ait_labels(tmp_path: Path) -> None:
    path = _write(tmp_path / "l", '{"line": 7, "labels": ["dirb"], "rules": {}}\n')
    assert load_ait_labels(path) == {7: ["dirb"]}


def test_load_ait_labels_merges_a_repeated_line(tmp_path: Path) -> None:
    path = _write(tmp_path / "l", f"{_row(7, 'dirb')}\n{_row(7, 'foothold', 'dirb')}\n")
    assert load_ait_labels(path) == {7: ["dirb", "foothold"]}


@pytest.mark.parametrize(
    "bad",
    [
        "not json",
        "",
        "[1]",
        '{"labels": ["dirb"]}',
        '{"line": 0, "labels": ["dirb"]}',
        '{"line": -3, "labels": ["dirb"]}',
        '{"line": "7", "labels": ["dirb"]}',
        '{"line": true, "labels": ["dirb"]}',
        '{"line": 7}',
        '{"line": 7, "labels": []}',
        '{"line": 7, "labels": "dirb"}',
        '{"line": 7, "labels": [""]}',
        '{"line": 7, "labels": [3]}',
        '{"line": 7, "labels": ["dirb"], "extra": 1}',
    ],
)
def test_load_ait_labels_rejects(tmp_path: Path, bad: str) -> None:
    path = _write(tmp_path / "l", f"{_row(1, 'dirb')}\n{bad}\n{_row(2, 'dirb')}\n")
    with pytest.raises(ValueError, match=r"l:2:|Expecting"):
        load_ait_labels(path)


def test_load_ait_labels_rejects_an_empty_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="no labels"):
        load_ait_labels(_write(tmp_path / "l", ""))


# join_ait


def test_join_ait_labels_exactly_the_listed_events(tmp_path: Path) -> None:
    labels = _tree(tmp_path, [_row(2, "dirb"), _row(5, "wpscan")])
    other = "gather/other/logs/apache2/a-access.log"  # same basename, unlabelled host
    events = [_line(n) for n in range(1, 6)] + [_line(2, other)]
    joined = join_ait(iter(events), labels)
    assert [(row.event_id, row.line_no, row.labels) for row in joined] == [
        (f"{ACCESS}:1", 2, ["dirb"]),
        (f"{ACCESS}:4", 5, ["wpscan"]),
    ]


def test_join_ait_counts_labelled_lines_without_an_event(tmp_path: Path) -> None:
    labels = _tree(tmp_path, [_row(1, "dirb"), _row(3, "dirb"), _row(4, "dirb")])
    missed: dict[str, int] = {}
    joined = join_ait([_line(1)], labels, no_event=missed)
    assert len(joined) == 1
    assert missed == {ACCESS: 2}


def test_join_ait_rejects_a_line_beyond_the_end(tmp_path: Path) -> None:
    labels = _tree(tmp_path, [_row(6, "dirb")], log_lines=5)
    with pytest.raises(ValueError, match="beyond"):
        join_ait([_line(1)], labels)


def test_join_ait_accepts_the_last_line_of_a_gzip_log(tmp_path: Path) -> None:
    name = "gather/web/logs/auth.log.2.gz"
    (tmp_path / name).parent.mkdir(parents=True)
    (tmp_path / name).write_bytes(gzip.compress(b"a\nb\n"))
    _write(tmp_path / "labels/web/logs/auth.log.2.gz", _row(2, "escalate") + "\n")
    assert len(join_ait([_line(2, name)], tmp_path / "labels")) == 1


def test_join_ait_rejects_an_event_beyond_the_end(tmp_path: Path) -> None:
    labels = _tree(tmp_path, [_row(1, "dirb")], log_lines=2)
    with pytest.raises(ValueError, match="beyond"):
        join_ait([_line(1), _line(3)], labels)


def test_join_ait_rejects_a_label_file_without_events(tmp_path: Path) -> None:
    labels = _tree(tmp_path, [_row(1, "dirb")])
    with pytest.raises(ValueError, match="no event"):
        join_ait([_line(1, "web/logs/apache2/a-access.log")], labels)


def test_join_ait_rejects_a_missing_log(tmp_path: Path) -> None:
    labels = _tree(tmp_path, [_row(1, "dirb")])
    (tmp_path / ACCESS).unlink()
    with pytest.raises(FileNotFoundError):
        join_ait([_line(1)], labels)


@pytest.mark.parametrize("make", [False, True])
def test_join_ait_rejects_no_label_files(tmp_path: Path, make: bool) -> None:
    if make:
        (tmp_path / "labels").mkdir()
    with pytest.raises(ValueError, match="no label files"):
        join_ait([_line(1)], tmp_path / "labels")


@pytest.mark.parametrize(
    "second", [_line(1, event_id="x"), _line(2, event_id=f"{ACCESS}:0")], ids=["line", "id"]
)
def test_join_ait_rejects_duplicates(tmp_path: Path, second: EventLine) -> None:
    labels = _tree(tmp_path, [_row(1, "dirb")])
    with pytest.raises(ValueError, match="duplicate"):
        join_ait([_line(1), second], labels)


@pytest.mark.parametrize(
    "change", [{"line_no": 0}, {"line_no": -1}, {"source_file": "../x"}, {"event_id": ""}]
)
def test_event_line_is_validated(change: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="validation error"):
        EventLine.model_validate({"event_id": "e", "source_file": "a", "line_no": 1, **change})


# label_alert


def _alert(triggers: list[str], context: list[str]) -> Alert:
    now = datetime(2022, 1, 1, tzinfo=UTC)
    return Alert(
        alert_id="a",
        rule_id="r",
        rule_title="t",
        rule_level="low",
        rule_tags=[],
        family="web",
        host="h",
        first_seen=now,
        last_seen=now,
        trigger_event_ids=triggers,
        context_event_ids=context,
    )


def test_label_alert_attack() -> None:
    events = {"t1": ["wpscan"], "t2": ["dirb", "wpscan"], "c": ["escalate"]}
    alert = _alert(["t1", "t2", "t3"], ["c"])
    assert label_alert(alert, events) == ("attack", ["dirb", "wpscan"])


def test_label_alert_benign_and_ambiguous() -> None:
    alert = _alert(["t"], ["c"])
    assert label_alert(alert, {"z": ["dirb"]}) == ("benign", [])
    assert label_alert(alert, {"c": ["dirb"]}) == ("ambiguous", [])


def test_label_alert_rejects_no_triggers() -> None:
    with pytest.raises(ValueError, match="no trigger"):
        label_alert(_alert([], ["c"]), {"c": ["dirb"]})


def test_label_alert_rejects_an_event_with_no_step_names() -> None:
    with pytest.raises(ValueError, match="no step names"):
        label_alert(_alert(["t"], []), {"t": []})


# rules


def _rule(*patterns: str, label: str = "x") -> LabelRule:
    return LabelRule(id=label, ground_truth_label=label, sensitivity="moderate", filter=patterns)


def _apply(raw: str, *rules: LabelRule) -> list[str]:
    rows = apply_label_rules([(_line(1), raw.encode())], rules)
    return rows[0].labels if rows else []


def _access(uri: str, status: int, agent: str = "Mozilla/5.0", method: str = "GET") -> str:
    return (
        f'10.0.0.1 - - [01/Apr/2025:10:00:00 +0000] "{method} {uri} HTTP/1.1" {status} 12 '
        f'"-" "{agent}"'
    )


def test_every_pattern_of_one_rule_must_match() -> None:
    rules = (_rule("alpha", "beta", label="one"), _rule("gamma", label="two"))
    assert _apply("alpha only", *rules) == []
    assert _apply("beta alpha", *rules) == ["one"]
    assert _apply("alpha gamma", *rules) == ["two"]
    assert _apply("alpha beta gamma", *rules) == ["one", "two"]


def test_matching_ignores_case_and_outer_percent() -> None:
    assert _apply("a Select here", _rule("%SELECT%")) == ["x"]
    assert _apply("union all", _rule("UNION%")) == ["x"]


def test_patterns_are_not_regular_expressions() -> None:
    assert _apply("md5 x", _rule("md5(")) == []
    assert _apply("aXb", _rule("a.b")) == []


def test_status_pattern_reads_the_status_of_an_access_line() -> None:
    rule = _rule("code: 404")
    assert _apply(_access("/x", 404), rule) == ["x"]
    assert _apply(_access("/404", 200), rule) == []


def test_access_match_text() -> None:
    raw = _access("/p?q=1", 200, agent=r"say \"hi\"")
    text = (
        r"http_request: GET /p?q=1 HTTP/1.1 from: 10.0.0.1 code: 200 referer: - "
        r"user_agent: say \"hi\""
    )
    assert _apply(raw, _rule(text)) == ["x"]
    assert _apply("vhost.example:80 " + raw, _rule(text)) == ["x"]


def test_unmatched_line_gets_no_row() -> None:
    assert apply_label_rules([(_line(1), b"quiet")], [_rule("noise")]) == []


def test_apply_label_rules_rejects_no_rules_and_duplicates() -> None:
    with pytest.raises(ValueError, match="no label rules"):
        apply_label_rules([(_line(1), b"a")], [])
    with pytest.raises(ValueError, match="duplicate"):
        apply_label_rules([(_line(1), b"a"), (_line(1, event_id="y"), b"a")], [_rule("a")])


GOOD = "- id: a\n  ground_truth_label: a\n  sensitivity: moderate\n  filter:\n    - x\n"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[]",
        "id: a",
        "- just text",
        GOOD.replace("    - x", "    - code: 404"),  # unquoted: YAML reads a mapping
        GOOD.replace("    - x", "    - 404"),
        GOOD.replace("    - x", "    - '%%'"),
        GOOD.replace("    - x", "    - ' '"),
        GOOD.replace("    - x", "    - 'a%b'"),
        GOOD.replace("  filter:\n    - x\n", "  filter: x\n"),
        GOOD.replace("  filter:\n    - x\n", "  filter: []\n"),
        GOOD.replace("  filter:\n    - x\n", ""),
        GOOD + "  regex: x\n",
        GOOD.replace("ground_truth_label: a", "ground_truth_label: ''"),
    ],
)
def test_load_label_rules_rejects(tmp_path: Path, text: str) -> None:
    with pytest.raises(ValueError, match=r"r\.yaml|validation error"):
        load_label_rules(_write(tmp_path / "r.yaml", text))


def test_load_label_rules_uses_safe_load(tmp_path: Path) -> None:
    path = _write(tmp_path / "r.yaml", "!!python/object/apply:os.getcwd []\n")
    with pytest.raises(ValueError, match="safe YAML"):
        load_label_rules(path)


@pytest.mark.parametrize(("org", "rules", "labels"), [("x", 39, 17), ("y", 30, 24)])
def test_load_label_rules_reads_the_real_files(
    tmp_path: Path, org: str, rules: int, labels: int
) -> None:
    archive = WEBLOGS / f"organization-{org}.zip"
    if not archive.is_file():
        pytest.skip("real_web archive not downloaded")
    with zipfile.ZipFile(archive) as handle:
        data = handle.read(f"organization-{org}/ground-truth/organization-{org}.yaml")
    path = tmp_path / "rules.yaml"
    path.write_bytes(data)
    loaded = load_label_rules(path)
    assert len(loaded) == rules
    assert len({rule.ground_truth_label for rule in loaded}) == labels
    assert all(rule.id and rule.sensitivity and rule.filter for rule in loaded)


# event_labels.jsonl


def _label(line_no: int, event_id: str | None = None) -> EventLabel:
    return EventLabel(
        event_id=event_id or f"e{line_no}", source_file=ACCESS, line_no=line_no, labels=["dirb"]
    )


def test_event_labels_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "bench" / "event_labels.jsonl"
    write_event_labels(path, [_label(1), _label(2)])
    assert read_event_labels(path) == {"e1": ["dirb"], "e2": ["dirb"]}


@pytest.mark.parametrize(
    "rows",
    [[], [_label(1), _label(1, "other")], [_label(1), _label(2, "e1")]],
    ids=["empty", "line", "id"],
)
def test_write_event_labels_rejects(tmp_path: Path, rows: list[EventLabel]) -> None:
    with pytest.raises(ValueError, match=r"no event labels|duplicate"):
        write_event_labels(tmp_path / "l.jsonl", rows)
    assert not (tmp_path / "l.jsonl").exists()


def test_read_event_labels_rejects_doubtful_files(tmp_path: Path) -> None:
    good = _label(1).model_dump_json()
    for text in ("", "junk\n", f"{good}\n{good}\n", good.replace('["dirb"]', "[]") + "\n"):
        with pytest.raises(ValueError, match=r"validation error|no event labels|duplicate"):
            read_event_labels(_write(tmp_path / "l.jsonl", text))
    with pytest.raises(FileNotFoundError):
        read_event_labels(tmp_path / "absent.jsonl")
