"""The v2 report generator, on fixtures only (ARCHITECTURE §17.8, TASKS V6.3)."""

from __future__ import annotations

import csv
import json
import subprocess
import sys
import tracemalloc
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pandas as pd
import pytest
from typer.testing import CliRunner

from warden.cli import app
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2.report import ReportError, build_report, report_dir
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.bench_v2 import (
    BenchV2Item,
    BenchV2Manifest,
    EventLabel,
    FileParse,
    MethodResult,
    Suite,
)
from warden.models.measured import AblationPrediction, AblationRun, MeasuredResults
from warden.paths import WardenPaths, reset_caches

T0 = datetime(2024, 1, 1, 12, 0, tzinfo=UTC)
SQLI = "External alert: sql_injection"
SCAN = "External alert: scanning"
ORDER = ["real_alerts", "windows", "real_web", "ait_santos", "ait_rm"]


@dataclass(frozen=True)
class Row:
    alert_id: str
    label: str
    split: str
    group: str = ""  # "" = its own group
    title: str = "title"
    steps: tuple[str, ...] = ()
    triggers: tuple[str, ...] = ()
    day: int = 0


class Project:
    """A project in a temporary folder: suite roots, results files and test logs."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.paths = WardenPaths(root=root, data=root / "data", approver_key_dir=root / "keys")
        self.out = root / "out"

    def bench(self, suite: Suite) -> Path:
        path = self.paths.bench_v2_root / suite / "bench"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def suite(self, suite: Suite, rows: Sequence[Row]) -> None:
        alerts = [
            Alert(
                alert_id=row.alert_id,
                rule_id="r",
                rule_title=row.title,
                rule_level="medium",
                rule_tags=[],
                family="external_alert",
                host=f"h-{row.alert_id}",
                first_seen=T0 + timedelta(days=row.day),
                last_seen=T0 + timedelta(days=row.day),
                trigger_event_ids=list(row.triggers),
                context_event_ids=[],
            )
            for row in rows
        ]
        items = [
            BenchV2Item(
                alert_id=row.alert_id,
                suite=suite,
                family="external_alert",
                label=row.label,
                attack_steps=list(row.steps),
                group=row.group or f"g-{row.alert_id}",
                split=row.split,
                sha256=alert_sha256(alert),
            )
            for row, alert in zip(rows, alerts, strict=True)
        ]
        manifest = BenchV2Manifest(
            version=2,
            suite=suite,
            generator_seed=1,
            created_at="2026-11-11T00:00:00Z",
            source_sha256={},
            excluded_ambiguous=0,
            items=items,
        )
        bench = self.bench(suite)
        (bench / "manifest.json").write_text(manifest.model_dump_json(), encoding="utf-8")
        EventStore(bench.parent / "warden.sqlite").store_alerts(alerts)

    def results(
        self,
        suite: Suite,
        method: str,
        split: str,
        predictions: Mapping[str, str | None],
        *,
        mode: str | None = None,
    ) -> Path:
        name = method if mode is None else f"{method}-{mode}"
        path = self.paths.runs_dir / "bench_v2" / suite / name / split / "results.parquet"
        path.parent.mkdir(parents=True, exist_ok=True)
        rows = [
            MethodResult(
                alert_id=alert_id,
                suite=suite,
                split=split,
                method=method,
                mode=mode,
                prediction=prediction,
                score=None,
                latency_s=float(index + 1),
                calls=2,
                tokens=10,
                errors=[],
            ).model_dump()
            for index, (alert_id, prediction) in enumerate(predictions.items())
        ]
        pd.DataFrame(rows).to_parquet(path, index=False)
        return path

    def log(
        self,
        suite: Suite,
        method: str,
        split: str,
        *,
        mode: str | None = None,
        forced: bool = False,
    ) -> None:
        record = {
            "at": "2026-12-01T00:00:00+00:00",
            "suite": suite,
            "method": method,
            "mode": mode,
            "split": split,
            "forced": forced,
        }
        with (self.bench(suite) / "test_runs.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")

    def event_labels(self, suite: Suite, rows: Sequence[tuple[str, str, str]]) -> None:
        """``(event_id, source_file, step)``."""
        lines = [
            EventLabel(event_id=e, source_file=f, line_no=n + 1, labels=[s]).model_dump_json()
            for n, (e, f, s) in enumerate(rows)
        ]
        path = self.bench(suite) / "event_labels.jsonl"
        path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")

    def sheet(self, name: str, labels: Mapping[str, str]) -> None:
        path = self.bench("real_web") / name
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["alert_id", "summary", "reviewer_label", "note"])
            for alert_id, label in labels.items():
                writer.writerow([alert_id, "text", label, ""])

    def build(self) -> tuple[MeasuredResults, str]:
        measured = build_report(self.paths, self.out)
        return measured, (self.out / "tables.md").read_text(encoding="utf-8")


@pytest.fixture
def project(tmp_path: Path) -> Project:
    return Project(tmp_path)


def real_alerts_rows() -> list[Row]:
    # On dev, SQL injection is mostly benign and scanning mostly attack. The test split is the
    # other way round, so a majority fitted on test would give other counts.
    return [
        Row("d1", "benign", "dev", title=SQLI),
        Row("d2", "benign", "dev", title=SQLI),
        Row("d3", "attack", "dev", title=SQLI),
        Row("d4", "attack", "dev", title=SCAN),
        Row("t1", "attack", "test", title=SQLI),
        Row("t2", "attack", "test", title=SQLI),
        Row("t3", "benign", "test", title=SCAN),
        Row("t4", "benign", "test", title=SCAN),
    ]


ML_TEST = {"t1": "attack", "t2": None, "t3": "benign", "t4": "attack"}


def add_real_alerts(project: Project) -> None:
    project.suite("real_alerts", real_alerts_rows())
    project.results("real_alerts", "ml", "test", ML_TEST)
    project.log("real_alerts", "ml", "test")


def add_log_suite(project: Project, suite: Suite, split: str) -> None:
    project.suite(
        suite,
        [
            Row("w1", "attack", split, steps=("scan",), triggers=("e1",), day=0),
            Row("w2", "attack", split, steps=("scan",), triggers=("e2",), day=1),
            Row(
                "w3",
                "unlabelled" if suite == "real_web" else "benign",
                split,
                triggers=("e9",),
                day=1,
            ),
        ],
    )
    source = "orgy/log/access.log" if suite == "real_web" else "gather/h/logs/auth.log"
    project.event_labels(
        suite,
        [("e1", source, "scan"), ("e2", source, "scan"), ("e3", source, "exfiltration")],
    )


def table_rows(text: str, first_cell: str) -> list[list[str]]:
    rows = [[c.strip() for c in line.strip("|").split("|")] for line in text.splitlines()]
    return [row for row in rows if row[0] == first_cell]


def section(text: str, start: str) -> str:
    """From the ``## `` heading that starts with ``start`` to the next one."""
    lines = text.splitlines()
    first = next(i for i, line in enumerate(lines) if line.startswith(f"## {start}"))
    end = next(
        (i for i in range(first + 1, len(lines)) if lines[i].startswith("## ")),
        len(lines),
    )
    return "\n".join(lines[first:end])


def all_suites(project: Project) -> tuple[MeasuredResults, str]:
    add_real_alerts(project)
    project.suite("windows", [Row("x1", "attack", "test", steps=("execution",))])
    add_log_suite(project, "real_web", "test_real")
    add_log_suite(project, "ait_santos", "test_ood")
    add_log_suite(project, "ait_rm", "dev")
    return project.build()


def test_suites_come_in_report_order(project: Project) -> None:
    measured, text = all_suites(project)

    saved = json.loads((project.out / "summary.json").read_text(encoding="utf-8"))
    assert list(saved["suites"]) == ORDER
    assert MeasuredResults.model_validate(saved) == measured
    headings = [line.split()[1] for line in text.splitlines() if line.startswith("## ")]
    assert [h for h in headings if h in ORDER] == ORDER
    assert headings[0] == "Headline:"
    assert [measured.suites[s].real_world for s in ORDER] == [True, False, True, False, False]


def test_real_alerts_has_three_reference_rows(project: Project) -> None:
    add_real_alerts(project)

    measured, text = project.build()

    split = measured.suites["real_alerts"].test
    assert split is not None
    names = [row.name for row in split.references]
    assert names == ["always-attack", "attack-type majority (dev)", "published 16-LLM average"]
    always, majority, published = split.references
    assert always.decided is not None
    assert majority.decided is not None
    assert (always.decided.report.tp, always.decided.report.fp) == (2, 2)
    # dev says: SQL injection -> benign, scanning -> attack. So every test alert is wrong.
    assert (majority.decided.report.fn, majority.decided.report.fp) == (2, 2)
    assert (published.tpr, published.fpr, published.f1) == (0.7971, 0.4413, 0.7092)
    assert published.decided is None
    assert "different split" in published.note
    headline = section(text, "Headline")
    for name in names:
        assert name in headline
    assert "different split" in headline
    assert "0.709" in headline
    # The per-method tables carry the reference rows too.
    assert "published 16-LLM average" in section(text, "real_alerts")


def test_every_metric_table_has_decided_strict_and_coverage(project: Project) -> None:
    all_suites(project)
    project.results("windows", "rule", "test", {"x1": "attack"})
    _, text = project.build()

    headers = [
        line.lower()
        for line in text.splitlines()
        if line.startswith("|") and any(word in line for word in ("F1", "Metric", "Recall"))
    ]
    assert any("recall" in header for header in headers)
    assert len(headers) >= 3
    for header in headers:
        assert "decided" in header
        assert "strict" in header
        assert "coverage" in header


def test_scores_and_coverage(project: Project) -> None:
    add_real_alerts(project)

    measured, _ = project.build()

    split = measured.suites["real_alerts"].test
    assert split is not None
    assert not split.is_dev
    entry = split.methods["ml"]
    assert entry.status == "ok"
    assert (entry.n_run, entry.n_split) == (4, 4)
    assert entry.decided is not None
    assert entry.strict is not None
    assert entry.decided.report.coverage == 0.75
    assert (entry.decided.report.fn, entry.strict.report.fn) == (0, 1)
    assert entry.decided.intervals["coverage"] is not None
    assert entry.decided.intervals["accuracy"] is not None
    assert entry.latency is not None
    assert (entry.latency.p50, entry.latency.n) == (2.5, 4)
    assert (entry.mean_calls, entry.mean_tokens) == (2.0, 10.0)


def test_missing_results_say_not_run(project: Project) -> None:
    project.suite("real_alerts", real_alerts_rows())

    measured, text = project.build()

    split = measured.suites["real_alerts"].test
    assert split is not None
    assert {key: entry.status for key, entry in split.methods.items()} == {
        "novelty": "not run",
        "ml": "not run",
        "agents-blind": "not run",
        "agents-informed": "not run",
        "hybrid": "not run",
    }
    assert all(e.decided is None for e in split.methods.values())
    assert all(e.latency is None for e in split.methods.values())
    for row in table_rows(section(text, "Headline"), "ml"):
        assert set(row[1:]) == {"not run"}
    assert measured.suites["windows"].status == "not run"
    assert "not run" in section(text, "windows")


def test_an_empty_project_reports_nothing_as_zero(project: Project) -> None:
    measured, text = project.build()

    assert {s.status for s in measured.suites.values()} == {"not run"}
    assert "0.000" not in text.split("## Headline")[1].split("## windows")[0]
    assert measured.test_runs == []
    assert [a.status for a in measured.ablations] == ["not run"] * 3
    assert [a.split for a in measured.ablations] == ["dev"] * 3


def test_undefined_metrics_print_as_na(project: Project) -> None:
    project.suite("real_alerts", real_alerts_rows())
    project.results("real_alerts", "ml", "test", dict.fromkeys(ML_TEST))

    measured, text = project.build()

    split = measured.suites["real_alerts"].test
    assert split is not None
    entry = split.methods["ml"]
    assert entry.decided is not None
    assert entry.decided.report.accuracy is None
    assert entry.decided.intervals["accuracy"] is None
    f1 = [r for r in table_rows(section(text, "real_alerts"), "ml") if r[1] == "f1"]
    assert f1[0][2] == "n/a"
    assert "None" not in text
    assert "nan" not in text.lower().split("## ")[1]


def test_one_group_gives_no_interval(project: Project) -> None:
    project.suite(
        "windows",
        [Row("x1", "attack", "test", group="g"), Row("x2", "benign", "test", group="g")],
    )
    project.results("windows", "rule", "test", {"x1": "attack", "x2": "benign"})

    measured, text = project.build()

    split = measured.suites["windows"].test
    assert split is not None
    entry = split.methods["rule"]
    assert entry.decided is not None
    assert entry.decided.report.accuracy == 1.0
    assert set(entry.decided.intervals.values()) == {None}
    assert "1.000 [n/a]" in section(text, "windows")


def test_dev_numbers_are_marked_and_never_in_the_headline(project: Project) -> None:
    project.suite("real_alerts", real_alerts_rows())
    project.results(
        "real_alerts",
        "novelty",
        "dev",
        {"d1": "benign", "d2": "benign", "d3": "attack", "d4": "attack"},
    )

    measured, text = project.build()

    results = measured.suites["real_alerts"]
    assert results.dev is not None
    assert results.dev.is_dev
    assert results.test is not None
    assert results.test.methods["novelty"].status == "not run"
    headline = section(text, "Headline")
    assert set(table_rows(headline, "novelty")[0][1:]) == {"not run"}
    dev = section(text, "DEV")
    assert "not a headline" in dev
    assert "1.000" in dev
    assert text.index("## ait_rm") < text.index("## DEV")


def test_mcnemar_uses_the_alerts_both_methods_ran(project: Project) -> None:
    project.suite("real_alerts", real_alerts_rows())
    project.results("real_alerts", "ml", "test", ML_TEST)
    project.results(
        "real_alerts",
        "agents",
        "test",
        {"t1": "benign", "t2": "attack", "t3": "benign"},
        mode="blind",
    )

    measured, text = project.build()

    split = measured.suites["real_alerts"].test
    assert split is not None
    by_view = {(p.first, p.second, p.view): p for p in split.mcnemar}
    strict = by_view["ml", "agents-blind", "strict"]
    decided = by_view["ml", "agents-blind", "decided"]
    assert strict.n_paired == 3
    assert decided.n_paired == 2
    assert strict.result is not None
    assert decided.result is not None
    assert (strict.result.n01, strict.result.n10) == (1, 1)  # t1 ml only, t2 agents only
    assert (decided.result.n01, decided.result.n10) == (1, 0)
    assert "McNemar" in section(text, "real_alerts")
    # A sampled method also shows the computed references on its own alerts.
    sampled = split.methods["agents-blind"]
    assert (sampled.n_run, sampled.n_split) == (3, 4)
    assert sampled.references[0].decided is not None
    assert sampled.references[0].decided.report.n == 3


def test_per_step_recall(project: Project) -> None:
    project.suite(
        "windows",
        [
            Row("x1", "attack", "test", steps=("execution",)),
            Row("x2", "attack", "test", steps=("execution",)),
            Row("x3", "attack", "test", steps=("execution",)),
        ],
    )
    project.results("windows", "rule", "test", {"x1": "attack", "x2": "benign", "x3": None})

    measured, _ = project.build()

    split = measured.suites["windows"].test
    assert split is not None
    (step,) = split.methods["rule"].steps
    assert (step.step, step.alerts, step.attack, step.benign, step.abstained) == (
        "execution",
        3,
        1,
        1,
        1,
    )
    assert step.recall_decided == 0.5
    assert step.recall_strict == pytest.approx(1 / 3)


@pytest.mark.parametrize(
    ("suite", "split"), [("real_web", "test_real"), ("ait_santos", "test_ood"), ("ait_rm", "dev")]
)
def test_log_suites_report_counts_only(project: Project, suite: Suite, split: str) -> None:
    add_log_suite(project, suite, split)
    project.results(suite, "rule", split, {"w1": "attack", "w2": None, "w3": "benign"})

    measured, text = project.build()

    results = measured.suites[suite]
    found = results.dev if split == "dev" else results.test
    assert found is not None
    assert found.is_dev is (split == "dev")
    entry = found.methods["rule"]
    assert entry.decided is None
    assert entry.strict is None
    assert found.mcnemar == []
    steps = {step.step: step for step in found.step_coverage}
    assert (steps["scan"].labelled_lines, steps["scan"].alerts, steps["scan"].covered) == (
        2,
        2,
        True,
    )
    assert (steps["exfiltration"].labelled_lines, steps["exfiltration"].covered) == (1, False)
    decisions = steps["scan"].decisions["rule"]
    assert (decisions.escalated, decisions.closed, decisions.to_human) == (1, 0, 1)
    load = found.benign_load["rule"]
    assert (load.raised, load.escalated, load.closed, load.to_human) == (1, 0, 1, 0)
    assert steps["scan"].organisation == ("orgy" if suite == "real_web" else None)
    body = section(text, suite).lower()
    assert "step coverage" in body
    assert "benign load" in body
    for word in ("accuracy", "f1", "precision"):
        assert word not in body


def test_report_never_loads_every_stored_alert(
    project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(self: EventStore) -> list[Alert]:
        raise AssertionError("the report loaded every alert")

    add_real_alerts(project)
    add_log_suite(project, "real_web", "test_real")
    project.results("real_web", "hybrid", "test_real", {"w1": "attack", "w2": None, "w3": "benign"})
    monkeypatch.setattr(EventStore, "load_alerts", refuse)

    measured, _ = project.build()

    split = measured.suites["real_web"].test
    assert split is not None
    assert split.step_coverage
    assert split.methods["hybrid"].days


def test_report_memory_does_not_grow_with_the_stored_alerts(project: Project) -> None:
    log = "orgy/log/home/a-virtual-host/logs/a-virtual-host.access_log"
    # No id is in two alerts: the JSON parser shares repeated strings, which would hide a leak.
    triggers = [tuple(f"{log}:{n * 2000 + i}" for i in range(2000)) for n in range(40)]
    project.suite(
        "real_web",
        [
            Row(f"big-{n:02d}", "unlabelled", "test_real", triggers=t)
            for n, t in enumerate(triggers)
        ],
    )
    project.event_labels("real_web", [(t[0], log, "scan") for t in triggers])
    del triggers
    store = EventStore(project.bench("real_web").parent / "warden.sqlite")

    def peak(work: Callable[[], object]) -> int:
        tracemalloc.start()
        try:
            work()
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    held = peak(store.load_alerts)
    used = peak(project.build)

    found = json.loads((project.out / "summary.json").read_text(encoding="utf-8"))
    (step,) = found["suites"]["real_web"]["test"]["step_coverage"]
    assert (step["labelled_lines"], step["alerts"]) == (40, 40)
    assert used < held / 3, (used, held)


def test_real_web_has_alerts_per_day(project: Project) -> None:
    add_log_suite(project, "real_web", "test_real")
    project.results("real_web", "hybrid", "test_real", {"w1": "attack", "w2": None, "w3": "benign"})

    measured, _ = project.build()

    split = measured.suites["real_web"].test
    assert split is not None
    days = [(d.day, d.escalated, d.closed, d.to_human) for d in split.methods["hybrid"].days]
    assert days == [("2024-01-01", 1, 0, 0), ("2024-01-02", 0, 1, 1)]


def test_real_web_precision_needs_two_filled_sheets(project: Project) -> None:
    add_log_suite(project, "real_web", "test_real")
    project.results(
        "real_web", "hybrid", "test_real", {"w1": "attack", "w2": "attack", "w3": "benign"}
    )
    filled = {"w1": "attack", "w2": "benign", "w3": "benign"}

    def check(status: str, precision: float | None) -> None:
        measured, text = project.build()
        review = measured.suites["real_web"].review
        assert review is not None
        assert (review.status, review.precision) == (status, precision)
        assert ("reviewed precision" in section(text, "real_web")) is (status == "reviewed")

    check("not yet reviewed", None)
    project.sheet("review_sheet_a.csv", filled)
    check("not yet reviewed", None)
    project.sheet("review_sheet_b.csv", filled | {"w2": ""})
    check("not yet reviewed", None)
    project.sheet("review_sheet_b.csv", filled)
    check("reviewed", 0.5)


def test_review_sheets_that_disagree_on_alerts_stop_the_report(project: Project) -> None:
    add_log_suite(project, "real_web", "test_real")
    project.sheet("review_sheet_a.csv", {"w1": "attack"})
    project.sheet("review_sheet_b.csv", {"w2": "attack"})

    with pytest.raises(ReportError):
        build_report(project.paths, project.out)


def test_parse_table_and_other_share(project: Project) -> None:
    add_log_suite(project, "real_web", "test_real")
    rows = [
        FileParse(
            source_file=f"orgy/log/{name}",
            lines=100,
            records=records,
            malformed=100 - records,
            skipped=0,
            parse_rate=records / 100,
        )
        for name, records in (("good.log", 99), ("bad.log", 50))
    ]
    (project.bench("real_web") / "parse_table.jsonl").write_text(
        "".join(row.model_dump_json() + "\n" for row in rows), encoding="utf-8"
    )

    measured, text = project.build()

    assert measured.suites["real_web"].parse == rows
    body = section(text, "real_web")
    assert "bad.log" in body
    assert "good.log" not in body
    split = measured.suites["real_web"].test
    assert split is not None
    assert split.other_share is None  # no facts.jsonl: not run
    assert "other" in body


def test_forced_reruns_are_listed(project: Project) -> None:
    add_real_alerts(project)
    project.log("real_alerts", "ml", "test", forced=True)

    measured, text = project.build()

    assert [run.forced for run in measured.test_runs] == [False, True]
    forced = section(text, "Forced re-runs")
    assert "real_alerts" in forced
    assert "ml" in forced
    assert measured.warnings == []


def test_test_results_without_a_logged_run_are_flagged(project: Project) -> None:
    project.suite("real_alerts", real_alerts_rows())
    project.results("real_alerts", "ml", "test", ML_TEST)

    measured, text = project.build()

    assert any("no logged run" in warning for warning in measured.warnings)
    assert "no logged run" in text


def test_an_unfinished_run_of_a_full_method_is_flagged(project: Project) -> None:
    add_real_alerts(project)
    project.results("real_alerts", "ml", "test", {"t1": "attack"})

    measured, _ = project.build()

    assert any("1 of 4" in warning for warning in measured.warnings)


@pytest.mark.parametrize("bad", ["not json\n", '{"method": "ml"}\n'])
def test_a_bad_test_log_stops_the_report(project: Project, bad: str) -> None:
    add_real_alerts(project)
    (project.bench("real_alerts") / "test_runs.jsonl").write_text(bad, encoding="utf-8")

    with pytest.raises(ReportError):
        build_report(project.paths, project.out)
    assert not (project.out / "summary.json").exists()


@pytest.mark.parametrize("fault", ["unknown alert", "corrupt", "no manifest", "other alert"])
def test_doubtful_results_stop_the_report(project: Project, fault: str) -> None:
    add_real_alerts(project)
    if fault == "unknown alert":
        project.results("real_alerts", "ml", "test", {"d1": "attack"})
    elif fault == "corrupt":
        project.results("real_alerts", "ml", "test", ML_TEST).write_bytes(b"junk")
    elif fault == "no manifest":
        project.results("windows", "rule", "test", {"x1": "attack"})
    else:  # the store no longer matches the manifest
        other = Project(project.root / "other")
        other.suite("real_alerts", [Row("t1", "attack", "test", title=SCAN)])
        store = project.bench("real_alerts").parent / "warden.sqlite"
        store.write_bytes((other.bench("real_alerts").parent / "warden.sqlite").read_bytes())

    with pytest.raises(ReportError):
        build_report(project.paths, project.out)
    assert not (project.out / "summary.json").exists()


def test_dataset_text_cannot_break_a_table(project: Project) -> None:
    hostile = "a|b\n## Headline <script>\x1b"
    project.suite("windows", [Row("x1", "attack", "test", steps=(hostile,))])
    project.results("windows", "rule", "test", {"x1": "attack"})

    measured, text = project.build()

    assert [line for line in text.splitlines() if line.startswith("## Headline")][1:] == []
    assert "<script>" not in text
    assert "\x1b" not in text
    assert "a|b" not in text
    split = measured.suites["windows"].test
    assert split is not None
    assert "\n" not in split.methods["rule"].steps[0].step


def test_config_hash_follows_the_config(project: Project) -> None:
    config = project.paths.config
    config.mkdir(parents=True)
    (config / "risk_score.yaml").write_text("a: 1\n", encoding="utf-8")
    first, _ = project.build()
    (config / "risk_score.yaml").write_text("a: 2\n", encoding="utf-8")
    second, _ = project.build()

    assert first.config_hash != second.config_hash
    assert list(first.config_sha256) == ["config/risk_score.yaml"]


def test_no_synthetic_module_is_imported() -> None:
    code = (
        "import sys, warden.eval.bench_v2.report\n"
        "bad = [m for m in ('warden.ui.demo_data', 'warden.eval.synthetic_bench') "
        "if m in sys.modules]\n"
        "sys.exit(1 if bad else 0)\n"
    )
    done = subprocess.run(  # noqa: S603 -- this interpreter, a constant script
        [sys.executable, "-c", code], check=False, capture_output=True
    )
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")


# --- ablations (FR-EV2-04) -------------------------------------------------------------------


def write_ablation_file(project: Project, run: AblationRun) -> None:
    slug = run.name.lower().replace(" ", "_")
    folder = project.paths.runs_dir / "bench_v2" / run.suite / "ablations" / slug / run.method
    (folder / "dev").mkdir(parents=True)
    (folder / "dev" / "ablation.json").write_text(run.model_dump_json(), encoding="utf-8")


def ablation(rows: Sequence[tuple[str, str | None, str | None]]) -> AblationRun:
    return AblationRun(
        name="no typed facts",
        suite="real_alerts",
        method="ml",
        mode=None,
        split="dev",
        rows=[AblationPrediction(alert_id=i, full=f, ablated=a) for i, f, a in rows],
    )


def test_ablations_that_were_not_run_say_what_they_need(project: Project) -> None:
    measured, text = project.build()

    assert [a.name for a in measured.ablations] == [
        "no typed facts",
        "no challenger",
        "no ML evidence",
    ]
    assert all(a.agent_run_needed and not a.results for a in measured.ablations)
    body = section(text, "DEV")
    for name in ("no challenger", "no ML evidence"):
        (row,) = table_rows(body, name)
        assert "needs an agent run" in " ".join(row)
    facts = [" ".join(row) for row in table_rows(body, "no typed facts")]
    assert len(facts) == 2
    assert "run_no_typed_facts" in facts[0]
    assert "needs an agent run" in facts[1]


def test_an_ablation_file_is_rendered_with_both_arms(project: Project) -> None:
    project.suite("real_alerts", real_alerts_rows())
    rows = [("d1", "benign", "attack"), ("d2", "benign", "benign"), ("d3", "attack", None)]
    write_ablation_file(project, ablation([*rows, ("d4", "attack", "attack")]))

    measured, text = project.build()

    facts, challenger, _ = measured.ablations
    assert (facts.status, facts.split, facts.agent_run_needed) == ("ok", "dev", True)
    assert challenger.status == "not run"
    (scores,) = facts.results
    assert (scores.suite, scores.method, scores.n_run, scores.n_split) == (
        "real_alerts",
        "ml",
        4,
        4,
    )
    assert scores.full_decided.report.f1 == 1.0
    assert scores.ablated_decided.report.coverage == 0.75
    assert scores.ablated_strict.report.fn == 1
    body = section(text, "DEV")
    header = next(line for line in body.splitlines() if line.startswith("| Ablation"))
    for word in ("decided", "strict", "Coverage"):
        assert word in header
    row, agents = table_rows(body, "no typed facts")
    assert row[1:4] == ["real_alerts", "ml", "4 of 4"]
    assert row[4].startswith("1.000 [")
    assert "needs an agent run" in " ".join(agents)
    # The numbers are of dev: none of them reaches a test section.
    assert "no typed facts" not in text.split("## DEV")[0]


@pytest.mark.parametrize("fault", ["test alert", "test split", "no manifest"])
def test_an_ablation_that_reaches_past_dev_stops_the_report(project: Project, fault: str) -> None:
    if fault != "no manifest":
        project.suite("real_alerts", real_alerts_rows())
    write_ablation_file(project, ablation([("t1" if fault == "test alert" else "d1", None, None)]))
    if fault == "test split":
        (path,) = project.paths.runs_dir.rglob("ablation.json")
        text = path.read_text(encoding="utf-8").replace('"split":"dev"', '"split":"test"')
        path.write_text(text, encoding="utf-8")

    with pytest.raises(ReportError):
        build_report(project.paths, project.out)
    assert not (project.out / "summary.json").exists()


# --- the command -----------------------------------------------------------------------------


@pytest.fixture
def cli_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Project]:
    """The project as the command finds it: its own folder and data directory."""
    (tmp_path / "pyproject.toml").write_text('name = "warden"\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("WARDEN_DATA_DIR", str(tmp_path / "data"))
    reset_caches()
    yield Project(tmp_path.resolve())
    reset_caches()


def test_the_command_writes_the_final_report(cli_project: Project) -> None:
    add_real_alerts(cli_project)

    done = CliRunner().invoke(app, ["bench", "report"])

    assert done.exit_code == 0, done.output
    out = cli_project.paths.final_reports / "bench_v2"
    assert (out / "summary.json").is_file()
    assert (out / "tables.md").is_file()
    assert "summary.json" in done.output


def test_the_command_fails_in_one_line(cli_project: Project) -> None:
    add_real_alerts(cli_project)
    (cli_project.bench("real_alerts") / "test_runs.jsonl").write_text(
        "SECRET-LOG-TEXT\n", encoding="utf-8"
    )

    done = CliRunner().invoke(app, ["bench", "report"])

    assert done.exit_code == 1
    assert done.output.startswith("bench report: cannot read")
    assert len(done.output.strip().splitlines()) == 1
    assert "SECRET" not in done.output
    assert not (cli_project.paths.final_reports / "bench_v2" / "summary.json").exists()


def test_an_unexpected_error_never_prints_log_text(
    cli_project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(paths: WardenPaths, out_dir: Path) -> None:
        raise KeyError("SECRET-LOG-TEXT")

    monkeypatch.setattr("warden.cli.build_bench_report", fail)

    done = CliRunner().invoke(app, ["bench", "report"])

    assert done.exit_code == 1
    assert done.output.strip() == "bench report: KeyError"


def test_a_report_after_the_freeze_never_overwrites_the_frozen_one(tmp_path: Path) -> None:
    paths = WardenPaths(tmp_path, tmp_path / "data", tmp_path / "keys")
    frozen = paths.final_reports / "bench_v2"
    assert report_dir(paths) == frozen
    frozen.mkdir(parents=True)
    (frozen / "freeze.json").write_text("{}", encoding="utf-8")
    assert report_dir(paths) == paths.final_reports / "after_freeze"
