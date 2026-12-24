"""Build ``summary.json`` and ``tables.md`` from the v2 results files (ARCHITECTURE §17.8).

Inputs, all read and never changed: each suite's manifest, stored alerts, label files and test-run
log, the runner's results files and the ``dev`` ablation files. A missing results file is
``not run``; a doubtful input stops the report before anything is written. Output holds counts,
metrics and cleaned dataset names only, never anything else from an alert or an event.
"""

from __future__ import annotations

import csv
import json
import os
import sqlite3
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC
from itertools import batched
from pathlib import Path
from typing import get_args

import numpy as np

from warden.canonical import canonical_json, sha256_hex
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2.ablation_runs import AblationError, read_ablations
from warden.eval.bench_v2.freeze import FreezeError, load_manifest
from warden.eval.bench_v2.runner import RESULTS_NAME, RunError, _read_results
from warden.eval.bench_v2.test_lock import LOG_NAME
from warden.eval.metrics_v2 import binary_report, cluster_bootstrap_ci
from warden.eval.stats import mcnemar_test
from warden.facts.build import other_share
from warden.ingest.event_store import EventStore
from warden.models.bench_v2 import (
    BenchV2Item,
    BenchV2Manifest,
    BinaryLabel,
    EventLabel,
    FileParse,
    Method,
    MethodResult,
    SplitV2,
    Suite,
)
from warden.models.facts import AlertFacts
from warden.models.measured import (
    Ablation,
    AblationName,
    AblationScores,
    BenignLoad,
    DayDecisions,
    Decisions,
    LoggedRun,
    McNemarPair,
    MeasuredResults,
    MethodEntry,
    Mode,
    ReferenceRow,
    ReviewResult,
    ScoreView,
    SplitResults,
    StepCoverage,
    StepRecall,
    SuiteResults,
)
from warden.models.metrics import LatencyMetrics
from warden.models.metrics_v2 import BinaryReport
from warden.paths import WardenPaths

SUMMARY_NAME = "summary.json"
TABLES_NAME = "tables.md"
SHEET_NAMES = ("review_sheet_a.csv", "review_sheet_b.csv")  # in the real_web bench folder

_ORDER: tuple[Suite, ...] = ("real_alerts", "windows", "real_web", "ait_santos", "ait_rm")
_TEST_SPLIT: dict[Suite, SplitV2] = {
    "real_alerts": "test",
    "windows": "test",
    "real_web": "test_real",
    "ait_santos": "test_ood",
}  # ait_rm has none
_REAL_WORLD: tuple[Suite, ...] = ("real_alerts", "real_web")
_PERCENT: tuple[Suite, ...] = ("real_alerts", "windows")  # labels that support percentages
_ANY = "any"  # a run in whatever mode satisfies the row
_LOG_METHODS: tuple[tuple[Method, str | None], ...] = (
    ("rule", None),
    ("ml", None),
    ("agents", "informed"),
    ("hybrid", _ANY),
)
# The rows of the test-split table of V6.2: shown as "not run" when their file is missing.
_EXPECTED: dict[Suite, tuple[tuple[Method, str | None], ...]] = {
    "real_alerts": (
        ("novelty", None),
        ("ml", None),
        ("agents", "blind"),
        ("agents", "informed"),
        ("hybrid", _ANY),
    ),
    "windows": (
        ("rule", None),
        ("novelty", None),
        ("ml", None),
        ("agents", _ANY),
        ("hybrid", _ANY),
    ),
    "real_web": _LOG_METHODS,
    "ait_santos": _LOG_METHODS,
}
_UNSAMPLED: tuple[Method, ...] = ("rule", "novelty", "ml")  # run on every alert of a test split
FREEZE_NAME = "freeze.json"
AFTER_FREEZE = "after_freeze"
_METRICS = (
    "coverage",
    "accuracy",
    "balanced_accuracy",
    "precision",
    "recall",
    "f1",
    "mcc",
    "missed_attack_rate",
)
_COUNTS = ("tp", "fp", "fn", "tn")
_PUBLISHED = ReferenceRow(
    name="published 16-LLM average",
    note="different split: the dataset paper's average of 16 LLMs on all 8,322 records",
    tpr=0.7971,
    fpr=0.4413,
    f1=0.7092,
)
_CONFIG_FILES = ("bench_v2.yaml", "risk_score.yaml", "models.yaml", "fact_polarity.yaml")
_HYBRID_KEYS = ("hybrid-informed", "hybrid", "hybrid-blind")
_REVIEW_LABELS = ("attack", "benign", "unsure", "")
_PARSE_FLOOR = 0.95
_OTHER_CEILING = 0.40
_NAME_WIDTH = 100
_LOOKUP = 500  # bound parameters per query

_Results = dict[str, dict[str, MethodResult]]  # method key -> alert id -> result


class ReportError(RuntimeError):
    """An input is missing where it must exist, or cannot be trusted. Never quotes a row."""


@dataclass(frozen=True)
class _AlertSummary:
    """All the report keeps of a stored alert: a whole one can name tens of thousands of events."""

    rule_title: str
    day: str  # UTC date of ``first_seen``


@dataclass(frozen=True)
class _SuiteData:
    suite: Suite
    paths: WardenPaths  # data == the suite root
    manifest: BenchV2Manifest
    alerts: dict[str, _AlertSummary] | None  # None: no store


def _clean(text: str) -> str:
    """Dataset text as short printable ASCII that cannot break a table or add markup."""
    short = text[:_NAME_WIDTH]
    return "".join(
        c if c.isascii() and c.isprintable() and c not in "|<>[]`" else "?" for c in short
    )


def _key(method: str, mode: str | None) -> str:
    return method if mode is None else f"{method}-{mode}"


# --- reading ---------------------------------------------------------------------------------


def _suite_paths(paths: WardenPaths, suite: Suite) -> WardenPaths:
    return replace(paths, data=paths.bench_v2_root / suite)


def _load_suite(paths: WardenPaths, suite: Suite) -> _SuiteData | None:
    inside = _suite_paths(paths, suite)
    if not inside.bench_manifest_file.is_file():
        return None
    try:
        manifest = load_manifest(inside.bench_manifest_file)
    except FreezeError as exc:
        raise ReportError(str(exc)) from None
    ids = {item.alert_id for item in manifest.items}
    if manifest.suite != suite or len(ids) != len(manifest.items):
        raise ReportError(f"{suite}: the manifest is of another suite or lists an alert twice")
    alerts: dict[str, _AlertSummary] | None = None
    if inside.warden_db.is_file():
        differ = f"{suite}: the stored alerts and the manifest differ"
        hashes = {item.alert_id: item.sha256 for item in manifest.items}
        alerts = {}
        try:
            for alert in EventStore(inside.warden_db).iter_alerts(hashes):
                if alert_sha256(alert) != hashes[alert.alert_id]:
                    raise ReportError(differ)
                day = alert.first_seen.astimezone(UTC).date().isoformat()
                alerts[alert.alert_id] = _AlertSummary(rule_title=alert.rule_title, day=day)
        except (sqlite3.Error, ValueError, OSError) as exc:
            raise ReportError(f"{suite}: cannot read the store: {type(exc).__name__}") from None
        if len(alerts) != len(hashes):
            raise ReportError(differ)
    return _SuiteData(suite=suite, paths=inside, manifest=manifest, alerts=alerts)


def _results(paths: WardenPaths, suite: Suite, split: SplitV2) -> _Results:
    found: _Results = {}
    for method in get_args(Method):
        for mode in (None, *get_args(Mode)):
            name = _key(method, mode)
            path = paths.runs_dir / "bench_v2" / suite / name / split / RESULTS_NAME
            if not path.exists():
                continue
            try:
                rows = _read_results(path, (suite, split, method, mode))
            except RunError as exc:
                raise ReportError(str(exc)) from None
            if rows:
                found[name] = rows
    return found


def _logged_runs(paths: WardenPaths, suite: Suite) -> list[LoggedRun]:
    path = _suite_paths(paths, suite).bench_dir / LOG_NAME
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as exc:
        raise ReportError(f"cannot read {path}: {type(exc).__name__}") from None
    runs: list[LoggedRun] = []
    for number, line in enumerate(lines, start=1):
        try:
            run = LoggedRun.model_validate_json(line)
        except ValueError:
            raise ReportError(f"cannot read {path}: bad record on line {number}") from None
        if run.suite != suite:
            raise ReportError(f"{path}: line {number} is of another suite")
        runs.append(run.model_copy(update={"at": _clean(run.at)}))
    return runs


def _parse_table(data: _SuiteData) -> list[FileParse]:
    path = data.paths.bench_dir / "parse_table.jsonl"
    if not path.is_file():
        return []
    try:
        with path.open(encoding="utf-8") as handle:
            rows = [FileParse.model_validate_json(line) for line in handle]
    except (OSError, ValueError) as exc:
        raise ReportError(f"cannot read {path}: {type(exc).__name__}") from None
    return [row.model_copy(update={"source_file": _clean(row.source_file)}) for row in rows]


def _facts(data: _SuiteData) -> dict[str, AlertFacts]:
    path = data.paths.bench_dir / "facts.jsonl"
    if not path.is_file():
        return {}
    try:
        with path.open(encoding="utf-8") as handle:
            rows = (AlertFacts.model_validate_json(line) for line in handle)
            return {row.alert_id: row for row in rows}
    except (OSError, ValueError) as exc:
        raise ReportError(f"cannot read {path}: {type(exc).__name__}") from None


# --- scores ----------------------------------------------------------------------------------


def _view(
    labels: list[BinaryLabel],
    predictions: list[BinaryLabel | None],
    groups: list[str],
    *,
    strict: bool,
) -> ScoreView:
    def measure(a: Sequence[BinaryLabel], b: Sequence[BinaryLabel | None]) -> BinaryReport:
        return binary_report(a, b, strict=strict)

    intervals: dict[str, tuple[float, float] | None] = {}
    for metric in _METRICS:
        interval = None
        # One group gives every resample the same rows: a zero-width interval would be made up.
        if len(set(groups)) > 1:
            interval = cluster_bootstrap_ci(
                labels,
                predictions,
                groups,
                lambda a, b, name=metric: getattr(measure(a, b), name),
            )
        intervals[metric] = interval
    return ScoreView(report=measure(labels, predictions), intervals=intervals)


def _views(
    items: Sequence[BenchV2Item], predictions: Sequence[BinaryLabel | None]
) -> tuple[ScoreView | None, ScoreView | None]:
    scored = [
        (item.label, prediction, item.group)
        for item, prediction in zip(items, predictions, strict=True)
        if item.label != "unlabelled"
    ]
    if not scored:
        return None, None
    labels: list[BinaryLabel] = [label for label, _, _ in scored]
    answers = [prediction for _, prediction, _ in scored]
    groups = [group for _, _, group in scored]
    return (
        _view(labels, answers, groups, strict=False),
        _view(labels, answers, groups, strict=True),
    )


def _majority(data: _SuiteData, items: Sequence[BenchV2Item]) -> list[BinaryLabel] | None:
    """Each alert type's majority label on ``dev``; an unseen type takes the majority of all of
    ``dev``. A tie says attack. The type is the code-made rule title of the stored alert.
    """
    if data.alerts is None:
        return None
    by_type: defaultdict[str, Counter[str]] = defaultdict(Counter)
    total: Counter[str] = Counter()
    for item in data.manifest.items:
        if item.split == "dev" and item.label != "unlabelled":
            by_type[data.alerts[item.alert_id].rule_title][item.label] += 1
            total[item.label] += 1
    if not total:
        return None
    predictions: list[BinaryLabel] = []
    for item in items:
        counts = by_type.get(data.alerts[item.alert_id].rule_title, total)
        predictions.append("attack" if counts["attack"] >= counts["benign"] else "benign")
    return predictions


def _references(data: _SuiteData, items: Sequence[BenchV2Item]) -> list[ReferenceRow]:
    """The three reference rows of ``real_alerts`` over ``items`` (FR-EV2-08)."""
    always: list[BinaryLabel] = ["attack"] * len(items)
    decided, strict = _views(items, always)
    rows = [
        ReferenceRow(
            name="always-attack",
            note="every alert called an attack",
            decided=decided,
            strict=strict,
        )
    ]
    majority = _majority(data, items)
    decided, strict = (None, None) if majority is None else _views(items, majority)
    rows.append(
        ReferenceRow(
            name="attack-type majority (dev)",
            note="each attack type's majority label, fitted on dev",
            decided=decided,
            strict=strict,
        )
    )
    return [*rows, _PUBLISHED]


def _step_recall(
    items: Sequence[BenchV2Item], results: dict[str, MethodResult]
) -> list[StepRecall]:
    by_step: defaultdict[str, Counter[BinaryLabel | None]] = defaultdict(Counter)
    for item in items:
        if item.label == "attack" and item.alert_id in results:
            for step in set(item.attack_steps):
                by_step[step][results[item.alert_id].prediction] += 1
    rows = []
    for step, counts in sorted(by_step.items()):
        total = sum(counts.values())
        decided = counts["attack"] + counts["benign"]
        rows.append(
            StepRecall(
                step=_clean(step),
                alerts=total,
                attack=counts["attack"],
                benign=counts["benign"],
                abstained=counts[None],
                recall_decided=counts["attack"] / decided if decided else None,
                recall_strict=counts["attack"] / total,
            )
        )
    return rows


def _mcnemar(items: Sequence[BenchV2Item], results: _Results, keys: list[str]) -> list[McNemarPair]:
    pairs = []
    for index, first in enumerate(keys):
        for second in keys[index + 1 :]:
            common = [
                (item.label, results[first][item.alert_id], results[second][item.alert_id])
                for item in items
                if item.label != "unlabelled"
                and item.alert_id in results[first]
                and item.alert_id in results[second]
            ]
            both = [
                row
                for row in common
                if row[1].prediction is not None and row[2].prediction is not None
            ]
            views = (("strict", common), ("decided", both))
            for view, rows in views:
                result = None
                if rows:
                    result = mcnemar_test(
                        [a.prediction == label for label, a, _ in rows],
                        [b.prediction == label for label, _, b in rows],
                    )
                pairs.append(
                    McNemarPair(
                        first=first, second=second, view=view, n_paired=len(rows), result=result
                    )
                )
    return pairs


# --- log suites ------------------------------------------------------------------------------


def _decisions(ids: Sequence[str], results: dict[str, MethodResult]) -> Decisions:
    counts = Counter(results[i].prediction if i in results else "none" for i in ids)
    return Decisions(
        escalated=counts["attack"],
        closed=counts["benign"],
        to_human=counts[None],
        no_result=counts["none"],
    )


def _step_coverage(
    data: _SuiteData, split_ids: set[str], results: _Results
) -> list[StepCoverage] | None:
    """Per labelled step: labelled lines, the alerts with a trigger event in it, and each run
    method's decisions on them.

    Labelled events and trigger ids can both run to millions, so neither is held: the labels go
    to a temporary database on disk and the alerts are read one at a time.
    """
    path = data.paths.bench_dir / "event_labels.jsonl"
    if data.alerts is None or not path.is_file():
        return None
    lines: Counter[tuple[str, str]] = Counter()  # (organisation, step)
    holding: defaultdict[tuple[str, str], set[str]] = defaultdict(set)
    db = sqlite3.connect("")  # temporary, deleted on close
    try:
        db.execute("CREATE TABLE labelled (event_id TEXT, organisation TEXT, step TEXT)")
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                row = EventLabel.model_validate_json(line)
                folder = row.source_file.split("/", 1)[0]
                organisation = folder if data.suite == "real_web" else ""
                for step in set(row.labels):
                    lines[organisation, step] += 1
                    db.execute(
                        "INSERT INTO labelled VALUES (?, ?, ?)", (row.event_id, organisation, step)
                    )
        db.execute("CREATE INDEX labelled_event ON labelled (event_id)")
        for alert in EventStore(data.paths.warden_db).iter_alerts(split_ids):
            for chunk in batched(alert.trigger_event_ids, _LOOKUP):
                marks = ", ".join("?" for _ in chunk)
                query = f"SELECT organisation, step FROM labelled WHERE event_id IN ({marks})"  # noqa: S608
                for organisation, step in db.execute(query, chunk):
                    holding[organisation, step].add(alert.alert_id)
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise ReportError(f"{data.suite}: cannot match {path}: {type(exc).__name__}") from None
    finally:
        db.close()
    rows = []
    for (organisation, step), count in sorted(lines.items()):
        ids = sorted(holding[organisation, step])
        rows.append(
            StepCoverage(
                organisation=_clean(organisation) if organisation else None,
                step=_clean(step),
                labelled_lines=count,
                covered=bool(ids),
                alerts=len(ids),
                decisions={key: _decisions(ids, found) for key, found in results.items()},
            )
        )
    return rows


def _days(data: _SuiteData, results: dict[str, MethodResult]) -> list[DayDecisions]:
    if data.alerts is None:
        return []
    by_day: defaultdict[str, list[str]] = defaultdict(list)
    for alert_id in results:
        by_day[data.alerts[alert_id].day].append(alert_id)
    rows = []
    for day, ids in sorted(by_day.items()):
        found = _decisions(ids, results)
        rows.append(
            DayDecisions(
                day=day, escalated=found.escalated, closed=found.closed, to_human=found.to_human
            )
        )
    return rows


def _read_sheet(path: Path, known: set[str]) -> dict[str, str]:
    """``alert id -> reviewer label``; a blank label stays blank."""
    labels: dict[str, str] = {}
    try:
        with path.open(encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                alert_id = row.get("alert_id") or ""
                label = (row.get("reviewer_label") or "").strip().lower()
                if alert_id not in known or alert_id in labels or label not in _REVIEW_LABELS:
                    raise ReportError(
                        f"{path.name}: a row has an unknown or repeated alert or an unknown label"
                    )
                labels[alert_id] = label
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise ReportError(f"cannot read {path}: {type(exc).__name__}") from None
    return labels


def _hybrid_key(results: _Results) -> str | None:
    return next((key for key in _HYBRID_KEYS if key in results), None)


def hybrid_results(
    paths: WardenPaths, suite: Suite, split: SplitV2
) -> tuple[str, dict[str, MethodResult]] | None:
    """The hybrid results a split is judged by (informed before blind), or None if there are
    none. The review sheets are drawn from the same ones."""
    found = _results(paths, suite, split)
    key = _hybrid_key(found)
    return None if key is None else (key, found[key])


def _review(data: _SuiteData | None, results: _Results) -> ReviewResult:
    pending = "not yet reviewed"
    if data is None:
        return ReviewResult(status=pending, reason="the suite is not built")
    paths = [data.paths.bench_dir / name for name in SHEET_NAMES]
    if not all(path.is_file() for path in paths):
        return ReviewResult(status=pending, reason="two review sheets are needed")
    known = {item.alert_id for item in data.manifest.items if item.split == "test_real"}
    first, second = (_read_sheet(path, known) for path in paths)
    if set(first) != set(second):
        raise ReportError("the two review sheets do not label the same alerts")
    if not first or "" in first.values() or "" in second.values():
        return ReviewResult(status=pending, reason="a sheet is not filled in")
    method = _hybrid_key(results)
    if method is None:
        return ReviewResult(status=pending, reason="no hybrid results to judge")
    agreed = {i: a for i, a in first.items() if a != "unsure" and a == second[i]}
    decisions = results[method]
    tallies: Counter[tuple[BinaryLabel | None, str]] = Counter(
        (decisions[i].prediction, label) for i, label in agreed.items() if i in decisions
    )
    escalated_attack = tallies["attack", "attack"]
    escalated = escalated_attack + tallies["attack", "benign"]
    closed_attack = tallies["benign", "attack"]
    return ReviewResult(
        status="reviewed",
        reason="both sheets are filled",
        method=method,
        sampled=len(first),
        left_out=len(first) - len(agreed),
        escalated_agreed=escalated,
        escalated_attack=escalated_attack,
        precision=escalated_attack / escalated if escalated else None,
        closed_agreed=closed_attack + tallies["benign", "benign"],
        closed_attack=closed_attack,
    )


# --- one split, one suite --------------------------------------------------------------------


def _rows_of(suite: Suite, results: _Results, *, dev: bool) -> list[tuple[str, Method, str | None]]:
    """``(key, method, mode)`` in method order: what ran, and on a test split what should have."""
    expected = () if dev else _EXPECTED.get(suite, ())
    rows: list[tuple[str, Method, str | None]] = []
    for method in get_args(Method):
        wanted = {mode for name, mode in expected if name == method}
        ran = [mode for mode in (None, *get_args(Mode)) if _key(method, mode) in results]
        if _ANY in wanted:
            wanted = set() if ran else {None}
        for mode in (None, *get_args(Mode)):
            if mode in ran or mode in wanted:
                rows.append((_key(method, mode), method, mode))
    return rows


def _entry(
    data: _SuiteData,
    items: Sequence[BenchV2Item],
    method: Method,
    mode: str | None,
    results: dict[str, MethodResult] | None,
) -> MethodEntry:
    entry = MethodEntry(method=method, mode=mode, status="not run", n_split=len(items), n_run=0)
    if results is None:
        return entry
    ran = [item for item in items if item.alert_id in results]
    rows = [results[item.alert_id] for item in ran]
    seconds = [row.latency_s for row in rows]
    update: dict[str, object] = {
        "status": "ok",
        "n_run": len(rows),
        "errors": sum(1 for row in rows if row.errors),
        "latency": LatencyMetrics(
            p50=float(np.percentile(seconds, 50)),
            p95=float(np.percentile(seconds, 95)),
            n=len(seconds),
        ),
        "mean_calls": sum(row.calls for row in rows) / len(rows),
        "mean_tokens": sum(row.tokens for row in rows) / len(rows),
    }
    if data.suite in _PERCENT:
        update["decided"], update["strict"] = _views(ran, [row.prediction for row in rows])
        update["steps"] = _step_recall(ran, results)
        if data.suite == "real_alerts" and len(ran) < len(items):
            update["references"] = _references(data, ran)[:2]
    if data.suite == "real_web":
        update["days"] = _days(data, results)
    return entry.model_copy(update=update)


def _split_results(
    data: _SuiteData, split: SplitV2, results: _Results, facts: dict[str, AlertFacts]
) -> SplitResults | None:
    items = sorted((i for i in data.manifest.items if i.split == split), key=lambda i: i.alert_id)
    ids = {item.alert_id for item in items}
    for name, rows in results.items():
        if not rows.keys() <= ids:
            raise ReportError(
                f"{data.suite} {split} {name}: a result is for an alert outside the split"
            )
    if not items:
        return None
    methods = {
        key: _entry(data, items, method, mode, results.get(key))
        for key, method, mode in _rows_of(data.suite, results, dev=split == "dev")
    }
    ran = [key for key in methods if key in results]
    percent = data.suite in _PERCENT
    non_attack = [item.alert_id for item in items if item.label != "attack"]
    load = {}
    if not percent:
        for key in ran:
            found = _decisions(non_attack, results[key])
            load[key] = BenignLoad(raised=len(non_attack), **found.model_dump())
    known = [facts[item.alert_id] for item in items if item.alert_id in facts]
    labels = Counter(item.label for item in items)
    return SplitResults(
        split=split,
        is_dev=split == "dev",
        alerts=len(items),
        attack=labels["attack"],
        benign=labels["benign"],
        unlabelled=labels["unlabelled"],
        groups=len({item.group for item in items}),
        methods=methods,
        references=_references(data, items) if data.suite == "real_alerts" else [],
        mcnemar=_mcnemar(items, results, ran) if percent else [],
        step_coverage=None
        if percent
        else _step_coverage(data, ids, {key: results[key] for key in ran}),
        benign_load=load,
        other_share=other_share(known) if known else None,
    )


def _suite_results(paths: WardenPaths, suite: Suite) -> tuple[SuiteResults, list[str]]:
    data = _load_suite(paths, suite)
    test_split = _TEST_SPLIT.get(suite)
    splits: list[SplitV2] = ["dev"] if test_split is None else [test_split, "dev"]
    found = {split: _results(paths, suite, split) for split in splits}
    if data is None and any(found.values()):
        raise ReportError(f"{suite}: there are results but no manifest")
    facts = {} if data is None else _facts(data)
    built = (
        {}
        if data is None
        else {split: _split_results(data, split, found[split], facts) for split in splits}
    )
    warnings = []
    test = built.get(test_split) if test_split is not None else None
    if test is not None:
        for key, entry in test.methods.items():
            if entry.status == "ok" and entry.method in _UNSAMPLED and entry.n_run < entry.n_split:
                warnings.append(
                    f"{suite} {test.split} {key}: results for {entry.n_run} of "
                    f"{entry.n_split} alerts; the run is not finished"
                )
    ran = any(
        entry.status == "ok"
        for split in built.values()
        if split is not None
        for entry in split.methods.values()
    )
    results = SuiteResults(
        suite=suite,
        real_world=suite in _REAL_WORLD,
        status="ok" if ran else "not run",
        test=test,
        dev=built.get("dev"),
        parse=[] if data is None else _parse_table(data),
        review=_review(data, found["test_real"]) if suite == "real_web" else None,
    )
    return results, warnings


def _ablations(paths: WardenPaths) -> list[Ablation]:
    """Each ablation with the scores of every file there is, on ``dev`` alerts only."""
    try:
        runs = read_ablations(paths)
    except AblationError as exc:
        raise ReportError(str(exc)) from None
    scores: defaultdict[str, list[AblationScores]] = defaultdict(list)
    for run in runs:  # read_ablations has checked every alert against the dev split
        manifest = load_manifest(paths.bench_v2_root / run.suite / "bench" / "manifest.json")
        dev = {item.alert_id: item for item in manifest.items if item.split == "dev"}
        rows = sorted(run.rows, key=lambda row: row.alert_id)
        items = [dev[row.alert_id] for row in rows]
        full_decided, full_strict = _views(items, [row.full for row in rows])
        ablated_decided, ablated_strict = _views(items, [row.ablated for row in rows])
        scores[run.name].append(
            AblationScores(
                suite=run.suite,
                method=run.method,
                mode=run.mode,
                n_split=len(dev),
                n_run=len(rows),
                full_decided=full_decided,
                full_strict=full_strict,
                ablated_decided=ablated_decided,
                ablated_strict=ablated_strict,
            )
        )
    return [
        Ablation(
            name=name,
            status="ok" if scores[name] else "not run",
            agent_run_needed=not any(found.method == "agents" for found in scores[name]),
            results=scores[name],
        )
        for name in get_args(AblationName)
    ]


def _config_hashes(paths: WardenPaths) -> dict[str, str]:
    files = [paths.config / name for name in _CONFIG_FILES]
    files += sorted(paths.prompts.rglob("*"))
    return {
        path.relative_to(paths.root).as_posix(): sha256_hex(path.read_bytes())
        for path in files
        if path.is_file()
    }


# --- Markdown --------------------------------------------------------------------------------


def _number(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def _metric(view: ScoreView | None, metric: str) -> str:
    if view is None:
        return "n/a"
    value: float | None = getattr(view.report, metric)
    if value is None:
        return "n/a"
    interval = view.intervals[metric]
    bounds = "n/a" if interval is None else f"{interval[0]:.3f}, {interval[1]:.3f}"
    return f"{value:.3f} [{bounds}]"


def _table(header: Sequence[str], rows: Sequence[Sequence[object]]) -> list[str]:
    lines = [header, ["---"] * len(header), *rows]
    return ["", *("| " + " | ".join(str(cell) for cell in line) + " |" for line in lines), ""]


def _headline(suite: SuiteResults) -> list[str]:
    lines = ["## Headline: real_alerts, test split (production SOC alerts, unseen alert types)"]
    split = suite.test
    if split is None:
        return [*lines, "", "not run", ""]
    header: tuple[str, ...] = (
        "Method",
        "Alerts",
        "F1 decided [95% interval]",
        "F1 strict [95% interval]",
        "Coverage",
        "Missed attacks decided",
        "Missed attacks strict",
    )

    def row(name: str, alerts: str, a: ScoreView | None, b: ScoreView | None) -> list[str]:
        coverage = None if a is None else a.report.coverage
        return [
            name,
            alerts,
            _metric(a, "f1"),
            _metric(b, "f1"),
            _number(coverage),
            _metric(a, "missed_attack_rate"),
            _metric(b, "missed_attack_rate"),
        ]

    rows = []
    for key, entry in split.methods.items():
        if entry.status == "not run":
            rows.append([key, *["not run"] * (len(header) - 1)])
        else:
            alerts = f"{entry.n_run} of {entry.n_split}"
            rows.append(row(key, alerts, entry.decided, entry.strict))
    for reference in split.references:
        if reference.f1 is None:
            rows.append(row(reference.name, str(split.alerts), reference.decided, reference.strict))
        else:
            cells = [f"{reference.f1:.3f} (different split)", "n/a", "n/a", "n/a", "n/a"]
            rows.append([reference.name, "8322 (different split)", *cells])
    lines += _table(header, rows)
    lines.append(
        f"Published average: TPR {_PUBLISHED.tpr:.2%}, FPR {_PUBLISHED.fpr:.2%}, "
        f"F1 {_PUBLISHED.f1:.2%}; {_PUBLISHED.note}."
    )
    return [*lines, ""]


def _score_table(split: SplitResults) -> list[str]:
    header: tuple[str, ...] = (
        "Method",
        "Metric",
        "Decided [95% interval]",
        "Strict [95% interval]",
        "Coverage",
    )
    rows: list[list[str]] = []

    def computed(name: str, a: ScoreView | None, b: ScoreView | None) -> None:
        coverage = _number(None if a is None else a.report.coverage)
        rows.extend(
            [name, metric, _metric(a, metric), _metric(b, metric), coverage] for metric in _METRICS
        )
        for count in _COUNTS:
            values = ["n/a" if v is None else str(getattr(v.report, count)) for v in (a, b)]
            rows.append([name, count, *values, coverage])

    def reference(row: ReferenceRow, name: str) -> None:
        if row.f1 is None:
            computed(name, row.decided, row.strict)
            return
        for metric, value in (
            ("recall", row.tpr),
            ("false_positive_rate", row.fpr),
            ("f1", row.f1),
        ):
            rows.append([name, metric, f"{_number(value)} (different split)", "n/a", "n/a"])

    for key, entry in split.methods.items():
        if entry.status == "not run":
            rows.append([key, *["not run"] * (len(header) - 1)])
            continue
        computed(key, entry.decided, entry.strict)
        for row in entry.references:
            reference(row, f"{row.name}, on the {entry.n_run} alerts of {key}")
    for row in split.references:
        reference(row, row.name)
    return _table(header, rows) if rows else ["", "not run", ""]


def _latency_table(split: SplitResults) -> list[str]:
    header: tuple[str, ...] = (
        "Method",
        "Alerts",
        "p50 s",
        "p95 s",
        "Mean calls",
        "Mean tokens",
        "With errors",
    )
    rows: list[list[object]] = []
    for key, entry in split.methods.items():
        if entry.latency is None:
            rows.append([key, *["not run"] * (len(header) - 1)])
        else:
            rows.append(
                [
                    key,
                    entry.n_run,
                    _number(entry.latency.p50),
                    _number(entry.latency.p95),
                    _number(entry.mean_calls),
                    _number(entry.mean_tokens),
                    entry.errors,
                ]
            )
    return ["### Latency and cost", *(_table(header, rows) if rows else ["", "not run", ""])]


def _other_line(split: SplitResults) -> list[str]:
    share = split.other_share
    text = "not run" if share is None else f"{share:.1%}"
    if share is not None and share > _OTHER_CEILING:
        text += " (above 40%: vocabulary does not cover this environment)"
    return [f"Typed facts in an `other` bucket: {text}", ""]


def _parse_lines(parse: list[FileParse]) -> list[str]:
    if not parse:
        return ["### Parse rates", "", "not run", ""]
    lines = sum(row.lines for row in parse)
    records = sum(row.records for row in parse)
    low = [r for r in parse if r.parse_rate is not None and r.parse_rate < _PARSE_FLOOR]
    rate = f"{records / lines:.1%}" if lines else "n/a"
    out = [
        "### Parse rates",
        "",
        f"{len(parse)} files, {lines} lines, {records} records, "
        f"{sum(r.malformed for r in parse)} malformed, {sum(r.skipped for r in parse)} skipped, "
        f"parse rate {rate}. Files under 95%: {len(low)}.",
        "",
    ]
    if low:
        header: tuple[str, ...] = ("File", "Lines", "Records", "Malformed", "Skipped", "Parse rate")
        rows = [
            [r.source_file, r.lines, r.records, r.malformed, r.skipped, f"{r.parse_rate:.1%}"]
            for r in low
        ]
        out += _table(header, rows)
    return out


def _percent_section(split: SplitResults) -> list[str]:
    lines = [
        f"{split.alerts} alerts: {split.attack} attack, {split.benign} benign, "
        f"{split.groups} groups.",
        "",
        "### Scores per method",
        *_score_table(split),
        "### McNemar between methods (same alerts)",
    ]
    pairs = [
        [
            p.first,
            p.second,
            p.view,
            p.n_paired,
            "n/a" if p.result is None else p.result.n01,
            "n/a" if p.result is None else p.result.n10,
            "n/a" if p.result is None else f"{p.result.p_value:.4g}",
        ]
        for p in split.mcnemar
    ]
    header: tuple[str, ...] = (
        "First",
        "Second",
        "View",
        "Alerts",
        "Only first right",
        "Only second right",
        "p",
    )
    lines += _table(header, pairs) if pairs else ["", "not run: fewer than two methods", ""]
    lines.append("### Recall per attack step")
    steps = [
        [
            s.step,
            key,
            s.alerts,
            s.attack,
            s.benign,
            s.abstained,
            _number(s.recall_decided),
            _number(s.recall_strict),
            _number((s.attack + s.benign) / s.alerts),
        ]
        for key, entry in split.methods.items()
        for s in entry.steps
    ]
    header = (
        "Step",
        "Method",
        "Alerts",
        "Called attack",
        "Called benign",
        "Abstained",
        "Recall decided",
        "Recall strict",
        "Coverage",
    )
    lines += _table(header, sorted(steps, key=lambda r: str(r[0]))) if steps else ["", "none", ""]
    return [*lines, *_latency_table(split), *_other_line(split)]


def _log_section(split: SplitResults) -> list[str]:
    lines = [
        "Counts only for this suite (ARCHITECTURE 17.8).",
        f"{split.alerts} alerts: {split.attack} on labelled attack lines, "
        f"{split.alerts - split.attack} on unlabelled activity.",
        "",
        "### Step coverage",
    ]
    header: tuple[str, ...] = (
        "Organisation",
        "Step",
        "Labelled lines",
        "Covered by an alert",
        "Alerts",
        "Method",
        "Escalated",
        "Closed",
        "To a human",
        "No result",
    )
    rows: list[list[object]] = []
    for step in split.step_coverage or []:
        start = [
            step.organisation or "-",
            step.step,
            step.labelled_lines,
            "yes" if step.covered else "no",
            step.alerts,
        ]
        for key in split.methods:
            found = step.decisions.get(key)
            cells = (
                ["not run"] * 4
                if found is None
                else [found.escalated, found.closed, found.to_human, found.no_result]
            )
            rows.append([*start, key, *cells])
        if not split.methods:
            rows.append([*start, *["not run"] * 5])
    lines += _table(header, rows) if rows else ["", "not run", ""]
    lines += ["### Benign load", "", f"Alerts raised: {split.alerts - split.attack}."]
    header = ("Method", "Raised", "Escalated", "Closed", "To a human", "No result")
    rows = []
    for key in split.methods:
        load = split.benign_load.get(key)
        if load is None:
            rows.append([key, *["not run"] * (len(header) - 1)])
        else:
            rows.append(
                [key, load.raised, load.escalated, load.closed, load.to_human, load.no_result]
            )
    lines += _table(header, rows) if rows else ["", "not run", ""]
    days: list[list[object]] = [
        [d.day, key, d.escalated, d.closed, d.to_human]
        for key, entry in split.methods.items()
        for d in entry.days
    ]
    if days:
        header = ("Day", "Method", "Escalated", "Closed", "To a human")
        lines += ["### Alerts per day", *_table(header, sorted(days, key=lambda r: str(r[0])))]
    return [*lines, *_latency_table(split), *_other_line(split)]


def _review_lines(review: ReviewResult) -> list[str]:
    head = ["### Two-reviewer sample", ""]
    if review.status != "reviewed":
        return [*head, f"{review.status}: {review.reason}", ""]
    return [
        *head,
        f"{review.sampled} alerts sampled, {review.left_out} left out (unsure or disagreed). "
        f"Judged against {review.method}.",
        f"reviewed precision of escalated alerts: {_number(review.precision)} "
        f"({review.escalated_attack} of {review.escalated_agreed}).",
        f"Closed alerts the reviewers call an attack: {review.closed_attack} of "
        f"{review.closed_agreed}.",
        "",
    ]


def _suite_section(suite: SuiteResults) -> list[str]:
    world = "real-world" if suite.real_world else "not real-world"
    if suite.suite == "ait_rm":
        split = suite.dev
        title = f"## ait_rm (DEV split only, not a headline result; {world})"
    else:
        split = suite.test
        title = f"## {suite.suite} ({_TEST_SPLIT[suite.suite]} split; {world})"
    lines = [title, ""]
    if suite.suite not in _PERCENT:
        lines += _parse_lines(suite.parse)
    if split is None:
        lines += ["not run", ""]
    else:
        lines += _percent_section(split) if suite.suite in _PERCENT else _log_section(split)
    if suite.review is not None:
        lines += _review_lines(suite.review)
    return lines


def _ablation_lines(ablations: list[Ablation]) -> list[str]:
    header = (
        "Ablation",
        "Suite",
        "Method",
        "Alerts",
        "F1 decided with",
        "F1 decided without",
        "F1 strict with",
        "F1 strict without",
        "Coverage with",
        "Coverage without",
    )
    rows: list[list[str]] = []
    for ablation in ablations:
        for found in ablation.results:
            coverage = [
                _number(None if view is None else view.report.coverage)
                for view in (found.full_decided, found.ablated_decided)
            ]
            rows.append(
                [
                    ablation.name,
                    found.suite,
                    _key(found.method, found.mode),
                    f"{found.n_run} of {found.n_split}",
                    _metric(found.full_decided, "f1"),
                    _metric(found.ablated_decided, "f1"),
                    _metric(found.full_strict, "f1"),
                    _metric(found.ablated_strict, "f1"),
                    *coverage,
                ]
            )
        missing = []
        ran = {found.method for found in ablation.results}
        if ablation.name == "no typed facts" and "ml" not in ran:
            missing.append(("ml", "not run: run_no_typed_facts (no language model)"))
        if ablation.agent_run_needed:
            missing.append(("agents", "not run: needs an agent run"))
        rows += [[ablation.name, "-", method, why, *["-"] * 6] for method, why in missing]
    return [
        "### Ablations (DEV)",
        "",
        "`with`: the method as it is. `without`: the named part removed, on the same alerts. The "
        "`ml` arms are grouped cross-validation at the classifier's own threshold, uncalibrated: "
        "compare them with each other, not with the `ml` rows above.",
        *_table(header, rows),
    ]


def _markdown(measured: MeasuredResults) -> str:
    lines = [
        "# WARDEN-Bench v2: measured results",
        "",
        f"Configuration hash: {measured.config_hash}",
        "",
        "Decided: alerts with an answer. Strict: an abstention counts as wrong. "
        "`n/a`: not defined on these alerts. `not run`: no results file.",
        "",
        *_headline(measured.suites["real_alerts"]),
    ]
    for suite in measured.suites.values():
        lines += _suite_section(suite)
    lines += ["## DEV split numbers (not a headline result)", ""]
    for suite in measured.suites.values():
        split = suite.dev
        if suite.suite in _PERCENT and split is not None and split.methods:
            lines += [f"### {suite.suite} (DEV)", ""]
            if suite.suite == "real_alerts":
                lines += ["The attack-type majority is fitted on these same alerts.", ""]
            lines += _score_table(split)
    lines += _ablation_lines(measured.ablations)
    forced = [run for run in measured.test_runs if run.forced]
    lines += ["## Forced re-runs", ""]
    if forced:
        rows = [[r.at, r.suite, r.method, r.mode or "-", r.split] for r in forced]
        lines += _table(("At", "Suite", "Method", "Mode", "Split"), rows)
    else:
        lines += [f"none ({len(measured.test_runs)} test runs logged)", ""]
    lines += ["## Warnings", ""]
    lines += [f"- {warning}" for warning in measured.warnings] or ["none"]
    return "\n".join(lines) + "\n"


# --- the report ------------------------------------------------------------------------------


def _write(path: Path, text: str) -> None:
    partial = path.with_name(path.name + ".partial")
    partial.write_text(text, encoding="utf-8", newline="\n")
    os.replace(partial, path)


def report_dir(paths: WardenPaths) -> Path:
    """Where a report is written: beside the frozen report once there is one, never over it."""
    frozen = paths.final_reports / "bench_v2"
    if (frozen / FREEZE_NAME).is_file():
        return paths.final_reports / AFTER_FREEZE
    return frozen


def build_report(paths: WardenPaths, out_dir: Path) -> MeasuredResults:
    """Read every suite's results and write ``summary.json`` and ``tables.md`` into ``out_dir``."""
    suites: dict[Suite, SuiteResults] = {}
    runs: list[LoggedRun] = []
    warnings: list[str] = []
    for suite in _ORDER:
        suites[suite], found = _suite_results(paths, suite)
        warnings += found
        logged = _logged_runs(paths, suite)
        runs += logged
        test = suites[suite].test
        if test is not None:
            seen = {(run.method, run.mode, run.split) for run in logged}
            warnings += [
                f"{suite} {test.split} {key}: results exist but no logged run"
                for key, entry in test.methods.items()
                if entry.status == "ok" and (entry.method, entry.mode, test.split) not in seen
            ]
    hashes = _config_hashes(paths)
    measured = MeasuredResults(
        config_hash=sha256_hex(canonical_json(hashes)),
        config_sha256=hashes,
        suites=suites,
        test_runs=runs,
        warnings=warnings,
        ablations=_ablations(paths),
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    # Not sort_keys: the order of the suites is part of the report.
    summary = json.dumps(measured.model_dump(mode="json"), indent=2, ensure_ascii=True)
    _write(out_dir / TABLES_NAME, _markdown(measured))
    _write(out_dir / SUMMARY_NAME, summary + "\n")
    return measured
