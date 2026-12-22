"""Run one method over one split of a suite and keep one result per alert (ARCHITECTURE §17.8).

Results are resumed by alert id. On a ``test*`` split a written result is never computed again,
and the test lock is taken before the method starts. Printed text holds counts, metrics and
cleaned attack-step names only, never anything from an alert or an event.
"""

from __future__ import annotations

import math
import os
import random
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import get_args

import pandas as pd

from warden.detection.risk_score import load_weights, score_alert
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2.context import BenchContext
from warden.eval.bench_v2.freeze import load_manifest
from warden.eval.bench_v2.test_lock import check_and_log_test_run
from warden.eval.metrics_v2 import binary_report, cluster_bootstrap_ci
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.bench_v2 import (
    BenchV2Item,
    BenchV2Manifest,
    BinaryLabel,
    Method,
    MethodResult,
    SplitV2,
    Suite,
)

RESULTS_NAME = "results.parquet"
_CHECKPOINT = 25  # results between two writes of the file
_MODES = ("blind", "informed")
_NO_MODE: tuple[Method, ...] = ("rule", "novelty", "ml")
_ONE_SPLIT_SUITES: tuple[Suite, ...] = ("ait_rm", "ait_santos", "real_web")
# Only these have labels that support percentages (§17.8).
_PERCENT_SUITES: tuple[Suite, ...] = ("windows", "real_alerts")
_METRICS = (
    "accuracy",
    "balanced_accuracy",
    "precision",
    "recall",
    "f1",
    "mcc",
    "missed_attack_rate",
)
_NAME_WIDTH = 64

MethodFn = Callable[[BenchContext, Sequence[BenchV2Item], str | None], Iterator[MethodResult]]


class RunError(RuntimeError):
    """A run cannot go ahead, or its results cannot be trusted."""


@dataclass(frozen=True)
class RunReport:
    suite: Suite
    method: Method
    mode: str | None
    split: SplitV2
    items: tuple[BenchV2Item, ...]  # the selected alerts
    results: tuple[MethodResult, ...]  # one per item, in the same order
    computed: int
    skipped: int  # already in the results file
    results_path: Path


def _rule(
    ctx: BenchContext, items: Sequence[BenchV2Item], mode: str | None
) -> Iterator[MethodResult]:
    """The rule risk score (§17.4). Neighbour alerts come from the alert's own split only."""
    weights = load_weights(ctx.paths.config / "risk_score.yaml")
    if not ctx.paths.warden_db.is_file():
        raise RunError(f"no event store at {ctx.paths.warden_db}: build the suite first")
    alerts = EventStore(ctx.paths.warden_db).load_alerts()
    by_id = {alert.alert_id: alert for alert in alerts}
    manifest = load_manifest(ctx.paths.bench_manifest_file)
    split_of = {item.alert_id: item.split for item in manifest.items}
    pools: dict[SplitV2, defaultdict[str, list[Alert]]] = {}
    for item in items:
        alert = by_id.get(item.alert_id)
        if alert is None or alert_sha256(alert) != item.sha256:
            raise RunError("the stored alerts and the manifest differ: freeze the suite again")
        if item.split not in pools:
            # An alert the manifest left out has no split; it belongs where there is only one.
            default = item.split if ctx.suite in _ONE_SPLIT_SUITES else None
            pools[item.split] = defaultdict(list)
            for other in alerts:
                if split_of.get(other.alert_id, default) == item.split:
                    pools[item.split][other.host].append(other)
        started = time.perf_counter()
        risk = score_alert(alert, pools[item.split][alert.host], weights)
        yield MethodResult(
            alert_id=item.alert_id,
            suite=ctx.suite,
            split=item.split,
            method="rule",
            mode=None,
            prediction="attack" if risk.score >= weights.decision_threshold else "benign",
            score=risk.score,
            latency_s=time.perf_counter() - started,
            calls=0,
            tokens=0,
            errors=[],
        )


# Later tasks register novelty, ml, agents and hybrid.
METHODS: dict[Method, MethodFn] = {"rule": _rule}


def results_path(ctx: BenchContext, *, method: Method, mode: str | None, split: SplitV2) -> Path:
    name = method if mode is None else f"{method}-{mode}"
    return ctx.paths.runs_dir / "bench_v2" / ctx.suite / name / split / RESULTS_NAME


def _read_results(path: Path, key: tuple[object, ...]) -> dict[str, MethodResult]:
    if not path.exists():
        return {}
    found: dict[str, MethodResult] = {}
    try:
        for row in pd.read_parquet(path).to_dict(orient="records"):
            values = {
                str(name): None if isinstance(value, float) and math.isnan(value) else value
                for name, value in row.items()
            }
            values["errors"] = list(row["errors"])
            result = MethodResult.model_validate(values)
            if (result.suite, result.split, result.method, result.mode) != key:
                raise ValueError("a row of another run")
            if result.alert_id in found:
                raise ValueError("an alert appears twice")
            found[result.alert_id] = result
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise RunError(f"cannot trust the results file {path}: {type(exc).__name__}") from exc
    return found


def _write_results(path: Path, results: dict[str, MethodResult]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    rows = [results[alert_id].model_dump() for alert_id in sorted(results)]
    pd.DataFrame(rows).to_parquet(partial, index=False)
    os.replace(partial, path)


def _select(
    manifest: BenchV2Manifest, split: SplitV2, limit: int | None, seed: int
) -> list[BenchV2Item]:
    items = sorted((i for i in manifest.items if i.split == split), key=lambda i: i.alert_id)
    if not items:
        raise RunError(f"no alerts in split {split!r} of suite {manifest.suite}: nothing to run")
    if len({item.alert_id for item in items}) != len(items):
        raise RunError("the manifest lists an alert twice")
    if limit is not None and limit < len(items):
        picked = random.Random(seed).sample(items, limit)  # noqa: S311
        items = sorted(picked, key=lambda i: i.alert_id)
    return items


def _check_arguments(
    ctx: BenchContext,
    manifest: BenchV2Manifest,
    method: Method,
    split: SplitV2,
    mode: str | None,
    limit: int | None,
) -> None:
    if method not in METHODS:
        raise RunError(f"method {method!r} is not available; choose from: {', '.join(METHODS)}")
    if split not in get_args(SplitV2):
        raise RunError(f"unknown split: {split!r}")
    if mode is not None and (mode not in _MODES or method in _NO_MODE):
        raise RunError(f"method {method!r} does not take mode {mode!r}")
    if limit is not None and limit < 1:
        raise RunError("limit must be at least 1")
    if manifest.suite != ctx.suite:
        raise RunError(f"the manifest is of suite {manifest.suite}, not {ctx.suite}")
    if method == "rule" and ctx.suite == "real_alerts":
        raise RunError("the rule method does not apply to real_alerts: no rule of ours raised them")


def run_method(
    ctx: BenchContext,
    manifest: BenchV2Manifest,
    *,
    method: Method,
    split: SplitV2,
    mode: str | None = None,
    limit: int | None = None,
    sample_seed: int = 0,
    force_rerun: bool = False,
) -> RunReport:
    """Run ``method`` over the split's alerts, or a seeded sample of ``limit`` of them.

    Alerts already in the results file are skipped. ``force_rerun`` opens the test lock; on a
    split that is never locked it computes every selected alert again instead.
    """
    _check_arguments(ctx, manifest, method, split, mode, limit)
    items = _select(manifest, split, limit, sample_seed)
    path = results_path(ctx, method=method, mode=mode, split=split)
    recompute = force_rerun and not split.startswith("test")
    results = {} if recompute else _read_results(path, (ctx.suite, split, method, mode))
    pending = [item for item in items if item.alert_id not in results]
    # Before the method starts, so that a crashed test run still counts.
    check_and_log_test_run(ctx, method=method, mode=mode, split=split, force=force_rerun)

    wanted = {item.alert_id for item in pending}
    done = 0
    if pending:
        try:
            for result in METHODS[method](ctx, pending, mode):
                expected = (ctx.suite, split, method, mode)
                if (
                    result.alert_id not in wanted
                    or (result.suite, result.split, result.method, result.mode) != expected
                ):
                    raise RunError(f"method {method!r} returned a result nobody asked for")
                wanted.remove(result.alert_id)
                results[result.alert_id] = result
                done += 1
                if done % _CHECKPOINT == 0:
                    _write_results(path, results)
        finally:
            if done:
                _write_results(path, results)
    if wanted:
        raise RunError(f"method {method!r} gave no result for {len(wanted)} alert(s)")
    return RunReport(
        suite=ctx.suite,
        method=method,
        mode=mode,
        split=split,
        items=tuple(items),
        results=tuple(results[item.alert_id] for item in items),
        computed=done,
        skipped=len(items) - done,
        results_path=path,
    )


# --- printing -------------------------------------------------------------------------------


def _clean(name: str) -> str:
    """A dataset's step name as printable, short ASCII."""
    short = name[:_NAME_WIDTH]
    return "".join(c if c.isascii() and c.isprintable() else "?" for c in short)


def _cell(value: float | None, interval: tuple[float, float] | None) -> str:
    text = "n/a" if value is None else f"{value:.3f}"
    if interval is not None:
        text += f" [{interval[0]:.3f}, {interval[1]:.3f}]"
    return f"{text:<24}"


def _metric_lines(report: RunReport) -> list[str]:
    scored = [
        (item.label, result.prediction, item.group)
        for item, result in zip(report.items, report.results, strict=True)
        if item.label != "unlabelled"
    ]
    if not scored:
        return ["no labelled alerts in this split"]
    labels: list[BinaryLabel] = [label for label, _, _ in scored]
    predictions = [prediction for _, prediction, _ in scored]
    groups = [group for _, _, group in scored]
    views = [binary_report(labels, predictions, strict=strict) for strict in (False, True)]
    first = views[0]
    lines = [
        f"coverage {first.coverage:.3f} ({first.decided} of {first.n} decided)",
        f"attack {labels.count('attack')}  benign {labels.count('benign')}  "
        f"groups {len(set(groups))}",
    ]
    for name, view in zip(("decided", "strict "), views, strict=True):
        lines.append(f"{name}: tp {view.tp}  fp {view.fp}  fn {view.fn}  tn {view.tn}")
    lines.append(f"{'metric [95% interval]':<22}{'decided':<24}strict")
    for metric in _METRICS:
        cells = []
        for strict, view in zip((False, True), views, strict=True):

            def value(
                a: Sequence[BinaryLabel],
                b: Sequence[BinaryLabel | None],
                *,
                strict: bool = strict,
                metric: str = metric,
            ) -> float | None:
                found: float | None = getattr(binary_report(a, b, strict=strict), metric)
                return found

            interval = cluster_bootstrap_ci(labels, predictions, groups, value)
            cells.append(_cell(getattr(view, metric), interval))
        lines.append(f"{metric:<22}{''.join(cells)}".rstrip())
    return lines


def _count_lines(report: RunReport) -> list[str]:
    """Counts for the suites whose labels do not support percentages."""
    columns: tuple[BinaryLabel | None, ...] = ("attack", "benign", None)

    def row(name: str, counts: Counter[BinaryLabel | None]) -> str:
        cells = "".join(f"{counts[column]:>10}" for column in columns)
        return f"{name:<{_NAME_WIDTH}}{sum(counts.values()):>8}{cells}"

    by_label: defaultdict[str, Counter[BinaryLabel | None]] = defaultdict(Counter)
    by_step: defaultdict[str, Counter[BinaryLabel | None]] = defaultdict(Counter)
    for item, result in zip(report.items, report.results, strict=True):
        by_label[item.label][result.prediction] += 1
        for step in item.attack_steps:
            by_step[_clean(step)][result.prediction] += 1
    head = f"{'alerts':>8}{'->attack':>10}{'->benign':>10}{'abstained':>10}"
    lines = [
        "counts only for this suite (ARCHITECTURE 17.8)",
        f"{'label':<{_NAME_WIDTH}}{head}",
        *(row(name, by_label[name]) for name in sorted(by_label)),
    ]
    if by_step:
        lines.append(f"{'attack step (alerts that hold it)':<{_NAME_WIDTH}}{head}")
        lines.extend(row(name, by_step[name]) for name in sorted(by_step))
    return lines


def format_report(report: RunReport) -> str:
    mode = "" if report.mode is None else f"  mode {report.mode}"
    lines = [
        f"suite {report.suite}  split {report.split}  method {report.method}{mode}",
        f"alerts {len(report.items)} (computed {report.computed}, "
        f"already in the results file {report.skipped})",
    ]
    errors = sum(1 for result in report.results if result.errors)
    if errors:
        lines.append(f"alerts with errors: {errors}")
    body = _metric_lines if report.suite in _PERCENT_SUITES else _count_lines
    return "\n".join([*lines, *body(report)])
