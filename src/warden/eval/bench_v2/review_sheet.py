"""The two-reviewer sheets of ``real_web`` (``warden bench review-sheet``, TASKS V6.2).

60 alerts with seed 0: 30 that the hybrid method escalated and 30 that it closed, written twice
as ``bench/review_sheet_a.csv`` and ``_b.csv``, where the report reads them. The rows are those of
the shadow sheet without its ``risk`` and ``ml`` columns, in time order, so that a reviewer cannot
see what WARDEN decided. Cells hold rule titles, counts, field names and typed facts, never a
field value, and none runs as a formula. A sheet a reviewer has written in is never overwritten.
"""

from __future__ import annotations

import csv
import io
import os
import random
import sqlite3
from collections.abc import Mapping
from pathlib import Path

from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2.context import BenchContext, assert_inside_bench
from warden.eval.bench_v2.freeze import FreezeError, load_manifest
from warden.eval.bench_v2.report import SHEET_NAMES, ReportError, hybrid_results
from warden.eval.shadow import SHEET_COLUMNS, _summary, neutralise
from warden.facts.build import flatten
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.bench_v2 import BenchV2Item, BinaryLabel, MethodResult
from warden.models.facts import AlertFacts
from warden.models.review import ReviewSheetSummary

# The rule risk and the model's probability are WARDEN's own opinion of the alert.
COLUMNS = tuple(name for name in SHEET_COLUMNS if name not in ("risk", "ml"))
HALF = 30
SEED = 0
# The hybrid sample of TASKS V6.2: every alert on a labelled intrusion step of organisation Y
# (the dataset's folder name, which is the alert's group), and this many of the others.
_ORGANISATION_Y = "organization-y"
_OTHERS = 300
_HALVES: tuple[tuple[str, BinaryLabel], ...] = (("escalated", "attack"), ("closed", "benign"))


class ReviewSheetError(RuntimeError):
    """The sheets cannot be written. The message holds no alert or log text."""


def _check_unfilled(path: Path) -> None:
    """Refuse to replace a file that holds a reviewer's work, or that cannot be read to tell."""
    if not path.exists():
        return
    unreadable = f"{path.name} exists and is not a readable review sheet: move it away first"
    try:
        with path.open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if not {"alert_id", "reviewer_label"} <= set(reader.fieldnames or ()):
                raise ReviewSheetError(unreadable)
            filled = any(
                (row.get("reviewer_label") or "").strip() or (row.get("note") or "").strip()
                for row in reader
            )
    except (OSError, UnicodeDecodeError, csv.Error):
        raise ReviewSheetError(unreadable) from None
    if filled:
        raise ReviewSheetError(f"{path.name} is filled in by a reviewer: move it away first")


def _check_finished(items: Mapping[str, BenchV2Item], results: Mapping[str, MethodResult]) -> None:
    intrusion = {
        alert_id
        for alert_id, item in items.items()
        if item.group == _ORGANISATION_Y and item.label == "attack"
    }
    missing = len(intrusion - results.keys())
    others = len(results.keys() - intrusion)
    wanted = min(_OTHERS, len(items) - len(intrusion))
    if missing or others < wanted:
        raise ReviewSheetError(
            f"the hybrid run is not finished: {missing} intrusion-step alert(s) without a result, "
            f"and {others} of {wanted} other alerts have one"
        )


def _picked_alerts(ctx: BenchContext, hashes: Mapping[str, str]) -> list[Alert]:
    """The sampled alerts from the store, in time order, each checked against the manifest."""
    differ = "the stored alerts and the manifest differ"
    if not ctx.paths.warden_db.is_file():
        raise ReviewSheetError("the suite has no event store")
    alerts = list(EventStore(ctx.paths.warden_db).iter_alerts(only=set(hashes)))
    if len(alerts) != len(hashes) or any(alert_sha256(a) != hashes[a.alert_id] for a in alerts):
        raise ReviewSheetError(differ)
    return sorted(alerts, key=lambda a: (a.first_seen, a.rule_id, a.host, a.alert_id))


def _facts(path: Path, wanted: set[str]) -> dict[str, str]:
    """The typed facts of the sampled alerts as one cell each, from ``bench facts``."""
    found: dict[str, str] = {}
    if not path.is_file():
        return found
    try:
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                row = AlertFacts.model_validate_json(line)
                if row.alert_id in wanted:
                    cells = (f"{i.group}.{i.name}={i.value}" for i in flatten(row))
                    found[row.alert_id] = "; ".join(dict.fromkeys(cells))
    except (OSError, ValueError) as exc:
        raise ReviewSheetError(f"cannot read {path.name}: {type(exc).__name__}") from None
    return found


def _sheet(ctx: BenchContext, alerts: list[Alert], facts: Mapping[str, str]) -> bytes:
    store = EventStore(ctx.paths.warden_db)
    text = io.StringIO(newline="")
    writer = csv.writer(text, quoting=csv.QUOTE_ALL)
    writer.writerow(COLUMNS)
    for alert in alerts:
        cells = (
            alert.alert_id,
            alert.rule_title,
            alert.rule_level,
            alert.host,
            alert.first_seen.isoformat(),
            _summary(alert, store),
            facts.get(alert.alert_id, "n/a"),
            "",
            "",
        )
        writer.writerow([neutralise(cell) for cell in cells])
    # The byte order mark makes Excel read the file as UTF-8.
    return text.getvalue().encode("utf-8-sig", "replace")


def write_review_sheets(ctx: BenchContext) -> ReviewSheetSummary:
    """Sample the hybrid results of ``test_real`` and write the two blank sheets."""
    if ctx.suite != "real_web":
        raise ReviewSheetError("the review sheets are of real_web only")
    sheets = [ctx.paths.bench_dir / name for name in SHEET_NAMES]
    for path in sheets:
        assert_inside_bench(path, ctx)
        _check_unfilled(path)
    try:
        manifest = load_manifest(ctx.paths.bench_manifest_file)
        found = hybrid_results(ctx.paths, "real_web", "test_real")
    except (FreezeError, ReportError) as exc:
        raise ReviewSheetError(str(exc)) from None
    items = {item.alert_id: item for item in manifest.items if item.split == "test_real"}
    if manifest.suite != ctx.suite or not items:
        raise ReviewSheetError("the manifest is not of real_web, or has no test_real alert")
    if found is None:
        raise ReviewSheetError("no hybrid results on real_web test_real: run hybrid first")
    method, results = found
    if not results.keys() <= items.keys():
        raise ReviewSheetError(f"{method}: a result is for an alert outside test_real")
    _check_finished(items, results)

    available: dict[str, int] = {}
    sampled: dict[str, list[str]] = {}
    notes: list[str] = []
    for half, decision in _HALVES:
        ids = sorted(i for i, result in results.items() if result.prediction == decision)
        available[half] = len(ids)
        rng = random.Random(f"{SEED}:{half}")  # noqa: S311
        sampled[half] = rng.sample(ids, min(HALF, len(ids)))
        if len(ids) < HALF:
            notes.append(
                f"{half}: only {len(ids)} of {HALF} alerts exist; all are taken and the other "
                "half is not topped up"
            )
    picked = {alert_id for ids in sampled.values() for alert_id in ids}
    if not picked:
        raise ReviewSheetError("nothing to review: no alert was escalated or closed")

    try:
        alerts = _picked_alerts(ctx, {i: items[i].sha256 for i in picked})
        facts = _facts(ctx.paths.bench_dir / "facts.jsonl", picked)
        content = _sheet(ctx, alerts, facts)
    except (sqlite3.Error, ValueError, OSError) as exc:
        raise ReviewSheetError(f"cannot read the store: {type(exc).__name__}") from None
    if len(facts) < len(picked):
        notes.append(
            f"facts are n/a for {len(picked) - len(facts)} alert(s): run "
            "`warden bench facts --suite real_web` before the review"
        )
    try:
        for path in sheets:
            partial = path.with_name(path.name + ".partial")
            partial.write_bytes(content)
            os.replace(partial, path)
    except OSError as exc:
        raise ReviewSheetError(
            f"cannot write the sheets ({type(exc).__name__}): close them and run again"
        ) from None
    return ReviewSheetSummary(
        method=method,
        sheets=sheets,
        escalated_available=available["escalated"],
        closed_available=available["closed"],
        escalated_sampled=len(sampled["escalated"]),
        closed_sampled=len(sampled["closed"]),
        notes=notes,
    )
