"""Freeze a suite's labelled, split alerts into ``bench/manifest.json`` (ARCHITECTURE §17.2).

Reads what the build steps left in the suite root: the stored alerts and the suite's label files.
Every alert is kept or counted as excluded; nothing is sampled. A missing, stale or doubtful input
raises, and nothing ever defaults to benign. Error messages never quote a row, because rows hold
dataset text and can belong to a held-out split.

The manifest holds no wall-clock time, so a rebuild from the same inputs is byte-identical.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import get_args

from pydantic import BaseModel

from warden.canonical import canonical_json
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2.context import BenchContext, assert_inside_bench
from warden.eval.bench_v2.labels import label_alert, read_event_labels
from warden.eval.bench_v2.splits import assign_split
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.bench_v2 import (
    AlertLabel,
    BenchV2Config,
    BenchV2Item,
    BenchV2Manifest,
    SourceFile,
    SplitV2,
)

# Fixed, never the clock: the day the source archives were pinned (ARCHITECTURE §17.2).
CREATED_AT = "2026-11-11T00:00:00Z"
_ORGANISATION = re.compile(r"(?:^|/)(organization-[a-z0-9]+)/")


class FreezeError(RuntimeError):
    """A manifest cannot be built or read from complete, trustworthy input."""


def _input(ctx: BenchContext, name: str) -> Path:
    path = ctx.paths.bench_dir / name
    assert_inside_bench(path, ctx)
    if not path.is_file():
        raise FreezeError(f"no {name}: build the {ctx.suite} suite first")
    return path


def _rows[Row: BaseModel](ctx: BenchContext, name: str, model: type[Row]) -> Iterator[Row]:
    with _input(ctx, name).open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            try:
                yield model.model_validate_json(line)
            except ValueError:
                raise FreezeError(f"{name}:{number}: bad row") from None


def _alerts(ctx: BenchContext) -> list[Alert]:
    assert_inside_bench(ctx.paths.warden_db, ctx)
    if not ctx.paths.warden_db.is_file():
        raise FreezeError(f"no event store: build the {ctx.suite} suite first")
    alerts = EventStore(ctx.paths.warden_db).load_alerts()
    if not alerts:
        raise FreezeError(f"no alerts: run `warden bench detect --suite {ctx.suite}`")
    return alerts


def _check_same_alerts(labelled: set[str], alerts: list[Alert], name: str) -> None:
    stored = {alert.alert_id for alert in alerts}
    if labelled != stored:
        raise FreezeError(
            f"{name} and the stored alerts differ: {len(labelled - stored)} rows without an alert,"
            f" {len(stored - labelled)} alerts without a row"
        )


def _item(
    ctx: BenchContext,
    alert: Alert,
    *,
    label: str,
    attack_steps: list[str],
    group: str,
    split: SplitV2,
) -> BenchV2Item:
    return BenchV2Item.model_validate(
        {
            "alert_id": alert.alert_id,
            "suite": ctx.suite,
            "family": alert.family,
            "label": label,
            "attack_steps": attack_steps,
            "group": group,
            "split": split,
            "sha256": alert_sha256(alert),
        }
    )


def _block(when: datetime) -> str:
    """The 10-minute UTC block, the AIT group."""
    utc = when.astimezone(UTC)
    return f"{utc:%Y-%m-%dT%H}:{utc.minute // 10}0Z"


def _ait(ctx: BenchContext, seed: int, excluded: Counter[str]) -> Iterator[BenchV2Item]:
    attack_events = read_event_labels(_input(ctx, "event_labels.jsonl"))
    for alert in _alerts(ctx):
        label, steps = label_alert(alert, attack_events)
        if label == "ambiguous":
            excluded["ambiguous"] += 1
            continue
        group = _block(alert.first_seen)
        split = assign_split(ctx.suite, group, seed=seed, has_attack=label == "attack", fixed=None)
        yield _item(ctx, alert, label=label, attack_steps=steps, group=group, split=split)


def _label_rows(
    ctx: BenchContext, labels: tuple[str, ...]
) -> dict[str, tuple[str, str, list[str]]]:
    """``alert_id -> (label, group, attack_steps)`` as the build wrote them for the real suites.

    ``group`` is untrusted text (the dataset's rule name, or a host name from a path).
    """
    name = "alert_labels.jsonl"
    found: dict[str, tuple[str, str, list[str]]] = {}
    with _input(ctx, name).open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            try:
                row = json.loads(line)
                alert_id, label, group = row["alert_id"], row["label"], row["group"]
                steps = row.get("attack_steps", [])
                if not (
                    isinstance(alert_id, str)
                    and isinstance(group, str)
                    and label in labels
                    and isinstance(steps, list)
                    and all(isinstance(step, str) for step in steps)
                ):
                    raise TypeError
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                raise FreezeError(f"{name}:{number}: bad row") from None
            if alert_id in found:
                raise FreezeError(f"{name}:{number}: the alert has a row already")
            found[alert_id] = (label, group.encode("utf-8", "replace").decode("utf-8"), steps)
    return found


def _organisation(alert: Alert) -> str:
    """The real_web group, read from the path of the logs the trigger events came from."""
    found = set()
    for event_id in alert.trigger_event_ids:
        match = _ORGANISATION.search(event_id.rsplit(":", 1)[0])
        if match is None:
            raise FreezeError(f"alert {alert.alert_id}: an event of no organisation")
        found.add(match[1])
    if not found:
        raise FreezeError(f"alert {alert.alert_id} has no trigger events")
    return min(found)


def _real_web(ctx: BenchContext, seed: int, excluded: Counter[str]) -> Iterator[BenchV2Item]:
    """The dataset's rules are incomplete: an alert they do not match is unlabelled, not benign."""
    rows = _label_rows(ctx, ("attack", "unlabelled", "ambiguous"))
    alerts = _alerts(ctx)
    _check_same_alerts(set(rows), alerts, "alert_labels.jsonl")
    for alert in alerts:
        label, _, steps = rows[alert.alert_id]
        if label == "ambiguous":
            excluded["ambiguous"] += 1
            continue
        group = _organisation(alert)
        split = assign_split(ctx.suite, group, seed=seed, has_attack=label == "attack", fixed=None)
        yield _item(ctx, alert, label=label, attack_steps=steps, group=group, split=split)


def _real_alerts(ctx: BenchContext, seed: int) -> Iterator[BenchV2Item]:
    rows = _label_rows(ctx, ("attack", "benign"))
    alerts = _alerts(ctx)
    _check_same_alerts(set(rows), alerts, "alert_labels.jsonl")
    with_attack = {group for label, group, _ in rows.values() if label == "attack"}
    for alert in alerts:
        label, group, steps = rows[alert.alert_id]
        split = assign_split(
            ctx.suite, group, seed=seed, has_attack=group in with_attack, fixed=None
        )
        yield _item(ctx, alert, label=label, attack_steps=steps, group=group, split=split)


def _files(alert_events: list[str], sources: dict[str, SourceFile]) -> list[str]:
    files = sorted({event_id.rsplit(":", 1)[0] for event_id in alert_events})
    if any(name not in sources for name in files):
        raise FreezeError("an alert has an event from a file that source_files.jsonl lacks")
    return files


def _windows(
    ctx: BenchContext, config: BenchV2Config, excluded: Counter[str]
) -> Iterator[BenchV2Item]:
    """A group is a source file (attack) or a machine archive (benign).

    Sigma regression samples that one alert links are one group, and the whole set takes the split
    of its alphabetically first file, which ``ingest`` recorded by the hash rule on that name. No
    other source is ever moved, so an alert whose files are in two splits is left out and counted.
    """
    sources = {row.source_file: row for row in _rows(ctx, "source_files.jsonl", SourceFile)}
    sigma_archives = {
        archive.name
        for archive in config.archives
        if archive.suite == ctx.suite and any(m.dev_share is not None for m in archive.members)
    }
    labels = {row.alert_id: row for row in _rows(ctx, "alert_labels.jsonl", AlertLabel)}
    alerts = _alerts(ctx)
    _check_same_alerts(set(labels), alerts, "alert_labels.jsonl")

    parent: dict[str, str] = {}

    def first(name: str) -> str:
        """The alphabetically first file of the set ``name`` is joined to."""
        while name in parent:
            parent[name] = parent.get(parent[name], parent[name])  # shorten the chain
            name = parent[name]
        return name

    for alert in alerts:
        files = _files([*alert.trigger_event_ids, *alert.context_event_ids], sources)
        if all(sources[name].archive in sigma_archives for name in files):
            for name in files[1:]:
                low, high = sorted((first(files[0]), first(name)))
                if low != high:
                    parent[high] = low

    for alert in alerts:
        row = labels[alert.alert_id]
        if row.label == "ambiguous":
            excluded["ambiguous"] += 1
            continue
        triggers = _files(alert.trigger_event_ids, sources)
        files = _files([*alert.trigger_event_ids, *alert.context_event_ids], sources)
        if row.label == "attack":
            groups = [first(name) for name in triggers if sources[name].label == "attack"]
        else:
            groups = [sources[name].archive for name in files if sources[name].label == "benign"]
            if any(sources[name].label != "benign" for name in files):
                groups = []
        if not triggers or not groups:
            raise FreezeError(f"alert {alert.alert_id}: its label and its files disagree")
        group = min(groups)
        splits = {
            assign_split(
                ctx.suite,
                first(name),
                seed=config.seed,
                has_attack=row.label == "attack",
                fixed=sources[first(name)].split,
            )
            for name in files
        }
        if len(splits) != 1:
            excluded["cross_split"] += 1
            continue
        yield _item(
            ctx,
            alert,
            label=row.label,
            attack_steps=row.attack_steps,
            group=group,
            split=splits.pop(),
        )


def build_manifest(
    ctx: BenchContext, config: BenchV2Config, *, excluded: Counter[str] | None = None
) -> BenchV2Manifest:
    """Label, group and split every alert of the suite.

    ``excluded`` receives the alerts left out: ``ambiguous`` (also in the manifest) and, for
    ``windows``, ``cross_split``.
    """
    counted: Counter[str] = Counter() if excluded is None else excluded
    pins = {a.name: a.sha256 for a in config.archives if a.suite == ctx.suite}
    if not pins:
        raise FreezeError(f"no archive configured for {ctx.suite}")
    if ctx.suite == "windows":
        items = _windows(ctx, config, counted)
    elif ctx.suite == "real_web":
        items = _real_web(ctx, config.seed, counted)
    elif ctx.suite == "real_alerts":
        items = _real_alerts(ctx, config.seed)
    else:
        items = _ait(ctx, config.seed, counted)
    ordered = sorted(items, key=lambda item: item.alert_id)
    split_of: dict[str, SplitV2] = {}
    for item in ordered:
        if split_of.setdefault(item.group, item.split) != item.split:
            raise FreezeError("a group is in two splits")
    return BenchV2Manifest(
        version=2,
        suite=ctx.suite,
        generator_seed=config.seed,
        created_at=CREATED_AT,
        source_sha256=pins,
        excluded_ambiguous=counted["ambiguous"],
        items=ordered,
    )


def freeze(manifest: BenchV2Manifest, path: Path) -> None:
    """Write the manifest whole, as canonical JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    partial.write_bytes(canonical_json(manifest))
    os.replace(partial, path)


def load_manifest(path: Path) -> BenchV2Manifest:
    try:
        return BenchV2Manifest.model_validate_json(path.read_bytes())
    except (OSError, ValueError):
        raise FreezeError(f"cannot load a manifest from {path}") from None


def counts_table(manifest: BenchV2Manifest) -> str:
    """Alerts and groups per split and label. No group name and no alert is printed."""
    # real_web has no benign label: what its rules do not match is unlabelled.
    columns = ("attack", "unlabelled" if manifest.suite == "real_web" else "benign")
    present = [s for s in get_args(SplitV2) if any(i.split == s for i in manifest.items)]
    lines = [
        f"suite: {manifest.suite}  items: {len(manifest.items)}",
        f"{'split':<12}" + "".join(f"{name:>11}" for name in (*columns, "total", "groups")),
    ]
    for split in (*present, "total"):
        items = [i for i in manifest.items if split in ("total", i.split)]
        counts: Counter[str] = Counter(item.label for item in items)
        row = [*(counts[name] for name in columns), len(items), len({i.group for i in items})]
        lines.append(f"{split:<12}" + "".join(f"{n:>11}" for n in row))
    lines.append(f"excluded_ambiguous: {manifest.excluded_ambiguous}")
    return "\n".join(lines)
