"""WARDEN-Bench assembly: resolve auto + manual labels, stratified dev/test split, freeze the
manifest (REQUIREMENTS §6.2 steps 3, 4 and 7; ARCHITECTURE §13; TASKS T9.1).

``build_manifest`` never drops an unlabelled alert silently -- it is named in
``BenchBuildReport.missing_label_alert_ids`` instead, and never silently resolves an auto/manual
disagreement -- it is named in ``.conflicts`` (the auto label still wins in the frozen manifest,
since REQUIREMENTS §6.2 defines ``malicious``/``benign`` from objective dataset provenance, the
more reliable of the two for those labels; `resolve_labels`'s docstring has the detail). The split
and the per-item hash are both fully deterministic: `stratified_split` only ever uses a
caller-supplied seed through a *local* `random.Random`, never the global `random` module, and
`alert_sha256` hashes the canonical form of the `Alert` itself -- the same reasons a rebuild from
the same inputs reproduces the exact same `manifest.json` bytes.
"""

from __future__ import annotations

import csv
import json
import random
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path

from pydantic import ValidationError

from warden.canonical import canonical_json, sha256_hex
from warden.datasets import load_manifest as load_dataset_manifest
from warden.eval.labeling import (
    auto_label,
    load_dataset_labels,
    load_manual_labels,
    resolve_manual_labels,
)
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.bench import (
    AutoLabelResult,
    BenchBuildReport,
    BenchItem,
    BenchLabel,
    BenchManifest,
    BenchSplit,
    KappaResult,
    LabelConflict,
    ManualLabelResolution,
)
from warden.paths import WardenPaths

DEFAULT_DEV_FRACTION = 0.3
_NO_MANUAL_LABELS = ManualLabelResolution(
    resolved={},
    unresolved_alert_ids=[],
    kappa=KappaResult(kappa=None, n_items=0, rater_a="", rater_b=""),
)


class BenchBuilderError(RuntimeError):
    """The manifest, or an input to building it, is internally inconsistent."""


def alert_sha256(alert: Alert) -> str:
    return sha256_hex(alert)


def resolve_labels(
    auto_results: Sequence[AutoLabelResult], manual: ManualLabelResolution
) -> tuple[dict[str, BenchLabel], list[LabelConflict]]:
    """Combine auto and manual labels. The auto label wins on a conflict -- it is always reported
    rather than silently overridden, since REQUIREMENTS §6.2 defines ``malicious``/``benign`` from
    objective dataset provenance (what the auto-labeller checks), making it the more reliable of
    the two for exactly those labels; ``suspicious`` is never produced by the auto-labeller at all,
    so it can never be the *auto* side of a conflict.
    """
    resolved: dict[str, BenchLabel] = dict(manual.resolved)
    conflicts: list[LabelConflict] = []
    for result in auto_results:
        if result.label is None:
            continue
        existing = resolved.get(result.alert_id)
        if existing is not None and existing != result.label:
            conflicts.append(
                LabelConflict(
                    alert_id=result.alert_id, auto_label=result.label, manual_label=existing
                )
            )
        resolved[result.alert_id] = result.label
    return resolved, conflicts


def stratified_split(
    items: Sequence[tuple[str, str, str]],
    *,
    seed: int,
    dev_fraction: float = DEFAULT_DEV_FRACTION,
) -> dict[str, BenchSplit]:
    """``items`` is ``(alert_id, family, label)``. Stratified by ``(family, label)``: each stratum
    is sorted (so the shuffle's input order never depends on the caller's), then shuffled with a
    seeded, local ``random.Random`` and cut at ``dev_fraction`` of its own size -- never the
    global ``random`` module, so two calls with the same seed always agree.
    """
    if not 0.0 < dev_fraction < 1.0:
        raise BenchBuilderError(f"dev_fraction must be between 0 and 1, got {dev_fraction}")
    groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    for alert_id, family, label in items:
        groups[(family, label)].append(alert_id)

    rng = random.Random(seed)  # noqa: S311 -- reproducible dataset splitting, not cryptographic
    split: dict[str, BenchSplit] = {}
    for key in sorted(groups):
        group_ids = sorted(groups[key])
        rng.shuffle(group_ids)
        n_dev = round(len(group_ids) * dev_fraction)
        for alert_id in group_ids[:n_dev]:
            split[alert_id] = "dev"
        for alert_id in group_ids[n_dev:]:
            split[alert_id] = "test"
    return split


def build_manifest(
    *,
    alerts: Mapping[str, Alert],
    auto_results: Sequence[AutoLabelResult],
    manual: ManualLabelResolution,
    seed: int,
    created_at: str,
    dev_fraction: float = DEFAULT_DEV_FRACTION,
) -> BenchBuildReport:
    resolved, conflicts = resolve_labels(auto_results, manual)
    missing = sorted(set(alerts) - set(resolved))

    items_input: list[tuple[str, str, str]] = []
    for alert_id, label in resolved.items():
        alert = alerts.get(alert_id)
        if alert is None:
            raise BenchBuilderError(f"a resolved label names unknown alert {alert_id!r}")
        items_input.append((alert_id, alert.family, label))
    split = stratified_split(items_input, seed=seed, dev_fraction=dev_fraction)

    bench_items = [
        BenchItem(
            alert_id=alert_id,
            family=alerts[alert_id].family,
            label=resolved[alert_id],
            split=split[alert_id],
            sha256=alert_sha256(alerts[alert_id]),
        )
        for alert_id in sorted(resolved)
    ]
    manifest = BenchManifest(generator_seed=seed, created_at=created_at, items=bench_items)
    return BenchBuildReport(
        manifest=manifest,
        missing_label_alert_ids=missing,
        conflicts=conflicts,
        kappa=manual.kappa,
    )


def freeze(manifest: BenchManifest, path: Path) -> None:
    """Write the manifest as canonical JSON (sorted keys, no whitespace) so a rebuild from the
    same inputs and seed produces bit-identical bytes (REQUIREMENTS §6.2 step 7, FR-EVAL-01)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json(manifest))


def load_bench_manifest(path: Path) -> BenchManifest:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchBuilderError(f"could not read {path}: {exc}") from exc
    try:
        return BenchManifest.model_validate(raw)
    except ValidationError as exc:
        raise BenchBuilderError(f"invalid {path.name}: {exc}") from exc


def compute_auto_labels(
    paths: WardenPaths, store: EventStore
) -> tuple[dict[str, Alert], list[AutoLabelResult]]:
    """Load every alert and auto-label what dataset provenance alone can decide (REQUIREMENTS
    §6.2). Shared by ``run_build_bench`` and ``resolve_missing_label_ids``/the reviewer-candidate
    CSV export, so every caller agrees on exactly which alerts still need a human label.
    """
    dataset_manifest = load_dataset_manifest(paths.config / "datasets.yaml")
    dataset_labels = load_dataset_labels(paths.config / "dataset_labels.yaml")
    alerts = {alert.alert_id: alert for alert in store.load_alerts()}
    auto_results = [
        auto_label(
            alert,
            store.normalized_events(alert.trigger_event_ids),
            manifest=dataset_manifest,
            labels=dataset_labels,
        )
        for alert in alerts.values()
    ]
    return alerts, auto_results


def resolve_missing_label_ids(
    alerts: Mapping[str, Alert],
    auto_results: Sequence[AutoLabelResult],
    manual_labels_csv: Path | None,
) -> list[str]:
    """The alert ids with neither an auto nor a manual label yet -- the candidate list a human
    reviewer still needs to work through."""
    manual = (
        resolve_manual_labels(load_manual_labels(manual_labels_csv))
        if manual_labels_csv is not None
        else _NO_MANUAL_LABELS
    )
    resolved, _ = resolve_labels(auto_results, manual)
    return sorted(set(alerts) - set(resolved))


_REVIEW_CSV_HEADER = (
    "alert_id",
    "reviewer_id",
    "label",
    "note",
    "family",
    "rule_title",
    "rule_level",
    "rule_tags",
    "host",
    "first_seen",
    "auto_label_reason",
)


def export_review_candidates(
    alerts: Mapping[str, Alert],
    auto_results: Sequence[AutoLabelResult],
    missing_alert_ids: Sequence[str],
    path: Path,
) -> None:
    """Write a blank reviewer template for every alert in ``missing_alert_ids``. The first four
    columns are exactly `docs/labeling_guide.md`'s required import header, so the same file can be
    filled in and fed straight back via ``--manual-labels``; the rest are read-only context pulled
    only from the ``Alert`` model's own structured fields -- never raw event text -- so the export
    itself never becomes a second untrusted-text channel (ARCHITECTURE §6).
    """
    reasons = {result.alert_id: result.reason for result in auto_results}
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(_REVIEW_CSV_HEADER)
        for alert_id in sorted(missing_alert_ids):
            alert = alerts.get(alert_id)
            if alert is None:
                raise BenchBuilderError(
                    f"missing-label alert {alert_id!r} was not found among the loaded alerts"
                )
            writer.writerow(
                [
                    alert.alert_id,
                    "",
                    "",
                    "",
                    alert.family,
                    alert.rule_title,
                    alert.rule_level,
                    "|".join(alert.rule_tags),
                    alert.host,
                    alert.first_seen.isoformat(),
                    reasons.get(alert_id, ""),
                ]
            )


def run_build_bench(
    paths: WardenPaths,
    store: EventStore,
    *,
    manual_labels_csv: Path | None,
    seed: int,
    created_at: str,
    dev_fraction: float = DEFAULT_DEV_FRACTION,
) -> BenchBuildReport:
    """The whole pipeline for ``warden eval build-bench``: load every alert and its dataset
    provenance, auto-label what it safely can, fold in a manual-labels CSV if one is given, and
    build (but not freeze) the manifest. Raises ``DatasetError``/``LabelingError`` unchanged on a
    malformed config or CSV -- the caller decides how to report those.
    """
    alerts, auto_results = compute_auto_labels(paths, store)
    manual = (
        resolve_manual_labels(load_manual_labels(manual_labels_csv))
        if manual_labels_csv is not None
        else _NO_MANUAL_LABELS
    )
    return build_manifest(
        alerts=alerts,
        auto_results=auto_results,
        manual=manual,
        seed=seed,
        created_at=created_at,
        dev_fraction=dev_fraction,
    )
