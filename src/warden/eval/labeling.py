"""WARDEN-Bench ground-truth labelling: auto-labelling from dataset provenance, manual-label CSV
import, and Cohen's kappa (REQUIREMENTS §6.2, TASKS T9.1).

Three outcomes only, never a guess:

- ``malicious`` -- every trigger event's dataset source is a verified attack source (per
  ``config/dataset_labels.yaml``) **and** the alert's own rule tags name one of that source's
  recorded ATT&CK techniques. Both conditions must hold; one without the other is ambiguous.
- ``benign`` -- every trigger event's dataset source is a verified benign source (the team lab
  baseline or LogHub), regardless of what the rule's tags say -- a Sigma rule firing on genuinely
  benign data is exactly the ground-truth case the bench needs, not a reason to doubt the label.
- Neither: ``auto_label`` returns ``label=None`` with a ``reason``. That alert needs a row in a
  human's manual-labels CSV instead (``suspicious`` is *never* auto-assigned at all -- REQUIREMENTS
  §6.2 defines it as a human judgement call on dual-use activity, not something provenance alone
  can decide).
"""

from __future__ import annotations

import csv
import re
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from warden.models.alerts import Alert
from warden.models.bench import (
    AutoLabelResult,
    BenchLabel,
    KappaResult,
    ManualLabelResolution,
    ManualLabelRow,
)
from warden.models.config_models import DatasetLabelsConfig
from warden.models.datasets import DatasetManifest, DatasetSource
from warden.models.events import NormalizedEvent

RESOLVED_REVIEWER = "resolved"
_VALID_LABELS: frozenset[BenchLabel] = frozenset({"malicious", "benign", "suspicious"})
_RULE_TAG_TECHNIQUE = re.compile(r"attack\.t(\d{4}(?:\.\d{3})?)", re.IGNORECASE)


class LabelingError(RuntimeError):
    """``dataset_labels.yaml`` or a manual-labels CSV is malformed, or a kappa input is invalid."""


def load_dataset_labels(path: Path) -> DatasetLabelsConfig:
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise LabelingError(f"{path.name} is not valid YAML: {exc}") from exc
    except OSError as exc:
        raise LabelingError(f"could not read {path}: {exc}") from exc
    try:
        return DatasetLabelsConfig.model_validate(raw)
    except ValidationError as exc:
        raise LabelingError(f"invalid {path.name}: {exc}") from exc


def _source_for_file(manifest: DatasetManifest, source_file: str) -> DatasetSource | None:
    """The dataset source owning ``source_file``, matched by basename -- the only thing a
    ``NormalizedEvent.source_file`` carries (``ingest/pipeline.py`` enforces basenames are unique
    across every ingested file, so this lookup is never ambiguous)."""
    for source in manifest.sources:
        for file in source.files:
            if Path(file.local).name == source_file:
                return source
    return None


def _rule_tag_techniques(rule_tags: Sequence[str]) -> set[str]:
    techniques: set[str] = set()
    for tag in rule_tags:
        match = _RULE_TAG_TECHNIQUE.fullmatch(tag.strip())
        if match is not None:
            techniques.add(f"T{match.group(1)}")
    return techniques


def auto_label(
    alert: Alert,
    trigger_events: Sequence[NormalizedEvent],
    *,
    manifest: DatasetManifest,
    labels: DatasetLabelsConfig,
) -> AutoLabelResult:
    if not trigger_events:
        return AutoLabelResult(
            alert_id=alert.alert_id, label=None, reason="no trigger events to check provenance on"
        )

    source_names: set[str] = set()
    techniques: set[str] = set()
    for event in trigger_events:
        source = _source_for_file(manifest, event.source_file)
        if source is None:
            return AutoLabelResult(
                alert_id=alert.alert_id,
                label=None,
                reason=f"source file {event.source_file!r} is not in any config/datasets.yaml "
                "source",
            )
        label_source = labels.sources.get(source.name)
        if label_source is None:
            return AutoLabelResult(
                alert_id=alert.alert_id,
                label=None,
                reason=f"dataset source {source.name!r} has no entry in dataset_labels.yaml",
            )
        source_names.add(source.name)
        if label_source.label == "malicious":
            techniques |= set(label_source.techniques_for(event.source_file))

    if len(source_names) > 1:
        return AutoLabelResult(
            alert_id=alert.alert_id,
            label=None,
            reason=f"trigger events span more than one dataset source: {sorted(source_names)}",
        )

    (source_name,) = source_names
    source_label = labels.sources[source_name].label
    if source_label == "benign":
        return AutoLabelResult(
            alert_id=alert.alert_id,
            label="benign",
            reason=f"every trigger event comes from benign source {source_name!r}",
        )

    if not techniques:
        return AutoLabelResult(
            alert_id=alert.alert_id,
            label=None,
            reason=f"source {source_name!r} is malicious but has no verified ATT&CK technique on "
            "file yet",
        )
    rule_techniques = _rule_tag_techniques(alert.rule_tags)
    if not rule_techniques:
        return AutoLabelResult(
            alert_id=alert.alert_id,
            label=None,
            reason="the rule that fired carries no ATT&CK technique tag to check against the "
            "dataset",
        )
    matched = techniques & rule_techniques
    if not matched:
        return AutoLabelResult(
            alert_id=alert.alert_id,
            label=None,
            reason=f"rule tags name {sorted(rule_techniques)} but source {source_name!r} is only "
            f"verified for {sorted(techniques)} -- inconsistent, needs manual review",
        )
    return AutoLabelResult(
        alert_id=alert.alert_id,
        label="malicious",
        reason=f"source {source_name!r} verified for {sorted(matched)}, matching the rule's tags",
    )


def load_manual_labels(path: Path) -> list[ManualLabelRow]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LabelingError(f"could not read {path}: {exc}") from exc
    reader = csv.DictReader(text.splitlines())
    required = {"alert_id", "reviewer_id", "label"}
    if reader.fieldnames is None or not required.issubset(reader.fieldnames):
        raise LabelingError(
            f"{path.name}: header must include {sorted(required)}, got {reader.fieldnames}"
        )
    rows: list[ManualLabelRow] = []
    for line_number, row in enumerate(reader, start=2):  # the header occupies line 1
        alert_id = (row.get("alert_id") or "").strip()
        reviewer_id = (row.get("reviewer_id") or "").strip()
        label = (row.get("label") or "").strip().lower()
        note = (row.get("note") or "").strip()
        if not alert_id or not reviewer_id:
            raise LabelingError(f"{path.name}:{line_number}: alert_id and reviewer_id are required")
        if label not in _VALID_LABELS:
            raise LabelingError(
                f"{path.name}:{line_number}: label {label!r} must be one of {sorted(_VALID_LABELS)}"
            )
        rows.append(
            ManualLabelRow.model_validate(
                {"alert_id": alert_id, "reviewer_id": reviewer_id, "label": label, "note": note}
            )
        )
    return rows


def cohens_kappa(rater_a: Sequence[str], rater_b: Sequence[str]) -> float:
    if len(rater_a) != len(rater_b):
        raise LabelingError("raters must have rated the same number of items, in the same order")
    if not rater_a:
        raise LabelingError("cannot compute kappa over zero items")
    n = len(rater_a)
    agreements = sum(1 for a, b in zip(rater_a, rater_b, strict=True) if a == b)
    p_o = agreements / n
    categories = set(rater_a) | set(rater_b)
    p_e = sum((rater_a.count(c) / n) * (rater_b.count(c) / n) for c in categories)
    if p_e == 1.0:
        raise LabelingError(
            "expected agreement is 1.0 (only one category rated); kappa is undefined"
        )
    return (p_o - p_e) / (1 - p_e)


def resolve_manual_labels(rows: Sequence[ManualLabelRow]) -> ManualLabelResolution:
    """Reconcile every reviewer row for one CSV import (REQUIREMENTS §6.2: "disagreements
    resolved and Cohen's kappa reported"). An alert stays unresolved -- never guessed -- unless
    both reviewers agree, or a ``resolved`` row breaks the tie.
    """
    by_alert: dict[str, dict[str, BenchLabel]] = defaultdict(dict)
    for row in rows:
        by_alert[row.alert_id][row.reviewer_id] = row.label

    reviewer_ids = sorted(
        {rid for ratings in by_alert.values() for rid in ratings if rid != RESOLVED_REVIEWER}
    )
    if len(reviewer_ids) > 2:
        raise LabelingError(
            f"expected exactly two independent reviewers (plus an optional "
            f"{RESOLVED_REVIEWER!r} row), found {len(reviewer_ids)}: {reviewer_ids}"
        )
    rater_a = reviewer_ids[0] if reviewer_ids else ""
    rater_b = reviewer_ids[1] if len(reviewer_ids) > 1 else ""

    overlap_ids = sorted(
        alert_id
        for alert_id, ratings in by_alert.items()
        if rater_b and rater_a in ratings and rater_b in ratings
    )
    kappa_value: float | None = None
    if overlap_ids:
        try:
            kappa_value = cohens_kappa(
                [by_alert[aid][rater_a] for aid in overlap_ids],
                [by_alert[aid][rater_b] for aid in overlap_ids],
            )
        except LabelingError:
            # Every overlapping item fell in the same single category -- kappa is mathematically
            # undefined (p_e == 1.0), not an error: the reviewers agreed on everything they both
            # rated, so resolution still proceeds, just without a kappa number to report.
            kappa_value = None
    kappa = KappaResult(
        kappa=kappa_value, n_items=len(overlap_ids), rater_a=rater_a, rater_b=rater_b
    )

    resolved: dict[str, BenchLabel] = {}
    unresolved: list[str] = []
    for alert_id, ratings in by_alert.items():
        resolved_row = ratings.get(RESOLVED_REVIEWER)
        a_label = ratings.get(rater_a)
        b_label = ratings.get(rater_b) if rater_b else None
        if resolved_row is not None:
            resolved[alert_id] = resolved_row
        elif a_label is not None and b_label is not None and a_label == b_label:
            resolved[alert_id] = a_label
        else:
            unresolved.append(alert_id)
    return ManualLabelResolution(
        resolved=resolved, unresolved_alert_ids=sorted(unresolved), kappa=kappa
    )
