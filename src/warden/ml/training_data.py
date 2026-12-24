"""Load a training suite's `dev` and `calibration` alerts and train the alert model
(ARCHITECTURE §17.5, TASKS V3.3 and V3.4).

No held-out alert is ever read: alerts are fetched one by one by the ids of the splits used,
never with ``load_alerts``. Features and text come from the trigger events only; an alert can
group tens of thousands of context events, and those are never loaded. Neighbour alerts come
from the alert's own split.

Whatever scores an alert builds its row with ``build_inputs`` and ``scoring_frame``, the same
code training uses. ``model_source`` says where a run's models are; ``dev_probabilities`` and
``dev_novelty`` give `dev` scores from models that did not learn from the alert's own group.

Everything read here is untrusted log text. No printed line, error message or report holds any of
it: they carry counts, metrics, column names and file paths only.
"""

from __future__ import annotations

import json
import time
from collections import Counter, defaultdict
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, cast, get_args

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedKFold

from warden.agents.sentinel_node import GROUP_PATHS
from warden.detection.risk_score import load_weights, score_alert
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2.context import (
    BenchContext,
    BenchIsolationError,
    assert_inside_bench,
    bench_context,
)
from warden.eval.bench_v2.freeze import load_manifest
from warden.facts.build import build_alert_facts
from warden.ingest.event_store import EventStore
from warden.ingest.handles import assign_handles
from warden.ml import alert_model as am
from warden.ml import novelty
from warden.ml.alert_features import TEXT_FIELDS, TEXT_FIELDS_FULL, build_alert_frame
from warden.ml.features import events_to_frame
from warden.ml.novelty import train_novelty
from warden.ml.train import MIN_TRAINING_EVENTS, TrainedModel
from warden.models.alerts import Alert
from warden.models.bench_v2 import BenchV2Item, BenchV2Manifest, SourceFile
from warden.models.events import NormalizedEvent
from warden.models.facts import AlertFacts
from warden.models.ml import (
    CVReport,
    MLAlertScore,
    ModelCardEntry,
    ModelKind,
    ModelVariant,
    TrainingSplit,
    TrainingSuite,
    TransferAlert,
    TransferCheck,
)
from warden.models.risk import RiskWeights, RuleRisk
from warden.security.injection_sentinel import inspect_events

__all__ = [
    "NO_WEB_REQUEST",
    "AlertInputs",
    "DevNovelty",
    "ModelSource",
    "SplitData",
    "TrainingDataError",
    "build_inputs",
    "dev_novelty",
    "dev_probabilities",
    "for_novelty",
    "input_batches",
    "inputs_from_store",
    "load_split",
    "model_frame",
    "model_source",
    "neighbour_view",
    "novelty_matrix",
    "novelty_sha256",
    "read_only_ml_dir",
    "rule_metadata_leaks",
    "score_novelty",
    "scoring_frame",
    "train_suite",
    "transfer_check",
]

_SPLITS: tuple[TrainingSplit, ...] = ("dev", "calibration")
BATCH_EVENTS = 20_000  # trigger events held at once while a run is scored

# What an access log holds (ARCHITECTURE §17.5): the only fields the `portable` novelty reads,
# and the only fact columns its model gets (an access log has no `http.*` facts).
_ACCESS_LOG_FIELDS = frozenset(
    {"cs-method", "cs-uri-stem", "cs-uri-query", "cs-referer", "cs-user-agent", "sc-status"}
)
_PORTABLE_FACTS = "web."
_PORTABLE_OTHERS = ("novelty_max", "novelty_mean", "text")
# Their length alone could follow the label, so the `full` novelty does not see them either.
_NOT_FOR_NOVELTY = frozenset(
    {"external_rule_name", "xff", "src_ip", "dst_ip", "src_port", "dst_port", "c-ip", "cs-host"}
)
_RULE_METADATA = ["rule_level", "family"]
# Counts of neighbouring events and alerts, and the score made of them, follow the size of the
# source file: small attack samples against busy benign machines. So does novelty, which is
# learned from those files. No `windows` model sees them.
_WINDOWS_LEAKS = ("context.", "risk_score", "novelty_")
# The `portable` model reads web facts and web text, so it has nothing to say about other alerts.
NO_WEB_REQUEST = "no web request: the portable model gives no score"
_MAX_F1_DROP = 0.10  # more without rule metadata, and rule identity is leaking the source
_HIGH_PROBE = 0.80  # a column this good on its own is reported
_USER_FIELDS = ("EventData.User", "EventData.TargetUserName", "EventData.SubjectUserName", "user")
_ADDRESS_FIELDS = ("EventData.SourceIp", "EventData.IpAddress", "src_ip", "c-ip")


class TrainingDataError(RuntimeError):
    """Training cannot go ahead on complete, trustworthy input."""


@dataclass(frozen=True)
class AlertInputs:
    """What a model row is built from. ``events`` holds the trigger events only."""

    alerts: list[Alert]
    events: dict[str, list[NormalizedEvent]]
    facts: dict[str, AlertFacts]
    risk: dict[str, RuleRisk]

    def triggers(self, rows: Sequence[int]) -> list[list[NormalizedEvent]]:
        return [self.events[self.alerts[i].alert_id] for i in rows]

    def scorable(self) -> AlertInputs:
        """The alerts that have a trigger event: without one there is nothing to score."""
        kept = [alert for alert in self.alerts if self.events[alert.alert_id]]
        return AlertInputs(alerts=kept, events=self.events, facts=self.facts, risk=self.risk)

    def readable(self, variant: ModelVariant | None) -> AlertInputs:
        """The alerts the model of ``variant`` may score. `portable` gives no score to an alert
        without a web request (``NO_WEB_REQUEST``): the caller abstains, never calls it benign."""
        if variant != "portable":
            return self
        kept = [alert for alert in self.alerts if self.facts[alert.alert_id].web is not None]
        return AlertInputs(alerts=kept, events=self.events, facts=self.facts, risk=self.risk)


@dataclass(frozen=True)
class SplitData(AlertInputs):
    """One training split, in alert id order."""

    split: TrainingSplit
    labels: list[str]
    groups: list[str]


# --- loading -----------------------------------------------------------------------------------


def load_split(ctx: BenchContext, manifest: BenchV2Manifest, split: str) -> SplitData:
    """The alerts of ``dev`` or ``calibration``, their trigger events, facts and risk."""
    if split not in _SPLITS:
        raise TrainingDataError("only the dev and calibration split may be read for training")
    items = sorted((i for i in manifest.items if i.split == split), key=lambda i: i.alert_id)
    if not items:
        raise TrainingDataError(f"the manifest has no alert in the {split} split")
    if any(item.label == "unlabelled" for item in items):
        raise TrainingDataError(f"an unlabelled alert in the {split} split")
    inputs = build_inputs(ctx, _stored_alerts(ctx, items))
    return SplitData(
        alerts=inputs.alerts,
        events=inputs.events,
        facts=inputs.facts,
        risk=inputs.risk,
        split=split,
        labels=[item.label for item in items],
        groups=[item.group for item in items],
    )


def _store(ctx: BenchContext) -> EventStore:
    if not ctx.paths.warden_db.is_file():
        raise TrainingDataError("no event store: build the suite first")
    return EventStore(ctx.paths.warden_db)


def _stored_alert(store: EventStore, item: BenchV2Item) -> Alert:
    alert = store.get_alert(item.alert_id)
    if alert is None or alert_sha256(alert) != item.sha256:
        raise TrainingDataError("the stored alerts and the manifest differ: freeze the suite again")
    return alert


def _stored_alerts(ctx: BenchContext, items: Sequence[BenchV2Item]) -> list[Alert]:
    """The alerts of exactly these manifest items, each checked against its hash."""
    store = _store(ctx)
    return [_stored_alert(store, item) for item in items]


def build_inputs(ctx: BenchContext, alerts: Sequence[Alert]) -> AlertInputs:
    """Trigger events, facts and rule risk of ``alerts``, as training builds them.

    Neighbour alerts are taken from ``alerts`` itself, so pass the alerts of one split.
    """
    weights = load_weights(ctx.paths.config / "risk_score.yaml")
    return inputs_from_store(_store(ctx), weights, alerts)


def inputs_from_store(
    store: EventStore,
    weights: RiskWeights,
    alerts: Sequence[Alert],
    *,
    pool: Sequence[Alert] | None = None,
) -> AlertInputs:
    """``build_inputs`` on any store. ``pool`` holds the possible neighbour alerts, if they are
    more than ``alerts``."""
    pools: defaultdict[str, list[Alert]] = defaultdict(list)
    for alert in alerts if pool is None else pool:
        pools[alert.host].append(alert)
    events: dict[str, list[NormalizedEvent]] = {}
    facts: dict[str, AlertFacts] = {}
    risk: dict[str, RuleRisk] = {}
    for alert in alerts:
        found = assign_handles(store.normalized_events(alert.trigger_event_ids))
        taint = inspect_events(found, group_paths=GROUP_PATHS)
        events[alert.alert_id] = found
        facts[alert.alert_id] = build_alert_facts(alert, found, pools[alert.host], taint)
        risk[alert.alert_id] = score_alert(alert, pools[alert.host], weights)
    return AlertInputs(alerts=list(alerts), events=events, facts=facts, risk=risk)


def neighbour_view(alert: Alert) -> Alert:
    """``alert`` without what is never read from a neighbour and what is large: its event ids."""
    return alert.model_copy(
        update={"trigger_event_ids": [], "context_event_ids": [], "rule_title": "", "family": ""}
    )


def input_batches(
    ctx: BenchContext, items: Sequence[BenchV2Item], wanted: Collection[str]
) -> Iterator[AlertInputs]:
    """The inputs of the ``wanted`` alerts, in alert id order and about ``BATCH_EVENTS`` trigger
    events at a time: the alerts of `real_web` name millions of events. No row depends on another,
    and the neighbours come from all of ``items``, which are the items of one split."""
    weights = load_weights(ctx.paths.config / "risk_score.yaml")
    store = _store(ctx)
    ordered = sorted(items, key=lambda item: item.alert_id)
    pool = [neighbour_view(_stored_alert(store, item)) for item in ordered]
    batch: list[Alert] = []
    size = 0
    for item in ordered:
        if item.alert_id not in wanted:
            continue
        alert = _stored_alert(store, item)
        if batch and size + len(alert.trigger_event_ids) > BATCH_EVENTS:
            yield inputs_from_store(store, weights, batch, pool=pool)
            batch, size = [], 0
        batch.append(alert)
        size += len(alert.trigger_event_ids)
    if batch:
        yield inputs_from_store(store, weights, batch, pool=pool)


def _attack_event_ids(ctx: BenchContext, data: SplitData) -> set[str]:
    """The ids of the split's trigger events that are attack events."""
    found = [event for alert in data.alerts for event in data.events[alert.alert_id]]
    if ctx.suite != "windows":  # one event per alert: it carries the alert's label
        return {
            event.event_id
            for alert, label in zip(data.alerts, data.labels, strict=True)
            if label == "attack"
            for event in data.events[alert.alert_id]
        }
    path = ctx.paths.bench_dir / "source_files.jsonl"
    assert_inside_bench(path, ctx)
    if not path.is_file():
        raise TrainingDataError("no source_files.jsonl: ingest the windows suite first")
    with path.open(encoding="utf-8") as handle:
        sources = {
            row.source_file: row.label for row in map(SourceFile.model_validate_json, handle)
        }
    if any(event.source_file not in sources for event in found):
        raise TrainingDataError("a trigger event comes from a file without a label")
    return {event.event_id for event in found if sources[event.source_file] == "attack"}


# --- novelty -----------------------------------------------------------------------------------


def for_novelty(
    events: Sequence[NormalizedEvent], variant: ModelVariant | None
) -> list[NormalizedEvent]:
    """The events as the novelty model may see them."""
    if variant is None:
        return list(events)
    reduced = []
    for event in events:
        if variant == "portable":
            fields = {
                path: field
                for path, field in event.fields.items()
                if path in _ACCESS_LOG_FIELDS and field.value
            }
            update: dict[str, Any] = {"fields": fields, "channel": None, "event_code": None}
        else:
            fields = {p: f for p, f in event.fields.items() if p not in _NOT_FOR_NOVELTY}
            update = {"fields": fields}
        reduced.append(event.model_copy(update=update))
    return reduced


def novelty_matrix(
    model: TrainedModel, per_alert: Sequence[Sequence[NormalizedEvent]]
) -> np.ndarray:
    """(alerts, 2): what ``novelty.alert_novelty`` gives per alert, scored in one pass."""
    if any(not events for events in per_alert):
        raise TrainingDataError("an alert has no trigger event to score")
    # The same blanking as `alert_novelty`, which scores one alert per call.
    everything = novelty._blank([event for events in per_alert for event in events])
    scores = -model.pipeline.score_samples(events_to_frame(everything))
    out = np.zeros((len(per_alert), 2))
    start = 0
    for row, events in enumerate(per_alert):
        own = scores[start : start + len(events)]
        start += len(events)
        out[row] = own.max(), min(own.mean(), own.max())
    return out


class _Novelty:
    """Novelty learned from the benign ``dev`` alerts of whatever rows it is given."""

    def __init__(
        self, ctx: BenchContext, dev: SplitData, variant: ModelVariant | None, seed: int = 0
    ) -> None:
        self.dev = dev
        self.variant = variant
        self.seed = seed
        self.attacks = _attack_event_ids(ctx, dev)
        self.rows = [
            for_novelty(events, variant) for events in dev.triggers(range(len(dev.alerts)))
        ]
        self.folds_without = 0  # folds with too few benign events to learn from
        self._done: dict[bytes, np.ndarray] = {}

    def train(self, rows: Sequence[int]) -> TrainedModel | None:
        events = {
            event.event_id: event
            for i in rows
            if self.dev.labels[i] == "benign"
            for event in self.rows[i]
        }
        if len(events) < MIN_TRAINING_EVENTS:
            return None
        labelled = dict.fromkeys(self.attacks, True)
        return train_novelty(list(events.values()), event_labels=labelled, random_state=self.seed)

    def fold(self, train: np.ndarray) -> np.ndarray:
        """The columns for every `dev` row, from a model of this fold's training rows."""
        key = train.tobytes()
        if key not in self._done:  # both model variants and reruns use the same folds
            model = self.train([int(i) for i in train])
            if model is None:
                self.folds_without += 1
                self._done[key] = np.zeros((len(self.rows), 2))  # a constant says nothing
            else:
                self._done[key] = novelty_matrix(model, self.rows)
        return self._done[key]


def score_novelty(
    model: TrainedModel, inputs: AlertInputs, variant: ModelVariant | None
) -> np.ndarray:
    """(alerts, 2): novelty_max and novelty_mean of each alert's trigger events."""
    rows = inputs.triggers(range(len(inputs.alerts)))
    return novelty_matrix(model, [for_novelty(events, variant) for events in rows])


# --- the frame ---------------------------------------------------------------------------------


def _check_model(model_suite: TrainingSuite, variant: ModelVariant | None) -> None:
    allowed = (None,) if model_suite == "windows" else get_args(ModelVariant)
    if variant not in allowed:
        raise TrainingDataError(f"the {model_suite} models have no such variant")


def model_frame(
    inputs: AlertInputs,
    values: np.ndarray,
    *,
    model_suite: TrainingSuite,
    variant: ModelVariant | None,
) -> pd.DataFrame:
    """The columns a model of ``model_suite`` and ``variant`` may see, one row per alert.

    ``values`` are the two novelty columns. Text and facts come from ``inputs``.
    """
    _check_model(model_suite, variant)
    frame = build_alert_frame(
        inputs.alerts,
        inputs.events,
        inputs.facts,
        inputs.risk,
        {alert.alert_id: (0.0, 0.0) for alert in inputs.alerts},
        text_fields=TEXT_FIELDS_FULL if variant == "full" else TEXT_FIELDS,
    )
    frame["novelty_max"] = values[:, 0]
    frame["novelty_mean"] = values[:, 1]
    if model_suite == "windows":
        return frame[[c for c in frame.columns if not c.startswith(_WINDOWS_LEAKS)]]
    if variant != "portable":
        return frame
    kept = [c for c in frame.columns if c.startswith(_PORTABLE_FACTS) or c in _PORTABLE_OTHERS]
    return frame[kept]


def scoring_frame(
    inputs: AlertInputs,
    novelty_model: TrainedModel,
    *,
    model_suite: TrainingSuite,
    variant: ModelVariant | None,
) -> pd.DataFrame:
    """The frame to give ``alert_model.score_alerts``: the saved novelty model and the model's
    own suite and variant, whatever suite the alerts are from.

    It always holds ``novelty_max``, which the score reports; a `windows` model does not read it.
    """
    _check_model(model_suite, variant)
    values = score_novelty(novelty_model, inputs, variant)
    frame = model_frame(inputs, values, model_suite=model_suite, variant=variant)
    return frame.assign(novelty_max=values[:, 0])


# --- scoring a run -----------------------------------------------------------------------------


@dataclass(frozen=True)
class ModelSource:
    """The suite root a run reads its models from, and which of them."""

    root: Path
    suite: TrainingSuite
    variant: ModelVariant | None


@dataclass(frozen=True)
class DevNovelty:
    """Out-of-fold ``novelty_max`` of every `dev` alert, and the threshold taken from them."""

    scores: dict[str, float | None]  # None: the alert's fold had too few benign events
    threshold: float


def read_only_ml_dir(suite_root: Path) -> Path:
    """``<suite root>/ml``, to read from. Nothing in it may lead elsewhere."""
    directory = suite_root / "ml"
    if not directory.is_dir():
        raise TrainingDataError(f"no trained model: run `bench train` for {suite_root.name} first")
    if directory.resolve() != directory or any(
        path.resolve().parent != directory for path in directory.iterdir()
    ):
        raise BenchIsolationError(f"a model directory leads elsewhere: {directory}")
    return directory


def model_source(ctx: BenchContext) -> ModelSource:
    """Where the models of ``ctx.suite`` are (ARCHITECTURE §17.5, training pools).

    A training suite reads its own root. A log suite reads the `portable` model of the
    ``real_alerts`` root beside its own: the one place outside its root that it may read, and it
    only reads the files in ``ml``.
    """
    root = ctx.paths.data
    if root.name != ctx.suite or root.parent.name != ctx.paths.bench_v2_root.name:
        raise BenchIsolationError(f"not the root of suite {ctx.suite}: {root}")
    if ctx.suite == "windows":
        source = ModelSource(root, "windows", None)
    elif ctx.suite == "real_alerts":
        source = ModelSource(root, "real_alerts", "full")
    else:
        source = ModelSource(root.parent / "real_alerts", "real_alerts", "portable")
    read_only_ml_dir(source.root)
    return source


def novelty_sha256(suite_root: Path, variant: ModelVariant | None) -> str | None:
    """The hash of the saved novelty model, or None if there is none that loads."""
    try:
        am.load_novelty(suite_root, variant=variant)  # checks the file against this hash
        path = am._novelty_path(suite_root, variant).with_suffix(".sha256")
        return path.read_text(encoding="ascii").split()[0]
    except am.AlertModelError:
        return None


def _truth(labels: Sequence[str]) -> np.ndarray:
    return np.array([label == "attack" for label in labels], dtype=int)


def dev_probabilities(
    ctx: BenchContext,
    manifest: BenchV2Manifest,
    source: ModelSource,
    model: am.CalibratedAlertModel,
    entry: ModelCardEntry,
) -> dict[str, float | None]:
    """P(attack) of every `dev` alert of a training suite from its cross-validation fold.

    The fold scores are the grouped ones stored at training, passed through the model's
    calibrator. The rows are built again and must hash to what was cross-validated, or a score
    could belong to another alert. None: the alert's fold could not train.
    """
    dev = load_split(ctx, manifest, "dev")
    novel = am.load_novelty(source.root, variant=source.variant)
    frame = scoring_frame(dev, novel, model_suite=source.suite, variant=source.variant)
    report = next((r for r in entry.cv_report if r.scheme == "grouped"), None)
    if (
        report is None
        or len(report.oof_decisions) != len(dev.alerts)
        or report.data_sha256 != model.base.data_sha256
        or not set(model.base.columns) <= set(frame.columns)
        or am._digest(frame, model.base.columns, _truth(dev.labels)) != report.data_sha256
    ):
        raise TrainingDataError(
            "the dev rows differ from the ones that were cross-validated: train again"
        )
    decisions = np.array([np.nan if v is None else v for v in report.oof_decisions], dtype=float)
    scored = np.isfinite(decisions)
    probabilities = np.full(len(decisions), np.nan)
    probabilities[scored] = am._calibrated(model, decisions[scored])
    return {
        alert.alert_id: float(value) if np.isfinite(value) else None
        for alert, value in zip(dev.alerts, probabilities, strict=True)
    }


def dev_novelty(
    ctx: BenchContext,
    manifest: BenchV2Manifest,
    variants: Sequence[ModelVariant | None],
) -> dict[ModelVariant | None, DevNovelty]:
    """Out-of-fold novelty of a training suite's `dev` alerts, for each variant.

    The folds are those of the grouped cross-validation, and each fold's novelty learns from the
    benign alerts of the other folds only. The threshold is the score with the highest F1 on these
    out-of-fold scores (a tie takes the lower), the rule the alert model uses.
    """
    dev = load_split(ctx, manifest, "dev")
    y = _truth(dev.labels)
    _, splits = am._folds(y, np.array(dev.groups, dtype=str), 5)
    found: dict[ModelVariant | None, DevNovelty] = {}
    for variant in variants:
        learner = _Novelty(ctx, dev, variant)
        scores = np.full(len(y), np.nan)
        for train, test in splits:
            model = learner.train([int(i) for i in train]) if len(test) else None
            if model is not None:
                scores[test] = novelty_matrix(model, [learner.rows[i] for i in test])[:, 0]
        scored = np.isfinite(scores)
        if len(np.unique(y[scored])) < 2:
            raise TrainingDataError("the out-of-fold novelty covers a single class: no threshold")
        found[variant] = DevNovelty(
            scores={
                alert.alert_id: float(value) if np.isfinite(value) else None
                for alert, value in zip(dev.alerts, scores, strict=True)
            },
            threshold=am._best_threshold(scores[scored], y[scored]),
        )
    return found


# --- shortcut probe ----------------------------------------------------------------------------


def _first(events: Sequence[NormalizedEvent], paths: Sequence[str]) -> str:
    for event in events:
        for path in paths:
            field = event.fields.get(path)
            if field is not None and field.value:
                return field.value
    return ""


def _environment(suite: TrainingSuite, data: SplitData) -> pd.DataFrame:
    """The banned columns, which never reach the model: the probe asks what they would give."""
    rows: list[dict[str, object]] = []
    for alert in data.alerts:
        events = data.events[alert.alert_id]
        if suite == "real_alerts":
            rows.append(
                {
                    "dst_port": _first(events, ("dst_port",)),
                    "xff_present": bool(_first(events, ("xff",))),
                }
            )
            continue
        rows.append(
            {
                "host": alert.host,
                "user": _first(events, _USER_FIELDS),
                "src_ip": _first(events, _ADDRESS_FIELDS),
                "hour": alert.first_seen.hour,
                "weekday": alert.first_seen.weekday(),
                "source_file": events[0].source_file,
                "rule_id": alert.rule_id,
            }
        )
    return pd.DataFrame(rows)


def _probe(env: pd.DataFrame, labels: list[str], groups: list[str]) -> dict[str, float | None]:
    """Each banned column alone, then all of them."""
    found: dict[str, float | None] = {}
    sets = [(str(name), [name]) for name in env.columns] + [("all", list(env.columns))]
    for name, columns in sets:
        try:
            found[name] = am.shortcut_probe(env[columns], labels, groups)
        except am.AlertModelError:
            found[name] = None  # no fold could score both classes
    return found


def _column_probes(
    frame: pd.DataFrame, labels: list[str], learner: _Novelty, values: np.ndarray
) -> dict[str, Any]:
    """Each column the `windows` model sees, alone and ungrouped. The novelty values, which it
    does not see, are also read as numbers: from the final novelty model (``values``) and from
    models that never saw the row."""
    rows = [str(i) for i in range(len(labels))]
    columns = [str(c) for c in frame.columns if c != "text"]
    constant = [c for c in columns if frame[c].nunique() < 2]
    alone = {c: am.shortcut_probe(frame[[c]], labels, rows) for c in columns if c not in constant}

    unseen = np.zeros((len(labels), 2))
    splitter = StratifiedKFold(n_splits=5, shuffle=True, random_state=0)
    for train, test in splitter.split(unseen, labels):
        unseen[test] = learner.fold(train)[test]
    names = ("novelty_max", "novelty_mean")
    numeric = {
        kind: {name: am.shortcut_probe(table[[name]], labels, rows, numeric=True) for name in names}
        for kind, table in (
            ("as_trained", pd.DataFrame(values, columns=list(names))),
            ("out_of_fold", pd.DataFrame(unseen, columns=list(names))),
        )
    }
    high = {name for name, v in alone.items() if v > _HIGH_PROBE}
    return {
        "ungrouped": alone,
        "constant": constant,
        "numeric": numeric,
        "above_0_80": sorted(high),
    }


# --- training ----------------------------------------------------------------------------------


def rule_metadata_leaks(
    rows: Mapping[str, Mapping[str, Mapping[str, float | None]]],
) -> bool:
    """TASKS V3.4 step 2: True if any kind's grouped F1 drops by more than 0.10 without
    ``rule_level`` and ``family``, or cannot be compared (then they are dropped too)."""
    for row in rows.values():
        kept, without = row["with"]["f1"], row["without"]["f1"]
        if kept is None or without is None or kept - without > _MAX_F1_DROP:
            return True
    return False


def _number(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def _row(name: str, values: dict[str, float | None]) -> str:
    cells = "".join(
        f"{_number(values[m]):>10}" for m in ("precision", "recall", "f1", "balanced_accuracy")
    )
    return f"  {name:<34}{cells}"


def _summary(report: CVReport) -> dict[str, float | None]:
    return {
        "precision": report.precision,
        "recall": report.recall,
        "f1": report.f1,
        "balanced_accuracy": report.balanced_accuracy,
    }


def _variant(suite: str, variant: str | None) -> ModelVariant | None:
    if suite == "windows":
        if variant is not None:
            raise TrainingDataError("the variant option applies to real_alerts only")
        return None
    if variant is None:
        return "full"
    if variant not in get_args(ModelVariant):
        raise TrainingDataError(f"unknown variant: choose {' or '.join(get_args(ModelVariant))}")
    return cast(ModelVariant, variant)


def train_suite(ctx: BenchContext, *, kind: str, variant: str | None = None) -> list[str]:
    """Train on ``dev``, calibrate on ``calibration``, write the artifacts and the measurements
    into ``<suite root>/ml`` and return the report to print."""
    if ctx.suite not in get_args(TrainingSuite):
        raise TrainingDataError(
            f"{ctx.suite} is not a training suite: choose {' or '.join(get_args(TrainingSuite))}"
        )
    suite = cast(TrainingSuite, ctx.suite)
    if kind not in get_args(ModelKind):
        raise TrainingDataError(f"unknown model kind: choose {' or '.join(get_args(ModelKind))}")
    model_kind = cast(ModelKind, kind)
    version = _variant(suite, variant)
    assert_inside_bench(ctx.paths.ml_dir, ctx)
    started = time.perf_counter()

    manifest = load_manifest(ctx.paths.bench_manifest_file)
    if manifest.suite != suite:
        raise TrainingDataError("the manifest is of another suite")
    dev = load_split(ctx, manifest, "dev")
    held = load_split(ctx, manifest, "calibration")
    loaded = time.perf_counter()

    learner = _Novelty(ctx, dev, version)
    every_row = list(range(len(dev.alerts)))
    novel = learner.train(every_row)
    if novel is None:
        raise TrainingDataError(f"fewer than {MIN_TRAINING_EVENTS} benign events for the novelty")
    values = novelty_matrix(novel, learner.rows)
    frame = model_frame(dev, values, model_suite=suite, variant=version)
    held_frame = scoring_frame(held, novel, model_suite=suite, variant=version)

    # A `windows` model has no novelty column to replace.
    fold_novelty = None if suite == "windows" else learner.fold

    def grouped_cv(data: pd.DataFrame, of_kind: ModelKind) -> CVReport:
        return am.cross_validate_grouped(
            data, dev.labels, dev.groups, kind=of_kind, novelty_for_fold=fold_novelty
        )

    measured: dict[str, Any] = {}
    if suite == "windows":
        # Step 2 of V3.4 is decided over both kinds, so that they keep the same columns.
        without = frame.drop(columns=_RULE_METADATA)
        rows: dict[str, Any] = {
            each: {
                "with": _summary(grouped_cv(frame, each)),
                "without": _summary(grouped_cv(without, each)),
            }
            for each in get_args(ModelKind)
        }
        dropped = rule_metadata_leaks(rows)
        measured["rule_metadata"] = {**rows, "dropped": dropped}
        if dropped:
            frame = without
            held_frame = held_frame.drop(columns=_RULE_METADATA)

    grouped = grouped_cv(frame, model_kind)
    reports = [grouped]
    if suite == "real_alerts":
        reports.append(
            am.cross_validate_stratified(
                frame, dev.labels, kind=model_kind, novelty_for_fold=fold_novelty
            )
        )
    model = am.train_alert_model(frame, dev.labels, kind=model_kind)
    calibrated = am.calibrate(model, held_frame, held.labels)
    evaluation = am.evaluate_dev(calibrated, grouped, dev.labels)
    at_threshold = am.threshold_metrics(
        calibrated, grouped, dev.labels, evaluation.decision_threshold
    )

    env = _environment(suite, dev)
    probe = _probe(env, dev.labels, dev.groups)
    # The grouped probe cannot see a column nested inside the groups (a host, a source file).
    probe_ungrouped = _probe(env, dev.labels, [str(i) for i in every_row])
    named, text = am.strongest_features(model)
    measured.update(
        probe=probe,
        probe_ungrouped=probe_ungrouped,
        at_threshold=at_threshold,
        strongest={"named": named, "text": text},
        columns_banned_in_frame=0,  # the builder asserts it and the model refuses otherwise
        folds_without_novelty=learner.folds_without,
    )
    if suite == "windows":
        measured["probe_columns"] = _column_probes(frame, dev.labels, learner, values)
    else:
        attack_types = [
            facts.http.attack_type.value if facts.http else "none"
            for facts in (dev.facts[alert.alert_id] for alert in dev.alerts)
        ]
        measured["reference_rows"] = {
            "grouped": am.reference_rows(dev.labels, attack_types, dev.groups),
            "stratified": am.reference_rows(dev.labels, attack_types, None),
        }

    split_sizes: dict[TrainingSplit, dict[Literal["attack", "benign"], int]] = {}
    for data in (dev, held):
        counts = Counter(data.labels)
        split_sizes[data.split] = {"attack": counts["attack"], "benign": counts["benign"]}
    path = am.save_alert_model(
        calibrated,
        ctx.paths.data,
        variant=version,
        training_suites=[suite],
        split_sizes=split_sizes,
        cv_reports=reports,
        dev=evaluation,
        probe_result=probe["all"],
    )
    am.save_novelty(novel, ctx.paths.data, variant=version)
    choice = am.choose_model(ctx.paths.data, variant=version)
    measured["seconds"] = {
        "load": round(loaded - started, 1),
        "total": round(time.perf_counter() - started, 1),
    }
    key = model_kind if version is None else f"{model_kind}_{version}"
    target = ctx.paths.ml_dir / f"measurements_{key}.json"
    target.write_text(json.dumps(measured, indent=2), encoding="utf-8", newline="\n")

    lines = [
        f"suite {suite}  kind {model_kind}  variant {version or '-'}",
        *(
            f"{split}: attack {n['attack']}  benign {n['benign']}"
            for split, n in split_sizes.items()
        ),
        f"dev groups {len(set(dev.groups))}  columns {len(model.columns)}",
        f"  {'cross-validation on dev':<34}"
        + "".join(f"{h:>10}" for h in ("precision", "recall", "f1", "bal_acc")),
    ]
    for report in reports:
        statuses = Counter(fold.status for fold in report.folds)
        lines.append(_row(f"{report.scheme} ({report.n_splits} folds, p=0.5)", _summary(report)))
        lines.append(f"    scored {report.n_scored} of {report.n_items}, folds {dict(statuses)}")
    lines.append(_row("grouped at decision threshold", at_threshold))
    if "reference_rows" in measured:
        for scheme, rows in measured["reference_rows"].items():
            lines.append(_row(f"always_attack ({scheme})", rows["always_attack"]))
            lines.append(_row(f"attack_type_majority ({scheme})", rows["key_majority"]))
    if "rule_metadata" in measured:
        found = measured["rule_metadata"]
        for each in get_args(ModelKind):
            lines.append(_row(f"{each} with rule metadata", found[each]["with"]))
            lines.append(_row(f"{each} without rule metadata", found[each]["without"]))
        lines.append(f"rule metadata dropped: {'yes' if found['dropped'] else 'no'}")
    if "probe_columns" in measured:
        probes = measured["probe_columns"]
        lines.append(
            "columns above 0.80 alone (ungrouped): " + (", ".join(probes["above_0_80"]) or "none")
        )
        for how, scores in probes["numeric"].items():
            lines.append(
                f"novelty (not a model column) as a number, {how}: "
                + "  ".join(f"{name} {_number(v)}" for name, v in scores.items())
            )
    lines += [
        f"decision threshold {evaluation.decision_threshold:.4f}  "
        f"brier {evaluation.brier_score:.4f}  calibration {calibrated.method}",
        "shortcut probe, grouped:   "
        + "  ".join(f"{name} {_number(v)}" for name, v in probe.items()),
        "shortcut probe, ungrouped: "
        + "  ".join(f"{name} {_number(v)}" for name, v in probe_ungrouped.items()),
        f"folds without a novelty model: {learner.folds_without}",
        f"30 strongest features: {text} text, {len(named)} named",
        *(f"  {weight:+.4f}  {name}" for name, weight in named),
        "chosen kind: none yet (train every kind on the same data)"
        if choice is None
        else f"chosen kind: {choice.kind}, {choice.reason}",
        f"wrote {path}",
        f"wrote {target}",
    ]
    return lines


# --- the transfer check ------------------------------------------------------------------------


def transfer_check() -> list[str]:
    """Score every ``ait_rm`` alert (all `dev`) with the chosen `portable` model and record
    counts in the ``real_alerts`` model card (TASKS V3.4, step 5). ``ait_rm`` is only read."""
    with bench_context("real_alerts") as ctx:
        root = ctx.paths.data
        assert_inside_bench(ctx.paths.ml_dir, ctx)
        model, entry = am.load_chosen_model(root, variant="portable")
        novel = am.load_novelty(root, variant="portable")

    with bench_context("ait_rm") as ctx:
        manifest = load_manifest(ctx.paths.bench_manifest_file)
        if manifest.suite != "ait_rm":
            raise TrainingDataError("the manifest is of another suite")
        items = sorted(manifest.items, key=lambda item: item.alert_id)
        if any(item.split != "dev" for item in items):
            raise TrainingDataError("the transfer check reads the dev split only")
        if any(item.label not in ("attack", "benign") for item in items):
            raise TrainingDataError("an unlabelled alert in the dev split")
        inputs = build_inputs(ctx, _stored_alerts(ctx, items))

    readable = inputs.readable("portable")
    scores: dict[str, MLAlertScore] = {}
    if readable.alerts:
        frame = scoring_frame(readable, novel, model_suite="real_alerts", variant="portable")
        facts = [readable.facts[alert.alert_id] for alert in readable.alerts]
        scores = {score.alert_id: score for score in am.score_alerts(model, frame, facts)}

    attack: list[TransferAlert] = []
    benign: Counter[tuple[bool, bool | None]] = Counter()  # (has web facts, flagged)
    for item, alert in zip(items, inputs.alerts, strict=True):
        found = scores.get(alert.alert_id)
        probability = None if found is None else found.probability
        flagged = None if probability is None else probability >= entry.decision_threshold
        web = inputs.facts[alert.alert_id].web is not None
        if item.label == "benign":
            benign[web, flagged] += 1
            continue
        attack.append(
            TransferAlert(
                probability=probability,
                flagged=flagged,
                family=alert.family,
                trigger_events=len(inputs.events[alert.alert_id]),
                web_facts=web,
            )
        )
    # highest first, the ones without a score last
    attack.sort(key=lambda a: (a.probability is None, -(a.probability or 0.0)))
    unscored = benign[False, None] + benign[True, None]
    silent = unscored + sum(a.probability is None for a in attack)
    check = TransferCheck(
        suite="ait_rm",
        kind=entry.kind,
        model_version=model.model_version,
        decision_threshold=entry.decision_threshold,
        attack=attack,
        n_benign=sum(benign.values()),
        benign_flagged=benign[True, True] + benign[False, True],
        n_benign_web=sum(count for (web, _), count in benign.items() if web),
        benign_web_flagged=benign[True, True],
        benign_unscored=unscored,
        no_score_reason=NO_WEB_REQUEST if silent else None,
    )
    path = am.save_transfer(root, check)
    scored = check.n_benign - check.benign_unscored
    share = f"{check.benign_flagged / scored:.1%}" if scored else "n/a"
    lines = [
        f"transfer check on ait_rm (dev): {check.kind} portable, "
        f"threshold {check.decision_threshold:.4f}",
        f"attack alerts: {len(attack)}, "
        f"at or above the threshold: {sum(bool(a.flagged) for a in attack)}, "
        f"without a score: {sum(a.probability is None for a in attack)}",
    ]
    for a in attack:
        answer = "no score"
        if a.probability is not None:
            answer = f"probability {a.probability:.4f}  {'flagged' if a.flagged else 'not flagged'}"
        lines.append(
            f"  {answer}  family {a.family}  trigger events {a.trigger_events}"
            f"  web facts {'yes' if a.web_facts else 'no'}"
        )
    lines += [
        f"benign at or above the threshold: {check.benign_flagged} of {scored} scored ({share})",
        f"benign without a score: {check.benign_unscored} of {check.n_benign}",
    ]
    if check.no_score_reason:
        lines.append(f"without a score: {check.no_score_reason}")
    return [*lines, f"wrote {path}"]
