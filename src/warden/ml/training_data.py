"""Load a training suite's `dev` and `calibration` alerts and train the alert model
(ARCHITECTURE §17.5, TASKS V3.3 and the code measurements of V3.4).

No held-out alert is ever read: alerts are fetched one by one by the ids of the two training
splits, never with ``load_alerts``. Features and text come from the trigger events only; an alert
can group tens of thousands of context events, and those are never loaded. Neighbour alerts come
from the alert's own split.

Everything read here is untrusted log text. No printed line, error message or report holds any of
it: they carry counts, metrics, column names and file paths only.
"""

from __future__ import annotations

import json
import time
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal, cast, get_args

import numpy as np
import pandas as pd

from warden.agents.sentinel_node import GROUP_PATHS
from warden.detection.risk_score import load_weights, score_alert
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2.context import BenchContext, assert_inside_bench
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
from warden.models.bench_v2 import BenchV2Manifest, SourceFile
from warden.models.events import NormalizedEvent
from warden.models.facts import AlertFacts
from warden.models.ml import CVReport, ModelKind, ModelVariant, TrainingSplit, TrainingSuite
from warden.models.risk import RuleRisk
from warden.security.injection_sentinel import inspect_events

__all__ = ["TrainingDataError", "load_split", "novelty_matrix", "train_suite"]

_SPLITS: tuple[TrainingSplit, ...] = ("dev", "calibration")

# What an access log holds (ARCHITECTURE §17.5): the only fields the `portable` novelty reads,
# and the only fact columns its model gets.
_ACCESS_LOG_FIELDS = frozenset(
    {"cs-method", "cs-uri-stem", "cs-uri-query", "cs-referer", "cs-user-agent", "sc-status"}
)
_PORTABLE_FACTS = ("web.", "http.agent=", "http.method=", "http.status=")
_PORTABLE_OTHERS = ("novelty_max", "novelty_mean", "text")
# Their length alone could follow the label, so the `full` novelty does not see them either.
_NOT_FOR_NOVELTY = frozenset(
    {"external_rule_name", "xff", "src_ip", "dst_ip", "src_port", "dst_port", "c-ip", "cs-host"}
)
_RULE_METADATA = ["rule_level", "family"]
_USER_FIELDS = ("EventData.User", "EventData.TargetUserName", "EventData.SubjectUserName", "user")
_ADDRESS_FIELDS = ("EventData.SourceIp", "EventData.IpAddress", "src_ip", "c-ip")


class TrainingDataError(RuntimeError):
    """Training cannot go ahead on complete, trustworthy input."""


@dataclass(frozen=True)
class SplitData:
    """One training split, in alert id order. ``events`` holds the trigger events only."""

    split: TrainingSplit
    alerts: list[Alert]
    labels: list[str]
    groups: list[str]
    events: dict[str, list[NormalizedEvent]]
    facts: dict[str, AlertFacts]
    risk: dict[str, RuleRisk]

    def triggers(self, rows: Sequence[int]) -> list[list[NormalizedEvent]]:
        return [self.events[self.alerts[i].alert_id] for i in rows]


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
    if not ctx.paths.warden_db.is_file():
        raise TrainingDataError("no event store: build the suite first")
    store = EventStore(ctx.paths.warden_db)
    alerts: list[Alert] = []
    for item in items:
        alert = store.get_alert(item.alert_id)
        if alert is None or alert_sha256(alert) != item.sha256:
            raise TrainingDataError(
                "the stored alerts and the manifest differ: freeze the suite again"
            )
        alerts.append(alert)

    weights = load_weights(ctx.paths.config / "risk_score.yaml")
    pools: defaultdict[str, list[Alert]] = defaultdict(list)
    for alert in alerts:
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
    return SplitData(
        split=split,
        alerts=alerts,
        labels=[item.label for item in items],
        groups=[item.group for item in items],
        events=events,
        facts=facts,
        risk=risk,
    )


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


def _for_novelty(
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
            _for_novelty(events, variant) for events in dev.triggers(range(len(dev.alerts)))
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


# --- the frame ---------------------------------------------------------------------------------


def _frame(data: SplitData, variant: ModelVariant | None, values: np.ndarray) -> pd.DataFrame:
    frame = build_alert_frame(
        data.alerts,
        data.events,
        data.facts,
        data.risk,
        {alert.alert_id: (0.0, 0.0) for alert in data.alerts},
        text_fields=TEXT_FIELDS_FULL if variant == "full" else TEXT_FIELDS,
    )
    frame["novelty_max"] = values[:, 0]
    frame["novelty_mean"] = values[:, 1]
    if variant != "portable":
        return frame
    kept = [c for c in frame.columns if c.startswith(_PORTABLE_FACTS) or c in _PORTABLE_OTHERS]
    return frame[kept]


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


# --- training ----------------------------------------------------------------------------------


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
    chosen = _variant(suite, variant)
    assert_inside_bench(ctx.paths.ml_dir, ctx)
    started = time.perf_counter()

    manifest = load_manifest(ctx.paths.bench_manifest_file)
    if manifest.suite != suite:
        raise TrainingDataError("the manifest is of another suite")
    dev = load_split(ctx, manifest, "dev")
    held = load_split(ctx, manifest, "calibration")
    loaded = time.perf_counter()

    learner = _Novelty(ctx, dev, chosen)
    every_row = list(range(len(dev.alerts)))
    novel = learner.train(every_row)
    if novel is None:
        raise TrainingDataError(f"fewer than {MIN_TRAINING_EVENTS} benign events for the novelty")
    frame = _frame(dev, chosen, novelty_matrix(novel, learner.rows))
    held_rows = [_for_novelty(e, chosen) for e in held.triggers(range(len(held.alerts)))]
    held_frame = _frame(held, chosen, novelty_matrix(novel, held_rows))

    def grouped_cv(data: pd.DataFrame) -> CVReport:
        return am.cross_validate_grouped(
            data, dev.labels, dev.groups, kind=model_kind, novelty_for_fold=learner.fold
        )

    grouped = grouped_cv(frame)
    reports = [grouped]
    if suite == "real_alerts":
        reports.append(
            am.cross_validate_stratified(
                frame, dev.labels, kind=model_kind, novelty_for_fold=learner.fold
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
    measured: dict[str, Any] = {
        "probe": probe,
        "probe_ungrouped": probe_ungrouped,
        "at_threshold": at_threshold,
        "strongest": {"named": named, "text": text},
        "columns_banned_in_frame": 0,  # the builder asserts it and the model refuses otherwise
    }
    if suite == "windows":
        without = frame.drop(columns=_RULE_METADATA)
        measured["rule_metadata"] = {
            "with": _summary(grouped),
            "without": _summary(grouped_cv(without)),
            # risk_score is made from the rule level too.
            "without_risk_score_too": _summary(grouped_cv(without.drop(columns="risk_score"))),
        }
    else:
        attack_types = [
            facts.http.attack_type.value if facts.http else "none"
            for facts in (dev.facts[alert.alert_id] for alert in dev.alerts)
        ]
        measured["reference_rows"] = {
            "grouped": am.reference_rows(dev.labels, attack_types, dev.groups),
            "stratified": am.reference_rows(dev.labels, attack_types, None),
        }
    measured["folds_without_novelty"] = learner.folds_without

    split_sizes: dict[TrainingSplit, dict[Literal["attack", "benign"], int]] = {}
    for data in (dev, held):
        counts = Counter(data.labels)
        split_sizes[data.split] = {"attack": counts["attack"], "benign": counts["benign"]}
    path = am.save_alert_model(
        calibrated,
        ctx.paths.data,
        variant=chosen,
        training_suites=[suite],
        split_sizes=split_sizes,
        cv_reports=reports,
        dev=evaluation,
        probe_result=probe["all"],
    )
    am.save_novelty(novel, ctx.paths.data, variant=chosen)
    measured["seconds"] = {
        "load": round(loaded - started, 1),
        "total": round(time.perf_counter() - started, 1),
    }
    key = model_kind if chosen is None else f"{model_kind}_{chosen}"
    target = ctx.paths.ml_dir / f"measurements_{key}.json"
    target.write_text(json.dumps(measured, indent=2), encoding="utf-8", newline="\n")

    lines = [
        f"suite {suite}  kind {model_kind}  variant {chosen or '-'}",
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
        rows = measured["rule_metadata"]
        lines.append(_row("without rule metadata", rows["without"]))
        lines.append(_row("without rule metadata and risk", rows["without_risk_score_too"]))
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
        f"wrote {path}",
        f"wrote {target}",
    ]
    return lines
