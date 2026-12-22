"""Score events against the persisted ML anomaly detector (WARDEN -- Complete the Three Core
Detection Methods, section 6/C).

Loads the one pipeline ``ml/train.py`` persisted via joblib, plus the training-distribution stats
from the matching ``MLTrainingRecord``, so a per-event explanation is a deviation from the *real*
training distribution the model was actually fit on, never a re-derived or guessed one.

``MethodOutcome`` semantics: ``not_run`` means no model has ever been trained (``load_model``
returns ``None``); ``error`` means scoring itself raised (CLAUDE.md rule 3, fail closed -- a
broken scoring path must never collapse into "not_detected"); otherwise ``detected`` means at
least one of the alert's trigger events was flagged anomalous, ``not_detected`` means none were.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

import joblib
from sklearn.pipeline import Pipeline

from warden.governance.ml_history import MLHistoryStore, MLTrainingRecord
from warden.ingest.event_store import EventStore
from warden.ml.features import events_to_frame
from warden.models.alerts import Alert
from warden.models.events import NormalizedEvent
from warden.models.ml import MLDetectionResult, MLEventScore
from warden.paths import WardenPaths

_TOP_FEATURES = 3


class MLModel:
    """A loaded pipeline plus the training record describing it -- built once per CLI call or
    dashboard page load, never re-fit."""

    def __init__(self, pipeline: Pipeline, record: MLTrainingRecord) -> None:
        self.pipeline = pipeline
        self.record = record


def load_model(paths: WardenPaths) -> MLModel | None:
    """``None`` means no model has been trained yet -- every caller's outcome must be
    ``not_run``, never a guess at what an untrained model would say."""
    record = MLHistoryStore(paths.ml_runs_file).latest()
    if record is None or not paths.ml_model_file.exists():
        return None
    pipeline = joblib.load(paths.ml_model_file)
    return MLModel(pipeline=pipeline, record=record)


def _explain(row: Mapping[Any, Any], record: MLTrainingRecord) -> list[tuple[str, str]]:
    """The top deviating features for one row, ranked by |z-score| (numeric columns) or rarity
    in the training set (categorical columns) -- a deterministic deviation-from-training-
    distribution description, never a calibrated per-feature attack-probability contribution."""
    ranked: list[tuple[float, str, str]] = []
    for column, (mean, std) in record.numeric_stats.items():
        value = float(row[column])
        z = (value - mean) / (std or 1.0)
        ranked.append((abs(z), column, f"{value:.2f} vs training mean {mean:.2f} (z={z:+.2f})"))
    for column, freqs in record.categorical_freqs.items():
        value_str = str(row[column])
        count = freqs.get(value_str, 0)
        rarity = 1.0 - (count / record.n_training_events if record.n_training_events else 0.0)
        description = f"{value_str!r} seen {count}/{record.n_training_events} times in training"
        ranked.append((rarity, column, description))
    ranked.sort(key=lambda item: item[0], reverse=True)
    return [(name, description) for _, name, description in ranked[:_TOP_FEATURES]]


def score_events(model: MLModel, events: Sequence[NormalizedEvent]) -> list[MLEventScore]:
    """Score ``events`` against ``model``. An empty ``events`` returns an empty list without
    touching the pipeline, since sklearn's transformers are not guaranteed to accept a zero-row
    frame."""
    if not events:
        return []
    frame = events_to_frame(events)
    scores = -model.pipeline.score_samples(frame)  # higher = more anomalous
    predictions = model.pipeline.predict(frame)  # -1 anomalous, 1 normal
    results: list[MLEventScore] = []
    for i, event in enumerate(events):
        row = frame.iloc[i].to_dict()
        results.append(
            MLEventScore(
                event_id=event.event_id,
                host=event.host,
                source=event.source,
                ts=event.ts.isoformat(),
                anomaly_score=float(scores[i]),
                is_anomaly=bool(predictions[i] == -1),
                top_features=_explain(row, model.record),
            )
        )
    return results


def score_alert(model: MLModel | None, store: EventStore, alert: Alert) -> MLDetectionResult:
    """Score one alert's trigger events. Fails closed: a scoring exception becomes ``error``, an
    untrained model becomes ``not_run`` -- neither ever collapses into ``not_detected``."""
    if model is None:
        return MLDetectionResult(
            alert_id=alert.alert_id,
            outcome="not_run",
            model_version=None,
            event_scores=[],
            flagged_event_count=0,
            error=None,
        )
    try:
        events = store.normalized_events(alert.trigger_event_ids)
        scores = score_events(model, events)
    except Exception as exc:
        return MLDetectionResult(
            alert_id=alert.alert_id,
            outcome="error",
            model_version=model.record.run_id,
            event_scores=[],
            flagged_event_count=0,
            error=str(exc),
        )
    flagged = sum(1 for score in scores if score.is_anomaly)
    return MLDetectionResult(
        alert_id=alert.alert_id,
        outcome="detected" if flagged else "not_detected",
        model_version=model.record.run_id,
        event_scores=scores,
        flagged_event_count=flagged,
        error=None,
    )
