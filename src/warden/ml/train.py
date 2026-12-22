"""Train the ML anomaly detector (WARDEN -- Complete the Three Core Detection Methods, section 6):
an unsupervised IsolationForest over every event currently in the real event store.

Unsupervised, not supervised, because no labelled ground truth exists for this project (TASKS
T9.1: no ``human_review.jsonl``, no frozen ``bench/manifest.json``) -- training a classifier
against fabricated or auto-derived labels would misrepresent what the model actually learned.
``contamination`` is therefore an assumed anomalous fraction, a hyperparameter the operator
chooses, never a measured true-positive rate; every reader of ``MLTrainingRecord.contamination``
must keep saying so, never present it as derived accuracy.

``fetch_all_events`` composes the same ``projected_events`` (ids) -> ``normalized_events`` (full
fields) pattern every other bulk reader in this codebase already uses
(``detection/alert_builder.py``, ``tools/siem_tools.py``) -- there is no bespoke "fetch
everything" method on ``EventStore``, and this module does not add one.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline

from warden.governance.ml_history import MLHistoryStore, MLTrainingRecord, record_ml_training
from warden.ingest.event_store import EventStore
from warden.ml.features import (
    CATEGORICAL_COLUMNS,
    FEATURE_COLUMNS,
    NUMERIC_COLUMNS,
    build_preprocessor,
    events_to_frame,
)
from warden.models.events import NormalizedEvent
from warden.paths import WardenPaths

MIN_TRAINING_EVENTS = 20
DEFAULT_CONTAMINATION = 0.02
DEFAULT_RANDOM_STATE = 0
_PERCENTILES = (1, 5, 25, 50, 75, 95, 99)


class TrainError(Exception):
    """Training cannot proceed (too few events in the store to fit anything meaningful)."""


def fetch_all_events(store: EventStore) -> list[NormalizedEvent]:
    """Every event currently in the store, in ``(ts, event_id)`` order."""
    ids = [row.event.event_id for row in store.projected_events()]
    return store.normalized_events(ids)


@dataclass(frozen=True)
class TrainedModel:
    pipeline: Pipeline
    n_training_events: int
    numeric_stats: dict[str, tuple[float, float]]
    categorical_freqs: dict[str, dict[str, int]]
    score_percentiles: dict[str, float]
    flagged_fraction: float


def train_isolation_forest(
    events: list[NormalizedEvent],
    *,
    contamination: float = DEFAULT_CONTAMINATION,
    random_state: int = DEFAULT_RANDOM_STATE,
) -> TrainedModel:
    """Fit the pipeline on ``events`` and summarise the training-set distribution it was fit on.
    Raises :class:`TrainError` rather than fitting a degenerate model on too few events."""
    if len(events) < MIN_TRAINING_EVENTS:
        raise TrainError(f"need at least {MIN_TRAINING_EVENTS} events to train, got {len(events)}")

    frame = events_to_frame(events)
    pipeline = Pipeline(
        [
            ("prep", build_preprocessor()),
            ("forest", IsolationForest(contamination=contamination, random_state=random_state)),
        ]
    )
    pipeline.fit(frame)
    scores = -pipeline.score_samples(frame)  # higher = more anomalous, see ml/infer.py
    predictions = pipeline.predict(frame)  # -1 anomalous, 1 normal, at the fitted contamination

    numeric_stats = {
        column: (float(frame[column].mean()), float(frame[column].std(ddof=0)) or 1.0)
        for column in NUMERIC_COLUMNS
    }
    categorical_freqs = {
        column: {str(value): int(count) for value, count in frame[column].value_counts().items()}
        for column in CATEGORICAL_COLUMNS
    }
    score_percentiles = {f"p{p}": float(np.percentile(scores, p)) for p in _PERCENTILES}

    return TrainedModel(
        pipeline=pipeline,
        n_training_events=len(events),
        numeric_stats=numeric_stats,
        categorical_freqs=categorical_freqs,
        score_percentiles=score_percentiles,
        flagged_fraction=float((predictions == -1).mean()),
    )


def run_training(
    paths: WardenPaths,
    *,
    contamination: float = DEFAULT_CONTAMINATION,
    random_state: int = DEFAULT_RANDOM_STATE,
) -> MLTrainingRecord:
    """Fetch every event in the real store, train, persist the model and its training record.
    The one entry point both ``cli.py``'s ``warden ml train`` and the test suite (against an
    isolated store) call -- never a second, bespoke training path."""
    store = EventStore(paths.warden_db)
    started_at = datetime.now(UTC)
    events = fetch_all_events(store)
    trained = train_isolation_forest(events, contamination=contamination, random_state=random_state)

    WardenPaths.ensure_dir(paths.ml_dir)
    joblib.dump(trained.pipeline, paths.ml_model_file)

    return record_ml_training(
        MLHistoryStore(paths.ml_runs_file),
        started_at=started_at,
        algorithm="isolation_forest",
        n_training_events=trained.n_training_events,
        feature_names=FEATURE_COLUMNS,
        contamination=contamination,
        random_state=random_state,
        sklearn_version=sklearn.__version__,
        numeric_stats=trained.numeric_stats,
        categorical_freqs=trained.categorical_freqs,
        score_percentiles=trained.score_percentiles,
        flagged_fraction=trained.flagged_fraction,
    )
