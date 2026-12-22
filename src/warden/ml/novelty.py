"""Benign-only novelty score (ARCHITECTURE 17.5): the v1 IsolationForest, fitted on benign events.

The v1 features include the host name and the time of day and week, which v2 bans, and the log
format and raw size, which follow the machine a log came from. ``ml.train`` is reused unchanged, so
every event has all four blanked here, at training and at scoring alike; the model then sees them
as constants and cannot split on them.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from warden.ml.features import events_to_frame
from warden.ml.train import DEFAULT_RANDOM_STATE, TrainedModel, TrainError, train_isolation_forest
from warden.models.events import NormalizedEvent

_BLANK_HOST = ""
_BLANK_SOURCE = "json"
_BLANK_TS = datetime(2000, 1, 3, tzinfo=UTC)


def _blank(events: Sequence[NormalizedEvent]) -> list[NormalizedEvent]:
    blank = {"host": _BLANK_HOST, "ts": _BLANK_TS, "source": _BLANK_SOURCE, "raw": b""}
    return [event.model_copy(update=blank) for event in events]


def train_novelty(
    benign_events: Sequence[NormalizedEvent],
    *,
    event_labels: Mapping[str, object],
    random_state: int = DEFAULT_RANDOM_STATE,
) -> TrainedModel:
    """Fit on benign events. ``event_labels`` is the content of ``event_labels.jsonl``, keyed by
    event id: being listed at all marks an event as attack, and one such event refuses the whole
    set. Raises :class:`TrainError` for that, for an empty set and for too few events."""
    if not benign_events:
        raise TrainError("the novelty training set is empty")
    labelled = sum(event.event_id in event_labels for event in benign_events)
    if labelled:
        raise TrainError(f"{labelled} labelled attack event(s) in the novelty training set")
    return train_isolation_forest(_blank(benign_events), random_state=random_state)


def alert_novelty(model: TrainedModel, events: Sequence[NormalizedEvent]) -> tuple[float, float]:
    """``(max, mean)`` anomaly score over an alert's events; higher means more unusual."""
    if not events:
        raise ValueError("cannot score an alert with no events")
    scores = -model.pipeline.score_samples(events_to_frame(_blank(events)))
    highest = float(scores.max())
    # Rounding can put the mean of equal scores one ulp above them.
    return highest, min(math.fsum(scores.tolist()) / len(scores), highest)
