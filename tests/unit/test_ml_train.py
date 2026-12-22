"""ml/train.py: fetching the full event set and fitting an unsupervised IsolationForest over it
(WARDEN -- Complete the Three Core Detection Methods, section 6)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from warden.governance.ml_history import MLHistoryStore
from warden.ingest.event_store import EventStore
from warden.ml.features import events_to_frame
from warden.ml.train import (
    MIN_TRAINING_EVENTS,
    TrainError,
    fetch_all_events,
    run_training,
    train_isolation_forest,
)
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.paths import WardenPaths, get_paths


def _event(
    index: int,
    *,
    source: str = "ssh",
    host: str = "LabSZ",
    minutes: int = 0,
    field_len: int = 5,
    hour: int = 12,
) -> NormalizedEvent:
    raw = f"<{source}:{index}>".encode()
    ts = datetime(2026, 10, 1, hour, 0, tzinfo=UTC) + timedelta(minutes=minutes)
    return NormalizedEvent(
        event_id=f"{source}:{index}",
        source=source,  # type: ignore[arg-type]
        source_file=f"{source}.log",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=ts,
        host=host,
        channel=None,
        event_code=None,
        fields={"user": FieldValue(handle="$F1", path="user", value="x" * field_len, tier=Tier.T1)},
    )


def test_fetch_all_events_returns_every_event_in_the_store(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "warden.sqlite")
    events = [_event(i, minutes=i) for i in range(5)]
    store.insert_events(events)

    fetched = fetch_all_events(store)

    assert {e.event_id for e in fetched} == {e.event_id for e in events}
    assert len(fetched) == 5


def test_training_refuses_with_too_few_events() -> None:
    events = [_event(i) for i in range(MIN_TRAINING_EVENTS - 1)]
    with pytest.raises(TrainError):
        train_isolation_forest(events)


def test_training_on_enough_events_produces_a_consistent_summary() -> None:
    events = [_event(i, minutes=i) for i in range(MIN_TRAINING_EVENTS + 10)]

    trained = train_isolation_forest(events, contamination=0.1, random_state=0)

    assert trained.n_training_events == len(events)
    assert 0.0 <= trained.flagged_fraction <= 1.0
    assert set(trained.score_percentiles) == {"p1", "p5", "p25", "p50", "p75", "p95", "p99"}
    assert "field_count" in trained.numeric_stats
    assert "source" in trained.categorical_freqs


def test_an_obvious_outlier_scores_higher_than_the_typical_training_events() -> None:
    """A real correctness check, not just plumbing: an event that is wildly different in both
    its field length and its host/time-of-day must be the single most anomalous row the model
    scores, not merely "scored without crashing"."""
    normal = [_event(i, minutes=i, field_len=5, hour=12) for i in range(50)]
    outlier = _event(999, minutes=999, field_len=5000, hour=3, host="NEVER-SEEN-HOST")
    events = [*normal, outlier]

    trained = train_isolation_forest(events, contamination=0.02, random_state=0)
    frame = events_to_frame(events)
    scores = -trained.pipeline.score_samples(frame)

    assert scores[-1] == max(scores)


def test_run_training_persists_the_model_and_a_training_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = get_paths()
    paths = WardenPaths(root=project.root, data=tmp_path / "data", approver_key_dir=tmp_path / "k")
    events = [_event(i, minutes=i) for i in range(MIN_TRAINING_EVENTS + 5)]
    EventStore(paths.warden_db).insert_events(events)

    record = run_training(paths)

    assert paths.ml_model_file.exists()
    assert MLHistoryStore(paths.ml_runs_file).latest() == record
    assert record.n_training_events == len(events)
