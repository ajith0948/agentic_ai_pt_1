"""governance/ml_history.py: the persisted record of each `warden ml train` pass, mirroring
governance/detection_history.py's append-only JSONL pattern exactly (see that module's own test
file, test_detection_history.py, for the pattern this one follows)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from warden.governance.ml_history import (
    MLHistoryStore,
    MLTrainingRecord,
    new_ml_run_id,
    record_ml_training,
)


def test_list_all_is_empty_with_no_file_yet(tmp_path: Path) -> None:
    store = MLHistoryStore(tmp_path / "ml_runs.jsonl")
    assert store.list_all() == []
    assert store.latest() is None


def test_record_ml_training_round_trips_every_field(tmp_path: Path) -> None:
    store = MLHistoryStore(tmp_path / "ml_runs.jsonl")
    started = datetime.now(UTC) - timedelta(seconds=1)
    record = record_ml_training(
        store,
        started_at=started,
        algorithm="isolation_forest",
        n_training_events=40,
        feature_names=["source", "host"],
        contamination=0.02,
        random_state=0,
        sklearn_version="1.9.1",
        numeric_stats={"field_count": (3.5, 1.2)},
        categorical_freqs={"source": {"ssh": 20, "evtx": 20}},
        score_percentiles={"p50": 0.1, "p99": 0.9},
        flagged_fraction=0.025,
    )
    assert record.n_training_events == 40
    assert record.numeric_stats == {"field_count": (3.5, 1.2)}
    assert record.categorical_freqs == {"source": {"ssh": 20, "evtx": 20}}
    assert record.score_percentiles == {"p50": 0.1, "p99": 0.9}
    assert store.list_all() == [record]
    assert store.latest() == record


def test_list_all_sorts_most_recently_finished_first(tmp_path: Path) -> None:
    store = MLHistoryStore(tmp_path / "ml_runs.jsonl")
    base = {
        "algorithm": "isolation_forest",
        "n_training_events": 1,
        "feature_names": [],
        "contamination": 0.02,
        "random_state": 0,
        "sklearn_version": "1.9.1",
        "numeric_stats": {},
        "categorical_freqs": {},
        "score_percentiles": {},
        "flagged_fraction": 0.0,
    }
    older = MLTrainingRecord(
        run_id="a",
        started_at="2026-10-01T10:00:00+00:00",
        finished_at="2026-10-01T10:00:01+00:00",
        **base,
    )
    newer = MLTrainingRecord(
        run_id="b",
        started_at="2026-10-20T10:00:00+00:00",
        finished_at="2026-10-20T10:00:01+00:00",
        **base,
    )
    store.append(older)
    store.append(newer)
    assert store.latest() == newer
    assert store.list_all() == [newer, older]


def test_each_new_run_id_is_distinct() -> None:
    assert new_ml_run_id() != new_ml_run_id()
