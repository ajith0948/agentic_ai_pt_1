"""Persisted history of ``warden ml train`` runs (WARDEN -- Complete the Three Core Detection
Methods, section 6/8.C): every training run's model version, feature set, training-set size,
score distribution and flagged fraction, so the ML Detection Lab dashboard page can show real
model details and evaluation history without re-training on every page load, and ``ml/infer.py``
can read the training-distribution stats it needs to explain a score without a second, parallel
copy of them drifting from what the model was actually fit on.

Same append-only JSONL pattern as ``detection_history.py``/``run_history.py``, deliberately its
own file: not the rule engine's history, and not the hash-chained audit ledger (training a model
is not a triage pipeline action).
"""

from __future__ import annotations

import secrets
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class MLTrainingRecord(BaseModel):
    """Everything one ``warden ml train`` pass produced, as it actually happened -- never a
    recomputed or guessed summary. ``run_id`` doubles as the model's version identifier: one
    training run produces exactly one persisted pipeline file, which this run's own record
    describes."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    started_at: str  # ISO 8601 UTC
    finished_at: str  # ISO 8601 UTC
    algorithm: Literal["isolation_forest"]
    n_training_events: int = Field(ge=0)
    feature_names: list[str]
    contamination: float = Field(gt=0.0, lt=1.0)
    random_state: int
    sklearn_version: str
    numeric_stats: dict[str, tuple[float, float]]  # column -> (training mean, training std)
    categorical_freqs: dict[str, dict[str, int]]  # column -> value -> training count
    score_percentiles: dict[str, float]  # "p1".."p99" -> anomaly score (higher = more anomalous)
    flagged_fraction: float = Field(ge=0.0, le=1.0)  # fraction of training events predict()==-1


def new_ml_run_id() -> str:
    return secrets.token_hex(8)


class MLHistoryStore:
    """Append-only JSONL store at ``paths.ml_runs_file``. One process-wide lock serialises
    writers, the same pattern ``AuditLedger``/``RunHistoryStore``/``DetectionHistoryStore`` use."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def append(self, record: MLTrainingRecord) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(record.model_dump_json() + "\n")
                handle.flush()

    def list_all(self) -> list[MLTrainingRecord]:
        """Every training run, most recently finished first."""
        if not self.path.exists():
            return []
        records = [
            MLTrainingRecord.model_validate_json(line)
            for line in self.path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        return sorted(records, key=lambda r: r.finished_at, reverse=True)

    def latest(self) -> MLTrainingRecord | None:
        records = self.list_all()
        return records[0] if records else None


def record_ml_training(
    store: MLHistoryStore,
    *,
    started_at: datetime,
    algorithm: Literal["isolation_forest"],
    n_training_events: int,
    feature_names: list[str],
    contamination: float,
    random_state: int,
    sklearn_version: str,
    numeric_stats: dict[str, tuple[float, float]],
    categorical_freqs: dict[str, dict[str, int]],
    score_percentiles: dict[str, float],
    flagged_fraction: float,
) -> MLTrainingRecord:
    """Build and append one record. ``started_at`` is the caller's own clock reading from before
    training began."""
    record = MLTrainingRecord(
        run_id=new_ml_run_id(),
        started_at=started_at.astimezone(UTC).isoformat(),
        finished_at=datetime.now(UTC).isoformat(),
        algorithm=algorithm,
        n_training_events=n_training_events,
        feature_names=feature_names,
        contamination=contamination,
        random_state=random_state,
        sklearn_version=sklearn_version,
        numeric_stats=numeric_stats,
        categorical_freqs=categorical_freqs,
        score_percentiles=score_percentiles,
        flagged_fraction=flagged_fraction,
    )
    store.append(record)
    return record
