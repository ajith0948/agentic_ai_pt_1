"""`warden ml train` fits the unsupervised IsolationForest over the event store and records both
a structured MLTrainingRecord and a RunHistoryStore entry, the same dual-recording pattern
`detect` already uses (WARDEN -- Complete the Three Core Detection Methods, section 6)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from warden.cli import app
from warden.governance.ml_history import MLHistoryStore
from warden.governance.run_history import RunHistoryStore
from warden.ingest.event_store import EventStore
from warden.ml.train import MIN_TRAINING_EVENTS
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.paths import WardenPaths, get_paths


def _event(index: int, *, minutes: int = 0) -> NormalizedEvent:
    raw = f"<ssh:{index}>".encode()
    return NormalizedEvent(
        event_id=f"ssh:{index}",
        source="ssh",
        source_file="ssh.log",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=datetime(2026, 10, 1, 12, 0, tzinfo=UTC) + timedelta(minutes=minutes),
        host="LabSZ",
        channel=None,
        event_code=None,
        fields={"user": FieldValue(handle="$F1", path="user", value="root", tier=Tier.T1)},
    )


@pytest.fixture
def temp_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> WardenPaths:
    project = get_paths()
    paths = WardenPaths(root=project.root, data=tmp_path / "data", approver_key_dir=tmp_path / "k")
    monkeypatch.setattr("warden.cli.get_paths", lambda: paths)
    return paths


def test_ml_train_persists_a_training_record_and_a_run_history_entry(
    temp_paths: WardenPaths,
) -> None:
    events = [_event(i, minutes=i) for i in range(MIN_TRAINING_EVENTS + 5)]
    EventStore(temp_paths.warden_db).insert_events(events)

    result = CliRunner().invoke(app, ["ml", "train"])

    assert result.exit_code == 0, result.output
    assert "trained isolation_forest" in result.output
    assert temp_paths.ml_model_file.exists()

    (training_record,) = MLHistoryStore(temp_paths.ml_runs_file).list_all()
    assert training_record.n_training_events == len(events)

    all_runs = RunHistoryStore(temp_paths.run_history_file).list_all()
    (run_record,) = [r for r in all_runs if r.label == "warden ml train"]
    assert run_record.status == "success"
    assert run_record.command == ["uv", "run", "warden", "ml", "train"]


def test_ml_train_fails_with_exit_one_when_too_few_events_exist(temp_paths: WardenPaths) -> None:
    EventStore(temp_paths.warden_db)  # an empty store

    result = CliRunner().invoke(app, ["ml", "train"])

    assert result.exit_code == 1
    assert "need at least" in result.output
    assert MLHistoryStore(temp_paths.ml_runs_file).list_all() == []

    all_runs = RunHistoryStore(temp_paths.run_history_file).list_all()
    (run_record,) = [r for r in all_runs if r.label == "warden ml train"]
    assert run_record.status == "failed"
