"""ml/infer.py: scoring events against the persisted ML model, and the MethodOutcome semantics
`score_alert` must honour -- not_run (no model), error (fail closed, CLAUDE.md rule 3), detected/
not_detected (WARDEN -- Complete the Three Core Detection Methods, section 6/C)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from warden.ingest.event_store import EventStore
from warden.ml import infer as infer_module
from warden.ml.infer import load_model, score_alert, score_events
from warden.ml.train import MIN_TRAINING_EVENTS, run_training
from warden.models.alerts import Alert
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


def _alert(alert_id: str, trigger_event_ids: list[str]) -> Alert:
    when = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
    return Alert(
        alert_id=alert_id,
        rule_id="R",
        rule_title="test",
        rule_level="low",
        rule_tags=[],
        family="f",
        host="LabSZ",
        first_seen=when,
        last_seen=when,
        trigger_event_ids=trigger_event_ids,
        context_event_ids=[],
    )


@pytest.fixture
def trained_paths(tmp_path: Path) -> tuple[WardenPaths, EventStore, NormalizedEvent]:
    project = get_paths()
    paths = WardenPaths(root=project.root, data=tmp_path / "data", approver_key_dir=tmp_path / "k")
    normal = [_event(i, minutes=i, field_len=5, hour=12) for i in range(MIN_TRAINING_EVENTS + 20)]
    outlier = _event(999, minutes=999, field_len=5000, hour=3, host="NEVER-SEEN-HOST")
    store = EventStore(paths.warden_db)
    store.insert_events([*normal, outlier])
    run_training(paths, contamination=0.02)
    return paths, store, outlier


def test_load_model_is_none_before_any_training(tmp_path: Path) -> None:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "k")
    assert load_model(paths) is None


def test_load_model_returns_a_model_after_training(
    trained_paths: tuple[WardenPaths, EventStore, NormalizedEvent],
) -> None:
    paths, _, _ = trained_paths
    model = load_model(paths)
    assert model is not None
    assert model.record.algorithm == "isolation_forest"


def test_score_events_on_an_empty_sequence_returns_no_results(
    trained_paths: tuple[WardenPaths, EventStore, NormalizedEvent],
) -> None:
    paths, _, _ = trained_paths
    model = load_model(paths)
    assert model is not None
    assert score_events(model, []) == []


def test_score_events_flags_the_real_outlier_and_explains_it(
    trained_paths: tuple[WardenPaths, EventStore, NormalizedEvent],
) -> None:
    paths, _, outlier = trained_paths
    model = load_model(paths)
    assert model is not None
    (score,) = score_events(model, [outlier])
    assert score.event_id == outlier.event_id
    assert score.is_anomaly is True
    assert 1 <= len(score.top_features) <= 3


def test_score_alert_is_not_run_when_no_model_has_been_trained(tmp_path: Path) -> None:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "k")
    store = EventStore(paths.warden_db)
    alert = _alert("a" * 32, [])
    result = score_alert(None, store, alert)
    assert result.outcome == "not_run"
    assert result.model_version is None


def test_score_alert_detects_when_a_trigger_event_is_the_outlier(
    trained_paths: tuple[WardenPaths, EventStore, NormalizedEvent],
) -> None:
    paths, store, outlier = trained_paths
    model = load_model(paths)
    alert = _alert("a" * 32, [outlier.event_id])
    result = score_alert(model, store, alert)
    assert result.outcome == "detected"
    assert result.flagged_event_count == 1
    assert result.model_version == model.record.run_id  # type: ignore[union-attr]


def test_score_alert_not_detected_when_trigger_events_are_unremarkable(
    trained_paths: tuple[WardenPaths, EventStore, NormalizedEvent],
) -> None:
    paths, store, _ = trained_paths
    model = load_model(paths)
    alert = _alert("a" * 32, ["ssh:0"])
    result = score_alert(model, store, alert)
    assert result.outcome == "not_detected"
    assert result.flagged_event_count == 0


def test_score_alert_fails_closed_to_error_never_to_not_detected(
    trained_paths: tuple[WardenPaths, EventStore, NormalizedEvent],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths, store, _ = trained_paths
    model = load_model(paths)

    def _boom(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(infer_module, "score_events", _boom)
    alert = _alert("a" * 32, ["ssh:0"])

    result = score_alert(model, store, alert)

    assert result.outcome == "error"
    assert result.error == "boom"
    assert result.flagged_event_count == 0


def test_a_reloaded_model_scores_identically_to_the_freshly_trained_one(
    trained_paths: tuple[WardenPaths, EventStore, NormalizedEvent],
) -> None:
    paths, _, outlier = trained_paths
    first = load_model(paths)
    second = load_model(paths)
    assert first is not None
    assert second is not None
    (score_a,) = score_events(first, [outlier])
    (score_b,) = score_events(second, [outlier])
    assert score_a.anomaly_score == score_b.anomaly_score
    assert score_a.is_anomaly == score_b.is_anomaly
