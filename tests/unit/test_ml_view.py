"""ui/ml_view.py: the ML Detection Lab page's computation -- the real persisted training record
plus live scoring of the real alert store against it, never a recomputed/fabricated number."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

from warden.ingest.event_store import EventStore
from warden.ml.train import MIN_TRAINING_EVENTS, run_training
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.paths import get_paths
from warden.ui.ml_view import compute_ml_detection_summary


def _event(
    index: int,
    *,
    host: str = "LabSZ",
    minutes: int = 0,
    field_len: int = 5,
    hour: int = 12,
) -> NormalizedEvent:
    raw = f"<ssh:{index}>".encode()
    ts = datetime(2026, 10, 1, hour, 0, tzinfo=UTC) + timedelta(minutes=minutes)
    return NormalizedEvent(
        event_id=f"ssh:{index}",
        source="ssh",
        source_file="ssh.log",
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
        rule_title="SSH brute force",
        rule_level="low",
        rule_tags=[],
        family="f",
        host="LabSZ",
        first_seen=when,
        last_seen=when,
        trigger_event_ids=trigger_event_ids,
        context_event_ids=[],
    )


def test_with_no_model_trained_yet_everything_is_honestly_empty(tmp_data_dir: Path) -> None:
    EventStore(get_paths().warden_db)
    summary = compute_ml_detection_summary(get_paths())
    assert summary.latest_run is None
    assert summary.run_count == 0
    assert summary.alert_results == []
    assert summary.total_alerts == 0


def test_summary_scores_real_alerts_against_the_trained_model(tmp_data_dir: Path) -> None:
    paths = get_paths()
    normal = [_event(i, minutes=i, field_len=5, hour=12) for i in range(MIN_TRAINING_EVENTS + 20)]
    outlier = _event(999, minutes=999, field_len=5000, hour=3, host="NEVER-SEEN-HOST")
    store = EventStore(paths.warden_db)
    store.insert_events([*normal, outlier])
    store.store_alerts([_alert("a" * 32, [outlier.event_id]), _alert("b" * 32, ["ssh:0"])])

    run_training(paths, contamination=0.02)
    summary = compute_ml_detection_summary(paths)

    assert summary.latest_run is not None
    assert summary.run_count == 1
    assert summary.total_alerts == 2
    assert summary.flagged_alert_count == 1
    assert summary.error_count == 0
    outcomes = {alert.alert_id: result.outcome for alert, result in summary.alert_results}
    assert outcomes["a" * 32] == "detected"
    assert outcomes["b" * 32] == "not_detected"
