"""`warden data stats` prints event-store counts (TASKS T1.6)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from warden.cli import app
from warden.ingest.event_store import EventStore
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.paths import WardenPaths


@pytest.fixture
def temp_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> WardenPaths:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    monkeypatch.setattr("warden.cli.get_paths", lambda: paths)
    return paths


def _event(index: int, host: str) -> NormalizedEvent:
    raw = f"<Event {index}>".encode()
    return NormalizedEvent(
        event_id=f"evtx:{index}",
        source="evtx",
        source_file="fixture.evtx",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=datetime(2026, 10, 3, 12, 0, index, tzinfo=UTC),
        host=host,
        channel="Security",
        event_code="4624",
        fields={"EventID": FieldValue(handle="$F1", path="EventID", value="4624", tier=Tier.T0)},
    )


def test_stats_reports_zero_events_when_no_store_exists(temp_paths: WardenPaths) -> None:
    result = CliRunner().invoke(app, ["data", "stats"])
    assert result.exit_code == 0, result.output
    assert "events: 0" in result.output


def test_stats_prints_the_total_and_counts_per_host(temp_paths: WardenPaths) -> None:
    EventStore(temp_paths.warden_db).insert_events(
        [_event(0, "WS-FIN-07"), _event(1, "WS-FIN-07"), _event(2, "WS-HR-02")]
    )
    result = CliRunner().invoke(app, ["data", "stats"])
    assert result.exit_code == 0, result.output
    assert "events: 3" in result.output
    assert "host WS-FIN-07: 2" in result.output
    assert "host WS-HR-02: 1" in result.output
