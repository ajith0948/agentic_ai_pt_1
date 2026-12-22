"""governance/detection_history.py: the persisted record of each ``warden detect`` pass, mirroring
governance/run_history.py's append-only JSONL pattern exactly (see that module's own test file,
test_run_history.py, for the pattern this one follows)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from warden.governance.detection_history import (
    DetectionHistoryStore,
    DetectionRunRecord,
    new_detection_run_id,
    record_detection_run,
)
from warden.models.detection import RuleResult


def _rule_result(rule_id: str, *, hits: int = 0, error: str | None = None) -> RuleResult:
    return RuleResult(
        rule_id=rule_id,
        title=f"rule {rule_id}",
        level="medium",
        family="auth_brute_force",
        tags=["attack.credential_access"],
        hits=hits,
        event_ids=[f"evt:{i}" for i in range(hits)],
        error=error,
    )


def test_list_all_is_empty_with_no_file_yet(tmp_path: Path) -> None:
    store = DetectionHistoryStore(tmp_path / "detection_runs.jsonl")
    assert store.list_all() == []
    assert store.latest() is None


def test_record_detection_run_round_trips_rule_results(tmp_path: Path) -> None:
    store = DetectionHistoryStore(tmp_path / "detection_runs.jsonl")
    started = datetime.now(UTC) - timedelta(seconds=1)
    results = [_rule_result("R-1", hits=3), _rule_result("R-2", hits=0, error="bad field")]
    record = record_detection_run(
        store,
        started_at=started,
        rule_results=results,
        total_hits=3,
        alerts_written=1,
        duplicate_hits_folded=2,
    )
    assert record.rule_results == results
    assert record.total_hits == 3
    assert record.alerts_written == 1
    assert record.duplicate_hits_folded == 2
    assert store.list_all() == [record]
    assert store.latest() == record


def test_a_rule_error_is_preserved_through_the_round_trip(tmp_path: Path) -> None:
    """A rule that could not run must still show up as an error after a JSON round trip, never
    silently become a rule with zero hits (RuleResult's own docstring guarantee, carried through
    this store too)."""
    store = DetectionHistoryStore(tmp_path / "detection_runs.jsonl")
    record_detection_run(
        store,
        started_at=datetime.now(UTC),
        rule_results=[_rule_result("R-broken", hits=0, error="no such column")],
        total_hits=0,
        alerts_written=0,
        duplicate_hits_folded=0,
    )
    latest = store.latest()
    assert latest is not None
    (result,) = latest.rule_results
    assert result.error == "no such column"
    assert result.hits == 0


def test_list_all_sorts_most_recently_finished_first(tmp_path: Path) -> None:
    store = DetectionHistoryStore(tmp_path / "detection_runs.jsonl")
    older = DetectionRunRecord(
        run_id="a",
        started_at="2026-10-01T10:00:00+00:00",
        finished_at="2026-10-01T10:00:01+00:00",
        rule_results=[],
        total_hits=0,
        alerts_written=0,
        duplicate_hits_folded=0,
    )
    newer = DetectionRunRecord(
        run_id="b",
        started_at="2026-10-20T10:00:00+00:00",
        finished_at="2026-10-20T10:00:01+00:00",
        rule_results=[],
        total_hits=0,
        alerts_written=0,
        duplicate_hits_folded=0,
    )
    store.append(older)
    store.append(newer)
    assert store.latest() == newer
    assert store.list_all() == [newer, older]


def test_each_new_run_id_is_distinct() -> None:
    assert new_detection_run_id() != new_detection_run_id()
