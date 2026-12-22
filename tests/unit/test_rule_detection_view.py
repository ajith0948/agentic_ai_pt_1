"""ui/rule_detection_view.py: the Rule Detection page's computation -- real counts by rule,
category, severity and time from the persisted detection-run history, never a recomputed guess."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from warden.governance.detection_history import DetectionHistoryStore, record_detection_run
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.detection import RuleResult
from warden.paths import get_paths
from warden.ui.rule_detection_view import compute_rule_detection_summary


def _alert(alert_id: str, *, family: str = "auth_brute_force") -> Alert:
    when = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
    return Alert(
        alert_id=alert_id,
        rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
        rule_title="SSH brute force",
        rule_level="medium",
        rule_tags=[],
        family=family,
        host="LabSZ",
        first_seen=when,
        last_seen=when,
        trigger_event_ids=[],
        context_event_ids=[],
    )


def _rule_result(
    rule_id: str,
    *,
    title: str,
    hits: int,
    level: str,
    family: str,
    error: str | None = None,
) -> RuleResult:
    return RuleResult(
        rule_id=rule_id,
        title=title,
        level=level,
        family=family,
        tags=[],
        hits=hits,
        event_ids=[f"evt:{i}" for i in range(hits)],
        error=error,
    )


def test_with_no_detect_run_yet_everything_is_honestly_empty(tmp_data_dir: Path) -> None:
    EventStore(get_paths().warden_db)
    summary = compute_rule_detection_summary(get_paths())
    assert summary.latest_run is None
    assert summary.run_count == 0
    assert summary.unique_incidents == 0
    assert summary.rule_matches == 0
    assert summary.failing_rules_count == 0
    assert summary.hits_by_rule == []


def test_summary_aggregates_the_latest_run_by_rule_category_and_severity(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    alerts = [_alert("a" * 32), _alert("b" * 32, family="web_attack")]
    EventStore(paths.warden_db).store_alerts(alerts)
    history = DetectionHistoryStore(paths.detection_runs_file)
    results = [
        _rule_result(
            "R-1", title="SSH brute force", hits=12, level="medium", family="auth_brute_force"
        ),
        _rule_result("R-2", title="Web scan", hits=5, level="high", family="web_attack"),
        _rule_result(
            "R-3",
            title="Broken rule",
            hits=0,
            level="low",
            family="persistence",
            error="no such column: foo",
        ),
    ]
    record_detection_run(
        history,
        started_at=datetime.now(UTC),
        rule_results=results,
        total_hits=17,
        alerts_written=2,
        duplicate_hits_folded=0,
    )

    summary = compute_rule_detection_summary(paths)
    assert summary.run_count == 1
    assert summary.unique_incidents == 2
    assert summary.rule_matches == 17
    assert summary.failing_rules_count == 1
    assert summary.failing_rules == [("R-3", "Broken rule", "no such column: foo")]
    assert summary.hits_by_rule == [("SSH brute force", 12), ("Web scan", 5)]
    assert dict(summary.hits_by_category) == {"auth_brute_force": 12, "web_attack": 5}
    assert dict(summary.hits_by_severity) == {"medium": 12, "high": 5}
    assert summary.alerts_by_day == [("2026-10-01", 2)]


def test_a_failing_rule_never_counts_as_a_rule_with_zero_hits(tmp_data_dir: Path) -> None:
    """RuleResult's own contract (models/detection.py): an error carries no hits. The summary must
    keep that distinction rather than silently merging a failed rule into the firing-rules list."""
    paths = get_paths()
    history = DetectionHistoryStore(paths.detection_runs_file)
    broken = _rule_result("R-1", title="Broken", hits=0, level="low", family="x", error="boom")
    record_detection_run(
        history,
        started_at=datetime.now(UTC),
        rule_results=[broken],
        total_hits=0,
        alerts_written=0,
        duplicate_hits_folded=0,
    )
    summary = compute_rule_detection_summary(paths)
    assert summary.hits_by_rule == []
    assert summary.hits_by_category == []
    assert summary.failing_rules_count == 1
