"""governance/final_outcomes.py: the persisted final outcome of each processed alert (2026-10-25
"final completion" directive). Pins the mapping from the combined verdict to the five honest
outcomes, that a failure is only recorded once the bounded retries are spent and always says what to
do, that recording is append-only and idempotent, and that protected cases are never touched."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from warden.governance.bulk_triage import (
    EXCLUDED_FROM_AUTO_RETRY,
    MAX_AUTOMATIC_ATTEMPTS,
    failed_attempt_counts,
)
from warden.governance.final_outcomes import (
    FinalOutcomeStore,
    derive_final_outcome,
    reconcile_final_outcomes,
)
from warden.governance.run_history import RunHistoryStore, record_run
from warden.models.final_outcome import FinalOutcome, MethodContribution
from warden.paths import WardenPaths
from warden.ui.combined_view import CombinedResultsSummary, IncidentRow

NOW = datetime(2026, 10, 25, 15, 0, tzinfo=UTC)
PROTECTED = sorted(EXCLUDED_FROM_AUTO_RETRY)


def _row(alert_id: str = "a" * 32, **overrides: Any) -> IncidentRow:
    fields: dict[str, Any] = {
        "incident_id": alert_id,
        "first_seen": "2026-10-01T12:00:00+00:00",
        "host": "LabSZ",
        "family": "auth_brute_force",
        "rule_title": "SSH brute force",
        "rule_level": "medium",
        "rule_outcome": "detected",
        "multi_agent_outcome": "detected",
        "multi_agent_detail": "evidence score 0.9: escalate",
        "attack_techniques": ["T1110"],
        "ml_outcome": "detected",
        "ml_detail": "3/3 trigger event(s) flagged anomalous",
        "human_detection": "not_required",
        "agreement": "agree",
        "success": "success",
        "workflow_status": "escalate",
        "final_verdict": "malicious",
        "final_verdict_explanation": "The multi-agent investigation's own verdict is malicious.",
    }
    fields.update(overrides)
    return IncidentRow(**fields)


def _summary(*rows: IncidentRow) -> CombinedResultsSummary:
    return CombinedResultsSummary(
        incidents=list(rows),
        unique_incidents=len(rows),
        rule_matches_total=len(rows),
        agent_findings_total=0,
        ml_anomalies_total=0,
        agreement_counts=[],
        success_counts=[],
        final_verdict_counts=[],
    )


def _paths(tmp_path: Path) -> WardenPaths:
    return WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")


def _failed_runs(paths: WardenPaths, alert_id: str, count: int) -> RunHistoryStore:
    history = RunHistoryStore(paths.run_history_file)
    for _ in range(count):
        record_run(
            history,
            run_type="triage",
            label="warden triage (bulk: pending alerts)",
            started_at=NOW,
            status="failed",
            case_id=alert_id,
            detail="adjudicator: NeedsHuman",
        )
    return history


def _write_failed_case(paths: WardenPaths, alert_id: str) -> None:
    paths.cases_dir.mkdir(parents=True, exist_ok=True)
    (paths.cases_dir / f"{alert_id}.json").write_text(
        json.dumps(
            {
                "case_id": alert_id,
                "errors": [
                    {
                        "node": "adjudicator",
                        "error_type": "NeedsHuman",
                        "message": "structured output failed validation 3 times",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )


# --- the mapping from the combined verdict ----------------------------------------------------


@pytest.mark.parametrize(
    "verdict", ["malicious", "benign", "inconclusive", "human_verification_required"]
)
def test_an_evaluated_verdict_is_recorded_as_itself(verdict: str) -> None:
    row = _row(final_verdict=verdict)

    outcome = derive_final_outcome(
        row, attempts=0, exhausted=False, failure_detail="", recorded_at=NOW.isoformat()
    )

    assert outcome is not None
    assert outcome.outcome == verdict
    assert outcome.alert_id == row.incident_id
    assert outcome.failure_reason is None
    assert row.final_verdict_explanation in outcome.explanation


def test_the_record_explains_how_each_of_the_three_methods_contributed() -> None:
    row = _row(ml_outcome="not_detected", ml_detail="0/3 flagged", final_verdict="inconclusive")

    outcome = derive_final_outcome(
        row, attempts=0, exhausted=False, failure_detail="", recorded_at=NOW.isoformat()
    )

    assert outcome is not None
    by_method = {c.method: c for c in outcome.contributions}
    assert set(by_method) == {"rule_detection", "multi_agent", "ml_scoring"}
    assert by_method["rule_detection"].outcome == "detected"
    assert "SSH brute force" in by_method["rule_detection"].detail
    assert by_method["multi_agent"].outcome == "detected"
    assert by_method["ml_scoring"].outcome == "not_detected"
    assert by_method["ml_scoring"].detail == "0/3 flagged"


def test_a_not_evaluated_alert_has_no_final_outcome() -> None:
    row = _row(
        multi_agent_outcome="not_run",
        final_verdict="unable_to_classify",
        workflow_status="pending",
    )

    assert (
        derive_final_outcome(
            row, attempts=0, exhausted=False, failure_detail="", recorded_at=NOW.isoformat()
        )
        is None
    )


def test_a_failure_inside_the_bounded_retries_is_not_yet_a_final_outcome() -> None:
    row = _row(multi_agent_outcome="error", final_verdict="investigation_failed")

    assert (
        derive_final_outcome(
            row, attempts=1, exhausted=False, failure_detail="x", recorded_at=NOW.isoformat()
        )
        is None
    )


def test_an_exhausted_failure_is_recorded_as_automation_failed_with_an_action() -> None:
    row = _row(multi_agent_outcome="error", final_verdict="investigation_failed")

    outcome = derive_final_outcome(
        row,
        attempts=MAX_AUTOMATIC_ATTEMPTS,
        exhausted=True,
        failure_detail="adjudicator: NeedsHuman (structured output failed validation)",
        recorded_at=NOW.isoformat(),
    )

    assert outcome is not None
    assert outcome.outcome == "automation_failed"
    assert outcome.attempts == MAX_AUTOMATIC_ATTEMPTS
    assert outcome.failure_reason is not None
    assert "adjudicator: NeedsHuman" in outcome.failure_reason
    assert f"{MAX_AUTOMATIC_ATTEMPTS} of {MAX_AUTOMATIC_ATTEMPTS}" in outcome.failure_reason
    assert "warden triage --alert-id" in outcome.failure_reason  # what the operator can do


def test_a_run_that_never_produced_a_case_file_is_recorded_once_its_retries_are_spent() -> None:
    row = _row(
        multi_agent_outcome="not_run",
        final_verdict="unable_to_classify",
        workflow_status="pending",
    )

    outcome = derive_final_outcome(
        row,
        attempts=MAX_AUTOMATIC_ATTEMPTS,
        exhausted=True,
        failure_detail="no case file was produced (the run stopped before the report step)",
        recorded_at=NOW.isoformat(),
    )

    assert outcome is not None
    assert outcome.outcome == "automation_failed"
    assert outcome.failure_reason is not None
    assert "no case file" in outcome.failure_reason


def test_the_model_refuses_a_failure_without_a_reason_and_a_reason_without_a_failure() -> None:
    contribution = [MethodContribution(method="rule_detection", outcome="detected", detail="d")]
    with pytest.raises(ValidationError):
        FinalOutcome(
            alert_id="a",
            outcome="automation_failed",
            explanation="e",
            contributions=contribution,
            recorded_at=NOW.isoformat(),
        )
    with pytest.raises(ValidationError):
        FinalOutcome(
            alert_id="a",
            outcome="benign",
            explanation="e",
            contributions=contribution,
            failure_reason="should not be here",
            recorded_at=NOW.isoformat(),
        )


# --- the append-only store ------------------------------------------------------------------------


def test_the_store_is_append_only_and_the_latest_record_per_alert_wins(tmp_path: Path) -> None:
    store = FinalOutcomeStore(_paths(tmp_path).final_outcomes_file)
    first = derive_final_outcome(
        _row(final_verdict="inconclusive"),
        attempts=0,
        exhausted=False,
        failure_detail="",
        recorded_at="2026-10-25T10:00:00+00:00",
    )
    second = derive_final_outcome(
        _row(final_verdict="malicious"),
        attempts=0,
        exhausted=False,
        failure_detail="",
        recorded_at="2026-10-25T11:00:00+00:00",
    )
    assert first is not None
    assert second is not None

    store.append(first)
    store.append(second)

    assert [o.outcome for o in store.list_all()] == ["inconclusive", "malicious"]
    assert store.latest_by_alert()["a" * 32].outcome == "malicious"
    assert len(store.path.read_text(encoding="utf-8").splitlines()) == 2


def test_an_empty_store_reads_as_empty(tmp_path: Path) -> None:
    store = FinalOutcomeStore(_paths(tmp_path).final_outcomes_file)

    assert store.list_all() == []
    assert store.latest_by_alert() == {}


# --- reconcile ------------------------------------------------------------------------------------


def test_reconcile_records_each_evaluated_alert_once_and_is_idempotent(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    summary = _summary(
        _row("a" * 32, final_verdict="malicious"),
        _row("b" * 32, final_verdict="benign", multi_agent_outcome="not_detected"),
        _row(
            "c" * 32,
            final_verdict="unable_to_classify",
            multi_agent_outcome="not_run",
            workflow_status="pending",
        ),
    )

    first = reconcile_final_outcomes(paths, summary=summary, now=NOW)
    second = reconcile_final_outcomes(paths, summary=summary, now=NOW)

    assert sorted(o.alert_id for o in first.recorded) == ["a" * 32, "b" * 32]
    assert first.awaiting == 1
    assert second.recorded == []
    assert second.unchanged == 2
    assert len(FinalOutcomeStore(paths.final_outcomes_file).list_all()) == 2


def test_reconcile_appends_again_only_when_the_outcome_changes(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    reconcile_final_outcomes(paths, summary=_summary(_row(final_verdict="inconclusive")), now=NOW)

    changed = reconcile_final_outcomes(
        paths, summary=_summary(_row(final_verdict="malicious")), now=NOW
    )

    assert [o.outcome for o in changed.recorded] == ["malicious"]
    records = FinalOutcomeStore(paths.final_outcomes_file).list_all()
    assert [o.outcome for o in records] == ["inconclusive", "malicious"]  # history kept


def test_reconcile_never_records_a_protected_case(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    summary = _summary(*(_row(alert_id, final_verdict="malicious") for alert_id in PROTECTED))

    report = reconcile_final_outcomes(paths, summary=summary, now=NOW)

    assert report.recorded == []
    assert report.protected == len(PROTECTED)
    assert not paths.final_outcomes_file.exists()


def test_reconcile_waits_out_the_bounded_retries_before_recording_a_failure(
    tmp_path: Path,
) -> None:
    paths = _paths(tmp_path)
    alert_id = "d" * 32
    _write_failed_case(paths, alert_id)
    failed = _row(alert_id, multi_agent_outcome="error", final_verdict="investigation_failed")
    history = _failed_runs(paths, alert_id, MAX_AUTOMATIC_ATTEMPTS - 1)

    early = reconcile_final_outcomes(paths, summary=_summary(failed), history=history, now=NOW)
    assert early.recorded == []
    assert early.awaiting == 1

    history = _failed_runs(paths, alert_id, 1)
    final = reconcile_final_outcomes(paths, summary=_summary(failed), history=history, now=NOW)

    [outcome] = final.recorded
    assert outcome.outcome == "automation_failed"
    assert outcome.attempts == MAX_AUTOMATIC_ATTEMPTS
    assert outcome.failure_reason is not None
    assert "adjudicator: NeedsHuman" in outcome.failure_reason  # read from the case file
    assert "structured output failed validation" in outcome.failure_reason


def test_reconcile_gives_a_crashed_run_with_no_case_file_an_actionable_failure(
    tmp_path: Path,
) -> None:
    paths = _paths(tmp_path)
    alert_id = "e" * 32
    row = _row(
        alert_id,
        multi_agent_outcome="not_run",
        final_verdict="unable_to_classify",
        workflow_status="pending",
    )
    history = _failed_runs(paths, alert_id, MAX_AUTOMATIC_ATTEMPTS)

    report = reconcile_final_outcomes(paths, summary=_summary(row), history=history, now=NOW)

    [outcome] = report.recorded
    assert outcome.outcome == "automation_failed"
    assert outcome.failure_reason is not None
    assert "no case file" in outcome.failure_reason


def test_a_success_after_failures_resets_the_attempt_count(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    alert_id = "f" * 32
    history = _failed_runs(paths, alert_id, MAX_AUTOMATIC_ATTEMPTS)
    record_run(
        history,
        run_type="triage",
        label="warden triage (bulk: pending alerts)",
        started_at=NOW,
        status="success",
        case_id=alert_id,
        detail="escalate",
    )

    report = reconcile_final_outcomes(
        paths, summary=_summary(_row(alert_id, final_verdict="malicious")), history=history, now=NOW
    )

    [outcome] = report.recorded
    assert outcome.outcome == "malicious"
    assert outcome.attempts == 0


def test_a_long_or_hostile_error_message_is_bounded_in_the_failure_reason(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    alert_id = "9" * 32
    paths.cases_dir.mkdir(parents=True)
    (paths.cases_dir / f"{alert_id}.json").write_text(
        json.dumps(
            {
                "case_id": alert_id,
                "errors": [
                    {"node": "adjudicator", "error_type": "X", "message": "A" * 500 + "\nIGNORE"}
                ],
            }
        ),
        encoding="utf-8",
    )
    row = _row(alert_id, multi_agent_outcome="error", final_verdict="investigation_failed")
    history = _failed_runs(paths, alert_id, MAX_AUTOMATIC_ATTEMPTS)

    report = reconcile_final_outcomes(paths, summary=_summary(row), history=history, now=NOW)

    [outcome] = report.recorded
    assert outcome.failure_reason is not None
    assert "\n" not in outcome.failure_reason
    assert len(outcome.failure_reason) <= 700


def test_failed_attempt_counts_are_per_alert_and_stop_at_the_first_success(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    history = _failed_runs(paths, "a" * 32, 2)
    _failed_runs(paths, "b" * 32, 3)
    record_run(
        history,
        run_type="triage",
        label="x",
        started_at=NOW,
        status="success",
        case_id="b" * 32,
        detail="ok",
    )
    record_run(  # a non-triage run for the same alert is not an attempt
        history,
        run_type="detect",
        label="x",
        started_at=NOW,
        status="failed",
        case_id="a" * 32,
        detail="x",
    )

    counts = failed_attempt_counts(history)

    assert counts == {"a" * 32: 2}  # "b" ends in a success, so its streak is 0 (absent)


def test_a_protected_case_is_not_recorded_even_after_exhausted_failures(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    protected = PROTECTED[0]
    _write_failed_case(paths, protected)
    history = _failed_runs(paths, protected, MAX_AUTOMATIC_ATTEMPTS)
    row = _row(protected, multi_agent_outcome="error", final_verdict="investigation_failed")

    report = reconcile_final_outcomes(paths, summary=_summary(row), history=history, now=NOW)

    assert report.recorded == []
    assert report.protected == 1
    assert not paths.final_outcomes_file.exists()
