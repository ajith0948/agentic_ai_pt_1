"""governance/bulk_triage.py: the "process pending alerts" operator action (WARDEN -- Final
Product Completion, section 6; retry-safety fix, 2026-10-24 directive). Covers eligibility (no
case file, or a case file recording failure; never a case currently in progress), idempotency (a
successful or paused case is never re-triaged, while a failed one is retried), per-alert error
isolation (one crash does not abort the batch), the human-review-pause path, and run-history
recording -- all against injected fake ``triage``/``is_in_progress`` callables, never the real
graph, so these tests add zero network calls and never touch real case data (``tmp_data_dir``
redirects ``WARDEN_DATA_DIR`` for every test)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from warden.governance.bulk_triage import (
    EXCLUDED_FROM_AUTO_RETRY,
    MAX_AUTOMATIC_ATTEMPTS,
    dry_run_report,
    excluded_reason,
    find_stale_checkpoints,
    pending_alert_ids,
    reconcile_stale_checkpoints,
    run_pending_alerts,
)
from warden.governance.run_history import RunHistoryStore
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.state import RunConfig
from warden.paths import get_paths


def _alert(alert_id: str) -> Alert:
    when = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
    return Alert(
        alert_id=alert_id,
        rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
        rule_title="SSH brute force",
        rule_level="medium",
        rule_tags=[],
        family="auth_brute_force",
        host="LabSZ",
        first_seen=when,
        last_seen=when,
        trigger_event_ids=[],
        context_event_ids=[],
    )


def _write_case(paths: Any, alert_id: str, *, errors: list[Any] | None = None) -> None:
    paths.cases_dir.mkdir(parents=True, exist_ok=True)
    (paths.cases_dir / f"{alert_id}.json").write_text(
        json.dumps({"case_id": alert_id, "errors": errors or []}), encoding="utf-8"
    )


def _never_in_progress(alert_id: str) -> bool:
    return False


class _Gate:
    def __init__(self, outcome: str) -> None:
        self.outcome = outcome


_RUN_CONFIG = RunConfig(config_name="test", cassette_mode="replay")


def test_pending_alert_ids_excludes_alerts_that_already_have_a_successful_case_file(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32), _alert("b" * 32)])
    _write_case(paths, "a" * 32)

    assert pending_alert_ids(paths, is_in_progress=_never_in_progress) == ["b" * 32]


def test_pending_alert_ids_includes_an_alert_whose_case_file_recorded_a_failure(
    tmp_data_dir: Path,
) -> None:
    """A case file's existence must not automatically mean processing succeeded: a case file
    carrying a non-empty ``errors`` list (exactly what ``reporter.py`` writes for a real failure)
    is pending again, so a transient outage does not permanently strand the alert."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32), _alert("b" * 32)])
    _write_case(paths, "a" * 32, errors=[{"node": "field_analyst", "error_type": "NeedsHuman"}])
    _write_case(paths, "b" * 32)  # "b" succeeded: no errors recorded

    assert pending_alert_ids(paths, is_in_progress=_never_in_progress) == ["a" * 32]


def test_pending_alert_ids_excludes_an_alert_currently_paused_for_human_review(
    tmp_data_dir: Path,
) -> None:
    """No case file does not mean untouched: ``human_review``'s interrupt leaves a case
    checkpointed but short of ``report``. Retriaging it would silently discard a pending human
    decision, so the injected ``is_in_progress`` check (production: wraps ``graph.runner.load``)
    excludes it, exactly like ``ui/components.py``'s own ``list_pending_approvals``/``triage_next``
    already do."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32), _alert("b" * 32)])

    assert pending_alert_ids(paths, is_in_progress=lambda aid: aid == "a" * 32) == ["b" * 32]


def test_run_pending_alerts_calls_triage_only_for_pending_alerts(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32), _alert("b" * 32)])
    _write_case(paths, "a" * 32)
    called: list[str] = []

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        called.append(alert_id)
        return {"gate": _Gate("auto_close"), "errors": []}

    report = run_pending_alerts(
        paths,
        _RUN_CONFIG,
        ["a" * 32, "b" * 32],
        triage=fake_triage,
        is_in_progress=_never_in_progress,
    )

    assert called == ["b" * 32]  # "a" already succeeded: never re-triaged
    assert report.attempted == 1
    assert report.skipped_already_processed == 1
    assert report.results[0].alert_id == "b" * 32
    assert report.results[0].status == "completed"


def test_calling_it_twice_never_re_triages_an_alert_the_first_call_already_succeeded(
    tmp_data_dir: Path,
) -> None:
    """Idempotency: a retry (or a second dashboard click) must not duplicate a successful result,
    because by the second call ``triage`` itself would have written a real, successful case file
    for "a"."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    calls = {"n": 0}

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        calls["n"] += 1
        _write_case(paths, alert_id)  # the real graph.runner.start writes the case file itself
        return {"gate": _Gate("auto_close"), "errors": []}

    first = run_pending_alerts(
        paths, _RUN_CONFIG, ["a" * 32], triage=fake_triage, is_in_progress=_never_in_progress
    )
    second = run_pending_alerts(
        paths, _RUN_CONFIG, ["a" * 32], triage=fake_triage, is_in_progress=_never_in_progress
    )

    assert calls["n"] == 1
    assert first.attempted == 1
    assert second.attempted == 0
    assert second.skipped_already_processed == 1


def test_a_failed_case_is_retried_and_stops_being_retried_once_it_succeeds(
    tmp_data_dir: Path,
) -> None:
    """The retry-safety fix's core guarantee: a failed attempt is retried on the next call (no
    permanently-stranded alert), but once an attempt succeeds, a further call never re-triages
    it (no duplicate work, no risk to a result someone may already be acting on)."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    calls = {"n": 0}

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] == 1:
            _write_case(paths, alert_id, errors=[{"node": "field_analyst"}])
            return {"gate": _Gate("needs_human"), "errors": [object()]}
        _write_case(paths, alert_id)
        return {"gate": _Gate("auto_close"), "errors": []}

    first = run_pending_alerts(
        paths, _RUN_CONFIG, ["a" * 32], triage=fake_triage, is_in_progress=_never_in_progress
    )
    second = run_pending_alerts(
        paths, _RUN_CONFIG, ["a" * 32], triage=fake_triage, is_in_progress=_never_in_progress
    )
    third = run_pending_alerts(
        paths, _RUN_CONFIG, ["a" * 32], triage=fake_triage, is_in_progress=_never_in_progress
    )

    assert calls["n"] == 2  # first call failed, second call (the retry) succeeded
    assert first.results[0].status == "failed"
    assert second.results[0].status == "completed"
    assert third.attempted == 0
    assert third.skipped_already_processed == 1


def test_run_pending_alerts_never_calls_triage_for_an_alert_currently_in_progress(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        raise AssertionError("must never be called for an in-progress case")

    report = run_pending_alerts(
        paths, _RUN_CONFIG, ["a" * 32], triage=fake_triage, is_in_progress=lambda aid: True
    )

    assert report.attempted == 0
    assert report.skipped_already_processed == 1


def test_one_alerts_crash_does_not_abort_the_batch_and_is_recorded_as_failed(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32), _alert("b" * 32)])

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        if alert_id == "a" * 32:
            raise RuntimeError("boom: tool server unreachable")
        return {"gate": _Gate("auto_close"), "errors": []}

    report = run_pending_alerts(
        paths,
        _RUN_CONFIG,
        ["a" * 32, "b" * 32],
        triage=fake_triage,
        is_in_progress=_never_in_progress,
    )

    by_id = {r.alert_id: r for r in report.results}
    assert by_id["a" * 32].status == "failed"
    assert "boom" in by_id["a" * 32].detail
    assert by_id["b" * 32].status == "completed"  # the crash never stopped the batch


def test_a_human_review_pause_is_reported_as_its_own_status_not_a_failure(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        return {"__interrupt__": True}

    report = run_pending_alerts(
        paths, _RUN_CONFIG, ["a" * 32], triage=fake_triage, is_in_progress=_never_in_progress
    )

    assert report.results[0].status == "paused_for_human_review"


def test_a_completed_run_with_node_errors_is_reported_as_failed(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        return {"gate": _Gate("needs_human"), "errors": [object()]}

    report = run_pending_alerts(
        paths, _RUN_CONFIG, ["a" * 32], triage=fake_triage, is_in_progress=_never_in_progress
    )

    assert report.results[0].status == "failed"


def test_every_processed_alert_is_recorded_in_run_history(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        return {"gate": _Gate("auto_close"), "errors": []}

    run_pending_alerts(
        paths, _RUN_CONFIG, ["a" * 32], triage=fake_triage, is_in_progress=_never_in_progress
    )

    records = RunHistoryStore(paths.run_history_file).list_all()
    assert len(records) == 1
    assert records[0].run_type == "triage"
    assert records[0].case_id == "a" * 32
    assert records[0].status == "success"


def test_default_is_in_progress_treats_a_checkpoint_with_no_report_path_as_in_progress(
    tmp_data_dir: Path, monkeypatch: Any
) -> None:
    """The production default (used when no ``is_in_progress`` is injected) wraps
    ``graph.runner.load``: checkpointed-but-no-``report_path`` is in progress, anything else
    (never started, or finished) is not."""
    from warden.governance.bulk_triage import _default_is_in_progress

    monkeypatch.setattr(
        "warden.graph.runner.load",
        lambda case_id: {"case_id": case_id} if case_id == "paused" else None,
    )

    assert _default_is_in_progress("paused") is True
    assert _default_is_in_progress("never-started") is False


# --- Task 3 (2026-10-24 directive): explicit, reasoned protection for named real case ids -------


def test_the_two_protected_cases_and_the_separately_named_case_are_all_excluded() -> None:
    """The exact three real case ids this directive's audit found error-bearing, and named for
    protection, must each carry an explicit reason -- never silently absent from the registry."""
    assert excluded_reason("b1cc948482384b34a472ff591430a9ea") is not None
    assert excluded_reason("3a7de7ef8b4ec4d697fef70e5dde26c4") is not None
    reason = excluded_reason("2057c408ae9059ccd25fa3fd63e1736f")
    assert reason is not None
    assert "separate authorization" in reason
    assert excluded_reason("da97993700218737a66103f4d45cbdeb") is None  # never flagged; not asked


def test_an_excluded_case_is_never_pending_even_though_its_case_file_recorded_a_failure(
    tmp_data_dir: Path,
) -> None:
    """The core guarantee: a failed case file alone makes an alert retry-eligible (see
    ``test_pending_alert_ids_includes_an_alert_whose_case_file_recorded_a_failure`` above) -- but
    an excluded id must stay excluded regardless, so protection can never be defeated by the very
    failure state that would otherwise make a case look like it needs retrying."""
    paths = get_paths()
    excluded_id = next(iter(EXCLUDED_FROM_AUTO_RETRY))
    EventStore(paths.warden_db).store_alerts([_alert(excluded_id), _alert("b" * 32)])
    _write_case(paths, excluded_id, errors=[{"node": "field_analyst", "error_type": "NeedsHuman"}])
    _write_case(paths, "b" * 32, errors=[{"node": "field_analyst", "error_type": "NeedsHuman"}])

    assert pending_alert_ids(paths, is_in_progress=_never_in_progress) == ["b" * 32]


def test_run_pending_alerts_never_calls_triage_for_an_excluded_case_even_if_requested_by_id(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    excluded_id = next(iter(EXCLUDED_FROM_AUTO_RETRY))
    EventStore(paths.warden_db).store_alerts([_alert(excluded_id)])
    _write_case(paths, excluded_id, errors=[{"node": "field_analyst"}])

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        raise AssertionError("must never be called for an excluded case")

    report = run_pending_alerts(
        paths, _RUN_CONFIG, [excluded_id], triage=fake_triage, is_in_progress=_never_in_progress
    )

    assert report.attempted == 0
    assert report.skipped_already_processed == 1


def test_dry_run_report_lists_every_alert_without_calling_triage(tmp_data_dir: Path) -> None:
    paths = get_paths()
    excluded_id = next(iter(EXCLUDED_FROM_AUTO_RETRY))
    EventStore(paths.warden_db).store_alerts(
        [_alert(excluded_id), _alert("a" * 32), _alert("b" * 32), _alert("c" * 32)]
    )
    _write_case(paths, excluded_id, errors=[{"node": "field_analyst"}])  # excluded, would retry
    _write_case(paths, "a" * 32, errors=[{"node": "field_analyst"}])  # genuinely eligible
    _write_case(paths, "b" * 32)  # already succeeded

    report = dry_run_report(paths, is_in_progress=lambda aid: aid == "c" * 32)

    by_id = {case.alert_id: case for case in report.cases}
    assert by_id[excluded_id].would_process is False
    assert "authorization" in by_id[excluded_id].reason or "review" in by_id[excluded_id].reason
    assert by_id["a" * 32].would_process is True
    assert "failure" in by_id["a" * 32].reason
    assert by_id["b" * 32].would_process is False
    assert by_id["c" * 32].would_process is False  # in progress, paused for human review
    assert set(report.eligible_ids) == {"a" * 32}


def test_dry_run_report_never_touches_a_case_file_or_calls_triage(tmp_data_dir: Path) -> None:
    """Isolated means isolated: this report must be safe to run against real data without risk,
    so it must never write anything and never invoke a triage callable at all."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    _write_case(paths, "a" * 32, errors=[{"node": "field_analyst"}])
    before = (paths.cases_dir / f"{'a' * 32}.json").read_bytes()

    dry_run_report(paths, is_in_progress=_never_in_progress)

    after = (paths.cases_dir / f"{'a' * 32}.json").read_bytes()
    assert before == after


# --- Attempt cap + watchdog (2026-10-25 "final productization" directive, item 1) ---------------


def test_a_case_that_fails_the_attempt_limit_becomes_automation_failed_and_stops_retrying(
    tmp_data_dir: Path,
) -> None:
    """A deterministic failure (same error every time, e.g. a real bug) must not be retried
    forever: after ``MAX_AUTOMATIC_ATTEMPTS`` consecutive failures, the case is no longer pending
    at all -- the terminal state this directive calls `automation_failed`."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    calls = {"n": 0}

    def always_fails(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        calls["n"] += 1
        _write_case(paths, alert_id, errors=[{"node": "adjudicator", "error_type": "NeedsHuman"}])
        return {"gate": _Gate("needs_human"), "errors": [object()]}

    for _ in range(MAX_AUTOMATIC_ATTEMPTS):
        run_pending_alerts(
            paths, _RUN_CONFIG, ["a" * 32], triage=always_fails, is_in_progress=_never_in_progress
        )
    final = run_pending_alerts(
        paths, _RUN_CONFIG, ["a" * 32], triage=always_fails, is_in_progress=_never_in_progress
    )

    assert calls["n"] == MAX_AUTOMATIC_ATTEMPTS  # the (MAX_AUTOMATIC_ATTEMPTS + 1)th never ran
    assert final.attempted == 0
    assert final.skipped_already_processed == 1
    assert "a" * 32 not in pending_alert_ids(paths, is_in_progress=_never_in_progress)


def test_a_case_whose_failures_never_produce_a_case_file_is_also_capped(
    tmp_data_dir: Path,
) -> None:
    """The same cap must apply when ``triage`` itself raises before ever writing a case file
    (e.g. the tool broker is unreachable on every attempt) -- not only when a case file records
    the failure, since the run-history attempt log is the same for both shapes."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    calls = {"n": 0}

    def always_crashes(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        calls["n"] += 1
        raise RuntimeError("tool broker unreachable")

    for _ in range(MAX_AUTOMATIC_ATTEMPTS):
        run_pending_alerts(
            paths,
            _RUN_CONFIG,
            ["a" * 32],
            triage=always_crashes,
            is_in_progress=_never_in_progress,
        )
    final = run_pending_alerts(
        paths, _RUN_CONFIG, ["a" * 32], triage=always_crashes, is_in_progress=_never_in_progress
    )

    assert calls["n"] == MAX_AUTOMATIC_ATTEMPTS
    assert final.attempted == 0


def test_a_recovered_case_resets_the_attempt_count(tmp_data_dir: Path) -> None:
    """One success breaks the consecutive-failure streak: a case that failed once, then
    succeeded, must not carry that one failure toward a later unrelated streak."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    calls = {"n": 0}

    def fail_then_succeed(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] == 1:
            _write_case(paths, alert_id, errors=[{"node": "adjudicator"}])
            return {"gate": _Gate("needs_human"), "errors": [object()]}
        _write_case(paths, alert_id)
        return {"gate": _Gate("auto_close"), "errors": []}

    run_pending_alerts(
        paths, _RUN_CONFIG, ["a" * 32], triage=fail_then_succeed, is_in_progress=_never_in_progress
    )
    run_pending_alerts(
        paths, _RUN_CONFIG, ["a" * 32], triage=fail_then_succeed, is_in_progress=_never_in_progress
    )

    assert calls["n"] == 2  # succeeded on the retry, well under the cap
    assert "a" * 32 not in pending_alert_ids(paths, is_in_progress=_never_in_progress)


class _ApprovalGate:
    def __init__(self, actions: list[str]) -> None:
        self.actions = actions


def test_find_stale_checkpoints_finds_an_orphaned_run_with_no_pending_approval(
    tmp_data_dir: Path, monkeypatch: Any
) -> None:
    """A checkpoint with no report and no gate/verdict/actions at all cannot be a genuine
    ``human_review`` pause (that always carries all three) -- it is an orphaned, crashed run."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    monkeypatch.setattr(
        "warden.graph.runner.load",
        lambda case_id: {"case_id": case_id} if case_id == "a" * 32 else None,
    )

    assert find_stale_checkpoints(paths) == ["a" * 32]


def test_find_stale_checkpoints_excludes_a_genuine_pending_approval(
    tmp_data_dir: Path, monkeypatch: Any
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    monkeypatch.setattr(
        "warden.graph.runner.load",
        lambda case_id: {
            "case_id": case_id,
            "gate": _ApprovalGate(["isolate_host"]),
            "verdict": object(),
        },
    )

    assert find_stale_checkpoints(paths) == []


def test_find_stale_checkpoints_excludes_a_case_that_already_has_a_report(
    tmp_data_dir: Path, monkeypatch: Any
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    monkeypatch.setattr(
        "warden.graph.runner.load",
        lambda case_id: {"case_id": case_id, "report_path": "x.json"},
    )

    assert find_stale_checkpoints(paths) == []


def test_reconcile_stale_checkpoints_resets_the_checkpoint_and_records_a_failed_attempt(
    tmp_data_dir: Path, monkeypatch: Any
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    monkeypatch.setattr(
        "warden.graph.runner.load",
        lambda case_id: {"case_id": case_id} if case_id == "a" * 32 else None,
    )
    reset_calls: list[str] = []
    monkeypatch.setattr("warden.graph.runner.reset_checkpoint", reset_calls.append)

    reconciled = reconcile_stale_checkpoints(paths)

    assert reconciled == ["a" * 32]
    assert reset_calls == ["a" * 32]
    records = RunHistoryStore(paths.run_history_file).list_all()
    assert len(records) == 1
    assert records[0].case_id == "a" * 32
    assert records[0].status == "failed"


def test_reconciling_a_stale_checkpoint_repeatedly_still_hits_the_attempt_cap(
    tmp_data_dir: Path, monkeypatch: Any
) -> None:
    """A worker that crashes on the same alert every tick, leaving an orphaned checkpoint each
    time, must still converge on `automation_failed` -- the watchdog's own failed-attempt
    recording feeds the same cap a case-file failure would."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    monkeypatch.setattr(
        "warden.graph.runner.load",
        lambda case_id: {"case_id": case_id} if case_id == "a" * 32 else None,
    )
    monkeypatch.setattr("warden.graph.runner.reset_checkpoint", lambda case_id: None)

    for _ in range(MAX_AUTOMATIC_ATTEMPTS):
        reconcile_stale_checkpoints(paths)

    assert "a" * 32 not in pending_alert_ids(paths, is_in_progress=_never_in_progress)
    would_process, reason = next(
        (c.would_process, c.reason)
        for c in dry_run_report(paths, is_in_progress=_never_in_progress).cases
        if c.alert_id == "a" * 32
    )
    assert would_process is False
    assert "automation_failed" in reason


def test_dry_run_report_agrees_with_pending_alert_ids_on_the_same_data(tmp_data_dir: Path) -> None:
    """The report and the real eligibility check must never disagree about the same alert --
    ``dry_run_report`` is built from the exact same ``_pending_reason`` logic, not a parallel
    reimplementation that could drift from it."""
    paths = get_paths()
    excluded_id = next(iter(EXCLUDED_FROM_AUTO_RETRY))
    EventStore(paths.warden_db).store_alerts(
        [_alert(excluded_id), _alert("a" * 32), _alert("b" * 32)]
    )
    _write_case(paths, excluded_id, errors=[{"node": "field_analyst"}])
    _write_case(paths, "a" * 32, errors=[{"node": "field_analyst"}])
    _write_case(paths, "b" * 32)

    report = dry_run_report(paths, is_in_progress=_never_in_progress)
    expected = set(pending_alert_ids(paths, is_in_progress=_never_in_progress))

    assert set(report.eligible_ids) == expected
