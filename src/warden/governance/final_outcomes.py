"""Persisted final outcome of each processed alert (2026-10-25 "final completion" directive;
ARCHITECTURE §11.5).

``bulk_triage`` decides *when* an alert is processed and retried; ``ui/combined_view`` derives what
the three detection methods add up to *right now*. Neither leaves a durable answer to "what did
WARDEN conclude about this alert". This module does: an append-only JSONL record, one line each
time an alert's outcome changes, written by :func:`reconcile_final_outcomes` after every batch (and
once at the start of every worker tick, so a crash between a triage and its record is repaired on
restart). It is a *derived* record -- the case file, audit ledger and run history stay the sources
of truth and are never rewritten -- but it is what makes "no alert stays in limbo" checkable.

What gets recorded:

* an evaluated alert -> ``malicious`` / ``benign`` / ``inconclusive`` /
  ``human_verification_required``, exactly as the combined verdict resolves it, with how each of
  the three methods contributed;
* an alert whose automatic attempts are spent (``MAX_AUTOMATIC_ATTEMPTS`` consecutive failed
  "triage" run-history records -- the very count ``bulk_triage`` stops retrying at) ->
  ``automation_failed`` with an actionable reason read from the case file's own error list;
* nothing for an alert that is not evaluated yet or is still inside its bounded retries (it is
  *awaiting*, not finished), and nothing, ever, for a protected id.

Recording is idempotent: a new line is appended only when the (outcome, explanation, failure
reason) of an alert differ from its latest record, so reconciling twice, or after a restart, adds
nothing.
"""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Final

from warden.governance.bulk_triage import (
    MAX_AUTOMATIC_ATTEMPTS,
    excluded_reason,
    failed_attempt_counts,
)
from warden.governance.run_history import RunHistoryStore
from warden.models.final_outcome import (
    FinalOutcome,
    FinalOutcomeKind,
    MethodContribution,
    ReconcileReport,
)
from warden.paths import WardenPaths

if TYPE_CHECKING:
    from warden.ui.combined_view import CombinedResultsSummary, IncidentRow

# Hard bounds so an error message (which can echo untrusted log text) cannot bloat or smuggle
# structure into the record: one line, a fixed number of errors, a fixed length each.
_ERROR_MESSAGE_LIMIT: Final = 160
_ERRORS_SHOWN: Final = 3
_EXPLANATION_LIMIT: Final = 600
_DETAIL_LIMIT: Final = 400
_REASON_LIMIT: Final = 700

_NO_CASE_FILE: Final = "no case file was produced (the run stopped before the report step)"
_EVALUATED_VERDICTS: Final[frozenset[str]] = frozenset(
    {"malicious", "benign", "inconclusive", "human_verification_required"}
)


class FinalOutcomeStore:
    """Append-only JSONL store at ``paths.final_outcomes_file``. One lock serialises writers in
    this process, the same pattern ``RunHistoryStore`` uses."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def append(self, outcome: FinalOutcome) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(outcome.model_dump_json() + "\n")
                handle.flush()

    def list_all(self) -> list[FinalOutcome]:
        """Every record, oldest first (file order)."""
        if not self.path.exists():
            return []
        return [
            FinalOutcome.model_validate_json(line)
            for line in self.path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def latest_by_alert(self) -> dict[str, FinalOutcome]:
        return {outcome.alert_id: outcome for outcome in self.list_all()}


def _one_line(text: str, limit: int) -> str:
    """Whitespace (including newlines and control characters) collapsed to single spaces, then cut
    to ``limit`` characters."""
    collapsed = " ".join(text.split())
    return collapsed if len(collapsed) <= limit else collapsed[: limit - 3] + "..."


def failure_detail_from_case(paths: WardenPaths, alert_id: str) -> str:
    """Why the last attempt failed, in one bounded line, from the case file's own ``errors`` list
    (``reporter.py`` writes ``node``/``error_type``/``message`` for each). Never raises."""
    case_file = paths.cases_dir / f"{alert_id}.json"
    if not case_file.exists():
        return _NO_CASE_FILE
    try:
        data = json.loads(case_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "the case file exists but cannot be read"
    errors = data.get("errors") if isinstance(data, dict) else None
    if not isinstance(errors, list) or not errors:
        return "the case file records no error detail"
    parts: list[str] = []
    for error in errors[:_ERRORS_SHOWN]:
        if not isinstance(error, dict):
            continue
        node = _one_line(str(error.get("node", "unknown")), 40)
        error_type = _one_line(str(error.get("error_type", "unknown")), 60)
        message = _one_line(str(error.get("message", "")), _ERROR_MESSAGE_LIMIT)
        parts.append(f"{node}: {error_type}" + (f" ({message})" if message else ""))
    more = len(errors) - _ERRORS_SHOWN
    if more > 0:
        parts.append(f"and {more} more")
    return "; ".join(parts) if parts else "the case file records no error detail"


def _contributions(row: IncidentRow) -> list[MethodContribution]:
    rule_detail = f"{row.rule_title} ({row.rule_level or 'no severity level'}) on {row.host}"
    return [
        MethodContribution(
            method="rule_detection",
            outcome=row.rule_outcome,
            detail=_one_line(rule_detail, _DETAIL_LIMIT),
        ),
        MethodContribution(
            method="multi_agent",
            outcome=row.multi_agent_outcome,
            detail=_one_line(row.multi_agent_detail, _DETAIL_LIMIT),
        ),
        MethodContribution(
            method="ml_scoring",
            outcome=row.ml_outcome,
            detail=_one_line(row.ml_detail, _DETAIL_LIMIT),
        ),
    ]


def _failure_reason(alert_id: str, attempts: int, failure_detail: str) -> str:
    reason = (
        f"{attempts} of {MAX_AUTOMATIC_ATTEMPTS} automatic attempts failed. Last error: "
        f"{_one_line(failure_detail, 400)}. Fix the cause (check that the local Ollama service is "
        "running and has the configured models, and read this case's audit-ledger entries), then "
        f"re-run it with `warden triage --alert-id {alert_id}`."
    )
    return _one_line(reason, _REASON_LIMIT)


def automation_failure_summary(paths: WardenPaths, alert_id: str, attempts: int) -> str:
    """One bounded, actionable line saying why an alert's automation failed and what happens next:
    excluded (protected), retries spent (an operator must act), or a retry still coming. Shown by
    the dashboard for every failed alert, so a failure is never just a label."""
    detail = failure_detail_from_case(paths, alert_id)
    excluded = excluded_reason(alert_id)
    if excluded is not None:
        text = f"Excluded from automatic processing ({excluded}). Last recorded error: {detail}."
    elif attempts >= MAX_AUTOMATIC_ATTEMPTS:
        text = _failure_reason(alert_id, attempts, detail)
    elif attempts == 0:
        text = (
            f"Failed before automatic processing ran it: {detail}. Eligible for automatic retry "
            f"(attempt 1 of {MAX_AUTOMATIC_ATTEMPTS})."
        )
    else:
        text = (
            f"Attempt {attempts} of {MAX_AUTOMATIC_ATTEMPTS} failed: {detail}. It is retried "
            "automatically while processing is enabled."
        )
    return _one_line(text, _REASON_LIMIT)


def derive_final_outcome(
    row: IncidentRow,
    *,
    attempts: int,
    exhausted: bool,
    failure_detail: str,
    recorded_at: str,
) -> FinalOutcome | None:
    """The final outcome ``row`` resolves to, or ``None`` if it has none yet.

    Pure. An evaluated verdict is recorded as itself. A failure (an errored investigation, or an
    alert whose runs never produced a case file) becomes ``automation_failed`` only once
    ``exhausted`` -- before that a retry is still coming and the alert is merely *awaiting*. An
    alert nobody has evaluated has no outcome: it is never recorded as something it is not."""
    contributions = _contributions(row)
    if row.final_verdict in _EVALUATED_VERDICTS:
        kind: FinalOutcomeKind = row.final_verdict  # type: ignore[assignment]
        explanation = _one_line(
            f"{row.final_verdict_explanation} Investigation: {row.multi_agent_detail}",
            _EXPLANATION_LIMIT,
        )
        return FinalOutcome(
            alert_id=row.incident_id,
            outcome=kind,
            explanation=explanation,
            contributions=contributions,
            attempts=attempts,
            recorded_at=recorded_at,
        )
    if row.final_verdict in ("investigation_failed", "unable_to_classify") and exhausted:
        return FinalOutcome(
            alert_id=row.incident_id,
            outcome="automation_failed",
            explanation=_one_line(
                "Automatic processing failed on every bounded attempt, so no classification was "
                "reached. This is a processing failure, not a benign or malicious finding.",
                _EXPLANATION_LIMIT,
            ),
            contributions=contributions,
            attempts=attempts,
            failure_reason=_failure_reason(row.incident_id, attempts, failure_detail),
            recorded_at=recorded_at,
        )
    return None


def _fingerprint(outcome: FinalOutcome) -> tuple[str, str, str | None]:
    return outcome.outcome, outcome.explanation, outcome.failure_reason


def _compute_summary(paths: WardenPaths) -> CombinedResultsSummary:
    # Imported lazily: ``ui.combined_view`` is the one place the three methods are joined into a
    # verdict, and reusing it (rather than re-deriving) is what keeps the dashboard's counters and
    # this record reconcilable by construction.
    from warden.ui.combined_view import compute_combined_results

    return compute_combined_results(paths)


def reconcile_final_outcomes(
    paths: WardenPaths,
    *,
    summary: CombinedResultsSummary | None = None,
    history: RunHistoryStore | None = None,
    store: FinalOutcomeStore | None = None,
    now: datetime | None = None,
) -> ReconcileReport:
    """Append a record for every alert whose final outcome is new or has changed. Idempotent;
    never touches a case file, the ledger or the run history; skips every protected id."""
    resolved = summary if summary is not None else _compute_summary(paths)
    history_store = history if history is not None else RunHistoryStore(paths.run_history_file)
    outcomes = store if store is not None else FinalOutcomeStore(paths.final_outcomes_file)
    latest = outcomes.latest_by_alert()
    attempts_by_id = failed_attempt_counts(history_store)
    stamp = (now if now is not None else datetime.now(UTC)).isoformat()

    recorded: list[FinalOutcome] = []
    unchanged = protected = awaiting = 0
    for row in resolved.incidents:
        if excluded_reason(row.incident_id) is not None:
            protected += 1
            continue
        attempts = attempts_by_id.get(row.incident_id, 0)
        exhausted = attempts >= MAX_AUTOMATIC_ATTEMPTS
        detail = failure_detail_from_case(paths, row.incident_id) if exhausted else ""
        outcome = derive_final_outcome(
            row, attempts=attempts, exhausted=exhausted, failure_detail=detail, recorded_at=stamp
        )
        if outcome is None:
            awaiting += 1
            continue
        previous = latest.get(row.incident_id)
        if previous is not None and _fingerprint(previous) == _fingerprint(outcome):
            unchanged += 1
            continue
        outcomes.append(outcome)
        recorded.append(outcome)
    return ReconcileReport(
        recorded=recorded, unchanged=unchanged, protected=protected, awaiting=awaiting
    )
