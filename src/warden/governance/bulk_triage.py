"""Bulk "process pending alerts" operator action (WARDEN -- Final Product Completion, section 6;
retry-safety fix, 2026-10-24 directive).

The rule engine (``cli.py``'s ``detect``) and the multi-agent investigation (``cli.py``'s
``triage``, ``graph.runner.start``) have always been separate steps: nothing in this project ever
ran the second one automatically for every alert the first one produced, which is the real reason
most alerts sit without a case file -- not a bug in either stage, just no orchestration connecting
them. This module is that connection: an explicit, operator-triggered action that calls
``graph.runner.start`` -- the exact function ``warden triage --alert-id`` already calls, never a
second implementation -- for every alert that is still *pending*.

**Eligibility, not mere file existence:** a case file's existence used to be the only signal this
module read, which conflated two different things it must tell apart:

- A case file can record a genuine *failure* (``report``'s own JSON carries the real
  ``state["errors"]`` list, written by ``needs_human -> report``'s unconditional edge -- any node
  error, including every provider in a role's chain failing, still produces a case file). Treating
  that file's mere existence as "already processed" meant a transient outage (the exact kind
  ``CLAUDE.md`` rule 3's fail-closed design expects to happen) could permanently strand an alert as
  "done," never retried even after the underlying issue was fixed. ``_case_failed`` reads that same
  ``errors`` list back out; an alert whose only case file is a failure is pending again.
- A case with *no* case file is not always untouched: ``human_review``'s ``interrupt()`` leaves a
  case checkpointed but short of ``report`` (``ui/components.py``'s ``list_pending_approvals`` and
  ``triage_next`` already use exactly this "checkpointed, no ``report_path``" signature to find
  these). Re-triaging one of these would silently discard a pending human decision, so
  ``is_in_progress`` (injected; production default wraps ``graph.runner.load``) excludes it instead
  of treating "no case file" as automatically pending.

An alert whose existing case file records success (or a legitimate human-review pause -- also a
case file, written after ``resume``) is never retried: this preserves every successful result
exactly as before. Retrying a genuinely failed case is now safe at the ``graph.runner.start`` layer
too (see that module's own ``reset_checkpoint``/``CaseAlreadyInProgress``) -- this module does not
need its own duplicate of that mechanism, only the eligibility check that decides when to call it
again.

One alert's exception never aborts the batch; it is recorded as that alert's own failure and the
loop continues to the next id. The audit ledger is append-only regardless (``AuditLedger``,
untouched by this module) and a retried case's report file is legitimately overwritten by its own
fresh run, the same way a manual "run triage again" already warns an operator it will
(``ui/components.py``'s ``_render_triage_again``).

``triage`` is injected (default ``graph.runner.start``) so tests can exercise this module's own
orchestration -- the eligibility/error-isolation/run-history logic -- with a lightweight fake,
without standing up the real graph, its stdio tool servers and an LLM cassette (none of which this
module imports at module level; ``is_in_progress``'s production default imports ``graph.runner``
lazily, inside the function body, for the same reason). Every call ``triage`` makes may reach the
configured LLM provider (ARCHITECTURE §5.4); the UI and CLI callers are responsible for getting the
operator's explicit, informed authorization before invoking it (CLAUDE.md rule 4's "no
paid/external provider calls" boundary is enforced by keeping provider keys out of ``.env``, never
by this module, which has no way to know whether a given ``run_config.cassette_mode`` will go live
for a given case).
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict

from warden.governance.run_history import RunHistoryStore, record_run
from warden.ingest.event_store import EventStore
from warden.models.state import RunConfig
from warden.paths import WardenPaths

TriageFn = Callable[[str, RunConfig], dict[str, Any]]
InProgressFn = Callable[[str], bool]

PendingAlertStatus = Literal["completed", "paused_for_human_review", "failed"]

# Pending the user's own, separate review/authorization (2026-10-24 directive, Task 3): these real
# case ids are never automatically retried, regardless of what `_case_failed` would otherwise say,
# until a human explicitly re-authorizes each one by name. "Excluded" is not a claim that the
# underlying investigation was wrong -- only that an automatic retry has not been authorized for
# it. Two of the three error-bearing cases found in the 2026-10-24 audit are protected here as a
# pair (no stated reason to treat them differently from each other); the third,
# `2057c408ae9059ccd25fa3fd63e1736f`, is excluded separately because the directive named it
# individually and by its own id, distinct from "the two protected cases" -- if that reading is
# wrong, excluding all three is still safe (strictly more conservative, never less), so this
# grouping was chosen to make under-protection impossible rather than to guess the one intended
# split exactly right.
EXCLUDED_FROM_AUTO_RETRY: Final[dict[str, str]] = {
    "b1cc948482384b34a472ff591430a9ea": (
        "protected case -- excluded from automatic retry pending operator review"
    ),
    "3a7de7ef8b4ec4d697fef70e5dde26c4": (
        "protected case -- excluded from automatic retry pending operator review"
    ),
    "2057c408ae9059ccd25fa3fd63e1736f": (
        "explicitly excluded pending the user's separate authorization (2026-10-24 directive)"
    ),
}


def excluded_reason(alert_id: str) -> str | None:
    """Why ``alert_id`` is excluded from automatic retry, or ``None`` if it is not excluded."""
    return EXCLUDED_FROM_AUTO_RETRY.get(alert_id)


class PendingAlertResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    status: PendingAlertStatus
    detail: str


class BulkTriageReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    attempted: int  # how many of the requested ids were pending (_is_pending) and were triaged
    skipped_already_processed: int  # requested ids not pending: already succeeded, or in progress
    results: list[PendingAlertResult]


def _case_file(paths: WardenPaths, alert_id: str) -> Path:
    return paths.cases_dir / f"{alert_id}.json"


def _case_failed(paths: WardenPaths, alert_id: str) -> bool:
    """True if ``alert_id``'s existing case file records a processing failure (a non-empty
    ``errors`` list -- the same field ``reporter.py``'s ``_summary`` writes and this module's own
    ``run_pending_alerts`` already reads to classify a just-finished run). An unreadable or
    unparsable case file is treated as NOT failed (never auto-retried): something wrote a case
    file this module cannot make sense of, which is for a human to look at, not for this module to
    guess about and silently overwrite."""
    try:
        data = json.loads(_case_file(paths, alert_id).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return bool(data.get("errors"))


def _default_is_in_progress(alert_id: str) -> bool:
    """A case is "in progress" if it is checkpointed but has not reached ``report`` yet -- paused
    at ``human_review``, awaiting a human decision. Imports ``graph.runner`` lazily so this
    module's own import list stays free of the real graph/stdio-broker/LLM stack (see module
    docstring)."""
    from warden.graph import runner

    state = runner.load(alert_id)
    return state is not None and "report_path" not in state


# Automatic-processing attempt cap (2026-10-25 "final productization" directive, item 1: "avoid
# endlessly retrying deterministic model or evidence-validation failures"). A deterministic
# failure (e.g. the same schema-validation error at temperature 0) reproduces identically on
# every retry, so letting `_case_failed` make a case eligible forever -- as it did before this
# directive -- means an alert that hit one real bug would be re-attempted on every single
# automatic tick, forever, never reaching a recorded terminal state. `_consecutive_failures`
# counts back from the newest "triage" run-history record for this alert (`RunHistoryStore` is
# already the append-only, per-case attempt log every `run_pending_alerts` call writes to; this
# reuses it rather than inventing a second, parallel attempt-count store), stopping at the first
# non-failure -- so a fixed root cause followed by one successful retry resets the count to 0
# rather than permanently capping a case that has since recovered.
MAX_AUTOMATIC_ATTEMPTS: Final[int] = 3


def _consecutive_failures(history: RunHistoryStore, alert_id: str) -> int:
    count = 0
    for record in history.list_all():  # most-recently-finished first
        if record.case_id != alert_id or record.run_type != "triage":
            continue
        if record.status != "failed":
            break
        count += 1
    return count


def failed_attempt_counts(history: RunHistoryStore) -> dict[str, int]:
    """Consecutive failed automatic attempts per alert, in one pass over the run history -- the same
    rule ``_consecutive_failures`` applies to a single alert (newest "triage" record first, counted
    until the first non-failure). ``final_outcomes`` and the dashboard read this so a terminal
    ``automation_failed`` is shown and recorded exactly when this module stops retrying an alert --
    never earlier (a retry is still coming) and never by a second, drifting count."""
    counts: dict[str, int] = {}
    settled: set[str] = set()
    for record in history.list_all():  # most-recently-finished first
        case_id = record.case_id
        if record.run_type != "triage" or case_id is None or case_id in settled:
            continue
        if record.status != "failed":
            settled.add(case_id)
            continue
        counts[case_id] = counts.get(case_id, 0) + 1
    return counts


def _pending_reason(
    paths: WardenPaths, alert_id: str, is_in_progress: InProgressFn, history: RunHistoryStore
) -> tuple[bool, str]:
    """Single source of truth for "would this alert be (re)triaged right now, and why" --
    ``_is_pending`` and ``dry_run_report`` both read this, so a dry-run report produced before a
    real batch call can never disagree with what that call would actually do. An excluded id
    (``EXCLUDED_FROM_AUTO_RETRY``) is checked first and wins over every other signal, including a
    failed case file: protection must not depend on *why* a case looks eligible."""
    excluded = excluded_reason(alert_id)
    if excluded is not None:
        return False, excluded
    if _case_file(paths, alert_id).exists():
        if _case_failed(paths, alert_id):
            attempts = _consecutive_failures(history, alert_id)
            if attempts >= MAX_AUTOMATIC_ATTEMPTS:
                return False, (
                    f"automation_failed: {attempts} consecutive automatic attempts failed "
                    f"(limit {MAX_AUTOMATIC_ATTEMPTS}); needs an operator to investigate the "
                    "root cause, or an explicit manual retry"
                )
            return True, (
                "existing case file records a failure (non-empty errors); eligible for retry "
                f"(attempt {attempts + 1} of {MAX_AUTOMATIC_ATTEMPTS})"
            )
        return False, "existing case file already records a result; not retried"
    if is_in_progress(alert_id):
        return False, "checkpointed, paused for human review; use `resume`, not a retry"
    # No case file and not checkpointed: ordinarily "never triaged", but a worker process that
    # crashes before `report` (see `find_stale_checkpoints`) leaves exactly this same shape behind
    # after its checkpoint is reset -- so the same cap must apply here too, reading the same
    # run-history attempt log, or a crash loop with no case file would retry forever uncapped.
    attempts = _consecutive_failures(history, alert_id)
    if attempts >= MAX_AUTOMATIC_ATTEMPTS:
        return False, (
            f"automation_failed: {attempts} consecutive automatic attempts failed (limit "
            f"{MAX_AUTOMATIC_ATTEMPTS}); no case file was ever produced (likely a crash before "
            "`report`) -- needs an operator to investigate"
        )
    if attempts:
        return True, (
            f"no case file yet; retrying after {attempts} prior attempt(s) (attempt "
            f"{attempts + 1} of {MAX_AUTOMATIC_ATTEMPTS})"
        )
    return True, "no case file yet; never triaged"


def _is_pending(
    paths: WardenPaths, alert_id: str, is_in_progress: InProgressFn, history: RunHistoryStore
) -> bool:
    pending, _reason = _pending_reason(paths, alert_id, is_in_progress, history)
    return pending


class DryRunCase(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    would_process: bool
    reason: str


class DryRunReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    cases: list[DryRunCase]  # oldest alert first, same order pending_alert_ids uses

    @property
    def eligible_ids(self) -> list[str]:
        return [case.alert_id for case in self.cases if case.would_process]


def dry_run_report(
    paths: WardenPaths,
    *,
    is_in_progress: InProgressFn = _default_is_in_progress,
    history: RunHistoryStore | None = None,
) -> DryRunReport:
    """Every real alert this module knows about, and whether ``run_pending_alerts`` would
    actually triage it right now -- read-only, never calls ``triage`` and never touches a case
    file or the checkpoint store (2026-10-24 directive, Task 3: "an isolated dry-run report that
    lists which cases would be processed without executing them"). Built from the exact same
    ``_pending_reason`` logic ``_is_pending`` uses, so this report and a real
    ``run_pending_alerts`` call can never disagree about the same alert -- including an excluded
    id, which is always listed with its reason, never silently dropped from the report.
    """
    history_store = history if history is not None else RunHistoryStore(paths.run_history_file)
    store = EventStore(paths.warden_db)
    alerts = sorted(store.load_alerts(), key=lambda a: a.first_seen)
    cases: list[DryRunCase] = []
    for alert in alerts:
        would_process, reason = _pending_reason(
            paths, alert.alert_id, is_in_progress, history_store
        )
        cases.append(
            DryRunCase(alert_id=alert.alert_id, would_process=would_process, reason=reason)
        )
    return DryRunReport(cases=cases)


def pending_alert_ids(
    paths: WardenPaths,
    *,
    is_in_progress: InProgressFn = _default_is_in_progress,
    history: RunHistoryStore | None = None,
) -> list[str]:
    """Every alert that is safe to triage right now, oldest first -- so a partial batch (the
    operator stops it, or a ``limit`` caps it) processes the longest-waiting alerts first. Pending
    means: no case file yet and not currently checkpointed mid-investigation (paused for a human
    decision), OR a case file that itself records a failure (``_case_failed``) -- in either case,
    only while the per-alert attempt cap (``MAX_AUTOMATIC_ATTEMPTS``) is not yet exhausted. A case
    file recording success, or a legitimate human-review pause, is never pending again -- that is
    what preserves a successful result from being silently re-run."""
    history_store = history if history is not None else RunHistoryStore(paths.run_history_file)
    store = EventStore(paths.warden_db)
    alerts = sorted(store.load_alerts(), key=lambda a: a.first_seen)
    return [
        a.alert_id for a in alerts if _is_pending(paths, a.alert_id, is_in_progress, history_store)
    ]


def find_stale_checkpoints(paths: WardenPaths) -> list[str]:
    """Alerts checkpointed with no report and no genuine pending-approval shape (2026-10-25
    "final productization" directive, item 1's watchdog): an orphaned run left behind by a worker
    process that crashed mid-investigation, never a real ``human_review`` pause. A genuine pause
    always carries a ``gate``/``verdict`` with at least one recommended action to approve
    (``human_review``'s own ``interrupt({"case_id", "actions", "gate"})`` payload), and
    ``needs_human`` always continues straight through to ``report`` in the same run -- the same
    invariant ``ui/components.py::list_pending_approvals`` already relies on to find genuine
    pauses, so nothing else can leave a case checkpointed-but-unreported like this."""
    from warden.graph import runner

    store = EventStore(paths.warden_db)
    stale: list[str] = []
    for alert in store.load_alerts():
        if _case_file(paths, alert.alert_id).exists():
            continue
        state = runner.load(alert.alert_id)
        if state is None or "report_path" in state:
            continue
        gate = state.get("gate")
        verdict = state.get("verdict")
        if gate is not None and verdict is not None and gate.actions:
            continue  # a genuine pending approval -- not stale
        stale.append(alert.alert_id)
    return stale


def reconcile_stale_checkpoints(
    paths: WardenPaths, *, history: RunHistoryStore | None = None
) -> list[str]:
    """Reset every stale checkpoint ``find_stale_checkpoints`` finds and record one "failed"
    run-history entry each, feeding the same attempt cap ``_pending_reason`` already enforces --
    so a worker that keeps crashing on the same alert still converges on a recorded
    ``automation_failed`` state rather than resetting and re-attempting it forever. Returns the
    reconciled alert ids, oldest-eligible-next (the caller decides whether to immediately retry
    them). Never touches a case with a real case file or a genuine pending approval
    (``find_stale_checkpoints``'s own filter)."""
    from warden.graph.runner import reset_checkpoint

    history_store = history if history is not None else RunHistoryStore(paths.run_history_file)
    reconciled: list[str] = []
    for alert_id in find_stale_checkpoints(paths):
        reset_checkpoint(alert_id)
        record_run(
            history_store,
            run_type="triage",
            label="warden worker (watchdog: stale checkpoint reconciled)",
            started_at=datetime.now(UTC),
            status="failed",
            case_id=alert_id,
            detail="orphaned checkpoint reset (no report, no pending approval found) -- requeued",
        )
        reconciled.append(alert_id)
    return reconciled


def run_pending_alerts(
    paths: WardenPaths,
    run_config: RunConfig,
    alert_ids: Sequence[str],
    *,
    triage: TriageFn,
    history: RunHistoryStore | None = None,
    is_in_progress: InProgressFn = _default_is_in_progress,
) -> BulkTriageReport:
    """Triage every id in ``alert_ids`` that is still pending (``_is_pending``), via ``triage``.
    Re-checks each id immediately before calling ``triage`` (not just once up front, via
    ``pending_alert_ids``), so a duplicate id in the same call, or a case written by a concurrent
    process mid-batch, still triages at most once.
    """
    history_store = history if history is not None else RunHistoryStore(paths.run_history_file)
    results: list[PendingAlertResult] = []
    skipped = 0

    for alert_id in alert_ids:
        if not _is_pending(paths, alert_id, is_in_progress, history_store):
            skipped += 1
            continue
        started = datetime.now(UTC)
        try:
            state = triage(alert_id, run_config)
        except Exception as exc:  # one alert's crash must not abort the rest of the batch
            detail = str(exc)[:500]
            record_run(
                history_store,
                run_type="triage",
                label="warden triage (bulk: pending alerts)",
                started_at=started,
                status="failed",
                case_id=alert_id,
                detail=detail,
            )
            results.append(PendingAlertResult(alert_id=alert_id, status="failed", detail=detail))
            continue

        if "__interrupt__" in state:
            detail = "paused for human review"
            record_run(
                history_store,
                run_type="triage",
                label="warden triage (bulk: pending alerts)",
                started_at=started,
                status="success",
                case_id=alert_id,
                detail=detail,
            )
            results.append(
                PendingAlertResult(
                    alert_id=alert_id, status="paused_for_human_review", detail=detail
                )
            )
            continue

        gate = state.get("gate")
        outcome = gate.outcome if gate is not None else "no decision"
        errors = state.get("errors") or []
        status: PendingAlertStatus = "failed" if errors else "completed"
        detail = outcome if not errors else f"{outcome}; {len(errors)} error(s)"
        record_run(
            history_store,
            run_type="triage",
            label="warden triage (bulk: pending alerts)",
            started_at=started,
            status="success" if status == "completed" else "failed",
            case_id=alert_id,
            detail=detail,
        )
        results.append(PendingAlertResult(alert_id=alert_id, status=status, detail=detail))

    return BulkTriageReport(
        attempted=len(results), skipped_already_processed=skipped, results=results
    )
