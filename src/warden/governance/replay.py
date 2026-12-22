"""Deterministic case replay: re-run a case in cassette ``replay`` mode and compare each node's
output hash against the ledger (ARCHITECTURE §11.3, FR-GOV-05, TASKS T8.4).

``graph.runner.replay`` does the actual re-run (against a throwaway checkpointer, so a mismatch
can never overwrite a case's real checkpointed history); this module's own job is the audit-side
question -- what did the original run record, what did the new run produce, and do they match,
step by step. Fails closed (CLAUDE.md rule 3): any exception from the re-run is reported as a
mismatch, never raised, so a broken replay cannot crash the CLI or the UI.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from warden.governance.audit_ledger import AuditLedger, LedgerEntry
from warden.graph import runner
from warden.paths import get_paths


class ReplayStep(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    index: int
    node: str
    match: bool
    recorded_output_sha256: str
    replayed_output_sha256: str | None = None


class ReplayReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str
    ok: bool
    steps: list[ReplayStep]
    error: str | None = None


def _recorded_steps(ledger: AuditLedger, case_id: str) -> list[LedgerEntry]:
    """The case's own first run, as node-kind ledger entries up to (and including) its first
    ``report``, or every node entry recorded so far if it never reached one (still paused at
    ``human_review``). Stops at the first ``report`` rather than taking every matching entry so
    that a case replayed more than once is still compared against its *original* run, not a
    mixture of that run and an earlier replay's own entries appended after it.
    """
    steps: list[LedgerEntry] = []
    for entry in ledger.read_all():
        if entry.case_id != case_id or entry.kind != "node":
            continue
        steps.append(entry)
        if entry.node == "report":
            break
    return steps


def _compare(recorded: list[LedgerEntry], replayed: list[LedgerEntry]) -> list[ReplayStep]:
    steps: list[ReplayStep] = []
    for index, entry in enumerate(recorded):
        counterpart = replayed[index] if index < len(replayed) else None
        recorded_hash = str(entry.data["output_sha256"])
        replayed_hash = str(counterpart.data["output_sha256"]) if counterpart is not None else None
        match = (
            counterpart is not None
            and counterpart.node == entry.node
            and replayed_hash == recorded_hash
        )
        steps.append(
            ReplayStep(
                index=index,
                node=entry.node,
                match=match,
                recorded_output_sha256=recorded_hash,
                replayed_output_sha256=replayed_hash,
            )
        )
    return steps


def replay_case(case_id: str) -> ReplayReport:
    """Re-run ``case_id`` and compare it, node by node, against its own ledger history.

    A replay that raises -- a cassette miss, a refused tool call, anything -- is reported as a
    mismatch rather than let crash the caller; whatever ledger entries the attempt did manage to
    append before failing are still compared step by step, so the report shows exactly how far it
    got.
    """
    paths = get_paths()
    ledger = AuditLedger(paths.ledger_file)
    recorded = _recorded_steps(ledger, case_id)
    if not recorded:
        return ReplayReport(
            case_id=case_id, ok=False, steps=[], error="no recorded run for this case"
        )
    before_seq = max((entry.seq for entry in ledger.read_all()), default=0)
    error: str | None = None
    try:
        runner.replay(case_id)
    except Exception as exc:  # a replay failure is reported to the caller, never raised
        error = f"{type(exc).__name__}: {exc}"
    replayed = [
        entry
        for entry in ledger.read_all()
        if entry.seq > before_seq and entry.case_id == case_id and entry.kind == "node"
    ]
    steps = _compare(recorded, replayed)
    ok = error is None and len(replayed) == len(recorded) and all(step.match for step in steps)
    return ReplayReport(case_id=case_id, ok=ok, steps=steps, error=error)
