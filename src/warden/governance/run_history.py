"""Ad-hoc operational run history: every triage/ingest/detect/verification-center action an
operator triggers from the UI, persisted append-only and read back by the Experiments and
Verification Center pages (ARCHITECTURE §12).

Separate from the audit ledger (``governance/audit_ledger.py``) on purpose: the ledger is a
security-relevant, hash-chained record of what the triage pipeline itself did, case by case; this
is an operator-facing run log of what *action* was invoked, when, and with what result. There is no
tamper-evidence requirement here, so it carries none of the ledger's hash-chaining -- conflating
the two would make the ledger responsible for data it was never designed to protect.

One JSON line per completed run, written once: a run still in progress has nothing recorded yet,
and ``record_run``/``RunHistoryStore.append`` are called exactly once, after the run finishes, with
its full result -- there is no in-place update.
"""

from __future__ import annotations

import secrets
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

RunType = Literal[
    "triage",
    "data_ingest",
    "detect",
    "ledger_verify",
    "doctor_offline",
    "doctor_live",
    "test_suite",
    "lint",
    "typecheck",
    "bench_preview",
    "eval_run",
    "other",
]
RunStatus = Literal["success", "failed"]


class RunRecord(BaseModel):
    """One completed operational action, exactly as it happened -- never a guessed, partial
    result."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    run_type: RunType
    label: str
    started_at: str  # ISO 8601 UTC
    finished_at: str  # ISO 8601 UTC
    duration_s: float = Field(ge=0.0)
    status: RunStatus
    command: list[str] = Field(default_factory=list)  # the fixed argv run, [] for a direct call
    exit_code: int | None = None  # None for a direct call that raised instead of returning a code
    detail: str = ""  # one-line summary, e.g. "case a1b2c3...: escalate"
    output_tail: str = ""  # tail of captured stdout+stderr; the caller redacts secrets before this
    case_id: str | None = None
    extra: dict[str, str] = Field(default_factory=dict)


def new_run_id() -> str:
    return secrets.token_hex(8)


class RunHistoryStore:
    """Append-only JSONL store at ``paths.run_history_file``. One process-wide lock serialises
    writers, the same pattern ``AuditLedger`` uses (``governance/audit_ledger.py``)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def append(self, record: RunRecord) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(record.model_dump_json() + "\n")
                handle.flush()

    def list_all(self) -> list[RunRecord]:
        """Every run record, most recently finished first. Equal timestamps: last appended first."""
        if not self.path.exists():
            return []
        records = [
            RunRecord.model_validate_json(line)
            for line in self.path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        # ``reverse=True`` keeps the input order of ties, so the input is newest-append first.
        return sorted(reversed(records), key=lambda r: r.finished_at, reverse=True)

    def get(self, run_id: str) -> RunRecord | None:
        return next((record for record in self.list_all() if record.run_id == run_id), None)


def record_run(
    store: RunHistoryStore,
    *,
    run_type: RunType,
    label: str,
    started_at: datetime,
    status: RunStatus,
    command: list[str] | None = None,
    exit_code: int | None = None,
    detail: str = "",
    output_tail: str = "",
    case_id: str | None = None,
    extra: dict[str, str] | None = None,
) -> RunRecord:
    """Build and append one record. ``started_at`` is the caller's own clock reading from before
    the run began, so ``duration_s`` reflects real elapsed time, not a guess."""
    finished_at = datetime.now(UTC)
    record = RunRecord(
        run_id=new_run_id(),
        run_type=run_type,
        label=label,
        started_at=started_at.astimezone(UTC).isoformat(),
        finished_at=finished_at.isoformat(),
        duration_s=max(0.0, (finished_at - started_at.astimezone(UTC)).total_seconds()),
        status=status,
        command=command or [],
        exit_code=exit_code,
        detail=detail,
        output_tail=output_tail,
        case_id=case_id,
        extra=extra or {},
    )
    store.append(record)
    return record
