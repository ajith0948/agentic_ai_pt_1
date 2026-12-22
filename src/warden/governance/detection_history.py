"""Persisted history of ``warden detect`` runs (WARDEN -- Complete the Three Core Detection
Methods, section 4): every rule's hits, errors and matched event ids from each detection pass, so
the Rule Detection dashboard page can show real counts by rule/category/severity/time without
re-running the rule engine on every page load.

Before this, ``detection.alert_builder.DetectionRun`` existed only in memory: ``cli.py``'s
``detect`` command printed it to the console and discarded it after writing alerts (see
``DetectionRun``'s own docstring, "before anything is written"). Nothing kept a rule's hit count,
nor whether it errored, past that one process's lifetime. This module is the durable record of
that same data, one JSON line per run -- exactly the ``RunHistoryStore``/``AuditLedger`` append-only
pattern, and deliberately separate from both: not the hash-chained ledger (this is rule-engine
output, not a triage pipeline action), and not ``RunHistoryStore`` (whose ``RunRecord`` has only a
one-line ``detail``/``output_tail``, not the structured per-rule hits/errors a dashboard needs to
chart by rule, category, severity and time).
"""

from __future__ import annotations

import secrets
import threading
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from warden.models.detection import RuleResult


class DetectionRunRecord(BaseModel):
    """Everything one ``warden detect`` pass produced, as it actually happened -- never a
    recomputed or guessed summary."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    started_at: str  # ISO 8601 UTC
    finished_at: str  # ISO 8601 UTC
    rule_results: list[RuleResult]
    total_hits: int = Field(ge=0)
    alerts_written: int = Field(ge=0)
    duplicate_hits_folded: int = Field(ge=0)


def new_detection_run_id() -> str:
    return secrets.token_hex(8)


class DetectionHistoryStore:
    """Append-only JSONL store at ``paths.detection_runs_file``. One process-wide lock serialises
    writers, the same pattern ``AuditLedger``/``RunHistoryStore`` use."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def append(self, record: DetectionRunRecord) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(record.model_dump_json() + "\n")
                handle.flush()

    def list_all(self) -> list[DetectionRunRecord]:
        """Every detection run, most recently finished first."""
        if not self.path.exists():
            return []
        records = [
            DetectionRunRecord.model_validate_json(line)
            for line in self.path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        return sorted(records, key=lambda r: r.finished_at, reverse=True)

    def latest(self) -> DetectionRunRecord | None:
        records = self.list_all()
        return records[0] if records else None


def record_detection_run(
    store: DetectionHistoryStore,
    *,
    started_at: datetime,
    rule_results: list[RuleResult],
    total_hits: int,
    alerts_written: int,
    duplicate_hits_folded: int,
) -> DetectionRunRecord:
    """Build and append one record. ``started_at`` is the caller's own clock reading from before
    the run began."""
    record = DetectionRunRecord(
        run_id=new_detection_run_id(),
        started_at=started_at.astimezone(UTC).isoformat(),
        finished_at=datetime.now(UTC).isoformat(),
        rule_results=rule_results,
        total_hits=total_hits,
        alerts_written=alerts_written,
        duplicate_hits_folded=duplicate_hits_folded,
    )
    store.append(record)
    return record
