"""Human-vs-AI case review records (ARCHITECTURE §12).

A human reviewer's second opinion on one already-triaged case: the AI's verdict is snapshotted
immutably alongside the human's decision, so this record never has to be reconciled against a case
file that might change later. Distinct from two other, easily-confused mechanisms already in this
project:

- **Approvals** (``governance/approvals.py``) sign off on a proposed *response action* for a case
  still awaiting one -- a yes/no on "do this," not a second opinion on the verdict itself.
- **Benchmark manual labels** (``eval/labeling.py``, the reviewer CSVs under ``data/bench/``) are
  ground-truth labels for building WARDEN-Bench, assigned independently of any one triage run.

A human review here is never auto-promoted into either of those -- ``suitable_for_benchmark`` is
recorded as this reviewer's own opinion, not an action this module takes.
"""

from __future__ import annotations

import secrets
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

ReviewVerdict = Literal["malicious", "suspicious", "benign"]


class HumanReviewRecord(BaseModel):
    """One reviewer's decision on one case, with the AI verdict it was compared against frozen in
    at review time -- the AI's own historical output stays immutable even if the case file is later
    overwritten by a re-triage."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    review_id: str
    case_id: str
    created_at: str  # ISO 8601 UTC
    reviewer_id: str
    ai_verdict: ReviewVerdict | None  # None if the case never reached a verdict (e.g. needs_human)
    ai_severity: str | None
    ai_confidence: float | None
    ai_gate_outcome: str
    human_decision: ReviewVerdict
    reviewer_notes: str = ""
    disagreement: bool
    suitable_for_benchmark: bool = False


def new_review_id() -> str:
    return secrets.token_hex(8)


class HumanReviewStore:
    """Append-only JSONL store at ``paths.human_review_file``, the same convention as
    ``governance/run_history.py``'s ``RunHistoryStore``. A review is never edited once written --
    a reviewer who changes their mind submits a new record, so the full history stays visible."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def append(self, record: HumanReviewRecord) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(record.model_dump_json() + "\n")
                handle.flush()

    def list_all(self) -> list[HumanReviewRecord]:
        """Every review, most recent first."""
        if not self.path.exists():
            return []
        records = [
            HumanReviewRecord.model_validate_json(line)
            for line in self.path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        return sorted(records, key=lambda r: r.created_at, reverse=True)

    def list_for_case(self, case_id: str) -> list[HumanReviewRecord]:
        return [record for record in self.list_all() if record.case_id == case_id]


def record_review(
    store: HumanReviewStore,
    *,
    case_id: str,
    reviewer_id: str,
    ai_verdict: ReviewVerdict | None,
    ai_severity: str | None,
    ai_confidence: float | None,
    ai_gate_outcome: str,
    human_decision: ReviewVerdict,
    reviewer_notes: str = "",
    suitable_for_benchmark: bool = False,
) -> HumanReviewRecord:
    record = HumanReviewRecord(
        review_id=new_review_id(),
        case_id=case_id,
        created_at=datetime.now(UTC).isoformat(),
        reviewer_id=reviewer_id,
        ai_verdict=ai_verdict,
        ai_severity=ai_severity,
        ai_confidence=ai_confidence,
        ai_gate_outcome=ai_gate_outcome,
        human_decision=human_decision,
        reviewer_notes=reviewer_notes,
        disagreement=human_decision != ai_verdict,
        suitable_for_benchmark=suitable_for_benchmark,
    )
    store.append(record)
    return record
