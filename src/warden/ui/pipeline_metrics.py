"""Detection-loss / pipeline-efficiency metrics (ARCHITECTURE §12): where the system loses
records, detections or time, and how fast it runs where that is actually measurable.

Reads the event store, case files, audit ledger and run history directly -- the same low-level
sources ``ui/components.py`` reads -- rather than importing ``components`` itself, so this module
has no dependency on it (``components.py`` imports this module, never the reverse).

Every stage count is real or explicitly marked unmeasured; nothing here is estimated or invented
(CLAUDE.md rule 3's "fail closed," extended to metrics: an unmeasured quantity is reported as
unmeasured, never guessed as zero or interpolated).
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from warden.eval.metrics import cost_metrics, latency_metrics
from warden.governance.audit_ledger import AuditLedger
from warden.governance.run_history import RunHistoryStore
from warden.ingest.event_store import EventStore
from warden.models.metrics import CostMetrics, LatencyMetrics
from warden.paths import WardenPaths


class PipelineStage(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    count: int | None  # None if this stage is not currently measured anywhere
    note: str = ""


class PipelineFunnelStats(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    stages: list[PipelineStage]
    latency: LatencyMetrics
    cost: CostMetrics
    case_latencies_s: list[tuple[str, float]]  # (case_id, seconds), most recent data available
    latest_ingest_detail: str | None


def _case_outcomes(cases_dir: Path) -> tuple[list[str], int]:
    """(outcomes, unreadable_count) for every case file -- a file this code cannot parse
    contributes to ``unreadable_count``, never to a guessed outcome bucket."""
    if not cases_dir.exists():
        return [], 0
    outcomes: list[str] = []
    unreadable = 0
    for case_file in cases_dir.glob("*.json"):
        try:
            raw = json.loads(case_file.read_text(encoding="utf-8"))
            gate = raw.get("gate") if isinstance(raw, dict) else None
            outcome = gate.get("outcome") if isinstance(gate, dict) else None
        except (OSError, json.JSONDecodeError, AttributeError):
            outcome = None
        if outcome is None:
            unreadable += 1
        else:
            outcomes.append(str(outcome))
    return outcomes, unreadable


def _case_ledger_metrics(
    ledger: AuditLedger,
) -> tuple[dict[str, float], dict[str, tuple[int, int]]]:
    """Per-case (first-to-last-node-entry latency seconds) and (llm calls, tokens), from the real
    ledger -- the same entries ``warden ledger verify`` already checks for integrity."""
    entries = ledger.read_all()
    by_case_nodes: dict[str, list[datetime]] = {}
    by_case_llm: dict[str, tuple[int, int]] = {}
    for entry in entries:
        ts = datetime.fromisoformat(entry.ts)
        if entry.kind == "node":
            by_case_nodes.setdefault(entry.case_id, []).append(ts)
        elif entry.kind == "llm_call":
            calls, tokens = by_case_llm.get(entry.case_id, (0, 0))
            by_case_llm[entry.case_id] = (calls + 1, tokens + int(entry.data.get("tokens", 0)))
    latencies = {
        case_id: (max(times) - min(times)).total_seconds()
        for case_id, times in by_case_nodes.items()
        if len(times) >= 2
    }
    return latencies, by_case_llm


def compute_pipeline_funnel(paths: WardenPaths) -> PipelineFunnelStats:
    store = EventStore(paths.warden_db)
    alerts = store.load_alerts()
    outcomes, unreadable_cases = _case_outcomes(paths.cases_dir)
    total_cases = len(outcomes) + unreadable_cases
    needs_human = sum(1 for outcome in outcomes if outcome == "needs_human")
    final_disposition = sum(1 for outcome in outcomes if outcome != "needs_human")

    history = RunHistoryStore(paths.run_history_file)
    ingest_runs = [r for r in history.list_all() if r.run_type == "data_ingest"]
    latest_ingest = ingest_runs[0] if ingest_runs else None
    ingested_count: int | None = None
    if latest_ingest is not None and "stored" in latest_ingest.extra:
        try:
            ingested_count = int(latest_ingest.extra["stored"])
        except ValueError:
            ingested_count = None

    ledger = AuditLedger(paths.ledger_file)
    case_latencies, case_llm = _case_ledger_metrics(ledger)

    stages = [
        PipelineStage(
            name="Events ingested, latest run through this UI",
            count=ingested_count,
            note=(
                latest_ingest.detail
                if latest_ingest is not None
                else "not measured yet -- run Data Ingest from the Verification Center "
                "(or `warden data ingest`) to populate this stage"
            ),
        ),
        PipelineStage(
            name="Events normalized & stored",
            count=store.count(),
            note="EventStore row count -- every event currently on disk, every source combined.",
        ),
        PipelineStage(
            name="Alerts generated",
            count=len(alerts),
            note="Rows in the alerts table (`warden detect`'s output).",
        ),
        PipelineStage(
            name="Cases investigated",
            count=total_cases,
            note=(
                f"{unreadable_cases} case file(s) could not be parsed for an outcome"
                if unreadable_cases
                else "Every alert that has a case file on disk."
            ),
        ),
        PipelineStage(
            name="Cases reaching a final disposition",
            count=final_disposition,
            note="auto_close / escalate / request_approval / auto_execute -- not needs_human.",
        ),
        PipelineStage(
            name="Cases requiring human review",
            count=needs_human,
            note="gate.outcome == needs_human (includes cases that errored before a verdict).",
        ),
    ]

    latency = latency_metrics(list(case_latencies.values()))
    calls = [calls for calls, _tokens in case_llm.values()]
    tokens = [tokens for _calls, tokens in case_llm.values()]
    cost = cost_metrics(calls, tokens)

    return PipelineFunnelStats(
        stages=stages,
        latency=latency,
        cost=cost,
        case_latencies_s=sorted(case_latencies.items()),
        latest_ingest_detail=latest_ingest.detail if latest_ingest is not None else None,
    )
