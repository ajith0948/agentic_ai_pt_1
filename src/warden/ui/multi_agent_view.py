"""Multi-Agent Investigation page (WARDEN -- Complete the Three Core Detection Methods, section
8.B): real per-agent execution status, tool-call tallies, evidence counts and outcomes from every
case's own persisted investigation record -- or, for a case triaged before that record existed,
the same thing rebuilt live from its real ledger history (``governance/outcomes.py``'s own
contract: nothing here is a second, parallel record that could drift from the ledger's own
authoritative one, and no case is ever re-triaged to populate this page).

Reads case files and the real ledger directly -- the same low-level-sources pattern
``ui/pipeline_metrics.py`` and ``ui/rule_detection_view.py`` already use -- rather than importing
``components.py``, so this module has no dependency on it.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from warden.governance.audit_ledger import AuditLedger
from warden.governance.outcomes import (
    MULTI_AGENT_NODES,
    InvestigationRecord,
    ToolCallTally,
    build_investigation_record_from_case_summary,
)
from warden.paths import WardenPaths


class CaseInvestigation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str
    record: InvestigationRecord
    severity: str | None = None
    attack_techniques: list[str] = []
    gate_outcome: str | None = None  # the deterministic gate's own outcome, e.g. "needs_human" --
    # read alongside record.outcome by ui/combined_view.py's Human Detection column, since a
    # policy-driven escalation to a human (the gate's own decision) is distinct from the
    # investigation itself being unable to reach a verdict (record.outcome ==
    # "human_verification_required"); either one means a human review is warranted.
    raw_verdict: Literal["malicious", "suspicious", "benign"] | None = None  # the adjudicator's
    # own three-way call (models/verdict.py's Verdict.verdict), kept alongside record.outcome
    # (governance/outcomes.py's binary MethodOutcome, which folds "suspicious" into "detected")
    # because ui/combined_view.py's final-verdict synthesis needs the middle value: a "suspicious"
    # investigation ran and reached a real conclusion, but that conclusion is "the evidence did
    # not support either a malicious or a benign call" -- never collapsed into "malicious."


class MultiAgentSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    cases: list[CaseInvestigation]  # most recently written case file first
    outcome_counts: list[tuple[str, int]]
    severity_counts: list[tuple[str, int]]
    technique_counts: list[tuple[str, int]]
    tool_call_totals: ToolCallTally
    agent_duration_means: list[tuple[str, float]]
    unreadable_case_files: int


def _read_case(path: Path) -> dict[str, Any] | None:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return raw if isinstance(raw, dict) else None


def compute_multi_agent_summary(paths: WardenPaths) -> MultiAgentSummary:
    ledger = AuditLedger(paths.ledger_file)
    cases: list[CaseInvestigation] = []
    unreadable = 0

    if paths.cases_dir.exists():
        files = sorted(
            paths.cases_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True
        )
        for path in files:
            raw = _read_case(path)
            if raw is None or "case_id" not in raw:
                unreadable += 1
                continue
            case_id = str(raw["case_id"])
            record = build_investigation_record_from_case_summary(raw, ledger, case_id)
            verdict = raw.get("verdict")
            severity = verdict.get("severity") if isinstance(verdict, dict) else None
            techniques = verdict.get("attack_techniques", []) if isinstance(verdict, dict) else []
            raw_verdict = verdict.get("verdict") if isinstance(verdict, dict) else None
            if raw_verdict not in ("malicious", "suspicious", "benign"):
                raw_verdict = None  # an unexpected/legacy shape is never guessed into a value
            gate = raw.get("gate")
            gate_outcome = gate.get("outcome") if isinstance(gate, dict) else None
            cases.append(
                CaseInvestigation(
                    case_id=case_id,
                    record=record,
                    severity=severity,
                    attack_techniques=list(techniques) if isinstance(techniques, list) else [],
                    gate_outcome=gate_outcome,
                    raw_verdict=raw_verdict,
                )
            )

    outcome_counts = Counter(case.record.outcome for case in cases)
    severity_counts = Counter(case.severity for case in cases if case.severity is not None)
    technique_counts = Counter(t for case in cases for t in case.attack_techniques)

    tool_ok = sum(agent.tool_calls.ok for case in cases for agent in case.record.agents)
    tool_refused = sum(agent.tool_calls.refused for case in cases for agent in case.record.agents)

    durations: dict[str, list[float]] = {node: [] for node in MULTI_AGENT_NODES}
    for case in cases:
        for agent in case.record.agents:
            if agent.duration_s is not None:
                durations[agent.node].append(agent.duration_s)
    agent_duration_means = [
        (node, sum(values) / len(values)) for node, values in durations.items() if values
    ]

    return MultiAgentSummary(
        cases=cases,
        outcome_counts=sorted(outcome_counts.items(), key=lambda kv: kv[1], reverse=True),
        severity_counts=sorted(severity_counts.items(), key=lambda kv: kv[1], reverse=True),
        technique_counts=sorted(technique_counts.items(), key=lambda kv: kv[1], reverse=True),
        tool_call_totals=ToolCallTally(ok=tool_ok, refused=tool_refused),
        agent_duration_means=agent_duration_means,
        unreadable_case_files=unreadable,
    )
