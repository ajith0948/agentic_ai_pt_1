"""ui/multi_agent_view.py: the Multi-Agent Investigation page's computation -- real per-case
outcomes, severities, techniques and tool-call tallies, built honestly from case files and the
real ledger, never from a re-triage."""

from __future__ import annotations

import json
from pathlib import Path

from warden.governance.audit_ledger import AuditLedger
from warden.paths import get_paths
from warden.ui.multi_agent_view import compute_multi_agent_summary


def _write_case(cases_dir: Path, case_id: str, body: dict) -> None:
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / f"{case_id}.json").write_text(json.dumps(body), encoding="utf-8")


def test_with_no_case_files_everything_is_honestly_empty(tmp_data_dir: Path) -> None:
    summary = compute_multi_agent_summary(get_paths())
    assert summary.cases == []
    assert summary.outcome_counts == []
    assert summary.unreadable_case_files == 0


def test_summary_aggregates_outcomes_severities_and_techniques(tmp_data_dir: Path) -> None:
    paths = get_paths()
    _write_case(
        paths.cases_dir,
        "a" * 32,
        {
            "case_id": "a" * 32,
            "gate": {"outcome": "auto_close", "explanation": ["clean"]},
            "verdict": {
                "verdict": "malicious",
                "severity": "high",
                "attack_techniques": ["T1059.001"],
            },
            "errors": [],
            "timings": {"gather": 1.0},
        },
    )
    _write_case(
        paths.cases_dir,
        "b" * 32,
        {
            "case_id": "b" * 32,
            "gate": None,
            "verdict": None,
            "errors": [],
            "timings": {},
        },
    )
    summary = compute_multi_agent_summary(paths)

    assert len(summary.cases) == 2
    assert dict(summary.outcome_counts) == {"detected": 1, "not_run": 1}
    assert dict(summary.severity_counts) == {"high": 1}
    assert dict(summary.technique_counts) == {"T1059.001": 1}


def test_an_unreadable_case_file_is_counted_not_silently_dropped(tmp_data_dir: Path) -> None:
    paths = get_paths()
    paths.cases_dir.mkdir(parents=True, exist_ok=True)
    (paths.cases_dir / "broken.json").write_text("not json", encoding="utf-8")
    summary = compute_multi_agent_summary(paths)
    assert summary.unreadable_case_files == 1
    assert summary.cases == []


def test_tool_call_totals_and_agent_durations_come_from_the_real_ledger(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    case_id = "c" * 32
    ledger = AuditLedger(paths.ledger_file)
    ledger.append(case_id=case_id, node="gather", kind="tool_call", data={"outcome": "ok"})
    ledger.append(case_id=case_id, node="gather", kind="tool_call", data={"outcome": "refused"})
    _write_case(
        paths.cases_dir,
        case_id,
        {
            "case_id": case_id,
            "gate": {"outcome": "auto_close", "explanation": []},
            "verdict": {"verdict": "benign", "severity": "low", "attack_techniques": []},
            "errors": [],
            "timings": {"gather": 2.0},
        },
    )
    summary = compute_multi_agent_summary(paths)
    assert summary.tool_call_totals.ok == 1
    assert summary.tool_call_totals.refused == 1
    assert ("gather", 2.0) in summary.agent_duration_means
