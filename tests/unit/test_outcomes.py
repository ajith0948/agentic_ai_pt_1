"""governance/outcomes.py: the multi-agent investigation's own outcome, independent of a
later-overwritten gate, and the per-agent execution record built from the real ledger."""

from __future__ import annotations

from pathlib import Path

from warden.governance.audit_ledger import AuditLedger
from warden.governance.outcomes import (
    MULTI_AGENT_NODES,
    InvestigationRecord,
    ToolCallTally,
    build_investigation_record,
    build_investigation_record_from_case_summary,
    multi_agent_outcome,
    outcome_from_fields,
)
from warden.models.state import FastPathResult, NodeError
from warden.models.verdict import Verdict


def _verdict(value: str) -> Verdict:
    return Verdict(
        verdict=value,  # type: ignore[arg-type]
        severity="low",
        confidence=0.5,
        claims=[],
        attack_techniques=[],
        recommended_actions=[],
        acknowledged_injections=[],
    )


# --- outcome_from_fields: the pure decision table --------------------------------------------


def test_no_verdict_and_fast_path_suppressed_is_not_run() -> None:
    outcome = outcome_from_fields(
        verdict_value=None, verification_ok=None, fast_path_suppressed=True, error_types=[]
    )
    assert outcome == "not_run"


def test_no_verdict_and_only_tool_call_refusals_is_human_verification_required() -> None:
    outcome = outcome_from_fields(
        verdict_value=None,
        verification_ok=None,
        fast_path_suppressed=False,
        error_types=["ToolCallRefused", "ToolCallRefused"],
    )
    assert outcome == "human_verification_required"


def test_no_verdict_and_an_unhandled_error_type_is_error() -> None:
    outcome = outcome_from_fields(
        verdict_value=None,
        verification_ok=None,
        fast_path_suppressed=False,
        error_types=["ToolCallRefused", "ValueError"],
    )
    assert outcome == "error"


def test_no_verdict_and_no_errors_and_not_suppressed_is_error() -> None:
    """A defensive fallback: the investigation never reached a verdict for no recorded reason --
    this should never silently read as a negative finding."""
    outcome = outcome_from_fields(
        verdict_value=None, verification_ok=None, fast_path_suppressed=False, error_types=[]
    )
    assert outcome == "error"


def test_a_verdict_with_failed_verification_is_human_verification_required() -> None:
    outcome = outcome_from_fields(
        verdict_value="malicious",
        verification_ok=False,
        fast_path_suppressed=False,
        error_types=[],
    )
    assert outcome == "human_verification_required"


def test_a_benign_verified_verdict_is_not_detected() -> None:
    outcome = outcome_from_fields(
        verdict_value="benign", verification_ok=True, fast_path_suppressed=False, error_types=[]
    )
    assert outcome == "not_detected"


def test_a_malicious_or_suspicious_verified_verdict_is_detected() -> None:
    for value in ("malicious", "suspicious"):
        outcome = outcome_from_fields(
            verdict_value=value,
            verification_ok=True,
            fast_path_suppressed=False,
            error_types=[],
        )
        assert outcome == "detected"


# --- multi_agent_outcome: extracting the same fields from a real TriageState-shaped dict -----


def test_multi_agent_outcome_reads_verdict_not_the_overwritten_gate() -> None:
    """A post-verdict execute/human_review failure overwrites state["gate"] to needs_human (by
    needs_human.py's own design), but the investigation itself already concluded -- the outcome
    must still reflect the real verdict, not the gate's later overwrite."""
    state = {
        "verdict": _verdict("malicious"),
        "verification": None,
        "fast_path": None,
        "errors": [NodeError(node="execute", error_type="SignatureError", message="bad sig")],
    }
    assert multi_agent_outcome(state) == "detected"


def test_multi_agent_outcome_is_not_run_when_fast_path_suppressed() -> None:
    state = {
        "verdict": None,
        "verification": None,
        "fast_path": FastPathResult(suppressed=True, rule_id="SUP-1", reason="allowlisted"),
        "errors": [],
    }
    assert multi_agent_outcome(state) == "not_run"


# --- build_investigation_record: per-agent status/tool-calls from the real ledger ------------


def test_build_investigation_record_tallies_tool_calls_per_agent(tmp_path: Path) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    case_id = "C-1"
    ledger.append(case_id=case_id, node="gather", kind="tool_call", data={"outcome": "ok"})
    ledger.append(case_id=case_id, node="gather", kind="tool_call", data={"outcome": "refused"})
    ledger.append(case_id=case_id, node="adjudicator", kind="llm_call", data={"tokens": 10})

    state = {
        "case_id": case_id,
        "timings": {"gather": 1.5, "adjudicator": 2.0},
        "errors": [],
        "evidence": [object(), object()],
        "verdict": _verdict("benign"),
        "verification": None,
        "fast_path": None,
        "gate": None,
    }
    record = build_investigation_record(state, ledger)

    by_node = {a.node: a for a in record.agents}
    assert set(by_node) == set(MULTI_AGENT_NODES)
    assert by_node["gather"].status == "ok"
    assert by_node["gather"].tool_calls == ToolCallTally(ok=1, refused=1)
    assert by_node["adjudicator"].llm_calls == 1
    assert by_node["field_analyst"].status == "not_run"  # never timed -- no entry at all
    assert record.outcome == "not_detected"
    assert record.evidence_count == 2
    assert record.error is None


def test_build_investigation_record_reports_the_erroring_node_and_error_text(
    tmp_path: Path,
) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    case_id = "C-2"
    state = {
        "case_id": case_id,
        "timings": {"field_analyst": 0.3},
        "errors": [NodeError(node="field_analyst", error_type="ValueError", message="boom")],
        "evidence": [],
        "verdict": None,
        "verification": None,
        "fast_path": None,
        "gate": None,
    }
    record = build_investigation_record(state, ledger)

    by_node = {a.node: a for a in record.agents}
    assert by_node["field_analyst"].status == "error"
    assert record.outcome == "error"
    assert record.error == "a prior node reported an error: ValueError"


# --- build_investigation_record_from_case_summary: a historical case file, never re-triaged --


def test_from_case_summary_uses_the_persisted_investigation_key_when_present(
    tmp_path: Path,
) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    persisted = InvestigationRecord(
        outcome="detected",
        agents=[],
        evidence_count=3,
        final_assessment="already persisted",
        error=None,
    )
    raw = {"investigation": persisted.model_dump(mode="json")}
    record = build_investigation_record_from_case_summary(raw, ledger, "C-3")
    assert record == persisted


def test_from_case_summary_rebuilds_from_legacy_fields_without_re_triaging(
    tmp_path: Path,
) -> None:
    """A case file written before reporter.py persisted "investigation" has no such key -- the
    record must still be built honestly from what that case file and the real ledger already
    have, never by re-running triage."""
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    case_id = "C-4"
    ledger.append(case_id=case_id, node="gather", kind="tool_call", data={"outcome": "ok"})
    raw = {
        "gate": {"outcome": "auto_close", "explanation": ["clean"]},
        "verdict": {"verdict": "benign"},
        "errors": [],
        "timings": {"gather": 0.5},
    }
    record = build_investigation_record_from_case_summary(raw, ledger, case_id)
    assert record.outcome == "not_detected"
    assert record.final_assessment == "clean"
    by_node = {a.node: a for a in record.agents}
    assert by_node["gather"].tool_calls == ToolCallTally(ok=1, refused=0)
    assert by_node["field_analyst"].status == "not_run"


def test_from_case_summary_without_a_gate_is_not_run(tmp_path: Path) -> None:
    """gate is only ever null in a reported case when fast_path suppressed it before the
    multi-agent investigation was ever invoked (the one path that bypasses gate/needs_human)."""
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    raw = {"gate": None, "verdict": None, "errors": [], "timings": {}}
    record = build_investigation_record_from_case_summary(raw, ledger, "C-5")
    assert record.outcome == "not_run"
