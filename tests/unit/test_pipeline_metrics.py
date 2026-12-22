"""ui/pipeline_metrics.py (WARDEN judge-ready UI pass): the Detection Loss / Pipeline Efficiency
page's funnel and latency/cost computation -- every stage real or explicitly unmeasured."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from warden.governance.audit_ledger import AuditLedger
from warden.governance.run_history import RunHistoryStore, record_run
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.paths import get_paths
from warden.ui.pipeline_metrics import compute_pipeline_funnel

ALERT_A = "a" * 32


def _alert(alert_id: str) -> Alert:
    when = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
    return Alert(
        alert_id=alert_id,
        rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
        rule_title="SSH brute force",
        rule_level="medium",
        rule_tags=[],
        family="auth_brute_force",
        host="LabSZ",
        first_seen=when,
        last_seen=when,
        trigger_event_ids=[],
        context_event_ids=[],
    )


def _write_case(cases_dir: Path, case_id: str, outcome: str | None) -> None:
    cases_dir.mkdir(parents=True, exist_ok=True)
    body = {"case_id": case_id, "gate": {"outcome": outcome} if outcome else None}
    (cases_dir / f"{case_id}.json").write_text(json.dumps(body), encoding="utf-8")


def test_an_empty_store_reports_honest_zero_and_unmeasured_stages(tmp_data_dir: Path) -> None:
    EventStore(get_paths().warden_db)
    stats = compute_pipeline_funnel(get_paths())

    by_name = {stage.name: stage for stage in stats.stages}
    assert by_name["Events ingested, latest run through this UI"].count is None
    assert "not measured yet" in by_name["Events ingested, latest run through this UI"].note
    assert by_name["Events normalized & stored"].count == 0
    assert by_name["Alerts generated"].count == 0
    assert by_name["Cases investigated"].count == 0
    assert stats.latency.n == 0
    assert stats.latency.p50 is None
    assert stats.cost.n == 0
    assert stats.case_latencies_s == []


def test_case_outcomes_split_final_disposition_from_needs_human(tmp_data_dir: Path) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.store_alerts([_alert(ALERT_A)])
    _write_case(paths.cases_dir, "case-done", "auto_close")
    _write_case(paths.cases_dir, "case-escalated", "escalate")
    _write_case(paths.cases_dir, "case-needs-human", "needs_human")

    stats = compute_pipeline_funnel(paths)
    by_name = {stage.name: stage for stage in stats.stages}
    assert by_name["Cases investigated"].count == 3
    assert by_name["Cases reaching a final disposition"].count == 2
    assert by_name["Cases requiring human review"].count == 1


def test_an_unparseable_case_file_counts_as_unreadable_not_needs_human(tmp_data_dir: Path) -> None:
    paths = get_paths()
    paths.cases_dir.mkdir(parents=True, exist_ok=True)
    (paths.cases_dir / "bad.json").write_text("not json", encoding="utf-8")

    stats = compute_pipeline_funnel(paths)
    by_name = {stage.name: stage for stage in stats.stages}
    assert by_name["Cases investigated"].count == 1
    assert by_name["Cases requiring human review"].count == 0
    assert "could not be parsed" in by_name["Cases investigated"].note


def test_case_latency_and_cost_come_from_real_ledger_node_and_llm_call_entries(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    ledger = AuditLedger(paths.ledger_file)
    case_id = "case-latency-1"
    ledger.append(case_id=case_id, node="load_case", kind="node", data={"output_sha256": "a" * 64})
    ledger.append(
        case_id=case_id, node="field_analyst", kind="llm_call", data={"tokens": 150, "model": "x"}
    )
    ledger.append(case_id=case_id, node="report", kind="node", data={"output_sha256": "b" * 64})

    stats = compute_pipeline_funnel(paths)
    assert stats.cost.n == 1
    assert stats.cost.mean_tokens == 150
    assert stats.cost.mean_calls == 1
    assert len(stats.case_latencies_s) == 1
    assert stats.case_latencies_s[0][0] == case_id
    assert stats.case_latencies_s[0][1] >= 0.0
    assert stats.latency.n == 1


def test_ingested_stage_count_comes_from_the_latest_recorded_ingest_run(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    history = RunHistoryStore(paths.run_history_file)
    record_run(
        history,
        run_type="data_ingest",
        label="warden data ingest",
        started_at=datetime.now(UTC) - timedelta(seconds=1),
        status="success",
        detail="stored 1322 events",
        extra={"stored": "1322"},
    )

    stats = compute_pipeline_funnel(paths)
    by_name = {stage.name: stage for stage in stats.stages}
    stage = by_name["Events ingested, latest run through this UI"]
    assert stage.count == 1322
    assert stage.note == "stored 1322 events"
