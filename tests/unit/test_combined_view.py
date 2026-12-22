"""ui/combined_view.py: cross-method correlation and the Combined Results table (WARDEN --
Complete the Three Core Detection Methods, Phase 4). Covers correlation, deduplication (one
incident is never counted three times), partial engine failure, missing results, disagreements,
and the human-verification-required status -- per Phase 4's own test requirements."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from warden.ingest.event_store import EventStore
from warden.ml.train import MIN_TRAINING_EVENTS, run_training
from warden.models.alerts import Alert
from warden.models.bench import BenchItem, BenchManifest
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.paths import get_paths
from warden.ui.combined_view import (
    IncidentRow,
    compute_combined_evaluation,
    compute_combined_results,
    contribution_summary,
    load_frozen_bench_manifest,
)


def _event(
    index: int, *, host: str = "LabSZ", minutes: int = 0, field_len: int = 5, hour: int = 12
) -> NormalizedEvent:
    raw = f"<ssh:{index}>".encode()
    return NormalizedEvent(
        event_id=f"ssh:{index}",
        source="ssh",
        source_file="ssh.log",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=datetime(2026, 10, 1, hour, 0, tzinfo=UTC) + timedelta(minutes=minutes),
        host=host,
        channel=None,
        event_code=None,
        fields={"user": FieldValue(handle="$F1", path="user", value="x" * field_len, tier=Tier.T1)},
    )


def _alert(
    alert_id: str, trigger_event_ids: list[str], *, family: str = "auth_brute_force"
) -> Alert:
    when = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
    return Alert(
        alert_id=alert_id,
        rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
        rule_title="SSH brute force",
        rule_level="medium",
        rule_tags=[],
        family=family,
        host="LabSZ",
        first_seen=when,
        last_seen=when,
        trigger_event_ids=trigger_event_ids,
        context_event_ids=[],
    )


def _write_case(
    paths,
    case_id: str,
    *,
    investigation_outcome: str,
    final_assessment: str = "test assessment",
    attack_techniques: list[str] | None = None,
    gate_outcome: str | None = None,
    verdict: str | None = None,
) -> None:
    paths.cases_dir.mkdir(parents=True, exist_ok=True)
    verdict_value = verdict or ("malicious" if attack_techniques else None)
    body = {
        "case_id": case_id,
        "investigation": {
            "outcome": investigation_outcome,
            "agents": [],
            "evidence_count": 0,
            "final_assessment": final_assessment,
            "error": "boom" if investigation_outcome == "error" else None,
        },
        "verdict": (
            {
                "verdict": verdict_value,
                "severity": "high",
                "attack_techniques": attack_techniques or [],
            }
            if verdict_value
            else None
        ),
        "gate": {"outcome": gate_outcome, "explanation": []} if gate_outcome else None,
        "errors": [],
        "timings": {},
    }
    (paths.cases_dir / f"{case_id}.json").write_text(json.dumps(body), encoding="utf-8")


def test_with_no_alerts_everything_is_honestly_empty(tmp_data_dir: Path) -> None:
    EventStore(get_paths().warden_db)
    summary = compute_combined_results(get_paths())
    assert summary.incidents == []
    assert summary.unique_incidents == 0


def test_an_untriaged_alert_with_no_model_is_not_run_on_both_secondary_methods(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0)])
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])

    (incident,) = compute_combined_results(paths).incidents

    assert incident.rule_outcome == "detected"
    assert incident.multi_agent_outcome == "not_run"
    assert incident.ml_outcome == "not_run"
    assert incident.agreement == "unresolved"
    assert incident.success == "success"  # not_run is never a failure
    assert incident.human_detection == "not_required"


def test_agreement_when_multi_agent_and_ml_both_detect(tmp_data_dir: Path) -> None:
    paths = get_paths()
    normal = [_event(i, minutes=i) for i in range(MIN_TRAINING_EVENTS + 20)]
    outlier = _event(999, minutes=999, field_len=5000, hour=3, host="NEVER-SEEN-HOST")
    store = EventStore(paths.warden_db)
    store.insert_events([*normal, outlier])
    store.store_alerts([_alert("a" * 32, [outlier.event_id])])
    run_training(paths, contamination=0.02)
    _write_case(paths, "a" * 32, investigation_outcome="detected", attack_techniques=["T1110"])

    (incident,) = compute_combined_results(paths).incidents

    assert incident.multi_agent_outcome == "detected"
    assert incident.ml_outcome == "detected"
    assert incident.agreement == "agree"
    assert incident.attack_techniques == ["T1110"]


def test_disagreement_when_multi_agent_detects_but_ml_does_not(tmp_data_dir: Path) -> None:
    paths = get_paths()
    normal = [_event(i, minutes=i) for i in range(MIN_TRAINING_EVENTS + 20)]
    outlier = _event(999, minutes=999, field_len=5000, hour=3, host="NEVER-SEEN-HOST")
    store = EventStore(paths.warden_db)
    store.insert_events([*normal, outlier])
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])  # an unremarkable trigger event
    run_training(paths, contamination=0.02)
    _write_case(paths, "a" * 32, investigation_outcome="detected")

    (incident,) = compute_combined_results(paths).incidents

    assert incident.multi_agent_outcome == "detected"
    assert incident.ml_outcome == "not_detected"
    assert incident.agreement == "disagree"


def test_a_genuine_error_is_a_failure_but_not_run_is_not(tmp_data_dir: Path) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0), _event(1, minutes=1)])
    store.store_alerts([_alert("a" * 32, ["ssh:0"]), _alert("b" * 32, ["ssh:1"])])
    _write_case(paths, "a" * 32, investigation_outcome="error")

    incidents = {row.incident_id: row for row in compute_combined_results(paths).incidents}

    assert incidents["a" * 32].multi_agent_outcome == "error"
    assert incidents["a" * 32].success == "fail"
    assert incidents["b" * 32].multi_agent_outcome == "not_run"
    assert incidents["b" * 32].success == "success"


def test_human_detection_from_investigation_outcome_or_gate_outcome(tmp_data_dir: Path) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0), _event(1, minutes=1), _event(2, minutes=2)])
    store.store_alerts(
        [_alert("a" * 32, ["ssh:0"]), _alert("b" * 32, ["ssh:1"]), _alert("c" * 32, ["ssh:2"])]
    )
    _write_case(paths, "a" * 32, investigation_outcome="human_verification_required")
    _write_case(paths, "b" * 32, investigation_outcome="detected", gate_outcome="needs_human")
    _write_case(paths, "c" * 32, investigation_outcome="not_detected")

    incidents = {row.incident_id: row for row in compute_combined_results(paths).incidents}

    assert incidents["a" * 32].human_detection == "human_verification_required"
    assert incidents["a" * 32].agreement == "unresolved"
    assert incidents["b" * 32].human_detection == "human_verification_required"
    assert incidents["c" * 32].human_detection == "not_required"


def test_workflow_status_distinguishes_pending_real_gate_outcome_and_needs_human_fallback(
    tmp_data_dir: Path,
) -> None:
    """The Final Workflow Status column: a never-triaged alert reads "pending" (never a false
    "needs_human"/"failed" claim); a triaged case shows its real gate outcome; a case file that
    exists but carries no gate decision fails closed to "needs_human", never "pending" (which
    would read as "not yet started" for a case that actually ran into trouble)."""
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0), _event(1, minutes=1), _event(2, minutes=2)])
    store.store_alerts(
        [_alert("a" * 32, ["ssh:0"]), _alert("b" * 32, ["ssh:1"]), _alert("c" * 32, ["ssh:2"])]
    )
    _write_case(paths, "b" * 32, investigation_outcome="detected", gate_outcome="auto_close")
    _write_case(paths, "c" * 32, investigation_outcome="error")  # no gate_outcome recorded

    incidents = {row.incident_id: row for row in compute_combined_results(paths).incidents}

    assert incidents["a" * 32].workflow_status == "pending"  # never triaged: no case file at all
    assert incidents["b" * 32].workflow_status == "auto_close"  # the case's own real gate outcome
    assert incidents["c" * 32].workflow_status == "needs_human"  # fail-closed, never "pending"


def test_human_detection_fails_closed_when_a_case_file_has_no_gate_key_at_all(
    tmp_data_dir: Path,
) -> None:
    """Regression for the reported "3 vs 4 needing human attention" mismatch: a case file that
    exists but was never gated (no ``"gate"`` key at all -- e.g. a legacy pre-gate record) must
    read as needing a human in ``human_detection`` too, exactly like ``workflow_status`` already
    falls back to ``"needs_human"`` for the same case. The two columns must never disagree."""
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0)])
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])
    _write_case(paths, "a" * 32, investigation_outcome="not_run")  # no gate_outcome at all

    (incident,) = compute_combined_results(paths).incidents

    assert incident.workflow_status == "needs_human"
    assert incident.human_detection == "human_verification_required"
    assert incident.final_verdict == "human_verification_required"


def test_final_verdict_malicious_when_investigation_and_ml_agree(tmp_data_dir: Path) -> None:
    paths = get_paths()
    normal = [_event(i, minutes=i) for i in range(MIN_TRAINING_EVENTS + 20)]
    outlier = _event(999, minutes=999, field_len=5000, hour=3, host="NEVER-SEEN-HOST")
    store = EventStore(paths.warden_db)
    store.insert_events([*normal, outlier])
    store.store_alerts([_alert("a" * 32, [outlier.event_id])])
    run_training(paths, contamination=0.02)
    _write_case(paths, "a" * 32, investigation_outcome="detected", verdict="malicious")

    (incident,) = compute_combined_results(paths).incidents

    assert incident.final_verdict == "malicious"


def test_final_verdict_benign_when_investigation_and_ml_agree(tmp_data_dir: Path) -> None:
    paths = get_paths()
    normal = [_event(i, minutes=i) for i in range(MIN_TRAINING_EVENTS + 20)]
    store = EventStore(paths.warden_db)
    store.insert_events(normal)
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])  # an unremarkable trigger event
    run_training(paths, contamination=0.02)
    _write_case(paths, "a" * 32, investigation_outcome="not_detected", verdict="benign")

    (incident,) = compute_combined_results(paths).incidents

    assert incident.ml_outcome == "not_detected"
    assert incident.final_verdict == "benign"


def test_final_verdict_inconclusive_when_investigation_and_ml_disagree(tmp_data_dir: Path) -> None:
    paths = get_paths()
    normal = [_event(i, minutes=i) for i in range(MIN_TRAINING_EVENTS + 20)]
    outlier = _event(999, minutes=999, field_len=5000, hour=3, host="NEVER-SEEN-HOST")
    store = EventStore(paths.warden_db)
    store.insert_events([*normal, outlier])
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])  # unremarkable: ML will say not_detected
    run_training(paths, contamination=0.02)
    _write_case(paths, "a" * 32, investigation_outcome="detected", verdict="malicious")

    (incident,) = compute_combined_results(paths).incidents

    assert incident.ml_outcome == "not_detected"
    assert incident.final_verdict == "inconclusive"  # two independent methods disagree


def test_final_verdict_inconclusive_for_a_suspicious_investigation_verdict(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0)])
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])
    _write_case(paths, "a" * 32, investigation_outcome="detected", verdict="suspicious")

    (incident,) = compute_combined_results(paths).incidents

    assert incident.final_verdict == "inconclusive"


def test_final_verdict_investigation_failed_outranks_the_gates_needs_human_fallback(
    tmp_data_dir: Path,
) -> None:
    """A real root cause this project hit: ``needs_human.py`` overwrites the gate to
    ``"needs_human"`` on *any* error, including a plain engineering failure -- so the final
    verdict must not collapse that into the vaguer "human_verification_required" and hide the
    actual, fixable reason (WARDEN -- Final Product Completion, section 2: "Investigation failed
    -- a required execution failed, with the failure reason ... recorded")."""
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0)])
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])
    _write_case(paths, "a" * 32, investigation_outcome="error", gate_outcome="needs_human")

    (incident,) = compute_combined_results(paths).incidents

    assert incident.final_verdict == "investigation_failed"
    assert incident.human_detection == "human_verification_required"  # still flagged for review


def test_final_verdict_human_verification_required_from_an_explicit_gate(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0)])
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])
    _write_case(
        paths,
        "a" * 32,
        investigation_outcome="detected",
        verdict="malicious",
        gate_outcome="needs_human",
    )

    (incident,) = compute_combined_results(paths).incidents

    assert incident.final_verdict == "human_verification_required"


def test_final_verdict_unable_to_classify_when_neither_method_has_run(tmp_data_dir: Path) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0)])
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])  # no case file, no ML model trained

    (incident,) = compute_combined_results(paths).incidents

    assert incident.multi_agent_outcome == "not_run"
    assert incident.ml_outcome == "not_run"
    assert incident.final_verdict == "unable_to_classify"


def test_final_verdict_is_not_evaluated_when_only_ml_has_run(tmp_data_dir: Path) -> None:
    """An alert the multi-agent pipeline never evaluated must not carry a result-looking verdict
    (not even "inconclusive") just because the ML model scored it: ML's signal stays visible in
    its own column, but the case itself is "not evaluated"."""
    paths = get_paths()
    normal = [_event(i, minutes=i) for i in range(MIN_TRAINING_EVENTS + 20)]
    store = EventStore(paths.warden_db)
    store.insert_events(normal)
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])  # never triaged
    run_training(paths, contamination=0.02)

    (incident,) = compute_combined_results(paths).incidents

    assert incident.multi_agent_outcome == "not_run"
    assert incident.ml_outcome in ("detected", "not_detected")  # the ML result itself is real
    assert incident.final_verdict == "unable_to_classify"  # displayed as "Not evaluated"
    assert incident.evaluation_state == "not_evaluated"
    assert "multi-agent investigation has not" in incident.final_verdict_explanation


def test_evaluation_coverage_separates_evaluated_failed_and_not_evaluated_cases(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0)])
    ids = {name: char * 32 for name, char in zip("abcde", "abcde", strict=True)}
    store.store_alerts([_alert(alert_id, ["ssh:0"]) for alert_id in ids.values()])
    _write_case(paths, ids["a"], investigation_outcome="detected", attack_techniques=["T1110"])
    _write_case(paths, ids["b"], investigation_outcome="not_detected", verdict="benign")
    _write_case(paths, ids["c"], investigation_outcome="error")
    _write_case(paths, ids["d"], investigation_outcome="human_verification_required")
    # "e" has no case file at all: never evaluated

    summary = compute_combined_results(paths)
    state_by_id = {row.incident_id: row.evaluation_state for row in summary.incidents}

    assert state_by_id == {
        ids["a"]: "evaluated",
        ids["b"]: "evaluated",
        ids["c"]: "processing_failed",
        ids["d"]: "evaluated",
        ids["e"]: "not_evaluated",
    }
    assert summary.unique_incidents == 5
    assert summary.evaluated_incidents == 3
    assert summary.failed_incidents == 1
    assert summary.not_evaluated_incidents == 1
    assert (
        summary.evaluated_incidents + summary.failed_incidents + summary.not_evaluated_incidents
        == summary.unique_incidents
    )
    # Verdict mix is over evaluated cases only: the failed and not-evaluated ones are not counted
    # as malicious/benign/inconclusive/anything.
    assert dict(summary.evaluated_verdict_counts) == {
        "malicious": 1,
        "benign": 1,
        "human_verification_required": 1,
    }


def test_unique_incidents_rule_matches_agent_findings_and_ml_anomalies_are_counted_separately(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    normal = [_event(i, minutes=i) for i in range(MIN_TRAINING_EVENTS + 20)]
    outlier = _event(999, minutes=999, field_len=5000, hour=3, host="NEVER-SEEN-HOST")
    store = EventStore(paths.warden_db)
    store.insert_events([*normal, outlier])
    store.store_alerts([_alert("a" * 32, [outlier.event_id]), _alert("b" * 32, ["ssh:0"])])
    run_training(paths, contamination=0.02)
    _write_case(paths, "a" * 32, investigation_outcome="detected")
    _write_case(paths, "b" * 32, investigation_outcome="not_detected")

    summary = compute_combined_results(paths)

    assert summary.unique_incidents == 2
    assert summary.agent_findings_total == 1  # only "a" concluded malicious
    assert summary.ml_anomalies_total == 1  # only "a"'s trigger event was flagged


def test_load_frozen_bench_manifest_is_none_without_a_file(tmp_data_dir: Path) -> None:
    assert load_frozen_bench_manifest(get_paths()) is None


def test_load_frozen_bench_manifest_reads_a_real_frozen_manifest(tmp_data_dir: Path) -> None:
    paths = get_paths()
    manifest = BenchManifest(
        generator_seed=0,
        created_at=datetime.now(UTC).isoformat(),
        items=[
            BenchItem(
                alert_id="a" * 32, family="f", label="malicious", split="dev", sha256="0" * 64
            )
        ],
    )
    paths.bench_manifest_file.parent.mkdir(parents=True, exist_ok=True)
    paths.bench_manifest_file.write_text(manifest.model_dump_json(), encoding="utf-8")

    loaded = load_frozen_bench_manifest(paths)

    assert loaded is not None
    assert loaded.items[0].alert_id == "a" * 32


def _incident(incident_id: str, *, multi_agent_outcome: str, ml_outcome: str) -> IncidentRow:
    return IncidentRow(
        incident_id=incident_id,
        first_seen=datetime(2026, 10, 1, tzinfo=UTC).isoformat(),
        host="LabSZ",
        family="f",
        rule_title="t",
        rule_level="low",
        rule_outcome="detected",
        multi_agent_outcome=multi_agent_outcome,  # type: ignore[arg-type]
        multi_agent_detail="",
        attack_techniques=[],
        ml_outcome=ml_outcome,  # type: ignore[arg-type]
        ml_detail="",
        human_detection="not_required",
        agreement="unresolved",
        success="success",
    )


def test_compute_combined_evaluation_is_honestly_unavailable_without_a_manifest() -> None:
    incidents = [_incident("a" * 32, multi_agent_outcome="detected", ml_outcome="detected")]
    evaluation = compute_combined_evaluation(incidents, None)
    assert evaluation.ground_truth_available is False
    assert evaluation.per_method == []


def test_compute_combined_evaluation_computes_real_counts_and_excludes_suspicious() -> None:
    incidents = [
        _incident("a" * 32, multi_agent_outcome="detected", ml_outcome="detected"),
        _incident("b" * 32, multi_agent_outcome="not_detected", ml_outcome="detected"),
        _incident("c" * 32, multi_agent_outcome="not_detected", ml_outcome="not_detected"),
        _incident("d" * 32, multi_agent_outcome="detected", ml_outcome="not_run"),
        _incident("e" * 32, multi_agent_outcome="detected", ml_outcome="detected"),  # unlabeled
    ]
    manifest = BenchManifest(
        generator_seed=0,
        created_at=datetime.now(UTC).isoformat(),
        items=[
            BenchItem(
                alert_id="a" * 32, family="f", label="malicious", split="dev", sha256="0" * 64
            ),
            BenchItem(
                alert_id="b" * 32, family="f", label="malicious", split="dev", sha256="0" * 64
            ),
            BenchItem(alert_id="c" * 32, family="f", label="benign", split="dev", sha256="0" * 64),
            BenchItem(
                alert_id="d" * 32, family="f", label="suspicious", split="dev", sha256="0" * 64
            ),
        ],
    )

    evaluation = compute_combined_evaluation(incidents, manifest)

    assert evaluation.ground_truth_available is True
    assert evaluation.n_labeled == 4  # "e" has no bench label at all, excluded from n_labeled
    by_method = {m.method: m for m in evaluation.per_method}

    rule_based = by_method["rule_based"]
    assert (rule_based.tp, rule_based.fp, rule_based.fn, rule_based.tn) == (2, 1, 0, 0)
    assert rule_based.recall == 1.0  # true by construction, not measured
    assert rule_based.excluded == 1  # "d" is suspicious-labelled

    multi_agent = by_method["multi_agent"]
    assert (multi_agent.tp, multi_agent.fp, multi_agent.fn, multi_agent.tn) == (1, 0, 1, 1)
    assert multi_agent.precision == 1.0
    assert multi_agent.recall == 0.5
    assert multi_agent.excluded == 1

    ml_detection = by_method["ml_detection"]
    assert (ml_detection.tp, ml_detection.fp, ml_detection.fn, ml_detection.tn) == (2, 0, 0, 1)
    assert ml_detection.precision == 1.0
    assert ml_detection.recall == 1.0
    assert ml_detection.excluded == 1


# --- an automation failure always says what failed and what happens next (2026-10-25) ----------


def _write_failed_case_with_errors(paths, case_id: str) -> None:
    _write_case(paths, case_id, investigation_outcome="error", gate_outcome="needs_human")
    body = json.loads((paths.cases_dir / f"{case_id}.json").read_text(encoding="utf-8"))
    body["errors"] = [
        {"node": "adjudicator", "error_type": "NeedsHuman", "message": "schema failed 3 times"}
    ]
    (paths.cases_dir / f"{case_id}.json").write_text(json.dumps(body), encoding="utf-8")


def _record_failed_triage_runs(paths, case_id: str, count: int) -> None:
    from warden.governance.run_history import RunHistoryStore, record_run

    history = RunHistoryStore(paths.run_history_file)
    for _ in range(count):
        record_run(
            history,
            run_type="triage",
            label="warden triage (bulk: pending alerts)",
            started_at=datetime(2026, 10, 25, tzinfo=UTC),
            status="failed",
            case_id=case_id,
            detail="x",
        )


def test_a_failed_alert_names_the_failing_node_and_the_next_step(tmp_data_dir: Path) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0)])
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])
    _write_failed_case_with_errors(paths, "a" * 32)
    _record_failed_triage_runs(paths, "a" * 32, 1)

    (incident,) = compute_combined_results(paths).incidents

    assert incident.final_verdict == "investigation_failed"
    assert "adjudicator: NeedsHuman" in incident.multi_agent_detail
    assert "Attempt 1 of 3 failed" in incident.multi_agent_detail
    assert incident.final_verdict_explanation == incident.multi_agent_detail


def test_a_failed_alert_with_spent_retries_tells_the_operator_what_to_run(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0)])
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])
    _write_failed_case_with_errors(paths, "a" * 32)
    _record_failed_triage_runs(paths, "a" * 32, 3)

    (incident,) = compute_combined_results(paths).incidents

    assert "3 of 3 automatic attempts failed" in incident.multi_agent_detail
    assert f"warden triage --alert-id {'a' * 32}" in incident.multi_agent_detail


def test_a_protected_failed_alert_says_it_is_excluded(tmp_data_dir: Path) -> None:
    from warden.governance.bulk_triage import EXCLUDED_FROM_AUTO_RETRY

    protected = sorted(EXCLUDED_FROM_AUTO_RETRY)[0]
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0)])
    store.store_alerts([_alert(protected, ["ssh:0"])])
    _write_failed_case_with_errors(paths, protected)

    (incident,) = compute_combined_results(paths).incidents

    assert incident.evaluation_state == "processing_failed"
    assert "Excluded from automatic processing" in incident.multi_agent_detail


def test_spent_retries_with_no_case_file_read_as_failed_not_as_not_evaluated(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0)])
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])
    _record_failed_triage_runs(paths, "a" * 32, 3)

    (incident,) = compute_combined_results(paths).incidents

    assert incident.evaluation_state == "processing_failed"
    assert "no case file was produced" in incident.multi_agent_detail


def test_one_failed_run_with_no_case_file_stays_not_evaluated_but_says_a_retry_is_coming(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_event(0)])
    store.store_alerts([_alert("a" * 32, ["ssh:0"])])
    _record_failed_triage_runs(paths, "a" * 32, 1)

    (incident,) = compute_combined_results(paths).incidents

    assert incident.evaluation_state == "not_evaluated"
    assert "1 of 3 automatic attempt(s) failed" in incident.multi_agent_detail


# --- how the three methods contributed to a verdict ----------------------------------------------


def _row(**overrides) -> IncidentRow:
    fields = {
        "incident_id": "a" * 32,
        "first_seen": "2026-10-01T12:00:00+00:00",
        "host": "LabSZ",
        "family": "auth_brute_force",
        "rule_title": "SSH brute force",
        "rule_level": "medium",
        "rule_outcome": "detected",
        "multi_agent_outcome": "detected",
        "multi_agent_detail": "d",
        "attack_techniques": [],
        "ml_outcome": "detected",
        "ml_detail": "d",
        "human_detection": "not_required",
        "agreement": "agree",
        "success": "success",
        "final_verdict": "malicious",
    }
    fields.update(overrides)
    return IncidentRow(**fields)


def test_contribution_summary_states_each_methods_role_when_all_three_agree() -> None:
    text = contribution_summary(_row())

    assert text == (
        "Rule: raised the alert (SSH brute force) | "
        "Multi-agent: found an attack (decides the verdict) | ML: agrees"
    )


def test_contribution_summary_says_when_ml_disagrees_and_holds_the_verdict_back() -> None:
    text = contribution_summary(
        _row(ml_outcome="not_detected", agreement="disagree", final_verdict="inconclusive")
    )

    assert "ML: disagrees, so the verdict is held back" in text


def test_contribution_summary_for_a_benign_call_and_a_failed_or_unevaluated_alert() -> None:
    assert "found no attack" in contribution_summary(
        _row(multi_agent_outcome="not_detected", ml_outcome="not_detected", final_verdict="benign")
    )
    assert "automation failed, no verdict" in contribution_summary(
        _row(
            multi_agent_outcome="error",
            final_verdict="investigation_failed",
            agreement="unresolved",
        )
    )
    not_run = contribution_summary(
        _row(
            multi_agent_outcome="not_run",
            final_verdict="unable_to_classify",
            agreement="unresolved",
        )
    )
    assert "has not evaluated it" in not_run
    assert "ML: scored it but cannot decide on its own" in not_run
    human = contribution_summary(
        _row(multi_agent_outcome="human_verification_required", agreement="unresolved")
    )
    assert "a person must decide" in human
