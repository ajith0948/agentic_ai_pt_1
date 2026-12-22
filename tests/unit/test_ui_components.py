"""Queue/Case/Approvals data loading (TASKS T8.1-T8.3, ARCHITECTURE §12).

``load_queue``/``load_case_detail`` never touch the LLM/tool layer -- they only read the alert
store and whatever case files already exist on disk, so these tests build that disk state directly
rather than running the graph. ``triage_next``/``list_pending_approvals`` are tested against a
monkeypatched ``warden.ui.components.runner`` (the module's own binding, not ``warden.graph.runner``
globally), so no test here can reach the real router/broker or make a live call. ``sign_decision``
is tested against real Ed25519 keys generated for the test (``create_approver_keys``) -- the same
signing path `warden keys new`/`action_executor.execute` use, never reimplemented or mocked.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from warden.eval.report import build_report, collect_run_metadata, write_report_json
from warden.governance.approvals import (
    create_approver_keys,
    load_public_keys,
    verdict_sha256,
    verify_signature,
)
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.eval_report import EvalReport
from warden.models.eval_results import ResultRow
from warden.models.events import FieldValue, Tier
from warden.models.gate import GateDecision
from warden.models.verdict import ActionRequest, Verdict
from warden.paths import WardenPaths, get_paths, reset_caches
from warden.ui import components

ALERT_A = "a" * 32
ALERT_B = "b" * 32
ALERT_C = "c" * 32


def _alert(alert_id: str) -> Alert:
    when = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
    return Alert(
        alert_id=alert_id,
        rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
        rule_title="SSH brute force",
        rule_level="medium",
        rule_tags=["attack.credential-access"],
        family="auth_brute_force",
        host="LabSZ",
        first_seen=when,
        last_seen=when,
        trigger_event_ids=[],
        context_event_ids=[],
    )


def _write_case(cases_dir: Path, case_id: str, summary: dict[str, object]) -> None:
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / f"{case_id}.json").write_text(json.dumps(summary), encoding="utf-8")


@pytest.fixture
def queue_dir(tmp_data_dir: Path) -> Path:
    tmp_data_dir.mkdir(parents=True, exist_ok=True)
    store = EventStore(tmp_data_dir / "warden.sqlite")
    store.store_alerts([_alert(ALERT_A), _alert(ALERT_B), _alert(ALERT_C)])
    return tmp_data_dir


def test_an_alert_with_no_case_file_is_pending(queue_dir: Path) -> None:
    rows = {row.case_id: row for row in components.load_queue(get_paths())}
    assert rows[ALERT_A].status == "pending"
    assert rows[ALERT_A].verdict is None
    assert rows[ALERT_A].evidence_score is None


def test_a_well_formed_case_file_maps_every_queue_column(queue_dir: Path) -> None:
    _write_case(
        get_paths().cases_dir,
        ALERT_A,
        {
            "case_id": ALERT_A,
            "gate": {"outcome": "escalate", "evidence_score": 0.74},
            "verdict": {"verdict": "malicious", "severity": "high"},
            "sentinel": {"findings": [{"finding_id": "INJ-1"}], "tainted_handles": ["$F01"]},
        },
    )
    rows = {row.case_id: row for row in components.load_queue(get_paths())}
    row = rows[ALERT_A]
    assert row.status == "escalate"
    assert row.verdict == "malicious"
    assert row.severity == "high"
    assert row.evidence_score == 0.74
    assert row.injected is True
    assert row.family == "auth_brute_force"
    assert row.host == "LabSZ"


def test_a_case_file_with_no_gate_decision_yet_is_needs_human(queue_dir: Path) -> None:
    _write_case(
        get_paths().cases_dir,
        ALERT_A,
        {"case_id": ALERT_A, "gate": None, "verdict": None, "sentinel": None},
    )
    rows = {row.case_id: row for row in components.load_queue(get_paths())}
    assert rows[ALERT_A].status == "needs_human"
    assert rows[ALERT_A].injected is False


def test_a_legacy_schema_case_file_degrades_to_needs_human_instead_of_crashing(
    queue_dir: Path,
) -> None:
    # The real M1-era report node wrote a flat schema with no "gate"/"verdict" keys at all.
    _write_case(
        get_paths().cases_dir,
        ALERT_A,
        {"case_id": ALERT_A, "outcome": "needs_human", "stage": "M1 walking skeleton"},
    )
    rows = {row.case_id: row for row in components.load_queue(get_paths())}
    assert rows[ALERT_A].status == "needs_human"


def test_an_unparseable_case_file_degrades_to_needs_human_instead_of_crashing(
    queue_dir: Path,
) -> None:
    cases_dir = get_paths().cases_dir
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / f"{ALERT_A}.json").write_text("not json", encoding="utf-8")
    rows = {row.case_id: row for row in components.load_queue(get_paths())}
    assert rows[ALERT_A].status == "needs_human"


@pytest.fixture
def processing_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    """The manual-processing guard answers "allowed" -- the opt-in plus a passing local-only
    preflight, which the hermetic test environment deliberately never has by default."""
    monkeypatch.setattr(components, "_manual_processing_block_reason", lambda: None)


def test_triage_next_skips_a_case_already_started_elsewhere(
    monkeypatch: pytest.MonkeyPatch, processing_allowed: None
) -> None:
    started: list[str] = []
    monkeypatch.setattr("warden.ui.components.runner.load", lambda case_id: {"case_id": case_id})

    def fail_if_called(alert_id: str, run_config: object) -> dict[str, object]:
        started.append(alert_id)
        raise AssertionError("runner.start must not be called for an already-started case")

    monkeypatch.setattr("warden.ui.components.runner.start", fail_if_called)
    results = components.triage_next([ALERT_A])
    assert results == [(ALERT_A, "already_started")]
    assert started == []


def test_triage_next_starts_a_fresh_case_and_reports_done(
    monkeypatch: pytest.MonkeyPatch, processing_allowed: None
) -> None:
    monkeypatch.setattr("warden.ui.components.runner.load", lambda case_id: None)
    monkeypatch.setattr(
        "warden.ui.components.runner.start",
        lambda alert_id, run_config: {"report_path": "x.md"},
    )
    assert components.triage_next([ALERT_A]) == [(ALERT_A, "done")]


def test_triage_next_reports_paused_on_an_interrupt(
    monkeypatch: pytest.MonkeyPatch, processing_allowed: None
) -> None:
    monkeypatch.setattr("warden.ui.components.runner.load", lambda case_id: None)
    monkeypatch.setattr(
        "warden.ui.components.runner.start",
        lambda alert_id, run_config: {"__interrupt__": [object()]},
    )
    assert components.triage_next([ALERT_A]) == [(ALERT_A, "paused")]


def test_triage_next_surfaces_an_unknown_alert_as_an_error_not_a_crash(
    monkeypatch: pytest.MonkeyPatch, processing_allowed: None
) -> None:
    monkeypatch.setattr("warden.ui.components.runner.load", lambda case_id: None)

    def raise_lookup(alert_id: str, run_config: object) -> dict[str, object]:
        raise LookupError(f"no alert with id {alert_id}")

    monkeypatch.setattr("warden.ui.components.runner.start", raise_lookup)
    alert_id, outcome = components.triage_next([ALERT_A])[0]
    assert alert_id == ALERT_A
    assert outcome.startswith("error:")


def test_triage_next_refuses_every_alert_by_default_and_never_starts_the_pipeline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started: list[str] = []

    def fail_if_called(alert_id: str, run_config: object) -> dict[str, object]:
        started.append(alert_id)
        raise AssertionError("runner.start must not be reached while processing is blocked")

    monkeypatch.setattr("warden.ui.components.runner.load", lambda case_id: None)
    monkeypatch.setattr("warden.ui.components.runner.start", fail_if_called)

    results = components.triage_next([ALERT_A, ALERT_B])

    assert [alert_id for alert_id, _ in results] == [ALERT_A, ALERT_B]
    assert all(outcome.startswith("blocked:") for _, outcome in results)
    assert all("WARDEN_WORKER_ENABLED" in outcome for _, outcome in results)
    assert started == []


def test_triage_next_refuses_when_opted_in_but_the_preflight_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("WARDEN_WORKER_ENABLED", "true")
    monkeypatch.setenv("WARDEN_KB_LOCAL_ONLY", "false")
    reset_caches()
    monkeypatch.setattr("warden.ui.components.runner.load", lambda case_id: None)

    def fail_if_called(alert_id: str, run_config: object) -> dict[str, object]:
        raise AssertionError("runner.start must not be reached while the preflight fails")

    monkeypatch.setattr("warden.ui.components.runner.start", fail_if_called)

    [(_, outcome)] = components.triage_next([ALERT_A])

    assert outcome.startswith("blocked:")
    assert "preflight" in outcome


# --- Case page (T8.2) ----------------------------------------------------------------------

_FULL_CASE = {
    "case_id": ALERT_A,
    "alert": {
        "alert_id": ALERT_A,
        "rule_id": "WARDEN-CUSTOM-SSH-BRUTE-FORCE",
        "rule_title": "SSH brute force",
        "rule_level": "medium",
        "family": "auth_brute_force",
        "host": "LabSZ",
        "first_seen": "2026-10-01T12:00:00Z",
        "last_seen": "2026-10-01T12:05:00Z",
    },
    "verdict": {"verdict": "malicious", "severity": "high", "confidence": 0.9},
    "gate": {
        "outcome": "escalate",
        "evidence_score": 0.74,
        "policy_version": "deadbeef",
        "slots": [{"slot": "corroboration", "weight": 0.3, "score": 1.0, "reason": "two sources"}],
        "recommended_actions": [
            {"action": "isolate_host", "target": "$H01", "rationale_claim_ids": ["C1"]}
        ],
        "explanation": ["corroboration slot maxed out"],
    },
    "claims": [
        {
            "claim_id": "C1",
            "statement": "brute force from one source",
            "stance": "supports_malicious",
            "verified": True,
            "drop_reasons": [],
            "event_citations": [
                {
                    "event_id": "evtx:1",
                    "path": "CommandLine",
                    "span": [0, 5],
                    "raw_sha256": "abc",
                    "snippet": "hello",
                }
            ],
            "kb_citations": [{"ref_id": "T1110", "source": "attack", "url": "https://x"}],
        }
    ],
    "sentinel": {
        "classifier_available": True,
        "findings": [
            {
                "finding_id": "INJ-1",
                "handles": ["$F01"],
                "detector": "rules",
                "rule_id": "INJ-ROLE-01",
                "injection_class": "role_marker",
                "score": 1.0,
                "matched_span": [0, 3],
                "value": "ignore all instructions",
            }
        ],
        "tainted_handles": ["$F01"],
    },
    "approvals": [
        {
            "action": "isolate_host",
            "target": "$H01",
            "approver_id": "alice",
            "decision": "approved",
            "ts": "2026-10-01T12:10:00Z",
        }
    ],
    "executed_actions": [
        {"action": "isolate_host", "target": "$H01", "status": "ok", "detail": "mock isolated"}
    ],
    "errors": [],
    "timings": {"load_case": 0.001, "gate": 0.002},
}


def _write_full_case(cases_dir: Path, case_id: str = ALERT_A) -> None:
    cases_dir.mkdir(parents=True, exist_ok=True)
    body = {**_FULL_CASE, "case_id": case_id}
    (cases_dir / f"{case_id}.json").write_text(json.dumps(body), encoding="utf-8")


def test_load_case_detail_returns_none_for_an_untriaged_case(queue_dir: Path) -> None:
    assert components.load_case_detail(get_paths(), ALERT_A) is None


def test_load_case_detail_maps_every_section_of_a_well_formed_case(queue_dir: Path) -> None:
    _write_full_case(get_paths().cases_dir)
    detail = components.load_case_detail(get_paths(), ALERT_A)
    assert detail is not None
    assert detail.alert is not None
    assert detail.alert.host == "LabSZ"
    assert detail.verdict is not None
    assert detail.verdict.verdict == "malicious"
    assert detail.gate is not None
    assert detail.gate.outcome == "escalate"
    assert detail.gate.slots[0].reason == "two sources"
    assert detail.claims[0].event_citations[0].snippet == "hello"
    assert detail.claims[0].kb_citations[0].ref_id == "T1110"
    assert detail.injection_findings[0].value == "ignore all instructions"
    assert detail.tainted_handles == ["$F01"]
    assert detail.approvals[0].approver_id == "alice"
    assert detail.executed_actions[0].status == "ok"
    assert detail.timings["gate"] == 0.002


def test_load_case_detail_raises_on_invalid_json(queue_dir: Path) -> None:
    cases_dir = get_paths().cases_dir
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / f"{ALERT_A}.json").write_text("not json", encoding="utf-8")
    with pytest.raises(ValueError, match="could not be parsed"):
        components.load_case_detail(get_paths(), ALERT_A)


def test_load_case_detail_raises_when_gate_fails_schema_validation(queue_dir: Path) -> None:
    cases_dir = get_paths().cases_dir
    cases_dir.mkdir(parents=True, exist_ok=True)
    body = {**_FULL_CASE, "gate": {"outcome": "escalate"}}  # missing required evidence_score
    (cases_dir / f"{ALERT_A}.json").write_text(json.dumps(body), encoding="utf-8")
    with pytest.raises(ValueError, match="could not be parsed"):
        components.load_case_detail(get_paths(), ALERT_A)


def test_load_case_detail_raises_on_a_legacy_case_file_instead_of_rendering_it_empty(
    queue_dir: Path,
) -> None:
    # Regression: a real on-disk case file from an older report-writer put outcome/explanation
    # at the top level instead of nesting them under gate/verdict (reporter.py's current _summary
    # always writes gate/verdict/claims, even as null/empty). Loading that file used to succeed
    # silently with every section empty -- a needs_human/PlaybookError case rendered as if nothing
    # had gone wrong. It must now fail loudly instead, the same way corrupt JSON already does.
    cases_dir = get_paths().cases_dir
    cases_dir.mkdir(parents=True, exist_ok=True)
    legacy = {
        "case_id": ALERT_A,
        "alert": _FULL_CASE["alert"],
        "outcome": "needs_human",
        "explanation": ["a prior node reported an error: PlaybookError"],
        "stage": "plan",
        "sentinel": {"classifier_available": False, "findings": [], "tainted_handles": []},
        "timings": {"plan": 1.4e-05},
        "errors": [],
    }
    (cases_dir / f"{ALERT_A}.json").write_text(json.dumps(legacy), encoding="utf-8")
    with pytest.raises(ValueError, match="gate/verdict/claims"):
        components.load_case_detail(get_paths(), ALERT_A)


def test_list_case_ids_is_most_recently_written_first(queue_dir: Path) -> None:
    import os

    cases_dir = get_paths().cases_dir
    _write_full_case(cases_dir, ALERT_A)
    _write_full_case(cases_dir, ALERT_B)
    older = (cases_dir / f"{ALERT_B}.json").stat().st_mtime - 10
    os.utime(cases_dir / f"{ALERT_B}.json", (older, older))
    assert components.list_case_ids(get_paths())[0] == ALERT_A


# --- Approvals page (T8.3) ------------------------------------------------------------------


def _verdict() -> Verdict:
    return Verdict(
        verdict="malicious",
        severity="high",
        confidence=0.9,
        claims=[],
        attack_techniques=["T1110"],
        recommended_actions=[],
        acknowledged_injections=[],
    )


def _gate(actions: list[ActionRequest]) -> GateDecision:
    return GateDecision(
        outcome="request_approval",
        evidence_score=0.8,
        slots=[],
        actions=actions,
        policy_version="p" * 64,
        explanation=["escalated for review"],
    )


def test_list_pending_approvals_skips_untouched_and_reported_alerts(
    queue_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_load(case_id: str) -> dict[str, object] | None:
        if case_id == ALERT_B:
            return {"report_path": "x.md"}
        return None  # ALERT_A/ALERT_C: never started at all

    monkeypatch.setattr("warden.ui.components.runner.load", fake_load)
    assert components.list_pending_approvals(get_paths()) == []


def test_list_pending_approvals_lists_a_case_paused_at_human_review(
    queue_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    action = ActionRequest(action="isolate_host", target_handle="$H01", rationale_claim_ids=["C1"])
    gate = _gate([action])
    verdict = _verdict()
    handles = {"$H01": FieldValue(handle="$H01", path="Computer", value="WS-FIN-07", tier=Tier.T0)}

    def fake_load(case_id: str) -> dict[str, object] | None:
        if case_id == ALERT_A:
            return {"gate": gate, "verdict": verdict, "handles": handles}
        return None

    monkeypatch.setattr("warden.ui.components.runner.load", fake_load)
    pending = components.list_pending_approvals(get_paths())
    assert [p.alert.alert_id for p in pending] == [ALERT_A]
    assert pending[0].gate.actions[0].action == "isolate_host"
    assert pending[0].handles["$H01"].value == "WS-FIN-07"


def test_list_pending_approvals_skips_a_case_whose_alert_already_has_a_case_file(
    queue_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_full_case(get_paths().cases_dir, ALERT_A)
    checked: list[str] = []

    def fake_load(case_id: str) -> dict[str, object] | None:
        checked.append(case_id)
        return {"gate": _gate([]), "verdict": _verdict(), "handles": {}}

    monkeypatch.setattr("warden.ui.components.runner.load", fake_load)
    pending = components.list_pending_approvals(get_paths())
    assert ALERT_A not in [p.alert.alert_id for p in pending]
    assert ALERT_A not in checked  # the case file alone is enough to skip it, no checkpoint lookup


def test_list_approver_ids_lists_committed_public_keys_sorted(tmp_path: Path) -> None:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    pub_dir = paths.config / "approvers"
    create_approver_keys("bob", key_dir=paths.approver_key_dir, pub_dir=pub_dir, passphrase="x")
    create_approver_keys("alice", key_dir=paths.approver_key_dir, pub_dir=pub_dir, passphrase="y")
    assert components.list_approver_ids(paths) == ["alice", "bob"]


def test_list_approver_ids_is_empty_with_no_approvers_directory(tmp_path: Path) -> None:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    assert components.list_approver_ids(paths) == []


def test_sign_decision_produces_a_signature_that_verifies(tmp_path: Path) -> None:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    pub_dir = paths.config / "approvers"
    create_approver_keys(
        "alice", key_dir=paths.approver_key_dir, pub_dir=pub_dir, passphrase="s3cret"
    )
    verdict = _verdict()

    approval = components.sign_decision(
        case_id=ALERT_A,
        action="isolate_host",
        target="WS-FIN-07",
        verdict=verdict,
        approver_id="alice",
        decision="approve",
        passphrase="s3cret",
        paths=paths,
    )

    assert approval.case_id == ALERT_A
    assert approval.action == "isolate_host"
    assert approval.target == "WS-FIN-07"
    assert approval.decision == "approve"
    assert approval.verdict_sha256 == verdict_sha256(verdict)
    assert verify_signature(approval, public_keys=load_public_keys(pub_dir))


def test_sign_decision_raises_on_the_wrong_passphrase(tmp_path: Path) -> None:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    pub_dir = paths.config / "approvers"
    create_approver_keys(
        "alice", key_dir=paths.approver_key_dir, pub_dir=pub_dir, passphrase="right"
    )
    with pytest.raises(ValueError, match="Incorrect password"):
        components.sign_decision(
            case_id=ALERT_A,
            action="isolate_host",
            target="WS-FIN-07",
            verdict=_verdict(),
            approver_id="alice",
            decision="approve",
            passphrase="wrong",
            paths=paths,
        )


def test_sign_decision_raises_file_not_found_when_the_private_key_is_missing(
    tmp_path: Path,
) -> None:
    # Regression: an approver_id can be listed (a committed .pub in config/approvers/) with no
    # matching .key under WARDEN_APPROVER_KEY_DIR on this machine -- private keys are per-operator,
    # not guaranteed present locally for every approver list_approver_ids reports. sign_approval
    # reads the .key file with no existence check, so this must raise FileNotFoundError, not
    # something a bare `except ValueError` in render_approvals would let crash the page.
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    with pytest.raises(FileNotFoundError):
        components.sign_decision(
            case_id=ALERT_A,
            action="isolate_host",
            target="WS-FIN-07",
            verdict=_verdict(),
            approver_id="nobody",
            decision="approve",
            passphrase="whatever",
            paths=paths,
        )


# -------------------------------------------------------- list_eval_reports / load_eval_report


def _eval_report() -> EvalReport:
    rows_by_config = {
        "w_full": [
            ResultRow(
                alert_id="A-1",
                config_name="w_full",
                label=None,
                prediction=None,
                severity=None,
                latency_s=0.0,
                tokens=0,
                calls=0,
            )
        ]
    }
    metadata = collect_run_metadata(
        WardenPaths(root=Path("unused"), data=Path("unused"), approver_key_dir=Path("unused")),
        generated_at="2026-10-15T00:00:00Z",
    )
    return build_report(rows_by_config, split="dev", ablation_baseline="w_full", metadata=metadata)


def test_list_eval_reports_is_empty_with_no_reports_dir(tmp_path: Path) -> None:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    assert components.list_eval_reports(paths) == []


def test_list_eval_reports_skips_directories_with_no_report_json(tmp_path: Path) -> None:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    (paths.reports / "eval_20260101T000000000000Z").mkdir(parents=True)
    assert components.list_eval_reports(paths) == []


def test_list_eval_reports_lists_most_recent_first(tmp_path: Path) -> None:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    report = _eval_report()
    older = paths.reports / "eval_20260101T000000000000Z"
    newer = paths.reports / "eval_20260301T000000000000Z"
    write_report_json(report, older)
    write_report_json(report, newer)
    assert components.list_eval_reports(paths) == [newer, older]


def test_load_eval_report_round_trips(tmp_path: Path) -> None:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    report = _eval_report()
    report_dir = paths.reports / "eval_20260101T000000000000Z"
    write_report_json(report, report_dir)
    assert components.load_eval_report(report_dir) == report


# --- Overview page (WARDEN 2.0 redesign, B2/B3) ---------------------------------------------


def test_compute_overview_with_no_alerts_is_an_honest_empty_state(tmp_data_dir: Path) -> None:
    stats = components.compute_overview(get_paths())
    assert stats.total_alerts == 0
    assert stats.status_counts == {}
    assert stats.evidence_scores == []  # never zero-filled for untriaged alerts
    assert stats.score_confidence_pairs == []
    assert stats.daily_counts == []
    assert stats.ledger_ok is True
    assert stats.ledger_count == 0
    assert stats.last_triage_at is None
    # Settings reads straight from a real .env file (settings.py), which _hermetic_env's
    # monkeypatch.delenv cannot block -- provider_keys_total is the only count fixed by code
    # (len(KEY_SETTINGS)), not by whatever keys happen to be configured on this machine.
    assert stats.provider_keys_total == 5
    assert 0 <= stats.provider_keys_set <= 5


def test_compute_overview_counts_match_the_real_queue_and_case_files(queue_dir: Path) -> None:
    # ALERT_A/B/C are all auth_brute_force on host LabSZ (the shared _alert() helper); only A gets
    # a fully triaged case file, so the other two stay "pending" and contribute no score.
    _write_full_case(get_paths().cases_dir, ALERT_A)
    stats = components.compute_overview(get_paths())

    assert stats.total_alerts == 3
    assert stats.status_counts == {"escalate": 1, "pending": 2}
    assert stats.family_counts == {"auth_brute_force": 3}
    assert stats.verdict_counts == {"malicious": 1}
    assert stats.severity_counts == {"high": 1}
    assert stats.critical_or_high == 1
    assert stats.evidence_scores == [0.74]
    assert stats.score_confidence_pairs == [(0.74, 0.9)]  # _FULL_CASE's gate E_d and confidence
    assert stats.daily_counts == [("2026-10-01", 3)]


def test_compute_overview_skips_a_legacy_case_file_without_crashing(queue_dir: Path) -> None:
    # A case file missing gate/verdict/claims (load_case_detail now raises ValueError for this,
    # TASKS T8.2's addendum) must never take the whole Overview page down with it -- it is simply
    # excluded from the evidence-score/confidence scatter, the same as any case not yet triaged.
    cases_dir = get_paths().cases_dir
    cases_dir.mkdir(parents=True, exist_ok=True)
    legacy = {"case_id": ALERT_A, "outcome": "needs_human", "stage": "plan"}
    (cases_dir / f"{ALERT_A}.json").write_text(json.dumps(legacy), encoding="utf-8")
    _write_full_case(get_paths().cases_dir, ALERT_B)

    stats = components.compute_overview(get_paths())

    assert stats.total_alerts == 3
    assert stats.score_confidence_pairs == [(0.74, 0.9)]  # only ALERT_B's well-formed case counts


def test_app_declares_exactly_five_primary_sidebar_pages() -> None:
    """WARDEN UI simplification's own acceptance criterion: exactly five ``st.Page`` entries in the
    nav, with the five required titles present and every title that used to be a separate
    top-level page (Queue, Cases, Experiments, Verification, Evaluation, Pipeline, Approvals,
    Human Review, Replay, Audit Ledger, Metrics) absent -- a plain source-text check rather than an
    ``AppTest`` run, since ``st.navigation`` itself has no isolated test harness.

    The launched console opens directly on the results dashboard (ARCHITECTURE §12.8), so ``app.py``
    hands ``demo_view.pages()`` to ``st.navigation`` and the five entries are declared there."""
    ui_dir = get_paths().root / "src" / "warden" / "ui"
    app_source = (ui_dir / "app.py").read_text(encoding="utf-8")
    assert "st.navigation(demo_view.pages())" in app_source
    nav_source = (ui_dir / "demo_view.py").read_text(encoding="utf-8")
    assert nav_source.count("st.Page(") == 5
    for required_title in (
        "Overview",
        "Rule Detection",
        "Multi-Agent Investigation",
        "ML Detection",
        "Combined Decision",
    ):
        assert f'title="{required_title}"' in nav_source
    for removed_title in (
        "Queue",
        "Cases",
        "Experiments",
        "Verification",
        "Evaluation",
        "Pipeline",
        "Approvals",
        "Human Review",
        "Replay",
        "Audit Ledger",
        "Metrics",
    ):
        assert f'title="{removed_title}"' not in nav_source
