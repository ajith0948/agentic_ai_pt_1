"""Exercises the real Streamlit console pages via Streamlit's own ``AppTest`` harness (ARCHITECTURE
§12, TASKS T8.1-T8.4) -- running the actual page scripts under ``src/warden/ui/pages/``, not a
stand-in, and reading their rendered element tree the way a browser would.

Two groups, clearly separated:

- **Against the real local backend.** ``test_*_real_*`` tests below deliberately do *not* use
  ``tmp_data_dir``, so ``get_paths()`` resolves to the project's real ``data/`` -- the same
  ``warden.sqlite``/``cases/``/``ledger/ledger.jsonl`` a live ``uv run warden ui`` would read. This
  is the one deliberate exception to this project's hermetic-by-default test convention
  (``tests/conftest.py``'s ``_hermetic_env``): the point of these tests is literally "does the
  console work against whatever real local data is on disk right now." Every assertion compares the
  page's rendered output against an independent, direct read of that same data (row counts, case
  ids, ledger verify() result) rather than a hardcoded number, so these tests stay correct whether
  run against a freshly-cloned checkout with no data yet or a fully-populated one. None of them
  mutates anything: Queue/Case/Ledger only read, and the Replay page's own mutating "Replay" button
  (``governance.replay.replay_case``, which appends to the real ledger) is deliberately never
  clicked against the real backend here -- that interaction is covered below, against a
  monkeypatched ``replay_case``, the same pattern ``tests/unit/test_ui_components.py`` already uses
  for ``runner``.
- **Against isolated, synthetic data** (``tmp_data_dir``), for render paths the current real local
  data cannot exercise on its own: a case file with a verdict/gate/claims/injection
  findings/approvals (the one real case on disk predates that schema), and the Queue/Replay pages'
  button-click interactions, with ``warden.ui.components.runner``/``replay_case`` monkeypatched
  exactly as the existing unit suite already does, so no test here can reach a live LLM, the real
  ledger, or a real tool call.

The first ``AppTest.run()`` in a test session imports streamlit/pandas/pydantic cold (~10s observed
locally); subsequent runs in the same session are ~1-3s. ``_RUN_TIMEOUT`` is generous on purpose.
"""

from __future__ import annotations

import hashlib
import itertools
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest
from streamlit.testing.v1.errors import AppTestError

from warden.governance import triage_worker
from warden.governance.approvals import create_approver_keys
from warden.governance.audit_ledger import AuditLedger
from warden.governance.detection_history import DetectionHistoryStore, record_detection_run
from warden.governance.human_review import HumanReviewStore, record_review
from warden.governance.replay import ReplayReport, ReplayStep
from warden.governance.run_history import RunHistoryStore, record_run
from warden.governance.triage_worker import WorkerPreflight, WorkerStatus
from warden.ingest.event_store import EventStore
from warden.ml.train import MIN_TRAINING_EVENTS, run_training
from warden.models.alerts import Alert
from warden.models.detection import RuleResult
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.gate import GateDecision
from warden.models.provider_policy import RuntimeReadiness
from warden.models.verdict import ActionRequest, Verdict
from warden.paths import WardenPaths, get_paths, reset_caches
from warden.ui import components

_PAGES = get_paths().root / "src" / "warden" / "ui" / "pages"
OVERVIEW_PAGE = str(_PAGES / "0_Overview.py")
QUEUE_PAGE = str(_PAGES / "1_Queue.py")
CASE_PAGE = str(_PAGES / "2_Case.py")
APPROVALS_PAGE = str(_PAGES / "3_Approvals.py")
REPLAY_PAGE = str(_PAGES / "4_Replay.py")
LEDGER_PAGE = str(_PAGES / "5_Ledger.py")
EXPERIMENTS_PAGE = str(_PAGES / "7_Experiments.py")
VERIFICATION_PAGE = str(_PAGES / "8_Verification.py")
EVALUATION_PAGE = str(_PAGES / "9_Evaluation.py")
PIPELINE_PAGE = str(_PAGES / "10_Pipeline.py")
HUMAN_REVIEW_PAGE = str(_PAGES / "11_HumanReview.py")
RULE_DETECTION_PAGE = str(_PAGES / "12_RuleDetection.py")
MULTI_AGENT_PAGE = str(_PAGES / "13_MultiAgentInvestigation.py")
ML_DETECTION_PAGE = str(_PAGES / "14_MLDetectionLab.py")
COMBINED_RESULTS_PAGE = str(_PAGES / "15_CombinedResults.py")

_RUN_TIMEOUT = 60


@pytest.fixture(autouse=True)
def _reset_background_worker() -> Iterator[None]:
    """``app.py``/the Overview page starts the automatic triage worker via a process-wide
    singleton (``governance/triage_worker.py``'s ``get_worker``) behind ``st.cache_resource``
    (WARDEN -- "final productization" directive, item 4) -- both caches persist across tests in
    the same pytest process, so without this reset the *first* test to load any page here would
    permanently bind every later test's worker to that first test's now-deleted ``tmp_data_dir``.
    Reset before and after each test, mirroring ``tests/conftest.py``'s own ``_hermetic_env``
    pattern for ``warden.paths``'s caches."""
    components._ensure_background_worker.clear()
    triage_worker.reset_worker_singleton_for_tests()
    yield
    components._ensure_background_worker.clear()
    triage_worker.reset_worker_singleton_for_tests()


@pytest.fixture
def processing_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    """The manual-processing guard answers "allowed" (opt-in on + passing local-only preflight),
    which the hermetic test environment deliberately never has by default. For tests that drive a
    monkeypatched ``runner.start`` through a real UI button."""
    monkeypatch.setattr(components, "_manual_processing_block_reason", lambda: None)
    monkeypatch.setattr(components, "_manual_runtime_block_reason", lambda: None)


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


# --- against the real local backend --------------------------------------------------------


def test_overview_page_matches_a_direct_compute_overview_call() -> None:
    expected = components.compute_overview(get_paths())

    at = AppTest.from_file(OVERVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert at.title[0].value == "Overview"
    # The Dashboard section is the default secondary-nav choice, so its five KPIs render first.
    assert at.radio[0].value == "Dashboard"
    metrics_by_label = {m.label: m.value for m in at.metric}
    assert set(metrics_by_label) >= {
        "Total cases",
        "Rule-based detection",
        "Multi-agent investigation",
        "ML detection",
        "Combined verdicts",
    }
    # Total cases counts the same unique alerts OverviewStats.total_alerts does.
    assert metrics_by_label["Total cases"] == str(expected.total_alerts)
    subheaders = [s.value for s in at.subheader]
    assert subheaders == [
        "How WARDEN works",
        "Detection methods",
        "Combined Decision preview",
        "Automatic processing (background worker)",
        "Process not-yet-evaluated alerts",
        "Cross-method detection summary",
        "Alert disposition",
        "Alerts by family",
        "Evidence score distribution",
        "Evidence score vs. confidence",
        "Alert volume over time",
        "Family x day heatmap",
        "AI vs. human decisions",
        "System health",
    ]


def test_overview_secondary_sections_reach_queue_case_ledger_and_pipeline(
    tmp_data_dir: Path,
) -> None:
    """The four capabilities folded out of the primary sidebar (Alert Queue, Case Detail, Audit
    Ledger, Pipeline Efficiency) must still be reachable from Overview's own secondary nav, and
    only the selected section's content renders -- never more than one section's page body."""
    EventStore(get_paths().warden_db)

    at = AppTest.from_file(OVERVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    at.radio[0].set_value("Alert Queue").run(timeout=_RUN_TIMEOUT)
    assert not at.exception
    assert any(h.value == "Queue" for h in at.title)
    assert not any(h.value == "How WARDEN works" for h in at.subheader)

    at.radio[0].set_value("Audit Ledger").run(timeout=_RUN_TIMEOUT)
    assert not at.exception
    assert any(h.value == "Audit Ledger & Evidence Trail" for h in at.title)


def test_overview_pending_alerts_section_shows_an_honest_empty_state_with_nothing_pending(
    tmp_data_dir: Path,
) -> None:
    EventStore(get_paths().warden_db)  # an empty store: nothing is pending

    at = AppTest.from_file(OVERVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert any(h.value == "Process not-yet-evaluated alerts" for h in at.subheader)
    assert any("has already been evaluated" in c.value for c in at.caption)
    # Nothing to confirm or click when there is nothing pending: the only button on the page is the
    # read-only "Check local runtime now" diagnostic, never a processing control.
    assert [b.key for b in at.button] == ["check_runtime_button"]
    assert len(at.checkbox) == 0


def test_overview_pending_alerts_section_lists_eligible_alerts_and_never_auto_triages(
    tmp_data_dir: Path,
) -> None:
    """Section 6's operator action must be visible and informative, but merely loading the page
    must never call the real multi-agent investigation -- confirmed here by never clicking the
    button and asserting no case file or run-history record appears just from ``at.run()``."""
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.store_alerts([_alert("a" * 32), _alert("b" * 32)])

    at = AppTest.from_file(OVERVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert any("2 alert(s) have not been evaluated" in c.value for c in at.caption)
    assert any(c.label == "Process not-yet-evaluated alerts" for c in at.button)
    assert not paths.run_history_file.exists()
    assert not (paths.cases_dir / f"{'a' * 32}.json").exists()


def test_overview_manual_processing_is_refused_by_default_and_the_button_cannot_be_pressed(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Default configuration (opt-in off): the section says why and the button is disabled -- a
    browser user cannot press it (``AppTest`` refuses to, exactly as a browser would)."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])

    def must_not_start(alert_id: str, run_config: object) -> dict[str, object]:
        raise AssertionError("runner.start must not be reached while processing is blocked")

    monkeypatch.setattr("warden.ui.components.runner.start", must_not_start)

    at = AppTest.from_file(OVERVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert any("Manual processing is refused" in w.value for w in at.warning)
    assert any("WARDEN_WORKER_ENABLED" in w.value for w in at.warning)
    assert at.button(key="pending_alerts_button").disabled is True

    at.checkbox(key="pending_alerts_confirm").check().run(timeout=_RUN_TIMEOUT)
    assert at.button(key="pending_alerts_button").disabled is True  # confirming does not unlock it
    with pytest.raises(AppTestError, match="disabled"):
        at.button(key="pending_alerts_button").click()
    assert not paths.run_history_file.exists()
    assert not (paths.cases_dir / f"{'a' * 32}.json").exists()


def test_overview_manual_processing_rechecks_the_guard_at_click_time(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A disabled widget is only a display hint: the enforcement is the re-check inside the click
    handler. The guard here answers "allowed" while the page renders (so the button is enabled and
    the click is delivered) and "blocked" by the time the click is handled -- the case a stale page
    or a configuration change between render and click would produce. Guard calls, in order: run 1
    render, run 2 (confirm) render, run 3 render, then run 3's click-time re-check."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    started: list[str] = []
    answers = itertools.chain([None, None, None], itertools.repeat("blocked at click time"))
    monkeypatch.setattr(components, "_manual_processing_block_reason", lambda: next(answers))

    def must_not_start(alert_id: str, run_config: object) -> dict[str, object]:
        started.append(alert_id)
        raise AssertionError("runner.start must not be reached once the guard says blocked")

    monkeypatch.setattr("warden.ui.components.runner.start", must_not_start)

    at = AppTest.from_file(OVERVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    assert at.button(key="pending_alerts_button").disabled is True  # until confirmed
    at.checkbox(key="pending_alerts_confirm").check().run(timeout=_RUN_TIMEOUT)
    assert at.button(key="pending_alerts_button").disabled is False  # allowed at render time
    at.button(key="pending_alerts_button").click().run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert started == []
    assert not paths.run_history_file.exists()
    assert not (paths.cases_dir / f"{'a' * 32}.json").exists()
    shown = [row for df in at.dataframe for row in df.value.to_dict("records")]
    assert any(
        row.get("Status") == "blocked" and "blocked at click time" in row.get("Detail", "")
        for row in shown
    )


def test_overview_manual_processing_still_runs_when_opted_in_and_the_preflight_passes(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch, processing_allowed: None
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    started: list[str] = []

    def fake_start(alert_id: str, run_config: object) -> dict[str, object]:
        started.append(alert_id)
        paths.cases_dir.mkdir(parents=True, exist_ok=True)
        (paths.cases_dir / f"{alert_id}.json").write_text(
            json.dumps({"case_id": alert_id, "errors": []}), encoding="utf-8"
        )
        return {"report_path": "x.md"}

    monkeypatch.setattr("warden.ui.components.runner.start", fake_start)

    at = AppTest.from_file(OVERVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    assert not any("Manual processing is refused" in w.value for w in at.warning)
    assert at.button(key="pending_alerts_button").disabled is True  # until confirmed

    at.checkbox(key="pending_alerts_confirm").check().run(timeout=_RUN_TIMEOUT)
    at.button(key="pending_alerts_button").click().run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert started == ["a" * 32]


_PREFLIGHT_REASON = "WARDEN_KB_LOCAL_ONLY is not enabled in the effective settings"
_ALL_WORKER_LABELS = {"DISABLED", "BLOCKED", "RUNNING", "STOPPED"}


def _worker_line(at: AppTest) -> str:
    return next(m.value for m in at.markdown if m.value.startswith("**Worker**"))


def test_overview_reports_the_worker_disabled_by_default_and_still_shows_the_backlog(
    tmp_data_dir: Path,
) -> None:
    """Default configuration, real worker object: opening Overview shows ``Worker: DISABLED``,
    starts no thread, claims nothing, and the read-only backlog metrics still count the waiting
    alert."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])

    at = AppTest.from_file(OVERVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    line = _worker_line(at)
    assert "DISABLED" in line
    assert not [other for other in _ALL_WORKER_LABELS - {"DISABLED"} if other in line]
    assert any("WARDEN_WORKER_ENABLED=true" in i.value for i in at.info)
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Queued for automatic processing"] == "1"
    assert "Automation failed (exhausted retries)" in metrics
    assert "Checkpointed, awaiting human review" in metrics
    assert not paths.run_history_file.exists()  # nothing was claimed or attempted
    assert not (paths.cases_dir / f"{'a' * 32}.json").exists()
    worker = triage_worker.get_worker(paths, components.get_settings())
    assert worker.status().state == "disabled"
    assert worker._thread is None


@pytest.mark.parametrize(
    ("enabled", "running", "preflight_ok", "expected"),
    [
        (False, False, True, "DISABLED"),
        (False, False, False, "DISABLED"),
        (True, True, False, "BLOCKED"),
        (True, True, True, "RUNNING"),
        (True, False, True, "STOPPED"),
    ],
)
def test_overview_renders_each_worker_state_as_its_own_distinct_badge(
    tmp_data_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    enabled: bool,
    running: bool,
    preflight_ok: bool,
    expected: str,
) -> None:
    status = WorkerStatus(
        enabled=enabled,
        running=running,
        preflight=WorkerPreflight(
            ok=preflight_ok, reasons=[] if preflight_ok else [_PREFLIGHT_REASON]
        ),
        ticks=0,
    )
    monkeypatch.setattr(components, "ensure_background_worker_started", lambda: status)
    EventStore(get_paths().warden_db)

    at = AppTest.from_file(OVERVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    line = _worker_line(at)
    assert expected in line
    assert not [other for other in _ALL_WORKER_LABELS - {expected} if other in line]
    # The backlog metrics are independent of the worker: present in every state.
    assert "Queued for automatic processing" in {m.label for m in at.metric}
    if expected == "DISABLED":
        assert any("WARDEN_WORKER_ENABLED=true" in i.value for i in at.info)
        assert not any(_PREFLIGHT_REASON in w.value for w in at.warning)  # not shown as a fault
    elif expected == "BLOCKED":
        assert any(_PREFLIGHT_REASON in w.value for w in at.warning)
        assert not any("WARDEN_WORKER_ENABLED=true" in i.value for i in at.info)


_SECRET = "sk-test-SENTINEL-do-not-leak-0123456789"


def _use_the_local_policy(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch, **cloud_keys: str
) -> None:
    """The effective settings select the enriched local KB (stand-in files in the isolated data
    folder) and carry the given cloud keys. OS variables outrank the developer's real ``.env``, and
    an empty value counts as unset, so nothing from that file leaks into the page under test."""
    index = tmp_data_dir / "kb_local_enriched"
    (index / "qdrant").mkdir(parents=True)
    (index / "chunks.jsonl").write_text("{}\n", encoding="utf-8")
    (index / "embeddings.sqlite").write_bytes(b"")
    monkeypatch.setenv("WARDEN_KB_LOCAL_ONLY", "true")
    monkeypatch.setenv("WARDEN_KB_LOCAL_INDEX", "enriched")
    for name in ("GEMINI_API_KEY", "GEMINI_API_KEY_EXTRA", "GROQ_API_KEY"):
        monkeypatch.setenv(name, cloud_keys.get(name, ""))
    reset_caches()


def _every_visible_string(at: AppTest) -> str:
    texts = [
        e.value for group in (at.markdown, at.caption, at.info, at.warning, at.error) for e in group
    ]
    texts += [df.value.to_string() for df in at.dataframe]
    return " ".join(texts)


def test_overview_describes_the_active_provider_routes_and_names_unused_cloud_keys(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_the_local_policy(tmp_data_dir, monkeypatch, GEMINI_API_KEY=_SECRET, GROQ_API_KEY=_SECRET)
    EventStore(get_paths().warden_db)

    at = AppTest.from_file(OVERVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    table = next(
        df.value for df in at.dataframe if "Provider: model (fallback order)" in df.value.columns
    )
    rows = {row["Stage"]: row for row in table.to_dict("records")}
    for stage in ("Field analyst", "Behavioral analyst", "Adjudicator", "KB retrieval"):
        assert rows[stage]["Runs"] == "Local"
        assert rows[stage]["Policy"] == "allowed"
        assert rows[stage]["Provider: model (fallback order)"].startswith("ollama: ")
    assert rows["Injection classifier"]["Runs"] == "Not active"
    # The cloud keys are present but no active route uses them: listed by name, never blocking.
    note = next(c.value for c in at.caption if "used by no active route" in c.value)
    assert "GEMINI_API_KEY" in note
    assert "GROQ_API_KEY" in note
    assert any("Every active route is local" in c.value for c in at.caption)
    assert _SECRET not in _every_visible_string(at)
    assert any("**Provider preflight**" in m.value and "ok" in m.value for m in at.markdown)


def test_overview_runtime_check_button_reports_an_unreachable_local_service(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_the_local_policy(tmp_data_dir, monkeypatch)
    EventStore(get_paths().warden_db)
    daemon_down = RuntimeReadiness(
        ok=False,
        reasons=[
            "the local Ollama daemon is not reachable (ConnectError); start it with `ollama serve`"
        ],
    )
    monkeypatch.setattr(components, "_runtime_readiness", lambda: daemon_down)

    at = AppTest.from_file(OVERVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    assert any("not checked yet" in m.value for m in at.markdown)  # no probe on a page render
    assert not any("ollama serve" in w.value for w in at.warning)

    at.button(key="check_runtime_button").click().run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert any("unavailable" in m.value for m in at.markdown)
    assert any("ollama serve" in w.value for w in at.warning)


def test_overview_blocks_a_policy_violation_and_says_which_route(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A threat-intel key makes that route active; the shipped policy lists no provider for it, so
    the preflight reports exactly that route and nothing about the unrelated cloud keys."""
    _use_the_local_policy(tmp_data_dir, monkeypatch)
    monkeypatch.setenv("VT_API_KEY", _SECRET)
    reset_caches()
    EventStore(get_paths().warden_db)

    at = AppTest.from_file(OVERVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    text = _every_visible_string(at)
    assert "'virustotal'" in text
    assert "does not allow" in text
    assert _SECRET not in text


def test_queue_page_renders_every_real_alert_without_crashing() -> None:
    paths = get_paths()
    expected_rows = len(EventStore(paths.warden_db).load_alerts())

    at = AppTest.from_file(QUEUE_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert at.title[0].value == "Queue"
    assert len(at.dataframe[0].value) == expected_rows


def test_case_page_renders_every_real_case_without_crashing() -> None:
    paths = get_paths()
    case_ids = components.list_case_ids(paths)

    at = AppTest.from_file(CASE_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    if not case_ids:
        assert len(at.info) == 1
        return
    assert at.selectbox[0].options == case_ids
    assert any(s.value == "Timeline" for s in at.subheader)


def test_ledger_page_matches_a_direct_ledger_verify_call() -> None:
    paths = get_paths()
    expected = AuditLedger(paths.ledger_file).verify(
        anchors_file=paths.reports / "ledger_anchors.txt"
    )

    at = AppTest.from_file(LEDGER_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    if expected.ok:
        assert at.success[0].value == f"Ledger OK: {expected.count} entries"
    else:
        assert at.error[0].value == f"Ledger BROKEN: {expected.error}"


def test_replay_page_initial_render_lists_every_real_case() -> None:
    paths = get_paths()
    case_ids = components.list_case_ids(paths)

    at = AppTest.from_file(REPLAY_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    if not case_ids:
        assert len(at.info) == 1
        return
    assert at.selectbox[0].options == case_ids
    assert at.button[0].label == "Replay"


# --- against isolated, synthetic data -------------------------------------------------------

_RICH_CASE_ID = "e" * 32
_RICH_CASE = {
    "case_id": _RICH_CASE_ID,
    "alert": {
        "alert_id": _RICH_CASE_ID,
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


def test_case_page_renders_every_section_of_a_rich_case(tmp_data_dir: Path) -> None:
    # The one real case on disk predates verdict/gate/claims (ARCHITECTURE §15's M1 skeleton era),
    # so only a synthetic, fully-populated case file can exercise render_case()'s richer sections.
    cases_dir = get_paths().cases_dir
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / f"{_RICH_CASE_ID}.json").write_text(json.dumps(_RICH_CASE), encoding="utf-8")

    at = AppTest.from_file(CASE_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    subheaders = [s.value for s in at.subheader]
    assert "Verdict: malicious / high" in subheaders
    assert "Gate: escalate (E_d = 0.74)" in subheaders
    assert "Injection findings (1)" in subheaders
    assert "Claims (1)" in subheaders
    assert "Evidence score slots" in subheaders
    assert "Approvals and execution" in subheaders
    # _render_finding's span marker -- st.error reused for emphasis, not an actual page error.
    assert [e.value for e in at.error] == ["Matched span:"]


def test_case_page_shows_an_error_for_a_legacy_case_file_instead_of_rendering_it_empty(
    tmp_data_dir: Path,
) -> None:
    # The real case on disk this project started from (ARCHITECTURE §15's M1 skeleton era) put
    # outcome/explanation at the top level instead of nesting them under gate/verdict, and
    # load_case_detail used to load it silently with every section empty -- a needs_human case
    # rendered as if nothing had gone wrong. The page must show a clear error instead.
    legacy_id = "f" * 32
    legacy = {
        "case_id": legacy_id,
        "alert": {**_RICH_CASE["alert"], "alert_id": legacy_id},
        "outcome": "needs_human",
        "explanation": ["a prior node reported an error: PlaybookError"],
        "stage": "plan",
        "sentinel": {"classifier_available": False, "findings": [], "tainted_handles": []},
        "timings": {"plan": 1.4e-05},
        "errors": [],
    }
    cases_dir = get_paths().cases_dir
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / f"{legacy_id}.json").write_text(json.dumps(legacy), encoding="utf-8")

    at = AppTest.from_file(CASE_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert len(at.error) == 1
    assert "gate/verdict/claims" in at.error[0].value
    assert not at.subheader  # no Timeline, no Verdict/Gate -- the page stopped at the error


def test_queue_page_search_narrows_the_table_to_matching_alerts(tmp_data_dir: Path) -> None:
    when = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
    store = EventStore(get_paths().warden_db)
    store.store_alerts(
        [
            Alert(
                alert_id="ssh-alert-1" + "0" * 21,
                rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
                rule_title="SSH brute force",
                rule_level="medium",
                rule_tags=[],
                family="auth_brute_force",
                host="web01",
                first_seen=when,
                last_seen=when,
                trigger_event_ids=[],
                context_event_ids=[],
            ),
            Alert(
                alert_id="web-alert-1" + "0" * 21,
                rule_id="WARDEN-CUSTOM-WEB-SCAN",
                rule_title="Web scan",
                rule_level="low",
                rule_tags=[],
                family="web_attack",
                host="webserver02",
                first_seen=when,
                last_seen=when,
                trigger_event_ids=[],
                context_event_ids=[],
            ),
        ]
    )

    at = AppTest.from_file(QUEUE_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    assert len(at.dataframe[0].value) == 2

    at.text_input[0].set_value("webserver02")
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert len(at.dataframe[0].value) == 1
    assert at.dataframe[0].value["Host"].iloc[0] == "webserver02"


def test_queue_page_triage_button_shows_a_toast_that_survives_the_rerun(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch, processing_allowed: None
) -> None:
    # Regression test: st.success/warning/info/error called right before st.rerun() render into
    # the pre-rerun delta tree, which the rerun immediately discards -- the user never sees them.
    # render_queue() was fixed to use st.toast(), the one notification kind that survives a rerun.
    store = EventStore(get_paths().warden_db)
    store.store_alerts([_alert("pending-alert")])
    monkeypatch.setattr("warden.ui.components.runner.load", lambda case_id: None)
    monkeypatch.setattr(
        "warden.ui.components.runner.start",
        lambda alert_id, run_config: {"report_path": "x.md"},
    )

    at = AppTest.from_file(QUEUE_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    at.number_input[0].set_value(1).run(timeout=_RUN_TIMEOUT)
    at.button[0].click().run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert [t.value for t in at.toast] == ["pending-alert: triaged"]
    assert len(at.success) == 0


def test_approvals_page_shows_an_error_for_a_missing_private_key_instead_of_crashing(
    tmp_data_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Regression: list_approver_ids reports anyone with a committed .pub, but private keys are
    # per-operator and sign_approval reads the .key file with no existence check (approvals.py).
    # An approver listed with no matching .key locally used to crash the page with a raw
    # FileNotFoundError traceback instead of the st.error render_approvals already shows for a
    # wrong passphrase. The isolated WardenPaths below is never the real config/approvers/.
    case_id = "g" * 32
    store = EventStore(get_paths().warden_db)
    store.store_alerts([_alert(case_id)])

    action = ActionRequest(action="isolate_host", target_handle="$H01", rationale_claim_ids=[])
    gate = GateDecision(
        outcome="request_approval",
        evidence_score=0.8,
        slots=[],
        actions=[action],
        policy_version="p" * 64,
        explanation=["escalated for review"],
    )
    verdict = Verdict(
        verdict="malicious",
        severity="high",
        confidence=0.9,
        claims=[],
        attack_techniques=["T1110"],
        recommended_actions=[],
        acknowledged_injections=[],
    )
    handles = {"$H01": FieldValue(handle="$H01", path="Computer", value="WS-FIN-07", tier=Tier.T0)}

    isolated = WardenPaths(
        root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys"
    )
    pub_dir = isolated.config / "approvers"
    create_approver_keys(
        "nobody", key_dir=isolated.approver_key_dir, pub_dir=pub_dir, passphrase="x"
    )
    (isolated.approver_key_dir / "nobody.key").unlink()  # key missing locally; .pub stays listed

    monkeypatch.setattr("warden.ui.components.get_paths", lambda: isolated)
    monkeypatch.setattr(
        "warden.ui.components.runner.load",
        lambda cid: {"gate": gate, "verdict": verdict, "handles": handles},
    )

    at = AppTest.from_file(APPROVALS_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    # Form widgets only commit on the submit rerun -- setting the passphrase and clicking the
    # form's own submit button must happen in the same cycle, not two separate .run()s, or the
    # text_input's value never reaches session_state before the button triggers the rerun.
    at.text_input[0].set_value("whatever")
    at.button[0].click()
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert any("Could not sign" in e.value for e in at.error)


def test_replay_page_shows_all_steps_match_when_the_report_is_ok(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id = "r" * 32
    cases_dir = get_paths().cases_dir
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / f"{case_id}.json").write_text(json.dumps({"case_id": case_id}), encoding="utf-8")
    report = ReplayReport(
        case_id=case_id,
        ok=True,
        steps=[
            ReplayStep(
                index=0,
                node="field_analyst",
                match=True,
                recorded_output_sha256="a" * 64,
                replayed_output_sha256="a" * 64,
            )
        ],
        error=None,
    )
    monkeypatch.setattr("warden.ui.components.replay_case", lambda case_id: report)

    at = AppTest.from_file(REPLAY_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    at.button[0].click().run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert [s.value for s in at.subheader] == ["All steps match"]
    assert len(at.error) == 0


def test_replay_page_shows_mismatch_detected_when_the_report_is_not_ok(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_id = "r" * 32
    cases_dir = get_paths().cases_dir
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / f"{case_id}.json").write_text(json.dumps({"case_id": case_id}), encoding="utf-8")
    report = ReplayReport(
        case_id=case_id,
        ok=False,
        steps=[
            ReplayStep(
                index=0,
                node="field_analyst",
                match=False,
                recorded_output_sha256="a" * 64,
                replayed_output_sha256="b" * 64,
            )
        ],
        error="CassetteMiss: no recording for this case",
    )
    monkeypatch.setattr("warden.ui.components.replay_case", lambda case_id: report)

    at = AppTest.from_file(REPLAY_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    at.button[0].click().run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert [s.value for s in at.subheader] == ["Mismatch detected"]
    assert at.error[0].value == "CassetteMiss: no recording for this case"


# --- Case page: Run triage again (WARDEN judge-ready UI pass, Page B) -----------------------


def test_case_page_run_triage_again_is_gated_and_records_history(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch, processing_allowed: None
) -> None:
    cases_dir = get_paths().cases_dir
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / f"{_RICH_CASE_ID}.json").write_text(json.dumps(_RICH_CASE), encoding="utf-8")

    calls: list[str] = []
    monkeypatch.setattr("warden.ui.components.runner.load", lambda case_id: None)

    def fake_start(alert_id: str, run_config: object) -> dict[str, object]:
        calls.append(alert_id)
        return {"report_path": "x.md"}

    monkeypatch.setattr("warden.ui.components.runner.start", fake_start)

    at = AppTest.from_file(CASE_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    assert any(s.value == "Run triage again" for s in at.subheader)

    run_button = next(b for b in at.button if b.key == f"run_triage_{_RICH_CASE_ID}")
    assert run_button.disabled is True  # unconfirmed -- a browser user could not click this

    confirm = next(c for c in at.checkbox if c.key == f"confirm_triage_{_RICH_CASE_ID}")
    confirm.set_value(True).run(timeout=_RUN_TIMEOUT)
    run_button_2 = next(b for b in at.button if b.key == f"run_triage_{_RICH_CASE_ID}")
    assert run_button_2.disabled is False
    run_button_2.click().run(timeout=_RUN_TIMEOUT)

    assert calls == [_RICH_CASE_ID]
    records = RunHistoryStore(get_paths().run_history_file).list_all()
    assert len(records) == 1
    assert records[0].case_id == _RICH_CASE_ID
    assert records[0].run_type == "triage"


# --- Ledger / Evidence trail page (WARDEN judge-ready UI pass, Page H) ----------------------


def test_case_page_run_triage_again_is_refused_and_records_nothing_when_blocked(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refused click must leave no trace: no pipeline start, and no run-history record -- a
    ``success`` record would reset that alert's consecutive-failure streak (the automatic retry
    cap reads this log), and a ``failed`` one would count against it."""
    cases_dir = get_paths().cases_dir
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / f"{_RICH_CASE_ID}.json").write_text(json.dumps(_RICH_CASE), encoding="utf-8")
    monkeypatch.setattr("warden.ui.components.runner.load", lambda case_id: None)

    def must_not_start(alert_id: str, run_config: object) -> dict[str, object]:
        raise AssertionError("runner.start must not be reached while processing is blocked")

    monkeypatch.setattr("warden.ui.components.runner.start", must_not_start)
    case_bytes = (cases_dir / f"{_RICH_CASE_ID}.json").read_bytes()

    at = AppTest.from_file(CASE_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    confirm = next(c for c in at.checkbox if c.key == f"confirm_triage_{_RICH_CASE_ID}")
    confirm.set_value(True).run(timeout=_RUN_TIMEOUT)
    next(b for b in at.button if b.key == f"run_triage_{_RICH_CASE_ID}").click().run(
        timeout=_RUN_TIMEOUT
    )

    assert not at.exception
    assert not get_paths().run_history_file.exists()
    assert (cases_dir / f"{_RICH_CASE_ID}.json").read_bytes() == case_bytes


def test_ledger_page_shows_the_evidence_timeline_joining_all_sources(tmp_data_dir: Path) -> None:
    paths = get_paths()
    case_id = "evidence-case-1"
    AuditLedger(paths.ledger_file).append(
        case_id=case_id, node="report", kind="node", data={"output_sha256": "a" * 64}
    )
    record_run(
        RunHistoryStore(paths.run_history_file),
        run_type="triage",
        label="Triage evidence-case-1",
        started_at=datetime.now(UTC),
        status="success",
        case_id=case_id,
    )
    record_review(
        HumanReviewStore(paths.human_review_file),
        case_id=case_id,
        reviewer_id="alice",
        ai_verdict="malicious",
        ai_severity="high",
        ai_confidence=0.9,
        ai_gate_outcome="escalate",
        human_decision="malicious",
    )

    at = AppTest.from_file(LEDGER_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert at.title[0].value == "Audit Ledger & Evidence Trail"
    table = at.dataframe[0].value
    assert set(table["Source"]) == {"ledger", "run_history", "human_review"}


# --- Experiments and Results page (WARDEN judge-ready UI pass, Page C) ----------------------


def test_experiments_page_shows_the_honest_empty_state(tmp_data_dir: Path) -> None:
    at = AppTest.from_file(EXPERIMENTS_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert at.title[0].value == "Experiments and Results"
    assert any("No evaluation harness run has happened yet" in i.value for i in at.info)
    assert any("No operational action has been run" in i.value for i in at.info)


def test_experiments_page_lists_recorded_operational_runs(tmp_data_dir: Path) -> None:
    paths = get_paths()
    record_run(
        RunHistoryStore(paths.run_history_file),
        run_type="data_ingest",
        label="warden data ingest",
        started_at=datetime.now(UTC),
        status="success",
        detail="stored 5 events",
    )

    at = AppTest.from_file(EXPERIMENTS_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert len(at.dataframe) == 1
    assert at.dataframe[0].value["Label"].iloc[0] == "warden data ingest"


# --- Verification Center page (WARDEN judge-ready UI pass, Page D) --------------------------


def test_verification_page_runs_safe_offline_checks_and_records_history(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    at = AppTest.from_file(VERIFICATION_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    offline_button = next(b for b in at.button if b.label == "Run all safe offline checks")
    offline_button.click().run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    records = RunHistoryStore(paths.run_history_file).list_all()
    assert {r.run_type for r in records} == {"doctor_offline", "ledger_verify"}


def test_verification_page_live_check_requires_explicit_confirmation(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[list[str]] = []

    def fake_run_checks(paths: object, check_ids: list[str], *, history: object) -> list[object]:
        calls.append(check_ids)
        return []

    monkeypatch.setattr("warden.ui.components.verification_center.run_checks", fake_run_checks)

    at = AppTest.from_file(VERIFICATION_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    live_button = next(b for b in at.button if b.label == "Run provider live check")
    assert live_button.disabled is True  # unconfirmed -- a browser user could not click this
    assert calls == []

    confirm = next(c for c in at.checkbox if c.key == "vc_live_confirm")
    confirm.set_value(True).run(timeout=_RUN_TIMEOUT)
    live_button_2 = next(b for b in at.button if b.label == "Run provider live check")
    assert live_button_2.disabled is False
    live_button_2.click().run(timeout=_RUN_TIMEOUT)
    assert calls == [["provider_live"]]


# --- Detection Loss & Pipeline Efficiency page (WARDEN judge-ready UI pass, Page F) ----------


def test_pipeline_page_renders_an_honest_unmeasured_state_on_an_empty_store(
    tmp_data_dir: Path,
) -> None:
    EventStore(get_paths().warden_db)
    at = AppTest.from_file(PIPELINE_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert at.title[0].value == "Detection Loss & Pipeline Efficiency"
    assert [s.value for s in at.subheader] == [
        "Pipeline funnel",
        "Per-case latency (real, from the audit ledger)",
        "Per-case LLM cost (real, from the audit ledger)",
    ]
    assert len(at.info) == 2  # no latency data, no cost data


def test_pipeline_page_shows_real_latency_and_cost_from_ledger_entries(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    ledger = AuditLedger(paths.ledger_file)
    case_id = "pipe-case-1"
    ledger.append(case_id=case_id, node="load_case", kind="node", data={"output_sha256": "a" * 64})
    ledger.append(case_id=case_id, node="field_analyst", kind="llm_call", data={"tokens": 200})
    ledger.append(case_id=case_id, node="report", kind="node", data={"output_sha256": "b" * 64})

    at = AppTest.from_file(PIPELINE_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert len(at.info) == 0
    metrics = {m.label: m.value for m in at.metric}
    assert "Mean tokens per case" in metrics


# --- Evaluation and Detection Accuracy page (WARDEN judge-ready UI pass, Page E) -------------


def test_evaluation_page_shows_accuracy_not_yet_established_with_no_manifest(
    tmp_data_dir: Path,
) -> None:
    EventStore(get_paths().warden_db)
    at = AppTest.from_file(EVALUATION_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert any("Accuracy not yet established" in w.value for w in at.warning)


def test_evaluation_page_lists_every_result_with_its_source_and_claims_no_accuracy(
    tmp_data_dir: Path,
) -> None:
    """Each reported number states what kind of evidence it is. The knowledge-base retrieval
    benchmark is shown as retrieval quality, and without a frozen labelled manifest no row
    supports a detection-accuracy claim."""
    paths = get_paths()
    EventStore(paths.warden_db)
    paths.kb_local_enriched_dir.mkdir(parents=True, exist_ok=True)
    (paths.kb_local_enriched_dir / "recall_at_5.json").write_text(
        json.dumps(
            {
                "k": 5,
                "queries": 50,
                "hits": 44,
                "recall_at_k": 0.88,
                "embedding_model": "nomic-embed-text",
                "results": [],
            }
        ),
        encoding="utf-8",
    )

    at = AppTest.from_file(EVALUATION_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert any(h.value == "Where each result comes from" for h in at.subheader)
    table = at.dataframe[0].value
    assert {
        "Evidence type",
        "Source",
        "Measures",
        "Result",
        "Supports detection accuracy",
    } <= set(table.columns)
    (kb,) = table[table["Evidence type"] == "Knowledge-base retrieval benchmark"].to_dict("records")
    assert "Recall@5 = 0.88" in kb["Result"]
    assert "not attack-detection accuracy" in kb["Measures"]
    assert {"Synthetic end-to-end demonstration", "Real security-event processing"} <= set(
        table["Evidence type"]
    )
    assert set(table["Supports detection accuracy"]) == {"No"}


def test_evaluation_page_preview_coverage_writes_nothing(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db)
    at = AppTest.from_file(EVALUATION_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    preview_button = next(b for b in at.button if b.label == "Preview coverage")
    preview_button.click().run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert not paths.bench_manifest_file.exists()


# --- Human Review & Judge Demo page (WARDEN judge-ready UI pass, Page G) ---------------------

_REVIEW_CASE_ID = "h" * 32
_REVIEW_CASE = {
    "case_id": _REVIEW_CASE_ID,
    "alert": {
        "alert_id": _REVIEW_CASE_ID,
        "rule_id": "WARDEN-CUSTOM-SSH-BRUTE-FORCE",
        "rule_title": "SSH brute force",
        "rule_level": "medium",
        "family": "auth_brute_force",
        "host": "LabSZ",
        "first_seen": "2026-10-01T12:00:00Z",
        "last_seen": "2026-10-01T12:05:00Z",
    },
    "verdict": {"verdict": "malicious", "severity": "high", "confidence": 0.9},
    "gate": {"outcome": "escalate", "evidence_score": 0.74, "explanation": ["two sources"]},
    "claims": [],
    "errors": [],
    "timings": {},
}


def _write_review_case(cases_dir: Path) -> None:
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / f"{_REVIEW_CASE_ID}.json").write_text(json.dumps(_REVIEW_CASE), encoding="utf-8")


def test_human_review_page_with_no_cases_shows_info_for_both_sections(
    tmp_data_dir: Path,
) -> None:
    at = AppTest.from_file(HUMAN_REVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert at.title[0].value == "Human Review & Judge Demo"
    assert any("nothing to review" in i.value for i in at.info)
    assert any("No case exists yet to demo" in i.value for i in at.info)


def test_human_review_page_records_a_review_and_flags_disagreement(tmp_data_dir: Path) -> None:
    _write_review_case(get_paths().cases_dir)

    at = AppTest.from_file(HUMAN_REVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    reviewer_input = next(t for t in at.text_input if t.key == f"reviewer_{_REVIEW_CASE_ID}")
    reviewer_input.set_value("alice")
    radio = next(r for r in at.radio if r.key == f"human_decision_{_REVIEW_CASE_ID}")
    radio.set_value("benign")  # the fixture's AI verdict is "malicious" -> disagreement
    submit = next(b for b in at.button if b.label == "Record review")
    submit.click()
    at.run(timeout=_RUN_TIMEOUT)

    # st.success() is queued right before st.rerun(), so it never reaches this rendered
    # state (same discard behaviour as the Queue page's triage toast) -- the persisted
    # record and the now-populated review-history table are the real signal.
    assert not at.exception
    assert any(s.value == f"Review history for {_REVIEW_CASE_ID}" for s in at.subheader)
    records = HumanReviewStore(get_paths().human_review_file).list_all()
    assert len(records) == 1
    assert records[0].reviewer_id == "alice"
    assert records[0].human_decision == "benign"
    assert records[0].ai_verdict == "malicious"
    assert records[0].disagreement is True


def test_human_review_judge_demo_replay_shows_pass(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_review_case(get_paths().cases_dir)
    report = ReplayReport(case_id=_REVIEW_CASE_ID, ok=True, steps=[], error=None)
    monkeypatch.setattr("warden.ui.components.replay_case", lambda case_id: report)

    at = AppTest.from_file(HUMAN_REVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    replay_button = next(b for b in at.button if b.key == "demo_replay_button")
    replay_button.click().run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert [
        s.value for s in at.subheader if s.value in ("All steps match", "Mismatch detected")
    ] == ["All steps match"]


def test_human_review_live_demo_requires_confirmation_before_triaging(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch, processing_allowed: None
) -> None:
    pending_id = "pending-demo-alert" + "0" * 13
    store = EventStore(get_paths().warden_db)
    store.store_alerts([_alert(pending_id)])
    calls: list[str] = []
    monkeypatch.setattr("warden.ui.components.runner.load", lambda case_id: None)

    def fake_start(alert_id: str, run_config: object) -> dict[str, object]:
        calls.append(alert_id)
        return {"report_path": "x.md"}

    monkeypatch.setattr("warden.ui.components.runner.start", fake_start)

    at = AppTest.from_file(HUMAN_REVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    live_button = next(b for b in at.button if b.key == "demo_live_button")
    assert live_button.disabled is True  # unconfirmed -- a browser user could not click this
    assert calls == []

    confirm = next(c for c in at.checkbox if c.key == "demo_live_confirm")
    confirm.set_value(True).run(timeout=_RUN_TIMEOUT)
    live_button_2 = next(b for b in at.button if b.key == "demo_live_button")
    assert live_button_2.disabled is False
    live_button_2.click().run(timeout=_RUN_TIMEOUT)

    assert calls == [pending_id]
    records = RunHistoryStore(get_paths().run_history_file).list_all()
    assert len(records) == 1
    assert records[0].run_type == "triage"
    assert records[0].case_id == pending_id


# --- Rule Detection page (WARDEN -- Complete the Three Core Detection Methods, Page A) --------


def test_rule_detection_page_shows_an_honest_empty_state_with_no_run_recorded(
    tmp_data_dir: Path,
) -> None:
    EventStore(get_paths().warden_db)
    at = AppTest.from_file(RULE_DETECTION_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert at.title[0].value == "Rule Detection"
    assert len(at.info) == 1
    assert "No `warden detect` run has been recorded yet" in at.info[0].value


def test_rule_detection_page_shows_real_counts_and_a_rule_execution_failure(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    when = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
    alert = Alert(
        alert_id="c" * 32,
        rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
        rule_title="SSH brute force",
        rule_level="medium",
        rule_tags=["attack.credential_access"],
        family="auth_brute_force",
        host="LabSZ",
        first_seen=when,
        last_seen=when,
        trigger_event_ids=["ssh:0"],
        context_event_ids=["ssh:0"],
    )
    EventStore(paths.warden_db).store_alerts([alert])
    record_detection_run(
        DetectionHistoryStore(paths.detection_runs_file),
        started_at=when,
        rule_results=[
            RuleResult(
                rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
                title="SSH brute force",
                level="medium",
                family="auth_brute_force",
                tags=["attack.credential_access"],
                hits=12,
                event_ids=["ssh:0"],
            ),
            RuleResult(
                rule_id="R-broken",
                title="Broken rule",
                level="low",
                family="persistence",
                tags=[],
                hits=0,
                event_ids=[],
                error="no such column: foo",
            ),
        ],
        total_hits=12,
        alerts_written=1,
        duplicate_hits_folded=0,
    )

    at = AppTest.from_file(RULE_DETECTION_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Unique incidents (alerts)"] == "1"
    assert metrics["Rule matches, latest run"] == "12"
    assert metrics["Rule execution failures"] == "1"
    assert any("failed to run" in e.label for e in at.expander)


# --- Multi-Agent Investigation page (WARDEN -- Complete the Three Core Detection Methods, B) --


def test_multi_agent_page_shows_an_honest_empty_state_with_no_case_yet(
    tmp_data_dir: Path,
) -> None:
    at = AppTest.from_file(MULTI_AGENT_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert at.title[0].value == "Multi-Agent Investigation"
    assert len(at.info) == 1
    assert "No case has been reported on yet" in at.info[0].value


def test_multi_agent_page_with_alerts_but_no_case_says_they_are_not_evaluated(
    tmp_data_dir: Path,
) -> None:
    EventStore(get_paths().warden_db).store_alerts([_alert("a" * 32), _alert("b" * 32)])

    at = AppTest.from_file(MULTI_AGENT_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert "No case has been reported on yet" in at.info[0].value
    assert "2 alert(s) on record are Not evaluated" in at.info[0].value
    assert "pending" not in at.info[0].value.lower()


def test_multi_agent_page_shows_real_per_case_outcomes_and_agent_detail(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    case_id = "d" * 32
    ledger = AuditLedger(paths.ledger_file)
    ledger.append(case_id=case_id, node="gather", kind="tool_call", data={"outcome": "ok"})
    paths.cases_dir.mkdir(parents=True, exist_ok=True)
    (paths.cases_dir / f"{case_id}.json").write_text(
        json.dumps(
            {
                "case_id": case_id,
                "gate": {"outcome": "auto_close", "explanation": ["clean behaviour"]},
                "verdict": {
                    "verdict": "malicious",
                    "severity": "high",
                    "attack_techniques": ["T1059.001"],
                },
                "errors": [],
                "timings": {"gather": 1.25},
            }
        ),
        encoding="utf-8",
    )

    at = AppTest.from_file(MULTI_AGENT_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Investigations attempted"] == "1"
    assert metrics["Completed"] == "1"
    assert metrics["Automation failed"] == "0"
    assert metrics["Alerts not evaluated"] == "0"
    assert any(case_id in e.label for e in at.expander)


# --- ML Detection Lab page (WARDEN -- Complete the Three Core Detection Methods, C) -----------


def _ml_event(
    index: int, *, minutes: int = 0, field_len: int = 5, hour: int = 12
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
        host="LabSZ",
        channel=None,
        event_code=None,
        fields={"user": FieldValue(handle="$F1", path="user", value="x" * field_len, tier=Tier.T1)},
    )


def test_ml_detection_page_shows_an_honest_empty_state_with_no_model_trained(
    tmp_data_dir: Path,
) -> None:
    EventStore(get_paths().warden_db)
    at = AppTest.from_file(ML_DETECTION_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert at.title[0].value == "ML Detection Lab"
    assert len(at.info) == 1
    assert "No ML model has been trained yet" in at.info[0].value


def test_ml_detection_page_explicit_train_button_trains_and_persists_a_real_model(
    tmp_data_dir: Path,
) -> None:
    """Section 6's required "explicit Train Model action": clicking it, after confirming, must
    actually call the real training pipeline and persist a real model/training record -- never a
    fabricated success message -- and training must never happen just from loading the page."""
    paths = get_paths()
    store = EventStore(paths.warden_db)
    store.insert_events([_ml_event(i, minutes=i) for i in range(MIN_TRAINING_EVENTS + 5)])

    at = AppTest.from_file(ML_DETECTION_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    assert not at.exception
    # Merely loading the page must not have trained anything yet.
    assert "No ML model has been trained yet" in at.info[0].value
    from warden.governance.ml_history import MLHistoryStore

    assert MLHistoryStore(paths.ml_runs_file).list_all() == []

    at.checkbox[0].set_value(True).run(timeout=_RUN_TIMEOUT)
    at.button[0].click().run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    runs = MLHistoryStore(paths.ml_runs_file).list_all()
    assert len(runs) == 1
    assert runs[0].n_training_events == MIN_TRAINING_EVENTS + 5
    assert paths.ml_model_file.exists()
    assert any("Trained on" in t.value for t in at.toast)


def test_ml_detection_page_shows_the_real_trained_model_and_scores_a_real_alert(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    normal = [_ml_event(i, minutes=i) for i in range(MIN_TRAINING_EVENTS + 20)]
    outlier = _ml_event(999, minutes=999, field_len=5000, hour=3)
    store = EventStore(paths.warden_db)
    store.insert_events([*normal, outlier])
    when = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
    store.store_alerts(
        [
            Alert(
                alert_id="c" * 32,
                rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
                rule_title="SSH brute force",
                rule_level="medium",
                rule_tags=[],
                family="auth_brute_force",
                host="LabSZ",
                first_seen=when,
                last_seen=when,
                trigger_event_ids=[outlier.event_id],
                context_event_ids=[],
            )
        ]
    )
    run_training(paths, contamination=0.02)

    at = AppTest.from_file(ML_DETECTION_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Training events"] == str(len(normal) + 1)
    assert metrics["Alerts on record"] == "1"
    assert metrics["Alerts with an ML-flagged event"] == "1"
    assert metrics["Alerts scored"] == "1"
    assert any("Detected" in e.label for e in at.expander)
    # The score is named "ML risk score" and is never presented as a probability (V3.5).
    assert "ML risk score" in at.dataframe[0].value.columns
    assert any("ML risk score" in s.value for s in at.subheader)
    assert any("not a probability of attack" in c.value for c in at.caption)
    assert any("not a probability of attack" in i.value for i in at.info)


# --- Combined Results page (WARDEN -- Complete the Three Core Detection Methods, Phase 4) ------


def test_combined_results_page_shows_an_honest_empty_state_with_no_incident_yet(
    tmp_data_dir: Path,
) -> None:
    EventStore(get_paths().warden_db)
    at = AppTest.from_file(COMBINED_RESULTS_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    assert at.title[0].value == "Combined Results"
    assert len(at.info) == 1
    assert "No incident is currently on record" in at.info[0].value


def test_combined_results_page_joins_rule_multi_agent_and_ml_outcomes_for_one_incident(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    normal = [_ml_event(i, minutes=i) for i in range(MIN_TRAINING_EVENTS + 20)]
    outlier = _ml_event(999, minutes=999, field_len=5000, hour=3)
    store = EventStore(paths.warden_db)
    store.insert_events([*normal, outlier])
    case_id = "c" * 32
    when = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
    store.store_alerts(
        [
            Alert(
                alert_id=case_id,
                rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
                rule_title="SSH brute force",
                rule_level="medium",
                rule_tags=[],
                family="auth_brute_force",
                host="LabSZ",
                first_seen=when,
                last_seen=when,
                trigger_event_ids=[outlier.event_id],
                context_event_ids=[],
            )
        ]
    )
    run_training(paths, contamination=0.02)
    paths.cases_dir.mkdir(parents=True, exist_ok=True)
    (paths.cases_dir / f"{case_id}.json").write_text(
        json.dumps(
            {
                "case_id": case_id,
                "investigation": {
                    "outcome": "detected",
                    "agents": [],
                    "evidence_count": 1,
                    "final_assessment": "credential-access pattern confirmed",
                    "error": None,
                },
                "verdict": {
                    "verdict": "malicious",
                    "severity": "high",
                    "attack_techniques": ["T1110"],
                },
                "gate": {"outcome": "auto_close", "explanation": []},
                "errors": [],
                "timings": {},
            }
        ),
        encoding="utf-8",
    )

    at = AppTest.from_file(COMBINED_RESULTS_PAGE)
    at.run(timeout=_RUN_TIMEOUT)

    assert not at.exception
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Total cases"] == "1"
    assert metrics["Evaluated"] == "1"
    assert metrics["Not evaluated"] == "0"
    # The incident is evaluated, so the main table lists it with presentation labels, not raw ids.
    row = at.dataframe[0].value.iloc[0]
    assert row["Rule-based"] == "Detected"
    assert row["Multi-agent"] == "Detected"
    assert row["ML"] == "Detected"
    assert row["Agreement"] == "Agree"
    assert row["Final verdict"] == "Malicious"
    assert row["Workflow status"] == "Auto-closed"
    assert row["Why"]
    assert any(case_id in e.label for e in at.expander)


def test_combined_results_page_secondary_sections_reach_evaluation_and_human_review(
    tmp_data_dir: Path,
) -> None:
    """The six capabilities folded out of the primary sidebar (Evaluation Report, Verification
    Center, Human Review, Approvals, Replay, Experiments & Metrics) must still be reachable from
    the Combined Results page's own secondary nav, one section's body at a time."""
    EventStore(get_paths().warden_db)

    at = AppTest.from_file(COMBINED_RESULTS_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    assert at.radio[0].value == "Combined Results"

    at.radio[0].set_value("Evaluation Report").run(timeout=_RUN_TIMEOUT)
    assert not at.exception
    assert any(h.value == "Evaluation and Detection Accuracy" for h in at.title)

    at.radio[0].set_value("Human Review").run(timeout=_RUN_TIMEOUT)
    assert not at.exception
    assert any(h.value == "Human Review & Judge Demo" for h in at.title)
