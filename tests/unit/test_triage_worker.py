"""governance/triage_worker.py: the automatic background triage worker (WARDEN -- "final
productization" directive, items 1-4; provider preflight reworked by the 2026-10-25 "final
completion" directive). Covers the provider preflight (the thing that must block automatic
processing when an *active route* is not permitted, lacks credentials or has no local KB -- and
must NOT block merely because an unused cloud key is present), the runtime-readiness gate, the
worker's own start/stop/tick lifecycle against an injected fake ``triage``, and the process-wide
singleton -- all offline, never touching the real graph/LLM/tool-broker stack (``tmp_data_dir``
redirects ``WARDEN_DATA_DIR`` for every test and here also holds stand-in enriched-KB files)."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest
from dotenv import dotenv_values

from warden.governance import triage_worker
from warden.governance.bulk_triage import EXCLUDED_FROM_AUTO_RETRY, pending_alert_ids
from warden.governance.provider_policy import assess_provider_routes
from warden.governance.run_history import RunHistoryStore
from warden.governance.triage_worker import (
    TriageWorker,
    check_provider_preflight,
    get_worker,
    manual_processing_block_reason,
    reset_worker_singleton_for_tests,
)
from warden.ingest.event_store import EventStore
from warden.llm.providers import load_models_config
from warden.models.alerts import Alert
from warden.models.config_models import ModelRoute
from warden.models.final_outcome import FinalOutcome, MethodContribution, ReconcileReport
from warden.models.provider_policy import RuntimeReadiness
from warden.models.state import RunConfig
from warden.paths import get_paths, reset_caches
from warden.settings import Settings, get_settings

# Every provider-preflight check passes AND the worker is explicitly opted in -- the settings the
# processing-behaviour tests below need. (The opt-in flag itself is tested separately.)
_LOCAL_ONLY_ENRICHED = Settings(  # type: ignore[call-arg]
    warden_worker_enabled=True,
    warden_kb_local_only=True,
    warden_kb_local_index="enriched",
    _env_file=None,
)
_SECRET = "sk-test-SENTINEL-do-not-leak-0123456789"


def _preflight_ok_but_not_opted_in() -> Settings:
    """Every provider-preflight check passes, ``WARDEN_WORKER_ENABLED`` left at its default."""
    return Settings(  # type: ignore[call-arg]
        warden_kb_local_only=True, warden_kb_local_index="enriched", _env_file=None
    )


@pytest.fixture
def tmp_data_dir(tmp_data_dir: Path) -> Path:
    """The conftest fixture's isolated data folder, plus empty stand-ins for the enriched local KB
    index. The preflight only checks that the index files exist; nothing here reads them."""
    index = tmp_data_dir / "kb_local_enriched"
    (index / "qdrant").mkdir(parents=True)
    (index / "chunks.jsonl").write_text("{}\n", encoding="utf-8")
    (index / "embeddings.sqlite").write_bytes(b"")
    return tmp_data_dir


@pytest.fixture(autouse=True)
def _local_runtime_is_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test here may probe a real Ollama daemon: the default readiness check is replaced by an
    always-ready answer, and the tests that care inject their own ``readiness=``."""
    monkeypatch.setattr(
        triage_worker,
        "check_runtime_readiness",
        lambda settings, paths, **kwargs: RuntimeReadiness(ok=True),
    )


_NOTHING_RECORDED = ReconcileReport(recorded=[], unchanged=0, protected=0, awaiting=0)


@pytest.fixture(autouse=True)
def _final_outcomes_are_not_computed(monkeypatch: pytest.MonkeyPatch) -> None:
    """The default reconcile derives the combined verdicts from the real rule/ML/case stack; these
    lifecycle tests use fake triages that write no case files, so it is replaced by a no-op. The
    tests that care inject their own ``reconcile=`` (and ``test_final_outcomes.py`` covers the real
    one)."""
    monkeypatch.setattr(
        triage_worker, "reconcile_final_outcomes", lambda paths, **kwargs: _NOTHING_RECORDED
    )


@pytest.fixture(autouse=True)
def _no_cloud_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "GEMINI_API_KEY",
        "GEMINI_API_KEY_EXTRA",
        "GROQ_API_KEY",
        "OPENROUTER_API_KEY",
        "VT_API_KEY",
        "ABUSEIPDB_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _reset_singleton() -> Any:
    reset_worker_singleton_for_tests()
    yield
    reset_worker_singleton_for_tests()


def _alert(alert_id: str) -> Alert:
    from datetime import UTC, datetime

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


class _Gate:
    def __init__(self, outcome: str) -> None:
        self.outcome = outcome


# --- check_provider_preflight ---------------------------------------------------------------
# (The route/policy logic itself is covered in test_provider_policy.py; these pin how the worker's
# preflight wraps it.)


def test_preflight_passes_with_the_local_routes_and_the_enriched_index(tmp_data_dir: Path) -> None:
    preflight = check_provider_preflight(_LOCAL_ONLY_ENRICHED, get_paths())
    assert preflight.ok is True
    assert preflight.reasons == []


def test_preflight_blocks_when_local_only_is_not_enabled(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # No hosted role ships (ADR-022), so one is added here to show the policy still refuses it.
    shipped = load_models_config(get_paths().config / "models.yaml")
    hosted = ModelRoute(
        provider="gemini", model="hosted-test-model", max_tokens=8, timeout_s=10, rpm=10, rpd=100
    )
    monkeypatch.setattr(
        "warden.governance.provider_policy.load_models_config",
        lambda _path: shipped.model_copy(
            update={"roles": {**shipped.roles, "embeddings": [hosted]}}
        ),
    )
    settings = Settings(warden_kb_local_only=False, _env_file=None)  # type: ignore[call-arg]
    preflight = check_provider_preflight(settings, get_paths())
    assert preflight.ok is False
    assert any("WARDEN_KB_LOCAL_ONLY" in reason for reason in preflight.reasons)
    assert any("'gemini'" in reason for reason in preflight.reasons)


def test_preflight_blocks_when_the_index_is_not_explicitly_enriched(tmp_data_dir: Path) -> None:
    settings = Settings(  # type: ignore[call-arg]
        warden_kb_local_only=True, warden_kb_local_index="local", _env_file=None
    )
    preflight = check_provider_preflight(settings, get_paths())
    assert preflight.ok is False
    assert any("WARDEN_KB_LOCAL_INDEX" in reason for reason in preflight.reasons)


def test_an_unused_cloud_key_no_longer_blocks_the_preflight(tmp_data_dir: Path) -> None:
    """The defect this directive fixes: a Gemini/Groq key in the environment proved nothing about
    where a call goes -- every active route is local -- so it is reported, not a blocker."""
    settings = Settings(  # type: ignore[call-arg]
        warden_kb_local_only=True,
        warden_kb_local_index="enriched",
        gemini_api_key=_SECRET,
        groq_api_key=_SECRET,
        _env_file=None,
    )

    preflight = check_provider_preflight(settings, get_paths())
    assessment = assess_provider_routes(settings, get_paths())

    assert preflight.ok is True
    assert preflight.reasons == []
    assert assessment.unused_cloud_keys == ["GEMINI_API_KEY", "GROQ_API_KEY"]
    assert _SECRET not in assessment.model_dump_json()


def test_preflight_blocks_an_active_cloud_route_the_policy_does_not_allow(
    tmp_data_dir: Path,
) -> None:
    settings = Settings(  # type: ignore[call-arg]
        warden_kb_local_only=True,
        warden_kb_local_index="enriched",
        vt_api_key=_SECRET,
        _env_file=None,
    )

    preflight = check_provider_preflight(settings, get_paths())

    assert preflight.ok is False
    assert any("'virustotal'" in reason for reason in preflight.reasons)
    assert _SECRET not in " ".join(preflight.reasons)


def test_preflight_blocks_when_the_local_kb_index_is_missing(tmp_data_dir: Path) -> None:
    (tmp_data_dir / "kb_local_enriched" / "chunks.jsonl").unlink()

    preflight = check_provider_preflight(_LOCAL_ONLY_ENRICHED, get_paths())

    assert preflight.ok is False
    assert any("kb_local_enriched/chunks.jsonl" in reason for reason in preflight.reasons)


# --- TriageWorker lifecycle ------------------------------------------------------------------


def test_tick_is_blocked_and_never_calls_triage_when_preflight_fails(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    # Opted in, but local-only mode is off: the preflight (not the opt-in flag) is what blocks.
    not_local_only = Settings(  # type: ignore[call-arg]
        warden_worker_enabled=True, warden_kb_local_only=False, _env_file=None
    )

    def must_not_be_called(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        raise AssertionError("must never be called while preflight fails")

    worker = TriageWorker(paths, not_local_only, triage=must_not_be_called)
    summary = worker.tick_once()

    assert "blocked" in summary
    status = worker.status()
    assert status.preflight.ok is False
    assert status.ticks == 1


def test_a_worker_with_unused_cloud_keys_still_processes_over_the_local_routes(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    keyed = Settings(  # type: ignore[call-arg]
        warden_worker_enabled=True,
        warden_kb_local_only=True,
        warden_kb_local_index="enriched",
        gemini_api_key=_SECRET,
        groq_api_key=_SECRET,
        _env_file=None,
    )
    called: list[str] = []

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        called.append(alert_id)
        return {"gate": _Gate("auto_close"), "errors": []}

    worker = TriageWorker(
        paths, keyed, triage=fake_triage, readiness=lambda: RuntimeReadiness(ok=True)
    )
    summary = worker.tick_once()

    assert called == ["a" * 32]
    assert "processed 1" in summary
    assert worker.status().preflight.ok is True


def test_an_unready_runtime_blocks_the_batch_without_consuming_any_attempt(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32), _alert("b" * 32)])

    def must_not_be_called(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        raise AssertionError("must never triage while the local runtime is down")

    offline = RuntimeReadiness(ok=False, reasons=["the local Ollama daemon is not reachable"])
    worker = TriageWorker(
        paths, _LOCAL_ONLY_ENRICHED, triage=must_not_be_called, readiness=lambda: offline
    )

    summary = worker.tick_once()

    assert summary.startswith("blocked (runtime):")
    assert "Ollama daemon is not reachable" in summary
    assert RunHistoryStore(paths.run_history_file).list_all() == []  # no attempt consumed
    assert sorted(pending_alert_ids(paths)) == ["a" * 32, "b" * 32]  # still queued, untouched
    assert worker.status().ticks == 1


def _recorded_outcome(alert_id: str) -> FinalOutcome:
    return FinalOutcome(
        alert_id=alert_id,
        outcome="benign",
        explanation="e",
        contributions=[MethodContribution(method="rule_detection", outcome="detected", detail="d")],
        recorded_at="2026-10-25T10:00:00+00:00",
    )


def test_a_batch_ends_by_persisting_final_outcomes(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    calls: list[str] = []

    def reconcile() -> ReconcileReport:
        calls.append("reconcile")
        return ReconcileReport(
            recorded=[_recorded_outcome("a" * 32)], unchanged=0, protected=0, awaiting=0
        )

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        calls.append("triage")
        return {"gate": _Gate("auto_close"), "errors": []}

    worker = TriageWorker(paths, _LOCAL_ONLY_ENRICHED, triage=fake_triage, reconcile=reconcile)
    summary = worker.tick_once()

    assert calls == ["triage", "reconcile"]  # recorded only after the alert has been processed
    assert "recorded 1 final outcome(s)" in summary


def test_an_idle_tick_still_repairs_missing_final_outcomes(tmp_data_dir: Path) -> None:
    """A crash between a finished triage and its record is repaired by the next tick, even when
    nothing is left to process."""
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([])
    reconcile_calls: list[int] = []

    def reconcile() -> ReconcileReport:
        reconcile_calls.append(1)
        return ReconcileReport(
            recorded=[_recorded_outcome("a" * 32)], unchanged=0, protected=0, awaiting=0
        )

    worker = TriageWorker(paths, _LOCAL_ONLY_ENRICHED, reconcile=reconcile)
    summary = worker.tick_once()

    assert reconcile_calls == [1]
    assert summary.startswith("no eligible alerts")
    assert "recorded 1 final outcome(s)" in summary


def test_a_failing_final_outcome_record_never_stops_the_worker(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])

    def broken_reconcile() -> ReconcileReport:
        raise RuntimeError("disk full")

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        return {"gate": _Gate("auto_close"), "errors": []}

    worker = TriageWorker(
        paths, _LOCAL_ONLY_ENRICHED, triage=fake_triage, reconcile=broken_reconcile
    )
    summary = worker.tick_once()

    assert "processed 1" in summary
    assert "final-outcome recording failed (RuntimeError)" in summary
    assert worker.status().ticks == 1


def test_a_blocked_or_disabled_worker_records_nothing(tmp_data_dir: Path) -> None:
    paths = get_paths()

    def must_not_reconcile() -> ReconcileReport:
        raise AssertionError("a blocked or disabled worker must not touch the outcome record")

    blocked = TriageWorker(
        paths,
        Settings(  # type: ignore[call-arg]
            warden_worker_enabled=True, warden_kb_local_only=False, _env_file=None
        ),
        reconcile=must_not_reconcile,
    )
    disabled = TriageWorker(paths, _preflight_ok_but_not_opted_in(), reconcile=must_not_reconcile)

    assert "blocked" in blocked.tick_once()
    assert "disabled" in disabled.tick_once()


def test_the_runtime_probe_is_skipped_when_nothing_is_eligible(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([])

    def probe() -> RuntimeReadiness:
        raise AssertionError("an empty queue must not touch the Ollama daemon")

    worker = TriageWorker(paths, _LOCAL_ONLY_ENRICHED, readiness=probe)

    assert "no eligible alerts" in worker.tick_once()


def test_tick_processes_eligible_alerts_via_the_injected_triage(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32), _alert("b" * 32)])
    called: list[str] = []

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        called.append(alert_id)
        return {"gate": _Gate("auto_close"), "errors": []}

    worker = TriageWorker(paths, _LOCAL_ONLY_ENRICHED, triage=fake_triage)
    summary = worker.tick_once()

    assert sorted(called) == ["a" * 32, "b" * 32]
    assert "processed 2" in summary
    records = RunHistoryStore(paths.run_history_file).list_all()
    assert len(records) == 2


def test_tick_respects_the_batch_limit(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32), _alert("b" * 32), _alert("c" * 32)])
    called: list[str] = []

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        called.append(alert_id)
        return {"gate": _Gate("auto_close"), "errors": []}

    worker = TriageWorker(paths, _LOCAL_ONLY_ENRICHED, triage=fake_triage, batch_limit=1)
    worker.tick_once()

    assert len(called) == 1


def test_a_second_tick_never_reprocesses_an_already_completed_alert(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    called: list[str] = []

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        called.append(alert_id)
        # The real graph.runner.start writes the case file itself (via `report`); a fake triage
        # standing in for it must do the same, or the next tick sees no case file and -- exactly
        # as it should for a fake that never records anything -- retries it.
        paths.cases_dir.mkdir(parents=True, exist_ok=True)
        (paths.cases_dir / f"{alert_id}.json").write_text(
            '{"case_id": "' + alert_id + '", "errors": []}', encoding="utf-8"
        )
        return {"gate": _Gate("auto_close"), "errors": []}

    worker = TriageWorker(paths, _LOCAL_ONLY_ENRICHED, triage=fake_triage)
    worker.tick_once()
    worker.tick_once()

    assert called == ["a" * 32]  # the second tick found nothing eligible


def test_an_excluded_protected_case_is_never_touched_by_the_worker(tmp_data_dir: Path) -> None:
    paths = get_paths()
    excluded_id = next(iter(EXCLUDED_FROM_AUTO_RETRY))
    EventStore(paths.warden_db).store_alerts([_alert(excluded_id)])

    def must_not_be_called(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        raise AssertionError("must never triage a protected case")

    worker = TriageWorker(paths, _LOCAL_ONLY_ENRICHED, triage=must_not_be_called)
    summary = worker.tick_once()

    assert "no eligible alerts" in summary


def test_start_then_stop_runs_a_tick_and_shuts_down_cleanly(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        return {"gate": _Gate("auto_close"), "errors": []}

    worker = TriageWorker(paths, _LOCAL_ONLY_ENRICHED, triage=fake_triage, poll_interval_s=0.05)
    worker.start()
    try:
        deadline = time.monotonic() + 5.0
        while worker.status().ticks == 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert worker.status().running is True
        assert worker.status().ticks >= 1
    finally:
        worker.stop(timeout_s=5.0)
    assert worker.status().running is False


def test_calling_start_twice_never_spawns_a_second_thread(tmp_data_dir: Path) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([])

    worker = TriageWorker(paths, _LOCAL_ONLY_ENRICHED, poll_interval_s=1.0)
    worker.start()
    first_thread = worker._thread
    worker.start()
    second_thread = worker._thread

    assert first_thread is second_thread
    worker.stop()


# --- process-wide singleton ------------------------------------------------------------------


def test_get_worker_returns_the_same_instance_on_repeated_calls(tmp_data_dir: Path) -> None:
    paths = get_paths()
    first = get_worker(paths, _LOCAL_ONLY_ENRICHED)
    second = get_worker(paths, _LOCAL_ONLY_ENRICHED)
    assert first is second


def test_reset_worker_singleton_for_tests_stops_and_clears_it(tmp_data_dir: Path) -> None:
    paths = get_paths()
    worker = get_worker(paths, _LOCAL_ONLY_ENRICHED)
    worker.start()

    reset_worker_singleton_for_tests()

    assert worker.status().running is False
    assert triage_worker._worker is None


# --- manual processing guard: the same opt-in AND preflight, for operator-triggered runs ----------


def test_manual_processing_is_refused_when_the_opt_in_is_off_even_if_preflight_passes(
    tmp_data_dir: Path,
) -> None:
    settings = _preflight_ok_but_not_opted_in()
    assert check_provider_preflight(settings, get_paths()).ok is True

    reason = manual_processing_block_reason(settings, get_paths())

    assert reason is not None
    assert "WARDEN_WORKER_ENABLED" in reason


def test_manual_processing_is_refused_when_opted_in_but_the_preflight_fails(
    tmp_data_dir: Path,
) -> None:
    settings = Settings(  # type: ignore[call-arg]
        warden_worker_enabled=True,
        warden_kb_local_only=True,
        warden_kb_local_index="enriched",
        vt_api_key=_SECRET,
        _env_file=None,
    )

    reason = manual_processing_block_reason(settings, get_paths())

    assert reason is not None
    assert "preflight" in reason
    assert "'virustotal'" in reason
    assert _SECRET not in reason


def test_manual_processing_is_refused_when_opted_in_without_local_only_mode(
    tmp_data_dir: Path,
) -> None:
    settings = Settings(  # type: ignore[call-arg]
        warden_worker_enabled=True, warden_kb_local_only=False, _env_file=None
    )

    reason = manual_processing_block_reason(settings, get_paths())

    assert reason is not None
    assert "WARDEN_KB_LOCAL_ONLY" in reason


def test_manual_processing_is_allowed_with_the_opt_in_and_a_passing_preflight(
    tmp_data_dir: Path,
) -> None:
    assert manual_processing_block_reason(_LOCAL_ONLY_ENRICHED, get_paths()) is None


def test_manual_processing_is_not_blocked_by_an_unused_cloud_key(tmp_data_dir: Path) -> None:
    settings = Settings(  # type: ignore[call-arg]
        warden_worker_enabled=True,
        warden_kb_local_only=True,
        warden_kb_local_index="enriched",
        gemini_api_key=_SECRET,
        groq_api_key=_SECRET,
        _env_file=None,
    )

    assert manual_processing_block_reason(settings, get_paths()) is None


def test_manual_processing_is_refused_by_default(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("WARDEN_WORKER_ENABLED", raising=False)
    reason = manual_processing_block_reason(Settings(_env_file=None), get_paths())  # type: ignore[call-arg]
    assert reason is not None


# --- opt-in control: WARDEN_WORKER_ENABLED (default false) -----------------------------------


def test_the_worker_flag_is_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WARDEN_WORKER_ENABLED", raising=False)
    assert Settings(_env_file=None).warden_worker_enabled is False  # type: ignore[call-arg]


def test_the_shipped_env_template_leaves_the_worker_disabled() -> None:
    template = dotenv_values(get_paths().root / ".env.example")
    assert template.get("WARDEN_WORKER_ENABLED") == "false"


def test_the_flag_turns_on_only_through_explicit_configuration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("WARDEN_WORKER_ENABLED", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("WARDEN_WORKER_ENABLED=true\n", encoding="utf-8")
    assert Settings(_env_file=env_file).warden_worker_enabled is True  # type: ignore[call-arg]

    monkeypatch.setenv("WARDEN_WORKER_ENABLED", "true")
    assert Settings(_env_file=None).warden_worker_enabled is True  # type: ignore[call-arg]


def test_a_blank_flag_line_means_disabled_not_a_startup_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("WARDEN_WORKER_ENABLED", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("WARDEN_WORKER_ENABLED=\n", encoding="utf-8")
    assert Settings(_env_file=env_file).warden_worker_enabled is False  # type: ignore[call-arg]


def test_the_hermetic_test_environment_beats_a_dotenv_that_enables_the_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".env").write_text("WARDEN_WORKER_ENABLED=true\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    reset_caches()

    assert get_settings().warden_worker_enabled is False


def test_a_disabled_worker_never_processes_even_when_every_preflight_check_passes(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32), _alert("b" * 32)])
    settings = _preflight_ok_but_not_opted_in()
    assert check_provider_preflight(settings, paths).ok is True  # not the guard under test

    def must_not_be_called(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        raise AssertionError("a disabled worker must never triage anything")

    worker = TriageWorker(paths, settings, triage=must_not_be_called)
    summary = worker.tick_once()

    assert "disabled" in summary
    assert sorted(pending_alert_ids(paths)) == ["a" * 32, "b" * 32]  # nothing claimed or done
    assert RunHistoryStore(paths.run_history_file).list_all() == []
    assert not paths.cases_dir.exists() or not any(paths.cases_dir.iterdir())
    status = worker.status()
    assert status.state == "disabled"
    assert status.enabled is False
    assert status.ticks == 0


def test_a_disabled_worker_consults_no_eligibility_check_and_resets_no_checkpoint(
    tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(name: str) -> Any:
        def _raise(*args: object, **kwargs: object) -> Any:
            raise AssertionError(f"{name} must not run while the worker is disabled")

        return _raise

    for name in ("reconcile_stale_checkpoints", "pending_alert_ids", "run_pending_alerts"):
        monkeypatch.setattr(triage_worker, name, forbidden(name))

    worker = TriageWorker(get_paths(), _preflight_ok_but_not_opted_in())

    assert "disabled" in worker.tick_once()


def test_start_on_a_disabled_worker_spawns_no_thread_and_runs_no_tick(tmp_data_dir: Path) -> None:
    worker = TriageWorker(get_paths(), _preflight_ok_but_not_opted_in(), poll_interval_s=0.01)

    worker.start()
    time.sleep(0.2)

    assert worker._thread is None
    status = worker.status()
    assert status.running is False
    assert status.ticks == 0
    assert status.state == "disabled"
    assert "disabled" in status.last_tick_summary


def test_the_singleton_worker_on_disabled_settings_stays_inert_after_start(
    tmp_data_dir: Path,
) -> None:
    worker = get_worker(get_paths(), _preflight_ok_but_not_opted_in())

    worker.start()

    assert worker._thread is None
    assert worker.status().state == "disabled"


def test_enabling_takes_a_fresh_worker_not_a_runtime_flip_of_the_settings(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([_alert("a" * 32)])
    called: list[str] = []

    def fake_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        called.append(alert_id)
        return {"gate": _Gate("auto_close"), "errors": []}

    settings = _preflight_ok_but_not_opted_in()
    worker = TriageWorker(paths, settings, triage=fake_triage)
    settings.warden_worker_enabled = True  # a live edit of the very object the worker holds

    assert "disabled" in worker.tick_once()
    assert called == []

    fresh_start = TriageWorker(paths, settings, triage=fake_triage)  # what a restart builds
    assert "processed 1" in fresh_start.tick_once()
    assert called == ["a" * 32]


def test_the_worker_state_is_distinct_for_disabled_blocked_running_and_stopped(
    tmp_data_dir: Path,
) -> None:
    paths = get_paths()
    EventStore(paths.warden_db).store_alerts([])

    def idle_triage(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
        raise AssertionError("no alert exists, so nothing may be triaged")

    disabled = TriageWorker(paths, _preflight_ok_but_not_opted_in(), triage=idle_triage)
    blocked = TriageWorker(
        paths,
        Settings(  # type: ignore[call-arg]
            warden_worker_enabled=True, warden_kb_local_only=False, _env_file=None
        ),
        triage=idle_triage,
        poll_interval_s=5.0,
    )
    running = TriageWorker(paths, _LOCAL_ONLY_ENRICHED, triage=idle_triage, poll_interval_s=5.0)

    assert disabled.status().state == "disabled"
    assert blocked.status().state == "stopped"  # opted in but not started yet
    assert running.status().state == "stopped"

    blocked.start()
    running.start()
    try:
        assert blocked.status().state == "blocked"  # opted in, thread alive, preflight fails
        assert running.status().state == "running"  # opted in, thread alive, preflight passes
    finally:
        blocked.stop()
        running.stop()
    assert blocked.status().state == "stopped"
    assert running.status().state == "stopped"
