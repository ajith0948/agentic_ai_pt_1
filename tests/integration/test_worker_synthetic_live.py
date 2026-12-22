"""The automatic background worker driving the real production pipeline end to end (WARDEN --
"final productization" directive, item 8): rule detection -> ``TriageWorker`` -> real multi-agent
investigation (local Ollama) -> real enriched local KB retrieval -> real combined-decision
reconciliation, all against isolated synthetic data. This is deliberately a *worker*-level test,
not a duplicate of ``test_full_pipeline_synthetic_live.py`` (which already proves the real
production entry point -- ``graph.runner.start`` -- works end to end, including ML scoring): this
file's own job is to prove the *scheduling layer* on top of that entry point -- ``TriageWorker``
discovering the alert with no button click, calling the real pipeline exactly once, and never
reprocessing it on a later tick -- using the same real local Ollama model and enriched KB index.

``@pytest.mark.live`` (skipped by default). Skipped outright if the persistent enriched index has
not been built yet, same as the sibling full-pipeline test.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from collections.abc import Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sigma.collection import SigmaCollection

from warden.detection.alert_builder import run_detection
from warden.governance.bulk_triage import pending_alert_ids
from warden.governance.run_history import RunHistoryStore
from warden.governance.triage_worker import TriageWorker
from warden.ingest.event_store import EventStore
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.tools import AssetRecord, KBSearchResult, PriorAlertsResult, SearchEventsResult
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings
from warden.tools.servers.kb_server import _search_impl

BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
TRIGGER_HOST = "WS-FIN-08"
BACKGROUND_HOST = "WS-OTHER-02"
ENCODED_CMD = "powershell.exe -nop -w hidden -enc ZQBYAA=="
RULE_ID = "7d1a5b20-9c3e-4f71-8b2e-5c61d4f9c002"
RULE_YAML = f"""
title: Synthetic Encoded PowerShell Trigger (worker test)
id: {RULE_ID}
status: test
logsource:
    category: process_creation
detection:
    selection:
        CommandLine|contains: '-enc'
    condition: selection
level: high
tags:
    - attack.execution
    - attack.t1059.001
"""
REAL_PATHS = get_paths()
_PROVIDER_ENV_VARS = (
    "GEMINI_API_KEY",
    "GEMINI_API_KEY_EXTRA",
    "GROQ_API_KEY",
    "OPENROUTER_API_KEY",
)

needs_enriched_index = pytest.mark.skipif(
    not REAL_PATHS.kb_local_enriched_chunks_file.exists(),
    reason="persistent enriched index not built (run kb_local_enriched_build.py)",
)


@pytest.fixture(autouse=True)
def _no_cloud_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _PROVIDER_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def _event(
    event_id: str, host: str, ts: datetime, fields: Mapping[str, tuple[str, Tier]]
) -> NormalizedEvent:
    items = list(fields.items())
    text = " ".join(f"{path}={value}" for path, (value, _tier) in items)
    raw = text.encode("utf-8")
    built: dict[str, FieldValue] = {}
    cursor = 0
    for path, (value, tier) in items:
        encoded = value.encode("utf-8")
        start = raw.index(encoded, cursor)
        cursor = start + len(encoded)
        built[path] = FieldValue(
            handle="$F1", path=path, value=value, tier=tier, span=(start, cursor)
        )
    return NormalizedEvent(
        event_id=event_id,
        source="evtx",
        source_file="x.evtx",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=ts,
        host=host,
        channel="Microsoft-Windows-PowerShell/Operational" if host == TRIGGER_HOST else "Security",
        event_code="4104" if host == TRIGGER_HOST else "4624",
        fields=built,
    )


class _WorkerTestBroker:
    """The same minimal broker ``test_full_pipeline_synthetic_live.py`` uses: ``kb.search`` via
    the real production dispatch against ``REAL_PATHS`` (there is no "isolated" concept for the
    kb subprocess in real production), every other tool a scripted, deterministic stand-in."""

    def __init__(self, paths: WardenPaths, settings: Settings) -> None:
        self._paths = paths
        self._settings = settings

    def call(self, node: str, tool: str, arguments: Mapping[str, Any]) -> Any:
        if tool == "kb.search":
            result = _search_impl(
                self._paths, self._settings, query=arguments["query"], k=arguments["k"]
            )
            assert isinstance(result, KBSearchResult)
            return result
        if tool == "siem.search_events":
            return SearchEventsResult(
                host_handle="$H1",
                window_start=BASE,
                window_end=BASE,
                events=[],
                total=0,
                truncated=False,
            )
        if tool == "assets.lookup_host":
            return AssetRecord(
                handle="$H1",
                kind="host",
                found=True,
                name=TRIGGER_HOST,
                role="workstation",
                criticality="low",
                owner=None,
                crown_jewel=False,
            )
        if tool == "siem.prior_alerts":
            return PriorAlertsResult(
                host_handle="$H1", rule_id="r", lookback_days=30, as_of=BASE, verdict_counts={}
            )
        raise AssertionError(f"unscripted tool call: {tool}")


@pytest.fixture
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> WardenPaths:
    paths = WardenPaths(
        root=REAL_PATHS.root, data=tmp_path / "data", approver_key_dir=tmp_path / "keys"
    )
    paths.ensure_dir(paths.data)
    settings = Settings(  # type: ignore[call-arg]
        warden_kb_local_only=True, warden_kb_local_index="enriched", _env_file=None
    )
    monkeypatch.setattr("warden.graph.runner.get_paths", lambda: paths)
    monkeypatch.setattr("warden.graph.runner.get_settings", lambda: settings)

    WardenPaths.ensure_parent(paths.kb_chunks_file)
    shutil.copyfile(REAL_PATHS.kb_local_enriched_chunks_file, paths.kb_chunks_file)

    broker = _WorkerTestBroker(REAL_PATHS, settings)

    @contextmanager
    def _fake_broker_cm(
        _paths: WardenPaths, *, policy: Any, scope: Any, cassette: Any, ledger: Any
    ):
        yield broker

    monkeypatch.setattr("warden.graph.runner._broker", _fake_broker_cm)
    return paths


@pytest.mark.live
@needs_enriched_index
def test_the_worker_automatically_triages_a_newly_detected_alert_with_no_button_click(
    isolated: WardenPaths,
) -> None:
    store = EventStore(isolated.warden_db)
    background = [
        _event(
            f"BG{i}",
            BACKGROUND_HOST,
            BASE,
            {"Computer": (BACKGROUND_HOST, Tier.T0), "TargetUserName": ("svc-account", Tier.T0)},
        )
        for i in range(24)
    ]
    trigger = _event(
        "E1",
        TRIGGER_HOST,
        BASE,
        {"Computer": (TRIGGER_HOST, Tier.T0), "EventData.CommandLine": (ENCODED_CMD, Tier.T1)},
    )
    store.insert_events([*background, trigger])

    (rule,) = SigmaCollection.from_yaml(RULE_YAML).rules
    detection = run_detection(
        store, [rule], families={RULE_ID: "powershell_execution"}, detectors=[]
    )
    assert detection.hits == 1
    written = store.store_alerts(detection.alerts)
    assert written == 1
    alert_id = detection.alerts[0].alert_id

    # Explicitly opted in -- the worker is off by default (WARDEN_WORKER_ENABLED); this test is
    # about what an enabled worker does, against isolated synthetic data only.
    settings = Settings(  # type: ignore[call-arg]
        warden_worker_enabled=True,
        warden_kb_local_only=True,
        warden_kb_local_index="enriched",
        _env_file=None,
    )
    worker = TriageWorker(isolated, settings, batch_limit=5)

    # Before any tick: nothing has run, exactly what "newly generated, never triaged" means.
    assert pending_alert_ids(isolated) == [alert_id]
    assert not (isolated.cases_dir / f"{alert_id}.json").exists()

    summary = worker.tick_once()

    # --- The worker found and processed the alert through the real production entry point ------
    assert "processed 1" in summary
    assert pending_alert_ids(isolated) == []  # no longer pending: reached a terminal disposition
    case_file = isolated.cases_dir / f"{alert_id}.json"
    assert case_file.is_file()

    history = RunHistoryStore(isolated.run_history_file).list_all()
    assert len(history) == 1
    assert history[0].case_id == alert_id

    # --- Evidence-grounding invariant this directive requires regardless of final outcome ------
    raw = json.loads(case_file.read_text(encoding="utf-8"))
    # Never a crash: the adjudicator must always produce a schema-valid Verdict for this case
    # (2026-10-25 "final adjudicator reliability fix" directive). A legitimate needs_human (via
    # citation_verifier's own, independent grounding check) is still an acceptable outcome; a
    # genuine node error is not.
    assert not raw.get("errors"), f"worker-driven run reported node errors: {raw.get('errors')}"

    # --- Idempotency: a second tick must never reprocess this alert ----------------------------
    case_bytes_before = case_file.read_bytes()
    second_summary = worker.tick_once()
    # Nothing eligible this tick: `_tick` returns before ever calling `run_pending_alerts`, so
    # the summary reads "no eligible alerts", not "processed 0 ..." -- either phrasing would be
    # an acceptable idempotency signal, but asserting the real one pins the actual code path.
    assert second_summary == "no eligible alerts"
    assert case_file.read_bytes() == case_bytes_before  # untouched, not silently re-run
    assert len(RunHistoryStore(isolated.run_history_file).list_all()) == 1  # no new attempt
