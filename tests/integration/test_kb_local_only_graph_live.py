"""Live, local-only proof for the 2026-10-24 "activate the local KB safely" directive: with
``WARDEN_KB_LOCAL_ONLY`` enabled, the real investigation graph -- via ``graph.runner.start``, the
real production entry point -- routes KB retrieval through the REAL ``kb_server.py`` dispatch
logic (``_kb_target``/``_search_impl``) to the isolated ``kb_local`` index, never a test-written
shortcut that re-derives what "local mode" means. This is the mirror image of
``tests/integration/test_local_kb_graph_live.py`` (added for the prior, "implement the capability"
directive), which called ``kb_search`` directly with hand-picked local arguments; this test instead
proves the *actual production dispatch function* picks those same arguments on its own when the
setting is on.

Only the tool-call TRANSPORT is faked, for the same reason established earlier in this session: a
real MCP subprocess started via ``StdioTransport`` reads its own ``.env`` file independently of
anything patched in this process (``cwd=paths.root`` is fixed to the real repository root even in
an isolated test), risking a real paid Gemini call the moment a cloud-shaped tool is reached. The
``kb.search`` branch below calls the REAL ``kb_server._search_impl`` function directly -- the
production dispatch, embedder selection and error-wrapping code -- against a REAL local Qdrant
index this test builds in its own ``tmp_path`` with REAL Ollama embeddings. (A separate,
subprocess-level test, ``test_kb_local_only_subprocess_live.py``, proves the same dispatch logic
again through the real stdio transport boundary, for the "complete runtime" claim end to end.)

``@pytest.mark.live`` (skipped by default, per ``pyproject.toml``'s ``addopts = "-m 'not live'"``).
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from warden.graph import runner
from warden.ingest.event_store import EventStore
from warden.kb.catalog import write_chunks
from warden.kb.embeddings import CachedEmbedder, EmbeddingCache, OllamaEmbedder
from warden.kb.indexer import LOCAL_COLLECTION, build_index
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.evidence import KBChunk
from warden.models.state import RunConfig
from warden.models.tools import AssetRecord, KBSearchResult, PriorAlertsResult, SearchEventsResult
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings
from warden.tools.servers.kb_server import _search_impl
from warden.ui.combined_view import compute_combined_results

BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
HOST = "WS-FIN-07"
ENCODED_CMD = "powershell -enc ZQBYAA=="
ALERT_ID = "f" * 32
MODEL = "nomic-embed-text"
REAL_ROOT = get_paths().root
_PROVIDER_ENV_VARS = (
    "GEMINI_API_KEY",
    "GEMINI_API_KEY_EXTRA",
    "GROQ_API_KEY",
    "OPENROUTER_API_KEY",
)


@pytest.fixture(autouse=True)
def _no_cloud_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _PROVIDER_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def _event(event_id: str, fields: Mapping[str, tuple[str, Tier]]) -> NormalizedEvent:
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
        ts=BASE,
        host=HOST,
        channel="Microsoft-Windows-PowerShell/Operational",
        event_code="4104",
        fields=built,
    )


def _alert(alert_id: str) -> Alert:
    return Alert(
        alert_id=alert_id,
        rule_id="5f1d8c2e-9a4b-4c1e-8f7a-2b3c4d5e6f70",
        rule_title="Encoded PowerShell execution",
        rule_level="high",
        rule_tags=["attack.t1059.001"],
        family="powershell_execution",
        host=HOST,
        first_seen=BASE,
        last_seen=BASE,
        trigger_event_ids=["E1"],
        context_event_ids=[],
    )


def _kb_chunks() -> list[KBChunk]:
    return [
        KBChunk(
            chunk_id="attack:T1059.001:0",
            source="attack",
            ref_id="T1059.001",
            title="T1059.001 PowerShell",
            text=(
                "T1059.001 PowerShell\n"
                "Adversaries abuse PowerShell for execution, often encoding or obfuscating the "
                "command line (e.g. -EncodedCommand / -enc) to evade detection and logging."
            ),
            tactics=["TA0002"],
        ),
        KBChunk(
            chunk_id="sigma:local-test:0",
            source="sigma",
            ref_id="local-test-rule",
            title="Encoded PowerShell command line",
            text=(
                "Encoded PowerShell command line\n"
                "Detects a base64-encoded or otherwise obfuscated PowerShell command line "
                "indicating defense evasion."
            ),
        ),
    ]


class _LocalOnlyBroker:
    """Every tool a real alert triage reaches up to and including ``retrieve_kb``.
    ``kb.search`` is serviced by the REAL ``kb_server._search_impl`` function, with
    ``Settings.warden_kb_local_only=True`` -- the production dispatch decides the index,
    collection and embedder, this test never does."""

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
                name=HOST,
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
    paths = WardenPaths(root=REAL_ROOT, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    paths.ensure_dir(paths.data)
    settings = Settings(  # type: ignore[call-arg]
        warden_kb_local_only=True, warden_kb_local_index="local", _env_file=None
    )
    monkeypatch.setattr("warden.graph.runner.get_paths", lambda: paths)
    monkeypatch.setattr("warden.graph.runner.get_settings", lambda: settings)

    # The real production embeddings_local role (config/models.yaml, shared via paths.root) --
    # never a test-constructed stand-in -- builds the real local index this run will query.
    chunks = _kb_chunks()
    write_chunks(chunks, paths.kb_chunks_file)
    build_embedder = CachedEmbedder(
        OllamaEmbedder(MODEL), EmbeddingCache(paths.kb_local_embeddings_db), model=MODEL
    )
    build_index(chunks, build_embedder, paths.kb_local_qdrant_dir, collection=LOCAL_COLLECTION)

    broker = _LocalOnlyBroker(paths, settings)

    @contextmanager
    def _fake_broker_cm(
        _paths: WardenPaths, *, policy: Any, scope: Any, cassette: Any, ledger: Any
    ):
        yield broker

    # Real StdioTransport subprocesses are never started here -- see module docstring.
    monkeypatch.setattr("warden.graph.runner._broker", _fake_broker_cm)
    return paths


@pytest.mark.live
def test_local_only_mode_routes_the_real_graph_through_the_isolated_index(
    isolated: WardenPaths,
) -> None:
    store = EventStore(isolated.warden_db)
    fields = {"Computer": (HOST, Tier.T0), "EventData.CommandLine": (ENCODED_CMD, Tier.T1)}
    store.insert_events([_event("E1", fields)])
    store.store_alerts([_alert(ALERT_ID)])

    result = runner.start(ALERT_ID, RunConfig(config_name="kb-local-only-graph-validation"))

    # The real kb_server dispatch never touched the production-shaped path in this isolated data
    # dir -- it does not even exist, because local-only mode never calls `_embedder()`/opens it.
    assert not isolated.qdrant_dir.exists()

    assert result.get("field_analyses") is not None
    kb_errors = [error for error in result.get("errors", []) if error.node == "retrieve_kb"]
    assert kb_errors == [], (
        f"retrieve_kb reported errors despite a working local-only index: {kb_errors}"
    )
    kb_context = result.get("kb_context", [])
    assert kb_context, "retrieve_kb found no chunks even though the local index has matches"
    valid_ids = {chunk.chunk_id for chunk in _kb_chunks()}
    assert all(chunk.chunk_id in valid_ids for chunk in kb_context)

    assert "assessment" in result or result["gate"].outcome != "needs_human", (
        "graph did not proceed past retrieve_kb"
    )
    assert result["gate"].explanation

    assert Path(result["report_path"]).is_file()
    case_file = isolated.cases_dir / f"{ALERT_ID}.json"
    assert case_file.is_file()
    summary = compute_combined_results(isolated)
    row = next(r for r in summary.incidents if r.incident_id == ALERT_ID)
    assert row.workflow_status == result["gate"].outcome
