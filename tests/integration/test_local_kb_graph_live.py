"""Live, local-only proof for the 2026-10-24 follow-on directive (Tasks 2/4/9): with a genuinely
local index now built (``kb/indexer.py`` + ``kb/embeddings.py::OllamaEmbedder``, model
``nomic-embed-text``, pulled in Ollama), the real investigation graph -- run through the real
production entry point, ``graph.runner.start``, exactly as
``test_task2_synthetic_pipeline_validation.py`` already established -- can proceed PAST
``retrieve_kb`` instead of failing closed there. That earlier test proved the honest refusal path
(no local embedding model was available yet, so every ``kb.search`` call was refused); this one
proves the honest success path now that a genuinely local embedding model exists.

Only the tool-call TRANSPORT is faked, the same pattern the earlier test established and for the
same reason: a real MCP subprocess reads its own ``.env`` independently of anything patched in this
process, risking a real paid Gemini call the moment ``kb.search`` is reached. The ``kb.search``
branch below calls the REAL ``kb_search()`` function (``tools/kb_tools.py``) against a REAL local
Qdrant index this test builds in its own ``tmp_path`` with REAL Ollama embeddings -- never a stub
that fabricates a result. Every other tool call is handled exactly as the earlier test handled it
(empty/no-op results), since this directive is about the KB stage specifically.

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
from warden.kb.indexer import build_index
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.evidence import KBChunk
from warden.models.state import RunConfig
from warden.models.tools import AssetRecord, KBSearchResult, PriorAlertsResult, SearchEventsResult
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings
from warden.tools.kb_tools import kb_search
from warden.ui.combined_view import compute_combined_results

BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
HOST = "WS-FIN-07"
ENCODED_CMD = "powershell -enc ZQBYAA=="
ALERT_ID = "e" * 32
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
    """Synthetic, deliberately on-topic for both the alert's own rule title/ATT&CK tag (queried
    verbatim by ``retrieve_kb``'s T0 sources) and the behaviour tag a real ``field_analyst`` is
    likely to assign this command line (``BehaviorTag.ENCODED_COMMAND``)."""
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


class _KbLocalBroker:
    """Every tool call a real alert triage reaches before/at ``retrieve_kb``. ``kb.search`` is
    serviced by the REAL ``kb_search()`` function against a REAL local Ollama-embedded index
    (see module docstring); every other tool returns a fixed, empty/found result, matching
    ``test_task2_synthetic_pipeline_validation.py``'s ``_KbUnavailableBroker`` for everything
    except the KB branch itself."""

    def __init__(self, qdrant_dir: Path, embedder: CachedEmbedder) -> None:
        self._qdrant_dir = qdrant_dir
        self._embedder = embedder

    def call(self, node: str, tool: str, arguments: Mapping[str, Any]) -> Any:
        if tool == "kb.search":
            result = kb_search(
                self._qdrant_dir, self._embedder, query=arguments["query"], k=arguments["k"]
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
    monkeypatch.setattr("warden.graph.runner.get_paths", lambda: paths)
    monkeypatch.setattr(
        "warden.graph.runner.get_settings",
        lambda: Settings(_env_file=None),  # type: ignore[call-arg]
    )

    # Build the real, local, isolated index -- same chunks the graph's own chunk index (loaded by
    # runner.start from paths.kb_chunks_file) will hydrate kb.search's chunk_ids against.
    chunks = _kb_chunks()
    write_chunks(chunks, paths.kb_chunks_file)
    embedder = CachedEmbedder(
        OllamaEmbedder(MODEL), EmbeddingCache(paths.kb_embeddings_db), model=MODEL
    )
    build_index(chunks, embedder, paths.qdrant_dir)
    broker = _KbLocalBroker(paths.qdrant_dir, embedder)

    @contextmanager
    def _fake_broker_cm(
        _paths: WardenPaths, *, policy: Any, scope: Any, cassette: Any, ledger: Any
    ):
        yield broker

    # Real StdioTransport subprocesses are never started here -- see module docstring.
    monkeypatch.setattr("warden.graph.runner._broker", _fake_broker_cm)
    return paths


@pytest.mark.live
def test_the_real_graph_proceeds_past_retrieve_kb_via_a_genuinely_local_index(
    isolated: WardenPaths,
) -> None:
    store = EventStore(isolated.warden_db)
    fields = {"Computer": (HOST, Tier.T0), "EventData.CommandLine": (ENCODED_CMD, Tier.T1)}
    store.insert_events([_event("E1", fields)])
    store.store_alerts([_alert(ALERT_ID)])

    result = runner.start(ALERT_ID, RunConfig(config_name="local-kb-graph-validation"))

    # (a) the locally configured agents execute (field_analyst's real structured output).
    assert result.get("field_analyses") is not None

    # (b) KB retrieval succeeded locally: no error recorded for retrieve_kb, and at least one real
    # chunk was hydrated into kb_context (not an empty "nothing found" result either).
    kb_errors = [error for error in result.get("errors", []) if error.node == "retrieve_kb"]
    assert kb_errors == [], (
        f"retrieve_kb reported errors despite a working local index: {kb_errors}"
    )
    kb_context = result.get("kb_context", [])
    assert kb_context, "retrieve_kb found no chunks even though the local index has matches"
    valid_ids = {chunk.chunk_id for chunk in _kb_chunks()}
    assert all(chunk.chunk_id in valid_ids for chunk in kb_context)

    # (c) the graph proceeded past retrieve_kb -- behavioral_analyst ran (it is the very next node
    # and consumes kb_context), not stuck needing human review right at the KB stage.
    assert "assessment" in result or result["gate"].outcome != "needs_human", (
        "graph did not proceed past retrieve_kb"
    )

    # (d) a justified final verdict or a documented human-verification requirement either way.
    assert result["gate"].explanation

    # (e) persisted outputs exist, and the Combined Decision UI agrees with them.
    assert Path(result["report_path"]).is_file()
    case_file = isolated.cases_dir / f"{ALERT_ID}.json"
    assert case_file.is_file()
    summary = compute_combined_results(isolated)
    row = next(r for r in summary.incidents if r.incident_id == ALERT_ID)
    assert row.workflow_status == result["gate"].outcome
