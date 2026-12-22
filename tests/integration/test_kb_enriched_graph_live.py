"""Live, local-only proof for the 2026-10-25 "adopt the validated local KB enrichment" directive
(Task 5): the real investigation graph -- via ``graph.runner.start``, the real production entry
point -- can retrieve evidence from the PERSISTENT, content-enriched experimental index built at
``data/kb_local_enriched/`` (TECH_DECISIONS.md's "Sixth follow-on decision": Recall@5 0.800 ->
0.880, measured with zero regressions), and the graph's downstream nodes, case persistence and
Combined Decision view remain consistent when fed from it.

Only the tool-call TRANSPORT is faked, for the same reason established throughout this session: a
real MCP subprocess reads its own ``.env`` independently of anything patched in this process. The
``kb.search`` branch below calls the REAL ``kb_search()`` function (``tools/kb_tools.py``) against
the REAL, persistent ``data/kb_local_enriched/`` index and ``ENRICHED_COLLECTION`` -- read-only
queries only, nothing is written there or to ``data/kb_local/``, ``data/kb/`` or ``data/qdrant/``.
The isolated test's own ``paths.kb_chunks_file`` (what evidence-reference hydration looks ids up
against) is populated from a copy of the real ``data/kb_local_enriched/chunks.jsonl``, so a
``chunk_id`` returned by the enriched index resolves to the same real, enriched chunk here too.

The alert is synthetic (never a real alert or case). ``@pytest.mark.live`` (skipped by default,
per ``pyproject.toml``'s ``addopts = "-m 'not live'"``). Skipped outright if the persistent
enriched index has not been built yet.

**Observed, independent limitation (not caused by this directive's enrichment work):** the real
local chat model used by ``behavioral_analyst`` (``llama3.2:3b-instruct-q4_K_M``, ADR-019) used to
reject its own structured-output schema 3/3 times on this synthetic alert's command line -- root-
caused by the 2026-10-25 "fix local behavioral analyst structured output" directive as a degenerate
repetition loop inside the (then-unbounded) ``behaviors`` list, which consumed the entire
``num_predict`` budget before the JSON ever closed (Ollama's own ``done_reason`` was ``'length'``).
That directive bounded ``BehaviorAssessment.behaviors``/``techniques`` and
``CandidateTechnique.kb_refs``/``evidence_ids`` with ``max_length`` (JSON Schema ``maxItems``,
enforced by Ollama's grammar-constrained decoding), which fixes the truncation: the model's output
is now syntactically valid every attempt. On this exact alert, the model still fails closed to
``needs_human`` three attempts later, but now for a *different*, legitimate, pre-existing reason --
it cites an ATT&CK technique/KB chunk_id that was never present in this alert's actual retrieved
``kb_context`` (a prompt-grounding limitation of the 3B model, not a structured-output defect), and
the existing evidence-reference guard correctly rejects it (CLAUDE.md rule 3). Reproduced
identically against the UNENRICHED ``kb_local`` baseline collection with a diagnostic script (not
committed), confirming both the fix and the remaining limitation are independent of KB content:
``retrieve_kb`` itself is what this test asserts on, and it succeeds cleanly against the enriched
index either way. This test therefore validates KB retrieval and evidence-reference correctness
precisely, and accepts whatever terminal gate decision the downstream (unrelated) chat-model layer
reaches, rather than requiring one specific outcome.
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

from warden.graph import runner
from warden.ingest.event_store import EventStore
from warden.kb.embeddings import CachedEmbedder, EmbeddingCache, OllamaEmbedder
from warden.kb.indexer import ENRICHED_COLLECTION
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.state import RunConfig
from warden.models.tools import AssetRecord, KBSearchResult, PriorAlertsResult, SearchEventsResult
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings
from warden.tools.kb_tools import kb_search
from warden.ui.combined_view import compute_combined_results

BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
HOST = "WS-FIN-07"
ENCODED_CMD = "powershell.exe -nop -w hidden -enc ZQBYAA=="
ALERT_ID = "d" * 32
MODEL = "nomic-embed-text"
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
        rule_id="5f1d8c2e-9a4b-4c1e-8f7a-2b3c4d5e6f71",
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


class _EnrichedIndexBroker:
    """Every tool a real alert triage reaches up to and including ``retrieve_kb``. ``kb.search``
    is serviced by the REAL ``kb_search()`` function against the REAL, persistent, content-
    enriched experimental index (read-only)."""

    def __init__(self, qdrant_dir: Path, embedder: CachedEmbedder) -> None:
        self._qdrant_dir = qdrant_dir
        self._embedder = embedder

    def call(self, node: str, tool: str, arguments: Mapping[str, Any]) -> Any:
        if tool == "kb.search":
            result = kb_search(
                self._qdrant_dir,
                self._embedder,
                query=arguments["query"],
                k=arguments["k"],
                collection=ENRICHED_COLLECTION,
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
    paths = WardenPaths(
        root=REAL_PATHS.root, data=tmp_path / "data", approver_key_dir=tmp_path / "keys"
    )
    paths.ensure_dir(paths.data)
    monkeypatch.setattr("warden.graph.runner.get_paths", lambda: paths)
    monkeypatch.setattr(
        "warden.graph.runner.get_settings",
        lambda: Settings(_env_file=None),  # type: ignore[call-arg]
    )

    # The graph's own chunk index (what evidence hydration looks chunk_ids up against) is a copy
    # of the REAL, persistent, enriched chunk file -- never the production or kb_local ones, and
    # never written back to data/kb_local_enriched/.
    WardenPaths.ensure_parent(paths.kb_chunks_file)
    shutil.copyfile(REAL_PATHS.kb_local_enriched_chunks_file, paths.kb_chunks_file)

    embedder = CachedEmbedder(
        OllamaEmbedder(MODEL), EmbeddingCache(paths.kb_embeddings_db), model=MODEL
    )
    broker = _EnrichedIndexBroker(REAL_PATHS.kb_local_enriched_qdrant_dir, embedder)

    @contextmanager
    def _fake_broker_cm(
        _paths: WardenPaths, *, policy: Any, scope: Any, cassette: Any, ledger: Any
    ):
        yield broker

    # Real StdioTransport subprocesses are never started here -- see module docstring.
    monkeypatch.setattr("warden.graph.runner._broker", _fake_broker_cm)
    return paths


@pytest.mark.live
@needs_enriched_index
def test_the_real_graph_retrieves_valid_enriched_evidence_and_persists_a_consistent_case(
    isolated: WardenPaths,
) -> None:
    store = EventStore(isolated.warden_db)
    fields = {"Computer": (HOST, Tier.T0), "EventData.CommandLine": (ENCODED_CMD, Tier.T1)}
    store.insert_events([_event("E1", fields)])
    store.store_alerts([_alert(ALERT_ID)])

    result = runner.start(ALERT_ID, RunConfig(config_name="kb-enriched-graph-validation"))

    # Nothing in this isolated run ever creates the production-shaped or kb_local-shaped paths --
    # the enriched index was queried directly by chosen qdrant_dir, never opened via get_paths().
    assert not isolated.qdrant_dir.exists()
    assert not isolated.kb_local_qdrant_dir.exists()

    assert result.get("field_analyses") is not None
    kb_errors = [error for error in result.get("errors", []) if error.node == "retrieve_kb"]
    assert kb_errors == [], f"retrieve_kb reported errors against the enriched index: {kb_errors}"

    kb_context = result.get("kb_context", [])
    assert kb_context, "retrieve_kb found no chunks even though the enriched index has matches"
    # Evidence-reference validity: every returned chunk_id resolves in the real enriched chunk
    # file, and its source/ref_id match exactly -- the enrichment never altered those fields.
    enriched_by_id = {}
    with REAL_PATHS.kb_local_enriched_chunks_file.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                row = json.loads(line)
                enriched_by_id[row["chunk_id"]] = row
    for chunk in kb_context:
        assert chunk.chunk_id in enriched_by_id, (
            f"unresolvable evidence reference: {chunk.chunk_id}"
        )
        assert chunk.source == enriched_by_id[chunk.chunk_id]["source"]
        assert chunk.ref_id == enriched_by_id[chunk.chunk_id]["ref_id"]
    # The fix this directive measured is exercised for real: the enriched T1059.001 chunk (the
    # one carrying the [WARDEN-added terminology note...] tag) is among the retrieved evidence.
    assert any(chunk.ref_id == "T1059.001" for chunk in kb_context), (
        f"expected the enriched T1059.001 chunk among retrieved evidence, got {kb_context}"
    )

    # The graph reaches SOME terminal gate decision with a reasoned explanation -- needs_human
    # is itself a valid, fail-closed final verdict (CLAUDE.md rule 3), not just a non-needs_human
    # assessment. Any later-node failure here is independent of retrieve_kb, already proven above
    # to have succeeded cleanly against the enriched index; the module docstring records the
    # specific, pre-existing behavioral_analyst limitation observed while validating this.
    assert result["gate"].outcome in {
        "auto_close",
        "escalate",
        "request_approval",
        "auto_execute",
        "needs_human",
    }
    assert result["gate"].explanation
    later_errors = [e for e in result.get("errors", []) if e.node != "retrieve_kb"]
    if result["gate"].outcome == "needs_human":
        assert all(e.node != "retrieve_kb" for e in result.get("errors", [])), (
            "needs_human was reached because of retrieve_kb itself, not a downstream node"
        )
        assert later_errors, "needs_human with no recorded error from any node is unexpected"

    assert Path(result["report_path"]).is_file()
    case_file = isolated.cases_dir / f"{ALERT_ID}.json"
    assert case_file.is_file()
    summary = compute_combined_results(isolated)
    row = next(r for r in summary.incidents if r.incident_id == ALERT_ID)
    assert row.workflow_status == result["gate"].outcome
