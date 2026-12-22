"""Live, local-only proof for the 2026-10-24 directive's items 2/3/6: with
``field_analyst``/``behavioral_analyst``/``adjudicator`` now ollama-only in ``config/models.yaml``,
confirm each role's real structured output against the real local Ollama server, and run the real
compiled graph against a synthetic alert to observe its honest, current end-to-end behaviour.

All tests here are ``@pytest.mark.live`` (skipped by default, per ``pyproject.toml``'s
``addopts = "-m 'not live' --strict-markers"`` -- CLAUDE.md rule 7, "no network by default"). Each
one still defensively strips every cloud provider env var (Gemini/Groq/OpenRouter, both Gemini
keys) even though ``live`` tests normally keep the developer's real ones (``conftest.py``'s
``_hermetic_env``): the three roles' chains are now structurally ollama-only (nothing to fall back
to even with real keys present), but this is belt-and-suspenders so a reader never has to take that
on faith from this file alone. ``localhost:11434`` (Ollama) is never gated by any of these vars.

**Honest limitation, not worked around (item 6):** the real ``retrieve_kb`` node has a real,
pre-existing dependency on a Gemini embeddings key (``tools/servers/kb_server.py``'s
``_CacheOnly`` fallback, already covered by ``tests/unit/test_embeddings.py``) that this directive
does not touch. With that key stripped, every ``kb.search`` query is refused, so the full graph
here reaches ``needs_human`` right after ``gather`` -- never ``behavioral_analyst``/``adjudicator``.
This is simulated through the fake broker's own ``kb.search`` branch (never the real
``kb_server.py`` MCP process -- standing one up is its own existing test surface, not this one's
job) rather than faked away, and is exactly the real, current behaviour: nothing here claims the
graph reaches those two nodes when it cannot. Each role's own structured output is instead proven
directly, by calling its real node function (the exact code the graph itself calls).
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from warden.agents.adjudicator import adjudicator
from warden.agents.behavioral_analyst import behavioral_analyst
from warden.agents.field_analyst import field_analyst
from warden.governance.audit_ledger import AuditLedger
from warden.graph.build import build_graph
from warden.ingest.event_store import EventStore
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette
from warden.llm.providers import load_models_config
from warden.llm.router import LLMRouter, default_invoker
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.evidence import KBChunk
from warden.models.state import InvestigationPlan, RunConfig, TriageState
from warden.models.tools import AssetRecord, PriorAlertsResult, SearchEventsResult
from warden.models.verdict import BehaviorAssessment, Verdict
from warden.paths import get_paths
from warden.tools.playbooks import load_playbooks
from warden.tools.validation import RefusalReason, ToolCallRefused, load_tool_policy

BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
HOST = "WS-FIN-07"
ENCODED_CMD = "powershell -enc ZQBYAA=="
REAL_PATHS = get_paths()
REAL_MODELS = load_models_config(REAL_PATHS.config / "models.yaml")
_PROVIDER_ENV_VARS = (
    "GEMINI_API_KEY",
    "GEMINI_API_KEY_EXTRA",
    "GROQ_API_KEY",
    "OPENROUTER_API_KEY",
)


@pytest.fixture(autouse=True)
def _no_cloud_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Belt-and-suspenders (see module docstring): strip every cloud provider key even though
    ``live`` tests normally keep them, and even though the ollama-only chains alone already make a
    cloud call structurally unreachable for these three roles."""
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


def _router(tmp_path: Path) -> LLMRouter:
    """A real router over the real, shipped (now ollama-only) role chains, with the real
    ``default_invoker`` -- an actual local call for every role tested here, never a fake/scripted
    one."""
    return LLMRouter(
        REAL_MODELS,
        cassette=Cassette(tmp_path / "llm.sqlite", mode="live"),
        budget=Budget(tmp_path / "budget.sqlite"),
        ledger=AuditLedger(tmp_path / "ledger.jsonl"),
        invoke=default_invoker({}),  # ollama needs no key; nothing else is ever reached
    )


def _config(tmp_path: Path, *, router: LLMRouter, broker: object = None) -> dict[str, Any]:
    return {
        "configurable": {
            "case_id": "probe",
            "ledger": AuditLedger(tmp_path / "ledger.jsonl"),
            "router": router,
            "broker": broker,
        }
    }


@pytest.mark.live
def test_field_analyst_structured_output_against_real_local_ollama(tmp_path: Path) -> None:
    state: TriageState = {
        "case_id": "probe-field-analyst",
        "events": [
            _event(
                "E1",
                {
                    "Computer": (HOST, Tier.T0),
                    "EventData.CommandLine": (ENCODED_CMD, Tier.T1),
                },
            )
        ],
    }
    router = _router(tmp_path)
    config = _config(tmp_path, router=router)

    result = field_analyst(state, config)  # type: ignore[arg-type]

    assert result.get("errors", []) == [], result.get("errors")
    assert "field_analyses" in result
    assert isinstance(result["field_analyses"], list)
    assert "taint" in result


class _NeverCalledBroker:
    def call(self, node: str, tool: str, arguments: Mapping[str, Any]) -> Any:
        raise AssertionError(
            f"unexpected tool call {tool!r} -- this test's plan has an empty extra_query_menu, "
            "so behavioral_analyst must never reach the broker regardless of what the model asks"
        )


@pytest.mark.live
def test_behavioral_analyst_and_adjudicator_structured_output_against_real_local_ollama(
    tmp_path: Path,
) -> None:
    """Chains the two privileged nodes' real outputs together (behavioral_analyst's real
    assessment feeds adjudicator, exactly as the graph itself would), rather than testing each in
    isolation from a canned input -- stronger evidence that real information actually flows
    between them correctly, without the full graph's own retry-loop / KB dependencies.

    ``kb_context`` carries one real, citable chunk, and ``handles`` carries the case's one real
    handle, rather than being empty: a first attempt at this test left both empty and found the
    real local model hallucinating plausible-looking but nonexistent references every time (a KB
    ``chunk_id`` for behavioral_analyst, then a ``$F1`` evidence handle for adjudicator -- it is
    visible in the privileged view's own ``fields`` list regardless, since the view always shows
    every field's handle), correctly rejected by ``output_guard``'s ``unknown_reference`` check
    (CLAUDE.md rule 1 -- a reference is checked against reality, never trusted outright) until the
    router gave up and needed a human. Neither empty collection is this node's real precondition,
    though: the graph always runs ``retrieve_kb`` before this node and always populates
    ``state["handles"]`` during ``load_case``, long before either node sees the case. Giving the
    model what the real pipeline would have already populated by this point is what makes this a
    representative test of the role, not an artificially starved one; both hallucination findings
    are reported in the final summary as genuine, worth-knowing limitations of the 3B model
    (inventing a reference when none exist), not swept under the rug."""
    alert = _alert("probe-behavioral-adjudicator")
    plan = InvestigationPlan(
        family="powershell_execution",
        playbook_sha256="0" * 64,
        steps=[],
        extra_query_menu=[],  # no tool this test's broker would ever need to answer
        plan_sha256="0" * 64,
    )
    kb_chunk = KBChunk(
        chunk_id="attack:T1059.001:0",
        source="attack",
        ref_id="T1059.001",
        title="PowerShell",
        text="Adversaries abuse PowerShell for execution.",
        tactics=["TA0002"],
        deprecated=False,
    )
    event = _event(
        "E1", {"Computer": (HOST, Tier.T0), "EventData.CommandLine": (ENCODED_CMD, Tier.T1)}
    )
    base_state: TriageState = {
        "case_id": alert.alert_id,
        "alert": alert,
        "events": [event],
        "plan": plan,
        "handles": {"$F1": event.fields["Computer"]},
        "evidence": [],
        "kb_context": [kb_chunk],
    }
    router = _router(tmp_path)
    config = _config(tmp_path, router=router, broker=_NeverCalledBroker())

    behavioral_result = behavioral_analyst(base_state, config)  # type: ignore[arg-type]
    assert behavioral_result.get("errors", []) == [], behavioral_result.get("errors")
    assert isinstance(behavioral_result["assessment"], BehaviorAssessment)

    adjudicator_state: TriageState = {**base_state, "assessment": behavioral_result["assessment"]}
    adjudicator_result = adjudicator(adjudicator_state, config)  # type: ignore[arg-type]

    assert adjudicator_result.get("errors", []) == [], adjudicator_result.get("errors")
    assert isinstance(adjudicator_result["verdict"], Verdict)


class _KbUnavailableBroker:
    """Stands in for the real stdio tool servers: the ``powershell_execution`` playbook's
    always-run steps succeed (local SIEM/asset lookups need no external service), but
    ``kb.search`` is refused -- exactly what the real ``kb_server.py`` does today with no Gemini
    embeddings key and nothing pre-cached for a fresh synthetic query (``test_embeddings.py``
    already covers that fail-closed behaviour directly; this fake stands in for the real MCP
    process so this test does not have to start one)."""

    def call(self, node: str, tool: str, arguments: Mapping[str, Any]) -> Any:
        if tool == "kb.search":
            raise ToolCallRefused(RefusalReason.SERVER_ERROR, "no Gemini key set for embeddings")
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


@pytest.mark.live
def test_the_complete_graph_reaches_needs_human_at_kb_retrieval_with_real_local_field_analyst(
    tmp_path: Path,
) -> None:
    """The honest "complete investigation graph" result in this environment today: a real local
    Ollama call for field_analyst succeeds, gather succeeds against local-only tools, and the
    graph then fails closed at retrieve_kb (never behavioral_analyst/adjudicator) because KB
    embeddings have no key -- not because Ollama failed, and not a fabricated or bypassed
    outcome."""
    alert_id = "probe-full-graph"
    store = EventStore(tmp_path / "warden.sqlite")
    event = _event(
        "E1", {"Computer": (HOST, Tier.T0), "EventData.CommandLine": (ENCODED_CMD, Tier.T1)}
    )
    store.insert_events([event])
    store.store_alerts([_alert(alert_id)])

    router = _router(tmp_path)
    policy = load_tool_policy(REAL_PATHS.config / "tool_policy.yaml")
    playbooks = load_playbooks(REAL_PATHS.config / "playbooks", policy)
    graph = build_graph()
    config = {
        "configurable": {
            "thread_id": alert_id,
            "store": store,
            "ledger": AuditLedger(tmp_path / "ledger.jsonl"),
            "cases_dir": tmp_path / "cases",
            "router": router,
            "broker": _KbUnavailableBroker(),
            "playbooks": playbooks,
            "policy": policy,
            "kb_chunks": {},
        }
    }

    result = dict(
        graph.invoke(
            {"case_id": alert_id, "run_config": RunConfig(config_name="live-probe")}, config
        )
    )

    assert result.get("field_analyses") is not None  # field_analyst ran, via real local Ollama
    assert "assessment" not in result  # never reached behavioral_analyst
    assert "verdict" not in result  # never reached adjudicator
    assert len(result["errors"]) == 1
    assert result["errors"][0].node == "retrieve_kb"
    assert result["gate"].outcome == "needs_human"
    assert Path(result["report_path"]).is_file()
