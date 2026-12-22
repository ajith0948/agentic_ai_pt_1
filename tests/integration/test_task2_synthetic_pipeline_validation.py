"""Task 2 of the 2026-10-24 directive: validate the real graph end to end against synthetic
security events, in isolated temporary storage, through the real production entry point
(``graph.runner.start`` -- not ``graph.invoke`` called directly, so the real checkpoint/case-file
persistence this directive's Task 3 also cares about is genuinely exercised, not bypassed).

Drives the real, local-only ``field_analyst`` (actual Ollama call) and the real ``report``/gate
nodes. The tool-call layer is faked (same pattern ``test_field_role_ollama_live.py`` already
established and documents at length): standing up the real ``kb_server.py``/``siem_server.py``
etc. MCP *subprocesses* here would inherit this machine's real ``.env`` (a subprocess reads its
own environment and dotenv file independently of anything this test patches in-process), risking
a real paid Gemini call the moment ``kb.search`` is reached -- exactly the mistake flagged in this
directive's own "Current verified findings" and explicitly forbidden again here. Faking the broker
instead keeps every external call unreachable by construction while still exercising the real
``retrieve_kb`` node's own refusal-handling code and the real ``report``/gate nodes downstream of
it -- never stubbing the KB node's own logic, only the transport underneath it (CLAUDE.md rule 4
analog: this is a test boundary, not a production code path).

This is the honest, current production behaviour, not a bypassed one: ``config/models.yaml``'s
``embeddings`` role is still ``gemini-embedding-2`` (ARCHITECTURE §8.1's "Local embeddings
capability" note -- added, not enabled, by this same directive's Task 1), so with no key
``kb.search`` is refused for every query and the graph fails closed to ``needs_human`` at
``retrieve_kb``, never guessing "benign" or "malicious" from missing context.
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
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.state import RunConfig
from warden.models.tools import AssetRecord, PriorAlertsResult, SearchEventsResult
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings
from warden.tools.validation import RefusalReason, ToolCallRefused
from warden.ui.combined_view import compute_combined_results

BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
HOST = "WS-FIN-07"
ENCODED_CMD = "powershell -enc ZQBYAA=="
ALERT_ID = "d" * 32
REAL_ROOT = get_paths().root
_PROVIDER_ENV_VARS = (
    "GEMINI_API_KEY",
    "GEMINI_API_KEY_EXTRA",
    "GROQ_API_KEY",
    "OPENROUTER_API_KEY",
)


@pytest.fixture(autouse=True)
def _no_cloud_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Belt-and-suspenders, same as ``test_field_role_ollama_live.py``: the fake broker already
    makes a real KB/cloud call unreachable, but this removes any doubt a reader might have."""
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


class _KbUnavailableBroker:
    """Stands in for the real stdio tool servers (see module docstring for why no real subprocess
    is started here): local-only lookups succeed, ``kb.search`` is refused exactly as the real
    ``kb_server.py`` behaves today with no Gemini embeddings key."""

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


@contextmanager
def _fake_broker_cm(paths: WardenPaths, *, policy: Any, scope: Any, cassette: Any, ledger: Any):
    yield _KbUnavailableBroker()


@pytest.fixture
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> WardenPaths:
    paths = WardenPaths(root=REAL_ROOT, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    paths.ensure_dir(paths.data)
    paths.ensure_parent(paths.kb_chunks_file).write_text("", encoding="utf-8")
    monkeypatch.setattr("warden.graph.runner.get_paths", lambda: paths)
    monkeypatch.setattr(
        "warden.graph.runner.get_settings",
        lambda: Settings(_env_file=None),  # type: ignore[call-arg]
    )
    # Real StdioTransport subprocesses are never started here -- see module docstring.
    monkeypatch.setattr("warden.graph.runner._broker", _fake_broker_cm)
    return paths


@pytest.mark.live
def test_the_real_graph_reaches_needs_human_and_the_combined_ui_agrees_with_the_persisted_case(
    isolated: WardenPaths,
) -> None:
    store = EventStore(isolated.warden_db)
    fields = {"Computer": (HOST, Tier.T0), "EventData.CommandLine": (ENCODED_CMD, Tier.T1)}
    store.insert_events([_event("E1", fields)])
    store.store_alerts([_alert(ALERT_ID)])

    result = runner.start(ALERT_ID, RunConfig(config_name="task2-synthetic-validation"))

    # (a) the locally configured agents execute: field_analyst produced a real structured output
    # from the real local Ollama server.
    assert result.get("field_analyses") is not None
    assert "assessment" not in result  # never reached behavioral_analyst
    assert "verdict" not in result  # never reached adjudicator

    # (b) KB retrieval produces an explicitly handled unavailable state -- never silently "benign".
    assert len(result["errors"]) == 1
    assert result["errors"][0].node == "retrieve_kb"

    # (c) the workflow reaches a documented human-verification requirement, not a crash or a guess.
    assert result["gate"].outcome == "needs_human"
    assert result["gate"].explanation  # a reason is recorded, not a bare flag

    # (d) persisted outputs exist on disk, through the real report node.
    assert Path(result["report_path"]).is_file()
    case_file = isolated.cases_dir / f"{ALERT_ID}.json"
    assert case_file.is_file()

    # (e) the Combined Decision UI, reading only the persisted case file + alert store, agrees
    # with what the graph actually returned -- never a second, independently-computed verdict.
    summary = compute_combined_results(isolated)
    row = next(r for r in summary.incidents if r.incident_id == ALERT_ID)
    assert row.workflow_status == result["gate"].outcome
    assert row.human_detection == "human_verification_required"
    assert row.final_verdict == "human_verification_required"
    assert row.multi_agent_outcome == "human_verification_required"
