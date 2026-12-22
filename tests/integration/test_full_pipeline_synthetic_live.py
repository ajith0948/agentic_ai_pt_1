"""Full synthetic pipeline, through the real production entry points (2026-10-25 "final end-to-
end integration" directive, Task C): rule detection -> multi-agent investigation -> enriched
local KB retrieval -> ML scoring -> combined decision, all against isolated synthetic data.

Every stage calls the real production function, never a hand-faked shortcut:

1. **Rule detection**: a tiny, self-authored Sigma rule (not one of the shipped curated rules --
   those need real attack-sample fixtures this directive must not download) run through the real
   ``detection.sigma_runner.run_rules``/``alert_builder.run_detection``/``build_alerts`` -- the
   same functions ``cli.py``'s ``warden detect`` calls -- over an isolated ``EventStore`` seeded
   with synthetic events. The resulting ``Alert`` (id, too, since it is a hash of
   rule/host/bucket) is produced by this code, never hand-constructed.
2. **Multi-agent investigation**: ``graph.runner.start``, the real production entry point.
3. **Enriched local KB retrieval**: the real ``kb_server._kb_target``/``_search_impl`` dispatch
   (2026-10-25 Task A's fix) with ``warden_kb_local_only=True`` and
   ``warden_kb_local_index="enriched"``, against the real, persistent ``data/kb_local_enriched/``
   index -- read-only, nothing written there or to ``data/kb_local/``/``data/kb/``/``data/qdrant/``.
   Only the tool-call TRANSPORT is faked (same reason established throughout this session: a real
   MCP subprocess reads its own ``.env`` independently of anything patched in-process, risking a
   real paid Gemini call); the dispatch function itself -- the thing Task A changed -- is the real
   one, not re-derived here.
4. **ML scoring**: ``ml.train.run_training`` fits a real IsolationForest over the isolated store's
   events (never the real, production ``data/ml/`` model), then ``ml.infer.score_alert`` --
   exactly ``ui/ml_view.py``'s own production path -- scores the alert against it.
5. **Combined decision**: ``ui.combined_view.compute_combined_results``, reading only the
   persisted alert/case/ML records this run actually wrote.

``@pytest.mark.live`` (skipped by default, per ``pyproject.toml``'s ``addopts = "-m 'not live'"``).
Skipped outright if the persistent enriched index has not been built yet.

**Adjudicator KB-grounding fix (2026-10-25 "final adjudicator reliability fix" directive):**
earlier runs of this exact synthetic case surfaced a THIRD distinct failure mode, on the
``adjudicator`` node rather than ``behavioral_analyst``. Raw-capture diagnosis (same technique as
the 2026-10-25 "fix local behavioral analyst structured output" directive) showed
``done_reason: 'stop'`` and ``eval_count`` well under the configured budget on all 3 attempts --
NOT the degenerate-repetition truncation bug that directive fixed. The model's reply parsed as
syntactically valid JSON but failed ``Claim._malicious_needs_kb`` (``models/verdict.py``): its
first claim carried ``"stance": "supports_malicious"`` with ``"kb_refs": []``, identically on all
3 attempts (temperature 0), while its other claims DID carry kb_refs -- a prompt-compliance gap,
not a hallucinated reference. Because ``state["verdict"]`` was never set, this read as a genuine
node error (``multi_agent_outcome == "error"``), not an expected refusal.

Fixed in ``agents/adjudicator.py``/``prompts/adjudicator.md``/``security/output_guard.py``: the
prompt now restates the case's own closed list of valid chunk ids inline, with an explicit escape
hatch ("write ``stance: "context"`` instead of leaving ``kb_refs`` empty" when no claim's
technique is backed by one), and ``constrained_verdict_schema`` narrows
``Claim.kb_refs[].chunk_id`` to a per-case ``Literal`` -- the same mechanism Task B of the prior
directive proved for the behavioral analyst -- so a hallucinated citation is rejected
structurally too. ``Claim._malicious_needs_kb`` itself is unchanged: this fixes a model-
compliance gap, it never loosens the guard that correctly caught it.

This test's assertions below now require ``multi_agent_outcome == "human_verification_required"``
as the only legitimate ``needs_human`` reading for this case -- ``"error"`` is no longer
tolerated, since the adjudicator must always produce a schema-valid ``Verdict`` now (asserted
directly below via ``result["verdict"]``). This specific synthetic case still has one borderline
technique attribution that ``citation_verifier``'s own, independent, stricter grounding check (a
different, correctly-functioning layer this directive does not touch) cannot confirm from the
rule's own tags within its retry budget, so it legitimately still reaches ``needs_human`` --
correctly read as ``human_verification_required`` rather than forced into an automated verdict
(CLAUDE.md rule 3; this directive's own step 5: never force malicious/benign when evidence is
insufficient).
"""

from __future__ import annotations

import hashlib
import json
import shutil
from collections.abc import Mapping
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sigma.collection import SigmaCollection

from warden.detection.alert_builder import run_detection
from warden.graph import runner
from warden.ingest.event_store import EventStore
from warden.ml.infer import load_model, score_alert
from warden.ml.train import run_training
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.state import RunConfig
from warden.models.tools import AssetRecord, KBSearchResult, PriorAlertsResult, SearchEventsResult
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings
from warden.tools.servers.kb_server import _search_impl
from warden.ui.combined_view import compute_combined_results

BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
TRIGGER_HOST = "WS-FIN-07"
BACKGROUND_HOST = "WS-OTHER-01"
ENCODED_CMD = "powershell.exe -nop -w hidden -enc ZQBYAA=="
RULE_ID = "9e2c7a10-4b3d-4f61-8a2e-6c71d4f9b001"
RULE_YAML = f"""
title: Synthetic Encoded PowerShell Trigger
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


def _trigger_event() -> NormalizedEvent:
    return _event(
        "E1",
        TRIGGER_HOST,
        BASE,
        {"Computer": (TRIGGER_HOST, Tier.T0), "EventData.CommandLine": (ENCODED_CMD, Tier.T1)},
    )


def _background_events(n: int) -> list[NormalizedEvent]:
    """Generic, benign-shaped events -- the trigger event's own host/channel/event_code are each
    unique among this background, so the real IsolationForest has real structural signal to flag
    it against, never a fabricated score."""
    return [
        _event(
            f"BG{i}",
            BACKGROUND_HOST,
            BASE - timedelta(minutes=5 * (i + 1)),
            {"Computer": (BACKGROUND_HOST, Tier.T0), "TargetUserName": ("svc-account", Tier.T0)},
        )
        for i in range(n)
    ]


class _FullPipelineBroker:
    """Every tool the real investigation reaches up to and including ``retrieve_kb``.
    ``kb.search`` is serviced by the REAL ``kb_server._search_impl``/``_kb_target`` dispatch
    (2026-10-25 Task A) -- not a hand-picked qdrant dir/collection -- so this test proves the
    actual production dispatch function picks the enriched index on its own. ``paths`` here is
    deliberately ``REAL_PATHS``, never the isolated test paths: in real production the kb server
    subprocess always resolves ``kb_local_enriched_qdrant_dir`` from the one real, configured
    ``WARDEN_DATA_DIR`` -- there is no separate "isolated" data directory concept outside tests --
    so this mirrors that, while the graph's own case files/checkpoints/ledger stay isolated
    (passed separately into ``graph.runner`` via the ``isolated`` fixture's monkeypatches)."""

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

    # The graph's own chunk index (what evidence hydration looks chunk_ids up against) is a copy
    # of the REAL, persistent, enriched chunk file -- never the production or kb_local ones.
    WardenPaths.ensure_parent(paths.kb_chunks_file)
    shutil.copyfile(REAL_PATHS.kb_local_enriched_chunks_file, paths.kb_chunks_file)

    broker = _FullPipelineBroker(REAL_PATHS, settings)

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
def test_rule_detection_through_combined_decision_on_isolated_synthetic_data(
    isolated: WardenPaths,
) -> None:
    store = EventStore(isolated.warden_db)
    background = _background_events(24)
    trigger = _trigger_event()
    store.insert_events([*background, trigger])

    # --- Stage 1: rule detection (the real production function, not a hand-built Alert) ----------
    (rule,) = SigmaCollection.from_yaml(RULE_YAML).rules
    detection = run_detection(
        store, [rule], families={RULE_ID: "powershell_execution"}, detectors=[]
    )
    assert [r.error for r in detection.results] == [None]
    assert detection.hits == 1
    assert len(detection.alerts) == 1
    alert = detection.alerts[0]
    assert alert.trigger_event_ids == ["E1"]
    written = store.store_alerts(detection.alerts)
    assert written == 1
    alert_id = alert.alert_id

    # --- Stage 2 + 3: multi-agent investigation + enriched local KB retrieval ---------------------
    result = runner.start(alert_id, RunConfig(config_name="full-pipeline-synthetic-validation"))

    # Nothing in this isolated run ever creates the production-shaped or kb_local-shaped paths.
    assert not isolated.qdrant_dir.exists()
    assert not isolated.kb_local_qdrant_dir.exists()

    assert result.get("field_analyses") is not None
    # Regression guard (2026-10-25 "final adjudicator reliability fix" directive): the
    # adjudicator must always produce a schema-valid Verdict for this case now, never crash with
    # state["verdict"] unset -- that was the exact pre-fix failure (see module docstring).
    assert result.get("verdict") is not None
    kb_errors = [e for e in result.get("errors", []) if e.node == "retrieve_kb"]
    assert kb_errors == [], f"retrieve_kb reported errors against the enriched index: {kb_errors}"
    kb_context = result.get("kb_context", [])
    assert kb_context, "retrieve_kb found no chunks even though the enriched index has matches"
    enriched_by_id: dict[str, dict[str, Any]] = {}
    with REAL_PATHS.kb_local_enriched_chunks_file.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                row = json.loads(line)
                enriched_by_id[row["chunk_id"]] = row
    for chunk in kb_context:
        assert chunk.chunk_id in enriched_by_id, (
            f"unresolvable evidence reference: {chunk.chunk_id}"
        )

    assert result["gate"].outcome in {
        "auto_close",
        "escalate",
        "request_approval",
        "auto_execute",
        "needs_human",
    }
    assert result["gate"].explanation
    case_file = isolated.cases_dir / f"{alert_id}.json"
    assert Path(result["report_path"]).is_file()
    assert case_file.is_file()

    # --- Stage 4: ML scoring (a real IsolationForest trained on this isolated store) --------------
    training_record = run_training(isolated, contamination=0.1)
    assert training_record.n_training_events == 25
    model = load_model(isolated)
    assert model is not None
    ml_result = score_alert(model, store, alert)
    assert ml_result.outcome in {"detected", "not_detected"}  # never "error" on a clean run
    assert ml_result.model_version == training_record.run_id

    # --- Stage 5: combined decision, reading only what the real stages above persisted ------------
    summary = compute_combined_results(isolated)
    row = next(r for r in summary.incidents if r.incident_id == alert_id)
    assert row.rule_outcome == "detected"
    assert row.workflow_status == result["gate"].outcome
    assert row.multi_agent_outcome != "not_run"  # the investigation genuinely ran
    if result["gate"].outcome == "needs_human":
        # "error" is no longer tolerated here (2026-10-25 "final adjudicator reliability fix"
        # directive): that reading meant state["verdict"] was never set because the adjudicator
        # crashed -- the exact bug this directive fixed. The only legitimate needs_human reading
        # left for this case is citation_verifier's own, independent, expected-refusal-shaped
        # retry exhaustion (module docstring).
        assert row.multi_agent_outcome == "human_verification_required"
        assert row.human_detection == "human_verification_required"
    assert row.ml_outcome == ml_result.outcome
    if ml_result.outcome == "detected":
        assert f"{ml_result.flagged_event_count}/" in row.ml_detail
    else:
        assert row.ml_detail

    # --- Retry safety / idempotency: re-running detection and the graph must not corrupt state ----
    redetection = run_detection(
        store, [rule], families={RULE_ID: "powershell_execution"}, detectors=[]
    )
    assert len(redetection.alerts) == 1
    assert redetection.alerts[0].alert_id == alert_id
    rewritten = store.store_alerts(redetection.alerts)
    assert rewritten == 1  # re-storing the same alert id is safe, never a duplicate

    result_again = runner.start(
        alert_id, RunConfig(config_name="full-pipeline-synthetic-validation")
    )
    assert result_again["gate"].outcome == result["gate"].outcome

    summary_again = compute_combined_results(isolated)
    row_again = next(r for r in summary_again.incidents if r.incident_id == alert_id)
    assert row_again.workflow_status == row.workflow_status
    assert row_again.final_verdict == row.final_verdict
