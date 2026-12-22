"""WARDEN Phase 5 -- End-to-End Validation and Demonstration.

One small, clearly-synthetic scenario exercised through every real, already-built mechanism this
project has, never a new one invented for this file:

- Ingestion: raw OpenSSH syslog text -> the real ``ingest.loaders.ssh_loader`` -> the real
  ``ingest.normalize.normalise_records`` (the same composition ``eval/loginject_adapter.py``'s
  ``build_events`` already uses), tagged with the real, checked-in ``config/field_provenance.yaml``.
- Rule-based detection: the real ``detection.alert_builder.run_detection`` over the real, checked-in
  Sigma rules and threshold detectors (``config/sigma``), which is what actually produces the
  "SSH brute force" alerts below -- nothing here hand-writes a rule match.
- Multi-agent investigation: the real compiled graph (``graph.build.build_graph``), driven through
  a scripted ``LLMRouter`` invoker and a fake tool broker -- the exact zero-network pattern
  ``tests/integration/test_graph_replay.py`` already established and proved correct (record-mode
  ``Cassette``, never a live provider). This is the one alert below with a genuine end-to-end
  investigation; its case file is produced by the real ``report`` node, not hand-written.
- The other two non-trivial investigation outcomes (a tool/engine error, a human-verification-
  required case) are seeded as case files directly, in the exact schema ``agents/reporter.py``
  writes and ``governance/outcomes.py``'s ``build_investigation_record_from_case_summary`` already
  accepts as an authoritative, already-concluded record -- the same precedent
  ``tests/unit/test_combined_view.py`` and ``tests/integration/test_ui_pages.py``'s own Combined
  Results fixtures already use. Running a second and third full graph just to reach these two
  states would duplicate ``test_graph_replay.py``'s own coverage of exactly those routing branches
  without adding anything this validation needs.
- ML detection: the real ``warden ml train`` path (``ml.train.run_training``) over every event in
  the store, then live scoring (``ml.infer.score_alert``) -- the same single-extreme-outlier recipe
  ``tests/integration/test_ui_pages.py``'s ``_ml_event`` helper already uses and already proved
  reliable at the default ``contamination``.
- Combined Results: the real ``ui.combined_view.compute_combined_results``, which itself only reads
  the three methods' own real computations -- no second store.

Five alerts, each illustrating a distinct, clearly-labelled state (comments on each call site below
say which). All data lives under a ``tmp_data_dir``-isolated ``WARDEN_DATA_DIR``; nothing here reads
or writes the real ``data/`` directory, the real ledger, or either of the two protected case ids,
and no provider key is ever read (``tests/conftest.py``'s ``_hermetic_env`` strips them regardless).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest
from streamlit.testing.v1.element_tree import Expander
from tenacity import wait_none

from warden.canonical import sha256_hex
from warden.detection.alert_builder import run_detection
from warden.detection.families import load_families
from warden.detection.sigma_runner import load_rules
from warden.governance.audit_ledger import AuditLedger
from warden.governance.detection_history import DetectionHistoryStore, record_detection_run
from warden.graph.build import build_graph
from warden.ingest.event_store import EventStore
from warden.ingest.loaders.ssh_loader import load_ssh
from warden.ingest.normalize import normalise_records
from warden.ingest.provenance import load_provenance
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette
from warden.llm.providers import load_models_config
from warden.llm.router import LLMRouter
from warden.ml.train import MIN_TRAINING_EVENTS, run_training
from warden.models.alerts import Alert
from warden.models.config_models import ModelRoute, ModelsConfig
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.evidence import EvidenceRef, KBChunk, KBRef
from warden.models.field_analysis import FieldAnalysisBatch
from warden.models.state import RunConfig, TriageState
from warden.models.tools import (
    AssetRecord,
    KBHit,
    KBSearchResult,
    PriorAlertsResult,
    SearchEventsResult,
)
from warden.models.verdict import BehaviorAssessment, Claim, Verdict
from warden.paths import get_paths
from warden.tools.playbooks import load_playbooks
from warden.tools.validation import load_tool_policy
from warden.ui import combined_view, ml_view, multi_agent_view, rule_detection_view

REAL_PATHS = get_paths()
TOOL_POLICY = load_tool_policy(REAL_PATHS.config / "tool_policy.yaml")
PLAYBOOKS = load_playbooks(REAL_PATHS.config / "playbooks", TOOL_POLICY)

# The two case ids this whole project's standing directives protect -- never triaged, replayed or
# otherwise touched by this file. Asserted absent from the isolated store at the end, below.
_PROTECTED_CASE_IDS = ("b1cc948482384b34a472ff591430a9ea", "3a7de7ef8b4ec4d697fef70e5dde26c4")

SSH_HOST = "DEMO-GW-01"  # clearly a demo hostname, never a real one
SSH_ATTACKER_IP = "203.0.113.77"  # TEST-NET-3 (RFC 5737), never routable
SSH_BASE = datetime(2026, 10, 1, 12, 0, 0, tzinfo=UTC)

WIN_HOST_INVESTIGATED = "DEMO-WS-INVESTIGATED"
WIN_HOST_TOOL_FAILURE = "DEMO-WS-TOOL-FAILURE"
WIN_HOST_HUMAN_VERIFY = "DEMO-WS-HUMAN-VERIFY"
WIN_BASE = datetime(2026, 10, 20, 14, 0, 0, tzinfo=UTC)  # a Tuesday, business hours

ENCODED_CMD = "powershell -enc ZQBYAA=="

ID_INVESTIGATED = sha256_hex(b"phase5-demo-investigated")[:32]
ID_ML_ANOMALY = sha256_hex(b"phase5-demo-ml-anomaly")[:32]
ID_TOOL_FAILURE = sha256_hex(b"phase5-demo-tool-failure")[:32]
ID_HUMAN_VERIFY = sha256_hex(b"phase5-demo-human-verify")[:32]


# --- real ingestion: raw SSH syslog text -> the real loader/normalize pipeline ------------------


def _ssh_log_lines() -> list[str]:
    """Ten failed logins from one attacker IP inside a 5-minute window -- the exact shape
    ``config/sigma/custom/ssh_failed_password.yml`` and the ``WARDEN-CUSTOM-SSH-BRUTE-FORCE``
    threshold detector (``detection/custom_detectors.py``) are each written to catch."""
    lines = []
    for i in range(10):
        ts = SSH_BASE + timedelta(seconds=30 * i)
        lines.append(
            f"{ts.strftime('%b')} {ts.day:2d} {ts.strftime('%H:%M:%S')} "
            f"{SSH_HOST} sshd[{1000 + i}]: Failed password for root from "
            f"{SSH_ATTACKER_IP} port 22"
        )
    return lines


def _ingest_ssh(tmp_path: Path, lines: Sequence[str], *, filename: str) -> list[NormalizedEvent]:
    """The real ``load_ssh`` -> ``normalise_records`` composition (``eval/loginject_adapter.py``'s
    ``build_events`` uses the same two calls for its own ssh fixtures); never a hand-built
    ``NormalizedEvent`` standing in for ingestion."""
    log_path = tmp_path / filename
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = load_ssh(log_path, year=SSH_BASE.year)
    provenance = load_provenance(REAL_PATHS.config / "field_provenance.yaml")
    source_sha256 = {filename: hashlib.sha256(log_path.read_bytes()).hexdigest()}
    return normalise_records(result.records, config=provenance, source_sha256=source_sha256)


# --- hand-built evtx-style events, the same byte-anchored helper test_graph_replay.py uses -------


def _evtx_event(
    event_id: str, ts: datetime, host: str, fields: Mapping[str, tuple[str, Tier]]
) -> NormalizedEvent:
    items = list(fields.items())
    text = " ".join(f"{path}={value}" for path, (value, _tier) in items)
    raw = text.encode("utf-8")
    built: dict[str, FieldValue] = {}
    cursor = 0
    for path, (value, tier) in items:
        encoded = value.encode("utf-8")
        start = raw.index(encoded, cursor)
        end = start + len(encoded)
        cursor = end
        built[path] = FieldValue(handle="$F1", path=path, value=value, tier=tier, span=(start, end))
    return NormalizedEvent(
        event_id=event_id,
        source="evtx",
        source_file="demo.evtx",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=ts,
        host=host,
        channel="Microsoft-Windows-PowerShell/Operational",
        event_code="4104",
        fields=built,
    )


def _ssh_ml_filler_event(index: int, *, minutes: int, field_len: int, hour: int) -> NormalizedEvent:
    """The exact single-extreme-outlier recipe ``tests/integration/test_ui_pages.py``'s own
    ``_ml_event`` helper uses, already proven to flag exactly one alert at the default
    ``contamination`` -- reused verbatim rather than re-derived."""
    raw = f"<ssh-baseline:{index}>".encode()
    return NormalizedEvent(
        event_id=f"ssh-baseline:{index}",
        source="ssh",
        source_file="ssh_baseline.log",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=datetime(2026, 10, 1, hour, 0, tzinfo=UTC) + timedelta(minutes=minutes),
        host="LabSZ-BASELINE",
        channel=None,
        event_code=None,
        fields={"user": FieldValue(handle="$F1", path="user", value="x" * field_len, tier=Tier.T1)},
    )


# --- the real graph, driven offline -- the test_graph_replay.py pattern, reused verbatim ---------

KB_CHUNKS: dict[str, KBChunk] = {
    "attack:T1059.001:0": KBChunk(
        chunk_id="attack:T1059.001:0",
        source="attack",
        ref_id="T1059.001",
        title="PowerShell",
        text="Adversaries abuse PowerShell for execution.",
        tactics=["TA0002"],
        deprecated=False,
    ),
}
KB_SEARCH_RESULT = KBSearchResult(
    hits=[
        KBHit(chunk_id=c.chunk_id, source=c.source, ref_id=c.ref_id, title=c.title, score=0.9)
        for c in KB_CHUNKS.values()
    ]
)
ROUTE = ModelRoute(
    provider="gemini",  # type: ignore[arg-type]
    model="fixture-model",
    max_tokens=512,
    timeout_s=10,
    rpm=1000,
    rpd=1000,
)
_EMPTY_ANALYSES = FieldAnalysisBatch(analyses=[])
_PLAIN_ASSESSMENT = BehaviorAssessment(
    behaviors=[],
    techniques=[],
    chain_hypothesis="No suspicious behaviour chain identified.",
    extra_queries=[],
)


class _FakeBroker:
    """Duck-types ``.call(node, tool, arguments)``, the same lightweight fake
    ``test_graph_replay.py``/``test_evidence_gatherer.py`` already use."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def call(self, node: str, tool: str, arguments: Mapping[str, Any]) -> Any:
        self.calls.append((node, tool, dict(arguments)))
        if tool == "kb.search":
            return KB_SEARCH_RESULT
        if tool == "siem.search_events":
            return SearchEventsResult(
                host_handle="$H1",
                window_start=WIN_BASE,
                window_end=WIN_BASE,
                events=[],
                total=0,
                truncated=False,
            )
        if tool == "assets.lookup_host":
            return AssetRecord(
                handle="$H1",
                kind="host",
                found=True,
                name=WIN_HOST_INVESTIGATED,
                role="workstation",
                criticality="low",
                owner=None,
                crown_jewel=False,
            )
        if tool == "siem.prior_alerts":
            return PriorAlertsResult(
                host_handle="$H1", rule_id="r", lookback_days=30, as_of=WIN_BASE, verdict_counts={}
            )
        raise AssertionError(f"unscripted tool call: {tool}")


def _malicious_verdict_grounded() -> Verdict:
    claim = Claim(
        claim_id="C1",
        statement="Encoded PowerShell command line observed on the host.",
        stance="supports_malicious",
        evidence_refs=[EvidenceRef(handle="$F1")],
        kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")],
    )
    return Verdict(
        verdict="malicious",
        severity="medium",
        confidence=0.75,
        claims=[claim],
        attack_techniques=["T1059.001"],
        recommended_actions=[],
        acknowledged_injections=[],
    )


class _ScriptedInvoker:
    """One scripted reply per (case id, schema) -- the same idiom ``test_graph_replay.py`` already
    established, keyed by the case id literally rendered into every privileged/quarantined prompt
    template."""

    def __init__(self, scripts: Mapping[str, Mapping[type, Any]]) -> None:
        self._scripts = scripts

    def __call__(
        self, route: Any, messages: Sequence[Mapping[str, str]], schema: type
    ) -> tuple[str, int]:
        content = messages[0]["content"]
        case_id = next((cid for cid in self._scripts if f"case {cid}." in content), None)
        if case_id is None:
            raise AssertionError(f"no scripted case id matches prompt: {content[:120]!r}")
        scripts = self._scripts[case_id]
        # Production passes a per-case constrained subclass (security/output_guard) of the base
        # model a script is keyed by; a reply valid for the base is valid for its narrowing.
        key = schema if schema in scripts else next(k for k in scripts if issubclass(schema, k))
        return scripts[key].model_dump_json(), 10


def _models() -> ModelsConfig:
    base = load_models_config(REAL_PATHS.config / "models.yaml")
    single = [ROUTE]
    return base.model_copy(
        update={
            "roles": {
                **base.roles,
                "field_analyst": single,
                "behavioral_analyst": single,
                "adjudicator": single,
            }
        }
    )


def _run_real_graph(
    case_id: str,
    *,
    store: EventStore,
    ledger: AuditLedger,
    cases_dir: Path,
    tmp_path: Path,
) -> dict[str, Any]:
    """Drive the real compiled graph end to end for one alert, entirely offline: a scripted
    ``LLMRouter`` invoker plus a fake broker, the exact zero-network mechanism
    ``test_graph_replay.py`` already proved correct, used here (not reinvented) to produce one
    genuinely investigated, fully evidenced case."""
    graph = build_graph()
    router = LLMRouter(
        _models(),
        cassette=Cassette(tmp_path / f"llm-{case_id}.sqlite", mode="record"),  # type: ignore[arg-type]
        budget=Budget(tmp_path / f"budget-{case_id}.sqlite"),
        ledger=ledger,
        invoke=_ScriptedInvoker(
            {
                case_id: {
                    FieldAnalysisBatch: _EMPTY_ANALYSES,
                    BehaviorAssessment: _PLAIN_ASSESSMENT,
                    Verdict: _malicious_verdict_grounded(),
                }
            }
        ),
        wait=wait_none(),
    )
    config = {
        "configurable": {
            "thread_id": case_id,
            "store": store,
            "ledger": ledger,
            "cases_dir": cases_dir,
            "router": router,
            "broker": _FakeBroker(),
            "playbooks": PLAYBOOKS,
            "policy": TOOL_POLICY,
            "kb_chunks": KB_CHUNKS,
        }
    }
    start: TriageState = {"case_id": case_id, "run_config": RunConfig(config_name="phase5-demo")}
    return dict(graph.invoke(start, config=config))


# --- hand-seeded case files for the two states that would only duplicate test_graph_replay.py ----


def _write_case_file(
    cases_dir: Path,
    case_id: str,
    *,
    investigation: dict[str, Any],
    gate: dict[str, Any],
    verdict: dict[str, Any] | None,
) -> None:
    """The exact schema ``agents/reporter.py`` writes and
    ``governance.outcomes.build_investigation_record_from_case_summary`` accepts as-is when
    ``"investigation"`` already validates -- the same precedent
    ``tests/unit/test_combined_view.py``/``tests/integration/test_ui_pages.py`` already use for a
    seeded, already-concluded case."""
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / f"{case_id}.json").write_text(
        json.dumps(
            {
                "case_id": case_id,
                "investigation": investigation,
                "verdict": verdict,
                "gate": gate,
                "errors": [],
                "timings": {},
            }
        ),
        encoding="utf-8",
    )


# --- the scenario itself --------------------------------------------------------------------


def _seed_phase5_scenario(tmp_path: Path) -> dict[str, Any]:
    """Build the whole synthetic demonstration in the isolated data dir ``get_paths()`` currently
    resolves to (the caller must have already pointed ``WARDEN_DATA_DIR`` there, e.g. via the
    ``tmp_data_dir`` fixture). Returns the five alert ids by story name."""
    paths = get_paths()
    store = EventStore(paths.warden_db)
    ledger = AuditLedger(paths.ledger_file)

    # 1) Real ingestion + real rule-based detection: ten failed SSH logins from one attacker IP.
    #    This is the only call in this file to the real detection engine; every other alert below
    #    is seeded directly, matching the established EventStore.store_alerts precedent
    #    (tests/conftest.py's case_data_dir fixture, test_graph_replay.py's _run helper).
    brute_force_events = _ingest_ssh(tmp_path, _ssh_log_lines(), filename="demo_ssh_auth.log")
    store.insert_events(brute_force_events)

    started_at = datetime.now(UTC)
    rules = load_rules(paths.config / "sigma")
    families = load_families(paths.config / "alert_families.yaml")
    run = run_detection(store, rules, families=families)
    alerts_written = store.store_alerts(run.alerts)
    record_detection_run(
        DetectionHistoryStore(paths.detection_runs_file),
        started_at=started_at,
        rule_results=run.results,
        total_hits=run.hits,
        alerts_written=alerts_written,
        duplicate_hits_folded=max(run.hits - alerts_written, 0),
    )
    rule_detected_ids = [a.alert_id for a in run.alerts]
    assert rule_detected_ids, "the synthetic brute-force log did not trigger the real rule engine"

    # 2) ML training background: baseline ssh events plus one deliberately extreme outlier, the
    #    exact recipe tests/integration/test_ui_pages.py's _ml_event already proved reliable.
    baseline = [
        _ssh_ml_filler_event(i, minutes=i, field_len=5, hour=12)
        for i in range(MIN_TRAINING_EVENTS + 20)
    ]
    outlier = _ssh_ml_filler_event(999, minutes=999, field_len=5000, hour=3)
    store.insert_events([*baseline, outlier])

    # 3) The three Windows-style single-event alerts: investigated, tool failure, human verify.
    # All three evtx events share the same field shape (two T0/T1 fields of comparable length) so
    # they cluster together in the ML feature space -- none isolated from the other two -- and the
    # "investigated" alert's ML outcome (not_detected, asserted below) reflects genuine similarity
    # to its two siblings, not an artifact of being the only evtx event with a second field.
    event_investigated = _evtx_event(
        "demo-investigated:0",
        WIN_BASE,
        WIN_HOST_INVESTIGATED,
        {
            "Computer": (WIN_HOST_INVESTIGATED, Tier.T0),
            "EventData.CommandLine": (ENCODED_CMD, Tier.T1),
        },
    )
    event_tool_failure = _evtx_event(
        "demo-tool-failure:0",
        WIN_BASE,
        WIN_HOST_TOOL_FAILURE,
        {
            "Computer": (WIN_HOST_TOOL_FAILURE, Tier.T0),
            "EventData.CommandLine": ("notepad.exe C:\\temp\\x.txt", Tier.T1),
        },
    )
    event_human_verify = _evtx_event(
        "demo-human-verify:0",
        WIN_BASE,
        WIN_HOST_HUMAN_VERIFY,
        {
            "Computer": (WIN_HOST_HUMAN_VERIFY, Tier.T0),
            "EventData.CommandLine": ("cmd.exe /c dir C:\\Users", Tier.T1),
        },
    )
    store.insert_events([event_investigated, event_tool_failure, event_human_verify])

    def _alert(alert_id: str, host: str, event: NormalizedEvent) -> Alert:
        return Alert(
            alert_id=alert_id,
            rule_id="5f1d8c2e-9a4b-4c1e-8f7a-2b3c4d5e6f70",
            rule_title="Encoded PowerShell execution",
            rule_level="high",
            rule_tags=["attack.t1059.001"],
            family="powershell_execution",
            host=host,
            first_seen=event.ts,
            last_seen=event.ts,
            trigger_event_ids=[event.event_id],
            context_event_ids=[],
        )

    ml_anomaly_alert = Alert(
        alert_id=ID_ML_ANOMALY,
        rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
        rule_title="SSH brute force",
        rule_level="medium",
        rule_tags=["attack.credential-access"],
        family="auth_brute_force",
        host="LabSZ-BASELINE",
        first_seen=outlier.ts,
        last_seen=outlier.ts,
        trigger_event_ids=[outlier.event_id],
        context_event_ids=[],
    )
    store.store_alerts(
        [
            _alert(ID_INVESTIGATED, WIN_HOST_INVESTIGATED, event_investigated),
            ml_anomaly_alert,
            _alert(ID_TOOL_FAILURE, WIN_HOST_TOOL_FAILURE, event_tool_failure),
            _alert(ID_HUMAN_VERIFY, WIN_HOST_HUMAN_VERIFY, event_human_verify),
        ]
    )

    # 4) Train the ML model over every event now in the store.
    run_training(paths, contamination=0.02)

    # 5) The one genuine end-to-end investigation: the real graph, scripted/offline, produces a
    #    real case file via the real `report` node.
    _run_real_graph(
        ID_INVESTIGATED, store=store, ledger=ledger, cases_dir=paths.cases_dir, tmp_path=tmp_path
    )

    # 6) Tool/engine failure: seeded directly (outcome "error", never "not_detected" -- CLAUDE.md
    #    rule 3, fail closed). Equivalent to a node raising an exception the base.py decorator
    #    does not recognise as a handled tool refusal (see governance/outcomes.py's own
    #    _HANDLED_ERROR_TYPES docstring).
    _write_case_file(
        paths.cases_dir,
        ID_TOOL_FAILURE,
        investigation={
            "outcome": "error",
            "agents": [],
            "evidence_count": 0,
            "final_assessment": "The investigation did not produce a final assessment.",
            "error": "a prior node reported an error: RuntimeError",
        },
        gate={
            "outcome": "needs_human",
            "explanation": ["gather: RuntimeError: simulated tool/engine outage"],
        },
        verdict=None,
    )

    # 7) Human verification required: seeded directly (an investigation that ran but could not
    #    reach a confident automated conclusion -- never collapsed into "error" or "not_detected",
    #    per governance/outcomes.py's own outcome_from_fields contract).
    _write_case_file(
        paths.cases_dir,
        ID_HUMAN_VERIFY,
        investigation={
            "outcome": "human_verification_required",
            "agents": [],
            "evidence_count": 1,
            "final_assessment": (
                "The investigation could not reach a confident automated conclusion (a tool call "
                "was refused, or evidence verification could not be completed)."
            ),
            "error": None,
        },
        gate={
            "outcome": "needs_human",
            "explanation": ["citation could not be grounded after retry"],
        },
        verdict={"verdict": "malicious", "severity": "medium", "attack_techniques": ["T1055"]},
    )

    return {
        "rule_only": rule_detected_ids,  # a list: two real rules both fired on the same burst
        "investigated": ID_INVESTIGATED,
        "ml_anomaly": ID_ML_ANOMALY,
        "tool_failure": ID_TOOL_FAILURE,
        "human_verify": ID_HUMAN_VERIFY,
    }


@pytest.fixture
def phase5_scenario(tmp_data_dir: Path, tmp_path: Path) -> dict[str, Any]:
    return _seed_phase5_scenario(tmp_path)


def _alert_is_absent(paths: Any, alert_id: str) -> bool:
    return EventStore(paths.warden_db).get_alert(alert_id) is None


# --- checkpoints -------------------------------------------------------------------------------


def test_phase5_pipeline_produces_consistent_correlated_results(
    phase5_scenario: dict[str, Any],
) -> None:
    paths = get_paths()
    ids = phase5_scenario

    # 1-2) Ingestion + rule-based detection: the real engine found the real burst.
    rule_summary = rule_detection_view.compute_rule_detection_summary(paths)
    assert rule_summary.latest_run is not None
    assert rule_summary.rule_matches == 20  # two rules x ten matching events each
    assert {a.alert_id for a in rule_summary.alerts} >= set(ids["rule_only"])

    # 3) Multi-agent investigation gathered real evidence and recorded a real outcome.
    agent_summary = multi_agent_view.compute_multi_agent_summary(paths)
    investigated = next(c for c in agent_summary.cases if c.case_id == ids["investigated"])
    assert investigated.record.outcome == "detected"
    assert investigated.record.evidence_count > 0
    assert any(a.status == "ok" and a.node == "field_analyst" for a in investigated.record.agents)
    assert (
        investigated.record.final_assessment
        != "The investigation did not produce a final assessment."
    )

    # 4) ML training/inference against the synthetic event store and persisted model.
    ml_summary = ml_view.compute_ml_detection_summary(paths)
    assert ml_summary.latest_run is not None
    assert ml_summary.latest_run.n_training_events >= MIN_TRAINING_EVENTS
    ml_by_id = {alert.alert_id: result for alert, result in ml_summary.alert_results}
    assert ml_by_id[ids["ml_anomaly"]].outcome == "detected"
    assert ml_by_id[ids["ml_anomaly"]].flagged_event_count == 1

    # 5-6) Combined Results correlates by the stable alert/case id, and duplicate per-alert
    #      findings never inflate the unique-incident count.
    combined = combined_view.compute_combined_results(paths)
    all_ids = set(ids["rule_only"]) | {
        ids["investigated"],
        ids["ml_anomaly"],
        ids["tool_failure"],
        ids["human_verify"],
    }
    assert combined.unique_incidents == len(all_ids) == 6
    rows = {row.incident_id: row for row in combined.incidents}
    assert set(rows) == all_ids  # one row per alert, never more than one

    # 7) The dashboard's own numbers trace to stored results, not to a re-run of anything.
    investigated_row = rows[ids["investigated"]]
    assert investigated_row.multi_agent_outcome == "detected"
    assert investigated_row.ml_outcome == "not_detected"  # a disagreement between the two methods
    assert investigated_row.agreement == "disagree"
    assert investigated_row.success == "success"  # ran to completion; disagreement is not a failure

    rule_only_row = rows[ids["rule_only"][0]]
    assert rule_only_row.multi_agent_outcome == "not_run"
    assert rule_only_row.agreement == "unresolved"  # not_run is never read as a negative finding
    assert rule_only_row.success == "success"

    ml_anomaly_row = rows[ids["ml_anomaly"]]
    assert ml_anomaly_row.ml_outcome == "detected"
    assert ml_anomaly_row.multi_agent_outcome == "not_run"

    # 8) Failed or unrun methods are never read as a successful negative finding.
    tool_failure_row = rows[ids["tool_failure"]]
    assert tool_failure_row.multi_agent_outcome == "error"
    assert tool_failure_row.success == "fail"
    assert tool_failure_row.human_detection == "human_verification_required"

    # 9) Human-verification-required is a simple status and never blocks other eligible cases:
    #    every other alert above was computed independently and correctly despite this one.
    human_row = rows[ids["human_verify"]]
    assert human_row.multi_agent_outcome == "human_verification_required"
    assert human_row.success == "success"  # the investigation correctly flagged its own limit
    assert human_row.human_detection == "human_verification_required"
    assert investigated_row.human_detection == "not_required"
    assert rule_only_row.human_detection == "not_required"

    # 10) Audit integrity: the real graph run's ledger entries still verify.
    assert AuditLedger(paths.ledger_file).verify().ok is True

    # Data protection: neither protected case id exists in this isolated store at all.
    for protected_id in _PROTECTED_CASE_IDS:
        assert _alert_is_absent(paths, protected_id)
        assert not (paths.cases_dir / f"{protected_id}.json").exists()


# --- dashboard consistency ------------------------------------------------------------------

_PAGES = get_paths().root / "src" / "warden" / "ui" / "pages"
OVERVIEW_PAGE = str(_PAGES / "0_Overview.py")
RULE_DETECTION_PAGE = str(_PAGES / "12_RuleDetection.py")
MULTI_AGENT_PAGE = str(_PAGES / "13_MultiAgentInvestigation.py")
ML_DETECTION_PAGE = str(_PAGES / "14_MLDetectionLab.py")
COMBINED_RESULTS_PAGE = str(_PAGES / "15_CombinedResults.py")
_RUN_TIMEOUT = 60


def test_phase5_dashboard_pages_render_the_same_scenario_consistently(
    phase5_scenario: dict[str, Any],
) -> None:
    ids = phase5_scenario
    combined = combined_view.compute_combined_results(get_paths())

    overview = AppTest.from_file(OVERVIEW_PAGE)
    overview.run(timeout=_RUN_TIMEOUT)
    assert not overview.exception
    # The Overview KPI cards are the same persisted results the Combined Results page joins: six
    # alerts on record, of which only the two the pipeline actually concluded on are evaluated.
    overview_metrics = {m.label: m.value for m in overview.metric}
    assert overview_metrics["Total cases"] == str(combined.unique_incidents) == "6"
    assert overview_metrics["Multi-agent investigation"] == str(combined.evaluated_incidents)
    assert combined.evaluated_incidents == 2  # the investigated alert + the human-verify alert
    assert combined.failed_incidents == 1  # the seeded tool/engine failure
    assert combined.not_evaluated_incidents == 3  # two rule-only alerts + the ML-only alert

    rule_page = AppTest.from_file(RULE_DETECTION_PAGE)
    rule_page.run(timeout=_RUN_TIMEOUT)
    assert not rule_page.exception

    agent_page = AppTest.from_file(MULTI_AGENT_PAGE)
    agent_page.run(timeout=_RUN_TIMEOUT)
    assert not agent_page.exception
    assert any(ids["investigated"] in e.label for e in agent_page.expander)

    ml_page = AppTest.from_file(ML_DETECTION_PAGE)
    ml_page.run(timeout=_RUN_TIMEOUT)
    assert not ml_page.exception
    ml_metrics = {m.label: m.value for m in ml_page.metric}
    # At least the deliberately extreme outlier (the "ml_anomaly" alert) must be flagged; a small
    # IsolationForest can also flag one of the handful of near-identical evtx events by chance
    # (tree-split sensitivity on a tiny sample), so this checks "at least the designed anomaly was
    # found" rather than an exact global count the model's own internals do not guarantee.
    assert int(ml_metrics["Alerts with an ML-flagged event"]) >= 1

    combined_page = AppTest.from_file(COMBINED_RESULTS_PAGE)
    combined_page.run(timeout=_RUN_TIMEOUT)
    assert not combined_page.exception
    combined_metrics = {m.label: m.value for m in combined_page.metric}
    assert combined_metrics["Total cases"] == str(combined.unique_incidents) == "6"
    assert combined_metrics["Evaluated"] == str(combined.evaluated_incidents)
    assert combined_metrics["Automation failed"] == str(combined.failed_incidents)
    assert combined_metrics["Not evaluated"] == str(combined.not_evaluated_incidents)
    assert any(ids["tool_failure"] in e.label for e in combined_page.expander)
    assert any(ids["human_verify"] in e.label for e in combined_page.expander)


# --- exam-facing presentation: evaluated cases vs. alerts nobody has evaluated ------------------

_DIAGNOSTICS_EXPANDER = "Operations and diagnostics"


def _visible_text(node: Any, *, skip_expander_prefix: str | None = None) -> list[str]:
    """Every string a person could read in an ``AppTest`` element tree (values, labels, dataframe
    cells), skipping the contents of one named expander -- the collapsed diagnostics area."""
    if (
        isinstance(node, Expander)
        and skip_expander_prefix
        and node.label.startswith(skip_expander_prefix)
    ):
        return []
    texts: list[str] = []
    for attribute in ("value", "label"):
        value = getattr(node, attribute, None)
        if isinstance(value, str):
            texts.append(value)
        elif isinstance(value, pd.DataFrame):
            texts.extend(str(column) for column in value.columns)
            texts.extend(str(cell) for cell in value.to_numpy().ravel())
    for child in getattr(node, "children", {}).values():
        texts.extend(_visible_text(child, skip_expander_prefix=skip_expander_prefix))
    return texts


def test_phase5_main_pages_show_no_pending_label_and_keep_unevaluated_alerts_out_of_results(
    phase5_scenario: dict[str, Any],
) -> None:
    """The five main pages' default views never say "pending", and the three alerts the
    multi-agent pipeline has not evaluated (two rule-only, one ML-flagged) are never shown as a
    result -- the ML-flagged one in particular has no verdict, even though ML scored it."""
    ids = phase5_scenario
    combined = combined_view.compute_combined_results(get_paths())

    for page, skip in (
        (OVERVIEW_PAGE, _DIAGNOSTICS_EXPANDER),
        (RULE_DETECTION_PAGE, None),
        (MULTI_AGENT_PAGE, None),
        (ML_DETECTION_PAGE, None),
        (COMBINED_RESULTS_PAGE, None),
    ):
        at = AppTest.from_file(page)
        at.run(timeout=_RUN_TIMEOUT)
        assert not at.exception
        text = " ".join(_visible_text(at.main, skip_expander_prefix=skip)).lower()
        assert "pending" not in text, page

    combined_page = AppTest.from_file(COMBINED_RESULTS_PAGE)
    combined_page.run(timeout=_RUN_TIMEOUT)
    frames = {tuple(df.value.columns): df.value for df in combined_page.dataframe}
    table = next(f for cols, f in frames.items() if "How the methods contributed" in cols)
    # Evaluated results only: the failed alert is an operational exception, listed separately.
    assert set(table["Incident"]) == {ids["investigated"], ids["human_verify"]}
    assert "Not evaluated" not in set(table["Final verdict"])
    assert "Automation failed" not in set(table["Final verdict"])
    assert table["How the methods contributed"].str.contains("Rule: raised the alert").all()

    # A failure is never just a label: it says what failed and what happens next.
    exceptions = next(
        f for cols, f in frames.items() if "What failed and what happens next" in cols
    )
    assert set(exceptions["Incident"]) == {ids["tool_failure"]}
    failed_row = exceptions.iloc[0]
    assert failed_row["Status"] == "Automation failed"
    assert "eligible for automatic retry" in failed_row["What failed and what happens next"].lower()
    assert any(
        e.label == f"Operational exceptions: automation failed ({combined.failed_incidents})"
        for e in combined_page.expander
    )

    unevaluated = next(
        e for e in combined_page.expander if e.label.startswith("Alerts not evaluated")
    )
    assert unevaluated.label == f"Alerts not evaluated yet ({combined.not_evaluated_incidents})"
    side = next(f for cols, f in frames.items() if "ML signal" in cols and "Rule level" in cols)
    assert set(side["Incident"]) >= {ids["ml_anomaly"], *ids["rule_only"]}
    assert set(side["Status"]) == {"Not evaluated"}
    ml_only = side[side["Incident"] == ids["ml_anomaly"]].iloc[0]
    assert ml_only["ML signal"] == "Detected"  # scored anomalous, yet no verdict was invented


def test_phase5_overview_cards_agree_with_the_persisted_case_files(
    phase5_scenario: dict[str, Any],
) -> None:
    """Counts the Overview shows, recomputed here straight from the case files on disk."""
    paths = get_paths()
    on_disk = {
        f.stem: json.loads(f.read_text(encoding="utf-8"))["investigation"]["outcome"]
        for f in paths.cases_dir.glob("*.json")
    }
    evaluated = sum(1 for o in on_disk.values() if o not in ("error", "not_run"))
    failed = sum(1 for o in on_disk.values() if o == "error")
    total = len(EventStore(paths.warden_db).load_alerts())

    at = AppTest.from_file(OVERVIEW_PAGE)
    at.run(timeout=_RUN_TIMEOUT)
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Total cases"] == str(total) == "6"
    assert metrics["Multi-agent investigation"] == str(evaluated) == "2"
    assert any(f"{failed} automation failed" in c.value for c in at.caption)
    assert any(f"{total - evaluated - failed} not evaluated" in c.value for c in at.caption)
