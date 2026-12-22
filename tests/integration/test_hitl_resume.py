"""End-to-end human-in-the-loop resume: interrupt, a new process picks it up, resumes with a signed
``Approval``, the real mock response tools mutate state, and every step lands in the ledger
(ARCHITECTURE §5.1, §5.4, §10.2, §11.2, TASKS T7.6).

Two speeds. The three tests that must prove a real tool call happened (golden path, a denied
approval still consuming its nonce, the tier-0 auto-execute path) go through the real stdio
``response`` server, like ``test_response_stdio.py`` already does. Everything that is refused
*before* ever reaching the broker uses an ``_UncallableBroker`` sentinel instead, so the assertion
that the broker was never touched is the test itself, not an inference from timing.

``action_executor.execute`` reads ``WardenPaths.config`` for the real policy and the approvers
directory (ARCHITECTURE §11.2) -- unlike the broker, that path is not injectable through
``RunnableConfig``, so every test that calls it monkeypatches ``action_executor.get_paths`` to a
``fake_paths`` fixture: a throwaway root holding a copy of the real ``policy.yaml`` and this test's
own fixture approver's public key, with ``data`` pointed at the hermetic ``case_data_dir``. Without
this, a call would read the real checked-in ``config/approvers/`` and write into the real
``data/approval_nonces.sqlite`` -- exactly what this file's hermetic-by-default convention forbids.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command

from warden.agents.action_executor import execute
from warden.agents.human_review import human_review
from warden.agents.needs_human import needs_human
from warden.governance.approvals import (
    NonceStore,
    create_approver_keys,
    sign_approval,
    verdict_sha256,
)
from warden.governance.audit_ledger import AuditLedger
from warden.ingest.event_store import EventStore
from warden.llm.cassette import Cassette
from warden.models.actions import ActionResult, Approval
from warden.models.events import FieldValue, Tier
from warden.models.evidence import EvidenceRef
from warden.models.gate import GateDecision, VerificationReport
from warden.models.state import NodeError, TriageState
from warden.models.verdict import ActionRequest, Claim, KBRef, Verdict
from warden.paths import WardenPaths, get_paths
from warden.tools.broker import ServerSpec, StdioTransport, ToolBroker
from warden.tools.case import CaseScope, load_case_scope
from warden.tools.validation import load_tool_policy

CASE_ID = "case-1"
CASE_HOST = "WS-FIN-07"
PASSPHRASE = "integration-test-pass"
APPROVER = "alice_approver"
TS = datetime(2026, 10, 13, 9, 0, tzinfo=UTC)
REAL = get_paths()
TOOL_POLICY = load_tool_policy(REAL.config / "tool_policy.yaml")


class _UncallableBroker:
    """A broker stand-in for a case that must be refused before any tool call. Any ``.call`` is a
    test failure in itself, not an assumption the test has to infer from a missing side effect."""

    def call(self, node: str, tool: str, arguments: dict[str, Any]) -> ActionResult:
        raise AssertionError(f"the broker must not be called for this case (tried {tool})")


def _verdict(*, actions: list[ActionRequest]) -> Verdict:
    claim = Claim(
        claim_id="C1",
        statement="Encoded PowerShell command line observed on the host.",
        stance="supports_malicious",
        evidence_refs=[EvidenceRef(handle="$F1")],
        kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")],
        behaviors=[],
        iocs=[],
    )
    return Verdict(
        verdict="malicious",
        severity="high",
        confidence=0.9,
        claims=[claim],
        attack_techniques=["T1059.001"],
        recommended_actions=actions,
        acknowledged_injections=[],
    )


def _gate(*, actions: list[ActionRequest], outcome: str = "request_approval") -> GateDecision:
    return GateDecision(
        outcome=outcome,  # type: ignore[arg-type]
        evidence_score=0.9,
        slots=[],
        actions=actions,
        policy_version="p" * 64,
        explanation=["test fixture"],
    )


def _approval(
    *,
    action: str,
    target: str,
    verdict_hash: str,
    key_dir: Path,
    decision: str = "approve",
    nonce: str = "n-1",
) -> Approval:
    unsigned = Approval(
        case_id=CASE_ID,
        action=action,
        target=target,
        verdict_sha256=verdict_hash,
        approver_id=APPROVER,
        decision=decision,  # type: ignore[arg-type]
        ts=TS,
        nonce=nonce,
        signature_b64="",
    )
    return sign_approval(unsigned, key_dir=key_dir, passphrase=PASSPHRASE)


@pytest.fixture
def fake_paths(case_data_dir: Path, tmp_path: Path) -> WardenPaths:
    """A ``root`` whose ``config/`` holds a copy of the real policy and this fixture's own
    approver key -- never the checked-in ``config/approvers/`` -- with ``data`` pointed at the
    hermetic case directory so the nonce store and the subprocess server agree on one file.

    Carries its own ``pyproject.toml`` marker (``paths.find_project_root``'s exact check) so that
    the real stdio ``response`` subprocess, started with this directory as its ``cwd``, resolves
    its *own* unpatched ``get_paths()`` to this same root too -- otherwise the subprocess would walk
    up from a markerless ``tmp_path`` to the real checked-in repo and never find this fixture's
    approver key, exactly like ``test_response_stdio.py``'s own ``fake_root`` fixture.
    """
    root = tmp_path / "fake_root"
    config_dir = root / "config"
    config_dir.mkdir(parents=True)
    (root / "pyproject.toml").write_text('[project]\nname = "warden"\n', encoding="utf-8")
    (config_dir / "policy.yaml").write_bytes((REAL.config / "policy.yaml").read_bytes())
    (config_dir / "approvers").mkdir()
    return WardenPaths(root=root, data=case_data_dir, approver_key_dir=tmp_path / "unused_keys")


@pytest.fixture
def approver_key_dir(fake_paths: WardenPaths, tmp_path: Path) -> Path:
    key_dir = tmp_path / "private_keys"
    create_approver_keys(
        APPROVER, key_dir=key_dir, pub_dir=fake_paths.config / "approvers", passphrase=PASSPHRASE
    )
    return key_dir


def _servers(data_dir: Path) -> dict[str, ServerSpec]:
    return {
        "response": ServerSpec(
            args=("-m", "warden.tools.servers.response_server"),
            env={"WARDEN_DATA_DIR": str(data_dir)},
        )
    }


def _scope(data_dir: Path) -> CaseScope:
    return load_case_scope(EventStore(data_dir / "warden.sqlite"), CASE_ID)


def _broker(
    scope: CaseScope,
    *,
    transport: StdioTransport,
    ledger: AuditLedger,
    tmp_path: Path,
    iocs: list[Any] | None = None,
) -> ToolBroker:
    return ToolBroker(
        policy=TOOL_POLICY,
        scope=scope,
        iocs=iocs or [],
        cassette=Cassette(tmp_path / "llm.sqlite", mode="live"),
        ledger=ledger,
        transport=transport,
        timeout_s=10.0,
    )


def _host_handles(host_handle: str) -> dict[str, FieldValue]:
    """``execute``'s ``_resolved_target`` reads ``state["handles"]`` the same way
    ``calibration_gate``'s ``_host_handle`` does -- a $H entry resolving to the real host string."""
    return {
        host_handle: FieldValue(handle=host_handle, path="Computer", value=CASE_HOST, tier=Tier.T0)
    }


def _node_config(*, ledger: AuditLedger, broker: Any, thread_id: str = CASE_ID) -> RunnableConfig:
    return {"configurable": {"thread_id": thread_id, "ledger": ledger, "broker": broker}}


def _hitl_graph() -> StateGraph:
    builder = StateGraph(TriageState)
    builder.add_node("human_review", human_review)
    builder.add_node("execute", execute)
    builder.add_edge(START, "human_review")
    builder.add_edge("human_review", "execute")
    builder.add_edge("execute", END)
    return builder


# --- golden path, a denial, and the no-approval tier-0 path: through the real stdio server -------


def test_interrupt_then_resume_with_a_signed_approval_executes_and_ledgers_every_step(
    case_data_dir: Path,
    tmp_path: Path,
    fake_paths: WardenPaths,
    approver_key_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("warden.agents.action_executor.get_paths", lambda: fake_paths)
    scope = _scope(case_data_dir)
    host_handle = scope.handle_for("H", CASE_HOST)
    assert host_handle is not None
    action = ActionRequest(
        action="isolate_host", target_handle=host_handle, rationale_claim_ids=["C1"]
    )
    verdict = _verdict(actions=[action])
    verdict_hash = verdict_sha256(verdict)
    initial: TriageState = {
        "case_id": CASE_ID,
        "verdict": verdict,
        "gate": _gate(actions=[action]),
        "handles": _host_handles(host_handle),
    }

    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=fake_paths.root)
    checkpoint_db = tmp_path / "checkpoints.sqlite"
    builder = _hitl_graph()

    with _broker(scope, transport=transport, ledger=ledger, tmp_path=tmp_path) as broker:
        run_config = _node_config(ledger=ledger, broker=broker)
        with SqliteSaver.from_conn_string(str(checkpoint_db)) as saver:
            paused = builder.compile(checkpointer=saver).invoke(initial, config=run_config)
        assert "__interrupt__" in paused
        payload = paused["__interrupt__"][0].value
        assert payload["case_id"] == CASE_ID
        assert payload["actions"] == [action.model_dump(mode="json")]
        assert payload["gate"]["outcome"] == "request_approval"

        approval = _approval(
            action="isolate_host",
            target=CASE_HOST,  # the resolved value, not the handle -- see action_executor's note
            verdict_hash=verdict_hash,
            key_dir=approver_key_dir,
            nonce="n-1",
        )
        # "new process": a fresh checkpointer connection and a freshly compiled graph, same file.
        with SqliteSaver.from_conn_string(str(checkpoint_db)) as saver2:
            final = builder.compile(checkpointer=saver2).invoke(
                Command(resume=[approval]), config=run_config
            )

    results = final["executed_actions"]
    assert len(results) == 1
    assert results[0].status == "executed"
    assert results[0].approval_nonce == "n-1"
    state_json = json.loads((case_data_dir / "mock_edr_state.json").read_bytes())
    assert CASE_HOST in state_json["isolated_hosts"]

    entries = ledger.read_all()
    assert [e.node for e in entries if e.kind == "node"] == ["human_review", "execute"]
    assert any(e.kind == "tool_call" and e.data["outcome"] == "ok" for e in entries)
    assert ledger.verify().ok


def test_a_denied_approval_still_reaches_the_tool_and_consumes_its_nonce(
    case_data_dir: Path,
    tmp_path: Path,
    fake_paths: WardenPaths,
    approver_key_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # ARCHITECTURE §10.2: "a signed deny is honoured as a refusal... and its nonce is still
    # consumed, since a denial is as much a one-time human decision as an approval." The executor's
    # own pre-checks never look at ``decision``, so this can only be the tool's own doing.
    monkeypatch.setattr("warden.agents.action_executor.get_paths", lambda: fake_paths)
    scope = _scope(case_data_dir)
    host_handle = scope.handle_for("H", CASE_HOST)
    assert host_handle is not None
    action = ActionRequest(
        action="isolate_host", target_handle=host_handle, rationale_claim_ids=["C1"]
    )
    verdict = _verdict(actions=[action])
    verdict_hash = verdict_sha256(verdict)
    state: TriageState = {
        "case_id": CASE_ID,
        "verdict": verdict,
        "gate": _gate(actions=[action]),
        "handles": _host_handles(host_handle),
        "approvals": [
            _approval(
                action="isolate_host",
                target=CASE_HOST,
                verdict_hash=verdict_hash,
                key_dir=approver_key_dir,
                decision="deny",
                nonce="n-deny",
            )
        ],
    }
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=fake_paths.root)
    with _broker(scope, transport=transport, ledger=ledger, tmp_path=tmp_path) as broker:
        update = execute(state, _node_config(ledger=ledger, broker=broker))

    results = update["executed_actions"]
    assert len(results) == 1
    assert results[0].status == "refused"
    assert results[0].detail == "approval_denied"
    assert NonceStore(fake_paths.approval_nonces_db).seen("n-deny") is True


def test_tier0_auto_execute_path_needs_no_approval_at_all(
    case_data_dir: Path,
    tmp_path: Path,
    fake_paths: WardenPaths,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("warden.agents.action_executor.get_paths", lambda: fake_paths)
    scope = _scope(case_data_dir)
    target_ip = "203.0.113.42"
    action = ActionRequest(
        action="add_to_watchlist", target_handle=target_ip, rationale_claim_ids=["C1"]
    )
    verdict = _verdict(actions=[action])
    state: TriageState = {
        "case_id": CASE_ID,
        "verdict": verdict,
        "gate": _gate(actions=[action], outcome="auto_execute"),
    }
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    transport = StdioTransport(_servers(case_data_dir), cwd=fake_paths.root)

    from warden.models.field_analysis import ExtractedIOC

    def _ioc(kind: str, value: str) -> ExtractedIOC:
        return ExtractedIOC(type=kind, value=value, source_handle="$F1")  # type: ignore[arg-type]

    with _broker(
        scope, transport=transport, ledger=ledger, tmp_path=tmp_path, iocs=[_ioc("ipv4", target_ip)]
    ) as broker:
        update = execute(state, _node_config(ledger=ledger, broker=broker))

    results = update["executed_actions"]
    assert len(results) == 1
    assert results[0].status == "executed"
    assert results[0].approval_nonce is None
    state_json = json.loads((case_data_dir / "mock_edr_state.json").read_bytes())
    assert target_ip in state_json["watchlist"]


# --- refused before the broker: uncallable-broker sentinel, no subprocess needed -----------------


def test_an_action_outside_the_policy_catalogue_is_refused_without_calling_the_broker(
    case_data_dir: Path, fake_paths: WardenPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("warden.agents.action_executor.get_paths", lambda: fake_paths)
    action = ActionRequest(action="format_disk", target_handle="$H1", rationale_claim_ids=["C1"])
    state: TriageState = {
        "case_id": CASE_ID,
        "verdict": _verdict(actions=[action]),
        "gate": _gate(actions=[action]),
    }
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    update = execute(state, _node_config(ledger=ledger, broker=_UncallableBroker()))
    assert update["executed_actions"][0].status == "refused"
    assert update["executed_actions"][0].detail == "not_in_policy_catalogue"


def test_a_tier1_action_with_no_matching_approval_is_refused_without_calling_the_broker(
    case_data_dir: Path, fake_paths: WardenPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("warden.agents.action_executor.get_paths", lambda: fake_paths)
    action = ActionRequest(action="isolate_host", target_handle="$H1", rationale_claim_ids=["C1"])
    state: TriageState = {
        "case_id": CASE_ID,
        "verdict": _verdict(actions=[action]),
        "gate": _gate(actions=[action]),
        "approvals": [],
    }
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    update = execute(state, _node_config(ledger=ledger, broker=_UncallableBroker()))
    assert update["executed_actions"][0].status == "refused"
    assert update["executed_actions"][0].detail == "no_matching_approval"


def test_an_approval_signed_against_a_different_verdict_is_refused_without_calling_the_broker(
    case_data_dir: Path,
    fake_paths: WardenPaths,
    tmp_path: Path,
    approver_key_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("warden.agents.action_executor.get_paths", lambda: fake_paths)
    action = ActionRequest(action="isolate_host", target_handle="$H1", rationale_claim_ids=["C1"])
    stale_approval = _approval(
        action="isolate_host",
        target="$H1",
        verdict_hash="0" * 64,  # not this verdict's hash
        key_dir=approver_key_dir,
        nonce="n-stale",
    )
    state: TriageState = {
        "case_id": CASE_ID,
        "verdict": _verdict(actions=[action]),
        "gate": _gate(actions=[action]),
        "approvals": [stale_approval],
    }
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    update = execute(state, _node_config(ledger=ledger, broker=_UncallableBroker()))
    assert update["executed_actions"][0].status == "refused"
    assert update["executed_actions"][0].detail == "verdict_hash_mismatch"
    assert NonceStore(fake_paths.approval_nonces_db).seen("n-stale") is False


def test_a_tampered_signature_is_refused_without_calling_the_broker(
    case_data_dir: Path,
    fake_paths: WardenPaths,
    tmp_path: Path,
    approver_key_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("warden.agents.action_executor.get_paths", lambda: fake_paths)
    action = ActionRequest(action="isolate_host", target_handle="$H1", rationale_claim_ids=["C1"])
    verdict = _verdict(actions=[action])
    approval = _approval(
        action="isolate_host",
        target="$H1",
        verdict_hash=verdict_sha256(verdict),
        key_dir=approver_key_dir,
        nonce="n-tampered",
    )
    tampered = approval.model_copy(update={"signature_b64": approval.signature_b64[:-4] + "AAAA"})
    state: TriageState = {
        "case_id": CASE_ID,
        "verdict": verdict,
        "gate": _gate(actions=[action]),
        "approvals": [tampered],
    }
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    update = execute(state, _node_config(ledger=ledger, broker=_UncallableBroker()))
    assert update["executed_actions"][0].status == "refused"
    assert update["executed_actions"][0].detail == "bad_signature"
    assert NonceStore(fake_paths.approval_nonces_db).seen("n-tampered") is False


def test_a_nonce_already_seen_is_refused_without_calling_the_broker(
    case_data_dir: Path,
    fake_paths: WardenPaths,
    tmp_path: Path,
    approver_key_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("warden.agents.action_executor.get_paths", lambda: fake_paths)
    NonceStore(fake_paths.approval_nonces_db).consume("n-used", first_seen=TS.isoformat())
    action = ActionRequest(action="isolate_host", target_handle="$H1", rationale_claim_ids=["C1"])
    verdict = _verdict(actions=[action])
    approval = _approval(
        action="isolate_host",
        target="$H1",
        verdict_hash=verdict_sha256(verdict),
        key_dir=approver_key_dir,
        nonce="n-used",
    )
    state: TriageState = {
        "case_id": CASE_ID,
        "verdict": verdict,
        "gate": _gate(actions=[action]),
        "approvals": [approval],
    }
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    update = execute(state, _node_config(ledger=ledger, broker=_UncallableBroker()))
    assert update["executed_actions"][0].status == "refused"
    assert update["executed_actions"][0].detail == "replayed_nonce"


# --- needs_human: plain function calls, no broker, no approver fixtures needed -------------------


def test_needs_human_names_the_error_type_and_overwrites_a_stale_gate(tmp_path: Path) -> None:
    stale_gate = _gate(actions=[], outcome="auto_execute")
    state: TriageState = {
        "case_id": CASE_ID,
        "gate": stale_gate,
        "errors": [NodeError(node="execute", error_type="ToolCallRefused", message="boom")],
    }
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    update = needs_human(state, {"configurable": {"ledger": ledger}})
    decision = update["gate"]
    assert decision.outcome == "needs_human"
    assert "ToolCallRefused" in decision.explanation[0]


def test_needs_human_explains_an_unfixable_verification_with_no_prior_gate(tmp_path: Path) -> None:
    state: TriageState = {
        "case_id": CASE_ID,
        "verification": VerificationReport(
            ok=False, fixable=False, errors=[], dropped_claim_ids=[], resolved_citations=[]
        ),
    }
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    update = needs_human(state, {"configurable": {"ledger": ledger}})
    decision = update["gate"]
    assert decision.outcome == "needs_human"
    assert "could not be fixed" in decision.explanation[0]


def test_needs_human_falls_back_to_a_generic_reason_with_neither_errors_nor_a_failed_verification(
    tmp_path: Path,
) -> None:
    state: TriageState = {"case_id": CASE_ID}
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    update = needs_human(state, {"configurable": {"ledger": ledger}})
    assert update["gate"].outcome == "needs_human"
