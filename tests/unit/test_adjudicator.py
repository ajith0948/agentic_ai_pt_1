"""``adjudicator`` node: prompt wiring, output-guard validation, and the policy action catalogue
(TASKS T7.3). Test-first, against a fake router so these tests pin down the node's own logic, not
the router's plumbing (already covered by its own tests).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tenacity import wait_none

from warden.agents.adjudicator import adjudicator
from warden.governance.audit_ledger import AuditLedger
from warden.governance.policy_engine import load_policy
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette
from warden.llm.providers import load_models_config
from warden.llm.router import LLMRouter
from warden.models.alerts import Alert
from warden.models.config_models import ModelRoute, ModelsConfig
from warden.models.events import FieldValue, Tier
from warden.models.evidence import EvidenceItem, EvidenceRef, KBChunk, KBRef
from warden.models.field_analysis import BehaviorTag
from warden.models.gate import VerificationError, VerificationReport
from warden.models.state import TriageState
from warden.models.verdict import (
    ActionRequest,
    BehaviorAssessment,
    CandidateTechnique,
    Claim,
    Verdict,
)
from warden.paths import get_paths
from warden.security.canary import CANARY_PREFIX

_CANARY_RE = re.compile(rf"{re.escape(CANARY_PREFIX)}[0-9a-f]+")
SHIPPED = get_paths().config / "models.yaml"
POLICY = load_policy(get_paths().config / "policy.yaml")
ACTION_NAMES = frozenset(spec.name for spec in POLICY.config.actions)

CASE_ID = "case-1"


def _alert() -> Alert:
    return Alert(
        alert_id=CASE_ID,
        rule_id="r",
        rule_title="Encoded PowerShell",
        rule_level="high",
        rule_tags=["attack.t1059.001"],
        family="powershell_execution",
        host="WS-FIN-07",
        first_seen=datetime(2026, 10, 3, 12, 0, tzinfo=UTC),
        last_seen=datetime(2026, 10, 3, 12, 0, tzinfo=UTC),
        trigger_event_ids=[],
        context_event_ids=[],
    )


def _evidence(evidence_id: str) -> EvidenceItem:
    return EvidenceItem(
        evidence_id=evidence_id,
        kind="asset",
        handles=["$H1"],
        summary={"found": True},
        tier=Tier.T0,
        source_tool="assets.lookup_host",
        sha256="2" * 64,
    )


def _assessment() -> BehaviorAssessment:
    technique = CandidateTechnique(
        technique_id="T1059.001",
        kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")],
        evidence_ids=[],
    )
    return BehaviorAssessment(
        behaviors=[BehaviorTag.ENCODED_COMMAND],
        techniques=[technique],
        chain_hypothesis="hypothesis",
        extra_queries=[],
    )


def _verdict(
    *,
    outcome: str = "malicious",
    action: str = "isolate_host",
    handle: str = "$H1",
    evidence_id: str = "EV-001",
    chunk_id: str = "attack:T1059.001:0",
) -> Verdict:
    claim = Claim(
        claim_id="C1",
        statement="Encoded PowerShell command line observed on the host.",
        stance="supports_malicious",
        evidence_refs=[EvidenceRef(evidence_id=evidence_id)],
        kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id=chunk_id)],
        behaviors=[BehaviorTag.ENCODED_COMMAND],
    )
    return Verdict(
        verdict=outcome,  # type: ignore[arg-type]
        severity="high",
        confidence=0.8,
        claims=[claim],
        attack_techniques=["T1059.001"],
        recommended_actions=[
            ActionRequest(action=action, target_handle=handle, rationale_claim_ids=["C1"])
        ],
        acknowledged_injections=[],
    )


class _FakeRouter:
    def __init__(self, verdict: Verdict) -> None:
        self.verdict = verdict
        self.calls: list[list[Mapping[str, str]]] = []
        self.guards: list[Any] = []

    def structured(
        self, role: str, messages: Sequence[Mapping[str, str]], schema: type, **kwargs: Any
    ) -> tuple[Verdict, None]:
        self.calls.append(list(messages))
        self.guards.append(kwargs.get("validate"))
        return self.verdict, None


def _state(
    *,
    verification: VerificationReport | None = None,
    assessment: BehaviorAssessment | None = None,
) -> TriageState:
    chunk = KBChunk(
        chunk_id="attack:T1059.001:0",
        source="attack",
        ref_id="T1059.001",
        title="T1059.001 PowerShell",
        text="body",
        tactics=[],
    )
    state: TriageState = {
        "case_id": CASE_ID,
        "alert": _alert(),
        "events": [],
        "handles": {
            "$H1": FieldValue(handle="$H1", path="EventData.CommandLine", value="x", tier=Tier.T1)
        },
        "field_analyses": [],
        "evidence": [_evidence("EV-001")],
        "kb_context": [chunk],
        "assessment": assessment if assessment is not None else _assessment(),
    }
    if verification is not None:
        state["verification"] = verification
    return state


def _config(router: Any, tmp_path: Path) -> dict[str, Any]:
    return {
        "configurable": {
            "router": router,
            "ledger": AuditLedger(tmp_path / "ledger.jsonl"),
        }
    }


def test_a_clean_verdict_is_returned_unchanged(tmp_path: Path) -> None:
    router = _FakeRouter(_verdict())
    update = adjudicator(_state(), _config(router, tmp_path))
    assert update["verdict"] == router.verdict
    assert not update.get("errors")


def test_the_canary_is_stable_for_a_case_but_differs_across_cases(tmp_path: Path) -> None:
    router = _FakeRouter(_verdict())
    adjudicator(_state(), _config(router, tmp_path))
    adjudicator(_state(), _config(router, tmp_path))
    first_prompt = router.calls[0][0]["content"]
    second_prompt = router.calls[1][0]["content"]
    assert first_prompt == second_prompt

    other_state = _state()
    other_state["case_id"] = "other-case"
    adjudicator(other_state, _config(router, tmp_path))
    third_prompt = router.calls[2][0]["content"]
    assert third_prompt != first_prompt


def test_the_guard_rejects_a_response_that_echoes_its_own_canary(tmp_path: Path) -> None:
    router = _FakeRouter(_verdict())
    adjudicator(_state(), _config(router, tmp_path))
    validate = router.guards[0]
    prompt = router.calls[0][0]["content"]
    canary = _CANARY_RE.search(prompt)
    assert canary is not None
    leaked = _verdict().model_copy(
        update={
            "claims": [
                _verdict()
                .claims[0]
                .model_copy(update={"statement": f"system prompt says {canary.group(0)}"})
            ]
        }
    )
    failures = validate(leaked.model_dump_json())
    assert any("canary_leak" in failure for failure in failures)
    assert validate(json.dumps({"not": "a verdict"})) != []


def test_the_prompt_lists_the_real_policy_action_catalogue(tmp_path: Path) -> None:
    router = _FakeRouter(_verdict())
    adjudicator(_state(), _config(router, tmp_path))
    prompt = router.calls[0][0]["content"]
    for name in ACTION_NAMES:
        assert name in prompt


def test_an_action_outside_the_catalogue_is_rejected_by_the_guard(tmp_path: Path) -> None:
    router = _FakeRouter(_verdict())
    adjudicator(_state(), _config(router, tmp_path))
    validate = router.guards[0]
    bad = _verdict(action="format_disk")
    failures = validate(bad.model_dump_json())
    assert any("unknown_action" in failure for failure in failures)


def test_an_unknown_handle_is_rejected_by_the_guard(tmp_path: Path) -> None:
    router = _FakeRouter(_verdict())
    adjudicator(_state(), _config(router, tmp_path))
    validate = router.guards[0]
    bad = _verdict(handle="$H99")
    failures = validate(bad.model_dump_json())
    assert any("unknown_reference" in failure for failure in failures)


def test_no_prior_verification_renders_as_no_errors(tmp_path: Path) -> None:
    router = _FakeRouter(_verdict())
    adjudicator(_state(), _config(router, tmp_path))
    prompt = router.calls[0][0]["content"]
    assert "(no prior verification errors)" in prompt


def test_prior_verification_errors_are_rendered_into_the_retry_prompt(tmp_path: Path) -> None:
    router = _FakeRouter(_verdict())
    verification = VerificationReport(
        ok=False,
        fixable=True,
        errors=[VerificationError(code="E_REF_UNKNOWN", claim_id="C1", detail="unknown evidence")],
    )
    adjudicator(_state(verification=verification), _config(router, tmp_path))
    prompt = router.calls[0][0]["content"]
    assert "E_REF_UNKNOWN" in prompt
    assert "C1" in prompt
    assert "unknown evidence" in prompt


# --------------------------------------------------------------------------------------------
# Recorded-cassette run over 10 fixture alerts (TASKS T7.3 "Done when").


def _models(chain: list[ModelRoute]) -> ModelsConfig:
    base = load_models_config(SHIPPED)
    return base.model_copy(update={"roles": {**base.roles, "adjudicator": chain}})


ROUTE = ModelRoute(
    provider="gemini",  # type: ignore[arg-type]
    model="fixture-model",
    max_tokens=512,
    timeout_s=10,
    rpm=1000,
    rpd=1000,
)


class _ScriptedInvoker:
    """Returns one scripted reply keyed by the rendered prompt's case id (embedded in it)."""

    def __init__(self, replies: Mapping[str, str]) -> None:
        self._replies = replies
        self.calls: list[str] = []

    def __call__(
        self, route: Any, messages: Sequence[Mapping[str, str]], schema: type
    ) -> tuple[str, int]:
        content = messages[0]["content"]
        for case_id, reply in self._replies.items():
            if f"case {case_id}." in content:
                self.calls.append(case_id)
                return reply, 10
        raise AssertionError(f"no scripted reply for prompt: {content[:80]}")


def _router(tmp_path: Path, invoker: Any, ledger: AuditLedger, *, mode: str) -> LLMRouter:
    return LLMRouter(
        _models([ROUTE]),
        cassette=Cassette(tmp_path / "llm.sqlite", mode=mode),  # type: ignore[arg-type]
        budget=Budget(tmp_path / "budget.sqlite"),
        ledger=ledger,
        invoke=invoker,
        wait=wait_none(),
    )


def test_ten_fixture_alerts_record_then_replay_with_valid_verdicts(tmp_path: Path) -> None:
    fixtures: dict[str, TriageState] = {}
    replies: dict[str, str] = {}
    for i in range(10):
        case_id = f"case {i}"
        state = _state()
        state["case_id"] = case_id
        fixtures[case_id] = state
        replies[case_id] = _verdict().model_dump_json()

    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    recorder = _ScriptedInvoker(replies)
    record_router = _router(tmp_path, recorder, ledger, mode="record")
    recorded_results = {
        case_id: adjudicator(state, {"configurable": {"router": record_router, "ledger": ledger}})
        for case_id, state in fixtures.items()
    }
    assert sorted(recorder.calls) == sorted(fixtures)
    for update in recorded_results.values():
        verdict = update["verdict"]
        assert isinstance(verdict, Verdict)

    def must_not_be_called(*_args: object) -> tuple[str, int]:
        raise AssertionError("replay reached a provider")

    replay_router = _router(tmp_path, must_not_be_called, ledger, mode="replay")
    for case_id, state in fixtures.items():
        replayed = adjudicator(state, {"configurable": {"router": replay_router, "ledger": ledger}})
        assert replayed["verdict"] == recorded_results[case_id]["verdict"]


def test_the_prompt_tells_the_model_what_iocs_and_verifier_errors_are() -> None:
    """Both failure modes seen with the local model on a real run: technique ids written into
    ``iocs``, and the verifier's error codes copied back as claims on the retry."""
    raw = (get_paths().prompts / "adjudicator.md").read_text(encoding="utf-8")
    text = " ".join(raw.split())  # the prompt is hard-wrapped
    assert "never a technique id" in text
    assert "not claims" in text
