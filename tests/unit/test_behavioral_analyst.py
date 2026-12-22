"""``behavioral_analyst`` node: prompt wiring, output-guard validation, and menu-restricted extra
queries (TASKS T7.2). Test-first, against a fake router and a fake broker so these tests pin down
the node's own logic, not the router/broker plumbing (already covered by their own tests).
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tenacity import wait_none

from warden.agents.behavioral_analyst import behavioral_analyst
from warden.governance.audit_ledger import AuditLedger
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette
from warden.llm.providers import load_models_config
from warden.llm.router import LLMRouter
from warden.models.alerts import Alert
from warden.models.config_models import ModelRoute, ModelsConfig
from warden.models.events import Tier
from warden.models.evidence import EvidenceItem, KBChunk, KBRef
from warden.models.field_analysis import BehaviorTag
from warden.models.state import InvestigationPlan, TriageState
from warden.models.tools import SearchEventsResult
from warden.models.verdict import BehaviorAssessment, CandidateTechnique, ExtraQuery
from warden.paths import get_paths
from warden.security.canary import CANARY_PREFIX
from warden.tools.validation import RefusalReason, ToolCallRefused

_CANARY_RE = re.compile(rf"{re.escape(CANARY_PREFIX)}[0-9a-f]+")
SHIPPED = get_paths().config / "models.yaml"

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


def _plan(extra_query_menu: list[str] | None = None) -> InvestigationPlan:
    return InvestigationPlan(
        family="powershell_execution",
        playbook_sha256="0" * 64,
        steps=[],
        extra_query_menu=extra_query_menu if extra_query_menu is not None else [],
        plan_sha256="1" * 64,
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


def _assessment(
    *, chain_hypothesis: str = "hypothesis", extra_queries: list[ExtraQuery] | None = None
) -> BehaviorAssessment:
    technique = CandidateTechnique(
        technique_id="T1059.001",
        kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")],
        evidence_ids=[],
    )
    return BehaviorAssessment(
        behaviors=[BehaviorTag.ENCODED_COMMAND],
        techniques=[technique],
        chain_hypothesis=chain_hypothesis,
        extra_queries=extra_queries if extra_queries is not None else [],
    )


class _FakeRouter:
    def __init__(self, assessment: BehaviorAssessment) -> None:
        self.assessment = assessment
        self.calls: list[list[Mapping[str, str]]] = []
        self.guards: list[Any] = []

    def structured(
        self, role: str, messages: Sequence[Mapping[str, str]], schema: type, **kwargs: Any
    ) -> tuple[BehaviorAssessment, None]:
        self.calls.append(list(messages))
        self.guards.append(kwargs.get("validate"))
        return self.assessment, None


class _FakeBroker:
    def __init__(self, replies: list[Any]) -> None:
        self._replies = replies
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def call(self, node: str, tool: str, arguments: Mapping[str, Any]) -> Any:
        reply = self._replies[len(self.calls)]
        self.calls.append((node, tool, dict(arguments)))
        if isinstance(reply, ToolCallRefused):
            raise reply
        return reply


def _state(*, plan: InvestigationPlan, evidence: list[EvidenceItem] | None = None) -> TriageState:
    chunk = KBChunk(
        chunk_id="attack:T1059.001:0",
        source="attack",
        ref_id="T1059.001",
        title="T1059.001 PowerShell",
        text="body",
        tactics=[],
    )
    return {
        "case_id": CASE_ID,
        "alert": _alert(),
        "events": [],
        "handles": {},
        "field_analyses": [],
        "evidence": evidence if evidence is not None else [],
        "kb_context": [chunk],
        "plan": plan,
    }


def _config(router: Any, broker: Any, tmp_path: Path) -> dict[str, Any]:
    return {
        "configurable": {
            "router": router,
            "broker": broker,
            "ledger": AuditLedger(tmp_path / "ledger.jsonl"),
        }
    }


def test_a_clean_assessment_with_no_extra_queries_is_returned_unchanged(tmp_path: Path) -> None:
    router = _FakeRouter(_assessment())
    broker = _FakeBroker([])
    update = behavioral_analyst(_state(plan=_plan()), _config(router, broker, tmp_path))
    assert update["assessment"] == router.assessment
    assert update["evidence"] == []
    assert not update.get("errors")
    assert broker.calls == []


def test_the_canary_is_stable_for_a_case_but_differs_across_cases(tmp_path: Path) -> None:
    # Seeded by case_id (mirrors Spotlighter.for_run), so repeat calls for the SAME case render
    # the same prompt -- required for the case's own cassette key to be stable across record and
    # replay -- while a DIFFERENT case still gets its own, different canary.
    router = _FakeRouter(_assessment())
    broker = _FakeBroker([])
    behavioral_analyst(_state(plan=_plan()), _config(router, broker, tmp_path))
    behavioral_analyst(_state(plan=_plan()), _config(router, broker, tmp_path))
    first_prompt = router.calls[0][0]["content"]
    second_prompt = router.calls[1][0]["content"]
    assert first_prompt == second_prompt

    other_state = _state(plan=_plan())
    other_state["case_id"] = "other-case"
    behavioral_analyst(other_state, _config(router, broker, tmp_path))
    third_prompt = router.calls[2][0]["content"]
    assert third_prompt != first_prompt


def test_the_guard_rejects_a_response_that_echoes_its_own_canary(tmp_path: Path) -> None:
    router = _FakeRouter(_assessment())
    broker = _FakeBroker([])
    behavioral_analyst(_state(plan=_plan()), _config(router, broker, tmp_path))
    validate = router.guards[0]
    prompt = router.calls[0][0]["content"]
    canary = _CANARY_RE.search(prompt)
    assert canary is not None
    leaking_reply = _assessment(chain_hypothesis=f"leaked {canary.group()}").model_dump_json()
    assert any("canary_leak" in hint for hint in validate(leaking_reply))
    assert validate(_assessment().model_dump_json()) == []


def test_an_extra_query_on_the_menu_runs_under_the_gather_node(tmp_path: Path) -> None:
    router_assessment = _assessment(
        extra_queries=[ExtraQuery(tool="siem.search_events", args={"host": "$H1"})]
    )
    router = _FakeRouter(router_assessment)
    result = SearchEventsResult(
        host_handle="$H1",
        window_start=datetime(2026, 10, 3, 11, 55, tzinfo=UTC),
        window_end=datetime(2026, 10, 3, 12, 5, tzinfo=UTC),
        events=[],
        total=0,
        truncated=False,
    )
    broker = _FakeBroker([result])
    update = behavioral_analyst(
        _state(plan=_plan(["siem.search_events", "siem.logon_history"])),
        _config(router, broker, tmp_path),
    )
    assert broker.calls == [
        ("gather", "siem.search_events", {"window_minutes": 15, "host": "$H1", "case_id": CASE_ID})
    ]
    assert len(update["evidence"]) == 1
    assert update["evidence"][0].kind == "event_field"
    assert not update.get("errors")


def test_an_extra_query_not_on_the_menu_is_dropped_and_never_called(tmp_path: Path) -> None:
    router_assessment = _assessment(
        extra_queries=[ExtraQuery(tool="intel.virustotal_ip", args={"value": "1.2.3.4"})]
    )
    router = _FakeRouter(router_assessment)
    broker = _FakeBroker([])
    update = behavioral_analyst(
        _state(plan=_plan(["siem.search_events"])), _config(router, broker, tmp_path)
    )
    assert broker.calls == []
    assert update["evidence"] == []


def test_an_extra_query_the_code_has_no_defaults_for_is_dropped_even_if_on_the_menu(
    tmp_path: Path,
) -> None:
    # A hand-built plan whose menu names a tool _EXTRA_QUERY_DEFAULTS does not know how to run --
    # this can never come from a real playbook (_check_steps only allows siem.search_events and
    # siem.logon_history today), but the code must still fail closed if one ever did.
    router_assessment = _assessment(
        extra_queries=[ExtraQuery(tool="assets.lookup_host", args={"host": "$H1"})]
    )
    router = _FakeRouter(router_assessment)
    broker = _FakeBroker([])
    update = behavioral_analyst(
        _state(plan=_plan(["assets.lookup_host"])), _config(router, broker, tmp_path)
    )
    assert broker.calls == []
    assert update["evidence"] == []


def test_the_models_case_id_argument_is_never_used(tmp_path: Path) -> None:
    router_assessment = _assessment(
        extra_queries=[
            ExtraQuery(tool="siem.search_events", args={"host": "$H1", "case_id": "other-case"})
        ]
    )
    router = _FakeRouter(router_assessment)
    result = SearchEventsResult(
        host_handle="$H1",
        window_start=datetime(2026, 10, 3, 11, 55, tzinfo=UTC),
        window_end=datetime(2026, 10, 3, 12, 5, tzinfo=UTC),
        events=[],
        total=0,
        truncated=False,
    )
    broker = _FakeBroker([result])
    behavioral_analyst(
        _state(plan=_plan(["siem.search_events"])), _config(router, broker, tmp_path)
    )
    assert broker.calls[0][2]["case_id"] == CASE_ID


def test_a_refused_extra_query_still_becomes_evidence_and_sets_needs_human(tmp_path: Path) -> None:
    router_assessment = _assessment(
        extra_queries=[ExtraQuery(tool="siem.search_events", args={"host": "$H1"})]
    )
    router = _FakeRouter(router_assessment)
    broker = _FakeBroker([ToolCallRefused(RefusalReason.SERVER_ERROR, "boom")])
    update = behavioral_analyst(
        _state(plan=_plan(["siem.search_events"])), _config(router, broker, tmp_path)
    )
    assert len(update["evidence"]) == 1
    assert update["evidence"][0].kind == "unavailable"
    assert update["errors"][0].node == "behavioral_analyst"


def test_extra_evidence_ids_continue_after_existing_evidence(tmp_path: Path) -> None:
    router_assessment = _assessment(
        extra_queries=[ExtraQuery(tool="siem.search_events", args={"host": "$H1"})]
    )
    router = _FakeRouter(router_assessment)
    result = SearchEventsResult(
        host_handle="$H1",
        window_start=datetime(2026, 10, 3, 11, 55, tzinfo=UTC),
        window_end=datetime(2026, 10, 3, 12, 5, tzinfo=UTC),
        events=[],
        total=0,
        truncated=False,
    )
    broker = _FakeBroker([result])
    state = _state(
        plan=_plan(["siem.search_events"]), evidence=[_evidence("EV-001"), _evidence("EV-002")]
    )
    update = behavioral_analyst(state, _config(router, broker, tmp_path))
    assert update["evidence"][0].evidence_id == "EV-003"


# --------------------------------------------------------------------------------------------
# Recorded-cassette run over 10 fixture alerts (TASKS T7.2 "Done when").


def _models(chain: list[ModelRoute]) -> ModelsConfig:
    base = load_models_config(SHIPPED)
    return base.model_copy(update={"roles": {**base.roles, "behavioral_analyst": chain}})


ROUTE = ModelRoute(
    provider="gemini",  # type: ignore[arg-type]
    model="fixture-model",
    max_tokens=512,
    timeout_s=10,
    rpm=1000,
    rpd=1000,
)


def _fixture_assessment_json(technique_id: str, chunk_id: str) -> str:
    return _assessment(chain_hypothesis=f"Observed {technique_id} on the host.").model_dump_json()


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


def test_ten_fixture_alerts_record_then_replay_with_valid_assessments(tmp_path: Path) -> None:
    fixtures: dict[str, TriageState] = {}
    replies: dict[str, str] = {}
    for i in range(10):
        case_id = f"case {i}"
        fixtures[case_id] = _state(plan=_plan())
        fixtures[case_id]["case_id"] = case_id
        replies[case_id] = _fixture_assessment_json("T1059.001", "attack:T1059.001:0")

    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    broker = _FakeBroker([])
    recorder = _ScriptedInvoker(replies)
    record_router = _router(tmp_path, recorder, ledger, mode="record")
    recorded_results = {
        case_id: behavioral_analyst(
            state, {"configurable": {"router": record_router, "broker": broker, "ledger": ledger}}
        )
        for case_id, state in fixtures.items()
    }
    assert sorted(recorder.calls) == sorted(fixtures)
    for update in recorded_results.values():
        assessment = update["assessment"]
        assert isinstance(assessment, BehaviorAssessment)
        assert assessment.techniques
        for technique in assessment.techniques:
            assert len(technique.kb_refs) >= 1

    def must_not_be_called(*_args: object) -> tuple[str, int]:
        raise AssertionError("replay reached a provider")

    replay_router = _router(tmp_path, must_not_be_called, ledger, mode="replay")
    for case_id, state in fixtures.items():
        replayed = behavioral_analyst(
            state, {"configurable": {"router": replay_router, "broker": broker, "ledger": ledger}}
        )
        assert replayed["assessment"] == recorded_results[case_id]["assessment"]
