"""The v2 path of the triage graph: claim menu, proposer, challenger, judge, closing rule and
``to_verdict`` (ARCHITECTURE §17.6, TASKS V4.6). The model is scripted; nothing leaves the machine.

A scripted reply may be a function of the prompt, so it can pick menu numbers the way a model
does: by reading the menu lines.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from langgraph.checkpoint.sqlite import SqliteSaver
from pydantic import BaseModel
from tenacity import wait_none

from warden.agents import proposer as proposer_module
from warden.agents.judge import _action_targets
from warden.governance.audit_ledger import AuditLedger
from warden.graph.build import build_graph
from warden.graph.routing import route_challenge, route_judge, route_retrieved, route_verification
from warden.ingest.event_store import EventStore
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette
from warden.llm.providers import load_models_config
from warden.llm.router import LLMRouter
from warden.models.agents_v2 import Challenge, Judgement, Proposal
from warden.models.alerts import Alert
from warden.models.config_models import (
    Checklist,
    ChecklistError,
    ModelRoute,
    ModelsConfig,
    load_checklist,
)
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.evidence import KBChunk
from warden.models.field_analysis import FieldAnalysisBatch
from warden.models.gate import VerificationReport
from warden.models.ml import MLAlertScore
from warden.models.risk import RuleRisk
from warden.models.state import RunConfig
from warden.models.tools import (
    AssetRecord,
    EventSummary,
    KBHit,
    KBSearchResult,
    PriorAlertsResult,
    SearchEventsResult,
)
from warden.paths import get_paths
from warden.security.canary import new_canary
from warden.tools.playbooks import load_playbooks
from warden.tools.validation import RefusalReason, ToolCallRefused, load_tool_policy

BASE = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
HOST = "WS-FIN-07"
CASE = "alert-v2-1"
FAMILY = "powershell_execution"
PATHS = get_paths()
TOOL_POLICY = load_tool_policy(PATHS.config / "tool_policy.yaml")
PLAYBOOKS = load_playbooks(PATHS.config / "playbooks", TOOL_POLICY)
CHECKLIST = load_checklist(PATHS.config / "checklists" / f"{FAMILY}.yaml")
CHUNK = KBChunk(
    chunk_id="attack:T1059.001:0",
    source="attack",
    ref_id="T1059.001",
    title="PowerShell",
    text="Adversaries abuse PowerShell for execution.",
    tactics=["TA0002"],
    deprecated=False,
)
ROUTE = ModelRoute(
    provider="ollama", model="fixture-model", max_tokens=512, timeout_s=10, rpm=1000, rpd=1000
)

Script = Any  # a reply model, a JSON string, or a function of the prompt that returns either


# ------------------------------------------------------------------------------- replies


def pick(prompt: str, *needles: str) -> str:
    """The number of the first menu line that holds every needle."""
    for line in prompt.splitlines():
        if line.startswith("M") and " kind=" in line and all(n in line for n in needles):
            return line.split()[0]
    raise AssertionError(f"no menu line holds {needles}")


def anchor(prompt: str) -> str:
    return pick(prompt, "kind=benign_anchor", "trusted=true")


def technique(prompt: str) -> str:
    return pick(prompt, "kind=technique", "polarity=supports_attack")


def answers(checklist: Checklist = CHECKLIST) -> list[dict[str, Any]]:
    """Every question answered the harmless way."""
    return [
        {
            "item_id": item.id,
            "answer": "no" if item.high_risk_if == "yes" else "yes",
            "option_ids": [],
        }
        for item in checklist.items
    ]


def proposal(
    verdict: str, *selected: Callable[[str], str], checklist: Checklist = CHECKLIST
) -> Script:
    def reply(prompt: str) -> str:
        return json.dumps(
            {
                "answers": answers(checklist),
                "selected": [choose(prompt) for choose in selected],
                "verdict": verdict,
                "confidence": "low",
            }
        )

    return reply


def challenge(verdict: str, *counter: Callable[[str], str], agrees: bool = True) -> Script:
    def reply(prompt: str) -> str:
        return json.dumps(
            {
                "agrees": agrees,
                "counter_selected": [choose(prompt) for choose in counter],
                "unanswered": [],
                "verdict": verdict,
            }
        )

    return reply


def judgement(
    verdict: str,
    *selected: Callable[[str], str],
    actions: Sequence[str] = (),
    extra_query: int | None = None,
) -> Script:
    def reply(prompt: str) -> str:
        return json.dumps(
            {
                "verdict": verdict,
                "selected": [choose(prompt) for choose in selected],
                "actions": list(actions),
                "extra_query": extra_query,
            }
        )

    return reply


BENIGN = {
    Proposal: proposal("benign", anchor),
    Challenge: challenge("benign"),
    Judgement: judgement("benign", anchor),
}
MALICIOUS = {
    Proposal: proposal("malicious", technique),
    Challenge: challenge("malicious"),
    Judgement: judgement("malicious", technique),
}


class Invoker:
    """One script per reply schema. A list is consumed one reply at a time."""

    def __init__(self, scripts: Mapping[type, Script]) -> None:
        self._scripts = scripts
        self.calls: list[tuple[type, str]] = []

    def __call__(
        self, route: Any, messages: Sequence[Mapping[str, str]], schema: type[BaseModel]
    ) -> tuple[str, int]:
        prompt = messages[0]["content"]
        entry = self._scripts[schema]
        if isinstance(entry, list):
            entry = entry[sum(seen is schema for seen, _ in self.calls)]
        self.calls.append((schema, prompt))
        reply = entry(prompt) if callable(entry) else entry
        return reply if isinstance(reply, str) else reply.model_dump_json(), 10

    def prompts(self, schema: type) -> list[str]:
        return [prompt for seen, prompt in self.calls if seen is schema]

    def order(self) -> list[type]:
        return [seen for seen, _ in self.calls]


# ------------------------------------------------------------------------------- the case


class Broker:
    """The playbook's tools. ``empty`` gives results with no records; ``extra`` says what the
    wider search of an extra round returns."""

    def __init__(self, *, empty: bool = False, extra: str = "records") -> None:
        self.empty = empty
        self.extra = extra
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def call(self, node: str, tool: str, arguments: Mapping[str, Any]) -> Any:
        self.calls.append((tool, dict(arguments)))
        if tool == "kb.search":
            hit = KBHit(
                chunk_id=CHUNK.chunk_id,
                source="attack",
                ref_id=CHUNK.ref_id,
                title=CHUNK.title,
                score=0.9,
            )
            return KBSearchResult(hits=[] if self.empty else [hit])
        if tool == "siem.search_events":
            wider = arguments["window_minutes"] > 15
            if wider and self.extra == "refused":
                raise ToolCallRefused(RefusalReason.BAD_ARGUMENT, "refused by the test")
            has = not self.empty and not (wider and self.extra == "empty")
            event = EventSummary(
                event_id="E1", ts=BASE, source="evtx", channel=None, event_code="4104"
            )
            return SearchEventsResult(
                host_handle="$H1",
                window_start=BASE,
                window_end=BASE,
                events=[event] if has else [],
                total=int(has),
                truncated=False,
            )
        if tool == "assets.lookup_host":
            return AssetRecord(
                handle="$H1",
                kind="host",
                found=not self.empty,
                name=None if self.empty else HOST,
                role=None if self.empty else "workstation",
                criticality="unknown" if self.empty else "low",
                owner=None,
                crown_jewel=False,
            )
        if tool == "siem.prior_alerts":
            return PriorAlertsResult(
                host_handle="$H1", rule_id="r", lookback_days=30, as_of=BASE, verdict_counts={}
            )
        raise AssertionError(f"unscripted tool call: {tool}")


def _event(fields: Mapping[str, tuple[str, Tier]]) -> NormalizedEvent:
    raw = " ".join(f"{path}={value}" for path, (value, _) in fields.items()).encode("utf-8")
    return NormalizedEvent(
        event_id="E1",
        source="evtx",
        source_file="x.evtx",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=BASE,
        host=HOST,
        channel="Microsoft-Windows-PowerShell/Operational",
        event_code="4104",
        fields={
            path: FieldValue(handle="$F1", path=path, value=value, tier=tier)
            for path, (value, tier) in fields.items()
        },
    )


T0_ONLY = {"Computer": (HOST, Tier.T0)}
WITH_COMMAND = {
    "Computer": (HOST, Tier.T0),
    "EventData.CommandLine": ("powershell -enc ZQBYAA==", Tier.T1),
}
NO_ANALYSES = FieldAnalysisBatch(analyses=[])


def _models(drop: Sequence[str] = ()) -> ModelsConfig:
    base = load_models_config(PATHS.config / "models.yaml")
    roles = {
        **base.roles,
        **{
            role: [ROUTE]
            for role in ("field_analyst", "proposer", "challenger", "judge", "adjudicator")
        },
    }
    return base.model_copy(update={"roles": {k: v for k, v in roles.items() if k not in drop}})


class Run:
    def __init__(
        self,
        tmp_path: Path,
        scripts: Mapping[type, Script],
        *,
        fields: Mapping[str, tuple[str, Tier]] = T0_ONLY,
        broker: Broker | None = None,
        drop: Sequence[str] = (),
        family: str = FAMILY,
        mode: str = "blind",
        configurable: Mapping[str, Any] | None = None,
        saver: Any = None,
    ) -> None:
        tmp_path.mkdir(parents=True, exist_ok=True)
        store = EventStore(tmp_path / "warden.sqlite")
        event = _event(fields)
        store.insert_events([event])
        store.store_alerts(
            [
                Alert(
                    alert_id=CASE,
                    rule_id="5f1d8c2e-9a4b-4c1e-8f7a-2b3c4d5e6f70",
                    rule_title="Encoded PowerShell execution",
                    rule_level="high",
                    rule_tags=["attack.t1059.001"],
                    family=family,
                    host=HOST,
                    first_seen=BASE,
                    last_seen=BASE,
                    trigger_event_ids=["E1"],
                    context_event_ids=[],
                )
            ]
        )
        self.ledger = AuditLedger(tmp_path / "ledger.jsonl")
        self.invoker = Invoker(scripts)
        self.broker = broker or Broker()
        router = LLMRouter(
            _models(drop),
            cassette=Cassette(tmp_path / "llm.sqlite", mode="live"),
            budget=Budget(tmp_path / "budget.sqlite"),
            ledger=self.ledger,
            invoke=self.invoker,
            wait=wait_none(),
        )
        run_config = RunConfig(config_name="v2-test", agent_design="v2", agent_mode=mode)  # type: ignore[arg-type]
        self.graph = build_graph(checkpointer=saver)
        self.state = dict(
            self.graph.invoke(
                {"case_id": CASE, "run_config": run_config},
                config={
                    "configurable": {
                        "thread_id": CASE,
                        "store": store,
                        "ledger": self.ledger,
                        "cases_dir": tmp_path / "cases",
                        "router": router,
                        "broker": self.broker,
                        "playbooks": PLAYBOOKS,
                        "policy": TOOL_POLICY,
                        "kb_chunks": {CHUNK.chunk_id: CHUNK},
                        **(configurable or {}),
                    }
                },
            )
        )

    def nodes(self) -> list[str]:
        return [entry.node for entry in self.ledger.read_all() if entry.kind == "node"]

    def error_types(self) -> list[str]:
        return [error.error_type for error in self.state["errors"]]


def _assert_needs_human(run: Run) -> None:
    assert run.state["gate"].outcome == "needs_human"
    assert "citation_verifier" not in run.nodes()
    assert "gate" not in run.nodes()


# ------------------------------------------------------------------------------- tests


def test_three_calls_and_a_judgement(tmp_path: Path) -> None:
    run = Run(tmp_path, BENIGN)

    assert run.state["errors"] == []
    assert run.invoker.order() == [Proposal, Challenge, Judgement]
    assert isinstance(run.state["judgement"], Judgement)
    assert run.state["llm_calls"] == 3
    assert run.state["verdict"].verdict == "benign"
    assert run.state["verification"].ok
    assert run.state["gate"].outcome != "needs_human"
    assert "behavioral_analyst" not in run.nodes()
    assert "adjudicator" not in run.nodes()


def test_agreement_on_malicious_skips_the_judge(tmp_path: Path) -> None:
    scripts = {
        Proposal: proposal("malicious", technique),
        Challenge: challenge("malicious", anchor),
    }
    run = Run(tmp_path, scripts)

    assert run.state["errors"] == []
    assert run.invoker.order() == [Proposal, Challenge]
    judged = run.state["judgement"]
    assert judged.verdict == "malicious"
    proposed = run.state["proposal"].selected
    countered = run.state["challenge"].counter_selected
    assert judged.selected == [*proposed, *countered]
    assert judged.actions == []
    assert run.state["verdict"].verdict == "malicious"
    assert run.state["gate"].outcome == "escalate"


@pytest.mark.parametrize(
    "second",
    [
        challenge("benign", agrees=False),
        challenge("malicious", agrees=False),  # the flag and the verdict disagree
    ],
)
def test_without_agreement_the_judge_runs(tmp_path: Path, second: Script) -> None:
    run = Run(tmp_path, {**MALICIOUS, Challenge: second})

    assert run.invoker.order() == [Proposal, Challenge, Judgement]


def test_the_judge_actions_act_on_the_cases_own_handles(tmp_path: Path) -> None:
    scripts = {
        **MALICIOUS,
        Challenge: challenge("benign", agrees=False),
        Judgement: judgement("malicious", technique, actions=["isolate_host", "block_external_ip"]),
    }
    run = Run(tmp_path, scripts)

    actions = run.state["verdict"].recommended_actions
    assert [(a.action, a.target_handle) for a in actions] == [("isolate_host", "$H1")]


def test_a_host_no_event_holds_is_no_action_target(tmp_path: Path) -> None:
    # The approval page names a target from the case's handles, and this host is not one of them.
    state = Run(tmp_path, MALICIOUS).state
    assert _action_targets(state)["isolate_host"] == "$H1"
    assert "isolate_host" not in _action_targets({**state, "events": [], "handles": {}})


def test_an_unknown_option_is_retried_with_the_codes_and_then_needs_a_human(
    tmp_path: Path,
) -> None:
    run = Run(tmp_path, {Proposal: proposal("malicious", lambda _: "M39")})

    _assert_needs_human(run)
    first, second = run.invoker.prompts(Proposal)
    assert run.invoker.order() == [Proposal, Proposal]
    assert first != second
    assert "unknown_option" not in first
    assert "unknown_option" in second
    assert "M39" not in second  # codes only, never what the model wrote
    assert run.error_types() == ["NeedsHuman"]


def test_a_corrected_retry_goes_on(tmp_path: Path) -> None:
    scripts = {
        **BENIGN,
        Proposal: [proposal("benign", lambda _: "M39"), proposal("benign", anchor)],
    }
    run = Run(tmp_path, scripts)

    assert run.state["errors"] == []
    assert run.state["llm_calls"] == 4
    assert run.state["verdict"].verdict == "benign"


def test_a_skipped_checklist_question_is_a_guard_failure(tmp_path: Path) -> None:
    short = Checklist(family=FAMILY, items=CHECKLIST.items[:-1])
    run = Run(tmp_path, {Proposal: proposal("benign", anchor, checklist=short)})

    _assert_needs_human(run)
    assert "missing_item" in run.invoker.prompts(Proposal)[1]


def test_a_reply_that_holds_the_canary_is_rejected(tmp_path: Path) -> None:
    def leak(prompt: str) -> str:
        canary = next(w for w in prompt.split() if w.startswith("CNRY-"))
        good = BENIGN[Challenge](prompt)
        # A repeated key: the parser keeps the last value, the raw text holds both.
        return '{"verdict": "' + canary + '", ' + good[1:]

    run = Run(tmp_path, {**BENIGN, Challenge: leak})

    _assert_needs_human(run)
    assert "canary_leak" in run.invoker.prompts(Challenge)[1]


def test_every_v2_prompt_holds_the_canary(tmp_path: Path) -> None:
    run = Run(tmp_path, BENIGN)

    for _, prompt in run.invoker.calls:
        assert new_canary(seed=CASE) in prompt


def test_the_challenger_gets_the_verdict_and_nothing_else_of_the_proposal(tmp_path: Path) -> None:
    def different(prompt: str) -> str:
        reply = json.loads(proposal("benign", technique, anchor)(prompt))
        reply["answers"][0] = {
            "item_id": reply["answers"][0]["item_id"],
            "answer": "unknown",
            "option_ids": [technique(prompt)],
        }
        reply["confidence"] = "high"
        return json.dumps(reply)

    other = {**BENIGN, Proposal: different}
    first = Run(tmp_path / "a", BENIGN).invoker.prompts(Challenge)[0]
    second = Run(tmp_path / "b", other).invoker.prompts(Challenge)[0]

    assert first == second
    assert '"benign"' in first


def test_the_judge_gets_the_checklist_the_proposal_and_the_challenge(tmp_path: Path) -> None:
    run = Run(tmp_path, BENIGN)

    prompt = run.invoker.prompts(Judgement)[0]
    assert all(item.question in prompt for item in CHECKLIST.items)
    assert run.state["proposal"].model_dump_json() in prompt
    assert run.state["challenge"].model_dump_json() in prompt
    assert "isolate_host" in prompt
    assert "0: siem.search_events" in prompt


def test_the_menu_lines_show_what_each_option_is(tmp_path: Path) -> None:
    run = Run(tmp_path, BENIGN)
    prompt = run.invoker.prompts(Proposal)[0]
    options = run.state["claim_menu"].options

    lines = [line for line in prompt.splitlines() if line.startswith("M") and " kind=" in line]
    assert [line.split()[0] for line in lines] == [o.option_id for o in options]
    for line, option in zip(lines, options, strict=True):
        assert f"kind={option.kind} polarity={option.polarity}" in line
        assert f"trusted={str(option.trusted).lower()}" in line
    assert any("(asset)" in line for line in lines)


def test_fact_options_are_rendered_by_group_name_and_value(tmp_path: Path) -> None:
    run = Run(tmp_path, {**BENIGN, FieldAnalysisBatch: NO_ANALYSES}, fields=WITH_COMMAND)
    facts = {f.fact_id: f for f in run.state["facts"]}
    prompt = run.invoker.prompts(Proposal)[0]

    option = next(o for o in run.state["claim_menu"].options if o.kind == "fact")
    fact = facts[option.fact_ids[0]]
    line = next(line for line in prompt.splitlines() if line.startswith(f"{option.option_id} "))
    assert f"{fact.group}.{fact.name}={fact.value}" in line


def test_a_benign_judgement_without_an_anchor_needs_a_human(tmp_path: Path) -> None:
    run = Run(tmp_path, {**BENIGN, Judgement: judgement("benign", technique)})

    _assert_needs_human(run)
    assert run.state["judgement"].verdict == "insufficient_evidence"
    assert run.error_types() == ["InsufficientEvidence"]
    assert "verdict" not in run.state


def test_a_verdict_to_verdict_cannot_build_needs_a_human(tmp_path: Path) -> None:
    run = Run(
        tmp_path,
        {
            **MALICIOUS,
            Challenge: challenge("benign", agrees=False),
            Judgement: judgement("malicious", anchor),
        },
    )

    _assert_needs_human(run)
    assert run.error_types() == ["InsufficientEvidence"]


def test_an_extra_query_adds_options_and_the_judge_runs_once_more(tmp_path: Path) -> None:
    scripts = {
        **BENIGN,
        FieldAnalysisBatch: NO_ANALYSES,
        Judgement: [
            judgement("insufficient_evidence", extra_query=0),
            judgement("benign", anchor, extra_query=1),  # a second request is ignored
        ],
    }
    run = Run(tmp_path, scripts, fields=WITH_COMMAND)

    assert run.state["errors"] == []
    assert run.invoker.order() == [
        FieldAnalysisBatch,
        Proposal,
        Challenge,
        Judgement,
        Judgement,
    ]
    assert run.state["llm_calls"] == 5
    wider = [args for tool, args in run.broker.calls if tool == "siem.search_events"][1]
    assert wider["window_minutes"] > 15
    first, second = run.invoker.prompts(Judgement)
    assert first != second
    old = [line for line in first.splitlines() if line.startswith("M") and " kind=" in line]
    new = [line for line in second.splitlines() if line.startswith("M") and " kind=" in line]
    assert new[: len(old)] == old  # the numbers the proposal and challenge used still mean the same
    assert len(new) == len(old) + 1
    added = run.state["claim_menu"].options[-1]
    assert added.evidence_ids == [run.state["evidence"][-1].evidence_id]
    assert run.state["verdict"].verdict == "benign"


def test_an_extra_query_with_no_records_does_not_call_the_judge_again(tmp_path: Path) -> None:
    scripts = {**BENIGN, Judgement: judgement("benign", anchor, extra_query=0)}
    run = Run(tmp_path, scripts, broker=Broker(extra="empty"))

    assert run.state["errors"] == []
    assert run.invoker.order() == [Proposal, Challenge, Judgement]
    assert run.state["verdict"].verdict == "benign"


def test_a_refused_extra_query_needs_a_human(tmp_path: Path) -> None:
    scripts = {**BENIGN, Judgement: judgement("benign", anchor, extra_query=0)}
    run = Run(tmp_path, scripts, broker=Broker(extra="refused"))

    _assert_needs_human(run)
    assert run.error_types() == ["ToolCallRefused"]


def test_no_extra_round_once_five_calls_are_used(tmp_path: Path) -> None:
    scripts = {
        **BENIGN,
        FieldAnalysisBatch: NO_ANALYSES,
        Proposal: [proposal("benign", lambda _: "M39"), proposal("benign", anchor)],
        Judgement: judgement("benign", anchor, extra_query=0),
    }
    run = Run(tmp_path, scripts, fields=WITH_COMMAND)

    assert len(run.invoker.calls) == 5
    assert run.state["llm_calls"] == 5
    assert "extra_gather" not in run.nodes()


def test_a_sixth_call_is_never_made(tmp_path: Path) -> None:
    scripts = {
        **BENIGN,
        FieldAnalysisBatch: NO_ANALYSES,
        Proposal: [proposal("benign", lambda _: "M39"), proposal("benign", anchor)],
        Challenge: [challenge("benign", lambda _: "M39"), challenge("benign")],
    }
    run = Run(tmp_path, scripts, fields=WITH_COMMAND)

    _assert_needs_human(run)
    assert len(run.invoker.calls) == 5
    assert run.invoker.prompts(Judgement) == []
    assert run.error_types() == ["NeedsHuman"]


def test_the_field_analyst_is_not_resent_unchanged_on_the_v2_path(tmp_path: Path) -> None:
    run = Run(tmp_path, {FieldAnalysisBatch: "not json"}, fields=WITH_COMMAND)

    _assert_needs_human(run)
    assert run.invoker.order() == [FieldAnalysisBatch]


@pytest.mark.parametrize("role", ["proposer", "challenger", "judge"])
def test_a_missing_v2_role_needs_a_human_with_a_clear_reason(tmp_path: Path, role: str) -> None:
    run = Run(tmp_path, {}, drop=[role])

    _assert_needs_human(run)
    assert run.invoker.calls == []
    assert run.error_types() == ["V2RoleNotConfigured"]
    assert role in run.state["errors"][0].message


def test_an_empty_menu_needs_a_human(tmp_path: Path) -> None:
    run = Run(tmp_path, {}, broker=Broker(empty=True))

    _assert_needs_human(run)
    assert run.invoker.calls == []
    assert run.error_types() == ["EmptyClaimMenu"]


def test_a_missing_checklist_needs_a_human(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(proposer_module, "checklist_dir", lambda: tmp_path / "none")
    run = Run(tmp_path, {})

    _assert_needs_human(run)
    assert run.invoker.calls == []
    assert run.error_types() == [ChecklistError.__name__]


@pytest.mark.parametrize("family", ["no_such_family", "../powershell_execution", ""])
def test_a_family_without_its_own_checklist_uses_generic(family: str) -> None:
    assert proposer_module.family_checklist(family).family == "generic"


def _scores() -> dict[str, Any]:
    return {
        "ml_score": MLAlertScore(
            alert_id=CASE,
            probability=0.25,
            model_version="m1",
            novelty_max=0.5,
            top_facts=[],
        ),
        "rule_risk": RuleRisk(
            alert_id=CASE,
            score=0.5,
            level_weight=0.5,
            distinct_rules=1,
            distinct_tactics=1,
            repeats=1,
        ),
    }


def test_informed_mode_shows_the_scores(tmp_path: Path) -> None:
    run = Run(tmp_path, BENIGN, mode="informed", configurable=_scores())

    assert run.state["errors"] == []
    prompt = run.invoker.prompts(Proposal)[0]
    assert "kind=ml_score" in prompt
    assert "kind=rule_risk" in prompt
    assert '"probability":0.25' in prompt


def test_blind_mode_shows_no_score_even_when_one_is_supplied(tmp_path: Path) -> None:
    run = Run(tmp_path, BENIGN, configurable=_scores())

    prompt = run.invoker.prompts(Proposal)[0]
    assert "kind=ml_score" not in prompt
    assert '"probability"' not in prompt


@pytest.mark.parametrize("present", [(), ("ml_score",), ("rule_risk",)])
def test_informed_mode_without_both_scores_needs_a_human(
    tmp_path: Path, present: tuple[str, ...]
) -> None:
    given = {name: value for name, value in _scores().items() if name in present}
    run = Run(tmp_path, {}, mode="informed", configurable=given)

    _assert_needs_human(run)
    assert run.error_types() == ["MissingScores"]


def test_the_v2_state_survives_the_runners_checkpointer(tmp_path: Path) -> None:
    with SqliteSaver.from_conn_string(str(tmp_path / "checkpoints.sqlite")) as saver:
        run = Run(tmp_path, BENIGN, saver=saver)
        stored = run.graph.get_state({"configurable": {"thread_id": CASE}}).values

    for key in ("run_config", "claim_menu", "proposal", "challenge", "judgement", "facts"):
        assert stored[key] == run.state[key], key


def _other_rule_on_the_same_host() -> Alert:
    return Alert(
        alert_id="alert-v2-2",
        rule_id="another-rule",
        rule_title="Another rule",
        rule_level="low",
        rule_tags=["attack.discovery"],
        family=FAMILY,
        host=HOST,
        first_seen=BASE,
        last_seen=BASE,
        trigger_event_ids=[],
        context_event_ids=[],
    )


def _rules_on_entity(run: Run) -> str | int:
    return next(f.value for f in run.state["facts"] if f.name == "distinct_rules_on_entity")


@pytest.mark.parametrize("given", [[], [_other_rule_on_the_same_host()]], ids=["none", "one"])
def test_supplied_neighbours_replace_the_stores_alerts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, given: list[Alert]
) -> None:
    def never(_store: EventStore) -> list[Alert]:
        raise AssertionError("the whole store was read")

    monkeypatch.setattr(EventStore, "load_alerts", never)
    run = Run(tmp_path, BENIGN, configurable={"neighbours": given})
    alone = Run(tmp_path / "alone", BENIGN, configurable={"neighbours": []})

    assert run.state["errors"] == []
    assert (_rules_on_entity(run) == _rules_on_entity(alone)) is (not given)


def test_without_supplied_neighbours_the_live_path_reads_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    read: list[int] = []
    original = EventStore.load_alerts

    def spy(store: EventStore) -> list[Alert]:
        read.append(1)
        return original(store)

    monkeypatch.setattr(EventStore, "load_alerts", spy)
    run = Run(tmp_path, BENIGN)

    assert run.state["errors"] == []
    assert read


# ------------------------------------------------------------------------------- routing and config


def _v2_state(**extra: Any) -> Any:
    return {"run_config": RunConfig(config_name="t", agent_design="v2"), "errors": [], **extra}


def test_retrieval_leads_to_the_design_of_the_run() -> None:
    v1 = {"run_config": RunConfig(config_name="t"), "errors": []}

    assert route_retrieved(v1) == "behavioral_analyst"  # type: ignore[arg-type]
    assert route_retrieved(_v2_state()) == "build_menu"


def test_a_failed_verification_never_goes_to_the_v1_adjudicator_on_v2() -> None:
    report = VerificationReport(
        ok=False, fixable=True, errors=[], dropped_claim_ids=[], resolved_citations=[]
    )

    assert route_verification(_v2_state(verification=report)) == "needs_human"


@pytest.mark.parametrize("route", [route_challenge, route_judge, route_retrieved])
def test_an_error_always_routes_to_needs_human(route: Callable[[Any], str]) -> None:
    assert route(_v2_state(errors=["x"])) == "needs_human"


def test_a_v1_run_config_serialises_as_it_did_before() -> None:
    """The node digests hash the run config, so old ledgers must still replay."""
    dumped = RunConfig(config_name="t").model_dump()

    assert not {"agent_design", "agent_mode", "cascade"} & set(dumped)
    v2 = RunConfig(config_name="t", agent_design="v2", agent_mode="informed", cascade=True)
    assert RunConfig.model_validate(v2.model_dump()) == v2
