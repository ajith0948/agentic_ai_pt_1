"""The v2 path up to the first verdict: the ``build_menu`` and ``proposer`` nodes, and what every
v2 agent shares (ARCHITECTURE §17.6, FR-AG2-03, FR-AG2-06, FR-AG2-08).

A v2 agent chooses menu numbers and enum words. Each prompt carries the canary, each raw reply is
searched for it, and a rejected reply is retried once with the guard's error codes and nothing
else. One alert costs at most ``MAX_LLM_CALLS`` calls. Everything that cannot go on raises, so the
node decorator records it and the case goes to ``needs_human``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from langchain_core.runnables import RunnableConfig
from pydantic import BaseModel

from warden.agents.base import configured, node
from warden.agents.claim_menu import build_claim_menu
from warden.agents.field_analyst import fields_to_read
from warden.agents.privileged_view import PrivilegedView, build_privileged_view
from warden.agents.prompt_view import render_view
from warden.facts.build import build_alert_facts, flatten
from warden.kb.retriever import load_behavior_map
from warden.llm.prompts import load_prompt, render
from warden.llm.router import CallMeta, LLMRouter, NeedsHuman
from warden.models.agents_v2 import ClaimMenu, Proposal
from warden.models.config_models import Checklist, load_checklist
from warden.models.kb import BehaviorTechniqueMap
from warden.models.security import TaintReport
from warden.models.state import MAX_LLM_CALLS, TriageState
from warden.paths import get_paths
from warden.security.canary import new_canary
from warden.security.output_guard import guard_proposal

V2_ROLES = ("proposer", "challenger", "judge")
MAX_ATTEMPTS = 2  # the first reply and one retry
_FAMILY = re.compile(r"[a-z_]{1,64}")


class V2RoleNotConfigured(RuntimeError):
    """``models.yaml`` has no route for one of the v2 agents."""


class EmptyClaimMenu(RuntimeError):
    """The case's evidence gives an agent nothing to choose."""


class MissingScores(RuntimeError):
    """Informed mode was asked for without the scores it is meant to show."""


class CallBudgetRouter:
    """The router the Field Analyst gets on the v2 path. It counts the calls, stops at the alert's
    budget and makes one attempt per batch, so nothing is resent unchanged."""

    def __init__(self, router: LLMRouter) -> None:
        self._router = router
        self.calls = 0

    def structured(
        self,
        role: str,
        messages: Sequence[Mapping[str, str]],
        schema: type[BaseModel],
        **kwargs: Any,
    ) -> tuple[BaseModel, CallMeta]:
        if self.calls >= MAX_LLM_CALLS:
            raise NeedsHuman(role, "the alert's LLM call budget is used up")
        self.calls += 1
        return self._router.structured(role, messages, schema, max_attempts=1, **kwargs)


def checklist_dir() -> Path:
    return get_paths().config / "checklists"


def family_checklist(family: str) -> Checklist:
    """The family's checklist, or the generic one for a family that has none."""
    folder = checklist_dir()
    path = folder / f"{family}.yaml"
    if not _FAMILY.fullmatch(family) or not path.is_file():
        path = folder / "generic.yaml"
    return load_checklist(path)


def v2_view(state: TriageState, config: RunnableConfig) -> PrivilegedView:
    """The view a v2 agent reads: the v1 view with the typed facts and, in informed mode, the ML
    score and rule risk the caller supplies as ``ml_score`` and ``rule_risk``."""
    mode = state["run_config"].agent_mode
    ml = risk = None
    if mode == "informed":
        ml = config["configurable"].get("ml_score")
        risk = config["configurable"].get("rule_risk")
        if ml is None or risk is None:
            raise MissingScores("informed mode needs both ml_score and rule_risk")
    return build_privileged_view(
        alert=state["alert"],
        events=state.get("events", []),
        taint=state.get("taint")
        or TaintReport(findings=[], tainted_handles=set(), classifier_available=False),
        evidence=state.get("evidence", []),
        kb_chunks=state.get("kb_context", []),
        field_analyses=state.get("field_analyses", []),
        facts=state["facts"],
        ml=ml,
        risk=risk,
        mode=mode,
    )


def view_text(state: TriageState, view: PrivilegedView) -> str:
    """The view as a v2 prompt shows it."""
    read, _ = fields_to_read(state.get("events", []), state["alert"], state.get("taint"))
    return render_view(view, read)


def menu_for(state: TriageState, config: RunnableConfig) -> ClaimMenu:
    technique_map = BehaviorTechniqueMap(
        mapping=load_behavior_map(get_paths().config / "behavior_technique_map.yaml")
    )
    return build_claim_menu(
        v2_view(state, config),
        state.get("kb_context", []),
        technique_map,
        informed=state["run_config"].agent_mode == "informed",
    )


def render_menu(menu: ClaimMenu, view: PrivilegedView) -> str:
    """One line per option. Every word is from a closed vocabulary or an id set by code."""
    facts = {f.fact_id: f"{f.group}.{f.name}={f.value}" for f in view.facts}
    kinds = {item.evidence_id: item.kind for item in view.evidence}
    lines = []
    for option in menu.options:
        parts = [
            option.option_id,
            f"kind={option.kind}",
            f"polarity={option.polarity}",
            f"trusted={str(option.trusted).lower()}",
        ]
        if option.technique_id is not None:
            parts.append(f"technique={option.technique_id}")
        parts.append("evidence=" + ",".join(f"{e}({kinds[e]})" for e in option.evidence_ids))
        named = dict.fromkeys(facts[fact_id] for fact_id in option.fact_ids)
        if named:
            parts.append("facts=" + ",".join(named))
        lines.append(" ".join(parts))
    return "\n".join(lines)


def render_checklist(checklist: Checklist) -> str:
    return "\n".join(
        f"{item.id} (high_risk_if: {item.high_risk_if}): {item.question}"
        for item in checklist.items
    )


def ask[ReplyT: BaseModel](
    state: TriageState,
    config: RunnableConfig,
    role: str,
    inputs: Mapping[str, str],
    schema: type[ReplyT],
    guard: Callable[[ReplyT], list[str]],
) -> tuple[ReplyT, int]:
    """One agent's reply and the alert's call count after it."""
    router: LLMRouter = configured(config, "router")
    case_id = state["case_id"]
    used = state.get("llm_calls", 0)
    if used >= MAX_LLM_CALLS:
        raise NeedsHuman(role, "the alert's LLM call budget is used up")
    canary = new_canary(seed=case_id)
    template = load_prompt(get_paths().prompts / f"{role}.md")

    def messages(errors: list[str]) -> list[dict[str, str]]:
        values = {
            **inputs,
            "case_id": case_id,
            "canary": canary,
            "errors": ", ".join(errors) or "(none)",
        }
        return [{"role": "user", "content": render(template, values)}]

    def validate(raw: str) -> list[str]:
        if canary in raw:
            return ["canary_leak"]
        return guard(schema.model_validate_json(raw))

    reply, meta = router.structured(
        role,
        messages([]),
        schema,
        case_id=case_id,
        template_sha256=template.sha256,
        validate=validate,
        revise=messages,
        max_attempts=min(MAX_ATTEMPTS, MAX_LLM_CALLS - used),
    )
    assert isinstance(reply, schema)  # guaranteed by the schema passed above
    return reply, used + meta.attempt + 1


@node("build_menu")
def build_menu(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    router: LLMRouter = configured(config, "router")
    for role in V2_ROLES:
        if not router.has_role(role):
            raise V2RoleNotConfigured(f"models.yaml has no route for the v2 role {role!r}")
    alert = state["alert"]
    family_checklist(alert.family)  # a missing checklist stops the case before any agent runs
    # A caller that knows better which alerts may be neighbours passes them: the benchmark runner
    # gives those of the alert's own split. Without them the whole store is read, as it is live.
    neighbours = config["configurable"].get("neighbours")
    if neighbours is None:
        neighbours = configured(config, "store").load_alerts()
    facts = flatten(
        build_alert_facts(alert, state.get("events", []), neighbours, state.get("taint"))
    )
    menu = menu_for({**state, "facts": facts}, config)
    if not menu.options:
        raise EmptyClaimMenu("no menu option can be built from this case's evidence")
    return {"facts": facts, "claim_menu": menu}


@node("proposer")
def proposer(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    view = v2_view(state, config)
    menu = state["claim_menu"]
    checklist = family_checklist(state["alert"].family)
    reply, calls = ask(
        state,
        config,
        "proposer",
        {
            "view": view_text(state, view),
            "menu": render_menu(menu, view),
            "checklist": render_checklist(checklist),
        },
        Proposal,
        lambda p: guard_proposal(p, menu=menu, checklist=checklist),
    )
    return {"proposal": reply, "llm_calls": calls}
