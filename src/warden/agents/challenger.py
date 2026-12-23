"""``challenger`` node: a second agent tests the proposed verdict in a fresh context
(ARCHITECTURE §17.6, FR-AG2-03).

It receives the view, the menu, the checklist and the proposed verdict, and nothing else of the
proposal. When both name the same threat verdict there is nothing left to decide, so this node
writes the judgement itself, from the union of their selections, and the judge is skipped.
"""

from __future__ import annotations

from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import node
from warden.agents.proposer import (
    ask,
    family_checklist,
    render_checklist,
    render_menu,
    v2_view,
    view_text,
)
from warden.graph.routing import agreed_threat
from warden.models.agents_v2 import MAX_SELECTED, Challenge, Judgement
from warden.models.state import TriageState
from warden.security.output_guard import guard_challenge


@node("challenger")
def challenger(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    view = v2_view(state, config)
    menu = state["claim_menu"]
    checklist = family_checklist(state["alert"].family)
    proposal = state["proposal"]
    reply, calls = ask(
        state,
        config,
        "challenger",
        {
            "proposed_verdict": proposal.verdict,
            "view": view_text(state, view),
            "menu": render_menu(menu, view),
            "checklist": render_checklist(checklist),
        },
        Challenge,
        lambda c: guard_challenge(c, menu=menu, checklist=checklist),
    )
    update: dict[str, Any] = {"challenge": reply, "llm_calls": calls}
    if agreed_threat(proposal, reply):
        union = list(dict.fromkeys([*proposal.selected, *reply.counter_selected]))
        update["judgement"] = Judgement(
            verdict=proposal.verdict,
            selected=union[:MAX_SELECTED],
            actions=[],
            extra_query=None,
        )
    return update
