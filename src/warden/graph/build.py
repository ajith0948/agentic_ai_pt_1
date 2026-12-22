"""StateGraph assembly for the real triage pipeline (ARCHITECTURE §5.2, TASKS T7.8).

The edges follow §5.2. Any node that records an error routes to ``needs_human``. The gate's outcome
picks the next stage, and an outcome this graph does not know goes to ``needs_human``, so the
default is never a benign close. ``stages`` can replace any node, which is how a test injects a
failing stage (or, before this task, how the M1 skeleton ran with stubs for everything past
``fast_path`` -- see ``agents/stubs.py``, still used by eval ablations, TASKS T9.4).

**Implementation note (T7.8):** every node from ``field_analyst`` through ``needs_human`` is now the
real implementation (T6.4-T7.7), not the M1 stub. ``routing.py`` holds every conditional-edge
function so a test (or a future UI/eval caller) can reason about routing without importing graph
assembly. The one routing change beyond re-pointing at real nodes: ``citation_verifier`` no longer
has a single fixed edge to ``gate`` -- ``routing.route_verification`` gives it the three-way split
the diagram always specified (``ok`` -> gate, fixable and under the retry cap -> back to
``adjudicator``, otherwise -> ``needs_human``), closing the retry loop T7.4's own note left for this
task. ``build_graph`` takes an optional ``checkpointer``: omitted, it compiles exactly as before
(every existing bare ``build_graph()`` caller is unaffected); passed, it is handed straight to
``StateGraph.compile`` so ``human_review``'s ``interrupt()`` can actually pause and later resume
(ARCHITECTURE §5.4) -- ``runner.py`` is the only caller that passes one, since only a real run
needs the graph to survive a process restart.

**v2 agents (ARCHITECTURE §17.6):** ``run_config.agent_design`` picks the path after
``retrieve_kb``, at run time, so one compiled graph serves both. ``v2`` runs ``build_menu ->
proposer -> challenger -> judge (-> extra_gather -> judge) -> to_verdict`` and rejoins at
``citation_verifier``. On that path the Field Analyst's calls count against the alert's budget.

**Cascade (ARCHITECTURE §17.7):** with ``run_config.cascade``, ``fast_path`` goes straight to
``gate`` when the ML probability is outside the uncertain band, so no agent runs. That gate never
closes the alert (see ``agents/calibration_gate.py``).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph

from warden.agents.action_executor import execute
from warden.agents.adjudicator import adjudicator
from warden.agents.base import NodeBody, configured
from warden.agents.behavioral_analyst import behavioral_analyst
from warden.agents.calibration_gate import gate
from warden.agents.challenger import challenger
from warden.agents.citation_verifier import citation_verifier
from warden.agents.evidence_gatherer import gather
from warden.agents.fast_path import fast_path
from warden.agents.field_analyst import field_analyst
from warden.agents.human_review import human_review
from warden.agents.judge import decide, extra_gather, judge
from warden.agents.kb_retrieval import retrieve_kb
from warden.agents.load_case import load_case
from warden.agents.needs_human import needs_human
from warden.agents.planner import plan
from warden.agents.proposer import CallBudgetRouter, build_menu, proposer
from warden.agents.reporter import report
from warden.agents.sentinel_node import sentinel
from warden.graph.routing import (
    is_v2,
    next_or_needs_human,
    route_challenge,
    route_extra,
    route_fast_path,
    route_gate,
    route_judge,
    route_retrieved,
    route_review,
    route_verification,
)
from warden.models.state import TriageState

DEFAULT_STAGES: dict[str, NodeBody] = {
    "load_case": load_case,
    "sentinel": sentinel,
    "fast_path": fast_path,
    "field_analyst": field_analyst,
    "plan": plan,
    "gather": gather,
    "retrieve_kb": retrieve_kb,
    "behavioral_analyst": behavioral_analyst,
    "adjudicator": adjudicator,
    "build_menu": build_menu,
    "proposer": proposer,
    "challenger": challenger,
    "judge": judge,
    "extra_gather": extra_gather,
    "to_verdict": decide,
    "citation_verifier": citation_verifier,
    "gate": gate,
    "human_review": human_review,
    "execute": execute,
    "needs_human": needs_human,
    "report": report,
}
# Plain stage-to-stage order: each step goes to needs_human instead if an earlier one errored.
# citation_verifier's own outgoing edge is NOT here -- route_verification (3-way) replaces it.
LINEAR = (
    ("load_case", "sentinel"),
    ("sentinel", "fast_path"),
    ("field_analyst", "plan"),
    ("plan", "gather"),
    ("gather", "retrieve_kb"),
    ("behavioral_analyst", "adjudicator"),
    ("adjudicator", "citation_verifier"),
    ("build_menu", "proposer"),
    ("proposer", "challenger"),
    ("to_verdict", "citation_verifier"),
    ("execute", "report"),
)


def _counting_calls(body: NodeBody) -> NodeBody:
    """On the v2 path, count this stage's LLM calls into ``llm_calls``. v1 is passed through."""

    def run(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
        if not is_v2(state):
            return body(state, config)
        router = CallBudgetRouter(configured(config, "router"))
        inner: RunnableConfig = {
            **config,
            "configurable": {**config["configurable"], "router": router},
        }
        return {**body(state, inner), "llm_calls": router.calls}

    return run


def build_graph(
    stages: Mapping[str, NodeBody] | None = None,
    *,
    checkpointer: BaseCheckpointSaver[Any] | None = None,
) -> Any:
    """The compiled graph. Typed as ``Any``: LangGraph's generic signatures do not accept a
    TypedDict state with partial keys, and every node is checked by its own tests instead."""
    bodies: dict[str, Any] = {**DEFAULT_STAGES, **(stages or {})}
    bodies["field_analyst"] = _counting_calls(bodies["field_analyst"])
    builder = StateGraph(TriageState)
    for name, body in bodies.items():
        builder.add_node(name, body)

    builder.add_edge(START, "load_case")
    for source, target in LINEAR:
        builder.add_conditional_edges(source, next_or_needs_human(target), [target, "needs_human"])
    builder.add_conditional_edges(
        "fast_path", route_fast_path, ["field_analyst", "gate", "report", "needs_human"]
    )
    builder.add_conditional_edges(
        "retrieve_kb", route_retrieved, ["behavioral_analyst", "build_menu", "needs_human"]
    )
    builder.add_conditional_edges(
        "challenger", route_challenge, ["judge", "to_verdict", "needs_human"]
    )
    builder.add_conditional_edges(
        "judge", route_judge, ["extra_gather", "to_verdict", "needs_human"]
    )
    builder.add_conditional_edges(
        "extra_gather", route_extra, ["judge", "to_verdict", "needs_human"]
    )
    builder.add_conditional_edges(
        "citation_verifier", route_verification, ["gate", "adjudicator", "needs_human"]
    )
    builder.add_conditional_edges(
        "gate", route_gate, ["report", "human_review", "execute", "needs_human"]
    )
    builder.add_conditional_edges(
        "human_review", route_review, ["execute", "report", "needs_human"]
    )
    builder.add_edge("needs_human", "report")
    builder.add_edge("report", END)
    return builder.compile(checkpointer=checkpointer)
