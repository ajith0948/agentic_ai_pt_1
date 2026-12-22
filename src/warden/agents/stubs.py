"""Stub stages for the M1 skeleton (ARCH §5.1). Each returns a fixed output and decides nothing.

A stub never reaches a benign outcome. The gate stub always answers ``needs_human``, so every M1
case stays open for a person until the real stages replace these. The stages are wired in the same
order as the real graph, so replacing a stub changes only that node.

``sentinel`` and ``field_analyst`` are also reused directly by the eval harness's W-sentinel and
W-dual ablations (TASKS T9.4, ``eval/ablations.py``): an empty ``TaintReport``/``field_analyses``
list is exactly "this stage never ran," which every real downstream consumer already degrades
gracefully on (``gate``/``routing``/``fast_path``/``field_analyst``/``privileged_view`` all treat
absent taint findings the same as none). The other two ablations (W-verify, W-gate) are NOT safe to
build from this module's stubs -- see ``eval/ablations.py``'s own docstring for why.
"""

from __future__ import annotations

from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import node
from warden.canonical import canonical_json, sha256_hex
from warden.models.gate import GateDecision
from warden.models.security import TaintReport
from warden.models.state import InvestigationPlan, TriageState

_UNDECIDED = "M1 skeleton: no adjudication yet, so the case is left open for a person"


def _open_gate(explanation: str) -> GateDecision:
    return GateDecision(
        outcome="needs_human",
        evidence_score=0.0,
        slots=[],
        actions=[],
        policy_version="m1-stub",
        explanation=[explanation],
    )


@node("sentinel")
def sentinel(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    return {"taint": TaintReport(findings=[], tainted_handles=set(), classifier_available=False)}


@node("field_analyst")
def field_analyst(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    return {"field_analyses": []}


@node("plan")
def plan(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    family = state["alert"].family
    plan_sha256 = sha256_hex(canonical_json({"family": family, "steps": []}))
    # The stub has no playbook file. This digest says so, and is never a real playbook's hash.
    no_playbook = sha256_hex(b"stub: no playbook")
    return {
        "plan": InvestigationPlan(
            family=family,
            playbook_sha256=no_playbook,
            steps=[],
            plan_sha256=plan_sha256,
        )
    }


@node("gather")
def gather(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    return {"evidence": []}


@node("retrieve_kb")
def retrieve_kb(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    return {"kb_context": []}


@node("behavioral_analyst")
def behavioral_analyst(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    return {}


@node("adjudicator")
def adjudicator(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    return {}


@node("citation_verifier")
def citation_verifier(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    return {}


@node("gate")
def gate(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    return {"gate": _open_gate(_UNDECIDED)}


@node("human_review")
def human_review(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    return {}


@node("execute")
def execute(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    return {"executed_actions": []}


@node("needs_human")
def needs_human(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    # Reached by a stage error, or by a gate that already decided needs_human. Only an error
    # changes the explanation, so a gate's own reasons are never replaced by a false one.
    if not state.get("errors"):
        return {}
    return {"gate": _open_gate("a stage failed; the errors list says which one")}
