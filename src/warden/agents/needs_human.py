"""``needs_human`` node: the terminal ``GateDecision`` for an errored or unfixable case
(ARCHITECTURE §5.1, §5.2, TASKS T7.6).

Reached two ways (§5.2): the shared ``route_on_error`` edge from any node that appended a
``NodeError`` to ``state["errors"]``, and ``citation_verifier -->|unfixable|`` -- the one path that
never reaches ``gate`` at all, so ``state["gate"]`` may not exist yet. Either way this node's job is
the same: leave the case with a ``GateDecision(outcome="needs_human", ...)`` that ``report`` can
read unconditionally, **always** overwriting whatever ``gate`` held before -- a stale
``auto_execute``/``request_approval`` decision from before a later node (``human_review``,
``execute``) errored must never survive into the report.
"""

from __future__ import annotations

from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import node
from warden.governance.policy_engine import load_policy
from warden.models.gate import GateDecision
from warden.models.state import TriageState
from warden.paths import get_paths


def _reason(state: TriageState) -> str:
    errors = state.get("errors", [])
    if errors:
        kinds = sorted({error.error_type for error in errors})
        return f"a prior node reported an error: {', '.join(kinds)}"
    verification = state.get("verification")
    if verification is not None and not verification.ok:
        return "citation verification could not be fixed within the retry budget"
    return "needs human review"


@node("needs_human")
def needs_human(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    policy = load_policy(get_paths().config / "policy.yaml")
    decision = GateDecision(
        outcome="needs_human",
        evidence_score=0.0,
        slots=[],
        actions=[],
        policy_version=policy.sha256,
        explanation=[_reason(state)],
    )
    return {"gate": decision}
