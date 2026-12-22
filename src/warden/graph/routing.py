"""Pure routing functions for the triage graph (ARCHITECTURE §5.2, §5.3, TASKS T7.8).

Every function here reads ``TriageState`` and returns the name of the next node. None of them
mutate state -- LangGraph conditional edges must be pure -- so the one piece of routing state that
does change (``verify_attempts``) is incremented by ``citation_verifier`` itself (T7.4), not here;
``route_verification`` only reads it.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Optional

from langchain_core.runnables import RunnableConfig

from warden.agents.calibration_gate import cascade_skips
from warden.models.agents_v2 import Challenge, Proposal
from warden.models.state import MAX_LLM_CALLS, TriageState

# Gate outcome -> next node (ARCHITECTURE §5.2/§7.3). Anything not listed, including
# "needs_human" itself, ends in needs_human -- an unrecognised outcome is never a benign close.
GATE_NEXT = {
    "auto_close": "report",
    "escalate": "report",
    "request_approval": "human_review",
    "auto_execute": "execute",
    "needs_human": "needs_human",
}


def next_or_needs_human(next_node: str) -> Callable[[TriageState], str]:
    """A plain stage-to-stage edge that detours to ``needs_human`` if the stage just run errored."""

    def route(state: TriageState) -> str:
        return "needs_human" if state.get("errors") else next_node

    return route


def is_v2(state: TriageState) -> bool:
    run_config = state.get("run_config")
    return run_config is not None and run_config.agent_design == "v2"


def route_retrieved(state: TriageState) -> str:
    """The two agent designs part here (ARCHITECTURE §17.6)."""
    if state.get("errors"):
        return "needs_human"
    return "build_menu" if is_v2(state) else "behavioral_analyst"


def agreed_threat(proposal: Proposal, challenge: Challenge) -> bool:
    """Both agents name the same threat verdict, so the judge is skipped. Never for benign, and
    not when the challenger's flag and its own verdict disagree."""
    return (
        challenge.agrees
        and challenge.verdict == proposal.verdict
        and proposal.verdict in ("malicious", "suspicious")
    )


def route_challenge(state: TriageState) -> str:
    if state.get("errors"):
        return "needs_human"
    return "to_verdict" if agreed_threat(state["proposal"], state["challenge"]) else "judge"


def route_judge(state: TriageState) -> str:
    """At most one extra gather round, and none once the alert's calls are used up."""
    if state.get("errors"):
        return "needs_human"
    wants_more = state["judgement"].extra_query is not None
    allowed = not state.get("extra_round") and state.get("llm_calls", 0) < MAX_LLM_CALLS
    return "extra_gather" if wants_more and allowed else "to_verdict"


def route_extra(state: TriageState) -> str:
    if state.get("errors"):
        return "needs_human"
    return "judge" if state.get("rejudge") else "to_verdict"


def _to_the_agents(state: TriageState, config: RunnableConfig | None) -> str:
    """The cascade (ARCHITECTURE §17.7): outside the uncertain band the agents are skipped and the
    gate decides. A band that cannot be checked also goes to the gate, which raises the same way,
    so the case records the error and ends at ``needs_human``."""
    run_config = state.get("run_config")
    if run_config is None or not run_config.cascade:
        return "field_analyst"
    try:
        skip = cascade_skips(state, (config or {}).get("configurable", {}))
    except Exception:
        return "gate"
    return "gate" if skip else "field_analyst"


# LangGraph passes the config only to a parameter annotated exactly like this.
def route_fast_path(state: TriageState, config: Optional[RunnableConfig] = None) -> str:  # noqa: UP045
    if state.get("errors"):
        return "needs_human"
    fast = state.get("fast_path")
    taint = state.get("taint")
    # ARCHITECTURE §5.3: a tainted alert never takes the fast path. fast_path itself already
    # enforces this; this is a second, independent check at the routing layer (defense in depth).
    tainted = bool(taint and taint.findings)
    suppressed = fast is not None and fast.suppressed and not tainted
    return "report" if suppressed else _to_the_agents(state, config)


def route_verification(state: TriageState) -> str:
    """citation_verifier's own three-way split (ARCHITECTURE §5.2/§5.3).

    ``ok`` -> ``gate``. Not ok but fixable and under the retry cap -> back to ``adjudicator`` with
    the structured errors already left in ``state["verification"]``. Otherwise (not ok and either
    unfixable or retries exhausted) -> ``needs_human``, matching the diagram's ``|unfixable|`` edge
    -- T7.4's own note observes that ``fixable`` is simply ``not ok`` today, so in practice this
    third branch is reached once ``verify_attempts`` hits the cap, not by a category of error that
    is unfixable on its own; the check is written against the literal rule text so it stays correct
    if that ever changes.

    On the v2 path there is no retry: ``to_verdict`` builds the claims in code, so there is no
    model reply to send back, and a failure goes to ``needs_human``.
    """
    if state.get("errors"):
        return "needs_human"
    verification = state.get("verification")
    if verification is None:
        return "needs_human"
    if verification.ok:
        return "gate"
    if is_v2(state):
        return "needs_human"
    if verification.fixable and state.get("verify_attempts", 0) < 2:
        return "adjudicator"
    return "needs_human"


def route_gate(state: TriageState) -> str:
    decision = state.get("gate")
    if state.get("errors") or decision is None:
        return "needs_human"
    run_config = state.get("run_config")
    skipped = run_config is not None and run_config.cascade and state.get("verification") is None
    # A decision that says why it needs a person keeps that: needs_human would overwrite it.
    if decision.outcome == "needs_human" and (decision.reason is not None or skipped):
        return "report"
    return GATE_NEXT.get(decision.outcome, "needs_human")


def route_review(state: TriageState) -> str:
    if state.get("errors"):
        return "needs_human"
    return "execute" if state.get("approvals") else "report"
