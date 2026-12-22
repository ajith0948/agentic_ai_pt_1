"""Pure routing functions for the triage graph (ARCHITECTURE §5.2, §5.3, TASKS T7.8).

Every function here reads ``TriageState`` and returns the name of the next node. None of them
mutate state -- LangGraph conditional edges must be pure -- so the one piece of routing state that
does change (``verify_attempts``) is incremented by ``citation_verifier`` itself (T7.4), not here;
``route_verification`` only reads it.
"""

from __future__ import annotations

from collections.abc import Callable

from warden.models.state import TriageState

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


def route_fast_path(state: TriageState) -> str:
    if state.get("errors"):
        return "needs_human"
    fast = state.get("fast_path")
    taint = state.get("taint")
    # ARCHITECTURE §5.3: a tainted alert never takes the fast path. fast_path itself already
    # enforces this; this is a second, independent check at the routing layer (defense in depth).
    tainted = bool(taint and taint.findings)
    suppressed = fast is not None and fast.suppressed and not tainted
    return "report" if suppressed else "field_analyst"


def route_verification(state: TriageState) -> str:
    """citation_verifier's own three-way split (ARCHITECTURE §5.2/§5.3).

    ``ok`` -> ``gate``. Not ok but fixable and under the retry cap -> back to ``adjudicator`` with
    the structured errors already left in ``state["verification"]``. Otherwise (not ok and either
    unfixable or retries exhausted) -> ``needs_human``, matching the diagram's ``|unfixable|`` edge
    -- T7.4's own note observes that ``fixable`` is simply ``not ok`` today, so in practice this
    third branch is reached once ``verify_attempts`` hits the cap, not by a category of error that
    is unfixable on its own; the check is written against the literal rule text so it stays correct
    if that ever changes.
    """
    if state.get("errors"):
        return "needs_human"
    verification = state.get("verification")
    if verification is None:
        return "needs_human"
    if verification.ok:
        return "gate"
    if verification.fixable and state.get("verify_attempts", 0) < 2:
        return "adjudicator"
    return "needs_human"


def route_gate(state: TriageState) -> str:
    decision = state.get("gate")
    if state.get("errors") or decision is None:
        return "needs_human"
    return GATE_NEXT.get(decision.outcome, "needs_human")


def route_review(state: TriageState) -> str:
    if state.get("errors"):
        return "needs_human"
    return "execute" if state.get("approvals") else "report"
