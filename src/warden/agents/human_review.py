"""``human_review`` node: interrupt for a human decision on the gate's recommended actions
(ARCHITECTURE §5.1, §5.4, TASKS T7.6).

Calls ``langgraph.types.interrupt`` with exactly the payload §5.4 names:
``{"case_id", "actions", "gate"}``. The graph pauses here -- nothing after this call runs until a
caller resumes with ``Command(resume=<a list of Approval>)`` through the checkpointer (see
``agents/base.py``'s T7.6 note on why ``GraphBubbleUp`` must propagate through the ``@node`` wrapper
for this to actually pause rather than silently continuing).

Approvals are **not** verified here -- §5.4: "Approvals are verified (signature) inside execute, not
in the UI." This node's only job is handing the resumed value through into ``state["approvals"]``,
coercing each item to an ``Approval`` if it is not one already. A malformed resume value then fails
with an ordinary ``ValidationError``, caught by the ``@node`` wrapper like any other application
error, routing the case to ``needs_human`` -- fail closed, CLAUDE.md rule 3.
"""

from __future__ import annotations

from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.types import interrupt

from warden.agents.base import node
from warden.models.actions import Approval
from warden.models.state import TriageState


@node("human_review")
def human_review(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    gate = state["gate"]
    payload = {
        "case_id": state["case_id"],
        "actions": [action.model_dump(mode="json") for action in gate.actions],
        "gate": gate.model_dump(mode="json"),
    }
    resumed = interrupt(payload)
    approvals = [
        item if isinstance(item, Approval) else Approval.model_validate(item) for item in resumed
    ]
    return {"approvals": approvals}
