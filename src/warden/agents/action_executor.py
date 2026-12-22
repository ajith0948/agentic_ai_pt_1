"""``execute`` node: run the gate's actions through the response tools, verifying every tier >= 1
action's approval before calling the Tool Broker (ARCHITECTURE §5.1, §5.4, §10.2, §11.2,
TASKS T7.6).

Reached directly from ``gate`` (the ``auto_execute`` outcome -- every action already guaranteed
tier 0 by ``calibration_gate.decide``'s own row 6, so no approval is ever needed on that path) or
from ``human_review`` after a resume (the ``request_approval`` outcome). Either way this node reads
whatever ``gate.actions`` and ``state.get("approvals", [])`` it finds; it never re-derives actions
from the verdict itself, since ``gate`` has already filtered them through the policy catalogue.

Three checks run here, before a tier >= 1 action ever reaches the broker (TASKS T7.6: "executor
verifies signatures + nonce + verdict hash"):

1. **Verdict hash.** The one check nothing else in the codebase can perform: the mock response
   tools (T5.6) have no notion of a verdict at all, so only this node can confirm a signed approval
   was actually granted against *this* case's current ``state["verdict"]``, not a stale one from an
   earlier pass through ``adjudicator`` (the ``citation_verifier`` retry loop, §5.3, can re-run it).
2. **Signature.** ``governance.approvals.verify_signature`` -- pure, no nonce store touched.
3. **Nonce.** ``NonceStore.seen`` -- a non-consuming peek, so a stale/forged nonce is refused here
   without wasting a broker round trip, while leaving the nonce free for the authoritative check.

These three never *consume* the nonce. Consumption happens exactly once, inside
``tools.response_tools``'s own ``_authorize`` (called through the broker), which re-checks the
signature and the nonce again from scratch -- genuine defence in depth, not a second copy of the
same mutable state, since this node's own checks are read-only. This is why a signed ``deny`` is
still forwarded to the broker rather than refused here: ARCHITECTURE §10.2 says its nonce must be
consumed too ("a denial is as much a one-time human decision as an approval"), and only the tool
itself can do that.

An action already outside the policy catalogue (which ``calibration_gate.decide`` should have
already filtered out of ``gate.actions``) is refused here too -- the same defence-in-depth posture
``needs_human``/``calibration_gate`` both already use for an invariant a later stage is expected to
guarantee.
"""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from langchain_core.runnables import RunnableConfig

from warden.agents.base import configured, node
from warden.canonical import canonical_json
from warden.governance.approvals import (
    NonceStore,
    load_public_keys,
    resolved_target,
    verdict_sha256,
    verify_signature,
)
from warden.governance.policy_engine import LoadedPolicy, load_policy
from warden.models.actions import ActionResult, Approval
from warden.models.state import TriageState
from warden.models.verdict import ActionRequest
from warden.paths import get_paths
from warden.tools.broker import ToolBroker
from warden.tools.validation import ToolCallRefused


def _matching_approval(
    approvals: list[Approval], *, case_id: str, action: ActionRequest, target: str
) -> Approval | None:
    wanted = (case_id, action.action, target)
    return next(
        (a for a in approvals if (a.case_id, a.action, a.target) == wanted),
        None,
    )


def _refused(action: ActionRequest, target: str, detail: str) -> ActionResult:
    return ActionResult(action=action.action, target=target, status="refused", detail=detail)


def _execute_one(
    action: ActionRequest,
    *,
    state: TriageState,
    broker: ToolBroker,
    case_id: str,
    policy: LoadedPolicy,
    verdict_hash: str,
    approvals: list[Approval],
    public_keys: dict[str, Ed25519PublicKey],
    nonces: NonceStore,
) -> ActionResult:
    target = resolved_target(action, state)
    spec = policy.action_spec(action.action)
    if spec is None:
        return _refused(action, target, "not_in_policy_catalogue")
    arguments: dict[str, object] = {"case_id": case_id, "target": action.target_handle}
    if spec.tier > 0:
        approval = _matching_approval(approvals, case_id=case_id, action=action, target=target)
        if approval is None:
            return _refused(action, target, "no_matching_approval")
        if approval.verdict_sha256 != verdict_hash:
            return _refused(action, target, "verdict_hash_mismatch")
        if not verify_signature(approval, public_keys=public_keys):
            return _refused(action, target, "bad_signature")
        if nonces.seen(approval.nonce):
            return _refused(action, target, "replayed_nonce")
        arguments["approval"] = canonical_json(approval.model_dump(mode="json")).decode("utf-8")
    try:
        result = broker.call("execute", f"response.{action.action}", arguments)
    except ToolCallRefused as refused:
        return _refused(action, target, refused.reason.value)
    # guaranteed by broker.RESULT_MODELS for every response.* tool
    assert isinstance(result, ActionResult)
    return result


@node("execute")
def execute(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    broker: ToolBroker = configured(config, "broker")
    policy = load_policy(get_paths().config / "policy.yaml")
    public_keys = load_public_keys(get_paths().config / "approvers")
    nonces = NonceStore(get_paths().approval_nonces_db)
    gate = state["gate"]
    verdict_hash = verdict_sha256(state["verdict"])
    approvals = state.get("approvals", [])
    results = [
        _execute_one(
            action,
            state=state,
            broker=broker,
            case_id=state["case_id"],
            policy=policy,
            verdict_hash=verdict_hash,
            approvals=approvals,
            public_keys=public_keys,
            nonces=nonces,
        )
        for action in gate.actions
    ]
    return {"executed_actions": results}
