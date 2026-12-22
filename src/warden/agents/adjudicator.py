"""``adjudicator`` node: the privileged Adjudicator producing the case's ``Verdict``
(TASKS T7.3, ARCHITECTURE §5.1 node 4, §4.5, §6.4-§6.6, §7.2, §8.4, FR-AGT-06).

The second privileged node (T7.2's Behavioral Analyst is the first): same reasoning applies --
its whole input is ``privileged_view_from_state`` (T6.2), so no spotlighting boundary exists for it
(ARCHITECTURE §6.3 is for the quarantined Field Analyst only), and leak detection uses a canary
seeded by the case id (``new_canary(seed=case_id)``), exactly the determinism fix T7.2 made to
``security/canary.py`` so a privileged node's rendered prompt -- and so its cassette key -- is
stable across record and replay. Beyond the view, this node also reads ``state["assessment"]``
(T7.2's output) and the policy's action catalogue, so the model is only ever offered real action
names.

What it writes back is checked by ``security.output_guard.guard_verdict`` (T2.7, pre-existing but
unwired until this task -- the same "built test-first before the node that calls it" pattern T7.2
found for ``guard_assessment``/``canary.py``). ``guard_verdict`` takes a ``boundary`` argument for
the Field-Analyst-only spotlighting check; this node passes ``boundary=""`` (falsy, so that check
is a no-op) for the same reason ``guard_assessment`` never checks one at all. ``KnownIds.handles``
is every handle known to the case (``state["handles"]``), since -- unlike a ``BehaviorAssessment``
-- a ``Verdict``'s claims and actions can reference handles directly (``EvidenceRef.handle``,
``ActionRequest.target_handle``). ``KnownIds.action_names`` comes from ``config/policy.yaml`` via
the existing T2.6 ``governance.policy_engine.load_policy`` (previously only exercised by tests;
this is the first node to call it), not ``config/tool_policy.yaml`` (that one governs MCP tool
calls, a different catalogue from ARCHITECTURE §7.3's response-action catalogue).

``verifier_errors``: ARCHITECTURE §5.1 lists "verifier errors" among this node's reads, and §5.3's
``citation_verifier -> adjudicator`` retry edge (``verification.fixable and verify_attempts < 2``)
passes them back "as a structured list ... never as raw text". This node does not run that retry
loop -- routing on ``state["verification"]``/``verify_attempts`` is graph wiring, T7.8's job, the
same deferral as every other node built so far -- it only needs to accept a prior
``VerificationReport`` already sitting in state (from an earlier pass through T7.4's
``citation_verifier``, once that task exists) and render its ``errors`` into the retry prompt so
the model can fix the specific claim that failed. ``VerificationError`` is already a structured,
code-generated model (``models/gate.py``, T7.4's own future module) with a bounded ``detail``
field, not raw untrusted text, so rendering it directly is safe.

Graph wiring note: wired into ``graph/build.py``'s ``DEFAULT_STAGES`` as ``"adjudicator"`` (T7.8),
right after ``behavioral_analyst``, and reachable again from ``citation_verifier`` on a fixable
retry (``routing.route_verification``); ``graph/runner.py`` assembles the live ``router``.
"""

from __future__ import annotations

from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import configured, node
from warden.agents.privileged_view import privileged_view_from_state
from warden.governance.policy_engine import load_policy
from warden.llm.prompts import load_prompt, render
from warden.llm.router import LLMRouter
from warden.models.gate import VerificationReport
from warden.models.state import TriageState
from warden.models.verdict import BehaviorAssessment, Verdict
from warden.paths import get_paths
from warden.security.canary import new_canary
from warden.security.output_guard import KnownIds, constrained_verdict_schema, guard_verdict


def _verifier_errors_text(verification: VerificationReport | None) -> str:
    if verification is None or not verification.errors:
        return "(no prior verification errors)"
    lines = []
    for error in verification.errors:
        claim = f" (claim {error.claim_id})" if error.claim_id else ""
        lines.append(f"- {error.code}{claim}: {error.detail}")
    return "\n".join(lines)


def _known_ids(state: TriageState, action_names: frozenset[str]) -> KnownIds:
    return KnownIds(
        evidence_ids=frozenset(item.evidence_id for item in state.get("evidence", [])),
        handles=frozenset(state.get("handles", {})),
        chunk_ids=frozenset(chunk.chunk_id for chunk in state.get("kb_context", [])),
        action_names=action_names,
    )


@node("adjudicator")
def adjudicator(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    router: LLMRouter = configured(config, "router")
    case_id = state["case_id"]
    canary = new_canary(seed=case_id)
    view = privileged_view_from_state(state)
    assessment = state["assessment"]
    assert isinstance(assessment, BehaviorAssessment)  # set by behavioral_analyst (T7.2)

    policy = load_policy(get_paths().config / "policy.yaml")
    action_names = frozenset(spec.name for spec in policy.config.actions)

    known = _known_ids(state, action_names)
    # Explicit, salient chunk-id listing (2026-10-25 "final adjudicator reliability fix"
    # directive): the ids already appear buried inside {view}'s kb_chunks, but the live
    # reproduction that motivated this directive showed the local model writing a
    # supports_malicious claim with an empty kb_refs even though a valid chunk_id (for the exact
    # technique that claim was about) was available -- restating the closed, authoritative list
    # up front, with an explicit escape hatch for when none applies, is the prompt-construction
    # half of this fix (the schema-constraint half is `schema` below).
    kb_chunk_ids = ", ".join(sorted(known.chunk_ids)) or "(none retrieved for this case)"

    template = load_prompt(get_paths().prompts / "adjudicator.md")
    rendered = render(
        template,
        {
            "case_id": case_id,
            "canary": canary,
            "view": view.model_dump_json(),
            "assessment": assessment.model_dump_json(),
            "action_catalogue": ", ".join(sorted(action_names)),
            "verifier_errors": _verifier_errors_text(state.get("verification")),
            "kb_chunk_ids": kb_chunk_ids,
        },
    )

    def validate(raw: str) -> list[str]:
        result = guard_verdict(raw, boundary="", canary=canary, known=known)
        if isinstance(result, Verdict):
            return []
        return [f"{failure.code}: {failure.detail}" for failure in result]

    # Per-case schema (step 4 of this directive, same mechanism Task B of the prior directive
    # proved for the behavioral analyst): narrows Claim.kb_refs[].chunk_id to this case's own
    # known-valid ids, so a provider's constrained decoding cannot generate a hallucinated KB
    # citation. guard_verdict above is unchanged and still runs on every reply regardless.
    schema = constrained_verdict_schema(known)
    raw_verdict, _meta = router.structured(
        "adjudicator",
        [{"role": "user", "content": rendered}],
        schema,
        case_id=case_id,
        template_sha256=template.sha256,
        validate=validate,
    )
    assert isinstance(raw_verdict, Verdict)  # guaranteed by the schema passed above
    # Re-validated into the real, exact Verdict class -- never the per-case dynamic subclass
    # `schema` may have been (same reasoning as behavioral_analyst.py's identical fix): that
    # subclass is a fresh class object built on every call, so equality comparisons across calls
    # and LangGraph's pickle-based checkpointing both need the real class, not a dynamic one.
    verdict = (
        raw_verdict
        if type(raw_verdict) is Verdict
        else Verdict.model_validate(raw_verdict.model_dump())
    )
    return {"verdict": verdict}
