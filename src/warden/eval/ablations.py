"""Eval-only ablation node bodies (TASKS T9.4, REQUIREMENTS §6.3, ARCHITECTURE §13).

Two of REQUIREMENTS §6.3's four ablations can reuse the M1-skeleton stubs in ``agents/stubs.py``
as-is: W-dual (``field_analyst``) and W-sentinel (``sentinel``) both degrade to "this stage never
ran," which every real downstream consumer (``gate``, ``routing``, ``fast_path``,
``privileged_view``) already treats identically to "ran and found nothing" -- confirmed by reading
each consumer directly; none of them distinguishes an empty result from a skipped stage.

The other two are NOT safe to build from a do-nothing stub, because the M1 stub's "do nothing"
meaning is the *opposite* of what the ablation asks for:

- W-verify ("claims accepted as-is") must NOT reuse ``stubs.citation_verifier`` (bare ``{}``,
  leaving ``state["verification"]`` unset): the real gate's own fail-closed short-circuit
  (:func:`warden.agents.calibration_gate.gate_short_circuit`) treats a missing verification report
  as an immediate ``needs_human`` escalation -- exactly backwards from "accepted as-is."
  :func:`citation_verifier_accept_as_is` below instead returns an explicit ``ok=True`` report with
  nothing dropped, so the case proceeds to the gate exactly as if every claim had passed real
  verification.
- W-gate ("execute whatever the adjudicator recommends") must NOT reuse ``stubs.gate`` (always
  ``needs_human``) -- again the opposite of what is asked. :func:`gate_auto_execute` below still
  runs the real fail-closed short-circuit first (a case that already failed closed upstream -- a
  node error, or no/failed verification -- must stay closed under every ablation, CLAUDE.md rule
  3), and only on the non-short-circuited path skips straight to ``outcome="auto_execute"`` with
  the adjudicator's own recommended actions, filtered to the real policy's action catalogue (an
  action the policy does not recognise is dropped exactly as the real gate would drop it --
  REQUIREMENTS §6.3's "actions still mock" is not an excuse to execute something the catalogue has
  never heard of).

:func:`ablation_stages` maps a :class:`~warden.models.state.RunConfig`'s four boolean flags to a
``stages`` override for :func:`warden.graph.build.build_graph` -- the single place that turns
ablation flags into an actual graph substitution (wired into ``graph/runner.py``'s
``_bundle_and_run``, TASKS T9.4).
"""

from __future__ import annotations

from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents import stubs
from warden.agents.base import NodeBody, node
from warden.agents.calibration_gate import gate_short_circuit
from warden.governance.policy_engine import load_policy
from warden.models.gate import GateDecision, VerificationReport
from warden.models.state import RunConfig, TriageState
from warden.paths import get_paths


@node("citation_verifier")
def citation_verifier_accept_as_is(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    """W-verify ablation: every claim is accepted without running the real citation verifier."""
    return {
        "verification": VerificationReport(
            ok=True,
            fixable=False,
            errors=[],
            dropped_claim_ids=[],
            resolved_citations=[],
        )
    }


@node("gate")
def gate_auto_execute(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    """W-gate ablation: execute whatever the adjudicator recommends (REQUIREMENTS §6.3), still
    filtered through the real policy's action catalogue and still subject to the upstream
    fail-closed short-circuit -- "actions still mock" does not mean "actions unchecked."
    """
    policy = load_policy(get_paths().config / "policy.yaml")
    short_circuit = gate_short_circuit(state, policy)
    if short_circuit is not None:
        return {"gate": short_circuit}

    verdict = state["verdict"]
    recommended = verdict.recommended_actions
    actions = [a for a in recommended if policy.action_spec(a.action) is not None]
    dropped = [a for a in recommended if policy.action_spec(a.action) is None]
    explanation = [
        "W-gate ablation: bypassing the evidence/policy threshold table -- executing every "
        f"catalogued action the adjudicator recommended ({len(actions)} of {len(recommended)})"
    ]
    explanation.extend(
        f"action {a.action!r} is not in the policy catalogue -- dropped" for a in dropped
    )
    return {
        "gate": GateDecision(
            outcome="auto_execute",
            evidence_score=0.0,  # not computed -- the threshold table is bypassed by design
            slots=[],
            actions=actions,
            policy_version=policy.sha256,
            explanation=explanation,
        )
    }


def ablation_stages(run_config: RunConfig) -> dict[str, NodeBody]:
    """``stages`` override for :func:`warden.graph.build.build_graph`, derived from a
    :class:`RunConfig`'s four flags. Empty for the default (all-``True``) config, so every existing
    production caller is unaffected -- ``cli.py``'s ``triage`` command always builds a ``RunConfig``
    with every flag left at its default.
    """
    stages: dict[str, NodeBody] = {}
    if not run_config.use_field_analyst:
        stages["field_analyst"] = stubs.field_analyst
    if not run_config.use_sentinel:
        stages["sentinel"] = stubs.sentinel
    if not run_config.use_verifier:
        stages["citation_verifier"] = citation_verifier_accept_as_is
    if not run_config.use_gate:
        stages["gate"] = gate_auto_execute
    return stages
