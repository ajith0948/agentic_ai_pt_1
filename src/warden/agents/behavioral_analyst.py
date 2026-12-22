"""``behavioral_analyst`` node: the privileged Behavioral Analyst over the case's ``PrivilegedView``
(TASKS T7.2, ARCHITECTURE §5.1 node 3, §6.2, §6.4, §6.5, §6.6, FR-AGT-05).

The second LLM-calling node, and the first *privileged* one (T6.4's Field Analyst is quarantined).
Unlike the Field Analyst, this node sees no raw untrusted text and needs no spotlighting envelope
(ARCHITECTURE §6.3 -- spotlighting is for the quarantined Field Analyst only): its whole input is
``privileged_view_from_state`` (T6.2), already reduced to handles, safe projections, enums and
structured evidence/KB chunks. What it writes back is checked by ``security.output_guard
.guard_assessment`` (new with this task): a canary embedded in the prompt, seeded by the case id the
same way ``Spotlighter.for_run`` seeds its boundary (so the rendered prompt -- and its cassette key
-- is stable across record and replay), must not leak, and
every KB chunk id / evidence id the response cites and the one free-text field it writes
(``chain_hypothesis``) are checked the same way ARCHITECTURE §6.6 checks a claim's ``statement``.
Rejection retries through the router (``validate=``), same mechanism T6.4 already uses.

``extra_queries`` are this node's only way to affect control flow (ARCHITECTURE §6.5's dual-LLM
boundary table), and code -- never the model's own claim -- decides whether one actually runs: a
query naming a tool outside the plan's own ``extra_query_menu``, or a tool this code has no fixed,
code-supplied literal arguments for (``_EXTRA_QUERY_DEFAULTS``), is dropped and logged, never
executed. A kept query's arguments are the model's handles plus those code-supplied literals, with
``case_id`` applied last so nothing the model wrote can ever override it. ``tool_policy.yaml`` gives
this node no allowlist entry of its own on purpose ("the code runs tools from a fixed plan"), so an
extra query runs under node ``"gather"`` -- exactly the identity ``_check_steps`` already requires
``extra_query_menu`` tools to be allowlisted for. Its result becomes an ``EvidenceItem`` the same
way a planned step's does (T6.5's ``evidence_gatherer.evidence_for``, reused rather than
duplicated), appended to the case's evidence; a refusal still means ``needs_human``, for the same
reason ``gather`` itself returns a ``NodeError`` rather than raising (T6.5).

Graph wiring note: wired into ``graph/build.py``'s ``DEFAULT_STAGES`` as ``"behavioral_analyst"``
(T7.8), right after ``retrieve_kb``; ``graph/runner.py`` assembles the live ``router``/``broker``
this node needs.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import configured, node
from warden.agents.evidence_gatherer import evidence_for, ioc_index
from warden.agents.privileged_view import privileged_view_from_state
from warden.llm.prompts import load_prompt, render
from warden.llm.router import LLMRouter
from warden.models.events import FieldValue
from warden.models.evidence import EvidenceItem
from warden.models.field_analysis import ExtractedIOC
from warden.models.state import NodeError, PlannedStep, StepOutcome, TriageState
from warden.models.verdict import BehaviorAssessment, ExtraQuery
from warden.observability import get_logger
from warden.paths import get_paths
from warden.security.canary import new_canary
from warden.security.output_guard import KnownIds, constrained_assessment_schema, guard_assessment
from warden.tools.broker import ToolBroker
from warden.tools.validation import ToolCallRefused

_log = get_logger(__name__)

# The code-supplied literal arguments for a tool this node may run as an extra query. A model may
# only ever contribute handles (FR-AGT-04); a tool with no entry here is never executed, however it
# got onto a playbook's `extra_query_menu` -- this is the closed set every shipped playbook uses.
_EXTRA_QUERY_DEFAULTS: dict[str, dict[str, int]] = {
    "siem.search_events": {"window_minutes": 15},
    "siem.logon_history": {"window_minutes": 30},
}


def _known_ids(state: TriageState) -> KnownIds:
    return KnownIds(
        evidence_ids=frozenset(item.evidence_id for item in state.get("evidence", [])),
        handles=frozenset(),
        chunk_ids=frozenset(chunk.chunk_id for chunk in state.get("kb_context", [])),
        action_names=frozenset(),
    )


def _run_extra_query(
    index: int,
    query: ExtraQuery,
    *,
    broker: ToolBroker,
    case_id: str,
    handles: Mapping[str, FieldValue],
    iocs_by_value: Mapping[str, ExtractedIOC],
) -> EvidenceItem:
    defaults = _EXTRA_QUERY_DEFAULTS[query.tool]
    args: dict[str, str | int] = {**defaults, **query.args, "case_id": case_id}
    step = PlannedStep(tool=query.tool, args=args)
    try:
        result = broker.call("gather", query.tool, args)
    except ToolCallRefused as refused:
        outcome = StepOutcome(
            index=index, tool=query.tool, status="refused", refusal=refused.reason.value
        )
    else:
        outcome = StepOutcome(index=index, tool=query.tool, status="ok", result=result)
    return evidence_for(index, outcome, step, handles, iocs_by_value)


def _extra_evidence(
    state: TriageState, assessment: BehaviorAssessment, *, broker: ToolBroker
) -> tuple[list[EvidenceItem], bool]:
    menu = set(state["plan"].extra_query_menu)
    case_id = state["case_id"]
    handles: Mapping[str, FieldValue] = state.get("handles", {})
    iocs_by_value = ioc_index(state)
    base_index = len(state.get("evidence", []))
    items: list[EvidenceItem] = []
    refused = False
    for offset, query in enumerate(assessment.extra_queries):
        if query.tool not in menu or query.tool not in _EXTRA_QUERY_DEFAULTS:
            _log.warning("extra_query_dropped", case_id=case_id, tool=query.tool)
            continue
        item = _run_extra_query(
            base_index + offset,
            query,
            broker=broker,
            case_id=case_id,
            handles=handles,
            iocs_by_value=iocs_by_value,
        )
        items.append(item)
        refused = refused or item.kind == "unavailable"
    return items, refused


@node("behavioral_analyst")
def behavioral_analyst(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    router: LLMRouter = configured(config, "router")
    broker: ToolBroker = configured(config, "broker")
    case_id = state["case_id"]
    canary = new_canary(seed=case_id)
    view = privileged_view_from_state(state)
    template = load_prompt(get_paths().prompts / "behavioral_analyst.md")
    menu = ", ".join(state["plan"].extra_query_menu) or "(none offered for this case)"
    rendered = render(
        template,
        {
            "case_id": case_id,
            "canary": canary,
            "view": view.model_dump_json(),
            "extra_query_menu": menu,
        },
    )
    known = _known_ids(state)

    def validate(raw: str) -> list[str]:
        result = guard_assessment(raw, canary=canary, known=known)
        if isinstance(result, BehaviorAssessment):
            return []
        return [f"{failure.code}: {failure.detail}" for failure in result]

    # Per-case schema (2026-10-25 "final end-to-end integration" directive, Task B): narrows
    # CandidateTechnique.kb_refs[].chunk_id/evidence_ids to this case's own known-valid ids, so a
    # provider's constrained decoding cannot generate a hallucinated citation in the first place.
    # guard_assessment above is unchanged and still runs on every reply regardless.
    schema = constrained_assessment_schema(known)
    raw_assessment, _meta = router.structured(
        "behavioral_analyst",
        [{"role": "user", "content": rendered}],
        schema,
        case_id=case_id,
        template_sha256=template.sha256,
        validate=validate,
    )
    assert isinstance(raw_assessment, BehaviorAssessment)  # guaranteed by the schema passed above
    # Re-validated into the real, exact BehaviorAssessment class -- never the per-case dynamic
    # subclass `schema` may have been (Task B): that subclass is a fresh class object built on
    # every call, so two structurally-identical replies from separate calls compare unequal
    # (pydantic's default __eq__ also checks `type(self) is type(other)`), and the class itself,
    # not being a real module-level attribute `create_model` can point back to, cannot survive
    # LangGraph's pickle-based checkpointing. The data was already validated against the narrowed
    # schema above; re-validating against the unconstrained real model only re-confirms the same
    # (already proven stricter) data, it never loosens anything.
    assessment = (
        raw_assessment
        if type(raw_assessment) is BehaviorAssessment
        else BehaviorAssessment.model_validate(raw_assessment.model_dump())
    )

    extra_evidence, any_refused = _extra_evidence(state, assessment, broker=broker)
    update: dict[str, Any] = {"assessment": assessment, "evidence": extra_evidence}
    if any_refused:
        update["errors"] = [
            NodeError(
                node="behavioral_analyst",
                error_type="ToolCallRefused",
                message="an extra query requested by the behavioral analyst was refused",
            )
        ]
    return update
