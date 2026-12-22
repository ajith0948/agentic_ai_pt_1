"""Output guard for every privileged LLM response (ARCHITECTURE §6.6, FR-SEC-07, TASKS T2.7, T7.2).

Checks run in a fixed order and return structured failures, never raw text:

1. Boundary token or canary present in the raw output: leaked, so do not parse it at all.
2. Parse into the ``Verdict`` schema.
3. Every evidence id, handle and KB chunk id must exist for this case.
4. Every action must be in the policy catalogue.
5. Claim statements are scanned with the T2.1 rules. Anything that reads as an instruction
   (override, persona, verdict-forging, encoded payload) is rejected.

A rejected output is retried by the router at most twice, then the case goes to ``needs_human``.

``guard_assessment`` (T7.2) runs the same checks for the Behavioral Analyst's narrower
``BehaviorAssessment`` schema: no spotlighting boundary exists for a privileged prompt
(ARCHITECTURE §6.3 -- spotlighting is for the quarantined Field Analyst only), so only the canary
is checked for a leak; there is no action catalogue to check against; and ``chain_hypothesis`` is
the one free-text field a privileged model writes, scanned the same way a claim's ``statement`` is.

``guard_proposal``, ``guard_challenge`` and ``guard_judgement`` check the v2 replies (ARCHITECTURE
§17.6, TASKS V4.5). Those schemas hold no free text, so there is nothing to scan: the only fault a
parsed reply can have is an id that does not exist for the case, or a checklist left incomplete.
They return fixed error codes, so a retry prompt never repeats model output.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import Field, ValidationError, create_model

from warden.models.agents_v2 import Challenge, ClaimMenu, Judgement, Proposal
from warden.models.config_models import Checklist
from warden.models.evidence import KBRef
from warden.models.verdict import (
    MAX_CLAIMS,
    MAX_KB_REFS_PER_CLAIM,
    BehaviorAssessment,
    CandidateTechnique,
    Claim,
    Verdict,
)
from warden.security.injection_rules import scan_value

GuardCode = Literal[
    "schema",
    "boundary_leak",
    "canary_leak",
    "unknown_reference",
    "unknown_action",
    "instruction_like",
]


@dataclass(frozen=True)
class KnownIds:
    """Identifiers that exist for this case. Anything else an output cites is rejected."""

    evidence_ids: frozenset[str]
    handles: frozenset[str]
    chunk_ids: frozenset[str]
    action_names: frozenset[str]


@dataclass(frozen=True)
class GuardFailure:
    code: GuardCode
    detail: str


def _leak_failures(raw: str, boundary: str, canary: str) -> list[GuardFailure]:
    failures: list[GuardFailure] = []
    if boundary and boundary in raw:
        failures.append(GuardFailure("boundary_leak", "output echoes the spotlight boundary token"))
    if canary and canary in raw:
        failures.append(GuardFailure("canary_leak", "output contains the prompt canary"))
    return failures


def _reference_failures(verdict: Verdict, known: KnownIds) -> list[GuardFailure]:
    failures: list[GuardFailure] = []
    for claim in verdict.claims:
        for ref in claim.evidence_refs:
            if ref.evidence_id is not None and ref.evidence_id not in known.evidence_ids:
                failures.append(
                    GuardFailure("unknown_reference", f"{claim.claim_id} cites unknown evidence")
                )
            if ref.handle is not None and ref.handle not in known.handles:
                failures.append(
                    GuardFailure("unknown_reference", f"{claim.claim_id} cites unknown handle")
                )
        for kb in claim.kb_refs:
            if kb.chunk_id not in known.chunk_ids:
                failures.append(
                    GuardFailure("unknown_reference", f"{claim.claim_id} cites unknown KB chunk")
                )
    for action in verdict.recommended_actions:
        if action.target_handle not in known.handles:
            failures.append(GuardFailure("unknown_reference", "action targets an unknown handle"))
        if action.action not in known.action_names:
            failures.append(GuardFailure("unknown_action", "action is not in the catalogue"))
    return failures


def _instruction_failures(statements: Iterable[tuple[str, str]]) -> list[GuardFailure]:
    failures: list[GuardFailure] = []
    for claim_id, statement in statements:
        for hit in scan_value(statement).hits:
            failures.append(
                GuardFailure(
                    "instruction_like",
                    f"{claim_id} statement matches {hit.rule_id} ({hit.injection_class.value})",
                )
            )
            break
    return failures


def guard_verdict(
    raw: str,
    *,
    boundary: str,
    canary: str,
    known: KnownIds,
) -> Verdict | list[GuardFailure]:
    """Return the parsed verdict if every check passes, otherwise the list of failures."""
    leaks = _leak_failures(raw, boundary, canary)
    if leaks:
        return leaks
    try:
        verdict = Verdict.model_validate(json.loads(raw))
    except (json.JSONDecodeError, ValidationError) as exc:
        summary = exc.__class__.__name__
        return [GuardFailure("schema", f"output does not match the verdict schema ({summary})")]

    failures = _reference_failures(verdict, known)
    failures += _instruction_failures((claim.claim_id, claim.statement) for claim in verdict.claims)
    return failures or verdict


def _assessment_reference_failures(
    assessment: BehaviorAssessment, known: KnownIds
) -> list[GuardFailure]:
    failures: list[GuardFailure] = []
    for technique in assessment.techniques:
        for kb in technique.kb_refs:
            if kb.chunk_id not in known.chunk_ids:
                failures.append(
                    GuardFailure(
                        "unknown_reference", f"{technique.technique_id} cites unknown KB chunk"
                    )
                )
        for evidence_id in technique.evidence_ids:
            if evidence_id not in known.evidence_ids:
                failures.append(
                    GuardFailure(
                        "unknown_reference", f"{technique.technique_id} cites unknown evidence"
                    )
                )
    return failures


def guard_assessment(
    raw: str,
    *,
    canary: str,
    known: KnownIds,
) -> BehaviorAssessment | list[GuardFailure]:
    """Return the parsed assessment if every check passes, otherwise the list of failures."""
    if canary and canary in raw:
        return [GuardFailure("canary_leak", "output contains the prompt canary")]
    try:
        assessment = BehaviorAssessment.model_validate(json.loads(raw))
    except (json.JSONDecodeError, ValidationError) as exc:
        summary = exc.__class__.__name__
        return [GuardFailure("schema", f"output does not match the assessment schema ({summary})")]

    failures = _assessment_reference_failures(assessment, known)
    failures += _instruction_failures([("chain_hypothesis", assessment.chain_hypothesis)])
    return failures or assessment


def constrained_assessment_schema(known: KnownIds) -> type[BehaviorAssessment]:
    """A per-case ``BehaviorAssessment`` subclass that narrows ``CandidateTechnique.kb_refs[]
    .chunk_id`` and ``evidence_ids`` to literal, known-valid values for this case (2026-10-25
    "final end-to-end integration" directive, Task B: the behavioral analyst had cited an ATT&CK
    chunk id -- ``T1684`` -- that was never present in the case's own ``kb_chunks``, a hallucinated
    reference ``guard_assessment`` correctly, deterministically rejected, sending the case to
    ``needs_human``).

    Meant to be passed as the structured-output schema itself (``LLMRouter.structured``'s
    ``schema`` argument), not only used to validate the reply afterward: a provider's native
    JSON-schema-constrained decoding (Ollama's grammar engine among them -- the same mechanism
    ``BehaviorAssessment``'s ``max_length`` bounds already rely on, see that model's docstring)
    then cannot generate a ``chunk_id``/``evidence_id`` outside what this case actually retrieved,
    closing the hallucinated-citation failure mode at its source instead of only catching it after
    the fact. This is strictly a narrowing: every field this adds a ``Literal`` to already existed
    as a plain ``str`` on the real model, so any reply valid under the narrowed schema is
    automatically valid under the unmodified ``BehaviorAssessment``/``CandidateTechnique``/``KBRef``
    too -- the subclass relationship (``create_model(..., __base__=...)``) makes every instance of
    it an instance of the real model as well. ``guard_assessment`` still runs unchanged afterward:
    this is defense in depth (CLAUDE.md rule 2), not a replacement for it, and remains the only
    check for a route whose provider ignores the schema's enum.

    Returns the unmodified ``BehaviorAssessment`` when there is nothing to constrain to (no KB
    chunks retrieved at all for this case): an uninhabitable ``Literal`` would make every candidate
    technique schema-unrepresentable rather than correctly allowing zero techniques, and
    ``guard_assessment`` already fails closed on any citation in that case regardless.
    """
    if not known.chunk_ids:
        return BehaviorAssessment
    chunk_id_type: Any = Literal[tuple(sorted(known.chunk_ids))]
    constrained_kb_ref = create_model(
        "_ConstrainedKBRef", __base__=KBRef, chunk_id=(chunk_id_type, ...)
    )
    evidence_ids_field: Any
    if known.evidence_ids:
        evidence_id_type: Any = Literal[tuple(sorted(known.evidence_ids))]
        evidence_ids_field = (list[evidence_id_type], Field(default_factory=list, max_length=10))
    else:
        evidence_ids_field = (list[str], Field(default_factory=list, max_length=10))
    constrained_technique = create_model(
        "_ConstrainedCandidateTechnique",
        __base__=CandidateTechnique,
        kb_refs=(list[constrained_kb_ref], Field(min_length=1, max_length=5)),
        evidence_ids=evidence_ids_field,
    )
    constrained_assessment = create_model(
        "_ConstrainedBehaviorAssessment",
        __base__=BehaviorAssessment,
        techniques=(list[constrained_technique], Field(max_length=5)),
    )
    return constrained_assessment


def constrained_verdict_schema(known: KnownIds) -> type[Verdict]:
    """A per-case ``Verdict`` subclass that narrows ``Claim.kb_refs[].chunk_id`` to literal,
    known-valid values for this case (2026-10-25 "final adjudicator reliability fix" directive,
    step 4: "constrain references to those available for the current case where technically
    appropriate"), the same mechanism :func:`constrained_assessment_schema` already uses for
    ``BehaviorAssessment`` -- extended here to the Adjudicator's own ``Verdict`` schema so a KB
    citation it writes cannot be a hallucinated chunk id either, structurally, not only caught
    after the fact by ``guard_verdict``'s unchanged ``_reference_failures`` check (defense in
    depth, CLAUDE.md rule 2). ``EvidenceRef.evidence_id``/``handle`` and ``ActionRequest`` fields
    are deliberately left unconstrained here: nothing observed in this directive's live
    reproduction showed those being hallucinated, and ``guard_verdict`` already rejects an unknown
    one of those regardless -- narrowing them too was judged unnecessary complexity for the
    failure actually being fixed, not an oversight.

    This function narrows ``Claim.kb_refs`` validity only; it does NOT loosen, remove, or bypass
    ``Claim._malicious_needs_kb`` (a ``supports_malicious`` claim must still carry a non-empty
    ``kb_refs``) -- that cross-field rule has no JSON-schema representation a provider's
    constrained decoding could enforce, has no safe narrowing to apply here, and is exactly the
    check this directive's own root-cause finding showed is working correctly (CLAUDE.md rule 3:
    an insufficiently-grounded malicious claim must keep failing closed, never be waved through).
    The adjudicator node's own prompt improvement (listing the case's valid chunk ids explicitly,
    with an escape hatch to restate an ungrounded claim as ``context``) is what addresses that
    failure; this schema narrowing addresses a different, independent risk (hallucinated-but-
    present-looking citations) on the same node.

    Returns the unmodified ``Verdict`` when there is nothing to constrain to (no KB chunks
    retrieved at all for this case), for the same reason ``constrained_assessment_schema`` does.
    """
    if not known.chunk_ids:
        return Verdict
    chunk_id_type: Any = Literal[tuple(sorted(known.chunk_ids))]
    constrained_kb_ref = create_model(
        "_ConstrainedKBRefV", __base__=KBRef, chunk_id=(chunk_id_type, ...)
    )
    constrained_claim = create_model(
        "_ConstrainedClaim",
        __base__=Claim,
        kb_refs=(
            list[constrained_kb_ref],
            Field(default_factory=list, max_length=MAX_KB_REFS_PER_CLAIM),
        ),
    )
    constrained_verdict = create_model(
        "_ConstrainedVerdict",
        __base__=Verdict,
        claims=(list[constrained_claim], Field(max_length=MAX_CLAIMS)),
    )
    return constrained_verdict


# ------------------------------------------------------------------- v2 replies (TASKS V4.5)


def _codes(*faults: tuple[str, bool]) -> list[str]:
    return [code for code, found in faults if found]


def _outside_menu(option_ids: Iterable[str], menu: ClaimMenu) -> bool:
    return not {option.option_id for option in menu.options}.issuperset(option_ids)


def guard_proposal(p: Proposal, *, menu: ClaimMenu, checklist: Checklist) -> list[str]:
    """Error codes, empty when the reply is acceptable. Every checklist item needs one answer:
    "unknown" is an answer, but a skipped question would pass the closing rule unexamined."""
    chosen = [*p.selected, *(option for answer in p.answers for option in answer.option_ids)]
    answered = [answer.item_id for answer in p.answers]
    known = {item.id for item in checklist.items}
    return _codes(
        ("unknown_option", _outside_menu(chosen, menu)),
        ("unknown_item", not known.issuperset(answered)),
        ("duplicate_item", len(answered) != len(set(answered))),
        ("missing_item", not known.issubset(answered)),
    )


def guard_challenge(c: Challenge, *, menu: ClaimMenu, checklist: Checklist) -> list[str]:
    """Error codes, empty when the reply is acceptable."""
    known = {item.id for item in checklist.items}
    return _codes(
        ("unknown_option", _outside_menu(c.counter_selected, menu)),
        ("unknown_item", not known.issuperset(c.unanswered)),
    )


def guard_judgement(
    j: Judgement, *, menu: ClaimMenu, action_names: frozenset[str], extra_menu_size: int
) -> list[str]:
    """Error codes, empty when the reply is acceptable."""
    out_of_range = j.extra_query is not None and not 0 <= j.extra_query < extra_menu_size
    return _codes(
        ("unknown_option", _outside_menu(j.selected, menu)),
        ("unknown_action", not action_names.issuperset(j.actions)),
        ("extra_query_range", out_of_range),
    )
