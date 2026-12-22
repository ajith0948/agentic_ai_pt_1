"""``citation_verifier`` node: deterministic, code-only verification of the Adjudicator's
``Verdict`` (TASKS T7.4 🛡, ARCHITECTURE §5.1 node 4, §7.2, FR-AGT-07, FR-AGT-08).

Security-critical and test-first (CLAUDE.md rules 2 and 7): no LLM call happens here. Every claim
in the verdict is checked against the case's own trustworthy state -- never against the LLM's own
say-so -- and a claim that fails any check is **dropped**, not the whole verdict, mirroring
ARCHITECTURE §7.1's "integrity" slot (``1 - dropped_claims / total_claims``): a verdict with some
dropped claims can still be ``ok`` if what survives still satisfies the verdict-level rules below.

Per-claim checks (ARCHITECTURE §7.2 steps 1-6; step 7, the T2-only-evidence *warning*, is scoring
input for T7.5's E_d, not an error this module raises):

1. **Evidence resolution** -- an ``EvidenceRef`` with ``evidence_id`` resolves against
   ``state["evidence"]``; one with ``handle`` resolves against a field in ``state["events"]``.
   Unresolved -> ``E_REF_UNKNOWN``.
2. **Byte anchoring** -- for a resolved handle ref: its field must have a byte ``span``, and
   ``event.raw[span[0]:span[1]]`` decoded must equal the field's own ``value``. No span, or a
   mismatch, -> ``E_SPAN_MISMATCH``. (Only handle refs anchor to raw bytes; an evidence_id ref's
   ``EvidenceItem.summary`` is already code-built, not raw text, so there is nothing to anchor.)
3. **Content consistency** -- every ``claim.iocs`` entry must appear in a referenced field's value
   or a referenced evidence item's summary (-> ``E_IOC_UNSUPPORTED``); every ``claim.behaviors`` tag
   must appear in a referenced field's own ``FieldAnalysis.behaviors``, or be a "rule hit" -- a
   technique ``config/behavior_technique_map.yaml`` maps that tag to is also one of the alert's own
   Sigma ATT&CK tags (-> ``E_BEHAVIOR_UNSUPPORTED``).
4. **KB validity** -- a ``KBRef``'s ``chunk_id`` must resolve in ``state["kb_context"]`` to a chunk
   whose own ``source``/``ref_id`` match the ref and that is not ``deprecated`` -> ``E_KB_INVALID``.
5. **KB relevance (anti-hallucination)** -- that chunk's ``ref_id`` must also be grounded for *this*
   case: either the alert's own Sigma ATT&CK tags name it, or the behaviour map names it for one of
   *this claim's* behaviours -> ``E_KB_UNSUPPORTED``. ARCHITECTURE §7.2 step 5 also allows "in the
   retriever's top-10 for the claim's evidence query"; that third path is not implemented here --
   ``kb_context`` is the case's merged top-k pool across every query, with no per-chunk record of
   *which* query surfaced it, so re-deriving a claim-specific top-10 would mean either a new
   provenance field on ``KBChunk``/``kb_context`` or a live re-query, and this task owns neither
   (documented as a gap, not silently skipped).
6. **Stance rule** -- a ``supports_malicious`` claim needing >= 1 KB ref is already enforced by
   ``Claim``'s own validator (``models/verdict.py``), so it can never reach this module unsatisfied.
   A ``supports_benign`` claim must satisfy R3 (§6.1): >= 1 referenced evidence item or field with
   ``tier == T0``, or evidence ``kind`` in ``{asset, ti_ip, ti_hash, ti_domain, prior_alerts}`` --
   a T2-only benign claim is always rejected -> ``E_STANCE``.

Verdict-level checks use ``E_OUTPUT_SCHEMA`` -- the one error code §7.2's seven-item per-claim list
never names, reserved by elimination for "the verdict's own claimed outcome is not actually
supported by what survived verification" rather than JSON-schema validity (which the LLM router
already guaranteed before this node ever runs): ``malicious`` needs >= 1 verified
``supports_malicious`` claim; ``benign`` needs >= 1 verified ``supports_benign`` claim and zero
verified malicious claims carrying a behaviour that names a real technique (every ``BehaviorTag``
except ``none``/``benign_admin_pattern``, the same two ``config/behavior_technique_map.yaml`` maps
to no technique on purpose); every ``recommended_actions[*].rationale_claim_ids`` entry must name a
claim that survived verification.

``fixable`` is simply ``not ok``: nothing this module checks is categorically unfixable by a revised
``Verdict`` (every failure is "the model cited something it should not have"), so it always offers a
retry. The actual backstop against an infinite loop is ARCHITECTURE §5.3's ``verify_attempts < 2``
cap, enforced by the graph router (T7.8) -- not invented here as a second, uncoordinated cap.

Graph wiring note: wired into ``graph/build.py``'s ``DEFAULT_STAGES`` as ``"citation_verifier"``
(T7.8). Its own outgoing edge is the three-way ``routing.route_verification`` -- ``ok`` -> ``gate``,
fixable and under the retry cap -> back to ``adjudicator``, otherwise -> ``needs_human`` -- closing
the retry loop this module's own note above used to leave for a future task.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import node
from warden.agents.kb_retrieval import rule_tag_queries
from warden.kb.retriever import load_behavior_map
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.evidence import EvidenceItem, KBChunk
from warden.models.field_analysis import BehaviorTag
from warden.models.gate import ResolvedCitation, VerificationError, VerificationReport
from warden.models.state import TriageState
from warden.models.verdict import ActionRequest, Claim, Verdict
from warden.paths import get_paths

_TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
_BENIGN_EVIDENCE_KINDS = frozenset({"asset", "ti_ip", "ti_hash", "ti_domain", "prior_alerts"})
# Every BehaviorTag that names a real technique (config/behavior_technique_map.yaml's two
# empty-mapping tags -- "benign admin activity and 'none', on purpose" -- are excluded).
_HIGH_RISK_BEHAVIORS = frozenset(BehaviorTag) - {BehaviorTag.NONE, BehaviorTag.BENIGN_ADMIN_PATTERN}


def _field_by_handle(
    events: Sequence[NormalizedEvent], handle: str
) -> tuple[NormalizedEvent, FieldValue] | None:
    for event in events:
        for field in event.fields.values():
            if field.handle == handle:
                return event, field
    return None


def _evidence_by_id(evidence: Sequence[EvidenceItem], evidence_id: str) -> EvidenceItem | None:
    return next((item for item in evidence if item.evidence_id == evidence_id), None)


def _resolve_refs(
    claim: Claim, *, events: Sequence[NormalizedEvent], evidence: Sequence[EvidenceItem]
) -> tuple[list[FieldValue], list[EvidenceItem], list[VerificationError], list[ResolvedCitation]]:
    fields: list[FieldValue] = []
    items: list[EvidenceItem] = []
    errors: list[VerificationError] = []
    citations: list[ResolvedCitation] = []
    for ref in claim.evidence_refs:
        if ref.evidence_id is not None:
            item = _evidence_by_id(evidence, ref.evidence_id)
            if item is None:
                errors.append(
                    VerificationError(
                        code="E_REF_UNKNOWN",
                        claim_id=claim.claim_id,
                        detail=f"unknown evidence id {ref.evidence_id!r}",
                    )
                )
            else:
                items.append(item)
            continue
        assert ref.handle is not None  # EvidenceRef requires exactly one of the two
        found = _field_by_handle(events, ref.handle)
        if found is None:
            errors.append(
                VerificationError(
                    code="E_REF_UNKNOWN",
                    claim_id=claim.claim_id,
                    detail=f"unknown handle {ref.handle!r}",
                )
            )
            continue
        event, field = found
        fields.append(field)
        if field.span is None:
            errors.append(
                VerificationError(
                    code="E_SPAN_MISMATCH",
                    claim_id=claim.claim_id,
                    detail=f"{field.handle} has no byte span to anchor",
                )
            )
            continue
        start, end = field.span
        sliced = event.raw[start:end]
        if sliced.decode("utf-8", errors="replace") != field.value:
            errors.append(
                VerificationError(
                    code="E_SPAN_MISMATCH",
                    claim_id=claim.claim_id,
                    detail=f"{field.handle}'s span does not match its recorded value",
                )
            )
            continue
        citations.append(
            ResolvedCitation(
                claim_id=claim.claim_id,
                event_id=event.event_id,
                path=field.path,
                span=field.span,
                raw_sha256=hashlib.sha256(sliced).hexdigest(),
            )
        )
    return fields, items, errors, citations


def _ioc_errors(
    claim: Claim, *, fields: Sequence[FieldValue], items: Sequence[EvidenceItem]
) -> list[VerificationError]:
    values = [field.value for field in fields]
    summaries = [json.dumps(item.summary, sort_keys=True, default=str) for item in items]
    errors = []
    for ioc in claim.iocs:
        if not any(ioc in value for value in values) and not any(ioc in s for s in summaries):
            detail = f"ioc {ioc!r} not found in any referenced field or evidence"
            if _TECHNIQUE_ID.fullmatch(ioc.strip().upper()):
                # Seen with the local model (2026-10-25): an ATT&CK id written into `iocs`. Still
                # an unsupported ioc -- nothing about the check is loosened -- but the retry is
                # told, in a fixed code-generated sentence, where a technique id belongs.
                detail += "; a technique id is not an indicator -- cite it in kb_refs, not iocs"
            errors.append(
                VerificationError(
                    code="E_IOC_UNSUPPORTED", claim_id=claim.claim_id, detail=detail[:200]
                )
            )
    return errors


def _behavior_errors(
    claim: Claim,
    *,
    fields: Sequence[FieldValue],
    state: TriageState,
    rule_hit_behaviors: frozenset[BehaviorTag],
) -> list[VerificationError]:
    analyses_by_handle = {a.handle: a for a in state.get("field_analyses", [])}
    field_tags: set[BehaviorTag] = set()
    for field in fields:
        analysis = analyses_by_handle.get(field.handle)
        if analysis is not None:
            field_tags.update(analysis.behaviors)
    errors = []
    for tag in claim.behaviors:
        if tag not in field_tags and tag not in rule_hit_behaviors:
            errors.append(
                VerificationError(
                    code="E_BEHAVIOR_UNSUPPORTED",
                    claim_id=claim.claim_id,
                    detail=f"behavior {tag.value} is not supported by a referenced field's "
                    "analysis or a rule hit",
                )
            )
    return errors


def _kb_errors(
    claim: Claim,
    *,
    kb_chunks_by_id: dict[str, KBChunk],
    rule_technique_ids: frozenset[str],
    claim_technique_ids: frozenset[str],
) -> tuple[list[VerificationError], list[ResolvedCitation]]:
    errors: list[VerificationError] = []
    citations: list[ResolvedCitation] = []
    for kb_ref in claim.kb_refs:
        chunk = kb_chunks_by_id.get(kb_ref.chunk_id)
        if (
            chunk is None
            or chunk.source != kb_ref.source
            or chunk.ref_id != kb_ref.ref_id
            or chunk.deprecated
        ):
            errors.append(
                VerificationError(
                    code="E_KB_INVALID",
                    claim_id=claim.claim_id,
                    detail=f"kb ref {kb_ref.chunk_id!r} is not an active "
                    f"{kb_ref.source}:{kb_ref.ref_id} chunk for this case",
                )
            )
            continue
        ref_id = kb_ref.ref_id.upper()
        if ref_id not in rule_technique_ids and ref_id not in claim_technique_ids:
            # Valid alternatives named inline (2026-10-25 "final productization" directive, item
            # 5): the adjudicator's retry (the verifier_errors loop, ARCHITECTURE §5.3) needs a
            # concrete, bounded correction to try, not just the fact that this ref failed -- the
            # same "restate the closed valid set" pattern a prior directive's prompt fix used for
            # kb_refs generally, applied here to the technique-grounding check specifically. Still
            # a deterministic, code-generated string (CLAUDE.md rule 2), never a loosening of the
            # anti-hallucination rule: a claim with no grounded alternative is told to retry as
            # "context", not given a reference to fabricate.
            valid = sorted(rule_technique_ids | claim_technique_ids)
            suggestion = f"valid for this claim: {', '.join(valid)}" if valid else "none valid"
            detail = (
                f"technique {kb_ref.ref_id} not grounded by the rule's tags or claim's "
                f'behaviours; {suggestion} -- cite one of these or set stance to "context"'
            )
            errors.append(
                VerificationError(
                    code="E_KB_UNSUPPORTED", claim_id=claim.claim_id, detail=detail[:200]
                )
            )
            continue
        citations.append(
            ResolvedCitation(
                claim_id=claim.claim_id,
                event_id=None,
                path=None,
                span=None,
                raw_sha256=None,
                kb_ref=kb_ref.ref_id,
            )
        )
    return errors, citations


def _stance_errors(
    claim: Claim, *, fields: Sequence[FieldValue], items: Sequence[EvidenceItem]
) -> list[VerificationError]:
    if claim.stance != "supports_benign":
        return []
    anchored = any(field.tier is Tier.T0 for field in fields) or any(
        item.tier is Tier.T0 or item.kind in _BENIGN_EVIDENCE_KINDS for item in items
    )
    if anchored:
        return []
    return [
        VerificationError(
            code="E_STANCE",
            claim_id=claim.claim_id,
            detail="a supports_benign claim needs >=1 T0 evidence item, or an asset/ti_*/"
            "prior_alerts evidence item -- T2-only benign claims are rejected (R3)",
        )
    ]


def _verify_claim(
    claim: Claim,
    *,
    state: TriageState,
    kb_chunks_by_id: dict[str, KBChunk],
    behavior_map: dict[BehaviorTag, list[str]],
    rule_technique_ids: frozenset[str],
    rule_hit_behaviors: frozenset[BehaviorTag],
) -> tuple[list[VerificationError], list[ResolvedCitation]]:
    fields, items, errors, citations = _resolve_refs(
        claim, events=state.get("events", []), evidence=state.get("evidence", [])
    )
    errors += _ioc_errors(claim, fields=fields, items=items)
    errors += _behavior_errors(
        claim, fields=fields, state=state, rule_hit_behaviors=rule_hit_behaviors
    )
    claim_technique_ids = frozenset(
        technique.upper() for tag in claim.behaviors for technique in behavior_map.get(tag, [])
    )
    kb_errors, kb_citations = _kb_errors(
        claim,
        kb_chunks_by_id=kb_chunks_by_id,
        rule_technique_ids=rule_technique_ids,
        claim_technique_ids=claim_technique_ids,
    )
    errors += kb_errors
    citations += kb_citations
    errors += _stance_errors(claim, fields=fields, items=items)
    return errors, citations


def _unverified_action_error(action: ActionRequest) -> VerificationError:
    return VerificationError(
        code="E_OUTPUT_SCHEMA",
        detail=f"recommended action {action.action!r} cites an unverified or missing "
        "rationale claim",
    )


def _verdict_level_errors(
    verdict: Verdict, verified_claims: Sequence[Claim]
) -> list[VerificationError]:
    verified_ids = {claim.claim_id for claim in verified_claims}
    malicious = [c for c in verified_claims if c.stance == "supports_malicious"]
    benign = [c for c in verified_claims if c.stance == "supports_benign"]
    errors: list[VerificationError] = []

    if verdict.verdict == "malicious" and not malicious:
        errors.append(
            VerificationError(
                code="E_OUTPUT_SCHEMA",
                detail="verdict is malicious but no supports_malicious claim was verified",
            )
        )

    if verdict.verdict == "benign":
        if not benign:
            errors.append(
                VerificationError(
                    code="E_OUTPUT_SCHEMA",
                    detail="verdict is benign but no supports_benign claim was verified",
                )
            )
        high_risk = [
            c for c in malicious if any(tag in _HIGH_RISK_BEHAVIORS for tag in c.behaviors)
        ]
        if high_risk:
            errors.append(
                VerificationError(
                    code="E_OUTPUT_SCHEMA",
                    claim_id=high_risk[0].claim_id,
                    detail="verdict is benign but a verified malicious claim carries a "
                    "high-risk behavior",
                )
            )

    for action in verdict.recommended_actions:
        if not action.rationale_claim_ids or not all(
            cid in verified_ids for cid in action.rationale_claim_ids
        ):
            errors.append(_unverified_action_error(action))
    return errors


@node("citation_verifier")
def citation_verifier(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    verdict = state["verdict"]
    assert isinstance(verdict, Verdict)  # set by adjudicator (T7.3)

    kb_chunks_by_id = {chunk.chunk_id: chunk for chunk in state.get("kb_context", [])}
    behavior_map = load_behavior_map(get_paths().config / "behavior_technique_map.yaml")
    rule_technique_ids = frozenset(tag.upper() for tag in rule_tag_queries(state))
    rule_hit_behaviors = frozenset(
        tag
        for tag, techniques in behavior_map.items()
        if any(technique.upper() in rule_technique_ids for technique in techniques)
    )

    verified_claims: list[Claim] = []
    dropped_claim_ids: list[str] = []
    errors: list[VerificationError] = []
    citations: list[ResolvedCitation] = []
    for claim in verdict.claims:
        claim_errors, claim_citations = _verify_claim(
            claim,
            state=state,
            kb_chunks_by_id=kb_chunks_by_id,
            behavior_map=behavior_map,
            rule_technique_ids=rule_technique_ids,
            rule_hit_behaviors=rule_hit_behaviors,
        )
        if claim_errors:
            errors += claim_errors
            dropped_claim_ids.append(claim.claim_id)
        else:
            verified_claims.append(claim)
            citations += claim_citations

    verdict_errors = _verdict_level_errors(verdict, verified_claims)
    # `ok` (and so routing to `gate` vs back to `adjudicator`, ARCHITECTURE §5.2/§5.3) is decided
    # by the VERDICT-LEVEL checks against what survived, not by whether any claim was dropped along
    # the way: a dropped claim's error is still recorded in `errors` (it feeds the §7.1 integrity
    # slot and is rendered into a retry prompt if one happens), but a verdict whose stated outcome
    # still holds on its surviving claims needs no retry.
    ok = not verdict_errors
    report = VerificationReport(
        ok=ok,
        fixable=not ok,
        errors=errors + verdict_errors,
        dropped_claim_ids=dropped_claim_ids,
        resolved_citations=citations,
    )
    return {
        "verification": report,
        "verify_attempts": state.get("verify_attempts", 0) + 1,
    }
