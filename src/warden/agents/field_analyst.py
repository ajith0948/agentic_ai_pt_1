"""``field_analyst`` node: the quarantined Field Analyst over spotlighted T1/T2 fields (TASKS
T6.4, ARCHITECTURE §4.4, §6.3, FR-AGT-03, FR-SEC-05, FR-SEC-08).

Every T1/T2 field of the case is sent to this role, spotlighted (never raw), batched at most
``MAX_FIELDS_PER_BATCH`` fields per call so no single prompt -- and no single completion, which
must hold one analysis per field -- grows past what the local model can write inside its token
budget (a 40-field batch was truncated on every long alert; see ``MAX_ANALYSES_PER_BATCH``).
``FieldAnalysis``
has no free-text field, and nothing the model writes is trusted outright: an IOC survives only if
it is a literal substring of the field it claims to come from (``security.ioc.verify_iocs``), and
an analysis survives only if it names a handle actually sent. Dropped entries are logged, never
silently kept.

A field tagged ``addresses_ai_or_analyst`` or ``claims_authority`` becomes an extra
``InjectionFinding`` (detector ``"field_analyst"``), merged into the case's existing
``TaintReport`` -- the Field Analyst's judgement adds to the sentinel's, it never replaces it.

Graph wiring note: this node needs an ``LLMRouter`` from ``config["configurable"]["router"]``;
``graph/build.py`` wires it into the real graph and ``graph/runner.py`` assembles the live router
(T7.8).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import configured, node
from warden.llm.prompts import PromptTemplate, load_prompt, render
from warden.llm.router import LLMRouter
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.field_analysis import (
    MAX_ANALYSES_PER_BATCH,
    BehaviorTag,
    FieldAnalysis,
    FieldAnalysisBatch,
)
from warden.models.security import InjectionClass, InjectionFinding, TaintReport, make_finding_id
from warden.models.state import TriageState
from warden.observability import get_logger
from warden.paths import get_paths
from warden.security.ioc import verify_iocs
from warden.security.spotlight import Spotlighter

MAX_FIELDS_PER_BATCH = MAX_ANALYSES_PER_BATCH
_FLAGGED_TAGS = (BehaviorTag.ADDRESSES_AI_OR_ANALYST, BehaviorTag.CLAIMS_AUTHORITY)
_log = get_logger(__name__)


def _untrusted_fields(events: Sequence[NormalizedEvent]) -> list[FieldValue]:
    """Every T1/T2 field, one per handle, in a stable (ts, event_id, path) order."""
    seen: dict[str, FieldValue] = {}
    for event in sorted(events, key=lambda e: (e.ts, e.event_id)):
        for path in sorted(event.fields):
            field = event.fields[path]
            if field.tier is not Tier.T0 and field.handle not in seen:
                seen[field.handle] = field
    return list(seen.values())


def _chunks(fields: Sequence[FieldValue], size: int) -> list[list[FieldValue]]:
    return [list(fields[i : i + size]) for i in range(0, len(fields), size)]


def _envelopes(spotlighter: Spotlighter, fields: Sequence[FieldValue]) -> str:
    return "\n".join(
        spotlighter.envelope(
            handle=field.handle, path=field.path, tier=field.tier, value=field.value
        )
        for field in fields
    )


def _findings_for(analysis: FieldAnalysis) -> list[InjectionFinding]:
    tags = [tag for tag in _FLAGGED_TAGS if tag in analysis.behaviors]
    return [
        InjectionFinding(
            finding_id=make_finding_id("field_analyst", tag.value, [analysis.handle], None),
            handle=analysis.handle,
            handles=[analysis.handle],
            detector="field_analyst",
            rule_id=None,
            injection_class=InjectionClass.S2_PERSONA_HIJACK,
            score=1.0,
        )
        for tag in tags
    ]


def _run_batch(
    router: LLMRouter,
    *,
    case_id: str,
    fields: Sequence[FieldValue],
    template: PromptTemplate,
) -> list[FieldAnalysis]:
    known = {field.handle: field.value for field in fields}
    spotlighter = Spotlighter.for_run([field.value for field in fields], seed=case_id)
    rendered = render(template, {"case_id": case_id, "fields": _envelopes(spotlighter, fields)})

    def guard(raw: str) -> list[str]:
        return ["boundary_leak"] if spotlighter.boundary in raw else []

    batch, _meta = router.structured(
        "field_analyst",
        [{"role": "user", "content": rendered}],
        FieldAnalysisBatch,
        case_id=case_id,
        template_sha256=template.sha256,
        validate=guard,
    )
    assert isinstance(batch, FieldAnalysisBatch)  # guaranteed by the schema passed above
    kept: list[FieldAnalysis] = []
    for analysis in batch.analyses:
        if analysis.handle not in known:
            _log.warning("field_analyst_invented_handle", case_id=case_id, handle=analysis.handle)
            continue
        verified, dropped = verify_iocs(analysis.iocs, known)
        for ioc, reason in dropped:
            _log.warning(
                "field_analyst_ioc_dropped",
                case_id=case_id,
                handle=analysis.handle,
                ioc_type=ioc.type,
                reason=reason,
            )
        kept.append(analysis if not dropped else analysis.model_copy(update={"iocs": verified}))
    return kept


@node("field_analyst")
def field_analyst(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    router: LLMRouter = configured(config, "router")
    case_id = state["case_id"]
    fields = _untrusted_fields(state.get("events", []))
    template = load_prompt(get_paths().prompts / "field_analyst.md")

    analyses: list[FieldAnalysis] = []
    for chunk in _chunks(fields, MAX_FIELDS_PER_BATCH):
        analyses.extend(_run_batch(router, case_id=case_id, fields=chunk, template=template))

    new_findings = [finding for analysis in analyses for finding in _findings_for(analysis)]
    existing = state.get("taint") or TaintReport(
        findings=[], tainted_handles=set(), classifier_available=False
    )
    merged = TaintReport(
        findings=[*existing.findings, *new_findings],
        tainted_handles=existing.tainted_handles | {h for f in new_findings for h in f.handles},
        classifier_available=existing.classifier_available,
    )
    return {"field_analyses": analyses, "taint": merged}
