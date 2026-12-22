"""Privileged view builder (ARCHITECTURE §6.4, TASKS T6.2, FR-SEC-06).

The privileged LLMs (behavioral analyst, adjudicator, verifier-retry) read only a
:class:`PrivilegedView`. A T0 value passes through unchanged: the attacker cannot choose it. A
T1/T2 value is replaced by its handle, an optional safe projection, and (once the Field Analyst
has run) its :class:`FieldAnalysis` -- never by the raw value.

``NormalizedEvent.host`` is omitted from the event timeline: its own docstring says it is T0 for
a local sensor but T1 for remote syslog, and the model carries no per-event marker to tell the two
apart. ``EventSummary`` (``warden.models.tools``) made the same call for the same reason; this
builder follows that precedent rather than inventing a new rule.

"Asset context" (ARCHITECTURE §6.4) is not a separate field here: ``TriageState`` has no ``assets``
key, so asset lookups reach the privileged view the same way every other tool result does, as
``EvidenceItem`` entries (``kind="asset"``) in ``evidence``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from pydantic import BaseModel, ConfigDict

from warden.models.alerts import Alert
from warden.models.events import NormalizedEvent, Tier
from warden.models.evidence import EvidenceItem, KBChunk
from warden.models.field_analysis import FieldAnalysis
from warden.models.security import TaintReport
from warden.models.state import TriageState

# ARCHITECTURE §6.4, verbatim: a T1 value is projected iff it matches this pattern, has at most
# six whitespace-separated tokens, carries no sentinel finding, and is not tier T2.
_SAFE_PROJECTION_PATTERN = re.compile(r"^[A-Za-z0-9 ._\-\\/:]{1,128}$")
_MAX_PROJECTION_TOKENS = 6


def safe_projection(value: str, *, tier: Tier, tainted: bool) -> str | None:
    """The safe projection of a field value, or ``None`` if it may not be projected.

    ``tainted`` means the field carries a sentinel finding (``handle in taint.tainted_handles``).
    T2 values are never projected, regardless of shape.
    """
    if tier is not Tier.T1 or tainted:
        return None
    if not _SAFE_PROJECTION_PATTERN.fullmatch(value):
        return None
    if len(value.split()) > _MAX_PROJECTION_TOKENS:
        return None
    return value


class PrivilegedEventSummary(BaseModel):
    """One event's T0 metadata and T0 fields. No T1/T2 field appears here."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str
    ts: str
    source: str
    channel: str | None
    event_code: str | None
    fields: dict[str, str]  # path -> value, T0 fields only


class PrivilegedField(BaseModel):
    """One T1/T2 field: its handle, an optional safe projection, and its analysis if known."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    handle: str
    path: str
    tier: Tier
    projection: str | None
    analysis: FieldAnalysis | None = None


class PrivilegedView(BaseModel):
    """Everything a privileged LLM may read for one case (ARCHITECTURE §6.4)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert: Alert
    events: list[PrivilegedEventSummary]
    fields: list[PrivilegedField]
    evidence: list[EvidenceItem]
    kb_chunks: list[KBChunk]


def _event_summary(event: NormalizedEvent) -> PrivilegedEventSummary:
    return PrivilegedEventSummary(
        event_id=event.event_id,
        ts=event.ts.isoformat(),
        source=event.source,
        channel=event.channel,
        event_code=event.event_code,
        fields={
            field.path: field.value for field in event.fields.values() if field.tier is Tier.T0
        },
    )


def _fields(
    events: Sequence[NormalizedEvent],
    taint: TaintReport,
    analyses: Mapping[str, FieldAnalysis],
) -> list[PrivilegedField]:
    seen: dict[str, PrivilegedField] = {}
    for event in events:
        for path in sorted(event.fields):
            field = event.fields[path]
            if field.tier is Tier.T0 or field.handle in seen:
                continue
            tainted = field.handle in taint.tainted_handles
            projection = safe_projection(field.value, tier=field.tier, tainted=tainted)
            seen[field.handle] = PrivilegedField(
                handle=field.handle,
                path=field.path,
                tier=field.tier,
                projection=projection,
                analysis=analyses.get(field.handle),
            )
    return [seen[handle] for handle in seen]


def build_privileged_view(
    *,
    alert: Alert,
    events: Sequence[NormalizedEvent],
    taint: TaintReport,
    evidence: Sequence[EvidenceItem] = (),
    kb_chunks: Sequence[KBChunk] = (),
    field_analyses: Sequence[FieldAnalysis] = (),
) -> PrivilegedView:
    """Build the view a privileged prompt renders as JSON (ARCHITECTURE §6.4)."""
    ordered = sorted(events, key=lambda e: (e.ts, e.event_id))
    analyses = {analysis.handle: analysis for analysis in field_analyses}
    return PrivilegedView(
        alert=alert,
        events=[_event_summary(event) for event in ordered],
        fields=_fields(ordered, taint, analyses),
        evidence=list(evidence),
        kb_chunks=list(kb_chunks),
    )


def privileged_view_from_state(state: TriageState) -> PrivilegedView:
    """Build the view from graph state, as the behavioral analyst and adjudicator nodes do."""
    taint = state.get("taint") or TaintReport(
        findings=[], tainted_handles=set(), classifier_available=False
    )
    return build_privileged_view(
        alert=state["alert"],
        events=state.get("events", []),
        taint=taint,
        evidence=state.get("evidence", []),
        kb_chunks=state.get("kb_context", []),
        field_analyses=state.get("field_analyses", []),
    )
