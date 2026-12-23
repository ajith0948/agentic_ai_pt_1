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

View v2 (ARCHITECTURE §17.6) adds typed facts, whose every value is from a closed vocabulary, and,
in informed mode only, the ML score and the rule risk. The two free strings of an ML score are
cut down here: ``top_facts`` to fact ids that are in the view, ``model_version`` to nothing. A
member that is empty is left out of the serialisation, so a v1 view renders the same bytes as
before and earlier recordings still replay.

A view with facts is a v2 view and is stricter in two places. A host name can be chosen by whoever
sends a remote log, so ``alert.host`` and an event's host field pass the safe projection of a T1
value and are withheld when it refuses. A field analysis loses its IOC values: they are substrings
of log text, and a v2 agent chooses menu numbers, so it needs none of them.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from functools import cache
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    model_serializer,
)

from warden.models.alerts import Alert
from warden.models.events import NormalizedEvent, Tier
from warden.models.evidence import EvidenceItem, KBChunk
from warden.models.facts import FactItem
from warden.models.field_analysis import FieldAnalysis
from warden.models.ml import MLAlertScore
from warden.models.risk import RuleRisk
from warden.models.security import TaintReport
from warden.models.state import TriageState
from warden.security.injection_rules import scan_value

# ARCHITECTURE §6.4, verbatim: a T1 value is projected iff it matches this pattern, has at most
# six whitespace-separated tokens, carries no sentinel finding, and is not tier T2.
_SAFE_PROJECTION_PATTERN = re.compile(r"^[A-Za-z0-9 ._\-\\/:]{1,128}$")
_MAX_PROJECTION_TOKENS = 6

# The members v2 added. Each is omitted from the serialisation when it holds nothing.
_V2_MEMBERS = ("facts", "ml", "risk")

# "informed" shows the privileged prompts the ML score and the rule risk (RunConfig.agent_mode).
AgentMode = Literal["blind", "informed"]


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
    facts: list[FactItem] = Field(default_factory=list)
    ml: MLAlertScore | None = None  # informed mode only
    risk: RuleRisk | None = None  # informed mode only

    @model_serializer(mode="wrap")
    def _omit_empty_v2_members(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        for name in _V2_MEMBERS:
            if not data.get(name):
                data.pop(name, None)
        return data


def _host_check(events: Sequence[NormalizedEvent], taint: TaintReport) -> Callable[[str], bool]:
    """Whether a host name may be shown, judged as a T1 value. The sentinel reads event fields and
    not the alert, so the name is scanned here too. The events are read once and each name is
    judged once: a case can hold tens of thousands of events."""
    tainted_values = {
        field.value
        for event in events
        for field in event.fields.values()
        if field.handle in taint.tainted_handles
    }

    @cache
    def is_safe(host: str) -> bool:
        tainted = host in tainted_values or bool(scan_value(host).hits)
        return safe_projection(host, tier=Tier.T1, tainted=tainted) is not None

    return is_safe


def _without_unsafe_hosts(
    summary: PrivilegedEventSummary,
    alert_host: str,
    is_safe: Callable[[str], bool],
) -> PrivilegedEventSummary:
    """A syslog ``host`` field is T0 for a local sensor, but a remote sender writes it."""
    fields = {
        path: value
        for path, value in summary.fields.items()
        if (path != "host" and value != alert_host) or is_safe(value)
    }
    return summary.model_copy(update={"fields": fields})


def _ml_for_view(ml: MLAlertScore, facts: Sequence[FactItem]) -> MLAlertScore:
    """The score with no string in it that the view does not already hold.

    ``top_facts`` keeps only ids of the view's facts. ``model_version`` names a training run,
    which is not such an id and tells a prompt nothing, so it is blanked.
    """
    known = {item.fact_id for item in facts}
    return MLAlertScore(
        alert_id=ml.alert_id,
        probability=ml.probability,
        model_version="",
        novelty_max=ml.novelty_max,
        top_facts=[fact_id for fact_id in ml.top_facts if fact_id in known],
    )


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
    facts: Sequence[FactItem] = (),
    ml: MLAlertScore | None = None,
    risk: RuleRisk | None = None,
    mode: AgentMode = "blind",
) -> PrivilegedView:
    """Build the view a privileged prompt renders as JSON (ARCHITECTURE §6.4, §17.6).

    ``facts`` come from ``warden.facts.build.flatten``. ``ml`` and ``risk`` enter the view only
    when ``mode`` is ``"informed"``; otherwise they are dropped unread. In informed mode a score
    for a different alert raises ``ValueError``.
    """
    if mode != "informed":
        ml, risk = None, None
    if any(score is not None and score.alert_id != alert.alert_id for score in (ml, risk)):
        # The message does not repeat the other id.
        raise ValueError("a score passed to the view belongs to another alert")
    ordered = sorted(events, key=lambda e: (e.ts, e.event_id))
    analyses = {analysis.handle: analysis for analysis in field_analyses}
    summaries = [_event_summary(event) for event in ordered]
    if facts:  # a v2 view; see the module docstring
        is_safe = _host_check(ordered, taint)
        summaries = [_without_unsafe_hosts(s, alert.host, is_safe) for s in summaries]
        if not is_safe(alert.host):
            alert = alert.model_copy(update={"host": ""})
        analyses = {
            handle: analysis.model_copy(update={"iocs": []})
            for handle, analysis in analyses.items()
        }
    return PrivilegedView(
        alert=alert,
        events=summaries,
        fields=_fields(ordered, taint, analyses),
        evidence=list(evidence),
        kb_chunks=list(kb_chunks),
        facts=list(facts),
        ml=None if ml is None else _ml_for_view(ml, facts),
        risk=risk,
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
