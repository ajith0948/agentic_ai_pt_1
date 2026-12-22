"""The case a tool call is scoped to: its handles, rebuilt the way ``load_case`` builds them.

A handle means something only inside one case. The scope takes the alert's trigger and context
events from the store and runs ``assign_handles`` over them, so the handles match the ones the graph
and the verifier see. Any mismatch fails closed. Every refusal is a :class:`ToolRefusedError`, whose
message is safe to return to the caller.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from warden.ingest.event_store import EventStore
from warden.ingest.handles import assign_handles
from warden.models.alerts import Alert
from warden.models.events import NormalizedEvent, Tier
from warden.paths import get_paths
from warden.tools.args import CaseId, validated

KIND_NAMES: dict[str, str] = {"H": "host", "U": "user", "P": "process", "I": "IP address"}


class ToolRefusedError(RuntimeError):
    """A call the server will not answer. The message says why and holds no case text."""


@dataclass(frozen=True)
class CaseScope:
    case_id: str
    alert: Alert
    values: dict[str, str]  # entity handle -> value, for $H, $U, $P and $I only
    # Every T1 and T2 field value in the case that the alert's own T0 metadata does not already
    # state (``scope_from_events``). Raw text of this kind is never a tool argument.
    untrusted_values: frozenset[str]
    _handles: dict[tuple[str, str], str] = field(repr=False)

    def handle_for(self, kind: str, value: str) -> str | None:
        """The handle this case gives ``value`` of ``kind``, or None if the case has none."""
        return self._handles.get((kind, value))


def untrusted_values(events: Iterable[NormalizedEvent]) -> frozenset[str]:
    """The non-empty T1 and T2 field values in ``events``: the raw text no tool may receive."""
    return frozenset(
        value.value
        for event in events
        for value in event.fields.values()
        if value.tier != Tier.T0 and value.value
    )


def _stated_by_alert(value: str, alert: Alert) -> bool:
    """True if one of the alert's own T0 strings -- its rule title, a rule tag or its family --
    already contains ``value`` (case-insensitive). Such a value tells a tool nothing the trusted
    metadata does not, so it is not "raw case text": every SSH failed-password alert carries the
    8-character value ``password`` in ``auth_method`` and has "Password" in its rule title, and the
    title is exactly what ``retrieve_kb`` queries."""
    folded = value.casefold()
    return any(
        folded in text.casefold() for text in (alert.rule_title, *alert.rule_tags, alert.family)
    )


def scope_from_events(case_id: str, alert: Alert, events: Iterable[NormalizedEvent]) -> CaseScope:
    """Build a scope directly from events already loaded, with no store access of its own.

    ``assign_handles`` is deterministic, so this gives the same handles whether ``events`` already
    carry them (as the graph's state does) or not: re-handling is redundant work, never a mismatch.

    An alert host that no event field holds (an access log names no host) gets the next free ``$H``
    handle, so that tools can be asked about it. It is in no event, so nothing can cite it, evidence
    about it is never trusted (``step_provenance``), and no action may target it.

    ``untrusted_values`` leaves out a raw value only when the alert's own T0 metadata already
    contains it (``_stated_by_alert``); every other T1/T2 value stays withheld from tool arguments.
    """
    values: dict[str, str] = {}
    handles: dict[tuple[str, str], str] = {}
    for event in assign_handles(list(events)):
        for value in event.fields.values():
            kind = value.handle[1]
            if kind in KIND_NAMES:  # field handles ($F) are not entities, so tools never take them
                values[value.handle] = value.value
                handles[(kind, value.value)] = value.handle
    if alert.host and ("H", alert.host) not in handles:
        handle = f"$H{sum(kind == 'H' for kind, _ in handles) + 1}"
        values[handle] = alert.host
        handles[("H", alert.host)] = handle
    return CaseScope(
        case_id=case_id,
        alert=alert,
        values=values,
        untrusted_values=frozenset(
            value for value in untrusted_values(events) if not _stated_by_alert(value, alert)
        ),
        _handles=handles,
    )


def load_case_scope(store: EventStore, case_id: str) -> CaseScope:
    case = validated(CaseId, case_id)
    alert = store.get_alert(case)
    if alert is None:
        raise ToolRefusedError(f"no case {case!r} in the event store")
    wanted = [*alert.trigger_event_ids, *alert.context_event_ids]
    events = store.normalized_events(wanted)
    if len({event.event_id for event in events}) != len(set(wanted)):
        raise ToolRefusedError(f"case {case!r}: some of its events are missing from the store")
    return scope_from_events(case, alert, events)


def resolve(scope: CaseScope, handle: str, kind: str) -> str:
    """The value behind an entity handle of the given kind, or a refusal."""
    if not re.fullmatch(rf"\${kind}\d{{1,6}}", handle):
        raise ToolRefusedError(f"{handle!r} is not a {KIND_NAMES[kind]} handle")
    value = scope.values.get(handle)
    if value is None:
        raise ToolRefusedError(f"{handle!r} does not resolve in case {scope.case_id!r}")
    return value


def open_store(path: Path | None = None) -> EventStore:
    """The event store the servers read. Refuses to create an empty one."""
    target = path if path is not None else get_paths().warden_db
    if not target.exists():
        raise ToolRefusedError("no event store yet; run `warden data ingest` first")
    return EventStore(target)
