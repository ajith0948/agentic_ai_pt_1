"""Deterministic handles for one case (ARCHITECTURE §4.1, FR-SEC-06, TASKS T1.5).

Every field value gets a handle, and downstream code refers to fields only by handle. Events are
ordered by ``(ts, event_id)`` and fields by path, so the same events always produce the same map,
whatever order they arrived in:

* ``$F<n>`` is a generic field, one per field instance.
* ``$H``, ``$U``, ``$P`` and ``$I`` are entities (host, user, process by GUID, IP). Each distinct
  value gets one handle, shared by every event that mentions it.
"""

from __future__ import annotations

from collections.abc import Sequence

from warden.models.events import FieldValue, NormalizedEvent

HOST_PATHS = frozenset({"Computer", "host", "hostname"})
USER_PATHS = frozenset(
    {"TargetUserName", "SubjectUserName", "user", "User", "actor_user", "target_user"}
)
IP_PATHS = frozenset({"src_ip", "c-ip", "SourceIp", "IpAddress", "DestinationIp"})


def _kind(path: str) -> str:
    leaf = path.rsplit(".", 1)[-1]
    if leaf in HOST_PATHS or path in HOST_PATHS:
        return "H"
    if leaf in USER_PATHS:
        return "U"
    if leaf.endswith("ProcessGuid"):
        return "P"
    if leaf in IP_PATHS:
        return "I"
    return "F"


def assign_handles(events: Sequence[NormalizedEvent]) -> list[NormalizedEvent]:
    """Return the events, in ``(ts, event_id)`` order, with every field's handle assigned."""
    counters = {"F": 0, "H": 0, "U": 0, "P": 0, "I": 0}
    entities: dict[tuple[str, str], str] = {}
    handled: list[NormalizedEvent] = []
    for event in sorted(events, key=lambda e: (e.ts, e.event_id)):
        fields: dict[str, FieldValue] = {}
        for path in sorted(event.fields):
            field = event.fields[path]
            kind = _kind(path)
            if kind == "F":
                counters["F"] += 1
                handle = f"$F{counters['F']}"
            else:
                key = (kind, field.value)
                if key not in entities:
                    counters[kind] += 1
                    entities[key] = f"${kind}{counters[kind]}"
                handle = entities[key]
            fields[path] = field.model_copy(update={"handle": handle})
        handled.append(event.model_copy(update={"fields": fields}))
    return handled
