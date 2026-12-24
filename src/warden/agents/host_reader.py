"""The quarantined host-log reader (ARCHITECTURE §17.11): the raw fields of the events behind one
alert, read by a model with no tools that answers in the closed vocabulary of ``HostAnswers``.

It reads Windows events, Linux authentication logs and, field by field, any other log. Hosts, user
names, addresses, ids, times and hashes are not shown: they say where a log came from, not what
happened. An attacker writes what it reads and may steer the answer, so an answer closes nothing.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from warden.llm.prompts import load_prompt, render
from warden.llm.router import LLMRouter
from warden.models.events import NormalizedEvent
from warden.models.triage import HostAnswers, HostReading
from warden.paths import get_paths
from warden.security.spotlight import Spotlighter

ROLE = "host_reader"
MAX_EVENTS = 4  # events that show the same fields and values count once
_WINDOWS: tuple[tuple[str, int], ...] = (
    ("Image", 200),
    ("CommandLine", 700),
    ("ParentImage", 200),
    ("ParentCommandLine", 400),
    ("CurrentDirectory", 150),
    ("OriginalFileName", 80),
    ("Description", 100),
    ("Company", 80),
    ("Product", 80),
    ("IntegrityLevel", 20),
    ("ImageLoaded", 250),
    ("Signed", 10),
    ("Signature", 80),
    ("SignatureStatus", 20),
    ("EventType", 30),
    ("TargetObject", 300),
    ("Details", 300),
    ("TargetFilename", 250),
    ("SourceImage", 200),
    ("TargetImage", 200),
    ("GrantedAccess", 20),
    ("CallTrace", 200),
    ("Path", 300),
    ("ApplicationPath", 200),
    ("ModifyingApplication", 200),
    ("Direction", 10),
    ("Action", 10),
    ("Protocol", 10),
    ("LocalPorts", 40),
    ("RemotePorts", 40),
    ("ServiceName", 80),
    ("ServiceFileName", 300),
    ("ImagePath", 300),
    ("ScriptBlockText", 900),
    ("Payload", 700),
    ("DestinationPort", 10),
    ("QueryName", 120),
    ("PipeName", 80),
)
# Field and the characters of it that are shown.
HOST_PARTS: tuple[tuple[str, int], ...] = (
    *((f"EventData.{name}", limit) for name, limit in _WINDOWS),
    ("session_kind", 20),
    ("session_action", 20),
    ("sudo_command", 500),
    ("target_user", 60),
    ("auth_method", 30),
    ("auth_result", 30),
)
# For an event with none of the fields above: every field that is not about where or when.
_OTHER_LIMIT = 300
_OTHER_FIELDS = 12
_NEVER = re.compile(
    r"(?i)(host|computer|user|account|domain|guid|sid|hash|time|date|(^|[._-])(ip|id|ts|xff|port)"
    r"|(ip|id)$|address|rulename|external_)"
)
_PLAIN = re.compile(r"[A-Za-z0-9 ._/\-]{1,120}")
_FIELD_NAME = re.compile(r"[A-Za-z0-9._\-]{1,80}")


class UnreadableEvents(ValueError):
    """The reader has nothing to read for this alert. The message holds no log text."""


@dataclass(frozen=True)
class EventParts:
    shown: tuple[tuple[str, tuple[tuple[str, str], ...]], ...]  # heading, (field, value)
    unread_events: int
    unread_chars: int


def _event_parts(event: NormalizedEvent) -> tuple[tuple[tuple[str, str], ...], int]:
    limits: Sequence[tuple[str, int]] = [
        (path, limit) for path, limit in HOST_PARTS if path in event.fields
    ]
    if not any(event.fields[path].value.strip() not in ("", "-") for path, _ in limits):
        names = [
            path
            for path in sorted(event.fields)
            if _FIELD_NAME.fullmatch(path) and not _NEVER.search(path)
        ]
        limits = [(path, _OTHER_LIMIT) for path in names[:_OTHER_FIELDS]]
    shown, unread = [], 0
    for path, limit in limits:
        value = event.fields[path].value
        if value.strip() in ("", "-"):
            continue
        shown.append((path.removeprefix("EventData."), value[:limit]))
        unread += max(0, len(value) - limit)
    return tuple(shown), unread


def _heading(event: NormalizedEvent) -> str:
    """Where the event comes from. A name that is not plain is left out: it is shown outside the
    envelopes."""
    parts = [event.source, event.channel or "", event.event_code or ""]
    return " ".join(part for part in parts if _PLAIN.fullmatch(part))


def event_parts(events: Sequence[NormalizedEvent]) -> EventParts:
    """What the reader is shown of ``events``, and how much it is not."""
    kept: dict[tuple[str, tuple[tuple[str, str], ...]], None] = {}
    left_out = unread = 0
    for event in events:
        own, cut = _event_parts(event)
        if not own:
            continue
        key = (_heading(event), own)
        if key in kept:
            continue
        if len(kept) == MAX_EVENTS:
            left_out += 1
            continue
        kept[key] = None
        unread += cut
    if not kept:
        raise UnreadableEvents("no event of the alert has a field the reader may see")
    return EventParts(shown=tuple(kept), unread_events=left_out, unread_chars=unread)


def read_host_events(
    router: LLMRouter, events: Sequence[NormalizedEvent], *, claim: str, case_id: str
) -> HostReading:
    """Ask the reader about the events of one alert. ``claim`` is our own rule's title. Raises
    ``UnreadableEvents``, or ``NeedsHuman`` when no accepted reply came."""
    parts = event_parts(events)
    values = [value for _, own in parts.shown for _, value in own]
    spotlighter = Spotlighter.for_run(values, seed=case_id)
    tiers = {
        path.removeprefix("EventData."): field.tier
        for event in events
        for path, field in event.fields.items()
    }
    blocks: list[str] = []
    number = 0
    for heading, own in parts.shown:
        blocks.append(f"Event from {heading}:")
        for path, value in own:
            number += 1
            blocks.append(
                spotlighter.envelope(handle=f"$F{number}", path=path, tier=tiers[path], value=value)
            )
    template = load_prompt(get_paths().prompts / f"{ROLE}.md")
    shown_claim = claim if len(claim) <= 160 and claim.isprintable() else "not given"
    text = render(template, {"claim": shown_claim, "data": "\n".join(blocks)}).rstrip("\n")

    def guard(raw: str) -> list[str]:
        return ["boundary_leak"] if spotlighter.boundary in raw else []

    answers, _meta = router.structured(
        ROLE,
        [{"role": "user", "content": text}],
        HostAnswers,
        case_id=case_id,
        template_sha256=template.sha256,
        validate=guard,
    )
    assert isinstance(answers, HostAnswers)  # guaranteed by the schema passed above
    return HostReading(
        answers=answers, unread_events=parts.unread_events, unread_chars=parts.unread_chars
    )
