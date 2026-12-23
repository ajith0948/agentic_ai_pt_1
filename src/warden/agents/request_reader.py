"""The quarantined request reader (ARCHITECTURE §17.6): one web request and its response, read raw.

The agents that judge a case see only facts and handles, so what the request says is lost to them.
This role reads it, spotlighted, and answers in the closed vocabulary of ``RequestAnswers``. It has
no tools and its reply holds no free text.

An attacker writes what it reads and may steer the answer. ``allows_closing`` is therefore one of
several conditions for closing an alert and never the only one, and request text past the length
limits counts against closing: padding must not push a payload out of sight.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from warden.llm.prompts import load_prompt, render
from warden.llm.router import LLMRouter
from warden.models.events import NormalizedEvent, Tier
from warden.models.request_reading import RequestAnswers, RequestReading
from warden.models.security import TaintReport
from warden.paths import get_paths
from warden.security.spotlight import Spotlighter

ROLE = "request_reader"
# Field and the characters of it that are shown. Addresses, ports, the forwarded-for value and the
# outside detector's own rule name are not here and must not be added.
REQUEST_PARTS: tuple[tuple[str, int], ...] = (
    ("cs-method", 20),
    ("cs-uri-stem", 600),
    ("cs-uri-query", 1200),
    ("http-request-headers", 900),
    ("http-request-params", 800),
    ("http-request-body", 1500),
)
RESPONSE_PARTS: tuple[tuple[str, int], ...] = (
    ("sc-status", 10),
    ("http-response-headers", 300),
    ("http-response-body", 1000),
)
_HOP_LINES = re.compile(r"(?im)^\s*(x-forwarded-for|x-real-ip|forwarded|x-client-ip|host)\s*:.*$")
_CLAIM = re.compile(r"[a-z0-9_]{1,64}")


class UnreadableRequest(ValueError):
    """The reader cannot be asked about this alert. The message holds no log text."""


@dataclass(frozen=True)
class ExchangeParts:
    shown: tuple[tuple[str, str], ...]
    unread_request_chars: int


def exchange_parts(event: NormalizedEvent) -> ExchangeParts:
    """What the reader is shown of ``event``, and how many request characters it is not."""
    method = event.fields.get("cs-method")
    if method is None or not method.value:
        raise UnreadableRequest("the event holds no web request")
    shown: list[tuple[str, str]] = []
    unread = 0
    for parts, is_request in ((REQUEST_PARTS, True), (RESPONSE_PARTS, False)):
        for path, limit in parts:
            field = event.fields.get(path)
            if field is None or not field.value:
                continue
            value = _HOP_LINES.sub("", field.value) if path.endswith("-headers") else field.value
            shown.append((path, value[:limit]))
            if is_request:
                unread += max(0, len(value) - limit)
    return ExchangeParts(shown=tuple(shown), unread_request_chars=unread)


def read_request(
    router: LLMRouter, event: NormalizedEvent, *, claim: str, case_id: str
) -> RequestReading:
    """Ask the reader about one request. ``claim`` is the attack type the detector named, one plain
    word. Raises ``UnreadableRequest``, or ``NeedsHuman`` when no accepted reply came."""
    if not _CLAIM.fullmatch(claim):
        raise UnreadableRequest("the detector's claim is not a plain word")
    parts = exchange_parts(event)
    spotlighter = Spotlighter.for_run([value for _, value in parts.shown], seed=case_id)
    data = "\n".join(
        spotlighter.envelope(handle=f"$F{number}", path=path, tier=Tier.T2, value=value)
        for number, (path, value) in enumerate(parts.shown, 1)
    )
    template = load_prompt(get_paths().prompts / "request_reader.md")
    text = render(template, {"claim": claim, "data": data}).rstrip("\n")

    def guard(raw: str) -> list[str]:
        return ["boundary_leak"] if spotlighter.boundary in raw else []

    answers, _meta = router.structured(
        ROLE,
        [{"role": "user", "content": text}],
        RequestAnswers,
        case_id=case_id,
        template_sha256=template.sha256,
        validate=guard,
    )
    assert isinstance(answers, RequestAnswers)  # guaranteed by the schema passed above
    return RequestReading(answers=answers, unread_request_chars=parts.unread_request_chars)


def allows_closing(reading: RequestReading | None, taint: TaintReport | None) -> bool:
    """Whether the reader raises no objection to closing. Never a reason to close by itself.

    No reading, unread request text, a case the sentinel did not scan and any injection finding all
    count as an objection.
    """
    if reading is None or taint is None or taint.findings:
        return False
    return reading.unread_request_chars == 0 and reading.answers.verdict == "benign"
