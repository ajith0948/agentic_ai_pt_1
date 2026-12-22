"""Byte spans for extracted fields (TASKS T1.2, FR-ING-03).

A span is reported only when its needle occurs exactly once in the raw record. An ambiguous or
absent value gets no span, so nothing downstream ever points at a guessed location. The EVTX loader
uses the whole enclosing element as its needle, because a bare value such as ``1608`` often repeats.
Regex-based loaders do not need this search: they report exact group offsets with
:func:`byte_offset`.
"""

from __future__ import annotations

import json
from xml.sax.saxutils import escape


def locate(raw: bytes, needle: bytes) -> tuple[int, int] | None:
    """The unique ``[start, end)`` of ``needle`` in ``raw``, or None if absent or ambiguous."""
    if not needle:
        return None
    first = raw.find(needle)
    if first < 0 or raw.find(needle, first + 1) >= 0:
        return None
    return (first, first + len(needle))


def byte_offset(text: str, char_index: int) -> int:
    """Convert a character index in a decoded line into a byte index in its UTF-8 encoding."""
    return len(text[:char_index].encode("utf-8"))


def json_form(value: str) -> bytes:
    """A string as it appears inside a JSON document, without the surrounding quotes."""
    return json.dumps(value, ensure_ascii=False)[1:-1].encode("utf-8")


def xml_form(value: str) -> bytes:
    """Element text as it appears in EVTX XML: ampersand, less-than and greater-than escaped."""
    return escape(value).encode("utf-8")
