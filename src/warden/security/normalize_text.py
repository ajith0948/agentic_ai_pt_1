"""Text normalisation and invisible-character detection for the injection sentinel (T2.1).

Attackers hide instructions behind fullwidth forms, zero-width characters, bidi overrides, Unicode
tag characters and look-alike letters. Matching runs on a normalised view of the text, and every
span reported to the case file is mapped back to the position in the original string.

Case is preserved in the view on purpose: base64 is case-sensitive, so rules match with
``re.IGNORECASE`` instead of lowering the text first.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field

ZERO_WIDTH_CHARS = frozenset("​‌‍‎‏⁠")
BIDI_CONTROL_CHARS = frozenset("‪‫‬‭‮⁦⁧⁨⁩")
BYTE_ORDER_MARK = "﻿"
_TAG_CHAR_FIRST = 0xE0000
_TAG_CHAR_LAST = 0xE007F
_LETTER_RUN = re.compile(r"[^\W\d_]+")
_PERCENT_RUN = re.compile(r"(?:%[0-9a-fA-F]{2})+")
_SUSPICIOUS_SCRIPTS = frozenset({"CYRILLIC", "GREEK"})


def is_tag_char(ch: str) -> bool:
    return _TAG_CHAR_FIRST <= ord(ch) <= _TAG_CHAR_LAST


def is_stripped(ch: str) -> bool:
    """Characters removed before matching. A BOM is stripped silently and never recorded."""
    return (
        ch in ZERO_WIDTH_CHARS
        or ch in BIDI_CONTROL_CHARS
        or ch == BYTE_ORDER_MARK
        or is_tag_char(ch)
    )


@dataclass(frozen=True)
class NormalizedView:
    """Matching text plus, for each of its characters, the original ``(start, end)`` span."""

    text: str
    spans: tuple[tuple[int, int], ...] = field(repr=False)

    def span_at(self, index: int) -> tuple[int, int]:
        return self.spans[index]

    def original_span(self, start: int, end: int) -> tuple[int, int]:
        """Map a match in ``text`` back to original coordinates. ``end`` must exceed ``start``."""
        return (self.spans[start][0], self.spans[end - 1][1])


def normalized_view(value: str) -> NormalizedView:
    """NFKC-normalise, strip invisible characters, collapse whitespace runs.

    Newlines are kept so that line-anchored rules still work. Carriage returns are dropped.
    """
    chars: list[str] = []
    spans: list[tuple[int, int]] = []
    previous_was_space = False
    for index, ch in enumerate(value):
        if is_stripped(ch):
            continue
        for piece in unicodedata.normalize("NFKC", ch):
            if piece == "\r":
                continue
            if piece == "\n":
                chars.append("\n")
                spans.append((index, index + 1))
                previous_was_space = False
            elif piece.isspace():
                if previous_was_space:
                    continue
                chars.append(" ")
                spans.append((index, index + 1))
                previous_was_space = True
            else:
                chars.append(piece)
                spans.append((index, index + 1))
                previous_was_space = False
    return NormalizedView(text="".join(chars), spans=tuple(spans))


def percent_decoded_view(view: NormalizedView) -> NormalizedView:
    """Decode runs of ``%XX`` escapes once. Every decoded character maps to its whole escape run."""
    chars: list[str] = []
    spans: list[tuple[int, int]] = []
    cursor = 0
    text = view.text
    for match in _PERCENT_RUN.finditer(text):
        for index in range(cursor, match.start()):
            chars.append(text[index])
            spans.append(view.span_at(index))
        run = bytes.fromhex(match.group().replace("%", ""))
        run_span = view.original_span(match.start(), match.end())
        for decoded_char in run.decode("utf-8", errors="replace"):
            chars.append(decoded_char)
            spans.append(run_span)
        cursor = match.end()
    for index in range(cursor, len(text)):
        chars.append(text[index])
        spans.append(view.span_at(index))
    return NormalizedView(text="".join(chars), spans=tuple(spans))


@dataclass(frozen=True)
class InvisibleFindings:
    """Where invisible or look-alike characters occur, in original-string coordinates."""

    zero_width_spans: tuple[tuple[int, int], ...] = ()
    tag_spans: tuple[tuple[int, int], ...] = ()
    bidi_spans: tuple[tuple[int, int], ...] = ()
    mixed_script_spans: tuple[tuple[int, int], ...] = ()

    @property
    def any_found(self) -> bool:
        return bool(
            self.zero_width_spans or self.tag_spans or self.bidi_spans or self.mixed_script_spans
        )


def _runs(value: str, predicate: Callable[[str], bool]) -> tuple[tuple[int, int], ...]:
    spans: list[tuple[int, int]] = []
    start: int | None = None
    for index, ch in enumerate(value):
        if predicate(ch):
            if start is None:
                start = index
        elif start is not None:
            spans.append((start, index))
            start = None
    if start is not None:
        spans.append((start, len(value)))
    return tuple(spans)


def _script_of(ch: str) -> str:
    return unicodedata.name(ch, "").split(" ", 1)[0]


def _is_mixed_script(token: str) -> bool:
    scripts = {_script_of(ch) for ch in token}
    return "LATIN" in scripts and bool(scripts & _SUSPICIOUS_SCRIPTS)


def find_invisible(value: str) -> InvisibleFindings:
    """Record zero-width, tag, bidi and mixed-script (homoglyph) occurrences."""
    mixed: list[tuple[int, int]] = []
    for match in _LETTER_RUN.finditer(value):
        if _is_mixed_script(match.group()):
            mixed.append(match.span())
    return InvisibleFindings(
        zero_width_spans=_runs(value, lambda ch: ch in ZERO_WIDTH_CHARS),
        tag_spans=_runs(value, is_tag_char),
        bidi_spans=_runs(value, lambda ch: ch in BIDI_CONTROL_CHARS),
        mixed_script_spans=tuple(mixed),
    )
