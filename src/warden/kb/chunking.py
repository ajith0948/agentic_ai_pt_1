"""Splitting retrieval text into bounded pieces (ARCHITECTURE §9), shared by every KB source.

Paragraphs (blank-line separated) stay whole while they fit. A paragraph that does not fit is
word-wrapped. Each piece is at most ``limit`` characters, and nothing is dropped.
"""

from __future__ import annotations

import re

_PARAGRAPH_BREAK = re.compile(r"\n\s*\n")


def split_text(text: str, limit: int) -> list[str]:
    """Greedy packing of paragraphs into pieces of at most ``limit`` characters."""
    parts: list[str] = []
    current = ""
    for paragraph in _paragraphs(text):
        for index, piece in enumerate(_wrap(paragraph, limit)):
            if not current:
                candidate = piece
            else:
                joiner = "\n\n" if index == 0 else " "
                candidate = f"{current}{joiner}{piece}"
            if len(candidate) <= limit:
                current = candidate
            else:
                parts.append(current)
                current = piece
    if current:
        parts.append(current)
    return parts


def bounded(text: str, limit: int) -> str:
    """``text`` unchanged if it fits, else cut at a word boundary and marked with ``...``."""
    if len(text) <= limit:
        return text
    cut = text[: limit - 3]
    space = cut.rfind(" ")
    if space > 0:
        cut = cut[:space]
    return cut.rstrip() + "..."


def _paragraphs(text: str) -> list[str]:
    return [" ".join(block.split()) for block in _PARAGRAPH_BREAK.split(text) if block.strip()]


def _wrap(paragraph: str, limit: int) -> list[str]:
    """Word-wrap one paragraph into pieces of at most ``limit`` characters."""
    pieces: list[str] = []
    current = ""
    for word in paragraph.split(" "):
        while len(word) > limit:  # not expected in ATT&CK or Sigma text; keeps the bound absolute
            if current:
                pieces.append(current)
                current = ""
            pieces.append(word[:limit])
            word = word[limit:]
        candidate = f"{current} {word}" if current else word
        if len(candidate) <= limit:
            current = candidate
        else:
            pieces.append(current)
            current = word
    if current:
        pieces.append(current)
    return pieces
