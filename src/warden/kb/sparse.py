"""Sparse encoder for the knowledge-base hybrid index (ARCHITECTURE §9, TASKS T4.4).

A small in-house encoder, so the index needs no ONNX model. Text is lowercased and split on
``[^a-z0-9.]+``, which keeps ATT&CK ids such as ``t1059.001`` as one token. Stop-words are dropped.
Each token is hashed with CRC-32 to a non-negative index. Tokens that land on the same index add
their term frequencies. The weight is ``1 + log(tf)``. Qdrant's IDF modifier is applied at query
time. Equal input always gives equal output.
"""

from __future__ import annotations

import math
import re
import zlib

_SPLIT = re.compile(r"[^a-z0-9.]+")
_INDEX_MASK = 0x7FFFFFFF
STOP_WORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "but",
        "by",
        "for",
        "from",
        "has",
        "have",
        "in",
        "into",
        "is",
        "it",
        "its",
        "of",
        "on",
        "or",
        "that",
        "the",
        "their",
        "this",
        "to",
        "was",
        "were",
        "which",
        "with",
    }
)


def tokenize(text: str) -> list[str]:
    """Lowercase tokens with stop-words removed. Order and repeats are kept."""
    return [token for token in _SPLIT.split(text.lower()) if token and token not in STOP_WORDS]


def encode(text: str) -> tuple[list[int], list[float]]:
    """Sorted unique indices and their ``1 + log(tf)`` weights for ``text``."""
    counts: dict[int, int] = {}
    for token in tokenize(text):
        index = zlib.crc32(token.encode("utf-8")) & _INDEX_MASK
        counts[index] = counts.get(index, 0) + 1
    indices = sorted(counts)
    return indices, [1.0 + math.log(counts[index]) for index in indices]
