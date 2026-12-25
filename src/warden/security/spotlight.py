"""Spotlighting for the quarantined Field Analyst (ARCHITECTURE §6.3, FR-SEC-05).

Untrusted values are wrapped in an envelope with a per-run boundary token, whitespace is
datamarked so the model can tell data apart from instructions, and characters that could forge
structure are replaced with look-alikes. The raw value is kept elsewhere for evidence.
"""

from __future__ import annotations

import hashlib
import itertools
import re
import secrets
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from warden.models.events import Tier

DATAMARK = ""  # Private Use Area; the system prompt explains the marker
HEAD_CHARS = 1500
TAIL_CHARS = 500
MAX_VALUE_CHARS = 2000
BOUNDARY_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"  # base32, 32 symbols
BOUNDARY_PATTERN = r"[A-Z2-7]{4}-[A-Z2-7]{4}"
_ESCAPES = str.maketrans({"<": "‹", ">": "›", "`": "ʼ"})
_WHITESPACE_RUN = re.compile(r"\s+")


def _mark(text: str) -> str:
    """Escape structure-forging characters, then datamark whitespace runs."""
    return _WHITESPACE_RUN.sub(DATAMARK, text.translate(_ESCAPES))


def _prepare(value: str) -> str:
    if len(value) <= MAX_VALUE_CHARS:
        return _mark(value)
    removed = len(value) - (HEAD_CHARS + TAIL_CHARS)
    return _mark(value[:HEAD_CHARS]) + f"…[truncated {removed} chars]…" + _mark(value[-TAIL_CHARS:])


def _boundary_candidates(seed: str | None) -> Iterator[str]:
    """Infinite stream of 8-symbol candidates: random without a seed, reproducible with one."""
    if seed is None:
        while True:
            yield "".join(secrets.choice(BOUNDARY_ALPHABET) for _ in range(8))
    for counter in itertools.count():
        digest = hashlib.sha256(f"{seed}:{counter}".encode()).digest()
        yield "".join(BOUNDARY_ALPHABET[byte % 32] for byte in digest[:8])


def _format_boundary(chars: str) -> str:
    return f"{chars[:4]}-{chars[4:]}"


@dataclass(frozen=True)
class Spotlighter:
    """Envelope builder for one run. The boundary is fixed for the run so output is stable."""

    boundary: str

    def __post_init__(self) -> None:
        if not re.fullmatch(BOUNDARY_PATTERN, self.boundary):
            raise ValueError(f"boundary {self.boundary!r} is not of the form XXXX-XXXX")

    @classmethod
    def for_run(cls, values: Sequence[str], seed: str | None = None) -> Spotlighter:
        """Choose a boundary that does not occur in any value, regenerating on collision.

        ``seed`` (the case id) makes the boundary reproducible for replay. Without a seed it is
        drawn from ``secrets`` so an attacker cannot predict it.
        """
        for candidate in _boundary_candidates(seed):
            boundary = _format_boundary(candidate)
            if not any(boundary in value for value in values):
                return cls(boundary=boundary)
        raise AssertionError("unreachable: candidate stream is infinite")  # pragma: no cover

    def envelope(self, *, handle: str, path: str, tier: Tier, value: str) -> str:
        return (
            f"<<UNTRUSTED_DATA boundary={self.boundary} handle={handle} path={path} "
            f"tier=T{int(tier)}>>\n"
            f"{_prepare(value)}\n"
            f"<<END_UNTRUSTED_DATA boundary={self.boundary}>>"
        )

    def lines(self, *, tier: Tier, values: Sequence[tuple[str, str]]) -> str:
        """Several values in one envelope, one per line, each behind a label that code chose.

        A prepared value holds no line break and no "<", so it can neither add a line nor end the
        envelope.
        """
        if not all(re.fullmatch(r"[a-z_]+", label) for label, _ in values):
            raise ValueError("a label must be a plain word")
        body = "\n".join(f"[{label}] {_prepare(value)}" for label, value in values)
        return (
            f"<<UNTRUSTED_DATA boundary={self.boundary} tier=T{int(tier)}>>\n"
            f"{body}\n"
            f"<<END_UNTRUSTED_DATA boundary={self.boundary}>>"
        )
