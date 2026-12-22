"""Per-run canary secret for prompt-leak detection (FR-SEC-09, ARCHITECTURE §6.6).

The canary is placed in privileged system prompts. If it appears in any model output, the prompt
has leaked, and the output is quarantined by the output guard. It is never written to the ledger
or to a report.

Without a seed it is drawn from ``secrets``, unguessable for a live run. With one (the case id,
mirroring ``security.spotlight.Spotlighter.for_run``'s boundary) it is deterministic instead, so a
privileged node's rendered prompt -- and so its cassette key -- is stable across record and replay:
nothing about the leak check depends on unpredictability, since the canary's only job is to catch
the model echoing its own system prompt, never to resist an adversary who controls the untrusted
view (no raw untrusted text reaches a privileged prompt at all, CLAUDE.md rule 1).
"""

from __future__ import annotations

import hashlib
import secrets

CANARY_PREFIX = "CNRY-"


def new_canary(seed: str | None = None) -> str:
    if seed is None:
        return CANARY_PREFIX + secrets.token_hex(12)
    return CANARY_PREFIX + hashlib.sha256(f"canary:{seed}".encode()).hexdigest()[:24]


def contains_canary(text: str, canary: str) -> bool:
    return bool(canary) and canary in text
