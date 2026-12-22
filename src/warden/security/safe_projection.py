"""Safe projection: the only T1 text a privileged prompt may see raw (ARCHITECTURE §6.4).

The predicate is deliberately narrow. A value is projected only if every condition holds:
it uses the allowlisted character set, has at most six whitespace-separated tokens, is not T2,
and has no sentinel finding. Anything else reaches privileged prompts only as a handle plus the
Field Analyst's enum analysis.
"""

from __future__ import annotations

import re

from warden.models.events import Tier

ALLOWED_CHARS = re.compile(r"[A-Za-z0-9 ._\-\\/:]{1,128}")
MAX_TOKENS = 6


def safe_projection(value: str, tier: Tier, *, sentinel_finding: bool) -> str | None:
    """Return ``value`` if it may be shown to a privileged model, otherwise ``None``."""
    if tier == Tier.T2 or sentinel_finding:
        return None
    if ALLOWED_CHARS.fullmatch(value) is None:
        return None
    if len(value.split()) > MAX_TOKENS:
        return None
    return value
