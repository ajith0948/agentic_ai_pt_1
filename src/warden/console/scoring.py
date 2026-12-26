"""The order in which a person should look at things (ARCHITECTURE §12.9).

Shown on the dashboard only. It never changes an answer, and no layer reads it.
"""

from __future__ import annotations

from warden.models.bench_v2 import BinaryLabel
from warden.models.console import Priority, Verdict

BASE = 40
PER_LAYER = 20  # for each layer that says attack by itself
NO_ANSWER = 50  # unknown is not low


def score(
    verdict: Verdict,
    rules: BinaryLabel | None,
    ml: BinaryLabel | None,
    agents: BinaryLabel | None,
) -> int:
    if verdict == "benign":
        return 0
    if verdict == "person":
        return NO_ANSWER
    return BASE + PER_LAYER * [rules, ml, agents].count("attack")


def priority(points: int) -> Priority | None:
    if points <= 0:
        return None
    if points >= 100:
        return "critical"
    if points >= 80:
        return "high"
    return "medium" if points >= 50 else "low"
