"""Which split a WARDEN-Bench v2 group belongs to (ARCHITECTURE §17.2). Deterministic.

A group is the unit that is never split. Its name can be untrusted text (``real_alerts`` groups by
the dataset's rule name): it is only hashed here, and no name makes this module raise.
"""

from __future__ import annotations

import hashlib

from warden.models.bench_v2 import SplitV2, Suite

_DEV_BELOW = 0.6
_CALIBRATION_BELOW = 0.8
_SINGLE_SPLIT: dict[str, SplitV2] = {
    "ait_rm": "dev",
    "ait_santos": "test_ood",
    "real_web": "test_real",
}


def _unit(seed: int, group: str) -> float:
    """``u`` in [0, 1) from the group's name. A lone surrogate hashes as ``?``."""
    digest = hashlib.sha256(f"{seed}:{group}".encode("utf-8", "replace")).hexdigest()
    return int(digest[:8], 16) / 2**32


def assign_split(
    suite: Suite, group: str, *, seed: int, has_attack: bool, fixed: SplitV2 | None
) -> SplitV2:
    """``fixed`` is the split the source files decide, which only the ``windows`` suite has.

    ``has_attack`` never changes the answer: each group is hashed on its own, so attack-containing
    and benign-only groups are assigned independently of each other.
    """
    single = _SINGLE_SPLIT.get(suite)
    if single is not None:
        if fixed not in (None, single):
            raise ValueError(f"{suite} is all {single}, not {fixed}")
        return single
    if suite == "windows":
        if fixed is None:
            raise ValueError("a windows group needs the split of its source")
        return fixed
    if suite != "real_alerts" or fixed is not None:
        raise ValueError(f"no split rule for {suite!r} with fixed split {fixed!r}")
    u = _unit(seed, group)
    if u < _DEV_BELOW:
        return "dev"
    return "calibration" if u < _CALIBRATION_BELOW else "test"
