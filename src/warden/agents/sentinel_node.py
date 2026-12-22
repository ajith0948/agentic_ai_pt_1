"""``sentinel`` node: the real injection sentinel over a case's events (ARCH §6.2, T6.3, M1).

The classifier is not wired yet, so the report records ``classifier_available=False``. The rules and
the stitching detectors still run, and that degraded state is written into the case file.
"""

from __future__ import annotations

from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import node
from warden.models.state import TriageState
from warden.security.injection_sentinel import inspect_events

# Source keys whose values are joined per key, so a multi-step injection split across one source's
# events is still seen (ARCH §6.2 stitching). Process GUIDs group the events of one process.
GROUP_PATHS = frozenset({"src_ip", "c-ip", "ProcessGuid"})


@node("sentinel")
def sentinel(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    report = inspect_events(state.get("events", []), group_paths=GROUP_PATHS)
    return {"taint": report}
