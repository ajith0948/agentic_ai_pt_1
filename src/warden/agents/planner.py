"""``plan`` node: choose the case's playbook and resolve it into a fixed plan (TASKS T6.5,
ARCHITECTURE §10.1, §4.7, FR-AGT-04, FR-TOOL-03).

Selection is by ``alert.family`` (T0, a config fact from the Sigma mapping, never read by a model).
A family with no playbook of its own falls back to the ``generic`` one -- the same guarantee
``tools.playbooks.load_playbooks`` enforces at startup, so the fallback here never misses.
Resolution itself (``tools.playbooks.resolve_plan``) is pure and deterministic: it reads no case
text, only handles, the verified IOCs already kept by ``field_analyst`` (T6.4), and the trigger
events' own T0 fields. The plan is therefore fixed before ``gather`` calls anything a model or an
attacker could have shaped (plan-then-execute, ARCHITECTURE §1 principle 3).

Graph wiring note: wired into ``graph/build.py``'s ``DEFAULT_STAGES`` as ``"plan"`` (T7.8), right
after ``field_analyst``; ``graph/runner.py`` assembles the live ``playbooks``/``policy`` this node
needs.
"""

from __future__ import annotations

from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import configured, node
from warden.models.config_models import ToolPolicyConfig
from warden.models.events import NormalizedEvent
from warden.models.field_analysis import ExtractedIOC
from warden.models.state import TriageState
from warden.tools.case import scope_from_events
from warden.tools.playbooks import DEFAULT_FAMILY, LoadedPlaybook, resolve_plan


def _trigger_events(state: TriageState) -> list[NormalizedEvent]:
    trigger_ids = set(state["alert"].trigger_event_ids)
    return [event for event in state.get("events", []) if event.event_id in trigger_ids]


def _verified_iocs(state: TriageState) -> list[ExtractedIOC]:
    """Every IOC kept by ``field_analyst`` across its batches: the only IOCs a plan may use."""
    return [ioc for analysis in state.get("field_analyses", []) for ioc in analysis.iocs]


def _unavailable_tools(config: RunnableConfig) -> frozenset[str]:
    """Tools the live run cannot execute (``graph.runner.unavailable_tools``); none when the
    configuration does not say, so a test or replay configuration plans every playbook step."""
    return frozenset(config.get("configurable", {}).get("unavailable_tools", ()))


@node("plan")
def plan(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    playbooks: dict[str, LoadedPlaybook] = configured(config, "playbooks")
    policy: ToolPolicyConfig = configured(config, "policy")
    alert = state["alert"]
    # `.get(key, default)` would evaluate the default eagerly, raising if `playbooks` happens to
    # have no "generic" entry even when `alert.family` itself *does* resolve; `or` stays lazy.
    loaded = playbooks.get(alert.family) or playbooks[DEFAULT_FAMILY]
    scope = scope_from_events(state["case_id"], alert, state.get("events", []))
    investigation_plan = resolve_plan(
        loaded,
        scope,
        trigger_events=_trigger_events(state),
        iocs=_verified_iocs(state),
        internal_cidrs=policy.internal_cidrs,
        unavailable_tools=_unavailable_tools(config),
    )
    return {"plan": investigation_plan}
