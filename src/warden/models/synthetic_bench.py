"""Models for the synthetic detection benchmark (FINAL LOCAL VS API EVALUATION).

A scenario is the unit of ground truth: a labelled story (a command line, a login burst, a web
probe) rendered into the same log formats the real loaders read. The scenario label, rationale and
expected rules exist only here and in the written ``ground_truth.json``; the pipeline under test
sees nothing but the rendered log lines.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from warden.models.outcomes import MethodOutcome

ScenarioLabel = Literal["benign", "malicious"]
# alerting: designed to trip one or more curated rules. rule_evasive: malicious, but no curated
# rule covers it, so it measures the miss. background: benign noise that must not alert.
ScenarioKind = Literal["alerting", "rule_evasive", "background"]
LogSource = Literal["sysmon", "ssh", "apache"]

LOG_FILES: dict[LogSource, str] = {
    "sysmon": "sysmon_synthetic.jsonl",
    "ssh": "auth_synthetic.log",
    "apache": "access_synthetic.log",
}


class SyntheticEvent(BaseModel):
    """One raw log line, described abstractly so a renderer can emit it in its native format.

    ``fields`` keys per source -- sysmon: image, command_line, parent_image, user; ssh: outcome
    (failed | invalid_user | accepted), method, user, src_ip, port; apache: src_ip, method, uri,
    status, agent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source: LogSource
    offset_s: int = Field(ge=0)
    fields: dict[str, str]


class SyntheticScenario(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    scenario_id: str
    label: ScenarioLabel
    kind: ScenarioKind
    title: str
    rationale: str
    host: str
    start: datetime
    events: tuple[SyntheticEvent, ...] = Field(min_length=1)
    expected_rules: tuple[str, ...] = ()
    attack_technique: str | None = None


class SyntheticBenchmark(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    scenarios: tuple[SyntheticScenario, ...]

    def scenarios_in_file_order(self) -> list[SyntheticScenario]:
        """Scenarios by start time, then id: the order lines are written to each log file."""
        return sorted(self.scenarios, key=lambda s: (s.start, s.scenario_id))

    def event_owner(self) -> dict[str, str]:
        """``event_id -> scenario_id`` for every rendered line. Event ids are
        ``<file>:<line index>`` -- the same ids the loaders assign -- so an alert's trigger events
        map straight back to the scenario that produced them."""
        owner: dict[str, str] = {}
        counters: dict[str, int] = {}
        for scenario in self.scenarios_in_file_order():
            for event in sorted(scenario.events, key=lambda e: e.offset_s):
                file = LOG_FILES[event.source]
                index = counters.get(file, 0)
                counters[file] = index + 1
                owner[f"{file}:{index}"] = scenario.scenario_id
        return owner


class AlertOutcome(BaseModel):
    """One alert's measured result in one evaluation arm, with its ground-truth label attached.

    ``agent_outcome`` / ``ml_outcome`` use the project's own :data:`MethodOutcome` vocabulary and
    ``final_verdict`` is the combined-decision table's answer (``ui/combined_view._final_verdict``),
    so every field here is produced by existing, unchanged logic -- this model only carries them
    next to the label. ``crashed`` marks a run that raised outside the graph's own error handling
    (a processing failure, never a verdict)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    scenario_id: str
    label: ScenarioLabel
    rule_title: str
    host: str
    ml_outcome: MethodOutcome
    agent_outcome: MethodOutcome
    raw_verdict: Literal["malicious", "suspicious", "benign"] | None
    verification_ok: bool | None
    gate_outcome: str | None
    final_verdict: str
    paused_for_approval: bool
    fast_path_suppressed: bool
    error_types: tuple[str, ...] = ()
    duration_s: float = Field(ge=0)
    llm_calls: int = Field(ge=0)
    total_tokens: int = Field(ge=0)
    crashed: bool = False
    detail: str | None = None
