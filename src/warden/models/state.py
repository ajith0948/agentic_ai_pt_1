"""Graph state and run configuration (ARCHITECTURE §4.7, §5)."""

from __future__ import annotations

import operator
from typing import Annotated, Literal, TypedDict

from pydantic import BaseModel, ConfigDict, Field, SerializeAsAny

from warden.models.actions import ActionResult, Approval
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent
from warden.models.evidence import EvidenceItem, KBChunk
from warden.models.field_analysis import FieldAnalysis
from warden.models.gate import GateDecision, VerificationReport
from warden.models.security import TaintReport
from warden.models.verdict import BehaviorAssessment, Verdict


class RunConfig(BaseModel):
    """Which configuration produced a run. Recorded in every ledger entry."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    config_name: str
    use_field_analyst: bool = True
    use_sentinel: bool = True
    use_verifier: bool = True
    use_gate: bool = True
    cassette_mode: Literal["live", "record", "replay", "replay_or_live"] = "replay_or_live"
    policy_sha256: str | None = None


class NodeError(BaseModel):
    """An error captured by the node decorator. Any entry routes the case to needs_human."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    node: str
    error_type: str
    message: str = Field(max_length=500)


class PlannedStep(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tool: str
    # Handles, validated IOC values, the case id, the rule id, or typed literals. Never raw text.
    args: dict[str, str | int | list[str]]
    when: Literal["always", "has_field"] = "always"


class PlanNote(BaseModel):
    """What a plan left out or cut, and why. It holds counts and tool names, never case values."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    index: int = Field(ge=0)  # the playbook step it belongs to
    tool: str
    reason: Literal["no_field", "no_values", "capped", "internal_address", "tool_unavailable"]
    count: int = Field(default=0, ge=0)


class InvestigationPlan(BaseModel):
    """Fixed before any untrusted-derived data is read (plan-then-execute, ARCHITECTURE §1)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    family: str
    playbook_sha256: str  # the playbook file this plan came from (TECH_DECISIONS: config digests)
    steps: list[PlannedStep]
    notes: list[PlanNote] = Field(default_factory=list)
    extra_query_menu: list[str] = Field(default_factory=list, max_length=2)
    plan_sha256: str


class StepOutcome(BaseModel):
    """One planned call after it ran. ``result`` is the validated model, or None if refused."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    index: int = Field(ge=0)
    tool: str
    status: Literal["ok", "refused"]
    refusal: str | None = None  # a RefusalReason code, never the value that was refused
    result: SerializeAsAny[BaseModel] | None = None


class PlanRun(BaseModel):
    """The outcome of one plan run. ``needs_human`` is True if any call was refused."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    plan_sha256: str
    outcomes: list[StepOutcome]
    needs_human: bool


class FastPathResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    suppressed: bool
    rule_id: str | None = None
    reason: str


def _merge_timings(left: dict[str, float], right: dict[str, float]) -> dict[str, float]:
    return {**left, **right}


class TriageState(TypedDict, total=False):
    """LangGraph state. Reducers accumulate errors and evidence across nodes."""

    case_id: str
    run_config: RunConfig
    alert: Alert
    events: list[NormalizedEvent]
    handles: dict[str, FieldValue]
    taint: TaintReport
    fast_path: FastPathResult
    field_analyses: list[FieldAnalysis]
    plan: InvestigationPlan
    evidence: Annotated[list[EvidenceItem], operator.add]
    kb_context: list[KBChunk]
    assessment: BehaviorAssessment
    verdict: Verdict
    verification: VerificationReport
    verify_attempts: int
    gate: GateDecision
    approvals: list[Approval]
    executed_actions: list[ActionResult]
    report_path: str
    errors: Annotated[list[NodeError], operator.add]
    timings: Annotated[dict[str, float], _merge_timings]
