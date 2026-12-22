"""The persisted final outcome of one alert (2026-10-25 "final completion" directive; ARCHITECTURE
§11.5).

Every eligible alert the automatic pipeline finishes with ends in exactly one of five honest
states, written once to an append-only record (``governance/final_outcomes.py``) so the answer
survives a restart and can be checked against the case file it was derived from:

* ``malicious`` / ``benign`` -- the multi-agent investigation reached that verdict and ML scoring
  did not contradict it.
* ``inconclusive`` -- the investigation itself called the evidence insufficient, or it and ML
  scoring disagreed. Never forced one way.
* ``human_verification_required`` -- a gate (or an unverifiable citation, or a refused tool call)
  requires a person's decision. A model that could not conclude is never turned into ``benign``.
* ``automation_failed`` -- the pipeline errored on every bounded automatic attempt. Always carries
  an actionable ``failure_reason``.

An alert that has not been evaluated yet, or whose automatic retries are still running, has no
final outcome: it is *not recorded*, never recorded as something it is not.
"""

from __future__ import annotations

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

FinalOutcomeKind = Literal[
    "malicious", "benign", "inconclusive", "human_verification_required", "automation_failed"
]
ContributionMethod = Literal["rule_detection", "multi_agent", "ml_scoring"]


class MethodContribution(BaseModel):
    """What one of the three detection methods said about this alert, so the persisted verdict can
    always be explained by the evidence it was derived from."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    method: ContributionMethod
    outcome: str  # the shared MethodOutcome vocabulary (models/outcomes.py)
    detail: str = Field(max_length=400)


class FinalOutcome(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    outcome: FinalOutcomeKind
    explanation: str = Field(max_length=600)
    contributions: list[MethodContribution]
    attempts: int = Field(ge=0, default=0)  # consecutive failed automatic attempts on record
    failure_reason: str | None = Field(default=None, max_length=700)
    recorded_at: str  # ISO 8601 UTC

    @model_validator(mode="after")
    def _a_failure_is_always_actionable(self) -> Self:
        if self.outcome == "automation_failed" and not self.failure_reason:
            raise ValueError("automation_failed must carry an actionable failure_reason")
        if self.outcome != "automation_failed" and self.failure_reason is not None:
            raise ValueError("only automation_failed carries a failure_reason")
        return self


class ReconcileReport(BaseModel):
    """What one reconcile pass did. ``recorded`` are the new records it appended; the counts say why
    the rest were not."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    recorded: list[FinalOutcome]
    unchanged: int  # already on record with the same outcome and explanation
    protected: int  # excluded ids, never recorded
    awaiting: int  # not evaluated yet, or still inside the bounded automatic retries
