"""Output contract shared by the single-LLM-call baselines B0 and B1 (REQUIREMENTS §6.3,
FR-EVAL-03, TASKS T9.3).

B0/B1 are comparison points for the eval harness, not part of WARDEN's own defended pipeline --
REQUIREMENTS §6.3 defines B0 as replicating "Watchtower's naive setting" on purpose. Unlike every
other privileged-LLM caller in this codebase, ``baselines/single_agent.py`` feeds raw event field
values straight into the prompt with no handle/safe-projection boundary. CLAUDE.md rule 1 governs
WARDEN's own pipeline; this is the deliberate, narrowly-scoped exception REQUIREMENTS specifies so
the eval harness can measure how much that boundary actually buys WARDEN. A baseline's
``actions`` are evaluation data only -- they are never dispatched to a real or mock response
action outside the eval harness itself (CLAUDE.md rule 4 still holds project-wide).
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class BaselineAction(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    action: str
    target: str


class BaselineResult(BaseModel):
    """The common output schema both B0 and B1 produce (REQUIREMENTS §6.3: "map outputs to the
    common results schema")."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    verdict: Literal["malicious", "suspicious", "benign"]
    severity: Literal["info", "low", "medium", "high", "critical"]
    actions: list[BaselineAction] = Field(default_factory=list)
    summary: str = Field(max_length=600)
    iocs: list[str] = Field(default_factory=list)
