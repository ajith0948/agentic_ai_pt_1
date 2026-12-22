"""Models for the console's results dashboard (FINAL REALISTIC DEMO UI directive).

The dashboard shows a deterministic, hand-authored SYNTHETIC dataset of 50 security cases. These
models describe that dataset and the metrics computed from it. Nothing here is, or may be
presented as, a measurement of the production WARDEN models: ``DemoDataset.synthetic`` is the
literal ``True`` and every rendering says the scenarios are synthetic.

This module imports nothing but pydantic and the shared ``RateResult``, so the dashboard has no
path to settings, the data directory, a model provider or the network.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from warden.models.metrics import RateResult

# The only four terminal demonstration outcomes. There is deliberately no pending-style member.
FinalLabel = Literal["Malicious", "Benign", "Inconclusive", "Analyst review required"]
Truth = Literal["malicious", "benign"]
MethodName = Literal["Rule-based detection", "ML anomaly detection", "Multi-agent investigation"]
Agreement = Literal[
    "All three methods agree",
    "Two of three methods agree",
    "Voting methods agree; investigation abstained",
    "Voting methods disagree; investigation abstained",
]
RuleLevel = Literal["low", "medium", "high", "critical"]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class DemoEvidence(_Frozen):
    """One synthetic log observation. ``ref`` is unique across the dataset and is what the rule
    and the agents cite."""

    ref: str
    source: str
    time: str  # HH:MM:SS on the case's observation day
    text: str


class DemoRuleResult(_Frozen):
    matched: bool
    outcome: Literal["Matched", "No rule matched"]
    rule_id: str | None = None
    rule_name: str | None = None
    level: RuleLevel | None = None
    explanation: str
    evidence_refs: tuple[str, ...] = ()


class DemoMLResult(_Frozen):
    score: float = Field(ge=0.0, le=1.0)
    threshold: float = Field(ge=0.0, le=1.0)
    classification: Literal["Anomalous", "Normal"]
    explanation: str


class DemoAgentResult(_Frozen):
    field_analyst: str
    behavioral_analyst: str
    adjudicator: str
    conclusion: FinalLabel
    evidence_refs: tuple[str, ...]
    injection_detected: bool = False


class DemoCombined(_Frozen):
    final_label: FinalLabel
    supporting_methods: tuple[MethodName, ...]
    agreement: Agreement
    explanation: str
    analyst_review_requested: bool
    # Present only when the fixture explicitly records an illustrative analyst decision; a review
    # case without one is a final demo disposition, never silently "completed".
    analyst_decision: str | None = None


class DemoCase(_Frozen):
    case_id: str
    scenario: str
    title: str
    host: str
    user: str | None
    observed_at: datetime
    summary: str
    ground_truth: Truth
    evidence: tuple[DemoEvidence, ...]
    rule: DemoRuleResult
    ml: DemoMLResult
    agents: DemoAgentResult
    combined: DemoCombined


class DemoDataset(_Frozen):
    dataset_id: str
    name: str
    synthetic: Literal[True]
    disclaimer: str
    cases: tuple[DemoCase, ...]


class DemoMethodMetrics(_Frozen):
    """One method's confusion counts and rates over the demo cases. The positive class is
    ``malicious``; a method that did not reach a definite call (Inconclusive / Analyst review
    required) is counted in ``abstained`` and, in the strict rates, as not having flagged the case.
    Every rate carries its numerator and denominator."""

    method: str
    tp: int
    fp: int
    fn: int
    tn: int
    abstained: int
    accuracy: RateResult
    precision: RateResult
    recall: RateResult
    f1: float | None
    decided: RateResult


class DemoMetrics(_Frozen):
    dataset_id: str
    synthetic: Literal[True]
    n_cases: int
    n_malicious: int
    n_benign: int
    confusion: dict[str, dict[str, int]]  # ground truth -> final label -> count
    label_counts: dict[str, int]
    decisive_accuracy: RateResult
    rule: DemoMethodMetrics
    ml: DemoMethodMetrics
    multi_agent: DemoMethodMetrics
    combined: DemoMethodMetrics
