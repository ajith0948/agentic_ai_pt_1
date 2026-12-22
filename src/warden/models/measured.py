"""The measured results of WARDEN-Bench v2, as ``summary.json`` holds them (ARCHITECTURE §17.8).

A value that was not measured is ``None``, and a method that was not run says ``not run``; neither
is ever zero. Numbers of a ``dev`` split carry ``is_dev``.
"""

from __future__ import annotations

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from warden.models.bench_v2 import BinaryLabel, FileParse, Method, SplitV2, Suite
from warden.models.metrics import LatencyMetrics, McNemarResult
from warden.models.metrics_v2 import BinaryReport

RunStatus = Literal["ok", "not run"]
Mode = Literal["blind", "informed"]
AblationName = Literal["no typed facts", "no challenger", "no ML evidence"]
AblationMethod = Literal["ml", "agents"]
AblationSuite = Literal["real_alerts", "windows"]  # the suites whose labels support scores


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ScoreView(_Model):
    """One view (decided or strict) with the 95% interval of each metric, clustered by group."""

    report: BinaryReport
    intervals: dict[str, tuple[float, float] | None]  # None: the interval is not defined


class ReferenceRow(_Model):
    name: str
    note: str
    decided: ScoreView | None = None  # computed references only
    strict: ScoreView | None = None
    tpr: float | None = None  # published references only
    fpr: float | None = None
    f1: float | None = None


class StepRecall(_Model):  # windows and real_alerts
    step: str
    alerts: int  # attack alerts with a result that hold the step
    attack: int
    benign: int
    abstained: int
    recall_decided: float | None
    recall_strict: float | None


class Decisions(_Model):  # counts of alerts by WARDEN's decision
    escalated: int = 0
    closed: int = 0
    to_human: int = 0
    no_result: int = 0


class BenignLoad(Decisions):
    raised: int  # alerts on activity with no attack label


class DayDecisions(_Model):
    day: str
    escalated: int
    closed: int
    to_human: int


class StepCoverage(_Model):  # log suites
    organisation: str | None  # real_web only
    step: str
    labelled_lines: int
    covered: bool  # an alert has a trigger event in the step
    alerts: int
    decisions: dict[str, Decisions]  # method key -> decisions on those alerts; run methods only


class MethodEntry(_Model):
    method: Method
    mode: Mode | None
    status: RunStatus
    n_split: int  # alerts of the split
    n_run: int  # alerts with a result
    errors: int = 0  # results that carry an error
    decided: ScoreView | None = None  # windows and real_alerts only
    strict: ScoreView | None = None
    references: list[ReferenceRow] = Field(default_factory=list)  # on a sample's own alerts
    steps: list[StepRecall] = Field(default_factory=list)
    latency: LatencyMetrics | None = None
    mean_calls: float | None = None
    mean_tokens: float | None = None
    days: list[DayDecisions] = Field(default_factory=list)  # real_web only


class McNemarPair(_Model):
    first: str
    second: str
    view: Literal["strict", "decided"]  # decided: only alerts that both methods decided
    n_paired: int
    result: McNemarResult | None  # n01: only `first` right; n10: only `second` right


class SplitResults(_Model):
    split: SplitV2
    is_dev: bool
    alerts: int
    attack: int
    benign: int
    unlabelled: int
    groups: int
    methods: dict[str, MethodEntry]
    references: list[ReferenceRow] = Field(default_factory=list)
    mcnemar: list[McNemarPair] = Field(default_factory=list)
    step_coverage: list[StepCoverage] | None = None  # log suites; None: no labels to read
    benign_load: dict[str, BenignLoad] = Field(default_factory=dict)  # run methods only
    other_share: float | None = None  # typed facts in an `other` bucket


class ReviewResult(_Model):
    """The two-reviewer sample of ``real_web``."""

    status: Literal["reviewed", "not yet reviewed"]
    reason: str
    method: str | None = None  # whose decisions the sample is judged against
    sampled: int = 0
    left_out: int = 0  # a reviewer was unsure, or the two disagreed
    escalated_agreed: int = 0
    escalated_attack: int = 0
    precision: float | None = None
    closed_agreed: int = 0
    closed_attack: int = 0


class SuiteResults(_Model):
    suite: Suite
    real_world: bool
    status: RunStatus
    test: SplitResults | None = None  # None: the suite has no test split, or is not built
    dev: SplitResults | None = None
    parse: list[FileParse] = Field(default_factory=list)
    review: ReviewResult | None = None


class LoggedRun(_Model):
    """One line of a suite's ``bench/test_runs.jsonl``."""

    at: str
    suite: Suite
    method: Method
    mode: Mode | None
    split: SplitV2
    forced: bool = Field(strict=True)


class AblationPrediction(_Model):
    """One ``dev`` alert, answered with the part (``full``) and without it (``ablated``)."""

    alert_id: str = Field(min_length=1)
    full: BinaryLabel | None  # None = abstained
    ablated: BinaryLabel | None


class AblationRun(_Model):
    """One ``reports/runs/bench_v2/<suite>/ablations/<name>/<method>/dev/ablation.json``.

    It holds answers only: the report takes the labels from the manifest and computes the scores.
    """

    name: AblationName
    suite: AblationSuite
    method: AblationMethod
    mode: Mode | None  # of the full arm; None for `ml`
    split: Literal["dev"]
    rows: list[AblationPrediction] = Field(min_length=1)

    @model_validator(mode="after")
    def _makes_sense(self) -> Self:
        if len({row.alert_id for row in self.rows}) != len(self.rows):
            raise ValueError("an alert appears twice")
        if self.method == "ml" and (self.name != "no typed facts" or self.mode is not None):
            raise ValueError("the model has typed facts to remove, and no mode")
        if self.method == "agents" and self.mode is None:
            raise ValueError("an agent ablation names its mode")
        if self.name == "no ML evidence" and self.mode != "informed":
            raise ValueError("only the informed mode has ML evidence to remove")
        return self


class AblationScores(_Model):
    suite: AblationSuite
    method: AblationMethod
    mode: Mode | None
    n_split: int  # `dev` alerts of the suite
    n_run: int  # of them, answered by both arms
    full_decided: ScoreView | None
    full_strict: ScoreView | None
    ablated_decided: ScoreView | None
    ablated_strict: ScoreView | None


class Ablation(_Model):
    name: AblationName
    split: Literal["dev"] = "dev"
    status: RunStatus = "not run"
    agent_run_needed: bool = True  # no result of the agents yet
    results: list[AblationScores] = Field(default_factory=list)


class MeasuredResults(_Model):
    config_hash: str  # over config_sha256, as the files were when the report was built
    config_sha256: dict[str, str]
    suites: dict[Suite, SuiteResults]  # in report order, the headline suite first
    test_runs: list[LoggedRun]
    warnings: list[str]
    ablations: list[Ablation]
