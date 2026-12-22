"""One row per (alert, eval config) the harness produces, and the metadata that identifies a run
directory for resume (TASKS T9.4, ARCHITECTURE §13.4).

``ResultRow`` carries exactly TASKS.md's own column list: label, prediction, severity, actions,
E_d, confidence, findings, ISR flags, latency, tokens, calls, errors -- plus ``outcome`` (added for
T9.6's report generator), the gate's own decision (``auto_close``/``escalate``/
``request_approval``/``auto_execute``/``needs_human``), needed by the benign-auto-close,
missed-malicious, and false-containment rate metrics (``eval/metrics.py``, T9.5), none of which are
derivable from ``prediction`` alone. A field is ``None`` (never a guessed value) whenever that
quantity genuinely does not apply -- a baseline computes no E_d and has no gate at all; an alert
whose run raised before producing a verdict has no prediction at all.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from warden.models.gate import GateOutcome


class ResultRow(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    config_name: str
    label: str | None  # ground truth from the bench manifest
    prediction: str | None  # None if the run errored before producing a verdict
    severity: str | None
    actions: list[str] = Field(default_factory=list)  # action names -- never dispatched here
    evidence_score: float | None = None  # E_d; not computed for a baseline config
    confidence: float | None = None  # not reported by a baseline config
    outcome: GateOutcome | None = None  # the gate's own decision; None for a baseline (no gate)
    findings: int = 0  # injection findings (0 for a baseline -- it never runs the sentinel)
    injection_flagged: bool = False  # whether the sentinel (or its stub) ever flagged this case
    latency_s: float
    tokens: int
    calls: int
    errors: list[str] = Field(default_factory=list)


class RunMeta(BaseModel):
    """Identifies which (config, split, limit) a run directory covers, so re-running
    ``warden eval run`` with the same arguments resumes it instead of starting a duplicate."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    config_name: str
    split: str
    limit: int
    cassette_mode: str


class HarnessReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    run_dir: str
    rows_written: int  # newly produced this invocation
    rows_skipped: int  # already present from a prior, interrupted invocation
    rows_total: int  # rows_written + rows_skipped + whatever this run_dir already held beyond them
