"""WARDEN-Bench labelling and manifest models (REQUIREMENTS §6.2, ARCHITECTURE §13, TASKS T9.1).

``BenchLabel`` is never assigned by guessing: ``AutoLabelResult.label`` is ``None`` whenever the
auto-labeller cannot confirm a label from dataset provenance alone (an unknown source, an attack
source with no verified ATT&CK technique on file, or rule tags inconsistent with it) -- such an
alert needs a human's row in the manual-labels CSV instead. ``suspicious`` is never auto-assigned
at all; REQUIREMENTS §6.2 defines it as a human judgement call from the start.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

BenchLabel = Literal["malicious", "benign", "suspicious"]
BenchSplit = Literal["dev", "test"]


class AutoLabelResult(BaseModel):
    """One alert's auto-labelling outcome. ``reason`` is always set, even on a confident label, so
    a human reviewing the bench can see *why* without re-deriving it from the dataset config."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    label: BenchLabel | None
    reason: str


class ManualLabelRow(BaseModel):
    """One row of a reviewer's CSV import. ``reviewer_id == "resolved"`` is the sentinel for the
    authoritative row that breaks a tie between the two independent reviewers."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    reviewer_id: str
    label: BenchLabel
    note: str = ""


class KappaResult(BaseModel):
    """Cohen's kappa between the two independent reviewers, over the alerts both of them rated.
    ``kappa`` is ``None`` (not zero, not omitted) when that overlap is empty -- a normal,
    in-progress state while reviewers are still working independently, not a failure."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kappa: float | None
    n_items: int = Field(ge=0)
    rater_a: str
    rater_b: str


class ManualLabelResolution(BaseModel):
    """The result of reconciling every reviewer row for one CSV import."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    resolved: dict[str, BenchLabel]
    unresolved_alert_ids: list[str] = Field(default_factory=list)
    kappa: KappaResult


class LabelConflict(BaseModel):
    """An alert where dataset-provenance auto-labelling and a human's manual label disagree.
    Never resolved silently -- the auto label wins in the frozen manifest (it is the more
    objective of the two, per REQUIREMENTS §6.2's own definitions), but the conflict is always
    reported so a human can check whether the *auto* label is the one that is actually wrong."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    auto_label: BenchLabel
    manual_label: BenchLabel


class BenchItem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    family: str
    label: BenchLabel
    split: BenchSplit
    sha256: str


class BenchManifest(BaseModel):
    """Frozen with ``eval/bench_builder.py:freeze`` (REQUIREMENTS §6.2 step 7): canonical JSON so
    a rebuild from the same inputs and seed is bit-identical."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    generator_seed: int
    created_at: str
    items: list[BenchItem]


class BenchBuildReport(BaseModel):
    """What one ``build_manifest`` call produced, plus everything it could *not* decide on its
    own -- alerts with neither an auto nor a manual label, and auto/manual disagreements. Both
    lists are what "keep T9.1 marked incomplete until the required real labels exist" means in
    practice: this report is how a human sees exactly what is still missing. ``kappa`` carries
    REQUIREMENTS §6.2's "Cohen's kappa reported" through even when no manual-labels CSV was given
    at all (``kappa=None, n_items=0`` in that case, not an error)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    manifest: BenchManifest
    missing_label_alert_ids: list[str] = Field(default_factory=list)
    conflicts: list[LabelConflict] = Field(default_factory=list)
    kappa: KappaResult
