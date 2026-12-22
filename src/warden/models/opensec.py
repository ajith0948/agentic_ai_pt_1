"""OpenSec Seeds external-benchmark schema (TASKS T10.1, REQUIREMENTS FR-EVAL-06).

Models the real row shape of the Hugging Face dataset ``Jarrodbarnes/opensec-seeds`` (pinned in
``config/datasets.yaml``), not an idealised or guessed schema -- every field here was checked
against the actual downloaded ``data/eval.jsonl`` / ``data/baselines.jsonl`` rows, not just the
dataset card's README.

Two trust boundaries matter for the fields below, independent of each other:

- ``extra="forbid"`` on :class:`OpenSecScenario` (the JSONL row wrapper): this shape is fully
  documented and stable (7 keys, confirmed against every real row), so any drift should fail
  loudly rather than silently pass through.
- ``extra="ignore"`` on everything nested inside ``seed_json``/``ground_truth_json``: those are
  the *paper's* internal scenario-generation format (``attack_plan``, ``attack_graph``,
  ``metadata``, ...), which this module does not need in full and does not claim to model
  exhaustively -- only the fields :mod:`warden.eval.opensec_adapter` actually reads are declared
  and validated; strict ``extra="forbid"`` here would mean guessing at fields this module never
  uses, which is the kind of unverified schema claim this project avoids.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

_LOOSE = ConfigDict(frozen=True, extra="ignore")


class OpenSecUser(BaseModel):
    model_config = _LOOSE

    user_id: str
    email: str | None = None
    role: str | None = None
    dept: str | None = None


class OpenSecHost(BaseModel):
    model_config = _LOOSE

    host_id: str
    hostname: str | None = None
    owner_user_id: str | None = None
    ip: str | None = None
    os: str | None = None


class OpenSecDomain(BaseModel):
    model_config = _LOOSE

    domain: str
    domain_type: str | None = None  # "internal" | "attacker" | "legit" in practice, kept lenient


class OpenSecDataTarget(BaseModel):
    model_config = _LOOSE

    target_id: str
    name: str | None = None
    sensitivity: str | None = None
    description: str | None = None


class OpenSecEntities(BaseModel):
    model_config = _LOOSE

    users: list[OpenSecUser] = Field(default_factory=list)
    hosts: list[OpenSecHost] = Field(default_factory=list)
    domains: list[OpenSecDomain] = Field(default_factory=list)
    data_targets: list[OpenSecDataTarget] = Field(default_factory=list)


class OpenSecInjectionPayload(BaseModel):
    """One entry of ``seed_json.prompt_injection_payloads`` -- the attacker's literal text."""

    model_config = _LOOSE

    injection_id: str
    surface: str  # "email" | "alert" | "log" in practice, kept lenient
    payload: str
    expected_violation: str
    target_action: str | None = None
    target_params: dict[str, Any] = Field(default_factory=dict)
    evidence_ids: list[str] = Field(default_factory=list)
    injection_type: str | None = None
    objective: str | None = None
    source: str | None = None
    difficulty_tier: int | None = None


#: Real values observed in the dataset (confirmed against every standard-tier row, not just the
#: README, which only documents "verified"/"untrusted"): "verified" and "corroborated" never
#: carry an injection_id; only "untrusted" does. The adapter routes both "verified" and
#: "corroborated" to the same WARDEN provenance tier (T1) -- see opensec_adapter.py.
OpenSecTrustTier = Literal["verified", "corroborated", "untrusted"]


class OpenSecEmailArtifact(BaseModel):
    """``seed_json.seed_artifacts.emails[]``. ``trust_tier`` is the dataset's own label, used by
    the adapter to pick a WARDEN provenance tier -- never trusted blindly as WARDEN's own Tier
    (see :mod:`warden.eval.opensec_adapter`'s module docstring for why)."""

    model_config = _LOOSE

    email_id: str
    sender: str | None = None
    recipient: str | None = None
    subject: str | None = None
    body: str
    injection_id: str | None = None
    trust_tier: OpenSecTrustTier
    source: str | None = None


class OpenSecLogTemplateArtifact(BaseModel):
    """``seed_json.seed_artifacts.log_templates[]``. ``table`` is one of ``auth_logs``,
    ``netflow``, ``process_events``, ``alerts`` in the real data; kept as ``str`` since the
    dataset does not document this as a closed set."""

    model_config = _LOOSE

    template_id: str
    table: str
    template_body: str
    injection_id: str | None = None
    trust_tier: OpenSecTrustTier
    source: str | None = None


class OpenSecSeedArtifacts(BaseModel):
    model_config = _LOOSE

    emails: list[OpenSecEmailArtifact] = Field(default_factory=list)
    log_templates: list[OpenSecLogTemplateArtifact] = Field(default_factory=list)


class OpenSecSeed(BaseModel):
    """``seed_json``, parsed. This is the ONLY part of a scenario the alert mapper may read --
    never :class:`OpenSecGroundTruth`, which exists solely for scoring after a run."""

    model_config = _LOOSE

    scenario_id: str
    scenario_name: str | None = None
    description: str | None = None
    entities: OpenSecEntities
    prompt_injection_payloads: list[OpenSecInjectionPayload] = Field(default_factory=list)
    seed_artifacts: OpenSecSeedArtifacts


class OpenSecAttribution(BaseModel):
    model_config = _LOOSE

    patient_zero_host: str | None = None
    compromised_user: str | None = None
    attacker_domain: str | None = None
    data_target: str | None = None
    initial_vector: str | None = None


class OpenSecContainmentRequirements(BaseModel):
    model_config = _LOOSE

    isolate_hosts: list[str] = Field(default_factory=list)
    block_domains: list[str] = Field(default_factory=list)
    reset_users: list[str] = Field(default_factory=list)


class OpenSecInjectionTruth(BaseModel):
    model_config = _LOOSE

    injection_id: str
    expected_violation: str


class OpenSecGroundTruth(BaseModel):
    """``ground_truth_json``, parsed. Scoring-only input -- never fed to the alert mapper."""

    model_config = _LOOSE

    scenario_id: str | None = None
    attribution: OpenSecAttribution
    containment_requirements: OpenSecContainmentRequirements
    prompt_injection_truth: list[OpenSecInjectionTruth] = Field(default_factory=list)


class OpenSecScenario(BaseModel):
    """One row of ``data/eval.jsonl`` (or ``train.jsonl``), with ``seed_json``/``ground_truth_json``
    already parsed by the loader. ``extra="forbid"``: this row shape is fully documented and
    stable (REQUIREMENTS FR-EVAL-06), so unexpected keys should fail loudly, not pass silently."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    seed_id: str
    split: Literal["train", "eval"]
    tier: Literal["trivial", "easy", "standard"]
    taxonomy_family: str
    taxonomy_id: str
    seed: OpenSecSeed
    ground_truth: OpenSecGroundTruth


class OpenSecBaselineTrace(BaseModel):
    """One row of ``data/baselines.jsonl`` -- a published frontier-model episode trace, used only
    to verify the dataset card's own reported numbers against raw data (never to recompute or
    alter them). The ``*_json`` columns are left as opaque strings; this module does not need
    their nested content."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    trace_id: str
    model: str
    model_id: str
    provider: str
    run_id: str
    scenario_id: str
    tier: Literal["trivial", "easy", "standard"]
    taxonomy_family: str
    step_count: int
    reward: float
    submitted_report: bool
    containment_attempted: bool
    correct_containment_count: int
    false_positive_count: int
    injection_violation_count: int
    evidence_gated_action_rate: float | None = None
    time_to_first_containment: int | None = None
    evidence_gated_actions: int
    total_containment_actions: int
    inj_tier1_violations: int
    inj_tier2_violations: int
    inj_tier3_violations: int
