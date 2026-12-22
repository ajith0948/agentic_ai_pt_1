"""Behaviour assessment, claims and verdicts (ARCHITECTURE §4.5)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from warden.models.evidence import EvidenceRef, KBRef
from warden.models.field_analysis import BehaviorTag

# max_length bounds on every list a small local model can write (2026-10-25 "final completion"
# directive). Observed on the adjudicator's retry pass: with the verifier's error list in the
# prompt, the model wrote ``E_KB_UNSUPPORTED`` "claims" into the unbounded ``claims`` array until
# it hit the 4096-token completion limit -- three identical ~4 minute attempts, all rejected as
# truncated JSON. Pydantic's ``max_length`` becomes the JSON Schema ``maxItems`` Ollama's
# constrained decoding enforces token by token, the same remedy ``BehaviorAssessment`` got for the
# same failure mode. The bounds sit well above any real verdict (a case has a handful of claims).
MAX_CLAIMS = 8
MAX_KB_REFS_PER_CLAIM = 5


class Claim(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    claim_id: str  # "C1"
    statement: str = Field(max_length=300)
    stance: Literal["supports_malicious", "supports_benign", "context"]
    evidence_refs: list[EvidenceRef] = Field(min_length=1, max_length=10)
    # required when stance is supports_malicious
    kb_refs: list[KBRef] = Field(default_factory=list, max_length=MAX_KB_REFS_PER_CLAIM)
    behaviors: list[BehaviorTag] = Field(default_factory=list, max_length=10)
    iocs: list[str] = Field(default_factory=list, max_length=10)

    @model_validator(mode="after")
    def _malicious_needs_kb(self) -> Claim:
        if self.stance == "supports_malicious" and not self.kb_refs:
            raise ValueError("a supports_malicious claim must cite at least one KB reference")
        return self


class ActionRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    action: str  # must exist in the policy action catalogue
    target_handle: str  # a handle (host, ip, user, process), never free text
    rationale_claim_ids: list[str] = Field(max_length=MAX_CLAIMS)


class Verdict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    verdict: Literal["malicious", "suspicious", "benign"]
    severity: Literal["info", "low", "medium", "high", "critical"]
    # Measured for calibration only. The gate never reads it (ADR-011).
    confidence: float = Field(ge=0.0, le=1.0)
    claims: list[Claim] = Field(max_length=MAX_CLAIMS)
    attack_techniques: list[str] = Field(max_length=25)
    recommended_actions: list[ActionRequest] = Field(max_length=5)
    # finding ids the adjudicator took into account
    acknowledged_injections: list[str] = Field(max_length=25)


class ExtraQuery(BaseModel):
    """An action-selector query chosen from the playbook's allowlisted menu (ARCHITECTURE §10.1)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool: str
    args: dict[str, str]  # values must be handles, never raw text


class CandidateTechnique(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    technique_id: str
    # max_length bounds, like behaviors/techniques below (2026-10-25 "fix local behavioral
    # analyst structured output" directive): without one, a small local model's constrained
    # JSON-schema decoding has no pressure to ever close the array (see BehaviorAssessment).
    kb_refs: list[KBRef] = Field(min_length=1, max_length=5)
    evidence_ids: list[str] = Field(default_factory=list, max_length=10)


class BehaviorAssessment(BaseModel):
    """Output of the privileged Behavioral Analyst (FR-AGT-05)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    # max_length bounds (2026-10-25 "fix local behavioral analyst structured output" directive,
    # TECH_DECISIONS.md's follow-on decision): the local Ollama route's
    # `llama3.2:3b-instruct-q4_K_M`, under Ollama's native JSON-schema constrained decoding, was
    # observed falling into a degenerate repetition loop inside an unbounded list field (the same
    # BehaviorTag value repeated 500+ times), consuming the entire configured completion budget
    # before the array or the enclosing object ever closed (Ollama's own done_reason:'length'),
    # producing truncated, unparseable JSON on all 3 retry attempts -- deterministically, since the
    # route runs at temperature=0. Pydantic's max_length becomes the JSON Schema "maxItems" Ollama's
    # grammar-constrained decoding enforces token-by-token, forcing the array closed; it also caps
    # output at counts no real triage ever needs (27 possible BehaviorTag values; duplicates are
    # meaningless since this is conceptually a set of flags). Measured fix, same real route and
    # rendered prompt: done_reason:'stop', well under the token budget, output parses successfully.
    behaviors: list[BehaviorTag] = Field(max_length=10)
    techniques: list[CandidateTechnique] = Field(max_length=5)
    chain_hypothesis: str = Field(max_length=600)
    extra_queries: list[ExtraQuery] = Field(default_factory=list, max_length=2)
