"""ATT&CK technique catalogue: the status-aware index the verifier and retriever read (ARCH §9).

Revoked and deprecated techniques stay in the catalogue with their status, so a citation of a
retired id can be reported as such. Only active techniques are chunked for retrieval.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from warden.models.field_analysis import BehaviorTag


class AttackTactic(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    attack_id: str  # "TA0005"
    name: str  # "Stealth"
    shortname: str  # "stealth"


class AttackTechnique(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    attack_id: str  # "T1059.001"
    stix_id: str
    name: str
    status: Literal["active", "deprecated", "revoked"]
    is_subtechnique: bool
    parent_id: str | None = None
    tactic_ids: list[str]  # ATT&CK ids, kill-chain order
    tactic_names: list[str]
    description: str  # cleaned of citation markers; paragraphs separated by a blank line
    detection: str = ""  # detection strategy names and analytic descriptions, cleaned
    replaced_by: str | None = None  # set for revoked techniques that point at a successor
    url: str | None = None


class AtlasEntry(BaseModel):
    """A hand-curated ATLAS technique (AML.T0051 family), written in our own words (ARCH §9)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    technique_id: str = Field(pattern=r"^AML\.T0051(\.00[0-2])?$")
    name: str
    parent_id: str | None = None
    summary: str = Field(max_length=600)
    url: str = Field(pattern=r"^https://atlas\.mitre\.org/techniques/AML\.T0051(\.00[0-2])?$")


class AttackCatalog(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str  # "19.2"
    tactics: dict[str, AttackTactic]  # keyed by attack_id
    techniques: dict[str, AttackTechnique]  # keyed by attack_id, all statuses


class IndexReport(BaseModel):
    """What one `warden kb build` produced. Counts show whether the embedding cache was used."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    collection: str
    chunks: int
    points: int
    embedding_calls: int  # provider requests made in this run; 0 when every vector was cached
    texts_embedded: int  # texts sent to the provider in this run
    embedding_model: str  # every vector in the index comes from this one model (never mixed)
    qdrant_path: str


class KBHit(BaseModel):
    """One chunk returned by hybrid retrieval, with its fused (RRF) score."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chunk_id: str
    source: Literal["attack", "sigma", "atlas"]
    ref_id: str
    title: str
    score: float


class EvalCase(BaseModel):
    """A labelled retrieval query. It is a hit when any expected id is in the top-k references."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    query: str = Field(min_length=1, max_length=500)
    expected: list[str] = Field(min_length=1)


class EvalQueryResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    query: str
    expected: list[str]
    retrieved: list[str]  # the top-k distinct ref_ids, in rank order
    hit: bool


class RecallReport(BaseModel):
    """Recall@k over a labelled query set. Only the counts and the measured value are recorded."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    k: int
    queries: int
    hits: int
    recall_at_k: float
    embedding_model: str  # the query vectors came from this model, the same one as the index
    results: list[EvalQueryResult]


class BehaviorTechniqueMap(BaseModel):
    """config/behavior_technique_map.yaml: every BehaviorTag -> candidate ATT&CK or ATLAS ids."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mapping: dict[BehaviorTag, list[str]]
