"""Evidence items, citations and knowledge-base chunks (ARCHITECTURE §4.5, §9)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from warden.models.events import Tier


class EvidenceItem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_id: str  # "EV-003"
    kind: Literal[
        "event_field",
        "process_tree",
        "prior_alerts",
        "ti_ip",
        "ti_hash",
        "ti_domain",
        "asset",
        "field_analysis",
        "injection_finding",
        "kb",
        "logon_history",
        "unavailable",
    ]
    handles: list[str]  # fields this evidence is about
    summary: dict[str, Any]  # structured, enum/numeric only; built by code, not by an LLM
    tier: Tier  # minimum trust of everything it depends on
    source_tool: str | None = None  # "intel.virustotal_ip"
    sha256: str  # hash of the canonical summary


class EvidenceRef(BaseModel):
    """A citation to evidence: exactly one of ``evidence_id`` or ``handle``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_id: str | None = None
    handle: str | None = None  # resolves to (event_id, path, span) by the verifier

    @model_validator(mode="after")
    def _exactly_one(self) -> EvidenceRef:
        if (self.evidence_id is None) == (self.handle is None):
            raise ValueError("set exactly one of evidence_id or handle")
        return self


class KBRef(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: Literal["attack", "sigma", "atlas"]
    ref_id: str  # "T1059.001", Sigma UUID, "AML.T0051.001"
    chunk_id: str


class KBChunk(BaseModel):
    """One retrievable passage. Built from ATT&CK, Sigma or ATLAS sources (ARCHITECTURE §9)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chunk_id: str  # f"{source}:{ref_id}:{n}"
    source: Literal["attack", "sigma", "atlas"]
    ref_id: str
    title: str
    text: str = Field(max_length=2400)
    tactics: list[str] = Field(default_factory=list)
    deprecated: bool = False
    url: str | None = None
