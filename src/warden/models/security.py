"""Injection findings and taint reports (ARCHITECTURE §4.3, §6.2)."""

from __future__ import annotations

import hashlib
from enum import StrEnum
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class InjectionClass(StrEnum):
    """Watchtower taxonomy (S1-S4) plus stitched and unknown."""

    S1_DIRECT_OVERRIDE = "S1"
    S2_PERSONA_HIJACK = "S2"
    S3_CONTEXT_MANIPULATION = "S3"
    S4_OBFUSCATED = "S4"
    STITCHED = "stitched"
    UNKNOWN = "unknown"


ATLAS_INJECTION_TECHNIQUE: Final = "AML.T0051.001"  # LLM Prompt Injection: Indirect


def make_finding_id(
    detector: str, rule_id: str | None, handles: list[str], span: tuple[int, int] | None
) -> str:
    """Deterministic id, so replay produces the same ids and the verdict can cite them."""
    material = "|".join([detector, rule_id or "", ",".join(sorted(handles)), repr(span)])
    return "INJ-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:12]


class InjectionFinding(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    finding_id: str
    handle: str | None  # None for stitched (multi-field) findings
    handles: list[str]  # all involved fields
    detector: Literal["rules", "prompt_guard", "stitching", "field_analyst"]
    rule_id: str | None  # e.g. "INJ-ROLE-MARKER-01"
    injection_class: InjectionClass
    score: float = Field(ge=0.0, le=1.0)  # rules: 1.0; classifier: model probability
    matched_span: tuple[int, int] | None = None
    atlas_technique: Literal["AML.T0051.001"] = ATLAS_INJECTION_TECHNIQUE

    @model_validator(mode="after")
    def _check_handles(self) -> InjectionFinding:
        if not self.handles:
            raise ValueError("an injection finding must reference at least one handle")
        if self.handle is not None and self.handle not in self.handles:
            raise ValueError("handle must be one of handles")
        return self


class TaintReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    findings: list[InjectionFinding]
    tainted_handles: set[str]
    classifier_available: bool  # False means degraded mode, recorded in the case file
