"""SecAlertBench records and their vocabulary (docs/BENCH_V2_DATA_FINDINGS.md §2, appendix A)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from warden.models.facts import ExternalAttackType, ExternalKillChain


class SecAlertRecord(BaseModel):
    """One record of ``secalertbench.json``. Every text value is untrusted.

    All 19 keys are required. The HTTP values are null in the few records that are not HTTP.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    label: Literal["Attack", "Non-Attack"] = Field(alias="Label")
    rule_name: str
    attack_type: str
    kill_chain_all: str
    proto: str
    method: str | None
    host: str | None
    uri: str | None
    parameter: str | None
    xff: str | None
    req_header: str | None
    req_body: str | None
    rsp_header: str | None
    rsp_body: str | None
    rsp_status: int | None
    sip: str
    dip: str
    sport: int
    dport: int

    @field_validator("*", mode="before")
    @classmethod
    def _encodable(cls, value: object) -> object:
        """JSON can carry a lone surrogate, which has no UTF-8 form. It becomes ``?``."""
        if isinstance(value, str):
            return value.encode("utf-8", "replace").decode("utf-8")
        return value


class SecAlertVocab(BaseModel):
    """``config/secalert_vocab.yaml``: the source strings and the enum each one maps to."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    attack_type: dict[str, ExternalAttackType]
    kill_chain: dict[str, ExternalKillChain]
