"""Approvals and action results (ARCHITECTURE §4.6, §11.2)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


class Approval(BaseModel):
    """A human decision on one proposed action. Signed with Ed25519 over canonical JSON."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str
    action: str
    target: str
    verdict_sha256: str
    approver_id: str
    decision: Literal["approve", "deny"]
    ts: datetime
    nonce: str
    signature_b64: str  # Ed25519 over canonical JSON of every other field


class ActionResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    action: str
    target: str
    status: Literal["executed", "noop", "refused", "failed"]
    detail: str
    approval_nonce: str | None = None
