"""Alerts produced by detection (ARCHITECTURE §4.2)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


class Alert(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    rule_id: str  # Sigma rule UUID, or "WARDEN-CUSTOM-..." for threshold detectors
    rule_title: str
    rule_level: Literal["informational", "low", "medium", "high", "critical"]
    rule_tags: list[str]  # e.g. ["attack.execution", "attack.t1059.001"]
    family: str  # playbook family from config/alert_families.yaml (T0 mapping by rule)
    host: str
    first_seen: datetime
    last_seen: datetime
    trigger_event_ids: list[str]
    context_event_ids: list[str]
