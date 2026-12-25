"""The file of public rules used as clues on Windows alerts (ARCHITECTURE §17.14)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict


class ExpertRule(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str
    title: str
    author: str  # its licence asks for this
    level: Literal["high", "critical"]
    tactics: tuple[str, ...]
    fields: tuple[str, ...]
    where: str  # an SQL condition on the columns of one event


class ExpertRules(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: str
    licence: str
    version: str
    left_out: tuple[str, ...]  # rules that matched on a harmless learning computer
    rules: tuple[ExpertRule, ...]
