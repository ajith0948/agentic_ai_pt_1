"""Provenance tagging: field path -> trust tier (ARCHITECTURE §4.1, FR-ING-05, TASKS T1.4).

Rules come from ``config/field_provenance.yaml`` and are checked top to bottom. The first match
wins, and a field that no rule matches is T2. Matching is case-sensitive: Windows names are fixed,
and a case-insensitive match would let an attacker-chosen spelling dodge a rule.
"""

from __future__ import annotations

from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from warden.ingest.records import RawRecord
from warden.models.config_models import ProvenanceConfig, ProvenanceRule
from warden.models.events import Tier


class ProvenanceError(ValueError):
    """``field_provenance.yaml`` is malformed. Startup must stop (FR-GOV-01)."""


def load_provenance(path: Path) -> ProvenanceConfig:
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ProvenanceError(f"{path.name} is not valid YAML: {exc}") from exc
    try:
        return ProvenanceConfig.model_validate(raw)
    except ValidationError as exc:
        raise ProvenanceError(f"invalid {path.name}: {exc}") from exc


def _matches_text(value: str | None, pattern: str) -> bool:
    if value is None:
        return False
    if "*" in pattern:
        return fnmatchcase(value, pattern)
    return value == pattern


def _rule_matches(rule: ProvenanceRule, record: RawRecord, path: str) -> bool:
    if rule.source not in ("*", record.source):
        return False
    if rule.channel is not None and not _matches_text(record.channel, rule.channel):
        return False
    if rule.event_code is not None and record.event_code != rule.event_code:
        return False
    return fnmatchcase(path, rule.path_glob)


class ProvenanceTagger:
    def __init__(self, config: ProvenanceConfig) -> None:
        self._rules = config.rules
        self._default = Tier(config.default_tier)

    def tier_for(self, record: RawRecord, path: str) -> Tier:
        for rule in self._rules:
            if _rule_matches(rule, record, path):
                return rule.tier
        return self._default
