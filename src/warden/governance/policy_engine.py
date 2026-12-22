"""Load and validate ``config/policy.yaml`` (ARCHITECTURE §7, FR-GOV-01).

A policy that fails validation stops startup with a message that names the field. The loader never
falls back to defaults, because a silently defaulted policy would weaken the gate (NFR-05).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from warden.models.config_models import ActionSpec, PolicyConfig


class PolicyError(Exception):
    """Raised at startup when the policy file is unreadable or invalid."""


@dataclass(frozen=True)
class LoadedPolicy:
    config: PolicyConfig
    sha256: str  # hash of the raw file bytes, recorded in every case ledger entry
    path: Path

    def action_spec(self, name: str) -> ActionSpec | None:
        return self.config.action(name)


def _summarise(error: ValidationError) -> str:
    parts: list[str] = []
    for item in error.errors():
        location = ".".join(str(part) for part in item["loc"]) or "policy"
        parts.append(f"{location}: {item['msg']}")
    return "; ".join(parts)


def load_policy(path: Path) -> LoadedPolicy:
    raw = path.read_bytes()
    try:
        data: Any = yaml.safe_load(raw.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise PolicyError(f"{path}: not valid YAML: {exc}") from exc
    try:
        config = PolicyConfig.model_validate(data)
    except ValidationError as exc:
        raise PolicyError(f"{path}: invalid policy: {_summarise(exc)}") from exc
    return LoadedPolicy(config=config, sha256=hashlib.sha256(raw).hexdigest(), path=path)
