"""Deterministic rule risk score per alert (ARCHITECTURE §17.4, FR-RSK-01).

The entity is ``alert.host``. Weights come from ``config/risk_score.yaml``. Rule tags are compared
against a closed list of ATT&CK tactic names, so technique, software and group tags never count.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from warden.models.alerts import Alert
from warden.models.risk import RiskWeights, RuleRisk

# "stealth" and "defense-impairment" are the names the curated Sigma rules use for the newer split
# of "defense-evasion".
TACTICS = frozenset(
    {
        "reconnaissance",
        "resource-development",
        "initial-access",
        "execution",
        "persistence",
        "privilege-escalation",
        "defense-evasion",
        "defense-impairment",
        "stealth",
        "credential-access",
        "discovery",
        "lateral-movement",
        "collection",
        "command-and-control",
        "exfiltration",
        "impact",
    }
)
_PREFIX = "attack."
_DECIMALS = 6  # keeps 0.45 + 0.10 * 2 equal to 0.65 for the threshold comparison
_MAX_EXTRA_RULES = 3
_MAX_EXTRA_TACTICS = 2


class RiskConfigError(ValueError):
    """config/risk_score.yaml is missing or malformed. Startup must stop (fail closed)."""


def load_weights(path: Path) -> RiskWeights:
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
        return RiskWeights.model_validate(raw)
    except (OSError, yaml.YAMLError, ValueError) as error:
        raise RiskConfigError(f"cannot load {path.name}: {error}") from error


def _tactics(alert: Alert) -> set[str]:
    found: set[str] = set()
    for tag in alert.rule_tags:
        lowered = tag.lower()
        if lowered.startswith(_PREFIX):
            name = lowered.removeprefix(_PREFIX).replace("_", "-")
            if name in TACTICS:
                found.add(name)
    return found


def neighbours_of(alert: Alert, alerts: Sequence[Alert], *, window: timedelta) -> list[Alert]:
    """Other alerts on the same host no more than ``window`` before or after this one.

    The distance is the gap between the two ``first_seen``..``last_seen`` spans. The alert itself
    and repeated alert ids are left out.
    """
    seen = {alert.alert_id}
    near: list[Alert] = []
    for other in alerts:
        if other.host != alert.host or other.alert_id in seen:
            continue
        gap = max(other.first_seen - alert.last_seen, alert.first_seen - other.last_seen)
        if gap <= window:
            seen.add(other.alert_id)
            near.append(other)
    return near


def score_alert(alert: Alert, neighbours: Sequence[Alert], weights: RiskWeights) -> RuleRisk:
    """Score one alert. ``neighbours`` is filtered again by host and window, so any list is safe."""
    window = timedelta(minutes=weights.window_minutes)
    scope = [alert, *neighbours_of(alert, neighbours, window=window)]
    distinct_rules = len({item.rule_id for item in scope})
    distinct_tactics = len(set[str]().union(*(_tactics(item) for item in scope)))
    level_weight = weights.level_weights[alert.rule_level]
    score = (
        level_weight
        + weights.rule_bonus * min(distinct_rules - 1, _MAX_EXTRA_RULES)
        + weights.tactic_bonus * max(0, min(distinct_tactics - 1, _MAX_EXTRA_TACTICS))
    )
    return RuleRisk(
        alert_id=alert.alert_id,
        score=round(min(1.0, score), _DECIMALS),
        level_weight=level_weight,
        distinct_rules=distinct_rules,
        distinct_tactics=distinct_tactics,
        repeats=sum(item.rule_id == alert.rule_id for item in scope),
    )
