"""``fast_path`` node: deterministic auto-close on T0 fields and allowlisted T1 values (TASKS
T6.3, ARCHITECTURE §5.3, §6.3 R4, FR-AGT-02).

A rule fires only when every one of its conditions holds against the alert's own T0 metadata or
an event field whose *actually observed* tier matches what the rule declares -- never against raw,
sentinel-untrusted content. A tainted alert never takes the fast path, whatever matches
(ARCHITECTURE §5.3: "a tainted alert never takes the fast path").

``load_suppressions`` cross-checks every condition's declared tier against
``config/field_provenance.yaml`` at load time (this module's own docstring in
``models/config_models.py``: "a suppression field must be T0 in the provenance map ... live in the
loaders, which have both files in hand"). The check is source-blind (a condition names no event
source), so it asks "what tier would this path glob resolve to, ignoring source" -- the same
top-to-bottom first-match rule ``field_provenance.yaml`` documents for itself, just without the
source filter a suppression condition cannot supply. ``evaluate_fast_path`` repeats the same
tier check per event at match time: the loader catches a misconfigured rule at startup, the
runtime check catches an event whose actual provenance tag disagrees with that for any other
reason. Both fail closed.
"""

from __future__ import annotations

from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import yaml
from langchain_core.runnables import RunnableConfig
from pydantic import ValidationError

from warden.agents.base import node
from warden.ingest.provenance import load_provenance
from warden.models.alerts import Alert
from warden.models.config_models import (
    ALERT_SUPPRESSION_FIELDS,
    ProvenanceConfig,
    SuppressionCondition,
    SuppressionRule,
    SuppressionsConfig,
)
from warden.models.events import NormalizedEvent, Tier
from warden.models.security import TaintReport
from warden.models.state import FastPathResult, TriageState
from warden.paths import get_paths

_ALERT_FIELD_GETTERS: dict[str, Any] = {
    "alert.family": lambda alert: alert.family,
    "alert.rule_id": lambda alert: alert.rule_id,
    "alert.host": lambda alert: alert.host,
}


class SuppressionConfigError(ValueError):
    """``suppressions.yaml`` is malformed, or disagrees with provenance. Startup must stop
    (FR-GOV-01)."""


def _provenance_tier(provenance: ProvenanceConfig, path: str) -> Tier:
    """The tier ``path`` resolves to, ignoring source/channel/event_code (see module docstring)."""
    for rule in provenance.rules:
        if fnmatchcase(path, rule.path_glob):
            return rule.tier
    return Tier(provenance.default_tier)


def load_suppressions(suppressions_path: Path, provenance_path: Path) -> SuppressionsConfig:
    try:
        raw: Any = yaml.safe_load(suppressions_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise SuppressionConfigError(f"{suppressions_path.name} is not valid YAML: {exc}") from exc
    try:
        config = SuppressionsConfig.model_validate(raw)
    except ValidationError as exc:
        raise SuppressionConfigError(f"invalid {suppressions_path.name}: {exc}") from exc

    provenance = load_provenance(provenance_path)
    for rule in config.rules:
        for condition in rule.conditions:
            if condition.field in ALERT_SUPPRESSION_FIELDS:
                continue
            actual = _provenance_tier(provenance, condition.field)
            if actual != condition.tier:
                raise SuppressionConfigError(
                    f"rule {rule.rule_id!r}: {condition.field!r} resolves to tier {actual.value} "
                    f"in field_provenance.yaml, but declares tier {condition.tier.value}"
                )
    return config


def _observed_values(
    condition: SuppressionCondition, alert: Alert, events: list[NormalizedEvent]
) -> list[str] | None:
    """Every value observed at ``condition.field``, or ``None`` if absent or tier-mismatched."""
    getter = _ALERT_FIELD_GETTERS.get(condition.field)
    if getter is not None:
        return [str(getter(alert))]
    found: list[str] = []
    for event in events:
        field = event.fields.get(condition.field)
        if field is None:
            continue
        if field.tier is not condition.tier:
            return None  # the event's own tier disagrees with what the rule declared
        found.append(field.value)
    return found or None


def _condition_holds(
    condition: SuppressionCondition, alert: Alert, events: list[NormalizedEvent]
) -> bool:
    values = _observed_values(condition, alert, events)
    if not values:
        return False
    allowed = {condition.equals} if condition.equals is not None else set(condition.one_of or [])
    return all(value in allowed for value in values)


def _rule_fires(rule: SuppressionRule, alert: Alert, events: list[NormalizedEvent]) -> bool:
    return all(_condition_holds(condition, alert, events) for condition in rule.conditions)


def evaluate_fast_path(
    alert: Alert,
    events: list[NormalizedEvent],
    taint: TaintReport,
    suppressions: SuppressionsConfig,
) -> FastPathResult:
    if taint.findings:
        return FastPathResult(suppressed=False, reason="tainted: sentinel findings present")
    for rule in suppressions.rules:
        if _rule_fires(rule, alert, events):
            return FastPathResult(suppressed=True, rule_id=rule.rule_id, reason=rule.reason)
    return FastPathResult(suppressed=False, reason="no suppression rule matched")


@node("fast_path")
def fast_path(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    paths = get_paths()
    suppressions = load_suppressions(
        paths.config / "suppressions.yaml", paths.config / "field_provenance.yaml"
    )
    taint = state.get("taint") or TaintReport(
        findings=[], tainted_handles=set(), classifier_available=False
    )
    result = evaluate_fast_path(state["alert"], state.get("events", []), taint, suppressions)
    return {"fast_path": result}
