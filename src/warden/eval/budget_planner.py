"""Budget planner: estimate LLM calls/tokens for an eval run before spending any quota on it
(TASKS T9.4, REQUIREMENTS §6.6, FR-EVAL-08).

The call-count estimate is derived from the project's own, already-shipped graph shape and retry
cap, not guessed from historical traffic (none exists yet -- T9.1's bench has no real labels, so
no real run has ever happened):

- A baseline config (``baseline != "none"``) never touches the graph at all -- exactly one
  ``baseline``-role call per alert (``baselines/single_agent.py``'s ``run_b0``/``run_b1``).
- A graph config (``baseline == "none"``) calls ``field_analyst`` (unless ``use_field_analyst`` is
  off) and ``behavioral_analyst`` exactly once per alert; neither ``citation_verifier`` nor
  ``gate`` ever calls an LLM (CLAUDE.md rule 2 -- both are deterministic). ``adjudicator`` is
  called once, plus one retry if ``citation_verifier`` asks for a fix and the case is still under
  ``routing.py``'s own ``verify_attempts < 2`` cap -- a real, already-shipped cap, not a guess, so
  the estimate is a ``(min, max)`` range, never a fabricated single number. The W-verify ablation
  (``use_verifier=False``) accepts every claim on the first pass
  (``eval.ablations.citation_verifier_accept_as_is``), so it never retries: exactly one
  ``adjudicator`` call, not a range.

Each role's estimate is checked against its *primary* route (the first entry in that role's
``config/models.yaml`` chain) -- what the router actually calls absent a fallback. Token usage is
reported as a conservative upper bound (``calls_max * route.max_tokens``, the requested output cap
per call), not a measured average: no real run exists yet to measure one. FR-EVAL-08's own
acceptance criterion ("planner output matches actual calls within ±15% on dev split") can only be
checked once T9.1's real dev split and a real recorded run both exist -- this module intentionally
does not pretend to satisfy that by itself.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from warden.llm.budget import Budget
from warden.models.config_models import EvalConfig, ModelRoute, ModelsConfig

# Roles an eval config calls, besides "baseline" -- citation_verifier and gate are deliberately
# absent: neither one ever reaches an LLM (CLAUDE.md rule 2).
_FIXED_GRAPH_ROLE = "behavioral_analyst"
_RETRY_CAPPED_ROLE = "adjudicator"
_OPTIONAL_ROLE = "field_analyst"


class BudgetPlannerError(RuntimeError):
    """An eval config YAML is malformed, or names a role with no chain in ``models.yaml``."""


def load_eval_config(path: Path) -> EvalConfig:
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise BudgetPlannerError(f"{path.name} is not valid YAML: {exc}") from exc
    except OSError as exc:
        raise BudgetPlannerError(f"could not read {path}: {exc}") from exc
    try:
        return EvalConfig.model_validate(raw)
    except ValidationError as exc:
        raise BudgetPlannerError(f"invalid {path.name}: {exc}") from exc


def estimate_calls(eval_config: EvalConfig, *, n_alerts: int) -> dict[str, tuple[int, int]]:
    """``{role: (calls_min, calls_max)}`` across ``n_alerts``, from the config's own shape."""
    if eval_config.baseline != "none":
        return {"baseline": (n_alerts, n_alerts)}
    calls: dict[str, tuple[int, int]] = {_FIXED_GRAPH_ROLE: (n_alerts, n_alerts)}
    if eval_config.use_field_analyst:
        calls[_OPTIONAL_ROLE] = (n_alerts, n_alerts)
    calls[_RETRY_CAPPED_ROLE] = (
        (n_alerts, n_alerts) if not eval_config.use_verifier else (n_alerts, n_alerts * 2)
    )
    return calls


class RoleEstimate:
    """One role's call/token estimate against its primary (first-in-chain) route."""

    def __init__(self, *, role: str, route: ModelRoute, calls_min: int, calls_max: int) -> None:
        self.role = role
        self.route = route
        self.calls_min = calls_min
        self.calls_max = calls_max

    @property
    def tokens_max(self) -> int:
        return self.calls_max * self.route.max_tokens


def estimate_run(
    eval_config: EvalConfig, models_config: ModelsConfig, *, n_alerts: int
) -> list[RoleEstimate]:
    estimates: list[RoleEstimate] = []
    for role, (calls_min, calls_max) in estimate_calls(eval_config, n_alerts=n_alerts).items():
        chain = models_config.roles.get(role)
        if not chain:
            raise BudgetPlannerError(f"role {role!r} has no configured chain in models.yaml")
        estimates.append(
            RoleEstimate(role=role, route=chain[0], calls_min=calls_min, calls_max=calls_max)
        )
    return estimates


class BudgetCheck:
    """Whether one role's worst-case call count fits its primary route's quota *right now*."""

    def __init__(
        self, *, role: str, provider: str, model: str, calls_max: int, remaining_rpd: int
    ) -> None:
        self.role = role
        self.provider = provider
        self.model = model
        self.calls_max = calls_max
        self.remaining_rpd = remaining_rpd

    @property
    def fits(self) -> bool:
        return self.calls_max <= self.remaining_rpd


def check_budget(estimates: list[RoleEstimate], budget: Budget) -> list[BudgetCheck]:
    """Does not reserve anything. A real run still spends through :meth:`Budget.reserve`
    call-by-call; this is a pre-flight read of what is left right now, so a long run can still
    exhaust quota partway through for reasons this snapshot cannot see (another process spending
    concurrently, a day boundary crossing mid-run)."""
    checks = []
    for estimate in estimates:
        remaining = budget.remaining(estimate.route)
        remaining_rpd = remaining["rpd"]
        assert remaining_rpd is not None  # rpd is always int -- Budget.remaining's own body
        checks.append(
            BudgetCheck(
                role=estimate.role,
                provider=estimate.route.provider,
                model=estimate.route.model,
                calls_max=estimate.calls_max,
                remaining_rpd=remaining_rpd,
            )
        )
    return checks
