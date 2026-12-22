"""Eval budget planner: config loading, call-count estimation, and the pre-flight quota check
(TASKS T9.4, REQUIREMENTS §6.6, FR-EVAL-08). No network -- ``Budget`` is a local SQLite file.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from warden.eval.budget_planner import (
    BudgetPlannerError,
    check_budget,
    estimate_calls,
    estimate_run,
    load_eval_config,
)
from warden.llm.budget import Budget
from warden.llm.providers import load_models_config
from warden.models.config_models import EvalConfig, ModelRoute, ModelsConfig
from warden.paths import get_paths

SHIPPED_MODELS = get_paths().config / "models.yaml"


# ------------------------------------------------------------------------------- load_eval_config


def test_load_eval_config_reads_every_shipped_config() -> None:
    for name in (
        "w_full",
        "w_no_dual",
        "w_no_sentinel",
        "w_no_verify",
        "w_no_gate",
        "b0_naive",
        "b1_structured",
    ):
        config = load_eval_config(get_paths().config / "eval" / f"{name}.yaml")
        assert config.name == name


def test_load_eval_config_rejects_invalid_yaml(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("name: [unclosed", encoding="utf-8")
    with pytest.raises(BudgetPlannerError):
        load_eval_config(path)


def test_load_eval_config_rejects_schema_violation(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("name: x\nbaseline: not_a_real_baseline\n", encoding="utf-8")
    with pytest.raises(BudgetPlannerError):
        load_eval_config(path)


def test_load_eval_config_refuses_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(BudgetPlannerError):
        load_eval_config(tmp_path / "missing.yaml")


# ---------------------------------------------------------------------------------- estimate_calls


def test_estimate_calls_for_a_baseline_config_is_one_call_per_alert() -> None:
    config = EvalConfig(name="b0", baseline="b0")
    assert estimate_calls(config, n_alerts=10) == {"baseline": (10, 10)}


def test_estimate_calls_for_w_full_includes_field_analyst_and_a_retry_range() -> None:
    config = EvalConfig(name="w_full")
    calls = estimate_calls(config, n_alerts=10)
    assert calls["field_analyst"] == (10, 10)
    assert calls["behavioral_analyst"] == (10, 10)
    assert calls["adjudicator"] == (10, 20)  # up to one retry per alert (verify_attempts < 2)


def test_estimate_calls_for_w_no_dual_drops_field_analyst() -> None:
    config = EvalConfig(name="w_no_dual", use_field_analyst=False)
    calls = estimate_calls(config, n_alerts=10)
    assert "field_analyst" not in calls
    assert calls["behavioral_analyst"] == (10, 10)


def test_estimate_calls_for_w_no_verify_never_retries() -> None:
    config = EvalConfig(name="w_no_verify", use_verifier=False)
    calls = estimate_calls(config, n_alerts=10)
    assert calls["adjudicator"] == (10, 10)  # citation_verifier_accept_as_is never asks for a fix


def test_estimate_calls_for_w_no_sentinel_and_w_no_gate_is_unchanged_from_w_full() -> None:
    # Neither sentinel nor gate ever calls an LLM (CLAUDE.md rule 2), so disabling either one
    # changes nothing about the call-count estimate.
    full = estimate_calls(EvalConfig(name="w_full"), n_alerts=10)
    no_sentinel = estimate_calls(EvalConfig(name="w_no_sentinel", use_sentinel=False), n_alerts=10)
    no_gate = estimate_calls(EvalConfig(name="w_no_gate", use_gate=False), n_alerts=10)
    assert no_sentinel == full
    assert no_gate == full


# ------------------------------------------------------------------------------------ estimate_run


def test_estimate_run_against_the_real_shipped_models_config() -> None:
    models_config = load_models_config(SHIPPED_MODELS)
    estimates = estimate_run(EvalConfig(name="w_full"), models_config, n_alerts=5)
    roles = {e.role for e in estimates}
    assert roles == {"field_analyst", "behavioral_analyst", "adjudicator"}
    for estimate in estimates:
        assert estimate.route == models_config.roles[estimate.role][0]
        assert estimate.tokens_max == estimate.calls_max * estimate.route.max_tokens


def test_estimate_run_raises_if_a_role_has_no_chain() -> None:
    # ModelsConfig's own validator already refuses an empty chain or a missing required role at
    # construction time -- model_construct bypasses that to exercise estimate_run's own guard
    # directly, for the case a future role-name typo in budget_planner.py itself would hit.
    empty = ModelsConfig.model_construct(roles={"behavioral_analyst": [], "adjudicator": []})
    with pytest.raises(BudgetPlannerError):
        estimate_run(EvalConfig(name="w_full"), empty, n_alerts=1)


# ------------------------------------------------------------------------------------ check_budget


def _route(*, rpd: int) -> ModelRoute:
    return ModelRoute(
        provider="gemini",  # type: ignore[arg-type]
        model="fixture-model",
        max_tokens=512,
        timeout_s=10,
        rpm=1000,
        rpd=rpd,
    )


def test_check_budget_fits_when_quota_is_untouched(tmp_path: Path) -> None:
    shipped = load_models_config(SHIPPED_MODELS)
    models_config = shipped.model_copy(
        update={"roles": {**shipped.roles, "baseline": [_route(rpd=100)]}}
    )
    budget = Budget(tmp_path / "budget.sqlite")
    estimates = estimate_run(EvalConfig(name="b0", baseline="b0"), models_config, n_alerts=10)
    checks = check_budget(estimates, budget)
    assert len(checks) == 1
    assert checks[0].fits is True
    assert checks[0].remaining_rpd == 100


def test_check_budget_does_not_fit_once_quota_is_mostly_spent(tmp_path: Path) -> None:
    route = _route(rpd=5)
    models_config = ModelsConfig(
        roles={
            "field_analyst": [route],
            "behavioral_analyst": [route],
            "adjudicator": [route],
            "baseline": [route],
            "injection_classifier": [route],
            "embeddings": [route],
        }
    )
    budget = Budget(tmp_path / "budget.sqlite")
    for _ in range(4):
        budget.reserve(route, tokens=1)
    estimates = estimate_run(EvalConfig(name="b0", baseline="b0"), models_config, n_alerts=10)
    checks = check_budget(estimates, budget)
    assert checks[0].remaining_rpd == 1
    assert checks[0].calls_max == 10
    assert checks[0].fits is False


def test_check_budget_never_reserves_anything(tmp_path: Path) -> None:
    route = _route(rpd=100)
    models_config = ModelsConfig(
        roles={
            "field_analyst": [route],
            "behavioral_analyst": [route],
            "adjudicator": [route],
            "baseline": [route],
            "injection_classifier": [route],
            "embeddings": [route],
        }
    )
    budget = Budget(tmp_path / "budget.sqlite")
    estimates = estimate_run(EvalConfig(name="w_full"), models_config, n_alerts=10)
    check_budget(estimates, budget)
    # remaining() is unchanged by a planning pass -- only reserve() spends quota.
    assert budget.remaining(route)["rpd"] == 100
