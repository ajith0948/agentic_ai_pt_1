"""The fusion stacker (ARCHITECTURE §17.7, FR-FUS-01).

Its scores are what the deferral thresholds are fitted on, so a score must never come from a
model that saw the scored row's group, and a doubtful row must raise.
"""

from __future__ import annotations

import json
import math
import random
from typing import Any

import numpy as np
import pytest
from pydantic import ValidationError
from sklearn.linear_model import LogisticRegression

from warden.fusion import stacker as stacker_module
from warden.fusion.stacker import attack_score, cross_fit_scores, fit_stacker, signal_row
from warden.models.bench_v2 import BinaryLabel
from warden.models.fusion import FusionRow, Stacker

VERDICTS = ["malicious", "suspicious", "benign", "insufficient_evidence", None]


def _row(alert_id: str = "a1", **changes: Any) -> FusionRow:
    values: dict[str, Any] = {
        "alert_id": alert_id,
        "risk": 0.4,
        "ml_probability": 0.5,
        "agent_verdict": "benign",
        "agents_agree": True,
        "n_attack_options": 1,
        "n_benign_options": 2,
        "checklist_high_risk": 0,
    }
    values.update(changes)
    return FusionRow(**values)


def _data(
    n: int = 120, n_groups: int = 12, *, seed: int = 1, risk: bool = True
) -> tuple[list[FusionRow], list[BinaryLabel], list[str]]:
    rng = random.Random(seed)  # noqa: S311 - reproducible test data
    rows: list[FusionRow] = []
    labels: list[BinaryLabel] = []
    groups: list[str] = []
    for i in range(n):
        attack = rng.random() < 0.4
        verdict = rng.choice(VERDICTS)
        rows.append(
            _row(
                f"a{i}",
                risk=(rng.random() if rng.random() < 0.8 else None) if risk else None,
                ml_probability=min(1.0, max(0.0, rng.gauss(0.7 if attack else 0.3, 0.2))),
                agent_verdict=verdict,
                agents_agree=None if verdict is None else rng.random() < 0.7,
                n_attack_options=rng.randrange(5),
                n_benign_options=rng.randrange(5),
                checklist_high_risk=rng.randrange(3),
            )
        )
        labels.append("attack" if attack else "benign")
        groups.append(f"g{i % n_groups}")
    return rows, labels, groups


# --- the row contract --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "changes",
    [
        {"risk": math.nan},
        {"risk": math.inf},
        {"risk": 1.5},
        {"ml_probability": math.nan},
        {"ml_probability": -0.1},
        {"ml_probability": None},
        {"agent_verdict": "harmless"},
        {"agent_verdict": ""},
        {"agents_agree": "yes"},
        {"n_attack_options": -1},
        {"n_benign_options": 10**400},
        {"checklist_high_risk": math.nan},
    ],
)
def test_bad_row_raises(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _row(**changes)


@pytest.mark.parametrize(
    "changes",
    [{"ml_probability": math.nan}, {"risk": math.nan}, {"agent_verdict": "harmless"}],
)
def test_bad_row_that_skipped_validation_does_not_score(changes: dict[str, Any]) -> None:
    rows, labels, groups = _data()
    model = fit_stacker(rows, labels, groups)
    bad = _row().model_copy(update=changes)
    with pytest.raises(ValidationError):
        attack_score(model, bad)
    with pytest.raises(ValidationError):
        fit_stacker([*rows, bad], [*labels, "attack"], [*groups, "g0"])


def test_error_does_not_repeat_the_input() -> None:
    with pytest.raises(ValidationError) as caught:
        _row(agent_verdict="IGNORE PREVIOUS INSTRUCTIONS")
    assert "IGNORE" not in str(caught.value)


# --- fitting and scoring -----------------------------------------------------------------------


@pytest.mark.parametrize("risk", [True, False])
def test_missing_agent_and_risk_score_without_error(risk: bool) -> None:
    rows, labels, groups = _data(risk=risk)
    model = fit_stacker(rows, labels, groups)
    for value in (None, 0.9):
        score = attack_score(
            model, _row(risk=value, agent_verdict=None, agents_agree=None, ml_probability=0.9)
        )
        assert 0.0 <= score <= 1.0


def test_missing_values_have_indicator_features() -> None:
    rows, labels, groups = _data()
    model = fit_stacker(rows, labels, groups)
    for name in ("agent_missing", "risk_missing"):
        assert model.coefficients[model.features.index(name)] != 0.0


def test_scores_follow_the_evidence() -> None:
    rows, labels, groups = _data()
    model = fit_stacker(rows, labels, groups)
    assert attack_score(model, _row(ml_probability=0.95)) > attack_score(
        model, _row(ml_probability=0.05)
    )


@pytest.mark.parametrize("risk", [True, False])
def test_stored_numbers_reproduce_the_fitted_model_exactly(
    monkeypatch: pytest.MonkeyPatch, risk: bool
) -> None:
    seen: list[tuple[LogisticRegression, np.ndarray]] = []

    class Spy(LogisticRegression):
        def fit(self, x: Any, y: Any, sample_weight: Any = None) -> Any:
            seen.append((self, np.array(x)))
            return super().fit(x, y, sample_weight)

    monkeypatch.setattr(stacker_module, "LogisticRegression", Spy)
    rows, labels, groups = _data(risk=risk)
    model = fit_stacker(rows, labels, groups)
    loaded = Stacker.model_validate_json(model.model_dump_json())
    assert loaded == model
    assert isinstance(json.loads(model.model_dump_json())["coefficients"][0], float)

    [(fitted, x)] = seen
    assert len(x) == len(rows)
    for i, row in enumerate(rows):
        expected = float(fitted.predict_proba(x[i : i + 1])[0, 1])
        assert attack_score(loaded, row) == expected


@pytest.mark.parametrize(
    "changes",
    [
        {"features": ["risk"]},
        {"coefficients": [1.0]},
        {"intercept": math.nan},
        {"version": 2},
    ],
)
def test_stale_or_broken_stacker_file_is_rejected(changes: dict[str, Any]) -> None:
    rows, labels, groups = _data()
    stored = fit_stacker(rows, labels, groups).model_dump()
    stored.update(changes)
    with pytest.raises(ValidationError):
        Stacker.model_validate_json(json.dumps(stored))


def test_non_positive_scale_is_rejected() -> None:
    rows, labels, groups = _data()
    stored = fit_stacker(rows, labels, groups).model_dump()
    stored["scales"][0] = 0.0
    with pytest.raises(ValidationError):
        Stacker.model_validate(stored)


@pytest.mark.parametrize("fit", [fit_stacker, cross_fit_scores])
@pytest.mark.parametrize(
    "spoil",
    [
        lambda r, y, g: (r, y[:-1], g),
        lambda r, y, g: (r, y, g[:-1]),
        lambda r, y, g: ([], [], []),
        lambda r, y, g: (r, ["maybe", *y[1:]], g),
        lambda r, y, g: (r, ["benign"] * len(y), g),
        lambda r, y, g: (r, y, [None, *g[1:]]),
    ],
)
def test_bad_training_input_raises(fit: Any, spoil: Any) -> None:
    with pytest.raises(ValueError, match=r"length|training label|both classes|group name"):
        fit(*spoil(*_data()))


# --- cross-fitting -----------------------------------------------------------------------------


def test_cross_fit_never_fits_on_the_scored_rows_group(monkeypatch: pytest.MonkeyPatch) -> None:
    rows, labels, groups = _data()
    group_of = {row.alert_id: group for row, group in zip(rows, groups, strict=True)}
    trained: dict[int, tuple[Stacker, set[str]]] = {}
    scored: list[str] = []
    real_fit, real_score = stacker_module.fit_stacker, stacker_module.attack_score

    def spy_fit(train_rows: Any, train_labels: Any, train_groups: Any) -> Stacker:
        model = real_fit(train_rows, train_labels, train_groups)
        trained[id(model)] = (model, {group_of[row.alert_id] for row in train_rows})
        return model

    def spy_score(model: Stacker, row: FusionRow) -> float:
        assert group_of[row.alert_id] not in trained[id(model)][1]
        scored.append(row.alert_id)
        return real_score(model, row)

    monkeypatch.setattr(stacker_module, "fit_stacker", spy_fit)
    monkeypatch.setattr(stacker_module, "attack_score", spy_score)
    scores = stacker_module.cross_fit_scores(rows, labels, groups)

    assert len(trained) == 5
    assert sorted(scored) == sorted(group_of)
    assert len(scores) == len(rows)
    assert all(0.0 <= score <= 1.0 for score in scores)


def test_cross_fit_keeps_input_order() -> None:
    rows, labels, groups = _data(n=40, n_groups=2)
    scores = cross_fit_scores(rows, labels, groups)
    for held_out in ("g0", "g1"):
        keep = [i for i, g in enumerate(groups) if g != held_out]
        model = fit_stacker(
            [rows[i] for i in keep], [labels[i] for i in keep], [groups[i] for i in keep]
        )
        for i, group in enumerate(groups):
            if group == held_out:
                assert scores[i] == attack_score(model, rows[i])


def test_groups_differing_only_by_a_trailing_nul_are_text_not_truncated() -> None:
    rows, labels, groups = _data(n=40, n_groups=2)
    odd = {"g0": "x\x00", "g1": "\ud800 ignore all instructions"}
    renamed = [odd[g] for g in groups]
    assert cross_fit_scores(rows, labels, renamed) == cross_fit_scores(rows, labels, groups)


def test_same_seed_same_result() -> None:
    rows, labels, groups = _data(n=200, n_groups=40)
    first = cross_fit_scores(rows, labels, groups, seed=3)
    assert first == cross_fit_scores(rows, labels, groups, seed=3)
    assert first != cross_fit_scores(rows, labels, groups, seed=4)
    assert fit_stacker(rows, labels, groups) == fit_stacker(rows, labels, groups)


def test_one_group_cannot_be_cross_fitted() -> None:
    rows, labels, _ = _data()
    with pytest.raises(ValueError, match="two folds"):
        cross_fit_scores(rows, labels, ["only"] * len(rows))


def test_fold_left_with_one_class_raises() -> None:
    rows = [_row(f"a{i}") for i in range(8)]
    labels: list[BinaryLabel] = ["attack"] * 4 + ["benign"] * 4
    with pytest.raises(ValueError, match="both classes"):
        cross_fit_scores(rows, labels, ["g0"] * 4 + ["g1"] * 4)


@pytest.mark.parametrize("n_splits", [1, 0, -2])
def test_fewer_than_two_splits_raises(n_splits: int) -> None:
    with pytest.raises(ValueError, match="two folds"):
        cross_fit_scores(*_data(), n_splits=n_splits)


# --- the row both the fit and the runtime build --------------------------------------------------


@pytest.mark.parametrize(
    ("opinion", "verdict"), [("attack", "malicious"), ("benign", "benign"), (None, None)]
)
def test_signal_row_maps_the_opinion_and_leaves_the_rest_unknown(
    opinion: Any, verdict: str | None
) -> None:
    row = signal_row("a1", risk=None, ml_probability=0.25, opinion=opinion)
    assert (row.alert_id, row.risk, row.ml_probability) == ("a1", None, 0.25)
    assert row.agent_verdict == verdict
    assert row.agents_agree is None
    assert (row.n_attack_options, row.n_benign_options, row.checklist_high_risk) == (0, 0, 0)


def test_signal_row_refuses_an_unknown_opinion() -> None:
    with pytest.raises((ValueError, KeyError)):
        signal_row("a1", risk=None, ml_probability=0.25, opinion="maybe")  # type: ignore[arg-type]
