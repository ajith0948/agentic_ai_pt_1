"""The fusion stacker: rule, ML and agent signals to one attack score (ARCHITECTURE §17.7).

A logistic regression over the features in ``FUSION_FEATURES``. It is stored as plain numbers,
never as a pickle. Every doubtful input raises ``ValueError`` (the caller turns that into
``needs_human``), and error messages never repeat an input value.
"""

from __future__ import annotations

import math
from collections.abc import Sequence

import numpy as np
from scipy.special import expit
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold

from warden.models.agents_v2 import VerdictV2
from warden.models.bench_v2 import BinaryLabel
from warden.models.fusion import FUSION_FEATURES, FusionRow, Stacker


def _features(row: FusionRow) -> list[float]:
    """One value per feature. A missing ``risk`` is NaN here and is filled in by the caller."""
    # Validated again: ``model_copy`` and ``model_construct`` skip validation.
    row = FusionRow.model_validate(dict(row))
    values = {
        "risk": math.nan if row.risk is None else row.risk,
        "risk_missing": row.risk is None,
        "ml_probability": row.ml_probability,
        "agent_missing": row.agent_verdict is None,
        "agent_malicious": row.agent_verdict == "malicious",
        "agent_suspicious": row.agent_verdict == "suspicious",
        "agent_benign": row.agent_verdict == "benign",
        "agent_insufficient_evidence": row.agent_verdict == "insufficient_evidence",
        "agents_agree_yes": row.agents_agree is True,
        "agents_agree_no": row.agents_agree is False,
        "n_attack_options": row.n_attack_options,
        "n_benign_options": row.n_benign_options,
        "checklist_high_risk": row.checklist_high_risk,
    }
    return [float(values[name]) for name in FUSION_FEATURES]


def _check_training(
    rows: Sequence[FusionRow], labels: Sequence[BinaryLabel], groups: Sequence[str]
) -> tuple[np.ndarray, np.ndarray]:
    """Labels as 0/1 and groups as numbers, both classes present."""
    if not len(rows) == len(labels) == len(groups):
        raise ValueError("rows, labels and groups differ in length")
    if any(not isinstance(label, str) or label not in ("attack", "benign") for label in labels):
        raise ValueError("unknown training label")
    if any(not isinstance(group, str) for group in groups):
        raise ValueError("every row needs a group name")
    y = np.array([label == "attack" for label in labels], dtype=int)
    if len(np.unique(y)) < 2:
        raise ValueError("the training set needs both classes")
    # Numbered in Python: a numpy string array would cut trailing NULs off a group name.
    codes: dict[str, int] = {}
    return y, np.array([codes.setdefault(group, len(codes)) for group in groups])


_OPINION: dict[BinaryLabel, VerdictV2] = {"attack": "malicious", "benign": "benign"}


def signal_row(
    alert_id: str,
    *,
    risk: float | None,
    ml_probability: float,
    opinion: BinaryLabel | None,
) -> FusionRow:
    """The one way a row is built, for the fit and for every later score, so that both see the
    same features. Of the agents only their attack or benign opinion is stored with a result, so
    agreement and the counts stay unknown (constant in training: no weight)."""
    return FusionRow(
        alert_id=alert_id,
        risk=risk,
        ml_probability=ml_probability,
        agent_verdict=None if opinion is None else _OPINION[opinion],
        agents_agree=None,
        n_attack_options=0,
        n_benign_options=0,
        checklist_high_risk=0,
    )


def fit_stacker(
    rows: Sequence[FusionRow], labels: Sequence[BinaryLabel], groups: Sequence[str]
) -> Stacker:
    """Fit on every row given. ``groups`` is checked and counted; see ``cross_fit_scores``."""
    y, codes = _check_training(rows, labels, groups)
    x = np.array([_features(row) for row in rows])

    means = np.zeros(x.shape[1])
    scales = np.ones(x.shape[1])
    for column in range(x.shape[1]):
        present = x[~np.isnan(x[:, column]), column]
        if len(present) == 0:
            continue
        if np.ptp(present) == 0.0:  # constant: scaled to exactly 0, so it gets no weight
            means[column] = present[0]
        else:
            means[column] = present.mean()
            scales[column] = present.std()
    z = (np.where(np.isnan(x), means, x) - means) / scales

    model = LogisticRegression(C=1.0, class_weight="balanced", max_iter=2000)
    model.fit(z, y)
    return Stacker(
        version=1,
        features=list(FUSION_FEATURES),
        means=means.tolist(),
        scales=scales.tolist(),
        coefficients=model.coef_[0].tolist(),
        intercept=float(model.intercept_[0]),
        n_rows=len(rows),
        n_groups=len(np.unique(codes)),
    )


def attack_score(stacker: Stacker, row: FusionRow) -> float:
    """The probability in [0, 1] that the alert is an attack."""
    stacker = Stacker.model_validate(dict(stacker))
    x = np.array([_features(row)])
    means = np.array(stacker.means)
    z = (np.where(np.isnan(x), means, x) - means) / np.array(stacker.scales)
    # The same operations as LogisticRegression.predict_proba, so the result is bit-equal.
    decision = z @ np.array([stacker.coefficients]).T + stacker.intercept
    score = float(expit(decision)[0, 0])
    if not 0.0 <= score <= 1.0:
        raise ValueError("the stacker gave no score")
    return score


def cross_fit_scores(
    rows: Sequence[FusionRow],
    labels: Sequence[BinaryLabel],
    groups: Sequence[str],
    *,
    n_splits: int = 5,
    seed: int = 0,
) -> list[float]:
    """One score per row, each from a stacker fitted without any row of that row's group.

    Fewer folds than asked are used when there are too few groups. Fewer than two folds, or a
    fold whose training rows hold one class, raises ``ValueError``.
    """
    y, codes = _check_training(rows, labels, groups)
    folds = min(n_splits, len(np.unique(codes)), int(np.bincount(y).max()))
    if folds < 2:
        raise ValueError("cross-fitting needs at least two folds and two groups")
    splitter = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=seed)

    scores: list[float | None] = [None] * len(rows)
    for train, test in splitter.split(np.zeros(len(y)), y, codes):
        if len(test) == 0:
            continue
        model = fit_stacker(
            [rows[i] for i in train], [labels[i] for i in train], [groups[i] for i in train]
        )
        for i in test:
            scores[i] = attack_score(model, rows[i])

    done = [score for score in scores if score is not None]
    if len(done) != len(rows):
        raise ValueError("cross-fitting left a row without a score")
    return done
