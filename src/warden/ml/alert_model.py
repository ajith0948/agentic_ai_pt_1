"""The alert-level classifier of ML v2 (ARCHITECTURE §17.5, TASKS V3.3).

Input is the frame of ``ml.alert_features.build_alert_frame`` (or a subset of its columns) and the
labels "attack"/"benign" in the same order. Every learned transformer is fitted on the training
rows only, inside each cross-validation fold. Anything unexpected raises ``AlertModelError``:
the caller turns it into needs_human, never into "benign".

Text in the frame is untrusted. It goes to scikit-learn only, and no error message repeats it.
Loading a joblib file runs code, so ``load_alert_model`` reads only from the suite root and checks
the file's SHA-256 against the model card before unpickling.
"""

from __future__ import annotations

import hashlib
import io
import os
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, get_args

import joblib
import numpy as np
import pandas as pd
import scipy.sparse as sp
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.decomposition import TruncatedSVD
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import HashingVectorizer, TfidfTransformer
from sklearn.frozen import FrozenEstimator
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

# scikit-learn's own handle on the BLAS thread pools: threadpoolctl is not a dependency of ours.
from sklearn.utils.parallel import _get_threadpool_controller

from warden.facts.build import flatten
from warden.ml.alert_features import BANNED_COLUMNS, build_alert_frame
from warden.ml.train import TrainedModel
from warden.models.facts import AlertFacts
from warden.models.ml import (
    CalibrationBin,
    CVReport,
    DevEvaluation,
    FoldReport,
    MLAlertScore,
    ModelCard,
    ModelCardEntry,
    ModelChoice,
    ModelKind,
    ModelVariant,
    TrainingSplit,
    TrainingSuite,
    TransferCheck,
)

__all__ = [
    "AlertModelError",
    "CalibratedAlertModel",
    "ModelKind",
    "TrainedAlertModel",
    "Variant",
    "calibrate",
    "choose_model",
    "cross_validate_grouped",
    "cross_validate_stratified",
    "evaluate_dev",
    "load_alert_model",
    "load_chosen_model",
    "load_novelty",
    "reference_rows",
    "save_alert_model",
    "save_novelty",
    "save_transfer",
    "score_alerts",
    "shortcut_probe",
    "strongest_features",
    "threshold_metrics",
    "train_alert_model",
]

Variant = ModelVariant

_CATEGORICAL = ("rule_level", "family")
_REQUIRED = ("text",)  # scoring also needs `novelty_max`: the score reports it
_ISOTONIC_MIN = 200
_BINS = 10
_TOP_FACTS = 5
_CARD_NAME = "model_card.json"

Splits = list[tuple[np.ndarray, np.ndarray]]
# Training row positions -> (rows of the frame, 2): novelty_max and novelty_mean for that fold.
FoldNovelty = Callable[[np.ndarray], np.ndarray]


class AlertModelError(ValueError):
    """Training, scoring or loading cannot proceed safely."""


@dataclass(frozen=True)
class TrainedAlertModel:
    kind: ModelKind
    preprocessor: ColumnTransformer
    classifier: Any  # LogisticRegression or HistGradientBoostingClassifier
    columns: tuple[str, ...]
    model_version: str
    data_sha256: str


@dataclass(frozen=True)
class CalibratedAlertModel:
    base: TrainedAlertModel
    calibrator: CalibratedClassifierCV
    method: Literal["isotonic", "sigmoid"]
    model_version: str


# --- input checks ------------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _known_columns() -> tuple[str, ...]:
    return tuple(build_alert_frame([], {}, {}, {}, {}).columns)


def _check_frame(frame: pd.DataFrame) -> tuple[str, ...]:
    """The frame's columns in the builder's order. An allowlist, so nothing else gets in."""
    names = [str(name) for name in frame.columns]
    banned = tuple(BANNED_COLUMNS)
    if any(name.lower().startswith(banned) for name in names):
        raise AlertModelError("the frame has a banned column")
    known = _known_columns()
    if not set(names) <= set(known):
        raise AlertModelError("the frame has a column the feature builder does not make")
    if len(set(names)) != len(names):
        raise AlertModelError("the frame has a repeated column")
    if not set(_REQUIRED) <= set(names):
        raise AlertModelError("the frame lacks a required column (text)")
    columns = tuple(name for name in known if name in set(names))
    for name in columns:
        if name == "text" or name in _CATEGORICAL:
            if not all(isinstance(value, str) for value in frame[name]):
                raise AlertModelError("a string column of the frame holds something else")
        elif not np.isfinite(frame[name].to_numpy(dtype=float)).all():
            raise AlertModelError("a numeric column holds a value that is not finite")
    return columns


def _check_labels(labels: Sequence[str], rows: int) -> np.ndarray:
    if len(labels) != rows:
        raise AlertModelError("labels differ in length from the frame")
    if not all(label in ("attack", "benign") for label in labels):
        raise AlertModelError("a label is neither attack nor benign")
    return np.array([label == "attack" for label in labels], dtype=int)


def _check_kind(kind: str) -> None:
    if kind not in get_args(ModelKind):
        raise AlertModelError("unknown model kind")


def _digest(frame: pd.DataFrame, columns: Sequence[str], y: np.ndarray) -> str:
    digest = hashlib.sha256("\n".join(columns).encode())
    hashes = pd.util.hash_pandas_object(frame[list(columns)], index=False)
    digest.update(hashes.to_numpy().tobytes())
    digest.update(y.astype(np.int8).tobytes())
    return digest.hexdigest()


# --- pipelines ---------------------------------------------------------------------------------


class _TextSVD(TruncatedSVD):  # type: ignore[misc]  # sklearn is untyped
    """``TruncatedSVD`` over the hashed columns that the training rows use.

    An unused column has a zero component anyway, and carrying all 2**18 of them takes hundreds of
    megabytes per fit. BLAS runs on one thread: where singular values repeat, the basis it picks
    depends on the thread count, and the trees split on that basis.
    """

    def fit_transform(self, X: Any, y: Any = None) -> Any:
        used = np.unique(X.tocsr().indices)
        missing = self.n_components - len(used)
        if missing > 0:  # the SVD needs at least as many columns as components
            first = np.arange(min(X.shape[1], len(used) + self.n_components))
            used = np.union1d(used, np.setdiff1d(first, used)[:missing])
        self.used_ = used
        with _get_threadpool_controller().limit(limits=1, user_api="blas"):
            return super().fit_transform(X[:, used], y)

    def transform(self, X: Any) -> Any:
        with _get_threadpool_controller().limit(limits=1, user_api="blas"):
            return super().transform(X[:, self.used_])


def _preprocessor(kind: ModelKind, columns: Sequence[str]) -> ColumnTransformer:
    """Numbers pass through first, so a fact's output position is its place among them."""
    numeric = [name for name in columns if name != "text" and name not in _CATEGORICAL]
    categorical = [name for name in columns if name in _CATEGORICAL]
    sparse = kind == "logreg"  # hgb cannot take sparse input
    text: list[tuple[str, Any]] = [
        (
            "hash",
            HashingVectorizer(
                analyzer="char_wb", ngram_range=(3, 5), n_features=2**18, alternate_sign=False
            ),
        ),
        ("tfidf", TfidfTransformer()),
    ]
    if not sparse:
        text.append(("svd", _TextSVD(n_components=64, random_state=0)))
    return ColumnTransformer(
        [
            ("numeric", "passthrough", numeric),
            (
                "categorical",
                OneHotEncoder(handle_unknown="ignore", sparse_output=sparse),
                categorical,
            ),
            ("text", Pipeline(text), "text"),
        ],
        sparse_threshold=1.0 if sparse else 0.0,
    )


def _classifier(kind: ModelKind, random_state: int) -> Any:
    if kind == "logreg":
        return LogisticRegression(
            C=1.0, class_weight="balanced", max_iter=2000, random_state=random_state
        )
    return HistGradientBoostingClassifier(
        max_iter=300, learning_rate=0.06, class_weight="balanced", random_state=random_state
    )


def _fit(
    kind: ModelKind, frame: pd.DataFrame, y: np.ndarray, random_state: int
) -> tuple[ColumnTransformer, Any]:
    preprocessor = _preprocessor(kind, list(frame.columns))
    classifier = _classifier(kind, random_state)
    classifier.fit(preprocessor.fit_transform(frame), y)
    return preprocessor, classifier


def train_alert_model(
    frame: pd.DataFrame, labels: Sequence[str], *, kind: ModelKind, random_state: int = 0
) -> TrainedAlertModel:
    """Fit on every row given (the training suite's `dev` split)."""
    _check_kind(kind)
    columns = _check_frame(frame)
    y = _check_labels(labels, len(frame))
    if len(np.unique(y)) < 2:
        raise AlertModelError("the training set has a single class")
    preprocessor, classifier = _fit(kind, frame[list(columns)], y, random_state)
    data = _digest(frame, columns, y)
    version = hashlib.sha256(f"{data}:{kind}:{random_state}:{sklearn.__version__}".encode())
    return TrainedAlertModel(
        kind=kind,
        preprocessor=preprocessor,
        classifier=classifier,
        columns=columns,
        model_version=f"alert-{kind}-{version.hexdigest()[:12]}",
        data_sha256=data,
    )


# --- cross-validation --------------------------------------------------------------------------


def _folds(
    y: np.ndarray, groups: np.ndarray | None, n_splits: int
) -> tuple[int, Splits]:  # fewer folds than asked when the data cannot fill them
    units = len(y) if groups is None else len(np.unique(groups))
    largest_class = int(np.bincount(y, minlength=2).max()) if len(y) else 0
    n = min(n_splits, units, largest_class)
    if n < 2:
        raise AlertModelError("not enough items or groups for two folds")
    zeros = np.zeros(len(y))
    if groups is None:
        splitter = StratifiedKFold(n_splits=n, shuffle=True, random_state=0)
        return n, list(splitter.split(zeros, y))
    return n, list(StratifiedGroupKFold(n_splits=n).split(zeros, y, groups))


def _metrics(y: np.ndarray, predicted: np.ndarray) -> dict[str, float | None]:
    """Nothing is defined without both classes in the truth."""
    positives = int(y.sum())
    if positives == 0 or positives == len(y):
        return {"precision": None, "recall": None, "f1": None}
    hits = int((predicted & (y == 1)).sum())
    flagged = int(predicted.sum())
    return {
        "precision": hits / flagged if flagged else None,
        "recall": hits / positives,
        "f1": 2 * hits / (flagged + positives),
    }


def _cross_validate(
    frame: pd.DataFrame,
    labels: Sequence[str],
    groups: Sequence[str] | None,
    *,
    kind: ModelKind,
    n_splits: int,
    novelty_for_fold: FoldNovelty | None = None,
) -> CVReport:
    _check_kind(kind)
    columns = _check_frame(frame)
    y = _check_labels(labels, len(frame))
    group_array = None
    if groups is not None:
        if len(groups) != len(frame):
            raise AlertModelError("groups differ in length from the frame")
        group_array = np.array(groups, dtype=str)
    n, splits = _folds(y, group_array, n_splits)
    data = frame[list(columns)]
    decisions = np.full(len(y), np.nan)
    folds: list[FoldReport] = []
    for number, (train, test) in enumerate(splits, start=1):
        counts: dict[str, Any] = {
            "fold": number,
            "n_train": len(train),
            "n_test": len(test),
            "train_attack": int(y[train].sum()),
            "test_attack": int(y[test].sum()),
        }
        if len(test) == 0:
            folds.append(FoldReport(**counts, status="empty"))
            continue
        if len(np.unique(y[train])) < 2:
            folds.append(FoldReport(**counts, status="train_one_class"))
            continue
        fold = data if novelty_for_fold is None else _with_novelty(data, novelty_for_fold(train))
        preprocessor, classifier = _fit(kind, fold.iloc[train], y[train], 0)
        scores = classifier.decision_function(preprocessor.transform(fold.iloc[test]))
        decisions[test] = scores
        status = "ok" if len(np.unique(y[test])) == 2 else "test_one_class"
        folds.append(FoldReport(**counts, status=status, **_metrics(y[test], scores > 0)))
    scored = np.isfinite(decisions)
    truth, predicted = y[scored], decisions[scored] > 0
    pooled = _metrics(truth, predicted)
    balanced = None
    if pooled["recall"] is not None:
        balanced = (pooled["recall"] + float((~predicted[truth == 0]).mean())) / 2
    return CVReport(
        scheme="stratified" if group_array is None else "grouped",
        kind=kind,
        n_splits=n,
        n_items=len(y),
        n_attack=int(y.sum()),
        n_groups=None if group_array is None else len(np.unique(group_array)),
        n_scored=int(scored.sum()),
        folds=folds,
        balanced_accuracy=balanced,
        oof_decisions=[float(v) if np.isfinite(v) else None for v in decisions],
        data_sha256=_digest(frame, columns, y),
        **pooled,
    )


def _with_novelty(data: pd.DataFrame, values: np.ndarray) -> pd.DataFrame:
    """A copy of the frame with this fold's novelty columns."""
    if values.shape != (len(data), 2) or not np.isfinite(values).all():
        raise AlertModelError("the novelty of a fold must be two finite values per row")
    fold = data.copy()
    for index, name in enumerate(("novelty_max", "novelty_mean")):
        if name in fold.columns:
            fold[name] = values[:, index]
    return fold


def cross_validate_grouped(
    frame: pd.DataFrame,
    labels: Sequence[str],
    groups: Sequence[str],
    *,
    kind: ModelKind,
    n_splits: int = 5,
    novelty_for_fold: FoldNovelty | None = None,
) -> CVReport:
    """Folds never share a group. A fold that cannot be trained or judged is reported as such.

    ``novelty_for_fold`` replaces the novelty columns inside each fold: novelty learned once from
    every benign row would have seen the rows the fold is judged on.
    """
    return _cross_validate(
        frame,
        labels,
        groups,
        kind=kind,
        n_splits=n_splits,
        novelty_for_fold=novelty_for_fold,
    )


def cross_validate_stratified(
    frame: pd.DataFrame,
    labels: Sequence[str],
    *,
    kind: ModelKind,
    n_splits: int = 5,
    novelty_for_fold: FoldNovelty | None = None,
) -> CVReport:
    """Without grouping: the second `real_alerts` row (alert types seen before)."""
    return _cross_validate(
        frame,
        labels,
        None,
        kind=kind,
        n_splits=n_splits,
        novelty_for_fold=novelty_for_fold,
    )


# --- reference rows ----------------------------------------------------------------------------


def _pooled(y: np.ndarray, predicted: np.ndarray) -> dict[str, float | None]:
    """Precision, recall, F1 and balanced accuracy of boolean predictions."""
    found = _metrics(y, predicted)
    balanced = None
    if found["recall"] is not None:
        balanced = (found["recall"] + float((~predicted[y == 0]).mean())) / 2
    return {**found, "balanced_accuracy": balanced}


def reference_rows(
    labels: Sequence[str],
    keys: Sequence[str],
    groups: Sequence[str] | None,
    *,
    n_splits: int = 5,
) -> dict[str, dict[str, float | None]]:
    """What a model must beat (TASKS V3.4), on the folds the model is judged on.

    ``always_attack``, and ``key_majority``: the majority label of the row's key (the attack type)
    among the training rows of the fold; an unseen key takes the training majority. A tie is
    attack.
    """
    y = _check_labels(labels, len(keys))
    group_array = None
    if groups is not None:
        if len(groups) != len(keys):
            raise AlertModelError("groups differ in length from the labels")
        group_array = np.array(groups, dtype=str)
    _, splits = _folds(y, group_array, n_splits)
    scored = np.zeros(len(y), dtype=bool)
    majority = np.zeros(len(y), dtype=bool)
    for train, test in splits:
        if len(test) == 0 or len(np.unique(y[train])) < 2:
            continue  # the model is not scored there either
        seen: Counter[str] = Counter(keys[i] for i in train)
        attacks: Counter[str] = Counter(keys[i] for i in train if y[i])
        overall = 2 * int(y[train].sum()) >= len(train)
        for i in test:
            key = keys[i]
            majority[i] = 2 * attacks[key] >= seen[key] if seen[key] else overall
        scored[test] = True
    truth = y[scored]
    return {
        "always_attack": _pooled(truth, np.ones(len(truth), dtype=bool)),
        "key_majority": _pooled(truth, majority[scored]),
    }


# --- what the model reads ----------------------------------------------------------------------


def _weights(model: TrainedAlertModel) -> np.ndarray:
    """One number per column of the classifier's input: coefficient, or share of split gain."""
    if model.kind == "logreg":
        return np.asarray(model.classifier.coef_[0], dtype=float)
    gains = np.zeros(model.classifier.n_features_in_)
    for stage in model.classifier._predictors:  # no public gain importance for this estimator
        for tree in stage:
            inner = tree.nodes[tree.nodes["is_leaf"] == 0]
            np.add.at(gains, inner["feature_idx"].astype(int), inner["gain"])
    total = gains.sum()
    return gains / total if total else gains


def strongest_features(
    model: TrainedAlertModel, limit: int = 30
) -> tuple[list[tuple[str, float]], int]:
    """``(named, text)``: of the ``limit`` heaviest inputs, the fact and metadata columns by name
    and weight, strongest first, and how many are text features (never named: they hold text).
    """
    weights = _weights(model)
    places = model.preprocessor.output_indices_
    names: dict[int, str] = {}
    numeric = [c for c in model.columns if c != "text" and c not in _CATEGORICAL]
    names.update(enumerate(numeric, start=places["numeric"].start))
    categorical = [c for c in model.columns if c in _CATEGORICAL]
    if categorical:
        encoder = model.preprocessor.named_transformers_["categorical"]
        expanded = [
            f"{column}={value}"
            for column, values in zip(categorical, encoder.categories_, strict=True)
            for value in values
        ]
        names.update(enumerate(expanded, start=places["categorical"].start))
    order = np.argsort(-np.abs(weights), kind="stable")[:limit]
    heaviest = [int(i) for i in order if weights[i] != 0]
    in_text = range(places["text"].start, places["text"].stop)
    named = [(names[i], float(weights[i])) for i in heaviest if i not in in_text]
    return named, sum(i in in_text for i in heaviest)


# --- calibration and the threshold -------------------------------------------------------------


def calibrate(
    model: TrainedAlertModel, frame: pd.DataFrame, labels: Sequence[str]
) -> CalibratedAlertModel:
    """Fit the probability map on the `calibration` split, never on the training rows."""
    _check_frame(frame)
    _require(model.columns, frame)
    y = _check_labels(labels, len(frame))
    if len(np.unique(y)) < 2:
        raise AlertModelError("the calibration set has a single class")
    data = _digest(frame, model.columns, y)
    if data == model.data_sha256:
        raise AlertModelError("calibration must not use the training set")
    method: Literal["isotonic", "sigmoid"] = "isotonic" if len(y) >= _ISOTONIC_MIN else "sigmoid"
    calibrator = CalibratedClassifierCV(FrozenEstimator(model.classifier), method=method)
    calibrator.fit(model.preprocessor.transform(frame[list(model.columns)]), y)
    version = hashlib.sha256(f"{model.model_version}:{data}".encode()).hexdigest()
    return CalibratedAlertModel(
        base=model,
        calibrator=calibrator,
        method=method,
        model_version=f"alert-{model.kind}-{version[:12]}",
    )


def _require(columns: Sequence[str], frame: pd.DataFrame) -> None:
    if not set(columns) <= set(frame.columns):
        raise AlertModelError("the frame lacks a column the model was trained on")


def _calibrated(model: CalibratedAlertModel, decisions: np.ndarray) -> np.ndarray:
    """P(attack) for raw decision values: what ``predict_proba`` does after the classifier."""
    # A frozen estimator gives one (classifier, calibrator) couple, and one calibrator if binary.
    (couple,) = model.calibrator.calibrated_classifiers_
    (calibrator,) = couple.calibrators
    return np.clip(np.asarray(calibrator.predict(decisions), dtype=float), 0.0, 1.0)


def _best_threshold(probabilities: np.ndarray, y: np.ndarray) -> float:
    """The score with the highest F1; a tie goes to the lower one, which misses fewer attacks."""
    best, best_f1 = 0.0, -1.0
    for threshold in np.unique(probabilities):  # ascending
        predicted = probabilities >= threshold
        f1 = 2 * int((predicted & (y == 1)).sum()) / (int(predicted.sum()) + int(y.sum()))
        if f1 > best_f1:
            best, best_f1 = float(threshold), f1
    return best


def evaluate_dev(
    model: CalibratedAlertModel, report: CVReport, labels: Sequence[str]
) -> DevEvaluation:
    """Threshold, Brier score and calibration table from calibrated `dev` out-of-fold scores."""
    y = _check_labels(labels, len(report.oof_decisions))
    if report.kind != model.base.kind or report.data_sha256 != model.base.data_sha256:
        raise AlertModelError("the report is not the cross-validation of the training set")
    decisions = np.array([np.nan if v is None else v for v in report.oof_decisions], dtype=float)
    scored = np.isfinite(decisions)
    y = y[scored]
    if len(np.unique(y)) < 2:
        raise AlertModelError("the out-of-fold scores cover a single class: no threshold")
    probabilities = _calibrated(model, decisions[scored])
    edges = np.linspace(0.0, 1.0, _BINS + 1)
    which = np.minimum((probabilities * _BINS).astype(int), _BINS - 1)
    table = []
    for index in range(_BINS):
        inside = which == index
        count = int(inside.sum())
        table.append(
            CalibrationBin(
                lower=float(edges[index]),
                upper=float(edges[index + 1]),
                count=count,
                mean_probability=float(probabilities[inside].mean()) if count else None,
                attack_share=float(y[inside].mean()) if count else None,
            )
        )
    return DevEvaluation(
        decision_threshold=_best_threshold(probabilities, y),
        brier_score=float(np.mean((probabilities - y) ** 2)),
        calibration_table=table,
    )


def threshold_metrics(
    model: CalibratedAlertModel, report: CVReport, labels: Sequence[str], threshold: float
) -> dict[str, float | None]:
    """The out-of-fold rows at a threshold on the calibrated probability. A threshold chosen on
    the same rows makes this optimistic."""
    y = _check_labels(labels, len(report.oof_decisions))
    decisions = np.array([np.nan if v is None else v for v in report.oof_decisions], dtype=float)
    scored = np.isfinite(decisions)
    return _pooled(y[scored], _calibrated(model, decisions[scored]) >= threshold)


# --- shortcut probe ----------------------------------------------------------------------------


def shortcut_probe(
    env_frame: pd.DataFrame,
    labels: Sequence[str],
    groups: Sequence[str],
    *,
    numeric: bool = False,
) -> float:
    """Grouped out-of-fold balanced accuracy of a `logreg` on the given columns alone.

    Every column is read as categories: a port or an hour is a name here, not a quantity. Above
    0.60 the environment leaks the label (ARCHITECTURE §17.5). ``numeric`` reads them as numbers
    instead, for a score, whose values hardly ever repeat.
    """
    y = _check_labels(labels, len(env_frame))
    if len(groups) != len(env_frame):
        raise AlertModelError("groups differ in length from the frame")
    if env_frame.shape[1] == 0:
        raise AlertModelError("the probe frame has no columns")
    if numeric:
        values = env_frame.to_numpy(dtype=float)
    else:
        values = env_frame.astype(object).fillna("").astype(str).to_numpy()
    _, splits = _folds(y, np.array(groups, dtype=str), 5)
    predicted = np.full(len(y), -1)
    for train, test in splits:
        if len(test) == 0 or len(np.unique(y[train])) < 2:
            continue
        pipeline = Pipeline(
            [
                ("scale", StandardScaler())
                if numeric
                else ("onehot", OneHotEncoder(handle_unknown="ignore")),
                ("logreg", LogisticRegression(class_weight="balanced", max_iter=2000)),
            ]
        )
        predicted[test] = pipeline.fit(values[train], y[train]).predict(values[test])
    scored = predicted >= 0
    if len(np.unique(y[scored])) < 2:
        raise AlertModelError("the probe could not score both classes")
    return float(np.mean([(predicted[scored & (y == c)] == c).mean() for c in (0, 1)]))


# --- scoring -----------------------------------------------------------------------------------


def _top_facts(
    model: CalibratedAlertModel, row: Any, decision: float, facts: AlertFacts
) -> list[str]:
    """Fact ids by how much the raw score drops when that fact's column is set to 0."""
    position = {
        name: index
        for index, name in enumerate(
            c for c in model.base.columns if c != "text" and c not in _CATEGORICAL
        )
    }
    present: dict[int, tuple[int, str]] = {}  # output position -> (fact number, first fact_id)
    for number, item in enumerate(flatten(facts)):
        index = position.get(f"{item.group}.{item.name}={item.value}")
        if index is not None:
            present.setdefault(index, (number, item.fact_id))
    if not present:
        return []
    indices = list(present)
    count = len(indices)
    if hasattr(row, "toarray"):  # logreg features are sparse, hgb features dense
        values = row.toarray()[0, indices]
        removed = sp.csr_matrix((values, (np.arange(count), indices)), shape=(count, row.shape[1]))
        without = sp.vstack([row] * count, format="csr") - removed
    else:
        without = np.repeat(row, count, axis=0)
        without[np.arange(count), indices] = 0
    drops = decision - model.base.classifier.decision_function(without)
    ranked = sorted(
        (-float(drop), *present[index])
        for index, drop in zip(indices, drops, strict=True)
        if drop > 1e-12
    )
    return [fact_id for _, _, fact_id in ranked[:_TOP_FACTS]]


def score_alerts(
    model: CalibratedAlertModel, frame: pd.DataFrame, facts: Sequence[AlertFacts]
) -> list[MLAlertScore]:
    """One score per row. ``facts`` gives the ids, in the order of the rows.

    A frame may hold more columns than the model uses (all from the builder). It must hold
    ``novelty_max``, which every score reports whether or not the model learned from it. A fact
    column that disagrees with ``facts`` means the two are misaligned, and nothing is scored.
    """
    columns = _check_frame(frame)
    _require(model.base.columns, frame)
    if "novelty_max" not in columns:
        raise AlertModelError("the frame lacks the column novelty_max, which a score reports")
    if len(facts) != len(frame):
        raise AlertModelError("facts differ in length from the frame")
    if not facts:
        return []
    fact_columns = [c for c in columns if "=" in c]
    held = frame[fact_columns].to_numpy()
    for row, alert in zip(held, facts, strict=True):
        named = {f"{i.group}.{i.name}={i.value}" for i in flatten(alert)}
        if any(
            bool(value) != (name in named) for name, value in zip(fact_columns, row, strict=True)
        ):
            raise AlertModelError("the facts do not belong to the rows of the frame")
    x = model.base.preprocessor.transform(frame[list(model.base.columns)])
    decisions = model.base.classifier.decision_function(x)
    probabilities = _calibrated(model, decisions)
    if not np.isfinite(probabilities).all():
        raise AlertModelError("the model returned a probability that is not finite")
    novelty = frame["novelty_max"].to_numpy(dtype=float)
    return [
        MLAlertScore(
            alert_id=alert.alert_id,
            probability=float(probabilities[i]),
            model_version=model.model_version,
            novelty_max=float(novelty[i]),
            top_facts=_top_facts(model, x[i : i + 1], float(decisions[i]), alert),
        )
        for i, alert in enumerate(facts)
    ]


# --- artifacts ---------------------------------------------------------------------------------


def _key(kind: str, variant: str | None) -> str:
    """The card key and file stem part. Both values are checked: they become a file name."""
    _check_kind(kind)
    if variant is not None and variant not in get_args(ModelVariant):
        raise AlertModelError("unknown model variant")
    return kind if variant is None else f"{kind}_{variant}"


def _read_card(path: Path) -> ModelCard:
    try:
        return ModelCard.model_validate_json(path.read_bytes())
    except (OSError, ValueError) as error:
        raise AlertModelError("the model card is missing or not valid") from error


def _replace(path: Path, content: bytes) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(content)
    os.replace(temporary, path)


def _write_card(path: Path, card: ModelCard) -> None:
    _replace(path, card.model_dump_json(indent=2).encode("utf-8"))


def _choice_key(variant: Variant | None) -> Literal["default", "full", "portable"]:
    if variant is None:
        return "default"
    if variant not in get_args(ModelVariant):
        raise AlertModelError("unknown model variant")
    return variant


def choose_model(suite_root: Path, *, variant: Variant | None = None) -> ModelChoice | None:
    """Choose the kind of one variant by grouped cross-validation F1 and record it in the card.

    None, and no recorded choice, unless every kind is there and was cross-validated on the very
    same data: a number from another feature set says nothing about this one.
    """
    name = _choice_key(variant)
    path = suite_root.resolve() / "ml" / _CARD_NAME
    card = _read_card(path)
    scores: dict[ModelKind, float | None] = {}
    data: set[str] = set()
    for kind in get_args(ModelKind):
        entry = card.models.get(_key(kind, variant))
        reports = [] if entry is None else [r for r in entry.cv_report if r.scheme == "grouped"]
        if reports:
            scores[kind] = reports[0].f1
            data.add(reports[0].data_sha256)
    chosen = {key: value for key, value in card.chosen.items() if key != name}
    choice = None
    usable = [(f1, kind) for kind, f1 in scores.items() if f1 is not None]
    if len(scores) == len(get_args(ModelKind)) and len(data) == 1 and usable:
        # `max` keeps the first of a tie, and the kinds are listed simplest first.
        _, best = max(usable, key=lambda item: item[0])
        listed = ", ".join(
            f"{kind} {'n/a' if f1 is None else format(f1, '.4f')}" for kind, f1 in scores.items()
        )
        reason = (
            f"highest F1 of grouped cross-validation on dev at p = 0.5 ({listed}); "
            "a tie goes to logreg"
        )
        choice = ModelChoice(kind=best, reason=reason, cv_f1=scores)
        chosen[name] = choice
    _write_card(path, card.model_copy(update={"chosen": chosen}))
    return choice


def save_transfer(suite_root: Path, check: TransferCheck) -> Path:
    """Record a transfer check in the model card."""
    path = suite_root.resolve() / "ml" / _CARD_NAME
    card = _read_card(path)
    transfer = {**card.transfer, check.suite: check}
    _write_card(path, card.model_copy(update={"transfer": transfer}))
    return path


def save_alert_model(
    model: CalibratedAlertModel,
    suite_root: Path,
    *,
    variant: Variant | None = None,
    training_suites: Sequence[TrainingSuite],
    split_sizes: dict[TrainingSplit, dict[Literal["attack", "benign"], int]],
    cv_reports: Sequence[CVReport],
    dev: DevEvaluation,
    probe_result: float | None,
) -> Path:
    """Write ``<suite root>/ml/alert_model_<kind>[_<variant>].joblib`` and its card entry."""
    key = _key(model.base.kind, variant)
    directory = suite_root.resolve() / "ml"
    card_path = directory / _CARD_NAME
    # A damaged card raises here, before anything is written over.
    card = _read_card(card_path) if card_path.exists() else ModelCard(models={})
    entries = dict(card.models)
    # A choice made before this model was saved, and what was measured with it, is stale.
    chosen = {name: c for name, c in card.chosen.items() if name != _choice_key(variant)}
    transfer = {} if variant == "portable" else dict(card.transfer)
    buffer = io.BytesIO()
    joblib.dump(model, buffer)
    content = buffer.getvalue()
    entries[key] = ModelCardEntry(
        kind=model.base.kind,
        variant=variant,
        model_version=model.model_version,
        sha256=hashlib.sha256(content).hexdigest(),
        sklearn_version=sklearn.__version__,
        calibration_method=model.method,
        columns=list(model.base.columns),
        training_suites=list(training_suites),
        split_sizes=split_sizes,
        cv_report=list(cv_reports),
        calibration_table=dev.calibration_table,
        brier_score=dev.brier_score,
        probe_result=probe_result,
        decision_threshold=dev.decision_threshold,
    )
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"alert_model_{key}.joblib"
    _replace(path, content)
    _write_card(card_path, ModelCard(models=entries, chosen=chosen, transfer=transfer))
    return path


def load_alert_model(
    suite_root: Path, kind: ModelKind, *, variant: Variant | None = None
) -> tuple[CalibratedAlertModel, ModelCardEntry]:
    """The saved model and its card entry (which holds the decision threshold)."""
    key = _key(kind, variant)
    directory = suite_root.resolve() / "ml"
    entry = _read_card(directory / _CARD_NAME).models.get(key)
    if entry is None:
        raise AlertModelError("the model card has no entry for this model")
    path = directory / f"alert_model_{key}.joblib"
    if path.resolve().parent != directory:
        raise AlertModelError("the model file is outside the suite root")
    try:
        content = path.read_bytes()
    except OSError as error:
        raise AlertModelError("the model file cannot be read") from error
    if hashlib.sha256(content).hexdigest() != entry.sha256:
        raise AlertModelError("the model file does not match the SHA-256 in the model card")
    if entry.sklearn_version != sklearn.__version__:
        raise AlertModelError("the model was saved by another scikit-learn version: train again")
    model = joblib.load(io.BytesIO(content))  # the very bytes that were hashed
    if not isinstance(model, CalibratedAlertModel) or model.model_version != entry.model_version:
        raise AlertModelError("the model file does not hold the model of the card")
    return model, entry


def load_chosen_model(
    suite_root: Path, *, variant: Variant | None = None
) -> tuple[CalibratedAlertModel, ModelCardEntry]:
    """The model of the kind chosen for this variant (None on `windows`)."""
    card = _read_card(suite_root.resolve() / "ml" / _CARD_NAME)
    choice = card.chosen.get(_choice_key(variant))
    if choice is None:
        raise AlertModelError("the model card has no chosen model: train every kind first")
    return load_alert_model(suite_root, choice.kind, variant=variant)


def _novelty_path(suite_root: Path, variant: Variant | None) -> Path:
    if variant is not None and variant not in get_args(ModelVariant):
        raise AlertModelError("unknown model variant")
    name = "novelty_portable" if variant == "portable" else "novelty"
    return suite_root.resolve() / "ml" / f"{name}.joblib"


def save_novelty(model: TrainedModel, suite_root: Path, *, variant: Variant | None = None) -> Path:
    """Write ``<suite root>/ml/novelty[_portable].joblib`` and, beside it, its SHA-256."""
    path = _novelty_path(suite_root, variant)
    buffer = io.BytesIO()
    joblib.dump(model, buffer)
    content = buffer.getvalue()
    path.parent.mkdir(parents=True, exist_ok=True)
    _replace(path, content)
    digest = f"{hashlib.sha256(content).hexdigest()} {sklearn.__version__}"
    _replace(path.with_suffix(".sha256"), digest.encode("ascii"))
    return path


def load_novelty(suite_root: Path, *, variant: Variant | None = None) -> TrainedModel:
    """The saved novelty model, unpickled only if its bytes match the recorded SHA-256."""
    path = _novelty_path(suite_root, variant)
    try:
        content = path.read_bytes()
        recorded = path.with_suffix(".sha256").read_text(encoding="ascii").split()
    except (OSError, ValueError) as error:
        raise AlertModelError("the novelty model or its hash cannot be read") from error
    if recorded != [hashlib.sha256(content).hexdigest(), sklearn.__version__]:
        raise AlertModelError(
            "the novelty model does not match its SHA-256 and scikit-learn version"
        )
    model: TrainedModel = joblib.load(io.BytesIO(content))
    return model
