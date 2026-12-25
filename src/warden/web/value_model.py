"""ML for web attacks (§17.13): every value of a request is scored on its own, the worst one counts.

Training knows which requests are attacks, not which value makes them one. So it starts from the
value with the most signals and repeats: fit, then take the value the fit finds worst. All values of
a harmless request are harmless. Two models are added up, trees over the signals and a linear model
over short runs of letters; each covers what the other misses.

Every source counts the same, and so do its attacks and its harmless requests; within a source, a
site or attack kind counts by the square root of its size. A large source cannot set the rules.

The text is untrusted and goes to scikit-learn only. Loading a joblib file runs code, so ``load``
reads only a file whose SHA-256 is recorded beside it.
"""

from __future__ import annotations

import hashlib
import io
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.feature_extraction.text import HashingVectorizer, TfidfTransformer
from sklearn.linear_model import LogisticRegression

from warden.models.web_request import RequestValue, WebRequest, WebScore
from warden.web.signals import FAMILIES, SignalSet
from warden.web.values import request_values

FILE = "value_model.joblib"
TRAINED_VALUES = 12  # of one request; more add only time
SCORED_VALUES = 40
_ROUNDS = 3
_LETTERS = 600  # characters of a value that the letter model reads
_NUMBER = re.compile(r"\d+")


class ValueModelError(ValueError):
    """Training, loading or scoring cannot go ahead. The message holds no request text."""


@dataclass(frozen=True)
class TrainingRequest:
    request: WebRequest
    attack: bool
    source: str
    group: str  # a site, an application or a kind of attack


def telling_values(
    signals: SignalSet, request: WebRequest, limit: int
) -> list[tuple[RequestValue, dict[str, float]]]:
    """The values with the most signals, worst first, and always the path."""
    ranked = []
    for number, value in enumerate(request_values(request)):
        found = signals.features(value.place, value.text)
        weight = 3 * found.get("level_1", 0.0) + found.get("level_2", 0.0) + 0.3 * found["special"]
        ranked.append((-weight, number, value, found))
    ranked.sort(key=lambda entry: entry[:2])
    kept = ranked[:limit]
    if not any(entry[1] == 0 for entry in kept):
        kept.append(next(entry for entry in ranked if entry[1] == 0))
    return [(value, found) for _, _, value, found in kept]


def _letters(value: RequestValue) -> str:
    return f"{value.place[0]} " + _NUMBER.sub("0", value.text[:_LETTERS].lower())


def _hasher() -> HashingVectorizer:
    return HashingVectorizer(
        analyzer="char", ngram_range=(1, 4), n_features=2**18, alternate_sign=False, lowercase=False
    )


@dataclass(frozen=True)
class ValueModel:
    vectorizer: DictVectorizer
    trees: tuple[Any, ...]
    tfidf: TfidfTransformer
    letters: LogisticRegression
    version: str

    def values(self, rows: Sequence[tuple[RequestValue, dict[str, float]]]) -> np.ndarray:
        """One score per value; above 0 looks like an attack."""
        signals = self.vectorizer.transform([found for _, found in rows])
        words = self.tfidf.transform(_hasher().transform([_letters(value) for value, _ in rows]))
        trees = np.mean([tree.decision_function(signals) for tree in self.trees], axis=0)
        scores: np.ndarray = (trees + self.letters.decision_function(words)) / 2
        return scores

    def score(self, signals: SignalSet, request: WebRequest) -> WebScore:
        rows = telling_values(signals, request, SCORED_VALUES)
        scores = self.values(rows)
        worst = int(np.argmax(scores))
        value = rows[worst][0]
        families = {rule.family for rule in signals.matches(value.place, value.text)}
        return WebScore(
            score=float(scores[worst]),
            place=value.place,
            signals=tuple(FAMILIES[family] for family in sorted(families)),
        )


def _weights(rows: Sequence[TrainingRequest]) -> np.ndarray:
    sizes = Counter((row.source, row.attack, row.group) for row in rows)
    weights = np.array([sizes[row.source, row.attack, row.group] ** -0.5 for row in rows])
    totals: Counter[tuple[str, bool]] = Counter()
    for row, weight in zip(rows, weights, strict=True):
        totals[row.source, row.attack] += weight
    return np.array(
        [w / totals[row.source, row.attack] for row, w in zip(rows, weights, strict=True)]
    )


def _worst(scores: np.ndarray, owners: np.ndarray, among: np.ndarray) -> np.ndarray:
    """For each request, the position among ``among`` of its value with the highest score."""
    order = among[np.lexsort((scores[among], owners[among]))]
    last = np.append(owners[order][1:] != owners[order][:-1], True)
    found: np.ndarray = order[last]
    return found


@dataclass(frozen=True)
class Prepared:
    """The training values and their signals, computed once for any number of fits."""

    rows: tuple[TrainingRequest, ...]
    owners: np.ndarray  # the row each value belongs to
    vectorizer: DictVectorizer
    table: np.ndarray
    tfidf: TfidfTransformer
    words: Any


def prepare(signals: SignalSet, rows: Sequence[TrainingRequest]) -> Prepared:
    values: list[tuple[RequestValue, dict[str, float]]] = []
    owners: list[int] = []
    for number, row in enumerate(rows):
        own = telling_values(signals, row.request, TRAINED_VALUES)
        values += own
        owners += [number] * len(own)
    vectorizer = DictVectorizer(dtype=np.float32, sparse=False)
    table = vectorizer.fit_transform([found for _, found in values])
    counts = _hasher().transform([_letters(value) for value, _ in values])
    tfidf = TfidfTransformer(sublinear_tf=True).fit(counts)
    return Prepared(
        rows=tuple(rows),
        owners=np.array(owners),
        vectorizer=vectorizer,
        table=table,
        tfidf=tfidf,
        words=tfidf.transform(counts),
    )


def _version(rows: Sequence[TrainingRequest]) -> str:
    digest = hashlib.sha256()
    for row in rows:
        digest.update(row.request.model_dump_json().encode("utf-8", "replace"))
        digest.update(f"{row.attack}|{row.source}|{row.group}".encode("utf-8", "replace"))
    return f"web-values-{digest.hexdigest()[:12]}"


def fit(data: Prepared, *, without: str | None = None, seeds: int = 1) -> ValueModel:
    """Learn from all rows, or from all but one source to see how a new source would fare."""
    kept = np.array([row.source != without for row in data.rows])
    rows = [row for row in data.rows if row.source != without]
    if len({row.attack for row in rows}) < 2:
        raise ValueModelError("training needs attacks and harmless requests")
    row_weights = np.zeros(len(data.rows))
    row_weights[kept] = _weights(rows)
    owners = data.owners
    attack = np.array([row.attack for row in data.rows])[owners]
    weights = row_weights[owners]
    harmless = np.flatnonzero(~attack & kept[owners])
    suspects = np.flatnonzero(attack & kept[owners])
    # A harmless request with many values weighs at most twice as much as one with one value.
    weights[harmless] *= np.minimum(1.0, 2 / np.bincount(owners)[owners[harmless]])

    # Worst first within a request, as ``telling_values`` orders them.
    scores = -np.arange(len(owners), dtype=float)
    trees: list[Any] = []
    letters = LogisticRegression(C=2.0, solver="liblinear", max_iter=300, random_state=0)
    for round_number in range(_ROUNDS):
        used = np.concatenate([_worst(scores, owners, suspects), harmless])
        truth = attack[used]
        weight = weights[used] * len(used) / weights[used].sum()
        last = round_number == _ROUNDS - 1
        trees = [
            HistGradientBoostingClassifier(
                max_iter=120,
                learning_rate=0.08,
                max_leaf_nodes=15,
                min_samples_leaf=40,
                l2_regularization=1.0,
                max_features=0.4,
                early_stopping=False,
                random_state=seed,
            ).fit(data.table[used], truth, sample_weight=weight)
            for seed in range(seeds if last else 1)
        ]
        letters.fit(data.words[used], truth, sample_weight=weight)
        if not last:
            scores = (
                trees[0].decision_function(data.table) + letters.decision_function(data.words)
            ) / 2
    return ValueModel(
        vectorizer=data.vectorizer,
        trees=tuple(trees),
        tfidf=data.tfidf,
        letters=letters,
        version=_version(rows),
    )


def row_scores(model: ValueModel, data: Prepared, source: str) -> dict[int, float]:
    """The score of every request of one source, from its prepared values."""
    rows = np.flatnonzero(np.array([row.source == source for row in data.rows])[data.owners])
    trees = np.mean([tree.decision_function(data.table[rows]) for tree in model.trees], axis=0)
    scores = (trees + model.letters.decision_function(data.words[rows])) / 2
    best: dict[int, float] = {}
    for owner, score in zip(data.owners[rows], scores, strict=True):
        best[int(owner)] = max(best.get(int(owner), -np.inf), float(score))
    return best


def save(model: ValueModel, directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    buffer = io.BytesIO()
    joblib.dump(model, buffer, compress=3)
    path = directory / FILE
    path.write_bytes(buffer.getvalue())
    digest = hashlib.sha256(buffer.getvalue()).hexdigest()
    path.with_suffix(".sha256").write_text(f"{digest} {sklearn.__version__}\n", encoding="ascii")
    return path


def load(directory: Path) -> ValueModel:
    path = directory / FILE
    try:
        content = path.read_bytes()
        recorded = path.with_suffix(".sha256").read_text(encoding="ascii").split()
    except (OSError, ValueError) as error:
        raise ValueModelError("the web model or its hash cannot be read") from error
    if recorded != [hashlib.sha256(content).hexdigest(), sklearn.__version__]:
        raise ValueModelError("the web model does not match its SHA-256 and scikit-learn version")
    model = joblib.load(io.BytesIO(content))
    if not isinstance(model, ValueModel):
        raise ValueModelError("the file does not hold a web model")
    return model
