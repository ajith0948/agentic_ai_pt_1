"""ML for Windows alerts (ARCHITECTURE §17.14): every event is scored on its own, the worst counts.

It learns from what events say, not from which rule fired: attack alerts of several recordings on
one side, on the other harmless alerts and a sample of all events of harmless computers. A linear
model reads three kinds of clues: words of the fields, which program started which from what kind of
folder, and which public expert rules match.

Every source counts the same, and within a source a rule or kind of event counts by the square root
of its size, so a large recording cannot set the rules. User names, ids and numbers are blanked.

The text is untrusted and goes to scikit-learn only. Loading a joblib file runs code, so ``load``
reads only a file whose SHA-256 is recorded beside it.
"""

from __future__ import annotations

import hashlib
import io
import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

import joblib
import numpy as np
import sklearn
from scipy.sparse import hstack
from sklearn.feature_extraction import DictVectorizer
from sklearn.feature_extraction.text import HashingVectorizer, TfidfTransformer
from sklearn.linear_model import LogisticRegression

from warden.agents.host_reader import EventParts, event_parts
from warden.hosts.expert_signs import ExpertSigns
from warden.models.events import NormalizedEvent
from warden.models.host_reading import HostScore
from warden.models.host_signals import ExpertRule

FILE = "event_model.joblib"
ALERT_SHARE = 0.6  # of the weight of harmless material that harmless alerts get, not other events
_USER = re.compile(r"(c:\\users\\)[^\\\"' ]+")
_GUID = re.compile(r"\{?[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}?")
_HEX = re.compile(r"\b[0-9a-f]{16,}\b")
_NUMBER = re.compile(r"\d+")
_WORD = re.compile(r"[a-z_.\-]{2,}|0+|[^\sa-z0]")
_NAMES = {"Image", "ParentImage", "SourceImage"}
_FREE_TEXT = {"CommandLine", "ScriptBlockText"}
# A publisher's words name the product, and an attacker can copy them.
_SKIPPED = {
    "Description", "Company", "Product", "OriginalFileName", "CallTrace", "CurrentDirectory",
    "Signature",
}  # fmt: skip
_FOLDERS = (
    ("\\temp\\", "temp"),
    ("\\downloads\\", "downloads"),
    ("\\users\\public", "public"),
    ("\\appdata\\", "appdata"),
    ("\\windows\\system32\\", "system"),
    ("\\windows\\syswow64\\", "system"),
    ("\\windows\\", "windows"),
    ("program files", "programs"),
    ("progra~", "programs"),
    ("\\programdata\\", "programdata"),
    ("\\users\\", "user"),
    ("\\device\\", "device"),
)

Shown = tuple[str, tuple[tuple[str, str], ...]]  # an event's heading and its shown fields


class EventModelError(ValueError):
    """Training, loading or scoring cannot go ahead. The message holds no log text."""


@dataclass(frozen=True)
class TrainingEvent:
    shown: Shown
    rules: tuple[ExpertRule, ...]
    attack: bool
    source: str
    group: str  # the rule of its alert, or the kind of event
    alert: bool  # False: any event of a harmless computer


def _clean(value: str) -> str:
    value = _USER.sub(r"\1u", value.lower())
    return _NUMBER.sub("0", _HEX.sub("#", _GUID.sub("{g}", value)))


def _folder(path: str) -> str:
    low = path.lower()
    return next((name for part, name in _FOLDERS if part in low), "other")


def _program(path: str) -> str:
    return _clean(re.split(r"[\\/]", path)[-1])


def words(shown: Shown) -> list[str]:
    """The clues in an event's text, each once."""
    heading, own = shown
    fields = dict(own)
    found = [f"event={heading}"]
    image = fields.get("Image") or fields.get("SourceImage")
    parent = fields.get("ParentImage")
    if image:
        found += [f"program={_program(image)}", f"folder={_folder(image)}"]
        found.append(f"event_program={heading[-3:]}{_program(image)}")
    if parent:
        found += [f"parent={_program(parent)}", f"parent_folder={_folder(parent)}"]
    if image and parent:
        found.append(f"start={_program(parent)}>{_program(image)}")
        found.append(f"start_folder={_folder(parent)}>{_folder(image)}")
    for name, value in own:
        if name in _SKIPPED or name in _NAMES:
            continue
        if "\\" in value and name not in _FREE_TEXT:
            found.append(f"{name}@{_folder(value)}")
        parts = _WORD.findall(_clean(value))
        found += [f"{name}={part}" for part in parts]
        found += [f"{a}_{b}" for a, b in pairwise(parts)]
    return list(dict.fromkeys(found))


def rule_clues(rules: Sequence[ExpertRule]) -> dict[str, float]:
    if not rules:
        return {}
    clues = {f"tactic={tactic}": 1.0 for rule in rules for tactic in rule.tactics}
    return clues | {"any": 2.0, "count": min(len(rules), 4) / 2}


def _hasher() -> HashingVectorizer:
    return HashingVectorizer(
        analyzer=words, n_features=2**19, alternate_sign=False, norm=None, binary=True
    )


@dataclass(frozen=True)
class EventModel:
    tfidf: TfidfTransformer
    clues: DictVectorizer
    linear: LogisticRegression
    version: str

    def events(self, shown: Sequence[Shown], rules: Sequence[Sequence[ExpertRule]]) -> np.ndarray:
        """One score per event; above 0 looks like an attack."""
        text = self.tfidf.transform(_hasher().transform(shown))
        clues = self.clues.transform([rule_clues(own) for own in rules])
        scores: np.ndarray = self.linear.decision_function(hstack([text, clues]).tocsr())
        return scores

    def score(self, signs: ExpertSigns, events: Sequence[NormalizedEvent]) -> HostScore:
        """The worst event of an alert. Raises ``UnreadableEvents`` when none can be read."""
        parts, kept = distinct(events)
        rules = signs.matches(kept)
        scores = self.events(parts.shown, rules)
        titles = dict.fromkeys(rule.title for own in rules for rule in own)
        return HostScore(score=float(scores.max()), signs=tuple(titles))


def distinct(events: Sequence[NormalizedEvent]) -> tuple[EventParts, list[NormalizedEvent]]:
    """What is shown of an alert's events, and the event behind each shown one."""
    parts = event_parts(events)
    kept: list[NormalizedEvent] = []
    left = list(parts.shown)
    for event in events:
        if not left:
            break
        try:
            own = event_parts([event]).shown[0]
        except ValueError:  # an event without a readable field
            continue
        if own in left:
            left.remove(own)
            kept.append(event)
    return parts, kept


def _even(rows: Sequence[TrainingEvent]) -> np.ndarray:
    """Weights that add up to 1, the same for every source."""
    if not rows:
        return np.zeros(0)
    sizes = Counter((row.source, row.group) for row in rows)
    weights = [sizes[row.source, row.group] ** -0.5 for row in rows]
    totals: dict[str, float] = defaultdict(float)
    for row, weight in zip(rows, weights, strict=True):
        totals[row.source] += weight
    return np.array(
        [w / totals[row.source] / len(totals) for row, w in zip(rows, weights, strict=True)]
    )


def _weights(rows: Sequence[TrainingEvent]) -> np.ndarray:
    weights = np.zeros(len(rows))
    parts = ((True, True, 1.0), (False, True, ALERT_SHARE), (False, False, 1 - ALERT_SHARE))
    for attack, alert, share in parts:
        own = [i for i, row in enumerate(rows) if (row.attack, row.alert) == (attack, alert)]
        weights[own] = share * _even([rows[i] for i in own])
    return weights * len(rows) / weights.sum()


def _version(rows: Sequence[TrainingEvent]) -> str:
    digest = hashlib.sha256()
    for row in rows:
        ids = [rule.rule_id for rule in row.rules]
        digest.update(repr((row.shown, ids, row.attack, row.source, row.group)).encode())
    return f"host-events-{digest.hexdigest()[:12]}"


def fit(rows: Sequence[TrainingEvent]) -> EventModel:
    if len({row.attack for row in rows}) != 2:
        raise EventModelError("training needs attacks and harmless events")
    text = _hasher().transform([row.shown for row in rows])
    tfidf = TfidfTransformer().fit(text)
    clues = DictVectorizer()
    table = clues.fit_transform([rule_clues(row.rules) for row in rows])
    linear = LogisticRegression(C=1.0, max_iter=300).fit(
        hstack([tfidf.transform(text), table]).tocsr(),
        np.array([row.attack for row in rows]),
        sample_weight=_weights(rows),
    )
    return EventModel(tfidf=tfidf, clues=clues, linear=linear, version=_version(rows))


def save(model: EventModel, directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    buffer = io.BytesIO()
    joblib.dump(model, buffer, compress=3)
    path = directory / FILE
    path.write_bytes(buffer.getvalue())
    digest = hashlib.sha256(buffer.getvalue()).hexdigest()
    path.with_suffix(".sha256").write_text(f"{digest} {sklearn.__version__}\n", encoding="ascii")
    return path


def load(directory: Path) -> EventModel:
    path = directory / FILE
    try:
        content = path.read_bytes()
        recorded = path.with_suffix(".sha256").read_text(encoding="ascii").split()
    except (OSError, ValueError) as error:
        raise EventModelError("the host model or its hash cannot be read") from error
    if recorded != [hashlib.sha256(content).hexdigest(), sklearn.__version__]:
        raise EventModelError("the host model does not match its SHA-256 and scikit-learn version")
    model = joblib.load(io.BytesIO(content))
    if not isinstance(model, EventModel):
        raise EventModelError("the file does not hold a host model")
    return model
