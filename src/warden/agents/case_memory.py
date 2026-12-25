"""The memory of solved cases (ARCHITECTURE §17.11): which alerts with a known answer look most like
this one. Code only, no model.

Two alerts are compared by their family and typed facts, and a rare shared fact counts more than a
common one. The ``context`` facts (how many events and alerts surround it) are left out: in recorded
data they tell an attack recording from a normal computer, which is no property of the attack.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from collections.abc import Iterable, Sequence
from pathlib import Path

from warden.facts.build import flatten
from warden.models.alerts import Alert
from warden.models.facts import AlertFacts
from warden.models.triage import SimilarCase, SolvedCase, fact_word

NEAREST = 7
_MAX_DIFFERS = 6


class CaseMemoryError(ValueError):
    """The solved cases cannot be used. The message holds no case text."""


def case_facts(facts: AlertFacts) -> tuple[str, ...]:
    """The facts two alerts are compared by."""
    return tuple(
        sorted(
            {
                fact_word(item.group, item.name, item.value)
                for item in flatten(facts)
                if item.group != "context"
            }
        )
    )


def alert_pattern(alert: Alert, facts: AlertFacts) -> str:
    """The key under which people's answers on such alerts are kept (§17.13): the rule and every
    fact two alerts are compared by. A hash, so it shows no log text."""
    text = json.dumps(["alert", alert.rule_id, *case_facts(facts)], ensure_ascii=True)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _words(family: str, facts: Iterable[str]) -> frozenset[str]:
    return frozenset({f"family={family}", *facts})


def _order(entry: tuple[float, str, SolvedCase]) -> tuple[float, str]:
    return (-entry[0], entry[1])


class CaseMemory:
    """Solved cases, ready to be searched. The answer does not depend on their order."""

    def __init__(self, cases: Iterable[SolvedCase]) -> None:
        self.cases = tuple(sorted(cases, key=lambda case: (case.suite, case.alert_id)))
        if len({(case.suite, case.alert_id) for case in self.cases}) != len(self.cases):
            raise CaseMemoryError("a solved case is in the memory twice")
        if {case.label for case in self.cases} != {"attack", "benign"}:
            raise CaseMemoryError("the memory needs solved attacks and solved benign cases")
        self._sets = [_words(case.family, case.facts) for case in self.cases]
        self._seen = Counter(word for words in self._sets for word in words)
        self._sizes = [self._size(words) for words in self._sets]

    def _weight(self, word: str) -> float:
        return math.log((1 + len(self.cases)) / max(self._seen[word], 1))

    def _size(self, words: Iterable[str]) -> float:
        return math.sqrt(math.fsum(self._weight(word) for word in sorted(words)))

    def similar(
        self,
        facts: Sequence[str],
        *,
        family: str,
        leave_out_group: tuple[str, str] | None = None,
        count: int = NEAREST,
    ) -> tuple[SimilarCase, ...]:
        """The closest solved cases that share anything with the alert, closest first.
        ``leave_out_group`` is a (suite, group): a
        benchmark leaves out the cases related to the alert, or it would look up its own answer."""
        wanted = _words(family, facts)
        size = self._size(wanted)
        scored: list[tuple[float, str, SolvedCase]] = []
        weights = {word: self._weight(word) for word in wanted}
        for case, words, own in zip(self.cases, self._sets, self._sizes, strict=True):
            if leave_out_group == (case.suite, case.group):
                continue
            shared = math.fsum(weights[word] for word in sorted(wanted & words))
            closeness = min(1.0, shared / (size * own)) if size and own else 0.0
            if closeness > 0:
                scored.append((closeness, case.alert_id, case))
        return tuple(
            SimilarCase(
                label=case.label,
                closeness=closeness,
                differs=tuple(sorted(set(case.facts) - wanted))[:_MAX_DIFFERS],
            )
            for closeness, _, case in sorted(scored, key=_order)[:count]
        )


def save_cases(cases: Sequence[SolvedCase], path: Path) -> None:
    CaseMemory(cases)  # refuses what could not be used
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    text = "".join(case.model_dump_json() + "\n" for case in cases)
    partial.write_text(text, encoding="utf-8", newline="\n")
    partial.replace(path)


def load_cases(path: Path) -> list[SolvedCase]:
    try:
        with path.open(encoding="utf-8") as handle:
            return [SolvedCase.model_validate_json(line) for line in handle]
    except (OSError, ValueError) as exc:
        raise CaseMemoryError(f"cannot read {path.name}: {type(exc).__name__}") from exc
