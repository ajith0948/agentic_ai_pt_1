"""What people of one site already answered (ARCHITECTURE §17.13).

No reading of a request can tell that an in-house application sends raw SQL all day: only the site
knows. So a person's answers are kept by the pattern of the alert, which is the page, the field with
the most signals and the kinds of attack it looks like. After ``NEEDED`` equal answers the pattern
is known, until somebody answers it differently.

Only people write here, never a model or a log. A pattern is stored as a hash, so the file holds no
request text. Limit: whoever attacks through a field that is known to be harmless, with the same
kind of text, is taken for harmless too. The answer is a best guess and closes nothing.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path

from warden.models.bench_v2 import BinaryLabel
from warden.models.web_request import SiteAnswer, WebRequest
from warden.web.signals import SignalSet
from warden.web.value_model import telling_values

NEEDED = 2
_LONG_SEGMENT = 60
_ID = re.compile(r"[0-9a-fA-F-]{16,}|0+")


class SiteMemoryError(ValueError):
    """The answers cannot be read. The message holds no log text."""


def page(url: str) -> str:
    """The path with everything that looks like an id replaced."""
    parts = []
    for part in url.partition("?")[0].split("/"):
        plain = re.sub(r"\d+", "0", part)
        parts.append("*" if _ID.fullmatch(plain) or len(plain) > _LONG_SEGMENT else plain)
    return "/".join(parts)


def pattern_of(signals: SignalSet, request: WebRequest) -> str:
    value = telling_values(signals, request, 1)[0][0]
    families = sorted({rule.family for rule in signals.matches(value.place, value.text)})
    words = [request.method, page(request.url), value.place, value.name, families]
    text = json.dumps(words, ensure_ascii=True)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


class SiteMemory:
    def __init__(self, path: Path | None = None) -> None:
        self._path = path
        self._answers: dict[str, list[BinaryLabel]] = defaultdict(list)
        self._runs: set[str] = set()
        if path is not None and path.is_file():
            try:
                with path.open(encoding="utf-8") as handle:
                    for line in handle:
                        answer = SiteAnswer.model_validate_json(line)
                        self._answers[answer.pattern].append(answer.label)
                        self._runs.add(answer.run_id)
            except (OSError, ValueError) as error:
                raise SiteMemoryError(f"cannot read {path.name}") from error

    def known(self, pattern: str) -> BinaryLabel | None:
        """The answer people keep giving, or None when there are too few or they differ."""
        answers = self._answers.get(pattern, [])[-NEEDED:]
        if len(answers) < NEEDED or len(set(answers)) > 1:
            return None
        return answers[0]

    def has_run(self, run_id: str) -> bool:
        """Whether answers of this run were kept before."""
        return run_id in self._runs

    def add(self, pattern: str, label: BinaryLabel, *, run_id: str = "") -> None:
        """Keep one person's answer."""
        answer = SiteAnswer(pattern=pattern, label=label, run_id=run_id)
        self._answers[pattern].append(label)
        self._runs.add(run_id)
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8", newline="\n") as out:
                out.write(answer.model_dump_json() + "\n")
