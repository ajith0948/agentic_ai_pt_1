"""Public detection rules rated "high" or "critical", used as clues (ARCHITECTURE §17.14).

SigmaHQ's rules hold what many analysts know about Windows attacks. Each was compiled to an SQL
condition by ``scripts/build_host_signals.py``. Here they run on the few events of one alert, in a
table in memory. A rule that also matched on a harmless learning computer is not in the file.

Values come from the log and are bound, never put into the SQL text.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from pathlib import Path
from threading import Lock

from warden.ingest.event_store import is_column_name, sigma_name
from warden.models.events import NormalizedEvent
from warden.models.host_signals import ExpertRule, ExpertRules

_MAX_VALUE = 8000


class ExpertSignError(ValueError):
    """The rule file cannot be used."""


class ExpertSigns:
    """The rules, ready to match. One table is reused, so calls are taken one after another."""

    def __init__(self, rules: ExpertRules) -> None:
        self.version = rules.version
        self.rules = rules.rules
        self._columns: dict[str, str] = {}
        for name in ("EventID", "Channel", *(f for rule in self.rules for f in rule.fields)):
            if not is_column_name(name):
                raise ExpertSignError(f"a rule names an unusable field: {name!r}")
            self._columns.setdefault(name.lower(), name)
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        self._lock = Lock()
        columns = ", ".join(f'"{name}" TEXT' for name in self._columns.values())
        self._db.execute(f"CREATE TABLE logs (number INTEGER PRIMARY KEY, {columns})")
        try:
            for rule in self.rules:
                self._db.execute(self._query(rule))
        except sqlite3.Error as exc:
            raise ExpertSignError(f"rule {rule.rule_id} cannot run: {type(exc).__name__}") from exc

    @staticmethod
    def _query(rule: ExpertRule) -> str:
        return f"SELECT number FROM logs WHERE {rule.where}"  # noqa: S608  # from our own file

    def _insert(self, number: int, event: NormalizedEvent) -> None:
        row = {"channel": event.channel, "eventid": event.event_code}
        for path, field in event.fields.items():
            name = sigma_name(path).lower()
            if name in self._columns:
                row[name] = field.value[:_MAX_VALUE]
        names = ", ".join(f'"{self._columns[name]}"' for name in row)
        marks = ", ".join("?" * (len(row) + 1))
        self._db.execute(
            f"INSERT INTO logs (number, {names}) VALUES ({marks})",  # noqa: S608
            [number, *row.values()],
        )

    def matches(self, events: Sequence[NormalizedEvent]) -> list[tuple[ExpertRule, ...]]:
        """The rules that match, for each event."""
        found: list[list[ExpertRule]] = [[] for _ in events]
        with self._lock:
            self._db.execute("DELETE FROM logs")
            for number, event in enumerate(events):
                self._insert(number, event)
            for rule in self.rules:
                for (number,) in self._db.execute(self._query(rule)):
                    found[number].append(rule)
        return [tuple(rules) for rules in found]


def load_expert_signs(path: Path) -> ExpertSigns:
    try:
        return ExpertSigns(ExpertRules.model_validate_json(path.read_text("utf-8")))
    except (OSError, ValueError) as exc:
        raise ExpertSignError(f"cannot use {path.name}: {type(exc).__name__}") from exc
