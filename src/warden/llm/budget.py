"""Per-model quota: RPM token bucket plus RPD/TPM/TPD windows (ARCHITECTURE §8.2, FR-LLM-02).

State lives in SQLite so every process sees the same counters. ``reserve`` runs in a
``BEGIN IMMEDIATE`` transaction, so two processes cannot both spend the last token. Quota is
reserved before a live call and is not refunded if that call later fails. This errs toward
counting spend.
"""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Final, Literal
from zoneinfo import ZoneInfo

from warden.models.config_models import ModelRoute

ResetRule = Literal["pacific_midnight", "rolling_24h"]
RESET_RULES: Final[dict[str, ResetRule]] = {
    "gemini": "pacific_midnight",
    "groq": "rolling_24h",
    "openrouter": "rolling_24h",  # assumed; confirm on the OpenRouter limits page on day 1
    "ollama": "rolling_24h",  # local process: rpm/rpd in models.yaml are a self-imposed soft cap,
    # not a provider-published rule, so there is no "midnight" to reset at -- rolling is the
    # closer fit of the two rules this module already knows.
}
PACIFIC: Final = ZoneInfo("America/Los_Angeles")
MINUTE: Final = 60.0
DAY: Final = 86400.0

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS llm_calls ("
    " provider TEXT NOT NULL, model TEXT NOT NULL, ts REAL NOT NULL, tokens INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS llm_calls_by_model ON llm_calls (provider, model, ts)",
    "CREATE TABLE IF NOT EXISTS llm_bucket ("
    " provider TEXT NOT NULL, model TEXT NOT NULL, tokens REAL NOT NULL, updated REAL NOT NULL,"
    " PRIMARY KEY (provider, model))",
)


class QuotaExceeded(RuntimeError):
    """A reservation would exceed one of the model's limits. ``limit`` names which one."""

    def __init__(self, provider: str, model: str, limit: str) -> None:
        super().__init__(f"{provider}/{model} would exceed its {limit} limit")
        self.provider = provider
        self.model = model
        self.limit = limit


@contextmanager
def _database(path: Path, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(path, isolation_level=None)
    try:
        if immediate:
            connection.execute("BEGIN IMMEDIATE")
        yield connection
        if immediate:
            connection.execute("COMMIT")
    except BaseException:
        if immediate and connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
    finally:
        connection.close()


def _window_start(provider: str, now: float) -> float:
    rule = RESET_RULES.get(provider)
    if rule is None:
        raise ValueError(f"no quota reset rule for provider {provider!r}")
    if rule == "rolling_24h":
        return now - DAY
    local = datetime.fromtimestamp(now, PACIFIC)
    return local.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


def _bucket(db: sqlite3.Connection, route: ModelRoute, now: float) -> float:
    """Tokens in the RPM bucket right now, refilled continuously up to ``rpm``."""
    row = db.execute(
        "SELECT tokens, updated FROM llm_bucket WHERE provider = ? AND model = ?",
        (route.provider, route.model),
    ).fetchone()
    stored, updated = (float(route.rpm), now) if row is None else (float(row[0]), float(row[1]))
    refill = max(0.0, now - updated) * route.rpm / MINUTE
    return min(float(route.rpm), stored + refill)


def _calls_since(db: sqlite3.Connection, route: ModelRoute, since: float) -> int:
    row = db.execute(
        "SELECT COUNT(*) FROM llm_calls WHERE provider = ? AND model = ? AND ts >= ?",
        (route.provider, route.model, since),
    ).fetchone()
    return int(row[0])


def _tokens_since(db: sqlite3.Connection, route: ModelRoute, since: float) -> int:
    row = db.execute(
        "SELECT COALESCE(SUM(tokens), 0) FROM llm_calls"
        " WHERE provider = ? AND model = ? AND ts >= ?",
        (route.provider, route.model, since),
    ).fetchone()
    return int(row[0])


def _first_exceeded(
    db: sqlite3.Connection, route: ModelRoute, now: float, tokens: int
) -> str | None:
    """Name the first limit that the reservation would break, or None if it fits."""
    day_start = _window_start(route.provider, now)
    if _bucket(db, route, now) < 1:
        return "rpm"
    if _calls_since(db, route, day_start) >= route.rpd:
        return "rpd"
    if route.tpm is not None and _tokens_since(db, route, now - MINUTE) + tokens > route.tpm:
        return "tpm"
    if route.tpd is not None and _tokens_since(db, route, day_start) + tokens > route.tpd:
        return "tpd"
    return None


class Budget:
    """Quota ledger for every (provider, model) pair the router can call."""

    def __init__(self, path: Path, *, clock: Callable[[], float] = time.time) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._clock = clock
        with _database(path) as db:
            for statement in _SCHEMA:
                db.execute(statement)

    def reserve(self, route: ModelRoute, *, tokens: int) -> None:
        """Spend one request and ``tokens`` tokens, or raise QuotaExceeded and spend nothing."""
        now = self._clock()
        with _database(self.path, immediate=True) as db:
            limit = _first_exceeded(db, route, now, tokens)
            if limit is not None:
                raise QuotaExceeded(route.provider, route.model, limit)
            bucket = _bucket(db, route, now)
            db.execute(
                "INSERT OR REPLACE INTO llm_bucket (provider, model, tokens, updated)"
                " VALUES (?, ?, ?, ?)",
                (route.provider, route.model, bucket - 1, now),
            )
            db.execute(
                "INSERT INTO llm_calls (provider, model, ts, tokens) VALUES (?, ?, ?, ?)",
                (route.provider, route.model, now, tokens),
            )

    def remaining(self, route: ModelRoute) -> dict[str, int | None]:
        """What is left in each limit right now. ``None`` means the provider sets no such limit."""
        now = self._clock()
        with _database(self.path) as db:
            bucket = _bucket(db, route, now)
            day_start = _window_start(route.provider, now)
            day_calls = _calls_since(db, route, day_start)
            minute_tokens = _tokens_since(db, route, now - MINUTE)
            day_tokens = _tokens_since(db, route, day_start)
        return {
            "rpm": max(0, int(bucket)),
            "rpd": max(0, route.rpd - day_calls),
            "tpm": None if route.tpm is None else max(0, route.tpm - minute_tokens),
            "tpd": None if route.tpd is None else max(0, route.tpd - day_tokens),
        }
