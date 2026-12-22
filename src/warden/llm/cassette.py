"""Record/replay cache for LLM and external tool calls (ARCHITECTURE §8.3, TASKS T3.3, C-6).

Every external exchange is keyed by a SHA-256 of its canonical request. Volatile transport fields
(credentials, request ids, timestamps) are stripped first, so the same logical request gets the
same key on every run. ``replay`` never touches the network: a miss raises :class:`CassetteMiss`.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, get_args

from warden.canonical import canonical_json

CassetteMode = Literal["live", "record", "replay", "replay_or_live"]
CassetteKind = Literal["llm", "tool", "classifier"]

VOLATILE_KEYS = frozenset(
    {
        "authorization",
        "api-key",
        "x-api-key",
        "x-request-id",
        "request_id",
        "timestamp",
        "date",
        "user-agent",
        "traceparent",
    }
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cassette (
    key TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    request_json TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL
)
"""
_UPSERT = "INSERT OR REPLACE INTO cassette VALUES (?, ?, ?, ?, ?, ?, ?)"


class CassetteMiss(LookupError):
    """Replay mode found no recording for this request."""


def canonical_request(value: Any) -> Any:
    """Drop volatile transport fields at every depth. Message order is kept, since it matters."""
    if isinstance(value, Mapping):
        return {
            str(key): canonical_request(item)
            for key, item in value.items()
            if str(key).lower() not in VOLATILE_KEYS
        }
    if isinstance(value, list | tuple):
        return [canonical_request(item) for item in value]
    return value


def request_key(*, kind: str, provider: str, model: str, request: Mapping[str, Any]) -> str:
    material = {
        "kind": kind,
        "provider": provider,
        "model": model,
        "request": canonical_request(request),
    }
    return hashlib.sha256(canonical_json(material)).hexdigest()


@contextmanager
def _database(path: Path) -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(path)
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


class Cassette:
    """A SQLite-backed cache of responses, one row per canonical request."""

    def __init__(
        self,
        path: Path,
        *,
        mode: CassetteMode,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if mode not in get_args(CassetteMode):
            raise ValueError(
                f"unknown cassette mode {mode!r}; expected one of {get_args(CassetteMode)}"
            )
        self.path = path
        self.mode = mode
        self._clock = clock
        path.parent.mkdir(parents=True, exist_ok=True)
        with _database(path) as db:
            db.execute(_SCHEMA)

    def get(self, key: str) -> bytes | None:
        with _database(self.path) as db:
            row = db.execute("SELECT response_json FROM cassette WHERE key = ?", (key,)).fetchone()
        return None if row is None else str(row[0]).encode("utf-8")

    def put(
        self,
        key: str,
        *,
        kind: str,
        provider: str,
        model: str,
        request: Mapping[str, Any],
        response: bytes,
    ) -> None:
        request_text = canonical_json(canonical_request(request)).decode("utf-8")
        with _database(self.path) as db:
            db.execute(
                _UPSERT,
                (
                    key,
                    kind,
                    provider,
                    model,
                    request_text,
                    response.decode("utf-8"),
                    self._clock().isoformat(),
                ),
            )

    def call(
        self,
        *,
        kind: CassetteKind,
        provider: str,
        model: str,
        request: Mapping[str, Any],
        live: Callable[[], bytes],
    ) -> tuple[bytes, bool]:
        """Return ``(response, from_cache)`` under the configured mode."""
        key = request_key(kind=kind, provider=provider, model=model, request=request)
        if self.mode == "live":
            return live(), False
        if self.mode == "replay":
            cached = self.get(key)
            if cached is None:
                raise CassetteMiss(f"no recording for {kind} {provider}/{model} ({key[:12]})")
            return cached, True
        if self.mode == "replay_or_live":
            cached = self.get(key)
            if cached is not None:
                return cached, True
        response = live()
        self.put(key, kind=kind, provider=provider, model=model, request=request, response=response)
        return response, False

    def export_to(self, path: Path, *, kinds: Iterable[str] | None = None) -> int:
        """Write matching rows as canonical JSON lines, sorted by key. Returns the row count."""
        wanted = set(kinds) if kinds is not None else None
        with _database(self.path) as db:
            rows = db.execute(
                "SELECT key, kind, provider, model, request_json, response_json, created_at "
                "FROM cassette ORDER BY key"
            ).fetchall()
        selected = [row for row in rows if wanted is None or row[1] in wanted]
        lines = []
        for key, kind, provider, model, request_text, response_text, created_at in selected:
            record = {
                "key": key,
                "kind": kind,
                "provider": provider,
                "model": model,
                "request": json.loads(request_text),
                "response": response_text,
                "created_at": created_at,
            }
            lines.append(canonical_json(record).decode("utf-8") + "\n")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(lines), encoding="utf-8", newline="\n")
        return len(selected)

    def import_from(self, path: Path) -> int:
        count = 0
        with _database(self.path) as db:
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                record = json.loads(line)
                db.execute(
                    _UPSERT,
                    (
                        record["key"],
                        record["kind"],
                        record["provider"],
                        record["model"],
                        canonical_json(record["request"]).decode("utf-8"),
                        record["response"],
                        record["created_at"],
                    ),
                )
                count += 1
        return count
