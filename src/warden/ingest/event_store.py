"""SQLite event store: canonical events and the wide Sigma projection (ARCHITECTURE §15, T1.6).

``events`` holds one row per event with its exact raw bytes and tiered fields. ``logs`` is a wide
projection with one TEXT column per Sigma field name, which the rule runner queries. Columns are
added on demand (``ensure_columns``), so a rule can name a field that no event has yet and simply
matches nothing. Every column name is checked against a strict pattern before it reaches SQL.

SQLite identifiers are case-insensitive, so ``User`` and ``user`` share one projection column. The
first spelling seen is the column name. ``fields_json`` in ``events`` keeps every spelling exactly.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Container, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from warden.canonical import canonical_json, sha256_hex
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier

COLUMN_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_\-]{0,63}$")
RESERVED_COLUMNS = frozenset({"event_id"})
INDEXED_COLUMNS = frozenset({"processguid", "parentprocessguid", "targetusername", "user"})
_COLUMNS = "event_id, source, source_file, ts, host, channel, event_code, raw, raw_sha256"

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS events ("
    " event_id TEXT PRIMARY KEY, source TEXT NOT NULL, source_file TEXT NOT NULL,"
    " ts TEXT NOT NULL, host TEXT NOT NULL, channel TEXT, event_code TEXT,"
    " raw BLOB NOT NULL, raw_sha256 TEXT NOT NULL, fields_json TEXT NOT NULL,"
    " source_sha256 TEXT)",
    "CREATE INDEX IF NOT EXISTS events_host_ts ON events (host, ts)",
    "CREATE TABLE IF NOT EXISTS logs (event_id TEXT PRIMARY KEY)",
    "CREATE TABLE IF NOT EXISTS alerts ("
    " alert_id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, host TEXT NOT NULL,"
    " created TEXT NOT NULL, verdict TEXT, payload TEXT)",
    "CREATE INDEX IF NOT EXISTS alerts_host_rule ON alerts (host, rule_id, created)",
)
_LOOKUP_CHUNK = 500  # bound-parameter lists stay well under SQLite's variable limit


@dataclass(frozen=True)
class StoredEvent:
    event_id: str
    source: str
    source_file: str
    ts: datetime
    host: str
    channel: str | None
    event_code: str | None
    raw: bytes
    raw_sha256: str


@dataclass(frozen=True)
class ProjectedEvent:
    """A stored event with the projection values the caller asked for (``None`` if absent)."""

    event: StoredEvent
    values: dict[str, str | None]


def sigma_name(path: str) -> str:
    """The Sigma field name for a flattened path: ``EventData.Image`` becomes ``Image``."""
    return path.removeprefix("EventData.")


def ts_text(value: datetime) -> str:
    """Timestamps are stored as fixed-width UTC text, so string order is time order."""
    if value.tzinfo is None:
        raise ValueError("event timestamps must be timezone-aware")
    return value.astimezone(UTC).isoformat(timespec="microseconds")


def is_column_name(name: str) -> bool:
    """A name safe to quote into SQL as a projection column."""
    return bool(COLUMN_NAME.fullmatch(name)) and name.lower() not in RESERVED_COLUMNS


def _check_column(name: str) -> str:
    if not is_column_name(name):
        raise ValueError(f"invalid column name for the logs projection: {name!r}")
    return name


def _projection_columns(db: sqlite3.Connection) -> dict[str, str]:
    """Each existing projection column, keyed by lower-cased name, valued by its stored spelling."""
    return {row[1].lower(): row[1] for row in db.execute("PRAGMA table_info(logs)")}


@contextmanager
def _connection(path: Path) -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(path)
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


def _event_row(event: NormalizedEvent) -> tuple[Any, ...]:
    if sha256_hex(event.raw) != event.raw_sha256:
        raise ValueError(f"raw bytes do not match raw_sha256 for {event.event_id}")
    fields = {
        path: {
            "value": field.value,
            "tier": int(field.tier),
            "span": None if field.span is None else list(field.span),
        }
        for path, field in sorted(event.fields.items())
    }
    return (
        event.event_id,
        event.source,
        event.source_file,
        ts_text(event.ts),
        event.host,
        event.channel,
        event.event_code,
        event.raw,
        event.raw_sha256,
        canonical_json(fields).decode("utf-8"),
        event.source_sha256,
    )


def _log_row(
    event: NormalizedEvent, columns: Sequence[str], known: dict[str, str]
) -> tuple[Any, ...]:
    values: dict[str, str] = {}
    for path in sorted(event.fields):
        column = known.get(sigma_name(path).lower())
        if column is not None:
            values.setdefault(column, event.fields[path].value)
    return (event.event_id, *(values.get(column) for column in columns))


def _normalized(row: tuple[Any, ...]) -> NormalizedEvent:
    (
        event_id,
        source,
        source_file,
        source_sha256,
        ts,
        host,
        channel,
        event_code,
        raw,
        raw_sha256,
        fields_json,
    ) = row
    if source_sha256 is None:
        raise ValueError(
            f"{event_id} was ingested before source hashes were stored; run `warden data ingest`"
        )
    fields = {
        path: FieldValue(
            handle="$F0",  # placeholder until assign_handles runs
            path=path,
            value=item["value"],
            tier=Tier(item["tier"]),
            span=None if item["span"] is None else (item["span"][0], item["span"][1]),
        )
        for path, item in json.loads(fields_json).items()
    }
    return NormalizedEvent(
        event_id=event_id,
        source=source,
        source_file=source_file,
        source_sha256=source_sha256,
        raw=bytes(raw),
        raw_sha256=raw_sha256,
        ts=datetime.fromisoformat(ts),
        host=host,
        channel=channel,
        event_code=event_code,
        fields=fields,
    )


def _stored(row: tuple[Any, ...]) -> StoredEvent:
    event_id, source, source_file, ts, host, channel, event_code, raw, raw_sha256 = row
    return StoredEvent(
        event_id=event_id,
        source=source,
        source_file=source_file,
        ts=datetime.fromisoformat(ts),
        host=host,
        channel=channel,
        event_code=event_code,
        raw=bytes(raw),
        raw_sha256=raw_sha256,
    )


class EventStore:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        with _connection(path) as db:
            for statement in _SCHEMA:
                db.execute(statement)
            # Databases created before T1.8 have an alerts table without the payload column.
            alert_columns = {row[1] for row in db.execute("PRAGMA table_info(alerts)")}
            if "payload" not in alert_columns:
                db.execute("ALTER TABLE alerts ADD COLUMN payload TEXT")
            # Rows ingested before T1.9 lack source_sha256; `warden data ingest` fills it.
            event_columns = {row[1] for row in db.execute("PRAGMA table_info(events)")}
            if "source_sha256" not in event_columns:
                db.execute("ALTER TABLE events ADD COLUMN source_sha256 TEXT")

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        with _connection(self.path) as db:
            yield db

    def count(self) -> int:
        with self.connect() as db:
            return int(db.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def counts_by(self, column: Literal["source", "host", "event_code"]) -> list[tuple[str, int]]:
        """Event counts grouped by one column. The column is a closed set, never user input."""
        with self.connect() as db:
            rows = db.execute(
                f"SELECT {column}, COUNT(*) FROM events GROUP BY {column} ORDER BY {column}"
            ).fetchall()
        return [(str(value), int(number)) for value, number in rows]

    def logs_columns(self) -> set[str]:
        with self.connect() as db:
            return set(_projection_columns(db).values())

    def ensure_columns(self, names: Iterable[str]) -> None:
        """Add missing projection columns as NULL, so a rule on an unseen field matches nothing."""
        wanted = [_check_column(name) for name in names]
        with self.connect() as db:
            known = _projection_columns(db)
            for name in wanted:
                if name.lower() in known:
                    continue
                db.execute(f'ALTER TABLE logs ADD COLUMN "{name}" TEXT')
                known[name.lower()] = name
                if name.lower() in INDEXED_COLUMNS:
                    db.execute(f'CREATE INDEX IF NOT EXISTS "logs_{name}" ON logs ("{name}")')

    def logs_value(self, event_id: str, column: str) -> str | None:
        _check_column(column)
        with self.connect() as db:
            known = _projection_columns(db)
            if column.lower() not in known:
                return None
            found = db.execute(
                f'SELECT "{known[column.lower()]}" FROM logs WHERE event_id = ?', (event_id,)
            ).fetchone()
        return None if found is None else found[0]

    def insert_events(self, events: Sequence[NormalizedEvent]) -> int:
        """Store a batch in one transaction. Re-inserting an event id replaces its row."""
        # Field names that are not safe column names stay in fields_json, but not in the projection.
        names = sorted(
            {
                sigma_name(path)
                for event in events
                for path in event.fields
                if is_column_name(sigma_name(path))
            }
        )
        self.ensure_columns(names)
        rows = [_event_row(event) for event in events]
        with self.connect() as db:
            known = _projection_columns(db)
            columns = sorted({known[name.lower()] for name in names})
            db.executemany(
                "INSERT OR REPLACE INTO events (event_id, source, source_file, ts, host, channel,"
                " event_code, raw, raw_sha256, fields_json, source_sha256)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            if columns:
                quoted = ", ".join(f'"{column}"' for column in columns)
                marks = ", ".join("?" for _ in range(len(columns) + 1))
                db.executemany(
                    f"INSERT OR REPLACE INTO logs (event_id, {quoted}) VALUES ({marks})",
                    [_log_row(event, columns, known) for event in events],
                )
        return len(events)

    def get_events(self, event_ids: Sequence[str]) -> list[StoredEvent]:
        found: list[StoredEvent] = []
        with self.connect() as db:
            for start in range(0, len(event_ids), _LOOKUP_CHUNK):
                chunk = event_ids[start : start + _LOOKUP_CHUNK]
                marks = ", ".join("?" for _ in chunk)
                rows = db.execute(
                    f"SELECT {_COLUMNS} FROM events WHERE event_id IN ({marks})", tuple(chunk)
                ).fetchall()
                found.extend(_stored(row) for row in rows)
        return sorted(found, key=lambda event: (event.ts, event.event_id))

    def normalized_events(self, event_ids: Sequence[str]) -> list[NormalizedEvent]:
        """Full events with their fields, rebuilt from the store in ``(ts, event_id)`` order.

        Field handles are placeholders until ``assign_handles`` runs. A row ingested before source
        hashes were stored is refused with a pointer to re-ingest, not rebuilt with a guess.
        """
        found: list[NormalizedEvent] = []
        with self.connect() as db:
            for start in range(0, len(event_ids), _LOOKUP_CHUNK):
                chunk = event_ids[start : start + _LOOKUP_CHUNK]
                marks = ", ".join("?" for _ in chunk)
                rows = db.execute(
                    "SELECT event_id, source, source_file, source_sha256, ts, host, channel,"
                    " event_code, raw, raw_sha256, fields_json FROM events"
                    f" WHERE event_id IN ({marks})",
                    tuple(chunk),
                ).fetchall()
                found.extend(_normalized(row) for row in rows)
        return sorted(found, key=lambda event: (event.ts, event.event_id))

    def events_from(self, sources: Sequence[str]) -> Iterator[NormalizedEvent]:
        """Every full event of these sources, read one batch at a time so that a large store does
        not have to fit in memory. The order is that of the store."""
        marks = ", ".join("?" for _ in sources)
        with self.connect() as db:
            rows = db.execute(
                "SELECT event_id, source, source_file, source_sha256, ts, host, channel,"
                " event_code, raw, raw_sha256, fields_json FROM events"
                f" WHERE source IN ({marks})",
                tuple(sources),
            )
            while batch := rows.fetchmany(_LOOKUP_CHUNK):
                yield from map(_normalized, batch)

    def get_alert(self, alert_id: str) -> Alert | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT payload FROM alerts WHERE alert_id = ? AND payload IS NOT NULL", (alert_id,)
            ).fetchone()
        return None if row is None else Alert.model_validate_json(row[0])

    def record_alert(
        self,
        *,
        alert_id: str,
        rule_id: str,
        host: str,
        created: datetime,
        verdict: str | None = None,
    ) -> None:
        """Store an alert. Re-recording an id updates it, so a re-run does not double-count."""
        with self.connect() as db:
            db.execute(
                "INSERT INTO alerts (alert_id, rule_id, host, created, verdict)"
                " VALUES (?, ?, ?, ?, ?)"
                " ON CONFLICT(alert_id) DO UPDATE SET rule_id = excluded.rule_id,"
                " host = excluded.host, created = excluded.created, verdict = excluded.verdict",
                (alert_id, rule_id, host, ts_text(created), verdict),
            )

    def store_alerts(self, alerts: Sequence[Alert]) -> int:
        """Write full alerts. An alert id already stored keeps its verdict, so a re-run is safe."""
        rows = [
            (
                alert.alert_id,
                alert.rule_id,
                alert.host,
                ts_text(alert.first_seen),
                alert.model_dump_json(),
            )
            for alert in alerts
        ]
        with self.connect() as db:
            db.executemany(
                "INSERT INTO alerts (alert_id, rule_id, host, created, payload)"
                " VALUES (?, ?, ?, ?, ?)"
                " ON CONFLICT(alert_id) DO UPDATE SET rule_id = excluded.rule_id,"
                " host = excluded.host, created = excluded.created, payload = excluded.payload",
                rows,
            )
        return len(rows)

    def load_alerts(self) -> list[Alert]:
        """Every alert written by ``store_alerts``, oldest first."""
        with self.connect() as db:
            rows = db.execute(
                "SELECT payload FROM alerts WHERE payload IS NOT NULL ORDER BY created, alert_id"
            ).fetchall()
        return [Alert.model_validate_json(row[0]) for row in rows]

    def alert_ids(self) -> list[str]:
        """The ids of the alerts ``load_alerts`` returns, in its order."""
        with self.connect() as db:
            rows = db.execute(
                "SELECT alert_id FROM alerts WHERE payload IS NOT NULL ORDER BY created, alert_id"
            ).fetchall()
        return [row[0] for row in rows]

    def iter_alerts(self, only: Container[str] | None = None) -> Iterator[Alert]:
        """``load_alerts`` one alert at a time, for a store too big to hold; ``only`` limits it.

        The ids are read first, so SQLite never sorts the payloads and nothing is locked between
        two alerts. An alert removed during the iteration raises ``ValueError``.
        """
        wanted = [name for name in self.alert_ids() if only is None or name in only]
        with self.connect() as db:
            for alert_id in wanted:
                rows = db.execute(
                    "SELECT payload FROM alerts WHERE alert_id = ? AND payload IS NOT NULL",
                    (alert_id,),
                ).fetchall()
                if not rows:
                    raise ValueError("an alert was removed while the store was read")
                yield Alert.model_validate_json(rows[0][0])

    def alert_verdicts(
        self,
        *,
        host: str,
        rule_id: str,
        start: datetime,
        end: datetime,
    ) -> dict[str, int]:
        """Alert counts by verdict for one host and rule. No verdict counts as 'unreviewed'."""
        with self.connect() as db:
            rows = db.execute(
                "SELECT COALESCE(verdict, 'unreviewed'), COUNT(*) FROM alerts"
                " WHERE host = ? AND rule_id = ? AND created >= ? AND created <= ?"
                " GROUP BY 1 ORDER BY 1",
                (host, rule_id, ts_text(start), ts_text(end)),
            ).fetchall()
        return {str(verdict): int(number) for verdict, number in rows}

    def find_events(
        self,
        *,
        host: str,
        start: datetime,
        end: datetime,
        event_codes: Sequence[str] | None,
    ) -> list[StoredEvent]:
        """Events on one host in a closed time window, optionally limited to some event codes."""
        clauses = ["host = ?", "ts >= ?", "ts <= ?"]
        params: list[Any] = [host, ts_text(start), ts_text(end)]
        if event_codes is not None:
            if not event_codes:
                return []
            clauses.append(f"event_code IN ({', '.join('?' for _ in event_codes)})")
            params.extend(event_codes)
        with self.connect() as db:
            rows = db.execute(
                f"SELECT {_COLUMNS} FROM events WHERE {' AND '.join(clauses)}"
                " ORDER BY ts, event_id",
                params,
            ).fetchall()
        return [_stored(row) for row in rows]

    def projected_events(
        self,
        *,
        columns: Sequence[str] = (),
        source: str | None = None,
        host: str | None = None,
        start: datetime | None = None,
        end: datetime | None = None,
        where: Mapping[str, Sequence[str]] | None = None,
    ) -> list[ProjectedEvent]:
        """Events matching the filters, each with the requested projection values (ARCH §15).

        ``where`` keeps events whose projection column holds one of the listed values. A column no
        event has produced cannot match, so the result is empty rather than an error. Time bounds
        are inclusive and must be given together.
        """
        if (start is None) != (end is None):
            raise ValueError("give both start and end, or neither")
        clauses: list[str] = []
        params: list[Any] = []
        if source is not None:
            clauses.append("e.source = ?")
            params.append(source)
        if host is not None:
            clauses.append("e.host = ?")
            params.append(host)
        if start is not None and end is not None:
            clauses += ["e.ts >= ?", "e.ts <= ?"]
            params += [ts_text(start), ts_text(end)]
        with self.connect() as db:
            known = _projection_columns(db)
            selected: list[str] = []
            for name in columns:
                _check_column(name)
                selected.append(f'l."{known[name.lower()]}"' if name.lower() in known else "NULL")
            for name, values in (where or {}).items():
                _check_column(name)
                if not values or name.lower() not in known:
                    return []
                marks = ", ".join("?" for _ in values)
                clauses.append(f'l."{known[name.lower()]}" IN ({marks})')
                params.extend(values)
            base = (
                "e.event_id, e.source, e.source_file, e.ts, e.host, e.channel, e.event_code,"
                " e.raw, e.raw_sha256"
            )
            where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
            extra = "".join(f", {expr}" for expr in selected)
            rows = db.execute(
                f"SELECT {base}{extra}"
                f" FROM events e LEFT JOIN logs l ON l.event_id = e.event_id{where_sql}"
                " ORDER BY e.ts, e.event_id",
                params,
            ).fetchall()
        return [
            ProjectedEvent(event=_stored(row[:9]), values=dict(zip(columns, row[9:], strict=True)))
            for row in rows
        ]

    def event_ids_matching(self, columns: Sequence[str], value: str) -> list[str]:
        """Event ids whose projection holds ``value`` in any of ``columns``.

        A column that no event has produced yet cannot match, so it is skipped rather than failing.
        """
        with self.connect() as db:
            known = _projection_columns(db)
            usable = [known[column.lower()] for column in columns if column.lower() in known]
            if not usable:
                return []
            clause = " OR ".join(f'"{column}" = ?' for column in usable)
            rows = db.execute(
                f"SELECT event_id FROM logs WHERE {clause}", [value] * len(usable)
            ).fetchall()
        return [row[0] for row in rows]
