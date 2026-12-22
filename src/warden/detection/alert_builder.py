"""From hits to alerts: dedup, context windows and the detection pass (ARCH §15, TASKS T1.8).

Hits from Sigma rules and threshold detectors are grouped by ``(rule_id, host, 10-minute bucket)``.
Each group becomes one alert, so a burst of repeats is triaged once and the duplicates are counted.
An alert id is a hash of that key, so a re-run gives the same ids and updates the stored alert in
place. A verdict already recorded on an alert survives the update.

Context for an alert is every event on the same host within ±10 minutes of its trigger span. For a
Windows alert, context is narrowed to the trigger's process tree (the ``ProcessGuid`` chain), so a
busy host does not flood the alert with unrelated processes.

A pass can have millions of hits, so they are spooled to a temporary SQLite file and read back in
``(rule, host, time)`` order: an alert closes when its 10-minute bucket ends. With a ``sink``,
alerts also leave memory in batches; ``AlertStaging`` holds them until the pass has finished.
"""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from itertools import batched, groupby
from types import TracebackType
from typing import Self, overload

from sigma.rule import SigmaRule

from warden.canonical import sha256_hex
from warden.detection.custom_detectors import DETECTORS, run_threshold_detectors
from warden.detection.sigma_runner import run_rules
from warden.ingest.event_store import EventStore, ts_text
from warden.models.alerts import Alert
from warden.models.detection import DetectionRun, Hit, ThresholdDetector

ALERT_CONTEXT = timedelta(minutes=10)
DEDUP_SECONDS = 600
_LEVELS = frozenset({"informational", "low", "medium", "high", "critical"})
# A batch goes to the sink when it holds this many event ids, or this many alerts.
SINK_BATCH_IDS = 100_000
SINK_BATCH_ALERTS = 500
_SPOOL_ROWS = 1_000

# event_id, ProcessGuid, ParentProcessGuid
_ContextRow = tuple[str, str | None, str | None]


class AlertError(ValueError):
    """A hit cannot become an alert, for example because its rule has no alert family."""


class SpoolError(RuntimeError):
    """A temporary file failed. Not a rule error, so no rule runner catches it."""


def _bucket(ts: datetime) -> datetime:
    epoch = int(ts.timestamp())
    return datetime.fromtimestamp(epoch - epoch % DEDUP_SECONDS, tz=UTC)


def _alert_id(rule_id: str, host: str, bucket: datetime) -> str:
    return sha256_hex(f"{rule_id}|{host}|{bucket.isoformat()}".encode())[:32]


def _check_hit(hit: Hit) -> None:
    if hit.family is None:
        raise AlertError(f"rule {hit.rule_id} has no alert family; refusing to write its alert")
    if hit.level not in _LEVELS:
        raise AlertError(f"rule {hit.rule_id} has no valid level; refusing to write its alert")


def _process_tree(rows: Sequence[_ContextRow], trigger_ids: set[str]) -> set[str]:
    """Process GUIDs in the trigger's process tree, as far as the window shows it.

    The walk climbs from each trigger process to the highest ancestor inside the window, then takes
    every descendant of that ancestor. A cycle in the recorded parents stops the climb.
    """
    parent_of: dict[str, str] = {}
    children_of: dict[str, set[str]] = defaultdict(set)
    trigger_guids: set[str] = set()
    for event_id, guid, parent in rows:
        if guid is None:
            continue
        if parent is not None:
            parent_of[guid] = parent
            children_of[parent].add(guid)
        if event_id in trigger_ids:
            trigger_guids.add(guid)
    roots: set[str] = set()
    for guid in trigger_guids:
        seen = {guid}
        current = guid
        while current in parent_of and parent_of[current] not in seen:
            current = parent_of[current]
            seen.add(current)
        roots.add(current)
    tree: set[str] = set()
    stack = list(roots)
    while stack:
        guid = stack.pop()
        if guid not in tree:
            tree.add(guid)
            stack.extend(children_of.get(guid, ()))
    return tree


def _window(store: EventStore, host: str, start: datetime, end: datetime) -> list[_ContextRow]:
    """The host's events in the closed window, oldest first, without their raw bytes."""
    with store.connect() as db:
        known = {row[1].lower(): row[1] for row in db.execute("PRAGMA table_info(logs)")}
        guids = ", ".join(
            f'l."{known[name]}"' if name in known else "NULL"
            for name in ("processguid", "parentprocessguid")
        )
        # The column names come from the table itself; every value is bound.
        return db.execute(
            f"SELECT e.event_id, {guids} FROM events e"  # noqa: S608
            " LEFT JOIN logs l ON l.event_id = e.event_id"
            " WHERE e.host = ? AND e.ts >= ? AND e.ts <= ? ORDER BY e.ts, e.event_id",
            (host, ts_text(start), ts_text(end)),
        ).fetchall()


def _context_ids(
    store: EventStore,
    host: str,
    first_seen: datetime,
    last_seen: datetime,
    trigger_ids: set[str],
    windows_alert: bool,
) -> list[str]:
    rows = _window(store, host, first_seen - ALERT_CONTEXT, last_seen + ALERT_CONTEXT)
    tree = _process_tree(rows, trigger_ids) if windows_alert else None
    return [
        event_id
        for event_id, guid, _ in rows
        if event_id not in trigger_ids and (tree is None or guid in tree)
    ]


class _HitSpool:
    """The hits of one pass, held on disk, and the alerts they make."""

    def __init__(self) -> None:
        self.count = 0
        self._db = sqlite3.connect("")  # a private temporary database, deleted on close
        self._db.execute(
            "CREATE TABLE hits (rule_id TEXT, host TEXT, ts TEXT, event_id TEXT, source TEXT,"
            " rule INTEGER)"
        )
        self._numbers: dict[tuple[str, str, str | None, tuple[str, ...], str | None], int] = {}
        self._rules: list[Hit] = []  # one hit of each rule, for the rule's title, level and tags

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self._db.close()

    def _row(self, hit: Hit) -> tuple[str, str, str, str, str, int]:
        key = (hit.rule_id, hit.title, hit.level, tuple(hit.tags), hit.family)
        number = self._numbers.get(key)
        if number is None:
            number = self._numbers[key] = len(self._rules)
            self._rules.append(hit)
        return (hit.rule_id, hit.host, ts_text(hit.ts), hit.event_id, hit.source, number)

    def add(self, hits: Iterable[Hit]) -> int:
        """Take every hit, or none if reading them fails. Returns how many were taken."""
        added = 0
        with self._db:
            for rows in batched(map(self._row, hits), _SPOOL_ROWS):
                try:
                    self._db.executemany("INSERT INTO hits VALUES (?, ?, ?, ?, ?, ?)", rows)
                except sqlite3.Error as exc:
                    raise SpoolError(f"cannot spool hits: {exc}") from exc
                added += len(rows)
        self.count += added
        return added

    def alerts(self, store: EventStore) -> Iterator[Alert]:
        """One alert per ``(rule, host, 10-minute bucket)``, in that order."""
        # Every rule is checked before the first alert, so a refusal writes nothing.
        for (number,) in self._db.execute("SELECT DISTINCT rule FROM hits ORDER BY rule"):
            _check_hit(self._rules[number])
        rows = self._db.execute(
            "SELECT rule_id, host, ts, event_id, source, rule FROM hits"
            " ORDER BY rule_id, host, ts, event_id, rowid"
        )
        for (rule_id, host, bucket), members in groupby(
            rows, key=lambda row: (row[0], row[1], _bucket(datetime.fromisoformat(row[2])))
        ):
            trigger_ids: list[str] = []
            first_ts = last_ts = ""
            first_number = -1
            windows_alert = False
            for _, _, ts, event_id, source, number in members:
                if not trigger_ids:
                    first_ts, first_number = ts, number
                last_ts = ts
                trigger_ids.append(event_id)
                windows_alert = windows_alert or source == "evtx"
            first = self._rules[first_number]
            first_seen = datetime.fromisoformat(first_ts)
            last_seen = datetime.fromisoformat(last_ts)
            yield Alert(
                alert_id=_alert_id(rule_id, host, bucket),
                rule_id=rule_id,
                rule_title=first.title,
                rule_level=first.level,
                rule_tags=list(first.tags),
                family=first.family,
                host=host,
                first_seen=first_seen,
                last_seen=last_seen,
                trigger_event_ids=trigger_ids,
                context_event_ids=_context_ids(
                    store, host, first_seen, last_seen, set(trigger_ids), windows_alert
                ),
            )


def _ordered(alerts: Iterable[Alert]) -> list[Alert]:
    return sorted(alerts, key=lambda alert: (alert.first_seen, alert.rule_id, alert.host))


def build_alerts(store: EventStore, hits: Iterable[Hit]) -> list[Alert]:
    """Group hits into alerts, one per ``(rule, host, 10-minute bucket)``, oldest first."""
    with _HitSpool() as spool:
        spool.add(hits)
        return _ordered(spool.alerts(store))


class StoredAlerts(Sequence[Alert]):
    """The alerts of one pass, read from the store when asked for, so they are not all held."""

    def __init__(self, store: EventStore, alert_ids: list[str]) -> None:
        self._store = store
        self._ids = alert_ids

    def __len__(self) -> int:
        return len(self._ids)

    def _load(self, alert_id: str) -> Alert:
        alert = self._store.get_alert(alert_id)
        if alert is None:
            raise LookupError(f"alert {alert_id} is no longer in the store")
        return alert

    @overload
    def __getitem__(self, index: int) -> Alert: ...
    @overload
    def __getitem__(self, index: slice) -> list[Alert]: ...
    def __getitem__(self, index: int | slice) -> Alert | list[Alert]:
        if isinstance(index, slice):
            return [self._load(alert_id) for alert_id in self._ids[index]]
        return self._load(self._ids[index])


class AlertStaging:
    """Alerts held on disk while a pass runs, then swapped into the store in one transaction.

    A pass that fails or is interrupted therefore leaves the stored alerts as they were.
    """

    def __init__(self) -> None:
        self._db = sqlite3.connect("")
        self._db.execute(
            "CREATE TABLE staged (alert_id TEXT PRIMARY KEY, rule_id TEXT, host TEXT,"
            " created TEXT, payload TEXT)"
        )

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self._db.close()

    def add(self, alerts: Sequence[Alert]) -> None:
        with self._db:
            self._db.executemany(
                "INSERT OR REPLACE INTO staged VALUES (?, ?, ?, ?, ?)",
                (
                    (a.alert_id, a.rule_id, a.host, ts_text(a.first_seen), a.model_dump_json())
                    for a in alerts
                ),
            )

    def replace(self, store: EventStore) -> StoredAlerts:
        """Make the staged alerts the store's only alerts. Returns them, oldest first."""
        order = " ORDER BY created, rule_id, host"
        with store.connect() as db:
            db.execute("DELETE FROM alerts")
            db.executemany(
                "INSERT INTO alerts (alert_id, rule_id, host, created, payload)"
                " VALUES (?, ?, ?, ?, ?)",
                self._db.execute("SELECT * FROM staged" + order),  # noqa: S608 -- constants
            )
        ids = self._db.execute("SELECT alert_id FROM staged" + order)  # noqa: S608 -- constants
        return StoredAlerts(store, [row[0] for row in ids])


def _batches(alerts: Iterable[Alert]) -> Iterator[list[Alert]]:
    batch: list[Alert] = []
    ids = 0
    for alert in alerts:
        batch.append(alert)
        ids += len(alert.trigger_event_ids) + len(alert.context_event_ids)
        if ids >= SINK_BATCH_IDS or len(batch) >= SINK_BATCH_ALERTS:
            yield batch
            batch, ids = [], 0
    if batch:
        yield batch


def run_detection(
    store: EventStore,
    rules: Sequence[SigmaRule],
    *,
    families: Mapping[str, str],
    detectors: Sequence[ThresholdDetector] = DETECTORS,
    sink: Callable[[list[Alert]], object] | None = None,
) -> DetectionRun:
    """Run every Sigma rule and threshold detector, then build alerts. Nothing is written here.

    With a ``sink``, memory does not grow with the number of hits: the alerts go to it in batches,
    ordered by rule, host and time, and the returned run holds no alert and no event id.
    """
    keep = sink is None
    alerts: list[Alert] = []
    with _HitSpool() as spool:
        sigma = run_rules(store, rules, families=families, sink=spool.add, keep_ids=keep)
        threshold, _ = run_threshold_detectors(store, detectors, sink=spool.add, keep_ids=keep)
        if sink is None:
            alerts = _ordered(spool.alerts(store))
        else:
            for batch in _batches(spool.alerts(store)):
                sink(batch)
        return DetectionRun(results=[*sigma, *threshold], hits=spool.count, alerts=alerts)
