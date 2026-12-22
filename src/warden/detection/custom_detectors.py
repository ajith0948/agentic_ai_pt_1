"""Threshold detectors for rules a single-event Sigma rule cannot express (ARCH §15, TASKS T1.8).

A threshold detector counts events per key (a source address) inside a sliding window. An event is
a hit when some window of ``window_seconds`` holds at least ``threshold`` events for its key. Window
edges are inclusive. A sequence detector (``followed_by``) needs those events and then a matching
follow-up, such as a successful login after failures.

Every threshold has a public origin in the comment above its detector. "Wazuh <id>" is a rule of
that id in the default Wazuh ruleset (v4.3.11; web application rules v4.7.0).

Their rule ids start with ``WARDEN-CUSTOM-``, and each family is one of ``FAMILY_NAMES``. The
family sits on the detector rather than in ``alert_families.yaml``, because that file is generated
from the Sigma curation list.

A detector can match millions of events. It reads them ordered by key and time, and holds only one
window of one key, so memory follows the busiest window and not the number of matches.
"""

from __future__ import annotations

import logging
import sqlite3
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from heapq import merge
from itertools import chain, groupby

from warden.ingest.event_store import EventStore, is_column_name
from warden.models.detection import Hit, RuleResult, ThresholdDetector

_LOG = logging.getLogger(__name__)
_FOUR_HUNDREDS = tuple(str(status) for status in range(400, 500))
_FIVE_HUNDREDS = tuple(str(status) for status in range(500, 600))
_SSH_FAILURES = ["failure", "invalid_user"]

DETECTORS: tuple[ThresholdDetector, ...] = (
    ThresholdDetector(
        rule_id="WARDEN-CUSTOM-SSH-BRUTE-FORCE",
        title="SSH brute force: 10 failed or invalid-user logins from one source in 5 minutes",
        level="medium",
        tags=["attack.credential-access", "attack.t1110"],
        family="auth_brute_force",
        source="ssh",
        where={"auth_result": ["failure", "invalid_user"]},
        key="src_ip",
        threshold=10,
        window_seconds=300,
    ),
    ThresholdDetector(
        rule_id="WARDEN-CUSTOM-WEB-4XX-SCAN",
        title="Web scan: 50 or more 4xx responses to one client in 1 minute",
        level="medium",
        tags=["attack.reconnaissance", "attack.t1595"],
        family="web_attack",
        source="apache",
        where={"sc-status": list(_FOUR_HUNDREDS)},
        key="c-ip",
        threshold=50,
        window_seconds=60,
    ),
    # Wazuh 31162: 14 "500 Internal Error" responses from one source in 120 s. Widened to all 5xx.
    ThresholdDetector(
        rule_id="WARDEN-CUSTOM-WEB-5XX-BURST",
        title="Server errors: 14 or more 5xx responses to one client in 2 minutes",
        level="medium",
        tags=["attack.reconnaissance", "attack.t1595"],
        family="web_attack",
        source="apache",
        where={"sc-status": list(_FIVE_HUNDREDS)},
        key="c-ip",
        skip_missing_key=True,
        threshold=14,
        window_seconds=120,
    ),
    # Wazuh 31510: 8 CMS login POSTs from one source in 30 s. "/login" is common practice.
    ThresholdDetector(
        rule_id="WARDEN-CUSTOM-WEB-LOGIN-POST-BURST",
        title="Login burst: 8 or more POSTs to a login path by one client in 30 seconds",
        level="medium",
        tags=["attack.credential-access", "attack.t1110"],
        family="web_attack",
        source="apache",
        where={"cs-method": ["POST"]},
        contains={"cs-uri-stem": ["/wp-login.php", "/administrator", "/login"]},
        key="c-ip",
        skip_missing_key=True,
        threshold=8,
        window_seconds=30,
    ),
    # Wazuh 5551: 8 PAM login failures from one source in 180 s, applied to the mail service.
    ThresholdDetector(
        rule_id="WARDEN-CUSTOM-MAIL-LOGIN-FAILURES",
        title="Mail login failures: 8 or more from one source in 3 minutes",
        level="medium",
        tags=["attack.credential-access", "attack.t1110"],
        family="auth_brute_force",
        source="ssh",
        where={"session_kind": ["dovecot"], "session_action": ["auth_failure"]},
        key="src_ip",
        skip_missing_key=True,
        threshold=8,
        window_seconds=180,
    ),
    # Wazuh 40112: authentication failures then a success from one source within 240 s. The count
    # of 5 failures is common practice, no single source.
    ThresholdDetector(
        rule_id="WARDEN-CUSTOM-SSH-SUCCESS-AFTER-FAILURES",
        title="SSH login succeeded after 5 or more failures from one source in 4 minutes",
        level="high",
        tags=["attack.credential-access", "attack.t1110", "attack.t1078"],
        family="auth_brute_force",
        source="ssh",
        where={"auth_result": _SSH_FAILURES},
        followed_by={"auth_result": ["success"]},
        key="src_ip",
        skip_missing_key=True,
        threshold=5,
        window_seconds=240,
    ),
)


def bursting_events(
    events: Sequence[tuple[str, datetime]], *, window: timedelta, threshold: int
) -> list[str]:
    """Event ids that sit in some window holding at least ``threshold`` events, in time order.

    The scan is linear: a position is marked once, however many windows cover it.
    """
    ordered = sorted(events, key=lambda item: (item[1], item[0]))
    flagged: list[int] = []
    marked_until = -1
    low = 0
    for high, (_, ts) in enumerate(ordered):
        while ts - ordered[low][1] > window:
            low += 1
        if high - low + 1 >= threshold:
            flagged.extend(range(max(low, marked_until + 1), high + 1))
            marked_until = high
    return [ordered[index][0] for index in flagged]


@dataclass(slots=True, eq=False)
class _Row:
    """One matching event: what a hit needs, and how a sequence rule sees it."""

    key: str | None
    ts: datetime
    event_id: str
    host: str
    source: str
    member: bool = False  # counts towards the threshold
    follow: bool = False  # can complete a sequence
    sent: bool = False


def _order(row: _Row) -> tuple[str, datetime, str]:
    return (row.key or "", row.ts, row.event_id)


def _hit(detector: ThresholdDetector, row: _Row) -> Hit:
    return Hit(
        rule_id=detector.rule_id,
        title=detector.title,
        level=detector.level,
        tags=list(detector.tags),
        family=detector.family,
        event_id=row.event_id,
        host=row.host,
        source=row.source,
        ts=row.ts,
    )


def _matching(
    db: sqlite3.Connection,
    detector: ThresholdDetector,
    where: dict[str, list[str]],
    contains: dict[str, list[str]],
) -> Iterator[_Row]:
    """Matching events ordered by ``(key, ts, event_id)``; those without the key come first."""
    known = {row[1].lower(): row[1] for row in db.execute("PRAGMA table_info(logs)")}

    def column(name: str) -> str | None:
        if not is_column_name(name):
            raise ValueError(f"invalid column name for the logs projection: {name!r}")
        return f'l."{known[name.lower()]}"' if name.lower() in known else None

    key = column(detector.key) or "NULL"
    clauses = ["e.source = ?"]
    params: list[str] = [detector.source]
    for name, values in where.items():
        found = column(name)
        if not values or found is None:  # a column no event has produced cannot match
            return
        clauses.append(f"{found} IN ({', '.join('?' for _ in values)})")
        params.extend(values)
    searched = "".join(f", {column(name) or 'NULL'}" for name in contains)
    # Column names are validated and come from the table itself; every value is bound.
    query = (
        f"SELECT e.event_id, e.host, e.source, e.ts, {key}{searched}"  # noqa: S608
        " FROM events e LEFT JOIN logs l ON l.event_id = e.event_id"
        f" WHERE {' AND '.join(clauses)} ORDER BY {key}, e.ts, e.event_id"
    )
    for event_id, host, source, ts, value, *texts in db.execute(query, params):
        if all(
            any(part.lower() in (text or "").lower() for part in parts)
            for text, parts in zip(texts, contains.values(), strict=True)
        ):
            yield _Row(value, datetime.fromisoformat(ts), event_id, host, source)


def _without_key(rows: Iterator[_Row]) -> tuple[int, Iterator[_Row]]:
    """How many events have no key, and the others."""
    missing = 0
    for row in rows:
        if row.key is not None:
            return missing, chain([row], rows)
        missing += 1
    return missing, iter(())


def _burst(rows: Iterable[_Row], *, window: timedelta, threshold: int) -> Iterator[_Row]:
    """``bursting_events`` for one key's rows, already in time order."""
    inside: deque[datetime] = deque()
    pending: deque[_Row] = deque()  # the rows of ``inside`` not yet yielded: always its newest
    for row in rows:
        inside.append(row.ts)
        pending.append(row)
        while row.ts - inside[0] > window:
            inside.popleft()
        while len(pending) > len(inside):
            pending.popleft()
        if len(inside) >= threshold:
            while pending:
                yield pending.popleft()


def _followed(rows: Iterable[_Row], *, window: timedelta, threshold: int) -> Iterator[_Row]:
    """The events of every sequence of one key, each once: each follow-up with ``threshold``
    members in the window up to it, and those members. ``rows`` are in time order."""
    inside: deque[datetime] = deque()
    pending: deque[_Row] = deque()
    for ts, group in groupby(rows, key=lambda row: row.ts):
        # An event that is both a member and a follow-up arrives twice: make it one row.
        same: dict[str, _Row] = {}
        for row in group:
            first = same.setdefault(row.event_id, row)
            first.member |= row.member
            first.follow |= row.follow
        for row in same.values():
            if row.member:
                inside.append(ts)
                pending.append(row)
        while inside and ts - inside[0] > window:
            inside.popleft()
        while len(pending) > len(inside):
            pending.popleft()
        if len(inside) < threshold:
            continue
        for row in same.values():
            if row.follow:
                for found in [*pending, row]:
                    if not found.sent:
                        found.sent = True
                        yield found
                pending.clear()


def _flag(rows: Iterable[_Row], attribute: str) -> Iterator[_Row]:
    for row in rows:
        setattr(row, attribute, True)
        yield row


def _flagged(db: sqlite3.Connection, detector: ThresholdDetector) -> tuple[int, Iterator[_Row]]:
    """``(events without the key, the detector's hits)``. The hits are not in time order."""
    window = timedelta(seconds=detector.window_seconds)
    missing, rows = _without_key(_matching(db, detector, detector.where, detector.contains))
    if detector.followed_by:
        more, follow_ups = _without_key(_matching(db, detector, detector.followed_by, {}))
        missing += more
        rows = merge(_flag(rows, "member"), _flag(follow_ups, "follow"), key=_order)
    find = _followed if detector.followed_by else _burst
    found = chain.from_iterable(
        find(members, window=window, threshold=detector.threshold)
        for _, members in groupby(rows, key=lambda row: row.key)
    )
    return missing, found


def _run_one(
    store: EventStore,
    detector: ThresholdDetector,
    sink: Callable[[Iterable[Hit]], int] | None,
    keep_ids: bool,
) -> tuple[RuleResult, list[Hit]]:
    base = {
        "rule_id": detector.rule_id,
        "title": detector.title,
        "level": detector.level,
        "family": detector.family,
        "tags": list(detector.tags),
    }
    kept: list[tuple[datetime, str]] = []
    hits: list[Hit] = []

    def stream(rows: Iterable[_Row]) -> Iterator[Hit]:
        for row in rows:
            if keep_ids:
                kept.append((row.ts, row.event_id))
            yield _hit(detector, row)

    with store.connect() as db:
        missing, found = _flagged(db, detector)
        if missing and not detector.skip_missing_key:
            # A grouping field that is absent cannot be counted. Report it rather than miscounting.
            error = f"{missing} matching events have no {detector.key} field"
            return RuleResult(**base, hits=0, error=error), []
        if missing:
            _LOG.warning(
                "%s: %d matching events have no %s field and were not counted",
                detector.rule_id,
                missing,
                detector.key,
            )
        if sink is None:
            hits = sorted(stream(found), key=lambda hit: (hit.ts, hit.event_id))
            count = len(hits)
        else:
            count = sink(stream(found))
    event_ids = [event_id for _, event_id in sorted(kept)]
    return RuleResult(**base, hits=count, event_ids=event_ids), hits


def run_threshold_detectors(
    store: EventStore,
    detectors: Sequence[ThresholdDetector] = DETECTORS,
    *,
    sink: Callable[[Iterable[Hit]], int] | None = None,
    keep_ids: bool = True,
) -> tuple[list[RuleResult], list[Hit]]:
    """Run each threshold detector. A detector that cannot count is reported as an error result.

    With a ``sink``, the hits go to it (in no set order) and it returns how many it took; the
    returned hit list is then empty, and ``keep_ids=False`` leaves ``event_ids`` empty too.
    """
    results: list[RuleResult] = []
    hits: list[Hit] = []
    for detector in detectors:
        result, found = _run_one(store, detector, sink, keep_ids)
        results.append(result)
        hits.extend(found)
    return results, hits
