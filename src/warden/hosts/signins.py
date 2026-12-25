"""What the sign-ins of an alert show by counting (ARCHITECTURE §17.14). Code only, no model.

Nobody can tell password guessing from one line, but counting can: a guesser tries many names, or
many passwords a minute, or comes from the internet. A mail program with an old password repeats one
name, slowly, from inside the network.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict, deque
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta

from warden.ingest.event_store import EventStore, ts_text
from warden.models.events import NormalizedEvent
from warden.models.host_reading import SignInFinding

FAILURES = 8  # fewer are typing mistakes
NAMES = 3
PER_MINUTE = 20  # more than a person or a mail program tries
_EARLIER = timedelta(hours=24)
_MINUTE = timedelta(minutes=1)
_FAILED = ("failure", "invalid_user")


def _value(event: NormalizedEvent, name: str) -> str:
    field = event.fields.get(name)
    return "" if field is None else field.value


def is_failure(event: NormalizedEvent) -> bool:
    return (
        _value(event, "auth_result") in _FAILED or _value(event, "session_action") == "auth_failure"
    )


def _outside(address: str) -> bool:
    """Whether a source is on the internet. What is no address counts as outside: fail closed."""
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return True


def _fastest(times: Iterable[datetime]) -> int:
    """The most failures within one minute."""
    inside: deque[datetime] = deque()
    most = 0
    for ts in sorted(times):
        inside.append(ts)
        while ts - inside[0] > _MINUTE:
            inside.popleft()
        most = max(most, len(inside))
    return most


def _guesses(failures: Sequence[NormalizedEvent], source: str) -> bool:
    return len(failures) >= FAILURES and (
        len({_value(event, "user") for event in failures}) >= NAMES
        or _fastest(event.ts for event in failures) >= PER_MINUTE
        or _outside(source)
    )


def _failed_before(store: EventStore, event: NormalizedEvent) -> int:
    """Failed sign-ins from the event's source on its host in the day before it."""
    if not {"src_ip", "auth_result"} <= store.logs_columns():
        return 0
    with store.connect() as db:
        row = db.execute(
            "SELECT COUNT(*) FROM logs l JOIN events e ON e.event_id = l.event_id"
            " WHERE l.src_ip = ? AND l.auth_result IN (?, ?) AND e.host = ?"
            " AND e.ts >= ? AND e.ts <= ?",
            (
                _value(event, "src_ip"),
                *_FAILED,
                event.host,
                ts_text(event.ts - _EARLIER),
                ts_text(event.ts),
            ),
        ).fetchone()
    return int(row[0])


def sign_in_finding(
    events: Sequence[NormalizedEvent], store: EventStore | None = None
) -> SignInFinding | None:
    """What the sign-ins among ``events`` show, or None when the alert is not about sign-ins.

    ``store`` lets a successful sign-in be compared with the failures before it.
    """
    failures: dict[str, list[NormalizedEvent]] = defaultdict(list)
    successes = []
    for event in events:
        if is_failure(event):
            failures[_value(event, "src_ip")].append(event)
        elif _value(event, "auth_result") == "success":
            successes.append(event)
        else:
            return None
    if any(_guesses(found, source) for source, found in failures.items()):
        return "password_guessing"
    checked: set[tuple[str, str]] = set()
    for event in successes:
        key = (event.host, _value(event, "src_ip"))
        if store is None or key in checked:
            continue
        checked.add(key)
        if _failed_before(store, event) >= FAILURES:
            return "sign_in_after_guessing"
    if failures:
        most = max(len(found) for found in failures.values())
        return "repeated_old_password" if most >= FAILURES else "few_failures"
    return "ordinary_sign_in" if successes else None
