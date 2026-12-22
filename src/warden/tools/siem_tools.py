"""The four SIEM questions a case can ask (ARCHITECTURE §10, TASKS T5.1).

Each function checks its arguments, resolves handles through the case scope, and answers from the
event store. Results carry event ids, handles, counts and T0 metadata. Log values that the case does
not already hold are withheld and counted, never returned.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timedelta

from warden.ingest.event_store import EventStore, ProjectedEvent
from warden.models.tools import (
    EventSummary,
    LinkedProcess,
    LogonHistoryResult,
    PriorAlertsResult,
    ProcessTreeResult,
    SearchEventsResult,
)
from warden.siem.local import LocalSiem
from warden.tools.args import EventCodeList, LookbackDays, RuleId, WindowMinutes, validated
from warden.tools.case import CaseScope, resolve

MAX_ROWS = 200
_BUCKET = re.compile(r"^[A-Za-z0-9]{1,16}$")


def _window(scope: CaseScope, minutes: int) -> tuple[datetime, datetime]:
    """The case span, widened by ``minutes`` each side. Anchored to the alert, not the clock."""
    pad = timedelta(minutes=minutes)
    return scope.alert.first_seen - pad, scope.alert.last_seen + pad


def _bucket(value: str | None) -> str:
    if value is None:
        return "missing"
    return value if _BUCKET.fullmatch(value) else "other"


def search_events(
    store: EventStore,
    scope: CaseScope,
    *,
    host: str,
    window_minutes: int,
    event_codes: list[str] | None,
) -> SearchEventsResult:
    minutes = validated(WindowMinutes, window_minutes)
    codes = None if event_codes is None else validated(EventCodeList, event_codes)
    host_value = resolve(scope, host, "H")
    start, end = _window(scope, minutes)
    found = LocalSiem(store).search_events(host_value, start, end, event_codes=codes)
    return SearchEventsResult(
        host_handle=host,
        window_start=start,
        window_end=end,
        events=[
            EventSummary(
                event_id=event.event_id,
                ts=event.ts,
                source=event.source,
                channel=event.channel,
                event_code=event.event_code,
            )
            for event in found[:MAX_ROWS]
        ],
        total=len(found),
        truncated=len(found) > MAX_ROWS,
    )


def process_tree(store: EventStore, scope: CaseScope, *, process: str) -> ProcessTreeResult:
    """Events for one process and its children, on the case host. Links are returned as handles."""
    guid = resolve(scope, process, "P")
    host = scope.alert.host
    columns = ["ProcessGuid", "ParentProcessGuid"]
    own = store.projected_events(columns=columns, host=host, where={"ProcessGuid": [guid]})
    children = store.projected_events(
        columns=columns, host=host, where={"ParentProcessGuid": [guid]}
    )
    unique: dict[str, ProjectedEvent] = {}
    for item in [*own, *children]:
        unique.setdefault(item.event.event_id, item)
    rows = sorted(unique.values(), key=lambda item: (item.event.ts, item.event.event_id))
    processes: list[LinkedProcess] = []
    for item in rows[:MAX_ROWS]:
        guid_value = item.values.get("ProcessGuid")
        parent_value = item.values.get("ParentProcessGuid")
        process_handle = scope.handle_for("P", guid_value) if guid_value else None
        parent_handle = scope.handle_for("P", parent_value) if parent_value else None
        unresolved = sum(
            1
            for value, handle in ((guid_value, process_handle), (parent_value, parent_handle))
            if value and handle is None
        )
        processes.append(
            LinkedProcess(
                event_id=item.event.event_id,
                ts=item.event.ts,
                event_code=item.event.event_code,
                process_handle=process_handle,
                parent_handle=parent_handle,
                unresolved_links=unresolved,
            )
        )
    return ProcessTreeResult(
        process_handle=process,
        processes=processes,
        total=len(rows),
        truncated=len(rows) > MAX_ROWS,
    )


def prior_alerts(
    store: EventStore,
    scope: CaseScope,
    *,
    host: str,
    rule_id: str,
    lookback_days: int,
) -> PriorAlertsResult:
    host_value = resolve(scope, host, "H")
    rule = validated(RuleId, rule_id)
    days = validated(LookbackDays, lookback_days)
    # The case's own alert is stored at first_seen, and the store counts up to and including
    # as_of. One microsecond before first_seen leaves the case out of its own history.
    as_of = scope.alert.first_seen - timedelta(microseconds=1)
    counts = LocalSiem(store).prior_alerts(host_value, rule, days, as_of=as_of)
    return PriorAlertsResult(
        host_handle=host,
        rule_id=rule,
        lookback_days=days,
        as_of=as_of,
        verdict_counts={_bucket(verdict): count for verdict, count in counts.items()},
    )


def logon_history(
    store: EventStore,
    scope: CaseScope,
    *,
    user: str,
    host: str,
    window_minutes: int,
) -> LogonHistoryResult:
    user_value = resolve(scope, user, "U")
    host_value = resolve(scope, host, "H")
    minutes = validated(WindowMinutes, window_minutes)
    start, end = _window(scope, minutes)
    rows = store.projected_events(
        columns=["LogonType", "Status"],
        host=host_value,
        start=start,
        end=end,
        where={"TargetUserName": [user_value]},
    )
    by_type: Counter[str] = Counter(_bucket(row.values.get("LogonType")) for row in rows)
    by_outcome: Counter[str] = Counter(_bucket(row.values.get("Status")) for row in rows)
    return LogonHistoryResult(
        user_handle=user,
        host_handle=host,
        window_start=start,
        window_end=end,
        total=len(rows),
        by_logon_type=dict(sorted(by_type.items())),
        by_outcome=dict(sorted(by_outcome.items())),
    )
