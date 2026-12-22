"""Local SIEM adapter over the SQLite event store (TASKS T1.6, FR-ING-06).

Queries are thin wrappers over ``EventStore``, which owns the SQL and binds every value. Window
bounds compare as fixed-width UTC text, so the ``(host, ts)`` index serves the host-and-window
search that rules run most often.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta

from warden.ingest.event_store import EventStore, StoredEvent


class LocalSiem:
    def __init__(self, store: EventStore) -> None:
        self._store = store

    def search_events(
        self,
        host: str,
        start: datetime,
        end: datetime,
        *,
        event_codes: Sequence[str] | None,
    ) -> list[StoredEvent]:
        return self._store.find_events(host=host, start=start, end=end, event_codes=event_codes)

    def get_events(self, event_ids: Sequence[str]) -> list[StoredEvent]:
        return self._store.get_events(event_ids)

    def process_tree(self, process_guid: str) -> list[StoredEvent]:
        """Events for a process and events whose parent is that process."""
        ids = self._store.event_ids_matching(["ProcessGuid", "ParentProcessGuid"], process_guid)
        return self._store.get_events(ids)

    def prior_alerts(
        self,
        host: str,
        rule_id: str,
        days: int,
        *,
        as_of: datetime,
    ) -> dict[str, int]:
        """Verdict counts for earlier alerts on this host and rule within ``days`` of ``as_of``.

        ``as_of`` is required: a lookback measured from the wall clock would make replays differ.
        """
        return self._store.alert_verdicts(
            host=host,
            rule_id=rule_id,
            start=as_of - timedelta(days=days),
            end=as_of,
        )

    def logon_history(
        self,
        user: str,
        host: str,
        start: datetime,
        end: datetime,
    ) -> list[StoredEvent]:
        ids = self._store.event_ids_matching(["TargetUserName"], user)
        return [
            event
            for event in self._store.get_events(ids)
            if event.host == host and start <= event.ts <= end
        ]
