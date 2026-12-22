"""The SIEM adapter boundary (ARCHITECTURE §15, FR-ING-06).

Detection and investigation code asks for events through this Protocol and never touches the store
directly. Every method returns events in ``(ts, event_id)`` order, so callers see the same sequence
whichever backend answered.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Protocol

from warden.ingest.event_store import StoredEvent


class SiemAdapter(Protocol):
    def search_events(
        self,
        host: str,
        start: datetime,
        end: datetime,
        *,
        event_codes: Sequence[str] | None,
    ) -> list[StoredEvent]: ...

    def get_events(self, event_ids: Sequence[str]) -> list[StoredEvent]: ...

    def process_tree(self, process_guid: str) -> list[StoredEvent]: ...

    def prior_alerts(
        self,
        host: str,
        rule_id: str,
        days: int,
        *,
        as_of: datetime,
    ) -> dict[str, int]: ...

    def logon_history(
        self,
        user: str,
        host: str,
        start: datetime,
        end: datetime,
    ) -> list[StoredEvent]: ...
