"""``load_case``: the alert, its events and their handles (ARCH §5.1, TASKS T6.1 / M1).

Trigger and context events are rebuilt from the event store, and handles are assigned in the
deterministic order of ``assign_handles``. An alert id the store does not know is an error, so the
case goes to ``needs_human`` instead of being triaged on nothing.
"""

from __future__ import annotations

from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import configured, node
from warden.ingest.event_store import EventStore
from warden.ingest.handles import assign_handles
from warden.models.state import TriageState


@node("load_case")
def load_case(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    store: EventStore = configured(config, "store")
    alert = store.get_alert(state["case_id"])
    if alert is None:
        raise LookupError(f"no alert with id {state['case_id']}")
    events = assign_handles(
        store.normalized_events([*alert.trigger_event_ids, *alert.context_event_ids])
    )
    handles = {field.handle: field for event in events for field in event.fields.values()}
    return {"alert": alert, "events": events, "handles": handles}
