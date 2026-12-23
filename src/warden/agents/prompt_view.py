"""The privileged view as text for a v2 prompt, with a bounded size (ARCHITECTURE §17.6).

An alert can hold tens of thousands of events. The typed facts are computed from all of them, so
the prompt shows only some of the rest: the trigger events first, the fields the Field Analyst was
asked to read, the first rows of each tool result and the start of the best-ranked knowledge texts.
Hashes and links are left out as well: an agent answers with menu numbers and cannot use them.
Nothing is added to the view but the counts of what was left out.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from warden.agents.privileged_view import PrivilegedView
from warden.models.events import FieldValue

MAX_EVENTS = 5
MAX_IDS = 3  # event ids listed on the alert itself
MAX_LIST = 3  # rows of one list in a tool result
MAX_KB_CHUNKS = 5  # in rank order; the menu lists every technique with its id
MAX_KB_TEXT = 250  # characters of a knowledge chunk; its id and title are always whole
_KB_MEMBERS = ("chunk_id", "ref_id", "title", "text")


def render_view(view: PrivilegedView, read: Sequence[FieldValue]) -> str:
    """The view as JSON. ``read`` is what ``fields_to_read`` chose for this case."""
    data: dict[str, Any] = view.model_dump(mode="json")
    triggers = set(view.alert.trigger_event_ids)
    for key in ("trigger_event_ids", "context_event_ids"):
        data["alert"][key] = data["alert"][key][:MAX_IDS]

    events = data["events"]
    order = sorted(range(len(events)), key=lambda n: events[n]["event_id"] not in triggers)
    data["events"] = [events[n] for n in sorted(order[:MAX_EVENTS])]

    shown = {field.handle for field in read}
    fields = data["fields"]
    data["fields"] = [
        {key: value for key, value in field.items() if value is not None}
        for field in fields
        if field["handle"] in shown
    ]

    for item in data["evidence"]:
        del item["sha256"]
        item["summary"] = {
            key: value[:MAX_LIST] if isinstance(value, list) else value
            for key, value in item["summary"].items()
        }
    chunks = data["kb_chunks"]
    data["kb_chunks"] = [
        {key: chunk[key] for key in _KB_MEMBERS} | {"text": chunk["text"][:MAX_KB_TEXT]}
        for chunk in chunks[:MAX_KB_CHUNKS]
    ]
    if "facts" in data:
        distinct = {(f["group"], f["name"], f["value"]): f for f in reversed(data["facts"])}
        data["facts"] = list(reversed(distinct.values()))

    left_out = {
        "events": len(events) - len(data["events"]),
        "fields": len(fields) - len(data["fields"]),
        "kb_chunks": len(chunks) - len(data["kb_chunks"]),
    }
    if any(left_out.values()):
        data["left_out"] = left_out
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))
