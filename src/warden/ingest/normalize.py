"""Normalise raw records into tiered, handled events (ARCHITECTURE §4.1, FR-ING-03, TASKS T1.4).

Every field gets its provenance tier from the rule set, and the event keeps its raw bytes and their
hash. Handles are assigned last, over the whole batch, so callers never see placeholder handles.
A source file without a hash is an error. That fails closed rather than writing an unverifiable
event.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from warden.canonical import sha256_hex
from warden.ingest.handles import assign_handles
from warden.ingest.provenance import ProvenanceTagger
from warden.ingest.records import RawRecord
from warden.models.config_models import ProvenanceConfig
from warden.models.events import FieldValue, NormalizedEvent

_PLACEHOLDER_HANDLE = "$F1"  # replaced by assign_handles before anything leaves this module


def normalise_records(
    records: Sequence[RawRecord],
    *,
    config: ProvenanceConfig,
    source_sha256: Mapping[str, str],
) -> list[NormalizedEvent]:
    tagger = ProvenanceTagger(config)
    events: list[NormalizedEvent] = []
    for record in records:
        fields = {
            path: FieldValue(
                handle=_PLACEHOLDER_HANDLE,
                path=path,
                value=field.value,
                tier=tagger.tier_for(record, path),
                span=field.span,
            )
            for path, field in record.fields.items()
        }
        events.append(
            NormalizedEvent(
                event_id=record.event_id,
                source=record.source,
                source_file=record.source_file,
                source_sha256=source_sha256[record.source_file],
                raw=record.raw,
                raw_sha256=sha256_hex(record.raw),
                ts=record.ts,
                host=record.host,
                channel=record.channel,
                event_code=record.event_code,
                fields=fields,
            )
        )
    return assign_handles(events)
