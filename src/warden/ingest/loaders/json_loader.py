"""JSON Lines loader (TASKS T1.2, FR-ING-01, FR-ING-03).

One JSON object per line. ``raw`` is the original line, byte for byte. Nested objects flatten into
dotted paths (``EventData.CommandLine``). Lists are not flattened. Lines that are not objects, or
that have no usable timestamp, are counted as malformed and never raised.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from warden.ingest.records import LoadResult, RawField, RawRecord
from warden.ingest.spans import json_form

TIMESTAMP_KEYS = ("@timestamp", "timestamp", "ts")
HOST_KEYS = ("host", "hostname", "Computer")


def _serialised(value: Any) -> bytes:
    if isinstance(value, str):
        return json_form(value)
    return json.dumps(value).encode("utf-8")


def _value_span(line: bytes, key: str, value: Any) -> tuple[int, int] | None:
    """Span of the value in ``"key": value``. The key anchors the match, so short values are safe.

    A string value must be followed by its closing quote. A number, boolean or null must end at a
    JSON delimiter, so that ``1`` never matches inside ``12``. Two or more matches give no span.
    """
    if isinstance(value, str):
        body = b'"' + _serialised(value) + b'"'
        end = b""
    else:
        body = json.dumps(value).encode("utf-8")
        end = rb"(?=[,}\]\s])"
    pattern = re.compile(
        rb'"' + re.escape(key.encode("utf-8")) + rb'"\s*:\s*(' + re.escape(body) + rb")" + end
    )
    matches = list(pattern.finditer(line))
    if len(matches) != 1:
        return None
    start, stop = matches[0].span(1)
    if isinstance(value, str):
        return (start + 1, stop - 1)  # inside the quotes
    return (start, stop)


def _flatten(node: dict[str, Any], prefix: str, out: dict[str, Any]) -> None:
    for key, value in node.items():
        path = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict):
            _flatten(value, path, out)
        elif isinstance(value, (str, int, float, bool)):
            out[path] = value


def _timestamp(obj: dict[str, Any]) -> datetime | None:
    for key in TIMESTAMP_KEYS:
        value = obj.get(key)
        if isinstance(value, str):
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                return None
            return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)
    return None


def _text(obj: dict[str, Any], keys: tuple[str, ...], default: str | None) -> str | None:
    for key in keys:
        value = obj.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            return str(value)
    return default


def load_json(path: Path) -> LoadResult:
    source_file = path.name
    records: list[RawRecord] = []
    malformed = 0
    skipped = 0
    for index, line in enumerate(path.read_bytes().splitlines()):
        if not line.strip():
            skipped += 1
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            malformed += 1
            continue
        ts = _timestamp(obj) if isinstance(obj, dict) else None
        if not isinstance(obj, dict) or ts is None:
            malformed += 1
            continue
        scalars: dict[str, Any] = {}
        _flatten(obj, "", scalars)
        fields = {}
        for field_path, value in scalars.items():
            key = field_path.rsplit(".", 1)[-1]
            fields[field_path] = RawField(
                path=field_path,
                value=str(value).lower() if isinstance(value, bool) else str(value),
                span=_value_span(line, key, value),
            )
        records.append(
            RawRecord(
                source="json",
                source_file=source_file,
                index=index,
                raw=line,
                ts=ts,
                host=_text(obj, HOST_KEYS, "unknown") or "unknown",
                channel=_text(obj, ("channel",), None),
                event_code=_text(obj, ("event_code",), None),
                fields=fields,
            )
        )
    return LoadResult(records=records, malformed=malformed, skipped=skipped)
