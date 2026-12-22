"""Windows EVTX loader (TASKS T1.2, FR-ING-01, FR-ING-03).

python-evtx parses the binary file. Each record's XML is the raw bytes, so spans point into the XML.
System fields keep their native names (``EventID``, ``Channel``, ``Computer``), and every named
``EventData/Data`` becomes ``EventData.<Name>``. Sigma-name aliasing happens in the event store, not
here. Corrupt records are counted as malformed. They are not raised.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

from Evtx.Evtx import (  # type: ignore[import-untyped]  # the package ships no type stubs
    Evtx,
    InvalidRecordException,
    ParseException,
)

from warden.ingest.records import LoadResult, RawField, RawRecord
from warden.ingest.spans import xml_form

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_EXTRA_FRACTION = re.compile(r"(\.\d{6})\d+")
_DTD_MARKERS = ("<!DOCTYPE", "<!ENTITY")


def _child_text(element: ET.Element, tag: str) -> str | None:
    child = element.find(f"{NS}{tag}")
    return None if child is None or child.text is None else child.text


def _text_span(raw: bytes, open_tag: bytes, tag: str, value: str) -> tuple[int, int] | None:
    """Span of ``value`` as the text of one element, found by the element rather than the value.

    A value such as ``1608`` often occurs more than once in a record. Matching the whole element
    keeps the span exact. It is reported only when that element is unique in the record.
    """
    closing = b"</" + tag.encode() + b">"
    pattern = re.compile(open_tag + rb">(" + re.escape(xml_form(value)) + rb")" + closing)
    found = list(pattern.finditer(raw))
    return found[0].span(1) if len(found) == 1 else None


def _timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(_EXTRA_FRACTION.sub(r"\1", value).replace("Z", "+00:00"))
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _record(index: int, text: str, source_file: str) -> RawRecord:
    raw = text.encode("utf-8")
    # Windows never writes a DTD. Refusing one stops entity expansion before the parser runs.
    if any(marker in text.upper() for marker in _DTD_MARKERS):
        raise ValueError("record declares a DTD")
    root = ET.fromstring(text)  # noqa: S314  # DTDs are refused above, so no entities can expand
    system = root.find(f"{NS}System")
    if system is None:
        raise ValueError("record has no System element")
    time_created = system.find(f"{NS}TimeCreated")
    if time_created is None:
        raise ValueError("record has no TimeCreated element")
    ts = _timestamp(time_created.attrib["SystemTime"])
    event_id = _child_text(system, "EventID")
    channel = _child_text(system, "Channel")
    computer = _child_text(system, "Computer")

    fields: dict[str, RawField] = {}
    for name, value in (("EventID", event_id), ("Channel", channel), ("Computer", computer)):
        if value:
            span = _text_span(raw, rb"<" + name.encode() + rb"\b[^>]*", name, value)
            fields[name] = RawField(path=name, value=value, span=span)
    event_data = root.find(f"{NS}EventData")
    if event_data is not None:
        for data in event_data.findall(f"{NS}Data"):
            data_name = data.attrib.get("Name")
            if data_name and data.text is not None:
                path = f"EventData.{data_name}"
                open_tag = rb'<Data\s+Name="' + re.escape(data_name.encode("utf-8")) + rb'"[^>]*'
                span = _text_span(raw, open_tag, "Data", data.text)
                fields[path] = RawField(path=path, value=data.text, span=span)
    return RawRecord(
        source="evtx",
        source_file=source_file,
        index=index,
        raw=raw,
        ts=ts,
        host=computer or "unknown",
        channel=channel,
        event_code=event_id,
        fields=fields,
    )


def load_evtx(path: Path) -> LoadResult:
    records: list[RawRecord] = []
    malformed = 0
    with Evtx(str(path)) as log:
        for index, record in enumerate(log.records()):
            try:
                records.append(_record(index, record.xml(), path.name))
            except (
                ET.ParseError,
                ParseException,
                InvalidRecordException,
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
            ):
                malformed += 1
    return LoadResult(records=records, malformed=malformed, skipped=0)
