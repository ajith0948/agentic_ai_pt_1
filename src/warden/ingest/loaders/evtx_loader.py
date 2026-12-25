"""Windows EVTX loader (TASKS T1.2, FR-ING-01, FR-ING-03).

python-evtx parses the binary file. Each record's XML is the raw bytes, so spans point into the XML.
System fields keep their native names (``EventID``, ``Channel``, ``Computer``), and every named
``EventData/Data`` becomes ``EventData.<Name>``. Sigma-name aliasing happens in the event store, not
here. Corrupt records are counted as malformed. They are not raised.

:func:`load_evtx` reads a whole file. :func:`iter_evtx_batches` reads it in bounded pieces: an EVTX
file is a 4096-byte header followed by self-contained 64 KiB chunks, so chunks can be parsed
separately, in other processes, and can be sampled under a record cap (ARCHITECTURE §17.2).
"""

from __future__ import annotations

import mmap
import re
import xml.etree.ElementTree as ET
from collections import deque
from collections.abc import Iterator, Sequence
from concurrent.futures import Executor, Future, ProcessPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from Evtx.Evtx import (  # type: ignore[import-untyped]  # the package ships no type stubs
    ChunkHeader,
    Evtx,
    FileHeader,
    InvalidRecordException,
    ParseException,
)

from warden.ingest.records import LoadResult, RawField, RawRecord
from warden.ingest.spans import xml_form

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_EXTRA_FRACTION = re.compile(r"(\.\d{6})\d+")
_DTD_MARKERS = ("<!DOCTYPE", "<!ENTITY")
_BAD_RECORD = (
    ET.ParseError,
    ParseException,
    InvalidRecordException,
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
)

# Records a 64 KiB chunk is assumed to hold. It turns a record cap into a chunk count, so that the
# chunks read depend only on the file's chunk count and the cap, never on what the chunks hold.
CHUNK_RECORDS = 50
CAP_BLOCKS = 10  # runs of consecutive chunks, spread from the first chunk to the last
MAX_WORKERS = 10
CHUNKS_PER_TASK = 4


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


def record_from_xml(index: int, text: str, source_file: str) -> RawRecord:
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
                records.append(record_from_xml(index, record.xml(), path.name))
            except _BAD_RECORD:
                malformed += 1
    return LoadResult(records=records, malformed=malformed, skipped=0)


@dataclass
class EvtxStats:
    """What :func:`iter_evtx_batches` read of one file. Complete once the iterator is used up."""

    chunks_total: int = 0
    chunks_taken: int = 0
    records_total: int = 0  # record headers in every chunk, read or not
    records_taken: int = 0  # records returned


def select_chunks(chunk_count: int, max_records: int | None) -> list[int]:
    """The chunks to read: all of them, or ten evenly spread blocks of consecutive chunks.

    Consecutive chunks keep process trees and short alert windows intact.
    """
    if max_records is None:
        return list(range(chunk_count))
    block = max_records // CHUNK_RECORDS // CAP_BLOCKS
    if block < 1:
        raise ValueError(f"max_records must be at least {CHUNK_RECORDS * CAP_BLOCKS}")
    if chunk_count <= block * CAP_BLOCKS:
        return list(range(chunk_count))
    last = chunk_count - block
    starts = (i * last // (CAP_BLOCKS - 1) for i in range(CAP_BLOCKS))
    return [chunk for start in starts for chunk in range(start, start + block)]


@dataclass(frozen=True)
class _Chunk:
    records: list[RawRecord]  # ``index`` counts from the start of the chunk
    malformed: int
    seen: int  # records in the chunk, malformed ones included


def _parse_chunk(buf: mmap.mmap, offset: int, source_file: str) -> _Chunk:
    records: list[RawRecord] = []
    malformed = seen = 0
    try:
        chunk = ChunkHeader(buf, offset)
        reached = 0  # where the last record found starts, from the start of the chunk
        for record in chunk.records():
            index, seen = seen, seen + 1
            reached = record.offset() - offset
            try:
                records.append(record_from_xml(index, record.xml(), source_file))
            except _BAD_RECORD:
                malformed += 1
        # python-evtx stops in silence at damaged bytes. The header says where the last record
        # starts; a walk that ends before it lost records. An all-zero header is an unused chunk.
        if chunk.check_magic():
            if chunk.next_record_offset() > 0x200 and reached < chunk.last_record_offset():
                malformed += 1
        elif not seen and any(buf[offset : offset + 8]):
            malformed += 1
    except MemoryError:
        raise
    except Exception:  # anything else is a corrupt chunk: count it and go on with the file
        malformed += 1
    return _Chunk(records, malformed, seen)


def _parse_chunks(path: str, offsets: Sequence[int]) -> list[_Chunk]:
    """Worker task. Top level, and given only a path and offsets, so that spawn can run it."""
    with open(path, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        return [_parse_chunk(buf, offset, Path(path).name) for offset in offsets]


def _count_records(buf: mmap.mmap, offset: int) -> int:
    """Records in a chunk that is not read, from the record headers alone."""
    seen = 0
    try:
        for _ in ChunkHeader(buf, offset).records():
            seen += 1
    except MemoryError:
        raise
    except Exception:  # noqa: S110  # a corrupt unread chunk: the records counted so far stand
        pass
    return seen


def _parsed(
    path: str, tasks: list[list[int]], workers: int, pool: Executor | None
) -> Iterator[list[_Chunk]]:
    """The result of each task in order, with at most ``2 * workers`` tasks in flight."""
    if pool is None:
        if workers == 1:
            for offsets in tasks:
                yield _parse_chunks(path, offsets)
            return
        with ProcessPoolExecutor(max_workers=workers) as own:
            yield from _parsed(path, tasks, workers, own)
        return
    flight: deque[Future[list[_Chunk]]] = deque()
    try:
        for offsets in tasks:
            flight.append(pool.submit(_parse_chunks, path, offsets))
            if len(flight) >= 2 * workers:
                yield flight.popleft().result()
        while flight:
            yield flight.popleft().result()
    finally:
        for future in flight:
            future.cancel()


def iter_evtx_batches(
    path: Path,
    *,
    max_records: int | None = None,
    workers: int = 1,
    pool: Executor | None = None,
    stats: EvtxStats | None = None,
) -> Iterator[LoadResult]:
    """The records of one file in file order, a few chunks at a time.

    Without ``max_records`` the batches together equal :func:`load_evtx`. With it, a big file is
    sampled (:func:`select_chunks`); every record still carries its index in the whole file, so its
    event id does not depend on the sampling. ``pool`` is reused across files; without one, a pool
    is made when ``workers`` is above 1. A corrupt chunk adds to ``malformed``.
    """
    if not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"workers must be between 1 and {MAX_WORKERS}")
    stats = EvtxStats() if stats is None else stats
    with open(path, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        offsets = [chunk.offset() for chunk in FileHeader(buf, 0x0).chunks()]
        chosen = select_chunks(len(offsets), max_records)
        stats.chunks_total, stats.chunks_taken = len(offsets), len(chosen)
        tasks = [
            [offsets[i] for i in chosen[start : start + CHUNKS_PER_TASK]]
            for start in range(0, len(chosen), CHUNKS_PER_TASK)
        ]
        numbers = iter(chosen)
        unread = 0  # first chunk not yet counted into ``base``
        base = 0  # records before chunk ``unread``
        for results in _parsed(str(path), tasks, workers, pool):
            records: list[RawRecord] = []
            malformed = 0
            for result in results:
                number = next(numbers)
                base += sum(_count_records(buf, offsets[i]) for i in range(unread, number))
                records.extend(replace(r, index=base + r.index) for r in result.records)
                malformed += result.malformed
                base += result.seen
                unread = number + 1
            stats.records_total = base
            stats.records_taken += len(records)
            yield LoadResult(records=records, malformed=malformed, skipped=0)
        stats.records_total = base + sum(
            _count_records(buf, offsets[i]) for i in range(unread, len(offsets))
        )
