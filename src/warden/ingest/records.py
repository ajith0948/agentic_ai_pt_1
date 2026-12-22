"""Raw records as the loaders emit them, before provenance tiers are assigned (ARCHITECTURE §4.1).

A loader turns one source file into :class:`RawRecord` objects. Each record keeps its original
bytes, and every field it extracts carries a byte span into those bytes when the value can be
located unambiguously. Malformed input is counted in :class:`LoadResult`, never raised.
"""

from __future__ import annotations

import gzip
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import IO, Literal, cast

Source = Literal["evtx", "json", "apache", "ssh"]
Rejected = Literal["malformed", "skipped"]

# Longest line a line-based loader will hold in memory. A longer one is counted as malformed.
MAX_LINE_BYTES = 64 * 1024


@dataclass(frozen=True)
class RawField:
    path: str  # dotted field path, for example "EventData.CommandLine" or "cs-uri-query"
    value: str
    span: tuple[int, int] | None  # [start, end) in the raw record, or None if not unambiguous


@dataclass(frozen=True)
class RawRecord:
    source: Source
    source_file: str
    index: int  # position of the record in its source file, starting at 0
    raw: bytes
    ts: datetime
    host: str
    channel: str | None
    event_code: str | None
    fields: dict[str, RawField] = field(default_factory=dict)

    @property
    def event_id(self) -> str:
        return f"{self.source_file}:{self.index}"


@dataclass(frozen=True)
class LoadResult:
    records: list[RawRecord]
    malformed: int  # looked like a record but could not be parsed or had no timestamp
    skipped: int  # lines that are not records of this kind (for example other sshd messages)
    # 1-based source line of each record, same order as records. Line-based loaders fill it.
    line_numbers: list[int] = field(default_factory=list)


def iter_lines(path: Path) -> Iterator[tuple[int, bytes | None]]:
    """``(line_no, line)`` for each line, without its line end. ``.gz`` files are decompressed.

    Only ``\\n`` ends a line, so a stray carriage return cannot shift later line numbers. A line
    over :data:`MAX_LINE_BYTES` is yielded as None and the rest of it is read and thrown away.
    """
    opener = gzip.open if path.suffix == ".gz" else open
    limit = MAX_LINE_BYTES + 2  # room for the line end
    with cast("IO[bytes]", opener(path, "rb")) as handle:
        line_no = 0
        while chunk := handle.readline(limit):
            line_no += 1
            if len(chunk) == limit and not chunk.endswith(b"\n"):
                while (rest := handle.readline(limit)) and not rest.endswith(b"\n"):
                    pass
                yield line_no, None
                continue
            line = chunk.removesuffix(b"\n").removesuffix(b"\r")
            yield line_no, line if len(line) <= MAX_LINE_BYTES else None


def iter_batches(
    path: Path, parse: Callable[[int, str, bytes], RawRecord | Rejected], batch_size: int
) -> Iterator[LoadResult]:
    """Run ``parse(line_no, text, raw)`` over each non-blank line, in batches of records.

    The counts in each batch cover the lines read since the previous one.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")
    records: list[RawRecord] = []
    numbers: list[int] = []
    counts = {"malformed": 0, "skipped": 0}
    for line_no, raw in iter_lines(path):
        if raw is None:
            counts["malformed"] += 1
            continue
        if not raw.strip():
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            counts["malformed"] += 1
            continue
        parsed = parse(line_no, text, raw)
        if isinstance(parsed, str):
            counts[parsed] += 1
            continue
        records.append(parsed)
        numbers.append(line_no)
        if len(records) == batch_size:
            yield LoadResult(records, counts["malformed"], counts["skipped"], numbers)
            records, numbers = [], []
            counts = {"malformed": 0, "skipped": 0}
    if records or any(counts.values()):
        yield LoadResult(records, counts["malformed"], counts["skipped"], numbers)


def merge_batches(batches: Iterable[LoadResult]) -> LoadResult:
    records: list[RawRecord] = []
    numbers: list[int] = []
    malformed = skipped = 0
    for batch in batches:
        records.extend(batch.records)
        numbers.extend(batch.line_numbers)
        malformed += batch.malformed
        skipped += batch.skipped
    return LoadResult(records, malformed, skipped, numbers)
