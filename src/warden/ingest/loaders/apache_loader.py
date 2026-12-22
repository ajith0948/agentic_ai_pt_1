"""Apache combined-format loader (TASKS T1.3, FR-ING-02).

Fields use the webserver taxonomy from ARCHITECTURE §15: ``c-ip``, ``cs-method``, ``cs-uri-stem``,
``cs-uri-query``, ``sc-status``, ``cs-referer``, ``cs-user-agent``. A logged ``-`` means "no value",
so that field is left out. Spans come from exact regex group offsets, so they are never ambiguous.

A leading ``vhost:port`` is accepted but not kept as a field. Files are streamed line by line, so
spans refer to the line's bytes (for ``.gz``, the decompressed line).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from warden.ingest.records import (
    LoadResult,
    RawField,
    RawRecord,
    Rejected,
    iter_batches,
    merge_batches,
)
from warden.ingest.spans import byte_offset

LINE = re.compile(
    r"^(?:(?:[^\s\":\[\]]+|\[[^\]\s]+\]):\d+ )?"  # vhost:port
    r"(?P<c_ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "
    r'"(?:(?P<method>\S+) (?P<uri>\S+)(?: \S+)?|-)" '
    r'(?P<status>\d{3}) \S+ "(?P<referer>[^"]*)" "(?P<agent>[^"]*)"$'
)
TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def _field(fields: dict[str, RawField], path: str, line: str, start: int, end: int) -> None:
    fields[path] = RawField(
        path=path,
        value=line[start:end],
        span=(byte_offset(line, start), byte_offset(line, end)),
    )


def iter_apache_batches(
    path: Path, *, batch_size: int = 5000, host: str | None = None
) -> Iterator[LoadResult]:
    """Stream ``path`` in batches. ``host`` names the server, which the log itself does not."""
    source_file = path.name

    def parse(line_no: int, line: str, raw: bytes) -> RawRecord | Rejected:
        match = LINE.match(line)
        if match is None:
            return "malformed"
        try:
            ts = datetime.strptime(match.group("ts"), TIME_FORMAT)
        except ValueError:
            return "malformed"

        fields: dict[str, RawField] = {}
        _field(fields, "c-ip", line, match.start("c_ip"), match.end("c_ip"))
        if match.group("uri") is not None:  # "-": the client sent no request (status 408)
            _field(fields, "cs-method", line, match.start("method"), match.end("method"))
            uri_start = match.start("uri")
            stem, _, query = match.group("uri").partition("?")
            _field(fields, "cs-uri-stem", line, uri_start, uri_start + len(stem))
            if query:
                query_start = uri_start + len(stem) + 1
                _field(fields, "cs-uri-query", line, query_start, query_start + len(query))
        _field(fields, "sc-status", line, match.start("status"), match.end("status"))
        if match.group("referer") not in ("", "-"):
            _field(fields, "cs-referer", line, match.start("referer"), match.end("referer"))
        if match.group("agent") not in ("", "-"):
            _field(fields, "cs-user-agent", line, match.start("agent"), match.end("agent"))

        return RawRecord(
            source="apache",
            source_file=source_file,
            index=line_no - 1,
            raw=raw,
            ts=ts,
            host=host or "unknown",
            channel=None,
            event_code=None,
            fields=fields,
        )

    return iter_batches(path, parse, batch_size)


def load_apache(path: Path) -> LoadResult:
    return merge_batches(iter_apache_batches(path))
