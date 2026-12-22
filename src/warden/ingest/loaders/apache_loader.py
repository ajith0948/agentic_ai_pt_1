"""Apache combined-format loader (TASKS T1.3, FR-ING-02).

Fields use the webserver taxonomy from ARCHITECTURE §15: ``c-ip``, ``cs-method``, ``cs-uri-stem``,
``cs-uri-query``, ``sc-status``, ``cs-referer``, ``cs-user-agent``. A logged ``-`` means "no value",
so that field is left out. Spans come from exact regex group offsets, so they are never ambiguous.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from warden.ingest.records import LoadResult, RawField, RawRecord
from warden.ingest.spans import byte_offset

LINE = re.compile(
    r'^(?P<c_ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<uri>\S+)(?: \S+)?" '
    r'(?P<status>\d{3}) \S+ "(?P<referer>[^"]*)" "(?P<agent>[^"]*)"$'
)
TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def _field(fields: dict[str, RawField], path: str, line: str, start: int, end: int) -> None:
    fields[path] = RawField(
        path=path,
        value=line[start:end],
        span=(byte_offset(line, start), byte_offset(line, end)),
    )


def load_apache(path: Path) -> LoadResult:
    source_file = path.name
    records: list[RawRecord] = []
    malformed = 0
    for index, raw_line in enumerate(path.read_bytes().splitlines()):
        if not raw_line.strip():
            continue
        try:
            line = raw_line.decode("utf-8")
        except UnicodeDecodeError:
            malformed += 1
            continue
        match = LINE.match(line)
        if match is None:
            malformed += 1
            continue
        try:
            ts = datetime.strptime(match.group("ts"), TIME_FORMAT)
        except ValueError:
            malformed += 1
            continue

        fields: dict[str, RawField] = {}
        _field(fields, "c-ip", line, match.start("c_ip"), match.end("c_ip"))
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

        records.append(
            RawRecord(
                source="apache",
                source_file=source_file,
                index=index,
                raw=raw_line,
                ts=ts,
                host="unknown",
                channel=None,
                event_code=None,
                fields=fields,
            )
        )
    return LoadResult(records=records, malformed=malformed, skipped=0)
