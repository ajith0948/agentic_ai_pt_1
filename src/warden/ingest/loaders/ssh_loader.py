"""OpenSSH syslog loader (TASKS T1.3, FR-ING-02).

Authentication lines become ``host`` (the syslog sender, byte-anchored like every other field
here -- not only the record's own ``host=`` attribute, the same way ``evtx_loader.py`` adds
``Computer`` to both), ``user``, ``src_ip``, ``auth_result`` (``success``, ``failure`` or
``invalid_user``) and, when the line names one, ``auth_method``. Other sshd messages and other
programs' lines are skipped. Auth lines with an impossible date are malformed. syslog omits the
year, so the caller passes it in, which keeps the timestamp deterministic.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

from warden.ingest.records import LoadResult, RawField, RawRecord
from warden.ingest.spans import byte_offset

HEADER = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s(?P<msg>.*)$"
)
FAILED = re.compile(
    r"Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
ACCEPTED = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+")
INVALID_USER = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")


def _add(fields: dict[str, RawField], path: str, line: str, start: int, end: int) -> None:
    fields[path] = RawField(
        path=path,
        value=line[start:end],
        span=(byte_offset(line, start), byte_offset(line, end)),
    )


def load_ssh(path: Path, *, year: int) -> LoadResult:
    source_file = path.name
    records: list[RawRecord] = []
    malformed = 0
    skipped = 0
    for index, raw_line in enumerate(path.read_bytes().splitlines()):
        if not raw_line.strip():
            continue
        try:
            line = raw_line.decode("utf-8")
        except UnicodeDecodeError:
            malformed += 1
            continue
        header = HEADER.match(line)
        if header is None:
            skipped += 1
            continue
        message = header.group("msg")
        offset = header.start("msg")  # group offsets below are relative to the message

        fields: dict[str, RawField] = {}
        failed = FAILED.match(message)
        accepted = ACCEPTED.match(message)
        invalid = INVALID_USER.match(message)
        if failed is not None:
            result = "invalid_user" if failed.group("invalid") else "failure"
            match = failed
            method_group: str | None = "method"
        elif accepted is not None:
            result = "success"
            match = accepted
            method_group = "method"
        elif invalid is not None:
            result = "invalid_user"
            match = invalid
            method_group = None
        else:
            skipped += 1
            continue

        try:
            ts = datetime.strptime(
                f"{year} {header.group('mon')} {header.group('day')} {header.group('time')}",
                "%Y %b %d %H:%M:%S",
            ).replace(tzinfo=UTC)
        except ValueError:
            malformed += 1
            continue

        # header.start/end("host") are already absolute offsets into `line` (the header itself
        # was matched against the full line, not against `message`), unlike the groups below.
        _add(fields, "host", line, header.start("host"), header.end("host"))
        _add(fields, "user", line, offset + match.start("user"), offset + match.end("user"))
        _add(fields, "src_ip", line, offset + match.start("ip"), offset + match.end("ip"))
        # auth_result is derived from the message, not copied from it, so it has no span.
        fields["auth_result"] = RawField(path="auth_result", value=result, span=None)
        if method_group is not None:
            _add(
                fields,
                "auth_method",
                line,
                offset + match.start(method_group),
                offset + match.end(method_group),
            )

        records.append(
            RawRecord(
                source="ssh",
                source_file=source_file,
                index=index,
                raw=raw_line,
                ts=ts,
                host=header.group("host"),
                channel=None,
                event_code=None,
                fields=fields,
            )
        )
    return LoadResult(records=records, malformed=malformed, skipped=skipped)
