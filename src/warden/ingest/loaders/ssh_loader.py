"""Linux ``auth.log`` loader: OpenSSH and local session lines (TASKS T1.3, V1.2, FR-ING-02).

Authentication lines become ``host`` (the syslog sender, byte-anchored like every other field
here -- not only the record's own ``host=`` attribute, the same way ``evtx_loader.py`` adds
``Computer`` to both), ``user``, ``src_ip``, ``auth_result`` (``success``, ``failure`` or
``invalid_user``) and, when the line names one, ``auth_method``.

``su``, ``sudo``, ``CRON``, ``systemd`` and ``systemd-logind`` session lines, and a few other
forms common in real logs (``useradd`` group additions among them), become ``session_kind``,
``session_action``, ``actor_user``, ``target_user`` and ``sudo_command``. They carry no
``auth_result``: the brute-force detector cannot count at all if a matching event has no
``src_ip``. ``sshd`` PAM session lines repeat the ``Accepted`` line and stay skipped.

Other messages and other programs' lines are skipped. A recognised line with an impossible date is
malformed. Classic syslog omits the year, so the caller passes it in, which keeps the timestamp
deterministic; the ISO timestamps of newer systems name their own. Files are streamed, so spans
refer to the line's bytes (for ``.gz``, the decompressed line).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime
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

HEADER = re.compile(
    r"^(?:(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r"|(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})))\s+"
    r"(?P<host>\S+)\s+(?P<program>sshd(?:-session)?|sudo|su|CRON|systemd-logind|systemd|useradd|auth)"
    r"(?P<pid>\[\d+\])?:\s(?P<msg>.*)$"
)
FAILED = re.compile(
    r"Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
ACCEPTED = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+")
INVALID_USER = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
NO_IDENTIFICATION = re.compile(r"Did not receive identification string from (?P<ip>\S+)")

PAM_SESSION = re.compile(
    r"pam_unix\((?P<service>cron|sudo|su|su-l|systemd-user):session\): "
    r"session (?P<action>opened|closed) for user (?P<target>[^\s()]+)(?:\(uid=\d+\))?"
    r"(?: by (?P<actor>[^\s()]*)\(uid=(?P<uid>\d+)\))?$"
)
SESSION_KINDS = {
    "cron": "cron",
    "sudo": "sudo",
    "su": "su",
    "su-l": "su",
    "systemd-user": "systemd",
}
GROUP_ADD = re.compile(r"add '(?P<target>[^\s']+)' to (?:shadow )?group '[^']*'$")
LOGIND_NEW = re.compile(r"New session \S+ of user (?P<target>\S+?)\.?$")
LOGIND_REMOVED = re.compile(r"Removed session \S+?\.?$")

SUDO_LINE = re.compile(r"\s*(?P<actor>\S+) : (?P<rest>.*)$")
SUDO_TARGET = re.compile(r"(?:^|; )USER=(?P<target>\S+)(?= ;|\s*$)")
SUDO_COMMAND = re.compile(r"; COMMAND=(?P<command>.*)$")
SUDO_DENIED = re.compile(r"incorrect password|NOT in sudoers|NOT allowed|not allowed")
SUDO_ERRORS = ("unable to resolve host ", "problem with defaults entries ")

# The whole message must match. The user name is typed by the client, and one with spaces could
# otherwise plant its own "rhost=" for us to believe.
DOVECOT_PREFIX = "pam_unix(dovecot:auth): authentication failure;"
DOVECOT = re.compile(
    re.escape(DOVECOT_PREFIX) + r" logname=\S* uid=\d+ euid=\d+ tty=\S* ruser=\S* "
    r"rhost=(?P<ip>\S+)\s+user=(?P<user>\S+)\s*$"
)


def _add(fields: dict[str, RawField], path: str, line: str, start: int, end: int) -> None:
    fields[path] = RawField(
        path=path,
        value=line[start:end],
        span=(byte_offset(line, start), byte_offset(line, end)),
    )


def _derived(fields: dict[str, RawField], path: str, value: str) -> None:
    # Derived from the message, not copied from it, so it has no span.
    fields[path] = RawField(path=path, value=value, span=None)


def _time(header: re.Match[str], year: int) -> datetime:
    """The time of a line. ISO lines name their own year. Raises ValueError for no real date."""
    if header.group("iso"):
        return datetime.fromisoformat(header.group("iso")).astimezone(UTC)
    return datetime.strptime(
        f"{year} {header.group('mon')} {header.group('day')} {header.group('time')}",
        "%Y %b %d %H:%M:%S",
    ).replace(tzinfo=UTC)


def _message_fields(line: str, program: str, offset: int) -> dict[str, RawField] | Rejected:
    """The fields of one message. ``offset`` is where the message starts in ``line``."""
    message = line[offset:]
    fields: dict[str, RawField] = {}

    def copy(path: str, match: re.Match[str], group: str, base: int = offset) -> None:
        _add(fields, path, line, base + match.start(group), base + match.end(group))

    def session(kind: str, action: str) -> None:
        _derived(fields, "session_kind", kind)
        _derived(fields, "session_action", action)

    if program == "sshd":
        if match := FAILED.match(message) or ACCEPTED.match(message):
            if message.startswith("Accepted"):
                result = "success"
            else:
                result = "invalid_user" if match.group("invalid") else "failure"
            copy("user", match, "user")
            copy("src_ip", match, "ip")
            _derived(fields, "auth_result", result)
            copy("auth_method", match, "method")
        elif match := INVALID_USER.match(message):
            copy("user", match, "user")
            copy("src_ip", match, "ip")
            _derived(fields, "auth_result", "invalid_user")
        elif match := NO_IDENTIFICATION.match(message):
            session("sshd", "no_identification")
            copy("src_ip", match, "ip")
        else:
            return "skipped"
    elif program == "auth":
        if not message.startswith(DOVECOT_PREFIX):
            return "skipped"
        match = DOVECOT.match(message)
        if match is None:
            return "malformed"
        # No auth_result: a mail login failure must not count as SSH brute force.
        session("dovecot", "auth_failure")
        copy("user", match, "user")
        copy("src_ip", match, "ip")
    elif program == "useradd":
        if (match := GROUP_ADD.match(message)) is None:
            return "skipped"
        session("account", "group_add")
        copy("target_user", match, "target")
    elif program == "systemd-logind":
        if match := LOGIND_NEW.match(message):
            session("logind", "opened")
            copy("target_user", match, "target")
        elif LOGIND_REMOVED.match(message):
            session("logind", "closed")
        else:
            return "skipped"
    elif match := PAM_SESSION.match(message):
        session(SESSION_KINDS[match.group("service")], match.group("action"))
        copy("target_user", match, "target")
        if match.group("actor"):
            copy("actor_user", match, "actor")
        elif match.group("uid") == "0":
            _derived(fields, "actor_user", "root")
    elif program == "sudo" and (match := SUDO_LINE.match(message)):
        rest = match.group("rest")
        base = offset + match.start("rest")
        command = SUDO_COMMAND.search(rest)
        head = rest if command is None else rest[: command.start()]
        if rest.startswith(SUDO_ERRORS):
            action = "error"
        elif command is None:
            return "skipped"
        else:
            # sudo writes the reason before the first TTY=. Later text (PWD) is the user's own.
            # A line that starts with TTY= has no reason.
            reason = "" if head.startswith("TTY=") else head.partition(" ; TTY=")[0]
            action = "denied" if SUDO_DENIED.search(reason) else "command"
        session("sudo", action)
        copy("actor_user", match, "actor")
        if target := SUDO_TARGET.search(head):
            copy("target_user", target, "target", base)
        if command is not None:
            copy("sudo_command", command, "command", base)
    else:
        return "skipped"
    return fields


def iter_ssh_batches(
    path: Path, *, year: int, batch_size: int = 5000, host: str | None = None
) -> Iterator[LoadResult]:
    """Stream ``path`` in batches. ``host`` replaces the record host, not the logged field."""
    source_file = path.name

    def parse(line_no: int, line: str, raw: bytes) -> RawRecord | Rejected:
        header = HEADER.match(line)
        if header is None:
            return "skipped"
        # Since version 9.8 OpenSSH logs from a helper with its own name.
        program = header.group("program").removesuffix("-session")
        if program == "sshd" and header.group("pid") is None:
            return "skipped"
        found = _message_fields(line, program, header.start("msg"))
        if isinstance(found, str):
            return found
        try:
            ts = _time(header, year)
        except (ValueError, OverflowError):
            return "malformed"

        fields: dict[str, RawField] = {}
        _add(fields, "host", line, header.start("host"), header.end("host"))
        fields.update(found)
        return RawRecord(
            source="ssh",
            source_file=source_file,
            index=line_no - 1,
            raw=raw,
            ts=ts,
            host=host or header.group("host"),
            channel=None,
            event_code=None,
            fields=fields,
        )

    return iter_batches(path, parse, batch_size)


def load_ssh(path: Path, *, year: int) -> LoadResult:
    return merge_batches(iter_ssh_batches(path, year=year))
