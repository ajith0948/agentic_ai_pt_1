"""Auth facts from login, session and sudo events (ARCHITECTURE §17.3, §17.9, TASKS V2.3).

Field values are untrusted text: they are compared, matched and counted here, and only
vocabulary values leave this module.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from datetime import UTC, datetime
from functools import lru_cache

from warden.governance.policy_engine import load_policy
from warden.models.events import NormalizedEvent
from warden.models.facts import (
    AuthFacts,
    Bucket,
    SessionKind,
    SourceScope,
    SudoCommandClass,
    WindowBucket,
)
from warden.paths import get_paths
from warden.security.ioc import is_internal_ip

_AUTH_FIELDS = ("auth_result", "session_kind", "sudo_command")
_FAILURES = ("failure", "invalid_user")
_PRIVILEGED = frozenset({"root", "toor", "administrator"})
_MAX_ADDRESS = 64
_MAX_COMMAND = 4096

_SESSIONS = {"sudo": SessionKind.sudo, "su": SessionKind.su, "cron": SessionKind.cron}

_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "ash", "su"})
_WRAPPERS = frozenset({"env", "nice", "nohup", "setsid", "stdbuf"})
_USER_TOOLS = frozenset(
    [
        "useradd",
        "usermod",
        "userdel",
        "adduser",
        "deluser",
        "newusers",
        "groupadd",
        "groupmod",
        "groupdel",
        "gpasswd",
        "passwd",
        "chpasswd",
        "chage",
        "visudo",
    ]
)
_PACKAGE_TOOLS = frozenset(
    [
        "apt",
        "apt-get",
        "aptitude",
        "dpkg",
        "yum",
        "dnf",
        "rpm",
        "apk",
        "pacman",
        "zypper",
        "snap",
        "pip",
        "pip3",
    ]
)
_SERVICE_TOOLS = frozenset(
    ["systemctl", "service", "initctl", "rc-service", "update-rc.d", "chkconfig"]
)
_READERS = frozenset(
    [
        "cat",
        "less",
        "more",
        "head",
        "tail",
        "grep",
        "strings",
        "cp",
        "tac",
        "nl",
        "od",
        "xxd",
        "base64",
        "awk",
        "sed",
        "view",
        "vi",
        "vim",
        "nano",
    ]
)
_SENSITIVE_PATHS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/passwd",
    "/root/",
    "/.ssh/",
    "id_rsa",
)
# Most notable first: one value stands for every sudo command in the alert.
_SUDO_ORDER = (
    SudoCommandClass.shell,
    SudoCommandClass.user_management,
    SudoCommandClass.sensitive_file_read,
    SudoCommandClass.service_control,
    SudoCommandClass.package_manager,
    SudoCommandClass.other,
)


def bucket(count: int) -> Bucket:
    """The count bucket shared by the fact parsers."""
    if count <= 0:
        return Bucket.b0
    if count == 1:
        return Bucket.b1
    if count < 5:
        return Bucket.b2_4
    if count < 10:
        return Bucket.b5_9
    if count < 50:
        return Bucket.b10_49
    if count < 200:
        return Bucket.b50_199
    return Bucket.b200_plus


def event_order(event: NormalizedEvent) -> tuple[datetime, str, int, str]:
    """A deterministic time order: timestamp, then file and record number."""
    ts = event.ts if event.ts.tzinfo else event.ts.replace(tzinfo=UTC)
    source, _, index = event.event_id.rpartition(":")
    number = int(index) if index.isascii() and index.isdigit() and len(index) < 19 else -1
    return ts, source, number, event.event_id


def _value(event: NormalizedEvent, name: str) -> str | None:
    field = event.fields.get(name)
    return None if field is None else field.value


@lru_cache(maxsize=1)
def _internal_cidrs() -> tuple[str, ...]:
    return tuple(load_policy(get_paths().config / "policy.yaml").config.internal_cidrs)


def _scope(value: str) -> SourceScope:
    if len(value) > _MAX_ADDRESS:
        return SourceScope.unknown
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return SourceScope.unknown
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_loopback:
        return SourceScope.loopback
    if is_internal_ip(str(address), _internal_cidrs()):
        return SourceScope.internal
    return SourceScope.external


def _source_scope(events: Sequence[NormalizedEvent]) -> SourceScope:
    values = {value for e in events if (value := _value(e, "src_ip")) is not None}
    found = {_scope(value) for value in values}
    for scope in (SourceScope.external, SourceScope.internal, SourceScope.loopback):
        if scope in found:
            return scope
    return SourceScope.unknown


def _session(events: Sequence[NormalizedEvent]) -> SessionKind:
    """An SSH login wins; otherwise sudo, su, cron, in that order."""
    kinds = {_value(e, "session_kind") for e in events}
    if "sshd" in kinds or any(_value(e, "auth_result") is not None for e in events):
        return SessionKind.ssh
    for name, session in _SESSIONS.items():
        if name in kinds:
            return session
    return SessionKind.other


def _program(token: str) -> str:
    return token.rpartition("/")[2]


def _classify_command(command: str) -> SudoCommandClass:
    tokens = command[:_MAX_COMMAND].split()
    start = 0
    while start < len(tokens) and (
        _program(tokens[start]) in _WRAPPERS or "=" in tokens[start] or tokens[start][0] == "-"
    ):
        start += 1
    if start == len(tokens):
        return SudoCommandClass.other
    program, arguments = _program(tokens[start]), tokens[start + 1 :]
    if program in _SHELLS:
        return SudoCommandClass.shell
    if program in _USER_TOOLS:
        return SudoCommandClass.user_management
    if program in _READERS and any(p in a for a in arguments for p in _SENSITIVE_PATHS):
        return SudoCommandClass.sensitive_file_read
    if program in _SERVICE_TOOLS:
        return SudoCommandClass.service_control
    if program in _PACKAGE_TOOLS:
        return SudoCommandClass.package_manager
    return SudoCommandClass.other


def _sudo_command(events: Sequence[NormalizedEvent]) -> SudoCommandClass:
    found = {
        _classify_command(command)
        for e in events
        if (command := _value(e, "sudo_command")) is not None
    }
    return next((c for c in _SUDO_ORDER if c in found), SudoCommandClass.none)


def _window(events: Sequence[NormalizedEvent]) -> WindowBucket:
    """``events`` is in time order. One event, or events in one instant, is under a minute."""
    seconds = (event_order(events[-1])[0] - event_order(events[0])[0]).total_seconds()
    if seconds < 60:
        return WindowBucket.under_1m
    if seconds < 300:
        return WindowBucket.m1_5
    if seconds < 1800:
        return WindowBucket.m5_30
    return WindowBucket.over_30m


def auth_facts(events: Sequence[NormalizedEvent]) -> AuthFacts | None:
    """Facts over the login, session and sudo events of one alert; None when it has none."""
    auth = sorted(
        (e for e in events if any(name in e.fields for name in _AUTH_FIELDS)), key=event_order
    )
    if not auth:
        return None

    failures = 0
    users: set[str] = set()
    invalid: set[str] = set()
    failed_sources: set[str | None] = set()
    success_after_failures = False
    privileged = False
    for event in auth:
        result = _value(event, "auth_result")
        failed = result in _FAILURES or _value(event, "session_action") == "auth_failure"
        user, source = _value(event, "user"), _value(event, "src_ip")
        privileged = privileged or user in _PRIVILEGED
        privileged = privileged or _value(event, "target_user") in _PRIVILEGED
        if user is not None and (failed or result is not None):
            users.add(user)
        if result == "invalid_user" and user is not None:
            invalid.add(user)
        if failed:
            failures += 1
            failed_sources.add(source)
        elif result == "success" and source in failed_sources:
            success_after_failures = True

    return AuthFacts(
        session=_session(auth),
        failures=bucket(failures),
        distinct_users=bucket(len(users)),
        invalid_users=bucket(len(invalid)),
        success_after_failures=success_after_failures,
        source_scope=_source_scope(auth),
        window=_window(auth),
        target_privileged=privileged,
        sudo_command=_sudo_command(auth),
    )
