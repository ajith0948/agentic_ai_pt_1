"""IOC validation: source substring, type format, internal/external split (FR-SEC-08).

The Field Analyst may propose IOCs, but code decides what survives. An IOC is kept only if it is
an exact substring of the field it cites and matches the format of its declared type. Nothing
here calls a model.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from warden.models.field_analysis import ExtractedIOC

_DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", re.IGNORECASE)
_URL = re.compile(r"https?://[^\s\"'<>]{1,2000}", re.IGNORECASE)
_HEX = {
    "md5": re.compile(r"[0-9a-fA-F]{32}"),
    "sha1": re.compile(r"[0-9a-fA-F]{40}"),
    "sha256": re.compile(r"[0-9a-fA-F]{64}"),
}
_FILE_PATH = re.compile(r"(?:[A-Za-z]:\\[^\s\"'<>|]+|/[^\s\"'<>|]+)")


@dataclass(frozen=True)
class IOCCheck:
    ok: bool
    reason: str | None  # "not_substring", "invalid_format" or None


def _format_ok(kind: str, value: str) -> bool:
    try:
        if kind == "ipv4":
            ipaddress.IPv4Address(value)
            return True
        if kind == "ipv6":
            ipaddress.IPv6Address(value)
            return True
    except ValueError:
        return False
    if kind == "domain":
        return _DOMAIN.fullmatch(value) is not None
    if kind == "url":
        return _URL.fullmatch(value) is not None
    if kind in _HEX:
        return _HEX[kind].fullmatch(value) is not None
    if kind == "file_path":
        return _FILE_PATH.fullmatch(value) is not None
    return False


def is_well_formed(kind: str, value: str) -> bool:
    """True if ``value`` matches the format of ``kind``. The intel clients check this before any
    request is built (TASKS T5.4), so the same rules apply on both sides of the tool boundary."""
    return _format_ok(kind, value)


def validate_ioc(ioc: ExtractedIOC, source: str) -> IOCCheck:
    """Check one IOC against the exact field value it claims to come from."""
    if ioc.value == "" or ioc.value not in source:
        return IOCCheck(ok=False, reason="not_substring")
    if not _format_ok(ioc.type, ioc.value):
        return IOCCheck(ok=False, reason="invalid_format")
    return IOCCheck(ok=True, reason=None)


def verify_iocs(
    iocs: Iterable[ExtractedIOC], fields: Mapping[str, str]
) -> tuple[list[ExtractedIOC], list[tuple[ExtractedIOC, str]]]:
    """Split IOCs into kept and dropped (with reason). Each IOC is checked against its handle."""
    kept: list[ExtractedIOC] = []
    dropped: list[tuple[ExtractedIOC, str]] = []
    for ioc in iocs:
        source = fields.get(ioc.source_handle)
        if source is None:
            dropped.append((ioc, "unknown_handle"))
            continue
        check = validate_ioc(ioc, source)
        if check.ok:
            kept.append(ioc)
        else:
            dropped.append((ioc, check.reason or "invalid"))
    return kept, dropped


def is_internal_ip(value: str, internal_cidrs: Iterable[str]) -> bool:
    """True for addresses that must never be sent to an external intel service.

    Fails closed: a value that does not parse as an IP counts as internal, so it is never looked up.
    """
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return True
    if address.is_loopback or address.is_link_local or address.is_unspecified:
        return True
    return any(address in ipaddress.ip_network(cidr) for cidr in internal_cidrs)


def external_only(values: Iterable[str], internal_cidrs: Iterable[str]) -> list[str]:
    """Filter a list of IPs to those that may be sent to external intel (C-4, TOOL-02)."""
    cidrs = tuple(internal_cidrs)
    return [value for value in values if not is_internal_ip(value, cidrs)]
