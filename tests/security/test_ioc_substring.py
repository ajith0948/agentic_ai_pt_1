"""IOC validation: substring of the source field and type regex (FR-SEC-08, TASKS T2.4). Test-first.

An IOC the Field Analyst invents must never reach the evidence gatherer or a privileged prompt.
"""

from __future__ import annotations

import pytest

from warden.models.field_analysis import ExtractedIOC
from warden.security.ioc import external_only, is_internal_ip, validate_ioc, verify_iocs

POLICY_CIDRS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
SOURCE = "GET http://203.0.113.50/a.ps1 HTTP/1.1 from 10.0.0.5"


def _ioc(kind: str, value: str, handle: str = "$F3") -> ExtractedIOC:
    return ExtractedIOC(type=kind, value=value, source_handle=handle)  # type: ignore[arg-type]


def test_ioc_present_in_source_and_well_formed_is_kept() -> None:
    result = validate_ioc(_ioc("ipv4", "203.0.113.50"), SOURCE)
    assert result.ok
    assert result.reason is None


def test_invented_ioc_not_in_source_is_dropped() -> None:
    result = validate_ioc(_ioc("ipv4", "198.51.100.7"), SOURCE)
    assert not result.ok
    assert result.reason == "not_substring"


def test_substring_that_fails_the_type_regex_is_dropped() -> None:
    result = validate_ioc(_ioc("ipv4", "999.203.0.113"), "host 999.203.0.113 seen")
    assert not result.ok
    assert result.reason == "invalid_format"


@pytest.mark.parametrize(
    ("kind", "value", "source"),
    [
        ("ipv6", "2001:db8::1", "peer 2001:db8::1 connected"),
        ("domain", "evil-example.test", "dns query evil-example.test"),
        ("url", "http://203.0.113.50/a.ps1", "GET http://203.0.113.50/a.ps1"),
        ("md5", "d41d8cd98f00b204e9800998ecf8427e", "hash d41d8cd98f00b204e9800998ecf8427e"),
        (
            "sha1",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "h da39a3ee5e6b4b0d3255bfef95601890afd80709",
        ),
        (
            "sha256",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "h e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        ("file_path", r"C:\Temp\a.exe", r"wrote C:\Temp\a.exe to disk"),
    ],
)
def test_each_ioc_type_accepts_a_well_formed_substring(kind: str, value: str, source: str) -> None:
    assert validate_ioc(_ioc(kind, value), source).ok


def test_hash_of_wrong_length_is_rejected_even_if_substring() -> None:
    result = validate_ioc(_ioc("md5", "abcd"), "hash abcd here")
    assert not result.ok
    assert result.reason == "invalid_format"


def test_verify_iocs_splits_kept_and_dropped_with_reasons() -> None:
    fields = {"$F3": SOURCE}
    iocs = [_ioc("ipv4", "203.0.113.50"), _ioc("ipv4", "198.51.100.7")]
    kept, dropped = verify_iocs(iocs, fields)
    assert [ioc.value for ioc in kept] == ["203.0.113.50"]
    assert [(ioc.value, reason) for ioc, reason in dropped] == [("198.51.100.7", "not_substring")]


def test_ioc_is_checked_against_its_own_source_handle_only() -> None:
    fields = {"$F3": "clean text", "$F9": SOURCE}
    kept, dropped = verify_iocs([_ioc("ipv4", "203.0.113.50", handle="$F3")], fields)
    assert not kept
    assert dropped[0][1] == "not_substring"


def test_unknown_source_handle_is_dropped() -> None:
    kept, dropped = verify_iocs([_ioc("ipv4", "203.0.113.50", handle="$F99")], {"$F3": SOURCE})
    assert not kept
    assert dropped[0][1] == "unknown_handle"


def test_private_ips_are_internal_and_public_ips_are_external() -> None:
    assert is_internal_ip("10.0.0.5", POLICY_CIDRS)
    assert is_internal_ip("192.168.1.9", POLICY_CIDRS)
    assert is_internal_ip("127.0.0.1", POLICY_CIDRS)
    assert not is_internal_ip("203.0.113.50", POLICY_CIDRS)


def test_external_only_keeps_just_the_ips_that_may_be_looked_up() -> None:
    assert external_only(["10.0.0.5", "203.0.113.50"], POLICY_CIDRS) == ["203.0.113.50"]
