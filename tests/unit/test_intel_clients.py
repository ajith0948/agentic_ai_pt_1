"""Threat-intel clients, TI fixture and result schemas (TASKS T5.4, FR-TOOL-03, C-4). Test-first.

Provider HTTP is mocked with respx, so nothing here reaches a real service.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from pydantic import ValidationError

from warden.models.tools import AbuseIPDBResult, LocalTIResult, VirusTotalResult
from warden.tools.intel.abuseipdb import ABUSEIPDB_BASE_URL, AbuseIPDBClient
from warden.tools.intel.base import IP_KINDS, IntelError, checked_ioc
from warden.tools.intel.local_ti import LocalTI
from warden.tools.intel.virustotal import VT_BASE_URL, VirusTotalClient

SECRET_KEY = "SECRETKEY-123"
HASH = "a" * 64
ADDRESS = "203.0.113.7"
DOMAIN = "updates.example.net"
VT_STATS = {"malicious": 9, "suspicious": 1, "undetected": 50, "harmless": 3, "timeout": 0}


def _vt_reply(**extra: Any) -> dict[str, Any]:
    attributes: dict[str, Any] = {
        "last_analysis_stats": VT_STATS,
        "last_analysis_date": 1696334400,
        # Free text a provider returns: it must never reach a result.
        "tags": ["SECRET-TAG-XYZ"],
        "names": ["invoice.exe"],
        **extra,
    }
    return {"data": {"attributes": attributes}}


def _abuse_reply() -> dict[str, Any]:
    return {
        "data": {
            "abuseConfidenceScore": 87,
            "totalReports": 12,
            "countryCode": "RU",
            "isTor": True,
            # Free text a provider returns: it must never reach a result.
            "isp": "SECRET-ISP-ABC",
            "usageType": "Data Center/Web Hosting/Transit",
        }
    }


# --- VirusTotal ----------------------------------------------------------------------------------


def test_a_file_report_is_reduced_to_numbers_and_a_date() -> None:
    with respx.mock() as router:
        router.get(f"{VT_BASE_URL}/files/{HASH}").mock(
            return_value=httpx.Response(200, json=_vt_reply())
        )
        with VirusTotalClient(SECRET_KEY) as client:
            result = client.file(HASH)
    assert result.kind == "file"
    assert result.found
    assert (result.malicious, result.suspicious, result.harmless) == (9, 1, 3)
    assert result.undetected == 50
    assert result.last_analysis_date == datetime(2023, 10, 3, 12, 0, tzinfo=UTC)
    dumped = result.model_dump_json()
    assert "SECRET-TAG-XYZ" not in dumped
    assert "invoice.exe" not in dumped


def test_the_key_goes_in_the_header_and_never_in_the_url() -> None:
    with respx.mock() as router:
        route = router.get(f"{VT_BASE_URL}/files/{HASH}").mock(
            return_value=httpx.Response(200, json=_vt_reply())
        )
        with VirusTotalClient(SECRET_KEY) as client:
            client.file(HASH)
    request = route.calls.last.request
    assert request.headers["x-apikey"] == SECRET_KEY
    assert SECRET_KEY not in str(request.url)


def test_ip_and_domain_reports_use_their_own_endpoints() -> None:
    with respx.mock() as router:
        ip_route = router.get(f"{VT_BASE_URL}/ip_addresses/{ADDRESS}").mock(
            return_value=httpx.Response(200, json=_vt_reply())
        )
        domain_route = router.get(f"{VT_BASE_URL}/domains/{DOMAIN}").mock(
            return_value=httpx.Response(200, json=_vt_reply())
        )
        with VirusTotalClient(SECRET_KEY) as client:
            ip_result = client.ip(ADDRESS)
            domain_result = client.domain(DOMAIN)
    assert ip_route.called
    assert domain_route.called
    assert ip_result.kind == "ip"
    assert domain_result.kind == "domain"


def test_an_unknown_indicator_is_not_found_with_zero_counts() -> None:
    with respx.mock() as router:
        router.get(f"{VT_BASE_URL}/files/{HASH}").mock(return_value=httpx.Response(404))
        with VirusTotalClient(SECRET_KEY) as client:
            result = client.file(HASH)
    assert result.found is False
    assert (result.malicious, result.suspicious, result.harmless, result.undetected) == (0, 0, 0, 0)


@pytest.mark.parametrize(
    ("status", "text"),
    [(401, "rejected"), (403, "rejected"), (429, "rate limit"), (500, "answered 500")],
)
def test_a_provider_refusal_is_an_error_that_holds_no_key_and_no_body(
    status: int, text: str
) -> None:
    body = {"error": {"message": f"bad key {SECRET_KEY}"}}
    with respx.mock() as router:
        router.get(f"{VT_BASE_URL}/files/{HASH}").mock(
            return_value=httpx.Response(status, json=body)
        )
        with VirusTotalClient(SECRET_KEY) as client, pytest.raises(IntelError) as excinfo:
            client.file(HASH)
    assert text in str(excinfo.value)
    assert SECRET_KEY not in str(excinfo.value)


def test_a_timeout_is_an_error() -> None:
    with respx.mock() as router:
        router.get(f"{VT_BASE_URL}/files/{HASH}").mock(side_effect=httpx.ReadTimeout("slow"))
        with VirusTotalClient(SECRET_KEY) as client, pytest.raises(IntelError):
            client.file(HASH)


def test_a_reply_without_statistics_is_an_error() -> None:
    with respx.mock() as router:
        router.get(f"{VT_BASE_URL}/files/{HASH}").mock(
            return_value=httpx.Response(200, json={"data": {"attributes": {}}})
        )
        with VirusTotalClient(SECRET_KEY) as client, pytest.raises(IntelError):
            client.file(HASH)


# --- AbuseIPDB -----------------------------------------------------------------------------------


def test_an_abuseipdb_check_is_reduced_to_its_numeric_fields() -> None:
    with respx.mock() as router:
        route = router.get(f"{ABUSEIPDB_BASE_URL}/check").mock(
            return_value=httpx.Response(200, json=_abuse_reply())
        )
        with AbuseIPDBClient(SECRET_KEY) as client:
            result = client.check(ADDRESS)
    assert result == AbuseIPDBResult(
        abuse_confidence=87, total_reports=12, country="RU", is_tor=True
    )
    assert "SECRET-ISP-ABC" not in result.model_dump_json()
    request = route.calls.last.request
    assert request.headers["Key"] == SECRET_KEY
    assert request.url.params["ipAddress"] == ADDRESS
    assert SECRET_KEY not in str(request.url)


def test_a_missing_country_is_none() -> None:
    reply = _abuse_reply()
    reply["data"]["countryCode"] = None
    with respx.mock() as router:
        router.get(f"{ABUSEIPDB_BASE_URL}/check").mock(return_value=httpx.Response(200, json=reply))
        with AbuseIPDBClient(SECRET_KEY) as client:
            assert client.check(ADDRESS).country is None


def test_an_abuseipdb_refusal_is_an_error() -> None:
    with respx.mock() as router:
        router.get(f"{ABUSEIPDB_BASE_URL}/check").mock(return_value=httpx.Response(422))
        with AbuseIPDBClient(SECRET_KEY) as client, pytest.raises(IntelError):
            client.check(ADDRESS)


# --- result schemas: no free text can be declared ------------------------------------------------


def _string_leaves(schema: dict[str, Any]) -> list[dict[str, Any]]:
    """Every schema node that accepts a string, following anyOf/allOf and $defs refs."""
    found: list[dict[str, Any]] = []
    if schema.get("type") == "string":
        found.append(schema)
    for branch in (*schema.get("anyOf", []), *schema.get("allOf", [])):
        found.extend(_string_leaves(branch))
    for value in schema.get("properties", {}).values():
        found.extend(_string_leaves(value))
    return found


@pytest.mark.parametrize("model", [VirusTotalResult, AbuseIPDBResult, LocalTIResult])
def test_every_string_in_a_result_is_an_enum_or_a_pattern(model: type) -> None:
    for leaf in _string_leaves(model.model_json_schema()):
        # A timestamp is parsed, not free text, so date-time is the one other allowed form.
        assert "enum" in leaf or "pattern" in leaf or leaf.get("format") == "date-time", leaf


def test_a_country_must_be_two_letters() -> None:
    with pytest.raises(ValidationError):
        AbuseIPDBResult(abuse_confidence=1, total_reports=0, country="Russia", is_tor=False)


def test_an_unexpected_field_is_refused() -> None:
    with pytest.raises(ValidationError):
        VirusTotalResult.model_validate(
            {
                "kind": "file",
                "found": True,
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "last_analysis_date": None,
                "tags": ["x"],
            }
        )


# --- local TI fixture ----------------------------------------------------------------------


def _write_fixture(path: Path, content: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(content), encoding="utf-8")
    return path


def test_a_local_ti_hit_is_found_whatever_the_case_of_the_indicator(tmp_path: Path) -> None:
    path = _write_fixture(
        tmp_path / "local_ti.json",
        {"EVIL.example.net": {"verdict": "malicious", "score": 90}},
    )
    result = LocalTI.load(path).lookup("evil.example.net")
    assert result == LocalTIResult(found=True, verdict="malicious", score=90)


def test_an_unknown_indicator_is_not_found(tmp_path: Path) -> None:
    path = _write_fixture(tmp_path / "local_ti.json", {})
    result = LocalTI.load(path).lookup("198.51.100.9")
    assert result == LocalTIResult(found=False, verdict=None, score=None)


def test_a_fixture_record_with_free_text_is_refused(tmp_path: Path) -> None:
    path = _write_fixture(
        tmp_path / "local_ti.json",
        {"evil.example.net": {"verdict": "malicious", "score": 90, "family": "Emotet"}},
    )
    with pytest.raises(IntelError, match="malformed"):
        LocalTI.load(path)


def test_a_missing_fixture_is_an_error_not_a_miss(tmp_path: Path) -> None:
    with pytest.raises(IntelError, match="missing"):
        LocalTI.load(tmp_path / "absent.json")


# --- the server-side format check ----------------------------------------------------------


@pytest.mark.parametrize("value", ["10.1.2.3", "203.0.113.7", "2001:db8::7"])
def test_a_well_formed_address_passes_the_format_check(value: str) -> None:
    assert checked_ioc(value, IP_KINDS) == value


@pytest.mark.parametrize("value", ["not an ip", "1.2.3.4; rm -rf", "1.2.3", ""])
def test_a_malformed_address_is_refused_by_the_format_check(value: str) -> None:
    with pytest.raises(ValueError, match="well-formed"):
        checked_ioc(value, IP_KINDS)
