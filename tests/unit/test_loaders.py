"""JSON, Apache and SSH loaders with byte spans (TASKS T1.2, T1.3, FR-ING-01..04). Test-first.

Malformed input is counted, never raised. Field names follow ARCHITECTURE §15. Every span that a
loader reports must round-trip: the raw bytes at the span are exactly the serialised field value.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from warden.ingest.loaders.apache_loader import load_apache
from warden.ingest.loaders.json_loader import load_json
from warden.ingest.loaders.ssh_loader import load_ssh
from warden.ingest.records import LoadResult, RawRecord
from warden.ingest.spans import json_form
from warden.paths import get_paths

FIXTURES = get_paths().root / "tests" / "fixtures"
JSON_FILE = FIXTURES / "json" / "sysmon_export.jsonl"
WEB_FILE = FIXTURES / "web" / "access.log"
SSH_FILE = FIXTURES / "ssh" / "auth.log"


def _field(record: RawRecord, path: str) -> str:
    return record.fields[path].value


def _serialised(record: RawRecord, value: str) -> bytes:
    return json_form(value) if record.source == "json" else value.encode("utf-8")


# ----------------------------------------------------------------------------------- JSON
def test_json_loads_valid_objects_and_counts_the_rest_as_malformed() -> None:
    result = load_json(JSON_FILE)
    assert len(result.records) == 2
    assert result.malformed == 3  # not JSON, no timestamp, and a top-level array
    assert result.skipped == 0


def test_json_flattens_nested_fields_into_dotted_paths() -> None:
    first = load_json(JSON_FILE).records[0]
    assert _field(first, "EventData.CommandLine") == "cmd.exe /c whoami"
    assert _field(first, "EventData.Image") == "C:\\Windows\\System32\\cmd.exe"
    assert first.host == "WS-FIN-07"
    assert first.event_code == "1"
    assert first.channel == "Microsoft-Windows-Sysmon/Operational"


def test_json_timestamp_is_timezone_aware_utc() -> None:
    first = load_json(JSON_FILE).records[0]
    assert first.ts == datetime(2026, 10, 3, 12, 0, 1, tzinfo=UTC)


def test_json_span_points_at_the_json_escaped_value() -> None:
    record = load_json(JSON_FILE).records[0]
    field = record.fields["EventData.Image"]
    assert field.span is not None
    start, end = field.span
    assert record.raw[start:end] == json_form(field.value)


# --------------------------------------------------------------------------------- Apache
def test_apache_loads_combined_lines_and_counts_bad_ones() -> None:
    result = load_apache(WEB_FILE)
    assert len(result.records) == 4
    assert result.malformed == 2  # the free-text line and the impossible day 32
    assert result.skipped == 0


def test_apache_uses_the_webserver_field_taxonomy() -> None:
    record = load_apache(WEB_FILE).records[1]
    assert _field(record, "c-ip") == "203.0.113.5"
    assert _field(record, "cs-method") == "GET"
    assert _field(record, "cs-uri-stem") == "/search"
    assert _field(record, "cs-uri-query") == "q=admin%27--&page=2"
    assert _field(record, "sc-status") == "200"
    assert _field(record, "cs-referer") == "https://example.test/"
    assert _field(record, "cs-user-agent") == "curl/8.4.0"


def test_apache_omits_fields_whose_logged_value_is_a_dash() -> None:
    first = load_apache(WEB_FILE).records[0]
    assert "cs-referer" not in first.fields
    assert "cs-uri-query" not in first.fields


def test_apache_timestamp_keeps_its_offset() -> None:
    first = load_apache(WEB_FILE).records[0]
    assert first.ts == datetime(2026, 10, 3, 12, 0, 1, tzinfo=UTC)


def test_apache_span_points_at_the_logged_value() -> None:
    record = load_apache(WEB_FILE).records[1]
    span = record.fields["cs-uri-query"].span
    assert span is not None
    assert record.raw[span[0] : span[1]].decode("utf-8") == "q=admin%27--&page=2"


# ------------------------------------------------------------------------------------ SSH
def test_ssh_counts_auth_malformed_and_unrelated_lines() -> None:
    result = load_ssh(SSH_FILE, year=2026)
    assert len(result.records) == 5
    assert result.malformed == 1  # "Oct 33": an impossible day on an auth message
    assert result.skipped == 2  # a kernel line and a PAM session line


def test_ssh_failed_login_for_an_unknown_user_is_invalid_user() -> None:
    record = load_ssh(SSH_FILE, year=2026).records[0]
    assert _field(record, "user") == "admin"
    assert _field(record, "src_ip") == "203.0.113.9"
    assert _field(record, "auth_result") == "invalid_user"
    assert _field(record, "auth_method") == "password"
    assert record.host == "web01"


def test_ssh_host_is_also_a_byte_anchored_field_not_only_the_record_attribute() -> None:
    # Regression: $alert.host never resolved for any auth_brute_force case because this field was
    # missing -- assign_handles (ARCHITECTURE §15) only reads record.fields, never record.host.
    record = load_ssh(SSH_FILE, year=2026).records[0]
    assert _field(record, "host") == record.host == "web01"
    span = record.fields["host"].span
    assert span is not None
    assert record.raw[span[0] : span[1]].decode("utf-8") == "web01"


def test_ssh_failed_login_for_a_known_user_is_failure() -> None:
    record = load_ssh(SSH_FILE, year=2026).records[1]
    assert _field(record, "user") == "root"
    assert _field(record, "auth_result") == "failure"


def test_ssh_accepted_login_is_success_with_its_method() -> None:
    record = load_ssh(SSH_FILE, year=2026).records[2]
    assert _field(record, "auth_result") == "success"
    assert _field(record, "auth_method") == "publickey"


def test_ssh_invalid_user_line_has_no_method_field() -> None:
    record = load_ssh(SSH_FILE, year=2026).records[3]
    assert _field(record, "auth_result") == "invalid_user"
    assert "auth_method" not in record.fields


def test_ssh_timestamp_uses_the_year_it_was_given() -> None:
    assert load_ssh(SSH_FILE, year=2026).records[0].ts == datetime(
        2026, 10, 3, 12, 0, 1, tzinfo=UTC
    )


# ------------------------------------------------------------------- spans, all sources
@pytest.mark.parametrize(
    "result",
    [
        load_json(JSON_FILE),
        load_apache(WEB_FILE),
        load_ssh(SSH_FILE, year=2026),
    ],
    ids=["json", "apache", "ssh"],
)
def test_every_reported_span_round_trips_and_most_fields_have_one(result: LoadResult) -> None:
    # Derived values (for example auth_result) are not copied from the raw bytes, so they have no
    # span by design. Coverage is measured over the values that do appear verbatim in the record.
    verbatim = [
        field
        for record in result.records
        for field in record.fields.values()
        if _serialised(record, field.value) in record.raw
    ]
    located = [field for field in verbatim if field.span is not None]
    assert len(located) >= 0.99 * len(verbatim)
    for record in result.records:
        for field in record.fields.values():
            if field.span is None:
                continue
            start, end = field.span
            expected = json_form(field.value) if record.source == "json" else field.value.encode()
            assert record.raw[start:end] == expected, field.path


def test_loaders_return_results_for_an_empty_file(tmp_path: Path) -> None:
    empty = tmp_path / "empty.log"
    empty.write_text("", encoding="utf-8")
    result = load_apache(empty)
    assert (result.records, result.malformed, result.skipped) == ([], 0, 0)
