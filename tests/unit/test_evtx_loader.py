"""EVTX record parsing (TASKS T1.2, FR-ING-01, 🛡). Test-first.

These tests use hand-written record XML in the shape Windows writes. The real sample is tested once
the dataset download lands (T1.1), so a missing sample never hides a parser bug here.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from warden.ingest.loaders.evtx_loader import _record, load_evtx
from warden.ingest.records import RawField
from warden.ingest.spans import xml_form
from warden.paths import get_paths

SAMPLES = get_paths().raw / "evtx-attack-samples"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'
SYSMON_EVENT_1 = (
    f"<Event {NS}>"
    f"<System><EventID>1</EventID><Channel>{SYSMON}</Channel>"
    "<EventRecordID>42</EventRecordID><Computer>WS-FIN-07</Computer>"
    '<TimeCreated SystemTime="2026-10-03T12:00:01.1234567Z"/></System>'
    '<EventData><Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>'
    '<Data Name="CommandLine">cmd.exe /c whoami</Data></EventData>'
    "</Event>"
)


def test_system_fields_and_named_event_data_are_extracted() -> None:
    record = _record(0, SYSMON_EVENT_1, "fixture.evtx")
    assert record.host == "WS-FIN-07"
    assert record.event_code == "1"
    assert record.channel == SYSMON
    assert set(record.fields) == {
        "EventID",
        "Channel",
        "Computer",
        "EventData.Image",
        "EventData.CommandLine",
    }


def test_timestamp_keeps_microseconds_and_is_utc() -> None:
    record = _record(0, SYSMON_EVENT_1, "fixture.evtx")
    assert record.ts == datetime(2026, 10, 3, 12, 0, 1, 123456, tzinfo=UTC)


def test_a_field_span_points_at_its_value_in_the_raw_record() -> None:
    record = _record(0, SYSMON_EVENT_1, "fixture.evtx")
    span = record.fields["EventData.CommandLine"].span
    assert span is not None
    start, end = span
    assert record.raw[start:end] == b"cmd.exe /c whoami"


def test_a_record_that_declares_a_dtd_is_refused() -> None:
    # Entity declarations are how XML bombs and external-entity reads are built. Windows never
    # writes a DTD, so the loader refuses one before the XML parser sees it.
    hostile = f'<!DOCTYPE Event [<!ENTITY boom "x">]>{SYSMON_EVENT_1}'
    with pytest.raises(ValueError, match="DTD"):
        _record(0, hostile, "fixture.evtx")


def test_a_record_without_a_system_element_is_refused() -> None:
    with pytest.raises(ValueError, match="System"):
        _record(0, f"<Event {NS}></Event>", "fixture.evtx")


@pytest.mark.skipif(
    not (SAMPLES / "Command and Control" / "DE_sysmon-3-rdp-tun.evtx").exists(),
    reason="run `uv run warden data download --minimal` to fetch the EVTX samples",
)
@pytest.mark.skipif(
    not (SAMPLES / "Command and Control" / "DE_sysmon-3-rdp-tun.evtx").exists(),
    reason="run `uv run warden data download --minimal` to fetch the EVTX samples",
)
def test_real_sample_spans_round_trip_for_at_least_99_percent_of_verbatim_fields() -> None:
    # TASKS T1.2 done-when: a span must decode to its serialised value, for >= 99% of fields.
    names = (
        "DE_sysmon-3-rdp-tun.evtx",
        "rundll32_cmd_schtask.evtx",
        "PanacheSysmon_vs_AtomicRedTeam01.evtx",
    )
    verbatim: list[tuple[bytes, RawField]] = []
    for name in names:
        for record in load_evtx(next(SAMPLES.rglob(name))).records:
            for field in record.fields.values():
                if xml_form(field.value) in record.raw:
                    verbatim.append((record.raw, field))
    located = [(raw, field) for raw, field in verbatim if field.span is not None]
    assert len(located) >= 0.99 * len(verbatim)
    for raw, field in located:
        assert field.span is not None
        start, end = field.span
        assert raw[start:end] == xml_form(field.value), field.path


def test_the_downloaded_samples_parse_with_no_malformed_records() -> None:
    # Real Sysmon exports from the pinned EVTX-ATTACK-SAMPLES commit (TASKS T1.1 minimal slice).
    expected = {
        "DE_sysmon-3-rdp-tun.evtx": 73,
        "rundll32_cmd_schtask.evtx": 50,
        "PanacheSysmon_vs_AtomicRedTeam01.evtx": 565,
    }
    for name, records in expected.items():
        path = next(SAMPLES.rglob(name))
        result = load_evtx(path)
        assert result.malformed == 0, name
        assert len(result.records) == records, name
