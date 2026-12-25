"""EVTX record parsing (TASKS T1.2, FR-ING-01, 🛡). Test-first.

These tests use hand-written record XML in the shape Windows writes. The real sample is tested once
the dataset download lands (T1.1), so a missing sample never hides a parser bug here.
"""

from __future__ import annotations

from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path

import pytest

from warden.ingest.loaders.evtx_loader import (
    CHUNK_RECORDS,
    EvtxStats,
    iter_evtx_batches,
    load_evtx,
    record_from_xml,
    select_chunks,
)
from warden.ingest.records import LoadResult, RawField, merge_batches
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
    record = record_from_xml(0, SYSMON_EVENT_1, "fixture.evtx")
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
    record = record_from_xml(0, SYSMON_EVENT_1, "fixture.evtx")
    assert record.ts == datetime(2026, 10, 3, 12, 0, 1, 123456, tzinfo=UTC)


def test_a_field_span_points_at_its_value_in_the_raw_record() -> None:
    record = record_from_xml(0, SYSMON_EVENT_1, "fixture.evtx")
    span = record.fields["EventData.CommandLine"].span
    assert span is not None
    start, end = span
    assert record.raw[start:end] == b"cmd.exe /c whoami"


def test_a_record_that_declares_a_dtd_is_refused() -> None:
    # Entity declarations are how XML bombs and external-entity reads are built. Windows never
    # writes a DTD, so the loader refuses one before the XML parser sees it.
    hostile = f'<!DOCTYPE Event [<!ENTITY boom "x">]>{SYSMON_EVENT_1}'
    with pytest.raises(ValueError, match="DTD"):
        record_from_xml(0, hostile, "fixture.evtx")


def test_a_record_without_a_system_element_is_refused() -> None:
    with pytest.raises(ValueError, match="System"):
        record_from_xml(0, f"<Event {NS}></Event>", "fixture.evtx")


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


# --- chunked parsing and the record cap (TASKS V1.6) ---

HEADER, CHUNK = 4096, 65536
PANACHE = "PanacheSysmon_vs_AtomicRedTeam01.evtx"  # 15 chunks, 565 records

needs_samples = pytest.mark.skipif(
    not (SAMPLES / "Command and Control" / "DE_sysmon-3-rdp-tun.evtx").exists(),
    reason="run `uv run warden data download --minimal` to fetch the EVTX samples",
)


def _sample(name: str = PANACHE) -> Path:
    return next(SAMPLES.rglob(name))


def _repeated(tmp_path: Path, times: int) -> Path:
    """A multi-chunk file: chunks are self-contained, so repeating them gives a valid log."""
    data = _sample().read_bytes()
    count = int.from_bytes(data[0x2A:0x2C], "little")
    header = bytearray(data[:HEADER])
    header[0x2A:0x2C] = (count * times).to_bytes(2, "little")
    path = tmp_path / "repeated.evtx"
    path.write_bytes(bytes(header) + data[HEADER : HEADER + count * CHUNK] * times)
    return path


def test_small_files_are_read_whole() -> None:
    assert select_chunks(7, None) == list(range(7))
    assert select_chunks(7, 100_000) == list(range(7))
    need = 100_000 // CHUNK_RECORDS
    assert select_chunks(need, 100_000) == list(range(need))
    assert select_chunks(0, 100_000) == []


@pytest.mark.parametrize("count", [2001, 2010, 37_123])
def test_a_big_file_gives_ten_even_blocks_from_first_to_last_chunk(count: int) -> None:
    chosen = select_chunks(count, 100_000)
    block = 100_000 // CHUNK_RECORDS // 10
    assert len(chosen) == len(set(chosen)) == 10 * block
    assert chosen == sorted(chosen)
    blocks = [chosen[i : i + block] for i in range(0, len(chosen), block)]
    assert all(b == list(range(b[0], b[0] + block)) for b in blocks)
    assert (chosen[0], chosen[-1]) == (0, count - 1)
    starts = [b[0] for b in blocks]
    gaps = [b - a for a, b in pairwise(starts)]
    assert max(gaps) - min(gaps) <= 1


@needs_samples
@pytest.mark.parametrize("workers", [1, 4])
@pytest.mark.parametrize("name", [PANACHE, "DE_sysmon-3-rdp-tun.evtx", "rundll32_cmd_schtask.evtx"])
def test_batches_are_identical_to_load_evtx(name: str, workers: int) -> None:
    whole = load_evtx(_sample(name))
    merged = merge_batches(iter_evtx_batches(_sample(name), workers=workers))
    # RawRecord equality covers index, raw bytes, fields and their spans.
    assert merged.records == whole.records
    assert merged.malformed == whole.malformed


@needs_samples
def test_many_chunks_come_back_in_file_order(tmp_path: Path) -> None:
    path = _repeated(tmp_path, 4)
    stats = EvtxStats()
    merged = merge_batches(iter_evtx_batches(path, workers=3, stats=stats))
    assert merged.records == load_evtx(path).records
    assert [r.index for r in merged.records] == list(range(4 * 565))
    assert (stats.chunks_total, stats.chunks_taken) == (60, 60)
    assert (stats.records_total, stats.records_taken) == (2260, 2260)


@needs_samples
@pytest.mark.parametrize("workers", [1, 3])
def test_a_capped_file_keeps_the_true_index_of_every_record(tmp_path: Path, workers: int) -> None:
    path = _repeated(tmp_path, 4)  # 60 chunks
    cap = 20 * CHUNK_RECORDS  # 20 chunks: ten blocks of two
    whole = {r.index: r for r in load_evtx(path).records}
    stats = EvtxStats()
    merged = merge_batches(iter_evtx_batches(path, max_records=cap, workers=workers, stats=stats))
    assert all(r == whole[r.index] for r in merged.records)
    assert (stats.chunks_total, stats.chunks_taken) == (60, 20)
    assert stats.records_total == 2260
    assert stats.records_taken == len(merged.records) < 2260
    assert merged.records[0].index == 0
    assert merged.records[-1].index == 2259


@needs_samples
@pytest.mark.parametrize("workers", [1, 2])
@pytest.mark.parametrize("damage", ["magic", "body"])
def test_a_corrupt_chunk_counts_as_malformed_and_does_not_end_the_file(
    tmp_path: Path, damage: str, workers: int
) -> None:
    data = bytearray(_sample().read_bytes())
    second = HEADER + CHUNK
    if damage == "magic":
        data[second : second + CHUNK] = b"\xff" * CHUNK
    else:
        data[second + 0x200 : second + CHUNK] = b"\xff" * (CHUNK - 0x200)
    path = tmp_path / "corrupt.evtx"
    path.write_bytes(bytes(data))
    batches: list[LoadResult] = list(iter_evtx_batches(path, workers=workers))
    merged = merge_batches(batches)
    assert merged.malformed >= 1
    assert len(merged.records) == 565 - 43  # every record outside the damaged chunk
