"""The readers of the sealed recordings, on made-up files of the published form (§17.14)."""

from __future__ import annotations

import gzip
import io
import json
import sqlite3
import tarfile
from collections.abc import Sequence
from pathlib import Path

import pytest

from warden.eval import host_sealed as sealed
from warden.eval import new_data


@pytest.fixture
def raw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(new_data, "raw_root", lambda: tmp_path / "raw")
    monkeypatch.setattr(sealed, "folder", lambda: tmp_path / "out")
    return tmp_path / "raw"


def _start(host: str, process: int, hour: int) -> str:
    data = {
        "ProcessId": process,
        "Image": "C:\\Windows\\System32\\tasklist.exe",
        "OriginalFileName": "tasklist.exe",
        "CommandLine": "tasklist /v",
        "ParentImage": "C:\\Windows\\System32\\cmd.exe",
    }
    return sealed.event_xml(sealed._SYSMON, 1, f"2022-07-19T{hour:02d}:00:00Z", host, data)


def _atlasv2(raw: Path, files: Sequence[tuple[str, str]]) -> None:
    labels = raw / "sealed4_atlasv2" / "labels"
    labels.mkdir(parents=True)
    head = "attack, process_name, process_id, process_uuid, label\n"
    (labels / "h1-m1.labels").write_text(f"{head}m1, c:\\a b.exe, 42.0, u, attack\n")
    with tarfile.open(raw / "sealed4_atlasv2" / "atlasv2.tar.gz", "w:gz") as archive:
        for name, event in files:
            content = f"<Events>{event}</Events>".encode("utf-16")
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))


def test_atlasv2_labels_come_from_the_process_and_the_attack_day(raw: Path) -> None:
    _atlasv2(
        raw,
        [
            ("atlasv2/data/attack/h1/sysmon/sysmon-m1.xml", _start("pc1", 42, 1)),
            ("atlasv2/data/attack/h1/sysmon/m1-more.xml", _start("pc1", 7, 5)),
            ("atlasv2/data/benign/h1/sysmon/day.xml", _start("pc1", 42, 9)),
            ("atlasv2/data/benign/h1/other/day.xml", _start("pc1", 42, 14)),
        ],
    )
    found = sorted((row.recording, row.label) for row in sealed._atlasv2())
    assert found == [("h1/m1", "attack"), ("h1/m1", "benign"), ("h1/work", "benign")]


def test_an_attack_file_without_labels_stops_the_reading(raw: Path) -> None:
    _atlasv2(raw, [("atlasv2/data/attack/h2/sysmon/m1.xml", _start("pc2", 42, 1))])
    with pytest.raises(sealed.SealedError, match="without labels"):
        sealed._atlasv2()


def test_the_students_messages_become_events(raw: Path) -> None:
    folder = raw / "sealed4_comiset"
    folder.mkdir(parents=True)
    message = (
        "Process Create:\nImage: C:\\Windows\\System32\\tasklist.exe\n"
        "OriginalFileName: tasklist.exe\nCommandLine: tasklist /v"
    )
    row = {
        "event_original_message": message,
        "@timestamp": "2023-01-01T00:00:00.000Z",
        "event_id": 1,
        "host_name": "pc1",
    }
    with gzip.open(folder / "real_first_part.jsonl.gz", "wt", encoding="utf-8") as out:
        out.write("[\n" + json.dumps({"_source": row}) + ",\n{broken\n")
    [alert] = sealed._comiset()
    assert (alert.label, alert.part) == ("benign", "comiset")


def test_server_lines_keep_their_labels_and_never_mix(raw: Path) -> None:
    folder = raw / "sealed4_secgym"
    folder.mkdir(parents=True)
    for part, attack in (("benign_v4", 0), ("campaigns_v2", 1)):
        rows = [
            ("2025-03-04T06:00:00", "auth_log", "Mar  4 06:00:00 s sudo[1]:  ann : TTY=pts/0 ; "
             "PWD=/ ; USER=root ; COMMAND=/usr/bin/apt\nupdate"),
            ("2024-03-04T06:00:00", "auth_log", "Mar  4 06:00:00 s sudo[1]:  ann : TTY=pts/0 ; "
             "PWD=/ ; USER=root ; COMMAND=/usr/bin/apt"),
            ("2025-03-04T06:00:00", "syslog", "Mar  4 06:00:00 s x: y"),
        ]  # fmt: skip
        db = sqlite3.connect(folder / f"{part}.db")
        db.execute(
            "CREATE TABLE events(timestamp TEXT, source TEXT, raw_line TEXT,"
            " is_malicious INTEGER, campaign_id TEXT)"
        )
        db.executemany(
            "INSERT INTO events VALUES (?, ?, ?, ?, ?)",
            [(*row, attack, "c1" if attack else None) for row in rows],
        )
        db.commit()
        db.close()
    found = sorted((r.label, r.recording, r.alert.first_seen.year) for r in sealed._secgym())
    assert found == [
        ("attack", "c1", 2024),
        ("attack", "c1", 2025),
        ("benign", "2024-03", 2024),
        ("benign", "2025-03", 2025),
    ]


def test_what_is_not_downloaded_is_named(raw: Path) -> None:
    assert "sealed4_atlasv2/atlasv2.tar.gz" in sealed.missing()
