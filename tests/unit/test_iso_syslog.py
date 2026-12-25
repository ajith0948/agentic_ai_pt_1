"""``auth.log`` as newer Linux systems write it: ISO timestamps and ``sshd-session``."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from warden.ingest.loaders.ssh_loader import load_ssh

FAILED = "Failed password for invalid user bob from 203.0.113.9 port 4242 ssh2"


@pytest.mark.parametrize(
    ("stamp", "expected"),
    [
        ("2026-03-04T05:06:07.123456+02:00", datetime(2026, 3, 4, 3, 6, 7, 123456, tzinfo=UTC)),
        ("2026-03-04T05:06:07+00:00", datetime(2026, 3, 4, 5, 6, 7, tzinfo=UTC)),
        ("2026-03-04T05:06:07Z", datetime(2026, 3, 4, 5, 6, 7, tzinfo=UTC)),
    ],
)
def test_an_iso_line_is_read_and_its_own_year_counts(
    tmp_path: Path, stamp: str, expected: datetime
) -> None:
    path = tmp_path / "auth.log"
    path.write_text(f"{stamp} web sshd[12]: {FAILED}\n", encoding="utf-8")
    [record] = load_ssh(path, year=1999).records
    assert record.ts == expected
    assert record.host == "web"
    assert record.fields["src_ip"].value == "203.0.113.9"
    assert record.fields["auth_result"].value == "invalid_user"


@pytest.mark.parametrize("program", ["sshd-session[7]", "sshd[7]"])
def test_the_new_name_of_the_ssh_server(tmp_path: Path, program: str) -> None:
    path = tmp_path / "auth.log"
    path.write_text(
        f"Mar  4 05:06:07 web {program}: Accepted publickey for ann from 203.0.113.9 port 1 ssh2\n",
        encoding="utf-8",
    )
    [record] = load_ssh(path, year=2026).records
    assert record.fields["auth_result"].value == "success"


def test_an_impossible_iso_date_is_malformed(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"
    path.write_text(f"2026-13-04T05:06:07Z web sshd[12]: {FAILED}\n", encoding="utf-8")
    result = load_ssh(path, year=2026)
    assert result.records == []
    assert result.malformed == 1
