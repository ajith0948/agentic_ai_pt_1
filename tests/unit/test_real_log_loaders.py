"""Loaders on real-log shapes: streaming, gzip, line numbers, session lines (TASKS V1.2)."""

from __future__ import annotations

import gzip
import time
import tracemalloc
from dataclasses import replace
from pathlib import Path

import pytest

from warden.ingest.loaders.apache_loader import iter_apache_batches, load_apache
from warden.ingest.loaders.ssh_loader import iter_ssh_batches, load_ssh
from warden.ingest.provenance import ProvenanceTagger, load_provenance
from warden.ingest.records import MAX_LINE_BYTES, RawRecord
from warden.paths import get_paths

ACCESS = (
    '203.0.113.5 - - [03/Oct/2026:12:00:01 +0000] "GET /a?q=1 HTTP/1.1" 200 12 "-" "curl/8.4.0"'
)
SSH_OK = "Oct  3 12:00:01 web01 sshd[2101]: Failed password for root from 203.0.113.9 port 1 ssh2"
SUDO = (
    "Oct  3 12:00:02 web01 sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; "
    "COMMAND=/bin/bash"
)
SU = (
    "Oct  3 12:00:03 web01 su[99]: pam_unix(su:session): session opened for user root "
    "by alice(uid=1000)"
)
CRON = (
    "Oct  3 12:00:04 web01 CRON[5]: pam_unix(cron:session): session opened for user www-data "
    "by (uid=0)"
)


def _write(path: Path, *lines: str) -> Path:
    data = ("\n".join(lines) + "\n").encode("utf-8")
    path.write_bytes(gzip.compress(data) if path.suffix == ".gz" else data)
    return path


def _values(record: RawRecord) -> dict[str, str]:
    return {name: field.value for name, field in record.fields.items()}


def _assert_spans(record: RawRecord) -> None:
    for field in record.fields.values():
        if field.span is not None:
            assert record.raw[field.span[0] : field.span[1]].decode() == field.value


@pytest.mark.parametrize(
    ("load", "good"),
    [(load_apache, ACCESS), (lambda p: load_ssh(p, year=2026), SSH_OK)],
    ids=["apache", "ssh"],
)
def test_a_bad_line_still_advances_the_line_number(tmp_path: Path, load, good: str) -> None:
    path = tmp_path / "x.log"
    path.write_bytes(good.encode() + b"\n\xff\xfe broken\n" + good.encode() + b"\r\n")
    result = load(path)
    assert result.line_numbers == [1, 3]
    assert [r.index for r in result.records] == [0, 2]
    assert result.malformed == 1
    assert result.records[1].raw == good.encode()


def test_a_lone_carriage_return_does_not_split_a_line(tmp_path: Path) -> None:
    path = tmp_path / "x.log"
    path.write_bytes(b"junk\r" + SSH_OK.encode() + b"\n" + SSH_OK.encode() + b"\n")
    assert load_ssh(path, year=2026).line_numbers == [2]


@pytest.mark.parametrize("name", ["x.log", "x.log.gz"])
def test_an_oversized_line_is_one_malformed_line(tmp_path: Path, name: str) -> None:
    path = _write(tmp_path / name, "a" * (MAX_LINE_BYTES * 3), ACCESS)
    result = load_apache(path)
    assert (result.malformed, result.line_numbers) == (1, [2])


@pytest.mark.parametrize(
    ("load", "good"),
    [(load_apache, ACCESS), (lambda p: load_ssh(p, year=2026), SUDO)],
    ids=["apache", "ssh"],
)
def test_gzip_copy_yields_equal_records(tmp_path: Path, load, good: str) -> None:
    plain = load(_write(tmp_path / "x.log", good, "nonsense", good))
    packed = load(_write(tmp_path / "x.log.gz", good, "nonsense", good))
    assert [replace(r, source_file="x.log") for r in packed.records] == plain.records
    assert packed.line_numbers == plain.line_numbers == [1, 3]
    assert (packed.malformed, packed.skipped) == (plain.malformed, plain.skipped)


@pytest.mark.parametrize("prefix", ["cloud.example.test:443 ", "[2001:db8::1]:80 "])
def test_vhost_prefix_parses_to_the_same_fields(tmp_path: Path, prefix: str) -> None:
    result = load_apache(_write(tmp_path / "x.log", ACCESS, prefix + ACCESS))
    plain, prefixed = result.records
    assert _values(prefixed) == _values(plain)
    _assert_spans(prefixed)


def test_an_ipv6_client_is_not_mistaken_for_a_vhost(tmp_path: Path) -> None:
    line = ACCESS.replace("203.0.113.5", "::1")
    record = load_apache(_write(tmp_path / "x.log", line)).records[0]
    assert record.fields["c-ip"].value == "::1"


def test_a_request_timeout_line_has_no_request_fields(tmp_path: Path) -> None:
    line = '203.0.113.5 - - [03/Oct/2026:12:00:01 +0000] "-" 408 0 "-" "-"'
    result = load_apache(_write(tmp_path / "x.log", line))
    assert result.malformed == 0
    assert _values(result.records[0]) == {"c-ip": "203.0.113.5", "sc-status": "408"}


def test_host_overrides_the_record_host(tmp_path: Path) -> None:
    web = _write(tmp_path / "a.log", ACCESS)
    ssh = _write(tmp_path / "s.log", SSH_OK)
    assert next(iter_apache_batches(web, host="w1")).records[0].host == "w1"
    assert next(iter_ssh_batches(ssh, year=2026, host="h1")).records[0].host == "h1"


def test_batches_are_bounded_and_keep_every_count(tmp_path: Path) -> None:
    path = _write(tmp_path / "x.log", ACCESS, "bad", ACCESS, ACCESS, "bad")
    batches = list(iter_apache_batches(path, batch_size=2))
    assert all(len(b.records) <= 2 for b in batches)
    assert [n for b in batches for n in b.line_numbers] == [1, 3, 4]
    assert sum(b.malformed for b in batches) == 2
    with pytest.raises(ValueError, match="batch_size"):
        next(iter_apache_batches(path, batch_size=0))


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (
            SUDO,
            {
                "session_kind": "sudo",
                "session_action": "command",
                "actor_user": "alice",
                "target_user": "root",
                "sudo_command": "/bin/bash",
            },
        ),
        (
            SU,
            {
                "session_kind": "su",
                "session_action": "opened",
                "actor_user": "alice",
                "target_user": "root",
            },
        ),
        (
            CRON,
            {
                "session_kind": "cron",
                "session_action": "opened",
                "actor_user": "root",  # uid=0 with no name
                "target_user": "www-data",
            },
        ),
        (
            "Oct  3 12:00:05 web01 CRON[5]: pam_unix(cron:session): session closed for user root",
            {"session_kind": "cron", "session_action": "closed", "target_user": "root"},
        ),
        (
            "Oct  3 12:00:05 web01 systemd: pam_unix(systemd-user:session): session opened "
            "for user ait by (uid=0)",
            {
                "session_kind": "systemd",
                "session_action": "opened",
                "actor_user": "root",
                "target_user": "ait",
            },
        ),
        (
            "Oct  3 12:00:05 web01 systemd-logind[5]: New session 376 of user ait.",
            {"session_kind": "logind", "session_action": "opened", "target_user": "ait"},
        ),
        (
            "Oct  3 12:00:05 web01 systemd-logind[5]: Removed session 376.",
            {"session_kind": "logind", "session_action": "closed"},
        ),
        (
            "Oct  3 12:00:05 web01 sudo:      ait : unable to resolve host web01",
            {"session_kind": "sudo", "session_action": "error", "actor_user": "ait"},
        ),
        (
            "Oct  3 12:00:05 web01 sudo:      ait : problem with defaults entries ; TTY=pts/0 ; "
            "PWD=/home/ait ; USER=root ;",
            {
                "session_kind": "sudo",
                "session_action": "error",
                "actor_user": "ait",
                "target_user": "root",
            },
        ),
        (
            "Oct  3 12:00:05 web01 sudo:      bob : 3 incorrect password attempts ; TTY=pts/0 ; "
            "PWD=/home/bob ; USER=root ; COMMAND=/bin/su",
            {
                "session_kind": "sudo",
                "session_action": "denied",
                "actor_user": "bob",
                "target_user": "root",
                "sudo_command": "/bin/su",
            },
        ),
        (
            "Oct  3 12:00:05 web01 useradd[4]: add 'ait' to shadow group 'netdev'",
            {"session_kind": "account", "session_action": "group_add", "target_user": "ait"},
        ),
        (
            "Oct  3 12:00:05 web01 sshd[7]: Did not receive identification string from "
            "203.0.113.9 port 4",
            {
                "session_kind": "sshd",
                "session_action": "no_identification",
                "src_ip": "203.0.113.9",
            },
        ),
        (
            "Oct  3 12:00:05 web01 auth: pam_unix(dovecot:auth): authentication failure; "
            "logname= uid=0 euid=0 tty=dovecot ruser=sam rhost=203.0.113.9  user=sam",
            {
                "session_kind": "dovecot",
                "session_action": "auth_failure",  # no auth_result: this is not an SSH login
                "user": "sam",
                "src_ip": "203.0.113.9",
            },
        ),
    ],
    ids=[
        "sudo", "su", "cron", "closed", "systemd", "logind-new", "logind-removed",
        "sudo-resolve", "sudo-defaults", "sudo-denied", "group-add", "sshd-no-id",
        "dovecot",
    ],
)  # fmt: skip
def test_auth_line_forms(tmp_path: Path, line: str, expected: dict[str, str]) -> None:
    result = load_ssh(_write(tmp_path / "auth.log", line), year=2026)
    assert (result.malformed, result.skipped) == (0, 0)
    (record,) = result.records
    values = _values(record)
    assert values.pop("host") == "web01"
    assert values == expected
    _assert_spans(record)


def test_a_dovecot_username_cannot_forge_the_source_address(tmp_path: Path) -> None:
    name = "x rhost=198.51.100.1  user=y"
    line = (
        "Oct  3 12:00:05 web01 auth: pam_unix(dovecot:auth): authentication failure; "
        f"logname= uid=0 euid=0 tty=dovecot ruser={name} rhost=203.0.113.9  user={name}"
    )
    result = load_ssh(_write(tmp_path / "auth.log", line), year=2026)
    assert (result.records, result.malformed) == ([], 1)


def test_a_sudo_working_directory_cannot_forge_a_denial(tmp_path: Path) -> None:
    line = (
        "Oct  3 12:00:05 web01 sudo:  bob : TTY=pts/0 ; PWD=/tmp/NOT allowed ; TTY=x ; "
        "USER=root ; COMMAND=/bin/id"
    )
    (record,) = load_ssh(_write(tmp_path / "auth.log", line), year=2026).records
    assert _values(record)["session_action"] == "command"


def test_a_hostile_sudo_line_parses_in_linear_time(tmp_path: Path) -> None:
    """Repeated denial words once took over a second for one line. The bound is generous."""
    line = f"Oct  3 12:00:05 web01 sudo: bob : {'not allowed ' * 5000}; USER=root ; COMMAND=/bin/x"
    path = _write(tmp_path / "auth.log", line)
    start = time.perf_counter()
    load_ssh(path, year=2026)
    assert time.perf_counter() - start < 0.3


def test_unknown_programs_and_messages_are_skipped(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "auth.log",
        "Oct  3 12:00:05 web01 kernel: pam_unix(su:session): session opened for user a by (uid=0)",
        "Oct  3 12:00:05 web01 sudo: something else entirely",
    )
    result = load_ssh(path, year=2026)
    assert (result.records, result.skipped, result.malformed) == ([], 2, 0)


def test_new_fields_have_the_expected_tiers(tmp_path: Path) -> None:
    tagger = ProvenanceTagger(
        load_provenance(get_paths().root / "config" / "field_provenance.yaml")
    )
    record = load_ssh(_write(tmp_path / "auth.log", SUDO), year=2026).records[0]
    expected = {
        "session_kind": 0,
        "session_action": 0,
        "actor_user": 1,
        "target_user": 1,
        "user": 2,
        "sudo_command": 2,
    }
    assert {name: int(tagger.tier_for(record, name)) for name in expected} == expected


def test_streaming_a_50_mb_log_keeps_memory_flat(tmp_path: Path) -> None:
    line = ACCESS.replace("curl/8.4.0", "a" * 1000).encode() + b"\n"
    path = tmp_path / "big.log"
    count = 50 * 1024 * 1024 // len(line) + 1
    with path.open("wb") as handle:
        for _ in range(count):
            handle.write(line)
    tracemalloc.start()
    try:
        seen = sum(len(batch.records) for batch in iter_apache_batches(path))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert seen == count
    assert peak < 64 * 1024 * 1024


# ----- oddities of the web server logs (BENCH_V2_DATA_FINDINGS section 3, TASKS V1.7)

HEAD = "203.0.113.5 - - [03/Oct/2025:12:00:01 +0000] "


@pytest.mark.parametrize(
    ("tail", "expected"),
    [
        (
            r'''"GET /a\"b HTTP/1.1" 404 5 "-" "x"''',
            {"cs-method": "GET", "cs-uri-stem": r"/a\"b", "cs-user-agent": "x"},
        ),
        (
            r'''"GET /s?q=\"a b\" HTTP/1.1" 404 5 "-" "x"''',
            {"cs-method": "GET", "cs-uri-stem": "/s", "cs-uri-query": r"q=\"a b\""},
        ),
        (
            r'''"GET /a HTTP/1.1" 404 5 "http://r/\"q" "Mozilla \"x\" \\"''',
            {"cs-referer": r"http://r/\"q", "cs-user-agent": r"Mozilla \"x\" \\"},
        ),
        ('"PRI * HTTP/2" 400 0 "-" "-"', {"cs-method": "PRI", "cs-uri-stem": "*"}),
        ('"GET /h HTTP/2" 200 5 "-" "x"', {"cs-method": "GET", "cs-uri-stem": "/h"}),
    ],
    ids=["quote-uri", "quote-space", "quote-headers", "http2-preface", "http2"],
)
def test_access_line_oddities(tmp_path: Path, tail: str, expected: dict[str, str]) -> None:
    result = load_apache(_write(tmp_path / "x.log", HEAD + tail))
    assert result.malformed == 0
    (record,) = result.records
    values = _values(record)
    assert {name: values[name] for name in expected} == expected
    assert values["c-ip"] == "203.0.113.5"
    _assert_spans(record)


def test_an_escaped_quote_cannot_forge_the_status(tmp_path: Path) -> None:
    tail = r'''"GET /a HTTP\" 200 1 \"-\" \"y" 404 5 "-" "x"'''
    (record,) = load_apache(_write(tmp_path / "x.log", HEAD + tail)).records
    assert record.fields["sc-status"].value == "404"


def test_a_line_of_nul_bytes_is_malformed(tmp_path: Path) -> None:
    result = load_apache(_write(tmp_path / "x.log", "\x00" * 4096, ACCESS))
    assert (result.malformed, result.line_numbers) == (1, [2])


@pytest.mark.parametrize("name", ["name.1", "name.2025_04_19", "name.2025_04_19.01", "name.2.gz"])
def test_rotated_names_are_read(tmp_path: Path, name: str) -> None:
    result = load_apache(_write(tmp_path / name, ACCESS))
    assert (len(result.records), result.malformed) == (1, 0)


@pytest.mark.parametrize(
    "line",
    [
        "a" * 60_000,
        "a:1 " * 15_000,
        "[" * 60_000,
        HEAD + '"' + "\\" * 60_000,
        HEAD + '"' + '\\"' * 30_000,
        HEAD + '"GET ' + "a " * 30_000,
        HEAD + '"GET / HTTP/1.1" 200 1 "' + '\\"' * 30_000,
        HEAD + '"GET / HTTP/1.1" 200 1 "-" "' + "a\\a" * 20_000,
    ],
    ids=["run", "vhost", "brackets", "backslashes", "quotes", "spaces", "referer", "agent"],
)
def test_a_hostile_access_line_parses_quickly(tmp_path: Path, line: str) -> None:
    path = _write(tmp_path / "x.log", line)
    start = time.perf_counter()
    result = load_apache(path)
    assert time.perf_counter() - start < 1.0
    assert (result.records, result.malformed) == ([], 1)
