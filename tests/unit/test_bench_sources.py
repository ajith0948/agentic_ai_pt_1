"""Pinned sources, verification and safe extraction (TASKS V1.1, FR-BEN-02/03)."""

from __future__ import annotations

import hashlib
import io
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from warden.cli import app
from warden.eval.bench_v2.sources import (
    SourceError,
    extract_members,
    list_members,
    load_bench_config,
    match_glob,
    verify_archive,
)
from warden.models.bench_v2 import ArchiveSource, MemberRule
from warden.paths import get_paths, reset_caches

KINDS = ["zip", "tgz"]


def _make_zip(path: Path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            info = zipfile.ZipInfo("placeholder")
            info.filename = name  # set afterwards so Windows does not rewrite a backslash
            archive.writestr(info, data)


def _make_tgz(path: Path, members: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


def _source(raw: Path, kind: str, members: dict[str, bytes], *globs: str) -> ArchiveSource:
    local = f"x/a.{kind}"
    path = raw / local
    path.parent.mkdir(parents=True, exist_ok=True)
    (_make_zip if kind == "zip" else _make_tgz)(path, members)
    return _pin(raw, local, *globs)


def _pin(raw: Path, local: str, *globs: str) -> ArchiveSource:
    data = (raw / local).read_bytes()
    return ArchiveSource(
        name="synthetic",
        suite="ait_rm",
        url="https://example.invalid/a",
        local=local,
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        licence="test",
        role="mixed",
        members=[MemberRule(glob=glob, loader="apache") for glob in globs or ("**/*.log",)],
    )


def _files(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


@pytest.mark.parametrize("kind", KINDS)
def test_verify_accepts_the_pinned_file_and_rejects_changes(tmp_path: Path, kind: str) -> None:
    src = _source(tmp_path, kind, {"a.log": b"hello"})
    verify_archive(src, tmp_path)
    path = tmp_path / src.local
    original = path.read_bytes()

    path.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    with pytest.raises(SourceError, match="sha256"):
        verify_archive(src, tmp_path)

    path.write_bytes(original + b"\0")
    with pytest.raises(SourceError, match="size"):
        verify_archive(src, tmp_path)

    path.unlink()
    with pytest.raises(SourceError, match="missing"):
        verify_archive(src, tmp_path)


@pytest.mark.parametrize("kind", KINDS)
def test_extract_writes_only_matching_members(tmp_path: Path, kind: str) -> None:
    members = {
        "gather/web/logs/apache2/x-access.log.1": b"one",
        "gather/web/logs/auth.log": b"two",
        "gather/web/configs/apache2/x-access.log": b"no",
        "gather/web/logs/apache2/x-error.log": b"no",
        "dataset.yaml": b"start: 1",
    }
    src = _source(
        tmp_path,
        kind,
        members,
        "gather/*/logs/apache2/*access.log*",
        "gather/*/logs/auth.log*",
        "dataset.yaml",
    )
    dest = tmp_path / "out"

    written = extract_members(src, tmp_path, dest)

    expected = [
        "dataset.yaml",
        "gather/web/logs/apache2/x-access.log.1",
        "gather/web/logs/auth.log",
    ]
    assert _files(dest) == expected
    assert sorted(p.relative_to(dest.resolve()).as_posix() for p in written) == expected
    assert (dest / "gather/web/logs/auth.log").read_bytes() == b"two"
    assert sorted(list_members(src, tmp_path)) == sorted(members)
    assert extract_members(src, tmp_path, dest) == written  # re-running overwrites


UNSAFE = [
    "../evil.log",
    "a/../../evil.log",
    "/abs/evil.log",
    "C:/evil.log",
    "C:evil.log",
    "a\\..\\..\\evil.log",
    "..\\evil.log",
    "a/.. /evil.log",
    "a/b.log:stream",
    "a/CON.log",
]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("name", UNSAFE)
def test_an_unsafe_member_fails_before_anything_is_written(
    tmp_path: Path, kind: str, name: str
) -> None:
    src = _source(tmp_path, kind, {"good.log": b"ok", name: b"bad"})
    dest = tmp_path / "out"

    with pytest.raises(SourceError, match="unsafe"):
        extract_members(src, tmp_path, dest)
    with pytest.raises(SourceError, match="unsafe"):
        list_members(src, tmp_path)

    assert not dest.exists()


@pytest.mark.parametrize("linktype", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE])
def test_a_tar_link_or_special_member_is_refused(tmp_path: Path, linktype: bytes) -> None:
    local = "a.tgz"
    with tarfile.open(tmp_path / local, "w:gz") as archive:
        good = tarfile.TarInfo("good.log")
        good.size = 2
        archive.addfile(good, io.BytesIO(b"ok"))
        link = tarfile.TarInfo("link.txt")  # not matched by the glob: still refused
        link.type = linktype
        link.linkname = "../../outside"
        archive.addfile(link)

    with pytest.raises(SourceError, match="link or special"):
        extract_members(_pin(tmp_path, local), tmp_path, tmp_path / "out")

    assert not (tmp_path / "out").exists()


def test_a_zip_symlink_is_refused(tmp_path: Path) -> None:
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as archive:
        archive.writestr("good.log", b"ok")
        link = zipfile.ZipInfo("link.log")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(link, "../../outside")

    with pytest.raises(SourceError, match="link or special"):
        extract_members(_pin(tmp_path, "a.zip"), tmp_path, tmp_path / "out")

    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("kind", KINDS)
def test_names_that_collide_on_windows_are_refused(tmp_path: Path, kind: str) -> None:
    src = _source(tmp_path, kind, {"a.log": b"1", "A.log": b"2"})

    with pytest.raises(SourceError, match="collide"):
        extract_members(src, tmp_path, tmp_path / "out")

    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("kind", KINDS)
def test_a_glob_that_matches_nothing_fails_closed(tmp_path: Path, kind: str) -> None:
    src = _source(tmp_path, kind, {"a.log": b"1"}, "*.log", "missing/*.evtx")

    with pytest.raises(SourceError, match="matches no member"):
        extract_members(src, tmp_path, tmp_path / "out")

    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("kind", KINDS)
def test_a_corrupt_archive_raises_source_error(tmp_path: Path, kind: str) -> None:
    (tmp_path / f"a.{kind}").write_bytes(b"not an archive")

    with pytest.raises(SourceError):
        list_members(_pin(tmp_path, f"a.{kind}"), tmp_path)


def test_match_glob_is_segment_aware() -> None:
    assert match_glob("a/x.log", "a/*.log")
    assert not match_glob("a/b/x.log", "a/*.log")
    assert match_glob("a/x.log", "a/**/*.log")
    assert match_glob("a/b/c/x.log", "a/**/*.log")
    assert not match_glob("A/x.log", "a/*.log")


@pytest.mark.parametrize(
    "change",
    [
        {"url": "http://example.invalid/a"},
        {"local": "../a.zip"},
        {"local": "C:/a.zip"},
        {"local": "/a.zip"},
        {"sha256": "abc"},
        {"extra": 1},
    ],
)
def test_config_validation_fails_closed(tmp_path: Path, change: dict[str, object]) -> None:
    src = _source(tmp_path, "zip", {"a.log": b"1"}).model_dump()
    path = tmp_path / "bench_v2.yaml"
    path.write_text(yaml.safe_dump({"seed": 1, "archives": [src | change]}), encoding="utf-8")

    with pytest.raises(SourceError):
        load_bench_config(path)


def test_shipped_config_pins_the_fourteen_archives() -> None:
    config = load_bench_config(get_paths().config / "bench_v2.yaml")

    assert config.seed == 20261111
    suites = [archive.suite for archive in config.archives]
    assert {suite: suites.count(suite) for suite in set(suites)} == {
        "ait_rm": 1,
        "ait_santos": 1,
        "windows": 9,
        "real_web": 2,
        "real_alerts": 1,
    }
    assert len({archive.name for archive in config.archives}) == 14


def test_shipped_config_never_offers_label_or_metadata_files_as_events() -> None:
    """Loading the labels as events would leak the answers into the benchmark."""
    config = load_bench_config(get_paths().config / "bench_v2.yaml")

    for archive in config.archives:
        for rule in archive.members:
            answers = rule.glob.startswith("labels/") or rule.glob.endswith(".yaml")
            answers = answers or "ground-truth" in rule.glob
            assert (rule.loader == "side") is answers, rule.glob


def test_windows_archives_extract_into_their_own_folder(tmp_path: Path) -> None:
    """The baseline archives share top-level names, so one must not overwrite another."""
    src = _source(tmp_path, "zip", {"Logs/a.log": b"1"}).model_copy(update={"suite": "windows"})

    extract_members(src, tmp_path, tmp_path / "out")

    assert _files(tmp_path / "out") == ["synthetic/Logs/a.log"]


@pytest.mark.parametrize("kind", KINDS)
def test_a_member_path_past_the_windows_limit_is_extracted(tmp_path: Path, kind: str) -> None:
    name = "/".join(["d" * 60] * 4) + "/a.log"
    src = _source(tmp_path, kind, {name: b"long"})

    (written,) = extract_members(src, tmp_path, tmp_path / "out")

    assert written.read_bytes() == b"long"


def test_shipped_config_gives_every_windows_member_a_role_and_a_split() -> None:
    config = load_bench_config(get_paths().config / "bench_v2.yaml")

    for archive in (a for a in config.archives if a.suite == "windows"):
        assert archive.role in ("attack", "benign"), archive.name
        for rule in archive.members:
            assert (rule.split is None) != (rule.dev_share is None), archive.name
            assert (rule.attack_steps is not None) is (archive.role == "attack"), archive.name
            # One cap for every benign machine whatever its split; attack files are read whole.
            cap = 100_000 if archive.role == "benign" else None
            assert rule.max_records == cap, archive.name


def _cli_project(root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    raw = root / "data" / "raw"
    src = _source(
        raw, "zip", {"gather/h/logs/auth.log": b"12345", "other.txt": b"x"}, "gather/*/logs/*"
    )
    (root / "pyproject.toml").write_text('[project]\nname = "warden"\n', encoding="utf-8")
    (root / "config").mkdir()
    (root / "config" / "bench_v2.yaml").write_text(
        yaml.safe_dump({"seed": 1, "archives": [src.model_dump()]}), encoding="utf-8"
    )
    monkeypatch.chdir(root)
    reset_caches()
    return raw / src.local


def test_cli_verify_prints_ok_then_fails_on_a_changed_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = _cli_project(tmp_path, monkeypatch)

    good = CliRunner().invoke(app, ["bench", "sources", "verify"])
    assert good.exit_code == 0, good.output
    assert good.output.startswith("OK synthetic")

    archive.write_bytes(archive.read_bytes() + b"\0")
    bad = CliRunner().invoke(app, ["bench", "sources", "verify"])
    assert bad.exit_code == 1
    assert "FAIL synthetic" in bad.output


def test_cli_extract_writes_under_the_suite_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cli_project(tmp_path, monkeypatch)

    result = CliRunner().invoke(app, ["bench", "extract", "--suite", "ait_rm"])

    assert result.exit_code == 0, result.output
    assert "1 members, 5 bytes" in result.output
    extracted = tmp_path / "data" / "bench_v2" / "ait_rm" / "extracted"
    assert _files(extracted) == ["gather/h/logs/auth.log"]


def test_cli_extract_refuses_a_changed_archive_and_an_empty_suite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = _cli_project(tmp_path, monkeypatch)
    empty = CliRunner().invoke(app, ["bench", "extract", "--suite", "windows"])
    assert empty.exit_code == 1

    archive.write_bytes(archive.read_bytes() + b"\0")
    result = CliRunner().invoke(app, ["bench", "extract", "--suite", "ait_rm"])
    assert result.exit_code == 1
    assert not (tmp_path / "data" / "bench_v2").exists()
