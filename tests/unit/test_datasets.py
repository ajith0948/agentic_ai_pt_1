"""Dataset downloader: pins, integrity and the no-op re-run (TASKS T1.1, NFR-13)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from warden.datasets import DatasetError, download, load_manifest, select
from warden.models.datasets import DatasetFile, DatasetManifest
from warden.paths import get_paths

COMMIT = "a" * 40
BODY = b"synthetic dataset bytes"
SHA = hashlib.sha256(BODY).hexdigest()
TARGET = ("demo", "dir", "a.bin")


def _manifest(
    *,
    sha: str | None = SHA,
    size: int = len(BODY),
    minimal: bool = True,
    budget: int = 1000,
) -> DatasetManifest:
    return DatasetManifest.model_validate(
        {
            "minimal_budget_bytes": budget,
            "sources": [
                {
                    "name": "demo",
                    "repo": "owner/demo",
                    "commit": COMMIT,
                    "licence": "MIT",
                    "files": [
                        {
                            "local": "dir/a.bin",
                            "url": f"https://example.test/{COMMIT}/a.bin",
                            "size_bytes": size,
                            "sha256": sha,
                            "minimal": minimal,
                        }
                    ],
                }
            ],
        }
    )


def _serving(body: bytes) -> Any:
    def fetch(url: str) -> list[bytes]:
        return [body]

    return fetch


def _target(root: Path) -> Path:
    return root.joinpath(*TARGET)


def test_the_shipped_manifest_loads_and_its_minimal_slice_is_a_strict_subset() -> None:
    manifest = load_manifest(get_paths().config / "datasets.yaml")
    minimal = select(manifest, minimal=True)
    assert minimal
    assert all(file.minimal for _, file in minimal)
    assert len(select(manifest, minimal=False)) > len(minimal)


def test_a_url_that_is_not_pinned_to_the_source_commit_is_rejected() -> None:
    raw = _manifest().model_dump()
    raw["sources"][0]["files"][0]["url"] = "https://example.test/main/a.bin"
    with pytest.raises(ValidationError, match="not pinned"):
        DatasetManifest.model_validate(raw)


@pytest.mark.parametrize("bad", ["../escape.bin", "/absolute/a.bin", "dir\\a.bin"])
def test_a_local_path_must_stay_under_its_source_folder(bad: str) -> None:
    with pytest.raises(ValidationError):
        DatasetFile(local=bad, url=f"https://example.test/{COMMIT}/x", size_bytes=1)


def test_the_minimal_slice_must_be_under_its_budget() -> None:
    with pytest.raises(ValidationError, match="over its budget"):
        _manifest(budget=len(BODY))


def test_minimal_mode_skips_files_outside_the_slice(tmp_path: Path) -> None:
    manifest = _manifest(minimal=False)
    assert select(manifest, minimal=True) == []
    report = download(manifest, root=tmp_path, minimal=True, fetch=_serving(BODY))
    assert report.results == []


def test_a_verified_download_is_published_under_the_source_folder(tmp_path: Path) -> None:
    report = download(_manifest(), root=tmp_path, minimal=True, fetch=_serving(BODY))
    assert _target(tmp_path).read_bytes() == BODY
    assert not _target(tmp_path).with_name("a.bin.part").exists()
    assert [result.status for result in report.results] == ["downloaded"]
    assert report.ok


def test_a_hash_mismatch_is_refused_and_nothing_is_published(tmp_path: Path) -> None:
    with pytest.raises(DatasetError, match="sha256 mismatch"):
        download(_manifest(sha="0" * 64), root=tmp_path, minimal=True, fetch=_serving(BODY))
    assert not _target(tmp_path).exists()
    assert not _target(tmp_path).with_name("a.bin.part").exists()


def test_a_download_larger_than_its_declared_size_is_refused(tmp_path: Path) -> None:
    with pytest.raises(DatasetError, match="larger than its declared"):
        download(_manifest(sha=None, size=4), root=tmp_path, minimal=True, fetch=_serving(BODY))
    assert not _target(tmp_path).exists()
    assert not _target(tmp_path).with_name("a.bin.part").exists()


def test_rerunning_after_a_verified_download_fetches_nothing(tmp_path: Path) -> None:
    download(_manifest(), root=tmp_path, minimal=True, fetch=_serving(BODY))
    calls: list[str] = []

    def refuse(url: str) -> list[bytes]:
        calls.append(url)
        raise AssertionError("a verified file must not be fetched again")

    report = download(_manifest(), root=tmp_path, minimal=True, fetch=refuse)
    assert calls == []
    assert [result.status for result in report.results] == ["present"]


def test_an_unpinned_file_is_kept_and_reported_with_its_hash_and_fails_the_run(
    tmp_path: Path,
) -> None:
    report = download(_manifest(sha=None), root=tmp_path, minimal=True, fetch=_serving(BODY))
    assert [result.status for result in report.results] == ["unpinned"]
    assert report.results[0].sha256 == SHA
    assert not report.ok
    assert _target(tmp_path).read_bytes() == BODY


@pytest.mark.live
def test_the_minimal_slice_matches_its_pins_on_the_network(tmp_path: Path) -> None:
    manifest = load_manifest(get_paths().config / "datasets.yaml")
    report = download(manifest, root=tmp_path, minimal=True)
    assert report.ok, [result for result in report.results if result.status == "unpinned"]
