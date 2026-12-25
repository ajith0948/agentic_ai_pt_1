"""Dataset downloader (TASKS T1.1, FR-EVAL-01, NFR-13).

Files come only from URLs in ``config/datasets.yaml``. Each is pinned to a commit and checked
against its sha256. A download is written to ``<name>.part`` and renamed only after it
verifies, so an interrupted run never leaves a file that looks complete. A file that already
matches its pin is not fetched again. A file with no pin yet is kept, reported with its hash, and
fails the run.
"""

from __future__ import annotations

import hashlib
import os
import urllib.request
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import ValidationError

from warden.models.datasets import DatasetFile, DatasetManifest, DatasetSource

CHUNK_BYTES = 1 << 16
USER_AGENT = "warden-datasets/1"

Fetch = Callable[[str], Iterable[bytes]]
Status = Literal["present", "downloaded", "unpinned"]


class DatasetError(RuntimeError):
    """A download failed or a file did not match its pin. The run stops (fail closed)."""


@dataclass(frozen=True)
class FileResult:
    source: str
    local: str
    status: Status
    sha256: str
    size_bytes: int


@dataclass
class DownloadReport:
    results: list[FileResult] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(result.status != "unpinned" for result in self.results)


def load_manifest(path: Path) -> DatasetManifest:
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise DatasetError(f"{path.name} is not valid YAML: {exc}") from exc
    try:
        return DatasetManifest.model_validate(raw)
    except ValidationError as exc:
        raise DatasetError(f"invalid {path.name}: {exc}") from exc


def select(manifest: DatasetManifest, *, minimal: bool) -> list[tuple[DatasetSource, DatasetFile]]:
    return [
        (source, file)
        for source in manifest.sources
        for file in source.files
        if file.minimal or not minimal
    ]


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def http_fetch(url: str) -> Iterator[bytes]:
    """Stream an https URL. Any other scheme is refused here, whatever the caller passed."""
    if not url.startswith("https://"):
        raise DatasetError(f"refusing non-https URL: {url!r}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310  # https checked
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310  # https checked
        while chunk := response.read(CHUNK_BYTES):
            yield chunk


def _destination(root: Path, source: DatasetSource, file: DatasetFile) -> Path:
    base = (root / source.name).resolve()
    dest = (base / file.local).resolve()
    if base not in dest.parents:
        raise DatasetError(f"{file.local!r} resolves outside {base}")
    return dest


def _fetch_part(url: str, part: Path, *, limit: int, fetch: Fetch) -> tuple[str, int]:
    """Write the URL to ``part``, refusing more than ``limit`` bytes. Return its sha256 and size."""
    part.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    written = 0
    try:
        with part.open("wb") as handle:
            for chunk in fetch(url):
                written += len(chunk)
                if written > limit:
                    raise DatasetError(f"{url} is larger than its declared {limit} bytes")
                digest.update(chunk)
                handle.write(chunk)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    return digest.hexdigest(), written


def fetch_pinned(
    url: str, dest: Path, *, sha256: str, size_bytes: int, fetch: Fetch = http_fetch
) -> Status:
    """Download one file whose hash is known. A file that already matches is left alone."""
    if dest.is_file() and sha256_of(dest) == sha256:
        return "present"
    part = dest.with_name(dest.name + ".part")
    try:
        observed, _ = _fetch_part(url, part, limit=size_bytes, fetch=fetch)
    except OSError as exc:
        raise DatasetError(f"download failed for {dest.name}: {exc}") from exc
    if observed != sha256:
        part.unlink(missing_ok=True)
        raise DatasetError(f"sha256 mismatch for {dest.name}: expected {sha256}, got {observed}")
    os.replace(part, dest)
    return "downloaded"


def download(
    manifest: DatasetManifest,
    *,
    root: Path,
    minimal: bool,
    fetch: Fetch = http_fetch,
) -> DownloadReport:
    report = DownloadReport()
    for source, file in select(manifest, minimal=minimal):
        dest = _destination(root, source, file)
        if file.sha256 is not None and dest.exists() and sha256_of(dest) == file.sha256:
            report.results.append(
                FileResult(source.name, file.local, "present", file.sha256, file.size_bytes)
            )
            continue
        part = dest.with_name(dest.name + ".part")
        try:
            observed, size = _fetch_part(file.url, part, limit=file.size_bytes, fetch=fetch)
        except OSError as exc:
            raise DatasetError(f"download failed for {source.name}/{file.local}: {exc}") from exc
        if file.sha256 is not None and observed != file.sha256:
            part.unlink(missing_ok=True)
            raise DatasetError(
                f"sha256 mismatch for {source.name}/{file.local}: "
                f"expected {file.sha256}, got {observed}"
            )
        os.replace(part, dest)
        status: Status = "downloaded" if file.sha256 is not None else "unpinned"
        report.results.append(FileResult(source.name, file.local, status, observed, size))
    return report
