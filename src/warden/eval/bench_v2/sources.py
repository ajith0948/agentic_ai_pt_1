"""Pinned benchmark archives: load, verify, list and extract (ARCHITECTURE §17.2).

Archives are untrusted input. Every member of an archive is checked, not only the ones being
extracted, and one bad member refuses the whole archive before anything is written.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tarfile
import tempfile
import zipfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from fnmatch import fnmatchcase
from pathlib import Path
from typing import IO, Any

import yaml
from pydantic import ValidationError

from warden.models.bench_v2 import ArchiveSource, BenchV2Config

CHUNK_BYTES = 1 << 20

# A colon covers drive letters and NTFS streams; the rest cannot be a Windows file name.
_FORBIDDEN_CHARS = re.compile(r'[\\:<>"|?*\x00-\x1f]')
_DEVICE_NAMES = frozenset(
    ["con", "prn", "aux", "nul", "conin$", "conout$"]
    + [f"{stem}{n}" for stem in ("com", "lpt") for n in range(10)]
)
_READ_ERRORS = (OSError, EOFError, tarfile.TarError, zipfile.BadZipFile, zlib.error)


class SourceError(RuntimeError):
    """A source is missing, does not match its pin, or is unsafe to extract."""


def load_bench_config(path: Path) -> BenchV2Config:
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
        return BenchV2Config.model_validate(raw)
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise SourceError(f"{path.name} is invalid: {exc}") from exc


def verify_archive(src: ArchiveSource, raw: Path) -> None:
    """Check size, then SHA-256, against the pins."""
    path = raw / src.local
    if not path.is_file():
        raise SourceError(f"{src.name}: missing file {path}")
    size = path.stat().st_size
    if size != src.size_bytes:
        raise SourceError(f"{src.name}: size {size}, pinned {src.size_bytes}")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_BYTES):
            digest.update(chunk)
    if digest.hexdigest() != src.sha256:
        raise SourceError(f"{src.name}: sha256 {digest.hexdigest()}, pinned {src.sha256}")


def match_glob(name: str, pattern: str) -> bool:
    """Case-sensitive match by path segment: ``*`` never crosses ``/``; ``**`` spans segments."""

    def match(parts: list[str], wanted: list[str]) -> bool:
        if not wanted:
            return not parts
        if wanted[0] == "**":
            return any(match(parts[i:], wanted[1:]) for i in range(len(parts) + 1))
        return bool(parts) and fnmatchcase(parts[0], wanted[0]) and match(parts[1:], wanted[1:])

    return match(name.split("/"), pattern.split("/"))


def _check_name(name: str, *, is_dir: bool) -> str:
    """Return the member name if it is a plain relative path on every platform, else raise."""
    plain = name[:-1] if is_dir and name.endswith("/") else name
    bad = _FORBIDDEN_CHARS.search(plain) is not None or any(
        # Windows drops trailing dots and spaces, so ".. " would become "..".
        part == "" or part[-1] in ". " or part.split(".")[0].rstrip().lower() in _DEVICE_NAMES
        for part in plain.split("/")
    )
    if bad:
        raise SourceError(f"unsafe member name: {name!r}")
    return plain


def _zip_members(archive: zipfile.ZipFile) -> Iterator[tuple[str, zipfile.ZipInfo]]:
    """Yield the regular files, checking every entry on the way."""
    for info in archive.infolist():
        # orig_filename: `filename` has already had backslashes rewritten and NULs cut off.
        raw_name = info.orig_filename
        is_dir = raw_name.endswith("/")
        name = _check_name(raw_name, is_dir=is_dir)
        kind = stat.S_IFMT(info.external_attr >> 16)
        if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise SourceError(f"unsafe member, link or special file: {raw_name!r}")
        if not is_dir:
            yield name, info


def _tar_members(archive: tarfile.TarFile) -> Iterator[tuple[str, tarfile.TarInfo]]:
    for info in archive:
        name = _check_name(info.name, is_dir=info.isdir())
        if not (info.isreg() or info.isdir()):
            raise SourceError(f"unsafe member, link or special file: {info.name!r}")
        if info.isreg():
            yield name, info


@contextmanager
def _reading(src: ArchiveSource) -> Iterator[None]:
    try:
        yield
    except _READ_ERRORS as exc:
        raise SourceError(f"{src.name}: cannot read or extract: {exc}") from exc


def _is_zip(src: ArchiveSource) -> bool:
    lower = src.local.lower()
    if lower.endswith(".zip"):
        return True
    if lower.endswith((".tgz", ".tar.gz")):
        return False
    raise SourceError(f"{src.name}: unsupported archive type: {src.local}")


def list_members(src: ArchiveSource, raw: Path) -> list[str]:
    """Names of every file in the archive, after checking every entry."""
    path = raw / src.local
    with _reading(src):
        if _is_zip(src):
            with zipfile.ZipFile(path) as archive:
                return [name for name, _ in _zip_members(archive)]
        with tarfile.open(path, "r|*") as stream:
            return [name for name, _ in _tar_members(stream)]


def _select(src: ArchiveSource, names: list[str], dest: Path) -> dict[str, Path]:
    """Matching members and their resolved destinations. Raises before anything is written."""
    for rule in src.members:
        if not any(match_glob(name, rule.glob) for name in names):
            raise SourceError(f"{src.name}: glob {rule.glob!r} matches no member")
    root = dest.resolve()
    targets: dict[str, Path] = {}
    seen: set[str] = set()
    for name in names:
        if not any(match_glob(name, rule.glob) for rule in src.members):
            continue
        folded = name.lower()
        if folded in seen:
            raise SourceError(f"{src.name}: member names collide on Windows: {name!r}")
        seen.add(folded)
        target = (root / name).resolve()
        if not target.is_relative_to(root) or target == root:
            raise SourceError(f"{src.name}: unsafe member destination: {name!r}")
        targets[name] = target
    return targets


def long_path(path: Path) -> Path:
    """``path`` in a form Windows can open even past its 260-character limit.

    ``path`` must be absolute and already checked: the extended form is not normalised again.
    """
    text = str(path)
    if os.name != "nt" or len(text) < 248 or text.startswith("\\\\"):
        return path
    return Path("\\\\?\\" + text)


def _write(source: IO[bytes], target: Path) -> None:
    """Stream to a temporary file and rename, so a partial file never looks complete."""
    target.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=target.parent, suffix=".part")
    try:
        with os.fdopen(handle, "wb") as out:
            shutil.copyfileobj(source, out, CHUNK_BYTES)
        os.replace(temporary, target)
    finally:
        Path(temporary).unlink(missing_ok=True)


def extract_members(src: ArchiveSource, raw: Path, dest: Path) -> list[Path]:
    """Extract the members matching a ``MemberRule.glob`` into ``dest``.

    The windows archives share top-level folder names, so each one gets ``dest/<name>/``.
    """
    path = raw / src.local
    if src.suite == "windows":
        dest = dest / _check_name(src.name, is_dir=False)
    targets = _select(src, list_members(src, raw), dest)
    written: list[Path] = []
    with _reading(src):
        if _is_zip(src):
            with zipfile.ZipFile(path) as archive:
                for name, info in _zip_members(archive):
                    if name in targets:
                        target = long_path(targets[name])
                        with archive.open(info) as source:
                            _write(source, target)
                        written.append(target)
        else:
            # A second streaming pass: a stream cannot seek back after the checks.
            with tarfile.open(path, "r|*") as stream:
                for name, member in _tar_members(stream):
                    if name in targets:
                        data = stream.extractfile(member)
                        if data is None:
                            raise SourceError(f"{src.name}: cannot read {name!r}")
                        target = long_path(targets[name])
                        _write(data, target)
                        written.append(target)
    return written
