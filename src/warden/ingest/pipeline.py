"""Ingest downloaded files into the event store (TASKS T1.4, FR-ING-03).

Only manifest files that name an ``ingest`` kind are read. Each one is checked against its pinned
sha256 before it is parsed, so an edited file is never ingested. Each then goes through its loader,
normalisation (provenance tiers and handles) and the event store. Re-ingesting replaces events with
the same ids, so a re-run does not duplicate them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from warden.datasets import DatasetError, sha256_of
from warden.ingest.event_store import EventStore
from warden.ingest.loaders.apache_loader import load_apache
from warden.ingest.loaders.evtx_loader import load_evtx
from warden.ingest.loaders.json_loader import load_json
from warden.ingest.loaders.ssh_loader import load_ssh
from warden.ingest.normalize import normalise_records
from warden.ingest.records import LoadResult, RawRecord
from warden.models.config_models import ProvenanceConfig
from warden.models.datasets import DatasetFile, DatasetManifest, DatasetSource


@dataclass(frozen=True)
class FileIngest:
    source: str
    local: str
    kind: str
    records: int
    malformed: int
    skipped: int


@dataclass
class IngestReport:
    files: list[FileIngest] = field(default_factory=list)
    stored: int = 0


def _load(file: DatasetFile, path: Path) -> LoadResult:
    if file.ingest == "evtx":
        return load_evtx(path)
    if file.ingest == "json":
        return load_json(path)
    if file.ingest == "apache":
        return load_apache(path)
    if file.ingest == "ssh" and file.year is not None:
        return load_ssh(path, year=file.year)
    raise DatasetError(f"no loader for {file.local!r} (kind={file.ingest!r})")


def _pinned_path(root: Path, source: DatasetSource, file: DatasetFile) -> tuple[Path, str]:
    path = root / source.name / file.local
    if not path.exists():
        raise DatasetError(
            f"{source.name}/{file.local} is missing: run `warden data download` first"
        )
    if file.sha256 is None:
        raise DatasetError(f"{source.name}/{file.local} is unpinned: pin its sha256 first")
    actual = sha256_of(path)
    if actual != file.sha256:
        raise DatasetError(
            f"sha256 mismatch for {source.name}/{file.local}: expected {file.sha256}, got {actual}"
        )
    return path, actual


def ingest(
    manifest: DatasetManifest,
    *,
    root: Path,
    store: EventStore,
    provenance: ProvenanceConfig,
) -> IngestReport:
    report = IngestReport()
    records: list[RawRecord] = []
    hashes: dict[str, str] = {}
    for source in manifest.sources:
        for file in source.files:
            if file.ingest is None:
                continue
            path, digest = _pinned_path(root, source, file)
            if path.name in hashes:
                raise DatasetError(f"two ingested files share the name {path.name!r}")
            hashes[path.name] = digest
            result = _load(file, path)
            records.extend(result.records)
            report.files.append(
                FileIngest(
                    source=source.name,
                    local=file.local,
                    kind=file.ingest,
                    records=len(result.records),
                    malformed=result.malformed,
                    skipped=result.skipped,
                )
            )
    events = normalise_records(records, config=provenance, source_sha256=hashes)
    report.stored = store.insert_events(events)
    return report
