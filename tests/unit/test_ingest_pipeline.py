"""`warden data ingest` writes normalised events from downloaded files (TASKS T1.4, FR-ING-03)."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest
from pydantic import ValidationError

from warden.datasets import DatasetError
from warden.ingest.event_store import EventStore
from warden.ingest.pipeline import ingest
from warden.ingest.provenance import load_provenance
from warden.models.config_models import ProvenanceConfig
from warden.models.datasets import DatasetManifest
from warden.paths import get_paths

SSH_FIXTURE = get_paths().fixtures / "ssh" / "auth.log"
COMMIT = "b" * 40


def _manifest(
    *,
    sha: str | None,
    ingest_kind: str | None = "ssh",
    year: int | None = 2025,
) -> DatasetManifest:
    return DatasetManifest.model_validate(
        {
            "minimal_budget_bytes": 10_000_000,
            "sources": [
                {
                    "name": "demo",
                    "repo": "owner/demo",
                    "commit": COMMIT,
                    "licence": "MIT",
                    "files": [
                        {
                            "local": "auth.log",
                            "url": f"https://example.test/{COMMIT}/auth.log",
                            "size_bytes": SSH_FIXTURE.stat().st_size,
                            "sha256": sha,
                            "minimal": True,
                            "ingest": ingest_kind,
                            "year": year,
                        }
                    ],
                }
            ],
        }
    )


def _pin() -> str:
    return hashlib.sha256(SSH_FIXTURE.read_bytes()).hexdigest()


def _provenance() -> ProvenanceConfig:
    return load_provenance(get_paths().config / "field_provenance.yaml")


@pytest.fixture
def staged(tmp_path: Path) -> Path:
    root = tmp_path / "raw"
    (root / "demo").mkdir(parents=True)
    shutil.copy(SSH_FIXTURE, root / "demo" / "auth.log")
    return root


def test_ssh_records_are_stored_with_their_malformed_and_skipped_counts(
    staged: Path, tmp_path: Path
) -> None:
    store = EventStore(tmp_path / "warden.sqlite")
    report = ingest(_manifest(sha=_pin()), root=staged, store=store, provenance=_provenance())
    assert store.count() == 5
    (file_report,) = report.files
    assert (file_report.records, file_report.malformed, file_report.skipped) == (5, 1, 2)
    assert report.stored == 5


def test_rerunning_replaces_events_rather_than_duplicating_them(
    staged: Path, tmp_path: Path
) -> None:
    store = EventStore(tmp_path / "warden.sqlite")
    for _ in range(2):
        ingest(_manifest(sha=_pin()), root=staged, store=store, provenance=_provenance())
    assert store.count() == 5


def test_a_file_that_does_not_match_its_pin_is_refused_and_nothing_is_stored(
    staged: Path, tmp_path: Path
) -> None:
    store = EventStore(tmp_path / "warden.sqlite")
    with pytest.raises(DatasetError, match="sha256 mismatch"):
        ingest(_manifest(sha="0" * 64), root=staged, store=store, provenance=_provenance())
    assert store.count() == 0


def test_an_unpinned_file_is_refused_rather_than_trusted(staged: Path, tmp_path: Path) -> None:
    store = EventStore(tmp_path / "warden.sqlite")
    with pytest.raises(DatasetError, match="unpinned"):
        ingest(_manifest(sha=None), root=staged, store=store, provenance=_provenance())
    assert store.count() == 0


def test_a_file_without_an_ingest_kind_is_never_read(staged: Path, tmp_path: Path) -> None:
    store = EventStore(tmp_path / "warden.sqlite")
    report = ingest(
        _manifest(sha=None, ingest_kind=None, year=None),
        root=staged,
        store=store,
        provenance=_provenance(),
    )
    assert report.files == []
    assert store.count() == 0


def test_a_missing_file_tells_the_user_to_download_first(tmp_path: Path) -> None:
    with pytest.raises(DatasetError, match="warden data download"):
        ingest(
            _manifest(sha=_pin()),
            root=tmp_path / "empty",
            store=EventStore(tmp_path / "warden.sqlite"),
            provenance=_provenance(),
        )


def test_ssh_logs_need_a_year_because_their_timestamps_carry_none() -> None:
    with pytest.raises(ValidationError, match="year"):
        _manifest(sha=None, year=None)


def test_a_year_is_rejected_on_a_file_that_is_not_ssh() -> None:
    with pytest.raises(ValidationError, match="year"):
        _manifest(sha=None, ingest_kind="evtx", year=2025)
