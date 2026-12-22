"""ATLAS entries for AML.T0051 (TASKS T4.3, FR-KB-03, ARCHITECTURE §9). Test-first.

The curated file is tracked in the repository, so the first tests always run. The validation tests
write small files to ``tmp_path``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from warden.kb.atlas_loader import AtlasKBError, atlas_chunks, load_atlas_entries
from warden.paths import get_paths

ATLAS_FILE = get_paths().atlas_entries_file

ENTRY = """\
  - technique_id: {technique_id}
    name: {name}
    summary: A short description in our own words.
    url: {url}
"""


def _file(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "aml.yaml"
    path.write_text("techniques:\n" + body, encoding="utf-8")
    return path


def _entry(technique_id: str = "AML.T0051.001", url: str | None = None) -> str:
    link = url or f"https://atlas.mitre.org/techniques/{technique_id}"
    return ENTRY.format(technique_id=technique_id, name="Indirect", url=link)


def test_the_curated_file_holds_the_technique_and_its_three_sub_techniques() -> None:
    entries = {entry.technique_id: entry for entry in load_atlas_entries(ATLAS_FILE)}
    assert set(entries) == {"AML.T0051", "AML.T0051.000", "AML.T0051.001", "AML.T0051.002"}
    assert entries["AML.T0051"].parent_id is None
    for sub in ("AML.T0051.000", "AML.T0051.001", "AML.T0051.002"):
        assert entries[sub].parent_id == "AML.T0051"


def test_every_curated_entry_links_to_its_atlas_technique_page() -> None:
    for entry in load_atlas_entries(ATLAS_FILE):
        assert entry.url == f"https://atlas.mitre.org/techniques/{entry.technique_id}"


def test_aml_t0051_001_is_retrievable_as_an_atlas_chunk() -> None:
    chunks = {chunk.chunk_id: chunk for chunk in atlas_chunks(load_atlas_entries(ATLAS_FILE))}
    chunk = chunks["atlas:AML.T0051.001:0"]
    assert chunk.source == "atlas"
    assert chunk.ref_id == "AML.T0051.001"
    assert "Indirect" in chunk.title
    assert chunk.url == "https://atlas.mitre.org/techniques/AML.T0051.001"


def test_a_technique_outside_the_aml_t0051_family_is_refused(tmp_path: Path) -> None:
    path = _file(
        tmp_path,
        _entry(technique_id="AML.T0099", url="https://atlas.mitre.org/techniques/AML.T0099"),
    )
    with pytest.raises(AtlasKBError):
        load_atlas_entries(path)


def test_an_entry_linking_outside_atlas_is_refused(tmp_path: Path) -> None:
    path = _file(tmp_path, _entry(url="https://example.com/AML.T0051.001"))
    with pytest.raises(AtlasKBError):
        load_atlas_entries(path)


def test_a_duplicate_entry_is_refused(tmp_path: Path) -> None:
    path = _file(tmp_path, _entry() + _entry())
    with pytest.raises(AtlasKBError, match="duplicate"):
        load_atlas_entries(path)


def test_a_missing_file_is_refused(tmp_path: Path) -> None:
    with pytest.raises(AtlasKBError):
        load_atlas_entries(tmp_path / "absent.yaml")
