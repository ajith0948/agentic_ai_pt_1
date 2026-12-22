"""Knowledge-base chunk build (ARCHITECTURE §9). Test-first.

``data/kb/chunks.jsonl`` holds every source. Chunk ids must be unique across sources, and every
curated Sigma rule must appear. The real build needs the ATT&CK bundle, so it is skipped without it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from warden.kb import build as build_module
from warden.kb.build import KBBuildError, build_chunks, write_knowledge_chunks
from warden.kb.sigma_loader import curated_rule_paths, load_curated_rules
from warden.models.evidence import KBChunk
from warden.paths import get_paths

PATHS = get_paths()
needs_bundle = pytest.mark.skipif(
    not PATHS.attack_bundle.exists(), reason="ATT&CK v19.2 bundle not downloaded to data/raw"
)


@needs_bundle
def test_the_build_holds_attack_sigma_and_atlas_chunks_with_unique_ids() -> None:
    chunks = build_chunks(PATHS)
    assert {chunk.source for chunk in chunks} == {"attack", "sigma", "atlas"}
    ids = [chunk.chunk_id for chunk in chunks]
    assert len(ids) == len(set(ids))


@needs_bundle
def test_every_curated_sigma_rule_is_in_the_build() -> None:
    chunks = build_chunks(PATHS)
    sigma_refs = {chunk.ref_id for chunk in chunks if chunk.source == "sigma"}
    expected = {str(rule.id) for rule in load_curated_rules(PATHS.sigma_dir)}
    assert sigma_refs == expected
    assert len(expected) == len(curated_rule_paths(PATHS.sigma_dir))


@needs_bundle
def test_writing_the_build_twice_gives_identical_bytes(tmp_path: Path) -> None:
    first = write_knowledge_chunks(PATHS, tmp_path / "first.jsonl")
    second = write_knowledge_chunks(PATHS, tmp_path / "second.jsonl")
    assert first.read_bytes() == second.read_bytes()


def test_a_build_with_duplicate_chunk_ids_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    chunk = KBChunk(chunk_id="attack:T1:0", source="attack", ref_id="T1", title="T1", text="x")
    monkeypatch.setattr(build_module, "_collect", lambda paths: [chunk, chunk])
    with pytest.raises(KBBuildError, match="duplicate"):
        build_chunks(PATHS)
