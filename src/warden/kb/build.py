"""Builds every knowledge-base chunk and writes ``data/kb/chunks.jsonl`` (ARCHITECTURE §9).

Each source contributes chunks: ATT&CK technique cards, curated Sigma rules, then ATLAS entries.
Chunk ids must be unique across sources, or the build is refused, since a citation resolves by
chunk id.
"""

from __future__ import annotations

from pathlib import Path

from warden.kb.atlas_loader import atlas_chunks, load_atlas_entries
from warden.kb.attack_loader import load_attack_catalog
from warden.kb.catalog import attack_chunks, write_chunks
from warden.kb.embeddings import CachedEmbedder
from warden.kb.indexer import COLLECTION, build_index
from warden.kb.sigma_loader import load_curated_rules, sigma_chunks
from warden.models.evidence import KBChunk
from warden.models.kb import IndexReport
from warden.paths import WardenPaths


class KBBuildError(RuntimeError):
    """The sources do not combine into a valid knowledge base. Fail closed."""


def build_chunks(paths: WardenPaths) -> list[KBChunk]:
    chunks = _collect(paths)
    seen: set[str] = set()
    for chunk in chunks:
        if chunk.chunk_id in seen:
            raise KBBuildError(f"duplicate chunk id {chunk.chunk_id}")
        seen.add(chunk.chunk_id)
    return chunks


def write_knowledge_chunks(paths: WardenPaths, destination: Path | None = None) -> Path:
    """Build every source and write the chunk file, by default to ``paths.kb_chunks_file``."""
    target = destination if destination is not None else paths.kb_chunks_file
    return write_chunks(build_chunks(paths), target)


def run_kb_build(
    paths: WardenPaths,
    embedder: CachedEmbedder,
    *,
    qdrant_dir: Path | None = None,
    collection: str = COLLECTION,
    chunks_file: Path | None = None,
) -> IndexReport:
    """Write the chunk file, then embed (cached) and index. Returns what the run did.

    The three overrides default to the production locations (``paths.qdrant_dir``,
    :data:`COLLECTION`, ``paths.kb_chunks_file``); passing all three (as ``kb build-local`` does,
    to ``paths.kb_local_qdrant_dir``/``LOCAL_COLLECTION``/``paths.kb_local_chunks_file``) means this
    function never reads or writes anything the production ``kb build`` owns.
    """
    target_qdrant_dir = qdrant_dir if qdrant_dir is not None else paths.qdrant_dir
    target_chunks_file = chunks_file if chunks_file is not None else paths.kb_chunks_file
    chunks = build_chunks(paths)
    write_chunks(chunks, target_chunks_file)
    return build_index(chunks, embedder, target_qdrant_dir, collection=collection)


def _collect(paths: WardenPaths) -> list[KBChunk]:
    catalog = load_attack_catalog(paths.attack_bundle)
    chunks = attack_chunks(catalog)
    chunks += sigma_chunks(load_curated_rules(paths.sigma_dir), catalog)
    chunks += atlas_chunks(load_atlas_entries(paths.atlas_entries_file))
    return chunks
