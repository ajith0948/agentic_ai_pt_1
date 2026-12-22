"""The kb tool: argument limits, refusals, and cache-only embedding (TASKS T5.1). Test-first.

Vectors are seeded and the embedder is a fake, so nothing touches the network. The tool must answer
a cached query without calling the embedder, and must refuse an uncached one instead of calling it.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest
from pydantic import ValidationError

from warden.kb.embeddings import EMBED_DIMS, CachedEmbedder, EmbeddingCache
from warden.kb.indexer import build_index
from warden.models.evidence import KBChunk
from warden.tools.case import ToolRefusedError
from warden.tools.kb_tools import kb_search


class SeededEmbedder:
    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        return [_vector(text) for text in texts]


class RaisingEmbedder:
    """Stands in for the provider. Any call is a bug in the tool, so it fails loudly."""

    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        raise AssertionError("the tool called the provider")


def _vector(text: str) -> list[float]:
    rng = random.Random(text)  # noqa: S311  # seeded test vectors, not cryptographic
    return [rng.uniform(-1.0, 1.0) for _ in range(EMBED_DIMS)]


def _chunks() -> list[KBChunk]:
    return [
        KBChunk(
            chunk_id="attack:T1059.001:0",
            source="attack",
            ref_id="T1059.001",
            title="T1059.001 PowerShell",
            text="T1059.001 PowerShell\nAdversaries abuse PowerShell for execution.",
        ),
        KBChunk(
            chunk_id="attack:T1003:0",
            source="attack",
            ref_id="T1003",
            title="T1003 OS Credential Dumping",
            text="T1003 OS Credential Dumping\nDumping LSASS memory for credentials.",
        ),
    ]


@pytest.fixture
def index(tmp_path: Path) -> tuple[Path, EmbeddingCache]:
    cache = EmbeddingCache(tmp_path / "embeddings.sqlite")
    embedder = CachedEmbedder(SeededEmbedder(), cache, model="test-model")
    qdrant_dir = tmp_path / "qdrant"
    build_index(_chunks(), embedder, qdrant_dir)
    # The query vector is cached as a query, as a real run would have left it.
    embedder.queries(["powershell execution"])
    return qdrant_dir, cache


def test_a_cached_query_is_answered_without_calling_the_provider(
    index: tuple[Path, EmbeddingCache],
) -> None:
    qdrant_dir, cache = index
    offline = CachedEmbedder(RaisingEmbedder(), cache, model="test-model")
    result = kb_search(qdrant_dir, offline, query="powershell execution", k=2)
    assert len(result.hits) == 2
    assert offline.calls == 0


def test_an_uncached_query_is_refused_rather_than_sent_to_the_provider(
    index: tuple[Path, EmbeddingCache],
) -> None:
    qdrant_dir, cache = index
    offline = CachedEmbedder(RaisingEmbedder(), cache, model="test-model")
    with pytest.raises(ToolRefusedError, match="embedding"):
        kb_search(qdrant_dir, offline, query="never asked before", k=2)


def test_a_missing_index_is_refused(tmp_path: Path, index: tuple[Path, EmbeddingCache]) -> None:
    _, cache = index
    offline = CachedEmbedder(RaisingEmbedder(), cache, model="test-model")
    with pytest.raises(ToolRefusedError, match="not built"):
        kb_search(tmp_path / "absent", offline, query="powershell execution", k=2)


@pytest.mark.parametrize("k", [0, 11])
def test_k_outside_one_to_ten_is_refused(index: tuple[Path, EmbeddingCache], k: int) -> None:
    qdrant_dir, cache = index
    offline = CachedEmbedder(RaisingEmbedder(), cache, model="test-model")
    with pytest.raises(ValidationError):
        kb_search(qdrant_dir, offline, query="powershell execution", k=k)


def test_an_empty_query_is_refused(index: tuple[Path, EmbeddingCache]) -> None:
    qdrant_dir, cache = index
    offline = CachedEmbedder(RaisingEmbedder(), cache, model="test-model")
    with pytest.raises(ValidationError):
        kb_search(qdrant_dir, offline, query="", k=2)
