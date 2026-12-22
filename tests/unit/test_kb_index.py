"""Qdrant index over the KB chunks (ARCHITECTURE §9, TASKS T4.4). Test-first.

Qdrant runs in local mode under ``tmp_path``. The embedder is a seeded fake, so no test touches the
network. The hybrid test checks that an exact ATT&CK id reaches the top through the sparse path,
since the dense vectors here are random.
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any

from qdrant_client import QdrantClient, models

from warden.kb.embeddings import EMBED_DIMS, CachedEmbedder, EmbeddingCache
from warden.kb.indexer import COLLECTION, build_index
from warden.kb.sparse import encode
from warden.models.evidence import KBChunk
from warden.models.kb import IndexReport


class SeededEmbedder:
    def __init__(self) -> None:
        self.batches = 0

    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        self.batches += 1
        return [_vector(text) for text in texts]


def _vector(text: str) -> list[float]:
    rng = random.Random(text)  # noqa: S311  # seeded test vectors, not cryptographic
    return [rng.uniform(-1.0, 1.0) for _ in range(EMBED_DIMS)]


def _payload(point: Any) -> dict[str, Any]:
    return dict(point.payload or {})


def _chunks() -> list[KBChunk]:
    return [
        KBChunk(
            chunk_id="attack:T1059.001:0",
            source="attack",
            ref_id="T1059.001",
            title="T1059.001 PowerShell",
            text="T1059.001 PowerShell\nAdversaries abuse PowerShell for execution.",
            tactics=["TA0002"],
        ),
        KBChunk(
            chunk_id="attack:T1003:0",
            source="attack",
            ref_id="T1003",
            title="T1003 OS Credential Dumping",
            text="T1003 OS Credential Dumping\nDumping LSASS memory for credentials.",
            tactics=["TA0006"],
        ),
        KBChunk(
            chunk_id="sigma:6f1c:0",
            source="sigma",
            ref_id="6f1c",
            title="Suspicious lsass access",
            text="Suspicious lsass access\nProcess access to lsass with dump flags.",
        ),
        KBChunk(
            chunk_id="atlas:AML.T0051.001:0",
            source="atlas",
            ref_id="AML.T0051.001",
            title="AML.T0051.001 LLM Prompt Injection: Indirect",
            text="AML.T0051.001 LLM Prompt Injection: Indirect\nPayload in retrieved data.",
        ),
    ]


def _build(tmp_path: Path, fake: SeededEmbedder) -> tuple[Path, IndexReport]:
    cache = EmbeddingCache(tmp_path / "embeddings.sqlite")
    embedder = CachedEmbedder(fake, cache, model="test-model")
    qdrant_dir = tmp_path / "qdrant"
    return qdrant_dir, build_index(_chunks(), embedder, qdrant_dir)


def test_the_collection_has_named_dense_and_sparse_vectors(tmp_path: Path) -> None:
    qdrant_dir, _ = _build(tmp_path, SeededEmbedder())
    client = QdrantClient(path=str(qdrant_dir))
    try:
        params = client.get_collection(COLLECTION).config.params
        assert isinstance(params.vectors, dict)
        assert params.vectors["dense"].size == EMBED_DIMS
        assert params.vectors["dense"].distance == models.Distance.COSINE
        assert params.sparse_vectors is not None
        assert params.sparse_vectors["sparse"].modifier == models.Modifier.IDF
    finally:
        client.close()


def test_each_chunk_becomes_one_point_that_carries_its_payload(tmp_path: Path) -> None:
    qdrant_dir, report = _build(tmp_path, SeededEmbedder())
    client = QdrantClient(path=str(qdrant_dir))
    try:
        points, _ = client.scroll(COLLECTION, limit=100, with_payload=True)
    finally:
        client.close()
    assert len(points) == len(_chunks()) == report.points
    payloads = [_payload(point) for point in points]
    assert {payload["chunk_id"] for payload in payloads} == {c.chunk_id for c in _chunks()}
    sigma = next(payload for payload in payloads if payload["source"] == "sigma")
    assert sigma["ref_id"] == "6f1c"


def test_a_source_filter_returns_only_that_source(tmp_path: Path) -> None:
    qdrant_dir, _ = _build(tmp_path, SeededEmbedder())
    client = QdrantClient(path=str(qdrant_dir))
    try:
        response = client.query_points(
            COLLECTION,
            query=_vector("anything"),
            using="dense",
            query_filter=models.Filter(
                must=[models.FieldCondition(key="source", match=models.MatchValue(value="atlas"))]
            ),
            limit=10,
        )
    finally:
        client.close()
    assert response.points
    assert {_payload(point)["source"] for point in response.points} == {"atlas"}


def test_a_hybrid_query_ranks_the_exact_technique_id_first(tmp_path: Path) -> None:
    qdrant_dir, _ = _build(tmp_path, SeededEmbedder())
    client = QdrantClient(path=str(qdrant_dir))
    indices, values = encode("T1059.001")
    try:
        response = client.query_points(
            COLLECTION,
            prefetch=[
                models.Prefetch(query=_vector("T1059.001"), using="dense", limit=10),
                models.Prefetch(
                    query=models.SparseVector(indices=indices, values=values),
                    using="sparse",
                    limit=10,
                ),
            ],
            query=models.FusionQuery(fusion=models.Fusion.RRF),
            limit=3,
        )
    finally:
        client.close()
    assert _payload(response.points[0])["chunk_id"] == "attack:T1059.001:0"


def test_the_collection_metadata_records_the_model_and_the_dimension(tmp_path: Path) -> None:
    qdrant_dir, _ = _build(tmp_path, SeededEmbedder())
    client = QdrantClient(path=str(qdrant_dir))
    try:
        metadata = client.get_collection(COLLECTION).config.metadata or {}
    finally:
        client.close()
    assert metadata["embedding_model"] == "test-model"
    assert metadata["embedding_dims"] == EMBED_DIMS


def test_the_report_records_the_one_embedding_model_that_produced_every_vector(
    tmp_path: Path,
) -> None:
    _, report = _build(tmp_path, SeededEmbedder())
    assert report.embedding_model == "test-model"


def test_a_rebuild_over_unchanged_chunks_makes_zero_embedding_calls(tmp_path: Path) -> None:
    _build(tmp_path, SeededEmbedder())
    second_fake = SeededEmbedder()
    _, report = _build(tmp_path, second_fake)
    assert second_fake.batches == 0
    assert report.embedding_calls == 0
    client = QdrantClient(path=str(tmp_path / "qdrant"))
    try:
        assert client.count(COLLECTION).count == len(_chunks())
    finally:
        client.close()
