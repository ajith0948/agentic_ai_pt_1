"""Builds the local Qdrant index over the KB chunks (ARCHITECTURE §9, TASKS T4.4).

One collection, ``kb``, with a dense vector (768, cosine) and a sparse vector (IDF modifier). Each
chunk becomes one point. Its id is a UUID derived from ``chunk_id``, and its payload holds the
chunk fields that retrieval filters on (source, ref_id, tactics, deprecated) along with the text.
The collection is rebuilt on every run. Dense vectors come from :class:`CachedEmbedder`, so an
unchanged corpus costs no embedding calls.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from pathlib import Path

from qdrant_client import QdrantClient, models

from warden.kb.embeddings import EMBED_DIMS, CachedEmbedder
from warden.kb.sparse import encode
from warden.models.evidence import KBChunk
from warden.models.kb import IndexReport
from warden.paths import WardenPaths

COLLECTION = "kb"
# A second, explicitly-named collection for the isolated local-embedding path (2026-10-24 follow-on
# directive, Task 3): never written by any call that omits ``collection``, so the production ``kb``
# collection above is structurally unreachable from that code path.
LOCAL_COLLECTION = "kb_local"
# A third, explicitly-named collection for the persistent content-enrichment experiment
# (2026-10-25 "adopt the validated local KB enrichment" directive): never read by the production
# dispatch (`kb_server.py::_kb_target` only knows COLLECTION/LOCAL_COLLECTION) -- used only by the
# experiment's own build script and its validation tests, pending a separately-authorized
# decision to adopt it.
ENRICHED_COLLECTION = "kb_local_enriched"
DENSE = "dense"
SPARSE = "sparse"
_UPSERT_BATCH = 256


def point_id(chunk_id: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, chunk_id))


def build_index(
    chunks: Sequence[KBChunk],
    embedder: CachedEmbedder,
    qdrant_dir: Path,
    *,
    collection: str = COLLECTION,
) -> IndexReport:
    """Rebuild ``collection`` in place at ``qdrant_dir``. Deleting/recreating only that named
    collection -- never every collection at ``qdrant_dir`` -- is what makes a differently-named
    ``collection`` (e.g. :data:`LOCAL_COLLECTION`) non-destructive to any other collection already
    stored at the same path, including the default :data:`COLLECTION`."""
    calls_before = embedder.calls
    texts_before = embedder.embedded
    dense = embedder.documents([chunk.text for chunk in chunks])
    WardenPaths.ensure_dir(qdrant_dir)
    client = QdrantClient(path=str(qdrant_dir))
    try:
        if client.collection_exists(collection):
            client.delete_collection(collection)
        client.create_collection(
            collection_name=collection,
            vectors_config={
                DENSE: models.VectorParams(size=EMBED_DIMS, distance=models.Distance.COSINE)
            },
            sparse_vectors_config={SPARSE: models.SparseVectorParams(modifier=models.Modifier.IDF)},
            metadata={"embedding_model": embedder.model, "embedding_dims": EMBED_DIMS},
        )
        points = [_point(chunk, vector) for chunk, vector in zip(chunks, dense, strict=True)]
        for start in range(0, len(points), _UPSERT_BATCH):
            client.upsert(collection, points=points[start : start + _UPSERT_BATCH])
        stored = client.count(collection, exact=True).count
    finally:
        client.close()
    return IndexReport(
        collection=collection,
        chunks=len(chunks),
        points=stored,
        embedding_calls=embedder.calls - calls_before,
        texts_embedded=embedder.embedded - texts_before,
        embedding_model=embedder.model,
        qdrant_path=str(qdrant_dir),
    )


def _point(chunk: KBChunk, dense: Sequence[float]) -> models.PointStruct:
    indices, values = encode(chunk.text)
    return models.PointStruct(
        id=point_id(chunk.chunk_id),
        vector={
            DENSE: list(dense),
            SPARSE: models.SparseVector(indices=indices, values=values),
        },
        payload=chunk.model_dump(mode="json"),
    )
