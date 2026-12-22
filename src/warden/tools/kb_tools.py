"""The ``kb.search`` tool: hybrid retrieval, answered from the cache (ARCHITECTURE §10, TASKS T5.1).

The query is embedded through ``CachedEmbedder``. A query whose vector is not cached is refused
rather than sent to the provider. The index is opened for one call and closed after it, because
Qdrant's local mode takes a directory lock, and another process such as ``warden kb recall`` must be
able to open the index too.
"""

from __future__ import annotations

from pathlib import Path

from warden.kb.embeddings import CachedEmbedder, EmbeddingError
from warden.kb.indexer import COLLECTION
from warden.kb.retriever import RetrievalError, hybrid_search, open_index
from warden.models.tools import KBSearchResult
from warden.tools.args import QueryText, TopK, validated
from warden.tools.case import ToolRefusedError


def kb_search(
    index_dir: Path,
    embedder: CachedEmbedder,
    *,
    query: str,
    k: int,
    collection: str = COLLECTION,
) -> KBSearchResult:
    text = validated(QueryText, query)
    top = validated(TopK, k)
    try:
        client = open_index(index_dir, embedder.model, collection=collection)
    except RetrievalError as exc:
        raise ToolRefusedError(str(exc)) from exc
    try:
        hits = hybrid_search(client, embedder, text, limit=top, collection=collection)
    except EmbeddingError as exc:
        raise ToolRefusedError(f"query not answered: {exc}") from exc
    except RetrievalError as exc:
        raise ToolRefusedError(str(exc)) from exc
    finally:
        client.close()
    return KBSearchResult(hits=hits)
