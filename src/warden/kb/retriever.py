"""Hybrid retrieval, the behaviour map and the Recall@5 check (ARCHITECTURE §9, TASKS T4.5).

A query runs two prefetches in Qdrant, one dense and one sparse, and the two rankings are fused with
reciprocal rank fusion. Queries come from code or from the labelled eval set, never from log text.
Every failure raises :class:`RetrievalError`, so a missing index or a malformed map stops the caller
rather than returning an empty answer.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError
from qdrant_client import QdrantClient, models

from warden.kb.embeddings import CachedEmbedder
from warden.kb.indexer import COLLECTION, DENSE, SPARSE
from warden.kb.sparse import encode
from warden.models.field_analysis import BehaviorTag
from warden.models.kb import BehaviorTechniqueMap, EvalCase, EvalQueryResult, KBHit, RecallReport

PREFETCH = 20  # candidates per leg before fusion
# Weighted-fusion/deeper-prefetch variants tried against the real local KB benchmark never beat
# this value (2026-10-24 "next local retrieval improvement" directive; TECH_DECISIONS.md's "Fifth
# follow-on decision") -- any change here should be re-measured against that benchmark, not
# assumed to help.
EVAL_POOL = 20  # chunks read per eval query, enough to find the top-k distinct references
RECALL_TARGET = 0.8  # TASKS T4.5 "done when": Recall@5 on the 50 labelled queries


class RetrievalError(RuntimeError):
    """The index, the eval set or the behaviour map is missing or malformed. Fail closed."""


def open_index(
    qdrant_dir: Path, embedding_model: str, *, collection: str = COLLECTION
) -> QdrantClient:
    """Open the local index. Refuses a missing index, or one built with a different model."""
    if not qdrant_dir.exists():
        hint = "kb build" if collection == COLLECTION else "kb build-local"
        raise RetrievalError(f"KB index not built at {qdrant_dir} (run `warden {hint}`)")
    client = QdrantClient(path=str(qdrant_dir))
    try:
        _check_index(client, qdrant_dir, embedding_model, collection)
    except RetrievalError:
        client.close()
        raise
    return client


def _check_index(
    client: QdrantClient, qdrant_dir: Path, embedding_model: str, collection: str
) -> None:
    if not client.collection_exists(collection):
        raise RetrievalError(f"collection '{collection}' is missing in {qdrant_dir}; rebuild it")
    metadata = client.get_collection(collection).config.metadata or {}
    built_with = metadata.get("embedding_model")
    if built_with != embedding_model:
        raise RetrievalError(
            f"index was built with model {built_with!r}, not {embedding_model!r}; "
            "rebuild it, or query with the model it was built with"
        )


def hybrid_search(
    client: QdrantClient,
    embedder: CachedEmbedder,
    query: str,
    *,
    limit: int = 10,
    sources: Sequence[str] | None = None,
    collection: str = COLLECTION,
) -> list[KBHit]:
    """The top ``limit`` chunks for one query, fused from dense and sparse rankings."""
    dense = embedder.queries([query])[0]
    return _search(client, dense, query, limit=limit, sources=sources, collection=collection)


def _search(
    client: QdrantClient,
    dense: Sequence[float],
    query: str,
    *,
    limit: int,
    sources: Sequence[str] | None,
    collection: str = COLLECTION,
) -> list[KBHit]:
    query_filter = _source_filter(sources)
    indices, values = encode(query)
    if indices:
        prefetch = [
            models.Prefetch(query=list(dense), using=DENSE, limit=PREFETCH, filter=query_filter),
            models.Prefetch(
                query=models.SparseVector(indices=indices, values=values),
                using=SPARSE,
                limit=PREFETCH,
                filter=query_filter,
            ),
        ]
        response = client.query_points(
            collection,
            prefetch=prefetch,
            query=models.FusionQuery(fusion=models.Fusion.RRF),
            query_filter=query_filter,
            limit=limit,
        )
    else:
        # A query made only of stop-words has no sparse terms, so only the dense leg runs.
        response = client.query_points(
            collection,
            query=list(dense),
            using=DENSE,
            query_filter=query_filter,
            limit=limit,
        )
    return [_hit(point) for point in response.points]


def _source_filter(sources: Sequence[str] | None) -> models.Filter | None:
    if sources is None:
        return None
    if not sources:
        raise RetrievalError("an empty source list would match nothing; pass None for every source")
    return models.Filter(
        must=[models.FieldCondition(key="source", match=models.MatchAny(any=list(sources)))]
    )


def _hit(point: models.ScoredPoint) -> KBHit:
    payload: dict[str, Any] = point.payload or {}
    return KBHit(
        chunk_id=payload["chunk_id"],
        source=payload["source"],
        ref_id=payload["ref_id"],
        title=payload["title"],
        score=point.score,
    )


def distinct_refs(hits: Sequence[KBHit], k: int) -> list[str]:
    """The first ``k`` distinct ref_ids in rank order. One technique can own several chunks."""
    refs: list[str] = []
    for hit in hits:
        if hit.ref_id not in refs:
            refs.append(hit.ref_id)
            if len(refs) == k:
                break
    return refs


def evaluate_recall(
    client: QdrantClient,
    embedder: CachedEmbedder,
    cases: Sequence[EvalCase],
    *,
    k: int = 5,
    collection: str = COLLECTION,
) -> RecallReport:
    """Recall@k: the share of queries with an expected id among the top ``k`` distinct references.

    All query texts are embedded in one call, so the embedder paces them in batches. A query is
    never embedded alone, because each lone call would send a request with no pause before it.
    """
    if not cases:
        raise RetrievalError("no evaluation queries to score")
    vectors = embedder.queries([case.query for case in cases])
    results: list[EvalQueryResult] = []
    for case, dense in zip(cases, vectors, strict=True):
        hits = _search(
            client, dense, case.query, limit=EVAL_POOL, sources=None, collection=collection
        )
        retrieved = distinct_refs(hits, k)
        results.append(
            EvalQueryResult(
                query=case.query,
                expected=list(case.expected),
                retrieved=retrieved,
                hit=any(ref in case.expected for ref in retrieved),
            )
        )
    hit_count = sum(result.hit for result in results)
    return RecallReport(
        k=k,
        queries=len(results),
        hits=hit_count,
        recall_at_k=hit_count / len(results),
        embedding_model=embedder.model,
        results=results,
    )


def load_eval_cases(path: Path) -> list[EvalCase]:
    """The labelled queries in a YAML file with a top-level ``cases`` list."""
    data = _load_yaml(path)
    try:
        return [EvalCase.model_validate(item) for item in data["cases"]]
    except (KeyError, TypeError, ValidationError) as exc:
        raise RetrievalError(f"{path}: invalid evaluation set: {exc}") from exc


def load_behavior_map(path: Path) -> dict[BehaviorTag, list[str]]:
    """Every BehaviorTag -> candidate ids. A missing or unknown tag is refused."""
    data = _load_yaml(path)
    try:
        parsed = BehaviorTechniqueMap.model_validate(data)
    except ValidationError as exc:
        raise RetrievalError(f"{path}: invalid behaviour map: {exc}") from exc
    missing = sorted(tag.value for tag in set(BehaviorTag) - set(parsed.mapping))
    if missing:
        raise RetrievalError(f"{path}: missing tags {missing}")
    return parsed.mapping


def _load_yaml(path: Path) -> Any:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RetrievalError(f"cannot read {path}: {exc}") from exc
