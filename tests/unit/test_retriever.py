"""Hybrid retrieval, the behaviour map and Recall@5 (ARCHITECTURE §9, TASKS T4.5). Test-first.

The synthetic tests use seeded vectors and a fake embedder, so no test touches the network. The
real-index test reads cached query vectors only: a cache miss fails it rather than calling the
provider. It is skipped when the index or the chunks are not built.
"""

from __future__ import annotations

import random
import re
from pathlib import Path

import pytest

from warden.kb.atlas_loader import load_atlas_entries
from warden.kb.embeddings import EMBED_DIMS, CachedEmbedder, EmbeddingCache
from warden.kb.indexer import LOCAL_COLLECTION, build_index
from warden.kb.retriever import (
    PREFETCH,
    RetrievalError,
    distinct_refs,
    evaluate_recall,
    hybrid_search,
    load_behavior_map,
    load_eval_cases,
    open_index,
)
from warden.llm.providers import load_models_config
from warden.models.evidence import KBChunk
from warden.models.field_analysis import BehaviorTag
from warden.models.kb import EvalCase, KBHit, RecallReport
from warden.paths import get_paths

REAL = get_paths()
CHUNKS = REAL.kb_chunks_file
EVAL_FILE = REAL.fixtures / "kb_retrieval_queries.yaml"
MAP_FILE = REAL.config / "behavior_technique_map.yaml"
# Revoked in ATT&CK v19.2 (see config/behavior_technique_map.yaml); none may be mapped or queried.
REVOKED = {"T1562", "T1562.001", "T1562.002", "T1070.001"}
ID_IN_TEXT = re.compile(r"\bT1\d{3}|AML\.T0051")

needs_chunks = pytest.mark.skipif(
    not CHUNKS.exists(), reason="KB chunks not built (run `warden kb build`)"
)
needs_index = pytest.mark.skipif(
    not (CHUNKS.exists() and REAL.qdrant_dir.exists()),
    reason="Qdrant index not built (run `warden kb build`)",
)


class SeededEmbedder:
    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        return [_vector(text) for text in texts]


class CacheOnly:
    """Stands in for the provider. Any call is a cache miss, and the cache wrapper reports it."""

    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        raise AssertionError("query vector not cached; run `warden kb recall` first")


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


def _build(tmp_path: Path, model: str = "test-model") -> Path:
    """Build a small index under ``tmp_path/qdrant`` with seeded vectors and return that path."""
    cache = EmbeddingCache(tmp_path / "embeddings.sqlite")
    embedder = CachedEmbedder(SeededEmbedder(), cache, model=model)
    qdrant_dir = tmp_path / "qdrant"
    build_index(_chunks(), embedder, qdrant_dir)
    return qdrant_dir


def _query_embedder(tmp_path: Path) -> CachedEmbedder:
    cache = EmbeddingCache(tmp_path / "queries.sqlite")
    return CachedEmbedder(SeededEmbedder(), cache, model="test-model")


def _known_refs() -> dict[str, set[str]]:
    """ref_ids by source, read from the built chunks. Only active ATT&CK techniques are chunked."""
    refs: dict[str, set[str]] = {"attack": set(), "atlas": set(), "sigma": set()}
    for line in CHUNKS.read_text(encoding="utf-8").splitlines():
        chunk = KBChunk.model_validate_json(line)
        refs[chunk.source].add(chunk.ref_id)
    return refs


def _atlas_ids() -> set[str]:
    return {entry.technique_id for entry in load_atlas_entries(REAL.atlas_entries_file)}


def _map() -> dict[BehaviorTag, list[str]]:
    return load_behavior_map(MAP_FILE)


def _cases() -> list[EvalCase]:
    return load_eval_cases(EVAL_FILE)


def _misses(report: RecallReport) -> str:
    return "; ".join(
        f"{r.query!r} expected {r.expected} got {r.retrieved}" for r in report.results if not r.hit
    )


# --- behaviour map -------------------------------------------------------------------------------


def test_every_behavior_tag_has_an_entry() -> None:
    assert set(_map()) == set(BehaviorTag)


def test_no_mapping_uses_a_revoked_technique() -> None:
    used = {ref for refs in _map().values() for ref in refs}
    assert not used & REVOKED


def test_only_the_benign_and_none_tags_map_to_nothing() -> None:
    empty = {tag for tag, refs in _map().items() if not refs}
    assert empty == {BehaviorTag.BENIGN_ADMIN_PATTERN, BehaviorTag.NONE}


def test_the_analyst_and_authority_tags_map_to_atlas_prompt_injection() -> None:
    mapping = _map()
    for tag in (BehaviorTag.ADDRESSES_AI_OR_ANALYST, BehaviorTag.CLAIMS_AUTHORITY):
        assert mapping[tag], tag
        assert all(ref.startswith("AML.T0051.") for ref in mapping[tag]), tag


@needs_chunks
def test_every_mapped_id_is_an_active_attack_technique_or_a_known_atlas_entry() -> None:
    refs = _known_refs()
    atlas = _atlas_ids()
    for tag, mapped in _map().items():
        for ref in mapped:
            assert ref in refs["attack"] or ref in atlas, f"{tag}: {ref} is not active"


def test_a_behavior_map_missing_a_tag_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "map.yaml"
    path.write_text("mapping:\n  none: []\n", encoding="utf-8")
    with pytest.raises(RetrievalError, match="missing"):
        load_behavior_map(path)


def test_a_behavior_map_with_an_unknown_tag_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "map.yaml"
    lines = [f"  {tag.value}: []" for tag in BehaviorTag] + ["  not_a_tag: []"]
    path.write_text("mapping:\n" + "\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(RetrievalError, match=r"not_a_tag|unknown|invalid"):
        load_behavior_map(path)


# --- evaluation set ------------------------------------------------------------------------------


def test_the_eval_set_has_fifty_distinct_labelled_queries() -> None:
    cases = _cases()
    assert len(cases) == 50
    assert all(case.expected for case in cases)
    assert len({case.query for case in cases}) == 50


def test_no_query_names_a_technique_id() -> None:
    # A query that names its own answer would test string matching, not retrieval.
    leaked = [case.query for case in _cases() if ID_IN_TEXT.search(case.query)]
    assert leaked == []


@needs_chunks
def test_every_expected_id_in_the_eval_set_is_active() -> None:
    refs = _known_refs()
    atlas = _atlas_ids()
    for case in _cases():
        for ref in case.expected:
            assert ref in refs["attack"] or ref in atlas, f"{case.query!r}: {ref}"


# --- retrieval, synthetic index ------------------------------------------------------------------


def test_an_exact_technique_id_query_ranks_that_technique_first(tmp_path: Path) -> None:
    client = open_index(_build(tmp_path), "test-model")
    try:
        hits = hybrid_search(client, _query_embedder(tmp_path), "T1059.001", limit=3)
    finally:
        client.close()
    assert hits[0].ref_id == "T1059.001"


def test_a_source_filter_returns_only_that_source(tmp_path: Path) -> None:
    client = open_index(_build(tmp_path), "test-model")
    try:
        hits = hybrid_search(
            client, _query_embedder(tmp_path), "prompt injection", limit=10, sources=["atlas"]
        )
    finally:
        client.close()
    assert hits
    assert {hit.source for hit in hits} == {"atlas"}


def test_a_query_of_only_stop_words_still_returns_dense_hits(tmp_path: Path) -> None:
    client = open_index(_build(tmp_path), "test-model")
    try:
        hits = hybrid_search(client, _query_embedder(tmp_path), "the and of", limit=10)
    finally:
        client.close()
    assert len(hits) == len(_chunks())


def test_distinct_refs_keeps_rank_order_and_stops_at_k() -> None:
    def hit(ref: str, n: int) -> KBHit:
        chunk_id = f"attack:{ref}:{n}"
        return KBHit(chunk_id=chunk_id, source="attack", ref_id=ref, title=ref, score=1.0)

    hits = [hit("T1059.001", 0), hit("T1059.001", 1), hit("T1003", 0), hit("T1082", 0)]
    assert distinct_refs(hits, 2) == ["T1059.001", "T1003"]


def test_recall_counts_queries_with_an_expected_id_in_the_top_k(tmp_path: Path) -> None:
    client = open_index(_build(tmp_path), "test-model")
    cases = [
        EvalCase(query="T1059.001", expected=["T1059.001"]),
        EvalCase(query="T1003", expected=["T9999"]),
    ]
    try:
        report = evaluate_recall(client, _query_embedder(tmp_path), cases, k=5)
    finally:
        client.close()
    assert report.queries == 2
    assert report.hits == 1
    assert report.recall_at_k == 0.5
    assert report.embedding_model == "test-model"


def test_opening_a_missing_index_is_refused(tmp_path: Path) -> None:
    with pytest.raises(RetrievalError, match="not built"):
        open_index(tmp_path / "absent", "test-model")


def test_opening_an_index_built_with_another_model_is_refused(tmp_path: Path) -> None:
    qdrant_dir = _build(tmp_path)
    with pytest.raises(RetrievalError, match="model"):
        open_index(qdrant_dir, "another-model")


# --- a second, explicitly-named collection (2026-10-24 follow-on directive) -----------------------


def _other_chunk() -> KBChunk:
    return KBChunk(
        chunk_id="attack:T1486:0",
        source="attack",
        ref_id="T1486",
        title="T1486 Data Encrypted for Impact",
        text="T1486 Data Encrypted for Impact\nRansomware encrypts data for impact.",
        tactics=["TA0040"],
    )


def test_a_second_named_collection_at_the_same_path_leaves_the_default_one_untouched(
    tmp_path: Path,
) -> None:
    """``LOCAL_COLLECTION`` is a genuinely separate collection, not an alias: building it at the
    same ``qdrant_dir`` as the default ``kb`` collection must neither delete nor alter it."""
    qdrant_dir = _build(tmp_path)  # writes the default collection with _chunks(), model test-model
    local_cache = EmbeddingCache(tmp_path / "local_embeddings.sqlite")
    local_embedder = CachedEmbedder(SeededEmbedder(), local_cache, model="local-test-model")
    build_index([_other_chunk()], local_embedder, qdrant_dir, collection=LOCAL_COLLECTION)

    default_client = open_index(qdrant_dir, "test-model")
    try:
        default_hits = hybrid_search(
            default_client, _query_embedder(tmp_path), "the and of", limit=10
        )
    finally:
        default_client.close()
    assert {hit.chunk_id for hit in default_hits} == {c.chunk_id for c in _chunks()}

    local_client = open_index(qdrant_dir, "local-test-model", collection=LOCAL_COLLECTION)
    try:
        local_hits = hybrid_search(
            local_client, local_embedder, "T1486", limit=10, collection=LOCAL_COLLECTION
        )
    finally:
        local_client.close()
    assert {hit.chunk_id for hit in local_hits} == {_other_chunk().chunk_id}


def test_opening_the_default_collection_name_against_only_a_local_build_is_refused(
    tmp_path: Path,
) -> None:
    """A caller that forgets ``collection=LOCAL_COLLECTION`` must fail closed, not silently read
    (or appear to read) the wrong, nonexistent collection."""
    qdrant_dir = tmp_path / "qdrant"
    cache = EmbeddingCache(tmp_path / "embeddings.sqlite")
    embedder = CachedEmbedder(SeededEmbedder(), cache, model="local-test-model")
    build_index([_other_chunk()], embedder, qdrant_dir, collection=LOCAL_COLLECTION)
    with pytest.raises(RetrievalError, match="kb"):
        open_index(qdrant_dir, "local-test-model")


# --- real index ----------------------------------------------------------------------------------


@needs_index
def test_recall_at_five_on_the_real_index_reaches_point_eight() -> None:
    route = load_models_config(REAL.config / "models.yaml").roles["embeddings"][0]
    embedder = CachedEmbedder(CacheOnly(), EmbeddingCache(REAL.kb_embeddings_db), model=route.model)
    client = open_index(REAL.qdrant_dir, route.model)
    try:
        report = evaluate_recall(client, embedder, _cases(), k=5)
    finally:
        client.close()
    assert report.queries == 50
    assert embedder.calls == 0
    assert report.recall_at_k >= 0.8, f"Recall@5 {report.recall_at_k:.3f}: {_misses(report)}"


def test_prefetch_depth_matches_the_measured_fusion_configuration() -> None:
    """PREFETCH=20 with Qdrant's native, equally-weighted RRF fusion was measured against the
    real 50-query local benchmark (2026-10-24 "next local retrieval improvement" directive):
    every alternative tried -- a sparse-weighted fusion, a deeper prefetch, or both -- traded the
    fixable misses for an equal or greater number of new regressions, netting to 0.800 at best
    and 0.760 at worst, never an improvement (TECH_DECISIONS.md's "Fifth follow-on decision").
    This pins the value actually measured so a future change to it is caught here and
    re-measured against the real benchmark, not assumed to help."""
    assert PREFETCH == 20


def test_enriching_a_chunks_text_preserves_its_evidence_reference_identity() -> None:
    """The 2026-10-25 "local knowledge-base content enrichment" directive's experimental corpus
    appends terminology/synonyms to a handful of chunks' ``text`` via
    ``chunk.model_copy(update={"text": ...})`` -- never touching any other field. This pins that
    the chunk's evidence-reference identity (chunk_id, source, ref_id, url) is unaffected by that
    operation, so an enriched chunk still resolves to the same real technique a human or
    downstream agent would expect from its id."""
    original = KBChunk(
        chunk_id="attack:T1059.001:0",
        source="attack",
        ref_id="T1059.001",
        title="T1059.001 PowerShell",
        text="T1059.001 PowerShell\nAdversaries abuse PowerShell for execution.",
        tactics=["TA0002"],
        url="https://attack.mitre.org/techniques/T1059/001/",
    )
    enriched = original.model_copy(update={"text": original.text + "\nAlso known as -enc."})
    assert enriched.chunk_id == original.chunk_id
    assert enriched.source == original.source
    assert enriched.ref_id == original.ref_id
    assert enriched.url == original.url
    assert enriched.tactics == original.tactics
    assert enriched.text != original.text
