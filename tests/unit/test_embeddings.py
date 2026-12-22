"""Embedding cache and batching for the KB (ARCHITECTURE §9, TASKS T4.4). Test-first.

The fake embedder records every call, so "the second run makes 0 embedding calls" is asserted with
counters rather than by trusting the cache. No test touches the network.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from warden.kb.embeddings import (
    BATCH_PAUSE_S,
    DOCUMENT,
    EMBED_DIMS,
    MAX_BATCH,
    QUERY,
    CachedEmbedder,
    EmbeddingCache,
    EmbeddingError,
    GeminiEmbedder,
    OllamaEmbedder,
)

MODEL = "fake-embedding-model"


@pytest.fixture(autouse=True)
def no_real_pauses(monkeypatch: pytest.MonkeyPatch) -> None:
    """Batch pauses and retry waits are recorded or skipped, never slept through."""
    monkeypatch.setattr("warden.kb.embeddings._sleep", lambda seconds: None)


class FakeEmbedder:
    def __init__(self, dims: int = EMBED_DIMS) -> None:
        self.dims = dims
        self.batches: list[tuple[str, list[str]]] = []

    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        self.batches.append((task_type, list(texts)))
        return [[float(len(text) + index)] * self.dims for index, text in enumerate(texts)]


def _cached(tmp_path: Path, embedder: Any, model: str = MODEL) -> CachedEmbedder:
    cache = EmbeddingCache(tmp_path / "embeddings.sqlite")
    return CachedEmbedder(embedder, cache, model=model)


def test_a_second_run_over_the_same_texts_makes_zero_embedding_calls(tmp_path: Path) -> None:
    texts = [f"chunk number {n}" for n in range(5)]
    first_embedder = FakeEmbedder()
    first = _cached(tmp_path, first_embedder)
    vectors = first.documents(texts)
    assert first.calls == 1
    assert len(first_embedder.batches) == 1

    second_embedder = FakeEmbedder()
    second = _cached(tmp_path, second_embedder)
    again = second.documents(texts)
    assert second.calls == 0
    assert second.embedded == 0
    assert second_embedder.batches == []
    assert again == vectors


def test_uncached_texts_go_out_in_batches_of_at_most_five(tmp_path: Path) -> None:
    # 25-text batches still hit the per-minute quota on 2026-10-04, so batches are 5.
    texts = [f"unique text {n}" for n in range(12)]
    embedder = FakeEmbedder()
    cached = _cached(tmp_path, embedder)
    cached.documents(texts)
    sizes = [len(batch) for _, batch in embedder.batches]
    assert MAX_BATCH == 5
    assert sizes == [5, 5, 2]
    assert cached.calls == 3


def test_consecutive_batches_are_paced_to_stay_under_the_per_minute_quota(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    naps: list[float] = []
    monkeypatch.setattr("warden.kb.embeddings._sleep", naps.append)
    cached = _cached(tmp_path, FakeEmbedder())
    cached.documents([f"paced text {n}" for n in range(12)])  # three batches of at most 5
    assert cached.calls == 3
    assert len(naps) == 2  # a pause between batches, none before the first
    assert all(nap >= BATCH_PAUSE_S for nap in naps)


def test_a_rate_limited_request_is_retried_then_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    from google.genai import errors as genai_errors

    naps: list[float] = []
    monkeypatch.setattr("warden.kb.embeddings._sleep", naps.append)
    attempts = {"count": 0}

    class Limited:
        def embed_content(self, *, contents: list[str], **_: Any) -> Any:
            attempts["count"] += 1
            if attempts["count"] <= 2:
                raise genai_errors.ClientError(429, {"error": {"code": 429}})
            return SimpleNamespace(
                embeddings=[SimpleNamespace(values=[0.2] * EMBED_DIMS) for _ in contents]
            )

    client = SimpleNamespace(models=Limited())
    route = SimpleNamespace(model="gemini-embedding-001", timeout_s=30.0)
    adapter = GeminiEmbedder(route, client=client)  # type: ignore[arg-type]
    vectors = adapter.embed(["x"], DOCUMENT)
    assert attempts["count"] == 3
    assert len(naps) == 2
    assert len(vectors) == 1


def test_the_same_text_as_a_document_and_as_a_query_is_embedded_twice(tmp_path: Path) -> None:
    embedder = FakeEmbedder()
    cached = _cached(tmp_path, embedder)
    cached.documents(["T1059.001 PowerShell"])
    cached.queries(["T1059.001 PowerShell"])
    assert [task for task, _ in embedder.batches] == [DOCUMENT, QUERY]


def test_a_different_model_does_not_reuse_the_cache(tmp_path: Path) -> None:
    _cached(tmp_path, FakeEmbedder()).documents(["same text"])
    other_embedder = FakeEmbedder()
    other = _cached(tmp_path, other_embedder, model="another-model")
    other.documents(["same text"])
    assert other.calls == 1


def test_a_repeated_text_in_one_call_is_sent_once_and_returned_twice(tmp_path: Path) -> None:
    embedder = FakeEmbedder()
    cached = _cached(tmp_path, embedder)
    vectors = cached.documents(["dup", "dup"])
    assert embedder.batches == [(DOCUMENT, ["dup"])]
    assert vectors[0] == vectors[1]


def test_a_vector_of_the_wrong_size_is_refused(tmp_path: Path) -> None:
    with pytest.raises(EmbeddingError, match="dimension"):
        _cached(tmp_path, FakeEmbedder(dims=10)).documents(["short"])


def test_a_reply_with_the_wrong_number_of_vectors_is_refused(tmp_path: Path) -> None:
    class Missing(FakeEmbedder):
        def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
            return []

    with pytest.raises(EmbeddingError, match="count"):
        _cached(tmp_path, Missing()).documents(["one"])


def test_the_gemini_adapter_sends_the_task_type_and_the_fixed_dimension() -> None:
    seen: dict[str, Any] = {}

    class Models:
        def embed_content(self, *, model: str, contents: list[str], config: Any) -> Any:
            seen["model"] = model
            seen["contents"] = contents
            seen["task"] = config.task_type
            seen["dims"] = config.output_dimensionality
            return SimpleNamespace(
                embeddings=[SimpleNamespace(values=[0.1] * EMBED_DIMS) for _ in contents]
            )

    client = SimpleNamespace(models=Models())
    route = SimpleNamespace(model="gemini-embedding-001", timeout_s=30.0)
    adapter = GeminiEmbedder(route, client=client)  # type: ignore[arg-type]
    vectors = adapter.embed(["alpha", "beta"], DOCUMENT)
    assert seen["model"] == "gemini-embedding-001"
    assert seen["task"] == DOCUMENT
    assert seen["dims"] == EMBED_DIMS
    # Each text is its own Content. gemini-embedding-2 folds a bare list of strings into ONE
    # embedding (observed 2026-10-03), so the one-vector-per-text count depends on this shape.
    assert [part.parts[0].text for part in seen["contents"]] == ["alpha", "beta"]
    assert len(vectors) == 2
    assert len(vectors[0]) == EMBED_DIMS


def test_a_provider_error_is_wrapped_as_an_embedding_error() -> None:
    class Boom:
        def embed_content(self, **_: Any) -> Any:
            raise ConnectionError("network down")

    client = SimpleNamespace(models=Boom())
    route = SimpleNamespace(model="gemini-embedding-001", timeout_s=30.0)
    adapter = GeminiEmbedder(route, client=client)  # type: ignore[arg-type]
    with pytest.raises(EmbeddingError):
        adapter.embed(["x"], DOCUMENT)


# --- OllamaEmbedder: a local, keyless provider (2026-10-24 directive). No real network call --
# every test injects a fake client in place of a real httpx.Client, the same pattern the Gemini
# tests above use for the genai SDK client.


class FakeOllamaClient:
    """Stands in for ``httpx.Client``. Records every request; never opens a socket."""

    def __init__(
        self, embeddings: list[list[float]] | None = None, error: Exception | None = None
    ) -> None:
        self._embeddings = embeddings
        self._error = error
        self.requests: list[dict[str, Any]] = []

    def post(self, path: str, *, json: dict[str, Any]) -> httpx.Response:
        self.requests.append({"path": path, "json": json})
        if self._error is not None:
            raise self._error
        request = httpx.Request("POST", "http://localhost:11434" + path)
        return httpx.Response(200, json={"embeddings": self._embeddings}, request=request)


def test_the_ollama_adapter_posts_to_api_embed_without_a_task_prefix() -> None:
    """nomic-embed-text's own model card documents ``search_document:``/``search_query:`` task
    prefixes, but adding them was implemented and measured against this project's real 50-query
    KB benchmark (2026-10-24): Recall@5 *dropped* from 0.800 to 0.760 (TECH_DECISIONS.md's
    "Fourth follow-on decision"). ``OllamaEmbedder`` deliberately does not prefix -- this test
    guards against silently reintroducing it without an equally real measurement."""
    client = FakeOllamaClient(embeddings=[[0.1] * EMBED_DIMS, [0.2] * EMBED_DIMS])
    adapter = OllamaEmbedder("nomic-embed-text", client=client)  # type: ignore[arg-type]
    vectors = adapter.embed(["alpha", "beta"], QUERY)
    assert len(client.requests) == 1
    assert client.requests[0]["path"] == "/api/embed"
    assert client.requests[0]["json"] == {"model": "nomic-embed-text", "input": ["alpha", "beta"]}
    assert vectors == [[0.1] * EMBED_DIMS, [0.2] * EMBED_DIMS]


def test_an_ollama_connection_failure_is_wrapped_as_an_embedding_error() -> None:
    client = FakeOllamaClient(error=httpx.ConnectError("no daemon listening"))
    adapter = OllamaEmbedder("nomic-embed-text", client=client)  # type: ignore[arg-type]
    with pytest.raises(EmbeddingError, match="ollama"):
        adapter.embed(["x"], DOCUMENT)


def test_an_ollama_reply_with_the_wrong_vector_count_is_refused() -> None:
    client = FakeOllamaClient(embeddings=[[0.1] * EMBED_DIMS])  # one vector, two texts requested
    adapter = OllamaEmbedder("nomic-embed-text", client=client)  # type: ignore[arg-type]
    with pytest.raises(EmbeddingError, match="embeddings"):
        adapter.embed(["alpha", "beta"], DOCUMENT)


def test_an_ollama_reply_missing_the_embeddings_field_is_refused() -> None:
    client = FakeOllamaClient(embeddings=None)
    adapter = OllamaEmbedder("nomic-embed-text", client=client)  # type: ignore[arg-type]
    with pytest.raises(EmbeddingError, match="embeddings"):
        adapter.embed(["x"], DOCUMENT)
