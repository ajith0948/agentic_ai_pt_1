"""Dense embeddings for the knowledge base, cached on disk (ARCHITECTURE §9, TASKS T4.4).

The model comes from the ``embeddings`` role in ``config/models.yaml`` (never named here). Chunks
are embedded as ``RETRIEVAL_DOCUMENT`` and queries as ``RETRIEVAL_QUERY``. Each vector is cached in
``data/kb/embeddings.sqlite``, keyed by SHA-256 over (model, dimensions, task type, text). The task
type is part of the key because the same text gets different vectors for documents and queries.
Every failure raises :class:`EmbeddingError`, so the build stops rather than indexing a gap.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from array import array
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Final, Literal, Protocol

import httpx
from google import genai
from google.genai import errors as genai_errors
from google.genai import types
from pydantic import SecretStr
from tenacity import Retrying, retry_if_exception, stop_after_attempt, wait_exponential

from warden.llm.providers import OLLAMA_BASE_URL, load_models_config
from warden.models.config_models import ROLE_NOT_CONFIGURED, ModelRoute
from warden.paths import WardenPaths
from warden.settings import Settings

EMBED_DIMS: Final = 768
# 5 texts per request. A 100-text batch (about 30k tokens) hit the per-minute quota on 2026-10-03,
# and 25-text batches hit it again on 2026-10-04, so the build now sends small batches.
MAX_BATCH: Final = 5
# A pause between consecutive batches keeps a build under the per-minute token quota.
BATCH_PAUSE_S: Final = 4.0
RATE_LIMIT_ATTEMPTS: Final = 6
_SQL_CHUNK: Final = 500
TaskType = Literal["RETRIEVAL_DOCUMENT", "RETRIEVAL_QUERY"]
DOCUMENT: Final[TaskType] = "RETRIEVAL_DOCUMENT"
QUERY: Final[TaskType] = "RETRIEVAL_QUERY"


class EmbeddingError(RuntimeError):
    """An embedding request failed, or its reply has the wrong count or size. Fail closed."""


KeySlot = Literal["primary", "extra"]


def embedding_key(settings: Settings, slot: KeySlot) -> SecretStr | None:
    """The key the embeddings build uses. ``extra`` never falls back to the primary key."""
    return settings.gemini_api_key_extra if slot == "extra" else settings.gemini_api_key


class Embedder(Protocol):
    def embed(self, texts: list[str], task_type: str) -> list[list[float]]: ...


class GeminiEmbedder:
    """The Gemini embedding endpoint for one route. ``client`` is injectable for tests."""

    def __init__(
        self,
        route: ModelRoute,
        *,
        api_key: SecretStr | None = None,
        client: Any = None,
    ) -> None:
        self._model = route.model
        if client is not None:
            self._client = client
            return
        if api_key is None:
            raise EmbeddingError("no Gemini API key configured for embeddings")
        self._client = genai.Client(
            api_key=api_key.get_secret_value(),
            http_options=types.HttpOptions(timeout=int(route.timeout_s * 1000)),
        )

    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        try:
            response = self._send(texts, task_type)
        except Exception as exc:  # the SDK raises several types; all of them fail closed
            code = getattr(exc, "code", None)
            detail = f"{type(exc).__name__} {code}" if code is not None else type(exc).__name__
            raise EmbeddingError(f"embedding request failed ({detail})") from exc
        return [list(item.values) for item in response.embeddings]

    def _send(self, texts: list[str], task_type: str) -> Any:
        """One request. A 429 is retried with backoff, up to ``RATE_LIMIT_ATTEMPTS``; anything else
        is raised at once."""
        retrying = Retrying(
            retry=retry_if_exception(_rate_limited),
            stop=stop_after_attempt(RATE_LIMIT_ATTEMPTS),
            wait=wait_exponential(multiplier=5, min=5, max=60),
            sleep=_sleep,
            reraise=True,
        )
        for attempt in retrying:
            with attempt:
                return self._client.models.embed_content(
                    model=self._model,
                    # One Content per text: a bare list of strings is folded into one embedding by
                    # gemini-embedding-2, so the reply would not hold one vector per text.
                    contents=[types.Content(parts=[types.Part(text=text)]) for text in texts],
                    config=types.EmbedContentConfig(
                        task_type=task_type, output_dimensionality=EMBED_DIMS
                    ),
                )
        raise AssertionError("unreachable: Retrying either returns or re-raises")


class OllamaEmbedder:
    """A local Ollama embedding model (2026-10-24 directive: genuinely local KB retrieval, no
    Gemini/Groq/OpenRouter, no external call). No API key, same local daemon the chat roles
    already use (``OLLAMA_BASE_URL``, TECH_DECISIONS ADR-019). ``client`` is injectable for
    tests, the same pattern :class:`GeminiEmbedder` uses for its SDK client.

    Ollama's ``/api/embed`` endpoint has no document/query task-type distinction the way Gemini's
    does -- ``task_type`` is accepted only to satisfy the :class:`Embedder` protocol and is never
    sent.

    **Tried and measured, not applied (2026-10-24 "improve local retrieval quality" directive):**
    Nomic's own model card for ``nomic-embed-text`` documents ``search_document: ``/
    ``search_query: `` task-instruction prefixes and says omitting them degrades retrieval
    quality. Adding them was implemented and measured on this project's real 50-query KB
    benchmark: Recall@5 *dropped* from 0.800 to 0.760 (1 of the 10 known misses fixed, 3 new
    regressions on previously-correct queries) -- see TECH_DECISIONS.md's "Fourth follow-on
    decision" for the full numbers. The theoretically-documented behaviour did not hold for this
    corpus with the small (137M-parameter, Q4/F16-quantised) Ollama build of the model, so this
    class deliberately does **not** prefix. Do not re-add it without a fresh, equally real
    measurement against the same benchmark.
    """

    def __init__(
        self,
        model: str,
        *,
        base_url: str = OLLAMA_BASE_URL,
        client: httpx.Client | None = None,
        timeout_s: float = 120.0,
    ) -> None:
        self._model = model
        self._client = (
            client if client is not None else httpx.Client(base_url=base_url, timeout=timeout_s)
        )

    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        try:
            response = self._client.post("/api/embed", json={"model": self._model, "input": texts})
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise EmbeddingError(f"ollama embedding request failed ({type(exc).__name__})") from exc
        embeddings = data.get("embeddings")
        if not isinstance(embeddings, list) or len(embeddings) != len(texts):
            raise EmbeddingError("ollama embedding reply missing or malformed 'embeddings'")
        return embeddings


def local_embedder(paths: WardenPaths, *, embeddings_db: Path | None = None) -> CachedEmbedder:
    """The ``embeddings_local`` role (Ollama only, fails closed on any other provider), behind
    its own isolated vector cache -- never the production ``embeddings`` role or
    ``paths.kb_embeddings_db`` (2026-10-24 "activate the local KB safely" directive). Shared by
    ``cli.py``'s ``kb build-local``/``kb recall-local`` and ``tools/servers/kb_server.py``'s
    local-only ``search`` branch, so there is exactly one place that decides what "the local
    embedder" means. No settings/key is needed: Ollama is keyless.

    ``embeddings_db`` defaults to ``paths.kb_local_embeddings_db`` (every existing caller's
    unchanged behaviour). Passing ``paths.kb_local_enriched_embeddings_db`` (2026-10-25 "final
    end-to-end integration" directive, Task A) backs the same Ollama route with the enriched
    index's own, already-isolated cache instead -- still never the baseline's or production's.
    """
    config = load_models_config(paths.config / "models.yaml")
    chain = config.roles.get("embeddings_local")
    if not chain:
        raise EmbeddingError(ROLE_NOT_CONFIGURED)
    route = chain[0]
    if route.provider != "ollama":
        raise EmbeddingError(
            f"embeddings_local role must use provider 'ollama', got {route.provider!r}"
        )
    cache_path = embeddings_db if embeddings_db is not None else paths.kb_local_embeddings_db
    return CachedEmbedder(
        OllamaEmbedder(route.model), EmbeddingCache(cache_path), model=route.model
    )


def _rate_limited(exc: BaseException) -> bool:
    return isinstance(exc, genai_errors.ClientError) and exc.code == 429


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


class EmbeddingCache:
    """SQLite store of float32 vectors keyed by a SHA-256 of the request."""

    def __init__(self, path: Path) -> None:
        WardenPaths.ensure_parent(path)
        self._db = sqlite3.connect(path)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS embeddings "
            "(key TEXT PRIMARY KEY, dims INTEGER NOT NULL, vector BLOB NOT NULL)"
        )
        self._db.commit()

    def get_many(self, keys: Iterable[str]) -> dict[str, list[float]]:
        wanted = list(keys)
        found: dict[str, list[float]] = {}
        for start in range(0, len(wanted), _SQL_CHUNK):
            batch = wanted[start : start + _SQL_CHUNK]
            marks = ",".join("?" * len(batch))
            # Only "?" placeholders are interpolated; every key is bound as a parameter.
            query = f"SELECT key, vector FROM embeddings WHERE key IN ({marks})"  # noqa: S608
            for key, blob in self._db.execute(query, batch):
                found[key] = list(array("f", blob))
        return found

    def put_many(self, vectors: dict[str, list[float]]) -> None:
        rows = [(key, len(vec), array("f", vec).tobytes()) for key, vec in vectors.items()]
        self._db.executemany(
            "INSERT OR REPLACE INTO embeddings (key, dims, vector) VALUES (?, ?, ?)", rows
        )
        self._db.commit()

    def close(self) -> None:
        self._db.close()


class CachedEmbedder:
    """Returns one vector per input text, calling the provider only for texts not yet cached.

    ``calls`` counts provider requests and ``embedded`` counts texts sent, so a run can assert that
    a rebuild over unchanged chunks makes no embedding calls at all.
    """

    def __init__(
        self,
        embedder: Embedder,
        cache: EmbeddingCache,
        *,
        model: str,
        dims: int = EMBED_DIMS,
    ) -> None:
        self._embedder = embedder
        self._cache = cache
        self._model = model
        self._dims = dims
        self.calls = 0
        self.embedded = 0

    @property
    def model(self) -> str:
        return self._model

    def documents(self, texts: list[str]) -> list[list[float]]:
        return self._embed(texts, DOCUMENT)

    def queries(self, texts: list[str]) -> list[list[float]]:
        return self._embed(texts, QUERY)

    def _key(self, text: str, task_type: str) -> str:
        payload = json.dumps([self._model, self._dims, task_type, text], ensure_ascii=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        keys = [self._key(text, task_type) for text in texts]
        pending: dict[str, str] = {}
        for key, text in zip(keys, texts, strict=True):
            pending.setdefault(key, text)
        found = self._cache.get_many(keys)
        todo = [(key, text) for key, text in pending.items() if key not in found]
        for start in range(0, len(todo), MAX_BATCH):
            if start:
                _sleep(BATCH_PAUSE_S)
            batch = todo[start : start + MAX_BATCH]
            vectors = self._request([text for _, text in batch], task_type)
            fresh = {key: vector for (key, _), vector in zip(batch, vectors, strict=True)}
            self._cache.put_many(fresh)
            found.update(fresh)
        return [found[key] for key in keys]

    def _request(self, texts: list[str], task_type: str) -> list[list[float]]:
        try:
            vectors = self._embedder.embed(texts, task_type)
        except EmbeddingError:
            raise
        except Exception as exc:
            raise EmbeddingError(f"embedding request failed ({type(exc).__name__})") from exc
        self.calls += 1
        self.embedded += len(texts)
        if len(vectors) != len(texts):
            raise EmbeddingError(
                f"embedding count mismatch: expected {len(texts)}, got {len(vectors)}"
            )
        for vector in vectors:
            if len(vector) != self._dims:
                raise EmbeddingError(
                    f"embedding dimension mismatch: expected {self._dims}, got {len(vector)}"
                )
        return vectors
