"""The ``kb`` MCP server: hybrid search over the knowledge base (ARCHITECTURE §10, TASKS T5.1).

Run with ``python -m warden.tools.servers.kb_server``. The embeddings role's provider decides how
queries are embedded: ``ollama`` uses the local, keyless :class:`OllamaEmbedder` (genuinely local,
no external call -- 2026-10-24 directive); ``gemini`` uses :class:`GeminiEmbedder` if a key is
configured, else the server runs in cache-only mode (a query whose vector is already cached is
answered, any other query is refused with no network call). The index is opened per call, because
Qdrant's local mode takes a lock.

**Local-only mode (2026-10-24 "activate the local KB safely" directive):** when
``Settings.warden_kb_local_only`` is true (env var ``WARDEN_KB_LOCAL_ONLY``), ``search`` answers
only from an isolated local index using the ``embeddings_local`` role's :func:`local_embedder` --
never the production ``embeddings`` role/collection above. Within that mode,
``Settings.warden_kb_local_index`` (env var ``WARDEN_KB_LOCAL_INDEX``, 2026-10-25 "final end-to-end
integration" directive, Task A) picks which isolated index: ``"local"`` (default,
``paths.kb_local_qdrant_dir``/:data:`LOCAL_COLLECTION`) or ``"enriched"``
(``paths.kb_local_enriched_qdrant_dir``/:data:`ENRICHED_COLLECTION`, the persistent, human-reviewed
content-enrichment experiment). All three branches are selected by ``_kb_target`` *before* any call
is made, never tried as a fallback after another fails, so an unreachable Ollama daemon cannot
resolve to (or leave a half-finished reach toward) the production, cloud-embedded collection:
``_search_impl`` re-raises any failure while in local-only mode with an explicit "no cloud fallback
was attempted" message, rather than retrying another branch.
"""

from __future__ import annotations

from pathlib import Path

from mcp.server.fastmcp import FastMCP

from warden.kb.embeddings import (
    CachedEmbedder,
    Embedder,
    EmbeddingCache,
    EmbeddingError,
    GeminiEmbedder,
    OllamaEmbedder,
    local_embedder,
)
from warden.kb.indexer import COLLECTION, ENRICHED_COLLECTION, LOCAL_COLLECTION
from warden.llm.providers import load_models_config
from warden.models.config_models import ROLE_NOT_CONFIGURED, ModelRoute
from warden.models.tools import KBSearchResult
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings, get_settings
from warden.tools.args import QueryText, TopK
from warden.tools.case import ToolRefusedError
from warden.tools.kb_tools import kb_search

mcp = FastMCP("warden-kb")


class _CacheOnly:
    """Stands in for the provider when no key is set. Any cache miss fails closed."""

    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        raise EmbeddingError("no Gemini key set; only cached queries can be answered")


def _embedder_adapter(route: ModelRoute, settings: Settings) -> Embedder:
    """The real embedding provider this role is configured for, fail closed on anything else:
    ``embeddings`` is the only role whose provider also decides which *embedding* API this calls,
    separate from -- and not validated against -- the chat-model providers ``ModelRoute.provider``
    otherwise names, so an unsupported value here must never silently do something unexpected."""
    if route.provider == "ollama":
        return OllamaEmbedder(route.model)
    if route.provider == "gemini":
        if settings.gemini_api_key is not None:
            return GeminiEmbedder(route, api_key=settings.gemini_api_key)
        return _CacheOnly()
    raise EmbeddingError(f"embeddings role does not support provider {route.provider!r}")


def _embedder() -> CachedEmbedder:
    paths = get_paths()
    chain = load_models_config(paths.config / "models.yaml").roles.get("embeddings")
    if not chain:
        raise EmbeddingError(ROLE_NOT_CONFIGURED)
    route = chain[0]
    adapter = _embedder_adapter(route, get_settings())
    return CachedEmbedder(adapter, EmbeddingCache(paths.kb_embeddings_db), model=route.model)


def _kb_target(paths: WardenPaths, settings: Settings) -> tuple[Path, str, CachedEmbedder]:
    """Which Qdrant directory, collection and embedder ``search`` answers from. Local-only mode
    is a separate branch decided here, up front -- ``search``/``_search_impl`` never fall through
    from one branch to the other, so this function alone is what makes "local-only" structural
    rather than a hopeful ordering.

    Within local-only mode, ``warden_kb_local_index`` (2026-10-25 "final end-to-end integration"
    directive, Task A) explicitly picks the baseline ``kb_local`` collection (default -- every
    existing deployment's unchanged behaviour) or the persistent, human-reviewed content-enrichment
    experiment at ``kb_local_enriched`` -- never the production branch below, which this setting is
    never even consulted for.
    """
    if settings.warden_kb_local_only:
        if settings.warden_kb_local_index == "enriched":
            embedder = local_embedder(paths, embeddings_db=paths.kb_local_enriched_embeddings_db)
            return paths.kb_local_enriched_qdrant_dir, ENRICHED_COLLECTION, embedder
        return paths.kb_local_qdrant_dir, LOCAL_COLLECTION, local_embedder(paths)
    return paths.qdrant_dir, COLLECTION, _embedder()


def _search_impl(paths: WardenPaths, settings: Settings, *, query: str, k: int) -> KBSearchResult:
    index_dir, collection, embedder = _kb_target(paths, settings)
    try:
        return kb_search(index_dir, embedder, query=query, k=k, collection=collection)
    except (EmbeddingError, ToolRefusedError) as exc:
        if not settings.warden_kb_local_only:
            raise
        raise ToolRefusedError(
            "local-only KB mode (WARDEN_KB_LOCAL_ONLY) is enabled; no cloud fallback will be "
            f"attempted: {exc}"
        ) from exc


@mcp.tool()
def search(query: QueryText, k: TopK = 5) -> KBSearchResult:
    """Hybrid search over ATT&CK, Sigma and ATLAS chunks. Returns ids, titles and scores.

    The query must be built by code from behaviour tags and rule metadata, never from log text.
    """
    return _search_impl(get_paths(), get_settings(), query=query, k=k)


if __name__ == "__main__":
    mcp.run("stdio")
