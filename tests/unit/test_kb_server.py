"""`_embedder_adapter` provider dispatch in the `kb` MCP server (2026-10-24 directive), and
`_kb_target`/`_search_impl`'s local-only mode dispatch (2026-10-24 "activate the local KB safely"
follow-on directive).

Genuinely local KB retrieval needs the embeddings role's provider to be honoured, not assumed
to be Gemini. These tests exercise the dispatch function directly, with no real network call --
`OllamaEmbedder` and `GeminiEmbedder` construction do not themselves make any request.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import SecretStr

from warden.kb.embeddings import (
    EMBED_DIMS,
    CachedEmbedder,
    EmbeddingCache,
    EmbeddingError,
    GeminiEmbedder,
    OllamaEmbedder,
)
from warden.kb.indexer import COLLECTION, ENRICHED_COLLECTION, LOCAL_COLLECTION, build_index
from warden.models.config_models import ModelRoute
from warden.models.evidence import KBChunk
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings
from warden.tools.case import ToolRefusedError
from warden.tools.servers.kb_server import _CacheOnly, _embedder_adapter, _kb_target, _search_impl

ROUTE_KWARGS = {"max_tokens": 8, "timeout_s": 10, "rpm": 10, "rpd": 100}
REAL = get_paths()


class _SeededEmbedder:
    """A fake provider for building a tiny, real local index -- no network, fixed vectors."""

    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        return [[0.1] * EMBED_DIMS for _ in texts]


class _RaisingEmbedder:
    """Stands in for an unreachable Ollama daemon: every call fails, exactly as a real
    ``httpx.ConnectError`` from :class:`OllamaEmbedder` would."""

    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        raise EmbeddingError("ollama embedding request failed (ConnectError)")


def _paths(tmp_path: Path) -> WardenPaths:
    return WardenPaths(root=REAL.root, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")


def test_an_ollama_route_dispatches_to_the_local_embedder() -> None:
    route = ModelRoute(provider="ollama", model="nomic-embed-text", **ROUTE_KWARGS)
    adapter = _embedder_adapter(route, Settings(_env_file=None))  # type: ignore[call-arg]
    assert isinstance(adapter, OllamaEmbedder)


def test_a_gemini_route_with_a_key_dispatches_to_the_gemini_embedder() -> None:
    route = ModelRoute(provider="gemini", model="gemini-embedding-001", **ROUTE_KWARGS)
    settings = Settings(gemini_api_key=SecretStr("fake-key"))  # type: ignore[call-arg]
    adapter = _embedder_adapter(route, settings)
    assert isinstance(adapter, GeminiEmbedder)


def test_a_gemini_route_without_a_key_falls_back_to_cache_only() -> None:
    route = ModelRoute(provider="gemini", model="gemini-embedding-001", **ROUTE_KWARGS)
    adapter = _embedder_adapter(route, Settings(_env_file=None))  # type: ignore[call-arg]
    assert isinstance(adapter, _CacheOnly)
    with pytest.raises(EmbeddingError, match="no Gemini key"):
        adapter.embed(["x"], "RETRIEVAL_QUERY")


def test_an_unsupported_provider_fails_closed() -> None:
    route = ModelRoute(provider="groq", model="whatever", **ROUTE_KWARGS)
    with pytest.raises(EmbeddingError, match="groq"):
        _embedder_adapter(route, Settings(_env_file=None))  # type: ignore[call-arg]


# --- _kb_target / _search_impl: local-only mode (2026-10-24 "activate the local KB safely") -----


def test_the_settings_default_to_local_only_on_the_enriched_index(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("WARDEN_KB_LOCAL_ONLY", raising=False)
    monkeypatch.delenv("WARDEN_KB_LOCAL_INDEX", raising=False)
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.warden_kb_local_only is True
    assert settings.warden_kb_local_index == "enriched"


def test_the_production_branch_without_an_embeddings_role_fails_closed(tmp_path: Path) -> None:
    settings = Settings(warden_kb_local_only=False, _env_file=None)  # type: ignore[call-arg]
    with pytest.raises(EmbeddingError, match=r"role not configured: local-only \(ADR-022\)"):
        _search_impl(_paths(tmp_path), settings, query="powershell", k=3)


def test_kb_target_selects_the_production_branch_when_local_only_is_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = _paths(tmp_path)
    settings = Settings(warden_kb_local_only=False, _env_file=None)  # type: ignore[call-arg]
    monkeypatch.setattr(
        "warden.tools.servers.kb_server._embedder",
        lambda: CachedEmbedder(
            _SeededEmbedder(), EmbeddingCache(tmp_path / "c.sqlite"), model="hosted-test-model"
        ),
    )
    index_dir, collection, _embedder = _kb_target(paths, settings)
    assert index_dir == paths.qdrant_dir
    assert collection == COLLECTION


def test_kb_target_selects_the_isolated_local_branch_when_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = _paths(tmp_path)
    monkeypatch.setattr(
        "warden.tools.servers.kb_server.local_embedder",
        lambda p: CachedEmbedder(
            _SeededEmbedder(), EmbeddingCache(tmp_path / "c.sqlite"), model="nomic-embed-text"
        ),
    )
    settings = Settings(  # type: ignore[call-arg]
        warden_kb_local_only=True, warden_kb_local_index="local", _env_file=None
    )
    index_dir, collection, embedder = _kb_target(paths, settings)
    assert index_dir == paths.kb_local_qdrant_dir
    assert collection == LOCAL_COLLECTION
    assert embedder.model == "nomic-embed-text"
    # Never the production path, even though both could technically be reached from here.
    assert index_dir != paths.qdrant_dir
    assert collection != COLLECTION


def test_kb_target_selects_the_enriched_branch_when_explicitly_requested(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """2026-10-25 "final end-to-end integration" directive, Task A: ``warden_kb_local_index`` picks
    the enriched collection -- using the enriched index's own embeddings cache, never the baseline
    local one -- but only while local-only mode is also on; it must never be a route to the
    production branch, which does not even read this setting."""
    paths = _paths(tmp_path)
    calls: list[Path | None] = []

    def fake_local_embedder(p: WardenPaths, *, embeddings_db: Path | None = None) -> CachedEmbedder:
        calls.append(embeddings_db)
        return CachedEmbedder(
            _SeededEmbedder(), EmbeddingCache(tmp_path / "c.sqlite"), model="nomic-embed-text"
        )

    monkeypatch.setattr(
        "warden.tools.servers.kb_server.local_embedder",
        fake_local_embedder,
    )
    settings = Settings(  # type: ignore[call-arg]
        warden_kb_local_only=True, warden_kb_local_index="enriched", _env_file=None
    )
    index_dir, collection, embedder = _kb_target(paths, settings)
    assert index_dir == paths.kb_local_enriched_qdrant_dir
    assert collection == ENRICHED_COLLECTION
    assert embedder.model == "nomic-embed-text"
    assert calls == [paths.kb_local_enriched_embeddings_db]
    # Never the baseline local branch or the production branch, even though all three are
    # technically reachable from here.
    assert index_dir not in (paths.kb_local_qdrant_dir, paths.qdrant_dir)
    assert collection not in (LOCAL_COLLECTION, COLLECTION)


def test_kb_target_local_index_setting_is_ignored_outside_local_only_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``warden_kb_local_index="enriched"`` with ``warden_kb_local_only`` turned off
     must never select the enriched -- or any local -- branch: the production branch below
    never even reads this setting, so it can never be a route to or around the cloud provider."""
    paths = _paths(tmp_path)
    monkeypatch.setattr(
        "warden.tools.servers.kb_server._embedder",
        lambda: CachedEmbedder(
            _SeededEmbedder(), EmbeddingCache(tmp_path / "c.sqlite"), model="hosted-test-model"
        ),
    )
    settings = Settings(  # type: ignore[call-arg]
        warden_kb_local_only=False, warden_kb_local_index="enriched", _env_file=None
    )
    index_dir, collection, _embedder = _kb_target(paths, settings)
    assert index_dir == paths.qdrant_dir
    assert collection == COLLECTION


def test_search_impl_in_local_mode_fails_closed_with_an_actionable_message_and_no_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ollama is unreachable (simulated): the real local index exists and is well-formed, but the
    query embedding call itself fails. The error must say local-only mode is why no cloud
    provider was tried -- not a bare, unexplained failure."""
    paths = _paths(tmp_path)
    chunk = KBChunk(
        chunk_id="attack:T1059.001:0", source="attack", ref_id="T1059.001", title="t", text="t"
    )
    build_embedder = CachedEmbedder(
        _SeededEmbedder(), EmbeddingCache(tmp_path / "build.sqlite"), model="nomic-embed-text"
    )
    build_index([chunk], build_embedder, paths.kb_local_qdrant_dir, collection=LOCAL_COLLECTION)

    monkeypatch.setattr(
        "warden.tools.servers.kb_server.local_embedder",
        lambda p: CachedEmbedder(
            _RaisingEmbedder(), EmbeddingCache(tmp_path / "query.sqlite"), model="nomic-embed-text"
        ),
    )
    settings = Settings(  # type: ignore[call-arg]
        warden_kb_local_only=True, warden_kb_local_index="local", _env_file=None
    )
    with pytest.raises(ToolRefusedError, match="no cloud fallback"):
        _search_impl(paths, settings, query="an encoded powershell command", k=3)


def test_search_impl_in_production_mode_never_mentions_local_only_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The message-wrapping is specific to local-only mode: a production-mode failure (no index
    built at all here) must not claim a local-only guarantee that was never in effect."""
    paths = _paths(tmp_path)
    monkeypatch.setattr(
        "warden.tools.servers.kb_server._embedder",
        lambda: CachedEmbedder(
            _RaisingEmbedder(), EmbeddingCache(tmp_path / "c.sqlite"), model="gemini-embedding-2"
        ),
    )
    settings = Settings(warden_kb_local_only=False, _env_file=None)  # type: ignore[call-arg]
    with pytest.raises(ToolRefusedError) as excinfo:
        _search_impl(paths, settings, query="anything", k=3)
    assert "local-only" not in str(excinfo.value)
