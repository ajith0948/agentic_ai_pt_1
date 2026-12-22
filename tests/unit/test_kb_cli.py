"""`warden kb build` end to end (TASKS T4.4, ARCHITECTURE §9). Test-first.

The command runs on the real configs and the real ATT&CK bundle, copied into a temp data directory,
with a fake embedder. The second run must make zero embedding calls. A missing Gemini key must fail
closed with exit 1, not index without vectors.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from warden.cli import _kb_embedder, _kb_embedder_local, app
from warden.kb.embeddings import (
    EMBED_DIMS,
    CachedEmbedder,
    EmbeddingCache,
    EmbeddingError,
    OllamaEmbedder,
)
from warden.models.config_models import ModelRoute
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings

REAL = get_paths()
needs_bundle = pytest.mark.skipif(
    not REAL.attack_bundle.exists(), reason="ATT&CK v19.2 bundle not downloaded to data/raw"
)


class FakeEmbedder:
    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        return [[0.5] * EMBED_DIMS for _ in texts]


@pytest.fixture
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> WardenPaths:
    # 1,064 fake embeddings in batches of 5 would sleep through 213 real pauses otherwise.
    monkeypatch.setattr("warden.kb.embeddings._sleep", lambda seconds: None)
    data = tmp_path / "data"
    bundle_dir = data / "raw" / "mitre-attack-stix"
    bundle_dir.mkdir(parents=True)
    shutil.copy(REAL.attack_bundle, bundle_dir / REAL.attack_bundle.name)
    paths = WardenPaths(root=REAL.root, data=data, approver_key_dir=tmp_path / "keys")
    monkeypatch.setattr("warden.cli.get_paths", lambda: paths)
    monkeypatch.setattr(
        "warden.cli.get_settings",
        lambda: Settings(_env_file=None),  # type: ignore[call-arg]
    )
    return paths


@needs_bundle
def test_kb_build_then_a_rebuild_makes_zero_embedding_calls(
    isolated: WardenPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    def embedder(paths: WardenPaths, settings: Settings, slot: str) -> CachedEmbedder:
        return CachedEmbedder(
            FakeEmbedder(),
            EmbeddingCache(paths.kb_embeddings_db),
            model="test-model",
        )

    monkeypatch.setattr("warden.cli._kb_embedder", embedder)
    first = CliRunner().invoke(app, ["kb", "build"])
    assert first.exit_code == 0, first.output
    assert "1201 chunks" in first.output
    assert isolated.kb_chunks_file.exists()
    assert isolated.qdrant_dir.exists()

    second = CliRunner().invoke(app, ["kb", "build"])
    assert second.exit_code == 0, second.output
    assert "embedding calls 0 (0 texts sent)" in second.output


def _use_a_gemini_embeddings_role(monkeypatch: pytest.MonkeyPatch) -> None:
    """No hosted role ships (ADR-022); the Gemini key handling is tested against one built here."""
    route = ModelRoute(
        provider="gemini", model="hosted-test-model", max_tokens=8, timeout_s=10, rpm=10, rpd=100
    )
    monkeypatch.setattr(
        "warden.cli.load_models_config",
        lambda _path: SimpleNamespace(roles={"embeddings": [route]}),
    )


@needs_bundle
def test_a_missing_gemini_key_fails_closed_with_exit_one(
    isolated: WardenPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_a_gemini_embeddings_role(monkeypatch)
    result = CliRunner().invoke(app, ["kb", "build"])
    assert result.exit_code == 1, result.output
    assert "kb build failed" in result.output
    assert "no Gemini API key" in result.output


@needs_bundle
def test_choosing_the_extra_key_when_none_is_configured_fails_closed(
    isolated: WardenPaths,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_a_gemini_embeddings_role(monkeypatch)
    result = CliRunner().invoke(app, ["kb", "build", "--embedding-key", "extra"])
    assert result.exit_code == 1, result.output
    assert "GEMINI_API_KEY_EXTRA" in result.output


def test_an_unknown_embedding_key_slot_is_refused_before_any_work() -> None:
    result = CliRunner().invoke(app, ["kb", "build", "--embedding-key", "tertiary"])
    assert result.exit_code == 2, result.output
    assert "primary" in result.output
    assert "extra" in result.output


# --- _kb_embedder: provider dispatch (2026-10-24 directive: genuinely local KB retrieval) ---


def test_kb_embedder_dispatches_to_ollama_when_the_role_names_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    route = ModelRoute(
        provider="ollama",
        model="nomic-embed-text",
        max_tokens=8,
        timeout_s=10,
        rpm=10,
        rpd=100,
    )
    monkeypatch.setattr(
        "warden.cli.load_models_config",
        lambda _path: SimpleNamespace(roles={"embeddings": [route]}),
    )
    paths = WardenPaths(root=REAL.root, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    cached = _kb_embedder(paths, Settings(_env_file=None), "primary")  # type: ignore[call-arg]
    assert isinstance(cached._embedder, OllamaEmbedder)
    assert cached.model == "nomic-embed-text"


def test_kb_embedder_fails_closed_on_an_unsupported_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    route = ModelRoute(
        provider="groq",
        model="whatever",
        max_tokens=8,
        timeout_s=10,
        rpm=10,
        rpd=100,
    )
    monkeypatch.setattr(
        "warden.cli.load_models_config",
        lambda _path: SimpleNamespace(roles={"embeddings": [route]}),
    )
    paths = WardenPaths(root=REAL.root, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    with pytest.raises(EmbeddingError, match="groq"):
        _kb_embedder(paths, Settings(_env_file=None), "primary")  # type: ignore[call-arg]


@pytest.mark.parametrize("command", [["kb", "build"], ["kb", "recall"]])
def test_kb_commands_without_an_embeddings_role_fail_closed(
    isolated: WardenPaths, command: list[str]
) -> None:
    result = CliRunner().invoke(app, command)
    assert result.exit_code == 1
    assert "role not configured: local-only (ADR-022)" in result.output


def test_kb_embedder_local_without_its_role_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "warden.kb.embeddings.load_models_config", lambda _path: SimpleNamespace(roles={})
    )
    paths = WardenPaths(root=REAL.root, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    with pytest.raises(EmbeddingError, match="role not configured"):
        _kb_embedder_local(paths, Settings(_env_file=None))  # type: ignore[call-arg]


# --- _kb_embedder_local / kb build-local / kb recall-local (follow-on directive: an isolated
# local-only index, strictly separate from the production Gemini-embedded one) -------------------


def test_kb_embedder_local_dispatches_to_ollama(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    route = ModelRoute(
        provider="ollama", model="nomic-embed-text", max_tokens=8, timeout_s=10, rpm=10, rpd=100
    )
    monkeypatch.setattr(
        "warden.kb.embeddings.load_models_config",
        lambda _path: SimpleNamespace(roles={"embeddings_local": [route]}),
    )
    paths = WardenPaths(root=REAL.root, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    cached = _kb_embedder_local(paths, Settings(_env_file=None))  # type: ignore[call-arg]
    assert isinstance(cached._embedder, OllamaEmbedder)
    assert cached.model == "nomic-embed-text"


def test_kb_embedder_local_fails_closed_on_a_non_ollama_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    route = ModelRoute(
        provider="gemini", model="whatever", max_tokens=8, timeout_s=10, rpm=10, rpd=100
    )
    monkeypatch.setattr(
        "warden.kb.embeddings.load_models_config",
        lambda _path: SimpleNamespace(roles={"embeddings_local": [route]}),
    )
    paths = WardenPaths(root=REAL.root, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    with pytest.raises(EmbeddingError, match="gemini"):
        _kb_embedder_local(paths, Settings(_env_file=None))  # type: ignore[call-arg]


@needs_bundle
def test_kb_build_local_writes_an_isolated_collection_and_never_touches_production(
    isolated: WardenPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    def local_embedder(paths: WardenPaths, settings: Settings) -> CachedEmbedder:
        return CachedEmbedder(
            FakeEmbedder(), EmbeddingCache(paths.kb_local_embeddings_db), model="test-local-model"
        )

    monkeypatch.setattr("warden.cli._kb_embedder_local", local_embedder)
    result = CliRunner().invoke(app, ["kb", "build-local"])
    assert result.exit_code == 0, result.output
    assert "'kb_local'" in result.output
    assert isolated.kb_local_qdrant_dir.exists()
    assert isolated.kb_local_chunks_file.exists()
    # Never touches what the production `kb build` owns.
    assert not isolated.kb_chunks_file.exists()
    assert not isolated.qdrant_dir.exists()


@needs_bundle
def test_kb_recall_local_scores_the_isolated_index_and_writes_its_own_report(
    isolated: WardenPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    def local_embedder(paths: WardenPaths, settings: Settings) -> CachedEmbedder:
        return CachedEmbedder(
            FakeEmbedder(), EmbeddingCache(paths.kb_local_embeddings_db), model="test-local-model"
        )

    monkeypatch.setattr("warden.cli._kb_embedder_local", local_embedder)
    build_result = CliRunner().invoke(app, ["kb", "build-local"])
    assert build_result.exit_code == 0, build_result.output

    recall_result = CliRunner().invoke(app, ["kb", "recall-local"])
    assert "Recall@5" in recall_result.output
    assert (isolated.kb_local_dir / "recall_at_5.json").exists()
    # Never writes (or reads) the production recall report.
    assert not (isolated.kb_dir / "recall_at_5.json").exists()
