"""`warden budget` prints remaining quota per model and fails on a bad models.yaml (TASKS T3.2)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from warden.cli import app
from warden.paths import WardenPaths, get_paths


@pytest.fixture
def temp_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> WardenPaths:
    paths = WardenPaths(root=tmp_path, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    monkeypatch.setattr("warden.cli.get_paths", lambda: paths)
    return paths


def _hosted(provider: str, model: str, rpm: int, rpd: int) -> dict[str, object]:
    """A hosted route for this test only: none ships (ADR-022)."""
    return {
        "provider": provider,
        "model": model,
        "max_tokens": 256,
        "timeout_s": 20,
        "rpm": rpm,
        "rpd": rpd,
    }


def test_budget_lists_each_configured_model_once_with_full_quota(temp_paths: WardenPaths) -> None:
    temp_paths.config.mkdir(parents=True)
    document = yaml.safe_load((get_paths().config / "models.yaml").read_text(encoding="utf-8"))
    document["roles"]["baseline"].append(_hosted("gemini", "gemini-3.5-flash-lite", 15, 500))
    document["roles"]["injection_classifier"] = [
        _hosted("groq", "meta-llama/llama-prompt-guard-2-86m", 30, 14400)
    ]
    (temp_paths.config / "models.yaml").write_text(yaml.safe_dump(document), encoding="utf-8")

    result = CliRunner().invoke(app, ["budget"])

    assert result.exit_code == 0, result.output
    lines = [line for line in result.output.splitlines() if "/" in line]
    labels = [line.split(": ")[0] for line in lines]
    assert len(labels) == len(set(labels)), "each provider/model pair is listed once"
    flash_lite = "gemini/gemini-3.5-flash-lite: rpm 15/15, rpd 500/500"
    assert any(line.startswith(flash_lite) for line in lines)
    assert any("groq/meta-llama/llama-prompt-guard-2-86m" in line for line in lines)
    assert any(line.startswith("ollama/") for line in lines), "the shipped local models are listed"


def test_budget_fails_with_exit_one_on_an_invalid_models_file(temp_paths: WardenPaths) -> None:
    temp_paths.config.mkdir(parents=True)
    (temp_paths.config / "models.yaml").write_text("roles:\n  adjudicator: []\n", encoding="utf-8")

    result = CliRunner().invoke(app, ["budget"])

    assert result.exit_code == 1
    assert "missing roles" in result.output
