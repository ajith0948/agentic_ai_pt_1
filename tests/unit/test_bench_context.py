"""Isolated suite roots and the `warden bench init` command (TASKS V1.1, REQUIREMENTS C-8)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from warden.cli import app
from warden.eval.bench_v2.context import BenchIsolationError, assert_inside_bench, bench_context
from warden.models.bench_v2 import Suite
from warden.paths import get_paths, reset_caches
from warden.settings import get_settings


def _fail_inside(suite: Suite, error: Exception) -> None:
    with bench_context(suite):
        assert os.environ["WARDEN_DATA_DIR"].endswith(suite)
        get_settings()
        raise error


def test_context_switches_the_data_directory_and_restores_it(tmp_data_dir: Path) -> None:
    before = get_paths().data

    with bench_context("ait_rm") as ctx:
        assert get_paths().data.parts[-2:] == ("bench_v2", "ait_rm")
        assert ctx.paths.data == get_paths().data == before / "bench_v2" / "ait_rm"
        assert get_settings().warden_data_dir == ctx.paths.data
        assert ctx.source_raw == before / "raw"
        assert ctx.suite == "ait_rm"

    assert get_paths().data == before
    assert os.environ["WARDEN_DATA_DIR"] == str(tmp_data_dir)


def test_context_restores_environment_and_caches_when_the_body_raises(tmp_data_dir: Path) -> None:
    before = get_paths().data

    with pytest.raises(KeyError):
        _fail_inside("windows", KeyError("boom"))

    assert os.environ["WARDEN_DATA_DIR"] == str(tmp_data_dir)
    assert get_paths().data == before
    assert get_settings().warden_data_dir == tmp_data_dir


def test_context_leaves_the_variable_unset_when_it_was_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _project(tmp_path, monkeypatch)
    before = get_paths().data

    with pytest.raises(RuntimeError):
        _fail_inside("ait_rm", RuntimeError("boom"))

    assert "WARDEN_DATA_DIR" not in os.environ
    assert get_paths().data == before == (tmp_path / "data").resolve()


def test_context_refuses_an_unknown_suite_and_nesting(tmp_data_dir: Path) -> None:
    with pytest.raises(BenchIsolationError), bench_context("../x"):  # type: ignore[arg-type]
        pass
    with bench_context("ait_rm"):
        inner = get_paths().data
        with pytest.raises(BenchIsolationError), bench_context("windows"):
            pass
        assert get_paths().data == inner


def test_assert_inside_bench_rejects_live_paths(tmp_data_dir: Path) -> None:
    live = get_paths()
    with bench_context("ait_rm") as ctx:
        for path in (
            live.warden_db,
            live.cases_dir / "c.json",
            live.ledger_file,
            live.ml_dir,
            live.bench_v2_root / "windows" / "warden.sqlite",
            ctx.paths.data / ".." / ".." / "warden.sqlite",
        ):
            with pytest.raises(BenchIsolationError):
                assert_inside_bench(path, ctx)
        assert_inside_bench(ctx.paths.warden_db, ctx)
        assert_inside_bench(ctx.paths.data / "extracted" / "a.log", ctx)


def _project(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (root / "pyproject.toml").write_text('[project]\nname = "warden"\n', encoding="utf-8")
    (root / "config").mkdir()
    (root / "config" / "bench_v2.yaml").write_text(
        yaml.safe_dump({"seed": 1, "archives": []}), encoding="utf-8"
    )
    monkeypatch.chdir(root)
    reset_caches()


def test_bench_init_creates_the_root_and_copies_the_enriched_index(tmp_data_dir: Path) -> None:
    source = get_paths().kb_local_enriched_dir
    source.mkdir(parents=True)
    (source / "chunks.jsonl").write_text("{}\n", encoding="utf-8")

    result = CliRunner().invoke(app, ["bench", "init", "--suite", "ait_rm"])

    assert result.exit_code == 0, result.output
    root = get_paths().data / "bench_v2" / "ait_rm"
    assert (root / "kb_local_enriched" / "chunks.jsonl").read_text(encoding="utf-8") == "{}\n"
    assert os.environ["WARDEN_DATA_DIR"] == str(tmp_data_dir)
    again = CliRunner().invoke(app, ["bench", "init", "--suite", "ait_rm"])
    assert again.exit_code == 0, again.output


def test_bench_init_without_an_index_still_creates_the_root(tmp_data_dir: Path) -> None:
    result = CliRunner().invoke(app, ["bench", "init", "--suite", "windows"])

    assert result.exit_code == 0, result.output
    assert (get_paths().data / "bench_v2" / "windows").is_dir()
    assert not (get_paths().data / "bench_v2" / "windows" / "kb_local_enriched").exists()


def test_bench_init_rejects_an_unknown_suite(tmp_data_dir: Path) -> None:
    result = CliRunner().invoke(app, ["bench", "init", "--suite", "nope"])

    assert result.exit_code != 0
    assert not (get_paths().data / "bench_v2").exists()
