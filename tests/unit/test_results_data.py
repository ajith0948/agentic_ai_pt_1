"""``load_results``, the one read behind the results dashboard (ARCHITECTURE §12.8).

Every test builds its own file under ``tmp_path``; none reads the real ``reports/`` folder.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from warden.models.measured import MeasuredResults
from warden.paths import WardenPaths
from warden.ui import results_data

MEASURED = MeasuredResults(
    config_hash="abc",
    config_sha256={},
    suites={},
    test_runs=[],
    warnings=["a run is not finished"],
    ablations=[],
)


def _paths(root: Path) -> WardenPaths:
    return WardenPaths(root=root, data=root / "data", approver_key_dir=root / "keys")


def _write(root: Path, content: bytes) -> None:
    path = _paths(root).final_reports / "bench_v2" / "summary.json"
    path.parent.mkdir(parents=True)
    path.write_bytes(content)


def test_a_missing_file_is_none(tmp_path: Path) -> None:
    assert results_data.load_results(_paths(tmp_path)) is None


def test_a_written_report_is_loaded(tmp_path: Path) -> None:
    _write(tmp_path, MEASURED.model_dump_json(indent=2).encode("utf-8"))

    assert results_data.load_results(_paths(tmp_path)) == MEASURED


def test_the_default_paths_come_from_warden_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, MEASURED.model_dump_json().encode("utf-8"))
    monkeypatch.setattr(results_data, "get_paths", lambda: _paths(tmp_path))

    assert results_data.load_results() == MEASURED


@pytest.mark.parametrize(
    "content",
    [
        b"{SECRET not json",
        b'{"config_hash": "SECRET"}',
        b"\xff\xfe SECRET",
        MEASURED.model_dump_json().replace("{", '{"SECRET": 1, ', 1).encode("utf-8"),
    ],
    ids=["not-json", "wrong-shape", "not-utf8", "extra-field"],
)
def test_a_doubtful_file_is_an_error_that_quotes_nothing(tmp_path: Path, content: bytes) -> None:
    _write(tmp_path, content)

    with pytest.raises(results_data.ResultsError) as raised:
        results_data.load_results(_paths(tmp_path))

    assert "summary.json" in str(raised.value)
    assert "SECRET" not in str(raised.value)
    assert raised.value.__suppress_context__  # the cause would quote the file in a traceback


def test_a_file_that_cannot_be_opened_is_an_error(tmp_path: Path) -> None:
    (_paths(tmp_path).final_reports / "bench_v2" / "summary.json").mkdir(parents=True)

    with pytest.raises(results_data.ResultsError):
        results_data.load_results(_paths(tmp_path))
