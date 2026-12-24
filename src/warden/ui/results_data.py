"""The only file the results dashboard reads (ARCHITECTURE §12.8): ``summary.json`` of
``reports/final/after_freeze`` if there is one, which holds the frozen results and the newer ones,
else of ``reports/final/bench_v2``.
"""

from __future__ import annotations

from warden.models.measured import MeasuredResults
from warden.paths import WardenPaths, get_paths


class ResultsError(RuntimeError):
    """The file is there but cannot be trusted. The message never quotes its content."""


def load_results(paths: WardenPaths | None = None) -> MeasuredResults | None:
    """The measured results, or ``None`` when no report has been written yet."""
    folder = (paths or get_paths()).final_reports
    path = folder / "after_freeze" / "summary.json"
    if not path.exists():
        path = folder / "bench_v2" / "summary.json"
    try:
        return MeasuredResults.model_validate_json(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ResultsError(f"summary.json cannot be read ({type(exc).__name__})") from None
    except ValueError:  # not UTF-8, not JSON, or not a MeasuredResults
        raise ResultsError("summary.json is not a valid measured-results file") from None
