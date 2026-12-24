"""The only file the results dashboard reads: ``reports/final/bench_v2/summary.json``
(ARCHITECTURE §12.8).
"""

from __future__ import annotations

from warden.models.measured import MeasuredResults
from warden.paths import WardenPaths, get_paths


class ResultsError(RuntimeError):
    """The file is there but cannot be trusted. The message never quotes its content."""


def load_results(paths: WardenPaths | None = None) -> MeasuredResults | None:
    """The measured results, or ``None`` when no report has been written yet."""
    path = (paths or get_paths()).final_reports / "bench_v2" / "summary.json"
    try:
        return MeasuredResults.model_validate_json(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ResultsError(f"summary.json cannot be read ({type(exc).__name__})") from None
    except ValueError:  # not UTF-8, not JSON, or not a MeasuredResults
        raise ResultsError("summary.json is not a valid measured-results file") from None
