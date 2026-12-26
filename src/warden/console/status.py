"""What a person said about an incident: open, in progress or resolved (ARCHITECTURE §12.9).

A note for people. It changes no answer of WARDEN and WARDEN does not learn from it.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path

from pydantic import RootModel, ValidationError

from warden.console.collect import ConsoleError
from warden.models.console import ConsoleRun, IncidentStatus, StatusChange
from warden.paths import get_paths


class _Statuses(RootModel[dict[str, dict[str, IncidentStatus]]]):
    """Run id, then incident id."""


class StatusBook:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or get_paths().shadow_dir / "console" / "status.json"
        self._lock = threading.Lock()

    def _read(self) -> dict[str, dict[str, IncidentStatus]]:
        try:
            return _Statuses.model_validate_json(self.path.read_text(encoding="utf-8")).root
        except FileNotFoundError:
            return {}
        except (OSError, UnicodeDecodeError, ValidationError):
            raise ConsoleError(f"the saved incident statuses are broken: {self.path}") from None

    def apply(self, run: ConsoleRun) -> ConsoleRun:
        with self._lock:
            known = self._read().get(run.run_id, {})
        incidents = [
            i.model_copy(update={"status": known.get(i.incident_id, "open")}) for i in run.incidents
        ]
        return run.model_copy(update={"incidents": incidents})

    def save(self, change: StatusChange) -> None:
        with self._lock:
            known = self._read()
            known.setdefault(change.run_id, {})[change.incident_id] = change.status
            self.path.parent.mkdir(parents=True, exist_ok=True)
            partial = self.path.with_suffix(".partial")
            partial.write_text(_Statuses(known).model_dump_json(indent=1), encoding="utf-8")
            os.replace(partial, self.path)
