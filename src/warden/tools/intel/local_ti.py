"""The local threat-intel fixture: a lookup over ``data/ti/local_ti.json`` (TASKS T5.4).

The fixture maps an indicator to a verdict and a score. Its keys are compared case-insensitively.
A record with any other field is refused, so the fixture cannot carry free text into a result.
A missing fixture is an error, not a miss, so an absent file never reads as "clean".
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from warden.models.tools import LocalTIRecord, LocalTIResult
from warden.tools.intel.base import IntelError


class LocalTI:
    def __init__(self, records: dict[str, LocalTIRecord]) -> None:
        self._records = records

    @classmethod
    def load(cls, path: Path) -> LocalTI:
        try:
            raw: Any = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise IntelError("the local TI fixture is missing") from exc
        except (OSError, ValueError) as exc:
            raise IntelError("the local TI fixture is unreadable") from exc
        if not isinstance(raw, dict):
            raise IntelError("the local TI fixture is malformed")
        try:
            records = {
                str(key).casefold(): LocalTIRecord.model_validate(value)
                for key, value in raw.items()
            }
        except ValidationError as exc:
            raise IntelError("the local TI fixture is malformed") from exc
        return cls(records)

    def lookup(self, value: str) -> LocalTIResult:
        record = self._records.get(value.casefold())
        if record is None:
            return LocalTIResult(found=False, verdict=None, score=None)
        return LocalTIResult(found=True, verdict=record.verdict, score=record.score)
