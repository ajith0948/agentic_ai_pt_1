"""Structured JSON logging and timing helpers (NFR-11, TASKS T0.3).

Nothing is configured on import. Call :func:`configure_logging` once from the CLI entry point.
A redaction processor masks any field whose name looks like a credential, as a second line of
defence behind never passing secrets into log calls at all (NFR-01).
"""

from __future__ import annotations

import logging
import sys
import time
from collections.abc import Iterator, MutableMapping
from contextlib import contextmanager
from typing import Any

import structlog

_SECRET_KEY_HINTS = ("key", "token", "secret", "password", "passphrase", "authorization")
_REDACTED = "***REDACTED***"


def _redact_secrets(
    _logger: Any, _method: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    for name in list(event_dict):
        lowered = name.lower()
        if any(hint in lowered for hint in _SECRET_KEY_HINTS) and name != "event":
            event_dict[name] = _REDACTED
    return event_dict


def configure_logging(level: str = "INFO") -> None:
    """Route structlog output to stderr as one JSON object per line."""
    numeric = logging.getLevelNamesMapping().get(level.upper(), logging.INFO)
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            _redact_secrets,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(numeric),
        logger_factory=structlog.WriteLoggerFactory(file=sys.stderr),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str | None = None) -> Any:
    """Return a structlog logger. Use keyword fields, never f-strings, for event data."""
    return structlog.get_logger(name)


@contextmanager
def timed() -> Iterator[dict[str, float]]:
    """Measure a block. The yielded dict gets ``elapsed_ms`` on exit.

    >>> with timed() as t:
    ...     pass
    >>> t["elapsed_ms"] >= 0
    True
    """
    result: dict[str, float] = {}
    start = time.perf_counter()
    try:
        yield result
    finally:
        result["elapsed_ms"] = (time.perf_counter() - start) * 1000.0
