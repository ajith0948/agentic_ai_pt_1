"""Canonical JSON and SHA-256 helpers used everywhere a hash must be reproducible.

Canonical form: sorted object keys, no insignificant whitespace, UTF-8 without ASCII escaping,
``NaN``/``Infinity`` rejected. Sets become sorted lists so hashes do not depend on iteration order.
Pydantic models are dumped in Python mode first, then normalised like any other value.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from pydantic import BaseModel
from pydantic_core import to_jsonable_python


def _normalise(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return _normalise(value.model_dump(mode="python"))
    if isinstance(value, dict):
        return {str(key): _normalise(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_normalise(item) for item in value]
    if isinstance(value, set | frozenset):
        return sorted((_normalise(item) for item in value), key=_sort_key)
    return value


def _sort_key(value: Any) -> str:
    return json.dumps(to_jsonable_python(value), sort_keys=True, separators=(",", ":"))


def canonical_json(value: Any) -> bytes:
    """Serialise ``value`` to canonical UTF-8 JSON bytes."""
    jsonable = to_jsonable_python(_normalise(value))
    text = json.dumps(
        jsonable,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return text.encode("utf-8")


def sha256_hex(value: bytes | Any) -> str:
    """SHA-256 hex digest.

    ``bytes`` are hashed as-is (raw record bytes, file contents). Anything else is hashed as
    its :func:`canonical_json` form. A ``str`` therefore hashes as a JSON string, including the
    quotes; pass ``.encode("utf-8")`` explicitly to hash raw text.
    """
    if isinstance(value, bytes | bytearray | memoryview):
        return hashlib.sha256(bytes(value)).hexdigest()
    return hashlib.sha256(canonical_json(value)).hexdigest()
