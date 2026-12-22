"""Canonical JSON and hashing must be order-independent and stable (TASKS T0.6)."""

from __future__ import annotations

import hashlib
import math

import pytest
from pydantic import BaseModel, ConfigDict

from warden.canonical import canonical_json, sha256_hex


class _Sample(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    name: str
    tags: set[str]
    count: int


def test_key_order_does_not_change_bytes() -> None:
    first = {"b": 1, "a": {"d": 2, "c": 3}}
    second = {"a": {"c": 3, "d": 2}, "b": 1}
    assert canonical_json(first) == canonical_json(second)


def test_canonical_form_has_no_insignificant_whitespace() -> None:
    assert canonical_json({"b": [1, 2], "a": "x"}) == b'{"a":"x","b":[1,2]}'


def test_hash_of_object_is_stable_across_key_order() -> None:
    expected = hashlib.sha256(b'{"a":1,"b":2}').hexdigest()
    assert sha256_hex({"b": 2, "a": 1}) == expected
    assert sha256_hex({"a": 1, "b": 2}) == expected


def test_hash_of_bytes_is_raw_sha256() -> None:
    # Well-known SHA-256 test vector for the ASCII string "abc".
    assert sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_sets_are_serialised_in_sorted_order() -> None:
    assert canonical_json({"x": {"b", "a", "c"}}) == b'{"x":["a","b","c"]}'


def test_pydantic_model_hashes_like_its_dict_form() -> None:
    model = _Sample(name="n", tags={"z", "y"}, count=3)
    as_dict = {"name": "n", "tags": ["y", "z"], "count": 3}
    assert sha256_hex(model) == sha256_hex(as_dict)


def test_unicode_is_not_ascii_escaped() -> None:
    assert canonical_json({"k": "é"}) == '{"k":"é"}'.encode()


@pytest.mark.parametrize("bad", [math.nan, math.inf])
def test_non_finite_floats_are_rejected(bad: float) -> None:
    with pytest.raises(ValueError, match="not JSON compliant"):
        canonical_json({"v": bad})
