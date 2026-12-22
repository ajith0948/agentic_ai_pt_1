"""Sparse encoder for the KB hybrid index (ARCHITECTURE §9, TASKS T4.4). Test-first.

Qdrant applies IDF to these sparse values at query time, so the encoder only has to produce stable
indices and term-frequency weights. It must keep ATT&CK ids such as ``t1059.001`` as one token.
"""

from __future__ import annotations

import math
import zlib

from warden.kb.sparse import encode, tokenize

INDEX_MASK = 0x7FFFFFFF


def _index(token: str) -> int:
    return zlib.crc32(token.encode("utf-8")) & INDEX_MASK


def test_tokens_are_lowercase_and_an_attack_id_survives_as_one_token() -> None:
    assert tokenize("Adversaries used T1059.001 for PowerShell") == [
        "adversaries",
        "used",
        "t1059.001",
        "powershell",
    ]


def test_stop_words_are_dropped() -> None:
    tokens = tokenize("the process and the command")
    assert "the" not in tokens
    assert "and" not in tokens
    assert tokens == ["process", "command"]


def test_each_token_maps_to_a_crc32_index_with_one_plus_log_term_frequency() -> None:
    indices, values = encode("powershell powershell encoded")
    weights = dict(zip(indices, values, strict=True))
    assert weights[_index("powershell")] == 1.0 + math.log(2)
    assert weights[_index("encoded")] == 1.0


def test_indices_are_sorted_unique_and_non_negative() -> None:
    indices, values = encode("mimikatz lsass dump credential access lsass")
    assert indices == sorted(set(indices))
    assert all(0 <= index <= INDEX_MASK for index in indices)
    assert len(indices) == len(values)


def test_the_encoding_is_deterministic() -> None:
    text = "Scheduled task creation via schtasks.exe for persistence"
    assert encode(text) == encode(text)


def test_empty_or_stop_word_only_text_encodes_to_nothing() -> None:
    assert encode("") == ([], [])
    assert encode("the and of") == ([], [])
