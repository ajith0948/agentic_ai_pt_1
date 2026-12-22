"""Span location: unique matches only, and the escaping forms used by each source (TASKS T1.2)."""

from __future__ import annotations

from warden.ingest.spans import byte_offset, json_form, locate, xml_form


def test_a_unique_needle_gets_its_exact_span() -> None:
    raw = b'{"a": "alpha", "b": "beta"}'
    span = locate(raw, b"beta")
    assert span is not None
    assert raw[span[0] : span[1]] == b"beta"


def test_an_ambiguous_needle_gets_no_span() -> None:
    assert locate(b"x=1 y=1", b"1") is None


def test_an_absent_needle_gets_no_span() -> None:
    assert locate(b"nothing here", b"zebra") is None


def test_an_empty_needle_gets_no_span() -> None:
    assert locate(b"anything", b"") is None


def test_json_form_escapes_quotes_and_backslashes_but_not_unicode() -> None:
    assert json_form('say "hi" C:\\temp café') == b'say \\"hi\\" C:\\\\temp caf\xc3\xa9'


def test_xml_form_escapes_only_markup_characters() -> None:
    assert xml_form("a & b < c > d") == b"a &amp; b &lt; c &gt; d"


def test_byte_offset_counts_multibyte_characters() -> None:
    text = "café=1"
    assert byte_offset(text, text.index("=")) == len("café".encode())
