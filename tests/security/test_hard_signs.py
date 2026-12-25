"""Hard signs: a hit stands whatever a model says, so each must be right and none may be loose."""

from __future__ import annotations

import base64
from urllib.parse import quote

import pytest

from warden.models.web_request import WebRequest
from warden.web.hard_signs import UNUSUAL_METHOD, HardSigns, hard_sign
from warden.web.installed import hard_signs, signal_set
from warden.web.signals import SignalSet


@pytest.fixture(scope="module")
def signals() -> SignalSet:
    return signal_set()


@pytest.fixture(scope="module")
def signs() -> HardSigns:
    return hard_signs()


def _get(value: str) -> WebRequest:
    return WebRequest(method="GET", url=f"/page?q={quote(value)}")


ATTACKS = {
    "php object": _get('a:1:{i:0;O:8:"stdClass":1:{s:2:"id";s:1:"5";}}'),
    "java object": _get(base64.b64encode(b"\xac\xed\x00\x05sr\x00\x11java.util.HashMap").decode()),
    "sum in a template": _get("${268516+312944}"),
    "sum in a template, path": WebRequest(method="GET", url="/%24%7B77%2B312%7D/author"),
    "address as a number": _get("http://2130706433/alerts"),
    "address in hex": _get("http://0x7f.0x0.0x0.0x1:8080/status"),
    "cloud data": _get("http://169.254.169.254/latest/meta-data/"),
    "backup copy": WebRequest(method="GET", url="/wp-config.php.bak"),
    "header after a line break": WebRequest(method="GET", url="/a%0d%0aSet-Cookie:%20x=1"),
    "path steps": WebRequest(method="GET", url="/a/../../../../etc/passwd"),
    "scanner": WebRequest(method="GET", url="/", headers=(("User-Agent", "sqlmap/1.8"),)),
}


@pytest.mark.parametrize("name", ATTACKS)
def test_known_attacks_hold_a_hard_sign(signals: SignalSet, signs: HardSigns, name: str) -> None:
    assert hard_sign(signs, signals, ATTACKS[name]) is not None


@pytest.mark.parametrize(
    "value",
    [
        "red shoes", "It's 5 o'clock; order by mail", "{{ user.name }}", "${price}", "C++ and C#",
        "https://www.example.com/a?b=1", "http://10.0.0.5/report", "Re: location: Berlin",
        's:5:"hello";', "how do I select from a table and union two lists?", "a-b+c", "12+34",
        "2024-01-02T10:00:00+01:00", "none", "constructor", "file.backup.pdf",
    ],
)  # fmt: skip
def test_ordinary_values_hold_none(signals: SignalSet, signs: HardSigns, value: str) -> None:
    assert hard_sign(signs, signals, _get(value)) is None
    form = WebRequest(
        method="POST",
        url="/form",
        headers=(("Content-Type", "application/x-www-form-urlencoded"),),
        body=f"note={quote(value)}",
    )
    assert hard_sign(signs, signals, form) is None


def test_methods(signals: SignalSet, signs: HardSigns) -> None:
    for method in ("GET", "POST", "DELETE", "PROPFIND", "OPTIONS"):
        request = WebRequest(method=method, url="/")
        assert hard_sign(signs, signals, request) is None
    for method in ("TRACK", "TRACE", "DEBUG", "FOO", "get"):
        request = WebRequest(method=method, url="/")
        assert hard_sign(signs, signals, request) == UNUSUAL_METHOD


def test_the_kept_signs_were_counted_on_many_real_sites(signs: HardSigns) -> None:
    assert signs.real_requests > 30_000
    assert signs.real_sites > 300
    assert all(s.real_hits <= 3 and s.other_harmless_share <= 0.01 for s in signs.signs)


def test_a_pattern_that_real_visitors_do_send_is_not_kept(signs: HardSigns) -> None:
    # Tokens that need no signature: real sites use them in cookies and headers.
    kept = {(sign.rule_id, sign.place) for sign in signs.signs}
    assert ("900160", "argument") in kept
    assert not {("900160", "header"), ("900160", "cookie")} & kept
    assert "931100" not in {rule_id for rule_id, _ in kept}  # offices use plain addresses
