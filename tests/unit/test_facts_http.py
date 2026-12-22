"""HTTP-exchange facts (ARCHITECTURE §17.3, FR-FCT-01)."""

from __future__ import annotations

import hashlib
import random
import time
from datetime import UTC, datetime

import pytest

from warden.facts.http import http_exchange_facts
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.facts import (
    AgentClass,
    BodyClass,
    Bucket,
    ContentKind,
    ExternalAttackType,
    ExternalKillChain,
    HttpExchangeFacts,
    HttpMethod,
    PayloadClass,
    PayloadLocation,
    StatusClass,
)

CONTENT = (
    "http-request-params",
    "http-request-headers",
    "http-request-body",
    "http-response-headers",
    "http-response-body",
)


def _event(fields: dict[str, str]) -> NormalizedEvent:
    raw = b"record"
    return NormalizedEvent(
        event_id="json:1",
        source="json",
        source_file="test.json",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=datetime(2000, 1, 1, tzinfo=UTC),
        host="host-1",
        fields={
            path: FieldValue(handle=f"$F{n}", path=path, value=value, tier=Tier.T2)
            for n, (path, value) in enumerate(fields.items(), start=1)
        },
    )


def _facts(fields: dict[str, str]) -> HttpExchangeFacts:
    facts = http_exchange_facts(_event({"http-request-body": ""} | fields))
    assert facts is not None
    return facts


PAYLOADS = {
    PayloadClass.sql_injection: "1' UNION/**/SELECT null,version()--",
    PayloadClass.command_injection: "127.0.0.1;cat /tmp/x",
    PayloadClass.path_traversal: "..\\..\\..\\boot",
    PayloadClass.sensitive_file: "/etc/passwd",
    PayloadClass.code_injection: "<?php phpinfo(); ?>",
    PayloadClass.jndi_lookup: "${jndi:ldap://x.example/a}",
    PayloadClass.xss: "<img src=x onerror=alert(1)>",
    PayloadClass.file_inclusion: "php://filter/convert.base64-encode/resource=index",
    PayloadClass.serialized_object: "rO0ABXNyABFqYXZhLnV0aWw",
    PayloadClass.encoded_blob: "QWxhZGRpbjpvcGVuIHNlc2FtZQ" * 6,
}

PLACES = {
    PayloadLocation.uri: lambda p: {"cs-uri-stem": "/a/" + p},
    PayloadLocation.query: lambda p: {"cs-uri-query": "q=" + p},
    PayloadLocation.header: lambda p: {"http-request-headers": "Host: a\r\nX-Api: " + p},
    PayloadLocation.body: lambda p: {"http-request-body": "data=" + p},
}


@pytest.mark.parametrize("payload_class", list(PAYLOADS))
@pytest.mark.parametrize("location", list(PLACES))
def test_each_payload_class_is_found_in_each_place(
    payload_class: PayloadClass, location: PayloadLocation
) -> None:
    if payload_class is PayloadClass.encoded_blob and location in (
        PayloadLocation.uri,
        PayloadLocation.header,
    ):
        pytest.skip("long tokens in paths and headers are ordinary")
    facts = _facts(PLACES[location](PAYLOADS[payload_class]))
    assert payload_class in facts.payload_classes
    assert facts.payload_locations == [location]


def test_a_plain_request_is_none() -> None:
    facts = _facts(
        {
            "cs-uri-stem": "/index.html",
            "cs-uri-query": "page=2&sort=name",
            "cs-user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0 Safari/537.36",
            "http-request-headers": "GET /index.html?page=2 HTTP/1.1\r\nHost: shop.example\r\n"
            "Accept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8\r\n"
            "Cookie: theme=dark; id=42; ls=1\r\nReferer: https://shop.example/a",
        }
    )
    assert facts.payload_classes == [PayloadClass.none]
    assert facts.payload_locations == []


def test_percent_encoding_is_decoded_twice() -> None:
    for query in ("f=%2e%2e%2f%2e%2e%2fx", "f=%252e%252e%252fx"):
        assert PayloadClass.path_traversal in _facts({"cs-uri-query": query}).payload_classes


def test_jndi_in_the_host_field_is_in_header() -> None:
    facts = _facts({"cs-host": "${jndi:ldap://x.example/a}"})
    assert facts.payload_classes == [PayloadClass.jndi_lookup]
    assert facts.payload_locations == [PayloadLocation.header]


def test_more_than_six_classes_are_cut_to_six() -> None:
    body = " ".join(PAYLOADS.values())
    assert len(_facts({"http-request-body": body}).payload_classes) == 6


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("101", StatusClass.s1xx),
        ("200", StatusClass.s2xx),
        ("302", StatusClass.s3xx),
        ("404", StatusClass.s4xx),
        ("500", StatusClass.s5xx),
        ("null", StatusClass.none),
        ("", StatusClass.none),
        ("999", StatusClass.none),
        ("\u00b2\u00b2\u00b2", StatusClass.none),
    ],
)
def test_status(status: str, expected: StatusClass) -> None:
    assert _facts({"sc-status": status}).status is expected


@pytest.mark.parametrize(
    ("agent", "expected"),
    [
        ("python-requests/2.12.4", AgentClass.script_library),
        ("curl/8.4", AgentClass.script_library),
        ("sqlmap/1.7", AgentClass.scanner_tool),
        ("Mozilla/5.0 (compatible; Googlebot/2.1)", AgentClass.bot_crawler),
        ("Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/127.0", AgentClass.browser),
        ("", AgentClass.empty),
        ("acme-agent", AgentClass.other),
    ],
)
def test_agent(agent: str, expected: AgentClass) -> None:
    assert _facts({"cs-user-agent": agent}).agent is expected


def test_agent_falls_back_to_the_header_line() -> None:
    headers = "Host: a\nUser-Agent: python-requests/2.12.4"
    assert _facts({"http-request-headers": headers}).agent is AgentClass.script_library


def test_method() -> None:
    assert _facts({"cs-method": "POST"}).method is HttpMethod.post
    assert _facts({"cs-method": "CONNECT"}).method is HttpMethod.other
    assert _facts({}).method is HttpMethod.other


@pytest.mark.parametrize(
    ("headers", "body", "expected"),
    [
        ("", "", ContentKind.none),
        ("Content-Type: application/x-www-form-urlencoded", "a=1", ContentKind.form),
        ("", "a=1&b=2", ContentKind.form),
        ("", '{"a": 1}', ContentKind.json),
        ("", "<?xml version='1.0'?><a/>", ContentKind.xml),
        ("Content-Type: multipart/form-data; boundary=x", "--x", ContentKind.multipart),
        ("", "hello there", ContentKind.text),
        ("", "\x00\x01\x02", ContentKind.binary),
        ("Content-Type: application/x-thing", "zz", ContentKind.other),
    ],
)
def test_request_content(headers: str, body: str, expected: ContentKind) -> None:
    facts = _facts({"http-request-headers": headers, "http-request-body": body})
    assert facts.request_content is expected
    assert facts.has_request_body is bool(body)


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("", BodyClass.empty),
        ("<html><head><title>404 Not Found</title></head></html>", BodyClass.error_page),
        ("<html><form><input type='password'></form></html>", BodyClass.login_page),
        ("<!DOCTYPE html><html><body>hi</body></html>", BodyClass.html),
        ('{"ok": true}', BodyClass.json),
        ("<?xml version='1.0'?><a/>", BodyClass.xml),
        ("\x00\x01\x02\x03", BodyClass.binary),
        ("ok", BodyClass.other),
    ],
)
def test_response_body(body: str, expected: BodyClass) -> None:
    assert _facts({"http-response-body": body}).response_body is expected


def test_reflection_needs_twelve_characters() -> None:
    twelve, eleven = "<script>abcd", "<script>abc"
    assert (len(twelve), len(eleven)) == (12, 11)
    for payload, expected in ((twelve, True), (eleven, False)):
        facts = _facts({"cs-uri-query": f"q={payload}", "http-response-body": f"<p>{payload}</p>"})
        assert facts.payload_reflected is expected


def test_an_encoded_payload_echoed_decoded_is_reflected() -> None:
    facts = _facts(
        {
            "cs-uri-query": "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            "http-response-body": "you searched <script>alert(1)</script>",
        }
    )
    assert facts.payload_reflected


def test_an_echoed_ordinary_value_is_not_a_payload() -> None:
    facts = _facts({"cs-uri-query": "q=winter jackets", "http-response-body": "winter jackets"})
    assert not facts.payload_reflected


def test_sensitive_content() -> None:
    body = "<pre>\nroot:x:0:0:root:/root:/bin/bash\n</pre>"
    assert _facts({"http-response-body": body}).sensitive_content_returned
    assert not _facts({"http-response-body": "the root user"}).sensitive_content_returned


@pytest.mark.parametrize(
    ("length", "expected"),
    [(0, Bucket.b0), (100, Bucket.b1), (101, Bucket.b2_4), (1285, Bucket.b10_49)],
)
def test_request_size_counts_hundreds_of_characters(length: int, expected: Bucket) -> None:
    assert _facts({"http-request-body": "a" * length}).request_size is expected


def test_external_enums() -> None:
    facts = _facts({"external_attack_type": "xss", "external_kill_chain": "intrusion_probe"})
    assert facts.attack_type is ExternalAttackType.xss
    assert facts.kill_chain is ExternalKillChain.intrusion_probe
    for fields in ({}, {"external_attack_type": "zz", "external_kill_chain": "zz"}):
        facts = _facts(fields)
        assert facts.attack_type is ExternalAttackType.other
        assert facts.kill_chain is ExternalKillChain.other


def test_no_content_field_gives_none() -> None:
    assert http_exchange_facts(_event({"cs-uri-stem": "/a", "sc-status": "200"})) is None


def test_empty_content_fields_still_give_facts() -> None:
    facts = http_exchange_facts(_event(dict.fromkeys(CONTENT, "")))
    assert facts is not None
    assert facts.payload_classes == [PayloadClass.none]
    assert facts.status is StatusClass.none
    assert facts.response_body is BodyClass.empty
    assert facts.request_content is ContentKind.none
    assert facts.request_size is Bucket.b0


ALL_FIELDS = (
    *CONTENT,
    "cs-method",
    "cs-uri-stem",
    "cs-uri-query",
    "cs-user-agent",
    "cs-host",
    "sc-status",
    "external_attack_type",
    "external_kill_chain",
)


def test_arbitrary_text_and_bytes_never_raise() -> None:
    rng = random.Random(0)  # noqa: S311
    alphabet = "%&=;'\"<>{}$()[]./\\:|`\n\r\x00 \ud800\uffffabc0123"
    for _ in range(100):
        values = {
            path: (
                "".join(rng.choices(alphabet, k=rng.randrange(80)))
                if rng.random() < 0.5
                else rng.randbytes(rng.randrange(80)).decode("latin-1")
            )
            for path in ALL_FIELDS
        }
        assert http_exchange_facts(_event(values)) is not None


HOSTILE_UNITS = {
    "sql": ["union ", "select ", "' or ", "1 and a", "/*", "order by 1 "],
    "command": ["; ", "|", "&& ", "$(", "cmd "],
    "traversal": [".", "..", "../", "%25", "/etc", "/."],
    "code": ["eval", "${", "{{ 1", "<?"],
    "jndi": ["${${", "${${a:", "${jndi"],
    "xss": ["<img ", "<svg on", "onerror= ", "javascript:"],
    "inclusion": ["=http://", "=http://a.", "php:/", "data:"],
    "serialized": ['O:1:"', "rO0A", '"@type" '],
    "blob": ["a" * 99 + "!", "A", "\\x41"],
    "sensitive_response": ["\nroot:", "-----BEGIN ", "DB_PASSWORD "],
    "body_shape": ["<title>", "<input ", "<html ", "{", "a=", '"abcdefghijklm', "x=<script>abcd&"],
    "space": [" ", "\n", "\t", "+"],
}


@pytest.mark.parametrize("group", list(HOSTILE_UNITS))
def test_hostile_input_is_fast(group: str) -> None:
    for unit in HOSTILE_UNITS[group]:
        hostile = (unit * (60_000 // len(unit) + 1))[:60_000]
        event = _event(dict.fromkeys(ALL_FIELDS, hostile))
        started = time.perf_counter()
        assert http_exchange_facts(event) is not None
        assert time.perf_counter() - started < 5.0, unit


def _sql(body: str) -> bool:
    facts = http_exchange_facts(_event({"http-request-body": body}))
    assert facts is not None
    return PayloadClass.sql_injection in facts.payload_classes


@pytest.mark.parametrize(
    "body",
    [
        "id=1' or '1'='1",
        "id=1 or 1=1",
        "id=1) AND (1=2",
        "user=admin' or 'a' like 'a",
        "id=5 and 7=7-- -",
        'q=" or ""="',
        "id=1 or name=name",
        "id=1' or 1=1#",
    ],
)
def test_a_condition_on_constants_is_sql_injection(body: str) -> None:
    assert _sql(body)


@pytest.mark.parametrize(
    "body",
    [
        "sql=select name from orders where id='7' and status='open'",
        "sql=select a from b where id=1 and type=2 or flag = 3",
        "filter=price > 10 and colour='red'",
        "sql=select a from b where 1=1 and code='x'",
        "note=black and white = grey",
    ],
)
def test_an_ordinary_condition_on_a_column_is_not_sql_injection(body: str) -> None:
    """Applications send plain SQL in requests. Only a condition that tests no column is odd."""
    assert not _sql(body)
