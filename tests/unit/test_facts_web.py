"""Web facts (ARCHITECTURE §17.3, TASKS V2.3)."""

import hashlib
import time
from datetime import UTC, datetime, timedelta

import pytest

from warden.facts.web import web_facts
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.facts import (
    AgentClass,
    Bucket,
    HttpMethod,
    RateBucket,
    ShareBucket,
    UriClass,
)

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/126.0.0.0 Safari/537.36"
)


def ev(index: int, seconds: float = 0, **fields: str) -> NormalizedEvent:
    raw = f"line {index}".encode()
    return NormalizedEvent(
        event_id=f"apache:{index}",
        source="apache",
        source_file="access.log",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=T0 + timedelta(seconds=seconds),
        host="h",
        fields={
            k: FieldValue(path=k, value=v, tier=Tier(2), handle="$F1") for k, v in fields.items()
        },
    )


def req(
    uri: str,
    status: str = "200",
    index: int = 0,
    seconds: float = 0,
    method: str = "GET",
    agent: str | None = None,
) -> NormalizedEvent:
    stem, _, query = uri.partition("?")
    fields = {"c-ip": "203.0.113.5", "cs-method": method, "cs-uri-stem": stem, "sc-status": status}
    if query:
        fields["cs-uri-query"] = query
    if agent is not None:
        fields["cs-user-agent"] = agent
    return ev(index, seconds, **fields)


URIS = {
    UriClass.path_traversal: "/view?f=../../../../etc/hosts",
    UriClass.sql_injection: "/item?id=1%20UNION%20SELECT%20password%20FROM%20users",
    UriClass.command_injection: "/ping?host=127.0.0.1;cat%20/etc/hostname",
    UriClass.xss: "/s?q=<script>x()</script>",
    UriClass.file_inclusion: "/index.php?page=php://filter/resource=index",
    UriClass.scanner_path: "/.git/config",
    UriClass.admin_path: "/wp-admin/",
    UriClass.login_path: "/wp-login.php",
    UriClass.upload_path: "/upload.php",
    UriClass.script_under_uploads: "/wp-content/uploads/2026/x.php",
    UriClass.backup_or_config_file: "/site.tar.gz",
    UriClass.cms_enumeration: "/?author=1",
    UriClass.long_query: "/s?q=" + "ab " * 300,
    UriClass.encoded_payload: "/s?q=%252e%252e",
    UriClass.plain: "/images/logo.png",
}


def test_every_uri_class_has_a_case() -> None:
    assert set(URIS) == set(UriClass)


@pytest.mark.parametrize(("uri_class", "uri"), URIS.items(), ids=[str(c) for c in URIS])
def test_uri_class(uri_class: UriClass, uri: str) -> None:
    classes = web_facts([req(uri)]).uri_classes
    assert uri_class in classes
    if uri_class is UriClass.plain:
        assert classes == [UriClass.plain]


@pytest.mark.parametrize("times", [1, 2])
def test_percent_encoded_traversal(times: int) -> None:
    payload = "%2e%2e%2f" * 3 + "var"
    if times == 2:
        payload = payload.replace("%", "%25")
    assert "../" not in payload
    assert UriClass.path_traversal in web_facts([req(f"/view?f={payload}")]).uri_classes


@pytest.mark.parametrize(
    "uri", ["/a?id=5&cat=books&ls=1", "/blog/select-a-plan-from-us", "/about", "/?q=rock+and+roll"]
)
def test_ordinary_requests_are_plain(uri: str) -> None:
    assert web_facts([req(uri)]).uri_classes == [UriClass.plain]


@pytest.mark.parametrize(
    ("agent", "expected"),
    [
        ("sqlmap/1.7", AgentClass.scanner_tool),
        ("curl/8.4", AgentClass.script_library),
        ("Googlebot/2.1", AgentClass.bot_crawler),
        (CHROME, AgentClass.browser),
        ("", AgentClass.empty),
        (None, AgentClass.empty),
        ("something odd", AgentClass.other),
    ],
)
def test_agent(agent: str | None, expected: AgentClass) -> None:
    assert web_facts([req("/", agent=agent)]).agent is expected


def test_most_notable_agent_wins() -> None:
    events = [req("/", agent=CHROME), req("/", index=1, agent="sqlmap/1.7")]
    assert web_facts(events).agent is AgentClass.scanner_tool


def test_scan_counts() -> None:
    events = [
        req(f"/p{i}", status="404" if i < 55 else "200", index=i, seconds=i) for i in range(60)
    ]
    facts = web_facts(events)
    assert facts.share_4xx is ShareBucket.over_50
    assert facts.share_5xx is ShareBucket.none
    assert facts.requests is Bucket.b50_199
    assert facts.distinct_uris is Bucket.b50_199
    assert facts.request_rate is RateBucket.r1_10
    assert facts.success_on_sensitive is False


@pytest.mark.parametrize(
    ("bad", "total", "expected"),
    [(1, 20, ShareBucket.under_10), (1, 10, ShareBucket.p10_50), (5, 10, ShareBucket.p10_50)],
)
def test_share_edges(bad: int, total: int, expected: ShareBucket) -> None:
    events = [req("/", status="500" if i < bad else "200", index=i) for i in range(total)]
    assert web_facts(events).share_5xx is expected


def test_one_event_has_a_rate() -> None:
    facts = web_facts([req("/")])
    assert facts.request_rate is RateBucket.under_1
    assert facts.requests is Bucket.b1


def test_a_burst_within_one_second_is_fast() -> None:
    events = [req("/", index=i) for i in range(40)]
    assert web_facts(events).request_rate is RateBucket.over_10


def test_success_on_sensitive() -> None:
    assert web_facts([req("/uploads/shell.php")]).success_on_sensitive is True
    assert web_facts([req("/uploads/shell.php", status="404")]).success_on_sensitive is False
    assert web_facts([req("/index.html")]).success_on_sensitive is False


def test_methods_are_unique_and_ordered() -> None:
    events = [req("/", method=m, index=i) for i, m in enumerate(["PATCH", "POST", "GET", "get"])]
    assert web_facts(events).methods == [HttpMethod.get, HttpMethod.post, HttpMethod.other]


def test_an_event_without_a_request_line() -> None:
    facts = web_facts([ev(0, **{"c-ip": "1.2.3.4", "sc-status": "408"})])
    assert facts.uri_classes == []
    assert facts.methods == []
    assert facts.distinct_uris is Bucket.b0


def test_no_web_events_gives_none() -> None:
    assert web_facts([]) is None
    assert web_facts([ev(0, user="root")]) is None


HOSTILE = [
    "\x00\udcff%",
    "a" * 60_000,
    "%" * 60_000,
    "%25" * 20_000,
    "../" * 20_000,
    "..;" * 20_000,
    "union " * 10_000,
    "union/*" * 8_000,
    "select " * 8_000,
    "' or " * 12_000,
    "' or '" + " " * 60_000,
    "or 1" * 15_000,
    "<" + " " * 60_000,
    "< /" * 20_000,
    "; " * 30_000,
    "?file=" * 10_000,
    "&page=" + "a" * 60_000,
    "=http://" * 8_000,
    "/uploads/" * 7_000,
    "/wp-content/plugins/" * 3_000,
    ("A" * 79 + " ") * 750,
    "\\x41" * 3 + "\\x" * 30_000,
    "mozilla/" + "bo" * 30_000,
    "." * 60_000,
    "/.git" * 12_000,
]


@pytest.mark.parametrize("text", HOSTILE, ids=range(len(HOSTILE)))
def test_arbitrary_text_never_raises_and_is_fast(text: str) -> None:
    names = ["c-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "sc-status", "cs-user-agent"]
    event = ev(0, **{name: text for name in names})
    start = time.perf_counter()
    assert web_facts([event]) is not None
    assert time.perf_counter() - start < 2
