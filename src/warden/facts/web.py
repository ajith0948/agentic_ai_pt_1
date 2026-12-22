"""Web facts from access-log events (ARCHITECTURE §17.3, TASKS V2.3).

Field values are untrusted text: they are compared, matched and counted here, and only
vocabulary values leave this module. Every pattern has bounded repetition, so hostile input
cannot make it backtrack badly.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from urllib.parse import unquote

from warden.facts.auth import bucket, event_order
from warden.models.events import NormalizedEvent
from warden.models.facts import (
    AgentClass,
    HttpMethod,
    RateBucket,
    ShareBucket,
    UriClass,
    WebFacts,
)

_WEB_FIELDS = ("cs-method", "cs-uri-stem", "cs-uri-query", "sc-status", "cs-user-agent")
_MAX_SCAN = 65536  # the loaders' line limit
_LONG_QUERY = 512


def _compile(*patterns: str) -> re.Pattern[str]:
    return re.compile("|".join(patterns), re.IGNORECASE)


# Matched against the whole request target (stem and query).
_TARGET_PATTERNS = {
    UriClass.path_traversal: _compile(r"\.\.;?[/\\]", r"[/\\=]\.\.(?![^&?#])"),
    UriClass.sql_injection: _compile(
        r"\bunion\b[\s/*()]{1,20}(?:all[\s/*()]{1,20})?select\b",
        r"\bselect\b[\s/*(][^\n]{0,100}?\bfrom\b[\s/*(]",
        r"['\"]\s{0,8}\b(?:or|and)\b\s{0,8}['\"]?\w{1,20}['\"]?\s{0,8}=",
        r"\b(?:or|and)\b\s{1,8}\d{1,10}\s{0,8}=\s{0,8}\d",
        r"\b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file)\s{0,4}\(",
        r"information_schema|\binto\s{1,8}outfile\b|\bwaitfor\s{1,8}delay\b",
        r";\s{0,8}drop\s{1,8}table\b",
    ),
    UriClass.command_injection: _compile(
        r"(?:[;|`&\n]|\$\()\s{0,8}(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|ping|sleep|rm|"
        r"chmod|python|perl|powershell|cmd)(?![\w=.\-\[])",
        r"[?&](?:cmd|exec|command)=(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|ping|rm|"
        r"chmod|powershell)(?![\w=.\-])",
        r"\$\{ifs\}|/bin/(?:ba)?sh\b|\bcmd\.exe\b",
    ),
    UriClass.xss: _compile(
        r"<\s{0,8}/?\s{0,8}(?:script|svg|img|iframe|body|object|embed)\b",
        r"javascript:|document\.cookie|\balert\s{0,4}\(",
        r"\bon(?:error|load|mouseover|focus|click)\s{0,8}=",
    ),
    UriClass.file_inclusion: _compile(
        r"(?:php|phar|zip|expect|file|glob|zlib)://|\bdata://",
        r"=(?:/etc/(?:passwd|shadow|hosts)|/proc/self/|[a-z]:[\\/])",
        r"=(?:https?|ftp)://[^&\s]{1,200}\.(?:php|txt)\b",
    ),
}

# Matched against the path only.
_STEM_PATTERNS = {
    UriClass.scanner_path: _compile(
        r"/(?:\.env|\.git(?![^/])|\.svn/|\.aws/|\.ds_store|phpinfo\.php|server-status|cgi-bin/|"
        r"vendor/phpunit|actuator|solr/|boaform|hnap1|owa/auth|web-inf/|jmx-console|_ignition)"
    ),
    UriClass.admin_path: _compile(r"/admin|/wp-admin|/phpmyadmin|/manager/html"),
    UriClass.login_path: _compile(r"wp-login|/log-?in|/sign-?in|/logon"),
    UriClass.upload_path: _compile(r"/(?:uploads?|file-?upload|filemanager)(?![\w\-])"),
    UriClass.backup_or_config_file: _compile(
        r"\.(?:bak|backup|old|orig|save|swp|sql|tar|tgz|gz|zip|rar|7z|conf|config|ini|env|yml|"
        r"yaml|log)(?![^;/])",
        r"wp-config|~$",
    ),
    UriClass.cms_enumeration: _compile(
        r"/wp-json/wp/v2/users|/xmlrpc\.php|/wp-includes/wlwmanifest\.xml",
        r"/wp-content/(?:plugins|themes)/[^/]{0,100}/(?:readme|changelog)\.txt",
    ),
}
_AUTHOR_PROBE = re.compile(r"(?:^|&)author=\d", re.IGNORECASE)
_UPLOADS_DIR = re.compile(r"/uploads?/", re.IGNORECASE)
_SCRIPT = re.compile(r"\.(?:php\d?|phtml|phar|aspx?|jspx?|cgi|pl|py|sh)(?![^/;])", re.IGNORECASE)
_ENCODED = _compile(
    r"%25[0-9a-f]{2}", r"(?:\\x[0-9a-f]{2}){4}", r"%u[0-9a-f]{4}", r"[a-z0-9+/]{80}"
)
_SENSITIVE = frozenset({UriClass.admin_path, UriClass.upload_path, UriClass.script_under_uploads})

_AGENTS = (
    (
        AgentClass.scanner_tool,
        _compile(
            r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|dirb/|wpscan|acunetix|"
            r"nessus|openvas|burp|arachni|ffuf|wfuzz|feroxbuster|whatweb|w3af|owasp.zap|hydra|"
            r"metasploit|jaeles|censysinspect"
        ),
    ),
    (
        AgentClass.script_library,
        _compile(
            r"curl/|wget/|python-requests|python-urllib|aiohttp|httpx|go-http-client|okhttp|"
            r"libwww-perl|\bjava/|apache-httpclient|axios|node-fetch|guzzlehttp|\bruby\b|"
            r"powershell|winhttp|lwp::"
        ),
    ),
    (AgentClass.bot_crawler, _compile(r"bot\b|crawler|spider|slurp|facebookexternalhit")),
)
_BROWSER = _compile(r"chrome/|firefox/|safari/|edg/|msie |trident/|opera|gecko/")
# Most notable first: one value stands for every client in the alert.
_AGENT_ORDER = (
    AgentClass.scanner_tool,
    AgentClass.script_library,
    AgentClass.bot_crawler,
    AgentClass.other,
    AgentClass.browser,
    AgentClass.empty,
)


def classify_agent(agent: str) -> AgentClass:
    text = agent[:_MAX_SCAN].strip()
    if text in ("", "-"):
        return AgentClass.empty
    for agent_class, pattern in _AGENTS:
        if pattern.search(text):
            return agent_class
    if text.lower().startswith(("mozilla/", "opera/")) and _BROWSER.search(text):
        return AgentClass.browser
    return AgentClass.other


def _decodings(text: str) -> list[str]:
    """The text as logged, then percent-decoded once and twice."""
    once = unquote(text)
    return list(dict.fromkeys((text, once, unquote(once))))


def classify_uri(stem: str, query: str) -> set[UriClass]:
    """The classes of one request; ``{plain}`` when nothing matches."""
    stem, query = stem[:_MAX_SCAN], query[:_MAX_SCAN]
    stems = _decodings(stem)
    queries = _decodings(query)
    # "+" means a space in a query string.
    queries += [q.replace("+", " ") for q in queries if "+" in q]
    targets = _decodings(f"{stem}?{query}" if query else stem)
    targets += [t.replace("+", " ") for t in targets if "+" in t]

    found = {c for c, p in _TARGET_PATTERNS.items() if any(p.search(t) for t in targets)}
    found |= {c for c, p in _STEM_PATTERNS.items() if any(p.search(s) for s in stems)}
    for text in stems:
        uploads = _UPLOADS_DIR.search(text)
        if uploads and _SCRIPT.search(text, uploads.end()):
            found.add(UriClass.script_under_uploads)
    if any(_AUTHOR_PROBE.search(q) for q in queries):
        found.add(UriClass.cms_enumeration)
    if len(query) > _LONG_QUERY:
        found.add(UriClass.long_query)
    if _ENCODED.search(stem) or _ENCODED.search(query):
        found.add(UriClass.encoded_payload)
    return found or {UriClass.plain}


def _value(event: NormalizedEvent, name: str) -> str | None:
    field = event.fields.get(name)
    return None if field is None else field.value


def _method(value: str) -> HttpMethod:
    name = value.lower() if len(value) <= 7 else ""
    return HttpMethod(name) if name in HttpMethod.__members__ else HttpMethod.other


def _status_class(value: str | None) -> str:
    """The first digit of a three-digit status, else an empty string."""
    if value is None or len(value) != 3 or not (value.isascii() and value.isdigit()):
        return ""
    return value[0]


def _share(count: int, total: int) -> ShareBucket:
    if count == 0:
        return ShareBucket.none
    if count * 10 < total:
        return ShareBucket.under_10
    if count * 2 <= total:
        return ShareBucket.p10_50
    return ShareBucket.over_50


def _rate(events: Sequence[NormalizedEvent]) -> RateBucket:
    """``events`` is in time order. One request is under 1/s; a span under 1 s counts as 1 s."""
    if len(events) < 2:
        return RateBucket.under_1
    seconds = (event_order(events[-1])[0] - event_order(events[0])[0]).total_seconds()
    rate = len(events) / max(seconds, 1.0)
    if rate < 1:
        return RateBucket.under_1
    return RateBucket.r1_10 if rate <= 10 else RateBucket.over_10


def web_facts(events: Sequence[NormalizedEvent]) -> WebFacts | None:
    """Facts over the web requests of one alert; None when it has none."""
    web = sorted(
        (e for e in events if any(name in e.fields for name in _WEB_FIELDS)), key=event_order
    )
    if not web:
        return None

    classes: set[UriClass] = set()
    agents: set[AgentClass] = set()
    methods: set[HttpMethod] = set()
    uris: set[tuple[str, str]] = set()
    statuses: list[str] = []
    success_on_sensitive = False
    for event in web:
        status = _status_class(_value(event, "sc-status"))
        statuses.append(status)
        agents.add(classify_agent(_value(event, "cs-user-agent") or ""))
        if (method := _value(event, "cs-method")) is not None:
            methods.add(_method(method))
        stem, query = _value(event, "cs-uri-stem"), _value(event, "cs-uri-query")
        if stem is None and query is None:
            continue
        uris.add((stem or "", query or ""))
        found = classify_uri(stem or "", query or "")
        classes |= found
        success_on_sensitive = success_on_sensitive or (status == "2" and bool(found & _SENSITIVE))

    return WebFacts(
        uri_classes=list(classes),
        agent=next(a for a in _AGENT_ORDER if a in agents),
        methods=[m for m in HttpMethod if m in methods],
        requests=bucket(len(web)),
        distinct_uris=bucket(len(uris)),
        share_4xx=_share(statuses.count("4"), len(web)),
        share_5xx=_share(statuses.count("5"), len(web)),
        request_rate=_rate(web),
        success_on_sensitive=success_on_sensitive,
    )
