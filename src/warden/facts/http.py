"""Facts about one HTTP request and response (ARCHITECTURE §17.3, FR-FCT-01).

Every field value read here is untrusted. It is only compared, matched and counted; what comes
out is from the closed vocabulary in ``models/facts.py``. Every repetition in the patterns is
bounded or cannot overlap what follows it, so long hostile text stays cheap.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from enum import StrEnum
from urllib.parse import unquote, unquote_plus

from warden.models.events import NormalizedEvent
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

# A record without any of these is an access-log line, which the web facts cover.
_CONTENT_FIELDS = (
    "http-request-params",
    "http-request-headers",
    "http-request-body",
    "http-response-headers",
    "http-response-body",
)
_MAX_CHARS = 262_144  # per field; the largest record measured is under 6,000
_MAX_CLASSES = 6
_MIN_REFLECTED = 12
_MAX_CANDIDATES = 500
_SIZE_UNIT = 100  # request_size counts started hundreds of characters


def _rx(*alternatives: str) -> re.Pattern[str]:
    return re.compile("|".join(alternatives), re.IGNORECASE)


_COMMANDS = (
    r"(?:cat|id|whoami|uname|ls|wget|curl|nc|bash|sh|ping|sleep|chmod|rm|python|perl|nslookup"
    r"|ifconfig|net user|powershell|cmd\.exe|certutil)(?![\w=.\-])"
)

# In priority order: when more than six classes match, the last ones are dropped.
_PAYLOADS: tuple[tuple[PayloadClass, re.Pattern[str]], ...] = (
    (
        PayloadClass.jndi_lookup,
        _rx(r"\$\{jndi:", r"\$\{\$\{[^{}]{0,30}:[^{}]{0,30}\}"),
    ),
    (
        PayloadClass.code_injection,
        _rx(
            r"<\?php",
            r"<\?=",
            r"\b(?:eval|assert|system|passthru|shell_exec|popen|proc_open|phpinfo"
            r"|base64_decode|call_user_func(?:_array)?|__import__)\(",
            r"runtime\.getruntime\(\)",
            r"\bprocessbuilder\b",
            r"@java\.lang\.",
            r"#_memberaccess",
            r"%\{\(#",
            r"\bos\.system\(",
            r"\{\{\s{0,5}\d{1,9}\s{0,3}\*\s{0,3}\d{1,9}",
            r"\$\{\d{1,9}\*\d{1,9}\}",
            r"class\.module\.classloader",
            r"think\\app/invokefunction",
        ),
    ),
    (
        PayloadClass.command_injection,
        _rx(
            r"(?:[;|`]|&&|\$\()\s{0,5}(?:/(?:usr/)?s?bin/)?" + _COMMANDS,
            r"\$\{ifs\}|\$ifs\b",
            r"/bin/(?:ba)?sh\b",
            r"\bcmd(?:\.exe)?\s{1,5}/c\b",
            r"\b(?:cmd|exec|command)=(?:cat|id|whoami|uname|ls|wget|curl|ping)\b",
        ),
    ),
    (
        PayloadClass.sql_injection,
        _rx(
            r"\bunion\b[\s\S]{0,40}?\bselect\b",
            r"\bselect\b[\s\S]{0,100}?\bfrom\b[\s\S]{0,20}?"
            r"(?:information_schema|sysobjects|mysql\.|\bdual\b|\busers?\b)",
            # A condition that tests no column: `or 1=1`, `'a'='a'`, `name=name`. Plain
            # `and column='x'` is ordinary SQL, which applications do send in requests.
            r"""\b(?:or|and)\b\s{0,5}\(?\s{0,5}(?:\d{1,10}\s{0,5}(?:[=<>]|like\b)\s{0,5}\d"""
            r"""|(?P<q>['"])[^'"]{0,20}(?P=q)\s{0,5}(?:=|like\b)\s{0,5}['"]"""
            r"""|(?P<w>[a-z_]\w{0,19})\s{0,5}=\s{0,5}(?P=w)\b)""",
            r"\b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file)\s{0,3}\(",
            r"\bwaitfor\s{1,5}delay\b",
            r"\binformation_schema\b",
            r"\bxp_cmdshell\b",
            r";\s{0,5}(?:drop\s{1,5}table|insert\s{1,5}into|delete\s{1,5}from)\b",
            r"'\s{0,5}--",
            r"\border\s{1,5}by\s{1,5}\d{1,3}\s{0,5}(?:--|#)",
        ),
    ),
    (
        PayloadClass.serialized_object,
        re.compile(
            r"rO0AB[A-Za-z0-9+/]|\xac\xed\x00\x05|(?i:aced0005)|AAEAAAD/////"
            r'|[OC]:\d{1,6}:"[^"]{1,100}":\d{1,6}:\{'
            r'|"@type"\s{0,5}:\s{0,5}"(?:com\.|java|org\.)'
            r"|!!(?:javax?|com\.sun)\."
        ),
    ),
    (
        PayloadClass.file_inclusion,
        _rx(
            r"\b(?:php|zip|phar|expect)://",
            r"\bfile:///",
            r"\bdata://|\bdata:text/[a-z]{1,10};base64",
            r"=\s{0,3}(?:https?|ftp)://[^&\s?]{0,200}\.(?:txt|php)\b",
            r"\b(?:page|file|include|path|template)=(?:https?|ftp)://",
        ),
    ),
    (
        PayloadClass.path_traversal,
        _rx(r"\.\.[/\\]", r"\.\.;/", r"%c0%ae|%c0%af|%c1%9c"),
    ),
    (
        PayloadClass.sensitive_file,
        _rx(
            r"\betc[/\\]{1,4}(?:passwd|shadow|hosts|group)\b",
            r"/proc/self/",
            r"\b(?:win|boot)\.ini\b",
            r"\bweb-inf\b",
            r"\bweb\.config\b",
            r"\bwp-config\.php",
            r"\.ssh/|\bid_rsa\b",
            r"/\.(?:env|git/|svn/|htpasswd|htaccess)",
            r"windows[/\\]{1,4}system32[/\\]{1,4}config\b",
        ),
    ),
    (
        PayloadClass.xss,
        _rx(
            r"<script\b",
            r"javascript:(?!\s|void\(0?\))",
            r"<(?:img|svg|iframe|body|video|audio|input|details|marquee)\b"
            r"[^<>]{0,200}?\bon[a-z]{3,20}\s{0,3}=",
            r"""\bon(?:error|load|mouseover|focus)\s{0,3}=\s{0,3}['"]?(?:alert|prompt|confirm)\(""",
            r"\balert\((?:1\b|document\.|/)",
            r"<iframe\b",
            r"\bdocument\.cookie\b",
        ),
    ),
)
# Looked for in parameters and bodies only: cookies and tokens make long runs ordinary.
_BLOB = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{100}|(?:\\x[0-9A-Fa-f]{2}){20}")

_SENSITIVE_CONTENT = re.compile(
    r"(?:^|>)root:[^:\n]{0,120}:0:0:"
    r"|(?:^|>)daemon:[^:\n]{0,120}:\d{1,5}:\d{1,5}:"
    r"|-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----"
    r"|\[boot loader\]|; for 16-bit app support"
    r"|<title>phpinfo\(\)</title>"
    r"|\bDB_PASSWORD['\"]?\s{0,5}[=,]"
    r"|<web-app\b",
    re.MULTILINE,
)

_AGENTS: tuple[tuple[AgentClass, re.Pattern[str]], ...] = (
    (
        AgentClass.scanner_tool,
        _rx(
            r"sqlmap|nikto|nmap|nuclei|masscan|zgrab|dirbuster|gobuster|dirsearch|wpscan"
            r"|acunetix|awvs|nessus|openvas|burp|hydra|ffuf|wfuzz|appscan|netsparker|xray"
            r"|goby|arachni|w3af|jaeles"
        ),
    ),
    (
        AgentClass.script_library,
        _rx(
            r"python-requests|python-urllib|aiohttp|httpx|curl/|wget|go-http-client|java/"
            r"|apache-httpclient|okhttp|libwww-perl|ruby|node-fetch|axios|powershell|winhttp"
            r"|restsharp|guzzle|php/|scrapy"
        ),
    ),
    (AgentClass.bot_crawler, _rx(r"bot\b|bot/|crawler|spider|slurp|facebookexternalhit")),
    (AgentClass.browser, _rx(r"^(?:mozilla|opera)/")),
)

_ERROR_TITLE = _rx(
    r"<(?:title|h1)>[^<]{0,200}?(?:\b(?:400|401|403|404|405|500|502|503)\b|error|not found"
    r"|forbidden|unauthorized|bad request)"
)
_PASSWORD_INPUT = _rx(r"""<input\b[^<>]{0,300}?\btype\s{0,3}=\s{0,3}['"]?password""")
_HTML = _rx(r"<!doctype html|<html\b|<head\b|<body\b")
_CONTROL = re.compile("[\x00-\x08\x0e-\x1a\x1c-\x1f\ufffd]")
_FORM = re.compile(r"[^=&\s<>{}]{1,100}=")
_STATUS = re.compile(r"[1-5][0-9]{2}")


def _field(event: NormalizedEvent, path: str) -> str:
    found = event.fields.get(path)
    return "" if found is None else found.value[:_MAX_CHARS]


def _header(headers: str, name: str) -> str:
    prefix = name + ":"
    for line in headers.split("\n"):
        if line[: len(prefix)].lower() == prefix:
            return line[len(prefix) :].strip()
    return ""


def _without_request_line(headers: str) -> str:
    first, _, rest = headers.partition("\n")
    return rest if first.rstrip()[-8:-3] == "HTTP/" else headers


def _decoded(text: str, *, form: bool) -> list[str]:
    """The text as sent, and percent-decoded once and twice."""
    decode = unquote_plus if form else unquote
    once = decode(text)
    return list(dict.fromkeys((text, once, decode(once))))


def _classes(forms: Iterable[str], *, blob: bool) -> set[PayloadClass]:
    found: set[PayloadClass] = set()
    for text in forms:
        found.update(kind for kind, pattern in _PAYLOADS if pattern.search(text))
        if blob and _BLOB.search(text):
            found.add(PayloadClass.encoded_blob)
    return found


def _payloads(event: NormalizedEvent) -> tuple[list[PayloadClass], list[PayloadLocation]]:
    stem = _field(event, "cs-uri-stem")
    query = _field(event, "cs-uri-query")
    params = _field(event, "http-request-params")
    body = _field(event, "http-request-body")
    headers = _field(event, "http-request-headers")
    if stem:  # the request line repeats the URI, which is read from its own fields
        headers = _without_request_line(headers)
    parts: list[tuple[PayloadLocation, str]] = [
        (PayloadLocation.uri, stem),
        (PayloadLocation.query, query),
        # The sensor's parameter string may repeat the body; it is then counted as body.
        (PayloadLocation.query, "" if params and params in body else params),
        (PayloadLocation.body, body),
        (PayloadLocation.header, headers),
        (PayloadLocation.header, _field(event, "cs-host")),
        (PayloadLocation.header, _field(event, "cs-user-agent")),
        (PayloadLocation.header, _field(event, "cs-referer")),
    ]
    classes: set[PayloadClass] = set()
    locations: list[PayloadLocation] = []
    for location, text in parts:
        if not text:
            continue
        is_form = location in (PayloadLocation.query, PayloadLocation.body)
        found = _classes(_decoded(text, form=is_form), blob=is_form)
        if found:
            classes |= found
            if location not in locations:
                locations.append(location)
    ranked = [kind for kind, _ in _PAYLOADS] + [PayloadClass.encoded_blob]
    kept = [kind for kind in ranked if kind in classes][:_MAX_CLASSES]
    return kept or [PayloadClass.none], locations


def _reflected(event: NormalizedEvent, response: str) -> bool:
    """A request value that carries a payload, 12 characters or more, is in the response."""
    if not response:
        return False
    pieces: set[str] = set()
    for path in ("cs-uri-query", "http-request-params", "http-request-body"):
        text = _field(event, path)
        for piece in text.split("&"):
            pieces.update(_decoded(piece.partition("=")[2] or piece, form=True))
            pieces.update(_decoded(piece, form=True))
        pieces.update(text.split('"'))  # string values of a JSON or XML body
    pieces.update(_decoded(_field(event, "cs-uri-stem"), form=False))
    echoed = sorted(
        (piece for piece in pieces if len(piece) >= _MIN_REFLECTED),
        key=lambda piece: (-len(piece), piece),
    )[:_MAX_CANDIDATES]
    return any(piece in response and _classes((piece,), blob=True) for piece in echoed)


def _agent(value: str) -> AgentClass:
    value = value.strip()
    if value in ("", "-"):
        return AgentClass.empty
    return next((kind for kind, pattern in _AGENTS if pattern.search(value)), AgentClass.other)


def _is_binary(text: str) -> bool:
    return _CONTROL.search(text[:4096]) is not None


def _request_content(headers: str, body: str) -> ContentKind:
    text = body.strip()
    if not text:
        return ContentKind.none
    declared = _header(headers, "content-type").lower()
    if declared:
        for marker, kind in (
            ("x-www-form-urlencoded", ContentKind.form),
            ("multipart/", ContentKind.multipart),
            ("json", ContentKind.json),
            ("xml", ContentKind.xml),
            ("text/", ContentKind.text),
            ("octet-stream", ContentKind.binary),
            ("serialized", ContentKind.binary),
        ):
            if marker in declared:
                return kind
        return ContentKind.other
    if _is_binary(text):
        return ContentKind.binary
    if "content-disposition: form-data" in text[:4096].lower():
        return ContentKind.multipart
    if text[0] in "{[":
        return ContentKind.json
    if text[0] == "<":
        return ContentKind.xml
    return ContentKind.form if _FORM.match(text) else ContentKind.text


def _response_body(body: str, status: StatusClass) -> BodyClass:
    text = body.strip()
    if not text:
        return BodyClass.empty
    if _is_binary(text):
        return BodyClass.binary
    html = _HTML.search(text) is not None
    if _PASSWORD_INPUT.search(text):
        return BodyClass.login_page
    if _ERROR_TITLE.search(text) or (html and status in (StatusClass.s4xx, StatusClass.s5xx)):
        return BodyClass.error_page
    if html:
        return BodyClass.html
    if text.startswith("<?xml") or (text[0] == "<" and text[-1] == ">"):
        return BodyClass.xml
    if (text[0], text[-1]) in (("{", "}"), ("[", "]")):
        return BodyClass.json
    return BodyClass.other


def _status(value: str) -> StatusClass:
    value = value.strip()
    return StatusClass[f"s{value[0]}xx"] if _STATUS.fullmatch(value) else StatusClass.none


def _size(chars: int) -> Bucket:
    units = -(-chars // _SIZE_UNIT)
    for bucket, top in (
        (Bucket.b0, 0),
        (Bucket.b1, 1),
        (Bucket.b2_4, 4),
        (Bucket.b5_9, 9),
        (Bucket.b10_49, 49),
        (Bucket.b50_199, 199),
    ):
        if units <= top:
            return bucket
    return Bucket.b200_plus


def _member[T: StrEnum](vocabulary: type[T], value: str, default: T) -> T:
    return next((member for member in vocabulary if member.value == value), default)


def http_exchange_facts(event: NormalizedEvent) -> HttpExchangeFacts | None:
    """Facts for one request and response; ``None`` when the event carries no content field."""
    if not any(path in event.fields for path in _CONTENT_FIELDS):
        return None
    headers = _field(event, "http-request-headers")
    request_body = _field(event, "http-request-body")
    response = _field(event, "http-response-body")
    status = _status(_field(event, "sc-status"))
    classes, locations = _payloads(event)
    size = sum(
        len(_field(event, path))
        for path in ("cs-uri-stem", "cs-uri-query", "http-request-headers", "http-request-body")
    )
    return HttpExchangeFacts(
        payload_classes=classes,
        payload_locations=locations,
        agent=_agent(_field(event, "cs-user-agent") or _header(headers, "user-agent")),
        method=_member(HttpMethod, _field(event, "cs-method").strip().lower(), HttpMethod.other),
        status=status,
        has_request_body=bool(request_body.strip()),
        request_content=_request_content(headers, request_body),
        response_body=_response_body(response, status),
        payload_reflected=_reflected(event, response),
        sensitive_content_returned=_SENSITIVE_CONTENT.search(response) is not None,
        request_size=_size(size),
        attack_type=_member(
            ExternalAttackType, _field(event, "external_attack_type"), ExternalAttackType.other
        ),
        kill_chain=_member(
            ExternalKillChain, _field(event, "external_kill_chain"), ExternalKillChain.other
        ),
    )
