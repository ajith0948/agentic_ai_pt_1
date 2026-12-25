"""Split a web request into its single values, and decode a value as a web server would.

A single value looks the same whatever site, client or data set it comes from, and a whole request
does not. So both the ML model and the reader work on values. Pure functions, no I/O. The input is
hostile: every pattern is linear, and depth, number and length are bounded.
"""

from __future__ import annotations

import base64
import html
import json
import re
from collections.abc import Iterator
from urllib.parse import unquote, unquote_plus

from warden.models.events import NormalizedEvent
from warden.models.web_request import RequestValue, WebRequest

MAX_VALUES = 2000  # of one request; the middle of a longer list is left out
MAX_TEXT = 2000  # of one value; the middle of a longer one is left out
_MAX_BODY = 200_000
_MAX_DEPTH = 40
_PLAIN_NAME = 80
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_URL_SAFE = str.maketrans("-_", "+/")
_MAX_WRAPPED = 5  # Base64 parts looked into per value
_ROUNDS = 3  # how often a value is decoded
# Headers that a browser or proxy fills in and that no attack list targets.
_PLAIN_HEADERS = frozenset(
    {"accept", "accept-encoding", "accept-language", "accept-charset", "connection", "host",
     "content-length", "cache-control", "pragma", "upgrade-insecure-requests", "date", "te",
     "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-fetch-dest", "sec-fetch-mode",
     "sec-fetch-site", "sec-fetch-user", "x-forwarded-for", "x-real-ip", "if-modified-since",
     "if-none-match", "dnt", "priority", "keep-alive"}
)  # fmt: skip
_FORM = re.compile(r"[\w.\[\]%$+-]{1,80}=")
_PART_NAME = re.compile(r'name="([^"\n]{1,500})"')
# What an ordinary part header holds: its field and file name, and the kind of content.
_PART_HEAD = re.compile(
    r"(?i)content-disposition: *form-data|(?:file)?name=\"[^\"\n]{0,500}\"(?=;|\n|$)"
    r"|content-(?:type|transfer-encoding|length): *[\w/.+-]{1,80}(?:; *charset=[\w-]{1,20})?"
    r"(?=\n|$)"
)
_UNICODE = re.compile(r"(?i)(?:%u|\\u)([0-9a-f]{4})")
_HEX = re.compile(r"(?i)\\x([0-9a-f]{2})")


def shorten(text: str, limit: int = MAX_TEXT) -> str:
    """The start and the end: a payload is put at either, and padding goes in the middle."""
    if len(text) <= limit:
        return text
    return text[: limit * 2 // 3] + " " + text[-(limit // 3) :]


def url_decoded(text: str) -> str:
    return unquote_plus(text) if "%" in text or "+" in text else text


def unescaped(text: str) -> str:
    if "\\" not in text and "%u" not in text.lower():
        return text
    text = _UNICODE.sub(lambda match: chr(int(match[1], 16)), text)
    return _HEX.sub(lambda match: chr(int(match[1], 16)), text)


def decoded(text: str) -> str:
    """URL, script and HTML escapes removed, repeatedly: attacks are often wrapped twice."""
    for _ in range(_ROUNDS):
        after = unescaped(url_decoded(text))
        after = html.unescape(after) if "&" in after else after
        if after == text:
            break
        text = after
    return text.encode("utf-8", "replace").decode("utf-8")


def base64_texts(text: str) -> list[str]:
    """What stands inside the Base64 parts of ``text``, also when wrapped more than once. Only
    readable text counts: a random id decodes to noise."""
    found = []
    for part in _BASE64.findall(unquote(text))[:_MAX_WRAPPED]:
        inner, readable = part, None
        for _ in range(_ROUNDS):
            opened = _base64_text(inner)
            if opened is None:
                break
            inner = readable = opened
        if readable is not None:
            found.append(readable)
    return found


def _base64_text(text: str) -> str | None:
    text = text.strip().rstrip("=")
    if _BASE64.fullmatch(text) is None:
        return None
    try:
        raw = base64.b64decode(text.translate(_URL_SAFE) + "=" * (-len(text) % 4), validate=True)
        opened = raw.decode("utf-8")
    except ValueError:
        return None
    readable = sum(c.isprintable() or c in "\r\n\t" for c in opened)
    return opened if readable >= 0.95 * len(opened) else None


def is_plain_name(name: str) -> bool:
    """Whether a parameter name is an ordinary one, which tells nothing."""
    return len(name) <= _PLAIN_NAME and all(c.isalnum() or c in "_-.[]$:" for c in name)


def _pairs(query: str) -> Iterator[RequestValue]:
    for part in query[:_MAX_BODY].split("&"):
        name, equals, value = part.partition("=")
        if not equals:
            if name:
                yield RequestValue(place="argument", text=name)
            continue
        plain = url_decoded(name)
        if not is_plain_name(plain):
            yield RequestValue(place="name", text=name)
        if value:
            yield RequestValue(place="argument", name=plain, text=value)


def _leaves(value: object, name: str, depth: int = 0) -> Iterator[RequestValue]:
    if depth > _MAX_DEPTH:
        return
    if isinstance(value, dict):
        for key, inner in value.items():
            if not is_plain_name(str(key)):
                yield RequestValue(place="name", text=str(key))
            yield from _leaves(inner, str(key), depth + 1)
    elif isinstance(value, list):
        for inner in value:
            yield from _leaves(inner, name, depth + 1)
    elif isinstance(value, str) and value:
        yield RequestValue(place="argument", name=name, text=value)


def _parts(body: str) -> Iterator[RequestValue]:
    """The fields of a multipart form. What does not follow the form is a value too: attack tools
    leave out the empty line, and put the payload in a file name."""
    for part in re.split(r"(?m)^--[^\n]*$", body):
        head, empty_line, value = part.strip("\n").partition("\n\n")
        names = _PART_NAME.findall(head)
        for name in names:
            yield RequestValue(place="argument", name="field or file name", text=name)
        rest = _PART_HEAD.sub(" ", head).strip(" ;\n")
        if rest:
            yield RequestValue(place="argument", name="part header", text=rest)
        if empty_line and value.strip():
            yield RequestValue(place="argument", name=names[0] if names else "", text=value.strip())


def _body(body: str) -> Iterator[RequestValue]:
    body = body.replace("\r\n", "\n")[:_MAX_BODY]
    start = body.lstrip()
    if start[:1] in ("{", "["):
        try:
            found = list(_leaves(json.loads(start), ""))
        except (ValueError, RecursionError):
            pass
        else:
            yield from found
            return
    if "content-disposition: form-data" in body.lower():
        yield from _parts(body)
    elif _FORM.match(start):
        yield from _pairs(body.strip())
    elif start:
        yield RequestValue(place="argument", name="body", text=body)


def _headers(headers: tuple[tuple[str, str], ...]) -> Iterator[RequestValue]:
    for name, value in headers:
        if name.lower() == "cookie":
            for part in value.split(";"):
                key, _, inner = part.strip().partition("=")
                if inner:
                    yield RequestValue(place="cookie", name=key, text=inner)
        elif value and name.lower() not in _PLAIN_HEADERS:
            yield RequestValue(place="header", name=name, text=value)


def _clean(value: RequestValue) -> RequestValue:
    """Short enough to be scanned, and without lone surrogates: JSON can carry them."""
    text = shorten(value.text).encode("utf-8", "replace").decode("utf-8")
    name = value.name[:MAX_TEXT].encode("utf-8", "replace").decode("utf-8")
    return value.model_copy(update={"text": text, "name": name})


def _unwrapped(value: RequestValue) -> list[RequestValue]:
    return [
        value.model_copy(update={"name": f"{value.name} (Base64)".lstrip(), "text": text})
        for text in base64_texts(value.text[:_MAX_BODY])
    ]


def request_values(request: WebRequest) -> list[RequestValue]:
    """The path first, then every value once, in the order of the request. Names of parameters are
    values too when they are not plain ones, and so is readable text inside Base64."""
    path, _, query = request.url.partition("?")
    found = [RequestValue(place="path", text=path)]
    for source in (_pairs(query) if query else (), _body(request.body), _headers(request.headers)):
        found += source
    found = [inner for value in found for inner in (value, *_unwrapped(value))]
    if len(found) > MAX_VALUES:  # filler goes in the middle, as in ``shorten``
        found = found[: MAX_VALUES // 2] + found[-MAX_VALUES // 2 :]
    return list(dict.fromkeys(_clean(value) for value in found))


def _field(event: NormalizedEvent, name: str) -> str:
    field = event.fields.get(name)
    value = "" if field is None else field.value
    return "" if value == "-" else value


def request_of(event: NormalizedEvent) -> WebRequest | None:
    """The web request an event records, or None when it records none."""
    method, stem = _field(event, "cs-method"), _field(event, "cs-uri-stem")
    if not method:
        return None
    query = _field(event, "cs-uri-query")
    headers = []
    for line in _field(event, "http-request-headers").splitlines():
        name, colon, value = line.partition(":")
        if colon and name.strip():
            headers.append((name.strip(), value.strip()))
    present = {name.lower() for name, _ in headers}
    for name, path in (("User-Agent", "cs-user-agent"), ("Referer", "cs-referer")):
        if name.lower() not in present and (value := _field(event, path)):
            headers.append((name, value))
    return WebRequest(
        method=method,
        url=stem + (f"?{query}" if query else ""),
        headers=tuple(headers),
        body=_field(event, "http-request-body") or _field(event, "http-request-params"),
    )
