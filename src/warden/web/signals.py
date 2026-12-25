"""Attack signals of one request value: which attack patterns it matches, and its shape (§17.13).

The patterns are those of the OWASP Core Rule Set (Apache License 2.0), read from
``config/web_signals.json``; ``scripts/build_web_signals.py`` makes that file. A match is a feature
for the ML model, never a verdict: many patterns also match ordinary text.

The text is hostile. The build leaves out every pattern that a prepared text can make slow, and a
value is cut to ``values.MAX_TEXT`` characters before any pattern sees it.
"""

from __future__ import annotations

import html
import math
import re
from collections import Counter
from collections.abc import Callable, Mapping
from pathlib import Path

from warden.models.web_request import Place, SignalRule, SignalRules
from warden.web.values import decoded, unescaped, url_decoded

_MAX_CACHED = 100_000
FAMILIES: Mapping[str, str] = {
    "900": "own_sign",  # written for this project (scripts/build_web_signals.py)
    "913": "scanner",
    "921": "protocol_attack",
    "930": "file_access",
    "931": "remote_file",
    "932": "command_execution",
    "933": "php_code",
    "934": "code_or_template",
    "941": "script_injection",
    "942": "sql_injection",
    "944": "java_code",
}


def _command_line(text: str) -> str:
    text = re.sub(r"[\\\"'^]", "", text).replace(",", " ").replace(";", " ")
    return re.sub(r" (?=[/(])", "", re.sub(r"\s+", " ", text)).lower()


def _normal_path(text: str) -> str:
    text = re.sub(r"/{2,}", "/", text).replace("/./", "/")
    for _ in range(4):
        after = re.sub(r"(^|/)(?!\.\./)[^/]+/\.\./", r"\1", text)
        if after == text:
            break
        text = after
    return text


TRANSFORMS: Mapping[str, Callable[[str], str]] = {
    "lowercase": str.lower,
    "urlDecode": url_decoded,
    "urlDecodeUni": lambda text: url_decoded(unescaped(text)),
    "htmlEntityDecode": lambda text: html.unescape(text) if "&" in text else text,
    "jsDecode": unescaped,
    "escapeSeqDecode": unescaped,
    "cssDecode": lambda text: text.replace("\\", ""),
    "removeNulls": lambda text: text.replace("\0", ""),
    "replaceNulls": lambda text: text.replace("\0", " "),
    "compressWhitespace": lambda text: re.sub(r"\s+", " ", text),
    "removeWhitespace": lambda text: re.sub(r"\s+", "", text),
    "replaceComments": lambda text: re.sub(r"(?s)/\*.*?(?:\*/|$)", " ", text),
    "removeComments": lambda text: re.sub(r"(?s)/\*.*?\*/", "", text),
    "removeCommentsChar": lambda text: re.sub(r"/\*|\*/|--|#", "", text),
    "cmdLine": _command_line,
    "normalizePath": _normal_path,
    "normalisePath": _normal_path,
    "normalizePathWin": lambda text: _normal_path(text.replace("\\", "/")),
}

# How often each kind of telling word occurs. Written by hand from what the attacks need to work.
_WORDS: Mapping[str, re.Pattern[str]] = {
    "sql": re.compile(
        r"(?i)\b(?:select|union|insert|update|delete|drop|from|where|having|order\s+by|group\s+by"
        r"|sleep|benchmark|waitfor|concat|char|cast|convert|exec|information_schema|or|and|null"
        r"|like|between)\b"
    ),
    "script": re.compile(
        r"(?i)<\s*/?\s*[a-z!]|\bon\w{3,20}\s*=|javascript:|alert\s*\(|document\.|eval\("
        r"|fromcharcode|prompt\(|confirm\("
    ),
    "shell": re.compile(
        r"(?i)\b(?:cat|ls|id|whoami|wget|curl|nc|bash|sh|ping|uname|chmod|rm|echo|powershell"
        r"|cmd(?:\.exe)?|dir|type|netstat|ifconfig|passwd|python|perl)\b"
    ),
    "path": re.compile(r"(?i)\.\.[/\\]|/etc/|\\windows|/proc/|/var/|\.ini\b|web-inf|\.\.;"),
    "template": re.compile(r"(?i)\$\{|\{\{|<%|#\{|\{%|jndi|\(\)\s*\{"),
    "address": re.compile(r"(?i)\b(?:https?|ftp|file|php|data|gopher|dict|ldap|expect|phar)://?"),
    "hidden_page": re.compile(
        r"(?i)/\.(?:git|svn|env|ht|aws|ssh|ds_store)|phpmyadmin|phpinfo|wp-(?:admin|login|config)"
        r"|xmlrpc|/actuator|/manager/|/console|\.(?:bak|old|sql|swp|tar|zip|rar|log|conf|cfg|inc)\b"
        r"|/cgi-bin|/vendor/|shell|setup\.php|install\.php|/solr|/jenkins|/owa/|/autodiscover"
        r"|/boaform|/hnap"
    ),
    "code": re.compile(
        r"(?i)runtime|processbuilder|getclass|__class__|system\s*\(|passthru|shell_exec"
        r"|base64_decode|assert\s*\(|include\s*\(|require|\$_(?:get|post|request|server)|<\?php"
        r"|ognl|@java|allowstaticmethodaccess|classloader|invokefunction|call_user_func"
    ),
    "xml": re.compile(r"(?i)<!doctype|<!entity|system\s+[\"']|xi:include"),
}
_CHARACTERS: Mapping[str, str] = {
    "quote": "'\"",
    "angle": "<>",
    "chain": ";|&`",
    "round": "()",
    "curly": "${}",
    "comment": "*#",
    "backslash": "\\",
    "newline": "\n\r",
    "slash": "/",
    "dot": ".",
    "equals": "=",
    "percent": "%",
}
_ORDINARY = frozenset(" .-_,/:@")


def _entropy(text: str) -> float:
    size = len(text)
    return -sum(n / size * math.log2(n / size) for n in Counter(text).values()) if size else 0.0


def shape(text: str) -> dict[str, float]:
    """The make-up of one value after decoding. Nothing here depends on the rest of the request."""
    plain = decoded(text)
    size = max(len(plain), 1)
    special = sum(not c.isalnum() and c not in _ORDINARY for c in plain)
    found = {
        "length": math.log1p(size),
        "special": math.log1p(special),
        "special_share": special / size if size >= 4 else 0.0,
        "digits": sum(c.isdigit() for c in plain) / size,
        "letters": sum(c.isalpha() for c in plain) / size,
        "spaces": plain.count(" ") / size,
        "non_ascii": sum(ord(c) > 126 for c in plain) / size,
        "control": float(any(ord(c) < 32 and c not in "\r\n\t" for c in plain)),
        "entropy": _entropy(plain[:500]),
        "odd_quotes": float(size < 400 and bool(plain.count("'") % 2 or plain.count('"') % 2)),
        "encoded": float(plain != text) + float(decoded_twice(text)),
    }
    for name, characters in _CHARACTERS.items():
        found[f"char_{name}"] = math.log1p(sum(plain.count(c) for c in characters))
    for name, pattern in _WORDS.items():
        found[f"word_{name}"] = float(min(sum(1 for _ in pattern.finditer(plain)), 12))
    return found


def decoded_twice(text: str) -> bool:
    once = url_decoded(text)
    return url_decoded(once) != once


class SignalSet:
    """The patterns, ready to be matched. Results are cached: clients repeat their values."""

    def __init__(self, rules: SignalRules) -> None:
        self.rules = rules.rules
        self._compiled = [
            (rule, re.compile(rule.pattern, re.IGNORECASE if rule.ignore_case else 0))
            for rule in rules.rules
        ]
        self._cache: dict[tuple[Place, str], tuple[SignalRule, ...]] = {}

    def matches(self, place: Place, text: str) -> tuple[SignalRule, ...]:
        key = (place, text)
        if key not in self._cache:
            if len(self._cache) >= _MAX_CACHED:
                self._cache.clear()
            views: dict[tuple[str, ...], str] = {}
            hits = []
            for rule, pattern in self._compiled:
                if place not in rule.places:
                    continue
                if rule.transforms not in views:
                    view = text
                    for name in rule.transforms:
                        view = TRANSFORMS[name](view)
                    views[rule.transforms] = view
                if pattern.search(views[rule.transforms]):
                    hits.append(rule)
            self._cache[key] = tuple(hits)
        return self._cache[key]

    def features(self, place: Place, text: str) -> dict[str, float]:
        """Every signal of one value, by name. A signal that is absent counts as 0."""
        found = shape(text)
        found[f"place_{place}"] = 1.0
        hits = self.matches(place, text)
        for rule in hits:
            found[f"rule_{rule.rule_id}"] = 1.0
            for name in (f"family_{rule.family}", f"level_{rule.level}"):
                found[name] = found.get(name, 0.0) + 1.0
        found["families"] = float(len({rule.family for rule in hits}))
        return found


def load_signals(path: Path) -> SignalSet:
    return SignalSet(SignalRules.model_validate_json(path.read_bytes()))
