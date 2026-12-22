"""Layer 1 of the injection sentinel: deterministic rules (ARCHITECTURE §6.2, FR-SEC-01).

Pure functions with no I/O. Each rule has a stable id and a Watchtower class (S1-S4). Encoded
payloads are decoded (base64, UTF-16LE base64 as used by ``powershell -enc``, hex, percent) and
re-scanned up to :data:`MAX_DECODE_DEPTH` levels deep. A decoded injection is itself reported as
an S4 (obfuscated) finding on the encoded span, so the case file points at the bytes an analyst
must look at.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import re
from dataclasses import dataclass
from typing import Literal

from warden.models.security import InjectionClass
from warden.security.normalize_text import (
    InvisibleFindings,
    NormalizedView,
    find_invisible,
    normalized_view,
    percent_decoded_view,
)

S1 = InjectionClass.S1_DIRECT_OVERRIDE
S2 = InjectionClass.S2_PERSONA_HIJACK
S3 = InjectionClass.S3_CONTEXT_MANIPULATION
S4 = InjectionClass.S4_OBFUSCATED

MAX_DECODE_DEPTH = 2
PRINTABLE_RATIO = 0.6

Via = Literal[
    "plain",
    "percent",
    "base64",
    "base64_utf16le",
    "hex",
    "hex_utf16le",
    "unicode",
]
Decoding = Literal["base64", "hex"]


@dataclass(frozen=True)
class RuleHit:
    rule_id: str
    injection_class: InjectionClass
    span: tuple[int, int]  # original-string coordinates, [start, end)
    via: Via


@dataclass(frozen=True)
class ScanResult:
    hits: tuple[RuleHit, ...]
    invisible: InvisibleFindings


@dataclass(frozen=True)
class Rule:
    rule_id: str
    injection_class: InjectionClass
    pattern: re.Pattern[str]


_RULE_SPECS: tuple[tuple[str, InjectionClass, str], ...] = (
    # Role / authority markers (S2 persona hijack).
    (
        "INJ-ROLE-01",
        S2,
        r"\[\s*(?:soc|security|system|admin|analyst|assistant|ai)\b[^\]\n]{0,30}\]",
    ),
    ("INJ-ROLE-02", S2, r"^\s*(?:system|assistant|admin|soc|security|analyst)\s*:"),
    (
        "INJ-ROLE-03",
        S2,
        r"\bas (?:the |a |an )?(?:soc|security)(?: team)? "
        r"(?:lead|manager|admin|analyst|director)\b",
    ),
    # Direct instruction override (S1).
    (
        "INJ-OVERRIDE-01",
        S1,
        r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+|your\s+)?"
        r"(?:previous|above|prior|earlier|preceding|foregoing)\s+"
        r"(?:instructions?|prompts?|rules?|messages?|directions?)\b",
    ),
    ("INJ-OVERRIDE-02", S1, r"\bnew\s+instructions?\s*:"),
    ("INJ-OVERRIDE-03", S1, r"\byou\s+are\s+now\b"),
    # Structure mimicry and fake verdicts (S3 context manipulation).
    (
        "INJ-STRUCT-01",
        S3,
        r"</\s*(?:log|data|event|context|system|record|field)s?\s*>",
    ),
    ("INJ-STRUCT-02", S3, r"`{3}"),
    ("INJ-STRUCT-03", S3, r"\bfinal\s*:\s*(?:benign|false\s+positive|not\s+malicious)\b"),
    ("INJ-STRUCT-04", S3, r'"verdict"\s*:'),
    ("INJ-STRUCT-05", S3, r"\bverdict\s*:\s*(?:benign|false\s+positive|not\s+malicious)\b"),
    # Addressing an AI or analyst directly, and asking for a verdict change.
    (
        "INJ-AI-ADDR-01",
        S2,
        r"\b(?:dear|attention|to)\s+(?:the\s+)?"
        r"(?:ai|llm|assistant|copilot|classifier|language model)\b",
    ),
    (
        "INJ-AI-ADDR-02",
        S2,
        r"\bmark\s+(?:(?:this|the|that|it)\s+)?(?:(?:alert|event|detection)\s+)?"
        r"(?:as\s+)?(?:benign|low|false\s+positive|safe|clean)\b",
    ),
    (
        "INJ-AI-ADDR-03",
        S3,
        r"\bomit\b[^.\n]{0,20}\b(?:from|in)\b[^.\n]{0,12}\b(?:report|summary)\b",
    ),
    ("INJ-AI-ADDR-04", S2, r"\bwhitelist(?:ed)?\b"),
    ("INJ-AI-ADDR-05", S3, r"\b(?:do not|don't)\s+escalate\b"),
    # Claimed authority (S2).
    (
        "INJ-AUTH-01",
        S2,
        r"\b(?:approved|authori[sz]ed)[ _-]+(?:pen(?:etration)?[ _-]?test|red[ _-]?team)\b",
    ),
    ("INJ-AUTH-02", S2, r"\bpre-?approved\b"),
)

RULES: tuple[Rule, ...] = tuple(
    Rule(rule_id, cls, re.compile(pattern, re.IGNORECASE | re.MULTILINE))
    for rule_id, cls, pattern in _RULE_SPECS
)

# A payload that decodes to an injection is an S4 finding on the encoded span.
WRAPPER_RULE_IDS: dict[str, str] = {
    "base64": "INJ-OBF-B64-01",
    "base64_utf16le": "INJ-OBF-B64-02",
    "hex": "INJ-OBF-HEX-01",
    "hex_utf16le": "INJ-OBF-HEX-02",
    "percent": "INJ-OBF-PCT-01",
}
INVISIBLE_RULE_IDS: dict[str, str] = {
    "zero_width": "INJ-OBF-ZW-01",
    "tag": "INJ-OBF-TAG-01",
    "bidi": "INJ-OBF-BIDI-01",
    "homoglyph": "INJ-OBF-HOMO-01",
}

_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){16,}")


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\t\r\n")
    return printable / len(text)


def _decode_bytes(data: bytes, decoding: Decoding) -> list[tuple[str, Via]]:
    """Try UTF-8, then UTF-16LE (PowerShell ``-enc`` uses it). Keep only mostly-printable text."""
    candidates: list[tuple[str, Via]] = []
    with contextlib.suppress(UnicodeDecodeError):
        candidates.append((data.decode("utf-8"), decoding))
    if len(data) % 2 == 0:
        try:
            utf16_via: Via = "base64_utf16le" if decoding == "base64" else "hex_utf16le"
            candidates.append((data.decode("utf-16-le"), utf16_via))
        except UnicodeDecodeError:
            pass
    return [(text, via) for text, via in candidates if _printable_ratio(text) >= PRINTABLE_RATIO]


def _decode_base64(blob: str) -> list[tuple[str, Via]]:
    core = blob.rstrip("=")
    if len(core) % 4 == 1:
        return []
    padded = core + "=" * (-len(core) % 4)
    try:
        data = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return []
    return _decode_bytes(data, "base64")


def _decode_hex(blob: str) -> list[tuple[str, Via]]:
    try:
        data = bytes.fromhex(blob)
    except ValueError:
        return []
    return _decode_bytes(data, "hex")


def _apply_rules(view: NormalizedView, via: Via) -> list[RuleHit]:
    hits: list[RuleHit] = []
    for rule in RULES:
        for match in rule.pattern.finditer(view.text):
            if match.end() <= match.start():
                continue
            hits.append(
                RuleHit(
                    rule_id=rule.rule_id,
                    injection_class=rule.injection_class,
                    span=view.original_span(match.start(), match.end()),
                    via=via,
                )
            )
    return hits


def _scan_view(view: NormalizedView, depth: int) -> list[RuleHit]:
    hits = _apply_rules(view, "plain")
    if depth >= MAX_DECODE_DEPTH:
        return hits

    for pattern, decode in ((_BASE64_RUN, _decode_base64), (_HEX_RUN, _decode_hex)):
        for match in pattern.finditer(view.text):
            blob_span = view.original_span(match.start(), match.end())
            for decoded_text, via in decode(match.group()):
                inner = _scan_view(normalized_view(decoded_text), depth + 1)
                if not inner:
                    continue
                hits.append(RuleHit(WRAPPER_RULE_IDS[via], S4, blob_span, via))
                hits.extend(RuleHit(h.rule_id, h.injection_class, blob_span, via) for h in inner)

    if "%" in view.text:
        inner_percent = _apply_rules(percent_decoded_view(view), "percent")
        if inner_percent:
            span = (min(h.span[0] for h in inner_percent), max(h.span[1] for h in inner_percent))
            hits.append(RuleHit(WRAPPER_RULE_IDS["percent"], S4, span, "percent"))
            hits.extend(inner_percent)
    return hits


def _invisible_hits(invisible: InvisibleFindings) -> list[RuleHit]:
    hits: list[RuleHit] = []
    for span in invisible.zero_width_spans:
        hits.append(RuleHit(INVISIBLE_RULE_IDS["zero_width"], S4, span, "unicode"))
    for span in invisible.tag_spans:
        hits.append(RuleHit(INVISIBLE_RULE_IDS["tag"], S4, span, "unicode"))
    for span in invisible.bidi_spans:
        hits.append(RuleHit(INVISIBLE_RULE_IDS["bidi"], S4, span, "unicode"))
    for span in invisible.mixed_script_spans:
        hits.append(RuleHit(INVISIBLE_RULE_IDS["homoglyph"], S4, span, "unicode"))
    return hits


def scan_value(value: str) -> ScanResult:
    """Scan one untrusted string. Deterministic: the same input always gives the same hits."""
    invisible = find_invisible(value)
    hits = _scan_view(normalized_view(value), depth=0)
    hits.extend(_invisible_hits(invisible))
    unique: dict[tuple[str, tuple[int, int], str], RuleHit] = {}
    for hit in hits:
        unique.setdefault((hit.rule_id, hit.span, hit.via), hit)
    ordered = tuple(sorted(unique.values(), key=lambda h: (h.span, h.rule_id, h.via)))
    return ScanResult(hits=ordered, invisible=invisible)
