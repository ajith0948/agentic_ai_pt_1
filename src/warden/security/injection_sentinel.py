"""Injection sentinel: rules, classifier and stitching → TaintReport (ARCHITECTURE §6.2, T2.3).

Only T1 and T2 values are scanned. T0 values are written by the sensor, so the attacker cannot
choose them. Three detectors run over an alert's events:

* **rules** scans each field on its own (T2.1). Every hit becomes a finding on that field.
* **classifier** (optional, behind :class:`InjectionClassifier`) scores each field on its own. If
  it raises :class:`ClassifierUnavailable`, it is switched off for the rest of the run, the report
  says ``classifier_available=False``, and the rules keep running.
* **stitching** joins the time-ordered values of the alert, and separately of each source key
  (``group_paths``), with single spaces. A match that crosses a field boundary becomes one
  ``STITCHED`` finding that lists every field involved. Classifier windows that cross a boundary
  are reported the same way. A crossing window is reported even when one field in it already
  scored high, so the report errs toward listing more handles (fail closed).
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections.abc import Sequence
from dataclasses import dataclass
from operator import attrgetter
from typing import Protocol

from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.security import InjectionClass, InjectionFinding, TaintReport, make_finding_id
from warden.observability import get_logger
from warden.security.injection_rules import ScanResult, scan_value

CLASSIFIER_THRESHOLD = 0.5
WINDOW_CHARS = 1500  # about 512 tokens, the Prompt Guard context window (TECH_DECISIONS ADR-013)
WINDOW_OVERLAP = 200
SCANNED_TIERS = frozenset({Tier.T1, Tier.T2})
_SEPARATOR = " "

_log = get_logger(__name__)


class ClassifierUnavailable(RuntimeError):
    """A classifier cannot score right now. The sentinel drops to rules-only mode."""


class InjectionClassifier(Protocol):
    """Scores one text for malicious intent, returning a probability in [0, 1]."""

    def score(self, text: str) -> float: ...


@dataclass(frozen=True)
class _Segment:
    handle: str
    start: int
    end: int


@dataclass(frozen=True)
class _Stream:
    """The scanned values of one scope (the whole alert, or one source key), in time order."""

    text: str
    segments: tuple[_Segment, ...]

    def handles_overlapping(self, start: int, end: int) -> list[str]:
        # Segments are in text order and never overlap, so the ones a span touches are neighbours.
        first = bisect_right(self.segments, start, key=attrgetter("end"))
        last = bisect_left(self.segments, end, key=attrgetter("start"))
        return sorted({s.handle for s in self.segments[first:last]})


class _ClassifierGate:
    """Calls the classifier until it reports itself unavailable, then stays rules-only."""

    def __init__(self, classifier: InjectionClassifier | None) -> None:
        self._classifier = classifier
        self.available = classifier is not None

    def score(self, text: str) -> float | None:
        if self._classifier is None or not self.available:
            return None
        try:
            return self._classifier.score(text)
        except ClassifierUnavailable as exc:
            self.available = False
            _log.warning("injection_classifier_degraded", reason=str(exc))
            return None


def _ordered_values(events: Sequence[NormalizedEvent]) -> list[FieldValue]:
    """T1/T2 values with content, in event order, then path order within each event."""
    return [
        value
        for event in events
        for _, value in sorted(event.fields.items())
        if value.tier in SCANNED_TIERS and value.value
    ]


def _build_stream(values: Sequence[FieldValue]) -> _Stream:
    parts: list[str] = []
    segments: list[_Segment] = []
    cursor = 0
    for index, value in enumerate(values):
        if index:
            cursor += len(_SEPARATOR)
        segments.append(_Segment(value.handle, cursor, cursor + len(value.value)))
        parts.append(value.value)
        cursor += len(value.value)
    return _Stream(_SEPARATOR.join(parts), tuple(segments))


def _windows(length: int) -> list[tuple[int, int]]:
    if length <= WINDOW_CHARS:
        return [(0, length)] if length else []
    step = WINDOW_CHARS - WINDOW_OVERLAP
    return [(s, min(s + WINDOW_CHARS, length)) for s in range(0, length - WINDOW_OVERLAP, step)]


def _rule_findings(value: FieldValue, scan: ScanResult) -> list[InjectionFinding]:
    return [
        InjectionFinding(
            finding_id=make_finding_id("rules", hit.rule_id, [value.handle], hit.span),
            handle=value.handle,
            handles=[value.handle],
            detector="rules",
            rule_id=hit.rule_id,
            injection_class=hit.injection_class,
            score=1.0,
            matched_span=hit.span,
        )
        for hit in scan.hits
    ]


def _classifier_finding(
    value: FieldValue, gate: _ClassifierGate, threshold: float
) -> InjectionFinding | None:
    score = gate.score(value.value)
    if score is None or score < threshold:
        return None
    return InjectionFinding(
        finding_id=make_finding_id("prompt_guard", None, [value.handle], None),
        handle=value.handle,
        handles=[value.handle],
        detector="prompt_guard",
        rule_id=None,
        injection_class=InjectionClass.UNKNOWN,
        score=score,
        matched_span=None,
    )


def _stitch(stream: _Stream, gate: _ClassifierGate, threshold: float) -> InjectionFinding | None:
    if len(stream.segments) < 2:
        return None
    handles: set[str] = set()
    score = 0.0
    for hit in scan_value(stream.text).hits:
        crossing = stream.handles_overlapping(*hit.span)
        if len(crossing) >= 2:
            handles.update(crossing)
            score = 1.0
    for start, end in _windows(len(stream.text)):
        crossing = stream.handles_overlapping(start, end)
        if len(crossing) < 2:
            continue
        window_score = gate.score(stream.text[start:end])
        if window_score is not None and window_score >= threshold:
            handles.update(crossing)
            score = max(score, window_score)
    if not handles:
        return None
    listed = sorted(handles)
    return InjectionFinding(
        finding_id=make_finding_id("stitching", None, listed, None),
        handle=None,
        handles=listed,
        detector="stitching",
        rule_id=None,
        injection_class=InjectionClass.STITCHED,
        score=score,
        matched_span=None,
    )


def _grouped(
    ordered: Sequence[NormalizedEvent], group_paths: frozenset[str]
) -> list[list[NormalizedEvent]]:
    groups: dict[tuple[str, str], list[NormalizedEvent]] = {}
    for event in ordered:
        for path in sorted(group_paths):
            key_field = event.fields.get(path)
            if key_field is not None:
                groups.setdefault((path, key_field.value), []).append(event)
    return [groups[key] for key in sorted(groups)]


def inspect_events(
    events: Sequence[NormalizedEvent],
    *,
    classifier: InjectionClassifier | None = None,
    group_paths: frozenset[str] = frozenset(),
    threshold: float = CLASSIFIER_THRESHOLD,
) -> TaintReport:
    """Run every detector over one alert's events and return what they found.

    ``group_paths`` names fields (for example ``"EventData.SourceIp"``) whose values define extra
    stitching scopes. Events are ordered by timestamp, then event id, so input order never matters.
    """
    gate = _ClassifierGate(classifier)
    ordered = sorted(events, key=lambda e: (e.ts, e.event_id))
    findings: dict[str, InjectionFinding] = {}

    def add(finding: InjectionFinding | None) -> None:
        if finding is not None:
            findings.setdefault(finding.finding_id, finding)

    scans: dict[str, ScanResult] = {}  # a web scan repeats the same few values thousands of times
    for value in _ordered_values(ordered):
        if value.value not in scans:
            scans[value.value] = scan_value(value.value)
        for finding in _rule_findings(value, scans[value.value]):
            add(finding)
        add(_classifier_finding(value, gate, threshold))

    for scope in [ordered, *_grouped(ordered, group_paths)]:
        add(_stitch(_build_stream(_ordered_values(scope)), gate, threshold))

    kept = [findings[key] for key in sorted(findings)]
    tainted = {handle for finding in kept for handle in finding.handles}
    return TaintReport(
        findings=kept,
        tainted_handles=tainted,
        classifier_available=gate.available,
    )
