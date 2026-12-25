"""The alert-level feature frame for ML v2 (ARCHITECTURE §17.5, TASKS V3.1).

This module is the guard against label leakage. A feature may come from three places only: the
typed facts (closed vocabulary), the rule level, family and scores, and the ``text`` column, which
holds the ``TEXT_FIELDS`` values of the trigger events. Rule identity, alert id, host, addresses,
file names and timestamps never become a column, and are replaced inside ``text`` by a placeholder.
So are the version numbers of a user agent: a client build can follow the label of a data set.

Field values are untrusted text. Every pattern here has bounded repetition or is a set of literals.
The text is for scikit-learn only; it is never placed in a prompt.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections.abc import Mapping, Sequence

import pandas as pd

from warden.facts.auth import event_order
from warden.facts.build import flatten
from warden.models.alerts import Alert
from warden.models.events import NormalizedEvent

# The vocabulary read from the fact models, so the columns cannot drift from them.
from warden.models.facts import _VOCABULARY, AlertFacts
from warden.models.risk import RuleRisk

TEXT_FIELDS = ("CommandLine", "ParentCommandLine", "cs-uri-stem", "cs-uri-query", "cs-user-agent")
TEXT_FIELDS_FULL = (*TEXT_FIELDS, "http-request-params", "http-request-body")  # `full` web only
BANNED_COLUMNS = frozenset(
    {"host", "user", "src_ip", "c-ip", "hour", "weekday", "source_file", "event_id",
     "rule_id", "rule_title", "external_rule_name", "dst_ip", "src_port", "dst_port", "xff"}
)  # fmt: skip

# The group is part of the name: `web.agent` and `http.agent` are different facts.
_FACT_COLUMNS = tuple(
    f"{group}.{name}={value}"
    for group, fields in _VOCABULARY.items()
    for name, values in fields.items()
    for value in sorted(values)
)
_COLUMNS = (
    *_FACT_COLUMNS,
    "rule_level",
    "family",
    "risk_score",
    "novelty_max",
    "novelty_mean",
    "text",
)

_MAX_FIELD_CHARS = 65_536  # the loaders' line limit
_MIN_IDENTIFIER = 3  # shorter values would blank ordinary text
_MAX_IDENTIFIER = 1024
_GLUED_LENGTH = 8  # an identifier this long is removed even inside a longer word

# Last path segment, lower case, of the fields whose values name an account, machine or source.
_IDENTITY_FIELDS = frozenset(
    {"user", "parentuser", "sourceuser", "targetuser", "target_user", "actor_user",
     "targetusername", "subjectusername", "computer", "computername", "workstationname",
     "hostname", "sourcehostname", "destinationhostname", "sourceip", "destinationip",
     "ipaddress", "src_ip", "dst_ip", "c-ip", "cs-host", "xff", "external_rule_name"}
)  # fmt: skip
# Built-in Windows and Unix accounts say nothing about the environment and are part of paths.
_BUILTIN_ACCOUNTS = frozenset(
    {"system", "local service", "network service", "administrator", "root", "localhost"}
)

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
_IPV6 = re.compile(r"(?<![0-9A-Za-z:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Za-z:])")
_TIMES = re.compile(
    r"\d{4}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+\-]\d{2}:?\d{2})?)?"
    r"|\d{1,2}/[A-Za-z]{3}/\d{4}(?::\d{2}:\d{2}:\d{2}(?: [+\-]\d{4})?)?"
    r"|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ \d]?\d \d{2}:\d{2}:\d{2}"
)
# A version number: a run of digits, with dots or underscores between the digit groups. The
# quantifiers are possessive, so hostile text cannot make it backtrack.
_VERSION = re.compile(r"\d++(?:[._]\d++)*+")
_USER_AGENT = "cs-user-agent"  # the one field whose version numbers are removed

# The only non-ASCII letters that ``re.IGNORECASE`` takes for an ASCII one.
_ASCII_LOOKALIKES = str.maketrans({"\u0130": "i", "\u0131": "i", "\u017f": "s", "\u212a": "k"})


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _identifiers(alert: Alert, events: Sequence[NormalizedEvent]) -> set[str]:
    """Every string of this alert that names a rule, a machine, an account or a file."""
    found = {alert.alert_id, alert.rule_id, alert.rule_title, alert.host}
    found.update(alert.trigger_event_ids, alert.context_event_ids)
    for event in events:
        found.update((event.event_id, event.event_id.rpartition(":")[0], event.host))
        found.add(event.source_file)
        found.add(event.source_file.replace("\\", "/").rpartition("/")[2])
        for path, field in event.fields.items():
            if path.rpartition(".")[2].lower() in _IDENTITY_FIELDS:
                value = field.value.strip()
                account = value.rpartition("\\")[2]
                if account.lower() not in _BUILTIN_ACCOUNTS:
                    found.update((value, account))
    # "box.corp.local" is also written "box".
    for host in {alert.host, *(event.host for event in events)}:
        if not _is_address(host):
            found.add(host.partition(".")[0])
    return {
        value
        for value in found
        if _MIN_IDENTIFIER <= len(value) <= _MAX_IDENTIFIER
        and value.lower() not in _BUILTIN_ACCOUNTS
        and not _is_address(value)  # the address patterns cover these
    }


def _identifier_pattern(identifiers: set[str], text: str) -> re.Pattern[str] | None:
    """One alternation of literals, longest first so a part never hides the whole.

    A literal that ``text`` does not hold is left out: it cannot match, and trying many long ones
    at every position is slow enough for a hostile log to abuse.
    """
    folded = text.translate(_ASCII_LOOKALIKES).lower()
    # Event ids are "<file>:<line>", and an alert can name 200,000 of them: one search for the part
    # before the last colon rules out every id of a file the text does not mention.
    heads: dict[str, bool] = {}

    def is_present(value: str) -> bool:
        if not value.isascii():
            return True
        value = value.lower()
        head = value.rpartition(":")[0]
        if head not in heads:
            heads[head] = head in folded
        return heads[head] and value in folded

    present = {value for value in identifiers if is_present(value)}
    ordered = sorted(present, key=lambda value: (-len(value), value))
    alternatives = [
        re.escape(value)
        if len(value) >= _GLUED_LENGTH
        else rf"(?<![A-Za-z0-9]){re.escape(value)}(?![A-Za-z0-9])"
        for value in ordered
    ]
    return re.compile("|".join(alternatives), re.IGNORECASE) if alternatives else None


def _ipv6_placeholder(match: re.Match[str]) -> str:
    text = match[0]
    # Two groups at least, so that "[Text.Encoding]::ASCII" style code is left alone.
    if sum(bool(part) for part in text.split(":")) < 2 or not _is_address(text):
        return text
    return "<ip>"


def _redact(text: str, identifiers: re.Pattern[str] | None) -> str:
    if identifiers is not None:
        text = identifiers.sub("<id>", text)
    text = _IPV4.sub("<ip>", text)
    text = _TIMES.sub("<time>", text)
    return _IPV6.sub(_ipv6_placeholder, text)


def _text(alert: Alert, events: Sequence[NormalizedEvent], text_fields: Sequence[str]) -> str:
    by_id = {event.event_id: event for event in events}
    trigger_ids = set(alert.trigger_event_ids)
    if not trigger_ids <= by_id.keys():
        raise ValueError("a trigger event of an alert is missing from events_by_alert")
    parts: list[tuple[str, str]] = []  # field name, value
    for event in sorted((by_id[i] for i in trigger_ids), key=event_order):
        for name in text_fields:
            field = event.fields.get(f"EventData.{name}") or event.fields.get(name)
            if field is not None and field.value:
                # A lone surrogate would make pandas raise when it stores the column.
                value = field.value[:_MAX_FIELD_CHARS].encode("utf-8", "replace").decode("utf-8")
                parts.append((name, value))
    if not parts:
        return ""
    everything = "\n".join(value for _, value in parts)
    identifiers = _identifier_pattern(_identifiers(alert, events), everything)
    redacted = []
    for name, value in parts:
        value = _redact(value, identifiers)
        if name == _USER_AGENT:  # after the redaction: a host or address may hold digits
            value = _VERSION.sub("<ver>", value)
        redacted.append(value)
    return "\n".join(redacted)


def _lookup[T](values: Mapping[str, T], alert_id: str, name: str) -> T:
    if alert_id not in values:
        raise ValueError(f"an alert has no entry in {name}")
    return values[alert_id]


def build_alert_frame(
    alerts: Sequence[Alert],
    events_by_alert: Mapping[str, Sequence[NormalizedEvent]],
    facts_by_alert: Mapping[str, AlertFacts],
    risk_by_alert: Mapping[str, RuleRisk],
    novelty_by_alert: Mapping[str, tuple[float, float]],
    *,
    text_fields: Sequence[str] = TEXT_FIELDS,
) -> pd.DataFrame:
    """One row per alert, in the order given, with the same columns on every call.

    The index is a plain position, so labels and groups must be aligned by the order of
    ``alerts``. ``text_fields`` is ``TEXT_FIELDS_FULL`` for the `full` web variant. A missing or
    mismatched input raises ``ValueError``: a row of zeros could look benign.
    """
    if not set(text_fields) <= set(TEXT_FIELDS_FULL):
        raise ValueError("text_fields may only name members of TEXT_FIELDS_FULL")

    rows: list[dict[str, object]] = []
    for alert in alerts:
        alert_id = alert.alert_id
        events = _lookup(events_by_alert, alert_id, "events_by_alert")
        facts = _lookup(facts_by_alert, alert_id, "facts_by_alert")
        risk = _lookup(risk_by_alert, alert_id, "risk_by_alert")
        novelty_max, novelty_mean = _lookup(novelty_by_alert, alert_id, "novelty_by_alert")
        if facts.alert_id != alert_id:
            raise ValueError("facts_by_alert holds the facts of another alert")
        if risk.alert_id != alert_id:
            raise ValueError("risk_by_alert holds the risk of another alert")
        if not (math.isfinite(novelty_max) and math.isfinite(novelty_mean)):
            raise ValueError("novelty_by_alert holds a value that is not finite")

        row: dict[str, object] = dict.fromkeys(_FACT_COLUMNS, 0)
        for item in flatten(facts):
            row[f"{item.group}.{item.name}={item.value}"] = 1
        row["rule_level"] = alert.rule_level
        row["family"] = alert.family
        row["risk_score"] = risk.score
        row["novelty_max"] = float(novelty_max)
        row["novelty_mean"] = float(novelty_mean)
        row["text"] = _text(alert, events, text_fields)
        rows.append(row)

    frame = pd.DataFrame(rows, columns=list(_COLUMNS))
    assert not any(column.startswith(tuple(BANNED_COLUMNS)) for column in frame.columns)
    return frame
