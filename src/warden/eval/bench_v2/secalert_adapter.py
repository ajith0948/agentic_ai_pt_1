"""SecAlertBench records to events and alerts (TASKS V1.7, FR-RWD-02).

One event and one alert per record. ``rule_name`` is external text (tier T1) and nearly decides
the label, so it reaches only the ``external_rule_name`` field: the alert's title and id are made
by code. The label is not stored with the event. Field tiers come from
``config/field_provenance.yaml`` (rules for ``source="json"``, ``channel="secalert"``).

The record has no timestamp, so ``ts`` is a fixed value plus the record's position. It only orders
records and must never be a feature. Each record gets its own host name, so that nothing
correlates records by their order in the file.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import ValidationError

from warden.canonical import sha256_hex
from warden.ingest.normalize import normalise_records
from warden.ingest.provenance import load_provenance
from warden.ingest.records import RawField, RawRecord
from warden.ingest.spans import json_form
from warden.models.alerts import Alert
from warden.models.config_models import ProvenanceConfig
from warden.models.events import NormalizedEvent
from warden.models.facts import ExternalAttackType, ExternalKillChain
from warden.models.secalert import SecAlertRecord, SecAlertVocab
from warden.paths import get_paths

SOURCE_FILE = "secalertbench.json"
CHANNEL = "secalert"
FAMILY = "external_alert"
_BASE_TIME = datetime(2000, 1, 1, tzinfo=UTC)


class SecAlertError(ValueError):
    """The data file or the vocabulary file is not as expected. Never quotes a record."""


def parse_secalert(data: bytes) -> list[SecAlertRecord]:
    try:
        rows = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        raise SecAlertError("the file is not UTF-8 JSON") from None
    if not isinstance(rows, list):
        raise SecAlertError("the file is not a JSON list")
    records: list[SecAlertRecord] = []
    for index, row in enumerate(rows):
        try:
            records.append(SecAlertRecord.model_validate(row))
        except ValidationError as exc:
            # Error types only: the messages and locations can hold text from the record.
            kinds = sorted({error["type"] for error in exc.errors()})
            raise SecAlertError(f"record {index} is invalid: {', '.join(kinds)}") from None
    return records


def load_secalert(path: Path) -> list[SecAlertRecord]:
    return parse_secalert(path.read_bytes())


def load_secalert_vocab(path: Path) -> SecAlertVocab:
    try:
        return SecAlertVocab.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (yaml.YAMLError, ValidationError) as exc:
        raise SecAlertError(f"invalid {path.name}: {exc}") from exc


def record_label(record: SecAlertRecord) -> Literal["attack", "benign"]:
    return "attack" if record.label == "Attack" else "benign"


def record_group(record: SecAlertRecord) -> str:
    """The split group. It is untrusted text: for the builder's side files, never for a prompt."""
    return record.rule_name


def _user_agent(header: str) -> tuple[int, str]:
    """``(offset, value)`` of the first User-Agent header line, or ``(0, "")``."""
    offset = 0
    for line in header.split("\n"):
        if line[:11].lower() == "user-agent:":
            rest = line[11:]
            return offset + 11 + len(rest) - len(rest.lstrip()), rest.strip()
        offset += len(line) + 1
    return 0, ""


def _raw_record(record: SecAlertRecord) -> tuple[bytes, dict[str, tuple[int, int]]]:
    """The record as one JSON object without its label, and the byte span of each string value."""
    raw = bytearray(b"{")
    spans: dict[str, tuple[int, int]] = {}
    for key, value in record.model_dump(exclude={"label"}).items():
        if len(raw) > 1:
            raw += b","
        raw += b'"' + json_form(key) + b'":'
        if isinstance(value, str):
            body = json_form(value)
            spans[key] = (len(raw) + 1, len(raw) + 1 + len(body))
            raw += b'"' + body + b'"'
        else:
            raw += json.dumps(value).encode("utf-8")
    raw += b"}"
    return bytes(raw), spans


def _fields(
    record: SecAlertRecord,
    spans: dict[str, tuple[int, int]],
    attack_type: ExternalAttackType,
    kill_chain: ExternalKillChain,
) -> dict[str, RawField]:
    fields: dict[str, RawField] = {}

    def add(path: str, value: str, span: tuple[int, int] | None = None) -> None:
        fields[path] = RawField(path=path, value=value, span=span if value else None)

    def part(path: str, key: str, text: str, start: int, value: str) -> None:
        """A substring of the record's ``key`` value, starting at character ``start``."""
        span = None
        if value:
            begin = spans[key][0] + len(json_form(text[:start]))
            span = (begin, begin + len(json_form(value)))
        add(path, value, span)

    for path, key, text in (
        ("cs-method", "method", record.method),
        ("cs-host", "host", record.host),
        ("http-request-params", "parameter", record.parameter),
        ("http-request-headers", "req_header", record.req_header),
        ("http-request-body", "req_body", record.req_body),
        ("http-response-headers", "rsp_header", record.rsp_header),
        ("http-response-body", "rsp_body", record.rsp_body),
        ("xff", "xff", record.xff),
        ("external_rule_name", "rule_name", record.rule_name),
        ("src_ip", "sip", record.sip),
        ("dst_ip", "dip", record.dip),
    ):
        add(path, text or "", spans.get(key))

    uri = record.uri or ""
    stem, _, query = uri.partition("?")
    part("cs-uri-stem", "uri", uri, 0, stem)
    part("cs-uri-query", "uri", uri, len(stem) + 1, query)
    header = record.req_header or ""
    agent_start, agent = _user_agent(header)
    part("cs-user-agent", "req_header", header, agent_start, agent)

    add("sc-status", "" if record.rsp_status is None else str(record.rsp_status))
    add("src_port", str(record.sport))
    add("dst_port", str(record.dport))
    add("external_attack_type", attack_type.value)
    add("external_kill_chain", kill_chain.value)
    return fields


@cache
def _provenance(path: Path) -> ProvenanceConfig:
    return load_provenance(path)


def to_event_and_alert(
    record: SecAlertRecord, index: int, vocab: SecAlertVocab, *, source_sha256: str
) -> tuple[NormalizedEvent, Alert]:
    """``index`` is the record's position in the file and ``source_sha256`` that file's hash."""
    attack_type = vocab.attack_type.get(record.attack_type, ExternalAttackType.other)
    kill_chain = vocab.kill_chain.get(record.kill_chain_all, ExternalKillChain.other)
    raw, spans = _raw_record(record)
    host = f"secalert-{index}"
    when = _BASE_TIME + timedelta(seconds=index)
    raw_record = RawRecord(
        source="json",
        source_file=SOURCE_FILE,
        index=index,
        raw=raw,
        ts=when,
        host=host,
        channel=CHANNEL,
        event_code=None,
        fields=_fields(record, spans, attack_type, kill_chain),
    )
    (event,) = normalise_records(
        [raw_record],
        config=_provenance(get_paths().config / "field_provenance.yaml"),
        source_sha256={SOURCE_FILE: source_sha256},
    )
    alert = Alert(
        alert_id=sha256_hex(f"secalert|{index}".encode())[:32],
        rule_id="secalert:" + sha256_hex(record.rule_name.encode("utf-8"))[:12],
        rule_title=f"External alert: {attack_type.value}",
        rule_level="medium",
        rule_tags=[],
        family=FAMILY,
        host=host,
        first_seen=when,
        last_seen=when,
        trigger_event_ids=[event.event_id],
        context_event_ids=[],
    )
    return event, alert
