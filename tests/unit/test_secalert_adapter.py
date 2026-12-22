"""SecAlertBench adapter, vocabulary and field tiers (TASKS V1.7). The fixture is invented."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from warden.canonical import sha256_hex
from warden.eval.bench_v2.secalert_adapter import (
    SecAlertError,
    load_secalert,
    load_secalert_vocab,
    record_group,
    record_label,
    to_event_and_alert,
)
from warden.ingest.event_store import EventStore
from warden.ingest.provenance import ProvenanceTagger, load_provenance
from warden.ingest.records import RawRecord
from warden.models.facts import ExternalAttackType, ExternalKillChain
from warden.models.secalert import SecAlertRecord
from warden.paths import get_paths

VOCAB_PATH = get_paths().config / "secalert_vocab.yaml"
SOURCE_SHA = "a" * 64
RULE_NAME = "甲乙丙丁"  # no character of it can occur in a generated title or a hex id
CHAIN = "入侵:0x02000000|漏洞利用:0x02020000"
HEADER = "POST /a/b?x=1?y=2 HTTP/1.1\r\nHost: h.test\r\nUser-Agent: python-requests/2.1\r\n\r\n"

HTTP_FIELDS = (
    "cs-method", "cs-uri-stem", "cs-uri-query", "cs-user-agent", "cs-host", "xff",
    "http-request-params", "http-request-headers", "http-request-body",
    "http-response-headers", "http-response-body",
)  # fmt: skip
T0_FIELDS = ("sc-status", "src_port", "dst_port", "external_attack_type", "external_kill_chain")


def _record(**changes: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "Label": "Attack",
        "rule_name": RULE_NAME,
        "attack_type": "SQL注入",
        "kill_chain_all": CHAIN,
        "proto": "http",
        "method": "POST",
        "host": "h.test",
        "uri": "/a/b?x=1?y=2",
        "parameter": 'x="1"\\',
        "xff": "198.51.100.1",
        "req_header": HEADER,
        "req_body": "q=é'",
        "rsp_header": "HTTP/1.1 200 OK",
        "rsp_body": "<html></html>",
        "rsp_status": 200,
        "sip": "192.0.2.1",
        "dip": "192.0.2.2",
        "sport": 5000,
        "dport": 80,
    }
    return base | changes


NULL_HTTP = dict.fromkeys(
    ("method", "host", "uri", "parameter", "xff", "req_header", "req_body",
     "rsp_header", "rsp_body", "rsp_status")
)  # fmt: skip
FOUR = [
    _record(),
    _record(Label="Non-Attack", rule_name="戊己"),
    _record(proto="sip", **NULL_HTTP),
    _record(attack_type="没有这个", kill_chain_all="没有那个"),
]


def _load(tmp_path: Path, rows: list[dict[str, Any]]) -> list[SecAlertRecord]:
    path = tmp_path / "secalertbench.json"
    path.write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
    return load_secalert(path)


def _build(record: SecAlertRecord, index: int = 0) -> Any:
    vocab = load_secalert_vocab(VOCAB_PATH)
    return to_event_and_alert(record, index, vocab, source_sha256=SOURCE_SHA)


def test_four_records_give_four_events_and_alerts(tmp_path: Path) -> None:
    records = _load(tmp_path, FOUR)
    pairs = [_build(record, index) for index, record in enumerate(records)]
    assert len(pairs) == 4
    assert [record_label(r) for r in records] == ["attack", "benign", "attack", "attack"]
    assert [record_group(r) for r in records] == [RULE_NAME, "戊己", RULE_NAME, RULE_NAME]
    assert len({a.alert_id for _, a in pairs}) == 4
    assert len({e.event_id for e, _ in pairs}) == 4
    assert len({a.host for _, a in pairs}) == 4  # no correlation invented from file order
    for index, (event, alert) in enumerate(pairs):
        when = datetime(2000, 1, 1, tzinfo=UTC) + timedelta(seconds=index)
        assert alert.first_seen == alert.last_seen == event.ts == when
        assert event.source == "json"
        assert alert.host == event.host != "h.test"
        assert alert.trigger_event_ids == [event.event_id]
        assert alert.context_event_ids == []
        assert (alert.family, alert.rule_level, alert.rule_tags) == ("external_alert", "medium", [])


def test_field_mapping_tiers_and_spans(tmp_path: Path) -> None:
    event, _ = _build(_load(tmp_path, FOUR)[0])
    values = {name: field.value for name, field in event.fields.items()}
    assert values == {
        "cs-method": "POST",
        "cs-uri-stem": "/a/b",
        "cs-uri-query": "x=1?y=2",
        "cs-user-agent": "python-requests/2.1",
        "sc-status": "200",
        "http-request-params": 'x="1"\\',
        "http-request-headers": HEADER,
        "http-request-body": "q=é'",
        "http-response-headers": "HTTP/1.1 200 OK",
        "http-response-body": "<html></html>",
        "cs-host": "h.test",
        "external_rule_name": RULE_NAME,
        "src_ip": "192.0.2.1",
        "dst_ip": "192.0.2.2",
        "src_port": "5000",
        "dst_port": "80",
        "xff": "198.51.100.1",
        "external_attack_type": "sql_injection",
        "external_kill_chain": "intrusion_exploit",
    }
    tiers = {name: int(field.tier) for name, field in event.fields.items()}
    assert {tiers[name] for name in HTTP_FIELDS} == {2}
    assert {tiers[name] for name in T0_FIELDS} == {0}
    assert tiers["external_rule_name"] == 1
    assert tiers["src_ip"] == tiers["dst_ip"] == 2
    assert len({f.handle for f in event.fields.values()}) == len(event.fields)
    for name in ("cs-uri-stem", "cs-uri-query", "cs-user-agent", "http-request-params"):
        start, end = event.fields[name].span  # type: ignore[misc]
        assert json.loads(b'"' + event.raw[start:end] + b'"') == values[name]
    assert b"Label" not in event.raw  # the answer is not kept with the event
    assert event.source_sha256 == SOURCE_SHA
    assert event.raw_sha256 == sha256_hex(event.raw)


def test_title_and_id_carry_nothing_of_the_rule_name(tmp_path: Path) -> None:
    _, alert = _build(_load(tmp_path, FOUR)[0])
    assert alert.rule_id == "secalert:" + sha256_hex(RULE_NAME.encode())[:12]
    assert alert.rule_title == "External alert: sql_injection"
    assert not set(RULE_NAME) & set(alert.rule_title + alert.rule_id)


def test_null_record_gives_empty_strings(tmp_path: Path) -> None:
    event, _ = _build(_load(tmp_path, FOUR)[2], 2)
    assert {event.fields[n].value for n in (*HTTP_FIELDS, "sc-status")} == {""}


def test_unmapped_values_become_other(tmp_path: Path) -> None:
    event, alert = _build(_load(tmp_path, FOUR)[3], 3)
    assert event.fields["external_attack_type"].value == "other"
    assert event.fields["external_kill_chain"].value == "other"
    assert alert.rule_title == "External alert: other"


def test_events_and_alerts_can_be_stored(tmp_path: Path) -> None:
    pairs = [_build(r, i) for i, r in enumerate(_load(tmp_path, FOUR))]
    store = EventStore(tmp_path / "w.sqlite")
    store.insert_events([e for e, _ in pairs])
    store.store_alerts([a for _, a in pairs])


@pytest.mark.parametrize(
    "rows",
    [
        [_record(Label="maybe")],
        [{k: v for k, v in _record().items() if k != "dport"}],
        [_record(extra="x")],
        [_record(rsp_status="SECRET")],
    ],
    ids=["label", "missing", "extra", "type"],
)
def test_a_bad_record_fails_closed_without_quoting_it(
    tmp_path: Path, rows: list[dict[str, Any]]
) -> None:
    with pytest.raises(SecAlertError, match="record 0") as caught:
        _load(tmp_path, rows)
    assert "SECRET" not in str(caught.value)
    assert RULE_NAME not in str(caught.value)
    assert caught.value.__suppress_context__


@pytest.mark.parametrize("text", ["{}", "nonsense", "[" * 100_000], ids=["object", "bad", "deep"])
def test_a_file_that_is_not_a_record_list_is_an_error(tmp_path: Path, text: str) -> None:
    path = tmp_path / "x.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(SecAlertError):
        load_secalert(path)


@pytest.mark.parametrize(
    "hostile",
    [
        "a" * 60_000,
        "?" * 60_000,
        "\r\n" * 30_000,
        "user-agent:" * 6_000,
        "User-Agent:" + " " * 60_000,
        "\x00\\\"'" * 15_000,
        "\ud800" * 60_000,
    ],
    ids=["letters", "marks", "newlines", "agents", "spaces", "quotes", "surrogates"],
)
def test_hostile_text_is_handled_quickly(tmp_path: Path, hostile: str) -> None:
    text_fields = ("rule_name", "attack_type", "kill_chain_all", "method", "host", "uri",
                   "parameter", "xff", "req_header", "req_body", "rsp_header", "rsp_body",
                   "sip", "dip")  # fmt: skip
    row = _record(**dict.fromkeys(text_fields, hostile))
    path = tmp_path / "x.json"
    path.write_text(json.dumps([row]), encoding="utf-8")
    start = time.perf_counter()
    _, alert = _build(load_secalert(path)[0])
    assert time.perf_counter() - start < 2.0
    assert alert.rule_title == "External alert: other"


def test_the_vocabulary_maps_every_string_and_covers_both_enums() -> None:
    vocab = load_secalert_vocab(VOCAB_PATH)
    assert (len(vocab.attack_type), len(vocab.kill_chain)) == (23, 11)
    assert set(vocab.attack_type.values()) == set(ExternalAttackType)
    # "other" is the fallback; no source kill chain maps to it.
    assert set(vocab.kill_chain.values()) == set(ExternalKillChain) - {ExternalKillChain.other}


def test_the_vocabulary_equals_appendix_a() -> None:
    doc = get_paths().root / "docs" / "BENCH_V2_DATA_FINDINGS.md"
    appendix = doc.read_text(encoding="utf-8").split("## Appendix A.")[1].split("\n## ")[0]
    expected: dict[str, str] = {}
    for line in appendix.replace("\\|", "\0").splitlines():
        cells = [cell.strip() for cell in line.split("|")]
        if len(cells) > 3 and cells[1].startswith("`"):
            expected[cells[1].strip("`").replace("\0", "|")] = cells[2].strip("`")
    vocab = load_secalert_vocab(VOCAB_PATH)
    actual = {k: v.value for k, v in (vocab.attack_type | vocab.kill_chain).items()}
    assert actual == expected


@pytest.mark.parametrize(
    "text",
    ["a: [", "attack_type: {x: nope}\nkill_chain: {}\n", "attack_type: {}\n"],
    ids=["yaml", "enum", "missing"],
)
def test_a_bad_vocabulary_file_is_an_error(tmp_path: Path, text: str) -> None:
    path = tmp_path / "v.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(SecAlertError):
        load_secalert_vocab(path)


def test_other_json_logs_gain_no_trust_from_the_new_rules() -> None:
    tagger = ProvenanceTagger(load_provenance(get_paths().config / "field_provenance.yaml"))
    for channel in (None, "Security"):
        record = RawRecord(
            source="json", source_file="x.json", index=0, raw=b"{}",
            ts=datetime(2000, 1, 1, tzinfo=UTC), host="h", channel=channel, event_code=None,
        )  # fmt: skip
        names = (*HTTP_FIELDS, *T0_FIELDS, "external_rule_name", "src_ip", "dst_ip")
        assert {int(tagger.tier_for(record, name)) for name in names} == {2}
