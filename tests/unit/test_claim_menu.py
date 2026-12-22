"""The claim menu (TASKS V4.4, ARCHITECTURE 17.6, FR-AG2-02, FR-AG2-05).

The menu is built by code. These tests hold the parts the closing rule later relies on: what is
``trusted``, what is a ``benign_anchor``, that an empty search gives no option, and that the cut at
40 never drops attack support to keep something benign.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from warden.agents.claim_menu import FactPolarityError, build_claim_menu, load_fact_polarity
from warden.agents.privileged_view import PrivilegedView, build_privileged_view
from warden.canonical import canonical_json, sha256_hex
from warden.kb.retriever import load_behavior_map
from warden.models.agents_v2 import ClaimMenu, MenuOption, OptionKind, Polarity
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.evidence import EvidenceItem, KBChunk
from warden.models.facts import FactItem
from warden.models.field_analysis import BehaviorTag, FieldAnalysis
from warden.models.kb import BehaviorTechniqueMap
from warden.models.ml import MLAlertScore
from warden.models.risk import RuleRisk
from warden.models.security import TaintReport
from warden.models.tools import (
    AbuseIPDBResult,
    AssetRecord,
    LocalTIResult,
    LogonHistoryResult,
    PriorAlertsResult,
    ProcessTreeResult,
    SearchEventsResult,
    VirusTotalResult,
)
from warden.paths import get_paths

NOW = datetime(2026, 10, 12, 9, 0, 0, tzinfo=UTC)
NO_TAINT = TaintReport(findings=[], tainted_handles=set(), classifier_available=False)
TECHNIQUES = BehaviorTechniqueMap(
    mapping=load_behavior_map(get_paths().config / "behavior_technique_map.yaml")
)


def _alert(tags: list[str] | None = None) -> Alert:
    return Alert(
        alert_id="ALERT-1",
        rule_id="rule-1",
        rule_title="Suspicious encoded command",
        rule_level="high",
        rule_tags=["attack.execution", "attack.t1059.001"] if tags is None else tags,
        family="generic",
        host="WS-FIN-07",
        first_seen=NOW,
        last_seen=NOW,
        trigger_event_ids=["evtx:0"],
        context_event_ids=["evtx:0"],
    )


def _chunk(ref_id: str, *, source: str = "attack", deprecated: bool = False) -> KBChunk:
    return KBChunk.model_validate(
        {
            "chunk_id": f"{source}:{ref_id}:0",
            "source": source,
            "ref_id": ref_id,
            "title": "title",
            "text": "Reference text.",
            "deprecated": deprecated,
        }
    )


KB = [_chunk("T1059.001"), _chunk("T1105")]


def _item(number: int, kind: str, summary: dict[str, Any], *, tier: Tier = Tier.T0) -> EvidenceItem:
    return EvidenceItem.model_validate(
        {
            "evidence_id": f"EV-{number:03d}",
            "kind": kind,
            "handles": [],
            "summary": summary,
            "tier": tier,
            "sha256": "a" * 64,
        }
    )


def _search(total: int = 2) -> dict[str, Any]:
    events = [
        {"event_id": f"evtx:{i}", "ts": NOW, "source": "evtx", "channel": None, "event_code": None}
        for i in range(total)
    ]
    return SearchEventsResult.model_validate(
        {
            "host_handle": "$H1",
            "window_start": NOW,
            "window_end": NOW,
            "events": events,
            "total": total,
            "truncated": False,
        }
    ).model_dump(mode="json")


def _asset(*, found: bool = True, criticality: str = "low", crown: bool = False) -> dict[str, Any]:
    return AssetRecord.model_validate(
        {
            "handle": "$H1",
            "kind": "host",
            "found": found,
            "name": "WS-FIN-07" if found else None,
            "role": "workstation" if found else None,
            "criticality": criticality,
            "owner": None,
            "crown_jewel": crown,
        }
    ).model_dump(mode="json")


def _prior(**counts: int) -> dict[str, Any]:
    return PriorAlertsResult(
        host_handle="$H1", rule_id="rule-1", lookback_days=30, as_of=NOW, verdict_counts=counts
    ).model_dump(mode="json")


def _local_ti(verdict: str | None) -> dict[str, Any]:
    return LocalTIResult.model_validate(
        {"found": verdict is not None, "verdict": verdict}
    ).model_dump(mode="json")


def _virustotal(
    *, found: bool = True, malicious: int = 0, suspicious: int = 0, harmless: int = 60
) -> dict[str, Any]:
    return VirusTotalResult(
        kind="ip",
        found=found,
        malicious=malicious,
        suspicious=suspicious,
        harmless=harmless,
        undetected=0,
        last_analysis_date=None,
    ).model_dump(mode="json")


def _abuse(confidence: int, reports: int) -> dict[str, Any]:
    return AbuseIPDBResult(
        abuse_confidence=confidence, total_reports=reports, country=None, is_tor=False
    ).model_dump(mode="json")


SEARCH = _item(1, "event_field", _search())


def _facts(*triples: tuple[str, str, str]) -> list[FactItem]:
    return [
        FactItem.model_validate(
            {"fact_id": f"X{number}", "group": group, "name": name, "value": value}
        )
        for number, (group, name, value) in enumerate(triples, 1)
    ]


HOSTILE = ("process", "flags", "encoded_command")
PLAIN = ("process", "binary", "powershell")
ML = MLAlertScore(
    alert_id="ALERT-1", probability=0.9, model_version="m", novelty_max=1.0, top_facts=[]
)
RISK = RuleRisk(
    alert_id="ALERT-1",
    score=0.7,
    level_weight=0.6,
    distinct_rules=1,
    distinct_tactics=1,
    repeats=1,
)


def _view(
    *,
    alert: Alert | None = None,
    facts: list[FactItem] | None = None,
    evidence: list[EvidenceItem] | None = None,
    behaviors: list[BehaviorTag] | None = None,
    informed: bool = False,
) -> PrivilegedView:
    events: list[NormalizedEvent] = []
    analyses: list[FieldAnalysis] = []
    if behaviors:
        field = FieldValue(handle="$F1", path="EventData.CommandLine", value="x", tier=Tier.T1)
        events.append(
            NormalizedEvent(
                event_id="evtx:0",
                source="evtx",
                source_file="f.evtx",
                source_sha256="0" * 64,
                raw=b"x",
                raw_sha256=sha256_hex(b"x"),
                ts=NOW,
                host="WS-FIN-07",
                channel="Security",
                event_code="4688",
                fields={field.path: field},
            )
        )
        analyses.append(
            FieldAnalysis(
                handle="$F1",
                content_kind="command_line",
                encodings=["none"],
                behaviors=behaviors,
                iocs=[],
                risk="high",
            )
        )
    return build_privileged_view(
        alert=alert or _alert(),
        events=events,
        taint=NO_TAINT,
        evidence=[SEARCH] if evidence is None else evidence,
        field_analyses=analyses,
        facts=facts or [],
        ml=ML if informed else None,
        risk=RISK if informed else None,
        mode="informed" if informed else "blind",
    )


def _menu(
    view: PrivilegedView, kb: list[KBChunk] | None = None, *, informed: bool = False
) -> ClaimMenu:
    return build_claim_menu(view, KB if kb is None else kb, TECHNIQUES, informed=informed)


def _by_evidence(menu: ClaimMenu, evidence_id: str) -> list[MenuOption]:
    """The options that are about one evidence item itself."""
    return [
        option
        for option in menu.options
        if option.kind in (OptionKind.evidence, OptionKind.benign_anchor)
        and option.evidence_ids == [evidence_id]
    ]


def _fact_options(menu: ClaimMenu) -> list[MenuOption]:
    return [option for option in menu.options if option.kind is OptionKind.fact]


# -- ids, order, digest ------------------------------------------------------------------------


def test_ids_are_consecutive_and_the_menu_is_deterministic() -> None:
    evidence = [SEARCH, _item(2, "asset", _asset())]
    view = _view(facts=_facts(PLAIN, HOSTILE), evidence=evidence)
    first, second = _menu(view), _menu(view)
    assert first == second
    assert first.alert_id == "ALERT-1"
    assert len(first.options) >= 5
    assert [o.option_id for o in first.options] == [
        f"M{i}" for i in range(1, len(first.options) + 1)
    ]
    expected = sha256_hex(
        canonical_json(
            {
                "alert_id": "ALERT-1",
                "options": [o.model_dump(mode="json") for o in first.options],
            }
        )
    )
    assert first.menu_sha256 == expected


def test_the_digest_changes_with_the_menu() -> None:
    one = _menu(_view(facts=_facts(PLAIN)))
    two = _menu(_view(facts=_facts(HOSTILE)))
    assert one.menu_sha256 != two.menu_sha256


def test_identical_facts_are_one_option() -> None:
    menu = _menu(_view(facts=_facts(PLAIN, HOSTILE, PLAIN)))
    options = _fact_options(menu)
    assert sorted(o.fact_ids for o in options) == [["X1", "X3"], ["X2"]]


def test_menu_values_cannot_be_changed() -> None:
    option = _menu(_view(facts=_facts(PLAIN))).options[0]
    with pytest.raises(ValidationError):
        option.trusted = True
    with pytest.raises(ValidationError):
        option.polarity = Polarity.supports_benign


# -- an empty search is not evidence -----------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "summary"),
    [
        ("event_field", _search(0)),
        (
            "process_tree",
            ProcessTreeResult(
                process_handle="$P1", processes=[], total=0, truncated=False
            ).model_dump(mode="json"),
        ),
        ("prior_alerts", _prior()),
        ("prior_alerts", _prior(benign=0, malicious=0)),
        (
            "logon_history",
            LogonHistoryResult(
                user_handle="$U1",
                host_handle="$H1",
                window_start=NOW,
                window_end=NOW,
                total=0,
                by_logon_type={},
                by_outcome={},
            ).model_dump(mode="json"),
        ),
        ("asset", _asset(found=False, criticality="unknown")),
        ("ti_ip", _local_ti(None)),
        ("ti_ip", _virustotal(found=False, harmless=0)),
        ("ti_ip", _abuse(0, 0)),
        ("unavailable", {"tool": "siem.search_events", "refusal": "timeout"}),
        ("kb", {"hits": []}),
        ("event_field", {}),
        ("event_field", {"total": "many"}),
        ("prior_alerts", {"verdict_counts": ["benign"]}),
    ],
)
def test_a_tool_result_with_no_records_gives_no_option(kind: str, summary: dict[str, Any]) -> None:
    menu = _menu(_view(evidence=[SEARCH, _item(2, kind, summary)], facts=_facts(PLAIN)))
    assert all("EV-002" not in option.evidence_ids for option in menu.options)


def test_without_any_evidence_nothing_can_be_cited() -> None:
    empty = _item(1, "event_field", _search(0))
    menu = _menu(_view(evidence=[empty], facts=_facts(HOSTILE), informed=True), informed=True)
    assert menu.options == []


def test_every_option_cites_evidence_of_the_case() -> None:
    evidence = [SEARCH, _item(2, "asset", _asset()), _item(3, "event_field", _search(0))]
    menu = _menu(
        _view(evidence=evidence, facts=_facts(PLAIN, HOSTILE), informed=True), informed=True
    )
    assert menu.options
    for option in menu.options:
        assert option.evidence_ids
        assert set(option.evidence_ids) <= {"EV-001", "EV-002"}


def test_a_fact_cites_only_lookups_that_read_the_events() -> None:
    evidence = [
        _item(1, "asset", _asset()),
        _item(2, "ti_ip", _local_ti("benign")),
        _item(3, "event_field", _search()),
    ]
    menu = _menu(_view(evidence=evidence, facts=_facts(HOSTILE)))
    assert _fact_options(menu)[0].evidence_ids == ["EV-003"]


# -- techniques and knowledge chunks -----------------------------------------------------------


def test_technique_ids_come_from_rule_tags_behaviour_map_or_chunks() -> None:
    kb = [_chunk("T1059.001"), _chunk("T1027"), _chunk("T1021")]
    menu = _menu(_view(behaviors=[BehaviorTag.ENCODED_COMMAND]), kb)
    found = {
        o.technique_id: (o.polarity, o.kb_chunk_id)
        for o in menu.options
        if o.kind is OptionKind.technique
    }
    assert found == {
        "T1059.001": (Polarity.supports_attack, "attack:T1059.001:0"),  # rule tag
        "T1027": (Polarity.supports_attack, "attack:T1027:0"),  # behaviour map
        "T1021": (Polarity.neutral, "attack:T1021:0"),  # retrieved only
    }


def test_a_chunk_id_is_always_one_of_the_retrieved_chunks() -> None:
    kb = [_chunk("T1059.001", deprecated=True), _chunk("abc-123", source="sigma")]
    menu = _menu(_view(facts=_facts(HOSTILE)), kb)
    assert [o.kind for o in menu.options if o.kind is OptionKind.technique] == []
    assert all(o.kb_chunk_id is None and o.technique_id is None for o in menu.options)

    menu = _menu(_view(facts=_facts(HOSTILE, PLAIN), behaviors=[BehaviorTag.ENCODED_COMMAND]))
    allowed = {chunk.chunk_id for chunk in KB}
    for option in menu.options:
        assert option.kb_chunk_id is None or option.kb_chunk_id in allowed


def test_an_attack_fact_carries_the_rule_technique() -> None:
    menu = _menu(_view(facts=_facts(HOSTILE, PLAIN)))
    hostile, plain = _fact_options(menu)
    assert (hostile.technique_id, hostile.kb_chunk_id) == ("T1059.001", "attack:T1059.001:0")
    assert (plain.technique_id, plain.kb_chunk_id) == (None, None)


# -- trust and benign anchors ------------------------------------------------------------------

_BENIGN_LOOKING = [
    ("asset", _asset()),
    ("asset", _asset(criticality="medium")),
    ("prior_alerts", _prior(benign=3)),
    ("ti_ip", _local_ti("benign")),
    ("ti_domain", _virustotal()),
]


@pytest.mark.parametrize(("kind", "summary"), _BENIGN_LOOKING)
def test_trusted_benign_context_is_an_anchor(kind: str, summary: dict[str, Any]) -> None:
    menu = _menu(_view(evidence=[_item(2, kind, summary)]))
    (option,) = _by_evidence(menu, "EV-002")
    assert option.kind is OptionKind.benign_anchor
    assert option.polarity is Polarity.supports_benign
    assert option.trusted


@pytest.mark.parametrize("tier", [Tier.T1, Tier.T2])
@pytest.mark.parametrize(("kind", "summary"), _BENIGN_LOOKING)
def test_a_lookup_keyed_on_untrusted_text_is_never_trusted(
    kind: str, summary: dict[str, Any], tier: Tier
) -> None:
    menu = _menu(_view(evidence=[_item(2, kind, summary, tier=tier)]))
    (option,) = _by_evidence(menu, "EV-002")
    assert option.kind is OptionKind.evidence
    assert option.polarity is Polarity.neutral
    assert not option.trusted


@pytest.mark.parametrize(
    ("kind", "summary"),
    [
        ("asset", _asset(criticality="high")),
        ("asset", _asset(criticality="critical")),
        ("asset", _asset(criticality="unknown")),
        ("asset", _asset(crown=True)),
        ("prior_alerts", _prior(benign=3, malicious=1)),
        ("prior_alerts", _prior(benign=3, suspicious=1)),
        ("prior_alerts", _prior(malicious=1)),
        ("ti_ip", _local_ti("suspicious")),
        ("ti_ip", _virustotal(malicious=1)),
        ("ti_ip", _virustotal(suspicious=1)),
        ("ti_ip", _virustotal(harmless=0)),
        ("ti_ip", _abuse(0, 4)),
        ("event_field", _search()),
    ],
)
def test_other_results_are_not_benign_anchors(kind: str, summary: dict[str, Any]) -> None:
    menu = _menu(_view(evidence=[_item(2, kind, summary)]))
    (option,) = _by_evidence(menu, "EV-002")
    assert option.kind is OptionKind.evidence
    assert option.polarity is not Polarity.supports_benign


@pytest.mark.parametrize(
    ("kind", "summary"),
    [
        ("ti_ip", _local_ti("malicious")),
        ("ti_ip", _local_ti("suspicious")),
        ("ti_hash", _virustotal(malicious=5)),
        ("ti_ip", _abuse(90, 12)),
        ("prior_alerts", _prior(malicious=1)),
    ],
)
def test_a_bad_reputation_or_history_supports_attack(kind: str, summary: dict[str, Any]) -> None:
    menu = _menu(_view(evidence=[_item(2, kind, summary, tier=Tier.T1)]))
    (option,) = _by_evidence(menu, "EV-002")
    assert option.polarity is Polarity.supports_attack
    assert not option.trusted


@pytest.mark.parametrize("kind", ["field_analysis", "injection_finding"])
def test_model_and_sentinel_output_is_never_trusted(kind: str) -> None:
    menu = _menu(_view(evidence=[_item(2, kind, {"risk": "low"})]))
    (option,) = _by_evidence(menu, "EV-002")
    assert option.kind is OptionKind.evidence
    assert not option.trusted


def test_facts_techniques_and_scores_are_never_trusted() -> None:
    view = _view(
        facts=_facts(PLAIN, HOSTILE, ("context", "trigger_events", "1")),
        evidence=[SEARCH, _item(2, "asset", _asset(), tier=Tier.T2)],
        behaviors=[BehaviorTag.ENCODED_COMMAND],
        informed=True,
    )
    menu = _menu(view, informed=True)
    other = [
        o for o in menu.options if o.kind not in (OptionKind.evidence, OptionKind.benign_anchor)
    ]
    assert {o.kind for o in other} == {
        OptionKind.fact,
        OptionKind.technique,
        OptionKind.ml_score,
        OptionKind.rule_risk,
    }
    assert not any(o.trusted for o in other)


def test_an_option_that_mixes_trusted_and_untrusted_evidence_is_not_trusted() -> None:
    evidence = [SEARCH, _item(2, "event_field", _search(), tier=Tier.T2)]
    menu = _menu(_view(evidence=evidence, facts=_facts(PLAIN)))
    mixed = [o for o in menu.options if len(o.evidence_ids) > 1]
    assert mixed
    assert not any(o.trusted for o in mixed)


# -- the cap -----------------------------------------------------------------------------------


def test_the_cut_at_40_keeps_attack_support_and_drops_benign_first() -> None:
    anchors = [_item(100 + i, "asset", _asset()) for i in range(50)]
    hit = _item(2, "ti_ip", _local_ti("malicious"), tier=Tier.T1)
    flags = ["encoded_command", "download_cradle", "lsass_reference", "shadow_copy_delete"]
    facts = _facts(PLAIN, *(("process", "flags", flag) for flag in flags))
    menu = _menu(_view(evidence=[SEARCH, *anchors, hit], facts=facts))
    assert len(menu.options) == 40
    attack = [o for o in menu.options if o.polarity is Polarity.supports_attack]
    assert len(attack) == 6  # four flags, the rule technique, the reputation hit
    assert menu.options[: len(attack)] == attack


def test_the_cut_drops_neutral_facts_before_anchors() -> None:
    facts = _facts(*(("context", name, value) for name in _CONTEXT_NAMES for value in _BUCKETS))
    menu = _menu(_view(evidence=[SEARCH, _item(2, "asset", _asset())], facts=facts))
    assert len(menu.options) == 40
    assert _by_evidence(menu, "EV-002")[0].kind is OptionKind.benign_anchor


_CONTEXT_NAMES = [
    "trigger_events",
    "context_events",
    "distinct_rules_on_entity",
    "distinct_tactics_on_entity",
    "repeat_alerts_24h",
    "injection_findings",
]
_BUCKETS = ["0", "1", "2-4", "5-9", "10-49", "50-199", "200+"]


# -- informed mode -----------------------------------------------------------------------------


def test_score_options_exist_only_in_informed_mode() -> None:
    scores = {OptionKind.ml_score, OptionKind.rule_risk}
    view = _view(informed=True)
    assert scores <= {o.kind for o in _menu(view, informed=True).options}
    assert scores.isdisjoint(o.kind for o in _menu(view, informed=False).options)
    assert scores.isdisjoint(o.kind for o in _menu(_view(), informed=True).options)


# -- polarity file -----------------------------------------------------------------------------


def test_the_shipped_polarity_file_is_conservative() -> None:
    table = load_fact_polarity(get_paths().config / "fact_polarity.yaml")
    values = {
        (group, name)
        for group, names in table.polarity.items()
        for name, entries in names.items()
        if Polarity.supports_benign not in entries.values()
    }
    assert values == {
        ("process", "flags"),
        ("web", "uri_classes"),
        ("http", "payload_classes"),
        ("http", "sensitive_content_returned"),
    }
    # Applications send plain SQL, serialized data and base64 in requests.
    assert not {"sql_injection", "serialized_object", "encoded_blob"} & set(
        table.polarity["http"]["payload_classes"]
    )
    assert sum(len(names) for names in table.polarity.values()) == len(values)


def test_a_fact_absent_from_the_polarity_file_is_neutral() -> None:
    facts = _facts(PLAIN, ("auth", "success_after_failures", "true"), ("web", "uri_classes", "xss"))
    options = _fact_options(_menu(_view(facts=facts)))
    assert {o.fact_ids[0]: o.polarity for o in options} == {
        "X1": Polarity.neutral,
        "X2": Polarity.neutral,
        "X3": Polarity.supports_attack,
    }


@pytest.mark.parametrize(
    "text",
    [
        "version: 1\npolarity: {process: {nope: {x: supports_attack}}}",
        "version: 1\npolarity: {process: {flags: {nope: supports_attack}}}",
        "version: 1\npolarity: {nope: {flags: {encoded_command: supports_attack}}}",
        "version: 1\npolarity: {process: {flags: {encoded_command: nope}}}",
        "version: 1\npolarity: {auth: {success_after_failures: {true: supports_attack}}}",
        "version: 2\npolarity: {}",
        "version: 1\npolarity: {}\nextra: 1",
        "version: 1\npolarity: [",
        "",
    ],
)
def test_a_bad_polarity_file_is_an_error_at_load(tmp_path: Path, text: str) -> None:
    path = tmp_path / "fact_polarity.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(FactPolarityError):
        load_fact_polarity(path)


def test_a_missing_polarity_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(FactPolarityError):
        load_fact_polarity(tmp_path / "absent.yaml")


# -- hostile input -----------------------------------------------------------------------------


def test_hostile_content_neither_raises_nor_stalls() -> None:
    text = "attack.t" + "1." * 30_000
    summary = {"total": 1, "verdict": text, "found": True, "criticality": text, "malicious": text}
    started = time.perf_counter()
    menu = _menu(
        _view(
            alert=_alert([text, "attack." + "T" * 60_000]),
            evidence=[_item(1, "ti_ip", summary), _item(2, "asset", summary)],
        )
    )
    assert time.perf_counter() - started < 2.0
    assert all(o.kind is OptionKind.evidence for o in menu.options)
    assert all(o.technique_id is None for o in menu.options)
    assert text not in menu.model_dump_json()
