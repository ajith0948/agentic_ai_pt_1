"""``to_verdict`` (ARCHITECTURE §17.6, FR-AG2-05): a judgement as a v1 ``Verdict`` that the
unchanged v1 citation verifier accepts. The menu is built by the real claim menu."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from warden.agents.citation_verifier import citation_verifier
from warden.agents.claim_menu import build_claim_menu
from warden.agents.kb_retrieval import rule_tag_queries
from warden.agents.privileged_view import build_privileged_view
from warden.agents.to_verdict import to_verdict
from warden.canonical import sha256_hex
from warden.governance.audit_ledger import AuditLedger
from warden.governance.policy_engine import load_policy
from warden.kb.retriever import load_behavior_map
from warden.models.agents_v2 import ClaimMenu, Judgement, MenuOption, OptionKind
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.evidence import EvidenceItem, KBChunk
from warden.models.facts import FactItem
from warden.models.field_analysis import BehaviorTag, FieldAnalysis
from warden.models.kb import BehaviorTechniqueMap
from warden.models.ml import MLAlertScore
from warden.models.risk import RuleRisk
from warden.models.security import TaintReport
from warden.models.state import TriageState
from warden.models.verdict import Claim, Verdict
from warden.paths import get_paths

NOW = datetime(2026, 10, 12, 9, 0, 0, tzinfo=UTC)
POLICY = load_policy(get_paths().config / "policy.yaml").config
RAW_TEXT = "powershell -enc SECRETMARKER"

ALERT = Alert(
    alert_id="ALERT-1",
    rule_id="rule-1",
    rule_title="Suspicious encoded command",
    rule_level="high",
    rule_tags=["attack.execution", "attack.t1059.001"],
    family="generic",
    host="WS-FIN-07",
    first_seen=NOW,
    last_seen=NOW,
    trigger_event_ids=["evtx:0"],
    context_event_ids=["evtx:0"],
)

EVENT = NormalizedEvent(
    event_id="evtx:0",
    source="evtx",
    source_file="f.evtx",
    source_sha256="0" * 64,
    raw=RAW_TEXT.encode(),
    raw_sha256=sha256_hex(RAW_TEXT.encode()),
    ts=NOW,
    host="WS-FIN-07",
    channel="Security",
    event_code="4688",
    fields={
        "EventData.CommandLine": FieldValue(
            handle="$F1", path="EventData.CommandLine", value=RAW_TEXT, tier=Tier.T1
        )
    },
)

ANALYSIS = FieldAnalysis(
    handle="$F1",
    content_kind="command_line",
    encodings=["base64"],
    behaviors=[BehaviorTag.DOWNLOAD_CRADLE],  # maps to T1105, which the rule does not name
    iocs=[],
    risk="high",
)


def _chunk(ref_id: str) -> KBChunk:
    return KBChunk(
        chunk_id=f"attack:{ref_id}:0",
        source="attack",
        ref_id=ref_id,
        title="title",
        text="Reference text.",
    )


# T1059.001: the rule's tag. T1105: the behaviour map only. T1003: retrieved only.
KB = [_chunk("T1059.001"), _chunk("T1105"), _chunk("T1003")]


def _item(number: int, kind: str, summary: dict[str, Any]) -> EvidenceItem:
    return EvidenceItem.model_validate(
        {
            "evidence_id": f"EV-{number:03d}",
            "kind": kind,
            "handles": [],
            "summary": summary,
            "tier": Tier.T0,
            "sha256": "a" * 64,
        }
    )


EVIDENCE = [
    _item(1, "event_field", {"total": 2}),
    _item(2, "ti_ip", {"found": True, "verdict": "malicious"}),
    _item(3, "asset", {"found": True, "criticality": "low", "crown_jewel": False}),
]

VIEW = build_privileged_view(
    alert=ALERT,
    events=[EVENT],
    taint=TaintReport(findings=[], tainted_handles=set(), classifier_available=False),
    evidence=EVIDENCE,
    field_analyses=[ANALYSIS],
    facts=[FactItem(fact_id="X1", group="process", name="flags", value="encoded_command")],
    ml=MLAlertScore(
        alert_id="ALERT-1", probability=0.9, model_version="m", novelty_max=1.0, top_facts=[]
    ),
    risk=RuleRisk(
        alert_id="ALERT-1",
        score=0.7,
        level_weight=0.6,
        distinct_rules=1,
        distinct_tactics=1,
        repeats=1,
    ),
    mode="informed",
)

MENU: ClaimMenu = build_claim_menu(
    VIEW,
    KB,
    BehaviorTechniqueMap(
        mapping=load_behavior_map(get_paths().config / "behavior_technique_map.yaml")
    ),
    informed=True,
)

STATE: TriageState = {
    "case_id": "ALERT-1",
    "alert": ALERT,
    "events": [EVENT],
    "evidence": EVIDENCE,
    "kb_context": KB,
    "field_analyses": [ANALYSIS],
}

RULE_TECHNIQUES = rule_tag_queries(STATE)


def _find(kind: OptionKind, *, technique: str | None = None, evidence: str | None = None) -> str:
    (option,) = [
        o
        for o in MENU.options
        if o.kind is kind
        and (technique is None or o.technique_id == technique)
        and (evidence is None or o.evidence_ids == [evidence])
    ]
    return option.option_id


RULE_TECHNIQUE = _find(OptionKind.technique, technique="T1059.001")
MAP_TECHNIQUE = _find(OptionKind.technique, technique="T1105")
RETRIEVED_TECHNIQUE = _find(OptionKind.technique, technique="T1003")
ATTACK_FACT = _find(OptionKind.fact)
ML_OPTION = _find(OptionKind.ml_score)
RISK_OPTION = _find(OptionKind.rule_risk)
SEARCH = _find(OptionKind.evidence, evidence="EV-001")
BAD_TI = _find(OptionKind.evidence, evidence="EV-002")
ANCHOR = _find(OptionKind.benign_anchor, evidence="EV-003")


def _option(option_id: str, menu: ClaimMenu = MENU) -> MenuOption:
    return next(o for o in menu.options if o.option_id == option_id)


def _judgement(verdict: str, *selected: str, actions: list[str] | None = None) -> Judgement:
    return Judgement.model_validate(
        {
            "verdict": verdict,
            "selected": list(selected),
            "actions": actions or [],
            "extra_query": None,
        }
    )


def _convert(
    judgement: Judgement,
    *,
    menu: ClaimMenu = MENU,
    alert_id: str = "ALERT-1",
    rule_techniques: list[str] | None = None,
    targets: dict[str, str] | None = None,
) -> Verdict | None:
    return to_verdict(
        judgement,
        menu=menu,
        policy=POLICY,
        alert_id=alert_id,
        rule_techniques=RULE_TECHNIQUES if rule_techniques is None else rule_techniques,
        targets=targets,
    )


def _verified(verdict: Verdict | None, tmp_path: Path) -> list[Claim]:
    """The claims of a verdict that the v1 verifier accepts without a single error."""
    assert verdict is not None
    state: TriageState = {**STATE, "verdict": verdict}
    config: Any = {"configurable": {"ledger": AuditLedger(tmp_path / "ledger.jsonl")}}
    report = citation_verifier(state, config)["verification"]
    assert report.errors == []
    assert report.ok is True
    assert report.dropped_claim_ids == []
    return verdict.claims


def test_a_malicious_verdict_passes_the_v1_citation_verifier(tmp_path: Path) -> None:
    judgement = _judgement("malicious", RULE_TECHNIQUE, ATTACK_FACT, BAD_TI, SEARCH)
    verdict = _convert(judgement)
    claims = _verified(verdict, tmp_path)
    assert [c.stance for c in claims] == [
        "supports_malicious",
        "supports_malicious",
        "context",
        "context",
    ]
    assert verdict is not None
    assert verdict.verdict == "malicious"
    assert verdict.severity == "high"
    assert verdict.confidence == 0.0
    assert verdict.attack_techniques == ["T1059.001"]
    assert verdict.recommended_actions == []
    assert verdict.acknowledged_injections == []


def test_each_claim_carries_exactly_its_options_evidence_and_chunk() -> None:
    selected = [RULE_TECHNIQUE, ATTACK_FACT, BAD_TI, ANCHOR, ML_OPTION]
    verdict = _convert(_judgement("malicious", *selected))
    assert verdict is not None
    assert [c.claim_id for c in verdict.claims] == ["C1", "C2", "C3", "C4", "C5"]
    for option_id, claim in zip(selected, verdict.claims, strict=True):
        option = _option(option_id)
        assert [ref.evidence_id for ref in claim.evidence_refs] == option.evidence_ids
        assert all(ref.handle is None for ref in claim.evidence_refs)
        chunks = [option.kb_chunk_id] if option.kb_chunk_id else []
        assert [ref.chunk_id for ref in claim.kb_refs] == chunks
        assert claim.behaviors == []
        assert claim.iocs == []


def test_claims_hold_no_log_text() -> None:
    verdict = _convert(_judgement("malicious", RULE_TECHNIQUE, ATTACK_FACT, SEARCH))
    assert verdict is not None
    assert "SECRETMARKER" not in verdict.model_dump_json()


def test_scores_are_context_and_pass_the_verifier(tmp_path: Path) -> None:
    judgement = _judgement("malicious", RULE_TECHNIQUE, ML_OPTION, RISK_OPTION)
    claims = _verified(_convert(judgement), tmp_path)
    assert [c.stance for c in claims] == ["supports_malicious", "context", "context"]
    assert [c.kb_refs for c in claims[1:]] == [[], []]


@pytest.mark.parametrize("option_id", [MAP_TECHNIQUE, RETRIEVED_TECHNIQUE])
def test_a_technique_the_rule_does_not_name_is_left_out(option_id: str, tmp_path: Path) -> None:
    verdict = _convert(_judgement("malicious", option_id, RULE_TECHNIQUE))
    (claim,) = _verified(verdict, tmp_path)
    assert claim.kb_refs[0].ref_id == "T1059.001"
    assert verdict is not None
    assert verdict.attack_techniques == ["T1059.001"]


@pytest.mark.parametrize(
    "selected",
    [
        (),
        (MAP_TECHNIQUE,),
        (RETRIEVED_TECHNIQUE,),
        (ML_OPTION, RISK_OPTION),
        (ANCHOR,),
    ],
    ids=["nothing", "behaviour_map", "retrieved", "scores", "anchor"],
)
def test_malicious_with_nothing_citable_is_insufficient(selected: tuple[str, ...]) -> None:
    assert _convert(_judgement("malicious", *selected)) is None


def test_malicious_without_a_citable_technique_becomes_suspicious(tmp_path: Path) -> None:
    """Attack support with no knowledge chunk cannot be malicious, but it must not be lost."""
    verdict = _convert(_judgement("malicious", BAD_TI, SEARCH, actions=["isolate_host"]))
    claims = _verified(verdict, tmp_path)
    assert verdict is not None
    assert (verdict.verdict, verdict.severity) == ("suspicious", "medium")
    assert verdict.recommended_actions == []
    assert verdict.attack_techniques == []
    assert {c.stance for c in claims} == {"context"}


def test_without_a_rule_technique_nothing_can_be_malicious() -> None:
    judgement = _judgement("malicious", RULE_TECHNIQUE, ATTACK_FACT)
    assert _convert(judgement, rule_techniques=[]) is None


def test_suspicious_needs_an_option_that_supports_attack(tmp_path: Path) -> None:
    verdict = _convert(_judgement("suspicious", BAD_TI, SEARCH))
    claims = _verified(verdict, tmp_path)
    assert [c.stance for c in claims] == ["context", "context"]
    assert verdict is not None
    assert verdict.severity == "medium"
    assert verdict.attack_techniques == []


@pytest.mark.parametrize(
    "selected",
    [(), (SEARCH, ANCHOR, ML_OPTION), (MAP_TECHNIQUE,)],
    ids=["nothing", "neutral_and_benign", "left_out_technique"],
)
def test_suspicious_with_no_attack_support_is_insufficient(selected: tuple[str, ...]) -> None:
    assert _convert(_judgement("suspicious", *selected)) is None


def test_a_benign_verdict_passes_the_v1_citation_verifier(tmp_path: Path) -> None:
    verdict = _convert(_judgement("benign", ANCHOR, SEARCH))
    claims = _verified(verdict, tmp_path)
    assert [c.stance for c in claims] == ["supports_benign", "context"]
    assert verdict is not None
    assert verdict.severity == "info"
    assert verdict.attack_techniques == []


@pytest.mark.parametrize("selected", [(), (SEARCH,)], ids=["nothing", "no_anchor"])
def test_benign_without_a_trusted_anchor_is_insufficient(selected: tuple[str, ...]) -> None:
    assert _convert(_judgement("benign", *selected)) is None


def test_an_untrusted_anchor_does_not_support_benign() -> None:
    options = [
        o.model_copy(update={"trusted": False}) if o.option_id == ANCHOR else o
        for o in MENU.options
    ]
    menu = MENU.model_copy(update={"options": options})
    assert _convert(_judgement("benign", ANCHOR), menu=menu) is None


def test_an_insufficient_judgement_gives_no_verdict() -> None:
    assert _convert(_judgement("insufficient_evidence", RULE_TECHNIQUE, ANCHOR)) is None


def test_actions_cite_the_malicious_claims(tmp_path: Path) -> None:
    judgement = _judgement(
        "malicious", BAD_TI, RULE_TECHNIQUE, actions=["isolate_host", "block_external_ip"]
    )
    verdict = _convert(judgement, targets={"isolate_host": "$H1", "block_external_ip": "$IP1"})
    _verified(verdict, tmp_path)
    assert verdict is not None
    assert [
        (a.action, a.target_handle, a.rationale_claim_ids) for a in verdict.recommended_actions
    ] == [("isolate_host", "$H1", ["C2"]), ("block_external_ip", "$IP1", ["C2"])]


def test_an_action_without_a_target_or_outside_the_catalogue_is_dropped() -> None:
    judgement = _judgement(
        "malicious", RULE_TECHNIQUE, actions=["isolate_host", "format_disk", "kill_process"]
    )
    verdict = _convert(judgement, targets={"isolate_host": "$H1", "format_disk": "$H1"})
    assert verdict is not None
    assert [a.action for a in verdict.recommended_actions] == ["isolate_host"]


@pytest.mark.parametrize(("verdict_name", "selected"), [("benign", ANCHOR), ("suspicious", BAD_TI)])
def test_no_action_without_a_malicious_claim_or_on_benign(verdict_name: str, selected: str) -> None:
    judgement = _judgement(verdict_name, selected, actions=["isolate_host"])
    verdict = _convert(judgement, targets={"isolate_host": "$H1"})
    assert verdict is not None
    assert verdict.recommended_actions == []


def test_benign_never_carries_an_action_even_beside_an_attack_claim() -> None:
    judgement = _judgement("benign", ANCHOR, RULE_TECHNIQUE, actions=["isolate_host"])
    verdict = _convert(judgement, targets={"isolate_host": "$H1"})
    assert verdict is not None
    assert verdict.recommended_actions == []


def test_a_target_that_is_not_a_handle_raises() -> None:
    judgement = _judgement("malicious", RULE_TECHNIQUE, actions=["isolate_host"])
    with pytest.raises(ValueError, match="handle"):
        _convert(judgement, targets={"isolate_host": "WS-FIN-07"})


@pytest.mark.parametrize("verdict", ["malicious", "insufficient_evidence"])
def test_an_option_outside_the_menu_raises(verdict: str) -> None:
    with pytest.raises(ValueError, match="not in the claim menu"):
        _convert(_judgement(verdict, RULE_TECHNIQUE, "M40"))


@pytest.mark.parametrize("verdict", ["malicious", "insufficient_evidence"])
def test_a_menu_for_another_alert_raises(verdict: str) -> None:
    with pytest.raises(ValueError, match="another alert"):
        _convert(_judgement(verdict, RULE_TECHNIQUE), alert_id="ALERT-2")
