"""Contract tests for the Pydantic models (TASKS T0.7).

Every model round-trips through JSON, and the validators that enforce ARCHITECTURE §4 invariants
reject bad input. These are the boundary contracts every later module depends on.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from warden.detection.families import FAMILY_NAMES
from warden.models.actions import ActionResult, Approval
from warden.models.agents_v2 import Challenge, ChecklistAnswer, Judgement, Proposal
from warden.models.alerts import Alert
from warden.models.config_models import (
    ActionSpec,
    AlertFamiliesConfig,
    AssetsConfig,
    Checklist,
    ChecklistError,
    ChecklistItem,
    DatasetEntry,
    DatasetsConfig,
    EvalConfig,
    FamilyRule,
    HostAsset,
    ModelRoute,
    ModelsConfig,
    Playbook,
    PlaybookStep,
    PolicyConfig,
    ProvenanceConfig,
    ProvenanceRule,
    SlotWeights,
    SuppressionCondition,
    SuppressionRule,
    SuppressionsConfig,
    Thresholds,
    ToolPolicyConfig,
    UserAsset,
    load_checklist,
)
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.evidence import EvidenceItem, EvidenceRef, KBChunk, KBRef
from warden.models.field_analysis import (
    BehaviorTag,
    ExtractedIOC,
    FieldAnalysis,
    FieldAnalysisBatch,
)
from warden.models.gate import (
    GateDecision,
    ResolvedCitation,
    SlotResult,
    VerificationError,
    VerificationReport,
)
from warden.models.security import (
    InjectionClass,
    InjectionFinding,
    TaintReport,
    make_finding_id,
)
from warden.models.state import (
    FastPathResult,
    InvestigationPlan,
    NodeError,
    PlannedStep,
    RunConfig,
)
from warden.models.verdict import (
    ActionRequest,
    BehaviorAssessment,
    CandidateTechnique,
    Claim,
    ExtraQuery,
    Verdict,
)
from warden.paths import get_paths

TS = datetime(2026, 10, 3, 12, 0, tzinfo=UTC)
RAW = b'{"EventID":1,"CommandLine":"powershell.exe -enc AAAA"}'


def _event() -> NormalizedEvent:
    return NormalizedEvent(
        event_id="json:1",
        source="json",
        source_file="fixture.json",
        source_sha256="a" * 64,
        raw=RAW,
        raw_sha256=hashlib.sha256(RAW).hexdigest(),
        ts=TS,
        host="WS-01",
        channel="Microsoft-Windows-Sysmon/Operational",
        event_code="1",
        fields={
            "CommandLine": FieldValue(
                handle="$F1",
                path="CommandLine",
                value="powershell.exe -enc AAAA",
                tier=Tier.T1,
                span=(22, 49),
            )
        },
    )


def _claim(stance: str = "supports_malicious") -> Claim:
    return Claim(
        claim_id="C1",
        statement="Encoded PowerShell command line observed.",
        stance=stance,  # type: ignore[arg-type]
        evidence_refs=[EvidenceRef(handle="$F1")],
        kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")],
        behaviors=[BehaviorTag.ENCODED_COMMAND],
    )


def _policy() -> PolicyConfig:
    return PolicyConfig(
        version="1",
        auto_execute_enabled=False,
        thresholds=Thresholds(
            contain_threshold=0.85, escalate_threshold=0.40, benign_close_threshold=0.70
        ),
        slots=SlotWeights(
            malicious={
                "corroboration": 0.3,
                "trusted_anchor": 0.2,
                "knowledge_grounding": 0.15,
                "external_corroboration": 0.2,
                "integrity": 0.15,
            },
            benign={
                "trusted_benign_anchor": 0.5,
                "no_malicious_behaviors": 0.3,
                "context_match": 0.2,
            },
        ),
        actions=[ActionSpec(name="isolate_host", tier=3, reversible=True)],
        crown_jewel_roles=["domain_controller", "database", "payment"],
        internal_cidrs=["10.0.0.0/8", "192.168.0.0/16"],
    )


def _models() -> ModelsConfig:
    route = ModelRoute(
        provider="gemini", model="placeholder-model", max_tokens=1024, timeout_s=30, rpm=15, rpd=500
    )
    roles = {
        role: [route]
        for role in (
            "field_analyst",
            "behavioral_analyst",
            "adjudicator",
            "baseline",
            "injection_classifier",
            "embeddings",
        )
    }
    return ModelsConfig(roles=roles)


def _instances() -> dict[str, BaseModel]:
    finding = InjectionFinding(
        finding_id=make_finding_id("rules", "INJ-ROLE-01", ["$F2"], (0, 9)),
        handle="$F2",
        handles=["$F2"],
        detector="rules",
        rule_id="INJ-ROLE-01",
        injection_class=InjectionClass.S2_PERSONA_HIJACK,
        score=1.0,
        matched_span=(0, 9),
    )
    evidence = EvidenceItem(
        evidence_id="EV-001",
        kind="event_field",
        handles=["$F1"],
        summary={"event_code": "1"},
        tier=Tier.T1,
        source_tool=None,
        sha256="b" * 64,
    )
    verdict = Verdict(
        verdict="malicious",
        severity="high",
        confidence=0.9,
        claims=[_claim()],
        attack_techniques=["T1059.001"],
        recommended_actions=[
            ActionRequest(action="isolate_host", target_handle="$H1", rationale_claim_ids=["C1"])
        ],
        acknowledged_injections=[finding.finding_id],
    )
    return {
        "FieldValue": FieldValue(handle="$F1", path="CommandLine", value="x", tier=Tier.T1),
        "NormalizedEvent": _event(),
        "Alert": Alert(
            alert_id="A-1",
            rule_id="rule-uuid",
            rule_title="Suspicious Encoded PowerShell",
            rule_level="high",
            rule_tags=["attack.execution", "attack.t1059.001"],
            family="powershell_execution",
            host="WS-01",
            first_seen=TS,
            last_seen=TS,
            trigger_event_ids=["json:1"],
            context_event_ids=[],
        ),
        "InjectionFinding": finding,
        "TaintReport": TaintReport(
            findings=[finding], tainted_handles={"$F2"}, classifier_available=False
        ),
        "ExtractedIOC": ExtractedIOC(type="ipv4", value="203.0.113.50", source_handle="$F1"),
        "FieldAnalysis": FieldAnalysis(
            handle="$F1",
            content_kind="command_line",
            encodings=["base64"],
            behaviors=[BehaviorTag.ENCODED_COMMAND, BehaviorTag.DOWNLOAD_CRADLE],
            iocs=[],
            risk="high",
        ),
        "FieldAnalysisBatch": FieldAnalysisBatch(
            analyses=[
                FieldAnalysis(
                    handle="$F1",
                    content_kind="command_line",
                    encodings=["none"],
                    behaviors=[BehaviorTag.NONE],
                    iocs=[],
                    risk="low",
                )
            ]
        ),
        "EvidenceItem": evidence,
        "EvidenceRef": EvidenceRef(evidence_id="EV-001"),
        "KBRef": KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0"),
        "KBChunk": KBChunk(
            chunk_id="attack:T1059.001:0",
            source="attack",
            ref_id="T1059.001",
            title="PowerShell",
            text="Adversaries may abuse PowerShell commands and scripts.",
            tactics=["execution"],
        ),
        "Claim": _claim(),
        "ActionRequest": ActionRequest(
            action="isolate_host", target_handle="$H1", rationale_claim_ids=["C1"]
        ),
        "Verdict": verdict,
        "ExtraQuery": ExtraQuery(tool="siem.logon_history", args={"user": "$U1"}),
        "CandidateTechnique": CandidateTechnique(
            technique_id="T1059.001",
            kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")],
            evidence_ids=["EV-001"],
        ),
        "BehaviorAssessment": BehaviorAssessment(
            behaviors=[BehaviorTag.ENCODED_COMMAND],
            techniques=[
                CandidateTechnique(
                    technique_id="T1059.001",
                    kb_refs=[
                        KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")
                    ],
                )
            ],
            chain_hypothesis="Office spawned an encoded PowerShell command.",
            extra_queries=[],
        ),
        "VerificationError": VerificationError(
            code="E_REF_UNKNOWN", claim_id="C1", detail="EV-404 not found"
        ),
        "ResolvedCitation": ResolvedCitation(
            claim_id="C1",
            event_id="json:1",
            path="CommandLine",
            span=(22, 49),
            raw_sha256=hashlib.sha256(RAW).hexdigest(),
        ),
        "VerificationReport": VerificationReport(ok=True, fixable=True),
        "SlotResult": SlotResult(slot="corroboration", weight=0.3, score=1.0, reason="2 events"),
        "GateDecision": GateDecision(
            outcome="request_approval",
            evidence_score=1.0,
            slots=[SlotResult(slot="corroboration", weight=1.0, score=1.0, reason="ok")],
            actions=[],
            policy_version="c" * 64,
            explanation=["E_d 1.00 meets contain threshold"],
        ),
        "Approval": Approval(
            case_id="C-1",
            action="isolate_host",
            target="WS-01",
            verdict_sha256="d" * 64,
            approver_id="alice",
            decision="approve",
            ts=TS,
            nonce="n-1",
            signature_b64="c2ln",
        ),
        "ActionResult": ActionResult(
            action="isolate_host", target="WS-01", status="executed", detail="mock"
        ),
        "RunConfig": RunConfig(config_name="w_full", policy_sha256="e" * 64),
        "NodeError": NodeError(node="gather", error_type="TimeoutError", message="10 s"),
        "PlannedStep": PlannedStep(tool="siem.process_tree", args={"process": "$P1"}),
        "InvestigationPlan": InvestigationPlan(
            family="powershell_execution",
            playbook_sha256="e" * 64,
            steps=[PlannedStep(tool="siem.process_tree", args={"process": "$P1"})],
            plan_sha256="f" * 64,
        ),
        "FastPathResult": FastPathResult(suppressed=False, reason="no rule matched"),
        "PolicyConfig": _policy(),
        "ModelsConfig": _models(),
        "ProvenanceConfig": ProvenanceConfig(
            rules=[ProvenanceRule(path_glob="ProcessGuid", tier=Tier.T0)]
        ),
        "AlertFamiliesConfig": AlertFamiliesConfig(
            rules=[FamilyRule(tag="attack.execution", family="powershell_execution")]
        ),
        "Playbook": Playbook(
            family="powershell_execution",
            steps=[PlaybookStep(tool="siem.process_tree", args={"process": "$trigger.process"})],
            extra_query_menu=["siem.logon_history"],
        ),
        "ToolPolicyConfig": ToolPolicyConfig(
            node_allowlist={"gather": ["siem.process_tree", "intel.virustotal_ip"]},
            internal_cidrs=["10.0.0.0/8"],
        ),
        "SuppressionsConfig": SuppressionsConfig(
            rules=[
                SuppressionRule(
                    rule_id="SUP-1",
                    reason="Known patch job",
                    conditions=[
                        SuppressionCondition(field="Computer", tier=Tier.T0, equals="PATCH-SRV-01")
                    ],
                )
            ]
        ),
        "AssetsConfig": AssetsConfig(
            hosts=[
                HostAsset(
                    name="WS-01",
                    role="workstation",
                    criticality="low",
                    owner="it",
                    crown_jewel=False,
                )
            ],
            users=[UserAsset(name="alice", role="analyst")],
        ),
        "DatasetsConfig": DatasetsConfig(
            datasets=[
                DatasetEntry(
                    name="sec-datasets",
                    url="https://github.com/OTRF/Security-Datasets",
                    commit="0" * 40,
                    licence="GPL-3.0",
                )
            ]
        ),
        "EvalConfig": EvalConfig(name="w_full"),
        "Checklist": Checklist(
            family="generic",
            items=[ChecklistItem(id="Q1", question="A question?", high_risk_if="yes")],
        ),
        "ChecklistAnswer": ChecklistAnswer(item_id="Q1", answer="no", option_ids=["M1"]),
        "Proposal": Proposal(
            answers=[ChecklistAnswer(item_id="Q1", answer="unknown", option_ids=[])],
            selected=["M1"],
            verdict="insufficient_evidence",
            confidence="medium",
        ),
        "Challenge": Challenge(
            agrees=True, counter_selected=[], unanswered=["Q1"], verdict="suspicious"
        ),
        "Judgement": Judgement(
            verdict="benign", selected=["M40"], actions=["add_to_watchlist"], extra_query=0
        ),
    }


@pytest.mark.parametrize("name", sorted(_instances()))
def test_every_model_round_trips_through_json(name: str) -> None:
    instance = _instances()[name]
    restored = type(instance).model_validate_json(instance.model_dump_json())
    assert restored == instance


def test_normalized_event_rejects_tampered_raw_bytes() -> None:
    event = _event()
    with pytest.raises(ValidationError, match="raw_sha256"):
        NormalizedEvent(**{**event.model_dump(), "raw": RAW + b" "})


def test_normalized_event_rejects_mismatched_field_key() -> None:
    event = _event()
    with pytest.raises(ValidationError, match="does not match its path"):
        NormalizedEvent(**{**event.model_dump(), "fields": {"Other": event.fields["CommandLine"]}})


def test_handle_must_match_pattern() -> None:
    with pytest.raises(ValidationError):
        FieldValue(handle="F1", path="x", value="x", tier=Tier.T0)


def test_injection_finding_handle_must_be_among_handles() -> None:
    with pytest.raises(ValidationError, match="handle must be one of handles"):
        InjectionFinding(
            finding_id="INJ-x",
            handle="$F9",
            handles=["$F1"],
            detector="rules",
            rule_id="INJ-ROLE-01",
            injection_class=InjectionClass.S2_PERSONA_HIJACK,
            score=1.0,
        )


def test_malicious_claim_requires_kb_reference() -> None:
    with pytest.raises(ValidationError, match="KB reference"):
        Claim(
            claim_id="C1",
            statement="x",
            stance="supports_malicious",
            evidence_refs=[EvidenceRef(handle="$F1")],
            kb_refs=[],
        )


def test_behavior_assessment_bounds_the_behaviors_list() -> None:
    # Regression for the 2026-10-25 "fix local behavioral analyst structured output" directive:
    # llama3.2:3b-instruct-q4_K_M, under Ollama's native JSON-schema constrained decoding, was
    # observed repeating a single BehaviorTag value 500+ times, never closing the array before
    # exhausting the completion budget (done_reason:'length'). max_length makes Ollama's grammar
    # close the array -- this test just pins that the bound still exists and is enforced locally,
    # independent of any model.
    technique = CandidateTechnique(
        technique_id="T1059.001",
        kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")],
    )
    BehaviorAssessment(
        behaviors=[BehaviorTag.ENCODED_COMMAND] * 10,
        techniques=[technique],
        chain_hypothesis="x",
        extra_queries=[],
    )
    with pytest.raises(ValidationError):
        BehaviorAssessment(
            behaviors=[BehaviorTag.ENCODED_COMMAND] * 11,
            techniques=[technique],
            chain_hypothesis="x",
            extra_queries=[],
        )


def test_behavior_assessment_bounds_the_techniques_list() -> None:
    technique = CandidateTechnique(
        technique_id="T1059.001",
        kb_refs=[KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")],
    )
    BehaviorAssessment(
        behaviors=[BehaviorTag.ENCODED_COMMAND],
        techniques=[technique] * 5,
        chain_hypothesis="x",
        extra_queries=[],
    )
    with pytest.raises(ValidationError):
        BehaviorAssessment(
            behaviors=[BehaviorTag.ENCODED_COMMAND],
            techniques=[technique] * 6,
            chain_hypothesis="x",
            extra_queries=[],
        )


def test_verdict_and_claim_lists_are_bounded_so_a_repetition_loop_cannot_run_away() -> None:
    """Observed on the adjudicator's retry pass (2026-10-25): with the verifier errors in the
    prompt, the local model wrote ``E_KB_UNSUPPORTED`` claims in an unbounded ``claims`` array until
    it hit the 4096-token completion limit -- three identical ~4 minute attempts, all rejected. The
    same remedy as ``BehaviorAssessment``: ``maxItems`` in the JSON schema, which Ollama's
    constrained decoding enforces token by token."""
    verdict_props = Verdict.model_json_schema()["properties"]
    for field in ("claims", "attack_techniques", "recommended_actions", "acknowledged_injections"):
        assert "maxItems" in verdict_props[field], field
    claim_props = Claim.model_json_schema()["properties"]
    for field in ("evidence_refs", "kb_refs", "behaviors", "iocs"):
        assert "maxItems" in claim_props[field], field

    claim = Claim(
        claim_id="C1",
        statement="s",
        stance="context",
        evidence_refs=[EvidenceRef(handle="$F1")],
    )
    too_many = verdict_props["claims"]["maxItems"] + 1
    with pytest.raises(ValidationError):
        Verdict(
            verdict="suspicious",
            severity="low",
            confidence=0.5,
            claims=[claim] * too_many,
            attack_techniques=[],
            recommended_actions=[],
            acknowledged_injections=[],
        )


def test_candidate_technique_bounds_kb_refs_and_evidence_ids() -> None:
    ref = KBRef(source="attack", ref_id="T1059.001", chunk_id="attack:T1059.001:0")
    CandidateTechnique(technique_id="T1059.001", kb_refs=[ref] * 5, evidence_ids=["EV-1"] * 10)
    with pytest.raises(ValidationError):
        CandidateTechnique(technique_id="T1059.001", kb_refs=[ref] * 6)
    with pytest.raises(ValidationError):
        CandidateTechnique(technique_id="T1059.001", kb_refs=[ref], evidence_ids=["EV-1"] * 11)


def test_evidence_ref_needs_exactly_one_target() -> None:
    with pytest.raises(ValidationError):
        EvidenceRef()
    with pytest.raises(ValidationError):
        EvidenceRef(evidence_id="EV-1", handle="$F1")


def test_suppression_may_not_reference_t2_fields() -> None:
    with pytest.raises(ValidationError, match="may not use T2"):
        SuppressionCondition(field="cs-user-agent", tier=Tier.T2, equals="curl/8")


def test_suppression_alert_field_must_declare_tier_t0() -> None:
    with pytest.raises(ValidationError, match="must be T0"):
        SuppressionCondition(field="alert.family", tier=Tier.T1, equals="powershell_execution")


def test_suppression_rule_rejects_a_t1_condition_with_no_t0_corroboration() -> None:
    with pytest.raises(ValidationError, match=r"ARCHITECTURE §6\.3 R4"):
        SuppressionRule(
            rule_id="SUP-BAD",
            reason="missing T0 corroboration",
            conditions=[
                SuppressionCondition(
                    field="EventData.CommandLine", tier=Tier.T1, equals="svchost.exe"
                )
            ],
        )


def test_policy_weights_must_sum_to_one() -> None:
    with pytest.raises(ValidationError, match=r"sum to 1\.0"):
        SlotWeights(malicious={"a": 0.5, "b": 0.2}, benign={"c": 1.0})


def test_policy_rejects_unknown_tier() -> None:
    payload: dict[str, Any] = _policy().model_dump()
    payload["actions"] = [{"name": "x", "tier": 9, "reversible": True}]
    with pytest.raises(ValidationError):
        PolicyConfig(**payload)


def test_policy_requires_known_answers_for_benign_unless_told_otherwise() -> None:
    assert _policy().benign_requires_known_answers is True
    payload: dict[str, Any] = _policy().model_dump()
    payload["benign_requires_known_answers"] = False
    assert PolicyConfig(**payload).benign_requires_known_answers is False


def test_models_config_requires_every_role() -> None:
    route = ModelRoute(provider="groq", model="m", max_tokens=1, timeout_s=1, rpm=1, rpd=1)
    with pytest.raises(ValidationError, match="missing roles"):
        ModelsConfig(roles={"adjudicator": [route]})


def test_playbook_tool_must_be_server_dot_tool() -> None:
    with pytest.raises(ValidationError, match=r"server\.tool_name"):
        PlaybookStep(tool="rm -rf", args={})


def test_finding_id_is_deterministic() -> None:
    first = make_finding_id("rules", "INJ-ROLE-01", ["$F2", "$F1"], (0, 9))
    second = make_finding_id("rules", "INJ-ROLE-01", ["$F1", "$F2"], (0, 9))
    assert first == second
    assert first.startswith("INJ-")


def test_tier_ordering_matches_trust() -> None:
    assert Tier.T0 < Tier.T1 < Tier.T2


# --------------------------------------------------------------- v2 replies and checklists (V4.5)


def _nine(prefix: str, count: int) -> list[str]:
    return [f"{prefix}{number}" for number in range(1, count + 1)]


_EMPTY_ANSWER = {"answer": "unknown", "option_ids": []}


@pytest.mark.parametrize(
    ("model", "base", "name", "limit", "item"),
    [
        (ChecklistAnswer, {"item_id": "Q1", "answer": "yes"}, "option_ids", 3, "M{}"),
        (Proposal, {"selected": [], "verdict": "benign", "confidence": "low"}, "answers", 12, None),
        (Proposal, {"answers": [], "verdict": "benign", "confidence": "low"}, "selected", 8, "M{}"),
        (
            Challenge,
            {"agrees": True, "unanswered": [], "verdict": "benign"},
            "counter_selected",
            8,
            "M{}",
        ),
        (
            Challenge,
            {"agrees": True, "counter_selected": [], "verdict": "benign"},
            "unanswered",
            6,
            "Q{}",
        ),
        (
            Judgement,
            {"verdict": "benign", "actions": [], "extra_query": None},
            "selected",
            8,
            "M{}",
        ),
        (
            Judgement,
            {"verdict": "benign", "selected": [], "extra_query": None},
            "actions",
            3,
            "action_{}",
        ),
    ],
)
def test_each_reply_list_enforces_its_maximum(
    model: type[BaseModel], base: dict[str, Any], name: str, limit: int, item: str | None
) -> None:
    def values(count: int) -> list[Any]:
        if item is None:
            return [{"item_id": "Q1", **_EMPTY_ANSWER}] * count
        if item == "action_{}":
            return ["action_" + "abcdefgh"[number] for number in range(count)]
        return [item.format(number) for number in range(1, count + 1)]

    assert len(getattr(model.model_validate({**base, name: values(limit)}), name)) == limit
    with pytest.raises(ValidationError, match=name):
        model.model_validate({**base, name: values(limit + 1)})


def _checklist_yaml(count: int, *, family: str = "generic") -> str:
    lines = [f"family: {family}", "items:"]
    for number in _nine("Q", count):
        lines.append(f'  - {{id: {number}, question: "Is it so?", high_risk_if: "yes"}}')
    return "\n".join(lines) + "\n"


def _write_checklist(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "generic.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_the_checklist_loader_takes_twelve_items(tmp_path: Path) -> None:
    checklist = load_checklist(_write_checklist(tmp_path, _checklist_yaml(12)))
    assert [item.id for item in checklist.items] == _nine("Q", 12)


def test_the_checklist_loader_rejects_more_than_twelve_items(tmp_path: Path) -> None:
    text = _checklist_yaml(12)
    text += '  - {id: Q1, question: "One more?", high_risk_if: "no"}\n'
    with pytest.raises(ChecklistError, match="at most 12"):
        load_checklist(_write_checklist(tmp_path, text))


def test_an_unquoted_yaml_yes_or_no_is_read_as_the_word(tmp_path: Path) -> None:
    text = (
        "family: generic\nitems:\n"
        "  - {id: Q1, question: 'A?', high_risk_if: yes}\n"
        "  - {id: Q2, question: 'B?', high_risk_if: no}\n"
    )
    checklist = load_checklist(_write_checklist(tmp_path, text))
    assert [item.high_risk_if for item in checklist.items] == ["yes", "no"]


@pytest.mark.parametrize(
    "text",
    [
        "family: generic\nitems: []\n",
        "family: generic\nitems:\n  - {id: Q1, question: 'A?'}\n",
        "family: generic\nitems:\n  - {id: Q1, question: 'A?', high_risk_if: maybe}\n",
        "family: generic\nitems:\n  - {id: X1, question: 'A?', high_risk_if: yes}\n",
        "family: generic\nitems:\n  - {id: Q1, question: '', high_risk_if: yes}\n",
        "family: generic\nitems:\n"
        "  - {id: Q1, question: 'A?', high_risk_if: yes}\n"
        "  - {id: Q1, question: 'B?', high_risk_if: yes}\n",
        "family: web_attack\nitems:\n  - {id: Q1, question: 'A?', high_risk_if: yes}\n",
        "family: generic\nextra: 1\nitems:\n  - {id: Q1, question: 'A?', high_risk_if: yes}\n",
        "family: generic\nitems: [\n",
        "",
    ],
)
def test_a_bad_checklist_is_an_error_at_load(tmp_path: Path, text: str) -> None:
    with pytest.raises(ChecklistError):
        load_checklist(_write_checklist(tmp_path, text))


def test_a_missing_checklist_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ChecklistError):
        load_checklist(tmp_path / "generic.yaml")


def test_there_is_one_shipped_checklist_per_alert_family() -> None:
    """The families a rule can map to, the default family, and the external suite's family."""
    directory = get_paths().config / "checklists"
    shipped = {path.stem: load_checklist(path) for path in directory.glob("*.yaml")}
    assert set(shipped) == FAMILY_NAMES | {"generic", "external_alert"}
    for checklist in shipped.values():
        ids = [item.id for item in checklist.items]
        assert ids == _nine("Q", len(ids))
