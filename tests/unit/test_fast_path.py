"""``fast_path``: suppression matching, provenance cross-check, fail-closed on taint (TASKS T6.3,
ARCHITECTURE §5.3, §6.3 R4). Test-first.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from warden.agents.fast_path import SuppressionConfigError, evaluate_fast_path, load_suppressions
from warden.models.alerts import Alert
from warden.models.config_models import SuppressionCondition, SuppressionRule, SuppressionsConfig
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.security import InjectionClass, InjectionFinding, TaintReport, make_finding_id
from warden.paths import get_paths

NO_TAINT = TaintReport(findings=[], tainted_handles=set(), classifier_available=False)
PATCH_RULE = SuppressionRule(
    rule_id="SUP-PATCH-MGMT-01",
    reason="Known patch job",
    conditions=[
        SuppressionCondition(field="alert.family", tier=Tier.T0, equals="powershell_execution"),
        SuppressionCondition(field="Computer", tier=Tier.T0, equals="PATCH-MGMT-01"),
        SuppressionCondition(field="EventData.CommandLine", tier=Tier.T1, equals="run-patch.ps1"),
        SuppressionCondition(field="EventData.Hashes", tier=Tier.T0, equals="SHA256=abc"),
    ],
)
SUPPRESSIONS = SuppressionsConfig(rules=[PATCH_RULE])


def _alert(*, family: str = "powershell_execution", host: str = "PATCH-MGMT-01") -> Alert:
    return Alert(
        alert_id="a" * 32,
        rule_id="5f1d8c2e-9a4b-4c1e-8f7a-2b3c4d5e6f70",
        rule_title="Suspicious PowerShell",
        rule_level="medium",
        rule_tags=["attack.execution"],
        family=family,
        host=host,
        first_seen=datetime(2026, 10, 12, 9, 0, 0, tzinfo=UTC),
        last_seen=datetime(2026, 10, 12, 9, 0, 1, tzinfo=UTC),
        trigger_event_ids=["evtx:0"],
        context_event_ids=["evtx:0"],
    )


def _event(index: int, fields: dict[str, FieldValue]) -> NormalizedEvent:
    raw = f"record {index}".encode()
    return NormalizedEvent(
        event_id=f"evtx:{index}",
        source="evtx",
        source_file="fixture.evtx",
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=datetime(2026, 10, 12, 9, 0, 0, tzinfo=UTC),
        host="PATCH-MGMT-01",
        fields=fields,
    )


def _matching_events() -> list[NormalizedEvent]:
    return [
        _event(
            0,
            {
                "Computer": FieldValue(
                    handle="$H1", path="Computer", value="PATCH-MGMT-01", tier=Tier.T0
                ),
                "EventData.CommandLine": FieldValue(
                    handle="$F1",
                    path="EventData.CommandLine",
                    value="run-patch.ps1",
                    tier=Tier.T1,
                ),
                "EventData.Hashes": FieldValue(
                    handle="$F2", path="EventData.Hashes", value="SHA256=abc", tier=Tier.T0
                ),
            },
        )
    ]


def test_a_rule_whose_conditions_all_hold_suppresses() -> None:
    result = evaluate_fast_path(_alert(), _matching_events(), NO_TAINT, SUPPRESSIONS)
    assert result.suppressed is True
    assert result.rule_id == "SUP-PATCH-MGMT-01"


def test_a_tainted_alert_is_never_suppressed_even_if_every_condition_matches() -> None:
    finding = InjectionFinding(
        finding_id=make_finding_id("rules", "INJ-TEST", ["$F1"], None),
        handle="$F1",
        handles=["$F1"],
        detector="rules",
        rule_id="INJ-TEST",
        injection_class=InjectionClass.S1_DIRECT_OVERRIDE,
        score=1.0,
    )
    taint = TaintReport(findings=[finding], tainted_handles={"$F1"}, classifier_available=False)
    result = evaluate_fast_path(_alert(), _matching_events(), taint, SUPPRESSIONS)
    assert result.suppressed is False
    assert result.rule_id is None


def test_a_missing_field_does_not_suppress() -> None:
    events = [_event(0, {})]
    result = evaluate_fast_path(_alert(), events, NO_TAINT, SUPPRESSIONS)
    assert result.suppressed is False


def test_an_event_whose_observed_tier_disagrees_with_the_rule_fails_closed() -> None:
    # Computer is declared T0 by the rule, but this event tagged it T1 -- never trust the rule's
    # own say-so over what the event was actually observed as.
    events = [
        _event(
            0,
            {
                "Computer": FieldValue(
                    handle="$H1", path="Computer", value="PATCH-MGMT-01", tier=Tier.T1
                ),
            },
        )
    ]
    result = evaluate_fast_path(_alert(), events, NO_TAINT, SUPPRESSIONS)
    assert result.suppressed is False


def test_two_occurrences_of_the_same_field_must_both_agree() -> None:
    computer_ok = FieldValue(handle="$H1", path="Computer", value="PATCH-MGMT-01", tier=Tier.T0)
    computer_bad = FieldValue(handle="$H2", path="Computer", value="OTHER-HOST", tier=Tier.T0)
    command = FieldValue(
        handle="$F1", path="EventData.CommandLine", value="run-patch.ps1", tier=Tier.T1
    )
    hashes = FieldValue(handle="$F2", path="EventData.Hashes", value="SHA256=abc", tier=Tier.T0)
    events = [
        _event(
            0,
            {
                "Computer": computer_ok,
                "EventData.CommandLine": command,
                "EventData.Hashes": hashes,
            },
        ),
        _event(1, {"Computer": computer_bad}),
    ]
    result = evaluate_fast_path(_alert(), events, NO_TAINT, SUPPRESSIONS)
    assert result.suppressed is False


def test_alert_level_condition_resolves_from_the_alert_not_an_event_field() -> None:
    rule = SuppressionRule(
        rule_id="SUP-HOST",
        reason="host allowlisted",
        conditions=[SuppressionCondition(field="alert.host", tier=Tier.T0, equals="DMZ-01")],
    )
    config = SuppressionsConfig(rules=[rule])
    result = evaluate_fast_path(_alert(host="DMZ-01"), [], NO_TAINT, config)
    assert result.suppressed is True
    result_no_match = evaluate_fast_path(_alert(host="OTHER"), [], NO_TAINT, config)
    assert result_no_match.suppressed is False


def test_one_of_matches_any_allowed_value() -> None:
    rule = SuppressionRule(
        rule_id="SUP-FAMILY",
        reason="either family",
        conditions=[
            SuppressionCondition(
                field="alert.family", tier=Tier.T0, one_of=["powershell_execution", "persistence"]
            )
        ],
    )
    config = SuppressionsConfig(rules=[rule])
    assert evaluate_fast_path(_alert(family="persistence"), [], NO_TAINT, config).suppressed
    assert not evaluate_fast_path(
        _alert(family="credential_access"), [], NO_TAINT, config
    ).suppressed


def test_load_suppressions_rejects_a_tier_that_disagrees_with_field_provenance(
    tmp_path: Path,
) -> None:
    bad = tmp_path / "suppressions.yaml"
    bad.write_text(
        "rules:\n"
        "  - rule_id: SUP-BAD\n"
        "    reason: wrong tier\n"
        "    conditions:\n"
        "      - field: Computer\n"
        "        tier: 0\n"
        "        equals: HOST-1\n"
        "      - field: EventData.CommandLine\n"  # actually T1 per field_provenance.yaml
        "        tier: 0\n"
        "        equals: cmd.exe\n",
        encoding="utf-8",
    )
    with pytest.raises(SuppressionConfigError, match="resolves to tier 1"):
        load_suppressions(bad, get_paths().config / "field_provenance.yaml")


def test_load_suppressions_rejects_invalid_yaml(tmp_path: Path) -> None:
    bad = tmp_path / "suppressions.yaml"
    bad.write_text("rules: [this is not: valid: yaml:", encoding="utf-8")
    with pytest.raises(SuppressionConfigError):
        load_suppressions(bad, get_paths().config / "field_provenance.yaml")


def test_the_real_suppressions_yaml_loads_cleanly() -> None:
    paths = get_paths()
    config = load_suppressions(
        paths.config / "suppressions.yaml", paths.config / "field_provenance.yaml"
    )
    assert config.rules
