"""Rule risk score (ARCHITECTURE §17.4, FR-RSK-01)."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from warden.detection.risk_score import (
    RiskConfigError,
    load_weights,
    neighbours_of,
    score_alert,
)
from warden.models.alerts import Alert
from warden.models.risk import RiskWeights, RuleRisk
from warden.paths import get_paths

T0 = datetime(2024, 1, 1, 12, 0, tzinfo=UTC)
WINDOW = timedelta(minutes=30)


def make(
    alert_id: str = "a1",
    *,
    rule_id: str = "r1",
    level: str = "medium",
    tags: list[str] | None = None,
    host: str = "h1",
    at: float = 0,
    lasts: float = 0,
) -> Alert:
    first = T0 + timedelta(minutes=at)
    return Alert(
        alert_id=alert_id,
        rule_id=rule_id,
        rule_title="title",
        rule_level=level,
        rule_tags=["attack.execution", "attack.t1059.001"] if tags is None else tags,
        family="powershell_execution",
        host=host,
        first_seen=first,
        last_seen=first + timedelta(minutes=lasts),
        trigger_event_ids=[],
        context_event_ids=[],
    )


@pytest.fixture(scope="module")
def weights() -> RiskWeights:
    return load_weights(get_paths().config / "risk_score.yaml")


def two_others() -> list[Alert]:
    return [
        make("a2", rule_id="r2", at=10),
        make("a3", rule_id="r3", at=-10),
    ]


def test_repository_config_holds_contract_defaults(weights: RiskWeights) -> None:
    assert weights.level_weights == {
        "informational": 0.05,
        "low": 0.20,
        "medium": 0.45,
        "high": 0.75,
        "critical": 0.95,
    }
    assert (weights.rule_bonus, weights.tactic_bonus) == (0.10, 0.10)
    assert weights.window_minutes == 30
    assert weights.decision_threshold == 0.2  # tuned on dev, see the YAML


def test_lone_medium_alert(weights: RiskWeights) -> None:
    alert = make()
    assert score_alert(alert, [], weights) == RuleRisk(
        alert_id="a1",
        score=0.45,
        level_weight=0.45,
        distinct_rules=1,
        distinct_tactics=1,
        repeats=1,
    )


def test_two_other_rules_then_one_more_tactic(weights: RiskWeights) -> None:
    alert = make()
    assert score_alert(alert, two_others(), weights).score == 0.65

    more = [*two_others(), make("a4", rule_id="r3", tags=["attack.persistence"], at=5)]
    risk = score_alert(alert, more, weights)
    assert (risk.score, risk.distinct_rules, risk.distinct_tactics) == (0.75, 3, 2)


def test_bonuses_are_capped(weights: RiskWeights) -> None:
    tactics = ["execution", "persistence", "discovery", "impact", "collection"]
    others = [
        make(f"a{i}", rule_id=f"r{i}", tags=[f"attack.{name}"])
        for i, name in enumerate(tactics, start=2)
    ]
    # 0.45 + 0.10 * 3 + 0.10 * 2
    assert score_alert(make(), others, weights).score == 0.95


def test_score_never_exceeds_one(weights: RiskWeights) -> None:
    others = [
        make(f"a{i}", rule_id=f"r{i}", tags=["attack.impact", "attack.discovery"])
        for i in range(2, 20)
    ]
    assert score_alert(make(level="critical"), others, weights).score == 1.0


def test_neighbours_outside_window_or_on_other_host_do_not_count(weights: RiskWeights) -> None:
    others = [
        make("late", rule_id="r2", at=31, tags=["attack.impact"]),
        make("early", rule_id="r3", at=-31, tags=["attack.discovery"]),
        make("other", rule_id="r4", host="h2", tags=["attack.collection"]),
    ]
    assert neighbours_of(make(), others, window=WINDOW) == []
    assert score_alert(make(), others, weights) == score_alert(make(), [], weights)


def test_window_edge_is_inclusive_and_measured_between_spans() -> None:
    after = make("after", at=30)
    before = make("before", at=-30)
    assert neighbours_of(make(), [after, before], window=WINDOW) == [after, before]
    # A long alert that ended 20 minutes before this one began is near it.
    long = make("long", at=-120, lasts=100)
    assert neighbours_of(make(), [long], window=WINDOW) == [long]


def test_alert_itself_and_duplicates_are_not_neighbours(weights: RiskWeights) -> None:
    alert = make()
    other = make("a2")
    assert neighbours_of(alert, [alert, other, other], window=WINDOW) == [other]
    assert score_alert(alert, [alert, other, other], weights).repeats == 2


def test_same_rule_counts_as_repeat_not_as_bonus(weights: RiskWeights) -> None:
    risk = score_alert(make(), [make("a2"), make("a3", rule_id="r2")], weights)
    assert (risk.repeats, risk.distinct_rules, risk.score) == (2, 2, 0.55)


@pytest.mark.parametrize(
    "tags",
    [
        [],
        ["attack.t1059", "attack.t1059.001", "attack.s0002", "attack.g0010"],
        ["cve.2021-44228", "execution", "attack.", "attack.not-a-tactic"],
    ],
)
def test_non_tactic_tags_give_no_bonus(weights: RiskWeights, tags: list[str]) -> None:
    risk = score_alert(make(tags=tags), [make("a2", tags=["attack.impact"])], weights)
    assert (risk.distinct_tactics, risk.score) == (1, 0.45)
    assert score_alert(make(tags=tags), [], weights).distinct_tactics == 0
    assert score_alert(make(tags=tags), [], weights).score == 0.45


def test_tactic_spelling_variants_are_one_tactic(weights: RiskWeights) -> None:
    alert = make(tags=["attack.credential_access"])
    other = make("a2", tags=["Attack.Credential-Access"])
    assert score_alert(alert, [other], weights).distinct_tactics == 1


def test_hostile_text_is_handled_quickly(weights: RiskWeights) -> None:
    blob = "attack." + "a_-." * 15_000
    hostile = make(rule_id=blob, host=blob, tags=[blob, "attack.t" + "1" * 60_000, "\x00\ud7ff"])
    other = make("a2", host=blob, tags=[blob] * 1_000)
    started = time.perf_counter()
    risk = score_alert(hostile, [other], weights)
    assert time.perf_counter() - started < 1.0
    assert (risk.distinct_tactics, risk.distinct_rules) == (0, 2)


def raw_config() -> dict[str, Any]:
    text = (get_paths().config / "risk_score.yaml").read_text(encoding="utf-8")
    data: dict[str, Any] = yaml.safe_load(text)
    return data


@pytest.mark.parametrize(
    "change",
    [
        {"unknown_key": 1},
        {"level_weights": {"medium": 0.45}},
        {"rule_bonus": -0.1},
        {"tactic_bonus": 2},
        {"window_minutes": 0},
        {"decision_threshold": 1.5},
        {"decision_threshold": float("nan")},
    ],
)
def test_invalid_config_is_refused(tmp_path: Path, change: dict[str, Any]) -> None:
    path = tmp_path / "risk_score.yaml"
    path.write_text(yaml.safe_dump(raw_config() | change), encoding="utf-8")
    with pytest.raises(RiskConfigError):
        load_weights(path)


@pytest.mark.parametrize("text", ["", "- a list", "key: [unclosed"])
def test_malformed_config_is_refused(tmp_path: Path, text: str) -> None:
    path = tmp_path / "risk_score.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(RiskConfigError):
        load_weights(path)


def test_missing_config_is_refused(tmp_path: Path) -> None:
    with pytest.raises(RiskConfigError):
        load_weights(tmp_path / "absent.yaml")
