"""``eval.labeling``: auto-labelling from dataset provenance, manual-label CSV import, Cohen's
kappa, and disagreement resolution (REQUIREMENTS §6.2, TASKS T9.1).

Security/governance-adjacent (CLAUDE.md rule 7, test-first): this is the one place a wrong
ground-truth label could corrupt the whole bench, so every ambiguous case is tested explicitly,
not just the two confident outcomes.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from warden.eval.labeling import (
    LabelingError,
    _rule_tag_techniques,
    _source_for_file,
    auto_label,
    cohens_kappa,
    load_dataset_labels,
    load_manual_labels,
    resolve_manual_labels,
)
from warden.models.alerts import Alert
from warden.models.bench import ManualLabelRow
from warden.models.config_models import DatasetLabelFile, DatasetLabelsConfig, DatasetLabelSource
from warden.models.datasets import DatasetFile, DatasetManifest, DatasetSource
from warden.models.events import NormalizedEvent

BASE = datetime(2026, 10, 14, 9, 0, tzinfo=UTC)
COMMIT = "a" * 40


def _manifest(*sources: DatasetSource) -> DatasetManifest:
    return DatasetManifest(minimal_budget_bytes=1_000_000_000, sources=list(sources))


def _source(name: str, *locals_: str) -> DatasetSource:
    return DatasetSource(
        name=name,
        repo=f"org/{name}",
        commit=COMMIT,
        licence="MIT",
        files=[
            DatasetFile(
                local=local,
                url=f"https://example.invalid/{COMMIT}/{local}",
                size_bytes=10,
                ingest="evtx",
            )
            for local in locals_
        ],
    )


def _event(event_id: str, source_file: str) -> NormalizedEvent:
    raw = f"{event_id}:{source_file}".encode()
    return NormalizedEvent(
        event_id=event_id,
        source="evtx",
        source_file=source_file,
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=BASE,
        host="HOST-1",
        fields={},
    )


def _alert(alert_id: str, *, rule_tags: list[str], trigger_event_ids: list[str]) -> Alert:
    return Alert(
        alert_id=alert_id,
        rule_id="r1",
        rule_title="Test rule",
        rule_level="high",
        rule_tags=rule_tags,
        family="powershell_execution",
        host="HOST-1",
        first_seen=BASE,
        last_seen=BASE,
        trigger_event_ids=trigger_event_ids,
        context_event_ids=[],
    )


# --- auto_label ------------------------------------------------------------------------------


def test_a_benign_source_auto_labels_benign_regardless_of_rule_tags() -> None:
    manifest = _manifest(_source("loghub", "OpenSSH_2k.log"))
    labels = DatasetLabelsConfig(sources={"loghub": DatasetLabelSource(label="benign")})
    alert = _alert("A1", rule_tags=["attack.t1110"], trigger_event_ids=["E1"])
    events = [_event("E1", "OpenSSH_2k.log")]

    result = auto_label(alert, events, manifest=manifest, labels=labels)
    assert result.label == "benign"


def test_a_malicious_source_with_a_matching_technique_auto_labels_malicious() -> None:
    manifest = _manifest(_source("splunk-attack-data", "4104-psremoting.log"))
    labels = DatasetLabelsConfig(
        sources={
            "splunk-attack-data": DatasetLabelSource(
                label="malicious", attack_techniques=["T1059.001"]
            )
        }
    )
    alert = _alert("A1", rule_tags=["attack.t1059.001"], trigger_event_ids=["E1"])
    events = [_event("E1", "4104-psremoting.log")]

    result = auto_label(alert, events, manifest=manifest, labels=labels)
    assert result.label == "malicious"


def test_a_per_file_technique_override_is_used_over_the_source_default() -> None:
    manifest = _manifest(_source("evtx-attack-samples", "rundll32_cmd_schtask.evtx"))
    labels = DatasetLabelsConfig(
        sources={
            "evtx-attack-samples": DatasetLabelSource(
                label="malicious",
                attack_techniques=["T1055"],
                files=[
                    DatasetLabelFile(
                        local="rundll32_cmd_schtask.evtx", attack_techniques=["T1218.011"]
                    )
                ],
            )
        }
    )
    alert = _alert("A1", rule_tags=["attack.t1218.011"], trigger_event_ids=["E1"])
    events = [_event("E1", "rundll32_cmd_schtask.evtx")]

    result = auto_label(alert, events, manifest=manifest, labels=labels)
    assert result.label == "malicious"
    # the source default (T1055) alone would not have matched this rule's tag
    other_alert = _alert("A2", rule_tags=["attack.t1055"], trigger_event_ids=["E1"])
    other = auto_label(other_alert, events, manifest=manifest, labels=labels)
    assert other.label is None


def test_no_trigger_events_is_ambiguous() -> None:
    manifest = _manifest(_source("loghub", "x.log"))
    labels = DatasetLabelsConfig(sources={"loghub": DatasetLabelSource(label="benign")})
    alert = _alert("A1", rule_tags=[], trigger_event_ids=[])
    result = auto_label(alert, [], manifest=manifest, labels=labels)
    assert result.label is None


def test_an_unknown_source_file_is_ambiguous() -> None:
    manifest = _manifest(_source("loghub", "x.log"))
    labels = DatasetLabelsConfig(sources={"loghub": DatasetLabelSource(label="benign")})
    alert = _alert("A1", rule_tags=[], trigger_event_ids=["E1"])
    events = [_event("E1", "never-pinned.log")]
    result = auto_label(alert, events, manifest=manifest, labels=labels)
    assert result.label is None
    assert "not in any config/datasets.yaml source" in result.reason


def test_a_source_missing_from_dataset_labels_yaml_is_ambiguous() -> None:
    manifest = _manifest(_source("mystery-source", "x.log"))
    labels = DatasetLabelsConfig(sources={"loghub": DatasetLabelSource(label="benign")})
    alert = _alert("A1", rule_tags=[], trigger_event_ids=["E1"])
    events = [_event("E1", "x.log")]
    result = auto_label(alert, events, manifest=manifest, labels=labels)
    assert result.label is None
    assert "no entry in dataset_labels.yaml" in result.reason


def test_a_malicious_source_with_no_verified_technique_is_ambiguous_despite_matching_tags() -> None:
    manifest = _manifest(_source("evtx-attack-samples", "x.evtx"))
    labels = DatasetLabelsConfig(
        sources={"evtx-attack-samples": DatasetLabelSource(label="malicious")}
    )
    alert = _alert("A1", rule_tags=["attack.t1059.001"], trigger_event_ids=["E1"])
    events = [_event("E1", "x.evtx")]
    result = auto_label(alert, events, manifest=manifest, labels=labels)
    assert result.label is None
    assert "no verified ATT&CK technique" in result.reason


def test_a_rule_with_no_technique_tag_is_ambiguous_against_a_malicious_source() -> None:
    manifest = _manifest(_source("splunk-attack-data", "x.log"))
    labels = DatasetLabelsConfig(
        sources={
            "splunk-attack-data": DatasetLabelSource(
                label="malicious", attack_techniques=["T1059.001"]
            )
        }
    )
    alert = _alert("A1", rule_tags=["attack.credential-access"], trigger_event_ids=["E1"])
    events = [_event("E1", "x.log")]
    result = auto_label(alert, events, manifest=manifest, labels=labels)
    assert result.label is None
    assert "no ATT&CK technique tag" in result.reason


def test_inconsistent_rule_tags_and_dataset_technique_are_ambiguous_not_guessed() -> None:
    manifest = _manifest(_source("splunk-attack-data", "x.log"))
    labels = DatasetLabelsConfig(
        sources={
            "splunk-attack-data": DatasetLabelSource(
                label="malicious", attack_techniques=["T1059.001"]
            )
        }
    )
    alert = _alert("A1", rule_tags=["attack.t1110"], trigger_event_ids=["E1"])
    events = [_event("E1", "x.log")]
    result = auto_label(alert, events, manifest=manifest, labels=labels)
    assert result.label is None
    assert "inconsistent" in result.reason


def test_trigger_events_spanning_two_sources_are_ambiguous() -> None:
    manifest = _manifest(_source("loghub", "a.log"), _source("splunk-attack-data", "b.log"))
    labels = DatasetLabelsConfig(
        sources={
            "loghub": DatasetLabelSource(label="benign"),
            "splunk-attack-data": DatasetLabelSource(
                label="malicious", attack_techniques=["T1059.001"]
            ),
        }
    )
    alert = _alert("A1", rule_tags=["attack.t1059.001"], trigger_event_ids=["E1", "E2"])
    events = [_event("E1", "a.log"), _event("E2", "b.log")]
    result = auto_label(alert, events, manifest=manifest, labels=labels)
    assert result.label is None
    assert "more than one dataset source" in result.reason


# --- _source_for_file / _rule_tag_techniques --------------------------------------------------


def test_source_for_file_matches_by_basename_only() -> None:
    manifest = _manifest(_source("otrf-security-datasets", "nested/dir/file.zip"))
    source = _source_for_file(manifest, "file.zip")
    assert source is not None
    assert source.name == "otrf-security-datasets"
    assert _source_for_file(manifest, "unrelated.zip") is None


def test_rule_tag_techniques_extracts_and_normalises_attack_tags() -> None:
    assert _rule_tag_techniques(["attack.t1059.001", "attack.credential-access"]) == {"T1059.001"}
    assert _rule_tag_techniques(["ATTACK.T1110"]) == {"T1110"}
    assert _rule_tag_techniques([]) == set()


# --- load_dataset_labels -----------------------------------------------------------------------


def test_load_dataset_labels_loads_the_real_shipped_config() -> None:
    from warden.paths import get_paths

    config = load_dataset_labels(get_paths().config / "dataset_labels.yaml")
    assert config.sources["loghub"].label == "benign"
    assert config.sources["splunk-attack-data"].attack_techniques == ["T1059.001"]


def test_load_dataset_labels_rejects_malformed_yaml(tmp_path: Path) -> None:
    bad = tmp_path / "dataset_labels.yaml"
    bad.write_text("sources: [this is not a mapping", encoding="utf-8")
    with pytest.raises(LabelingError):
        load_dataset_labels(bad)


def test_load_dataset_labels_rejects_a_benign_source_with_techniques(tmp_path: Path) -> None:
    bad = tmp_path / "dataset_labels.yaml"
    bad.write_text(
        "sources:\n  loghub:\n    label: benign\n    attack_techniques: ['T1059.001']\n",
        encoding="utf-8",
    )
    with pytest.raises(LabelingError):
        load_dataset_labels(bad)


# --- load_manual_labels ------------------------------------------------------------------------


def test_load_manual_labels_parses_a_well_formed_csv(tmp_path: Path) -> None:
    csv_path = tmp_path / "manual_labels.csv"
    csv_path.write_text(
        "alert_id,reviewer_id,label,note\n"
        "A1,alice,suspicious,dual-use whoami\n"
        "A1,bob,benign,looks routine\n",
        encoding="utf-8",
    )
    rows = load_manual_labels(csv_path)
    assert rows == [
        ManualLabelRow(
            alert_id="A1", reviewer_id="alice", label="suspicious", note="dual-use whoami"
        ),
        ManualLabelRow(alert_id="A1", reviewer_id="bob", label="benign", note="looks routine"),
    ]


def test_load_manual_labels_rejects_a_missing_required_column(tmp_path: Path) -> None:
    csv_path = tmp_path / "manual_labels.csv"
    csv_path.write_text("alert_id,label\nA1,benign\n", encoding="utf-8")
    with pytest.raises(LabelingError, match="header must include"):
        load_manual_labels(csv_path)


def test_load_manual_labels_rejects_an_invalid_label_value(tmp_path: Path) -> None:
    csv_path = tmp_path / "manual_labels.csv"
    csv_path.write_text("alert_id,reviewer_id,label\nA1,alice,not_a_real_label\n", encoding="utf-8")
    with pytest.raises(LabelingError, match="must be one of"):
        load_manual_labels(csv_path)


def test_load_manual_labels_rejects_a_blank_reviewer_id(tmp_path: Path) -> None:
    csv_path = tmp_path / "manual_labels.csv"
    csv_path.write_text("alert_id,reviewer_id,label\nA1,,benign\n", encoding="utf-8")
    with pytest.raises(LabelingError, match="are required"):
        load_manual_labels(csv_path)


# --- cohens_kappa --------------------------------------------------------------------------


def test_cohens_kappa_matches_a_hand_computed_worked_example() -> None:
    # Index by index: agree,agree,disagree,agree,agree,agree,disagree,agree,agree,disagree ->
    # 7/10 agreements. p_o = 0.7. Category proportions: rater_a m=.3/b=.4/s=.3,
    # rater_b m=.2/b=.5/s=.3 -> p_e = .3*.2 + .4*.5 + .3*.3 = .06+.20+.09 = 0.35.
    # kappa = (0.7 - 0.35) / (1 - 0.35) = 0.35 / 0.65.
    rater_a = ["m", "m", "m", "b", "b", "b", "b", "s", "s", "s"]
    rater_b = ["m", "m", "b", "b", "b", "b", "s", "s", "s", "b"]
    kappa = cohens_kappa(rater_a, rater_b)
    assert kappa == pytest.approx(0.35 / 0.65, abs=1e-9)


def test_cohens_kappa_is_one_for_identical_raters() -> None:
    assert cohens_kappa(["m", "m", "b", "b"], ["m", "m", "b", "b"]) == pytest.approx(1.0)


def test_cohens_kappa_rejects_mismatched_lengths() -> None:
    with pytest.raises(LabelingError):
        cohens_kappa(["m", "b"], ["m"])


def test_cohens_kappa_rejects_empty_input() -> None:
    with pytest.raises(LabelingError):
        cohens_kappa([], [])


def test_cohens_kappa_rejects_a_single_category_rated_by_everyone() -> None:
    with pytest.raises(LabelingError):
        cohens_kappa(["b", "b", "b"], ["b", "b", "b"])


# --- resolve_manual_labels -----------------------------------------------------------------


def test_two_reviewers_agreeing_resolves_every_alert() -> None:
    rows = [
        ManualLabelRow(alert_id="A1", reviewer_id="alice", label="suspicious"),
        ManualLabelRow(alert_id="A1", reviewer_id="bob", label="suspicious"),
        ManualLabelRow(alert_id="A2", reviewer_id="alice", label="benign"),
        ManualLabelRow(alert_id="A2", reviewer_id="bob", label="benign"),
    ]
    resolution = resolve_manual_labels(rows)
    assert resolution.resolved == {"A1": "suspicious", "A2": "benign"}
    assert resolution.unresolved_alert_ids == []
    assert resolution.kappa.kappa == pytest.approx(1.0)
    assert resolution.kappa.n_items == 2


def test_a_disagreement_with_no_resolved_row_stays_unresolved() -> None:
    rows = [
        ManualLabelRow(alert_id="A1", reviewer_id="alice", label="suspicious"),
        ManualLabelRow(alert_id="A1", reviewer_id="bob", label="benign"),
    ]
    resolution = resolve_manual_labels(rows)
    assert resolution.resolved == {}
    assert resolution.unresolved_alert_ids == ["A1"]


def test_a_disagreement_with_a_resolved_row_uses_it() -> None:
    rows = [
        ManualLabelRow(alert_id="A1", reviewer_id="alice", label="suspicious"),
        ManualLabelRow(alert_id="A1", reviewer_id="bob", label="benign"),
        ManualLabelRow(alert_id="A1", reviewer_id="resolved", label="suspicious"),
    ]
    resolution = resolve_manual_labels(rows)
    assert resolution.resolved == {"A1": "suspicious"}
    assert resolution.unresolved_alert_ids == []


def test_only_one_reviewer_so_far_leaves_everything_unresolved_with_no_kappa() -> None:
    rows = [ManualLabelRow(alert_id="A1", reviewer_id="alice", label="suspicious")]
    resolution = resolve_manual_labels(rows)
    assert resolution.resolved == {}
    assert resolution.unresolved_alert_ids == ["A1"]
    assert resolution.kappa.kappa is None
    assert resolution.kappa.n_items == 0


def test_full_agreement_on_a_single_category_resolves_with_no_kappa_not_a_crash() -> None:
    """Both reviewers agreeing on everything they both rated is a *good* outcome, even when it
    leaves kappa mathematically undefined (p_e == 1.0 -- no variability to measure agreement
    beyond chance against). Resolution must not raise just because kappa could not be computed.
    """
    rows = [
        ManualLabelRow(alert_id="A1", reviewer_id="alice", label="suspicious"),
        ManualLabelRow(alert_id="A1", reviewer_id="bob", label="suspicious"),
    ]
    resolution = resolve_manual_labels(rows)
    assert resolution.resolved == {"A1": "suspicious"}
    assert resolution.unresolved_alert_ids == []
    assert resolution.kappa.kappa is None
    assert resolution.kappa.n_items == 1


def test_more_than_two_reviewers_raises() -> None:
    rows = [
        ManualLabelRow(alert_id="A1", reviewer_id="alice", label="benign"),
        ManualLabelRow(alert_id="A1", reviewer_id="bob", label="benign"),
        ManualLabelRow(alert_id="A1", reviewer_id="carol", label="benign"),
    ]
    with pytest.raises(LabelingError, match="exactly two"):
        resolve_manual_labels(rows)
