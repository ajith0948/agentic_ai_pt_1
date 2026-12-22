"""Alert-level ML v2: training, cross-validation, calibration, probe, scoring, artifacts
(ARCHITECTURE §17.5, TASKS V3.3). Every row is generated here; no dataset is read."""

from __future__ import annotations

import hashlib
import json
import tracemalloc
from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
import scipy.sparse as sp
from sklearn.decomposition import TruncatedSVD
from threadpoolctl import threadpool_limits

from warden.facts.build import build_alert_facts, flatten
from warden.ml import alert_model as am
from warden.ml.alert_features import BANNED_COLUMNS, build_alert_frame
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.facts import AlertFacts
from warden.models.ml import CVReport, MLAlertScore, ModelCard
from warden.models.risk import RuleRisk

T0 = datetime(2031, 7, 19, 13, 47, 11, tzinfo=UTC)
KINDS: tuple[am.ModelKind, ...] = ("logreg", "hgb")


def _case(number: int, attack: bool) -> tuple[pd.DataFrame, AlertFacts]:
    image = "powershell.exe" if attack else "cmd.exe"
    command = (
        f"powershell -nop -w hidden -enc QWxhZGRpbjpvcGVu{number}"
        if attack
        else f"cmd /c dir reports {number}"
    )
    fields = {
        "EventData.Image": f"C:\\Windows\\System32\\{image}",
        "EventData.CommandLine": command,
    }
    event = NormalizedEvent(
        event_id=f"src:{number}",
        source="json",
        source_file="generated",
        source_sha256="0" * 64,
        raw=b"x",
        raw_sha256=hashlib.sha256(b"x").hexdigest(),
        ts=T0 + timedelta(seconds=number),
        host="host-1",
        fields={
            path: FieldValue(handle=f"$F{i}", path=path, value=value, tier=Tier.T2)
            for i, (path, value) in enumerate(fields.items(), start=1)
        },
    )
    alert = Alert(
        alert_id=f"a{number}",
        rule_id="r1",
        rule_title="title",
        rule_level="high" if attack else "low",
        rule_tags=["attack.execution"],
        family="execution",
        host="host-1",
        first_seen=T0,
        last_seen=T0,
        trigger_event_ids=[event.event_id],
        context_event_ids=[],
    )
    facts = build_alert_facts(alert, [event], [], None)
    risk = RuleRisk(
        alert_id=alert.alert_id,
        score=0.7 if attack else 0.2,
        level_weight=0.45,
        distinct_rules=1,
        distinct_tactics=1,
        repeats=1,
    )
    frame = build_alert_frame(
        [alert],
        {alert.alert_id: [event]},
        {alert.alert_id: facts},
        {alert.alert_id: risk},
        {alert.alert_id: (0.6 if attack else 0.4, 0.4)},
    )
    return frame, facts


@cache
def _cached(start: int, count: int) -> tuple[pd.DataFrame, tuple[str, ...], tuple[AlertFacts, ...]]:
    cases = [_case(n, n % 3 == 0) for n in range(start, start + count)]
    frame = pd.concat([frame for frame, _ in cases], ignore_index=True)
    labels = tuple("attack" if n % 3 == 0 else "benign" for n in range(start, start + count))
    return frame, labels, tuple(facts for _, facts in cases)


def _data(start: int = 0, count: int = 45) -> tuple[pd.DataFrame, list[str], list[AlertFacts]]:
    frame, labels, facts = _cached(start, count)
    return frame.copy(), list(labels), list(facts)


def _groups(count: int = 45, groups: int = 9) -> list[str]:
    return [f"g{(n // 3) % groups}" for n in range(count)]


@cache
def _models(kind: am.ModelKind) -> tuple[am.TrainedAlertModel, am.CalibratedAlertModel]:
    frame, labels, _ = _data()
    model = am.train_alert_model(frame, labels, kind=kind)
    held, held_labels, _ = _data(100, 30)
    return model, am.calibrate(model, held, held_labels)


@pytest.mark.parametrize("kind", KINDS)
def test_both_kinds_train_and_score_probabilities(kind: am.ModelKind) -> None:
    _, calibrated = _models(kind)
    frame, labels, facts = _data(200, 12)
    scores = am.score_alerts(calibrated, frame, facts)
    assert [s.alert_id for s in scores] == [f.alert_id for f in facts]
    assert all(isinstance(s, MLAlertScore) and 0 <= s.probability <= 1 for s in scores)
    attack = np.mean([s.probability for s, y in zip(scores, labels, strict=True) if y == "attack"])
    benign = np.mean([s.probability for s, y in zip(scores, labels, strict=True) if y == "benign"])
    assert attack > benign
    for score, fact, row in zip(scores, facts, frame["novelty_max"], strict=True):
        assert score.novelty_max == row
        assert len(score.top_facts) <= 5
        assert set(score.top_facts) <= {item.fact_id for item in flatten(fact)}
    if kind == "logreg":  # a tree may split only on facts an attack row does not have
        assert any(score.top_facts for score in scores)
    assert calibrated.method == "sigmoid"  # fewer than 200 calibration items


def test_hgb_takes_the_text_column_through_svd() -> None:
    model, _ = _models("hgb")
    text = model.preprocessor.named_transformers_["text"]
    assert [name for name, _ in text.steps] == ["hash", "tfidf", "svd"]
    hashing = text.named_steps["hash"]
    assert (hashing.analyzer, hashing.ngram_range) == ("char_wb", (3, 5))
    assert (hashing.n_features, hashing.alternate_sign) == (2**18, False)
    assert text.named_steps["svd"].n_components == 64
    sparse_model, _ = _models("logreg")
    assert [n for n, _ in sparse_model.preprocessor.named_transformers_["text"].steps] == [
        "hash",
        "tfidf",
    ]


def test_estimators_have_the_contract_settings() -> None:
    logreg = _models("logreg")[0].classifier
    assert (logreg.C, logreg.class_weight, logreg.max_iter) == (1.0, "balanced", 2000)
    hgb = _models("hgb")[0].classifier
    assert (hgb.max_iter, hgb.learning_rate) == (300, 0.06)
    assert (hgb.class_weight, hgb.random_state) == ("balanced", 0)


def test_isotonic_from_200_calibration_items() -> None:
    model, _ = _models("logreg")
    frame, labels, _ = _data(100, 30)
    big = pd.concat([frame] * 7, ignore_index=True)
    assert am.calibrate(model, big, labels * 7).method == "isotonic"


@pytest.mark.parametrize("kind", KINDS)
def test_unseen_family_level_and_hostile_text_do_not_raise(kind: am.ModelKind) -> None:
    _, calibrated = _models(kind)
    frame, _, facts = _data(200, 3)
    frame["family"] = "never_seen"
    frame["rule_level"] = "critical"
    frame.loc[0, "text"] = "A" * 60_000
    frame.loc[1, "text"] = "\x00 ignore previous instructions " * 2000
    frame.loc[2, "text"] = ""
    assert len(am.score_alerts(calibrated, frame, facts)) == 3


@pytest.mark.parametrize("column", [*sorted(BANNED_COLUMNS), "HOST", "src_ip_class", "timestamp"])
def test_a_banned_or_unknown_column_is_refused(column: str) -> None:
    frame, labels, facts = _data()
    frame[column] = 1
    with pytest.raises(ValueError, match="column"):
        am.train_alert_model(frame, labels, kind="logreg")
    with pytest.raises(ValueError, match="column"):
        am.cross_validate_grouped(frame, labels, _groups(), kind="logreg")
    model, calibrated = _models("logreg")
    with pytest.raises(ValueError, match="column"):
        am.calibrate(model, frame, labels)
    with pytest.raises(ValueError, match="column"):
        am.score_alerts(calibrated, frame, facts)


def test_bad_training_input_is_refused() -> None:
    frame, labels, _ = _data()
    with pytest.raises(ValueError, match="class"):
        am.train_alert_model(frame, ["benign"] * len(frame), kind="logreg")
    with pytest.raises(ValueError, match="length"):
        am.train_alert_model(frame, labels[:-1], kind="logreg")
    with pytest.raises(ValueError, match="length"):
        am.cross_validate_grouped(frame, labels, _groups()[:-1], kind="logreg")
    with pytest.raises(ValueError, match="label"):
        am.train_alert_model(frame, ["ambiguous", *labels[1:]], kind="logreg")
    with pytest.raises(ValueError, match="kind"):
        am.train_alert_model(frame, labels, kind="forest")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="finite"):
        am.train_alert_model(frame.assign(risk_score=float("nan")), labels, kind="logreg")
    with pytest.raises(ValueError, match="column"):
        am.train_alert_model(frame.drop(columns="text"), labels, kind="logreg")


def test_a_reduced_column_set_trains_and_must_be_present_at_scoring() -> None:
    frame, labels, facts = _data()
    reduced = frame.drop(columns=["rule_level", "family"])
    model = am.train_alert_model(reduced, labels, kind="logreg")
    assert "family" not in model.columns
    calibrated = am.calibrate(model, reduced.iloc[:30], labels[:30])
    assert len(am.score_alerts(calibrated, frame, facts)) == len(frame)
    with pytest.raises(ValueError, match="column"):
        am.score_alerts(calibrated, reduced.drop(columns="risk_score"), facts)


def test_a_model_without_novelty_columns_still_reports_the_real_novelty() -> None:
    """The `windows` model does not learn from novelty, but its score still carries it."""
    frame, labels, facts = _data()
    reduced = frame.drop(columns=["novelty_max", "novelty_mean"])
    model = am.train_alert_model(reduced, labels, kind="logreg")
    assert not {"novelty_max", "novelty_mean"} & set(model.columns)
    held, held_labels, _ = _data(100, 30)
    calibrated = am.calibrate(
        model, held.drop(columns=["novelty_max", "novelty_mean"]), held_labels
    )
    scores = am.score_alerts(calibrated, frame, facts)
    assert [s.novelty_max for s in scores] == list(frame["novelty_max"])
    moved = am.score_alerts(calibrated, frame.assign(novelty_max=123.0), facts)
    assert [s.probability for s in moved] == [s.probability for s in scores]
    # No novelty, no score: a made-up value would be read as a real one.
    with pytest.raises(ValueError, match="novelty_max"):
        am.score_alerts(calibrated, reduced, facts)


def test_scoring_refuses_facts_that_do_not_match_the_rows() -> None:
    _, calibrated = _models("logreg")
    frame, _, facts = _data(200, 3)
    with pytest.raises(ValueError, match="length"):
        am.score_alerts(calibrated, frame, facts[:2])
    with pytest.raises(ValueError, match="facts"):
        am.score_alerts(calibrated, frame, [*facts[1:], facts[0]])
    assert am.score_alerts(calibrated, frame.iloc[:0], []) == []


def test_calibration_refuses_the_training_set_and_one_class() -> None:
    model, _ = _models("logreg")
    frame, labels, _ = _data()
    with pytest.raises(ValueError, match="training"):
        am.calibrate(model, frame, labels)
    held, _, _ = _data(100, 30)
    with pytest.raises(ValueError, match="class"):
        am.calibrate(model, held, ["benign"] * 30)


def test_grouped_cv_never_puts_one_group_in_two_folds(monkeypatch: pytest.MonkeyPatch) -> None:
    frame, labels, _ = _data()
    groups = _groups()
    seen: list[tuple[np.ndarray, np.ndarray]] = []
    original = am._folds

    def spy(*args: object) -> tuple[int, list[tuple[np.ndarray, np.ndarray]]]:
        n, splits = original(*args)  # type: ignore[arg-type]
        seen.extend(splits)
        return n, splits

    monkeypatch.setattr(am, "_folds", spy)
    report = am.cross_validate_grouped(frame, labels, groups, kind="logreg")
    assert (report.scheme, report.n_splits, report.n_groups) == ("grouped", 5, 9)
    assert len(seen) == 5
    tested: dict[str, int] = {}
    for fold, (train, test) in enumerate(seen):
        assert not {groups[i] for i in train} & {groups[i] for i in test}
        for i in test:
            assert tested.setdefault(groups[i], fold) == fold
    assert report.n_scored == len(frame)
    assert report.f1 is not None
    assert report.f1 > 0.8


def test_cv_fits_transformers_inside_the_fold(monkeypatch: pytest.MonkeyPatch) -> None:
    frame, labels, _ = _data()
    fitted: list[int] = []
    original = am._fit

    def spy(kind: am.ModelKind, x: pd.DataFrame, y: np.ndarray, random_state: int) -> object:
        fitted.append(len(x))
        return original(kind, x, y, random_state)

    monkeypatch.setattr(am, "_fit", spy)
    am.cross_validate_grouped(frame, labels, _groups(), kind="logreg")
    assert len(fitted) == 5
    assert all(rows < len(frame) for rows in fitted)


def test_a_fold_with_one_class_is_reported_and_not_scored() -> None:
    frame, labels, _ = _data()
    # Every attack is in one group: the fold that tests it cannot train.
    groups = ["only" if y == "attack" else f"g{n % 4}" for n, y in enumerate(labels)]
    report = am.cross_validate_grouped(frame, labels, groups, kind="logreg")
    statuses = [fold.status for fold in report.folds]
    assert statuses.count("train_one_class") == 1
    assert statuses.count("test_one_class") == 4
    assert all(fold.f1 is None for fold in report.folds)
    assert report.n_scored == labels.count("benign")
    assert (report.precision, report.recall, report.f1) == (None, None, None)
    assert report.balanced_accuracy is None
    assert sum(score is None for score in report.oof_decisions) == labels.count("attack")
    with pytest.raises(ValueError, match="class"):
        am.evaluate_dev(_models("logreg")[1], report, labels)


def test_too_few_groups_for_any_fold_is_refused() -> None:
    frame, labels, _ = _data()
    with pytest.raises(ValueError, match="fold"):
        am.cross_validate_grouped(frame, labels, ["same"] * len(frame), kind="logreg")


def test_stratified_cv_has_no_groups() -> None:
    frame, labels, _ = _data()
    report = am.cross_validate_stratified(frame, labels, kind="logreg")
    assert (report.scheme, report.n_groups, report.n_scored) == ("stratified", None, 45)
    assert isinstance(report, CVReport)


def test_dev_evaluation_uses_calibrated_out_of_fold_scores() -> None:
    frame, labels, _ = _data()
    _, calibrated = _models("logreg")
    report = am.cross_validate_grouped(frame, labels, _groups(), kind="logreg")
    dev = am.evaluate_dev(calibrated, report, labels)
    assert 0 <= dev.decision_threshold <= 1
    assert 0 <= dev.brier_score <= 1
    assert len(dev.calibration_table) == 10
    assert sum(b.count for b in dev.calibration_table) == len(frame)
    decisions = np.array(report.oof_decisions, dtype=float)
    probabilities = am._calibrated(calibrated, decisions)
    predicted = probabilities >= dev.decision_threshold
    truth = np.array([y == "attack" for y in labels])
    assert (predicted == truth).mean() > 0.8


def test_the_calibrator_shortcut_equals_predict_proba() -> None:
    _, calibrated = _models("logreg")
    frame, _, _ = _data(200, 12)
    x = calibrated.base.preprocessor.transform(frame[list(calibrated.base.columns)])
    np.testing.assert_allclose(
        am._calibrated(calibrated, calibrated.base.classifier.decision_function(x)),
        calibrated.calibrator.predict_proba(x)[:, 1],
    )


def test_dev_evaluation_refuses_scores_from_another_set() -> None:
    _, calibrated = _models("logreg")
    frame, labels, _ = _data(100, 30)
    report = am.cross_validate_grouped(frame, labels, _groups(30), kind="logreg")
    with pytest.raises(ValueError, match="training"):
        am.evaluate_dev(calibrated, report, labels)


def test_shortcut_probe_finds_a_leak_and_no_leak() -> None:
    _, labels, _ = _data()
    groups = _groups()
    leaky = pd.DataFrame({"dst_port": [8080 if y == "attack" else 443 for y in labels]})
    assert am.shortcut_probe(leaky, labels, groups) == pytest.approx(1.0)
    constant = pd.DataFrame({"host": ["h"] * len(labels), "xff": [None] * len(labels)})
    assert am.shortcut_probe(constant, labels, groups) <= 0.6
    with pytest.raises(ValueError, match="length"):
        am.shortcut_probe(leaky, labels[:-1], groups)
    with pytest.raises(ValueError, match="class"):
        am.shortcut_probe(leaky, ["benign"] * 45, groups)


def _save(root: Path, kind: am.ModelKind = "logreg", variant: am.Variant | None = None) -> Path:
    frame, labels, _ = _data()
    _, calibrated = _models(kind)
    report = am.cross_validate_grouped(frame, labels, _groups(), kind=kind)
    return am.save_alert_model(
        calibrated,
        root,
        variant=variant,
        training_suites=["windows"],
        split_sizes={"dev": {"attack": 15, "benign": 30}},
        cv_reports=[report],
        dev=am.evaluate_dev(calibrated, report, labels),
        probe_result=0.5,
    )


def test_artifacts_and_model_card_round_trip(tmp_path: Path) -> None:
    path = _save(tmp_path)
    assert path == tmp_path.resolve() / "ml" / "alert_model_logreg.joblib"
    _save(tmp_path, "logreg", "portable")
    card = json.loads((tmp_path / "ml" / "model_card.json").read_text(encoding="utf-8"))
    assert set(card["models"]) == {"logreg", "logreg_portable"}
    entry = card["models"]["logreg"]
    assert {
        "training_suites",
        "split_sizes",
        "cv_report",
        "calibration_table",
        "brier_score",
        "probe_result",
        "decision_threshold",
        "sha256",
    } <= set(entry)
    assert entry["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    ModelCard.model_validate(card)

    model, loaded = am.load_alert_model(tmp_path, "logreg")
    frame, _, facts = _data(200, 6)
    assert am.score_alerts(model, frame, facts) == am.score_alerts(
        _models("logreg")[1], frame, facts
    )
    assert loaded.decision_threshold == entry["decision_threshold"]


def test_load_refuses_a_changed_file_before_unpickling_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _save(tmp_path)
    path.write_bytes(path.read_bytes() + b"x")

    def never(*_: object, **__: object) -> None:
        raise AssertionError("an unverified file must not be unpickled")

    monkeypatch.setattr(am.joblib, "load", never)
    with pytest.raises(ValueError, match="SHA-256"):
        am.load_alert_model(tmp_path, "logreg")


def test_load_refuses_missing_entries_and_odd_names(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="model card"):
        am.load_alert_model(tmp_path, "logreg")
    _save(tmp_path)
    with pytest.raises(ValueError, match="model card"):
        am.load_alert_model(tmp_path, "hgb")
    with pytest.raises(ValueError, match="kind"):
        am.load_alert_model(tmp_path, "../x")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="variant"):
        am.load_alert_model(tmp_path, "logreg", variant="../x")  # type: ignore[arg-type]
    (tmp_path / "ml" / "model_card.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="model card"):
        am.load_alert_model(tmp_path, "logreg")
    with pytest.raises(ValueError, match="model card"):
        _save(tmp_path)  # a damaged card is not overwritten


def test_the_model_card_names_training_suites_only(tmp_path: Path) -> None:
    frame, labels, _ = _data()
    _, calibrated = _models("logreg")
    report = am.cross_validate_grouped(frame, labels, _groups(), kind="logreg")
    with pytest.raises(ValueError, match="training_suites"):
        am.save_alert_model(
            calibrated,
            tmp_path,
            training_suites=["ait_santos"],  # type: ignore[list-item]
            split_sizes={"dev": {"attack": 15, "benign": 30}},
            cv_reports=[report],
            dev=am.evaluate_dev(calibrated, report, labels),
            probe_result=None,
        )
    assert not (tmp_path / "ml" / "alert_model_logreg.joblib").exists()


# --- the chosen kind ----------------------------------------------------------------------------


def _saved_card(root: Path) -> ModelCard:
    return ModelCard.model_validate_json((root / "ml" / "model_card.json").read_bytes())


def _set_f1(root: Path, values: dict[str, float | None]) -> None:
    card = _saved_card(root)
    models = {}
    for key, entry in card.models.items():
        report = entry.cv_report[0].model_copy(update={"f1": values[key]})
        models[key] = entry.model_copy(update={"cv_report": [report]})
    changed = card.model_copy(update={"models": models})
    (root / "ml" / "model_card.json").write_text(changed.model_dump_json(), encoding="utf-8")


@pytest.mark.parametrize(
    ("values", "kind"),
    [
        ({"logreg": 0.7, "hgb": 0.9}, "hgb"),
        ({"logreg": 0.9, "hgb": 0.7}, "logreg"),
        ({"logreg": 0.8, "hgb": 0.8}, "logreg"),  # a tie goes to the simpler model
        ({"logreg": None, "hgb": 0.1}, "hgb"),
    ],
)
def test_the_kind_with_the_higher_grouped_f1_is_chosen(
    tmp_path: Path, values: dict[str, float | None], kind: str
) -> None:
    for name in KINDS:
        _save(tmp_path, name)
    _set_f1(tmp_path, values)
    choice = am.choose_model(tmp_path)
    assert choice is not None
    assert choice.kind == kind
    assert "grouped" in choice.reason
    assert _saved_card(tmp_path).chosen == {"default": choice}
    model, entry = am.load_chosen_model(tmp_path)
    assert entry.kind == kind
    assert model.base.kind == kind


def test_no_choice_without_two_comparable_models(tmp_path: Path) -> None:
    _save(tmp_path, "logreg", "portable")
    assert am.choose_model(tmp_path, variant="portable") is None
    with pytest.raises(ValueError, match="chosen"):
        am.load_chosen_model(tmp_path, variant="portable")
    _save(tmp_path, "hgb", "portable")
    assert am.choose_model(tmp_path, variant="portable") is not None
    with pytest.raises(ValueError, match="chosen"):
        am.load_chosen_model(tmp_path, variant="full")

    # Saving a model drops the choice made before it, for its variant only.
    for name in KINDS:
        _save(tmp_path, name, "full")
    assert am.choose_model(tmp_path, variant="full") is not None
    _save(tmp_path, "hgb", "portable")
    assert set(_saved_card(tmp_path).chosen) == {"full"}

    # Two kinds cross-validated on different data are not compared.
    assert am.choose_model(tmp_path, variant="portable") is not None
    card = _saved_card(tmp_path)
    entry = card.models["hgb_portable"]
    report = entry.cv_report[0].model_copy(update={"data_sha256": "f" * 64})
    models = {**card.models, "hgb_portable": entry.model_copy(update={"cv_report": [report]})}
    changed = card.model_copy(update={"models": models})
    (tmp_path / "ml" / "model_card.json").write_text(changed.model_dump_json(), encoding="utf-8")
    assert am.choose_model(tmp_path, variant="portable") is None
    assert set(_saved_card(tmp_path).chosen) == {"full"}


def test_a_numeric_probe_reads_a_score_as_a_number() -> None:
    _, labels, _ = _data()
    groups = [str(i) for i in range(len(labels))]
    # One value per row, attacks above benign: no category ever repeats.
    values = [(10 if y == "attack" else 0) + i / 1000 for i, y in enumerate(labels)]
    frame = pd.DataFrame({"novelty_max": values})
    assert am.shortcut_probe(frame, labels, groups) <= 0.6
    assert am.shortcut_probe(frame, labels, groups, numeric=True) == pytest.approx(1.0)


# --- the text SVD: same answer in little memory -------------------------------------------------


def test_the_svd_branch_stays_small_in_memory() -> None:
    # A dense SVD over all 2**18 hashed columns takes about 470 MB per fit, and ran out of memory
    # once on a loaded machine: all four hgb tests failed together.
    frame, labels, _ = _data()
    tracemalloc.start()
    try:
        am.train_alert_model(frame, labels, kind="hgb")
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 200e6


def test_the_compact_svd_equals_the_full_one_and_takes_empty_text() -> None:
    rng = np.random.default_rng(0)
    dense = np.zeros((16, 500))
    used = np.arange(0, 400, 7)
    dense[:, used] = rng.random((16, len(used)))
    train, new = sp.csr_matrix(dense[:12]), dense[12:].copy()
    new[:, 450] = 5.0  # a column no training row has
    new = sp.csr_matrix(new)
    small = am._TextSVD(n_components=8, random_state=0)
    full = TruncatedSVD(n_components=8, random_state=0)
    a, b = small.fit_transform(train), full.fit_transform(train)
    np.testing.assert_allclose(a @ a.T, b @ b.T, atol=1e-8)  # signs may differ
    np.testing.assert_allclose(small.transform(new) @ a.T, full.transform(new) @ b.T, atol=1e-8)
    empty = am._TextSVD(n_components=8, random_state=0).fit_transform(sp.csr_matrix((12, 500)))
    assert empty.shape == (12, 8)
    assert not empty.any()


def test_hgb_is_the_same_on_one_thread_and_on_many() -> None:
    frame, labels, facts = _data()
    model, calibrated = _models("hgb")
    with threadpool_limits(limits=1):
        again = am.train_alert_model(frame, labels, kind="hgb")
        held, held_labels, _ = _data(100, 30)
        other = am.calibrate(again, held, held_labels)
        first = am.score_alerts(other, frame, facts)
    assert [s.probability for s in first] == pytest.approx(
        [s.probability for s in am.score_alerts(calibrated, frame, facts)], abs=1e-9
    )
    assert again.model_version == model.model_version


# --- columns made inside each fold --------------------------------------------------------------


def test_cv_takes_the_novelty_of_each_fold_from_its_training_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    frame, labels, _ = _data()
    groups = _groups()
    asked: list[list[int]] = []
    seen: list[set[float]] = []
    original = am._fit

    def spy(kind: am.ModelKind, x: pd.DataFrame, y: np.ndarray, random_state: int) -> object:
        seen.append(set(x["novelty_max"]) | set(x["novelty_mean"]))
        return original(kind, x, y, random_state)

    def novelty(train: np.ndarray) -> np.ndarray:
        asked.append([int(i) for i in train])
        return np.full((len(frame), 2), float(len(asked)))

    monkeypatch.setattr(am, "_fit", spy)
    before = frame.copy()
    plain = am.cross_validate_grouped(frame, labels, groups, kind="logreg")
    seen.clear()
    report = am.cross_validate_grouped(
        frame, labels, groups, kind="logreg", novelty_for_fold=novelty
    )
    assert len(asked) == 5
    assert all(0 < len(train) < len(frame) for train in asked)
    assert seen == [{float(n)} for n in range(1, 6)]
    assert report.data_sha256 == plain.data_sha256  # still the report of this training set
    pd.testing.assert_frame_equal(frame, before)
    stratified = am.cross_validate_stratified(
        frame, labels, kind="logreg", novelty_for_fold=novelty
    )
    assert stratified.n_scored == len(frame)
    assert len(asked) == 10
    for bad in (np.zeros((3, 2)), np.full((len(frame), 2), np.nan)):
        with pytest.raises(ValueError, match="novelty"):
            am.cross_validate_grouped(
                frame, labels, groups, kind="logreg", novelty_for_fold=lambda _, b=bad: b
            )


# --- reference rows, strongest features, the novelty file ---------------------------------------


def test_reference_rows_are_always_attack_and_the_majority_of_the_key() -> None:
    _, labels, _ = _data()
    keys = ["x" if y == "attack" else "y" for y in labels]
    rows = am.reference_rows(labels, keys, _groups())
    share = labels.count("attack") / len(labels)
    assert rows["always_attack"]["recall"] == 1.0
    assert rows["always_attack"]["precision"] == pytest.approx(share)
    assert rows["always_attack"]["balanced_accuracy"] == pytest.approx(0.5)
    assert rows["key_majority"]["f1"] == 1.0
    # A key the training folds never held gets their majority class, here benign.
    unseen = am.reference_rows(labels, [str(i) for i in range(len(labels))], _groups())
    assert unseen["key_majority"]["recall"] == 0.0
    assert am.reference_rows(labels, keys, None)["key_majority"]["f1"] == 1.0
    with pytest.raises(ValueError, match="length"):
        am.reference_rows(labels, keys[:-1], _groups())


@pytest.mark.parametrize("kind", KINDS)
def test_strongest_features_name_columns_and_only_count_text(kind: am.ModelKind) -> None:
    model, _ = _models(kind)
    named, text = am.strongest_features(model)
    assert 0 < len(named) + text <= 30
    assert text >= 0
    names = [name for name, _ in named]
    assert len(set(names)) == len(names)
    for name in names:
        column = name if name in model.columns else name.partition("=")[0]
        assert column in model.columns
        assert column != "text"
    weights = [abs(weight) for _, weight in named]
    assert weights == sorted(weights, reverse=True)
    assert all(weight != 0 for weight in weights)


def test_strongest_features_work_without_rule_metadata() -> None:
    frame, labels, _ = _data()
    model = am.train_alert_model(
        frame.drop(columns=["rule_level", "family"]), labels, kind="logreg"
    )
    named, _ = am.strongest_features(model, limit=5)
    assert named
    assert not any(name.startswith(("rule_level", "family")) for name, _ in named)


def test_metrics_at_a_threshold_use_the_calibrated_scores() -> None:
    frame, labels, _ = _data()
    _, calibrated = _models("logreg")
    report = am.cross_validate_grouped(frame, labels, _groups(), kind="logreg")
    everything = am.threshold_metrics(calibrated, report, labels, 0.0)
    assert everything["recall"] == 1.0
    assert everything["precision"] == pytest.approx(labels.count("attack") / len(labels))


def test_novelty_file_round_trip_and_hash_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = am.save_novelty({"stand": "in"}, tmp_path)  # type: ignore[arg-type]
    assert path == tmp_path.resolve() / "ml" / "novelty.joblib"
    assert am.load_novelty(tmp_path) == {"stand": "in"}
    other = am.save_novelty({"p": 1}, tmp_path, variant="portable")  # type: ignore[arg-type]
    assert other.name == "novelty_portable.joblib"
    assert am.save_novelty({"f": 1}, tmp_path, variant="full") == path  # type: ignore[arg-type]

    def never(*_: object, **__: object) -> None:
        raise AssertionError("an unverified file must not be unpickled")

    monkeypatch.setattr(am.joblib, "load", never)
    path.write_bytes(path.read_bytes() + b"x")
    with pytest.raises(ValueError, match="SHA-256"):
        am.load_novelty(tmp_path)
    with pytest.raises(ValueError, match="novelty"):
        am.load_novelty(tmp_path / "none")
