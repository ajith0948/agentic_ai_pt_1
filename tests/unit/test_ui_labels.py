"""ui/theme.py's presentation labels: one vocabulary for the three detection methods, the final
verdict and the workflow status, used by every page (WARDEN exam-ready UI pass). The internal ids
(``not_run``, ``pending``, ``unable_to_classify``) are persisted/compared elsewhere and stay as
they are; only what a person reads changes."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import get_args

import pytest

from warden.models.outcomes import MethodOutcome
from warden.ui import combined_view, components, ml_view, theme
from warden.ui.combined_view import FinalVerdict

_WORKFLOW_STATUSES = (
    "pending",
    "auto_close",
    "auto_execute",
    "escalate",
    "request_approval",
    "needs_human",
)


def test_every_method_outcome_and_final_verdict_has_an_explicit_label() -> None:
    """A new id added to either vocabulary must get a deliberate label, not silently fall back."""
    assert set(theme._OUTCOME_LABELS) == set(get_args(MethodOutcome))
    assert set(theme._FINAL_VERDICT_LABELS) == set(get_args(FinalVerdict))
    assert set(theme._WORKFLOW_LABELS) == set(_WORKFLOW_STATUSES)


@pytest.mark.parametrize(
    ("internal", "label"),
    [
        ("detected", "Detected"),
        ("not_detected", "Not detected"),
        ("not_run", "Not evaluated"),
        ("error", "Automation failed"),
        ("human_verification_required", "Human verification required"),
    ],
)
def test_method_outcomes_read_in_the_presentation_vocabulary(internal: str, label: str) -> None:
    assert theme.outcome_label(internal) == label


@pytest.mark.parametrize(
    ("internal", "label"),
    [
        ("malicious", "Malicious"),
        ("benign", "Benign"),
        ("inconclusive", "Inconclusive"),
        ("human_verification_required", "Human verification required"),
        ("investigation_failed", "Automation failed"),
        ("unable_to_classify", "Not evaluated"),
    ],
)
def test_final_verdicts_read_in_the_presentation_vocabulary(internal: str, label: str) -> None:
    assert theme.final_verdict_label(internal) == label


def test_a_case_that_was_never_triaged_reads_not_evaluated_in_the_workflow_column() -> None:
    assert theme.workflow_label("pending") == "Not evaluated"
    assert theme.workflow_label("needs_human") == "Human verification required"


def test_no_presentation_label_says_pending() -> None:
    labels = [
        *(theme.outcome_label(o) for o in get_args(MethodOutcome)),
        *(theme.final_verdict_label(v) for v in get_args(FinalVerdict)),
        *(theme.workflow_label(w) for w in _WORKFLOW_STATUSES),
    ]
    assert not [label for label in labels if "pending" in label.lower()]


def test_an_unknown_id_is_humanised_not_hidden() -> None:
    assert theme.outcome_label("brand_new_state") == "Brand new state"
    assert theme.final_verdict_label("brand_new_state") == "Brand new state"
    assert theme.workflow_label("brand_new_state") == "Brand new state"


# The only visible strings that may still say "anomaly": the method's own name and the training
# parameter's meaning. Neither one names the score.
_NOT_THE_SCORE = ("ML Anomaly Detection", "assumed anomalous fraction")


def _visible_strings(path: str) -> list[str]:
    """Every string literal of a module except docstrings."""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    docstrings = {
        id(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
    }
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in docstrings
    ]


@pytest.mark.parametrize("module", [components, combined_view, ml_view])
def test_visible_text_calls_the_score_the_ml_risk_score(module: object) -> None:
    offenders = []
    for text in _visible_strings(str(module.__file__)):  # type: ignore[attr-defined]
        for allowed in _NOT_THE_SCORE:
            text = text.replace(allowed, "")
        if "anomal" in text.lower():
            offenders.append(text)
    assert offenders == []


def test_a_disagreement_is_explained_with_the_ml_risk_score() -> None:
    verdict, explanation = combined_view._final_verdict(
        multi_agent_outcome="detected",
        ml_outcome="not_detected",
        needs_human=False,
        raw_verdict="malicious",
    )
    assert verdict == "inconclusive"
    assert "ML risk score disagrees" in explanation
