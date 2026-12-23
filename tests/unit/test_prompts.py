"""Prompt loader: front-matter, strict rendering, template hash (TASKS T3.5, FR-LLM-04)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from warden.llm.prompts import (
    PromptFormatError,
    PromptInputError,
    PromptTemplate,
    load_prompt,
    render,
)
from warden.models.agents_v2 import Challenge, Judgement, Proposal
from warden.paths import get_paths

SAMPLE = get_paths().root / "tests" / "fixtures" / "prompts" / "sample.md"


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "prompt.md"
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def test_sample_prompt_renders_with_every_declared_input() -> None:
    template = load_prompt(SAMPLE)
    text = render(template, {"case_id": "C-42", "fields": "$F1 = powershell.exe"})
    assert "Case C-42." in text
    assert "$F1 = powershell.exe" in text


def test_front_matter_exposes_role_version_schema_and_inputs() -> None:
    template = load_prompt(SAMPLE)
    assert (template.role, template.version, template.schema) == (
        "field_analyst",
        "1",
        "FieldAnalysisBatch",
    )
    assert template.inputs == ("case_id", "fields")


def test_missing_input_is_rejected() -> None:
    template = load_prompt(SAMPLE)
    with pytest.raises(PromptInputError, match=r"missing.*fields"):
        render(template, {"case_id": "C-42"})


def test_unexpected_input_is_rejected() -> None:
    template = load_prompt(SAMPLE)
    with pytest.raises(PromptInputError, match=r"unexpected.*extra"):
        render(template, {"case_id": "C-42", "fields": "x", "extra": "y"})


def test_placeholder_not_declared_in_front_matter_is_rejected(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "---\nrole: r\nversion: '1'\nschema: S\ninputs: []\n---\nHello {name}\n",
    )
    with pytest.raises(PromptInputError, match="name"):
        render(load_prompt(path), {})


def test_literal_braces_are_written_as_doubled_braces(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "---\nrole: r\nversion: '1'\nschema: S\ninputs: [x]\n---\n"
        'Output {{"verdict": "..."}} for {x}.\n',
    )
    assert render(load_prompt(path), {"x": "C-1"}) == 'Output {"verdict": "..."} for C-1.\n'


def test_hash_is_the_sha256_of_the_file_bytes_and_changes_with_content(tmp_path: Path) -> None:
    path = _write(tmp_path, "---\nrole: r\nversion: '1'\nschema: S\ninputs: []\n---\nA\n")
    assert load_prompt(path).sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    before = load_prompt(path).sha256
    _write(tmp_path, "---\nrole: r\nversion: '1'\nschema: S\ninputs: []\n---\nB\n")
    assert load_prompt(path).sha256 != before


@pytest.mark.parametrize("missing", ["role", "version", "schema", "inputs"])
def test_front_matter_must_declare_every_required_field(tmp_path: Path, missing: str) -> None:
    fields = {"role": "r", "version": "'1'", "schema": "S", "inputs": "[]"}
    del fields[missing]
    block = "\n".join(f"{key}: {value}" for key, value in fields.items())
    path = _write(tmp_path, f"---\n{block}\n---\nbody\n")
    with pytest.raises(PromptFormatError, match=missing):
        load_prompt(path)


def test_file_without_front_matter_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(PromptFormatError, match="front-matter"):
        load_prompt(_write(tmp_path, "just a body\n"))


# --------------------------------------------------------------- v2 prompts (ARCHITECTURE §17.6)

# prompt -> (schema, the inputs the v2 node must pass, and nothing else)
V2_PROMPTS = {
    "proposer": ("Proposal", ("case_id", "canary", "view", "menu", "checklist", "errors")),
    "challenger": (
        "Challenge",
        ("case_id", "canary", "proposed_verdict", "view", "menu", "checklist", "errors"),
    ),
    "judge": (
        "Judgement",
        (
            "case_id",
            "canary",
            "menu",
            "checklist",
            "proposal",
            "challenge",
            "action_catalogue",
            "extra_query_menu",
            "errors",
        ),
    ),
}
_REPLY_MODELS = {"Proposal": Proposal, "Challenge": Challenge, "Judgement": Judgement}


def _v2(role: str) -> PromptTemplate:
    return load_prompt(get_paths().root / "prompts" / f"{role}.md")


def _v2_text(role: str) -> str:
    template = _v2(role)
    return render(template, {name: f"<<{name}>>" for name in template.inputs})


@pytest.mark.parametrize("role", list(V2_PROMPTS))
def test_v2_prompt_declares_its_schema_version_and_inputs(role: str) -> None:
    template = _v2(role)
    schema, inputs = V2_PROMPTS[role]
    assert (template.role, template.schema, template.version) == (role, schema, "2")
    assert template.inputs == inputs
    text = _v2_text(role)
    assert all(f"<<{name}>>" in text for name in inputs)


def test_the_challenger_takes_the_proposed_verdict_and_nothing_else_of_the_proposal() -> None:
    inputs = _v2("challenger").inputs
    assert "proposed_verdict" in inputs
    assert not {"proposal", "answers", "selected", "confidence"} & set(inputs)


@pytest.mark.parametrize("role", list(V2_PROMPTS))
def test_v2_prompt_examples_parse_and_lean_to_no_verdict(role: str) -> None:
    lines = [line for line in _v2_text(role).splitlines() if line.startswith('{"')]
    model = _REPLY_MODELS[V2_PROMPTS[role][0]]
    # A small model copies the example: one of each side, and never "insufficient_evidence".
    verdicts = [model.model_validate_json(line).model_dump()["verdict"] for line in lines]
    assert sorted(verdicts) == ["benign", "suspicious"]
    if role == "proposer":  # one answer in the example gave one answer in the reply
        assert all(len(Proposal.model_validate_json(line).answers) > 1 for line in lines)
        assert "one entry for every id" in _v2_text(role)
    assert "placeholder" in _v2_text(role).lower()


@pytest.mark.parametrize("role", list(V2_PROMPTS))
def test_v2_prompt_is_short_allows_unknown_and_says_a_verdict_closes_nothing(role: str) -> None:
    text = _v2_text(role)
    assert len(text) <= 3200
    assert re.search(r"^1\. ", text, re.MULTILINE), "numbered rules"
    assert '"insufficient_evidence"' in text
    # The closing burden itself is code: tests/security/test_closing_rule.py.
    assert "It closes nothing" in text
    assert "the detector's claim" in text
    assert "high_risk_if" in text or role == "judge"
    if role == "proposer":
        assert '"unknown"' in text


@pytest.mark.parametrize("role", list(V2_PROMPTS))
def test_v2_prompt_says_nothing_about_how_common_attacks_are(role: str) -> None:
    leaning = re.compile(
        r"\b(most|usually|often|rare(ly)?|common(ly)?|likely|unlikely|typical(ly)?|mostly|"
        r"always benign|false positives?|base rate|majority|frequent(ly)?|err on)\b",
        re.IGNORECASE,
    )
    assert leaning.search(_v2(role).body) is None
