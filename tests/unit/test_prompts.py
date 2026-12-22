"""Prompt loader: front-matter, strict rendering, template hash (TASKS T3.5, FR-LLM-04)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from warden.llm.prompts import PromptFormatError, PromptInputError, load_prompt, render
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
