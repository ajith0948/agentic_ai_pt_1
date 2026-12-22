"""Sigma KB loader (TASKS T4.2, FR-KB-02, ARCHITECTURE §9). Test-first.

The curated list is tracked in the repository, so the first test always runs. The rest write
small rules to ``tmp_path`` so each rule is checked on its own.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from warden.kb.sigma_loader import (
    SigmaKBError,
    curated_rule_paths,
    load_curated_rules,
    sigma_chunks,
)
from warden.models.kb import AttackCatalog, AttackTactic
from warden.paths import get_paths

SIGMA_DIR = get_paths().sigma_dir

RULE = """\
title: {title}
id: {rule_id}
status: {status}
description: {description}
author: test
date: 2026/01/01
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: 'iex'
  condition: selection
falsepositives:
  - Admin scripts
level: high
"""

RULE_ID = "6f1c2c1e-6a4b-4f7e-9d7a-2b1f0c0a9e11"


def _rule_text(**overrides: str) -> str:
    fields = {
        "title": "Encoded PowerShell",
        "rule_id": RULE_ID,
        "status": "test",
        "description": "Detects an IEX command line.",
    }
    fields.update(overrides)
    return RULE.format(**fields)


def _curated(tmp_path: Path, rules: dict[str, str]) -> Path:
    """A sigma directory with a curated.txt listing each rule file under rules/."""
    sigma = tmp_path / "sigma"
    (sigma / "rules").mkdir(parents=True)
    lines = []
    for name, text in rules.items():
        (sigma / "rules" / name).write_text(text, encoding="utf-8")
        lines.append(f"powershell_execution rules/{name}")
    (sigma / "curated.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return sigma


def _catalog() -> AttackCatalog:
    execution = AttackTactic(attack_id="TA0002", name="Execution", shortname="execution")
    return AttackCatalog(version="19.2", tactics={"TA0002": execution}, techniques={})


def test_every_curated_rule_has_a_chunk_whose_ref_id_is_the_rule_uuid() -> None:
    rules = load_curated_rules(SIGMA_DIR)
    chunks = sigma_chunks(rules, _catalog())
    assert len(rules) == len(curated_rule_paths(SIGMA_DIR)) > 0
    assert {chunk.ref_id for chunk in chunks} == {str(rule.id) for rule in rules}
    assert all(chunk.source == "sigma" for chunk in chunks)
    for rule in rules:
        uuid.UUID(str(rule.id))  # every ref_id is a real UUID, not a title or a path


def test_a_chunk_names_the_rule_its_techniques_its_false_positives_and_its_condition(
    tmp_path: Path,
) -> None:
    sigma = _curated(tmp_path, {"one.yml": _rule_text()})
    chunk = sigma_chunks(load_curated_rules(sigma), _catalog())[0]
    assert chunk.chunk_id == f"sigma:{RULE_ID}:0"
    assert chunk.title == "Encoded PowerShell"
    assert "Detects an IEX command line." in chunk.text
    assert "ATT&CK: T1059.001" in chunk.text
    assert "Admin scripts" in chunk.text
    assert "selection" in chunk.text


def test_attack_tactic_tags_map_to_catalog_tactic_ids(tmp_path: Path) -> None:
    sigma = _curated(tmp_path, {"one.yml": _rule_text()})
    rules = load_curated_rules(sigma)
    assert sigma_chunks(rules, _catalog())[0].tactics == ["TA0002"]
    assert sigma_chunks(rules, None)[0].tactics == []


def test_a_deprecated_rule_is_marked_deprecated(tmp_path: Path) -> None:
    sigma = _curated(tmp_path, {"one.yml": _rule_text(status="deprecated")})
    assert sigma_chunks(load_curated_rules(sigma), None)[0].deprecated is True


def test_a_long_rule_splits_into_chunks_that_each_repeat_the_title(tmp_path: Path) -> None:
    # One unbroken line: a plain YAML scalar cannot hold blank lines, and word-wrapping is the path.
    long_description = "This sentence explains the detection in plain words. " * 80
    sigma = _curated(tmp_path, {"long.yml": _rule_text(description=long_description)})
    chunks = sigma_chunks(load_curated_rules(sigma), None)
    assert len(chunks) > 1
    assert [chunk.chunk_id for chunk in chunks] == [
        f"sigma:{RULE_ID}:{n}" for n in range(len(chunks))
    ]
    for chunk in chunks:
        assert chunk.text.startswith("Encoded PowerShell")
        assert len(chunk.text) <= 2400


def test_a_rule_without_an_id_is_refused(tmp_path: Path) -> None:
    text = _rule_text().replace(f"id: {RULE_ID}\n", "")
    sigma = _curated(tmp_path, {"noid.yml": text})
    with pytest.raises(SigmaKBError, match="id"):
        load_curated_rules(sigma)


def test_two_curated_rules_with_the_same_id_are_refused(tmp_path: Path) -> None:
    sigma = _curated(tmp_path, {"a.yml": _rule_text(), "b.yml": _rule_text(title="Copy")})
    with pytest.raises(SigmaKBError, match="duplicate"):
        load_curated_rules(sigma)


def test_a_malformed_curated_line_is_refused(tmp_path: Path) -> None:
    sigma = tmp_path / "sigma"
    sigma.mkdir()
    (sigma / "curated.txt").write_text("only-one-token\n", encoding="utf-8")
    with pytest.raises(SigmaKBError, match=r"curated\.txt"):
        curated_rule_paths(sigma)


def test_a_curated_rule_file_that_is_missing_is_refused(tmp_path: Path) -> None:
    sigma = tmp_path / "sigma"
    sigma.mkdir()
    (sigma / "curated.txt").write_text("family rules/gone.yml\n", encoding="utf-8")
    with pytest.raises(SigmaKBError, match=r"gone\.yml"):
        load_curated_rules(sigma)
