"""Prompt loader: YAML front-matter plus strict rendering (ARCHITECTURE §8.4, TASKS T3.5).

Prompts are files with a YAML front-matter block (``role``, ``version``, ``schema``, ``inputs``).
Rendering uses ``str.format_map`` on a strict mapping. A placeholder with no input is an error, and
so is an input the front-matter did not declare. Literal braces are written as ``{{`` and ``}}``.
The hash covers the raw file bytes, so the ledger records exactly the wording that ran.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

REQUIRED_FIELDS = ("role", "version", "schema", "inputs")
_FENCE = "---"


class PromptFormatError(ValueError):
    """A prompt file is missing its front-matter or a required field."""


class PromptInputError(ValueError):
    """The inputs given do not match the template's declared inputs or placeholders."""


@dataclass(frozen=True)
class PromptTemplate:
    role: str
    version: str
    schema: str
    inputs: tuple[str, ...]
    body: str
    sha256: str


class _Strict(dict[str, str]):
    def __missing__(self, key: str) -> str:
        raise KeyError(key)


def _split_front_matter(text: str, name: str) -> tuple[str, str]:
    lines = text.split("\n")
    if not lines or lines[0].strip() != _FENCE:
        raise PromptFormatError(f"{name}: file has no YAML front-matter block")
    for index in range(1, len(lines)):
        if lines[index].strip() == _FENCE:
            return "\n".join(lines[1:index]), "\n".join(lines[index + 1 :])
    raise PromptFormatError(f"{name}: front-matter block is not closed")


def load_prompt(path: Path) -> PromptTemplate:
    raw = path.read_bytes()
    block, body = _split_front_matter(raw.decode("utf-8"), path.name)
    try:
        meta: Any = yaml.safe_load(block) or {}
    except yaml.YAMLError as exc:
        raise PromptFormatError(f"{path.name}: front-matter is not valid YAML") from exc
    if not isinstance(meta, dict):
        raise PromptFormatError(f"{path.name}: front-matter must be a mapping")
    for field in REQUIRED_FIELDS:
        if field not in meta:
            raise PromptFormatError(f"{path.name}: missing front-matter field {field!r}")
    inputs = meta["inputs"]
    if not isinstance(inputs, list) or not all(isinstance(item, str) for item in inputs):
        raise PromptFormatError(f"{path.name}: 'inputs' must be a list of names")
    return PromptTemplate(
        role=str(meta["role"]),
        version=str(meta["version"]),
        schema=str(meta["schema"]),
        inputs=tuple(inputs),
        body=body,
        sha256=hashlib.sha256(raw).hexdigest(),
    )


def render(template: PromptTemplate, inputs: Mapping[str, str]) -> str:
    declared = set(template.inputs)
    provided = set(inputs)
    missing = sorted(declared - provided)
    if missing:
        raise PromptInputError(f"{template.role}: missing inputs: {', '.join(missing)}")
    unexpected = sorted(provided - declared)
    if unexpected:
        raise PromptInputError(f"{template.role}: unexpected inputs: {', '.join(unexpected)}")
    try:
        return template.body.format_map(_Strict(inputs))
    except KeyError as exc:
        raise PromptInputError(
            f"{template.role}: template uses undeclared placeholder {exc.args[0]!r}"
        ) from exc
    except (ValueError, IndexError) as exc:
        raise PromptInputError(f"{template.role}: malformed placeholder ({exc})") from exc
