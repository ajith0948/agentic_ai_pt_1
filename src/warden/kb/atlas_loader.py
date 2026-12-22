"""Loads the hand-curated ATLAS entries and turns them into KB chunks (TASKS T4.3, ARCHITECTURE §9).

The entries live in ``config/atlas/aml_t0051.yaml``. Each one is validated by :class:`AtlasEntry`,
which limits ids to the AML.T0051 family and links to the ATLAS domain. Any failure refuses the
whole file (fail closed).
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

import yaml
from pydantic import ValidationError

from warden.models.evidence import KBChunk
from warden.models.kb import AtlasEntry


class AtlasKBError(RuntimeError):
    """The ATLAS file is missing, malformed, or holds an invalid or duplicate entry. Fail closed."""


def load_atlas_entries(path: Path) -> list[AtlasEntry]:
    if not path.is_file():
        raise AtlasKBError(f"ATLAS file not found: {path.name}")
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise AtlasKBError(f"{path.name} is not valid YAML") from exc
    items = document.get("techniques") if isinstance(document, dict) else None
    if not isinstance(items, list):
        raise AtlasKBError(f"{path.name} has no techniques list")
    entries: list[AtlasEntry] = []
    seen: set[str] = set()
    for item in items:
        try:
            entry = AtlasEntry.model_validate(item)
        except ValidationError as exc:
            raise AtlasKBError(f"invalid ATLAS entry in {path.name}") from exc
        if entry.technique_id in seen:
            raise AtlasKBError(f"duplicate ATLAS entry {entry.technique_id}")
        seen.add(entry.technique_id)
        entries.append(entry)
    return entries


def atlas_chunks(entries: Iterable[AtlasEntry]) -> list[KBChunk]:
    chunks: list[KBChunk] = []
    for entry in entries:
        title = f"{entry.technique_id} {entry.name}"
        lines = [title, entry.summary]
        if entry.parent_id is not None:
            lines.append(f"Parent technique: {entry.parent_id}")
        chunks.append(
            KBChunk(
                chunk_id=f"atlas:{entry.technique_id}:0",
                source="atlas",
                ref_id=entry.technique_id,
                title=title,
                text="\n".join(lines),
                tactics=[],
                deprecated=False,
                url=entry.url,
            )
        )
    return chunks
