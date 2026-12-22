"""Technique cards and retrieval chunks built from the ATT&CK catalogue (ARCHITECTURE §9).

One card per active technique: its id, name, tactics and parent, then the cleaned description and
detection text. A description longer than ``DESCRIPTION_LIMIT`` is split at paragraph boundaries
(and at word boundaries inside a paragraph that is itself too long). Every split chunk repeats the
card header. The detection text goes on the last chunk only. Revoked and deprecated techniques
produce no chunks; they remain in the catalogue with their status.
"""

from __future__ import annotations

from pathlib import Path

from warden.kb.chunking import bounded, split_text
from warden.models.evidence import KBChunk
from warden.models.kb import AttackCatalog, AttackTechnique
from warden.paths import WardenPaths

DESCRIPTION_LIMIT = 1200
DETECTION_LIMIT = 800


def attack_chunks(catalog: AttackCatalog) -> list[KBChunk]:
    """Chunks for every active technique, in catalogue order (sorted by ATT&CK id)."""
    chunks: list[KBChunk] = []
    for technique in catalog.techniques.values():
        if technique.status == "active":
            chunks.extend(_card_chunks(technique))
    return chunks


def write_chunks(chunks: list[KBChunk], path: Path) -> Path:
    """Write one JSON object per line, UTF-8, in the order given (deterministic for equal input)."""
    WardenPaths.ensure_parent(path)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for chunk in chunks:
            handle.write(chunk.model_dump_json() + "\n")
    return path


def load_chunk_index(path: Path) -> dict[str, KBChunk]:
    """Read a ``write_chunks`` file back, keyed by chunk id. A duplicate id is refused."""
    index: dict[str, KBChunk] = {}
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            chunk = KBChunk.model_validate_json(line)
            if chunk.chunk_id in index:
                raise ValueError(f"duplicate chunk id {chunk.chunk_id} in {path}")
            index[chunk.chunk_id] = chunk
    return index


def _card_chunks(technique: AttackTechnique) -> list[KBChunk]:
    title = f"{technique.attack_id} {technique.name}"
    header = [title, f"Tactics: {', '.join(technique.tactic_names) or 'none'}"]
    if technique.parent_id is not None:
        header.append(f"Sub-technique of {technique.parent_id}")
    bodies = split_text(technique.description, DESCRIPTION_LIMIT) or [""]
    detection = bounded(technique.detection, DETECTION_LIMIT)
    chunks: list[KBChunk] = []
    for n, body in enumerate(bodies):
        lines = list(header)
        if body:
            lines.append(body)
        if detection and n == len(bodies) - 1:
            lines.append(f"Detection: {detection}")
        chunks.append(
            KBChunk(
                chunk_id=f"attack:{technique.attack_id}:{n}",
                source="attack",
                ref_id=technique.attack_id,
                title=title,
                text="\n".join(lines),
                tactics=list(technique.tactic_ids),
                deprecated=False,
                url=technique.url,
            )
        )
    return chunks
