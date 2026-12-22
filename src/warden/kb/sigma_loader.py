"""Curated Sigma rules as knowledge-base chunks (TASKS T4.2, FR-KB-02, ARCHITECTURE §9).

The curated list is ``config/sigma/curated.txt``: one ``<family> <path>`` per line, with the path
relative to ``config/sigma``. Each rule becomes one card: title, description, the ATT&CK ids and
tactics from its tags, log source, false positives and a condition summary. The chunk's ``ref_id``
is the rule's UUID, which is what a citation names. A card too long for one chunk is split with the
same packer as ATT&CK, and every piece repeats the title.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule, SigmaStatus

from warden.kb.chunking import split_text
from warden.models.evidence import KBChunk
from warden.models.kb import AttackCatalog

CARD_LIMIT = 1200
_TECHNIQUE_TAG = re.compile(r"^t(\d{4}(?:\.\d{3})?)$")
_CURATED_LIST = "curated.txt"


class SigmaKBError(RuntimeError):
    """The curated list or a curated rule is missing, malformed, or duplicated. Fail closed."""


def curated_rule_paths(sigma_dir: Path) -> list[Path]:
    """The rule files named in ``curated.txt``, in list order. Every named file must exist."""
    listing = sigma_dir / _CURATED_LIST
    if not listing.is_file():
        raise SigmaKBError(f"{_CURATED_LIST} not found under {sigma_dir}")
    paths: list[Path] = []
    for number, line in enumerate(listing.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = stripped.split()
        if len(fields) != 2:
            raise SigmaKBError(f"{_CURATED_LIST} line {number} is not '<family> <path>'")
        path = sigma_dir / fields[1]
        if not path.is_file():
            raise SigmaKBError(f"curated rule file is missing: {fields[1]}")
        paths.append(path)
    return paths


def load_curated_rules(sigma_dir: Path) -> list[SigmaRule]:
    """Every curated rule. Correlation rules, id-less rules and repeated ids are refused."""
    rules: list[SigmaRule] = []
    seen: dict[str, Path] = {}
    for path in curated_rule_paths(sigma_dir):
        try:
            collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
        except SigmaError as exc:
            raise SigmaKBError(f"{path.name} is not a valid Sigma rule") from exc
        for rule in collection.rules:
            if not isinstance(rule, SigmaRule):
                raise SigmaKBError(f"{path.name} holds a correlation rule")
            if rule.id is None:
                raise SigmaKBError(f"{path.name} has no id")
            key = str(rule.id)
            if key in seen:
                raise SigmaKBError(f"duplicate rule id {key} in {path.name} and {seen[key].name}")
            seen[key] = path
            rules.append(rule)
    return rules


def sigma_chunks(rules: Iterable[SigmaRule], catalog: AttackCatalog | None) -> list[KBChunk]:
    """Chunks for each rule, in the order given.

    Tactic tags map to ATT&CK tactic ids only when a catalogue is supplied.
    """
    chunks: list[KBChunk] = []
    for rule in rules:
        chunks.extend(_rule_chunks(rule, catalog))
    return chunks


def _rule_chunks(rule: SigmaRule, catalog: AttackCatalog | None) -> list[KBChunk]:
    ref_id = str(rule.id)
    technique_ids: list[str] = []
    tactic_names: list[str] = []
    tactic_ids: list[str] = []
    by_shortname = {}
    if catalog is not None:
        by_shortname = {tactic.shortname: tactic for tactic in catalog.tactics.values()}
    for tag in rule.tags:
        if tag.namespace != "attack":
            continue
        match = _TECHNIQUE_TAG.match(tag.name)
        if match is not None:
            technique_ids.append(f"T{match.group(1)}")
        elif tag.name in by_shortname:
            tactic = by_shortname[tag.name]
            tactic_ids.append(tactic.attack_id)
            tactic_names.append(tactic.name)
        elif catalog is None:
            tactic_names.append(tag.name)
    fields = [f"Description: {rule.description}"] if rule.description else []
    if technique_ids:
        fields.append(f"ATT&CK: {', '.join(sorted(set(technique_ids)))}")
    if tactic_names:
        fields.append(f"Tactics: {', '.join(tactic_names)}")
    fields.append(f"Log source: {_log_source(rule)}")
    fields.append(f"False positives: {'; '.join(rule.falsepositives) or 'none listed'}")
    fields.append(f"Condition: {' | '.join(rule.detection.condition)}")
    pieces = split_text("\n\n".join(fields), CARD_LIMIT) or [""]
    url = str(rule.references[0]) if rule.references else None
    return [
        KBChunk(
            chunk_id=f"sigma:{ref_id}:{n}",
            source="sigma",
            ref_id=ref_id,
            title=rule.title,
            text=f"{rule.title}\n{piece}" if piece else rule.title,
            tactics=sorted(set(tactic_ids)),
            deprecated=rule.status == SigmaStatus.DEPRECATED,
            url=url,
        )
        for n, piece in enumerate(pieces)
    ]


def _log_source(rule: SigmaRule) -> str:
    logsource = rule.logsource
    parts = (logsource.product, logsource.service, logsource.category)
    return " ".join(part for part in parts if part) or "unspecified"
