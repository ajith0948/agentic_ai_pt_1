"""Reads the ATT&CK STIX bundle into an :class:`AttackCatalog` (TASKS T4.1, ARCHITECTURE §9).

``mitreattack-python`` parses the STIX. Status comes from the objects themselves (``revoked``,
``x_mitre_deprecated``), not from the library's filters, so retired techniques stay in the
catalogue with their status. Detection text is taken from detection-strategy and analytic objects,
because v19.2 no longer stores it on the technique.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from mitreattack.stix20 import MitreAttackData  # type: ignore[import-untyped]  # no type stubs

from warden.models.kb import AttackCatalog, AttackTactic, AttackTechnique

EXPECTED_VERSION = "19.2"
_CITATION = re.compile(r"\s*\(Citation:[^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_INLINE_TAG = re.compile(r"</?(?:code|i|b|em|strong|sub|sup)>")
_INDEXED_TYPES = (
    "attack-pattern",
    "x-mitre-tactic",
    "x-mitre-detection-strategy",
    "x-mitre-analytic",
)


class CatalogError(RuntimeError):
    """The bundle is missing, unreadable, another ATT&CK version, or malformed. Fail closed."""


def clean_text(text: str) -> str:
    """Drop citation markers and inline markup, and keep the text of Markdown links."""
    return _INLINE_TAG.sub("", _MD_LINK.sub(r"\1", _CITATION.sub("", text))).strip()


def load_attack_catalog(bundle: Path) -> AttackCatalog:
    if not bundle.is_file():
        raise CatalogError(f"ATT&CK bundle not found: {bundle}")
    try:
        data = MitreAttackData(str(bundle))
    except Exception as exc:  # the library raises several types for malformed STIX
        raise CatalogError(f"could not read ATT&CK bundle ({type(exc).__name__})") from exc
    version = _version(data)
    if version != EXPECTED_VERSION:
        raise CatalogError(f"expected ATT&CK {EXPECTED_VERSION}, bundle is {version}")
    index = {obj["id"]: obj for kind in _INDEXED_TYPES for obj in data.get_objects_by_type(kind)}
    parent_of, replaced_of, strategies_of = _relationships(data)
    tactics = _tactics(index)
    by_shortname = {tactic.shortname: tactic for tactic in tactics.values()}
    techniques = [
        _technique(obj, index, parent_of, replaced_of, strategies_of, by_shortname)
        for obj in index.values()
        if obj["type"] == "attack-pattern"
    ]
    return AttackCatalog(
        version=version,
        tactics=dict(sorted(tactics.items())),
        techniques=dict(sorted((t.attack_id, t) for t in techniques)),
    )


def _version(data: MitreAttackData) -> str:
    for collection in data.get_objects_by_type("x-mitre-collection"):
        version = collection.get("x_mitre_version")
        if isinstance(version, str):
            return version
    raise CatalogError("bundle has no ATT&CK collection version")


def _attack_id(obj: Any) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return str(ref["external_id"])
    return None


def _url(obj: Any) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            url = ref.get("url")
            return str(url) if url else None
    return None


def _relationships(
    data: MitreAttackData,
) -> tuple[dict[str, str], dict[str, str], dict[str, list[str]]]:
    parent_of: dict[str, str] = {}
    replaced_of: dict[str, str] = {}
    strategies_of: dict[str, list[str]] = {}
    for rel in data.get_objects_by_type("relationship"):
        kind = rel.get("relationship_type")
        if kind == "subtechnique-of":
            parent_of[rel["source_ref"]] = rel["target_ref"]
        elif kind == "revoked-by":
            replaced_of.setdefault(rel["source_ref"], rel["target_ref"])
        elif kind == "detects":
            strategies_of.setdefault(rel["target_ref"], []).append(rel["source_ref"])
    return parent_of, replaced_of, strategies_of


def _tactics(index: dict[str, Any]) -> dict[str, AttackTactic]:
    tactics: dict[str, AttackTactic] = {}
    for obj in index.values():
        if obj["type"] != "x-mitre-tactic":
            continue
        attack_id = _attack_id(obj)
        if attack_id is None:
            raise CatalogError("a tactic has no ATT&CK id")
        tactics[attack_id] = AttackTactic(
            attack_id=attack_id, name=obj["name"], shortname=obj["x_mitre_shortname"]
        )
    return tactics


def _status(obj: Any) -> str:
    if obj.get("revoked"):
        return "revoked"
    if obj.get("x_mitre_deprecated"):
        return "deprecated"
    return "active"


def _detection(stix_id: str, index: dict[str, Any], strategies_of: dict[str, list[str]]) -> str:
    strategies = sorted(
        (index[sid] for sid in strategies_of.get(stix_id, []) if sid in index),
        key=lambda strategy: strategy["name"],
    )
    names = "; ".join(strategy["name"] for strategy in strategies)
    analytic_texts: list[str] = []
    for strategy in strategies:
        for ref in strategy.get("x_mitre_analytic_refs", []):
            analytic = index.get(ref)
            if analytic is not None and analytic.get("description"):
                analytic_texts.append(clean_text(analytic["description"]))
    return " ".join(part for part in [names, *analytic_texts] if part)


def _technique_object(index: dict[str, Any], stix_id: str | None) -> Any | None:
    obj = index.get(stix_id) if stix_id is not None else None
    if obj is None or obj["type"] != "attack-pattern":
        return None
    return obj


def _technique(
    obj: Any,
    index: dict[str, Any],
    parent_of: dict[str, str],
    replaced_of: dict[str, str],
    strategies_of: dict[str, list[str]],
    by_shortname: dict[str, AttackTactic],
) -> AttackTechnique:
    attack_id = _attack_id(obj)
    if attack_id is None:
        raise CatalogError("a technique has no ATT&CK id")
    stix_id = str(obj["id"])
    tactics: list[AttackTactic] = []
    for phase in obj.get("kill_chain_phases", []):
        if phase.get("kill_chain_name") != "mitre-attack":
            continue
        tactic = by_shortname.get(phase["phase_name"])
        if tactic is not None:
            tactics.append(tactic)
    parent = _technique_object(index, parent_of.get(stix_id))
    successor = _technique_object(index, replaced_of.get(stix_id))
    return AttackTechnique(
        attack_id=attack_id,
        stix_id=stix_id,
        name=obj["name"],
        status=_status(obj),
        is_subtechnique=bool(obj.get("x_mitre_is_subtechnique")),
        parent_id=_attack_id(parent) if parent is not None else None,
        tactic_ids=[tactic.attack_id for tactic in tactics],
        tactic_names=[tactic.name for tactic in tactics],
        description=clean_text(obj.get("description", "")),
        detection=_detection(stix_id, index, strategies_of),
        replaced_by=_attack_id(successor) if successor is not None else None,
        url=_url(obj),
    )
