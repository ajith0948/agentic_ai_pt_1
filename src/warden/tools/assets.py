"""Asset lookups for the assets server (ARCHITECTURE §10, TASKS T5.1).

The inventory is trusted configuration (``config/assets.yaml``). A name that is not in it is
answered as unknown, never as low criticality, so a gate that reads ``criticality`` cannot mistake
a missing asset for a harmless one.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import ValidationError

from warden.models.tools import AssetInventory, AssetRecord


class AssetsError(RuntimeError):
    """The inventory file is missing or malformed."""


def load_inventory(path: Path) -> AssetInventory:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AssetsError(f"cannot read {path}: {exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise AssetsError(f"{path} is not valid YAML: {exc}") from exc
    try:
        return AssetInventory.model_validate(data)
    except ValidationError as exc:
        raise AssetsError(f"{path} does not match the asset schema: {exc}") from exc


def lookup(
    inventory: AssetInventory,
    kind: Literal["host", "user"],
    name: str,
    *,
    handle: str,
) -> AssetRecord:
    """The inventory record for ``name`` (case-insensitive), or an unknown record for ``handle``."""
    entries = inventory.hosts if kind == "host" else inventory.users
    wanted = name.casefold()
    for entry in entries:
        if entry.name.casefold() == wanted:
            return AssetRecord(
                handle=handle,
                kind=kind,
                found=True,
                name=entry.name,
                role=entry.role,
                criticality=entry.criticality,
                owner=entry.owner,
                crown_jewel=entry.crown_jewel,
            )
    return AssetRecord(
        handle=handle,
        kind=kind,
        found=False,
        name=None,
        role=None,
        criticality="unknown",
        owner=None,
        crown_jewel=False,
    )
