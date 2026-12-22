"""Asset inventory for the assets server: shape, minimums and lookups (TASKS T5.1). Test-first.

The inventory is synthetic lab data. Its job is to describe the lab hosts and users, so the
real store's hosts must all be present. The real store is read with ``counts_by`` only.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from warden.ingest.event_store import EventStore
from warden.models.tools import AssetEntry, AssetInventory
from warden.paths import get_paths
from warden.tools.assets import AssetsError, load_inventory, lookup

REAL = get_paths()
INVENTORY = REAL.config / "assets.yaml"


@pytest.fixture(scope="module")
def inventory() -> AssetInventory:
    return load_inventory(INVENTORY)


def test_the_shipped_inventory_meets_the_task_minimums(inventory: AssetInventory) -> None:
    assert len(inventory.hosts) >= 15
    assert len(inventory.users) >= 10
    roles = [host.role for host in inventory.hosts]
    assert roles.count("domain_controller") == 1
    crown_jewels = [host for host in inventory.hosts if host.crown_jewel]
    assert len(crown_jewels) == 1
    assert crown_jewels[0].role == "database"


def test_every_host_in_the_real_event_store_is_in_the_inventory(inventory: AssetInventory) -> None:
    if not REAL.warden_db.exists():
        pytest.skip("no event store in data/ (run `warden data ingest`)")
    store_hosts = {name for name, _ in EventStore(REAL.warden_db).counts_by("host")}
    inventory_hosts = {host.name.casefold() for host in inventory.hosts}
    assert store_hosts, "the real store has no hosts"
    assert {name.casefold() for name in store_hosts} <= inventory_hosts


def test_names_are_unique_ignoring_case(inventory: AssetInventory) -> None:
    for entries in (inventory.hosts, inventory.users):
        names = [entry.name.casefold() for entry in entries]
        assert len(names) == len(set(names))


def test_a_name_outside_the_inventory_is_unknown_not_low(inventory: AssetInventory) -> None:
    record = lookup(inventory, "host", "NOT-IN-INVENTORY", handle="$H7")
    assert record.handle == "$H7"
    assert record.found is False
    assert record.criticality == "unknown"
    assert record.crown_jewel is False
    assert record.name is None
    assert record.owner is None


def test_lookup_ignores_case(inventory: AssetInventory) -> None:
    record = lookup(inventory, "host", "ws-fin-07", handle="$H1")
    assert record.found is True
    assert record.name == "WS-FIN-07"
    assert record.owner


def test_hosts_and_users_are_looked_up_in_their_own_lists(inventory: AssetInventory) -> None:
    assert lookup(inventory, "user", "WS-FIN-07", handle="$U1").found is False
    assert lookup(inventory, "user", "alice", handle="$U1").found is True


def test_the_crown_jewel_is_reported_as_one(inventory: AssetInventory) -> None:
    jewel = next(host for host in inventory.hosts if host.crown_jewel)
    record = lookup(inventory, "host", jewel.name, handle="$H2")
    assert record.crown_jewel is True
    assert record.criticality == "critical"


def test_duplicate_names_are_refused() -> None:
    entry = AssetEntry(name="dup", role="server", criticality="low", owner="x")
    with pytest.raises(ValidationError):
        AssetInventory(hosts=[entry, entry], users=[])


def test_a_missing_inventory_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(AssetsError):
        load_inventory(tmp_path / "absent.yaml")
