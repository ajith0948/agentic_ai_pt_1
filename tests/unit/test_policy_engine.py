"""Policy loading, validation and action catalogue (TASKS T2.6, FR-GOV-01/02, NFR-04)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from warden.governance.policy_engine import PolicyError, load_policy
from warden.paths import get_paths

VALID_POLICY = """
version: "1"
auto_execute_enabled: false
thresholds:
  contain_threshold: 0.85
  escalate_threshold: 0.40
  benign_close_threshold: 0.70
slots:
  malicious:
    corroboration: 0.30
    trusted_anchor: 0.20
    knowledge_grounding: 0.15
    external_corroboration: 0.20
    integrity: 0.15
  benign:
    trusted_benign_anchor: 0.5
    no_malicious_behaviors: 0.3
    context_match: 0.2
actions:
  - {name: add_to_watchlist, tier: 0, reversible: true}
  - {name: isolate_host, tier: 3, reversible: true}
crown_jewel_roles: [domain_controller]
internal_cidrs: ["10.0.0.0/8"]
"""


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "policy.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_valid_policy_loads_and_hash_is_the_sha256_of_the_file(tmp_path: Path) -> None:
    path = _write(tmp_path, VALID_POLICY)
    loaded = load_policy(path)
    assert loaded.config.thresholds.contain_threshold == 0.85
    assert loaded.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()


def test_bad_weights_stop_startup_with_a_clear_message(tmp_path: Path) -> None:
    broken = VALID_POLICY.replace("integrity: 0.15", "integrity: 0.50")
    with pytest.raises(PolicyError, match=r"sum to 1\.0"):
        load_policy(_write(tmp_path, broken))


def test_unknown_tier_is_rejected(tmp_path: Path) -> None:
    broken = VALID_POLICY.replace("tier: 3", "tier: 9")
    with pytest.raises(PolicyError):
        load_policy(_write(tmp_path, broken))


def test_malformed_yaml_is_a_policy_error_not_a_crash(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="not valid YAML"):
        load_policy(_write(tmp_path, "version: [unclosed"))


def test_duplicate_action_names_are_rejected(tmp_path: Path) -> None:
    broken = VALID_POLICY.replace("add_to_watchlist", "isolate_host")
    with pytest.raises(PolicyError, match="unique"):
        load_policy(_write(tmp_path, broken))


def test_unknown_action_lookup_returns_none(tmp_path: Path) -> None:
    loaded = load_policy(_write(tmp_path, VALID_POLICY))
    assert loaded.config.action("format_disk") is None


def test_shipped_policy_is_valid() -> None:
    loaded = load_policy(get_paths().config / "policy.yaml")
    assert loaded.config.version


def test_shipped_policy_has_architecture_action_catalogue() -> None:
    config = load_policy(get_paths().config / "policy.yaml").config
    expected = {
        "add_to_watchlist": (0, True),
        "block_external_ip": (1, True),
        "kill_process": (2, False),
        "quarantine_file": (2, True),
        "disable_account": (3, True),
        "isolate_host": (3, True),
    }
    actual = {action.name: (action.tier, action.reversible) for action in config.actions}
    assert actual == expected


def test_shipped_policy_disables_auto_execution_by_default() -> None:
    """NFR-04: the demo may flip this for tier-0 actions only, never the shipped default."""
    assert load_policy(get_paths().config / "policy.yaml").config.auto_execute_enabled is False


def test_shipped_policy_crown_jewel_roles_match_architecture() -> None:
    config = load_policy(get_paths().config / "policy.yaml").config
    assert set(config.crown_jewel_roles) == {"domain_controller", "database", "payment"}
