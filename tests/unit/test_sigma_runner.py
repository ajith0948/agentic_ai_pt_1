"""Sigma runner: rules compile, run and map to families; fixtures fire their rules (TASKS T1.7)."""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml
from sigma.collection import SigmaCollection
from typer.testing import CliRunner

from warden.canonical import sha256_hex
from warden.cli import app
from warden.detection.families import load_families
from warden.detection.sigma_runner import load_rules, run_rules
from warden.ingest.event_store import EventStore
from warden.ingest.loaders.apache_loader import load_apache
from warden.ingest.loaders.evtx_loader import load_evtx
from warden.ingest.loaders.json_loader import load_json
from warden.ingest.loaders.ssh_loader import load_ssh
from warden.ingest.normalize import normalise_records
from warden.ingest.provenance import load_provenance
from warden.models.events import NormalizedEvent
from warden.paths import WardenPaths, get_paths

P = get_paths()
MANIFEST: list[dict[str, Any]] = yaml.safe_load(
    (P.fixtures / "manifest.yaml").read_text(encoding="utf-8")
)["fixtures"]
FAMILIES = frozenset(
    {
        "powershell_execution",
        "credential_access",
        "suspicious_process_lolbin",
        "persistence",
        "web_attack",
        "auth_brute_force",
    }
)
HUNTING = P.config / "sigma" / "rules" / "threat-hunting"


def _curated_entries() -> list[tuple[str, str]]:
    entries = []
    for raw in (P.config / "sigma" / "curated.txt").read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].split()
        if line:
            entries.append((line[0], line[1]))
    return entries


def _events(entry: dict[str, Any], path: Path) -> list[NormalizedEvent]:
    kind = entry["ingest"]
    if kind == "evtx":
        result = load_evtx(path)
    elif kind == "json":
        result = load_json(path)
    elif kind == "apache":
        result = load_apache(path)
    else:
        result = load_ssh(path, year=entry["year"])
    return normalise_records(
        result.records,
        config=load_provenance(P.config / "field_provenance.yaml"),
        source_sha256={path.name: sha256_hex(path.read_bytes())},
    )


def _store(tmp_path: Path, events: list[NormalizedEvent]) -> EventStore:
    store = EventStore(tmp_path / "scratch.sqlite")
    store.insert_events(events)
    return store


def _fired(store: EventStore) -> set[str]:
    results = run_rules(
        store,
        load_rules(P.config / "sigma"),
        families=load_families(P.config / "alert_families.yaml"),
    )
    errors = [result.title for result in results if result.error]
    assert not errors, errors
    return {result.rule_id for result in results if result.hits}


def _check(entry: dict[str, Any], path: Path, tmp_path: Path) -> None:
    fired = _fired(_store(tmp_path, _events(entry, path)))
    expected = set(entry["expect"])
    if expected:
        assert expected <= fired, f"{entry['file']}: missing {sorted(expected - fired)}"
    else:
        # Threat hunting rules are broad on purpose (V1.6): "expect nothing" is about the rest.
        noisy = {str(rule.id) for rule in load_rules(HUNTING)}
        assert fired - noisy == set(), f"{entry['file']}: unexpected hits {sorted(fired - noisy)}"


@pytest.mark.parametrize(
    "entry",
    [entry for entry in MANIFEST if not entry.get("download")],
    ids=lambda entry: entry["file"],
)
def test_committed_fixtures_fire_their_expected_rules(
    entry: dict[str, Any], tmp_path: Path
) -> None:
    _check(entry, P.fixtures / entry["file"], tmp_path)


@pytest.mark.parametrize(
    "entry",
    [entry for entry in MANIFEST if entry.get("download")],
    ids=lambda entry: entry["file"],
)
def test_downloaded_attack_samples_fire_their_expected_rules(
    entry: dict[str, Any], tmp_path: Path
) -> None:
    path = P.raw / entry["file"]
    if not path.exists():
        pytest.skip("run `uv run warden data download --minimal` to fetch the samples")
    _check(entry, path, tmp_path)


def test_every_curated_rule_compiles_and_runs_without_error_on_an_empty_store(
    tmp_path: Path,
) -> None:
    results = run_rules(
        EventStore(tmp_path / "empty.sqlite"),
        load_rules(P.config / "sigma"),
        families=load_families(P.config / "alert_families.yaml"),
    )
    assert len(results) == len(_curated_entries())
    assert [result.title for result in results if result.error] == []
    assert all(result.hits == 0 for result in results)


def test_the_curated_list_holds_at_least_forty_sigmahq_rules() -> None:
    sigma_rules = [rel for _, rel in _curated_entries() if rel.startswith("rules/")]
    assert len(sigma_rules) >= 40


def test_the_rules_folder_mirrors_the_curated_list_exactly() -> None:
    curated = {
        Path(rel.removeprefix("rules/"))
        for _, rel in _curated_entries()
        if rel.startswith("rules/")
    }
    on_disk = {
        path.relative_to(P.config / "sigma" / "rules")
        for path in (P.config / "sigma" / "rules").rglob("*.yml")
    }
    assert on_disk == curated


def test_every_compiling_threat_hunting_windows_rule_is_curated(tmp_path: Path) -> None:
    """V1.6: the hunting rules are chosen by one criterion, never by their hit counts."""
    archive = P.raw / "sigma" / "sigma-r2026-07-01.zip"
    if not archive.exists():
        pytest.skip("run `uv run warden data download` to fetch the Sigma archive")
    compiling = set()
    with zipfile.ZipFile(archive) as bundle:
        prefix = bundle.namelist()[0].split("/", 1)[0] + "/"
        for name in bundle.namelist():
            rel = name.removeprefix(prefix)
            if not (rel.startswith("rules-threat-hunting/windows/") and rel.endswith(".yml")):
                continue
            text = bundle.read(name).decode("utf-8")
            rules = SigmaCollection.from_yaml(text).rules
            results = run_rules(EventStore(tmp_path / "e.sqlite"), rules, families={})
            if "|cased" not in text and not any(result.error for result in results):
                compiling.add(rel)
    curated = {
        rel.replace("rules/threat-hunting/", "rules-threat-hunting/", 1)
        for _, rel in _curated_entries()
        if rel.startswith("rules/threat-hunting/")
    }
    assert curated == compiling


def test_no_curated_rule_uses_a_cased_modifier_or_is_a_correlation_rule() -> None:
    for folder in ("rules", "custom"):
        for path in (P.config / "sigma" / folder).rglob("*.yml"):
            text = path.read_text(encoding="utf-8")
            assert "|cased" not in text, path.name
            for rule in SigmaCollection.from_yaml(text).rules:
                assert type(rule).__name__ == "SigmaRule", path.name


def test_every_loaded_rule_has_exactly_one_of_the_six_families() -> None:
    rule_ids = {str(rule.id) for rule in load_rules(P.config / "sigma")}
    families = load_families(P.config / "alert_families.yaml")
    assert set(families) == rule_ids
    assert set(families.values()) == FAMILIES


def test_a_rule_on_a_field_no_event_has_matches_nothing_and_does_not_fail(tmp_path: Path) -> None:
    text = """
title: Unseen Field
id: 0d6c1f2a-3b4c-4d5e-8f70-1a2b3c4d5e6f
logsource:
    product: linux
    service: sshd
detection:
    selection:
        NeverSeenField: 'x'
    condition: selection
"""
    (rule,) = SigmaCollection.from_yaml(text).rules
    (result,) = run_rules(EventStore(tmp_path / "s.sqlite"), [rule], families={})
    assert result.error is None
    assert result.hits == 0


def test_a_rule_on_a_field_that_cannot_be_a_column_reports_an_error(tmp_path: Path) -> None:
    text = """
title: Unsafe Field
id: 1e7d2a3b-4c5d-4e6f-9a81-2b3c4d5e6f70
logsource:
    product: linux
    service: sshd
detection:
    selection:
        '@timestamp': 'x'
    condition: selection
"""
    (rule,) = SigmaCollection.from_yaml(text).rules
    (result,) = run_rules(EventStore(tmp_path / "s.sqlite"), [rule], families={})
    assert result.error is not None
    assert result.hits == 0


def test_detect_dry_run_prints_per_rule_hit_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = WardenPaths(root=P.root, data=tmp_path / "data", approver_key_dir=tmp_path / "keys")
    monkeypatch.setattr("warden.cli.get_paths", lambda: paths)
    entry = next(item for item in MANIFEST if item["file"] == "ssh/auth.log")
    EventStore(paths.warden_db).insert_events(_events(entry, P.fixtures / entry["file"]))
    result = CliRunner().invoke(app, ["detect", "--dry-run"])
    assert result.exit_code == 0, result.output
    assert "SSH Failed Password Attempt" in result.output
    assert " rules, " in result.output
