"""Invariants of the synthetic detection benchmark (FINAL LOCAL VS API EVALUATION).

The benchmark is ground truth for a measurement, so the tests pin what makes it a fair one: it is
deterministic, balanced at the alert level, free of label leakage, built only from documentation
IP ranges and ``.test`` domains, and every log line it writes parses through the real loaders.
The last tests run the REAL Sigma runner over the generated logs and check that the rules each
scenario was designed to trigger are exactly the rules that fire -- the one assumption the whole
alert-level balance rests on.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest

from warden.detection.alert_builder import run_detection
from warden.detection.families import load_families
from warden.detection.sigma_runner import load_rules
from warden.eval.synthetic_bench import (
    SSH_YEAR,
    build_benchmark,
    write_benchmark,
)
from warden.ingest.event_store import EventStore
from warden.ingest.loaders.apache_loader import load_apache
from warden.ingest.loaders.json_loader import load_json
from warden.ingest.loaders.ssh_loader import load_ssh
from warden.ingest.normalize import normalise_records
from warden.ingest.provenance import load_provenance
from warden.models.synthetic_bench import SyntheticBenchmark
from warden.paths import get_paths

MIN_SPACING = timedelta(minutes=20)
DOCUMENTATION_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]
PRIVATE_NET = ipaddress.ip_network("10.0.0.0/8")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
LABEL_WORDS = re.compile(r"malicious|benign|attacker|ground.?truth|scenario", re.IGNORECASE)


@pytest.fixture(scope="module")
def bench() -> SyntheticBenchmark:
    return build_benchmark()


@pytest.fixture(scope="module")
def written(bench: SyntheticBenchmark, tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("synthetic_bench")
    write_benchmark(bench, out)
    return out


def _log_lines(directory: Path) -> Iterator[str]:
    for name in ("sysmon_synthetic.jsonl", "auth_synthetic.log", "access_synthetic.log"):
        yield from (directory / name).read_text(encoding="utf-8").splitlines()


def test_build_is_deterministic_and_files_are_byte_identical(
    bench: SyntheticBenchmark, written: Path, tmp_path: Path
) -> None:
    assert build_benchmark() == bench
    second = tmp_path / "again"
    write_benchmark(build_benchmark(), second)
    names = sorted(p.name for p in written.iterdir())
    assert names  # the three logs and the ground-truth manifest
    for name in names:
        first_bytes = (written / name).read_bytes()
        assert (
            hashlib.sha256(first_bytes).digest()
            == hashlib.sha256((second / name).read_bytes()).digest()
        ), name


def test_alert_level_balance(bench: SyntheticBenchmark) -> None:
    alerting = [s for s in bench.scenarios if s.kind == "alerting"]
    malicious = sum(len(s.expected_rules) for s in alerting if s.label == "malicious")
    benign = sum(len(s.expected_rules) for s in alerting if s.label == "benign")
    assert malicious == benign
    assert malicious >= 16  # enough alerts for the confidence intervals to mean something
    assert all(s.expected_rules for s in alerting)


def test_scenario_kinds_and_their_labels(bench: SyntheticBenchmark) -> None:
    kinds = Counter(s.kind for s in bench.scenarios)
    assert kinds["rule_evasive"] == 4
    assert kinds["background"] >= 12
    for scenario in bench.scenarios:
        if scenario.kind == "rule_evasive":
            assert scenario.label == "malicious"
            assert scenario.expected_rules == ()
        if scenario.kind == "background":
            assert scenario.label == "benign"
            assert scenario.expected_rules == ()
        assert scenario.rationale.strip(), scenario.scenario_id
    assert len({s.scenario_id for s in bench.scenarios}) == len(bench.scenarios)


def test_every_host_rule_pair_is_unique(bench: SyntheticBenchmark) -> None:
    """Prior-alert evidence counts earlier alerts for the same (host, rule); a repeat would let
    one scenario's verdict leak into another's investigation."""
    pairs = [
        (s.host, rule)
        for s in bench.scenarios
        if s.kind == "alerting" and s.events[0].source != "apache"
        for rule in s.expected_rules
    ]
    assert len(pairs) == len(set(pairs))
    web = [
        rule
        for s in bench.scenarios
        if s.kind == "alerting" and s.events[0].source == "apache"
        for rule in s.expected_rules
    ]
    # the Apache loader records every host as "unknown", so web rules must not repeat either
    assert len(web) == len(set(web))


def test_scenarios_are_spaced_and_events_stay_inside_their_ten_minute_bucket(
    bench: SyntheticBenchmark,
) -> None:
    starts = sorted(s.start for s in bench.scenarios)
    assert all(b - a >= MIN_SPACING for a, b in pairwise(starts))
    for scenario in bench.scenarios:
        assert scenario.start.tzinfo is not None
        assert scenario.start.minute % 10 == 0
        assert scenario.start.second == 0
        # alerts group by (rule, host, 10-minute bucket): an alert stream must not straddle two
        assert max(e.offset_s for e in scenario.events) < 600, scenario.scenario_id
        assert scenario.start.year == SSH_YEAR


def test_hosts_come_from_the_asset_inventory(bench: SyntheticBenchmark) -> None:
    inventory = (get_paths().config / "assets.yaml").read_text(encoding="utf-8")
    for scenario in bench.scenarios:
        if scenario.events[0].source == "apache":
            continue  # the Apache loader has no host field and records "unknown"
        assert f"name: {scenario.host}\n" in inventory, scenario.host


def test_no_real_addresses_and_no_label_leakage(written: Path) -> None:
    for line in _log_lines(written):
        for token in IPV4.findall(line):
            address = ipaddress.ip_address(token)
            assert address in PRIVATE_NET or any(address in net for net in DOCUMENTATION_NETS), line
        assert LABEL_WORDS.search(line) is None, line
        for domain in re.findall(r"https?://([A-Za-z0-9.\-]+)", line):
            # sqlmap.org is only the literal scanner user-agent string; it is logged, never fetched
            assert domain.endswith(".test") or IPV4.fullmatch(domain) or domain == "sqlmap.org", (
                line
            )


def test_ground_truth_manifest_covers_every_line_exactly_once(
    bench: SyntheticBenchmark, written: Path
) -> None:
    truth = bench.event_owner()
    total = sum(len(s.events) for s in bench.scenarios)
    assert len(truth) == total
    assert set(truth.values()) == {s.scenario_id for s in bench.scenarios}
    assert sum(1 for _ in _log_lines(written)) == total


@pytest.fixture(scope="module")
def detection(written: Path, tmp_path_factory: pytest.TempPathFactory) -> tuple[Any, int, int]:
    """Real loaders -> real normalisation -> real Sigma + threshold detection, in a temp store.

    The production data directory is never opened; the provenance used here is the repository's
    own plus json-source rules for the three sensor keys the Sysmon JSON lines carry (the lab data
    reaches the same fields through the EVTX loader, where they are already sensor-generated)."""
    paths = get_paths()
    tmp = tmp_path_factory.mktemp("detect")
    provenance_yaml = (paths.config / "field_provenance.yaml").read_text(encoding="utf-8")
    patched = provenance_yaml.replace(
        "rules:\n",
        "rules:\n"
        '  - {source: json, path_glob: "EventID", tier: 0}\n'
        '  - {source: json, path_glob: "Computer", tier: 0}\n'
        '  - {source: json, path_glob: "Channel", tier: 0}\n',
        1,
    )
    provenance_file = tmp / "field_provenance.yaml"
    provenance_file.write_text(patched, encoding="utf-8")
    provenance = load_provenance(provenance_file)
    records = []
    hashes = {}
    malformed = 0
    for name, loader in (
        ("sysmon_synthetic.jsonl", load_json),
        ("auth_synthetic.log", lambda p: load_ssh(p, year=SSH_YEAR)),
        ("access_synthetic.log", load_apache),
    ):
        result = loader(written / name)
        records.extend(result.records)
        malformed += result.malformed
        hashes[name] = hashlib.sha256((written / name).read_bytes()).hexdigest()
    store = EventStore(tmp / "warden.sqlite")
    store.insert_events(normalise_records(records, config=provenance, source_sha256=hashes))
    run = run_detection(
        store,
        load_rules(paths.config / "sigma"),
        families=load_families(paths.config / "alert_families.yaml"),
    )
    return run, malformed, len(records)


@pytest.mark.slow
def test_every_line_parses_through_the_real_loaders(
    bench: SyntheticBenchmark, detection: tuple[Any, int, int]
) -> None:
    _, malformed, record_count = detection
    assert malformed == 0
    assert record_count == sum(len(s.events) for s in bench.scenarios)


# V1.5 added rules that fire on routine activity, as a SIEM's do. The scenarios were designed before
# them, so their alerts are listed here: every alert is still accounted for.
ROUTINE_ALERTS = {
    "G09_backup_key_login": ["SSH login succeeded"],
    "B14_ssh_admin_mistyped_password": ["SSH login succeeded"],
    "M10_ssh_bruteforce_then_login": [
        "SSH login succeeded",
        "SSH login succeeded after 5 or more failures from one source in 4 minutes",
    ],
}


@pytest.mark.slow
def test_real_rules_fire_exactly_where_each_scenario_was_designed_to(
    bench: SyntheticBenchmark, detection: tuple[Any, int, int]
) -> None:
    run, _, _ = detection
    # Threat hunting rules are broad on purpose (V1.6). The scenarios are about the other rules.
    hunting_dir = get_paths().config / "sigma" / "rules" / "threat-hunting"
    hunting = {str(rule.id) for rule in load_rules(hunting_dir)}
    owner = bench.event_owner()
    fired: dict[str, Counter[str]] = {s.scenario_id: Counter() for s in bench.scenarios}
    for alert in run.alerts:
        scenario_ids = {owner[event_id] for event_id in alert.trigger_event_ids}
        assert len(scenario_ids) == 1, (alert.rule_title, scenario_ids)  # no cross-scenario alert
        if alert.rule_id in hunting:
            continue
        fired[scenario_ids.pop()][alert.rule_title] += 1
    for scenario in bench.scenarios:
        expected = [*scenario.expected_rules, *ROUTINE_ALERTS.get(scenario.scenario_id, [])]
        assert sorted(fired[scenario.scenario_id]) == sorted(expected), scenario.scenario_id
        # one alert per rule per scenario: (rule, host, bucket) grouping, no accidental splits
        assert set(fired[scenario.scenario_id].values()) <= {1}, scenario.scenario_id


def test_benchmark_start_precedes_today() -> None:
    assert build_benchmark().scenarios[0].start < datetime(2026, 10, 26, tzinfo=UTC)
