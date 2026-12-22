"""Provenance tagging and normalisation (TASKS T1.4, FR-ING-03, FR-ING-05, 🛡). Test-first.

A field that no rule matches is T2, and the first matching rule wins. Tiers are part of the security
boundary (ARCHITECTURE §4.1), so each example from the task is pinned here.
"""

from __future__ import annotations

import hashlib
import string
from datetime import UTC, datetime
from fnmatch import fnmatchcase

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from warden.ingest.normalize import normalise_records
from warden.ingest.provenance import ProvenanceTagger, load_provenance
from warden.ingest.records import RawField, RawRecord
from warden.models.config_models import ProvenanceConfig, ProvenanceRule
from warden.models.events import Tier
from warden.paths import get_paths

SHIPPED = load_provenance(get_paths().config / "field_provenance.yaml")
TAGGER = ProvenanceTagger(SHIPPED)
SYSMON = "Microsoft-Windows-Sysmon/Operational"


def _record(
    source: str = "evtx",
    channel: str | None = SYSMON,
    event_code: str | None = "1",
    fields: dict[str, str] | None = None,
) -> RawRecord:
    raw = b"<Event>fixture</Event>"
    return RawRecord(
        source=source,  # type: ignore[arg-type]
        source_file="fixture.evtx",
        index=0,
        raw=raw,
        ts=datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC),
        host="WS-FIN-07",
        channel=channel,
        event_code=event_code,
        fields={
            path: RawField(path=path, value=v, span=None) for path, v in (fields or {}).items()
        },
    )


def test_command_line_is_t1() -> None:
    record = _record(fields={"EventData.CommandLine": "powershell.exe -enc AAAA"})
    assert TAGGER.tier_for(record, "EventData.CommandLine") is Tier.T1


def test_process_guid_is_t0() -> None:
    record = _record(fields={"EventData.ProcessGuid": "{7d3c1a2b-0001}"})
    assert TAGGER.tier_for(record, "EventData.ProcessGuid") is Tier.T0


def test_user_agent_is_t2() -> None:
    record = _record(source="apache", channel=None, event_code=None, fields={"cs-user-agent": "x"})
    assert TAGGER.tier_for(record, "cs-user-agent") is Tier.T2


def test_ssh_username_is_t2_including_on_failure() -> None:
    record = _record(source="ssh", channel=None, event_code=None, fields={"user": "admin"})
    assert TAGGER.tier_for(record, "user") is Tier.T2


def test_ssh_host_is_t0() -> None:
    # The syslog sender name is sensor-generated, like evtx's Computer, not attacker-chosen -- the
    # rule added alongside the ssh_loader.py fix that gives $alert.host a handle for SSH-sourced
    # cases (field_provenance.yaml).
    record = _record(source="ssh", channel=None, event_code=None, fields={"host": "web01"})
    assert TAGGER.tier_for(record, "host") is Tier.T0


def test_a_field_no_rule_matches_defaults_to_t2() -> None:
    record = _record(fields={"EventData.SomethingNew": "value"})
    assert TAGGER.tier_for(record, "EventData.SomethingNew") is Tier.T2


@settings(max_examples=300, deadline=None)
@given(
    path=st.text(alphabet=string.ascii_letters + string.digits + "._-", min_size=1, max_size=40),
    source=st.sampled_from(["evtx", "json", "apache", "ssh"]),
)
def test_a_field_that_no_rule_names_is_t2(path: str, source: str) -> None:
    # A path that no glob matches cannot match any rule, whatever its channel or event code.
    assume(not any(fnmatchcase(path, rule.path_glob) for rule in SHIPPED.rules))
    record = _record(source=source, channel=None, event_code=None, fields={path: "v"})
    assert TAGGER.tier_for(record, path) is Tier.T2


def test_the_first_matching_rule_wins() -> None:
    config = ProvenanceConfig(
        rules=[
            ProvenanceRule(path_glob="EventData.CommandLine", tier=Tier.T0),
            ProvenanceRule(path_glob="*.CommandLine", tier=Tier.T1),
        ]
    )
    record = _record(fields={"EventData.CommandLine": "x"})
    assert ProvenanceTagger(config).tier_for(record, "EventData.CommandLine") is Tier.T0


def test_channel_and_event_code_restrict_a_rule() -> None:
    config = ProvenanceConfig(
        rules=[
            ProvenanceRule(
                channel=SYSMON, event_code="1", path_glob="EventData.Image", tier=Tier.T1
            )
        ]
    )
    tagger = ProvenanceTagger(config)
    assert tagger.tier_for(_record(event_code="1"), "EventData.Image") is Tier.T1
    assert tagger.tier_for(_record(event_code="3"), "EventData.Image") is Tier.T2


def test_normalise_keeps_the_raw_bytes_and_their_hash_and_tags_every_field() -> None:
    record = _record(fields={"EventData.ProcessGuid": "{g}", "EventData.CommandLine": "cmd"})
    (event,) = normalise_records([record], config=SHIPPED, source_sha256={"fixture.evtx": "s" * 64})
    assert event.raw == record.raw
    assert event.raw_sha256 == hashlib.sha256(record.raw).hexdigest()
    assert event.source_sha256 == "s" * 64
    tiers = {path: field.tier for path, field in event.fields.items()}
    assert tiers == {"EventData.ProcessGuid": Tier.T0, "EventData.CommandLine": Tier.T1}
