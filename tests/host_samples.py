"""Made-up Windows events for the host layer's tests."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.host_signals import ExpertRule, ExpertRules


def start(image: str, command: str, parent: str, **more: str) -> NormalizedEvent:
    values = {"Image": image, "CommandLine": command, "ParentImage": parent, **more}
    return NormalizedEvent(
        event_id=hashlib.sha256(repr(values).encode()).hexdigest()[:32],
        source="evtx",
        source_file="sample.evtx",
        source_sha256="0" * 64,
        raw=b"x",
        raw_sha256=hashlib.sha256(b"x").hexdigest(),
        ts=datetime(2026, 1, 1, tzinfo=UTC),
        host="pc",
        channel="Microsoft-Windows-Sysmon/Operational",
        event_code="1",
        fields={
            f"EventData.{name}": FieldValue(
                handle=f"$F{n}", path=f"EventData.{name}", value=value, tier=Tier.T2, span=None
            )
            for n, (name, value) in enumerate(values.items(), 1)
        },
    )


def rules(where: str) -> ExpertRules:
    rule = ExpertRule(
        rule_id="r1",
        title="A known attack",
        author="somebody",
        level="high",
        tactics=("credential-access",),
        fields=("CommandLine",),
        where=where,
    )
    return ExpertRules(source="s", licence="l", version="v", left_out=(), rules=(rule,))


def hostile_starts() -> list[NormalizedEvent]:
    shell = "C:\\Windows\\System32\\cmd.exe"
    commands = ("whoami /all", "net user x /add", "reg save sam", "net group admins", "whoami")
    return [start(f"C:\\Users\\a\\t{n}.exe", text, shell) for n, text in enumerate(commands)]


def harmless_starts() -> list[NormalizedEvent]:
    service = "C:\\Windows\\System32\\services.exe"
    return [
        start(f"C:\\Program Files\\App{n}\\app.exe", f"app.exe --update {n}", service)
        for n in range(6)
    ]
