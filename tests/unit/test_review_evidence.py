"""``eval.review_evidence``: tracing a candidate alert to its stored events, redaction, and the
reviewer-facing Markdown report (REQUIREMENTS §6.2, TASKS T9.1, docs/labeling_guide.md).
"""

from __future__ import annotations

import csv
import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from warden.eval.review_evidence import (
    MAX_CHILD_PROCESSES,
    ReviewEvidenceError,
    build_alert_evidence,
    load_candidates,
    redact,
    render_evidence_markdown,
    run_export_evidence,
)
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.models.review_evidence import (
    AlertReviewEvidence,
    ReviewChildProcess,
    ReviewContextBreakdown,
    ReviewEvent,
    ReviewField,
)

BASE = datetime(2026, 10, 17, 9, 0, tzinfo=UTC)


def _field(path: str, value: str, tier: Tier = Tier.T1) -> FieldValue:
    return FieldValue(handle="$F0", path=path, value=value, tier=tier)


def _event(
    event_id: str,
    *,
    source: str = "evtx",
    source_file: str = "sample.evtx",
    ts: datetime = BASE,
    channel: str | None = "Microsoft-Windows-Sysmon/Operational",
    event_code: str | None = "1",
    fields: dict[str, FieldValue] | None = None,
) -> NormalizedEvent:
    raw = event_id.encode()
    return NormalizedEvent(
        event_id=event_id,
        source=source,
        source_file=source_file,
        source_sha256="0" * 64,
        raw=raw,
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        ts=ts,
        host="HOST-1",
        channel=channel,
        event_code=event_code,
        fields=fields or {},
    )


def _alert(
    alert_id: str = "a" * 32,
    *,
    trigger_event_ids: list[str],
    context_event_ids: list[str],
) -> Alert:
    return Alert(
        alert_id=alert_id,
        rule_id="r1",
        rule_title="Test rule",
        rule_level="high",
        rule_tags=["attack.t1059.001"],
        family="powershell_execution",
        host="HOST-1",
        first_seen=BASE,
        last_seen=BASE,
        trigger_event_ids=trigger_event_ids,
        context_event_ids=context_event_ids,
    )


# --- redact --------------------------------------------------------------------------------


def test_redact_masks_a_literal_password_assignment() -> None:
    assert redact("cmd /c net user admin password=hunter2") == "cmd /c net user admin [REDACTED]"


def test_redact_masks_a_bearer_token() -> None:
    assert redact("Authorization: Bearer abc.def.ghi") == "[REDACTED]"


def test_redact_masks_an_aws_access_key_id() -> None:
    assert redact("key=AKIAABCDEFGHIJKLMNOP") == "key=[REDACTED]"


def test_redact_masks_a_private_key_header() -> None:
    # Built by concatenation so this line's own source text is not itself a PEM header -- the
    # exact thing being tested -- mirroring tests/unit/test_doctor.py's FAKE_GOOGLE/FAKE_GROQ
    # convention. A literal header here would make `warden doctor`'s secret scan fail on this file.
    header = "-----BEGIN " + "RSA PRIVATE KEY" + "-----"
    assert redact(f"{header}\nMIIB...") == "[REDACTED]\nMIIB..."


def test_redact_leaves_a_credential_prompting_mechanism_alone() -> None:
    value = "powershell -command PromptForCredential('Windows Security Update', '', $u, $d)"
    assert redact(value) == value


def test_redact_does_not_treat_publickeytoken_as_a_token_secret() -> None:
    value = "System.Management.Automation, Version=0.0.0.0, PublicKeyToken=cb1364609f40a1dc"
    assert redact(value) == value


# --- build_alert_evidence ------------------------------------------------------------------


def test_build_alert_evidence_separates_immediate_lineage_from_the_rest_of_the_window(
    tmp_path: Path,
) -> None:
    store = EventStore(tmp_path / "warden.sqlite")
    trigger = _event(
        "trig-1",
        fields={
            "EventData.ProcessGuid": _field("EventData.ProcessGuid", "{guid-self}", Tier.T0),
            "EventData.ParentProcessGuid": _field(
                "EventData.ParentProcessGuid", "{guid-parent}", Tier.T0
            ),
            "EventData.CommandLine": _field("EventData.CommandLine", "whoami /all"),
        },
    )
    parent_launch = _event(
        "parent-1",
        ts=BASE - timedelta(minutes=1),
        fields={"EventData.ProcessGuid": _field("EventData.ProcessGuid", "{guid-parent}", Tier.T0)},
    )
    self_network = _event(
        "self-net-1",
        ts=BASE + timedelta(seconds=5),
        event_code="3",
        fields={"EventData.ProcessGuid": _field("EventData.ProcessGuid", "{guid-self}", Tier.T0)},
    )
    children = [
        _event(
            f"child-{i}",
            ts=BASE + timedelta(seconds=i + 1),
            fields={
                "EventData.ParentProcessGuid": _field(
                    "EventData.ParentProcessGuid", "{guid-self}", Tier.T0
                ),
                "EventData.Image": _field("EventData.Image", f"C:\\child{i}.exe", Tier.T1),
                "EventData.CommandLine": _field(
                    "EventData.CommandLine", f"child{i}.exe /run", Tier.T1
                ),
            },
        )
        for i in range(MAX_CHILD_PROCESSES + 3)
    ]
    unrelated = _event(
        "unrelated-1", event_code="11", fields={}, channel="Microsoft-Windows-Sysmon/Operational"
    )

    context_ids = [parent_launch.event_id, self_network.event_id, unrelated.event_id] + [
        c.event_id for c in children
    ]
    store.insert_events([trigger, parent_launch, self_network, unrelated, *children])
    alert = _alert(trigger_event_ids=["trig-1"], context_event_ids=context_ids)

    evidence = build_alert_evidence(alert, store, "needs a human label")

    assert [event.event_id for event in evidence.trigger_events] == ["trig-1"]
    assert [event.event_id for event in evidence.parent_processes] == ["parent-1"]
    assert [event.event_id for event in evidence.self_process_events] == ["self-net-1"]
    assert len(evidence.child_processes) == MAX_CHILD_PROCESSES
    assert evidence.child_processes_omitted == 3
    assert [child.image for child in evidence.child_processes[:2]] == [
        "C:\\child0.exe",
        "C:\\child1.exe",
    ]
    assert evidence.context_breakdown == [
        ReviewContextBreakdown(
            source="evtx", channel="Microsoft-Windows-Sysmon/Operational", event_code="11", count=1
        )
    ]
    assert evidence.missing_trigger_event_ids == []
    assert evidence.missing_context_event_ids == []


def test_build_alert_evidence_reports_missing_event_ids_without_crashing(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "warden.sqlite")
    trigger = _event("trig-1")
    store.insert_events([trigger])
    alert = _alert(trigger_event_ids=["trig-1", "trig-ghost"], context_event_ids=["ctx-ghost"])

    evidence = build_alert_evidence(alert, store, "reason")

    assert evidence.missing_trigger_event_ids == ["trig-ghost"]
    assert evidence.missing_context_event_ids == ["ctx-ghost"]
    assert [event.event_id for event in evidence.trigger_events] == ["trig-1"]


def test_build_alert_evidence_falls_back_to_a_plain_count_without_a_process_guid(
    tmp_path: Path,
) -> None:
    """Non-Windows sources (apache/ssh/json) carry no ProcessGuid -- everything in the context
    window is counted, never silently dropped, never forced into a process-tree shape."""
    store = EventStore(tmp_path / "warden.sqlite")
    trigger = _event("trig-1", source="apache", channel=None, event_code=None)
    other = _event("ctx-1", source="apache", channel=None, event_code=None)
    store.insert_events([trigger, other])
    alert = _alert(trigger_event_ids=["trig-1"], context_event_ids=["ctx-1"])

    evidence = build_alert_evidence(alert, store, "reason")

    assert evidence.parent_processes == []
    assert evidence.self_process_events == []
    assert evidence.child_processes == []
    assert evidence.context_breakdown == [
        ReviewContextBreakdown(source="apache", channel=None, event_code=None, count=1)
    ]


def test_build_alert_evidence_redacts_field_values(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "warden.sqlite")
    trigger = _event(
        "trig-1",
        fields={
            "EventData.CommandLine": _field(
                "EventData.CommandLine", "net use \\\\host /user:admin password=hunter2"
            )
        },
    )
    store.insert_events([trigger])
    alert = _alert(trigger_event_ids=["trig-1"], context_event_ids=[])

    evidence = build_alert_evidence(alert, store, "reason")

    (field,) = evidence.trigger_events[0].fields
    assert field.value == "net use \\\\host /user:admin [REDACTED]"


# --- load_candidates ------------------------------------------------------------------------


def test_load_candidates_reads_alert_id_and_reason_in_file_order(tmp_path: Path) -> None:
    path = tmp_path / "candidates.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["alert_id", "reviewer_id", "label", "note", "auto_label_reason"])
        writer.writerow(["A2", "", "", "", "reason two"])
        writer.writerow(["A1", "", "", "", "reason one"])

    assert load_candidates(path) == [("A2", "reason two"), ("A1", "reason one")]


def test_load_candidates_rejects_a_header_missing_alert_id(tmp_path: Path) -> None:
    path = tmp_path / "candidates.csv"
    path.write_text("reviewer_id,label,note\n", encoding="utf-8")
    with pytest.raises(ReviewEvidenceError):
        load_candidates(path)


def test_load_candidates_rejects_a_blank_alert_id(tmp_path: Path) -> None:
    path = tmp_path / "candidates.csv"
    path.write_text("alert_id,auto_label_reason\n,why\n", encoding="utf-8")
    with pytest.raises(ReviewEvidenceError):
        load_candidates(path)


def test_load_candidates_surfaces_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ReviewEvidenceError):
        load_candidates(tmp_path / "does_not_exist.csv")


# --- render_evidence_markdown -------------------------------------------------------------


def _minimal_evidence(**overrides: object) -> AlertReviewEvidence:
    defaults: dict[str, object] = dict(
        alert_id="a" * 32,
        rule_id="r1",
        rule_title="Test rule",
        rule_level="high",
        rule_tags=["attack.t1059.001"],
        family="powershell_execution",
        host="HOST-1",
        first_seen=BASE,
        last_seen=BASE,
        auto_label_reason="source is malicious but has no verified ATT&CK technique on file yet",
        trigger_events=[
            ReviewEvent(
                event_id="trig-1",
                ts=BASE,
                source="evtx",
                source_file="sample.evtx",
                channel="Microsoft-Windows-Sysmon/Operational",
                event_code="1",
                fields=[
                    ReviewField(path="EventData.CommandLine", value="whoami /all", tier=Tier.T1)
                ],
            )
        ],
    )
    defaults.update(overrides)
    return AlertReviewEvidence.model_validate(defaults)


def test_render_evidence_markdown_includes_the_alert_and_its_trigger_field() -> None:
    report = render_evidence_markdown([_minimal_evidence()], [], "2026-10-17T00:00:00+00:00")
    assert "a" * 32 in report
    assert "Test rule" in report
    assert "whoami /all" in report
    assert "All event ids referenced by this alert were found in the event store." in report


def test_render_evidence_markdown_notes_a_missing_parent_process() -> None:
    report = render_evidence_markdown(
        [_minimal_evidence(self_process_events=[_minimal_evidence().trigger_events[0]])],
        [],
        "now",
    )
    assert "Parent process launch not present in the recorded context window" in report


def test_render_evidence_markdown_reports_omitted_children_and_the_context_breakdown() -> None:
    evidence = _minimal_evidence(
        child_processes=[
            ReviewChildProcess(
                event_id="c1", ts=BASE, image="C:\\c.exe", command_line="c.exe | more", user="u"
            )
        ],
        child_processes_omitted=4,
        context_breakdown=[
            ReviewContextBreakdown(source="evtx", channel="chan", event_code="11", count=9)
        ],
    )
    report = render_evidence_markdown([evidence], [], "now")
    assert "plus 4 further direct child process(es) not shown" in report
    assert "c.exe \\| more" in report  # pipe escaped so it can't break the table
    assert "9 event(s), not shown individually" in report


def test_render_evidence_markdown_lists_missing_event_ids_per_alert() -> None:
    evidence = _minimal_evidence(
        missing_trigger_event_ids=["trig-ghost"], missing_context_event_ids=["ctx-ghost"]
    )
    report = render_evidence_markdown([evidence], [], "now")
    assert "`trig-ghost` (trigger)" in report
    assert "`ctx-ghost` (context)" in report


def test_render_evidence_markdown_reports_alerts_not_found_in_the_store() -> None:
    report = render_evidence_markdown([], ["ghost-alert"], "now")
    assert "## Alerts not found" in report
    assert "`ghost-alert`" in report
    assert "**alert not found in event store**" in report


# --- run_export_evidence (end to end against a real EventStore) ----------------------------


def test_run_export_evidence_covers_a_found_alert_and_reports_an_unfound_one(
    tmp_path: Path,
) -> None:
    store = EventStore(tmp_path / "warden.sqlite")
    trigger = _event(
        "trig-1",
        fields={"EventData.CommandLine": _field("EventData.CommandLine", "whoami /all")},
    )
    store.insert_events([trigger])
    store.store_alerts([_alert("found" * 8, trigger_event_ids=["trig-1"], context_event_ids=[])])

    candidates = tmp_path / "review_candidates.csv"
    with candidates.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["alert_id", "auto_label_reason"])
        writer.writerow(["found" * 8, "needs review"])
        writer.writerow(["missing" * 4, "needs review"])

    report, not_found = run_export_evidence(candidates, store, generated_at="now")

    assert not_found == ["missing" * 4]
    assert "found" * 8 in report
    assert "whoami /all" in report
    assert "missing" * 4 in report
    assert "## Alerts not found" in report
