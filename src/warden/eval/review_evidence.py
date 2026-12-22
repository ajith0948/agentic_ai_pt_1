"""Human-reviewer evidence export for WARDEN-Bench candidate alerts (REQUIREMENTS §6.2, TASKS
T9.1, docs/labeling_guide.md): `warden eval export-evidence` traces every alert in a candidates
CSV (`eval export-candidates`'s output, by default) back to its stored events and writes a
reviewer-friendly Markdown report -- never a label, never an invented ATT&CK mapping (CLAUDE.md
rule 3 and REQUIREMENTS §6.2 both reserve that to a human).

A triggering process's recorded context window can run into the hundreds of events (ARCHITECTURE
§15's process-tree context; an Atomic Red Team harness run spawns enormously more descendants than
the alert's own rule cares about). Dumping all of it would make the report unreadable, so only the
alert's own trigger event(s) and its *immediate* process lineage (its own other events, its direct
parent's launch, its direct children) are shown in full; everything else is an honest count, broken
down by event type, in `ReviewContextBreakdown` -- never silently dropped, never summarised away.
"""

from __future__ import annotations

import csv
import re
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.events import NormalizedEvent
from warden.models.review_evidence import (
    AlertReviewEvidence,
    ReviewChildProcess,
    ReviewContextBreakdown,
    ReviewEvent,
    ReviewField,
)

MAX_CHILD_PROCESSES = 15
_NULL_GUID = "{00000000-0000-0000-0000-000000000000}"
_GUID_PATH = "EventData.ProcessGuid"
_PARENT_GUID_PATH = "EventData.ParentProcessGuid"
_PROCESS_CREATE_EVENT_CODE = "1"

# Matches an obvious credential-like substring -- a literal secret value, not a mechanism's name
# (e.g. "PromptForCredential" is left alone; "password=hunter2" is not). Conservative on purpose:
# this report's whole point is giving reviewers real command-line/process evidence, not a sanitised
# summary, so only unambiguous secret-shaped text is masked.
_SECRET_PATTERN = re.compile(
    r"(?<![A-Za-z])(password|passwd|pwd)\s*[:=]\s*\S+"
    r"|(?<![A-Za-z])(secret|apikey|api_key|access_key|client_secret)\s*[:=]\s*\S+"
    r"|(?<![A-Za-z])token\s*[:=]\s*\S+"
    r"|authorization:\s*bearer\s+\S+"
    r"|-----BEGIN (RSA|OPENSSH|PRIVATE|DSA|EC) (PRIVATE )?KEY-----"
    r"|AKIA[0-9A-Z]{16}",
    re.IGNORECASE,
)


class ReviewEvidenceError(RuntimeError):
    """A candidates CSV is malformed, or names an alert the event store doesn't have."""


def redact(value: str) -> str:
    """Mask obvious credential-like substrings. Everything else passes through unchanged: this
    report is for human reviewers, not a privileged LLM prompt (ARCHITECTURE §6 governs *that*
    boundary, not this one -- see the module docstring), so it needs real evidence, not a safe
    summary."""
    return _SECRET_PATTERN.sub("[REDACTED]", value)


def _review_event(event: NormalizedEvent) -> ReviewEvent:
    return ReviewEvent(
        event_id=event.event_id,
        ts=event.ts,
        source=event.source,
        source_file=event.source_file,
        channel=event.channel,
        event_code=event.event_code,
        fields=[
            ReviewField(path=path, value=redact(field.value), tier=field.tier)
            for path, field in sorted(event.fields.items())
        ],
    )


def _field_value(event: NormalizedEvent, path: str) -> str | None:
    field = event.fields.get(path)
    return None if field is None else redact(field.value)


def _process_guids(events: Sequence[NormalizedEvent], path: str) -> set[str]:
    guids: set[str] = set()
    for event in events:
        field = event.fields.get(path)
        if field is not None and field.value != _NULL_GUID:
            guids.add(field.value)
    return guids


def build_alert_evidence(
    alert: Alert, store: EventStore, auto_label_reason: str
) -> AlertReviewEvidence:
    """Trace one alert to its stored trigger and context events, and split the context into the
    alert's own immediate process lineage (shown in full) versus everything else (counted only).
    """
    trigger_events = store.normalized_events(alert.trigger_event_ids)
    context_events = store.normalized_events(alert.context_event_ids)
    found_trigger_ids = {event.event_id for event in trigger_events}
    found_context_ids = {event.event_id for event in context_events}

    trigger_guids = _process_guids(trigger_events, _GUID_PATH)
    parent_guids = _process_guids(trigger_events, _PARENT_GUID_PATH)

    parent_events: list[NormalizedEvent] = []
    self_events: list[NormalizedEvent] = []
    child_events: list[NormalizedEvent] = []
    shown_ids: set[str] = set()

    if trigger_guids:
        for event in context_events:
            guid = _field_value(event, _GUID_PATH)
            parent_guid = _field_value(event, _PARENT_GUID_PATH)
            if guid is not None and guid in trigger_guids:
                self_events.append(event)
                shown_ids.add(event.event_id)
            elif (
                guid is not None
                and guid in parent_guids
                and event.event_code == _PROCESS_CREATE_EVENT_CODE
            ):
                parent_events.append(event)
                shown_ids.add(event.event_id)
            elif parent_guid is not None and parent_guid in trigger_guids:
                child_events.append(event)
                shown_ids.add(event.event_id)

    child_events.sort(key=lambda event: (event.ts, event.event_id))
    shown_children = child_events[:MAX_CHILD_PROCESSES]
    omitted = len(child_events) - len(shown_children)

    remaining = [event for event in context_events if event.event_id not in shown_ids]
    breakdown_counts = Counter(
        (event.source, event.channel, event.event_code) for event in remaining
    )
    breakdown = [
        ReviewContextBreakdown(source=source, channel=channel, event_code=event_code, count=count)
        for (source, channel, event_code), count in sorted(
            breakdown_counts.items(),
            key=lambda item: (item[0][0], item[0][1] or "", item[0][2] or ""),
        )
    ]

    return AlertReviewEvidence(
        alert_id=alert.alert_id,
        rule_id=alert.rule_id,
        rule_title=alert.rule_title,
        rule_level=alert.rule_level,
        rule_tags=alert.rule_tags,
        family=alert.family,
        host=alert.host,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        auto_label_reason=auto_label_reason,
        trigger_events=[
            _review_event(event)
            for event in sorted(trigger_events, key=lambda event: (event.ts, event.event_id))
        ],
        parent_processes=[
            _review_event(event)
            for event in sorted(parent_events, key=lambda event: (event.ts, event.event_id))
        ],
        self_process_events=[
            _review_event(event)
            for event in sorted(self_events, key=lambda event: (event.ts, event.event_id))
        ],
        child_processes=[
            ReviewChildProcess(
                event_id=event.event_id,
                ts=event.ts,
                image=_field_value(event, "EventData.Image"),
                command_line=_field_value(event, "EventData.CommandLine"),
                user=_field_value(event, "EventData.User"),
            )
            for event in shown_children
        ],
        child_processes_omitted=omitted,
        context_breakdown=breakdown,
        missing_trigger_event_ids=sorted(set(alert.trigger_event_ids) - found_trigger_ids),
        missing_context_event_ids=sorted(set(alert.context_event_ids) - found_context_ids),
    )


def load_candidates(path: Path) -> list[tuple[str, str]]:
    """``(alert_id, auto_label_reason)`` pairs, in file order, from a candidates CSV written by
    ``eval export-candidates`` (or any CSV sharing its header)."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReviewEvidenceError(f"could not read {path}: {exc}") from exc
    reader = csv.DictReader(text.splitlines())
    if reader.fieldnames is None or "alert_id" not in reader.fieldnames:
        raise ReviewEvidenceError(
            f"{path.name}: header must include 'alert_id', got {reader.fieldnames}"
        )
    rows: list[tuple[str, str]] = []
    for line_number, row in enumerate(reader, start=2):  # the header occupies line 1
        alert_id = (row.get("alert_id") or "").strip()
        if not alert_id:
            raise ReviewEvidenceError(f"{path.name}:{line_number}: alert_id is required")
        rows.append((alert_id, (row.get("auto_label_reason") or "").strip()))
    return rows


def _field_table(fields: Sequence[ReviewField]) -> str:
    lines = ["| Field | Value | Tier |", "|---|---|---|"]
    for field in fields:
        value = field.value.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| `{field.path}` | `{value}` | T{int(field.tier)} |")
    return "\n".join(lines)


def _event_block(heading: str, event: ReviewEvent) -> str:
    return (
        f"**{heading}** -- `{event.event_id}` (source `{event.source}` / `{event.source_file}`, "
        f"channel `{event.channel}`, EventID `{event.event_code}`, {event.ts.isoformat()})\n\n"
        f"{_field_table(event.fields)}"
    )


def render_evidence_markdown(
    evidences: Sequence[AlertReviewEvidence], not_found_alert_ids: Sequence[str], generated_at: str
) -> str:
    """Render the full reviewer-facing report. Pure and deterministic given its inputs -- all
    retrieval happens in ``build_alert_evidence``, so this function is trivial to unit test."""
    lines: list[str] = [
        "# WARDEN-Bench review evidence",
        "",
        f"Generated {generated_at}. This report gives the two independent reviewers "
        "(`docs/labeling_guide.md`) the actual stored evidence behind each alert in "
        "`data/bench/review_candidates.csv` -- **it assigns no label and proposes none.** Field "
        "values are exactly what WARDEN's event store recorded (ARCHITECTURE §6 tiers: T0 is "
        "sensor-determined and not attacker-influenceable, T1 is sensor-observed but "
        "attacker-influenceable content such as a command line, T2 is claimed by an external "
        "party), after a scan for obvious credential-like substrings -- flagged per alert below. "
        "This report never reaches an LLM prompt; it is read-only, human-facing evidence.",
        "",
        "## Summary",
        "",
        "| Alert | Rule | Family | Trigger evidence | Missing events |",
        "|---|---|---|---|---|",
    ]
    for evidence in evidences:
        missing = len(evidence.missing_trigger_event_ids) + len(evidence.missing_context_event_ids)
        missing_text = "none" if missing == 0 else f"{missing} id(s), see below"
        lines.append(
            f"| [`{evidence.alert_id}`](#alert-{evidence.alert_id}) | {evidence.rule_title} "
            f"| {evidence.family} | {len(evidence.trigger_events)} event(s) | {missing_text} |"
        )
    for alert_id in not_found_alert_ids:
        lines.append(f"| `{alert_id}` | -- | -- | **alert not found in event store** | -- |")
    lines.append("")

    if not_found_alert_ids:
        lines.append("## Alerts not found")
        lines.append("")
        lines.append(
            "The following alert ids from the candidates CSV have no matching row in "
            "`data/warden.sqlite`'s `alerts` table -- their evidence cannot be recovered at all. "
            "This most likely means the store was rebuilt or re-ingested since the candidates CSV "
            "was exported; re-running `warden eval export-candidates` would confirm whether they "
            "still exist under the same id."
        )
        lines.append("")
        for alert_id in not_found_alert_ids:
            lines.append(f"- `{alert_id}`")
        lines.append("")

    for evidence in evidences:
        lines.append(f'## Alert `{evidence.alert_id}` <a id="alert-{evidence.alert_id}"></a>')
        lines.append("")
        lines.append(f"- **Rule:** {evidence.rule_title} (`{evidence.rule_id}`)")
        lines.append(f"- **Level:** {evidence.rule_level}")
        lines.append(f"- **Tags:** {', '.join(evidence.rule_tags) or '(none)'}")
        lines.append(f"- **Family:** {evidence.family}")
        lines.append(f"- **Host:** {evidence.host}")
        lines.append(
            f"- **Window:** {evidence.first_seen.isoformat()} -- {evidence.last_seen.isoformat()}"
        )
        lines.append(f"- **Why this needs a human label:** {evidence.auto_label_reason}")
        lines.append("")

        lines.append("### Trigger event(s)")
        lines.append("")
        if evidence.trigger_events:
            for event in evidence.trigger_events:
                lines.append(_event_block("Trigger", event))
                lines.append("")
        else:
            lines.append("_No trigger event could be retrieved -- see missing evidence below._")
            lines.append("")

        if evidence.parent_processes or evidence.self_process_events or evidence.child_processes:
            lines.append("### Immediate process lineage")
            lines.append("")
            if evidence.parent_processes:
                for event in evidence.parent_processes:
                    lines.append(_event_block("Parent process launch", event))
                    lines.append("")
            else:
                lines.append(
                    "_Parent process launch not present in the recorded context window "
                    "(it may have started before the window, or the trigger event has no "
                    "recorded parent)._"
                )
                lines.append("")
            if evidence.self_process_events:
                lines.append("Other recorded activity by the triggering process itself:")
                lines.append("")
                for event in evidence.self_process_events:
                    lines.append(_event_block("Same process", event))
                    lines.append("")
            if evidence.child_processes:
                lines.append("Direct child processes it spawned, in the recorded window:")
                lines.append("")
                lines.append("| Time | Image | Command line | User |")
                lines.append("|---|---|---|---|")
                for child in evidence.child_processes:
                    image = (child.image or "").replace("|", "\\|")
                    cmd = (child.command_line or "").replace("|", "\\|").replace("\n", " ")
                    user = (child.user or "").replace("|", "\\|")
                    lines.append(f"| {child.ts.isoformat()} | `{image}` | `{cmd}` | `{user}` |")
                if evidence.child_processes_omitted:
                    lines.append("")
                    lines.append(
                        f"_...plus {evidence.child_processes_omitted} further direct child "
                        "process(es) not shown here; their event ids are in the event store under "
                        "this alert's context window._"
                    )
                lines.append("")

        if evidence.context_breakdown:
            total = sum(item.count for item in evidence.context_breakdown)
            lines.append(
                f"### Rest of the recorded context window ({total} event(s), not shown "
                "individually)"
            )
            lines.append("")
            lines.append(
                "These are the remaining events WARDEN's ±10-minute, process-tree-scoped context "
                "window recorded for this alert (ARCHITECTURE §15) that aren't the trigger's own "
                "immediate lineage above -- counted only, since the window can run into the "
                "hundreds (e.g. a test-harness process tree) and reproducing it in full would make "
                "this report unreadable. Query `data/warden.sqlite` directly for any of this "
                "alert's `context_event_ids` if a reviewer needs the raw events."
            )
            lines.append("")
            lines.append("| Source | Channel | EventID | Count |")
            lines.append("|---|---|---|---|")
            for item in evidence.context_breakdown:
                lines.append(
                    f"| {item.source} | {item.channel or '--'} | {item.event_code or '--'} "
                    f"| {item.count} |"
                )
            lines.append("")

        missing_ids = evidence.missing_trigger_event_ids + evidence.missing_context_event_ids
        lines.append("### Missing evidence")
        lines.append("")
        if missing_ids:
            lines.append(
                "The following event ids are referenced by this alert but have no matching row "
                "in the event store -- their evidence cannot be recovered:"
            )
            lines.append("")
            for event_id in missing_ids:
                kind = "trigger" if event_id in evidence.missing_trigger_event_ids else "context"
                lines.append(f"- `{event_id}` ({kind})")
        else:
            lines.append("All event ids referenced by this alert were found in the event store.")
        lines.append("")

    return "\n".join(lines)


def run_export_evidence(
    candidates_csv: Path, store: EventStore, *, generated_at: str
) -> tuple[str, list[str]]:
    """Build and render the evidence report for every alert in ``candidates_csv``. Returns the
    rendered Markdown and the list of alert ids that had no matching row in the event store."""
    rows = load_candidates(candidates_csv)
    evidences: list[AlertReviewEvidence] = []
    not_found: list[str] = []
    for alert_id, reason in rows:
        alert = store.get_alert(alert_id)
        if alert is None:
            not_found.append(alert_id)
            continue
        evidences.append(build_alert_evidence(alert, store, reason))
    return render_evidence_markdown(evidences, not_found, generated_at), not_found
