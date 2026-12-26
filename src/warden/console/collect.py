"""Turns stored runs into what the dashboard shows (ARCHITECTURE §12.9). It only reads.

Two kinds of run: ``test`` holds the answers recorded in the sealed tests on public recordings,
where the truth is known; ``own`` is a shadow run over the user's own logs.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Iterable, Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, get_args

from pydantic import BaseModel, ConfigDict

from warden.console.scoring import priority, score
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.bench_v2 import BinaryLabel
from warden.models.console import (
    AttackGroup,
    ConsoleFile,
    ConsoleIncident,
    ConsoleItem,
    ConsoleRun,
    ConsoleRunName,
    LogKind,
    SourceResult,
    Verdict,
)
from warden.models.events import NormalizedEvent
from warden.models.shadow import ShadowGuess, ShadowReport
from warden.models.web_sources import LabelledRequest
from warden.paths import WardenPaths, get_paths

TEST_RUN = "public-test"
REPORT = "shadow_report.json"
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_GAP = timedelta(hours=1)  # a longer silence on a system starts a new incident
_TEXT = 400

# Folder of the stored alerts for each source of the Windows and server test.
_STORES = ("atlasv2", "comiset", "techniques", "wardbeck", "wheeler", "wilson", "secgym")
SOURCES = {
    "atlasv2": "ATLASv2: office PCs under attack",
    "comiset": "COMISET: company PCs, normal work",
    "atomic": "Atomic Red Team recordings",
    "mitre": "EVTX-to-MITRE recordings",
    "ait": "AIT test networks",
    "secgym": "Security-Gym servers",
    "vyykaaa": "Web shop and API attacks (vyykaaa)",
    "secureai": "Web shop requests (SecureAI-SE)",
    "wafbench": "WAF-Bench, made with traps",
    "openappsec": "Real people on real web sites",
    "modsec30": "Production web server, blocked requests",
    "blazehttp": "BlazeHTTP",
    "modsecwp": "WordPress site (ModSec-WP)",
    "popovic": "Popović and Vuletić",
    "wafworth": "wafworth",
    "aiwaf": "aiwaf",
    "ojs": "Journal system (OJS)",
    "srbh": "WordPress site (SR-BH 2020)",
}
# puyang turned out to be data WARDEN learns from, so it is no test and is left out.
_WEB_SOURCES = ("vyykaaa", "secureai", "wafbench", "openappsec", "modsec30")
_NO_TRUTH = {"modsec30"}  # "blocked by a firewall" is not the same as "attack"

# The main sources of each web test, as in reports/final/general/results*.md.
_WEB_TESTS: Mapping[str, tuple[str, tuple[str, ...]]] = {
    "final": ("Web test 1 (first design)", ("blazehttp", "modsecwp", "popovic", "wafworth")),
    "final_2": ("Web test 2 (second design)", ("aiwaf", "ojs", "srbh")),
    "final_3": ("Web test 3 (current design)", ("vyykaaa", "secureai")),
}

# Strongest sign first: the SQL patterns also fire on most other injections.
_WEB_TYPES: tuple[tuple[frozenset[str], str, AttackGroup], ...] = (
    (frozenset({"scanner", "probe_for_weak_page"}), "Scanner or probe", "scan"),
    (frozenset({"fetches_remote_address", "remote_file"}), "Remote address fetch", "web_injection"),
    (frozenset({"file_access", "file_or_path_access"}), "Hidden file access", "file_access"),
    (frozenset({"script_injection"}), "Script injection (XSS)", "web_injection"),
    (frozenset({"command_execution"}), "Command execution", "web_injection"),
    (frozenset({"php_code", "java_code", "code_or_template"}), "Code injection", "web_injection"),
    (
        frozenset({"sql_injection", "sql_or_query_injection"}),
        "SQL or query injection",
        "web_injection",
    ),
)
_FAMILIES: Mapping[str, tuple[str, AttackGroup]] = {
    "web_attack": ("Web attack", "scan"),
    "suspicious_process_lolbin": ("Suspicious program", "program"),
    "powershell_execution": ("Suspicious PowerShell", "program"),
    "persistence": ("Hides to come back", "persistence"),
    "credential_access": ("Password theft", "persistence"),
    "auth_brute_force": ("Sign-in or admin rights", "sign_in"),
}
_GROUP_TAGS: Mapping[AttackGroup, tuple[str, str]] = {  # for web requests, which have no rule
    "scan": ("reconnaissance", "T1595"),
    "file_access": ("initial-access", "T1190"),
    "web_injection": ("initial-access", "T1190"),
    "other": ("initial-access", "T1190"),
}
_TECHNIQUE = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)")
_NOT_TACTIC = re.compile(r"attack\.[tgs]\d")
_KNOWN_SIGN = ("expert rule:", "a pattern real visitors almost never send", "many login tries")
_GUESSING = ("password guessing", "sign in after guessing")  # host_team.GUESSING, as shown
_COPY_NUMBER = re.compile(r"-\d+$")  # added when many recordings of one machine were loaded


class ConsoleError(RuntimeError):
    """A run cannot be shown. The message never quotes a file."""


class _Answer(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    source: str
    label: BinaryLabel
    ml: BinaryLabel | None = None
    why: str = ""


class _HostAnswer(_Answer):
    suite: LogKind
    alert_id: str
    recording: str = ""
    team: BinaryLabel | None
    guess: BinaryLabel | None


class _WebAnswer(_Answer):
    number: int
    reader: BinaryLabel | None
    combined: BinaryLabel | None


# --- one item --------------------------------------------------------------------------------


def _rows(path: Path) -> Iterator[str]:
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield line


def clean(text: str) -> str:
    """One short line. Control and direction characters could make text look like other text."""
    shown = "".join(c if c.isprintable() else " " for c in text[: _TEXT * 4])
    shown = " ".join(shown.split())
    return shown if len(shown) <= _TEXT else shown[: _TEXT - 1] + "…"


def rules_vote(why: str) -> BinaryLabel | None:
    """Attack when a known sign or counting decided. Rules that are silent prove nothing."""
    if any(sign in why for sign in _KNOWN_SIGN):
        return "attack"
    return "attack" if any(f"sign-ins counted: {found}" in why for found in _GUESSING) else None


def web_type(why: str) -> tuple[str, AttackGroup]:
    """The most likely kind of a web attack, from WARDEN's own fixed words."""
    words = set(re.findall(r"[a-z_]+", why.partition("known attack patterns there:")[2]))
    for signs, name, group in _WEB_TYPES:
        if words & signs:
            return name, group
    return "Other web attack", "other"


def _host_type(alert: Alert, why: str) -> tuple[str, AttackGroup]:
    if "sign in after guessing" in why:
        return "Login after password guessing", "sign_in"
    if "password guessing" in why:
        return "Password guessing", "sign_in"
    if alert.family == "web_attack":
        found = web_type(why)
        return ("Admin or hidden page probe", "scan") if found[1] == "other" else found
    return _FAMILIES.get(alert.family, (alert.family.replace("_", " ").capitalize(), "other"))


def _tags(alert: Alert) -> tuple[list[str], list[str]]:
    techniques = sorted({m[1].upper() for t in alert.rule_tags if (m := _TECHNIQUE.fullmatch(t))})
    tactics = sorted(
        t.removeprefix("attack.")
        for t in set(alert.rule_tags)
        if t.startswith("attack.") and not _NOT_TACTIC.match(t)
    )
    return tactics, techniques


def _field(event: NormalizedEvent, *names: str) -> str:
    for name in names:
        value = event.fields.get(name)
        if value is not None and str(value.value).strip() not in ("", "-"):
            return clean(str(value.value))
    return ""


def _evidence(event: NormalizedEvent) -> str:
    if event.source not in ("apache", "ssh"):
        for name in ("CommandLine", "TargetObject", "TargetFilename", "TaskName", "Image"):
            if found := _field(event, f"EventData.{name}"):
                return found
        return f"Windows event {event.event_code or 'without a number'}"
    return clean(event.raw.decode("utf-8", errors="replace"))


def _item(
    alert: Alert,
    event: NormalizedEvent | None,
    *,
    kind: LogKind,
    source: str,
    system: str,
    votes: tuple[BinaryLabel | None, BinaryLabel | None],
    verdict: Verdict,
    truth: BinaryLabel | None,
    why: str,
) -> ConsoleItem:
    rules = rules_vote(why)
    points = score(verdict, rules, *votes)
    name, group = _host_type(alert, why)
    tactics, techniques = _tags(alert)
    return ConsoleItem(
        item_id=alert.alert_id,
        kind=kind,
        source=source,
        system=clean(system),
        title=clean(alert.rule_title),
        attack_type=name,
        group=group,
        verdict=verdict,
        rules=rules,
        ml=votes[0],
        agents=votes[1],
        truth=truth,
        score=points,
        priority=priority(points),
        rule_level=alert.rule_level,
        when=alert.first_seen,
        source_ip=""
        if event is None
        else _field(event, "c-ip", "src_ip", "EventData.IpAddress", "EventData.SourceIp"),
        user=""
        if event is None
        else _field(event, "user", "actor_user", "EventData.User", "EventData.SubjectUserName"),
        evidence="" if event is None else _evidence(event),
        tactics=tactics,
        techniques=techniques,
        why=clean(why),
    )


# --- incidents -------------------------------------------------------------------------------


def _incident(run_id: str, members: Sequence[ConsoleItem]) -> ConsoleIncident:
    top = max(members, key=lambda item: item.score)
    names = list(dict.fromkeys(item.attack_type for item in members))
    title = top.attack_type if len(names) == 1 else f"{top.attack_type} and {len(names) - 1} more"
    digest = hashlib.sha256(f"{run_id}\0{members[0].item_id}".encode()).hexdigest()
    times = [item.when for item in members if item.when is not None]
    assert top.priority is not None  # harmless items never get here
    return ConsoleIncident(
        incident_id=digest[:16],
        title=title,
        system=top.system,
        source=top.source,
        kind=top.kind,
        verdict="attack" if any(item.verdict == "attack" for item in members) else "person",
        priority=top.priority,
        score=top.score,
        first=min(times, default=None),
        last=max(times, default=None),
        items=[item.item_id for item in members],
    )


def group_incidents(
    run_id: str, items: Sequence[ConsoleItem]
) -> tuple[list[ConsoleItem], list[ConsoleIncident]]:
    """Attacks and unanswered alerts of one system without a gap of over an hour are one incident.
    Requests without a time are grouped by source and kind of attack."""
    groups: dict[tuple[str, ...], list[ConsoleItem]] = {}
    for item in items:
        if item.verdict == "benign":
            continue
        key = (item.kind, item.source, item.system, item.attack_type if item.when is None else "")
        groups.setdefault(key, []).append(item)
    found: list[ConsoleIncident] = []
    for members in groups.values():
        part: list[ConsoleItem] = []
        for item in sorted(members, key=lambda i: (i.when is not None and i.when.timestamp()) or 0):
            last = part[-1].when if part else None
            if last is not None and item.when is not None and item.when - last > _GAP:
                found.append(_incident(run_id, part))
                part = []
            part.append(item)
        found.append(_incident(run_id, part))
    owner = {member: incident.incident_id for incident in found for member in incident.items}
    marked = [i.model_copy(update={"incident": owner.get(i.item_id)}) for i in items]
    return marked, sorted(found, key=lambda i: (-i.score, -len(i.items), i.incident_id))


# --- the public test -------------------------------------------------------------------------


def _hosts_dir(paths: WardenPaths) -> Path:
    return paths.shadow_dir / "hosts" / "sealed"


def _web_dir(paths: WardenPaths) -> Path:
    return paths.bench_v2_root / "web_general"


def _size(database: Path) -> int:
    """How many events a store took in. ``COUNT(*)`` would read all of it, which can be 11 GB."""
    with sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True) as db:
        return int(db.execute("SELECT COALESCE(MAX(rowid), 0) FROM events").fetchone()[0])


def _host_items(folder: Path) -> tuple[list[ConsoleItem], int, int]:
    answers = {
        answer.alert_id: answer
        for name in ("results_windows.jsonl", "results_servers.jsonl")
        if (folder / name).is_file()
        for answer in map(_HostAnswer.model_validate_json, _rows(folder / name))
    }
    items: list[ConsoleItem] = []
    events = raised = 0
    for name in _STORES if answers else ():
        database, listed = folder / name / "warden.sqlite", folder / name / "alerts.jsonl"
        if not (database.is_file() and listed.is_file()):
            continue
        events += _size(database)
        alerts = []
        for line in _rows(listed):
            raised += 1
            alert = Alert.model_validate(json.loads(line)["alert"])
            if alert.alert_id in answers:
                alerts.append(alert)
        seen = _first_events(EventStore(database), alerts)
        for alert in alerts:
            answer = answers[alert.alert_id]
            items.append(
                _item(
                    alert,
                    seen.get(alert.alert_id),
                    kind=answer.suite,
                    source=SOURCES.get(answer.source, answer.source),
                    system=_system(alert.host, answer.recording, name),
                    votes=(answer.ml, answer.team),
                    verdict=answer.guess or "person",
                    truth=answer.label,
                    why=answer.why,
                )
            )
    return items, events, raised


def _system(host: str, recording: str, store: str) -> str:
    if store == "techniques":
        return _COPY_NUMBER.sub("", host)
    if store == "secgym":
        return f"server ({recording})"
    return f"{store} / {host}" if store in ("wardbeck", "wheeler", "wilson") else host


def _first_events(store: EventStore, alerts: Sequence[Alert]) -> dict[str, NormalizedEvent]:
    """The first event of each alert. One event can raise several alerts."""
    first = {a.alert_id: a.trigger_event_ids[0] for a in alerts if a.trigger_event_ids}
    events = {e.event_id: e for e in store.normalized_events(sorted(set(first.values())))}
    return {alert: events[event] for alert, event in first.items() if event in events}


def _web_items(folder: Path) -> list[ConsoleItem]:
    items = []
    for source in _WEB_SOURCES:
        answers = folder / "final_3" / "answers" / f"{source}.jsonl"
        samples = folder / "final_3" / "samples" / f"{source}.jsonl"
        if not (answers.is_file() and samples.is_file()):
            continue
        requests = [LabelledRequest.model_validate_json(line).request for line in _rows(samples)]
        for answer in map(_WebAnswer.model_validate_json, _rows(answers)):
            request = requests[answer.number]
            verdict: Verdict = answer.combined or "person"
            rules = rules_vote(answer.why)
            points = score(verdict, rules, answer.ml, answer.reader)
            name, group = web_type(answer.why)
            tactic, technique = _GROUP_TAGS[group]
            shown = f"{request.method} {request.url}"
            if request.body:
                shown += f"  body: {request.body}"
            items.append(
                ConsoleItem(
                    item_id=f"web:{source}:{answer.number}",
                    kind="web",
                    source=SOURCES[source],
                    system=SOURCES[source],
                    title=clean(f"{request.method} {request.url.partition('?')[0]}")[:120],
                    attack_type=name,
                    group=group,
                    verdict=verdict,
                    rules=rules,
                    ml=answer.ml,
                    agents=answer.reader,
                    truth=None if source in _NO_TRUTH else answer.label,
                    score=points,
                    priority=priority(points),
                    evidence=clean(shown),
                    tactics=[tactic],
                    techniques=[technique],
                    why=clean(answer.why),
                )
            )
    return items


def _public_test(paths: WardenPaths) -> ConsoleRun | None:
    hosts, events, raised = _host_items(_hosts_dir(paths))
    web = _web_items(_web_dir(paths))
    if not hosts and not web:
        return None
    items, incidents = group_incidents(TEST_RUN, [*web, *hosts])
    return ConsoleRun(
        run_id=TEST_RUN,
        title="Final test on public recordings",
        kind="test",
        made=None,
        events=events + len(web),
        alerts=raised + len(web),
        files=[],
        notes=[
            "These are real recordings published by others, not your computers. WARDEN had not "
            "seen them before the test.",
            "The web requests of the test carry no time, address or user.",
        ],
        items=items,
        incidents=incidents,
    )


# --- own logs --------------------------------------------------------------------------------


def _votes(guess: ShadowGuess) -> tuple[BinaryLabel | None, BinaryLabel | None]:
    """What ML and the agents said by themselves. ``team`` repeats the final answer when the agents
    were not asked, so only an answer of the reader counts as theirs."""
    # Imported here: the agents bring half of WARDEN with them, and the public test needs none.
    from warden.agents.web_team import ML_ATTACK

    ml: BinaryLabel | None = None
    if found := re.search(r"ML score ([+-]?\d+\.\d)", guess.why):
        limit = ML_ATTACK if "on the worst value" in guess.why else 0.0
        ml = "attack" if float(found[1]) > limit else "benign"
    return ml, guess.team if "reader:" in guess.why else None


_KIND_OF: Mapping[str, LogKind] = {"apache": "web", "ssh": "servers"}


def _own_run(folder: Path) -> ConsoleRun:
    try:
        report = ShadowReport.model_validate_json((folder / REPORT).read_text(encoding="utf-8"))
        database = folder / "warden.sqlite"
        if not database.is_file():
            raise ConsoleError("the events of this run are gone")
        store = EventStore(database)
        alerts = list(store.iter_alerts(only=set(report.sampled_ids)))
        seen = _first_events(store, alerts)
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise ConsoleError(f"this run cannot be read ({type(exc).__name__})") from None
    items = []
    for alert in alerts:
        event, guess = seen.get(alert.alert_id), report.guesses.get(alert.alert_id)
        items.append(
            _item(
                alert,
                event,
                kind=_KIND_OF.get(event.source, "windows") if event else "windows",
                source="Your logs",
                system=alert.host,
                votes=(None, None) if guess is None else _votes(guess),
                verdict=(guess.guess if guess else None) or "person",
                truth=None,
                why=guess.why if guess else "not checked: this run was made without --agents",
            )
        )
    marked, incidents = group_incidents(report.run_id, items)
    return ConsoleRun(
        run_id=report.run_id,
        title=_own_title(report.run_id),
        kind="own",
        made=_made(report.run_id),
        events=report.events,
        alerts=report.alerts,
        files=[
            ConsoleFile(
                name=clean(f.name), status=f.status, records=f.records, reason=clean(f.reason or "")
            )
            for f in report.files
        ],
        notes=[clean(note) for note in report.notes],
        items=marked,
        incidents=incidents,
    )


def _made(run_id: str) -> datetime | None:
    try:
        return datetime.strptime(run_id[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def _own_title(run_id: str) -> str:
    made = _made(run_id)
    return "Your logs" if made is None else f"Your logs, {made.astimezone():%d %b %Y %H:%M}"


# --- what the server asks for ----------------------------------------------------------------


def run_names(paths: WardenPaths | None = None) -> list[ConsoleRunName]:
    """The user's own runs, newest first, then the public test."""
    paths = paths or get_paths()
    own = []
    if paths.shadow_dir.is_dir():
        own = sorted(
            (f.name for f in paths.shadow_dir.iterdir() if (f / REPORT).is_file()), reverse=True
        )
    names = [
        ConsoleRunName(run_id=name, title=_own_title(name), kind="own")
        for name in own
        if _RUN_ID.fullmatch(name)
    ]
    hosts, web = _hosts_dir(paths), _web_dir(paths) / "final_3" / "answers"
    if any(hosts.glob("results_*.jsonl")) or any(web.glob("*.jsonl")):
        title = "Final test on public recordings"
        names.append(ConsoleRunName(run_id=TEST_RUN, title=title, kind="test"))
    return names


def load_run(run_id: str, paths: WardenPaths | None = None) -> ConsoleRun:
    paths = paths or get_paths()
    if run_id not in {name.run_id for name in run_names(paths)}:  # so no path is ever made up
        raise ConsoleError("no such run")
    if run_id != TEST_RUN:
        return _own_run(paths.shadow_dir / run_id)
    try:
        run = _public_test(paths)
    except (OSError, ValueError, KeyError, IndexError, sqlite3.Error) as exc:
        raise ConsoleError(f"the test cannot be read ({type(exc).__name__})") from None
    if run is None:
        raise ConsoleError("the test has no answers")
    return run


def _host_results(path: Path) -> Iterator[SourceResult]:
    if not path.is_file():
        return
    stored: dict[str, dict[str, dict[str, Any]]] = json.loads(path.read_text(encoding="utf-8"))
    for kind in get_args(LogKind):
        for source, row in stored.get(kind, {}).items():
            if source != "all":
                yield SourceResult(
                    kind=kind,
                    test="Windows test" if kind == "windows" else "Server test",
                    source=SOURCES.get(source, source),
                    alerts=row["alerts"],
                    ml=row["ml_right"],
                    agents=row["agents_right"],
                    combined=row["combined_right"],
                    attacks=row["attacks"],
                    attacks_found=row["attacks_found"],
                    false_alarms=row["false_alarms"],
                )


def _web_results(folder: Path) -> Iterator[SourceResult]:
    for name, (test, sources) in _WEB_TESTS.items():
        for source in sources:
            path = folder / name / "answers" / f"{source}.jsonl"
            if not path.is_file():
                continue
            rows = [_WebAnswer.model_validate_json(line) for line in _rows(path)]
            yield SourceResult(
                kind="web",
                test=test,
                source=SOURCES.get(source, source),
                alerts=len(rows),
                ml=_right(rows, (row.ml for row in rows)),
                agents=_right(rows, (row.reader for row in rows)),
                combined=_right(rows, (row.combined for row in rows)),
                attacks=sum(row.label == "attack" for row in rows),
                attacks_found=sum(row.label == row.combined == "attack" for row in rows),
                false_alarms=sum(
                    row.label == "benign" and row.combined == "attack" for row in rows
                ),
            )


def _right(rows: Sequence[_WebAnswer], answers: Iterable[BinaryLabel | None]) -> int:
    return sum(row.label == answer for row, answer in zip(rows, answers, strict=True))


def sealed_results(paths: WardenPaths | None = None) -> list[SourceResult]:
    """Every sealed test, the bad ones too."""
    paths = paths or get_paths()
    try:
        return [
            *_web_results(_web_dir(paths)),
            *_host_results(paths.final_reports / "hosts" / "results.json"),
        ]
    except (OSError, ValueError, KeyError) as exc:
        raise ConsoleError(f"the test results cannot be read ({type(exc).__name__})") from None
