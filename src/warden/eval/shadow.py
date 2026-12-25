"""Shadow run over the user's own logs, and the two-reviewer score (ARCHITECTURE §17.9).

The logs are private and untrusted. The run loads them into its own data directory
``data/shadow/<run_id>/``, runs the detection rules and writes a review sheet. It takes no response
action. It calls no language model and opens no network connection, unless ``agents`` is given: then
the triage team (§17.11) reads the sampled alerts with the local model and its best guesses go into
``guesses.csv``, apart from the review sheet so that they do not sway a reviewer. The typed facts
and, if a local alert model is trained, its probability are added to the sheet. No raw log text goes
into the sheet's summary or facts, and no cell can be run as a spreadsheet formula.
"""

from __future__ import annotations

import csv
import os
import random
import re
import secrets
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import ValidationError

from warden.agents import host_team, web_team
from warden.agents.case_memory import CaseMemory, CaseMemoryError, alert_pattern
from warden.agents.triage_team import counts_name_hostile_act, explain, triage_alert
from warden.datasets import sha256_of
from warden.detection.alert_builder import build_alerts, run_detection
from warden.detection.families import load_families
from warden.detection.risk_score import load_weights, neighbours_of, score_alert
from warden.detection.sigma_runner import load_rules
from warden.detection.web_detector import RULE_PREFIX, web_hits
from warden.eval.bench_v2.agent_runs import AgentRunError
from warden.eval.bench_v2.context import BenchIsolationError
from warden.eval.bench_v2.triage_runs import (
    combined_prediction,
    local_models,
    shared_memory,
)
from warden.eval.labeling import LabelingError, cohens_kappa
from warden.facts.build import build_alert_facts, flatten
from warden.hosts import event_model
from warden.hosts.installed import expert_signs
from warden.hosts.installed import model_dir as host_model_dir
from warden.hosts.signins import sign_in_finding
from warden.ingest.event_store import EventStore
from warden.ingest.loaders.apache_loader import iter_apache_batches
from warden.ingest.loaders.evtx_loader import load_evtx
from warden.ingest.loaders.ssh_loader import iter_ssh_batches
from warden.ingest.normalize import normalise_records
from warden.ingest.provenance import load_provenance
from warden.ingest.records import LoadResult
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette
from warden.llm.router import Invoker, LLMRouter, default_invoker
from warden.ml import alert_model as am
from warden.ml import training_data as td
from warden.ml.train import TrainedModel
from warden.models.alerts import Alert
from warden.models.bench_v2 import BinaryLabel
from warden.models.config_models import ModelsConfig, ProvenanceConfig
from warden.models.events import NormalizedEvent
from warden.models.ml import ModelVariant, TrainingSuite
from warden.models.risk import RiskWeights
from warden.models.shadow import (
    MethodAccuracy,
    ShadowFile,
    ShadowGuess,
    ShadowML,
    ShadowReport,
    ShadowScore,
)
from warden.paths import get_paths, reset_caches
from warden.web import value_model
from warden.web.installed import hard_signs, model_dir, signal_set
from warden.web.site_memory import SiteMemory, SiteMemoryError, pattern_of
from warden.web.values import request_of

SHEET_NAME = "review_sheet.csv"
REPORT_NAME = "shadow_report.json"
SHEET_COLUMNS = (
    "alert_id",
    "rule_title",
    "level",
    "risk",  # rule risk score, 0 to 1 (ARCHITECTURE §17.4)
    "ml",  # "0.83 attack": the alert model's probability and side of its threshold, or "n/a"
    "host",
    "first_seen",
    "summary",
    "facts",  # typed facts (§17.3): closed vocabulary, no log text
    "reviewer_label",
    "note",
)
GUESSES_NAME = "guesses.csv"
ANSWERS_NAME = "site_answers.jsonl"
GUESS_COLUMNS = (
    "alert_id",
    "rule_title",
    "level",
    "host",
    "first_seen",
    "ml",
    "agents",
    "guess",
    "why",
)
LABELS = ("attack", "benign", "unsure")

_ENV_VAR = "WARDEN_DATA_DIR"
_LEVEL_ORDER = ("critical", "high", "medium", "low", "informational")
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_FIELD_NAME = re.compile(r"[A-Za-z0-9_.\-]{1,64}")
_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")
_SUMMARY_EVENTS = 50
_SUMMARY_FIELDS = 20


class ShadowError(RuntimeError):
    """A shadow run or score cannot go ahead on trustworthy input."""


def neutralise(value: str) -> str:
    """Stop a spreadsheet from reading a cell as a formula."""
    return "'" + value if value.startswith(_FORMULA_STARTS) else value


# --- finding and loading the logs -----------------------------------------------------------


def _kind(name: str) -> str | None:
    """The loader for a file name, with rotation and ``.gz`` suffixes ignored."""
    lower = name.lower()
    if lower.endswith(".evtx"):
        return "evtx"
    stem = re.sub(r"(?:[.-]\d+)$", "", lower.removesuffix(".gz"))
    if stem in ("auth.log", "secure"):
        return "ssh"
    if "access" in stem and stem.endswith((".log", "_log")):
        return "apache"
    return None


def _walk(root: Path) -> Iterator[tuple[str, Path | None, str | None]]:
    """``(relative name, resolved path, reason it is skipped)`` for every entry under ``root``.

    Links and junctions are resolved first, and one that leaves ``root`` is never opened.
    """
    seen = {root}
    stack = [root]
    while stack:
        for entry in sorted(stack.pop().iterdir()):
            name = entry.relative_to(root).as_posix()
            try:
                target = entry.resolve(strict=True)
            except (OSError, RuntimeError):
                yield name, None, "link cannot be resolved"
                continue
            if not target.is_relative_to(root):
                yield name, None, "link leads outside the logs directory"
            elif target in seen:
                yield name, None, "link to an entry that is already listed"
            elif target != entry:
                # The real entry is inside the directory and is reached on its own.
                yield name, None, "link inside the logs directory"
            elif target.is_dir():
                seen.add(target)
                stack.append(target)
            elif target.is_file():
                seen.add(target)
                yield name, target, None
            else:
                yield name, None, "not a regular file"


def _batches(path: Path, kind: str, name: str) -> Iterator[LoadResult]:
    if kind == "evtx":
        yield load_evtx(path)
    elif kind == "apache":
        # An access log does not name its server, so a sub-folder name stands for it.
        yield from iter_apache_batches(path, host=name.split("/")[0] if "/" in name else None)
    else:
        year = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC).year
        yield from iter_ssh_batches(path, year=year)


def _load_file(
    name: str, path: Path, kind: str, store: EventStore, provenance: ProvenanceConfig
) -> ShadowFile:
    records = malformed = skipped = 0
    error: str | None = None
    try:
        hashes = {name: sha256_of(path)}
        for batch in _batches(path, kind, name):
            # The relative name is set first: the event id is derived from source_file.
            renamed = [replace(r, source_file=name) for r in batch.records]
            store.insert_events(normalise_records(renamed, config=provenance, source_sha256=hashes))
            records += len(renamed)
            malformed += batch.malformed
            skipped += batch.skipped
    except Exception as exc:  # an untrusted file can break a parser in many ways
        error = f"could not be read completely ({type(exc).__name__})"
    return ShadowFile.model_validate(
        {
            "name": name,
            "status": "loaded" if error is None else "failed",
            "kind": kind,
            "reason": error,
            "records": records,
            "malformed": malformed,
            "skipped_lines": skipped,
        }
    )


# --- sampling and the sheet -----------------------------------------------------------------


def stratified_sample(alerts: Sequence[Alert], *, sample: int, seed: int) -> list[Alert]:
    """At most ``sample`` alerts, in time order.

    Every rule level first gets one row, the most severe first. The other rows go one at a time to
    the level furthest below its share, so the sample stays close to proportional.
    """
    groups = {
        level: sorted((a for a in alerts if a.rule_level == level), key=lambda a: a.alert_id)
        for level in _LEVEL_ORDER
    }
    groups = {level: members for level, members in groups.items() if members}
    size = min(sample, len(alerts))
    quota = dict.fromkeys(groups, 0)
    for level in list(groups)[:size]:
        quota[level] = 1
    for _ in range(size - sum(quota.values())):
        level = max(
            (lv for lv in groups if quota[lv] < len(groups[lv])),
            key=lambda lv: len(groups[lv]) * size / len(alerts) - quota[lv],
        )
        quota[level] += 1
    picked = [
        alert
        for level, members in groups.items()
        for alert in random.Random(f"{seed}:{level}").sample(members, quota[level])  # noqa: S311
    ]
    return sorted(picked, key=lambda a: (a.first_seen, a.rule_id, a.host, a.alert_id))


def _summary(alert: Alert, store: EventStore) -> str:
    """Rule title, counts and field names only. Field values never appear."""
    events = store.normalized_events(alert.trigger_event_ids[:_SUMMARY_EVENTS])
    names = sorted({path for e in events for path in e.fields if _FIELD_NAME.fullmatch(path)})
    return (
        f"{alert.rule_title}: {len(alert.trigger_event_ids)} trigger event(s), "
        f"{len(alert.context_event_ids)} context event(s); "
        f"fields: {', '.join(names[:_SUMMARY_FIELDS]) or 'none'}"
    )


def _risks(
    picked: Sequence[Alert], alerts: Sequence[Alert], weights: RiskWeights
) -> dict[str, float]:
    """The rule risk of each sampled alert, with every alert of the run as a possible neighbour."""
    hosts: dict[str, list[Alert]] = {}
    for alert in alerts:
        hosts.setdefault(alert.host, []).append(alert)
    window = timedelta(minutes=weights.window_minutes)
    return {
        alert.alert_id: score_alert(
            alert, neighbours_of(alert, hosts[alert.host], window=window), weights
        ).score
        for alert in picked
    }


# --- facts and the alert model --------------------------------------------------------------


@dataclass(frozen=True)
class _Assessment:
    facts: dict[str, str]  # alert id to its facts as one cell
    ml: dict[str, ShadowML]
    notes: list[str]


@dataclass(frozen=True)
class _Scorer:
    model: am.CalibratedAlertModel
    threshold: float
    novelty: TrainedModel
    suite: TrainingSuite
    variant: ModelVariant | None


def model_roots_of() -> dict[TrainingSuite, Path]:
    """Where the trained models are. Ask before the run switches its data directory."""
    root = get_paths().bench_v2_root.resolve()
    return {"windows": root / "windows", "real_alerts": root / "real_alerts"}


def _scorer(suite: TrainingSuite, root: Path) -> _Scorer:
    """The chosen model of ``suite``, only read: `portable` for the web one."""
    variant: ModelVariant | None = None if suite == "windows" else "portable"
    td.read_only_ml_dir(root)
    model, entry = am.load_chosen_model(root, variant=variant)
    novel = am.load_novelty(root, variant=variant)
    return _Scorer(model, entry.decision_threshold, novel, suite, variant)


def assess(
    picked: Sequence[Alert],
    alerts: Sequence[Alert],
    store: EventStore,
    weights: RiskWeights,
    roots: dict[TrainingSuite, Path],
) -> _Assessment:
    """Facts and probability of each sampled alert, built as in training.

    EVTX alerts get the `windows` model, other alerts with a web request the `portable` web model.
    An alert neither model can read, or any failure, leaves "n/a": never a guess.
    """
    facts: dict[str, str] = {}
    scores: dict[str, ShadowML] = {}
    scorers: dict[TrainingSuite, _Scorer | None] = {}
    failures: Counter[str] = Counter()
    for alert in picked:
        try:
            inputs = td.inputs_from_store(store, weights, [alert], pool=alerts)
            found = inputs.facts[alert.alert_id]
            items = (f"{i.group}.{i.name}={i.value}" for i in flatten(found))
            facts[alert.alert_id] = "; ".join(dict.fromkeys(items))
        except Exception as exc:  # untrusted events can break a reader in many ways
            failures[f"facts could not be built ({type(exc).__name__})"] += 1
            continue
        sources = {event.source for event in inputs.events[alert.alert_id]}
        suite: TrainingSuite
        if sources == {"evtx"}:
            suite = "windows"
        elif found.web is not None and "evtx" not in sources:
            suite = "real_alerts"
        else:
            continue
        if suite not in scorers:
            try:
                scorers[suite] = _scorer(suite, roots[suite])
            except Exception as exc:  # no model, or one that cannot be trusted
                scorers[suite] = None
                failures[f"the {suite} models could not be used ({type(exc).__name__})"] += 1
        scorer = scorers[suite]
        if scorer is None:
            continue
        try:
            frame = td.scoring_frame(
                inputs, scorer.novelty, model_suite=scorer.suite, variant=scorer.variant
            )
            [score] = am.score_alerts(scorer.model, frame, [found])
        except Exception as exc:
            failures[f"an alert could not be scored ({type(exc).__name__})"] += 1
            continue
        scores[alert.alert_id] = ShadowML(
            probability=score.probability,
            attack=score.probability >= scorer.threshold,
            model_version=score.model_version,
        )
    notes = [
        "ML column: a local model's score, not a verdict. EVTX alerts get the windows model, web "
        'requests the portable model of real_alerts; "n/a" means not scored.',
        *(f"ML and facts: {what}; those cells are n/a" for what in sorted(failures)),
    ]
    return _Assessment(facts, scores, notes)


def _ml_cell(score: ShadowML | None) -> str:
    if score is None:
        return "n/a"
    return f"{score.probability:.2f} {'attack' if score.attack else 'benign'}"


def _write_sheet(
    path: Path,
    alerts: Sequence[Alert],
    risks: dict[str, float],
    store: EventStore,
    found: _Assessment,
) -> None:
    # The byte order mark makes Excel read the file as UTF-8.
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle, quoting=csv.QUOTE_ALL)
        writer.writerow(SHEET_COLUMNS)
        for alert in alerts:
            cells = (
                alert.alert_id,
                alert.rule_title,
                alert.rule_level,
                f"{risks[alert.alert_id]:.2f}",
                _ml_cell(found.ml.get(alert.alert_id)),
                alert.host,
                alert.first_seen.isoformat(),
                _summary(alert, store),
                found.facts.get(alert.alert_id, "n/a"),
                "",
                "",
            )
            writer.writerow([neutralise(cell) for cell in cells])


# --- run ------------------------------------------------------------------------------------


def _shadow_root() -> Path:
    outer = get_paths()
    if outer.bench_v2_root.name in (outer.data.name, outer.data.parent.name):
        raise ShadowError(f"the data directory is a benchmark root: {outer.data}")
    root = outer.shadow_dir
    if root.resolve() != root:
        raise ShadowError(f"the shadow root is a link to somewhere else: {root}")
    return root


@contextmanager
def data_dir(run_dir: Path) -> Iterator[None]:
    """Point ``WARDEN_DATA_DIR`` at the run directory and restore it on exit, error or not."""
    previous = os.environ.get(_ENV_VAR)
    try:
        os.environ[_ENV_VAR] = str(run_dir)
        reset_caches()
        if get_paths().data != run_dir:
            raise ShadowError(f"data directory did not switch to {run_dir}")
        yield
    finally:
        if previous is None:
            os.environ.pop(_ENV_VAR, None)
        else:
            os.environ[_ENV_VAR] = previous
        reset_caches()


def _notes(
    files: Sequence[ShadowFile], events: int, rule_errors: Sequence[str], *, agents: bool
) -> list[str]:
    notes = [
        "The logs and this run directory are private data. Keep them on this machine.",
        "Only the local language model was called. No response action was taken."
        if agents
        else "No language model was called and no response action was taken.",
    ]
    for file in files:
        if file.status != "loaded":
            notes.append(f"{file.name}: {file.status}, {file.reason}")
        elif not file.records:
            notes.append(f"{file.name}: no events loaded; check the line format")
    if rule_errors:
        notes.append(f"{len(rule_errors)} rule(s) could not run; their silence means nothing")
    if not events:
        notes.append("No events were loaded, so an empty sheet does not mean the logs are clean.")
    return notes


def _web_guess(
    router: LLMRouter, web: web_team.WebLayer, alert: Alert, events: Sequence[NormalizedEvent]
) -> ShadowGuess | None:
    """The web team's answer, or None when the alert is not one for it."""
    request = web_team.worst_request(web, events)
    if request is None or counts_name_hostile_act(build_alert_facts(alert, events, [], None)):
        return None
    decision = web_team.decide(
        router,
        web.signals,
        web.model,
        request,
        case_id=alert.alert_id,
        signs=web.signs,
        memory=web.memory,
    )
    return ShadowGuess(
        team=decision.reading.verdict if decision.reading else decision.verdict,
        guess=decision.verdict,
        why=web_team.explain(decision),
        pattern=pattern_of(web.signals, request),
    )


def _web_layer(site: SiteMemory) -> web_team.WebLayer | None:
    """The trained web layer, or None without a model."""
    folder = model_dir()
    if not folder.is_dir():
        return None
    try:
        return web_team.WebLayer(
            signals=signal_set(),
            model=value_model.load(folder),
            signs=hard_signs(),
            memory=site,
        )
    except (value_model.ValueModelError, OSError, ValueError) as exc:
        raise ShadowError(f"the web layer cannot run: {exc}") from exc


def _host_layer() -> host_team.HostLayer | None:
    """The trained Windows and server layer, or None without a model."""
    folder = host_model_dir()
    if not folder.is_dir():
        return None
    try:
        return host_team.HostLayer(signs=expert_signs(), model=event_model.load(folder))
    except (event_model.EventModelError, OSError, ValueError) as exc:
        raise ShadowError(f"the Windows and server layer cannot run: {exc}") from exc


def _host_guess(
    router: LLMRouter,
    hosts: host_team.HostLayer,
    alert: Alert,
    events: Sequence[NormalizedEvent],
    store: EventStore,
    pattern: str | None,
) -> ShadowGuess:
    decision = host_team.decide(
        router, hosts, events, claim=alert.rule_title, case_id=alert.alert_id, store=store
    )
    return ShadowGuess(
        team=decision.reading.verdict if decision.reading else decision.verdict,
        guess=decision.verdict,
        why=host_team.explain(decision),
        pattern=pattern,
    )


def layer_ml(
    alert: Alert, store: EventStore, web: web_team.WebLayer, hosts: host_team.HostLayer
) -> BinaryLabel | None:
    """What the ML of the web or the host layer alone would say, or None when it cannot read the
    alert. The product does not use it by itself; tests report it."""
    try:
        events = store.normalized_events(alert.trigger_event_ids)
        request = web_team.worst_request(web, events)
        if request is not None:
            return web_team.ml_opinion(web.model.score(web.signals, request).score)
        if not host_team.is_windows(events):
            return None
        return host_team.ml_opinion(hosts.model.score(hosts.signs, events))
    except Exception:  # untrusted events can break a reader in many ways
        return None


def answers_path() -> Path:
    return _shadow_root() / ANSWERS_NAME


def learn_shadow(run_id: str, sheet: Path) -> tuple[int, int]:
    """Keep a person's answers on the alerts of a run, so that this site's habits are known next
    time. Returns how many were kept and how many of the sheet's rows could not be."""
    report = _load_report(run_id)
    labels = _read_sheet(sheet, report.sampled_ids)
    try:
        memory = SiteMemory(answers_path())
        if memory.has_run(run_id):
            raise ShadowError(f"the answers of run {run_id} were kept before")
        kept = 0
        for alert_id in report.sampled_ids:
            guess, label = report.guesses.get(alert_id), labels[alert_id]
            if guess is None or guess.pattern is None or label not in ("attack", "benign"):
                continue
            memory.add(guess.pattern, "attack" if label == "attack" else "benign", run_id=run_id)
            kept += 1
    except (SiteMemoryError, OSError) as exc:
        raise ShadowError(str(exc)) from exc
    return kept, len(report.sampled_ids) - kept


def guess_alerts(
    picked: Sequence[Alert],
    store: EventStore,
    ml: Mapping[str, ShadowML],
    memory: CaseMemory,
    models: ModelsConfig,
    invoke: Invoker | None,
    web: web_team.WebLayer | None = None,
    site: SiteMemory | None = None,
    hosts: host_team.HostLayer | None = None,
) -> dict[str, ShadowGuess]:
    """The agents on each sampled alert: the web team (§17.13) where ``web`` is given and the alert
    holds a web request, else what people of this site answered before (``site``), else the host
    team (§17.14) where ``hosts`` is given, else the triage team. Password guessing found by
    counting is an attack whatever people answered. What fails gives no answer, never "benign"."""
    path = get_paths().llm_db
    router = LLMRouter(
        models,
        cassette=Cassette(path, mode="record"),
        budget=Budget(path),
        invoke=invoke or default_invoker({}),  # no key: no hosted provider
    )
    found: dict[str, ShadowGuess] = {}
    for alert in picked:
        team: BinaryLabel | None = None
        firm = False
        pattern: str | None = None
        try:
            events = store.normalized_events(alert.trigger_event_ids)
            if web is not None and (guess := _web_guess(router, web, alert, events)) is not None:
                found[alert.alert_id] = guess
                continue
            facts = build_alert_facts(alert, events, [], None)
            is_host = hosts is not None and not any(request_of(event) for event in events)
            guessing = (
                sign_in_finding(events, store) in host_team.GUESSING
                if is_host
                else counts_name_hostile_act(facts)
            )
            if not guessing:
                pattern = alert_pattern(alert, facts)
                known = None if site is None else site.known(pattern)
                if known is not None:
                    found[alert.alert_id] = ShadowGuess(
                        team=known,
                        guess=known,
                        why=f"people here answered this pattern before: {known}",
                        pattern=pattern,
                    )
                    continue
            if hosts is not None and is_host:
                found[alert.alert_id] = _host_guess(router, hosts, alert, events, store, pattern)
                continue
            decision = triage_alert(router, memory, alert, events)
            team, firm, why = decision.verdict, decision.firm, explain(decision)
        except Exception as exc:  # fail closed; the message could quote a log
            why = f"no answer ({type(exc).__name__})"
        score = ml.get(alert.alert_id)
        own: BinaryLabel | None = None
        if score is not None:
            own = "attack" if score.attack else "benign"
        found[alert.alert_id] = ShadowGuess(
            team=team,
            guess=combined_prediction(own, team, firm=firm),
            why=why,
            pattern=pattern,
        )
    return found


def _write_guesses(
    path: Path,
    alerts: Sequence[Alert],
    ml: Mapping[str, ShadowML],
    guesses: Mapping[str, ShadowGuess],
) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle, quoting=csv.QUOTE_ALL)
        writer.writerow(GUESS_COLUMNS)
        for alert in alerts:
            found = guesses[alert.alert_id]
            cells = (
                alert.alert_id,
                alert.rule_title,
                alert.rule_level,
                alert.host,
                alert.first_seen.isoformat(),
                _ml_cell(ml.get(alert.alert_id)),
                found.team or "no answer",
                found.guess or "a person must look",
                found.why,
            )
            writer.writerow([neutralise(cell) for cell in cells])


def run_shadow(
    logs_dir: Path,
    *,
    sample: int = 60,
    seed: int = 0,
    agents: bool = False,
    invoke: Invoker | None = None,
) -> ShadowReport:
    """Load ``logs_dir``, run the rules and write ``data/shadow/<run_id>/review_sheet.csv``; with
    ``agents`` also ``guesses.csv``. ``invoke`` is replaced by tests."""
    if sample < 1:
        raise ShadowError("sample must be at least 1")
    if not logs_dir.is_dir():
        raise ShadowError(f"not a directory: {logs_dir}")
    logs = logs_dir.resolve()
    memory: CaseMemory | None = None
    web: web_team.WebLayer | None = None
    site: SiteMemory | None = None
    hosts: host_team.HostLayer | None = None
    if agents:  # checked before any log is read
        try:
            memory = shared_memory(get_paths().bench_v2_root.resolve())
            models = local_models(get_paths().config)
            site = SiteMemory(answers_path())
            web = _web_layer(site)
            hosts = _host_layer()
        except (AgentRunError, BenchIsolationError, CaseMemoryError, SiteMemoryError) as exc:
            raise ShadowError(f"the agents cannot run: {exc}") from exc
    root = _shadow_root()
    if root.is_relative_to(logs) or logs.is_relative_to(root):
        raise ShadowError("the logs directory and the shadow output must not contain each other")
    run_id = f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}"
    run_dir = root / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    model_roots = model_roots_of()

    with data_dir(run_dir):
        paths = get_paths()
        provenance = load_provenance(paths.config / "field_provenance.yaml")
        weights = load_weights(paths.config / "risk_score.yaml")  # before any log is read
        store = EventStore(paths.warden_db)
        files: list[ShadowFile] = []
        notes: list[str] = []
        for name, path, reason in _walk(logs):
            kind = None if path is None else _kind(path.name)
            if path is None or kind is None:
                files.append(
                    ShadowFile(name=name, status="skipped", reason=reason or "unknown file type")
                )
                continue
            files.append(_load_file(name, path, kind, store, provenance))
            if kind == "ssh":
                year = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC).year
                notes.append(
                    f"{name}: auth.log lines carry no year, so {year} was taken from the file's "
                    "modification date (times read as UTC). Lines from before a new year in the "
                    "file get the wrong year."
                )
        files.sort(key=lambda f: f.name)

        detection = run_detection(
            store,
            load_rules(paths.config / "sigma"),
            families=load_families(paths.config / "alert_families.yaml"),
        )
        alerts = list(detection.alerts)
        if web is not None:
            raised = {event_id for alert in alerts for event_id in alert.trigger_event_ids}
            hits = web_hits(web, store.events_from(("apache", "json")), alerted=raised)
            alerts += build_alerts(store, hits)
            alerts.sort(key=lambda alert: (alert.first_seen, alert.rule_id, alert.host))
        store.store_alerts(alerts)
        picked = stratified_sample(alerts, sample=sample, seed=seed)
        sheet = run_dir / SHEET_NAME
        found = assess(picked, alerts, store, weights, model_roots)
        _write_sheet(sheet, picked, _risks(picked, alerts, weights), store, found)

        guesses: dict[str, ShadowGuess] = {}
        if memory is not None:
            guesses = guess_alerts(
                picked, store, found.ml, memory, models, invoke, web, site, hosts
            )
            _write_guesses(run_dir / GUESSES_NAME, picked, found.ml, guesses)
            notes.append(
                "guesses.csv holds best guesses, not verdicts. Fill the review sheet before you "
                "open it, or the guesses will sway you."
            )

        events = store.count()
        rule_errors = [
            f"{r.rule_id} ({r.title}): {r.error}" for r in detection.results if r.error is not None
        ]
        report = ShadowReport(
            run_id=run_id,
            run_dir=run_dir,
            sheet_path=sheet,
            seed=seed,
            sample=sample,
            files=files,
            events=events,
            alerts=len(alerts),
            alerts_by_level=dict(Counter(a.rule_level for a in alerts)),
            sampled_by_level=dict(Counter(a.rule_level for a in picked)),
            sampled_ids=[a.alert_id for a in picked],
            web_raised=[a.alert_id for a in picked if a.rule_id.startswith(RULE_PREFIX)],
            rule_errors=rule_errors,
            notes=[*_notes(files, events, rule_errors, agents=agents), *notes, *found.notes],
            ml=found.ml,
            guesses=guesses,
        )
        # Written last: a run without this file did not finish and cannot be scored.
        (run_dir / REPORT_NAME).write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return report


# --- score ----------------------------------------------------------------------------------


def _load_report(run_id: str) -> ShadowReport:
    if not _RUN_ID.fullmatch(run_id):
        raise ShadowError(f"invalid run id: {run_id!r}")
    root = _shadow_root()
    path = root / run_id / REPORT_NAME
    if not path.resolve().is_relative_to(root):
        raise ShadowError(f"invalid run id: {run_id!r} leads outside the shadow root")
    try:
        return ShadowReport.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValidationError) as exc:
        raise ShadowError(f"no finished shadow run {run_id!r} ({type(exc).__name__})") from exc


def _read_sheet(path: Path, expected: Sequence[str]) -> dict[str, str]:
    """``alert_id`` to label. The sheet must label exactly the alerts of the run, once each."""
    try:
        with path.open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if not {"alert_id", "reviewer_label"} <= set(reader.fieldnames or ()):
                raise ShadowError(f"{path.name}: needs comma-separated alert_id, reviewer_label")
            rows = list(reader)
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise ShadowError(f"cannot read {path.name} as UTF-8 CSV ({type(exc).__name__})") from exc
    labels: dict[str, str] = {}
    for number, row in enumerate(rows, start=2):
        alert_id = (row["alert_id"] or "").strip()
        label = (row["reviewer_label"] or "").strip().lower()
        if alert_id in labels:
            raise ShadowError(f"{path.name} row {number}: alert id appears twice")
        if label not in LABELS:
            raise ShadowError(f"{path.name} row {number}: reviewer_label must be one of {LABELS}")
        labels[alert_id] = label
    if set(labels) != set(expected):
        missing = len(set(expected) - set(labels))
        foreign = len(set(labels) - set(expected))
        raise ShadowError(
            f"{path.name} does not match the run: {missing} alert(s) missing, {foreign} unknown"
        )
    return labels


def score_shadow(run_id: str, sheet_a: Path, sheet_b: Path) -> ShadowScore:
    """Kappa between two reviewers, and each method's accuracy on the labels they agree on."""
    report = _load_report(run_id)
    a = _read_sheet(sheet_a, report.sampled_ids)
    b = _read_sheet(sheet_b, report.sampled_ids)
    compared = [i for i in report.sampled_ids if "unsure" not in (a[i], b[i])]
    agreed = [a[i] for i in compared if a[i] == b[i]]

    kappa: float | None = None
    reason: str | None = None
    if not compared:
        reason = "no rows left after removing unsure"
    elif len({a[i] for i in compared}) == 1 and len({b[i] for i in compared}) == 1:
        reason = "each reviewer used one label only"
    else:
        try:
            kappa = cohens_kappa([a[i] for i in compared], [b[i] for i in compared])
        except LabelingError as exc:
            reason = str(exc)

    # A rule alert claims "attack", so the rules are right when the reviewers agree on attack.
    # Alerts that the web layer raised itself say nothing about the rules.
    ruled = [a[i] for i in compared if a[i] == b[i] and i not in report.web_raised]
    correct = ruled.count("attack")
    rules = MethodAccuracy(
        method="rules",
        n=len(ruled),
        correct=correct,
        accuracy=correct / len(ruled) if ruled else None,
    )
    accuracy = [rules]
    if report.ml:
        # Only the agreed rows that the model could score.
        judged = [(report.ml[i].attack, a[i]) for i in compared if a[i] == b[i] and i in report.ml]
        right = sum(attack == (label == "attack") for attack, label in judged)
        accuracy.append(
            MethodAccuracy(
                method="ml",
                n=len(judged),
                correct=right,
                accuracy=right / len(judged) if judged else None,
            )
        )
    for name in ("team", "guess") if report.guesses else ():
        told = [(getattr(report.guesses[i], name), a[i]) for i in compared if a[i] == b[i]]
        right = sum(answer == label for answer, label in told)  # no answer is not right
        accuracy.append(
            MethodAccuracy(
                method="agents" if name == "team" else "best guess",
                n=len(told),
                correct=right,
                accuracy=right / len(told) if told else None,
            )
        )
    return ShadowScore(
        run_id=run_id,
        n_rows=len(report.sampled_ids),
        n_unsure=len(report.sampled_ids) - len(compared),
        n_compared=len(compared),
        n_agreed=len(agreed),
        kappa=kappa,
        kappa_reason=reason,
        accuracy=accuracy,
    )
