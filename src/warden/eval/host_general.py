"""Learning, freezing and testing the host layer (ARCHITECTURE §17.14, reports/final/hosts).

``check`` scores every learning source with a model that never saw it. ``train_final`` learns from
all of them. ``freeze`` writes down the hash of everything that decides an answer; only then may
``build_sealed`` open the sealed recordings, and ``final_test`` answers a sample of their alerts
once, by the code the product runs. No answer counts as wrong.
"""

from __future__ import annotations

import hashlib
import json
import random
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from itertools import batched
from pathlib import Path

import numpy as np

from warden.agents import host_team, web_team
from warden.agents.host_reader import event_parts
from warden.eval import host_learning, host_sealed, new_data, shadow
from warden.eval.bench_v2.triage_runs import local_models, shared_memory
from warden.hosts import event_model as em
from warden.hosts.installed import expert_signs, model_dir
from warden.ingest.event_store import EventStore
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette
from warden.llm.router import LLMRouter, NeedsHuman, default_invoker
from warden.ml.training_data import neighbour_view
from warden.models.alerts import Alert
from warden.models.bench_v2 import BinaryLabel
from warden.models.events import NormalizedEvent
from warden.models.host_learning import HostResult
from warden.models.new_data import NewAlert
from warden.models.shadow import ShadowGuess
from warden.paths import get_paths
from warden.web.site_memory import SiteMemory

PER_LABEL = 150
CHUNK = 10
# Most alerts per group (a rule in one source, testbed or campaign) and per recording.
CAPS: dict[tuple[host_sealed.HostSuite, BinaryLabel], tuple[int, int]] = {
    ("windows", "attack"): (10, PER_LABEL),
    ("windows", "benign"): (30, PER_LABEL),
    ("servers", "attack"): (10, PER_LABEL),
    ("servers", "benign"): (10, PER_LABEL),
}
TECHNIQUE_RECORDING_CAP = 2


class HostGeneralError(RuntimeError):
    """The step cannot go ahead. The message holds no log text."""


def reports() -> Path:
    return get_paths().root / "reports" / "final" / "hosts"


# --- learning -------------------------------------------------------------------------------


def check(*, most: int = 10) -> dict[str, dict[str, float]]:
    """For every source: the share of its distinct alerts that a model which never saw the source
    gets right, at most ``most`` per rule, by ML alone and with the expert rules."""
    signs = expert_signs()
    rows = host_learning.rows()
    data = host_learning.training(rows, signs)
    found: dict[str, dict[str, float]] = {}
    for source in host_learning.SOURCES:
        model = em.fit([row for row in host_learning.learnable(data) if row.source != source])
        alerts: dict[str, list[int]] = defaultdict(list)
        for i, row in enumerate(rows):
            if row.source == source and row.alert_id is not None:
                alerts[row.alert_id].append(i)
        if not alerts:
            continue
        own = [i for found_rows in alerts.values() for i in found_rows]
        scores = dict(
            zip(
                own,
                model.events([data[i].shown for i in own], [data[i].rules for i in own]),
                strict=True,
            )
        )
        seen: set[object] = set()
        per_rule: Counter[str] = Counter()
        right: dict[str, list[bool]] = {"ml": [], "with_rules": []}
        for indexes in alerts.values():
            first = rows[indexes[0]]
            text = (first.group, tuple(tuple(em.words(data[i].shown)) for i in indexes))
            if text in seen or per_rule[first.group] >= most:
                continue
            seen.add(text)
            per_rule[first.group] += 1
            attack = first.label == "attack"
            ml = max(scores[i] for i in indexes) > 0
            right["ml"].append(ml == attack)
            right["with_rules"].append((ml or any(data[i].rules for i in indexes)) == attack)
        found[source] = {name: float(np.mean(x)) for name, x in right.items()} | {
            "alerts": float(len(right["ml"]))
        }
    return found


def train_final() -> em.EventModel:
    signs = expert_signs()
    data = host_learning.training(host_learning.rows(), signs)
    model = em.fit(host_learning.learnable(data))
    em.save(model, model_dir())
    return model


# --- the freeze -----------------------------------------------------------------------------


def frozen_files() -> dict[str, Path]:
    """Everything that decides an answer. The web layer has its own freeze and is hashed again."""
    from warden.eval import web_general

    paths = get_paths()
    package = Path(__file__).resolve().parents[1]
    files = {f"web layer: {name}": path for name, path in web_general.frozen_files().items()}
    files |= {
        "ml/event_model.joblib": model_dir() / em.FILE,
        "config/host_signals.json": paths.config / "host_signals.json",
        "config/field_provenance.yaml": paths.config / "field_provenance.yaml",
        "prompts/host_team_reader.md": paths.prompts / "host_team_reader.md",
        "models/host_reading.py": package / "models" / "host_reading.py",
        "eval/shadow.py": package / "eval" / "shadow.py",
        "eval/host_sealed.py": package / "eval" / "host_sealed.py",
        "eval/host_general.py": package / "eval" / "host_general.py",
    }
    for name in ("host_team", "host_reader", "triage_team"):
        files[f"agents/{name}.py"] = package / "agents" / f"{name}.py"
    for name in ("event_model", "expert_signs", "signins"):
        files[f"hosts/{name}.py"] = package / "hosts" / f"{name}.py"
    for path in sorted((paths.config / "sigma").rglob("*.yml")):
        files[path.relative_to(paths.root).as_posix()] = path
    return files


def _hashes() -> dict[str, str]:
    # Line ends differ between checkouts; the model files have none to change.
    return {
        name: hashlib.sha256(
            path.read_bytes()
            if path.suffix == ".joblib"
            else path.read_bytes().replace(b"\r\n", b"\n")
        ).hexdigest()
        for name, path in frozen_files().items()
    }


def freeze_path() -> Path:
    return reports() / "freeze.json"


def freeze() -> Path:
    """Write down what will be tested. Done once, before a sealed recording is opened."""
    path = freeze_path()
    if path.exists():
        raise HostGeneralError("already frozen")
    if missing := host_sealed.missing():
        raise HostGeneralError(f"not downloaded: {', '.join(missing)}")
    path.write_text(json.dumps(_hashes(), indent=1) + "\n", encoding="utf-8", newline="\n")
    return path


def check_freeze() -> None:
    path = freeze_path()
    if not path.is_file():
        raise HostGeneralError("nothing is frozen")
    frozen, now = json.loads(path.read_text(encoding="utf-8")), _hashes()
    changed = sorted(n for n in frozen.keys() | now.keys() if frozen.get(n) != now.get(n))
    if changed:
        raise HostGeneralError(f"changed since the freeze: {', '.join(changed)}")


# --- the sealed test ------------------------------------------------------------------------


def _alerts_path(part: str) -> Path:
    return host_sealed.folder() / part / "alerts.jsonl"


def build_sealed(part: str) -> Counter[tuple[str, str]]:
    """Open one sealed source, once, and write its labelled alerts. No model is used."""
    check_freeze()
    path = _alerts_path(part)
    if path.exists():
        raise HostGeneralError(f"{part} is already open")
    _, reader = host_sealed.PARTS[part]
    found = reader()
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_suffix(".partial")
    with partial.open("w", encoding="utf-8", newline="\n") as out:
        out.writelines(row.model_dump_json() + "\n" for row in found)
    partial.replace(path)
    return Counter((row.group.split("/")[-1], row.label) for row in found)


def _read(part: str) -> Iterable[NewAlert]:
    path = _alerts_path(part)
    if not path.is_file():
        raise HostGeneralError(f"{part} is not open")
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            yield NewAlert.model_validate_json(line)


def source_of(row: NewAlert) -> str:
    """Where an alert comes from, as the plan names it."""
    if row.part == "techniques":
        return row.recording.split("/")[0]
    return "ait" if row.part in host_sealed.TESTBEDS else row.part


def pick(
    rows: Sequence[NewAlert], suite: host_sealed.HostSuite, *, per_label: int = PER_LABEL
) -> list[NewAlert]:
    """A seeded sample of each label, shared evenly between the sources as far as they have
    alerts, in which no group and no recording of a technique can dominate."""
    chosen: list[NewAlert] = []
    for label in ("attack", "benign"):
        per_group, per_recording = CAPS[suite, label]
        queues: dict[str, list[NewAlert]] = defaultdict(list)
        groups: Counter[str] = Counter()
        recordings: Counter[str] = Counter()
        own = [row for row in rows if row.label == label]
        for row in sorted(own, key=lambda r: new_data._unit(r.part + r.alert.alert_id)):
            most = TECHNIQUE_RECORDING_CAP if row.part == "techniques" else per_recording
            if groups[row.group] >= per_group or recordings[row.recording] >= most:
                continue
            groups[row.group] += 1
            recordings[row.recording] += 1
            queues[source_of(row)].append(row)
        taken = 0
        while taken < per_label and any(queues.values()):
            for name in sorted(queues):
                if queues[name] and taken < per_label:
                    chosen.append(queues[name].pop(0))
                    taken += 1
    return chosen


def parts_of(suite: host_sealed.HostSuite) -> list[str]:
    return [name for name, (own, _) in host_sealed.PARTS.items() if own == suite]


def sample_of(suite: host_sealed.HostSuite) -> list[NewAlert]:
    light = [
        row.model_copy(update={"alert": neighbour_view(row.alert)})
        for part in parts_of(suite)
        for row in _read(part)
    ]
    order = {(row.part, row.alert.alert_id): n for n, row in enumerate(pick(light, suite))}
    full = [
        row
        for part in parts_of(suite)
        for row in _read(part)
        if (row.part, row.alert.alert_id) in order
    ]
    return sorted(full, key=lambda row: order[row.part, row.alert.alert_id])


def results_path(suite: host_sealed.HostSuite) -> Path:
    return host_sealed.folder() / f"results_{suite}.jsonl"


def results(suite: host_sealed.HostSuite) -> list[HostResult]:
    path = results_path(suite)
    if not path.is_file():
        return []
    with path.open(encoding="utf-8") as handle:
        return [HostResult.model_validate_json(line) for line in handle]


def _team_alone(
    router: LLMRouter,
    web: web_team.WebLayer,
    alert: Alert,
    events: Sequence[NormalizedEvent],
    answer: ShadowGuess,
) -> BinaryLabel | None:
    """The agents' own answer. Where ML or an expert rule decided, the product asks no reader; here
    it is asked, so that it can be judged by itself."""
    if answer.guess is None or "reader: " in answer.why or "sign-ins counted" in answer.why:
        return answer.team
    try:
        request = web_team.worst_request(web, events)
        if request is not None:
            own = web_team.read_request(router, web.signals, request, case_id=alert.alert_id)
            return own.verdict
        parts = event_parts(events)
        return host_team.ask_reader(
            router, parts, claim=alert.rule_title, case_id=alert.alert_id
        ).verdict
    except (NeedsHuman, ValueError):
        return None


def final_test(suite: host_sealed.HostSuite) -> list[HostResult]:
    """Answer the sample by the product's own code. Finished chunks are kept, so a stopped run goes
    on where it was; no answer is replaced."""
    check_freeze()
    rows = sample_of(suite)
    memory = shared_memory(get_paths().bench_v2_root.resolve())
    models = local_models(get_paths().config)
    site = SiteMemory(host_sealed.folder() / "no_answers.jsonl")  # nobody has answered anything
    web, hosts = shadow._web_layer(site), shadow._host_layer()
    if web is None or hosts is None:
        raise HostGeneralError("the trained layers are missing")
    done = {(row.recording, row.alert_id) for row in results(suite)}
    for part in parts_of(suite):
        own = [r for r in rows if r.part == part and (r.recording, r.alert.alert_id) not in done]
        for chunk in batched(own, CHUNK):
            with shadow.data_dir(host_sealed.folder() / part):
                store = EventStore(get_paths().warden_db)
                alerts = [row.alert for row in chunk]
                answers = shadow.guess_alerts(
                    alerts, store, {}, memory, models, None, web, site, hosts
                )
                opinions = {a.alert_id: shadow.layer_ml(a, store, web, hosts) for a in alerts}
                router = LLMRouter(
                    models,
                    cassette=Cassette(get_paths().llm_db, mode="record"),
                    budget=Budget(get_paths().llm_db),
                    invoke=default_invoker({}),  # no key: no hosted provider
                )
                teams = {
                    a.alert_id: _team_alone(
                        router,
                        web,
                        a,
                        store.normalized_events(a.trigger_event_ids),
                        answers[a.alert_id],
                    )
                    for a in alerts
                }
            with results_path(suite).open("a", encoding="utf-8", newline="\n") as out:
                for row in chunk:
                    answer = answers[row.alert.alert_id]
                    result = HostResult(
                        suite=suite,
                        source=source_of(row),
                        recording=row.recording,
                        group=row.group,
                        alert_id=row.alert.alert_id,
                        label=row.label,
                        ml=opinions[row.alert.alert_id],
                        team=teams[row.alert.alert_id],
                        guess=answer.guess,
                        why=answer.why,
                    )
                    out.write(result.model_dump_json() + "\n")
    return results(suite)


ANSWERS: dict[str, Callable[[HostResult], BinaryLabel | None]] = {
    "ML": lambda row: row.ml,
    "agents": lambda row: row.team,
    "combined": lambda row: row.guess,
}


def interval(
    rows: Sequence[HostResult],
    answer: Callable[[HostResult], BinaryLabel | None],
    *,
    draws: int = 1000,
) -> tuple[float, float]:
    """95% interval of the share that is right, drawing whole groups with replacement."""
    groups: dict[str, list[bool]] = defaultdict(list)
    for row in rows:
        groups[row.group].append(answer(row) == row.label)
    names, rng, shares = sorted(groups), random.Random(0), []  # noqa: S311
    for _ in range(draws):
        drawn = [x for name in rng.choices(names, k=len(names)) for x in groups[name]]
        shares.append(sum(drawn) / len(drawn))
    shares.sort()
    return shares[int(draws * 0.025)], shares[int(draws * 0.975)]


def summary(rows: Sequence[HostResult]) -> list[str]:
    """Markdown lines: the suite and each source, right out of all alerts."""
    lines = [
        "| Alerts from | Alerts | ML | Agents | Combined | Attacks found | False alarms |",
        "|---|---|---|---|---|---|---|",
    ]
    for name in ("all", *sorted({row.source for row in rows})):
        own = [row for row in rows if name in ("all", row.source)]
        cells = []
        for answer in ANSWERS.values():
            share = sum(answer(row) == row.label for row in own) / len(own)
            cells.append(f"{share:.1%}")
        if name == "all":
            low, high = interval(own, ANSWERS["combined"])
            cells[-1] = f"**{cells[-1]}** [{low:.1%}, {high:.1%}]"
        attacks = [row for row in own if row.label == "attack"]
        benign = [row for row in own if row.label == "benign"]
        found = sum(row.guess == "attack" for row in attacks)
        false = sum(row.guess == "attack" for row in benign)
        lines.append(
            f"| {name} | {len(own)} | {' | '.join(cells)} | {found}/{len(attacks)} "
            f"| {false}/{len(benign)} |"
        )
    return lines
