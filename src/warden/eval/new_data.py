"""A test on recordings the project had never used (ARCHITECTURE §17.12).

``build`` turns downloaded recordings into labelled alerts, ``run`` lets the unchanged system answer
a sample of them the way ``warden shadow run --agents`` does, ``score`` counts. The plan with the
sampling rules is ``reports/final/new_data/PLAN.md``. Everything is written below
``data/shadow/new_data``. Half of the material is ``sealed``: :func:`is_sealed` names it, and
``build`` never opens it.

The recordings are untrusted: a name inside an archive never becomes a path outside the work
folder, and no label, file name or site name reaches a model.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import zipfile
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from functools import partial
from itertools import batched, repeat
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus, urlsplit
from xml.sax.saxutils import escape, quoteattr

import yaml

from warden.agents.case_memory import CaseMemory
from warden.detection.alert_builder import run_detection
from warden.detection.families import load_families
from warden.detection.risk_score import load_weights
from warden.detection.sigma_runner import load_rules
from warden.eval import shadow
from warden.eval.bench_v2.build import rule_channels
from warden.eval.bench_v2.labels import join_ait, label_alert
from warden.eval.bench_v2.secalert_adapter import load_secalert_vocab, to_event_and_alert
from warden.eval.bench_v2.triage_runs import local_models, shared_memory
from warden.ingest.event_store import EventStore
from warden.ingest.loaders.apache_loader import iter_apache_batches
from warden.ingest.loaders.evtx_loader import load_evtx, record_from_xml
from warden.ingest.loaders.ssh_loader import iter_ssh_batches
from warden.ingest.normalize import normalise_records
from warden.ingest.provenance import load_provenance
from warden.ingest.records import RawRecord
from warden.ml.training_data import neighbour_view
from warden.models.alerts import Alert
from warden.models.bench_v2 import BinaryLabel, EventLine
from warden.models.config_models import ModelsConfig
from warden.models.ml import TrainingSuite
from warden.models.new_data import NewAlert, NewResult, NewSuite
from warden.models.secalert import SecAlertRecord
from warden.paths import get_paths

SEED = 20261225
PER_LABEL = 150
OPEN_TESTBEDS = ("fox", "harrison", "shaw")  # wardbeck, wheeler and wilson are sealed
_ATOMIC_DIR = "attacks_by_category_atomic_and_tools_removed"
_TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")
_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
_ODD = re.compile(
    r"['\"<>;|`$]|\.\./|\b(?:select|union|script|alert|eval|exec|passwd|cmd|concat|sleep)\b", re.I
)
_CRS_ID = re.compile(r'\[id "(\d+)"\]')
_AUDIT_PART = re.compile(r"(?ms)^--[0-9a-f]+-([A-Z])--\n(.*?)(?=^--[0-9a-f]+-[A-Z]--|\Z)")
_CRS_TOTALS = ("949", "959", "980")  # rules that only add up the others
_WORKERS = 4
_BATCH = 5000


class NewDataError(RuntimeError):
    """An input is missing or not as expected. Never quotes a log."""


def _unit(text: str) -> float:
    return (
        int(hashlib.sha256(f"{SEED}:{text}".encode("utf-8", "replace")).hexdigest()[:8], 16) / 2**32
    )


def is_sealed(name: str) -> bool:
    """Whether a technique, folder or web site belongs to the half that stays closed."""
    return _unit(name) >= 0.5


def work_root() -> Path:
    return get_paths().shadow_dir / "new_data"


def raw_root() -> Path:
    return get_paths().data / "raw" / "new_data"


# --- Windows --------------------------------------------------------------------------------


def ecs_to_xml(row: dict[str, Any]) -> str | None:
    """A Winlogbeat record as the event XML Windows writes, or None for a record of another kind."""
    log = row.get("winlog")
    if not isinstance(log, dict) or not {"event_id", "channel", "computer_name"} <= log.keys():
        return None
    data = log.get("event_data") or {}
    values = "".join(
        f"<Data Name={quoteattr(str(name))}>{escape(str(value))}</Data>"
        for name, value in data.items()
        if isinstance(value, (str, int, float))
    )
    return (
        f'<Event xmlns="{_NS}"><System><EventID>{escape(str(log["event_id"]))}</EventID>'
        f"<TimeCreated SystemTime={quoteattr(str(row['@timestamp']))}></TimeCreated>"
        f"<Channel>{escape(str(log['channel']))}</Channel>"
        f"<Computer>{escape(str(log['computer_name']))}</Computer></System>"
        f"<EventData>{values}</EventData></Event>"
    )


def _office_records(path: Path, name: str, channels: frozenset[str]) -> Iterator[RawRecord]:
    """One line at a time: the largest of these files does not fit in memory as records."""
    with path.open(encoding="utf-8", errors="replace") as handle:
        for index, line in enumerate(handle):
            try:
                row = json.loads(line)
                if (row.get("winlog") or {}).get("channel") not in channels:
                    continue
                text = ecs_to_xml(row)
                if text is not None:
                    yield record_from_xml(index, text, name)
            except (ValueError, KeyError, TypeError, AttributeError, SyntaxError):
                continue


def _evtx_records(path: Path, name: str, channels: frozenset[str]) -> list[RawRecord]:
    try:
        found = load_evtx(path).records
    except Exception:  # a damaged file breaks the parser in many ways: it gives no events
        return []
    return [replace(r, source_file=name) for r in found if r.channel in channels]


def recording_of(member: str, *, sealed: bool = False) -> str | None:
    """The recording of the open (or the ``sealed``) half an archive member belongs to: one test
    run, or one single file."""
    parts = member.split("/")
    if not member.endswith(".evtx") or len(parts) < 3:
        return None
    if parts[1] == _ATOMIC_DIR:
        test = parts[-1].split("_", 1)[0]  # T1119-1_Security.evtx
        technique = _TECHNIQUE.match(test)
        if technique is None or is_sealed(technique[0]) != sealed:
            return None
        return f"atomic/{test}"
    if parts[1].startswith(("TA00", "EVTX_full_APT")):
        name = "/".join(parts[1:])
        return f"mitre/{name}" if is_sealed(name) == sealed else None
    return None


def _attack_files(raw: Path, target: Path, *, sealed: bool = False) -> list[tuple[Path, str]]:
    """Every open (or ``sealed``) attack file, extracted under a number, with its recording."""
    target.mkdir(parents=True, exist_ok=True)
    files: list[tuple[Path, str]] = []
    seen: set[str] = set()
    for archive in sorted([*raw.glob("atomic-evtx/*.zip"), *raw.glob("evtx-to-mitre/*.zip")]):
        with zipfile.ZipFile(archive) as source:
            for member in sorted(source.namelist()):
                recording = recording_of(member, sealed=sealed)
                key = f"{recording}/{member.rsplit('/', 1)[-1]}"
                if recording is None or key in seen:  # one test is filed under several tactics
                    continue
                seen.add(key)
                path = target / f"{len(files):05d}.evtx"
                if not path.exists():
                    path.write_bytes(source.read(member))
                files.append((path, recording))
    if not files:
        raise NewDataError("no attack recordings found")
    return files


def _alerts(store: EventStore) -> Sequence[Alert]:
    config = get_paths().config
    return run_detection(
        store, load_rules(config / "sigma"), families=load_families(config / "alert_families.yaml")
    ).alerts


def _windows(part: str, files: list[tuple[Path, str]], label: BinaryLabel) -> list[NewAlert]:
    """Load ``files`` into the part's store and label every alert by the recording it comes from.

    Every recording gets its own host name in the store, so that nothing links two recordings.
    """
    paths = get_paths()
    channels = rule_channels(load_rules(paths.config / "sigma"))
    provenance = load_provenance(paths.config / "field_provenance.yaml")
    store = EventStore(paths.warden_db)
    recording: dict[str, str] = {}
    numbers = {rec: n for n, rec in enumerate(dict.fromkeys(rec for _, rec in files))}
    names = [f"{part}-{i:05d}" for i in range(len(files))]

    def store_all(name: str, rec: str, records: Iterable[RawRecord]) -> None:
        recording[name] = rec
        for batch in batched(records, _BATCH):
            hosted = [replace(r, host=f"{r.host}-{numbers[rec]}") for r in batch]
            store.insert_events(
                normalise_records(hosted, config=provenance, source_sha256={name: "0" * 64})
            )

    if label == "benign":
        for name, (path, rec) in zip(names, files, strict=True):
            store_all(name, rec, _office_records(path, name, channels))
    else:
        with ProcessPoolExecutor(_WORKERS) as pool:
            jobs = pool.map(
                _evtx_records, [p for p, _ in files], names, repeat(channels), chunksize=16
            )
            for name, (_, rec), records in zip(names, files, jobs, strict=True):
                store_all(name, rec, records)
    found = []
    for alert in _alerts(store):
        [first, *_] = store.normalized_events(alert.trigger_event_ids[:1])
        found.append(
            NewAlert(
                part=part,
                recording=recording[first.source_file],
                group=alert.rule_title,
                label=label,
                alert=alert,
            )
        )
    return found


# --- server logs ----------------------------------------------------------------------------


def _testbed(testbeds: Path, name: str) -> list[NewAlert]:
    """One AIT testbed. An alert whose trigger holds a labelled line is an attack."""
    roots = [p.parent for p in (testbeds / name).rglob("gather") if p.is_dir()]
    if len(roots) != 1:
        raise NewDataError(f"{name}: expected one gather folder")
    root = roots[0]
    year = int(str(yaml.safe_load((root / "dataset.yaml").read_text("utf-8"))["start"])[:4])
    paths = get_paths()
    provenance = load_provenance(paths.config / "field_provenance.yaml")
    store = EventStore(paths.warden_db)
    lines: list[EventLine] = []
    for path in sorted((root / "gather").rglob("*")):
        if not path.is_file():
            continue
        source = path.relative_to(root).as_posix()
        host = source.split("/")[1]
        batches = (
            iter_apache_batches(path, host=host)
            if "/apache2/" in source
            else iter_ssh_batches(path, year=year, host=host)
        )
        for batch in batches:
            records = [replace(r, source_file=source) for r in batch.records]
            store.insert_events(
                normalise_records(records, config=provenance, source_sha256={source: "0" * 64})
            )
            lines += [
                EventLine(event_id=r.event_id, source_file=source, line_no=n)
                for r, n in zip(records, batch.line_numbers, strict=True)
            ]
    labels = {row.event_id: row.labels for row in join_ait(lines, root / "labels")}
    found = []
    for alert in _alerts(store):
        label, _ = label_alert(alert, labels)
        if label != "ambiguous":
            found.append(
                NewAlert(
                    part=name,
                    recording=f"{name}/{alert.host}",
                    group=f"{name}/{alert.rule_title}",
                    label=label,
                    alert=alert,
                )
            )
    return found


# --- web requests ---------------------------------------------------------------------------


def looks_odd(url: str, body: str) -> bool:
    """Whether a simple keyword filter would raise a harmless request."""
    return _ODD.search(unquote_plus(url) + "\n" + unquote_plus(body)) is not None


def _request(
    *,
    label: BinaryLabel,
    method: str,
    url: str,
    headers: str,
    body: str,
    response: str = "",
    status: int | None = None,
) -> SecAlertRecord:
    split = urlsplit(url)
    uri = split.path + (f"?{split.query}" if split.query else "")
    host = re.search(r"^host:\s*(\S+)", headers, re.I | re.M)
    return SecAlertRecord(
        Label="Attack" if label == "attack" else "Non-Attack",
        rule_name="",
        attack_type="",  # not in the vocabulary: these requests name no attack type
        kill_chain_all="",
        proto="http",
        method=method,
        host=host[1] if host else split.netloc,
        uri=uri,
        parameter=None,
        xff=None,
        req_header=headers,
        req_body=body,
        rsp_header=response,
        rsp_body=None,
        rsp_status=status,
        sip="0.0.0.0",  # noqa: S104  # a placeholder, not an address to bind
        dip="0.0.0.0",  # noqa: S104
        sport=0,
        dport=80,
    )


def _from_json(row: dict[str, Any], label: BinaryLabel) -> SecAlertRecord:
    headers = "\n".join(f"{k}: {v}" for k, v in (row.get("headers") or {}).items())
    return _request(
        label=label,
        method=str(row["method"]),
        url=str(row["url"]),
        headers=headers,
        body=str(row.get("data") or ""),
    )


def parse_audit(text: str) -> Iterator[tuple[str, SecAlertRecord]]:
    """``(rule id, request)`` for every entry of a ModSecurity audit log that a rule named."""
    for entry in re.split(r"(?m)^--[0-9a-f]+-Z--\s*$", text):
        parts = dict(
            re.findall(r"(?ms)^--[0-9a-f]+-([A-Z])--\n(.*?)(?=^--[0-9a-f]+-[A-Z]--|\Z)", entry)
        )
        first, _, headers = parts.get("B", "").strip().partition("\n")
        words = first.split(" ")
        rules = [
            i
            for i in _CRS_ID.findall(parts.get("H", ""))
            if not i.startswith(("949", "959", "980"))
        ]
        if len(words) < 2 or not rules:
            continue
        response = parts.get("F", "").strip()
        status = re.match(r"HTTP/\S+ (\d{3})", response)
        yield (
            rules[0],
            _request(
                label="attack",
                method=words[0],
                url=words[1],
                headers=headers,
                body=parts.get("C", "").strip(),
                response=response,
                status=int(status[1]) if status else None,
            ),
        )


def _web_requests(raw: Path) -> Iterator[tuple[str, str, SecAlertRecord]]:
    """``(recording, group, request)``: a bounded, seeded choice from each source."""
    rng = random.Random(SEED)  # noqa: S311
    with zipfile.ZipFile(raw / "openappsec" / "malicious.zip") as source:
        for member in sorted(source.namelist()):
            rows = json.loads(source.read(member))
            for row in rng.sample(rows, min(40, len(rows))):
                yield "attack-list", f"list/{Path(member).stem}", _from_json(row, "attack")
    blocked: dict[str, list[SecAlertRecord]] = defaultdict(list)
    with zipfile.ZipFile(raw / "modsec2025" / "owasp.zip") as source:
        days = [m for m in sorted(source.namelist()) if m.endswith(".log")]
        for member in days[: len(days) // 2]:  # the later half of the month stays sealed
            for rule, request in parse_audit(source.read(member).decode("utf-8", "replace")):
                blocked[rule].append(request)
    for rule, requests in sorted(blocked.items()):
        for request in rng.sample(requests, min(40, len(requests))):
            yield "blocked", f"blocked/{rule}", request
    for path in sorted((raw / "openappsec" / "legit").rglob("*.json")):
        if is_sealed(path.stem):
            continue
        rows = json.loads(path.read_text("utf-8", "replace"))
        rng.shuffle(rows)
        for odd in (True, False):
            chosen = [r for r in rows if looks_odd(str(r["url"]), str(r.get("data") or "")) == odd]
            for row in chosen[:2]:
                kind = "odd" if odd else "plain"
                yield f"{kind}/{path.stem}", f"site/{path.stem}", _from_json(row, "benign")


def _web(raw: Path) -> list[NewAlert]:
    paths = get_paths()
    vocab = load_secalert_vocab(paths.config / "secalert_vocab.yaml")
    store = EventStore(paths.warden_db)
    found = []
    for index, (recording, group, request) in enumerate(_web_requests(raw)):
        event, alert = to_event_and_alert(request, index, vocab, source_sha256="0" * 64)
        store.insert_events([event])
        label: BinaryLabel = "attack" if request.label == "Attack" else "benign"
        found.append(
            NewAlert(
                part="web", recording=f"{recording}/{index}", group=group, label=label, alert=alert
            )
        )
    return found


# --- build, sample, run, score --------------------------------------------------------------


def _part_dir(suite: NewSuite, part: str) -> Path:
    return work_root() / suite / part


def build(suite: NewSuite) -> list[NewAlert]:
    """Every labelled alert of ``suite``, also written to ``alerts.jsonl``. No model is used."""
    root = work_root() / suite
    if (root / "alerts.jsonl").exists():
        raise NewDataError(f"{suite} is already built")
    raw = raw_root()  # taken before a part gets its own data folder
    office = sorted((raw / "ainception" / "v7").rglob("*.ecslogs"))
    jobs: dict[str, Callable[[], list[NewAlert]]]
    if suite == "windows_new":
        files = _attack_files(raw, root / "extracted")
        benign = [(p, f"office/{p.parts[-4]}/{p.stem}") for p in office]
        if not benign:
            raise NewDataError("no office recordings found")
        jobs = {
            "attack": lambda: _windows("attack", files, "attack"),
            "office": lambda: _windows("office", benign, "benign"),
        }
    elif suite == "server_new":
        jobs = {name: partial(_testbed, raw / "ait", name) for name in OPEN_TESTBEDS}
    else:
        jobs = {"web": partial(_web, raw)}
    found: list[NewAlert] = []
    for part, job in jobs.items():
        folder = _part_dir(suite, part)
        folder.mkdir(parents=True)
        with shadow.data_dir(folder):
            found += job()
    _write(root / "alerts.jsonl", found)
    return found


def _write(path: Path, rows: Iterable[NewAlert | NewResult]) -> None:
    path.write_text(
        "".join(r.model_dump_json() + "\n" for r in rows), encoding="utf-8", newline="\n"
    )


def pick(alerts: Sequence[NewAlert], *, per_label: int, caps: Caps) -> list[NewAlert]:
    """A seeded sample of each label in which no group and no recording can dominate."""
    chosen: list[NewAlert] = []
    for label, (per_group, per_recording) in caps.items():
        groups: Counter[str] = Counter()
        recordings: Counter[str] = Counter()
        taken = 0
        for row in sorted(
            (a for a in alerts if a.label == label), key=lambda a: _unit(a.part + a.alert.alert_id)
        ):
            if taken == per_label:
                break
            if groups[row.group] >= per_group or recordings[row.recording] >= per_recording:
                continue
            groups[row.group] += 1
            recordings[row.recording] += 1
            taken += 1
            chosen.append(row)
    return chosen


Caps = dict[BinaryLabel, tuple[int, int]]  # most alerts per group, most per recording
LIMITS: dict[NewSuite, Caps] = {
    "windows_new": {"attack": (10, 2), "benign": (30, PER_LABEL)},
    "server_new": {"attack": (10, PER_LABEL), "benign": (10, PER_LABEL)},
    "web_new": {"attack": (11, 1), "benign": (2, 1)},
}


def _read_alerts(suite: NewSuite) -> Iterator[NewAlert]:
    """One at a time: a single server alert can name hundreds of thousands of log lines."""
    path = work_root() / suite / "alerts.jsonl"
    if not path.is_file():
        raise NewDataError(f"{suite} is not built")
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            yield NewAlert.model_validate_json(line)


def _light(row: NewAlert) -> NewAlert:
    """``row`` without its event ids and texts, as a neighbour alert is read everywhere else."""
    return row.model_copy(update={"alert": neighbour_view(row.alert)})


def sample_of(suite: NewSuite) -> list[NewAlert]:
    """The sample, in full. Which alerts are in it depends only on the plan's seed and caps."""
    chosen = pick(
        [_light(row) for row in _read_alerts(suite)],
        per_label=PER_LABEL,
        caps=LIMITS[suite],
    )
    order = {(row.part, row.alert.alert_id): n for n, row in enumerate(chosen)}
    full = [r for r in _read_alerts(suite) if (r.part, r.alert.alert_id) in order]
    return sorted(full, key=lambda row: order[row.part, row.alert.alert_id])


def _answers(
    rows: Sequence[NewAlert],
    pool: Sequence[Alert],
    memory: CaseMemory,
    models: ModelsConfig,
    roots: dict[TrainingSuite, Path],
) -> list[NewResult]:
    """ML, the team and the best guess for alerts of one part, by the shadow run's own code."""
    paths = get_paths()
    weights = load_weights(paths.config / "risk_score.yaml")
    store = EventStore(paths.warden_db)
    alerts = [row.alert for row in rows]
    scores = shadow.assess(alerts, pool, store, weights, roots).ml
    answers = shadow.guess_alerts(alerts, store, scores, memory, models, None)
    found = []
    for row in rows:
        score, answer = scores.get(row.alert.alert_id), answers[row.alert.alert_id]
        ml: BinaryLabel | None = None
        if score is not None:
            ml = "attack" if score.attack else "benign"
        found.append(
            NewResult(
                alert_id=row.alert.alert_id,
                part=row.part,
                recording=row.recording,
                group=row.group,
                label=row.label,
                ml=ml,
                team=answer.team,
                guess=answer.guess,
                why=answer.why,
            )
        )
    return found


def run(suite: NewSuite, *, chunk: int = 20) -> None:
    """Answer the sample. Finished chunks are kept, so a stopped run goes on where it was."""
    root = work_root() / suite
    rows = sample_of(suite)
    pools: dict[str, list[Alert]] = defaultdict(list)
    for alert in _read_alerts(suite):
        pools[alert.part].append(neighbour_view(alert.alert))
    memory = shared_memory(get_paths().bench_v2_root.resolve())
    models = local_models(get_paths().config)
    roots = shadow.model_roots_of()
    done = {(r.part, r.alert_id) for r in results(suite)}
    for part in pools:
        left = [r for r in rows if r.part == part and (part, r.alert.alert_id) not in done]
        for start in range(0, len(left), chunk):
            with shadow.data_dir(_part_dir(suite, part)):
                found = _answers(left[start : start + chunk], pools[part], memory, models, roots)
            with (root / "results.jsonl").open("a", encoding="utf-8", newline="\n") as out:
                out.writelines(r.model_dump_json() + "\n" for r in found)


def results(suite: NewSuite) -> list[NewResult]:
    path = work_root() / suite / "results.jsonl"
    if not path.is_file():
        return []
    with path.open(encoding="utf-8") as handle:
        return [NewResult.model_validate_json(line) for line in handle]


METHODS = ("ml", "team", "guess")


def score(rows: Sequence[NewResult], *, draws: int = 1000) -> list[str]:
    """One line per method. No answer counts as wrong; intervals resample whole groups."""
    groups: dict[str, list[NewResult]] = defaultdict(list)
    for row in rows:
        groups[row.group].append(row)
    lines = []
    for method in METHODS:
        right = {name: [getattr(r, method) == r.label for r in g] for name, g in groups.items()}
        rng = random.Random(SEED)  # noqa: S311
        shares = []
        for _ in range(draws):
            drawn = [x for name in rng.choices(sorted(right), k=len(right)) for x in right[name]]
            shares.append(sum(drawn) / len(drawn))
        shares.sort()
        attacks = [r for r in rows if r.label == "attack"]
        benign = [r for r in rows if r.label == "benign"]
        correct = sum(sum(x) for x in right.values())
        lines.append(
            f"{method:6} right {correct}/{len(rows)} = {correct / len(rows):.1%} "
            f"[{shares[int(draws * 0.025)]:.1%}, {shares[int(draws * 0.975)]:.1%}]  "
            f"attacks found {sum(getattr(r, method) == 'attack' for r in attacks)}/{len(attacks)}  "
            f"false alarms {sum(getattr(r, method) == 'attack' for r in benign)}/{len(benign)}  "
            f"no answer {sum(getattr(r, method) is None for r in rows)}"
        )
    return lines
