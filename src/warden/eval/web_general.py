"""The web layer on sources it did not learn from (ARCHITECTURE §17.13, reports/final/general).

``check`` leaves one learning source out at a time: ML learns from the others and the web team
answers a sample of the one left out. All design choices were made on these numbers.
``train_final`` learns from all of them. The sealed sources are read by ``final_test`` only.

Results are appended in small chunks, so a run that stops goes on where it was.
"""

from __future__ import annotations

import hashlib
import json
import random
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import suppress
from functools import partial
from itertools import batched
from pathlib import Path

from warden.agents.web_team import decide, explain, ml_opinion, read_request
from warden.eval import web_sealed, web_sources
from warden.eval.bench_v2.triage_runs import local_models
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette
from warden.llm.router import LLMRouter, NeedsHuman, default_invoker
from warden.models.bench_v2 import BinaryLabel
from warden.models.web_request import Place, WebRequest
from warden.models.web_sources import LabelledRequest, WebResult
from warden.paths import get_paths
from warden.web import value_model as vm
from warden.web.hard_signs import HardSign, HardSigns, hard_sign, unusual_method
from warden.web.installed import hard_signs, model_dir, signal_set, signs_path
from warden.web.signals import SignalSet
from warden.web.values import request_values

CHUNK = 10
_ROWS = "learning_3.jsonl"  # each round learned from more sources than the one before


class WebGeneralError(RuntimeError):
    """The step cannot run. The message holds no request text."""


def root() -> Path:
    return get_paths().bench_v2_root.resolve() / "web_general"


def _write(path: Path, rows: Iterable[LabelledRequest | WebResult], *, append: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a" if append else "w", encoding="utf-8", newline="\n") as out:
        out.writelines(row.model_dump_json() + "\n" for row in rows)


def learning_rows() -> list[LabelledRequest]:
    """Every learning request, read once from the sources and kept."""
    path = root() / _ROWS
    if not path.is_file():
        web_sources.check_ready()
        rows = [row for read in web_sources.LEARNING.values() for row in read()]
        rows += web_sealed.opened()
        partial = path.with_suffix(".partial")
        _write(partial, rows, append=False)
        partial.replace(path)
    with path.open(encoding="utf-8") as handle:
        return [LabelledRequest.model_validate_json(line) for line in handle]


REAL_HITS = 3  # of about 38,000 requests of real people
OTHER_SHARE = 0.01  # of the harmless requests of the learning sources
_EACH = 60  # odd and plain requests per real site
# "The address of another server is a plain number": public sites cannot show that offices send this
# all day.
_NEVER_HARD = frozenset({"931100"})


def count_hard_signs() -> HardSigns:
    """Which patterns real visitors almost never send. Only harmless requests are looked at."""
    signals = signal_set()

    def fired(request: WebRequest) -> set[tuple[str, Place]]:
        return {
            (rule.rule_id, value.place)
            for value in request_values(request)
            for rule in signals.matches(value.place, value.text)
        }

    real: Counter[tuple[str, Place]] = Counter()
    groups, requests, methods = set(), 0, 0
    for row in web_sources.sites(sealed=False, each=_EACH):
        real.update(fired(row.request))
        groups.add(row.group)
        requests += 1
        methods += unusual_method(row.request)
    harmless = [row for row in learning_rows() if row.label == "benign"]
    other = Counter(key for row in harmless for key in fired(row.request))
    return HardSigns(
        real_requests=requests,
        real_sites=len(groups),
        unusual_methods_seen=methods,
        signs=tuple(
            HardSign(
                rule_id=rule.rule_id,
                place=place,
                real_hits=real[rule.rule_id, place],
                other_harmless_share=round(other[rule.rule_id, place] / len(harmless), 5),
            )
            for rule in signals.rules
            for place in rule.places
            if rule.level == 1
            and rule.rule_id not in _NEVER_HARD
            and real[rule.rule_id, place] <= REAL_HITS
            and other[rule.rule_id, place] <= OTHER_SHARE * len(harmless)
        ),
    )


def training(rows: Sequence[LabelledRequest]) -> list[vm.TrainingRequest]:
    """Without the harmless rows that hold a hard sign: most of them carry a wrong label."""
    signals, signs = signal_set(), hard_signs()
    return [
        vm.TrainingRequest(
            request=row.request, attack=row.label == "attack", source=row.source, group=row.group
        )
        for row in rows
        if row.label == "attack" or hard_sign(signs, signals, row.request) is None
    ]


def train_final() -> vm.ValueModel:
    model = vm.fit(vm.prepare(signal_set(), training(learning_rows())), seeds=3)
    vm.save(model, model_dir())
    return model


def _router() -> LLMRouter:
    path = root() / "llm.sqlite"
    return LLMRouter(
        local_models(get_paths().config),
        cassette=Cassette(path, mode="record"),
        budget=Budget(path),
        invoke=default_invoker({}),  # no key: no hosted provider
    )


def _answer(
    router: LLMRouter, signals: SignalSet, model: vm.ValueModel, row: LabelledRequest, number: int
) -> WebResult:
    """The team's answer, and beside it what ML and the reader say on their own. The team asks the
    reader about unclear requests only; here it reads every one, so that it can be judged."""
    case_id = f"{row.source}-{number}"
    reader: BinaryLabel | None = None
    combined: BinaryLabel | None = None
    why = "no answer"
    with suppress(NeedsHuman):
        reader = read_request(router, signals, row.request, case_id=case_id).verdict
    with suppress(NeedsHuman):
        decision = decide(router, signals, model, row.request, case_id=case_id, signs=hard_signs())
        combined, why = decision.verdict, explain(decision)
    score = model.score(signals, row.request).score
    return WebResult(
        source=row.source,
        number=number,
        group=row.group,
        kind=row.kind,
        label=row.label,
        ml=ml_opinion(score),
        ml_score=score,
        reader=reader,
        combined=combined,
        why=why,
    )


def results(path: Path) -> list[WebResult]:
    if not path.is_file():
        return []
    with path.open(encoding="utf-8") as handle:
        return [WebResult.model_validate_json(line) for line in handle]


def answer_all(
    path: Path,
    rows: Sequence[LabelledRequest],
    signals: SignalSet,
    model: Callable[[], vm.ValueModel],
) -> None:
    """Answer ``rows`` of one source, skipping what ``path`` already holds."""
    done = {result.number for result in results(path)}
    left = [(number, row) for number, row in enumerate(rows) if number not in done]
    if not left:
        return
    router, fitted = _router(), model()
    for chunk in batched(left, CHUNK):
        _write(path, [_answer(router, signals, fitted, row, n) for n, row in chunk], append=True)


def check(name: str, *, per_label: int, seed: int, only: Sequence[str] = ()) -> list[WebResult]:
    """Every learning source with both labels, each answered by a model that never saw it."""
    rows, signals = learning_rows(), signal_set()
    folder = root() / "check" / name
    prepared: list[vm.Prepared] = []

    def without(source: str) -> vm.ValueModel:
        if not prepared:
            prepared.append(vm.prepare(signals, training(rows)))
        return vm.fit(prepared[0], without=source)

    found = []
    for source in web_sources.LEARNING:
        own = [row for row in rows if row.source == source]
        if len({row.label for row in own}) < 2 or (only and source not in only):
            continue
        path = folder / f"{source}.jsonl"
        chosen = web_sources.sample(own, per_label, seed=seed)
        answer_all(path, chosen, signals, partial(without, source))
        found += results(path)
    return found


def frozen_files() -> dict[str, Path]:
    """Everything that decides an answer."""
    paths = get_paths()
    package = Path(__file__).resolve().parents[1]
    files = {
        "ml/value_model.joblib": model_dir() / vm.FILE,
        "config/web_signals.json": paths.config / "web_signals.json",
        "config/web_hard_signs.json": signs_path(),
        "config/models.yaml": paths.config / "models.yaml",
        "prompts/web_reader.md": paths.prompts / "web_reader.md",
        "agents/web_team.py": package / "agents" / "web_team.py",
        "security/spotlight.py": package / "security" / "spotlight.py",
    }
    for name in ("hard_signs", "signals", "value_model", "values"):
        files[f"web/{name}.py"] = package / "web" / f"{name}.py"
    return files


def _hashes() -> dict[str, str]:
    # Line ends differ between checkouts; the model file has none to change.
    return {
        name: hashlib.sha256(
            path.read_bytes()
            if path.suffix == ".joblib"
            else path.read_bytes().replace(b"\r\n", b"\n")
        ).hexdigest()
        for name, path in frozen_files().items()
    }


def freeze_path() -> Path:
    return get_paths().root / "reports" / "final" / "general" / "freeze_3.json"


def freeze() -> Path:
    """Write down what will be tested on the sealed sources. Done once, before they are opened."""
    path = freeze_path()
    if path.exists():
        raise WebGeneralError("already frozen")
    path.write_text(json.dumps(_hashes(), indent=1) + "\n", encoding="utf-8", newline="\n")
    return path


def check_freeze() -> None:
    """Refuse a test of anything but the frozen design."""
    path = freeze_path()
    if not path.is_file():
        raise WebGeneralError("nothing is frozen")
    frozen, now = json.loads(path.read_text(encoding="utf-8")), _hashes()
    changed = sorted(
        name for name in frozen.keys() | now.keys() if frozen.get(name) != now.get(name)
    )
    if changed:
        raise WebGeneralError(f"changed since the freeze: {', '.join(changed)}")


def _share(rows: Sequence[WebResult], answer: Callable[[WebResult], BinaryLabel | None]) -> float:
    return sum(answer(row) == row.label for row in rows) / len(rows) if rows else float("nan")


ANSWERS: dict[str, Callable[[WebResult], BinaryLabel | None]] = {
    "ML": lambda row: row.ml,
    "agents": lambda row: row.reader,
    "combined": lambda row: row.combined,
}


def interval(
    rows: Sequence[WebResult],
    answer: Callable[[WebResult], BinaryLabel | None],
    *,
    draws: int = 1000,
) -> tuple[float, float]:
    """95% interval of the share that is right, drawing whole groups with replacement."""
    groups: dict[tuple[str, str], list[bool]] = defaultdict(list)
    for row in rows:
        groups[row.source, row.group].append(answer(row) == row.label)
    names, rng, shares = sorted(groups), random.Random(0), []  # noqa: S311
    for _ in range(draws):
        drawn = [x for name in rng.choices(names, k=len(names)) for x in groups[name]]
        shares.append(sum(drawn) / len(drawn))
    shares.sort()
    return shares[int(draws * 0.025)], shares[int(draws * 0.975)]


def summary(rows: Sequence[WebResult]) -> Iterator[str]:
    """One line per source and answer; "mean" counts every source the same."""
    sources = list(dict.fromkeys(row.source for row in rows))
    for name, answer in ANSWERS.items():
        shares = []
        for source in sources:
            own = [row for row in rows if row.source == source]
            shares.append(_share(own, answer))
            attacks = [row for row in own if row.label == "attack"]
            harmless = [row for row in own if row.label == "benign"]
            low, high = interval(own, answer)
            yield (
                f"{name:9}{source:14} right {shares[-1]:6.1%} [{low:.0%}, {high:.0%}] of {len(own)}"
                f"  found {sum(answer(r) == 'attack' for r in attacks)}/{len(attacks)}"
                f"  false alarms {sum(answer(r) == 'attack' for r in harmless)}/{len(harmless)}"
                f"  no answer {sum(answer(r) is None for r in own)}"
            )
        yield f"{name:9}mean of sources {sum(shares) / len(shares):.1%}, worst {min(shares):.1%}"


def final_samples() -> dict[str, list[LabelledRequest]]:
    """The sealed samples, drawn once and kept. Refused when the design changed since the freeze."""
    check_freeze()
    folder = root() / "final_3" / "samples"
    if not folder.is_dir():
        known = {web_sealed.key(row.request) for row in learning_rows()}
        drawn: dict[str, list[LabelledRequest]] = {}
        for source, read in web_sealed.SEALED.items():
            rows = web_sealed.fresh(read(), known)
            drawn[source] = web_sealed.draw([row for row in rows if row.source == source])
            if beside := [row for row in rows if row.source != source]:
                drawn[beside[0].source] = web_sealed.draw(beside)[: web_sealed.SMALL]
        partial = folder.with_name("samples.partial")
        for source, rows in drawn.items():
            _write(partial / f"{source}.jsonl", rows, append=False)
        partial.replace(folder)
    found = {}
    for path in sorted(folder.glob("*.jsonl")):
        with path.open(encoding="utf-8") as handle:
            found[path.stem] = [LabelledRequest.model_validate_json(line) for line in handle]
    return found


def final_test() -> list[WebResult]:
    """The frozen web team on every sealed source."""
    signals = signal_set()
    found = []
    for source, rows in final_samples().items():
        path = root() / "final_3" / "answers" / f"{source}.jsonl"
        answer_all(path, rows, signals, lambda: vm.load(model_dir()))
        found += results(path)
    return found


def final_summary(rows: Sequence[WebResult]) -> Iterator[str]:
    """The main sources with their mean, then the ones that hold one label only."""
    yield from summary([row for row in rows if row.source in web_sealed.MAIN])
    rest = [row for row in rows if row.source not in web_sealed.MAIN]
    yield from (line for line in summary(rest) if "mean of sources" not in line)
