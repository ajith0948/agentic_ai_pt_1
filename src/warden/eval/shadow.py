"""Shadow run over the user's own logs, and the two-reviewer score (ARCHITECTURE §17.9).

The logs are private and untrusted. The run loads them into its own data directory
``data/shadow/<run_id>/``, runs the detection rules and writes a review sheet. It calls no model,
takes no response action and opens no network connection. No raw log text goes into the sheet's
summary, and no cell can be run as a spreadsheet formula.
"""

from __future__ import annotations

import csv
import os
import random
import re
import secrets
from collections import Counter
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import ValidationError

from warden.datasets import sha256_of
from warden.detection.alert_builder import run_detection
from warden.detection.families import load_families
from warden.detection.risk_score import load_weights, neighbours_of, score_alert
from warden.detection.sigma_runner import load_rules
from warden.eval.labeling import LabelingError, cohens_kappa
from warden.ingest.event_store import EventStore
from warden.ingest.loaders.apache_loader import iter_apache_batches
from warden.ingest.loaders.evtx_loader import load_evtx
from warden.ingest.loaders.ssh_loader import iter_ssh_batches
from warden.ingest.normalize import normalise_records
from warden.ingest.provenance import load_provenance
from warden.ingest.records import LoadResult
from warden.models.alerts import Alert
from warden.models.config_models import ProvenanceConfig
from warden.models.risk import RiskWeights
from warden.models.shadow import MethodAccuracy, ShadowFile, ShadowReport, ShadowScore
from warden.paths import get_paths, reset_caches

SHEET_NAME = "review_sheet.csv"
REPORT_NAME = "shadow_report.json"
SHEET_COLUMNS = (
    "alert_id",
    "rule_title",
    "level",
    "risk",  # rule risk score, 0 to 1 (ARCHITECTURE §17.4)
    "host",
    "first_seen",
    "summary",
    "reviewer_label",
    "note",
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


def _write_sheet(
    path: Path, alerts: Sequence[Alert], risks: dict[str, float], store: EventStore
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
                alert.host,
                alert.first_seen.isoformat(),
                _summary(alert, store),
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
def _data_dir(run_dir: Path) -> Iterator[None]:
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


def _notes(files: Sequence[ShadowFile], events: int, rule_errors: Sequence[str]) -> list[str]:
    notes = [
        "The logs and this run directory are private data. Keep them on this machine.",
        "No model was called and no response action was taken.",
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


def run_shadow(logs_dir: Path, *, sample: int = 60, seed: int = 0) -> ShadowReport:
    """Load ``logs_dir``, run the rules and write ``data/shadow/<run_id>/review_sheet.csv``."""
    if sample < 1:
        raise ShadowError("sample must be at least 1")
    if not logs_dir.is_dir():
        raise ShadowError(f"not a directory: {logs_dir}")
    logs = logs_dir.resolve()
    root = _shadow_root()
    if root.is_relative_to(logs) or logs.is_relative_to(root):
        raise ShadowError("the logs directory and the shadow output must not contain each other")
    run_id = f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}"
    run_dir = root / run_id
    run_dir.mkdir(parents=True, exist_ok=False)

    with _data_dir(run_dir):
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
        store.store_alerts(detection.alerts)
        picked = stratified_sample(detection.alerts, sample=sample, seed=seed)
        sheet = run_dir / SHEET_NAME
        _write_sheet(sheet, picked, _risks(picked, detection.alerts, weights), store)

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
            alerts=len(detection.alerts),
            alerts_by_level=dict(Counter(a.rule_level for a in detection.alerts)),
            sampled_by_level=dict(Counter(a.rule_level for a in picked)),
            sampled_ids=[a.alert_id for a in picked],
            rule_errors=rule_errors,
            notes=[*_notes(files, events, rule_errors), *notes],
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
    correct = agreed.count("attack")
    rules = MethodAccuracy(
        method="rules",
        n=len(agreed),
        correct=correct,
        accuracy=correct / len(agreed) if agreed else None,
    )
    return ShadowScore(
        run_id=run_id,
        n_rows=len(report.sampled_ids),
        n_unsure=len(report.sampled_ids) - len(compared),
        n_compared=len(compared),
        n_agreed=len(agreed),
        kappa=kappa,
        kappa_reason=reason,
        accuracy=[rules],
    )
