"""Build the AIT and windows suites inside one suite root (ARCHITECTURE §17.2).

AIT labels are joined per event from the dataset's label files (``label``). Windows labels come
from the archive's role: ``ingest`` writes it per file to ``bench/source_files.jsonl`` and
``detect`` writes each alert's label to ``bench/alert_labels.jsonl``. A file or alert whose role
cannot be established stops the build; nothing ever defaults to benign.

Each step removes its own output before it starts and writes it whole, so a failed or interrupted
run never leaves a file that looks complete. ``detect`` refuses a store that does not hold exactly
the events ``ingest`` finished writing. Extracted files are untrusted log data.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import zipfile
from collections import Counter
from collections.abc import Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Literal

import yaml
from sigma.rule import SigmaRule

from warden.datasets import sha256_of
from warden.detection.alert_builder import run_detection
from warden.detection.families import load_families
from warden.detection.sigma_runner import compile_rule, load_rules
from warden.eval.bench_v2.context import BenchContext, assert_inside_bench
from warden.eval.bench_v2.labels import join_ait, write_event_labels
from warden.eval.bench_v2.sources import list_members, long_path, match_glob, verify_archive
from warden.ingest.event_store import EventStore
from warden.ingest.loaders.apache_loader import iter_apache_batches
from warden.ingest.loaders.evtx_loader import MAX_WORKERS, EvtxStats, iter_evtx_batches
from warden.ingest.loaders.ssh_loader import iter_ssh_batches
from warden.ingest.normalize import normalise_records
from warden.ingest.provenance import load_provenance
from warden.ingest.records import LoadResult
from warden.models.alerts import Alert
from warden.models.bench_v2 import (
    AlertLabel,
    ArchiveSource,
    BenchV2Config,
    BinaryLabel,
    EventLine,
    FileParse,
    MemberRule,
    SourceFile,
    SplitV2,
)
from warden.models.detection import DetectionRun

_AIT_SUITES = ("ait_rm", "ait_santos")
_WINDOWS = "windows"
_ROLE_LABELS: dict[str, BinaryLabel] = {"attack": "attack", "benign": "benign"}  # never "mixed"
_CHANNEL = re.compile(r"\bChannel\s*(?:=\s*'([^']*)'|IN\s*\(([^)]*)\))")
_TECHNIQUE = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)")


class BuildError(RuntimeError):
    """A build step cannot run on complete, trustworthy input."""


def _output(ctx: BenchContext, name: str) -> Path:
    path = ctx.paths.bench_dir / name
    assert_inside_bench(path, ctx)
    return path


def _extracted(ctx: BenchContext) -> Path:
    if ctx.suite not in (*_AIT_SUITES, _WINDOWS):
        raise BuildError(f"only the AIT and windows suites can be built so far, not {ctx.suite}")
    root = ctx.paths.data / "extracted"
    assert_inside_bench(root, ctx)
    if not root.is_dir():
        raise BuildError(f"nothing extracted: run `warden bench extract --suite {ctx.suite}`")
    return root


def _rules(ctx: BenchContext, config: BenchV2Config) -> list[MemberRule]:
    rules = [rule for a in config.archives if a.suite == ctx.suite for rule in a.members]
    if not rules:
        raise BuildError(f"no archive configured for {ctx.suite}")
    return rules


def _log_files(
    ctx: BenchContext, config: BenchV2Config, root: Path
) -> list[tuple[str, Path, MemberRule]]:
    """``(source_file, path, rule)`` for every event log. ``side`` files are never events."""
    names = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
    found: dict[str, MemberRule] = {}
    for rule in _rules(ctx, config):
        if rule.loader == "side":
            continue
        if rule.loader not in ("apache", "ssh"):
            raise BuildError(f"no AIT loader for {rule.loader!r}")
        matched = [name for name in names if match_glob(name, rule.glob)]
        if not matched:
            raise BuildError(f"no extracted file matches {rule.glob!r}")
        found.update(dict.fromkeys(matched, rule))
    files = []
    for name, rule in sorted(found.items()):
        parts = name.split("/")
        if len(parts) < 3 or parts[0] != "gather":
            raise BuildError(f"not under gather/<host>/: {name}")
        assert_inside_bench(root / name, ctx)
        files.append((name, root / name, rule))
    return files


def _year(root: Path) -> int:
    """The year of the scenario, which ``auth.log`` lines do not carry."""
    try:
        data = yaml.safe_load((root / "dataset.yaml").read_text(encoding="utf-8"))
        start, end = (datetime.fromisoformat(str(data[key])).year for key in ("start", "end"))
    except (OSError, yaml.YAMLError, KeyError, TypeError, ValueError) as exc:
        raise BuildError(f"cannot read the year from dataset.yaml: {exc}") from exc
    if start != end:
        raise BuildError(f"dataset.yaml spans {start} to {end}: the auth.log year is ambiguous")
    return start


def _batches(path: Path, rule: MemberRule, host: str, year: int | None) -> Iterator[LoadResult]:
    if rule.loader == "apache":
        return iter_apache_batches(path, host=host)
    assert year is not None
    return iter_ssh_batches(path, year=year, host=host)


def rule_channels(rules: Iterable[SigmaRule]) -> frozenset[str]:
    """The event channels the compiled Windows rules name. Other channels are not ingested."""
    channels: set[str] = set()
    for rule in rules:
        if rule.logsource.product != "windows":
            continue
        for single, many in _CHANNEL.findall(compile_rule(rule).where):
            channels.update([single] if single else re.findall(r"'([^']*)'", many))
    if not channels:
        raise BuildError("no curated Windows rule names a channel")
    return frozenset(channels)


def _role_label(archive: ArchiveSource) -> BinaryLabel:
    label = _ROLE_LABELS.get(archive.role)
    if label is None:
        raise BuildError(f"{archive.name}: role {archive.role!r} gives no label")
    return label


def _split(rule: MemberRule, seed: int, source_file: str) -> SplitV2:
    if (rule.split is None) == (rule.dev_share is None):
        raise BuildError(f"{rule.glob!r} needs exactly one of split and dev_share")
    if rule.split is not None:
        return rule.split
    assert rule.dev_share is not None
    digest = hashlib.sha256(f"{seed}:{source_file}".encode()).hexdigest()
    return "dev" if int(digest[:8], 16) / 2**32 < rule.dev_share else "calibration"


def _sigma_tags(path: Path) -> dict[str, list[str]]:
    """Rule id -> ATT&CK technique ids, from the rules in the pinned Sigma archive."""
    steps: dict[str, list[str]] = {}
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            parts = name.split("/")
            if len(parts) < 3 or not parts[1].startswith("rules") or not name.endswith(".yml"):
                continue
            rule = yaml.safe_load(archive.read(name).decode("utf-8").split("\n---", 1)[0])
            if isinstance(rule, dict) and "id" in rule:
                found = (_TECHNIQUE.fullmatch(str(tag)) for tag in rule.get("tags") or [])
                steps[str(rule["id"])] = sorted({m[1].upper() for m in found if m})
    return steps


def _attack_steps(rule: MemberRule, member: str, sigma: dict[str, list[str]] | None) -> list[str]:
    if rule.attack_steps == "sigma_rule_tags":
        assert sigma is not None
        rule_id = member.rsplit("/", 1)[-1].removesuffix(".evtx")
        if rule_id not in sigma:
            raise BuildError(f"no Sigma rule for the regression sample {member}")
        return sigma[rule_id]
    if rule.attack_steps == "tactic_folder":
        # <repository>/<tactic>/.../<file>; a file at the repository root has no tactic.
        parts = member.split("/")
        return [parts[1]] if len(parts) > 2 else []
    raise BuildError(f"{rule.glob!r} is an attack member without attack_steps")


def _channel_file(channel: str) -> str:
    """The file name Windows gives a channel's log."""
    return channel.replace("/", "%4") + ".evtx"


def _windows_files(
    ctx: BenchContext, config: BenchV2Config, root: Path, channels: frozenset[str]
) -> list[tuple[Path, SourceFile, MemberRule]]:
    """Every log to parse, with its label. Every configured member must still be on disk.

    A benign machine's logs are one file per channel, so only the channels the rules read are
    opened. Attack files mix channels and are all opened.
    """
    wanted = {_channel_file(channel).lower() for channel in channels}
    files: list[tuple[Path, SourceFile, MemberRule]] = []
    archives = [a for a in config.archives if a.suite == _WINDOWS]
    if not archives:
        raise BuildError("no archive configured for windows")
    for archive in archives:
        label = _role_label(archive)
        verify_archive(archive, ctx.source_raw)
        sigma = None
        if any(rule.attack_steps == "sigma_rule_tags" for rule in archive.members):
            sigma = _sigma_tags(ctx.source_raw / archive.local)
        members = list_members(archive, ctx.source_raw)
        for rule in archive.members:
            if rule.loader != "evtx":
                raise BuildError(f"no windows loader for {rule.loader!r}")
            if rule.max_records is not None and label != "benign":
                raise BuildError(f"{archive.name}: an attack file is never read under a cap")
            matched = sorted(name for name in members if match_glob(name, rule.glob))
            if not matched:
                raise BuildError(f"{archive.name}: no member matches {rule.glob!r}")
            if label == "benign":
                matched = [n for n in matched if n.rsplit("/", 1)[-1].lower() in wanted]
            for member in matched:
                source_file = f"{archive.name}/{member}"
                path = root / source_file
                assert_inside_bench(path, ctx)
                path = long_path(path.resolve())
                if not path.is_file():
                    raise BuildError(
                        f"missing after extract (antivirus quarantine?): {source_file}"
                    )
                steps = _attack_steps(rule, member, sigma) if label == "attack" else []
                row = SourceFile(
                    source_file=source_file,
                    archive=archive.name,
                    label=label,
                    attack_steps=steps,
                    split=_split(rule, config.seed, source_file),
                    events=0,
                )
                files.append((path, row, rule))
    return files


def _ingest_windows(ctx: BenchContext, config: BenchV2Config, workers: int) -> list[FileParse]:
    lines_file = _output(ctx, "event_lines.jsonl")
    sources_file = _output(ctx, "source_files.jsonl")
    for name in ("event_lines.jsonl", "source_files.jsonl", "alert_labels.jsonl"):
        _output(ctx, name).unlink(missing_ok=True)
    _output(ctx, "alert_counts.json").unlink(missing_ok=True)
    root = _extracted(ctx)
    channels = rule_channels(load_rules(ctx.paths.config / "sigma"))
    files = _windows_files(ctx, config, root, channels)
    provenance = load_provenance(ctx.paths.config / "field_provenance.yaml")
    assert_inside_bench(ctx.paths.warden_db, ctx)
    # The store is rebuilt whole: events of an earlier channel list must not stay.
    ctx.paths.warden_db.unlink(missing_ok=True)
    store = EventStore(ctx.paths.warden_db)
    lines_file.parent.mkdir(parents=True, exist_ok=True)
    partial = lines_file.with_name(lines_file.name + ".partial")
    table: list[FileParse] = []
    rows: list[SourceFile] = []
    pool = ProcessPoolExecutor(max_workers=workers) if workers > 1 else None
    try:
        with partial.open("w", encoding="utf-8", newline="\n") as out:
            for path, row, rule in files:
                hashes = {row.source_file: sha256_of(path)}
                records = malformed = skipped = 0
                stats = EvtxStats()
                for batch in iter_evtx_batches(
                    path, max_records=rule.max_records, workers=workers, pool=pool, stats=stats
                ):
                    kept = [
                        replace(r, source_file=row.source_file)
                        for r in batch.records
                        if r.channel in channels
                    ]
                    events = normalise_records(kept, config=provenance, source_sha256=hashes)
                    store.insert_events(events)
                    out.writelines(
                        EventLine(
                            event_id=r.event_id, source_file=row.source_file, line_no=r.index + 1
                        ).model_dump_json()
                        + "\n"
                        for r in kept
                    )
                    records += len(kept)
                    malformed += batch.malformed
                    skipped += len(batch.records) - len(kept)
                lines = records + malformed + skipped
                table.append(
                    FileParse(
                        source_file=row.source_file,
                        lines=lines,
                        records=records,
                        malformed=malformed,
                        skipped=skipped,
                        parse_rate=records / lines if lines else None,
                    )
                )
                read = {
                    "events": records,
                    "chunks_total": stats.chunks_total,
                    "chunks_taken": stats.chunks_taken,
                    "records_total": stats.records_total,
                    "records_taken": stats.records_taken,
                }
                rows.append(row.model_copy(update=read))
    finally:
        if pool is not None:
            pool.shutdown(cancel_futures=True)
    _write_rows(sources_file, (row.model_dump_json() for row in rows))
    os.replace(partial, lines_file)
    return table


def _write_rows(path: Path, rows: Iterable[str]) -> None:
    partial = path.with_name(path.name + ".partial")
    with partial.open("w", encoding="utf-8", newline="\n") as out:
        out.writelines(row + "\n" for row in rows)
    os.replace(partial, path)


def label_alerts(alerts: Iterable[Alert], sources: dict[str, SourceFile]) -> list[AlertLabel]:
    """FR-BEN-04 from file roles: attack if a trigger is from an attack file; benign only if no
    trigger and no context event is; otherwise ambiguous."""

    def source(event_id: str) -> SourceFile:
        found = sources.get(event_id.rsplit(":", 1)[0])
        if found is None:
            raise BuildError(f"no source role for event {event_id!r}")
        return found

    labelled = []
    for alert in alerts:
        triggers = [source(event_id) for event_id in alert.trigger_event_ids]
        context = [source(event_id) for event_id in alert.context_event_ids]
        if not triggers:
            raise BuildError(f"alert {alert.alert_id} has no trigger events")
        attack = [row for row in triggers if row.label == "attack"]
        label: BinaryLabel | Literal["ambiguous"] = "attack" if attack else "benign"
        if not attack and any(row.label == "attack" for row in context):
            label = "ambiguous"
        splits = {row.split for row in (*triggers, *context)}
        labelled.append(
            AlertLabel(
                alert_id=alert.alert_id,
                rule_id=alert.rule_id,
                label=label,
                attack_steps=sorted({step for row in attack for step in row.attack_steps}),
                archives=sorted({row.archive for row in triggers}),
                split=splits.pop() if len(splits) == 1 else None,
            )
        )
    return labelled


def _source_files(ctx: BenchContext) -> dict[str, SourceFile]:
    path = _output(ctx, "source_files.jsonl")
    if not path.is_file():
        raise BuildError(f"no source_files.jsonl: run `warden bench ingest --suite {ctx.suite}`")
    with path.open(encoding="utf-8") as handle:
        rows = [SourceFile.model_validate_json(line) for line in handle]
    return {row.source_file: row for row in rows}


def _write_alert_labels(ctx: BenchContext, alerts: list[Alert]) -> None:
    labels = label_alerts(alerts, _source_files(ctx))
    _write_rows(_output(ctx, "alert_labels.jsonl"), (row.model_dump_json() for row in labels))
    by_source = Counter((a, row.label, str(row.split)) for row in labels for a in row.archives)
    by_rule = Counter((row.rule_id, row.label, str(row.split)) for row in labels)
    counts = {
        name: [[*key, n] for key, n in sorted(table.items())]
        for name, table in (("source_label_split", by_source), ("rule_label_split", by_rule))
    }
    _write_rows(_output(ctx, "alert_counts.json"), [json.dumps(counts, indent=1)])


def ingest_suite(
    ctx: BenchContext, config: BenchV2Config, *, workers: int | None = None
) -> list[FileParse]:
    """Load every event log into the suite store and write ``bench/event_lines.jsonl``.

    ``workers`` parses EVTX chunks in that many processes (windows suite only); the default is one
    per CPU, at most ``MAX_WORKERS``. The result does not depend on it.
    """
    if ctx.suite == _WINDOWS:
        return _ingest_windows(ctx, config, workers or min(MAX_WORKERS, os.cpu_count() or 1))
    lines_file = _output(ctx, "event_lines.jsonl")
    lines_file.unlink(missing_ok=True)
    _output(ctx, "event_labels.jsonl").unlink(missing_ok=True)
    root = _extracted(ctx)
    files = _log_files(ctx, config, root)
    year = _year(root) if any(rule.loader == "ssh" for _, _, rule in files) else None
    provenance = load_provenance(ctx.paths.config / "field_provenance.yaml")
    assert_inside_bench(ctx.paths.warden_db, ctx)
    store = EventStore(ctx.paths.warden_db)
    lines_file.parent.mkdir(parents=True, exist_ok=True)
    partial = lines_file.with_name(lines_file.name + ".partial")
    table: list[FileParse] = []
    with partial.open("w", encoding="utf-8", newline="\n") as out:
        for source_file, path, rule in files:
            hashes = {source_file: sha256_of(path)}
            records = malformed = skipped = 0
            for batch in _batches(path, rule, source_file.split("/")[1], year):
                # The relative path is set first: the event id is derived from source_file.
                renamed = [replace(r, source_file=source_file) for r in batch.records]
                events = normalise_records(renamed, config=provenance, source_sha256=hashes)
                store.insert_events(events)
                out.writelines(
                    EventLine(
                        event_id=record.event_id, source_file=source_file, line_no=line_no
                    ).model_dump_json()
                    + "\n"
                    for record, line_no in zip(renamed, batch.line_numbers, strict=True)
                )
                records += len(renamed)
                malformed += batch.malformed
                skipped += batch.skipped
            lines = records + malformed + skipped
            table.append(
                FileParse(
                    source_file=source_file,
                    lines=lines,
                    records=records,
                    malformed=malformed,
                    skipped=skipped,
                    parse_rate=records / lines if lines else None,
                )
            )
    os.replace(partial, lines_file)
    return table


def _event_lines(ctx: BenchContext) -> list[EventLine]:
    path = _output(ctx, "event_lines.jsonl")
    if not path.is_file():
        raise BuildError(f"no event_lines.jsonl: run `warden bench ingest --suite {ctx.suite}`")
    with path.open(encoding="utf-8") as handle:
        rows = [EventLine.model_validate_json(line) for line in handle]
    if not rows:
        raise BuildError("event_lines.jsonl is empty")
    return rows


def label_suite(
    ctx: BenchContext,
    config: BenchV2Config,
    *,
    per_file: dict[str, int] | None = None,
    no_event: dict[str, int] | None = None,
) -> int:
    """Write ``bench/event_labels.jsonl`` and return the number of attack events.

    ``per_file`` receives the labelled events of each log, ``no_event`` the labelled lines that
    the loader turned into no event.
    """
    if ctx.suite == _WINDOWS:
        raise BuildError("windows labels come from the source role: see bench/source_files.jsonl")
    labels_file = _output(ctx, "event_labels.jsonl")
    labels_file.unlink(missing_ok=True)
    events = _event_lines(ctx)
    labels_root = _extracted(ctx) / "labels"
    assert_inside_bench(labels_root, ctx)
    # join_ait cannot see a missing file, whose lines would then count as benign.
    names = [p.name for p in labels_root.rglob("*") if p.is_file()]
    if not any("access.log" in name for name in names):
        raise BuildError("the access log label file is missing")
    if not any(name.startswith("auth.log") for name in names):
        raise BuildError("the auth.log label file is missing")
    _rules(ctx, config)
    labels = join_ait(events, labels_root, no_event=no_event)
    write_event_labels(labels_file, labels)
    if per_file is not None:
        for row in labels:
            per_file[row.source_file] = per_file.get(row.source_file, 0) + 1
    return len(labels)


def detect_suite(ctx: BenchContext) -> DetectionRun:
    """Run every rule and detector over the suite store and replace its alerts."""
    windows = ctx.suite == _WINDOWS
    if windows:
        _output(ctx, "alert_labels.jsonl").unlink(missing_ok=True)
        _output(ctx, "alert_counts.json").unlink(missing_ok=True)
        # Millions of rows: count them instead of holding them.
        expected = sum(row.events for row in _source_files(ctx).values())
        if not _output(ctx, "event_lines.jsonl").is_file() or not expected:
            raise BuildError(f"nothing ingested: run `warden bench ingest --suite {ctx.suite}`")
    else:
        expected = len(_event_lines(ctx))
    assert_inside_bench(ctx.paths.warden_db, ctx)
    store = EventStore(ctx.paths.warden_db)
    stored = store.count()
    if stored != expected:
        raise BuildError(f"the store holds {stored} events, ingest wrote {expected}")
    run = run_detection(
        store,
        load_rules(ctx.paths.config / "sigma"),
        families=load_families(ctx.paths.config / "alert_families.yaml"),
    )
    # store_alerts only adds and updates, so alerts of a removed or changed rule would stay.
    with store.connect() as db:
        db.execute("DELETE FROM alerts")
    store.store_alerts(run.alerts)
    if windows:
        _write_alert_labels(ctx, run.alerts)
    return run
