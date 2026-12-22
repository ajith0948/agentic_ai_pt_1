"""Build the AIT suites: ingest, label and detect inside one suite root (ARCHITECTURE §17.2).

Each step removes its own output before it starts and writes it whole, so a failed or interrupted
run never leaves a file that looks complete. ``detect`` refuses a store that does not hold exactly
the events ``ingest`` finished writing. Extracted files are untrusted log data.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import yaml

from warden.datasets import sha256_of
from warden.detection.alert_builder import run_detection
from warden.detection.families import load_families
from warden.detection.sigma_runner import load_rules
from warden.eval.bench_v2.context import BenchContext, assert_inside_bench
from warden.eval.bench_v2.labels import join_ait, write_event_labels
from warden.eval.bench_v2.sources import match_glob
from warden.ingest.event_store import EventStore
from warden.ingest.loaders.apache_loader import iter_apache_batches
from warden.ingest.loaders.ssh_loader import iter_ssh_batches
from warden.ingest.normalize import normalise_records
from warden.ingest.provenance import load_provenance
from warden.ingest.records import LoadResult
from warden.models.bench_v2 import BenchV2Config, EventLine, FileParse, MemberRule
from warden.models.detection import DetectionRun

_AIT_SUITES = ("ait_rm", "ait_santos")


class BuildError(RuntimeError):
    """A build step cannot run on complete, trustworthy input."""


def _output(ctx: BenchContext, name: str) -> Path:
    path = ctx.paths.bench_dir / name
    assert_inside_bench(path, ctx)
    return path


def _extracted(ctx: BenchContext) -> Path:
    if ctx.suite not in _AIT_SUITES:
        raise BuildError(f"only the AIT suites can be built so far, not {ctx.suite}")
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


def ingest_suite(ctx: BenchContext, config: BenchV2Config) -> list[FileParse]:
    """Load every event log into the suite store and write ``bench/event_lines.jsonl``."""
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
    rows = _event_lines(ctx)
    assert_inside_bench(ctx.paths.warden_db, ctx)
    store = EventStore(ctx.paths.warden_db)
    stored = store.count()
    if stored != len(rows):
        raise BuildError(f"the store holds {stored} events, event_lines.jsonl {len(rows)}")
    run = run_detection(
        store,
        load_rules(ctx.paths.config / "sigma"),
        families=load_families(ctx.paths.config / "alert_families.yaml"),
    )
    # store_alerts only adds and updates, so alerts of a removed or changed rule would stay.
    with store.connect() as db:
        db.execute("DELETE FROM alerts")
    store.store_alerts(run.alerts)
    return run
