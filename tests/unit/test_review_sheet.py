"""``warden bench review-sheet`` for ``real_web`` (TASKS V6.2, V6.3), on fixtures only."""

from __future__ import annotations

import csv
import hashlib
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pandas as pd
import pytest
from typer.testing import CliRunner

from warden.cli import app
from warden.eval.bench_builder import alert_sha256
from warden.eval.bench_v2.context import BenchContext
from warden.eval.bench_v2.report import build_report
from warden.eval.bench_v2.review_sheet import ReviewSheetError, write_review_sheets
from warden.facts.build import build_alert_facts
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.models.bench_v2 import BenchV2Item, BenchV2Manifest, MethodResult
from warden.models.events import FieldValue, NormalizedEvent, Tier
from warden.paths import WardenPaths, reset_caches

T0 = datetime(2024, 1, 1, tzinfo=UTC)
SECRET = "hostile-log-value"
FORMULA_HOST = "=cmd|calc"


class Suite:
    """A ``real_web`` suite root in a temporary project, with hybrid results."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.paths = WardenPaths(
            root=root, data=root / "data" / "bench_v2" / "real_web", approver_key_dir=root / "k"
        )
        self.ctx = BenchContext(suite="real_web", source_raw=root / "raw", paths=self.paths)
        self.bench = self.paths.bench_dir
        self.sheets = [self.bench / f"review_sheet_{name}.csv" for name in "ab"]

    def build(
        self,
        decisions: Mapping[str, str | None],
        *,
        organisation_y_attacks: tuple[str, ...] = (),
        results: Mapping[str, str | None] | None = None,
        facts: bool = True,
    ) -> None:
        """``decisions`` names every alert of the split; ``results`` defaults to all of them."""
        events, alerts, items = [], [], []
        for number, alert_id in enumerate(decisions):
            raw = f"line {number}".encode()
            ts = T0 + timedelta(minutes=number)
            event = NormalizedEvent(
                event_id=f"organization-y/log/a.access_log:{number}",
                source="apache",
                source_file="organization-y/log/a.access_log",
                source_sha256="0" * 64,
                raw=raw,
                raw_sha256=hashlib.sha256(raw).hexdigest(),
                ts=ts,
                host=FORMULA_HOST,
                channel=None,
                event_code=None,
                fields={
                    "cs-uri-query": FieldValue(
                        handle="$F0", path="cs-uri-query", value=SECRET, tier=Tier.T2
                    )
                },
            )
            alert = Alert(
                alert_id=alert_id,
                rule_id="r",
                rule_title="Web attack",
                rule_level="medium",
                rule_tags=[],
                family="web",
                host=FORMULA_HOST,
                first_seen=ts,
                last_seen=ts,
                trigger_event_ids=[event.event_id],
                context_event_ids=[],
            )
            intrusion = alert_id in organisation_y_attacks
            items.append(
                BenchV2Item(
                    alert_id=alert_id,
                    suite="real_web",
                    family="web",
                    label="attack" if intrusion else "unlabelled",
                    attack_steps=["add_vhost_1"] if intrusion else [],
                    group="organization-y" if intrusion else "organization-x",
                    split="test_real",
                    sha256=alert_sha256(alert),
                )
            )
            events.append(event)
            alerts.append(alert)
        self.bench.mkdir(parents=True, exist_ok=True)
        manifest = BenchV2Manifest(
            version=2,
            suite="real_web",
            generator_seed=1,
            created_at="2026-11-11T00:00:00Z",
            source_sha256={},
            excluded_ambiguous=0,
            items=items,
        )
        (self.bench / "manifest.json").write_text(manifest.model_dump_json(), encoding="utf-8")
        store = EventStore(self.paths.warden_db)
        store.insert_events(events)
        store.store_alerts(alerts)
        if facts:
            rows = "".join(
                build_alert_facts(alert, [event], [], None).model_dump_json() + "\n"
                for alert, event in zip(alerts, events, strict=True)
            )
            (self.bench / "facts.jsonl").write_text(rows, encoding="utf-8")
        chosen = decisions if results is None else results
        if chosen:
            self.results(chosen)

    def results(self, decisions: Mapping[str, str | None]) -> None:
        path = self.paths.runs_dir / "bench_v2" / "real_web" / "hybrid-informed" / "test_real"
        path.mkdir(parents=True, exist_ok=True)
        rows = [
            MethodResult(
                alert_id=alert_id,
                suite="real_web",
                split="test_real",
                method="hybrid",
                mode="informed",
                prediction=prediction,
                score=0.9,
                latency_s=1.0,
                calls=1,
                tokens=1,
                errors=[],
            ).model_dump()
            for alert_id, prediction in decisions.items()
        ]
        pd.DataFrame(rows).to_parquet(path / "results.parquet", index=False)


def decisions_of(escalated: int, closed: int, human: int = 0) -> dict[str, str | None]:
    """Alerts in time order that take the three decisions in turn."""
    left = {"attack": escalated, "benign": closed, None: human}
    found: dict[str, str | None] = {}
    while any(left.values()):
        for decision, count in left.items():
            if count:
                found[f"a{len(found):04d}"] = decision
                left[decision] = count - 1
    return found


def rows_of(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def fill(path: Path, labels: Mapping[str, str]) -> None:
    rows = rows_of(path)
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(row | {"reviewer_label": labels.get(row["alert_id"], "")} for row in rows)


@pytest.fixture
def suite(tmp_path: Path) -> Suite:
    return Suite(tmp_path)


def test_sheets_hold_thirty_escalated_and_thirty_closed(suite: Suite) -> None:
    decisions = decisions_of(45, 45, 10)
    suite.build(decisions)

    summary = write_review_sheets(suite.ctx)

    assert summary.method == "hybrid-informed"
    assert (summary.escalated_sampled, summary.closed_sampled) == (30, 30)
    assert (summary.escalated_available, summary.closed_available) == (45, 45)
    assert summary.sheets == suite.sheets
    rows = rows_of(suite.sheets[0])
    assert [decisions[row["alert_id"]] for row in rows].count("attack") == 30
    assert [decisions[row["alert_id"]] for row in rows].count("benign") == 30
    assert all(row["reviewer_label"] == "" and row["note"] == "" for row in rows)
    assert suite.sheets[0].read_bytes() == suite.sheets[1].read_bytes()
    first = suite.sheets[0].read_bytes()
    write_review_sheets(suite.ctx)  # unlabelled sheets may be written again: same sample
    assert suite.sheets[0].read_bytes() == first


def test_the_sheet_does_not_show_the_decision(suite: Suite) -> None:
    suite.build(decisions_of(40, 40))

    write_review_sheets(suite.ctx)

    rows = rows_of(suite.sheets[0])
    assert list(rows[0]) == [
        "alert_id",
        "rule_title",
        "level",
        "host",
        "first_seen",
        "summary",
        "facts",
        "reviewer_label",
        "note",
    ]
    # In time order, so the two halves cannot be told apart by their place.
    assert [row["first_seen"] for row in rows] == sorted(row["first_seen"] for row in rows)
    assert "hybrid" not in suite.sheets[0].read_text(encoding="utf-8-sig")


def test_cells_hold_no_log_text_and_no_formula(suite: Suite) -> None:
    suite.build(decisions_of(3, 3))

    write_review_sheets(suite.ctx)

    text = suite.sheets[0].read_text(encoding="utf-8-sig")
    assert SECRET not in text
    rows = rows_of(suite.sheets[0])
    assert {row["host"] for row in rows} == {"'" + FORMULA_HOST}
    assert all("cs-uri-query" in row["summary"] for row in rows)
    assert all(row["facts"] not in ("", "n/a") for row in rows)


def test_without_facts_the_sheet_says_so(suite: Suite) -> None:
    suite.build(decisions_of(2, 2), facts=False)

    summary = write_review_sheets(suite.ctx)

    assert {row["facts"] for row in rows_of(suite.sheets[0])} == {"n/a"}
    assert any("facts" in note for note in summary.notes)


@pytest.mark.parametrize(("escalated", "closed"), [(5, 50), (50, 0)])
def test_a_short_half_takes_what_exists_and_says_so(
    suite: Suite, escalated: int, closed: int
) -> None:
    suite.build(decisions_of(escalated, closed, 3))

    summary = write_review_sheets(suite.ctx)

    want = (min(30, escalated), min(30, closed))
    assert (summary.escalated_sampled, summary.closed_sampled) == want
    assert len(rows_of(suite.sheets[0])) == sum(want)
    assert any(f"{min(escalated, closed)} of 30" in note for note in summary.notes)


def test_nothing_to_review_writes_nothing(suite: Suite) -> None:
    suite.build(decisions_of(0, 0, 4))

    with pytest.raises(ReviewSheetError):
        write_review_sheets(suite.ctx)
    assert not any(path.exists() for path in suite.sheets)


@pytest.mark.parametrize("sheet", [0, 1])
@pytest.mark.parametrize("column", ["reviewer_label", "note"])
def test_a_filled_sheet_is_never_overwritten(suite: Suite, sheet: int, column: str) -> None:
    suite.build(decisions_of(3, 3))
    write_review_sheets(suite.ctx)
    rows = rows_of(suite.sheets[sheet])
    rows[2][column] = "attack"
    with suite.sheets[sheet].open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    before = [path.read_bytes() for path in suite.sheets]

    with pytest.raises(ReviewSheetError, match="filled"):
        write_review_sheets(suite.ctx)
    assert [path.read_bytes() for path in suite.sheets] == before


@pytest.mark.parametrize(
    "content",
    [b"\xff\xfe\x00junk", b"alert_id;reviewer_label\r\na0000;attack\r\n", b""],
)
def test_an_unreadable_sheet_is_never_overwritten(suite: Suite, content: bytes) -> None:
    suite.build(decisions_of(3, 3))
    suite.sheets[1].write_bytes(content)

    with pytest.raises(ReviewSheetError):
        write_review_sheets(suite.ctx)
    assert suite.sheets[1].read_bytes() == content
    assert not suite.sheets[0].exists()


def test_missing_hybrid_results_are_refused(suite: Suite) -> None:
    suite.build(decisions_of(3, 3), results={})

    with pytest.raises(ReviewSheetError, match="no hybrid results"):
        write_review_sheets(suite.ctx)
    assert not any(path.exists() for path in suite.sheets)


def test_an_unrun_intrusion_alert_means_unfinished(suite: Suite) -> None:
    decisions = decisions_of(3, 3)
    ran = {key: value for key, value in decisions.items() if key != "a0001"}
    suite.build(decisions, organisation_y_attacks=("a0001",), results=ran)

    with pytest.raises(ReviewSheetError, match="not finished"):
        write_review_sheets(suite.ctx)
    assert not any(path.exists() for path in suite.sheets)


def test_fewer_than_three_hundred_other_alerts_means_unfinished(suite: Suite) -> None:
    decisions = decisions_of(160, 160)
    suite.build(decisions, results=dict(list(decisions.items())[:299]))

    with pytest.raises(ReviewSheetError, match="not finished"):
        write_review_sheets(suite.ctx)

    # The sample of V6.2 is enough: the rest of the split is never run.
    suite.results(dict(list(decisions.items())[:300]))
    assert write_review_sheets(suite.ctx).escalated_sampled == 30


def test_a_result_outside_the_split_is_refused(suite: Suite) -> None:
    decisions = decisions_of(3, 3)
    suite.build(decisions, results=decisions | {"stranger": "attack"})

    with pytest.raises(ReviewSheetError):
        write_review_sheets(suite.ctx)
    assert not any(path.exists() for path in suite.sheets)


def test_a_store_that_differs_from_the_manifest_is_refused(suite: Suite) -> None:
    suite.build(decisions_of(3, 3))
    store = EventStore(suite.paths.warden_db)
    with store.connect() as db:
        [payload] = db.execute("SELECT payload FROM alerts WHERE alert_id = 'a0000'").fetchone()
        db.execute(
            "UPDATE alerts SET payload = ? WHERE alert_id = 'a0000'",
            (payload.replace("Web attack", "Other"),),
        )

    with pytest.raises(ReviewSheetError, match="differ"):
        write_review_sheets(suite.ctx)
    assert not any(path.exists() for path in suite.sheets)


def test_only_the_sampled_alerts_are_read(suite: Suite, monkeypatch: pytest.MonkeyPatch) -> None:
    suite.build(decisions_of(45, 45))
    asked: list[set[str]] = []
    iterate = EventStore.iter_alerts

    def spy(store: EventStore, only: set[str] | None = None) -> Iterator[Alert]:
        assert only is not None
        asked.append(set(only))
        return iterate(store, only)

    def refuse(store: EventStore) -> list[Alert]:
        raise AssertionError("every alert was loaded")

    monkeypatch.setattr(EventStore, "iter_alerts", spy)
    monkeypatch.setattr(EventStore, "load_alerts", refuse)

    write_review_sheets(suite.ctx)

    sampled = {row["alert_id"] for row in rows_of(suite.sheets[0])}
    assert asked == [sampled]


def test_the_report_reads_the_filled_sheets(suite: Suite) -> None:
    decisions = decisions_of(2, 2)
    suite.build(decisions)
    write_review_sheets(suite.ctx)
    for path in suite.sheets:
        fill(path, {alert_id: "attack" for alert_id in decisions})
    outer = WardenPaths(
        root=suite.root, data=suite.root / "data", approver_key_dir=suite.root / "k"
    )

    review = build_report(outer, suite.root / "out").suites["real_web"].review

    assert review is not None
    assert (review.status, review.precision, review.sampled) == ("reviewed", 1.0, 4)


@pytest.fixture
def cli_suite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Suite]:
    """The suite as the command finds it: a project in ``tmp_path`` with its own data folder."""
    (tmp_path / "pyproject.toml").write_text('name = "warden"\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("WARDEN_DATA_DIR", str(tmp_path / "data"))
    reset_caches()
    yield Suite(tmp_path.resolve())
    reset_caches()


def test_the_command_writes_the_sheets(cli_suite: Suite) -> None:
    cli_suite.build(decisions_of(3, 40))

    done = CliRunner().invoke(app, ["bench", "review-sheet"])

    assert done.exit_code == 0, done.output
    assert "3 of 30" in done.output
    assert all(path.is_file() for path in cli_suite.sheets)


def test_the_command_fails_in_one_line(cli_suite: Suite) -> None:
    cli_suite.build(decisions_of(3, 3), results={})

    done = CliRunner().invoke(app, ["bench", "review-sheet"])

    assert done.exit_code == 1
    assert done.output.startswith("bench review-sheet: no hybrid results")
    assert len(done.output.strip().splitlines()) == 1


def test_an_unexpected_error_never_prints_log_text(
    cli_suite: Suite, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(ctx: BenchContext) -> None:
        raise ValueError(f"bad value {SECRET}")

    monkeypatch.setattr("warden.cli.write_review_sheets", fail)

    done = CliRunner().invoke(app, ["bench", "review-sheet"])

    assert done.exit_code == 1
    assert done.output.strip() == "bench review-sheet: ValueError"
