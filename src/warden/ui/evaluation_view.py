"""Evaluation / Detection Accuracy view helpers (ARCHITECTURE §12, §13): bench-label coverage
preview and a 3x3 confusion matrix with per-class TP/FP/TN/FN, built on top of the already-tested
``eval/bench_builder.py`` and ``models/eval_results.ResultRow`` -- never a parallel scoring
implementation.

``compute_bench_preview`` never defaults ``manual_labels_csv`` to one of the reviewer CSVs under
``data/bench/`` -- which one is authoritative (if either is final yet) is a human decision, not
something this module guesses. It also never writes anything: ``run_build_bench`` only *builds* a
manifest in memory; freezing it to disk is a separate, explicit call
(``eval/bench_builder.freeze``) this module never makes.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from warden.eval.bench_builder import BenchBuilderError, load_bench_manifest, run_build_bench
from warden.ingest.event_store import EventStore
from warden.models.bench import BenchBuildReport
from warden.models.eval_results import ResultRow
from warden.paths import WardenPaths

VERDICT_CLASSES: tuple[str, ...] = ("malicious", "suspicious", "benign")


def compute_bench_preview(
    paths: WardenPaths, *, manual_labels_csv: Path | None = None
) -> BenchBuildReport:
    """Read-only preview of bench-label coverage. With ``manual_labels_csv=None`` (the default),
    this is auto-labels-only: a number with no ambiguity about whose reviewer rows it includes."""
    store = EventStore(paths.warden_db)
    return run_build_bench(
        paths,
        store,
        manual_labels_csv=manual_labels_csv,
        seed=0,
        created_at=datetime.now(UTC).isoformat(),
    )


class ConfusionMatrix(BaseModel):
    """``matrix[i][j]`` = count of alerts with ``label == classes[i]`` and
    ``prediction == classes[j]``, over rows with both. ``n_scored`` is the shared denominator for
    every rate derived from this matrix."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    classes: list[str]
    matrix: list[list[int]]
    n_scored: int


class PerClassCounts(BaseModel):
    """One class's one-vs-rest TP/FP/FN/TN, derived from :class:`ConfusionMatrix` -- the standard
    binary decomposition of a multi-class confusion matrix, not a separate measurement."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    label: str
    tp: int
    fp: int
    fn: int
    tn: int


def compute_confusion_matrix(
    rows: Sequence[ResultRow], *, classes: Sequence[str] = VERDICT_CLASSES
) -> ConfusionMatrix:
    """Only rows with both a ground-truth label and a prediction count -- an errored run (no
    prediction) or an alert with no bench label contributes to neither axis."""
    index = {cls: i for i, cls in enumerate(classes)}
    matrix = [[0] * len(classes) for _ in classes]
    n_scored = 0
    for row in rows:
        if row.label is None or row.prediction is None:
            continue
        if row.label not in index or row.prediction not in index:
            continue
        matrix[index[row.label]][index[row.prediction]] += 1
        n_scored += 1
    return ConfusionMatrix(classes=list(classes), matrix=matrix, n_scored=n_scored)


def per_class_counts(matrix: ConfusionMatrix) -> list[PerClassCounts]:
    total = matrix.n_scored
    counts: list[PerClassCounts] = []
    for i, cls in enumerate(matrix.classes):
        tp = matrix.matrix[i][i]
        fn = sum(matrix.matrix[i]) - tp
        fp = sum(matrix.matrix[r][i] for r in range(len(matrix.classes))) - tp
        tn = total - tp - fn - fp
        counts.append(PerClassCounts(label=cls, tp=tp, fp=fp, fn=fn, tn=tn))
    return counts


# --- where each reported number comes from ------------------------------------------------------
#
# Four different kinds of result exist in this project and they must never be mistaken for one
# another: a number from a labelled evaluation dataset, the local knowledge base's retrieval
# benchmark, a synthetic end-to-end demonstration, and real security-event processing. Only the
# first can support an attack-detection accuracy claim, and only once real labels exist.

EvaluationSourceKind = Literal["labelled_dataset", "kb_retrieval", "synthetic_demo", "real_events"]

_KB_BENCHMARKS: tuple[tuple[str, str], ...] = (
    ("kb_dir", "Production KB index"),
    ("kb_local_dir", "Local baseline KB index"),
    ("kb_local_enriched_dir", "Enriched local KB index"),
)
_EXTERNAL_REPORT_PREFIXES: tuple[tuple[str, str], ...] = (
    ("loginject_", "LogInject-1.0 external benchmark"),
    ("opensec_", "OpenSec Seeds external benchmark"),
)
_SYNTHETIC_DEMO_TEST = Path("tests") / "integration" / "test_full_pipeline_synthetic_live.py"


class EvaluationSource(BaseModel):
    """One reported result: the kind of evidence it is, what it measures and what it recorded."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: EvaluationSourceKind
    name: str
    measures: str
    result: str
    supports_detection_accuracy: bool
    location: str | None = None


def _display_path(paths: WardenPaths, path: Path) -> str:
    try:
        return path.relative_to(paths.root).as_posix()
    except ValueError:
        return path.as_posix()


def _kb_retrieval_source(paths: WardenPaths, label: str, benchmark: Path) -> EvaluationSource:
    try:
        raw = json.loads(benchmark.read_text(encoding="utf-8"))
        result = (
            f"Recall@{int(raw['k'])} = {float(raw['recall_at_k']):.2f} "
            f"({int(raw['hits'])}/{int(raw['queries'])} queries, "
            f"embedding model {raw['embedding_model']})"
        )
    except (OSError, ValueError, KeyError, TypeError):
        result = "Benchmark file is unreadable -- no result shown"
    return EvaluationSource(
        kind="kb_retrieval",
        name=f"Knowledge-base retrieval benchmark -- {label}",
        measures=(
            "Whether the right MITRE ATT&CK technique is retrieved for a technique-description "
            "query. This is retrieval quality, not attack-detection accuracy."
        ),
        result=result,
        supports_detection_accuracy=False,
        location=_display_path(paths, benchmark),
    )


def _external_report_sources(paths: WardenPaths) -> list[EvaluationSource]:
    sources: list[EvaluationSource] = []
    if not paths.reports.is_dir():
        return sources
    for prefix, label in _EXTERNAL_REPORT_PREFIXES:
        for report in sorted(paths.reports.glob(f"{prefix}*/report.md")):
            try:
                text = report.read_text(encoding="utf-8")
            except OSError:
                text = ""
            measured = bool(text) and "not yet measured" not in text.lower()
            sources.append(
                EvaluationSource(
                    kind="labelled_dataset",
                    name=f"{label} (dataset adapter report)",
                    measures=(
                        "Maps a public, labelled dataset into WARDEN alerts and records how the "
                        "rule engine covers it. It is not a WARDEN accuracy score unless the "
                        "report itself records one."
                    ),
                    result=(
                        "See the report for what was measured."
                        if measured
                        else "Dataset mapped into WARDEN alerts; WARDEN's own accuracy on it: "
                        "not yet measured (per the report)."
                    ),
                    supports_detection_accuracy=False,
                    location=_display_path(paths, report),
                )
            )
    return sources


def collect_evaluation_sources(
    paths: WardenPaths, *, total_alerts: int, evaluated_cases: int
) -> list[EvaluationSource]:
    """Every evaluation result this installation can show, each tagged with the kind of evidence
    it is. Read-only: it opens existing benchmark/report/manifest files and never recomputes or
    invents a number. ``supports_detection_accuracy`` is true only for a frozen labelled
    manifest."""
    try:
        manifest = load_bench_manifest(paths.bench_manifest_file)
    except BenchBuilderError:
        manifest = None

    sources: list[EvaluationSource] = [
        EvaluationSource(
            kind="labelled_dataset",
            name="WARDEN-Bench labelled alerts (frozen manifest)",
            measures=(
                "Human-confirmed labels for WARDEN's own alerts -- the only valid ground truth "
                "for an attack-detection accuracy claim."
            ),
            result=(
                f"Frozen: {len(manifest.items)} labelled alert(s)."
                if manifest is not None
                else "Not frozen -- there is no labelled ground truth yet, so no detection "
                "accuracy can be computed."
            ),
            supports_detection_accuracy=manifest is not None,
            location=_display_path(paths, paths.bench_manifest_file),
        ),
        *_external_report_sources(paths),
    ]
    for attribute, label in _KB_BENCHMARKS:
        benchmark = getattr(paths, attribute) / "recall_at_5.json"
        if benchmark.is_file():
            sources.append(_kb_retrieval_source(paths, label, benchmark))

    demo_test = paths.root / _SYNTHETIC_DEMO_TEST
    sources.append(
        EvaluationSource(
            kind="synthetic_demo",
            name="Synthetic end-to-end demonstration",
            measures=(
                "That the whole pipeline runs on isolated synthetic data: rule detection, local "
                "KB retrieval, multi-agent investigation, ML scoring, adjudication, citation "
                "verification and the combined decision."
            ),
            result=(
                "No score is recorded: it is a pass/fail demonstration, not a detection rate. "
                f"Re-run with `uv run pytest {_SYNTHETIC_DEMO_TEST.as_posix()} -m live`."
            ),
            supports_detection_accuracy=False,
            location=_SYNTHETIC_DEMO_TEST.as_posix() if demo_test.is_file() else None,
        )
    )
    sources.append(
        EvaluationSource(
            kind="real_events",
            name="Real security-event processing",
            measures=(
                "Alerts the rule engine raised on the event store, and how many of them the "
                "multi-agent pipeline has evaluated so far."
            ),
            result=(
                f"{evaluated_cases} of {total_alerts} alerts evaluated. These alerts carry no "
                "ground-truth labels, so no accuracy is computed or implied."
            ),
            supports_detection_accuracy=False,
        )
    )
    return sources
