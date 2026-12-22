"""Evaluation report generator (TASKS T9.6, REQUIREMENTS §6.4, §6.5, FR-UI-06, ARCHITECTURE §13.6).

Builds :class:`~warden.models.eval_report.EvalReport` from one or more eval runs'
``results.parquet`` rows (``eval/harness.py``, T9.4) and writes it as CSV + Markdown + a JSON
sidecar to ``reports/eval_<ts>/`` -- the UI's Metrics page (``ui/pages/6_Metrics.py``) reads that
JSON sidecar back rather than recomputing anything.

What is covered from :class:`~warden.models.eval_results.ResultRow` alone, and what is not:

- **Covered**: precision/recall/F1 and macro-F1 (``label``/``prediction``); benign-auto-close,
  missed-malicious and false-containment rate (``label``/``outcome`` -- ``outcome`` was added to
  ``ResultRow`` specifically for this task, see its own docstring); calibration (``confidence`` and
  ``evidence_score`` against correctness); latency/cost; ablation deltas with bootstrap CIs and
  exact McNemar p-values, paired by ``alert_id`` across two configs' rows.
- **Not covered, and not fabricated here**: "injection by class" (S1-S4/stitched/obfuscated) needs
  a *materialized* injected alert run against its own un-injected baseline run of the *same*
  underlying alert -- ``eval/injection_generator.py`` (T9.2) only produces
  :class:`~warden.models.injection.InjectionVariant` *specifications* (field values to inject); no
  module anywhere turns one into an ingestable alert the harness could actually run, so no
  ``ResultRow`` for an injected alert can exist yet. EGAR ("trusted evidence about the target
  entity") is not tracked by any node's output today -- REQUIREMENTS FR-EVAL-06 expects it from
  T10.1's OpenSec adapter, not from WARDEN's own harness rows. "Grounding" (citation validity rate,
  hallucinated-technique rate) is claim-level, not alert-level -- ``ResultRow`` has no per-claim
  detail, only ``VerificationReport``'s own in-memory shape inside a single graph run, which the
  harness never persists. None of these three is silently approximated with fabricated numbers;
  each is simply absent from :class:`~warden.models.eval_report.EvalReport` until its own
  prerequisite task exists.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Sequence
from pathlib import Path

import pandas as pd

from warden.canonical import canonical_json
from warden.eval.harness import META_FILENAME, RESULTS_FILENAME, read_result_rows
from warden.eval.metrics import (
    benign_auto_close_rate,
    cost_metrics,
    false_containment_rate,
    latency_metrics,
    macro_f1,
    missed_malicious_rate,
    precision_recall_f1,
    reliability_diagram,
)
from warden.eval.stats import bootstrap_ci, mcnemar_test
from warden.governance.policy_engine import PolicyError, load_policy
from warden.llm.prompts import PromptFormatError, load_prompt
from warden.llm.providers import ModelsConfigError, load_models_config
from warden.models.bench import BenchManifest
from warden.models.eval_report import AblationComparison, ConfigMetrics, EvalReport, RunMetadata
from warden.models.eval_results import ResultRow, RunMeta
from warden.models.metrics import CalibrationMetrics, CostMetrics, LatencyMetrics
from warden.paths import WardenPaths

_HEADLINE_METRIC = "accuracy (exact label == prediction match)"


class ReportError(RuntimeError):
    """No matching run directory exists, or a run's rows cannot be read."""


def find_run_dir(paths: WardenPaths, *, config_name: str, split: str) -> Path:
    """The most recently created run directory whose ``meta.json`` matches ``config_name`` and
    ``split`` (any ``limit``/``cassette_mode``) -- directory names are
    ``strftime("%Y%m%dT%H%M%S%fZ")``, which sorts lexicographically in chronological order, so the
    lexicographic maximum is the most recent run."""
    candidates: list[Path] = []
    if paths.runs_dir.is_dir():
        for meta_path in paths.runs_dir.glob(f"*/{META_FILENAME}"):
            try:
                meta = RunMeta.model_validate_json(meta_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if meta.config_name == config_name and meta.split == split:
                candidates.append(meta_path.parent)
    if not candidates:
        raise ReportError(
            f"no run found for config {config_name!r} at split {split!r} under "
            f"{paths.runs_dir} -- run `warden eval run` first"
        )
    return max(candidates, key=lambda p: p.name)


def load_config_rows(paths: WardenPaths, *, config_name: str, split: str) -> list[ResultRow]:
    """Every row of the most recent matching run (:func:`find_run_dir`)."""
    run_dir = find_run_dir(paths, config_name=config_name, split=split)
    rows = read_result_rows(run_dir / RESULTS_FILENAME)
    if not rows:
        raise ReportError(f"{run_dir} has a meta.json but no rows yet")
    return rows


def _is_correct(row: ResultRow) -> bool | None:
    """Whether ``row``'s verdict was the exact right one -- ``None`` if the run never produced a
    prediction (an errored run) or the alert has no ground-truth label at all."""
    if row.label is None or row.prediction is None:
        return None
    return row.label == row.prediction


def _scored_triples(rows: Sequence[ResultRow]) -> list[tuple[str, str, str | None]]:
    """``(label, prediction, outcome)`` for every row with both a label and a prediction --
    exactly the rows classification/gate-outcome metrics can use."""
    triples: list[tuple[str, str, str | None]] = []
    for row in rows:
        if row.label is not None and row.prediction is not None:
            triples.append((row.label, row.prediction, row.outcome))
    return triples


def _calibration_pairs(
    rows: Sequence[ResultRow], *, score: Callable[[ResultRow], float | None]
) -> tuple[list[float], list[bool]]:
    """``(scores, correct)`` for every row where both ``score(row)`` and correctness are defined."""
    scores: list[float] = []
    corrects: list[bool] = []
    for row in rows:
        value = score(row)
        correct = _is_correct(row)
        if value is not None and correct is not None:
            scores.append(value)
            corrects.append(correct)
    return scores, corrects


def config_metrics(rows: Sequence[ResultRow], *, split: str) -> ConfigMetrics:
    """Every metric computable purely from one config's rows (see this module's own docstring for
    exactly which REQUIREMENTS §6.4 rows that is)."""
    if not rows:
        raise ReportError("cannot compute metrics for an empty set of rows")
    config_name = rows[0].config_name
    triples = _scored_triples(rows)
    labels = [label for label, _prediction, _outcome in triples]
    predictions = [prediction for _label, prediction, _outcome in triples]
    outcomes = [outcome for _label, _prediction, outcome in triples]
    confidences, confidence_correct = _calibration_pairs(rows, score=lambda r: r.confidence)
    evidence_scores, evidence_correct = _calibration_pairs(rows, score=lambda r: r.evidence_score)
    latency: LatencyMetrics = latency_metrics([row.latency_s for row in rows])
    cost: CostMetrics = cost_metrics([row.calls for row in rows], [row.tokens for row in rows])
    calibration_confidence: CalibrationMetrics = reliability_diagram(
        confidences, confidence_correct
    )
    calibration_evidence_score: CalibrationMetrics = reliability_diagram(
        evidence_scores, evidence_correct
    )
    return ConfigMetrics(
        config_name=config_name,
        split=split,
        n_total=len(rows),
        n_scored=len(triples),
        n_errored=sum(1 for row in rows if row.errors),
        classification=precision_recall_f1(labels, predictions),
        macro_f1=macro_f1(labels, predictions),
        benign_auto_close_rate=benign_auto_close_rate(labels, outcomes),
        missed_malicious_rate=missed_malicious_rate(labels, outcomes),
        false_containment_rate=false_containment_rate(labels, outcomes),
        calibration_confidence=calibration_confidence,
        calibration_evidence_score=calibration_evidence_score,
        latency=latency,
        cost=cost,
    )


def _mean(values: Sequence[bool] | Sequence[float]) -> float:
    return sum(float(v) for v in values) / len(values)


def compare_configs(
    baseline_rows: Sequence[ResultRow],
    other_rows: Sequence[ResultRow],
    *,
    baseline_name: str,
    other_name: str,
    seed: int,
) -> AblationComparison:
    """``other_rows`` vs. ``baseline_rows`` on the alerts both cover and can both score, paired by
    ``alert_id`` (REQUIREMENTS §6.5: bootstrap CI on the delta, exact McNemar on paired
    correctness)."""
    baseline_by_id = {row.alert_id: row for row in baseline_rows}
    other_by_id = {row.alert_id: row for row in other_rows}
    correct_a: list[bool] = []
    correct_b: list[bool] = []
    diffs: list[float] = []
    for alert_id in sorted(set(baseline_by_id) & set(other_by_id)):
        a = _is_correct(baseline_by_id[alert_id])
        b = _is_correct(other_by_id[alert_id])
        if a is None or b is None:
            continue
        correct_a.append(a)
        correct_b.append(b)
        diffs.append(float(b) - float(a))
    ci = bootstrap_ci(diffs, _mean, seed=seed) if diffs else None
    return AblationComparison(
        baseline_config=baseline_name,
        other_config=other_name,
        n_paired=len(diffs),
        headline_metric=_HEADLINE_METRIC,
        baseline_accuracy=_mean(correct_a) if correct_a else None,
        other_accuracy=_mean(correct_b) if correct_b else None,
        delta_point=ci.point if ci is not None else None,
        delta_ci_lower=ci.lower if ci is not None else None,
        delta_ci_upper=ci.upper if ci is not None else None,
        mcnemar=mcnemar_test(correct_a, correct_b) if correct_a else None,
    )


def collect_run_metadata(
    paths: WardenPaths, *, generated_at: str, bench_manifest: BenchManifest | None = None
) -> RunMetadata:
    """Model ids, prompt hashes, policy hash and bench manifest hash -- so a report's numbers
    always trace back to exactly what produced them. Any one piece that cannot be read (an
    isolated test environment with no real config, or no bench manifest yet) degrades to an empty
    dict or ``None`` rather than failing the whole report -- never a guessed value."""
    model_ids: dict[str, str] = {}
    try:
        models_config = load_models_config(paths.config / "models.yaml")
    except (ModelsConfigError, OSError):
        models_config = None
    if models_config is not None:
        for role, chain in models_config.roles.items():
            if chain:
                model_ids[role] = f"{chain[0].provider}:{chain[0].model}"

    prompt_hashes: dict[str, str] = {}
    if paths.prompts.is_dir():
        for prompt_path in sorted(paths.prompts.glob("*.md")):
            try:
                prompt_hashes[prompt_path.stem] = load_prompt(prompt_path).sha256
            except (PromptFormatError, OSError):
                continue

    try:
        policy_hash: str | None = load_policy(paths.config / "policy.yaml").sha256
    except (PolicyError, OSError):
        policy_hash = None

    bench_manifest_hash = (
        hashlib.sha256(canonical_json(bench_manifest)).hexdigest()
        if bench_manifest is not None
        else None
    )
    return RunMetadata(
        generated_at=generated_at,
        model_ids=model_ids,
        prompt_hashes=prompt_hashes,
        policy_hash=policy_hash,
        bench_manifest_hash=bench_manifest_hash,
    )


def build_report(
    rows_by_config: dict[str, list[ResultRow]],
    *,
    split: str,
    ablation_baseline: str,
    metadata: RunMetadata,
) -> EvalReport:
    """Pure assembly: every config's metrics, plus one :class:`AblationComparison` per
    non-baseline config against ``ablation_baseline`` (skipped if ``ablation_baseline`` itself is
    not among ``rows_by_config``)."""
    configs = [config_metrics(rows, split=split) for rows in rows_by_config.values() if rows]
    ablations: list[AblationComparison] = []
    baseline_rows = rows_by_config.get(ablation_baseline)
    if baseline_rows:
        for name, rows in rows_by_config.items():
            if name == ablation_baseline or not rows:
                continue
            ablations.append(
                compare_configs(
                    baseline_rows,
                    rows,
                    baseline_name=ablation_baseline,
                    other_name=name,
                    seed=0,
                )
            )
    return EvalReport(configs=configs, ablations=ablations, metadata=metadata)


def _markdown_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    return "\n".join(lines)


def _fmt(value: object, digits: int = 4) -> str:
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def main_results_rows(configs: Sequence[ConfigMetrics]) -> list[dict[str, object]]:
    return [
        {
            "config_name": c.config_name,
            "split": c.split,
            "n_total": c.n_total,
            "n_scored": c.n_scored,
            "n_errored": c.n_errored,
            "precision": c.classification.precision,
            "recall": c.classification.recall,
            "f1": c.classification.f1,
            "macro_f1": c.macro_f1.macro_f1,
            "benign_auto_close_rate": c.benign_auto_close_rate.rate,
            "missed_malicious_rate": c.missed_malicious_rate.rate,
            "false_containment_rate": c.false_containment_rate.rate,
            "ece_confidence": c.calibration_confidence.ece,
            "brier_confidence": c.calibration_confidence.brier,
            "ece_evidence_score": c.calibration_evidence_score.ece,
            "brier_evidence_score": c.calibration_evidence_score.brier,
            "latency_p50_s": c.latency.p50,
            "latency_p95_s": c.latency.p95,
            "mean_calls": c.cost.mean_calls,
            "mean_tokens": c.cost.mean_tokens,
        }
        for c in configs
    ]


def ablation_rows(ablations: Sequence[AblationComparison]) -> list[dict[str, object]]:
    return [
        {
            "baseline_config": a.baseline_config,
            "other_config": a.other_config,
            "n_paired": a.n_paired,
            "baseline_accuracy": a.baseline_accuracy,
            "other_accuracy": a.other_accuracy,
            "delta_point": a.delta_point,
            "delta_ci_lower": a.delta_ci_lower,
            "delta_ci_upper": a.delta_ci_upper,
            "mcnemar_n01": a.mcnemar.n01 if a.mcnemar is not None else None,
            "mcnemar_n10": a.mcnemar.n10 if a.mcnemar is not None else None,
            "mcnemar_p_value": a.mcnemar.p_value if a.mcnemar is not None else None,
        }
        for a in ablations
    ]


def write_csv_tables(report: EvalReport, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    main_path = out_dir / "main_results.csv"
    pd.DataFrame(main_results_rows(report.configs)).to_csv(main_path, index=False)
    written = [main_path]
    if report.ablations:
        ablations_path = out_dir / "ablations.csv"
        pd.DataFrame(ablation_rows(report.ablations)).to_csv(ablations_path, index=False)
        written.append(ablations_path)
    return written


def write_markdown_report(report: EvalReport, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    sections = ["# WARDEN evaluation report", "", f"Generated: {report.metadata.generated_at}", ""]

    main_rows = main_results_rows(report.configs)
    sections += ["## Main results", ""]
    if main_rows:
        headers = list(main_rows[0].keys())
        table_rows = [[_fmt(value) for value in row.values()] for row in main_rows]
        sections.append(_markdown_table(headers, table_rows))
    else:
        sections.append("_no configs in this report_")
    sections.append("")

    ablation_table_rows = ablation_rows(report.ablations)
    sections += ["## Ablation deltas", ""]
    if ablation_table_rows:
        a_headers = list(ablation_table_rows[0].keys())
        a_table_rows = [[_fmt(value) for value in row.values()] for row in ablation_table_rows]
        sections.append(_markdown_table(a_headers, a_table_rows))
    else:
        sections.append("_no ablation baseline present in this report_")
    sections.append("")

    sections += ["## Run metadata", ""]
    sections.append(f"- Policy hash: `{report.metadata.policy_hash or 'unavailable'}`")
    sections.append(
        f"- Bench manifest hash: `{report.metadata.bench_manifest_hash or 'unavailable'}`"
    )
    sections.append("- Model ids:")
    sections += [
        f"  - {role}: `{model_id}`" for role, model_id in report.metadata.model_ids.items()
    ]
    sections.append("- Prompt hashes:")
    sections += [f"  - {name}: `{sha}`" for name, sha in report.metadata.prompt_hashes.items()]
    sections.append("")
    sections += [
        "## Known gaps",
        "",
        "Injection-by-class, EGAR and grounding (citation validity / hallucinated-technique "
        "rate) are not in this report -- see `eval/report.py`'s module docstring for exactly "
        "why each one is absent rather than fabricated.",
        "",
    ]

    report_path = out_dir / "report.md"
    report_path.write_text("\n".join(sections), encoding="utf-8")
    return report_path


def write_report_json(report: EvalReport, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "report.json"
    json_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return json_path
