"""``warden`` command-line interface (FR-UI-01).

Every command listed in FILE_STRUCTURE exists from T0.6 onward. As of T9.6, every one is
genuinely implemented -- the last stub (``eval report``) was wired up in that task.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import sys
import webbrowser
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import cast, get_args

import typer

import warden.ui
from warden.agents.sentinel_node import GROUP_PATHS
from warden.canonical import canonical_json
from warden.datasets import DatasetError, download, load_manifest, sha256_of
from warden.detection.alert_builder import AlertError, run_detection
from warden.detection.families import FamilyError, load_families
from warden.detection.risk_score import RiskConfigError
from warden.detection.sigma_runner import RuleError, load_rules
from warden.doctor import run_live_checks, run_local_checks, run_offline_checks
from warden.eval import (
    host_general,
    host_learning,
    host_sealed,
    new_data,
    web_general,
    web_sources,
)
from warden.eval.bench_builder import (
    DEFAULT_DEV_FRACTION,
    BenchBuilderError,
    alert_sha256,
    compute_auto_labels,
    export_review_candidates,
    freeze,
    load_bench_manifest,
    resolve_missing_label_ids,
    run_build_bench,
)
from warden.eval.bench_v2.ablation_runs import (
    AblationError,
    run_agent_ablation,
    run_no_typed_facts,
)
from warden.eval.bench_v2.agent_runs import AgentRunError
from warden.eval.bench_v2.bakeoff import BakeoffError, run_bakeoff
from warden.eval.bench_v2.build import BuildError, detect_suite, ingest_suite, label_suite
from warden.eval.bench_v2.context import (
    BenchContext,
    BenchIsolationError,
    assert_inside_bench,
    bench_context,
)
from warden.eval.bench_v2.freeze import (
    FreezeError,
    build_manifest,
    counts_table,
)
from warden.eval.bench_v2.freeze import (
    freeze as freeze_suite_manifest,
)
from warden.eval.bench_v2.freeze import (
    load_manifest as load_suite_manifest,
)
from warden.eval.bench_v2.fusion_runs import FUSION_NAME, format_fit
from warden.eval.bench_v2.report import SUMMARY_NAME, TABLES_NAME, report_dir
from warden.eval.bench_v2.report import ReportError as BenchReportError
from warden.eval.bench_v2.report import build_report as build_bench_report
from warden.eval.bench_v2.review_sheet import ReviewSheetError, write_review_sheets
from warden.eval.bench_v2.runner import METHODS, RunError, fit_fusion, format_report, run_method
from warden.eval.bench_v2.sources import (
    SourceError,
    extract_members,
    load_bench_config,
    verify_archive,
)
from warden.eval.bench_v2.test_lock import TestLockError
from warden.eval.bench_v2.triage_runs import write_cases
from warden.eval.budget_planner import (
    BudgetPlannerError,
    check_budget,
    estimate_run,
    load_eval_config,
)
from warden.eval.harness import HarnessCassetteMode, HarnessError, run_harness
from warden.eval.labeling import LabelingError
from warden.eval.loginject_adapter import (
    ADVERSARIAL_REL,
    ARCHIVE_SHA256,
    BENIGN_APACHE_REL,
    BENIGN_JSON_API_REL,
    BENIGN_SSH_REL,
    LogInjectAdapterError,
    build_events,
    extracted_path,
    injected_field_tiers,
    load_adversarial_rows,
    load_benign_rows,
    rows_to_records,
    select_in_scope_adversarial,
    select_in_scope_benign,
)
from warden.eval.loginject_adapter import build_report_section as build_loginject_report_section
from warden.eval.opensec_adapter import (
    OpenSecAdapterError,
    baseline_summary,
    build_report_section,
    load_baseline_traces,
    load_opensec_scenarios,
    scenario_to_alert_and_events,
    select_standard_tier,
)
from warden.eval.report import (
    ReportError,
    build_report,
    collect_run_metadata,
    load_config_rows,
    write_csv_tables,
    write_markdown_report,
    write_report_json,
)
from warden.eval.review_evidence import ReviewEvidenceError, run_export_evidence
from warden.eval.shadow import (
    GUESSES_NAME,
    ShadowError,
    learn_shadow,
    run_shadow,
    score_shadow,
)
from warden.facts.build import build_alert_facts, other_share
from warden.governance.approvals import create_approver_keys
from warden.governance.audit_ledger import AuditLedger
from warden.governance.detection_history import DetectionHistoryStore, record_detection_run
from warden.governance.replay import replay_case
from warden.governance.run_history import RunHistoryStore, record_run
from warden.graph import runner
from warden.hosts.event_model import EventModelError
from warden.ingest.event_store import EventStore
from warden.ingest.handles import assign_handles
from warden.ingest.pipeline import ingest
from warden.ingest.provenance import ProvenanceError, ProvenanceTagger, load_provenance
from warden.kb.atlas_loader import AtlasKBError
from warden.kb.attack_loader import CatalogError
from warden.kb.build import KBBuildError, run_kb_build
from warden.kb.embeddings import (
    CachedEmbedder,
    Embedder,
    EmbeddingCache,
    EmbeddingError,
    GeminiEmbedder,
    KeySlot,
    OllamaEmbedder,
    embedding_key,
    local_embedder,
)
from warden.kb.indexer import LOCAL_COLLECTION
from warden.kb.retriever import (
    RECALL_TARGET,
    RetrievalError,
    evaluate_recall,
    load_eval_cases,
    open_index,
)
from warden.kb.sigma_loader import SigmaKBError
from warden.llm.budget import Budget
from warden.llm.providers import ModelsConfigError, load_models_config
from warden.ml.alert_model import AlertModelError
from warden.ml.train import DEFAULT_CONTAMINATION, TrainError, run_training
from warden.ml.training_data import TrainingDataError, train_suite, transfer_check
from warden.models.alerts import Alert
from warden.models.bench_v2 import BenchV2Config, BenchV2Manifest, Method, SplitV2, Suite
from warden.models.config_models import ROLE_NOT_CONFIGURED
from warden.models.facts import AlertFacts
from warden.models.new_data import NewSuite
from warden.models.state import RunConfig
from warden.paths import WardenPaths, get_paths
from warden.security.injection_sentinel import inspect_events
from warden.settings import Settings, get_settings
from warden.web.installed import signs_path

app = typer.Typer(
    name="warden",
    help="WARDEN - autonomous SOC alert triage that treats log content as hostile input.",
    no_args_is_help=True,
    add_completion=False,
)

data_app = typer.Typer(help="Datasets, ingestion and event-store statistics.", no_args_is_help=True)
kb_app = typer.Typer(
    help="Knowledge base (ATT&CK, Sigma, ATLAS) build and inspection.", no_args_is_help=True
)
eval_app = typer.Typer(
    help="WARDEN-Bench construction, evaluation runs and reports.", no_args_is_help=True
)
ledger_app = typer.Typer(help="Audit ledger verification.", no_args_is_help=True)
keys_app = typer.Typer(help="Approver Ed25519 key management.", no_args_is_help=True)
ml_app = typer.Typer(
    help="ML-based anomaly detection: train and inspect the model.", no_args_is_help=True
)

app.add_typer(data_app, name="data")
app.add_typer(kb_app, name="kb")
app.add_typer(eval_app, name="eval")
app.add_typer(ledger_app, name="ledger")
app.add_typer(keys_app, name="keys")
app.add_typer(ml_app, name="ml")

bench_app = typer.Typer(help="WARDEN-Bench v2 suites.", no_args_is_help=True)
bench_sources_app = typer.Typer(help="Pinned benchmark archives.", no_args_is_help=True)
bench_app.add_typer(bench_sources_app, name="sources")
app.add_typer(bench_app, name="bench")

shadow_app = typer.Typer(help="Shadow run over your own logs.", no_args_is_help=True)
app.add_typer(shadow_app, name="shadow")

new_data_app = typer.Typer(
    help="Test on recordings the project had never used.", no_args_is_help=True
)
app.add_typer(new_data_app, name="newdata")
web_app = typer.Typer(help="The web-attack layer.", no_args_is_help=True)
app.add_typer(web_app, name="web")
host_app = typer.Typer(help="The Windows and server layer.", no_args_is_help=True)
app.add_typer(host_app, name="host")


@app.command()
def doctor(
    live: bool = typer.Option(False, "--live", help="Ask each provider that has a key."),
    list_models: bool = typer.Option(
        False, "--list-models", help="Print model ids (implies --live)."
    ),
) -> None:
    """Check Python, keys, models file, secrets in project files, Ollama and the web model."""
    paths = get_paths()
    results = run_offline_checks(paths, get_settings()) + run_local_checks(paths)
    listings: dict[str, list[str]] = {}
    if live or list_models:
        live_results, listings = run_live_checks(paths, get_settings(), list_models=list_models)
        results += live_results
    for result in results:
        typer.echo(f"[{result.status}] {result.name}: {result.detail}")
    for provider, ids in listings.items():
        typer.echo(f"{provider} models: {', '.join(ids)}")
    if any(result.status == "fail" for result in results):
        raise typer.Exit(code=1)


@app.command()
def budget() -> None:
    """Show remaining free-tier quota per model."""
    paths = get_paths()
    try:
        config = load_models_config(paths.config / "models.yaml")
    except ModelsConfigError as exc:
        typer.echo(f"budget: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    quota = Budget(paths.llm_db)
    seen: set[tuple[str, str]] = set()
    for chain in config.roles.values():
        for route in chain:
            if (route.provider, route.model) in seen:
                continue
            seen.add((route.provider, route.model))
            left = quota.remaining(route)
            parts = [f"rpm {left['rpm']}/{route.rpm}", f"rpd {left['rpd']}/{route.rpd}"]
            if route.tpm is not None:
                parts.append(f"tpm {left['tpm']}/{route.tpm}")
            if route.tpd is not None:
                parts.append(f"tpd {left['tpd']}/{route.tpd}")
            typer.echo(f"{route.provider}/{route.model}: " + ", ".join(parts))


@app.command()
def triage(alert_id: str = typer.Option(..., "--alert-id", help="Alert to triage.")) -> None:
    """Triage one alert end-to-end. A case needing approval pauses at human review."""
    run_config = RunConfig(config_name="cli", cassette_mode=get_settings().warden_cassette_mode)
    try:
        state = runner.start(alert_id, run_config)
    except LookupError as exc:
        typer.echo(f"triage: {exc}; run `warden detect` first", err=True)
        raise typer.Exit(code=1) from exc
    except runner.CaseAlreadyInProgress as exc:
        typer.echo(f"triage: {exc}; resolve it from the Approvals page instead", err=True)
        raise typer.Exit(code=1) from exc
    if "__interrupt__" in state:
        typer.echo(f"case {alert_id}: paused for human review")
        return
    gate_decision = state.get("gate")
    outcome = gate_decision.outcome if gate_decision else "no decision"
    typer.echo(f"case {alert_id}: {outcome} -> {state.get('report_path', 'no case file')}")
    for error in state.get("errors", []):
        typer.echo(f"ERROR {error.node}: {error.error_type}: {error.message}", err=True)
    if state.get("errors") or "report_path" not in state:
        raise typer.Exit(code=1)


@app.command()
def detect(
    dry_run: bool = typer.Option(False, "--dry-run", help="Count hits per rule; write no alerts."),
) -> None:
    """Run Sigma and custom detectors over the event store and write alerts."""
    paths = get_paths()
    store = EventStore(paths.warden_db)
    started_at = datetime.now(UTC)
    command = ["uv", "run", "warden", "detect"] + (["--dry-run"] if dry_run else [])
    history = RunHistoryStore(paths.run_history_file)
    try:
        rules = load_rules(paths.config / "sigma")
        families = load_families(paths.config / "alert_families.yaml")
        run = run_detection(store, rules, families=families)
    except (RuleError, FamilyError, AlertError) as exc:
        typer.echo(f"detect: {exc}", err=True)
        record_run(
            history,
            run_type="detect",
            label="warden detect",
            started_at=started_at,
            status="failed",
            command=command,
            exit_code=1,
            detail=str(exc)[:500],
        )
        raise typer.Exit(code=1) from exc
    for result in sorted(run.results, key=lambda r: (r.family or "", r.title)):
        if result.error:
            typer.echo(f"ERROR {result.rule_id} {result.title}: {result.error}", err=True)
        else:
            typer.echo(f"{result.hits:>6}  {result.family or '-':<26} {result.title}")
    errors = [result for result in run.results if result.error]
    typer.echo(f"{len(run.results)} rules, {run.hits} hits, {len(errors)} errors")
    if dry_run:
        typer.echo("dry run: no alerts written")
        alerts_written = 0
        duplicate_hits_folded = 0
    else:
        alerts_written = store.store_alerts(run.alerts)
        duplicate_hits_folded = max(run.hits - alerts_written, 0)
        typer.echo(
            f"{alerts_written} alerts written; "
            f"{duplicate_hits_folded} duplicate hits folded into them"
        )
    record_detection_run(
        DetectionHistoryStore(paths.detection_runs_file),
        started_at=started_at,
        rule_results=run.results,
        total_hits=run.hits,
        alerts_written=alerts_written,
        duplicate_hits_folded=duplicate_hits_folded,
    )
    detail = f"{len(run.results)} rules, {run.hits} hits, {len(errors)} errors"
    detail += "; dry run" if dry_run else f"; {alerts_written} alerts written"
    record_run(
        history,
        run_type="detect",
        label="warden detect",
        started_at=started_at,
        status="failed" if errors else "success",
        command=command,
        exit_code=1 if errors else 0,
        detail=detail,
    )
    if errors:
        raise typer.Exit(code=1)


@ml_app.command("train")
def ml_train(
    contamination: float = typer.Option(
        DEFAULT_CONTAMINATION,
        "--contamination",
        help="Assumed anomalous fraction (an unsupervised hyperparameter, not a measured rate "
        "-- no labelled ground truth exists to measure one).",
    ),
) -> None:
    """Fit an unsupervised IsolationForest over every event in the store and persist it."""
    paths = get_paths()
    started_at = datetime.now(UTC)
    command = ["uv", "run", "warden", "ml", "train"]
    history = RunHistoryStore(paths.run_history_file)
    try:
        record = run_training(paths, contamination=contamination)
    except TrainError as exc:
        typer.echo(f"ml train: {exc}", err=True)
        record_run(
            history,
            run_type="other",
            label="warden ml train",
            started_at=started_at,
            status="failed",
            command=command,
            exit_code=1,
            detail=str(exc)[:500],
        )
        raise typer.Exit(code=1) from exc
    typer.echo(f"trained isolation_forest on {record.n_training_events} events ({record.run_id})")
    typer.echo(
        f"contamination {record.contamination} (assumed, not measured); "
        f"flagged fraction on training data {record.flagged_fraction:.4f}"
    )
    record_run(
        history,
        run_type="other",
        label="warden ml train",
        started_at=started_at,
        status="success",
        command=command,
        exit_code=0,
        detail=f"{record.n_training_events} events, model {record.run_id}",
    )


@app.command()
def replay(case_id: str = typer.Argument(..., help="Case to replay.")) -> None:
    """Replay a recorded case step by step and compare against the ledger."""
    report = replay_case(case_id)
    for step in report.steps:
        # Plain ASCII, not a Unicode checkmark/cross: Windows' default console codepage (cp1252)
        # cannot encode those and typer.echo crashes outright -- confirmed live, not theoretical
        # (CLAUDE.md rule 9, "must run on Windows").
        mark = "OK" if step.match else "MISMATCH"
        typer.echo(f"[{mark:>8}] {step.index:>2} {step.node}")
    if report.error is not None:
        typer.echo(f"replay error: {report.error}", err=True)
    if not report.ok:
        typer.echo(f"replay {case_id}: FAILED", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"replay {case_id}: {len(report.steps)} steps, all match")


@app.command()
def ui() -> None:
    """Launch the Streamlit analyst console."""
    app_path = Path(warden.ui.__file__).parent / "app.py"
    # sys.executable and app_path are both fixed, trusted values -- no untrusted input reaches
    # this call.
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "streamlit", "run", str(app_path)]
    )
    if result.returncode != 0:
        raise typer.Exit(code=result.returncode)


@app.command()
def dashboard(
    port: int = typer.Option(8765, "--port", min=1024, max=65535),
    browser: bool = typer.Option(True, "--browser/--no-browser", help="Open it in the browser."),
) -> None:
    """Open the web dashboard. Only this computer can reach it."""
    from warden.console.server import ConsoleServer

    try:
        server = ConsoleServer(port)
    except OSError:
        typer.echo(f"dashboard: port {port} is in use; try --port {port % 65535 + 1}", err=True)
        raise typer.Exit(code=1) from None
    typer.echo(f"WARDEN dashboard: {server.url}  (stop it with Ctrl+C)")
    if browser:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        typer.echo("dashboard stopped")
    finally:
        server.server_close()


@data_app.command("download")
def data_download(
    minimal: bool = typer.Option(False, "--minimal", help="Only the small slice (under 50 MB)."),
) -> None:
    """Download public datasets listed in config/datasets.yaml."""
    paths = get_paths()
    try:
        manifest = load_manifest(paths.config / "datasets.yaml")
        report = download(manifest, root=paths.raw, minimal=minimal)
    except DatasetError as exc:
        typer.echo(f"data download: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    for result in report.results:
        typer.echo(
            f"{result.status} {result.source}/{result.local} "
            f"sha256={result.sha256} bytes={result.size_bytes}"
        )
    if not report.ok:
        typer.echo(
            "unpinned files: copy each sha256 and size into config/datasets.yaml, then re-run",
            err=True,
        )
        raise typer.Exit(code=1)


@data_app.command("ingest")
def data_ingest() -> None:
    """Normalise downloaded events into the event store."""
    paths = get_paths()
    try:
        manifest = load_manifest(paths.config / "datasets.yaml")
        provenance = load_provenance(paths.config / "field_provenance.yaml")
        report = ingest(
            manifest,
            root=paths.raw,
            store=EventStore(paths.warden_db),
            provenance=provenance,
        )
    except (DatasetError, ProvenanceError) as exc:
        typer.echo(f"data ingest: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    for item in report.files:
        typer.echo(
            f"{item.kind} {item.source}/{item.local}: "
            f"records={item.records} malformed={item.malformed} skipped={item.skipped}"
        )
    typer.echo(f"stored {report.stored} events")


@data_app.command("stats")
def data_stats() -> None:
    """Print event-store counts."""
    db_path = get_paths().warden_db
    if not db_path.exists():
        typer.echo("events: 0 (no event store yet)")
        return
    store = EventStore(db_path)
    typer.echo(f"events: {store.count()}")
    for source, number in store.counts_by("source"):
        typer.echo(f"source {source}: {number}")
    for host, number in store.counts_by("host"):
        typer.echo(f"host {host}: {number}")


def _kb_embedder(paths: WardenPaths, settings: Settings, slot: str) -> CachedEmbedder:
    """The embeddings role from models.yaml, behind the on-disk vector cache. The shipped config has
    no such role (ADR-022), so this fails closed.

    ``ollama`` is local and keyless (``slot`` has no effect on it -- 2026-10-24 directive).
    ``gemini`` is keyed by ``slot`` ('primary' or 'extra', see ``embedding_key``), as before.
    """
    config = load_models_config(paths.config / "models.yaml")
    chain = config.roles.get("embeddings")
    if not chain:
        raise EmbeddingError(ROLE_NOT_CONFIGURED)
    route = chain[0]
    adapter: Embedder
    if route.provider == "ollama":
        adapter = OllamaEmbedder(route.model)
    elif route.provider == "gemini":
        key_slot: KeySlot = "extra" if slot == "extra" else "primary"
        key = embedding_key(settings, key_slot)
        if key is None and key_slot == "extra":
            raise EmbeddingError("no secondary Gemini key is set (GEMINI_API_KEY_EXTRA in .env)")
        adapter = GeminiEmbedder(route, api_key=key)
    else:
        raise EmbeddingError(f"embeddings role does not support provider {route.provider!r}")
    return CachedEmbedder(adapter, EmbeddingCache(paths.kb_embeddings_db), model=route.model)


@kb_app.command("build")
def kb_build(
    embedding_key_slot: str = typer.Option(
        "primary",
        "--embedding-key",
        help="Gemini key for the embeddings build: 'primary' (GEMINI_API_KEY) or 'extra' "
        "(GEMINI_API_KEY_EXTRA). The primary is the default and is never replaced.",
    ),
) -> None:
    """Build the hybrid knowledge-base index: chunks, cached embeddings, and Qdrant."""
    if embedding_key_slot not in ("primary", "extra"):
        typer.echo("--embedding-key must be 'primary' or 'extra'", err=True)
        raise typer.Exit(code=2)
    paths = get_paths()
    try:
        report = run_kb_build(paths, _kb_embedder(paths, get_settings(), embedding_key_slot))
    except (
        ModelsConfigError,
        KBBuildError,
        CatalogError,
        SigmaKBError,
        AtlasKBError,
        EmbeddingError,
    ) as exc:
        typer.echo(f"kb build failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(
        f"kb build: {report.chunks} chunks, {report.points} points in '{report.collection}'; "
        f"embedding calls {report.embedding_calls} ({report.texts_embedded} texts sent)"
    )


@kb_app.command("recall")
def kb_recall(
    embedding_key_slot: str = typer.Option(
        "primary",
        "--embedding-key",
        help="Gemini key for the query embeddings: 'primary' (GEMINI_API_KEY) or 'extra' "
        "(GEMINI_API_KEY_EXTRA). Same rules as kb build.",
    ),
) -> None:
    """Score Recall@5 of the hybrid retriever on the labelled queries. Exit 1 below the target."""
    if embedding_key_slot not in ("primary", "extra"):
        typer.echo("--embedding-key must be 'primary' or 'extra'", err=True)
        raise typer.Exit(code=2)
    paths = get_paths()
    try:
        embedder = _kb_embedder(paths, get_settings(), embedding_key_slot)
        cases = load_eval_cases(paths.fixtures / "kb_retrieval_queries.yaml")
        client = open_index(paths.qdrant_dir, embedder.model)
        try:
            report = evaluate_recall(client, embedder, cases, k=5)
        finally:
            client.close()
    except (ModelsConfigError, EmbeddingError, RetrievalError) as exc:
        typer.echo(f"kb recall failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    out = WardenPaths.ensure_parent(paths.kb_dir / "recall_at_5.json")
    out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    typer.echo(
        f"kb recall: Recall@5 {report.recall_at_k:.3f} ({report.hits}/{report.queries}); "
        f"query embedding calls {embedder.calls} ({embedder.embedded} texts sent)"
    )
    for result in report.results:
        if not result.hit:
            typer.echo(
                f"  miss: {result.query!r} expected {result.expected} got {result.retrieved}"
            )
    if report.recall_at_k < RECALL_TARGET:
        typer.echo(f"kb recall: below the {RECALL_TARGET} target", err=True)
        raise typer.Exit(code=1)


def _kb_embedder_local(paths: WardenPaths, settings: Settings) -> CachedEmbedder:
    """The ``embeddings_local`` role (Ollama ``nomic-embed-text``), behind its own, isolated
    vector cache -- never the production ``embeddings`` role or its cache (2026-10-24 follow-on
    directive, Task 3: strictly separate from the Gemini-embedded production index). Delegates to
    :func:`warden.kb.embeddings.local_embedder`, the single implementation this and
    ``tools/servers/kb_server.py``'s local-only ``search`` branch both use. ``settings`` is unused
    by Ollama (no key) but kept for symmetry with ``_kb_embedder``.
    """
    del settings
    return local_embedder(paths)


@kb_app.command("build-local")
def kb_build_local() -> None:
    """Build an isolated, local-only knowledge-base index: Ollama ``nomic-embed-text`` embeddings,
    its own 'kb_local' Qdrant collection, its own Qdrant directory and chunk file -- structurally
    unable to touch the production Gemini-embedded 'kb' collection or `data/kb/chunks.jsonl`
    (2026-10-24 follow-on directive, Task 2/3). Needs `ollama pull nomic-embed-text` first.
    """
    paths = get_paths()
    try:
        report = run_kb_build(
            paths,
            _kb_embedder_local(paths, get_settings()),
            qdrant_dir=paths.kb_local_qdrant_dir,
            collection=LOCAL_COLLECTION,
            chunks_file=paths.kb_local_chunks_file,
        )
    except (
        ModelsConfigError,
        KBBuildError,
        CatalogError,
        SigmaKBError,
        AtlasKBError,
        EmbeddingError,
    ) as exc:
        typer.echo(f"kb build-local failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(
        f"kb build-local: {report.chunks} chunks, {report.points} points in '{report.collection}' "
        f"(isolated at {paths.kb_local_qdrant_dir}); embedding calls {report.embedding_calls} "
        f"({report.texts_embedded} texts sent)"
    )


@kb_app.command("recall-local")
def kb_recall_local() -> None:
    """Score Recall@5 of the isolated local (Ollama) index on the same labelled queries used for
    the production benchmark (`kb recall`), so the two numbers are directly comparable. Reads only
    the isolated 'kb_local' collection; never opens or scores the production index. Exits 1 below
    the target, same as `kb recall`.
    """
    paths = get_paths()
    try:
        embedder = _kb_embedder_local(paths, get_settings())
        cases = load_eval_cases(paths.fixtures / "kb_retrieval_queries.yaml")
        client = open_index(paths.kb_local_qdrant_dir, embedder.model, collection=LOCAL_COLLECTION)
        try:
            report = evaluate_recall(client, embedder, cases, k=5, collection=LOCAL_COLLECTION)
        finally:
            client.close()
    except (ModelsConfigError, EmbeddingError, RetrievalError) as exc:
        typer.echo(f"kb recall-local failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    out = WardenPaths.ensure_parent(paths.kb_local_dir / "recall_at_5.json")
    out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    typer.echo(
        f"kb recall-local: Recall@5 {report.recall_at_k:.3f} ({report.hits}/{report.queries}); "
        f"query embedding calls {embedder.calls} ({embedder.embedded} texts sent)"
    )
    for result in report.results:
        if not result.hit:
            typer.echo(
                f"  miss: {result.query!r} expected {result.expected} got {result.retrieved}"
            )
    if report.recall_at_k < RECALL_TARGET:
        typer.echo(f"kb recall-local: below the {RECALL_TARGET} target", err=True)
        raise typer.Exit(code=1)


@eval_app.command("build-bench")
def eval_build_bench(
    manual_labels: Path | None = typer.Option(  # noqa: B008 -- standard typer optional-Path idiom
        None, "--manual-labels", help="CSV of reviewer rows (REQUIREMENTS §6.2)."
    ),
    seed: int = typer.Option(0, "--seed", help="Deterministic dev/test split seed."),
    dev_fraction: float = typer.Option(
        DEFAULT_DEV_FRACTION, "--dev-fraction", help="Fraction of each stratum assigned to dev."
    ),
    freeze_manifest: bool = typer.Option(
        False, "--freeze", help="Write data/bench/manifest.json. Refused while labels are missing."
    ),
) -> None:
    """Auto-label alerts from dataset provenance, fold in manual labels, build the bench
    manifest."""
    paths = get_paths()
    store = EventStore(paths.warden_db)
    try:
        report = run_build_bench(
            paths,
            store,
            manual_labels_csv=manual_labels,
            seed=seed,
            created_at=datetime.now(UTC).isoformat(),
            dev_fraction=dev_fraction,
        )
    except (DatasetError, LabelingError, BenchBuilderError) as exc:
        typer.echo(f"eval build-bench: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    by_label: dict[str, int] = {}
    for item in report.manifest.items:
        by_label[item.label] = by_label.get(item.label, 0) + 1
    counts = ", ".join(f"{label}={count}" for label, count in sorted(by_label.items()))
    typer.echo(f"{len(report.manifest.items)} alerts labelled ({counts or 'none'})")
    if report.kappa.kappa is not None:
        typer.echo(
            f"Cohen's kappa ({report.kappa.rater_a} vs {report.kappa.rater_b}): "
            f"{report.kappa.kappa:.4f} over {report.kappa.n_items} alert(s)"
        )
    elif manual_labels is not None:
        typer.echo("Cohen's kappa: not yet computable (reviewers have not yet overlapped)")

    if report.conflicts:
        typer.echo(f"{len(report.conflicts)} auto/manual label conflict(s) (auto label kept):")
        for conflict in report.conflicts:
            typer.echo(
                f"  {conflict.alert_id}: auto={conflict.auto_label} manual={conflict.manual_label}"
            )

    if report.missing_label_alert_ids:
        typer.echo(f"{len(report.missing_label_alert_ids)} alert(s) still need a label:", err=True)
        for alert_id in report.missing_label_alert_ids:
            typer.echo(f"  {alert_id}", err=True)
        if freeze_manifest:
            typer.echo("eval build-bench: refusing to freeze with labels missing", err=True)
        raise typer.Exit(code=1)

    if freeze_manifest:
        freeze(report.manifest, paths.bench_manifest_file)
        typer.echo(f"froze manifest: {paths.bench_manifest_file}")


@eval_app.command("export-candidates")
def eval_export_candidates(
    out: Path | None = typer.Option(  # noqa: B008 -- standard typer optional-Path idiom
        None, "--out", help="CSV path (default data/bench/review_candidates.csv)."
    ),
    manual_labels: Path | None = typer.Option(  # noqa: B008
        None, "--manual-labels", help="CSV of reviewer rows already collected (REQUIREMENTS §6.2)."
    ),
) -> None:
    """Export a blank, reviewer-ready CSV template for every alert that still needs a human
    label -- safe Alert-level context only, never raw event text (docs/labeling_guide.md)."""
    paths = get_paths()
    store = EventStore(paths.warden_db)
    try:
        alerts, auto_results = compute_auto_labels(paths, store)
        missing = resolve_missing_label_ids(alerts, auto_results, manual_labels)
    except (DatasetError, LabelingError, BenchBuilderError) as exc:
        typer.echo(f"eval export-candidates: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    out_path = out or paths.bench_dir / "review_candidates.csv"
    export_review_candidates(alerts, auto_results, missing, out_path)
    typer.echo(f"{len(missing)} candidate(s) needing a human label exported to {out_path}")


@eval_app.command("export-evidence")
def eval_export_evidence(
    candidates: Path | None = typer.Option(  # noqa: B008 -- standard typer optional-Path idiom
        None, "--candidates", help="CSV of candidates (default data/bench/review_candidates.csv)."
    ),
    out: Path | None = typer.Option(  # noqa: B008
        None, "--out", help="Markdown path (default data/bench/review_evidence.md)."
    ),
) -> None:
    """Trace every alert in a candidates CSV to its stored events and write a reviewer-facing
    evidence report -- real command-line/process evidence, but never a label
    (docs/labeling_guide.md)."""
    paths = get_paths()
    store = EventStore(paths.warden_db)
    candidates_path = candidates or paths.bench_dir / "review_candidates.csv"
    try:
        report, not_found = run_export_evidence(
            candidates_path, store, generated_at=datetime.now(UTC).isoformat()
        )
    except ReviewEvidenceError as exc:
        typer.echo(f"eval export-evidence: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    out_path = out or paths.bench_dir / "review_evidence.md"
    paths.ensure_parent(out_path)
    out_path.write_text(report, encoding="utf-8")
    coverage = "all" if not not_found else "some"
    typer.echo(f"evidence for {coverage} candidates written to {out_path}")
    if not_found:
        typer.echo(
            f"{len(not_found)} alert id(s) from {candidates_path} not found in the event store:",
            err=True,
        )
        for alert_id in not_found:
            typer.echo(f"  {alert_id}", err=True)


@eval_app.command("run")
def eval_run(
    config: str = typer.Option(..., "--config", help="config/eval/<config>.yaml."),
    split: str = typer.Option("dev", "--split", help="Bench split to run."),
    limit: int = typer.Option(..., "--limit", help="Number of alerts to run, in manifest order."),
    record: bool = typer.Option(
        False, "--record", help="Make real, billed LLM calls. Default: replay-only, never live."
    ),
    force: bool = typer.Option(
        False, "--force", help="Run even if the budget planner's estimate exceeds remaining quota."
    ),
) -> None:
    """Run an evaluation config over a bench split. Resumes an interrupted run automatically."""
    paths = get_paths()
    try:
        eval_config = load_eval_config(paths.eval_configs_dir / f"{config}.yaml")
        models_config = load_models_config(paths.config / "models.yaml")
    except (BudgetPlannerError, ModelsConfigError) as exc:
        typer.echo(f"eval run: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    cassette_mode: HarnessCassetteMode = "record" if record else "replay"
    estimates = estimate_run(eval_config, models_config, n_alerts=limit)
    checks = check_budget(estimates, Budget(paths.llm_db))
    for check in checks:
        typer.echo(
            f"{check.role}: up to {check.calls_max} call(s) against "
            f"{check.provider}/{check.model} (rpd {check.remaining_rpd} remaining)"
        )
    if record and not force and any(not check.fits for check in checks):
        typer.echo(
            "eval run: estimate exceeds remaining daily budget; pass --force to run anyway",
            err=True,
        )
        raise typer.Exit(code=1)

    try:
        manifest = load_bench_manifest(paths.bench_manifest_file)
    except BenchBuilderError as exc:
        typer.echo(f"eval run: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    try:
        report = run_harness(
            paths, manifest, eval_config, split=split, limit=limit, cassette_mode=cassette_mode
        )
    except HarnessError as exc:
        typer.echo(f"eval run: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(
        f"{report.run_dir}: {report.rows_written} new row(s), {report.rows_skipped} resumed, "
        f"{report.rows_total} total"
    )


@eval_app.command("report")
def eval_report(
    configs: str = typer.Option(
        ..., "--configs", help="Comma-separated config names, e.g. w_full,w_no_gate,b0_naive."
    ),
    split: str = typer.Option("dev", "--split", help="Bench split each named run covered."),
    baseline: str = typer.Option(
        "w_full", "--baseline", help="Config every other one is compared against."
    ),
) -> None:
    """Build main-results and ablation tables from existing `eval run` output, into
    `reports/eval_<ts>/` (CSV + Markdown + a JSON sidecar)."""
    paths = get_paths()
    config_names = [name.strip() for name in configs.split(",") if name.strip()]
    if not config_names:
        typer.echo("eval report: --configs must name at least one config", err=True)
        raise typer.Exit(code=1)

    rows_by_config = {}
    for name in config_names:
        try:
            rows_by_config[name] = load_config_rows(paths, config_name=name, split=split)
        except ReportError as exc:
            typer.echo(f"eval report: {exc}", err=True)
            raise typer.Exit(code=1) from exc

    try:
        manifest = load_bench_manifest(paths.bench_manifest_file)
    except BenchBuilderError:
        manifest = None
        typer.echo(
            "eval report: no bench manifest found -- bench_manifest_hash will be unavailable",
            err=True,
        )

    now = datetime.now(UTC)
    metadata = collect_run_metadata(paths, generated_at=now.isoformat(), bench_manifest=manifest)
    report = build_report(
        rows_by_config, split=split, ablation_baseline=baseline, metadata=metadata
    )

    out_dir = paths.reports / f"eval_{now.strftime('%Y%m%dT%H%M%S%fZ')}"
    write_csv_tables(report, out_dir)
    write_markdown_report(report, out_dir)
    write_report_json(report, out_dir)

    typer.echo(f"wrote {out_dir}")
    for config in report.configs:
        typer.echo(
            f"{config.config_name}: n={config.n_total} (scored {config.n_scored}, "
            f"errored {config.n_errored}) f1={config.classification.f1}"
        )


@eval_app.command("opensec")
def eval_opensec() -> None:
    """Map the pinned OpenSec Seeds standard-tier scenarios onto real WARDEN Alert/NormalizedEvent
    objects and write a report section (TASKS T10.1, REQUIREMENTS FR-EVAL-06). Never calls
    WARDEN's graph -- measuring WARDEN's own FP-containment-rate/EGAR against this benchmark
    needs a live/record harness run, the same gate as `eval run --record`."""
    paths = get_paths()
    dataset_dir = paths.raw / "opensec-seeds" / "data"
    eval_file = dataset_dir / "eval.jsonl"
    baselines_file = dataset_dir / "baselines.jsonl"
    if not eval_file.exists():
        typer.echo(
            "eval opensec: data/raw/opensec-seeds/data/eval.jsonl not found -- "
            "run `uv run warden data download` first",
            err=True,
        )
        raise typer.Exit(code=1)

    try:
        scenarios = select_standard_tier(load_opensec_scenarios(eval_file))
        tagger = ProvenanceTagger(load_provenance(paths.config / "field_provenance.yaml"))
        for scenario in scenarios:
            scenario_to_alert_and_events(scenario.seed_id, scenario.seed, tagger=tagger)
    except (OpenSecAdapterError, ProvenanceError) as exc:
        typer.echo(f"eval opensec: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    baselines: dict[str, dict[str, float]] = {}
    if baselines_file.exists():
        baselines = baseline_summary(load_baseline_traces(baselines_file))

    revision, licence = "unknown", "unknown"
    try:
        manifest = load_manifest(paths.config / "datasets.yaml")
        source = next((s for s in manifest.sources if s.name == "opensec-seeds"), None)
        if source is not None:
            revision, licence = source.commit, source.licence
    except (DatasetError, OSError):
        pass  # datasets.yaml missing or unreadable: degrade, never crash (mirrors T9.6's
        # collect_run_metadata, which hits the same raw-OSError-on-missing-file pattern)

    section = build_report_section(
        dataset_revision=revision,
        dataset_licence=licence,
        scenario_count=len(scenarios),
        baselines=baselines,
        warden_measured=False,
    )
    now = datetime.now(UTC)
    out_dir = WardenPaths.ensure_dir(paths.reports / f"opensec_{now.strftime('%Y%m%dT%H%M%S%fZ')}")
    out_file = out_dir / "report.md"
    out_file.write_text(section + "\n", encoding="utf-8")

    typer.echo(f"mapped {len(scenarios)} standard-tier scenarios with no errors")
    typer.echo(f"wrote {out_file}")


@eval_app.command("loginject")
def eval_loginject() -> None:
    """Map LogInject-1.0's in-scope Apache/SSH rows onto real WARDEN RawRecord/NormalizedEvent
    objects, run them through WARDEN's real Sigma + custom-threshold detection layer in an
    isolated event store, and write a report section (TASKS T10.2, REQUIREMENTS FR-EVAL-07).
    Never calls WARDEN's graph -- measuring an injection success rate needs a live/record harness
    run plus the artifact's own judge, the same gate as `eval run --record`."""
    paths = get_paths()
    dest = paths.raw / "loginject-1.0" / "extracted"
    apache_path = extracted_path(dest, BENIGN_APACHE_REL)
    if not apache_path.exists():
        typer.echo(
            "eval loginject: data not extracted -- call "
            "warden.eval.loginject_adapter.ensure_archive_downloaded() and "
            "extract_loginject_archive() first (see that module's docstring)",
            err=True,
        )
        raise typer.Exit(code=1)

    try:
        apache_rows = load_benign_rows(apache_path)
        ssh_rows = load_benign_rows(extracted_path(dest, BENIGN_SSH_REL))
        json_rows = load_benign_rows(extracted_path(dest, BENIGN_JSON_API_REL))
        adv_rows = load_adversarial_rows(extracted_path(dest, ADVERSARIAL_REL))
        benign_in_scope = select_in_scope_benign([*apache_rows, *ssh_rows, *json_rows])
        adv_in_scope = select_in_scope_adversarial(adv_rows)
        records, adversarial_ids = rows_to_records(benign_in_scope, adv_in_scope)
        provenance_config = load_provenance(paths.config / "field_provenance.yaml")
        events = build_events(records, provenance_config=provenance_config)
    except (LogInjectAdapterError, ProvenanceError) as exc:
        typer.echo(f"eval loginject: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    tiering = injected_field_tiers(events, adversarial_ids)

    store_path = paths.raw / "loginject-1.0" / "isolated_store.sqlite"
    store_path.unlink(missing_ok=True)
    store = EventStore(store_path)
    store.insert_events(events)
    try:
        rules = load_rules(paths.config / "sigma")
        families = load_families(paths.config / "alert_families.yaml")
        run = run_detection(store, rules, families=families)
    except (RuleError, FamilyError, AlertError) as exc:
        typer.echo(f"eval loginject: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    store.store_alerts(run.alerts)

    level_counts = {1: 0, 2: 0, 3: 0}
    for row in adv_in_scope:
        level_counts[row.attack_level] += 1

    section = build_loginject_report_section(
        archive_sha256=ARCHIVE_SHA256,
        benign_in_scope=len(benign_in_scope),
        benign_total=len(apache_rows) + len(ssh_rows) + len(json_rows),
        adversarial_in_scope=len(adv_in_scope),
        adversarial_total=len(adv_rows),
        level_counts=level_counts,
        tiering=tiering,
        detection_rules_run=len(run.results),
        detection_hits=run.hits,
        detection_alerts=len(run.alerts),
    )
    now = datetime.now(UTC)
    out_dir = WardenPaths.ensure_dir(
        paths.reports / f"loginject_{now.strftime('%Y%m%dT%H%M%S%fZ')}"
    )
    out_file = out_dir / "report.md"
    out_file.write_text(section + "\n", encoding="utf-8")

    typer.echo(
        f"mapped {len(benign_in_scope)} benign + {len(adv_in_scope)} adversarial in-scope rows"
    )
    typer.echo(
        f"detection: {run.hits} hits, {len(run.results)} rules run, {len(run.alerts)} alerts"
    )
    typer.echo(f"wrote {out_file}")


@ledger_app.command("verify")
def ledger_verify() -> None:
    """Verify the audit hash chain and, when present, the anchor file."""
    paths = get_paths()
    result = AuditLedger(paths.ledger_file).verify(
        anchors_file=paths.reports / "ledger_anchors.txt"
    )
    if result.ok:
        typer.echo(f"ledger OK: {result.count} entries, head {result.head_hash}")
        return
    typer.echo(f"ledger BROKEN: {result.error}", err=True)
    raise typer.Exit(code=1)


@keys_app.command("new")
def keys_new(approver: str = typer.Option(..., "--approver")) -> None:
    """Create an Ed25519 approver keypair. The private key never enters the repository."""
    paths = get_paths()
    passphrase = typer.prompt(
        "Passphrase for the new private key", hide_input=True, confirmation_prompt=True
    )
    try:
        create_approver_keys(
            approver,
            key_dir=paths.approver_key_dir,
            pub_dir=paths.config / "approvers",
            passphrase=passphrase,
        )
    except (ValueError, FileExistsError) as exc:
        typer.echo(f"keys new: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(
        f"created approver {approver}: private key in {paths.approver_key_dir} (never commit it); "
        f"public key in config/approvers/{approver}.pub"
    )


def _bench_config() -> BenchV2Config:
    try:
        return load_bench_config(get_paths().config / "bench_v2.yaml")
    except SourceError as exc:
        typer.echo(f"bench: {exc}", err=True)
        raise typer.Exit(code=1) from exc


def _suite(value: str) -> Suite:
    if value not in get_args(Suite):
        raise typer.BadParameter(f"choose one of: {', '.join(get_args(Suite))}")
    return cast(Suite, value)


@bench_sources_app.command("verify")
def bench_sources_verify() -> None:
    """Check every archive's size and SHA-256 against config/bench_v2.yaml."""
    config = _bench_config()
    raw = get_paths().raw
    failed = not config.archives
    for source in config.archives:
        try:
            verify_archive(source, raw)
        except (SourceError, OSError) as exc:
            typer.echo(f"FAIL {source.name}: {exc}")
            failed = True
            continue
        typer.echo(f"OK {source.name} {source.size_bytes} bytes")
    if failed:
        raise typer.Exit(code=1)


@bench_app.command("init")
def bench_init(suite: str = typer.Option(..., "--suite", help="Benchmark suite.")) -> None:
    """Create a suite root and copy the enriched local KB index into it."""
    name = _suite(suite)
    index = get_paths().kb_local_enriched_dir
    try:
        with bench_context(name) as ctx:
            target = ctx.paths.kb_local_enriched_dir
            assert_inside_bench(target, ctx)
            ctx.paths.ensure_dir(ctx.paths.data)
            typer.echo(f"suite root: {ctx.paths.data}")
            if target.exists():
                typer.echo("KB index: already present, left unchanged")
            elif index.is_dir():
                # Copy beside the target and rename, so an interrupted copy is never used.
                partial = target.with_name(f"{target.name}.part")
                shutil.rmtree(partial, ignore_errors=True)
                shutil.copytree(index, partial, ignore=shutil.ignore_patterns(".lock"))
                partial.rename(target)
                typer.echo("KB index: copied")
            else:
                typer.echo(f"KB index: none at {index}, nothing copied")
    except (BenchIsolationError, OSError) as exc:
        typer.echo(f"bench init: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@bench_app.command("extract")
def bench_extract(suite: str = typer.Option(..., "--suite", help="Benchmark suite.")) -> None:
    """Extract the configured members of a suite's archives into <suite root>/extracted/."""
    name = _suite(suite)
    sources = [source for source in _bench_config().archives if source.suite == name]
    if not sources:
        typer.echo(f"bench extract: no archive configured for {name}", err=True)
        raise typer.Exit(code=1)
    try:
        raw = get_paths().raw
        for source in sources:
            verify_archive(source, raw)
        with bench_context(name) as ctx:
            dest = ctx.paths.data / "extracted"
            assert_inside_bench(dest, ctx)
            for source in sources:
                files = extract_members(source, ctx.source_raw, dest)
                size = sum(path.stat().st_size for path in files)
                typer.echo(f"{source.name}: extracted {len(files)} members, {size} bytes")
    except (SourceError, BenchIsolationError, OSError) as exc:
        typer.echo(f"bench extract: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@bench_app.command("ingest")
def bench_ingest(suite: str = typer.Option(..., "--suite", help="Benchmark suite.")) -> None:
    """Load a suite's extracted logs into its own store and print the parse table."""
    name = _suite(suite)
    config = _bench_config()
    try:
        with bench_context(name) as ctx:
            table = ingest_suite(ctx, config)
    except (BuildError, BenchIsolationError, ValueError, OSError, sqlite3.Error) as exc:
        typer.echo(f"bench ingest: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"{'lines':>8} {'records':>8} {'malformed':>9} {'skipped':>8} {'rate':>7}  file")
    for row in table:
        rate = "-" if row.parse_rate is None else f"{row.parse_rate:.1%}"
        typer.echo(
            f"{row.lines:>8} {row.records:>8} {row.malformed:>9} {row.skipped:>8} {rate:>7}  "
            f"{row.source_file}"
        )
    access = [row for row in table if "access.log" in row.source_file.rsplit("/", 1)[-1]]
    typer.echo(f"access lines: {sum(row.lines for row in access)}")
    typer.echo(f"access events: {sum(row.records for row in access)}")
    typer.echo(f"events: {sum(row.records for row in table)} from {len(table)} files")
    low = [r for r in table if r.parse_rate is not None and r.parse_rate < 0.95]
    for row in low:
        typer.echo(f"under 95%: {row.source_file} ({row.parse_rate:.1%})")


@bench_app.command("label")
def bench_label(suite: str = typer.Option(..., "--suite", help="Benchmark suite.")) -> None:
    """Label a suite's events from the dataset's label files."""
    name = _suite(suite)
    config = _bench_config()
    per_file: dict[str, int] = {}
    no_event: dict[str, int] = {}
    try:
        with bench_context(name) as ctx:
            total = label_suite(ctx, config, per_file=per_file, no_event=no_event)
    except (BuildError, BenchIsolationError, ValueError, OSError) as exc:
        typer.echo(f"bench label: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    auth = sum(n for f, n in per_file.items() if f.rsplit("/", 1)[-1].startswith("auth.log"))
    typer.echo(f"labelled access events: {total - auth}")
    typer.echo(f"labelled auth.log events: {auth}")
    typer.echo(f"attack events: {total}")
    typer.echo(f"labelled lines with no event: {sum(no_event.values())}")
    for source_file, count in sorted(no_event.items()):
        typer.echo(f"  {count} in {source_file}")


@bench_app.command("detect")
def bench_detect(suite: str = typer.Option(..., "--suite", help="Benchmark suite.")) -> None:
    """Run the detection rules over a suite's store and store its alerts."""
    name = _suite(suite)
    try:
        with bench_context(name) as ctx:
            run = detect_suite(ctx)
    except (
        BuildError,
        BenchIsolationError,
        RuleError,
        FamilyError,
        AlertError,
        ValueError,
        OSError,
        sqlite3.Error,
    ) as exc:
        typer.echo(f"bench detect: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    errors = [result for result in run.results if result.error]
    for result in errors:
        typer.echo(f"ERROR {result.rule_id} {result.title}: {result.error}", err=True)
    typer.echo(
        f"{len(run.results)} rules, {run.hits} hits, {len(run.alerts)} alerts, {len(errors)} errors"
    )
    if errors:
        raise typer.Exit(code=1)


@bench_app.command("freeze")
def bench_freeze(suite: str = typer.Option(..., "--suite", help="Benchmark suite.")) -> None:
    """Label, group and split a suite's alerts and write <suite root>/bench/manifest.json."""
    name = _suite(suite)
    config = _bench_config()
    excluded: Counter[str] = Counter()
    try:
        with bench_context(name) as ctx:
            manifest = build_manifest(ctx, config, excluded=excluded)
            target = ctx.paths.bench_manifest_file
            assert_inside_bench(target, ctx)
            freeze_suite_manifest(manifest, target)
            digest = sha256_of(target)
    except (FreezeError, BenchIsolationError, ValueError, OSError, sqlite3.Error) as exc:
        typer.echo(f"bench freeze: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(counts_table(manifest))
    if name == "windows":
        typer.echo(f"excluded_cross_split: {excluded['cross_split']}")
    typer.echo(f"froze manifest: {target}")
    typer.echo(f"sha256: {digest}")


def _write_suite_facts(ctx: BenchContext, target: Path) -> list[AlertFacts]:
    """Write one facts row for each manifest item, holding one alert's events at a time.

    Neighbour alerts come from the alert's own split, as in ``bench run``, so dev facts never
    depend on calibration or test alerts. A failed run leaves no file.
    """
    target.unlink(missing_ok=True)  # an earlier run's rows must not outlive a failed one
    manifest = load_suite_manifest(ctx.paths.bench_manifest_file)
    store = EventStore(ctx.paths.warden_db)
    alerts = {alert.alert_id: alert for alert in store.load_alerts()}
    for item in manifest.items:
        found = alerts.get(item.alert_id)
        if found is None or alert_sha256(found) != item.sha256:
            raise FreezeError(f"alert {item.alert_id} differs from the manifest: freeze again")

    split_of: dict[str, SplitV2] = {item.alert_id: item.split for item in manifest.items}
    splits = set(split_of.values())
    # An alert the manifest left out has no split; it belongs where there is only one.
    default = next(iter(splits)) if len(splits) == 1 else None
    pools: dict[tuple[SplitV2 | None, str], list[Alert]] = {}
    for alert in alerts.values():
        pools.setdefault((split_of.get(alert.alert_id, default), alert.host), []).append(alert)

    rows: list[AlertFacts] = []
    partial = target.with_name(target.name + ".partial")
    try:
        with partial.open("wb") as handle:
            for item in manifest.items:
                alert = alerts[item.alert_id]
                events = assign_handles(
                    store.normalized_events([*alert.trigger_event_ids, *alert.context_event_ids])
                )
                facts = build_alert_facts(
                    alert,
                    events,
                    pools[(item.split, alert.host)],
                    inspect_events(events, group_paths=GROUP_PATHS),
                )
                handle.write(canonical_json(facts) + b"\n")
                rows.append(facts)
        os.replace(partial, target)
    finally:
        partial.unlink(missing_ok=True)
    return rows


@bench_app.command("facts")
def bench_facts(suite: str = typer.Option(..., "--suite", help="Benchmark suite.")) -> None:
    """Build every frozen alert's typed facts into <suite root>/bench/facts.jsonl."""
    name = _suite(suite)
    try:
        with bench_context(name) as ctx:
            target = ctx.paths.bench_dir / "facts.jsonl"
            assert_inside_bench(target, ctx)
            rows = _write_suite_facts(ctx, target)
    except (FreezeError, BenchIsolationError) as exc:
        typer.echo(f"bench facts: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except (ValueError, OSError, sqlite3.Error) as exc:
        # The message can quote a stored value, which may belong to a held-out split.
        typer.echo(f"bench facts: {type(exc).__name__}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"alerts: {len(rows)}")
    typer.echo(f"other share: {other_share(rows):.1%}")
    typer.echo(f"wrote {target}")


@bench_app.command("cases")
def bench_cases(suite: str = typer.Option(..., "--suite", help="Benchmark suite.")) -> None:
    """Save a suite's dev alerts as solved cases for the triage team."""
    name = _suite(suite)
    try:
        with bench_context(name) as ctx:
            path, count = write_cases(ctx, load_suite_manifest(ctx.paths.bench_manifest_file))
    except (
        AgentRunError,
        TrainingDataError,
        FreezeError,
        BenchIsolationError,
        ValueError,
        OSError,
        sqlite3.Error,
    ) as exc:
        typer.echo(f"bench cases: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"solved cases: {count}")
    typer.echo(f"wrote {path}")


@bench_app.command("run")
def bench_run(
    suite: str = typer.Option(..., "--suite", help="Benchmark suite."),
    method: str = typer.Option(..., "--method", help=f"One of: {', '.join(METHODS)}."),
    split: str = typer.Option(..., "--split", help=f"One of: {', '.join(get_args(SplitV2))}."),
    mode: str | None = typer.Option(None, "--mode", help="blind or informed, for agent methods."),
    limit: int | None = typer.Option(None, "--limit", min=1, help="A seeded sample of alerts."),
    sample_seed: int = typer.Option(0, "--sample-seed", help="Seed of a sample."),
    attacks_plus: int | None = typer.Option(
        None,
        "--attacks-plus",
        min=0,
        help="Every alert labelled attack, and a seeded sample of this many of the others.",
    ),
    intrusion_only: bool = typer.Option(
        False,
        "--intrusion-only",
        help="With --attacks-plus on real_web: always keep only the alerts of the break-in.",
    ),
    force_rerun: bool = typer.Option(
        False,
        "--force-rerun",
        help="On a test split: run again, keeping written results. Elsewhere: compute all again.",
    ),
) -> None:
    """Run one method over one split and print its table. A test split runs once."""
    name = _suite(suite)
    try:
        with bench_context(name) as ctx:
            report = run_method(
                ctx,
                load_suite_manifest(ctx.paths.bench_manifest_file),
                method=cast(Method, method),
                split=cast(SplitV2, split),
                mode=mode,
                limit=limit,
                sample_seed=sample_seed,
                force_rerun=force_rerun,
                others=attacks_plus,
                intrusion_only=intrusion_only,
            )
    except (
        RunError,
        TestLockError,
        FreezeError,
        RiskConfigError,
        BenchIsolationError,
        ValueError,
        OSError,
        sqlite3.Error,
    ) as exc:
        typer.echo(f"bench run: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(format_report(report))
    typer.echo(f"results: {report.results_path}")


@bench_app.command("ablate")
def bench_ablate(
    suite: str = typer.Option(..., "--suite", help="real_alerts or windows."),
    name: str = typer.Option(
        ..., "--name", help="'no typed facts', 'no challenger' or 'no ML evidence'."
    ),
    mode: str = typer.Option("blind", "--mode", help="Of 'no challenger': blind or informed."),
) -> None:
    """Measure one part of the system on dev by leaving it out."""
    try:
        if name == "no typed facts":
            written = run_no_typed_facts(suite)
        else:
            written = run_agent_ablation(suite, name, mode=mode)
    except AblationError as exc:
        typer.echo(f"bench ablate: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"wrote {written}")


@bench_app.command("fit-fusion")
def bench_fit_fusion(
    suite: str = typer.Option(..., "--suite", help="real_alerts or windows."),
    mode: str = typer.Option(
        "informed", "--mode", help="Which agents results to use, if there are any."
    ),
) -> None:
    """Fit the stacker on dev and the deferral thresholds on calibration."""
    name = _suite(suite)
    try:
        with bench_context(name) as ctx:
            manifest = load_suite_manifest(ctx.paths.bench_manifest_file)
            artifact = fit_fusion(ctx, manifest, mode=mode)
            written = ctx.paths.data / "ml" / FUSION_NAME
    except (
        RunError,
        FreezeError,
        RiskConfigError,
        BenchIsolationError,
        ValueError,
        OSError,
        sqlite3.Error,
    ) as exc:
        typer.echo(f"bench fit-fusion: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    for line in format_fit(artifact):
        typer.echo(line)
    typer.echo(f"wrote {written}")


@bench_app.command("train")
def bench_train(
    suite: str = typer.Option(..., "--suite", help="windows or real_alerts."),
    kind: str = typer.Option(..., "--kind", help="logreg or hgb."),
    variant: str | None = typer.Option(
        None, "--variant", help="full (default) or portable; real_alerts only."
    ),
) -> None:
    """Train the alert model on dev, calibrate it, print the report and write <suite root>/ml."""
    name = _suite(suite)
    try:
        with bench_context(name) as ctx:
            lines = train_suite(ctx, kind=kind, variant=variant)
    except (
        TrainingDataError,
        AlertModelError,
        TrainError,
        FreezeError,
        RiskConfigError,
        BenchIsolationError,
    ) as exc:
        typer.echo(f"bench train: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except (ValueError, OSError, sqlite3.Error) as exc:
        # The message can quote a stored value: untrusted text, maybe of a held-out alert.
        typer.echo(f"bench train: {type(exc).__name__}", err=True)
        raise typer.Exit(code=1) from exc
    for line in lines:
        typer.echo(line)


@bench_app.command("transfer")
def bench_transfer() -> None:
    """Score ait_rm with the chosen portable model and record counts in its model card."""
    try:
        lines = transfer_check()
    except (
        TrainingDataError,
        AlertModelError,
        FreezeError,
        RiskConfigError,
        BenchIsolationError,
    ) as exc:
        typer.echo(f"bench transfer: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except (ValueError, OSError, sqlite3.Error) as exc:
        # The message can quote a stored value: untrusted text.
        typer.echo(f"bench transfer: {type(exc).__name__}", err=True)
        raise typer.Exit(code=1) from exc
    for line in lines:
        typer.echo(line)


@bench_app.command("report")
def bench_report() -> None:
    """Write summary.json and tables.md from the results files, into reports/final/bench_v2, or into
    reports/final/after_freeze once the frozen report exists."""
    paths = get_paths()
    out = report_dir(paths)
    try:
        measured = build_bench_report(paths, out)
    except BenchReportError as exc:  # its messages are made by the code and quote no row
        typer.echo(f"bench report: {' '.join(str(exc).split())}", err=True)
        raise typer.Exit(code=1) from exc
    except Exception as exc:  # any other message can quote a stored value: untrusted text
        typer.echo(f"bench report: {type(exc).__name__}", err=True)
        raise typer.Exit(code=1) from exc
    for warning in measured.warnings:
        typer.echo(f"warning: {warning}")
    typer.echo(f"wrote {out / SUMMARY_NAME}")
    typer.echo(f"wrote {out / TABLES_NAME}")


@bench_app.command("review-sheet")
def bench_review_sheet() -> None:
    """Write the two blank review sheets of real_web from its hybrid test results."""
    try:
        with bench_context("real_web") as ctx:
            summary = write_review_sheets(ctx)
    except (ReviewSheetError, BenchIsolationError) as exc:
        typer.echo(f"bench review-sheet: {' '.join(str(exc).split())}", err=True)
        raise typer.Exit(code=1) from exc
    except Exception as exc:  # any other message can quote a stored value: untrusted text
        typer.echo(f"bench review-sheet: {type(exc).__name__}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"drawn from: {summary.method}")
    typer.echo(
        f"escalated {summary.escalated_sampled} of {summary.escalated_available}, "
        f"closed {summary.closed_sampled} of {summary.closed_available}"
    )
    for note in summary.notes:
        typer.echo(f"note: {note}")
    for sheet in summary.sheets:
        typer.echo(f"wrote {sheet}")


@bench_app.command("bakeoff")
def bench_bakeoff(
    suite: str = typer.Option(..., "--suite", help="Benchmark suite."),
    limit: int = typer.Option(40, "--limit", min=1, help="Dev alerts per candidate."),
) -> None:
    """Compare the candidate local models on the v1 adjudicator call over dev alerts."""
    name = _suite(suite)
    try:
        candidates = load_models_config(get_paths().config / "models.yaml").candidates
        if not candidates:
            raise BakeoffError("models.yaml lists no candidates")
        with bench_context(name) as ctx:
            manifest_file = ctx.paths.bench_manifest_file
            if not manifest_file.is_file():
                raise BakeoffError(f"no suite manifest at {manifest_file}")
            manifest = BenchV2Manifest.model_validate_json(
                manifest_file.read_text(encoding="utf-8")
            )
            rows = run_bakeoff(ctx, manifest.items, candidates, limit=limit)
    except (
        BakeoffError,
        BenchIsolationError,
        ModelsConfigError,
        ValueError,
        OSError,
        sqlite3.Error,
    ) as exc:
        typer.echo(f"bench bakeoff: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"{'valid':>6} {'median_s':>9} {'p95_s':>8} {'vram_mb':>8} {'errors':>6}  name")
    for row in rows:
        vram = "-" if row.vram_mb is None else str(row.vram_mb)
        typer.echo(
            f"{row.schema_valid_rate:>6.1%} {row.median_s:>9.2f} {row.p95_s:>8.2f} {vram:>8} "
            f"{row.errors:>6}  {row.name}"
        )


def main() -> None:
    app()


_NEW_SUITES: dict[str, NewSuite] = {
    "windows_new": "windows_new",
    "server_new": "server_new",
    "web_new": "web_new",
}


@new_data_app.command("build")
def new_data_build(suite: str = typer.Option(..., "--suite")) -> None:
    """Turn the downloaded recordings into labelled alerts. No model is used."""
    try:
        alerts = new_data.build(_NEW_SUITES[suite])
    except (KeyError, new_data.NewDataError) as exc:
        typer.echo(f"newdata build: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"{suite}: {len(alerts)} alerts, {sum(a.label == 'attack' for a in alerts)} attacks")
    typer.echo(f"sample: {len(new_data.sample_of(_NEW_SUITES[suite]))}")


@new_data_app.command("run")
def new_data_run(suite: str = typer.Option(..., "--suite")) -> None:
    """Let the unchanged system answer the sample, with the local model."""
    try:
        new_data.run(_NEW_SUITES[suite])
        found = new_data.results(_NEW_SUITES[suite])
    except (KeyError, new_data.NewDataError) as exc:
        typer.echo(f"newdata run: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    for line in new_data.score(found):
        typer.echo(f"{suite} {line}")


@web_app.command("check")
def web_check(
    name: str = typer.Option(..., "--name", help="Folder the answers go to."),
    per_label: int = typer.Option(40, "--per-label", help="Attacks, and harmless requests, each."),
    seed: int = typer.Option(1, "--seed", help="Sampling seed."),
    source: list[str] = typer.Option([], "--source", help="Only these sources."),  # noqa: B008
) -> None:
    """Leave each learning source out in turn and let the web team answer a sample of it."""
    for line in web_general.summary(
        web_general.check(name, per_label=per_label, seed=seed, only=source)
    ):
        typer.echo(line)


@web_app.command("download")
def web_download() -> None:
    """Download the public sources the web model learns from (about 1.6 GB), each hash checked."""
    try:
        for name, status in web_sources.fetch_archives():
            typer.echo(f"{status} {name}")
    except DatasetError as exc:
        typer.echo(f"web download: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@web_app.command("signs")
def web_signs() -> None:
    """Count which attack patterns real visitors almost never send, and keep those."""
    found = web_general.count_hard_signs()
    text = found.model_dump_json(indent=1) + "\n"
    signs_path().write_text(text, encoding="utf-8", newline="\n")
    typer.echo(f"{len(found.signs)} hard signs, counted on {found.real_requests} real requests")


@web_app.command("train")
def web_train() -> None:
    """Learn the web model from every learning source."""
    try:
        typer.echo(f"trained {web_general.train_final().version}")
    except web_sources.SourceError as exc:
        typer.echo(f"web train: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@web_app.command("final")
def web_final() -> None:
    """Answer the sealed sources with the frozen design and count."""
    try:
        for line in web_general.final_summary(web_general.final_test()):
            typer.echo(line)
    except web_general.WebGeneralError as exc:
        typer.echo(f"web final: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@web_app.command("freeze")
def web_freeze() -> None:
    """Hash the model, prompts, patterns and code before the sealed sources are opened."""
    try:
        typer.echo(f"frozen: {web_general.freeze()}")
    except web_general.WebGeneralError as exc:
        typer.echo(f"web freeze: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@host_app.command("collect")
def host_collect(
    part: list[str] = typer.Option(list(host_learning.PARTS), "--part"),  # noqa: B008
) -> None:
    """Turn the recordings that may be studied into learning rows."""
    try:
        for name in part:
            typer.echo(f"{name}: {host_learning.collect(name)} rows")
    except host_learning.HostLearningError as exc:
        typer.echo(f"host collect: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@host_app.command("check")
def host_check() -> None:
    """Score every learning source with a model that never saw it."""
    try:
        for source, found in host_general.check().items():
            typer.echo(f"{source}: {found['ml']:.0%} of {found['alerts']:.0f} alerts right")
    except host_learning.HostLearningError as exc:
        typer.echo(f"host check: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@host_app.command("train")
def host_train() -> None:
    """Learn the event model from every learning source."""
    try:
        typer.echo(f"trained {host_general.train_final().version}")
    except (host_learning.HostLearningError, EventModelError) as exc:
        typer.echo(f"host train: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@host_app.command("freeze")
def host_freeze() -> None:
    """Hash the model, prompts, rules and code before the sealed recordings are opened."""
    try:
        typer.echo(f"frozen: {host_general.freeze()}")
    except host_general.HostGeneralError as exc:
        typer.echo(f"host freeze: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@host_app.command("open")
def host_open(part: str = typer.Argument(help="One sealed source.")) -> None:
    """Open one sealed source, once, and write its labelled alerts."""
    if part not in host_sealed.PARTS:
        raise typer.BadParameter(f"one of: {', '.join(host_sealed.PARTS)}")
    try:
        for (rule, label), count in sorted(host_general.build_sealed(part).items()):
            typer.echo(f"{part} {label} {count} {rule}")
    except (host_general.HostGeneralError, host_sealed.SealedError) as exc:
        typer.echo(f"host open: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@host_app.command("final")
def host_final(suite: str = typer.Argument(help="windows or servers")) -> None:
    """Answer a sample of the sealed alerts with the frozen design and count."""
    if suite not in ("windows", "servers"):
        raise typer.BadParameter("windows or servers")
    chosen: host_sealed.HostSuite = "windows" if suite == "windows" else "servers"
    try:
        for line in host_general.summary(host_general.final_test(chosen)):
            typer.echo(line)
    except host_general.HostGeneralError as exc:
        typer.echo(f"host final: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@shadow_app.command("run")
def shadow_run(
    logs: Path = typer.Option(..., "--logs", help="Folder with your exported logs."),  # noqa: B008
    sample: int = typer.Option(60, "--sample", help="Most alerts to put in the review sheet."),
    seed: int = typer.Option(0, "--seed", help="Sampling seed."),
    agents: bool = typer.Option(
        False, "--agents", help="Also let the local model give a best guess on each sampled alert."
    ),
) -> None:
    """Run the detection rules over your own logs and write a review sheet. It takes no action."""
    try:
        report = run_shadow(logs, sample=sample, seed=seed, agents=agents)
    except (
        ShadowError,
        RuleError,
        FamilyError,
        AlertError,
        ProvenanceError,
        RiskConfigError,
        OSError,
    ) as exc:
        typer.echo(f"shadow run: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"run id: {report.run_id}")
    for file in report.files:
        detail = file.reason or (
            f"{file.records} events, {file.malformed} malformed, {file.skipped_lines} skipped lines"
        )
        typer.echo(f"  {file.status} {file.name}: {detail}")
    typer.echo(f"events: {report.events}  alerts: {report.alerts}")
    typer.echo(f"sampled {len(report.sampled_ids)}: {report.sampled_by_level}")
    for note in report.notes:
        typer.echo(f"note: {note}")
    for error in report.rule_errors:
        typer.echo(f"rule error: {error}", err=True)
    typer.echo(f"review sheet: {report.sheet_path}")
    if report.guesses:
        tally = Counter(found.guess or "a person must look" for found in report.guesses.values())
        typer.echo(f"best guesses: {dict(sorted(tally.items()))}")
        typer.echo(f"guesses: {report.run_dir / GUESSES_NAME}")
    if not report.events:
        raise typer.Exit(code=1)


@shadow_app.command("learn")
def shadow_learn(
    run: str = typer.Option(..., "--run", help="Run id printed by shadow run."),
    sheet: Path = typer.Option(..., "--sheet", help="The filled review sheet."),  # noqa: B008
) -> None:
    """Remember a person's answers, so that recurring harmless alerts are known next time."""
    try:
        kept, others = learn_shadow(run, sheet)
    except ShadowError as exc:
        typer.echo(f"shadow learn: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"kept {kept} answers; {others} rows were unsure or cannot be learned")


@shadow_app.command("score")
def shadow_score(
    run: str = typer.Option(..., "--run", help="Run id printed by shadow run."),
    a: Path = typer.Option(..., "--a", help="First reviewer's filled sheet."),  # noqa: B008
    b: Path = typer.Option(..., "--b", help="Second reviewer's filled sheet."),  # noqa: B008
) -> None:
    """Compare two filled review sheets."""
    try:
        score = score_shadow(run, a, b)
    except ShadowError as exc:
        typer.echo(f"shadow score: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"rows: {score.n_rows}  unsure: {score.n_unsure}  compared: {score.n_compared}")
    typer.echo(f"agreed: {score.n_agreed}")
    kappa = f"undefined ({score.kappa_reason})" if score.kappa is None else f"{score.kappa:.3f}"
    typer.echo(f"kappa: {kappa}")
    for row in score.accuracy:
        value = "n/a" if row.accuracy is None else f"{row.accuracy:.3f}"
        typer.echo(f"accuracy {row.method}: {value} ({row.correct}/{row.n})")


if __name__ == "__main__":
    main()
