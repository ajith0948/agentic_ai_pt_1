"""Shared data-loading and rendering for the Streamlit console (ARCHITECTURE §12, TASKS T8.1-T8.4).

The UI never calls an LLM or a tool directly -- every triage action goes through
``warden.graph.runner``. This module's own job is read-only: turn recorded case files and the
alert store into a typed, narrow projection a page can render, so no page hand-parses JSON or
reaches into ``warden.graph``/``warden.tools`` internals itself.

``QueueRow`` only carries what the Queue table needs (case id, status, verdict, severity, E_d,
injection flag, family, host). ``CaseDetail`` (T8.2) is the fuller projection the Case page needs:
alert, verdict, gate (with slots and explanation), claims (with their citations), injection
findings, approvals, executed actions, errors and timings -- still not everything a case file
holds (LLM call metadata is left out; no page asks for it yet). ``PendingApproval`` (T8.3) is
different in kind from the other two: it is built from a case's *live* checkpointed state
(``runner.load``), not a case file, because a case paused at ``human_review`` has not reached
``report`` yet and so has no case file at all.

Raw untrusted text only ever reaches the browser inside ``st.code`` (ARCHITECTURE §12): a citation
snippet, an injected field's raw value, or a node error message. Every other value a page renders
(ids, enums, scores, code-generated explanations) is safe as plain Streamlit text/markdown because
it was produced by code or by a schema-validated model field, never copied from log bytes.

Signing is never done in this module -- ``governance.approvals.sign_approval`` reads the approver's
private key and passphrase and is the only thing that touches either; a wrong passphrase raises
``ValueError`` from that same, already-tested function, not from UI code re-implementing the check.
"""

from __future__ import annotations

import json
import secrets
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import pandas as pd
import streamlit as st
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from warden.doctor import run_offline_checks
from warden.eval.bench_builder import freeze
from warden.eval.harness import META_FILENAME, RESULTS_FILENAME, read_result_rows
from warden.eval.report import ReportError, load_config_rows
from warden.eval.report import ablation_rows as report_ablation_rows
from warden.eval.report import compare_configs as report_compare_configs
from warden.eval.report import config_metrics as report_config_metrics
from warden.eval.report import main_results_rows as report_main_results_rows
from warden.governance.approvals import (
    load_public_keys,
    resolved_target,
    sign_approval,
    verdict_sha256,
)
from warden.governance.audit_ledger import AuditLedger
from warden.governance.bulk_triage import (
    dry_run_report,
    excluded_reason,
    pending_alert_ids,
    run_pending_alerts,
)
from warden.governance.final_outcomes import FinalOutcomeStore, reconcile_final_outcomes
from warden.governance.human_review import HumanReviewStore, record_review
from warden.governance.provider_policy import assess_provider_routes, check_runtime_readiness
from warden.governance.replay import ReplayReport, replay_case
from warden.governance.run_history import RunHistoryStore, record_run
from warden.governance.triage_worker import (
    TriageWorker,
    WorkerState,
    WorkerStatus,
    get_worker,
    manual_processing_block_reason,
)
from warden.graph import runner
from warden.ingest.event_store import EventStore
from warden.ml.train import DEFAULT_CONTAMINATION, TrainError, run_training
from warden.models.actions import Approval
from warden.models.alerts import Alert
from warden.models.eval_report import EvalReport
from warden.models.eval_results import RunMeta
from warden.models.events import FieldValue
from warden.models.gate import GateDecision
from warden.models.provider_policy import ProviderAssessment, RuntimeReadiness
from warden.models.state import RunConfig
from warden.models.verdict import Verdict
from warden.paths import WardenPaths, get_paths
from warden.settings import get_settings
from warden.ui import (
    combined_view,
    evaluation_view,
    ml_view,
    multi_agent_view,
    pipeline_metrics,
    rule_detection_view,
    theme,
    verification_center,
)

QueueStatus = Literal[
    "pending", "auto_close", "escalate", "request_approval", "auto_execute", "needs_human"
]


class QueueRow(BaseModel):
    """One alert's queue-table projection: just enough of its case file to list and sort it."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    case_id: str
    status: QueueStatus
    verdict: Literal["malicious", "suspicious", "benign"] | None = None
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    evidence_score: float | None = None
    injected: bool = False
    family: str
    host: str
    rule_title: str
    detected: str


def _case_row(alert: Alert, cases_dir: Path) -> QueueRow:
    base = {
        "case_id": alert.alert_id,
        "family": alert.family,
        "host": alert.host,
        "rule_title": alert.rule_title,
        "detected": alert.first_seen.isoformat(),
    }
    case_file = cases_dir / f"{alert.alert_id}.json"
    if not case_file.exists():
        return QueueRow(status="pending", **base)
    try:
        summary = json.loads(case_file.read_text(encoding="utf-8"))
        gate = summary.get("gate")
        verdict = summary.get("verdict")
        sentinel = summary.get("sentinel")
        return QueueRow(
            status=gate["outcome"] if gate else "needs_human",
            verdict=verdict["verdict"] if verdict else None,
            severity=verdict["severity"] if verdict else None,
            evidence_score=gate["evidence_score"] if gate else None,
            injected=bool(
                sentinel and (sentinel.get("findings") or sentinel.get("tainted_handles"))
            ),
            **base,
        )
    except (OSError, json.JSONDecodeError, AttributeError, KeyError, TypeError, ValidationError):
        # A case file this code cannot make sense of is never silently "pending" -- fail closed,
        # same as every other node in this project that cannot proceed with confidence.
        return QueueRow(status="needs_human", **base)


def load_queue(paths: WardenPaths) -> list[QueueRow]:
    """Every detected alert, oldest first, with its case file's outcome if one exists yet."""
    store = EventStore(paths.warden_db)
    return [_case_row(alert, paths.cases_dir) for alert in store.load_alerts()]


def _manual_processing_block_reason() -> str | None:
    """Why an operator-triggered run of the real pipeline must not happen right now, or ``None``.
    One answer for every UI path that can start it (``triage_next`` and the Overview section):
    the explicit opt-in AND the effective provider preflight, read from the live settings --
    exactly what the background worker answers to (``governance/triage_worker.py``). Offline: the
    network-touching local-runtime check is :func:`_manual_runtime_block_reason`, run only when a
    button is actually pressed."""
    return manual_processing_block_reason(get_settings())


def _runtime_readiness() -> RuntimeReadiness:
    """Is the local Ollama daemon up with every model the active routes name? One short-timeout
    request to localhost -- called only from an explicit button, never on a page render."""
    return check_runtime_readiness(get_settings(), get_paths())


def _manual_runtime_block_reason() -> str | None:
    """Why a manual run must not start because the local runtime is not ready, or ``None``."""
    readiness = _runtime_readiness()
    return (
        None
        if readiness.ok
        else "The local runtime is not ready -- " + "; ".join(readiness.reasons)
    )


def triage_next(alert_ids: list[str], *, config_name: str = "ui") -> list[tuple[str, str]]:
    """Run ``runner.start`` on each id in order.

    Returns ``(alert_id, outcome)`` pairs: ``"done"``, ``"paused"`` (interrupted for human
    review), ``"already_started"`` (a case with checkpointed state that has not reached
    ``report`` yet -- re-starting it would silently overwrite a run someone may be mid-review on,
    so it is skipped instead), ``"blocked: ..."`` (the opt-in is off or the local-only preflight
    fails, so nothing was started or touched), or ``"error: ..."``.
    """
    blocked = _manual_processing_block_reason()
    if blocked is not None:
        return [(alert_id, f"blocked: {blocked}") for alert_id in alert_ids]
    results: list[tuple[str, str]] = []
    for alert_id in alert_ids:
        existing = runner.load(alert_id)
        if existing is not None and "report_path" not in existing:
            results.append((alert_id, "already_started"))
            continue
        try:
            state = runner.start(alert_id, RunConfig(config_name=config_name))
        except LookupError as exc:
            results.append((alert_id, f"error: {exc}"))
            continue
        results.append((alert_id, "paused" if "__interrupt__" in state else "done"))
    return results


def _day_of(detected_iso: str) -> str:
    """The ISO date prefix of a QueueRow's ``detected`` timestamp, for day-bucketed charts."""
    return detected_iso[:10]


_STATUS_DOT = {
    "auto_close": "🟢",
    "auto_execute": "🟢",
    "escalate": "🟡",
    "request_approval": "🟡",
    "needs_human": "🔴",
    "pending": "⚪",
}
_MAX_QUEUE_ROWS = 500  # a bound, not a page control -- narrow with search/filters past this


def _table(rows: list[QueueRow]) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "Detected": row.detected,
                "Case": row.case_id,
                "Status": f"{_STATUS_DOT.get(row.status, '⚪')} {theme.workflow_label(row.status)}",
                "Verdict": row.verdict or "-",
                "Severity": row.severity or "-",
                "E_d": f"{row.evidence_score:.2f}" if row.evidence_score is not None else "-",
                "Injected": "yes" if row.injected else "no",
                "Family": row.family,
                "Host": row.host,
                "Rule": row.rule_title,
            }
            for row in rows
        ]
    )


def _matches_search(row: QueueRow, query: str) -> bool:
    haystack = f"{row.case_id} {row.host} {row.rule_title} {row.family}".lower()
    return query.lower() in haystack


def _filter_rows(
    rows: list[QueueRow],
    *,
    search: str,
    statuses: Sequence[str],
    severities: Sequence[str],
    verdicts: Sequence[str],
    families: Sequence[str],
) -> list[QueueRow]:
    filtered = rows
    if search:
        filtered = [row for row in filtered if _matches_search(row, search)]
    if statuses:
        filtered = [row for row in filtered if row.status in statuses]
    if severities:
        filtered = [row for row in filtered if row.severity in severities]
    if verdicts:
        filtered = [row for row in filtered if row.verdict in verdicts]
    if families:
        filtered = [row for row in filtered if row.family in families]
    return filtered


def render_queue() -> None:
    """The Queue page's whole body: KPI strip, search/filters, the triage control and the table
    (TASKS T8.1, WARDEN 2.0 B4). Shared by ``app.py`` and ``pages/1_Queue.py``."""
    paths = get_paths()
    st.title("Queue")
    rows = load_queue(paths)
    pending = [row for row in rows if row.status == "pending"]

    cols = st.columns(4)
    cols[0].metric("Total alerts", len(rows))
    cols[1].metric("Not evaluated", len(pending))
    cols[2].metric(
        "Awaiting action",
        sum(1 for r in rows if r.status in ("escalate", "request_approval")),
    )
    cols[3].metric("Needs human", sum(1 for r in rows if r.status == "needs_human"))

    st.caption(
        "Triaging calls the configured LLM provider live unless a cassette has already "
        "recorded the reply -- the same risk `warden triage` already carries from the CLI."
    )

    search_col, status_col, severity_col, verdict_col, family_col = st.columns(5)
    search = search_col.text_input("Search (case id, host, rule, family)")
    statuses = status_col.multiselect(
        "Status", sorted({r.status for r in rows}), format_func=theme.workflow_label
    )
    severities = severity_col.multiselect(
        "Severity", sorted({r.severity for r in rows if r.severity})
    )
    verdicts = verdict_col.multiselect("Verdict", sorted({r.verdict for r in rows if r.verdict}))
    families = family_col.multiselect("Family", sorted({r.family for r in rows}))
    filtered = _filter_rows(
        rows,
        search=search,
        statuses=statuses,
        severities=severities,
        verdicts=verdicts,
        families=families,
    )
    filtered_pending = [row for row in filtered if row.status == "pending"]

    count = st.number_input(
        "Triage next N not-evaluated alerts (from the filtered list below)",
        min_value=0,
        max_value=max(len(filtered_pending), 0),
        value=0,
        step=1,
    )
    if st.button("Triage", disabled=count == 0) and count > 0:
        targets = [row.case_id for row in filtered_pending[: int(count)]]
        with st.spinner(f"Triaging {len(targets)} alert(s)..."):
            results = triage_next(targets)
        for alert_id, outcome in results:
            # st.toast, not st.success/warning/info/error: those render into *this* run's delta
            # tree, which st.rerun() immediately discards before the user ever sees it. A toast
            # queued right before st.rerun() is the one notification kind Streamlit carries over
            # into the next run, so it is the only way this feedback is actually visible.
            if outcome == "done":
                st.toast(f"{alert_id}: triaged", icon="✅")
            elif outcome == "paused":
                st.toast(f"{alert_id}: paused for human review", icon="⏸️")
            elif outcome == "already_started":
                st.toast(f"{alert_id}: already started elsewhere, skipped", icon="🔔")
            else:
                st.toast(f"{alert_id}: {outcome}", icon="⚠️")
        st.rerun()

    shown = filtered[:_MAX_QUEUE_ROWS]
    st.caption(
        f"Showing {len(shown)} of {len(filtered)} matching alert(s) ({len(rows)} total). "
        f"Narrow with search/filters above if there are more than {_MAX_QUEUE_ROWS}."
        if len(filtered) > _MAX_QUEUE_ROWS
        else f"Showing {len(shown)} of {len(rows)} alert(s)."
    )
    st.dataframe(_table(shown), width="stretch", hide_index=True)


# --- Overview page (WARDEN 2.0 redesign, B2/B3) --------------------------------------------


class OverviewStats(BaseModel):
    """Every Overview KPI/chart input, computed once from the real backend -- never a live call,
    never a recomputation of something `warden eval`/`warden detect` already owns."""

    model_config = ConfigDict(frozen=True)

    total_alerts: int
    status_counts: dict[str, int]
    verdict_counts: dict[str, int]
    severity_counts: dict[str, int]
    family_counts: dict[str, int]
    critical_or_high: int
    injected: int
    evidence_scores: list[float]  # only cases with a recorded E_d -- never zero-filled
    score_confidence_pairs: list[tuple[float, float]]  # (E_d, verdict.confidence) where both exist
    daily_counts: list[tuple[str, int]]  # (ISO date, count), sorted
    family_day_counts: list[tuple[str, str, int]]  # (family, ISO date, count)
    ledger_ok: bool
    ledger_count: int
    ledger_head_hash: str
    last_triage_at: str | None
    provider_keys_set: int
    provider_keys_total: int
    human_review_total: int
    human_review_agree: int
    human_review_disagree: int
    latest_test_run: str | None
    latest_ingest_run: str | None
    latest_bench_preview: str | None


def compute_overview(paths: WardenPaths) -> OverviewStats:
    """Aggregate the Overview's KPIs and chart data from the real alert store, case files, ledger
    and provider-key config. Every count traces back to `load_queue`/`AuditLedger.verify`/
    `run_offline_checks` -- nothing here is invented or estimated."""
    rows = load_queue(paths)
    status_counts = Counter(row.status for row in rows)
    verdict_counts = Counter(row.verdict for row in rows if row.verdict is not None)
    severity_counts = Counter(row.severity for row in rows if row.severity is not None)
    family_counts = Counter(row.family for row in rows)
    critical_or_high = severity_counts.get("critical", 0) + severity_counts.get("high", 0)
    injected = sum(1 for row in rows if row.injected)

    evidence_scores = [row.evidence_score for row in rows if row.evidence_score is not None]

    score_confidence_pairs: list[tuple[float, float]] = []
    case_ids = list_case_ids(paths)
    for case_id in case_ids:
        try:
            detail = load_case_detail(paths, case_id)
        except ValueError:
            continue  # an unreadable/legacy case file never silently feeds a chart
        if detail is not None and detail.gate is not None and detail.verdict is not None:
            confidence = detail.verdict.confidence
            if confidence is not None:
                score_confidence_pairs.append((detail.gate.evidence_score, confidence))

    daily = Counter(_day_of(row.detected) for row in rows)
    daily_counts = sorted(daily.items())
    family_day = Counter((row.family, _day_of(row.detected)) for row in rows)
    family_day_counts = sorted((family, day, count) for (family, day), count in family_day.items())

    ledger = AuditLedger(paths.ledger_file).verify(
        anchors_file=paths.reports / "ledger_anchors.txt"
    )

    last_triage_at = None
    if case_ids:
        mtime = (paths.cases_dir / f"{case_ids[0]}.json").stat().st_mtime
        last_triage_at = datetime.fromtimestamp(mtime, tz=UTC).isoformat()

    key_checks = [r for r in run_offline_checks(paths, get_settings()) if r.name.startswith("key:")]

    reviews = HumanReviewStore(paths.human_review_file).list_all()
    human_review_agree = sum(1 for r in reviews if not r.disagreement)
    human_review_disagree = sum(1 for r in reviews if r.disagreement)

    runs = RunHistoryStore(paths.run_history_file).list_all()
    latest_test_run = next(
        (f"{r.status}: {r.detail}" for r in runs if r.run_type == "test_suite"), None
    )
    latest_ingest_run = next(
        (f"{r.status}: {r.detail}" for r in runs if r.run_type == "data_ingest"), None
    )
    latest_bench_preview = next(
        (f"{r.status}: {r.detail}" for r in runs if r.run_type == "bench_preview"), None
    )

    return OverviewStats(
        total_alerts=len(rows),
        status_counts=dict(status_counts),
        verdict_counts=dict(verdict_counts),
        severity_counts=dict(severity_counts),
        family_counts=dict(family_counts),
        critical_or_high=critical_or_high,
        injected=injected,
        evidence_scores=evidence_scores,
        score_confidence_pairs=score_confidence_pairs,
        daily_counts=daily_counts,
        family_day_counts=family_day_counts,
        ledger_ok=ledger.ok,
        ledger_count=ledger.count,
        ledger_head_hash=ledger.head_hash,
        last_triage_at=last_triage_at,
        provider_keys_set=sum(1 for r in key_checks if r.status == "ok"),
        provider_keys_total=len(key_checks),
        human_review_total=len(reviews),
        human_review_agree=human_review_agree,
        human_review_disagree=human_review_disagree,
        latest_test_run=latest_test_run,
        latest_ingest_run=latest_ingest_run,
        latest_bench_preview=latest_bench_preview,
    )


def _disposition_chart(stats: OverviewStats) -> None:
    st.caption("Workflow status of every alert currently in the store (not the final verdict).")
    if not stats.status_counts:
        st.info("No alerts in the store yet.")
        return
    data = [
        {"status": theme.workflow_label(status), "count": count}
        for status, count in stats.status_counts.items()
    ]
    colors = {
        theme.workflow_label(s): theme.STATUS_COLORS.get(s, theme.TEXT_MUTED)
        for s in stats.status_counts
    }
    theme.render_chart(theme.donut_spec(data, category="status", value="count", colors=colors))


def _family_chart(stats: OverviewStats) -> None:
    st.caption("Alert count by detected family (config/alert_families.yaml).")
    if not stats.family_counts:
        st.info("No alerts in the store yet.")
        return
    data = [{"family": family, "count": count} for family, count in stats.family_counts.items()]
    theme.render_chart(
        theme.bar_spec(
            data,
            category="family",
            value="count",
            title="",
            category_title="Family",
            value_title="Alerts",
        )
    )


def _score_histogram(stats: OverviewStats) -> None:
    n = len(stats.evidence_scores)
    st.caption(
        f"Evidence score (E_d) of triaged cases only, n={n}. Alerts not yet triaged have no "
        "score and are never counted as 0 here."
    )
    if n == 0:
        st.info("No case has been triaged yet, so there is no evidence score to show.")
        return
    theme.render_chart(
        theme.histogram_spec(
            stats.evidence_scores, bin_step=0.1, title="", x_title="Evidence score (E_d), 0-1"
        )
    )


def _score_confidence_scatter(stats: OverviewStats) -> None:
    n = len(stats.score_confidence_pairs)
    st.caption("Evidence score (E_d) vs. verdict confidence, for cases where both are recorded.")
    if n < 2:
        st.info(
            f"Not enough triaged cases with both a gate decision and a verdict yet (n={n}; need "
            "at least 2 for a meaningful scatter). This is missing data, not a software error."
        )
        return
    data = [{"evidence_score": e, "confidence": c} for e, c in stats.score_confidence_pairs]
    theme.render_chart(
        theme.scatter_spec(
            data,
            x="evidence_score",
            y="confidence",
            x_title="Evidence score (E_d)",
            y_title="Verdict confidence",
        )
    )


def _volume_timeseries(stats: OverviewStats) -> None:
    st.caption("Alert volume by day, over the alert store's real recorded timestamps.")
    if not stats.daily_counts:
        st.info("No alerts in the store yet.")
        return
    data = [{"date": day, "count": count} for day, count in stats.daily_counts]
    theme.render_chart(
        theme.timeseries_spec(data, x="date", y="count", x_title="Date", y_title="Alerts")
    )


def _family_day_heatmap(stats: OverviewStats) -> None:
    st.caption("Alert count by family and day -- a second view of the same real timestamps.")
    if not stats.family_day_counts:
        st.info("No alerts in the store yet.")
        return
    data = [
        {"family": family, "date": day, "count": count}
        for family, day, count in stats.family_day_counts
    ]
    theme.render_chart(
        theme.heatmap_spec(
            data, x="date", y="family", value="count", x_title="Date", y_title="Family"
        )
    )


def _ai_vs_human_section(stats: OverviewStats) -> None:
    st.subheader("AI vs. human decisions")
    st.caption(
        "The AI's verdict and a human reviewer's own decision on the same case are two "
        "different things -- this counts how often a recorded human review agreed or disagreed "
        "with the AI verdict it was compared against (Human Review page)."
    )
    if stats.human_review_total == 0:
        st.info("No human review has been recorded yet.")
        return
    cols = st.columns(3)
    cols[0].metric("Reviews recorded", stats.human_review_total)
    cols[1].metric("Agreed with AI", stats.human_review_agree)
    cols[2].metric("Disagreed with AI", stats.human_review_disagree)


@st.cache_resource(show_spinner=False)
def _ensure_background_worker() -> TriageWorker:
    """Build and start the automatic triage worker exactly once per Streamlit server process --
    ``st.cache_resource`` runs its wrapped function at most once per server, never per rerun or
    per browser session (WARDEN -- "final productization" directive, item 4). Starting is a
    no-op unless ``WARDEN_WORKER_ENABLED`` is true: the worker is opt-in, and because this runs
    once per process the flag is effectively read at application start. ``TriageWorker.start``
    is itself idempotent (``governance/triage_worker.py``), so this is defense in depth, not the
    only guard against a duplicate worker."""
    worker = get_worker(get_paths(), get_settings())
    worker.start()
    return worker


def ensure_background_worker_started() -> WorkerStatus:
    """Called once from ``app.py`` on every page load; returns the worker's current status.
    Safe to call from every page, not only Overview: ``st.cache_resource`` and the worker's own
    module-level singleton both make every call after the first a no-op start."""
    return _ensure_background_worker().status()


# Four mutually exclusive worker states, each its own label and colour: DISABLED (amber) is the
# opted-out default and must never read like a fault (BLOCKED, red) or activity (RUNNING, green).
_WORKER_STATE_BADGES: dict[WorkerState, tuple[str, str]] = {
    "running": ("RUNNING", "ok"),
    "blocked": ("BLOCKED", "bad"),
    "disabled": ("DISABLED", "warn"),
    "stopped": ("STOPPED", "bad"),
}


_CREDENTIAL_LABELS: dict[str, str] = {
    "not_required": "not needed (local)",
    "present": "configured",
    "missing": "MISSING",
}
_FINAL_OUTCOME_ORDER: tuple[str, ...] = (
    "malicious",
    "benign",
    "inconclusive",
    "human_verification_required",
    "automation_failed",
)


def _route_table(assessment: ProviderAssessment) -> pd.DataFrame:
    """One row per processing stage: what it would call, where that runs, and whether the policy,
    the credentials and (for the KB) the local index allow it."""
    rows = []
    for route in assessment.routes:
        if route.active:
            providers = " -> ".join(f"{hop.provider}: {hop.model}" for hop in route.hops)
            where = "Local" if route.is_local else "Cloud"
        else:
            providers, where = "-", "Not active"
        rows.append(
            {
                "Stage": route.label,
                "Provider: model (fallback order)": providers,
                "Runs": where,
                "Policy": "allowed" if route.allowed else "NOT allowed",
                "Credentials": _CREDENTIAL_LABELS[route.credentials],
                "Note": route.note,
            }
        )
    return pd.DataFrame(rows)


def _render_provider_configuration(paths: WardenPaths, status: WorkerStatus) -> None:
    """The routes automatic processing would actually use under the effective configuration, so the
    dashboard describes what runs rather than what is merely installed. A cloud API key that no
    active route uses is listed by name (never its value) and does not block anything; the local
    runtime (Ollama) is checked only when the button is pressed or the worker has processed."""
    st.markdown("**Active provider configuration**")
    assessment = assess_provider_routes(get_settings(), paths)
    if not assessment.routes:
        for reason in assessment.reasons:
            st.error(reason)
        return
    st.dataframe(_route_table(assessment), width="stretch", hide_index=True)
    if assessment.all_local:
        st.caption(
            "Every active route is local: Ollama for the three investigation roles and for the "
            f"knowledge-base embeddings, with the '{assessment.kb_index or 'production'}' local KB "
            "index. No cloud provider is called."
        )
    else:
        st.warning("Cloud providers are in use by a deliberately configured route (see above).")
    if assessment.unused_cloud_keys:
        st.caption(
            "Cloud API keys are configured but used by no active route, so they are inert and do "
            "not block processing (names only, values are never shown): "
            + ", ".join(assessment.unused_cloud_keys)
            + "."
        )
    st.caption(
        "The allowed providers per stage are declared in `config/provider_policy.yaml`; enabling "
        "a cloud route takes a deliberate edit to both that file and `config/models.yaml`."
    )

    runtime = st.session_state.get("runtime_readiness") or status.runtime
    cols = st.columns([1, 3])
    with cols[0]:
        if st.button("Check local runtime now", key="check_runtime_button"):
            runtime = _runtime_readiness()
            st.session_state["runtime_readiness"] = runtime
    with cols[1]:
        if runtime is None:
            st.markdown(
                "**Local runtime**: " + theme.badge("not checked yet", "neutral"),
                unsafe_allow_html=True,
            )
        elif runtime.ok:
            st.markdown("**Local runtime**: " + theme.badge("ready", "ok"), unsafe_allow_html=True)
        else:
            st.markdown(
                "**Local runtime**: " + theme.badge("unavailable", "bad"), unsafe_allow_html=True
            )
            for reason in runtime.reasons:
                st.warning(reason)


def _render_final_outcomes(
    paths: WardenPaths, summary: combined_view.CombinedResultsSummary
) -> None:
    """The persisted final outcome of every processed alert (``governance/final_outcomes.py``),
    counted from the append-only record itself, and how many alerts that already have an outcome
    are still waiting to be recorded -- so a dashboard count can always be reconciled with the
    record it came from."""
    latest = FinalOutcomeStore(paths.final_outcomes_file).latest_by_alert()
    counts = dict.fromkeys(_FINAL_OUTCOME_ORDER, 0)
    for outcome in latest.values():
        counts[outcome.outcome] += 1
    cols = st.columns(len(_FINAL_OUTCOME_ORDER))
    for col, kind in zip(cols, _FINAL_OUTCOME_ORDER, strict=True):
        col.metric(theme.final_outcome_label(kind), counts[kind])
    unrecorded = sum(
        1
        for row in summary.incidents
        if row.evaluation_state != "not_evaluated"
        and row.incident_id not in latest
        and excluded_reason(row.incident_id) is None
    )
    if unrecorded:
        st.caption(
            f"Recorded final outcomes: {len(latest)} alert(s). {unrecorded} alert(s) with a "
            "result are waiting to be recorded; the worker records them on its next pass."
        )
    else:
        st.caption(
            f"Recorded final outcomes: {len(latest)} alert(s); every alert with a result is "
            "recorded."
        )


def _render_worker_health_section(
    paths: WardenPaths, summary: combined_view.CombinedResultsSummary
) -> None:
    """Automatic processing's own health (WARDEN -- "final productization" directive, item 6):
    whether the background worker is opted in and running, whether its provider preflight passed
    (the guard against ever reaching an unapproved provider), which routes are active, and what it
    last did -- never hidden behind the manual "Process pending alerts" section below, which stays
    as an explicit, operator-triggered override. The read-only backlog figures at the bottom are
    shown in every state, including DISABLED."""
    st.subheader("Automatic processing (background worker)")
    status = ensure_background_worker_started()
    cols = st.columns(4)
    worker_label, worker_kind = _WORKER_STATE_BADGES[status.state]
    preflight_kind = "ok" if status.preflight.ok else "bad"
    cols[0].markdown(
        "**Worker**: " + theme.badge(worker_label, worker_kind), unsafe_allow_html=True
    )
    cols[1].markdown(
        "**Provider preflight**: "
        + theme.badge("ok" if status.preflight.ok else "blocked", preflight_kind),
        unsafe_allow_html=True,
    )
    cols[2].metric("Ticks completed", status.ticks)
    cols[3].markdown(f"**Last tick**: {status.last_tick_at or 'never'}")
    if status.state == "disabled":
        st.info(
            "Automatic processing is **off** (opt-in): nothing is processed or claimed in the "
            "background, whatever the preflight says. To turn it on, set "
            "`WARDEN_WORKER_ENABLED=true` in `.env` and fully restart the application -- "
            "opening or restarting the UI never enables it by itself. The backlog figures below "
            "stay available."
        )
        for reason in status.preflight.reasons:
            st.caption(f"Would be blocked if enabled: {reason}")
    elif not status.preflight.ok:
        for reason in status.preflight.reasons:
            st.warning(reason)
    st.caption(status.last_tick_summary)
    if status.current_alert_id:
        st.caption(f"Currently processing: `{status.current_alert_id}`")

    _render_provider_configuration(paths, status)

    # Backlog breakdown (item 1: statuses must be persisted and shown, never a label change
    # only): read-only, same `_pending_reason` logic the worker itself acts on, so this can never
    # disagree with what the worker will actually do next tick.
    report = dry_run_report(paths)
    queued = sum(1 for c in report.cases if c.would_process)
    automation_failed = sum(1 for c in report.cases if "automation_failed" in c.reason)
    in_review = sum(1 for c in report.cases if "paused for human review" in c.reason)
    backlog_cols = st.columns(3)
    backlog_cols[0].metric("Queued for automatic processing", queued)
    backlog_cols[1].metric("Automation failed (exhausted retries)", automation_failed)
    backlog_cols[2].metric("Checkpointed, awaiting human review", in_review)
    _render_final_outcomes(paths, summary)


def _system_health_section(stats: OverviewStats) -> None:
    st.subheader("System health")
    cols = st.columns(3)
    ledger_text = "verified" if stats.ledger_ok else "broken"
    ledger_kind = "ok" if stats.ledger_ok else "bad"
    cols[0].markdown(
        f"**Audit ledger**: {theme.badge(ledger_text, ledger_kind)}",
        unsafe_allow_html=True,
    )
    cols[1].markdown(f"**Latest test run**: {stats.latest_test_run or 'never run from this UI'}")
    cols[2].markdown(
        f"**Latest data ingest**: {stats.latest_ingest_run or 'never run from this UI'}"
    )
    st.caption(
        f"Latest benchmark-label coverage preview: {stats.latest_bench_preview or 'never run'} "
        "-- see the Evaluation page for whether accuracy is currently measurable at all."
    )


def _cross_method_section() -> None:
    """A real, live-computed summary of how the three detection methods compare on the same
    incidents (WARDEN -- Complete the Three Core Detection Methods, Phase 4) -- the full
    per-incident table, evidence and ground-truth evaluation live on the dedicated Combined
    Results page; this is only a pointer to it, not a duplicate of it."""
    st.subheader("Cross-method detection summary")
    st.caption(
        "How rule-based detection, the multi-agent investigation and the ML model compare on "
        "the same incidents -- see the Combined Results page (sidebar) for the full table, "
        "each incident's evidence, and the ground-truth evaluation."
    )
    summary = combined_view.compute_combined_results(get_paths())
    if not summary.incidents:
        st.info("No incident is currently on record.")
        return
    agreement_by = dict(summary.agreement_counts)
    success_by = dict(summary.success_counts)
    cols = st.columns(4)
    cols[0].metric("Unique incidents", summary.unique_incidents)
    cols[1].metric("Methods agree", agreement_by.get("agree", 0))
    cols[2].metric("Methods disagree", agreement_by.get("disagree", 0))
    cols[3].metric("Engine execution failures", success_by.get("fail", 0))


def _ml_scored_count(ml_summary: ml_view.MLDetectionSummary) -> int:
    """Alerts the persisted model actually produced a score for (a flagged or a normal call) --
    a scoring error or "no model yet" is not a score."""
    return sum(
        1
        for _, result in ml_summary.alert_results
        if result.outcome in ("detected", "not_detected")
    )


def _verdict_mix_text(combined_summary: combined_view.CombinedResultsSummary) -> str:
    counts = dict(combined_summary.evaluated_verdict_counts)
    order = ("malicious", "benign", "inconclusive", "human_verification_required")
    return " · ".join(f"{counts.get(v, 0)} {theme.final_verdict_label(v).lower()}" for v in order)


def _overview_kpi_row(
    rule_summary: rule_detection_view.RuleDetectionSummary,
    ml_summary: ml_view.MLDetectionSummary,
    combined_summary: combined_view.CombinedResultsSummary,
) -> None:
    """The five top-level KPI cards: how many cases there are, what each of the three methods
    found, and what they concluded together. Every number comes from the same per-method summaries
    the method pages compute, and every verdict count covers *evaluated* cases only -- an alert the
    multi-agent pipeline has not looked at is "Not evaluated" and is never counted as a result."""
    verdicts = dict(combined_summary.evaluated_verdict_counts)
    definite = verdicts.get("malicious", 0) + verdicts.get("benign", 0)
    human = verdicts.get("human_verification_required", 0)
    evaluated = combined_summary.evaluated_incidents
    rule_ran = rule_summary.latest_run is not None
    ml_trained = ml_summary.latest_run is not None

    cols = st.columns(5)
    cols[0].metric("Total cases", combined_summary.unique_incidents)
    cols[0].caption(
        f"Unique alerts: {evaluated} evaluated, {combined_summary.failed_incidents} automation "
        f"failed, {combined_summary.not_evaluated_incidents} not evaluated."
    )
    cols[1].metric(
        "Rule-based detection",
        rule_summary.rule_matches if rule_ran else theme.outcome_label("not_run"),
    )
    cols[1].caption(
        f"Rule matches: {len(rule_summary.hits_by_rule)} rule(s) firing, "
        f"{rule_summary.failing_rules_count} failed."
        if rule_ran
        else "No `warden detect` run is recorded."
    )
    cols[2].metric("Multi-agent investigation", evaluated)
    cols[2].caption(
        f"Cases evaluated; {human} awaiting human verification. A further "
        f"{combined_summary.failed_incidents} automation failed."
    )
    cols[3].metric("ML detection", ml_summary.flagged_alert_count if ml_trained else "Not trained")
    cols[3].caption(
        f"Alerts with an event flagged on ML risk score, of {_ml_scored_count(ml_summary)} scored."
        if ml_trained
        else "Train the model on the ML Detection Lab page."
    )
    cols[4].metric("Combined verdicts", definite)
    cols[4].caption(
        f"Malicious or benign, of {evaluated} evaluated."
        if evaluated
        else "No case has been evaluated yet."
    )
    st.caption(
        f"Combined verdicts across {evaluated} evaluated case(s): "
        f"{_verdict_mix_text(combined_summary)}. Alerts nobody has evaluated are shown as Not "
        "evaluated and are never counted as a result."
    )


def _overview_method_cards(
    rule_summary: rule_detection_view.RuleDetectionSummary,
    ml_summary: ml_view.MLDetectionSummary,
    combined_summary: combined_view.CombinedResultsSummary,
) -> None:
    """The three detection-method cards: what each method does and what it actually recorded --
    never a duplicate of that method's own page, which the last line points to."""
    st.subheader("Detection methods")
    not_evaluated = theme.outcome_label("not_run")
    rule_ran = rule_summary.latest_run is not None
    agent_ran = combined_summary.evaluated_incidents + combined_summary.failed_incidents > 0
    ml_trained = ml_summary.latest_run is not None

    cols = st.columns(3)
    with cols[0], st.container(border=True):
        st.markdown("**Rule-Based Detection**")
        st.caption("Sigma rules and custom threshold detectors over the real event store.")
        st.markdown(
            theme.badge(
                "operational" if rule_ran else not_evaluated, "ok" if rule_ran else "neutral"
            ),
            unsafe_allow_html=True,
        )
        if rule_ran:
            top = (
                f" Most active rule: {rule_summary.hits_by_rule[0][0]}."
                if rule_summary.hits_by_rule
                else ""
            )
            st.caption(
                f"{rule_summary.rule_matches} match(es) from {len(rule_summary.hits_by_rule)} "
                f"rule(s) across {rule_summary.unique_incidents} unique alert(s); "
                f"{rule_summary.failing_rules_count} rule failure(s).{top}"
            )
        else:
            st.caption("Run `uv run warden detect` to populate this.")
        st.caption("Full detail: Rule Detection page (sidebar).")
    with cols[1], st.container(border=True):
        st.markdown("**Multi-Agent Investigation**")
        st.caption(
            "A multi-agent AI pipeline investigates one alert at a time and records real evidence."
        )
        st.markdown(
            theme.badge(
                "operational" if agent_ran else not_evaluated, "ok" if agent_ran else "neutral"
            ),
            unsafe_allow_html=True,
        )
        if agent_ran:
            st.caption(
                f"{combined_summary.evaluated_incidents} evaluated, "
                f"{combined_summary.failed_incidents} automation failed, "
                f"{combined_summary.not_evaluated_incidents} not evaluated. "
                f"Findings: {_verdict_mix_text(combined_summary)}."
            )
        else:
            st.caption("No alert has been investigated yet.")
        st.caption("Full detail: Multi-Agent Investigation page (sidebar).")
    with cols[2], st.container(border=True):
        st.markdown("**ML Anomaly Detection**")
        st.caption("An unsupervised IsolationForest scored live against every alert on record.")
        st.markdown(
            theme.badge(
                "trained" if ml_trained else "not trained", "ok" if ml_trained else "neutral"
            ),
            unsafe_allow_html=True,
        )
        if ml_trained and ml_summary.latest_run is not None:
            st.caption(
                f"{ml_summary.flagged_alert_count} of {_ml_scored_count(ml_summary)} scored "
                f"alert(s) flagged on ML risk score, {ml_summary.error_count} scoring "
                f"error(s). Trained "
                f"on {ml_summary.latest_run.n_training_events} events."
            )
        else:
            st.caption("Train the model on the ML Detection Lab page to populate this.")
        st.caption("Full detail: ML Detection Lab page (sidebar).")


def _overview_combined_preview(combined_summary: combined_view.CombinedResultsSummary) -> None:
    """A compact look at how the three methods' recorded outcomes became each final verdict -- the
    most recent *evaluated* cases only. Alerts that were not evaluated, or whose processing
    failed, are counted in a caption underneath, never shown as if they had a result."""
    st.subheader("Combined Decision preview")
    evaluated = [r for r in combined_summary.incidents if r.evaluation_state == "evaluated"]
    if not evaluated:
        st.info(
            "No case has been evaluated by the full pipeline yet, so there is no combined verdict "
            f"to show. {combined_summary.not_evaluated_incidents} alert(s) are Not evaluated; "
            "none of them is counted as a result."
        )
        return
    shown = evaluated[:5]
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Incident": row.incident_id[:12],
                    "Host": row.host,
                    "Rule-based": theme.outcome_label(row.rule_outcome),
                    "Multi-agent": theme.outcome_label(row.multi_agent_outcome),
                    "ML": theme.outcome_label(row.ml_outcome),
                    "Final verdict": theme.final_verdict_label(row.final_verdict),
                    "Why": row.final_verdict_explanation,
                }
                for row in shown
            ]
        ),
        width="stretch",
        hide_index=True,
    )
    st.caption(
        f"The {len(shown)} most recent of {len(evaluated)} evaluated case(s); "
        f"{combined_summary.failed_incidents} automation failed and "
        f"{combined_summary.not_evaluated_incidents} not evaluated (not shown). The full table, "
        "with each case's evidence, is on the Combined Results page (sidebar)."
    )


def _worker_status_line() -> None:
    """One compact line so the background worker's state (DISABLED, BLOCKED, RUNNING) is never
    hidden behind a collapsed section; the full detail is under Operations and diagnostics."""
    status = ensure_background_worker_started()
    label, kind = _WORKER_STATE_BADGES[status.state]
    st.markdown(
        "**Background processing**: "
        + theme.badge(label, kind)
        + " -- details under Operations and diagnostics below.",
        unsafe_allow_html=True,
    )


def _pending_alerts_section(paths: WardenPaths) -> None:
    """The explicit "process pending alerts" operator action (WARDEN -- Final Product
    Completion, section 6) -- the only place in this UI that can invoke the real multi-agent
    investigation (``graph.runner.start``, the exact function ``warden triage --alert-id``
    already calls; see ``governance/bulk_triage.py``). Never runs on page load or a refresh: it
    fires only on this button, and only for alerts that have no case file yet, so a retry can
    never duplicate work."""
    st.subheader("Process not-yet-evaluated alerts")
    pending = pending_alert_ids(paths)
    if not pending:
        st.caption("Every alert on record has already been evaluated or is excluded from retry.")
        return

    blocked = _manual_processing_block_reason()
    if blocked is not None:
        st.warning(f"Manual processing is refused: {blocked}")

    cassette_mode = get_settings().warden_cassette_mode
    network_note = (
        "this can reach a live LLM provider for any alert not already cached"
        if cassette_mode in ("live", "record", "replay_or_live")
        else "cassette mode is 'replay': zero network calls, and a cache miss fails that alert "
        "closed rather than guessing"
    )
    st.caption(
        f"{len(pending)} alert(s) have not been evaluated. Processing one calls the real "
        f"multi-agent investigation and writes a real case file for it; current LLM cassette "
        f"mode is `{cassette_mode}` -- {network_note}."
    )
    limit = st.number_input(
        "Alerts to process this run",
        min_value=1,
        max_value=len(pending),
        value=min(5, len(pending)),
        key="pending_alerts_limit",
    )
    confirmed = st.checkbox(
        "I understand this may call the configured LLM provider and will create real case "
        "files for the selected alerts",
        key="pending_alerts_confirm",
    )
    if st.button(
        "Process not-yet-evaluated alerts",
        disabled=not confirmed or blocked is not None,
        key="pending_alerts_button",
    ):
        # Re-checked at click time, not trusted from the render above: a disabled widget is a
        # display hint, this is the enforcement.
        blocked_now = _manual_processing_block_reason() or _manual_runtime_block_reason()
        if blocked_now is not None:
            st.session_state["pending_alerts_last_report"] = [
                {"Alert": "-", "Status": "blocked", "Detail": blocked_now}
            ]
            st.rerun()
        run_config = RunConfig(config_name="ui", cassette_mode=cassette_mode)
        with st.spinner(f"Triaging up to {int(limit)} alert(s)..."):
            report = run_pending_alerts(
                paths, run_config, pending[: int(limit)], triage=runner.start
            )
            try:
                reconcile_final_outcomes(paths)  # the same record the background worker keeps
            except Exception as exc:  # recording is bookkeeping; it never hides the batch result
                st.toast(
                    f"Final-outcome recording failed ({type(exc).__name__}); it is retried on the "
                    "next pass.",
                    icon="⚠️",
                )
        st.session_state["pending_alerts_last_report"] = [
            {"Alert": r.alert_id, "Status": r.status, "Detail": r.detail} for r in report.results
        ]
        # st.toast, not st.success: that renders into this run's delta tree, which st.rerun()
        # immediately discards before the user ever sees it (render_ml_detection_lab's train
        # button and render_queue's own triage button use the same pattern).
        st.toast(
            f"Processed {report.attempted} alert(s); {report.skipped_already_processed} "
            "already had a case file.",
            icon="✅",
        )
        st.rerun()

    last_report = st.session_state.get("pending_alerts_last_report")
    if last_report:
        st.caption("Results from the most recent run on this page:")
        st.dataframe(pd.DataFrame(last_report), width="stretch", hide_index=True)


def _render_overview_dashboard(paths: WardenPaths) -> None:
    """The Overview page's default "Dashboard" section (WARDEN UI simplification): a
    plain-language explainer, the five top-level KPIs, the three detection-method cards and the
    Combined Decision preview. Every chart the page showed before this change (disposition,
    family, evidence-score histogram/scatter, volume, heatmap, AI vs. human, system health) is
    still here, unchanged, just collapsed into one expander below so the primary view stays
    uncluttered without discarding any of it."""
    st.caption(
        "WARDEN watches real security events for an alert. When a rule fires, two further, "
        "independent checks run on that same alert -- a multi-agent AI investigation and an "
        "unsupervised ML risk score (not a probability of attack) -- so no single method's "
        "mistake becomes the final word. "
        "Every number below is read from each method's own already-persisted results; nothing "
        "here is simulated."
    )
    st.subheader("How WARDEN works")
    st.caption(
        "Every alert moves through these stages. A pipeline step executing does not mean its "
        "conclusion was correct -- see the Pipeline Efficiency tab above for real stage counts "
        "and the Evaluation Report tab (Combined Results page) for whether any step's accuracy "
        "is currently measurable."
    )
    st.markdown(theme.pipeline_diagram(), unsafe_allow_html=True)

    rule_summary = rule_detection_view.compute_rule_detection_summary(paths)
    ml_summary = ml_view.compute_ml_detection_summary(paths)
    combined_summary = combined_view.compute_combined_results(paths)

    _overview_kpi_row(rule_summary, ml_summary, combined_summary)
    _overview_method_cards(rule_summary, ml_summary, combined_summary)
    _overview_combined_preview(combined_summary)
    st.caption(
        "Evaluation figures and where each one comes from (labelled dataset, knowledge-base "
        "retrieval benchmark, synthetic demonstration, real events): Combined Results page, "
        "Evaluation Report tab. No detection accuracy is claimed without labelled ground truth."
    )
    _worker_status_line()

    with st.expander("Operations and diagnostics (background worker, backlog, manual processing)"):
        _render_worker_health_section(paths, combined_summary)
        _pending_alerts_section(paths)
        _cross_method_section()

    with st.expander("More charts and system health"):
        stats = compute_overview(paths)
        left, right = st.columns(2)
        with left:
            st.subheader("Alert disposition")
            _disposition_chart(stats)
        with right:
            st.subheader("Alerts by family")
            _family_chart(stats)

        left, right = st.columns(2)
        with left:
            st.subheader("Evidence score distribution")
            _score_histogram(stats)
        with right:
            st.subheader("Evidence score vs. confidence")
            _score_confidence_scatter(stats)

        left, right = st.columns(2)
        with left:
            st.subheader("Alert volume over time")
            _volume_timeseries(stats)
        with right:
            st.subheader("Family x day heatmap")
            _family_day_heatmap(stats)

        left, right = st.columns(2)
        with left:
            _ai_vs_human_section(stats)
        with right:
            _system_health_section(stats)


def render_overview() -> None:
    """The Overview page's whole body (WARDEN UI simplification, superseding WARDEN 2.0 B2/B3):
    the primary "Dashboard" section (``_render_overview_dashboard``) plus four secondary sections
    -- Alert Queue, Case Detail, Audit Ledger, Pipeline Efficiency -- that used to be their own
    top-level sidebar pages. ``st.radio`` here is a genuine secondary-navigation control, not a
    second competing nav system: picking a section runs only that section's own, already-existing
    page body in this run; the other four are simply not called, so none of their real actions
    (triage, replay, etc.) can fire just because this page loaded."""
    paths = get_paths()
    st.title("Overview")
    section = st.radio(
        "Overview section",
        ["Dashboard", "Alert Queue", "Case Detail", "Audit Ledger", "Pipeline Efficiency"],
        horizontal=True,
        key="overview_section",
        label_visibility="collapsed",
    )
    st.divider()
    if section == "Dashboard":
        _render_overview_dashboard(paths)
    elif section == "Alert Queue":
        render_queue()
    elif section == "Case Detail":
        render_case()
    elif section == "Audit Ledger":
        render_ledger()
    else:
        render_pipeline()


# --- Case page (TASKS T8.2) ----------------------------------------------------------------


class EventCitation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    event_id: str | None = None
    path: str | None = None
    span: tuple[int, int] | None = None
    raw_sha256: str | None = None
    snippet: str | None = None


class KBCitation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    ref_id: str
    source: str
    url: str | None = None


class ClaimDetail(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    claim_id: str
    statement: str
    stance: str
    verified: bool
    drop_reasons: list[str] = Field(default_factory=list)
    event_citations: list[EventCitation] = Field(default_factory=list)
    kb_citations: list[KBCitation] = Field(default_factory=list)


class InjectionFindingDetail(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    finding_id: str
    handles: list[str] = Field(default_factory=list)
    detector: str | None = None
    rule_id: str | None = None
    injection_class: str | None = None
    score: float | None = None
    matched_span: tuple[int, int] | None = None
    value: str | None = None


class GateSlot(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    slot: str
    weight: float
    score: float
    reason: str


class RecommendedAction(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    action: str
    target: str | None = None
    rationale_claim_ids: list[str] = Field(default_factory=list)


class GateDetail(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    outcome: str
    evidence_score: float
    policy_version: str | None = None
    slots: list[GateSlot] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    explanation: list[str] = Field(default_factory=list)


class VerdictDetail(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    verdict: str
    severity: str
    confidence: float | None = None
    attack_techniques: list[str] = Field(default_factory=list)
    acknowledged_injections: list[str] = Field(default_factory=list)


class ApprovalDetail(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    action: str
    target: str | None = None
    approver_id: str | None = None
    decision: str
    ts: str


class ExecutedActionDetail(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    action: str
    target: str | None = None
    status: str
    detail: str | None = None


class ErrorDetail(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    node: str
    error_type: str
    message: str


class AlertDetail(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    alert_id: str
    rule_id: str
    rule_title: str
    rule_level: str
    family: str
    host: str
    first_seen: str
    last_seen: str


class CaseDetail(BaseModel):
    """The Case page's whole projection of one case file -- claims, injection findings, the gate's
    slot breakdown and explanation, approvals/execution, errors and node timings. Still not
    everything a case file holds: LLM call metadata is left out, since no page asks for it."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    case_id: str
    alert: AlertDetail | None = None
    verdict: VerdictDetail | None = None
    gate: GateDetail | None = None
    claims: list[ClaimDetail] = Field(default_factory=list)
    injection_findings: list[InjectionFindingDetail] = Field(default_factory=list)
    tainted_handles: list[str] = Field(default_factory=list)
    approvals: list[ApprovalDetail] = Field(default_factory=list)
    executed_actions: list[ExecutedActionDetail] = Field(default_factory=list)
    errors: list[ErrorDetail] = Field(default_factory=list)
    timings: dict[str, float] = Field(default_factory=dict)


def list_case_ids(paths: WardenPaths) -> list[str]:
    """Every case id with a case file, most recently written first."""
    if not paths.cases_dir.exists():
        return []
    files = sorted(paths.cases_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    return [f.stem for f in files]


def load_case_detail(paths: WardenPaths, case_id: str) -> CaseDetail | None:
    """The case's full detail view, or ``None`` if no case file exists yet for it.

    Raises ``ValueError`` if a file exists but cannot be made sense of -- kept distinct from "not
    triaged yet" so the page can say which one it is, rather than silently showing an empty case.
    """
    case_file = paths.cases_dir / f"{case_id}.json"
    if not case_file.exists():
        return None
    try:
        raw = json.loads(case_file.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not {"gate", "verdict", "claims"} <= raw.keys():
            # Every case file the current report node writes has these three keys, even when
            # their value is null/empty (reporter.py's _summary never omits them). Their total
            # absence means an incompatible/older schema, not an empty-but-healthy case -- showing
            # it as empty would read as "nothing concerning found" for a case that was never
            # actually finished being analysed.
            raise ValueError(
                f"case file for {case_id!r} is missing gate/verdict/claims: "
                "not a current-schema case file"
            )
        gate_raw = raw.get("gate")
        sentinel = raw.get("sentinel") or {}
        return CaseDetail(
            case_id=raw.get("case_id", case_id),
            alert=AlertDetail(**raw["alert"]) if raw.get("alert") else None,
            verdict=VerdictDetail(**raw["verdict"]) if raw.get("verdict") else None,
            gate=GateDetail(**gate_raw) if gate_raw else None,
            claims=[ClaimDetail(**c) for c in raw.get("claims", [])],
            injection_findings=[InjectionFindingDetail(**f) for f in sentinel.get("findings", [])],
            tainted_handles=list(sentinel.get("tainted_handles", [])),
            approvals=[ApprovalDetail(**a) for a in raw.get("approvals", [])],
            executed_actions=[ExecutedActionDetail(**r) for r in raw.get("executed_actions", [])],
            errors=[ErrorDetail(**e) for e in raw.get("errors", [])],
            timings=dict(raw.get("timings", {})),
        )
    except (
        OSError,
        json.JSONDecodeError,
        AttributeError,
        KeyError,
        TypeError,
        ValidationError,
    ) as exc:
        raise ValueError(f"case file for {case_id!r} could not be parsed: {exc}") from exc


def _render_claim(claim: ClaimDetail) -> None:
    badge = "verified" if claim.verified else "**dropped, not verified**"
    with st.expander(f"{claim.claim_id} ({claim.stance}) -- {badge}", expanded=not claim.verified):
        st.write(claim.statement)
        for reason in claim.drop_reasons:
            st.caption(f"Reason: {reason}")
        for citation in claim.event_citations:
            st.caption(
                f"Event `{citation.event_id}`, field `{citation.path}`, span {citation.span}"
            )
            if citation.snippet is not None:
                st.code(citation.snippet, language=None)
        for kb in claim.kb_citations:
            label = f"{kb.source}:{kb.ref_id}"
            st.markdown(f"[{label}]({kb.url})" if kb.url else label)


def _render_finding(finding: InjectionFindingDetail) -> None:
    header = f"`{finding.finding_id}` -- {finding.injection_class} (detector {finding.detector})"
    with st.expander(header, expanded=True):
        st.caption(f"Handles: {', '.join(finding.handles)} -- score {finding.score}")
        value = finding.value
        span = finding.matched_span
        if value is None:
            st.caption("No field value recorded for this finding.")
        elif span is None:
            st.code(value, language=None)
        else:
            start, end = span
            before, matched, after = value[:start], value[start:end], value[end:]
            if before:
                st.code(before, language=None)
            st.error("Matched span:")
            st.code(matched, language=None)
            if after:
                st.code(after, language=None)


def _render_slots(slots: list[GateSlot]) -> None:
    if not slots:
        return
    chart = pd.DataFrame(
        {"weight": [s.weight for s in slots], "score": [s.score for s in slots]},
        index=[s.slot for s in slots],
    )
    st.bar_chart(chart)
    st.table(
        pd.DataFrame(
            [
                {"Slot": s.slot, "Weight": s.weight, "Score": s.score, "Reason": s.reason}
                for s in slots
            ]
        ).set_index("Slot")
    )


def _render_timeline(detail: CaseDetail) -> None:
    rows: list[dict[str, str]] = []
    if detail.alert is not None:
        rows.append({"When": detail.alert.first_seen, "Event": "Alert first seen"})
        if detail.alert.last_seen != detail.alert.first_seen:
            rows.append({"When": detail.alert.last_seen, "Event": "Alert last seen"})
    for node, seconds in detail.timings.items():
        rows.append({"When": f"+{seconds:.3f}s", "Event": f"Stage `{node}` ran"})
    for approval in detail.approvals:
        rows.append(
            {
                "When": approval.ts,
                "Event": f"Approval {approval.decision} by {approval.approver_id}",
            }
        )
    for action in detail.executed_actions:
        rows.append({"When": "-", "Event": f"Executed `{action.action}`: {action.status}"})
    if rows:
        st.table(pd.DataFrame(rows))
    else:
        st.caption("No timeline data recorded for this case.")


def render_case(default_case_id: str | None = None) -> None:
    """The Case page's whole body (TASKS T8.2): timeline, injection findings with spans
    highlighted, claims with citation chips, the gate's slot chart and explanation."""
    paths = get_paths()
    st.title("Case")
    case_ids = list_case_ids(paths)
    if not case_ids:
        st.info("No cases have been reported yet.")
        return

    query_case_id = st.query_params.get("case_id")
    preselect = default_case_id or query_case_id
    index = case_ids.index(preselect) if preselect in case_ids else 0
    case_id = st.selectbox("Case", case_ids, index=index)
    st.query_params["case_id"] = case_id

    try:
        detail = load_case_detail(paths, case_id)
    except ValueError as exc:
        st.error(str(exc))
        return
    if detail is None:
        st.info(f"{case_id}: not triaged yet.")
        return

    st.markdown(theme.mono(case_id), unsafe_allow_html=True)
    if detail.alert is not None:
        st.caption(
            f"{detail.alert.rule_title} ({detail.alert.rule_level}) -- "
            f"{detail.alert.family} on {detail.alert.host}"
        )
    if detail.verdict is not None:
        st.subheader(f"Verdict: {detail.verdict.verdict} / {detail.verdict.severity}")
        st.markdown(
            theme.badge(detail.verdict.verdict, theme.verdict_badge_kind(detail.verdict.verdict))
            + " "
            + theme.badge(
                detail.verdict.severity, theme.severity_badge_kind(detail.verdict.severity)
            ),
            unsafe_allow_html=True,
        )
    if detail.gate is not None:
        st.subheader(f"Gate: {detail.gate.outcome} (E_d = {detail.gate.evidence_score:.2f})")
        st.markdown(
            theme.badge(detail.gate.outcome, theme.status_badge_kind(detail.gate.outcome)),
            unsafe_allow_html=True,
        )

    if detail.errors:
        st.error(f"{len(detail.errors)} node error(s) on this case:")
        for error in detail.errors:
            st.code(f"{error.node}: {error.error_type}: {error.message}", language=None)

    st.subheader("Timeline")
    _render_timeline(detail)

    if detail.injection_findings:
        st.subheader(f"Injection findings ({len(detail.injection_findings)})")
        st.caption(f"Tainted handles: {', '.join(detail.tainted_handles) or 'none'}")
        for finding in detail.injection_findings:
            _render_finding(finding)

    if detail.claims:
        st.subheader(f"Claims ({len(detail.claims)})")
        for claim in detail.claims:
            _render_claim(claim)

    if detail.gate is not None:
        st.subheader("Evidence score slots")
        _render_slots(detail.gate.slots)
        st.subheader("Gate explanation")
        for line in detail.gate.explanation:
            st.markdown(f"- {line}")

    if detail.approvals or detail.executed_actions:
        st.subheader("Approvals and execution")
        if detail.approvals:
            st.table(
                pd.DataFrame(
                    [
                        {"Approver": a.approver_id, "Decision": a.decision, "Timestamp": a.ts}
                        for a in detail.approvals
                    ]
                )
            )
        if detail.executed_actions:
            st.table(
                pd.DataFrame(
                    [
                        {
                            "Action": a.action,
                            "Target": a.target,
                            "Status": a.status,
                            "Detail": a.detail,
                        }
                        for a in detail.executed_actions
                    ]
                )
            )

    _render_triage_again(paths, case_id)


def _render_triage_again(paths: WardenPaths, case_id: str) -> None:
    """A controlled, explained, confirmation-gated re-triage for exactly one case (WARDEN
    judge-ready UI pass, Page B). Only reachable here with a case that already has a case file
    (``render_case`` returns earlier otherwise) -- reuses ``triage_next``, the same function the
    Queue page's bulk triage button already calls, rather than a second triage path."""
    st.subheader("Run triage again")
    st.warning(
        f"Running triage for `{case_id}` will: "
        "(1) append new entries to the real, hash-chained audit ledger -- irreversible; "
        f"(2) overwrite the existing case file for `{case_id}`; "
        "(3) likely call the configured LLM provider(s) (see `warden doctor`) unless every "
        "prompt this case needs is already cached in the replay cassette."
    )
    confirm_key = f"confirm_triage_{case_id}"
    confirmed = st.checkbox("I understand and want to proceed", key=confirm_key)
    if st.button("Run triage now", disabled=not confirmed, key=f"run_triage_{case_id}"):
        started = datetime.now(UTC)
        with st.spinner(f"Triaging {case_id}..."):
            [(_alert_id, outcome)] = triage_next([case_id])
        if outcome.startswith("blocked:"):
            # Nothing was attempted, so nothing is recorded: a run-history entry here would be a
            # false record, and the retry cap reads this log (a "success" resets a failure streak).
            st.toast(f"{case_id}: {outcome}", icon="🚫")
            st.rerun()
        record_run(
            RunHistoryStore(paths.run_history_file),
            run_type="triage",
            label=f"Triage {case_id}",
            started_at=started,
            status="failed" if outcome.startswith("error:") else "success",
            detail=outcome,
            case_id=case_id,
        )
        if outcome == "done":
            st.toast(f"{case_id}: triaged", icon="✅")
        elif outcome == "paused":
            st.toast(f"{case_id}: paused for human review", icon="⏸️")
        elif outcome == "already_started":
            st.toast(f"{case_id}: already started elsewhere, skipped", icon="🔔")
        else:
            st.toast(f"{case_id}: {outcome}", icon="⚠️")
        st.rerun()


# --- Approvals page (TASKS T8.3) -----------------------------------------------------------


@dataclass(frozen=True)
class PendingApproval:
    """One case paused at ``human_review``, built from its live checkpointed state -- it has no
    case file yet, so this cannot be read from ``cases_dir`` the way the other two pages' rows are.
    """

    alert: Alert
    verdict: Verdict
    gate: GateDecision
    handles: dict[str, FieldValue]


def list_pending_approvals(paths: WardenPaths) -> list[PendingApproval]:
    """Every case currently awaiting a human decision on its proposed actions.

    A case ends up with checkpointed state but no case file in exactly one way: ``human_review``'s
    ``interrupt()`` paused it. ``needs_human`` always continues straight through to ``report`` in
    the same run, so no other node can leave a case half-finished like this -- "started, not yet
    reported" and "paused at human_review" are the same condition here, not two cases to tell apart.
    """
    store = EventStore(paths.warden_db)
    pending: list[PendingApproval] = []
    for alert in store.load_alerts():
        if (paths.cases_dir / f"{alert.alert_id}.json").exists():
            continue
        state = runner.load(alert.alert_id)
        if state is None or "report_path" in state:
            continue
        gate = state.get("gate")
        verdict = state.get("verdict")
        if gate is None or verdict is None or not gate.actions:
            continue
        pending.append(
            PendingApproval(
                alert=alert, verdict=verdict, gate=gate, handles=dict(state.get("handles", {}))
            )
        )
    return pending


def list_approver_ids(paths: WardenPaths) -> list[str]:
    """Every approver with a committed public key (``config/approvers/*.pub``), sorted."""
    return sorted(load_public_keys(paths.config / "approvers"))


def sign_decision(
    *,
    case_id: str,
    action: str,
    target: str,
    verdict: Verdict,
    approver_id: str,
    decision: Literal["approve", "deny"],
    passphrase: str,
    paths: WardenPaths,
) -> Approval:
    """Build an unsigned ``Approval`` scoped to this exact action/target/verdict, then sign it.

    Raises ``ValueError`` (from ``sign_approval`` itself) if the passphrase is wrong.
    """
    unsigned = Approval(
        case_id=case_id,
        action=action,
        target=target,
        verdict_sha256=verdict_sha256(verdict),
        approver_id=approver_id,
        decision=decision,
        ts=datetime.now(UTC),
        nonce=secrets.token_hex(16),
        signature_b64="",
    )
    return sign_approval(unsigned, key_dir=paths.approver_key_dir, passphrase=passphrase)


def render_approvals() -> None:
    """The Approvals page's whole body (TASKS T8.3): pending actions for one case, a decision per
    action, the approver's key + passphrase, then resume the graph and show the resulting state."""
    paths = get_paths()
    st.title("Approvals")
    pending = list_pending_approvals(paths)
    if not pending:
        st.info("No cases are currently awaiting approval.")
        return

    by_id = {p.alert.alert_id: p for p in pending}
    case_id = st.selectbox(
        "Case",
        list(by_id),
        format_func=lambda cid: f"{cid} -- {by_id[cid].alert.family} on {by_id[cid].alert.host}",
    )
    case = by_id[case_id]

    st.caption(
        f"{case.alert.rule_title} ({case.alert.rule_level}) -- "
        f"{case.alert.family} on {case.alert.host}"
    )
    st.subheader(f"Verdict: {case.verdict.verdict} / {case.verdict.severity}")
    st.markdown(
        theme.badge(case.verdict.verdict, theme.verdict_badge_kind(case.verdict.verdict))
        + " "
        + theme.badge(case.verdict.severity, theme.severity_badge_kind(case.verdict.severity)),
        unsafe_allow_html=True,
    )
    st.subheader(f"Gate: {case.gate.outcome} (E_d = {case.gate.evidence_score:.2f})")
    st.markdown(
        theme.badge(case.gate.outcome, theme.status_badge_kind(case.gate.outcome)),
        unsafe_allow_html=True,
    )
    for line in case.gate.explanation:
        st.markdown(f"- {line}")

    approver_ids = list_approver_ids(paths)
    if not approver_ids:
        st.warning(
            "No approver keys found in config/approvers/. "
            "Run `warden keys new --approver <name>` first."
        )
        return

    st.subheader(f"Proposed actions ({len(case.gate.actions)})")
    targets = [resolved_target(action, {"handles": case.handles}) for action in case.gate.actions]
    with st.form(key=f"approval_form_{case_id}"):
        decisions: list[str] = []
        for action, target in zip(case.gate.actions, targets, strict=True):
            st.write(
                f"**{action.action}** on `{target}` "
                f"(claims: {', '.join(action.rationale_claim_ids) or 'none'})"
            )
            decisions.append(
                st.radio(
                    f"Decision for {action.action} on {target}",
                    ["approve", "deny"],
                    key=f"decision_{case_id}_{action.action}_{target}",
                    horizontal=True,
                )
            )
        approver_id = st.selectbox("Approver", approver_ids, key=f"approver_{case_id}")
        passphrase = st.text_input("Passphrase", type="password", key=f"passphrase_{case_id}")
        submitted = st.form_submit_button("Sign and resume")

    if not submitted:
        return
    if not passphrase:
        st.error("Enter the approver's passphrase.")
        return

    try:
        approvals = [
            sign_decision(
                case_id=case_id,
                action=action.action,
                target=target,
                verdict=case.verdict,
                approver_id=approver_id,
                decision=decision,  # type: ignore[arg-type]
                passphrase=passphrase,
                paths=paths,
            )
            for action, target, decision in zip(case.gate.actions, targets, decisions, strict=True)
        ]
    except (ValueError, OSError) as exc:
        # ValueError: a wrong passphrase (sign_approval reports it that way). OSError (notably
        # FileNotFoundError): approver_id has a committed .pub (list_approver_ids) but no matching
        # .key under WARDEN_APPROVER_KEY_DIR on this machine -- a realistic ops state, not a bug
        # in the signed data, so it must show an error here rather than a raw traceback.
        st.error(f"Could not sign: {exc}")
        return

    with st.spinner("Resuming..."):
        try:
            state = runner.resume(case_id, approvals)
        except Exception as exc:
            # The resume boundary: a broker/tool/ledger failure here (ARCHITECTURE §14's
            # fail-closed matrix) must never crash this page with a raw traceback. The signed
            # approval itself is not lost -- the operator can retry once the underlying problem
            # is fixed, since human_review's interrupt is still there until a resume succeeds.
            st.error(f"Resume failed: {exc}")
            return

    for result in state.get("executed_actions", []):
        line = f"{result.action} on {result.target}: {result.status} -- {result.detail}"
        st.success(line) if result.status == "executed" else st.warning(line)
    for error in state.get("errors", []):
        st.error(f"{error.node}: {error.error_type}: {error.message}")
    if "report_path" in state:
        st.success("Case closed and reported.")
    st.rerun()


# --- Replay page (TASKS T8.4) ----------------------------------------------------------------


def _replay_table(report: ReplayReport) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "Step": step.index,
                "Node": step.node,
                "Match": "✓" if step.match else "✗",
                "Recorded output": step.recorded_output_sha256,
                "Replayed output": step.replayed_output_sha256 or "(not reached)",
            }
            for step in report.steps
        ]
    )


def render_replay_report(report: ReplayReport) -> None:
    """Render one already-computed :class:`ReplayReport` -- shared by the Replay page and the
    Judge Demo section of the Human Review page, so both show a replay result identically."""
    if report.error is not None:
        st.error(report.error)
    st.subheader("All steps match" if report.ok else "Mismatch detected")
    st.table(_replay_table(report))


def render_replay() -> None:
    """The Replay page's whole body (TASKS T8.4, ARCHITECTURE §11.3): pick a case, re-run it in
    cassette ``replay`` mode, and show a step table comparing each node's output hash to the
    ledger. The report is cached in ``session_state`` per case so switching cases (or re-running
    Streamlit's script on any other interaction) does not silently throw away the last result."""
    paths = get_paths()
    st.title("Replay")
    case_ids = list_case_ids(paths)
    if not case_ids:
        st.info("No cases have been reported yet.")
        return

    query_case_id = st.query_params.get("case_id")
    index = case_ids.index(query_case_id) if query_case_id in case_ids else 0
    case_id = st.selectbox("Case", case_ids, index=index)

    state_key = f"replay_report_{case_id}"
    if st.button("Replay"):
        with st.spinner("Replaying..."):
            st.session_state[state_key] = replay_case(case_id)

    report = st.session_state.get(state_key)
    if report is None:
        return
    render_replay_report(report)


# --- Ledger page (TASKS T8.4) ----------------------------------------------------------------


def render_ledger() -> None:
    """The Audit Ledger & Evidence Trail page's whole body (TASKS T8.4, WARDEN judge-ready UI
    pass Page H): verify the hash chain and show the entry count, head hash and anchor status --
    exactly what ``warden ledger verify`` reports on the CLI -- then an inspectable, filterable
    timeline joining the ledger with the operational run history and human reviews, so a judge can
    trace any displayed result back to its real source record."""
    paths = get_paths()
    st.title("Audit Ledger & Evidence Trail")
    ledger = AuditLedger(paths.ledger_file)
    result = ledger.verify(anchors_file=paths.reports / "ledger_anchors.txt")
    if result.ok:
        st.success(f"Ledger OK: {result.count} entries")
    else:
        st.error(f"Ledger BROKEN: {result.error}")
    st.metric("Entries", result.count)
    st.caption("Head hash")
    st.code(result.head_hash, language=None)

    st.subheader("Evidence timeline")
    st.caption(
        "Every ledger entry (hash-chained, from the triage pipeline itself), operational run "
        "(triage/ingest/detect/verification runs, a separate append-only log) and human review "
        "recorded so far, most recent first. Filter by case to trace one case's full history."
    )
    entries = ledger.read_all()
    runs = RunHistoryStore(paths.run_history_file).list_all()
    reviews = HumanReviewStore(paths.human_review_file).list_all()
    case_ids = sorted(
        {e.case_id for e in entries}
        | {r.case_id for r in runs if r.case_id}
        | {r.case_id for r in reviews}
    )
    case_filter = st.selectbox("Filter by case (optional)", ["(all)", *case_ids])

    rows: list[dict[str, str]] = []
    for entry in entries:
        if case_filter != "(all)" and entry.case_id != case_filter:
            continue
        rows.append(
            {
                "When": entry.ts,
                "Source": "ledger",
                "Case": entry.case_id,
                "What": f"{entry.node} ({entry.kind})",
            }
        )
    for run in runs:
        if case_filter != "(all)" and run.case_id != case_filter:
            continue
        rows.append(
            {
                "When": run.finished_at,
                "Source": "run_history",
                "Case": run.case_id or "-",
                "What": f"{run.label}: {run.status}",
            }
        )
    for review in reviews:
        if case_filter != "(all)" and review.case_id != case_filter:
            continue
        rows.append(
            {
                "When": review.created_at,
                "Source": "human_review",
                "Case": review.case_id,
                "What": f"{review.reviewer_id}: {review.human_decision}"
                + (" (disagreement)" if review.disagreement else ""),
            }
        )
    if not rows:
        st.info("No evidence recorded yet.")
        return
    rows.sort(key=lambda r: r["When"], reverse=True)
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def list_eval_reports(paths: WardenPaths) -> list[Path]:
    """Every ``reports/eval_<ts>/`` directory with a ``report.json``, most recent first --
    directory names are ``eval_<strftime(...)>``, which sorts lexicographically in chronological
    order."""
    if not paths.reports.is_dir():
        return []
    candidates = [
        child
        for child in paths.reports.iterdir()
        if child.is_dir() and child.name.startswith("eval_") and (child / "report.json").is_file()
    ]
    return sorted(candidates, key=lambda p: p.name, reverse=True)


def load_eval_report(report_dir: Path) -> EvalReport:
    return EvalReport.model_validate_json((report_dir / "report.json").read_text(encoding="utf-8"))


def render_metrics() -> None:
    """The Metrics page's whole body (TASKS T9.6, FR-UI-06): read back a ``warden eval report``
    run's JSON sidecar -- never recompute anything here (ARCHITECTURE §12: the UI calls into
    already-built reporting code, it does not reimplement it)."""
    paths = get_paths()
    st.title("Metrics")
    report_dirs = list_eval_reports(paths)
    if not report_dirs:
        st.info("No evaluation report yet. Run `warden eval run`, then `warden eval report`.")
        return

    labels = [p.name for p in report_dirs]
    choice = st.selectbox("Report", labels)
    report = load_eval_report(report_dirs[labels.index(choice)])
    st.caption(f"Generated: {report.metadata.generated_at}")

    st.subheader("Main results")
    st.dataframe(pd.DataFrame(report_main_results_rows(report.configs)))

    st.subheader("Ablation deltas")
    if report.ablations:
        st.dataframe(pd.DataFrame(report_ablation_rows(report.ablations)))
    else:
        st.caption("No ablation baseline present in this report.")

    st.subheader("Calibration (confidence)")
    for config in report.configs:
        bins = config.calibration_confidence.bins
        if not any(b.count for b in bins):
            continue
        st.caption(config.config_name)
        chart = pd.DataFrame(
            {
                "bin": [f"{b.lower:.1f}-{b.upper:.1f}" for b in bins],
                "avg_confidence": [b.avg_confidence for b in bins],
                "empirical_accuracy": [b.empirical_accuracy for b in bins],
            }
        ).set_index("bin")
        st.bar_chart(chart)

    st.subheader("Run metadata")
    st.json(report.metadata.model_dump())
    st.caption(
        "Known gaps: injection-by-class, EGAR and grounding are not in this report -- "
        "see eval/report.py's module docstring for exactly why."
    )


# --- Experiments and Results page (WARDEN judge-ready UI pass, Page C) ----------------------


class HarnessRunSummary(BaseModel):
    """One ``reports/runs/<ts>/`` directory's identity and row counts -- a real `warden eval run`
    invocation only, never a fabricated historical run."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_dir: str
    config_name: str
    split: str
    limit: int
    cassette_mode: str
    rows: int
    errored_rows: int


def list_harness_runs(paths: WardenPaths) -> list[HarnessRunSummary]:
    """Every readable evaluation-harness run directory, most recent first."""
    if not paths.runs_dir.is_dir():
        return []
    summaries: list[HarnessRunSummary] = []
    for meta_path in sorted(paths.runs_dir.glob(f"*/{META_FILENAME}"), reverse=True):
        try:
            meta = RunMeta.model_validate_json(meta_path.read_text(encoding="utf-8"))
            rows = read_result_rows(meta_path.parent / RESULTS_FILENAME)
        except (OSError, ValidationError, ValueError):
            continue
        summaries.append(
            HarnessRunSummary(
                run_dir=meta_path.parent.name,
                config_name=meta.config_name,
                split=meta.split,
                limit=meta.limit,
                cassette_mode=meta.cassette_mode,
                rows=len(rows),
                errored_rows=sum(1 for row in rows if row.errors),
            )
        )
    return summaries


def render_experiments() -> None:
    """Experiments and Results page: every evaluation-harness run (`warden eval run`) and every
    operational action triggered from this console, read back from disk -- never recomputed,
    never invented (ARCHITECTURE §12, §13)."""
    paths = get_paths()
    st.title("Experiments and Results")
    st.caption(
        "Real executions only. Historical artifacts recovered from disk are shown exactly as "
        "found -- nothing here is a reconstructed or invented run."
    )

    st.subheader("Evaluation harness runs")
    harness_runs = list_harness_runs(paths)
    if not harness_runs:
        st.info(
            "No evaluation harness run has happened yet: `data/bench/manifest.json` has not "
            "been frozen and `reports/runs/` does not exist. This is the real current state of "
            "this project, not a missing UI feature -- see the Evaluation page to preview label "
            "coverage, or run `warden eval build-bench --manual-labels <csv> --freeze` then "
            "`warden eval run --config <name> --split dev --limit <n>` from the CLI once ready."
        )
    else:
        st.dataframe(
            pd.DataFrame([run.model_dump() for run in harness_runs]),
            width="stretch",
            hide_index=True,
        )
        by_split: dict[str, set[str]] = {}
        for run in harness_runs:
            by_split.setdefault(run.split, set()).add(run.config_name)
        comparable = {split: sorted(cfgs) for split, cfgs in by_split.items() if len(cfgs) >= 2}
        if comparable:
            st.subheader("Compare two runs")
            split = st.selectbox("Split", sorted(comparable), key="exp_split")
            configs = comparable[split]
            left, right = st.columns(2)
            baseline = left.selectbox("Baseline config", configs, key=f"exp_baseline_{split}")
            other_options = [c for c in configs if c != baseline]
            other = right.selectbox(
                "Other config", other_options, key=f"exp_other_{split}_{baseline}"
            )
            if st.button("Compare"):
                try:
                    baseline_rows = load_config_rows(paths, config_name=baseline, split=split)
                    other_rows = load_config_rows(paths, config_name=other, split=split)
                except ReportError as exc:
                    st.error(str(exc))
                else:
                    comparison = report_compare_configs(
                        baseline_rows,
                        other_rows,
                        baseline_name=baseline,
                        other_name=other,
                        seed=0,
                    )
                    st.dataframe(pd.DataFrame([comparison.model_dump()]))

    st.subheader("Operational run history")
    st.caption(
        "Triage / data ingest / detection / verification-center runs triggered from this console."
    )
    history = RunHistoryStore(paths.run_history_file).list_all()
    if not history:
        st.info("No operational action has been run from this console yet.")
        return
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Finished": run.finished_at[:19].replace("T", " "),
                    "Type": run.run_type,
                    "Label": run.label,
                    "Status": run.status,
                    "Duration (s)": round(run.duration_s, 2),
                    "Case": run.case_id or "-",
                    "Detail": run.detail,
                }
                for run in history
            ]
        ),
        width="stretch",
        hide_index=True,
    )


# --- Verification Center page (WARDEN judge-ready UI pass, Page D) --------------------------


def _render_check_results(
    results: list[tuple[verification_center.CheckSpec, verification_center.CheckOutcome]],
) -> None:
    for spec, outcome in results:
        badge_kind = "ok" if outcome.status == "success" else "bad"
        st.markdown(
            f"{theme.badge(outcome.status, badge_kind)} **{spec.label}** -- {outcome.detail}",
            unsafe_allow_html=True,
        )
        if outcome.output_tail:
            with st.expander(f"Output: {spec.label}"):
                st.code(outcome.output_tail, language=None)


def render_verification() -> None:
    """Verification Center page: run a fixed, allow-listed set of checks on demand -- never an
    arbitrary shell command (``ui/verification_center.py``). Every run is recorded to the
    operational run history so it stays inspectable later (Experiments page, Evidence trail)."""
    paths = get_paths()
    st.title("Verification Center")
    st.caption(
        "Every check here is a real, already-existing project command or test file -- no "
        "arbitrary shell command is ever built from this page. Checks run one at a time, never "
        "concurrently, so two checks' subprocesses never touch the event store or ledger at once."
    )
    history = RunHistoryStore(paths.run_history_file)

    st.subheader("Run all safe offline checks")
    st.caption(
        "Environment/key checks + audit ledger integrity -- fast, local, no subprocess, no network."
    )
    if st.button("Run all safe offline checks"):
        with st.spinner("Running..."):
            results = verification_center.run_checks(
                paths, list(verification_center.SAFE_OFFLINE_CHECK_IDS), history=history
            )
        _render_check_results(results)

    st.subheader("Run selected checks")
    offline_checks = [c for c in verification_center.CHECKS if not c.is_live]
    by_category: dict[str, list[verification_center.CheckSpec]] = {}
    for check in offline_checks:
        by_category.setdefault(check.category, []).append(check)
    for category, checks in sorted(by_category.items()):
        with st.expander(category, expanded=False):
            for check in checks:
                st.caption(f"**{check.label}** -- {check.description}")
    chosen = st.multiselect(
        "Checks to run",
        [c.check_id for c in offline_checks],
        format_func=lambda cid: verification_center.CHECKS_BY_ID[cid].label,
    )
    if st.button("Run selected", disabled=not chosen):
        with st.spinner(f"Running {len(chosen)} check(s)..."):
            results = verification_center.run_checks(paths, chosen, history=history)
        _render_check_results(results)

    st.subheader("Provider live reachability (external, not offline)")
    live_check = verification_center.CHECKS_BY_ID["provider_live"]
    st.warning(
        f"{live_check.description} This contacts Gemini/Groq/OpenRouter directly over the "
        "network using your configured keys. No generation call, no token cost -- but it is a "
        "real external request, disclosed here before you run it."
    )
    live_confirmed = st.checkbox(
        "I understand this contacts external providers and want to proceed", key="vc_live_confirm"
    )
    if st.button("Run provider live check", disabled=not live_confirmed):
        with st.spinner("Contacting providers..."):
            results = verification_center.run_checks(paths, ["provider_live"], history=history)
        _render_check_results(results)

    st.subheader("Past verification runs")
    verification_types = (
        "doctor_offline",
        "doctor_live",
        "ledger_verify",
        "test_suite",
        "lint",
        "typecheck",
        "bench_preview",
    )
    past = [r for r in history.list_all() if r.run_type in verification_types]
    if not past:
        st.info("No verification check has been run from this console yet.")
    else:
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Finished": r.finished_at[:19].replace("T", " "),
                        "Check": r.label,
                        "Status": r.status,
                        "Duration (s)": round(r.duration_s, 2),
                        "Detail": r.detail,
                    }
                    for r in past
                ]
            ),
            width="stretch",
            hide_index=True,
        )


# --- Pipeline / Detection Loss & Efficiency page (WARDEN judge-ready UI pass, Page F) --------


def render_pipeline() -> None:
    """Detection Loss & Pipeline Efficiency page: where the system loses records, detections or
    time, and how fast it runs where that is actually measurable (ARCHITECTURE §12). Every count
    comes from ``ui/pipeline_metrics.compute_pipeline_funnel`` -- real or explicitly unmeasured,
    never estimated."""
    paths = get_paths()
    st.title("Detection Loss & Pipeline Efficiency")
    st.caption(
        "Counts and losses between pipeline stages, plus real latency/cost where the ledger "
        "actually recorded it. A stage with no number is not zero -- it is not yet instrumented; "
        "the note next to it says what would be needed."
    )
    stats = pipeline_metrics.compute_pipeline_funnel(paths)

    st.subheader("Pipeline funnel")
    measured = [s for s in stats.stages if s.count is not None]
    if measured:
        theme.render_chart(
            theme.bar_spec(
                [{"stage": s.name, "count": s.count} for s in measured],
                category="stage",
                value="count",
                title="",
                category_title="Stage",
                value_title="Count",
            )
        )
    for stage in stats.stages:
        count_text = stage.count if stage.count is not None else "not measured"
        st.markdown(f"- **{stage.name}**: {count_text} -- {stage.note}")

    st.subheader("Per-case latency (real, from the audit ledger)")
    st.caption(
        "Wall-clock seconds between a case's first and last ledger node entry. Only cases with "
        "at least two node entries are counted; n is shown, never hidden."
    )
    if stats.latency.n == 0:
        st.info("No case has enough ledger entries yet to measure latency.")
    else:
        cols = st.columns(2)
        cols[0].metric("p50 latency (s)", f"{stats.latency.p50:.3f}")
        cols[1].metric("p95 latency (s)", f"{stats.latency.p95:.3f}")
        st.caption(f"n = {stats.latency.n}")
        st.dataframe(
            pd.DataFrame(stats.case_latencies_s, columns=["Case", "Latency (s)"]),
            width="stretch",
            hide_index=True,
        )

    st.subheader("Per-case LLM cost (real, from the audit ledger)")
    if stats.cost.n == 0:
        st.info("No case has a recorded LLM call yet.")
    else:
        cols = st.columns(2)
        cols[0].metric("Mean calls per case", f"{stats.cost.mean_calls:.2f}")
        cols[1].metric("Mean tokens per case", f"{stats.cost.mean_tokens:.1f}")
        st.caption(
            f"n = {stats.cost.n}. Token counts are the combined total the router records; the "
            "ledger does not split input vs. output tokens, and no split is invented here. No "
            "API-billing figure is shown: this project uses free-tier providers with no "
            "reliable per-call cost/usage endpoint wired up, so a dollar figure would be a "
            "guess, not a measurement."
        )


# --- Rule Detection page (WARDEN -- Complete the Three Core Detection Methods, Page A) --------


def _alert_coverage(
    paths: WardenPaths, summary: multi_agent_view.MultiAgentSummary
) -> tuple[int, int, int]:
    """``(alerts on record, alerts evaluated, alerts not evaluated)``, keyed on alert ids with the
    same rule as ``IncidentRow.evaluation_state`` (no case file, or one recorded as not run, is
    not evaluated; an errored one is neither), so this number and the Combined Results page's
    cannot disagree."""
    alert_ids = {
        alert.alert_id for alert in rule_detection_view.compute_rule_detection_summary(paths).alerts
    }
    outcome_by_case = {case.case_id: case.record.outcome for case in summary.cases}
    outcomes = [outcome_by_case.get(alert_id, "not_run") for alert_id in alert_ids]
    evaluated = sum(1 for outcome in outcomes if outcome not in ("not_run", "error"))
    not_evaluated = sum(1 for outcome in outcomes if outcome == "not_run")
    return len(alert_ids), evaluated, not_evaluated


def _render_method_validation(paths: WardenPaths, method: str) -> None:
    """The validation block every detection-method page ends with. Detection accuracy needs a
    frozen, human-labelled manifest; without one this says so and shows no percentage, and with
    one it states the source and points at where the per-method scores are computed."""
    st.subheader("Validation metrics")
    manifest = combined_view.load_frozen_bench_manifest(paths)
    if manifest is None:
        st.info(
            "Source: labelled evaluation dataset -- not available. No frozen WARDEN-Bench "
            f"manifest exists, so no precision, recall, F1 or accuracy is computed for {method} "
            "and none is implied. The figures on this page are recorded activity on real "
            "security events, not accuracy. Every available result and its source is listed "
            "under Combined Results, Evaluation Report."
        )
    else:
        st.info(
            f"Source: labelled evaluation dataset (frozen WARDEN-Bench manifest, "
            f"{len(manifest.items)} labelled alert(s)). Precision, recall and F1 for {method} "
            "against those labels are on the Combined Results page, under Detection accuracy."
        )


def render_rule_detection() -> None:
    """Rule Detection page: real counts by rule, attack category, severity and time from the most
    recently recorded ``warden detect`` pass -- never recomputed on page load, never a guess.
    Every finding here traces back to its own alert and the exact event ids it matched."""
    paths = get_paths()
    st.title("Rule Detection")
    st.caption(
        "Sigma rules and custom threshold detectors over the real event store. Every count below "
        "comes from the most recently recorded `warden detect` run -- run it again from a "
        "terminal to refresh this page. A rule that failed to run is reported as failed, never "
        "folded into a zero-hit count."
    )
    summary = rule_detection_view.compute_rule_detection_summary(paths)

    if summary.latest_run is None:
        st.info(
            "No `warden detect` run has been recorded yet. Run `uv run warden detect` to "
            "populate this page."
        )
        return

    cols = st.columns(4)
    cols[0].metric("Unique incidents (alerts)", summary.unique_incidents)
    cols[1].metric("Rule matches, latest run", summary.rule_matches)
    cols[2].metric("Rules firing, latest run", len(summary.hits_by_rule))
    cols[3].metric("Rule execution failures", summary.failing_rules_count)
    st.caption(
        f"{summary.run_count} detection run(s) on record; latest finished "
        f"{summary.latest_run.finished_at}."
    )

    if summary.failing_rules_count:
        with st.expander(f"{summary.failing_rules_count} rule(s) failed to run", expanded=True):
            st.dataframe(
                pd.DataFrame(summary.failing_rules, columns=["Rule ID", "Title", "Error"]),
                width="stretch",
                hide_index=True,
            )

    st.subheader("Attacks by rule and category")
    chart_cols = st.columns(2)
    with chart_cols[0]:
        if summary.hits_by_rule:
            theme.render_chart(
                theme.bar_spec(
                    [{"rule": title, "hits": hits} for title, hits in summary.hits_by_rule],
                    category="rule",
                    value="hits",
                    title="Hits by rule",
                    category_title="Rule",
                    value_title="Hits",
                )
            )
        else:
            st.info("No rule fired in the latest run.")
    with chart_cols[1]:
        if summary.hits_by_category:
            theme.render_chart(
                theme.bar_spec(
                    [{"category": c, "hits": h} for c, h in summary.hits_by_category],
                    category="category",
                    value="hits",
                    title="Hits by attack category",
                    category_title="Category",
                    value_title="Hits",
                )
            )
        else:
            st.info("No category to show yet.")

    if summary.hits_by_severity:
        st.markdown(
            "**Hits by severity:** "
            + ", ".join(
                f"{theme.badge(level, theme.severity_badge_kind(level))} {hits}"
                for level, hits in summary.hits_by_severity
            ),
            unsafe_allow_html=True,
        )

    if summary.alerts_by_day:
        st.subheader("Alerts over time")
        theme.render_chart(
            theme.timeseries_spec(
                [{"day": day, "count": count} for day, count in summary.alerts_by_day],
                x="day",
                y="count",
                x_title="Day",
                y_title="Alerts",
            )
        )

    st.subheader("Matched conditions and source evidence")
    st.caption(
        "Every alert currently on record, most recent first. Expand one to see its rule, "
        "severity, host, and the exact event ids it matched."
    )
    shown = summary.alerts[:50]
    for alert in shown:
        with st.expander(f"{alert.rule_title} -- {alert.host} -- {alert.first_seen.isoformat()}"):
            st.markdown(
                f"Rule `{alert.rule_id}` "
                + theme.badge(
                    alert.rule_level or "unknown", theme.severity_badge_kind(alert.rule_level)
                )
                + f" -- category `{alert.family or 'uncategorized'}`",
                unsafe_allow_html=True,
            )
            st.markdown(f"Tags: {', '.join(alert.rule_tags) or 'none'}")
            st.markdown(f"Trigger events ({len(alert.trigger_event_ids)}):")
            st.code("\n".join(alert.trigger_event_ids) or "none", language=None)
            st.markdown(f"Context events ({len(alert.context_event_ids)}):")
            st.code("\n".join(alert.context_event_ids) or "none", language=None)
    if len(summary.alerts) > len(shown):
        st.caption(f"Showing the {len(shown)} most recent of {len(summary.alerts)} alerts.")

    _render_method_validation(paths, "rule-based detection")


# --- Multi-Agent Investigation page (WARDEN -- Complete the Three Core Detection Methods, B) --


def render_multi_agent_investigation() -> None:
    """Multi-Agent Investigation page: real per-case outcomes, per-agent execution status and
    tool-call tallies from every case's own persisted investigation record, or -- for a case
    triaged before that record existed -- the same thing rebuilt from its real ledger history.
    Nothing here is recomputed by re-running triage."""
    paths = get_paths()
    st.title("Multi-Agent Investigation")
    st.caption(
        "Every case the pipeline has reported on, with its own real per-agent execution status, "
        "tool-call results and evidence -- read from each case's own file and the real audit "
        "ledger, never recomputed by re-triaging it."
    )
    summary = multi_agent_view.compute_multi_agent_summary(paths)
    _, _, not_evaluated = _alert_coverage(paths, summary)

    if not summary.cases:
        st.info(
            "No case has been reported on yet. Triage an alert to populate this page."
            + (
                f" {not_evaluated} alert(s) on record are Not evaluated and are not counted as "
                "results."
                if not_evaluated
                else ""
            )
        )
        if summary.unreadable_case_files:
            st.warning(f"{summary.unreadable_case_files} case file(s) could not be parsed.")
        return

    outcome_by = dict(summary.outcome_counts)
    attempted = len(summary.cases) - outcome_by.get("not_run", 0)
    completed = outcome_by.get("detected", 0) + outcome_by.get("not_detected", 0)
    cols = st.columns(5)
    cols[0].metric("Investigations attempted", attempted)
    cols[1].metric("Completed", completed)
    cols[2].metric("Automation failed", outcome_by.get("error", 0))
    cols[3].metric("Human verification required", outcome_by.get("human_verification_required", 0))
    cols[4].metric("Alerts not evaluated", not_evaluated)
    if summary.unreadable_case_files:
        st.caption(
            f"{summary.unreadable_case_files} case file(s) could not be parsed and are "
            "excluded from the counts above."
        )
    recorded_outcomes = [(o, n) for o, n in summary.outcome_counts if o != "not_run"]
    if recorded_outcomes:
        st.markdown(
            "**Outcomes:** "
            + ", ".join(
                f"{theme.badge(theme.outcome_label(o), theme.outcome_badge_kind(o))} {n}"
                for o, n in recorded_outcomes
            ),
            unsafe_allow_html=True,
        )
    st.caption(
        "'Alerts not evaluated' counts alerts the pipeline has not investigated; they have no "
        "finding and are never counted as benign or as a result."
    )

    st.subheader("Findings by severity and technique")
    chart_cols = st.columns(2)
    with chart_cols[0]:
        if summary.severity_counts:
            theme.render_chart(
                theme.donut_spec(
                    [{"severity": s, "count": c} for s, c in summary.severity_counts],
                    category="severity",
                    value="count",
                    colors=theme.SEVERITY_COLORS,
                )
            )
        else:
            st.info("No severity recorded yet.")
    with chart_cols[1]:
        if summary.technique_counts:
            theme.render_chart(
                theme.bar_spec(
                    [{"technique": t, "count": c} for t, c in summary.technique_counts],
                    category="technique",
                    value="count",
                    title="Attack techniques found",
                    category_title="Technique",
                    value_title="Count",
                )
            )
        else:
            st.info("No attack technique recorded yet.")

    st.subheader("Agent execution timeline (mean duration per node, across all cases)")
    if summary.agent_duration_means:
        theme.render_chart(
            theme.bar_spec(
                [{"agent": node, "seconds": s} for node, s in summary.agent_duration_means],
                category="agent",
                value="seconds",
                title="",
                category_title="Agent",
                value_title="Mean seconds",
            )
        )
    else:
        st.info("No agent duration recorded yet.")

    st.subheader("Tool calls (across every case)")
    tcols = st.columns(2)
    tcols[0].metric("Successful", summary.tool_call_totals.ok)
    tcols[1].metric("Refused", summary.tool_call_totals.refused)

    st.subheader("Per-case investigation detail")
    st.caption(
        "Expand a case to see its own per-agent status, tool calls, evidence count and final "
        "assessment."
    )
    shown = summary.cases[:50]
    for case in shown:
        record = case.record
        with st.expander(f"{case.case_id} -- {theme.outcome_label(record.outcome)}"):
            st.markdown(
                theme.badge(
                    theme.outcome_label(record.outcome), theme.outcome_badge_kind(record.outcome)
                ),
                unsafe_allow_html=True,
            )
            st.markdown(f"**Final assessment:** {record.final_assessment}")
            if record.error:
                st.error(record.error)
            if case.severity:
                st.markdown(
                    "Severity: "
                    + theme.badge(case.severity, theme.severity_badge_kind(case.severity)),
                    unsafe_allow_html=True,
                )
            if case.attack_techniques:
                st.markdown(f"Attack techniques: {', '.join(case.attack_techniques)}")
            if case.gate_outcome:
                st.markdown(f"Workflow status: {theme.workflow_label(case.gate_outcome)}")
            st.markdown(f"Evidence items: {record.evidence_count}")
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "Agent": agent.node,
                            "Status": agent.status,
                            "Duration (s)": (
                                f"{agent.duration_s:.3f}" if agent.duration_s is not None else "-"
                            ),
                            "Tool calls OK": agent.tool_calls.ok,
                            "Tool calls refused": agent.tool_calls.refused,
                            "LLM calls": agent.llm_calls,
                        }
                        for agent in record.agents
                    ]
                ),
                width="stretch",
                hide_index=True,
            )
    if len(summary.cases) > len(shown):
        st.caption(f"Showing the {len(shown)} most recent of {len(summary.cases)} cases.")

    _render_method_validation(paths, "the multi-agent investigation")


# --- ML Detection Lab page (WARDEN -- Complete the Three Core Detection Methods, C) -------------


def render_ml_detection_lab() -> None:
    """ML Detection Lab page: the real, persisted IsolationForest's own training record, plus
    live scoring of the real alert store against it -- never a re-trained model, never a
    fabricated accuracy number."""
    paths = get_paths()
    st.title("ML Detection Lab")
    st.caption(
        "An unsupervised IsolationForest over the real event store. This page reports the "
        "model's own internals and a descriptive comparison against rule-based alerts -- it "
        "never computes an accuracy, precision or recall number from unlabelled data."
    )
    summary = ml_view.compute_ml_detection_summary(paths)

    if summary.latest_run is None:
        st.info(
            "No ML model has been trained yet. Training fits an unsupervised IsolationForest on "
            "every event currently in the real event store and persists it -- it never touches "
            "a case file, the audit ledger, or any LLM provider, and it only runs when you click "
            "the button below."
        )
        confirmed = st.checkbox(
            "I understand this reads every event in the store and writes a new model file",
            key="ml_train_confirm",
        )
        if st.button("Train model now", disabled=not confirmed, key="ml_train_button"):
            started = datetime.now(UTC)
            history = RunHistoryStore(paths.run_history_file)
            try:
                record = run_training(paths, contamination=DEFAULT_CONTAMINATION)
            except TrainError as exc:
                st.error(f"Could not train: {exc}")
                record_run(
                    history,
                    run_type="other",
                    label="Train ML model",
                    started_at=started,
                    status="failed",
                    detail=str(exc)[:500],
                )
            else:
                record_run(
                    history,
                    run_type="other",
                    label="Train ML model",
                    started_at=started,
                    status="success",
                    detail=f"{record.n_training_events} events, model {record.run_id}",
                )
                # st.toast, not st.success: that renders into this run's delta tree, which
                # st.rerun() immediately discards before the user ever sees it (the same reason
                # render_queue's own triage button uses st.toast ahead of its st.rerun()).
                st.toast(
                    f"Trained on {record.n_training_events} events ({record.run_id}).", icon="✅"
                )
                st.rerun()
        return

    run = summary.latest_run
    cols = st.columns(4)
    cols[0].metric("Training events", run.n_training_events)
    cols[1].metric("Contamination (assumed)", f"{run.contamination:.3f}")
    cols[2].metric("Flagged fraction, training data", f"{run.flagged_fraction:.4f}")
    cols[3].metric("Alerts on record", summary.total_alerts)
    st.caption(
        f"{summary.run_count} training run(s) on record; latest model `{run.run_id}` "
        f"({run.algorithm}, scikit-learn {run.sklearn_version}) finished {run.finished_at}."
    )
    st.markdown(f"**Features:** {', '.join(run.feature_names)}")

    st.subheader("Training-set ML risk score distribution")
    st.caption(
        "Percentiles of the ML risk score (the IsolationForest's own score) on the data it was "
        "trained on -- higher means more unusual. It is not a probability of attack."
    )
    theme.render_chart(
        theme.bar_spec(
            [{"percentile": p, "score": s} for p, s in run.score_percentiles.items()],
            category="percentile",
            value="score",
            title="",
            category_title="Percentile",
            value_title="ML risk score",
        )
    )

    st.subheader("Detected activity: real alerts scored against the model")
    st.caption(
        "Every alert currently on record, scored live against the persisted model. This is a "
        "descriptive comparison against rule-based detection, not an accuracy measure -- these "
        "alerts came from rule-based detection, not from independent ground truth."
    )
    if not summary.alert_results:
        st.info("No alert is currently on record to score.")
    else:
        acols = st.columns(4)
        acols[0].metric("Alerts scored", _ml_scored_count(summary))
        acols[1].metric("Alerts with an ML-flagged event", summary.flagged_alert_count)
        acols[2].metric(
            "Alerts with no ML-flagged event",
            summary.total_alerts - summary.flagged_alert_count - summary.error_count,
        )
        acols[3].metric("Scoring errors", summary.error_count)
        st.caption(
            f"Scoring coverage: {_ml_scored_count(summary)} of {summary.total_alerts} alert(s) "
            "received a score from the persisted model. A flagged alert is a statistical "
            "outlier, not a confirmed attack."
        )
        shown = summary.alert_results[:50]
        for alert, result in shown:
            with st.expander(
                f"{alert.rule_title} -- {alert.host} -- {alert.first_seen.isoformat()} "
                f"-- {theme.outcome_label(result.outcome)}"
            ):
                st.markdown(
                    theme.badge(
                        theme.outcome_label(result.outcome),
                        theme.outcome_badge_kind(result.outcome),
                    ),
                    unsafe_allow_html=True,
                )
                if result.error:
                    st.error(result.error)
                if result.event_scores:
                    st.dataframe(
                        pd.DataFrame(
                            [
                                {
                                    "Event": score.event_id,
                                    "ML risk score": f"{score.anomaly_score:.4f}",
                                    "Flagged": score.is_anomaly,
                                    "Top features": "; ".join(
                                        f"{name}: {desc}" for name, desc in score.top_features
                                    ),
                                }
                                for score in result.event_scores
                            ]
                        ),
                        width="stretch",
                        hide_index=True,
                    )
                else:
                    st.caption("No trigger events to score.")
        if len(summary.alert_results) > len(shown):
            st.caption(
                f"Showing the {len(shown)} most recent of {len(summary.alert_results)} alerts."
            )

    _render_method_validation(paths, "the ML model")
    st.subheader("Limitations")
    st.info(
        "The model is unsupervised: `contamination` is an assumed anomalous fraction, not a "
        "measured one. Features are structural/contextual, not semantic. It is trained on "
        "whatever is currently in the local event store (a small, few-host corpus) and may not "
        "generalise. A high ML risk score marks a statistical outlier, not a confirmed attack, "
        "and is not a probability of attack."
    )


# --- Combined Results page (WARDEN -- Complete the Three Core Detection Methods, Phase 4) ------


def render_combined_results() -> None:
    """Combined Results (Combined Decision) page: the default "Combined Results" section plus six
    secondary sections -- Evaluation Report, Verification Center, Human Review, Approvals,
    Replay, Experiments & Metrics -- that used to be their own top-level sidebar pages. Exactly
    the same ``st.radio`` secondary-navigation pattern ``render_overview`` uses: picking a
    section runs only that section's own, already-existing page body; the others are not called."""
    paths = get_paths()
    st.title("Combined Results")
    section = st.radio(
        "Combined Decision section",
        [
            "Combined Results",
            "Evaluation Report",
            "Verification Center",
            "Human Review",
            "Approvals",
            "Replay",
            "Experiments & Metrics",
        ],
        horizontal=True,
        key="combined_decision_section",
        label_visibility="collapsed",
    )
    st.divider()
    if section == "Combined Results":
        _render_combined_results_body(paths)
    elif section == "Evaluation Report":
        render_evaluation()
    elif section == "Verification Center":
        render_verification()
    elif section == "Human Review":
        render_human_review()
    elif section == "Approvals":
        render_approvals()
    elif section == "Replay":
        render_replay()
    else:
        render_experiments()
        st.divider()
        render_metrics()


_AGREEMENT_LABELS: dict[str, str] = {
    "agree": "Agree",
    "disagree": "Disagree",
    "unresolved": "Unresolved",
}
_COMBINED_TABLE_LIMIT = 200
_COMBINED_EVIDENCE_LIMIT = 50


def _combined_table(rows: list[combined_view.IncidentRow]) -> pd.DataFrame:
    """One row per decided case, with the three recorded method outcomes, the final verdict and
    the reason for it -- every cell a presentation label, never a raw internal id."""
    return pd.DataFrame(
        [
            {
                "Incident": row.incident_id,
                "First seen": row.first_seen,
                "Host": row.host,
                "Family": row.family or "uncategorized",
                "Rule-based": theme.outcome_label(row.rule_outcome),
                "Multi-agent": theme.outcome_label(row.multi_agent_outcome),
                "ML": theme.outcome_label(row.ml_outcome),
                "Agreement": _AGREEMENT_LABELS[row.agreement],
                "Final verdict": theme.final_verdict_label(row.final_verdict),
                "How the methods contributed": combined_view.contribution_summary(row),
                "Workflow status": theme.workflow_label(row.workflow_status),
                "Why": row.final_verdict_explanation,
            }
            for row in rows
        ]
    )


def _outcome_badge(outcome: str) -> str:
    return theme.badge(theme.outcome_label(outcome), theme.outcome_badge_kind(outcome))


def _render_incident_evidence(row: combined_view.IncidentRow) -> None:
    """One expander body: each method's own recorded outcome and detail, then the verdict."""
    st.markdown(
        f"Rule-based: {_outcome_badge(row.rule_outcome)} "
        f"`{row.rule_title}` ({row.rule_level or 'unknown'})",
        unsafe_allow_html=True,
    )
    st.markdown(
        f"Multi-agent: {_outcome_badge(row.multi_agent_outcome)} -- {row.multi_agent_detail}",
        unsafe_allow_html=True,
    )
    if row.attack_techniques:
        st.markdown(f"Attack techniques: {', '.join(row.attack_techniques)}")
    st.markdown(f"ML: {_outcome_badge(row.ml_outcome)} -- {row.ml_detail}", unsafe_allow_html=True)
    human_needed = row.human_detection == "human_verification_required"
    human_badge = theme.badge(
        "required" if human_needed else "not required", "warn" if human_needed else "ok"
    )
    st.markdown(f"Human verification: {human_badge}", unsafe_allow_html=True)
    verdict_badge = theme.badge(
        theme.final_verdict_label(row.final_verdict),
        theme.final_verdict_badge_kind(row.final_verdict),
    )
    st.markdown(
        f"Final verdict: {verdict_badge} -- {row.final_verdict_explanation}",
        unsafe_allow_html=True,
    )
    st.markdown(f"How the methods contributed: {combined_view.contribution_summary(row)}")
    workflow_badge = theme.badge(
        theme.workflow_label(row.workflow_status), theme.status_badge_kind(row.workflow_status)
    )
    st.markdown(f"Workflow status: {workflow_badge}", unsafe_allow_html=True)
    st.caption(
        "See the Rule Detection, Multi-Agent Investigation and ML Detection Lab pages for this "
        "incident's full evidence and per-agent/per-event detail."
    )


def _render_operational_exceptions(rows: list[combined_view.IncidentRow]) -> None:
    """Alerts whose automatic processing failed, kept apart from the evaluated results: they have
    no verdict, so nothing here is a malicious or benign finding. Each row says what failed and
    what happens next (``final_outcomes.automation_failure_summary``)."""
    with st.expander(f"Operational exceptions: automation failed ({len(rows)})", expanded=True):
        st.caption(
            "The pipeline errored on these alerts, so they have no verdict and are not counted "
            "as results. Each row says what failed and what happens next."
        )
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Incident": row.incident_id,
                        "First seen": row.first_seen,
                        "Host": row.host,
                        "Rule": row.rule_title,
                        "ML signal": theme.outcome_label(row.ml_outcome),
                        "Status": theme.final_verdict_label(row.final_verdict),
                        "What failed and what happens next": row.multi_agent_detail,
                    }
                    for row in rows[:_COMBINED_TABLE_LIMIT]
                ]
            ),
            width="stretch",
            hide_index=True,
        )


def _render_not_evaluated_alerts(rows: list[combined_view.IncidentRow]) -> None:
    """Alerts nobody has investigated yet, kept out of every result above and listed compactly
    here: the rule that raised each one and the ML signal are context, not a verdict."""
    with st.expander(f"Alerts not evaluated yet ({len(rows)})"):
        st.caption(
            "The multi-agent investigation has not looked at these alerts, so they have no final "
            "verdict and are not counted in any result above. Rule and ML signals are shown for "
            "context only."
        )
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Incident": row.incident_id,
                        "First seen": row.first_seen,
                        "Host": row.host,
                        "Rule": row.rule_title,
                        "Rule level": row.rule_level or "unknown",
                        "ML signal": theme.outcome_label(row.ml_outcome),
                        "Status": theme.final_verdict_label(row.final_verdict),
                    }
                    for row in rows[:_COMBINED_TABLE_LIMIT]
                ]
            ),
            width="stretch",
            hide_index=True,
        )
        if len(rows) > _COMBINED_TABLE_LIMIT:
            st.caption(f"Showing the {_COMBINED_TABLE_LIMIT} most recent of {len(rows)}.")


def _render_combined_accuracy(
    paths: WardenPaths, summary: combined_view.CombinedResultsSummary
) -> None:
    """Detection accuracy exists only against a frozen, human-labelled manifest. Without one this
    says so plainly and shows no percentage; retrieval or demonstration figures are never
    substituted for it."""
    st.subheader("Detection accuracy")
    manifest = combined_view.load_frozen_bench_manifest(paths)
    evaluation = combined_view.compute_combined_evaluation(summary.incidents, manifest)
    if not evaluation.ground_truth_available:
        st.info(
            "Detection accuracy is not measured: no frozen WARDEN-Bench manifest (a "
            "human-confirmed, labelled evaluation dataset) overlaps these incidents, so no "
            "accuracy figure is shown or implied. The knowledge-base Recall@5 results measure "
            "retrieval, not attack detection. Every available result and its source is listed "
            "under Evaluation Report."
        )
        return
    st.caption(
        f"Source: labelled evaluation dataset (frozen WARDEN-Bench manifest). "
        f"{evaluation.n_labeled} of {summary.unique_incidents} incidents have a label. Recall is "
        "scoped to 'among alerts rule-based detection already surfaced' -- rule-based's own "
        "recall is always 1.0 by construction and is shown for completeness, not as a measure of "
        "real-world recall."
    )
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Method": m.method,
                    "TP": m.tp,
                    "FP": m.fp,
                    "FN": m.fn,
                    "TN": m.tn,
                    "Excluded": m.excluded,
                    "Precision": f"{m.precision:.3f}" if m.precision is not None else "n/a",
                    "Recall": f"{m.recall:.3f}" if m.recall is not None else "n/a",
                    "F1": f"{m.f1:.3f}" if m.f1 is not None else "n/a",
                }
                for m in evaluation.per_method
            ]
        ),
        width="stretch",
        hide_index=True,
    )


def _render_agreement(
    evaluated: list[combined_view.IncidentRow], decided: list[combined_view.IncidentRow]
) -> None:
    st.subheader("Agreement between multi-agent and ML")
    st.caption(
        "Rule-based detection is excluded from this comparison: every case here is already "
        "one of its own alerts, so it has nothing independent to agree or disagree with. "
        "'Unresolved' means at least one of the two methods has not reached a definite "
        "detected/not-detected conclusion (it failed, or a human must verify)."
    )
    agreement_by = {
        key: sum(1 for row in evaluated if row.agreement == key) for key in _AGREEMENT_LABELS
    }
    acols = st.columns(3)
    acols[0].markdown(
        f"**Agree**: {theme.badge(str(agreement_by['agree']), 'ok')}", unsafe_allow_html=True
    )
    acols[1].markdown(
        f"**Disagree**: {theme.badge(str(agreement_by['disagree']), 'warn')}",
        unsafe_allow_html=True,
    )
    acols[2].markdown(
        f"**Unresolved**: {theme.badge(str(agreement_by['unresolved']), 'neutral')}",
        unsafe_allow_html=True,
    )
    failures = sum(1 for row in decided if row.success == "fail")
    st.markdown(
        "**Engine execution:** "
        + theme.badge(f"success {len(decided) - failures}", "ok")
        + " "
        + theme.badge(f"fail {failures}", "bad"),
        unsafe_allow_html=True,
    )
    st.caption(
        "Engine execution success/fail is about whether a method completed without an internal "
        "error -- it is kept separate from whether the case was correctly identified as "
        "malicious or benign."
    )


def _render_combined_results_body(paths: WardenPaths) -> None:
    """The Combined Decision page's own "Combined Results" section: the real, live-joined
    per-incident table across rule-based detection, the multi-agent investigation and the ML
    model -- never a fourth, independently guessed verdict. Rule-based detection is the generator
    of every incident shown here (every row is one of its own alerts), so its own column is
    always "detected"; agreement/disagreement is between the two independent secondary opinions,
    multi-agent and ML.

    Evaluated cases and not-yet-evaluated alerts are kept apart: the table, the verdict mix, the
    agreement counts and the evidence list cover only cases the multi-agent pipeline actually
    processed (including ones that failed); an alert nobody has investigated is listed once,
    collapsed, and is never counted as a result."""
    st.caption(
        "Each case is joined live against its own multi-agent investigation and its own ML score "
        "-- read directly from each method's real, already-persisted results, never recomputed "
        "or fabricated."
    )
    summary = combined_view.compute_combined_results(paths)

    if not summary.incidents:
        st.info(
            "No incident is currently on record. Run `uv run warden detect` to populate this page."
        )
        return

    decided = [row for row in summary.incidents if row.evaluation_state != "not_evaluated"]
    not_evaluated = [row for row in summary.incidents if row.evaluation_state == "not_evaluated"]
    evaluated = [row for row in decided if row.evaluation_state == "evaluated"]
    failed = [row for row in decided if row.evaluation_state == "processing_failed"]

    cols = st.columns(4)
    cols[0].metric("Total cases", summary.unique_incidents)
    cols[1].metric("Evaluated", summary.evaluated_incidents)
    cols[2].metric("Automation failed", summary.failed_incidents)
    cols[3].metric("Not evaluated", summary.not_evaluated_incidents)
    method_cols = st.columns(3)
    method_cols[0].metric("Rule matches (latest detect run)", summary.rule_matches_total)
    method_cols[1].metric("Multi-agent detections", summary.agent_findings_total)
    method_cols[2].metric("ML-flagged alerts", summary.ml_anomalies_total)
    st.caption(
        f"Final verdicts across the {summary.evaluated_incidents} evaluated case(s): "
        f"{_verdict_mix_text(summary)}. Cases, rule matches, multi-agent detections and ML "
        "flagged alerts are counted separately on purpose -- one case can appear in more than one "
        "count without being double-counted."
    )

    st.subheader("Combined decision per case")
    if not evaluated:
        st.info(
            "No case has been evaluated by the multi-agent pipeline yet, so there is no combined "
            "decision to show. Alerts whose automation failed and alerts nobody has evaluated "
            "are listed separately below and are not counted as results."
        )
    else:
        st.caption(
            "Rule-based detection, multi-agent investigation and ML detection outcomes, the "
            "final verdict, how the three methods contributed to it and the reason for it, for "
            "every case the pipeline has evaluated. Expand a case below for its evidence. Use "
            "the table's own search icon (top right) to find a case, or click a column header "
            "to sort by it."
        )
        st.dataframe(
            _combined_table(evaluated[:_COMBINED_TABLE_LIMIT]), width="stretch", hide_index=True
        )
        if len(evaluated) > _COMBINED_TABLE_LIMIT:
            st.caption(
                f"Showing the {_COMBINED_TABLE_LIMIT} most recent of {len(evaluated)} cases in "
                "the table above."
            )
        _render_agreement(evaluated, decided)

    if failed:
        _render_operational_exceptions(failed)

    if decided:
        st.subheader("Per-case evidence")
        st.caption("Expand a case for each method's own detail and where to find more.")
        shown = decided[:_COMBINED_EVIDENCE_LIMIT]
        for row in shown:
            with st.expander(f"{row.incident_id} -- {row.rule_title} -- {row.host}"):
                _render_incident_evidence(row)
        if len(decided) > len(shown):
            st.caption(f"Showing the {len(shown)} most recent of {len(decided)} cases.")

    if not_evaluated:
        _render_not_evaluated_alerts(not_evaluated)

    _render_combined_accuracy(paths, summary)

    st.subheader("Limitations")
    st.info(
        "A high ML risk score is not a confirmed attack, and a failed or not-evaluated "
        "engine is not a "
        "negative finding -- both are shown as their own distinct status, never folded into "
        "'benign'. The ML model is an unsupervised IsolationForest with an assumed, not "
        "measured, contamination rate, trained on a small local dataset; see the ML Detection "
        "Lab page for its own limitations in full."
    )


# --- Evaluation and Detection Accuracy page (WARDEN judge-ready UI pass, Page E) -------------


def _fmt_rate(value: float | None) -> str:
    return "n/a (undefined)" if value is None else f"{value:.3f}"


def _render_freeze_control(paths: WardenPaths) -> None:
    st.subheader("Build & freeze the bench manifest")
    st.warning(
        "This writes `data/bench/manifest.json`. On a conflict between the dataset-provenance "
        "auto-labeller and a manual reviewer row, the project's existing policy keeps the auto "
        "label and records the conflict -- never silently resolved differently (see "
        "`eval/bench_builder.py`'s own docstring). This is refused if any alert still has no "
        "label at all, and overwrites any previously frozen manifest."
    )
    freeze_csv_text = st.text_input(
        "Manual-labels CSV path (required to freeze)", key="eval_freeze_csv"
    )
    freeze_confirmed = st.checkbox(
        "I understand this overwrites data/bench/manifest.json and want to proceed",
        key="eval_freeze_confirm",
    )
    if st.button(
        "Build & freeze manifest", disabled=not (freeze_csv_text.strip() and freeze_confirmed)
    ):
        started = datetime.now(UTC)
        try:
            report = evaluation_view.compute_bench_preview(
                paths, manual_labels_csv=Path(freeze_csv_text)
            )
        except Exception as exc:  # a malformed path/CSV is reported, never a raw traceback
            st.error(f"Could not build the manifest: {exc}")
            return
        if report.missing_label_alert_ids:
            st.error(
                f"Refusing to freeze: {len(report.missing_label_alert_ids)} alert(s) still have "
                "no label at all."
            )
            record_run(
                RunHistoryStore(paths.run_history_file),
                run_type="bench_preview",
                label="Build & freeze bench manifest",
                started_at=started,
                status="failed",
                detail=f"refused: {len(report.missing_label_alert_ids)} alert(s) unlabelled",
            )
            return
        freeze(report.manifest, paths.bench_manifest_file)
        record_run(
            RunHistoryStore(paths.run_history_file),
            run_type="bench_preview",
            label="Build & freeze bench manifest",
            started_at=started,
            status="success",
            detail=f"froze {len(report.manifest.items)} labelled alert(s)",
        )
        st.success(f"Froze manifest: {paths.bench_manifest_file}")
        st.rerun()


_EVIDENCE_KIND_LABELS: dict[str, str] = {
    "labelled_dataset": "Labelled evaluation dataset",
    "kb_retrieval": "Knowledge-base retrieval benchmark",
    "synthetic_demo": "Synthetic end-to-end demonstration",
    "real_events": "Real security-event processing",
}


def _render_evaluation_sources(paths: WardenPaths) -> None:
    """Every result this installation can show, each tagged with the kind of evidence it is. A
    retrieval benchmark, a synthetic demonstration and unlabelled real events are listed but
    never marked as supporting an attack-detection accuracy claim; only a frozen labelled
    manifest is."""
    st.subheader("Where each result comes from")
    st.caption(
        "Four different kinds of evidence exist and they are never interchangeable. Only a "
        "labelled evaluation dataset can support an attack-detection accuracy claim; the "
        "knowledge-base benchmark measures retrieval, the synthetic run demonstrates the "
        "pipeline, and real events carry no ground-truth labels."
    )
    total_alerts, evaluated_cases, _ = _alert_coverage(
        paths, multi_agent_view.compute_multi_agent_summary(paths)
    )
    sources = evaluation_view.collect_evaluation_sources(
        paths, total_alerts=total_alerts, evaluated_cases=evaluated_cases
    )
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Evidence type": _EVIDENCE_KIND_LABELS[source.kind],
                    "Source": source.name,
                    "Measures": source.measures,
                    "Result": source.result,
                    "Supports detection accuracy": "Yes"
                    if source.supports_detection_accuracy
                    else "No",
                    "Location": source.location or "-",
                }
                for source in sources
            ]
        ),
        width="stretch",
        hide_index=True,
    )


def render_evaluation() -> None:
    """Evaluation and Detection Accuracy page: scientifically honest by construction -- an alert
    count is never reported as an accuracy score, and accuracy is never calculated from
    unlabelled alerts (ARCHITECTURE §13)."""
    paths = get_paths()
    st.title("Evaluation and Detection Accuracy")
    st.caption(
        "Rule detections, AI assessments, human-reviewed decisions and ground-truth-labelled "
        "evaluation outcomes are four different things. This page never conflates them."
    )
    _render_evaluation_sources(paths)

    st.subheader("Bench-label coverage preview")
    st.caption(
        "Auto-labels only by default -- how many alerts the deterministic dataset-provenance "
        "auto-labeller can confidently label on its own. Optionally name a reviewer CSV to fold "
        "in; none is chosen automatically, since which reviewer file is authoritative (if any is "
        "final yet) is a human decision, not this page's to make."
    )
    manual_csv_text = st.text_input(
        "Manual-labels CSV path (optional, e.g. data/bench/review_candidates_merged.csv)",
        key="eval_manual_csv",
    )
    if st.button("Preview coverage"):
        manual_csv = Path(manual_csv_text) if manual_csv_text.strip() else None
        try:
            report = evaluation_view.compute_bench_preview(paths, manual_labels_csv=manual_csv)
        except Exception as exc:  # a malformed path/CSV is reported, never a raw traceback
            st.error(f"Could not build a preview: {exc}")
        else:
            by_label: dict[str, int] = {}
            for item in report.manifest.items:
                by_label[item.label] = by_label.get(item.label, 0) + 1
            st.success(
                f"{len(report.manifest.items)} alert(s) labelled ({by_label or 'none'}); "
                f"{len(report.missing_label_alert_ids)} still need a human label"
            )
            if report.kappa.kappa is not None:
                st.metric("Cohen's kappa", f"{report.kappa.kappa:.4f}")
                st.caption(f"Over {report.kappa.n_items} alert(s) both reviewers rated.")
            if report.conflicts:
                st.warning(
                    f"{len(report.conflicts)} auto/manual label conflict(s) "
                    "(auto label kept in the frozen manifest):"
                )
                st.dataframe(
                    pd.DataFrame([c.model_dump() for c in report.conflicts]),
                    width="stretch",
                    hide_index=True,
                )
            if report.missing_label_alert_ids:
                st.info(f"{len(report.missing_label_alert_ids)} alert(s) still need a label.")

    manifest_exists = paths.bench_manifest_file.exists()
    harness_runs = list_harness_runs(paths)
    if not manifest_exists or not harness_runs:
        st.subheader("Accuracy")
        st.warning(
            "**Accuracy not yet established -- insufficient validated ground truth.** "
            + (
                "No frozen bench manifest exists yet (`data/bench/manifest.json`)."
                if not manifest_exists
                else "A bench manifest exists, but no evaluation harness run has been recorded "
                "for it yet (`reports/runs/` is empty or does not match it)."
            )
        )
        _render_freeze_control(paths)
        return

    st.subheader("Accuracy (from a real evaluation harness run)")
    configs = sorted({run.config_name for run in harness_runs})
    splits = sorted({run.split for run in harness_runs})
    left, right = st.columns(2)
    config_name = left.selectbox("Config", configs, key="eval_config")
    split = right.selectbox("Split", splits, key="eval_split")
    try:
        rows = load_config_rows(paths, config_name=config_name, split=split)
    except ReportError as exc:
        st.info(str(exc))
        _render_freeze_control(paths)
        return

    metrics = report_config_metrics(rows, split=split)
    st.caption(
        f"n_total={metrics.n_total} (every row), n_scored={metrics.n_scored} (has both a label "
        f"and a prediction), n_errored={metrics.n_errored} (the run raised)."
    )
    cols = st.columns(4)
    cols[0].metric("Precision", _fmt_rate(metrics.classification.precision))
    cols[0].caption("Of alerts predicted actionable, the fraction truly actionable.")
    cols[1].metric("Recall / detection rate", _fmt_rate(metrics.classification.recall))
    cols[1].caption("Of truly actionable alerts, the fraction WARDEN predicted actionable.")
    cols[2].metric("F1", _fmt_rate(metrics.classification.f1))
    cols[2].caption("Harmonic mean of precision and recall.")
    cols[3].metric("Macro-F1 (3 classes)", _fmt_rate(metrics.macro_f1.macro_f1))
    cols[3].caption("Unweighted mean F1 over malicious/suspicious/benign.")

    st.subheader("Confusion matrix")
    matrix = evaluation_view.compute_confusion_matrix(rows)
    if matrix.n_scored == 0:
        st.info("No row in this run has both a ground-truth label and a prediction.")
    else:
        heat_data = [
            {
                "label": matrix.classes[i],
                "prediction": matrix.classes[j],
                "count": matrix.matrix[i][j],
            }
            for i in range(len(matrix.classes))
            for j in range(len(matrix.classes))
        ]
        theme.render_chart(
            theme.heatmap_spec(
                heat_data,
                x="prediction",
                y="label",
                value="count",
                x_title="Predicted",
                y_title="Actual",
            )
        )
        st.subheader("Per-class TP / FP / FN / TN")
        st.caption(f"n_scored = {matrix.n_scored} is the shared denominator for every count below.")
        st.dataframe(
            pd.DataFrame([c.model_dump() for c in evaluation_view.per_class_counts(matrix)]),
            width="stretch",
            hide_index=True,
        )

    st.subheader("Calibration")
    bins = metrics.calibration_confidence.bins
    if any(b.count for b in bins):
        chart = pd.DataFrame(
            {
                "bin": [f"{b.lower:.1f}-{b.upper:.1f}" for b in bins],
                "avg_confidence": [b.avg_confidence for b in bins],
                "empirical_accuracy": [b.empirical_accuracy for b in bins],
            }
        ).set_index("bin")
        st.bar_chart(chart)
        calibration = metrics.calibration_confidence
        st.caption(f"ECE={calibration.ece}, Brier={calibration.brier}")
    else:
        st.info("No confidence+correctness pair recorded for this run yet.")

    _render_freeze_control(paths)


# --- Human Review & Judge Demo page (WARDEN judge-ready UI pass, Page G) --------------------


def render_human_review() -> None:
    """Human Review & Judge Demo page: a reviewer's second opinion on an already-triaged case
    (kept separate from Approvals and the benchmark manual-labels CSV), plus a reproducible
    demonstration workflow for a judge -- a deterministic offline replay and an optional,
    clearly-disclosed live run (ARCHITECTURE §12)."""
    paths = get_paths()
    st.title("Human Review & Judge Demo")

    st.header("Human review")
    st.caption(
        "A reviewer's second opinion on an already-triaged case. Never auto-promoted into "
        "Approvals (action sign-off) or into the benchmark manual-labels CSV (ground truth)."
    )
    case_ids = list_case_ids(paths)
    if not case_ids:
        st.info("No cases have been reported yet, so there is nothing to review.")
    else:
        case_id = st.selectbox("Case to review", case_ids, key="review_case_id")
        try:
            detail = load_case_detail(paths, case_id)
        except ValueError as exc:
            st.error(str(exc))
            detail = None
        if detail is not None:
            ai_verdict = detail.verdict.verdict if detail.verdict else None
            ai_severity = detail.verdict.severity if detail.verdict else None
            ai_confidence = detail.verdict.confidence if detail.verdict else None
            ai_outcome = detail.gate.outcome if detail.gate else "unknown"
            st.write(
                f"AI verdict: **{ai_verdict or 'none (never reached a verdict)'}** / severity "
                f"**{ai_severity or '-'}** / confidence "
                f"**{ai_confidence if ai_confidence is not None else '-'}** / gate outcome "
                f"**{ai_outcome}**"
            )
            if detail.gate is not None:
                for line in detail.gate.explanation:
                    st.caption(f"- {line}")

            review_store = HumanReviewStore(paths.human_review_file)
            with st.form(key=f"review_form_{case_id}"):
                reviewer_id = st.text_input("Reviewer id/label", key=f"reviewer_{case_id}")
                human_decision = st.radio(
                    "Your decision",
                    ["malicious", "suspicious", "benign"],
                    key=f"human_decision_{case_id}",
                    horizontal=True,
                )
                notes = st.text_area(
                    "Notes / disagreement reason (optional)", key=f"notes_{case_id}"
                )
                suitable = st.checkbox(
                    "This case's events are clean enough to be a benchmark candidate "
                    "(recorded as your opinion only -- never auto-added to the bench manifest)",
                    key=f"suitable_{case_id}",
                )
                submitted = st.form_submit_button("Record review")
            if submitted:
                if not reviewer_id.strip():
                    st.error("Enter a reviewer id/label.")
                else:
                    record_review(
                        review_store,
                        case_id=case_id,
                        reviewer_id=reviewer_id.strip(),
                        ai_verdict=ai_verdict,  # type: ignore[arg-type]
                        ai_severity=ai_severity,
                        ai_confidence=ai_confidence,
                        ai_gate_outcome=ai_outcome,
                        human_decision=human_decision,  # type: ignore[arg-type]
                        reviewer_notes=notes,
                        suitable_for_benchmark=suitable,
                    )
                    st.success("Review recorded.")
                    st.rerun()

            past_reviews = review_store.list_for_case(case_id)
            if past_reviews:
                st.subheader(f"Review history for {case_id}")
                st.dataframe(
                    pd.DataFrame(
                        [
                            {
                                "When": r.created_at[:19].replace("T", " "),
                                "Reviewer": r.reviewer_id,
                                "AI verdict": r.ai_verdict or "-",
                                "Human decision": r.human_decision,
                                "Disagreement": "yes" if r.disagreement else "no",
                                "Benchmark candidate": "yes" if r.suitable_for_benchmark else "no",
                                "Notes": r.reviewer_notes,
                            }
                            for r in past_reviews
                        ]
                    ),
                    width="stretch",
                    hide_index=True,
                )

    st.divider()
    st.header("Judge Demo / Reproducible Sample")
    st.caption(
        "Two reproducible demonstrations: a deterministic offline replay (no network, no cost) "
        "and an optional live AI run, clearly disclosed before it can run."
    )

    st.subheader("Deterministic offline replay")
    demo_case_ids = list_case_ids(paths)
    if not demo_case_ids:
        st.info("No case exists yet to demo.")
    else:
        demo_case_id = st.selectbox("Sample case", demo_case_ids, key="demo_case_id")
        try:
            demo_detail = load_case_detail(paths, demo_case_id)
        except ValueError:
            demo_detail = None
        if demo_detail is not None:
            expected = (
                f"verdict={demo_detail.verdict.verdict if demo_detail.verdict else 'none'}, "
                f"gate={demo_detail.gate.outcome if demo_detail.gate else 'unknown'}"
            )
            st.write(
                f"This sample tests: re-running `{demo_case_id}` against its own recorded "
                "ledger history, step by step, in cassette replay mode."
            )
            st.write(f"Expected result (from the original run): **{expected}**")
        demo_key = f"demo_replay_report_{demo_case_id}"
        if st.button("Run it again (replay)", key="demo_replay_button"):
            with st.spinner("Replaying..."):
                st.session_state[demo_key] = replay_case(demo_case_id)
        demo_report = st.session_state.get(demo_key)
        if demo_report is not None:
            st.write("**PASS**" if demo_report.ok else "**FAIL**")
            render_replay_report(demo_report)

    st.subheader("Optional live AI demonstration")
    st.warning(
        "This runs a real, live triage for one untriaged alert: it will append to the audit "
        "ledger and will very likely call the configured LLM provider(s) -- not a replay, not "
        "mocked. Only alerts with no case file yet are offered here, so this never touches an "
        "existing result."
    )
    pending = [row for row in load_queue(paths) if row.status == "pending"]
    if not pending:
        st.info("No not-evaluated alert is available to demo live right now.")
    else:
        pending_by_id = {row.case_id: row for row in pending}
        pending_id = st.selectbox(
            "Not-evaluated alert to demo",
            list(pending_by_id),
            format_func=lambda cid: (
                f"{cid} -- {pending_by_id[cid].family} on {pending_by_id[cid].host}"
            ),
            key="demo_live_alert",
        )
        live_confirmed = st.checkbox(
            "I understand this makes a live call and want to proceed", key="demo_live_confirm"
        )
        if st.button("Run live triage now", disabled=not live_confirmed, key="demo_live_button"):
            started = datetime.now(UTC)
            with st.spinner(f"Triaging {pending_id}..."):
                [(_alert_id, outcome)] = triage_next([pending_id])
            if outcome.startswith("blocked:"):
                st.toast(
                    f"{pending_id}: {outcome}", icon="🚫"
                )  # nothing attempted, nothing recorded
                st.rerun()
            record_run(
                RunHistoryStore(paths.run_history_file),
                run_type="triage",
                label=f"Judge demo live triage {pending_id}",
                started_at=started,
                status="failed" if outcome.startswith("error:") else "success",
                detail=outcome,
                case_id=pending_id,
            )
            st.success(f"{pending_id}: {outcome}")
            st.rerun()
