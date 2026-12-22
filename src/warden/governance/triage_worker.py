"""Automatic background triage worker (WARDEN -- "final productization" directive, items 1-4).

Nothing before this module ever ran ``graph.runner.start`` for an alert except an explicit
operator action -- the CLI's ``warden triage --alert-id``, or the Overview page's "Process
pending alerts" button (``ui/components.py``'s ``_pending_alerts_section``, calling
``governance.bulk_triage.run_pending_alerts`` directly). This module is the missing scheduling
layer: a single background thread that calls the exact same, already-tested
``bulk_triage.pending_alert_ids``/``run_pending_alerts``/``reconcile_stale_checkpoints`` on a
timer, so an eligible alert reaches a terminal disposition without anyone clicking anything. It
is deliberately not a second triage implementation -- every security/eligibility/retry-cap
decision still lives in ``bulk_triage.py``; this module only decides *when* to call it.

**Why one in-process thread, not a separate process or task queue:** the whole investigation is
already bottlenecked on one local resource (the ``ollama serve`` daemon, model loaded in RAM);
running more than one triage at a time would only contend for it, not speed anything up, so
sequential processing (``batch_limit`` alerts per tick, one ``run_pending_alerts`` call) is both
the simplest and the correct amount of concurrency for this workload ("smallest maintainable
worker architecture that fits the current codebase"). A daemon thread inside the same process
Streamlit (or the CLI) already runs needs no new deployment surface, no new persistence beyond
what ``bulk_triage``/``run_history`` already have, and stops automatically if the host process
exits.

**Opt-in (2026-10-25 "opt-in control" directive):** the worker is off unless
``Settings.warden_worker_enabled`` (``WARDEN_WORKER_ENABLED``, default ``false``) is true. A
disabled worker never starts its thread and, if ``tick_once`` is called anyway, returns before it
consults anything -- no preflight, no stale-checkpoint reset (a write), no eligibility scan, no
triage -- so it can neither process nor claim a real alert even when every local-only check would
pass. The flag is snapshotted once, at construction, never re-read per tick: enabling takes an
explicit configuration change *and* a fresh application start, and opening or restarting the UI is
never itself authorization to process anything. The local-only preflight below still applies on
top of it when enabled.

**Provider preflight (item 3; reworked 2026-10-25 "final completion" directive):** ``_tick``
re-checks :func:`check_provider_preflight` against the *effective*, already-resolved ``Settings``
every tick, not only at construction. It no longer rejects a process just because a cloud API key
is present -- that proved nothing about where a call goes. It derives the routes that are actually
active (``governance/provider_policy.py``): the provider chain of each triage LLM role in
``config/models.yaml`` (Ollama-only for ``field_analyst``/``behavioral_analyst``/``adjudicator``,
TECH_DECISIONS ADR-019), the KB embedding route the settings select, and any threat-intel keys the
broker would pass on; checks every hop against ``config/provider_policy.yaml`` (so no unexpected
fallback provider), checks required credentials and local KB availability, and reports configured
cloud keys that no active route uses without blocking on them. Separately, each tick that has
something to process verifies the local runtime (Ollama reachable, models pulled) before calling
``triage``, so an offline daemon blocks the batch instead of consuming every alert's bounded
retry attempts.

**Final outcomes (2026-10-25):** each tick that gets past the preflight ends by calling
``governance.final_outcomes.reconcile_final_outcomes`` -- after a batch, and on an idle tick
too, so a crash between a finished triage and its record is repaired on restart. It is
derived, idempotent bookkeeping; a failure there is reported in the tick summary and never
stops the worker.

**Singleton across Streamlit reruns (item 4):** :func:`get_worker` is a module-level singleton
guarded by a lock, so calling it twice (e.g. from a page that reruns on every interaction) returns
the same instance rather than starting a second thread. The UI layer additionally wraps its own
call in ``st.cache_resource`` (runs once per server process, not per rerun) as defense in depth --
either guard alone is already sufficient; both together make it very hard to get wrong.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict

from warden.governance.bulk_triage import (
    TriageFn,
    pending_alert_ids,
    reconcile_stale_checkpoints,
    run_pending_alerts,
)
from warden.governance.final_outcomes import reconcile_final_outcomes
from warden.governance.provider_policy import assess_provider_routes, check_runtime_readiness
from warden.governance.run_history import RunHistoryStore
from warden.models.final_outcome import ReconcileReport
from warden.models.provider_policy import RuntimeReadiness
from warden.models.state import RunConfig
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings

DEFAULT_POLL_INTERVAL_S: Final[float] = 20.0
DEFAULT_BATCH_LIMIT: Final[int] = 3

DISABLED_SUMMARY: Final[str] = (
    "disabled: automatic processing is off (WARDEN_WORKER_ENABLED is not true) -- nothing is "
    "processed or claimed in the background"
)

WorkerState = Literal["disabled", "blocked", "running", "stopped"]
ReadinessFn = Callable[[], RuntimeReadiness]
ReconcileFn = Callable[[], ReconcileReport]


class WorkerPreflight(BaseModel):
    """Whether the effective, already-resolved ``Settings`` make automatic processing safe right
    now. ``ok=False`` means the worker will not call ``triage`` for anything this tick --
    ``reasons`` names exactly what an operator must fix, never a silent refusal."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ok: bool
    reasons: list[str] = []


def check_provider_preflight(
    settings: Settings, paths: WardenPaths | None = None
) -> WorkerPreflight:
    """Whether the active provider routes are permitted by ``config/provider_policy.yaml``, have
    the credentials they need, and (for the local KB) exist on disk -- see the module docstring and
    ``governance/provider_policy.py``. Offline and cheap enough to call on every dashboard render;
    the network-touching half is :func:`check_runtime_readiness`."""
    assessment = assess_provider_routes(settings, paths if paths is not None else get_paths())
    return WorkerPreflight(ok=assessment.ok, reasons=list(assessment.reasons))


def manual_processing_block_reason(
    settings: Settings, paths: WardenPaths | None = None
) -> str | None:
    """Whether an operator-triggered run of the real pipeline (a UI button, as opposed to the
    background worker) may proceed: ``None`` if so, otherwise the exact reason it must not. The
    same two independent gates the worker answers to, both required -- the explicit opt-in
    (``WARDEN_WORKER_ENABLED``) and the provider preflight -- so a button can never reach a route
    the provider policy forbids and that the worker itself would refuse. Pure and deterministic;
    the UI only displays this answer and refuses to act on a non-``None`` one."""
    if not settings.warden_worker_enabled:
        return (
            "Processing is disabled: WARDEN_WORKER_ENABLED is not true. Real alerts are only "
            "processed after an explicit configuration change and a fresh application start."
        )
    preflight = check_provider_preflight(settings, paths)
    if not preflight.ok:
        return "The provider preflight failed -- " + "; ".join(preflight.reasons)
    return None


class WorkerStatus(BaseModel):
    """A snapshot of the worker's own state, for the dashboard (item 4: "provide an accurate
    count of queued, processing ... cases" and "start and stop cleanly" -- this is the "is it
    actually running, and doing what" half; the queue/terminal-state counts themselves come from
    ``bulk_triage``/``combined_view``, read fresh by the caller, never cached here)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool
    running: bool
    preflight: WorkerPreflight
    ticks: int
    last_tick_at: str | None = None
    last_tick_summary: str = "not started"
    current_alert_id: str | None = None
    # The worker's own most recent check of the local runtime (Ollama reachable, models pulled).
    # ``None`` until a tick had something to process: an idle worker never probes the daemon.
    runtime: RuntimeReadiness | None = None

    @property
    def state(self) -> WorkerState:
        """One mutually exclusive label for the dashboard, derived (never stored) so it cannot
        disagree with the fields it summarises: ``disabled`` (not opted in -- nothing runs),
        ``stopped`` (opted in but no live thread), ``blocked`` (opted in and running, but the
        local-only preflight fails so every tick refuses to process), ``running``."""
        if not self.enabled:
            return "disabled"
        if not self.running:
            return "stopped"
        return "running" if self.preflight.ok else "blocked"


class TriageWorker:
    """One background thread that ticks ``bulk_triage``'s own eligibility/retry/watchdog logic on
    a timer. ``triage`` defaults to ``graph.runner.start``, resolved lazily inside ``_tick`` (not
    at construction) so constructing a worker never imports the full graph/LLM/tool-broker stack
    -- the same lazy-import convention ``bulk_triage._default_is_in_progress`` already uses for
    ``graph.runner``, and what lets this class be unit-tested with a fake ``triage`` and zero
    network."""

    def __init__(
        self,
        paths: WardenPaths,
        settings: Settings,
        *,
        triage: TriageFn | None = None,
        poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
        batch_limit: int = DEFAULT_BATCH_LIMIT,
        readiness: ReadinessFn | None = None,
        reconcile: ReconcileFn | None = None,
    ) -> None:
        self._paths = paths
        self._settings = settings
        # Snapshotted here, never re-read: a later edit to the (mutable) settings object must not
        # switch a worker on -- enabling takes a fresh application start (module docstring).
        self._enabled = settings.warden_worker_enabled
        self._triage = triage
        self._readiness_fn = readiness
        self._reconcile_fn = reconcile
        self._poll_interval_s = poll_interval_s
        self._batch_limit = batch_limit
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._ticks = 0
        self._last_tick_at: datetime | None = None
        self._last_tick_summary = "not started" if self._enabled else DISABLED_SUMMARY
        self._current_alert_id: str | None = None
        self._last_runtime: RuntimeReadiness | None = None

    def start(self) -> None:
        """Idempotent: a call while already running is a no-op, never a second thread. On a
        disabled worker it is also a no-op: no thread exists, so nothing can tick."""
        if not self._enabled:
            return
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._loop, name="warden-triage-worker", daemon=True
            )
            self._thread.start()

    def stop(self, *, timeout_s: float = 5.0) -> None:
        """Signal the loop to stop after its current tick and join briefly. A no-op if not
        running. ``timeout_s`` bounds how long a caller (e.g. a test, or the UI on shutdown)
        waits -- the loop checks the stop event between ticks, never mid-tick, so this returns
        promptly unless a single tick (one alert's triage call) is still in flight."""
        with self._lock:
            thread = self._thread
            self._stop_event.set()
        if thread is not None:
            thread.join(timeout=timeout_s)

    def status(self) -> WorkerStatus:
        with self._lock:
            running = self._thread is not None and self._thread.is_alive()
            last_tick_at = self._last_tick_at.isoformat() if self._last_tick_at else None
            return WorkerStatus(
                enabled=self._enabled,
                running=running,
                preflight=check_provider_preflight(self._settings, self._paths),
                ticks=self._ticks,
                last_tick_at=last_tick_at,
                last_tick_summary=self._last_tick_summary,
                current_alert_id=self._current_alert_id,
                runtime=self._last_runtime,
            )

    def tick_once(self) -> str:
        """Run exactly one tick synchronously and return its summary -- the entry point tests use
        directly, and what ``_loop`` calls on its own timer."""
        self._tick()
        with self._lock:
            return self._last_tick_summary

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            self._tick()
            self._stop_event.wait(self._poll_interval_s)

    def _tick(self) -> None:
        if not self._enabled:
            # Before everything else, on purpose: not even the preflight, the stale-checkpoint
            # reset (a write) or the eligibility scan may run for a worker nobody opted in. Not
            # counted as a tick either -- nothing was attempted.
            with self._lock:
                self._last_tick_summary = DISABLED_SUMMARY
            return
        preflight = check_provider_preflight(self._settings, self._paths)
        if not preflight.ok:
            self._record_tick("blocked: " + "; ".join(preflight.reasons))
            return

        triage = self._triage
        if triage is None:
            from warden.graph.runner import start as default_triage

            triage = default_triage

        history = RunHistoryStore(self._paths.run_history_file)
        reconciled = reconcile_stale_checkpoints(self._paths, history=history)
        ids = pending_alert_ids(self._paths, history=history)[: self._batch_limit]
        if not ids:
            suffix = f" (reconciled {len(reconciled)} stale checkpoint(s))" if reconciled else ""
            # Still reconcile: an alert finished just before a crash or restart may not have its
            # final outcome recorded yet, and this is the tick that repairs it.
            self._record_tick(f"no eligible alerts{suffix}{self._reconcile_outcomes()}")
            return

        readiness = self._readiness()
        with self._lock:
            self._last_runtime = readiness
        if not readiness.ok:
            # Nothing is attempted, so no alert's bounded retry attempts are consumed by an
            # outage that has nothing to do with the alert itself.
            self._record_tick("blocked (runtime): " + "; ".join(readiness.reasons))
            return

        with self._lock:
            self._current_alert_id = ids[0]
        report = run_pending_alerts(
            self._paths,
            RunConfig(config_name="worker", cassette_mode=self._settings.warden_cassette_mode),
            ids,
            triage=triage,
            history=history,
        )
        summary = (
            f"processed {report.attempted} alert(s), "
            f"{report.skipped_already_processed} already ineligible"
        )
        if reconciled:
            summary += f", reconciled {len(reconciled)} stale checkpoint(s)"
        self._record_tick(summary + self._reconcile_outcomes())

    def _reconcile_outcomes(self) -> str:
        """Persist the final outcome of every alert that has one (``governance/final_outcomes``).
        Recording is derived bookkeeping: a failure here is reported in the tick summary and never
        stops the worker or changes what was processed."""
        try:
            report = (
                self._reconcile_fn()
                if self._reconcile_fn is not None
                else reconcile_final_outcomes(self._paths)
            )
        except Exception as exc:
            return f"; final-outcome recording failed ({type(exc).__name__})"
        return f"; recorded {len(report.recorded)} final outcome(s)" if report.recorded else ""

    def _readiness(self) -> RuntimeReadiness:
        if self._readiness_fn is not None:
            return self._readiness_fn()
        return check_runtime_readiness(self._settings, self._paths)

    def _record_tick(self, summary: str) -> None:
        with self._lock:
            self._ticks += 1
            self._last_tick_at = datetime.now(UTC)
            self._last_tick_summary = summary
            self._current_alert_id = None


# --- process-wide singleton: a Streamlit rerun must never spawn a second worker ------------------

_worker_lock = threading.Lock()
_worker: TriageWorker | None = None


def get_worker(paths: WardenPaths, settings: Settings) -> TriageWorker:
    """The one worker instance for this process. A second call (from any caller, including a
    Streamlit rerun) returns the same instance rather than constructing a new one -- defense in
    depth alongside the UI layer's own ``st.cache_resource`` wrapper, which already guarantees
    this is reached at most once per server process."""
    global _worker
    with _worker_lock:
        if _worker is None:
            _worker = TriageWorker(paths, settings)
        return _worker


def reset_worker_singleton_for_tests() -> None:
    """Test-only: stop and clear the module-level singleton so each test starts from a clean
    slate. Never called from application code."""
    global _worker
    with _worker_lock:
        if _worker is not None:
            _worker.stop()
        _worker = None
