"""Assemble the real dependency bundle and run the triage graph (ARCHITECTURE §5.4, TASKS T7.8).

Replaces ``graph/run.py``'s M1-skeleton ``run_triage`` (``store``/``ledger``/``cases_dir`` only) now
that every node from ``field_analyst`` onward is real: it also needs a model ``router``, a tool
``broker``, loaded ``playbooks``/``policy``, and the ``kb_chunks`` index. ``start`` and ``resume``
each assemble that full bundle from scratch, because each is a genuinely separate process
invocation (a CLI call, a UI action) -- nothing here is held open between them. The checkpointer is
a real ``SqliteSaver`` over ``paths.checkpoints_db`` so ``human_review``'s ``interrupt()`` can pause
a run and ``resume`` can pick it up later, possibly in a different process, exactly as
``tests/integration/test_hitl_resume.py`` already proves works for the ``human_review``/``execute``
pair alone.

**Known limitation, accepted for T7.8:** ``ToolBroker.iocs`` is the primary enforcement for
IOC-valued tool arguments (``tools/validation.py``) and has no setter, but it must be supplied at
construction -- before the graph (and therefore ``field_analyst``, the only node that produces
verified IOCs) has run. Both ``start`` and ``resume`` build the broker with ``iocs=()``, so an
``intel.*`` lookup keyed on an IOC value is refused for every production run until a later task
revisits this (a two-phase invocation that builds the broker only after ``field_analyst`` has run
was considered and rejected for now as untested, security-adjacent complexity). ``gather``'s own
plan-then-execute refusal is unaffected, since it already fails closed rather than guessing.
What changed on 2026-10-25 (first real backlog run) is that the limitation no longer sends every
alert to a person in the local-only configuration: the only IOC-valued calls the shipped playbooks
make are the keyed cloud lookups, and with no key configured those can only fail, so ``plan`` is
told (``unavailable_tools``) not to plan them. With a key configured the limitation still applies.

``RunConfig.use_field_analyst``/``use_sentinel``/``use_verifier``/``use_gate`` (TASKS T9.4,
FR-EVAL-04) are read here: ``_bundle_and_run`` builds the graph with
``eval.ablations.ablation_stages(run_config)`` as its ``stages`` override, so a flag set ``False``
swaps in that stage's eval-only body (``agents/stubs.py`` for the two "safe" ablations,
``eval/ablations.py``'s own ``citation_verifier_accept_as_is``/``gate_auto_execute`` for the two
that need an explicit "accepted as-is"/"execute everything" meaning -- see that module's docstring
for why those two cannot reuse the M1 stubs). Every flag defaults to ``True`` and
``ablation_stages`` returns ``{}`` in that case, so this is a no-op for ``cli.py``'s ``triage``
command, which always builds a ``RunConfig`` with every flag at its default.

**Retry safety (2026-10-24 directive, ``governance/bulk_triage.py``'s retry-eligibility fix):**
``start`` always resets the case's checkpoint before invoking (``reset_checkpoint``) and refuses
(``CaseAlreadyInProgress``) a case that is checkpointed but paused at ``human_review`` rather than
silently discarding that pending state -- see both functions' own docstrings for why the reset is
necessary at all (LangGraph does not clear a thread's reducer-merged channels just because a fresh
initial dict is passed to ``invoke``).
"""

from __future__ import annotations

import re
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import Any, Literal

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

from warden.eval.ablations import ablation_stages
from warden.governance.audit_ledger import AuditLedger
from warden.graph.build import build_graph
from warden.ingest.event_store import EventStore
from warden.kb.catalog import load_chunk_index
from warden.llm.budget import Budget
from warden.llm.cassette import Cassette
from warden.llm.providers import load_models_config, provider_key
from warden.llm.router import LLMRouter
from warden.models.actions import Approval
from warden.models.config_models import ToolPolicyConfig
from warden.models.state import RunConfig, TriageState
from warden.paths import WardenPaths, get_paths
from warden.settings import Settings, get_settings
from warden.tools.broker import ServerSpec, StdioTransport, ToolBroker
from warden.tools.case import CaseScope, load_case_scope
from warden.tools.playbooks import LoadedPlaybook, load_playbooks
from warden.tools.validation import load_tool_policy

ALERT_ID = re.compile(r"[0-9a-f]{32}")
_PROVIDERS = ("gemini", "groq", "openrouter", "ollama")


class CaseAlreadyInProgress(RuntimeError):
    """``start`` was called for a case that is checkpointed but has not reached ``report`` yet --
    paused at ``human_review``, awaiting a decision (the same signature
    ``ui/components.py``'s ``list_pending_approvals``/``triage_next`` already use to find these).
    Resetting its checkpoint and restarting from scratch would silently discard that pending
    state; the caller should use ``resume`` instead."""


def reset_checkpoint(case_id: str) -> None:
    """Delete every checkpointed record for ``case_id``'s thread, if any.

    ``graph.invoke(initial_state, config)`` on a thread with existing checkpoint history does not
    start the state's reducer-merged channels (``errors``, ``evidence``, ...) empty just because a
    fresh initial dict was passed -- LangGraph loads the thread's last checkpoint as the baseline
    and merges the new input on top of it (verified directly: a toy graph with an
    ``operator.add``-reduced field keeps accumulating across repeated ``invoke`` calls on the same
    ``thread_id`` until its checkpoint is deleted). Without this, re-running ``start`` for a case
    whose first attempt failed would carry that attempt's stale errors/evidence forward forever,
    silently polluting every later report. A no-op if nothing is checkpointed for this id yet.
    """
    paths = get_paths()
    with SqliteSaver.from_conn_string(str(paths.checkpoints_db)) as saver:
        saver.delete_thread(case_id)


def router_from_paths(
    paths: WardenPaths, settings: Settings, cassette: Cassette, ledger: AuditLedger
) -> LLMRouter:
    """Build a real, keyed :class:`LLMRouter` from ``config/models.yaml`` -- shared with
    ``eval/harness.py``'s baseline (B0/B1) path, which needs the same real router this module
    builds for the graph path, just without a graph around it."""
    models = load_models_config(paths.config / "models.yaml")
    keys = {provider: provider_key(settings, provider) for provider in _PROVIDERS}
    budget = Budget(paths.llm_db)
    return LLMRouter(models, cassette=cassette, budget=budget, ledger=ledger, keys=keys)


def _servers(paths: WardenPaths, settings: Settings) -> dict[str, ServerSpec]:
    data_env = {"WARDEN_DATA_DIR": str(paths.data)}
    intel_env = dict(data_env)
    if settings.vt_api_key is not None:
        intel_env["VT_API_KEY"] = settings.vt_api_key.get_secret_value()
    if settings.abuseipdb_api_key is not None:
        intel_env["ABUSEIPDB_API_KEY"] = settings.abuseipdb_api_key.get_secret_value()
    # Explicit local-only KB selection, forwarded from THIS process's already-resolved settings
    # (2026-10-25 "final end-to-end integration" directive, Task A) -- not left to the kb
    # subprocess's own ``.env`` file on disk, which this ``env=`` dict fully replaces rather than
    # extends (``ServerSpec``'s own docstring): before this, a caller that set
    # ``WARDEN_KB_LOCAL_ONLY``/``WARDEN_KB_LOCAL_INDEX`` as ordinary OS environment variables (not
    # physically written into the repository's ``.env`` file) had that setting honoured in THIS
    # process but silently dropped for the kb subprocess, which would reach for the production
    # Gemini-embedded collection instead -- exactly the accidental cloud fallback this directive
    # says never to allow. Only the kb server's own env carries these two keys; the other servers
    # below have no use for them.
    # Both values are always sent: local-only defaults to on, so an omitted key would turn an
    # explicit "false" back on in the subprocess.
    kb_env = dict(data_env)
    kb_env["WARDEN_KB_LOCAL_ONLY"] = "true" if settings.warden_kb_local_only else "false"
    kb_env["WARDEN_KB_LOCAL_INDEX"] = settings.warden_kb_local_index
    return {
        "siem": ServerSpec(args=("-m", "warden.tools.servers.siem_server"), env=data_env),
        "assets": ServerSpec(args=("-m", "warden.tools.servers.assets_server"), env=data_env),
        "intel": ServerSpec(args=("-m", "warden.tools.servers.intel_server"), env=intel_env),
        "kb": ServerSpec(args=("-m", "warden.tools.servers.kb_server"), env=kb_env),
        "response": ServerSpec(args=("-m", "warden.tools.servers.response_server"), env=data_env),
    }


# The keyed threat-intel tools, by the `Settings` key the `intel` server needs for them (the same
# rule `_servers` applies when it builds that server's environment).
_KEYED_INTEL_TOOLS: dict[str, tuple[str, ...]] = {
    "vt_api_key": ("intel.virustotal_hash", "intel.virustotal_ip", "intel.virustotal_domain"),
    "abuseipdb_api_key": ("intel.abuseipdb_ip",),
}


def unavailable_tools(settings: Settings) -> frozenset[str]:
    """Planned tools this run cannot execute: a keyed provider whose key is not configured.

    Such a call can only fail (the intel server raises before any network I/O), and a failed call
    is ``needs_human``; ``plan`` leaves these steps out and notes it instead (ADR-020). Local tools
    (``intel.local_ti`` reads a fixture) never appear here.
    """
    return frozenset(
        tool
        for field, tools in _KEYED_INTEL_TOOLS.items()
        if getattr(settings, field) is None
        for tool in tools
    )


@contextmanager
def _broker(
    paths: WardenPaths,
    *,
    policy: ToolPolicyConfig,
    scope: CaseScope,
    cassette: Cassette,
    ledger: AuditLedger,
) -> Iterator[ToolBroker]:
    transport = StdioTransport(_servers(paths, get_settings()), cwd=paths.root)
    # iocs=() -- see the module docstring's "known limitation" note.
    with ToolBroker(
        policy=policy, scope=scope, cassette=cassette, ledger=ledger, transport=transport
    ) as broker:
        yield broker


def _configurable(
    paths: WardenPaths,
    case_id: str,
    *,
    store: EventStore,
    ledger: AuditLedger,
    broker: ToolBroker,
    router: LLMRouter,
    playbooks: dict[str, LoadedPlaybook],
    policy: ToolPolicyConfig,
    kb_chunks: dict[str, Any],
    cases_dir: Path | None = None,
    unavailable_tools: frozenset[str] = frozenset(),
) -> RunnableConfig:
    return {
        "configurable": {
            "unavailable_tools": unavailable_tools,
            "thread_id": case_id,
            "store": store,
            "ledger": ledger,
            "cases_dir": cases_dir if cases_dir is not None else paths.cases_dir,
            "router": router,
            "broker": broker,
            "playbooks": playbooks,
            "policy": policy,
            "kb_chunks": kb_chunks,
        }
    }


def _bundle_and_run(
    paths: WardenPaths,
    case_id: str,
    run_config: RunConfig,
    store: EventStore,
    ledger: AuditLedger,
    invoke: Any,
    *,
    cassette_mode: Literal["live", "record", "replay", "replay_or_live"] | None = None,
    saver: AbstractContextManager[BaseCheckpointSaver[Any]] | None = None,
    cases_dir: Path | None = None,
) -> dict[str, Any]:
    """Assemble the run's dependencies, then hand the resulting ``config`` to ``invoke``.

    ``cassette_mode``, when given, overrides ``run_config.cassette_mode`` for the ``Cassette``
    this run actually uses, without changing the ``run_config`` value itself -- ``replay`` needs
    this split because ``agents/base.py``'s node digest hashes ``state["run_config"]`` along with
    everything else, so swapping that field would make every node's hash diverge from the
    original run for a reason that has nothing to do with whether the case is reproducible.
    ``saver``, when given, replaces the real persistent checkpointer at ``paths.checkpoints_db`` --
    ``replay`` passes a throwaway one so a verification run can never overwrite a case's real
    checkpointed history, even if it finds a mismatch. ``cases_dir``, when given, replaces
    ``paths.cases_dir`` as where the ``report`` node writes this run's case file -- ``replay``
    passes a throwaway directory for the same reason: the audit-side comparison in
    ``governance/replay.py`` only ever reads ledger entries, never the written case file, so a
    verification run has no need to touch (and must not overwrite) the case's real, already-
    reported JSON/Markdown on disk.
    """

    settings = get_settings()
    cassette = Cassette(paths.llm_db, mode=cassette_mode or run_config.cassette_mode)
    router = router_from_paths(paths, settings, cassette, ledger)
    policy = load_tool_policy(paths.config / "tool_policy.yaml")
    playbooks = load_playbooks(paths.config / "playbooks", policy)
    kb_chunks = load_chunk_index(paths.kb_chunks_file)
    scope = load_case_scope(store, case_id)
    checkpointer_cm = (
        saver if saver is not None else SqliteSaver.from_conn_string(str(paths.checkpoints_db))
    )
    with checkpointer_cm as saver_obj:
        graph = build_graph(stages=ablation_stages(run_config), checkpointer=saver_obj)
        with _broker(paths, policy=policy, scope=scope, cassette=cassette, ledger=ledger) as broker:
            config = _configurable(
                paths,
                case_id,
                store=store,
                ledger=ledger,
                broker=broker,
                router=router,
                playbooks=playbooks,
                policy=policy,
                kb_chunks=kb_chunks,
                cases_dir=cases_dir,
                unavailable_tools=unavailable_tools(settings),
            )
            return dict(invoke(graph, config))


def _invoke_with_resume(
    graph: Any,
    config: RunnableConfig,
    initial: TriageState,
    approvals: Sequence[Approval],
) -> dict[str, Any]:
    """Drive one case through the graph, resuming past a ``human_review`` interrupt with
    ``approvals`` if it pauses there -- replicates a case's original start-then-resume shape
    inside a single call. A case that never paused finishes on the first ``invoke``; one that did
    gets driven straight through with the same signed approvals it was actually resumed with.
    """
    result = dict(graph.invoke(initial, config))
    if "__interrupt__" in result and approvals:
        result = dict(graph.invoke(Command(resume=list(approvals)), config))
    return result


def start(alert_id: str, run_config: RunConfig) -> dict[str, Any]:
    """Triage one stored alert from scratch. Raises ``LookupError`` for an unknown id,
    ``CaseAlreadyInProgress`` if the case is currently paused awaiting a human decision.

    Resets this case's checkpoint first (see ``reset_checkpoint``), so a case whose previous
    attempt failed -- or, for a direct re-triage, one that already completed -- genuinely starts
    over rather than silently accumulating the earlier attempt's errors/evidence. A case with no
    checkpoint yet is unaffected (the reset is a no-op).
    """
    paths = get_paths()
    store = EventStore(paths.warden_db)
    if not ALERT_ID.fullmatch(alert_id) or store.get_alert(alert_id) is None:
        raise LookupError(f"no alert with id {alert_id}")
    existing = load(alert_id)
    if existing is not None and "report_path" not in existing:
        raise CaseAlreadyInProgress(
            f"case {alert_id} is checkpointed but has not reached report yet "
            "(paused at human_review); use `resume`, not `start`, for it"
        )
    reset_checkpoint(alert_id)
    ledger = AuditLedger(paths.ledger_file)
    initial: TriageState = {"case_id": alert_id, "run_config": run_config}
    return _bundle_and_run(
        paths,
        alert_id,
        run_config,
        store,
        ledger,
        lambda graph, config: graph.invoke(initial, config),
    )


def resume(case_id: str, approvals: Sequence[Approval]) -> dict[str, Any]:
    """Resume a case paused at ``human_review``. Raises ``LookupError`` if nothing is paused."""
    paths = get_paths()
    store = EventStore(paths.warden_db)
    ledger = AuditLedger(paths.ledger_file)
    with SqliteSaver.from_conn_string(str(paths.checkpoints_db)) as saver:
        snapshot = build_graph(checkpointer=saver).get_state(
            {"configurable": {"thread_id": case_id}}
        )
    if not snapshot.values:
        raise LookupError(f"no paused case {case_id}")
    run_config = snapshot.values["run_config"]
    resumed: Command[Any] = Command(resume=list(approvals))
    return _bundle_and_run(
        paths,
        case_id,
        run_config,
        store,
        ledger,
        lambda graph, config: graph.invoke(resumed, config),
    )


def load(case_id: str) -> dict[str, Any] | None:
    """The current checkpointed state for a case, or ``None`` if it has never been started."""
    paths = get_paths()
    with SqliteSaver.from_conn_string(str(paths.checkpoints_db)) as saver:
        snapshot = build_graph(checkpointer=saver).get_state(
            {"configurable": {"thread_id": case_id}}
        )
    return dict(snapshot.values) if snapshot.values else None


def replay(case_id: str) -> dict[str, Any]:
    """Re-run a case against a throwaway in-memory checkpointer, forcing cassette ``replay`` mode
    so the run can never go live, while leaving ``state["run_config"]`` exactly as recorded (see
    ``_bundle_and_run``'s note on why those are different things). Replays the same signed
    approvals the case actually resumed with, if any. ``governance/replay.py`` is the only caller;
    it compares each new ledger entry this produces against the case's original ledger entries
    (ARCHITECTURE §11.3, TASKS T8.4). Raises ``LookupError`` if the case was never started.

    The ``report`` node's case file is written to a throwaway temporary directory, never
    ``paths.cases_dir`` -- the comparison above is ledger-only, so a verification replay has no
    need to touch, and must never overwrite, the case's real, already-reported JSON/Markdown on
    disk (ARCHITECTURE §11.3's "never overwrite a case's real checkpointed history" applies just
    as much to the real case file as to the real checkpoint).
    """
    paths = get_paths()
    store = EventStore(paths.warden_db)
    state = load(case_id)
    if state is None or "run_config" not in state:
        raise LookupError(f"no recorded run for case {case_id!r}")
    run_config = state["run_config"]
    approvals = state.get("approvals", [])
    ledger = AuditLedger(paths.ledger_file)
    initial: TriageState = {"case_id": case_id, "run_config": run_config}
    with tempfile.TemporaryDirectory(prefix="warden-replay-") as throwaway_cases_dir:
        return _bundle_and_run(
            paths,
            case_id,
            run_config,
            store,
            ledger,
            lambda graph, config: _invoke_with_resume(graph, config, initial, approvals),
            cassette_mode="replay",
            saver=InMemorySaver(),
            cases_dir=Path(throwaway_cases_dir),
        )
