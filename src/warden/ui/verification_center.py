"""Verification Center: a fixed, allow-listed set of checks the UI can run on the operator's
behalf -- never an arbitrary shell command (ARCHITECTURE §12).

Every check here is either a direct, already-tested Python call (``doctor.run_offline_checks``,
``AuditLedger.verify``, ``eval.bench_builder.run_build_bench``) or a fixed ``[sys.executable, ...]``
argv list for pytest/ruff/mypy -- the same "trusted, fixed values only" pattern ``cli.py``'s own
``ui`` command already uses for its one subprocess call. No check here ever builds a command from
a string the caller assembles: the test paths below are a closed, hand-picked registry of real
files, never a glob or caller-supplied string, and ``pyproject.toml``'s own
``addopts = "-m 'not live' --strict-markers"`` already keeps every pytest-based check here off the
network by default.

``provider_live`` is the one check that makes a real network call (a model-list request, no
generation, no token cost) to each configured provider -- it is marked ``is_live=True`` and must
never run without the same explicit disclosure this project already requires before touching an
external provider (ARCHITECTURE §12, CLAUDE.md rule 4's spirit extended to read-only provider
calls).
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from warden.doctor import run_live_checks, run_offline_checks
from warden.governance.audit_ledger import AuditLedger
from warden.governance.run_history import RunHistoryStore, RunType, record_run
from warden.paths import WardenPaths
from warden.settings import get_settings
from warden.ui.evaluation_view import compute_bench_preview

_OUTPUT_TAIL_CHARS = 4000


@dataclass(frozen=True)
class CheckOutcome:
    status: Literal["success", "failed"]
    exit_code: int | None
    detail: str
    output_tail: str
    command: list[str]


@dataclass(frozen=True)
class CheckSpec:
    check_id: str
    label: str
    category: str
    description: str
    run_type: RunType
    is_live: bool  # True iff this check makes a real network call to an external provider
    timeout_s: float
    run: Callable[[WardenPaths], CheckOutcome]


def _tail(text: str) -> str:
    return text[-_OUTPUT_TAIL_CHARS:]


def _as_text(value: bytes | str | None) -> str:
    """``subprocess.TimeoutExpired.stdout``/``.stderr`` are typed ``AnyStr | None`` generically;
    this process always runs with ``text=True``, but the exception's own attribute type does not
    narrow to ``str`` from that alone."""
    if value is None:
        return ""
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value


def _run_pytest(paths: WardenPaths, *test_paths: str, timeout_s: float) -> CheckOutcome:
    """Run pytest over a fixed list of real test files/directories under the repo root."""
    command = [sys.executable, "-m", "pytest", *test_paths, "-q"]
    try:
        completed = subprocess.run(  # noqa: S603 -- fixed argv, no shell, no untrusted input
            command, cwd=paths.root, capture_output=True, text=True, timeout=timeout_s
        )
    except subprocess.TimeoutExpired as exc:
        return CheckOutcome(
            status="failed",
            exit_code=None,
            detail=f"timed out after {timeout_s:.0f}s",
            output_tail=_tail(_as_text(exc.stdout) + _as_text(exc.stderr)),
            command=command,
        )
    output = completed.stdout + completed.stderr
    summary = output.strip().splitlines()[-1] if output.strip() else ""
    return CheckOutcome(
        status="success" if completed.returncode == 0 else "failed",
        exit_code=completed.returncode,
        detail=summary,
        output_tail=_tail(output),
        command=command,
    )


def _run_tool(paths: WardenPaths, command: list[str], *, timeout_s: float) -> CheckOutcome:
    try:
        completed = subprocess.run(  # noqa: S603 -- fixed argv, no shell, no untrusted input
            command, cwd=paths.root, capture_output=True, text=True, timeout=timeout_s
        )
    except subprocess.TimeoutExpired as exc:
        return CheckOutcome(
            status="failed",
            exit_code=None,
            detail=f"timed out after {timeout_s:.0f}s",
            output_tail=_tail(_as_text(exc.stdout) + _as_text(exc.stderr)),
            command=command,
        )
    output = completed.stdout + completed.stderr
    summary = output.strip().splitlines()[-1] if output.strip() else "ok"
    return CheckOutcome(
        status="success" if completed.returncode == 0 else "failed",
        exit_code=completed.returncode,
        detail=summary,
        output_tail=_tail(output),
        command=command,
    )


def _check_offline_doctor(paths: WardenPaths) -> CheckOutcome:
    results = run_offline_checks(paths, get_settings())
    failed = [r for r in results if r.status == "fail"]
    detail = ", ".join(f"{r.name}={r.status}" for r in results)
    output = "\n".join(f"[{r.status}] {r.name}: {r.detail}" for r in results)
    return CheckOutcome(
        status="failed" if failed else "success",
        exit_code=1 if failed else 0,
        detail=detail,
        output_tail=_tail(output),
        command=[],
    )


def _check_ledger_verify(paths: WardenPaths) -> CheckOutcome:
    result = AuditLedger(paths.ledger_file).verify(
        anchors_file=paths.reports / "ledger_anchors.txt"
    )
    detail = (
        f"ledger OK: {result.count} entries, head {result.head_hash[:16]}..."
        if result.ok
        else f"ledger BROKEN: {result.error}"
    )
    return CheckOutcome(
        status="success" if result.ok else "failed",
        exit_code=0 if result.ok else 1,
        detail=detail,
        output_tail=detail,
        command=[],
    )


def _check_bench_preview(paths: WardenPaths) -> CheckOutcome:
    """Auto-labels-only preview of bench coverage (``ui/evaluation_view.compute_bench_preview``)
    -- never reads a reviewer CSV (which one is authoritative is a human decision), never writes
    anything."""
    report = compute_bench_preview(paths)
    by_label: dict[str, int] = {}
    for item in report.manifest.items:
        by_label[item.label] = by_label.get(item.label, 0) + 1
    detail = (
        f"{len(report.manifest.items)} alert(s) auto-labelled ({by_label}); "
        f"{len(report.missing_label_alert_ids)} still need a human label"
    )
    return CheckOutcome(
        status="success", exit_code=0, detail=detail, output_tail=detail, command=[]
    )


def _check_provider_live(paths: WardenPaths) -> CheckOutcome:
    results, _listings = run_live_checks(paths, get_settings(), list_models=False)
    failed = [r for r in results if r.status == "fail"]
    detail = ", ".join(f"{r.name}={r.status}" for r in results) or "no provider keys configured"
    output = "\n".join(f"[{r.status}] {r.name}: {r.detail}" for r in results)
    return CheckOutcome(
        status="failed" if failed else "success",
        exit_code=1 if failed else 0,
        detail=detail,
        output_tail=_tail(output),
        command=[],
    )


CHECKS: list[CheckSpec] = [
    CheckSpec(
        check_id="offline_doctor",
        label="Environment & provider-key checks (doctor, offline)",
        category="Environment",
        description="Python version, configured keys (masked), models.yaml, secret scan. "
        "Exactly `warden doctor` without --live.",
        run_type="doctor_offline",
        is_live=False,
        timeout_s=30.0,
        run=_check_offline_doctor,
    ),
    CheckSpec(
        check_id="ledger_verify",
        label="Audit ledger integrity",
        category="Governance",
        description="Recomputes the hash chain and anchor file. Exactly `warden ledger verify`.",
        run_type="ledger_verify",
        is_live=False,
        timeout_s=15.0,
        run=_check_ledger_verify,
    ),
    CheckSpec(
        check_id="ingestion",
        label="Ingestion tests",
        category="Data pipeline",
        description="tests/unit/test_ingest_pipeline.py, test_loaders.py, test_evtx_loader.py",
        run_type="test_suite",
        is_live=False,
        timeout_s=120.0,
        run=lambda paths: _run_pytest(
            paths,
            "tests/unit/test_ingest_pipeline.py",
            "tests/unit/test_loaders.py",
            "tests/unit/test_evtx_loader.py",
            timeout_s=120.0,
        ),
    ),
    CheckSpec(
        check_id="normalization_provenance",
        label="Normalization & field-provenance tests",
        category="Data pipeline",
        description="tests/unit/test_provenance.py",
        run_type="test_suite",
        is_live=False,
        timeout_s=60.0,
        run=lambda paths: _run_pytest(paths, "tests/unit/test_provenance.py", timeout_s=60.0),
    ),
    CheckSpec(
        check_id="handle_resolution",
        label="Host & entity-handle resolution tests",
        category="Data pipeline",
        description="tests/unit/test_siem_tools.py, test_tools_case.py",
        run_type="test_suite",
        is_live=False,
        timeout_s=60.0,
        run=lambda paths: _run_pytest(
            paths, "tests/unit/test_siem_tools.py", "tests/unit/test_tools_case.py", timeout_s=60.0
        ),
    ),
    CheckSpec(
        check_id="detection_rules",
        label="Detection-rule tests",
        category="Detection",
        description="tests/unit/test_sigma_runner.py, test_custom_detectors.py, "
        "test_alert_builder.py",
        run_type="test_suite",
        is_live=False,
        timeout_s=90.0,
        run=lambda paths: _run_pytest(
            paths,
            "tests/unit/test_sigma_runner.py",
            "tests/unit/test_custom_detectors.py",
            "tests/unit/test_alert_builder.py",
            timeout_s=90.0,
        ),
    ),
    CheckSpec(
        check_id="playbooks_tools",
        label="Playbook & tool-resolution tests",
        category="Triage pipeline",
        description="tests/unit/test_playbooks.py, test_tool_broker.py, test_planner.py",
        run_type="test_suite",
        is_live=False,
        timeout_s=90.0,
        run=lambda paths: _run_pytest(
            paths,
            "tests/unit/test_playbooks.py",
            "tests/unit/test_tool_broker.py",
            "tests/unit/test_planner.py",
            timeout_s=90.0,
        ),
    ),
    CheckSpec(
        check_id="replay_cassette",
        label="Local-model / replay checks",
        category="Triage pipeline",
        description="tests/unit/test_cassette.py, test_runner_replay.py, test_governance_replay.py",
        run_type="test_suite",
        is_live=False,
        timeout_s=90.0,
        run=lambda paths: _run_pytest(
            paths,
            "tests/unit/test_cassette.py",
            "tests/unit/test_runner_replay.py",
            "tests/unit/test_governance_replay.py",
            timeout_s=90.0,
        ),
    ),
    CheckSpec(
        check_id="bench_preview",
        label="Benchmark-label coverage preview (auto-labels only)",
        category="Evaluation",
        description="How many alerts the deterministic dataset-provenance auto-labeller can "
        "confidently label on its own, with no manual CSV -- read-only, writes nothing.",
        run_type="bench_preview",
        is_live=False,
        timeout_s=30.0,
        run=_check_bench_preview,
    ),
    CheckSpec(
        check_id="evaluation_validation",
        label="Evaluation & benchmark report tests",
        category="Evaluation",
        description="tests/unit/test_bench_builder.py, test_report.py, test_metrics.py",
        run_type="test_suite",
        is_live=False,
        timeout_s=90.0,
        run=lambda paths: _run_pytest(
            paths,
            "tests/unit/test_bench_builder.py",
            "tests/unit/test_report.py",
            "tests/unit/test_metrics.py",
            timeout_s=90.0,
        ),
    ),
    CheckSpec(
        check_id="ui_regression",
        label="UI & end-to-end regression tests",
        category="UI",
        description="tests/unit/test_ui_components.py, tests/integration/test_ui_pages.py",
        run_type="test_suite",
        is_live=False,
        timeout_s=180.0,
        run=lambda paths: _run_pytest(
            paths,
            "tests/unit/test_ui_components.py",
            "tests/integration/test_ui_pages.py",
            timeout_s=180.0,
        ),
    ),
    CheckSpec(
        check_id="full_unit_suite",
        label="Full unit test suite",
        category="Full suite",
        description="tests/unit/ -- every unit test, no network by default. Can take several "
        "minutes.",
        run_type="test_suite",
        is_live=False,
        timeout_s=600.0,
        run=lambda paths: _run_pytest(paths, "tests/unit", timeout_s=600.0),
    ),
    CheckSpec(
        check_id="full_integration_suite",
        label="Full integration test suite",
        category="Full suite",
        description="tests/integration/ -- excludes anything marked `live` by default "
        "(pyproject.toml addopts).",
        run_type="test_suite",
        is_live=False,
        timeout_s=300.0,
        run=lambda paths: _run_pytest(paths, "tests/integration", timeout_s=300.0),
    ),
    CheckSpec(
        check_id="lint",
        label="Lint (ruff check)",
        category="Code quality",
        description="`ruff check .`",
        run_type="lint",
        is_live=False,
        timeout_s=60.0,
        run=lambda paths: _run_tool(
            paths, [sys.executable, "-m", "ruff", "check", "."], timeout_s=60.0
        ),
    ),
    CheckSpec(
        check_id="format_check",
        label="Format check (ruff format --check)",
        category="Code quality",
        description="`ruff format --check .`",
        run_type="lint",
        is_live=False,
        timeout_s=60.0,
        run=lambda paths: _run_tool(
            paths, [sys.executable, "-m", "ruff", "format", "--check", "."], timeout_s=60.0
        ),
    ),
    CheckSpec(
        check_id="typecheck",
        label="Type check (mypy)",
        category="Code quality",
        description="`mypy src`",
        run_type="typecheck",
        is_live=False,
        timeout_s=120.0,
        run=lambda paths: _run_tool(paths, [sys.executable, "-m", "mypy", "src"], timeout_s=120.0),
    ),
    CheckSpec(
        check_id="provider_live",
        label="Provider live reachability (Gemini / Groq / OpenRouter model lists)",
        category="External (live)",
        description="Makes a real network call to each configured provider's model-list "
        "endpoint -- no generation, no token cost, but not offline. Exactly the live half of "
        "`warden doctor --list-models`.",
        run_type="doctor_live",
        is_live=True,
        timeout_s=30.0,
        run=_check_provider_live,
    ),
]

CHECKS_BY_ID: dict[str, CheckSpec] = {c.check_id: c for c in CHECKS}

SAFE_OFFLINE_CHECK_IDS: tuple[str, ...] = ("offline_doctor", "ledger_verify")


def run_checks(
    paths: WardenPaths, check_ids: list[str], *, history: RunHistoryStore
) -> list[tuple[CheckSpec, CheckOutcome]]:
    """Run each named check in order -- never concurrently, so two checks' subprocesses never see
    the event store or ledger mid-write at the same time. Records one RunRecord per check."""
    results: list[tuple[CheckSpec, CheckOutcome]] = []
    for check_id in check_ids:
        spec = CHECKS_BY_ID[check_id]
        started = datetime.now(UTC)
        outcome = spec.run(paths)
        record_run(
            history,
            run_type=spec.run_type,
            label=spec.label,
            started_at=started,
            status=outcome.status,
            command=outcome.command,
            exit_code=outcome.exit_code,
            detail=outcome.detail,
            output_tail=outcome.output_tail,
        )
        results.append((spec, outcome))
    return results
