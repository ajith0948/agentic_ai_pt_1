"""Isolated synthetic benchmark runner (FINAL LOCAL VS API EVALUATION).

    uv run python scripts/run_synthetic_bench.py prepare --work <dir>
    uv run python scripts/run_synthetic_bench.py arm --work <dir> --arm A
    uv run python scripts/run_synthetic_bench.py report --work <dir>

``prepare`` renders the synthetic benchmark, ingests it into a *temporary project root* (its own
config copy, prompts, event store, ML model copy and enriched-KB copy), runs the real rule engine
and scores the real ML model. ``arm`` runs every alert through the real multi-agent pipeline in a
per-arm copy of that root, so no case, checkpoint, ledger entry, quota counter or index of the real
project is ever opened. ``report`` computes the metrics.

Safety properties, all enforced here rather than assumed:

* the working directory of an arm process is its own temporary root, so ``.env`` is never read and
  ``get_paths()`` resolves inside the sandbox; ambient ``*API_KEY*`` variables are removed;
* only synthetic content exists in the sandbox -- the logs are rendered by
  ``warden.eval.synthetic_bench`` and hosts/users are the repository's synthetic asset inventory;
* a cloud key is injected into the arm environment only for an API arm, only after the availability
  gate has passed, and a hard cap on cloud calls is enforced by the quota ledger of the arm itself;
* ``WARDEN_WORKER_ENABLED`` stays ``false``;
* an arm routes each role to exactly ONE hop with no fallback, so a provider outage fails closed to
  ``needs_human`` instead of silently falling through to another provider.

Arm routes are derived from the ``baseline`` chain already in ``config/models.yaml`` (by provider
and rank), so no model id appears in this file (CLAUDE.md rule 5).
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import ctypes
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

# arm -> role -> (provider, rank among that provider's entries in the baseline chain)
ARM_ROUTES: dict[str, dict[str, tuple[str, int]]] = {
    "A": {},
    "B": {"behavioral_analyst": ("gemini", 0), "adjudicator": ("gemini", 0)},
    "B-lite": {"behavioral_analyst": ("gemini", 1), "adjudicator": ("gemini", 1)},
    "C": {
        "field_analyst": ("gemini", 1),
        "behavioral_analyst": ("gemini", 1),
        "adjudicator": ("gemini", 1),
    },
}
SENSOR_KEY_RULES = (
    '  - {source: json, path_glob: "EventID", tier: 0}\n'
    '  - {source: json, path_glob: "Computer", tier: 0}\n'
    '  - {source: json, path_glob: "Channel", tier: 0}\n'
)
LOW_MEMORY_GB = 0.4
RESULTS_DIR = "results"


# ------------------------------------------------------------------------------------ helpers


def free_memory_gb() -> float:
    class Status(ctypes.Structure):
        _fields_ = (
            ("length", ctypes.c_ulong),
            ("load", ctypes.c_ulong),
            ("total_phys", ctypes.c_ulonglong),
            ("avail_phys", ctypes.c_ulonglong),
            ("total_page", ctypes.c_ulonglong),
            ("avail_page", ctypes.c_ulonglong),
            ("total_virtual", ctypes.c_ulonglong),
            ("avail_virtual", ctypes.c_ulonglong),
            ("avail_ext", ctypes.c_ulonglong),
        )

    status = Status()
    status.length = ctypes.sizeof(Status)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))  # type: ignore[attr-defined]
    return float(status.avail_phys) / 1024**3


def read_env_values(*names: str) -> dict[str, str]:
    """Selected values from the repository's ``.env`` (never printed)."""
    from dotenv import dotenv_values

    values = dotenv_values(REPO / ".env")
    return {name: str(values[name]) for name in names if values.get(name)}


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((json.dumps(payload, indent=2, default=str) + "\n").encode("utf-8"))


def sandbox_paths(root: Path) -> Any:
    from warden.paths import WardenPaths

    return WardenPaths(root=root, data=root / "data", approver_key_dir=root / "keys")


# ------------------------------------------------------------------------------------- prepare


def build_root(root: Path) -> None:
    """A minimal, self-contained project root: marker, config, prompts and read-only data copies."""
    root.mkdir(parents=True)
    (root / "pyproject.toml").write_text('[project]\nname = "warden"\n', encoding="utf-8")
    shutil.copytree(REPO / "config", root / "config")
    shutil.copytree(REPO / "prompts", root / "prompts")
    provenance = root / "config" / "field_provenance.yaml"
    text = provenance.read_text(encoding="utf-8")
    assert "rules:\n" in text
    provenance.write_text(text.replace("rules:\n", "rules:\n" + SENSOR_KEY_RULES, 1), "utf-8")
    data = root / "data"
    shutil.copytree(REPO / "data" / "ml", data / "ml")
    shutil.copytree(REPO / "data" / "kb_local_enriched", data / "kb_local_enriched")
    (data / "kb").mkdir(parents=True)
    shutil.copy2(REPO / "data" / "kb" / "chunks.jsonl", data / "kb" / "chunks.jsonl")


def prepare(work: Path, *, force: bool) -> None:
    from warden.detection.alert_builder import run_detection
    from warden.detection.families import load_families
    from warden.detection.sigma_runner import load_rules
    from warden.eval.synthetic_bench import SSH_YEAR, build_benchmark, write_benchmark
    from warden.governance.detection_history import DetectionHistoryStore, record_detection_run
    from warden.ingest.event_store import EventStore
    from warden.ingest.loaders.apache_loader import load_apache
    from warden.ingest.loaders.json_loader import load_json
    from warden.ingest.loaders.ssh_loader import load_ssh
    from warden.ingest.normalize import normalise_records
    from warden.ingest.provenance import load_provenance
    from warden.ml.infer import load_model, score_alert, score_events
    from warden.models.synthetic_bench import LOG_FILES

    if work.exists():
        if not force:
            raise SystemExit(f"{work} already exists; pass --force to rebuild it")
        shutil.rmtree(work)
    root = work / "base"
    build_root(root)
    paths = sandbox_paths(root)
    bench = build_benchmark()
    logs = work / "logs"
    write_benchmark(bench, logs)

    provenance = load_provenance(paths.config / "field_provenance.yaml")
    loaders = {
        LOG_FILES["sysmon"]: load_json,
        LOG_FILES["ssh"]: lambda p: load_ssh(p, year=SSH_YEAR),
        LOG_FILES["apache"]: load_apache,
    }
    records = []
    hashes = {}
    malformed = 0
    for name, loader in loaders.items():
        result = loader(logs / name)
        records.extend(result.records)
        malformed += result.malformed
        hashes[name] = hashlib.sha256((logs / name).read_bytes()).hexdigest()
    store = EventStore(paths.warden_db)
    events = normalise_records(records, config=provenance, source_sha256=hashes)
    store.insert_events(events)

    started = datetime.now(UTC)
    run = run_detection(
        store,
        load_rules(paths.config / "sigma"),
        families=load_families(paths.config / "alert_families.yaml"),
    )
    written = store.store_alerts(run.alerts)
    record_detection_run(
        DetectionHistoryStore(paths.detection_runs_file),
        started_at=started,
        rule_results=run.results,
        total_hits=run.hits,
        alerts_written=written,
        duplicate_hits_folded=max(run.hits - written, 0),
    )

    owner = bench.event_owner()
    by_id = {s.scenario_id: s for s in bench.scenarios}
    model = load_model(paths)
    alerts_out = []
    unmapped = []
    for alert in run.alerts:
        scenario_ids = {owner[e] for e in alert.trigger_event_ids if e in owner}
        if len(scenario_ids) != 1:
            unmapped.append(alert.alert_id)
            continue
        scenario = by_id[next(iter(scenario_ids))]
        ml = score_alert(model, store, alert)
        alerts_out.append(
            {
                "alert_id": alert.alert_id,
                "scenario_id": scenario.scenario_id,
                "label": scenario.label,
                "rule_title": alert.rule_title,
                "host": alert.host,
                "first_seen": alert.first_seen.isoformat(),
                "trigger_event_ids": list(alert.trigger_event_ids),
                "ml_outcome": ml.outcome,
                "ml_flagged": ml.flagged_event_count,
                "ml_error": ml.error,
            }
        )
    event_scores = []
    scores = score_events(model, events) if model is not None else []
    for normalized, score in zip(events, scores, strict=False):
        scenario = by_id[owner[normalized.event_id]]
        event_scores.append(
            {
                "event_id": normalized.event_id,
                "scenario_id": scenario.scenario_id,
                "label": scenario.label,
                "kind": scenario.kind,
                "ml_is_anomaly": score.is_anomaly,
                "ml_score": score.anomaly_score,
            }
        )
    write_json(
        work / "truth.json",
        {
            "created": datetime.now(UTC).isoformat(),
            "malformed_lines": malformed,
            "events_stored": len(events),
            "rules_run": len(run.results),
            "rule_errors": [r.title for r in run.results if r.error],
            "scenarios": [json.loads(s.model_dump_json()) for s in bench.scenarios_in_file_order()],
            "alerts": sorted(alerts_out, key=lambda a: a["first_seen"]),
            "unmapped_alerts": unmapped,
            "events": event_scores,
        },
    )
    kinds = Counter(a["label"] for a in alerts_out)
    print(
        f"events={len(events)} alerts={len(alerts_out)} by label={dict(kinds)} unmapped={unmapped}"
    )


# ----------------------------------------------------------------------------------------- arm


def apply_arm_config(root: Path, arm: str) -> None:
    """Route the arm's roles to exactly one baseline-chain hop each, and list that provider for
    the stage in the provider policy (the documented two-step hybrid change)."""
    routes = ARM_ROUTES[arm]
    if not routes:
        return
    models_path = root / "config" / "models.yaml"
    models = yaml.safe_load(models_path.read_text(encoding="utf-8"))
    policy_path = root / "config" / "provider_policy.yaml"
    policy = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    baseline = models["roles"]["baseline"]
    for role, (provider, rank) in routes.items():
        hops = [hop for hop in baseline if hop["provider"] == provider]
        models["roles"][role] = [copy.deepcopy(hops[rank])]
        stage = policy["stages"][role]
        if provider not in stage:
            stage.append(provider)
    models_path.write_text(yaml.safe_dump(models, sort_keys=False), encoding="utf-8")
    policy_path.write_text(yaml.safe_dump(policy, sort_keys=False), encoding="utf-8")


def routed_models(root: Path) -> dict[str, str]:
    models = yaml.safe_load((root / "config" / "models.yaml").read_text(encoding="utf-8"))
    return {
        role: "+".join(f"{hop['provider']}/{hop['model']}" for hop in models["roles"][role])
        for role in ("field_analyst", "behavioral_analyst", "adjudicator")
    }


def cloud_calls_used(llm_db: Path) -> int:
    if not llm_db.exists():
        return 0
    with contextlib.closing(sqlite3.connect(llm_db)) as db:
        try:
            row = db.execute("SELECT COUNT(*) FROM llm_calls WHERE provider != 'ollama'").fetchone()
        except sqlite3.OperationalError:
            return 0
    return int(row[0])


def install_paced_budget(cap: int, llm_db: Path) -> None:
    """Replace the quota ledger the runner builds with one that (1) waits for an empty per-minute
    bucket instead of failing the route, so a provider's published rpm paces the run rather than
    failing alerts for reasons that say nothing about the model, and (2) refuses every cloud call
    beyond ``cap``. rpd/tpm/tpd exhaustion is NOT waited out: it fails closed like production."""
    from warden.graph import runner
    from warden.llm.budget import Budget, QuotaExceeded

    class PacedBudget(Budget):
        def reserve(self, route: Any, *, tokens: int) -> None:
            if route.provider != "ollama" and cloud_calls_used(llm_db) >= cap:
                raise QuotaExceeded(route.provider, route.model, "benchmark_call_cap")
            deadline = time.monotonic() + 180
            while True:
                try:
                    super().reserve(route, tokens=tokens)
                    return
                except QuotaExceeded as exc:
                    if exc.limit != "rpm" or time.monotonic() > deadline:
                        raise
                    time.sleep(60.0 / max(route.rpm, 1) + 0.5)

    runner.Budget = PacedBudget  # type: ignore[misc,assignment]


def llm_accounting(ledger_entries: list[Any], alert_id: str) -> dict[str, Any]:
    by_role: dict[str, dict[str, Any]] = {}
    for entry in ledger_entries:
        if entry.case_id != alert_id or entry.kind != "llm_call":
            continue
        data = entry.data
        slot = by_role.setdefault(
            str(data["role"]),
            {"calls": 0, "rejected": 0, "tokens": 0, "routes": set(), "latency_ms": 0.0},
        )
        slot["calls"] += 1
        slot["rejected"] += 1 if data["outcome"] == "rejected" else 0
        slot["tokens"] += int(data["tokens"])
        slot["latency_ms"] += float(data["latency_ms"])
        slot["routes"].add(f"{data['provider']}/{data['model']}")
    for slot in by_role.values():
        slot["routes"] = sorted(slot["routes"])
        slot["latency_ms"] = round(slot["latency_ms"], 1)
    return by_role


def needs_human_for(agent: str, gate_outcome: str | None) -> bool:
    """The test ``combined_view._case_needs_human`` applies to a persisted case, applied to the
    live state: the investigation's own human-verification outcome, else the gate's decision, else
    fail closed unless the investigation reached a definite outcome."""
    if agent == "human_verification_required":
        return True
    if gate_outcome is not None:
        return gate_outcome == "needs_human"
    return agent not in ("detected", "not_detected")


def outcome_record(
    alert: dict[str, Any],
    state: dict[str, Any] | None,
    *,
    duration_s: float,
    accounting: dict[str, Any],
    detail: str | None,
) -> dict[str, Any]:
    from warden.governance.outcomes import multi_agent_outcome
    from warden.ui.combined_view import _final_verdict

    crashed = state is None
    verdict = None if state is None else state.get("verdict")
    verification = None if state is None else state.get("verification")
    gate = None if state is None else state.get("gate")
    errors = [] if state is None else (state.get("errors") or [])
    fast_path = None if state is None else state.get("fast_path")
    agent = "error" if state is None else multi_agent_outcome(state)
    raw = None if verdict is None else verdict.verdict
    ml = alert["ml_outcome"]
    gate_outcome = None if gate is None else gate.outcome
    if crashed:
        final = "investigation_failed"
    else:
        final, _ = _final_verdict(
            multi_agent_outcome=agent,
            raw_verdict=raw,
            ml_outcome=ml,
            needs_human=needs_human_for(agent, gate_outcome),
        )
    outcome = {
        "alert_id": alert["alert_id"],
        "scenario_id": alert["scenario_id"],
        "label": alert["label"],
        "rule_title": alert["rule_title"],
        "host": alert["host"],
        "ml_outcome": ml,
        "agent_outcome": agent,
        "raw_verdict": raw,
        "verification_ok": None if verification is None else verification.ok,
        "gate_outcome": gate_outcome,
        "final_verdict": final,
        "paused_for_approval": bool(state and "__interrupt__" in state),
        "fast_path_suppressed": bool(fast_path is not None and fast_path.suppressed),
        "error_types": [e.error_type for e in errors],
        "duration_s": round(duration_s, 2),
        "llm_calls": sum(slot["calls"] for slot in accounting.values()),
        "total_tokens": sum(slot["tokens"] for slot in accounting.values()),
        "crashed": crashed,
        "detail": detail,
    }
    extras = {
        "llm": accounting,
        "node_errors": [{"node": e.node, "type": e.error_type, "msg": e.message} for e in errors],
        "verification_errors": []
        if verification is None
        else [json.loads(e.model_dump_json()) for e in verification.errors][:8],
        "confidence": None if verdict is None else verdict.confidence,
        "severity": None if verdict is None else verdict.severity,
        "techniques": [] if verdict is None else list(verdict.attack_techniques),
        "claims": 0 if verdict is None else len(verdict.claims),
        "timings": {} if state is None else dict(state.get("timings", {})),
    }
    return {"outcome": outcome, "extras": extras}


def run_arm(work: Path, arm: str, *, limit: int | None, cloud_cap: int, note: str) -> None:
    truth = json.loads((work / "truth.json").read_text(encoding="utf-8"))
    alerts = truth["alerts"][:limit] if limit else truth["alerts"]
    root = work / f"arm_{arm}"
    if not root.exists():
        shutil.copytree(work / "base", root)
        apply_arm_config(root, arm)
    cloud = bool(ARM_ROUTES[arm])
    results = root / RESULTS_DIR / "results.jsonl"
    results.parent.mkdir(parents=True, exist_ok=True)
    done = (
        {
            json.loads(line)["outcome"]["alert_id"]
            for line in results.read_text("utf-8").splitlines()
        }
        if results.exists()
        else set()
    )

    # ---- isolate this process BEFORE importing anything that reads settings or paths
    for name in [n for n in os.environ if "API_KEY" in n.upper()]:
        del os.environ[name]
    kb = read_env_values("WARDEN_KB_LOCAL_INDEX")
    os.environ.update(
        {
            "WARDEN_DATA_DIR": str(root / "data"),
            "WARDEN_WORKER_ENABLED": "false",
            "WARDEN_KB_LOCAL_ONLY": "true",
            "WARDEN_KB_LOCAL_INDEX": kb.get("WARDEN_KB_LOCAL_INDEX", "enriched"),
        }
    )
    if cloud:
        key = read_env_values("GEMINI_API_KEY").get("GEMINI_API_KEY")
        if not key:
            raise SystemExit("API arm requested but no Gemini key is configured")
        os.environ["GEMINI_API_KEY"] = key
    os.chdir(root)

    from warden.governance.audit_ledger import AuditLedger
    from warden.governance.provider_policy import assess_provider_routes
    from warden.graph import runner
    from warden.models.state import RunConfig
    from warden.paths import get_paths, reset_caches
    from warden.settings import get_settings

    reset_caches()
    paths = get_paths()
    assert paths.root == root.resolve(), paths
    assert paths.data == (root / "data").resolve(), paths
    assert get_settings().warden_worker_enabled is False
    install_paced_budget(cloud_cap, paths.llm_db)

    assessment = assess_provider_routes(get_settings(), paths)
    print(f"arm {arm} routes: {routed_models(root)}")
    print(f"provider assessment ok={assessment.ok} reasons={assessment.reasons}")
    if not assessment.ok:
        raise SystemExit("arm configuration refused by the provider policy preflight")

    config = RunConfig(config_name=f"synthetic-{arm}", cassette_mode="live")
    ledger = AuditLedger(paths.ledger_file)
    write_json(
        root / RESULTS_DIR / "arm.json",
        {
            "arm": arm,
            "routes": routed_models(root),
            "cloud_cap": cloud_cap,
            "note": note,
            "started": datetime.now(UTC).isoformat(),
        },
    )
    for index, alert in enumerate(alerts, start=1):
        if alert["alert_id"] in done:
            continue
        waited = 0
        while free_memory_gb() < LOW_MEMORY_GB and waited < 600:
            print(f"low memory ({free_memory_gb():.2f} GB free); waiting", flush=True)
            time.sleep(30)
            waited += 30
        if free_memory_gb() < LOW_MEMORY_GB:
            print("memory stayed low; stopping cleanly so the arm can be resumed")
            return
        if cloud and cloud_calls_used(paths.llm_db) >= cloud_cap:
            print(f"cloud call cap {cloud_cap} reached; stopping")
            return
        started = time.perf_counter()
        state: dict[str, Any] | None
        detail: str | None = None
        try:
            runner.reset_checkpoint(alert["alert_id"])
            state = runner.start(alert["alert_id"], config)
        except Exception as exc:
            state, detail = None, f"{type(exc).__name__}: {str(exc)[:300]}"
        duration = time.perf_counter() - started
        accounting = llm_accounting(ledger.read_all(), alert["alert_id"])
        record = outcome_record(
            alert, state, duration_s=duration, accounting=accounting, detail=detail
        )
        with results.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, default=str) + "\n")
        out = record["outcome"]
        print(
            f"[{index}/{len(alerts)}] {alert['scenario_id']:<38} {alert['label']:<9} "
            f"agent={out['agent_outcome']:<27} final={out['final_verdict']:<27} "
            f"gate={out['gate_outcome']} {duration:6.1f}s cloud={cloud_calls_used(paths.llm_db)}",
            flush=True,
        )


# ---------------------------------------------------------------------------------------- main


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p_prepare = sub.add_parser("prepare")
    p_prepare.add_argument("--work", type=Path, required=True)
    p_prepare.add_argument("--force", action="store_true")
    p_arm = sub.add_parser("arm")
    p_arm.add_argument("--work", type=Path, required=True)
    p_arm.add_argument("--arm", choices=sorted(ARM_ROUTES), required=True)
    p_arm.add_argument("--limit", type=int)
    p_arm.add_argument("--cloud-cap", type=int, default=0)
    p_arm.add_argument("--note", default="")
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args.work.resolve(), force=args.force)
    elif args.command == "arm":
        run_arm(
            args.work.resolve(),
            args.arm,
            limit=args.limit,
            cloud_cap=args.cloud_cap,
            note=args.note,
        )


if __name__ == "__main__":
    main()
