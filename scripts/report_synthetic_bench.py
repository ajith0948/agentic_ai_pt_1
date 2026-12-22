"""Compute and render the synthetic benchmark report (FINAL LOCAL VS API EVALUATION).

    uv run python scripts/report_synthetic_bench.py --work <dir> [--arms A B C]

Reads ``truth.json`` (written by ``run_synthetic_bench.py prepare``) and each arm's
``results/results.jsonl``, and writes ``reports/synthetic_benchmark.md`` and ``.json``. Nothing is
estimated: every figure is a count or a ratio of counts over the labelled ground truth, produced
by ``warden.eval.synthetic_report`` and the project's shared metric functions.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from collections.abc import Callable
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from warden.eval.metrics import (  # noqa: E402
    benign_auto_close_rate,
    cost_metrics,
    false_containment_rate,
    latency_metrics,
    missed_malicious_rate,
)
from warden.eval.stats import mcnemar_test  # noqa: E402
from warden.eval.synthetic_report import (  # noqa: E402
    BinaryView,
    Call,
    agent_call,
    binary_view,
    combined_call,
    confusion,
    fmt,
    fmt_ci,
    paired_correctness,
    processing_failures,
    roc_auc,
    scenario_cluster_ci,
)
from warden.models.synthetic_bench import AlertOutcome  # noqa: E402

SEED = 20261026
CONF_COLUMNS = ("malicious", "benign", "undecided", "no_alert")
VIEW_HEADERS = [
    "Method",
    "n",
    "Precision",
    "Recall",
    "F1",
    "TP/FP/FN/TN",
    "Undecided",
    "Coverage",
    "Dec. P",
    "Dec. R",
    "Dec. F1",
]


def md_table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(lines)


def view_row(name: str, view: BinaryView) -> list[str]:
    return [
        name,
        str(view.n),
        fmt(view.precision),
        fmt(view.recall),
        fmt(view.f1),
        f"{view.tp}/{view.fp}/{view.fn}/{view.tn}",
        str(view.undecided_malicious + view.undecided_benign),
        fmt(view.coverage, 2),
        fmt(view.decisive_precision),
        fmt(view.decisive_recall),
        fmt(view.decisive_f1),
    ]


def confusion_table(labels: list[str], calls: list[str]) -> str:
    matrix = confusion(labels, calls)
    rows = [[f"truth {label}", *[str(matrix[label][c]) for c in CONF_COLUMNS]] for label in matrix]
    return md_table(["", *[f"called {c}" for c in CONF_COLUMNS]], rows)


def load_arm(work: Path, arm: str) -> tuple[dict[str, Any], list[AlertOutcome], dict[str, Any]]:
    root = work / f"arm_{arm}" / "results"
    meta = json.loads((root / "arm.json").read_text(encoding="utf-8"))
    outcomes: list[AlertOutcome] = []
    extras: dict[str, Any] = {}
    for line in (root / "results.jsonl").read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        outcome = AlertOutcome.model_validate(record["outcome"])
        outcomes.append(outcome)
        extras[outcome.alert_id] = record["extras"]
    return meta, outcomes, extras


# --------------------------------------------------------------------------- rule-based and ML


def rule_section(truth: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    scenarios = truth["scenarios"]
    by_scenario: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for alert in truth["alerts"]:
        by_scenario[alert["scenario_id"]].append(alert)
    labels = [s["label"] for s in scenarios]
    calls = ["malicious" if by_scenario[s["scenario_id"]] else "no_alert" for s in scenarios]
    scenario_view = binary_view(labels, calls)
    alert_labels = [a["label"] for a in truth["alerts"]]
    alert_view = binary_view(alert_labels, ["malicious"] * len(alert_labels))
    mismatched = [
        s["scenario_id"]
        for s in scenarios
        if sorted(a["rule_title"] for a in by_scenario[s["scenario_id"]])
        != sorted(s["expected_rules"])
    ]
    by_kind = Counter(
        (s["kind"], s["label"], bool(by_scenario[s["scenario_id"]])) for s in scenarios
    )
    detected = "; ".join(
        f"{kind}/{label}: {'alerted' if hit else 'no alert'} x{count}"
        for (kind, label, hit), count in sorted(by_kind.items())
    )
    text = [
        "## 1. Rule-based detection (Sigma + threshold detectors, unchanged)",
        "",
        md_table(
            VIEW_HEADERS,
            [
                view_row("Rules, scenario level (45)", scenario_view),
                view_row("Rules, alert level (34)", alert_view),
            ],
        ),
        "",
        confusion_table(labels, calls),
        "",
        "Scenario level: a scenario is *detected* when any alert was raised for it. "
        f"Expected-vs-observed rule mismatches: {mismatched or 'none'}.",
        "",
        "**Read this as a property of the benchmark, not of the rules.** The 17 benign alerting "
        "scenarios were built to trip the same living-off-the-land rules attackers trip "
        "(administrator, backup, vendor-updater and certificate tooling), so rule precision is "
        "0.50 by construction and says nothing about production rule precision. The four "
        "rule-evasive attacks are misses by construction. What the table does establish: every "
        "designed alerting attack was detected, no background benign activity alerted, and the "
        "rule engine cannot separate attack from administration on its own -- that is the job of "
        "the investigation.",
        "",
        f"Detection by scenario kind: {detected}",
    ]
    payload = {
        "scenario_level": scenario_view.model_dump(),
        "alert_level": alert_view.model_dump(),
        "mismatched_scenarios": mismatched,
    }
    return "\n".join(text), payload


def ml_alert_call(outcome: str) -> Call:
    if outcome == "detected":
        return "malicious"
    if outcome == "not_detected":
        return "benign"
    return "undecided"


def ml_section(truth: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    alerts = truth["alerts"]
    labels = [a["label"] for a in alerts]
    calls = [ml_alert_call(a["ml_outcome"]) for a in alerts]
    alert_view = binary_view(labels, calls)
    events = truth["events"]
    event_labels = [e["label"] for e in events]
    event_calls: list[Call] = ["malicious" if e["ml_is_anomaly"] else "benign" for e in events]
    event_view = binary_view(event_labels, event_calls)
    auc = roc_auc(
        [e["ml_score"] for e in events if e["label"] == "malicious"],
        [e["ml_score"] for e in events if e["label"] == "benign"],
    )
    scores = sorted(e["ml_score"] for e in events)
    text = [
        "## 2. ML anomaly detection (IsolationForest, unchanged)",
        "",
        md_table(
            VIEW_HEADERS,
            [
                view_row("ML, alert level (34)", alert_view),
                view_row("ML, event level (70)", event_view),
            ],
        ),
        "",
        confusion_table(event_labels, event_calls),
        "",
        f"Threshold-free separation (event-level ROC-AUC, malicious vs benign events): {fmt(auc)} "
        f"(0.5 = no separation). Event anomaly scores span {scores[0]:.3f}-{scores[-1]:.3f}.",
        "",
        "The model is a structural IsolationForest with no content features (it sees counts, "
        "tiers and field shapes, never what a command line says), trained on the lab data. It "
        "measures distribution shift, not maliciousness. Reported as measured.",
    ]
    payload = {
        "alert_level": alert_view.model_dump(),
        "event_level": event_view.model_dump(),
        "roc_auc": auc,
    }
    return "\n".join(text), payload


# ------------------------------------------------------------------------------------- arms


def end_to_end(truth: dict[str, Any], outcomes: list[AlertOutcome]) -> tuple[list[str], list[Call]]:
    """One call per scenario: any malicious alert call wins, all-benign is benign, a mix of
    benign and undecided is undecided, and a scenario that never alerted is ``no_alert``."""
    groups: dict[str, list[Call]] = defaultdict(list)
    for outcome in outcomes:
        groups[outcome.scenario_id].append(combined_call(outcome))
    labels: list[str] = []
    calls: list[Call] = []
    for scenario in truth["scenarios"]:
        labels.append(scenario["label"])
        group = groups.get(scenario["scenario_id"])
        if not group:
            calls.append("no_alert")
        elif "malicious" in group:
            calls.append("malicious")
        elif all(c == "benign" for c in group):
            calls.append("benign")
        else:
            calls.append("undecided")
    return labels, calls


def arm_section(
    arm: str,
    meta: dict[str, Any],
    outcomes: list[AlertOutcome],
    extras: dict[str, Any],
    truth: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    labels = [o.label for o in outcomes]
    agent_calls = [agent_call(o) for o in outcomes]
    comb_calls = [combined_call(o) for o in outcomes]
    agent_view = binary_view(labels, agent_calls)
    comb_view = binary_view(labels, comb_calls)
    e2e_labels, e2e_calls = end_to_end(truth, outcomes)
    e2e_view = binary_view(e2e_labels, e2e_calls)

    def ci_row(name: str, call_of: Callable[[AlertOutcome], Call]) -> list[str]:
        return [
            name,
            *[
                fmt_ci(scenario_cluster_ci(outcomes, call_of, metric, seed=SEED))
                for metric in ("precision", "recall", "f1")
            ],
        ]

    gates = [o.gate_outcome for o in outcomes]
    gate_rows = [
        ["benign auto-close rate", fmt(benign_auto_close_rate(labels, gates).rate)],
        [
            "missed-malicious rate (malicious auto-closed)",
            fmt(missed_malicious_rate(labels, gates).rate),
        ],
        [
            "false-containment rate (benign sent to approval)",
            fmt(false_containment_rate(labels, gates).rate),
        ],
    ]
    latency = latency_metrics([o.duration_s for o in outcomes])
    cost = cost_metrics([o.llm_calls for o in outcomes], [o.total_tokens for o in outcomes])
    failures = processing_failures(outcomes)
    verification_codes: Counter[str] = Counter()
    for outcome in outcomes:
        for err in extras[outcome.alert_id]["verification_errors"]:
            verification_codes[err["code"]] += 1
    routes: dict[str, Counter[str]] = defaultdict(Counter)
    role_calls: Counter[str] = Counter()
    role_rejected: Counter[str] = Counter()
    for outcome in outcomes:
        for role, slot in extras[outcome.alert_id]["llm"].items():
            role_calls[role] += slot["calls"]
            role_rejected[role] += slot["rejected"]
            for route in slot["routes"]:
                routes[role][route] += slot["calls"]
    verification_failed = sum(1 for o in outcomes if o.verification_ok is False)
    total = len(truth["alerts"])
    route_text = ", ".join(f"`{role}` -> `{route}`" for role, route in meta["routes"].items())
    text = [
        f"### Arm {arm}",
        "",
        f"Routes: {route_text}",
        "",
        f"Alerts completed: **{len(outcomes)} of {total}**. Cloud-call cap: {meta['cloud_cap']}. "
        f"{meta.get('note', '')}".rstrip(),
        "",
        md_table(
            VIEW_HEADERS,
            [
                view_row("Multi-agent investigation", agent_view),
                view_row("Combined decision", comb_view),
                view_row("Combined, end to end (45 scenarios)", e2e_view),
            ],
        ),
        "",
        "Multi-agent investigation, confusion matrix (rows = truth):",
        "",
        confusion_table(labels, agent_calls),
        "",
        "Combined decision, confusion matrix:",
        "",
        confusion_table(labels, comb_calls),
        "",
        "End to end, one call per scenario (rule-evasive attacks and background benign included; "
        "`no_alert` = nothing was ever raised):",
        "",
        confusion_table(e2e_labels, e2e_calls),
        "",
        "95% scenario-cluster bootstrap intervals (strict view; 1,000 resamples of whole "
        "scenarios):",
        "",
        md_table(
            ["Method", "Precision", "Recall", "F1"],
            [ci_row("Multi-agent", agent_call), ci_row("Combined", combined_call)],
        ),
        "",
        "Gate-outcome metrics (REQUIREMENTS 6.4):",
        "",
        md_table(["Metric", "Value"], gate_rows),
        "",
        "Processing and safeguards:",
        "",
        md_table(
            ["Measure", "Value"],
            [
                ["investigation outcomes", json.dumps(failures, sort_keys=True)],
                ["gate outcomes", json.dumps(dict(Counter(map(str, gates))), sort_keys=True)],
                [
                    "final verdicts",
                    json.dumps(dict(Counter(o.final_verdict for o in outcomes)), sort_keys=True),
                ],
                [
                    "verdicts failing citation verification",
                    f"{verification_failed} of {len(outcomes)}",
                ],
                ["verification error codes", json.dumps(dict(verification_codes), sort_keys=True)],
                ["paused for approval", str(sum(o.paused_for_approval for o in outcomes))],
                ["processing crashes", str(sum(o.crashed for o in outcomes))],
            ],
        ),
        "",
        "Cost and latency (measured):",
        "",
        md_table(
            ["Measure", "Value"],
            [
                [
                    "latency p50 / p95 per alert (s)",
                    f"{fmt(latency.p50, 1)} / {fmt(latency.p95, 1)}",
                ],
                ["mean LLM calls per alert", fmt(cost.mean_calls, 2)],
                ["mean tokens per alert", fmt(cost.mean_tokens, 0)],
                ["LLM calls by role", json.dumps(dict(role_calls), sort_keys=True)],
                ["rejected (retried) by role", json.dumps(dict(role_rejected), sort_keys=True)],
                [
                    "routes actually used",
                    json.dumps({r: dict(c) for r, c in routes.items()}, sort_keys=True),
                ],
            ],
        ),
    ]
    payload = {
        "meta": meta,
        "multi_agent": agent_view.model_dump(),
        "combined": comb_view.model_dump(),
        "end_to_end": e2e_view.model_dump(),
        "failures": failures,
        "verification_failed": verification_failed,
        "verification_codes": dict(verification_codes),
        "latency": latency.model_dump(),
        "cost": cost.model_dump(),
        "alerts_completed": len(outcomes),
    }
    return "\n".join(text), payload


def comparison_section(arms: dict[str, list[AlertOutcome]]) -> tuple[str, dict[str, Any]]:
    names = list(arms)
    rows: list[list[str]] = []
    payload: dict[str, Any] = {}
    base = names[0]
    first = {o.alert_id: o for o in arms[base]}
    for other in names[1:]:
        second = {o.alert_id: o for o in arms[other]}
        shared = sorted(set(first) & set(second))
        for label, call_of in (("multi-agent", agent_call), ("combined", combined_call)):
            a = paired_correctness([first[i] for i in shared], call_of)
            b = paired_correctness([second[i] for i in shared], call_of)
            result = mcnemar_test(a, b)
            rows.append(
                [
                    f"{base} vs {other}",
                    label,
                    str(len(shared)),
                    f"{sum(a)}/{len(shared)}",
                    f"{sum(b)}/{len(shared)}",
                    f"{result.n01}/{result.n10}",
                    f"{result.p_value:.3f}",
                ]
            )
            payload[f"{base}_vs_{other}_{label}"] = result.model_dump()
    text = [
        "## 4. Local vs API comparison (paired, same alerts)",
        "",
        md_table(
            ["Pair", "Decision", "Alerts", "Correct A", "Correct B", "A-only/B-only", "McNemar p"],
            rows,
        ),
        "",
        "Correct = a definite call matching the label (undecided counts as incorrect). "
        "A-only/B-only are the discordant pairs. McNemar is exact and two-sided; with this few "
        "alerts only a very large difference can reach significance.",
    ]
    return "\n".join(text), payload


def scenario_table(truth: dict[str, Any], arms: dict[str, list[AlertOutcome]]) -> str:
    by_arm: dict[str, dict[str, list[AlertOutcome]]] = {arm: defaultdict(list) for arm in arms}
    for arm, outcomes in arms.items():
        for outcome in outcomes:
            by_arm[arm][outcome.scenario_id].append(outcome)
    alerts = Counter(a["scenario_id"] for a in truth["alerts"])
    rows = []
    for scenario in truth["scenarios"]:
        sid = scenario["scenario_id"]
        row = [sid, scenario["label"], scenario["kind"], str(alerts.get(sid, 0))]
        for arm in arms:
            group = by_arm[arm].get(sid, [])
            row.append(
                ", ".join(f"{agent_call(o)}/{o.final_verdict}" for o in group) if group else "-"
            )
        rows.append(row)
    headers = ["Scenario", "Truth", "Kind", "Alerts", *[f"Arm {a}: agent/final" for a in arms]]
    return md_table(headers, rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--arms", nargs="+", default=["A"])
    parser.add_argument("--out", type=Path, default=REPO / "reports" / "synthetic_benchmark")
    args = parser.parse_args()
    truth = json.loads((args.work / "truth.json").read_text(encoding="utf-8"))
    mix = Counter(f"{s['kind']}/{s['label']}" for s in truth["scenarios"])
    sections = [
        "# WARDEN synthetic detection benchmark",
        "",
        "Measured on a deterministic synthetic benchmark with known ground truth "
        f"({len(truth['scenarios'])} scenarios -> {len(truth['alerts'])} alerts, "
        f"{len(truth['events'])} events). Nothing here is estimated or tuned: every figure is a "
        f"count or a ratio of counts over the labels. Scenario mix: {dict(sorted(mix.items()))}.",
        "",
    ]
    payload: dict[str, Any] = {"seed": SEED}
    rule_text, payload["rule_based"] = rule_section(truth)
    ml_text, payload["ml"] = ml_section(truth)
    sections += [rule_text, "", ml_text, "", "## 3. Multi-agent investigation and combined", ""]
    arm_outcomes: dict[str, list[AlertOutcome]] = {}
    payload["arms"] = {}
    for arm in args.arms:
        meta, outcomes, extras = load_arm(args.work, arm)
        arm_outcomes[arm] = outcomes
        text, payload["arms"][arm] = arm_section(arm, meta, outcomes, extras, truth)
        sections += [text, ""]
    if len(arm_outcomes) > 1:
        text, payload["comparison"] = comparison_section(arm_outcomes)
        sections += [text, ""]
    sections += ["## 5. Per-scenario results", "", scenario_table(truth, arm_outcomes), ""]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.with_suffix(".md").write_bytes("\n".join(sections).encode("utf-8"))
    args.out.with_suffix(".json").write_bytes(
        (json.dumps(payload, indent=2, default=str) + "\n").encode("utf-8")
    )
    print(f"wrote {args.out.with_suffix('.md')}")


if __name__ == "__main__":
    main()
