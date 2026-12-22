"""``report`` node: the case file, Markdown for people and canonical JSON for machines
(ARCHITECTURE §5.1, §12, §16, TASKS T7.7; M1's own, simpler version is subsumed here).

Raw log bytes are written only where a claim's own evidence has already been verified by
``citation_verifier`` (T7.4): a dropped/unverified claim's citations are never rendered, and nothing
outside a resolved citation's own byte span is ever read from an event's ``raw``. This is not the
same boundary CLAUDE.md rule 1 protects (that one is about privileged LLM prompts) -- a human-facing
case file showing an analyst exactly what a *verified* claim points at is the whole point of §7.2's
byte-anchoring. Every raw value (a citation snippet, an injection finding's own field value) is
rendered inside a fenced code block, mirroring the UI's ``st.code`` convention (§12) so
attacker-controlled text is never interpreted as Markdown formatting.
"""

from __future__ import annotations

from typing import Any

from langchain_core.runnables import RunnableConfig

from warden.agents.base import configured, node
from warden.canonical import canonical_json
from warden.governance.audit_ledger import AuditLedger
from warden.governance.outcomes import build_investigation_record
from warden.models.events import FieldValue, NormalizedEvent
from warden.models.evidence import KBRef
from warden.models.gate import GateDecision, ResolvedCitation
from warden.models.security import InjectionFinding
from warden.models.state import TriageState
from warden.models.verdict import Claim, Verdict


def _attack_url(ref: KBRef) -> str | None:
    """``https://attack.mitre.org/techniques/T1059/001/`` for a sub-technique, ``.../T1027/``
    otherwise. Only ATT&CK has a documented URL pattern (ARCHITECTURE §16); Sigma/ATLAS refs are
    shown by id and source alone."""
    if ref.source != "attack":
        return None
    technique, _, sub = ref.ref_id.upper().partition(".")
    path = f"{technique}/{sub}" if sub else technique
    return f"https://attack.mitre.org/techniques/{path}/"


def _event_snippet(
    events: list[NormalizedEvent], event_id: str | None, span: tuple[int, int] | None
) -> str | None:
    if event_id is None or span is None:
        return None
    event = next((e for e in events if e.event_id == event_id), None)
    if event is None:
        return None
    return event.raw[span[0] : span[1]].decode("utf-8", errors="replace")


def _claim_summary(
    claim: Claim,
    *,
    events: list[NormalizedEvent],
    own_citations: list[ResolvedCitation],
    dropped: bool,
    drop_reasons: list[str],
) -> dict[str, Any]:
    event_citations = [
        {
            "event_id": c.event_id,
            "path": c.path,
            "span": list(c.span) if c.span is not None else None,
            "raw_sha256": c.raw_sha256,
            "snippet": _event_snippet(events, c.event_id, c.span),
        }
        for c in own_citations
        if c.kb_ref is None
    ]
    verified_refs = {c.kb_ref for c in own_citations if c.kb_ref is not None}
    kb_citations = [
        {"ref_id": ref.ref_id, "source": ref.source, "url": _attack_url(ref)}
        for ref in claim.kb_refs
        if ref.ref_id in verified_refs
    ]
    return {
        "claim_id": claim.claim_id,
        "statement": claim.statement,
        "stance": claim.stance,
        "verified": not dropped,
        "drop_reasons": drop_reasons,
        "event_citations": event_citations,
        "kb_citations": kb_citations,
    }


def _claims(state: TriageState) -> list[dict[str, Any]]:
    verdict = state.get("verdict")
    if verdict is None:
        return []
    verification = state.get("verification")
    dropped_ids = set(verification.dropped_claim_ids) if verification is not None else set()
    citations = verification.resolved_citations if verification is not None else []
    drop_reasons: dict[str, list[str]] = {}
    if verification is not None:
        for error in verification.errors:
            if error.claim_id is not None:
                drop_reasons.setdefault(error.claim_id, []).append(f"{error.code}: {error.detail}")
    return [
        _claim_summary(
            claim,
            events=state.get("events", []),
            own_citations=[c for c in citations if c.claim_id == claim.claim_id],
            dropped=claim.claim_id in dropped_ids,
            drop_reasons=drop_reasons.get(claim.claim_id, []),
        )
        for claim in verdict.claims
    ]


def _finding_summary(
    finding: InjectionFinding, *, handles: dict[str, FieldValue]
) -> dict[str, Any]:
    field = handles.get(finding.handle) if finding.handle is not None else None
    return {
        "finding_id": finding.finding_id,
        "handles": finding.handles,
        "detector": finding.detector,
        "rule_id": finding.rule_id,
        "injection_class": finding.injection_class.value,
        "score": finding.score,
        "matched_span": list(finding.matched_span) if finding.matched_span is not None else None,
        "value": field.value if field is not None else None,
    }


def _llm_calls(ledger: AuditLedger, case_id: str) -> list[dict[str, Any]]:
    return [
        {
            "role": entry.data.get("role"),
            "provider": entry.data.get("provider"),
            "model": entry.data.get("model"),
            "template_sha256": entry.data.get("template_sha256"),
            "tokens": entry.data.get("tokens"),
            "latency_ms": entry.data.get("latency_ms"),
            "cached": entry.data.get("cached"),
        }
        for entry in ledger.read_all()
        if entry.case_id == case_id and entry.kind == "llm_call"
    ]


def _gate_summary(gate: GateDecision | None) -> dict[str, Any] | None:
    if gate is None:
        return None
    return {
        "outcome": gate.outcome,
        "evidence_score": gate.evidence_score,
        "policy_version": gate.policy_version,
        "slots": [
            {"slot": s.slot, "weight": s.weight, "score": s.score, "reason": s.reason}
            for s in gate.slots
        ],
        "recommended_actions": [
            {
                "action": a.action,
                "target": a.target_handle,
                "rationale_claim_ids": a.rationale_claim_ids,
            }
            for a in gate.actions
        ],
        "explanation": list(gate.explanation),
    }


def _verdict_summary(verdict: Verdict | None) -> dict[str, Any] | None:
    if verdict is None:
        return None
    return {
        "verdict": verdict.verdict,
        "severity": verdict.severity,
        "confidence": verdict.confidence,
        "attack_techniques": list(verdict.attack_techniques),
        "acknowledged_injections": list(verdict.acknowledged_injections),
    }


def _summary(state: TriageState, ledger: AuditLedger) -> dict[str, Any]:
    alert = state.get("alert")
    taint = state.get("taint")
    handles = state.get("handles", {})
    return {
        "case_id": state["case_id"],
        "verdict": _verdict_summary(state.get("verdict")),
        "gate": _gate_summary(state.get("gate")),
        "claims": _claims(state),
        "investigation": build_investigation_record(state, ledger).model_dump(mode="json"),
        "alert": alert.model_dump(mode="json") if alert is not None else None,
        "sentinel": None
        if taint is None
        else {
            "classifier_available": taint.classifier_available,
            "tainted_handles": sorted(taint.tainted_handles),
            "findings": [_finding_summary(f, handles=handles) for f in taint.findings],
        },
        "approvals": [
            {
                "action": a.action,
                "target": a.target,
                "approver_id": a.approver_id,
                "decision": a.decision,
                "ts": a.ts.isoformat(),
            }
            for a in state.get("approvals", [])
        ],
        "executed_actions": [
            {
                "action": r.action,
                "target": r.target,
                "status": r.status,
                "detail": r.detail,
                "approval_nonce": r.approval_nonce,
            }
            for r in state.get("executed_actions", [])
        ],
        "llm_calls": _llm_calls(ledger, state["case_id"]),
        "errors": [
            {"node": error.node, "error_type": error.error_type, "message": error.message}
            for error in state.get("errors", [])
        ],
        "timings": {name: round(value, 6) for name, value in state.get("timings", {}).items()},
    }


def _slot_table(slots: list[dict[str, Any]]) -> list[str]:
    lines = ["| Slot | Weight | Score | Reason |", "|---|---|---|---|"]
    lines += [
        f"| {s['slot']} | {s['weight']:.2f} | {s['score']:.2f} | {s['reason']} |" for s in slots
    ]
    return lines


def _claim_lines(claim: dict[str, Any]) -> list[str]:
    status = "verified" if claim["verified"] else "**dropped, not verified**"
    lines = [
        f"### {claim['claim_id']} ({status})",
        f"- Statement: {claim['statement']}",
        f"- Stance: {claim['stance']}",
    ]
    for reason in claim["drop_reasons"]:
        lines.append(f"- Reason: {reason}")
    for citation in claim["event_citations"]:
        lines.append(
            f"- Event `{citation['event_id']}`, field `{citation['path']}`, "
            f"span {citation['span']}, sha256 `{citation['raw_sha256']}`:"
        )
        if citation["snippet"] is not None:
            lines += ["  ```", f"  {citation['snippet']}", "  ```"]
    for kb in claim["kb_citations"]:
        label = f"{kb['source']}:{kb['ref_id']}"
        lines.append(f"- [{label}]({kb['url']})" if kb["url"] else f"- {label}")
    lines.append("")
    return lines


def _finding_lines(finding: dict[str, Any]) -> list[str]:
    span_suffix = f", matched span {finding['matched_span']}" if finding["matched_span"] else ""
    lines = [
        f"- `{finding['finding_id']}`: class {finding['injection_class']}, "
        f"detector {finding['detector']}, handles {', '.join(finding['handles'])}{span_suffix}"
    ]
    if finding["value"] is not None:
        lines += ["  ```", f"  {finding['value']}", "  ```"]
    return lines


def _markdown(summary: dict[str, Any]) -> str:
    gate = summary["gate"]
    verdict = summary["verdict"]
    lines = [
        f"# Case {summary['case_id']}",
        "",
        f"**Outcome:** {gate['outcome'] if gate else 'none'}",
    ]
    if verdict is not None:
        lines.append(
            f"**Verdict:** {verdict['verdict']} ({verdict['severity']}, "
            f"confidence {verdict['confidence']:.2f})"
        )
    else:
        lines.append("**Verdict:** no adjudication yet, so this case stays open for a person.")
    if gate is not None:
        lines.append(f"**Evidence score (E_d):** {gate['evidence_score']:.2f}")
    lines.append("")

    alert = summary["alert"]
    if alert is not None:
        lines += [
            "## Alert",
            f"- Rule: {alert['rule_title']} (`{alert['rule_id']}`), level {alert['rule_level']}",
            f"- Family: {alert['family']}",
            f"- Host: {alert['host']}",
            f"- Window: {alert['first_seen']} to {alert['last_seen']}",
            f"- Trigger events: {len(alert['trigger_event_ids'])}; "
            f"context events: {len(alert['context_event_ids'])}",
            "",
        ]

    if gate is not None:
        lines += ["## Evidence score slots", *_slot_table(gate["slots"]), ""]
        lines += ["## Recommended actions"]
        if gate["recommended_actions"]:
            lines += [
                f"- `{a['action']}` on `{a['target']}` "
                f"(claims: {', '.join(a['rationale_claim_ids'])})"
                for a in gate["recommended_actions"]
            ]
        else:
            lines.append("- none")
        lines.append("")

    if summary["claims"]:
        lines.append("## Claims")
        for claim in summary["claims"]:
            lines += _claim_lines(claim)

    sentinel = summary["sentinel"]
    if sentinel is not None:
        lines += [
            "## Sentinel / injection findings",
            f"- Classifier available: {'yes' if sentinel['classifier_available'] else 'no'}",
            f"- Findings: {len(sentinel['findings'])}",
            f"- Tainted handles: {', '.join(sentinel['tainted_handles']) or 'none'}",
            "",
        ]
        for finding in sentinel["findings"]:
            lines += _finding_lines(finding)
        lines.append("")

    if summary["approvals"] or summary["executed_actions"]:
        lines.append("## Approvals and execution")
        if summary["approvals"]:
            lines += ["| Approver | Decision | Timestamp |", "|---|---|---|"]
            lines += [
                f"| {a['approver_id']} | {a['decision']} | {a['ts']} |"
                for a in summary["approvals"]
            ]
            lines.append("")
        if summary["executed_actions"]:
            lines += ["| Action | Target | Status | Detail |", "|---|---|---|---|"]
            lines += [
                f"| {r['action']} | {r['target']} | {r['status']} | {r['detail']} |"
                for r in summary["executed_actions"]
            ]
            lines.append("")

    if summary["llm_calls"]:
        lines += [
            "## Model calls",
            "| Role | Provider | Model | Prompt template SHA256 | Tokens | Latency (ms) |",
            "|---|---|---|---|---|---|",
        ]
        lines += [
            f"| {c['role']} | {c['provider']} | {c['model']} | "
            f"{(c['template_sha256'] or '')[:16]} | {c['tokens']} | {c['latency_ms']} |"
            for c in summary["llm_calls"]
        ]
        lines.append("")

    lines += ["## Errors"]
    if not summary["errors"]:
        lines.append("- none")
    for error in summary["errors"]:
        lines.append(f"- {error['node']}: {error['error_type']}: {error['message']}")
    lines.append("")

    if gate is not None:
        lines += ["## Explanation"] + [f"- {line}" for line in gate["explanation"]]
        lines.append("")

    if summary["timings"]:
        lines.append("## Timings")
        lines += [f"- {name}: {value:.6f}s" for name, value in summary["timings"].items()]
        lines.append("")

    return "\n".join(lines) + "\n"


@node("report")
def report(state: TriageState, config: RunnableConfig) -> dict[str, Any]:
    cases_dir = configured(config, "cases_dir")
    ledger: AuditLedger = configured(config, "ledger")
    cases_dir.mkdir(parents=True, exist_ok=True)
    summary = _summary(state, ledger)
    markdown_path = cases_dir / f"{state['case_id']}.md"
    (cases_dir / f"{state['case_id']}.json").write_bytes(canonical_json(summary))
    markdown_path.write_text(_markdown(summary), encoding="utf-8")
    return {"report_path": str(markdown_path)}
