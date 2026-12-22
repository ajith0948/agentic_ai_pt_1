"""Cross-method correlation and the Combined Results table (WARDEN -- Complete the Three Core
Detection Methods, Phase 4: Cross-Method Correlation and Combined Results Dashboard).

The stable "incident identifier" this module correlates on is the alert id, which is also the
case id throughout the triage pipeline (``graph/runner.py::start`` sets
``TriageState["case_id"] = alert_id``, and ``agents/load_case.py`` looks an alert up by
``store.get_alert(state["case_id"])`` -- the two are the same string, never a separate mapping,
so no new id-mapping table is needed to correlate the three methods' results). Every ``Alert``
the event store holds was itself produced by rule-based detection (``cli.py``'s
``detect``/``eval loginject`` commands and ``eval/opensec_adapter.py`` are the only call sites of
``EventStore.store_alerts``/``record_alert`` in this codebase) -- so rule-based detection is the
*generator* of the incident list this page correlates against, not a fourth independent opinion
on a pre-existing incident the way multi-agent and ML are. Its own per-incident outcome is
therefore always ``"detected"`` by construction; what can genuinely vary -- and is worth
displaying -- is whether the investigation and the model agree with *each other* about an alert
rule-based detection already surfaced.

Reuses the three methods' own existing computation functions directly
(``rule_detection_view.compute_rule_detection_summary``,
``multi_agent_view.compute_multi_agent_summary``, ``ml_view.compute_ml_detection_summary``) -- this
module adds no new persisted store; it is a pure, read-only join over what those three already
compute from the real alert store, case files and ML model, the same "never a second, parallel
record" principle ``governance/outcomes.py`` and ``multi_agent_view.py`` already document.
"""

from __future__ import annotations

from collections import Counter
from typing import Literal

from pydantic import BaseModel, ConfigDict

from warden.eval.bench_builder import BenchBuilderError, load_bench_manifest
from warden.governance.bulk_triage import MAX_AUTOMATIC_ATTEMPTS, failed_attempt_counts
from warden.governance.final_outcomes import automation_failure_summary
from warden.governance.run_history import RunHistoryStore
from warden.models.bench import BenchManifest
from warden.models.outcomes import MethodOutcome
from warden.paths import WardenPaths
from warden.ui import ml_view, multi_agent_view, rule_detection_view

Agreement = Literal["agree", "disagree", "unresolved"]
Success = Literal["success", "fail"]
HumanDetection = Literal["human_verification_required", "not_required"]
# Whether the multi-agent pipeline has actually evaluated an alert: "evaluated" (it ran and
# recorded a conclusion, including "a human must decide"), "processing_failed" (it ran and hit an
# error), or "not_evaluated" (no investigation exists for it yet). Presentation summaries count
# verdicts over "evaluated" cases only -- an alert nobody has evaluated is never a result.
EvaluationState = Literal["evaluated", "processing_failed", "not_evaluated"]
FinalVerdict = Literal[
    "malicious",
    "benign",
    "inconclusive",
    "human_verification_required",
    "investigation_failed",
    "unable_to_classify",
]

_DEFINITE_OUTCOMES: frozenset[str] = frozenset({"detected", "not_detected"})
_EVALUATED_VERDICT_ORDER: tuple[FinalVerdict, ...] = (
    "malicious",
    "benign",
    "inconclusive",
    "human_verification_required",
)


class IncidentRow(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    incident_id: str  # == alert_id == case_id
    first_seen: str  # ISO 8601
    host: str
    family: str | None
    rule_title: str
    rule_level: str | None
    rule_outcome: MethodOutcome  # always "detected": every incident here is a rule-based alert
    multi_agent_outcome: MethodOutcome
    multi_agent_detail: str
    attack_techniques: list[str]
    ml_outcome: MethodOutcome
    ml_detail: str
    human_detection: HumanDetection
    agreement: Agreement
    success: Success
    workflow_status: str = "pending"  # the deterministic gate's own outcome for this case, or
    # "pending" when no case file exists yet (never triaged) -- the same vocabulary and the same
    # fail-closed default (a case file that exists but carries no gate decision reads as
    # "needs_human", never "pending") ui/components.py's own QueueRow.status already uses, so the
    # Combined Decision table's "Final Workflow Status" column and the Queue page's "Status"
    # column never disagree about the same case. Defaulted here only so existing tests that build
    # an IncidentRow directly (not through compute_combined_results) need not change.
    final_verdict: FinalVerdict = "unable_to_classify"  # the one security-classification answer
    # this row's three detection outputs resolve to (WARDEN -- Final Product Completion, section
    # 2/5) -- a different question from workflow_status (the response/routing state) and from
    # human_detection (whether a person must look at it): see _final_verdict()'s docstring for the
    # decision table. Defaulted here only so existing tests that build an IncidentRow directly
    # need not change.
    final_verdict_explanation: str = "No detection method has produced a result for this alert yet."

    @property
    def evaluation_state(self) -> EvaluationState:
        """Derived from the multi-agent outcome (the adjudicating method), never stored."""
        if self.multi_agent_outcome == "not_run":
            return "not_evaluated"
        if self.multi_agent_outcome == "error":
            return "processing_failed"
        return "evaluated"


class CombinedResultsSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    incidents: list[IncidentRow]  # most recent first
    unique_incidents: int
    rule_matches_total: int
    agent_findings_total: int
    ml_anomalies_total: int
    agreement_counts: list[tuple[str, int]]
    success_counts: list[tuple[str, int]]
    final_verdict_counts: list[tuple[str, int]]
    # Coverage (defaults only so a directly-built summary in older tests need not change):
    evaluated_incidents: int = 0
    failed_incidents: int = 0
    not_evaluated_incidents: int = 0
    evaluated_verdict_counts: list[tuple[str, int]] = []  # evaluated cases only, fixed order


def _agreement(multi_agent_outcome: MethodOutcome, ml_outcome: MethodOutcome) -> Agreement:
    """Agreement is between the two *independent* secondary opinions -- multi-agent and ML --
    never rule-based, whose own outcome is always "detected" by construction and so has nothing
    to agree or disagree about with itself."""
    if multi_agent_outcome not in _DEFINITE_OUTCOMES or ml_outcome not in _DEFINITE_OUTCOMES:
        return "unresolved"
    return "agree" if multi_agent_outcome == ml_outcome else "disagree"


def _success(*outcomes: MethodOutcome) -> Success:
    """Engine *execution* success, kept separate from detection correctness: a method that ran
    and reached any defined conclusion (detected/not_detected/human_verification_required), or
    was never invoked (not_run), is a successful execution. Only a genuinely unanticipated error
    during execution counts as a failure -- never a "not_detected"/"not_run" result, which the
    directive explicitly says must not be read as a negative finding."""
    return "fail" if "error" in outcomes else "success"


def _final_verdict(
    *,
    multi_agent_outcome: MethodOutcome,
    raw_verdict: Literal["malicious", "suspicious", "benign"] | None,
    ml_outcome: MethodOutcome,
    needs_human: bool,
) -> tuple[FinalVerdict, str]:
    """The one security-classification answer this alert's methods resolve to, grounded in the
    dedicated adjudicating method (multi-agent investigation) and never an arbitrary vote (WARDEN
    -- Final Product Completion, sections 2 and 5): rule-based detection is excluded here because
    it is the incident's own generator, not a second opinion on it (module docstring above), and ML
    only ever produces a weak binary anomaly/normal signal, never a reasoned verdict of its own --
    so it is used to corroborate or conflict with the investigation's verdict, never to outvote it.

    Decision table, in order:
    1. ``multi_agent_outcome == "error"``: a required execution failed -> "investigation_failed",
       the most specific and actionable answer -- checked first because this codebase's own
       fail-closed design (``needs_human.py``) also routes an error to the deterministic gate's
       ``"needs_human"`` outcome, and collapsing that into the generic human-verification case
       would hide the real, fixable reason (a crashed step) behind a vaguer label that reads as
       "this needs a judgment call," not "this needs a retry or a bug fix."
    2. A human-verification gate requires a person's decision (the deterministic gate's own
       ``"needs_human"`` outcome, or the investigation's own
       ``"human_verification_required"`` outcome) -> "human_verification_required". Always wins
       over whatever either method's outcome might otherwise suggest -- a case the pipeline
       itself routed to a person must never be silently reported as resolved.
    3. ``multi_agent_outcome == "not_run"``: the dedicated adjudicator never ran ->
       "unable_to_classify" (shown as "Not evaluated"), whether or not ML has scored the alert: one
       weak anomaly signal is not an evaluation, and reporting it as "inconclusive" would present an
       unprocessed alert as a completed result.
    4. The investigation's own three-way call is "suspicious" -> "inconclusive": it already ran
       and reached a real conclusion, and that conclusion *is* "insufficient evidence" -- never
       collapsed into malicious.
    5. The investigation calls "malicious"/"benign": kept as the final verdict unless ML, the
       other genuinely independent opinion, gives the opposite definite answer -- a real conflict
       between two independent methods, which is reported honestly as "inconclusive" rather than
       forced one way.
    """
    if multi_agent_outcome == "error":
        return "investigation_failed", (
            "The multi-agent investigation hit an error it could not route around; no automated "
            "classification was reached."
        )
    if needs_human:
        return "human_verification_required", (
            "A human-verification gate requires a person's decision before this case can be "
            "classified automatically."
        )
    if multi_agent_outcome == "not_run":
        # Regardless of ML: a case the dedicated adjudicator never evaluated is "not evaluated",
        # never a result-looking verdict. ML's own signal stays visible in its own column.
        return "unable_to_classify", (
            "The multi-agent investigation has not evaluated this alert yet; rule and ML signals "
            "alone do not establish a verdict."
        )
    if raw_verdict == "suspicious":
        return "inconclusive", (
            "The multi-agent investigation ran and concluded the evidence does not clearly "
            "support either a malicious or a benign call."
        )
    # Only "detected"/"not_detected" remain (outcome_from_fields' own four other outcomes were
    # all handled above): a raw_verdict of "malicious"/"benign" agrees with it when present, and
    # when raw_verdict is None (a legacy case file predating this field) outcome_from_fields'
    # own "benign" vs. everything-else split is the same fallback governance/outcomes.py uses.
    primary: Literal["malicious", "benign"] = (
        "benign" if multi_agent_outcome == "not_detected" else "malicious"
    )
    ml_disagrees = ml_outcome in _DEFINITE_OUTCOMES and (ml_outcome == "detected") != (
        primary == "malicious"
    )
    if ml_disagrees:
        return "inconclusive", (
            f"The multi-agent investigation called this {primary}, but ML scoring's independent "
            "anomaly signal disagrees -- reported as inconclusive rather than forcing one answer."
        )
    detail = (
        "corroborated by ML scoring" if ml_outcome in _DEFINITE_OUTCOMES else "ML did not score it"
    )
    return primary, f"The multi-agent investigation's own verdict is {primary} ({detail})."


def contribution_summary(row: IncidentRow) -> str:
    """How the three methods contributed to this row's final verdict, in one plain sentence for the
    Combined Decision table. Rule-based detection is the alert's generator, the multi-agent
    investigation is the adjudicating method, and ML only ever corroborates or contradicts it
    (``_final_verdict``'s decision table) -- so each method's role is stated, not just its
    result."""
    rule = f"Rule: raised the alert ({row.rule_title})"
    state = row.evaluation_state
    if state == "not_evaluated":
        agents = "Multi-agent: has not evaluated it"
    elif state == "processing_failed":
        agents = "Multi-agent: automation failed, no verdict"
    elif row.multi_agent_outcome == "human_verification_required":
        agents = "Multi-agent: could not conclude, a person must decide"
    elif row.final_verdict == "inconclusive" and row.agreement != "disagree":
        agents = "Multi-agent: found the evidence insufficient"
    else:
        found = "no attack" if row.multi_agent_outcome == "not_detected" else "an attack"
        agents = f"Multi-agent: found {found} (decides the verdict)"
    if row.ml_outcome in _DEFINITE_OUTCOMES and row.multi_agent_outcome in _DEFINITE_OUTCOMES:
        ml = (
            "ML: agrees"
            if row.agreement == "agree"
            else "ML: disagrees, so the verdict is held back"
        )
    elif row.ml_outcome in _DEFINITE_OUTCOMES:
        ml = "ML: scored it but cannot decide on its own"
    else:
        ml = "ML: no usable score"
    return f"{rule} | {agents} | {ml}"


def _case_needs_human(case: multi_agent_view.CaseInvestigation | None) -> bool:
    """Whether this case's own records establish that a human-verification gate applies -- the
    one fail-closed test every "does this case need a human" question in this module must use, so
    ``workflow_status`` and ``human_detection`` can never disagree about the same case again (this
    reconciles the exact inconsistency the operator reported: a case file that exists but was
    never gated -- no ``"gate"`` key at all, typically a legacy/incomplete record -- reads as
    needing a human here, matching ``_workflow_status``'s own fail-closed ``"needs_human"``
    fallback, rather than silently as "not required" because the literal ``gate_outcome`` string
    happened to be ``None``).

    A missing gate decision only fails closed when the investigation itself also never reached a
    genuine verdict: in the real graph the gate node always runs (and ``needs_human.py`` overwrites
    it to ``"needs_human"`` on any error) once an alert is actually triaged, so ``gate_outcome`` is
    ``None`` only for a case that was never fully run -- which also never produced a definite
    ``detected``/``not_detected`` investigation outcome. A ``detected``/``not_detected`` case with
    no separately-recorded gate decision is trusted rather than second-guessed."""
    if case is None:
        return False  # no case file at all is "pending", not "needs human" (see workflow_status)
    if case.record.outcome == "human_verification_required":
        return True
    if case.gate_outcome is not None:
        return case.gate_outcome == "needs_human"
    return case.record.outcome not in ("detected", "not_detected")


def _workflow_status(case: multi_agent_view.CaseInvestigation | None) -> str:
    """The overall triage workflow's own status for one alert -- a different question from any
    single detection method's outcome. ``"pending"`` means the case has never been triaged at
    all (no case file yet, exactly ``ui/components.py``'s ``QueueRow.status`` convention); a case
    file that exists but carries no gate decision is the same fail-closed ``"needs_human"``
    default that module already uses, never silently read as "pending"/finished."""
    if case is None:
        return "pending"
    return case.gate_outcome or "needs_human"


def compute_combined_results(paths: WardenPaths) -> CombinedResultsSummary:
    rule_summary = rule_detection_view.compute_rule_detection_summary(paths)
    agent_summary = multi_agent_view.compute_multi_agent_summary(paths)
    ml_summary = ml_view.compute_ml_detection_summary(paths)

    cases_by_id = {case.case_id: case for case in agent_summary.cases}
    ml_by_id = {alert.alert_id: result for alert, result in ml_summary.alert_results}
    attempts_by_id = failed_attempt_counts(RunHistoryStore(paths.run_history_file))

    rows: list[IncidentRow] = []
    for alert in rule_summary.alerts:
        case = cases_by_id.get(alert.alert_id)
        attempts = attempts_by_id.get(alert.alert_id, 0)
        multi_agent_outcome: MethodOutcome = case.record.outcome if case is not None else "not_run"
        multi_agent_detail = (
            case.record.final_assessment
            if case is not None
            else "This alert has not been triaged yet."
        )
        if case is None and attempts >= MAX_AUTOMATIC_ATTEMPTS:
            # Every bounded automatic attempt failed before a case file was ever written: that is
            # a failure, not an alert nobody has looked at.
            multi_agent_outcome = "error"
        if multi_agent_outcome == "error":
            multi_agent_detail = automation_failure_summary(paths, alert.alert_id, attempts)
        elif case is None and attempts:
            multi_agent_detail = (
                f"{attempts} of {MAX_AUTOMATIC_ATTEMPTS} automatic attempt(s) failed before any "
                "case file was written; it is retried automatically while processing is enabled."
            )
        attack_techniques = case.attack_techniques if case is not None else []
        needs_human = _case_needs_human(case)
        human_detection: HumanDetection = (
            "human_verification_required" if needs_human else "not_required"
        )

        ml_result = ml_by_id.get(alert.alert_id)
        if ml_result is not None:
            ml_outcome: MethodOutcome = ml_result.outcome
            ml_detail = (
                f"{ml_result.flagged_event_count}/{len(ml_result.event_scores)} trigger "
                "event(s) flagged anomalous"
                if ml_result.outcome in _DEFINITE_OUTCOMES
                else (ml_result.error or ml_result.outcome)
            )
        else:
            ml_outcome, ml_detail = "not_run", "No ML model has been trained yet."

        final_verdict, final_verdict_explanation = _final_verdict(
            multi_agent_outcome=multi_agent_outcome,
            raw_verdict=case.raw_verdict if case is not None else None,
            ml_outcome=ml_outcome,
            needs_human=needs_human,
        )
        if final_verdict == "investigation_failed":
            final_verdict_explanation = multi_agent_detail  # the actionable reason, not a label

        rows.append(
            IncidentRow(
                incident_id=alert.alert_id,
                first_seen=alert.first_seen.isoformat(),
                host=alert.host,
                family=alert.family,
                rule_title=alert.rule_title,
                rule_level=alert.rule_level,
                rule_outcome="detected",
                multi_agent_outcome=multi_agent_outcome,
                multi_agent_detail=multi_agent_detail,
                attack_techniques=attack_techniques,
                ml_outcome=ml_outcome,
                ml_detail=ml_detail,
                human_detection=human_detection,
                agreement=_agreement(multi_agent_outcome, ml_outcome),
                success=_success(multi_agent_outcome, ml_outcome),
                workflow_status=_workflow_status(case),
                final_verdict=final_verdict,
                final_verdict_explanation=final_verdict_explanation,
            )
        )

    agreement_counts = Counter(row.agreement for row in rows)
    success_counts = Counter(row.success for row in rows)
    final_verdict_counts = Counter(row.final_verdict for row in rows)
    state_counts = Counter(row.evaluation_state for row in rows)
    evaluated_verdicts = Counter(
        row.final_verdict for row in rows if row.evaluation_state == "evaluated"
    )

    return CombinedResultsSummary(
        incidents=rows,
        unique_incidents=rule_summary.unique_incidents,
        rule_matches_total=rule_summary.rule_matches,
        agent_findings_total=sum(1 for row in rows if row.multi_agent_outcome == "detected"),
        ml_anomalies_total=ml_summary.flagged_alert_count,
        agreement_counts=sorted(agreement_counts.items(), key=lambda kv: kv[1], reverse=True),
        success_counts=sorted(success_counts.items(), key=lambda kv: kv[1], reverse=True),
        final_verdict_counts=sorted(
            final_verdict_counts.items(), key=lambda kv: kv[1], reverse=True
        ),
        evaluated_incidents=state_counts["evaluated"],
        failed_incidents=state_counts["processing_failed"],
        not_evaluated_incidents=state_counts["not_evaluated"],
        evaluated_verdict_counts=[
            (verdict, evaluated_verdicts[verdict])
            for verdict in _EVALUATED_VERDICT_ORDER
            if evaluated_verdicts[verdict]
        ],
    )


# --- Accuracy against WARDEN-Bench ground truth, only when it actually exists ------------------


class MethodAccuracy(BaseModel):
    """One method's one-vs-rest TP/FP/FN/TN against WARDEN-Bench labels, over the alerts this
    page currently shows. ``excluded`` counts alerts with an ambiguous ("suspicious") label, or
    where this method made no definite detected/not_detected call -- never guessed into a class.
    ``recall`` is scoped to "among alerts rule-based detection already surfaced," never a claim
    about real-world attacks that were never turned into an alert at all; rule-based's own recall
    is consequently always 1.0 by construction (every row here *is* one of its own alerts) and is
    reported for completeness, not as evidence of real-world recall."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    method: str
    tp: int
    fp: int
    fn: int
    tn: int
    excluded: int
    precision: float | None
    recall: float | None
    f1: float | None


class CombinedEvaluation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    ground_truth_available: bool
    n_labeled: int
    per_method: list[MethodAccuracy]


def load_frozen_bench_manifest(paths: WardenPaths) -> BenchManifest | None:
    """``None`` when no frozen manifest exists yet -- the honest, current state of this project
    (TASKS T9.1) -- never a fabricated or auto-derived stand-in for real ground truth."""
    try:
        return load_bench_manifest(paths.bench_manifest_file)
    except BenchBuilderError:
        return None


def _binary_counts(
    pairs: list[tuple[bool | None, bool | None]],
) -> tuple[int, int, int, int, int]:
    tp = fp = fn = tn = excluded = 0
    for is_positive, predicted in pairs:
        if is_positive is None or predicted is None:
            excluded += 1
        elif is_positive and predicted:
            tp += 1
        elif is_positive and not predicted:
            fn += 1
        elif not is_positive and predicted:
            fp += 1
        else:
            tn += 1
    return tp, fp, fn, tn, excluded


def _method_accuracy(method: str, pairs: list[tuple[bool | None, bool | None]]) -> MethodAccuracy:
    tp, fp, fn, tn, excluded = _binary_counts(pairs)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None and recall is not None and (precision + recall) > 0
        else None
    )
    return MethodAccuracy(
        method=method,
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        excluded=excluded,
        precision=precision,
        recall=recall,
        f1=f1,
    )


def compute_combined_evaluation(
    incidents: list[IncidentRow], manifest: BenchManifest | None
) -> CombinedEvaluation:
    """Real precision/recall/F1 against WARDEN-Bench's own frozen ground-truth labels, when a
    manifest exists and actually overlaps the current incident list -- never computed from
    auto-derived or guessed labels. Returns ``ground_truth_available=False`` (never a fabricated
    score) when no manifest exists yet, or when it exists but shares no alert id with the current
    incidents."""
    if manifest is None:
        return CombinedEvaluation(ground_truth_available=False, n_labeled=0, per_method=[])
    labels = {item.alert_id: item.label for item in manifest.items}
    labeled = [row for row in incidents if row.incident_id in labels]
    if not labeled:
        return CombinedEvaluation(ground_truth_available=False, n_labeled=0, per_method=[])

    def is_positive(row: IncidentRow) -> bool | None:
        label = labels[row.incident_id]
        return None if label == "suspicious" else label == "malicious"

    def predicted(outcome: MethodOutcome) -> bool | None:
        return {"detected": True, "not_detected": False}.get(outcome)

    per_method = [
        _method_accuracy("rule_based", [(is_positive(r), True) for r in labeled]),
        _method_accuracy(
            "multi_agent", [(is_positive(r), predicted(r.multi_agent_outcome)) for r in labeled]
        ),
        _method_accuracy(
            "ml_detection", [(is_positive(r), predicted(r.ml_outcome)) for r in labeled]
        ),
    ]
    return CombinedEvaluation(
        ground_truth_available=True, n_labeled=len(labeled), per_method=per_method
    )
