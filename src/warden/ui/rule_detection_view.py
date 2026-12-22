"""Rule Detection page (WARDEN -- Complete the Three Core Detection Methods, section 8.A): real
counts by rule, attack category, severity and time, each traceable to its actual matched events
and alerts.

Reads the persisted detection-run history (``governance/detection_history.py``) and the real alert
store directly -- the same low-level-sources pattern ``ui/pipeline_metrics.py`` already uses --
rather than importing ``components.py``, so this module has no dependency on it (``components.py``
imports this module, never the reverse). Nothing here re-runs the rule engine: every number comes
from the most recent ``warden detect`` pass actually recorded, or says plainly that none has run
yet. A rule that failed to run is shown as failed, never folded into "zero hits."
"""

from __future__ import annotations

from collections import Counter

from pydantic import BaseModel, ConfigDict

from warden.governance.detection_history import DetectionHistoryStore, DetectionRunRecord
from warden.ingest.event_store import EventStore
from warden.models.alerts import Alert
from warden.paths import WardenPaths


class RuleDetectionSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    latest_run: DetectionRunRecord | None
    run_count: int
    unique_incidents: int
    rule_matches: int
    failing_rules_count: int
    failing_rules: list[tuple[str, str, str]]  # (rule_id, title, error)
    hits_by_rule: list[tuple[str, int]]
    hits_by_category: list[tuple[str, int]]
    hits_by_severity: list[tuple[str, int]]
    alerts_by_day: list[tuple[str, int]]
    alerts: list[Alert]


def compute_rule_detection_summary(paths: WardenPaths) -> RuleDetectionSummary:
    runs = DetectionHistoryStore(paths.detection_runs_file).list_all()
    latest = runs[0] if runs else None
    latest_results = latest.rule_results if latest is not None else []

    alerts = sorted(
        EventStore(paths.warden_db).load_alerts(), key=lambda a: a.first_seen, reverse=True
    )

    failing = [r for r in latest_results if r.error]
    firing = [r for r in latest_results if r.hits > 0]

    category_counts: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()
    for result in firing:
        category_counts[result.family or "uncategorized"] += result.hits
        severity_counts[result.level or "unknown"] += result.hits

    day_counts: Counter[str] = Counter()
    for alert in alerts:
        day_counts[alert.first_seen.date().isoformat()] += 1

    return RuleDetectionSummary(
        latest_run=latest,
        run_count=len(runs),
        unique_incidents=len(alerts),
        rule_matches=sum(r.hits for r in latest_results),
        failing_rules_count=len(failing),
        failing_rules=[(r.rule_id, r.title, r.error or "") for r in failing],
        hits_by_rule=sorted(
            ((r.title, r.hits) for r in firing), key=lambda item: item[1], reverse=True
        ),
        hits_by_category=sorted(category_counts.items(), key=lambda kv: kv[1], reverse=True),
        hits_by_severity=sorted(severity_counts.items(), key=lambda kv: kv[1], reverse=True),
        alerts_by_day=sorted(day_counts.items()),
        alerts=alerts,
    )
