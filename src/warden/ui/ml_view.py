"""ML Detection Lab page (WARDEN -- Complete the Three Core Detection Methods, section 8.C): the
real, persisted IsolationForest's own training record, plus live scoring of the real alert
store's alerts against it -- never a re-trained model and never a fabricated number.

No labelled ground truth exists for this project (TASKS T9.1), so nothing here reports
"accuracy": the page shows the model's own unsupervised internals (training-set score
percentiles, flagged fraction) and, separately, how many of the alerts currently on record have
at least one ML-flagged event -- an explicitly informational comparison against rule-based
detection, not a precision/recall claim, since a rule-based alert is not ground truth either.

Reads the persisted training history (``governance/ml_history.py``) and the real alert/event
store directly -- the same low-level-sources pattern ``ui/rule_detection_view.py`` and
``ui/multi_agent_view.py`` already use -- rather than importing ``components.py``.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from warden.governance.ml_history import MLHistoryStore, MLTrainingRecord
from warden.ingest.event_store import EventStore
from warden.ml.infer import load_model, score_alert
from warden.models.alerts import Alert
from warden.models.ml import MLDetectionResult
from warden.paths import WardenPaths


class MLDetectionSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    latest_run: MLTrainingRecord | None
    run_count: int
    alert_results: list[tuple[Alert, MLDetectionResult]]  # most recent alert first
    total_alerts: int
    flagged_alert_count: int
    error_count: int  # alerts whose ML scoring itself raised, never silently "not_detected"


def compute_ml_detection_summary(paths: WardenPaths) -> MLDetectionSummary:
    runs = MLHistoryStore(paths.ml_runs_file).list_all()
    latest = runs[0] if runs else None

    store = EventStore(paths.warden_db)
    alerts = sorted(store.load_alerts(), key=lambda a: a.first_seen, reverse=True)
    model = load_model(paths)
    results = [(alert, score_alert(model, store, alert)) for alert in alerts]

    flagged = sum(1 for _, result in results if result.outcome == "detected")
    errored = sum(1 for _, result in results if result.outcome == "error")

    return MLDetectionSummary(
        latest_run=latest,
        run_count=len(runs),
        alert_results=results,
        total_alerts=len(alerts),
        flagged_alert_count=flagged,
        error_count=errored,
    )
