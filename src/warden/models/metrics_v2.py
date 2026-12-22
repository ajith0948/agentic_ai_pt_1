"""Benchmark v2 metric results (ARCHITECTURE §17.8). A metric with a zero denominator is None."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class BinaryReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    n: int  # all alerts
    decided: int  # alerts with a prediction
    coverage: float  # decided / n
    tp: int
    fp: int
    fn: int
    tn: int
    accuracy: float | None
    balanced_accuracy: float | None
    precision: float | None
    recall: float | None
    f1: float | None
    mcc: float | None
    missed_attack_rate: float | None  # attack alerts predicted benign / attack alerts
