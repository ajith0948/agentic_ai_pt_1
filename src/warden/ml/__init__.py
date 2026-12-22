"""Unsupervised ML anomaly detection (WARDEN -- Complete the Three Core Detection Methods, section
6): feature extraction (``features.py``), training (``train.py``) and inference (``infer.py``)
for an IsolationForest over the real event store. No labelled ground truth exists for this project
(TASKS T9.1), so this is an anomaly detector, not a classifier trained or evaluated against known
attack labels -- its outputs are read and reported accordingly (``models/ml.py``).
"""

from __future__ import annotations
