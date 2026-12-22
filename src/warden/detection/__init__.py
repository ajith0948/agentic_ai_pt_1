"""Detection: Sigma rules compiled to SQL over the event store (ARCH §15).

``sigma_runner`` compiles curated rules with pySigma's SQLite backend and runs them.
``families`` maps each rule id to its alert family.
Results are ``warden.models.detection.RuleResult``.
"""
