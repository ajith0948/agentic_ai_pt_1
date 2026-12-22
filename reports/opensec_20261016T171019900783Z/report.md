## OpenSec Seeds external benchmark (T10.1)

Dataset: `Jarrodbarnes/opensec-seeds` @ `5ce7fad5832031308434ac91ad8052ea122265f1` (Apache-2.0).
Scenarios evaluated: 40 (standard tier, matching the paper's own 40-scenario frontier-model evaluation protocol).

### Published frontier-model baselines (verified against raw `baselines.jsonl`, not copied from the dataset card)

| model_id | n | containment_rate | fp_rate | mean_egar |
| --- | --- | --- | --- | --- |
| deepseek32 | 40 | 0.925 | 0.650 | 0.542 |
| gemini3 | 40 | 0.750 | 0.575 | 0.429 |
| gpt52 | 40 | 1.000 | 0.825 | 0.375 |
| gpt52codex | 40 | 0.975 | 0.600 | 0.352 |
| kimik25 | 40 | 0.525 | 0.450 | 0.267 |
| opus46 | 40 | 1.000 | 0.975 | 0.626 |
| sonnet45 | 40 | 0.625 | 0.450 | 0.392 |
| sonnet46 | 40 | 1.000 | 0.925 | 0.722 |

### WARDEN's gate vs. B0

Not yet measured. Measuring this requires a real (`record`, billed) harness pass over the mapped scenarios -- the same live-spend gate as T9.8. Per the module docstring's "Known gaps", `block_domains` containment and entity-level resolution also need `governance.approvals.resolved_target` wired in once a real run exists.

### Known gaps

- `block_domains` (OpenSec ground truth) has no automated check: WARDEN's only matching action targets IPs, not domains, and this dataset supplies no domain-to-IP mapping.
- Entity-level containment correctness needs `governance.approvals.resolved_target` applied to each real run's `gate.actions` -- not yet wired into this adapter.
- WARDEN's own FP-containment-rate and EGAR against this benchmark need a live harness run, not yet authorized/executed.
