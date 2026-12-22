# Test fixtures

Every committed fixture is written for WARDEN or contains no third-party content, and the whole set
is kept small. Expected detections for each file are in `manifest.yaml`.

| File | Source | Notes |
|---|---|---|
| `web/access.log` | Written for WARDEN. RFC 5737 addresses and `example.test` only. | Includes a `sqlmap` user agent, an SQL injection probe, one malformed line and one invalid date. |
| `ssh/auth.log` | Written for WARDEN, in the OpenSSH sshd format. | Failed, accepted and invalid-user logins for synthetic users. |
| `json/sysmon_export.jsonl` | Written for WARDEN, in the Sysmon-as-JSON shape. | Two valid events and three malformed lines. Expected to fire nothing. |

Downloaded attack datasets are not committed. The EVTX samples used by the T1.7 tests are read from
`data/raw` after `uv run warden data download --minimal`. Their licences (GPL-3.0 for
EVTX-ATTACK-SAMPLES) and pinned commits are recorded in `config/datasets.yaml`.
