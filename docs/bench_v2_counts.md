# Benchmark v2 counts

## `ait_rm` alerts after V1.5 (2026-12-22)

`warden bench detect --suite ait_rm` then `label`: 67 rules, 12,094 hits, 245 alerts, 0 errors.
7,701 attack events (7,695 access lines, 6 `auth.log` lines; 2 labelled `auth.log` lines produced
no event). Alert labels come from `label_alert`. Before V1.5: 54 rules, 6 alerts.

### Rule x label

| Rule | attack | benign | ambiguous |
|---|---|---|---|
| Administration path accessed (informational) | 1 | 179 | 0 |
| SSH login succeeded (informational) | 0 | 25 | 0 |
| Sudo command executed (informational) | 1 | 17 | 0 |
| Sudo to a shell | 0 | 14 | 0 |
| Suspicious User-Agents Related To Recon Tools | 1 | 2 | 0 |
| Web scan: 50 or more 4xx responses in 1 minute | 1 | 2 | 0 |
| Script requested under an uploads path | 1 | 0 | 1 |
| **Total** | **5** | **239** | **1** |

Benign: 239 alerts over 6 rules (target: at least 150 over at least 5). Three informational rules
supply 221 of them, 179 from admin-path access alone.

No alert on `ait_rm` from: the 5xx, login-POST, mail-failure and success-after-failures detectors,
the SSH brute force detector, `su` to root, and the other curated Sigma rules.

### Step coverage

A step is covered when an alert has a trigger event inside it. Counts are trigger events.

| Step | Source | Labelled events | Covered by |
|---|---|---|---|
| `service_scan` | access | 12 | 4xx scan (6), recon user-agent (6) |
| `dirb` | access | 4,462 | 4xx scan (4,455), admin path (47) |
| `wpscan` | access | 3,186 | 4xx scan (3,167), recon user-agent (3,186), uploads script (1) |
| `webshell_upload` | access | 3 | admin path (1), an informational rule only |
| `webshell_cmd` | access | 32 | uploads script (32) |
| `escalate` (web) | access | 4 | uploads script (4) |
| `escalate` (`su`/`sudo`) | auth.log | 6 | sudo command (2), informational only |
| `attacker_change_user` (`su` to a user) | auth.log | 2 | **miss** |

The miss: `su` to a non-root account. The `su` rule, taken from a common SIEM default, watches for
root only. No rule was written for this step.

## Thresholds

Fixed before the first detect run with the new rules, and not changed afterwards.
"Wazuh" is the default Wazuh ruleset (v4.3.11; rule 31510 from v4.7.0).

| Detector | Threshold | Origin |
|---|---|---|
| 5xx burst | 14 in 120 s | Wazuh 31162 (500 only there; widened to 5xx) |
| Login POST burst | 8 in 30 s | Wazuh 31510; `/login` path is common practice |
| Mail login failures | 8 in 180 s | Wazuh 5551 (PAM), applied to mail |
| SSH success after failures | 5 failures, 240 s | window Wazuh 40112; count is common practice |

## Sigma `webserver_generic`

6 of 13 rules compile and are curated. The other 7 are keyword (full-text) rules, which the SQLite
backend cannot run: Java payload, JNDI, source code enumeration, SQL injection, SSTI, Windows
webshells and XSS. So this set has no content-based SQL injection or XSS detection.
