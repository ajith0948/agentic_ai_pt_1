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

## `windows` (V1.6, 2026-12-22)

Ingest: 517 files, 971,985 events, 1 malformed record (803 s). Detect: 190 rules, 4,737 hits,
356 alerts, 0 errors (293 s). Store 5.1 GB; extracted files 8.3 GB; lowest free RAM seen 2.7 GB.

### Source x label x split

| Source | Label | `dev` | `calibration` | `test` | no split | Total |
|---|---|---|---|---|---|---|
| `evtx-baseline-win7-x86` | benign | 18 | 0 | 0 | 0 | 18 |
| `evtx-baseline-win10-client` | benign | 27 | 0 | 0 | 0 | 27 |
| `evtx-baseline-win2022-ad` | benign | 0 | 22 | 0 | 0 | 22 |
| `evtx-baseline-win11-client` | benign | 0 | 0 | 19 | 0 | 19 |
| `evtx-baseline-win11-client-2023` | benign | 0 | 0 | 22 | 0 | 22 |
| `evtx-baseline-win2022-0-20348-azure` | benign | 0 | 0 | 18 | 0 | 18 |
| `evtx-baseline-win2022-evtx` | benign | 0 | 0 | 18 | 0 | 18 |
| **All benign** | benign | 45 | 22 | **77** (target: at least 150, **not reached**) | 0 | 144 |
| `evtx-attack-samples` | attack | 0 | 0 | **167** (target: at least 150) | 0 | 167 |
| `sigma-regression-data` | attack | 16 | 4 | 0 | 25 | 45 |

Benign alerts come from 14 rules in `dev`, 6 in `calibration` and 13 in `test`; the rule x label x
split table is in `data/bench_v2/windows/bench/alert_counts.json`. No alert is ambiguous.

"No split": the alert's trigger or context events come from files of different splits (one
recording machine, same 10-minute window). `bench/alert_labels.jsonl` holds `split: null` for them.

The benign test target is missed by 73 alerts. The cap, the block choice and the rules were not
changed after seeing counts.

### Record cap and share read

Cap: `max_records: 100000` per benign file (2,000 chunks at an assumed 50 records per chunk; ten
blocks of 200 consecutive chunks, ARCHITECTURE §17.2). Attack files are read whole. Only the
channel files the rules read are counted here.

| Machine | Split | Files capped | Chunks read / total | Records read / total | Share of records |
|---|---|---|---|---|---|
| `win7-x86` | dev | 0 of 5 | 1,696 / 1,696 | 109,869 / 109,869 | 100% |
| `win10-client` | dev | 1 of 6 | 2,191 / 12,085 | 133,351 / 740,618 | 18.0% |
| `win2022-ad` | calibration | 1 of 6 | 2,054 / 8,095 | 105,948 / 413,137 | 25.6% |
| `win11-client` | test | 1 of 6 | 2,159 / 26,424 | 137,383 / 1,719,404 | 8.0% |
| `win11-client-2023` | test | 2 of 7 | 4,192 / 39,403 | 247,148 / 1,720,909 | 14.4% |
| `win2022-0-20348-azure` | test | 1 of 6 | 2,356 / 34,146 | 106,671 / 1,399,563 | 7.6% |
| `win2022-evtx` | test | 1 of 6 | 2,344 / 3,470 | 126,556 / 182,292 | 69.4% |

The capped files are each machine's Sysmon log, and also `Security` on `win11-client-2023`.

### Channels

Channels named by the compiled Windows rules, and so ingested: `Microsoft-Windows-Sysmon/Operational`,
`Microsoft-Windows-PowerShell/Operational`, `PowerShellCore/Operational`, `Windows PowerShell`,
`Security`, `Microsoft-Windows-AppXDeploymentServer/Operational`,
`Microsoft-Windows-Windows Firewall With Advanced Security/Firewall`.

| Baseline | Channel files in archive | EVTX size of the channels read (MB) | of which Sysmon |
|---|---|---|---|
| `win7-x86` (dev) | 129 | 132 | 129 |
| `win10-client` (dev) | 352 | 814 | 799 |
| `win11-client` (test) | 355 | 1,757 | 1,744 |
| `win11-client-2023` (test) | 381 | 2,628 | 2,359 (also `Security` 254) |
| `win2022-0-20348-azure` (test) | 355 | 2,265 | 2,239 |
| `win2022-ad` (calibration) | 337 | 560 | 552 |
| `win2022-evtx` (test) | 330 | 247 | 223 |

### Parsing speed (timed on `win7-x86`)

One process: 734 s for the Sysmon log (109,188 records). Ten processes (`iter_evtx_batches`):
45 s for the same file, with identical records.
