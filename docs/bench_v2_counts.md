# Benchmark v2 counts

## Frozen manifests (V1.9, 2026-12-22)

`warden bench freeze --suite S`; `<suite root>/bench/manifest.json`. Rebuilding each of the four
from the same inputs gives byte-identical output. `real_web` was frozen on 2026-12-23.

| Suite | Split | Attack | Benign | Total | Groups |
|---|---|---|---|---|---|
| `ait_rm` | `dev` | 5 | 239 | 244 | 151 |
| `ait_santos` | `test_ood` | 5 | 403 | 408 | 226 |
| `windows` | `dev` | 30 | 45 | 75 | 20 |
| `windows` | `calibration` | 15 | 22 | 37 | 8 |
| `windows` | `test` | 167 | 77 | 244 | 85 |
| `real_alerts` | `dev` | 1,311 | 4,550 | 5,861 | 142 |
| `real_alerts` | `calibration` | 396 | 393 | 789 | 47 |
| `real_alerts` | `test` | 789 | 883 | 1,672 | 52 |
| `real_web` | `test_real` | 26,343 | - (6,732 unlabelled) | 33,075 | 2 |

`real_alerts` matches the counts required by TASKS V1.9 exactly.

Excluded as ambiguous: `ait_rm` 1, `ait_santos` 2, `windows` 0, `real_alerts` 0, `real_web` 9,247.
Excluded because
an alert's files are in two splits (`windows`): 0.

| Manifest | SHA-256 |
|---|---|
| `ait_rm` | `b4d49615764483d3896413944e828dc726a332e634270a27926b77197e1d7366` |
| `ait_santos` | `1cf40f2e4ec2522841b7cb1cb0c1cf8ea41f1471b7c6a4330f21e484593149fd` |
| `windows` | `c74208b60358d99a4524c76a89a47d4383b809fddf4607f4d120a135590133cf` |
| `real_alerts` | `337f536a9b431e8ee7c1bb082fc6fb92c48a14adb538b073ca311b291fa626b2` |
| `real_web` | `133e8e127c909805f2d409b2ac4e0b6d8c51ceeba2e99fd9c0f1b463f549d33a` |

Two counts are below what the design assumes:

- `ait_rm` and `ait_santos` have **5 attack alerts each**, not the "about ten" of ARCHITECTURE
  §17.2. There is one attack episode, and in `ait_rm` only five rules fire on it.
- `windows` `calibration` has **15 attack alerts**, below the 49 that the findings file (section 2)
  says the conformal lower threshold needs.

## Parse rates (V1.9)

Events divided by non-blank lines, per log type.

| Suite | Log | Files | Lines | Events | Parse rate |
|---|---|---|---|---|---|
| `ait_rm` | access | 30 | 103,337 | 103,337 | 100% |
| `ait_rm` | `auth.log` | 20 | 6,818 | 6,631 | 97.26% |
| `ait_santos` | access | 25 | 210,121 | 210,121 | 100% |
| `ait_santos` | `auth.log` | 20 | 6,744 | 6,537 | 96.93% |
| `windows` | EVTX (channels read) | 517 | - | 971,985 | 1 malformed record |
| `real_alerts` | records | 1 | 8,322 | 8,322 | 100% |

Under 95%, all `auth.log.1`: `ait_rm` `davey_mail` 94.3%, `inet-dns` 93.0%, `morris_mail` 93.3%;
`ait_santos` `hayes_mail` 91.9%, `inet-dns` 92.0%, `rogersturnbull_mail` 92.0%. `real_web` has its
own tables below.

## Typed facts (V2.4, 2026-12-22)

`warden bench facts --suite S`; `<suite root>/bench/facts.jsonl`, one row per manifest item.
Neighbour alerts come from the alert's own split. The `other` share counts only facts whose field
has an `other` value.

| Suite | Rows | `other` share | Time |
|---|---|---|---|
| `ait_rm` | 244 | 19.8% | 56 s |
| `windows` | 356 | 15.6% | 718 s |
| `real_alerts` | 8,322 | 5.9% | 72 s |

`ait_santos` and `real_web` facts were not built.

### `payload_classes` is `[none]`, `real_alerts` `dev` (V2.3)

| Label | Alerts | `[none]` | Share | Findings, rough pattern set |
|---|---|---|---|---|
| attack | 1,311 | 670 | 51.1% | 56% |
| benign | 4,550 | 3,771 | 82.9% | 97% |

First run: attack 51.3%, benign 59.9%. One SQL pattern read any `and column=` as an injection, and applications
send plain SQL in requests. It now needs a condition on constants (`or 1=1`, `'a'='a'`, `name=name`). The fix came from
SQL itself and was checked on `dev` only; 539 benign and 42 attack alerts still carry `sql_injection`, and they were left.

The attack share is not above the findings figure, so the patterns are not too narrow by that test.
The remaining gap on benign alerts is mostly `sql_injection`: a few alert types come from applications that send
SQL with constant conditions in their request bodies.

## Hand check (V1.9, 2026-12-22)

Done by the build agent (a model), not by a person. Only `dev` alerts were read. No label was
changed. Result: **50 of 50 confirmed, 0 mismatches.**

### `ait_rm`: all 5 attack alerts and 15 benign alerts (seed 0)

For every trigger event of the 20 alerts, the raw line at its file and line number was compared
with the stored event and with the label file (read directly, not through `event_labels.jsonl`):
0 raw-line differences. For alerts with thousands of triggers, a few lines of each were read by eye.

| Alert | Expected | Confirmed | Why |
|---|---|---|---|
| `6640a4bc3e4fa33a20189712267adaef` | attack | yes | 33 of 33 triggers labelled; web shell calls from the attack client |
| `8c597d590e9a929e405175f30786b123` | attack | yes | 2 of 2 `sudo` lines labelled escalation; run from the uploads directory |
| `c00d1cf2a295eea5f966802c15b5c713` | attack | yes | 48 of 48 labelled; directory brute force and the web shell upload |
| `c9c8b76c014a3d92fb1d472c30cee3cf` | attack | yes | 7,628 of 7,628 labelled; service scan, directory and WordPress scans |
| `f01488b908262ee966289e60bc9b9860` | attack | yes | 3,192 of 3,192 labelled; scanner user agents |
| `0b8c2a69b4aa647db8912d6fe9eae256` | benign | yes | public-key logins of the provisioning account |
| `498e64a42a1fa4392ccd0d74c2466336` | benign | yes | WordPress background requests from a browser |
| `52ee10aece4071ddcdf590c8279493d2` | benign | yes | public-key login of the provisioning account |
| `6c7cd85957de59d306f27e24e1ae5458` | benign | yes | WordPress background requests from a browser |
| `726a69aef50d4c23df714afa76c61019` | benign | yes | WordPress background requests; see the note below |
| `768e01baf33502c6bcd997d748ea89fb` | benign | yes | Ansible `sudo` shell commands |
| `88bb2cacfe428b3307fbb3f47b4d1ac7` | benign | yes | `rsync` of the log by the provisioning account |
| `8b79e237c2e26806d5f5c4a357178845` | benign | yes | public-key login of the provisioning account |
| `902b2658af7c9ef5cb3dfb55d5da8bfc` | benign | yes | public-key login of the provisioning account |
| `dc23f8d49b797b816b1a60d33d54e989` | benign | yes | WordPress background requests; see the note below |
| `e400a810a9c03fd7efc53b855d71dad1` | benign | yes | WordPress background requests from a browser |
| `eedd08384b777a82b3208988a1422bec` | benign | yes | public-key logins of the provisioning account |
| `f0a602293b44b3c09629a4af3a619bf8` | benign | yes | WordPress background requests from a browser |
| `f8a3a427cca33523248cc15b1dfa8a92` | benign | yes | Ansible `sudo` commands |
| `fd092ea9b3e019adc807e7f5bda3c929` | benign | yes | a browser loading an icon whose path contains "admin" |

No benign alert has a labelled trigger or context line. Note: `726a69ae` and part of `dc23f8d4`
(21 January) come from the address the attack uses on 24 January. The label files do not label
these lines, and they look like ordinary logged-in browsing. A feature built on that address would
be wrong on them.

### `real_alerts` `dev`: 15 attack and 15 benign (seed 0)

Checked for each against the source record: label, rule name as group, `rule_id`, `rule_title`,
alert and host id, split, every event field and its value, the byte spans, and that `Label` is not
in the stored raw bytes. All 30 agree. Tiers: ports, `sc-status` and the two mapped enums T0,
`external_rule_name` T1, all else T2. "Confirmed" means the mapping is right and the label is the
source's; the triagers' judgement cannot be verified from one record.

| Alert | Expected | Confirmed | Why |
|---|---|---|---|
| `11260250cec3dba3abb01e963cc56fc8` | attack | yes | probe for a readme file |
| `3d7478bbbb7c85ee28d1af216b31724a` | attack | yes | probe for a template config file |
| `5a3f81e09a2bae05b820f5f741d19161` | attack | yes | probe for a help file |
| `6a5c427fae43694e2da837d8efaa8cd1` | attack | yes | probe for a readme file |
| `72bad244226358196511d3afc7ca9f2c` | attack | yes | shell command in a query parameter |
| `78fbd892e9596b86cab7075a8bdd2740` | attack | yes | scripted single sign-on POST with a large opaque `execution` value, the shape of a known deserialization exploit; no command is readable |
| `8fb8658eee920bfb283d66edbbee3796` | attack | yes | shell injection test string in the user agent |
| `99b892e31b63a366ac9cacba29cb575d` | attack | yes | shell command in the request body |
| `a2a3eb36e238496c15a16b9b0b187c2e` | attack | yes | JNDI lookup in a header |
| `a9a61f52cf78ea933e33ebc090eddfa0` | attack | yes | expression-language injection in the query |
| `bf8b02ac8ad9ea2bef9e274e70a58fd2` | attack | yes | PUT upload of an HTML file, rejected |
| `c2f0ad3a60a34ba1bd5f462f4e6df18c` | attack | yes | class-loader parameter probe in the body |
| `ca299dcaa13fb81f2d149157fd0bd8ff` | attack | yes | JNDI lookup in a header |
| `cbc3af5f8f4d62d746bb5c0a8e81db67` | attack | yes | expression-language injection in a header |
| `eb14a0ae45369c2daa67ba93a8ee5960` | attack | yes | crafted multipart body for a server-component flaw |
| `10c5d2164cd8cc54dec08ff786218cf8` | benign | yes | serialized object exchange by a Java client |
| `3c61031d1f50ff7d9ef8d2ccdc3a61ed` | benign | yes | version-control client fetching a script |
| `3c7b8b080f45c9dc2b74fdd756b2768b` | benign | yes | application sends a query condition as a parameter |
| `61a5250b28f56ffb1bfbb491e200ce7f` | benign | yes | application sends SQL statements as a parameter |
| `74238305f143336da533b110bdb4c2e2` | benign | yes | application sends a query condition as a parameter |
| `7e762598bf90ce77bd2716605d8dda4c` | benign | yes | application sends a query condition as a parameter |
| `87c03e527f5253b45419a1c9f579425f` | benign | yes | application sends a query condition in the URL |
| `a1f671ffce28a6e1100f66e76164b0b8` | benign | yes | request for a search server's status page; the weakest of the set |
| `ae1d573053bf3011546bf4489e4b0fb8` | benign | yes | version-control client fetching a database script |
| `b76151b88a5164fd1688798b014aff1b` | benign | yes | application sends SQL as a parameter |
| `be564f75595840fe916c0661f888296c` | benign | yes | application sends a query condition as a parameter |
| `d7732ee691f6ca48fa556fda497ecf03` | benign | yes | database client inserting an error log row |
| `dcf5c5e66385af929429b1197d80c737` | benign | yes | application sends a query condition as a parameter |
| `e667856a906413d914486f61951678a2` | benign | yes | application sends SQL in the URL |
| `ea09bc34d5179ea5946b1116b73a19ee` | benign | yes | dashboard tool running its stored query |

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
This table is from `detect`. `freeze` then joins the Sigma sample files that one alert links, so all
25 get a split (`dev` 30 and `calibration` 15 attack alerts, table at the top). Take `windows` splits
from `manifest.json`, not from `alert_labels.jsonl` or `source_files.jsonl`.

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

## `real_alerts` (V1.7, 2026-12-22)

`warden bench ingest --suite real_alerts` (10 s): 8,322 records, 8,322 events, 8,322 alerts.
`bench/alert_labels.jsonl`: **2,496 attack, 5,826 benign, 241 groups**. No detection rule is run.

## `real_web` (V1.7, full ingest 2026-12-23)

The store holds both organisations in full: **8,926,356 events from 189 files**, 15.0 GB. No date
restriction was applied. X's `syslog`, Y's `syslog` and the error logs are left out, as planned.
Access logs parse at 100.0% (5 malformed lines of 7.6 million). The event total and every labelled
total are those of the loader-only pass of 2026-12-22.

### Parse table, organisation X

| Organisation | Log | Files | Lines | Events | Malformed | Skipped | Parse rate |
|---|---|---|---|---|---|---|---|
| X | access | 17 (2 empty) | 213,205 | 213,205 | 0 | 0 | 100% |
| X | `auth.log` | 5 | 4,334 | 4,333 | 0 | 1 | 99.98% |

### Parse table, organisation Y

| Log | Files | Lines | Events | Malformed | Skipped | Parse rate |
|---|---|---|---|---|---|---|
| virtual-host access | 160 | 7,272,925 | 7,272,920 | 5 | 0 | 99.9999% |
| CyberPanel access | 1 | 127,589 | 127,589 | 0 | 0 | 100% |
| LiteSpeed access | 1 | 21,926 | 21,926 | 0 | 0 | 100% |
| `auth.log` | 5 | 3,111,108 | 1,286,383 | 0 | 1,824,725 | 41% (other messages are skipped) |

The archive holds access logs for **18** virtual hosts; the findings file says 23. The file count
(160) and the line count (7,272,925) agree with it.

### Labelled lines beside the findings table

Organisation Y, all logs, agrees with the findings table: virtual-host access **4,849,328**
(`bruteforce_login_web` 4,577,209, `dir_scan` 270,415, `file_inclusion` 1,704), `auth.log`
**1,946,555** (`bruteforce_login_server_attempt` 1,946,540, `dir_scan` 21, the intrusion steps),
CyberPanel **6,865** (`dir_scan` 5,083, `cyberpanel_login_success` 1,422,
`cyberpanel_login_attempt` 359, `file_inclusion` 1). LiteSpeed, which the table does not list: 152.

Organisation X (a line matching two rules of one label is one line and two matches):

| Label | Lines | Rule matches | Findings table |
|---|---|---|---|
| all labelled access lines | 11,478 | - | 11,474 |
| `dir_scan` | 10,849 | 10,849 | 10,848 |
| `sql_injection_attempt` | 176 | 529 | 521 |
| `dir_scan_go` | 136 | 136 | 136 |
| `rce_read_file` | 135 | 135 | 134 |
| `remote_code` | 96 | 131 | 130 |
| `rce_shell` | 55 | 59 | 59 |

The differences of 1 to 8 are not explained. X `auth.log`: 2 labelled lines (`remote_code`); the
findings table gives 6 over `auth.log`, `syslog` and the error logs together.

In the store: 5,846,907 attack events (access logs 4,867,823, `auth.log` 979,084).

Over all of Y's `auth.log`, labelled lines that the loader turns into no event:
`password_change` 2 of 2 (**no alert can cover this step**), `bruteforce_login_server_attempt`
967,471 of 1,946,540, `dir_scan` 7 of 21. Every other intrusion step has its event.

### Alerts

`warden bench detect`: 190 rules, 7,118,209 hits, **42,322 alerts**, 0 errors, 24 minutes. Labels:
26,343 attack, 9,247 ambiguous (left out of the manifest), 6,732 unlabelled. By organisation in the
manifest: X 87 attack and 33 unlabelled, Y 26,256 and 6,699. An alert with no labelled event is
`unlabelled`, never benign.

| Rule | attack | ambiguous | unlabelled |
|---|---|---|---|
| Login POST burst (threshold) | 17,898 | 1,342 | 2,593 |
| Administration path accessed (informational) | 547 | 3,165 | 1,118 |
| SSH failed password | 4,589 | 0 | 0 |
| 4xx scan (threshold) | 318 | 2,276 | 720 |
| SSH brute force (threshold) | 2,933 | 0 | 0 |
| 5xx burst (threshold) | 18 | 701 | 1,994 |
| Script requested under an uploads path | 2 | 929 | 300 |
| Sudo command executed (informational) | 5 | 647 | 1 |
| Suspicious user agents of recon tools | 0 | 128 | 1 |
| Path traversal exploitation attempts | 32 | 11 | 4 |
| SSH login succeeded (informational) | 0 | 44 | 0 |
| Suspicious Windows strings in URI | 0 | 4 | 1 |
| Sudo to a shell | 1 | 0 | 0 |

**The break-in.** Four alerts cover it: all twelve steps on the two rogue sites (`add_vhost`,
`make_directory`, `change_ownership`, `change_permissions`, `make_files`, `delete_vhost`). The
`password_change` step has no event and so no alert. Every other attack alert of organisation Y carries
a password guessing (25,417), scanning or file inclusion label.

### Alerts per month

42,322 alerts on 195 days from 14 December 2023 to 7 October 2025. April
2025 holds 40,730; the busiest day is 23 April (3,332).

| 2023-12 | 2024 | 2025-01 | 2025-02 | 2025-03 | 2025-04 | 2025-05 | 2025-09 | 2025-10 |
|---|---|---|---|---|---|---|---|---|
| 108 | 472 | 75 | 11 | 577 | 40,730 | 48 | 123 | 178 |

### Year of `auth.log`

2025 for both, equal to the year of the same organisation's access logs, and the months match
(X: September and October; Y: March to May). The archive member dates are in 2026 (X 8 April,
Y 10 March), so they do not contradict 2025 but cannot confirm it.

## `real_alerts` errors of the alert model (V3.4, G2, 2026-12-23)

`ml` on `dev`, out of fold, after the second leakage fix: 1,207 attacks found, 104 missed, 512 false
alarms, 4,038 benign alerts passed. F1 0.797 at the decision threshold and 0.7996 in grouped
cross-validation, under the 0.80 target.

| Where | Count | Share |
|---|---|---|
| False alarms on a request the server refused (4xx) | 279 | 54% of 512 |
| False alarms on alerts labelled code or command execution | 194 | 38% of 512 |
| False alarms in the five largest alert types | 145 | 28% of 512 |
| Misses in the two largest alert types (sensitive paths, Log4j) | 30 | 29% of 104 |

Of the 142 alert types, 25 hold both labels, and in several of them the model calls every alert an
attack: the dataset marks many failed probes of an exploit as benign and others of the same type as
attack. No field mapping error and no single cause was found. The model was not tuned on these
numbers.

## Typed facts and fusion without agents (2026-12-23)

**Without typed facts** (`run_no_typed_facts`, `dev`, grouped cross-validation at the classifier's own
threshold), the chosen model's F1 falls from 0.7996 to 0.6829 on `real_alerts` and from 0.873 to
0.815 on `windows`.

**Fusion fitted without agent results** (`bench fit-fusion`). Decisions on `calibration`, before the
gate; the thresholds were fitted on the same alerts, so this is not an independent check:

| Suite | Label | close | escalate | person |
|---|---|---|---|---|
| `real_alerts` | attack | 3 | 273 | 120 |
| `real_alerts` | benign | 155 | 23 | 215 |
| `windows` | attack | 0 | 11 | 4 |
| `windows` | benign | 0 | 1 | 21 |

On `windows` nothing can be closed: 15 calibration attacks are too few. Without agents `hybrid`
closes nothing on any suite, so "close" here is only what the deferral would allow.

## Gate G4: the trade-off and the operating point (2026-12-24)

G4 did not pass (TASKS.md), so its fallback applies: report the trade-off and pick the point that keeps
the missed-attack bound. `real_alerts`, the ML layer alone: limits fitted on `calibration`, applied to
the out-of-fold scores of the 5,861 `dev` alerts; 95% intervals resampled over alert types.

| Allowed miss rate in the fit | Looks harmless below | Handled without a person | Right when handled | Attacks called harmless |
|---|---|---|---|---|
| 0.3% to 1% | 0.0750 | 70.3% [34.1, 84.3] | 96.6% [84.5, 99.0] | 0.6% [0.1, 1.5] |
| 1.5% to 5% | 0.1495 | 74.4% [40.5, 87.1] | 96.4% [85.9, 98.7] | 2.0% [1.0, 3.6] |

The scores are steps, so there are only these two points. Above 0.6364 an alert counts as an attack in
both.

**Chosen: 0.0750** (allowed miss rate 1%). It is the only point whose whole interval stays under the 2%
bound, for 4 points less automation. The other two G4 limits hold on the point values, but the intervals
over alert types are wide and reach below both.

What this decides, and what it does not:

- It is how the ML scores of the frozen test will be read as three groups, fixed before that test runs.
- It closes nothing in the product. The gate still needs a trusted citation to close an alert, and
  letting ML close alone would be a change of policy for the user to approve.
- `fusion.json` keeps its 2% limits. `hybrid` closes nothing on `real_alerts` with either point.
- On `windows` nothing can be closed: 15 calibration attacks, 49 needed.

## The combined method: a flaw found in its rehearsal (`dev`, 2026-12-24)

The first run of `hybrid` with real agents results (`dev`, informed) answered 21 of 200 `real_alerts` alerts and 9 of 75
`windows` alerts. Cause: when the agents' run ended without a verdict, which is most of the time, `hybrid` also dropped
an escalation that rested on the ML score alone. The live cascade does not: outside the unsure band it escalates without
asking the agents. Three ways to combine, on the stored results (ML scores out of fold, ML-only upper limit):

| Suite | Rule | Says attack | Right | Attacks caught |
|---|---|---|---|---|
| `real_alerts`, 153 | as built | 6 | 6 | 6 of 29 |
| `real_alerts`, 153 | **the ML escalation stands** | 12 | 8 (67%) | 8 of 29 |
| `real_alerts`, 153 | and the agents' "attack" counts in the unsure band | 30 | 18 (60%) | 18 of 29 |
| `real_alerts`, 153 | for comparison: the 30 highest ML scores | 30 | 22 (73%) | 22 of 29 |
| `windows`, 75 | as built | 9 | 8 (89%) | 8 of 30 |
| `windows`, 75 | **the ML escalation stands** | 27 | 25 (93%) | 25 of 30 |
| `windows`, 75 | and the agents' "attack" counts in the unsure band | 48 | 26 (54%) | 26 of 30 |
| `windows`, 75 | for comparison: the 48 highest ML scores | 48 | 28 (58%) | 28 of 30 |

**Decided:** the ML escalation stands. It is what the live cascade already does, and it can only raise an alert, never
close one. The agents' own "attack" in the unsure band does not count as a decision: on `windows` it adds 21 answers of
which 1 is right, and on both suites the ML score alone does better at the same number. Their findings go to the person
who gets the alert. No test alert had been run when this was changed.

`hybrid` run again on `dev` after the change: `windows` 34 of 75 answered, 25 right (73.5% [43.9, 100]), 25 of 30 attacks
caught; `real_alerts` 32 of 200 answered, 16 right (50.0% [23.8, 74.4]), 16 of 41 caught. These use the cross-fitted
stacker scores, which are not on the same scale as the limits (G4, TASKS.md). On the test alerts of `real_alerts` one
final stacker with ML as its only signal is used, and its limits are the ML limits.
