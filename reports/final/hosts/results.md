# Windows and server logs: result of the sealed test

Run once on 2026-12-26 with the design frozen in commit `98e9c0a`. Nothing was changed or answered again afterwards. Right out of **all** alerts;
every alert got an answer.

| Suite | Alerts | ML | Agents | **Combined** | Attacks and harmless counted equally | Attacks found | False alarms |
|---|---|---|---|---|---|---|---|
| **Windows** | 187 | 84.0% | 84.0% | **96.3%** [92.7, 98.7] | 96.8% | 135 of 141 | 1 of 46 |
| **Servers** | 199 | 57.3% (85.1% of the 134 it can read) | 77.9% | **81.4%** [71.4, 88.8] | 81.5% | 40 of 49 | 28 of 150 |

The goal (at least 70% combined, better 80%) is met on both suites. It is **not** met on every source:

| Source | Alerts | ML | Agents | Combined | Attacks found | False alarms |
|---|---|---|---|---|---|---|
| ATLASv2, two work PCs | 33 | 24.2% | 100.0% | 100.0% | 16 of 16 | 0 of 17 |
| COMISET, students' computers | 29 | 93.1% | 100.0% | 96.6% | none in it | 1 of 29 |
| atomic-evtx, sealed techniques | 119 | 99.2% | 75.6% | 95.8% | 114 of 119 | none in it |
| EVTX-to-MITRE, sealed techniques | 6 (too few to count) | 66.7% | 83.3% | 83.3% | 5 of 6 | none in it |
| AIT, three testbeds | 108 | 44.4% | 78.7% | 94.4% | 32 of 33 | 5 of 75 |
| **Security-Gym, real servers** | 91 | 72.5% | 76.9% | **65.9%** | **8 of 16** | **23 of 75** |

"Agents" is the team without ML and expert rules. ML reads Windows events and web requests; on other server alerts it has no opinion, which counts as
wrong here.

Earlier designs reached 66.0% on Windows and 66.9% on servers on new recordings. Those were other recordings, so the difference is only a hint.

## What to expect on a new network

- **Windows: well above 80% is likely, 96% is not a promise.** There were only 46 harmless alerts, and the attacks are test runs of known techniques.
- **Servers: about 65% to 80%.** AIT is the kind of network we had learned from; Security-Gym is the only source that was new in kind, and there the
  system was right on two alerts in three.

## Checks made after the test, because the Windows result looked too good

- **Does ML only recognise the tool that made the recordings?** atomic-evtx and some learning data were made with the same public tool. Without ML,
  expert rules and reader still find 109 of the 119 attacks. Of the 71 alerts that do not name the tool, 66 were found.
- **Little variety.** The 16 attack alerts of ATLASv2 are 6 different ones; the 119 of atomic-evtx are 110.
- **ML alone fails on real work PCs:** 8 of 33 (ATLASv2). It called 15 of 17 harmless alerts attacks, none of them strongly enough to decide. The rule
  that ML must be very sure, and never decides "harmless", is what kept this out of the answer.

## Mistakes on servers

| Mistakes | What happened |
|---|---|
| 10 false alarms, Security-Gym | An internet scanner that names itself (`zgrab`) is labelled harmless by the publisher. We call scanners attacks. They count as wrong here |
| 8 false alarms, Security-Gym | Visits to an administration page of a web site: read as probing |
| 2 false alarms, Security-Gym | Requests by a command line program that ML was sure are attacks |
| 6 false alarms (3 Security-Gym, 3 AIT) | Bursts of requests or harmless monitoring counted as password guessing or a scan |
| 2 false alarms, AIT | Nmap scans the publisher does not label |
| 4 missed attacks | A login with a stolen password or key looks like any other login. Reading one alert cannot show it |
| 4 missed attacks | Password guessing spread out so that no single source reaches 8 failures |
| 1 missed attack, AIT | An ordinary-looking request to an administration page |

What would help: people's answers (site memory) for the administration pages, and counting failures over all sources for spread-out guessing. Neither
was added after the test, so neither is in the numbers.

## Limits

- Security-Gym's harmless lines were cleaned of failed logins and attack-like requests by its publisher, and still gave the most false alarms.
- The 46 harmless Windows alerts are 36 different ones, from two people's PCs and one student network.
- Half or a quarter of each sample is attacks. In a real queue attacks are far rarer, so a larger part of what is called an attack is a false alarm.
- The server run was stopped once from outside for lack of memory; the process itself went on and no answer was given twice.
