# Windows and server logs: the plan

Written 2026-12-26, before any of the sealed recordings below was opened.

**Goal.** The combined answer is right on **at least 70%** of all alerts on Windows and on server logs, better 80%, on recordings WARDEN has never
seen. An alert without an answer counts as wrong. Starting point on new recordings (`../new_data/analysis.md`): Windows 66.0%, servers 66.9%.

## What went wrong before (opened data only)

| Cause | Where | General answer |
|---|---|---|
| ML learned Windows from 61 alerts | Windows: ML calls every "Elevated System Shell" and "Short Name Path" alert an attack | Learn from many computers, and from what an event says, not from which rule fired |
| The reader has no word for a normal sign-in | "SSH login succeeded" becomes "credential access" | A word for it, and facts about the sign-in's history counted by code |
| Many failed logins always count as guessing | A mail program with an old password | Count how many names were tried, and whether the same failures go on day after day |
| One hostile word from the reader decides | "discovery" for a normal Windows component | Weigh the reader's answers on learning data |

No rule, limit or word may name something found in only one recording. A change stays only if it helps when whole sources are left out of the learning.

## Learning material (may be opened and studied)

Everything opened earlier (evtx-baseline, Sigma regression data, EVTX-ATTACK-SAMPLES, the open halves of atomic-evtx and EVTX-to-MITRE, AInception
variant 7, AIT russellmitchell, fox, harrison and shaw), and new: BOTS v1 (Sysmon), OTRF Security-Datasets (Windows, single techniques) and Splunk
attack_data (Sysmon). Splunk recordings of a technique in the sealed half of atomic-evtx are not downloaded: both run the same tests.

## Sealed recordings (opened once, after the freeze)

| Suite | Source | Attacks | Harmless | Label |
|---|---|---|---|---|
| Windows | ATLASv2 | ten attacks on two work PCs | four days of real work by two researchers on the same PCs | the publisher's process labels |
| Windows | COMISET, real network, first part of the file | none | a month of students' computers | the publisher: no attack was run |
| Windows | atomic-evtx and EVTX-to-MITRE, sealed halves | techniques not in the learning material | none | the recording |
| Servers | Security-Gym | ten campaigns | four real personal servers | the publisher's label per line |
| Servers | AIT wardbeck, wheeler, wilson | one intrusion each | the same testbeds | the publisher's label per line |

`ait_santos` stays closed.

## The test

- Alerts come from our own rules. A server or ATLASv2 alert is an attack if an event that triggered it is labelled as one.
- At most 150 alerts per label and suite, seeded, with the caps of `../new_data/PLAN.md` (10 per rule and recording group; 30 per rule for harmless
  Windows alerts), shared evenly between the sources. The counts are reported; a source with fewer than 20 alerts is reported beside the total.
- Reported per suite and per source: ML, agents and combined, right out of all alerts; attacks found; false alarms; intervals over groups.
- Code, models, prompts and limits are frozen by hash and committed first. Each source is opened once. Every result is published.

## Limits known beforehand

- The attacks of ATLASv2 are very alike, and those of Security-Gym are scripted, so a good number says little about other attacks.
- In COMISET and the sealed halves, attacks and harmless alerts come from different computers. ATLASv2 and the server sources have both on one machine,
  and count more.
- AIT's testbeds are built alike: the three sealed ones are new recordings, not a new kind of network.
- Half the sample is attacks. A real queue holds far fewer, so more of its alerts would be false alarms.
