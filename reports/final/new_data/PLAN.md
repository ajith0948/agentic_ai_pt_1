# Test on new recordings: the plan

Written 2026-12-25, before any model answered any of these alerts. The system under test is the one of commit `44e1535`: models,
prompts, limits and the combining rule stay as they are. Code: `src/warden/eval/new_data.py`.

**Question.** Are the new agents and the best guess right on about 80% of all alerts on data nobody here has looked at?

## Data

All recordings are public and were downloaded on 2026-12-25. None was used before in this project.

| Suite | Attacks | Harmless |
|---|---|---|
| `windows_new` | [atomic-evtx](https://github.com/arniki/atomic-evtx) `8de5fa8f` (Atomic Red Team tests on Windows 10) and [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) `474856008` | [AInception](https://zenodo.org/records/17659656) SL300 variant 7: office PCs and servers on the five days before its attack |
| `server_new` | [AIT-LDSv2](https://zenodo.org/records/5789064) testbeds fox, harrison, shaw: Apache access logs and `auth.log`, labelled line by line | the other alerts of the same testbeds |
| `web_new` | [open-appsec](https://github.com/openappsec/waf-comparison-project) malicious requests, and [requests blocked on a production server](https://zenodo.org/records/17178461) in the first half of August 2025 | open-appsec requests recorded while people used real web sites |

**Not used: AInception's own attack labels.** They mark everything that happened while an attack step ran, on every machine: opening
Firefox or Outlook on an office PC counts as "malicious" there.

**Sealed for later.** Half of the attack techniques and folders, half of the web sites, the later half of the blocked requests, and the
testbeds wardbeck, wheeler and wilson are never opened by the code (`is_sealed`). If something is improved after this test, they are the
next fair test.

## What is an alert, and what is its right answer

- **Windows and server logs:** our own rules raise the alerts. An alert from an attack recording is an attack (as in the `windows` suite); a
  server alert is an attack if a line that triggered it is labelled. An alert with a labelled line only in its context is left out.
- **Web:** every request counts as one alert, because these sources have no alerts of their own. Harmless requests are drawn half from those a
  simple keyword filter would raise and half from the others. The blocked requests are attacks by the word of a firewall rule, not of a person.

## Sample

At most 150 alerts per label and suite, in a fixed pseudo-random order (seed 20261225), so that nothing common decides the score:
at most 10 per rule on Windows (2 per recording), 10 per rule and testbed on servers, 11 per attack kind and 2 per site on web.

**Changed after the alerts were counted and before any model answered one (2026-12-25, 12:20):** harmless Windows alerts have a cap of 30 per
rule and none per recording. The office logs are only 8 long recordings that raise 6 kinds of alert, so the first caps would have left 16
harmless alerts. Even now most of them come from three rules, so the Windows false-alarm number says little about other kinds.

## What is reported

For ML, the agents (`team`) and the best guess (`guess`): right answers out of all alerts, with 95% intervals over groups; attacks found;
false alarms. No answer counts as wrong. The goal is met on a suite when the best guess is right on at least 80%. Every suite is reported,
whatever comes out. A run that stops goes on where it was; no answer is replaced.

## Limits known beforehand

- On Windows, attacks and harmless activity come from different machines, so part of a good score can come from recognising the machine.
- An attack recording also holds a few ordinary events; an alert on one of them counts as an attack.
- The samples are half attacks. A real queue holds far fewer, so more of its alerts would be false alarms.

**Speed change on 2026-12-25, before any server answer.** The first server run was stopped after an
hour without an answer: the injection check slowed down sharply on alerts naming up to 209,086 log
lines. Its lookup was made faster. On the 171 sampled server alerts with at most 10,000 trigger
lines, the old and the new code gave identical reports; the 10 larger alerts were not compared. The
Windows and web runs were already finished with the old code. Models, prompts, limits and the
combining rule are unchanged.
