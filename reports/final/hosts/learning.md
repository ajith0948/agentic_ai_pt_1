# Windows and server logs: what was learned, before the sealed recordings

Written 2026-12-26. Everything here was measured on recordings that could be looked at. It shows which ideas help; it is **not** a proof.

## The team now

Sign-ins are counted by code. For Windows events, public expert rules and ML can call an attack at once; ML never calls anything harmless by itself.
A local model reads the rest and answers in fixed words. See ARCHITECTURE §17.14.

## Windows practice alerts

227 different alerts, at most a few per rule. ML had never seen the source it is scored on. Attacks and harmless alerts count the same.

| | Attacks right | Harmless right | Average |
|---|---|---|---|
| ML alone | 129 of 167 | 51 of 60 | 81.1% |
| Reader alone | 107 of 167 | 58 of 60 | 80.4% |
| **All together** | **133 of 167** | **57 of 60** | **87.3%** |

Two warnings:

- Averaged **per source** instead of over all alerts, ML alone is right on about 73%: a small source of 17 alerts is only 29% right.
- The expert rules raise no false alarm here, but that is by construction: rules that matched a harmless learning computer were removed (4 of 1,163).
  Only the sealed test can show how often they are wrong.

## Server practice alerts

145 of 152 answered alerts were right (95%), 60 more sudo alerts after the last change of wording all right. Before: SSH logins 0 of 30, mail logins
0 of 18. The seven left: four real scans that the publisher does not label, and three alerts for many requests to a login page that count as password
guessing. The reader's wording was improved on these alerts, so this number is too good.

## What was tried and not kept

| Idea | Why not |
|---|---|
| Expert rules rated low or medium as clues for ML | Every alert matches its own rule: harmless ones looked worse |
| Learning from all events of the OTRF recordings | They hold a computer's routine work too, all labelled "attack": harmless alerts right fell from 82% to 65%. Now only its events that an expert rule finds hostile are learned from |
| More weight on harmless alerts | No gain on sources left out |

## Also fixed

- `auth.log` with ISO timestamps, and OpenSSH's new name `sshd-session`, as current Debian and Ubuntu write them, were skipped without a word.

## Learning material

Splunk attack_data, OTRF Security-Datasets, atomic-evtx and EVTX-to-MITRE (open halves), Sigma regression data; harmless: BOTS v1 without the three
machines its publisher attacked, the office computers of AInception variant 7, and three computers of evtx-baseline. The old test part of the
`windows` suite (evtx-baseline Windows 11 and servers of 2022, EVTX-ATTACK-SAMPLES) was **not** used.

There is no download command for these yet. Splunk attack_data (`github.com/splunk/attack_data`, Sysmon logs only) goes to
`data/raw/new_data/splunk/`, the zip files of OTRF Security-Datasets (`github.com/OTRF/Security-Datasets`) to `otrf/`, the Sysmon part of BOTS v1
(`github.com/splunk/botsv1`, JSON) to `botsv1/`. The rest comes from the earlier tests (`warden bench`, `../new_data/PLAN.md`). Without a trained model
WARDEN says so in `warden doctor` and uses the older agents for these alerts.
