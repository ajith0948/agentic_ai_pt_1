# After the frozen test: the new agents and the best guess

Written 2026-12-25. Every score is in [tables.md](tables.md) and [summary.json](summary.json), beside the frozen results they are
compared with. The frozen report in [../bench_v2/](../bench_v2/analysis.md) is unchanged and stays the official result.

**Read this first: these numbers are not an independent proof.** The test alerts had been scored and analysed on 2026-12-24, and what
was learnt from that ("the agents are careful but answer too little") is why the new agents exist. No prompt, rule or limit was chosen
on test answers: the combining rule was chosen on `dev` and committed (`48b5238`) before the first new test run. A fair proof needs
alerts nobody has looked at.

## 1. In short

Right out of **all** alerts; an alert without an answer counts as wrong. Square brackets: 95% intervals over alert types.

| | Real SOC alerts, test (1,672) | Windows, test (244) |
|---|---|---|
| ML (unchanged) | 84.9% [68.0, 97.6], 4 of 789 attacks missed | 80.3% [72.5, 86.2], 43 of 167 missed |
| Agents, frozen version | 38.5% of its 200 (not shown the ML score: 39.5%) | 25.8% |
| **Agents, new** | **89.4% [78.9, 97.5]**, 32 missed | **80.7% [72.8, 86.7]**, 38 missed |
| Combined, frozen version | 29.5% of its 200 | 54.1% |
| **Combined, new** | **83.6% [64.4, 97.6]**, 3 missed | **89.8% [86.3, 93.2]**, 14 missed |
| Always the more common answer | 52.8% | 68.4% |
| Usual answer of the alert type, learnt on `dev` | 77.3% | - |

1. **The goal of about 80% is reached on both test sets, by ML, by the agents and by the combination.** For most of these numbers the
   interval reaches below 80%, and it was not reached everywhere: see section 3.
2. **On Windows the layers help each other.** The combination is 9.4 points better than ML alone [3.5, 17.5] and 9.0 better than the
   agents alone [3.9, 16.5]. ML and the agents miss different attacks: the agents found 29 that ML missed, ML 24 that they missed.
3. **On real SOC alerts the combination is not better than its parts.** It misses the fewest attacks (3 of 789) but is 1.3 points
   below ML [-3.6, 0.0] and 5.8 below the agents [-15.6, 2.3]. ML misses only 4 attacks there, so the agents can add little but
   false alarms.

## 2. What the real SOC result rests on

The six largest of 52 alert types hold 1,224 of the 1,672 alerts. In five of them, all alerts have the same label.

| Type | Alerts | Attacks | ML | Agents | Combined |
|---|---|---|---|---|---|
| 1 | 361 | 0 | 100% | 99% | 100% |
| 2 | 298 | 0 | 46% | 67% | 39% |
| 3 | 278 | 278 | 100% | 100% | 100% |
| 4 | 161 | 161 | 100% | 100% | 100% |
| 5 | 64 | 45 | 72% | 70% | 70% |
| 6 | 62 | 0 | 100% | 100% | 100% |

Type 2 alone explains most of the false alarms (the combination calls about 180 of its 298 harmless alerts an attack) and most of the
distance between the combination and the agents. With every type counted equally, the order turns round: ML 92.4%, combination 92.2%,
agents 90.3%. So the agents are **not** proven better than ML: +4.5 points [-2.3, +12.5].

The combining rule was not changed because of this. Choosing it again on these alerts would make the score look better and mean less.

## 3. Where it is still weak

- **`calibration`, real SOC alerts (200 of 789): agents 69.0%, combination 71.0%.** Attacks are found (96 of 99), but 55 of 101 harmless
  alerts are called attacks, 18 of them of one type and the rest spread over many. The result depends on which alert types a company has.
- **Server logs (testbed `ait_santos`, never tuned on): many false alarms, and too few attacks to judge.** Of 5 attack alerts the agents
  find 5 and the combination 4; it loses the one with web shell commands, which ML calls harmless and the agents flagged, but not firmly. Of 200
  harmless alerts the agents call 70 an attack, the combination 22.
- **Real web servers (`real_web`, 304 alerts, counts only).** All 62 server login brute-force alerts are found. For web login
  brute force, the agents find 144 of 166 and the combination 113. ML alone found 7,601 of all 17,895. File changes and permission changes are
  mostly missed, and of 63 alerts without a label the combination calls 55 an attack.
- **Attacks that raise no alert are not in any of these numbers.** 166 of 250 Windows attack recordings with readable events raise none
  (the rule layer, postponed by decision).
- **Answers move a little between runs.** The local model does not repeat itself exactly: Windows `dev` gave 96.0% in the first run
  and 93.3% in the next, `calibration` 89.2%.

## 4. What it means for use

The best guess sorts the queue for a person. It closes nothing and starts nothing, and that should stay so: between 0.4% (real SOC
alerts) and 8.4% (Windows) of the attacks are called harmless. An alert takes about 2.3 seconds on the local model.

## 5. How it was run

- One run per split, `qwen3.5:4b` on this PC, no cloud model. No error, no alert without an answer.
- The shell that started the runs was stopped once because the PC was short of memory. The run in progress went on by itself and
  finished; no alert was answered twice. The next start failed on a mistake in the helper script, before anything was run.
- Samples were the same as in the frozen test: `ait_santos` every attack alert and 200 others, `real_web` every intrusion alert and
  300 others. The new agents ran on all 1,672 real SOC alerts, the frozen agents on 200 of them.

## 6. What would prove it

New alerts nobody has looked at: a new public recording, or a shadow run on real logs (`warden shadow run --logs DIR --agents`,
[docs/own_environment_capture.md](../../../docs/own_environment_capture.md)).
