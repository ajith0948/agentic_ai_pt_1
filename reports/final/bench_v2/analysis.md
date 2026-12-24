# WARDEN-Bench v2: what the frozen test shows

Written 2026-12-24, after all 18 planned test runs. Files used, all in this folder:

- [tables.md](tables.md) and [summary.json](summary.json): every score and count (the report generator's output). **[T]**
- [fixed_readings.json](fixed_readings.json): the two readings fixed before the test in [freeze.json](freeze.json). **[F]**
- [after_test_counts.json](after_test_counts.json): counts looked up after the results were open. They explain results; they were
  not planned and nothing was changed with them. **[A]**
- [test_log.md](test_log.md): what went differently from the plan (a memory problem, a PC restart). No answer was replaced.

Square brackets hold 95% intervals, resampled over alert types. "Decided" counts only the alerts a method answered.

## 1. In short

1. **Machine learning is the part that works.** On 1,672 real SOC alerts of types it never saw, it scores F1 0.862
   [0.615, 0.983], accuracy 84.9%, and misses 4 of 789 attacks [T]. The interval is wide.
2. **Sorted into three groups, ML handled 58.0% of the real alerts and was right on 98.0% of them. None of the 462 alerts it put
   in the harmless group was an attack** [F]. The target was 60% handled, so it is narrowly missed.
3. **The agents are careful but answer too little.** On 200 real alerts they answered 82 and were right on 77 (blind: 79 of 79) [T].
   The rest went to a person. ML alone was right on every alert the agents got right [T, McNemar "decided"].
4. **It is not proven that the agents add to ML**, by the rule fixed before the test [F].
5. **The combined decision is, in practice, the ML layer.** On real alerts its score gives the same answer as ML alone on 200 of 200
   alerts. The three layers all run, but combining them brought no measured gain (section 4).
6. **The models do not transfer to web server logs.** ML called 10,294 of 17,895 web login brute-force alerts harmless [T].
7. **On Windows the rules notice too little.** Only 84 of the 250 attack recordings with readable events raised an alert; 166 raised
   none [A]. Every Windows score here is about attacks that did raise one, so it says nothing about those 166.

## 2. Targets

| Target (README §5.1, as set before the test) | Real alerts | Windows | Met? |
|---|---|---|---|
| Rule risk score: balanced accuracy ≥ 0.60 (Windows) | - | 0.500 | **No.** It called all 244 alerts attacks |
| ML: F1 ≥ 0.80 | 0.862 [0.615, 0.983] | 0.838 [0.769, 0.888] | **Yes** on the score itself; both intervals reach below 0.80 |
| Agents: F1 ≥ 0.70 on decided alerts, at ≥ 70% coverage | 0.969 at 41% | 0.813 at 38% | **No.** Coverage is missed |
| Combined: accuracy ≥ 0.90 on automatic decisions, at ≥ 60% automatic | 0.894 at 33% | 0.957 at 57% | **No.** Windows misses on coverage only |
| Attacks closed by the system ≤ 2% | 0 | 0 | Yes, but only because it closed nothing |
| Median time per alert ≤ 90 s | 34 s | 39 s | Yes |

All numbers: [T].

## 3. Real SOC alerts (the headline)

| Method | Alerts | F1 | Attacks missed | Answered |
|---|---|---|---|---|
| ML | 1,672 | 0.862 [0.615, 0.983] | 4 of 789 | all |
| Reference: majority label of the attack type, learnt on `dev` | 1,672 | 0.793 [0.448, 0.977] | 62 of 789 | all |
| Reference: published average of 16 LLMs | different split | 0.709 | - | - |
| Reference: call everything an attack | 1,672 | 0.641 [0.320, 0.919] | 0 | all |
| Agents, not shown the ML score | 200 | 1.000 decided, 0.566 strict | 0 called harmless | 79 |
| Agents, shown the ML score | 200 | 0.969 decided, 0.556 strict | 0 called harmless | 82 |
| Combined | 200 | 0.944 decided, 0.456 strict | 0 called harmless | 66 |

[T]. ML is ahead of every reference, but its interval overlaps theirs: 52 alert types are few, and a handful of large types decide
the score. ML's weak side is false alarms: 248 of 883 harmless alerts called attacks at its normal threshold.

**The three-group reading, fixed before the test** [F]:

| | Alerts | Wrong |
|---|---|---|
| Looks harmless (score below 0.075) | 462 | 0 |
| Attack (score above 0.636) | 508 | 19 |
| A person looks | 702 | - (300 of them are attacks [A]) |

Handled without a person: 58.0% [30.5, 82.7]. Right when handled: 98.0% [90.3, 100]. Attacks called harmless: 0 of 789. The
interval printed for that zero, [0, 0], is a limit of the method, not proof that the true rate is zero; and the 462 harmless
alerts come from only 5 alert types [A]. On `dev` the same reading gave 70.3%, 96.6% and 0.6%.

**Do the agents add to ML?** Among the 85 alerts ML was unsure about, the agents said "attack" 21 times and were right 21 times;
the 21 alerts with the highest ML scores held 16 attacks. The difference is +0.24, with an interval from 0 to 1, so by the rule fixed
before the test the answer is **not proven** [F]. The reason is visible: 17 of the 21 are of one alert type [A]. On `dev`, the agents
were not better than ML.

## 4. What each layer really does in the combined decision

The rules raise the alert (on real SOC alerts, the companies' own products did). A combined score then says escalate, close or ask,
and the agents can only stop a close or allow it. [A]:

| | Real alerts (200) | Windows (244) | Testbed (205) | Web servers (304) |
|---|---|---|---|---|
| Called attack because of the scores | 61, of them 59 attacks | 138, of them 132 attacks | 0 | 33, of them 9 on attack labels |
| Called attack because the agents stopped a close | 5, of them 0 attacks | 0 | 23, of them 1 attack | 1, on an attack label |
| Agents said "attack", combined method left it to a person | 21, of them 21 attacks | 46, of them 18 attacks | 2, of them 2 attacks | 7, of them 5 on attack labels |

- **The combined score is almost only ML.** On real alerts ML is its one signal, and its answers are those of ML alone on 200 of
  200 alerts. On Windows the rule risk score has a small weight, and a negative one: more rule risk lowers the score.
- **The Windows gain is a lower cut-off, not teamwork.** The combined decision catches 132 of 167 attacks with 6 false alarms, ML at its
  normal threshold 124 with 5 [T]. ML alone at its own calibrated limit catches 129 with 5 [A].
- **The agents did not improve any combined score.** What they were able to do (stop a close) was wrong 27 of 28 times on real alerts
  and the testbed. This was fixed in advance: on `dev` their opinion had added nothing, so the fusion was fitted without it.
- Letting the agents' "attack" count when the scores are unsure would have been right 21 of 21 times on real alerts and 18 of 46
  times on Windows. That is seen only now, on the test data, so it is **an idea for a new test, not a result**. The same rule was
  tried on `dev` and did not help there (docs/bench_v2_counts.md, gate G4).

So the goal "three layers that are better together" is **not reached**. What each layer does give: the rules raise the alerts, ML ranks
them, and the agents write an investigation with checked citations. When the agents said "attack" they were right on 94% (shown the ML
score) and 100% (not shown it) of real alerts, and on 68% of Windows alerts [T].

## 5. Why the agents answer so little

Of the 118 real alerts the agents (shown the ML score) left open, 116 ended with "insufficient evidence" [A]. They closed nothing on
any suite [T]. Closing needs cited evidence that something is harmless, and the typed facts rarely hold such evidence. The remedies tried on
`dev` are recorded in docs/bakeoff.md; none passed its check.

## 6. Logs where only counts are possible

**Web server logs of two organisations** (33,075 alerts) [T]:

- The documented break-in at organisation Y raised 4 alerts, and they cover all 12 of its steps listed in the table. The rules
  escalated all 4. ML has no score for them (they are not web requests), so the agents and the combined decision passed all 4 to a
  person [A]. Nothing was closed.
- ML called 10,294 of 17,895 web login brute-force alerts harmless. A likely reason: it was trained on alerts about single
  requests, and one login of a brute-force attack looks like any other.
- On 6,732 alerts without an attack label, the rules escalated 6,150 and ML 5,791. That is far too many for a real team. Some of these
  may be real attacks the dataset does not label; the two-person review would show it.
- Not covered by any alert: several small steps at organisation X and the 1,781 log lines of control-panel logins at organisation Y.
- The dataset's labels are broad patterns that resemble our own detection rules. High rule counts on labelled lines are partly the same
  pattern matching itself, so no accuracy is claimed.

**Testbed logs** (`santos`, never used for tuning, 408 alerts): the rules raised all 5 attack alerts and also escalated 73 of 403 others. ML
caught 3 of 5, called 1 harmless and gave no score for 1, with no false alarm. The agents caught 3 of 5 and passed 2 to a person, with 22
false alarms in the 200 other alerts they saw [T, A].

## 7. What did not work

- The rules as the first net on Windows: 166 of 250 attack recordings pass without an alert, so no later layer ever sees them [A].
- The rule risk score as a detector of its own: no better than calling everything an attack.
- The agents as an automatic decision maker: too few answers, and no answer "harmless".
- Combining the layers: no gain over ML alone at its own limits.
- ML outside the kind of data it was trained on: safe on the testbed for false alarms, unsafe on web brute force.
- Gates G2, G3 and G4 were not passed. The test was run to measure the system as it is.

## 8. Limits

- Few alert types: 52 on real alerts, 18 with an attack in the agents' sample. Intervals are wide for that reason.
- The agents ran on 200 of the 1,672 real alerts, decided before the test to save model time.
- One dataset of real SOC alerts, from three companies. Nothing here says how WARDEN does on your own network.
- The two-person review of web server alerts is not done. Its sheet holds 30 alerts, all escalated: the combined decision closed
  none, so the "closed" half is empty.
- The own-environment shadow run has not been done.

## 9. Decision for the project owner: may ML close alerts by itself?

**Recommendation: not yet, and never on log types it was not trained on.**

- For: 0 of 462 wrong on the test, 0.6% of attacks on `dev`.
- Against: those 462 are of 5 alert types; and on web login brute force the same family of model called more than half harmless.
- What would be safe now: show the low-score alerts as a separate "probably harmless" pile that a person clears in bulk, and check a
  random part of it. After a few weeks of that on real alerts, closing can be decided with evidence.

Today nothing is closed on the ML score alone.
